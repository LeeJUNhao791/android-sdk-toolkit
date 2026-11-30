import hashlib
import json
import os
from pathlib import Path
import shutil
import subprocess
import sys
import tempfile
import unittest


SCRIPT = Path(__file__).resolve().parents[1] / "scripts/generate_cmake_16kb_patch.py"
BAD = 'target_link_options(device PRIVATE "-Wl,-z,max-page-size=4096")\n'
GOOD = ('if(ANDROID)\n'
        '    target_link_options(device PRIVATE "-Wl,-z,max-page-size=16384" "-Wl,-z,common-page-size=16384")\n'
        'endif()\n')
SOURCE = ('# Intentionally injected 4KB linker override; test fixture only.\n'
          'cmake_minimum_required(VERSION 3.22)\nproject(device C)\n'
          'add_library(device SHARED device.c)\n' + BAD)


class CMakePatch(unittest.TestCase):
    def setUp(self):
        self.folder = tempfile.TemporaryDirectory()
        self.addCleanup(self.folder.cleanup)
        self.base = Path(self.folder.name)
        self.root = self.base / "project"
        self.root.mkdir()
        self.source = self.root / "native/CMakeLists.txt"
        self.source.parent.mkdir()
        self.source.write_bytes(SOURCE.encode())
        self.output = self.base / "evidence"

    def command(self, expected=0, relative="native/CMakeLists.txt", output=None, target="device"):
        self.assertTrue(SCRIPT.is_file(), "The standalone patch generator is missing")
        result = subprocess.run([sys.executable, "-B", str(SCRIPT), str(self.root),
                                 "--cmake-file", relative, "--target", target,
                                 "--output-dir", str(output or self.output)], capture_output=True, text=True)
        self.assertEqual(result.returncode, expected, result.stdout + result.stderr)
        return json.loads(result.stdout)

    def test_generates_auditable_patch_without_writing_input(self):
        before = self.source.read_bytes()
        report = self.command()
        self.assertEqual(report["status"], "patch_generated")
        self.assertEqual(report["source"], "native/CMakeLists.txt")
        self.assertEqual(report["before_sha256"], hashlib.sha256(before).hexdigest())
        self.assertEqual(report["expected_after_sha256"], hashlib.sha256(SOURCE.replace(BAD, GOOD).encode()).hexdigest())
        self.assertIn("configuration", report["limitations"])
        self.assertEqual(json.loads((self.output / "report.json").read_text()), report)
        self.assertEqual(set(p.name for p in self.output.iterdir()), {"report.json", "repair.patch"})
        self.assertEqual(self.source.read_bytes(), before)

    def test_patch_applies_only_in_copy_and_second_run_emits_no_patch(self):
        before = self.source.read_bytes()
        report = self.command()
        copied = self.base / "copy"
        shutil.copytree(self.root, copied)
        subprocess.run(["git", "init", "-q", str(copied)], check=True, capture_output=True)
        patch = str(self.output / "repair.patch")
        for arguments in (["--check", patch], [patch]):
            subprocess.run(["git", "-c", "core.autocrlf=false", "-C", str(copied), "apply", *arguments], check=True, capture_output=True)
        after = (copied / "native/CMakeLists.txt").read_bytes()
        self.assertEqual(after, SOURCE.replace(BAD, GOOD).encode())
        self.assertEqual(hashlib.sha256(after).hexdigest(), report["expected_after_sha256"])
        self.assertEqual(self.source.read_bytes(), before)
        self.root = copied
        self.output = self.base / "second-evidence"
        rerun = self.command(3)
        self.assertEqual(rerun["status"], "already_configured")
        self.assertIsNone(rerun["expected_after_sha256"])
        self.assertEqual(set(p.name for p in self.output.iterdir()), {"report.json"})

    def test_refuses_missing_conflicting_dynamic_or_complex_cmake(self):
        for value in (SOURCE.replace(BAD, ""), SOURCE.replace("4096", "8192"),
                      SOURCE.replace("PRIVATE", "PUBLIC"), SOURCE.replace("device PRIVATE", "other PRIVATE"),
                      SOURCE.replace("device SHARED", "${NAME} SHARED"),
                      SOURCE + 'set(CMAKE_SHARED_LINKER_FLAGS "-z max-page-size=4096")\n',
                      SOURCE + BAD, SOURCE + 'include(other.cmake)\n',
                      SOURCE.replace(BAD, 'if(ANDROID)\n' + BAD + 'endif()\n'),
                      SOURCE.replace('project(device C)', 'project(device C)\nadd_library(extra SHARED device.c)'),
                      SOURCE.replace("3.22", "3.12"), SOURCE.replace("# Intentionally", "#[[ Intentionally"),
                      SOURCE.replace("device.c)", "${SOURCES})"), SOURCE.replace("device.c)", "device.c) # tail")):
            with self.subTest(value=value):
                self.source.write_bytes(value.encode())
                self.assertEqual(self.command(1)["status"], "unsupported")
                self.assertFalse(self.output.exists())

    def test_unicode_line_separators_are_not_cmake_command_boundaries(self):
        for separator in ("\x1c", "\x1d", "\x1e", "\u0085", "\u2028", "\u2029", "\v", "\f"):
            for index, value in enumerate((SOURCE.replace("test fixture only.", "test fixture only." + separator + "still a comment"),
                                           SOURCE.replace("\nproject", separator + "project"))):
                with self.subTest(separator=repr(separator), value=value):
                    self.output = self.base / ("separator-" + str(ord(separator)) + "-" + str(index))
                    self.source.write_bytes(value.encode())
                    self.command(2)
                    self.assertFalse(self.output.exists())

    def test_refuses_unsupported_encoding_newlines_and_source_limit(self):
        for value in (b"\xff", b"\xef\xbb\xbf" + SOURCE.encode(), SOURCE.replace("\n", "\r\n").encode(),
                      SOURCE.rstrip().encode(), SOURCE.encode() + b"\0", b"#" * (65536 + 1)):
            with self.subTest(value=value[:40]):
                self.source.write_bytes(value)
                self.assertEqual(self.command(2)["status"], "invalid")
                self.assertEqual(self.source.read_bytes(), value)
                self.assertFalse(self.output.exists())

    def test_refuses_unsafe_source_paths_or_unselected_targets(self):
        for value in ("../CMakeLists.txt", "/CMakeLists.txt", "native/../CMakeLists.txt", "native//CMakeLists.txt",
                      "native\\CMakeLists.txt", "C:CMakeLists.txt", "native/./CMakeLists.txt", "native/other.txt"):
            with self.subTest(value=value):
                self.assertEqual(self.command(2, relative=value)["status"], "invalid")
        self.assertEqual(self.command(1, target="other")["status"], "unsupported")
        self.assertEqual(self.command(2, target="${NAME}")["status"], "invalid")
        self.assertFalse(self.output.exists())

    def test_refuses_existing_inside_and_unnormalized_outputs(self):
        self.output.mkdir()
        sentinel = self.output / "keep"
        sentinel.write_text("unchanged")
        self.command(2)
        self.assertEqual(sentinel.read_text(), "unchanged")
        self.command(2, output=self.root / "new")
        self.assertFalse((self.root / "new").exists())
        self.command(2, output=self.root / "created/../../escape")
        self.assertFalse((self.root / "created").exists())

    def test_refuses_missing_file_and_directory(self):
        self.command(2, relative="missing/CMakeLists.txt")
        self.source.unlink()
        self.source.mkdir()
        self.command(2)
        self.assertFalse(self.output.exists())

    def test_refuses_symlink_source_parent_and_output(self):
        try:
            (self.root / "alias").symlink_to(self.source.parent, target_is_directory=True)
        except OSError as error:
            self.skipTest(str(error))
        self.command(2, relative="alias/CMakeLists.txt")
        alias = self.root / "CMakeLists.txt"
        alias.symlink_to(self.source)
        self.command(2, relative="CMakeLists.txt")
        output_alias = self.base / "output-alias"
        output_alias.symlink_to(self.base, target_is_directory=True)
        self.command(2, output=output_alias / "new")
        self.assertFalse((self.base / "new").exists())

    @unittest.skipUnless(sys.platform == "win32", "Windows junction support required")
    def test_refuses_windows_junction(self):
        junction = self.root / "junction"
        result = subprocess.run(["cmd", "/c", "mklink", "/J", str(junction), str(self.source.parent)],
                                capture_output=True, text=True)
        self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
        self.command(2, relative="junction/CMakeLists.txt")
        self.assertFalse(self.output.exists())

    @unittest.skipUnless(hasattr(os, "mkfifo"), "FIFO support required")
    def test_refuses_fifo_without_opening(self):
        self.source.unlink()
        os.mkfifo(self.source)
        self.command(2)


if __name__ == "__main__":
    unittest.main()
