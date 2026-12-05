"""PageGuard attribution never infers ownership from a library basename."""
import hashlib
import json
from pathlib import Path
import runpy
import struct
import subprocess
import sys
import tempfile
import unittest
import warnings
from zipfile import ZIP_DEFLATED, ZipFile

SCRIPT = Path(__file__).resolve().parents[1] / "scripts/pageguard.py"
ELF = runpy.run_path(str(Path(__file__).with_name("test_cli.py")))["elf"]
ENTRY = "lib/arm64-v8a/libdevice.so"
CMAKE = ('cmake_minimum_required(VERSION 3.13)\nproject(device C)\n'
         'add_library(device SHARED device.c)\n'
         'target_link_options(device PRIVATE "-Wl,-z,max-page-size=4096")\n')


class PageGuard(unittest.TestCase):
    def setUp(self):
        self.folder = tempfile.TemporaryDirectory()
        self.addCleanup(self.folder.cleanup)
        self.root = Path(self.folder.name)
        self.payload = ELF(alignment=4096)
        self.app = self.archive("app.apk", {ENTRY: self.payload})
        self.aar = self.archive("sdk.aar", {"jni/arm64-v8a/libdevice.so": self.payload})

    def archive(self, name, entries):
        path = self.root / name
        path.parent.mkdir(parents=True, exist_ok=True)
        with ZipFile(path, "w", compression=ZIP_DEFLATED) as archive:
            archive.writestr("base/manifest/AndroidManifest.xml" if path.suffix == ".aab" else "AndroidManifest.xml", "fixture")
            for key, value in entries.items():
                archive.writestr(key, value)
        return path

    def run_cli(self, *args, app=None, code=1, output=None):
        output = output or self.root / "out"
        p = subprocess.run([sys.executable, "-I", "-B", str(SCRIPT), str(app or self.app),
                            *map(str, args), "--output-dir", str(output)], capture_output=True, text=True)
        self.assertEqual(p.returncode, code, p.stderr or p.stdout)
        return json.loads(p.stdout), output

    def manifest(self, artifacts):
        path = self.root / "deps.json"
        path.write_text(json.dumps({"consumer_configuration": ":app:debugRuntimeClasspath", "artifacts": artifacts}))
        return path

    def source_map(self, cmake=CMAKE, payload=None):
        root = self.root / "project"
        root.mkdir()
        (root / "CMakeLists.txt").write_bytes(cmake.encode())
        (root / "device.c").write_text("int device_value(void) { return 16; }\n")
        (root / "libdevice.so").write_bytes(self.payload if payload is None else payload)
        path = self.root / "sources.json"
        path.write_text(json.dumps({"project_root": str(root), "libraries": [{
            "entry": ENTRY, "cmake_file": "CMakeLists.txt", "target": "device",
            "cmake_sha256": hashlib.sha256(cmake.encode()).hexdigest(), "built_library": "libdevice.so"}]}))
        return path, root

    def test_exact_bytes_without_manifest_is_candidate_with_unknown_source(self):
        before = self.app.read_bytes(), self.aar.read_bytes()
        report, output = self.run_cli("--aar", self.aar)
        library = report["libraries"][0]
        self.assertEqual(library["sha256"], hashlib.sha256(self.payload).hexdigest())
        self.assertEqual(library["origin"]["status"], "single_candidate")
        self.assertEqual(library["origin"]["source_kind"], "unknown")
        self.assertEqual(library["remediation"]["category"], "supplier_upgrade")
        self.assertEqual(library["origin"]["candidates"][0]["aar_sha256"], hashlib.sha256(self.aar.read_bytes()).hexdigest())
        self.assertEqual(json.loads((output / "report.json").read_text()), report)
        self.assertTrue((output / "report.md").is_file())
        self.assertEqual((self.app.read_bytes(), self.aar.read_bytes()), before)

    def test_same_name_different_bytes_does_not_attribute(self):
        other = self.archive("other.aar", {"jni/arm64-v8a/libdevice.so": self.payload + b"other"})
        report, _ = self.run_cli("--aar", other)
        origin = report["libraries"][0]["origin"]
        self.assertEqual(origin["status"], "unknown")
        self.assertEqual(origin["candidates"], [])
        self.assertEqual(report["libraries"][0]["remediation"]["category"], "needs_evidence")

    def test_two_matching_aars_are_ambiguous_even_with_a_manifest(self):
        other = self.archive("other.aar", {"jni/arm64-v8a/libdevice.so": self.payload})
        manifest = self.manifest([{"coordinate": "example:sdk:1.0", "path": str(self.aar)}])
        report, _ = self.run_cli("--aar", other, "--aar-manifest", manifest)
        self.assertEqual(report["libraries"][0]["origin"]["status"], "ambiguous")
        self.assertEqual(report["libraries"][0]["origin"]["source_kind"], "unknown")
        self.assertEqual(len(report["libraries"][0]["origin"]["candidates"]), 2)

    def test_maven_coordinate_requires_resolved_manifest(self):
        manifest = self.manifest([{"coordinate": "example:sdk:1.0", "path": str(self.aar)}])
        report, _ = self.run_cli("--aar-manifest", manifest)
        origin = report["libraries"][0]["origin"]
        self.assertEqual(origin["source_kind"], "maven")
        self.assertEqual(origin["candidates"][0]["coordinate"], "example:sdk:1.0")
        self.assertEqual(origin["candidates"][0]["dependency_evidence"]["sha256"], hashlib.sha256(manifest.read_bytes()).hexdigest())

    def test_uts_claim_requires_actual_module_and_bundled_aar(self):
        module = self.root / "uni_modules/demo"
        aar = self.archive("uni_modules/demo/utssdk/app-android/libs/sdk.aar", {"jni/arm64-v8a/libdevice.so": self.payload})
        (module / "package.json").write_text('{"id":"demo"}')
        manifest = self.manifest([{"path": str(aar), "uts_module": str(module)}])
        report, _ = self.run_cli("--aar-manifest", manifest)
        self.assertEqual(report["libraries"][0]["origin"]["source_kind"], "uts")
        (module / "package.json").unlink()
        self.run_cli("--aar-manifest", manifest, code=2, output=self.root / "invalid")

    def test_aab_elf_result_does_not_claim_final_apk_zip_alignment(self):
        aab = self.archive("app.aab", {"base/" + ENTRY: self.payload, "feature/" + ENTRY: self.payload + b"feature"})
        report, _ = self.run_cli("--aar", self.aar, app=aab)
        self.assertEqual(report["input"]["kind"], "aab")
        self.assertEqual(len(report["libraries"]), 2)
        self.assertEqual({lib["zip"] for lib in report["libraries"]}, {"not_checked_aab"})
        self.assertFalse(report["boundaries"]["final_apk_verified"])
        self.assertFalse(report["boundaries"]["device_verified"])

    def test_source_mapping_requires_actual_matching_build_bytes_and_cmake_hash(self):
        mapping, project = self.source_map()
        before = (project / "CMakeLists.txt").read_bytes()
        report, out = self.run_cli("--source-map", mapping)
        lib = report["libraries"][0]
        self.assertEqual(lib["remediation"]["category"], "rebuild_owned_source")
        self.assertEqual(lib["source"]["method"], "declared_local_build")
        self.assertEqual(report["patches"][0]["status"], "patch_generated")
        patch = (out / report["patches"][0]["path"]).read_text()
        self.assertIn("common-page-size=16384", patch)
        self.assertEqual((project / "CMakeLists.txt").read_bytes(), before)
        (project / "libdevice.so").write_bytes(self.payload + b"different")
        changed, _ = self.run_cli("--source-map", mapping, output=self.root / "mismatch")
        self.assertEqual(changed["libraries"][0]["remediation"]["category"], "needs_evidence")
        self.assertEqual(changed["patches"], [])

    def test_source_and_aar_claim_conflict_does_not_patch(self):
        mapping, _ = self.source_map()
        report, _ = self.run_cli("--source-map", mapping, "--aar", self.aar)
        self.assertEqual(report["libraries"][0]["remediation"]["category"], "needs_evidence")
        self.assertEqual(report["patches"], [])

    def test_stale_cmake_hash_is_insufficient_evidence(self):
        mapping, project = self.source_map()
        (project / "CMakeLists.txt").write_text(CMAKE + "# changed\n")
        report, _ = self.run_cli("--source-map", mapping)
        self.assertEqual(report["libraries"][0]["remediation"]["category"], "needs_evidence")
        self.assertEqual(report["patches"], [])

    def test_unsupported_cmake_gets_no_patch(self):
        mapping, _ = self.source_map(cmake=CMAKE + "include(other.cmake)\n")
        report, _ = self.run_cli("--source-map", mapping)
        self.assertEqual(report["patches"], [])
        self.assertEqual(report["libraries"][0]["remediation"]["category"], "needs_evidence")

    def test_unsafe_zip_and_duplicate_entries_are_invalid(self):
        unsafe = self.archive("unsafe.apk", {ENTRY: self.payload, "../escape": b"x"})
        self.run_cli(app=unsafe, code=2)
        duplicate = self.archive("duplicate.apk", {ENTRY: self.payload})
        with warnings.catch_warnings(), ZipFile(duplicate, "a") as archive:
            warnings.simplefilter("ignore", UserWarning)
            archive.writestr(ENTRY, self.payload)
        self.run_cli(app=duplicate, code=2, output=self.root / "duplicate-out")

    def test_output_must_be_new_and_outside_source_tree(self):
        existing = self.root / "existing"
        existing.mkdir()
        self.run_cli(code=2, output=existing)
        mapping, project = self.source_map()
        self.run_cli("--source-map", mapping, code=2, output=project / "preview")
        self.assertFalse((project / "preview").exists())

    def test_source_root_parent_alias_cannot_bypass_output_boundary(self):
        mapping, project = self.source_map()
        (project / "alias").mkdir()
        content = json.loads(mapping.read_text())
        content["project_root"] = str(project / "alias" / "..")
        mapping.write_text(json.dumps(content))
        report, _ = self.run_cli("--source-map", mapping, code=2, output=project / "review-output")
        self.assertEqual(report["status"], "invalid")
        self.assertFalse((project / "review-output").exists())

    @unittest.skipUnless(sys.platform == "win32", "Windows short-path aliases only")
    def test_windows_short_output_alias_cannot_enter_source_tree(self):
        import ctypes
        mapping, project = self.source_map()
        buffer = ctypes.create_unicode_buffer(32768)
        size = ctypes.windll.kernel32.GetShortPathNameW(str(project), buffer, len(buffer))
        alias = Path(buffer.value)
        if not size or alias == project:
            self.skipTest("Volume has no distinct short-path alias")
        self.run_cli("--source-map", mapping, code=2, output=alias / "short-review")
        self.assertFalse((project / "short-review").exists())

    def test_bounded_archive_and_json_inputs(self):
        module = runpy.run_path(str(SCRIPT))
        module["validate_archive"].__globals__["MAX_ARCHIVE_BYTES"] = 10
        with self.assertRaisesRegex(ValueError, "limit"):
            module["validate_archive"](self.app, {".apk"})
        mapping = self.root / "large.json"
        mapping.write_bytes(b" " * (1024 * 1024 + 1))
        self.run_cli("--source-map", mapping, code=2)

    def test_untrusted_entry_text_is_not_active_markdown(self):
        malicious = self.archive("markup.apk", {"lib/arm64-v8a/lib<script>.so": self.payload})
        _, out = self.run_cli(app=malicious)
        self.assertNotIn("<script>", (out / "report.md").read_text(encoding="utf-8"))

    def test_missing_source_file_or_cmake_comment_cannot_prove_rebuildability(self):
        mapping, project = self.source_map(cmake="# add_library(device SHARED exists.c)\n" + CMAKE)
        (project / "exists.c").write_text("int x;\n")
        (project / "device.c").unlink()
        report, _ = self.run_cli("--source-map", mapping)
        self.assertEqual(report["libraries"][0]["remediation"]["category"], "needs_evidence")
        self.assertEqual(report["patches"], [])

    def test_symlinked_candidate_or_output_parent_is_rejected(self):
        import os
        alias = self.root / "linked.aar"
        try:
            os.symlink(self.aar, alias)
        except OSError:
            self.skipTest("Symlink creation unavailable")
        self.run_cli("--aar", alias, code=2)
        parent = self.root / "linked-output"
        os.symlink(self.root, parent, target_is_directory=True)
        self.run_cli(code=2, output=parent / "out-link")
        self.assertFalse((self.root / "out-link").exists())

    def test_zip_expansion_limits_checked_before_payload_read(self):
        module = runpy.run_path(str(SCRIPT))
        module["validate_archive"].__globals__["MAX_ENTRY_BYTES"] = 100
        with self.assertRaisesRegex(ValueError, "uncompressed size limit"):
            module["validate_archive"](self.app, {".apk"})

    def test_pass_library_still_gets_hash_and_candidate(self):
        payload = ELF()
        app = self.archive("pass.apk", {ENTRY: payload})
        aar = self.archive("pass.aar", {"jni/arm64-v8a/libdevice.so": payload})
        report, _ = self.run_cli("--aar", aar, app=app, code=0)
        self.assertEqual(report["libraries"][0]["origin"]["status"], "single_candidate")
        self.assertEqual(report["libraries"][0]["remediation"]["category"], "none")


if __name__ == "__main__":
    unittest.main()
