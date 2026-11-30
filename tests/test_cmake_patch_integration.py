"""Controlled fixture build; requires the SDK tools already used by handoff CI."""

import hashlib
import json
import os
from pathlib import Path
import shutil
import struct
import subprocess
import sys
import tempfile
import unittest


ROOT = Path(__file__).resolve().parents[1]
SCRIPT = ROOT / "skills/android-project-check/scripts/generate_cmake_16kb_patch.py"
FIXTURE = ROOT / "skills/android-project-check/examples/cmake-4kb-override"


def load_alignments(path):
    payload = path.read_bytes()
    header = struct.unpack("<16sHHIQQQIHHHHHH", payload[:64])
    if header[0][:6] != b"\x7fELF\x02\x01" or header[2] != 183:
        raise AssertionError("Expected little-endian ELF64 AArch64 fixture")
    headers = [struct.unpack_from("<IIQQQQQQ", payload, header[5] + index * header[9])
               for index in range(header[10])]
    return [entry[7] for entry in headers if entry[0] == 1]


class CMakePatchIntegration(unittest.TestCase):
    def test_controlled_arm64_fixture_changes_load_alignment_in_copy(self):
        sdk = Path(os.environ["ANDROID_HOME"])
        suffix = ".exe" if sys.platform == "win32" else ""
        cmake = sdk / ("cmake/3.22.1/bin/cmake" + suffix)
        ninja = cmake.with_name("ninja" + suffix)
        # CI already installs this NDK; this test never installs or downloads tools.
        ndk = sdk / "ndk/28.2.13676358"
        self.assertTrue(cmake.is_file(), str(cmake))
        self.assertTrue(ninja.is_file(), str(ninja))
        self.assertTrue((ndk / "build/cmake/android.toolchain.cmake").is_file(), str(ndk))
        with tempfile.TemporaryDirectory(prefix="cmake-16kb-") as folder:
            base = Path(folder)
            original, copied = base / "original", base / "copy"
            shutil.copytree(FIXTURE, original)
            shutil.copytree(original, copied)
            source = original / "CMakeLists.txt"
            before = source.read_bytes()
            evidence = base / "evidence"
            subprocess.run([sys.executable, "-B", str(SCRIPT), str(original), "--cmake-file", "CMakeLists.txt",
                            "--target", "device", "--output-dir", str(evidence)], check=True, capture_output=True)
            subprocess.run(["git", "init", "-q", str(copied)], check=True, capture_output=True)
            patch = str(evidence / "repair.patch")
            for arguments in (["--check", patch], [patch]):
                subprocess.run(["git", "-c", "core.autocrlf=false", "-C", str(copied), "apply", *arguments],
                               check=True, capture_output=True)
            results = []
            for project in (original, copied):
                build = base / (project.name + "-build")
                subprocess.run([str(cmake), "-S", str(project), "-B", str(build), "-G", "Ninja",
                                "-DCMAKE_MAKE_PROGRAM=" + str(ninja),
                                "-DCMAKE_TOOLCHAIN_FILE=" + str(ndk / "build/cmake/android.toolchain.cmake"),
                                "-DANDROID_ABI=arm64-v8a", "-DANDROID_PLATFORM=android-23"],
                               check=True, capture_output=True, timeout=120)
                subprocess.run([str(cmake), "--build", str(build)], check=True, capture_output=True, timeout=120)
                results.append(load_alignments(build / "libdevice.so"))
            self.assertTrue(results[0])
            self.assertEqual(set(results[0]), {4096})
            self.assertEqual(set(results[1]), {16384})
            self.assertEqual(source.read_bytes(), before)
            report = json.loads((evidence / "report.json").read_text())
            self.assertEqual(hashlib.sha256((copied / "CMakeLists.txt").read_bytes()).hexdigest(),
                             report["expected_after_sha256"])


if __name__ == "__main__":
    unittest.main()
