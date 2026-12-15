import hashlib
import json
import os
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest


SCRIPT = Path(__file__).resolve().parents[1] / "scripts" / "gradle_lens.py"
FIXTURES = Path(__file__).resolve().parents[1] / "fixtures"


class GradleLensTests(unittest.TestCase):
    def setUp(self):
        self._tmp = tempfile.TemporaryDirectory(prefix="gradle_lens_test_")
        self.addCleanup(self._tmp.cleanup)
        self.tmp = Path(self._tmp.name)

    def run_cli(self, *args: str, stdin_text: str | None = None) -> subprocess.CompletedProcess[str]:
        return subprocess.run(
            [sys.executable, "-I", "-B", str(SCRIPT), *args],
            input=stdin_text,
            capture_output=True,
            text=True,
            encoding="utf-8",
            timeout=30,
        )

    def snapshot_tree(self, root: Path) -> dict[str, str]:
        return {
            p.relative_to(root).as_posix(): hashlib.sha256(p.read_bytes()).hexdigest()
            for p in sorted(root.rglob("*"))
            if p.is_file()
        }

    def test_clean_build_log_returns_exit_0(self):
        log = self.tmp / "clean.log"
        log.write_text(
            "Starting a Gradle Daemon, 1 busy Daemon could not be reused\n"
            "> Task :app:preBuild UP-TO-DATE\n"
            "> Task :app:assembleDebug FROM-CACHE\n"
            "BUILD SUCCESSFUL in 4s\n"
            "22 actionable tasks: 22 up-to-date\n",
            encoding="utf-8",
        )
        res = self.run_cli(str(log))
        self.assertEqual(res.returncode, 0, res.stderr)
        data = json.loads(res.stdout)
        self.assertEqual(data["schema_version"], 1)
        self.assertEqual(data["tool"], "gradle-lens")
        self.assertEqual(data["status"], "clean")
        self.assertIsNone(data["primary_cause"])
        self.assertEqual(data["root_causes"], [])
        self.assertIsNone(data["error_fingerprint"])
        self.assertFalse(data["loop_detected"])
        self.assertTrue(data["boundaries"]["static_log_analysis_only"])
        self.assertFalse(data["boundaries"]["gradle_executed"])
        self.assertFalse(data["boundaries"]["project_files_modified"])
        self.assertTrue(data["boundaries"]["host_paths_redacted"])

    def test_4000_line_noisy_log_distills_to_under_25_lines(self):
        lines: list[str] = []
        lines.append("\x1b[32mStarting a Gradle Daemon, 2 busy Daemons could not be reused\x1b[0m")
        for i in range(1200):
            lines.append(f"Downloading https://dl.google.com/dl/android/maven2/pkg/mod-{i}.pom")
            lines.append(f"Downloaded https://dl.google.com/dl/android/maven2/pkg/mod-{i}.pom (12 KB)")
        for i in range(600):
            lines.append(f"<==========---> {i % 100}% EXECUTING [1m {i % 60:02d}s]")
            lines.append(f"> Task :mod{i}:compileDebugKotlin UP-TO-DATE")
        for i in range(450):
            lines.append(f"[{i + 1}/450] Building CXX object CMakeFiles/engine.dir/src/file_{i}.cpp.o")
        # Real failure buried deep in the 4,000+ lines with ANSI & host paths
        lines.append("\x1b[31m> Task :app:buildCMakeDebug[arm64-v8a] FAILED\x1b[0m")
        lines.append(
            "C/C++: ELF alignment check failed: C:\\Users\\AliceDev\\projects\\demo\\app\\build\\lib\\arm64-v8a\\libengine.so "
            "PT_LOAD segment has p_align=4096 (not 16 KB aligned)"
        )
        lines.append(
            "C/C++: Warning: ANDROID_SUPPORT_FLEXIBLE_PAGE_SIZES=OFF under NDK 26.3.11579264 for 16 KB page sizes"
        )
        lines.append("FAILURE: Build failed with an exception.")
        lines.append("* What went wrong:")
        lines.append("Execution failed for task ':app:buildCMakeDebug[arm64-v8a]'.")
        for i in range(250):
            lines.append(f"\tat org.gradle.internal.operations.Runner.run(Runner.java:{i})")
        lines.append("\t... 142 more")
        lines.append("BUILD FAILED in 2m 14s")

        raw_text = "\n".join(lines) + "\n"
        self.assertGreater(len(lines), 4000)

        log_path = self.tmp / "noisy_4000.log"
        log_path.write_text(raw_text, encoding="utf-8")

        res = self.run_cli(str(log_path))
        self.assertEqual(res.returncode, 1, res.stderr)
        data = json.loads(res.stdout)
        self.assertEqual(data["status"], "failed")
        self.assertGreater(data["input"]["raw_lines"], 4000)
        self.assertLessEqual(data["input"]["brief_lines"], 25)
        self.assertGreater(data["input"]["line_compression_ratio"], 150.0)
        self.assertGreater(data["input"]["byte_compression_ratio"], 100.0)
        self.assertEqual(data["primary_cause"], "ELF_16KB_ALIGNMENT_ERROR")
        codes = {c["code"] for c in data["root_causes"]}
        self.assertIn("ELF_16KB_ALIGNMENT_ERROR", codes)
        self.assertIn("CMK_16KB_FLAG_MISSING", codes)
        self.assertIn("AGP_NDK_PAGE_SIZE_MISMATCH", codes)
        # Host path redacted everywhere
        self.assertNotIn("AliceDev", res.stdout)
        self.assertIn("<USER_HOME>", res.stdout)

    def test_all_root_cause_categories(self):
        cases = [
            (
                "ELF_16KB_ALIGNMENT_ERROR",
                "lib/arm64-v8a/libfoo.so: PT_LOAD segment p_align=4096 is not 16 KB aligned\nBUILD FAILED\n",
            ),
            (
                "CMK_16KB_FLAG_MISSING",
                "CMake check: ANDROID_SUPPORT_FLEXIBLE_PAGE_SIZES=OFF\nBUILD FAILED\n",
            ),
            (
                "AGP_NDK_PAGE_SIZE_MISMATCH",
                "Error: NDK 26.3.11579264 does not support 16 KB page sizes\nBUILD FAILED\n",
            ),
            (
                "ANDROID_RUNTIME_SO_LOAD_FAILURE",
                "12-14 09:12:01.210 8821 8821 E AndroidRuntime: java.lang.UnsatisfiedLinkError: dlopen failed: library \"libfoo.so\" not found\n",
            ),
            (
                "KOTLIN_KSP_ABI_SKEW",
                "> Task :app:kspDebugKotlin FAILED\n"
                "e: Module was compiled with an incompatible version of Kotlin. The binary version of its metadata is 2.1.0, expected version is 1.9.0.\n",
            ),
            (
                "AGP_JDK_INCOMPATIBLE",
                "FAILURE: Build failed with an exception.\n"
                "> Android Gradle plugin requires Java 17 to run. You are currently using Java 11.\n",
            ),
            (
                "VERSION_CATALOG_ALIAS_CONFLICT",
                "FAILURE: Build failed with an exception.\n"
                "Problem: In version catalog libs, Invalid TOML catalog definition: Version reference 'agpOld' doesn't exist.\n",
            ),
            (
                "GRADLE_DEPENDENCY_RESOLUTION",
                "> Task :app:compileDebugJavaWithJavac FAILED\n"
                "> Could not resolve all files for configuration ':app:debugCompileClasspath'.\n"
                "  > Could not find com.example:missing-sdk:9.9.9.\n",
            ),
            (
                "NDK_LINKER_UNDEFINED_SYMBOL",
                "ld.lld: error: undefined symbol: avcodec_open2\n"
                "clang++: error: linker command failed with exit code 1\n",
            ),
            (
                "CMAKE_NINJA_COMPILE_ERROR",
                "CMake Error at CMakeLists.txt:14 (find_package): Could not find OpenCV\n"
                "ninja: build stopped: subcommand failed.\n",
            ),
            (
                "GRADLE_UNKNOWN_FAILURE",
                "FAILURE: Build failed with an exception.\n"
                "* What went wrong:\n"
                "Execution failed for task ':app:customMysteryTask'.\n"
                "> Something bespoke broke in custom plugin\n",
            ),
        ]
        for expected_code, log_content in cases:
            with self.subTest(expected_code=expected_code):
                res = self.run_cli("-", stdin_text=log_content)
                self.assertEqual(res.returncode, 1, f"{expected_code}: {res.stderr}")
                data = json.loads(res.stdout)
                self.assertEqual(data["status"], "failed")
                codes = [c["code"] for c in data["root_causes"]]
                self.assertIn(expected_code, codes, f"Got {codes} for {expected_code}")
                self.assertEqual(data["input"]["source"], "<stdin>")
                self.assertIsNotNone(data["error_fingerprint"])
                self.assertEqual(len(data["error_fingerprint"]), 64)

    def test_bundled_fixtures(self):
        ndk_res = self.run_cli(str(FIXTURES / "ndk_16kb_failure.log"))
        self.assertEqual(ndk_res.returncode, 1)
        ndk_data = json.loads(ndk_res.stdout)
        self.assertEqual(ndk_data["primary_cause"], "ELF_16KB_ALIGNMENT_ERROR")
        self.assertNotIn("exampledev", ndk_res.stdout)

        ksp_res = self.run_cli(str(FIXTURES / "ksp_abi_skew.log"))
        self.assertEqual(ksp_res.returncode, 1)
        self.assertEqual(json.loads(ksp_res.stdout)["primary_cause"], "KOTLIN_KSP_ABI_SKEW")

        logcat_res = self.run_cli(str(FIXTURES / "logcat_16kb_so_failure.log"))
        self.assertEqual(logcat_res.returncode, 1)
        logcat_data = json.loads(logcat_res.stdout)
        codes = {c["code"] for c in logcat_data["root_causes"]}
        self.assertIn("ANDROID_RUNTIME_SO_LOAD_FAILURE", codes)
        self.assertIn("ELF_16KB_ALIGNMENT_ERROR", codes)

    def test_project_correlation_pinpoints_file_and_line_read_only(self):
        project = self.tmp / "sample_android_app"
        (project / "gradle").mkdir(parents=True)
        (project / "app" / "src" / "main" / "cpp").mkdir(parents=True)

        (project / "gradle" / "libs.versions.toml").write_text(
            '[versions]\n'
            'agp = "8.4.0"\n'
            'kotlin = "2.0.21"\n'
            'ksp = "1.9.24-1.0.20"\n'
            '\n'
            '[libraries]\n'
            'broken = { group = "com.example", name = "demo", version.ref = "nonexistent" }\n',
            encoding="utf-8",
        )
        (project / "app" / "build.gradle.kts").write_text(
            'android {\n'
            '    compileSdk = 35\n'
            '    ndkVersion = "26.3.11579264"\n'
            '    compileOptions {\n'
            '        sourceCompatibility = JavaVersion.VERSION_17\n'
            '        targetCompatibility = JavaVersion.VERSION_17\n'
            '    }\n'
            '    kotlinOptions {\n'
            '        jvmTarget = "11"\n'
            '    }\n'
            '    externalNativeBuild {\n'
            '        cmake {\n'
            '            path = file("src/main/cpp/CMakeLists.txt")\n'
            '        }\n'
            '    }\n'
            '}\n',
            encoding="utf-8",
        )
        (project / "app" / "src" / "main" / "cpp" / "CMakeLists.txt").write_text(
            'cmake_minimum_required(VERSION 3.22.1)\n'
            'project(demo CXX)\n'
            'add_library(demo SHARED native.cpp)\n'
            'target_link_options(demo PRIVATE "-Wl,-z,max-page-size=4096")\n',
            encoding="utf-8",
        )

        before = self.snapshot_tree(project)
        log = self.tmp / "fail.log"
        log.write_text(
            "> Task :app:buildCMakeDebug[arm64-v8a] FAILED\n"
            "libdemo.so PT_LOAD segment p_align=4096 not 16 KB aligned\n",
            encoding="utf-8",
        )

        res = self.run_cli(str(log), "--project", str(project))
        self.assertEqual(res.returncode, 1, res.stderr)
        data = json.loads(res.stdout)
        # Verify strict read-only behavior on project
        self.assertEqual(self.snapshot_tree(project), before)

        corr = data["project_correlation"]
        self.assertTrue(corr["inspected"])
        self.assertEqual(corr["detected_versions"]["agp"], "8.4.0")
        self.assertEqual(corr["detected_versions"]["ndk"], "26.3.11579264")
        self.assertEqual(corr["detected_versions"]["kotlin"], "2.0.21")
        self.assertEqual(corr["detected_versions"]["ksp"], "1.9.24-1.0.20")

        findings_by_file = {(f["file"], f["line"], f["code"]) for f in corr["findings"]}
        self.assertIn(("gradle/libs.versions.toml", 2, "AGP_NDK_PAGE_SIZE_MISMATCH"), findings_by_file)
        self.assertIn(("app/build.gradle.kts", 3, "AGP_NDK_PAGE_SIZE_MISMATCH"), findings_by_file)
        self.assertIn(("app/src/main/cpp/CMakeLists.txt", 4, "CMK_16KB_FLAG_MISSING"), findings_by_file)
        self.assertIn(("gradle/libs.versions.toml", 4, "KOTLIN_KSP_ABI_SKEW"), findings_by_file)
        self.assertIn(("gradle/libs.versions.toml", 7, "VERSION_CATALOG_ALIAS_CONFLICT"), findings_by_file)
        self.assertIn(("app/build.gradle.kts", 9, "AGP_JDK_INCOMPATIBLE"), findings_by_file)

        # Verify repair plan carries pinpoint file:line suggestions
        repair_files = {r["file"] for r in data["repair_plan"] if r["file"]}
        self.assertIn("app/build.gradle.kts", repair_files)
        self.assertIn("app/src/main/cpp/CMakeLists.txt", repair_files)

    def test_loop_breaker_fingerprint_stability_and_detection(self):
        log_attempt_1 = (
            "2026-12-14 10:00:01.111 Starting Daemon #12\n"
            "> Task :app:buildCMakeDebug[arm64-v8a] FAILED\n"
            "ld.lld: error: undefined symbol: foo_init in C:\\Users\\Alice\\AppData\\Local\\Temp\\build_111\\obj.o (0x7ff81234abcd)\n"
            "Execution failed for task ':app:buildCMakeDebug[arm64-v8a]'.\n"
        )
        log_attempt_2 = (
            "2026-12-14 10:05:49.999 Starting Daemon #47\n"
            "> Task :app:buildCMakeDebug[arm64-v8a] FAILED\n"
            "ld.lld: error: undefined symbol: foo_init in /home/bob/AppData/Local/Temp/build_999/obj.o (0x7ff89999eeee)\n"
            "Execution failed for task ':app:buildCMakeDebug[arm64-v8a]'.\n"
        )
        r1 = self.run_cli("-", stdin_text=log_attempt_1)
        r2 = self.run_cli("-", stdin_text=log_attempt_2)
        self.assertEqual(r1.returncode, 1)
        self.assertEqual(r2.returncode, 1)
        fp1 = json.loads(r1.stdout)["error_fingerprint"]
        fp2 = json.loads(r2.stdout)["error_fingerprint"]
        self.assertEqual(fp1, fp2)

        # Pass --previous-fingerprint to trigger loop breaker
        r_loop = self.run_cli("-", "--previous-fingerprint", fp1, stdin_text=log_attempt_2)
        self.assertEqual(r_loop.returncode, 1)
        d_loop = json.loads(r_loop.stdout)
        self.assertTrue(d_loop["loop_detected"])
        self.assertEqual(d_loop["loop_repeat_count"], 2)
        self.assertIn("LOOP DETECTED (2x", d_loop["escalation_hint"])

        # Pass --history JSON file with 2 prior matches -> repeat_count == 3
        hist = self.tmp / "history.json"
        hist.write_text(json.dumps([fp1, {"error_fingerprint": fp1}]), encoding="utf-8")
        r_hist = self.run_cli("-", "--history", str(hist), stdin_text=log_attempt_2)
        self.assertEqual(r_hist.returncode, 1)
        d_hist = json.loads(r_hist.stdout)
        self.assertTrue(d_hist["loop_detected"])
        self.assertEqual(d_hist["loop_repeat_count"], 3)

    def test_host_path_redaction_across_os_formats(self):
        raw = (
            "Execution failed for task ':app:compileDebugKotlin'.\n"
            "e: file:///C:/Users/SecretWinUser/repo/Main.kt:10 error: unresolved reference\n"
            "e: /Users/SecretMacUser/repo/Main.kt:11 error: unresolved reference\n"
            "e: /home/SecretLinuxUser/repo/Main.kt:12 error: unresolved reference\n"
        )
        res = self.run_cli("-", "--format", "markdown", stdin_text=raw)
        self.assertEqual(res.returncode, 1)
        for secret in ("SecretWinUser", "SecretMacUser", "SecretLinuxUser"):
            self.assertNotIn(secret, res.stdout)
        self.assertIn("<USER_HOME>", res.stdout)

    def test_create_only_out_and_unable_exit_2_boundaries(self):
        log = self.tmp / "build.log"
        log.write_text("BUILD SUCCESSFUL in 1s\n", encoding="utf-8")
        out_file = self.tmp / "brief.json"

        # First write succeeds (exit 0)
        res1 = self.run_cli(str(log), "--out", str(out_file))
        self.assertEqual(res1.returncode, 0, res1.stderr)
        self.assertTrue(out_file.is_file())
        original_bytes = out_file.read_bytes()

        # Second write to same --out must fail with exit 2 and preserve existing file
        res2 = self.run_cli(str(log), "--out", str(out_file))
        self.assertEqual(res2.returncode, 2)
        err2 = json.loads(res2.stdout)
        self.assertEqual(err2["status"], "unable")
        self.assertIn("already exists", err2["error"])
        self.assertEqual(out_file.read_bytes(), original_bytes)

        # --out inside --project must fail with exit 2
        proj = self.tmp / "proj"
        proj.mkdir()
        res_inside = self.run_cli(str(log), "--project", str(proj), "--out", str(proj / "out.json"))
        self.assertEqual(res_inside.returncode, 2)
        self.assertEqual(json.loads(res_inside.stdout)["status"], "unable")

        # Missing log file -> exit 2
        res_missing = self.run_cli(str(self.tmp / "does_not_exist.log"))
        self.assertEqual(res_missing.returncode, 2)
        self.assertEqual(json.loads(res_missing.stdout)["status"], "unable")

        # Invalid --previous-fingerprint -> exit 2
        res_bad_fp = self.run_cli(str(log), "--previous-fingerprint", "not-a-sha256")
        self.assertEqual(res_bad_fp.returncode, 2)
        self.assertEqual(json.loads(res_bad_fp.stdout)["status"], "unable")

        # Parent traversal in log path -> exit 2
        res_parent = self.run_cli(str(self.tmp / "sub" / ".." / "build.log"))
        self.assertEqual(res_parent.returncode, 2)
        self.assertEqual(json.loads(res_parent.stdout)["status"], "unable")

        # Symlink log input -> exit 2 (when OS allows creating symlinks)
        link_path = self.tmp / "linked.log"
        try:
            os.symlink(log, link_path)
        except OSError:
            pass
        else:
            res_link = self.run_cli(str(link_path))
            self.assertEqual(res_link.returncode, 2)
            self.assertEqual(json.loads(res_link.stdout)["status"], "unable")

    def test_project_missing_16kb_flag_and_invalid_toml_and_clean_advisory(self):
        # 1. Missing 16 KB flag (no explicit 4096 override) under NDK 27
        project = self.tmp / "ndk27_app"
        (project / "app" / "src" / "main" / "cpp").mkdir(parents=True)
        (project / "app" / "build.gradle.kts").write_text(
            'android {\n'
            '    ndkVersion = "27.1.12297006"\n'
            '    externalNativeBuild {\n'
            '        cmake { path = file("src/main/cpp/CMakeLists.txt") }\n'
            '    }\n'
            '}\n',
            encoding="utf-8",
        )
        (project / "app" / "src" / "main" / "cpp" / "CMakeLists.txt").write_text(
            'cmake_minimum_required(VERSION 3.22.1)\n'
            'project(demo CXX)\n'
            'add_library(demo SHARED native.cpp)\n',
            encoding="utf-8",
        )
        res = self.run_cli(
            "-", "--project", str(project),
            stdin_text="libdemo.so PT_LOAD segment p_align=4096 not 16 KB aligned\nBUILD FAILED\n",
        )
        self.assertEqual(res.returncode, 1)
        data = json.loads(res.stdout)
        codes = {c["code"] for c in data["root_causes"]}
        self.assertIn("CMK_16KB_FLAG_MISSING", codes)
        self.assertIn("AGP_NDK_PAGE_SIZE_MISMATCH", codes)

        # Clean log with same project stays exit 0 ("clean") while retaining advisory findings
        res_clean = self.run_cli("-", "--project", str(project), stdin_text="BUILD SUCCESSFUL in 2s\n")
        self.assertEqual(res_clean.returncode, 0)
        clean_data = json.loads(res_clean.stdout)
        self.assertEqual(clean_data["status"], "clean")
        self.assertGreaterEqual(len(clean_data["project_correlation"]["findings"]), 1)

        # 2. Invalid TOML in gradle/libs.versions.toml upgrades generic failure
        bad_proj = self.tmp / "bad_toml_app"
        (bad_proj / "gradle").mkdir(parents=True)
        (bad_proj / "gradle" / "libs.versions.toml").write_text(
            '[versions]\nagp = "8.7.0"\nagp = "8.8.0"\n',
            encoding="utf-8",
        )
        res_toml = self.run_cli(
            "-", "--project", str(bad_proj),
            stdin_text="FAILURE: Build failed with an exception.\n* What went wrong:\nCould not evaluate settings.\n",
        )
        self.assertEqual(res_toml.returncode, 1)
        toml_data = json.loads(res_toml.stdout)
        self.assertEqual(toml_data["primary_cause"], "VERSION_CATALOG_ALIAS_CONFLICT")

    def test_oversized_input_and_symlink_guard_unit(self):
        import importlib.util
        spec = importlib.util.spec_from_file_location("gradle_lens_mod", SCRIPT)
        mod = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(mod)

        # Oversized file check
        small = self.tmp / "tiny.log"
        small.write_bytes(b"x" * 128)
        with self.assertRaises(mod.UnableError):
            mod._read_regular_file(small, 64, "Log input")

        # Reparse/symlink rejection helper check (works even without Windows symlink privileges)
        orig = mod._is_link_or_reparse
        try:
            mod._is_link_or_reparse = lambda p: p == small.absolute()
            with self.assertRaises(mod.UnableError):
                mod._read_regular_file(small, 1024, "Log input")
        finally:
            mod._is_link_or_reparse = orig


if __name__ == "__main__":
    unittest.main()
