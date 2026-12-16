#!/usr/bin/env python3
"""Self-contained 100% offline synthetic fixture demo for Gradle Lens.

Constructs a 4,300+ line noisy Gradle + NDK/CMake 16 KB failure log (built from
the bundled `skills/gradle-lens/fixtures/ndk_16kb_failure.log` fixture plus
realistic Gradle download/progress/UP-TO-DATE/Ninja/stacktrace boilerplate) and
a small read-only synthetic Android project in a temporary directory, then runs
the real `skills/gradle-lens/scripts/gradle_lens.py` CLI to demonstrate:

  1. 4,300+ line noisy log -> compact structured JSON brief + compression ratio
  2. Read-only `--project` pinpoint `file:line` correlation & host-path redaction
  3. Compact `--format markdown` brief ready for developers or coding agents
  4. Loop-breaker SHA-256 `error_fingerprint` detection on a repeated failure
"""

from __future__ import annotations

import json
import subprocess
import sys
import tempfile
import time
from pathlib import Path

SKILL_DIR = Path(__file__).resolve().parent.parent
SCRIPT = SKILL_DIR / "scripts" / "gradle_lens.py"
FIXTURE_NDK = SKILL_DIR / "fixtures" / "ndk_16kb_failure.log"


def _build_noisy_log(fixture_text: str, *, daemon_id: int, timestamp: str) -> str:
    lines: list[str] = [
        f"\x1b[32m{timestamp} Starting a Gradle Daemon, daemon-{daemon_id} busy\x1b[0m"
    ]
    for i in range(1200):
        lines.append(f"Downloading https://dl.google.com/dl/android/maven2/pkg/mod-{i}.pom")
        lines.append(f"Downloaded https://dl.google.com/dl/android/maven2/pkg/mod-{i}.pom (12 KB)")
    for i in range(600):
        lines.append(f"<==========---> {i % 100}% EXECUTING [1m {i % 60:02d}s]")
        lines.append(f"> Task :mod{i}:compileDebugKotlin UP-TO-DATE")
    for i in range(450):
        lines.append(f"[{i + 1}/450] Building CXX object CMakeFiles/native-lib.dir/src/unit_{i}.cpp.o")
    lines.extend(fixture_text.splitlines())
    for i in range(250):
        lines.append(f"\tat org.gradle.internal.operations.DefaultBuildOperationRunner.run(Runner.java:{i})")
    lines.append("\t... 142 more")
    return "\n".join(lines) + "\n"


def _create_synthetic_project(project_root: Path) -> None:
    (project_root / "gradle").mkdir(parents=True, exist_ok=True)
    (project_root / "app" / "src" / "main" / "cpp").mkdir(parents=True, exist_ok=True)

    (project_root / "gradle" / "libs.versions.toml").write_text(
        '[versions]\n'
        'agp = "8.4.0"\n'
        'kotlin = "2.0.21"\n',
        encoding="utf-8",
    )
    (project_root / "app" / "build.gradle.kts").write_text(
        'android {\n'
        '    compileSdk = 35\n'
        '    ndkVersion = "26.3.11579264"\n'
        '    externalNativeBuild {\n'
        '        cmake {\n'
        '            path = file("src/main/cpp/CMakeLists.txt")\n'
        '        }\n'
        '    }\n'
        '}\n',
        encoding="utf-8",
    )
    (project_root / "app" / "src" / "main" / "cpp" / "CMakeLists.txt").write_text(
        'cmake_minimum_required(VERSION 3.22.1)\n'
        'project(demo CXX)\n'
        'add_library(native-lib SHARED native-lib.cpp)\n'
        'target_link_options(native-lib PRIVATE "-Wl,-z,max-page-size=4096")\n',
        encoding="utf-8",
    )


def _run_cli(*args: str) -> tuple[subprocess.CompletedProcess[str], float]:
    t0 = time.perf_counter()
    proc = subprocess.run(
        [sys.executable, "-I", "-B", str(SCRIPT), *args],
        capture_output=True,
        text=True,
        encoding="utf-8",
        check=False,
    )
    elapsed_ms = (time.perf_counter() - t0) * 1000.0
    return proc, elapsed_ms


def main() -> int:
    fixture_text = FIXTURE_NDK.read_text(encoding="utf-8")

    with tempfile.TemporaryDirectory(prefix="gradle_lens_demo_") as tmp:
        tmp_path = Path(tmp)
        project_dir = tmp_path / "synthetic-android-app"
        _create_synthetic_project(project_dir)

        log_run1 = tmp_path / "noisy-ndk-16kb-run1.log"
        log_run2 = tmp_path / "noisy-ndk-16kb-run2.log"
        log_run1.write_text(
            _build_noisy_log(fixture_text, daemon_id=14, timestamp="2026-12-15 10:00:01"),
            encoding="utf-8",
        )
        log_run2.write_text(
            _build_noisy_log(fixture_text, daemon_id=47, timestamp="2026-12-15 10:04:19"),
            encoding="utf-8",
        )

        print("=== Gradle Lens offline demo (synthetic 4,300+ line fixture) ===\n")

        # Step 1: JSON distillation + read-only project correlation
        proc1, ms1 = _run_cli(str(log_run1), "--project", str(project_dir))
        if proc1.returncode != 1:
            print(f"Unexpected exit code from step 1: {proc1.returncode}", file=sys.stderr)
            return 1
        report1 = json.loads(proc1.stdout)
        inp = report1["input"]
        corr = report1["project_correlation"]
        fp1 = report1["error_fingerprint"]

        print(f"[1/3] gradle_lens.py noisy-ndk-16kb-run1.log --project <app>  (exit={proc1.returncode}, {ms1:.1f} ms)")
        print(
            f"      Distillation     : {inp['raw_lines']:,} lines ({inp['raw_bytes']:,} B) "
            f"-> {inp['brief_lines']} brief lines ({inp['line_compression_ratio']:.1f}x lines, "
            f"{inp['byte_compression_ratio']:.1f}x bytes)"
        )
        print(f"      Primary cause    : {report1['primary_cause']}")
        print(f"      All root causes  : {', '.join(c['code'] for c in report1['root_causes'])}")
        print(f"      Failed task      : {', '.join(report1['failed_tasks'])}")
        print(f"      Host path redact : exampledev -> <USER_HOME> (leaked={'exampledev' in proc1.stdout})")
        print(f"      Project findings : {len(corr['findings'])} pinpoint file:line hits (read-only)")
        for finding in corr["findings"]:
            print(f"        - {finding['file']}:{finding['line']} [{finding['code']}]")
        print(f"      Error fingerprint: {fp1[:24]}... (sha256)\n")

        # Step 2: Compact Markdown brief output
        proc2, ms2 = _run_cli(
            str(log_run1),
            "--project",
            str(project_dir),
            "--format",
            "markdown",
            "--max-brief-lines",
            "16",
        )
        if proc2.returncode != 1:
            print(f"Unexpected exit code from step 2: {proc2.returncode}", file=sys.stderr)
            return 1
        print(f"[2/3] gradle_lens.py ... --format markdown --max-brief-lines 16  (exit={proc2.returncode}, {ms2:.1f} ms)")
        for line in proc2.stdout.splitlines():
            print(f"      | {line}")
        print()

        # Step 3: Loop-breaker fingerprint check on retry log with new daemon/timestamp
        proc3, ms3 = _run_cli(
            str(log_run2),
            "--project",
            str(project_dir),
            "--previous-fingerprint",
            fp1,
        )
        if proc3.returncode != 1:
            print(f"Unexpected exit code from step 3: {proc3.returncode}", file=sys.stderr)
            return 1
        report3 = json.loads(proc3.stdout)
        print(
            f"[3/3] gradle_lens.py noisy-ndk-16kb-run2.log --previous-fingerprint {fp1[:12]}...  "
            f"(exit={proc3.returncode}, {ms3:.1f} ms)"
        )
        print(
            f"      Fingerprint match: {report3['error_fingerprint'] == fp1} "
            f"(loop_detected={report3['loop_detected']}, repeat={report3['loop_repeat_count']}x)"
        )
        print(f"      Escalation hint  : {report3['escalation_hint']}")
        print(
            f"\nTotal offline CLI time: {ms1 + ms2 + ms3:.1f} ms "
            "(synthetic fixture, zero network calls, zero project edits)"
        )

    return 0


if __name__ == "__main__":
    raise SystemExit(main())
