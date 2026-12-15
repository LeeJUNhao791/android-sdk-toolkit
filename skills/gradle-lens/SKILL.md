---
name: gradle-lens
description: Deterministically distill noisy Gradle, CMake/Ninja, Clang/ld.lld, Kotlin/KSP, and Android logcat failures into a compact ~25-line structured brief with root-cause codes, read-only project file:line correlation, loop-breaker error fingerprints, and automatic host-path redaction.
license: MIT
---

# Gradle Lens

Offline, pure Python 3.11+ standard-library CLI and Agent Skill that compresses
multi-thousand-line Android build and runtime failure logs into a deterministic
`~25`-line structured brief for developers and coding agents.

```sh
python -I -B scripts/gradle_lens.py build.log
python -I -B scripts/gradle_lens.py build.log --project /path/to/android-project
cat build.log | python -I -B scripts/gradle_lens.py - --format markdown
python -I -B scripts/gradle_lens.py build.log --previous-fingerprint <sha256> --out /path/to/new-brief.json
```

## Capabilities

1. **Deterministic Log Distillation**: Strips ANSI escape codes, carriage-return
   progress bars, Gradle download/daemon/cache boilerplate, non-failing Ninja
   compile progress lines, noisy `adb logcat` chatter, and repeated Gradle/JDK
   stack frames.
2. **Root-Cause Classification**: Classifies concrete Android build and native
   runtime failure codes:
   - `ELF_16KB_ALIGNMENT_ERROR` — ELF `PT_LOAD` (`p_align < 16384`) or APK 16 KB ZIP alignment failure
   - `CMK_16KB_FLAG_MISSING` — missing `-DANDROID_SUPPORT_FLEXIBLE_PAGE_SIZES=ON` / `-Wl,-z,max-page-size=16384` or explicit `max-page-size=4096` override
   - `AGP_NDK_PAGE_SIZE_MISMATCH` — AGP `< 8.5.1` or NDK `< r28` page-size mismatch
   - `ANDROID_RUNTIME_SO_LOAD_FAILURE` — `adb logcat` `UnsatisfiedLinkError` / `dlopen failed` (including 16 KB LOAD alignment failures)
   - `KOTLIN_KSP_ABI_SKEW` — Kotlin/KSP compiler ABI or metadata binary version skew
   - `AGP_JDK_INCOMPATIBLE` — Gradle JVM / AGP JDK requirement or Java/Kotlin `jvmTarget` mismatch
   - `VERSION_CATALOG_ALIAS_CONFLICT` — `gradle/libs.versions.toml` TOML syntax, duplicate alias, or missing `version.ref` error
   - `GRADLE_DEPENDENCY_RESOLUTION` — unresolved artifact, repository fetch failure, or duplicate class conflict
   - `NDK_LINKER_UNDEFINED_SYMBOL` — `ld.lld` / `clang++` undefined/duplicate symbol or missing `-l` library
   - `CMAKE_NINJA_COMPILE_ERROR` — CMake configuration or Ninja/Clang C/C++ compile error
   - `GRADLE_UNKNOWN_FAILURE` — fallback with top deduplicated error lines
3. **Read-Only Project Correlation (`--project <dir>`)**: Safely inspects
   `gradle/libs.versions.toml`, `gradle.properties`, `settings.gradle(.kts)`,
   `build.gradle(.kts)`, direct `<module>/build.gradle(.kts)`, and
   `CMakeLists.txt` without following symlinks or mutating any files. Produces
   pinpoint `file` + `line` evidence and minimal repair suggestions.
4. **Loop-Breaker Error Fingerprint**: Computes a SHA-256 `error_fingerprint`
   normalized across timestamps, PIDs, temporary directories, Gradle daemon/worker
   IDs, and transform cache hashes. Supply `--previous-fingerprint <hash>` or
   `--history <file>` to detect retry loops (`loop_detected: true`) and emit a
   concrete `escalation_hint`.
5. **Host-Path Redaction**: Replaces local Windows (`C:\Users\*`), macOS
   (`/Users/*`), and Linux (`/home/*`) home prefixes with `<USER_HOME>` across
   all JSON, Markdown, and error outputs.

## Three-State Exit Contract

| Exit | `status` | Meaning |
| --- | --- | --- |
| `0` | `clean` | Log parsed cleanly with no build or runtime failure detected |
| `1` | `failed` | One or more actionable build or runtime failures distilled |
| `2` | `unable` | Invalid arguments, missing/symlink/oversized input, invalid fingerprint/history, or create-only `--out` target already exists |

## Honest Boundaries

- **Static log and config analysis only**: `gradle-lens` never invokes Gradle,
  CMake, `adb`, or any network command, and never modifies project files.
- **Create-only output**: `--out` refuses to overwrite existing files and must
  resolve outside `--project`.
- **Size and symlink limits**: Rejects symlinks/reparse points and parent `..`
  segments; caps log input at 16 MiB and inspected config/history files at 1 MiB.
- **Verification remains separate**: Repair snippets are static guidance. Re-run
  your build and validate final APK/AAB binaries with `check_apk.py`,
  `pageguard.py`, and real 16 KB device testing.

Run tests from the Toolkit repository root:

```sh
python -B -m unittest discover -s skills/gradle-lens/tests -v
```
