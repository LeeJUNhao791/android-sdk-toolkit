# Security Policy

## Supported Versions

| Version | Supported |
| --- | --- |
| `0.16.x` | Yes |
| `< 0.16.0` | No |

## Scope Boundaries

`android-sdk-toolkit` provides offline Python 3.8+ (Python 3.11+ for `gradle-lens`) CLI tools, Agent Skills, a GitHub Action, and optional Gradle init scripts that statically inspect untrusted APK, AAB, and AAR archives, ELF32/ELF64 headers, build/logcat text files, JSON manifests/provenance sidecars, and explicitly selected C/C++, CMake, or Gradle configuration files.

- **Static & offline scope**: Core inspection commands (`check_aar.py`, `check_apk.py`, `check_project.py`, `jni_doctor.py`, `pageguard.py`, `gradle_lens.py`) are read-only on inputs, do not execute untrusted native `.so` code, do not execute Gradle, do not install APKs, and never auto-apply generated patches. `gradle_lens.py` additionally redacts local host user-home paths (`<USER_HOME>`) from distilled output and enforces create-only `--out` targets.
- **Caller-invoked Gradle workflows**: Optional Gradle examples (`publish_sdk.py`, provenance init scripts, and sample builds) execute Gradle in the caller's environment and should only be run on trusted projects.

## Reporting a Vulnerability

If you discover a security issue (for example, unbounded memory allocation or crashes on crafted ZIP/APK/AAB/AAR/ELF inputs, path traversal or symlink bypass in `--output-dir`/`--source-file`/`--aar-manifest`/`--source-map`, unintended file overwrites, or command/workflow injection in the GitHub Action), please report it privately via GitHub Security Advisories on `LeeJUNhao791/android-sdk-toolkit` rather than opening a public issue.

**Do not attach** private signing keystores, proprietary vendor AARs or APKs, credentials, or unredacted local host paths.

Please include:
- A minimal synthetic reproduction case (or malformed header/manifest snippet).
- The Python version, OS (or GitHub Action ref), and exact command-line flags used.
- Observed behavior vs. expected behavior.
