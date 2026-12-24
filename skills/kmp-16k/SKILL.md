---
name: kmp-16k
description: Offline AGP 9.0 + Kotlin Multiplatform + .aab BundleConfig.pb 16KB delivery gate. Detects AGP 9.0/KMP plugin conflicts (KM101), legacy variant API escape-hatch debt (KM102), AGP/Kotlin/NDK version incompatibilities (KM103), cinterop/CMake/Gradle 16KB linker gaps (KM201), 64-bit ELF PT_LOAD < 16KB alignment (KM202), BundleConfig.pb native compression & page_alignment via pure-stdlib protobuf wire decoding (KM301), compressed/unaligned .aab .so entries (KM302), and useLegacyPackaging = true (KM303).
license: MIT
---

# kmp-16k (AGP 9.0 + KMP + `.aab` `BundleConfig.pb` 16 KB Delivery Gate)

Pure Python 3.11+ standard-library, zero-dependency, 100% offline, strictly
read-only CLI and Agent Skill that gates Kotlin Multiplatform (KMP) + Android
Gradle Plugin 9.0 migrations and Google Play `.aab` 16 KB delivery readiness
before release:

> *"Will upgrading to AGP 9.0 break our KMP module plugins or Kotlin/NDK
> pairing? Did a cinterop `.def`, `CMakeLists.txt`, or `useLegacyPackaging = true`
> silently ship 4 KB or compressed `.so` libraries? And does the actual
> `BundleConfig.pb` inside `app-release.aab` declare uncompressed 16 KB
> (`PAGE_ALIGNMENT_16K`) native library delivery?"*

```sh
python -I -B skills/kmp-16k/scripts/kmp_16k.py /path/to/kmp-project
python -I -B skills/kmp-16k/scripts/kmp_16k.py /path/to/kmp-project --aab app-release.aab --format markdown
python -I -B skills/kmp-16k/scripts/kmp_16k.py --aab app-release.aab --format html --out /path/to/new-report-dir
python -I -B skills/kmp-16k/scripts/kmp_16k.py /path/to/kmp-project --aab app-release.aab --aar vendor.aar --format text
```

## Rules (`KM1xx` / `KM2xx` / `KM3xx`)

| Rule | Severity | Blocking | Scope & Detection |
| --- | --- | --- | --- |
| `KM101` | `high` | Yes | **AGP 9.0 + KMP plugin conflict**: Module co-applies `org.jetbrains.kotlin.multiplatform` (direct or via `libs.versions.toml` alias) with `com.android.application` or `com.android.library`. Recommends extracting the Android app entry point and migrating shared KMP modules to `com.android.kotlin.multiplatform.library`. |
| `KM102` | `medium` | Yes | **AGP 9.0 escape-hatch debt**: `gradle.properties` sets `android.enableLegacyVariantApi=true` (or `android.newDsl=false`), a temporary AGP 9.0 bridge scheduled for removal in AGP 10.0. |
| `KM103` | `high` | Yes | **Incompatible version pairing**: `libs.versions.toml` / `build.gradle(.kts)` pairs AGP `9.x` with Kotlin `< 2.1` or NDK `< 27`. |
| `KM201` | `high` | Yes | **KMP native / `cinterop` / CMake 16 KB linker gap**: KMP `cinterop` `.def` (`linkerOpts`), `CMakeLists.txt`, or `build.gradle(.kts)` native blocks omit `-Wl,-z,max-page-size=16384` (when NDK `< 28` or unpinned), hardcode 4096-byte page flags/definitions, or pin NDK `< 27`. |
| `KM202` | `high` | Yes | **64-bit ELF `PT_LOAD` alignment `< 16384`**: Pure-stdlib little-endian ELF64 parser inspects `arm64-v8a` / `x86_64` `.so` binaries in `--aab`, `--aar`, `--so-dir`, or scanned project directories and flags any `PT_LOAD` segment with `p_align < 16384`, non-power-of-two `p_align`, or `(p_offset - p_vaddr) % p_align != 0`. |
| `KM301` | `high` | Yes | **`BundleConfig.pb` native compression / 4 KB alignment**: Pure-stdlib Protobuf binary wire-format decoder parses `BundleConfig.pb` inside `--aab` and flags `uncompress_native_libraries.enabled == false` or `alignment` explicitly `PAGE_ALIGNMENT_4K` / missing `PAGE_ALIGNMENT_16K` when 64-bit `.so` files are present. |
| `KM302` | `high` | Yes | **`.aab` 64-bit `.so` ZIP compression or offset misalignment**: Flags `arm64-v8a` / `x86_64` `.so` members inside `--aab` stored with `ZIP_DEFLATED` instead of `ZIP_STORED` or whose uncompressed ZIP local data offset is not 16 KB aligned (`offset % 16384 != 0`). |
| `KM303` | `high` | Yes | **Legacy compressed `jniLibs` packaging**: Flags `packaging.jniLibs.useLegacyPackaging = true` (or `useLegacyPackaging true` inside `jniLibs { ... }`) in `build.gradle(.kts)` (without false-triggering on `dex.useLegacyPackaging`). |

## Options & Output Formats

- `project` (optional positional): Read-only KMP/Android project root directory.
- `--aab <path>`: Optional Android App Bundle (`.aab`) to inspect (`BundleConfig.pb`, ZIP storage/alignment, and 64-bit ELF64 `PT_LOAD`).
- `--aar <path>`: Optional `.aar` archive(s) to inspect for 64-bit ELF64 `PT_LOAD` (`KM202`). Repeatable.
- `--so-dir <path>`: Optional directory containing `<abi>/*.so`, `lib/<abi>/*.so`, or `jni/<abi>/*.so` to inspect for `KM202`. Repeatable.
- `--format text|json|markdown|html`: Stdout output format (default: `json`).
- `--out <new-dir>`: Create-only output path. An extensionless path creates a new directory containing `report.json`, `report.md`, and zero-script CSP-hardened `report.html`. Existing targets fail immediately with exit `2` (`E_OUTPUT_EXISTS`).

## Three-State Exit Contract

| Exit | `status` | Meaning |
| --- | --- | --- |
| `0` | `clean` | Zero blocking findings across all inspected project files, `.so` binaries, and `.aab` `BundleConfig.pb`. |
| `1` | `blocked` | One or more blocking findings (`KM101`–`KM303`) detected. |
| `2` | `unable` | Invalid arguments, missing/unreadable input, symlink/reparse point, unsafe ZIP (zip-slip, duplicate member, encryption, zip-bomb), malformed protobuf/ELF, or create-only `--out` already exists (`E_OUTPUT_EXISTS`). |

## Security & Honest Boundaries

- **Pure stdlib & offline**: Zero third-party Python dependencies (including zero `protobuf` package), zero network calls, zero Gradle/CMake execution, zero edits to input files.
- **Fail-closed guards**: Rejects `..` path traversal, symlinks/reparse points, encrypted ZIP entries, unsupported compression methods, duplicate ZIP members, oversized files/entries, zip-bombs, and bounded protobuf depth/field counts.
- **Automatic redaction**: Replaces local Windows/macOS/Linux user home prefixes with `<USER_HOME>` and credential/token patterns with `<REDACTED_SECRET>` across all text, JSON, Markdown, and HTML outputs.
- **Zero-script CSP HTML**: `report.html` enforces `Content-Security-Policy: default-src 'none'; style-src 'unsafe-inline'; script-src 'none'` with strict HTML entity escaping and zero JavaScript.
- **Static analysis only**: Passing `kmp-16k` is static configuration, ELF, and `BundleConfig.pb` delivery evidence. Runtime loading (`dlopen`, `GNU_RELRO`, Play-generated split APKs, and 16 KB Android device execution) still requires separate verification.

Run tests and offline demo from the Toolkit repository root:

```sh
python -B -m unittest discover -s skills/kmp-16k/tests -v
python -B skills/kmp-16k/examples/run_demo.py
```
