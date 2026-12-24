# Changelog

## [0.19.0] - 2026-12-24

- Add **kmp-16k** (`skills/kmp-16k/scripts/kmp_16k.py` and `skills/kmp-16k/SKILL.md`), a pure Python 3.11+ standard-library, zero-dependency, 100% offline, strictly read-only **AGP 9.0 + Kotlin Multiplatform + `.aab` `BundleConfig.pb` 16 KB Delivery Gate**.
- Implement **AGP 9.0 + KMP Plugin & Escape-Hatch Gate (`KM1xx`)**: `KM101` detects modules co-applying `org.jetbrains.kotlin.multiplatform` (direct or via `libs.versions.toml` alias) with `com.android.application` or `com.android.library` (ignoring root `apply false` declarations) and recommends migrating to `com.android.kotlin.multiplatform.library`; `KM102` flags temporary AGP 9.0 escape-hatch debt (`android.enableLegacyVariantApi=true`, `android.newDsl=false`) in `gradle.properties`; `KM103` flags incompatible version pairings (AGP `9.x` with Kotlin `< 2.1` or NDK `< 27`).
- Implement **KMP Native / `cinterop` 16 KB Linker & ELF Gate (`KM2xx`)**: `KM201` inspects KMP `cinterop` `.def` (`linkerOpts`), `CMakeLists.txt`, and `build.gradle(.kts)` native blocks for missing `-Wl,-z,max-page-size=16384`, explicit 4096-byte page overrides, or NDK `< r27` pinning; `KM202` runs a zero-dependency little-endian ELF64 parser across `arm64-v8a` / `x86_64` `.so` files in scanned project directories, `--aar`, `--so-dir`, or `--aab` to flag `PT_LOAD` `p_align < 16384` or offset/vaddr congruence violations.
- Implement **`.aab` `BundleConfig.pb` & `jniLibs` Packaging Gate (`KM3xx`)** with a pure-stdlib **Protobuf binary wire-format decoder** (varint, fixed32/64, length-delimited submessage merging, unknown-field resilience, strict bounds): `KM301` flags `BundleConfig.pb` when `uncompress_native_libraries.enabled == false` or `alignment` is `PAGE_ALIGNMENT_4K` / missing `PAGE_ALIGNMENT_16K` with 64-bit `.so` present; `KM302` flags 64-bit `.so` members inside `.aab` stored `ZIP_DEFLATED` or at non-16 KB ZIP offsets; `KM303` flags `packaging.jniLibs.useLegacyPackaging = true` in `build.gradle(.kts)` (without false-triggering on `dex.useLegacyPackaging`).
- Enforce three-state exit codes (`0` `clean`, `1` `blocked`, `2` `unable` / `E_OUTPUT_EXISTS`), `--format text|json|markdown|html`, create-only `--out <new-dir>` writing `report.json`, `report.md`, and zero-script CSP-hardened `report.html`, fail-closed ZIP/symlink guards, and automatic `<USER_HOME>` + `<REDACTED_SECRET>` redaction.
- Include deterministic pure-Python synthetic KMP + protobuf `BundleConfig.pb` + ELF64 `.aab` fixture builder (`skills/kmp-16k/examples/build_fixtures.py`), offline before/after demo (`skills/kmp-16k/examples/run_demo.py`), captured transcript (`docs/assets/kmp-16k-demo-transcript.txt`), and 15-second terminal GIF (`docs/assets/kmp-16k-demo.gif`) with zero committed binary fixtures. Existing checker and Action contracts remain unchanged.

## [0.18.0] - 2026-12-21

- Add **so-clash** (`skills/so-clash/scripts/so_clash.py` and `skills/so-clash/SKILL.md`), a pure Python 3.11+ standard-library, 100% offline, strictly read-only **Native `.so` Clash & Link-Risk Analyzer** for `.aar`, `.apk`, `.aab` archives and native library directories (`lib/<abi>/*.so` / `jni/<abi>/*.so`).
- Implement a zero-dependency little-endian ELF64/ELF32 parser extracting `e_machine`/ABI, `PT_DYNAMIC` (`DT_NEEDED`, `DT_SONAME`), `.dynstr`, and `.dynsym` exported/undefined symbols (with stripped-ELF fallback via `DT_HASH` and `DT_GNU_HASH`), plus per-library SHA-256 hashes.
- Add deterministic native packaging and dynamic-linking rules: `SC101` (duplicate `.so` content/ABI drift with exported symbol and `DT_SONAME` diffs, explicitly warning against blind `pickFirsts`), `SC102` (identical-SHA-256 duplicate `.so` with provably safe `packaging.jniLibs.pickFirsts` Kotlin DSL snippet), `SC201` (C++ STL runtime mixing heuristic detecting `libc++_shared.so` alongside statically embedded STL symbols or legacy shared runtimes), `SC202` (missing `DT_NEEDED` native library outside the Android NDK/system public allowlist or `--allow-needed`), and `SC203` (cross-library duplicate non-weak global `STT_FUNC`/`STT_OBJECT` symbol collisions excluding per-library boilerplate such as `JNI_OnLoad`).
- Enforce fail-closed ZIP guards (zip-slip, duplicate archive entries, encrypted members, unsupported compression, symlinks/reparse points, oversized entries, and high-compression zip-bombs), automatic host-path redaction (`<USER_HOME>`), create-only `--out`, UTF-8 stdout/stderr across Windows locales, and the three-state exit contract (`0` `clean`, `1` `clash`, `2` `unable`).
- Include a deterministic pure-Python synthetic ELF/AAR fixture builder (`skills/so-clash/examples/build_fixtures.py`), offline before/after demo (`skills/so-clash/examples/run_demo.py`), captured transcript (`docs/assets/so-clash-demo-transcript.txt`), and 15-second demo GIF (`docs/assets/so-clash-demo.gif`) with zero committed binary fixtures. Existing checker and Action contracts remain unchanged.

## [0.17.0] - 2026-12-16

- Add **Ghost-16K** (`skills/ghost-16k/scripts/ghost_16k.py` and `skills/ghost-16k/SKILL.md`), a pure Python 3.11+ standard-library, 100% offline, strictly read-only **16 KB Ghost-Dependency Attributor** that inspects `.apk`/`.aab` archives (or `check_apk.py` `--page-size-report` JSON) for 64-bit native libraries failing 16 KB ELF `PT_LOAD` or uncompressed APK ZIP alignment.
- Scan read-only `--gradle-cache` (`modules-2/files-2.1/.../*.aar`) and/or flat `--aar-dir` directories to attribute each failing `.so` to its owning Maven `group:artifact:version` with explicit `match_confidence` (`exact_sha256`, `filename_abi_fallback`, `unmatched`), reconstruct full transitive dependency chains from `./gradlew :app:dependencies` (including `->` version resolution and `(*)` omitted subtrees) or `gradle.lockfile`, and correlate root dependencies to exact `file:line` declarations in `gradle/libs.versions.toml` and `build.gradle(.kts)`.
- Add **Local Cache Upgrade Radar** to detect when a higher version of an offending `group:artifact` already exists in local caches with all 64-bit `.so` entries passing 16 KB alignment (`upgrade_verified_in_local_cache`), or emit a targeted `check_vendor_release_or_exclude` Gradle snippet.
- Enforce the three-state exit contract (`0` aligned, `1` unaligned, `2` unable), built-in host-path redaction (`<USER_HOME>`), symlink/reparse-point rejection, create-only `--out` file/directory guards, and include a self-contained dynamic-fixture offline demo (`skills/ghost-16k/examples/run_demo.py`), transcript, and 15-second terminal demo GIF (`docs/assets/ghost-16k-demo.gif`) with zero committed binary fixtures. Existing checker and Action contracts remain unchanged.

## [0.16.0] - 2026-12-15

- Add **Gradle Lens** (`skills/gradle-lens/scripts/gradle_lens.py` and `skills/gradle-lens/SKILL.md`), a pure Python 3.11+ standard-library, 100% offline deterministic log distiller that compresses noisy 4,000+ line Gradle, CMake/Ninja, Clang/`ld.lld`, Kotlin/KSP, and `adb logcat` failure logs into a ~25-line structured JSON/Markdown brief.
- Classify concrete Android build and native runtime root causes (`ELF_16KB_ALIGNMENT_ERROR`, `CMK_16KB_FLAG_MISSING`, `AGP_NDK_PAGE_SIZE_MISMATCH`, `ANDROID_RUNTIME_SO_LOAD_FAILURE`, `KOTLIN_KSP_ABI_SKEW`, `AGP_JDK_INCOMPATIBLE`, `VERSION_CATALOG_ALIAS_CONFLICT`, `GRADLE_DEPENDENCY_RESOLUTION`, `NDK_LINKER_UNDEFINED_SYMBOL`, `CMAKE_NINJA_COMPILE_ERROR`, and `GRADLE_UNKNOWN_FAILURE`).
- Add optional read-only `--project` correlation (`libs.versions.toml`, `gradle.properties`, `build.gradle(.kts)`, `CMakeLists.txt`) with pinpoint `file:line` evidence and minimal repair suggestions, normalized SHA-256 loop-breaker error fingerprinting (`--previous-fingerprint` / `--history`), built-in host-path redaction (`<USER_HOME>`), symlink/reparse-point and create-only `--out` guards, and a three-state exit contract (`0` clean, `1` failed, `2` unable). Static log and config analysis only; Gradle is never executed and project files are never modified. Existing checker and Action contracts remain unchanged.

## [0.15.1] - 2026-12-13

- Add a pinned official JNI callback adoption CI recipe (`ndk-sample-adoption.yml`), retain the explicit source-map input hash, bind JNI checks to same-build exported APK and AAR artifacts, and document the observed Windows CMake path limitation. Existing checker and Action contracts remain unchanged. [#29](https://github.com/LeeJUNhao791/android-sdk-toolkit/pull/29)

## [0.15.0] - 2026-12-08

- Extend the existing optional source advisories with page-context 12-bit shifts and fixed 4 KB operands in selected mmap/mmap64, mprotect, munmap, madvise and msync page-alignment arguments. Common multiline calls and casts are supported; ordinary lengths, buffers, protocol shifts, comments and quoted strings remain counterexamples. Existing AAR results, exit codes and source report fields are unchanged; hints remain lexical review evidence, not runtime proof or automatic repairs.

## [0.14.0] - 2026-12-07

- Add an independent read-only PageGuard APK/AAB attribution and repair-preview CLI, reusing the ELF/ZIP scanner and strict CMake patch prototype. Native and AAR hashes, supplied Maven/UTS evidence, ambiguous/unknown results and declared local build mappings remain explicit. Existing checker/Action contracts are unchanged.
- Document current PageGuard commands, report states, evidence-based remediation cases and input/runtime limits in the Chinese README; identify the release in both READMEs.

## [0.13.0] - 2026-12-01

- Add optional, explicitly selected C/C++ page-size advisories (`source_hints.py`, CLI `--source-file`, JSON `source_advisories`) with file hashes and line/rule evidence, and document both English and Simplified Chinese advisory boundaries. Hints do not change AAR results; invalid source input returns `invalid`. No patching or runtime proof is provided. [#20](https://github.com/LeeJUNhao791/android-sdk-toolkit/pull/20) [#22](https://github.com/LeeJUNhao791/android-sdk-toolkit/pull/22)
- Link the bilingual paired PageGuard source preview with pinned MCP setup and source/hash manifests; scanner and source advisory behavior is unchanged. [#21](https://github.com/LeeJUNhao791/android-sdk-toolkit/pull/21)
- Add the review-only CMake 16 KB patch prototype (`generate_cmake_16kb_patch.py`) to emit an auditable `repair.patch` and `report.json` for a single explicit 4 KB `target_link_options` override in a whitelisted `CMakeLists.txt`, without modifying the selected project, applying patches, or changing existing AAR/source checker behavior. [#23](https://github.com/LeeJUNhao791/android-sdk-toolkit/pull/23)

## [0.12.0] - 2026-11-27

- Add a bounded Android/UTS project AAR inspection with relative paths, SHA-256, opt-in ABI expectations, ELF LOAD alignment, explicit no-match results and optional bilingual supplier drafts. Inputs remain read-only; no Gradle or cache scan is performed. [#18](https://github.com/LeeJUNhao791/android-sdk-toolkit/pull/18)

## [0.11.0] - 2026-11-27

- Extend the same-build native provenance Gradle exporter to select an Android application module and exact Debug/Release or product-flavor variant. Keep the default `:app` Debug command and JSON schemas compatible; isolate other variants' reports and reject multiple APK outputs. [#16](https://github.com/LeeJUNhao791/android-sdk-toolkit/pull/16)

## [0.10.0] - 2026-11-26

- Add `check_apk.py --output-dir` to save scanner JSON and an English/Simplified Chinese Markdown draft together in a new directory. Successful evidence writes preserve JSON on stdout and scanner exit codes `0`/`1`/`2`/`3`. Existing output paths are refused without overwriting them; evidence generation errors return `2`. [#14](https://github.com/LeeJUNhao791/android-sdk-toolkit/pull/14)
- Update both READMEs with bilingual report commands and current published Action usage. [#13](https://github.com/LeeJUNhao791/android-sdk-toolkit/pull/13)

- Show an actual MediaPipe scan and generated report on both homepages, with input hashes and reproduction instructions.

These are static APK alignment reports. They do not establish Google Play acceptance or Android device runtime behavior.

## [0.9.0] - 2026-11-25

- Add bilingual Markdown drafts from APK checker JSON, including available AAR candidates and SHA-256 evidence. [#12](https://github.com/LeeJUNhao791/android-sdk-toolkit/pull/12)
- Document ELF and ZIP alignment troubleshooting in English and Simplified Chinese. [#11](https://github.com/LeeJUNhao791/android-sdk-toolkit/pull/11)
- Verify the published Action and add project entry points and contribution guidance. [#10](https://github.com/LeeJUNhao791/android-sdk-toolkit/pull/10)

See [GitHub Releases](https://github.com/LeeJUNhao791/android-sdk-toolkit/releases) for earlier versions.

[0.19.0]: https://github.com/LeeJUNhao791/android-sdk-toolkit/compare/v0.18.0...v0.19.0
[0.18.0]: https://github.com/LeeJUNhao791/android-sdk-toolkit/compare/v0.17.0...v0.18.0
[0.17.0]: https://github.com/LeeJUNhao791/android-sdk-toolkit/compare/v0.16.0...v0.17.0
[0.16.0]: https://github.com/LeeJUNhao791/android-sdk-toolkit/compare/v0.15.1...v0.16.0
[0.15.1]: https://github.com/LeeJUNhao791/android-sdk-toolkit/compare/v0.15.0...v0.15.1
[0.15.0]: https://github.com/LeeJUNhao791/android-sdk-toolkit/compare/v0.14.0...v0.15.0
[0.14.0]: https://github.com/LeeJUNhao791/android-sdk-toolkit/compare/v0.13.0...v0.14.0
[0.13.0]: https://github.com/LeeJUNhao791/android-sdk-toolkit/compare/v0.12.0...v0.13.0
[0.12.0]: https://github.com/LeeJUNhao791/android-sdk-toolkit/compare/v0.11.0...v0.12.0
[0.11.0]: https://github.com/LeeJUNhao791/android-sdk-toolkit/compare/v0.10.0...v0.11.0
[0.10.0]: https://github.com/LeeJUNhao791/android-sdk-toolkit/compare/v0.9.0...v0.10.0
[0.9.0]: https://github.com/LeeJUNhao791/android-sdk-toolkit/releases/tag/v0.9.0
