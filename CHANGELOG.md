# Changelog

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

[0.16.0]: https://github.com/LeeJUNhao791/android-sdk-toolkit/compare/v0.15.1...v0.16.0
[0.15.1]: https://github.com/LeeJUNhao791/android-sdk-toolkit/compare/v0.15.0...v0.15.1
[0.15.0]: https://github.com/LeeJUNhao791/android-sdk-toolkit/compare/v0.14.0...v0.15.0
[0.14.0]: https://github.com/LeeJUNhao791/android-sdk-toolkit/compare/v0.13.0...v0.14.0
[0.13.0]: https://github.com/LeeJUNhao791/android-sdk-toolkit/compare/v0.12.0...v0.13.0
[0.12.0]: https://github.com/LeeJUNhao791/android-sdk-toolkit/compare/v0.11.0...v0.12.0
[0.11.0]: https://github.com/LeeJUNhao791/android-sdk-toolkit/compare/v0.10.0...v0.11.0
[0.10.0]: https://github.com/LeeJUNhao791/android-sdk-toolkit/compare/v0.9.0...v0.10.0
[0.9.0]: https://github.com/LeeJUNhao791/android-sdk-toolkit/releases/tag/v0.9.0
