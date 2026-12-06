# PageGuard attribution and repair previews / 归因与修复建议

This additive CLI reads APK/AAB native bytes, searches explicitly supplied AARs, and generates review artifacts. Existing `check_apk.py`, Action, provenance exporter, and CMake prototype contracts are unchanged. Python 3.8+; standard library only.

```sh
python -I -B skills/apk-page-size-check/scripts/pageguard.py app.apk --aar candidate.aar --aar-manifest resolved-aars.json --output-dir /existing-parent/new-preview
python -I -B skills/apk-page-size-check/scripts/pageguard.py app.aab --aar candidate.aar --source-map sources.json --output-dir /existing-parent/another-preview
```

`--aar` is repeatable. Both evidence switches are optional. No Gradle/cache search, build, bundletool execution, patch application, input modification, or remote issue creation occurs. Output must be a new directory with an existing parent, outside the selected source project. Files are `report.json`, `report.md`, and zero or more `cmake-NNN.patch` files. Invalid input returns JSON on stdout; it may produce no output directory. Errors while writing can leave partial evidence; retry with a new path.

## JSON contract

Stdout and `report.json` have `schema_version: 1`, `tool: "pageguard"`, `status`, `page_size: 16384`, `input`, `libraries`, `supplier_actions`, `patches`, `guidance`, `references`, and `boundaries`. Invalid input always has the schema/tool/status fields and an `error`; partial fields may remain. Exit mappings are `pass=0`, `fail=1`, `invalid=2`, `not_applicable=3`.

- `input`: `path`, `kind` (`apk` or `aab`), whole-file `sha256`, and `size_bytes`.
- Every library: full archive `entry`, `abi`, actual native-byte `sha256`, `size_bytes`, `elf`, `zip`, `origin`, and `remediation`. Failing ELF checks include `load_issues` from the existing scanner. APK ZIP fields retain scanner values; AAB uses `not_checked_aab`.
- `origin`: `status` (`unknown`, `single_candidate`, `ambiguous`), `method: "direct_sha256"`, `source_kind` (`unknown`, `maven`, `uts`), and `candidates`. Matching requires the same ABI, filename **and** native-byte SHA-256. Same basename with different bytes never matches. Multiple matching AAR paths or conflicting manifest declarations stay ambiguous. A unique candidate without dependency evidence has `source_kind: "unknown"`. Search scope is only the supplied candidates; a unique match does not prove exclusive origin in the original app dependency graph.
- Every candidate: `aar`, whole-AAR `aar_sha256`, native `entry`, `sha256`, `source_kind`, and optional dependency evidence. Paths are local report details; redact them before sharing outside your team.
- `remediation`: `category` (`rebuild_owned_source`, `supplier_upgrade`, `needs_evidence`, `packaging`, `none`), `reason`, and `packaging_required`. Both ELF and ZIP failures can coexist. `supplier_actions` binds the requested rebuilt AAR to its exact archive/native hashes and contains `issue_created: false`.
- `patches`: `status: "patch_generated"`, relative `path`, `source`, `target`, `before_sha256`, `expected_after_sha256`. Read the named file for the unified diff. These are proposals, not applied or verified repairs.

## Resolved dependency manifest

The existing Gradle export format is accepted unchanged:

```json
{
  "consumer_configuration": ":app:debugRuntimeClasspath",
  "artifacts": [{"coordinate": "example:sdk:1.0", "path": "/cache/sdk-1.0.aar"}]
}
```

Paths may be absolute or manifest-relative, without parent segments. Maven coordinates are reported only from the supplied resolved manifest; filenames are never interpreted as coordinates. The candidate records the manifest SHA-256 and configuration. This validates the supplied evidence bytes, not its authenticity or association with the app's actual build. For the original checker's same-build strip-chain support, continue to use `check_apk.py --native-provenance`; the additive PageGuard entry uses direct native bytes and leaves transformed/stripped mismatches unknown.

An optional artifact record can instead be `{"uts_module": "/project/uni_modules/device", "path": "/project/uni_modules/device/utssdk/app-android/libs/sdk.aar"}`. The module must have a readable `package.json` with an `id`, and the AAR must actually be bundled under its `utssdk/app-android/libs` directory. This establishes the inspected UTS bundle location, not original vendor authorship. The candidate records the package and manifest hashes. A module claim pointing elsewhere is rejected.

## Optional CMake source map

```json
{
  "project_root": "/project",
  "libraries": [{
    "entry": "lib/arm64-v8a/libdevice.so",
    "cmake_file": "native/CMakeLists.txt",
    "target": "device",
    "cmake_sha256": "<64 lowercase hex characters from the selected CMake file>",
    "built_library": "build/libdevice.so"
  }]
}
```

The map is an explicit user declaration. The selected built library must be a regular file under `project_root`, named `lib<target>.so`, and its actual bytes must match the packaged entry. The CMake SHA must match; the existing [strict CMake prototype](cmake-16kb-patch.md) must recognize the selected literal SHARED target; every listed source must exist within the project. An unsupported file, missing source, stale hash, mismatched build bytes, or conflicting AAR/source evidence produces `needs_evidence`, without a patch. Simply finding CMake files does not establish rebuildable ownership.

A matched source record has `source.status: "matched"`, `source.method: "declared_local_build"`, hashes of CMake, native build output and source files, and a limitation explaining that compiler provenance/ownership are not authenticated. The `rebuild_owned_source` category means the declared association is supported by these local checks, not an independent source-to-binary attestation. Review and apply a patch only in a copy, then rebuild and rescan. Already configured targets produce no patch.

## Safety and verification boundaries

Inputs are read-only and never extracted. ZIP member names, duplicate members, native CRCs, unsupported compression/encryption, symlinks/reparse points, and size/count limits are checked. Limits: 512 MiB per archive, 128 MiB per member, 1 GiB declared expanded size per archive, 100,000 ZIP entries, 100 candidate AARs/manifest records, 1 MiB per JSON input, and the existing 64 KiB CMake limit. CMake/source/build input paths remain within the declared root; unsupported links and parent-segment paths are rejected.

NDK r28+ defaults to 16KB ELF alignment. For r27 and lower, [Android documents both linker flags](https://developer.android.com/guide/practices/page-sizes#compile-your-app-using-16-kb-elf-alignment): `-Wl,-z,max-page-size=16384` and `-Wl,-z,common-page-size=16384`. Flags do not repair existing precompiled `.so` bytes. A matching prebuilt library needs a supported SDK or a supplier rebuild.

ELF LOAD alignment, GNU_RELRO layout, APK ZIP alignment, AAB-to-final-APK generation, installation and 16KB runtime are separate checks. `boundaries` explicitly reports `final_apk_verified: false`, `aab_to_apk_verified: false`, `relro_verified: false`, `device_verified: false`, `inputs_modified: false`, and `issues_created: false`. An APK static pass is not device acceptance; an AAB static pass does not validate the generated/split APKs. No store acceptance or deadline claim is made.

中文：仅按实际字节匹配提供的候选 AAR；没有依赖清单时来源仍为 unknown，多个候选为 ambiguous。源码归属是带哈希检查的用户声明，不能仅凭 CMake 文件判为自研。工具只在新目录生成建议与补丁预览，不改输入工程、不自动提 issue。ELF、RELRO、最终 APK 打包、AAB 转 APK 和 16KB 设备运行须分别验收。
