# Official JNI callback build with Toolkit v0.15.0

This integration builds the existing Android NDK **Hello JNI Callback** app. Its
C++ code registers JNI methods, calls Java methods and runs a pthread callback.
No native business code or deliberately failing native example is added here.

Source: [`android/ndk-samples` at
`abb0d8ef36a5ee1be5cebc67025678f42970c393`](https://github.com/android/ndk-samples/tree/abb0d8ef36a5ee1be5cebc67025678f42970c393/hello-jniCallback).
The [Apache-2.0 license](https://github.com/android/ndk-samples/blob/abb0d8ef36a5ee1be5cebc67025678f42970c393/LICENSE)
and original copyright notices remain in the sparse checkout. `base`,
`build-logic`, `cmake` and `gradle` are the upstream build dependencies.

The workflow downloads the published
[`v0.15.0` source asset](https://github.com/LeeJUNhao791/android-sdk-toolkit/releases/tag/v0.15.0),
from source commit `8f011ba3032726ae6259a1e9df9b30c419d1dd0b`, and requires archive
SHA-256 `b37a66e7efc6f29bf104ed2f583e97091244ae3a8914e6bc3db2d855ec78a445`.
It executes those extracted checkers, independently of the Toolkit checkout
containing this integration recipe.

## Reproduce

Use JDK 17 and Python 3.8+. Install the sample's unchanged requirements:
Android SDK Platform 35, Build Tools 35.0.0, NDK `29.0.14206865`, CMake `4.1.0`.
Its wrapper selects Gradle 8.13 and its version catalog selects AGP 8.13.0.
Point `ANDROID_HOME` at your SDK; keep any machine-specific `local.properties`
outside version control. Additional downloads and Gradle caches can live in a
task-local directory. No device or ADB is needed for these build/static checks.

From a Toolkit checkout, with a new sibling evidence directory:

```bash
set -euo pipefail
git clone --filter=blob:none --no-checkout https://github.com/android/ndk-samples.git ndk-samples
git -C ndk-samples sparse-checkout set hello-jniCallback/app base build-logic cmake gradle
git -C ndk-samples checkout --detach abb0d8ef36a5ee1be5cebc67025678f42970c393
mkdir evidence toolkit-release
curl --fail --location --output evidence/toolkit-source.zip \
  https://github.com/LeeJUNhao791/android-sdk-toolkit/releases/download/v0.15.0/android-sdk-toolkit-v0.15.0-source.zip
echo 'b37a66e7efc6f29bf104ed2f583e97091244ae3a8914e6bc3db2d855ec78a445  evidence/toolkit-source.zip' | sha256sum --check
unzip -q evidence/toolkit-source.zip -d toolkit-release
cd ndk-samples
./gradlew --no-daemon --configure-on-demand --console=plain --stacktrace \
  -I ../toolkit-release/skills/apk-page-size-check/examples/export-debug-native-provenance.init.gradle \
  -PtoolkitProvenanceModule=:hello-jniCallback:app \
  :hello-jniCallback:app:exportNativeProvenance 2>&1 | tee ../evidence/build-default.log
cd ..
python -I -B examples/ndk-sample-adoption/check-built-sample.py \
  ndk-samples toolkit-release evidence/default --profile default \
  --apk "$(sed -n 's/^APK: //p' evidence/build-default.log)"
```

These are the Linux CI reproduction commands. On Windows the pinned convention
plugin passes a backslash-containing `CMAKE_MODULE_PATH`; an observed CMake 4.1
`try_compile` failed with `Invalid character escape '\m'` before JNI compilation.
A supplementary local Windows build uses a task-local AGP `finalizeDsl` init
to normalize only that existing argument to `/`, preserving upstream tracked
source, tool versions and ABI defaults. That is a host-adapted build, rather
than evidence of unadapted Windows support. The source-map prototype also
requires LF CMake text; a CRLF checkout reports that additional limitation.

The first build preserves all upstream ABIs, including experimental `riscv64`.
For a **separate** ARM64 deployment build, repeat the Gradle command with
`-Pandroid.injected.build.abi=arm64-v8a` and save `build-standard.log`, then run
the check script with `evidence/standard --profile standard` and that exporter's
actual `--apk` path. Keep the first evidence directory: the
second APK must not replace the default-ABI observation. This command selects
build ABIs through AGP's existing deployment property; it does not edit the
sample's convention plugins or native source. The exporter can select an APK
under `build/intermediates/apk` for deployment builds while an older APK remains
under `build/outputs/apk`. Always use the current exporter's path; the script
also requires its SHA-256 to equal the same-build provenance APK hash.

## Read the reports

The [workflow](../.github/workflows/ndk-sample-adoption.yml) runs on relevant pull
requests or manual dispatch. The integration check retains a separate APK,
resolved dependency manifest, same-build native provenance, explicit source
map, native-entry hashes, command/exit records and input hashes for each profile.
Each released checker writes its original JSON and bilingual Markdown. Stdout
JSON must equal the written report, and selected inputs, including every actual
AAR file read through the dependency manifest, must retain their hashes.
The copied APK, manifests and reports are retained separately for each profile.
Build intermediates are checked during that profile's scanner calls; a later
build can replace or remove them. Their recorded paths/hashes describe the
earlier build and do not promise those mutable paths still contain its files.

The source check explicitly selects these six files:

```text
hello-jniCallback/app/src/main/cpp/hello-jnicallback.cpp
base/src/main/cpp/logging.cpp
base/src/main/cpp/logging_splitters.h
base/src/main/cpp/include/base/errno_restorer.h
base/src/main/cpp/include/base/logging.h
base/src/main/cpp/include/base/macros.h
```

The source advisory result is `no_hints`. The project AAR result is
`no_matches`/exit **3**: this sample does not have AARs under the checker's
`app/libs/*.aar` or `uni_modules/*/utssdk/app-android/libs/*.aar` input paths.
Gradle-resolved AARs are provided separately to the final-APK check; they are not
silently copied into a new project layout.

The expected profile checks are deliberately distinct:

| Profile | Packaged ABI selection | Final-APK scanner result |
| --- | --- | --- |
| Upstream defaults | arm64-v8a, armeabi-v7a, riscv64, x86, x86_64 | `invalid`/2: v0.15.0 reports `Unsupported Android ABI.` for riscv64 |
| Explicit ARM64 deployment | arm64-v8a | `pass`/0 for the applicable static checks |

The integration fails if these observations change. Its green job means the
standard selection passed static checks and the default selection reproduced
the recorded unsupported-ABI boundary; **the default APK remains invalid/2**.
No native code is weakened to manufacture exit 1. The scanner contracts retain
`pass=0`, `fail=1`, `invalid=2`, and `not_applicable=3`; the project AAR check uses
`no_matches=3`. `no_hints` and `no_matches` do not establish safe source.

## Attribution and acceptance boundaries

The packaged `libhello-jnicallback.so` libraries are built locally by the
upstream CMake target. The integration compares packaged JNI
bytes to the same build's merged native library and retains the existing
Gradle exporter output. It does not invent a Maven coordinate for either file.
The supplied resolved AARs contain no matching native candidates, so PageGuard's
AAR `origin` remains `unknown`.

The explicit CMake map retains the original CMake hash and matching merged
library bytes. The strict patch/source-map prototype does not recognize this
sample's `include(AppLibrary)` / `add_app_library` wrapper. Its actual
`source.status` remains `insufficient`; no source-to-binary attestation,
automatic repair or patch is claimed. Source hashes and compiler/build logs are
additional local evidence rather than authenticated compiler provenance.

Build success, static ELF checks, ZIP storage/alignment, CI execution and device
execution are separate observations. Compressed native entries are reported as
`compressed`, not as direct-load ZIP alignment passes. This workflow does not
install or launch the APK, validate callback behavior, inspect GNU_RELRO, verify
AAB-generated splits, certify production readiness or validate ARM 16 KB
hardware. Actual CI runs and device results must be linked separately.

中文：保留默认实验 ABI 的真实 `invalid/2`，标准 ABI 构建单独留证；源码
`no_hints` 不表示安全，AAR `no_matches/3` 不表示通过。本地 JNI 库不虚构
Maven 来源；原 CMake 不受窄映射原型支持，维持 `insufficient`。构建、静态、
CI 与真机运行分别验收，未验证 ARM 16 KB 硬件。
