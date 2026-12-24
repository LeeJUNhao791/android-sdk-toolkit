# Android SDK Toolkit

与 Android MCP Inspector 配套的源码预览包、固定 MCP 依赖及无需 Android SDK 的中英文准备方法见 [PageGuard 便携源码预览包](https://github.com/LeeJUNhao791/android-mcp-inspector/blob/main/docs/portable-preview.zh-CN.md)。ZIP 记录两个仓库的精确提交和逐文件 SHA-256，与正式发布分开。请保留受信任的 Toolkit 目录及其同级 Skills。静态 AAR/源码结果不证明最终 APK 打包或 16 KB 设备运行行为。

[English](README.md)

[![main 分支 SDK Toolkit CI](https://github.com/LeeJUNhao791/android-sdk-toolkit/actions/workflows/ci.yml/badge.svg?branch=main)](https://github.com/LeeJUNhao791/android-sdk-toolkit/actions/workflows/ci.yml)
[![最新版本](https://img.shields.io/github/v/release/LeeJUNhao791/android-sdk-toolkit)](https://github.com/LeeJUNhao791/android-sdk-toolkit/releases/latest)
[![MIT 许可证](https://img.shields.io/badge/license-MIT-blue.svg)](LICENSE)

用于交付和集成 Android SDK 的命令行工具。可以压缩 Gradle/NDK/KSP/logcat 失败日志、检查 APK 的 16 KB 对齐、从已解析的 AAR 中追溯出问题的原生库、验证 AAR 交付约定、诊断 JNI 加载问题，以及在本地验证 SDK 发布交付。所有脚本均可直接作为 [Agent Skills](skills) 使用。

**v0.19.0** 新增 **[kmp-16k（AGP 9.0 + KMP + `.aab` `BundleConfig.pb` 16 KB 交付门禁）](skills/kmp-16k/SKILL.md)**（`skills/kmp-16k/scripts/kmp_16k.py`），使用纯 Python 3.11+ 标准库、零第三方依赖、100% 离线只读检查 KMP/Android 工程与 `.aab`，检测 AGP 9.0 与 KMP 插件冲突（`KM101`）、`android.enableLegacyVariantApi=true` 临时逃生债（`KM102`）、AGP 9.x / Kotlin / NDK 不兼容版本组合（`KM103`）、`cinterop` / CMake / Gradle 16 KB 链接参数缺失（`KM201`）、64 位 ELF `PT_LOAD < 16384`（`KM202`），内置纯标准库二进制 Protobuf 解析器校验 `BundleConfig.pb`（`KM301`）、`.aab` 内压缩或未对齐的 `.so`（`KM302`）以及 `packaging.jniLibs.useLegacyPackaging = true`（`KM303`），延续 **v0.18.0** [so-clash](skills/so-clash/SKILL.md)、**v0.17.0** [Ghost-16K](skills/ghost-16k/SKILL.md)、**v0.16.0** [Gradle Lens](skills/gradle-lens/SKILL.md) 与 **v0.15.0** 可选 [C/C++ 源码提示](skills/android-project-check/SKILL.md#optional-source-advisory-hints-next-source-revision)。原有检查器和 Action 约定保持不变。

![MediaPipe APK 实际静态检查：8 项 ELF、16 项 ZIP 检查通过，并生成 JSON 与双语 Markdown](docs/assets/toolkit-demo.png)

2026-11-26 对真实 MediaPipe 调试 APK 执行后，将实际输出制作成静态可视化。安装和 JNI 运行需单独验证。[复现命令与输入哈希](docs/assets/demo.md)。

## kmp-16k：AGP 9.0 + Kotlin Multiplatform + `.aab` `BundleConfig.pb` 16 KB 交付门禁

自 `v0.19.0` 起包含。纯 Python 3.11+ 标准库、零第三方依赖（无需安装 `protobuf`）、100% 离线只读的 CLI 与 Agent Skill，内置 **Protobuf 二进制线格式解析器**（解析 `.aab` 内的 `BundleConfig.pb`）与小端 **ELF64 解析器**，一次性拦截 AGP 9.0 升级冲突、KMP 原生 16 KB 链接疏漏与 App Bundle 打包回退。

![kmp-16k 15 秒离线演示：前后对比检出 KM101-KM303（含 AGP 9.0 KMP 插件冲突、cinterop 链接参数、ELF64 p_align=4096 与 BundleConfig.pb PAGE_ALIGNMENT_4K），修复后验证 PAGE_ALIGNMENT_16K 与 16 KB 对齐 ZIP_STORED 通过](docs/assets/kmp-16k-demo.gif)

离线终端可视化由真实 `skills/kmp-16k/scripts/kmp_16k.py` 对临时目录中动态合成的 AGP 9.0 + KMP 工程和 `.aab`（内含真实二进制 protobuf `BundleConfig.pb` 与合成 ELF64 `arm64-v8a` `.so`）执行渲染生成（仓库零二进制提交、零网络访问、不执行 Gradle 或原生代码）。可查看[完整离线采集输出](docs/assets/kmp-16k-demo-transcript.txt)，或本地运行 `python -B skills/kmp-16k/examples/run_demo.py` 复现。

```sh
python -B skills/kmp-16k/examples/run_demo.py
python -B skills/kmp-16k/examples/build_fixtures.py build/kmp-16k-fixtures
python -I -B skills/kmp-16k/scripts/kmp_16k.py /path/to/kmp-project --aab app-release.aab --format markdown
python -I -B skills/kmp-16k/scripts/kmp_16k.py --aab app-release.aab --format html --out /path/to/new-report-dir
```

- **`KM101`（high，阻塞）**：检测同一模块混用 `org.jetbrains.kotlin.multiplatform`（含 `libs.versions.toml` 别名解析）与 `com.android.application` / `com.android.library`（自动忽略根工程 `apply false`），建议拆分 Android 应用入口并迁移至 `com.android.kotlin.multiplatform.library`。
- **`KM102`（medium，阻塞）**：检测 `gradle.properties` 中的 AGP 9.0 临时逃生开关债（`android.enableLegacyVariantApi=true`、`android.newDsl=false`）。
- **`KM103`（high，阻塞）**：检测 `libs.versions.toml` / `build.gradle(.kts)` 中的不兼容版本组合（如 AGP `9.x` 搭配 Kotlin `< 2.1` 或 NDK `< 27`）。
- **`KM201`（high，阻塞）**：检查 KMP `cinterop` `.def`（`linkerOpts`）、`CMakeLists.txt` 及 `build.gradle(.kts)` 原生配置块是否缺失 `-Wl,-z,max-page-size=16384`、硬编码 4096 页大小假设或固定 NDK `< r27`。
- **`KM202`（high，阻塞）**：纯标准库 ELF64 解析器扫描工程目录、`--aar`、`--so-dir` 或 `--aab` 中的 64 位 `arm64-v8a` / `x86_64` `.so`，拦截 `PT_LOAD` `p_align < 16384` 或偏移/虚拟地址不同余问题。
- **`KM301`（high，阻塞）**：纯标准库 Protobuf 线格式解析器读取 `--aab` 内的 `BundleConfig.pb`，拦截 `uncompress_native_libraries.enabled == false`，或在包含 64 位 `.so` 时 `alignment` 显式为 `PAGE_ALIGNMENT_4K` / 缺失 `PAGE_ALIGNMENT_16K`。
- **`KM302`（high，阻塞）**：拦截 `--aab` 内以 `ZIP_DEFLATED` 压缩存储或未按 16 KB 边界对齐（`offset % 16384 != 0`）的 64 位 `.so` 条目。
- **`KM303`（high，阻塞）**：拦截 `build.gradle(.kts)` 中的 `packaging.jniLibs.useLegacyPackaging = true`（不误报 `dex.useLegacyPackaging`）。
- **安全边界、报告与三态退出约定**：支持 `--format text|json|markdown|html`，仅新建模式 `--out <new-dir>` 输出 `report.json`、`report.md` 与零脚本严格 CSP 加固 `report.html`（目标已存在时返回退出码 `2` 与 `E_OUTPUT_EXISTS`）；内置 fail-closed ZIP/符号链接防护及 `<USER_HOME>`、`<REDACTED_SECRET>` 自动脱敏。退出码 `0` = `clean`、`1` = `blocked`、`2` = `unable`。仅静态分析，仍需在 16 KB Android 设备上验证最终分发 APK 的运行时加载。详见 [`skills/kmp-16k/SKILL.md`](skills/kmp-16k/SKILL.md)。

运行 kmp-16k 单元测试：`python -B -m unittest discover -s skills/kmp-16k/tests -v`。

## so-clash：原生 `.so` 冲突、安全 `pickFirsts`、STL 混用与缺失 `DT_NEEDED` 检查

自 `v0.18.0` 起包含。纯 Python 3.11+ 标准库、100% 离线只读的 CLI 与 Agent Skill，内置零依赖小端 ELF64/ELF32 解析器（支持无节头 stripped ELF 的 `PT_DYNAMIC` + `DT_HASH` / `DT_GNU_HASH` 回退），可检查 `.aar`、`.apk`、`.aab` 及 `lib/<abi>/*.so` / `jni/<abi>/*.so` 目录。

![so-clash 15 秒离线演示：前后对比检出不匹配的 libc++_shared.so（SC101）和缺失的 DT_NEEDED libhelper.so（SC202），修复后验证可安全使用 pickFirsts（SC102）](docs/assets/so-clash-demo.gif)

离线终端可视化由真实 `skills/so-clash/scripts/so_clash.py` 对临时目录中动态生成的微型合成 ELF64 `arm64-v8a` `.so`/`.aar` 执行渲染生成（零二进制提交、零网络访问、不执行原生代码）。可查看[完整离线采集输出](docs/assets/so-clash-demo-transcript.txt)，或本地运行 `python -B skills/so-clash/examples/run_demo.py` 复现。

```sh
python -B skills/so-clash/examples/run_demo.py
python -B skills/so-clash/examples/build_fixtures.py build/so-clash-fixtures
python -I -B skills/so-clash/scripts/so_clash.py sdk-a.aar sdk-b.aar
python -I -B skills/so-clash/scripts/so_clash.py app-release.apk --abi arm64-v8a --format markdown
```

- **`SC101`（high，阻塞）**：同 ABI 同名 `.so` 出现**不同** SHA-256，输出导出符号差异（`missing_from_a`、`missing_from_b`）、`DT_SONAME` 与 `DT_NEEDED` 差异，并明确警告**不要盲目添加 `pickFirsts`**。
- **`SC102`（info，非阻塞）**：同 ABI 同名 `.so` 在所有输入中 SHA-256 **完全一致**，输出可证明安全的 `packaging.jniLibs.pickFirsts` Kotlin DSL 片段。
- **`SC201`（high，阻塞，静态 ELF 启发式）**：同一 ABI 同时出现 `libc++_shared.so` 与未声明 `DT_NEEDED: libc++_shared.so` 却导出 libc++/STL 符号的 `.so`（或与 `libgnustl_shared.so` 等旧版共享运行时共存）。使用 `-Wl,--exclude-libs,ALL` 隐藏符号的静态 STL 库可能不出现在 `.dynsym` 中，未报 `SC201` 不代表一定只有单一 C++ 运行时。
- **`SC202`（high，阻塞）**：`DT_NEEDED` 依赖库既未随目标 ABI 打包，也不在 Android NDK/系统公开白名单（或 `--allow-needed`）中，存在运行时 `UnsatisfiedLinkError` 风险。
- **`SC203`（high，阻塞）**：同一 ABI 下两个**不同**库名导出相同的非弱全局（`STB_GLOBAL`）`STT_FUNC`/`STT_OBJECT` 默认可见符号（已排除 `JNI_OnLoad`、`JNI_OnUnload`、`_init`、`_fini`、`_end` 等常规符号）。
- **安全边界与三态退出约定**：fail-closed ZIP 校验（拦截 zip-slip、重复成员、加密条目、不支持压缩、符号链接/重解析点、超大条目与 zip-bomb），宿主路径自动脱敏（`<USER_HOME>`），仅新建模式 `--out`，Windows 下强制 UTF-8 标准输出/错误。退出码 `0` = `clean`、`1` = `clash`、`2` = `unable`。仅静态分析，动态链接仍需在目标 Android 设备验证。详见 [`skills/so-clash/SKILL.md`](skills/so-clash/SKILL.md)。

运行 so-clash 单元测试：`python -B -m unittest discover -s skills/so-clash/tests -v`。

## Ghost-16K：16 KB 未对齐 `.so` 幽灵依赖归因与本地缓存升级雷达

自 `v0.17.0` 起包含。使用纯 Python 3.11+ 标准库、100% 离线只读运行的 CLI 与 Agent Skill，一次性回答 Android 15+ 16 KB 适配最棘手的问题：哪个第三方传递 Maven 依赖把 4 KB `.so` 带进了最终 APK/AAB、工程中哪一行声明引入了它、以及本地 Gradle 缓存里是否已经存在可直接升级的 16 KB 合规版本。

![Ghost-16K 15 秒离线演示：扫描合成 AAB 将 2 个 4 KB 未对齐 .so 精确归因到 3 跳传递依赖链、工程 file:line 声明，并在本地 Gradle 缓存中发现已验证的 16 KB 升级版本](docs/assets/ghost-16k-demo.gif)

离线终端可视化由真实 `skills/ghost-16k/scripts/ghost_16k.py` 对临时目录中动态合成的 ELF64 4 KB/16 KB `.so`、`.aar` 与 `.aab` 实际执行渲染生成（仓库零二进制提交、不运行 Gradle、无网络访问、不修改任何工程文件）。可查看[完整离线采集输出](docs/assets/ghost-16k-demo-transcript.txt)，或本地运行 `python -B skills/ghost-16k/examples/run_demo.py` 复现。

```sh
python -B skills/ghost-16k/examples/run_demo.py
python -I -B skills/ghost-16k/scripts/ghost_16k.py app-release.aab \
  --deps deps.txt --gradle-cache ~/.gradle/caches --project /path/to/android-project
python -I -B skills/ghost-16k/scripts/ghost_16k.py \
  --page-size-report apk-report.json --deps gradle.lockfile --aar-dir /path/to/aars \
  --format markdown --out /path/to/new-report-dir
```

- **纯标准库 ELF64 与 ZIP 对齐检查**：直接解析 `.apk`（`lib/<abi>/*.so`）、`.aab`（`<module>/lib/<abi>/*.so`）或消费 `check_apk.py` 产出的 `--page-size-report` JSON，检测 64 位 `PT_LOAD` `p_align < 16384` 及 APK 未压缩 ZIP 偏移未对齐。
- **显式匹配置信度**：只读扫描 `--gradle-cache`（`modules-2/files-2.1/.../*.aar`）与扁平 `--aar-dir`，明确输出 `exact_sha256`、`filename_abi_fallback` 或 `unmatched`。
- **完整传递依赖链与工程 `file:line` 定位**：解析 `./gradlew :app:dependencies` ASCII 依赖树（支持 `+---`、`\---`、`->` 版本冲突解析与 `(*)` 折叠子树展开）及 `gradle.lockfile`，关联定位 `gradle/libs.versions.toml` 与 `build.gradle(.kts)` 声明行号。
- **本地缓存升级雷达**：检查同一 `group:artifact` 在本地缓存中是否存在更高版本且其全部 64 位 `.so` 均通过 16 KB 对齐；若存在则输出 `upgrade_verified_in_local_cache` 与 Gradle 约束升级片段，否则输出 `check_vendor_release_or_exclude` 与精确 `exclude` 片段。
- **三态退出约定与安全边界**：退出码 `0` = `aligned`、`1` = `unaligned`、`2` = `unable`；内置宿主路径脱敏（`<USER_HOME>`）、符号链接/重解析点拒绝与仅新建模式 `--out`。详见 [`skills/ghost-16k/SKILL.md`](skills/ghost-16k/SKILL.md)。

运行 Ghost-16K 单元测试：`python -B -m unittest discover -s skills/ghost-16k/tests -v`。

## Gradle Lens：压缩 Gradle、NDK/CMake、KSP 与 logcat 失败日志

自 `v0.16.0` 起包含。使用纯 Python 3.11+ 标准库、100% 离线运行的确定性 CLI 与 Agent Skill，可将 4,000+ 行充满进度条、ANSI 转义符、守护进程与重复堆栈噪音的 `./gradlew`、CMake/Ninja、Clang/`ld.lld`、Kotlin/KSP 或 `adb logcat` 失败日志压缩为 ~25 行结构化简报（4,309 行噪音构建日志实测约 226 倍行数压缩 / 150 倍字节压缩；内置 4,321 行 NDK 16 KB 合成演示日志实测 180.0 倍行数压缩 / 122.2 倍字节压缩）。

![Gradle Lens 15 秒离线演示：将 4,321 行合成 Gradle 与 NDK 16 KB 失败日志压缩为 24 行结构化简报，附只读 file:line 工程定位与防死循环指纹](docs/assets/gradle-lens-demo.gif)

离线终端可视化由真实 `skills/gradle-lens/scripts/gradle_lens.py` 对合成 4,321 行噪音日志（基于 `skills/gradle-lens/fixtures/ndk_16kb_failure.log` 填充噪音，并配合临时只读工程夹具）实际执行的输出渲染生成；不运行 Gradle、无网络访问、不修改任何工程文件。可查看[完整离线采集输出](docs/assets/gradle-lens-demo-transcript.txt)，或本地运行 `python -B skills/gradle-lens/examples/run_demo.py` 复现。

```sh
python -B skills/gradle-lens/examples/run_demo.py
python -I -B skills/gradle-lens/scripts/gradle_lens.py build.log
python -I -B skills/gradle-lens/scripts/gradle_lens.py build.log --project /path/to/android-project
cat build.log | python -I -B skills/gradle-lens/scripts/gradle_lens.py - --format markdown
python -I -B skills/gradle-lens/scripts/gradle_lens.py build.log --previous-fingerprint <sha256> --out /path/to/new-brief.json
```

### 核心参数与三态退出约定

| 参数 | 说明 |
| --- | --- |
| `log_input` | 必填，构建日志或 logcat 文件路径；传 `-` 时从标准输入读取 UTF-8 文本（单次上限 16 MiB） |
| `--project <dir>` | 可选，只读检查工程根目录下的 `gradle/libs.versions.toml`、`gradle.properties`、`settings.gradle(.kts)`、`build.gradle(.kts)` 及 `CMakeLists.txt`，输出精确 `file:line` 证据与最小修复建议 |
| `--format json\|markdown` | 输出格式，默认 `json`；`markdown` 输出紧凑结构化简报 |
| `--max-brief-lines N` | 简报最大行数（范围 `10..60`，默认 `25`） |
| `--previous-fingerprint <sha256>` | 可选，上一次失败的 64 位十六进制 SHA-256 指纹，用于检测重复失败循环 |
| `--history <file>` | 可选，只读 JSON 或按行分隔的历史 SHA-256 指纹文件 |
| `--out <new-file>` | 可选，仅新建模式输出路径（目标已存在或位于 `--project` 内时直接失败并返回 `2`） |

| 退出码 | `status` | 含义 |
| --- | --- | --- |
| `0` | `clean` | 日志解析完成，未发现构建或原生库运行失败 |
| `1` | `failed` | 已提炼出一项或多项可执行根因与修复建议 |
| `2` | `unable` | 参数无效、输入缺失/符号链接/超限、指纹或历史文件无效，或 `--out` 目标已存在 |

### 能力与明确边界

- **确定性根因分类（11 类）**：支持 `ELF_16KB_ALIGNMENT_ERROR`、`CMK_16KB_FLAG_MISSING`、`AGP_NDK_PAGE_SIZE_MISMATCH`、`ANDROID_RUNTIME_SO_LOAD_FAILURE`、`KOTLIN_KSP_ABI_SKEW`、`AGP_JDK_INCOMPATIBLE`、`VERSION_CATALOG_ALIAS_CONFLICT`、`GRADLE_DEPENDENCY_RESOLUTION`、`NDK_LINKER_UNDEFINED_SYMBOL`、`CMAKE_NINJA_COMPILE_ERROR` 及兜底 `GRADLE_UNKNOWN_FAILURE`。
- **只读工程上下文关联（`--project <dir>`）**：拒绝符号链接/重解析点与 `..` 目录穿越，最多读取 64 个受控配置文件（单文件上限 1 MiB），从不修改工程内容。
- **防死循环错误指纹**：对时间戳、PID、临时路径、守护进程/worker ID 和缓存哈希归一化后计算稳定 SHA-256 `error_fingerprint`；配合 `--previous-fingerprint` 或 `--history` 检测重复失败（`loop_detected: true`）并输出具体 `escalation_hint`，避免 Agent 反复执行无效修改。
- **本地路径自动脱敏**：在所有 JSON、Markdown 与错误输出中自动将 `C:\Users\*`、`/Users/*`、`/home/*` 脱敏为 `<USER_HOME>`。
- **明确边界**：仅做静态日志与配置分析，不执行 Gradle/CMake/`adb`，也不修改任何工程文件。修复后仍需重新构建并使用 `check_apk.py`、`pageguard.py` 及 16 KB 设备单独验证。详见 [`skills/gradle-lens/SKILL.md`](skills/gradle-lens/SKILL.md)。

运行 Gradle Lens 单元测试：

```sh
python -B -m unittest discover -s skills/gradle-lens/tests -v
```

## AAR 交付检查

在将 AAR 交给其他团队前，先核对缺失的原生库与约定文件。例如交付约定要求同时提供 `arm64-v8a` 与 `x86_64`，若 AAR 仅包含 `jni/arm64-v8a/libdevice.so`，检查会立即失败。

使用 Python 3.8 或更高版本运行，仅依赖标准库：

```sh
python skills/aar-delivery-check/scripts/check_aar.py vendor.aar --expect skills/aar-delivery-check/examples/expect.json
```

用 `native_libraries` 声明每个原生库名所需的 ABI，用 `required_entries` 声明精确归档路径（例如 `proguard.txt`）；脚本始终要求存在 `AndroidManifest.xml`。JSON 报告列出已检查路径与缺失条目。退出码 `0` 表示通过，`1` 表示交付检查失败，`2` 表示输入无效。

### 试用缺失条目合成样例

请分别运行下列命令，最后两条检查预期返回退出码 `1`：

```sh
python skills/aar-delivery-check/examples/generate.py build/aar-fixtures
python skills/aar-delivery-check/scripts/check_aar.py build/aar-fixtures/complete.aar --expect skills/aar-delivery-check/examples/expect.json
python skills/aar-delivery-check/scripts/check_aar.py build/aar-fixtures/missing-x86_64.aar --expect skills/aar-delivery-check/examples/expect.json
python skills/aar-delivery-check/scripts/check_aar.py build/aar-fixtures/missing-r8-rules.aar --expect skills/aar-delivery-check/examples/expect.json
```

合成样例使用最小测试 ELF 头；如需验证完整 NDK 编译产物，可构建下方 Android 示例工程。

### 核对原生库架构（`--verify-abi`）

添加 `--verify-abi` 后，工具会逐一比对 `native_libraries` 中已存在条目的小端 ELF 类别与机器架构。缺失条目仍记录在 `missing_entries`，ELF 头核对结果输出在 `abi_checks` 中（包含预期与检测到的 ABI）：

```sh
python skills/aar-delivery-check/scripts/check_aar.py build/aar-fixtures/wrong-abi.aar --expect skills/aar-delivery-check/examples/expect.json --verify-abi
```

该样例包含全部预期路径，但 `jni/arm64-v8a/libdevice.so` 实际是 x86-64 ELF 头，因此工具报告 `abi_mismatch` 并返回退出码 `1`。最终上线前仍需检查 APK 并在设备上运行验证原生库加载。参考 [Android ABI 指南](https://developer.android.com/ndk/guides/abis)。

### 构建 Android 示例 SDK

[Android 示例 SDK](examples/android-sdk) 使用 JDK 17、Android SDK Platform 35、NDK `28.2.13676358` 和 CMake `3.22.1`。进入示例目录构建（Windows 使用 `gradlew.bat`）：

```sh
./gradlew :sdk:assembleRelease
```

回到仓库根目录检查真实产出的 AAR 并运行单元测试：

```sh
python skills/aar-delivery-check/scripts/check_aar.py examples/android-sdk/sdk/build/outputs/aar/sdk-release.aar --expect skills/aar-delivery-check/examples/expect.json --verify-abi
python -B -m unittest discover -s skills/aar-delivery-check/tests -v
```

将 [`skills/aar-delivery-check`](skills/aar-delivery-check) 复制到 Agent Skills 目录即可作为 Skill 使用。归档结构参考 [Android AAR 官方文档](https://developer.android.com/studio/projects/android-library#aar-contents)。

## 检查项目中已有的 AAR

从 `v0.12.0` 开始包含在源码归档中。请将 `android-project-check`、`aar-delivery-check` 和 `apk-page-size-check` 三个目录一起保留在 `skills/` 下。

只读检查所给项目根目录下的直接文件 `app/libs/*.aar` 和 `uni_modules/*/utssdk/app-android/libs/*.aar`：

```sh
python skills/android-project-check/scripts/check_project.py "/path/to/project" --output-dir "/path/to/new-evidence"
```

JSON 包含稳定的相对来源路径、AAR/SO SHA-256、Manifest 存在情况、ABI 及 64 位 ELF `PT_LOAD` 对齐结果。可选输出目录必须尚不存在且位于项目外，保存 `report.json` 和中英文 `report.md`。已有内容不会被覆盖；命令不运行构建、不修改项目，也不搜索依赖缓存。

默认不要求任何 ABI。可重复使用 `--expect-abi arm64-v8a` 等参数，要求 **每个** AAR 都包含指定 ABI，纯 Java AAR 也适用。退出码：`0` 通过、`1` 检查失败、`2` 输入或输出无效、`3` `no_matches`（未找到 AAR，不代表通过）；混合结果中输入无效优先。`elf64_count: 0` 明确表示未检查任何 64 位 ELF 对齐。Manifest 只检查存在且可读取；AAR ZIP 布局不能证明 APK ZIP 对齐或设备/JNI 运行行为。ZIP 压缩仅支持 Stored/Deflated，其他方法视为输入无效。[目录检查说明](skills/android-project-check/SKILL.md) 列出归档、原生库、路径和输出边界。

### 可选 C/C++ 源码提示（源码预览）

已发布的 v0.12.0 归档不含 `--source-file`。请使用配套 [PageGuard 源码预览包](https://github.com/LeeJUNhao791/android-mcp-inspector/blob/main/docs/portable-preview.zh-CN.md) 或保留同级 Skills 的当前源码。`source_hints.py` 是实现文件；实际 CLI 参数为 `--source-file`，JSON 字段为 `source_advisories`。

```sh
python -I -B skills/android-project-check/scripts/check_project.py "/path/to/project" --source-file app/src/main/cpp/pages.cpp --source-file app/src/main/cpp/pages.h --output-dir "/path/to/new-source-evidence"
```

| 参数 | 含义 |
| --- | --- |
| `project_root` | 必填，包含受支持 AAR 路径的项目根目录；实际根目录可能是仓库中的 `demo/` |
| `--expect-abi ABI` | 可选且可重复，要求每个 AAR 都包含该 ABI，包括纯 Java AAR |
| `--source-file PATH` | 可选且可重复，明确选择项目内 UTF-8 `.c/.cc/.cpp/.cxx/.h/.hpp` 文件，使用 `/` 分隔的相对路径 |
| `--output-dir PATH` | 可选，项目外尚不存在的目录，保存 `report.json` 和双语 `report.md`；标准输出仍是 JSON |

不递归搜索源码。限制为 100 个请求、每文件 1 MiB、总计 2000 条提示。外部路径、父目录路径及项目根目录以下的符号链接/重解析点无效。省略 `--source-file` 时保持原有 JSON 格式。

指定源码后，`source_advisories` 包含 `status`（`hints`、`no_hints`、`invalid`）、`files`（相对 `source` 和字节 `sha256`）、`hints`（`source`、从 1 开始的 `line`、`rule`）及 `errors`。`page_size_definition` 提示明确等于 4096/0x1000 的 PAGE_SIZE/PAGESIZE 定义或 const 声明；`page_alignment_literal` 提示同一行语句中带有 page/alignment 标识符的除以 4096、对 4096 取模或与 ~4095 掩码操作。普通缓冲区、无关常量、注释及普通字符串不产生提示；结果不返回源码正文。

`page_shift_literal` 新增带 page/alignment 上下文的 `>> 12`、`<< 12` 提示。`page_api_alignment_literal` 检查 mmap/mmap64 文件偏移、固定映射地址以及 mprotect/munmap/madvise/msync 地址中的固定 4 KB 运算数。支持常见多行调用和嵌套括号；不检查普通 4096 字节长度或非固定 mmap 地址建议值。API 提示标记调用开始行；具体参数位置与词法边界见下方源码提示约定。

提示不改变 AAR 的 `pass`/`fail`/`no_matches` 结果及退出码。源码输入无效时，整体为 `invalid`（退出码 2），并保留 AAR 结果。`no_hints` 不证明源码安全。这些有限词法规则可能漏报或误判别名、多行非 API 表达式、原始字符串、复杂 C++ 语法、函数绑定和程序语义；不证明缺陷或 16 KB 运行兼容性，不生成补丁。闭源 AAR 应根据摘要要求供应商整改。完整范围见[源码提示约定](skills/android-project-check/SKILL.md#optional-source-advisory-hints-next-source-revision)。所选源码摘要不能证明源码与原生库的归属关系。原生库摘要、ABI、依赖和声明式本地构建证据复用 [PageGuard 归因报告](docs/pageguard.md)；unknown/ambiguous 仍表示证据缺口。

### 仅供审阅的 CMake 补丁原型（仅源码）

独立的 [CMake 补丁原型](docs/cmake-16kb-patch.zh-CN.md) 只处理极小 CMake 文件中一个精确、显式的 4KB 链接覆盖，输出可审计差异，不修改所选项目。审阅后只在副本应用；生成成功或 `already_configured` 都不代表兼容性通过。原有 AAR/源码检查器和桌面 MCP 工具仍是独立功能。

## JNI 加载诊断

向诊断脚本提供最终 APK、应用实际选择的 ABI，以及同一次失败运行的日志：

```sh
python skills/android-jni-doctor/scripts/jni_doctor.py app.apk --abi arm64-v8a --log app-log.txt
```

当已知库名但日志未记录文件名时，可附加 `--library libdevice.so`。JSON 报告会在证据充分时区分 APK 缺失原生条目、ELF 架构不匹配或日志记录的 JNI 方法绑定失败。退出码 `0` 表示报告已生成（包括证据不足时的 `undetermined`），退出码 `2` 表示输入无效。

该工具仅检查所提供的单个 APK；split APK、系统库与运行时 `RegisterNatives` 行为需另行取证。参考 [Android JNI 指南](https://developer.android.com/ndk/guides/jni-tips)。

在 [Android 示例工程](examples/android-sdk) 中构建 `:app:assembleDebug` 并安装调试 APK 到设备或模拟器后，可执行以下场景命令（日志标签为 `SdkToolkitDemo`，请以 UTF-8 保存日志）：

```sh
adb shell am start -S -n io.github.leejunhao791.sdktoolkit.demo/.MainActivity
adb shell am start -S -n io.github.leejunhao791.sdktoolkit.demo/.MainActivity --es scenario missing
adb shell am start -S -n io.github.leejunhao791.sdktoolkit.demo/.MainActivity --es scenario binding
```

运行 JNI 诊断单元测试：

```sh
python -B -m unittest discover -s skills/android-jni-doctor/tests -v
```

## 检查最终 APK 的 16 KB 对齐

安装 Python 3.8 或更新版本，在仓库根目录运行下列命令。检查 APK 或 AAR 不需要安装 Android SDK。

```sh
python skills/apk-page-size-check/scripts/check_apk.py app.apk
```

工具会检查 APK 中 `lib/<abi>/*.so` 条目：

- 对 ARM64 和 x86-64 原生库，校验每个 ELF `PT_LOAD` 段均声明不小于 16 KB 的 2 的幂次对齐，且文件偏移与虚拟地址对该对齐值同余。
- 对 4 种受支持 Android ABI 中的未压缩原生库，校验其 ZIP 数据起始偏移落在 16 KB 边界上；压缩存储的 64 位库仍会执行 ELF 校验。

JSON 报告列出受影响路径、LOAD 程序头与 ZIP 数据偏移。拆分交付时，请对每个实际分发的 APK 分别执行检查。退出码 `0` 表示检查通过，`1` 表示对齐失败，`2` 表示输入无效或不受支持，`3` 表示 APK 没有 64 位库且无 ZIP 对齐错误。静态通过不代替 GNU_RELRO 校验及实际页大小为 `16384` 设备上的安装和 JNI 验证；参见 [Android 16 KB 页大小指南](https://developer.android.com/guide/practices/page-sizes) 与下方[真机验证步骤](#在-android-设备上验证-aar)。

通过 [16 KB 对齐故障排查](docs/16kb-troubleshooting.zh-CN.md) 修复 ELF 或 ZIP 对齐问题，并用 WebRTC 示例追溯失败库的 AAR 版本。

### 在 GitHub Actions 中检查 APK

将这一步放在构建 APK 之后。Action 自动配置 Python 3.11 并将 Markdown 汇总表写入 Job Summary；若清单引用构建任务的本地 Gradle 缓存，请在同一个 job 运行。建议固定到已审阅的 commit SHA，调用方只需 `contents: read` 权限，且无需安装 Android SDK。

```yaml
- name: Check APK 16 KB alignment
  id: alignment
  uses: LeeJUNhao791/android-sdk-toolkit@v0.10.0
  with:
    apk: app/build/outputs/apk/release/app-release.apk
    # 可选，传入下方导出的已解析 AAR 清单
    aar-manifest: build/resolved-aars.json
- name: Save the JSON report
  if: always() && steps.alignment.outputs.report != ''
  uses: actions/upload-artifact@v7
  with:
    name: apk-16kb-report
    path: ${{ steps.alignment.outputs.report }}
```

即使检查失败，`status`、`exit-code` 和 `report` 输出仍保留检查结果与 JSON 报告路径。对齐失败（`1`）或输入无效（`2`）会使步骤失败；无适用 64 位库且无 ZIP 对齐错误时，步骤成功并返回 `status: not_applicable`、`exit-code: 3`。传入 AAR 清单时，摘要会标注 `single_candidate`、`multiple_candidates` 或 `unknown`；未请求溯源时标注 `not_requested`。

- **WebRTC**：实际 Gradle APK 通过了检查；人为改变 ZIP 数据偏移的对照 APK 失败，报告列出 WebRTC AAR 候选。[构建与检查步骤](https://github.com/LeeJUNhao791/android-delivery-workflows/blob/3101b54c63e57b06234448f50ee22e73b882451c/examples/apk-16kb-action/README.md#check-a-gradle-built-apk-with-a-third-party-sdk) · [APK 检查作业](https://github.com/LeeJUNhao791/android-delivery-workflows/actions/runs/44472134100/job/135383913161) · [运行摘要和报告](https://github.com/LeeJUNhao791/android-delivery-workflows/actions/runs/44472134100)
- **MediaPipe**：上游 Image Classification 示例的 Debug APK 通过；Gradle 剥离符号前的合并产物与传递依赖 `com.google.mediapipe:tasks-core:1.2.2` 的 AAR 内容匹配。[构建与检查步骤](https://github.com/LeeJUNhao791/android-delivery-workflows/blob/d5f43e846744f53d0c8a90260dd32b217bf8b935/examples/apk-16kb-action/README.md#check-the-upstream-mediapipe-image-classification-apk) · [CI 证据](https://github.com/LeeJUNhao791/android-delivery-workflows/actions/runs/44480978736)

### 查找出问题的 .so 所在的候选 AAR

导出实际构建 APK 的模块和变体在运行时 classpath 上解析出的外部 AAR（含传递依赖），以 UTF-8 JSON 清单保存 `consumer_configuration` 与 `artifacts`（已解析的 `group:module:version` 坐标与路径；相对路径以清单所在目录为基准，也支持绝对路径）。在多模块 Kotlin DSL 应用中，可通过 `--init-script` 配合 Gradle `artifactView` 过滤 `ModuleComponentIdentifier` 后再解析文件，避免本地模块多变体冲突。

```json
{
  "consumer_configuration": ":app:demoDebugRuntimeClasspath",
  "artifacts": [
    {"coordinate": "example:device-sdk:1.0", "path": "aars/device-sdk-1.0.aar"},
    {"coordinate": "example:vision-sdk:2.0", "path": "aars/vision-sdk-2.0.aar"}
  ]
}
```

```sh
python skills/apk-page-size-check/scripts/check_apk.py app.apk --aar-manifest resolved-aars.json
```

对于每个对齐失败的库，工具比较 APK 中 `lib/<abi>/<name>.so` 与清单内 AAR 中 `jni/<abi>/<name>.so` 的 SHA-256，标记 `single_candidate`、`multiple_candidates` 或 `unknown`。匹配结果以清单中提供的 AAR 为限，APK 的 ZIP 偏移由最终打包过程决定。Gradle 剥离符号后，APK 内的库可能与原始 AAR 的字节不同；遇到这种情况，请使用下方同构建符号剥离链溯源。

以下是可离线运行的合成样例。第二条命令预期返回 `1`，并分别对 `libunique.so`、`libshared.so`、`libchanged.so` 报告唯一候选、多候选和 `unknown`：

```sh
python skills/apk-page-size-check/examples/generate_origins.py build/apk-origins
python skills/apk-page-size-check/scripts/check_apk.py build/apk-origins/app.apk --aar-manifest build/apk-origins/resolved-aars.json
```

### 追溯剥离符号后的原生库

Gradle 导出示例默认构建 `:app` 模块的单个 `debug` APK，原命令和 `app/build/reports/apk-16kb/` 输出位置保持兼容。将 `TOOLKIT` 设为当前仓库的绝对路径，从 Android 项目的 Gradle 根目录运行。PowerShell 使用 `gradlew.bat` 和 `$env:TOOLKIT`。[英文完整说明](README.md#trace-a-stripped-library-from-the-same-gradle-build)

```sh
./gradlew --no-configuration-cache --init-script "$TOOLKIT/skills/apk-page-size-check/examples/export-debug-native-provenance.init.gradle" :app:exportDebugNativeProvenance
python "$TOOLKIT/skills/apk-page-size-check/scripts/check_apk.py" app/build/outputs/apk/debug/app-debug.apk \
  --aar-manifest app/build/reports/apk-16kb/resolved-aars.json \
  --native-provenance app/build/reports/apk-16kb/native-provenance.json
```

从 `v0.11.0` 开始，可用通用任务指定所调用主构建内的应用模块，以及包含 `productFlavor` 的精确 AGP 变体名；`v0.10.0` 导出脚本不包含这些参数：

```sh
./gradlew --no-configuration-cache --init-script "$TOOLKIT/skills/apk-page-size-check/examples/export-debug-native-provenance.init.gradle" \
  -PtoolkitProvenanceModule=:mobile -PtoolkitProvenanceVariant=demoRelease :mobile:exportNativeProvenance
```

两个参数默认分别为 `:app` 和 `debug`；Gradle 根项目本身是应用时，模块参数使用 `:`。任务必须属于所选模块。只有变体恰为 `debug` 时才提供兼容入口 `exportDebugNativeProvenance`。模块不存在、模块不是 Android application、变体不存在或被禁用、一次输出多个 APK 时均失败，不会改用其他模块或变体；不支持 split APK 导出。

两个 JSON 写到所选模块的 Gradle build 目录下：`debug` 使用 `reports/apk-16kb/`，其他变体使用 `reports/apk-16kb/<variant>/`。上例在默认 build 目录下写到 `mobile/build/reports/apk-16kb/demoRelease/`。APK 取自 AGP artifact provider，AAR 清单取自同一变体的运行时配置。将导出时打印的 APK 路径及这两个文件一起交给 `check_apk.py`。模块、Debug/Release 和 flavor 选择已用 AGP 8.13.1 验证；原 Debug 流程也用固定版本 MediaPipe 示例和 AGP 8.13.2 验证。读取 strip 任务输入/输出目录仍依赖 AGP 内部实现，其他 AGP 版本需另行验证。

只有 Gradle 成功才可将这些文件视为本次导出。导出任务开始执行时会先删除本变体的两个旧 JSON，再验证并生成新文件。如果 assemble 在导出任务执行前失败，可能保留历史文件，它们不能证明这次失败的构建。检查器核对 APK 和清单哈希，不核对 Gradle 调用时间。

下例为原 `:app` Debug 流程固定使用 `v0.10.0`。使用配套版本的 Gradle 导出脚本，在构建 APK 的同一个 job 中生成 AAR 清单和溯源 JSON，再将两个文件交给 Action。模块和变体选择需要 `v0.11.0` 的导出脚本。

```yaml
- uses: LeeJUNhao791/android-sdk-toolkit@v0.10.0
  with:
    apk: app/build/outputs/apk/debug/app-debug.apk
    aar-manifest: app/build/reports/apk-16kb/resolved-aars.json
    native-provenance: app/build/reports/apk-16kb/native-provenance.json
```

通过校验的符号剥离链在 JSON 中标记为 `gradle_strip_chain` 并附带 `merged_sha256`；无可用剥离链时使用 `direct_sha256`。

### 生成双语供应商沟通稿

可用一条命令扫描最终 APK，并保存 JSON 和中英文 Markdown 草稿：

```sh
python skills/apk-page-size-check/scripts/check_apk.py "app with spaces.apk" --aar-manifest resolved-aars.json --native-provenance native-provenance.json --output-dir "build/apk evidence/run-1"
```

两个附加清单参数均可省略；使用 `--native-provenance` 时必须同时提供 `--aar-manifest`。输出目录必须尚不存在，重试时也要使用新目录。命令将 UTF-8 的 `report.json` 和 `report.md` 写入该目录，标准输出仍为扫描 JSON。输入无效时也会保存 JSON 和明确标注输入无效的 Markdown。证据生成完成后，保留扫描退出码 `0`、`1`、`2`、`3`；目录创建或报告生成出错时返回 `2`，并写出错误提示。若扫描已完成，标准输出中的 JSON 状态和已写出的文件都会保留。因此应同时核对命令退出码、错误提示和 JSON 状态，确认本次证据是否完整生成。

也可分两步先保存检查器 JSON，再生成中英文 Markdown 草稿（对齐失败时第一条返回 `1` 但仍写出 JSON）：

```sh
python skills/apk-page-size-check/scripts/check_apk.py app.apk --aar-manifest resolved-aars.json > apk-16kb.json
python skills/apk-page-size-check/scripts/render_vendor_report.py apk-16kb.json -o vendor-report.md
```

对于剥离符号的库，在第一条命令中加入同次构建的 `--native-provenance native-provenance.json`。对于 ELF 失败项，草稿会列出可用的 APK 内 SO SHA-256。唯一的直接字节匹配会补充 AAR 坐标和条目；若符号剥离链通过验证且只有一个 AAR 候选，还会列出剥离符号前 SO 的 SHA-256。这些摘要标识 SO 内容，不是完整 APK 或 AAR 的摘要。仅 ZIP 失败时，建议由应用打包侧处理。已验证的符号剥离链会先要求复查 AAR 条目的 ELF 对齐，再确定是否需要供应商修复。

请指定一个新输出文件；生成器会保留已有文件。成功写出草稿时返回 `0`，JSON 不可用或输出失败时返回 `2`。分享前请复核；草稿会省略本地路径。16 KB 系统上的安装和 JNI 调用仍需单独验证。[报告生成说明](docs/16kb-troubleshooting.zh-CN.md#生成双语供应商沟通稿)

## PageGuard：APK/AAB 归因与修复预览

使用 Python 3.8+ 标准库运行独立入口。它读取 APK/AAB 中实际的原生库字节，只在明确提供的 AAR 候选中匹配，不搜索 Gradle 缓存或自动构建。

```sh
python -I -B skills/apk-page-size-check/scripts/pageguard.py app.apk --aar candidate.aar --aar-manifest resolved-aars.json --output-dir /existing-parent/new-preview
python -I -B skills/apk-page-size-check/scripts/pageguard.py app.aab --aar candidate.aar --source-map sources.json --output-dir /existing-parent/another-preview
```

`--aar` 可重复；`--aar-manifest` 和 `--source-map` 均可省略。输出必须是已有父目录下的新目录，并位于所选源码项目之外。生成 `report.json`、`report.md` 及零个或多个 `cmake-NNN.patch`。输入无效时标准输出仍返回 JSON，但可能不创建输出目录；写入失败可能留下部分证据，请换新目录重试。

| 总体状态 | 退出码 | 含义 |
| --- | --- | --- |
| `pass` | `0` | 适用的静态对齐检查通过 |
| `fail` | `1` | 存在对齐失败 |
| `invalid` | `2` | 输入或输出无效，查看 `error` |
| `not_applicable` | `3` | 无适用的 64 位库且无 APK ZIP 对齐失败，不代表 16 KB 运行兼容 |

标准输出与 `report.json` 使用 `schema_version: 1`、`tool: "pageguard"`，并给出输入整包 SHA-256、每个 SO 的 SHA-256、`origin`、`remediation`、`supplier_actions`、`patches` 和 `boundaries`。AAB 的 ZIP 状态为 `not_checked_aab`，不能替代最终 APK 检查。

### 根据已有证据选择处理方式

| 场景 | 报告与下一步 |
| --- | --- |
| APK 内 SO 与一个 AAR 的同 ABI、同文件名及 SHA-256 相同 | `origin.status: single_candidate`；匹配仅限提供的候选，没有依赖证据时 `source_kind` 仍为 `unknown` |
| 多个 AAR 的字节相同或依赖声明冲突 | `ambiguous`，保留候选，补充实际依赖证据 |
| 无匹配，或 Gradle 剥离符号后字节改变 | `unknown`；PageGuard 不推断变换链，原检查器的同构建剥离链仍使用 `check_apk.py --native-provenance` |
| 预编译 AAR 的 ELF 对齐失败 | `supplier_upgrade` 或 `needs_evidence`；建议绑定具体 AAR/SO 摘要，交由供应商升级或重编译 |
| 仅 APK ZIP 对齐失败 | `packaging`，检查应用打包；不能归为供应商 ELF 修复 |
| 明确声明的本地构建映射通过全部检查 | 可为 `rebuild_owned_source`，对受支持的 CMake 目标生成供审阅的补丁；先在副本应用，再构建复查 |

ELF 与 ZIP 失败可能同时存在；查看 `packaging_required`。唯一候选不证明它是原工程依赖图中的唯一来源，也不证明供应商身份。

### Maven、UTS 与源码映射

`--aar-manifest` 接受原 Gradle 导出格式，例如：

```json
{
  "consumer_configuration": ":app:debugRuntimeClasspath",
  "artifacts": [{"coordinate": "example:sdk:1.0", "path": "sdk-1.0.aar"}]
}
```

路径可为绝对路径或相对清单路径，但不能含父目录段。Maven 坐标只读取清单声明，不从文件名猜测。记录清单 SHA-256 与 configuration 只能确认所提供的字节，不认证清单真实性或它与实际应用构建的关系。

UTS 条目可使用 `uts_module` 及 `path`，替代 `coordinate`。模块须有可读且含 `id` 的 `package.json`，AAR 须实际位于该模块的 `utssdk/app-android/libs` 内；这证明所检查的打包位置，不证明原始作者。

`--source-map` 需要 `project_root` 和 `libraries`，每条指定归档 `entry`、`cmake_file`、`target`、`cmake_sha256` 与 `built_library`。构建输出必须在项目内、命名为 `lib<target>.so`，且字节与归档条目相同；CMake 摘要、显式 SHARED 目标及每个源码路径也必须通过检查。缺失源码、过期摘要、字节不符、不支持的 CMake 或冲突证据均产生 `needs_evidence`，不生成补丁。仅发现 CMake 文件不能判断为自研。

源码映射是用户声明，并非编译来源或所有权认证。补丁记录修改前与预期修改后的 SHA-256，已配置的目标不生成补丁。完整格式见 [PageGuard 约定](docs/pageguard.md) 和 [CMake 补丁范围](docs/cmake-16kb-patch.zh-CN.md)。

### 输入限制与验收边界

输入只读且不解压。拒绝不安全或重复 ZIP 路径、原生条目 CRC 错误、不支持的压缩或加密、符号链接及重解析点。限制为每归档 512 MiB、每条目 128 MiB、声明解压总量 1 GiB、100,000 个 ZIP 条目、100 个候选 AAR/清单记录、每个 JSON 1 MiB，以及 CMake 文件 64 KiB。源码、构建输出与 CMake 路径须位于声明的项目根目录内。

工具不运行 bundletool，不应用补丁，不修改输入，不自动创建远程 issue。NDK r28+ 的默认 ELF 对齐与旧版的链接选项不能修复已有预编译 SO 字节；闭源库仍需供应商提供合适制品。ELF LOAD、GNU_RELRO、APK ZIP、AAB 转最终 APK、安装和 16 KB 设备运行须分别验收。`boundaries` 明确将 `final_apk_verified`、`aab_to_apk_verified`、`relro_verified`、`device_verified`、`inputs_modified` 和 `issues_created` 设为 `false`。静态通过不承诺商店验收或设备运行兼容。

## 打包并验证 SDK 交付

将 Gradle AAR 或 JAR 发布到全新的本地 Maven 仓库，并验证独立消费者项目可按预期坐标解析与调用。请将 `JAVA_HOME` 指向 JDK 17，在仓库根目录运行：

```sh
python skills/android-sdk-pack/scripts/publish_sdk.py examples/android-sdk examples/consumers/android --kind aar --coordinate io.github.leejunhao791.sdktoolkit:device-sdk:0.1.0 --output build/handoff-aar
python skills/android-sdk-pack/scripts/publish_sdk.py examples/java-sdk examples/consumers/java --wrapper examples/android-sdk --kind jar --coordinate io.github.leejunhao791.sdktoolkit:java-device-sdk:0.1.0 --output build/handoff-jar
```

每次运行均需指定尚不存在的新输出目录。脚本仅在确认消费者运行时 classpath 解析到目标 Maven 坐标、制品 SHA-256 与刚发布的 AAR/JAR 一致且冒烟任务通过后，才交付本地 Maven 仓库。JSON 输出包含制品与 POM 路径及 `consumer_artifact_verified`。

接入自有 SDK 时，请配置名为 `handoff`、以 `toolkitRepo` 为 URL 的 Gradle Maven 仓库；消费者从 `toolkitRepo` 解析 `toolkitCoordinate`，并提供 `assembleDebug`（AAR）或 `run`（JAR）任务。多任务或带 flavor 场景可通过 `--consumer-task` 指定完整 Gradle 任务路径（如 `:app:assembleDemoDebug` 或 `:cli:run`）。详见 [SDK 打包 Skill](skills/android-sdk-pack)。

运行交付验证单元测试：

```sh
python -B -m unittest discover -s skills/android-sdk-pack/tests -v
```

### 在 Android 设备上验证 AAR

使用运行 64 位 Android 6.0（API 23）及以上版本的手机、开发板或模拟器，开启 ADB 并确认支持 `arm64-v8a` 或 `x86_64`（ARM64 验收使用 `arm64-v8a`）。在仓库根目录执行（Windows 用 `gradlew.bat` 替换 `gradlew`）：

```sh
python skills/android-sdk-pack/scripts/publish_sdk.py examples/android-sdk examples/consumers/android --kind aar --coordinate io.github.leejunhao791.sdktoolkit:device-sdk:0.1.0 --output build/device-handoff
./examples/android-sdk/gradlew -p examples/consumers/android "-PtoolkitRepo=$PWD/build/device-handoff" "-PtoolkitCoordinate=io.github.leejunhao791.sdktoolkit:device-sdk:0.1.0" :assembleDebug :assembleDebugAndroidTest
adb install -r examples/consumers/android/build/outputs/apk/debug/aar-consumer-debug.apk
adb install -r -t examples/consumers/android/build/outputs/apk/androidTest/debug/aar-consumer-debug-androidTest.apk
adb shell am instrument -w -r io.github.leejunhao791.sdktoolkit.consumer.test/io.github.leejunhao791.sdktoolkit.consumer.JniSmokeRunner
```

连接多台设备时请为每条 ADB 命令附加 `-s SERIAL`。测试通过消费者应用调用 `DeviceSdk.roundTrip(42)`，通过输出应包含 `jni_result=42` 与 `INSTRUMENTATION_CODE: -1`。对 ARM64 需同时核对 `process_64_bit=true` 以及下方命令中的 `primaryCpuAbi=arm64-v8a`：

```sh
adb shell dumpsys package io.github.leejunhao791.sdktoolkit.consumer
adb shell getconf PAGE_SIZE
```

16 KB 环境执行 `adb shell getconf PAGE_SIZE` 应返回 `16384`。

| 设备 | Android 版本 | 应用 ABI | 页大小 | JNI 结果 |
| --- | --- | --- | --- | --- |
| Pixel 4 XL | 11 (API 30, `RQ2A.210505.002`) | `arm64-v8a` | 未记录 | 通过，64 位进程返回 `42` |
| Qualcomm Kalama | 15 (API 35, `AQ3A.250716.002`) | `arm64-v8a` | 4 KB (`4096`) | 通过，64 位进程返回 `42` |
| OnePlus PJA110 | 16 (API 36, `BP2A.250605.015`) | `arm64-v8a` | 4 KB (`4096`) | 通过，64 位进程返回 `42` |
| Qualcomm Volcano | 16 (API 36, `BQ2A.250622.001-BP2A.250605.031.A3`) | `arm64-v8a` | 4 KB (`4096`) | 通过，64 位进程返回 `42` |

在 16 KB 页大小 ARM64 真机与 Android 6.0（API 23）上的运行时验证仍待补充。

## 回归检查与本地测试

[SDK Toolkit CI](https://github.com/LeeJUNhao791/android-sdk-toolkit/actions/workflows/ci.yml) 在 Windows 和 Linux 上运行全部 Skill 单元测试，并在 Linux 集成作业中构建真实 AAR/JAR 示例、验证消费者解析和 `zipalign` 16 KB 对齐。

无需 Android SDK 即可在仓库根目录离线运行各 Skill 单元测试：

```sh
python -B -m unittest discover -s skills/kmp-16k/tests -v
python -B -m unittest discover -s skills/so-clash/tests -v
python -B -m unittest discover -s skills/ghost-16k/tests -v
python -B -m unittest discover -s skills/gradle-lens/tests -v
python -B -m unittest discover -s skills/aar-delivery-check/tests -v
python -B -m unittest discover -s skills/android-jni-doctor/tests -v
python -B -m unittest discover -s skills/apk-page-size-check/tests -v
python -B -m unittest discover -s skills/android-project-check/tests -v
python -B -m unittest discover -s skills/android-sdk-pack/tests -v
```

配置 JDK 17 与 Android 构建工具后，可在仓库根目录运行集成测试：

```sh
python -B -m unittest discover -s tests -v
```

## 许可证

[贡献指南](CONTRIBUTING.md) · [安全策略](SECURITY.md) · [MIT](LICENSE)

PageGuard 的完整 JSON 与证据格式见[归因与修复预览说明](docs/pageguard.md)。
