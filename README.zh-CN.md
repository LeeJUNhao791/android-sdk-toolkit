# Android SDK Toolkit

与 Android MCP Inspector 配套的源码预览包、固定 MCP 依赖及无需 Android SDK 的
中英文准备方法见 [PageGuard 便携源码预览包](https://github.com/LeeJUNhao791/android-mcp-inspector/blob/main/docs/portable-preview.zh-CN.md)。
ZIP 记录两个仓库的精确提交和逐文件 SHA-256，与正式发布分开。请保留受信任的
Toolkit 目录及其同级 Skills。静态 AAR/源码结果不证明最终 APK 打包或 16 KB 设备运行行为。

[English](README.md)

[![main 分支 SDK Toolkit CI](https://github.com/LeeJUNhao791/android-sdk-toolkit/actions/workflows/ci.yml/badge.svg?branch=main)](https://github.com/LeeJUNhao791/android-sdk-toolkit/actions/workflows/ci.yml)
[![最新版本](https://img.shields.io/github/v/release/LeeJUNhao791/android-sdk-toolkit)](https://github.com/LeeJUNhao791/android-sdk-toolkit/releases/latest)
[![MIT 许可证](https://img.shields.io/badge/license-MIT-blue.svg)](LICENSE)

用于交付和集成 Android SDK 的命令行工具。可以检查 APK 的 16 KB 对齐、从已解析的 AAR 中查找出问题的原生库、验证 AAR 交付约定，以及诊断 JNI 加载问题。脚本也可以作为 [Agent Skills](skills) 使用。

![MediaPipe APK 实际静态检查：8 项 ELF、16 项 ZIP 检查通过，并生成 JSON 与双语 Markdown](docs/assets/toolkit-demo.png)

2026-11-26 对真实 MediaPipe 调试 APK 执行后，将实际输出制作成静态可视化。安装和 JNI 运行需单独验证。[复现命令与输入哈希](docs/assets/demo.md)。

## 检查最终 APK 的 16 KB 对齐

安装 Python 3.8 或更新版本，在仓库根目录运行下列命令。检查 APK 或 AAR 不需要安装 Android SDK。

```sh
python skills/apk-page-size-check/scripts/check_apk.py app.apk
```

工具会检查 ARM64 和 x86-64 原生库的 ELF `PT_LOAD` 段和未压缩原生库在 APK 中的 ZIP 数据偏移。JSON 报告给出未对齐的条目和对应数值。拆分交付时，请对每个实际分发的 APK 分别执行检查。退出码 `0` 表示检查通过，`1` 表示对齐失败，`2` 表示输入无效或不受支持，`3` 表示 APK 没有 64 位库且无 ZIP 对齐错误。需要确认 16 KB 环境下的安装和 JNI 调用时，请在实际页大小为 `16384` 的设备或模拟器上验证。 [真机验证步骤](README.md#verify-the-aar-on-an-android-device)

通过 [16 KB 对齐故障排查](docs/16kb-troubleshooting.zh-CN.md) 修复 ELF 或 ZIP 对齐问题，并用 WebRTC 示例追溯失败库的 AAR 版本。

### 查找出问题的 .so 所在的候选 AAR

导出实际构建 APK 的模块和 variant 的 Gradle 运行时 AAR 清单，包含传递依赖。清单记录 `consumer_configuration` 和 `artifacts`，后者的每一项包含已解析的 Maven 坐标 `coordinate` 和文件路径 `path`。相对路径以清单所在目录为基准。 [清单示例和 Gradle 导出方法](README.md#find-candidate-aars-for-failing-native-libraries)

```sh
python skills/apk-page-size-check/scripts/check_apk.py app.apk --aar-manifest resolved-aars.json
```

对于每个对齐失败的库，工具比较相同 ABI 和库名的文件内容，以 SHA-256 标记 `single_candidate`、`multiple_candidates` 或 `unknown`。匹配结果以清单中提供的 AAR 为限，APK 的 ZIP 偏移由最终打包过程决定。Gradle 剥离符号后，APK 内的库可能与原始 AAR 的字节不同。遇到这种情况，可用剥离符号前的合并产物与 AAR 比对。

以下是可离线运行的合成样例。第二条命令预期返回 `1`，并分别报告唯一候选、多候选和未匹配三种结果。

```sh
python skills/apk-page-size-check/examples/generate_origins.py build/apk-origins
python skills/apk-page-size-check/scripts/check_apk.py build/apk-origins/app.apk --aar-manifest build/apk-origins/resolved-aars.json
```

### 在 GitHub Actions 中检查 APK

将这一步放在构建 APK 之后。若清单引用构建任务的本地 Gradle 缓存，请在同一个 job 运行。

```yaml
- name: Check APK 16 KB alignment
  id: alignment
  uses: LeeJUNhao791/android-sdk-toolkit@v0.10.0
  with:
    apk: app/build/outputs/apk/release/app-release.apk
    # 可选，传入已解析的 AAR 清单
    aar-manifest: build/resolved-aars.json
```

Action 将检查结果写入 Job Summary，通过 `status`、`exit-code` 和 `report` 输出结果和 JSON 路径。对齐失败或输入无效会使步骤失败。无适用 64 位库且无 ZIP 对齐错误时，步骤成功并返回 `not_applicable`。 [Action 完整用法](README.md#use-the-github-action)

- **WebRTC**。实际 Gradle APK 通过了检查。人为改变 ZIP 数据偏移的对照 APK 失败，报告列出 WebRTC AAR 候选。 [构建与检查步骤](https://github.com/LeeJUNhao791/android-delivery-workflows/blob/3101b54c63e57b06234448f50ee22e73b882451c/examples/apk-16kb-action/README.md#check-a-gradle-built-apk-with-a-third-party-sdk) · [APK 检查作业](https://github.com/LeeJUNhao791/android-delivery-workflows/actions/runs/44472134100/job/135383913161) · [运行摘要和报告](https://github.com/LeeJUNhao791/android-delivery-workflows/actions/runs/44472134100)
- **MediaPipe**。上游 Image Classification 示例的 Debug APK 通过。Gradle 剥离符号前的合并产物与传递依赖 `com.google.mediapipe:tasks-core:1.2.2` 的 AAR 内容匹配。 [构建与检查步骤](https://github.com/LeeJUNhao791/android-delivery-workflows/blob/d5f43e846744f53d0c8a90260dd32b217bf8b935/examples/apk-16kb-action/README.md#check-the-upstream-mediapipe-image-classification-apk) · [CI 证据](https://github.com/LeeJUNhao791/android-delivery-workflows/actions/runs/44480978736)

### 追溯剥离符号后的原生库

Gradle 导出示例默认构建 `:app` 模块的单个 `debug` APK，原命令和 `app/build/reports/apk-16kb/` 输出位置保持兼容。将 `TOOLKIT` 设为当前仓库的绝对路径，从 Android 项目的 Gradle 根目录运行。PowerShell 使用 `gradlew.bat` 和 `$env:TOOLKIT`。 [完整说明](README.md#trace-a-stripped-library-from-the-same-gradle-build)

```sh
./gradlew --no-configuration-cache --init-script "$TOOLKIT/skills/apk-page-size-check/examples/export-debug-native-provenance.init.gradle" :app:exportDebugNativeProvenance
```

从 `v0.11.0` 开始，可用通用任务指定所调用主构建内的应用模块，以及包含 `productFlavor` 的精确 AGP 变体名；`v0.10.0` 导出脚本不包含这些参数：

```sh
./gradlew --no-configuration-cache --init-script "$TOOLKIT/skills/apk-page-size-check/examples/export-debug-native-provenance.init.gradle" \
  -PtoolkitProvenanceModule=:mobile -PtoolkitProvenanceVariant=demoRelease :mobile:exportNativeProvenance
```

两个参数默认分别为 `:app` 和 `debug`；Gradle 根项目本身是应用时，模块参数使用 `:`。任务必须属于所选模块。只有变体恰为 `debug` 时才提供兼容入口 `exportDebugNativeProvenance`。模块不存在、模块不是 Android application、变体不存在或被禁用、一次输出多个 APK 时均失败，不会改用其他模块或变体；本轮不支持 split APK 导出。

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

`report` 指向包含 AAR 候选的 JSON。Job Summary 显示对齐状态和候选坐标。

### 生成双语供应商沟通稿

也可用一条命令扫描最终 APK，并保存 JSON 和中英文 Markdown 草稿：

```sh
python skills/apk-page-size-check/scripts/check_apk.py "app with spaces.apk" --aar-manifest resolved-aars.json --native-provenance native-provenance.json --output-dir "build/apk evidence/run-1"
```

两个附加清单参数均可省略；使用 `--native-provenance` 时必须同时提供 `--aar-manifest`。输出目录必须尚不存在，重试时也要使用新目录。命令将 UTF-8 的 `report.json` 和 `report.md` 写入该目录，标准输出仍为扫描 JSON。输入无效时也会保存 JSON 和明确标注输入无效的 Markdown。证据生成完成后，保留扫描退出码 `0`、`1`、`2`、`3`；目录创建或报告生成出错时返回 `2`，并写出错误提示。若扫描已完成，标准输出中的 JSON 状态和已写出的文件都会保留。因此应同时核对命令退出码、错误提示和 JSON 状态，确认本次证据是否完整生成。

保存检查器 JSON，再生成中英文 Markdown 草稿。请分别执行两条命令：对齐失败时，第一条返回退出码 `1`，仍会写出 JSON。

```sh
python skills/apk-page-size-check/scripts/check_apk.py app.apk --aar-manifest resolved-aars.json > apk-16kb.json
python skills/apk-page-size-check/scripts/render_vendor_report.py apk-16kb.json -o vendor-report.md
```

对于剥离符号的库，在第一条命令中加入同次构建的 `--native-provenance native-provenance.json`。
对于 ELF 失败项，草稿会列出可用的 APK 内 SO SHA-256。唯一的直接字节匹配会补充 AAR 坐标和条目；若符号剥离链通过验证且只有一个 AAR 候选，还会列出剥离符号前 SO 的 SHA-256。这些摘要标识 SO 内容，不是完整 APK 或 AAR 的摘要。仅 ZIP 失败时，建议由应用打包侧处理。已验证的符号剥离链会先要求复查 AAR 条目的 ELF 对齐，再确定是否需要供应商修复。

请指定一个新输出文件；生成器会保留已有文件。成功写出草稿时返回 `0`，JSON 不可用或输出失败时返回 `2`。分享前请复核；草稿会省略本地路径。16 KB 系统上的安装和 JNI 调用仍需单独验证。 [报告生成说明](docs/16kb-troubleshooting.zh-CN.md#生成双语供应商沟通稿)

## 检查项目中已有的 AAR

从 `v0.12.0` 开始包含在源码归档中。请将 `android-project-check`、
`aar-delivery-check` 和 `apk-page-size-check` 三个目录一起保留在 `skills/` 下。

只读检查所给项目根目录下的直接文件 `app/libs/*.aar` 和
`uni_modules/*/utssdk/app-android/libs/*.aar`：

```sh
python skills/android-project-check/scripts/check_project.py "/path/to/project" --output-dir "/path/to/new-evidence"
```

JSON 包含稳定的相对来源路径、AAR/SO SHA-256、Manifest 存在情况、ABI
及 64 位 ELF `PT_LOAD` 对齐结果。可选输出目录必须尚不存在且位于项目外，
保存 `report.json` 和中英文 `report.md`。已有内容不会被覆盖；命令不运行构建、
不修改项目，也不搜索依赖缓存。

默认不要求任何 ABI。可重复使用 `--expect-abi arm64-v8a` 等参数，要求
**每个** AAR 都包含指定 ABI，纯 Java AAR 也适用。退出码：`0` 通过、`1`
检查失败、`2` 输入或输出无效、`3` `no_matches`（未找到 AAR，不代表通过）；
混合结果中输入无效优先。`elf64_count: 0` 明确表示未检查任何 64 位 ELF 对齐。
Manifest 只检查存在且可读取；AAR ZIP 布局不能证明 APK ZIP 对齐或设备/JNI
运行行为。ZIP 压缩仅支持 Stored/Deflated，其他方法视为输入无效。
[目录检查说明](skills/android-project-check/SKILL.md) 列出归档、原生库、路径
和输出边界。

### 可选 C/C++ 源码提示（源码预览）

已发布的 v0.12.0 归档不含 `--source-file`。请使用配套
[PageGuard 源码预览包](https://github.com/LeeJUNhao791/android-mcp-inspector/blob/main/docs/portable-preview.zh-CN.md)
或保留同级 Skills 的当前源码。`source_hints.py` 是实现文件；实际 CLI 参数为
`--source-file`，JSON 字段为 `source_advisories`。

```sh
python -I -B skills/android-project-check/scripts/check_project.py "/path/to/project" --source-file app/src/main/cpp/pages.cpp --source-file app/src/main/cpp/pages.h --output-dir "/path/to/new-source-evidence"
```

| 参数 | 含义 |
| --- | --- |
| `project_root` | 必填，包含受支持 AAR 路径的项目根目录；实际根目录可能是仓库中的 `demo/` |
| `--expect-abi ABI` | 可选且可重复，要求每个 AAR 都包含该 ABI，包括纯 Java AAR |
| `--source-file PATH` | 可选且可重复，明确选择项目内 UTF-8 `.c/.cc/.cpp/.cxx/.h/.hpp` 文件，使用 `/` 分隔的相对路径 |
| `--output-dir PATH` | 可选，项目外尚不存在的目录，保存 `report.json` 和双语 `report.md`；标准输出仍是 JSON |

不递归搜索源码。限制为 100 个请求、每文件 1 MiB、总计 2000 条提示。
外部路径、父目录路径及项目根目录以下的符号链接/重解析点无效。
省略 `--source-file` 时保持原有 JSON 格式。

指定源码后，`source_advisories` 包含 `status`（`hints`、`no_hints`、`invalid`）、
`files`（相对 `source` 和字节 `sha256`）、`hints`（`source`、从 1 开始的 `line`、
`rule`）及 `errors`。`page_size_definition` 提示明确等于 4096/0x1000 的
PAGE_SIZE/PAGESIZE 定义或 const 声明；`page_alignment_literal` 提示同一行语句中
带有 page/alignment 标识符的除以 4096、对 4096 取模或与 ~4095 掩码操作。
普通缓冲区、无关常量、注释及普通字符串不产生提示；结果不返回源码正文。

提示不改变 AAR 的 `pass`/`fail`/`no_matches` 结果及退出码。源码输入无效时，
整体为 `invalid`（退出码 2），并保留 AAR 结果。`no_hints` 不证明源码安全。
这些有限词法规则可能漏报或误判别名、多行表达式、原始字符串和程序语义；
不证明缺陷或 16 KB 运行兼容性，不生成补丁。闭源 AAR 应根据摘要要求供应商整改。
完整范围见[源码提示约定](skills/android-project-check/SKILL.md#optional-source-advisory-hints-next-source-revision)。

### 仅供审阅的 CMake 补丁原型（仅源码）

独立的 [CMake 补丁原型](docs/cmake-16kb-patch.zh-CN.md) 只处理极小 CMake
文件中一个精确、显式的 4KB 链接覆盖，输出可审计差异，不修改所选项目。
审阅后只在副本应用；生成成功或 `already_configured` 都不代表兼容性通过。
原有 AAR/源码检查器和桌面 MCP 工具仍是独立功能。

## 其他交付工具

| 场景 | 用法 |
| --- | --- |
| 检查 AAR 是否包含约定的 ABI、文件和 R8 规则 | `python skills/aar-delivery-check/scripts/check_aar.py vendor.aar --expect skills/aar-delivery-check/examples/expect.json --verify-abi`。按实际交付内容调整 JSON 清单。 [AAR 检查](README.md#aar-delivery-check) |
| 诊断 JNI 加载或方法绑定错误 | `python skills/android-jni-doctor/scripts/jni_doctor.py app.apk --abi arm64-v8a --log app-log.txt`。请使用出错设备实际选择的 ABI 和同一次运行的日志。 [JNI 诊断](README.md#jni-load-diagnosis) |
| 发布 AAR 或 JAR 至本地 Maven 仓库，验证独立消费者可使用 | `skills/android-sdk-pack/scripts/publish_sdk.py` 校验实际解析到的 Maven 坐标、制品 SHA-256 和 smoke task。 [交付验证命令和构建依赖](README.md#package-and-verify-an-sdk-handoff) |

[SDK Toolkit CI](https://github.com/LeeJUNhao791/android-sdk-toolkit/actions/workflows/ci.yml) 在 Windows 和 Linux 运行命令行测试，并在 Linux 构建真实的 AAR/JAR 示例、验证消费者和 APK 对齐。

## 许可证

[贡献指南](CONTRIBUTING.md) · [MIT](LICENSE)

See [PageGuard attribution and repair previews / 归因与修复建议](docs/pageguard.md) for the additive APK/AAB candidate-byte report and review-only CMake patches.
