# 仅生成供审阅的 CMake 16KB 补丁原型

[English](cmake-16kb-patch.md)

这是独立的源码原型，使用 Python 3.8+ 标准库。它只生成一份补丁，
不会写入所选项目、应用补丁或运行构建，也不改变原有 AAR/源码提示检查器的
参数、JSON 和退出码。已发布的 v0.12.0 归档和桌面 MCP 工具尚不包含它。

## 唯一支持的修复

明确选择一个归 Android 项目所有的目标。所选完整 CMakeLists.txt 只允许
以下四条命令，顺序固定、每行一条，中间可有空行及普通整行 `#` 注释：

```cmake
cmake_minimum_required(VERSION 3.22)
project(device C)
add_library(device SHARED device.c)
target_link_options(device PRIVATE "-Wl,-z,max-page-size=4096")
```

CMake 最低版本可换成 >=3.13 的数字版本；项目/目标名称只允许
`[A-Za-z_][A-Za-z0-9_-]*`，语言必须是单独的 `C` 或 `CXX`。
只允许一个明确选中的 SHARED 目标及一个或多个字面量 `.c/.cc/.cpp/.cxx`
源文件路径，路径字符限字母、数字、下划线、点、斜杠和连字符。
这是完整文件白名单，不是通用 CMake 解析器。变量、include、宏、条件、
额外目标、行尾注释及其他设置均拒绝处理。

只把最后一行替换为：

```cmake
if(ANDROID)
    target_link_options(device PRIVATE "-Wl,-z,max-page-size=16384" "-Wl,-z,common-page-size=16384")
endif()
```

两个选项依据 [Android 官方 NDK r27 及以下指南](https://developer.android.com/guide/practices/page-sizes#compile-your-app-using-16-kb-elf-alignment)，
其中 common-page-size 也涉及 RELRO 边界。NDK r28+ 默认使用 16KB 对齐，
但显式的 4KB 覆盖仍需检查。工具不推断 NDK 版本或项目来源。
[target_link_options](https://cmake.org/cmake/help/latest/command/target_link_options.html)
要求 CMake 3.13+ 且目标已创建；PRIVATE 仅作用于该目标。
[ANDROID 条件](https://cmake.org/cmake/help/latest/variable/ANDROID.html)
避免向宿主平台构建传递 Android 链接参数；移除原本无条件的 4KB 参数也会
改变宿主构建配置，应用前需要审阅。

缺少参数本身不构成缺陷，因此不生成补丁；其他参数、冲突配置、预编译库、
C/C++ PAGE_SIZE 替换均需人工判断。真实 `examples/android-sdk` 使用 NDK r28，
保持原样。公开的 `skills/android-project-check/examples/cmake-4kb-override`
是**故意注入 4KB 覆盖的受控样例**，不是发现的生产缺陷。

## 生成证据，只在副本应用

```sh
python -I -B skills/android-project-check/scripts/generate_cmake_16kb_patch.py /path/to/android-project --cmake-file native/CMakeLists.txt --target device --output-dir /path/to/new-evidence
```

输入必须是无 BOM 的 UTF-8，只有 LF 换行（不接受其他行分隔符），末尾有
换行且不超过 64 KiB。选择规范化项目相对路径，只使用 ASCII 字母、数字、
`_`、`-`、`.`、`/`，文件名必须为 CMakeLists.txt。拒绝绝对路径、盘符、
反斜杠、父目录段、特殊文件、符号链接和重解析点。输出目录须尚不存在、
位于项目外且父目录已存在；拒绝父目录回退及链接父目录，已有证据不覆盖。
请在稳定、可信的本地文件系统操作；并发替换文件系统对象不在本原型保证内。

生成成功时新目录只有 `repair.patch` 和 `report.json`；JSON 包含相对来源路径、
目标、规则、原因、官方依据、原始字节 SHA-256 和预计修改后 SHA-256。
标准输出也是 JSON。先审阅补丁并核对原始摘要，再复制项目，在副本执行：

```sh
git -C /path/to/project-copy init
git -c core.autocrlf=false -C /path/to/project-copy apply --check /path/to/new-evidence/repair.patch
git -c core.autocrlf=false -C /path/to/project-copy apply /path/to/new-evidence/repair.patch
```

命令只操作副本。单次命令设置避免 LF 被转成 CRLF，保证预计摘要可精确比较；
不会修改全局 Git 配置。应用后比较副本文件与 `expected_after_sha256`，
并确认原项目文件没有变化。

| 退出码 | 状态 | 含义 |
| --- | --- | --- |
| 0 | `patch_generated` | 已生成建议，不代表兼容性通过 |
| 1 | `unsupported` | 超出严格语法/规则，不创建输出目录 |
| 2 | `invalid` | 输入、路径或输出无效，检查 JSON 错误；参数错误使用 stderr |
| 3 | `already_configured` | 识别到受支持的完整条件块，只生成报告，不生成补丁 |

对已修改副本再次运行并使用新的输出目录，应返回 `already_configured`，
不应当作新增修复或 ELF/运行验收通过。输出写入失败可能留下不完整的新证据
目录，请勿当作成功结果使用，也不要在重试时覆盖它。

## 验证边界

```sh
python -B -m unittest discover -s skills/android-project-check/tests -v
```

现有 handoff CI 会使用其已安装的 CMake 3.22.1、Ninja 和
NDK 28.2.13676358 运行 `tests/test_cmake_patch_integration.py`：复制受控样例，
检查并应用补丁，分别构建 arm64-v8a 库，断言原始 ELF PT_LOAD 对齐由 4096
变为 16384，并确认原文件字节不变。测试本身不下载工具，原有 CI 的工具安装
步骤独立执行。

生成器本身只检查配置；受控构建成功也不能证明任意项目构建、完整 ELF/RELRO
合规、预编译依赖、APK ZIP 打包、安装、JNI 执行或 16KB 真机运行均通过。
请在项目副本重新构建，并分别验证这些结果。
