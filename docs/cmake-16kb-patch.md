# Review-only CMake 16KB patch prototype

[简体中文](cmake-16kb-patch.zh-CN.md)

This source-only prototype is a separate standard-library Python 3.8+ command.
It generates one reviewable patch; it never writes to the selected project,
applies a patch, runs a build or changes the existing AAR/source checker API.
It is not included in the published v0.12.0 archive or desktop MCP tool.

## The single supported repair

Select an Android-owned target explicitly. The complete selected CMakeLists.txt
must contain these four commands in this order, one per line, with only blank
lines and ordinary whole-line `#` comments in between:

```cmake
cmake_minimum_required(VERSION 3.22)
project(device C)
add_library(device SHARED device.c)
target_link_options(device PRIVATE "-Wl,-z,max-page-size=4096")
```

The minimum version can be any numeric version >=3.13. Project and target names
must be literal ASCII identifiers (`[A-Za-z_][A-Za-z0-9_-]*`); the project
language is exactly `C` or `CXX`. Exactly one selected SHARED library is allowed,
with one or more literal `.c/.cc/.cpp/.cxx` source paths using letters, digits,
underscore, dot, slash and hyphen. This is a complete-file whitelist, not a
general CMake parser. No includes, variables, macros, conditionals, extra
targets, trailing comments or other settings are accepted.

The last line is replaced with:

```cmake
if(ANDROID)
    target_link_options(device PRIVATE "-Wl,-z,max-page-size=16384" "-Wl,-z,common-page-size=16384")
endif()
```

Both flags follow the [official Android guidance for NDK r27 and lower](https://developer.android.com/guide/practices/page-sizes#compile-your-app-using-16-kb-elf-alignment).
The common-page-size option also matters for RELRO boundaries. NDK r28+
defaults to 16KB alignment, but an explicit 4KB override still warrants review.
The command does not infer the NDK version or project provenance.
[CMake target_link_options](https://cmake.org/cmake/help/latest/command/target_link_options.html)
requires CMake 3.13+ and a previously created target; PRIVATE limits the options
to that target. The [ANDROID variable](https://cmake.org/cmake/help/latest/variable/ANDROID.html)
guard avoids sending Android linker flags to host builds. Removing the old
unguarded 4KB option also changes host configuration; review this before use.

Missing flags are unsupported: their absence alone is not a defect. Other or
conflicting options, prebuilt libraries and C/C++ PAGE_SIZE rewrites require
manual review. The main example under `examples/android-sdk` uses NDK r28 and
is unchanged. The public `skills/android-project-check/examples/cmake-4kb-override`
fixture contains an **intentionally injected 4KB override**, not a discovered
production defect.

## Generate evidence and review in a copy

```sh
python -I -B skills/android-project-check/scripts/generate_cmake_16kb_patch.py /path/to/android-project --cmake-file native/CMakeLists.txt --target device --output-dir /path/to/new-evidence
```

Input must be UTF-8 without BOM, use LF line endings (no other line separators),
end in a newline and be at most 64 KiB. Use a normalized project-relative path
with ASCII letters, digits, `_`, `-`, `.` and `/`, ending in `CMakeLists.txt`.
Absolute/drive/backslash/parent paths, special files, symlinks and reparse
points are refused. The output must be a fresh directory outside the project
with an already existing parent. Parent traversal and linked output parents
are refused before any write. Existing evidence is preserved.
Use a stable, trusted local filesystem; concurrent filesystem replacement is
outside this prototype's guarantees.

Successful generation writes only `repair.patch` and `report.json` to the new
evidence directory. JSON includes a relative source path, target, rule, reason,
official references, original byte SHA-256 and expected patched byte SHA-256.
Stdout is also JSON. Review the patch and confirm the original hash before
copying the project into a separate working directory. Then run:

```sh
git -C /path/to/project-copy init
git -c core.autocrlf=false -C /path/to/project-copy apply --check /path/to/new-evidence/repair.patch
git -c core.autocrlf=false -C /path/to/project-copy apply /path/to/new-evidence/repair.patch
```

These commands apply only in the copy. The per-command line-ending setting is
required for exact hashes on systems configured to convert LF to CRLF; no
global Git setting is changed. Compare the copy's resulting SHA-256 with
`expected_after_sha256`, and confirm the original source is unchanged.

| Exit | Status | Meaning |
| --- | --- | --- |
| 0 | `patch_generated` | Proposal generated, not compatibility acceptance |
| 1 | `unsupported` | Outside the exact supported grammar/rule; no output directory created |
| 2 | `invalid` | Invalid input/path/output; check the JSON error (argument errors use stderr) |
| 3 | `already_configured` | Recognized the exact supported guarded block; report only, no patch |

Rerun on the patched copy with a fresh output directory to obtain
`already_configured`; this is neither a new repair nor an ELF/runtime pass.
On an output write error a partial new evidence directory may remain; do not
use it as a successful result or overwrite it on retry.

## Validation boundaries

Run the CLI tests with:

```sh
python -B -m unittest discover -s skills/android-project-check/tests -v
```

The existing handoff CI also runs `tests/test_cmake_patch_integration.py` using
its already installed CMake 3.22.1, Ninja and NDK 28.2.13676358. It copies the
controlled fixture, checks/applies the generated diff, builds original/copy
arm64-v8a libraries, and asserts raw ELF PT_LOAD alignment changes from 4096
to 16384 while original bytes remain unchanged. No tool download is performed
by the test. The existing CI setup installs its build tools separately.

The generator itself performs configuration checks only. Even a successful
controlled build does not prove arbitrary project builds, complete ELF/RELRO
compliance, prebuilt dependency compatibility, APK ZIP packaging, installation,
JNI execution or behavior on a 16KB device. Rebuild your project copy and check
those outcomes separately.
