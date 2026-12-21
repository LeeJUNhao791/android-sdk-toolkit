---
name: so-clash
description: Detect duplicate native .so ABI drift, provably safe pickFirsts, C++ STL runtime mixing risk, missing DT_NEEDED dependencies, and cross-library strong global symbol collisions across Android .aar, .apk, .aab archives or native library directories using pure Python stdlib.
license: MIT
---

# so-clash (Native `.so` Clash & Link-Risk Analyzer)

Offline, pure Python 3.11+ standard-library, strictly read-only CLI and Agent
Skill that catches multi-SDK native library merge and dynamic-linking failures
before shipping an APK/AAB:

> *"Why did Gradle tell me to add `pickFirsts` on `libc++_shared.so`, and is it
> actually safe? Will one SDK crash with `UnsatisfiedLinkError` on a missing
> `DT_NEEDED` library, corrupt the heap from mixed C++ STLs, or interpose
> another library's global symbols?"*

```sh
python -I -B skills/so-clash/scripts/so_clash.py sdk-a.aar sdk-b.aar
python -I -B skills/so-clash/scripts/so_clash.py app-release.apk --format markdown
python -I -B skills/so-clash/scripts/so_clash.py jni_dir/ extra.aar --abi arm64-v8a --out report.json
```

## Rules

| Rule | Severity | Blocking | Detection |
| --- | --- | --- | --- |
| `SC101` | `high` | Yes | Duplicate `(<abi>, <name>.so)` across inputs with **different** SHA-256 hashes. Reports pairwise exported symbol diffs (`missing_from_a`, `missing_from_b`), `soname_diff`, and `dt_needed` diffs. Explicitly warns against blindly applying `pickFirsts`. |
| `SC102` | `info` | No | Duplicate `(<abi>, <name>.so)` across inputs with **identical** SHA-256 hashes. Emits a provably safe `packaging.jniLibs.pickFirsts` Kotlin DSL snippet. |
| `SC201` | `high` | Yes | **C++ STL runtime mixing risk** (static ELF heuristic): `libc++_shared.so` is bundled or required via `DT_NEEDED` in the same ABI alongside another `.so` that exports libc++/C++ runtime symbols without declaring `DT_NEEDED: libc++_shared.so` (or alongside legacy shared runtimes such as `libgnustl_shared.so` / `libstlport_shared.so`). |
| `SC202` | `high` | Yes | **Missing `DT_NEEDED` library** (`UnsatisfiedLinkError` risk): a `.so` requires a shared library neither packaged for that ABI nor in the Android NDK/system public library allowlist (or `--allow-needed`). |
| `SC203` | `high` | Yes | **Cross-library strong global symbol collision**: two *different* `.so` basenames in the same ABI both export the same non-weak (`STB_GLOBAL`) `STT_FUNC`/`STT_OBJECT` default-visibility symbol (excluding per-library boilerplate such as `JNI_OnLoad`, `JNI_OnUnload`, `_init`, `_fini`, `_end`). |

## Three-State Exit Contract

| Exit | `status` | Meaning |
| --- | --- | --- |
| `0` | `clean` | No blocking clash or link-risk findings (`SC102` safe duplicates alone remain exit `0`) |
| `1` | `clash` | One or more blocking findings (`SC101`, `SC201`, `SC202`, `SC203`) detected |
| `2` | `unable` | Invalid arguments, missing/corrupt/unsafe input (zip-slip, duplicate member, encryption, symlink, zip-bomb, invalid ELF), or create-only `--out` already exists |

## Security & Honest Boundaries

- **Pure stdlib & offline**: Zero third-party runtime packages, zero network calls, zero native code execution, zero edits to input files.
- **Fail-closed archive guards**: Rejects `..` path traversal, symlinks/reparse points, encrypted entries, unsupported compression methods, duplicate ZIP members, oversized entries, and abnormal compression ratios.
- **Static ELF heuristic limits**: `SC201` inspects `.dynsym` (falling back to `PT_DYNAMIC` + `DT_HASH`/`DT_GNU_HASH` for stripped libraries). A statically linked SDK built with `-fvisibility=hidden` and `-Wl,--exclude-libs,ALL` may not expose STL symbols in `.dynsym`, so absence of `SC201` does not prove a single C++ runtime. Dynamic linking (`dlopen`, `LD_LIBRARY_PATH`, API-level system library differences, split APKs) still requires Android device verification.

Run tests and offline demo from the Toolkit repository root:

```sh
python -B -m unittest discover -s skills/so-clash/tests -v
python -B skills/so-clash/examples/run_demo.py
```
