---
name: ghost-16k
description: Deterministically attribute unaligned 4 KB 64-bit .so native libraries inside an APK/AAB (or apk-page-size-check JSON report) back to the owning Maven AAR in local Gradle cache, reconstruct the full transitive dependency chain from ./gradlew :app:dependencies or gradle.lockfile, locate exact project file:line declarations, and detect verified 16 KB aligned upgrades already present in the local cache.
license: MIT
---

# Ghost-16K (16 KB Ghost-Dependency Attributor)

Offline, pure Python 3.11+ standard-library CLI and Agent Skill that answers the
hardest Android 15+ 16 KB page-size question in seconds:

> *"Which third-party transitive Maven dependency pulled this unaligned 4 KB
> `.so` into my APK/AAB, which line of my `build.gradle.kts` /
> `libs.versions.toml` brought it in, and is a 16 KB-aligned upgrade already
> sitting in my local Gradle cache?"*

```sh
python -I -B skills/ghost-16k/scripts/ghost_16k.py app-release.aab \
  --deps deps.txt \
  --gradle-cache ~/.gradle/caches \
  --project /path/to/android-project

python -I -B skills/ghost-16k/scripts/ghost_16k.py \
  --page-size-report apk-report.json \
  --deps gradle.lockfile \
  --aar-dir /path/to/local-aars \
  --format markdown \
  --out /path/to/new-report-dir
```

## Capabilities

1. **Pure-Stdlib ELF64 & ZIP Alignment Inspection**:
   - Inspects `.apk` (`lib/<abi>/*.so`) and `.aab` (`<module>/lib/<abi>/*.so`,
     e.g. `base/lib/arm64-v8a/*.so`) directly without external binaries, or
     consumes an existing `--page-size-report <json>` from `check_apk.py`.
   - Parses little-endian ELF64 headers and `PT_LOAD` program headers to detect
     `p_align < 16384`, non-power-of-two alignments, and `(p_offset - p_vaddr)
     % p_align != 0`, plus uncompressed APK `ZIP_STORED` 16 KB offset checks.
2. **Read-Only Local Gradle Cache & AAR Ownership Index**:
   - Scans `--gradle-cache` (`modules-2/files-2.1/<group>/<artifact>/<version>/<hash>/*.aar`)
     and/or flat `--aar-dir` directories without following symlinks or mutating
     any files.
   - Attributes each failing `.so` with explicit `match_confidence`:
     - `exact_sha256` (filename + ABI + exact SHA-256 byte match)
     - `filename_abi_fallback` (filename + ABI match when stripped or re-linked)
     - `unmatched` (explicitly reported when no AAR in scanned caches owns it)
3. **Transitive Dependency Chain Reconstruction (`--deps`)**:
   - Parses standard `./gradlew :app:dependencies` ASCII trees (`+---`, `\---`,
     `|`, `->` version conflict resolution, `(*)` omitted previously expanded
     subtrees) and/or `gradle.lockfile`.
   - Reconstructs the full chain: `root:dep:ver -> mid:dep:ver -> offending:dep:ver`.
4. **Read-Only Project `file:line` Declaration Correlation (`--project`)**:
   - Correlates the root dependency back to exact `file:line` declarations in
     `gradle/libs.versions.toml` (`[libraries]` and `[versions]`) and
     `build.gradle` / `build.gradle.kts` (direct string coordinates and Version
     Catalog `libs.*` accessors).
5. **Local Cache Upgrade Radar**:
   - Checks whether the same `group:artifact` already exists at a higher version
     in `--gradle-cache` / `--aar-dir` whose 64-bit `.so` entries **all** pass
     16 KB ELF64 alignment.
   - Emits `upgrade_verified_in_local_cache` with the exact target version and
     Gradle constraint snippet when found; otherwise emits
     `check_vendor_release_or_exclude` with a targeted Gradle `exclude` snippet.
6. **Host-Path Redaction & Create-Only Output**:
   - Automatically redacts `C:\Users\*`, `/Users/*`, and `/home/*` to
     `<USER_HOME>` across JSON, Markdown, and error outputs.
   - `--out` is strictly create-only, rejects symlinks/reparse points and `..`
     segments, and refuses to write inside read-only input directories.

## Three-State Exit Contract

| Exit | `status` | Meaning |
| --- | --- | --- |
| `0` | `aligned` | All inspected 64-bit `.so` files satisfy 16 KB alignment (or `checked_elf64_count: 0`) |
| `1` | `unaligned` | One or more 64-bit `.so` files fail 16 KB ELF/ZIP alignment (attribution report emitted) |
| `2` | `unable` | Invalid arguments, missing/symlink/corrupt input, both or neither target supplied, or create-only `--out` already exists |

## Honest Boundaries

- **100% offline & read-only**: Never runs Gradle, never downloads Maven
  metadata, and never edits project or cache files.
- **Static evidence only**: Local Cache Upgrade Radar verifies static ELF64
  `PT_LOAD` alignment of cached AARs, not API compatibility, APK ZIP alignment,
  or Android 15+ device runtime behavior. Re-validate rebuilt APKs with
  `check_apk.py`, `pageguard.py`, and 16 KB device testing.

Run tests and offline demo from the Toolkit repository root:

```sh
python -B -m unittest discover -s skills/ghost-16k/tests -v
python -B skills/ghost-16k/examples/run_demo.py
```
