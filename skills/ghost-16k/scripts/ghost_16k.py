#!/usr/bin/env python3
"""16 KB Ghost-Dependency Attributor (ghost-16k).

Pure Python 3.11+ standard-library, 100% offline, strictly read-only CLI that
inspects an APK/AAB (or apk-page-size-check JSON report) for 64-bit native
libraries violating Android's 16 KB ELF PT_LOAD alignment requirement, traces
each unaligned .so back to its owning Maven coordinate in local Gradle cache /
AAR directories, reconstructs the full transitive dependency chain from
`./gradlew :app:dependencies` or `gradle.lockfile`, correlates the root
dependency to exact `file:line` declarations in `gradle/libs.versions.toml` and
`build.gradle(.kts)`, and runs a Local Cache Upgrade Radar to check whether a
higher version in the local cache already ships 16 KB aligned native libraries.
"""

from __future__ import annotations

import argparse
import hashlib
import io
import json
import os
from pathlib import Path
import re
import stat
import struct
import sys
import tomllib
from typing import Any
from zipfile import ZIP_DEFLATED, ZIP_STORED, BadZipFile, ZipFile
from zlib import error as ZlibError


SCHEMA_VERSION = 1
TOOL_NAME = "ghost-16k"
PAGE_SIZE = 16 * 1024

ELF64_MACHINES = {"arm64-v8a": 183, "x86_64": 62}
ABI32 = {"armeabi-v7a", "x86"}
ELF64_HEADER = struct.Struct("<16sHHIQQQIHHHHHH")
ELF64_PROGRAM_HEADER = struct.Struct("<II6Q")
ZIP_LOCAL_HEADER = struct.Struct("<4s5H3I2H")

MAX_TEXT_FILE_BYTES = 16 * 1024 * 1024
MAX_PROJECT_FILE_BYTES = 1 * 1024 * 1024
MAX_AAR_BYTES = 256 * 1024 * 1024
MAX_ARTIFACT_BYTES = 1024 * 1024 * 1024
MAX_SCANNED_AARS = 2000
MAX_PROJECT_FILES = 64

INPUT_ERRORS = (OSError, ValueError, BadZipFile, RuntimeError, EOFError, ZlibError)

# Host path redaction patterns (Windows, macOS, Linux, file:// URIs).
WIN_USER_PATH_RE = re.compile(
    r"(?i)(?:file:///)?[A-Za-z]:[/\\]Users[/\\][^/\\\s\"':,;()\[\]{}<>|]+"
)
MAC_USER_PATH_RE = re.compile(r"(?:file://)?/Users/[^/\s\"':,;()\[\]{}<>|]+")
LINUX_USER_PATH_RE = re.compile(r"(?:file://)?/home/[^/\s\"':,;()\[\]{}<>|]+")

SKIP_PROJECT_DIRS = {
    ".git",
    ".gradle",
    ".idea",
    ".cxx",
    "build",
    "node_modules",
    "__pycache__",
    "dist",
    "out",
}

CONFIG_PRIORITY = (
    "releaseruntimeclasspath",
    "debugruntimeclasspath",
    "runtimeclasspath",
    "releasecompileclasspath",
    "debugcompileclasspath",
    "compileclasspath",
    "implementation",
    "api",
)

DEPS_CONFIG_HEADER_RE = re.compile(
    r"^([A-Za-z][A-Za-z0-9_]*)(?:\s+-\s+.+)?$"
)
DEPS_TREE_LINE_RE = re.compile(r"^([|+\\ -]*)([+\\]---)\s+(.+?)\s*$")
COORD_TOKEN_RE = re.compile(
    r"^([A-Za-z0-9_.-]+):([A-Za-z0-9_.-]+):([^\s()]+)(?:\s*->\s*([^\s()]+))?"
)
COORD_REQ_ARROW_RE = re.compile(
    r"^([A-Za-z0-9_.-]+):([A-Za-z0-9_.-]+)\s*->\s*([^\s()]+)"
)
LOCKFILE_LINE_RE = re.compile(
    r"^([A-Za-z0-9_.-]+):([A-Za-z0-9_.-]+):([^\s=]+)=([^\s]*)$"
)
FLAT_AAR_NAME_RE = re.compile(r"^(.+?)-(\d+(?:\.[A-Za-z0-9_+-]+)*)\.aar$", re.IGNORECASE)
DOUBLE_UNDERSCORE_AAR_RE = re.compile(
    r"^([A-Za-z0-9_.-]+)__([A-Za-z0-9_.-]+)__([^\s/\\]+)\.aar$", re.IGNORECASE
)


class UnableError(ValueError):
    """Raised when inputs, options, or safety boundaries prevent analysis (exit 2)."""


class _SafeArgumentParser(argparse.ArgumentParser):
    """Raise UnableError instead of printing raw argparse usage and exiting."""

    def error(self, message: str) -> None:  # pragma: no cover - exercised via CLI
        raise UnableError(message)


def redact_host_paths(text: str) -> str:
    """Replace local Windows/macOS/Linux user home prefixes with <USER_HOME>."""
    if not text:
        return text
    redacted = WIN_USER_PATH_RE.sub(
        lambda m: (
            "file:///<USER_HOME>"
            if m.group(0).lower().startswith("file:///")
            else "<USER_HOME>"
        ),
        text,
    )
    redacted = MAC_USER_PATH_RE.sub(
        lambda m: (
            "file://<USER_HOME>"
            if m.group(0).startswith("file://")
            else "<USER_HOME>"
        ),
        redacted,
    )
    redacted = LINUX_USER_PATH_RE.sub(
        lambda m: (
            "file://<USER_HOME>"
            if m.group(0).startswith("file://")
            else "<USER_HOME>"
        ),
        redacted,
    )
    return redacted


def _is_reparse_point(path: Path) -> bool:
    try:
        info = os.lstat(path)
    except OSError:
        return False
    attrs = getattr(info, "st_file_attributes", 0)
    reparse_flag = getattr(stat, "FILE_ATTRIBUTE_REPARSE_POINT", 0)
    return bool(reparse_flag and (attrs & reparse_flag))


def _is_link_or_reparse(path: Path) -> bool:
    return path.is_symlink() or _is_reparse_point(path)


def _reject_links_on_path(path: Path, stop_at: Path | None = None) -> None:
    """Reject symlinks and Windows reparse points on path and ancestors up to stop_at."""
    current = path
    visited: set[Path] = set()
    while current not in visited:
        visited.add(current)
        if _is_link_or_reparse(current):
            raise UnableError(
                f"Symlinks and reparse points are not allowed: {redact_host_paths(str(current))}"
            )
        if stop_at is not None and current == stop_at:
            break
        parent = current.parent
        if parent == current:
            break
        current = parent


def _within(path: Path, root: Path) -> bool:
    return path == root or root in path.parents


def _validate_regular_file(
    path: Path, max_bytes: int, label: str, stop_at: Path | None = None
) -> Path:
    if ".." in path.parts:
        raise UnableError(f"{label} must not contain parent '..' segments.")
    abs_path = path.absolute()
    _reject_links_on_path(abs_path, stop_at=stop_at)
    try:
        st = abs_path.stat()
    except OSError as exc:
        raise UnableError(
            f"{label} could not be read: {redact_host_paths(str(path))}"
        ) from exc
    if not stat.S_ISREG(st.st_mode):
        raise UnableError(
            f"{label} must be a regular file: {redact_host_paths(str(path))}"
        )
    if st.st_size > max_bytes:
        raise UnableError(
            f"{label} exceeds size limit ({max_bytes} bytes): {redact_host_paths(str(path))}"
        )
    return abs_path


def _read_regular_file(
    path: Path, max_bytes: int, label: str, stop_at: Path | None = None
) -> bytes:
    abs_path = _validate_regular_file(path, max_bytes, label, stop_at=stop_at)
    try:
        with abs_path.open("rb") as handle:
            data = handle.read(max_bytes + 1)
    except OSError as exc:
        raise UnableError(
            f"{label} could not be opened: {redact_host_paths(str(path))}"
        ) from exc
    if len(data) > max_bytes:
        raise UnableError(
            f"{label} exceeds size limit ({max_bytes} bytes): {redact_host_paths(str(path))}"
        )
    return data


def _validate_directory(path: Path, label: str) -> Path:
    if ".." in path.parts:
        raise UnableError(f"{label} must not contain parent '..' segments.")
    abs_path = path.absolute()
    _reject_links_on_path(abs_path)
    try:
        st = abs_path.stat()
    except OSError as exc:
        raise UnableError(
            f"{label} could not be accessed: {redact_host_paths(str(path))}"
        ) from exc
    if not stat.S_ISDIR(st.st_mode):
        raise UnableError(
            f"{label} must be a directory: {redact_host_paths(str(path))}"
        )
    return abs_path


def _read_exact(stream: io.BufferedIOBase | Any, size: int) -> bytes:
    data = stream.read(size)
    if len(data) != size:
        raise ValueError("Truncated header.")
    return data


def _stream_sha256(stream: Any) -> str:
    digest = hashlib.sha256()
    for block in iter(lambda: stream.read(1024 * 1024), b""):
        digest.update(block)
    return digest.hexdigest()


def inspect_elf64_bytes(
    data: bytes, expected_machine: int
) -> tuple[str, int | None, list[dict[str, int]], str | None]:
    """Parse little-endian ELF64 PT_LOAD segments and evaluate 16 KB alignment.

    Returns (status, min_p_align, load_issues, error_or_none) where status is
    'pass', 'fail', or 'invalid'.
    """
    size = len(data)
    if size < ELF64_HEADER.size:
        return "invalid", None, [], "Truncated ELF64 header."
    header = ELF64_HEADER.unpack_from(data, 0)
    ident, kind, actual_machine, version, _, phoff, _, _, ehsize, phentsize, phnum, *_ = header
    if (
        ident[:7] != b"\x7fELF\x02\x01\x01"
        or kind != 3
        or version != 1
        or actual_machine != expected_machine
        or ehsize != ELF64_HEADER.size
    ):
        return (
            "invalid",
            None,
            [],
            "Expected a little-endian ELF64 shared object matching the entry ABI.",
        )
    if (
        not 0 < phnum < 0xFFFF
        or phentsize != ELF64_PROGRAM_HEADER.size
        or phoff < ehsize
        or phoff + phnum * phentsize > size
    ):
        return "invalid", None, [], "Invalid or unsupported ELF program header table."

    loads = 0
    min_align: int | None = None
    issues: list[dict[str, int]] = []
    for index in range(phnum):
        pos = phoff + index * phentsize
        p_type, _, offset, vaddr, _, filesz, memsz, alignment = ELF64_PROGRAM_HEADER.unpack_from(
            data, pos
        )
        if p_type != 1:  # PT_LOAD
            continue
        loads += 1
        if filesz > memsz or offset + filesz > size:
            return (
                "invalid",
                min_align,
                issues,
                f"PT_LOAD program header {index} has an invalid file range.",
            )
        if min_align is None or alignment < min_align:
            min_align = alignment
        if (
            alignment < PAGE_SIZE
            or alignment == 0
            or (alignment & (alignment - 1)) != 0
            or (offset - vaddr) % alignment != 0
        ):
            issues.append(
                {
                    "program_header": index,
                    "p_align": alignment,
                    "p_offset": offset,
                    "p_vaddr": vaddr,
                }
            )
    if not loads:
        return "invalid", None, [], "ELF has no PT_LOAD segments."
    return ("fail" if issues else "pass"), min_align, issues, None


def _zip_data_offset(handle: Any, entry: Any) -> int:
    handle.seek(entry.header_offset)
    fields = ZIP_LOCAL_HEADER.unpack(_read_exact(handle, ZIP_LOCAL_HEADER.size))
    (
        signature,
        _,
        flags,
        compression,
        _,
        _,
        crc,
        compressed_size,
        size,
        name_length,
        extra_length,
    ) = fields
    if entry.compress_type not in (ZIP_STORED, ZIP_DEFLATED):
        raise ValueError("Unsupported ZIP compression method.")
    if signature != b"PK\x03\x04" or flags != entry.flag_bits or compression != entry.compress_type:
        raise ValueError("ZIP local header does not match central directory.")
    if not (flags & 8):
        if (crc, compressed_size, size) != (entry.CRC, entry.compress_size, entry.file_size):
            raise ValueError("ZIP local header sizes or CRC do not match central directory.")
    if compression == ZIP_STORED and entry.compress_size != entry.file_size:
        raise ValueError("Stored ZIP entry has inconsistent sizes.")
    return entry.header_offset + ZIP_LOCAL_HEADER.size + name_length + extra_length


def _parse_artifact_so_entry(filename: str, is_aab: bool) -> tuple[str, str] | None:
    """Return (abi, so_name) if filename is a native library entry in APK or AAB."""
    parts = filename.split("/")
    if not is_aab:
        if len(parts) == 3 and parts[0] == "lib" and parts[2].endswith(".so"):
            return parts[1], parts[2]
        return None
    # AAB layout: <module>/lib/<abi>/<name>.so (e.g. base/lib/arm64-v8a/libfoo.so)
    if len(parts) == 4 and parts[1] == "lib" and parts[3].endswith(".so"):
        return parts[2], parts[3]
    # Also tolerate top-level lib/<abi>/<name>.so if present
    if len(parts) == 3 and parts[0] == "lib" and parts[2].endswith(".so"):
        return parts[1], parts[2]
    return None


def inspect_target_artifact(artifact_path: Path) -> dict[str, Any]:
    """Read-only inspection of an APK or AAB for 64-bit 16 KB ELF/ZIP alignment."""
    abs_path = _validate_regular_file(artifact_path, MAX_ARTIFACT_BYTES, "Target artifact")
    suffix = abs_path.suffix.lower()
    if suffix not in (".apk", ".aab"):
        raise UnableError("Target artifact must be an .apk or .aab file.")
    is_aab = suffix == ".aab"

    libraries: list[dict[str, Any]] = []
    try:
        with abs_path.open("rb") as handle:
            artifact_sha256 = _stream_sha256(handle)
            handle.seek(0)
            with ZipFile(handle) as archive:
                entries = archive.infolist()
                names = {entry.filename for entry in entries}
                if is_aab:
                    has_aab_marker = (
                        "BundleConfig.pb" in names
                        or "base/manifest/AndroidManifest.xml" in names
                        or any(n.endswith("/manifest/AndroidManifest.xml") for n in names)
                    )
                    if not has_aab_marker:
                        raise UnableError(
                            "AAB archive is missing BundleConfig.pb and module AndroidManifest.xml."
                        )
                else:
                    if "AndroidManifest.xml" not in names:
                        raise UnableError("APK archive is missing AndroidManifest.xml.")

                seen: set[str] = set()
                for entry in entries:
                    if entry.filename in seen:
                        raise UnableError(f"Duplicate archive entry: {entry.filename}")
                    seen.add(entry.filename)
                    parsed = _parse_artifact_so_entry(entry.filename, is_aab)
                    if parsed is None:
                        continue
                    abi, so_name = parsed
                    if abi not in ELF64_MACHINES:
                        continue

                    offset = _zip_data_offset(handle, entry)
                    with archive.open(entry) as stream:
                        so_bytes = stream.read()
                    so_sha256 = hashlib.sha256(so_bytes).hexdigest()
                    elf_status, min_align, issues, err = inspect_elf64_bytes(
                        so_bytes, ELF64_MACHINES[abi]
                    )
                    if elf_status == "invalid":
                        raise UnableError(
                            f"Invalid ELF64 library {entry.filename}: {err}"
                        )

                    if is_aab:
                        zip_status = "not_applicable_aab"
                        zip_offset: int | None = None
                    elif entry.compress_type == ZIP_STORED:
                        zip_status = "fail" if (offset % PAGE_SIZE) != 0 else "pass"
                        zip_offset = offset
                    else:
                        zip_status = "compressed"
                        zip_offset = None

                    libraries.append(
                        {
                            "so_path": entry.filename,
                            "abi": abi,
                            "so_name": so_name,
                            "so_sha256": so_sha256,
                            "elf_status": elf_status,
                            "min_p_align": min_align,
                            "load_issues": issues,
                            "zip_status": zip_status,
                            "zip_data_offset": zip_offset,
                        }
                    )
    except UnableError:
        raise
    except INPUT_ERRORS as exc:
        raise UnableError(
            f"Could not inspect artifact {redact_host_paths(str(artifact_path))}: {exc}"
        ) from exc

    return {
        "mode": "artifact",
        "source": redact_host_paths(abs_path.name),
        "artifact_type": "aab" if is_aab else "apk",
        "sha256": artifact_sha256,
        "libraries": libraries,
    }


def inspect_page_size_report(report_path: Path) -> dict[str, Any]:
    """Load an existing apk-page-size-check (check_apk.py) JSON report."""
    raw = _read_regular_file(report_path, MAX_TEXT_FILE_BYTES, "Page-size report")
    report_sha256 = hashlib.sha256(raw).hexdigest()
    try:
        payload = json.loads(raw.decode("utf-8-sig"))
    except (ValueError, UnicodeError) as exc:
        raise UnableError(f"Page-size report is not valid UTF-8 JSON: {exc}") from exc

    if not isinstance(payload, dict) or not isinstance(payload.get("libraries"), list):
        raise UnableError(
            "Page-size report must be a JSON object containing a 'libraries' array."
        )

    if payload.get("status") == "invalid":
        raise UnableError(
            f"Supplied page-size report has status='invalid': {redact_host_paths(str(payload.get('error', 'unknown')))}"
        )

    libraries: list[dict[str, Any]] = []
    for item in payload["libraries"]:
        if not isinstance(item, dict):
            raise UnableError("Page-size report contains a non-object library entry.")
        abi = item.get("abi")
        entry_name = item.get("entry")
        if not isinstance(abi, str) or not isinstance(entry_name, str):
            raise UnableError("Page-size report library entry missing 'entry' or 'abi'.")
        if abi not in ELF64_MACHINES:
            continue
        elf_status = item.get("elf", "unchecked")
        zip_status = item.get("zip", "unchecked")
        if elf_status == "invalid" or zip_status == "invalid":
            raise UnableError(
                f"Page-size report marks {entry_name} as invalid."
            )
        load_issues = item.get("load_issues") or []
        min_align: int | None = None
        for issue in load_issues:
            if isinstance(issue, dict) and isinstance(issue.get("p_align"), int):
                pa = issue["p_align"]
                if min_align is None or pa < min_align:
                    min_align = pa
        if min_align is None and elf_status == "pass":
            min_align = PAGE_SIZE
        origin = item.get("origin") if isinstance(item.get("origin"), dict) else {}
        so_sha256 = origin.get("sha256") if isinstance(origin.get("sha256"), str) else None
        so_name = entry_name.rsplit("/", 1)[-1]
        libraries.append(
            {
                "so_path": entry_name,
                "abi": abi,
                "so_name": so_name,
                "so_sha256": so_sha256,
                "elf_status": elf_status,
                "min_p_align": min_align,
                "load_issues": load_issues,
                "zip_status": zip_status,
                "zip_data_offset": item.get("zip_data_offset"),
            }
        )

    return {
        "mode": "page_size_report",
        "source": redact_host_paths(report_path.name),
        "artifact_type": "page_size_report",
        "sha256": report_sha256,
        "libraries": libraries,
    }


def _parse_version_key(version: str) -> tuple[tuple[tuple[int, Any], ...], int, tuple[tuple[int, Any], ...]]:
    """SemVer-aware version sort key where release > pre-release for same numeric core."""
    clean = version.strip()
    if "-" in clean:
        core_str, pre_str = clean.split("-", 1)
        is_release = 0
    else:
        core_str, pre_str = clean, ""
        is_release = 1

    def _tokenize(part: str) -> tuple[tuple[int, Any], ...]:
        tokens: list[tuple[int, Any]] = []
        for piece in re.split(r"[._+]+", part):
            if not piece:
                continue
            for sub in re.findall(r"\d+|[A-Za-z]+", piece):
                if sub.isdigit():
                    tokens.append((1, int(sub)))
                else:
                    tokens.append((0, sub.lower()))
        return tuple(tokens)

    return (_tokenize(core_str), is_release, _tokenize(pre_str))


def _split_coord(coord: str) -> tuple[str, str, str] | None:
    parts = coord.split(":")
    if len(parts) != 3 or any(not p for p in parts):
        return None
    return parts[0], parts[1], parts[2]


def _extract_pom_properties_coord(archive: ZipFile) -> str | None:
    for name in archive.namelist():
        if name.startswith("META-INF/maven/") and name.endswith("/pom.properties"):
            try:
                text = archive.read(name).decode("utf-8", errors="replace")
            except INPUT_ERRORS:
                continue
            props: dict[str, str] = {}
            for line in text.splitlines():
                line = line.strip()
                if not line or line.startswith("#") or "=" not in line:
                    continue
                k, v = line.split("=", 1)
                props[k.strip()] = v.strip()
            g, a, v = props.get("groupId"), props.get("artifactId"), props.get("version")
            if g and a and v:
                return f"{g}:{a}:{v}"
    return None


def _infer_aar_coordinate(
    aar_path: Path, base_dir: Path, is_gradle_cache: bool, archive: ZipFile
) -> tuple[str, str, str, str]:
    """Return (coordinate, group, artifact, version) for an AAR file."""
    rel_parts = aar_path.relative_to(base_dir).parts

    # Standard Gradle cache: .../files-2.1/<group>/<artifact>/<version>/<hash>/<file>.aar
    if is_gradle_cache:
        if "files-2.1" in rel_parts:
            idx = rel_parts.index("files-2.1")
            tail = rel_parts[idx + 1 :]
            if len(tail) >= 4:
                group, artifact, version = tail[0], tail[1], tail[2]
                return f"{group}:{artifact}:{version}", group, artifact, version
        # If base_dir itself IS files-2.1: <group>/<artifact>/<version>/<hash>/<file>.aar
        if len(rel_parts) >= 4:
            group, artifact, version = rel_parts[0], rel_parts[1], rel_parts[2]
            return f"{group}:{artifact}:{version}", group, artifact, version

    # Check pom.properties embedded in the AAR
    pom_coord = _extract_pom_properties_coord(archive)
    if pom_coord:
        parsed = _split_coord(pom_coord)
        if parsed:
            return pom_coord, parsed[0], parsed[1], parsed[2]

    # Flat AAR dir may also use <group>/<artifact>/<version>/<file>.aar
    if len(rel_parts) >= 4:
        group, artifact, version = rel_parts[-4], rel_parts[-3], rel_parts[-2]
        if "." in group and re.search(r"\d", version):
            return f"{group}:{artifact}:{version}", group, artifact, version

    # Double-underscore convention: group__artifact__version.aar
    m_du = DOUBLE_UNDERSCORE_AAR_RE.match(aar_path.name)
    if m_du:
        g, a, v = m_du.group(1), m_du.group(2), m_du.group(3)
        return f"{g}:{a}:{v}", g, a, v

    # Fallback filename: <artifact>-<version>.aar
    m_flat = FLAT_AAR_NAME_RE.match(aar_path.name)
    if m_flat:
        a, v = m_flat.group(1), m_flat.group(2)
        g = "local.aar"
        return f"{g}:{a}:{v}", g, a, v

    stem = aar_path.stem
    return f"local.aar:{stem}:0.0.0", "local.aar", stem, "0.0.0"


def _walk_aars_no_symlinks(root: Path, max_count: int) -> list[Path]:
    """Recursively discover .aar files under root without following symlinks/reparse points."""
    found: list[Path] = []
    stack = [root]
    while stack:
        current = stack.pop()
        try:
            entries = sorted(os.scandir(current), key=lambda e: e.name)
        except OSError:
            continue
        subdirs: list[Path] = []
        for entry in entries:
            entry_path = Path(entry.path)
            if _is_link_or_reparse(entry_path):
                continue
            try:
                is_dir = entry.is_dir(follow_symlinks=False)
                is_file = entry.is_file(follow_symlinks=False)
            except OSError:
                continue
            if is_dir:
                subdirs.append(entry_path)
            elif is_file and entry.name.lower().endswith(".aar"):
                found.append(entry_path)
                if len(found) >= max_count:
                    return found
        stack.extend(reversed(subdirs))
    return found


def scan_aar_sources(
    gradle_cache_dirs: list[Path], aar_dirs: list[Path]
) -> dict[str, Any]:
    """Scan local Gradle cache and flat AAR directories (strictly read-only)."""
    by_sha: dict[tuple[str, str, str], list[dict[str, Any]]] = {}
    by_name: dict[tuple[str, str], list[dict[str, Any]]] = {}
    by_ga: dict[str, list[dict[str, Any]]] = {}
    scanned_count = 0
    warnings: list[str] = []

    sources: list[tuple[Path, bool]] = []
    for d in gradle_cache_dirs:
        abs_d = _validate_directory(d, "--gradle-cache")
        # Prefer modules-2/files-2.1 if present inside standard GRADLE_USER_HOME/caches
        candidates = [
            abs_d / "caches" / "modules-2" / "files-2.1",
            abs_d / "modules-2" / "files-2.1",
            abs_d / "files-2.1",
        ]
        scan_root = abs_d
        for cand in candidates:
            if cand.exists() and not _is_link_or_reparse(cand) and cand.is_dir():
                scan_root = cand
                break
        sources.append((scan_root, True))

    for d in aar_dirs:
        abs_d = _validate_directory(d, "--aar-dir")
        sources.append((abs_d, False))

    for base_dir, is_gradle_cache in sources:
        remaining = MAX_SCANNED_AARS - scanned_count
        if remaining <= 0:
            warnings.append(f"Reached max AAR scan cap ({MAX_SCANNED_AARS}).")
            break
        aar_paths = _walk_aars_no_symlinks(base_dir, remaining)
        for aar_path in aar_paths:
            scanned_count += 1
            try:
                st = aar_path.stat()
                if st.st_size > MAX_AAR_BYTES:
                    warnings.append(
                        f"Skipped oversized AAR: {redact_host_paths(str(aar_path))}"
                    )
                    continue
                with ZipFile(aar_path) as archive:
                    coord, group, artifact, version = _infer_aar_coordinate(
                        aar_path, base_dir, is_gradle_cache, archive
                    )
                    ga = f"{group}:{artifact}"
                    safe_aar_path = redact_host_paths(aar_path.as_posix())
                    so_records: list[dict[str, Any]] = []
                    all_64_aligned = True
                    elf64_count = 0

                    for entry in archive.infolist():
                        parts = entry.filename.split("/")
                        if (
                            len(parts) != 3
                            or parts[0] != "jni"
                            or not parts[2].endswith(".so")
                        ):
                            continue
                        abi, so_name = parts[1], parts[2]
                        if abi not in ELF64_MACHINES:
                            continue
                        elf64_count += 1
                        with archive.open(entry) as stream:
                            so_bytes = stream.read()
                        so_sha = hashlib.sha256(so_bytes).hexdigest()
                        elf_status, min_align, _, _ = inspect_elf64_bytes(
                            so_bytes, ELF64_MACHINES[abi]
                        )
                        if elf_status != "pass":
                            all_64_aligned = False
                        rec = {
                            "coordinate": coord,
                            "group": group,
                            "artifact": artifact,
                            "version": version,
                            "aar_path": safe_aar_path,
                            "aar_entry": entry.filename,
                            "abi": abi,
                            "so_name": so_name,
                            "so_sha256": so_sha,
                            "elf_status": elf_status,
                            "min_p_align": min_align,
                        }
                        so_records.append(rec)
                        by_sha.setdefault((abi, so_name, so_sha), []).append(rec)
                        by_name.setdefault((abi, so_name), []).append(rec)

                    by_ga.setdefault(ga, []).append(
                        {
                            "coordinate": coord,
                            "group": group,
                            "artifact": artifact,
                            "version": version,
                            "aar_path": safe_aar_path,
                            "elf64_count": elf64_count,
                            "all_64bit_so_aligned_16kb": (elf64_count > 0 and all_64_aligned),
                            "so_names": sorted({r["so_name"] for r in so_records}),
                            "so_records": so_records,
                        }
                    )
            except INPUT_ERRORS:
                warnings.append(
                    f"Skipped unreadable AAR: {redact_host_paths(str(aar_path))}"
                )
                continue

    return {
        "by_sha": by_sha,
        "by_name": by_name,
        "by_ga": by_ga,
        "scanned_aar_count": scanned_count,
        "warnings": warnings,
    }


def _config_rank(config_name: str) -> tuple[int, str]:
    low = config_name.lower()
    for idx, key in enumerate(CONFIG_PRIORITY):
        if low == key or low.endswith(key):
            return (idx, low)
    return (len(CONFIG_PRIORITY), low)


def _parse_gradle_node(raw_node: str) -> tuple[str | None, str | None, bool]:
    """Parse a Gradle dependency tree node text.

    Returns (resolved_coord_or_label, group_artifact_or_none, omitted_marker).
    """
    omitted = "(*)" in raw_node
    cleaned = re.sub(r"\s+\((?:\*|c|n)\)\s*$", "", raw_node).strip()
    cleaned = re.sub(r"\s+\((?:\*|c|n)\)", "", cleaned).strip()

    if cleaned.startswith("project "):
        return cleaned, None, omitted

    m = COORD_TOKEN_RE.match(cleaned)
    if m:
        group, artifact, req_ver, res_ver = m.group(1), m.group(2), m.group(3), m.group(4)
        # Handle `{strictly 1.2.0} -> 1.2.0` or standard `1.2.0 -> 1.4.0`
        version = res_ver if res_ver else req_ver
        return f"{group}:{artifact}:{version}", f"{group}:{artifact}", omitted

    # Handle `group:artifact -> version` (BOM / constraint managed version)
    m2 = COORD_REQ_ARROW_RE.match(cleaned)
    if m2:
        group, artifact, res_ver = m2.group(1), m2.group(2), m2.group(3)
        return f"{group}:{artifact}:{res_ver}", f"{group}:{artifact}", omitted

    # Handle `group:artifact:{strictly X} -> Y`
    m3 = re.match(
        r"^([A-Za-z0-9_.-]+):([A-Za-z0-9_.-]+):\{[^}]+\}\s*->\s*([^\s()]+)",
        cleaned,
    )
    if m3:
        group, artifact, res_ver = m3.group(1), m3.group(2), m3.group(3)
        return f"{group}:{artifact}:{res_ver}", f"{group}:{artifact}", omitted

    return None, None, omitted


def parse_dependencies_file(deps_path: Path) -> dict[str, Any]:
    """Parse `./gradlew :app:dependencies` ASCII tree and/or `gradle.lockfile`."""
    raw = _read_regular_file(deps_path, MAX_TEXT_FILE_BYTES, "Dependencies input")
    text = raw.decode("utf-8-sig", errors="replace")

    # Map exact coord -> list of (config_name, chain)
    chains_by_coord: dict[str, list[tuple[str, list[str]]]] = {}
    chains_by_ga: dict[str, list[tuple[str, list[str]]]] = {}
    # For (*) omitted subtrees: record children graph per configuration
    children_by_config: dict[str, dict[str, list[str]]] = {}
    roots_by_config: dict[str, list[str]] = {}

    current_config = "default"
    stack: list[tuple[int, str]] = []
    parsed_tree_nodes = 0
    parsed_lock_entries = 0

    for raw_line in text.splitlines():
        line = raw_line.rstrip("\r\n")
        stripped = line.strip()
        if not stripped or stripped.startswith("#") or stripped.startswith("empty="):
            continue

        # Check Gradle lockfile line: group:artifact:version=cfg1,cfg2
        m_lock = LOCKFILE_LINE_RE.match(stripped)
        if m_lock:
            g, a, v, cfgs = m_lock.group(1), m_lock.group(2), m_lock.group(3), m_lock.group(4)
            coord = f"{g}:{a}:{v}"
            ga = f"{g}:{a}"
            cfg_list = [c.strip() for c in cfgs.split(",") if c.strip()] or ["lockfile"]
            best_cfg = sorted(cfg_list, key=_config_rank)[0]
            chains_by_coord.setdefault(coord, []).append((best_cfg, [coord]))
            chains_by_ga.setdefault(ga, []).append((best_cfg, [coord]))
            parsed_lock_entries += 1
            continue

        # Check ASCII dependency tree line
        m_tree = DEPS_TREE_LINE_RE.match(line)
        if m_tree:
            prefix = m_tree.group(1)
            node_text = m_tree.group(3)
            # Standard Gradle indent is 5 chars per depth level ("|    " or "     ")
            depth = len(prefix) // 5
            label, ga, _omitted = _parse_gradle_node(node_text)
            if not label:
                continue
            parsed_tree_nodes += 1
            while stack and stack[-1][0] >= depth:
                stack.pop()
            if stack:
                parent_label = stack[-1][1]
                children_by_config.setdefault(current_config, {}).setdefault(
                    parent_label, []
                ).append(label)
            else:
                roots_by_config.setdefault(current_config, []).append(label)

            chain = [item[1] for item in stack] + [label]
            stack.append((depth, label))
            chains_by_coord.setdefault(label, []).append((current_config, chain))
            if ga:
                chains_by_ga.setdefault(ga, []).append((current_config, chain))
            continue

        # Check configuration header line (only when not indented)
        if not line[0].isspace() and not stripped.startswith("---"):
            if stripped.startswith("No dependencies"):
                stack.clear()
                continue
            m_cfg = DEPS_CONFIG_HEADER_RE.match(stripped)
            if m_cfg and ":" not in m_cfg.group(1):
                current_config = m_cfg.group(1)
                stack.clear()

    # Expand (*) omitted transitive paths via BFS from roots for each configuration
    for cfg, roots in roots_by_config.items():
        adj = children_by_config.get(cfg, {})
        for root in roots:
            queue: list[list[str]] = [[root]]
            visited_paths = 0
            while queue and visited_paths < 5000:
                path = queue.pop(0)
                visited_paths += 1
                node = path[-1]
                existing = chains_by_coord.get(node, [])
                if not any(c == cfg and p == path for c, p in existing):
                    chains_by_coord.setdefault(node, []).append((cfg, path))
                    parsed = _split_coord(node)
                    if parsed:
                        chains_by_ga.setdefault(f"{parsed[0]}:{parsed[1]}", []).append(
                            (cfg, path)
                        )
                for child in adj.get(node, []):
                    if child not in path and len(path) < 12:
                        queue.append([*path, child])

    return {
        "source": redact_host_paths(deps_path.name),
        "chains_by_coord": chains_by_coord,
        "chains_by_ga": chains_by_ga,
        "parsed_tree_nodes": parsed_tree_nodes,
        "parsed_lock_entries": parsed_lock_entries,
    }


def _select_best_chain(
    deps_index: dict[str, Any] | None, owner_coord: str | None
) -> tuple[list[str], str | None]:
    """Select the highest-priority dependency chain reaching owner_coord."""
    if not deps_index or not owner_coord:
        return ([owner_coord] if owner_coord else []), None

    candidates = list(deps_index["chains_by_coord"].get(owner_coord, []))
    if not candidates:
        parsed = _split_coord(owner_coord)
        if parsed:
            candidates = list(deps_index["chains_by_ga"].get(f"{parsed[0]}:{parsed[1]}", []))

    if not candidates:
        return [owner_coord], None

    # Prefer runtime classpath configs, then shorter clean chain (prefer non-trivial if direct vs transitive)
    candidates.sort(key=lambda item: (_config_rank(item[0]), len(item[1]), item[1]))
    best_cfg, best_chain = candidates[0]
    return list(best_chain), best_cfg


def _collect_project_build_files(project_root: Path) -> list[Path]:
    """Safely collect gradle/libs.versions.toml and build.gradle(.kts) files (read-only)."""
    files: list[Path] = []
    catalog = project_root / "gradle" / "libs.versions.toml"
    if catalog.exists() and not _is_link_or_reparse(catalog) and catalog.is_file():
        files.append(catalog)

    for name in ("build.gradle.kts", "build.gradle", "settings.gradle.kts", "settings.gradle"):
        p = project_root / name
        if p.exists() and not _is_link_or_reparse(p) and p.is_file():
            files.append(p)

    try:
        children = sorted(os.scandir(project_root), key=lambda e: e.name)
    except OSError:
        children = []

    for entry in children:
        if entry.name in SKIP_PROJECT_DIRS or entry.name.startswith("."):
            continue
        sub = Path(entry.path)
        if _is_link_or_reparse(sub):
            continue
        try:
            if not entry.is_dir(follow_symlinks=False):
                continue
        except OSError:
            continue
        for name in ("build.gradle.kts", "build.gradle"):
            p = sub / name
            if p.exists() and not _is_link_or_reparse(p) and p.is_file():
                files.append(p)
                if len(files) >= MAX_PROJECT_FILES:
                    return files
    return files


def scan_project_declarations(project_dir: Path) -> dict[str, Any]:
    """Index libs.versions.toml aliases and build.gradle(.kts) lines for read-only correlation."""
    abs_root = _validate_directory(project_dir, "--project")
    files = _collect_project_build_files(abs_root)

    # Map group:artifact -> list of catalog records {alias, accessor, file, line, snippet, version_ref, version_line}
    catalog_by_ga: dict[str, list[dict[str, Any]]] = {}
    gradle_files: list[tuple[str, list[str]]] = []

    for fpath in files:
        rel = fpath.relative_to(abs_root).as_posix()
        raw = _read_regular_file(
            fpath, MAX_PROJECT_FILE_BYTES, f"Project file {rel}", stop_at=abs_root
        )
        text = raw.decode("utf-8-sig", errors="replace")
        lines = text.splitlines()

        if rel == "gradle/libs.versions.toml":
            try:
                parsed = tomllib.loads(text)
            except tomllib.TOMLDecodeError:
                parsed = {}

            # Locate line numbers per section
            section = ""
            version_lines: dict[str, tuple[int, str]] = {}
            library_lines: dict[str, tuple[int, str]] = {}
            for idx, line in enumerate(lines, start=1):
                st = line.strip()
                if not st or st.startswith("#"):
                    continue
                if st.startswith("[") and st.endswith("]"):
                    section = st[1:-1].strip()
                    continue
                m_kv = re.match(r"^([A-Za-z0-9_.-]+)\s*=", st)
                if m_kv:
                    key = m_kv.group(1)
                    if section == "versions":
                        version_lines[key] = (idx, st)
                    elif section == "libraries":
                        library_lines[key] = (idx, st)

            libs_table = parsed.get("libraries", {})
            if isinstance(libs_table, dict):
                for alias, entry in libs_table.items():
                    ga: str | None = None
                    ver_ref: str | None = None
                    if isinstance(entry, str):
                        parts = entry.split(":")
                        if len(parts) >= 2:
                            ga = f"{parts[0]}:{parts[1]}"
                    elif isinstance(entry, dict):
                        if isinstance(entry.get("module"), str):
                            ga = entry["module"].strip()
                        elif isinstance(entry.get("group"), str) and isinstance(entry.get("name"), str):
                            ga = f"{entry['group'].strip()}:{entry['name'].strip()}"
                        ver = entry.get("version")
                        if isinstance(ver, dict) and isinstance(ver.get("ref"), str):
                            ver_ref = ver["ref"].strip()
                    if ga:
                        line_no, snippet = library_lines.get(alias, (1, f"{alias} = ..."))
                        accessor = "libs." + re.sub(r"[-_]+", ".", alias)
                        ver_loc = version_lines.get(ver_ref) if ver_ref else None
                        catalog_by_ga.setdefault(ga, []).append(
                            {
                                "alias": alias,
                                "accessor": accessor,
                                "file": rel,
                                "line": line_no,
                                "snippet": redact_host_paths(snippet),
                                "version_ref": ver_ref,
                                "version_line": ver_loc[0] if ver_loc else None,
                                "version_snippet": redact_host_paths(ver_loc[1]) if ver_loc else None,
                            }
                        )
        elif fpath.name in ("build.gradle", "build.gradle.kts"):
            gradle_files.append((rel, lines))

    return {
        "project_root": redact_host_paths(abs_root.as_posix()),
        "catalog_by_ga": catalog_by_ga,
        "gradle_files": gradle_files,
        "inspected_files": [f.relative_to(abs_root).as_posix() for f in files],
    }


def correlate_project_declaration(
    project_index: dict[str, Any] | None, root_coord: str | None
) -> dict[str, Any]:
    """Find exact file:line declarations for root_coord in build.gradle(.kts) / libs.versions.toml."""
    if not project_index or not root_coord:
        return {"found": False, "primary": None, "locations": []}

    parsed = _split_coord(root_coord)
    if not parsed:
        return {"found": False, "primary": None, "locations": []}
    group, artifact, _version = parsed
    ga = f"{group}:{artifact}"

    locations: list[dict[str, Any]] = []
    seen_keys: set[tuple[str, int]] = set()

    def _add(loc: dict[str, Any]) -> None:
        key = (loc["file"], loc["line"])
        if key not in seen_keys:
            seen_keys.add(key)
            locations.append(loc)

    # 1. Direct group:artifact string in build.gradle(.kts)
    for rel, lines in project_index["gradle_files"]:
        for idx, line in enumerate(lines, start=1):
            stripped = line.strip()
            if stripped.startswith("//") or stripped.startswith("*"):
                continue
            if ga in stripped:
                _add(
                    {
                        "file": rel,
                        "line": idx,
                        "kind": "direct_gradle_declaration",
                        "snippet": redact_host_paths(stripped),
                    }
                )

    # 2. Version catalog alias usage in build.gradle(.kts) + catalog definition in libs.versions.toml
    for cat in project_index["catalog_by_ga"].get(ga, []):
        accessor = cat["accessor"]
        accessor_re = re.compile(rf"\b{re.escape(accessor)}\b")
        for rel, lines in project_index["gradle_files"]:
            for idx, line in enumerate(lines, start=1):
                stripped = line.strip()
                if stripped.startswith("//") or stripped.startswith("*"):
                    continue
                if accessor_re.search(stripped):
                    _add(
                        {
                            "file": rel,
                            "line": idx,
                            "kind": "version_catalog_usage",
                            "snippet": redact_host_paths(stripped),
                        }
                    )
        _add(
            {
                "file": cat["file"],
                "line": cat["line"],
                "kind": "version_catalog_library",
                "snippet": cat["snippet"],
            }
        )
        if cat["version_line"] is not None:
            _add(
                {
                    "file": cat["file"],
                    "line": cat["version_line"],
                    "kind": "version_catalog_version",
                    "snippet": cat["version_snippet"],
                }
            )

    return {
        "found": bool(locations),
        "primary": locations[0] if locations else None,
        "locations": locations,
    }


def evaluate_local_cache_upgrade(
    aar_index: dict[str, Any],
    owner_coord: str | None,
    root_coord: str | None,
) -> dict[str, Any]:
    """Local Cache Upgrade Radar: detect verified 16 KB aligned higher versions in local cache."""
    parsed = _split_coord(owner_coord) if owner_coord else None
    if not parsed:
        return {
            "recommendation": "check_vendor_release_or_exclude",
            "current_version": None,
            "target_version": None,
            "target_coordinate": None,
            "verified_aar": None,
            "verified_so_count": 0,
            "all_64bit_so_aligned_16kb": False,
            "verified_versions_in_cache": [],
            "action_snippet": (
                "No owning AAR was matched in the provided cache/AAR directories. "
                "Supply --gradle-cache ~/.gradle/caches or --aar-dir <dir> to attribute this .so."
            ),
        }

    group, artifact, current_ver = parsed
    ga = f"{group}:{artifact}"
    current_key = _parse_version_key(current_ver)

    verified_higher: list[dict[str, Any]] = []
    for candidate in aar_index["by_ga"].get(ga, []):
        cand_ver = candidate["version"]
        if cand_ver == current_ver:
            continue
        if _parse_version_key(cand_ver) <= current_key:
            continue
        if candidate["all_64bit_so_aligned_16kb"] and candidate["elf64_count"] > 0:
            verified_higher.append(candidate)

    if verified_higher:
        # Deduplicate by version and pick the highest verified version in local cache
        by_ver: dict[str, dict[str, Any]] = {}
        for item in verified_higher:
            by_ver[item["version"]] = item
        ordered = sorted(by_ver.values(), key=lambda c: _parse_version_key(c["version"]))
        best = ordered[-1]
        return {
            "recommendation": "upgrade_verified_in_local_cache",
            "current_version": current_ver,
            "target_version": best["version"],
            "target_coordinate": best["coordinate"],
            "verified_aar": best["aar_path"],
            "verified_so_count": best["elf64_count"],
            "all_64bit_so_aligned_16kb": True,
            "verified_versions_in_cache": [c["version"] for c in ordered],
            "action_snippet": (
                f"Upgrade {ga} from {current_ver} to {best['version']} "
                f"(verified 16 KB aligned in local cache) via Gradle constraint:\n"
                f"dependencies {{\n"
                f"    constraints {{\n"
                f"        implementation(\"{best['coordinate']}\") {{\n"
                f"            because(\"Requires 16 KB ELF PT_LOAD alignment for Android 15+\")\n"
                f"        }}\n"
                f"    }}\n"
                f"}}"
            ),
        }

    root_label = root_coord or owner_coord
    if root_label and root_label != owner_coord:
        snippet = (
            f"Check vendor release notes for a 16 KB aligned update of {ga} (> {current_ver}), "
            f"or exclude the offending transitive module from {root_label}:\n"
            f"dependencies {{\n"
            f"    implementation(\"{root_label}\") {{\n"
            f"        exclude(group = \"{group}\", module = \"{artifact}\")\n"
            f"    }}\n"
            f"}}"
        )
    else:
        snippet = (
            f"Check vendor release notes for a 16 KB aligned release of {ga} (> {current_ver}), "
            f"or replace/remove direct dependency \"{owner_coord}\"."
        )
    return {
        "recommendation": "check_vendor_release_or_exclude",
        "current_version": current_ver,
        "target_version": None,
        "target_coordinate": None,
        "verified_aar": None,
        "verified_so_count": 0,
        "all_64bit_so_aligned_16kb": False,
        "verified_versions_in_cache": [],
        "action_snippet": snippet,
    }


def _render_markdown(report: dict[str, Any]) -> str:
    status = report["status"].upper()
    summary = report["summary"]
    lines: list[str] = [
        f"# Ghost-16K Attribution Report [{status}]",
        (
            f"- Source: `{report['input']['source']}` ({report['input']['artifact_type']}) | "
            f"64-bit `.so` checked: **{summary['checked_elf64_count']}** | "
            f"Unaligned: **{summary['unaligned_so_count']}** | "
            f"Attributed: **{summary['attributed_count']}** | "
            f"Local cache upgrades: **{summary['local_cache_upgrades_available']}**"
        ),
    ]

    attributions = report.get("attributions", [])
    if not attributions:
        if summary["checked_elf64_count"] == 0:
            lines.append(
                "- Result: No 64-bit (`arm64-v8a`/`x86_64`) native libraries were present to evaluate."
            )
        else:
            lines.append(
                "- Result: All inspected 64-bit native libraries satisfy 16 KB (`p_align >= 16384`) alignment."
            )
    else:
        lines.append("")
        lines.append("## Unaligned Native Libraries & Ghost-Dependency Chains")
        for idx, item in enumerate(attributions, start=1):
            p_align_text = (
                f"p_align={item['min_p_align']}"
                if item.get("min_p_align") is not None
                else "p_align=unknown"
            )
            owner = item.get("owner_coordinate") or "UNATTRIBUTED"
            conf = item.get("match_confidence") or "unmatched"
            lines.append(
                f"{idx}. **`{item['so_path']}`** (`{item['abi']}`, `{p_align_text}`, elf=`{item['elf_status']}`, zip=`{item['zip_status']}`)"
            )
            lines.append(f"   - Owner: `{owner}` (match: `{conf}`)")
            chain = item.get("dependency_chain") or []
            if chain:
                cfg = item.get("dependency_configuration")
                cfg_suffix = f" [{cfg}]" if cfg else ""
                lines.append(f"   - Dependency chain{cfg_suffix}: `{' -> '.join(chain)}`")
            proj = item.get("project_declaration") or {}
            if proj.get("found") and proj.get("primary"):
                prim = proj["primary"]
                lines.append(
                    f"   - Project declaration: `{prim['file']}:{prim['line']}` (`{prim['snippet']}`)"
                )
            upg = item.get("local_cache_upgrade") or {}
            rec = upg.get("recommendation", "check_vendor_release_or_exclude")
            if rec == "upgrade_verified_in_local_cache":
                lines.append(
                    f"   - Upgrade radar: **`{rec}`** -> `{upg['target_coordinate']}` "
                    f"(all {upg['verified_so_count']} 64-bit `.so` aligned 16 KB in local cache)"
                )
            else:
                lines.append(f"   - Upgrade radar: `{rec}`")

    lines.append("")
    lines.append(
        "- Boundaries: static offline analysis only; Gradle not executed; no network calls; "
        "project files unmodified; host paths redacted to `<USER_HOME>`."
    )
    return "\n".join(lines) + "\n"


def run_attribution(
    *,
    artifact_path: Path | None = None,
    page_size_report_path: Path | None = None,
    deps_path: Path | None = None,
    gradle_cache_dirs: list[Path] | None = None,
    aar_dirs: list[Path] | None = None,
    project_dir: Path | None = None,
) -> tuple[int, dict[str, Any]]:
    """Core deterministic attribution pipeline. Returns (exit_code, report_dict)."""
    if (artifact_path is None and page_size_report_path is None) or (
        artifact_path is not None and page_size_report_path is not None
    ):
        raise UnableError(
            "Provide exactly one target input: <apk_or_aab_path> OR --page-size-report <json>."
        )

    target = (
        inspect_target_artifact(artifact_path)
        if artifact_path is not None
        else inspect_page_size_report(page_size_report_path)
    )
    deps_index = parse_dependencies_file(deps_path) if deps_path is not None else None
    aar_index = scan_aar_sources(gradle_cache_dirs or [], aar_dirs or [])
    project_index = scan_project_declarations(project_dir) if project_dir is not None else None

    unaligned_libs = [
        lib
        for lib in target["libraries"]
        if lib["elf_status"] == "fail" or lib["zip_status"] == "fail"
    ]
    aligned_libs = [
        lib
        for lib in target["libraries"]
        if lib["elf_status"] == "pass" and lib["zip_status"] != "fail"
    ]

    attributions: list[dict[str, Any]] = []
    attributed_count = 0
    upgrades_available = 0

    for lib in sorted(unaligned_libs, key=lambda x: (x["so_path"], x["abi"])):
        abi = lib["abi"]
        so_name = lib["so_name"]
        so_sha = lib["so_sha256"]

        matches: list[dict[str, Any]] = []
        match_confidence = "unmatched"
        if so_sha:
            exact = aar_index["by_sha"].get((abi, so_name, so_sha), [])
            if exact:
                matches = exact
                match_confidence = "exact_sha256"
        if not matches:
            fallback = aar_index["by_name"].get((abi, so_name), [])
            if fallback:
                # Prefer failing (unaligned) AAR copies over aligned ones when matching by filename+ABI
                failing_fallback = [m for m in fallback if m["elf_status"] == "fail"]
                matches = failing_fallback if failing_fallback else fallback
                match_confidence = "filename_abi_fallback"

        # If multiple candidate owners exist, prefer one present in the resolved --deps graph
        chosen: dict[str, Any] | None = None
        if matches:
            dedup_matches: list[dict[str, Any]] = []
            seen_coords: set[str] = set()
            for m in sorted(matches, key=lambda r: (r["coordinate"], r["aar_path"])):
                if m["coordinate"] not in seen_coords:
                    seen_coords.add(m["coordinate"])
                    dedup_matches.append(m)
            matches = dedup_matches
            if deps_index is not None:
                in_deps = [
                    m for m in matches if m["coordinate"] in deps_index["chains_by_coord"]
                ]
                if not in_deps:
                    in_deps = [
                        m
                        for m in matches
                        if f"{m['group']}:{m['artifact']}" in deps_index["chains_by_ga"]
                    ]
                chosen = in_deps[0] if in_deps else matches[0]
            else:
                chosen = matches[0]
            attributed_count += 1

        owner_coord = chosen["coordinate"] if chosen else None
        owner_aar = chosen["aar_path"] if chosen else None
        chain, dep_cfg = _select_best_chain(deps_index, owner_coord)
        root_dep = chain[0] if chain else owner_coord
        proj_decl = correlate_project_declaration(project_index, root_dep)
        upgrade = evaluate_local_cache_upgrade(aar_index, owner_coord, root_dep)
        if upgrade["recommendation"] == "upgrade_verified_in_local_cache":
            upgrades_available += 1

        attributions.append(
            {
                "so_path": lib["so_path"],
                "abi": abi,
                "so_name": so_name,
                "so_sha256": so_sha,
                "elf_status": lib["elf_status"],
                "min_p_align": lib["min_p_align"],
                "load_issues": lib["load_issues"],
                "zip_status": lib["zip_status"],
                "zip_data_offset": lib["zip_data_offset"],
                "owner_coordinate": owner_coord,
                "owner_aar": owner_aar,
                "match_confidence": match_confidence,
                "candidate_owners": [
                    {
                        "coordinate": m["coordinate"],
                        "aar_path": m["aar_path"],
                        "aar_entry": m["aar_entry"],
                        "elf_status": m["elf_status"],
                        "min_p_align": m["min_p_align"],
                    }
                    for m in matches
                ],
                "dependency_chain": chain,
                "dependency_configuration": dep_cfg,
                "root_dependency": root_dep,
                "project_declaration": proj_decl,
                "local_cache_upgrade": upgrade,
            }
        )

    unaligned_count = len(attributions)
    status = "unaligned" if unaligned_count > 0 else "aligned"
    exit_code = 1 if unaligned_count > 0 else 0

    report: dict[str, Any] = {
        "schema_version": SCHEMA_VERSION,
        "tool": TOOL_NAME,
        "status": status,
        "page_size": PAGE_SIZE,
        "input": {
            "mode": target["mode"],
            "source": target["source"],
            "artifact_type": target["artifact_type"],
            "sha256": target["sha256"],
            "deps_source": deps_index["source"] if deps_index else None,
            "gradle_cache_dirs": [
                redact_host_paths(p.as_posix()) for p in (gradle_cache_dirs or [])
            ],
            "aar_dirs": [redact_host_paths(p.as_posix()) for p in (aar_dirs or [])],
            "project_root": project_index["project_root"] if project_index else None,
        },
        "summary": {
            "checked_elf64_count": len(target["libraries"]),
            "aligned_so_count": len(aligned_libs),
            "unaligned_so_count": unaligned_count,
            "attributed_count": attributed_count,
            "unattributed_count": unaligned_count - attributed_count,
            "local_cache_upgrades_available": upgrades_available,
            "scanned_aar_count": aar_index["scanned_aar_count"],
        },
        "unaligned_so_count": unaligned_count,
        "attributions": attributions,
        "aligned_libraries": [
            {
                "so_path": lib["so_path"],
                "abi": lib["abi"],
                "so_name": lib["so_name"],
                "so_sha256": lib["so_sha256"],
                "min_p_align": lib["min_p_align"],
                "zip_status": lib["zip_status"],
            }
            for lib in sorted(aligned_libs, key=lambda x: (x["so_path"], x["abi"]))
        ],
        "warnings": aar_index["warnings"],
        "summary_markdown": "",
        "boundaries": {
            "static_analysis_only": True,
            "gradle_executed": False,
            "network_used": False,
            "project_files_modified": False,
            "host_paths_redacted": True,
        },
    }
    report["summary_markdown"] = _render_markdown(report)
    return exit_code, report


def _validate_out_path(
    out_path: Path, protected_dirs: list[Path]
) -> tuple[Path, bool]:
    """Validate create-only --out path. Returns (abs_out, is_single_file_mode)."""
    if ".." in out_path.parts:
        raise UnableError("--out path must not contain parent '..' segments.")
    abs_out = out_path.absolute()
    _reject_links_on_path(abs_out.parent)
    if not abs_out.parent.is_dir():
        raise UnableError(
            f"--out parent directory does not exist: {redact_host_paths(str(out_path.parent))}"
        )
    if _is_link_or_reparse(abs_out) or abs_out.exists():
        raise UnableError(
            f"--out target already exists (create-only): {redact_host_paths(str(out_path))}"
        )
    for pdir in protected_dirs:
        abs_protected = pdir.absolute()
        if _within(abs_out, abs_protected):
            raise UnableError(
                "--out target must resolve outside read-only input directories."
            )
    is_file = abs_out.suffix.lower() in (".json", ".md", ".txt")
    return abs_out, is_file


def _write_out_create_only(
    abs_out: Path, is_file: bool, report: dict[str, Any], output_format: str
) -> None:
    json_text = json.dumps(report, indent=2, ensure_ascii=False) + "\n"
    md_text = report["summary_markdown"]
    try:
        if is_file:
            content = (
                md_text
                if (abs_out.suffix.lower() == ".md" or output_format == "markdown")
                else json_text
            )
            with abs_out.open("x", encoding="utf-8", newline="\n") as handle:
                handle.write(content)
        else:
            abs_out.mkdir(exist_ok=False)
            with (abs_out / "report.json").open("x", encoding="utf-8", newline="\n") as handle:
                handle.write(json_text)
            with (abs_out / "report.md").open("x", encoding="utf-8", newline="\n") as handle:
                handle.write(md_text)
    except FileExistsError as exc:
        raise UnableError(
            f"--out target already exists (create-only): {redact_host_paths(str(abs_out))}"
        ) from exc
    except OSError as exc:
        raise UnableError(
            f"Could not write --out target: {redact_host_paths(str(abs_out))}"
        ) from exc


def _unable_report(error_msg: str) -> dict[str, Any]:
    safe_err = redact_host_paths(error_msg)
    return {
        "schema_version": SCHEMA_VERSION,
        "tool": TOOL_NAME,
        "status": "unable",
        "page_size": PAGE_SIZE,
        "error": safe_err,
        "unaligned_so_count": 0,
        "attributions": [],
        "summary_markdown": f"# Ghost-16K Attribution Report [UNABLE]\n- Error: {safe_err}\n",
        "boundaries": {
            "static_analysis_only": True,
            "gradle_executed": False,
            "network_used": False,
            "project_files_modified": False,
            "host_paths_redacted": True,
        },
    }


def build_parser() -> argparse.ArgumentParser:
    parser = _SafeArgumentParser(
        prog="ghost_16k.py",
        description=(
            "16 KB Ghost-Dependency Attributor: trace unaligned 64-bit .so files in "
            "an APK/AAB back to transitive Maven coordinates, project file:line "
            "declarations, and verified 16 KB upgrades in local Gradle cache."
        ),
    )
    parser.add_argument(
        "artifact",
        nargs="?",
        type=Path,
        default=None,
        help="Optional path to target .apk or .aab archive (mutually exclusive with --page-size-report).",
    )
    parser.add_argument(
        "--page-size-report",
        type=Path,
        default=None,
        help="Optional JSON report produced by apk-page-size-check/scripts/check_apk.py.",
    )
    parser.add_argument(
        "--deps",
        type=Path,
        default=None,
        help="Optional `./gradlew :app:dependencies` ASCII tree output or `gradle.lockfile`.",
    )
    parser.add_argument(
        "--gradle-cache",
        action="append",
        type=Path,
        default=[],
        help="Optional read-only Gradle cache root (e.g. ~/.gradle/caches or modules-2/files-2.1). Repeatable.",
    )
    parser.add_argument(
        "--aar-dir",
        action="append",
        type=Path,
        default=[],
        help="Optional read-only flat or nested directory containing .aar files. Repeatable.",
    )
    parser.add_argument(
        "--project",
        type=Path,
        default=None,
        help="Optional read-only Android project root for libs.versions.toml / build.gradle(.kts) file:line correlation.",
    )
    parser.add_argument(
        "--format",
        choices=("json", "markdown"),
        default="json",
        help="Output format written to stdout. Default: json.",
    )
    parser.add_argument(
        "--out",
        type=Path,
        default=None,
        help=(
            "Optional create-only output path (.json/.md/.txt writes a single file; "
            "extensionless path creates a new directory with report.json and report.md)."
        ),
    )
    return parser


def main(argv: list[str] | None = None) -> int:
    parser = build_parser()
    output_format = "json"
    try:
        args = parser.parse_args(argv)
        output_format = args.format

        protected_dirs: list[Path] = []
        if args.project is not None:
            protected_dirs.append(args.project)
        protected_dirs.extend(args.gradle_cache)
        protected_dirs.extend(args.aar_dir)

        validated_out = (
            _validate_out_path(args.out, protected_dirs)
            if args.out is not None
            else None
        )

        exit_code, report = run_attribution(
            artifact_path=args.artifact,
            page_size_report_path=args.page_size_report,
            deps_path=args.deps,
            gradle_cache_dirs=args.gradle_cache,
            aar_dirs=args.aar_dir,
            project_dir=args.project,
        )

        if validated_out is not None:
            abs_out, is_file = validated_out
            _write_out_create_only(abs_out, is_file, report, output_format)

        rendered = (
            report["summary_markdown"]
            if output_format == "markdown"
            else json.dumps(report, indent=2, ensure_ascii=False) + "\n"
        )
        sys.stdout.write(rendered)
        return exit_code
    except UnableError as exc:
        err_report = _unable_report(str(exc))
        if output_format == "markdown":
            sys.stdout.write(err_report["summary_markdown"])
        else:
            sys.stdout.write(json.dumps(err_report, indent=2, ensure_ascii=False) + "\n")
        sys.stderr.write(f"ghost-16k unable: {err_report['error']}\n")
        return 2


if __name__ == "__main__":
    sys.exit(main())
