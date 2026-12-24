#!/usr/bin/env python3
"""AGP 9.0 + Kotlin Multiplatform + .aab BundleConfig.pb 16 KB Delivery Gate (kmp-16k).

Pure Python 3.11+ standard-library, zero-dependency, 100% offline, strictly
read-only CLI that audits KMP/Android Gradle projects, native cinterop/CMake
configurations, 64-bit ELF .so binaries, and Android App Bundles (.aab
including binary protobuf BundleConfig.pb) for AGP 9.0 + 16 KB page-size
delivery readiness:

  - KM101 (high, blocking): AGP 9.0 + KMP plugin co-application conflict
  - KM102 (medium, blocking): AGP 9.0 escape-hatch debt in gradle.properties
  - KM103 (high, blocking): Incompatible AGP 9.x / Kotlin / NDK version pairing
  - KM201 (high, blocking): Missing 16 KB linker flags / 4 KB assumptions / NDK < 27
  - KM202 (high, blocking): 64-bit ELF PT_LOAD alignment < 16384
  - KM301 (high, blocking): BundleConfig.pb native compression or non-16K alignment
  - KM302 (high, blocking): .aab 64-bit .so stored ZIP_DEFLATED or unaligned offset
  - KM303 (high, blocking): packaging.jniLibs.useLegacyPackaging = true
"""

from __future__ import annotations

import argparse
import hashlib
import html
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
from zipfile import ZIP_DEFLATED, ZIP_STORED, BadZipFile, ZipFile, ZipInfo
from zlib import error as ZlibError


SCHEMA_VERSION = 1
TOOL_NAME = "kmp-16k"
PAGE_SIZE = 16 * 1024

ALL_RULES: tuple[str, ...] = (
    "KM101",
    "KM102",
    "KM103",
    "KM201",
    "KM202",
    "KM301",
    "KM302",
    "KM303",
)

# Bounded safety limits (fail-closed)
MAX_PROJECT_FILES = 500
MAX_EXTRA_INPUTS = 100
MAX_TEXT_FILE_BYTES = 1 * 1024 * 1024
MAX_ARCHIVE_BYTES = 512 * 1024 * 1024
MAX_ENTRY_BYTES = 128 * 1024 * 1024
MAX_TOTAL_UNCOMPRESSED_BYTES = 1024 * 1024 * 1024
MAX_ZIP_ENTRIES = 100_000
MAX_COMPRESSION_RATIO = 200
MAX_PROTOBUF_BYTES = 8 * 1024 * 1024
MAX_PROTOBUF_DEPTH = 32
MAX_PROTOBUF_FIELDS = 10_000

SKIP_DIR_NAMES = frozenset({
    ".git",
    ".gradle",
    ".idea",
    ".cxx",
    ".kotlin",
    "build",
    "node_modules",
    "__pycache__",
    "dist",
    "out",
})

# ELF64 constants & structs (little-endian)
ELF64_MACHINES: dict[str, int] = {
    "arm64-v8a": 183,  # EM_AARCH64
    "x86_64": 62,      # EM_X86_64
}
SUPPORTED_64BIT_ABIS = frozenset(ELF64_MACHINES)
ELF64_HEADER = struct.Struct("<16sHHIQQQIHHHHHH")
ELF64_PROGRAM_HEADER = struct.Struct("<II6Q")
ZIP_LOCAL_HEADER = struct.Struct("<4s5H3I2H")

INPUT_ERRORS = (OSError, ValueError, BadZipFile, RuntimeError, EOFError, ZlibError)

# Protobuf enum names from google/bundletool src/main/proto/config.proto
PAGE_ALIGNMENT_NAMES: dict[int, str] = {
    0: "PAGE_ALIGNMENT_UNSPECIFIED",
    1: "PAGE_ALIGNMENT_4K",
    2: "PAGE_ALIGNMENT_16K",
    3: "PAGE_ALIGNMENT_64K",
}
BUNDLE_TYPE_NAMES: dict[int, str] = {
    0: "REGULAR",
    1: "APEX",
    2: "ASSET_ONLY",
}
ASSET_COMPRESSION_NAMES: dict[int, str] = {
    0: "UNSPECIFIED",
    1: "UNCOMPRESSED",
    2: "COMPRESSED",
}

# Plugin IDs
KMP_PLUGIN_ID = "org.jetbrains.kotlin.multiplatform"
ANDROID_LEGACY_APP_PLUGIN_ID = "com.android.application"
ANDROID_LEGACY_LIB_PLUGIN_ID = "com.android.library"
ANDROID_KMP_LIB_PLUGIN_ID = "com.android.kotlin.multiplatform.library"
ANDROID_AGP_PLUGIN_IDS = frozenset({
    ANDROID_LEGACY_APP_PLUGIN_ID,
    ANDROID_LEGACY_LIB_PLUGIN_ID,
    ANDROID_KMP_LIB_PLUGIN_ID,
    "com.android.dynamic-feature",
    "com.android.test",
})

# Host path & secret redaction patterns
WIN_USER_PATH_RE = re.compile(
    r"(?i)(?:file:///)?[A-Za-z]:[/\\]Users[/\\][^/\\\s\"':,;()\[\]{}<>|]+"
)
MAC_USER_PATH_RE = re.compile(r"(?:file://)?/Users/[^/\s\"':,;()\[\]{}<>|]+")
LINUX_USER_PATH_RE = re.compile(r"(?:file://)?/home/[^/\s\"':,;()\[\]{}<>|]+")

SECRET_TOKEN_PATTERNS: tuple[re.Pattern[str], ...] = (
    re.compile(r"\bgh[pousr]_[A-Za-z0-9_]{20,}\b"),
    re.compile(r"\bgithub_pat_[A-Za-z0-9_]{20,}\b"),
    re.compile(r"\bAIza[0-9A-Za-z_\-]{20,}\b"),
    re.compile(r"\bAKIA[0-9A-Z]{16}\b"),
    re.compile(r"\bsk-[A-Za-z0-9_\-]{20,}\b"),
    re.compile(r"(?i)\bBearer\s+[A-Za-z0-9._~+/\-]{12,}=*"),
)
URL_CRED_RE = re.compile(r"(?i)(https?://)([^/\s:@]+:[^/\s@]+)@")
SECRET_KV_RE = re.compile(
    r"(?i)\b("
    r"(?:store|key|signing|maven|nexus|artifactory|publish|upload|gradle|repo|db|admin)?_?"
    r"(?:password|passwd|secret|token|api_?key|access_?key|private_?key)"
    r"|gpr\.key|ossrhPassword|signing\.password|signing\.secretKeyRingFile"
    r")(\s*[:=]\s*)(?:\"[^\"]*\"|'[^']*'|[^\s,;]+)"
)

# Gradle / CMake / cinterop regexes
PLUGIN_ID_RE = re.compile(
    r"""\bid\s*(?:\(\s*|\s+)["']([A-Za-z0-9_.-]+)["']\s*\)?(?:[^\n;]*?\bversion\s*(?:\(\s*|\s+)["']([^"']+)["']\s*\)?)?"""
)
KOTLIN_SHORTHAND_RE = re.compile(
    r"""\bkotlin\s*\(\s*["']([A-Za-z0-9_.-]+)["']\s*\)(?:[^\n;]*?\bversion\s*(?:\(\s*|\s+)["']([^"']+)["']\s*\)?)?"""
)
PLUGIN_ALIAS_RE = re.compile(
    r"""\balias\s*\(\s*([A-Za-z_][A-Za-z0-9_]*(?:\.[A-Za-z_][A-Za-z0-9_]*)+)\s*\)"""
)
APPLY_PLUGIN_RE = re.compile(
    r"""\bapply\s*(?:\(\s*plugin\s*=\s*|\s+plugin\s*:\s*)["']([A-Za-z0-9_.-]+)["']\s*\)?"""
)
APPLY_FALSE_RE = re.compile(r"""\bapply\s*(?:\(\s*false\s*\)|\s+false\b)""")
CLASSPATH_AGP_RE = re.compile(
    r"""com\.android\.tools\.build:gradle:([0-9][A-Za-z0-9_.\-+]*)"""
)
CLASSPATH_KOTLIN_RE = re.compile(
    r"""org\.jetbrains\.kotlin:kotlin-gradle-plugin:([0-9][A-Za-z0-9_.\-+]*)"""
)
NDK_VERSION_STR_RE = re.compile(
    r"""\bndkVersion\s*(?:=|\s)\s*["']([^"']+)["']"""
)
NDK_VERSION_CATALOG_RE = re.compile(
    r"""\bndkVersion\s*=\s*libs\.versions\.([A-Za-z0-9_.]+)\.get\s*\(\s*\)"""
)
USE_LEGACY_DOTTED_RE = re.compile(
    r"""\b(?:(?:packaging|packagingOptions)\s*\.\s*)?jniLibs\s*\.\s*useLegacyPackaging\s*(?:=|\s)\s*true\b"""
)
USE_LEGACY_INLINE_RE = re.compile(
    r"""\buseLegacyPackaging\s*(?:=|\s)\s*true\b"""
)
FLAG_16KB_RE = re.compile(
    r"""(?:max-page-size\s*=\s*(?:16384|0x4000)\b|ANDROID_SUPPORT_FLEXIBLE_PAGE_SIZES\s*=\s*(?:ON|TRUE|1)\b)""",
    re.IGNORECASE,
)
FLAG_4KB_RE = re.compile(
    r"""(?:(?:max|common)-page-size\s*=\s*(?:4096|0x1000)\b|(?:-D|\b)PAGE_SIZE\s*(?:=|\s)\s*(?:4096|0x1000)\b)""",
    re.IGNORECASE,
)
CMAKE_SHARED_LIB_RE = re.compile(r"""\badd_library\s*\([^)]*\bSHARED\b""", re.IGNORECASE | re.DOTALL)
CINTEROP_KEY_RE = re.compile(
    r"""^\s*(headers|package|compilerOpts|linkerOpts|staticLibraries|libraryPaths|headerFilter)(?:\.[A-Za-z0-9_]+)?\s*=""",
    re.MULTILINE,
)
KMP_ANDROID_NATIVE_TARGET_RE = re.compile(
    r"""\bandroidNative(?:Arm64|X64)\b"""
)
KMP_SHARED_OR_CINTEROP_RE = re.compile(
    r"""\b(?:sharedLib|cinterops)\b"""
)


class UnableError(ValueError):
    """Raised when inputs, options, or safety boundaries prevent analysis (exit 2)."""

    def __init__(self, message: str, error_code: str = "E_UNABLE") -> None:
        super().__init__(message)
        self.error_code = error_code


class _SafeArgumentParser(argparse.ArgumentParser):
    """Raise UnableError instead of exiting directly on CLI parse error."""

    def error(self, message: str) -> None:  # pragma: no cover - exercised via CLI
        raise UnableError(message, error_code="E_INVALID_ARGS")


# ---------------------------------------------------------------------------
# Redaction & Filesystem Safety Guards
# ---------------------------------------------------------------------------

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


def redact_secrets(text: str) -> str:
    """Replace common credentials, tokens, and signing passwords with <REDACTED_SECRET>."""
    if not text:
        return text
    out = URL_CRED_RE.sub(r"\1<REDACTED_SECRET>@", text)
    out = SECRET_KV_RE.sub(r"\1\2<REDACTED_SECRET>", out)
    for pat in SECRET_TOKEN_PATTERNS:
        out = pat.sub("<REDACTED_SECRET>", out)
    return out


def sanitize_text(text: str) -> str:
    """Apply both secret redaction and host-path redaction."""
    return redact_host_paths(redact_secrets(text))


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
    current = path
    visited: set[Path] = set()
    while current not in visited:
        visited.add(current)
        if _is_link_or_reparse(current):
            raise UnableError(
                f"Symlinks and reparse points are not allowed: {sanitize_text(str(current))}",
                error_code="E_UNSAFE_PATH",
            )
        if stop_at is not None and current == stop_at:
            break
        parent = current.parent
        if parent == current:
            break
        current = parent


def _within(path: Path, root: Path) -> bool:
    return path == root or root in path.parents


def _validate_directory(path: Path, label: str) -> Path:
    if ".." in path.parts:
        raise UnableError(
            f"{label} must not contain parent '..' segments.",
            error_code="E_UNSAFE_PATH",
        )
    abs_path = path.absolute()
    _reject_links_on_path(abs_path)
    try:
        st = abs_path.stat()
    except OSError as exc:
        raise UnableError(
            f"{label} could not be accessed: {sanitize_text(str(path))}",
            error_code="E_IO_ERROR",
        ) from exc
    if not stat.S_ISDIR(st.st_mode):
        raise UnableError(
            f"{label} must be a directory: {sanitize_text(str(path))}",
            error_code="E_INVALID_ARGS",
        )
    return abs_path


def _read_regular_file_bytes(
    path: Path, max_bytes: int, label: str, stop_at: Path | None = None
) -> bytes:
    if ".." in path.parts:
        raise UnableError(
            f"{label} must not contain parent '..' segments.",
            error_code="E_UNSAFE_PATH",
        )
    abs_path = path.absolute()
    _reject_links_on_path(abs_path, stop_at=stop_at)
    try:
        st = abs_path.stat()
    except OSError as exc:
        raise UnableError(
            f"{label} could not be accessed: {sanitize_text(str(path))}",
            error_code="E_IO_ERROR",
        ) from exc
    if not stat.S_ISREG(st.st_mode):
        raise UnableError(
            f"{label} must be a regular file: {sanitize_text(str(path))}",
            error_code="E_INVALID_ARGS",
        )
    if st.st_size > max_bytes:
        raise UnableError(
            f"{label} exceeds size limit ({max_bytes} bytes): {sanitize_text(str(path))}",
            error_code="E_IO_ERROR",
        )
    try:
        with abs_path.open("rb") as handle:
            data = handle.read(max_bytes + 1)
    except OSError as exc:
        raise UnableError(
            f"{label} could not be read: {sanitize_text(str(path))}",
            error_code="E_IO_ERROR",
        ) from exc
    if len(data) > max_bytes:
        raise UnableError(
            f"{label} exceeds size limit ({max_bytes} bytes): {sanitize_text(str(path))}",
            error_code="E_IO_ERROR",
        )
    return data


def _read_utf8_text(
    path: Path, max_bytes: int, label: str, stop_at: Path | None = None
) -> str:
    raw = _read_regular_file_bytes(path, max_bytes, label, stop_at=stop_at)
    return raw.decode("utf-8-sig", errors="replace")


def _safe_zip_member_name(name: str) -> None:
    if not name:
        raise UnableError("Unsafe empty ZIP entry name.", error_code="E_UNSAFE_ARCHIVE")
    if name.startswith("/") or "\\" in name or any(ord(ch) < 32 for ch in name):
        raise UnableError(
            f"Unsafe ZIP entry path: {sanitize_text(repr(name))}",
            error_code="E_UNSAFE_ARCHIVE",
        )
    parts = name.rstrip("/").split("/")
    if any(part in ("", ".", "..") for part in parts) or any(":" in part for part in parts):
        raise UnableError(
            f"Unsafe ZIP entry path: {sanitize_text(repr(name))}",
            error_code="E_UNSAFE_ARCHIVE",
        )


# ---------------------------------------------------------------------------
# Pure-Stdlib Protobuf Binary Wire-Format Decoder (BundleConfig.pb)
# ---------------------------------------------------------------------------

def _read_varint(data: bytes, pos: int, end: int) -> tuple[int, int]:
    """Decode an unsigned base-128 protobuf varint (max 10 bytes)."""
    value = 0
    shift = 0
    count = 0
    while pos < end:
        byte = data[pos]
        pos += 1
        count += 1
        if count == 10 and (byte & 0xFE) != 0:
            raise UnableError(
                "Malformed protobuf varint (64-bit overflow).",
                error_code="E_INVALID_PROTOBUF",
            )
        value |= (byte & 0x7F) << shift
        if not (byte & 0x80):
            return value, pos
        shift += 7
        if count >= 10:
            raise UnableError(
                "Malformed protobuf varint (exceeds 10 bytes).",
                error_code="E_INVALID_PROTOBUF",
            )
    raise UnableError("Truncated protobuf varint.", error_code="E_INVALID_PROTOBUF")


def decode_protobuf_fields(
    data: bytes,
    *,
    max_fields: int = MAX_PROTOBUF_FIELDS,
) -> list[tuple[int, int, int | bytes]]:
    """Decode raw protobuf binary wire fields into (field_number, wire_type, value).

    Supports wire types 0 (varint), 1 (64-bit fixed), 2 (length-delimited),
    and 5 (32-bit fixed). Rejects field number 0, deprecated group wire types
    (3/4), reserved wire types (6/7), truncated buffers, and oversized field counts.
    """
    fields: list[tuple[int, int, int | bytes]] = []
    pos = 0
    end = len(data)
    while pos < end:
        if len(fields) >= max_fields:
            raise UnableError(
                f"Protobuf message exceeds field limit ({max_fields}).",
                error_code="E_INVALID_PROTOBUF",
            )
        tag, pos = _read_varint(data, pos, end)
        field_num = tag >> 3
        wire_type = tag & 0x7
        if field_num <= 0 or field_num > 536_870_911:
            raise UnableError(
                f"Invalid protobuf field number: {field_num}.",
                error_code="E_INVALID_PROTOBUF",
            )
        if wire_type == 0:
            val, pos = _read_varint(data, pos, end)
            fields.append((field_num, wire_type, val))
        elif wire_type == 1:
            if pos + 8 > end:
                raise UnableError(
                    "Truncated protobuf 64-bit fixed field.",
                    error_code="E_INVALID_PROTOBUF",
                )
            fields.append((field_num, wire_type, data[pos : pos + 8]))
            pos += 8
        elif wire_type == 2:
            length, pos = _read_varint(data, pos, end)
            if length < 0 or pos + length > end:
                raise UnableError(
                    "Truncated protobuf length-delimited field.",
                    error_code="E_INVALID_PROTOBUF",
                )
            fields.append((field_num, wire_type, data[pos : pos + length]))
            pos += length
        elif wire_type == 5:
            if pos + 4 > end:
                raise UnableError(
                    "Truncated protobuf 32-bit fixed field.",
                    error_code="E_INVALID_PROTOBUF",
                )
            fields.append((field_num, wire_type, data[pos : pos + 4]))
            pos += 4
        else:
            raise UnableError(
                f"Unsupported or invalid protobuf wire type {wire_type} on field {field_num}.",
                error_code="E_INVALID_PROTOBUF",
            )
    return fields


def _decode_utf8_strict(blob: bytes, field_label: str) -> str:
    try:
        return blob.decode("utf-8", errors="strict")
    except UnicodeDecodeError as exc:
        raise UnableError(
            f"Invalid UTF-8 string in BundleConfig.pb field '{field_label}'.",
            error_code="E_INVALID_PROTOBUF",
        ) from exc


def decode_bundle_config_pb(data: bytes, depth: int = 0) -> dict[str, Any]:
    """Decode android.bundle.BundleConfig protobuf binary (google/bundletool config.proto)."""
    if len(data) > MAX_PROTOBUF_BYTES:
        raise UnableError(
            f"BundleConfig.pb exceeds size limit ({MAX_PROTOBUF_BYTES} bytes).",
            error_code="E_INVALID_PROTOBUF",
        )
    if depth > MAX_PROTOBUF_DEPTH:
        raise UnableError(
            "BundleConfig.pb exceeds maximum protobuf nesting depth.",
            error_code="E_INVALID_PROTOBUF",
        )

    bundletool_version: str | None = None
    bundle_type_val = 0
    uncompress_native_present = False
    uncompress_native_enabled = False
    uncompress_native_enabled_explicit = False
    alignment_val = 0
    alignment_explicit = False
    uncompress_dex_enabled: bool | None = None
    store_archive_enabled: bool | None = None
    uncompressed_globs: list[str] = []
    asset_compression_val: int | None = None
    unknown_top_fields: set[int] = set()

    def _expect_wire(field_name: str, wire_type: int, expected: int) -> None:
        if wire_type != expected:
            raise UnableError(
                f"BundleConfig.pb field '{field_name}' has unexpected wire type {wire_type} (expected {expected}).",
                error_code="E_INVALID_PROTOBUF",
            )

    for fnum, wtype, val in decode_protobuf_fields(data):
        if fnum == 1:
            # Bundletool bundletool = 1;
            _expect_wire("bundletool", wtype, 2)
            assert isinstance(val, bytes)
            for sf, sw, sv in decode_protobuf_fields(val):
                if sf == 2:
                    _expect_wire("bundletool.version", sw, 2)
                    assert isinstance(sv, bytes)
                    bundletool_version = _decode_utf8_strict(sv, "bundletool.version")
        elif fnum == 2:
            # Optimizations optimizations = 2; (merge repeated occurrences per proto3 spec)
            _expect_wire("optimizations", wtype, 2)
            assert isinstance(val, bytes)
            for of, ow, ov in decode_protobuf_fields(val):
                if of == 2:
                    # UncompressNativeLibraries uncompress_native_libraries = 2;
                    _expect_wire("optimizations.uncompress_native_libraries", ow, 2)
                    assert isinstance(ov, bytes)
                    uncompress_native_present = True
                    for uf, uw, uv in decode_protobuf_fields(ov):
                        if uf == 1:
                            _expect_wire("uncompress_native_libraries.enabled", uw, 0)
                            assert isinstance(uv, int)
                            uncompress_native_enabled = uv != 0
                            uncompress_native_enabled_explicit = True
                        elif uf == 2:
                            _expect_wire("uncompress_native_libraries.alignment", uw, 0)
                            assert isinstance(uv, int)
                            alignment_val = uv
                            alignment_explicit = True
                elif of == 3:
                    # UncompressDexFiles uncompress_dex_files = 3;
                    _expect_wire("optimizations.uncompress_dex_files", ow, 2)
                    assert isinstance(ov, bytes)
                    if uncompress_dex_enabled is None:
                        uncompress_dex_enabled = False
                    for df, dw, dv in decode_protobuf_fields(ov):
                        if df == 1:
                            _expect_wire("uncompress_dex_files.enabled", dw, 0)
                            assert isinstance(dv, int)
                            uncompress_dex_enabled = dv != 0
                elif of == 5:
                    # StoreArchive store_archive = 5;
                    _expect_wire("optimizations.store_archive", ow, 2)
                    assert isinstance(ov, bytes)
                    if store_archive_enabled is None:
                        store_archive_enabled = False
                    for sf, sw, sv in decode_protobuf_fields(ov):
                        if sf == 1:
                            _expect_wire("store_archive.enabled", sw, 0)
                            assert isinstance(sv, int)
                            store_archive_enabled = sv != 0
        elif fnum == 3:
            # Compression compression = 3;
            _expect_wire("compression", wtype, 2)
            assert isinstance(val, bytes)
            for cf, cw, cv in decode_protobuf_fields(val):
                if cf == 1:
                    _expect_wire("compression.uncompressed_glob", cw, 2)
                    assert isinstance(cv, bytes)
                    uncompressed_globs.append(
                        sanitize_text(_decode_utf8_strict(cv, "compression.uncompressed_glob"))
                    )
                elif cf == 2:
                    _expect_wire("compression.install_time_asset_module_default_compression", cw, 0)
                    assert isinstance(cv, int)
                    asset_compression_val = cv
        elif fnum == 8:
            # BundleType type = 8;
            _expect_wire("type", wtype, 0)
            assert isinstance(val, int)
            bundle_type_val = val
        else:
            unknown_top_fields.add(fnum)

    alignment_name = PAGE_ALIGNMENT_NAMES.get(alignment_val, f"UNKNOWN({alignment_val})")
    bundle_type_name = BUNDLE_TYPE_NAMES.get(bundle_type_val, f"UNKNOWN({bundle_type_val})")

    return {
        "present": True,
        "size_bytes": len(data),
        "bundletool_version": sanitize_text(bundletool_version) if bundletool_version else None,
        "bundle_type": bundle_type_name,
        "uncompress_native_libraries": {
            "present": uncompress_native_present,
            "enabled": uncompress_native_enabled,
            "enabled_explicitly_set": uncompress_native_enabled_explicit,
            "alignment": alignment_name,
            "alignment_value": alignment_val,
            "alignment_explicitly_set": alignment_explicit,
        },
        "uncompress_dex_files_enabled": uncompress_dex_enabled,
        "store_archive_enabled": store_archive_enabled,
        "uncompressed_globs": uncompressed_globs,
        "asset_module_default_compression": (
            ASSET_COMPRESSION_NAMES.get(asset_compression_val, f"UNKNOWN({asset_compression_val})")
            if asset_compression_val is not None
            else None
        ),
        "unknown_field_numbers": sorted(unknown_top_fields),
    }


# ---------------------------------------------------------------------------
# Pure-Stdlib Little-Endian ELF64 PT_LOAD Alignment Parser
# ---------------------------------------------------------------------------

def inspect_elf64_bytes(data: bytes, expected_abi: str, label: str) -> dict[str, Any]:
    """Parse little-endian ELF64 PT_LOAD segments and verify 16 KB alignment."""
    if expected_abi not in ELF64_MACHINES:
        raise UnableError(
            f"Unsupported 64-bit ABI '{expected_abi}' for {label}.",
            error_code="E_INVALID_ELF",
        )
    expected_machine = ELF64_MACHINES[expected_abi]
    size = len(data)
    if size < ELF64_HEADER.size:
        raise UnableError(f"Truncated ELF64 header in {label}.", error_code="E_INVALID_ELF")

    (
        ident,
        e_type,
        e_machine,
        e_version,
        _entry,
        e_phoff,
        _shoff,
        _flags,
        e_ehsize,
        e_phentsize,
        e_phnum,
        *_rest,
    ) = ELF64_HEADER.unpack_from(data, 0)

    if ident[:4] != b"\x7fELF":
        raise UnableError(f"Not an ELF file: {label}.", error_code="E_INVALID_ELF")
    if ident[4] != 2 or ident[5] != 1 or ident[6] != 1:
        raise UnableError(
            f"Expected little-endian ELF64 v1 shared object in {label}.",
            error_code="E_INVALID_ELF",
        )
    if e_type != 3 or e_version != 1 or e_ehsize != ELF64_HEADER.size:
        raise UnableError(
            f"Expected ET_DYN ELF64 shared object in {label}.",
            error_code="E_INVALID_ELF",
        )
    if e_machine != expected_machine:
        raise UnableError(
            f"ELF64 machine mismatch in {label}: expected {expected_machine} ({expected_abi}), got {e_machine}.",
            error_code="E_INVALID_ELF",
        )
    if (
        not 0 < e_phnum < 0xFFFF
        or e_phentsize != ELF64_PROGRAM_HEADER.size
        or e_phoff < e_ehsize
        or e_phoff + e_phnum * e_phentsize > size
    ):
        raise UnableError(
            f"Invalid ELF64 program header table in {label}.",
            error_code="E_INVALID_ELF",
        )

    load_count = 0
    min_align: int | None = None
    load_issues: list[dict[str, int]] = []
    for idx in range(e_phnum):
        pos = e_phoff + idx * e_phentsize
        p_type, _p_flags, p_offset, p_vaddr, _p_paddr, p_filesz, p_memsz, p_align = (
            ELF64_PROGRAM_HEADER.unpack_from(data, pos)
        )
        if p_type != 1:  # PT_LOAD
            continue
        load_count += 1
        if p_filesz > p_memsz or p_offset + p_filesz > size:
            raise UnableError(
                f"Invalid PT_LOAD segment range (index {idx}) in {label}.",
                error_code="E_INVALID_ELF",
            )
        if min_align is None or p_align < min_align:
            min_align = p_align
        is_pow2 = p_align > 0 and (p_align & (p_align - 1)) == 0
        if p_align < PAGE_SIZE or not is_pow2 or ((p_offset - p_vaddr) % p_align) != 0:
            load_issues.append({
                "program_header": idx,
                "p_align": p_align,
                "p_offset": p_offset,
                "p_vaddr": p_vaddr,
            })

    if load_count == 0:
        raise UnableError(
            f"ELF64 shared object has no PT_LOAD segments: {label}.",
            error_code="E_INVALID_ELF",
        )

    return {
        "sha256": hashlib.sha256(data).hexdigest(),
        "size_bytes": size,
        "load_segment_count": load_count,
        "min_p_align": min_align,
        "aligned_16kb": len(load_issues) == 0,
        "load_issues": load_issues,
    }


# ---------------------------------------------------------------------------
# Fail-Closed ZIP / AAB / AAR Inspection
# ---------------------------------------------------------------------------

def _validate_zip_entries(zf: ZipFile, label: str) -> tuple[list[ZipInfo], set[str]]:
    entries = zf.infolist()
    if len(entries) > MAX_ZIP_ENTRIES:
        raise UnableError(
            f"Archive exceeds entry count limit ({MAX_ZIP_ENTRIES}): {label}",
            error_code="E_UNSAFE_ARCHIVE",
        )
    seen: set[str] = set()
    total_declared = 0
    for entry in entries:
        _safe_zip_member_name(entry.filename)
        if entry.filename in seen:
            raise UnableError(
                f"Duplicate archive entry '{entry.filename}' in {label}.",
                error_code="E_UNSAFE_ARCHIVE",
            )
        seen.add(entry.filename)
        if entry.flag_bits & 1:
            raise UnableError(
                f"Encrypted ZIP entry '{entry.filename}' rejected in {label}.",
                error_code="E_UNSAFE_ARCHIVE",
            )
        if entry.compress_type not in (ZIP_STORED, ZIP_DEFLATED):
            raise UnableError(
                f"Unsupported ZIP compression method ({entry.compress_type}) for '{entry.filename}' in {label}.",
                error_code="E_UNSAFE_ARCHIVE",
            )
        if stat.S_ISLNK(entry.external_attr >> 16):
            raise UnableError(
                f"Symlink ZIP entry '{entry.filename}' rejected in {label}.",
                error_code="E_UNSAFE_ARCHIVE",
            )
        if entry.file_size > MAX_ENTRY_BYTES:
            raise UnableError(
                f"Archive entry '{entry.filename}' exceeds size limit in {label}.",
                error_code="E_UNSAFE_ARCHIVE",
            )
        total_declared += entry.file_size
        if total_declared > MAX_TOTAL_UNCOMPRESSED_BYTES:
            raise UnableError(
                f"Archive exceeds total uncompressed size limit in {label}.",
                error_code="E_UNSAFE_ARCHIVE",
            )
        if entry.compress_type == ZIP_DEFLATED:
            if entry.compress_size == 0 and entry.file_size > 0:
                raise UnableError(
                    f"Invalid compressed size for '{entry.filename}' in {label}.",
                    error_code="E_UNSAFE_ARCHIVE",
                )
            if (
                entry.file_size > 1024 * 1024
                and entry.compress_size > 0
                and (entry.file_size / entry.compress_size) > MAX_COMPRESSION_RATIO
            ):
                raise UnableError(
                    f"Potential zip-bomb detected for '{entry.filename}' in {label}.",
                    error_code="E_UNSAFE_ARCHIVE",
                )
        elif entry.compress_size != entry.file_size:
            raise UnableError(
                f"Stored ZIP entry '{entry.filename}' has inconsistent sizes in {label}.",
                error_code="E_UNSAFE_ARCHIVE",
            )
    return entries, seen


def _zip_local_data_offset(raw_archive: bytes, entry: ZipInfo, label: str) -> int:
    off = entry.header_offset
    if off < 0 or off + ZIP_LOCAL_HEADER.size > len(raw_archive):
        raise UnableError(
            f"Invalid ZIP local header offset for '{entry.filename}' in {label}.",
            error_code="E_UNSAFE_ARCHIVE",
        )
    (
        sig,
        _ver,
        flags,
        compression,
        _mtime,
        _mdate,
        crc,
        comp_size,
        uncomp_size,
        name_len,
        extra_len,
    ) = ZIP_LOCAL_HEADER.unpack_from(raw_archive, off)
    if sig != b"PK\x03\x04" or flags != entry.flag_bits or compression != entry.compress_type:
        raise UnableError(
            f"ZIP local header does not match central directory for '{entry.filename}' in {label}.",
            error_code="E_UNSAFE_ARCHIVE",
        )
    if not (flags & 8):
        if (crc, comp_size, uncomp_size) != (entry.CRC, entry.compress_size, entry.file_size):
            raise UnableError(
                f"ZIP local header sizes/CRC mismatch for '{entry.filename}' in {label}.",
                error_code="E_UNSAFE_ARCHIVE",
            )
    data_off = off + ZIP_LOCAL_HEADER.size + name_len + extra_len
    if data_off + entry.compress_size > len(raw_archive):
        raise UnableError(
            f"ZIP entry data range out of bounds for '{entry.filename}' in {label}.",
            error_code="E_UNSAFE_ARCHIVE",
        )
    return data_off


def _read_zip_entry_bounded(
    zf: ZipFile, entry: ZipInfo, remaining_budget: int, label: str
) -> bytes:
    limit = min(MAX_ENTRY_BYTES, remaining_budget)
    if limit <= 0:
        raise UnableError(f"Archive exceeds read budget in {label}.", error_code="E_UNSAFE_ARCHIVE")
    with zf.open(entry) as stream:
        data = stream.read(limit + 1)
    if len(data) > limit:
        raise UnableError(
            f"Archive entry '{entry.filename}' exceeds uncompressed read limit in {label}.",
            error_code="E_UNSAFE_ARCHIVE",
        )
    return data


def _match_aab_64bit_so(entry_name: str) -> tuple[str, str, str] | None:
    """Return (module, abi, so_name) for 64-bit .so inside an AAB."""
    parts = entry_name.split("/")
    if not parts[-1].endswith(".so"):
        return None
    if len(parts) == 4 and parts[1] == "lib" and parts[2] in SUPPORTED_64BIT_ABIS:
        return parts[0], parts[2], parts[3]
    if len(parts) == 3 and parts[0] == "lib" and parts[1] in SUPPORTED_64BIT_ABIS:
        return "base", parts[1], parts[2]
    return None


def _match_aar_64bit_so(entry_name: str) -> tuple[str, str] | None:
    parts = entry_name.split("/")
    if len(parts) == 3 and parts[0] == "jni" and parts[1] in SUPPORTED_64BIT_ABIS and parts[2].endswith(".so"):
        return parts[1], parts[2]
    return None


def _match_dir_64bit_so(rel_posix: str) -> tuple[str, str] | None:
    parts = rel_posix.split("/")
    if not parts[-1].endswith(".so") or len(parts) < 2:
        return None
    abi = parts[-2]
    if abi not in SUPPORTED_64BIT_ABIS:
        return None
    if len(parts) == 2:
        return abi, parts[-1]
    if parts[-3] in ("lib", "jni", "jniLibs"):
        return abi, parts[-1]
    return None


def inspect_aab(aab_path: Path) -> dict[str, Any]:
    """Inspect .aab BundleConfig.pb, 64-bit .so ZIP storage/alignment, and ELF64 PT_LOAD."""
    label = sanitize_text(aab_path.name)
    if aab_path.suffix.lower() != ".aab":
        raise UnableError(
            f"--aab target must have .aab extension: {label}",
            error_code="E_INVALID_ARGS",
        )
    raw_archive = _read_regular_file_bytes(aab_path, MAX_ARCHIVE_BYTES, f"AAB {label}")
    archive_sha256 = hashlib.sha256(raw_archive).hexdigest()

    elf_records: list[dict[str, Any]] = []
    zip_issues: list[dict[str, Any]] = []
    bundle_config: dict[str, Any] | None = None
    total_read = 0

    try:
        with ZipFile(io.BytesIO(raw_archive)) as zf:
            entries, seen = _validate_zip_entries(zf, label)
            if "BundleConfig.pb" not in seen:
                raise UnableError(
                    f"AAB archive is missing required BundleConfig.pb: {label}.",
                    error_code="E_UNSAFE_ARCHIVE",
                )
            for entry in entries:
                if entry.filename == "BundleConfig.pb":
                    pb_bytes = _read_zip_entry_bounded(
                        zf, entry, MAX_TOTAL_UNCOMPRESSED_BYTES - total_read, label
                    )
                    total_read += len(pb_bytes)
                    bundle_config = decode_bundle_config_pb(pb_bytes)
                    break

            for entry in entries:
                matched = _match_aab_64bit_so(entry.filename)
                if matched is None:
                    continue
                module, abi, so_name = matched
                data_off = _zip_local_data_offset(raw_archive, entry, label)
                compress_method = "ZIP_STORED" if entry.compress_type == ZIP_STORED else "ZIP_DEFLATED"
                offset_aligned = (data_off % PAGE_SIZE) == 0 if entry.compress_type == ZIP_STORED else False
                if entry.compress_type != ZIP_STORED:
                    zip_issues.append({
                        "reason": "so_compressed_deflated",
                        "module": module,
                        "abi": abi,
                        "so_name": so_name,
                        "entry": entry.filename,
                        "compress_method": compress_method,
                        "zip_data_offset": data_off,
                        "offset_mod_16384": data_off % PAGE_SIZE,
                    })
                elif not offset_aligned:
                    zip_issues.append({
                        "reason": "so_zip_offset_unaligned",
                        "module": module,
                        "abi": abi,
                        "so_name": so_name,
                        "entry": entry.filename,
                        "compress_method": compress_method,
                        "zip_data_offset": data_off,
                        "offset_mod_16384": data_off % PAGE_SIZE,
                    })

                so_bytes = _read_zip_entry_bounded(
                    zf, entry, MAX_TOTAL_UNCOMPRESSED_BYTES - total_read, label
                )
                total_read += len(so_bytes)
                elf = inspect_elf64_bytes(so_bytes, abi, f"{label}:{entry.filename}")
                elf_records.append({
                    "source": label,
                    "source_kind": "aab",
                    "module": module,
                    "entry": entry.filename,
                    "abi": abi,
                    "so_name": so_name,
                    "compress_method": compress_method,
                    "zip_data_offset": data_off,
                    "zip_offset_aligned_16kb": offset_aligned,
                    **elf,
                })
    except UnableError:
        raise
    except INPUT_ERRORS as exc:
        raise UnableError(
            f"Failed to read AAB {label}: {sanitize_text(str(exc))}",
            error_code="E_UNSAFE_ARCHIVE",
        ) from exc

    assert bundle_config is not None
    return {
        "label": label,
        "sha256": archive_sha256,
        "bundle_config": bundle_config,
        "elf64_libraries": elf_records,
        "zip_issues": zip_issues,
    }


def inspect_aar(aar_path: Path, label: str | None = None, stop_at: Path | None = None) -> list[dict[str, Any]]:
    """Inspect 64-bit ELF .so binaries inside an .aar archive."""
    safe_label = label or sanitize_text(aar_path.name)
    raw_archive = _read_regular_file_bytes(aar_path, MAX_ARCHIVE_BYTES, f"AAR {safe_label}", stop_at=stop_at)
    records: list[dict[str, Any]] = []
    total_read = 0
    try:
        with ZipFile(io.BytesIO(raw_archive)) as zf:
            entries, seen = _validate_zip_entries(zf, safe_label)
            if "AndroidManifest.xml" not in seen:
                raise UnableError(
                    f"AAR archive is missing AndroidManifest.xml: {safe_label}.",
                    error_code="E_UNSAFE_ARCHIVE",
                )
            for entry in entries:
                matched = _match_aar_64bit_so(entry.filename)
                if matched is None:
                    continue
                abi, so_name = matched
                so_bytes = _read_zip_entry_bounded(
                    zf, entry, MAX_TOTAL_UNCOMPRESSED_BYTES - total_read, safe_label
                )
                total_read += len(so_bytes)
                elf = inspect_elf64_bytes(so_bytes, abi, f"{safe_label}:{entry.filename}")
                records.append({
                    "source": safe_label,
                    "source_kind": "aar",
                    "module": None,
                    "entry": entry.filename,
                    "abi": abi,
                    "so_name": so_name,
                    "compress_method": None,
                    "zip_data_offset": None,
                    "zip_offset_aligned_16kb": None,
                    **elf,
                })
    except UnableError:
        raise
    except INPUT_ERRORS as exc:
        raise UnableError(
            f"Failed to read AAR {safe_label}: {sanitize_text(str(exc))}",
            error_code="E_UNSAFE_ARCHIVE",
        ) from exc
    return records


def inspect_so_directory(so_dir: Path) -> list[dict[str, Any]]:
    """Inspect 64-bit ELF .so binaries in a directory."""
    abs_dir = _validate_directory(so_dir, "--so-dir")
    label = sanitize_text(abs_dir.name)
    records: list[dict[str, Any]] = []
    seen_files = 0
    total_bytes = 0
    for cur_root, dirnames, filenames in os.walk(abs_dir, followlinks=False):
        root_p = Path(cur_root)
        kept: list[str] = []
        for d in sorted(dirnames):
            if d in SKIP_DIR_NAMES:
                continue
            cand = root_p / d
            if _is_link_or_reparse(cand):
                raise UnableError(
                    f"Symlink/reparse directory rejected in {label}: {sanitize_text(d)}",
                    error_code="E_UNSAFE_PATH",
                )
            kept.append(d)
        dirnames[:] = kept
        for fname in sorted(filenames):
            seen_files += 1
            if seen_files > MAX_PROJECT_FILES:
                raise UnableError(
                    f"--so-dir exceeds file scan limit ({MAX_PROJECT_FILES}): {label}",
                    error_code="E_IO_ERROR",
                )
            fpath = root_p / fname
            if _is_link_or_reparse(fpath):
                raise UnableError(
                    f"Symlink/reparse file rejected in {label}: {sanitize_text(fname)}",
                    error_code="E_UNSAFE_PATH",
                )
            rel = fpath.relative_to(abs_dir).as_posix()
            matched = _match_dir_64bit_so(rel)
            if matched is None:
                continue
            abi, so_name = matched
            limit = min(MAX_ENTRY_BYTES, MAX_TOTAL_UNCOMPRESSED_BYTES - total_bytes)
            so_bytes = _read_regular_file_bytes(fpath, limit, f"Native library {rel}", stop_at=abs_dir)
            total_bytes += len(so_bytes)
            elf = inspect_elf64_bytes(so_bytes, abi, f"{label}:{rel}")
            records.append({
                "source": label,
                "source_kind": "directory",
                "module": None,
                "entry": rel,
                "abi": abi,
                "so_name": so_name,
                "compress_method": None,
                "zip_data_offset": None,
                "zip_offset_aligned_16kb": None,
                **elf,
            })
    return records


# ---------------------------------------------------------------------------
# Gradle / TOML / CMake / cinterop Static Parsers
# ---------------------------------------------------------------------------

def _parse_version_tuple(raw: str | None) -> tuple[int, int, int] | None:
    """Parse version string like '9.0.0-alpha05', '2.0.21', '26.3.11579264', 'r26d'."""
    if not raw:
        return None
    cleaned = raw.strip()
    if cleaned and cleaned[0] in ("v", "V", "r", "R") and len(cleaned) > 1 and cleaned[1].isdigit():
        cleaned = cleaned[1:]
    match = re.match(r"^(\d+)(?:\.(\d+))?(?:\.(\d+))?", cleaned)
    if not match:
        return None
    major = int(match.group(1))
    minor = int(match.group(2) or 0)
    patch = int(match.group(3) or 0)
    return (major, minor, patch)


def _strip_c_style_comments_preserve_lines(text: str) -> str:
    """Strip // and /* */ comments while preserving string literals and line numbers."""
    out: list[str] = []
    i = 0
    n = len(text)
    in_quote: str | None = None
    while i < n:
        ch = text[i]
        nxt = text[i + 1] if i + 1 < n else ""
        if in_quote is not None:
            out.append(ch)
            if ch == "\\" and i + 1 < n:
                out.append(nxt)
                i += 2
                continue
            if ch == in_quote:
                in_quote = None
            i += 1
            continue
        if ch in ('"', "'"):
            in_quote = ch
            out.append(ch)
            i += 1
            continue
        if ch == "/" and nxt == "/":
            while i < n and text[i] != "\n":
                i += 1
            continue
        if ch == "/" and nxt == "*":
            i += 2
            while i < n:
                if text[i] == "*" and i + 1 < n and text[i + 1] == "/":
                    i += 2
                    break
                if text[i] == "\n":
                    out.append("\n")
                i += 1
            continue
        out.append(ch)
        i += 1
    return "".join(out)


def _strip_hash_comments_preserve_lines(text: str) -> str:
    lines: list[str] = []
    for raw_line in text.splitlines():
        in_quote: str | None = None
        cut = len(raw_line)
        i = 0
        while i < len(raw_line):
            ch = raw_line[i]
            if in_quote:
                if ch == "\\" and i + 1 < len(raw_line):
                    i += 2
                    continue
                if ch == in_quote:
                    in_quote = None
            else:
                if ch in ('"', "'"):
                    in_quote = ch
                elif ch == "#":
                    cut = i
                    break
            i += 1
        lines.append(raw_line[:cut])
    return "\n".join(lines)


def _toml_key_to_accessor(key: str) -> str:
    return re.sub(r"[-_]+", ".", key.strip())


def _find_toml_key_lines(text: str) -> dict[tuple[str, str], int]:
    """Map (section, key) -> 1-based line number in libs.versions.toml."""
    section = ""
    mapping: dict[tuple[str, str], int] = {}
    for lineno, raw_line in enumerate(text.splitlines(), start=1):
        stripped = raw_line.strip()
        if not stripped or stripped.startswith("#"):
            continue
        sec_m = re.match(r"^\[([A-Za-z0-9_.-]+)\]", stripped)
        if sec_m:
            section = sec_m.group(1)
            continue
        kv_m = re.match(r"""^(?:"([^"]+)"|'([^']+)'|([A-Za-z0-9_-]+))\s*=""", stripped)
        if kv_m:
            key = kv_m.group(1) or kv_m.group(2) or kv_m.group(3)
            if key and (section, key) not in mapping:
                mapping[(section, key)] = lineno
    return mapping


def _extract_toml_version(entry: Any, versions_table: dict[str, str]) -> tuple[str | None, str | None]:
    """Return (resolved_version, version_ref_key) from a TOML plugin/library entry."""
    if isinstance(entry, str):
        parts = entry.split(":")
        if len(parts) >= 2:
            return parts[-1].strip(), None
        return None, None
    if isinstance(entry, dict):
        ver_val = entry.get("version")
        if isinstance(ver_val, str):
            return ver_val.strip(), None
        if isinstance(ver_val, dict):
            if isinstance(ver_val.get("ref"), str):
                ref_key = ver_val["ref"].strip()
                return versions_table.get(ref_key), ref_key
            for k in ("strictly", "require", "prefer"):
                if isinstance(ver_val.get(k), str):
                    return ver_val[k].strip(), None
    return None, None


def _parse_version_catalog(rel_path: str, text: str) -> dict[str, Any]:
    """Parse gradle/libs.versions.toml using stdlib tomllib."""
    try:
        parsed = tomllib.loads(text)
    except tomllib.TOMLDecodeError as exc:
        raise UnableError(
            f"Malformed TOML in {rel_path}: {sanitize_text(str(exc))}",
            error_code="E_INVALID_INPUT",
        ) from exc

    key_lines = _find_toml_key_lines(text)
    raw_versions = parsed.get("versions", {})
    versions: dict[str, str] = {}
    version_lines: dict[str, int] = {}
    if isinstance(raw_versions, dict):
        for k, v in raw_versions.items():
            if isinstance(v, str):
                versions[k] = v.strip()
                version_lines[k] = key_lines.get(("versions", k), 1)
            elif isinstance(v, dict):
                for subk in ("strictly", "require", "prefer"):
                    if isinstance(v.get(subk), str):
                        versions[k] = v[subk].strip()
                        version_lines[k] = key_lines.get(("versions", k), 1)
                        break

    # Map accessor ("libs.plugins.<acc>" and "<acc>") -> plugin info
    plugin_aliases: dict[str, dict[str, Any]] = {}
    agp_versions: list[dict[str, Any]] = []
    kotlin_versions: list[dict[str, Any]] = []
    ndk_versions: list[dict[str, Any]] = []

    raw_plugins = parsed.get("plugins", {})
    if isinstance(raw_plugins, dict):
        for pkey, pval in raw_plugins.items():
            plugin_id: str | None = None
            if isinstance(pval, str):
                parts = pval.split(":")
                if len(parts) >= 2:
                    plugin_id = parts[0].strip()
            elif isinstance(pval, dict) and isinstance(pval.get("id"), str):
                plugin_id = pval["id"].strip()
            if not plugin_id:
                continue
            ver, ref_key = _extract_toml_version(pval, versions)
            pline = key_lines.get(("plugins", pkey), 1)
            vline = version_lines.get(ref_key, pline) if ref_key else pline
            acc = _toml_key_to_accessor(pkey)
            info = {
                "key": pkey,
                "accessor": f"libs.plugins.{acc}",
                "id": plugin_id,
                "version": ver,
                "file": rel_path,
                "line": pline,
            }
            plugin_aliases[f"libs.plugins.{acc}"] = info
            plugin_aliases[f"libs.plugins.{pkey}"] = info
            if ver:
                if plugin_id in ANDROID_AGP_PLUGIN_IDS:
                    agp_versions.append({"version": ver, "file": rel_path, "line": vline, "source": f"plugin:{plugin_id}"})
                elif plugin_id.startswith("org.jetbrains.kotlin."):
                    kotlin_versions.append({"version": ver, "file": rel_path, "line": vline, "source": f"plugin:{plugin_id}"})

    raw_libs = parsed.get("libraries", {})
    if isinstance(raw_libs, dict):
        for lkey, lval in raw_libs.items():
            module_name: str | None = None
            if isinstance(lval, str):
                parts = lval.split(":")
                if len(parts) >= 2:
                    module_name = f"{parts[0]}:{parts[1]}"
            elif isinstance(lval, dict):
                if isinstance(lval.get("module"), str):
                    module_name = lval["module"].strip()
                elif isinstance(lval.get("group"), str) and isinstance(lval.get("name"), str):
                    module_name = f"{lval['group'].strip()}:{lval['name'].strip()}"
            if not module_name:
                continue
            ver, ref_key = _extract_toml_version(lval, versions)
            lline = key_lines.get(("libraries", lkey), 1)
            vline = version_lines.get(ref_key, lline) if ref_key else lline
            if ver:
                if module_name == "com.android.tools.build:gradle":
                    agp_versions.append({"version": ver, "file": rel_path, "line": vline, "source": f"library:{module_name}"})
                elif module_name == "org.jetbrains.kotlin:kotlin-gradle-plugin":
                    kotlin_versions.append({"version": ver, "file": rel_path, "line": vline, "source": f"library:{module_name}"})

    # Direct [versions] keys for agp / kotlin / ndk if not already captured
    for vkey, vval in versions.items():
        norm = re.sub(r"[-_]+", "", vkey.lower())
        vline = version_lines.get(vkey, 1)
        if norm in ("agp", "androidgradleplugin") and not agp_versions:
            agp_versions.append({"version": vval, "file": rel_path, "line": vline, "source": f"versions.{vkey}"})
        elif norm in ("kotlin", "kotlingradleplugin") and not kotlin_versions:
            kotlin_versions.append({"version": vval, "file": rel_path, "line": vline, "source": f"versions.{vkey}"})
        elif norm in ("ndk", "ndkversion", "androidndk", "androidndkversion"):
            ndk_versions.append({"version": vval, "file": rel_path, "line": vline, "source": f"versions.{vkey}"})

    return {
        "file": rel_path,
        "versions": versions,
        "version_lines": version_lines,
        "plugin_aliases": plugin_aliases,
        "agp_versions": agp_versions,
        "kotlin_versions": kotlin_versions,
        "ndk_versions": ndk_versions,
    }


def _scan_gradle_file(
    rel_path: str,
    text: str,
    catalog_aliases: dict[str, dict[str, Any]],
    catalog_versions: dict[str, str],
) -> dict[str, Any]:
    """Extract applied plugins, versions, legacy jniLibs packaging, and native flags from a Gradle script."""
    stripped = _strip_c_style_comments_preserve_lines(text)
    lines = stripped.splitlines()

    applied_plugins: list[dict[str, Any]] = []
    agp_versions: list[dict[str, Any]] = []
    kotlin_versions: list[dict[str, Any]] = []
    ndk_versions: list[dict[str, Any]] = []
    legacy_packaging_hits: list[dict[str, Any]] = []
    explicit_4kb_hits: list[dict[str, Any]] = []

    has_16kb_flag = bool(FLAG_16KB_RE.search(stripped))
    has_kmp_android_native = bool(KMP_ANDROID_NATIVE_TARGET_RE.search(stripped))
    has_kmp_shared_or_cinterop = bool(KMP_SHARED_OR_CINTEROP_RE.search(stripped))
    kmp_native_line = 1

    # Brace-nesting block tracker so we distinguish jniLibs { ... } from dex { ... }
    block_stack: list[str] = []
    pending_block_name: str | None = None

    for lineno, line in enumerate(lines, start=1):
        sline = line.strip()
        if not sline:
            continue

        if has_kmp_android_native and kmp_native_line == 1 and KMP_ANDROID_NATIVE_TARGET_RE.search(sline):
            kmp_native_line = lineno

        # Collect all named `{` block openings on this line (supports single-line nested blocks)
        line_opens = [
            (m.start(), m.group(1))
            for m in re.finditer(r"\b([A-Za-z_][A-Za-z0-9_]*)\s*(?:\([^)]*\))?\s*\{", sline)
        ]

        # Check single-line dotted useLegacyPackaging before brace shifts
        if USE_LEGACY_DOTTED_RE.search(sline):
            legacy_packaging_hits.append({
                "file": rel_path,
                "line": lineno,
                "snippet": sanitize_text(sline[:160]),
            })
        elif USE_LEGACY_INLINE_RE.search(sline):
            # Active context includes current block_stack plus all blocks opened earlier on this line
            ul_pos = sline.find("useLegacyPackaging")
            active_blocks = list(block_stack)
            for pos_open, bname in line_opens:
                if pos_open < ul_pos:
                    active_blocks.append(bname)
            # Flag if inside jniLibs block (and NOT inside dex block)
            if "jniLibs" in active_blocks and (not active_blocks or active_blocks[-1] != "dex"):
                legacy_packaging_hits.append({
                    "file": rel_path,
                    "line": lineno,
                    "snippet": sanitize_text(sline[:160]),
                })

        # Track braces character by character on this line
        opens = sline.count("{")
        closes = sline.count("}")
        if opens > 0:
            names_for_opens = [bname for _, bname in line_opens]
            if not names_for_opens and pending_block_name:
                names_for_opens = [pending_block_name]
            for idx_o in range(opens):
                block_stack.append(names_for_opens[idx_o] if idx_o < len(names_for_opens) else "<block>")
            pending_block_name = None
        elif re.match(r"^[A-Za-z_][A-Za-z0-9_]*$", sline):
            pending_block_name = sline
        else:
            pending_block_name = None
        for _ in range(closes):
            if block_stack:
                block_stack.pop()

        # Check explicit 4 KB linker/page flags
        if FLAG_4KB_RE.search(sline):
            explicit_4kb_hits.append({
                "file": rel_path,
                "line": lineno,
                "snippet": sanitize_text(sline[:160]),
            })

        is_apply_false = bool(APPLY_FALSE_RE.search(sline))

        # 1) id("...") [version "..."] [apply false]
        for m in PLUGIN_ID_RE.finditer(sline):
            pid = m.group(1)
            pver = m.group(2)
            if pver:
                if pid in ANDROID_AGP_PLUGIN_IDS:
                    agp_versions.append({"version": pver, "file": rel_path, "line": lineno, "source": f"id({pid})"})
                elif pid.startswith("org.jetbrains.kotlin."):
                    kotlin_versions.append({"version": pver, "file": rel_path, "line": lineno, "source": f"id({pid})"})
            if not is_apply_false:
                applied_plugins.append({"id": pid, "via": f'id("{pid}")', "line": lineno})

        # 2) kotlin("multiplatform") [version "..."] [apply false]
        for m in KOTLIN_SHORTHAND_RE.finditer(sline):
            short = m.group(1)
            pver = m.group(2)
            pid = f"org.jetbrains.kotlin.{short}"
            if pver:
                kotlin_versions.append({"version": pver, "file": rel_path, "line": lineno, "source": f'kotlin("{short}")'})
            if not is_apply_false:
                applied_plugins.append({"id": pid, "via": f'kotlin("{short}")', "line": lineno})

        # 3) alias(libs.plugins.<accessor>) [apply false]
        for m in PLUGIN_ALIAS_RE.finditer(sline):
            acc = m.group(1)
            resolved = catalog_aliases.get(acc)
            if resolved is not None and not is_apply_false:
                applied_plugins.append({
                    "id": resolved["id"],
                    "via": f"alias({acc})",
                    "line": lineno,
                    "catalog_file": resolved["file"],
                    "catalog_line": resolved["line"],
                })

        # 4) apply(plugin = "...") / apply plugin: '...'
        for m in APPLY_PLUGIN_RE.finditer(sline):
            pid = m.group(1)
            applied_plugins.append({"id": pid, "via": f'apply(plugin="{pid}")', "line": lineno})

        # 5) buildscript classpath versions
        for m in CLASSPATH_AGP_RE.finditer(sline):
            agp_versions.append({"version": m.group(1), "file": rel_path, "line": lineno, "source": "classpath:agp"})
        for m in CLASSPATH_KOTLIN_RE.finditer(sline):
            kotlin_versions.append({"version": m.group(1), "file": rel_path, "line": lineno, "source": "classpath:kotlin"})

        # 6) ndkVersion
        for m in NDK_VERSION_STR_RE.finditer(sline):
            ndk_versions.append({"version": m.group(1), "file": rel_path, "line": lineno, "source": "ndkVersion"})
        for m in NDK_VERSION_CATALOG_RE.finditer(sline):
            vkey = m.group(1)
            # Try exact key and dashed/underscored equivalents
            val = catalog_versions.get(vkey)
            if val is None:
                for ck, cv in catalog_versions.items():
                    if _toml_key_to_accessor(ck) == vkey:
                        val = cv
                        break
            if val:
                ndk_versions.append({"version": val, "file": rel_path, "line": lineno, "source": f"libs.versions.{vkey}"})

    return {
        "file": rel_path,
        "module_dir": str(Path(rel_path).parent.as_posix()),
        "applied_plugins": applied_plugins,
        "agp_versions": agp_versions,
        "kotlin_versions": kotlin_versions,
        "ndk_versions": ndk_versions,
        "legacy_packaging_hits": legacy_packaging_hits,
        "explicit_4kb_hits": explicit_4kb_hits,
        "has_16kb_flag": has_16kb_flag,
        "has_kmp_android_native": has_kmp_android_native,
        "has_kmp_shared_or_cinterop": has_kmp_shared_or_cinterop,
        "kmp_native_line": kmp_native_line,
    }


def _scan_gradle_properties(rel_path: str, text: str) -> dict[str, Any]:
    """Parse gradle.properties for AGP 9.0 escape-hatch flags and NDK pins."""
    escape_hatches: list[dict[str, Any]] = []
    ndk_versions: list[dict[str, Any]] = []

    for lineno, raw_line in enumerate(text.splitlines(), start=1):
        sline = raw_line.strip()
        if not sline or sline.startswith("#") or sline.startswith("!"):
            continue
        m = re.match(r"^([A-Za-z0-9_.-]+)\s*[:=]\s*(.*)$", sline)
        if not m:
            continue
        key = m.group(1).strip()
        val = m.group(2).strip()
        low_val = val.lower()
        if key == "android.enableLegacyVariantApi" and low_val == "true":
            escape_hatches.append({
                "file": rel_path,
                "line": lineno,
                "property": key,
                "value": val,
                "snippet": sanitize_text(sline[:160]),
            })
        elif key == "android.newDsl" and low_val == "false":
            escape_hatches.append({
                "file": rel_path,
                "line": lineno,
                "property": key,
                "value": val,
                "snippet": sanitize_text(sline[:160]),
            })
        elif key in ("android.ndkVersion", "ndkVersion") and val:
            ndk_versions.append({
                "version": val,
                "file": rel_path,
                "line": lineno,
                "source": f"gradle.properties:{key}",
            })
    return {
        "file": rel_path,
        "escape_hatches": escape_hatches,
        "ndk_versions": ndk_versions,
    }


def _scan_cinterop_def(rel_path: str, text: str) -> dict[str, Any] | None:
    """Inspect a Kotlin/Native cinterop .def file for 16 KB linkerOpts."""
    if not CINTEROP_KEY_RE.search(text):
        return None
    stripped = _strip_hash_comments_preserve_lines(text)
    lines = stripped.splitlines()

    explicit_4kb_line: int | None = None
    explicit_4kb_snippet: str | None = None
    has_16kb_flag = bool(FLAG_16KB_RE.search(stripped))
    linker_opts_line: int | None = None
    fallback_line: int | None = None
    has_android_or_generic_opts = False
    has_apple_only_opts = False
    has_static_or_headers = False

    for lineno, line in enumerate(lines, start=1):
        sline = line.strip()
        if not sline:
            continue
        if explicit_4kb_line is None and FLAG_4KB_RE.search(sline):
            explicit_4kb_line = lineno
            explicit_4kb_snippet = sanitize_text(sline[:160])
        m = re.match(r"^(linkerOpts(?:\.([A-Za-z0-9_]+))?)\s*=", sline)
        if m:
            target_suffix = (m.group(2) or "").lower()
            if not target_suffix or "android" in target_suffix or "linux" in target_suffix:
                has_android_or_generic_opts = True
                if linker_opts_line is None:
                    linker_opts_line = lineno
            elif any(tok in target_suffix for tok in ("ios", "osx", "macos", "tvos", "watchos", "mingw")):
                has_apple_only_opts = True
        elif re.match(r"^(?:staticLibraries|headers)(?:\.[A-Za-z0-9_]+)?\s*=", sline):
            has_static_or_headers = True
            if fallback_line is None:
                fallback_line = lineno

    return {
        "file": rel_path,
        "explicit_4kb_line": explicit_4kb_line,
        "explicit_4kb_snippet": explicit_4kb_snippet,
        "has_16kb_flag": has_16kb_flag,
        "linker_opts_line": linker_opts_line or fallback_line or 1,
        "has_android_or_generic_opts": has_android_or_generic_opts,
        "has_apple_only_opts": has_apple_only_opts,
        "has_static_or_headers": has_static_or_headers,
    }


def _scan_cmake_file(rel_path: str, text: str) -> dict[str, Any]:
    """Inspect CMakeLists.txt for 4 KB assumptions or missing 16 KB linker alignment."""
    stripped = _strip_hash_comments_preserve_lines(text)
    lines = stripped.splitlines()

    explicit_4kb_line: int | None = None
    explicit_4kb_snippet: str | None = None
    shared_line: int | None = None

    for lineno, line in enumerate(lines, start=1):
        sline = line.strip()
        if not sline:
            continue
        if explicit_4kb_line is None and FLAG_4KB_RE.search(sline):
            explicit_4kb_line = lineno
            explicit_4kb_snippet = sanitize_text(sline[:160])
        if shared_line is None and re.search(r"\badd_library\s*\(", sline, re.IGNORECASE):
            shared_line = lineno

    has_shared_target = bool(CMAKE_SHARED_LIB_RE.search(stripped))
    has_16kb_flag = bool(FLAG_16KB_RE.search(stripped))

    return {
        "file": rel_path,
        "explicit_4kb_line": explicit_4kb_line,
        "explicit_4kb_snippet": explicit_4kb_snippet,
        "has_shared_target": has_shared_target,
        "shared_line": shared_line or 1,
        "has_16kb_flag": has_16kb_flag,
    }


# ---------------------------------------------------------------------------
# Project Scanner & Full Rule Evaluation (KM101 - KM303)
# ---------------------------------------------------------------------------

def _module_prefix_for_file(rel_path: str, module_dirs: list[str]) -> str:
    """Match a project-relative file to its nearest enclosing Gradle module directory."""
    parent = Path(rel_path).parent.as_posix()
    best = "."
    for mdir in module_dirs:
        if mdir == ".":
            continue
        if parent == mdir or parent.startswith(mdir + "/"):
            if best == "." or len(mdir) > len(best):
                best = mdir
    return best


def _scan_project(project_dir: Path) -> dict[str, Any]:
    abs_root = _validate_directory(project_dir, "Project directory")
    root_label = sanitize_text(abs_root.name)

    toml_files: list[tuple[str, Path]] = []
    gradle_files: list[tuple[str, Path]] = []
    settings_files: list[tuple[str, Path]] = []
    prop_files: list[tuple[str, Path]] = []
    def_files: list[tuple[str, Path]] = []
    cmake_files: list[tuple[str, Path]] = []
    so_files: list[tuple[str, Path, str, str]] = []
    aar_files: list[tuple[str, Path]] = []

    seen_files = 0
    for cur_root, dirnames, filenames in os.walk(abs_root, followlinks=False):
        root_p = Path(cur_root)
        kept_dirs: list[str] = []
        for d in sorted(dirnames):
            if d in SKIP_DIR_NAMES:
                continue
            cand = root_p / d
            if _is_link_or_reparse(cand):
                raise UnableError(
                    f"Symlink/reparse directory rejected in project: {sanitize_text(d)}",
                    error_code="E_UNSAFE_PATH",
                )
            kept_dirs.append(d)
        dirnames[:] = kept_dirs

        for fname in sorted(filenames):
            seen_files += 1
            if seen_files > MAX_PROJECT_FILES:
                raise UnableError(
                    f"Project exceeds bounded file scan limit ({MAX_PROJECT_FILES} files).",
                    error_code="E_IO_ERROR",
                )
            fpath = root_p / fname
            if _is_link_or_reparse(fpath):
                raise UnableError(
                    f"Symlink/reparse file rejected in project: {sanitize_text(fname)}",
                    error_code="E_UNSAFE_PATH",
                )
            rel = fpath.relative_to(abs_root).as_posix()
            low = fname.lower()
            if low.endswith(".versions.toml"):
                toml_files.append((rel, fpath))
            elif low in ("build.gradle", "build.gradle.kts"):
                gradle_files.append((rel, fpath))
            elif low in ("settings.gradle", "settings.gradle.kts"):
                settings_files.append((rel, fpath))
            elif low == "gradle.properties":
                prop_files.append((rel, fpath))
            elif low.endswith(".def"):
                def_files.append((rel, fpath))
            elif low == "cmakelists.txt":
                cmake_files.append((rel, fpath))
            elif low.endswith(".aar"):
                aar_files.append((rel, fpath))
            elif low.endswith(".so"):
                matched = _match_dir_64bit_so(rel)
                if matched is not None:
                    so_files.append((rel, fpath, matched[0], matched[1]))

    # Parse version catalogs first so aliases are available for build.gradle(.kts)
    catalog_aliases: dict[str, dict[str, Any]] = {}
    catalog_versions: dict[str, str] = {}
    all_agp_versions: list[dict[str, Any]] = []
    all_kotlin_versions: list[dict[str, Any]] = []
    all_ndk_versions: list[dict[str, Any]] = []
    config_count = 0

    for rel, fpath in toml_files:
        text = _read_utf8_text(fpath, MAX_TEXT_FILE_BYTES, f"Version catalog {rel}", stop_at=abs_root)
        config_count += 1
        cat = _parse_version_catalog(rel, text)
        catalog_aliases.update(cat["plugin_aliases"])
        catalog_versions.update(cat["versions"])
        all_agp_versions.extend(cat["agp_versions"])
        all_kotlin_versions.extend(cat["kotlin_versions"])
        all_ndk_versions.extend(cat["ndk_versions"])

    gradle_results: list[dict[str, Any]] = []
    for rel, fpath in settings_files + gradle_files:
        text = _read_utf8_text(fpath, MAX_TEXT_FILE_BYTES, f"Gradle script {rel}", stop_at=abs_root)
        config_count += 1
        res = _scan_gradle_file(rel, text, catalog_aliases, catalog_versions)
        res["is_settings"] = fpath.name.lower().startswith("settings.gradle")
        gradle_results.append(res)
        all_agp_versions.extend(res["agp_versions"])
        all_kotlin_versions.extend(res["kotlin_versions"])
        all_ndk_versions.extend(res["ndk_versions"])

    prop_results: list[dict[str, Any]] = []
    for rel, fpath in prop_files:
        text = _read_utf8_text(fpath, MAX_TEXT_FILE_BYTES, f"Properties {rel}", stop_at=abs_root)
        config_count += 1
        res = _scan_gradle_properties(rel, text)
        prop_results.append(res)
        all_ndk_versions.extend(res["ndk_versions"])

    cinterop_results: list[dict[str, Any]] = []
    for rel, fpath in def_files:
        text = _read_utf8_text(fpath, MAX_TEXT_FILE_BYTES, f"cinterop def {rel}", stop_at=abs_root)
        config_count += 1
        res = _scan_cinterop_def(rel, text)
        if res is not None:
            cinterop_results.append(res)

    cmake_results: list[dict[str, Any]] = []
    for rel, fpath in cmake_files:
        text = _read_utf8_text(fpath, MAX_TEXT_FILE_BYTES, f"CMakeLists {rel}", stop_at=abs_root)
        config_count += 1
        cmake_results.append(_scan_cmake_file(rel, text))

    project_elf_records: list[dict[str, Any]] = []
    total_bin_bytes = 0
    for rel, fpath, abi, so_name in so_files:
        limit = min(MAX_ENTRY_BYTES, MAX_TOTAL_UNCOMPRESSED_BYTES - total_bin_bytes)
        so_bytes = _read_regular_file_bytes(fpath, limit, f"Native library {rel}", stop_at=abs_root)
        total_bin_bytes += len(so_bytes)
        elf = inspect_elf64_bytes(so_bytes, abi, f"{root_label}:{rel}")
        project_elf_records.append({
            "source": root_label,
            "source_kind": "project_dir",
            "module": None,
            "entry": rel,
            "abi": abi,
            "so_name": so_name,
            "compress_method": None,
            "zip_data_offset": None,
            "zip_offset_aligned_16kb": None,
            **elf,
        })

    for rel, fpath in aar_files:
        project_elf_records.extend(inspect_aar(fpath, label=rel, stop_at=abs_root))

    return {
        "root_label": root_label,
        "config_files_scanned": config_count,
        "gradle_results": gradle_results,
        "prop_results": prop_results,
        "cinterop_results": cinterop_results,
        "cmake_results": cmake_results,
        "agp_versions": all_agp_versions,
        "kotlin_versions": all_kotlin_versions,
        "ndk_versions": all_ndk_versions,
        "elf64_libraries": project_elf_records,
    }


def _pick_representative_version(items: list[dict[str, Any]]) -> dict[str, Any] | None:
    if not items:
        return None
    # Prefer the first parsed version (deterministic sorted file order)
    for item in items:
        if _parse_version_tuple(item["version"]) is not None:
            return item
    return items[0]


def run_gate(
    *,
    project_dir: Path | None = None,
    aab_path: Path | None = None,
    aar_paths: list[Path] | None = None,
    so_dirs: list[Path] | None = None,
) -> tuple[int, dict[str, Any]]:
    """Run the full kmp-16k AGP 9.0 + KMP + BundleConfig.pb delivery gate."""
    aars = list(aar_paths or [])
    sdirs = list(so_dirs or [])
    if project_dir is None and aab_path is None and not aars and not sdirs:
        raise UnableError(
            "Provide at least one input: <project_dir>, --aab <app.aab>, --aar <lib.aar>, or --so-dir <dir>.",
            error_code="E_INVALID_ARGS",
        )
    if len(aars) + len(sdirs) > MAX_EXTRA_INPUTS:
        raise UnableError(
            f"At most {MAX_EXTRA_INPUTS} extra --aar/--so-dir inputs are allowed.",
            error_code="E_INVALID_ARGS",
        )

    findings: list[dict[str, Any]] = []
    elf64_records: list[dict[str, Any]] = []
    versions_summary: dict[str, str | None] = {"agp": None, "kotlin": None, "ndk": None}
    config_files_scanned = 0
    project_label: str | None = None
    aab_label: str | None = None
    aab_sha256: str | None = None
    bundle_config: dict[str, Any] | None = None

    # ---- 1. Project scanning (KM101, KM102, KM103, KM201, KM303 + project .so/.aar) ----
    if project_dir is not None:
        proj = _scan_project(project_dir)
        project_label = proj["root_label"]
        config_files_scanned = proj["config_files_scanned"]
        elf64_records.extend(proj["elf64_libraries"])

        agp_rep = _pick_representative_version(proj["agp_versions"])
        kotlin_rep = _pick_representative_version(proj["kotlin_versions"])
        ndk_rep = _pick_representative_version(proj["ndk_versions"])
        versions_summary["agp"] = agp_rep["version"] if agp_rep else None
        versions_summary["kotlin"] = kotlin_rep["version"] if kotlin_rep else None
        versions_summary["ndk"] = ndk_rep["version"] if ndk_rep else None

        agp_tuple = _parse_version_tuple(versions_summary["agp"])
        ndk_tuple = _parse_version_tuple(versions_summary["ndk"])
        agp_is_9_plus = agp_tuple is not None and agp_tuple >= (9, 0, 0)
        ndk_is_28_plus = ndk_tuple is not None and ndk_tuple >= (28, 0, 0)

        # Index Gradle modules by module_dir for cinterop/CMake cross-checking
        build_gradles = [g for g in proj["gradle_results"] if not g["is_settings"]]
        module_dirs = [g["module_dir"] for g in build_gradles]
        gradle_by_module = {g["module_dir"]: g for g in build_gradles}
        cinterop_16kb_modules: set[str] = set()
        for ci in proj["cinterop_results"]:
            if ci["has_16kb_flag"]:
                cinterop_16kb_modules.add(_module_prefix_for_file(ci["file"], module_dirs))

        # --- KM101: AGP 9.0 + KMP legacy plugin co-application ---
        for g in build_gradles:
            applied_by_id: dict[str, dict[str, Any]] = {}
            for p in g["applied_plugins"]:
                applied_by_id.setdefault(p["id"], p)
            if KMP_PLUGIN_ID in applied_by_id:
                for legacy_id in (ANDROID_LEGACY_APP_PLUGIN_ID, ANDROID_LEGACY_LIB_PLUGIN_ID):
                    if legacy_id not in applied_by_id:
                        continue
                    kmp_p = applied_by_id[KMP_PLUGIN_ID]
                    and_p = applied_by_id[legacy_id]
                    first_line = min(kmp_p["line"], and_p["line"])
                    if legacy_id == ANDROID_LEGACY_APP_PLUGIN_ID:
                        rec = (
                            "AGP 9.0 forbids co-applying com.android.application with "
                            "org.jetbrains.kotlin.multiplatform in the same module. Extract the "
                            "Android application entry point into a dedicated :androidApp module "
                            "applying com.android.application, and migrate the shared KMP module "
                            "to com.android.kotlin.multiplatform.library."
                        )
                    else:
                        rec = (
                            "AGP 9.0 forbids co-applying com.android.library with "
                            "org.jetbrains.kotlin.multiplatform. Replace com.android.library with "
                            "com.android.kotlin.multiplatform.library and move Android config into "
                            "kotlin { androidLibrary { ... } }."
                        )
                    agp_note = (
                        f" (detected AGP {versions_summary['agp']})"
                        if versions_summary["agp"]
                        else " (AGP 9.0 incompatible)"
                    )
                    findings.append({
                        "rule": "KM101",
                        "category": "agp9_kmp",
                        "severity": "high",
                        "blocking": True,
                        "location": f"{g['file']}:{first_line}",
                        "title": f"AGP 9.0 + KMP plugin conflict in {g['file']}",
                        "message": (
                            f"{g['file']} co-applies {KMP_PLUGIN_ID} ({kmp_p['via']}) with "
                            f"{legacy_id} ({and_p['via']}){agp_note}."
                        ),
                        "recommendation": rec,
                        "details": {
                            "file": g["file"],
                            "kmp_plugin": kmp_p,
                            "conflicting_android_plugin": and_p,
                            "agp_version": versions_summary["agp"],
                            "agp_9_plus": agp_is_9_plus,
                            "replacement_plugin": ANDROID_KMP_LIB_PLUGIN_ID,
                        },
                    })

        # --- KM102: AGP 9.0 escape-hatch debt in gradle.properties ---
        for pr in proj["prop_results"]:
            for hit in pr["escape_hatches"]:
                findings.append({
                    "rule": "KM102",
                    "category": "agp9_kmp",
                    "severity": "medium",
                    "blocking": True,
                    "location": f"{hit['file']}:{hit['line']}",
                    "title": f"AGP 9.0 escape-hatch debt: {hit['property']}={hit['value']}",
                    "message": (
                        f"{hit['file']}:{hit['line']} enables temporary AGP 9.0 compatibility "
                        f"flag '{hit['property']}={hit['value']}', scheduled for removal in AGP 10.0."
                    ),
                    "recommendation": (
                        f"Migrate custom build logic to AGP 9.0 androidComponents / new DSL APIs "
                        f"and remove '{hit['property']}={hit['value']}' from {hit['file']}."
                    ),
                    "details": {
                        "file": hit["file"],
                        "line": hit["line"],
                        "property": hit["property"],
                        "value": hit["value"],
                    },
                })

        # --- KM103: Incompatible AGP 9.x / Kotlin / NDK version pairings ---
        agp9_entries = [
            a for a in proj["agp_versions"]
            if (vt := _parse_version_tuple(a["version"])) is not None and vt >= (9, 0, 0)
        ]
        if agp9_entries:
            agp_ref = agp9_entries[0]
            seen_k_pairs: set[tuple[str, str]] = set()
            for kv in proj["kotlin_versions"]:
                kt = _parse_version_tuple(kv["version"])
                if kt is not None and kt < (2, 1, 0):
                    pair_key = (kv["file"], kv["version"])
                    if pair_key in seen_k_pairs:
                        continue
                    seen_k_pairs.add(pair_key)
                    findings.append({
                        "rule": "KM103",
                        "category": "agp9_kmp",
                        "severity": "high",
                        "blocking": True,
                        "location": f"{kv['file']}:{kv['line']}",
                        "title": f"Incompatible version pairing: AGP {agp_ref['version']} with Kotlin {kv['version']}",
                        "message": (
                            f"AGP {agp_ref['version']} ({agp_ref['file']}:{agp_ref['line']}) is "
                            f"paired with Kotlin {kv['version']} ({kv['file']}:{kv['line']}), "
                            "which is below the Kotlin >= 2.1 minimum required for AGP 9.0 + KMP."
                        ),
                        "recommendation": (
                            "Upgrade Kotlin Gradle Plugin / KMP to >= 2.1.0 (recommended 2.1.20+ "
                            "or 2.2+) to match AGP 9.x."
                        ),
                        "details": {
                            "pairing": "agp9_kotlin_lt_2_1",
                            "agp": agp_ref,
                            "kotlin": kv,
                            "minimum_kotlin": "2.1.0",
                        },
                    })
            seen_n_pairs: set[tuple[str, str]] = set()
            for nv in proj["ndk_versions"]:
                nt = _parse_version_tuple(nv["version"])
                if nt is not None and nt < (27, 0, 0):
                    pair_key = (nv["file"], nv["version"])
                    if pair_key in seen_n_pairs:
                        continue
                    seen_n_pairs.add(pair_key)
                    findings.append({
                        "rule": "KM103",
                        "category": "agp9_kmp",
                        "severity": "high",
                        "blocking": True,
                        "location": f"{nv['file']}:{nv['line']}",
                        "title": f"Incompatible version pairing: AGP {agp_ref['version']} with NDK {nv['version']}",
                        "message": (
                            f"AGP {agp_ref['version']} ({agp_ref['file']}:{agp_ref['line']}) is "
                            f"paired with NDK {nv['version']} ({nv['file']}:{nv['line']}), "
                            "which is below NDK r27 (27.0+) required for 16 KB ELF page alignment."
                        ),
                        "recommendation": (
                            "Upgrade ndkVersion to NDK r28+ (recommended 28.2.13676358 for default "
                            "16 KB ELF alignment) or at least NDK r27 with -Wl,-z,max-page-size=16384."
                        ),
                        "details": {
                            "pairing": "agp9_ndk_lt_27",
                            "agp": agp_ref,
                            "ndk": nv,
                            "minimum_ndk": "27.0.0",
                        },
                    })

        # --- KM201: KMP cinterop .def, CMakeLists.txt, and build.gradle(.kts) 16 KB linker gate ---
        for ci in proj["cinterop_results"]:
            mdir = _module_prefix_for_file(ci["file"], module_dirs)
            mod_gradle = gradle_by_module.get(mdir)
            gradle_has_16k = bool(mod_gradle and mod_gradle["has_16kb_flag"])
            if ci["explicit_4kb_line"] is not None:
                findings.append({
                    "rule": "KM201",
                    "category": "kmp_native_16k",
                    "severity": "high",
                    "blocking": True,
                    "location": f"{ci['file']}:{ci['explicit_4kb_line']}",
                    "title": f"Explicit 4 KB page-size override in cinterop {ci['file']}",
                    "message": (
                        f"{ci['file']}:{ci['explicit_4kb_line']} specifies a 4096-byte page-size "
                        "flag in cinterop configuration, breaking Android 15+ 16 KB ELF alignment."
                    ),
                    "recommendation": (
                        "Replace 4096/0x1000 page flags with "
                        "linkerOpts.android_arm64 = -Wl,-z,max-page-size=16384 (or -z max-page-size=16384)."
                    ),
                    "details": {
                        "reason": "cinterop_explicit_4kb_page_size",
                        "file": ci["file"],
                        "line": ci["explicit_4kb_line"],
                        "snippet": ci["explicit_4kb_snippet"],
                    },
                })
            elif not ci["has_16kb_flag"] and not gradle_has_16k:
                # Skip Apple/Windows-only cinterop .def files with no generic/android opts
                is_apple_only = (
                    ci["has_apple_only_opts"]
                    and not ci["has_android_or_generic_opts"]
                    and not ci["has_static_or_headers"]
                )
                if not is_apple_only and (ci["has_android_or_generic_opts"] or ci["has_static_or_headers"]):
                    findings.append({
                        "rule": "KM201",
                        "category": "kmp_native_16k",
                        "severity": "high",
                        "blocking": True,
                        "location": f"{ci['file']}:{ci['linker_opts_line']}",
                        "title": f"Missing 16 KB linkerOpts in KMP cinterop {ci['file']}",
                        "message": (
                            f"{ci['file']}:{ci['linker_opts_line']} configures native cinterop "
                            "without -Wl,-z,max-page-size=16384 (and no 16 KB flag was found in "
                            "the module Gradle build script)."
                        ),
                        "recommendation": (
                            "Add 'linkerOpts.android_arm64 = -Wl,-z,max-page-size=16384' and "
                            "'linkerOpts.android_x64 = -Wl,-z,max-page-size=16384' to the .def "
                            "file or configure binary linkerOpts in build.gradle.kts."
                        ),
                        "details": {
                            "reason": "cinterop_missing_16kb_linker_flag",
                            "file": ci["file"],
                            "line": ci["linker_opts_line"],
                        },
                    })

        for cm in proj["cmake_results"]:
            mdir = _module_prefix_for_file(cm["file"], module_dirs)
            mod_gradle = gradle_by_module.get(mdir)
            gradle_has_16k = bool(mod_gradle and mod_gradle["has_16kb_flag"])
            mod_ndk_28_plus = ndk_is_28_plus
            if mod_gradle and mod_gradle["ndk_versions"]:
                mv = _parse_version_tuple(mod_gradle["ndk_versions"][0]["version"])
                mod_ndk_28_plus = mv is not None and mv >= (28, 0, 0)
            if cm["explicit_4kb_line"] is not None:
                findings.append({
                    "rule": "KM201",
                    "category": "kmp_native_16k",
                    "severity": "high",
                    "blocking": True,
                    "location": f"{cm['file']}:{cm['explicit_4kb_line']}",
                    "title": f"Hardcoded 4 KB page-size flag/macro in {cm['file']}",
                    "message": (
                        f"{cm['file']}:{cm['explicit_4kb_line']} hardcodes a 4096-byte page size "
                        "override or PAGE_SIZE=4096 definition."
                    ),
                    "recommendation": (
                        "Remove 4096/0x1000 overrides and pass "
                        "target_link_options(<target> PRIVATE -Wl,-z,max-page-size=16384)."
                    ),
                    "details": {
                        "reason": "cmake_explicit_4kb_assumption",
                        "file": cm["file"],
                        "line": cm["explicit_4kb_line"],
                        "snippet": cm["explicit_4kb_snippet"],
                    },
                })
            elif cm["has_shared_target"] and not cm["has_16kb_flag"] and not gradle_has_16k and not mod_ndk_28_plus:
                findings.append({
                    "rule": "KM201",
                    "category": "kmp_native_16k",
                    "severity": "high",
                    "blocking": True,
                    "location": f"{cm['file']}:{cm['shared_line']}",
                    "title": f"Missing 16 KB linker alignment flag in {cm['file']}",
                    "message": (
                        f"{cm['file']}:{cm['shared_line']} builds a SHARED native library without "
                        "-Wl,-z,max-page-size=16384 or -DANDROID_SUPPORT_FLEXIBLE_PAGE_SIZES=ON "
                        "(and NDK r28+ is not pinned)."
                    ),
                    "recommendation": (
                        "Add target_link_options(<target> PRIVATE -Wl,-z,max-page-size=16384) "
                        "in CMakeLists.txt (or pass -DANDROID_SUPPORT_FLEXIBLE_PAGE_SIZES=ON and "
                        "pin NDK r28+)."
                    ),
                    "details": {
                        "reason": "cmake_missing_16kb_linker_flag",
                        "file": cm["file"],
                        "line": cm["shared_line"],
                        "ndk_version": versions_summary["ndk"],
                    },
                })

        for g in build_gradles:
            for hit in g["explicit_4kb_hits"]:
                findings.append({
                    "rule": "KM201",
                    "category": "kmp_native_16k",
                    "severity": "high",
                    "blocking": True,
                    "location": f"{hit['file']}:{hit['line']}",
                    "title": f"Explicit 4 KB page-size flag in {hit['file']}",
                    "message": (
                        f"{hit['file']}:{hit['line']} passes a 4096-byte page-size linker/compiler "
                        "flag incompatible with Android 16 KB devices."
                    ),
                    "recommendation": (
                        "Replace 4096/0x1000 with -Wl,-z,max-page-size=16384 or "
                        "-DANDROID_SUPPORT_FLEXIBLE_PAGE_SIZES=ON."
                    ),
                    "details": {
                        "reason": "gradle_explicit_4kb_linker_flag",
                        "file": hit["file"],
                        "line": hit["line"],
                        "snippet": hit["snippet"],
                    },
                })
            for nv in g["ndk_versions"]:
                nt = _parse_version_tuple(nv["version"])
                if nt is not None and nt < (27, 0, 0):
                    findings.append({
                        "rule": "KM201",
                        "category": "kmp_native_16k",
                        "severity": "high",
                        "blocking": True,
                        "location": f"{nv['file']}:{nv['line']}",
                        "title": f"NDK < r27 pinned in {nv['file']} ({nv['version']})",
                        "message": (
                            f"{nv['file']}:{nv['line']} pins ndkVersion '{nv['version']}' (< r27), "
                            "which lacks official 16 KB ELF page-size support."
                        ),
                        "recommendation": (
                            "Upgrade ndkVersion to NDK r28+ (e.g. 28.2.13676358) or NDK r27+ with "
                            "-Wl,-z,max-page-size=16384."
                        ),
                        "details": {
                            "reason": "gradle_ndk_below_r27",
                            "file": nv["file"],
                            "line": nv["line"],
                            "ndk_version": nv["version"],
                        },
                    })
            if (
                g["has_kmp_android_native"]
                and g["has_kmp_shared_or_cinterop"]
                and not g["has_16kb_flag"]
                and g["module_dir"] not in cinterop_16kb_modules
            ):
                findings.append({
                    "rule": "KM201",
                    "category": "kmp_native_16k",
                    "severity": "high",
                    "blocking": True,
                    "location": f"{g['file']}:{g['kmp_native_line']}",
                    "title": f"KMP androidNative target missing 16 KB linkerOpts in {g['file']}",
                    "message": (
                        f"{g['file']}:{g['kmp_native_line']} defines androidNativeArm64/X64 "
                        "sharedLib/cinterops without -Wl,-z,max-page-size=16384."
                    ),
                    "recommendation": (
                        'Add linkerOpts("-Wl,-z,max-page-size=16384") to androidNativeArm64/'
                        "androidNativeX64 binaries or cinterop .def linkerOpts."
                    ),
                    "details": {
                        "reason": "kmp_android_native_missing_16kb_flag",
                        "file": g["file"],
                        "line": g["kmp_native_line"],
                    },
                })

            # --- KM303: packaging.jniLibs.useLegacyPackaging = true ---
            for lhit in g["legacy_packaging_hits"]:
                findings.append({
                    "rule": "KM303",
                    "category": "aab_packaging_16k",
                    "severity": "high",
                    "blocking": True,
                    "location": f"{lhit['file']}:{lhit['line']}",
                    "title": f"Legacy compressed jniLibs packaging enabled in {lhit['file']}",
                    "message": (
                        f"{lhit['file']}:{lhit['line']} sets jniLibs.useLegacyPackaging = true, "
                        "forcing compressed .so extraction instead of uncompressed 16 KB mmap delivery."
                    ),
                    "recommendation": (
                        "Set packaging.jniLibs.useLegacyPackaging = false (the AGP default for "
                        "minSdk >= 23) so 64-bit .so files are stored uncompressed and 16 KB aligned."
                    ),
                    "details": {
                        "file": lhit["file"],
                        "line": lhit["line"],
                        "snippet": lhit["snippet"],
                    },
                })

    # ---- 2. Extra --aar and --so-dir scanning (KM202) ----
    for aar in aars:
        if aar.suffix.lower() != ".aar":
            raise UnableError(
                f"--aar target must have .aar extension: {sanitize_text(aar.name)}",
                error_code="E_INVALID_ARGS",
            )
        elf64_records.extend(inspect_aar(aar))
    for sdir in sdirs:
        elf64_records.extend(inspect_so_directory(sdir))

    # ---- 3. AAB BundleConfig.pb + ZIP + ELF inspection (KM301, KM302, KM202) ----
    if aab_path is not None:
        aab_res = inspect_aab(aab_path)
        aab_label = aab_res["label"]
        aab_sha256 = aab_res["sha256"]
        bundle_config = aab_res["bundle_config"]
        aab_elfs = aab_res["elf64_libraries"]
        elf64_records.extend(aab_elfs)

        has_64bit_so = len(aab_elfs) > 0
        unl = bundle_config["uncompress_native_libraries"]
        km301_issues: list[str] = []
        if not unl["enabled"] and (has_64bit_so or unl["present"]):
            km301_issues.append("uncompress_native_libraries_disabled")
        if unl["alignment"] == "PAGE_ALIGNMENT_4K":
            km301_issues.append("page_alignment_explicit_4k")
        elif has_64bit_so and unl["alignment"] not in ("PAGE_ALIGNMENT_16K", "PAGE_ALIGNMENT_64K"):
            km301_issues.append("page_alignment_missing_16k")

        if km301_issues:
            reason_desc: list[str] = []
            if "uncompress_native_libraries_disabled" in km301_issues:
                reason_desc.append("uncompress_native_libraries.enabled is false (compressed native libraries)")
            if "page_alignment_explicit_4k" in km301_issues:
                reason_desc.append("page_alignment is explicitly PAGE_ALIGNMENT_4K")
            if "page_alignment_missing_16k" in km301_issues:
                reason_desc.append(
                    f"page_alignment is {unl['alignment']} instead of PAGE_ALIGNMENT_16K while "
                    f"{len(aab_elfs)} 64-bit .so file(s) are present"
                )
            findings.append({
                "rule": "KM301",
                "category": "aab_packaging_16k",
                "severity": "high",
                "blocking": True,
                "location": f"{aab_label}:BundleConfig.pb",
                "title": f"BundleConfig.pb in {aab_label} fails 16 KB uncompressed delivery config",
                "message": f"{aab_label}:BundleConfig.pb has {'; '.join(reason_desc)}.",
                "recommendation": (
                    "Build with AGP >= 8.5.1 / bundletool >= 1.17+ with "
                    "packaging.jniLibs.useLegacyPackaging = false so BundleConfig.pb declares "
                    "optimizations.uncompress_native_libraries { enabled: true, alignment: PAGE_ALIGNMENT_16K }."
                ),
                "details": {
                    "aab": aab_label,
                    "issues": km301_issues,
                    "has_64bit_so": has_64bit_so,
                    "elf64_count_in_aab": len(aab_elfs),
                    "uncompress_native_libraries": unl,
                    "bundletool_version": bundle_config["bundletool_version"],
                },
            })

        # --- KM302: .aab 64-bit .so ZIP_DEFLATED or unaligned ZIP data offset ---
        for ziss in sorted(aab_res["zip_issues"], key=lambda x: x["entry"]):
            if ziss["reason"] == "so_compressed_deflated":
                title = f"Compressed 64-bit .so ({ziss['abi']}) inside {aab_label}: {ziss['entry']}"
                msg = (
                    f"{ziss['entry']} is stored with ZIP_DEFLATED instead of uncompressed "
                    "ZIP_STORED required for direct 16 KB mmap loading."
                )
                rec = (
                    "Disable packaging.jniLibs.useLegacyPackaging (set to false) and rebuild the "
                    ".aab so 64-bit .so libraries are stored uncompressed (ZIP_STORED) and 16 KB aligned."
                )
            else:
                title = f"Unaligned 64-bit .so ZIP offset ({ziss['abi']}) inside {aab_label}: {ziss['entry']}"
                msg = (
                    f"{ziss['entry']} is ZIP_STORED at data offset {ziss['zip_data_offset']} "
                    f"(mod 16384 = {ziss['offset_mod_16384']}), not on a 16 KB boundary."
                )
                rec = (
                    "Ensure AGP/bundletool aligns uncompressed native libraries to 16 KB "
                    "(PAGE_ALIGNMENT_16K / zipalign -P 16)."
                )
            findings.append({
                "rule": "KM302",
                "category": "aab_packaging_16k",
                "severity": "high",
                "blocking": True,
                "location": f"{aab_label}:{ziss['entry']}",
                "title": title,
                "message": msg,
                "recommendation": rec,
                "details": {
                    "aab": aab_label,
                    **ziss,
                },
            })

    # ---- 4. KM202: 64-bit ELF PT_LOAD alignment < 16384 across all inspected binaries ----
    for rec in sorted(elf64_records, key=lambda r: (r["source"], r["entry"])):
        if rec["aligned_16kb"]:
            continue
        findings.append({
            "rule": "KM202",
            "category": "kmp_native_16k",
            "severity": "high",
            "blocking": True,
            "location": f"{rec['source']}:{rec['entry']}",
            "title": f"64-bit ELF PT_LOAD alignment < 16 KB: {rec['so_name']} ({rec['abi']})",
            "message": (
                f"{rec['source']}:{rec['entry']} ({rec['abi']}) has minimum PT_LOAD p_align="
                f"{rec['min_p_align']} (< 16384) across {len(rec['load_issues'])} segment(s)."
            ),
            "recommendation": (
                "Rebuild this native library with NDK r28+ or link with -Wl,-z,max-page-size=16384 "
                "(or upgrade the third-party AAR/KMP artifact supplying it)."
            ),
            "details": {
                "source": rec["source"],
                "source_kind": rec["source_kind"],
                "entry": rec["entry"],
                "abi": rec["abi"],
                "so_name": rec["so_name"],
                "sha256": rec["sha256"],
                "min_p_align": rec["min_p_align"],
                "load_issues": rec["load_issues"],
            },
        })

    # Deterministic finding order: by rule ID then location
    findings.sort(key=lambda f: (f["rule"], f["location"], f["title"]))

    rule_counts = {r: 0 for r in ALL_RULES}
    blocking_count = 0
    for f in findings:
        if f["rule"] in rule_counts:
            rule_counts[f["rule"]] += 1
        if f["blocking"]:
            blocking_count += 1

    exit_code = 1 if blocking_count > 0 else 0
    status = "blocked" if exit_code == 1 else "clean"

    report: dict[str, Any] = {
        "schema_version": SCHEMA_VERSION,
        "tool": TOOL_NAME,
        "status": status,
        "exit_code": exit_code,
        "error_code": None,
        "error": None,
        "inputs": {
            "project": project_label,
            "aab": aab_label,
            "aab_sha256": aab_sha256,
            "aars": [sanitize_text(p.name) for p in aars],
            "so_dirs": [sanitize_text(p.name) for p in sdirs],
        },
        "summary": {
            "project_scanned": project_dir is not None,
            "aab_scanned": aab_path is not None,
            "config_files_scanned": config_files_scanned,
            "elf64_checked_count": len(elf64_records),
            "finding_count": len(findings),
            "blocking_finding_count": blocking_count,
            "rule_counts": rule_counts,
        },
        "versions": versions_summary,
        "bundle_config": bundle_config,
        "elf64_libraries": elf64_records,
        "findings": findings,
        "boundaries": _boundaries(),
    }
    report["summary_markdown"] = _render_markdown(report)
    return exit_code, report


# ---------------------------------------------------------------------------
# Output Renderers (text, json, markdown, zero-script CSP-hardened html)
# ---------------------------------------------------------------------------

def _boundaries() -> dict[str, bool]:
    return {
        "static_analysis_only": True,
        "code_executed": False,
        "gradle_executed": False,
        "network_used": False,
        "inputs_modified": False,
        "host_paths_redacted": True,
        "secrets_redacted": True,
        "device_verified": False,
    }


def _unable_report(error_msg: str, error_code: str = "E_UNABLE") -> dict[str, Any]:
    safe_err = sanitize_text(error_msg)
    report: dict[str, Any] = {
        "schema_version": SCHEMA_VERSION,
        "tool": TOOL_NAME,
        "status": "unable",
        "exit_code": 2,
        "error_code": error_code,
        "error": safe_err,
        "inputs": {"project": None, "aab": None, "aab_sha256": None, "aars": [], "so_dirs": []},
        "summary": {
            "project_scanned": False,
            "aab_scanned": False,
            "config_files_scanned": 0,
            "elf64_checked_count": 0,
            "finding_count": 0,
            "blocking_finding_count": 0,
            "rule_counts": {r: 0 for r in ALL_RULES},
        },
        "versions": {"agp": None, "kotlin": None, "ndk": None},
        "bundle_config": None,
        "elf64_libraries": [],
        "findings": [],
        "boundaries": _boundaries(),
    }
    report["summary_markdown"] = _render_markdown(report)
    return report


def _render_text(report: dict[str, Any]) -> str:
    status_label = report["status"].upper()
    if report["status"] == "unable":
        code = report.get("error_code") or "E_UNABLE"
        return f"kmp-16k [{status_label}] [{code}] error: {report.get('error', 'Unknown error')}\n"
    s = report["summary"]
    rc = s["rule_counts"]
    vers = report["versions"]
    ver_str = (
        f"agp={vers['agp'] or 'n/a'} kotlin={vers['kotlin'] or 'n/a'} ndk={vers['ndk'] or 'n/a'}"
    )
    lines = [
        f"kmp-16k [{status_label}] exit={report['exit_code']} "
        f"configs={s['config_files_scanned']} elf64={s['elf64_checked_count']} "
        f"blocking={s['blocking_finding_count']} ({ver_str})",
        "  rules: " + " ".join(f"{r}={rc[r]}" for r in ALL_RULES),
    ]
    bc = report.get("bundle_config")
    if bc:
        unl = bc["uncompress_native_libraries"]
        lines.append(
            f"  BundleConfig.pb: bundletool={bc['bundletool_version'] or 'unknown'} "
            f"uncompress_native={str(unl['enabled']).lower()} alignment={unl['alignment']}"
        )
    for item in report["findings"]:
        tag = "FAIL" if item["blocking"] else "INFO"
        lines.append(f"  [{tag}] {item['rule']} ({item['location']}): {item['title']}")
        lines.append(f"         {item['message']}")
    if not report["findings"]:
        lines.append(
            "  [PASS] Clean AGP 9.0 + KMP configuration, 16 KB ELF64 alignment, and BundleConfig.pb delivery."
        )
    return "\n".join(lines) + "\n"


def _render_markdown(report: dict[str, Any]) -> str:
    status_label = report["status"].upper()
    lines = [f"# kmp-16k AGP 9.0 + KMP + 16 KB Delivery Gate [{status_label}]", ""]
    if report["status"] == "unable":
        code = report.get("error_code") or "E_UNABLE"
        lines.append(f"- Error (`{code}`): {report.get('error', 'Unknown error')}")
        return "\n".join(lines) + "\n"

    s = report["summary"]
    rc = s["rule_counts"]
    vers = report["versions"]
    lines.append(
        f"- Status: **{status_label}** (exit `{report['exit_code']}`) | "
        f"Config files: **{s['config_files_scanned']}** | "
        f"64-bit `.so` checked: **{s['elf64_checked_count']}** | "
        f"Blocking findings: **{s['blocking_finding_count']}**"
    )
    lines.append(
        f"- Versions: AGP=`{vers['agp'] or 'n/a'}` | Kotlin=`{vers['kotlin'] or 'n/a'}` | "
        f"NDK=`{vers['ndk'] or 'n/a'}`"
    )
    lines.append("- Rules: " + " ".join(f"`{r}={rc[r]}`" for r in ALL_RULES))

    bc = report.get("bundle_config")
    if bc:
        unl = bc["uncompress_native_libraries"]
        lines.append("")
        lines.append("## Decoded `BundleConfig.pb` (Pure-Stdlib Protobuf Wire Decoder)")
        lines.append(
            f"- `bundletool.version`: `{bc['bundletool_version'] or 'unspecified'}` | "
            f"`type`: `{bc['bundle_type']}` | "
            f"`uncompress_native_libraries.enabled`: `{str(unl['enabled']).lower()}` | "
            f"`alignment`: `{unl['alignment']}`"
        )

    if not report["findings"]:
        lines.append("")
        lines.append(
            "No blocking AGP 9.0 / KMP plugin conflicts, 16 KB linker/ELF failures, "
            "or `BundleConfig.pb` packaging issues detected."
        )
    else:
        lines.append("")
        lines.append("## Findings")
        for idx, item in enumerate(report["findings"], start=1):
            tag = "BLOCKING" if item["blocking"] else "INFO"
            lines.append(
                f"{idx}. **[{item['rule']}] ({tag}, {item['severity']})** {item['title']} (`{item['location']}`)"
            )
            lines.append(f"   - {item['message']}")
            lines.append(f"   - Action: {item['recommendation']}")

    lines.append("")
    lines.append(
        "- Boundaries: static offline analysis only; zero third-party deps, zero Gradle/native "
        "execution, zero network calls, zero input mutations, host paths (`<USER_HOME>`) and "
        "secrets (`<REDACTED_SECRET>`) redacted. Validate runtime loading on 16 KB Android devices."
    )
    return "\n".join(lines) + "\n"


def _render_html(report: dict[str, Any]) -> str:
    """Render a self-contained, zero-script, CSP-hardened HTML report."""
    esc = lambda v: html.escape(str(v), quote=True)
    status = str(report["status"]).upper()
    badge_cls = (
        "badge-clean"
        if report["status"] == "clean"
        else ("badge-blocked" if report["status"] == "blocked" else "badge-unable")
    )
    s = report["summary"]
    rc = s["rule_counts"]
    vers = report["versions"]

    parts: list[str] = [
        "<!DOCTYPE html>",
        '<html lang="en">',
        "<head>",
        '<meta charset="utf-8">',
        '<meta name="viewport" content="width=device-width, initial-scale=1">',
        '<meta http-equiv="Content-Security-Policy" '
        "content=\"default-src 'none'; style-src 'unsafe-inline'; img-src 'none'; "
        "script-src 'none'; base-uri 'none'; form-action 'none'; frame-ancestors 'none'\">",
        f"<title>kmp-16k Delivery Gate Report [{esc(status)}]</title>",
        "<style>",
        "body{font-family:system-ui,-apple-system,Segoe UI,Roboto,sans-serif;background:#0f172a;color:#e2e8f0;margin:0;padding:24px;line-height:1.5}",
        ".wrap{max-width:1040px;margin:0 auto}",
        "h1{margin:0 0 8px;font-size:1.5rem}h2{margin:24px 0 10px;font-size:1.15rem;color:#38bdf8}",
        ".badge{display:inline-block;padding:2px 10px;border-radius:999px;font-weight:700;font-size:0.8rem;vertical-align:middle}",
        ".badge-clean{background:#14532d;color:#86efac}.badge-blocked{background:#7f1d1d;color:#fca5a5}.badge-unable{background:#78350f;color:#fde68a}",
        ".cards{display:grid;grid-template-columns:repeat(auto-fit,minmax(170px,1fr));gap:12px;margin:16px 0}",
        ".card{background:#1e293b;border:1px solid #334155;border-radius:8px;padding:12px}",
        ".card .k{font-size:0.75rem;color:#94a3b8;text-transform:uppercase}.card .v{font-size:1.25rem;font-weight:700;margin-top:4px}",
        ".rules{display:flex;flex-wrap:wrap;gap:8px;margin:12px 0}",
        ".pill{background:#1e293b;border:1px solid #334155;border-radius:6px;padding:4px 10px;font-family:monospace;font-size:0.85rem}",
        ".pill-hit{border-color:#ef4444;color:#fca5a5}",
        "table{width:100%;border-collapse:collapse;background:#1e293b;border:1px solid #334155;border-radius:8px;overflow:hidden}",
        "th,td{text-align:left;padding:10px 12px;border-bottom:1px solid #334155;vertical-align:top;font-size:0.9rem}",
        "th{background:#0b1220;color:#94a3b8;font-size:0.78rem;text-transform:uppercase}",
        "code{background:#0b1220;padding:1px 5px;border-radius:4px;font-family:ui-monospace,Consolas,monospace;font-size:0.85em}",
        ".muted{color:#94a3b8;font-size:0.85rem;margin-top:20px}",
        "</style>",
        "</head>",
        "<body>",
        '<div class="wrap">',
        f'<h1>kmp-16k Delivery Gate Report <span class="badge {badge_cls}">{esc(status)}</span></h1>',
    ]

    if report["status"] == "unable":
        code = report.get("error_code") or "E_UNABLE"
        parts.append(
            f'<div class="card"><div class="k">Error ({esc(code)})</div>'
            f'<div class="v">{esc(report.get("error", "Unknown error"))}</div></div>'
        )
    else:
        parts.append('<div class="cards">')
        for k, v in (
            ("Exit Code", report["exit_code"]),
            ("Blocking Findings", s["blocking_finding_count"]),
            ("Config Files", s["config_files_scanned"]),
            ("64-bit .so Checked", s["elf64_checked_count"]),
            ("AGP / Kotlin / NDK", f"{vers['agp'] or 'n/a'} / {vers['kotlin'] or 'n/a'} / {vers['ndk'] or 'n/a'}"),
        ):
            parts.append(f'<div class="card"><div class="k">{esc(k)}</div><div class="v">{esc(v)}</div></div>')
        parts.append("</div>")

        parts.append('<div class="rules">')
        for r in ALL_RULES:
            cls = "pill pill-hit" if rc[r] > 0 else "pill"
            parts.append(f'<span class="{cls}">{esc(r)}={esc(rc[r])}</span>')
        parts.append("</div>")

        bc = report.get("bundle_config")
        if bc:
            unl = bc["uncompress_native_libraries"]
            parts.append("<h2>Decoded BundleConfig.pb</h2>")
            parts.append("<table><thead><tr><th>Field</th><th>Value</th></tr></thead><tbody>")
            for fk, fv in (
                ("bundletool.version", bc["bundletool_version"] or "unspecified"),
                ("type", bc["bundle_type"]),
                ("optimizations.uncompress_native_libraries.enabled", str(unl["enabled"]).lower()),
                ("optimizations.uncompress_native_libraries.alignment", unl["alignment"]),
                ("compression.uncompressed_glob", ", ".join(bc["uncompressed_globs"]) or "(none)"),
            ):
                parts.append(f"<tr><td><code>{esc(fk)}</code></td><td><code>{esc(fv)}</code></td></tr>")
            parts.append("</tbody></table>")

        parts.append("<h2>Findings</h2>")
        if not report["findings"]:
            parts.append("<p>No blocking findings detected.</p>")
        else:
            parts.append(
                "<table><thead><tr><th>Rule</th><th>Severity</th><th>Location</th>"
                "<th>Details &amp; Action</th></tr></thead><tbody>"
            )
            for item in report["findings"]:
                parts.append(
                    "<tr>"
                    f"<td><code>{esc(item['rule'])}</code></td>"
                    f"<td>{esc(item['severity'])}</td>"
                    f"<td><code>{esc(item['location'])}</code></td>"
                    f"<td><strong>{esc(item['title'])}</strong><br>"
                    f"{esc(item['message'])}<br>"
                    f"<em>Action:</em> {esc(item['recommendation'])}</td>"
                    "</tr>"
                )
            parts.append("</tbody></table>")

    parts.append(
        '<p class="muted">Static offline analysis only (pure Python 3.11+ stdlib). '
        "Zero network calls, zero Gradle/native execution, zero scripts, strict CSP, "
        "host paths (&lt;USER_HOME&gt;) and secrets (&lt;REDACTED_SECRET&gt;) redacted.</p>"
    )
    parts.append("</div></body></html>\n")
    return "\n".join(parts)


# ---------------------------------------------------------------------------
# Create-Only --out Output Handling
# ---------------------------------------------------------------------------

def _validate_out_path(out_path: Path, protected_dirs: list[Path]) -> tuple[Path, bool]:
    if ".." in out_path.parts:
        raise UnableError(
            "--out path must not contain parent '..' segments.",
            error_code="E_UNSAFE_PATH",
        )
    abs_out = out_path.absolute()
    _reject_links_on_path(abs_out.parent)
    if not abs_out.parent.is_dir():
        raise UnableError(
            f"--out parent directory does not exist: {sanitize_text(str(out_path.parent))}",
            error_code="E_IO_ERROR",
        )
    if _is_link_or_reparse(abs_out) or abs_out.exists():
        raise UnableError(
            f"E_OUTPUT_EXISTS: --out target already exists (create-only): {sanitize_text(str(out_path))}",
            error_code="E_OUTPUT_EXISTS",
        )
    for pdir in protected_dirs:
        if _within(abs_out, pdir.absolute()):
            raise UnableError(
                "--out target must resolve outside read-only input directories.",
                error_code="E_UNSAFE_PATH",
            )
    is_file = abs_out.suffix.lower() in (".json", ".md", ".html", ".txt")
    return abs_out, is_file


def _write_out_create_only(
    abs_out: Path, is_file: bool, report: dict[str, Any], output_format: str
) -> None:
    json_text = json.dumps(report, indent=2, ensure_ascii=False) + "\n"
    md_text = report["summary_markdown"]
    html_text = _render_html(report)
    txt_text = _render_text(report)
    try:
        if is_file:
            suffix = abs_out.suffix.lower()
            if suffix == ".md" or output_format == "markdown":
                content = md_text
            elif suffix == ".html" or output_format == "html":
                content = html_text
            elif suffix == ".txt" or output_format == "text":
                content = txt_text
            else:
                content = json_text
            with abs_out.open("x", encoding="utf-8", newline="\n") as handle:
                handle.write(content)
        else:
            abs_out.mkdir(exist_ok=False)
            with (abs_out / "report.json").open("x", encoding="utf-8", newline="\n") as handle:
                handle.write(json_text)
            with (abs_out / "report.md").open("x", encoding="utf-8", newline="\n") as handle:
                handle.write(md_text)
            with (abs_out / "report.html").open("x", encoding="utf-8", newline="\n") as handle:
                handle.write(html_text)
    except FileExistsError as exc:
        raise UnableError(
            f"E_OUTPUT_EXISTS: --out target already exists (create-only): {sanitize_text(str(abs_out))}",
            error_code="E_OUTPUT_EXISTS",
        ) from exc
    except OSError as exc:
        raise UnableError(
            f"Could not write --out target: {sanitize_text(str(abs_out))}",
            error_code="E_IO_ERROR",
        ) from exc


# ---------------------------------------------------------------------------
# CLI Entry Point
# ---------------------------------------------------------------------------

def build_parser() -> argparse.ArgumentParser:
    parser = _SafeArgumentParser(
        prog="kmp_16k.py",
        description=(
            "AGP 9.0 + Kotlin Multiplatform + .aab BundleConfig.pb 16 KB Delivery Gate "
            "(pure Python 3.11+ stdlib, offline, strictly read-only)."
        ),
    )
    parser.add_argument(
        "project",
        nargs="?",
        type=Path,
        default=None,
        help="Optional KMP/Android project root directory to scan (read-only).",
    )
    parser.add_argument(
        "--aab",
        type=Path,
        default=None,
        help="Optional Android App Bundle (.aab) to inspect BundleConfig.pb, ZIP alignment, and ELF64 .so files.",
    )
    parser.add_argument(
        "--aar",
        action="append",
        type=Path,
        default=[],
        help="Optional .aar archive(s) to inspect for 64-bit ELF64 PT_LOAD 16 KB alignment. Repeatable.",
    )
    parser.add_argument(
        "--so-dir",
        action="append",
        type=Path,
        default=[],
        help="Optional directory containing <abi>/*.so or lib/<abi>/*.so for 64-bit ELF64 inspection. Repeatable.",
    )
    parser.add_argument(
        "--format",
        choices=("text", "json", "markdown", "html"),
        default="json",
        help="Output format written to stdout. Default: json.",
    )
    parser.add_argument(
        "--out",
        type=Path,
        default=None,
        help=(
            "Optional create-only output path (extensionless path creates a new directory with "
            "report.json, report.md, and zero-script CSP-hardened report.html)."
        ),
    )
    return parser


def _emit_report(report: dict[str, Any], output_format: str) -> None:
    if output_format == "markdown":
        sys.stdout.write(report["summary_markdown"])
    elif output_format == "text":
        sys.stdout.write(_render_text(report))
    elif output_format == "html":
        sys.stdout.write(_render_html(report))
    else:
        sys.stdout.write(json.dumps(report, indent=2, ensure_ascii=False) + "\n")


def main(argv: list[str] | None = None) -> int:
    for stream in (sys.stdout, sys.stderr):
        if hasattr(stream, "reconfigure"):
            try:
                stream.reconfigure(encoding="utf-8")
            except (OSError, ValueError):
                pass
    parser = build_parser()
    output_format = "json"
    try:
        args = parser.parse_args(argv)
        output_format = args.format
        protected_dirs: list[Path] = []
        if args.project is not None and args.project.exists() and args.project.is_dir():
            protected_dirs.append(args.project)
        for sd in args.so_dir:
            if sd.exists() and sd.is_dir():
                protected_dirs.append(sd)
        validated_out = (
            _validate_out_path(args.out, protected_dirs) if args.out is not None else None
        )
        exit_code, report = run_gate(
            project_dir=args.project,
            aab_path=args.aab,
            aar_paths=args.aar,
            so_dirs=args.so_dir,
        )
        if validated_out is not None:
            abs_out, is_file = validated_out
            _write_out_create_only(abs_out, is_file, report, output_format)
        _emit_report(report, output_format)
        return exit_code
    except UnableError as exc:
        err_report = _unable_report(str(exc), error_code=exc.error_code)
        _emit_report(err_report, output_format)
        sys.stderr.write(f"kmp-16k unable [{err_report['error_code']}]: {err_report['error']}\n")
        return 2


if __name__ == "__main__":
    sys.exit(main())
