#!/usr/bin/env python3
"""Native .so Clash & Link-Risk Analyzer (so-clash).

Pure Python 3.11+ standard-library, 100% offline, strictly read-only CLI that
inspects one or more Android `.aar`, `.apk`, `.aab` archives or native library
directories (`lib/<abi>/*.so` / `jni/<abi>/*.so`) to detect native packaging
and dynamic-linking clashes before merge/release:

  - SC101 (high, blocking): Duplicate `.so` content/ABI drift across inputs
  - SC102 (info, safe): Identical duplicate `.so` (provably safe `pickFirsts`)
  - SC201 (high, blocking): C++ STL runtime mixing risk (static ELF heuristic)
  - SC202 (high, blocking): Missing `DT_NEEDED` native library (`UnsatisfiedLinkError`)
  - SC203 (high, blocking): Cross-library duplicate non-weak global symbol collision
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
from typing import Any
from zipfile import ZIP_DEFLATED, ZIP_STORED, BadZipFile, ZipFile
from zlib import error as ZlibError


SCHEMA_VERSION = 1
TOOL_NAME = "so-clash"

MAX_INPUTS = 100
MAX_ARCHIVE_BYTES = 512 * 1024 * 1024
MAX_ENTRY_BYTES = 128 * 1024 * 1024
MAX_TOTAL_UNCOMPRESSED_BYTES = 1024 * 1024 * 1024
MAX_ZIP_ENTRIES = 100_000
MAX_COMPRESSION_RATIO = 200
MAX_DIR_FILES = 2000
MAX_DYNAMIC_ENTRIES = 65_536
MAX_SYMBOLS = 200_000
MAX_CSTR_BYTES = 4096
MAX_DIFF_SAMPLE = 25
MAX_SYMBOL_SAMPLE = 25
MAX_EVIDENCE_SYMBOLS = 10

INPUT_ERRORS = (OSError, ValueError, BadZipFile, RuntimeError, EOFError, ZlibError)

# ABI -> (elf_class, e_machine) for little-endian Android shared objects.
ABI_SPECS: dict[str, tuple[int, int]] = {
    "arm64-v8a": (64, 183),     # ELFCLASS64, EM_AARCH64
    "x86_64": (64, 62),         # ELFCLASS64, EM_X86_64
    "armeabi-v7a": (32, 40),    # ELFCLASS32, EM_ARM
    "x86": (32, 3),             # ELFCLASS32, EM_386
}
SUPPORTED_ABIS = frozenset(ABI_SPECS)

# ELF constants
ELFCLASS32 = 1
ELFCLASS64 = 2
ELFDATA2LSB = 1
ET_DYN = 3
PT_LOAD = 1
PT_DYNAMIC = 2
SHT_STRTAB = 3
SHT_DYNSYM = 11

DT_NULL = 0
DT_NEEDED = 1
DT_HASH = 4
DT_STRTAB = 5
DT_SYMTAB = 6
DT_STRSZ = 10
DT_SYMENT = 11
DT_SONAME = 14
DT_GNU_HASH = 0x6FFFFEF5

SHN_UNDEF = 0
STB_GLOBAL = 1
STB_WEAK = 2
STT_OBJECT = 1
STT_FUNC = 2
STV_DEFAULT = 0
STV_PROTECTED = 3

# ELF struct definitions (little-endian)
ELF64_EHDR = struct.Struct("<16sHHIQQQIHHHHHH")
ELF64_PHDR = struct.Struct("<IIQQQQQQ")
ELF64_SHDR = struct.Struct("<IIQQQQIIQQ")
ELF64_DYN = struct.Struct("<qQ")
ELF64_SYM = struct.Struct("<IBBHQQ")

ELF32_EHDR = struct.Struct("<16sHHIIIIIHHHHHH")
ELF32_PHDR = struct.Struct("<IIIIIIII")
ELF32_SHDR = struct.Struct("<IIIIIIIIII")
ELF32_DYN = struct.Struct("<iI")
ELF32_SYM = struct.Struct("<IIIBBH")

# Public Android NDK / OS native libraries allowed in DT_NEEDED without bundling.
ANDROID_SYSTEM_LIBS: frozenset[str] = frozenset({
    "libc.so",
    "libm.so",
    "libdl.so",
    "liblog.so",
    "libandroid.so",
    "libz.so",
    "libGLESv1_CM.so",
    "libGLESv2.so",
    "libGLESv3.so",
    "libEGL.so",
    "libvulkan.so",
    "libjnigraphics.so",
    "libOpenSLES.so",
    "libOpenMAXAL.so",
    "libaaudio.so",
    "libamidi.so",
    "libmediandk.so",
    "libcamera2ndk.so",
    "libneuralnetworks.so",
    "libnativewindow.so",
    "libnativehelper.so",
    "libsync.so",
    "libicu.so",
    "libbinder_ndk.so",
    "libstdc++.so",
})

# Standard C++ shared runtime names (for SC201 detection).
LIBCXX_SHARED = "libc++_shared.so"
LEGACY_SHARED_STL_LIBS: frozenset[str] = frozenset({
    "libgnustl_shared.so",
    "libstlport_shared.so",
})

# Heuristic prefixes / exact symbol names indicating statically linked C++ STL / ABI runtime.
STATIC_STL_PREFIXES: tuple[str, ...] = (
    "_ZNSt6__ndk1",
    "_ZNKSt6__ndk1",
    "_ZTVNSt6__ndk1",
    "_ZTINSt6__ndk1",
    "_ZTSNSt6__ndk1",
    "_ZNSt3__1",
    "_ZNKSt3__1",
    "_ZTVNSt3__1",
    "_ZTINSt3__1",
    "_ZTSNSt3__1",
    "_ZSt",
)
STATIC_STL_EXACT: frozenset[str] = frozenset({
    "__cxa_throw",
    "__cxa_begin_catch",
    "__cxa_end_catch",
    "__cxa_allocate_exception",
    "__gxx_personality_v0",
    "_Znwm",
    "_Znam",
    "_ZdlPv",
    "_ZdaPv",
    "_Znwj",
    "_Znaj",
})

# Per-library ABI / linker boilerplate symbols excluded from SC203 collisions.
IGNORED_COLLISION_SYMBOLS: frozenset[str] = frozenset({
    "JNI_OnLoad",
    "JNI_OnUnload",
    "_init",
    "_fini",
    "_start",
    "main",
    "__bss_start",
    "__bss_start__",
    "__bss_end__",
    "_bss_end__",
    "_end",
    "_edata",
    "__end__",
    "__data_start",
    "__dso_handle",
    "__cxa_atexit",
    "__cxa_finalize",
    "__aeabi_unwind_cpp_pr0",
    "__aeabi_unwind_cpp_pr1",
    "__aeabi_unwind_cpp_pr2",
})

SKIP_DIR_NAMES = frozenset({".git", ".gradle", ".idea", "__pycache__", "node_modules"})

# Host path redaction patterns (Windows, macOS, Linux, file:// URIs).
WIN_USER_PATH_RE = re.compile(
    r"(?i)(?:file:///)?[A-Za-z]:[/\\]Users[/\\][^/\\\s\"':,;()\[\]{}<>|]+"
)
MAC_USER_PATH_RE = re.compile(r"(?:file://)?/Users/[^/\s\"':,;()\[\]{}<>|]+")
LINUX_USER_PATH_RE = re.compile(r"(?:file://)?/home/[^/\s\"':,;()\[\]{}<>|]+")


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


def _safe_zip_member_name(name: str) -> None:
    if not name:
        raise UnableError("Unsafe empty ZIP entry name.")
    if name.startswith("/") or "\\" in name or any(ord(ch) < 32 for ch in name):
        raise UnableError(f"Unsafe ZIP entry path: {redact_host_paths(repr(name))}")
    parts = name.rstrip("/").split("/")
    if any(part in ("", ".", "..") for part in parts) or any(":" in part for part in parts):
        raise UnableError(f"Unsafe ZIP entry path: {redact_host_paths(repr(name))}")


def _validate_input_path(raw: Path) -> Path:
    if ".." in raw.parts:
        raise UnableError("Input paths must not contain parent '..' segments.")
    abs_path = raw.absolute()
    _reject_links_on_path(abs_path)
    try:
        st = abs_path.stat()
    except OSError as exc:
        raise UnableError(
            f"Input could not be accessed: {redact_host_paths(str(raw))}"
        ) from exc
    if not (stat.S_ISREG(st.st_mode) or stat.S_ISDIR(st.st_mode)):
        raise UnableError(
            f"Input must be a regular file or directory: {redact_host_paths(str(raw))}"
        )
    return abs_path


def _read_regular_file_bytes(path: Path, max_bytes: int, label: str, stop_at: Path | None = None) -> bytes:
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


def _read_cstr(blob: bytes, offset: int, limit: int = MAX_CSTR_BYTES) -> str:
    if offset < 0 or offset >= len(blob):
        return ""
    end = blob.find(b"\x00", offset, min(len(blob), offset + limit))
    if end == -1:
        end = min(len(blob), offset + limit)
    return blob[offset:end].decode("utf-8", errors="replace")


def _vaddr_to_offset(vaddr: int, load_segments: list[tuple[int, int, int]]) -> int | None:
    for seg_vaddr, seg_end, seg_offset in load_segments:
        if seg_vaddr <= vaddr < seg_end:
            return seg_offset + (vaddr - seg_vaddr)
    return None


def _count_syms_from_sysv_hash(data: bytes, offset: int) -> int | None:
    if offset < 0 or offset + 8 > len(data):
        return None
    nbucket, nchain = struct.unpack_from("<II", data, offset)
    if nchain == 0 or nchain > MAX_SYMBOLS:
        return None
    table_end = offset + 8 + (nbucket + nchain) * 4
    if table_end > len(data):
        return None
    return nchain


def _count_syms_from_gnu_hash(data: bytes, offset: int, elf_class: int) -> int | None:
    if offset < 0 or offset + 16 > len(data):
        return None
    nbuckets, symoffset, bloom_size, _bloom_shift = struct.unpack_from("<IIII", data, offset)
    if nbuckets == 0 or nbuckets > MAX_SYMBOLS or bloom_size > MAX_SYMBOLS:
        return None
    word_size = 8 if elf_class == ELFCLASS64 else 4
    buckets_off = offset + 16 + bloom_size * word_size
    chains_off = buckets_off + nbuckets * 4
    if chains_off > len(data):
        return None
    max_sym = 0
    for idx in range(nbuckets):
        val = struct.unpack_from("<I", data, buckets_off + idx * 4)[0]
        if val > max_sym:
            max_sym = val
    if max_sym == 0:
        return symoffset if 0 < symoffset <= MAX_SYMBOLS else None
    if max_sym < symoffset or max_sym > MAX_SYMBOLS:
        return None
    chain_idx = max_sym - symoffset
    steps = 0
    while steps < MAX_SYMBOLS:
        pos = chains_off + (chain_idx + steps) * 4
        if pos + 4 > len(data):
            return None
        entry = struct.unpack_from("<I", data, pos)[0]
        if entry & 1:
            count = symoffset + chain_idx + steps + 1
            return count if count <= MAX_SYMBOLS else None
        steps += 1
    return None


def parse_elf_shared_object(data: bytes, expected_abi: str, label: str) -> dict[str, Any]:
    """Parse a little-endian ELF32/ELF64 shared object using Python stdlib only."""
    if expected_abi not in ABI_SPECS:
        raise UnableError(f"Unsupported ABI '{expected_abi}' for {label}.")
    expected_bits, expected_machine = ABI_SPECS[expected_abi]
    size = len(data)
    if size < 16:
        raise UnableError(f"Truncated ELF header in {label}.")
    if data[:4] != b"\x7fELF":
        raise UnableError(f"Not an ELF file: {label}.")
    ei_class = data[4]
    ei_data = data[5]
    ei_version = data[6]
    if ei_data != ELFDATA2LSB or ei_version != 1:
        raise UnableError(f"Expected little-endian ELF v1 shared object in {label}.")

    if ei_class == ELFCLASS64:
        if expected_bits != 64:
            raise UnableError(f"ABI mismatch in {label}: expected {expected_abi} (ELF32), got ELF64.")
        if size < ELF64_EHDR.size:
            raise UnableError(f"Truncated ELF64 header in {label}.")
        (
            _ident,
            e_type,
            e_machine,
            e_version,
            _e_entry,
            e_phoff,
            e_shoff,
            _e_flags,
            e_ehsize,
            e_phentsize,
            e_phnum,
            e_shentsize,
            e_shnum,
            _e_shstrndx,
        ) = ELF64_EHDR.unpack_from(data, 0)
        phdr_struct = ELF64_PHDR
        shdr_struct = ELF64_SHDR
        dyn_struct = ELF64_DYN
        sym_struct = ELF64_SYM
        expected_ehsize = ELF64_EHDR.size
    elif ei_class == ELFCLASS32:
        if expected_bits != 32:
            raise UnableError(f"ABI mismatch in {label}: expected {expected_abi} (ELF64), got ELF32.")
        if size < ELF32_EHDR.size:
            raise UnableError(f"Truncated ELF32 header in {label}.")
        (
            _ident,
            e_type,
            e_machine,
            e_version,
            _e_entry,
            e_phoff,
            e_shoff,
            _e_flags,
            e_ehsize,
            e_phentsize,
            e_phnum,
            e_shentsize,
            e_shnum,
            _e_shstrndx,
        ) = ELF32_EHDR.unpack_from(data, 0)
        phdr_struct = ELF32_PHDR
        shdr_struct = ELF32_SHDR
        dyn_struct = ELF32_DYN
        sym_struct = ELF32_SYM
        expected_ehsize = ELF32_EHDR.size
    else:
        raise UnableError(f"Unsupported ELF class ({ei_class}) in {label}.")

    if e_version != 1 or e_ehsize != expected_ehsize:
        raise UnableError(f"Invalid ELF header metadata in {label}.")
    if e_type != ET_DYN:
        raise UnableError(f"Expected ET_DYN shared object in {label}, got e_type={e_type}.")
    if e_machine != expected_machine:
        raise UnableError(
            f"ABI mismatch in {label}: expected e_machine={expected_machine} for {expected_abi}, "
            f"got {e_machine}."
        )

    # Parse program headers (PT_LOAD + PT_DYNAMIC).
    load_segments: list[tuple[int, int, int]] = []
    dynamic_range: tuple[int, int] | None = None
    min_p_align: int | None = None
    if e_phnum > 0:
        if (
            e_phnum == 0xFFFF
            or e_phentsize != phdr_struct.size
            or e_phoff < e_ehsize
            or e_phoff + e_phnum * e_phentsize > size
        ):
            raise UnableError(f"Invalid ELF program header table in {label}.")
        for idx in range(e_phnum):
            pos = e_phoff + idx * e_phentsize
            if ei_class == ELFCLASS64:
                p_type, _p_flags, p_offset, p_vaddr, _p_paddr, p_filesz, p_memsz, p_align = (
                    phdr_struct.unpack_from(data, pos)
                )
            else:
                p_type, p_offset, p_vaddr, _p_paddr, p_filesz, p_memsz, _p_flags, p_align = (
                    phdr_struct.unpack_from(data, pos)
                )
            if p_type == PT_LOAD:
                if p_filesz > p_memsz or p_offset + p_filesz > size:
                    raise UnableError(f"Invalid PT_LOAD range in {label}.")
                load_segments.append((p_vaddr, p_vaddr + p_filesz, p_offset))
                if min_p_align is None or p_align < min_p_align:
                    min_p_align = p_align
            elif p_type == PT_DYNAMIC:
                if p_offset + p_filesz > size:
                    raise UnableError(f"Invalid PT_DYNAMIC range in {label}.")
                dynamic_range = (p_offset, p_filesz)

    # Parse optional section headers (for .dynsym and .dynstr when unstripped).
    sh_dynsym: tuple[int, int, int, int] | None = None  # (offset, size, entsize, sh_link)
    sh_strtabs: dict[int, tuple[int, int]] = {}
    if e_shoff > 0 and 0 < e_shnum < 0xFFFF and e_shentsize == shdr_struct.size:
        if e_shoff + e_shnum * e_shentsize <= size:
            for idx in range(e_shnum):
                pos = e_shoff + idx * e_shentsize
                (
                    _sh_name,
                    sh_type,
                    _sh_flags,
                    _sh_addr,
                    sh_offset,
                    sh_size,
                    sh_link,
                    _sh_info,
                    _sh_addralign,
                    sh_entsize,
                ) = shdr_struct.unpack_from(data, pos)
                if sh_offset + sh_size > size:
                    continue
                if sh_type == SHT_STRTAB:
                    sh_strtabs[idx] = (sh_offset, sh_size)
                elif sh_type == SHT_DYNSYM and sh_dynsym is None:
                    if sh_entsize == sym_struct.size:
                        sh_dynsym = (sh_offset, sh_size, sh_entsize, sh_link)

    # Parse PT_DYNAMIC entries.
    needed_offsets: list[int] = []
    soname_offset: int | None = None
    dt_strtab: int | None = None
    dt_strsz: int | None = None
    dt_symtab: int | None = None
    dt_syment: int | None = None
    dt_hash: int | None = None
    dt_gnu_hash: int | None = None

    if dynamic_range is not None:
        dyn_off, dyn_size = dynamic_range
        max_entries = min(dyn_size // dyn_struct.size, MAX_DYNAMIC_ENTRIES)
        for idx in range(max_entries):
            d_tag, d_val = dyn_struct.unpack_from(data, dyn_off + idx * dyn_struct.size)
            if d_tag == DT_NULL:
                break
            if d_tag == DT_NEEDED:
                needed_offsets.append(d_val)
            elif d_tag == DT_SONAME and soname_offset is None:
                soname_offset = d_val
            elif d_tag == DT_STRTAB:
                dt_strtab = d_val
            elif d_tag == DT_STRSZ:
                dt_strsz = d_val
            elif d_tag == DT_SYMTAB:
                dt_symtab = d_val
            elif d_tag == DT_SYMENT:
                dt_syment = d_val
            elif d_tag == DT_HASH:
                dt_hash = d_val
            elif d_tag == DT_GNU_HASH:
                dt_gnu_hash = d_val

    # Resolve dynamic string table (.dynstr): prefer section link, fallback to PT_DYNAMIC.
    dynstr_bytes = b""
    if sh_dynsym is not None and sh_dynsym[3] in sh_strtabs:
        str_off, str_size = sh_strtabs[sh_dynsym[3]]
        dynstr_bytes = data[str_off : str_off + str_size]
    elif dt_strtab is not None:
        str_off = _vaddr_to_offset(dt_strtab, load_segments)
        if str_off is not None and str_off < size:
            if dt_strsz is not None and dt_strsz > 0 and str_off + dt_strsz <= size:
                dynstr_bytes = data[str_off : str_off + dt_strsz]
            else:
                # Bounded fallback up to containing PT_LOAD end.
                seg_end = size
                for _sv, _se, _so in load_segments:
                    if _so <= str_off < _so + (_se - _sv):
                        seg_end = min(size, _so + (_se - _sv))
                        break
                dynstr_bytes = data[str_off:seg_end]

    dt_needed: list[str] = []
    seen_needed: set[str] = set()
    for off in needed_offsets:
        name = _read_cstr(dynstr_bytes, off)
        if name and name not in seen_needed:
            seen_needed.add(name)
            dt_needed.append(name)

    soname: str | None = None
    if soname_offset is not None:
        raw_soname = _read_cstr(dynstr_bytes, soname_offset)
        soname = raw_soname or None

    # Resolve dynamic symbol table (.dynsym): prefer section header, fallback to PT_DYNAMIC + hash.
    sym_off: int | None = None
    sym_count = 0
    if sh_dynsym is not None:
        sym_off, sym_size, sym_entsize, _ = sh_dynsym
        sym_count = min(sym_size // sym_entsize, MAX_SYMBOLS)
    elif dt_symtab is not None and (dt_syment is None or dt_syment == sym_struct.size):
        cand_off = _vaddr_to_offset(dt_symtab, load_segments)
        if cand_off is not None and cand_off < size:
            count: int | None = None
            if dt_hash is not None:
                hash_off = _vaddr_to_offset(dt_hash, load_segments)
                if hash_off is not None:
                    count = _count_syms_from_sysv_hash(data, hash_off)
            if count is None and dt_gnu_hash is not None:
                ghash_off = _vaddr_to_offset(dt_gnu_hash, load_segments)
                if ghash_off is not None:
                    count = _count_syms_from_gnu_hash(data, ghash_off, ei_class)
            if count is not None:
                max_fit = (size - cand_off) // sym_struct.size
                sym_off = cand_off
                sym_count = min(count, max_fit, MAX_SYMBOLS)

    exported_defined: set[str] = set()
    exported_strong: set[str] = set()
    undefined_imports: set[str] = set()

    if sym_off is not None and sym_count > 0:
        for idx in range(sym_count):
            pos = sym_off + idx * sym_struct.size
            if pos + sym_struct.size > size:
                break
            if ei_class == ELFCLASS64:
                st_name, st_info, st_other, st_shndx, _st_value, _st_size = sym_struct.unpack_from(data, pos)
            else:
                st_name, _st_value, _st_size, st_info, st_other, st_shndx = sym_struct.unpack_from(data, pos)
            if st_name == 0:
                continue
            sym_name = _read_cstr(dynstr_bytes, st_name)
            if not sym_name:
                continue
            st_bind = st_info >> 4
            st_type = st_info & 0xF
            st_vis = st_other & 0x3
            if st_bind not in (STB_GLOBAL, STB_WEAK):
                continue
            if st_shndx == SHN_UNDEF:
                undefined_imports.add(sym_name)
            elif st_vis in (STV_DEFAULT, STV_PROTECTED):
                exported_defined.add(sym_name)
                if st_bind == STB_GLOBAL and st_type in (STT_FUNC, STT_OBJECT) and st_vis == STV_DEFAULT:
                    exported_strong.add(sym_name)

    return {
        "elf_class": 64 if ei_class == ELFCLASS64 else 32,
        "machine": e_machine,
        "min_p_align": min_p_align,
        "soname": soname,
        "dt_needed": dt_needed,
        "exported_defined": exported_defined,
        "exported_strong": exported_strong,
        "undefined_imports": undefined_imports,
    }


def _match_archive_so_path(entry_name: str, kind: str) -> tuple[str | None, str, str] | None:
    """Return (module_or_none, abi, so_name) if entry_name is a native .so member."""
    parts = entry_name.split("/")
    if not parts[-1].endswith(".so"):
        return None
    if kind == "aar":
        if len(parts) == 3 and parts[0] == "jni" and parts[1] in SUPPORTED_ABIS:
            return None, parts[1], parts[2]
        return None
    if kind == "apk":
        if len(parts) == 3 and parts[0] == "lib" and parts[1] in SUPPORTED_ABIS:
            return None, parts[1], parts[2]
        return None
    if kind == "aab":
        if len(parts) == 4 and parts[1] == "lib" and parts[2] in SUPPORTED_ABIS:
            return parts[0], parts[2], parts[3]
        if len(parts) == 3 and parts[0] == "lib" and parts[1] in SUPPORTED_ABIS:
            return "base", parts[1], parts[2]
        return None
    # directory layout
    if len(parts) == 3 and parts[0] in ("lib", "jni") and parts[1] in SUPPORTED_ABIS:
        return None, parts[1], parts[2]
    if len(parts) == 4 and parts[1] in ("lib", "jni") and parts[2] in SUPPORTED_ABIS:
        return parts[0], parts[2], parts[3]
    return None


def _is_static_stl_symbol(sym: str) -> bool:
    if sym in STATIC_STL_EXACT:
        return True
    return sym.startswith(STATIC_STL_PREFIXES)


def _build_lib_record(
    *,
    source: str,
    entry: str,
    abi: str,
    so_name: str,
    raw: bytes,
) -> dict[str, Any]:
    sha256 = hashlib.sha256(raw).hexdigest()
    parsed = parse_elf_shared_object(raw, abi, f"{source}:{entry}")
    stl_evidence = sorted(
        s for s in parsed["exported_defined"] if _is_static_stl_symbol(s)
    )
    is_libcxx = so_name == LIBCXX_SHARED or parsed["soname"] == LIBCXX_SHARED
    statically_embeds_cxx_stl = (
        not is_libcxx
        and LIBCXX_SHARED not in parsed["dt_needed"]
        and len(stl_evidence) > 0
    )
    return {
        "source": source,
        "entry": entry,
        "abi": abi,
        "so_name": so_name,
        "sha256": sha256,
        "size_bytes": len(raw),
        "elf_class": parsed["elf_class"],
        "machine": parsed["machine"],
        "min_p_align": parsed["min_p_align"],
        "soname": parsed["soname"],
        "dt_needed": parsed["dt_needed"],
        "exported_symbol_count": len(parsed["exported_defined"]),
        "undefined_symbol_count": len(parsed["undefined_imports"]),
        "statically_embeds_cxx_stl": statically_embeds_cxx_stl,
        "_exported_defined": parsed["exported_defined"],
        "_exported_strong": parsed["exported_strong"],
        "_stl_evidence": stl_evidence,
    }


def _make_source_label(abs_path: Path, used_labels: set[str]) -> str:
    base = redact_host_paths(abs_path.name) or "input"
    if base not in used_labels:
        used_labels.add(base)
        return base
    parent_name = redact_host_paths(abs_path.parent.name)
    candidate = f"{parent_name}/{base}" if parent_name else base
    if candidate not in used_labels:
        used_labels.add(candidate)
        return candidate
    idx = 2
    while f"{candidate}#{idx}" in used_labels:
        idx += 1
    final = f"{candidate}#{idx}"
    used_labels.add(final)
    return final


def _load_archive_libraries(
    abs_path: Path,
    label: str,
    abi_filter: set[str] | None,
) -> tuple[dict[str, Any], list[dict[str, Any]]]:
    kind = abs_path.suffix.lower().lstrip(".")
    if kind not in ("aar", "apk", "aab"):
        raise UnableError(
            f"Unsupported archive format (expected .aar, .apk, .aab, or directory): {label}"
        )
    raw_archive = _read_regular_file_bytes(abs_path, MAX_ARCHIVE_BYTES, f"Archive {label}")
    archive_sha256 = hashlib.sha256(raw_archive).hexdigest()

    records: list[dict[str, Any]] = []
    try:
        with ZipFile(io.BytesIO(raw_archive)) as zf:
            entries = zf.infolist()
            if len(entries) > MAX_ZIP_ENTRIES:
                raise UnableError(f"Archive exceeds entry count limit ({MAX_ZIP_ENTRIES}): {label}")

            seen_entries: set[str] = set()
            seen_source_abi_name: set[tuple[str, str, str]] = set()
            total_declared = 0
            total_read = 0

            for entry in entries:
                _safe_zip_member_name(entry.filename)
                if entry.filename in seen_entries:
                    raise UnableError(f"Duplicate archive entry '{entry.filename}' in {label}.")
                seen_entries.add(entry.filename)

                if entry.flag_bits & 1:
                    raise UnableError(f"Encrypted ZIP entry '{entry.filename}' rejected in {label}.")
                if entry.compress_type not in (ZIP_STORED, ZIP_DEFLATED):
                    raise UnableError(
                        f"Unsupported ZIP compression method ({entry.compress_type}) "
                        f"for '{entry.filename}' in {label}."
                    )
                if stat.S_ISLNK(entry.external_attr >> 16):
                    raise UnableError(f"Symlink ZIP entry '{entry.filename}' rejected in {label}.")
                if entry.file_size > MAX_ENTRY_BYTES:
                    raise UnableError(
                        f"Archive entry '{entry.filename}' exceeds size limit in {label}."
                    )
                total_declared += entry.file_size
                if total_declared > MAX_TOTAL_UNCOMPRESSED_BYTES:
                    raise UnableError(
                        f"Archive exceeds total uncompressed size limit in {label}."
                    )
                if entry.compress_type == ZIP_DEFLATED:
                    if entry.compress_size == 0 and entry.file_size > 0:
                        raise UnableError(
                            f"Invalid compressed entry size for '{entry.filename}' in {label}."
                        )
                    if (
                        entry.file_size > 1024 * 1024
                        and entry.compress_size > 0
                        and (entry.file_size / entry.compress_size) > MAX_COMPRESSION_RATIO
                    ):
                        raise UnableError(
                            f"Potential zip-bomb detected for '{entry.filename}' in {label}."
                        )
                elif entry.compress_size != entry.file_size:
                    raise UnableError(
                        f"Stored ZIP entry '{entry.filename}' has inconsistent sizes in {label}."
                    )

            # Validate archive marker
            if kind == "aar" and "AndroidManifest.xml" not in seen_entries:
                raise UnableError(f"AAR archive is missing AndroidManifest.xml: {label}.")
            if kind == "apk" and "AndroidManifest.xml" not in seen_entries:
                raise UnableError(f"APK archive is missing AndroidManifest.xml: {label}.")
            if kind == "aab":
                has_aab_marker = (
                    "BundleConfig.pb" in seen_entries
                    or "base/manifest/AndroidManifest.xml" in seen_entries
                    or any(n.endswith("/manifest/AndroidManifest.xml") for n in seen_entries)
                )
                if not has_aab_marker:
                    raise UnableError(
                        f"AAB archive is missing BundleConfig.pb and module AndroidManifest.xml: {label}."
                    )

            for entry in entries:
                matched = _match_archive_so_path(entry.filename, kind)
                if matched is None:
                    continue
                module, abi, so_name = matched
                if abi_filter and abi not in abi_filter:
                    continue
                source_id = f"{label}:{module}" if (kind == "aab" and module) else label
                key = (source_id, abi, so_name)
                if key in seen_source_abi_name:
                    raise UnableError(
                        f"Duplicate native library ({abi}/{so_name}) inside archive {label}."
                    )
                seen_source_abi_name.add(key)

                limit = min(MAX_ENTRY_BYTES, MAX_TOTAL_UNCOMPRESSED_BYTES - total_read)
                if limit <= 0:
                    raise UnableError(f"Archive exceeds read budget in {label}.")
                with zf.open(entry) as stream:
                    so_bytes = stream.read(limit + 1)
                if len(so_bytes) > limit:
                    raise UnableError(
                        f"Native library '{entry.filename}' exceeds uncompressed read limit in {label}."
                    )
                total_read += len(so_bytes)
                records.append(
                    _build_lib_record(
                        source=source_id,
                        entry=entry.filename,
                        abi=abi,
                        so_name=so_name,
                        raw=so_bytes,
                    )
                )
    except UnableError:
        raise
    except INPUT_ERRORS as exc:
        raise UnableError(f"Failed to read archive {label}: {redact_host_paths(str(exc))}") from exc

    input_meta = {
        "label": label,
        "kind": kind,
        "sha256": archive_sha256,
        "native_entry_count": len(records),
    }
    return input_meta, records


def _load_directory_libraries(
    abs_path: Path,
    label: str,
    abi_filter: set[str] | None,
) -> tuple[dict[str, Any], list[dict[str, Any]]]:
    records: list[dict[str, Any]] = []
    seen_files = 0
    seen_key: set[tuple[str, str, str]] = set()
    total_bytes = 0

    for current_root, dirnames, filenames in os.walk(abs_path, followlinks=False):
        root_path = Path(current_root)
        # Filter skipped dirs and reject symlink/reparse directories.
        kept_dirs: list[str] = []
        for d in sorted(dirnames):
            if d in SKIP_DIR_NAMES:
                continue
            cand = root_path / d
            if _is_link_or_reparse(cand):
                raise UnableError(
                    f"Symlink/reparse directory rejected inside {label}: {redact_host_paths(d)}"
                )
            kept_dirs.append(d)
        dirnames[:] = kept_dirs

        for fname in sorted(filenames):
            seen_files += 1
            if seen_files > MAX_DIR_FILES:
                raise UnableError(f"Directory exceeds file scan limit ({MAX_DIR_FILES}): {label}")
            fpath = root_path / fname
            if _is_link_or_reparse(fpath):
                raise UnableError(
                    f"Symlink/reparse file rejected inside {label}: {redact_host_paths(fname)}"
                )
            rel = fpath.relative_to(abs_path).as_posix()
            matched = _match_archive_so_path(rel, "dir")
            if matched is None:
                continue
            module, abi, so_name = matched
            if abi_filter and abi not in abi_filter:
                continue
            source_id = f"{label}:{module}" if module else label
            key = (source_id, abi, so_name)
            if key in seen_key:
                raise UnableError(
                    f"Duplicate native library ({abi}/{so_name}) inside directory {label}."
                )
            seen_key.add(key)
            limit = min(MAX_ENTRY_BYTES, MAX_TOTAL_UNCOMPRESSED_BYTES - total_bytes)
            if limit <= 0:
                raise UnableError(f"Directory exceeds total read budget: {label}")
            raw = _read_regular_file_bytes(fpath, limit, f"Native library {rel}", stop_at=abs_path)
            total_bytes += len(raw)
            records.append(
                _build_lib_record(
                    source=source_id,
                    entry=rel,
                    abi=abi,
                    so_name=so_name,
                    raw=raw,
                )
            )

    input_meta = {
        "label": label,
        "kind": "directory",
        "sha256": None,
        "native_entry_count": len(records),
    }
    return input_meta, records


def _format_pick_first_snippet(abi: str, so_name: str) -> str:
    return (
        "android {\n"
        "    packaging {\n"
        "        jniLibs {\n"
        f'            pickFirsts += "lib/{abi}/{so_name}"\n'
        "        }\n"
        "    }\n"
        "}"
    )


def _public_lib_view(rec: dict[str, Any]) -> dict[str, Any]:
    return {
        "source": rec["source"],
        "entry": rec["entry"],
        "so_name": rec["so_name"],
        "sha256": rec["sha256"],
        "size_bytes": rec["size_bytes"],
        "elf_class": rec["elf_class"],
        "machine": rec["machine"],
        "min_p_align": rec["min_p_align"],
        "soname": rec["soname"],
        "dt_needed": list(rec["dt_needed"]),
        "exported_symbol_count": rec["exported_symbol_count"],
        "undefined_symbol_count": rec["undefined_symbol_count"],
        "statically_embeds_cxx_stl": rec["statically_embeds_cxx_stl"],
    }


def _analyze_records(
    records: list[dict[str, Any]],
    extra_allow_needed: set[str],
) -> tuple[list[dict[str, Any]], list[dict[str, Any]], dict[str, Any]]:
    findings: list[dict[str, Any]] = []
    safe_pick_firsts: list[dict[str, Any]] = []
    abi_matrix: dict[str, Any] = {}

    by_abi: dict[str, list[dict[str, Any]]] = {}
    for rec in records:
        by_abi.setdefault(rec["abi"], []).append(rec)

    allow_needed = ANDROID_SYSTEM_LIBS | extra_allow_needed

    for abi in sorted(by_abi):
        abi_recs = sorted(by_abi[abi], key=lambda r: (r["so_name"], r["source"], r["entry"]))
        abi_matrix[abi] = {
            "sources": sorted({r["source"] for r in abi_recs}),
            "libraries": [_public_lib_view(r) for r in abi_recs],
        }

        # Group by basename for SC101 / SC102.
        by_name: dict[str, list[dict[str, Any]]] = {}
        for rec in abi_recs:
            by_name.setdefault(rec["so_name"], []).append(rec)

        for so_name in sorted(by_name):
            group = by_name[so_name]
            if len(group) < 2:
                continue
            unique_hashes = sorted({r["sha256"] for r in group})
            if len(unique_hashes) == 1:
                sources = sorted({r["source"] for r in group})
                snippet = _format_pick_first_snippet(abi, so_name)
                pf_entry = {
                    "abi": abi,
                    "so_name": so_name,
                    "sha256": unique_hashes[0],
                    "sources": sources,
                    "gradle_snippet": snippet,
                }
                safe_pick_firsts.append(pf_entry)
                findings.append({
                    "rule": "SC102",
                    "severity": "info",
                    "blocking": False,
                    "abi": abi,
                    "title": f"Safe duplicate {so_name} ({abi}) with identical SHA-256",
                    "message": (
                        f"{so_name} appears in {len(group)} sources for {abi} with identical "
                        f"SHA-256 ({unique_hashes[0][:12]}...)."
                    ),
                    "recommendation": (
                        "Identical bytes across all inputs: packaging.jniLibs.pickFirsts is "
                        f"provably safe for lib/{abi}/{so_name}."
                    ),
                    "details": pf_entry,
                })
            else:
                variants = [
                    {
                        "source": r["source"],
                        "entry": r["entry"],
                        "sha256": r["sha256"],
                        "size_bytes": r["size_bytes"],
                        "soname": r["soname"],
                        "exported_symbol_count": r["exported_symbol_count"],
                        "dt_needed": list(r["dt_needed"]),
                    }
                    for r in group
                ]
                diffs: list[dict[str, Any]] = []
                for i in range(len(group)):
                    for j in range(i + 1, len(group)):
                        ra, rb = group[i], group[j]
                        if ra["sha256"] == rb["sha256"]:
                            continue
                        syms_a = ra["_exported_defined"]
                        syms_b = rb["_exported_defined"]
                        missing_from_a = sorted(syms_b - syms_a)
                        missing_from_b = sorted(syms_a - syms_b)
                        needed_a = set(ra["dt_needed"])
                        needed_b = set(rb["dt_needed"])
                        diffs.append({
                            "source_a": ra["source"],
                            "source_b": rb["source"],
                            "missing_from_a_count": len(missing_from_a),
                            "missing_from_b_count": len(missing_from_b),
                            "missing_from_a": missing_from_a[:MAX_DIFF_SAMPLE],
                            "missing_from_b": missing_from_b[:MAX_DIFF_SAMPLE],
                            "soname_diff": ra["soname"] != rb["soname"],
                            "soname_a": ra["soname"],
                            "soname_b": rb["soname"],
                            "dt_needed_only_a": sorted(needed_a - needed_b),
                            "dt_needed_only_b": sorted(needed_b - needed_a),
                        })
                findings.append({
                    "rule": "SC101",
                    "severity": "high",
                    "blocking": True,
                    "abi": abi,
                    "title": f"Duplicate {so_name} ({abi}) has mismatched content/ABI drift",
                    "message": (
                        f"{so_name} appears in {len(group)} sources for {abi} with "
                        f"{len(unique_hashes)} distinct SHA-256 hashes."
                    ),
                    "recommendation": (
                        "Do NOT blindly add packaging.jniLibs.pickFirsts when hashes or symbols "
                        "differ - Gradle may keep an incompatible binary and trigger runtime "
                        "UnsatisfiedLinkError or crashes. Align SDK versions to ship identical "
                        "binaries, or relocate/exclude one copy."
                    ),
                    "details": {
                        "so_name": so_name,
                        "distinct_sha256_count": len(unique_hashes),
                        "variants": variants,
                        "pairwise_diffs": diffs,
                    },
                })

        # SC201: STL runtime mixing risk (static ELF heuristic).
        bundled_libcxx = sorted(
            {r["source"] for r in abi_recs if r["so_name"] == LIBCXX_SHARED or r["soname"] == LIBCXX_SHARED}
        )
        shared_libcxx_users = sorted(
            {
                f"{r['source']}:{r['so_name']}"
                for r in abi_recs
                if LIBCXX_SHARED in r["dt_needed"]
            }
        )
        legacy_shared_stls = sorted(
            {
                f"{r['source']}:{r['so_name']}"
                for r in abi_recs
                if r["so_name"] in LEGACY_SHARED_STL_LIBS or r["soname"] in LEGACY_SHARED_STL_LIBS
            }
        )
        static_stl_candidates = [
            {
                "source": r["source"],
                "so_name": r["so_name"],
                "evidence_symbol_count": len(r["_stl_evidence"]),
                "evidence_symbols": r["_stl_evidence"][:MAX_EVIDENCE_SYMBOLS],
            }
            for r in abi_recs
            if r["statically_embeds_cxx_stl"]
        ]
        uses_shared_libcxx = bool(bundled_libcxx or shared_libcxx_users)
        if uses_shared_libcxx and (static_stl_candidates or legacy_shared_stls):
            findings.append({
                "rule": "SC201",
                "severity": "high",
                "blocking": True,
                "abi": abi,
                "title": f"C++ STL runtime mixing risk detected ({abi})",
                "message": (
                    f"{abi} uses {LIBCXX_SHARED} alongside "
                    f"{len(static_stl_candidates)} library/libraries appearing to statically embed "
                    "C++ STL symbols"
                    + (
                        f" and {len(legacy_shared_stls)} legacy shared STL runtime(s)"
                        if legacy_shared_stls
                        else ""
                    )
                    + ". Mixing C++ runtimes risks ODR violations and cross-boundary heap corruption."
                ),
                "recommendation": (
                    "Standardize all native SDKs on ANDROID_STL=c++_shared (same NDK major version), "
                    "or ensure any c++_static SDK hides C++ symbols (-Wl,--exclude-libs,ALL) and "
                    "exposes only a pure C ABI."
                ),
                "details": {
                    "detection_method": "static_elf_symbol_heuristic",
                    "bundled_libcxx_sources": bundled_libcxx,
                    "shared_libcxx_users": shared_libcxx_users,
                    "legacy_shared_stls": legacy_shared_stls,
                    "static_stl_candidates": static_stl_candidates,
                },
            })

        # SC202: Missing DT_NEEDED native library.
        present_lib_names: set[str] = set()
        for rec in abi_recs:
            present_lib_names.add(rec["so_name"])
            if rec["soname"]:
                present_lib_names.add(rec["soname"])

        for rec in abi_recs:
            missing_needed = sorted(
                dep
                for dep in rec["dt_needed"]
                if dep != rec["so_name"]
                and dep != rec["soname"]
                and dep not in present_lib_names
                and dep not in allow_needed
            )
            for dep in missing_needed:
                findings.append({
                    "rule": "SC202",
                    "severity": "high",
                    "blocking": True,
                    "abi": abi,
                    "title": f"Missing DT_NEEDED dependency {dep} for {rec['so_name']} ({abi})",
                    "message": (
                        f"{rec['source']} ({rec['so_name']}) declares DT_NEEDED '{dep}' on {abi}, "
                        "which is neither packaged in the inspected inputs nor in the Android "
                        "NDK/system public library allowlist."
                    ),
                    "recommendation": (
                        f"Bundle {dep} for {abi} (or add its owning Maven dependency), verify "
                        "whether it is a vendor/OEM library, or pass --allow-needed if guaranteed "
                        "present on all target devices."
                    ),
                    "details": {
                        "source": rec["source"],
                        "entry": rec["entry"],
                        "so_name": rec["so_name"],
                        "missing_library": dep,
                    },
                })

        # SC203: Cross-library duplicate non-weak global symbol collision.
        symbol_owners: dict[str, list[dict[str, Any]]] = {}
        for rec in abi_recs:
            for sym in rec["_exported_strong"]:
                if sym in IGNORED_COLLISION_SYMBOLS:
                    continue
                symbol_owners.setdefault(sym, []).append(rec)

        pair_collisions: dict[tuple[str, str], dict[str, Any]] = {}
        for sym, owners in symbol_owners.items():
            distinct_names = sorted({r["so_name"] for r in owners})
            if len(distinct_names) < 2:
                continue
            for i in range(len(distinct_names)):
                for j in range(i + 1, len(distinct_names)):
                    pair = (distinct_names[i], distinct_names[j])
                    bucket = pair_collisions.setdefault(
                        pair,
                        {
                            "library_a": pair[0],
                            "library_b": pair[1],
                            "sources_a": sorted({r["source"] for r in owners if r["so_name"] == pair[0]}),
                            "sources_b": sorted({r["source"] for r in owners if r["so_name"] == pair[1]}),
                            "symbols": set(),
                        },
                    )
                    bucket["sources_a"] = sorted(
                        set(bucket["sources_a"]) | {r["source"] for r in owners if r["so_name"] == pair[0]}
                    )
                    bucket["sources_b"] = sorted(
                        set(bucket["sources_b"]) | {r["source"] for r in owners if r["so_name"] == pair[1]}
                    )
                    bucket["symbols"].add(sym)

        for pair in sorted(pair_collisions):
            bucket = pair_collisions[pair]
            colliding_syms = sorted(bucket["symbols"])
            findings.append({
                "rule": "SC203",
                "severity": "high",
                "blocking": True,
                "abi": abi,
                "title": (
                    f"Cross-library strong symbol collision: {pair[0]} vs {pair[1]} ({abi})"
                ),
                "message": (
                    f"{pair[0]} and {pair[1]} on {abi} both export {len(colliding_syms)} "
                    "non-weak global STT_FUNC/STT_OBJECT symbol(s)."
                ),
                "recommendation": (
                    "Build with -fvisibility=hidden and -Wl,--exclude-libs,ALL, or namespace/"
                    "prefix exported C symbols to prevent dynamic linker symbol interposition."
                ),
                "details": {
                    "library_a": pair[0],
                    "library_b": pair[1],
                    "sources_a": bucket["sources_a"],
                    "sources_b": bucket["sources_b"],
                    "symbol_count": len(colliding_syms),
                    "symbols": colliding_syms[:MAX_SYMBOL_SAMPLE],
                },
            })

    return findings, safe_pick_firsts, abi_matrix


def _render_markdown(report: dict[str, Any]) -> str:
    status_label = report["status"].upper()
    lines = [f"# so-clash Native Library Report [{status_label}]", ""]
    if report["status"] == "unable":
        lines.append(f"- Error: {report.get('error', 'Unknown error')}")
        return "\n".join(lines) + "\n"

    s = report["summary"]
    rc = s["rule_counts"]
    lines.append(
        f"- Inputs: {s['input_count']} | Sources: {s['source_count']} | "
        f"ABIs: {', '.join(s['abis']) or 'none'} | .so entries: {s['library_entry_count']}"
    )
    lines.append(
        f"- Findings: {s['finding_count']} (blocking: {s['blocking_finding_count']}, "
        f"safe pickFirsts: {s['safe_pick_first_count']}) | "
        f"SC101={rc['SC101']} SC102={rc['SC102']} SC201={rc['SC201']} "
        f"SC202={rc['SC202']} SC203={rc['SC203']}"
    )

    if not report["findings"]:
        lines.append("")
        lines.append("No native library clashes or linking risks detected.")
    else:
        lines.append("")
        lines.append("## Findings")
        for idx, item in enumerate(report["findings"], start=1):
            tag = "BLOCKING" if item["blocking"] else "INFO"
            lines.append(
                f"{idx}. **[{item['rule']}] ({tag}, {item['severity']})** {item['title']}"
            )
            lines.append(f"   - {item['message']}")
            lines.append(f"   - Action: {item['recommendation']}")
            det = item["details"]
            if item["rule"] == "SC101" and det.get("pairwise_diffs"):
                d0 = det["pairwise_diffs"][0]
                lines.append(
                    f"   - Diff ({d0['source_a']} vs {d0['source_b']}): "
                    f"missing_from_a={d0['missing_from_a_count']}, "
                    f"missing_from_b={d0['missing_from_b_count']}, "
                    f"soname_diff={d0['soname_diff']}"
                )
            elif item["rule"] == "SC201" and det.get("static_stl_candidates"):
                names = ", ".join(c["so_name"] for c in det["static_stl_candidates"][:5])
                lines.append(f"   - Static STL heuristic hits: {names}")
            elif item["rule"] == "SC203" and det.get("symbols"):
                sample = ", ".join(det["symbols"][:5])
                lines.append(f"   - Sample symbols ({det['symbol_count']} total): {sample}")

    if report["safe_pick_firsts"]:
        lines.append("")
        lines.append("## Provably Safe `pickFirsts` (identical SHA-256)")
        lines.append("```kotlin")
        lines.append("android {")
        lines.append("    packaging {")
        lines.append("        jniLibs {")
        for pf in report["safe_pick_firsts"]:
            lines.append(f'            pickFirsts += "lib/{pf["abi"]}/{pf["so_name"]}"')
        lines.append("        }")
        lines.append("    }")
        lines.append("}")
        lines.append("```")

    lines.append("")
    lines.append(
        "- Boundaries: static ELF/archive analysis only; no code executed, no network, "
        "no inputs modified, host paths redacted. STL mixing (SC201) is a static symbol "
        "heuristic; validate dynamic linking on target Android devices."
    )
    return "\n".join(lines) + "\n"


def _render_text(report: dict[str, Any]) -> str:
    status_label = report["status"].upper()
    if report["status"] == "unable":
        return f"so-clash [{status_label}] error: {report.get('error', 'Unknown error')}\n"
    s = report["summary"]
    rc = s["rule_counts"]
    lines = [
        f"so-clash [{status_label}] exit={report['exit_code']} "
        f"inputs={s['input_count']} abis={','.join(s['abis']) or 'none'} "
        f"libs={s['library_entry_count']} blocking={s['blocking_finding_count']} "
        f"safe_pf={s['safe_pick_first_count']}",
        f"  rules: SC101={rc['SC101']} SC102={rc['SC102']} SC201={rc['SC201']} "
        f"SC202={rc['SC202']} SC203={rc['SC203']}",
    ]
    for item in report["findings"]:
        tag = "FAIL" if item["blocking"] else "INFO"
        lines.append(f"  [{tag}] {item['rule']} ({item['abi']}): {item['title']}")
        lines.append(f"         {item['message']}")
    if not report["findings"]:
        lines.append("  [PASS] No duplicate .so clashes, STL mixing, missing DT_NEEDED, or symbol collisions.")
    return "\n".join(lines) + "\n"


def _boundaries() -> dict[str, bool]:
    return {
        "static_analysis_only": True,
        "code_executed": False,
        "network_used": False,
        "inputs_modified": False,
        "host_paths_redacted": True,
        "stl_detection_is_heuristic": True,
        "runtime_linking_verified": False,
        "device_verified": False,
    }


def _unable_report(error_msg: str) -> dict[str, Any]:
    safe_err = redact_host_paths(error_msg)
    report: dict[str, Any] = {
        "schema_version": SCHEMA_VERSION,
        "tool": TOOL_NAME,
        "status": "unable",
        "exit_code": 2,
        "error": safe_err,
        "summary": {
            "input_count": 0,
            "source_count": 0,
            "abis": [],
            "library_entry_count": 0,
            "finding_count": 0,
            "blocking_finding_count": 0,
            "safe_pick_first_count": 0,
            "rule_counts": {"SC101": 0, "SC102": 0, "SC201": 0, "SC202": 0, "SC203": 0},
        },
        "inputs": [],
        "findings": [],
        "safe_pick_firsts": [],
        "abi_matrix": {},
        "boundaries": _boundaries(),
    }
    report["summary_markdown"] = _render_markdown(report)
    return report


def run_analysis(
    inputs: list[Path],
    *,
    abis: list[str] | None = None,
    allow_needed: list[str] | None = None,
) -> tuple[int, dict[str, Any]]:
    if not inputs:
        raise UnableError("Provide at least one .aar, .apk, .aab, or directory input.")
    if len(inputs) > MAX_INPUTS:
        raise UnableError(f"At most {MAX_INPUTS} inputs are allowed.")

    abi_filter: set[str] | None = None
    if abis:
        unknown = [a for a in abis if a not in SUPPORTED_ABIS]
        if unknown:
            raise UnableError(
                f"Unsupported ABI filter value(s): {', '.join(unknown)}. "
                f"Supported: {', '.join(sorted(SUPPORTED_ABIS))}."
            )
        abi_filter = set(abis)

    extra_allow: set[str] = set()
    for name in allow_needed or []:
        cleaned = name.strip()
        if not cleaned or "/" in cleaned or "\\" in cleaned or ".." in cleaned:
            raise UnableError(f"Invalid --allow-needed library name: {redact_host_paths(repr(name))}")
        extra_allow.add(cleaned)

    input_metas: list[dict[str, Any]] = []
    all_records: list[dict[str, Any]] = []
    used_labels: set[str] = set()

    for raw_in in inputs:
        abs_in = _validate_input_path(raw_in)
        label = _make_source_label(abs_in, used_labels)
        if abs_in.is_dir():
            meta, recs = _load_directory_libraries(abs_in, label, abi_filter)
        else:
            meta, recs = _load_archive_libraries(abs_in, label, abi_filter)
        input_metas.append(meta)
        all_records.extend(recs)

    findings, safe_pick_firsts, abi_matrix = _analyze_records(all_records, extra_allow)
    rule_counts = {"SC101": 0, "SC102": 0, "SC201": 0, "SC202": 0, "SC203": 0}
    blocking_count = 0
    for f in findings:
        if f["rule"] in rule_counts:
            rule_counts[f["rule"]] += 1
        if f["blocking"]:
            blocking_count += 1

    exit_code = 1 if blocking_count > 0 else 0
    status = "clash" if exit_code == 1 else "clean"
    sources = sorted({r["source"] for r in all_records})

    report: dict[str, Any] = {
        "schema_version": SCHEMA_VERSION,
        "tool": TOOL_NAME,
        "status": status,
        "exit_code": exit_code,
        "summary": {
            "input_count": len(input_metas),
            "source_count": len(sources),
            "abis": sorted(abi_matrix),
            "library_entry_count": len(all_records),
            "finding_count": len(findings),
            "blocking_finding_count": blocking_count,
            "safe_pick_first_count": len(safe_pick_firsts),
            "rule_counts": rule_counts,
        },
        "inputs": input_metas,
        "findings": findings,
        "safe_pick_firsts": safe_pick_firsts,
        "abi_matrix": abi_matrix,
        "boundaries": _boundaries(),
    }
    report["summary_markdown"] = _render_markdown(report)
    return exit_code, report


def _validate_out_path(out_path: Path, input_dirs: list[Path]) -> tuple[Path, bool]:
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
    for idir in input_dirs:
        if _within(abs_out, idir.absolute()):
            raise UnableError("--out target must resolve outside read-only input directories.")
    is_file = abs_out.suffix.lower() in (".json", ".md", ".txt")
    return abs_out, is_file


def _write_out_create_only(
    abs_out: Path, is_file: bool, report: dict[str, Any], output_format: str
) -> None:
    json_text = json.dumps(report, indent=2, ensure_ascii=False) + "\n"
    md_text = report["summary_markdown"]
    txt_text = _render_text(report)
    try:
        if is_file:
            suffix = abs_out.suffix.lower()
            if suffix == ".md" or output_format == "markdown":
                content = md_text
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
    except FileExistsError as exc:
        raise UnableError(
            f"--out target already exists (create-only): {redact_host_paths(str(abs_out))}"
        ) from exc
    except OSError as exc:
        raise UnableError(
            f"Could not write --out target: {redact_host_paths(str(abs_out))}"
        ) from exc


def build_parser() -> argparse.ArgumentParser:
    parser = _SafeArgumentParser(
        prog="so_clash.py",
        description=(
            "Detect duplicate .so ABI drift, safe pickFirsts, C++ STL runtime mixing "
            "risk, missing DT_NEEDED libraries, and cross-library strong symbol collisions "
            "across Android .aar/.apk/.aab archives or native library directories."
        ),
    )
    parser.add_argument(
        "inputs",
        nargs="*",
        type=Path,
        help="One or more .aar, .apk, .aab archives or directories containing lib/<abi>/*.so or jni/<abi>/*.so.",
    )
    parser.add_argument(
        "--abi",
        action="append",
        default=[],
        help="Optional ABI filter (arm64-v8a, x86_64, armeabi-v7a, x86). Repeatable.",
    )
    parser.add_argument(
        "--allow-needed",
        action="append",
        default=[],
        help="Optional extra DT_NEEDED library basename allowed without bundling. Repeatable.",
    )
    parser.add_argument(
        "--format",
        choices=("json", "markdown", "text"),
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
        input_dirs = [p for p in args.inputs if p.exists() and p.is_dir()]
        validated_out = (
            _validate_out_path(args.out, input_dirs) if args.out is not None else None
        )
        exit_code, report = run_analysis(
            args.inputs,
            abis=args.abi or None,
            allow_needed=args.allow_needed or None,
        )
        if validated_out is not None:
            abs_out, is_file = validated_out
            _write_out_create_only(abs_out, is_file, report, output_format)
        if output_format == "markdown":
            sys.stdout.write(report["summary_markdown"])
        elif output_format == "text":
            sys.stdout.write(_render_text(report))
        else:
            sys.stdout.write(json.dumps(report, indent=2, ensure_ascii=False) + "\n")
        return exit_code
    except UnableError as exc:
        err_report = _unable_report(str(exc))
        if output_format == "markdown":
            sys.stdout.write(err_report["summary_markdown"])
        elif output_format == "text":
            sys.stdout.write(_render_text(err_report))
        else:
            sys.stdout.write(json.dumps(err_report, indent=2, ensure_ascii=False) + "\n")
        sys.stderr.write(f"so-clash unable: {err_report['error']}\n")
        return 2


if __name__ == "__main__":
    sys.exit(main())
