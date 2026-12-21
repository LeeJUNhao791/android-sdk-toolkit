#!/usr/bin/env python3
"""Deterministic pure-Python builder for tiny synthetic ELF32/ELF64 .so and .aar fixtures.

Zero third-party dependencies and zero commercial binaries. Generates valid
little-endian ET_DYN shared objects with real PT_LOAD, PT_DYNAMIC, .dynstr,
.dynsym, and SysV .hash (or stripped PT_DYNAMIC-only) tables for `so-clash`
tests and offline demos.
"""

from __future__ import annotations

import argparse
from pathlib import Path
import struct
from typing import Sequence
from zipfile import ZIP_DEFLATED, ZipFile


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

PT_LOAD = 1
PT_DYNAMIC = 2
SHT_NULL = 0
SHT_STRTAB = 3
SHT_HASH = 5
SHT_DYNAMIC = 6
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

STB_LOCAL = 0
STB_GLOBAL = 1
STB_WEAK = 2
STT_NOTYPE = 0
STT_OBJECT = 1
STT_FUNC = 2
STV_DEFAULT = 0
STV_HIDDEN = 2

ABI_SPECS = {
    "arm64-v8a": (64, 183),
    "x86_64": (64, 62),
    "armeabi-v7a": (32, 40),
    "x86": (32, 3),
}


def _elf_hash(name: bytes) -> int:
    h = 0
    for b in name:
        h = (h << 4) + b
        g = h & 0xF0000000
        if g:
            h ^= g >> 24
        h &= ~g & 0xFFFFFFFF
    return h


def _gnu_hash(name: bytes) -> int:
    h = 5381
    for b in name:
        h = ((h << 5) + h + b) & 0xFFFFFFFF
    return h


def _build_sysv_hash(sym_names: Sequence[str]) -> bytes:
    nbucket = max(1, len(sym_names))
    nchain = len(sym_names)
    buckets = [0] * nbucket
    chains = [0] * nchain
    for idx, name in enumerate(sym_names):
        if idx == 0 or not name:
            continue
        b = _elf_hash(name.encode("utf-8")) % nbucket
        if buckets[b] == 0:
            buckets[b] = idx
        else:
            cur = buckets[b]
            while chains[cur] != 0:
                cur = chains[cur]
            chains[cur] = idx
    return struct.pack(f"<II{nbucket}I{nchain}I", nbucket, nchain, *buckets, *chains)


def _build_gnu_hash(sym_names: Sequence[str], elf_class: int) -> bytes:
    # Put all non-null symbols into hashed region starting at symoffset=1
    symoffset = 1
    nbuckets = 1
    bloom_size = 1
    bloom_shift = 5
    bloom = struct.pack("<Q" if elf_class == 64 else "<I", 0)
    hashed = sym_names[1:]
    if not hashed:
        buckets = struct.pack("<I", 0)
        return struct.pack("<IIII", nbuckets, symoffset, bloom_size, bloom_shift) + bloom + buckets
    buckets = struct.pack("<I", symoffset)
    chains = bytearray()
    for i, name in enumerate(hashed):
        h = _gnu_hash(name.encode("utf-8")) & ~1
        if i == len(hashed) - 1:
            h |= 1
        chains.extend(struct.pack("<I", h))
    return (
        struct.pack("<IIII", nbuckets, symoffset, bloom_size, bloom_shift)
        + bloom
        + buckets
        + bytes(chains)
    )


def _align_up(val: int, align: int) -> int:
    return (val + align - 1) & ~(align - 1)


def build_elf_so(
    *,
    abi: str = "arm64-v8a",
    soname: str | None = None,
    dt_needed: Sequence[str] = (),
    defined_symbols: Sequence[tuple[str, int, int, int]] | None = None,
    undefined_symbols: Sequence[str] = (),
    exported_funcs: Sequence[str] = (),
    payload_tag: bytes = b"",
    alignment: int = 16384,
    include_sections: bool = True,
    use_gnu_hash_only: bool = False,
) -> bytes:
    """Build a valid synthetic little-endian ELF32/ELF64 shared object.

    defined_symbols entries are (name, bind, sym_type, visibility).
    exported_funcs is a shorthand for global default STT_FUNC symbols.
    """
    bits, machine = ABI_SPECS[abi]
    is64 = bits == 64
    ehdr_s = ELF64_EHDR if is64 else ELF32_EHDR
    phdr_s = ELF64_PHDR if is64 else ELF32_PHDR
    shdr_s = ELF64_SHDR if is64 else ELF32_SHDR
    dyn_s = ELF64_DYN if is64 else ELF32_DYN
    sym_s = ELF64_SYM if is64 else ELF32_SYM

    # Build .dynstr
    str_blob = bytearray(b"\x00")
    str_offsets: dict[str, int] = {}

    def intern(text: str) -> int:
        if text not in str_offsets:
            str_offsets[text] = len(str_blob)
            str_blob.extend(text.encode("utf-8") + b"\x00")
        return str_offsets[text]

    needed_offs = [intern(lib) for lib in dt_needed]
    soname_off = intern(soname) if soname else None

    # Build .dynsym (index 0 is STN_UNDEF)
    syms: list[tuple[str, int, int, int, int]] = [("", 0, 0, 0, 0)]
    for name, bind, sym_type, vis in (defined_symbols or ()):
        syms.append((name, bind, sym_type, vis, 1))
    for name in exported_funcs:
        syms.append((name, STB_GLOBAL, STT_FUNC, STV_DEFAULT, 1))
    for name in undefined_symbols:
        syms.append((name, STB_GLOBAL, STT_FUNC, STV_DEFAULT, 0))

    sym_blob = bytearray()
    sym_names: list[str] = []
    for name, bind, sym_type, vis, shndx in syms:
        name_off = intern(name) if name else 0
        sym_names.append(name)
        st_info = ((bind & 0xF) << 4) | (sym_type & 0xF)
        if is64:
            sym_blob.extend(sym_s.pack(name_off, st_info, vis, shndx, 0x1000 if shndx else 0, 16 if shndx else 0))
        else:
            sym_blob.extend(sym_s.pack(name_off, 0x1000 if shndx else 0, 16 if shndx else 0, st_info, vis, shndx))

    # Build hash table
    if use_gnu_hash_only:
        hash_bytes = _build_gnu_hash(sym_names, 64 if is64 else 32)
        hash_tag = DT_GNU_HASH
    else:
        hash_bytes = _build_sysv_hash(sym_names)
        hash_tag = DT_HASH

    dynstr_bytes = bytes(str_blob)
    dynsym_bytes = bytes(sym_blob)

    # Number of dynamic entries: needed + optional soname + strtab + strsz + symtab + syment + hash + null
    num_dyn = len(needed_offs) + (1 if soname_off is not None else 0) + 6
    dyn_size = num_dyn * dyn_s.size

    # Layout: EHDR | 2*PHDR | .dynstr | (align 8) .dynsym | (align 8) hash | (align 8) .dynamic | payload | [shstrtab | shdrs]
    phnum = 2
    phoff = ehdr_s.size
    cur = phoff + phnum * phdr_s.size

    dynstr_off = cur
    cur += len(dynstr_bytes)

    cur = _align_up(cur, 8)
    dynsym_off = cur
    cur += len(dynsym_bytes)

    cur = _align_up(cur, 8)
    hash_off = cur
    cur += len(hash_bytes)

    cur = _align_up(cur, 8)
    dyn_off = cur
    cur += dyn_size

    payload_off = cur
    cur += len(payload_tag)

    dyn_entries: list[tuple[int, int]] = [(DT_NEEDED, off) for off in needed_offs]
    if soname_off is not None:
        dyn_entries.append((DT_SONAME, soname_off))
    dyn_entries.extend([
        (DT_STRTAB, dynstr_off),
        (DT_STRSZ, len(dynstr_bytes)),
        (DT_SYMTAB, dynsym_off),
        (DT_SYMENT, sym_s.size),
        (hash_tag, hash_off),
        (DT_NULL, 0),
    ])
    dyn_bytes = b"".join(dyn_s.pack(t, v) for t, v in dyn_entries)
    assert len(dyn_bytes) == dyn_size

    shstrtab_bytes = b""
    shdrs_bytes = b""
    shoff = 0
    shnum = 0
    shstrndx = 0
    if include_sections:
        shstr_blob = bytearray(b"\x00")
        sh_names: dict[str, int] = {}
        for sname in (".dynstr", ".dynsym", ".hash", ".dynamic", ".shstrtab"):
            sh_names[sname] = len(shstr_blob)
            shstr_blob.extend(sname.encode("ascii") + b"\x00")
        shstrtab_bytes = bytes(shstr_blob)
        shstrtab_off = cur
        cur += len(shstrtab_bytes)
        cur = _align_up(cur, 8)
        shoff = cur
        shnum = 6  # NULL, .dynstr, .dynsym, .hash, .dynamic, .shstrtab
        shstrndx = 5

        def pack_sh(name_i: int, stype: int, flags: int, addr: int, off: int, sz: int, link: int, info: int, align: int, esz: int) -> bytes:
            return shdr_s.pack(name_i, stype, flags, addr, off, sz, link, info, align, esz)

        shdrs_bytes = b"".join([
            pack_sh(0, SHT_NULL, 0, 0, 0, 0, 0, 0, 0, 0),
            pack_sh(sh_names[".dynstr"], SHT_STRTAB, 2, dynstr_off, dynstr_off, len(dynstr_bytes), 0, 0, 1, 0),
            pack_sh(sh_names[".dynsym"], SHT_DYNSYM, 2, dynsym_off, dynsym_off, len(dynsym_bytes), 1, 1, 8, sym_s.size),
            pack_sh(sh_names[".hash"], SHT_HASH, 2, hash_off, hash_off, len(hash_bytes), 2, 0, 4, 4),
            pack_sh(sh_names[".dynamic"], SHT_DYNAMIC, 3, dyn_off, dyn_off, dyn_size, 1, 0, 8, dyn_s.size),
            pack_sh(sh_names[".shstrtab"], SHT_STRTAB, 0, 0, shstrtab_off, len(shstrtab_bytes), 0, 0, 1, 0),
        ])
        cur += len(shdrs_bytes)

    total_size = cur
    buf = bytearray(total_size)

    ei_class = 2 if is64 else 1
    ident = bytes([0x7F, ord("E"), ord("L"), ord("F"), ei_class, 1, 1]) + b"\x00" * 9
    ehdr_bytes = ehdr_s.pack(
        ident, 3, machine, 1, 0, phoff, shoff, 0, ehdr_s.size, phdr_s.size, phnum,
        shdr_s.size if include_sections else 0, shnum, shstrndx,
    )
    buf[0 : len(ehdr_bytes)] = ehdr_bytes

    if is64:
        ph_load = phdr_s.pack(PT_LOAD, 5, 0, 0, 0, total_size, total_size, alignment)
        ph_dyn = phdr_s.pack(PT_DYNAMIC, 6, dyn_off, dyn_off, dyn_off, dyn_size, dyn_size, 8)
    else:
        ph_load = phdr_s.pack(PT_LOAD, 0, 0, 0, total_size, total_size, 5, alignment)
        ph_dyn = phdr_s.pack(PT_DYNAMIC, dyn_off, dyn_off, dyn_off, dyn_size, dyn_size, 6, 8)
    buf[phoff : phoff + phdr_s.size] = ph_load
    buf[phoff + phdr_s.size : phoff + 2 * phdr_s.size] = ph_dyn

    buf[dynstr_off : dynstr_off + len(dynstr_bytes)] = dynstr_bytes
    buf[dynsym_off : dynsym_off + len(dynsym_bytes)] = dynsym_bytes
    buf[hash_off : hash_off + len(hash_bytes)] = hash_bytes
    buf[dyn_off : dyn_off + dyn_size] = dyn_bytes
    if payload_tag:
        buf[payload_off : payload_off + len(payload_tag)] = payload_tag
    if include_sections:
        buf[shstrtab_off : shstrtab_off + len(shstrtab_bytes)] = shstrtab_bytes
        buf[shoff : shoff + len(shdrs_bytes)] = shdrs_bytes
    return bytes(buf)


def write_aar(path: Path, entries: dict[str, bytes], package: str = "com.synthetic.soclash") -> Path:
    path.parent.mkdir(parents=True, exist_ok=True)
    with ZipFile(path, "w", compression=ZIP_DEFLATED) as zf:
        zf.writestr("AndroidManifest.xml", f'<manifest package="{package}"/>')
        for name, data in entries.items():
            zf.writestr(name, data)
    return path


def generate_demo_aars(out_dir: Path) -> dict[str, Path]:
    """Generate clashing and fixed synthetic AAR pairs (< 5 KB total)."""
    # Clashing pair:
    #   - SC101: mismatched libc++_shared.so (different hashes & exported symbols)
    #   - SC202: libsdk_a.so declares DT_NEEDED libhelper.so (missing)
    libcxx_a = build_elf_so(
        abi="arm64-v8a",
        soname="libc++_shared.so",
        dt_needed=["libc.so", "libm.so", "libdl.so"],
        exported_funcs=["_ZNSt6__ndk14coutE", "_ZNSt6__ndk112basic_stringIcED1Ev"],
        payload_tag=b"ndk-r25",
    )
    libcxx_b = build_elf_so(
        abi="arm64-v8a",
        soname="libc++_shared.so",
        dt_needed=["libc.so", "libm.so", "libdl.so"],
        exported_funcs=["_ZNSt6__ndk14coutE", "_ZNSt6__ndk112basic_stringIcED1Ev", "_ZNSt6__ndk19to_stringEi"],
        payload_tag=b"ndk-r27",
    )
    sdk_a = build_elf_so(
        abi="arm64-v8a",
        soname="libsdk_a.so",
        dt_needed=["libc.so", "libc++_shared.so", "libhelper.so"],
        exported_funcs=["JNI_OnLoad", "sdk_a_init"],
        payload_tag=b"sdk-a",
    )
    sdk_b = build_elf_so(
        abi="arm64-v8a",
        soname="libsdk_b.so",
        dt_needed=["libc.so", "libc++_shared.so"],
        exported_funcs=["JNI_OnLoad", "sdk_b_init"],
        payload_tag=b"sdk-b",
    )

    clash_a = write_aar(
        out_dir / "so-clash-sdk-a.aar",
        {
            "jni/arm64-v8a/libc++_shared.so": libcxx_a,
            "jni/arm64-v8a/libsdk_a.so": sdk_a,
        },
        package="com.synthetic.sdka",
    )
    clash_b = write_aar(
        out_dir / "so-clash-sdk-b.aar",
        {
            "jni/arm64-v8a/libc++_shared.so": libcxx_b,
            "jni/arm64-v8a/libsdk_b.so": sdk_b,
        },
        package="com.synthetic.sdkb",
    )

    # Fixed pair: aligned libc++_shared.so (SC102 safe pickFirsts) + libhelper.so bundled
    helper_so = build_elf_so(
        abi="arm64-v8a",
        soname="libhelper.so",
        dt_needed=["libc.so"],
        exported_funcs=["helper_version"],
        payload_tag=b"helper-1.0",
    )
    fixed_a = write_aar(
        out_dir / "so-clash-sdk-a-fixed.aar",
        {
            "jni/arm64-v8a/libc++_shared.so": libcxx_b,
            "jni/arm64-v8a/libsdk_a.so": sdk_a,
            "jni/arm64-v8a/libhelper.so": helper_so,
        },
        package="com.synthetic.sdka",
    )
    fixed_b = write_aar(
        out_dir / "so-clash-sdk-b-fixed.aar",
        {
            "jni/arm64-v8a/libc++_shared.so": libcxx_b,
            "jni/arm64-v8a/libsdk_b.so": sdk_b,
        },
        package="com.synthetic.sdkb",
    )

    return {
        "clash_a": clash_a,
        "clash_b": clash_b,
        "fixed_a": fixed_a,
        "fixed_b": fixed_b,
    }


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Generate tiny synthetic ELF/AAR fixtures for so-clash.")
    parser.add_argument("out_dir", type=Path, help="Output directory for synthetic .aar files.")
    args = parser.parse_args(argv)
    paths = generate_demo_aars(args.out_dir)
    for key, p in paths.items():
        print(f"{key}: {p} ({p.stat().st_size} bytes)")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
