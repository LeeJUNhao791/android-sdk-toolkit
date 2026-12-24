#!/usr/bin/env python3
"""Deterministic pure-Python builder for synthetic KMP projects, ELF64 .so,
protobuf-encoded BundleConfig.pb, and .aab/.aar fixtures for `kmp-16k`.

Zero third-party dependencies and zero committed binaries. Generates:
  - Real Protobuf binary wire-format `BundleConfig.pb` payloads
  - Real little-endian ELF64 `ET_DYN` shared objects with custom `PT_LOAD` `p_align`
  - Real `.aab` archives with either `ZIP_DEFLATED`, unaligned `ZIP_STORED`, or
    16 KB-aligned `ZIP_STORED` (using Android's `0xD935` ZIP alignment extra field)
  - Synthetic AGP 9.0 + KMP repositories (before/failing and after/passing)
"""

from __future__ import annotations

import argparse
import io
from pathlib import Path
import struct
from typing import Sequence
from zipfile import ZIP_DEFLATED, ZIP_STORED, ZipFile, ZipInfo


PAGE_SIZE = 16 * 1024
ELF64_HEADER = struct.Struct("<16sHHIQQQIHHHHHH")
ELF64_PHDR = struct.Struct("<IIQQQQQQ")
ELF64_MACHINES = {"arm64-v8a": 183, "x86_64": 62}


# ---------------------------------------------------------------------------
# Pure-Stdlib Protobuf Binary Wire-Format Encoder (android.bundle.BundleConfig)
# ---------------------------------------------------------------------------

def encode_varint(value: int) -> bytes:
    if value < 0:
        value &= (1 << 64) - 1
    out = bytearray()
    while True:
        chunk = value & 0x7F
        value >>= 7
        if value:
            out.append(chunk | 0x80)
        else:
            out.append(chunk)
            break
    return bytes(out)


def encode_tag(field_number: int, wire_type: int) -> bytes:
    return encode_varint((field_number << 3) | wire_type)


def encode_varint_field(field_number: int, value: int) -> bytes:
    return encode_tag(field_number, 0) + encode_varint(value)


def encode_bytes_field(field_number: int, payload: bytes) -> bytes:
    return encode_tag(field_number, 2) + encode_varint(len(payload)) + payload


def encode_string_field(field_number: int, text: str) -> bytes:
    return encode_bytes_field(field_number, text.encode("utf-8"))


def encode_bundle_config_pb(
    *,
    bundletool_version: str | None = "1.18.0",
    uncompress_native_enabled: bool | None = True,
    page_alignment: int | None = 2,  # 0=UNSPECIFIED, 1=4K, 2=16K, 3=64K
    include_uncompress_submessage: bool = True,
    uncompressed_globs: Sequence[str] = (),
    bundle_type: int | None = None,
    extra_raw_bytes: bytes = b"",
) -> bytes:
    """Encode an android.bundle.BundleConfig binary protobuf payload."""
    root = bytearray()

    if bundletool_version is not None:
        bt_msg = encode_string_field(2, bundletool_version)
        root.extend(encode_bytes_field(1, bt_msg))

    if include_uncompress_submessage:
        unl_msg = bytearray()
        if uncompress_native_enabled is not None:
            unl_msg.extend(encode_varint_field(1, 1 if uncompress_native_enabled else 0))
        if page_alignment is not None:
            unl_msg.extend(encode_varint_field(2, page_alignment))
        opt_msg = encode_bytes_field(2, bytes(unl_msg))
        root.extend(encode_bytes_field(2, opt_msg))

    if uncompressed_globs:
        comp_msg = bytearray()
        for glob in uncompressed_globs:
            comp_msg.extend(encode_string_field(1, glob))
        root.extend(encode_bytes_field(3, bytes(comp_msg)))

    if bundle_type is not None:
        root.extend(encode_varint_field(8, bundle_type))

    if extra_raw_bytes:
        root.extend(extra_raw_bytes)

    return bytes(root)


# ---------------------------------------------------------------------------
# Pure-Stdlib Little-Endian ELF64 Shared Object Builder
# ---------------------------------------------------------------------------

def build_elf64_so(
    *,
    abi: str = "arm64-v8a",
    p_align: int = PAGE_SIZE,
    p_offset: int = 0,
    p_vaddr: int = 0,
    payload_tag: bytes = b"synthetic-kmp-16k",
) -> bytes:
    """Build a minimal valid little-endian ELF64 ET_DYN shared object."""
    machine = ELF64_MACHINES[abi]
    phoff = ELF64_HEADER.size
    header_total = phoff + ELF64_PHDR.size
    body = payload_tag + b"\x00" * 16
    total_size = max(header_total + len(body), p_offset + 16)
    buf = bytearray(total_size)

    ident = b"\x7fELF\x02\x01\x01" + b"\x00" * 9
    buf[0 : ELF64_HEADER.size] = ELF64_HEADER.pack(
        ident,
        3,  # ET_DYN
        machine,
        1,  # EV_CURRENT
        0,
        phoff,
        0,
        0,
        ELF64_HEADER.size,
        ELF64_PHDR.size,
        1,  # e_phnum
        0,
        0,
        0,
    )
    seg_filesz = total_size - p_offset
    buf[phoff : phoff + ELF64_PHDR.size] = ELF64_PHDR.pack(
        1,  # PT_LOAD
        5,  # PF_R | PF_X
        p_offset,
        p_vaddr,
        p_vaddr,
        seg_filesz,
        seg_filesz,
        p_align,
    )
    buf[header_total : header_total + len(body)] = body
    return bytes(buf)


# ---------------------------------------------------------------------------
# .aab & .aar Builders (with Optional Exact 16 KB ZIP_STORED Alignment)
# ---------------------------------------------------------------------------

def _make_16k_alignment_extra(current_offset: int, entry_name_len: int) -> bytes:
    """Build Android 0xD935 ZIP extra field padding so data starts on a 16 KB boundary."""
    base_data_off = current_offset + 30 + entry_name_len
    rem = base_data_off % PAGE_SIZE
    if rem == 0:
        return b""
    pad = PAGE_SIZE - rem
    if pad < 4:
        pad += PAGE_SIZE
    # Android APK/AAB ZIP alignment extra field ID = 0xD935
    return struct.pack("<HH", 0xD935, pad - 4) + b"\x00" * (pad - 4)


def write_aab(
    path: Path,
    *,
    bundle_config_bytes: bytes,
    so_entries: Sequence[tuple[str, bytes, int, bool]] = (),
    extra_entries: dict[str, bytes] | None = None,
) -> Path:
    """Write a synthetic .aab archive.

    so_entries items are (entry_name, so_bytes, compress_type, align_16k).
    """
    path.parent.mkdir(parents=True, exist_ok=True)
    bio = io.BytesIO()
    with ZipFile(bio, "w", compression=ZIP_DEFLATED) as zf:
        zf.writestr("BundleConfig.pb", bundle_config_bytes)
        zf.writestr("base/manifest/AndroidManifest.xml", b"<manifest package='com.synthetic.kmp'/>")
        for name, data in (extra_entries or {}).items():
            zf.writestr(name, data)
        for entry_name, so_bytes, compress_type, align_16k in so_entries:
            zinfo = ZipInfo(entry_name)
            zinfo.compress_type = compress_type
            if compress_type == ZIP_STORED and align_16k:
                cur_off = bio.tell()
                zinfo.extra = _make_16k_alignment_extra(cur_off, len(entry_name.encode("utf-8")))
            elif compress_type == ZIP_STORED and not align_16k:
                # Guarantee non-16K offset when specifically requesting unaligned ZIP_STORED
                cur_off = bio.tell()
                if (cur_off + 30 + len(entry_name.encode("utf-8"))) % PAGE_SIZE == 0:
                    zinfo.extra = struct.pack("<HH", 0xD935, 4) + b"\x00" * 4
            zf.writestr(zinfo, so_bytes)
    path.write_bytes(bio.getvalue())
    return path


def write_aar(path: Path, entries: dict[str, bytes], package: str = "com.synthetic.kmp.aar") -> Path:
    path.parent.mkdir(parents=True, exist_ok=True)
    with ZipFile(path, "w", compression=ZIP_DEFLATED) as zf:
        zf.writestr("AndroidManifest.xml", f'<manifest package="{package}"/>')
        for name, data in entries.items():
            zf.writestr(name, data)
    return path


# ---------------------------------------------------------------------------
# Synthetic Before/After KMP + AGP 9.0 + .aab Demo Workspace
# ---------------------------------------------------------------------------

def _write_text(path: Path, content: str) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(content, encoding="utf-8", newline="\n")


def generate_demo_workspace(out_dir: Path) -> dict[str, Path]:
    """Create both failing ('before') and fixed ('after') synthetic KMP repos + AABs."""
    # 1. BEFORE: triggers KM101, KM102, KM103, KM201, KM202, KM301, KM302, KM303
    before_proj = out_dir / "kmp-app-before"
    _write_text(
        before_proj / "settings.gradle.kts",
        'rootProject.name = "kmp-demo"\ninclude(":shared")\n',
    )
    _write_text(
        before_proj / "gradle" / "libs.versions.toml",
        """[versions]
agp = "9.0.0"
kotlin = "2.0.21"
ndk = "26.3.11579264"

[plugins]
android-application = { id = "com.android.application", version.ref = "agp" }
kotlin-multiplatform = { id = "org.jetbrains.kotlin.multiplatform", version.ref = "kotlin" }
""",
    )
    _write_text(
        before_proj / "build.gradle.kts",
        """plugins {
    alias(libs.plugins.android.application) apply false
    alias(libs.plugins.kotlin.multiplatform) apply false
}
""",
    )
    _write_text(
        before_proj / "gradle.properties",
        """org.gradle.jvmargs=-Xmx2048m
android.useAndroidX=true
android.enableLegacyVariantApi=true
signingPassword=synthetic-demo-secret-value
""",
    )
    _write_text(
        before_proj / "shared" / "build.gradle.kts",
        """plugins {
    alias(libs.plugins.kotlin.multiplatform)
    alias(libs.plugins.android.application)
}

kotlin {
    androidTarget()
    androidNativeArm64 {
        binaries {
            sharedLib {
                baseName = "kmpcrypto"
            }
        }
    }
}

android {
    namespace = "com.synthetic.kmpdemo"
    compileSdk = 36
    ndkVersion = "26.3.11579264"
    packaging {
        jniLibs {
            useLegacyPackaging = true
        }
    }
}
""",
    )
    _write_text(
        before_proj / "shared" / "src" / "nativeInterop" / "cinterop" / "crypto.def",
        """headers = crypto.h
package = com.synthetic.kmp.crypto
linkerOpts.android_arm64 = -lc -lm
""",
    )

    so_4k = build_elf64_so(abi="arm64-v8a", p_align=4096, payload_tag=b"kmpcrypto-4k")
    pb_bad = encode_bundle_config_pb(
        bundletool_version="1.17.2",
        uncompress_native_enabled=False,
        page_alignment=1,  # PAGE_ALIGNMENT_4K
    )
    before_aab = write_aab(
        out_dir / "kmp-app-before.aab",
        bundle_config_bytes=pb_bad,
        so_entries=[("base/lib/arm64-v8a/libkmpcrypto.so", so_4k, ZIP_DEFLATED, False)],
    )

    # 2. AFTER: clean AGP 9.0 + KMP library split + 16 KB linker/ELF + BundleConfig.pb PAGE_ALIGNMENT_16K
    after_proj = out_dir / "kmp-app-after"
    _write_text(
        after_proj / "settings.gradle.kts",
        'rootProject.name = "kmp-demo"\ninclude(":shared", ":androidApp")\n',
    )
    _write_text(
        after_proj / "gradle" / "libs.versions.toml",
        """[versions]
agp = "9.0.0"
kotlin = "2.1.20"
ndk = "28.2.13676358"

[plugins]
android-application = { id = "com.android.application", version.ref = "agp" }
android-kmp-library = { id = "com.android.kotlin.multiplatform.library", version.ref = "agp" }
kotlin-multiplatform = { id = "org.jetbrains.kotlin.multiplatform", version.ref = "kotlin" }
""",
    )
    _write_text(
        after_proj / "build.gradle.kts",
        """plugins {
    alias(libs.plugins.android.application) apply false
    alias(libs.plugins.android.kmp.library) apply false
    alias(libs.plugins.kotlin.multiplatform) apply false
}
""",
    )
    _write_text(
        after_proj / "gradle.properties",
        """org.gradle.jvmargs=-Xmx2048m
android.useAndroidX=true
""",
    )
    _write_text(
        after_proj / "shared" / "build.gradle.kts",
        """plugins {
    alias(libs.plugins.kotlin.multiplatform)
    alias(libs.plugins.android.kmp.library)
}

kotlin {
    androidLibrary {
        namespace = "com.synthetic.kmpdemo.shared"
        compileSdk = 36
    }
    androidNativeArm64 {
        binaries {
            sharedLib {
                baseName = "kmpcrypto"
                linkerOpts("-Wl,-z,max-page-size=16384")
            }
        }
    }
}
""",
    )
    _write_text(
        after_proj / "shared" / "src" / "nativeInterop" / "cinterop" / "crypto.def",
        """headers = crypto.h
package = com.synthetic.kmp.crypto
linkerOpts.android_arm64 = -lc -lm -Wl,-z,max-page-size=16384
""",
    )
    _write_text(
        after_proj / "androidApp" / "build.gradle.kts",
        """plugins {
    alias(libs.plugins.android.application)
}

android {
    namespace = "com.synthetic.kmpdemo"
    compileSdk = 36
    ndkVersion = "28.2.13676358"
    packaging {
        jniLibs {
            useLegacyPackaging = false
        }
    }
}
""",
    )

    so_16k = build_elf64_so(abi="arm64-v8a", p_align=16384, payload_tag=b"kmpcrypto-16k")
    pb_good = encode_bundle_config_pb(
        bundletool_version="1.18.0",
        uncompress_native_enabled=True,
        page_alignment=2,  # PAGE_ALIGNMENT_16K
    )
    after_aab = write_aab(
        out_dir / "kmp-app-after.aab",
        bundle_config_bytes=pb_good,
        so_entries=[("base/lib/arm64-v8a/libkmpcrypto.so", so_16k, ZIP_STORED, True)],
    )

    return {
        "before_project": before_proj,
        "before_aab": before_aab,
        "after_project": after_proj,
        "after_aab": after_aab,
    }


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        description="Generate synthetic KMP + AGP 9.0 + BundleConfig.pb .aab fixtures for kmp-16k."
    )
    parser.add_argument("out_dir", type=Path, help="Output directory for synthetic fixtures.")
    args = parser.parse_args(argv)
    paths = generate_demo_workspace(args.out_dir)
    for key, p in paths.items():
        if p.is_file():
            print(f"{key}: {p} ({p.stat().st_size} bytes)")
        else:
            print(f"{key}: {p} (dir)")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
