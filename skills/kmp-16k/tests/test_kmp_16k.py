import importlib.util
import json
from pathlib import Path
import re
import subprocess
import sys
import tempfile
import unittest
from unittest import mock
import warnings
from zipfile import ZIP_DEFLATED, ZIP_STORED, ZipFile, ZipInfo


SKILL_DIR = Path(__file__).resolve().parents[1]
SCRIPT = SKILL_DIR / "scripts" / "kmp_16k.py"
BUILDER = SKILL_DIR / "examples" / "build_fixtures.py"


def _load_module(name: str, path: Path):
    spec = importlib.util.spec_from_file_location(name, path)
    assert spec is not None and spec.loader is not None
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


FX = _load_module("kmp_16k_fixtures", BUILDER)
MOD = _load_module("kmp_16k_mod", SCRIPT)


def _run_cli(*args: str) -> subprocess.CompletedProcess[str]:
    return subprocess.run(
        [sys.executable, "-I", "-B", str(SCRIPT), *args],
        capture_output=True,
        text=True,
        encoding="utf-8",
        check=False,
    )


def _write(path: Path, text: str) -> Path:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(text, encoding="utf-8", newline="\n")
    return path


class Kmp16kTests(unittest.TestCase):
    def setUp(self):
        self._tmp = tempfile.TemporaryDirectory(prefix="kmp_16k_test_")
        self.addCleanup(self._tmp.cleanup)
        self.root = Path(self._tmp.name)

    # ------------------------------------------------------------------
    # End-to-End Demo Workspace (Before=exit 1 all rules, After=exit 0)
    # ------------------------------------------------------------------
    def test_demo_workspace_before_blocks_all_rules_and_after_passes(self):
        paths = FX.generate_demo_workspace(self.root / "demo")

        proc_bad = _run_cli(str(paths["before_project"]), "--aab", str(paths["before_aab"]))
        self.assertEqual(proc_bad.returncode, 1, proc_bad.stderr)
        bad = json.loads(proc_bad.stdout)
        self.assertEqual(bad["schema_version"], 1)
        self.assertEqual(bad["tool"], "kmp-16k")
        self.assertEqual(bad["status"], "blocked")
        self.assertEqual(bad["exit_code"], 1)
        rc = bad["summary"]["rule_counts"]
        for rule in ("KM101", "KM102", "KM103", "KM201", "KM202", "KM301", "KM302", "KM303"):
            self.assertGreaterEqual(rc[rule], 1, f"Expected {rule} in BEFORE fixture, got {rc}")
        self.assertNotIn("synthetic-demo-secret-value", proc_bad.stdout)

        out_dir = self.root / "after-report"
        proc_ok = _run_cli(
            str(paths["after_project"]),
            "--aab",
            str(paths["after_aab"]),
            "--out",
            str(out_dir),
        )
        self.assertEqual(proc_ok.returncode, 0, proc_ok.stderr)
        ok = json.loads(proc_ok.stdout)
        self.assertEqual(ok["status"], "clean")
        self.assertEqual(ok["exit_code"], 0)
        self.assertEqual(ok["summary"]["blocking_finding_count"], 0)
        self.assertEqual(ok["bundle_config"]["bundletool_version"], "1.18.0")
        self.assertTrue(ok["bundle_config"]["uncompress_native_libraries"]["enabled"])
        self.assertEqual(
            ok["bundle_config"]["uncompress_native_libraries"]["alignment"],
            "PAGE_ALIGNMENT_16K",
        )
        self.assertTrue((out_dir / "report.json").is_file())
        self.assertTrue((out_dir / "report.md").is_file())
        self.assertTrue((out_dir / "report.html").is_file())

    # ------------------------------------------------------------------
    # KM101: AGP 9.0 + KMP Plugin Co-Application
    # ------------------------------------------------------------------
    def test_km101_direct_and_alias_coapplication_and_apply_false_exclusion(self):
        proj = self.root / "km101_proj"
        _write(
            proj / "gradle" / "libs.versions.toml",
            """[versions]
agp = "9.0.0"
kotlin = "2.1.20"

[plugins]
android_library = { id = "com.android.library", version.ref = "agp" }
kotlin-multiplatform = { id = "org.jetbrains.kotlin.multiplatform", version.ref = "kotlin" }
""",
        )
        # Root build file with apply false must NOT trigger KM101
        _write(
            proj / "build.gradle.kts",
            """plugins {
    alias(libs.plugins.android.library) apply false
    alias(libs.plugins.kotlin.multiplatform).apply(false)
}
""",
        )
        # Module co-applying via alias MUST trigger KM101
        _write(
            proj / "shared" / "build.gradle.kts",
            """plugins {
    alias(libs.plugins.kotlin.multiplatform)
    alias(libs.plugins.android.library)
}
""",
        )
        # Module with kotlin("multiplatform") + id("com.android.application") MUST trigger KM101
        _write(
            proj / "legacyApp" / "build.gradle.kts",
            """plugins {
    kotlin("multiplatform")
    id("com.android.application")
}
""",
        )
        # Module with commented-out legacy plugin must NOT trigger KM101
        _write(
            proj / "cleanMod" / "build.gradle.kts",
            """plugins {
    // id("com.android.library")
    /* id("com.android.application") */
    id("org.jetbrains.kotlin.multiplatform")
    id("com.android.kotlin.multiplatform.library")
}
""",
        )
        proc = _run_cli(str(proj))
        self.assertEqual(proc.returncode, 1, proc.stderr)
        rep = json.loads(proc.stdout)
        self.assertEqual(rep["summary"]["rule_counts"]["KM101"], 2)
        locations = [f["location"] for f in rep["findings"] if f["rule"] == "KM101"]
        self.assertTrue(any(loc.startswith("shared/build.gradle.kts:") for loc in locations))
        self.assertTrue(any(loc.startswith("legacyApp/build.gradle.kts:") for loc in locations))
        self.assertFalse(any(loc.startswith("build.gradle.kts:") for loc in locations))
        self.assertFalse(any(loc.startswith("cleanMod/") for loc in locations))

    # ------------------------------------------------------------------
    # KM102: AGP 9.0 Escape-Hatch Debt
    # ------------------------------------------------------------------
    def test_km102_escape_hatch_detection_and_comment_handling(self):
        proj = self.root / "km102_proj"
        _write(
            proj / "gradle.properties",
            """# android.enableLegacyVariantApi=true
android.enableLegacyVariantApi=true
android.newDsl=false
""",
        )
        proc = _run_cli(str(proj))
        self.assertEqual(proc.returncode, 1)
        rep = json.loads(proc.stdout)
        self.assertEqual(rep["summary"]["rule_counts"]["KM102"], 2)
        props = [f["details"]["property"] for f in rep["findings"] if f["rule"] == "KM102"]
        self.assertEqual(props, ["android.enableLegacyVariantApi", "android.newDsl"])

        # Disabled / commented properties must pass cleanly
        clean_proj = self.root / "km102_clean"
        _write(
            clean_proj / "gradle.properties",
            """# android.enableLegacyVariantApi=true
android.enableLegacyVariantApi=false
android.newDsl=true
""",
        )
        proc_ok = _run_cli(str(clean_proj))
        self.assertEqual(proc_ok.returncode, 0, proc_ok.stderr)

    # ------------------------------------------------------------------
    # KM103: AGP 9.x / Kotlin / NDK Version Pairings
    # ------------------------------------------------------------------
    def test_km103_incompatible_version_pairings(self):
        proj = self.root / "km103_proj"
        _write(
            proj / "build.gradle",
            """buildscript {
    dependencies {
        classpath 'com.android.tools.build:gradle:9.0.1'
        classpath 'org.jetbrains.kotlin:kotlin-gradle-plugin:2.0.20'
    }
}
""",
        )
        _write(proj / "gradle.properties", "android.ndkVersion=26.2.11394342\n")
        proc = _run_cli(str(proj))
        self.assertEqual(proc.returncode, 1)
        rep = json.loads(proc.stdout)
        self.assertEqual(rep["summary"]["rule_counts"]["KM103"], 2)
        pairings = {f["details"]["pairing"] for f in rep["findings"] if f["rule"] == "KM103"}
        self.assertEqual(pairings, {"agp9_kotlin_lt_2_1", "agp9_ndk_lt_27"})

    # ------------------------------------------------------------------
    # KM201: cinterop .def, CMakeLists.txt, and Gradle native blocks
    # ------------------------------------------------------------------
    def test_km201_cinterop_cmake_and_ios_exclusion(self):
        proj = self.root / "km201_proj"
        _write(
            proj / "native" / "build.gradle.kts",
            """plugins {
    id("org.jetbrains.kotlin.multiplatform")
    id("com.android.kotlin.multiplatform.library")
}
""",
        )
        # Missing 16KB flag in android cinterop .def -> KM201 at exact linkerOpts line (line 3)
        _write(
            proj / "native" / "src" / "cinterop" / "android_bridge.def",
            """headers = bridge.h
package = com.example.bridge
linkerOpts.android_arm64 = -lz
""",
        )
        # iOS-only .def must NOT trigger KM201
        _write(
            proj / "native" / "src" / "cinterop" / "ios_only.def",
            """package = com.example.ios
linkerOpts.ios_arm64 = -framework Foundation
""",
        )
        # CMake with SHARED target and explicit 4KB override -> KM201
        _write(
            proj / "native" / "cpp" / "CMakeLists.txt",
            """cmake_minimum_required(VERSION 3.22.1)
add_library(demo SHARED demo.cpp)
target_link_options(demo PRIVATE -Wl,-z,max-page-size=4096)
""",
        )
        # Second CMake with SHARED target missing 16KB flag (NDK unpinned) -> KM201
        _write(
            proj / "native" / "cpp2" / "CMakeLists.txt",
            """cmake_minimum_required(VERSION 3.22.1)
add_library(demo2 SHARED demo2.cpp)
""",
        )
        proc = _run_cli(str(proj))
        self.assertEqual(proc.returncode, 1)
        rep = json.loads(proc.stdout)
        km201s = [f for f in rep["findings"] if f["rule"] == "KM201"]
        self.assertEqual(len(km201s), 3)
        reasons = {f["details"]["reason"] for f in km201s}
        self.assertEqual(
            reasons,
            {
                "cinterop_missing_16kb_linker_flag",
                "cmake_explicit_4kb_assumption",
                "cmake_missing_16kb_linker_flag",
            },
        )
        def_finding = next(f for f in km201s if f["details"]["reason"] == "cinterop_missing_16kb_linker_flag")
        self.assertEqual(def_finding["location"], "native/src/cinterop/android_bridge.def:3")

        # Clean CMake + cinterop with 16KB flags -> exit 0
        clean = self.root / "km201_clean"
        _write(
            clean / "src" / "cinterop" / "ok.def",
            "headers = ok.h\nlinkerOpts.android_arm64 = -Wl,-z,max-page-size=16384\n",
        )
        _write(
            clean / "cpp" / "CMakeLists.txt",
            "add_library(ok SHARED ok.cpp)\ntarget_link_options(ok PRIVATE -Wl,-z,max-page-size=16384)\n",
        )
        self.assertEqual(_run_cli(str(clean)).returncode, 0)

    # ------------------------------------------------------------------
    # KM202: ELF64 PT_LOAD Alignment Across --aar, --so-dir, Project Dir
    # ------------------------------------------------------------------
    def test_km202_elf64_across_aar_so_dir_and_congruence_failure(self):
        so_4k = FX.build_elf64_so(abi="arm64-v8a", p_align=4096)
        so_bad_cong = FX.build_elf64_so(abi="x86_64", p_align=16384, p_offset=0, p_vaddr=4096)
        so_ok = FX.build_elf64_so(abi="arm64-v8a", p_align=16384)

        aar_bad = FX.write_aar(self.root / "bad.aar", {"jni/arm64-v8a/libbad.so": so_4k})
        so_dir = self.root / "native_out"
        (so_dir / "lib" / "x86_64").mkdir(parents=True)
        (so_dir / "lib" / "x86_64" / "libcong.so").write_bytes(so_bad_cong)

        proc = _run_cli("--aar", str(aar_bad), "--so-dir", str(so_dir))
        self.assertEqual(proc.returncode, 1)
        rep = json.loads(proc.stdout)
        self.assertEqual(rep["summary"]["rule_counts"]["KM202"], 2)

        aar_ok = FX.write_aar(self.root / "ok.aar", {"jni/arm64-v8a/libok.so": so_ok})
        self.assertEqual(_run_cli("--aar", str(aar_ok)).returncode, 0)

        # Wrong architecture inside arm64-v8a -> exit 2 E_INVALID_ELF
        wrong_arch_so = FX.build_elf64_so(abi="x86_64", p_align=16384)
        aar_wrong = FX.write_aar(self.root / "wrong.aar", {"jni/arm64-v8a/libwrong.so": wrong_arch_so})
        proc_err = _run_cli("--aar", str(aar_wrong))
        self.assertEqual(proc_err.returncode, 2)
        self.assertEqual(json.loads(proc_err.stdout)["error_code"], "E_INVALID_ELF")

    # ------------------------------------------------------------------
    # KM301 & Protobuf Wire-Format Decoder Edge Cases
    # ------------------------------------------------------------------
    def test_protobuf_wire_decoder_merged_submessages_unknown_fields_and_multibyte_varints(self):
        # Split Optimizations across TWO repeated field-2 messages (proto3 merge semantics)
        # + include unknown varint (field 200), fixed64 (field 201), fixed32 (field 202), bytes (field 203)
        # + Compression uncompressed_glob (field 3 -> field 1)
        opt1 = FX.encode_bytes_field(2, FX.encode_varint_field(1, 1))  # enabled=true
        opt2 = FX.encode_bytes_field(2, FX.encode_varint_field(2, 2))  # alignment=PAGE_ALIGNMENT_16K
        extra = (
            FX.encode_bytes_field(2, opt1)
            + FX.encode_bytes_field(2, opt2)
            + FX.encode_varint_field(200, 300_000)
            + FX.encode_tag(201, 1) + b"\x01\x02\x03\x04\x05\x06\x07\x08"
            + FX.encode_tag(202, 5) + b"\x01\x02\x03\x04"
            + FX.encode_bytes_field(203, b"future-ext")
        )
        pb = FX.encode_bundle_config_pb(
            bundletool_version="1.18.1",
            include_uncompress_submessage=False,
            uncompressed_globs=["res/raw/**", "assets/*.tflite"],
            bundle_type=0,
            extra_raw_bytes=extra,
        )
        decoded = MOD.decode_bundle_config_pb(pb)
        self.assertEqual(decoded["bundletool_version"], "1.18.1")
        self.assertTrue(decoded["uncompress_native_libraries"]["enabled"])
        self.assertEqual(decoded["uncompress_native_libraries"]["alignment"], "PAGE_ALIGNMENT_16K")
        self.assertEqual(decoded["uncompressed_globs"], ["res/raw/**", "assets/*.tflite"])
        self.assertEqual(decoded["unknown_field_numbers"], [200, 201, 202, 203])

    def test_protobuf_wire_decoder_rejects_malformed_inputs(self):
        malformed_cases = [
            b"\x08\x80",                                       # truncated varint
            b"\x08" + b"\x80" * 10 + b"\x01",                  # > 10-byte varint
            b"\x08" + b"\x80" * 9 + b"\x02",                   # 10th byte overflow (> 0x01)
            b"\x00\x01",                                       # field number 0
            b"\x0b",                                           # deprecated group wire type 3
            b"\x0e",                                           # invalid wire type 6
            b"\x0a\x10abc",                                    # truncated length-delimited
            b"\x15\x01\x02",                                   # truncated fixed32
            b"\x11\x01\x02\x03",                               # truncated fixed64
            FX.encode_varint_field(2, 1),                      # wrong wire type for optimizations (0 instead of 2)
            FX.encode_bytes_field(1, FX.encode_bytes_field(2, b"\xff\xfe")),  # invalid UTF-8 version
        ]
        for payload in malformed_cases:
            with self.subTest(payload=payload.hex()):
                with self.assertRaises(MOD.UnableError) as ctx:
                    MOD.decode_bundle_config_pb(payload)
                self.assertEqual(ctx.exception.error_code, "E_INVALID_PROTOBUF")

    def test_km301_missing_alignment_with_64bit_so_and_km302_unaligned_stored_offset(self):
        so_16k = FX.build_elf64_so(abi="arm64-v8a", p_align=16384)
        # enabled=True, alignment omitted (PAGE_ALIGNMENT_UNSPECIFIED), ZIP_STORED but unaligned offset!
        pb_missing_align = FX.encode_bundle_config_pb(
            bundletool_version="1.17.0",
            uncompress_native_enabled=True,
            page_alignment=None,
        )
        aab = FX.write_aab(
            self.root / "missing-align.aab",
            bundle_config_bytes=pb_missing_align,
            so_entries=[("base/lib/arm64-v8a/libfoo.so", so_16k, ZIP_STORED, False)],
        )
        proc = _run_cli("--aab", str(aab))
        self.assertEqual(proc.returncode, 1)
        rep = json.loads(proc.stdout)
        self.assertEqual(rep["summary"]["rule_counts"]["KM301"], 1)
        self.assertEqual(rep["summary"]["rule_counts"]["KM302"], 1)
        self.assertEqual(rep["summary"]["rule_counts"]["KM202"], 0)
        km301 = next(f for f in rep["findings"] if f["rule"] == "KM301")
        self.assertIn("page_alignment_missing_16k", km301["details"]["issues"])
        km302 = next(f for f in rep["findings"] if f["rule"] == "KM302")
        self.assertEqual(km302["details"]["reason"], "so_zip_offset_unaligned")

    # ------------------------------------------------------------------
    # KM303: packaging.jniLibs.useLegacyPackaging vs dex.useLegacyPackaging
    # ------------------------------------------------------------------
    def test_km303_jni_libs_legacy_packaging_forms_and_dex_non_false_positive(self):
        proj = self.root / "km303_proj"
        _write(
            proj / "mod1" / "build.gradle.kts",
            "android { packaging.jniLibs.useLegacyPackaging = true }\n",
        )
        _write(
            proj / "mod2" / "build.gradle.kts",
            "android { packaging { jniLibs { useLegacyPackaging = true } } }\n",
        )
        _write(
            proj / "mod3" / "build.gradle",
            """android {
    packagingOptions {
        jniLibs {
            useLegacyPackaging true
        }
    }
}
""",
        )
        # dex.useLegacyPackaging = true MUST NOT trigger KM303
        _write(
            proj / "mod_dex_only" / "build.gradle.kts",
            """android {
    packaging {
        dex {
            useLegacyPackaging = true
        }
        jniLibs {
            useLegacyPackaging = false
        }
    }
}
""",
        )
        proc = _run_cli(str(proj))
        self.assertEqual(proc.returncode, 1)
        rep = json.loads(proc.stdout)
        self.assertEqual(rep["summary"]["rule_counts"]["KM303"], 3)
        locs = [f["location"] for f in rep["findings"] if f["rule"] == "KM303"]
        self.assertFalse(any("mod_dex_only" in loc for loc in locs))

    # ------------------------------------------------------------------
    # Fail-Closed ZIP & Path / Symlink Safety Guards
    # ------------------------------------------------------------------
    def test_zip_safety_guards_slip_duplicate_encrypted_missing_pb_and_bomb(self):
        # 1. Zip-slip
        slip_aab = self.root / "slip.aab"
        with ZipFile(slip_aab, "w") as zf:
            zf.writestr("BundleConfig.pb", FX.encode_bundle_config_pb())
            zf.writestr("../escape.txt", b"boom")
        proc = _run_cli("--aab", str(slip_aab))
        self.assertEqual(proc.returncode, 2)
        self.assertEqual(json.loads(proc.stdout)["error_code"], "E_UNSAFE_ARCHIVE")

        # 2. Duplicate ZIP entry
        dup_aab = self.root / "dup.aab"
        with warnings.catch_warnings():
            warnings.simplefilter("ignore", UserWarning)
            with ZipFile(dup_aab, "w") as zf:
                zf.writestr("BundleConfig.pb", FX.encode_bundle_config_pb())
                zf.writestr("BundleConfig.pb", FX.encode_bundle_config_pb())
        self.assertEqual(_run_cli("--aab", str(dup_aab)).returncode, 2)

        # 3. Missing BundleConfig.pb
        nopb_aab = self.root / "nopb.aab"
        with ZipFile(nopb_aab, "w") as zf:
            zf.writestr("base/manifest/AndroidManifest.xml", b"<manifest/>")
        self.assertEqual(_run_cli("--aab", str(nopb_aab)).returncode, 2)

        # 4. Encrypted entry (flag bit 1)
        enc_aab = self.root / "enc.aab"
        with ZipFile(enc_aab, "w") as zf:
            zi = ZipInfo("BundleConfig.pb")
            zi.flag_bits = 1
            zf.writestr(zi, b"encrypted")
        self.assertEqual(_run_cli("--aab", str(enc_aab)).returncode, 2)

        # 5. Zip-bomb compression ratio (> 200x on > 1 MiB)
        bomb_aab = self.root / "bomb.aab"
        with ZipFile(bomb_aab, "w", compression=ZIP_DEFLATED) as zf:
            zf.writestr("BundleConfig.pb", FX.encode_bundle_config_pb())
            zf.writestr("base/assets/zeros.bin", b"\x00" * (2 * 1024 * 1024))
        proc_bomb = _run_cli("--aab", str(bomb_aab))
        self.assertEqual(proc_bomb.returncode, 2)
        self.assertIn("zip-bomb", json.loads(proc_bomb.stdout)["error"].lower())

    def test_symlink_and_parent_traversal_refusal(self):
        # Parent '..' traversal rejected
        proc = _run_cli(str(self.root / ".." / "outside"))
        self.assertEqual(proc.returncode, 2)
        self.assertEqual(json.loads(proc.stdout)["error_code"], "E_UNSAFE_PATH")

        # Mocked symlink/reparse point rejected (works identically on Windows without admin privs)
        proj = self.root / "sym_proj"
        _write(proj / "gradle.properties", "android.useAndroidX=true\n")
        with mock.patch.object(MOD, "_is_link_or_reparse", return_value=True):
            with self.assertRaises(MOD.UnableError) as ctx:
                MOD.run_gate(project_dir=proj)
            self.assertEqual(ctx.exception.error_code, "E_UNSAFE_PATH")

    # ------------------------------------------------------------------
    # Redaction (<USER_HOME> & <REDACTED_SECRET>)
    # ------------------------------------------------------------------
    def test_redaction_of_host_paths_and_secrets(self):
        sample = (
            r"Error in C:\Users\Alice\proj\app and /Users/bob/repo and /home/carol/work "
            "with ghp_1234567890abcdefghij1234567890 and AIzaSyA1234567890123456789012345 "
            "and AKIAIOSFODNN7EXAMPLE and signingPassword=myTopSecret99 "
            "and https://deploy:supersecret@maven.example.com/repo"
        )
        redacted = MOD.sanitize_text(sample)
        for leaked in (
            "Alice",
            "bob",
            "carol",
            "ghp_1234567890",
            "AIzaSyA123456",
            "AKIAIOSFODNN7EXAMPLE",
            "myTopSecret99",
            "deploy:supersecret",
        ):
            self.assertNotIn(leaked, redacted)
        self.assertIn("<USER_HOME>", redacted)
        self.assertIn("<REDACTED_SECRET>", redacted)

    # ------------------------------------------------------------------
    # Output Formats, CSP-Hardened Zero-Script HTML & Create-Only --out
    # ------------------------------------------------------------------
    def test_formats_csp_html_escaping_and_create_only_out_e_output_exists(self):
        proj = self.root / "html_proj"
        # Embed hostile HTML/script characters in a Gradle snippet to verify strict escaping
        _write(
            proj / "app" / "build.gradle.kts",
            """android {
    packaging.jniLibs.useLegacyPackaging = true // <script>alert('xss')</script>
}
""",
        )
        # Also inject raw HTML characters in a .def filename/property
        _write(
            proj / "app" / "src" / "x.def",
            'headers = x.h\nlinkerOpts = -Wl,-z,max-page-size=4096 -DMSG="<img src=x onerror=alert(1)>"\n',
        )

        # Verify all 4 stdout formats work cleanly
        for fmt in ("text", "json", "markdown", "html"):
            proc = _run_cli(str(proj), "--format", fmt)
            self.assertEqual(proc.returncode, 1, f"format={fmt}: {proc.stderr}")
            self.assertTrue(proc.stdout.strip())

        out_dir = self.root / "out_bundle"
        proc_write = _run_cli(str(proj), "--format", "html", "--out", str(out_dir))
        self.assertEqual(proc_write.returncode, 1, proc_write.stderr)
        html_text = (out_dir / "report.html").read_text(encoding="utf-8")
        self.assertIn("Content-Security-Policy", html_text)
        self.assertIn("script-src 'none'", html_text)
        self.assertIn("default-src 'none'", html_text)
        self.assertIsNone(re.search(r"<script\b", html_text, re.IGNORECASE))
        self.assertNotIn("onerror=alert(1)", html_text)
        self.assertNotIn("javascript:", html_text.lower())

        # Create-only guard: second run with same --out MUST fail with exit 2 and E_OUTPUT_EXISTS
        proc_exists = _run_cli(str(proj), "--out", str(out_dir))
        self.assertEqual(proc_exists.returncode, 2)
        err_rep = json.loads(proc_exists.stdout)
        self.assertEqual(err_rep["status"], "unable")
        self.assertEqual(err_rep["error_code"], "E_OUTPUT_EXISTS")
        self.assertIn("E_OUTPUT_EXISTS", err_rep["error"])
        self.assertIn("E_OUTPUT_EXISTS", proc_exists.stderr)

        # --out inside scanned project directory MUST fail with exit 2
        proc_inside = _run_cli(str(proj), "--out", str(proj / "nested-out"))
        self.assertEqual(proc_inside.returncode, 2)
        self.assertEqual(json.loads(proc_inside.stdout)["error_code"], "E_UNSAFE_PATH")

        # Missing all inputs MUST fail with exit 2
        proc_empty = _run_cli()
        self.assertEqual(proc_empty.returncode, 2)
        self.assertEqual(json.loads(proc_empty.stdout)["error_code"], "E_INVALID_ARGS")

    def test_project_embedded_jnilibs_km202_and_clean_64k_and_pure_kotlin_aab(self):
        # 1. Embedded 4 KB .so inside project src/androidMain/jniLibs/arm64-v8a/ -> KM202
        proj = self.root / "embedded_so_proj"
        so_4k = FX.build_elf64_so(abi="arm64-v8a", p_align=4096)
        so_path = proj / "shared" / "src" / "androidMain" / "jniLibs" / "arm64-v8a" / "libembed.so"
        so_path.parent.mkdir(parents=True)
        so_path.write_bytes(so_4k)
        proc = _run_cli(str(proj))
        self.assertEqual(proc.returncode, 1)
        rep = json.loads(proc.stdout)
        self.assertEqual(rep["summary"]["rule_counts"]["KM202"], 1)

        # 2. PAGE_ALIGNMENT_64K with aligned 16 KB .so -> clean (exit 0)
        so_16k = FX.build_elf64_so(abi="arm64-v8a", p_align=16384)
        pb_64k = FX.encode_bundle_config_pb(
            bundletool_version="1.18.0",
            uncompress_native_enabled=True,
            page_alignment=3,  # PAGE_ALIGNMENT_64K
        )
        aab_64k = FX.write_aab(
            self.root / "align64k.aab",
            bundle_config_bytes=pb_64k,
            so_entries=[("base/lib/arm64-v8a/libok.so", so_16k, ZIP_STORED, True)],
        )
        self.assertEqual(_run_cli("--aab", str(aab_64k)).returncode, 0)

        # 3. Pure Kotlin/Java AAB (no 64-bit .so) with enabled=True and no alignment -> clean (exit 0)
        pb_pure = FX.encode_bundle_config_pb(
            bundletool_version="1.18.0",
            uncompress_native_enabled=True,
            page_alignment=None,
        )
        aab_pure = FX.write_aab(self.root / "pure.aab", bundle_config_bytes=pb_pure)
        self.assertEqual(_run_cli("--aab", str(aab_pure)).returncode, 0)

    def test_examples_run_demo_and_build_fixtures_smoke(self):
        demo_script = SKILL_DIR / "examples" / "run_demo.py"
        proc_demo = subprocess.run(
            [sys.executable, "-B", str(demo_script)],
            capture_output=True,
            text=True,
            encoding="utf-8",
            check=False,
        )
        self.assertEqual(proc_demo.returncode, 0, proc_demo.stderr)
        self.assertIn("kmp-16k [BLOCKED]", proc_demo.stdout)
        self.assertIn("Delivery Gate [CLEAN]", proc_demo.stdout)

        fx_out = self.root / "cli_fx"
        proc_fx = subprocess.run(
            [sys.executable, "-B", str(BUILDER), str(fx_out)],
            capture_output=True,
            text=True,
            encoding="utf-8",
            check=False,
        )
        self.assertEqual(proc_fx.returncode, 0, proc_fx.stderr)
        self.assertTrue((fx_out / "kmp-app-before.aab").is_file())
        self.assertTrue((fx_out / "kmp-app-after.aab").is_file())


if __name__ == "__main__":
    unittest.main()
