import importlib.util
import json
import os
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest
from zipfile import ZIP_DEFLATED, ZIP_STORED, ZipFile, ZipInfo


SKILL_DIR = Path(__file__).resolve().parents[1]
SCRIPT = SKILL_DIR / "scripts" / "so_clash.py"
BUILDER = SKILL_DIR / "examples" / "build_fixtures.py"


def _load_module(name: str, path: Path):
    spec = importlib.util.spec_from_file_location(name, path)
    assert spec is not None and spec.loader is not None
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


FX = _load_module("so_clash_fixtures", BUILDER)
MOD = _load_module("so_clash_mod", SCRIPT)


def _run_cli(*args: str) -> subprocess.CompletedProcess[str]:
    return subprocess.run(
        [sys.executable, "-I", "-B", str(SCRIPT), *args],
        capture_output=True,
        text=True,
        encoding="utf-8",
        check=False,
    )


def _make_apk(path: Path, entries: dict[str, bytes]) -> Path:
    path.parent.mkdir(parents=True, exist_ok=True)
    with ZipFile(path, "w", compression=ZIP_DEFLATED) as zf:
        zf.writestr("AndroidManifest.xml", b"<manifest/>")
        for name, data in entries.items():
            zf.writestr(name, data)
    return path


def _make_aab(path: Path, entries: dict[str, bytes]) -> Path:
    path.parent.mkdir(parents=True, exist_ok=True)
    with ZipFile(path, "w", compression=ZIP_DEFLATED) as zf:
        zf.writestr("BundleConfig.pb", b"\x08\x01")
        zf.writestr("base/manifest/AndroidManifest.xml", b"<manifest/>")
        for name, data in entries.items():
            zf.writestr(name, data)
    return path


class SoClashTests(unittest.TestCase):
    def setUp(self):
        self._tmp = tempfile.TemporaryDirectory(prefix="so_clash_test_")
        self.addCleanup(self._tmp.cleanup)
        self.root = Path(self._tmp.name)

    def test_clean_single_aar_and_stripped_elf_parsing(self):
        # Verify both section-headerless SysV DT_HASH and DT_GNU_HASH parsing work
        so_sysv = FX.build_elf_so(
            abi="arm64-v8a",
            soname="libcore.so",
            dt_needed=["libc.so", "liblog.so", "libandroid.so"],
            exported_funcs=["JNI_OnLoad", "core_open", "core_close"],
            undefined_symbols=["__android_log_print"],
            include_sections=False,
            use_gnu_hash_only=False,
        )
        so_gnu = FX.build_elf_so(
            abi="armeabi-v7a",
            soname="libcore32.so",
            dt_needed=["libc.so", "libm.so"],
            exported_funcs=["JNI_OnLoad", "core32_run"],
            include_sections=False,
            use_gnu_hash_only=True,
        )
        aar = FX.write_aar(
            self.root / "clean.aar",
            {
                "jni/arm64-v8a/libcore.so": so_sysv,
                "jni/armeabi-v7a/libcore32.so": so_gnu,
            },
        )
        proc = _run_cli(str(aar))
        self.assertEqual(proc.returncode, 0, proc.stderr)
        report = json.loads(proc.stdout)
        self.assertEqual(report["schema_version"], 1)
        self.assertEqual(report["tool"], "so-clash")
        self.assertEqual(report["status"], "clean")
        self.assertEqual(report["exit_code"], 0)
        self.assertEqual(report["summary"]["abis"], ["arm64-v8a", "armeabi-v7a"])
        self.assertEqual(report["findings"], [])
        arm64_lib = report["abi_matrix"]["arm64-v8a"]["libraries"][0]
        self.assertEqual(arm64_lib["elf_class"], 64)
        self.assertEqual(arm64_lib["exported_symbol_count"], 3)
        self.assertEqual(arm64_lib["undefined_symbol_count"], 1)
        self.assertEqual(arm64_lib["soname"], "libcore.so")
        arm32_lib = report["abi_matrix"]["armeabi-v7a"]["libraries"][0]
        self.assertEqual(arm32_lib["elf_class"], 32)
        self.assertEqual(arm32_lib["exported_symbol_count"], 2)

    def test_sc101_mismatch_and_sc102_safe_pick_first(self):
        paths = FX.generate_demo_aars(self.root / "demo")
        # Before: SC101 + SC202 -> exit 1
        proc_bad = _run_cli(str(paths["clash_a"]), str(paths["clash_b"]))
        self.assertEqual(proc_bad.returncode, 1, proc_bad.stderr)
        bad = json.loads(proc_bad.stdout)
        self.assertEqual(bad["status"], "clash")
        self.assertEqual(bad["summary"]["rule_counts"]["SC101"], 1)
        self.assertEqual(bad["summary"]["rule_counts"]["SC202"], 1)
        self.assertEqual(bad["safe_pick_firsts"], [])
        sc101 = next(f for f in bad["findings"] if f["rule"] == "SC101")
        diff = sc101["details"]["pairwise_diffs"][0]
        self.assertEqual(diff["missing_from_a_count"], 1)
        self.assertEqual(diff["missing_from_a"], ["_ZNSt6__ndk19to_stringEi"])
        self.assertIn("Do NOT blindly", sc101["recommendation"])

        # After: SC102 only -> exit 0 + safe pickFirsts snippet
        proc_ok = _run_cli(str(paths["fixed_a"]), str(paths["fixed_b"]))
        self.assertEqual(proc_ok.returncode, 0, proc_ok.stderr)
        ok = json.loads(proc_ok.stdout)
        self.assertEqual(ok["status"], "clean")
        self.assertEqual(ok["summary"]["rule_counts"]["SC102"], 1)
        self.assertEqual(ok["summary"]["blocking_finding_count"], 0)
        self.assertEqual(len(ok["safe_pick_firsts"]), 1)
        pf = ok["safe_pick_firsts"][0]
        self.assertIn('pickFirsts += "lib/arm64-v8a/libc++_shared.so"', pf["gradle_snippet"])

    def test_sc101_soname_diff(self):
        so_a = FX.build_elf_so(abi="x86_64", soname="libfoo.so.1", exported_funcs=["foo_fn"])
        so_b = FX.build_elf_so(abi="x86_64", soname="libfoo.so.2", exported_funcs=["foo_fn"])
        a = FX.write_aar(self.root / "a.aar", {"jni/x86_64/libfoo.so": so_a})
        b = FX.write_aar(self.root / "b.aar", {"jni/x86_64/libfoo.so": so_b})
        proc = _run_cli(str(a), str(b))
        self.assertEqual(proc.returncode, 1)
        rep = json.loads(proc.stdout)
        diff = rep["findings"][0]["details"]["pairwise_diffs"][0]
        self.assertTrue(diff["soname_diff"])
        self.assertEqual(diff["soname_a"], "libfoo.so.1")
        self.assertEqual(diff["soname_b"], "libfoo.so.2")

    def test_sc201_stl_runtime_mixing_heuristic(self):
        libcxx = FX.build_elf_so(
            abi="arm64-v8a",
            soname="libc++_shared.so",
            dt_needed=["libc.so"],
            exported_funcs=["_ZNSt6__ndk14coutE"],
        )
        uses_shared = FX.build_elf_so(
            abi="arm64-v8a",
            soname="libdynamic_sdk.so",
            dt_needed=["libc.so", "libc++_shared.so"],
            exported_funcs=["dyn_api"],
        )
        uses_static = FX.build_elf_so(
            abi="arm64-v8a",
            soname="libstatic_sdk.so",
            dt_needed=["libc.so"],
            exported_funcs=["static_api", "_ZNSt6__ndk112basic_stringIcED1Ev"],
        )
        apk = _make_apk(
            self.root / "mixed.apk",
            {
                "lib/arm64-v8a/libc++_shared.so": libcxx,
                "lib/arm64-v8a/libdynamic_sdk.so": uses_shared,
                "lib/arm64-v8a/libstatic_sdk.so": uses_static,
            },
        )
        proc = _run_cli(str(apk))
        self.assertEqual(proc.returncode, 1)
        rep = json.loads(proc.stdout)
        self.assertEqual(rep["summary"]["rule_counts"]["SC201"], 1)
        sc201 = next(f for f in rep["findings"] if f["rule"] == "SC201")
        self.assertEqual(sc201["details"]["detection_method"], "static_elf_symbol_heuristic")
        self.assertEqual(sc201["details"]["static_stl_candidates"][0]["so_name"], "libstatic_sdk.so")

    def test_sc202_allowlist_and_extra_allow_needed(self):
        so = FX.build_elf_so(
            abi="arm64-v8a",
            soname="libgpu.so",
            dt_needed=["libc.so", "libvulkan.so", "libOpenSLES.so", "libvendor_oem.so"],
            exported_funcs=["gpu_init"],
        )
        aar = FX.write_aar(self.root / "gpu.aar", {"jni/arm64-v8a/libgpu.so": so})

        proc_fail = _run_cli(str(aar))
        self.assertEqual(proc_fail.returncode, 1)
        rep_fail = json.loads(proc_fail.stdout)
        self.assertEqual(rep_fail["summary"]["rule_counts"]["SC202"], 1)
        self.assertEqual(rep_fail["findings"][0]["details"]["missing_library"], "libvendor_oem.so")

        proc_allow = _run_cli(str(aar), "--allow-needed", "libvendor_oem.so")
        self.assertEqual(proc_allow.returncode, 0)
        self.assertEqual(json.loads(proc_allow.stdout)["status"], "clean")

    def test_sc203_cross_library_strong_symbol_collision_ignores_boilerplate_and_weak(self):
        # JNI_OnLoad, _init, weak symbols, and hidden symbols must NOT trigger SC203;
        # duplicate strong global STT_FUNC ("inflate") and STT_OBJECT ("g_state") MUST trigger.
        so_a = FX.build_elf_so(
            abi="arm64-v8a",
            soname="libalpha.so",
            dt_needed=["libc.so"],
            defined_symbols=[
                ("JNI_OnLoad", FX.STB_GLOBAL, FX.STT_FUNC, FX.STV_DEFAULT),
                ("_init", FX.STB_GLOBAL, FX.STT_FUNC, FX.STV_DEFAULT),
                ("weak_helper", FX.STB_WEAK, FX.STT_FUNC, FX.STV_DEFAULT),
                ("hidden_impl", FX.STB_GLOBAL, FX.STT_FUNC, FX.STV_HIDDEN),
                ("inflate", FX.STB_GLOBAL, FX.STT_FUNC, FX.STV_DEFAULT),
                ("g_state", FX.STB_GLOBAL, FX.STT_OBJECT, FX.STV_DEFAULT),
            ],
        )
        so_b = FX.build_elf_so(
            abi="arm64-v8a",
            soname="libbeta.so",
            dt_needed=["libc.so"],
            defined_symbols=[
                ("JNI_OnLoad", FX.STB_GLOBAL, FX.STT_FUNC, FX.STV_DEFAULT),
                ("_init", FX.STB_GLOBAL, FX.STT_FUNC, FX.STV_DEFAULT),
                ("weak_helper", FX.STB_WEAK, FX.STT_FUNC, FX.STV_DEFAULT),
                ("hidden_impl", FX.STB_GLOBAL, FX.STT_FUNC, FX.STV_HIDDEN),
                ("inflate", FX.STB_GLOBAL, FX.STT_FUNC, FX.STV_DEFAULT),
                ("g_state", FX.STB_GLOBAL, FX.STT_OBJECT, FX.STV_DEFAULT),
            ],
        )
        dir_in = self.root / "jni_bundle"
        arm_dir = dir_in / "lib" / "arm64-v8a"
        arm_dir.mkdir(parents=True)
        (arm_dir / "libalpha.so").write_bytes(so_a)
        (arm_dir / "libbeta.so").write_bytes(so_b)

        proc = _run_cli(str(dir_in), "--format", "json")
        self.assertEqual(proc.returncode, 1, proc.stderr)
        rep = json.loads(proc.stdout)
        self.assertEqual(rep["summary"]["rule_counts"]["SC203"], 1)
        sc203 = rep["findings"][0]
        self.assertEqual(sc203["details"]["symbol_count"], 2)
        self.assertEqual(sc203["details"]["symbols"], ["g_state", "inflate"])

    def test_aab_dynamic_feature_clash_and_abi_filter(self):
        so_v1 = FX.build_elf_so(abi="arm64-v8a", exported_funcs=["v1_fn"])
        so_v2 = FX.build_elf_so(abi="arm64-v8a", exported_funcs=["v2_fn"])
        so_x86 = FX.build_elf_so(abi="x86", exported_funcs=["x86_fn"])
        aab = _make_aab(
            self.root / "bundle.aab",
            {
                "base/lib/arm64-v8a/libcommon.so": so_v1,
                "feature/lib/arm64-v8a/libcommon.so": so_v2,
                "base/lib/x86/libonly32.so": so_x86,
            },
        )
        proc = _run_cli(str(aab), "--abi", "x86")
        self.assertEqual(proc.returncode, 0, proc.stderr)
        self.assertEqual(json.loads(proc.stdout)["summary"]["abis"], ["x86"])

        proc_all = _run_cli(str(aab))
        self.assertEqual(proc_all.returncode, 1)
        self.assertEqual(json.loads(proc_all.stdout)["summary"]["rule_counts"]["SC101"], 1)

    def test_fail_closed_zip_guards_and_bad_inputs(self):
        # 1. Zip-slip entry
        slip = self.root / "slip.aar"
        with ZipFile(slip, "w") as zf:
            zf.writestr("AndroidManifest.xml", "<manifest/>")
            zf.writestr("../evil.so", b"bad")
        self.assertEqual(_run_cli(str(slip)).returncode, 2)

        # 2. Duplicate member inside single archive
        dup = self.root / "dup.aar"
        with ZipFile(dup, "w") as zf:
            zf.writestr("AndroidManifest.xml", "<manifest/>")
            zf.writestr("jni/arm64-v8a/liba.so", FX.build_elf_so())
            zf.writestr("jni/arm64-v8a/liba.so", FX.build_elf_so())
        self.assertEqual(_run_cli(str(dup)).returncode, 2)

        # 3. Encrypted ZIP entry
        enc = self.root / "enc.aar"
        with ZipFile(enc, "w") as zf:
            zf.writestr("AndroidManifest.xml", "<manifest/>")
            info = ZipInfo("jni/arm64-v8a/libenc.so")
            info.flag_bits |= 1
            zf.writestr(info, b"encrypted")
        self.assertEqual(_run_cli(str(enc)).returncode, 2)

        # 4. Symlink entry inside ZIP
        sym = self.root / "sym.aar"
        with ZipFile(sym, "w") as zf:
            zf.writestr("AndroidManifest.xml", "<manifest/>")
            info = ZipInfo("jni/arm64-v8a/liblink.so")
            info.create_system = 3
            info.external_attr = 0o120777 << 16
            zf.writestr(info, b"/etc/passwd")
        self.assertEqual(_run_cli(str(sym)).returncode, 2)

        # 5. Zip-bomb (high compression ratio > 200 on > 1 MiB zero payload)
        bomb = self.root / "bomb.aar"
        with ZipFile(bomb, "w", compression=ZIP_DEFLATED) as zf:
            zf.writestr("AndroidManifest.xml", "<manifest/>")
            zf.writestr("jni/arm64-v8a/libbomb.so", b"\x00" * (2 * 1024 * 1024))
        p_bomb = _run_cli(str(bomb))
        self.assertEqual(p_bomb.returncode, 2)
        self.assertIn("zip-bomb", p_bomb.stdout)

        # 6. Wrong ELF machine for arm64-v8a
        wrong_abi = FX.write_aar(
            self.root / "wrong.aar",
            {"jni/arm64-v8a/libx.so": FX.build_elf_so(abi="x86_64")},
        )
        p_wrong = _run_cli(str(wrong_abi))
        self.assertEqual(p_wrong.returncode, 2)
        self.assertIn("ABI mismatch", p_wrong.stdout)

        # 7. No inputs & parent traversal & missing host-path redaction
        self.assertEqual(_run_cli().returncode, 2)
        self.assertEqual(_run_cli("../outside.aar").returncode, 2)
        p_redact = _run_cli(r"C:\Users\PrivateDev\builds\missing.aar")
        self.assertEqual(p_redact.returncode, 2)
        self.assertNotIn("PrivateDev", p_redact.stdout + p_redact.stderr)
        self.assertIn("<USER_HOME>", p_redact.stdout)

    def test_create_only_out_and_formats(self):
        so = FX.build_elf_so(abi="arm64-v8a", exported_funcs=["ok_fn"])
        aar = FX.write_aar(self.root / "ok.aar", {"jni/arm64-v8a/libok.so": so})

        out_dir = self.root / "report_dir"
        proc = _run_cli(str(aar), "--format", "markdown", "--out", str(out_dir))
        self.assertEqual(proc.returncode, 0, proc.stderr)
        self.assertTrue((out_dir / "report.json").is_file())
        self.assertTrue((out_dir / "report.md").is_file())
        self.assertIn("[CLEAN]", proc.stdout)

        # Refuses overwriting existing --out
        proc_dup = _run_cli(str(aar), "--out", str(out_dir))
        self.assertEqual(proc_dup.returncode, 2)

        # Text format works
        proc_txt = _run_cli(str(aar), "--format", "text")
        self.assertEqual(proc_txt.returncode, 0)
        self.assertIn("[PASS]", proc_txt.stdout)

    def test_offline_demo_script_runs_cleanly(self):
        demo = SKILL_DIR / "examples" / "run_demo.py"
        proc = subprocess.run(
            [sys.executable, "-B", str(demo)],
            capture_output=True,
            text=True,
            encoding="utf-8",
            check=False,
        )
        self.assertEqual(proc.returncode, 0, proc.stderr)
        self.assertIn("[CLASH]", proc.stdout)
        self.assertIn("[CLEAN]", proc.stdout)


if __name__ == "__main__":
    unittest.main()
