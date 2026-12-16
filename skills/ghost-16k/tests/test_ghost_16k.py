import hashlib
import json
import os
from pathlib import Path
import struct
import subprocess
import sys
import tempfile
import unittest
from zipfile import ZIP_DEFLATED, ZIP_STORED, ZipFile, ZipInfo


SCRIPT = Path(__file__).resolve().parents[1] / "scripts" / "ghost_16k.py"
FIXTURES = Path(__file__).resolve().parents[1] / "fixtures"
CHECK_APK = Path(__file__).resolve().parents[2] / "apk-page-size-check" / "scripts" / "check_apk.py"

ARM64_MACHINE = 183
X86_64_MACHINE = 62
ELF64_HEADER = struct.Struct("<16sHHIQQQIHHHHHH")
ELF64_PHDR = struct.Struct("<II6Q")


def make_elf64(
    *,
    machine: int = ARM64_MACHINE,
    alignment: int = 16384,
    tag: bytes = b"demo",
) -> bytes:
    """Build a minimal valid little-endian ELF64 shared object with one PT_LOAD."""
    ehsize = ELF64_HEADER.size
    phentsize = ELF64_PHDR.size
    phoff = ehsize
    phnum = 1
    payload = b"\x00" * 64 + tag
    total_size = ehsize + phentsize + len(payload)
    ident = b"\x7fELF\x02\x01\x01" + b"\x00" * 9
    header = ELF64_HEADER.pack(
        ident,
        3,          # ET_DYN
        machine,
        1,          # EV_CURRENT
        0,          # e_entry
        phoff,      # e_phoff
        0,          # e_shoff
        0,          # e_flags
        ehsize,
        phentsize,
        phnum,
        0,
        0,
        0,
    )
    phdr = ELF64_PHDR.pack(
        1,          # PT_LOAD
        5,          # PF_R | PF_X
        0,          # p_offset
        0,          # p_vaddr
        0,          # p_paddr
        total_size, # p_filesz
        total_size, # p_memsz
        alignment,  # p_align
    )
    return header + phdr + payload


def make_aar(
    path: Path,
    entries: dict[str, bytes],
    *,
    pom_coord: str | None = None,
) -> Path:
    path.parent.mkdir(parents=True, exist_ok=True)
    with ZipFile(path, "w", compression=ZIP_DEFLATED) as zf:
        zf.writestr("AndroidManifest.xml", '<manifest package="com.synthetic.lib"/>')
        for name, data in entries.items():
            zf.writestr(name, data)
        if pom_coord:
            g, a, v = pom_coord.split(":")
            zf.writestr(
                f"META-INF/maven/{g}/{a}/pom.properties",
                f"groupId={g}\nartifactId={a}\nversion={v}\n",
            )
    return path


def make_aab(path: Path, entries: dict[str, bytes]) -> Path:
    path.parent.mkdir(parents=True, exist_ok=True)
    with ZipFile(path, "w", compression=ZIP_DEFLATED) as zf:
        zf.writestr("BundleConfig.pb", b"\x08\x01")
        zf.writestr("base/manifest/AndroidManifest.xml", b"<manifest/>")
        for name, data in entries.items():
            zf.writestr(name, data)
    return path


def make_apk(
    path: Path,
    entries: list[tuple[str, bytes, int, int | None]],
) -> Path:
    """Create a synthetic APK. Each entry is (name, data, compress_type, desired_offset_mod)."""
    path.parent.mkdir(parents=True, exist_ok=True)
    with ZipFile(path, "w", compression=ZIP_DEFLATED) as zf:
        zf.writestr("AndroidManifest.xml", b"<manifest/>")
        for name, data, comp, align_pad in entries:
            info = ZipInfo(name)
            info.compress_type = comp
            if comp == ZIP_STORED and align_pad is not None:
                # Pad extra field so data offset lands on desired alignment / misalignment
                current = zf.fp.tell()
                header_base = 30 + len(name.encode("utf-8"))
                # Compute extra length needed to hit target offset modulo 16384
                rem = (current + header_base) % 16384
                pad = (align_pad - rem) % 16384
                info.extra = b"\x00" * pad
            zf.writestr(info, data)
    return path


class Ghost16kTests(unittest.TestCase):
    def setUp(self):
        self._tmp = tempfile.TemporaryDirectory(prefix="ghost_16k_test_")
        self.addCleanup(self._tmp.cleanup)
        self.tmp = Path(self._tmp.name)

    def run_cli(self, *args: str) -> subprocess.CompletedProcess[str]:
        return subprocess.run(
            [sys.executable, "-I", "-B", str(SCRIPT), *args],
            capture_output=True,
            text=True,
            encoding="utf-8",
            timeout=30,
        )

    def snapshot_tree(self, root: Path) -> dict[str, str]:
        return {
            p.relative_to(root).as_posix(): hashlib.sha256(p.read_bytes()).hexdigest()
            for p in sorted(root.rglob("*"))
            if p.is_file()
        }

    def _build_full_scenario(self) -> dict[str, Path]:
        # Synthetic native binaries
        codec_4k_arm = make_elf64(machine=ARM64_MACHINE, alignment=4096, tag=b"codec-1.4.2-arm64")
        codec_16k_arm = make_elf64(machine=ARM64_MACHINE, alignment=16384, tag=b"codec-2.1.0-arm64")
        codec_16k_x64 = make_elf64(machine=X86_64_MACHINE, alignment=16384, tag=b"codec-2.1.0-x64")

        cipher_4k_arm = make_elf64(machine=ARM64_MACHINE, alignment=4096, tag=b"cipher-0.9.8-arm64")
        cipher_still_4k = make_elf64(machine=ARM64_MACHINE, alignment=4096, tag=b"cipher-0.9.9-arm64")

        healthy_16k_arm = make_elf64(machine=ARM64_MACHINE, alignment=16384, tag=b"healthy-16k-arm64")

        # Synthetic Gradle cache
        cache = self.tmp / "gradle-caches"
        f21 = cache / "modules-2" / "files-2.1"
        make_aar(
            f21 / "com.legacy.codec" / "native-codec" / "1.4.2" / "aaaa1111" / "native-codec-1.4.2.aar",
            {"jni/arm64-v8a/libghostcodec.so": codec_4k_arm},
        )
        # Higher version in local cache where ALL 64-bit .so are 16 KB aligned!
        make_aar(
            f21 / "com.legacy.codec" / "native-codec" / "2.1.0" / "bbbb2222" / "native-codec-2.1.0.aar",
            {
                "jni/arm64-v8a/libghostcodec.so": codec_16k_arm,
                "jni/x86_64/libghostcodec.so": codec_16k_x64,
            },
        )
        # Offending cipher 0.9.8 and a newer 0.9.9 that is STILL 4KB (must NOT recommend upgrade!)
        make_aar(
            f21 / "com.legacy.crypto" / "fast-cipher" / "0.9.8" / "cccc3333" / "fast-cipher-0.9.8.aar",
            {"jni/arm64-v8a/libfastcipher.so": cipher_4k_arm},
        )
        make_aar(
            f21 / "com.legacy.crypto" / "fast-cipher" / "0.9.9" / "dddd4444" / "fast-cipher-0.9.9.aar",
            {"jni/arm64-v8a/libfastcipher.so": cipher_still_4k},
        )

        # Synthetic AAB containing 2 unaligned + 1 aligned 64-bit .so
        aab = make_aab(
            self.tmp / "app-release.aab",
            {
                "base/lib/arm64-v8a/libghostcodec.so": codec_4k_arm,
                "base/lib/arm64-v8a/libfastcipher.so": cipher_4k_arm,
                "base/lib/arm64-v8a/libhealthy.so": healthy_16k_arm,
            },
        )

        # Synthetic read-only Android project from bundled text fixtures
        project = self.tmp / "android-app"
        (project / "gradle").mkdir(parents=True)
        (project / "app").mkdir(parents=True)
        (project / "gradle" / "libs.versions.toml").write_text(
            (FIXTURES / "libs.versions.toml").read_text(encoding="utf-8"),
            encoding="utf-8",
        )
        (project / "app" / "build.gradle.kts").write_text(
            (FIXTURES / "app_build.gradle.kts").read_text(encoding="utf-8"),
            encoding="utf-8",
        )

        deps = self.tmp / "deps.txt"
        deps.write_text(
            (FIXTURES / "gradle_dependencies.txt").read_text(encoding="utf-8"),
            encoding="utf-8",
        )

        return {"aab": aab, "cache": cache, "project": project, "deps": deps}

    def test_aligned_apk_and_aab_return_exit_0(self):
        good_arm = make_elf64(machine=ARM64_MACHINE, alignment=16384, tag=b"ok-arm64")
        good_x64 = make_elf64(machine=X86_64_MACHINE, alignment=16384, tag=b"ok-x64")

        apk = make_apk(
            self.tmp / "aligned.apk",
            [
                ("lib/arm64-v8a/libok.so", good_arm, ZIP_STORED, 0),
                ("lib/x86_64/libok.so", good_x64, ZIP_DEFLATED, None),
            ],
        )
        res_apk = self.run_cli(str(apk))
        self.assertEqual(res_apk.returncode, 0, res_apk.stderr)
        data = json.loads(res_apk.stdout)
        self.assertEqual(data["status"], "aligned")
        self.assertEqual(data["unaligned_so_count"], 0)
        self.assertEqual(data["summary"]["checked_elf64_count"], 2)
        self.assertEqual(data["summary"]["aligned_so_count"], 2)
        self.assertEqual(data["attributions"], [])

        aab = make_aab(self.tmp / "aligned.aab", {"base/lib/arm64-v8a/libok.so": good_arm})
        res_aab = self.run_cli(str(aab))
        self.assertEqual(res_aab.returncode, 0, res_aab.stderr)
        aab_data = json.loads(res_aab.stdout)
        self.assertEqual(aab_data["status"], "aligned")
        self.assertEqual(aab_data["input"]["artifact_type"], "aab")

    def test_32bit_only_apk_returns_exit_0_with_zero_elf64_count(self):
        apk = make_apk(
            self.tmp / "arm32_only.apk",
            [("lib/armeabi-v7a/liblegacy32.so", b"\x7fELF\x01\x01\x01" + b"\x00" * 64, ZIP_DEFLATED, None)],
        )
        res = self.run_cli(str(apk))
        self.assertEqual(res.returncode, 0, res.stderr)
        data = json.loads(res.stdout)
        self.assertEqual(data["status"], "aligned")
        self.assertEqual(data["summary"]["checked_elf64_count"], 0)
        self.assertEqual(data["unaligned_so_count"], 0)

    def test_full_aab_attribution_chains_project_lines_and_upgrade_radar(self):
        env = self._build_full_scenario()
        before_project = self.snapshot_tree(env["project"])
        before_cache = self.snapshot_tree(env["cache"])

        res = self.run_cli(
            str(env["aab"]),
            "--deps",
            str(env["deps"]),
            "--gradle-cache",
            str(env["cache"]),
            "--project",
            str(env["project"]),
        )
        self.assertEqual(res.returncode, 1, res.stderr)
        data = json.loads(res.stdout)
        self.assertEqual(data["schema_version"], 1)
        self.assertEqual(data["tool"], "ghost-16k")
        self.assertEqual(data["status"], "unaligned")
        self.assertEqual(data["unaligned_so_count"], 2)
        self.assertEqual(data["summary"]["checked_elf64_count"], 3)
        self.assertEqual(data["summary"]["aligned_so_count"], 1)
        self.assertEqual(data["summary"]["attributed_count"], 2)
        self.assertEqual(data["summary"]["local_cache_upgrades_available"], 1)
        self.assertEqual(data["summary"]["scanned_aar_count"], 4)

        by_so = {a["so_name"]: a for a in data["attributions"]}
        self.assertEqual(set(by_so), {"libghostcodec.so", "libfastcipher.so"})

        # 1. libghostcodec.so -> exact SHA-256 -> 3-hop chain -> Version Catalog file:line -> upgrade verified in local cache
        codec = by_so["libghostcodec.so"]
        self.assertEqual(codec["min_p_align"], 4096)
        self.assertEqual(codec["match_confidence"], "exact_sha256")
        self.assertEqual(codec["owner_coordinate"], "com.legacy.codec:native-codec:1.4.2")
        self.assertEqual(
            codec["dependency_chain"],
            [
                "com.acme.media:video-kit:3.2.0",
                "com.acme.media:transcoder-core:2.0.1",
                "com.legacy.codec:native-codec:1.4.2",
            ],
        )
        self.assertEqual(codec["dependency_configuration"], "releaseRuntimeClasspath")
        self.assertTrue(codec["project_declaration"]["found"])
        self.assertEqual(codec["project_declaration"]["primary"]["file"], "app/build.gradle.kts")
        self.assertEqual(codec["project_declaration"]["primary"]["line"], 18)
        self.assertEqual(codec["project_declaration"]["primary"]["kind"], "version_catalog_usage")
        loc_files = {(loc["file"], loc["kind"]) for loc in codec["project_declaration"]["locations"]}
        self.assertIn(("gradle/libs.versions.toml", "version_catalog_library"), loc_files)
        self.assertIn(("gradle/libs.versions.toml", "version_catalog_version"), loc_files)

        upg_codec = codec["local_cache_upgrade"]
        self.assertEqual(upg_codec["recommendation"], "upgrade_verified_in_local_cache")
        self.assertEqual(upg_codec["current_version"], "1.4.2")
        self.assertEqual(upg_codec["target_version"], "2.1.0")
        self.assertEqual(upg_codec["target_coordinate"], "com.legacy.codec:native-codec:2.1.0")
        self.assertTrue(upg_codec["all_64bit_so_aligned_16kb"])
        self.assertEqual(upg_codec["verified_so_count"], 2)

        # 2. libfastcipher.so -> exact SHA-256 -> 3-hop chain -> direct build.gradle.kts line -> vendor/exclude (0.9.9 still 4KB!)
        cipher = by_so["libfastcipher.so"]
        self.assertEqual(cipher["owner_coordinate"], "com.legacy.crypto:fast-cipher:0.9.8")
        self.assertEqual(
            cipher["dependency_chain"],
            [
                "com.vendor.analytics:pulse-sdk:4.1.0",
                "com.vendor.analytics:pulse-core:4.1.0",
                "com.legacy.crypto:fast-cipher:0.9.8",
            ],
        )
        self.assertTrue(cipher["project_declaration"]["found"])
        self.assertEqual(cipher["project_declaration"]["primary"]["file"], "app/build.gradle.kts")
        self.assertEqual(cipher["project_declaration"]["primary"]["line"], 19)
        self.assertEqual(cipher["project_declaration"]["primary"]["kind"], "direct_gradle_declaration")
        upg_cipher = cipher["local_cache_upgrade"]
        self.assertEqual(upg_cipher["recommendation"], "check_vendor_release_or_exclude")
        self.assertIsNone(upg_cipher["target_version"])
        self.assertIn('exclude(group = "com.legacy.crypto", module = "fast-cipher")', upg_cipher["action_snippet"])

        # Strictly read-only guarantee
        self.assertEqual(self.snapshot_tree(env["project"]), before_project)
        self.assertEqual(self.snapshot_tree(env["cache"]), before_cache)

    def test_filename_abi_fallback_when_so_bytes_differ(self):
        apk_so = make_elf64(machine=ARM64_MACHINE, alignment=4096, tag=b"stripped-in-apk")
        aar_so = make_elf64(machine=ARM64_MACHINE, alignment=4096, tag=b"unstripped-in-aar-extra")

        apk = make_apk(self.tmp / "stripped.apk", [("lib/arm64-v8a/libstripped.so", apk_so, ZIP_DEFLATED, None)])
        aar_dir = self.tmp / "flat-aars"
        make_aar(
            aar_dir / "com.example.native__stripped-sdk__1.0.0.aar",
            {"jni/arm64-v8a/libstripped.so": aar_so},
        )

        res = self.run_cli(str(apk), "--aar-dir", str(aar_dir))
        self.assertEqual(res.returncode, 1, res.stderr)
        data = json.loads(res.stdout)
        self.assertEqual(data["unaligned_so_count"], 1)
        attr = data["attributions"][0]
        self.assertEqual(attr["owner_coordinate"], "com.example.native:stripped-sdk:1.0.0")
        self.assertEqual(attr["match_confidence"], "filename_abi_fallback")

    def test_page_size_report_with_lockfile_and_pom_properties_aar_dir(self):
        bad_so = make_elf64(machine=ARM64_MACHINE, alignment=4096, tag=b"codec-from-report")
        good_so = make_elf64(machine=ARM64_MACHINE, alignment=16384, tag=b"codec-upgraded")

        apk = make_apk(
            self.tmp / "report-src.apk",
            [("lib/arm64-v8a/libghostcodec.so", bad_so, ZIP_DEFLATED, None)],
        )
        # Generate a real check_apk.py JSON report if check_apk.py is present
        self.assertTrue(CHECK_APK.is_file())
        chk = subprocess.run(
            [sys.executable, "-I", "-B", str(CHECK_APK), "--", str(apk)],
            capture_output=True,
            text=True,
            encoding="utf-8",
            timeout=30,
        )
        self.assertEqual(chk.returncode, 1, chk.stderr)
        report_json = self.tmp / "apk-page-size-report.json"
        report_json.write_text(chk.stdout, encoding="utf-8")

        aar_dir = self.tmp / "local-aars"
        make_aar(
            aar_dir / "old-codec.aar",
            {"jni/arm64-v8a/libghostcodec.so": bad_so},
            pom_coord="com.legacy.codec:native-codec:1.4.2",
        )
        make_aar(
            aar_dir / "new-codec.aar",
            {"jni/arm64-v8a/libghostcodec.so": good_so},
            pom_coord="com.legacy.codec:native-codec:2.0.0",
        )
        lockfile = self.tmp / "gradle.lockfile"
        lockfile.write_text(
            (FIXTURES / "gradle.lockfile").read_text(encoding="utf-8"),
            encoding="utf-8",
        )

        res = self.run_cli(
            "--page-size-report",
            str(report_json),
            "--deps",
            str(lockfile),
            "--aar-dir",
            str(aar_dir),
            "--format",
            "json",
        )
        self.assertEqual(res.returncode, 1, res.stderr)
        data = json.loads(res.stdout)
        self.assertEqual(data["input"]["mode"], "page_size_report")
        self.assertEqual(data["unaligned_so_count"], 1)
        attr = data["attributions"][0]
        self.assertEqual(attr["owner_coordinate"], "com.legacy.codec:native-codec:1.4.2")
        self.assertEqual(attr["match_confidence"], "filename_abi_fallback")
        self.assertEqual(attr["local_cache_upgrade"]["recommendation"], "upgrade_verified_in_local_cache")
        self.assertEqual(attr["local_cache_upgrade"]["target_version"], "2.0.0")

    def test_uncompressed_apk_zip_offset_misalignment_flagged(self):
        elf16k = make_elf64(machine=ARM64_MACHINE, alignment=16384, tag=b"elf-ok-zip-bad")
        # Force stored data offset modulo 16384 == 4096 (not 16KB aligned!)
        apk = make_apk(
            self.tmp / "zip-misaligned.apk",
            [("lib/arm64-v8a/libzipbad.so", elf16k, ZIP_STORED, 4096)],
        )
        res = self.run_cli(str(apk))
        self.assertEqual(res.returncode, 1, res.stderr)
        data = json.loads(res.stdout)
        self.assertEqual(data["unaligned_so_count"], 1)
        attr = data["attributions"][0]
        self.assertEqual(attr["elf_status"], "pass")
        self.assertEqual(attr["zip_status"], "fail")
        self.assertEqual(attr["zip_data_offset"] % 16384, 4096)

    def test_markdown_and_create_only_out_file_and_dir_guards(self):
        env = self._build_full_scenario()

        # 1. Markdown stdout + create-only .md file
        out_md = self.tmp / "ghost-report.md"
        res_md = self.run_cli(
            str(env["aab"]),
            "--deps",
            str(env["deps"]),
            "--gradle-cache",
            str(env["cache"]),
            "--project",
            str(env["project"]),
            "--format",
            "markdown",
            "--out",
            str(out_md),
        )
        self.assertEqual(res_md.returncode, 1, res_md.stderr)
        self.assertIn("# Ghost-16K Attribution Report [UNALIGNED]", res_md.stdout)
        self.assertIn("upgrade_verified_in_local_cache", res_md.stdout)
        self.assertTrue(out_md.is_file())
        self.assertEqual(out_md.read_text(encoding="utf-8"), res_md.stdout)

        # 2. Existing --out file must fail with exit 2 and remain untouched
        sentinel = out_md.read_text(encoding="utf-8")
        res_dup = self.run_cli(str(env["aab"]), "--out", str(out_md))
        self.assertEqual(res_dup.returncode, 2)
        self.assertEqual(json.loads(res_dup.stdout)["status"], "unable")
        self.assertEqual(out_md.read_text(encoding="utf-8"), sentinel)

        # 3. Create-only directory output writes both report.json and report.md
        out_dir = self.tmp / "ghost-report-dir"
        res_dir = self.run_cli(str(env["aab"]), "--out", str(out_dir))
        self.assertEqual(res_dir.returncode, 1, res_dir.stderr)
        self.assertTrue((out_dir / "report.json").is_file())
        self.assertTrue((out_dir / "report.md").is_file())

        # 4. Existing --out directory must fail with exit 2
        res_dir_dup = self.run_cli(str(env["aab"]), "--out", str(out_dir))
        self.assertEqual(res_dir_dup.returncode, 2)

        # 5. --out inside --project must fail with exit 2
        res_inside = self.run_cli(
            str(env["aab"]),
            "--project",
            str(env["project"]),
            "--out",
            str(env["project"] / "leak.json"),
        )
        self.assertEqual(res_inside.returncode, 2)
        self.assertFalse((env["project"] / "leak.json").exists())

    def test_host_path_redaction_and_error_exit_2_cases(self):
        # Missing target -> exit 2
        r0 = self.run_cli()
        self.assertEqual(r0.returncode, 2)
        self.assertEqual(json.loads(r0.stdout)["status"], "unable")

        # Both artifact and --page-size-report -> exit 2
        r1 = self.run_cli(str(self.tmp / "a.apk"), "--page-size-report", str(self.tmp / "r.json"))
        self.assertEqual(r1.returncode, 2)

        # Host path redaction in error message
        fake_user_path = r"C:\Users\SecretDevName\builds\missing.apk"
        r2 = self.run_cli(fake_user_path)
        self.assertEqual(r2.returncode, 2)
        self.assertNotIn("SecretDevName", r2.stdout)
        self.assertNotIn("SecretDevName", r2.stderr)
        self.assertIn("<USER_HOME>", r2.stdout)

        # Parent traversal rejected
        r3 = self.run_cli("../escape.apk")
        self.assertEqual(r3.returncode, 2)

        # Corrupt ZIP rejected
        bad = self.tmp / "corrupt.apk"
        bad.write_bytes(b"not a zip archive")
        r4 = self.run_cli(str(bad))
        self.assertEqual(r4.returncode, 2)

    def test_omitted_subtree_star_marker_expansion(self):
        """Ensure (*) omitted Gradle subtree still resolves transitive chain."""
        deps = self.tmp / "star_deps.txt"
        deps.write_text(
            "releaseRuntimeClasspath - Runtime classpath\n"
            "+--- com.first:alpha:1.0.0\n"
            "|    \\--- com.shared:mid:2.0.0\n"
            "|         \\--- com.deep:ghost-native:0.5.0\n"
            "\\--- com.second:beta:1.0.0\n"
            "     \\--- com.shared:mid:1.8.0 -> 2.0.0 (*)\n",
            encoding="utf-8",
        )
        ghost_4k = make_elf64(machine=ARM64_MACHINE, alignment=4096, tag=b"ghost-0.5.0")
        apk = make_apk(self.tmp / "star.apk", [("lib/arm64-v8a/libdeep.so", ghost_4k, ZIP_DEFLATED, None)])
        cache = self.tmp / "cache"
        make_aar(
            cache / "modules-2" / "files-2.1" / "com.deep" / "ghost-native" / "0.5.0" / "hash1" / "ghost-native-0.5.0.aar",
            {"jni/arm64-v8a/libdeep.so": ghost_4k},
        )
        res = self.run_cli(str(apk), "--deps", str(deps), "--gradle-cache", str(cache))
        self.assertEqual(res.returncode, 1, res.stderr)
        data = json.loads(res.stdout)
        self.assertEqual(
            data["attributions"][0]["dependency_chain"],
            ["com.first:alpha:1.0.0", "com.shared:mid:2.0.0", "com.deep:ghost-native:0.5.0"],
        )


if __name__ == "__main__":
    unittest.main()
