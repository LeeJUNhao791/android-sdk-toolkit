#!/usr/bin/env python3
"""Self-contained 100% offline synthetic fixture demo for Ghost-16K.

Dynamically generates synthetic ELF64 4 KB & 16 KB `.so` binaries, synthetic
Gradle cache AARs (`modules-2/files-2.1/...`), and a synthetic `.aab` inside a
temporary directory (zero committed binaries!), pairs them with the text-only
fixtures under `skills/ghost-16k/fixtures/`, and executes the real
`skills/ghost-16k/scripts/ghost_16k.py` CLI to demonstrate:

  1. Pure-stdlib AAB ELF64 scan -> 2 unaligned 4 KB `.so` vs 1 aligned 16 KB `.so`
  2. Full 3-hop transitive Maven dependency chains + read-only `file:line` hits
  3. Local Cache Upgrade Radar (`upgrade_verified_in_local_cache` vs `exclude`)
  4. Compact `--format markdown` attribution report ready for PRs or coding agents

Optional flags (for regenerating docs assets offline):
  --save-transcript <path>   Save the captured real CLI output transcript
  --render-gif <path>        Render a 15-second dark-terminal GIF (requires Pillow)
"""

from __future__ import annotations

import argparse
import json
from pathlib import Path
import struct
import subprocess
import sys
import tempfile
import time
from zipfile import ZIP_DEFLATED, ZipFile

SKILL_DIR = Path(__file__).resolve().parent.parent
SCRIPT = SKILL_DIR / "scripts" / "ghost_16k.py"
FIXTURES = SKILL_DIR / "fixtures"

ARM64_MACHINE = 183
X86_64_MACHINE = 62
ELF64_HEADER = struct.Struct("<16sHHIQQQIHHHHHH")
ELF64_PHDR = struct.Struct("<II6Q")


def _make_elf64(*, machine: int, alignment: int, tag: bytes) -> bytes:
    ehsize = ELF64_HEADER.size
    phentsize = ELF64_PHDR.size
    payload = b"\x00" * 64 + tag
    total = ehsize + phentsize + len(payload)
    ident = b"\x7fELF\x02\x01\x01" + b"\x00" * 9
    header = ELF64_HEADER.pack(
        ident, 3, machine, 1, 0, ehsize, 0, 0, ehsize, phentsize, 1, 0, 0, 0
    )
    phdr = ELF64_PHDR.pack(1, 5, 0, 0, 0, total, total, alignment)
    return header + phdr + payload


def _make_aar(path: Path, entries: dict[str, bytes]) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    with ZipFile(path, "w", compression=ZIP_DEFLATED) as zf:
        zf.writestr("AndroidManifest.xml", '<manifest package="com.synthetic.demo"/>')
        for name, data in entries.items():
            zf.writestr(name, data)


def _make_aab(path: Path, entries: dict[str, bytes]) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    with ZipFile(path, "w", compression=ZIP_DEFLATED) as zf:
        zf.writestr("BundleConfig.pb", b"\x08\x01")
        zf.writestr("base/manifest/AndroidManifest.xml", b"<manifest/>")
        for name, data in entries.items():
            zf.writestr(name, data)


def _run_cli(*args: str) -> tuple[subprocess.CompletedProcess[str], float]:
    t0 = time.perf_counter()
    proc = subprocess.run(
        [sys.executable, "-I", "-B", str(SCRIPT), *args],
        capture_output=True,
        text=True,
        encoding="utf-8",
        check=False,
    )
    return proc, (time.perf_counter() - t0) * 1000.0


def _build_demo_workspace(tmp_path: Path) -> dict[str, Path]:
    codec_4k = _make_elf64(machine=ARM64_MACHINE, alignment=4096, tag=b"native-codec-1.4.2-arm64")
    codec_16k_arm = _make_elf64(machine=ARM64_MACHINE, alignment=16384, tag=b"native-codec-2.1.0-arm64")
    codec_16k_x64 = _make_elf64(machine=X86_64_MACHINE, alignment=16384, tag=b"native-codec-2.1.0-x64")
    cipher_4k = _make_elf64(machine=ARM64_MACHINE, alignment=4096, tag=b"fast-cipher-0.9.8-arm64")
    cipher_still_4k = _make_elf64(machine=ARM64_MACHINE, alignment=4096, tag=b"fast-cipher-0.9.9-arm64")
    healthy_16k = _make_elf64(machine=ARM64_MACHINE, alignment=16384, tag=b"core-engine-16k-arm64")

    cache_dir = tmp_path / "gradle-caches"
    f21 = cache_dir / "modules-2" / "files-2.1"
    _make_aar(
        f21 / "com.legacy.codec" / "native-codec" / "1.4.2" / "8a1c0001" / "native-codec-1.4.2.aar",
        {"jni/arm64-v8a/libghostcodec.so": codec_4k},
    )
    _make_aar(
        f21 / "com.legacy.codec" / "native-codec" / "2.1.0" / "9b2d0002" / "native-codec-2.1.0.aar",
        {
            "jni/arm64-v8a/libghostcodec.so": codec_16k_arm,
            "jni/x86_64/libghostcodec.so": codec_16k_x64,
        },
    )
    _make_aar(
        f21 / "com.legacy.crypto" / "fast-cipher" / "0.9.8" / "7c3e0003" / "fast-cipher-0.9.8.aar",
        {"jni/arm64-v8a/libfastcipher.so": cipher_4k},
    )
    _make_aar(
        f21 / "com.legacy.crypto" / "fast-cipher" / "0.9.9" / "6d4f0004" / "fast-cipher-0.9.9.aar",
        {"jni/arm64-v8a/libfastcipher.so": cipher_still_4k},
    )

    aab_path = tmp_path / "app-release.aab"
    _make_aab(
        aab_path,
        {
            "base/lib/arm64-v8a/libghostcodec.so": codec_4k,
            "base/lib/arm64-v8a/libfastcipher.so": cipher_4k,
            "base/lib/arm64-v8a/libcoreengine.so": healthy_16k,
        },
    )

    project_dir = tmp_path / "synthetic-android-app"
    (project_dir / "gradle").mkdir(parents=True)
    (project_dir / "app").mkdir(parents=True)
    (project_dir / "gradle" / "libs.versions.toml").write_text(
        (FIXTURES / "libs.versions.toml").read_text(encoding="utf-8"), encoding="utf-8"
    )
    (project_dir / "app" / "build.gradle.kts").write_text(
        (FIXTURES / "app_build.gradle.kts").read_text(encoding="utf-8"), encoding="utf-8"
    )

    deps_path = tmp_path / "deps.txt"
    deps_path.write_text(
        (FIXTURES / "gradle_dependencies.txt").read_text(encoding="utf-8"), encoding="utf-8"
    )

    return {
        "aab": aab_path,
        "cache": cache_dir,
        "project": project_dir,
        "deps": deps_path,
    }


def _render_demo_gif(gif_path: Path, report: dict, md_lines: list[str], ms_json: float, ms_md: float) -> None:
    """Render a crisp 1020x460 15.0-second dark-terminal GIF from real CLI output."""
    from PIL import Image, ImageDraw, ImageFont  # Optional, only when --render-gif is used

    width, height = 1020, 460
    bg = (15, 23, 42)          # Slate 900
    chrome = (30, 41, 59)      # Slate 800
    border = (51, 65, 85)      # Slate 700
    fg = (226, 232, 240)       # Slate 200
    dim = (148, 163, 184)      # Slate 400
    cyan = (56, 189, 248)      # Sky 400
    green = (74, 222, 128)     # Green 400
    red = (248, 113, 113)      # Red 400
    amber = (251, 191, 36)     # Amber 400
    purple = (192, 132, 252)   # Purple 400

    def _load_font(size: int):
        for candidate in (
            "C:/Windows/Fonts/consola.ttf",
            "C:/Windows/Fonts/lucon.ttf",
            "/usr/share/fonts/truetype/dejavu/DejaVuSansMono.ttf",
        ):
            if Path(candidate).is_file():
                return ImageFont.truetype(candidate, size)
        return ImageFont.load_default()

    font = _load_font(14)
    font_title = _load_font(13)

    by_so = {a["so_name"]: a for a in report["attributions"]}
    codec = by_so["libghostcodec.so"]
    cipher = by_so["libfastcipher.so"]
    summary = report["summary"]

    # Build scenes matching real CLI output (total duration = 15,000 ms across 26 frames)
    scene1: list[tuple[str, tuple[int, int, int]]] = [
        ("$ python -I -B skills/ghost-16k/scripts/ghost_16k.py app-release.aab \\", cyan),
        ("    --deps deps.txt --gradle-cache ~/.gradle/caches --project ./app-repo", cyan),
        ("", fg),
        (
            f"[1/2] Pure-stdlib ELF64 scan + Gradle cache attribution  (exit=1, {ms_json:.1f} ms)",
            amber,
        ),
        (
            f"  Target AAB       : app-release.aab | 64-bit .so={summary['checked_elf64_count']} "
            f"| aligned={summary['aligned_so_count']} | UNALIGNED={summary['unaligned_so_count']}",
            fg,
        ),
        (
            f"  Local cache scan : {summary['scanned_aar_count']} AARs (read-only) | "
            f"attributed={summary['attributed_count']}/{summary['unaligned_so_count']} | "
            f"verified upgrades={summary['local_cache_upgrades_available']}",
            dim,
        ),
        ("", fg),
        (f"  [FAIL #1] {codec['so_path']}  (p_align={codec['min_p_align']}, match={codec['match_confidence']})", red),
        (f"    Owner   : {codec['owner_coordinate']}", fg),
        (f"    Chain   : {' -> '.join(codec['dependency_chain'])}", purple),
        (
            f"    Project : {codec['project_declaration']['primary']['file']}:"
            f"{codec['project_declaration']['primary']['line']}  "
            f"({codec['project_declaration']['primary']['snippet']})",
            cyan,
        ),
        (
            f"    Radar   : UPGRADE_VERIFIED_IN_LOCAL_CACHE -> {codec['local_cache_upgrade']['target_coordinate']} "
            f"({codec['local_cache_upgrade']['verified_so_count']}/2 64-bit .so aligned 16 KB!)",
            green,
        ),
        ("", fg),
        (f"  [FAIL #2] {cipher['so_path']}  (p_align={cipher['min_p_align']}, match={cipher['match_confidence']})", red),
        (f"    Owner   : {cipher['owner_coordinate']}", fg),
        (f"    Chain   : {' -> '.join(cipher['dependency_chain'])}", purple),
        (
            f"    Project : {cipher['project_declaration']['primary']['file']}:"
            f"{cipher['project_declaration']['primary']['line']}  "
            f"({cipher['project_declaration']['primary']['snippet']})",
            cyan,
        ),
        (
            "    Radar   : CHECK_VENDOR_RELEASE_OR_EXCLUDE (0.9.9 in cache still 4 KB; exclude snippet emitted)",
            amber,
        ),
    ]

    scene2: list[tuple[str, tuple[int, int, int]]] = [
        ("$ python -I -B skills/ghost-16k/scripts/ghost_16k.py app-release.aab ... --format markdown", cyan),
        (f"[2/2] Markdown Attribution Report  (exit=1, {ms_md:.1f} ms)  |  0 network calls, 0 edits", amber),
        ("", fg),
    ]
    for raw in md_lines[:15]:
        color = fg
        if raw.startswith("#"):
            color = cyan
        elif raw.startswith("1.") or raw.startswith("2."):
            color = red
        elif "upgrade_verified_in_local_cache" in raw:
            color = green
        elif "check_vendor_release_or_exclude" in raw:
            color = amber
        elif "Dependency chain" in raw:
            color = purple
        elif raw.startswith("- Boundaries"):
            color = dim
        scene2.append((raw[:108], color))

    def _draw_frame(
        lines: list[tuple[str, tuple[int, int, int]]],
        visible: int,
        progress: float,
        footer: str,
    ) -> Image.Image:
        img = Image.new("RGB", (width, height), bg)
        draw = ImageDraw.Draw(img)
        # Window chrome
        draw.rectangle([0, 0, width, 34], fill=chrome)
        draw.line([0, 34, width, 34], fill=border, width=1)
        draw.ellipse([14, 11, 26, 23], fill=(239, 68, 68))
        draw.ellipse([34, 11, 46, 23], fill=(245, 158, 11))
        draw.ellipse([54, 11, 66, 23], fill=(34, 197, 94))
        draw.text(
            (84, 9),
            "ghost-16k v0.17.0 — Offline 16 KB Ghost-Dependency Attributor (Synthetic AAB + Cache Demo)",
            fill=fg,
            font=font_title,
        )

        y = 48
        for text, color in lines[:visible]:
            if text:
                draw.text((20, y), text, fill=color, font=font)
            y += 20

        # Footer status bar
        draw.rectangle([0, height - 30, width, height], fill=chrome)
        draw.line([0, height - 30, width, height - 30], fill=border, width=1)
        draw.text((20, height - 22), footer, fill=dim, font=font_title)
        bar_w = int(width * max(0.0, min(1.0, progress)))
        draw.rectangle([0, height - 3, bar_w, height], fill=cyan)
        return img.quantize(colors=64, method=Image.Quantize.MEDIANCUT)

    frames: list[Image.Image] = []
    durations: list[int] = []

    # 16 frames for Scene 1 (total 9,000 ms)
    s1_steps = [2, 4, 6, 8, 9, 10, 11, 12, 14, 15, 16, 17, 18, 18, 18, 18]
    s1_durs = [350, 350, 350, 350, 350, 350, 400, 500, 350, 350, 350, 400, 600, 950, 1450, 1550]
    for idx, (vis, dur) in enumerate(zip(s1_steps, s1_durs)):
        prog = (idx + 1) / 26.0
        frames.append(
            _draw_frame(
                scene1,
                vis,
                prog,
                "Offline stdlib ELF64 + Gradle cache scan | Zero network | Zero project edits | Host paths -> <USER_HOME>",
            )
        )
        durations.append(dur)

    # 10 frames for Scene 2 (total 6,000 ms -> grand total 15,000 ms, 26 frames)
    total_s2 = len(scene2)
    s2_steps = [2, 5, 8, 11, 14, total_s2, total_s2, total_s2, total_s2, total_s2]
    s2_durs = [350, 350, 350, 350, 400, 600, 800, 900, 950, 950]
    for idx, (vis, dur) in enumerate(zip(s2_steps, s2_durs)):
        prog = (16 + idx + 1) / 26.0
        frames.append(
            _draw_frame(
                scene2,
                vis,
                prog,
                "android-sdk-toolkit v0.17.0 | skills/ghost-16k/examples/run_demo.py | 15s offline demo",
            )
        )
        durations.append(dur)

    assert sum(durations) == 15000 and len(frames) == 26
    gif_path.parent.mkdir(parents=True, exist_ok=True)
    frames[0].save(
        gif_path,
        save_all=True,
        append_images=frames[1:],
        duration=durations,
        loop=0,
        optimize=True,
    )


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Run 100% offline Ghost-16K synthetic demo.")
    parser.add_argument("--save-transcript", type=Path, default=None, help="Save captured transcript to file.")
    parser.add_argument("--render-gif", type=Path, default=None, help="Render 15s offline demo GIF (requires Pillow).")
    args = parser.parse_args(argv)

    with tempfile.TemporaryDirectory(prefix="ghost_16k_demo_") as tmp:
        ws = _build_demo_workspace(Path(tmp))

        lines: list[str] = [
            "=== Ghost-16K offline demo (synthetic AAB + Gradle cache + deps tree + project) ===",
            "",
        ]

        # Step 1: Full JSON attribution + Local Cache Upgrade Radar
        proc1, ms1 = _run_cli(
            str(ws["aab"]),
            "--deps",
            str(ws["deps"]),
            "--gradle-cache",
            str(ws["cache"]),
            "--project",
            str(ws["project"]),
        )
        if proc1.returncode != 1:
            print(f"Unexpected exit code from step 1: {proc1.returncode}\n{proc1.stderr}", file=sys.stderr)
            return 1
        report = json.loads(proc1.stdout)
        summary = report["summary"]

        lines.append(
            f"[1/2] ghost_16k.py app-release.aab --deps deps.txt --gradle-cache <cache> --project <app>  "
            f"(exit={proc1.returncode}, {ms1:.1f} ms)"
        )
        lines.append(
            f"      64-bit .so scan  : checked={summary['checked_elf64_count']} | "
            f"aligned={summary['aligned_so_count']} | unaligned={summary['unaligned_so_count']}"
        )
        lines.append(
            f"      Cache attribution: scanned={summary['scanned_aar_count']} AARs | "
            f"attributed={summary['attributed_count']}/{summary['unaligned_so_count']} | "
            f"local_cache_upgrades={summary['local_cache_upgrades_available']}"
        )
        for idx, attr in enumerate(report["attributions"], start=1):
            prim = attr["project_declaration"]["primary"]
            upg = attr["local_cache_upgrade"]
            lines.append(
                f"      [{idx}] {attr['so_path']} (p_align={attr['min_p_align']}, match={attr['match_confidence']})"
            )
            lines.append(f"          Owner   : {attr['owner_coordinate']}")
            lines.append(
                f"          Chain   : {' -> '.join(attr['dependency_chain'])} [{attr['dependency_configuration']}]"
            )
            if prim:
                lines.append(f"          Project : {prim['file']}:{prim['line']} ({prim['snippet']})")
            if upg["recommendation"] == "upgrade_verified_in_local_cache":
                lines.append(
                    f"          Radar   : {upg['recommendation']} -> {upg['target_coordinate']} "
                    f"(all {upg['verified_so_count']} 64-bit .so aligned 16 KB)"
                )
            else:
                lines.append(f"          Radar   : {upg['recommendation']} (no 16 KB aligned upgrade in local cache)")
        lines.append("")

        # Step 2: Compact Markdown output
        proc2, ms2 = _run_cli(
            str(ws["aab"]),
            "--deps",
            str(ws["deps"]),
            "--gradle-cache",
            str(ws["cache"]),
            "--project",
            str(ws["project"]),
            "--format",
            "markdown",
        )
        if proc2.returncode != 1:
            print(f"Unexpected exit code from step 2: {proc2.returncode}\n{proc2.stderr}", file=sys.stderr)
            return 1
        md_lines = proc2.stdout.splitlines()
        lines.append(
            f"[2/2] ghost_16k.py app-release.aab ... --format markdown  (exit={proc2.returncode}, {ms2:.1f} ms)"
        )
        for ml in md_lines:
            lines.append(f"      | {ml}")
        lines.append("")
        lines.append(
            f"Total offline CLI time: {ms1 + ms2:.1f} ms "
            "(synthetic AAB/AAR generated in temp dir, zero committed binaries, zero network calls, zero edits)"
        )

        transcript = "\n".join(lines) + "\n"
        print(transcript, end="")

        if args.save_transcript is not None:
            args.save_transcript.parent.mkdir(parents=True, exist_ok=True)
            args.save_transcript.write_text(transcript, encoding="utf-8", newline="\n")

        if args.render_gif is not None:
            _render_demo_gif(args.render_gif, report, md_lines, ms1, ms2)

    return 0


if __name__ == "__main__":
    raise SystemExit(main())
