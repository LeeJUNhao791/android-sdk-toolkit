#!/usr/bin/env python3
"""Self-contained 100% offline synthetic fixture demo for so-clash.

Dynamically builds tiny synthetic ELF64 `arm64-v8a` `.so` files packed into
clashing and fixed `.aar` pairs inside a temporary directory (zero committed
binaries!), runs the real `skills/so-clash/scripts/so_clash.py` CLI for a
before/after check:

  1. Clashing pair (`so-clash-sdk-a.aar` + `so-clash-sdk-b.aar`):
     - SC101 (BLOCKING): mismatched `libc++_shared.so` (different SHA-256 & symbols)
     - SC202 (BLOCKING): missing `DT_NEEDED: libhelper.so`
  2. Fixed pair (`so-clash-sdk-a-fixed.aar` + `so-clash-sdk-b-fixed.aar`):
     - SC102 (INFO, exit=0): aligned `libc++_shared.so` -> provably safe `pickFirsts`

Optional flags (for regenerating docs assets offline):
  --save-transcript <path>   Save the captured real CLI output transcript
  --render-gif <path>        Render a 15-second dark-terminal GIF (requires Pillow)
"""

from __future__ import annotations

import argparse
import importlib.util
import json
from pathlib import Path
import subprocess
import sys
import tempfile
import time


SKILL_DIR = Path(__file__).resolve().parent.parent
SCRIPT = SKILL_DIR / "scripts" / "so_clash.py"
BUILDER = SKILL_DIR / "examples" / "build_fixtures.py"


def _load_builder():
    spec = importlib.util.spec_from_file_location("so_clash_build_fixtures", BUILDER)
    assert spec is not None and spec.loader is not None
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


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


def _render_demo_gif(
    gif_path: Path,
    clash_report: dict,
    fixed_report: dict,
    ms_clash: float,
    ms_fixed: float,
) -> None:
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

    cs = clash_report["summary"]
    sc101 = next(f for f in clash_report["findings"] if f["rule"] == "SC101")
    sc202 = next(f for f in clash_report["findings"] if f["rule"] == "SC202")
    d0 = sc101["details"]["pairwise_diffs"][0]
    va, vb = sc101["details"]["variants"][0], sc101["details"]["variants"][1]

    fs = fixed_report["summary"]
    pf0 = fixed_report["safe_pick_firsts"][0]

    scene1: list[tuple[str, tuple[int, int, int]]] = [
        ("$ python -I -B skills/so-clash/scripts/so_clash.py \\", cyan),
        ("    so-clash-sdk-a.aar so-clash-sdk-b.aar --format text", cyan),
        ("", fg),
        (
            f"[BEFORE] so-clash [CLASH]  exit=1  ({ms_clash:.1f} ms)  "
            f"inputs={cs['input_count']}  abis=arm64-v8a  libs={cs['library_entry_count']}",
            red,
        ),
        (
            f"  rules: SC101={cs['rule_counts']['SC101']}  SC102={cs['rule_counts']['SC102']}  "
            f"SC201={cs['rule_counts']['SC201']}  SC202={cs['rule_counts']['SC202']}  "
            f"SC203={cs['rule_counts']['SC203']}",
            dim,
        ),
        ("", fg),
        ("  [FAIL] SC101 (arm64-v8a)  Duplicate libc++_shared.so ABI drift!", red),
        (f"    {va['source']} : sha256={va['sha256'][:12]}...  syms={va['exported_symbol_count']}", fg),
        (f"    {vb['source']} : sha256={vb['sha256'][:12]}...  syms={vb['exported_symbol_count']}", fg),
        (
            f"    Diff: missing_from_a={d0['missing_from_a_count']}  "
            f"missing_from_b={d0['missing_from_b_count']}  soname_diff={d0['soname_diff']}",
            purple,
        ),
        (f"    Missing symbol: {', '.join(d0['missing_from_a'][:2])}", amber),
        ("    WARN: Do NOT blindly add pickFirsts — align SDK NDK versions first!", amber),
        ("", fg),
        ("  [FAIL] SC202 (arm64-v8a)  Missing DT_NEEDED dependency libhelper.so", red),
        (
            f"    {sc202['details']['source']} ({sc202['details']['so_name']}) requires "
            f"'{sc202['details']['missing_library']}' (not bundled or NDK allowlisted)",
            fg,
        ),
        ("    Risk: runtime UnsatisfiedLinkError when loading libsdk_a.so", amber),
    ]

    scene2: list[tuple[str, tuple[int, int, int]]] = [
        ("$ python -I -B skills/so-clash/scripts/so_clash.py \\", cyan),
        ("    so-clash-sdk-a-fixed.aar so-clash-sdk-b-fixed.aar --format markdown", cyan),
        ("", fg),
        (
            f"[AFTER]  so-clash [CLEAN]  exit=0  ({ms_fixed:.1f} ms)  "
            f"inputs={fs['input_count']}  abis=arm64-v8a  libs={fs['library_entry_count']}",
            green,
        ),
        (
            f"  rules: SC101={fs['rule_counts']['SC101']}  SC102={fs['rule_counts']['SC102']}  "
            f"SC201={fs['rule_counts']['SC201']}  SC202={fs['rule_counts']['SC202']}  "
            f"SC203={fs['rule_counts']['SC203']}  (blocking=0)",
            dim,
        ),
        ("", fg),
        (f"  [PASS] libhelper.so bundled for arm64-v8a -> DT_NEEDED resolved", green),
        (f"  [INFO] SC102 (arm64-v8a)  Safe duplicate {pf0['so_name']}", cyan),
        (f"    Identical SHA-256: {pf0['sha256'][:24]}... across both AARs", fg),
        ("", fg),
        ("  ## Provably Safe pickFirsts (Kotlin DSL)", purple),
        ("  android {", fg),
        ("      packaging {", fg),
        (f'          jniLibs {{ pickFirsts += "lib/{pf0["abi"]}/{pf0["so_name"]}" }}', green),
        ("      }", fg),
        ("  }", fg),
    ]

    def _draw_frame(
        lines: list[tuple[str, tuple[int, int, int]]],
        visible: int,
        progress: float,
        footer: str,
        bar_color: tuple[int, int, int],
    ) -> Image.Image:
        img = Image.new("RGB", (width, height), bg)
        draw = ImageDraw.Draw(img)
        draw.rectangle([0, 0, width, 34], fill=chrome)
        draw.line([0, 34, width, 34], fill=border, width=1)
        draw.ellipse([14, 11, 26, 23], fill=(239, 68, 68))
        draw.ellipse([34, 11, 46, 23], fill=(245, 158, 11))
        draw.ellipse([54, 11, 66, 23], fill=(34, 197, 94))
        draw.text(
            (84, 9),
            "so-clash v0.18.0 — Offline Native .so Clash & Link-Risk Analyzer (Synthetic AAR Demo)",
            fill=fg,
            font=font_title,
        )

        y = 48
        for text, color in lines[:visible]:
            if text:
                draw.text((20, y), text, fill=color, font=font)
            y += 22

        draw.rectangle([0, height - 30, width, height], fill=chrome)
        draw.line([0, height - 30, width, height - 30], fill=border, width=1)
        draw.text((20, height - 22), footer, fill=dim, font=font_title)
        bar_w = int(width * max(0.0, min(1.0, progress)))
        draw.rectangle([0, height - 3, bar_w, height], fill=bar_color)
        return img.quantize(colors=64, method=Image.Quantize.MEDIANCUT)

    frames: list[Image.Image] = []
    durations: list[int] = []

    # 15 frames for Scene 1 (8,500 ms)
    s1_steps = [2, 4, 5, 7, 8, 9, 10, 11, 12, 14, 15, 16, 16, 16, 16]
    s1_durs = [350, 350, 350, 400, 350, 350, 400, 400, 500, 450, 450, 600, 1000, 1300, 1250]
    for idx, (vis, dur) in enumerate(zip(s1_steps, s1_durs)):
        prog = (idx + 1) / 26.0
        frames.append(
            _draw_frame(
                scene1,
                vis,
                prog,
                "Pure Python stdlib ELF64/ELF32 parser | Zero network | Zero native code executed | Fail-closed ZIP guards",
                red,
            )
        )
        durations.append(dur)

    # 11 frames for Scene 2 (6,500 ms -> total 15,000 ms, 26 frames)
    s2_steps = [2, 4, 5, 7, 8, 9, 11, 14, 16, 16, 16]
    s2_durs = [350, 350, 350, 400, 350, 400, 450, 550, 900, 1200, 1200]
    for idx, (vis, dur) in enumerate(zip(s2_steps, s2_durs)):
        prog = (15 + idx + 1) / 26.0
        frames.append(
            _draw_frame(
                scene2,
                vis,
                prog,
                "android-sdk-toolkit v0.18.0 | skills/so-clash/examples/run_demo.py | 15s offline demo",
                green,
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
    parser = argparse.ArgumentParser(description="Run 100% offline so-clash synthetic demo.")
    parser.add_argument("--save-transcript", type=Path, default=None, help="Save captured transcript to file.")
    parser.add_argument("--render-gif", type=Path, default=None, help="Render 15s offline demo GIF (requires Pillow).")
    args = parser.parse_args(argv)

    builder = _load_builder()
    with tempfile.TemporaryDirectory(prefix="so_clash_demo_") as tmp:
        paths = builder.generate_demo_aars(Path(tmp))

        clash_json_proc, ms_clash = _run_cli(str(paths["clash_a"]), str(paths["clash_b"]))
        if clash_json_proc.returncode != 1:
            print(f"Unexpected clash exit code: {clash_json_proc.returncode}\n{clash_json_proc.stderr}", file=sys.stderr)
            return 1
        clash_report = json.loads(clash_json_proc.stdout)

        clash_text_proc, _ = _run_cli(str(paths["clash_a"]), str(paths["clash_b"]), "--format", "text")
        fixed_json_proc, ms_fixed = _run_cli(str(paths["fixed_a"]), str(paths["fixed_b"]))
        if fixed_json_proc.returncode != 0:
            print(f"Unexpected fixed exit code: {fixed_json_proc.returncode}\n{fixed_json_proc.stderr}", file=sys.stderr)
            return 1
        fixed_report = json.loads(fixed_json_proc.stdout)
        fixed_md_proc, _ = _run_cli(str(paths["fixed_a"]), str(paths["fixed_b"]), "--format", "markdown")

        lines = [
            "=== so-clash offline demo (synthetic ELF64 arm64-v8a AAR pairs) ===",
            "",
            f"[1/2] BEFORE: so_clash.py so-clash-sdk-a.aar so-clash-sdk-b.aar --format text  (exit={clash_json_proc.returncode}, {ms_clash:.1f} ms)",
            *[f"      {ln}" for ln in clash_text_proc.stdout.rstrip().splitlines()],
            "",
            f"[2/2] AFTER:  so_clash.py so-clash-sdk-a-fixed.aar so-clash-sdk-b-fixed.aar --format markdown  (exit={fixed_json_proc.returncode}, {ms_fixed:.1f} ms)",
            *[f"      | {ln}" for ln in fixed_md_proc.stdout.rstrip().splitlines()],
            "",
            f"Total offline CLI time: {ms_clash + ms_fixed:.1f} ms (zero committed binaries, zero network, zero edits)",
        ]
        transcript = "\n".join(lines) + "\n"
        print(transcript, end="")

        if args.save_transcript is not None:
            args.save_transcript.parent.mkdir(parents=True, exist_ok=True)
            args.save_transcript.write_text(transcript, encoding="utf-8", newline="\n")

        if args.render_gif is not None:
            _render_demo_gif(args.render_gif, clash_report, fixed_report, ms_clash, ms_fixed)

    return 0


if __name__ == "__main__":
    raise SystemExit(main())
