#!/usr/bin/env python3
"""Self-contained 100% offline synthetic fixture demo for kmp-16k.

Dynamically builds synthetic AGP 9.0 + KMP projects and `.aab` bundles (with
real binary protobuf `BundleConfig.pb` and synthetic ELF64 `arm64-v8a` `.so`
files) inside a temporary directory (zero committed binaries!), runs the real
`skills/kmp-16k/scripts/kmp_16k.py` CLI for a before/after delivery gate check:

  1. BEFORE (`kmp-app-before/` + `kmp-app-before.aab`, exit=1):
     - KM101: co-applied KMP + com.android.application
     - KM102: android.enableLegacyVariantApi=true escape-hatch debt
     - KM103: AGP 9.0.0 paired with Kotlin 2.0.21 and NDK 26.3
     - KM201: cinterop .def missing 16 KB linkerOpts & NDK < r27
     - KM202: ELF64 PT_LOAD p_align=4096 (< 16384)
     - KM301: BundleConfig.pb uncompress_native_libraries=false, PAGE_ALIGNMENT_4K
     - KM302: base/lib/arm64-v8a/libkmpcrypto.so stored ZIP_DEFLATED
     - KM303: packaging.jniLibs.useLegacyPackaging = true
  2. AFTER (`kmp-app-after/` + `kmp-app-after.aab`, exit=0):
     - Clean AGP 9.0 + com.android.kotlin.multiplatform.library split, Kotlin 2.1.20,
       NDK 28.2, 16 KB linkerOpts/ELF64, BundleConfig.pb PAGE_ALIGNMENT_16K, and
       16 KB-aligned ZIP_STORED .so.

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
SCRIPT = SKILL_DIR / "scripts" / "kmp_16k.py"
BUILDER = SKILL_DIR / "examples" / "build_fixtures.py"


def _load_builder():
    spec = importlib.util.spec_from_file_location("kmp_16k_build_fixtures", BUILDER)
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
    before_report: dict,
    after_report: dict,
    ms_before: float,
    ms_after: float,
) -> None:
    """Render a crisp 1040x480 15.0-second dark-terminal GIF from real CLI output."""
    from PIL import Image, ImageDraw, ImageFont  # Optional, only when --render-gif is used

    width, height = 1040, 480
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

    bs = before_report["summary"]
    brc = bs["rule_counts"]
    bv = before_report["versions"]
    bbc = before_report["bundle_config"]
    bunl = bbc["uncompress_native_libraries"]

    asum = after_report["summary"]
    av = after_report["versions"]
    abc = after_report["bundle_config"]
    aunl = abc["uncompress_native_libraries"]
    aelf = after_report["elf64_libraries"][0]

    scene1: list[tuple[str, tuple[int, int, int]]] = [
        ("$ python -I -B skills/kmp-16k/scripts/kmp_16k.py \\", cyan),
        ("    kmp-app-before --aab kmp-app-before.aab --format text", cyan),
        ("", fg),
        (
            f"[BEFORE] kmp-16k [BLOCKED]  exit=1  ({ms_before:.1f} ms)  "
            f"blocking={bs['blocking_finding_count']}  agp={bv['agp']}  kotlin={bv['kotlin']}  ndk={bv['ndk']}",
            red,
        ),
        (
            f"  rules: KM101={brc['KM101']} KM102={brc['KM102']} KM103={brc['KM103']} "
            f"KM201={brc['KM201']} KM202={brc['KM202']} KM301={brc['KM301']} "
            f"KM302={brc['KM302']} KM303={brc['KM303']}",
            dim,
        ),
        (
            f"  BundleConfig.pb: bundletool={bbc['bundletool_version']}  "
            f"uncompress_native={str(bunl['enabled']).lower()}  alignment={bunl['alignment']}",
            purple,
        ),
        ("", fg),
        ("  [FAIL] KM101  shared/build.gradle.kts: co-applies KMP + com.android.application", red),
        ("  [FAIL] KM102  gradle.properties: android.enableLegacyVariantApi=true debt", amber),
        ("  [FAIL] KM103  libs.versions.toml: AGP 9.0.0 paired with Kotlin 2.0.21 & NDK 26.3", red),
        ("  [FAIL] KM201  crypto.def: missing -Wl,-z,max-page-size=16384 (and NDK < r27)", red),
        ("  [FAIL] KM202  base/lib/arm64-v8a/libkmpcrypto.so: ELF64 PT_LOAD p_align=4096", red),
        ("  [FAIL] KM301  BundleConfig.pb: uncompress_native=false, PAGE_ALIGNMENT_4K", red),
        ("  [FAIL] KM302  base/lib/arm64-v8a/libkmpcrypto.so: stored ZIP_DEFLATED", red),
        ("  [FAIL] KM303  shared/build.gradle.kts: packaging.jniLibs.useLegacyPackaging=true", red),
        ("  NOTE: Secrets & host paths auto-redacted (<REDACTED_SECRET>, <USER_HOME>)", dim),
    ]

    scene2: list[tuple[str, tuple[int, int, int]]] = [
        ("$ python -I -B skills/kmp-16k/scripts/kmp_16k.py \\", cyan),
        ("    kmp-app-after --aab kmp-app-after.aab --format markdown --out gate-report", cyan),
        ("", fg),
        (
            f"[AFTER]  kmp-16k [CLEAN]  exit=0  ({ms_after:.1f} ms)  "
            f"blocking=0  agp={av['agp']}  kotlin={av['kotlin']}  ndk={av['ndk']}",
            green,
        ),
        (
            f"  configs={asum['config_files_scanned']}  elf64={asum['elf64_checked_count']}  "
            "rules: KM101..KM303 all 0",
            dim,
        ),
        ("", fg),
        ("  [PASS] KM1xx  :shared migrated to com.android.kotlin.multiplatform.library", green),
        ("  [PASS] KM1xx  :androidApp separated; no legacy variant API; Kotlin 2.1.20 + NDK 28.2", green),
        ("  [PASS] KM2xx  crypto.def has -Wl,-z,max-page-size=16384", green),
        (
            f"  [PASS] KM2xx  {aelf['entry']}  PT_LOAD p_align={aelf['min_p_align']}",
            green,
        ),
        ("", fg),
        ("  ## Decoded BundleConfig.pb (Pure-Stdlib Protobuf Wire Decoder)", purple),
        (f"  - bundletool.version          : {abc['bundletool_version']}", fg),
        (f"  - uncompress_native_libraries : enabled={str(aunl['enabled']).lower()}  alignment={aunl['alignment']}", green),
        (
            f"  - ZIP storage / alignment     : {aelf['compress_method']} @ offset {aelf['zip_data_offset']} "
            f"(mod 16384 = {aelf['zip_data_offset'] % 16384})",
            green,
        ),
        ("  - Artifacts written           : gate-report/{report.json, report.md, report.html}", cyan),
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
            "kmp-16k v0.19.0 — AGP 9.0 + KMP + BundleConfig.pb 16 KB Delivery Gate (Offline Demo)",
            fill=fg,
            font=font_title,
        )

        y = 48
        for text, color in lines[:visible]:
            if text:
                draw.text((20, y), text, fill=color, font=font)
            y += 23

        draw.rectangle([0, height - 30, width, height], fill=chrome)
        draw.line([0, height - 30, width, height - 30], fill=border, width=1)
        draw.text((20, height - 22), footer, fill=dim, font=font_title)
        bar_w = int(width * max(0.0, min(1.0, progress)))
        draw.rectangle([0, height - 3, bar_w, height], fill=bar_color)
        return img.quantize(colors=64, method=Image.Quantize.MEDIANCUT)

    frames: list[Image.Image] = []
    durations: list[int] = []

    # 15 frames for Scene 1 (8,500 ms)
    s1_steps = [2, 4, 5, 6, 8, 9, 10, 11, 12, 13, 14, 15, 16, 16, 16]
    s1_durs = [350, 350, 350, 400, 350, 350, 400, 400, 450, 450, 450, 600, 1000, 1300, 1300]
    for idx, (vis, dur) in enumerate(zip(s1_steps, s1_durs)):
        prog = (idx + 1) / 26.0
        frames.append(
            _draw_frame(
                scene1,
                vis,
                prog,
                "Pure Python stdlib Protobuf & ELF64 decoder | Zero network | Zero Gradle exec | Fail-closed ZIP",
                red,
            )
        )
        durations.append(dur)

    # 11 frames for Scene 2 (6,500 ms -> total 15,000 ms, 26 frames)
    s2_steps = [2, 4, 5, 7, 8, 10, 12, 14, 16, 16, 16]
    s2_durs = [350, 350, 350, 400, 350, 400, 450, 550, 900, 1200, 1200]
    for idx, (vis, dur) in enumerate(zip(s2_steps, s2_durs)):
        prog = (15 + idx + 1) / 26.0
        frames.append(
            _draw_frame(
                scene2,
                vis,
                prog,
                "android-sdk-toolkit v0.19.0 | skills/kmp-16k/examples/run_demo.py | 15s offline demo",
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
    parser = argparse.ArgumentParser(description="Run 100% offline kmp-16k synthetic demo.")
    parser.add_argument("--save-transcript", type=Path, default=None, help="Save captured transcript to file.")
    parser.add_argument("--render-gif", type=Path, default=None, help="Render 15s offline demo GIF (requires Pillow).")
    args = parser.parse_args(argv)

    builder = _load_builder()
    with tempfile.TemporaryDirectory(prefix="kmp_16k_demo_") as tmp:
        tmp_path = Path(tmp)
        paths = builder.generate_demo_workspace(tmp_path)

        before_json_proc, ms_before = _run_cli(
            str(paths["before_project"]), "--aab", str(paths["before_aab"])
        )
        if before_json_proc.returncode != 1:
            print(
                f"Unexpected BEFORE exit code: {before_json_proc.returncode}\n{before_json_proc.stderr}",
                file=sys.stderr,
            )
            return 1
        before_report = json.loads(before_json_proc.stdout)

        before_text_proc, _ = _run_cli(
            str(paths["before_project"]), "--aab", str(paths["before_aab"]), "--format", "text"
        )

        out_dir = tmp_path / "gate-report"
        after_json_proc, ms_after = _run_cli(
            str(paths["after_project"]),
            "--aab",
            str(paths["after_aab"]),
            "--out",
            str(out_dir),
        )
        if after_json_proc.returncode != 0:
            print(
                f"Unexpected AFTER exit code: {after_json_proc.returncode}\n{after_json_proc.stderr}",
                file=sys.stderr,
            )
            return 1
        after_report = json.loads(after_json_proc.stdout)
        after_md_proc, _ = _run_cli(
            str(paths["after_project"]), "--aab", str(paths["after_aab"]), "--format", "markdown"
        )

        # Verify create-only report bundle artifacts were generated
        for artifact in ("report.json", "report.md", "report.html"):
            if not (out_dir / artifact).is_file():
                print(f"Missing expected output artifact: {artifact}", file=sys.stderr)
                return 1

        lines = [
            "=== kmp-16k offline demo (synthetic AGP 9.0 + KMP + BundleConfig.pb .aab) ===",
            "",
            f"[1/2] BEFORE: kmp_16k.py kmp-app-before --aab kmp-app-before.aab --format text  (exit={before_json_proc.returncode}, {ms_before:.1f} ms)",
            *[f"      {ln}" for ln in before_text_proc.stdout.rstrip().splitlines()],
            "",
            f"[2/2] AFTER:  kmp_16k.py kmp-app-after --aab kmp-app-after.aab --format markdown --out gate-report  (exit={after_json_proc.returncode}, {ms_after:.1f} ms)",
            *[f"      | {ln}" for ln in after_md_proc.stdout.rstrip().splitlines()],
            "",
            f"Total offline CLI time: {ms_before + ms_after:.1f} ms (zero committed binaries, zero network, zero edits)",
        ]
        transcript = "\n".join(lines) + "\n"
        print(transcript, end="")

        if args.save_transcript is not None:
            args.save_transcript.parent.mkdir(parents=True, exist_ok=True)
            args.save_transcript.write_text(transcript, encoding="utf-8", newline="\n")

        if args.render_gif is not None:
            _render_demo_gif(args.render_gif, before_report, after_report, ms_before, ms_after)

    return 0


if __name__ == "__main__":
    raise SystemExit(main())
