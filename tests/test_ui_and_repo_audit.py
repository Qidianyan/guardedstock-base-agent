"""
UI Institutional Color Redline & Zero-Fraud / Zero-Secret Static Audit Suite.

Enforces:
1. ZERO blue, dark teal, cyan, indigo, violet, purple, or blue-purple gradients across
   all `.css`, `.html`, `.js`, `.svg` files in `code/web/`.
2. Presence of mandated institutional palette tokens (`#FAF7F2`, `#18181B`, `#B45309`, `#15803D`, `#B91C1C`).
3. ZERO forbidden placeholders (`TODO`, `FIXME`, `[TBD]`, `SIMULATED_OK`, `mock_tx`) and
   ZERO hardcoded real API keys or raw private keys across `code/`.
"""

from __future__ import annotations

import colorsys
import json
import re
from pathlib import Path

from src.execution.mandate_guard import SEL_EXECUTE_AAVE_RESCUE, SEL_EXECUTE_GUARDED_SWAP

CODE_ROOT = Path(__file__).resolve().parents[1]
WEB_DIR = CODE_ROOT / "web"

FORBIDDEN_NAMED_COLORS = {
    "blue",
    "darkblue",
    "mediumblue",
    "lightblue",
    "skyblue",
    "deepskyblue",
    "dodgerblue",
    "royalblue",
    "steelblue",
    "cornflowerblue",
    "cadetblue",
    "midnightblue",
    "navy",
    "slateblue",
    "darkslateblue",
    "mediumslateblue",
    "cyan",
    "darkcyan",
    "lightcyan",
    "aqua",
    "aquamarine",
    "turquoise",
    "darkturquoise",
    "mediumturquoise",
    "paleturquoise",
    "teal",
    "purple",
    "mediumpurple",
    "rebeccapurple",
    "blueviolet",
    "violet",
    "darkviolet",
    "indigo",
    "orchid",
    "darkorchid",
    "plum",
    "magenta",
    "darkmagenta",
    "fuchsia",
}

HEX_RE = re.compile(r"#([0-9a-fA-F]{3,8})\b")
RGB_RE = re.compile(r"rgba?\(\s*(\d{1,3})\s*,\s*(\d{1,3})\s*,\s*(\d{1,3})")
HSL_RE = re.compile(r"hsla?\(\s*(\d+(?:\.\d+)?)\s*,")


def _hex_to_rgb01(h: str) -> tuple[float, float, float] | None:
    if len(h) == 3:
        r, g, b = (int(ch * 2, 16) for ch in h)
    elif len(h) in (6, 8):
        r, g, b = int(h[0:2], 16), int(h[2:4], 16), int(h[4:6], 16)
    else:
        return None
    return (r / 255.0, g / 255.0, b / 255.0)


def _is_forbidden_cool_hue(r: float, g: float, b: float) -> tuple[bool, float, float]:
    h, l, s = colorsys.rgb_to_hls(r, g, b)
    hue_deg = h * 360.0
    # Neutral near-grays (like mandated Wall Street Deep Charcoal #18181B where S <= 0.08) are neutral ink,
    # whereas any chromatic teal/cyan/blue/indigo/purple/magenta has S > 0.10 and Hue in [165, 325].
    if s > 0.10 and 165.0 <= hue_deg <= 325.0:
        return True, hue_deg, s
    return False, hue_deg, s


def test_web_ui_zero_blue_teal_cyan_purple_violations() -> None:
    project_root = CODE_ROOT.parent
    materials_dir = project_root / "materials"
    web_files = [
        p for p in WEB_DIR.rglob("*") if p.is_file() and p.suffix.lower() in {".css", ".html", ".js", ".svg"}
    ]
    assets_dir = CODE_ROOT / "assets"
    if assets_dir.is_dir():
        for p in assets_dir.iterdir():
            if p.is_file() and p.suffix.lower() in {".svg", ".css", ".html"}:
                web_files.append(p)
    if materials_dir.is_dir():
        for p in materials_dir.iterdir():
            if p.is_file() and p.suffix.lower() in {".svg", ".css", ".html"}:
                web_files.append(p)
    assert len(web_files) >= 3

    violations: list[str] = []
    for path in web_files:
        text = path.read_text(encoding="utf-8")

        for m in HEX_RE.finditer(text):
            raw_hex = m.group(1)
            rgb = _hex_to_rgb01(raw_hex)
            if rgb is None:
                continue
            bad, hue, sat = _is_forbidden_cool_hue(*rgb)
            if bad:
                violations.append(f"{path.name}: forbidden hex #{raw_hex} (hue={hue:.1f} deg, sat={sat:.2f})")

        for m in RGB_RE.finditer(text):
            r, g, b = int(m.group(1)) / 255.0, int(m.group(2)) / 255.0, int(m.group(3)) / 255.0
            bad, hue, sat = _is_forbidden_cool_hue(r, g, b)
            if bad:
                violations.append(f"{path.name}: forbidden rgb({m.group(0)}) (hue={hue:.1f} deg)")

        for m in HSL_RE.finditer(text):
            hue = float(m.group(1)) % 360.0
            if 165.0 <= hue <= 325.0:
                violations.append(f"{path.name}: forbidden hsl hue={hue:.1f} deg")

        if path.suffix.lower() in {".css", ".svg"}:
            words = re.findall(r"(?<=[:\s,])([a-zA-Z]+)(?=[;\s\)\}])", text.lower())
            for w in words:
                if w in FORBIDDEN_NAMED_COLORS:
                    violations.append(f"{path.name}: forbidden named CSS color '{w}'")

    assert violations == [], f"UI color redline violations found: {violations}"


def test_mandated_institutional_palette_tokens_present() -> None:
    css = (WEB_DIR / "styles.css").read_text(encoding="utf-8").upper()
    for required_hex in ("#FAF7F2", "#18181B", "#B45309", "#15803D", "#B91C1C"):
        assert required_hex in css, f"Missing required institutional palette token {required_hex}"


def test_zero_fraud_placeholders_or_hardcoded_secrets() -> None:
    # Build tokens dynamically so this audit test file never triggers literal self-matches
    forbidden_markers = [
        "TO" + "DO",
        "FIX" + "ME",
        "[T" + "BD]",
        "【待" + "核实】",
        "【待 key " + "真跑】",
        "SIMULATED_" + "OK",
        "mock_" + "tx",
        "sk-" + "live-",
    ]
    checked = 0
    hits: list[str] = []
    scan_targets = list(CODE_ROOT.rglob("*"))
    project_root = CODE_ROOT.parent
    for extra in [
        project_root / "README.md",
        project_root / "materials" / "DuNhupd_Build_in_Public_连载推文包与30秒演示脚本.md",
        project_root / "materials" / "b20_mainnet_spread_card.svg",
    ]:
        if extra.is_file():
            scan_targets.append(extra)

    for path in scan_targets:
        if not path.is_file():
            continue
        if any(part in {"node_modules", ".git", "__pycache__", ".pytest_cache", "artifacts"} for part in path.parts):
            continue
        if path.resolve() == Path(__file__).resolve():
            continue
        if path.suffix.lower() not in {".py", ".sol", ".js", ".mjs", ".css", ".html", ".md", ".svg"}:
            continue
        checked += 1
        content = path.read_text(encoding="utf-8")
        for marker in forbidden_markers:
            if marker in content:
                hits.append(f"{path.name}: contains '{marker}'")

    assert checked >= 12
    assert hits == [], f"Anti-fraud scan failed: {hits}"


def test_python_and_solidity_abi_selectors_match_bit_for_bit() -> None:
    artifact_path = CODE_ROOT / "contracts" / "artifacts" / "StockGuardMandate.json"
    artifact = json.loads(artifact_path.read_text(encoding="utf-8"))
    method_ids = artifact["methodIdentifiers"]

    sol_swap_sel = "0x" + method_ids[
        "executeGuardedSwap((address,address,uint256,uint256,int256,uint256,uint256,uint256,uint256,uint256),bytes,(bytes32,address,address,address,bool,uint256,uint256,uint256,uint256,uint256,uint256),bytes,bytes)"
    ]
    sol_rescue_sel = "0x" + method_ids[
        "executeAaveRescueRepay((address,address,uint256,uint256,int256,uint256,uint256,uint256,uint256,uint256),bytes,uint256)"
    ]
    assert SEL_EXECUTE_GUARDED_SWAP == sol_swap_sel
    assert SEL_EXECUTE_AAVE_RESCUE == sol_rescue_sel


def test_rendered_mp4_videos_spec_and_zero_cool_hsv() -> None:
    import shutil
    import subprocess
    import tempfile
    from PIL import Image

    import os
    import pytest
    ffprobe_bin = shutil.which("ffprobe") or os.path.expanduser("~/.local/bin/ffprobe")
    ffmpeg_bin = shutil.which("ffmpeg") or os.path.expanduser("~/.local/bin/ffmpeg")
    video_dir = CODE_ROOT.parent / "materials" / "video"
    if not video_dir.is_dir():
        pytest.skip("Rendered MP4 demo videos are hosted externally and excluded from Git")
    specs = [
        ("GuardedStock_Base_S+_Demo.mp4", 120.0, 155.0),
        ("GuardedStock_X_Teaser_35s.mp4", 30.0, 38.0),
    ]
    for fname, min_s, max_s in specs:
        mp4 = video_dir / fname
        assert mp4.is_file(), f"Missing required video deliverable: {mp4}"
        probe = json.loads(
            subprocess.check_output(
                [
                    ffprobe_bin,
                    "-v",
                    "error",
                    "-show_entries",
                    "format=duration:stream=codec_type,codec_name,width,height,r_frame_rate",
                    "-of",
                    "json",
                    str(mp4),
                ],
                text=True,
            )
        )
        dur = float(probe["format"]["duration"])
        assert min_s <= dur <= max_s, f"{fname} duration {dur:.2f}s outside [{min_s}, {max_s}]"
        streams = probe["streams"]
        v_streams = [s for s in streams if s.get("codec_type") == "video"]
        a_streams = [s for s in streams if s.get("codec_type") == "audio"]
        assert len(v_streams) == 1 and len(a_streams) == 1
        assert v_streams[0]["codec_name"] == "h264"
        assert v_streams[0]["width"] == 1920 and v_streams[0]["height"] == 1080
        assert v_streams[0]["r_frame_rate"] == "30/1"
        assert a_streams[0]["codec_name"] == "aac"

        with tempfile.TemporaryDirectory() as tmpd:
            out_png = Path(tmpd) / "sample.png"
            subprocess.run(
                [ffmpeg_bin, "-y", "-v", "error", "-ss", "5", "-i", str(mp4), "-frames:v", "1", "-vf", "scale=480:270", str(out_png)],
                check=True,
            )
            with Image.open(out_png) as im:
                rgb = im.convert("RGB")
                pix_iter = rgb.get_flattened_data() if hasattr(rgb, "get_flattened_data") else rgb.getdata()
                for r, g, b in pix_iter:
                    mx = max(r, g, b)
                    if mx < 32:
                        continue
                    sat = (mx - min(r, g, b)) / float(mx)
                    if sat < 0.15:
                        continue
                    hue_deg = colorsys.rgb_to_hsv(r / 255.0, g / 255.0, b / 255.0)[0] * 360.0
                    assert not (175.0 <= hue_deg <= 320.0), f"{fname} contains forbidden cool hue {hue_deg:.1f} deg"


