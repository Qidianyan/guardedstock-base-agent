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
DOCS_DIR = CODE_ROOT / "docs"
JUDGE_AUDIT_HTML = DOCS_DIR / "judge_audit.html"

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
    if DOCS_DIR.is_dir():
        for p in DOCS_DIR.rglob("*"):
            if p.is_file() and p.suffix.lower() in {".css", ".html", ".js", ".svg"}:
                web_files.append(p)
    if materials_dir.is_dir():
        for p in materials_dir.iterdir():
            if p.is_file() and p.suffix.lower() in {".svg", ".css", ".html"}:
                web_files.append(p)
    assert len(web_files) >= 4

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
        "executeAaveRescueRepay((address,address,uint256,uint256,int256,uint256,uint256,uint256,uint256,uint256),bytes,uint256,uint256)"
    ]
    assert SEL_EXECUTE_GUARDED_SWAP == sol_swap_sel
    assert SEL_EXECUTE_AAVE_RESCUE == sol_rescue_sel


def test_static_judge_audit_page_completeness_and_zero_cool_hues() -> None:
    assert JUDGE_AUDIT_HTML.is_file(), "code/docs/judge_audit.html must exist"
    html = JUDGE_AUDIT_HTML.read_text(encoding="utf-8")
    snap = json.loads((CODE_ROOT / "data" / "base_mainnet_b20_snapshot.json").read_text(encoding="utf-8"))

    # Embedded snapshot parity with live captured Base Mainnet snapshot
    assert str(snap["block_number"]) in html
    assert snap["block_hash"] in html
    assert snap["snapshot_integrity_keccak256"] in html
    for st in snap["stocks"]:
        assert st["symbol"] in html
        assert st["token_address"] in html

    # Required US-safe read-only audit, RFC 7725 HTTP 451, ERC-8021 decoder, and Bankr/o1 features
    for required_token in (
        "US-SAFE READ-ONLY AUDIT",
        "RFC 7725 HTTP 451",
        "80218021802180218021802180218021",
        "bc_guardedstock",
        "aerodrome_slipstream_cl",
        "tickSpacing=10",
        "SubmitRequest",
        "Nov 5 – Dec 12, 2026",
        "64,805,327",
        "https://api.bankr.bot/agent/prompt",
        "https://youtu.be/KNBCxEMOw6Y",
        "https://github.com/Qidianyan/guardedstock-base-agent",
        "2c2cee5f",
        "9366f9cb",
        "a026383e",
        "e3ee160e",
    ):
        assert required_token in html, f"judge_audit.html missing required element: {required_token}"

    # Verify zero external CDN stylesheets/scripts (100% self-contained)
    assert "<script src=\"http" not in html.lower()
    assert "<link rel=\"stylesheet\" href=\"http" not in html.lower()

    # Verify inline <style> avoids forbidden named CSS colors
    style_match = re.search(r"<style>(.*?)</style>", html, re.S | re.I)
    assert style_match is not None
    style_words = re.findall(r"(?<=[:\s,])([a-zA-Z]+)(?=[;\s\)\}])", style_match.group(1).lower())
    bad_named = [w for w in style_words if w in FORBIDDEN_NAMED_COLORS]
    assert bad_named == [], f"judge_audit.html contains forbidden named CSS colors: {bad_named}"


def test_http_server_serves_us_safe_judge_audit_route() -> None:
    import threading
    import urllib.request
    from http.server import ThreadingHTTPServer
    from src.server import GuardedStockApplication, create_http_handler

    app = GuardedStockApplication()
    server = ThreadingHTTPServer(("127.0.0.1", 0), create_http_handler(app))
    port = server.server_address[1]
    t = threading.Thread(target=server.serve_forever, daemon=True)
    t.start()
    try:
        for route in ("/judge-audit", "/docs/judge_audit.html"):
            with urllib.request.urlopen(f"http://127.0.0.1:{port}{route}", timeout=5) as resp:
                assert resp.status == 200
                assert resp.headers.get("X-Compliance-Mode") == "US_READ_ONLY_AUDIT_LOCKED"
                body = resp.read().decode("utf-8")
                assert "US-SAFE READ-ONLY AUDIT" in body
                assert "80218021802180218021802180218021" in body
    finally:
        server.shutdown()
        server.server_close()


def test_rendered_mp4_videos_spec_and_zero_cool_hsv() -> None:
    import os
    import shutil
    import subprocess
    import tempfile
    import pytest
    from PIL import Image

    ffprobe_bin = shutil.which("ffprobe") or os.path.expanduser("~/.local/bin/ffprobe")
    ffmpeg_bin = shutil.which("ffmpeg") or os.path.expanduser("~/.local/bin/ffmpeg")
    video_dir = CODE_ROOT.parent / "materials" / "video"
    if not video_dir.is_dir():
        pytest.skip("Rendered MP4 demo videos are hosted externally (https://youtu.be/KNBCxEMOw6Y) and excluded from Git")
    specs = [
        ("GuardedStock_Base_Champion_Demo.mp4", 120.0, 165.0),
        ("GuardedStock_X_Teaser_35s.mp4", 30.0, 42.0),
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


def test_web_and_judge_audit_responsive_zero_overflow_and_zero_console_errors() -> None:
    import threading
    from http.server import ThreadingHTTPServer
    from playwright.sync_api import sync_playwright
    from src.server import GuardedStockApplication, create_http_handler

    app = GuardedStockApplication()
    server = ThreadingHTTPServer(("127.0.0.1", 0), create_http_handler(app))
    port = server.server_address[1]
    t = threading.Thread(target=server.serve_forever, daemon=True)
    t.start()
    try:
        with sync_playwright() as p:
            browser = p.chromium.launch(headless=True)
            try:
                for route in ("/", "/judge-audit"):
                    for width, height in ((1440, 900), (390, 844)):
                        page = browser.new_page(viewport={"width": width, "height": height})
                        console_errors: list[str] = []
                        page_errors: list[str] = []
                        page.on(
                            "console",
                            lambda msg: console_errors.append(msg.text) if msg.type == "error" else None,
                        )
                        page.on("pageerror", lambda err: page_errors.append(str(err)))
                        page.goto(f"http://127.0.0.1:{port}{route}", wait_until="networkidle", timeout=15000)
                        overflow = page.evaluate(
                            "() => ({sw: document.documentElement.scrollWidth, iw: window.innerWidth, text: document.body.innerText})"
                        )
                        assert overflow["sw"] <= overflow["iw"], (
                            f"{route} at {width}x{height} horizontal overflow: scrollWidth={overflow['sw']} > innerWidth={overflow['iw']}"
                        )
                        assert "`" not in overflow["text"], f"{route} contains literal backtick in rendered DOM text"
                        assert console_errors == [], f"{route} console errors: {console_errors}"
                        assert page_errors == [], f"{route} page errors: {page_errors}"
                        page.close()
            finally:
                browser.close()
    finally:
        server.shutdown()
        server.server_close()


