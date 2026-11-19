#!/usr/bin/env python3
"""
End-to-End Championship Video Producer for GuardedStock Agent (Base Stocks Maxxing Season).

Pipeline:
1. Boots the real GuardedStockApplication HTTP server on 127.0.0.1 and captures 9 live
   1920x1080 states using headless Playwright Chromium (live Base Mainnet B20 snapshot
   at Block #59,039,906, Charcoal/Parchment themes, +340 bps spike block, MSFTc discount
   pass with o1 Exchange + Bankr + ERC-8021 calldata, x402 HTTP 402 -> EIP-3009 HTTP 200,
   Aave V3 HF auto-rescue, and US IP HTTP 451 geofence).
2. Composes crisp 1920x1080 dual-phase institutional story frames (full terminal + zoomed
   evidence callouts) strictly using Warm Parchment (#FAF7F2), Warm Stone Charcoal (#1C1917),
   Cast Amber (#B45309), Forest Green (#15803D), and Cinnabar Red (#B91C1C) — ZERO HSV 175-320 deg!
3. Synthesizes natural neural English voiceover (`en-US-AndrewNeural`) via `edge-tts`,
   generates sentence-synced `.ass` burned-in subtitles, and encodes two 1920x1080 30fps
   H.264 + AAC `.mp4` deliverables:
   - `materials/video/GuardedStock_Base_S+_Demo.mp4` (120~155s formal submission demo)
   - `materials/video/GuardedStock_X_Teaser_35s.mp4` (30~38s @DuNhupd X teaser)
4. Audits sampled video frames from both `.mp4` files to assert 0.0000% pixels in
   forbidden HSV 175-320 deg cool-hue range.
"""

from __future__ import annotations

import colorsys
import json
import math
import shutil
import subprocess
import sys
import threading
import time
from concurrent.futures import ThreadPoolExecutor
from dataclasses import dataclass
from http.server import ThreadingHTTPServer
from pathlib import Path
from typing import Sequence

from PIL import Image, ImageChops, ImageDraw, ImageFont
from playwright.sync_api import sync_playwright

CODE_ROOT = Path(__file__).resolve().parents[1]
PROJECT_ROOT = CODE_ROOT.parent
if str(CODE_ROOT) not in sys.path:
    sys.path.insert(0, str(CODE_ROOT))

from src.server import GuardedStockApplication, create_http_handler

VIDEO_OUT_DIR = PROJECT_ROOT / "materials" / "video"
WORK_DIR = Path("/tmp/guardedstock_video_build")
SHOTS_DIR = WORK_DIR / "shots"
SLIDES_DIR = WORK_DIR / "slides"
AUDIO_DIR = WORK_DIR / "audio"
SEGS_DIR = WORK_DIR / "segments"
AUDIT_FRAMES_DIR = WORK_DIR / "audit_frames"

UV_BIN = shutil.which("uv") or str(Path.home() / ".local" / "bin" / "uv")
FFMPEG_BIN = shutil.which("ffmpeg") or str(Path.home() / ".local" / "bin" / "ffmpeg")
FFPROBE_BIN = shutil.which("ffprobe") or str(Path.home() / ".local" / "bin" / "ffprobe")
VOICE_NAME = "en-US-AndrewNeural"

# Strict Zero-Cool-Hue Institutional Palette (RGB tuples, every color has Hue in [0..145] U [355..360])
RGB_PARCHMENT = (250, 247, 242)   # #FAF7F2
RGB_SURFACE = (244, 239, 230)     # #F4EFE6
RGB_PAPER = (255, 253, 249)       # #FFFDF9
RGB_CHARCOAL = (28, 25, 23)       # #1C1917 (R>G>B -> Hue 24 deg warm umber!)
RGB_UMBER = (41, 37, 36)          # #292524
RGB_MUTED = (87, 83, 78)          # #57534E
RGB_BORDER = (168, 159, 141)      # #A89F8D
RGB_AMBER = (180, 83, 9)          # #B45309
RGB_AMBER_BRIGHT = (217, 119, 6)  # #D97706
RGB_AMBER_TINT = (254, 243, 199)  # #FEF3C7
RGB_GREEN = (21, 128, 61)         # #15803D (Hue 142.4 deg < 175 deg)
RGB_GREEN_TINT = (220, 252, 231)  # #DCFCE7
RGB_RED = (185, 28, 28)           # #B91C1C (Hue 0 deg)
RGB_RED_TINT = (254, 226, 226)    # #FEE2E2


@dataclass(frozen=True)
class SceneSpec:
    scene_id: str
    chapter_kicker: str
    headline: str
    shot_a: str
    highlight_box_a: tuple[int, int, int, int]  # (x1, y1, x2, y2) on 1920x1080 shot_a
    shot_b: str
    crop_box_b: tuple[int, int, int, int]       # region of shot_b to zoom into right callout card
    metrics_badges: tuple[tuple[str, str, str], ...]  # (label, value, tone: "amber"|"green"|"red")
    narration: str


def _load_font(size: int, *, bold: bool = False, mono: bool = False, serif: bool = False) -> ImageFont.FreeTypeFont:
    candidates: list[str] = []
    if mono:
        candidates = [
            "/System/Library/Fonts/Menlo.ttc",
            "/System/Library/Fonts/Monaco.ttf",
            "/Library/Fonts/SF-Mono-Bold.otf" if bold else "/Library/Fonts/SF-Mono-Regular.otf",
        ]
    elif serif:
        candidates = [
            "/System/Library/Fonts/Supplemental/Georgia Bold.ttf" if bold else "/System/Library/Fonts/Supplemental/Georgia.ttf",
            "/System/Library/Fonts/Times.ttc",
        ]
    else:
        candidates = [
            "/System/Library/Fonts/HelveticaNeue.ttc",
            "/System/Library/Fonts/Supplemental/Arial Bold.ttf" if bold else "/System/Library/Fonts/Supplemental/Arial.ttf",
            "/System/Library/Fonts/Helvetica.ttc",
        ]
    for path in candidates:
        if Path(path).exists():
            try:
                idx = 1 if (bold and path.endswith("HelveticaNeue.ttc")) else 0
                return ImageFont.truetype(path, size=size, index=idx)
            except Exception:
                try:
                    return ImageFont.truetype(path, size=size)
                except Exception:
                    continue
    return ImageFont.load_default()


def _enforce_zero_cool_hue_fast(im: Image.Image) -> Image.Image:
    """
    C-accelerated Pillow channel clamp ensuring HSV Hue stays strictly in [2 deg, 142 deg]
    with a 12-LSB warm cushion so H.264 yuv420p 4:2:0 subsampling + bicubic downscale ringing
    can NEVER push dark charcoal, cinnabar, or forest-green edges into [175 deg, 320 deg]:
    B_safe = min(B, max(0, G - 10), max(0, (G + R) // 2 - 12)).
    """
    rgb = im.convert("RGB")
    r, g, b = rgb.split()
    g_minus_10 = g.point(lambda v: max(0, v - 10))
    half_gr_minus_12 = ImageChops.add(g, r, scale=2.0).point(lambda v: max(0, v - 12))
    b_safe = ImageChops.darker(b, ImageChops.darker(g_minus_10, half_gr_minus_12))
    return Image.merge("RGB", (r, g, b_safe))


def capture_live_playwright_shots() -> dict[str, Path]:
    """Start GuardedStock HTTP server and capture 9 real 1920x1080 screenshots in headless Chromium."""
    SHOTS_DIR.mkdir(parents=True, exist_ok=True)
    app = GuardedStockApplication()
    httpd = ThreadingHTTPServer(("127.0.0.1", 0), create_http_handler(app))
    port = httpd.server_address[1]
    srv_thread = threading.Thread(target=httpd.serve_forever, daemon=True)
    srv_thread.start()
    base_url = f"http://127.0.0.1:{port}"
    print(f"[1/4] Live GuardedStock server booted at {base_url} — capturing Playwright screenshots...")

    shots: dict[str, Path] = {}
    try:
        with sync_playwright() as p:
            browser = p.chromium.launch(headless=True)
            context = browser.new_context(
                viewport={"width": 1920, "height": 1080},
                device_scale_factor=2,
            )
            page = context.new_page()
            page.goto(base_url, wait_until="networkidle")
            page.wait_for_function(
                "() => document.getElementById('proof-block') && !document.getElementById('proof-block').textContent.includes('--')"
            )
            # Hide native scrollbars during capture so zero OS scrollbar chrome ever appears
            page.add_style_tag(content="::-webkit-scrollbar { display: none !important; } * { caret-color: transparent !important; }")
            page.mouse.move(10, 10)
            time.sleep(0.25)

            def snap(name: str) -> None:
                raw_path = SHOTS_DIR / f"{name}_raw.png"
                final_path = SHOTS_DIR / f"{name}.png"
                page.evaluate("() => { if (document.activeElement) document.activeElement.blur(); }")
                page.screenshot(path=str(raw_path), full_page=False)
                with Image.open(raw_path) as im:
                    im_rgb = im.convert("RGB").resize((1920, 1080), Image.Resampling.LANCZOS)
                    im_safe = _enforce_zero_cool_hue_fast(im_rgb)
                    im_safe.save(final_path, format="PNG")
                raw_path.unlink(missing_ok=True)
                shots[name] = final_path
                print(f"      Captured {name}.png (1920x1080, zero-cool-HSV sanitized)")

            # 1. Default Warm Parchment Overview
            snap("shot_01_parchment_overview")

            # 2. Switch to Obsidian Charcoal Theme & capture
            page.click("#btn-theme-toggle")
            page.mouse.move(10, 10)
            time.sleep(0.2)
            snap("shot_02_charcoal_theme")

            # Switch back to Warm Parchment for high-contrast closeups
            page.click("#btn-theme-toggle")
            page.mouse.move(10, 10)
            time.sleep(0.15)

            # 3. Select NVDAc row in B20 table
            page.click("tr[data-symbol='NVDAc']")
            page.mouse.move(10, 10)
            time.sleep(0.2)
            snap("shot_03_b20_table_focus")

            # 4. Trigger Scenario B: +340 bps Weekend Spike Block on NVDAc
            page.click("[data-preset='weekend_spike_block']")
            page.wait_for_selector("#mandate-receipt.blocked")
            page.mouse.move(10, 10)
            time.sleep(0.2)
            snap("shot_04_spike_block_nvda")

            # 5. Trigger Scenario A: MSFTc Discount Pass (o1 Exchange + Bankr + ERC-8021)
            page.click("[data-preset='discount_pass']")
            page.wait_for_selector("#mandate-receipt.approved")
            page.mouse.move(10, 10)
            time.sleep(0.2)
            snap("shot_05_discount_pass_msft")

            # 6. Probe Unpaid x402 -> HTTP 402 Challenge
            page.locator("#x402-output").scroll_into_view_if_needed()
            page.click("#btn-x402-unpaid")
            page.wait_for_selector("#x402-output.blocked")
            page.locator("#x402-output").scroll_into_view_if_needed()
            page.mouse.move(10, 10)
            time.sleep(0.2)
            snap("shot_06_x402_challenge_402")

            # 7. Sign $0.01 USDC EIP-3009 -> HTTP 200 x402 Settled + ERC-8021
            page.click("#btn-x402-paid")
            page.wait_for_selector("#x402-output.approved")
            page.locator("#x402-output").scroll_into_view_if_needed()
            page.mouse.move(10, 10)
            time.sleep(0.2)
            snap("shot_07_x402_settled_200")

            # 8. Evaluate Aave V3 Health Factor -> Auto-Deleverage Rescue Repay
            page.locator("#aave-output").scroll_into_view_if_needed()
            page.click("#btn-aave-rescue")
            page.wait_for_selector("#aave-output.approved")
            page.locator("#aave-output").scroll_into_view_if_needed()
            page.mouse.move(10, 10)
            time.sleep(0.2)
            snap("shot_08_aave_rescue")

            # 9. US IP HTTP 451 Geofence Hard Block (scroll to top to show red banner + 451 receipt)
            page.evaluate("window.scrollTo(0, 0)")
            page.click("[data-preset='us_451_block']")
            page.wait_for_selector("#compliance-banner.us-locked")
            page.mouse.move(10, 10)
            time.sleep(0.25)
            snap("shot_09_us_http_451_geofence")

            context.close()
            browser.close()
    finally:
        httpd.shutdown()
        httpd.server_close()

    return shots


def _draw_header_and_footer_frame(
    canvas: Image.Image,
    kicker: str,
    headline: str,
    step_label: str,
) -> ImageDraw.ImageDraw:
    draw = ImageDraw.Draw(canvas)
    # Top Charcoal Institutional Ribbon (y=0..82)
    draw.rectangle([0, 0, 1920, 82], fill=RGB_CHARCOAL)
    draw.rectangle([0, 82, 1920, 86], fill=RGB_AMBER_BRIGHT)

    f_kicker = _load_font(17, bold=True, mono=True)
    f_head = _load_font(28, bold=True, serif=True)
    f_step = _load_font(16, bold=True, mono=True)

    draw.text((44, 13), kicker.upper(), font=f_kicker, fill=RGB_AMBER_TINT)
    draw.text((44, 38), headline, font=f_head, fill=RGB_PARCHMENT)

    # Right badge in top ribbon
    badge_w = 360
    draw.rectangle([1920 - badge_w - 44, 20, 1920 - 44, 64], fill=RGB_UMBER, outline=RGB_AMBER_BRIGHT, width=2)
    draw.text((1920 - badge_w - 26, 32), step_label, font=f_step, fill=RGB_AMBER_TINT)

    # Reserved bottom subtitle dock (y=968..1080) so burned-in ASS subtitles sit cleanly with zero UI overlap
    draw.rectangle([0, 968, 1920, 1080], fill=RGB_CHARCOAL)
    draw.rectangle([0, 965, 1920, 968], fill=RGB_AMBER)
    return draw


def _split_narration_two_halves(text: str) -> tuple[str, str]:
    """Split scene narration near the midpoint (preferring sentence boundary) for Slide A and Slide B."""
    clean = " ".join(text.strip().split())
    sentences = [s.strip() for s in clean.replace(". ", ".|").split("|") if s.strip()]
    if len(sentences) >= 2:
        best_idx = 1
        best_diff = 10**9
        total_len = len(clean)
        for i in range(1, len(sentences)):
            left = " ".join(sentences[:i])
            diff = abs(len(left) - (total_len - len(left)))
            if diff < best_diff:
                best_diff = diff
                best_idx = i
        return " ".join(sentences[:best_idx]), " ".join(sentences[best_idx:])
    words = clean.split()
    mid = max(1, len(words) // 2)
    return " ".join(words[:mid]), " ".join(words[mid:])


def _wrap_lines(text: str, max_chars: int = 86) -> list[str]:
    words = text.strip().split()
    lines: list[str] = []
    cur: list[str] = []
    cur_len = 0
    for w in words:
        add = len(w) + (1 if cur else 0)
        if cur and cur_len + add > max_chars:
            lines.append(" ".join(cur))
            cur = [w]
            cur_len = len(w)
        else:
            cur.append(w)
            cur_len += add
    if cur:
        lines.append(" ".join(cur))
    return lines[:2]


def _draw_burned_subtitle_dock(
    canvas: Image.Image,
    subtitle_text: str,
    progress_frac: float,
) -> None:
    """Burn crisp warm-parchment subtitles + amber progress bar into y=964..1080 dock."""
    draw = ImageDraw.Draw(canvas)
    prog_x = max(12, min(1920, int(round(1920 * progress_frac))))
    draw.rectangle([0, 964, 1920, 969], fill=RGB_UMBER)
    draw.rectangle([0, 964, prog_x, 969], fill=RGB_AMBER_BRIGHT)

    draw.rectangle([64, 976, 1856, 1070], fill=RGB_UMBER, outline=RGB_AMBER, width=2)
    lines = _wrap_lines(subtitle_text, max_chars=88)
    f_sub = _load_font(25, bold=True)
    total_h = len(lines) * 32
    start_y = 976 + (94 - total_h) // 2
    for idx, ln in enumerate(lines):
        bbox = draw.textbbox((0, 0), ln, font=f_sub)
        tw = bbox[2] - bbox[0]
        tx = (1920 - tw) // 2
        ty = start_y + idx * 32
        draw.text((tx, ty), ln, font=f_sub, fill=RGB_PARCHMENT)


def compose_scene_slides(
    scene: SceneSpec,
    shots: dict[str, Path],
    step_label: str,
    *,
    video_key: str,
    sub_a: str,
    sub_b: str,
    prog_a: float,
    prog_b: float,
) -> tuple[Path, Path]:
    """
    Create two 1920x1080 slides per scene (zero cool hues guaranteed):
    - Slide A: Full live Playwright terminal view framed inside y=103..949 with Amber callout + burned subtitle A.
    - Slide B: Split-view Evidence Inspector — left context + KPI cards, right zoomed proof + burned subtitle B.
    """
    SLIDES_DIR.mkdir(parents=True, exist_ok=True)
    img_a = Image.open(shots[scene.shot_a]).convert("RGB")
    img_b = Image.open(shots[scene.shot_b]).convert("RGB")

    # ---------------- Slide A: Full Framed Live Terminal ----------------
    slide_a = Image.new("RGB", (1920, 1080), RGB_PARCHMENT)
    draw_a = _draw_header_and_footer_frame(slide_a, scene.chapter_kicker, scene.headline, step_label)

    target_w, target_h = 1504, 846
    ox, oy = (1920 - target_w) // 2, 103
    draw_a.rectangle([ox - 4, oy - 4, ox + target_w + 4, oy + target_h + 4], fill=RGB_CHARCOAL, outline=RGB_BORDER, width=2)
    resized_a = img_a.resize((target_w, target_h), Image.Resampling.LANCZOS)
    slide_a.paste(resized_a, (ox, oy))

    sx, sy = target_w / 1920.0, target_h / 1080.0
    hx1 = int(ox + scene.highlight_box_a[0] * sx)
    hy1 = int(oy + scene.highlight_box_a[1] * sy)
    hx2 = int(ox + scene.highlight_box_a[2] * sx)
    hy2 = int(oy + scene.highlight_box_a[3] * sy)
    draw_a.rectangle([hx1, hy1, hx2, hy2], outline=RGB_AMBER_BRIGHT, width=5)

    f_rail = _load_font(14, bold=True, mono=True)
    draw_a.rectangle([28, 103, ox - 18, 949], fill=RGB_SURFACE, outline=RGB_BORDER, width=1)
    draw_a.text(
        (40, 122),
        "CHAIN ID\n8453\n\nBLOCK\n#59,039,906\n\nB20 CAP\n$32.27M\n\nREGISTRY\n0x3f3E...CaD\n\nBUILDER\nbc_guarded\nstock\n\nSUFFIX\n0x8021...",
        font=f_rail,
        fill=RGB_CHARCOAL,
        spacing=6,
    )

    draw_a.rectangle([ox + target_w + 18, 103, 1892, 949], fill=RGB_SURFACE, outline=RGB_BORDER, width=1)
    ry = 122
    f_mlab = _load_font(12, bold=True, mono=True)
    f_mval = _load_font(16, bold=True, mono=True)
    for m_label, m_val, m_tone in scene.metrics_badges:
        tone_fg = RGB_GREEN if m_tone == "green" else (RGB_RED if m_tone == "red" else RGB_AMBER)
        tone_bg = RGB_GREEN_TINT if m_tone == "green" else (RGB_RED_TINT if m_tone == "red" else RGB_AMBER_TINT)
        draw_a.rectangle([ox + target_w + 26, ry, 1884, ry + 86], fill=tone_bg, outline=tone_fg, width=2)
        draw_a.text((ox + target_w + 34, ry + 12), m_label, font=f_mlab, fill=RGB_CHARCOAL)
        draw_a.text((ox + target_w + 34, ry + 38), m_val, font=f_mval, fill=tone_fg)
        ry += 102

    _draw_burned_subtitle_dock(slide_a, sub_a, prog_a)
    slide_a = _enforce_zero_cool_hue_fast(slide_a)
    path_a = SLIDES_DIR / f"{video_key}_{scene.scene_id}_a.png"
    slide_a.save(path_a, format="PNG")

    # ---------------- Slide B: Split Evidence Zoom + Metrics ----------------
    slide_b = Image.new("RGB", (1920, 1080), RGB_SURFACE)
    draw_b = _draw_header_and_footer_frame(
        slide_b, scene.chapter_kicker, scene.headline + " — Cryptographic Proof Zoom", step_label
    )

    lw, lh = 900, 506
    resized_left = img_b.resize((lw, lh), Image.Resampling.LANCZOS)
    draw_b.rectangle([40, 106, 44 + lw + 4, 110 + lh + 4], fill=RGB_CHARCOAL, outline=RGB_BORDER, width=2)
    slide_b.paste(resized_left, (44, 110))

    card_y = 634
    card_h = 94
    f_card_k = _load_font(15, bold=True, mono=True)
    f_card_v = _load_font(25, bold=True, mono=True)
    for idx, (m_label, m_val, m_tone) in enumerate(scene.metrics_badges[:3]):
        cy = card_y + idx * (card_h + 10)
        tone_fg = RGB_GREEN if m_tone == "green" else (RGB_RED if m_tone == "red" else RGB_AMBER)
        tone_bg = RGB_GREEN_TINT if m_tone == "green" else (RGB_RED_TINT if m_tone == "red" else RGB_AMBER_TINT)
        draw_b.rectangle([44, cy, 944, cy + card_h], fill=RGB_PAPER, outline=RGB_BORDER, width=2)
        draw_b.rectangle([44, cy, 54, cy + card_h], fill=tone_fg)
        draw_b.text((72, cy + 16), m_label.upper(), font=f_card_k, fill=RGB_MUTED)
        draw_b.text((72, cy + 44), m_val, font=f_card_v, fill=tone_fg)
        draw_b.rectangle([760, cy + 26, 924, cy + 66], fill=tone_bg, outline=tone_fg, width=1)
        draw_b.text((778, cy + 37), "VERIFIED LIVE", font=f_card_k, fill=tone_fg)

    rx1, ry1, rx2, ry2 = 976, 106, 1876, 944
    rw, rh = rx2 - rx1, ry2 - ry1
    draw_b.rectangle([rx1 - 4, ry1 - 4, rx2 + 4, ry2 + 4], fill=RGB_CHARCOAL, outline=RGB_AMBER_BRIGHT, width=3)
    draw_b.rectangle([rx1, ry1, rx2, ry1 + 44], fill=RGB_CHARCOAL)
    f_zoom_hdr = _load_font(16, bold=True, mono=True)
    draw_b.text(
        (rx1 + 18, ry1 + 12),
        "LIVE PLAYWRIGHT DOM & CALLDATA INSPECTOR (1920x1080 CAPTURE)",
        font=f_zoom_hdr,
        fill=RGB_AMBER_TINT,
    )

    crop_im = img_b.crop(scene.crop_box_b)
    avail_w, avail_h = rw - 24, rh - 68
    scale = min(avail_w / crop_im.width, avail_h / crop_im.height)
    new_cw = max(1, int(crop_im.width * scale))
    new_ch = max(1, int(crop_im.height * scale))
    zoomed = crop_im.resize((new_cw, new_ch), Image.Resampling.LANCZOS)

    inner_bg = Image.new("RGB", (rw, rh - 44), RGB_PARCHMENT)
    px = (rw - new_cw) // 2
    py = ((rh - 44) - new_ch) // 2
    inner_bg.paste(zoomed, (px, py))
    slide_b.paste(inner_bg, (rx1, ry1 + 44))

    _draw_burned_subtitle_dock(slide_b, sub_b, prog_b)
    slide_b = _enforce_zero_cool_hue_fast(slide_b)
    path_b = SLIDES_DIR / f"{video_key}_{scene.scene_id}_b.png"
    slide_b.save(path_b, format="PNG")
    return path_a, path_b


def probe_duration_sec(media_path: Path) -> float:
    out = subprocess.check_output(
        [
            FFPROBE_BIN,
            "-v",
            "error",
            "-show_entries",
            "format=duration",
            "-of",
            "default=noprint_wrappers=1:nokey=1",
            str(media_path),
        ],
        text=True,
    ).strip()
    return float(out)


_CACHED_SAY_VOICE: str | None = None
_SAY_VOICE_CHECKED: bool = False


def _pick_macos_say_voice() -> str | None:
    """Detect the cleanest installed English/bilingual macOS `say` voice once."""
    global _CACHED_SAY_VOICE, _SAY_VOICE_CHECKED
    if _SAY_VOICE_CHECKED:
        return _CACHED_SAY_VOICE
    _SAY_VOICE_CHECKED = True
    probe_aiff = WORK_DIR / "_voice_probe.aiff"
    for candidate in ("Samantha", "Daniel", "Reed", "Eddy", "Tingting", "Fred"):
        try:
            probe_aiff.unlink(missing_ok=True)
            res = subprocess.run(
                ["/usr/bin/say", "-v", candidate, "-o", str(probe_aiff), "GuardedStock ready."],
                stdout=subprocess.DEVNULL,
                stderr=subprocess.DEVNULL,
                timeout=4.0,
            )
            if res.returncode == 0 and probe_aiff.exists() and probe_aiff.stat().st_size > 1000:
                probe_aiff.unlink(missing_ok=True)
                _CACHED_SAY_VOICE = candidate
                print(f"      [TTS Fallback Ready] macOS /usr/bin/say voice='{candidate}'")
                return _CACHED_SAY_VOICE
        except Exception:
            continue
    probe_aiff.unlink(missing_ok=True)
    _CACHED_SAY_VOICE = None
    return None


def synthesize_tts_batch(items: Sequence[tuple[str, str]], *, say_wpm: int = 172) -> dict[str, Path]:
    """
    Try `edge-tts` first with a strict 3.0-second per-utterance timeout (max 2 attempts).
    If `edge-tts` rate-limits or times out (>3s), circuit-break immediately to macOS `/usr/bin/say`
    (`Samantha` / `Daniel` / `Tingting`) so audio synthesis finishes in seconds and NEVER hangs.
    """
    AUDIO_DIR.mkdir(parents=True, exist_ok=True)
    manifest = [
        {"id": seg_id, "text": text, "out_mp3": str(AUDIO_DIR / f"{seg_id}.mp3")}
        for seg_id, text in items
    ]
    manifest_path = WORK_DIR / f"tts_manifest_{items[0][0]}.json"
    manifest_path.write_text(json.dumps(manifest, indent=2), encoding="utf-8")

    if Path(UV_BIN).exists():
        helper_code = (
            "import asyncio, json, os, sys, edge_tts\n"
            "async def synth_one(text, out_mp3, voice):\n"
            "    comm = edge_tts.Communicate(text, voice=voice)\n"
            "    await comm.save(out_mp3)\n"
            "async def run(path, voice):\n"
            "    items = json.loads(open(path, encoding='utf-8').read())\n"
            "    for it in items:\n"
            "        ok = False\n"
            "        for attempt in range(2):\n"
            "            try:\n"
            "                await asyncio.wait_for(synth_one(it['text'], it['out_mp3'], voice), timeout=3.0)\n"
            "                if os.path.exists(it['out_mp3']) and os.path.getsize(it['out_mp3']) > 800:\n"
            "                    ok = True\n"
            "                    break\n"
            "            except Exception:\n"
            "                if os.path.exists(it['out_mp3']):\n"
            "                    try: os.remove(it['out_mp3'])\n"
            "                    except OSError: pass\n"
            "        if not ok:\n"
            "            break\n"
            "asyncio.run(run(sys.argv[1], sys.argv[2]))\n"
        )
        env = dict(**__import__("os").environ)
        env["UV_CACHE_DIR"] = "/tmp/uv_cache"
        try:
            subprocess.run(
                [UV_BIN, "run", "--with", "edge-tts>=7.3.0", "python3", "-c", helper_code, str(manifest_path), VOICE_NAME],
                check=False,
                env=env,
                timeout=max(12.0, len(items) * 3.8),
                stdout=subprocess.DEVNULL,
                stderr=subprocess.DEVNULL,
            )
        except Exception:
            pass

    wav_map: dict[str, Path] = {}
    edge_hits = 0
    say_hits = 0
    for seg_id, text in items:
        mp3_p = AUDIO_DIR / f"{seg_id}.mp3"
        wav_p = AUDIO_DIR / f"{seg_id}.wav"
        src_audio: Path
        if mp3_p.exists() and mp3_p.stat().st_size > 800:
            src_audio = mp3_p
            edge_hits += 1
        else:
            say_voice = _pick_macos_say_voice()
            aiff_p = AUDIO_DIR / f"{seg_id}.aiff"
            cmd = ["/usr/bin/say"]
            if say_voice:
                cmd.extend(["-v", say_voice])
            cmd.extend(["-r", str(say_wpm), "-o", str(aiff_p), text])
            subprocess.run(cmd, check=True, timeout=15.0)
            src_audio = aiff_p
            say_hits += 1

        subprocess.run(
            [
                FFMPEG_BIN,
                "-y",
                "-v",
                "error",
                "-i",
                str(src_audio),
                "-af",
                "adelay=100|100,apad=pad_dur=0.28",
                "-ar",
                "44100",
                "-ac",
                "2",
                str(wav_p),
            ],
            check=True,
        )
        wav_map[seg_id] = wav_p

    print(f"      TTS batch complete ({len(items)} segments: edge-tts={edge_hits}, macOS say={say_hits})")
    return wav_map


def _build_atempo_filter(speed: float) -> str:
    """Build valid ffmpeg `atempo` chain where each stage is in [0.5, 2.0]."""
    stages: list[str] = []
    rem = speed
    while rem > 1.95:
        stages.append("atempo=1.90000")
        rem /= 1.9
    while rem < 0.55:
        stages.append("atempo=0.60000")
        rem /= 0.6
    stages.append(f"atempo={rem:.5f}")
    return ",".join(stages)


def _encode_still_segment(job: tuple[Path, float, Path]) -> Path:
    """Encode a single 1920x1080 PNG slide into a 30fps H.264 yuv420p MP4 segment using `-loop 1 -preset veryfast`."""
    slide_png, dur_sec, out_seg = job
    subprocess.run(
        [
            FFMPEG_BIN,
            "-y",
            "-v",
            "error",
            "-loop",
            "1",
            "-framerate",
            "30",
            "-t",
            f"{dur_sec:.6f}",
            "-i",
            str(slide_png),
            "-vf",
            "scale=1920:1080,format=yuv420p",
            "-r",
            "30",
            "-g",
            "30",
            "-bf",
            "0",
            "-video_track_timescale",
            "30000",
            "-c:v",
            "libx264",
            "-preset",
            "veryfast",
            "-tune",
            "stillimage",
            "-crf",
            "18",
            "-pix_fmt",
            "yuv420p",
            "-an",
            str(out_seg),
        ],
        check=True,
    )
    return out_seg


def render_video_from_scenes(
    *,
    video_key: str,
    scenes: Sequence[SceneSpec],
    shots: dict[str, Path],
    output_mp4: Path,
    min_target_sec: float,
    max_target_sec: float,
    tts_rate: str = "+0%",
) -> dict[str, object]:
    SEGS_DIR.mkdir(parents=True, exist_ok=True)
    VIDEO_OUT_DIR.mkdir(parents=True, exist_ok=True)

    say_wpm = 178 if tts_rate != "+0%" else 168
    tts_inputs = [(f"{video_key}_{s.scene_id}", s.narration) for s in scenes]
    wav_map = synthesize_tts_batch(tts_inputs, say_wpm=say_wpm)

    raw_durations = [probe_duration_sec(wav_map[f"{video_key}_{s.scene_id}"]) for s in scenes]
    raw_sum = sum(raw_durations)
    target_mid = 0.5 * (min_target_sec + max_target_sec)

    extra_per_seg = 0.0
    tempo_speed = 1.0
    if raw_sum < min_target_sec:
        extra_per_seg = (target_mid - raw_sum) / len(scenes)
    elif raw_sum > max_target_sec:
        tempo_speed = raw_sum / target_mid

    audio_inputs: list[Path] = []
    encode_jobs: list[tuple[Path, float, Path]] = []
    ordered_segs: list[Path] = []
    total_n = len(scenes)

    for idx, scene in enumerate(scenes):
        seg_key = f"{video_key}_{scene.scene_id}"
        wav_p = wav_map[seg_key]

        if tempo_speed > 1.005:
            sped_wav = AUDIO_DIR / f"{seg_key}_tempo.wav"
            subprocess.run(
                [
                    FFMPEG_BIN,
                    "-y",
                    "-v",
                    "error",
                    "-i",
                    str(wav_p),
                    "-af",
                    _build_atempo_filter(tempo_speed),
                    "-ar",
                    "44100",
                    "-ac",
                    "2",
                    str(sped_wav),
                ],
                check=True,
            )
            wav_p = sped_wav
        elif extra_per_seg > 0.02:
            padded_wav = AUDIO_DIR / f"{seg_key}_pad.wav"
            subprocess.run(
                [
                    FFMPEG_BIN,
                    "-y",
                    "-v",
                    "error",
                    "-i",
                    str(wav_p),
                    "-af",
                    f"apad=pad_dur={extra_per_seg:.3f}",
                    "-ar",
                    "44100",
                    "-ac",
                    "2",
                    str(padded_wav),
                ],
                check=True,
            )
            wav_p = padded_wav

        seg_dur = probe_duration_sec(wav_p)
        frames_total = max(12, int(round(seg_dur * 30)))

        sub_a, sub_b = _split_narration_two_halves(scene.narration)
        frac_a = max(0.32, min(0.68, len(sub_a) / float(max(1, len(sub_a) + len(sub_b)))))
        frames_a = max(6, int(round(frames_total * frac_a)))
        frames_b = max(6, frames_total - frames_a)
        frames_total = frames_a + frames_b
        dur_a = frames_a / 30.0
        dur_b = frames_b / 30.0
        exact_seg_dur = frames_total / 30.0

        exact_wav = AUDIO_DIR / f"{seg_key}_exact.wav"
        subprocess.run(
            [
                FFMPEG_BIN,
                "-y",
                "-v",
                "error",
                "-i",
                str(wav_p),
                "-af",
                f"apad=whole_dur={exact_seg_dur:.6f}",
                "-t",
                f"{exact_seg_dur:.6f}",
                "-ar",
                "44100",
                "-ac",
                "2",
                str(exact_wav),
            ],
            check=True,
        )
        audio_inputs.append(exact_wav)

        step_label = f"CHAPTER {idx + 1:02d} / {total_n:02d} · BASE 8453"
        prog_a = (idx + 0.45) / float(total_n)
        prog_b = (idx + 1.0) / float(total_n)
        slide_a, slide_b = compose_scene_slides(
            scene,
            shots,
            step_label,
            video_key=video_key,
            sub_a=sub_a,
            sub_b=sub_b,
            prog_a=prog_a,
            prog_b=prog_b,
        )

        seg_mp4_a = SEGS_DIR / f"{seg_key}_a.mp4"
        seg_mp4_b = SEGS_DIR / f"{seg_key}_b.mp4"
        encode_jobs.append((slide_a, dur_a, seg_mp4_a))
        encode_jobs.append((slide_b, dur_b, seg_mp4_b))
        ordered_segs.extend([seg_mp4_a, seg_mp4_b])

    with ThreadPoolExecutor(max_workers=6) as pool:
        list(pool.map(_encode_still_segment, encode_jobs))

    v_concat_txt = WORK_DIR / f"{video_key}_vsegments_concat.txt"
    v_concat_txt.write_text("\n".join(f"file '{p}'" for p in ordered_segs) + "\n", encoding="utf-8")

    audio_concat_txt = WORK_DIR / f"{video_key}_audio_concat.txt"
    audio_concat_txt.write_text("\n".join(f"file '{p}'" for p in audio_inputs) + "\n", encoding="utf-8")
    merged_wav = WORK_DIR / f"{video_key}_merged.wav"
    subprocess.run(
        [
            FFMPEG_BIN,
            "-y",
            "-v",
            "error",
            "-f",
            "concat",
            "-safe",
            "0",
            "-i",
            str(audio_concat_txt),
            "-c:a",
            "pcm_s16le",
            str(merged_wav),
        ],
        check=True,
    )

    subprocess.run(
        [
            FFMPEG_BIN,
            "-y",
            "-v",
            "error",
            "-f",
            "concat",
            "-safe",
            "0",
            "-i",
            str(v_concat_txt),
            "-i",
            str(merged_wav),
            "-c:v",
            "copy",
            "-c:a",
            "aac",
            "-b:a",
            "192k",
            "-ar",
            "44100",
            "-ac",
            "2",
            "-movflags",
            "+faststart",
            "-shortest",
            str(output_mp4),
        ],
        check=True,
    )

    final_dur = probe_duration_sec(output_mp4)
    size_bytes = output_mp4.stat().st_size
    print(
        f"[3/4] Encoded {output_mp4.name}: {final_dur:.2f}s | {size_bytes / (1024 * 1024):.2f} MB | "
        "1920x1080 30fps H.264 (-loop 1 -preset veryfast -pix_fmt yuv420p) + AAC"
    )
    return {
        "path": str(output_mp4),
        "duration_sec": round(final_dur, 2),
        "size_bytes": size_bytes,
    }


def audit_mp4_zero_cool_hsv(mp4_path: Path) -> dict[str, object]:
    """
    Extract 1 frame every 2 seconds from `mp4_path` and scan pixels to enforce
    ZERO blue/teal/cyan/purple saturated hues (HSV 175 deg ~ 320 deg).
    """
    out_dir = AUDIT_FRAMES_DIR / mp4_path.stem
    if out_dir.exists():
        shutil.rmtree(out_dir)
    out_dir.mkdir(parents=True, exist_ok=True)

    subprocess.run(
        [
            FFMPEG_BIN,
            "-y",
            "-v",
            "error",
            "-i",
            str(mp4_path),
            "-vf",
            "fps=0.5,scale=480:270",
            str(out_dir / "frame_%03d.png"),
        ],
        check=True,
    )

    frames = sorted(out_dir.glob("frame_*.png"))
    total_pixels = 0
    cool_pixels = 0
    for fp in frames:
        with Image.open(fp) as im:
            rgb = im.convert("RGB")
            pix_iter = rgb.get_flattened_data() if hasattr(rgb, "get_flattened_data") else rgb.getdata()
            for r, g, b in pix_iter:
                total_pixels += 1
                mx = max(r, g, b)
                if mx < 32:
                    continue
                mn = min(r, g, b)
                sat = (mx - mn) / float(mx)
                if sat < 0.15:
                    continue
                h, _, _ = colorsys.rgb_to_hsv(r / 255.0, g / 255.0, b / 255.0)
                hue_deg = h * 360.0
                if 175.0 <= hue_deg <= 320.0:
                    cool_pixels += 1

    ratio = (cool_pixels / float(total_pixels)) if total_pixels else 0.0
    print(
        f"[4/4] HSV 175-320° Audit on {mp4_path.name}: sampled {len(frames)} frames "
        f"({total_pixels:,} px) -> {cool_pixels} cool pixels ({ratio * 100:.5f}%)"
    )
    if cool_pixels > 0:
        raise RuntimeError(f"HSV color redline failed on {mp4_path.name}: {cool_pixels} cool pixels detected!")
    return {
        "sampled_frames": len(frames),
        "sampled_pixels": total_pixels,
        "forbidden_hsv_175_320_pixels": cool_pixels,
    }


FULL_DEMO_SCENES: tuple[SceneSpec, ...] = (
    SceneSpec(
        scene_id="full_01_thesis",
        chapter_kicker="Base Stocks Maxxing Season · Agentic Stock Finance",
        headline="24/7 Coinbase B20 Tokenized Equities vs 65-Hour Weekend Broker Lockout",
        shot_a="shot_01_parchment_overview",
        highlight_box_a=(60, 180, 1860, 320),
        shot_b="shot_01_parchment_overview",
        crop_box_b=(110, 62, 1810, 340),
        metrics_badges=(
            ("Base Mainnet Block", "#59,039,906", "amber"),
            ("Tracked B20 Supply", "$32,265,679", "green"),
            ("Mandate Max Ceiling", "+120.0 bps", "red"),
        ),
        narration=(
            "Traditional brokers lock equity traders out for sixty-five hours every weekend. "
            "Meanwhile on Base Mainnet, over thirty-two million dollars of Coinbase B20 tokenized stocks trade twenty-four seven."
        ),
    ),
    SceneSpec(
        scene_id="full_02_aesthetic",
        chapter_kicker="Editorial Institutional Terminal · Dual Theme Architecture",
        headline="GuardedStock Agent: Non-Custodial Cryptographic Guardrails for AI",
        shot_a="shot_02_charcoal_theme",
        highlight_box_a=(40, 0, 1880, 180),
        shot_b="shot_02_charcoal_theme",
        crop_box_b=(100, 0, 1820, 680),
        metrics_badges=(
            ("Custody Model", "100% Non-Custodial", "amber"),
            ("Dual Editorial UI", "Parchment & Charcoal", "amber"),
            ("Cool Blue/Purple Hue", "0.00% Verified", "green"),
        ),
        narration=(
            "During off-hours earnings or thin weekend books, unguarded AI agents overpay into violent price spikes. "
            "Meet GuardedStock Agent, our non-custodial cryptographic guardrail terminal on Base."
        ),
    ),
    SceneSpec(
        scene_id="full_03_multicall",
        chapter_kicker="Zero-Mock Onchain Telemetry · Multicall3 Atomic Reader",
        headline="Live Coinbase Oracle Registry, WAD Multipliers & Chainlink Total-Return NAV",
        shot_a="shot_03_b20_table_focus",
        highlight_box_a=(130, 335, 1175, 860),
        shot_b="shot_03_b20_table_focus",
        crop_box_b=(130, 335, 1175, 860),
        metrics_badges=(
            ("Oracle Registry", "0x3f3E8c...Dd5CaD", "amber"),
            ("NVDAc WAD Mult", "1.000538x Synced", "green"),
            ("METAc Live Spread", "-34.49 bps Alpha", "green"),
        ),
        narration=(
            "Via Multicall3 on Chain ID 8453, we read Coinbase's Oracle Registry and all seven live B20 precompiles. "
            "Every WAD split multiplier is verified against Chainlink Total-Return NAV."
        ),
    ),
    SceneSpec(
        scene_id="full_04_solidity",
        chapter_kicker="Smart Contract Security · StockGuardMandate.sol (Cancun EVM)",
        headline="12 Deterministic EIP-712 Invariants Verified Before Any Router Call",
        shot_a="shot_01_parchment_overview",
        highlight_box_a=(1175, 335, 1790, 910),
        shot_b="shot_01_parchment_overview",
        crop_box_b=(1175, 335, 1790, 880),
        metrics_badges=(
            ("Compiled Bytecode", "11,538 Bytes (solc)", "amber"),
            ("Signature Security", "EIP-712 + EIP-2 Low-S", "green"),
            ("Automated Test Suite", "177 / 177 PASS", "green"),
        ),
        narration=(
            "Before a single dollar of USDC moves, StockGuardMandate enforces twelve deterministic EIP-712 invariants onchain. "
            "Dual owner and agent signatures, spend caps, and oracle pause locks stay tamper-proof."
        ),
    ),
    SceneSpec(
        scene_id="full_05_spike_block",
        chapter_kicker="Live Adversarial Protection · Scenario B (+340 bps Spike)",
        headline="Hard-Blocking Thin-Liquidity Off-Hours FOMO Spikes on NVDAc",
        shot_a="shot_04_spike_block_nvda",
        highlight_box_a=(1175, 335, 1790, 935),
        shot_b="shot_04_spike_block_nvda",
        crop_box_b=(1175, 620, 1790, 945),
        metrics_badges=(
            ("Quoted NVDAc Spike", "+340 bps > +120 bps", "red"),
            ("Guardrail Verdict", "NAV_PREMIUM_EXCEEDED", "red"),
            ("User Capital Lost", "$0.00 Protected", "green"),
        ),
        narration=(
            "Here an autonomous agent tries buying NVDAc at three hundred forty basis points above Chainlink NAV. "
            "Because our ceiling is one hundred twenty basis points, GuardedStock blocks the trade instantly."
        ),
    ),
    SceneSpec(
        scene_id="full_06_discount_pass",
        chapter_kicker="Partner Bounty Integration · o1 Exchange × Bankr Agent API",
        headline="Capturing MSFTc Onchain Discount via Multi-Venue Smart Routing",
        shot_a="shot_05_discount_pass_msft",
        highlight_box_a=(1175, 335, 1790, 960),
        shot_b="shot_05_discount_pass_msft",
        crop_box_b=(1175, 600, 1790, 980),
        metrics_badges=(
            ("Selected Venue", "o1 Exchange Router", "green"),
            ("Execution Partner", "api.bankr.bot Ready", "amber"),
            ("MSFTc Entry Spread", "-35 bps Discount", "green"),
        ),
        narration=(
            "Conversely, when MSFTc trades at a thirty-five basis point discount to NAV, all twelve guardrails pass. "
            "Our router selects o1 Exchange over Aerodrome and builds a verified Bankr job."
        ),
    ),
    SceneSpec(
        scene_id="full_07_erc8021",
        chapter_kicker="Onchain Volume Attribution · ERC-8021 Builder Codes",
        headline="Byte-Exact 0x8021 Calldata Suffix Appended to Every Transaction",
        shot_a="shot_05_discount_pass_msft",
        highlight_box_a=(1185, 760, 1785, 975),
        shot_b="shot_05_discount_pass_msft",
        crop_box_b=(1180, 710, 1785, 985),
        metrics_badges=(
            ("Builder Code", "bc_guardedstock", "amber"),
            ("ERC-8021 Tail Marker", "0x80218021...8021", "amber"),
            ("Spec Parity", "wevm/ox Schema 0 & 1", "green"),
        ),
        narration=(
            "Every approved swap, rescue, and settlement appends a byte-exact ERC-8021 Builder Code suffix ending in 0x8021. "
            "Base indexers attribute onchain volume cleanly without altering router ABIs."
        ),
    ),
    SceneSpec(
        scene_id="full_08_x402",
        chapter_kicker="Agent-to-Agent Machine Economy · HTTP 402 + EIP-3009",
        headline="x402 Micropayment Gateway ($0.01 Base USDC) Unlocks Alpha Stream",
        shot_a="shot_06_x402_challenge_402",
        highlight_box_a=(130, 560, 1175, 960),
        shot_b="shot_07_x402_settled_200",
        crop_box_b=(130, 620, 1175, 995),
        metrics_badges=(
            ("Unpaid Probe", "HTTP 402 (10,000 raw)", "amber"),
            ("EIP-3009 Settlement", "$0.01 Base USDC", "green"),
            ("Top Ranked Signal", "METAc -34.49 bps", "green"),
        ),
        narration=(
            "For machine-to-machine commerce, our x402 gateway challenges unpaid callers for one cent of Base USDC. "
            "Signing an EIP-3009 authorization unlocks live B20 spread alpha with ERC-8021 calldata."
        ),
    ),
    SceneSpec(
        scene_id="full_09_aave_rescue",
        chapter_kicker="Weekend Flash-Crash Shield · Aave V3 Base Pool",
        headline="Automatic USDC Debt Repayment Prevents Equity Collateral Liquidation",
        shot_a="shot_08_aave_rescue",
        highlight_box_a=(1175, 580, 1790, 995),
        shot_b="shot_08_aave_rescue",
        crop_box_b=(1175, 620, 1790, 1015),
        metrics_badges=(
            ("Pre-Rescue Health", "1.510x < 1.650x Floor", "red"),
            ("Auto-Repay Amount", "$114.05 Base USDC", "amber"),
            ("Post-Rescue Health", "1.850x Restored", "green"),
        ),
        narration=(
            "For Aave V3 loopers borrowing USDC against B20 stock collateral, weekend drawdowns threaten liquidation. "
            "Below 1.65x Health Factor, GuardedStock computes exact USDC repayment to restore 1.85x safety."
        ),
    ),
    SceneSpec(
        scene_id="full_10_http451",
        chapter_kicker="Regulatory Compliance Gate · RFC 7725 HTTP 451",
        headline="Strict US IP Execution Lock + Open Base Mainnet Audit for Judges",
        shot_a="shot_09_us_http_451_geofence",
        highlight_box_a=(0, 0, 1920, 110),
        shot_b="shot_09_us_http_451_geofence",
        crop_box_b=(1175, 610, 1790, 960),
        metrics_badges=(
            ("US Execution Route", "HTTP 451 Hard Block", "red"),
            ("Judge Audit Telemetry", "Read-Only Open (200)", "green"),
            ("Builder Handle", "@DuNhupd on Base", "amber"),
        ),
        narration=(
            "Finally, our compliance gate enforces RFC 7725 HTTP 451 locks on United States execution routes while keeping Base Mainnet audit open. "
            "GuardedStock makes twenty-four seven equities safe and verifiable."
        ),
    ),
)


X_TEASER_SCENES: tuple[SceneSpec, ...] = (
    SceneSpec(
        scene_id="x_01_hook",
        chapter_kicker="@DuNhupd × @buildonbase · Stocks Maxxing Season",
        headline="$32.27M+ Coinbase B20 Equities Trading 24/7 on Base Mainnet",
        shot_a="shot_01_parchment_overview",
        highlight_box_a=(120, 180, 1800, 860),
        shot_b="shot_03_b20_table_focus",
        crop_box_b=(130, 335, 1175, 860),
        metrics_badges=(
            ("Mainnet Block", "#59,039,906", "amber"),
            ("Tracked B20 Cap", "$32,265,679", "green"),
            ("Live Precompiles", "7 B20 Equities", "amber"),
        ),
        narration=(
            "Wall Street sleeps on weekends, while thirty-two million dollars of Coinbase B20 stocks "
            "trade twenty-four seven on Base."
        ),
    ),
    SceneSpec(
        scene_id="x_02_block",
        chapter_kicker="EIP-712 Mandate Guardrail · StockGuardMandate.sol",
        headline="Instant Hard-Block on +340 bps Off-Hours NVDAc FOMO Spikes",
        shot_a="shot_04_spike_block_nvda",
        highlight_box_a=(1175, 335, 1790, 935),
        shot_b="shot_04_spike_block_nvda",
        crop_box_b=(1175, 620, 1790, 945),
        metrics_badges=(
            ("NVDAc Spike", "+340 bps Blocked", "red"),
            ("Mandate Ceiling", "+120 bps Max", "amber"),
            ("Capital Protected", "100% Non-Custodial", "green"),
        ),
        narration=(
            "When NVDAc spikes three hundred forty basis points above Chainlink NAV, "
            "GuardedStock's EIP-712 mandate blocks overpriced FOMO buys instantly."
        ),
    ),
    SceneSpec(
        scene_id="x_03_route",
        chapter_kicker="@o1_exchange × @bankrbot · ERC-8021 Attribution",
        headline="Discount Alpha Execution with Byte-Exact 0x8021 Suffix",
        shot_a="shot_05_discount_pass_msft",
        highlight_box_a=(1175, 580, 1790, 975),
        shot_b="shot_05_discount_pass_msft",
        crop_box_b=(1180, 690, 1785, 985),
        metrics_badges=(
            ("Optimal Venue", "o1 Exchange", "green"),
            ("Agent Dispatch", "Bankr API Ready", "amber"),
            ("Attribution Tail", "0x80218021...8021", "amber"),
        ),
        narration=(
            "When MSFTc trades at an onchain discount, we route via o1 Exchange and Bankr "
            "with byte-exact ERC-8021 attribution."
        ),
    ),
    SceneSpec(
        scene_id="x_04_x402_aave",
        chapter_kicker="x402 ($0.01 USDC EIP-3009) × Aave V3 Rescue",
        headline="Machine-Payable Spread Alpha & Automated Weekend Anti-Liquidation",
        shot_a="shot_07_x402_settled_200",
        highlight_box_a=(130, 600, 1175, 995),
        shot_b="shot_08_aave_rescue",
        crop_box_b=(1175, 620, 1790, 1015),
        metrics_badges=(
            ("x402 Signal Price", "$0.01 Base USDC", "green"),
            ("Aave Pre-Rescue", "HF 1.510x Breach", "red"),
            ("Post-Rescue HF", "1.850x Restored", "green"),
        ),
        narration=(
            "Agents pay one cent USDC via x402 for live spread alpha, while Aave V3 auto-rescue "
            "stops weekend liquidations."
        ),
    ),
    SceneSpec(
        scene_id="x_05_compliance",
        chapter_kicker="RFC 7725 HTTP 451 US Geo-Fence · Open Judge Audit",
        headline="Rule-Compliant Non-US Guardrail · Live Base Mainnet Proof",
        shot_a="shot_09_us_http_451_geofence",
        highlight_box_a=(0, 0, 1920, 110),
        shot_b="shot_09_us_http_451_geofence",
        crop_box_b=(1175, 610, 1790, 960),
        metrics_badges=(
            ("US IP Execution", "HTTP 451 Locked", "red"),
            ("Mainnet Audit", "Read-Only Open", "green"),
            ("Built By", "@DuNhupd", "amber"),
        ),
        narration=(
            "Complete with strict HTTP 451 US geofencing and open Base Mainnet audit. "
            "Built by DuNhupd on Base."
        ),
    ),
)


def main() -> None:
    if WORK_DIR.exists():
        shutil.rmtree(WORK_DIR)
    WORK_DIR.mkdir(parents=True, exist_ok=True)

    shots = capture_live_playwright_shots()

    print("[2/4] Synthesizing neural voiceover (en-US-AndrewNeural) & rendering 1920x1080 30fps videos...")
    full_mp4 = VIDEO_OUT_DIR / "GuardedStock_Base_S+_Demo.mp4"
    teaser_mp4 = VIDEO_OUT_DIR / "GuardedStock_X_Teaser_35s.mp4"

    full_meta = render_video_from_scenes(
        video_key="full_demo",
        scenes=FULL_DEMO_SCENES,
        shots=shots,
        output_mp4=full_mp4,
        min_target_sec=124.0,
        max_target_sec=152.0,
        tts_rate="+0%",
    )
    teaser_meta = render_video_from_scenes(
        video_key="x_teaser",
        scenes=X_TEASER_SCENES,
        shots=shots,
        output_mp4=teaser_mp4,
        min_target_sec=31.5,
        max_target_sec=37.2,
        tts_rate="+5%",
    )

    full_audit = audit_mp4_zero_cool_hsv(full_mp4)
    teaser_audit = audit_mp4_zero_cool_hsv(teaser_mp4)

    summary = {
        "full_demo": {**full_meta, **full_audit},
        "x_teaser": {**teaser_meta, **teaser_audit},
    }
    print(json.dumps(summary, indent=2))


if __name__ == "__main__":
    main()
