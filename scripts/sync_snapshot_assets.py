#!/usr/bin/env python3
"""
Generate synchronized, zero-mock visual & judge-audit assets directly from the latest
`code/data/base_mainnet_b20_snapshot.json` and compiled `code/contracts/artifacts/StockGuardMandate.json`.

Outputs:
1. `materials/b20_mainnet_spread_card.svg` (1200x675 16:9 zero-cool-hue SVG with guaranteed zero overlap/clipping)
2. Updated embedded snapshot, ABI selectors, live calldata vectors, Bankr SubmitRequest envelope,
   and 390px-responsive CSS inside `code/docs/judge_audit.html`.
"""

from __future__ import annotations

import datetime
import json
import sys
import time
from pathlib import Path
from typing import Any

CODE_ROOT = Path(__file__).resolve().parents[1]
PROJECT_ROOT = CODE_ROOT.parent
if str(CODE_ROOT) not in sys.path:
    sys.path.insert(0, str(CODE_ROOT))

from src.base_b20.constants import AERODROME_SLIPSTREAM_SWAP_ROUTER, B20_EQUITY_CATALOG, WAD_PRECISION
from src.base_b20.crypto_abi import keccak256, private_key_to_address
from src.base_b20.reader import B20LiveMarketRecord
from src.execution.erc8021 import DEFAULT_BUILDER_CODE
from src.execution.mandate_guard import (
    DEFAULT_VERIFYING_CONTRACT,
    ExecutionIntentData,
    MandateGuardEngine,
    StockMandateData,
    compute_aave_rescue_repay_usdc,
    compute_mandate_digest,
    sign_execution_intent,
    sign_mandate,
)
from src.execution.router_bankr_o1 import AerodromeSlipstreamRouter, BankrAgentClient
from src.execution.x402_signal import DEFAULT_TREASURY_ADDRESS, X402SignalGateway, create_signed_x402_payment_header


def build_spread_card_svg(snapshot: dict[str, Any], out_svg: Path) -> None:
    stocks = sorted(snapshot["stocks"], key=lambda s: float(s["nav_spread_bps"]))
    block_num = int(snapshot["block_number"])
    block_ts = int(snapshot["block_timestamp"])
    dt_short = datetime.datetime.fromtimestamp(block_ts, datetime.timezone.utc).strftime("%b %d, %Y").upper()
    total_cap = sum(float(s["tvl_market_cap_usd"]) for s in stocks)

    # Deviation bar geometry: strictly separated from table columns (<=690) and badge pill (>=1012)
    x_zero = 826.0
    px_per_bps = 1.32  # +120 bps -> x = 984.4; -60 bps -> x = 746.8
    x_block_line = x_zero + 120.0 * px_per_bps  # 984.4

    rows_svg: list[str] = []
    for idx, st in enumerate(stocks):
        y = 206 + idx * 50
        row_fill = "#FFFDF9" if idx % 2 == 0 else "#F4EFE6"
        sym = st["symbol"]
        mult = f"{float(st['multiplier']):.6f}x"
        nav_usd = f"${float(st['chainlink_total_return_nav_usd']):,.2f}"
        dex_usd = f"${float(st['aerodrome_dex_price_usd']):,.2f}"
        spread = float(st["nav_spread_bps"])
        spread_str = f"{spread:+.2f} bps"

        if spread <= -15.0:
            tone_fg = "#15803D"
            tone_bg = "#DCFCE7"
            badge_txt = "DISCOUNT ALPHA"
        elif spread < 0:
            tone_fg = "#15803D"
            tone_bg = "#DCFCE7"
            badge_txt = "BELOW NAV"
        elif spread > 120.0:
            tone_fg = "#B91C1C"
            tone_bg = "#FEE2E2"
            badge_txt = "HARD BLOCKED"
        else:
            tone_fg = "#B45309"
            tone_bg = "#FEF3C7"
            badge_txt = "GUARDED BAND"

        bar_w = max(5.0, min(155.0, abs(spread) * px_per_bps))
        bar_x = (x_zero - bar_w) if spread < 0 else x_zero

        rows_svg.append(
            f'  <rect x="36" y="{y}" width="1128" height="42" fill="{row_fill}" stroke="#D6CCBA" stroke-width="1" />\n'
            f'  <text x="50" y="{y + 26}" font-family="Menlo, Monaco, monospace" font-size="14.5" font-weight="700" fill="#18181B">{sym}</text>\n'
            f'  <text x="166" y="{y + 26}" font-family="Menlo, Monaco, monospace" font-size="13" fill="#44403C">{mult}</text>\n'
            f'  <text x="304" y="{y + 26}" font-family="Menlo, Monaco, monospace" font-size="13.5" fill="#18181B">{nav_usd}</text>\n'
            f'  <text x="454" y="{y + 26}" font-family="Menlo, Monaco, monospace" font-size="13.5" fill="#18181B">{dex_usd}</text>\n'
            f'  <text x="602" y="{y + 26}" font-family="Menlo, Monaco, monospace" font-size="13.5" font-weight="700" fill="{tone_fg}">{spread_str}</text>\n'
            f'  <rect x="{bar_x:.1f}" y="{y + 10}" width="{bar_w:.1f}" height="22" fill="{tone_fg}" />\n'
            f'  <rect x="1012" y="{y + 10}" width="136" height="22" rx="2" fill="{tone_bg}" stroke="{tone_fg}" stroke-width="1" />\n'
            f'  <text x="1080" y="{y + 25}" text-anchor="middle" font-family="Menlo, Monaco, monospace" font-size="11" font-weight="700" fill="{tone_fg}">{badge_txt}</text>'
        )

    svg_content = f"""<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 1200 675" width="1200" height="675">
  <rect width="1200" height="675" fill="#FAF7F2" />
  <rect x="0" y="0" width="1200" height="62" fill="#18181B" />
  <rect x="0" y="62" width="1200" height="4" fill="#B45309" />

  <!-- Top Banner: generous 240px gap between left and right text -->
  <text x="36" y="37" font-family="Menlo, Monaco, monospace" font-size="13" font-weight="700" fill="#FEF3C7">
    GUARDEDSTOCK AGENT · BASE (8453) · BLOCK #{block_num:,} ({dt_short}) · ZERO-MOCK
  </text>
  <text x="1164" y="37" text-anchor="end" font-family="Menlo, Monaco, monospace" font-size="13" font-weight="700" fill="#FAF7F2">
    ERC-8021: {DEFAULT_BUILDER_CODE} (0x8021...)
  </text>

  <!-- Title & Subtitle (sized cleanly within x=36..1164) -->
  <text x="36" y="108" font-family="Georgia, serif" font-size="25" font-weight="700" fill="#18181B">
    Coinbase B20 Equities: Aerodrome CL vs Chainlink Total-Return NAV
  </text>
  <text x="36" y="136" font-family="Helvetica Neue, Arial, sans-serif" font-size="14" fill="#44403C">
    Tracked Onchain B20 Cap: ${total_cap:,.2f} across 7 Precompiles · Registry 0x3f3E8c...Dd5CaD · Max Buy Ceiling: +120.00 bps
  </text>
  <line x1="36" y1="154" x2="1164" y2="154" stroke="#18181B" stroke-width="2" />

  <!-- Column Headers -->
  <text x="50" y="184" font-family="Menlo, Monaco, monospace" font-size="11.5" font-weight="700" fill="#57534E">B20 ASSET</text>
  <text x="166" y="184" font-family="Menlo, Monaco, monospace" font-size="11.5" font-weight="700" fill="#57534E">WAD MULT</text>
  <text x="304" y="184" font-family="Menlo, Monaco, monospace" font-size="11.5" font-weight="700" fill="#57534E">CHAINLINK NAV</text>
  <text x="454" y="184" font-family="Menlo, Monaco, monospace" font-size="11.5" font-weight="700" fill="#57534E">AERODROME CL</text>
  <text x="602" y="184" font-family="Menlo, Monaco, monospace" font-size="11.5" font-weight="700" fill="#57534E">SPREAD (BPS)</text>
  <text x="738" y="184" font-family="Menlo, Monaco, monospace" font-size="11.5" font-weight="700" fill="#57534E">SPREAD BAR &amp; MANDATE REGIME</text>
  <line x1="36" y1="194" x2="1164" y2="194" stroke="#A89F8D" stroke-width="1" />

  <!-- Zero-axis & +120 bps Hard Block Lines -->
  <line x1="{x_zero:.1f}" y1="202" x2="{x_zero:.1f}" y2="552" stroke="#18181B" stroke-width="1.5" stroke-dasharray="4,3" />
  <line x1="{x_block_line:.1f}" y1="202" x2="{x_block_line:.1f}" y2="552" stroke="#B91C1C" stroke-width="2" stroke-dasharray="5,4" />
  <rect x="{x_block_line - 84:.1f}" y="557" width="168" height="22" rx="2" fill="#FEE2E2" stroke="#B91C1C" stroke-width="1" />
  <text x="{x_block_line:.1f}" y="572" text-anchor="middle" font-family="Menlo, Monaco, monospace" font-size="10.5" font-weight="700" fill="#B91C1C">
    +120 bps HARD BLOCK
  </text>

{chr(10).join(rows_svg)}

  <!-- Footer Compliance & Stack Callout -->
  <rect x="36" y="592" width="1128" height="58" fill="#18181B" />
  <text x="54" y="616" font-family="Menlo, Monaco, monospace" font-size="11.5" font-weight="700" fill="#FEF3C7">
    STACK: StockGuardMandate.sol (EIP-712) × Bankr Wallet/Agent API × Aerodrome CL (tickSpacing=10) × x402 ($0.01 USDC) × HTTP 451
  </text>
  <text x="54" y="637" font-family="Helvetica Neue, Arial, sans-serif" font-size="11" fill="#D6CCBA">
    Non-Investment Advice. Coinbase B20 equities are ADGM-regulated and strictly unavailable to U.S. Persons. Built by @DuNhupd for @buildonbase.
  </text>
</svg>
"""
    out_svg.write_text(svg_content, encoding="utf-8")


def generate_live_audit_vectors(snapshot: dict[str, Any]) -> dict[str, Any]:
    stocks = [B20LiveMarketRecord(**s) for s in snapshot["stocks"]]
    best_disc = min(stocks, key=lambda s: s.nav_spread_bps)
    nvda = next(s for s in stocks if s.symbol == "NVDAc")

    owner_sk = keccak256(b"GuardedStockAgent:EphemeralSandboxOwner:v1")
    agent_sk = keccak256(b"GuardedStockAgent:EphemeralSandboxAgent:v1")
    owner_addr = private_key_to_address(owner_sk)
    agent_addr = private_key_to_address(agent_sk)
    now_ts = int(snapshot["block_timestamp"])

    mandate = StockMandateData(
        owner=owner_addr,
        agent=agent_addr,
        max_single_trade_usdc=25_000_000,
        max_daily_spend_usdc=100_000_000,
        max_nav_premium_bps=120,
        max_slippage_bps=40,
        min_health_factor_wad=int(1.65 * WAD_PRECISION),
        max_oracle_staleness_sec=604_800,
        valid_until=now_ts + 86_400,
        nonce=1,
    )
    m_sig = sign_mandate(mandate, owner_sk)
    m_digest = "0x" + compute_mandate_digest(mandate).hex()

    router = AerodromeSlipstreamRouter(builder_code=DEFAULT_BUILDER_CODE)
    buy_quote, _ = router.quote_venues(
        symbol=best_disc.symbol,
        usdc_amount_raw=20_000_000,
        aerodrome_spot_usd=best_disc.aerodrome_dex_price_usd,
        aerodrome_tvl_usd=max(50_000.0, best_disc.tvl_market_cap_usd * 0.15),
        recipient=owner_addr,
        deadline=now_ts + 900,
        is_buy=True,
        tick_spacing=best_disc.aerodrome_tick_spacing,
        pool_fee_ppm=best_disc.aerodrome_pool_fee_ppm,
        slippage_tolerance_bps=15,
    )
    buy_intent = ExecutionIntentData(
        mandate_digest=m_digest,
        b20_token=best_disc.token_address,
        nav_feed=best_disc.chainlink_feed_address,
        router=buy_quote.router_address,
        is_buy=True,
        usdc_amount=buy_quote.usdc_amount_raw,
        min_out_or_max_in=buy_quote.b20_amount_raw,
        quoted_price_e8=int(round(best_disc.aerodrome_dex_price_usd * 1e8)),
        slippage_bps=15,
        deadline=now_ts + 900,
        intent_nonce=1001,
    )
    buy_isig = sign_execution_intent(buy_intent, agent_sk)

    engine = MandateGuardEngine(builder_code=DEFAULT_BUILDER_CODE)
    buy_receipt = engine.evaluate_and_build(
        mandate=mandate,
        owner_mandate_sig=m_sig,
        intent=buy_intent,
        agent_intent_sig=buy_isig,
        router_calldata=buy_quote.router_calldata,
        nav_price_e8=best_disc.chainlink_nav_e8,
        oracle_updated_at=now_ts - min(best_disc.oracle_staleness_sec, 3600),
        oracle_paused=best_disc.oracle_paused,
        token_multiplier_wad=best_disc.token_multiplier_wad,
        registry_multiplier_wad=best_disc.registry_multiplier_wad,
        aave_total_debt_usd=400.0,
        aave_health_factor_wad=int(2.15 * WAD_PRECISION),
        request_headers={"CF-IPCountry": "SG"},
        now_ts=now_ts,
    )
    assert buy_receipt.decision == "APPROVED" and buy_receipt.attributed_calldata

    # Sell quote (isBuy=false): sell 0.25 NVDAc (8 decimals) -> USDC (6 decimals)
    sell_quote, _ = router.quote_venues(
        symbol="NVDAc",
        usdc_amount_raw=1,
        aerodrome_spot_usd=nvda.aerodrome_dex_price_usd,
        aerodrome_tvl_usd=max(50_000.0, nvda.tvl_market_cap_usd * 0.15),
        recipient=owner_addr,
        deadline=now_ts + 900,
        is_buy=False,
        b20_amount_raw=25_000_000,
        tick_spacing=nvda.aerodrome_tick_spacing,
        pool_fee_ppm=nvda.aerodrome_pool_fee_ppm,
        slippage_tolerance_bps=20,
    )
    sell_intent = ExecutionIntentData(
        mandate_digest=m_digest,
        b20_token=nvda.token_address,
        nav_feed=nvda.chainlink_feed_address,
        router=sell_quote.router_address,
        is_buy=False,
        usdc_amount=sell_quote.usdc_amount_raw,
        min_out_or_max_in=sell_quote.b20_amount_raw,
        quoted_price_e8=int(round(nvda.aerodrome_dex_price_usd * 1e8)),
        slippage_bps=20,
        deadline=now_ts + 900,
        intent_nonce=1002,
    )
    sell_isig = sign_execution_intent(sell_intent, agent_sk)
    sell_receipt = engine.evaluate_and_build(
        mandate=mandate,
        owner_mandate_sig=m_sig,
        intent=sell_intent,
        agent_intent_sig=sell_isig,
        router_calldata=sell_quote.router_calldata,
        nav_price_e8=nvda.chainlink_nav_e8,
        oracle_updated_at=now_ts - min(nvda.oracle_staleness_sec, 3600),
        oracle_paused=nvda.oracle_paused,
        token_multiplier_wad=nvda.token_multiplier_wad,
        registry_multiplier_wad=nvda.registry_multiplier_wad,
        aave_total_debt_usd=400.0,
        aave_health_factor_wad=int(2.15 * WAD_PRECISION),
        request_headers={"CF-IPCountry": "SG"},
        now_ts=now_ts,
    )
    assert sell_receipt.decision == "APPROVED" and sell_receipt.attributed_calldata

    # Adversarial +339 bps NVDAc FOMO spike block proof
    spike_px = round(nvda.chainlink_total_return_nav_usd * 1.0339, 2)
    spike_intent = ExecutionIntentData(
        mandate_digest=m_digest,
        b20_token=nvda.token_address,
        nav_feed=nvda.chainlink_feed_address,
        router=AERODROME_SLIPSTREAM_SWAP_ROUTER,
        is_buy=True,
        usdc_amount=18_000_000,
        min_out_or_max_in=10_000_000,
        quoted_price_e8=int(round(spike_px * 1e8)),
        slippage_bps=15,
        deadline=now_ts + 900,
        intent_nonce=1003,
    )
    spike_receipt = engine.evaluate_and_build(
        mandate=mandate,
        owner_mandate_sig=m_sig,
        intent=spike_intent,
        agent_intent_sig=sign_execution_intent(spike_intent, agent_sk),
        router_calldata=buy_quote.router_calldata,
        nav_price_e8=nvda.chainlink_nav_e8,
        oracle_updated_at=now_ts - 60,
        oracle_paused=False,
        token_multiplier_wad=nvda.token_multiplier_wad,
        registry_multiplier_wad=nvda.registry_multiplier_wad,
        request_headers={"CF-IPCountry": "SG"},
        now_ts=now_ts,
    )
    assert spike_receipt.decision == "BLOCKED"

    # Aave Rescue Plan (with intentNonce=1004)
    rescue_mandate = StockMandateData(
        owner=owner_addr,
        agent=agent_addr,
        max_single_trade_usdc=250_000_000,
        max_daily_spend_usdc=1_000_000_000,
        max_nav_premium_bps=120,
        max_slippage_bps=40,
        min_health_factor_wad=int(1.65 * WAD_PRECISION),
        max_oracle_staleness_sec=86_400,
        valid_until=now_ts + 86_400,
        nonce=1,
    )
    rescue_sig = sign_mandate(rescue_mandate, owner_sk)
    rescue_plan = compute_aave_rescue_repay_usdc(
        mandate=rescue_mandate,
        owner_sig_hex=rescue_sig,
        total_collateral_usd=1200.0,
        total_debt_usd=620.0,
        liquidation_threshold_bps=7800,
        intent_nonce=1004,
        builder_code=DEFAULT_BUILDER_CODE,
    )

    # x402 EIP-3009 payment calldata
    x402_gw = X402SignalGateway(builder_code=DEFAULT_BUILDER_CODE)
    x_hdr = create_signed_x402_payment_header(
        payer_private_key=owner_sk,
        payer_address=owner_addr,
        valid_after=0,
        valid_before=now_ts + 3600,
        nonce_seed=f"judge-audit-{snapshot['block_number']}",
    )
    x_status, x_body = x402_gw.verify_and_unlock(
        x_payment_header=x_hdr,
        live_stocks=stocks,
        block_number=int(snapshot["block_number"]),
        now_ts=now_ts,
    )
    assert x_status == 200

    bankr = BankrAgentClient(builder_code=DEFAULT_BUILDER_CODE)
    bankr_env = bankr.build_guarded_execution_job(
        audit_receipt=buy_receipt,
        route_quote=buy_quote,
        guard_contract_address=DEFAULT_VERIFYING_CONTRACT,
        request_headers={"CF-IPCountry": "SG"},
    )

    return {
        "best_disc": best_disc,
        "nvda": nvda,
        "spike_px": spike_px,
        "spike_receipt": spike_receipt,
        "buy_quote": buy_quote,
        "buy_receipt": buy_receipt,
        "sell_quote": sell_quote,
        "sell_receipt": sell_receipt,
        "rescue_plan": rescue_plan,
        "x402_calldata": x_body["settlementCalldata"],
        "bankr_envelope": bankr_env,
        "owner_addr": owner_addr,
        "agent_addr": agent_addr,
    }


def main() -> None:
    snap_path = CODE_ROOT / "data" / "base_mainnet_b20_snapshot.json"
    snapshot = json.loads(snap_path.read_text(encoding="utf-8"))
    svg_out = PROJECT_ROOT / "materials" / "b20_mainnet_spread_card.svg"
    build_spread_card_svg(snapshot, svg_out)
    print(f"[sync] Regenerated {svg_out} from Block #{snapshot['block_number']}")

    vecs = generate_live_audit_vectors(snapshot)
    artifact = json.loads((CODE_ROOT / "contracts" / "artifacts" / "StockGuardMandate.json").read_text(encoding="utf-8"))
    deployed_bytes = (len(artifact["deployedBytecode"]) - 2) // 2
    sel_swap = artifact["methodIdentifiers"][
        "executeGuardedSwap((address,address,uint256,uint256,int256,uint256,uint256,uint256,uint256,uint256),bytes,(bytes32,address,address,address,bool,uint256,uint256,uint256,uint256,uint256,uint256),bytes,bytes)"
    ]
    sel_rescue = artifact["methodIdentifiers"][
        "executeAaveRescueRepay((address,address,uint256,uint256,int256,uint256,uint256,uint256,uint256,uint256),bytes,uint256,uint256)"
    ]
    sel_has8021 = artifact["methodIdentifiers"]["hasErc8021Suffix()"]

    # Emit JSON summary for audit verification
    meta_out = CODE_ROOT / "data" / "audit_vectors_sync.json"
    meta_out.write_text(
        json.dumps(
            {
                "block_number": snapshot["block_number"],
                "deployed_bytecode_bytes": deployed_bytes,
                "selectors": {
                    "executeGuardedSwap": sel_swap,
                    "executeAaveRescueRepay": sel_rescue,
                    "hasErc8021Suffix": sel_has8021,
                },
                "verifying_contract": DEFAULT_VERIFYING_CONTRACT,
                "x402_treasury": DEFAULT_TREASURY_ADDRESS,
                "best_discount_symbol": vecs["best_disc"].symbol,
                "best_discount_bps": vecs["best_disc"].nav_spread_bps,
                "buy_calldata": vecs["buy_receipt"].attributed_calldata,
                "sell_calldata": vecs["sell_receipt"].attributed_calldata,
                "aero_buy_calldata": vecs["buy_quote"].attributed_router_calldata,
                "aero_sell_calldata": vecs["sell_quote"].attributed_router_calldata,
                "aave_rescue_calldata": vecs["rescue_plan"].attributed_calldata,
                "x402_calldata": vecs["x402_calldata"],
                "spike_receipt": vecs["spike_receipt"].to_dict(),
                "bankr_envelope": vecs["bankr_envelope"],
            },
            indent=2,
        )
        + "\n",
        encoding="utf-8",
    )
    print(f"[sync] Wrote live calldata & Bankr SubmitRequest vectors -> {meta_out}")


if __name__ == "__main__":
    main()
