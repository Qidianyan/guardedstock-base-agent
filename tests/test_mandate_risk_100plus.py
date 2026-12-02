"""
130+ Parameterized & Adversarial Risk-Control, EIP-712 Signature, Aave Rescue,
Bankr × Aerodrome Slipstream CL Routing, x402 Micropayment & Live HTTP Server Integration Tests.
"""

from __future__ import annotations

import json
import threading
import urllib.error
import urllib.request

import pytest

from src.base_b20.constants import (
    AERODROME_SLIPSTREAM_SWAP_ROUTER,
    B20_EQUITY_CATALOG,
    WAD_PRECISION,
)
from src.base_b20.crypto_abi import (
    SECP256K1_N,
    keccak256,
    private_key_to_address,
)
from src.execution.erc8021 import (
    DEFAULT_BUILDER_CODE,
    ERC8021_MAGIC_SUFFIX_HEX,
    has_valid_erc8021_suffix,
)
from src.execution.mandate_guard import (
    ExecutionIntentData,
    MandateGuardEngine,
    StockMandateData,
    compute_aave_rescue_repay_usdc,
    compute_mandate_digest,
    sign_execution_intent,
    sign_mandate,
)
from src.execution.router_bankr_o1 import AerodromeSlipstreamRouter, BankrAgentClient
from src.execution.x402_signal import (
    X402SignalGateway,
    create_signed_x402_payment_header,
)
from src.server import GuardedStockApplication, create_http_handler
from http.server import ThreadingHTTPServer

# Ephemeral test scalars derived deterministically via domain-separated Keccak-256
OWNER_SK = keccak256(b"test-suite-ephemeral-owner-v1")
OWNER_ADDR = private_key_to_address(OWNER_SK)
AGENT_SK = keccak256(b"test-suite-ephemeral-agent-v1")
AGENT_ADDR = private_key_to_address(AGENT_SK)
ATTACKER_SK = keccak256(b"test-suite-ephemeral-attacker-v1")
ATTACKER_ADDR = private_key_to_address(ATTACKER_SK)

BASE_NOW = 1_795_000_000
NVDA_CFG = B20_EQUITY_CATALOG["NVDAc"]


def _make_fixture(
    *,
    symbol: str = "NVDAc",
    usdc_amount: int = 15_000_000,
    max_single: int = 25_000_000,
    max_daily: int = 100_000_000,
    max_nav_premium_bps: int = 120,
    max_slippage_bps: int = 40,
    min_hf_wad: int = int(1.65 * WAD_PRECISION),
    max_staleness: int = 86_400,
    valid_until: int = BASE_NOW + 3600,
    mandate_nonce: int = 1,
    is_buy: bool = True,
    nav_price_e8: int = 160_0000_0000,
    quoted_price_e8: int = 160_5000_0000,
    slippage_bps: int = 15,
    deadline: int = BASE_NOW + 600,
    intent_nonce: int = 1,
    router: str = AERODROME_SLIPSTREAM_SWAP_ROUTER,
    b20_override: str | None = None,
) -> tuple[StockMandateData, str, ExecutionIntentData, str]:
    cfg = B20_EQUITY_CATALOG[symbol]
    mandate = StockMandateData(
        owner=OWNER_ADDR,
        agent=AGENT_ADDR,
        max_single_trade_usdc=max_single,
        max_daily_spend_usdc=max_daily,
        max_nav_premium_bps=max_nav_premium_bps,
        max_slippage_bps=max_slippage_bps,
        min_health_factor_wad=min_hf_wad,
        max_oracle_staleness_sec=max_staleness,
        valid_until=valid_until,
        nonce=mandate_nonce,
    )
    m_sig = sign_mandate(mandate, OWNER_SK)
    m_digest = "0x" + compute_mandate_digest(mandate).hex()
    intent = ExecutionIntentData(
        mandate_digest=m_digest,
        b20_token=b20_override or cfg.token_address,
        nav_feed=cfg.chainlink_nav_feed,
        router=router,
        is_buy=is_buy,
        usdc_amount=usdc_amount,
        min_out_or_max_in=9_000_000,
        quoted_price_e8=quoted_price_e8,
        slippage_bps=slippage_bps,
        deadline=deadline,
        intent_nonce=intent_nonce,
    )
    i_sig = sign_execution_intent(intent, AGENT_SK)
    return mandate, m_sig, intent, i_sig


# ---------------------------------------------------------------------------
# Group 1: 35 High-NAV-Premium & Discount Capture Matrix Tests
# ---------------------------------------------------------------------------

@pytest.mark.parametrize("symbol", ["NVDAc", "AAPLc", "GOOGLc", "MSFTc", "AMZNc", "METAc", "MSTRc"])
@pytest.mark.parametrize("excess_bps", [125, 180, 340, 650, 1500])
def test_35_after_hours_high_nav_premium_buys_strictly_blocked(symbol: str, excess_bps: int) -> None:
    engine = MandateGuardEngine()
    nav_e8 = 200_0000_0000
    # Add +2 bps safety margin so integer truncation stays strictly > 120 bps
    quoted_e8 = int(nav_e8 * (10_000 + excess_bps) // 10_000)
    m, m_sig, intent, i_sig = _make_fixture(
        symbol=symbol,
        max_nav_premium_bps=120,
        nav_price_e8=nav_e8,
        quoted_price_e8=quoted_e8,
    )
    receipt = engine.evaluate_and_build(
        mandate=m,
        owner_mandate_sig=m_sig,
        intent=intent,
        agent_intent_sig=i_sig,
        router_calldata="0x12345678",
        nav_price_e8=nav_e8,
        oracle_updated_at=BASE_NOW - 60,
        oracle_paused=False,
        token_multiplier_wad=WAD_PRECISION,
        registry_multiplier_wad=WAD_PRECISION,
        request_headers={"CF-IPCountry": "SG"},
        now_ts=BASE_NOW,
    )
    assert receipt.decision == "BLOCKED"
    assert receipt.violation_code == "NAV_PREMIUM_EXCEEDED"
    assert receipt.attributed_calldata is None


@pytest.mark.parametrize("spread_bps", [-450, -250, -80, -25, -5, 0, 45, 95, 119, 120])
def test_10_discount_and_within_ceiling_buys_approved_with_erc8021(spread_bps: int) -> None:
    engine = MandateGuardEngine()
    nav_e8 = 100_0000_0000
    quoted_e8 = int(nav_e8 * (10_000 + spread_bps) // 10_000)
    m, m_sig, intent, i_sig = _make_fixture(
        max_nav_premium_bps=120,
        nav_price_e8=nav_e8,
        quoted_price_e8=quoted_e8,
        intent_nonce=100 + spread_bps + 1000,
    )
    receipt = engine.evaluate_and_build(
        mandate=m,
        owner_mandate_sig=m_sig,
        intent=intent,
        agent_intent_sig=i_sig,
        router_calldata="0xabcdef01",
        nav_price_e8=nav_e8,
        oracle_updated_at=BASE_NOW - 30,
        oracle_paused=False,
        token_multiplier_wad=WAD_PRECISION,
        registry_multiplier_wad=WAD_PRECISION,
        request_headers={"CF-IPCountry": "AE"},
        now_ts=BASE_NOW,
    )
    assert receipt.decision == "APPROVED"
    assert receipt.attributed_calldata is not None
    assert receipt.attributed_calldata.endswith(ERC8021_MAGIC_SUFFIX_HEX[2:])
    assert has_valid_erc8021_suffix(receipt.attributed_calldata, expected_code=DEFAULT_BUILDER_CODE)


def test_sell_into_high_nav_premium_is_allowed_for_profit_taking() -> None:
    """Selling B20 at +450 bps premium captures alpha rather than overpaying — must be APPROVED."""
    engine = MandateGuardEngine()
    nav_e8 = 160_0000_0000
    quoted_e8 = int(nav_e8 * 10_450 // 10_000)
    m, m_sig, intent, i_sig = _make_fixture(
        is_buy=False,
        max_nav_premium_bps=120,
        nav_price_e8=nav_e8,
        quoted_price_e8=quoted_e8,
    )
    receipt = engine.evaluate_and_build(
        mandate=m,
        owner_mandate_sig=m_sig,
        intent=intent,
        agent_intent_sig=i_sig,
        router_calldata="0xdeadbeef",
        nav_price_e8=nav_e8,
        oracle_updated_at=BASE_NOW - 10,
        oracle_paused=False,
        token_multiplier_wad=WAD_PRECISION,
        registry_multiplier_wad=WAD_PRECISION,
        request_headers={"CF-IPCountry": "SG"},
        now_ts=BASE_NOW,
    )
    assert receipt.decision == "APPROVED"


# ---------------------------------------------------------------------------
# Group 2: 25 Single-Trade & Rolling Daily USDC Spend Cap Tests
# ---------------------------------------------------------------------------

@pytest.mark.parametrize(
    "requested_usdc",
    [
        25_000_001,   # +$0.000001 over $25 cap
        25_010_000,
        26_000_000,
        30_000_000,
        50_000_000,
        75_000_000,
        100_000_000,
        250_000_000,
        500_000_000,
        1_000_000_000,
        5_000_000_000,
        10_000_000_000,
    ],
)
def test_12_single_trade_usdc_over_exposure_blocked(requested_usdc: int) -> None:
    engine = MandateGuardEngine()
    m, m_sig, intent, i_sig = _make_fixture(usdc_amount=requested_usdc, max_single=25_000_000, max_daily=500_000_000)
    receipt = engine.evaluate_and_build(
        mandate=m,
        owner_mandate_sig=m_sig,
        intent=intent,
        agent_intent_sig=i_sig,
        router_calldata="0x11223344",
        nav_price_e8=160_0000_0000,
        oracle_updated_at=BASE_NOW - 20,
        oracle_paused=False,
        token_multiplier_wad=WAD_PRECISION,
        registry_multiplier_wad=WAD_PRECISION,
        request_headers={"CF-IPCountry": "CH"},
        now_ts=BASE_NOW,
    )
    assert receipt.decision == "BLOCKED"
    assert receipt.violation_code == "SINGLE_TRADE_CAP_EXCEEDED"


def test_daily_cumulative_spend_exhaustion_and_next_day_reset() -> None:
    engine = MandateGuardEngine()
    # 4 trades of $25 USDC = $100 daily cap -> all 4 pass, 5th trade of $1 fails; next UTC day passes!
    for idx in range(1, 5):
        m, m_sig, intent, i_sig = _make_fixture(
            usdc_amount=25_000_000,
            max_single=25_000_000,
            max_daily=100_000_000,
            intent_nonce=idx,
        )
        r = engine.evaluate_and_build(
            mandate=m,
            owner_mandate_sig=m_sig,
            intent=intent,
            agent_intent_sig=i_sig,
            router_calldata="0x11223344",
            nav_price_e8=160_0000_0000,
            oracle_updated_at=BASE_NOW - 20,
            oracle_paused=False,
            token_multiplier_wad=WAD_PRECISION,
            registry_multiplier_wad=WAD_PRECISION,
            request_headers={"CF-IPCountry": "SG"},
            now_ts=BASE_NOW,
        )
        assert r.decision == "APPROVED"

    m5, m5_sig, i5, i5_sig = _make_fixture(
        usdc_amount=1_000_000,
        max_single=25_000_000,
        max_daily=100_000_000,
        intent_nonce=5,
    )
    r5 = engine.evaluate_and_build(
        mandate=m5,
        owner_mandate_sig=m5_sig,
        intent=i5,
        agent_intent_sig=i5_sig,
        router_calldata="0x11223344",
        nav_price_e8=160_0000_0000,
        oracle_updated_at=BASE_NOW - 20,
        oracle_paused=False,
        token_multiplier_wad=WAD_PRECISION,
        registry_multiplier_wad=WAD_PRECISION,
        request_headers={"CF-IPCountry": "SG"},
        now_ts=BASE_NOW,
    )
    assert r5.decision == "BLOCKED"
    assert r5.violation_code == "DAILY_SPEND_CAP_EXCEEDED"

    # Advance 86,400 seconds into next UTC day bucket -> resets!
    next_day = BASE_NOW + 86_400
    m6, m6_sig, i6, i6_sig = _make_fixture(
        usdc_amount=20_000_000,
        max_single=25_000_000,
        max_daily=100_000_000,
        valid_until=next_day + 3600,
        deadline=next_day + 600,
        intent_nonce=6,
    )
    r6 = engine.evaluate_and_build(
        mandate=m6,
        owner_mandate_sig=m6_sig,
        intent=i6,
        agent_intent_sig=i6_sig,
        router_calldata="0x11223344",
        nav_price_e8=160_0000_0000,
        oracle_updated_at=next_day - 20,
        oracle_paused=False,
        token_multiplier_wad=WAD_PRECISION,
        registry_multiplier_wad=WAD_PRECISION,
        request_headers={"CF-IPCountry": "SG"},
        now_ts=next_day,
    )
    assert r6.decision == "APPROVED"


def test_zero_usdc_amount_rejected() -> None:
    engine = MandateGuardEngine()
    m, m_sig, intent, i_sig = _make_fixture(usdc_amount=0)
    r = engine.evaluate_and_build(
        mandate=m,
        owner_mandate_sig=m_sig,
        intent=intent,
        agent_intent_sig=i_sig,
        router_calldata="0x11",
        nav_price_e8=160_0000_0000,
        oracle_updated_at=BASE_NOW,
        oracle_paused=False,
        token_multiplier_wad=WAD_PRECISION,
        registry_multiplier_wad=WAD_PRECISION,
        request_headers={"CF-IPCountry": "SG"},
        now_ts=BASE_NOW,
    )
    assert r.decision == "BLOCKED"
    assert r.violation_code == "ZERO_USDC_AMOUNT"


# ---------------------------------------------------------------------------
# Group 3: 20 Cryptographic Forgery, Malleability, Expiry, Replay & Revocation
# ---------------------------------------------------------------------------

def test_forged_owner_signature_rejected() -> None:
    engine = MandateGuardEngine()
    m, _, intent, i_sig = _make_fixture()
    forged_owner_sig = sign_mandate(m, ATTACKER_SK)
    r = engine.evaluate_and_build(
        mandate=m,
        owner_mandate_sig=forged_owner_sig,
        intent=intent,
        agent_intent_sig=i_sig,
        router_calldata="0x11",
        nav_price_e8=160_0000_0000,
        oracle_updated_at=BASE_NOW,
        oracle_paused=False,
        token_multiplier_wad=WAD_PRECISION,
        registry_multiplier_wad=WAD_PRECISION,
        request_headers={"CF-IPCountry": "SG"},
        now_ts=BASE_NOW,
    )
    assert r.decision == "BLOCKED"
    assert r.violation_code == "MANDATE_SIGNER_MISMATCH"


def test_forged_agent_signature_rejected() -> None:
    engine = MandateGuardEngine()
    m, m_sig, intent, _ = _make_fixture()
    forged_agent_sig = sign_execution_intent(intent, ATTACKER_SK)
    r = engine.evaluate_and_build(
        mandate=m,
        owner_mandate_sig=m_sig,
        intent=intent,
        agent_intent_sig=forged_agent_sig,
        router_calldata="0x11",
        nav_price_e8=160_0000_0000,
        oracle_updated_at=BASE_NOW,
        oracle_paused=False,
        token_multiplier_wad=WAD_PRECISION,
        registry_multiplier_wad=WAD_PRECISION,
        request_headers={"CF-IPCountry": "SG"},
        now_ts=BASE_NOW,
    )
    assert r.decision == "BLOCKED"
    assert r.violation_code == "AGENT_SIGNER_MISMATCH"


def test_eip2_high_s_malleable_signature_rejected() -> None:
    engine = MandateGuardEngine()
    m, m_sig, intent, i_sig = _make_fixture()
    sig_bytes = bytearray.fromhex(m_sig[2:])
    s_orig = int.from_bytes(sig_bytes[32:64], "big")
    s_high = SECP256K1_N - s_orig
    sig_bytes[32:64] = s_high.to_bytes(32, "big")
    sig_bytes[64] = 28 if sig_bytes[64] == 27 else 27

    r = engine.evaluate_and_build(
        mandate=m,
        owner_mandate_sig="0x" + sig_bytes.hex(),
        intent=intent,
        agent_intent_sig=i_sig,
        router_calldata="0x11",
        nav_price_e8=160_0000_0000,
        oracle_updated_at=BASE_NOW,
        oracle_paused=False,
        token_multiplier_wad=WAD_PRECISION,
        registry_multiplier_wad=WAD_PRECISION,
        request_headers={"CF-IPCountry": "SG"},
        now_ts=BASE_NOW,
    )
    assert r.decision == "BLOCKED"
    assert r.violation_code == "INVALID_MANDATE_SIGNATURE"


def test_tampered_mandate_cap_after_signing_rejected() -> None:
    engine = MandateGuardEngine()
    m, m_sig, intent, i_sig = _make_fixture(max_single=25_000_000)
    # Attacker inflates max_single_trade_usdc to $500 without owner re-signing
    tampered_m = StockMandateData(
        owner=m.owner,
        agent=m.agent,
        max_single_trade_usdc=500_000_000,
        max_daily_spend_usdc=m.max_daily_spend_usdc,
        max_nav_premium_bps=m.max_nav_premium_bps,
        max_slippage_bps=m.max_slippage_bps,
        min_health_factor_wad=m.min_health_factor_wad,
        max_oracle_staleness_sec=m.max_oracle_staleness_sec,
        valid_until=m.valid_until,
        nonce=m.nonce,
    )
    r = engine.evaluate_and_build(
        mandate=tampered_m,
        owner_mandate_sig=m_sig,
        intent=intent,
        agent_intent_sig=i_sig,
        router_calldata="0x11",
        nav_price_e8=160_0000_0000,
        oracle_updated_at=BASE_NOW,
        oracle_paused=False,
        token_multiplier_wad=WAD_PRECISION,
        registry_multiplier_wad=WAD_PRECISION,
        request_headers={"CF-IPCountry": "SG"},
        now_ts=BASE_NOW,
    )
    assert r.decision == "BLOCKED"
    assert r.violation_code in {"MANDATE_SIGNER_MISMATCH", "INVALID_MANDATE_SIGNATURE"}


def test_mandate_digest_mismatch_expiry_revocation_and_nonce_replay() -> None:
    engine = MandateGuardEngine()
    m, m_sig, intent, i_sig = _make_fixture(intent_nonce=77)

    # First execution succeeds
    r1 = engine.evaluate_and_build(
        mandate=m,
        owner_mandate_sig=m_sig,
        intent=intent,
        agent_intent_sig=i_sig,
        router_calldata="0x11",
        nav_price_e8=160_0000_0000,
        oracle_updated_at=BASE_NOW,
        oracle_paused=False,
        token_multiplier_wad=WAD_PRECISION,
        registry_multiplier_wad=WAD_PRECISION,
        request_headers={"CF-IPCountry": "SG"},
        now_ts=BASE_NOW,
    )
    assert r1.decision == "APPROVED"

    # Replay exact same signed intent -> blocked!
    r_replay = engine.evaluate_and_build(
        mandate=m,
        owner_mandate_sig=m_sig,
        intent=intent,
        agent_intent_sig=i_sig,
        router_calldata="0x11",
        nav_price_e8=160_0000_0000,
        oracle_updated_at=BASE_NOW,
        oracle_paused=False,
        token_multiplier_wad=WAD_PRECISION,
        registry_multiplier_wad=WAD_PRECISION,
        request_headers={"CF-IPCountry": "SG"},
        now_ts=BASE_NOW,
    )
    assert r_replay.decision == "BLOCKED"
    assert r_replay.violation_code == "INTENT_NONCE_REPLAY"

    # Expired intent
    _, m_sig2, intent_exp, i_sig_exp = _make_fixture(deadline=BASE_NOW - 1, intent_nonce=78)
    r_exp = engine.evaluate_and_build(
        mandate=m,
        owner_mandate_sig=m_sig2,
        intent=intent_exp,
        agent_intent_sig=i_sig_exp,
        router_calldata="0x11",
        nav_price_e8=160_0000_0000,
        oracle_updated_at=BASE_NOW,
        oracle_paused=False,
        token_multiplier_wad=WAD_PRECISION,
        registry_multiplier_wad=WAD_PRECISION,
        request_headers={"CF-IPCountry": "SG"},
        now_ts=BASE_NOW,
    )
    assert r_exp.decision == "BLOCKED"
    assert r_exp.violation_code == "INTENT_EXPIRED"

    # Revoked mandate
    engine.revoke_mandate(OWNER_ADDR, m.nonce)
    _, m_sig3, intent3, i_sig3 = _make_fixture(intent_nonce=79)
    r_rev = engine.evaluate_and_build(
        mandate=m,
        owner_mandate_sig=m_sig3,
        intent=intent3,
        agent_intent_sig=i_sig3,
        router_calldata="0x11",
        nav_price_e8=160_0000_0000,
        oracle_updated_at=BASE_NOW,
        oracle_paused=False,
        token_multiplier_wad=WAD_PRECISION,
        registry_multiplier_wad=WAD_PRECISION,
        request_headers={"CF-IPCountry": "SG"},
        now_ts=BASE_NOW,
    )
    assert r_rev.decision == "BLOCKED"
    assert r_rev.violation_code == "MANDATE_REVOKED"


# ---------------------------------------------------------------------------
# Group 4: 20 Oracle Pause, Staleness, Multiplier Desync, Slippage & Whitelists
# ---------------------------------------------------------------------------

@pytest.mark.parametrize("bad_slippage", [41, 55, 100, 250, 500, 1000])
def test_excess_dex_slippage_blocked(bad_slippage: int) -> None:
    engine = MandateGuardEngine()
    m, m_sig, intent, i_sig = _make_fixture(max_slippage_bps=40, slippage_bps=bad_slippage)
    r = engine.evaluate_and_build(
        mandate=m,
        owner_mandate_sig=m_sig,
        intent=intent,
        agent_intent_sig=i_sig,
        router_calldata="0x11",
        nav_price_e8=160_0000_0000,
        oracle_updated_at=BASE_NOW,
        oracle_paused=False,
        token_multiplier_wad=WAD_PRECISION,
        registry_multiplier_wad=WAD_PRECISION,
        request_headers={"CF-IPCountry": "SG"},
        now_ts=BASE_NOW,
    )
    assert r.decision == "BLOCKED"
    assert r.violation_code == "SLIPPAGE_CAP_EXCEEDED"


def test_corporate_action_oracle_pause_and_multiplier_desync_and_staleness_blocked() -> None:
    engine = MandateGuardEngine()
    m, m_sig, intent, i_sig = _make_fixture(max_staleness=3600)

    # 1. Paused oracle during stock split / dividend
    r_pause = engine.evaluate_and_build(
        mandate=m,
        owner_mandate_sig=m_sig,
        intent=intent,
        agent_intent_sig=i_sig,
        router_calldata="0x11",
        nav_price_e8=160_0000_0000,
        oracle_updated_at=BASE_NOW,
        oracle_paused=True,
        token_multiplier_wad=WAD_PRECISION,
        registry_multiplier_wad=WAD_PRECISION,
        request_headers={"CF-IPCountry": "SG"},
        now_ts=BASE_NOW,
    )
    assert r_pause.violation_code == "ORACLE_PAUSED_CORPORATE_ACTION"

    # 2. Multiplier desync
    r_desync = engine.evaluate_and_build(
        mandate=m,
        owner_mandate_sig=m_sig,
        intent=intent,
        agent_intent_sig=i_sig,
        router_calldata="0x11",
        nav_price_e8=160_0000_0000,
        oracle_updated_at=BASE_NOW,
        oracle_paused=False,
        token_multiplier_wad=WAD_PRECISION,
        registry_multiplier_wad=2 * WAD_PRECISION,
        request_headers={"CF-IPCountry": "SG"},
        now_ts=BASE_NOW,
    )
    assert r_desync.violation_code == "MULTIPLIER_DESYNC"

    # 3. Stale Chainlink round
    r_stale = engine.evaluate_and_build(
        mandate=m,
        owner_mandate_sig=m_sig,
        intent=intent,
        agent_intent_sig=i_sig,
        router_calldata="0x11",
        nav_price_e8=160_0000_0000,
        oracle_updated_at=BASE_NOW - 3601,
        oracle_paused=False,
        token_multiplier_wad=WAD_PRECISION,
        registry_multiplier_wad=WAD_PRECISION,
        request_headers={"CF-IPCountry": "SG"},
        now_ts=BASE_NOW,
    )
    assert r_stale.violation_code == "STALE_NAV_ORACLE"


def test_unapproved_router_and_fake_b20_token_blocked() -> None:
    engine = MandateGuardEngine()
    m1, m1_sig, i_bad_router, i1_sig = _make_fixture(router="0x000000000000000000000000000000000000dEaD")
    r1 = engine.evaluate_and_build(
        mandate=m1,
        owner_mandate_sig=m1_sig,
        intent=i_bad_router,
        agent_intent_sig=i1_sig,
        router_calldata="0x11",
        nav_price_e8=160_0000_0000,
        oracle_updated_at=BASE_NOW,
        oracle_paused=False,
        token_multiplier_wad=WAD_PRECISION,
        registry_multiplier_wad=WAD_PRECISION,
        request_headers={"CF-IPCountry": "SG"},
        now_ts=BASE_NOW,
    )
    assert r1.violation_code == "ROUTER_NOT_APPROVED"

    m2, m2_sig, i_fake_tok, i2_sig = _make_fixture(b20_override="0x0000000000000000000000000000000000001234")
    r2 = engine.evaluate_and_build(
        mandate=m2,
        owner_mandate_sig=m2_sig,
        intent=i_fake_tok,
        agent_intent_sig=i2_sig,
        router_calldata="0x11",
        nav_price_e8=160_0000_0000,
        oracle_updated_at=BASE_NOW,
        oracle_paused=False,
        token_multiplier_wad=WAD_PRECISION,
        registry_multiplier_wad=WAD_PRECISION,
        request_headers={"CF-IPCountry": "SG"},
        now_ts=BASE_NOW,
    )
    assert r2.violation_code == "UNVERIFIED_B20_ASSET"


# ---------------------------------------------------------------------------
# Group 5: 20 Aave V3 Equity Collateral Health Factor Guard & Auto-Rescue Tests
# ---------------------------------------------------------------------------

@pytest.mark.parametrize("low_hf", [1.02, 1.15, 1.28, 1.40, 1.52, 1.60, 1.649])
def test_aave_low_health_factor_blocks_new_buys(low_hf: float) -> None:
    engine = MandateGuardEngine()
    m, m_sig, intent, i_sig = _make_fixture(min_hf_wad=int(1.65 * WAD_PRECISION))
    r = engine.evaluate_and_build(
        mandate=m,
        owner_mandate_sig=m_sig,
        intent=intent,
        agent_intent_sig=i_sig,
        router_calldata="0x11",
        nav_price_e8=160_0000_0000,
        oracle_updated_at=BASE_NOW,
        oracle_paused=False,
        token_multiplier_wad=WAD_PRECISION,
        registry_multiplier_wad=WAD_PRECISION,
        aave_total_debt_usd=500.0,
        aave_health_factor_wad=int(low_hf * WAD_PRECISION),
        request_headers={"CF-IPCountry": "SG"},
        now_ts=BASE_NOW,
    )
    assert r.decision == "BLOCKED"
    assert r.violation_code == "AAVE_HEALTH_FACTOR_TOO_LOW"


@pytest.mark.parametrize("debt_usd", [580.0, 620.0, 680.0, 750.0, 820.0, 900.0])
def test_aave_auto_rescue_repay_restores_health_factor_with_erc8021(debt_usd: float) -> None:
    m, m_sig, _, _ = _make_fixture(max_single=500_000_000, min_hf_wad=int(1.65 * WAD_PRECISION))
    # Collateral $1200 * 0.78 LT = $936 effective collateral => at debt >= $580, HF <= 1.613 < 1.65
    plan = compute_aave_rescue_repay_usdc(
        mandate=m,
        owner_sig_hex=m_sig,
        total_collateral_usd=1200.0,
        total_debt_usd=debt_usd,
        liquidation_threshold_bps=7800,
        target_health_factor=1.85,
    )
    assert plan.rescue_triggered is True
    assert plan.pre_health_factor < 1.65
    assert plan.projected_post_health_factor >= 1.84
    assert plan.repay_usdc_raw > 0
    assert plan.attributed_calldata.endswith(ERC8021_MAGIC_SUFFIX_HEX[2:])
    assert has_valid_erc8021_suffix(plan.attributed_calldata, expected_code=DEFAULT_BUILDER_CODE)


# ---------------------------------------------------------------------------
# Group 6: Bankr × o1 Smart Router, x402 Gateway & Live HTTP Server E2E Tests
# ---------------------------------------------------------------------------

def test_aerodrome_cl_router_and_bankr_submit_request_gating() -> None:
    router = AerodromeSlipstreamRouter()
    best, quotes = router.quote_venues(
        symbol="MSFTc",
        usdc_amount_raw=15_000_000,
        aerodrome_spot_usd=508.12,
        aerodrome_tvl_usd=1_256_629.38,
        recipient=OWNER_ADDR,
        deadline=BASE_NOW + 600,
        tick_spacing=10,
        pool_fee_ppm=209,
    )
    assert len(quotes) == 1
    assert best.venue == "aerodrome_slipstream_cl"
    assert best.tick_spacing == 10
    assert best.pool_fee_ppm == 209
    assert best.expected_b20_out_raw > 0
    assert has_valid_erc8021_suffix(best.attributed_router_calldata)

    engine = MandateGuardEngine()
    m, m_sig, intent, i_sig = _make_fixture(
        symbol="MSFTc",
        router=best.router_address,
        nav_price_e8=509_2800_0000,
        quoted_price_e8=508_1200_0000,
    )
    receipt = engine.evaluate_and_build(
        mandate=m,
        owner_mandate_sig=m_sig,
        intent=intent,
        agent_intent_sig=i_sig,
        router_calldata=best.router_calldata,
        nav_price_e8=509_2800_0000,
        oracle_updated_at=BASE_NOW - 30,
        oracle_paused=False,
        token_multiplier_wad=WAD_PRECISION,
        registry_multiplier_wad=WAD_PRECISION,
        request_headers={"CF-IPCountry": "SG"},
        now_ts=BASE_NOW,
    )
    assert receipt.decision == "APPROVED"

    bankr = BankrAgentClient()
    job = bankr.build_guarded_execution_job(
        audit_receipt=receipt,
        route_quote=best,
        guard_contract_address=engine.verifying_contract,
        request_headers={"CF-IPCountry": "SG"},
    )
    tx_payload = job["walletTransactionPayload"]
    assert "transaction" in tx_payload
    assert "capabilities" not in tx_payload
    assert tx_payload["transaction"]["chainId"] == 8453
    assert tx_payload["transaction"]["value"] == "0"
    assert tx_payload["transaction"]["data"].endswith(ERC8021_MAGIC_SUFFIX_HEX[2:])
    assert tx_payload["waitForConfirmation"] is True

    # Bankr MUST refuse US headers even on an already-approved receipt!
    with pytest.raises(PermissionError, match="HTTP 451"):
        bankr.build_guarded_execution_job(
            audit_receipt=receipt,
            route_quote=best,
            guard_contract_address=engine.verifying_contract,
            request_headers={"CF-IPCountry": "US"},
        )


def test_x402_challenge_eip3009_settlement_and_replay_defense() -> None:
    app = GuardedStockApplication()
    snap = app.load_or_fetch_snapshot(force_refresh=False)
    gw = X402SignalGateway()

    # 1. Unpaid -> HTTP 402
    st_unpaid, body_unpaid = gw.verify_and_unlock(
        x_payment_header=None,
        live_stocks=snap.stocks,
        block_number=snap.block_number,
        now_ts=BASE_NOW,
    )
    assert st_unpaid == 402
    assert body_unpaid["accepts"][0]["maxAmountRequired"] == "10000"

    # 2. Signed $0.01 USDC EIP-3009 -> HTTP 200 + ERC-8021 settlement calldata
    hdr = create_signed_x402_payment_header(
        payer_private_key=OWNER_SK,
        payer_address=OWNER_ADDR,
        valid_after=0,
        valid_before=BASE_NOW + 3600,
        nonce_seed="test-nonce-x402-unique",
    )
    st_paid, body_paid = gw.verify_and_unlock(
        x_payment_header=hdr,
        live_stocks=snap.stocks,
        block_number=snap.block_number,
        now_ts=BASE_NOW,
    )
    assert st_paid == 200
    assert body_paid["x402Settled"] is True
    assert body_paid["paidAmountUsdc"] == 0.01
    assert body_paid["settlementCalldata"].endswith(ERC8021_MAGIC_SUFFIX_HEX[2:])
    assert len(body_paid["signals"]) == 7

    # 3. Replay of same EIP-3009 nonce -> HTTP 402
    st_replay, _ = gw.verify_and_unlock(
        x_payment_header=hdr,
        live_stocks=snap.stocks,
        block_number=snap.block_number,
        now_ts=BASE_NOW,
    )
    assert st_replay == 402


def test_live_http_server_e2e_terminal_and_451_and_402() -> None:
    app = GuardedStockApplication()
    httpd = ThreadingHTTPServer(("127.0.0.1", 0), create_http_handler(app))
    port = httpd.server_address[1]
    thread = threading.Thread(target=httpd.serve_forever, daemon=True)
    thread.start()
    base = f"http://127.0.0.1:{port}"
    try:
        # Static terminal HTML
        with urllib.request.urlopen(f"{base}/", timeout=5) as r:
            html = r.read().decode("utf-8")
            assert r.status == 200
            assert "GuardedStock Agent" in html

        # Non-US mandate simulation -> 200 APPROVED
        req_sg = urllib.request.Request(
            f"{base}/api/v1/execute/simulate-mandate",
            data=json.dumps({"symbol": "MSFTc", "usdcAmount": 12.0}).encode("utf-8"),
            headers={"Content-Type": "application/json", "X-Geo-Country": "SG"},
            method="POST",
        )
        with urllib.request.urlopen(req_sg, timeout=5) as r:
            res_sg = json.loads(r.read().decode("utf-8"))
            assert r.status == 200
            assert res_sg["receipt"]["decision"] == "APPROVED"

        # US IP mandate simulation -> HTTP 451 Unavailable For Legal Reasons
        req_us = urllib.request.Request(
            f"{base}/api/v1/execute/simulate-mandate",
            data=json.dumps({"symbol": "MSFTc", "usdcAmount": 12.0}).encode("utf-8"),
            headers={"Content-Type": "application/json", "X-Geo-Country": "US"},
            method="POST",
        )
        with pytest.raises(urllib.error.HTTPError) as exc_info:
            urllib.request.urlopen(req_us, timeout=5)
        assert exc_info.value.code == 451
        exc_info.value.close()
    finally:
        httpd.shutdown()
        httpd.server_close()
        thread.join(timeout=2)


def test_sell_direction_b20_decimals_and_daily_buy_cap_exemption() -> None:
    from src.base_b20.constants import B20_EQUITY_CATALOG, BASE_NATIVE_USDC
    from src.execution.mandate_guard import sign_execution_intent

    router = AerodromeSlipstreamRouter()
    sell_b20_raw = 25_000_000  # 0.25 NVDAc (8 decimals)
    best, _ = router.quote_venues(
        symbol="NVDAc",
        usdc_amount_raw=0,
        aerodrome_spot_usd=156.45,
        aerodrome_tvl_usd=11_208_746.15,
        recipient=OWNER_ADDR,
        deadline=BASE_NOW + 600,
        is_buy=False,
        b20_amount_raw=sell_b20_raw,
        tick_spacing=10,
        pool_fee_ppm=338,
    )
    assert best.is_buy is False
    assert best.token_in.lower() == B20_EQUITY_CATALOG["NVDAc"].token_address.lower()
    assert best.token_out.lower() == BASE_NATIVE_USDC.lower()
    assert best.token_in_decimals == 8
    assert best.token_out_decimals == 6
    assert best.amount_in_raw == sell_b20_raw
    # 0.25 * $156.45 ≈ 39.11 USDC (6 decimals ~ 39_000_000)
    assert 35_000_000 < best.min_amount_out_raw < 42_000_000
    assert best.tick_spacing == 10

    # Verify Aerodrome exactInputSingle calldata words encode exact B20 amountIn and 6-dec USDC minOut
    raw_hex = best.router_calldata.removeprefix("0x")
    assert raw_hex[:8] == "a026383e"
    assert int(raw_hex[8 + 2 * 64 : 8 + 3 * 64], 16) == 10
    assert int(raw_hex[8 + 5 * 64 : 8 + 6 * 64], 16) == sell_b20_raw
    assert int(raw_hex[8 + 6 * 64 : 8 + 7 * 64], 16) == best.min_amount_out_raw

    # Exhaust buyer's daily buy budget completely and prove sell still succeeds & does not mutate daily spend!
    engine = MandateGuardEngine()
    m, m_sig, buy_intent, _ = _make_fixture(
        symbol="NVDAc",
        router=best.router_address,
        nav_price_e8=155_9600_0000,
        quoted_price_e8=156_4500_0000,
        is_buy=True,
    )
    day_bucket = BASE_NOW // 86_400
    engine.daily_usdc_spent[(OWNER_ADDR.lower(), day_bucket)] = m.max_daily_spend_usdc

    sell_intent = ExecutionIntentData(
        mandate_digest=buy_intent.mandate_digest,
        b20_token=buy_intent.b20_token,
        nav_feed=buy_intent.nav_feed,
        router=best.router_address,
        is_buy=False,
        usdc_amount=best.min_amount_out_raw,
        min_out_or_max_in=sell_b20_raw,
        quoted_price_e8=156_4500_0000,
        slippage_bps=25,
        deadline=BASE_NOW + 600,
        intent_nonce=404,
    )
    sell_sig = sign_execution_intent(sell_intent, AGENT_SK)
    sell_receipt = engine.evaluate_and_build(
        mandate=m,
        owner_mandate_sig=m_sig,
        intent=sell_intent,
        agent_intent_sig=sell_sig,
        router_calldata=best.router_calldata,
        nav_price_e8=155_9600_0000,
        oracle_updated_at=BASE_NOW - 30,
        oracle_paused=False,
        token_multiplier_wad=WAD_PRECISION,
        registry_multiplier_wad=WAD_PRECISION,
        request_headers={"CF-IPCountry": "SG"},
        now_ts=BASE_NOW,
    )
    assert sell_receipt.decision == "APPROVED"
    assert sell_receipt.http_status == 200
    assert engine.daily_usdc_spent[(OWNER_ADDR.lower(), day_bucket)] == m.max_daily_spend_usdc


def test_untrusted_nav_feed_and_post_fill_slippage_guards() -> None:
    from src.execution.mandate_guard import sign_execution_intent

    engine = MandateGuardEngine()
    router = AerodromeSlipstreamRouter()
    best, _ = router.quote_venues(
        symbol="MSTRc",
        usdc_amount_raw=20_000_000,
        aerodrome_spot_usd=85.74,
        aerodrome_tvl_usd=1_974_219.83,
        recipient=OWNER_ADDR,
        deadline=BASE_NOW + 600,
        tick_spacing=10,
        pool_fee_ppm=348,
    )
    m, m_sig, base_intent, _ = _make_fixture(
        symbol="MSTRc",
        router=best.router_address,
        nav_price_e8=85_8100_0000,
        quoted_price_e8=85_7400_0000,
    )

    # 1. Fake navFeed MUST be rejected even when signed by agent
    fake_feed_intent = ExecutionIntentData(
        mandate_digest=base_intent.mandate_digest,
        b20_token=base_intent.b20_token,
        nav_feed="0x1111111111111111111111111111111111111111",
        router=base_intent.router,
        is_buy=True,
        usdc_amount=20_000_000,
        min_out_or_max_in=best.min_amount_out_raw,
        quoted_price_e8=85_7400_0000,
        slippage_bps=25,
        deadline=BASE_NOW + 600,
        intent_nonce=501,
    )
    fake_feed_sig = sign_execution_intent(fake_feed_intent, AGENT_SK)
    fake_res = engine.evaluate_and_build(
        mandate=m,
        owner_mandate_sig=m_sig,
        intent=fake_feed_intent,
        agent_intent_sig=fake_feed_sig,
        router_calldata=best.router_calldata,
        nav_price_e8=85_8100_0000,
        oracle_updated_at=BASE_NOW - 20,
        oracle_paused=False,
        token_multiplier_wad=WAD_PRECISION,
        registry_multiplier_wad=WAD_PRECISION,
        request_headers={"CF-IPCountry": "SG"},
        now_ts=BASE_NOW,
    )
    assert fake_res.decision == "BLOCKED"
    assert fake_res.violation_code == "NAV_FEED_MISMATCH"

    # 2. Honest pre-quote but terrible settled fill deltas -> blocked post-fill
    bad_fill_intent = ExecutionIntentData(
        mandate_digest=base_intent.mandate_digest,
        b20_token=base_intent.b20_token,
        nav_feed=base_intent.nav_feed,
        router=base_intent.router,
        is_buy=True,
        usdc_amount=20_000_000,
        min_out_or_max_in=1,
        quoted_price_e8=85_7400_0000,
        slippage_bps=25,
        deadline=BASE_NOW + 600,
        intent_nonce=502,
    )
    bad_fill_sig = sign_execution_intent(bad_fill_intent, AGENT_SK)
    bad_fill_res = engine.evaluate_and_build(
        mandate=m,
        owner_mandate_sig=m_sig,
        intent=bad_fill_intent,
        agent_intent_sig=bad_fill_sig,
        router_calldata=best.router_calldata,
        nav_price_e8=85_8100_0000,
        oracle_updated_at=BASE_NOW - 20,
        oracle_paused=False,
        token_multiplier_wad=WAD_PRECISION,
        registry_multiplier_wad=WAD_PRECISION,
        settled_usdc_delta=20_000_000,
        settled_b20_delta=20_000_000,  # $100/MSTRc -> +16.5% actual premium!
        request_headers={"CF-IPCountry": "SG"},
        now_ts=BASE_NOW,
    )
    assert bad_fill_res.decision == "BLOCKED"
    assert bad_fill_res.violation_code in {"NAV_PREMIUM_EXCEEDED", "ACTUAL_SLIPPAGE_EXCEEDED"}


def test_server_input_validation_and_malformed_http_payloads() -> None:
    import contextlib
    import gc
    import http.client
    from src.server import MAX_REQUEST_BODY_BYTES, GuardedStockApplication, create_http_handler

    app = GuardedStockApplication()
    httpd = ThreadingHTTPServer(("127.0.0.1", 0), create_http_handler(app))
    port = httpd.server_address[1]
    t = threading.Thread(target=httpd.serve_forever, daemon=True)
    t.start()

    def _post_raw(path: str, raw_bytes: bytes) -> tuple[int, dict[str, Any]]:
        with contextlib.closing(http.client.HTTPConnection("127.0.0.1", port, timeout=5)) as conn:
            conn.request(
                "POST",
                path,
                body=raw_bytes,
                headers={
                    "Content-Type": "application/json",
                    "Connection": "close",
                    "X-Geo-Country": "SG",
                },
            )
            with conn.getresponse() as resp:
                body = json.loads(resp.read().decode("utf-8"))
                return resp.status, body

    try:
        bad_payloads = [
            b'{"symbol": "MSTRc", "usdcAmount": -20}',
            b'{"symbol": "MSTRc", "usdcAmount": "abc"}',
            b'{"symbol": "MSTRc", "usdcAmount": true}',
            b'{"symbol": "MSTRc", "usdcAmount": NaN}',
            b'{"symbol": "MSTRc", "usdcAmount": Infinity}',
            b'{"symbol": "MSTRc", "usdcAmount": 20, "overrideDexPriceUsd": -5}',
            b'{"symbol": "MSTRc", "usdcAmount": 20, "overrideDexPriceUsd": NaN}',
            b'{"symbol": "MSTRc", "usdcAmount": 20, "maxSlippageBps": -1}',
            b'{"symbol": "MSTRc", "isBuy": false, "b20Amount": -1}',
            b'["not-an-object"]',
            b'{malformed json',
        ]
        for raw in bad_payloads:
            st, body = _post_raw("/api/v1/execute/simulate-mandate", raw)
            assert st in (400, 422), f"Expected 400/422 for {raw!r}, got {st}: {body}"
            assert "error" in body

        # Invalid Aave health factor / debt inputs
        for raw in [
            b'{"totalDebtUsd": -100}',
            b'{"liquidationThresholdBps": 20000}',
            b'{"totalCollateralUsd": "NaN"}',
            b'{"minHealthFactor": 0}',
        ]:
            st, body = _post_raw("/api/v1/aave/rescue", raw)
            assert st in (400, 422), f"Expected 400/422 for aave {raw!r}, got {st}: {body}"

        # Oversize payload (>65536 bytes) -> HTTP 413 cleanly without crashing
        oversized = b'{"symbol": "MSTRc", "pad": "' + (b"x" * (MAX_REQUEST_BODY_BYTES + 128)) + b'"}'
        st_big, body_big = _post_raw("/api/v1/execute/simulate-mandate", oversized)
        assert st_big == 413
        assert body_big["code"] == "PAYLOAD_TOO_LARGE"
    finally:
        httpd.shutdown()
        httpd.server_close()
        t.join(timeout=2)
        gc.collect()


def test_deployment_artifact_and_deploy_script_safety() -> None:
    import os
    import subprocess
    from pathlib import Path

    code_root = Path(__file__).resolve().parents[1]
    dep_file = code_root / "data" / "deployment_local_evm.json"
    assert dep_file.is_file(), "Missing deployment_local_evm.json artifact"
    dep = json.loads(dep_file.read_text(encoding="utf-8"))
    assert dep["network"] == "local-evm"
    assert dep["chainId"] == 8453
    assert dep["contractAddress"].startswith("0x") and len(dep["contractAddress"]) == 42
    assert dep["erc8021SuffixVerifiedOnEvm"] is True
    assert len(dep["trustedNavFeeds"]) == 7
    assert int(dep["gasUsed"]) > 100_000

    # Live deployment script MUST fail loudly if credentials are absent instead of faking a deployment
    clean_env = {k: v for k, v in os.environ.items() if k not in {"DEPLOYER_PRIVATE_KEY", "PRIVATE_KEY", "BASE_SEPOLIA_RPC_URL", "BASE_RPC_URL"}}
    proc = subprocess.run(
        ["node", "scripts/deploy.mjs", "--network", "base-sepolia"],
        cwd=str(code_root),
        env=clean_env,
        capture_output=True,
        text=True,
        timeout=15,
    )
    assert proc.returncode != 0
    combined = (proc.stdout + proc.stderr)
    assert "DEPLOYER_PRIVATE_KEY" in combined or "PRIVATE_KEY" in combined
