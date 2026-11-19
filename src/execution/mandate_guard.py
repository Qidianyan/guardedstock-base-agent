"""
EIP-712 Cryptographic Spend, NAV Spread & Aave V3 Health Factor Guardrail Engine.

Bit-for-bit compatible with `code/contracts/StockGuardMandate.sol` on Base Mainnet (Chain ID 8453).
Every constructed execution or Aave rescue transaction automatically appends ERC-8021 Builder Code (`0x8021...`).
"""

from __future__ import annotations

import json
import math
import time
from dataclasses import asdict, dataclass
from typing import Any, Mapping

from ..base_b20.constants import (
    AERODROME_SLIPSTREAM_SWAP_ROUTER,
    B20_EQUITY_CATALOG,
    BASE_CHAIN_ID,
    O1_AGGREGATOR_SETTLEMENT_ROUTER,
    WAD_PRECISION,
)
from ..base_b20.crypto_abi import (
    abi_encode_address,
    abi_encode_bool,
    abi_encode_bytes32,
    abi_encode_int256,
    abi_encode_uint256,
    abi_encode_words,
    ecrecover_address,
    function_selector,
    keccak256,
    keccak256_hex,
    sign_digest,
    to_checksum_address,
)
from ..compliance.geofence import ComplianceDecision, evaluate_request_compliance
from .erc8021 import DEFAULT_BUILDER_CODE, append_erc8021_suffix

DEFAULT_VERIFYING_CONTRACT = "0x8021000000000000000000006775617264656401"

EIP712_DOMAIN_TYPE_STR = (
    "EIP712Domain(string name,string version,uint256 chainId,address verifyingContract)"
)
MANDATE_TYPE_STR = (
    "StockMandate(address owner,address agent,uint256 maxSingleTradeUsdc,uint256 maxDailySpendUsdc,"
    "int256 maxNavPremiumBps,uint256 maxSlippageBps,uint256 minHealthFactorWad,"
    "uint256 maxOracleStalenessSec,uint256 validUntil,uint256 nonce)"
)
EXECUTION_INTENT_TYPE_STR = (
    "ExecutionIntent(bytes32 mandateDigest,address b20Token,address navFeed,address router,"
    "bool isBuy,uint256 usdcAmount,uint256 minOutOrMaxIn,uint256 quotedPriceE8,"
    "uint256 slippageBps,uint256 deadline,uint256 intentNonce)"
)

EIP712_DOMAIN_TYPEHASH = keccak256(EIP712_DOMAIN_TYPE_STR)
MANDATE_TYPEHASH = keccak256(MANDATE_TYPE_STR)
EXECUTION_INTENT_TYPEHASH = keccak256(EXECUTION_INTENT_TYPE_STR)
DOMAIN_NAME_HASH = keccak256("GuardedStockMandate")
DOMAIN_VERSION_HASH = keccak256("1")

SEL_EXECUTE_AAVE_RESCUE = function_selector(
    "executeAaveRescueRepay((address,address,uint256,uint256,int256,uint256,uint256,uint256,uint256,uint256),bytes,uint256)"
)
SEL_EXECUTE_GUARDED_SWAP = function_selector(
    "executeGuardedSwap((address,address,uint256,uint256,int256,uint256,uint256,uint256,uint256,uint256),bytes,(bytes32,address,address,address,bool,uint256,uint256,uint256,uint256,uint256,uint256),bytes,bytes)"
)


@dataclass(frozen=True)
class StockMandateData:
    owner: str
    agent: str
    max_single_trade_usdc: int      # 6 decimals (e.g. 25_000_000 = $25.00 USDC)
    max_daily_spend_usdc: int       # 6 decimals (e.g. 100_000_000 = $100.00 USDC)
    max_nav_premium_bps: int        # Signed bps (e.g. 120 = +1.20% max NAV premium)
    max_slippage_bps: int           # Basis points (e.g. 40 = 0.40%)
    min_health_factor_wad: int      # 18 decimals (e.g. 1_650_000_000_000_000_000 = 1.65)
    max_oracle_staleness_sec: int   # Seconds (e.g. 90_000 for 25h heartbeat window)
    valid_until: int                # Unix timestamp
    nonce: int


@dataclass(frozen=True)
class ExecutionIntentData:
    mandate_digest: str             # 0x... 32-byte mandate EIP-712 digest
    b20_token: str
    nav_feed: str
    router: str
    is_buy: bool
    usdc_amount: int                # 6 decimals
    min_out_or_max_in: int          # 8 decimals B20 units
    quoted_price_e8: int            # 8 decimals USD price per B20
    slippage_bps: int
    deadline: int
    intent_nonce: int


@dataclass(frozen=True)
class AaveRescuePlan:
    rescue_triggered: bool
    reason: str
    pre_health_factor: float
    target_health_factor: float
    projected_post_health_factor: float
    repay_usdc_raw: int
    repay_usdc_formatted: float
    capped_by_mandate: bool
    attributed_calldata: str
    builder_code: str


@dataclass(frozen=True)
class AuditReceipt:
    decision: str                   # "APPROVED" | "BLOCKED"
    http_status: int                # 200 | 403 | 451
    violation_code: str
    reason: str
    owner: str
    agent: str
    b20_token: str
    is_buy: bool
    usdc_amount_raw: int
    quoted_price_usd: float
    nav_price_usd: float
    nav_spread_bps: int
    aave_health_factor: float | None
    mandate_digest: str
    intent_digest: str
    builder_code: str
    attributed_calldata: str | None
    compliance_mode: str
    timestamp_utc: int
    receipt_hash: str

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


def compute_domain_separator(
    chain_id: int = BASE_CHAIN_ID,
    verifying_contract: str = DEFAULT_VERIFYING_CONTRACT,
) -> bytes:
    return keccak256(
        abi_encode_words(
            [
                EIP712_DOMAIN_TYPEHASH,
                DOMAIN_NAME_HASH,
                DOMAIN_VERSION_HASH,
                abi_encode_uint256(chain_id),
                abi_encode_address(verifying_contract),
            ]
        )
    )


def hash_mandate_struct(mandate: StockMandateData) -> bytes:
    return keccak256(
        abi_encode_words(
            [
                MANDATE_TYPEHASH,
                abi_encode_address(mandate.owner),
                abi_encode_address(mandate.agent),
                abi_encode_uint256(mandate.max_single_trade_usdc),
                abi_encode_uint256(mandate.max_daily_spend_usdc),
                abi_encode_int256(mandate.max_nav_premium_bps),
                abi_encode_uint256(mandate.max_slippage_bps),
                abi_encode_uint256(mandate.min_health_factor_wad),
                abi_encode_uint256(mandate.max_oracle_staleness_sec),
                abi_encode_uint256(mandate.valid_until),
                abi_encode_uint256(mandate.nonce),
            ]
        )
    )


def compute_mandate_digest(
    mandate: StockMandateData,
    *,
    chain_id: int = BASE_CHAIN_ID,
    verifying_contract: str = DEFAULT_VERIFYING_CONTRACT,
) -> bytes:
    dom = compute_domain_separator(chain_id, verifying_contract)
    return keccak256(b"\x19\x01" + dom + hash_mandate_struct(mandate))


def hash_intent_struct(intent: ExecutionIntentData) -> bytes:
    return keccak256(
        abi_encode_words(
            [
                EXECUTION_INTENT_TYPEHASH,
                abi_encode_bytes32(intent.mandate_digest),
                abi_encode_address(intent.b20_token),
                abi_encode_address(intent.nav_feed),
                abi_encode_address(intent.router),
                abi_encode_bool(intent.is_buy),
                abi_encode_uint256(intent.usdc_amount),
                abi_encode_uint256(intent.min_out_or_max_in),
                abi_encode_uint256(intent.quoted_price_e8),
                abi_encode_uint256(intent.slippage_bps),
                abi_encode_uint256(intent.deadline),
                abi_encode_uint256(intent.intent_nonce),
            ]
        )
    )


def compute_intent_digest(
    intent: ExecutionIntentData,
    *,
    chain_id: int = BASE_CHAIN_ID,
    verifying_contract: str = DEFAULT_VERIFYING_CONTRACT,
) -> bytes:
    dom = compute_domain_separator(chain_id, verifying_contract)
    return keccak256(b"\x19\x01" + dom + hash_intent_struct(intent))


def sign_mandate(
    mandate: StockMandateData,
    owner_private_key: bytes | str,
    *,
    chain_id: int = BASE_CHAIN_ID,
    verifying_contract: str = DEFAULT_VERIFYING_CONTRACT,
) -> str:
    digest = compute_mandate_digest(mandate, chain_id=chain_id, verifying_contract=verifying_contract)
    return "0x" + sign_digest(digest, owner_private_key).hex()


def sign_execution_intent(
    intent: ExecutionIntentData,
    agent_private_key: bytes | str,
    *,
    chain_id: int = BASE_CHAIN_ID,
    verifying_contract: str = DEFAULT_VERIFYING_CONTRACT,
) -> str:
    digest = compute_intent_digest(intent, chain_id=chain_id, verifying_contract=verifying_contract)
    return "0x" + sign_digest(digest, agent_private_key).hex()


def _encode_dynamic_bytes(raw: bytes) -> bytes:
    pad_len = (32 - (len(raw) % 32)) % 32
    return abi_encode_uint256(len(raw)) + raw + (b"\x00" * pad_len)


def _encode_mandate_words(m: StockMandateData) -> bytes:
    return abi_encode_words(
        [
            abi_encode_address(m.owner),
            abi_encode_address(m.agent),
            abi_encode_uint256(m.max_single_trade_usdc),
            abi_encode_uint256(m.max_daily_spend_usdc),
            abi_encode_int256(m.max_nav_premium_bps),
            abi_encode_uint256(m.max_slippage_bps),
            abi_encode_uint256(m.min_health_factor_wad),
            abi_encode_uint256(m.max_oracle_staleness_sec),
            abi_encode_uint256(m.valid_until),
            abi_encode_uint256(m.nonce),
        ]
    )


def _encode_intent_words(intent: ExecutionIntentData) -> bytes:
    return abi_encode_words(
        [
            abi_encode_bytes32(intent.mandate_digest),
            abi_encode_address(intent.b20_token),
            abi_encode_address(intent.nav_feed),
            abi_encode_address(intent.router),
            abi_encode_bool(intent.is_buy),
            abi_encode_uint256(intent.usdc_amount),
            abi_encode_uint256(intent.min_out_or_max_in),
            abi_encode_uint256(intent.quoted_price_e8),
            abi_encode_uint256(intent.slippage_bps),
            abi_encode_uint256(intent.deadline),
            abi_encode_uint256(intent.intent_nonce),
        ]
    )


def build_guarded_swap_calldata(
    mandate: StockMandateData,
    owner_sig_hex: str,
    intent: ExecutionIntentData,
    agent_sig_hex: str,
    router_calldata_hex: str,
    *,
    builder_code: str = DEFAULT_BUILDER_CODE,
) -> str:
    """
    ABI-encode `StockGuardMandate.executeGuardedSwap(...)` and append ERC-8021 Builder Code suffix.
    """
    owner_sig = bytes.fromhex(owner_sig_hex.removeprefix("0x"))
    agent_sig = bytes.fromhex(agent_sig_hex.removeprefix("0x"))
    router_cd = bytes.fromhex(router_calldata_hex.removeprefix("0x"))

    # Head layout:
    # param 0: static tuple StockMandate (10 * 32 = 320 bytes)
    # param 1: dynamic bytes ownerMandateSig (1 * 32 offset)
    # param 2: static tuple ExecutionIntent (11 * 32 = 352 bytes)
    # param 3: dynamic bytes agentIntentSig (1 * 32 offset)
    # param 4: dynamic bytes routerCalldata (1 * 32 offset)
    head_size = (10 + 1 + 11 + 1 + 1) * 32  # 768 bytes
    enc_owner_sig = _encode_dynamic_bytes(owner_sig)
    enc_agent_sig = _encode_dynamic_bytes(agent_sig)
    enc_router_cd = _encode_dynamic_bytes(router_cd)

    offset_owner_sig = head_size
    offset_agent_sig = offset_owner_sig + len(enc_owner_sig)
    offset_router_cd = offset_agent_sig + len(enc_agent_sig)

    selector_bytes = bytes.fromhex(SEL_EXECUTE_GUARDED_SWAP[2:])
    calldata_bytes = (
        selector_bytes
        + _encode_mandate_words(mandate)
        + abi_encode_uint256(offset_owner_sig)
        + _encode_intent_words(intent)
        + abi_encode_uint256(offset_agent_sig)
        + abi_encode_uint256(offset_router_cd)
        + enc_owner_sig
        + enc_agent_sig
        + enc_router_cd
    )
    return append_erc8021_suffix(calldata_bytes, builder_code)


def compute_aave_rescue_repay_usdc(
    *,
    mandate: StockMandateData,
    owner_sig_hex: str,
    total_collateral_usd: float,
    total_debt_usd: float,
    liquidation_threshold_bps: int,
    target_health_factor: float = 1.85,
    builder_code: str = DEFAULT_BUILDER_CODE,
) -> AaveRescuePlan:
    """
    Compute exact USDC debt repayment required when an Aave B20-collateralized position drops
    below `mandate.min_health_factor_wad`, and construct `executeAaveRescueRepay` + ERC-8021 calldata.
    """
    min_hf = mandate.min_health_factor_wad / float(WAD_PRECISION)
    lt_ratio = liquidation_threshold_bps / 10_000.0
    effective_collateral = total_collateral_usd * lt_ratio

    if total_debt_usd <= 0:
        return AaveRescuePlan(
            rescue_triggered=False,
            reason="NO_ACTIVE_DEBT",
            pre_health_factor=float("inf"),
            target_health_factor=target_health_factor,
            projected_post_health_factor=float("inf"),
            repay_usdc_raw=0,
            repay_usdc_formatted=0.0,
            capped_by_mandate=False,
            attributed_calldata="",
            builder_code=builder_code,
        )

    pre_hf = effective_collateral / total_debt_usd
    if pre_hf >= min_hf:
        return AaveRescuePlan(
            rescue_triggered=False,
            reason="HEALTH_FACTOR_ABOVE_GUARDRAIL",
            pre_health_factor=round(pre_hf, 6),
            target_health_factor=target_health_factor,
            projected_post_health_factor=round(pre_hf, 6),
            repay_usdc_raw=0,
            repay_usdc_formatted=0.0,
            capped_by_mandate=False,
            attributed_calldata="",
            builder_code=builder_code,
        )

    effective_target_hf = max(target_health_factor, min_hf + 0.15)
    desired_debt_usd = effective_collateral / effective_target_hf
    needed_repay_usd = max(0.01, total_debt_usd - desired_debt_usd)
    needed_raw = int(math.ceil(needed_repay_usd * 1_000_000))

    capped = False
    if needed_raw > mandate.max_single_trade_usdc:
        needed_raw = mandate.max_single_trade_usdc
        capped = True

    repay_usd = needed_raw / 1_000_000.0
    remaining_debt = max(0.0, total_debt_usd - repay_usd)
    post_hf = float("inf") if remaining_debt == 0 else (effective_collateral / remaining_debt)

    owner_sig = bytes.fromhex(owner_sig_hex.removeprefix("0x"))
    enc_sig = _encode_dynamic_bytes(owner_sig)
    head_size = (10 + 1 + 1) * 32  # Mandate (10 words) + sig offset (1) + repayUsdcAmount (1)
    selector_bytes = bytes.fromhex(SEL_EXECUTE_AAVE_RESCUE[2:])
    raw_cd = (
        selector_bytes
        + _encode_mandate_words(mandate)
        + abi_encode_uint256(head_size)
        + abi_encode_uint256(needed_raw)
        + enc_sig
    )
    attributed = append_erc8021_suffix(raw_cd, builder_code)

    return AaveRescuePlan(
        rescue_triggered=True,
        reason="AAVE_HEALTH_FACTOR_BREACH_AUTO_REPAY",
        pre_health_factor=round(pre_hf, 6),
        target_health_factor=round(effective_target_hf, 4),
        projected_post_health_factor=round(post_hf, 6) if math.isfinite(post_hf) else 999.0,
        repay_usdc_raw=needed_raw,
        repay_usdc_formatted=round(repay_usd, 6),
        capped_by_mandate=capped,
        attributed_calldata=attributed,
        builder_code=builder_code,
    )


class MandateGuardEngine:
    """
    Stateful non-custodial risk guardrail verifying EIP-712 signatures, geo-compliance,
    spend caps, Chainlink Total-Return NAV spread bounds, and Aave V3 health factor.
    """

    def __init__(
        self,
        *,
        chain_id: int = BASE_CHAIN_ID,
        verifying_contract: str = DEFAULT_VERIFYING_CONTRACT,
        builder_code: str = DEFAULT_BUILDER_CODE,
        approved_routers: set[str] | None = None,
    ) -> None:
        self.chain_id = chain_id
        self.verifying_contract = to_checksum_address(verifying_contract)
        self.builder_code = builder_code
        default_routers = {
            AERODROME_SLIPSTREAM_SWAP_ROUTER.lower(),
            O1_AGGREGATOR_SETTLEMENT_ROUTER.lower(),
        }
        self.approved_routers = {r.lower() for r in approved_routers} if approved_routers else default_routers
        self.allowed_b20_tokens = {cfg.token_address.lower(): cfg for cfg in B20_EQUITY_CATALOG.values()}
        self.revoked_mandate_nonces: set[tuple[str, int]] = set()
        self.used_intent_nonces: set[tuple[str, int]] = set()
        self.daily_usdc_spent: dict[tuple[str, int], int] = {}

    def revoke_mandate(self, owner: str, nonce: int) -> None:
        self.revoked_mandate_nonces.add((owner.lower(), nonce))

    def evaluate_and_build(
        self,
        *,
        mandate: StockMandateData,
        owner_mandate_sig: str,
        intent: ExecutionIntentData,
        agent_intent_sig: str,
        router_calldata: str,
        nav_price_e8: int,
        oracle_updated_at: int,
        oracle_paused: bool,
        token_multiplier_wad: int,
        registry_multiplier_wad: int,
        aave_total_debt_usd: float = 0.0,
        aave_health_factor_wad: int | None = None,
        request_headers: Mapping[str, str] | None = None,
        client_ip: str | None = "127.0.0.1",
        declared_us_person: bool = False,
        non_us_attestation_verified: bool = True,
        now_ts: int | None = None,
    ) -> AuditReceipt:
        ts = int(now_ts if now_ts is not None else time.time())
        m_digest_bytes = compute_mandate_digest(
            mandate,
            chain_id=self.chain_id,
            verifying_contract=self.verifying_contract,
        )
        m_digest_hex = "0x" + m_digest_bytes.hex()
        i_digest_bytes = compute_intent_digest(
            intent,
            chain_id=self.chain_id,
            verifying_contract=self.verifying_contract,
        )
        i_digest_hex = "0x" + i_digest_bytes.hex()

        spread_bps = (
            int(((intent.quoted_price_e8 - nav_price_e8) * 10_000) / nav_price_e8)
            if nav_price_e8 > 0
            else 0
        )
        hf_float = (
            round(aave_health_factor_wad / float(WAD_PRECISION), 6)
            if (aave_total_debt_usd > 0 and aave_health_factor_wad is not None)
            else None
        )

        def _make_receipt(
            decision: str,
            http_status: int,
            code: str,
            reason: str,
            comp_mode: str,
            calldata_out: str | None = None,
        ) -> AuditReceipt:
            body_seed = json.dumps(
                {
                    "decision": decision,
                    "code": code,
                    "mandate_digest": m_digest_hex,
                    "intent_digest": i_digest_hex,
                    "spread_bps": spread_bps,
                    "ts": ts,
                    "calldata": calldata_out,
                },
                sort_keys=True,
            )
            return AuditReceipt(
                decision=decision,
                http_status=http_status,
                violation_code=code,
                reason=reason,
                owner=to_checksum_address(mandate.owner),
                agent=to_checksum_address(mandate.agent),
                b20_token=to_checksum_address(intent.b20_token),
                is_buy=intent.is_buy,
                usdc_amount_raw=intent.usdc_amount,
                quoted_price_usd=round(intent.quoted_price_e8 / 1e8, 6),
                nav_price_usd=round(nav_price_e8 / 1e8, 6) if nav_price_e8 > 0 else 0.0,
                nav_spread_bps=spread_bps,
                aave_health_factor=hf_float,
                mandate_digest=m_digest_hex,
                intent_digest=i_digest_hex,
                builder_code=self.builder_code,
                attributed_calldata=calldata_out,
                compliance_mode=comp_mode,
                timestamp_utc=ts,
                receipt_hash=keccak256_hex(body_seed),
            )

        # 1. Edge Regulatory Geofence (HTTP 451)
        comp: ComplianceDecision = evaluate_request_compliance(
            path="/api/v1/execute/swap",
            method="POST",
            headers=request_headers,
            client_ip=client_ip,
            declared_us_person=declared_us_person,
            non_us_attestation_verified=non_us_attestation_verified,
            now_ts=ts,
        )
        if not comp.allowed:
            return _make_receipt("BLOCKED", comp.http_status, comp.reason_code, comp.message, comp.mode)

        # 2. Cryptographic EIP-712 Signature Checks
        try:
            rec_owner = ecrecover_address(m_digest_bytes, owner_mandate_sig)
        except Exception as exc:
            return _make_receipt("BLOCKED", 403, "INVALID_MANDATE_SIGNATURE", f"Malformed owner signature: {exc}", comp.mode)
        if rec_owner.lower() != mandate.owner.lower():
            return _make_receipt(
                "BLOCKED",
                403,
                "MANDATE_SIGNER_MISMATCH",
                f"Recovered signer {rec_owner} != mandate.owner {mandate.owner}",
                comp.mode,
            )

        if intent.mandate_digest.lower() != m_digest_hex.lower():
            return _make_receipt(
                "BLOCKED",
                403,
                "MANDATE_DIGEST_MISMATCH",
                "ExecutionIntent.mandateDigest does not bind to the signed StockMandate",
                comp.mode,
            )

        try:
            rec_agent = ecrecover_address(i_digest_bytes, agent_intent_sig)
        except Exception as exc:
            return _make_receipt("BLOCKED", 403, "INVALID_AGENT_SIGNATURE", f"Malformed agent signature: {exc}", comp.mode)
        if rec_agent.lower() != mandate.agent.lower():
            return _make_receipt(
                "BLOCKED",
                403,
                "AGENT_SIGNER_MISMATCH",
                f"Recovered agent signer {rec_agent} != authorized mandate.agent {mandate.agent}",
                comp.mode,
            )

        # 3. Expiry, Revocation & Replay Guards
        owner_key = mandate.owner.lower()
        if (owner_key, mandate.nonce) in self.revoked_mandate_nonces:
            return _make_receipt("BLOCKED", 403, "MANDATE_REVOKED", "Mandate nonce was revoked by owner", comp.mode)
        if ts > mandate.valid_until:
            return _make_receipt("BLOCKED", 403, "MANDATE_EXPIRED", f"Mandate expired at {mandate.valid_until}", comp.mode)
        if ts > intent.deadline:
            return _make_receipt("BLOCKED", 403, "INTENT_EXPIRED", f"Execution intent expired at {intent.deadline}", comp.mode)
        if (owner_key, intent.intent_nonce) in self.used_intent_nonces:
            return _make_receipt("BLOCKED", 403, "INTENT_NONCE_REPLAY", f"Intent nonce {intent.intent_nonce} already consumed", comp.mode)

        # 4. Asset & Router Whitelist Guards
        if intent.b20_token.lower() not in self.allowed_b20_tokens:
            return _make_receipt("BLOCKED", 403, "UNVERIFIED_B20_ASSET", f"Token {intent.b20_token} not in official Coinbase B20 registry", comp.mode)
        if intent.router.lower() not in self.approved_routers:
            return _make_receipt("BLOCKED", 403, "ROUTER_NOT_APPROVED", f"Router {intent.router} not whitelisted", comp.mode)

        # 5. USDC Budget & Slippage Caps
        if intent.usdc_amount <= 0:
            return _make_receipt("BLOCKED", 403, "ZERO_USDC_AMOUNT", "Trade USDC amount must be > 0", comp.mode)
        if intent.usdc_amount > mandate.max_single_trade_usdc:
            return _make_receipt(
                "BLOCKED",
                403,
                "SINGLE_TRADE_CAP_EXCEEDED",
                f"Requested {intent.usdc_amount / 1e6:.2f} USDC exceeds single-trade mandate cap {mandate.max_single_trade_usdc / 1e6:.2f} USDC",
                comp.mode,
            )

        day_bucket = ts // 86_400
        spent_today = self.daily_usdc_spent.get((owner_key, day_bucket), 0)
        if spent_today + intent.usdc_amount > mandate.max_daily_spend_usdc:
            return _make_receipt(
                "BLOCKED",
                403,
                "DAILY_SPEND_CAP_EXCEEDED",
                f"Projected 24h spend {(spent_today + intent.usdc_amount) / 1e6:.2f} USDC exceeds daily cap {mandate.max_daily_spend_usdc / 1e6:.2f} USDC",
                comp.mode,
            )

        if intent.slippage_bps > mandate.max_slippage_bps:
            return _make_receipt(
                "BLOCKED",
                403,
                "SLIPPAGE_CAP_EXCEEDED",
                f"Route slippage {intent.slippage_bps} bps > max allowed {mandate.max_slippage_bps} bps",
                comp.mode,
            )

        # 6. B20 Multiplier, Oracle Pause & Chainlink NAV Spread Guardrails
        if oracle_paused:
            return _make_receipt(
                "BLOCKED",
                403,
                "ORACLE_PAUSED_CORPORATE_ACTION",
                "Coinbase Onchain Registry paused oracle during active corporate action (split/dividend)",
                comp.mode,
            )
        if token_multiplier_wad != registry_multiplier_wad:
            return _make_receipt(
                "BLOCKED",
                403,
                "MULTIPLIER_DESYNC",
                f"B20 multiplier ({token_multiplier_wad}) != Registry multiplier ({registry_multiplier_wad})",
                comp.mode,
            )
        if nav_price_e8 <= 0:
            return _make_receipt("BLOCKED", 403, "INVALID_NAV_ORACLE", "Chainlink NAV answer <= 0", comp.mode)
        if ts > oracle_updated_at and (ts - oracle_updated_at) > mandate.max_oracle_staleness_sec:
            return _make_receipt(
                "BLOCKED",
                403,
                "STALE_NAV_ORACLE",
                f"Chainlink NAV stale by {ts - oracle_updated_at}s > max {mandate.max_oracle_staleness_sec}s",
                comp.mode,
            )

        if intent.is_buy and spread_bps > mandate.max_nav_premium_bps:
            return _make_receipt(
                "BLOCKED",
                403,
                "NAV_PREMIUM_EXCEEDED",
                f"DEX price premium +{spread_bps} bps exceeds mandate ceiling {mandate.max_nav_premium_bps} bps",
                comp.mode,
            )

        # 7. Aave V3 Equity Collateral Health Factor Guardrail
        if (
            intent.is_buy
            and aave_total_debt_usd > 0
            and aave_health_factor_wad is not None
            and aave_health_factor_wad < mandate.min_health_factor_wad
        ):
            return _make_receipt(
                "BLOCKED",
                403,
                "AAVE_HEALTH_FACTOR_TOO_LOW",
                f"Aave Health Factor {aave_health_factor_wad / 1e18:.3f} < minimum guardrail {mandate.min_health_factor_wad / 1e18:.3f}",
                comp.mode,
            )

        # All 12 checks passed — record nonce + spend and build ERC-8021 attributed calldata
        self.used_intent_nonces.add((owner_key, intent.intent_nonce))
        self.daily_usdc_spent[(owner_key, day_bucket)] = spent_today + intent.usdc_amount

        attributed_cd = build_guarded_swap_calldata(
            mandate,
            owner_mandate_sig,
            intent,
            agent_intent_sig,
            router_calldata,
            builder_code=self.builder_code,
        )
        return _make_receipt(
            "APPROVED",
            200,
            "GUARDRAILS_PASSED",
            f"All 12 EIP-712 & B20 NAV guardrails passed (spread {spread_bps:+d} bps). Appended ERC-8021 ({self.builder_code}).",
            comp.mode,
            calldata_out=attributed_cd,
        )
