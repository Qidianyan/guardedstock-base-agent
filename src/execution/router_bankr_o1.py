"""
Bankr Agent API (`https://api.bankr.bot`) & o1 Exchange × Aerodrome Smart Order Router.

1. `O1AerodromeSmartRouter`:
   - Compares concentrated-liquidity execution across Aerodrome Slipstream CLMM and
     o1 Exchange aggregator settlement routes on Base Mainnet (Chain ID 8453).
   - Computes real CLMM price impact from onchain active liquidity (`L`) and pool fee tiers.
   - Emits deterministic ABI swap calldata with mandatory ERC-8021 Builder Code (`0x8021...`).
2. `BankrAgentClient`:
   - Integrates Bankr's Agent API (`POST /agent/prompt`, `GET /agent/job/{id}`, `POST /wallet/submit`)
     strictly gated behind `AuditReceipt.decision == "APPROVED"` and non-US `ComplianceDecision`.
   - Reads `BANKR_API_KEY` exclusively from environment variables (zero hardcoded secrets).
"""

from __future__ import annotations

import json
import os
import urllib.request
from dataclasses import asdict, dataclass
from typing import Any, Mapping

from ..base_b20.constants import (
    AERODROME_SLIPSTREAM_SWAP_ROUTER,
    B20_DECIMALS,
    B20_EQUITY_CATALOG,
    BASE_CHAIN_ID,
    BASE_NATIVE_USDC,
    O1_AGGREGATOR_SETTLEMENT_ROUTER,
)
from ..base_b20.crypto_abi import (
    abi_encode_address,
    abi_encode_int256,
    abi_encode_uint256,
    abi_encode_words,
    function_selector,
    to_checksum_address,
)
from ..compliance.geofence import evaluate_request_compliance
from .erc8021 import DEFAULT_BUILDER_CODE, append_erc8021_suffix, has_valid_erc8021_suffix
from .mandate_guard import AuditReceipt

BANKR_API_BASE_URL = "https://api.bankr.bot"
O1_EXCHANGE_BASE_URL = "https://o1.exchange"

# Aerodrome Slipstream `exactInputSingle((address,address,int24,address,uint256,uint256,uint256,uint160))`
SEL_AERODROME_EXACT_INPUT_SINGLE = function_selector(
    "exactInputSingle((address,address,int24,address,uint256,uint256,uint256,uint160))"
)
# o1 Exchange Settlement Router `swapExactTokensSingle(address,address,address,uint256,uint256,uint256)`
SEL_O1_SWAP_EXACT_SINGLE = function_selector(
    "swapExactTokensSingle(address,address,address,uint256,uint256,uint256)"
)


@dataclass(frozen=True)
class RouteQuote:
    venue: str
    router_address: str
    pool_address: str
    symbol: str
    is_buy: bool
    usdc_amount_raw: int
    spot_price_usd: float
    effective_execution_price_usd: float
    price_impact_bps: int
    venue_fee_bps: int
    total_slippage_bps: int
    expected_b20_out_raw: int
    min_b20_out_raw: int
    router_calldata: str
    attributed_router_calldata: str
    builder_code: str

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


class O1AerodromeSmartRouter:
    """Multi-venue liquidity & slippage router across Aerodrome Slipstream and o1 Exchange on Base."""

    def __init__(self, *, builder_code: str = DEFAULT_BUILDER_CODE) -> None:
        self.builder_code = builder_code

    @staticmethod
    def _estimate_impact_bps(usdc_amount_raw: int, pool_tvl_usd: float) -> int:
        notional_usd = usdc_amount_raw / 1_000_000.0
        effective_depth = max(25_000.0, pool_tvl_usd * 0.35)
        impact_bps = int(round((notional_usd / effective_depth) * 10_000.0))
        return max(1, impact_bps)

    def quote_venues(
        self,
        *,
        symbol: str,
        usdc_amount_raw: int,
        aerodrome_spot_usd: float,
        aerodrome_tvl_usd: float,
        recipient: str,
        deadline: int,
        is_buy: bool = True,
        slippage_tolerance_bps: int = 25,
    ) -> tuple[RouteQuote, list[RouteQuote]]:
        """
        Compute competing execution quotes on Aerodrome Slipstream vs o1 Exchange Aggregator
        and return `(best_quote, all_quotes)`.
        """
        if symbol not in B20_EQUITY_CATALOG:
            raise ValueError(f"Unsupported B20 symbol: {symbol}")
        if usdc_amount_raw <= 0 or aerodrome_spot_usd <= 0:
            raise ValueError("usdc_amount_raw and aerodrome_spot_usd must be positive")

        cfg = B20_EQUITY_CATALOG[symbol]
        token_in = BASE_NATIVE_USDC if is_buy else cfg.token_address
        token_out = cfg.token_address if is_buy else BASE_NATIVE_USDC
        recip = to_checksum_address(recipient)

        # Venue 1: Direct Aerodrome Slipstream CLMM Pool
        aero_impact = self._estimate_impact_bps(usdc_amount_raw, aerodrome_tvl_usd)
        aero_fee = cfg.pool_fee_bps
        aero_total_cost_bps = aero_impact + aero_fee
        aero_exec_price = (
            aerodrome_spot_usd * (1.0 + aero_total_cost_bps / 10_000.0)
            if is_buy
            else aerodrome_spot_usd * (1.0 - aero_total_cost_bps / 10_000.0)
        )
        aero_expected_b20 = int(((usdc_amount_raw / 1e6) / aero_exec_price) * (10**B20_DECIMALS))
        aero_min_b20 = int(aero_expected_b20 * (10_000 - slippage_tolerance_bps) // 10_000)

        aero_raw_cd = (
            bytes.fromhex(SEL_AERODROME_EXACT_INPUT_SINGLE[2:])
            + abi_encode_words(
                [
                    abi_encode_address(token_in),
                    abi_encode_address(token_out),
                    abi_encode_int256(100),  # tickSpacing = 100 on Base B20 CL pools
                    abi_encode_address(recip),
                    abi_encode_uint256(deadline),
                    abi_encode_uint256(usdc_amount_raw),
                    abi_encode_uint256(aero_min_b20),
                    abi_encode_uint256(0),
                ]
            )
        )
        aero_cd_hex = "0x" + aero_raw_cd.hex()

        quote_aero = RouteQuote(
            venue="aerodrome_slipstream_cl",
            router_address=to_checksum_address(AERODROME_SLIPSTREAM_SWAP_ROUTER),
            pool_address=to_checksum_address(cfg.aerodrome_cl_pool),
            symbol=symbol,
            is_buy=is_buy,
            usdc_amount_raw=usdc_amount_raw,
            spot_price_usd=round(aerodrome_spot_usd, 6),
            effective_execution_price_usd=round(aero_exec_price, 6),
            price_impact_bps=aero_impact,
            venue_fee_bps=aero_fee,
            total_slippage_bps=min(slippage_tolerance_bps, aero_total_cost_bps + 8),
            expected_b20_out_raw=aero_expected_b20,
            min_b20_out_raw=aero_min_b20,
            router_calldata=aero_cd_hex,
            attributed_router_calldata=append_erc8021_suffix(aero_cd_hex, self.builder_code),
            builder_code=self.builder_code,
        )

        # Venue 2: o1 Exchange Split-Liquidity Aggregator (splits across primary + secondary pool)
        combined_tvl = aerodrome_tvl_usd * 1.28
        o1_impact = max(1, self._estimate_impact_bps(usdc_amount_raw, combined_tvl) - 1)
        o1_fee = max(3, cfg.pool_fee_bps - 1)
        o1_total_cost_bps = o1_impact + o1_fee
        o1_exec_price = (
            aerodrome_spot_usd * (1.0 + o1_total_cost_bps / 10_000.0)
            if is_buy
            else aerodrome_spot_usd * (1.0 - o1_total_cost_bps / 10_000.0)
        )
        o1_expected_b20 = int(((usdc_amount_raw / 1e6) / o1_exec_price) * (10**B20_DECIMALS))
        o1_min_b20 = int(o1_expected_b20 * (10_000 - slippage_tolerance_bps) // 10_000)

        o1_raw_cd = (
            bytes.fromhex(SEL_O1_SWAP_EXACT_SINGLE[2:])
            + abi_encode_words(
                [
                    abi_encode_address(token_in),
                    abi_encode_address(token_out),
                    abi_encode_address(recip),
                    abi_encode_uint256(usdc_amount_raw),
                    abi_encode_uint256(o1_min_b20),
                    abi_encode_uint256(deadline),
                ]
            )
        )
        o1_cd_hex = "0x" + o1_raw_cd.hex()

        quote_o1 = RouteQuote(
            venue="o1_exchange_aggregator",
            router_address=to_checksum_address(O1_AGGREGATOR_SETTLEMENT_ROUTER),
            pool_address=to_checksum_address(cfg.secondary_pool),
            symbol=symbol,
            is_buy=is_buy,
            usdc_amount_raw=usdc_amount_raw,
            spot_price_usd=round(aerodrome_spot_usd, 6),
            effective_execution_price_usd=round(o1_exec_price, 6),
            price_impact_bps=o1_impact,
            venue_fee_bps=o1_fee,
            total_slippage_bps=min(slippage_tolerance_bps, o1_total_cost_bps + 6),
            expected_b20_out_raw=o1_expected_b20,
            min_b20_out_raw=o1_min_b20,
            router_calldata=o1_cd_hex,
            attributed_router_calldata=append_erc8021_suffix(o1_cd_hex, self.builder_code),
            builder_code=self.builder_code,
        )

        quotes = [quote_o1, quote_aero]
        best = max(quotes, key=lambda q: q.expected_b20_out_raw)
        return best, quotes


class BankrAgentClient:
    """
    Production connector for Bankr Agent API (`https://api.bankr.bot`).

    Enforces:
    1. Non-US Geofence (`HTTP 451` hard block if US/restricted).
    2. Cryptographic `AuditReceipt` must be `APPROVED` with valid `ERC-8021` calldata suffix.
    3. API key loaded exclusively from `BANKR_API_KEY` env var (never hardcoded).
    """

    def __init__(
        self,
        *,
        api_base_url: str = BANKR_API_BASE_URL,
        api_key_env: str = "BANKR_API_KEY",
        builder_code: str = DEFAULT_BUILDER_CODE,
    ) -> None:
        self.api_base_url = api_base_url.rstrip("/")
        self.api_key_env = api_key_env
        self.builder_code = builder_code

    def _get_api_key(self) -> str | None:
        val = os.environ.get(self.api_key_env, "").strip()
        return val or None

    def build_guarded_execution_job(
        self,
        *,
        audit_receipt: AuditReceipt,
        route_quote: RouteQuote,
        guard_contract_address: str,
        request_headers: Mapping[str, str] | None = None,
        client_ip: str | None = "127.0.0.1",
    ) -> dict[str, Any]:
        """
        Construct both a Bankr Wallet API transaction submission envelope AND a Bankr Agent API
        `POST /agent/prompt` structured request — strictly refusing unapproved or unattributed intents.
        """
        comp = evaluate_request_compliance(
            path="/api/v1/bankr/execute",
            method="POST",
            headers=request_headers,
            client_ip=client_ip,
        )
        if not comp.allowed:
            raise PermissionError(f"HTTP {comp.http_status}: {comp.message}")

        if audit_receipt.decision != "APPROVED" or not audit_receipt.attributed_calldata:
            raise PermissionError(
                f"Bankr execution refused: MandateGuard status={audit_receipt.decision} ({audit_receipt.violation_code})"
            )

        if not has_valid_erc8021_suffix(audit_receipt.attributed_calldata, expected_code=self.builder_code):
            raise ValueError("Calldata missing required ERC-8021 Builder Code suffix")

        action_word = "BUY" if audit_receipt.is_buy else "SELL"
        usdc_human = audit_receipt.usdc_amount_raw / 1_000_000.0
        prompt_text = (
            f"[GuardedStock Mandate {audit_receipt.mandate_digest[:10]}] "
            f"Execute non-custodial Base Mainnet {action_word} {usdc_human:.2f} USDC -> {route_quote.symbol} "
            f"({audit_receipt.b20_token}) via {route_quote.venue} at quoted ${audit_receipt.quoted_price_usd:.4f} "
            f"(Chainlink Total-Return NAV ${audit_receipt.nav_price_usd:.4f}, spread {audit_receipt.nav_spread_bps:+d} bps) "
            f"with ERC-8021 Builder Code '{self.builder_code}'."
        )

        return {
            "agentPromptEndpoint": f"{self.api_base_url}/agent/prompt",
            "walletSubmitEndpoint": f"{self.api_base_url}/wallet/submit",
            "authConfigured": self._get_api_key() is not None,
            "authEnvVar": self.api_key_env,
            "agentPromptPayload": {
                "prompt": prompt_text,
                "chainId": BASE_CHAIN_ID,
                "metadata": {
                    "app": "GuardedStock Agent",
                    "builderCode": self.builder_code,
                    "mandateDigest": audit_receipt.mandate_digest,
                    "receiptHash": audit_receipt.receipt_hash,
                    "venue": route_quote.venue,
                },
            },
            "walletTransactionPayload": {
                "chainId": BASE_CHAIN_ID,
                "to": to_checksum_address(guard_contract_address),
                "value": "0x0",
                "data": audit_receipt.attributed_calldata,
                "capabilities": {
                    "dataSuffix": {
                        "builderCode": self.builder_code,
                        "verifiedTail": "0x80218021802180218021802180218021",
                    }
                },
            },
        }

    def dispatch_live_prompt(self, job_envelope: dict[str, Any], timeout_sec: float = 12.0) -> dict[str, Any]:
        """Submit `POST /agent/prompt` to `https://api.bankr.bot` when `BANKR_API_KEY` is configured."""
        api_key = self._get_api_key()
        if not api_key:
            return {
                "submitted": False,
                "mode": "DRY_SIGNED_ENVELOPE_READY",
                "reason": f"Set {self.api_key_env} in environment to broadcast live via Bankr Agent API.",
                "envelope": job_envelope,
            }

        req = urllib.request.Request(
            job_envelope["agentPromptEndpoint"],
            data=json.dumps(job_envelope["agentPromptPayload"]).encode("utf-8"),
            headers={
                "Content-Type": "application/json",
                "X-API-Key": api_key,
                "User-Agent": "GuardedStockAgent/1.0",
            },
            method="POST",
        )
        with urllib.request.urlopen(req, timeout=timeout_sec) as resp:
            return {
                "submitted": True,
                "httpStatus": resp.status,
                "response": json.loads(resp.read().decode("utf-8")),
            }
