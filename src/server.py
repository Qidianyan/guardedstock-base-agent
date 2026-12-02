"""
GuardedStock Agent HTTP API & Institutional Terminal Server.

Exposes:
- `GET  /` & static assets from `code/web/`
- `GET  /judge-audit` & `/docs/judge_audit.html` (US-Safe Read-Only Judge Audit & ERC-8021 Verifier)
- `GET  /api/v1/health`
- `GET  /api/v1/b20/snapshot` (Live Base Mainnet RPC + cached snapshot fallback)
- `POST /api/v1/execute/simulate-mandate` (Gated by HTTP 451 Geofence + 12-rule EIP-712 MandateGuard + Bankr/Aerodrome + ERC-8021)
- `POST /api/v1/aave/rescue` (Gated by HTTP 451 Geofence + Aave V3 HF Auto-Repay + ERC-8021)
- `GET  /api/v1/x402/alpha-signal` (HTTP 402 Payment Required `$0.01 USDC` on Base Mainnet + EIP-3009 + ERC-8021)
"""

from __future__ import annotations

import json
import math
import mimetypes
import os
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from typing import Any, Mapping
from urllib.parse import parse_qs, urlparse

from .base_b20.constants import B20_DECIMALS, B20_EQUITY_CATALOG, BASE_CHAIN_ID, WAD_PRECISION
from .base_b20.crypto_abi import keccak256, private_key_to_address
from .base_b20.reader import (
    B20LiveMarketRecord,
    BaseB20MainnetReader,
    MainnetB20Snapshot,
)
from .compliance.geofence import (
    LEGAL_DISCLAIMER,
    GeofenceMiddleware,
    evaluate_request_compliance,
)
from .execution.erc8021 import (
    DEFAULT_BUILDER_CODE,
    encode_erc8021_data_suffix,
    parse_erc8021_from_calldata,
)
from .execution.mandate_guard import (
    DEFAULT_VERIFYING_CONTRACT,
    ExecutionIntentData,
    MandateGuardEngine,
    StockMandateData,
    compute_aave_rescue_repay_usdc,
    compute_mandate_digest,
    sign_execution_intent,
    sign_mandate,
)
from .execution.router_bankr_o1 import AerodromeSlipstreamRouter, BankrAgentClient
from .execution.x402_signal import (
    X402SignalGateway,
    create_signed_x402_payment_header,
)

CODE_ROOT = Path(__file__).resolve().parents[1]
WEB_DIR = CODE_ROOT / "web"
DOCS_DIR = CODE_ROOT / "docs"
SNAPSHOT_FILE = CODE_ROOT / "data" / "base_mainnet_b20_snapshot.json"
MAX_REQUEST_BODY_BYTES = 65_536


class RequestValidationError(ValueError):
    def __init__(self, field: str, message: str, *, http_status: int = 422) -> None:
        super().__init__(message)
        self.field = field
        self.message = message
        self.http_status = http_status


def _reject_non_standard_json_constant(const: str) -> Any:
    raise ValueError(f"Non-standard JSON constant not allowed: {const}")


def _parse_finite_float(
    payload: Mapping[str, Any],
    field: str,
    default: float | None,
    *,
    min_value: float | None = None,
    exclusive_min: float | None = None,
    max_value: float | None = None,
    allow_none: bool = False,
) -> float | None:
    if field not in payload or payload[field] is None:
        if allow_none and default is None:
            return None
        if default is None:
            raise RequestValidationError(field, f"Missing required numeric field '{field}'")
        return float(default)

    raw = payload[field]
    if isinstance(raw, bool) or not isinstance(raw, (int, float, str)):
        raise RequestValidationError(field, f"Field '{field}' must be a finite number")
    if isinstance(raw, str) and not raw.strip():
        if allow_none and default is None:
            return None
        raise RequestValidationError(field, f"Field '{field}' must not be blank")
    try:
        val = float(raw)
    except (TypeError, ValueError, OverflowError) as exc:
        raise RequestValidationError(field, f"Invalid numeric value for '{field}': {raw!r}") from exc
    if not math.isfinite(val):
        raise RequestValidationError(field, f"Non-finite number (NaN/Inf) not allowed for '{field}'")
    if exclusive_min is not None and val <= exclusive_min:
        raise RequestValidationError(field, f"Field '{field}' must be > {exclusive_min}")
    if min_value is not None and val < min_value:
        raise RequestValidationError(field, f"Field '{field}' must be >= {min_value}")
    if max_value is not None and val > max_value:
        raise RequestValidationError(field, f"Field '{field}' must be <= {max_value}")
    return val


def _parse_int(
    payload: Mapping[str, Any],
    field: str,
    default: int,
    *,
    min_value: int | None = None,
    max_value: int | None = None,
) -> int:
    if field not in payload or payload[field] is None:
        return int(default)
    raw = payload[field]
    if isinstance(raw, bool):
        raise RequestValidationError(field, f"Field '{field}' must be an integer, not boolean")
    if isinstance(raw, float):
        if not math.isfinite(raw) or not raw.is_integer():
            raise RequestValidationError(field, f"Field '{field}' must be an exact integer")
        val = int(raw)
    elif isinstance(raw, int):
        val = raw
    elif isinstance(raw, str):
        cleaned = raw.strip()
        if not cleaned:
            raise RequestValidationError(field, f"Field '{field}' must not be blank")
        try:
            fval = float(cleaned)
        except (TypeError, ValueError, OverflowError) as exc:
            raise RequestValidationError(field, f"Invalid integer for '{field}': {raw!r}") from exc
        if not math.isfinite(fval) or not fval.is_integer():
            raise RequestValidationError(field, f"Field '{field}' must be a finite integer")
        val = int(fval)
    else:
        raise RequestValidationError(field, f"Field '{field}' must be an integer")

    if min_value is not None and val < min_value:
        raise RequestValidationError(field, f"Field '{field}' must be >= {min_value}")
    if max_value is not None and val > max_value:
        raise RequestValidationError(field, f"Field '{field}' must be <= {max_value}")
    return val


def _parse_bool(payload: Mapping[str, Any], field: str, default: bool) -> bool:
    if field not in payload or payload[field] is None:
        return default
    raw = payload[field]
    if isinstance(raw, bool):
        return raw
    if isinstance(raw, str):
        low = raw.strip().lower()
        if low in {"true", "1"}:
            return True
        if low in {"false", "0"}:
            return False
    raise RequestValidationError(field, f"Field '{field}' must be a boolean")


def _derive_ephemeral_demo_keys() -> tuple[bytes, str, bytes, str]:
    """
    Derive deterministic RFC-test ephemeral signing scalars from domain separation tags
    strictly for interactive sandbox signing when no external wallet signature is supplied.
    Never uses or embeds any real wallet private key.
    """
    owner_sk = keccak256(b"GuardedStockAgent:EphemeralSandboxOwner:v1")
    agent_sk = keccak256(b"GuardedStockAgent:EphemeralSandboxAgent:v1")
    return (
        owner_sk,
        private_key_to_address(owner_sk),
        agent_sk,
        private_key_to_address(agent_sk),
    )


class GuardedStockApplication:
    """Testable core application dispatcher usable both in-process and over HTTP."""

    def __init__(self, *, builder_code: str = DEFAULT_BUILDER_CODE) -> None:
        self.builder_code = builder_code
        self.geofence = GeofenceMiddleware(fail_closed_unknown_geo=True)
        self.reader = BaseB20MainnetReader()
        self.router = AerodromeSlipstreamRouter(builder_code=builder_code, reader=self.reader)
        self.bankr = BankrAgentClient(builder_code=builder_code)
        self.x402 = X402SignalGateway(builder_code=builder_code)
        self._cached_snapshot: MainnetB20Snapshot | None = None
        self._intent_counter = 1000

    def load_or_fetch_snapshot(self, *, force_refresh: bool = False) -> MainnetB20Snapshot:
        if not force_refresh and self._cached_snapshot is not None:
            return self._cached_snapshot

        if not force_refresh and SNAPSHOT_FILE.exists():
            raw = json.loads(SNAPSHOT_FILE.read_text(encoding="utf-8"))
            stocks = [B20LiveMarketRecord(**item) for item in raw["stocks"]]
            snap = MainnetB20Snapshot(
                chain_id=int(raw["chain_id"]),
                rpc_endpoint=str(raw["rpc_endpoint"]),
                block_number=int(raw["block_number"]),
                block_hash=str(raw["block_hash"]),
                block_timestamp=int(raw["block_timestamp"]),
                fetched_at_utc=int(raw["fetched_at_utc"]),
                onchain_oracle_registry=str(raw["onchain_oracle_registry"]),
                registry_bytecode_bytes=int(raw["registry_bytecode_bytes"]),
                policy_registry=str(raw["policy_registry"]),
                token_supply_manager=str(raw["token_supply_manager"]),
                token_factory=str(raw["token_factory"]),
                usdc_address=str(raw["usdc_address"]),
                aave_v3_pool=str(raw["aave_v3_pool"]),
                snapshot_integrity_keccak256=str(raw["snapshot_integrity_keccak256"]),
                stocks=stocks,
            )
            self._cached_snapshot = snap
            return snap

        snap = self.reader.save_mainnet_snapshot(SNAPSHOT_FILE)
        self._cached_snapshot = snap
        return snap

    def handle_api_request(
        self,
        *,
        method: str,
        path: str,
        query: dict[str, list[str]] | None = None,
        headers: Mapping[str, str] | None = None,
        body: dict[str, Any] | None = None,
        client_ip: str = "127.0.0.1",
    ) -> tuple[int, dict[str, str], dict[str, Any]]:
        q = query or {}
        hdrs = dict(headers or {})
        if body is not None and not isinstance(body, dict):
            return 400, {}, {"error": "JSON request body must be an object", "code": "INVALID_JSON_OBJECT"}
        payload = dict(body or {})

        try:
            declared_us = _parse_bool(payload, "declaredUsPerson", False)
            non_us_attest = _parse_bool(payload, "nonUsAttestationVerified", True)
        except RequestValidationError as exc:
            return exc.http_status, {}, {"error": exc.message, "code": "INVALID_INPUT", "field": exc.field}

        # Allow explicit jurisdiction override from UI switcher header `X-Geo-Country`
        comp = evaluate_request_compliance(
            path=path,
            method=method,
            headers=hdrs,
            client_ip=client_ip,
            declared_us_person=declared_us,
            non_us_attestation_verified=non_us_attest,
        )
        resp_headers = comp.to_http_headers()
        if not comp.allowed:
            return comp.http_status, resp_headers, comp.to_json_body()

        clean_path = path.split("?", 1)[0].rstrip("/") or "/"

        if clean_path == "/api/v1/health":
            live_deployed = bool(os.environ.get("STOCK_GUARD_CONTRACT_ADDRESS", "").strip())
            return 200, resp_headers, {
                "status": "ok",
                "service": "GuardedStock Agent",
                "chainId": BASE_CHAIN_ID,
                "verifyingContract": DEFAULT_VERIFYING_CONTRACT,
                "deploymentStatus": (
                    "LIVE_DEPLOYED" if live_deployed else "LOCAL_EVM_VERIFIED_DEPLOY_SCRIPT_READY"
                ),
                "x402Treasury": self.x402.pay_to,
                "builderCode": self.builder_code,
                "erc8021DataSuffix": encode_erc8021_data_suffix(self.builder_code),
                "compliance": comp.to_json_body(),
                "legalDisclaimer": LEGAL_DISCLAIMER,
            }

        if clean_path == "/api/v1/b20/snapshot":
            force = q.get("refresh", ["0"])[0] == "1"
            snap = self.load_or_fetch_snapshot(force_refresh=force)
            data = snap.to_dict()
            data["compliance"] = comp.to_json_body()
            data["builderCode"] = self.builder_code
            data["verifyingContract"] = DEFAULT_VERIFYING_CONTRACT
            data["erc8021DataSuffix"] = encode_erc8021_data_suffix(self.builder_code)
            data["legalDisclaimer"] = LEGAL_DISCLAIMER
            return 200, resp_headers, data

        if clean_path == "/api/v1/x402/alpha-signal":
            snap = self.load_or_fetch_snapshot(force_refresh=False)
            x_payment = hdrs.get("X-PAYMENT") or hdrs.get("x-payment")
            if not x_payment and q.get("demo_pay", ["0"])[0] == "1":
                owner_sk, owner_addr, _, _ = _derive_ephemeral_demo_keys()
                x_payment = create_signed_x402_payment_header(
                    payer_private_key=owner_sk,
                    payer_address=owner_addr,
                    nonce_seed=f"demo-x402-{time.time_ns()}",
                )
            status, x402_body = self.x402.verify_and_unlock(
                x_payment_header=x_payment,
                live_stocks=snap.stocks,
                block_number=snap.block_number,
            )
            return status, resp_headers, x402_body

        try:
            if clean_path == "/api/v1/execute/simulate-mandate" and method.upper() == "POST":
                snap = self.load_or_fetch_snapshot(force_refresh=False)
                raw_symbol = payload.get("symbol", "MSFTc")
                if not isinstance(raw_symbol, str) or len(raw_symbol) > 16:
                    raise RequestValidationError("symbol", "symbol must be a valid B20 ticker string")
                symbol = raw_symbol.strip()
                if symbol not in B20_EQUITY_CATALOG:
                    return 400, resp_headers, {"error": f"Unknown B20 symbol: {symbol}", "code": "UNKNOWN_SYMBOL"}

                stock_rec = next((s for s in snap.stocks if s.symbol == symbol), snap.stocks[0])
                is_buy = _parse_bool(payload, "isBuy", True)
                usdc_usd = _parse_finite_float(
                    payload, "usdcAmount", 15.0, exclusive_min=0.0, max_value=10_000_000.0
                )
                assert usdc_usd is not None
                b20_amount_units = _parse_finite_float(
                    payload, "b20Amount", None, exclusive_min=0.0, max_value=1_000_000.0, allow_none=True
                )
                usdc_raw = int(round(usdc_usd * 1_000_000))
                if usdc_raw <= 0:
                    raise RequestValidationError("usdcAmount", "usdcAmount must be at least 1e-6 USDC")

                b20_raw: int | None = None
                if b20_amount_units is not None:
                    b20_raw = int(round(b20_amount_units * (10**B20_DECIMALS)))
                    if b20_raw <= 0:
                        raise RequestValidationError("b20Amount", "b20Amount must be at least 1e-8 B20")

                max_single_usd = _parse_finite_float(
                    payload, "maxSingleTradeUsdc", 25.0, exclusive_min=0.0, max_value=10_000_000.0
                )
                max_daily_usd = _parse_finite_float(
                    payload, "maxDailySpendUsdc", 100.0, exclusive_min=0.0, max_value=100_000_000.0
                )
                assert max_single_usd is not None and max_daily_usd is not None
                max_premium_bps = _parse_int(payload, "maxNavPremiumBps", 120, min_value=-10_000, max_value=10_000)
                max_slip_bps = _parse_int(payload, "maxSlippageBps", 40, min_value=0, max_value=5_000)
                min_hf = _parse_finite_float(payload, "minHealthFactor", 1.65, exclusive_min=0.0, max_value=100.0)
                sim_dex_price = _parse_finite_float(
                    payload, "overrideDexPriceUsd", None, exclusive_min=0.0, max_value=1_000_000.0, allow_none=True
                )
                if sim_dex_price is None:
                    sim_dex_price = stock_rec.aerodrome_dex_price_usd
                sim_slippage_bps = _parse_int(payload, "overrideSlippageBps", 12, min_value=0, max_value=5_000)
                aave_debt_usd = _parse_finite_float(
                    payload, "aaveTotalDebtUsd", 400.0, min_value=0.0, max_value=100_000_000.0
                )
                aave_hf = _parse_finite_float(
                    payload, "aaveHealthFactor", 2.15, exclusive_min=0.0, max_value=1_000.0
                )
                oracle_paused_override = _parse_bool(payload, "overrideOraclePaused", stock_rec.oracle_paused)
                assert min_hf is not None and aave_debt_usd is not None and aave_hf is not None

                owner_sk, owner_addr, agent_sk, agent_addr = _derive_ephemeral_demo_keys()
                now_ts = int(time.time())
                self._intent_counter += 1

                mandate = StockMandateData(
                    owner=owner_addr,
                    agent=agent_addr,
                    max_single_trade_usdc=int(round(max_single_usd * 1_000_000)),
                    max_daily_spend_usdc=int(round(max_daily_usd * 1_000_000)),
                    max_nav_premium_bps=max_premium_bps,
                    max_slippage_bps=max_slip_bps,
                    min_health_factor_wad=int(round(min_hf * WAD_PRECISION)),
                    max_oracle_staleness_sec=604_800,
                    valid_until=now_ts + 86_400,
                    nonce=1,
                )

                sec_ref = (
                    {
                        "poolAddress": stock_rec.secondary_pool_address,
                        "factoryAddress": stock_rec.secondary_pool_factory,
                        "spotPriceUsd": stock_rec.secondary_pool_dex_price_usd,
                        "feePpm": stock_rec.secondary_pool_fee_ppm,
                        "tickSpacing": stock_rec.secondary_pool_tick_spacing,
                    }
                    if stock_rec.secondary_pool_address
                    else None
                )

                best_quote, all_quotes = self.router.quote_venues(
                    symbol=symbol,
                    usdc_amount_raw=usdc_raw,
                    aerodrome_spot_usd=sim_dex_price,
                    aerodrome_tvl_usd=max(50_000.0, stock_rec.tvl_market_cap_usd * 0.15),
                    recipient=owner_addr,
                    deadline=now_ts + 900,
                    is_buy=is_buy,
                    b20_amount_raw=b20_raw,
                    tick_spacing=stock_rec.aerodrome_tick_spacing,
                    pool_fee_ppm=stock_rec.aerodrome_pool_fee_ppm,
                    secondary_reference=sec_ref,
                    slippage_tolerance_bps=sim_slippage_bps,
                )

                m_digest = "0x" + compute_mandate_digest(mandate).hex()
                intent = ExecutionIntentData(
                    mandate_digest=m_digest,
                    b20_token=stock_rec.token_address,
                    nav_feed=stock_rec.chainlink_feed_address,
                    router=best_quote.router_address,
                    is_buy=is_buy,
                    usdc_amount=best_quote.usdc_amount_raw,
                    min_out_or_max_in=best_quote.b20_amount_raw,
                    quoted_price_e8=int(round(sim_dex_price * 1e8)),
                    slippage_bps=sim_slippage_bps,
                    deadline=now_ts + 900,
                    intent_nonce=self._intent_counter,
                )

                owner_sig = sign_mandate(mandate, owner_sk)
                agent_sig = sign_execution_intent(intent, agent_sk)

                engine = MandateGuardEngine(builder_code=self.builder_code)
                receipt = engine.evaluate_and_build(
                    mandate=mandate,
                    owner_mandate_sig=owner_sig,
                    intent=intent,
                    agent_intent_sig=agent_sig,
                    router_calldata=best_quote.router_calldata,
                    nav_price_e8=stock_rec.chainlink_nav_e8,
                    oracle_updated_at=now_ts - min(stock_rec.oracle_staleness_sec, 3600),
                    oracle_paused=oracle_paused_override,
                    token_multiplier_wad=stock_rec.token_multiplier_wad,
                    registry_multiplier_wad=stock_rec.registry_multiplier_wad,
                    aave_total_debt_usd=aave_debt_usd,
                    aave_health_factor_wad=int(round(aave_hf * WAD_PRECISION)),
                    request_headers=hdrs,
                    client_ip=client_ip,
                    now_ts=now_ts,
                )

                bankr_job = None
                erc8021_parsed = None
                if receipt.decision == "APPROVED" and receipt.attributed_calldata:
                    bankr_job = self.bankr.build_guarded_execution_job(
                        audit_receipt=receipt,
                        route_quote=best_quote,
                        guard_contract_address=DEFAULT_VERIFYING_CONTRACT,
                        request_headers=hdrs,
                        client_ip=client_ip,
                    )
                    parsed = parse_erc8021_from_calldata(receipt.attributed_calldata)
                    if parsed:
                        erc8021_parsed = {
                            "schemaId": parsed.schema_id,
                            "codes": list(parsed.codes),
                            "rawSuffixHex": parsed.raw_suffix_hex,
                        }

                return receipt.http_status, resp_headers, {
                    "receipt": receipt.to_dict(),
                    "selectedRoute": best_quote.to_dict(),
                    "venueComparison": [q.to_dict() for q in all_quotes],
                    "bankrEnvelope": bankr_job,
                    "erc8021Decoded": erc8021_parsed,
                    "legalDisclaimer": LEGAL_DISCLAIMER,
                }

            if clean_path == "/api/v1/aave/rescue" and method.upper() == "POST":
                owner_sk, owner_addr, _, agent_addr = _derive_ephemeral_demo_keys()
                now_ts = int(time.time())
                self._intent_counter += 1
                max_single_usd = _parse_finite_float(
                    payload, "maxSingleTradeUsdc", 250.0, exclusive_min=0.0, max_value=10_000_000.0
                )
                min_hf = _parse_finite_float(
                    payload, "minHealthFactor", 1.65, exclusive_min=0.0, max_value=100.0
                )
                collateral_usd = _parse_finite_float(
                    payload, "totalCollateralUsd", 1200.0, min_value=0.0, max_value=1_000_000_000.0
                )
                debt_usd = _parse_finite_float(
                    payload, "totalDebtUsd", 620.0, min_value=0.0, max_value=1_000_000_000.0
                )
                liq_threshold_bps = _parse_int(
                    payload, "liquidationThresholdBps", 7800, min_value=1, max_value=10_000
                )
                assert (
                    max_single_usd is not None
                    and min_hf is not None
                    and collateral_usd is not None
                    and debt_usd is not None
                )

                mandate = StockMandateData(
                    owner=owner_addr,
                    agent=agent_addr,
                    max_single_trade_usdc=int(round(max_single_usd * 1_000_000)),
                    max_daily_spend_usdc=int(round(max_single_usd * 4 * 1_000_000)),
                    max_nav_premium_bps=120,
                    max_slippage_bps=40,
                    min_health_factor_wad=int(round(min_hf * WAD_PRECISION)),
                    max_oracle_staleness_sec=86_400,
                    valid_until=now_ts + 86_400,
                    nonce=1,
                )
                owner_sig = sign_mandate(mandate, owner_sk)
                plan = compute_aave_rescue_repay_usdc(
                    mandate=mandate,
                    owner_sig_hex=owner_sig,
                    total_collateral_usd=collateral_usd,
                    total_debt_usd=debt_usd,
                    liquidation_threshold_bps=liq_threshold_bps,
                    intent_nonce=self._intent_counter,
                    builder_code=self.builder_code,
                )
                return 200, resp_headers, {
                    "rescuePlan": {
                        "rescueTriggered": plan.rescue_triggered,
                        "reason": plan.reason,
                        "preHealthFactor": plan.pre_health_factor,
                        "targetHealthFactor": plan.target_health_factor,
                        "projectedPostHealthFactor": plan.projected_post_health_factor,
                        "repayUsdcRaw": plan.repay_usdc_raw,
                        "repayUsdcFormatted": plan.repay_usdc_formatted,
                        "cappedByMandate": plan.capped_by_mandate,
                        "intentNonce": plan.intent_nonce,
                        "attributedCalldata": plan.attributed_calldata,
                        "builderCode": plan.builder_code,
                    },
                    "legalDisclaimer": LEGAL_DISCLAIMER,
                }
        except RequestValidationError as exc:
            return exc.http_status, resp_headers, {
                "error": exc.message,
                "code": "INVALID_INPUT",
                "field": exc.field,
            }

        return 404, resp_headers, {"error": f"Unknown API endpoint: {path}"}


def create_http_handler(app: GuardedStockApplication) -> type[BaseHTTPRequestHandler]:
    class Handler(BaseHTTPRequestHandler):
        def log_message(self, fmt: str, *args: Any) -> None:
            return

        def _send_json(self, status: int, headers: dict[str, str], payload: dict[str, Any]) -> None:
            raw = json.dumps(payload, ensure_ascii=False).encode("utf-8")
            self.send_response(status)
            self.send_header("Content-Type", "application/json; charset=utf-8")
            self.send_header("Content-Length", str(len(raw)))
            for k, v in headers.items():
                self.send_header(k, v)
            self.end_headers()
            self.wfile.write(raw)

        def do_GET(self) -> None:
            try:
                parsed = urlparse(self.path)
                if parsed.path.startswith("/api/"):
                    status, hdrs, body = app.handle_api_request(
                        method="GET",
                        path=parsed.path,
                        query=parse_qs(parsed.query),
                        headers={k: v for k, v in self.headers.items()},
                        client_ip=self.client_address[0],
                    )
                    self._send_json(status, hdrs, body)
                    return

                if parsed.path in {"/judge-audit", "/judge_audit.html", "/docs/judge_audit.html"}:
                    audit_file = (DOCS_DIR / "judge_audit.html").resolve()
                    if not str(audit_file).startswith(str(DOCS_DIR.resolve())) or not audit_file.is_file():
                        self._send_json(404, {}, {"error": "Judge audit page not found"})
                        return
                    content = audit_file.read_bytes()
                    self.send_response(200)
                    self.send_header("Content-Type", "text/html; charset=utf-8")
                    self.send_header("Content-Length", str(len(content)))
                    self.send_header("X-Compliance-Mode", "US_READ_ONLY_AUDIT_LOCKED")
                    self.end_headers()
                    self.wfile.write(content)
                    return

                rel = "index.html" if parsed.path in {"", "/"} else parsed.path.lstrip("/")
                file_path = (WEB_DIR / rel).resolve()
                if not str(file_path).startswith(str(WEB_DIR.resolve())) or not file_path.is_file():
                    self._send_json(404, {}, {"error": "File not found"})
                    return

                content = file_path.read_bytes()
                mime, _ = mimetypes.guess_type(str(file_path))
                self.send_response(200)
                self.send_header("Content-Type", f"{mime or 'application/octet-stream'}; charset=utf-8")
                self.send_header("Content-Length", str(len(content)))
                self.end_headers()
                self.wfile.write(content)
            except Exception as exc:
                self._send_json(500, {}, {"error": f"Internal server error: {type(exc).__name__}"})

        def do_POST(self) -> None:
            try:
                parsed = urlparse(self.path)
                raw_len = self.headers.get("Content-Length", "0")
                try:
                    length = int(raw_len)
                except ValueError:
                    self._send_json(400, {}, {"error": "Invalid Content-Length header", "code": "INVALID_HEADER"})
                    return
                if length < 0:
                    self._send_json(400, {}, {"error": "Negative Content-Length not allowed", "code": "INVALID_HEADER"})
                    return
                if length > MAX_REQUEST_BODY_BYTES:
                    self.close_connection = True
                    self._send_json(
                        413,
                        {},
                        {
                            "error": f"Request body exceeds {MAX_REQUEST_BODY_BYTES} bytes limit",
                            "code": "PAYLOAD_TOO_LARGE",
                        },
                    )
                    return

                raw_body = self.rfile.read(length) if length > 0 else b"{}"
                try:
                    json_body = (
                        json.loads(
                            raw_body.decode("utf-8"),
                            parse_constant=_reject_non_standard_json_constant,
                        )
                        if raw_body
                        else {}
                    )
                except (UnicodeDecodeError, ValueError):
                    self._send_json(400, {}, {"error": "Invalid JSON request body", "code": "INVALID_JSON"})
                    return

                if not isinstance(json_body, dict):
                    self._send_json(400, {}, {"error": "JSON request body must be an object", "code": "INVALID_JSON"})
                    return

                status, hdrs, body = app.handle_api_request(
                    method="POST",
                    path=parsed.path,
                    query=parse_qs(parsed.query),
                    headers={k: v for k, v in self.headers.items()},
                    body=json_body,
                    client_ip=self.client_address[0],
                )
                self._send_json(status, hdrs, body)
            except Exception as exc:
                self._send_json(500, {}, {"error": f"Internal server error: {type(exc).__name__}"})

    return Handler


def run_server(host: str = "127.0.0.1", port: int | None = None) -> None:
    bind_port = int(port or os.environ.get("PORT", "8453"))
    app = GuardedStockApplication()
    server = ThreadingHTTPServer((host, bind_port), create_http_handler(app))
    print(f"[GuardedStock Agent] Institutional B20 Terminal running on http://{host}:{bind_port}")
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        server.server_close()


if __name__ == "__main__":
    run_server()
