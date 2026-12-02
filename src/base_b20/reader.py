"""
Real-Time Base Mainnet B20 Tokenized Stock, Oracle Registry, Chainlink NAV & Aerodrome CLMM Reader.

Performs single-roundtrip batched JSON-RPC queries against `https://mainnet.base.org`
and cross-validates metadata with Coinbase's keyless Tokenized Stocks API.
"""

from __future__ import annotations

import json
import time
import urllib.error
import urllib.request
from dataclasses import asdict, dataclass
from pathlib import Path
from typing import Any, Sequence

from .constants import (
    AAVE_V3_BASE_POOL,
    AERODROME_SLIPSTREAM_CL_FACTORY,
    B20_DECIMALS,
    B20_EQUITY_CATALOG,
    B20_POLICY_REGISTRY,
    B20_TOKEN_FACTORY,
    B20_TOKEN_SUPPLY_MANAGER,
    BASE_CHAIN_ID,
    BASE_FALLBACK_RPC_URLS,
    BASE_MAINNET_RPC_URL,
    BASE_NATIVE_USDC,
    BASE_USDC_DECIMALS,
    CHAINLINK_NAV_DECIMALS,
    COINBASE_ONCHAIN_ORACLE_REGISTRY,
    COINBASE_TOKENIZED_STOCKS_API_URL,
    SEL_AAVE_USER_DATA,
    SEL_B20_MULTIPLIER,
    SEL_CL_GET_POOL,
    SEL_DECIMALS,
    SEL_FACTORY,
    SEL_FEE,
    SEL_GET_ORACLE_PARAMS,
    SEL_LATEST_ROUND_DATA,
    SEL_LIQUIDITY,
    SEL_NAME,
    SEL_SLOT0,
    SEL_SYMBOL,
    SEL_TICK_SPACING,
    SEL_TOKEN0,
    SEL_TOKEN1,
    SEL_TOTAL_SUPPLY,
    WAD_PRECISION,
    B20AssetConfig,
)
from .crypto_abi import (
    abi_decode_address,
    abi_decode_int256,
    abi_decode_string,
    abi_decode_uint256,
    abi_encode_address,
    abi_encode_int256,
    abi_encode_uint256,
    function_selector,
    keccak256_hex,
    to_checksum_address,
)

MULTICALL3_ADDRESS = "0xcA11bde05977b3631167028862bE2a173976CA11"
SEL_MULTICALL3_AGGREGATE = function_selector("aggregate((address,bytes)[])")  # 0x252dba42


def _encode_multicall_aggregate(calls: Sequence[tuple[str, str]]) -> str:
    """Encode `Multicall3.aggregate((address target, bytes callData)[])` -> `(uint256 blockNumber, bytes[] returnData)`."""
    n = len(calls)
    encoded_tuples: list[bytes] = []
    for target, data_hex in calls:
        raw_cd = bytes.fromhex(data_hex.removeprefix("0x"))
        pad = (32 - (len(raw_cd) % 32)) % 32
        tup = (
            abi_encode_address(target)
            + abi_encode_uint256(64)
            + abi_encode_uint256(len(raw_cd))
            + raw_cd
            + (b"\x00" * pad)
        )
        encoded_tuples.append(tup)

    elem_offsets: list[bytes] = []
    running = n * 32
    for tup in encoded_tuples:
        elem_offsets.append(abi_encode_uint256(running))
        running += len(tup)

    body = (
        bytes.fromhex(SEL_MULTICALL3_AGGREGATE[2:])
        + abi_encode_uint256(32)
        + abi_encode_uint256(n)
        + b"".join(elem_offsets)
        + b"".join(encoded_tuples)
    )
    return "0x" + body.hex()


def _decode_multicall_aggregate(ret_hex: str) -> tuple[int, list[str]]:
    """Decode `(uint256 blockNumber, bytes[] returnData)` returned by `Multicall3.aggregate`."""
    raw = bytes.fromhex(ret_hex.removeprefix("0x"))
    block_num = int.from_bytes(raw[0:32], "big")
    arr_offset = int.from_bytes(raw[32:64], "big")
    arr_len = int.from_bytes(raw[arr_offset : arr_offset + 32], "big")
    elems_base = arr_offset + 32
    out: list[str] = []
    for i in range(arr_len):
        rel_off = int.from_bytes(raw[elems_base + i * 32 : elems_base + (i + 1) * 32], "big")
        item_pos = elems_base + rel_off
        b_len = int.from_bytes(raw[item_pos : item_pos + 32], "big")
        b_val = raw[item_pos + 32 : item_pos + 32 + b_len]
        out.append("0x" + b_val.hex())
    return block_num, out


def compute_clmm_usdc_price(
    sqrt_price_x96: int,
    token0_address: str,
    token1_address: str,
    *,
    usdc_address: str = BASE_NATIVE_USDC,
    b20_decimals: int = B20_DECIMALS,
    usdc_decimals: int = BASE_USDC_DECIMALS,
) -> float:
    """
    Convert Concentrated Liquidity `sqrtPriceX96` (Uniswap v3 / Aerodrome Slipstream)
    into exact USDC per 1.0 B20 token unit.

    In CLMM math: (sqrtPriceX96 / 2^96)^2 = raw_token1 / raw_token0.
    """
    if sqrt_price_x96 <= 0:
        raise ValueError(f"sqrtPriceX96 must be positive, got {sqrt_price_x96}")

    raw_ratio_t1_over_t0 = (sqrt_price_x96 / float(1 << 96)) ** 2
    decimal_scale = 10 ** (b20_decimals - usdc_decimals)  # 10^(8-6) = 100

    t0_clean = token0_address.lower()
    t1_clean = token1_address.lower()
    usdc_clean = usdc_address.lower()

    if t0_clean == usdc_clean:
        return (1.0 / raw_ratio_t1_over_t0) * decimal_scale
    if t1_clean == usdc_clean:
        return raw_ratio_t1_over_t0 * decimal_scale
    raise ValueError(f"Neither token0 ({token0_address}) nor token1 ({token1_address}) is USDC ({usdc_address})")


def compute_nav_spread_bps(dex_price_usd: float, chainlink_nav_usd: float) -> float:
    """
    Compute signed basis-point deviation of live 24/7 DEX price vs Chainlink Total-Return NAV:
    spread_bps = ((dex_price - nav_price) / nav_price) * 10,000.
    Negative = onchain discount alpha; Positive = onchain premium.
    """
    if chainlink_nav_usd <= 0:
        raise ValueError(f"chainlink_nav_usd must be positive, got {chainlink_nav_usd}")
    return ((dex_price_usd - chainlink_nav_usd) / chainlink_nav_usd) * 10_000.0


def classify_spread_regime(
    spread_bps: float,
    *,
    oracle_paused: bool,
    staleness_sec: int,
    max_nav_premium_bps: float = 120.0,
    discount_capture_threshold_bps: float = -15.0,
) -> str:
    if oracle_paused:
        return "ORACLE_PAUSED_CORPORATE_ACTION"
    if spread_bps > max_nav_premium_bps:
        return "HIGH_PREMIUM_GUARD_BLOCK"
    if spread_bps <= discount_capture_threshold_bps:
        return "DISCOUNT_ALPHA_CAPTURE"
    if staleness_sec > 86_400:
        return "WEEKEND_OR_OFFHOURS_HOLD_NAV"
    return "FAIR_VALUE_GUARDED_BAND"


@dataclass(frozen=True)
class B20LiveMarketRecord:
    symbol: str
    underlying_ticker: str
    company_name: str
    token_address: str
    onchain_name: str
    onchain_symbol: str
    decimals: int
    raw_total_supply: int
    total_supply_tokens: float
    share_equivalent_supply: float
    token_multiplier_wad: int
    registry_multiplier_wad: int
    multiplier: float
    multiplier_synced: bool
    oracle_paused: bool
    chainlink_feed_address: str
    chainlink_round_id: int
    chainlink_nav_e8: int
    chainlink_total_return_nav_usd: float
    implied_raw_share_price_usd: float
    chainlink_updated_at: int
    oracle_staleness_sec: int
    aerodrome_pool_address: str
    aerodrome_sqrt_price_x96: str
    aerodrome_active_liquidity: str
    aerodrome_dex_price_usd: float
    nav_spread_bps: float
    nav_spread_pct: float
    tvl_market_cap_usd: float
    regime_signal: str
    isin: str
    adgm_isin: str
    first_mint_date: str | None
    prospectus_url: str
    aerodrome_tick_spacing: int = 10
    aerodrome_pool_fee_ppm: int = 500
    aerodrome_cl_factory_verified: bool = True
    secondary_pool_address: str = ""
    secondary_pool_factory: str = ""
    secondary_pool_dex_price_usd: float = 0.0
    secondary_pool_liquidity: str = "0"
    secondary_pool_tick_spacing: int = 0
    secondary_pool_fee_ppm: int = 0


@dataclass(frozen=True)
class AaveAccountSnapshot:
    account: str
    pool_address: str
    total_collateral_usd: float
    total_debt_usd: float
    available_borrows_usd: float
    liquidation_threshold_bps: int
    ltv_bps: int
    health_factor_wad: str
    health_factor: float | None
    rescue_required: bool


@dataclass(frozen=True)
class MainnetB20Snapshot:
    chain_id: int
    rpc_endpoint: str
    block_number: int
    block_hash: str
    block_timestamp: int
    fetched_at_utc: int
    onchain_oracle_registry: str
    registry_bytecode_bytes: int
    policy_registry: str
    token_supply_manager: str
    token_factory: str
    usdc_address: str
    aave_v3_pool: str
    snapshot_integrity_keccak256: str
    stocks: list[B20LiveMarketRecord]

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


class BaseB20MainnetReader:
    """Direct, zero-mock Base Mainnet JSON-RPC & Coinbase Tokenized Stocks API reader."""

    def __init__(
        self,
        rpc_url: str = BASE_MAINNET_RPC_URL,
        *,
        fallback_rpc_urls: Sequence[str] = BASE_FALLBACK_RPC_URLS,
        timeout_sec: float = 15.0,
    ) -> None:
        self.rpc_url = rpc_url
        urls = [rpc_url] + [u for u in fallback_rpc_urls if u != rpc_url]
        self.rpc_candidates = tuple(urls)
        self.timeout_sec = timeout_sec

    def rpc_batch(self, calls: Sequence[tuple[str, list[Any]]], *, max_chunk: int = 16) -> list[Any]:
        """
        Execute JSON-RPC batch calls while respecting `mainnet.base.org`'s 25 req/sec rate limit
        and automatically failing over across candidate RPCs if `-32007` rate-limiting occurs.
        """
        if len(calls) > max_chunk:
            combined: list[Any] = []
            for start in range(0, len(calls), max_chunk):
                if start > 0:
                    time.sleep(1.05)
                combined.extend(self.rpc_batch(calls[start : start + max_chunk], max_chunk=max_chunk))
            return combined

        batch_req = [
            {"jsonrpc": "2.0", "id": idx + 1, "method": method, "params": params}
            for idx, (method, params) in enumerate(calls)
        ]

        last_err: Exception | None = None
        for endpoint in self.rpc_candidates:
            for _attempt in range(2):
                try:
                    req = urllib.request.Request(
                        endpoint,
                        data=json.dumps(batch_req).encode("utf-8"),
                        headers={
                            "Content-Type": "application/json",
                            "Accept": "application/json",
                            "User-Agent": "GuardedStockAgent/1.0 (Base-StocksMaxxing; NonCustodial)",
                        },
                        method="POST",
                    )
                    with urllib.request.urlopen(req, timeout=self.timeout_sec) as resp:
                        raw_resp = json.loads(resp.read().decode("utf-8"))
                    if not isinstance(raw_resp, list):
                        raise RuntimeError(f"Unexpected non-list JSON-RPC response: {raw_resp}")
                    by_id: dict[int, dict[str, Any]] = {int(item["id"]): item for item in raw_resp}
                    results: list[Any] = []
                    rate_limited = False
                    for idx in range(len(calls)):
                        item = by_id.get(idx + 1)
                        if item is None:
                            raise RuntimeError(f"Missing batch item id={idx + 1}")
                        if "error" in item and item["error"]:
                            err_obj = item["error"]
                            if isinstance(err_obj, dict) and err_obj.get("code") == -32007:
                                rate_limited = True
                                break
                            raise RuntimeError(f"RPC error on call #{idx + 1} ({calls[idx][0]}): {err_obj}")
                        results.append(item.get("result"))
                    if rate_limited:
                        last_err = RuntimeError(f"Rate limit (-32007) on {endpoint}")
                        time.sleep(1.1)
                        continue
                    self.rpc_url = endpoint
                    return results
                except Exception as exc:
                    last_err = exc
                    time.sleep(0.4)
        raise RuntimeError(f"Base Mainnet RPC batch failed across {self.rpc_candidates}: {last_err}")

    def fetch_coinbase_api_catalog(self) -> dict[str, dict[str, Any]]:
        """Fetch public keyless reference records from `https://api.coinbase.com/v1/tokenized-stocks`."""
        try:
            req = urllib.request.Request(
                f"{COINBASE_TOKENIZED_STOCKS_API_URL}?limit=100",
                headers={"Accept": "application/json", "User-Agent": "GuardedStockAgent/1.0"},
            )
            with urllib.request.urlopen(req, timeout=10.0) as resp:
                data = json.loads(resp.read().decode("utf-8"))
            tokens = data.get("tokens") or []
            return {str(t.get("contract_address", "")).lower(): t for t in tokens}
        except (urllib.error.URLError, TimeoutError, ValueError):
            return {}

    def fetch_aerodrome_pool_params(self, symbol: str) -> tuple[int, int, str]:
        """
        Query Base Mainnet live pool `tickSpacing()`, `fee()`, and cross-check
        `Aerodrome CLFactory.getPool(USDC, b20Token, tickSpacing)`.
        """
        if symbol not in B20_EQUITY_CATALOG:
            raise ValueError(f"Unsupported B20 symbol: {symbol}")
        cfg = B20_EQUITY_CATALOG[symbol]
        calls = [
            (cfg.aerodrome_cl_pool, SEL_TICK_SPACING),
            (cfg.aerodrome_cl_pool, SEL_FEE),
        ]
        mc_data = _encode_multicall_aggregate(calls)
        res = self.rpc_batch(
            [("eth_call", [{"to": MULTICALL3_ADDRESS, "data": mc_data}, "latest"])]
        )[0]
        _, outputs = _decode_multicall_aggregate(str(res))
        tick_spacing = abi_decode_int256(outputs[0], 0)
        fee_ppm = abi_decode_int256(outputs[1], 0)

        get_pool_cd = (
            SEL_CL_GET_POOL
            + abi_encode_address(BASE_NATIVE_USDC).hex()
            + abi_encode_address(cfg.token_address).hex()
            + abi_encode_int256(tick_spacing).hex()
        )
        res2 = self.rpc_batch(
            [("eth_call", [{"to": AERODROME_SLIPSTREAM_CL_FACTORY, "data": get_pool_cd}, "latest"])]
        )[0]
        resolved_pool = abi_decode_address(str(res2), 0)
        return tick_spacing, fee_ppm, resolved_pool

    def fetch_live_snapshot(
        self,
        symbols: Sequence[str] | None = None,
        *,
        max_nav_premium_bps: float = 120.0,
    ) -> MainnetB20Snapshot:
        """
        Execute a deterministic Base Mainnet read across:
        - Latest block header (`eth_getBlockByNumber`)
        - Coinbase Onchain Oracle Registry (`0x3f3E8cf41cdd3b1D118c16471aB0113DfDDd5CaD`)
        - Each B20 native asset precompile (`name`, `symbol`, `decimals`, `totalSupply`, `multiplier`)
        - Chainlink Total-Return V3 Feeds (`latestRoundData`)
        - Aerodrome Slipstream CLMM USDC Pools (`token0`, `token1`, `slot0`, `liquidity`, `tickSpacing`, `fee`)
        - Aerodrome CLFactory verification (`getPool(USDC, token, 10)`) & secondary onchain pool telemetry
        """
        target_symbols = list(symbols) if symbols else list(B20_EQUITY_CATALOG.keys())
        configs: list[B20AssetConfig] = [B20_EQUITY_CATALOG[s] for s in target_symbols]

        mc_calls: list[tuple[str, str]] = []
        for cfg in configs:
            tok = cfg.token_address
            tok_arg_hex = abi_encode_address(tok).hex()
            pool = cfg.aerodrome_cl_pool
            sec_pool = cfg.secondary_pool
            feed = cfg.chainlink_nav_feed
            get_pool_cd = (
                SEL_CL_GET_POOL
                + abi_encode_address(BASE_NATIVE_USDC).hex()
                + tok_arg_hex
                + abi_encode_int256(cfg.aerodrome_tick_spacing).hex()
            )

            mc_calls.extend(
                [
                    (tok, SEL_NAME),
                    (tok, SEL_SYMBOL),
                    (tok, SEL_DECIMALS),
                    (tok, SEL_TOTAL_SUPPLY),
                    (tok, SEL_B20_MULTIPLIER),
                    (COINBASE_ONCHAIN_ORACLE_REGISTRY, SEL_GET_ORACLE_PARAMS + tok_arg_hex),
                    (feed, SEL_LATEST_ROUND_DATA),
                    (pool, SEL_TOKEN0),
                    (pool, SEL_TOKEN1),
                    (pool, SEL_SLOT0),
                    (pool, SEL_LIQUIDITY),
                    (pool, SEL_TICK_SPACING),
                    (pool, SEL_FEE),
                    (AERODROME_SLIPSTREAM_CL_FACTORY, get_pool_cd),
                    (sec_pool, SEL_FACTORY),
                    (sec_pool, SEL_TOKEN0),
                    (sec_pool, SEL_TOKEN1),
                    (sec_pool, SEL_SLOT0),
                    (sec_pool, SEL_LIQUIDITY),
                    (sec_pool, SEL_TICK_SPACING),
                    (sec_pool, SEL_FEE),
                ]
            )

        mc_calldata = _encode_multicall_aggregate(mc_calls)
        header_and_mc = self.rpc_batch(
            [
                ("eth_getBlockByNumber", ["latest", False]),
                ("eth_getCode", [COINBASE_ONCHAIN_ORACLE_REGISTRY, "latest"]),
                ("eth_call", [{"to": MULTICALL3_ADDRESS, "data": mc_calldata}, "latest"]),
            ]
        )
        block_obj = header_and_mc[0]
        reg_code_hex = str(header_and_mc[1] or "0x")
        mc_block_num, raw_outputs = _decode_multicall_aggregate(str(header_and_mc[2]))
        block_number = mc_block_num or int(block_obj["number"], 16)
        block_hash = str(block_obj["hash"])
        block_timestamp = int(block_obj["timestamp"], 16)
        reg_code_len = max(0, (len(reg_code_hex) - 2) // 2)
        api_map = self.fetch_coinbase_api_catalog()
        now_utc = int(time.time())

        records: list[B20LiveMarketRecord] = []
        stride = 21
        for idx, cfg in enumerate(configs):
            chunk = raw_outputs[idx * stride : (idx + 1) * stride]
            onchain_name = abi_decode_string(chunk[0])
            onchain_symbol = abi_decode_string(chunk[1])
            decimals = abi_decode_uint256(chunk[2])
            raw_supply = abi_decode_uint256(chunk[3])
            tok_mult_wad = abi_decode_uint256(chunk[4])

            reg_mult_wad = abi_decode_uint256(chunk[5], 0)
            oracle_paused = abi_decode_uint256(chunk[5], 1) != 0

            round_id = abi_decode_uint256(chunk[6], 0)
            nav_answer_e8 = abi_decode_int256(chunk[6], 1)
            cl_updated_at = abi_decode_uint256(chunk[6], 3)

            pool_t0 = abi_decode_address(chunk[7], 0)
            pool_t1 = abi_decode_address(chunk[8], 0)
            sqrt_price_x96 = abi_decode_uint256(chunk[9], 0)
            active_liquidity = abi_decode_uint256(chunk[10], 0)
            aero_tick_spacing = abi_decode_int256(chunk[11], 0)
            aero_fee_ppm = abi_decode_int256(chunk[12], 0)
            factory_pool = abi_decode_address(chunk[13], 0)

            sec_factory = abi_decode_address(chunk[14], 0)
            sec_t0 = abi_decode_address(chunk[15], 0)
            sec_t1 = abi_decode_address(chunk[16], 0)
            sec_sqrt_x96 = abi_decode_uint256(chunk[17], 0)
            sec_liq = abi_decode_uint256(chunk[18], 0)
            sec_tick_spacing = abi_decode_int256(chunk[19], 0)
            sec_fee_ppm = abi_decode_int256(chunk[20], 0)

            multiplier_float = tok_mult_wad / float(WAD_PRECISION)
            supply_tokens = raw_supply / float(10**decimals)
            share_equiv_supply = supply_tokens * multiplier_float

            nav_usd = nav_answer_e8 / float(10**CHAINLINK_NAV_DECIMALS)
            implied_share_usd = nav_usd / multiplier_float if multiplier_float > 0 else nav_usd
            dex_price_usd = compute_clmm_usdc_price(
                sqrt_price_x96,
                pool_t0,
                pool_t1,
                b20_decimals=decimals,
            )
            sec_dex_price_usd = compute_clmm_usdc_price(
                sec_sqrt_x96,
                sec_t0,
                sec_t1,
                b20_decimals=decimals,
            )
            spread_bps = compute_nav_spread_bps(dex_price_usd, nav_usd)
            staleness_sec = max(0, block_timestamp - cl_updated_at)

            api_entry = api_map.get(cfg.token_address.lower(), {})
            isin = str(api_entry.get("isin") or cfg.isin)
            adgm_isin = str(api_entry.get("adgm_isin") or cfg.adgm_isin)
            first_mint = api_entry.get("first_mint_date")

            regime = classify_spread_regime(
                spread_bps,
                oracle_paused=oracle_paused,
                staleness_sec=staleness_sec,
                max_nav_premium_bps=max_nav_premium_bps,
            )

            records.append(
                B20LiveMarketRecord(
                    symbol=cfg.symbol,
                    underlying_ticker=cfg.underlying_ticker,
                    company_name=onchain_name or cfg.company_name,
                    token_address=to_checksum_address(cfg.token_address),
                    onchain_name=onchain_name,
                    onchain_symbol=onchain_symbol,
                    decimals=decimals,
                    raw_total_supply=raw_supply,
                    total_supply_tokens=round(supply_tokens, 8),
                    share_equivalent_supply=round(share_equiv_supply, 8),
                    token_multiplier_wad=tok_mult_wad,
                    registry_multiplier_wad=reg_mult_wad,
                    multiplier=round(multiplier_float, 12),
                    multiplier_synced=(tok_mult_wad == reg_mult_wad),
                    oracle_paused=oracle_paused,
                    chainlink_feed_address=to_checksum_address(cfg.chainlink_nav_feed),
                    chainlink_round_id=round_id,
                    chainlink_nav_e8=nav_answer_e8,
                    chainlink_total_return_nav_usd=round(nav_usd, 6),
                    implied_raw_share_price_usd=round(implied_share_usd, 6),
                    chainlink_updated_at=cl_updated_at,
                    oracle_staleness_sec=staleness_sec,
                    aerodrome_pool_address=to_checksum_address(cfg.aerodrome_cl_pool),
                    aerodrome_sqrt_price_x96=hex(sqrt_price_x96),
                    aerodrome_active_liquidity=str(active_liquidity),
                    aerodrome_dex_price_usd=round(dex_price_usd, 6),
                    nav_spread_bps=round(spread_bps, 2),
                    nav_spread_pct=round(spread_bps / 100.0, 4),
                    tvl_market_cap_usd=round(supply_tokens * dex_price_usd, 2),
                    regime_signal=regime,
                    isin=isin,
                    adgm_isin=adgm_isin,
                    first_mint_date=first_mint,
                    prospectus_url=f"{COINBASE_TOKENIZED_STOCKS_API_URL}/prospectus/{cfg.symbol}.pdf",
                    aerodrome_tick_spacing=aero_tick_spacing,
                    aerodrome_pool_fee_ppm=aero_fee_ppm,
                    aerodrome_cl_factory_verified=(factory_pool.lower() == cfg.aerodrome_cl_pool.lower()),
                    secondary_pool_address=to_checksum_address(cfg.secondary_pool),
                    secondary_pool_factory=sec_factory,
                    secondary_pool_dex_price_usd=round(sec_dex_price_usd, 6),
                    secondary_pool_liquidity=str(sec_liq),
                    secondary_pool_tick_spacing=sec_tick_spacing,
                    secondary_pool_fee_ppm=sec_fee_ppm,
                )
            )

        integrity_payload = json.dumps(
            {
                "chain_id": BASE_CHAIN_ID,
                "block_number": block_number,
                "block_hash": block_hash,
                "stocks": [asdict(r) for r in records],
            },
            sort_keys=True,
        )
        integrity_hash = keccak256_hex(integrity_payload)

        return MainnetB20Snapshot(
            chain_id=BASE_CHAIN_ID,
            rpc_endpoint=self.rpc_url,
            block_number=block_number,
            block_hash=block_hash,
            block_timestamp=block_timestamp,
            fetched_at_utc=now_utc,
            onchain_oracle_registry=to_checksum_address(COINBASE_ONCHAIN_ORACLE_REGISTRY),
            registry_bytecode_bytes=reg_code_len,
            policy_registry=to_checksum_address(B20_POLICY_REGISTRY),
            token_supply_manager=to_checksum_address(B20_TOKEN_SUPPLY_MANAGER),
            token_factory=to_checksum_address(B20_TOKEN_FACTORY),
            usdc_address=to_checksum_address(BASE_NATIVE_USDC),
            aave_v3_pool=to_checksum_address(AAVE_V3_BASE_POOL),
            snapshot_integrity_keccak256=integrity_hash,
            stocks=records,
        )

    def fetch_aave_account_data(
        self,
        account_address: str,
        *,
        min_health_factor: float = 1.65,
    ) -> AaveAccountSnapshot:
        """Read live Aave V3 Base Pool `getUserAccountData(address)` on-chain."""
        addr_hex = abi_encode_address(account_address).hex()
        res = self.rpc_batch(
            [
                (
                    "eth_call",
                    [
                        {"to": AAVE_V3_BASE_POOL, "data": SEL_AAVE_USER_DATA + addr_hex},
                        "latest",
                    ],
                )
            ]
        )[0]
        collateral_base = abi_decode_uint256(res, 0)  # 8 decimals USD on Aave V3 Base
        debt_base = abi_decode_uint256(res, 1)
        avail_base = abi_decode_uint256(res, 2)
        liq_threshold = abi_decode_uint256(res, 3)
        ltv = abi_decode_uint256(res, 4)
        hf_wad = abi_decode_uint256(res, 5)

        if debt_base == 0 or hf_wad > 10**30:
            hf_float: float | None = None
            rescue_needed = False
        else:
            hf_float = round(hf_wad / float(WAD_PRECISION), 6)
            rescue_needed = hf_float < min_health_factor

        return AaveAccountSnapshot(
            account=to_checksum_address(account_address),
            pool_address=to_checksum_address(AAVE_V3_BASE_POOL),
            total_collateral_usd=round(collateral_base / 1e8, 4),
            total_debt_usd=round(debt_base / 1e8, 4),
            available_borrows_usd=round(avail_base / 1e8, 4),
            liquidation_threshold_bps=liq_threshold,
            ltv_bps=ltv,
            health_factor_wad=str(hf_wad),
            health_factor=hf_float,
            rescue_required=rescue_needed,
        )

    def save_mainnet_snapshot(self, output_path: str | Path) -> MainnetB20Snapshot:
        snapshot = self.fetch_live_snapshot()
        out = Path(output_path)
        out.parent.mkdir(parents=True, exist_ok=True)
        out.write_text(json.dumps(snapshot.to_dict(), indent=2, ensure_ascii=False) + "\n", encoding="utf-8")
        return snapshot
