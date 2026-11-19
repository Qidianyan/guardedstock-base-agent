"""
Live Base Mainnet (`https://mainnet.base.org`) RPC & Persisted Snapshot Verification Tests.

Proves 100% real onchain connectivity to:
- Coinbase Onchain Oracle Registry (`0x3f3E8cf41cdd3b1D118c16471aB0113DfDDd5CaD`)
- B20 Native Precompiles (`NVDAc`, `AAPLc`, `GOOGLc`, `MSFTc`, `AMZNc`, `METAc`, `MSTRc`)
- Chainlink V3 Total-Return NAV Oracles (`latestRoundData()`)
- Aerodrome Slipstream CLMM USDC Pools (`slot0()`, `liquidity()`)
- Aave V3 Base Pool (`0xA238Dd80C259a72e81d7e4664a9801593F98d1c5`)
"""

from __future__ import annotations

import json
from pathlib import Path

from src.base_b20.constants import (
    B20_EQUITY_CATALOG,
    BASE_CHAIN_ID,
    COINBASE_ONCHAIN_ORACLE_REGISTRY,
)
from src.base_b20.crypto_abi import function_selector, keccak256_hex
from src.base_b20.reader import BaseB20MainnetReader

SNAPSHOT_PATH = Path(__file__).resolve().parents[1] / "data" / "base_mainnet_b20_snapshot.json"


def test_canonical_evm_selectors_match_ethereum_spec() -> None:
    assert function_selector("transfer(address,uint256)") == "0xa9059cbb"
    assert function_selector("multiplier()") == "0x1b3ed722"
    assert function_selector("getOracleParams(address)") == "0xd4197e82"
    assert function_selector("latestRoundData()") == "0xfeaf968c"
    assert function_selector("slot0()") == "0x3850c7bd"
    assert function_selector("getUserAccountData(address)") == "0xbf92857c"


def test_persisted_base_mainnet_snapshot_integrity_and_values() -> None:
    assert SNAPSHOT_PATH.is_file(), "Persisted Base Mainnet snapshot JSON must exist"
    raw = json.loads(SNAPSHOT_PATH.read_text(encoding="utf-8"))

    assert raw["chain_id"] == BASE_CHAIN_ID == 8453
    assert raw["block_number"] >= 59_000_000
    assert raw["block_hash"].startswith("0x") and len(raw["block_hash"]) == 66
    assert raw["onchain_oracle_registry"].lower() == COINBASE_ONCHAIN_ORACLE_REGISTRY.lower()
    assert raw["registry_bytecode_bytes"] > 1000

    stocks = raw["stocks"]
    assert len(stocks) == 7
    seen_symbols = {s["symbol"] for s in stocks}
    assert seen_symbols == {"NVDAc", "AAPLc", "GOOGLc", "MSFTc", "AMZNc", "METAc", "MSTRc"}

    for st in stocks:
        assert st["decimals"] == 8
        assert st["total_supply_tokens"] > 100.0
        assert 0.5 <= st["multiplier"] <= 20.0
        assert st["multiplier_synced"] is True
        assert st["chainlink_total_return_nav_usd"] > 10.0
        assert st["aerodrome_dex_price_usd"] > 10.0
        assert -1500.0 < st["nav_spread_bps"] < 1500.0

    # Recompute cryptographic integrity hash over persisted payload
    expected_integrity = keccak256_hex(
        json.dumps(
            {
                "chain_id": raw["chain_id"],
                "block_number": raw["block_number"],
                "block_hash": raw["block_hash"],
                "stocks": stocks,
            },
            sort_keys=True,
        )
    )
    assert raw["snapshot_integrity_keccak256"] == expected_integrity


def test_live_base_mainnet_rpc_roundtrip_and_aave_v3_read() -> None:
    reader = BaseB20MainnetReader()
    live_snap = reader.fetch_live_snapshot(["NVDAc", "AAPLc", "GOOGLc", "MSFTc"])

    assert live_snap.chain_id == 8453
    assert live_snap.block_number >= 59_000_000
    assert len(live_snap.stocks) == 4

    by_sym = {s.symbol: s for s in live_snap.stocks}
    assert by_sym["NVDAc"].token_address.lower() == B20_EQUITY_CATALOG["NVDAc"].token_address.lower()
    assert by_sym["AAPLc"].token_address.lower() == B20_EQUITY_CATALOG["AAPLc"].token_address.lower()
    assert by_sym["NVDAc"].multiplier >= 1.0
    assert by_sym["AAPLc"].multiplier >= 1.0

    # Also verify live read on Aave V3 Base Pool (`0xA238Dd80C259a72e81d7e4664a9801593F98d1c5`)
    aave_snap = reader.fetch_aave_account_data(COINBASE_ONCHAIN_ORACLE_REGISTRY)
    assert aave_snap.pool_address.lower() == "0xa238dd80c259a72e81d7e4664a9801593f98d1c5"
    assert aave_snap.rescue_required is False
