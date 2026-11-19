#!/usr/bin/env python3
"""Capture a live, cryptographically hashed Base Mainnet B20 snapshot to `code/data/base_mainnet_b20_snapshot.json`."""

from __future__ import annotations

import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from src.base_b20.reader import BaseB20MainnetReader


def main() -> None:
    out_file = ROOT / "data" / "base_mainnet_b20_snapshot.json"
    reader = BaseB20MainnetReader()
    snapshot = reader.save_mainnet_snapshot(out_file)
    print(
        f"[Base Mainnet] Captured block #{snapshot.block_number} ({snapshot.block_hash[:14]}...) "
        f"| {len(snapshot.stocks)} B20 equities | integrity={snapshot.snapshot_integrity_keccak256[:18]}..."
    )
    for st in snapshot.stocks:
        print(
            f"  - {st.symbol:6s} | addr={st.token_address} | supply={st.total_supply_tokens:10.2f} "
            f"| mult={st.multiplier:.6f}x | NAV=${st.chainlink_total_return_nav_usd:7.2f} "
            f"| AeroDEX=${st.aerodrome_dex_price_usd:7.2f} | spread={st.nav_spread_bps:+6.2f} bps | {st.regime_signal}"
        )


if __name__ == "__main__":
    main()
