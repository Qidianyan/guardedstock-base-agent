# GuardedStock Agent (`code/`) — Base Native B20 Equities Guardrail & Execution Terminal

Non-custodial autonomous AI guardrail and execution engine for **Coinbase B20 Tokenized Equities** on **Base Mainnet (`chainId = 8453`)**, built for **Base Stocks Maxxing Season (`Agentic Stock Finance` Track · `Bankr` + `Aerodrome Slipstream CL`)**.

## Core Capabilities

1. **Zero-Mock Base Mainnet B20 Telemetry (`src/base_b20/`)**
   - Atomic single-block `Multicall3` (`0xcA11bde05977b3631167028862bE2a173976CA11`) batch reads against `https://mainnet.base.org`:
     - Coinbase Onchain Oracle Registry: `0x3f3E8cf41cdd3b1D118c16471aB0113DfDDd5CaD`
     - 7 Live `B20` Equity Precompiles: `NVDAc`, `AAPLc`, `GOOGLc`, `MSFTc`, `AMZNc`, `METAc`, `MSTRc`
     - Dynamic corporate-action WAD `multiplier()`, Chainlink V3 Total-Return NAV feeds (`latestRoundData()`), Aerodrome Slipstream CLMM pools (`slot0()`, `liquidity()`), and Aave V3 Base Pool (`0xA238Dd80C259a72e81d7e4664a9801593F98d1c5`).
2. **RFC 7725 `HTTP 451` US & OFAC Regulatory Geofence (`src/compliance/geofence.py`)**
   - Hard-blocks execution endpoints (`/api/v1/execute/*`, `/api/v1/swap`, `/api/v1/bankr/*`, `/api/v1/aerodrome/*`, `/api/v1/aave/rescue`) for US (`US`, `PR`, `VI`, `GU`, `AS`, `MP`, `UM`) and sanctioned jurisdictions with `HTTP 451 Unavailable For Legal Reasons`, anti-spoofing multi-header precedence, CIDR fallback, and non-investment-advice disclosure, while preserving `US_READ_ONLY_AUDIT_LOCKED` telemetry for judges.
3. **Solidity + Python Bit-Exact EIP-712 Mandate Guardrail (`contracts/StockGuardMandate.sol` & `src/execution/mandate_guard.py`)**
   - Enforces 12 invariants before any order touches a router: EIP-712 owner & agent signatures (with EIP-2 low-`s` malleability rejection), expiry, revocation, nonce replay protection, single/daily USDC caps, max DEX slippage, corporate-action oracle pause, WAD multiplier sync, Chainlink NAV premium ceiling (`maxNavPremiumBps`), and Aave V3 Health Factor floor (`minHealthFactorWad`) plus automatic USDC debt rescue (`executeAaveRescueRepay`).
4. **Byte-Exact `ERC-8021` Builder Code Attribution (`src/execution/erc8021.py`)**
   - Implements Schema 0 and Schema 1 (`ox/erc8021` bit-for-bit parity), appending `0x...80218021802180218021802180218021` to every swap, Aave rescue, and x402 settlement calldata.
5. **`Bankr` × `Aerodrome Slipstream CL` Routing, Security Hardening & `x402` Micropayments (`src/execution/router_bankr_o1.py`, `src/execution/mandate_guard.py`, `src/execution/x402_signal.py`)**
   - Dynamically resolves live `Aerodrome Slipstream` pool parameters (`tickSpacing=10`, live `fee()`, `CLFactory.getPool`), supports both buy (`USDC 6 dec -> B20 8 dec`) and sell (`isBuy=false`, `B20 8 dec -> USDC 6 dec`, exempt from daily buy spend caps), builds schema-exact `Bankr` `SubmitRequest` (`POST /wallet/submit`) & `AgentPromptRequest` (`POST /agent/prompt`) envelopes reading `BANKR_API_KEY` from env vars, and serves `HTTP 402` (`$0.01 USDC` EIP-3009) machine-payable alpha.
   - `StockGuardMandate.sol` (`14,047 B` deployed bytecode) enforces onchain `trustedNavFeeds`, post-fill `b20Delta/usdcDelta` execution price verification, residual `approve(0)` cleanup, `intentNonce` Aave rescue replay protection (`0x9366f9cb`), and passes `@ethereumjs/vm` Cancun EVM bytecode tests plus `scripts/deploy.mjs` (`--network local-evm | base-sepolia | base-mainnet`).
6. **Editorial Institutional Web Terminal (`web/`) & US-Safe Static Judge Audit (`docs/judge_audit.html`)**
   - Warm Parchment (`#FAF7F2`) & Wall Street Charcoal (`#18181B`) dual-theme interface with Cast Amber (`#B45309`), Forest Green (`#15803D`), and Cinnabar Red (`#B91C1C`) — audited for zero blue/cyan/teal/purple hues and `390x844` / `1440x900` zero horizontal overflow.
   - Zero-dependency static US-safe read-only verifier at [`docs/judge_audit.html`](docs/judge_audit.html) (also served at `GET /judge-audit`): embeds the Dec 1, 2026 Base Mainnet Block `#64,805,327` B20 spread chart (`$36,128,542.88` tracked cap, `MSTRc -9.18 bps` tightest discount), interactive `Bankr` / `Aerodrome CL` (`tickSpacing=10`) / `StockGuardMandate.sol` Buy & Sell calldata + `ERC-8021` Schema 0/1 decoder, and an RFC 7725 `HTTP 451` anti-spoofing compliance simulator.

## Live Demo & Verification Links

- **Live YouTube Walkthrough (1080p30 Narrated)**: `https://youtu.be/KNBCxEMOw6Y`
- **Public Repository**: `https://github.com/Qidianyan/guardedstock-base-agent`
- **Offline / Browser Judge Audit & ERC-8021 Verifier**: open `docs/judge_audit.html` directly or run `python3 -m src.server` and visit `http://127.0.0.1:8453/judge-audit`

## Quick Start

```bash
# 1. Compile StockGuardMandate.sol (Cancun EVM, solc)
npm run build:contracts

# 2. Capture fresh live Base Mainnet B20 snapshot via https://mainnet.base.org
python3 scripts/capture_mainnet_snapshot.py

# 3. Run full Node + Python test & UI/anti-fraud audit suites
npm test && python3 -m pytest tests -v

# 4. Launch Institutional Terminal on http://127.0.0.1:8453
python3 -m src.server
```
