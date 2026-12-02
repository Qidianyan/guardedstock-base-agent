"""
x402 Machine-to-Machine Micropayment Gateway (`$0.01 USDC` on Base Mainnet).

Implements HTTP 402 Payment Required with EIP-3009 (`TransferWithAuthorization`)
verification for Base Native USDC (`0x833589fCD6eDb6E08f4c7C32D4f71b54bdA02913`)
and appends ERC-8021 Builder Code (`0x8021...`) to every settlement transaction calldata.
"""

from __future__ import annotations

import base64
import json
import os
import time
from dataclasses import dataclass
from typing import Any, Sequence

from ..base_b20.constants import BASE_CHAIN_ID, BASE_NATIVE_USDC
from ..base_b20.crypto_abi import (
    abi_encode_address,
    abi_encode_bytes32,
    abi_encode_uint256,
    abi_encode_words,
    ecrecover_address,
    function_selector,
    keccak256,
    keccak256_hex,
    private_key_to_address,
    sign_digest,
    to_checksum_address,
)
from ..base_b20.reader import B20LiveMarketRecord
from ..compliance.geofence import LEGAL_DISCLAIMER
from .erc8021 import DEFAULT_BUILDER_CODE, append_erc8021_suffix, encode_erc8021_data_suffix

X402_VERSION = 1
X402_PRICE_USDC_RAW = 10_000  # $0.01 USDC (6 decimals)
LOCAL_SANDBOX_TREASURY_ADDRESS = private_key_to_address(
    keccak256(b"GuardedStockAgent:EphemeralSandboxTreasury:v1")
)
DEFAULT_TREASURY_ADDRESS = os.environ.get("X402_TREASURY_ADDRESS", LOCAL_SANDBOX_TREASURY_ADDRESS)

EIP712_DOMAIN_TYPEHASH = keccak256(
    "EIP712Domain(string name,string version,uint256 chainId,address verifyingContract)"
)
USDC_NAME_HASH = keccak256("USD Coin")
USDC_VERSION_HASH = keccak256("2")
TRANSFER_WITH_AUTH_TYPEHASH = keccak256(
    "TransferWithAuthorization(address from,address to,uint256 value,uint256 validAfter,uint256 validBefore,bytes32 nonce)"
)
SEL_TRANSFER_WITH_AUTH = function_selector(
    "transferWithAuthorization(address,address,uint256,uint256,uint256,bytes32,uint8,bytes32,bytes32)"
)


@dataclass(frozen=True)
class X402PaymentChallenge:
    x402_version: int
    http_status: int
    scheme: str
    network: str
    chain_id: int
    asset: str
    pay_to: str
    max_amount_required: str
    resource: str
    description: str
    erc8021_builder_code: str
    erc8021_data_suffix: str

    def to_response_dict(self) -> dict[str, Any]:
        return {
            "x402Version": self.x402_version,
            "error": "Payment Required ($0.01 USDC via x402 on Base Mainnet)",
            "accepts": [
                {
                    "scheme": self.scheme,
                    "network": self.network,
                    "chainId": self.chain_id,
                    "maxAmountRequired": self.max_amount_required,
                    "resource": self.resource,
                    "description": self.description,
                    "mimeType": "application/json",
                    "payTo": self.pay_to,
                    "asset": self.asset,
                    "extra": {
                        "name": "USD Coin",
                        "version": "2",
                        "erc8021BuilderCode": self.erc8021_builder_code,
                        "erc8021DataSuffix": self.erc8021_data_suffix,
                    },
                }
            ],
            "legalDisclaimer": LEGAL_DISCLAIMER,
        }


def compute_eip3009_digest(
    *,
    from_addr: str,
    to_addr: str,
    value: int,
    valid_after: int,
    valid_before: int,
    nonce_bytes32: str,
    chain_id: int = BASE_CHAIN_ID,
    usdc_address: str = BASE_NATIVE_USDC,
) -> bytes:
    domain_sep = keccak256(
        abi_encode_words(
            [
                EIP712_DOMAIN_TYPEHASH,
                USDC_NAME_HASH,
                USDC_VERSION_HASH,
                abi_encode_uint256(chain_id),
                abi_encode_address(usdc_address),
            ]
        )
    )
    struct_hash = keccak256(
        abi_encode_words(
            [
                TRANSFER_WITH_AUTH_TYPEHASH,
                abi_encode_address(from_addr),
                abi_encode_address(to_addr),
                abi_encode_uint256(value),
                abi_encode_uint256(valid_after),
                abi_encode_uint256(valid_before),
                abi_encode_bytes32(nonce_bytes32),
            ]
        )
    )
    return keccak256(b"\x19\x01" + domain_sep + struct_hash)


def create_signed_x402_payment_header(
    *,
    payer_private_key: bytes | str,
    payer_address: str,
    pay_to: str = DEFAULT_TREASURY_ADDRESS,
    value: int = X402_PRICE_USDC_RAW,
    valid_after: int = 0,
    valid_before: int | None = None,
    nonce_seed: str = "x402-b20-signal-1",
    chain_id: int = BASE_CHAIN_ID,
) -> str:
    """Create a base64-encoded `X-PAYMENT` header carrying a real EIP-3009 Base USDC signature."""
    vb = int(valid_before if valid_before is not None else (time.time() + 3600))
    nonce_hex = keccak256_hex(nonce_seed)
    digest = compute_eip3009_digest(
        from_addr=payer_address,
        to_addr=pay_to,
        value=value,
        valid_after=valid_after,
        valid_before=vb,
        nonce_bytes32=nonce_hex,
        chain_id=chain_id,
    )
    sig = sign_digest(digest, payer_private_key)
    envelope = {
        "x402Version": X402_VERSION,
        "scheme": "exact",
        "network": "base",
        "payload": {
            "authorization": {
                "from": to_checksum_address(payer_address),
                "to": to_checksum_address(pay_to),
                "value": str(value),
                "validAfter": str(valid_after),
                "validBefore": str(vb),
                "nonce": nonce_hex,
            },
            "signature": "0x" + sig.hex(),
        },
    }
    return base64.b64encode(json.dumps(envelope).encode("utf-8")).decode("ascii")


class X402SignalGateway:
    """
    Verifies `$0.01 USDC` x402 micropayments and serves real-time B20 NAV spread
    & corporate-action alpha telemetry with ERC-8021 settlement calldata.
    """

    def __init__(
        self,
        *,
        pay_to: str = DEFAULT_TREASURY_ADDRESS,
        price_usdc_raw: int = X402_PRICE_USDC_RAW,
        builder_code: str = DEFAULT_BUILDER_CODE,
    ) -> None:
        self.pay_to = to_checksum_address(pay_to)
        self.price_usdc_raw = price_usdc_raw
        self.builder_code = builder_code
        self.consumed_nonces: set[str] = set()

    def build_challenge(self, resource_path: str = "/api/v1/x402/alpha-signal") -> X402PaymentChallenge:
        return X402PaymentChallenge(
            x402_version=X402_VERSION,
            http_status=402,
            scheme="exact",
            network="base",
            chain_id=BASE_CHAIN_ID,
            asset=to_checksum_address(BASE_NATIVE_USDC),
            pay_to=self.pay_to,
            max_amount_required=str(self.price_usdc_raw),
            resource=resource_path,
            description="GuardedStock 24/7 Base B20 NAV Spread × Corporate-Action Multiplier Alpha Feed ($0.01 USDC)",
            erc8021_builder_code=self.builder_code,
            erc8021_data_suffix=encode_erc8021_data_suffix(self.builder_code),
        )

    def verify_and_unlock(
        self,
        *,
        x_payment_header: str | None,
        live_stocks: Sequence[B20LiveMarketRecord],
        block_number: int,
        now_ts: int | None = None,
    ) -> tuple[int, dict[str, Any]]:
        if not x_payment_header:
            challenge = self.build_challenge()
            return 402, challenge.to_response_dict()

        if len(x_payment_header) > 8192:
            return 402, {"httpStatus": 402, "error": "X-PAYMENT header exceeds 8192 byte limit"}

        ts = int(now_ts if now_ts is not None else time.time())
        try:
            decoded = json.loads(base64.b64decode(x_payment_header.strip()).decode("utf-8"))
            payload = decoded["payload"]
            auth = payload["authorization"]
            sig_hex = str(payload["signature"])
            payer = to_checksum_address(auth["from"])
            recipient = to_checksum_address(auth["to"])
            value = int(auth["value"])
            valid_after = int(auth["validAfter"])
            valid_before = int(auth["validBefore"])
            nonce_hex = str(auth["nonce"]).lower()
        except Exception as exc:
            return 402, {"httpStatus": 402, "error": f"Malformed X-PAYMENT header: {exc}"}

        if recipient.lower() != self.pay_to.lower():
            return 402, {"httpStatus": 402, "error": f"Payment recipient {recipient} != {self.pay_to}"}
        if value < self.price_usdc_raw:
            return 402, {"httpStatus": 402, "error": f"Insufficient x402 payment {value} < {self.price_usdc_raw}"}
        if ts < valid_after or ts > valid_before:
            return 402, {"httpStatus": 402, "error": "EIP-3009 authorization outside validity window"}
        if nonce_hex in self.consumed_nonces:
            return 402, {"httpStatus": 402, "error": "EIP-3009 payment nonce already consumed"}

        digest = compute_eip3009_digest(
            from_addr=payer,
            to_addr=recipient,
            value=value,
            valid_after=valid_after,
            valid_before=valid_before,
            nonce_bytes32=nonce_hex,
        )
        try:
            recovered = ecrecover_address(digest, sig_hex)
        except Exception as exc:
            return 402, {"httpStatus": 402, "error": f"Invalid EIP-3009 signature: {exc}"}

        if recovered.lower() != payer.lower():
            return 402, {"httpStatus": 402, "error": "EIP-3009 signature signer mismatch"}

        self.consumed_nonces.add(nonce_hex)

        sig_bytes = bytes.fromhex(sig_hex.removeprefix("0x"))
        r_bytes = sig_bytes[0:32]
        s_bytes = sig_bytes[32:64]
        v_int = sig_bytes[64] if sig_bytes[64] >= 27 else sig_bytes[64] + 27

        raw_settlement_cd = (
            bytes.fromhex(SEL_TRANSFER_WITH_AUTH[2:])
            + abi_encode_words(
                [
                    abi_encode_address(payer),
                    abi_encode_address(recipient),
                    abi_encode_uint256(value),
                    abi_encode_uint256(valid_after),
                    abi_encode_uint256(valid_before),
                    abi_encode_bytes32(nonce_hex),
                    abi_encode_uint256(v_int),
                    r_bytes,
                    s_bytes,
                ]
            )
        )
        attributed_settlement_cd = append_erc8021_suffix(raw_settlement_cd, self.builder_code)

        signals = []
        for rec in sorted(live_stocks, key=lambda r: r.nav_spread_bps):
            signals.append(
                {
                    "symbol": rec.symbol,
                    "tokenAddress": rec.token_address,
                    "dexSpotUsd": rec.aerodrome_dex_price_usd,
                    "chainlinkTotalReturnNavUsd": rec.chainlink_total_return_nav_usd,
                    "b20Multiplier": rec.multiplier,
                    "navSpreadBps": rec.nav_spread_bps,
                    "regime": rec.regime_signal,
                    "guardrailAction": (
                        "CAPTURE_DISCOUNT_BUY_CANDIDATE"
                        if rec.nav_spread_bps <= -15
                        else (
                            "HARD_BLOCK_BUY_EXCESS_PREMIUM"
                            if rec.nav_spread_bps > 120
                            else "WITHIN_MANDATE_BAND"
                        )
                    ),
                }
            )

        return 200, {
            "x402Settled": True,
            "paidAmountUsdc": round(value / 1e6, 6),
            "payer": payer,
            "usdcContract": to_checksum_address(BASE_NATIVE_USDC),
            "erc8021BuilderCode": self.builder_code,
            "settlementCalldata": attributed_settlement_cd,
            "baseMainnetBlock": block_number,
            "signals": signals,
            "legalDisclaimer": LEGAL_DISCLAIMER,
        }
