"""
ERC-8021 Onchain Transaction Attribution (Base Builder Codes) Encoder, Appender & Parser.

Byte-exact implementation matching `wevm/ox` (`ox/erc8021/Attribution.ts`) and Base Official Specs:
- Schema 0 (Canonical Base Registry):
    `codes_ascii ∥ codes_byte_len (1 byte) ∥ 0x00 (schemaId=0) ∥ 0x80218021802180218021802180218021`
- Schema 1 (Custom Code Registry):
    `registry_addr (20 bytes) ∥ chain_id_be ∥ chain_id_len (1 byte) ∥ codes_ascii ∥ codes_byte_len (1 byte) ∥ 0x01 ∥ 0x8021...`

Every transaction constructed by GuardedStock Agent appends this suffix to `calldata`
so Base CDP indexers automatically attribute spot volume, Aave lending/repay TVL, and x402 settlements.
"""

from __future__ import annotations

import os
from dataclasses import dataclass
from typing import Sequence

from ..base_b20.crypto_abi import to_checksum_address

ERC8021_MAGIC_BYTES = bytes.fromhex("80218021802180218021802180218021")
ERC8021_MAGIC_SUFFIX_HEX = "0x80218021802180218021802180218021"
DEFAULT_BUILDER_CODE = os.environ.get("BASE_BUILDER_CODE", "bc_guardedstock")
BASE_BUILDER_CODE_API = "https://api.base.dev/v1/agents/builder-codes"


@dataclass(frozen=True)
class Erc8021Attribution:
    schema_id: int
    codes: tuple[str, ...]
    registry_address: str | None = None
    registry_chain_id: int | None = None
    raw_suffix_hex: str = ""


def _validate_builder_code(code: str) -> str:
    cleaned = code.strip()
    if not cleaned:
        raise ValueError("Builder code must not be empty")
    if "," in cleaned:
        raise ValueError(f"Individual builder code cannot contain comma delimiter: {code!r}")
    try:
        raw = cleaned.encode("ascii")
    except UnicodeEncodeError as exc:
        raise ValueError(f"Builder code must be printable ASCII: {code!r}") from exc
    if any(b < 0x21 or b > 0x7E for b in raw):
        raise ValueError(f"Builder code contains control or whitespace characters: {code!r}")
    return cleaned


def _encode_minimal_uint_be(value: int) -> bytes:
    if value < 0:
        raise ValueError("chain_id must be non-negative")
    if value == 0:
        return b"\x00"
    byte_len = (value.bit_length() + 7) // 8
    return value.to_bytes(byte_len, "big")


def encode_erc8021_data_suffix(
    codes: Sequence[str] | str | None = None,
    *,
    registry_address: str | None = None,
    registry_chain_id: int | None = None,
) -> str:
    """
    Encode one or more Builder Codes into a standard `0x...` ERC-8021 `dataSuffix`.

    Matches `Attribution.toDataSuffix({ codes: [...] })` from `ox/erc8021` bit-for-bit.
    """
    if codes is None:
        code_list = [_validate_builder_code(DEFAULT_BUILDER_CODE)]
    elif isinstance(codes, str):
        code_list = [_validate_builder_code(codes)]
    else:
        code_list = [_validate_builder_code(c) for c in codes]
        if not code_list:
            raise ValueError("At least one builder code is required")

    joined_ascii = ",".join(code_list).encode("ascii")
    if len(joined_ascii) > 255:
        raise ValueError(f"Encoded builder codes exceed 255-byte ERC-8021 Schema 0/1 limit: {len(joined_ascii)}")

    codes_len_byte = bytes([len(joined_ascii)])

    if registry_address is not None:
        if registry_chain_id is None or registry_chain_id <= 0:
            raise ValueError("registry_chain_id must be positive for Schema 1")
        addr_clean = registry_address.strip().removeprefix("0x").removeprefix("0X")
        if len(addr_clean) != 40:
            raise ValueError(f"Invalid registry_address: {registry_address}")
        addr_bytes = bytes.fromhex(addr_clean)
        chain_bytes = _encode_minimal_uint_be(registry_chain_id)
        chain_len_byte = bytes([len(chain_bytes)])
        schema_byte = b"\x01"
        suffix = addr_bytes + chain_bytes + chain_len_byte + joined_ascii + codes_len_byte + schema_byte + ERC8021_MAGIC_BYTES
        return "0x" + suffix.hex()

    schema_byte = b"\x00"
    suffix = joined_ascii + codes_len_byte + schema_byte + ERC8021_MAGIC_BYTES
    return "0x" + suffix.hex()


def parse_erc8021_from_calldata(calldata: str | bytes) -> Erc8021Attribution | None:
    """
    Extract and validate an ERC-8021 attribution suffix from the tail of EVM transaction calldata.
    Matches `Attribution.fromData(data)` in `ox/erc8021`.
    """
    if isinstance(calldata, str):
        clean = calldata.strip().removeprefix("0x").removeprefix("0X")
        if len(clean) % 2 != 0:
            return None
        try:
            data = bytes.fromhex(clean)
        except ValueError:
            return None
    else:
        data = bytes(calldata)

    # Minimum valid Schema 0 suffix: 0-byte codes (len=0) + 1B len + 1B schemaId + 16B magic = 18 bytes
    if len(data) < 18:
        return None
    if data[-16:] != ERC8021_MAGIC_BYTES:
        return None

    schema_id = data[-17]
    codes_len = data[-18]
    codes_end = len(data) - 18
    codes_start = codes_end - codes_len
    if codes_start < 0:
        return None

    try:
        codes_str = data[codes_start:codes_end].decode("ascii")
    except UnicodeDecodeError:
        return None
    codes = tuple(c for c in codes_str.split(",") if c) if codes_str else ()

    if schema_id == 0:
        suffix_bytes = data[codes_start:]
        return Erc8021Attribution(
            schema_id=0,
            codes=codes,
            raw_suffix_hex="0x" + suffix_bytes.hex(),
        )

    if schema_id == 1:
        # Preceding `codes` must be: address (20B) || chainId (N bytes) || chainIdLen (1B)
        if codes_start < 22:
            return None
        chain_id_len = data[codes_start - 1]
        if chain_id_len == 0:
            return None
        reg_segment_len = 20 + chain_id_len + 1
        if codes_start < reg_segment_len:
            return None
        reg_start = codes_start - reg_segment_len
        addr_bytes = data[reg_start : reg_start + 20]
        chain_id_bytes = data[reg_start + 20 : codes_start - 1]
        chain_id = int.from_bytes(chain_id_bytes, "big")
        suffix_bytes = data[reg_start:]
        return Erc8021Attribution(
            schema_id=1,
            codes=codes,
            registry_address=to_checksum_address(addr_bytes),
            registry_chain_id=chain_id,
            raw_suffix_hex="0x" + suffix_bytes.hex(),
        )

    return None


def has_valid_erc8021_suffix(calldata: str | bytes, *, expected_code: str | None = None) -> bool:
    parsed = parse_erc8021_from_calldata(calldata)
    if parsed is None or not parsed.codes:
        return False
    if expected_code is not None and expected_code not in parsed.codes:
        return False
    return True


def append_erc8021_suffix(
    calldata: str | bytes,
    codes: Sequence[str] | str | None = None,
    *,
    registry_address: str | None = None,
    registry_chain_id: int | None = None,
) -> str:
    """
    Append an ERC-8021 Builder Code suffix to raw EVM calldata (`0x...`).
    Idempotent: if the exact suffix is already present at the tail, it is not duplicated.
    """
    if isinstance(calldata, bytes):
        base_hex = calldata.hex()
    else:
        base_hex = calldata.strip().removeprefix("0x").removeprefix("0X").lower()
        if len(base_hex) % 2 != 0:
            raise ValueError("Calldata hex must have even length")
        if base_hex:
            bytes.fromhex(base_hex)

    suffix_hex = encode_erc8021_data_suffix(
        codes,
        registry_address=registry_address,
        registry_chain_id=registry_chain_id,
    )[2:].lower()

    if base_hex.endswith(suffix_hex):
        return "0x" + base_hex
    return "0x" + base_hex + suffix_hex


def strip_erc8021_suffix(calldata: str | bytes) -> str:
    """Return original ABI calldata with any trailing ERC-8021 attribution suffix cleanly stripped."""
    raw = bytes.fromhex(calldata.removeprefix("0x")) if isinstance(calldata, str) else bytes(calldata)
    parsed = parse_erc8021_from_calldata(raw)
    if parsed is None:
        return "0x" + raw.hex()
    suffix_byte_len = (len(parsed.raw_suffix_hex) - 2) // 2
    return "0x" + raw[: len(raw) - suffix_byte_len].hex()


def build_agent_registration_request(wallet_address: str) -> dict[str, object]:
    """Build standard Base.dev Autonomous Agent Builder Code registration request (`POST /v1/agents/builder-codes`)."""
    checksummed = to_checksum_address(wallet_address)
    return {
        "method": "POST",
        "url": BASE_BUILDER_CODE_API,
        "headers": {"Content-Type": "application/json"},
        "body": {"walletAddress": checksummed},
    }
