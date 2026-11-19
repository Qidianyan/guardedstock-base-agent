"""Byte-exact tests for ERC-8021 Builder Code Attribution (`ox/erc8021` spec parity)."""

from __future__ import annotations

import pytest

from src.execution.erc8021 import (
    DEFAULT_BUILDER_CODE,
    ERC8021_MAGIC_SUFFIX_HEX,
    append_erc8021_suffix,
    build_agent_registration_request,
    encode_erc8021_data_suffix,
    has_valid_erc8021_suffix,
    parse_erc8021_from_calldata,
    strip_erc8021_suffix,
)


def test_ox_canonical_schema0_single_code_vector() -> None:
    """Matches official `wevm/ox` Schema 0 vector: `0xdddddddd62617365617070070080218021802180218021802180218021`."""
    suffix = encode_erc8021_data_suffix(["baseapp"])
    assert suffix == "0x62617365617070070080218021802180218021802180218021"

    tx_data = append_erc8021_suffix("0xdddddddd", ["baseapp"])
    assert tx_data == "0xdddddddd62617365617070070080218021802180218021802180218021"

    parsed = parse_erc8021_from_calldata(tx_data)
    assert parsed is not None
    assert parsed.schema_id == 0
    assert parsed.codes == ("baseapp",)
    assert strip_erc8021_suffix(tx_data) == "0xdddddddd"


def test_ox_canonical_schema0_multi_code_vector() -> None:
    """Matches official `wevm/ox` multi-code vector: `['baseapp', 'morpho']`."""
    suffix = encode_erc8021_data_suffix(["baseapp", "morpho"])
    assert suffix == "0x626173656170702c6d6f7270686f0e0080218021802180218021802180218021"

    parsed = parse_erc8021_from_calldata("0xa9059cbb" + suffix[2:])
    assert parsed is not None
    assert parsed.schema_id == 0
    assert parsed.codes == ("baseapp", "morpho")


def test_ox_schema1_custom_registry_vector() -> None:
    """Matches official `wevm/ox` Schema 1 custom registry vector on Base chainId=8453 (`0x2105`)."""
    tx_hex = (
        "0xddddddddcccccccccccccccccccccccccccccccccccccccc"
        "210502626173656170702C6D6F7270686F0E0180218021802180218021802180218021"
    )
    parsed = parse_erc8021_from_calldata(tx_hex)
    assert parsed is not None
    assert parsed.schema_id == 1
    assert parsed.codes == ("baseapp", "morpho")
    assert parsed.registry_address == "0xCcCCccccCCCCcCCCCCCcCcCccCcCCCcCcccccccC"
    assert parsed.registry_chain_id == 8453

    reencoded = encode_erc8021_data_suffix(
        ["baseapp", "morpho"],
        registry_address="0xcccccccccccccccccccccccccccccccccccccccc",
        registry_chain_id=8453,
    )
    assert reencoded.lower() == ("0x" + tx_hex[10:]).lower()


def test_append_erc8021_is_idempotent_and_ends_with_8021_marker() -> None:
    cd1 = append_erc8021_suffix("0x12345678", DEFAULT_BUILDER_CODE)
    cd2 = append_erc8021_suffix(cd1, DEFAULT_BUILDER_CODE)
    assert cd1 == cd2
    assert cd1.endswith(ERC8021_MAGIC_SUFFIX_HEX[2:])
    assert has_valid_erc8021_suffix(cd1, expected_code=DEFAULT_BUILDER_CODE) is True
    assert has_valid_erc8021_suffix(cd1, expected_code="wrong_code") is False


@pytest.mark.parametrize(
    "bad_code",
    ["", "   ", "code,with,comma", "non_ascii_股票", "space inside", "line\nbreak", "x" * 256],
)
def test_invalid_builder_codes_rejected(bad_code: str) -> None:
    with pytest.raises(ValueError):
        encode_erc8021_data_suffix(bad_code)


def test_corrupted_or_truncated_calldata_returns_none() -> None:
    assert parse_erc8021_from_calldata("0x") is None
    assert parse_erc8021_from_calldata("0x80218021") is None
    # Claiming length 50 when total payload is shorter
    forged = "0x61623200" + ERC8021_MAGIC_SUFFIX_HEX[2:]
    assert parse_erc8021_from_calldata(forged) is None


def test_base_agent_registration_payload() -> None:
    req = build_agent_registration_request("0x3f3e8cf41cdd3b1d118c16471ab0113dfddd5cad")
    assert req["method"] == "POST"
    assert req["url"] == "https://api.base.dev/v1/agents/builder-codes"
    assert req["body"] == {"walletAddress": "0x3f3E8cf41cdd3b1D118c16471aB0113DfDDd5CaD"}
