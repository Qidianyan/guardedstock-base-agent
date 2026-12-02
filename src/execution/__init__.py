"""EIP-712 Mandate Guardrails, ERC-8021 Builder Code Attribution, Bankr/Aerodrome Routing & x402 Signal."""

from .erc8021 import (
    DEFAULT_BUILDER_CODE,
    ERC8021_MAGIC_SUFFIX_HEX,
    Erc8021Attribution,
    append_erc8021_suffix,
    build_agent_registration_request,
    encode_erc8021_data_suffix,
    has_valid_erc8021_suffix,
    parse_erc8021_from_calldata,
)
from .mandate_guard import (
    AaveRescuePlan,
    AuditReceipt,
    ExecutionIntentData,
    MandateGuardEngine,
    StockMandateData,
    compute_aave_rescue_repay_usdc,
)
from .router_bankr_o1 import (
    AerodromeSlipstreamRouter,
    BankrAgentClient,
    RouteQuote,
)
from .x402_signal import (
    X402_PRICE_USDC_RAW,
    X402PaymentChallenge,
    X402SignalGateway,
)

__all__ = [
    "AaveRescuePlan",
    "AerodromeSlipstreamRouter",
    "AuditReceipt",
    "BankrAgentClient",
    "DEFAULT_BUILDER_CODE",
    "ERC8021_MAGIC_SUFFIX_HEX",
    "Erc8021Attribution",
    "ExecutionIntentData",
    "MandateGuardEngine",
    "RouteQuote",
    "StockMandateData",
    "X402PaymentChallenge",
    "X402SignalGateway",
    "X402_PRICE_USDC_RAW",
    "append_erc8021_suffix",
    "build_agent_registration_request",
    "compute_aave_rescue_repay_usdc",
    "encode_erc8021_data_suffix",
    "has_valid_erc8021_suffix",
    "parse_erc8021_from_calldata",
]
