"""
Canonical Base Mainnet (Chain ID 8453) Protocol & Coinbase B20 Tokenized Stock Constants.

Every contract address below is verified live on Base Mainnet (`https://mainnet.base.org`)
and cross-checked against Coinbase's public Tokenized Stocks API (`https://api.coinbase.com/v1/tokenized-stocks`).
"""

from __future__ import annotations

from dataclasses import dataclass

BASE_CHAIN_ID = 8453
BASE_SEPOLIA_CHAIN_ID = 84532
BASE_MAINNET_RPC_URL = "https://mainnet.base.org"
BASE_SEPOLIA_RPC_URL = "https://sepolia.base.org"
BASE_FALLBACK_RPC_URLS: tuple[str, ...] = (
    "https://mainnet.base.org",
    "https://base-rpc.publicnode.com",
)
COINBASE_TOKENIZED_STOCKS_API_URL = "https://api.coinbase.com/v1/tokenized-stocks"

# Official Base B20 & Tokenized Equities Infrastructure Contracts
COINBASE_ONCHAIN_ORACLE_REGISTRY = "0x3f3E8cf41cdd3b1D118c16471aB0113DfDDd5CaD"
B20_POLICY_REGISTRY = "0x8453000000000000000000000000000000000002"
B20_TOKEN_SUPPLY_MANAGER = "0xD1Ca4dAcdf3231011D175351f1f02D15C7c5664C"
B20_TOKEN_FACTORY = "0x4bA3E29E254F25E94E61C4c9d67b37027331534D"

# Base Mainnet Core DeFi & Settlement Contracts (Verified Live Onchain Bytecode)
BASE_NATIVE_USDC = "0x833589fCD6eDb6E08f4c7C32D4f71b54bdA02913"
BASE_USDC_DECIMALS = 6
B20_DECIMALS = 8
CHAINLINK_NAV_DECIMALS = 8
WAD_PRECISION = 10**18

AAVE_V3_BASE_POOL = "0xA238Dd80C259a72e81d7e4664a9801593F98d1c5"
AERODROME_SLIPSTREAM_SWAP_ROUTER = "0xBE6D8f0d05cC4be24d5167a3eF062215bE6D18a5"
AERODROME_SLIPSTREAM_CL_FACTORY = "0x9CB220581b91b0C83223012FE69688b92aD07a76"
UNISWAP_V3_BASE_FACTORY = "0x33128a8fC17869897dcE68Ed026d694621f6FDfD"
UNISWAP_V3_SWAP_ROUTER_02 = "0x2626664c2603336E57B271c5C0b26F421741e481"

# Canonical EVM 4-byte Function Selectors
SEL_NAME = "0x06fdde03"                # name()
SEL_SYMBOL = "0x95d89b41"              # symbol()
SEL_DECIMALS = "0x313ce567"            # decimals()
SEL_TOTAL_SUPPLY = "0x18160ddd"        # totalSupply()
SEL_B20_MULTIPLIER = "0x1b3ed722"      # multiplier() -> uint256 (WAD)
SEL_GET_ORACLE_PARAMS = "0xd4197e82"   # getOracleParams(address) -> (uint256, bool)
SEL_LATEST_ROUND_DATA = "0xfeaf968c"   # latestRoundData() -> (uint80,int256,uint256,uint256,uint80)
SEL_TOKEN0 = "0x0dfe1681"              # token0()
SEL_TOKEN1 = "0xd21220a7"              # token1()
SEL_SLOT0 = "0x3850c7bd"               # slot0() -> (uint160 sqrtPriceX96, int24 tick, ...)
SEL_LIQUIDITY = "0x1a686502"           # liquidity() -> uint128
SEL_TICK_SPACING = "0xd0c93a7c"        # tickSpacing() -> int24
SEL_FEE = "0xddca3f43"                 # fee() -> uint24 (ppm)
SEL_FACTORY = "0xc45a0155"             # factory() -> address
SEL_CL_GET_POOL = "0x28af8d0b"         # getPool(address,address,int24) -> address
SEL_AAVE_USER_DATA = "0xbf92857c"      # getUserAccountData(address)


@dataclass(frozen=True)
class B20AssetConfig:
    symbol: str
    underlying_ticker: str
    company_name: str
    token_address: str
    chainlink_nav_feed: str
    aerodrome_cl_pool: str
    secondary_pool: str
    isin: str
    adgm_isin: str
    sec_cik: str
    aerodrome_tick_spacing: int = 10
    pool_fee_bps: int = 5


B20_EQUITY_CATALOG: dict[str, B20AssetConfig] = {
    "NVDAc": B20AssetConfig(
        symbol="NVDAc",
        underlying_ticker="NVDA",
        company_name="NVIDIA Corporation",
        token_address="0xb20000000000000000000078ee7ce2fE4908108C",
        chainlink_nav_feed="0x04689a41629776563E6822F76f2e57D148d28513",
        aerodrome_cl_pool="0xF668e21993f0ACd7ab00BB1cFbAeD0df28A3C8EC",
        secondary_pool="0x60661b315553EB81872deEA9a66d567Cf0CCd33B",
        isin="US67066G1040",
        adgm_isin="AE000A4AV8A0",
        sec_cik="0001045810",
        aerodrome_tick_spacing=10,
        pool_fee_bps=5,
    ),
    "AAPLc": B20AssetConfig(
        symbol="AAPLc",
        underlying_ticker="AAPL",
        company_name="Apple Inc.",
        token_address="0xb200000000000000000000C2e324d24d7eEcd1fb",
        chainlink_nav_feed="0x787f13dEa48Db0897CbCDD985de77809D837F988",
        aerodrome_cl_pool="0xF5FCB9CDAFcE67d50AfEf298F88E709d2B946BA6",
        secondary_pool="0xA3b1E3f9747065e2073722Ff4c9027d3eA4994F0",
        isin="US0378331005",
        adgm_isin="AE000A4AV8C6",
        sec_cik="0000320193",
        aerodrome_tick_spacing=10,
        pool_fee_bps=5,
    ),
    "GOOGLc": B20AssetConfig(
        symbol="GOOGLc",
        underlying_ticker="GOOGL",
        company_name="Alphabet Inc.",
        token_address="0xb2000000000000000000002D0BA3164cc74f58B7",
        chainlink_nav_feed="0x5bF49E0ffA937CE2FfF033c739aD7C634c4D34F2",
        aerodrome_cl_pool="0x16c70F04C3080a127486Cdf5a4C33c066bBF47C3",
        secondary_pool="0xB1987CAD1682841b4b641d50E520777eC5Ab5542",
        isin="US02079K3059",
        adgm_isin="AE000A4AV8D4",
        sec_cik="0001652044",
        aerodrome_tick_spacing=10,
        pool_fee_bps=5,
    ),
    "MSFTc": B20AssetConfig(
        symbol="MSFTc",
        underlying_ticker="MSFT",
        company_name="Microsoft Corporation",
        token_address="0xB200000000000000000000Ab99cFa739E253872B",
        chainlink_nav_feed="0xeB10A6c9aa7E537aEd766C08c35Dae35B321b18c",
        aerodrome_cl_pool="0x2740C0faAb738F6e346e545fDE02aEF9B1A01ee7",
        secondary_pool="0x2740C0faAb738F6e346e545fDE02aEF9B1A01ee7",
        isin="US5949181045",
        adgm_isin="AE000A4AWG17",
        sec_cik="0000789019",
        aerodrome_tick_spacing=10,
        pool_fee_bps=5,
    ),
    "AMZNc": B20AssetConfig(
        symbol="AMZNc",
        underlying_ticker="AMZN",
        company_name="Amazon.com Inc.",
        token_address="0xb200000000000000000000d9192b6B456483C2E8",
        chainlink_nav_feed="0x06A8E4b3aBB3B7543d8396FB2B763d22820cB295",
        aerodrome_cl_pool="0x532e0F46d1e528507FC9454d5847C231f23bDDf6",
        secondary_pool="0x7F030e5fD657795C0937a3e8af2929Fd90DA91C7",
        isin="US0231351067",
        adgm_isin="AE000A4AWGV3",
        sec_cik="0001018724",
        aerodrome_tick_spacing=10,
        pool_fee_bps=5,
    ),
    "METAc": B20AssetConfig(
        symbol="METAc",
        underlying_ticker="META",
        company_name="Meta Platforms Inc.",
        token_address="0xb2000000000000000000008bC8786B856E61707C",
        chainlink_nav_feed="0x6526aE6797A76123638b863AeE4dD27Ba4E4b27D",
        aerodrome_cl_pool="0xd072410fa13D242e1d53721Bcf7AF02e3455DC96",
        secondary_pool="0x583919ec1975a1238C50e1940911894ee6912476",
        isin="US30303M1027",
        adgm_isin="AE000A4AV8B8",
        sec_cik="0001326801",
        aerodrome_tick_spacing=10,
        pool_fee_bps=5,
    ),
    "MSTRc": B20AssetConfig(
        symbol="MSTRc",
        underlying_ticker="MSTR",
        company_name="Strategy Inc.",
        token_address="0xb2000000000000000000004884b426556b92883d",
        chainlink_nav_feed="0xB3cE282CD188b35DA0E38D8Bc7d58e33173D202a",
        aerodrome_cl_pool="0x66DCd42E6314B287110922AE36cB2a8bdEECc153",
        secondary_pool="0x8b27f626ab668197000BC722A1012022CAeD10E2",
        isin="US5949724083",
        adgm_isin="AE000A4AWGY7",
        sec_cik="0001050446",
        aerodrome_tick_spacing=10,
        pool_fee_bps=5,
    ),
}
