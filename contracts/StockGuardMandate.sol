// SPDX-License-Identifier: MIT
pragma solidity ^0.8.24;

interface IERC20Minimal {
    function balanceOf(address account) external view returns (uint256);
    function transfer(address to, uint256 value) external returns (bool);
    function transferFrom(address from, address to, uint256 value) external returns (bool);
    function approve(address spender, uint256 value) external returns (bool);
    function decimals() external view returns (uint8);
}

interface IB20Asset {
    function multiplier() external view returns (uint256);
    function uiMultiplier() external view returns (uint256);
    function balanceOfUI(address account) external view returns (uint256);
    function totalSupplyUI() external view returns (uint256);
}

interface ICoinbaseOracleRegistry {
    function getOracleParams(address token) external view returns (uint256 multiplierWad, bool paused);
}

interface IChainlinkAggregatorV3 {
    function latestRoundData()
        external
        view
        returns (
            uint80 roundId,
            int256 answer,
            uint256 startedAt,
            uint256 updatedAt,
            uint80 answeredInRound
        );
}

interface IAaveV3Pool {
    function getUserAccountData(address user)
        external
        view
        returns (
            uint256 totalCollateralBase,
            uint256 totalDebtBase,
            uint256 availableBorrowsBase,
            uint256 currentLiquidationThreshold,
            uint256 ltv,
            uint256 healthFactor
        );

    function repay(
        address asset,
        uint256 amount,
        uint256 interestRateMode,
        address onBehalfOf
    ) external returns (uint256);
}

/**
 * @title StockGuardMandate
 * @notice Non-custodial EIP-712 Spend, NAV Spread & Aave V3 Health Factor Guardrail
 *         for Coinbase B20 Tokenized Equities on Base Mainnet (Chain ID 8453).
 * @dev    Natively compatible with ERC-8021 Builder Code calldata suffixes (0x8021...).
 */
contract StockGuardMandate {
    address public constant COINBASE_ORACLE_REGISTRY = 0x3f3E8cf41cdd3b1D118c16471aB0113DfDDd5CaD;
    address public constant BASE_USDC = 0x833589fCD6eDb6E08f4c7C32D4f71b54bdA02913;
    address public constant AAVE_V3_POOL = 0xA238Dd80C259a72e81d7e4664a9801593F98d1c5;

    uint256 public constant BPS_DENOMINATOR = 10_000;
    uint256 public constant WAD = 1e18;
    bytes16 public constant ERC8021_MAGIC_MARKER = 0x80218021802180218021802180218021;
    uint256 private constant SECP256K1N_HALF =
        0x7FFFFFFFFFFFFFFFFFFFFFFFFFFFFFFF5D576E7357A4501DDFE92F46681B20A0;

    bytes32 public constant EIP712_DOMAIN_TYPEHASH =
        keccak256("EIP712Domain(string name,string version,uint256 chainId,address verifyingContract)");

    bytes32 public constant MANDATE_TYPEHASH =
        keccak256(
            "StockMandate(address owner,address agent,uint256 maxSingleTradeUsdc,uint256 maxDailySpendUsdc,int256 maxNavPremiumBps,uint256 maxSlippageBps,uint256 minHealthFactorWad,uint256 maxOracleStalenessSec,uint256 validUntil,uint256 nonce)"
        );

    bytes32 public constant EXECUTION_INTENT_TYPEHASH =
        keccak256(
            "ExecutionIntent(bytes32 mandateDigest,address b20Token,address navFeed,address router,bool isBuy,uint256 usdcAmount,uint256 minOutOrMaxIn,uint256 quotedPriceE8,uint256 slippageBps,uint256 deadline,uint256 intentNonce)"
        );

    bytes32 private immutable _HASHED_NAME;
    bytes32 private immutable _HASHED_VERSION;
    uint256 private immutable _CACHED_CHAIN_ID;
    bytes32 private immutable _CACHED_DOMAIN_SEPARATOR;

    address public immutable registryOverride;
    address public immutable usdcOverride;
    address public immutable aavePoolOverride;
    address public immutable governance;

    mapping(address => mapping(uint256 => bool)) public revokedMandateNonces;
    mapping(address => mapping(uint256 => bool)) public usedIntentNonces;
    mapping(address => mapping(uint256 => uint256)) public dailyUsdcSpent;
    mapping(address => bool) public approvedRouters;

    uint256 private _unlocked = 1;

    struct StockMandate {
        address owner;
        address agent;
        uint256 maxSingleTradeUsdc;
        uint256 maxDailySpendUsdc;
        int256 maxNavPremiumBps;
        uint256 maxSlippageBps;
        uint256 minHealthFactorWad;
        uint256 maxOracleStalenessSec;
        uint256 validUntil;
        uint256 nonce;
    }

    struct ExecutionIntent {
        bytes32 mandateDigest;
        address b20Token;
        address navFeed;
        address router;
        bool isBuy;
        uint256 usdcAmount;
        uint256 minOutOrMaxIn;
        uint256 quotedPriceE8;
        uint256 slippageBps;
        uint256 deadline;
        uint256 intentNonce;
    }

    error ReentrancyLocked();
    error UnauthorizedCaller();
    error InvalidSignature();
    error MandateExpired(uint256 validUntil, uint256 currentTimestamp);
    error MandateRevokedError(address owner, uint256 nonce);
    error IntentExpired(uint256 deadline, uint256 currentTimestamp);
    error IntentNonceUsed(address owner, uint256 intentNonce);
    error MandateDigestMismatch(bytes32 expected, bytes32 provided);
    error RouterNotApproved(address router);
    error SingleTradeCapExceeded(uint256 requestedUsdc, uint256 maxSingleTradeUsdc);
    error DailySpendCapExceeded(uint256 projectedDailyUsdc, uint256 maxDailySpendUsdc);
    error SlippageCapExceeded(uint256 slippageBps, uint256 maxSlippageBps);
    error OraclePausedCorporateAction(address b20Token);
    error InvalidNavOracleAnswer(int256 answer);
    error StaleNavOracle(uint256 updatedAt, uint256 currentTimestamp, uint256 maxStaleness);
    error MultiplierDesync(uint256 registryMultiplier, uint256 tokenMultiplier);
    error NavPremiumExceeded(int256 spreadBps, int256 maxNavPremiumBps);
    error AaveHealthFactorTooLowForBuy(uint256 currentHfWad, uint256 minHfWad);
    error AavePositionHealthyNoRescueNeeded(uint256 currentHfWad, uint256 minHfWad);
    error RouterExecutionFailed();
    error InsufficientSwapOutput(uint256 actualOut, uint256 minRequiredOut);

    event RouterApprovalUpdated(address indexed router, bool approved);
    event MandateRevoked(address indexed owner, uint256 indexed nonce);
    event GuardedSwapExecuted(
        address indexed owner,
        address indexed agent,
        address indexed b20Token,
        bool isBuy,
        uint256 usdcAmount,
        uint256 b20AmountDelta,
        int256 navSpreadBps,
        uint256 navPriceE8,
        uint256 multiplierWad,
        bool hasErc8021Attribution
    );
    event AaveHealthRescueExecuted(
        address indexed owner,
        address indexed agent,
        uint256 repaidUsdc,
        uint256 preHealthFactorWad,
        uint256 postHealthFactorWad,
        bool hasErc8021Attribution
    );

    modifier nonReentrant() {
        if (_unlocked != 1) revert ReentrancyLocked();
        _unlocked = 2;
        _;
        _unlocked = 1;
    }

    constructor(
        address _registryOverride,
        address _usdcOverride,
        address _aavePoolOverride,
        address[] memory initialRouters
    ) {
        governance = msg.sender;
        registryOverride = _registryOverride == address(0) ? COINBASE_ORACLE_REGISTRY : _registryOverride;
        usdcOverride = _usdcOverride == address(0) ? BASE_USDC : _usdcOverride;
        aavePoolOverride = _aavePoolOverride == address(0) ? AAVE_V3_POOL : _aavePoolOverride;

        _HASHED_NAME = keccak256(bytes("GuardedStockMandate"));
        _HASHED_VERSION = keccak256(bytes("1"));
        _CACHED_CHAIN_ID = block.chainid;
        _CACHED_DOMAIN_SEPARATOR = keccak256(
            abi.encode(EIP712_DOMAIN_TYPEHASH, _HASHED_NAME, _HASHED_VERSION, block.chainid, address(this))
        );

        for (uint256 i = 0; i < initialRouters.length; i++) {
            approvedRouters[initialRouters[i]] = true;
            emit RouterApprovalUpdated(initialRouters[i], true);
        }
    }

    function setRouterApproval(address router, bool approved) external {
        if (msg.sender != governance) revert UnauthorizedCaller();
        approvedRouters[router] = approved;
        emit RouterApprovalUpdated(router, approved);
    }

    function revokeMandate(uint256 nonce) external {
        revokedMandateNonces[msg.sender][nonce] = true;
        emit MandateRevoked(msg.sender, nonce);
    }

    function domainSeparator() public view returns (bytes32) {
        if (block.chainid == _CACHED_CHAIN_ID) {
            return _CACHED_DOMAIN_SEPARATOR;
        }
        return keccak256(
            abi.encode(EIP712_DOMAIN_TYPEHASH, _HASHED_NAME, _HASHED_VERSION, block.chainid, address(this))
        );
    }

    function hashMandate(StockMandate calldata m) public pure returns (bytes32) {
        return keccak256(
            abi.encode(
                MANDATE_TYPEHASH,
                m.owner,
                m.agent,
                m.maxSingleTradeUsdc,
                m.maxDailySpendUsdc,
                m.maxNavPremiumBps,
                m.maxSlippageBps,
                m.minHealthFactorWad,
                m.maxOracleStalenessSec,
                m.validUntil,
                m.nonce
            )
        );
    }

    function mandateDigest(StockMandate calldata m) public view returns (bytes32) {
        return keccak256(abi.encodePacked("\x19\x01", domainSeparator(), hashMandate(m)));
    }

    function hashExecutionIntent(ExecutionIntent calldata intent) public pure returns (bytes32) {
        return keccak256(
            abi.encode(
                EXECUTION_INTENT_TYPEHASH,
                intent.mandateDigest,
                intent.b20Token,
                intent.navFeed,
                intent.router,
                intent.isBuy,
                intent.usdcAmount,
                intent.minOutOrMaxIn,
                intent.quotedPriceE8,
                intent.slippageBps,
                intent.deadline,
                intent.intentNonce
            )
        );
    }

    function intentDigest(ExecutionIntent calldata intent) public view returns (bytes32) {
        return keccak256(abi.encodePacked("\x19\x01", domainSeparator(), hashExecutionIntent(intent)));
    }

    function hasErc8021Suffix() public pure returns (bool) {
        if (msg.data.length < 18) return false;
        bytes16 tail;
        assembly {
            tail := calldataload(sub(calldatasize(), 16))
        }
        return tail == ERC8021_MAGIC_MARKER;
    }

    function verifySignature(bytes32 digest, bytes calldata sig, address expectedSigner) public pure returns (bool) {
        if (expectedSigner == address(0) || sig.length != 65) return false;
        bytes32 r;
        bytes32 s;
        uint8 v;
        assembly {
            r := calldataload(sig.offset)
            s := calldataload(add(sig.offset, 32))
            v := byte(0, calldataload(add(sig.offset, 64)))
        }
        if (v < 27) v += 27;
        if (v != 27 && v != 28) return false;
        if (uint256(s) > SECP256K1N_HALF) return false;
        address recovered = ecrecover(digest, v, r, s);
        return recovered != address(0) && recovered == expectedSigner;
    }

    function validateTradeGuardrails(
        StockMandate calldata m,
        ExecutionIntent calldata intent
    )
        public
        view
        returns (
            int256 spreadBps,
            uint256 navPriceE8,
            uint256 multiplierWad,
            uint256 healthFactorWad
        )
    {
        if (block.timestamp > m.validUntil) revert MandateExpired(m.validUntil, block.timestamp);
        if (revokedMandateNonces[m.owner][m.nonce]) revert MandateRevokedError(m.owner, m.nonce);
        if (block.timestamp > intent.deadline) revert IntentExpired(intent.deadline, block.timestamp);
        if (usedIntentNonces[m.owner][intent.intentNonce]) revert IntentNonceUsed(m.owner, intent.intentNonce);
        if (!approvedRouters[intent.router]) revert RouterNotApproved(intent.router);

        if (intent.usdcAmount > m.maxSingleTradeUsdc) {
            revert SingleTradeCapExceeded(intent.usdcAmount, m.maxSingleTradeUsdc);
        }
        uint256 dayBucket = block.timestamp / 1 days;
        uint256 projectedSpend = dailyUsdcSpent[m.owner][dayBucket] + intent.usdcAmount;
        if (projectedSpend > m.maxDailySpendUsdc) {
            revert DailySpendCapExceeded(projectedSpend, m.maxDailySpendUsdc);
        }
        if (intent.slippageBps > m.maxSlippageBps) {
            revert SlippageCapExceeded(intent.slippageBps, m.maxSlippageBps);
        }

        {
            (uint256 regMult, bool paused) = ICoinbaseOracleRegistry(registryOverride).getOracleParams(intent.b20Token);
            if (paused) revert OraclePausedCorporateAction(intent.b20Token);
            uint256 tokMult = IB20Asset(intent.b20Token).multiplier();
            if (regMult != tokMult) revert MultiplierDesync(regMult, tokMult);
            multiplierWad = regMult;
        }

        {
            (, int256 answer, , uint256 updatedAt, ) = IChainlinkAggregatorV3(intent.navFeed).latestRoundData();
            if (answer <= 0) revert InvalidNavOracleAnswer(answer);
            if (block.timestamp > updatedAt && (block.timestamp - updatedAt) > m.maxOracleStalenessSec) {
                revert StaleNavOracle(updatedAt, block.timestamp, m.maxOracleStalenessSec);
            }
            navPriceE8 = uint256(answer);
        }

        spreadBps = ((int256(intent.quotedPriceE8) - int256(navPriceE8)) * int256(BPS_DENOMINATOR)) / int256(navPriceE8);
        if (intent.isBuy && spreadBps > m.maxNavPremiumBps) {
            revert NavPremiumExceeded(spreadBps, m.maxNavPremiumBps);
        }

        {
            (, uint256 totalDebtBase, , , , uint256 hf) = IAaveV3Pool(aavePoolOverride).getUserAccountData(m.owner);
            healthFactorWad = totalDebtBase == 0 ? type(uint256).max : hf;
            if (intent.isBuy && totalDebtBase > 0 && hf < m.minHealthFactorWad) {
                revert AaveHealthFactorTooLowForBuy(hf, m.minHealthFactorWad);
            }
        }
    }

    function _settleRouterSwap(
        address ownerAddr,
        ExecutionIntent calldata intent,
        bytes calldata routerCalldata
    ) internal returns (uint256 b20Delta) {
        IERC20Minimal usdc = IERC20Minimal(usdcOverride);
        IERC20Minimal b20 = IERC20Minimal(intent.b20Token);

        if (intent.isBuy) {
            uint256 beforeB20 = b20.balanceOf(ownerAddr);
            require(usdc.transferFrom(ownerAddr, address(this), intent.usdcAmount), "USDC_PULL_FAIL");
            require(usdc.approve(intent.router, intent.usdcAmount), "USDC_APPROVE_FAIL");

            (bool ok, ) = intent.router.call(routerCalldata);
            if (!ok) revert RouterExecutionFailed();

            uint256 contractB20 = b20.balanceOf(address(this));
            if (contractB20 > 0) {
                require(b20.transfer(ownerAddr, contractB20), "B20_PUSH_FAIL");
            }
            b20Delta = b20.balanceOf(ownerAddr) - beforeB20;
            if (b20Delta < intent.minOutOrMaxIn) {
                revert InsufficientSwapOutput(b20Delta, intent.minOutOrMaxIn);
            }
        } else {
            uint256 beforeUsdc = usdc.balanceOf(ownerAddr);
            require(b20.transferFrom(ownerAddr, address(this), intent.minOutOrMaxIn), "B20_PULL_FAIL");
            require(b20.approve(intent.router, intent.minOutOrMaxIn), "B20_APPROVE_FAIL");

            (bool ok, ) = intent.router.call(routerCalldata);
            if (!ok) revert RouterExecutionFailed();

            uint256 contractUsdc = usdc.balanceOf(address(this));
            if (contractUsdc > 0) {
                require(usdc.transfer(ownerAddr, contractUsdc), "USDC_PUSH_FAIL");
            }
            uint256 gainedUsdc = usdc.balanceOf(ownerAddr) - beforeUsdc;
            if (gainedUsdc < intent.usdcAmount) {
                revert InsufficientSwapOutput(gainedUsdc, intent.usdcAmount);
            }
            b20Delta = intent.minOutOrMaxIn;
        }
    }

    function executeGuardedSwap(
        StockMandate calldata m,
        bytes calldata ownerMandateSig,
        ExecutionIntent calldata intent,
        bytes calldata agentIntentSig,
        bytes calldata routerCalldata
    ) external nonReentrant returns (uint256 b20Delta, int256 spreadBps) {
        if (msg.sender != m.agent && msg.sender != m.owner) revert UnauthorizedCaller();

        {
            bytes32 mDigest = mandateDigest(m);
            if (intent.mandateDigest != mDigest) revert MandateDigestMismatch(mDigest, intent.mandateDigest);
            if (!verifySignature(mDigest, ownerMandateSig, m.owner)) revert InvalidSignature();
            if (!verifySignature(intentDigest(intent), agentIntentSig, m.agent)) revert InvalidSignature();
        }

        uint256 navPriceE8;
        uint256 multiplierWad;
        (spreadBps, navPriceE8, multiplierWad, ) = validateTradeGuardrails(m, intent);

        usedIntentNonces[m.owner][intent.intentNonce] = true;
        dailyUsdcSpent[m.owner][block.timestamp / 1 days] += intent.usdcAmount;

        b20Delta = _settleRouterSwap(m.owner, intent, routerCalldata);

        emit GuardedSwapExecuted(
            m.owner,
            m.agent,
            intent.b20Token,
            intent.isBuy,
            intent.usdcAmount,
            b20Delta,
            spreadBps,
            navPriceE8,
            multiplierWad,
            hasErc8021Suffix()
        );
    }

    function executeAaveRescueRepay(
        StockMandate calldata m,
        bytes calldata ownerMandateSig,
        uint256 repayUsdcAmount
    ) external nonReentrant returns (uint256 postHealthFactorWad) {
        if (msg.sender != m.agent && msg.sender != m.owner) revert UnauthorizedCaller();
        if (block.timestamp > m.validUntil) revert MandateExpired(m.validUntil, block.timestamp);
        if (revokedMandateNonces[m.owner][m.nonce]) revert MandateRevokedError(m.owner, m.nonce);
        if (!verifySignature(mandateDigest(m), ownerMandateSig, m.owner)) revert InvalidSignature();
        if (repayUsdcAmount > m.maxSingleTradeUsdc) {
            revert SingleTradeCapExceeded(repayUsdcAmount, m.maxSingleTradeUsdc);
        }

        (, uint256 totalDebtBase, , , , uint256 preHf) = IAaveV3Pool(aavePoolOverride).getUserAccountData(m.owner);
        if (totalDebtBase == 0 || preHf >= m.minHealthFactorWad) {
            revert AavePositionHealthyNoRescueNeeded(preHf, m.minHealthFactorWad);
        }

        uint256 dayBucket = block.timestamp / 1 days;
        uint256 projectedSpend = dailyUsdcSpent[m.owner][dayBucket] + repayUsdcAmount;
        if (projectedSpend > m.maxDailySpendUsdc) {
            revert DailySpendCapExceeded(projectedSpend, m.maxDailySpendUsdc);
        }
        dailyUsdcSpent[m.owner][dayBucket] = projectedSpend;

        IERC20Minimal usdc = IERC20Minimal(usdcOverride);
        require(usdc.transferFrom(m.owner, address(this), repayUsdcAmount), "RESCUE_USDC_PULL_FAIL");
        require(usdc.approve(aavePoolOverride, repayUsdcAmount), "RESCUE_APPROVE_FAIL");

        // Variable rate mode = 2 on Aave V3 Base
        uint256 repaid = IAaveV3Pool(aavePoolOverride).repay(usdcOverride, repayUsdcAmount, 2, m.owner);
        (, , , , , postHealthFactorWad) = IAaveV3Pool(aavePoolOverride).getUserAccountData(m.owner);

        emit AaveHealthRescueExecuted(
            m.owner,
            m.agent,
            repaid,
            preHf,
            postHealthFactorWad,
            hasErc8021Suffix()
        );
    }
}
