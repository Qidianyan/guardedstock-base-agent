import test from "node:test";
import assert from "node:assert/strict";
import fs from "node:fs";
import path from "node:path";
import { fileURLToPath } from "node:url";
import { execFileSync } from "node:child_process";
import solc from "solc";
import { ethers } from "ethers";
import { createVM, runTx } from "@ethereumjs/vm";
import { createCustomCommon, Mainnet, Hardfork } from "@ethereumjs/common";
import { createLegacyTx } from "@ethereumjs/tx";
import { createBlock } from "@ethereumjs/block";
import { Account, createAddressFromString, hexToBytes, bytesToHex } from "@ethereumjs/util";

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const codeRoot = path.resolve(__dirname, "..");
const artifactPath = path.join(codeRoot, "contracts", "artifacts", "StockGuardMandate.json");
const mandateArtifact = JSON.parse(fs.readFileSync(artifactPath, "utf8"));

// Minimal test-only EVM dependency mocks compiled into real bytecode (never shipped in production contracts/)
const TEST_MOCKS_SOL = `
// SPDX-License-Identifier: MIT
pragma solidity ^0.8.24;

contract MockERC20 {
    string public name;
    string public symbol;
    uint8 private _decimals;
    uint256 public multiplier = 1e18;
    mapping(address => uint256) public balanceOf;
    mapping(address => mapping(address => uint256)) public allowance;

    constructor(string memory _n, string memory _s, uint8 _d) {
        name = _n;
        symbol = _s;
        _decimals = _d;
    }

    function decimals() external view returns (uint8) { return _decimals; }
    function setMultiplier(uint256 m) external { multiplier = m; }
    function mint(address to, uint256 amt) external { balanceOf[to] += amt; }

    function approve(address spender, uint256 val) external returns (bool) {
        allowance[msg.sender][spender] = val;
        return true;
    }

    function transfer(address to, uint256 val) external returns (bool) {
        require(balanceOf[msg.sender] >= val, "BAL");
        balanceOf[msg.sender] -= val;
        balanceOf[to] += val;
        return true;
    }

    function transferFrom(address from, address to, uint256 val) external returns (bool) {
        require(balanceOf[from] >= val, "BAL");
        require(allowance[from][msg.sender] >= val, "ALLOW");
        allowance[from][msg.sender] -= val;
        balanceOf[from] -= val;
        balanceOf[to] += val;
        return true;
    }
}

contract MockOracleRegistry {
    struct Entry { uint256 mult; bool paused; }
    mapping(address => Entry) public entries;

    function setOracleParams(address token, uint256 mult, bool paused) external {
        entries[token] = Entry(mult, paused);
    }

    function getOracleParams(address token) external view returns (uint256, bool) {
        Entry memory e = entries[token];
        return (e.mult == 0 ? 1e18 : e.mult, e.paused);
    }
}

contract MockChainlinkFeed {
    uint80 public roundId = 1;
    int256 public answer;
    uint256 public updatedAt;
    uint80 public answeredInRound = 1;

    constructor(int256 _answer, uint256 _updatedAt) {
        answer = _answer;
        updatedAt = _updatedAt;
    }

    function setRound(uint80 _rid, int256 _ans, uint256 _upd, uint80 _ansIn) external {
        roundId = _rid;
        answer = _ans;
        updatedAt = _upd;
        answeredInRound = _ansIn;
    }

    function latestRoundData() external view returns (uint80, int256, uint256, uint256, uint80) {
        return (roundId, answer, updatedAt, updatedAt, answeredInRound);
    }
}

contract MockAaveV3Pool {
    mapping(address => uint256) public collateralBase;
    mapping(address => uint256) public debtBase;
    mapping(address => uint256) public hfWad;
    uint256 public liqThreshold = 7800;

    function setUser(address user, uint256 colBase, uint256 debt, uint256 hf) external {
        collateralBase[user] = colBase;
        debtBase[user] = debt;
        hfWad[user] = hf;
    }

    function getUserAccountData(address user)
        external
        view
        returns (uint256, uint256, uint256, uint256, uint256, uint256)
    {
        return (collateralBase[user], debtBase[user], 0, liqThreshold, 7000, hfWad[user]);
    }

    function repay(address asset, uint256 amount, uint256, address onBehalfOf) external returns (uint256) {
        MockERC20(asset).transferFrom(msg.sender, address(this), amount);
        uint256 debtUsd8 = debtBase[onBehalfOf];
        uint256 repayUsd8 = amount * 100; // 6 dec USDC -> 8 dec Aave Base USD
        uint256 newDebt = debtUsd8 > repayUsd8 ? (debtUsd8 - repayUsd8) : 0;
        debtBase[onBehalfOf] = newDebt;
        if (newDebt == 0) {
            hfWad[onBehalfOf] = type(uint256).max;
        } else {
            // effectiveCollateral * 1e18 / newDebt
            hfWad[onBehalfOf] = ((collateralBase[onBehalfOf] * liqThreshold) / 10000) * 1e18 / newDebt;
        }
        return amount;
    }
}

contract MockAerodromeRouter {
    struct ExactInputSingleParams {
        address tokenIn;
        address tokenOut;
        int24 tickSpacing;
        address recipient;
        uint256 deadline;
        uint256 amountIn;
        uint256 amountOutMinimum;
        uint160 sqrtPriceLimitX96;
    }

    int24 public expectedTickSpacing = 10;
    uint256 public forcedPriceNumerator = 0;   // if >0, out = amountIn * forcedPriceNumerator / forcedPriceDenominator
    uint256 public forcedPriceDenominator = 1;
    address public reenterTarget;
    bytes public reenterCalldata;
    bool public lastReenterOk;
    bytes4 public lastReenterErrSelector;
    bool public bubbleReenterRevert = true;

    function setForcedRatio(uint256 num, uint256 den) external {
        forcedPriceNumerator = num;
        forcedPriceDenominator = den;
    }

    function setReentrancyAttack(address target, bytes calldata cd, bool bubble) external {
        reenterTarget = target;
        reenterCalldata = cd;
        bubbleReenterRevert = bubble;
    }

    function exactInputSingle(ExactInputSingleParams calldata params) external payable returns (uint256 amountOut) {
        require(params.tickSpacing == expectedTickSpacing, "WRONG_TICK_SPACING");
        MockERC20(params.tokenIn).transferFrom(msg.sender, address(this), params.amountIn);

        if (reenterTarget != address(0)) {
            (bool ok, bytes memory ret) = reenterTarget.call(reenterCalldata);
            lastReenterOk = ok;
            if (!ok && ret.length >= 4) {
                bytes4 sel;
                assembly { sel := mload(add(ret, 32)) }
                lastReenterErrSelector = sel;
            }
            if (!ok && bubbleReenterRevert) {
                assembly { revert(add(ret, 32), mload(ret)) }
            }
        }

        if (forcedPriceNumerator > 0) {
            amountOut = (params.amountIn * forcedPriceNumerator) / forcedPriceDenominator;
        } else {
            // Default exact $154.00/B20 swap scaling (USDC 6 dec <-> B20 8 dec)
            if (MockERC20(params.tokenIn).decimals() == 6) {
                // Buy: amountIn USDC (6 dec) -> out B20 (8 dec) at $154.00
                amountOut = (params.amountIn * 100 * 1e8) / 154e8;
            } else {
                // Sell: amountIn B20 (8 dec) -> out USDC (6 dec) at $160.00
                amountOut = (params.amountIn * 160e8) / (100 * 1e8);
            }
        }
        require(amountOut >= params.amountOutMinimum, "SLIPPAGE_MIN_OUT");
        MockERC20(params.tokenOut).transfer(params.recipient, amountOut);
    }
}
`;

function compileMocks() {
  const input = {
    language: "Solidity",
    sources: { "TestMocks.sol": { content: TEST_MOCKS_SOL } },
    settings: {
      evmVersion: "cancun",
      optimizer: { enabled: true, runs: 200 },
      outputSelection: { "*": { "*": ["abi", "evm.bytecode.object"] } },
    },
  };
  const out = JSON.parse(solc.compile(JSON.stringify(input)));
  const errs = (out.errors || []).filter((e) => e.severity === "error");
  if (errs.length) throw new Error(errs.map((e) => e.formattedMessage).join("\n"));
  return out.contracts["TestMocks.sol"];
}

const MOCKS = compileMocks();
const MANDATE_IFACE = new ethers.Interface(mandateArtifact.abi);
const AERO_ROUTER_IFACE = new ethers.Interface(MOCKS.MockAerodromeRouter.abi);
const ERC20_IFACE = new ethers.Interface(MOCKS.MockERC20.abi);

function erc8021SuffixBytes(code = "bc_guardedstock") {
  const ascii = Buffer.from(code, "ascii");
  const magic = Buffer.from("80218021802180218021802180218021", "hex");
  return Buffer.concat([ascii, Buffer.from([ascii.length, 0x00]), magic]);
}

async function setupEvmHarness() {
  const common = createCustomCommon({ chainId: 8453, defaultHardfork: Hardfork.Cancun }, Mainnet);
  const vm = await createVM({ common });

  const govSk = ethers.keccak256(Buffer.from("evm-test-gov-v1"));
  const ownerSk = ethers.keccak256(Buffer.from("test-suite-ephemeral-owner-v1"));
  const agentSk = ethers.keccak256(Buffer.from("test-suite-ephemeral-agent-v1"));
  const attackerSk = ethers.keccak256(Buffer.from("test-suite-ephemeral-attacker-v1"));

  const govW = new ethers.Wallet(govSk);
  const ownerW = new ethers.Wallet(ownerSk);
  const agentW = new ethers.Wallet(agentSk);
  const attackerW = new ethers.Wallet(attackerSk);

  const nonces = new Map();
  for (const w of [govW, ownerW, agentW, attackerW]) {
    await vm.stateManager.putAccount(createAddressFromString(w.address), new Account(0n, 10n ** 21n));
    nonces.set(w.address, 0n);
  }

  const blockTs = BigInt(1_795_000_000);
  const block = createBlock(
    {
      header: {
        number: 64_805_327n,
        timestamp: blockTs,
        gasLimit: 30_000_000n,
        baseFeePerGas: 1_000_000n,
        coinbase: govW.address,
      },
    },
    { common }
  );

  async function sendTx(sk, fromAddr, toAddr, dataHexOrBuf) {
    const n = nonces.get(fromAddr);
    nonces.set(fromAddr, n + 1n);
    const dataBuf =
      typeof dataHexOrBuf === "string"
        ? hexToBytes(dataHexOrBuf.startsWith("0x") ? dataHexOrBuf : "0x" + dataHexOrBuf)
        : dataHexOrBuf;
    const txParams = {
      nonce: n,
      gasPrice: 1_000_000_000n,
      gasLimit: 8_000_000n,
      data: dataBuf,
    };
    if (toAddr) txParams.to = toAddr;
    const tx = createLegacyTx(txParams, { common }).sign(hexToBytes(sk));
    return runTx(vm, { tx, block });
  }

  async function deployMock(name, args = []) {
    const m = MOCKS[name];
    const iface = new ethers.Interface(m.abi);
    const data = "0x" + m.evm.bytecode.object + iface.encodeDeploy(args).slice(2);
    const res = await sendTx(govSk, govW.address, null, data);
    assert.equal(res.execResult.exceptionError, undefined, `Failed deploying ${name}`);
    return { address: ethers.getAddress(res.createdAddress.toString()), iface };
  }

  async function viewCall(toAddr, iface, fn, args = []) {
    const cd = iface.encodeFunctionData(fn, args);
    const r = await vm.evm.runCall({
      to: createAddressFromString(toAddr),
      caller: createAddressFromString("0x000000000000000000000000000000000000bEEF"),
      data: hexToBytes(cd),
      block,
    });
    assert.equal(r.execResult.exceptionError, undefined, `View call ${fn} reverted`);
    return iface.decodeFunctionResult(fn, bytesToHex(r.execResult.returnValue));
  }

  const usdc = await deployMock("MockERC20", ["USD Coin", "USDC", 6]);
  const nvdac = await deployMock("MockERC20", ["NVIDIA Corporation", "NVDAc", 8]);
  const registry = await deployMock("MockOracleRegistry");
  const officialFeed = await deployMock("MockChainlinkFeed", [154_0000_0000n, blockTs - 30n]);
  const fakeFeed = await deployMock("MockChainlinkFeed", [9999_0000_0000n, blockTs - 5n]);
  const aavePool = await deployMock("MockAaveV3Pool");
  const aeroRouter = await deployMock("MockAerodromeRouter");

  const mandateDeployData =
    mandateArtifact.bytecode +
    MANDATE_IFACE.encodeDeploy([
      registry.address,
      usdc.address,
      aavePool.address,
      [aeroRouter.address],
      [nvdac.address],
      [officialFeed.address],
    ]).slice(2);
  const mDepRes = await sendTx(govSk, govW.address, null, mandateDeployData);
  assert.equal(mDepRes.execResult.exceptionError, undefined, "StockGuardMandate deploy failed");
  const mandateAddr = ethers.getAddress(mDepRes.createdAddress.toString());

  // Seed balances: owner has $1,000 USDC & 5.0 NVDAc; router has $10,000 USDC & 50.0 NVDAc
  const seedCalls = [
    [usdc, "mint", [ownerW.address, 1_000_000_000n]],
    [nvdac, "mint", [ownerW.address, 500_000_000n]],
    [usdc, "mint", [aeroRouter.address, 10_000_000_000n]],
    [nvdac, "mint", [aeroRouter.address, 5_000_000_000n]],
    [registry, "setOracleParams", [nvdac.address, 10n ** 18n, false]],
  ];
  for (const [c, fn, args] of seedCalls) {
    const r = await sendTx(govSk, govW.address, c.address, c.iface.encodeFunctionData(fn, args));
    assert.equal(r.execResult.exceptionError, undefined);
  }
  // Owner approves StockGuardMandate for USDC & NVDAc
  for (const tok of [usdc, nvdac]) {
    const r = await sendTx(
      ownerSk,
      ownerW.address,
      tok.address,
      tok.iface.encodeFunctionData("approve", [mandateAddr, ethers.MaxUint256])
    );
    assert.equal(r.execResult.exceptionError, undefined);
  }

  function signEip712Mandate(m) {
    const domain = {
      name: "GuardedStockMandate",
      version: "1",
      chainId: 8453,
      verifyingContract: mandateAddr,
    };
    const types = {
      StockMandate: [
        { name: "owner", type: "address" },
        { name: "agent", type: "address" },
        { name: "maxSingleTradeUsdc", type: "uint256" },
        { name: "maxDailySpendUsdc", type: "uint256" },
        { name: "maxNavPremiumBps", type: "int256" },
        { name: "maxSlippageBps", type: "uint256" },
        { name: "minHealthFactorWad", type: "uint256" },
        { name: "maxOracleStalenessSec", type: "uint256" },
        { name: "validUntil", type: "uint256" },
        { name: "nonce", type: "uint256" },
      ],
    };
    return ownerW.signTypedData(domain, types, m);
  }

  function signEip712Intent(intent) {
    const domain = {
      name: "GuardedStockMandate",
      version: "1",
      chainId: 8453,
      verifyingContract: mandateAddr,
    };
    const types = {
      ExecutionIntent: [
        { name: "mandateDigest", type: "bytes32" },
        { name: "b20Token", type: "address" },
        { name: "navFeed", type: "address" },
        { name: "router", type: "address" },
        { name: "isBuy", type: "bool" },
        { name: "usdcAmount", type: "uint256" },
        { name: "minOutOrMaxIn", type: "uint256" },
        { name: "quotedPriceE8", type: "uint256" },
        { name: "slippageBps", type: "uint256" },
        { name: "deadline", type: "uint256" },
        { name: "intentNonce", type: "uint256" },
      ],
    };
    return agentW.signTypedData(domain, types, intent);
  }

  function decodeRevertSelector(res) {
    const rv = res.execResult.returnValue;
    if (!rv || rv.length < 4) return "EMPTY_REVERT";
    return "0x" + Buffer.from(rv.slice(0, 4)).toString("hex");
  }

  function errSel(name) {
    const fragment = MANDATE_IFACE.getError(name);
    return fragment.selector.toLowerCase();
  }

  return {
    vm,
    blockTs,
    govSk,
    govW,
    ownerSk,
    ownerW,
    agentSk,
    agentW,
    attackerSk,
    attackerW,
    usdc,
    nvdac,
    registry,
    officialFeed,
    fakeFeed,
    aavePool,
    aeroRouter,
    mandateAddr,
    sendTx,
    viewCall,
    signEip712Mandate,
    signEip712Intent,
    decodeRevertSelector,
    errSel,
  };
}

function makeBaseMandate(h, overrides = {}) {
  return {
    owner: h.ownerW.address,
    agent: h.agentW.address,
    maxSingleTradeUsdc: 25_000_000n,
    maxDailySpendUsdc: 50_000_000n,
    maxNavPremiumBps: 120n,
    maxSlippageBps: 40n,
    minHealthFactorWad: 1_650_000_000_000_000_000n,
    maxOracleStalenessSec: 86_400n,
    validUntil: h.blockTs + 3600n,
    nonce: 1n,
    ...overrides,
  };
}

test("Real Cancun EVM: Buy happy path with ERC-8021 suffix, balance deltas & approve(0) cleanup", async () => {
  const h = await setupEvmHarness();
  const m = makeBaseMandate(h);
  const mSig = await h.signEip712Mandate(m);
  const [mDigest] = await h.viewCall(h.mandateAddr, MANDATE_IFACE, "mandateDigest", [m]);

  const usdcIn = 15_400_000n; // $15.40 -> exact 0.10000000 NVDAc at $154.00
  const minB20Out = 9_950_000n;
  const intent = {
    mandateDigest: mDigest,
    b20Token: h.nvdac.address,
    navFeed: h.officialFeed.address,
    router: h.aeroRouter.address,
    isBuy: true,
    usdcAmount: usdcIn,
    minOutOrMaxIn: minB20Out,
    quotedPriceE8: 154_0000_0000n,
    slippageBps: 25n,
    deadline: h.blockTs + 600n,
    intentNonce: 101n,
  };
  const iSig = await h.signEip712Intent(intent);
  const routerCd = AERO_ROUTER_IFACE.encodeFunctionData("exactInputSingle", [
    {
      tokenIn: h.usdc.address,
      tokenOut: h.nvdac.address,
      tickSpacing: 10,
      recipient: h.mandateAddr,
      deadline: h.blockTs + 600n,
      amountIn: usdcIn,
      amountOutMinimum: minB20Out,
      sqrtPriceLimitX96: 0n,
    },
  ]);

  const rawSwapCd = MANDATE_IFACE.encodeFunctionData("executeGuardedSwap", [m, mSig, intent, iSig, routerCd]);
  const attributedBytes = Buffer.concat([
    Buffer.from(rawSwapCd.slice(2), "hex"),
    erc8021SuffixBytes("bc_guardedstock"),
  ]);

  const [usdcBefore] = await h.viewCall(h.usdc.address, h.usdc.iface, "balanceOf", [h.ownerW.address]);
  const [b20Before] = await h.viewCall(h.nvdac.address, h.nvdac.iface, "balanceOf", [h.ownerW.address]);

  const txRes = await h.sendTx(h.agentSk, h.agentW.address, h.mandateAddr, attributedBytes);
  assert.equal(txRes.execResult.exceptionError, undefined, "executeGuardedSwap must succeed");

  const [usdcAfter] = await h.viewCall(h.usdc.address, h.usdc.iface, "balanceOf", [h.ownerW.address]);
  const [b20After] = await h.viewCall(h.nvdac.address, h.nvdac.iface, "balanceOf", [h.ownerW.address]);
  assert.equal(usdcBefore - usdcAfter, 15_400_000n);
  assert.equal(b20After - b20Before, 10_000_000n); // exact 0.10 NVDAc (8 dec)

  // Verify approve(0) cleanup
  const [remAllow] = await h.viewCall(h.usdc.address, h.usdc.iface, "allowance", [h.mandateAddr, h.aeroRouter.address]);
  assert.equal(remAllow, 0n);

  // Verify GuardedSwapExecuted event had hasErc8021Attribution = true
  const logs = txRes.execResult.logs;
  const parsedLog = MANDATE_IFACE.parseLog({ topics: logs[logs.length - 1][1].map(bytesToHex), data: bytesToHex(logs[logs.length - 1][2]) });
  assert.equal(parsedLog.name, "GuardedSwapExecuted");
  assert.equal(parsedLog.args.hasErc8021Attribution, true);
  assert.equal(parsedLog.args.b20AmountDelta, 10_000_000n);
});

test("Real Cancun EVM [C3]: Rejects fake navFeed & post-swap high-premium/slippage fill when Agent lies", async () => {
  const h = await setupEvmHarness();
  const m = makeBaseMandate(h);
  const mSig = await h.signEip712Mandate(m);
  const [mDigest] = await h.viewCall(h.mandateAddr, MANDATE_IFACE, "mandateDigest", [m]);

  // 1. Rogue non-governance caller cannot call setNavFeed
  const unauthRes = await h.sendTx(
    h.attackerSk,
    h.attackerW.address,
    h.mandateAddr,
    MANDATE_IFACE.encodeFunctionData("setNavFeed", [h.nvdac.address, h.fakeFeed.address])
  );
  assert.ok(unauthRes.execResult.exceptionError);
  assert.equal(h.decodeRevertSelector(unauthRes), h.errSel("UnauthorizedCaller"));

  // 2. Rogue Agent passes fakeFeed ($9999) in ExecutionIntent -> blocked by NavFeedMismatch
  const badFeedIntent = {
    mandateDigest: mDigest,
    b20Token: h.nvdac.address,
    navFeed: h.fakeFeed.address,
    router: h.aeroRouter.address,
    isBuy: true,
    usdcAmount: 15_400_000n,
    minOutOrMaxIn: 1n,
    quotedPriceE8: 154_0000_0000n,
    slippageBps: 25n,
    deadline: h.blockTs + 600n,
    intentNonce: 201n,
  };
  const badFeedSig = await h.signEip712Intent(badFeedIntent);
  const dummyAero = AERO_ROUTER_IFACE.encodeFunctionData("exactInputSingle", [
    {
      tokenIn: h.usdc.address,
      tokenOut: h.nvdac.address,
      tickSpacing: 10,
      recipient: h.mandateAddr,
      deadline: h.blockTs + 600n,
      amountIn: 15_400_000n,
      amountOutMinimum: 1n,
      sqrtPriceLimitX96: 0n,
    },
  ]);
  const res1 = await h.sendTx(
    h.agentSk,
    h.agentW.address,
    h.mandateAddr,
    MANDATE_IFACE.encodeFunctionData("executeGuardedSwap", [m, mSig, badFeedIntent, badFeedSig, dummyAero])
  );
  assert.ok(res1.execResult.exceptionError);
  assert.equal(h.decodeRevertSelector(res1), h.errSel("NavFeedMismatch"));

  // 3. Rogue Agent uses REAL officialFeed & lies quotedPriceE8 = navPriceE8 & minOutOrMaxIn = 1 wei,
  //    while router fills at +500 bps above NAV ($161.70/B20) -> _settleRouterSwap MUST revert NavPremiumExceeded!
  // At $161.70 per B20, 15_400_000 USDC gives (15.40 / 161.70) * 1e8 = 9_523_809 wei B20
  await h.sendTx(
    h.govSk,
    h.govW.address,
    h.aeroRouter.address,
    h.aeroRouter.iface.encodeFunctionData("setForcedRatio", [9_523_809n, 15_400_000n])
  );
  const liarIntent = {
    ...badFeedIntent,
    navFeed: h.officialFeed.address,
    intentNonce: 202n,
  };
  const liarSig = await h.signEip712Intent(liarIntent);
  const res2 = await h.sendTx(
    h.agentSk,
    h.agentW.address,
    h.mandateAddr,
    MANDATE_IFACE.encodeFunctionData("executeGuardedSwap", [m, mSig, liarIntent, liarSig, dummyAero])
  );
  assert.ok(res2.execResult.exceptionError);
  assert.equal(h.decodeRevertSelector(res2), h.errSel("NavPremiumExceeded"));
});

test("Real Cancun EVM [C4]: Sell path (isBuy=false) succeeds even after daily buy budget is 100% exhausted", async () => {
  const h = await setupEvmHarness();
  // Daily buy cap = $20 USDC, single cap = $20 USDC
  const m = makeBaseMandate(h, { maxSingleTradeUsdc: 20_000_000n, maxDailySpendUsdc: 20_000_000n });
  const mSig = await h.signEip712Mandate(m);
  const [mDigest] = await h.viewCall(h.mandateAddr, MANDATE_IFACE, "mandateDigest", [m]);

  // Step 1: Buy $20.00 USDC worth -> exhausts 100% of dailyUsdcSpent ($20/$20)
  const buyIntent = {
    mandateDigest: mDigest,
    b20Token: h.nvdac.address,
    navFeed: h.officialFeed.address,
    router: h.aeroRouter.address,
    isBuy: true,
    usdcAmount: 20_000_000n,
    minOutOrMaxIn: 12_900_000n,
    quotedPriceE8: 154_0000_0000n,
    slippageBps: 40n,
    deadline: h.blockTs + 600n,
    intentNonce: 301n,
  };
  const buySig = await h.signEip712Intent(buyIntent);
  const buyRouterCd = AERO_ROUTER_IFACE.encodeFunctionData("exactInputSingle", [
    {
      tokenIn: h.usdc.address,
      tokenOut: h.nvdac.address,
      tickSpacing: 10,
      recipient: h.ownerW.address,
      deadline: h.blockTs + 600n,
      amountIn: 20_000_000n,
      amountOutMinimum: 12_900_000n,
      sqrtPriceLimitX96: 0n,
    },
  ]);
  const buyRes = await h.sendTx(
    h.agentSk,
    h.agentW.address,
    h.mandateAddr,
    MANDATE_IFACE.encodeFunctionData("executeGuardedSwap", [m, mSig, buyIntent, buySig, buyRouterCd])
  );
  assert.equal(buyRes.execResult.exceptionError, undefined);

  const dayBucket = h.blockTs / 86_400n;
  const [spentAfterBuy] = await h.viewCall(h.mandateAddr, MANDATE_IFACE, "dailyUsdcSpent", [h.ownerW.address, dayBucket]);
  assert.equal(spentAfterBuy, 20_000_000n);

  // Step 2: Sell 0.50 NVDAc (50_000_000 in 8 dec) -> $80.00 USDC (4x larger than $20 maxSingleTradeUsdc!) at +390 bps above NAV ($160.00)
  const sellB20In = 50_000_000n;
  const minUsdcOut = 79_600_000n; // $79.60 USDC (6 dec)
  const sellIntent = {
    mandateDigest: mDigest,
    b20Token: h.nvdac.address,
    navFeed: h.officialFeed.address,
    router: h.aeroRouter.address,
    isBuy: false,
    usdcAmount: minUsdcOut,     // 6 dec min USDC expected
    minOutOrMaxIn: sellB20In,   // 8 dec exact B20 in
    quotedPriceE8: 160_0000_0000n,
    slippageBps: 30n,
    deadline: h.blockTs + 600n,
    intentNonce: 302n,
  };
  const sellSig = await h.signEip712Intent(sellIntent);
  const sellRouterCd = AERO_ROUTER_IFACE.encodeFunctionData("exactInputSingle", [
    {
      tokenIn: h.nvdac.address,
      tokenOut: h.usdc.address,
      tickSpacing: 10,
      recipient: h.mandateAddr,
      deadline: h.blockTs + 600n,
      amountIn: sellB20In,
      amountOutMinimum: minUsdcOut,
      sqrtPriceLimitX96: 0n,
    },
  ]);
  const [usdcPreSell] = await h.viewCall(h.usdc.address, h.usdc.iface, "balanceOf", [h.ownerW.address]);
  const [b20PreSell] = await h.viewCall(h.nvdac.address, h.nvdac.iface, "balanceOf", [h.ownerW.address]);

  const sellRes = await h.sendTx(
    h.agentSk,
    h.agentW.address,
    h.mandateAddr,
    MANDATE_IFACE.encodeFunctionData("executeGuardedSwap", [m, mSig, sellIntent, sellSig, sellRouterCd])
  );
  assert.equal(sellRes.execResult.exceptionError, undefined, "Sell path must succeed even when daily buy cap is exhausted");

  const [usdcPostSell] = await h.viewCall(h.usdc.address, h.usdc.iface, "balanceOf", [h.ownerW.address]);
  const [b20PostSell] = await h.viewCall(h.nvdac.address, h.nvdac.iface, "balanceOf", [h.ownerW.address]);
  assert.equal(b20PreSell - b20PostSell, 50_000_000n);
  assert.equal(usdcPostSell - usdcPreSell, 80_000_000n); // $80.00 USDC received

  // dailyUsdcSpent must remain unchanged (20_000_000) and b20 allowance cleaned to 0
  const [spentAfterSell] = await h.viewCall(h.mandateAddr, MANDATE_IFACE, "dailyUsdcSpent", [h.ownerW.address, dayBucket]);
  assert.equal(spentAfterSell, 20_000_000n);
  const [b20Allow] = await h.viewCall(h.nvdac.address, h.nvdac.iface, "allowance", [h.mandateAddr, h.aeroRouter.address]);
  assert.equal(b20Allow, 0n);
});

test("Real Cancun EVM: Aave rescue zero-amount, nonce replay protection & router reentrancy guard", async () => {
  const h = await setupEvmHarness();
  const m = makeBaseMandate(h, { maxSingleTradeUsdc: 250_000_000n, maxDailySpendUsdc: 1_000_000_000n });
  const mSig = await h.signEip712Mandate(m);
  const [mDigest] = await h.viewCall(h.mandateAddr, MANDATE_IFACE, "mandateDigest", [m]);

  // Seed unhealthy Aave position: $1,200 collateral * 0.78 LT = $936 eff collateral; $620 debt => HF = 1.5096x
  await h.sendTx(
    h.govSk,
    h.govW.address,
    h.aavePool.address,
    h.aavePool.iface.encodeFunctionData("setUser", [h.ownerW.address, 1200_0000_0000n, 620_0000_0000n, 1_509_677_419_354_838_709n])
  );

  // 1. Zero amount must revert ZeroAmount
  const zeroRes = await h.sendTx(
    h.agentSk,
    h.agentW.address,
    h.mandateAddr,
    MANDATE_IFACE.encodeFunctionData("executeAaveRescueRepay", [m, mSig, 0n, 900n])
  );
  assert.equal(h.decodeRevertSelector(zeroRes), h.errSel("ZeroAmount"));

  // 2. Valid partial rescue ($50 USDC) succeeds and restores HF from 1.509x -> 1.642x (still < 1.65x so replay would be tempting)
  const rescue1 = await h.sendTx(
    h.agentSk,
    h.agentW.address,
    h.mandateAddr,
    MANDATE_IFACE.encodeFunctionData("executeAaveRescueRepay", [m, mSig, 50_000_000n, 901n])
  );
  assert.equal(rescue1.execResult.exceptionError, undefined);

  // 3. Replaying same intentNonce 901 reverts IntentNonceUsed
  const replayRes = await h.sendTx(
    h.agentSk,
    h.agentW.address,
    h.mandateAddr,
    MANDATE_IFACE.encodeFunctionData("executeAaveRescueRepay", [m, mSig, 50_000_000n, 901n])
  );
  assert.equal(h.decodeRevertSelector(replayRes), h.errSel("IntentNonceUsed"));

  // 4. Reentrancy attack during router swap: first restore healthy HF so guardrail passes and router callback fires
  await h.sendTx(
    h.govSk,
    h.govW.address,
    h.aavePool.address,
    h.aavePool.iface.encodeFunctionData("setUser", [h.ownerW.address, 1200_0000_0000n, 400_0000_0000n, 2_340_000_000_000_000_000n])
  );
  const innerRescueCd = MANDATE_IFACE.encodeFunctionData("executeAaveRescueRepay", [m, mSig, 10_000_000n, 902n]);
  // 4a. Capture exact ReentrancyLocked selector when router swallows inner revert
  await h.sendTx(
    h.govSk,
    h.govW.address,
    h.aeroRouter.address,
    h.aeroRouter.iface.encodeFunctionData("setReentrancyAttack", [h.mandateAddr, innerRescueCd, false])
  );
  const attackIntent = {
    mandateDigest: mDigest,
    b20Token: h.nvdac.address,
    navFeed: h.officialFeed.address,
    router: h.aeroRouter.address,
    isBuy: true,
    usdcAmount: 15_400_000n,
    minOutOrMaxIn: 9_950_000n,
    quotedPriceE8: 154_0000_0000n,
    slippageBps: 25n,
    deadline: h.blockTs + 600n,
    intentNonce: 903n,
  };
  const attackSig = await h.signEip712Intent(attackIntent);
  const attackRouterCd = AERO_ROUTER_IFACE.encodeFunctionData("exactInputSingle", [
    {
      tokenIn: h.usdc.address,
      tokenOut: h.nvdac.address,
      tickSpacing: 10,
      recipient: h.mandateAddr,
      deadline: h.blockTs + 600n,
      amountIn: 15_400_000n,
      amountOutMinimum: 9_950_000n,
      sqrtPriceLimitX96: 0n,
    },
  ]);
  const reentNonBubble = await h.sendTx(
    h.agentSk,
    h.agentW.address,
    h.mandateAddr,
    MANDATE_IFACE.encodeFunctionData("executeGuardedSwap", [m, mSig, attackIntent, attackSig, attackRouterCd])
  );
  assert.equal(reentNonBubble.execResult.exceptionError, undefined);
  const [innerOk] = await h.viewCall(h.aeroRouter.address, h.aeroRouter.iface, "lastReenterOk", []);
  const [innerErr] = await h.viewCall(h.aeroRouter.address, h.aeroRouter.iface, "lastReenterErrSelector", []);
  assert.equal(innerOk, false);
  assert.equal(innerErr.toLowerCase(), h.errSel("ReentrancyLocked"));

  // 4b. When router bubbles revert, outer call reverts with RouterExecutionFailed
  await h.sendTx(
    h.govSk,
    h.govW.address,
    h.aeroRouter.address,
    h.aeroRouter.iface.encodeFunctionData("setReentrancyAttack", [h.mandateAddr, innerRescueCd, true])
  );
  const attackIntent2 = { ...attackIntent, intentNonce: 904n };
  const attackSig2 = await h.signEip712Intent(attackIntent2);
  const reentRes = await h.sendTx(
    h.agentSk,
    h.agentW.address,
    h.mandateAddr,
    MANDATE_IFACE.encodeFunctionData("executeGuardedSwap", [m, mSig, attackIntent2, attackSig2, attackRouterCd])
  );
  assert.ok(reentRes.execResult.exceptionError, "Reentrancy inside router callback must revert");
  assert.equal(h.decodeRevertSelector(reentRes), h.errSel("RouterExecutionFailed"));
});

test("Real Cancun EVM: Python-generated Buy, Sell & Aave Rescue calldata execute bit-for-bit in EVM", async () => {
  const h = await setupEvmHarness();
  const pyScript = `
import json, sys
sys.path.insert(0, "src")
sys.path.insert(0, ".")
from src.base_b20.crypto_abi import keccak256, private_key_to_address
from src.execution.mandate_guard import (
    ExecutionIntentData,
    MandateGuardEngine,
    StockMandateData,
    compute_aave_rescue_repay_usdc,
    compute_mandate_digest,
    sign_execution_intent,
    sign_mandate,
)
from src.execution.router_bankr_o1 import AerodromeSlipstreamRouter

mandate_addr = sys.argv[1]
usdc_addr = sys.argv[2]
b20_addr = sys.argv[3]
feed_addr = sys.argv[4]
router_addr = sys.argv[5]
block_ts = int(sys.argv[6])

owner_sk = keccak256(b"test-suite-ephemeral-owner-v1")
agent_sk = keccak256(b"test-suite-ephemeral-agent-v1")
owner_addr = private_key_to_address(owner_sk)
agent_addr = private_key_to_address(agent_sk)

import src.base_b20.constants as c
import src.execution.router_bankr_o1 as rbo
import src.execution.mandate_guard as mg
# Temporarily point constants to real deployed EVM test mock addresses
c.BASE_NATIVE_USDC = usdc_addr
rbo.BASE_NATIVE_USDC = usdc_addr
rbo.AERODROME_SLIPSTREAM_SWAP_ROUTER = router_addr
c.B20_EQUITY_CATALOG["NVDAc"] = type(c.B20_EQUITY_CATALOG["NVDAc"])(
    symbol="NVDAc", underlying_ticker="NVDA", company_name="NVIDIA Corporation",
    token_address=b20_addr, chainlink_nav_feed=feed_addr,
    aerodrome_cl_pool=c.B20_EQUITY_CATALOG["NVDAc"].aerodrome_cl_pool,
    secondary_pool=c.B20_EQUITY_CATALOG["NVDAc"].secondary_pool,
    isin="US67066G1040", adgm_isin="AE000A4AV8A0", sec_cik="0001045810",
    aerodrome_tick_spacing=10, pool_fee_bps=5,
)
rbo.B20_EQUITY_CATALOG = c.B20_EQUITY_CATALOG
mg.B20_EQUITY_CATALOG = c.B20_EQUITY_CATALOG

mandate = StockMandateData(
    owner=owner_addr, agent=agent_addr,
    max_single_trade_usdc=250_000_000, max_daily_spend_usdc=500_000_000,
    max_nav_premium_bps=120, max_slippage_bps=40,
    min_health_factor_wad=1_650_000_000_000_000_000,
    max_oracle_staleness_sec=86_400, valid_until=block_ts + 3600, nonce=7,
)
m_sig = sign_mandate(mandate, owner_sk, verifying_contract=mandate_addr)
m_digest = "0x" + compute_mandate_digest(mandate, verifying_contract=mandate_addr).hex()

router = AerodromeSlipstreamRouter()
buy_q, _ = router.quote_venues(
    symbol="NVDAc", usdc_amount_raw=15_400_000, aerodrome_spot_usd=154.0,
    aerodrome_tvl_usd=5_000_000.0, recipient=mandate_addr, deadline=block_ts + 600,
    is_buy=True, tick_spacing=10, pool_fee_ppm=300, slippage_tolerance_bps=25,
)
buy_intent = ExecutionIntentData(
    mandate_digest=m_digest, b20_token=b20_addr, nav_feed=feed_addr, router=router_addr,
    is_buy=True, usdc_amount=buy_q.usdc_amount_raw, min_out_or_max_in=buy_q.b20_amount_raw,
    quoted_price_e8=154_0000_0000, slippage_bps=35, deadline=block_ts + 600, intent_nonce=701,
)
buy_isig = sign_execution_intent(buy_intent, agent_sk, verifying_contract=mandate_addr)

engine = MandateGuardEngine(
    verifying_contract=mandate_addr,
    approved_routers={router_addr.lower()},
    trusted_nav_feeds={b20_addr.lower(): feed_addr.lower()},
)
buy_receipt = engine.evaluate_and_build(
    mandate=mandate, owner_mandate_sig=m_sig, intent=buy_intent, agent_intent_sig=buy_isig,
    router_calldata=buy_q.router_calldata, nav_price_e8=154_0000_0000,
    oracle_updated_at=block_ts - 20, oracle_paused=False,
    token_multiplier_wad=10**18, registry_multiplier_wad=10**18,
    request_headers={"CF-IPCountry": "SG"}, now_ts=block_ts,
)

sell_q, _ = router.quote_venues(
    symbol="NVDAc", usdc_amount_raw=1, aerodrome_spot_usd=160.0,
    aerodrome_tvl_usd=5_000_000.0, recipient=mandate_addr, deadline=block_ts + 600,
    is_buy=False, b20_amount_raw=25_000_000, tick_spacing=10, pool_fee_ppm=300, slippage_tolerance_bps=25,
)
sell_intent = ExecutionIntentData(
    mandate_digest=m_digest, b20_token=b20_addr, nav_feed=feed_addr, router=router_addr,
    is_buy=False, usdc_amount=sell_q.usdc_amount_raw, min_out_or_max_in=sell_q.b20_amount_raw,
    quoted_price_e8=160_0000_0000, slippage_bps=35, deadline=block_ts + 600, intent_nonce=702,
)
sell_isig = sign_execution_intent(sell_intent, agent_sk, verifying_contract=mandate_addr)
sell_receipt = engine.evaluate_and_build(
    mandate=mandate, owner_mandate_sig=m_sig, intent=sell_intent, agent_intent_sig=sell_isig,
    router_calldata=sell_q.router_calldata, nav_price_e8=154_0000_0000,
    oracle_updated_at=block_ts - 20, oracle_paused=False,
    token_multiplier_wad=10**18, registry_multiplier_wad=10**18,
    request_headers={"CF-IPCountry": "SG"}, now_ts=block_ts,
)

rescue_plan = compute_aave_rescue_repay_usdc(
    mandate=mandate, owner_sig_hex=m_sig, total_collateral_usd=1200.0,
    total_debt_usd=620.0, liquidation_threshold_bps=7800, intent_nonce=703,
)

print(json.dumps({
    "buy_cd": buy_receipt.attributed_calldata,
    "sell_cd": sell_receipt.attributed_calldata,
    "rescue_cd": rescue_plan.attributed_calldata,
    "sell_token_in_dec": sell_q.token_in_decimals,
    "sell_token_out_dec": sell_q.token_out_decimals,
    "sell_amount_in_raw": sell_q.amount_in_raw,
    "sell_min_out_raw": sell_q.min_amount_out_raw,
}))
`;
  const pyOut = execFileSync(
    "python3",
    [
      "-c",
      pyScript,
      h.mandateAddr,
      h.usdc.address,
      h.nvdac.address,
      h.officialFeed.address,
      h.aeroRouter.address,
      h.blockTs.toString(),
    ],
    { cwd: codeRoot, encoding: "utf8" }
  );
  const vecs = JSON.parse(pyOut);
  assert.equal(vecs.sell_token_in_dec, 8);
  assert.equal(vecs.sell_token_out_dec, 6);
  assert.equal(vecs.sell_amount_in_raw, 25_000_000);
  assert.ok(vecs.sell_min_out_raw >= 39_000_000 && vecs.sell_min_out_raw <= 40_000_000);

  // Execute Python-built Buy calldata directly in Cancun EVM
  const rBuy = await h.sendTx(h.agentSk, h.agentW.address, h.mandateAddr, vecs.buy_cd);
  assert.equal(rBuy.execResult.exceptionError, undefined, "Python buy calldata must execute cleanly in EVM");

  // Execute Python-built Sell calldata directly in Cancun EVM
  const rSell = await h.sendTx(h.agentSk, h.agentW.address, h.mandateAddr, vecs.sell_cd);
  assert.equal(rSell.execResult.exceptionError, undefined, "Python sell calldata must execute cleanly in EVM");

  // Set unhealthy Aave position & execute Python-built Rescue calldata directly in Cancun EVM
  await h.sendTx(
    h.govSk,
    h.govW.address,
    h.aavePool.address,
    h.aavePool.iface.encodeFunctionData("setUser", [h.ownerW.address, 1200_0000_0000n, 620_0000_0000n, 1_509_677_419_354_838_709n])
  );
  const rRescue = await h.sendTx(h.agentSk, h.agentW.address, h.mandateAddr, vecs.rescue_cd);
  assert.equal(rRescue.execResult.exceptionError, undefined, "Python rescue calldata must execute cleanly in EVM");
});

test("Real Cancun EVM: Guardrail reverts (EIP-2 high-s, oracle pause/desync/stale, low Aave HF, sell slippage)", async () => {
  const h = await setupEvmHarness();
  const m = makeBaseMandate(h, { maxSingleTradeUsdc: 25_000_000n, maxDailySpendUsdc: 50_000_000n });
  const mSig = await h.signEip712Mandate(m);
  const [mDigest] = await h.viewCall(h.mandateAddr, MANDATE_IFACE, "mandateDigest", [m]);

  const baseIntent = {
    mandateDigest: mDigest,
    b20Token: h.nvdac.address,
    navFeed: h.officialFeed.address,
    router: h.aeroRouter.address,
    isBuy: true,
    usdcAmount: 15_400_000n,
    minOutOrMaxIn: 9_950_000n,
    quotedPriceE8: 154_0000_0000n,
    slippageBps: 25n,
    deadline: h.blockTs + 600n,
    intentNonce: 801n,
  };
  const iSig = await h.signEip712Intent(baseIntent);
  const buyRouterCd = AERO_ROUTER_IFACE.encodeFunctionData("exactInputSingle", [
    {
      tokenIn: h.usdc.address,
      tokenOut: h.nvdac.address,
      tickSpacing: 10,
      recipient: h.mandateAddr,
      deadline: h.blockTs + 600n,
      amountIn: 15_400_000n,
      amountOutMinimum: 9_950_000n,
      sqrtPriceLimitX96: 0n,
    },
  ]);

  // 1. EIP-2 malleable high-s signature rejected
  const sigBytes = ethers.getBytes(mSig);
  const SECP256K1_N = 0xfffffffffffffffffffffffffffffffebaaedce6af48a03bbfd25e8cd0364141n;
  const s = BigInt("0x" + Buffer.from(sigBytes.slice(32, 64)).toString("hex"));
  const highS = (SECP256K1_N - s).toString(16).padStart(64, "0");
  const highV = sigBytes[64] === 27 ? "1c" : "1b";
  const malleableSig = "0x" + Buffer.from(sigBytes.slice(0, 32)).toString("hex") + highS + highV;
  const resMal = await h.sendTx(
    h.agentSk,
    h.agentW.address,
    h.mandateAddr,
    MANDATE_IFACE.encodeFunctionData("executeGuardedSwap", [m, malleableSig, baseIntent, iSig, buyRouterCd])
  );
  assert.equal(h.decodeRevertSelector(resMal), h.errSel("InvalidSignature"));

  // 2. Corporate action oracle pause blocks trade
  await h.sendTx(h.govSk, h.govW.address, h.registry.address, h.registry.iface.encodeFunctionData("setOracleParams", [h.nvdac.address, 10n ** 18n, true]));
  const resPause = await h.sendTx(
    h.agentSk,
    h.agentW.address,
    h.mandateAddr,
    MANDATE_IFACE.encodeFunctionData("executeGuardedSwap", [m, mSig, baseIntent, iSig, buyRouterCd])
  );
  assert.equal(h.decodeRevertSelector(resPause), h.errSel("OraclePausedCorporateAction"));

  // 3. Multiplier desync blocks trade
  await h.sendTx(h.govSk, h.govW.address, h.registry.address, h.registry.iface.encodeFunctionData("setOracleParams", [h.nvdac.address, 2n * 10n ** 18n, false]));
  const resDesync = await h.sendTx(
    h.agentSk,
    h.agentW.address,
    h.mandateAddr,
    MANDATE_IFACE.encodeFunctionData("executeGuardedSwap", [m, mSig, baseIntent, iSig, buyRouterCd])
  );
  assert.equal(h.decodeRevertSelector(resDesync), h.errSel("MultiplierDesync"));
  await h.sendTx(h.govSk, h.govW.address, h.registry.address, h.registry.iface.encodeFunctionData("setOracleParams", [h.nvdac.address, 10n ** 18n, false]));

  // 4. Stale Chainlink round blocks trade
  await h.sendTx(h.govSk, h.govW.address, h.officialFeed.address, h.officialFeed.iface.encodeFunctionData("setRound", [2n, 154_0000_0000n, h.blockTs - 90_000n, 2n]));
  const resStale = await h.sendTx(
    h.agentSk,
    h.agentW.address,
    h.mandateAddr,
    MANDATE_IFACE.encodeFunctionData("executeGuardedSwap", [m, mSig, baseIntent, iSig, buyRouterCd])
  );
  assert.equal(h.decodeRevertSelector(resStale), h.errSel("StaleNavOracle"));
  await h.sendTx(h.govSk, h.govW.address, h.officialFeed.address, h.officialFeed.iface.encodeFunctionData("setRound", [3n, 154_0000_0000n, h.blockTs - 10n, 3n]));

  // 5. Low Aave Health Factor blocks buy
  await h.sendTx(h.govSk, h.govW.address, h.aavePool.address, h.aavePool.iface.encodeFunctionData("setUser", [h.ownerW.address, 1200_0000_0000n, 620_0000_0000n, 1_500_000_000_000_000_000n]));
  const resHf = await h.sendTx(
    h.agentSk,
    h.agentW.address,
    h.mandateAddr,
    MANDATE_IFACE.encodeFunctionData("executeGuardedSwap", [m, mSig, baseIntent, iSig, buyRouterCd])
  );
  assert.equal(h.decodeRevertSelector(resHf), h.errSel("AaveHealthFactorTooLowForBuy"));

  // 6. Sell path slippage guard catches bad fill even if Agent set loose usdcAmount=1
  await h.sendTx(h.govSk, h.govW.address, h.aeroRouter.address, h.aeroRouter.iface.encodeFunctionData("setForcedRatio", [150_000_000n, 100_000_000n]));
  const sellBadFillIntent = {
    mandateDigest: mDigest,
    b20Token: h.nvdac.address,
    navFeed: h.officialFeed.address,
    router: h.aeroRouter.address,
    isBuy: false,
    usdcAmount: 1n,
    minOutOrMaxIn: 20_000_000n,
    quotedPriceE8: 160_0000_0000n,
    slippageBps: 25n,
    deadline: h.blockTs + 600n,
    intentNonce: 802n,
  };
  const sellBadSig = await h.signEip712Intent(sellBadFillIntent);
  const sellRouterCd = AERO_ROUTER_IFACE.encodeFunctionData("exactInputSingle", [
    {
      tokenIn: h.nvdac.address,
      tokenOut: h.usdc.address,
      tickSpacing: 10,
      recipient: h.mandateAddr,
      deadline: h.blockTs + 600n,
      amountIn: 20_000_000n,
      amountOutMinimum: 1n,
      sqrtPriceLimitX96: 0n,
    },
  ]);
  const resSellSlip = await h.sendTx(
    h.agentSk,
    h.agentW.address,
    h.mandateAddr,
    MANDATE_IFACE.encodeFunctionData("executeGuardedSwap", [m, mSig, sellBadFillIntent, sellBadSig, sellRouterCd])
  );
  assert.equal(h.decodeRevertSelector(resSellSlip), h.errSel("ActualSlippageExceeded"));
});
