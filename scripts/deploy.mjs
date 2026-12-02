#!/usr/bin/env node
/**
 * GuardedStock Agent — Contract Deployment & Verification Script.
 *
 * Modes:
 *   node scripts/deploy.mjs --network local-evm      (Default: deploys compiled Cancun bytecode in real @ethereumjs/vm, verifies constructor + state readbacks)
 *   node scripts/deploy.mjs --network base-sepolia   (Deploys to Base Sepolia Testnet using DEPLOYER_PRIVATE_KEY env var)
 *   node scripts/deploy.mjs --network base-mainnet   (Deploys to Base Mainnet using DEPLOYER_PRIVATE_KEY env var)
 *
 * Security: Zero hardcoded private keys. Live public network broadcasts strictly require
 * DEPLOYER_PRIVATE_KEY in environment variables.
 */

import fs from "node:fs";
import path from "node:path";
import { fileURLToPath } from "node:url";
import { ethers } from "ethers";
import { createVM, runTx } from "@ethereumjs/vm";
import { createCustomCommon, Mainnet, Hardfork } from "@ethereumjs/common";
import { createLegacyTx } from "@ethereumjs/tx";
import { Account, createAddressFromString, hexToBytes, bytesToHex } from "@ethereumjs/util";

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const codeDir = path.resolve(__dirname, "..");
const artifactPath = path.join(codeDir, "contracts", "artifacts", "StockGuardMandate.json");
const snapshotPath = path.join(codeDir, "data", "base_mainnet_b20_snapshot.json");

const AERODROME_SLIPSTREAM_ROUTER = "0xBE6D8f0d05cC4be24d5167a3eF062215bE6D18a5";

function parseArgs(argv) {
  const opts = { network: "local-evm", builderCode: process.env.BASE_BUILDER_CODE || "bc_guardedstock" };
  for (let i = 0; i < argv.length; i++) {
    if (argv[i] === "--network" && argv[i + 1]) {
      opts.network = argv[++i];
    } else if (argv[i] === "--builder-code" && argv[i + 1]) {
      opts.builderCode = argv[++i];
    }
  }
  return opts;
}

function encodeErc8021Schema0Suffix(code) {
  const ascii = Buffer.from(code, "ascii");
  const magic = Buffer.from("80218021802180218021802180218021", "hex");
  return Buffer.concat([ascii, Buffer.from([ascii.length, 0x00]), magic]);
}

function loadB20FeedPairs() {
  const snap = JSON.parse(fs.readFileSync(snapshotPath, "utf8"));
  const tokens = snap.stocks.map((s) => ethers.getAddress(s.token_address));
  const feeds = snap.stocks.map((s) => ethers.getAddress(s.chainlink_feed_address));
  const symbols = snap.stocks.map((s) => s.symbol);
  return { snap, tokens, feeds, symbols };
}

async function deployLocalEvm(artifact, builderCode) {
  const { snap, tokens, feeds, symbols } = loadB20FeedPairs();
  const common = createCustomCommon({ chainId: 8453, defaultHardfork: Hardfork.Cancun }, Mainnet);
  const vm = await createVM({ common });

  const deployerSk = ethers.keccak256(Buffer.from("GuardedStockAgent:EphemeralSandboxDeployer:v1"));
  const deployerWallet = new ethers.Wallet(deployerSk);
  const deployerAddr = createAddressFromString(deployerWallet.address);
  await vm.stateManager.putAccount(deployerAddr, new Account(0n, 10n ** 20n));

  const iface = new ethers.Interface(artifact.abi);
  const ctorArgs = [
    ethers.ZeroAddress, // uses COINBASE_ORACLE_REGISTRY
    ethers.ZeroAddress, // uses BASE_USDC
    ethers.ZeroAddress, // uses AAVE_V3_POOL
    [AERODROME_SLIPSTREAM_ROUTER],
    tokens,
    feeds,
  ];
  const deployCalldata = artifact.bytecode + iface.encodeDeploy(ctorArgs).slice(2);
  const tx = createLegacyTx(
    { nonce: 0n, gasPrice: 1_000_000_000n, gasLimit: 6_000_000n, data: deployCalldata },
    { common }
  ).sign(hexToBytes(deployerSk));

  const res = await runTx(vm, { tx });
  if (res.execResult.exceptionError) {
    throw new Error(`Local EVM deploy reverted: ${res.execResult.exceptionError.error}`);
  }
  const deployedAddr = ethers.getAddress(res.createdAddress.toString());

  // Verify on-EVM readbacks: trustedNavFeeds, approvedRouters, domainSeparator, hasErc8021Suffix
  const verifiedFeeds = {};
  for (let i = 0; i < tokens.length; i++) {
    const callData = iface.encodeFunctionData("trustedNavFeeds", [tokens[i]]);
    const r = await vm.evm.runCall({ to: res.createdAddress, caller: deployerAddr, data: hexToBytes(callData) });
    const [feedOut] = iface.decodeFunctionResult("trustedNavFeeds", bytesToHex(r.execResult.returnValue));
    verifiedFeeds[symbols[i]] = { b20Token: tokens[i], chainlinkNavFeed: ethers.getAddress(feedOut) };
    if (ethers.getAddress(feedOut) !== feeds[i]) {
      throw new Error(`trustedNavFeeds mismatch for ${symbols[i]}`);
    }
  }

  const routerCheckData = iface.encodeFunctionData("approvedRouters", [AERODROME_SLIPSTREAM_ROUTER]);
  const routerCheckRes = await vm.evm.runCall({
    to: res.createdAddress,
    caller: deployerAddr,
    data: hexToBytes(routerCheckData),
  });
  const [routerApproved] = iface.decodeFunctionResult("approvedRouters", bytesToHex(routerCheckRes.execResult.returnValue));

  const domRes = await vm.evm.runCall({
    to: res.createdAddress,
    caller: deployerAddr,
    data: hexToBytes(iface.encodeFunctionData("domainSeparator", [])),
  });
  const [domainSeparator] = iface.decodeFunctionResult("domainSeparator", bytesToHex(domRes.execResult.returnValue));

  const erc8021CheckData = Buffer.concat([
    Buffer.from(iface.encodeFunctionData("hasErc8021Suffix", []).slice(2), "hex"),
    encodeErc8021Schema0Suffix(builderCode),
  ]);
  const ercRes = await vm.evm.runCall({
    to: res.createdAddress,
    caller: deployerAddr,
    data: erc8021CheckData,
  });
  const [hasSuffix] = iface.decodeFunctionResult("hasErc8021Suffix", bytesToHex(ercRes.execResult.returnValue));
  if (!routerApproved || !hasSuffix) {
    throw new Error("Post-deploy EVM verification failed");
  }

  const manifest = {
    network: "local-evm",
    chainId: 8453,
    isLivePublicNetwork: false,
    deploymentStatus: "LOCAL_CANCUN_EVM_VERIFIED_AWAITING_PUBLIC_KEY_BROADCAST",
    contractName: "StockGuardMandate",
    compilerVersion: artifact.compilerVersion,
    deployerAddress: deployerWallet.address,
    contractAddress: deployedAddr,
    deployTxHash: bytesToHex(tx.hash()),
    gasUsed: res.totalGasSpent.toString(),
    domainSeparator,
    approvedRouters: [AERODROME_SLIPSTREAM_ROUTER],
    trustedNavFeeds: verifiedFeeds,
    erc8021BuilderCodeTested: builderCode,
    erc8021SuffixVerifiedOnEvm: hasSuffix,
    snapshotBlockReference: snap.block_number,
    verifiedAtUtc: new Date().toISOString(),
  };

  const outPath = path.join(codeDir, "data", "deployment_local_evm.json");
  fs.writeFileSync(outPath, JSON.stringify(manifest, null, 2) + "\n", "utf8");
  console.log(`[deploy:local-evm] Deployed & verified StockGuardMandate at ${deployedAddr} (gas=${res.totalGasSpent})`);
  console.log(`[deploy:local-evm] Manifest saved -> ${outPath}`);
}

async function deployLiveNetwork(network, artifact) {
  const privKey = (process.env.DEPLOYER_PRIVATE_KEY || "").trim();
  if (!privKey) {
    console.error(
      `[deploy:${network}] Refused: DEPLOYER_PRIVATE_KEY environment variable is required for live ${network} broadcast.`
    );
    console.error(
      `Example:\n  DEPLOYER_PRIVATE_KEY=0x... node scripts/deploy.mjs --network ${network}`
    );
    process.exit(1);
  }

  const isSepolia = network === "base-sepolia";
  const chainId = isSepolia ? 84532 : 8453;
  const rpcUrl = process.env.BASE_RPC_URL || (isSepolia ? "https://sepolia.base.org" : "https://mainnet.base.org");
  const provider = new ethers.JsonRpcProvider(rpcUrl, chainId);
  const wallet = new ethers.Wallet(privKey, provider);

  const { tokens, feeds } = loadB20FeedPairs();
  const registryOverride = process.env.REGISTRY_OVERRIDE || ethers.ZeroAddress;
  const usdcOverride = process.env.USDC_OVERRIDE || ethers.ZeroAddress;
  const aaveOverride = process.env.AAVE_POOL_OVERRIDE || ethers.ZeroAddress;
  const routerAddr = process.env.AERODROME_ROUTER_OVERRIDE || AERODROME_SLIPSTREAM_ROUTER;

  const factory = new ethers.ContractFactory(artifact.abi, artifact.bytecode, wallet);
  console.log(`[deploy:${network}] Broadcasting StockGuardMandate from ${wallet.address} to ${rpcUrl}...`);
  const contract = await factory.deploy(
    registryOverride,
    usdcOverride,
    aaveOverride,
    [routerAddr],
    isSepolia && !process.env.USE_MAINNET_FEEDS ? [] : tokens,
    isSepolia && !process.env.USE_MAINNET_FEEDS ? [] : feeds
  );
  const deployTx = contract.deploymentTransaction();
  const receipt = await deployTx.wait();
  const deployedAddr = await contract.getAddress();

  const outPath = path.join(codeDir, "data", `deployment_${network.replace("-", "_")}.json`);
  const manifest = {
    network,
    chainId,
    isLivePublicNetwork: true,
    deploymentStatus: "LIVE_ONCHAIN_DEPLOYED",
    contractName: "StockGuardMandate",
    compilerVersion: artifact.compilerVersion,
    deployerAddress: wallet.address,
    contractAddress: deployedAddr,
    deployTxHash: deployTx.hash,
    blockNumber: receipt.blockNumber,
    gasUsed: receipt.gasUsed.toString(),
    basescanUrl: isSepolia
      ? `https://sepolia.basescan.org/address/${deployedAddr}`
      : `https://basescan.org/address/${deployedAddr}`,
    verifiedAtUtc: new Date().toISOString(),
  };
  fs.writeFileSync(outPath, JSON.stringify(manifest, null, 2) + "\n", "utf8");
  console.log(`[deploy:${network}] Confirmed at ${deployedAddr} (tx=${deployTx.hash})`);
  console.log(`[deploy:${network}] Manifest saved -> ${outPath}`);
}

async function main() {
  const opts = parseArgs(process.argv.slice(2));
  if (!fs.existsSync(artifactPath)) {
    throw new Error(`Missing compiled artifact ${artifactPath}. Run 'npm run build:contracts' first.`);
  }
  const artifact = JSON.parse(fs.readFileSync(artifactPath, "utf8"));

  if (opts.network === "local-evm") {
    await deployLocalEvm(artifact, opts.builderCode);
  } else if (opts.network === "base-sepolia" || opts.network === "base-mainnet") {
    await deployLiveNetwork(opts.network, artifact);
  } else {
    console.error(`Unsupported network: ${opts.network}. Use local-evm, base-sepolia, or base-mainnet.`);
    process.exit(1);
  }
}

main().catch((err) => {
  console.error(err);
  process.exit(1);
});
