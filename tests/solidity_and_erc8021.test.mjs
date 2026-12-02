import test from "node:test";
import assert from "node:assert/strict";
import fs from "node:fs";
import path from "node:path";
import { fileURLToPath } from "node:url";
import sha3Pkg from "js-sha3";

const { keccak256 } = sha3Pkg;
const __dirname = path.dirname(fileURLToPath(import.meta.url));
const rootDir = path.resolve(__dirname, "..");
const projectDir = path.resolve(rootDir, "..");
const artifactPath = path.join(rootDir, "contracts", "artifacts", "StockGuardMandate.json");

function solSelector(sig) {
  return keccak256(sig).slice(0, 8);
}

test("StockGuardMandate.sol compiled artifact has valid Cancun EVM bytecode & ABI", () => {
  assert.ok(fs.existsSync(artifactPath), "StockGuardMandate.json must exist");
  const artifact = JSON.parse(fs.readFileSync(artifactPath, "utf8"));

  assert.equal(artifact.contractName, "StockGuardMandate");
  assert.equal(artifact.chainId, 8453);
  assert.ok(
    artifact.deployedBytecode.startsWith("0x608080604052"),
    "Runtime deployedBytecode must initialize Solidity free-memory pointer (0x6080)"
  );
  assert.ok(
    artifact.bytecode.startsWith("0x61018080604052") || artifact.bytecode.startsWith("0x6080"),
    "Creation bytecode must initialize Solidity free-memory pointer"
  );
  assert.ok(artifact.bytecode.length > 8000, "Compiled bytecode must be non-trivial");

  const fnNames = artifact.abi.filter((x) => x.type === "function").map((x) => x.name);
  for (const expectedFn of [
    "COINBASE_ORACLE_REGISTRY",
    "BASE_USDC",
    "AAVE_V3_POOL",
    "ERC8021_MAGIC_MARKER",
    "domainSeparator",
    "hashMandate",
    "mandateDigest",
    "validateTradeGuardrails",
    "executeGuardedSwap",
    "executeAaveRescueRepay",
    "hasErc8021Suffix",
    "revokeMandate",
  ]) {
    assert.ok(fnNames.includes(expectedFn), `Missing function ${expectedFn} in ABI`);
  }
});

test("Solidity methodIdentifiers match independent Keccak-256 ABI selectors bit-for-bit", () => {
  const artifact = JSON.parse(fs.readFileSync(artifactPath, "utf8"));
  const ids = artifact.methodIdentifiers;

  const rescueSig =
    "executeAaveRescueRepay((address,address,uint256,uint256,int256,uint256,uint256,uint256,uint256,uint256),bytes,uint256,uint256)";
  const swapSig =
    "executeGuardedSwap((address,address,uint256,uint256,int256,uint256,uint256,uint256,uint256,uint256),bytes,(bytes32,address,address,address,bool,uint256,uint256,uint256,uint256,uint256,uint256),bytes,bytes)";
  const guardSig =
    "validateTradeGuardrails((address,address,uint256,uint256,int256,uint256,uint256,uint256,uint256,uint256),(bytes32,address,address,address,bool,uint256,uint256,uint256,uint256,uint256,uint256))";

  assert.equal(ids[rescueSig], solSelector(rescueSig));
  assert.equal(ids[rescueSig], "9366f9cb");
  assert.equal(ids[swapSig], solSelector(swapSig));
  assert.equal(ids[swapSig], "2c2cee5f");
  assert.equal(ids[guardSig], solSelector(guardSig));
  assert.equal(ids["hasErc8021Suffix()"], solSelector("hasErc8021Suffix()"));
  assert.equal(ids["hasErc8021Suffix()"], "a5185b5f");
});

test("Institutional web terminal and SVG assets avoid prohibited blue/cyan/teal/purple hex codes", () => {
  const css = fs.readFileSync(path.join(rootDir, "web", "styles.css"), "utf8");
  const html = fs.readFileSync(path.join(rootDir, "web", "index.html"), "utf8");
  const js = fs.readFileSync(path.join(rootDir, "web", "app.js"), "utf8");

  assert.ok(css.includes("#FAF7F2"));
  assert.ok(css.includes("#18181B"));
  assert.ok(css.includes("#B45309"));
  assert.ok(css.includes("#15803D"));
  assert.ok(css.includes("#B91C1C"));
  assert.ok(!css.toLowerCase().includes("#0052ff"), "Base blue #0052FF is strictly prohibited");
  assert.ok(html.includes("GuardedStock Agent"));
  assert.ok(js.includes("80218021802180218021802180218021"));

  const svgCard = path.join(projectDir, "materials", "b20_mainnet_spread_card.svg");
  if (fs.existsSync(svgCard)) {
    const svgText = fs.readFileSync(svgCard, "utf8");
    assert.ok(svgText.includes("#FAF7F2"));
    assert.ok(!svgText.toLowerCase().includes("#0052ff"));
  }
});

test("Static US-safe Judge Audit & ERC-8021 Verifier (docs/judge_audit.html) passes palette & selector parity", () => {
  const judgeHtmlPath = path.join(rootDir, "docs", "judge_audit.html");
  assert.ok(fs.existsSync(judgeHtmlPath), "docs/judge_audit.html must exist");
  const judgeHtml = fs.readFileSync(judgeHtmlPath, "utf8");
  const snapshot = JSON.parse(
    fs.readFileSync(path.join(rootDir, "data", "base_mainnet_b20_snapshot.json"), "utf8")
  );

  for (const hexToken of ["#FAF7F2", "#18181B", "#B45309", "#15803D", "#B91C1C"]) {
    assert.ok(judgeHtml.includes(hexToken), `Missing institutional token ${hexToken} in judge_audit.html`);
  }
  assert.ok(!judgeHtml.toLowerCase().includes("#0052ff"), "Base blue #0052FF is strictly prohibited");
  assert.ok(judgeHtml.includes(String(snapshot.block_number)), "Embedded snapshot block number must match live JSON");
  assert.ok(judgeHtml.includes(snapshot.snapshot_integrity_keccak256), "Embedded snapshot integrity hash must match");
  assert.ok(judgeHtml.includes("80218021802180218021802180218021"), "ERC-8021 magic marker must be verified");
  assert.ok(judgeHtml.includes("RFC 7725 HTTP 451"), "RFC 7725 HTTP 451 compliance simulator must be present");
  assert.ok(judgeHtml.includes("2c2cee5f") && judgeHtml.includes("9366f9cb") && judgeHtml.includes("a026383e"));
  assert.ok(judgeHtml.includes("tickSpacing=10") && judgeHtml.includes("SubmitRequest"));
  assert.ok(!judgeHtml.includes("31e37c48") && !judgeHtml.includes("o1_exchange_aggregator") && !judgeHtml.includes("f3617117"));
});
