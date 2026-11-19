import fs from "node:fs";
import path from "node:path";
import { fileURLToPath } from "node:url";
import solc from "solc";

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const rootDir = path.resolve(__dirname, "..");
const contractPath = path.join(rootDir, "contracts", "StockGuardMandate.sol");
const source = fs.readFileSync(contractPath, "utf8");

const input = {
  language: "Solidity",
  sources: {
    "StockGuardMandate.sol": { content: source },
  },
  settings: {
    evmVersion: "cancun",
    viaIR: true,
    optimizer: { enabled: true, runs: 200 },
    outputSelection: {
      "*": {
        "*": ["abi", "evm.bytecode.object", "evm.deployedBytecode.object", "evm.methodIdentifiers"],
      },
    },
  },
};

const output = JSON.parse(solc.compile(JSON.stringify(input)));
const errors = (output.errors || []).filter((e) => e.severity === "error");
if (errors.length > 0) {
  for (const err of errors) {
    console.error(err.formattedMessage);
  }
  process.exit(1);
}

const contractOut = output.contracts["StockGuardMandate.sol"]["StockGuardMandate"];
const artifactDir = path.join(rootDir, "contracts", "artifacts");
fs.mkdirSync(artifactDir, { recursive: true });

const artifact = {
  contractName: "StockGuardMandate",
  compilerVersion: solc.version(),
  chainId: 8453,
  abi: contractOut.abi,
  methodIdentifiers: contractOut.evm.methodIdentifiers,
  bytecode: "0x" + contractOut.evm.bytecode.object,
  deployedBytecode: "0x" + contractOut.evm.deployedBytecode.object,
};

const outPath = path.join(artifactDir, "StockGuardMandate.json");
fs.writeFileSync(outPath, JSON.stringify(artifact, null, 2) + "\n", "utf8");
console.log(
  `[solc] Compiled StockGuardMandate (${solc.version()}) -> bytecode ${(artifact.bytecode.length - 2) / 2} bytes`
);
