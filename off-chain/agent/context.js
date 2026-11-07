const fs = require("fs");
const path = require("path");
const { ethers } = require("ethers");
const { ROOT, getNode } = require("./config/nodes");

const TX = { gasPrice: 0 };
const ARTIFACT = path.join(__dirname, "../artifacts/contracts/HierarchicalAccessControl.sol/HierarchicalAccessControl.json");
const RUN_DIR = path.join(ROOT, ".runtime/hac");

function readArtifact() {
  if (!fs.existsSync(ARTIFACT)) throw new Error("Contract artifact missing; run npm run compile in off-chain");
  return JSON.parse(fs.readFileSync(ARTIFACT, "utf8"));
}

function deploymentPath(config) {
  const crypto = require("crypto");
  const suffix = crypto.createHash("sha256").update(config.configPath).digest("hex").slice(0, 12);
  return path.join(RUN_DIR, `deployment-${suffix}.json`);
}

async function connect(config, id, signing = false, deployed = true) {
  const node = getNode(config, id);
  const provider = new ethers.providers.JsonRpcProvider({ url: node.rpcUrl, timeout: 10000 }, config.chainId);
  const actual = Number(await provider.send("eth_chainId", []));
  if (actual !== config.chainId) throw new Error(`Chain ID mismatch for ${node.id}`);
  let wallet;
  if (signing) {
    const secret = fs.readFileSync(node.keyFile, "utf8").trim().replace(/^0x/, "");
    if (!/^[a-fA-F0-9]{64}$/.test(secret)) throw new Error(`Invalid signing key file for ${node.id}`);
    wallet = new ethers.Wallet(`0x${secret}`, provider);
    if (wallet.address.toLowerCase() !== node.address.toLowerCase()) throw new Error(`Signing key does not match ${node.id}'s configured address`);
  }
  let address = config.contractAddress;
  const saved = deploymentPath(config);
  if (fs.existsSync(saved)) {
    const deployment = JSON.parse(fs.readFileSync(saved, "utf8"));
    const genesis = await provider.getBlock(0);
    if (deployment.chainId === config.chainId && deployment.genesisHash === genesis.hash) address = deployment.address;
  }
  const ctx = { config, node, provider, wallet, address };
  if (deployed) {
    if (!address || await provider.getCode(address) === "0x") throw new Error("No contract at the configured address; run deploy for this network");
    ctx.contract = new ethers.Contract(address, readArtifact().abi, wallet || provider);
  }
  return ctx;
}

module.exports = { TX, ARTIFACT, RUN_DIR, readArtifact, deploymentPath, connect };
