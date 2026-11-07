const fs = require("fs");
const path = require("path");
const { ethers } = require("ethers");

const ROOT = path.resolve(__dirname, "../../..");

function loadNetwork(filename = process.env.HAC_NETWORK_CONFIG) {
  const configPath = filename
    ? path.resolve(filename)
    : path.join(ROOT, fs.existsSync(path.join(ROOT, "network.json")) ? "network.json" : "network.example.json");
  const config = JSON.parse(fs.readFileSync(configPath, "utf8"));
  if (!Number.isSafeInteger(config.chainId) || config.chainId < 1) throw new Error("Invalid chainId");
  if (!Array.isArray(config.nodes) || config.nodes.length === 0) throw new Error("No nodes configured");
  if (config.contractAddress && !ethers.utils.isAddress(config.contractAddress)) throw new Error("Invalid contractAddress");
  const ids = new Set();
  const addresses = new Set();
  const directories = new Set();
  const cryptoDirectories = new Set();
  for (const node of config.nodes) {
    for (const flag of ["joining", "retired"]) {
      if (node[flag] !== undefined && typeof node[flag] !== "boolean") throw new Error(`Invalid ${flag} flag for ${node.id}`);
    }
    const canonicalId = process.platform === "win32" ? String(node.id).toLowerCase() : node.id;
    if (!/^[A-Za-z][A-Za-z0-9_-]{0,63}$/.test(node.id || "") || node.id.toLowerCase() === "all" || ids.has(canonicalId)) throw new Error("Invalid or duplicate node ID");
    if (!ethers.utils.isAddress(node.address) || addresses.has(node.address.toLowerCase())) throw new Error("Invalid or duplicate node address");
    if (!Number.isSafeInteger(node.level) || node.level < 0) throw new Error(`Invalid level for ${node.id}`);
    const rpc = new URL(node.rpcUrl);
    if (!["http:", "https:"].includes(rpc.protocol) || rpc.username || rpc.password) throw new Error(`Invalid RPC URL for ${node.id}`);
    if (node.wsUrl) {
      const ws = new URL(node.wsUrl);
      if (!["ws:", "wss:"].includes(ws.protocol) || ws.username || ws.password) throw new Error(`Invalid WebSocket URL for ${node.id}`);
    }
    for (const field of ["dataDir", "keyFile", "cryptoKeyDir"]) {
      if (typeof node[field] !== "string" || !node[field]) throw new Error(`Missing ${field} for ${node.id}`);
      node[field] = path.resolve(path.dirname(configPath), node[field]);
    }
    const canonicalDir = process.platform === "win32" ? node.dataDir.toLowerCase() : node.dataDir;
    if (directories.has(canonicalDir)) throw new Error("Nodes must have distinct data directories");
    const canonicalCryptoDir = process.platform === "win32" ? node.cryptoKeyDir.toLowerCase() : node.cryptoKeyDir;
    if (cryptoDirectories.has(canonicalCryptoDir)) throw new Error("Nodes must have distinct crypto key directories");
    directories.add(canonicalDir);
    cryptoDirectories.add(canonicalCryptoDir);
    addresses.add(node.address.toLowerCase());
    ids.add(canonicalId);
  }
  return { ...config, configPath, root: ROOT };
}

function getNode(config, id) {
  const node = config.nodes.find(candidate => candidate.id === id || candidate.address.toLowerCase() === String(id).toLowerCase());
  if (!node) throw new Error(`Unknown node: ${id}`);
  return node;
}

function assertRelationship(authorizer, resource) {
  if (authorizer.address.toLowerCase() === resource.address.toLowerCase()) throw new Error("Self edges are not allowed");
  if (authorizer.level >= resource.level) throw new Error("Authorizer must have a smaller hierarchy level than resource");
}

module.exports = { ROOT, loadNetwork, getNode, assertRelationship };
