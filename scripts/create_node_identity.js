#!/usr/bin/env node
// Private key material stays in its exclusive local file, never stdout/argv.
const fs = require("node:fs");
const path = require("node:path");
const { ethers } = require("../off-chain/node_modules/ethers");

function createIdentity(directory) {
  const target = path.resolve(directory);
  if (fs.lstatSync(target).isSymbolicLink() || !fs.statSync(target).isDirectory()) throw new Error("Identity directory must be a real directory");
  const keyFile = path.join(target, "key");
  const publicFile = path.join(target, "key.pub");
  for (const filename of [keyFile, publicFile]) {
    if (fs.existsSync(filename) && fs.lstatSync(filename).isSymbolicLink()) throw new Error("Identity files cannot be symbolic links");
  }
  let wallet;
  if (fs.existsSync(keyFile)) wallet = new ethers.Wallet(fs.readFileSync(keyFile, "utf8").trim());
  else {
    wallet = ethers.Wallet.createRandom();
    fs.writeFileSync(keyFile, wallet.privateKey + "\n", { flag: "wx", mode: 0o600 });
  }
  const publicKey = "0x" + wallet.publicKey.slice(4);
  if (fs.existsSync(publicFile)) {
    if (fs.readFileSync(publicFile, "utf8").trim().toLowerCase() !== publicKey.toLowerCase()) throw new Error("Existing public key does not match signing identity");
  } else fs.writeFileSync(publicFile, publicKey + "\n", { flag: "wx", mode: 0o644 });
  return { address: wallet.address, publicKey };
}

if (require.main === module) {
  try {
    if (process.argv.length !== 3) throw new Error("Usage: node scripts/create_node_identity.js DATA_DIRECTORY");
    console.log(JSON.stringify(createIdentity(process.argv[2])));
  } catch (_) {
    console.error("Cannot prepare node identity; existing files were retained. Check local paths and key-file consistency.");
    process.exitCode = 1;
  }
}
module.exports = { createIdentity };
