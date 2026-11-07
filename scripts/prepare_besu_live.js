#!/usr/bin/env node
const fs = require("node:fs");
const path = require("node:path");
const { spawnSync } = require("node:child_process");
const { ethers } = require("../off-chain/node_modules/ethers");

const ROOT = path.resolve(__dirname, "..");
const CHAIN_ID = 1337;
const GAS_LIMIT = "0x1c9c380"; // 30,000,000, explicitly chosen for the fresh experiment.
const HELP = "Usage: node scripts/prepare_besu_live.js <new-run-directory> [--count 6]\n"
  + "The directory must be new and below HAC/.runtime/besu-live/. BESU_BIN selects the installed native Besu executable.";

function exists(filename) {
  try { fs.lstatSync(filename); return true; }
  catch (error) { if (error.code === "ENOENT") return false; throw error; }
}

function validateRunPath(value, root = ROOT) {
  if (typeof value !== "string" || !value) throw new Error("A new run directory is required");
  const target = path.resolve(root, value);
  const relative = path.relative(path.join(root, ".runtime", "besu-live"), target);
  if (!relative || relative === ".." || relative.startsWith(`..${path.sep}`) || path.isAbsolute(relative)) {
    throw new Error("Run directory must be below .runtime/besu-live and cannot be that directory itself");
  }
  let current = root;
  for (const part of path.relative(root, target).split(path.sep)) {
    current = path.join(current, part);
    if (exists(current) && fs.lstatSync(current).isSymbolicLink()) throw new Error("Run paths cannot traverse symbolic links");
  }
  if (exists(target)) throw new Error("Run directory already exists; existing data will not be overwritten");
  return target;
}

function parseArgs(args) {
  if (args.length === 0 || ["--help", "-h"].includes(args[0])) return null;
  if (args.length !== 1 && !(args.length === 3 && args[1] === "--count")) throw new Error(HELP);
  const count = args.length === 1 ? 6 : Number(args[2]);
  if (!Number.isSafeInteger(count) || count < 4 || count > 128) throw new Error("Validator count must be an integer from 4 to 128");
  return { runDir: args[0], count };
}

function resolveBesu(env = process.env) {
  const requested = env.BESU_BIN || "besu";
  const candidates = requested.includes("/") || requested.includes("\\")
    ? [path.resolve(requested)]
    : (env.PATH || "").split(path.delimiter).filter(Boolean).map(directory => path.join(directory, requested));
  for (const candidate of candidates) {
    try {
      fs.accessSync(candidate, fs.constants.X_OK);
      if (fs.statSync(candidate).isFile()) return candidate;
    } catch (_) { /* Inspect the next executable candidate. */ }
  }
  throw new Error("Native Besu executable not found; set BESU_BIN before creating a run");
}

function writeNew(filename, value, mode = 0o600) {
  fs.writeFileSync(filename, JSON.stringify(value, null, 2) + "\n", { flag: "wx", mode });
}

function prepareRun(options, dependencies = {}) {
  const root = dependencies.root || ROOT;
  const env = dependencies.env || process.env;
  const execute = dependencies.execute || spawnSync;
  const count = options.count === undefined ? 6 : options.count;
  if (!Number.isSafeInteger(count) || count < 4 || count > 128) throw new Error("Validator count must be an integer from 4 to 128");
  const target = validateRunPath(options.runDir, root);
  const binary = resolveBesu(env);
  fs.mkdirSync(path.dirname(target), { recursive: true, mode: 0o700 });
  fs.mkdirSync(target, { mode: 0o700 });
  const generatorInput = {
    genesis: {
      config: {
        chainId: CHAIN_ID, berlinBlock: 0,
        qbft: { blockperiodseconds: 2, epochlength: 30000, requesttimeoutseconds: 4 },
      },
      nonce: "0x0", timestamp: "0x58ee40ba", gasLimit: GAS_LIMIT,
      difficulty: "0x1",
      mixHash: "0x63746963616c2062797a616e74696e65206661756c7420746f6c6572616e6365",
      coinbase: ethers.constants.AddressZero, alloc: {},
    },
    blockchain: { nodes: { generate: true, count } },
  };
  const generatorConfig = path.join(target, "qbft-config.json");
  const generated = path.join(target, "networkFiles");
  writeNew(generatorConfig, generatorInput);
  const result = execute(binary, ["operator", "generate-blockchain-config", `--config-file=${generatorConfig}`,
    `--to=${generated}`, "--private-key-file-name=key"], {
    cwd: root, env, encoding: "utf8", windowsHide: true, shell: false,
    timeout: 60000, maxBuffer: 8 * 1024 * 1024,
  });
  // Besu's generator prints public metadata. Keep diagnostics in this run rather
  // than echoing an unrestricted native-process exception to the terminal.
  fs.writeFileSync(path.join(target, "operator.log"), (result.stdout || "") + (result.stderr || ""), { flag: "wx", mode: 0o600 });
  if (result.error || result.status !== 0) throw new Error(`Besu generation failed; inspect ${path.join(target, "operator.log")}. Partial run preserved.`);

  const keyRoot = path.join(generated, "keys");
  const addresses = fs.readdirSync(keyRoot, { withFileTypes: true }).filter(entry => entry.isDirectory()).map(entry => entry.name).sort();
  if (addresses.length !== count || addresses.some(address => !ethers.utils.isAddress(address))) throw new Error("Besu generated an unexpected validator key directory set; run preserved");
  const genesis = JSON.parse(fs.readFileSync(path.join(generated, "genesis.json"), "utf8"));
  const decoded = ethers.utils.RLP.decode(genesis.extraData);
  if (!Array.isArray(decoded) || !Array.isArray(decoded[1])) throw new Error("Generated genesis lacks a QBFT validator list");
  const validators = decoded[1].map(address => ethers.utils.getAddress(address).toLowerCase()).sort();
  const expected = addresses.map(address => ethers.utils.getAddress(address).toLowerCase()).sort();
  if (validators.length !== count || validators.some((address, index) => address !== expected[index])) throw new Error("Generated genesis and validator identities differ; run preserved");
  if (genesis.config.chainId !== CHAIN_ID || !genesis.config.qbft) throw new Error("Generated genesis has unexpected chain or consensus parameters");
  genesis.alloc = genesis.alloc || {};

  const nodes = addresses.map((directoryName, index) => {
    const id = `node${index + 1}`;
    const address = ethers.utils.getAddress(directoryName);
    const source = path.join(keyRoot, directoryName);
    const publicKey = fs.readFileSync(path.join(source, "key.pub"), "utf8").trim().replace(/^0x/, "");
    if (!/^[a-fA-F0-9]{128}$/.test(publicKey)
        || ethers.utils.computeAddress(`0x04${publicKey}`).toLowerCase() !== address.toLowerCase()) {
      throw new Error(`Generated public key does not match ${id}; run preserved`);
    }
    const dataDir = `nodes/${id}/data`;
    const cryptoKeyDir = `nodes/${id}/crypto`;
    fs.mkdirSync(path.join(target, dataDir), { recursive: true, mode: 0o700 });
    fs.mkdirSync(path.join(target, cryptoKeyDir), { recursive: true, mode: 0o700 });
    for (const filename of ["key", "key.pub"]) {
      const destination = path.join(target, dataDir, filename);
      fs.copyFileSync(path.join(source, filename), destination, fs.constants.COPYFILE_EXCL);
      fs.chmodSync(destination, filename === "key" ? 0o600 : 0o644);
    }
    genesis.alloc[address.slice(2).toLowerCase()] = { balance: ethers.utils.parseEther("1000000").toHexString() };
    return { id, address, level: Math.floor((index + 1) / 2), rpcUrl: `http://127.0.0.1:${18545 + index}`,
      wsUrl: `ws://127.0.0.1:${19545 + index}`, p2pPort: 31303 + index,
      dataDir, keyFile: `${dataDir}/key`, cryptoKeyDir };
  });
  writeNew(path.join(target, "genesis.json"), genesis);
  const configPath = path.join(target, "network.json");
  writeNew(configPath, { chainId: CHAIN_ID, genesis: "genesis.json", nodes });
  const summary = { configPath, chainId: CHAIN_ID, validatorCount: count, gasLimit: 30000000,
    nodes: nodes.map(({ id, address, level, rpcUrl, wsUrl, p2pPort }) => ({ id, address, level, rpcUrl, wsUrl, p2pPort })) };
  writeNew(path.join(target, "summary.json"), summary);
  return summary;
}

if (require.main === module) {
  try {
    const options = parseArgs(process.argv.slice(2));
    if (!options) console.log(HELP);
    else console.log(JSON.stringify(prepareRun(options), null, 2));
  } catch (error) {
    console.error(`Besu preparation: ${error.message}`);
    process.exitCode = 1;
  }
}

module.exports = { prepareRun, validateRunPath, resolveBesu, parseArgs, CHAIN_ID, GAS_LIMIT };
