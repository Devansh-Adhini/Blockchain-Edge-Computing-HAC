const assert = require("node:assert/strict");
const fs = require("node:fs");
const os = require("node:os");
const path = require("node:path");
const test = require("node:test");
const { ethers } = require("../off-chain/node_modules/ethers");
const { prepareRun, validateRunPath, resolveBesu, parseArgs } = require("./prepare_besu_live");

function fixture(t) {
  const root = fs.mkdtempSync(path.join(os.tmpdir(), "hac-live-preparer-test-"));
  const binary = path.join(root, "fake besu executable");
  fs.writeFileSync(binary, "offline test fixture, never executed");
  fs.chmodSync(binary, 0o755);
  const env = { BESU_BIN: binary, PATH: "" };
  t.after(() => {
    const relative = path.relative(path.resolve(os.tmpdir()), path.resolve(root));
    assert.match(relative, /^hac-live-preparer-test-[^\\/]+$/);
    fs.rmSync(root, { recursive: true, force: true });
  });
  return { root, binary, env };
}

test("rejects paths outside the fresh live namespace and existing run directories", t => {
  const { root } = fixture(t);
  for (const value of [".", "Blockchain", ".runtime/besu-live", ".runtime/besu-live/../../original", "../outside"]) {
    assert.throws(() => validateRunPath(value, root), /must be below/);
  }
  const existing = path.join(root, ".runtime", "besu-live", "existing");
  fs.mkdirSync(existing, { recursive: true });
  fs.writeFileSync(path.join(existing, "keep.txt"), "preserve me");
  const oldConfig = JSON.stringify({ nodes: [{ id: "N1", dataDir: "nodes/N1/data", cryptoKeyDir: "nodes/N1/crypto" }] });
  fs.writeFileSync(path.join(existing, "network.json"), oldConfig);
  assert.throws(() => validateRunPath(existing, root), /already exists/);
  assert.equal(fs.readFileSync(path.join(existing, "keep.txt"), "utf8"), "preserve me");
  assert.equal(fs.readFileSync(path.join(existing, "network.json"), "utf8"), oldConfig);
});

test("does not create a run or execute anything when native Besu is absent", t => {
  const { root } = fixture(t);
  let executions = 0;
  const runDir = ".runtime/besu-live/no-native";
  assert.throws(() => prepareRun({ runDir }, {
    root, env: { BESU_BIN: path.join(root, "missing-besu"), PATH: "" },
    execute: () => { executions++; },
  }), /Native Besu executable not found/);
  assert.equal(executions, 0);
  assert.equal(fs.existsSync(path.join(root, runDir)), false);
});

test("validates argument counts and preserves executable paths with spaces", t => {
  const { binary, env } = fixture(t);
  assert.equal(resolveBesu(env), binary);
  assert.deepEqual(parseArgs([".runtime/besu-live/one"]), { runDir: ".runtime/besu-live/one", count: 6 });
  assert.deepEqual(parseArgs([".runtime/besu-live/one", "--count", "4"]), { runDir: ".runtime/besu-live/one", count: 4 });
  for (const value of ["3", "129", "4.5", "bad"]) assert.throws(() => parseArgs(["run", "--count", value]), /Validator count/);
  assert.throws(() => parseArgs(["run", "--unknown", "6"]), /Usage/);
});

test("assembles public configuration from an offline mocked official-generator output without touching historical data", t => {
  const { root, binary, env } = fixture(t);
  const original = path.join(root, "Blockchain", "node1", "data");
  fs.mkdirSync(original, { recursive: true });
  fs.writeFileSync(path.join(original, "unchanged.txt"), "original data");
  let executions = 0;
  const execute = (actualBinary, args, options) => {
    executions++;
    assert.equal(actualBinary, binary);
    assert.deepEqual(args.slice(0, 2), ["operator", "generate-blockchain-config"]);
    assert.equal(options.shell, false);
    const configFile = args.find(arg => arg.startsWith("--config-file=")).slice("--config-file=".length);
    const output = args.find(arg => arg.startsWith("--to=")).slice("--to=".length);
    const input = JSON.parse(fs.readFileSync(configFile, "utf8"));
    const wallets = Array.from({ length: input.blockchain.nodes.count }, () => ethers.Wallet.createRandom());
    for (const wallet of wallets) {
      const keyDir = path.join(output, "keys", wallet.address.toLowerCase());
      fs.mkdirSync(keyDir, { recursive: true });
      fs.writeFileSync(path.join(keyDir, "key"), wallet.privateKey.slice(2), { mode: 0o600 });
      fs.writeFileSync(path.join(keyDir, "key.pub"), "0x" + wallet.publicKey.slice(4));
    }
    const genesis = { ...input.genesis, extraData: ethers.utils.RLP.encode([
      "0x" + "00".repeat(32), wallets.map(wallet => wallet.address), [], "0x", [],
    ]) };
    fs.writeFileSync(path.join(output, "genesis.json"), JSON.stringify(genesis));
    return { status: 0, stdout: "public generator diagnostics\n", stderr: "" };
  };
  const summary = prepareRun({ runDir: ".runtime/besu-live/run with spaces" }, { root, env, execute });
  assert.equal(executions, 1);
  assert.equal(summary.validatorCount, 6);
  assert.deepEqual(summary.nodes.map(node => node.id), ["node1", "node2", "node3", "node4", "node5", "node6"]);
  assert.deepEqual(summary.nodes.map(node => node.level), [0, 1, 1, 2, 2, 3]);
  assert.deepEqual(summary.nodes.map(node => node.p2pPort), [31303, 31304, 31305, 31306, 31307, 31308]);
  const config = JSON.parse(fs.readFileSync(summary.configPath, "utf8"));
  assert.equal(config.contractAddress, undefined);
  const run = path.dirname(summary.configPath);
  const genesis = JSON.parse(fs.readFileSync(path.join(run, "genesis.json"), "utf8"));
  assert.equal(parseInt(genesis.gasLimit, 16), 30000000);
  for (const node of config.nodes) {
    assert.equal(node.dataDir, `nodes/${node.id}/data`);
    assert.equal(node.keyFile, `nodes/${node.id}/data/key`);
    assert.equal(node.cryptoKeyDir, `nodes/${node.id}/crypto`);
    assert.equal(path.isAbsolute(node.dataDir), false);
    assert.equal(fs.existsSync(path.join(run, node.keyFile)), true);
    assert.equal(fs.existsSync(path.join(run, node.cryptoKeyDir)), true);
    assert.ok(ethers.BigNumber.from(genesis.alloc[node.address.slice(2).toLowerCase()].balance).gt(0));
  }
  assert.equal(new Set(config.nodes.map(node => node.cryptoKeyDir)).size, 6);
  assert.equal(fs.readFileSync(path.join(original, "unchanged.txt"), "utf8"), "original data");
  assert.doesNotMatch(JSON.stringify(summary), /privateKey|priv_scalar|ek_hex/);
  assert.throws(() => prepareRun({ runDir: run }, { root, env, execute }), /already exists/);
  assert.equal(executions, 1);
});
