const assert = require("node:assert/strict");
const crypto = require("node:crypto");
const fs = require("node:fs");
const os = require("node:os");
const path = require("node:path");
const { ethers, network } = require("hardhat");
const { callCrypto } = require("../../agent/crypto/keys");
const runtime = require("../../agent/runtime");

// Hardhat supplies only an isolated transaction executor here. Every node still
// uses its own real Python keystore; this test does not establish native QBFT.
describe("Independent workers automatically rekey a changing hierarchy", function () {
  this.timeout(180000);
  let registry;
  let nodes;
  let signers;
  let directory;
  let config;

  const address = index => nodes[index].address;

  function context(index) {
    return {
      config, node: nodes[index], contract: registry.connect(signers[index]),
      wallet: signers[index], provider: ethers.provider, address: registry.address,
    };
  }

  function local(index, command, extra = {}) {
    return callCrypto(command, { entityId: address(index), keystoreDir: nodes[index].cryptoKeyDir, ...extra });
  }

  async function epoch(index) {
    return Number(await registry.publishedKeyEpoch(address(index)));
  }

  async function localMaterial(index) {
    const current = await epoch(index);
    const identity = address(index).toLowerCase();
    const filename = current === 0
      ? path.join(nodes[index].cryptoKeyDir, `${identity}.json`)
      : path.join(nodes[index].cryptoKeyDir, ".epochs", identity, String(current), `${identity}.json`);
    return JSON.parse(fs.readFileSync(filename, "utf8"));
  }

  async function settle() {
    for (let round = 0; round < 30; round++) {
      const before = await ethers.provider.getBlockNumber();
      // Reverse order intentionally makes parents and children observe updates
      // in different passes, as separately scheduled processes would.
      for (let index = nodes.length - 1; index >= 0; index--) {
        await runtime.synchronizeNode(context(index));
      }
      if (before === await ethers.provider.getBlockNumber()) {
        for (const node of nodes) {
          assert.equal(String(await registry.requiredKeyEpoch(node.address)), String(await registry.publishedKeyEpoch(node.address)));
          for (const child of await registry.getChildren(node.address)) {
            assert.equal(await registry.isSynchronizedEdge(node.address, child), true);
          }
        }
        return;
      }
    }
    assert.fail("Independent workers did not reach a synchronized state within 30 passes");
  }

  async function change(authorizer, resource, adding) {
    await (await registry.connect(signers[resource]).requestRelationship(address(authorizer), address(resource), adding)).wait();
    const requestId = await registry.pendingRequest(address(authorizer), address(resource));
    assert.notEqual(String(requestId), "0");
    await settle();
    assert.equal((await registry.getRequest(requestId)).resolved, true);
    assert.equal(String(await registry.pendingRequest(address(authorizer), address(resource))), "0");
  }

  async function route(authorizer, resource) {
    const { graph, labels } = await runtime.currentGraph(context(authorizer));
    const found = runtime.findPath(graph, address(authorizer).toLowerCase(), address(resource).toLowerCase());
    assert.ok(found, `No authorization path from ${nodes[authorizer].id} to ${nodes[resource].id}`);
    return found.slice(1).map((to, index) => labels.get(`${found[index]}:${to}`));
  }

  async function derive(authorizer, resource) {
    return local(authorizer, "derive", { keyEpoch: await epoch(authorizer), edges: await route(authorizer, resource) }).ekHex;
  }

  async function encrypt(resource, inputPath, name) {
    const outputPath = path.join(directory, name);
    local(resource, "encrypt_file", { keyEpoch: await epoch(resource), inputPath, outputPath });
    return outputPath;
  }

  async function decrypt(authorizer, resource, inputPath, name) {
    const outputPath = path.join(directory, name);
    local(authorizer, "decrypt_file", { keyEpoch: await epoch(authorizer), edges: await route(authorizer, resource), inputPath, outputPath });
    return fs.readFileSync(outputPath, "utf8");
  }

  function decryptCached(keyHex, filename) {
    const bundle = fs.readFileSync(filename);
    const decipher = crypto.createDecipheriv("aes-256-gcm", Buffer.from(keyHex, "hex"), bundle.subarray(0, 12));
    decipher.setAuthTag(bundle.subarray(-16));
    return Buffer.concat([decipher.update(bundle.subarray(12, -16)), decipher.final()]).toString("utf8");
  }

  beforeEach(async function () {
    assert.equal(network.name, "hardhat", "Run this isolated integration test with --network hardhat");
    await network.provider.send("hardhat_setNextBlockBaseFeePerGas", ["0x0"]);
    signers = (await ethers.getSigners()).slice(0, 5);
    registry = await (await ethers.getContractFactory("HierarchicalAccessControl")).deploy();
    await registry.deployed();
    directory = fs.mkdtempSync(path.join(os.tmpdir(), "hac-autorekey-test-"));
    nodes = [0, 1, 1, 2, 3].map((level, index) => ({
      id: `N${index + 1}`, address: signers[index].address, level,
      cryptoKeyDir: path.join(directory, `node-${index + 1}`),
    }));
    config = { nodes, configPath: path.join(directory, "network.json"), chainId: 31337, contractAddress: registry.address };
    for (let index = 0; index < nodes.length; index++) {
      const material = local(index, "keygen");
      await (await registry.connect(signers[index]).registerNode(`0x${material.pubHex}`, nodes[index].level)).wait();
    }
  });

  afterEach(function () {
    if (!directory) return;
    const relative = path.relative(path.resolve(os.tmpdir()), path.resolve(directory));
    assert.match(relative, /^hac-autorekey-test-[^\\/]+$/);
    fs.rmSync(directory, { recursive: true, force: true });
    directory = undefined;
  });

  it("propagates add/delete epochs, preserves another parent's access, and rejects cached old keys", async function () {
    // N1 -> N2 -> N4 -> N5, with N1 -> N3 awaiting a later N3 -> N4 edge.
    await change(0, 1, true);
    await change(0, 2, true);
    await change(1, 3, true);
    await change(3, 4, true);
    assert.equal(await derive(0, 4), (await localMaterial(4)).ek_hex);
    assert.equal(await derive(1, 4), (await localMaterial(4)).ek_hex);
    const priorGraph = await runtime.currentGraph(context(2));
    assert.equal(runtime.findPath(priorGraph.graph, address(2).toLowerCase(), address(4).toLowerCase()), null);

    const source = path.join(directory, "report.txt");
    fs.writeFileSync(source, "Private report produced by N5");
    const beforeAddition = await encrypt(4, source, "before-addition.enc");
    const oldResourceEpoch = await epoch(3);
    const oldDescendantEpoch = await epoch(4);

    await change(2, 3, true);
    assert.ok(await epoch(3) > oldResourceEpoch, "Adding a parent must rotate the resource key");
    assert.ok(await epoch(4) > oldDescendantEpoch, "Adding a parent must also rotate descendant keys");
    assert.equal(await decrypt(2, 4, await encrypt(4, source, "after-addition.enc"), "new-parent.txt"), fs.readFileSync(source, "utf8"));
    await assert.rejects(() => decrypt(2, 4, beforeAddition, "forbidden-old-report.txt"), /crypto operation failed/i);

    const cachedResourceKey = await derive(1, 3);
    const cachedDescendantKey = await derive(1, 4);
    const oldKey = await localMaterial(4);
    const generation = String(await registry.keyGeneration(address(4)));
    await settle(); // Restart-like replay reads the same ledger and staged epoch.
    assert.deepEqual(await localMaterial(4), oldKey);
    assert.equal(String(await registry.keyGeneration(address(4))), generation);

    await change(1, 3, false);
    const { graph } = await runtime.currentGraph(context(1));
    assert.equal(runtime.findPath(graph, address(1).toLowerCase(), address(3).toLowerCase()), null);
    assert.equal(runtime.findPath(graph, address(1).toLowerCase(), address(4).toLowerCase()), null);
    assert.notEqual(cachedResourceKey, (await localMaterial(3)).ek_hex);
    assert.notEqual(cachedDescendantKey, (await localMaterial(4)).ek_hex);
    const afterDeletion = await encrypt(4, source, "after-deletion.enc");
    assert.throws(() => decryptCached(cachedDescendantKey, afterDeletion));
    assert.equal(await decrypt(2, 4, afterDeletion, "retained-parent.txt"), fs.readFileSync(source, "utf8"));

    const expected = (await localMaterial(4)).ek_hex;
    const hidden = [];
    try {
      for (let index = 1; index < nodes.length; index++) {
        const original = nodes[index].cryptoKeyDir;
        const unavailable = original + ".offline";
        fs.renameSync(original, unavailable);
        hidden.push({ original, unavailable });
      }
      assert.equal(await derive(0, 4), expected, "Derivation must use only N1's own private material and on-chain labels");
    } finally {
      for (const entry of hidden.reverse()) fs.renameSync(entry.unavailable, entry.original);
    }
    await settle();
    const finalGraph = await runtime.currentGraph(context(1));
    assert.equal(runtime.findPath(finalGraph.graph, address(1).toLowerCase(), address(4).toLowerCase()), null, "Replay must not restore a deleted relationship");
  });
});
