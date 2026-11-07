const assert = require("node:assert/strict");
const fs = require("node:fs");
const os = require("node:os");
const path = require("node:path");
const crypto = require("node:crypto");
const { ethers, network } = require("hardhat");
const runtime = require("../../agent/runtime");

describe("Voluntary node retirement with independent cryptography", function () {
  this.timeout(180000);
  it("preserves a predecessor's descendant access and rejects the retired node's cached key", async function () {
    assert.equal(network.name, "hardhat");
    const directory = fs.mkdtempSync(path.join(os.tmpdir(), "hac-retirement-test-"));
    try {
      const signers = (await ethers.getSigners()).slice(0, 4);
      const contract = await (await ethers.getContractFactory("HierarchicalAccessControl")).deploy();
      await contract.deployed();
      const nodes = signers.map((signer, index) => ({
        id: `node${index + 1}`, address: signer.address, level: index,
        cryptoKeyDir: path.join(directory, `node${index + 1}`, "crypto"),
      }));
      const config = { nodes, configPath: path.join(directory, "network.json"), chainId: 31337 };
      const ctx = index => ({ config, node: nodes[index], contract: contract.connect(signers[index]), provider: ethers.provider, wallet: signers[index], address: contract.address });
      const local = (index, command, extra = {}) => runtime.cryptoRequest(ctx(index), command, extra);
      for (let index = 0; index < nodes.length; index++) {
        const keys = local(index, "keygen");
        await (await contract.connect(signers[index]).registerNode(`0x${keys.pubHex}`, index)).wait();
      }
      // Build the graph before convergence to exercise one final epoch per node.
      for (let index = 0; index < 3; index++) {
        await (await contract.connect(signers[index + 1]).requestRelationship(nodes[index].address, nodes[index + 1].address, true)).wait();
        await (await contract.connect(signers[index]).resolveRelationship(await contract.pendingRequest(nodes[index].address, nodes[index + 1].address))).wait();
      }
      async function settle() {
        for (let round = 0; round < 8; round++) {
          const before = await ethers.provider.getBlockNumber();
          for (let index = 3; index >= 0; index--) await runtime.synchronizeNode(ctx(index));
          if (before === await ethers.provider.getBlockNumber()) return;
        }
        assert.fail("Workers did not converge");
      }
      async function edges(from, to) {
        const state = await runtime.currentGraph(ctx(from));
        const route = runtime.findPath(state.graph, nodes[from].address.toLowerCase(), nodes[to].address.toLowerCase());
        assert.ok(route);
        return route.slice(1).map((address, index) => state.labels.get(`${route[index]}:${address}`));
      }
      await settle();
      const sparse = { ...ctx(0), config: { ...config, nodes: [nodes[0], nodes[3]] } };
      const discovered = await runtime.currentGraph(sparse);
      assert.deepEqual(runtime.findPath(discovered.graph, nodes[0].address.toLowerCase(), nodes[3].address.toLowerCase()), nodes.map(node => node.address.toLowerCase()));
      const cached = Buffer.from(local(1, "derive", { keyEpoch: Number(await contract.publishedKeyEpoch(nodes[1].address)), edges: await edges(1, 3) }).ekHex, "hex");
      await (await contract.connect(signers[1]).removeNode(nodes[1].address)).wait();
      assert.deepEqual(await runtime.synchronizeNode(ctx(1)), { retired: true });
      assert.equal(await contract.isSynchronizedEdge(nodes[0].address, nodes[2].address), false);
      await assert.rejects(runtime.activeEpoch(ctx(1)), /retired/);
      await settle();
      assert.equal(await contract.isSynchronizedEdge(nodes[0].address, nodes[2].address), true);
      assert.deepEqual(await contract.getPredecessors(nodes[2].address), [nodes[0].address]);
      assert.deepEqual(await contract.getSuccessors(nodes[1].address), []);
      const input = path.join(directory, "input.txt"), encrypted = path.join(directory, "new.enc"), output = path.join(directory, "output.txt");
      fs.writeFileSync(input, "File protected after voluntary retirement");
      local(3, "encrypt_file", { keyEpoch: Number(await contract.publishedKeyEpoch(nodes[3].address)), inputPath: input, outputPath: encrypted });
      local(0, "decrypt_file", { keyEpoch: Number(await contract.publishedKeyEpoch(nodes[0].address)), edges: await edges(0, 3), inputPath: encrypted, outputPath: output });
      assert.equal(fs.readFileSync(output, "utf8"), fs.readFileSync(input, "utf8"));
      const bundle = fs.readFileSync(encrypted);
      const decipher = crypto.createDecipheriv("aes-256-gcm", cached, bundle.subarray(0, 12));
      decipher.setAuthTag(bundle.subarray(-16));
      assert.throws(() => Buffer.concat([decipher.update(bundle.subarray(12, -16)), decipher.final()]));
      cached.fill(0);
      const graph = await runtime.currentGraph(ctx(0));
      assert.equal(runtime.findPath(graph.graph, nodes[1].address.toLowerCase(), nodes[3].address.toLowerCase()), null);
    } finally {
      assert.match(path.relative(os.tmpdir(), directory), /^hac-retirement-test-[^\\/]+$/);
      fs.rmSync(directory, { recursive: true, force: true });
    }
  });
});
