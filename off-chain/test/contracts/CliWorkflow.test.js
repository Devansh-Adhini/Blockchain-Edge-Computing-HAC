const assert = require("node:assert/strict");
const crypto = require("node:crypto");
const fs = require("node:fs");
const http = require("node:http");
const os = require("node:os");
const path = require("node:path");
const { ethers, network } = require("hardhat");
const { loadNetwork } = require("../../agent/config/nodes");
const runtime = require("../../agent/runtime");

// A temporary HTTP transport exercises the real CLI/provider/file path against
// Hardhat's isolated executor. It is not a Besu or consensus integration test.
describe("CLI commands through JSON-RPC and local files", function () {
  this.timeout(180000);
  let registry;
  let directory;
  let filename;
  let config;
  let server;
  let sockets;
  let rpcRequests;
  let contexts;

  function command(...args) {
    return runtime.run(["--config", filename, ...args]);
  }

  function file(name) { return path.join(directory, name); }

  async function settle() {
    contexts ||= await Promise.all(config.nodes.map(node => runtime.connect(config, node.id, true)));
    for (let round = 0; round < 12; round++) {
      const before = await ethers.provider.getBlockNumber();
      for (const context of contexts) await runtime.synchronizeNode(context);
      if (before === await ethers.provider.getBlockNumber()) return;
    }
    assert.fail("CLI node contexts did not settle within twelve synchronization passes");
  }

  function decryptWithCachedKey(key, filename) {
    const ciphertext = fs.readFileSync(filename);
    const decipher = crypto.createDecipheriv("aes-256-gcm", key, ciphertext.subarray(0, 12));
    decipher.setAuthTag(ciphertext.subarray(-16));
    return Buffer.concat([decipher.update(ciphertext.subarray(12, -16)), decipher.final()]);
  }

  beforeEach(async function () {
    assert.equal(network.name, "hardhat", "Run CLI integration tests with --network hardhat");
    registry = await (await ethers.getContractFactory("HierarchicalAccessControl")).deploy();
    await registry.deployed();
    directory = fs.mkdtempSync(path.join(os.tmpdir(), "hac-cli-test-"));
    filename = file("network.json");
    contexts = undefined;
    rpcRequests = 0;
    sockets = new Set();
    server = http.createServer(async (request, response) => {
      const chunks = [];
      for await (const chunk of request) chunks.push(chunk);
      const payload = JSON.parse(Buffer.concat(chunks).toString("utf8"));
      rpcRequests++;
      let result;
      try {
        result = {
          jsonrpc: "2.0", id: payload.id,
          result: await network.provider.request({ method: payload.method, params: payload.params || [] }),
        };
      } catch (error) {
        result = {
          jsonrpc: "2.0", id: payload.id,
          error: { code: Number.isInteger(error.code) ? error.code : -32000, message: error.message, data: error.data },
        };
      }
      response.writeHead(200, { "content-type": "application/json" });
      response.end(JSON.stringify(result));
    });
    server.on("connection", socket => {
      sockets.add(socket);
      socket.once("close", () => sockets.delete(socket));
    });
    await new Promise((resolve, reject) => {
      server.once("error", reject);
      server.listen(0, "127.0.0.1", resolve);
    });
    const rpcUrl = `http://127.0.0.1:${server.address().port}`;
    const nodes = [];
    for (let index = 0; index < 2; index++) {
      const wallet = ethers.Wallet.createRandom();
      const keyFile = file(`wallet-${index + 1}.key`);
      fs.writeFileSync(keyFile, wallet.privateKey, { mode: 0o600 });
      await network.provider.send("hardhat_setBalance", [wallet.address, "0x1000000000000000000"]);
      nodes.push({
        id: `N${index + 1}`, address: wallet.address, level: index, rpcUrl,
        keyFile, dataDir: file(`blockchain-${index + 1}`), cryptoKeyDir: file(`crypto-${index + 1}`),
      });
    }
    fs.writeFileSync(filename, JSON.stringify({ chainId: 31337, contractAddress: registry.address, nodes }));
    config = loadNetwork(filename);
  });

  afterEach(async function () {
    for (const context of contexts || []) context.provider.removeAllListeners();
    if (server) {
      for (const socket of sockets) socket.destroy();
      await new Promise(resolve => server.close(resolve));
      server = undefined;
    }
    if (directory) {
      const relative = path.relative(path.resolve(os.tmpdir()), path.resolve(directory));
      assert.match(relative, /^hac-cli-test-[^\\/]+$/);
      fs.rmSync(directory, { recursive: true, force: true });
      directory = undefined;
    }
  });

  it("registers, rekeys, derives, encrypts, and decrypts through the public command interface", async function () {
    for (const node of config.nodes) await command("register", node.id);
    const registeredAt = await ethers.provider.getBlockNumber();
    for (const node of config.nodes) await command("register", node.id);
    assert.equal(await ethers.provider.getBlockNumber(), registeredAt, "Repeated registration must not submit another transaction");

    await command("request-edge", "N2", "N1");
    await settle();
    assert.equal(await registry.isSynchronizedEdge(config.nodes[0].address, config.nodes[1].address), true);
    await command("derive", "N1", "N2", file("initial-derived.key"));
    const cachedKey = fs.readFileSync(file("initial-derived.key"));
    assert.equal(cachedKey.length, 32);

    const plaintext = "Report protected by N2 through the CLI";
    fs.writeFileSync(file("report.txt"), plaintext);
    await command("encrypt", "N2", file("report.txt"), file("initial.enc"));
    await command("decrypt", "N1", "N2", file("initial.enc"), file("recovered.txt"));
    assert.equal(fs.readFileSync(file("recovered.txt"), "utf8"), plaintext);
    const originalCiphertext = fs.readFileSync(file("initial.enc"));
    await assert.rejects(() => command("encrypt", "N2", file("report.txt"), file("initial.enc")), /EEXIST|already exists/i);
    assert.ok(fs.readFileSync(file("initial.enc")).equals(originalCiphertext), "An existing output must be preserved");

    await command("delete-edge", "N1", "N2");
    await assert.rejects(() => command("encrypt", "N2", file("report.txt"), file("pending.enc")), /finish rekeying/);
    assert.equal(fs.existsSync(file("pending.enc")), false);
    await assert.rejects(() => command("derive", "N1", "N2", file("revoked.key")), /No current authorization path/);
    assert.equal(fs.existsSync(file("revoked.key")), false);
    await settle();
    const afterRemovalGeneration = await registry.keyGeneration(config.nodes[1].address);
    await command("register", "N2");
    assert.equal((await registry.keyGeneration(config.nodes[1].address)).toString(), afterRemovalGeneration.toString());

    await command("request-edge", "N2", "N1");
    await settle();
    await command("derive", "N1", "N2", file("current-derived.key"));
    assert.ok(!fs.readFileSync(file("current-derived.key")).equals(cachedKey), "Reauthorization must use a fresh resource key");
    await command("encrypt", "N2", file("report.txt"), file("current.enc"));
    await command("decrypt", "N1", "N2", file("current.enc"), file("current.txt"));
    assert.equal(fs.readFileSync(file("current.txt"), "utf8"), plaintext);
    assert.throws(() => decryptWithCachedKey(cachedKey, file("current.enc")), /authenticate|authentication|Unsupported state/i);
    await assert.rejects(() => command("decrypt", "N1", "N2", file("initial.enc"), file("old-epoch.txt")), /crypto operation failed/i);
    assert.equal(fs.existsSync(file("old-epoch.txt")), false);
    assert.deepEqual(fs.readdirSync(directory).filter(name => name.startsWith(".hac-pending-")), []);
    const settledAt = await ethers.provider.getBlockNumber();
    await command("register", "N2");
    assert.equal(await ethers.provider.getBlockNumber(), settledAt, "Registration after rekeying must preserve the published epoch key");
  });

  it("rejects malformed command arguments before configuration loading or RPC", async function () {
    const missingConfig = file("not-present.json");
    const before = rpcRequests;
    const malformed = [
      ["register"], ["register", "N1", "extra"], ["request-edge", "N2"],
      ["encrypt", "N2", "input"], ["decrypt", "N1", "N2", "input"],
      ["derive", "N1", "N2", "output", "extra"], ["listen", "N1", "--invalid"],
    ];
    for (const args of malformed) {
      await assert.rejects(() => runtime.run(["--config", missingConfig, ...args]), /Invalid command arguments/);
    }
    await assert.rejects(() => runtime.run(["--config"]), /requires a filename/);
    await assert.rejects(() => command("register", "Unknown"), /Unknown node/);
    assert.equal(rpcRequests, before);
  });

  it("rejects a configuration that disagrees with an existing node's immutable level", async function () {
    await command("register", "N1");
    const original = await registry.getPubKey(config.nodes[0].address);
    const changed = JSON.parse(fs.readFileSync(filename, "utf8"));
    changed.nodes[0].level = 2;
    fs.writeFileSync(filename, JSON.stringify(changed));
    await assert.rejects(() => command("register", "N1"), /hierarchy level differs/);
    assert.equal(await registry.getPubKey(config.nodes[0].address), original);
    assert.equal(await registry.nodeLevel(config.nodes[0].address), 0);
  });
});
