const assert = require("node:assert/strict");
const fs = require("node:fs");
const os = require("node:os");
const path = require("node:path");
const test = require("node:test");
const { loadNetwork, getNode, assertRelationship } = require("../agent/config/nodes");

function fixture(t, change = () => {}) {
  const config = {
    chainId: 1337,
    contractAddress: "0x3333333333333333333333333333333333333333",
    nodes: [
      {
        id: "N1", address: "0x1111111111111111111111111111111111111111", level: 0,
        rpcUrl: "http://127.0.0.1:8545", wsUrl: "ws://127.0.0.1:9545",
        dataDir: "data/n1", keyFile: "wallets/n1/key", cryptoKeyDir: "crypto/n1",
      },
      {
        id: "N2", address: "0x2222222222222222222222222222222222222222", level: 1,
        rpcUrl: "http://127.0.0.1:8546", wsUrl: "ws://127.0.0.1:9546",
        dataDir: "data/n2", keyFile: "wallets/n2/key", cryptoKeyDir: "crypto/n2",
      },
    ],
  };
  change(config);
  const directory = fs.mkdtempSync(path.join(os.tmpdir(), "hac-config-test-"));
  const filename = path.join(directory, "network.json");
  fs.writeFileSync(filename, JSON.stringify(config));
  t.after(() => {
    fs.unlinkSync(filename);
    fs.rmdirSync(directory);
  });
  return { filename, directory, config };
}

test("loads arbitrary node IDs and resolves each node's paths relative to its configuration", (t) => {
  const { filename, directory } = fixture(t, (config) => {
    config.nodes[0].id = "Lab-A_01";
  });
  const loaded = loadNetwork(filename);
  assert.equal(loaded.configPath, filename);
  assert.equal(loaded.chainId, 1337);
  assert.equal(loaded.nodes[0].id, "Lab-A_01");
  assert.equal(loaded.nodes[0].dataDir, path.join(directory, "data", "n1"));
  assert.equal(loaded.nodes[0].keyFile, path.join(directory, "wallets", "n1", "key"));
  assert.equal(loaded.nodes[1].cryptoKeyDir, path.join(directory, "crypto", "n2"));
});

test("looks up a node by ID or address and reports unknown participants", (t) => {
  const { filename } = fixture(t, (config) => {
    config.nodes[0].address = "0xabcdefabcdefabcdefabcdefabcdefabcdefabcd";
  });
  const loaded = loadNetwork(filename);
  assert.equal(getNode(loaded, "N1"), loaded.nodes[0]);
  assert.equal(getNode(loaded, loaded.nodes[0].address.toUpperCase()), loaded.nodes[0]);
  assert.throws(() => getNode(loaded, "unconfigured"), /Unknown node/);
});

test("accepts only an authorizer at a smaller level than the resource", (t) => {
  const { filename } = fixture(t);
  const [authorizer, resource] = loadNetwork(filename).nodes;
  assert.doesNotThrow(() => assertRelationship(authorizer, resource));
  assert.throws(() => assertRelationship(resource, authorizer), /smaller hierarchy level/);
  assert.throws(() => assertRelationship(authorizer, { ...resource, level: 0 }), /smaller hierarchy level/);
  assert.throws(() => assertRelationship(authorizer, authorizer), /Self edges/);
});

const invalidConfigurations = [
  ["zero chain ID", (c) => { c.chainId = 0; }, /Invalid chainId/],
  ["fractional chain ID", (c) => { c.chainId = 1.5; }, /Invalid chainId/],
  ["no participants", (c) => { c.nodes = []; }, /No nodes configured/],
  ["invalid contract address", (c) => { c.contractAddress = "not-an-address"; }, /Invalid contractAddress/],
  ["path traversal in node ID", (c) => { c.nodes[0].id = "../N1"; }, /node ID/],
  ["duplicate node IDs", (c) => { c.nodes[1].id = c.nodes[0].id; }, /node ID/],
  ["invalid wallet address", (c) => { c.nodes[0].address = "N1"; }, /node address/],
  ["duplicate addresses ignoring case", (c) => {
    c.nodes[0].address = "0xabcdefabcdefabcdefabcdefabcdefabcdefabcd";
    c.nodes[1].address = "0xABCDEFABCDEFABCDEFABCDEFABCDEFABCDEFABCD";
  }, /node address/],
  ["negative hierarchy level", (c) => { c.nodes[0].level = -1; }, /Invalid level/],
  ["fractional hierarchy level", (c) => { c.nodes[0].level = 0.5; }, /Invalid level/],
  ["non-HTTP RPC endpoint", (c) => { c.nodes[0].rpcUrl = "file:///tmp/besu"; }, /Invalid RPC URL/],
  ["credentials embedded in RPC URL", (c) => { c.nodes[0].rpcUrl = "https://user:password@example.test"; }, /Invalid RPC URL/],
  ["non-WebSocket subscription endpoint", (c) => { c.nodes[0].wsUrl = "https://example.test"; }, /Invalid WebSocket URL/],
  ["credentials embedded in WebSocket URL", (c) => { c.nodes[0].wsUrl = "wss://user:password@example.test"; }, /Invalid WebSocket URL/],
  ["missing local key path", (c) => { delete c.nodes[0].keyFile; }, /Missing keyFile/],
  ["missing local cryptography path", (c) => { c.nodes[0].cryptoKeyDir = ""; }, /Missing cryptoKeyDir/],
  ["shared normalized Besu data directory", (c) => { c.nodes[1].dataDir = "data/n2/../n1"; }, /distinct data directories/],
  ["shared normalized crypto key directory", (c) => { c.nodes[1].cryptoKeyDir = "crypto/n2/../n1"; }, /distinct crypto key directories/],
  ["non-boolean admission flag", (c) => { c.nodes[0].joining = "yes"; }, /Invalid joining flag/],
  ["non-boolean retirement flag", (c) => { c.nodes[0].retired = 1; }, /Invalid retired flag/],
];

for (const [description, change, expected] of invalidConfigurations) {
  test(`rejects ${description}`, (t) => {
    const { filename } = fixture(t, change);
    assert.throws(() => loadNetwork(filename), expected);
  });
}

test("allows an undeployed network without a contract address", (t) => {
  const { filename } = fixture(t, (config) => { delete config.contractAddress; });
  assert.equal(loadNetwork(filename).contractAddress, undefined);
});

test("rejects Windows data directories that differ only by case", { skip: process.platform !== "win32" }, (t) => {
  const { filename } = fixture(t, (config) => { config.nodes[1].dataDir = "DATA/N1"; });
  assert.throws(() => loadNetwork(filename), /distinct data directories/);
});

test("rejects Windows crypto directories that differ only by case", { skip: process.platform !== "win32" }, (t) => {
  const { filename } = fixture(t, (config) => { config.nodes[1].cryptoKeyDir = "CRYPTO/N1"; });
  assert.throws(() => loadNetwork(filename), /distinct crypto key directories/);
});
