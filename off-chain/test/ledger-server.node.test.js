const assert = require("node:assert/strict");
const http = require("node:http");
const test = require("node:test");
const { startServer } = require("../agent/server");

function request(server, path, method = "GET") {
  return new Promise((resolve, reject) => {
    const req = http.request({ host: "127.0.0.1", port: server.address().port, path, method }, response => {
      let raw = "";
      response.on("data", chunk => raw += chunk);
      response.on("end", () => resolve({ status: response.statusCode, body: JSON.parse(raw), headers: response.headers }));
    });
    req.on("error", reject); req.end();
  });
}

test("ledger HTTP API exposes schemas without connecting a wallet and rejects write/unknown endpoints", async t => {
  let connections = 0;
  const server = await startServer({ config: { nodes: [{ id: "node1" }] }, port: 0, connectRead: async () => { connections++; throw Error("PRIVATE_DETAILS"); } });
  t.after(() => new Promise(resolve => server.close(resolve)));
  const schema = await request(server, "/api/schema");
  assert.equal(schema.status, 200);
  assert.ok(schema.body.$defs.edge);
  assert.equal(connections, 0);
  assert.equal((await request(server, "/api/nodes", "POST")).status, 405);
  assert.equal((await request(server, "/api/private-key")).status, 404);
  assert.equal((await request(server, "/api/nodes?limit=1&limit=2")).status, 400);
  assert.equal((await request(server, "/api/nodes?keyFile=secret")).status, 400);
  const failed = await request(server, "/api/nodes");
  assert.equal(failed.status, 502);
  assert.equal(JSON.stringify(failed).includes("PRIVATE_DETAILS"), false);
});

test("ledger HTTP API connects read-only and refuses public interface binding", async t => {
  await assert.rejects(() => startServer({ host: "0.0.0.0", config: { nodes: [{ id: "node1" }] } }), /loopback/);
  const server = await startServer({ config: { nodes: [{ id: "node1" }] }, nodeId: "node1", port: 0, connectRead: async (...args) => {
    assert.equal(args[1], "node1");
    assert.equal(args[2], false);
    return { config: { nodes: [] }, provider: { getBlock: async () => ({ number: 1, hash: "0x01" }) } };
  } });
  t.after(() => new Promise(resolve => server.close(resolve)));
  const invalid = await request(server, "/api/node?id=../key");
  assert.equal(invalid.status, 400);
  assert.equal(invalid.headers["cache-control"], "no-store");
});
