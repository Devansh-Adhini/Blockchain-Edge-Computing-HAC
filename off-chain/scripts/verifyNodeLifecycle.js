#!/usr/bin/env node
"use strict";
// Native integration check for a fresh six-node run after add-node.sh node7.
// Independent workers perform all rekeying; this verifier never reconciles them.
const fs = require("node:fs");
const path = require("node:path");
const crypto = require("node:crypto");
const assert = require("node:assert/strict");
const { execFileSync } = require("node:child_process");
const { loadNetwork, getNode, ROOT } = require("../agent/config/nodes");
const { connect, readArtifact } = require("../agent/context");
const runtime = require("../agent/runtime");
const queries = require("../agent/queries");
const { startServer } = require("../agent/server");

async function main() {
  const [filename, evidence] = process.argv.slice(2);
  assert.equal(process.argv.length, 4, "Usage: node scripts/verifyNodeLifecycle.js CONFIG NEW_EVIDENCE_DIRECTORY");
  assert.equal(process.platform, "linux");
  const config = loadNetwork(filename), directory = path.resolve(evidence);
  fs.mkdirSync(directory, { mode: 0o700 });
  const report = { startedAt: new Date().toISOString(), status: "running", checks: [] };
  const record = (name, details = {}) => { report.checks.push({ name, passed: true, ...details }); console.log(`Verified: ${name}`); };
  let cached, server;
  const run = (...args) => runtime.run(["--config", config.configPath, ...args]);
  async function waitFor(predicate, label) {
    const deadline = Date.now() + 180000;
    while (Date.now() < deadline) {
      if (await predicate()) return;
      await new Promise(resolve => setTimeout(resolve, 1000));
    }
    throw new Error(`Timed out: ${label}`);
  }
  try {
    const ctx = await connect(config, "node1"), victim = getNode(config, "node7"), child = getNode(config, "node4"), leaf = getNode(config, "node6");
    assert.equal(config.nodes.length, 7);
    assert.match(await ctx.provider.send("web3_clientVersion", []), /besu/i);
    assert.equal((await ctx.provider.getCode(ctx.address)).toLowerCase(), readArtifact().deployedBytecode.toLowerCase());
    report.contractAddress = ctx.address;
    report.startBlock = await ctx.provider.getBlockNumber();
    report.genesisHash = (await ctx.provider.getBlock(0)).hash;
    for (const node of config.nodes) {
      const peer = await connect(config, node.id);
      const validators = await peer.provider.send("qbft_getValidatorsByBlockNumber", ["latest"]);
      assert.equal(validators.length, 7);
      assert.ok(validators.some(address => address.toLowerCase() === victim.address.toLowerCase()));
      assert.equal(await peer.contract.nodeRegistered(victim.address), true);
    }
    record("new node confirmed as a QBFT validator and HAC participant on all seven endpoints", { address: victim.address });
    const pairs = [["node1", "node7"], ["node7", "node4"], ["node4", "node6"]];
    for (const [from, to] of pairs) {
      assert.equal(await ctx.contract.getRelationship(getNode(config, from).address, getNode(config, to).address), false);
      await run("request-edge", to, from);
    }
    await waitFor(async () => {
      for (const [from, to] of pairs) if (!await ctx.contract.isSynchronizedEdge(getNode(config, from).address, getNode(config, to).address)) return false;
      return true;
    }, "initial worker convergence");
    record("independent workers synchronize the new node's predecessor and successor paths");
    const victimContext = await connect(config, "node7");
    const graph = await runtime.currentGraph(victimContext);
    const route = runtime.findPath(graph.graph, victim.address.toLowerCase(), leaf.address.toLowerCase());
    const edges = route.slice(1).map((address, index) => graph.labels.get(`${route[index]}:${address}`));
    cached = Buffer.from(runtime.cryptoRequest(victimContext, "derive", { keyEpoch: Number(await ctx.contract.publishedKeyEpoch(victim.address)), edges }).ekHex, "hex");
    report.before = await queries.listNodes(ctx, { limit: 200 });
    // The script signs retirement with node7's own identity, votes its validator
    // removal, and stops only after membership exclusion is confirmed.
    execFileSync("bash", [path.join(ROOT, "scripts/delete-node.sh"), "node7", "--config", config.configPath, "--timeout", "180"], { cwd: ROOT, stdio: "inherit", timeout: 240000 });
    record("voluntary retirement removes validator membership and stops its processes");
    assert.equal(await ctx.contract.nodeDeleted(victim.address), true);
    assert.deepEqual(await ctx.contract.getPredecessors(victim.address), []);
    assert.deepEqual(await ctx.contract.getSuccessors(victim.address), []);
    assert.equal(await ctx.contract.getRelationship(ctx.node.address, child.address), true);
    await waitFor(() => ctx.contract.isSynchronizedEdge(ctx.node.address, child.address), "bypass label");
    await waitFor(() => ctx.contract.isSynchronizedEdge(child.address, leaf.address), "descendant rekey");
    for (const node of config.nodes.filter(node => node.id !== "node7")) {
      const peer = await connect(config, node.id);
      const validators = await peer.provider.send("qbft_getValidatorsByBlockNumber", ["latest"]);
      assert.equal(validators.length, 6);
      assert.equal(validators.some(address => address.toLowerCase() === victim.address.toLowerCase()), false);
    }
    record("six validators retain consensus and survivor paths synchronize after removal");
    const input = path.join(directory, "input.txt"), encrypted = path.join(directory, "new.enc"), output = path.join(directory, "output.txt");
    fs.writeFileSync(input, "Synthetic native node-retirement verification\n", { flag: "wx", mode: 0o600 });
    await run("encrypt", "node6", input, encrypted);
    await run("decrypt", "node1", "node6", encrypted, output);
    assert.equal(fs.readFileSync(output, "utf8"), fs.readFileSync(input, "utf8"));
    const bundle = fs.readFileSync(encrypted), decipher = crypto.createDecipheriv("aes-256-gcm", cached, bundle.subarray(0, 12));
    decipher.setAuthTag(bundle.subarray(-16));
    assert.throws(() => Buffer.concat([decipher.update(bundle.subarray(12, -16)), decipher.final()]));
    record("surviving predecessor decrypts new data; retired node's cached key is rejected");
    report.after = await queries.listNodes(ctx, { limit: 200 });
    report.edges = await queries.listEdges(ctx, { fromBlock: report.startBlock, limit: 200 });
    report.history = await queries.edgeHistory(ctx, "node7", "node4");
    assert.equal(report.after.nodes.find(node => node.id === "node7").deleted, true);
    assert.equal(report.history.edge.deleted, true);
    assert.equal(report.history.versions.at(-1).deleted, true);
    assert.ok(report.edges.edges.some(edge => edge.fromId === "node1" && edge.toId === "node4" && edge.status === "active"));
    server = await startServer({ config: loadNetwork(config.configPath), nodeId: "node1", port: 0 });
    const base = `http://127.0.0.1:${server.address().port}`;
    for (const endpoint of ["/api/blockchain", "/api/nodes", `/api/edges?fromBlock=${report.startBlock}`, "/api/node?id=node7", "/api/edge-history?from=node7&to=node4", "/api/schema"]) {
      const response = await fetch(base + endpoint); assert.equal(response.status, 200, endpoint); await response.json();
    }
    assert.equal((await fetch(base + "/api/nodes", { method: "POST" })).status, 405);
    record("read-only HTTP API exposes retired nodes, deleted labels, bypass edges and schemas");
    report.endBlock = await ctx.provider.getBlockNumber();
    report.status = "passed";
  } catch (error) {
    report.status = "failed";
    report.error = String(error.message).replace(/\b(?:0x)?[a-fA-F0-9]{64,}\b/g, "[hex]").slice(0, 1000);
    process.exitCode = 1;
  } finally {
    cached?.fill(0);
    if (server) await new Promise(resolve => server.close(resolve));
    report.completedAt = new Date().toISOString();
    fs.writeFileSync(path.join(directory, "report.json"), JSON.stringify(report, null, 2) + "\n", { flag: "wx", mode: 0o600 });
    console.log(`Native lifecycle report: ${path.join(directory, "report.json")} (${report.status})`);
  }
}
main().catch(error => { console.error(error.message); process.exitCode = 1; });
