const assert = require("node:assert/strict");
const { ethers } = require("hardhat");
const queries = require("../../agent/queries");

describe("Read-only public ledger queries", function () {
  let registry, actors, ctx;
  const offer = `0x${"11".repeat(125)}`;
  const encrypted = `0x${"22".repeat(60)}`;

  beforeEach(async function () {
    actors = (await ethers.getSigners()).slice(0, 4);
    registry = await (await ethers.getContractFactory("HierarchicalAccessControl")).deploy();
    await registry.deployed();
    for (let index = 0; index < 3; index++) await (await registry.connect(actors[index]).registerNode(`0x${index + 10}`, index)).wait();
    ctx = {
      contract: registry.connect(ethers.provider), provider: ethers.provider, address: registry.address,
      config: { nodes: [
        { id: "node1", address: actors[0].address, keyFile: "PRIVATE_PATH_MUST_NOT_ESCAPE", cryptoKeyDir: "PRIVATE_DIRECTORY_MUST_NOT_ESCAPE" },
        { id: "node2", address: actors[1].address },
        { id: "not-yet-registered", address: actors[3].address },
      ] },
    };
  });

  async function grant() {
    await (await registry.connect(actors[1]).requestRelationship(actors[0].address, actors[1].address, true)).wait();
    await (await registry.connect(actors[0]).resolveRelationship(1)).wait();
    await (await registry.connect(actors[1]).publishNodeKey("0x9901", await registry.requiredKeyEpoch(actors[1].address))).wait();
    const a = await registry.keyGeneration(actors[0].address), b = await registry.keyGeneration(actors[1].address);
    await (await registry.connect(actors[1]).submitKeyOffer(actors[0].address, offer, a, b)).wait();
    await (await registry.connect(actors[0]).publishSynchronizedEdge(actors[1].address, offer, encrypted, a, b)).wait();
  }

  it("enumerates registered addresses beyond local configuration and excludes all private configuration", async function () {
    const response = await queries.listNodes(ctx, { limit: 2 });
    assert.equal(response.page.total, 4);
    assert.equal(response.nodes.length, 2);
    assert.equal(response.page.nextOffset, 2);
    const remaining = await queries.listNodes(ctx, { offset: 2, blockNumber: response.snapshot.blockNumber });
    const all = [...response.nodes, ...remaining.nodes];
    assert.equal(all.find(node => node.address === actors[2].address).id, actors[2].address);
    assert.equal(all.find(node => node.address === actors[3].address).status, "unregistered");
    assert.equal(all.find(node => node.address === actors[0].address).keyGeneration, "1");
    assert.equal(/PRIVATE_|keyFile|cryptoKeyDir|privHex|ekHex/.test(JSON.stringify(all)), false);
    assert.ok(response.snapshot.blockHash);
  });

  it("shows active relationships and direct predecessor/successor lists without submitting transactions", async function () {
    await grant();
    const before = await ethers.provider.getBlockNumber();
    const response = await queries.listEdges(ctx);
    assert.equal(response.edges.length, 1);
    assert.equal(response.edges[0].status, "active");
    assert.equal(response.edges[0].synchronized, true);
    assert.equal(response.edges[0].latest.enc_pk_to, offer);
    assert.equal(response.edges[0].latest.version, "1");
    assert.equal(response.edges[0].versionCount, "1");
    const node = (await queries.nodeInfo(ctx, "node2")).node;
    assert.deepEqual(node.predecessors, [actors[0].address]);
    assert.deepEqual(node.successors, []);
    assert.equal(await ethers.provider.getBlockNumber(), before);
  });

  it("preserves version history, distinguishes superseded labels from deleted latest labels, and pins old snapshots", async function () {
    await grant();
    const a = await registry.keyGeneration(actors[0].address), b = await registry.keyGeneration(actors[1].address);
    await (await registry.connect(actors[0]).publishSynchronizedEdge(actors[1].address, offer, encrypted, a, b)).wait();
    const priorBlock = await ethers.provider.getBlockNumber();
    await (await registry.connect(actors[0]).requestRelationship(actors[0].address, actors[1].address, false)).wait();
    await (await registry.connect(actors[0]).resolveRelationship(2)).wait();
    const first = await queries.edgeHistory(ctx, "node1", "node2", { limit: 1 });
    assert.equal(first.page.total, "2");
    assert.equal(first.page.nextOffset, "1");
    assert.equal(first.versions[0].superseded, true);
    assert.equal(first.versions[0].deleted, false);
    assert.equal(first.edge.status, "deleted");
    const second = await queries.edgeHistory(ctx, "node1", "node2", { offset: 1 });
    assert.equal(second.versions[0].deleted, true);
    assert.equal(second.versions[0].superseded, false);
    const historical = await queries.listEdges(ctx, { blockNumber: priorBlock });
    assert.equal(historical.edges[0].status, "active");
    assert.equal(historical.edges[0].latest.deleted, false);
    assert.equal((await queries.nodeInfo(ctx, "node2")).node.status, "pending-rekey");
  });

  it("returns explicit incomplete event-discovery ranges and rejects unbounded or malformed pagination", async function () {
    await grant();
    const part = await queries.listEdges(ctx, { fromBlock: 0, blockRange: 1 });
    assert.equal(part.discovery.complete, false);
    assert.equal(part.discovery.nextFromBlock, 1);
    for (const options of [{ limit: 0 }, { limit: 201 }, { offset: -1 }, { blockRange: 100001 }, { blockNumber: "latest" }]) {
      await assert.rejects(() => queries.listEdges(ctx, options), queries.QueryError);
    }
    await assert.rejects(() => queries.nodeInfo(ctx, "../key"), /Unknown node ID/);
    assert.equal(queries.getSchemas().$defs.node.properties.status.enum.includes("deleted"), true);
  });

  it("distinguishes a nonexistent relationship from a deleted label", async function () {
    const absent = await queries.edgeHistory(ctx, "node1", actors[2].address);
    assert.equal(absent.edge.status, "absent");
    assert.equal(absent.edge.deleted, false);
    assert.equal(absent.edge.latest, null);
    assert.deepEqual(absent.versions, []);
  });

  it("reports a relationship removed before any label was published as deleted", async function () {
    await (await registry.connect(actors[1]).requestRelationship(actors[0].address, actors[1].address, true)).wait();
    await (await registry.connect(actors[0]).resolveRelationship(1)).wait();
    await (await registry.connect(actors[1]).requestRelationship(actors[0].address, actors[1].address, false)).wait();
    await (await registry.connect(actors[1]).resolveRelationship(2)).wait();
    const response = await queries.edgeHistory(ctx, "node1", "node2");
    assert.equal(response.edge.status, "deleted");
    assert.equal(response.edge.deleted, true);
    assert.equal(response.edge.latest, null);
    assert.equal(response.edge.versionCount, "0");
  });

  it("shows retired nodes and fresh bypass adjacency before encrypted labels exist", async function () {
    await (await registry.connect(actors[1]).requestRelationship(actors[0].address, actors[1].address, true)).wait();
    await (await registry.connect(actors[0]).resolveRelationship(1)).wait();
    await (await registry.connect(actors[2]).requestRelationship(actors[1].address, actors[2].address, true)).wait();
    await (await registry.connect(actors[1]).resolveRelationship(2)).wait();
    await (await registry.connect(actors[1]).removeNode(actors[1].address)).wait();
    const retired = (await queries.nodeInfo(ctx, "node2")).node;
    assert.equal(retired.deleted, true);
    assert.equal(retired.registered, true);
    assert.equal(retired.status, "deleted");
    const response = await queries.listEdges(ctx);
    const bypass = response.edges.find(edge => edge.from === actors[0].address && edge.to === actors[2].address);
    assert.equal(bypass.relationshipActive, true);
    assert.equal(bypass.status, "pending-rekey");
    assert.equal(bypass.latest, null);
    assert.equal(response.edges.filter(edge => edge.status === "deleted").length, 2);
    assert.deepEqual((await queries.nodeInfo(ctx, "node1")).node.successors, [actors[2].address]);
  });

  it("refuses a response if the selected block changes during its reads", async function () {
    let calls = 0;
    const head = await ethers.provider.getBlockNumber();
    const provider = { getBlock: async () => ({ number: head, hash: calls++ ? "0xchanged" : "0xoriginal" }) };
    const fake = { ...ctx, provider };
    await assert.rejects(() => queries.nodeInfo(fake, "node1"), error => error.statusCode === 409);
  });
});
