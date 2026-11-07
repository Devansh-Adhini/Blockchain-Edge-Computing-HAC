const assert = require("node:assert/strict");
const { ethers, network } = require("hardhat");

describe("Voluntary node retirement preserves the surviving HAC", function () {
  this.timeout(60000);
  let registry, signers;
  const levels = [0, 1, 2, 2, 3, 0];
  const c1 = ethers.utils.hexlify(new Uint8Array(125).fill(7));
  const c2 = ethers.utils.hexlify(new Uint8Array(60).fill(9));
  const address = i => signers[i].address;
  const key = (i, epoch = "initial") => ethers.utils.hexlify(ethers.utils.toUtf8Bytes(`node-${i}-${epoch}`));

  async function add(parent, resource) {
    const receipt = await (await registry.connect(signers[resource]).requestRelationship(address(parent), address(resource), true)).wait();
    const id = receipt.events.find(event => event.event === "RelationshipChangeRequested").args.id;
    await (await registry.connect(signers[parent]).resolveRelationship(id)).wait();
  }

  async function keys(indices = levels.map((_, i) => i)) {
    for (const i of indices) {
      const epoch = await registry.requiredKeyEpoch(address(i));
      if (!(await registry.publishedKeyEpoch(address(i))).eq(epoch)) {
        await (await registry.connect(signers[i]).publishNodeKey(key(i, epoch.toString()), epoch)).wait();
      }
    }
  }

  async function label(parent, resource) {
    const pg = await registry.keyGeneration(address(parent));
    const rg = await registry.keyGeneration(address(resource));
    await (await registry.connect(signers[resource]).submitKeyOffer(address(parent), c1, pg, rg)).wait();
    await (await registry.connect(signers[parent]).publishSynchronizedEdge(address(resource), c1, c2, pg, rg)).wait();
  }

  async function graph(count = levels.length) {
    const rows = [];
    for (let i = 0; i < count; ++i) rows.push(await registry.getSuccessors(address(i)));
    return rows.map(row => row.map(value => value.toLowerCase()));
  }

  function reachable(rows, start, target) {
    const destination = address(target).toLowerCase();
    const queue = [start], visited = new Set(queue);
    while (queue.length) {
      const current = queue.shift();
      for (const child of rows[current]) {
        if (child === destination) return true;
        const index = signers.findIndex(signer => signer.address.toLowerCase() === child);
        if (!visited.has(index)) { visited.add(index); queue.push(index); }
      }
    }
    return false;
  }

  beforeEach(async function () {
    assert.equal(network.name, "hardhat");
    signers = await ethers.getSigners();
    registry = await (await ethers.getContractFactory("HierarchicalAccessControl")).deploy();
    await registry.deployed();
    for (let i = 0; i < levels.length; ++i) await (await registry.connect(signers[i]).registerNode(key(i), levels[i])).wait();
  });

  it("splices direct predecessors/successors without changing surviving reachability and rekeys shared descendants once", async function () {
    for (const [parent, resource] of [[0, 1], [1, 2], [1, 3], [2, 4], [3, 4], [5, 2], [0, 2]]) await add(parent, resource);
    await keys();
    for (const [parent, resource] of [[0, 1], [1, 2], [1, 3], [2, 4], [3, 4], [5, 2], [0, 2]]) await label(parent, resource);
    const before = await graph();
    const oldKey = await registry.getPubKey(address(1));
    const oldEpochs = await Promise.all([0, 1, 5].map(i => registry.requiredKeyEpoch(address(i))));
    const directCount = await registry.getEdgeCount(address(0), address(2));
    const receipt = await (await registry.connect(signers[1]).removeNode(address(1))).wait();
    const after = await graph();
    for (const i of [0, 2, 3, 4, 5]) for (const j of [0, 2, 3, 4, 5]) {
      assert.equal(reachable(after, i, j), reachable(before, i, j), `reachability changed for ${i} -> ${j}`);
    }
    assert.deepEqual(await registry.getPredecessors(address(1)), []);
    assert.deepEqual(await registry.getSuccessors(address(1)), []);
    assert.equal(await registry.nodeDeleted(address(1)), true);
    assert.equal(await registry.nodeRegistered(address(1)), true);
    assert.equal(await registry.getPubKey(address(1)), oldKey);
    assert.deepEqual(await registry.getRegisteredNodes(), levels.map((_, i) => address(i)));
    assert.equal((await registry.activeNodeCount()).toString(), "5");
    assert.equal((await registry.getEdgeCount(address(0), address(2))).toString(), directCount.toString());
    const affected = receipt.events.filter(event => event.event === "RekeyRequired").map(event => event.args.who);
    assert.deepEqual(new Set(affected), new Set([address(2), address(3), address(4)]));
    assert.equal(affected.length, 3);
    for (const [offset, i] of [0, 1, 5].entries()) assert.ok((await registry.requiredKeyEpoch(address(i))).eq(oldEpochs[offset]));
    for (const [parent, resource] of [[0, 1], [1, 2], [1, 3]]) {
      assert.equal((await registry.getLatestEdge(address(parent), address(resource))).deleted, true);
      assert.equal(await registry.getRelationship(address(parent), address(resource)), false);
    }
    assert.equal(await registry.getRelationship(address(0), address(3)), true);
    assert.equal(await registry.isSynchronizedEdge(address(0), address(3)), false);
    await assert.rejects(() => registry.connect(signers[1]).submitKeyOffer(address(0), c1, 1, 1), /node-deleted/);
    await keys([2, 3, 4]);
    for (const [parent, resource] of [[0, 2], [0, 3], [2, 4], [3, 4], [5, 2]]) await label(parent, resource);
    assert.equal(await registry.isSynchronizedEdge(address(0), address(3)), true);
    const generation = await registry.getLabelGenerations(address(0), address(3));
    assert.ok(generation.resourceGeneration.eq(await registry.keyGeneration(address(3))));
  });

  it("cancels incident and superseded bypass requests, while retaining unrelated pending work", async function () {
    await add(0, 1); await add(1, 2);
    async function pending(parent, resource, adding) {
      await (await registry.connect(signers[resource]).requestRelationship(address(parent), address(resource), adding)).wait();
      return registry.pendingRequest(address(parent), address(resource));
    }
    const cancelled = [await pending(5, 1, true), await pending(1, 4, true), await pending(1, 2, false), await pending(0, 2, true)];
    const untouched = await pending(5, 3, true);
    await (await registry.connect(signers[1]).removeNode(address(1))).wait();
    for (const id of cancelled) {
      assert.equal((await registry.getRequest(id)).resolved, true);
      assert.equal(await registry.requestCancelled(id), true);
      await assert.rejects(() => registry.connect(signers[1]).resolveRelationship(id), /request-resolved/);
    }
    for (const [p, r] of [[5, 1], [1, 4], [1, 2], [0, 2]]) assert.ok((await registry.pendingRequest(address(p), address(r))).isZero());
    assert.equal((await registry.getRequest(untouched)).resolved, false);
    assert.equal(await registry.requestCancelled(untouched), false);
    await (await registry.connect(signers[5]).resolveRelationship(untouched)).wait();
    assert.equal(await registry.getRelationship(address(5), address(3)), true);
  });

  it("allows only voluntary exits and permanently blocks retired identities from every write path", async function () {
    await assert.rejects(() => registry.connect(signers[0]).removeNode(address(1)), /self-removal-only/);
    await assert.rejects(() => registry.connect(signers[7]).removeNode(address(7)), /node-not-registered/);
    await (await registry.connect(signers[1]).removeNode(address(1))).wait();
    await assert.rejects(() => registry.connect(signers[1]).removeNode(address(1)), /node-deleted/);
    await assert.rejects(() => registry.connect(signers[1]).registerNode(key(1), 1), /node-deleted/);
    await assert.rejects(() => registry.connect(signers[1]).publishNodeKey("0x1234", 1), /node-deleted/);
    await assert.rejects(() => registry.connect(signers[1]).requestRelationship(address(0), address(1), true), /node-deleted/);
    await assert.rejects(() => registry.connect(signers[2]).requestRelationship(address(1), address(2), true), /node-deleted/);
    await assert.rejects(() => registry.connect(signers[1]).publishSynchronizedEdge(address(2), c1, c2, 1, 1), /node-deleted/);
    await assert.rejects(() => registry.connect(signers[1]).registerPublicKey("0x1234"), /use-publishNodeKey/);
    await assert.rejects(() => registry.connect(signers[1]).rotateKey("0x1234", 9), /use-publishNodeKey/);
    await assert.rejects(() => registry.connect(signers[1]).publishEdge(address(2), c1, c2, 1), /use-publishSynchronizedEdge/);
    await assert.rejects(() => registry.connect(signers[1]).deleteEdge(address(2), 1), /use-resolveRelationship/);
  });

  it("supports root, leaf, and disconnected voluntary exits", async function () {
    await add(0, 1); await add(1, 2); await keys();
    await (await registry.connect(signers[2]).removeNode(address(2))).wait();
    assert.deepEqual(await registry.getSuccessors(address(1)), []);
    const receipt = await (await registry.connect(signers[0]).removeNode(address(0))).wait();
    assert.deepEqual(receipt.events.filter(event => event.event === "RekeyRequired").map(event => event.args.who), [address(1)]);
    assert.deepEqual(await registry.getPredecessors(address(1)), []);
    await (await registry.connect(signers[5]).removeNode(address(5))).wait();
    assert.equal((await registry.activeNodeCount()).toString(), "3");
  });

  it("rejects oversized atomic splices before mutation and fits 64 new bypasses under 30M gas", async function () {
    registry = await (await ethers.getContractFactory("HierarchicalAccessControl")).deploy();
    await registry.deployed();
    const deploymentGas = (await registry.deployTransaction.wait()).gasUsed;
    for (let i = 0; i < 18; ++i) await (await registry.connect(signers[i]).registerNode(key(i), i < 8 ? 0 : i === 8 ? 1 : 2)).wait();
    for (let i = 0; i < 8; ++i) await add(i, 8);
    for (let i = 9; i < 18; ++i) await add(8, i);
    const epochBefore = await registry.rekeyEpoch();
    await assert.rejects(() => registry.connect(signers[8]).removeNode(address(8)), /removal-bridge-limit/);
    assert.equal(await registry.nodeDeleted(address(8)), false);
    assert.ok((await registry.rekeyEpoch()).eq(epochBefore));
    assert.equal((await registry.getPredecessors(address(8))).length, 8);
    assert.equal((await registry.getSuccessors(address(8))).length, 9);
    // Existing direct relationships are excluded from the number of NEW bypasses.
    for (let i = 0; i < 8; ++i) await add(i, 9);
    const receipt = await (await registry.connect(signers[8]).removeNode(address(8), { gasLimit: 29000000 })).wait();
    assert.ok(receipt.gasUsed.lt(30000000));
    const bypasses = receipt.events.filter(event => event.event === "RelationshipChanged" && event.args.adding);
    assert.equal(bypasses.length, 64);
    for (let i = 9; i < 18; ++i) assert.equal((await registry.getPredecessors(address(i))).length, 8);
    console.log(`    deployment gas ${deploymentGas}; 64-bypass retirement gas ${receipt.gasUsed}`);
  });
});
