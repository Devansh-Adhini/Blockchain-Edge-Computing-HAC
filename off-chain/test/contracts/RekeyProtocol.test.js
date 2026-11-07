const assert = require("node:assert/strict");
const { ethers, network } = require("hardhat");

// These contract tests use opaque fixture bytes. Real encryption and independent
// worker processes are exercised by the separate crypto/workflow suites.
describe("Registered node relationship and rekey protocol", function () {
  this.timeout(60000);
  let registry;
  let signers;
  let deploymentGas;
  const levels = [0, 1, 1, 2, 3, 3];
  const ciphertext = ethers.utils.hexlify(new Uint8Array(125).fill(7));
  const label = ethers.utils.hexlify(new Uint8Array(60).fill(9));

  function address(index) { return signers[index].address; }
  function publicKey(index, epoch = "initial") {
    return ethers.utils.hexlify(ethers.utils.toUtf8Bytes(`public-node-${index}-${epoch}`));
  }

  async function request(authorizer, resource, adding, caller = resource) {
    const receipt = await (await registry.connect(signers[caller]).requestRelationship(
      address(authorizer), address(resource), adding
    )).wait();
    const event = receipt.events.find(entry => entry.event === "RelationshipChangeRequested");
    assert.ok(event, "relationship request event missing");
    return event.args.id;
  }

  async function resolve(authorizer, resource, adding = true, caller = authorizer) {
    const id = await request(authorizer, resource, adding);
    const receipt = await (await registry.connect(signers[caller]).resolveRelationship(id)).wait();
    return { id, receipt };
  }

  async function publishCurrentKey(index) {
    const epoch = await registry.requiredKeyEpoch(address(index));
    const published = await registry.publishedKeyEpoch(address(index));
    if (epoch.eq(published)) return;
    await (await registry.connect(signers[index]).publishNodeKey(publicKey(index, epoch.toString()), epoch)).wait();
  }

  async function settleAllKeys() {
    for (let index = 0; index < levels.length; index++) await publishCurrentKey(index);
  }

  async function publishOffer(authorizer, resource, c1 = ciphertext) {
    const authorizerGeneration = await registry.keyGeneration(address(authorizer));
    const resourceGeneration = await registry.keyGeneration(address(resource));
    const receipt = await (await registry.connect(signers[resource]).submitKeyOffer(
      address(authorizer), c1, authorizerGeneration, resourceGeneration
    )).wait();
    return { authorizerGeneration, resourceGeneration, receipt };
  }

  async function synchronize(authorizer, resource) {
    const { authorizerGeneration, resourceGeneration } = await publishOffer(authorizer, resource);
    return (await registry.connect(signers[authorizer]).publishSynchronizedEdge(
      address(resource), ciphertext, label, authorizerGeneration, resourceGeneration
    )).wait();
  }

  async function readyEdge(authorizer, resource) {
    await resolve(authorizer, resource);
    await settleAllKeys();
    await synchronize(authorizer, resource);
  }

  beforeEach(async function () {
    assert.equal(network.name, "hardhat", "Run protocol unit tests with --network hardhat");
    signers = await ethers.getSigners();
    const factory = await ethers.getContractFactory("HierarchicalAccessControl");
    registry = await factory.deploy();
    await registry.deployed();
    deploymentGas = (await registry.deployTransaction.wait()).gasUsed;
    for (let index = 0; index < levels.length; index++) {
      await (await registry.connect(signers[index]).registerNode(publicKey(index), levels[index])).wait();
    }
  });

  it("registers immutable levels and initial key generations without rotating on repeated startup", async function () {
    assert.ok(deploymentGas.lt(4700000), "Contract deployment must fit the recovered 4.7M block gas limit");
    assert.equal(await registry.nodeRegistered(address(0)), true);
    assert.equal(await registry.nodeRegistered(address(6)), false);
    assert.equal(await registry.nodeLevel(address(3)), 2);
    assert.equal((await registry.keyGeneration(address(0))).toString(), "1");
    assert.equal((await registry.requiredKeyEpoch(address(0))).toString(), "0");
    assert.equal((await registry.publishedKeyEpoch(address(0))).toString(), "0");
    await (await registry.registerNode(publicKey(0), 0)).wait();
    assert.equal((await registry.keyGeneration(address(0))).toString(), "1");
    await assert.rejects(() => registry.registerNode(publicKey(0), 1), /level-immutable/);
    await assert.rejects(() => registry.registerNode("0xab", 0), /registered-key-mismatch/);
    await assert.rejects(() => registry.connect(signers[6]).registerNode("0x", 0), /pubKey-empty/);
  });

  it("authenticates requests and acceptance, rejects invalid levels, and resolves each request once", async function () {
    await assert.rejects(() => registry.connect(signers[5]).requestRelationship(address(0), address(1), true), /resource-only/);
    await assert.rejects(() => registry.requestRelationship(address(0), address(1), true), /resource-only/);
    await assert.rejects(() => registry.connect(signers[1]).requestRelationship(address(1), address(1), true), /self-edge/);
    await assert.rejects(() => registry.connect(signers[2]).requestRelationship(address(1), address(2), true), /invalid-level/);
    await assert.rejects(() => registry.connect(signers[0]).requestRelationship(address(1), address(0), true), /invalid-level/);
    await assert.rejects(() => registry.connect(signers[6]).requestRelationship(address(0), address(6), true), /node-not-registered/);
    await assert.rejects(() => registry.requestRelationship(address(0), address(1), false), /relationship-state/);

    const id = await request(0, 1, true);
    assert.equal((await registry.requestCount()).toString(), "1");
    assert.equal((await registry.pendingRequest(address(0), address(1))).toString(), id.toString());
    const pending = await registry.getRequest(id);
    assert.equal(pending.authorizer, address(0));
    assert.equal(pending.resource, address(1));
    assert.equal(pending.adding, true);
    assert.equal(pending.resolved, false);
    await assert.rejects(() => registry.connect(signers[1]).requestRelationship(address(0), address(1), true), /request-pending/);
    await assert.rejects(() => registry.connect(signers[1]).resolveRelationship(id), /authorizer-only/);
    await assert.rejects(() => registry.connect(signers[5]).resolveRelationship(id), /authorizer-only/);
    const receipt = await (await registry.resolveRelationship(id)).wait();
    const changed = receipt.events.find(entry => entry.event === "RelationshipChanged");
    assert.equal(changed.args.id.toString(), id.toString());
    assert.equal(changed.args.adding, true);
    assert.equal(await registry.getRelationship(address(0), address(1)), true);
    assert.equal((await registry.pendingRequest(address(0), address(1))).toString(), "0");
    assert.equal((await registry.getRequest(id)).resolved, true);
    await assert.rejects(() => registry.resolveRelationship(id), /request-resolved/);
    await assert.rejects(() => registry.getRequest(0), /request-not-found/);
    await assert.rejects(() => registry.resolveRelationship(99), /request-not-found/);
    await assert.rejects(() => registry.connect(signers[1]).requestRelationship(address(0), address(1), true), /relationship-state/);
  });

  it("invalidates the newly granted resource and all descendants before accepting fresh offers", async function () {
    await readyEdge(3, 4);
    await readyEdge(1, 3);
    await readyEdge(1, 4); // Two paths to N4 must invalidate it only once.
    const previous = await registry.keyGeneration(address(3));
    const { receipt } = await resolve(0, 1);
    const epoch = await registry.rekeyEpoch();
    const affected = receipt.events.filter(entry => entry.event === "RekeyRequired").map(entry => entry.args.who);
    assert.equal(affected.length, 3);
    assert.deepEqual(new Set(affected), new Set([address(1), address(3), address(4)]));
    for (const index of [1, 3, 4]) {
      assert.equal((await registry.requiredKeyEpoch(address(index))).toString(), epoch.toString());
      assert.ok(!(await registry.publishedKeyEpoch(address(index))).eq(epoch));
    }
    assert.equal((await registry.requiredKeyEpoch(address(0))).toString(), "0");
    assert.equal((await registry.requiredKeyEpoch(address(2))).toString(), "0");
    assert.equal((await registry.requiredKeyEpoch(address(5))).toString(), "0");
    assert.equal(await registry.isSynchronizedEdge(address(1), address(3)), false);
    await assert.rejects(() => publishOffer(0, 1), /keys-not-ready/);
    await settleAllKeys();
    assert.equal((await registry.keyGeneration(address(3))).toString(), previous.add(1).toString());
    assert.equal(await registry.isSynchronizedEdge(address(1), address(3)), false);
    await synchronize(0, 1);
    await synchronize(1, 3);
    await synchronize(3, 4);
    assert.equal(await registry.isSynchronizedEdge(address(0), address(1)), true);
    assert.equal(await registry.isSynchronizedEdge(address(1), address(3)), true);
    assert.equal(await registry.isSynchronizedEdge(address(3), address(4)), true);
  });

  it("allows either endpoint to remove a relationship and rotates a shared descendant subtree once", async function () {
    await readyEdge(0, 1);
    await readyEdge(0, 2);
    await readyEdge(1, 3);
    await readyEdge(2, 3);
    await readyEdge(3, 4);
    const unchanged = await registry.requiredKeyEpoch(address(1));
    await assert.rejects(() => registry.connect(signers[5]).requestRelationship(address(1), address(3), false), /endpoint-only/);
    const id = await request(1, 3, false, 3);
    await assert.rejects(() => registry.connect(signers[5]).resolveRelationship(id), /endpoint-only/);
    const receipt = await (await registry.connect(signers[3]).resolveRelationship(id)).wait();
    const epoch = await registry.rekeyEpoch();
    const affected = receipt.events.filter(entry => entry.event === "RekeyRequired");
    assert.equal(affected.length, 2);
    assert.deepEqual(new Set(affected.map(entry => entry.args.who)), new Set([address(3), address(4)]));
    assert.equal((await registry.requiredKeyEpoch(address(1))).toString(), unchanged.toString());
    assert.equal((await registry.requiredKeyEpoch(address(3))).toString(), epoch.toString());
    assert.equal((await registry.requiredKeyEpoch(address(4))).toString(), epoch.toString());
    assert.equal(await registry.getRelationship(address(1), address(3)), false);
    assert.equal(await registry.getRelationship(address(2), address(3)), true);
    assert.deepEqual(await registry.getChildren(address(1)), []);
    assert.deepEqual(await registry.getParents(address(3)), [address(2)]);
    assert.equal((await registry.getLatestEdge(address(1), address(3))).deleted, true);
    assert.ok(receipt.events.some(entry => entry.event === "EdgeDeleted"));
    assert.equal(await registry.isSynchronizedEdge(address(2), address(3)), false);
    await settleAllKeys();
    await synchronize(2, 3);
    await synchronize(3, 4);
    assert.equal(await registry.isSynchronizedEdge(address(2), address(3)), true);
    await assert.rejects(() => publishOffer(1, 3), /relationship-inactive/);
  });

  it("publishes only a node's latest required replacement key and rejects stale or repeated epochs", async function () {
    await resolve(0, 1);
    const epoch = await registry.requiredKeyEpoch(address(1));
    await assert.rejects(() => registry.connect(signers[1]).publishNodeKey(publicKey(1, "next"), 0), /key-epoch-not-current/);
    await assert.rejects(() => registry.connect(signers[1]).publishNodeKey(publicKey(1), epoch), /public-key-unchanged/);
    await assert.rejects(() => registry.connect(signers[1]).publishNodeKey("0x", epoch), /pubKey-empty/);
    await assert.rejects(() => registry.connect(signers[6]).publishNodeKey("0xaa", epoch), /node-not-registered/);
    const receipt = await (await registry.connect(signers[1]).publishNodeKey(publicKey(1, "next"), epoch)).wait();
    const event = receipt.events.find(entry => entry.event === "NodeKeyPublished");
    assert.equal(event.args.who, address(1));
    assert.equal(event.args.epoch.toString(), epoch.toString());
    assert.equal(event.args.generation.toString(), "2");
    assert.equal((await registry.publishedKeyEpoch(address(1))).toString(), epoch.toString());
    assert.equal(await registry.getPubKey(address(1)), publicKey(1, "next"));
    assert.equal(await registry.getPubKey(address(0)), publicKey(0));
    await assert.rejects(() => registry.connect(signers[1]).publishNodeKey(publicKey(1, "again"), epoch), /key-epoch-not-current/);
  });

  it("supersedes unfinished rotations when a later relationship change affects the same resource", async function () {
    await resolve(0, 3);
    const firstEpoch = await registry.requiredKeyEpoch(address(3));
    await resolve(1, 3);
    const latestEpoch = await registry.requiredKeyEpoch(address(3));
    assert.ok(latestEpoch.gt(firstEpoch));
    await assert.rejects(() => registry.connect(signers[3]).publishNodeKey(publicKey(3, "outdated"), firstEpoch), /key-epoch-not-current/);
    await publishCurrentKey(3);
    assert.equal((await registry.publishedKeyEpoch(address(3))).toString(), latestEpoch.toString());
    assert.equal((await registry.keyGeneration(address(3))).toString(), "2");
  });

  it("binds offers and labels to current generations and the resource's authenticated offer", async function () {
    await resolve(0, 1);
    await settleAllKeys();
    const pg = await registry.keyGeneration(address(0));
    const cg = await registry.keyGeneration(address(1));
    await assert.rejects(() => registry.connect(signers[1]).submitKeyOffer(address(0), "0x01", pg, cg), /offer-length/);
    await assert.rejects(() => registry.connect(signers[2]).submitKeyOffer(address(0), ciphertext, pg, cg), /relationship-inactive/);
    await assert.rejects(() => registry.connect(signers[1]).submitKeyOffer(address(0), ciphertext, pg, cg.sub(1)), /key-generation-stale/);
    const { receipt } = await publishOffer(0, 1);
    const offered = receipt.events.find(entry => entry.event === "KeyOffered");
    assert.equal(offered.args.authorizer, address(0));
    assert.equal(offered.args.resource, address(1));
    const stored = await registry.getKeyOffer(address(0), address(1));
    assert.equal(stored.ciphertext, ciphertext);
    assert.equal(stored.authorizerGeneration.toString(), pg.toString());
    assert.equal(stored.resourceGeneration.toString(), cg.toString());
    await assert.rejects(() => registry.publishSynchronizedEdge(address(1), ciphertext, "0x01", pg, cg), /label-length/);
    const different = ethers.utils.hexlify(new Uint8Array(125).fill(8));
    await assert.rejects(() => registry.publishSynchronizedEdge(address(1), different, label, pg, cg), /offer-mismatch/);
    await assert.rejects(() => registry.connect(signers[2]).publishSynchronizedEdge(address(1), ciphertext, label, pg, cg), /relationship-inactive/);
    await (await registry.publishSynchronizedEdge(address(1), ciphertext, label, pg, cg)).wait();
    assert.equal(await registry.isSynchronizedEdge(address(0), address(1)), true);
    await (await registry.publishSynchronizedEdge(address(1), ciphertext, label, pg, cg)).wait();
    assert.equal((await registry.getLatestEdge(address(0), address(1))).version.toString(), "2");

    await assert.rejects(() => request(2, 1, true), /invalid-level/);
  });

  it("rejects old offers and label generations after rekeying while retaining audit history", async function () {
    await readyEdge(0, 3);
    const oldParent = await registry.keyGeneration(address(0));
    const oldChild = await registry.keyGeneration(address(3));
    await resolve(1, 3);
    await assert.rejects(() => registry.publishSynchronizedEdge(address(3), ciphertext, label, oldParent, oldChild), /keys-not-ready/);
    await publishCurrentKey(3);
    await assert.rejects(() => registry.publishSynchronizedEdge(address(3), ciphertext, label, oldParent, oldChild), /key-generation-stale/);
    const newChild = await registry.keyGeneration(address(3));
    await assert.rejects(() => registry.publishSynchronizedEdge(address(3), ciphertext, label, oldParent, newChild), /offer-generation-stale/);
    assert.equal(await registry.isSynchronizedEdge(address(0), address(3)), false);
    await synchronize(0, 3);
    assert.equal(await registry.isSynchronizedEdge(address(0), address(3)), true);
    assert.equal((await registry.getEdgeCount(address(0), address(3))).toString(), "2");
    assert.equal((await registry.getEdgeByIndex(address(0), address(3), 0)).deleted, false);
  });

  it("blocks legacy methods from bypassing registered key epochs or relationships", async function () {
    await assert.rejects(() => registry.registerPublicKey("0xaa"), /use-publishNodeKey/);
    await assert.rejects(() => registry.rotateKey("0xaa", 2), /use-publishNodeKey/);
    await assert.rejects(() => registry.publishEdge(address(1), ciphertext, label, 1), /use-publishSynchronizedEdge/);
    await assert.rejects(() => registry.deleteEdge(address(1), 1), /use-resolveRelationship/);
    await (await registry.connect(signers[6]).registerPublicKey("0xbb")).wait();
    await assert.rejects(() => registry.connect(signers[6]).publishEdge(address(1), ciphertext, label, 1), /use-publishSynchronizedEdge/);
    await assert.rejects(() => registry.connect(signers[6]).deleteEdge(address(1), 1), /use-resolveRelationship/);
  });

  it("keeps active adjacency unique across deletion and re-addition", async function () {
    await readyEdge(0, 1);
    await resolve(0, 1, false, 1);
    assert.deepEqual(await registry.getChildren(address(0)), []);
    assert.deepEqual(await registry.getParents(address(1)), []);
    await resolve(0, 1);
    await settleAllKeys();
    await synchronize(0, 1);
    assert.deepEqual(await registry.getChildren(address(0)), [address(1)]);
    assert.deepEqual(await registry.getParents(address(1)), [address(0)]);
    assert.equal((await registry.getEdgeCount(address(0), address(1))).toString(), "2");
    assert.equal((await registry.getEdgeByIndex(address(0), address(1), 0)).deleted, true);
  });

  it("bounds registration to 128 independent nodes", async function () {
    const limit = Number(await registry.MAX_NODES());
    assert.equal(limit, 128);
    for (let index = levels.length; index <= limit; index++) {
      const account = ethers.utils.getAddress(`0x${(index + 1000).toString(16).padStart(40, "0")}`);
      await network.provider.send("hardhat_setBalance", [account, "0x1000000000000000000"]);
      await network.provider.send("hardhat_impersonateAccount", [account]);
      const signer = ethers.provider.getSigner(account);
      if (index < limit) await (await registry.connect(signer).registerNode("0x01", 4)).wait();
      else await assert.rejects(() => registry.connect(signer).registerNode("0x01", 4), /node-limit/);
      await network.provider.send("hardhat_stopImpersonatingAccount", [account]);
    }
    // Exercise the highest supported child bit, not only the low indices used
    // by the other fixtures. An unready descendant is still re-invalidated.
    const lastAccount = ethers.utils.getAddress(`0x${(127 + 1000).toString(16).padStart(40, "0")}`);
    await network.provider.send("hardhat_impersonateAccount", [lastAccount]);
    await (await registry.connect(ethers.provider.getSigner(lastAccount)).requestRelationship(
      address(1), lastAccount, true
    )).wait();
    await (await registry.connect(signers[1]).resolveRelationship(await registry.requestCount())).wait();
    await network.provider.send("hardhat_stopImpersonatingAccount", [lastAccount]);
    const { receipt } = await resolve(0, 1);
    const epoch = await registry.rekeyEpoch();
    assert.equal((await registry.requiredKeyEpoch(lastAccount)).toString(), epoch.toString());
    assert.equal(receipt.events.filter(entry => entry.event === "RekeyRequired").length, 2);
    assert.ok(receipt.gasUsed.lt(4700000), "Subtree invalidation must fit the recovered block gas limit");
  });
});
