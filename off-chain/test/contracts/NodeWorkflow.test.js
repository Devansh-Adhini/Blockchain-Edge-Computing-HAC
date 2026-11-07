const assert = require("node:assert/strict");
const fs = require("node:fs");
const os = require("node:os");
const path = require("node:path");
const { ethers, network } = require("hardhat");
const { callCrypto } = require("../../agent/crypto/keys");
const { currentGraph, findPath, isLabel, OFFER_MARKER, acceptOffer } = require("../../agent/runtime");

describe("Generalized node workflow with the real Python engine", function () {
  this.timeout(30000);
  let registry;
  let nodes;
  let signers;
  let material;
  let directory;

  function context(index) {
    return {
      config: { nodes }, node: nodes[index],
      contract: registry.connect(signers[index]), provider: ethers.provider,
    };
  }

  function crypto(index, command, extra = {}) {
    return callCrypto(command, {
      entityId: nodes[index].address, keystoreDir: nodes[index].cryptoKeyDir, ...extra,
    });
  }

  function nodeAddress(index) {
    return nodes[index].address.toLowerCase();
  }

  async function offer(resourceIndex, authorizerIndex) {
    const recipientPubHex = await registry.getPubKey(nodes[authorizerIndex].address);
    const result = crypto(resourceIndex, "offer", { recipientPubHex });
    const count = await registry.getEdgeCount(nodes[resourceIndex].address, nodes[authorizerIndex].address);
    const version = count.isZero() ? 1 : (await registry.getLatestEdge(
      nodes[resourceIndex].address, nodes[authorizerIndex].address
    )).version.add(1);
    await (await registry.connect(signers[resourceIndex]).publishEdge(
      nodes[authorizerIndex].address, `0x${result.offerHex}`, OFFER_MARKER, version
    )).wait();
    return `0x${result.offerHex}`;
  }

  async function authorize(authorizerIndex, resourceIndex) {
    const offerHex = await offer(resourceIndex, authorizerIndex);
    await acceptOffer(context(authorizerIndex), nodes[resourceIndex].id, offerHex);
    return offerHex;
  }

  async function hierarchy() {
    await authorize(0, 1);
    await authorize(1, 2);
    return currentGraph(context(0));
  }

  beforeEach(async function () {
    assert.equal(network.name, "hardhat", "Run integration unit tests with --network hardhat");
    signers = (await ethers.getSigners()).slice(0, 4);
    const factory = await ethers.getContractFactory("HierarchicalAccessControl");
    registry = await factory.deploy();
    await registry.deployed();
    directory = fs.mkdtempSync(path.join(os.tmpdir(), "hac-workflow-test-"));
    nodes = ["N1", "N2", "N4", "Disconnected"].map((id, index) => ({
      id, address: signers[index].address, level: index === 3 ? 2 : index,
      cryptoKeyDir: path.join(directory, id),
    }));
    material = [];
    for (let index = 0; index < nodes.length; index++) {
      const keys = crypto(index, "keygen");
      material.push(keys);
      await (await registry.connect(signers[index]).registerPublicKey(`0x${keys.pubHex}`)).wait();
    }
  });

  afterEach(function () {
    if (!directory) return;
    // Delete only the unique test directory created immediately above.
    const relative = path.relative(path.resolve(os.tmpdir()), path.resolve(directory));
    assert.match(relative, /^hac-workflow-test-[^\\/]+$/);
    fs.rmSync(directory, { recursive: true, force: true });
    directory = undefined;
  });

  it("derives a descendant through BFS using only the authorizer's local keystore", async function () {
    const { graph, labels } = await hierarchy();
    const route = findPath(graph, nodeAddress(0), nodeAddress(2));
    assert.deepEqual(route, [nodeAddress(0), nodeAddress(1), nodeAddress(2)]);
    const edges = route.slice(1).map((address, index) => labels.get(`${route[index]}:${address}`));

    // A resource cannot decrypt a label encrypted under its authorizer's key.
    assert.throws(() => crypto(1, "derive", { edges: [edges[0]] }), /Local crypto operation failed/);
    for (let index = 1; index < nodes.length; index++) {
      fs.renameSync(nodes[index].cryptoKeyDir, `${nodes[index].cryptoKeyDir}.offline`);
      assert.equal(fs.existsSync(nodes[index].cryptoKeyDir), false);
    }
    const result = crypto(0, "derive", { edges });
    // Avoid including key values in an assertion failure's diagnostic output.
    assert.ok(result.ekHex === material[2].ekHex, "Derived key must match the resource's local key");
    assert.ok(result.ekHex !== material[0].ekHex, "The resource must have an independent key");
  });

  it("does not turn phase-one offers into authorization paths", async function () {
    await offer(1, 0);
    const { graph, labels } = await currentGraph(context(0));
    assert.equal(labels.size, 0);
    assert.equal(findPath(graph, nodeAddress(0), nodeAddress(1)), null);
    assert.equal(findPath(graph, nodeAddress(1), nodeAddress(0)), null);
    const storedOffer = await registry.getLatestEdge(nodes[1].address, nodes[0].address);
    assert.equal(isLabel(storedOffer), false);
  });

  it("rejects reverse, equal-level, self, and disconnected authorization", async function () {
    const { graph } = await hierarchy();
    assert.equal(findPath(graph, nodeAddress(2), nodeAddress(0)), null);
    assert.equal(findPath(graph, nodeAddress(3), nodeAddress(2)), null);
    await assert.rejects(() => acceptOffer(context(2), nodes[0].id), /smaller hierarchy level/);
    await assert.rejects(() => acceptOffer(context(2), nodes[3].id), /smaller hierarchy level/);
    await assert.rejects(() => acceptOffer(context(0), nodes[0].id), /Self edges/);
  });

  it("excludes a deleted latest label without falling back to historical authorization", async function () {
    await authorize(0, 1);
    await authorize(0, 1);
    assert.equal((await registry.getEdgeCount(nodes[0].address, nodes[1].address)).toString(), "2");
    await (await registry.connect(signers[0]).deleteEdge(
      nodes[1].address, ethers.BigNumber.from("18446744073709551615")
    )).wait();
    const { graph } = await currentGraph(context(0));
    assert.equal(findPath(graph, nodeAddress(0), nodeAddress(1)), null);
    assert.equal((await registry.getEdgeByIndex(nodes[0].address, nodes[1].address, 0)).deleted, false);
    assert.equal((await registry.getLatestEdge(nodes[0].address, nodes[1].address)).deleted, true);
  });

  it("excludes unmarked and mismatched historical labels even when their byte lengths are valid", async function () {
    const rawOffer = crypto(1, "offer", { recipientPubHex: `0x${material[0].pubHex}` });
    const label = crypto(0, "label", { offerHex: rawOffer.offerHex });
    await (await registry.connect(signers[0]).publishEdge(
      nodes[1].address, `0x${label.enc_pk_to}`, `0x${label.e_under}`, 1
    )).wait();
    const edge = await registry.getLatestEdge(nodes[0].address, nodes[1].address);
    assert.equal(isLabel(edge), true);
    assert.equal(findPath((await currentGraph(context(0))).graph, nodeAddress(0), nodeAddress(1)), null);

    await (await registry.connect(signers[1]).publishEdge(
      nodes[0].address, `0x${rawOffer.offerHex}`, "0x01", 1
    )).wait();
    assert.equal(findPath((await currentGraph(context(0))).graph, nodeAddress(0), nodeAddress(1)), null);
    await offer(1, 0); // A different valid offer must not authenticate the old label.
    assert.equal(findPath((await currentGraph(context(0))).graph, nodeAddress(0), nodeAddress(1)), null);
  });

  it("accepts each current offer once and ignores a superseded offer event", async function () {
    const initialOffer = await authorize(0, 1);
    await acceptOffer(context(0), nodes[1].id, initialOffer);
    assert.equal((await registry.getEdgeCount(nodes[0].address, nodes[1].address)).toString(), "1");

    const replacementOffer = await offer(1, 0);
    await acceptOffer(context(0), nodes[1].id, initialOffer);
    assert.equal((await registry.getEdgeCount(nodes[0].address, nodes[1].address)).toString(), "1");
    assert.equal(findPath((await currentGraph(context(0))).graph, nodeAddress(0), nodeAddress(1)), null);
    await acceptOffer(context(0), nodes[1].id, replacementOffer);
    await acceptOffer(context(0), nodes[1].id, replacementOffer);
    assert.equal((await registry.getEdgeCount(nodes[0].address, nodes[1].address)).toString(), "2");
    assert.deepEqual(findPath((await currentGraph(context(0))).graph, nodeAddress(0), nodeAddress(1)), [nodeAddress(0), nodeAddress(1)]);
  });

  it("does not resurrect a deleted label when an already-processed offer is replayed", async function () {
    const initialOffer = await authorize(0, 1);
    await (await registry.connect(signers[0]).deleteEdge(
      nodes[1].address, ethers.BigNumber.from("18446744073709551615")
    )).wait();
    await acceptOffer(context(0), nodes[1].id, initialOffer);
    await acceptOffer(context(0), nodes[1].id);
    assert.equal((await registry.getEdgeCount(nodes[0].address, nodes[1].address)).toString(), "1");
    assert.equal(findPath((await currentGraph(context(0))).graph, nodeAddress(0), nodeAddress(1)), null);

    const newOffer = await offer(1, 0);
    await acceptOffer(context(0), nodes[1].id, newOffer);
    assert.equal((await registry.getEdgeCount(nodes[0].address, nodes[1].address)).toString(), "2");
    assert.deepEqual(findPath((await currentGraph(context(0))).graph, nodeAddress(0), nodeAddress(1)), [nodeAddress(0), nodeAddress(1)]);
  });

  it("rejects an authenticated-encryption label whose ciphertext was modified", async function () {
    await authorize(0, 1);
    const original = await registry.getLatestEdge(nodes[0].address, nodes[1].address);
    const altered = ethers.utils.arrayify(original.e_under);
    altered[altered.length - 1] ^= 1;
    await (await registry.connect(signers[0]).publishEdge(
      nodes[1].address, original.enc_pk_to, ethers.utils.hexlify(altered), 2
    )).wait();
    const { labels } = await currentGraph(context(0));
    const edge = labels.get(`${nodeAddress(0)}:${nodeAddress(1)}`);
    assert.ok(edge, "The registry cannot authenticate encrypted bytes itself");
    assert.throws(() => crypto(0, "derive", { edges: [edge] }), /Local crypto operation failed/);
  });

  it("requires a current offer and matching local registered identity before acceptance", async function () {
    await assert.rejects(() => acceptOffer(context(0), nodes[1].id), /No current resource key offer/);
    await offer(1, 0);
    await (await registry.connect(signers[0]).registerPublicKey(`0x${material[3].pubHex}`)).wait();
    await assert.rejects(() => acceptOffer(context(0), nodes[1].id), /Local and registered public key differ/);
    assert.equal((await registry.getEdgeCount(nodes[0].address, nodes[1].address)).toString(), "0");
  });
});
