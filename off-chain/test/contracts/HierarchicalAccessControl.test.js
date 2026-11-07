const assert = require("node:assert/strict");
const { ethers, network } = require("hardhat");

// This suite uses Hardhat only to exercise the existing contract in isolation.
// It does not establish Besu connectivity, QBFT consensus, or cryptographic rekeying.
describe("HierarchicalAccessControl registry", function () {
  let registry;
  let publisher;
  let recipient;
  let other;
  const publisherKey = "0x020102";
  const recipientKey = "0x030405";
  const encryptedKey = "0x102030";
  const encryptedLabel = "0x405060";
  const latestVersion = ethers.BigNumber.from("18446744073709551615");

  beforeEach(async function () {
    assert.equal(network.name, "hardhat", "Run registry unit tests with --network hardhat");
    [publisher, recipient, other] = await ethers.getSigners();
    const factory = await ethers.getContractFactory("HierarchicalAccessControl");
    registry = await factory.deploy();
    await registry.deployed();
  });

  async function registerParticipants() {
    await (await registry.connect(publisher).registerPublicKey(publisherKey)).wait();
    await (await registry.connect(recipient).registerPublicKey(recipientKey)).wait();
  }

  async function publish(version = 1) {
    return (await registry.connect(publisher).publishEdge(
      recipient.address, encryptedKey, encryptedLabel, version
    )).wait();
  }

  it("registers independent public keys and updates only the sender's key", async function () {
    assert.equal(await registry.hasPubKey(publisher.address), false);
    await registerParticipants();
    assert.equal(await registry.hasPubKey(publisher.address), true);
    assert.equal(await registry.getPubKey(publisher.address), publisherKey);
    assert.equal(await registry.pubKeys(recipient.address), recipientKey);

    const nextKey = "0x040607";
    const receipt = await (await registry.connect(publisher).registerPublicKey(nextKey)).wait();
    const event = receipt.events.find((entry) => entry.event === "KeyRegistered");
    assert.ok(event, "registration event missing");
    assert.equal(event.args.who, publisher.address);
    assert.equal(event.args.pubKey, nextKey);
    assert.equal(await registry.getPubKey(publisher.address), nextKey);
    assert.equal(await registry.getPubKey(recipient.address), recipientKey);
    await assert.rejects(() => registry.registerPublicKey("0x"), /pubKey-empty/);
  });

  it("records encrypted bytes, publisher identity, and an auditable publication event", async function () {
    await registerParticipants();
    const receipt = await publish(7);
    const edge = await registry.getLatestEdge(publisher.address, recipient.address);
    assert.equal(edge.from_, publisher.address);
    assert.equal(edge.to_, recipient.address);
    assert.equal(edge.enc_pk_to, encryptedKey);
    assert.equal(edge.e_under, encryptedLabel);
    assert.equal(edge.version.toString(), "7");
    assert.equal(edge.deleted, false);
    assert.equal((await registry.getEdgeCount(publisher.address, recipient.address)).toString(), "1");

    const event = receipt.events.find((entry) => entry.event === "EdgePublished");
    assert.ok(event, "publication event missing");
    assert.equal(event.args.from, publisher.address);
    assert.equal(event.args.to, recipient.address);
    assert.equal(event.args.enc_pk_to, encryptedKey);
    assert.equal(event.args.e_under, encryptedLabel);
    assert.equal(event.args.version.toString(), "7");
    const block = await ethers.provider.getBlock(receipt.blockNumber);
    assert.equal(edge.timestamp.toString(), String(block.timestamp));
    assert.equal(event.args.timestamp.toString(), String(block.timestamp));
  });

  it("rejects missing participants, zero recipients, and empty encrypted labels", async function () {
    const submit = (to = recipient.address, c1 = encryptedKey, c2 = encryptedLabel) =>
      registry.connect(publisher).publishEdge(to, c1, c2, 1);
    await assert.rejects(() => submit(), /to-no-pubkey/);
    await (await registry.connect(recipient).registerPublicKey(recipientKey)).wait();
    await assert.rejects(() => submit(), /from-no-pubkey/);
    await (await registry.connect(publisher).registerPublicKey(publisherKey)).wait();
    await assert.rejects(() => submit(ethers.constants.AddressZero), /to-zero/);
    await assert.rejects(() => submit(recipient.address, "0x"), /enc_pk_to-empty/);
    await assert.rejects(() => submit(recipient.address, encryptedKey, "0x"), /e_under-empty/);
    assert.equal((await registry.getEdgeCount(publisher.address, recipient.address)).toString(), "0");
  });

  it("prevents another account from deleting or overwriting a publisher's labels", async function () {
    await registerParticipants();
    await publish(1);
    await (await registry.connect(other).registerPublicKey("0x08")).wait();
    await assert.rejects(() => registry.connect(other).deleteEdge(recipient.address, latestVersion), /no-edge/);
    await assert.rejects(() => registry.connect(recipient).deleteEdge(recipient.address, latestVersion), /no-edge/);

    await (await registry.connect(other).publishEdge(recipient.address, "0xaa", "0xbb", 2)).wait();
    const original = await registry.getLatestEdge(publisher.address, recipient.address);
    assert.equal(original.version.toString(), "1");
    assert.equal(original.enc_pk_to, encryptedKey);
    assert.equal(original.e_under, encryptedLabel);
    assert.equal(original.deleted, false);
    const separate = await registry.getLatestEdge(other.address, recipient.address);
    assert.equal(separate.from_, other.address);
    assert.equal(separate.enc_pk_to, "0xaa");
  });

  it("retains earlier versions and rejects missing or out-of-range reads", async function () {
    await assert.rejects(() => registry.getLatestEdge(publisher.address, recipient.address), /no-edge/);
    await registerParticipants();
    await publish(1);
    await (await registry.publishEdge(recipient.address, "0xab", "0xcd", 2)).wait();
    assert.equal((await registry.getEdgeCount(publisher.address, recipient.address)).toString(), "2");
    const first = await registry.getEdgeByIndex(publisher.address, recipient.address, 0);
    const latest = await registry.getLatestEdge(publisher.address, recipient.address);
    assert.equal(first.version.toString(), "1");
    assert.equal(first.enc_pk_to, encryptedKey);
    assert.equal(latest.version.toString(), "2");
    assert.equal(latest.enc_pk_to, "0xab");
    await assert.rejects(() => registry.getEdgeByIndex(publisher.address, recipient.address, 2), /index-oob/);
  });

  it("marks the latest label deleted and preserves its audit record", async function () {
    await registerParticipants();
    await publish(1);
    await publish(2);
    const receipt = await (await registry.deleteEdge(recipient.address, latestVersion)).wait();
    const event = receipt.events.find((entry) => entry.event === "EdgeDeleted");
    assert.ok(event, "deletion event missing");
    assert.equal(event.args.from, publisher.address);
    assert.equal(event.args.to, recipient.address);
    assert.equal(event.args.version.toString(), "2");

    const edge = await registry.getLatestEdge(publisher.address, recipient.address);
    assert.equal(edge.deleted, true);
    assert.equal(edge.version.toString(), "2");
    assert.equal(edge.enc_pk_to, encryptedKey);
    assert.equal((await registry.getEdgeCount(publisher.address, recipient.address)).toString(), "2");
    assert.equal((await registry.getEdgeByIndex(publisher.address, recipient.address, 0)).deleted, false);
    await assert.rejects(() => registry.deleteEdge(recipient.address, latestVersion), /version-not-found-or-already-deleted/);
  });

  it("can delete a specified historical version without deleting the latest", async function () {
    await registerParticipants();
    await publish(3);
    await publish(4);
    await assert.rejects(() => registry.deleteEdge(recipient.address, 2), /version-not-found-or-already-deleted/);
    await (await registry.deleteEdge(recipient.address, 3)).wait();
    assert.equal((await registry.getEdgeByIndex(publisher.address, recipient.address, 0)).deleted, true);
    const latest = await registry.getLatestEdge(publisher.address, recipient.address);
    assert.equal(latest.version.toString(), "4");
    assert.equal(latest.deleted, false);
    await assert.rejects(() => registry.deleteEdge(recipient.address, 3), /version-not-found-or-already-deleted/);
  });

  it("announces key rotation for the sender without changing another participant's key", async function () {
    await registerParticipants();
    const nextKey = "0x049988";
    const receipt = await (await registry.connect(publisher).rotateKey(nextKey, 2)).wait();
    const event = receipt.events.find((entry) => entry.event === "KeyRotated");
    assert.ok(event, "rotation event missing");
    assert.equal(event.args.who, publisher.address);
    assert.equal(event.args.newPubKey, nextKey);
    assert.equal(event.args.newVersion.toString(), "2");
    assert.equal(await registry.getPubKey(publisher.address), nextKey);
    assert.equal(await registry.getPubKey(recipient.address), recipientKey);
    await assert.rejects(() => registry.rotateKey("0x", 3), /newPubKey-empty/);
  });
});
