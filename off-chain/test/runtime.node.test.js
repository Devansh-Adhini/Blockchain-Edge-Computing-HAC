const assert = require("node:assert/strict");
const fs = require("node:fs");
const os = require("node:os");
const path = require("node:path");
const test = require("node:test");
const { ethers } = require("ethers");
const { protectedFile, retryableSyncError, bindKeystore, activeEpoch } = require("../agent/runtime");
const { callCrypto } = require("../agent/crypto/keys");
const { listen } = require("../agent/listeners/worker");

test("workers retry stale ledger state while leaving local key failures actionable", () => {
  assert.equal(retryableSyncError({ reason: "execution reverted: key-generation-stale" }), true);
  assert.equal(retryableSyncError({ error: { message: "execution reverted: request-resolved" } }), true);
  assert.equal(retryableSyncError({ code: "TIMEOUT" }), true);
  assert.equal(retryableSyncError({ code: "SERVER_ERROR", serverError: { code: "ECONNREFUSED" } }), true);
  assert.equal(retryableSyncError(new Error("Local epoch key and registered key differ")), false);
  assert.equal(retryableSyncError(new Error("Local crypto operation failed")), false);
  assert.equal(retryableSyncError({ reason: "execution reverted: resource-only" }), false);
});

test("workers recognize nested ethers transport causes without retrying arbitrary estimation failures", () => {
  assert.equal(retryableSyncError({ code: "UNPREDICTABLE_GAS_LIMIT", error: {
    code: "SERVER_ERROR", serverError: { code: "ECONNREFUSED" },
  } }), true);
  assert.equal(retryableSyncError({ code: "UNPREDICTABLE_GAS_LIMIT", error: {
    code: "UNPREDICTABLE_GAS_LIMIT", error: { code: "TIMEOUT" },
  } }), true);
  assert.equal(retryableSyncError({ code: "UNPREDICTABLE_GAS_LIMIT", error: {
    code: "SERVER_ERROR", error: { message: "execution reverted: key-generation-stale" },
  } }), true);
  assert.equal(retryableSyncError({ code: "UNPREDICTABLE_GAS_LIMIT" }), false);
  assert.equal(retryableSyncError({ code: "UNPREDICTABLE_GAS_LIMIT", error: {
    code: "SERVER_ERROR", error: { message: "execution reverted: resource-only" },
  } }), false);
  const cyclic = { code: "UNPREDICTABLE_GAS_LIMIT" };
  cyclic.error = cyclic;
  assert.equal(retryableSyncError(cyclic), false);
  assert.equal(retryableSyncError(null), false);
});

function fixture(t, requiredEpoch = 0) {
  const directory = fs.mkdtempSync(path.join(os.tmpdir(), "hac-runtime-test-"));
  t.after(() => {
    assert.match(path.relative(os.tmpdir(), directory), /^hac-runtime-test-[^\\/]+$/);
    fs.rmSync(directory, { recursive: true, force: true });
  });
  const node = { id: "N1", address: "0x1111111111111111111111111111111111111111", cryptoKeyDir: path.join(directory, "keys") };
  callCrypto("keygen", { entityId: node.address, keystoreDir: node.cryptoKeyDir });
  const input = path.join(directory, "input.txt");
  fs.writeFileSync(input, "protected data");
  const ctx = {
    node, keyEpoch: 0,
    contract: {
      requiredKeyEpoch: async () => ethers.BigNumber.from(requiredEpoch),
      publishedKeyEpoch: async () => ethers.BigNumber.from(0),
    },
  };
  return { directory, ctx, input, output: path.join(directory, "output.enc") };
}

test("an intervening subtree update is retryable while registration and keystore failures remain actionable", async t => {
  const { ctx } = fixture(t, 1);
  ctx.config = { chainId: 1337 };
  ctx.address = "0x2222222222222222222222222222222222222222";
  ctx.contract.nodeRegistered = async () => true;
  await assert.rejects(activeEpoch(ctx), error => {
    assert.equal(error.code, "HAC_RETRYABLE_STATE");
    assert.equal(retryableSyncError(error), true);
    return true;
  });
  assert.equal(ctx.keyEpoch, 0);
  ctx.contract.requiredKeyEpoch = async () => ethers.BigNumber.from(0);
  assert.equal(await activeEpoch(ctx), 0);
  ctx.contract.nodeRegistered = async () => false;
  await assert.rejects(activeEpoch(ctx), error => {
    assert.match(error.message, /Register this node/);
    assert.equal(retryableSyncError(error), false);
    return true;
  });
  ctx.contract.nodeRegistered = async () => true;
  ctx.address = "0x3333333333333333333333333333333333333333";
  await assert.rejects(activeEpoch(ctx), error => {
    assert.match(error.message, /another deployment/);
    assert.equal(retryableSyncError(error), false);
    return true;
  });
});

test("an epoch invalidated during file protection never publishes the requested output", async t => {
  const { directory, ctx, input, output } = fixture(t, 1);
  await assert.rejects(protectedFile(ctx, "encrypt_file", input, output), /epoch changed/i);
  assert.equal(fs.existsSync(output), false);
  assert.equal(fs.readdirSync(directory).some(name => name.startsWith(".hac-pending-")), false);
});

test("protected file publication preserves existing outputs and authenticates complete data", async t => {
  const { directory, ctx, input, output } = fixture(t);
  await protectedFile(ctx, "encrypt_file", input, output);
  const ciphertext = fs.readFileSync(output);
  await assert.rejects(protectedFile(ctx, "encrypt_file", input, output), /EEXIST/);
  assert.deepEqual(fs.readFileSync(output), ciphertext);
  const plaintext = path.join(directory, "recovered.txt");
  await protectedFile(ctx, "decrypt_file", output, plaintext);
  assert.equal(fs.readFileSync(plaintext, "utf8"), "protected data");
  assert.equal(fs.readdirSync(directory).some(name => name.startsWith(".hac-pending-")), false);
});

test("a new deployment cannot silently reuse previous epoch material", t => {
  const { ctx } = fixture(t);
  ctx.config = { chainId: 1337 };
  ctx.address = "0x2222222222222222222222222222222222222222";
  bindKeystore(ctx);
  bindKeystore(ctx);
  ctx.address = "0x3333333333333333333333333333333333333333";
  assert.throws(() => bindKeystore(ctx), /another deployment/);
});

test("unbound historical epochs require recovery rather than silent reuse", t => {
  const { ctx } = fixture(t);
  callCrypto("prepare_epoch", { entityId: ctx.node.address, keystoreDir: ctx.node.cryptoKeyDir, keyEpoch: 1 });
  ctx.config = { chainId: 1337 };
  ctx.address = "0x2222222222222222222222222222222222222222";
  assert.throws(() => bindKeystore(ctx), /history has no deployment binding/);
});

test("a restarted observer resumes its checkpoint without replaying processed logs", async t => {
  const { ctx, directory } = fixture(t);
  t.mock.method(console, "log", () => {});
  let head = 5;
  let processed = 0;
  const ranges = [];
  ctx.address = "0x2222222222222222222222222222222222222222";
  ctx.provider = {
    getBlockNumber: async () => head,
    getLogs: async range => { ranges.push([range.fromBlock, range.toBlock]); return [{ blockNumber: head }]; },
  };
  ctx.contract.interface = { parseLog: () => { processed++; return { name: "KeyOffered" }; } };
  const state = path.join(directory, "watch");
  await listen(ctx, true, false, state);
  await listen(ctx, true, false, state);
  assert.equal(processed, 1);
  head = 6;
  await listen(ctx, true, false, state);
  assert.equal(processed, 2);
  assert.deepEqual(ranges, [[0, 5], [6, 6]]);
});

test("a failed log batch leaves its checkpoint unchanged and removes signal handlers", async t => {
  const { ctx, directory } = fixture(t);
  t.mock.method(console, "log", () => {});
  const before = process.listenerCount("SIGINT");
  ctx.provider = { getBlockNumber: async () => 5, getLogs: async () => [{ blockNumber: 5 }] };
  ctx.contract.interface = { parseLog: () => { throw new Error("invalid event"); } };
  const state = path.join(directory, "watch");
  await assert.rejects(listen(ctx, true, false, state), /invalid event/);
  assert.equal(fs.existsSync(path.join(state, "watch-cursor.json")), false);
  assert.equal(process.listenerCount("SIGINT"), before);
});
