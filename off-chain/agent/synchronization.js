const fs = require("fs");
const path = require("path");
const { callCrypto } = require("./crypto/keys");
const { TX } = require("./context");

function cryptoRequest(ctx, command, extra = {}) {
  return callCrypto(command, { entityId: ctx.node.address, keystoreDir: ctx.node.cryptoKeyDir, keyEpoch: ctx.keyEpoch || 0, ...extra });
}

function bindKeystore(ctx) {
  const address = ctx.address || ctx.contract.address;
  const domain = { chainId: ctx.config.chainId, contract: address.toLowerCase() };
  const directory = path.join(ctx.node.cryptoKeyDir, ".bindings");
  const filename = path.join(directory, `${ctx.node.address.toLowerCase()}.json`);
  if (!fs.existsSync(filename)) {
    const history = path.join(ctx.node.cryptoKeyDir, ".epochs", ctx.node.address.toLowerCase());
    if (fs.existsSync(history) && fs.readdirSync(history).length) throw new Error("Epoch history has no deployment binding; restore its binding or select a fresh cryptoKeyDir");
    fs.mkdirSync(directory, { recursive: true, mode: 0o700 });
    try { fs.writeFileSync(filename, JSON.stringify(domain), { flag: "wx", mode: 0o600 }); }
    catch (error) { if (error.code !== "EEXIST") throw error; }
  }
  if (fs.lstatSync(filename).isSymbolicLink()) throw new Error("Keystore binding cannot be a symbolic link");
  const existing = JSON.parse(fs.readFileSync(filename, "utf8"));
  if (existing.chainId !== domain.chainId || existing.contract !== domain.contract) throw new Error("Keystore belongs to another deployment; select a fresh cryptoKeyDir");
}

async function mined(ctx, transaction) {
  const tx = await transaction;
  console.log(`${ctx.node.id}: transaction ${tx.hash}`);
  const receipt = await ctx.provider.getTransactionReceipt(tx.hash) || await ctx.provider.waitForTransaction(tx.hash, 1, 120000);
  if (!receipt || receipt.status !== 1) {
    const error = new Error("Transaction was not successful; synchronization will be retried from ledger state");
    error.code = "HAC_RETRYABLE_TRANSACTION";
    throw error;
  }
  return receipt;
}

function retryableSyncError(error) {
  const pending = [error];
  const visited = new Set();
  while (pending.length && visited.size < 16) {
    const current = pending.shift();
    if (!current || typeof current !== "object" || visited.has(current)) continue;
    visited.add(current);
    if (["TIMEOUT", "NETWORK_ERROR", "NONCE_EXPIRED", "REPLACEMENT_UNDERPRICED",
      "HAC_RETRYABLE_TRANSACTION", "HAC_RETRYABLE_STATE", "ECONNREFUSED", "ECONNRESET",
      "EPIPE", "ENOTFOUND", "ETIMEDOUT"].includes(current.code)) return true;
    if (current.code === "SERVER_ERROR" && ["missing response", "bad response"].includes(current.reason)) return true;
    const reason = [current.reason, current.message].filter(value => typeof value === "string").join(" ");
    if (/request-resolved|request-not-current|relationship-state|key-epoch-not-current|relationship-inactive|keys-not-ready|key-generation-stale|offer-generation-stale|offer-mismatch|node-deleted/.test(reason)) return true;
    // ethers wraps estimation and transport failures several levels deep.
    // Retry only recognized causes, never every estimation or contract failure.
    pending.push(current.error, current.serverError);
  }
  return false;
}

async function activeEpoch(ctx) {
  if (!await ctx.contract.nodeRegistered(ctx.node.address)) throw new Error("Register this node before using its key");
  await requireActiveNode(ctx);
  bindKeystore(ctx);
  const required = await ctx.contract.requiredKeyEpoch(ctx.node.address);
  const published = await ctx.contract.publishedKeyEpoch(ctx.node.address);
  if (!required.eq(published)) {
    const error = new Error("This node must finish rekeying before using its key");
    error.code = "HAC_RETRYABLE_STATE";
    throw error;
  }
  ctx.keyEpoch = published.toNumber();
  return ctx.keyEpoch;
}

async function requireSameEpoch(ctx, expected) {
  await requireActiveNode(ctx);
  const required = await ctx.contract.requiredKeyEpoch(ctx.node.address);
  const published = await ctx.contract.publishedKeyEpoch(ctx.node.address);
  if (!required.eq(expected) || !published.eq(expected)) throw new Error("Key epoch changed during the operation; retry after synchronization");
}

async function requireSamePath(ctx, route, edges) {
  for (let index = 0; index < edges.length; index++) {
    if (!await ctx.contract.isSynchronizedEdge(route[index], route[index + 1])) throw new Error("Authorization changed during the operation");
    const latest = await ctx.contract.getLatestEdge(route[index], route[index + 1]);
    if (latest.e_under !== edges[index].e_under) throw new Error("Key label changed during the operation");
  }
}

async function protectedFile(ctx, command, input, output, extra = {}, validate = async () => {}) {
  const destination = path.resolve(output);
  const staged = path.join(path.dirname(destination), `.hac-pending-${require("crypto").randomUUID()}`);
  const epoch = ctx.keyEpoch;
  try {
    cryptoRequest(ctx, command, { ...extra, inputPath: path.resolve(input), outputPath: staged });
    await requireSameEpoch(ctx, epoch);
    await validate();
    // The complete private result becomes visible at the requested path only
    // after checking that the operation's ledger snapshot is still current.
    fs.linkSync(staged, destination);
  } finally {
    if (fs.existsSync(staged)) fs.unlinkSync(staged);
  }
}

async function synchronizeNode(ctx) {
  if (!await ctx.contract.nodeRegistered(ctx.node.address)) throw new Error("Register this node before starting its worker");
  if (await deletedNode(ctx)) return { retired: true };
  bindKeystore(ctx);
  // Each participant resolves only the requests it is authorized to handle.
  const candidates = ctx.contract.getRegisteredNodes ? await ctx.contract.getRegisteredNodes() : ctx.config.nodes.map(node => node.address);
  for (const candidate of candidates) {
    for (const [authorizer, resource] of [[ctx.node.address, candidate], [candidate, ctx.node.address]]) {
      if (authorizer.toLowerCase() === resource.toLowerCase()) continue;
      const pending = await ctx.contract.pendingRequest(authorizer, resource);
      if (pending.isZero()) continue;
      const request = await ctx.contract.getRequest(pending);
      if (request.resolved || (request.adding && request.authorizer.toLowerCase() !== ctx.node.address.toLowerCase())) continue;
      await mined(ctx, ctx.contract.resolveRelationship(pending, TX));
    }
  }
  // Stage immutable local epoch material before publishing it. A restart reuses
  // that same staged key and never loses an identity after a mined transaction.
  const required = await ctx.contract.requiredKeyEpoch(ctx.node.address);
  const published = await ctx.contract.publishedKeyEpoch(ctx.node.address);
  if (!required.eq(published)) {
    const epoch = required.toNumber();
    const staged = cryptoRequest(ctx, "prepare_epoch", { keyEpoch: epoch });
    await mined(ctx, ctx.contract.publishNodeKey(`0x${staged.pubHex}`, required, TX));
  }
  await activeEpoch(ctx);
  const local = cryptoRequest(ctx, "public_key").pubHex;
  if ((await ctx.contract.getPubKey(ctx.node.address)).toLowerCase() !== `0x${local}`.toLowerCase()) throw new Error("Local epoch key and registered key differ");
  const ownGeneration = await ctx.contract.keyGeneration(ctx.node.address);
  // A resource offers only its own EK, to every currently authorized parent.
  for (const authorizer of await ctx.contract.getParents(ctx.node.address)) {
    if (!(await ctx.contract.requiredKeyEpoch(authorizer)).eq(await ctx.contract.publishedKeyEpoch(authorizer))) continue;
    const generation = await ctx.contract.keyGeneration(authorizer);
    const offer = await ctx.contract.getKeyOffer(authorizer, ctx.node.address);
    if (offer.ciphertext !== "0x" && offer.authorizerGeneration.eq(generation) && offer.resourceGeneration.eq(ownGeneration)) continue;
    const recipientPubHex = await ctx.contract.getPubKey(authorizer);
    let encrypted;
    try { encrypted = cryptoRequest(ctx, "offer", { recipientPubHex }); }
    catch (_) { console.error(`${ctx.node.id}: invalid public key for authorizer ${authorizer}; skipping this offer`); continue; }
    await mined(ctx, ctx.contract.submitKeyOffer(authorizer, `0x${encrypted.offerHex}`, generation, ownGeneration, TX));
  }
  // An authorizer can wrap offers using its own private material only.
  for (const resource of await ctx.contract.getChildren(ctx.node.address)) {
    if (await ctx.contract.isSynchronizedEdge(ctx.node.address, resource)) continue;
    if (!(await ctx.contract.requiredKeyEpoch(resource)).eq(await ctx.contract.publishedKeyEpoch(resource))) continue;
    const resourceGeneration = await ctx.contract.keyGeneration(resource);
    const offer = await ctx.contract.getKeyOffer(ctx.node.address, resource);
    if (offer.ciphertext === "0x" || !offer.authorizerGeneration.eq(ownGeneration) || !offer.resourceGeneration.eq(resourceGeneration)) continue;
    let label;
    try { label = cryptoRequest(ctx, "label", { offerHex: offer.ciphertext }); }
    catch (_) { console.error(`${ctx.node.id}: rejected invalid encrypted key offer from ${resource}`); continue; }
    await mined(ctx, ctx.contract.publishSynchronizedEdge(resource, `0x${label.enc_pk_to}`, `0x${label.e_under}`, ownGeneration, resourceGeneration, TX));
  }
}

async function deletedNode(ctx) {
  return ctx.contract.nodeDeleted ? await ctx.contract.nodeDeleted(ctx.node.address) : false;
}

async function requireActiveNode(ctx) {
  if (await deletedNode(ctx)) {
    const error = new Error("This node has retired from the hierarchy");
    error.code = "HAC_NODE_RETIRED";
    throw error;
  }
}

module.exports = { cryptoRequest, bindKeystore, mined, retryableSyncError, activeEpoch, requireSameEpoch, requireSamePath, protectedFile, synchronizeNode, deletedNode, requireActiveNode };
