"use strict";

// Public ledger reads only. This module never constructs a wallet or opens a
// keystore. Every multi-call response is pinned to one block and checked again
// before publication so a reorganization cannot silently mix ledger states.
const fs = require("node:fs");
const path = require("node:path");
const { ethers } = require("ethers");

const MAX_LIMIT = 200;
const LOG_CHUNK = 1000;
const DEFAULT_BLOCK_RANGE = 10000;
const MAX_BLOCK_RANGE = 100000;

class QueryError extends Error {
  constructor(message, statusCode = 400) { super(message); this.statusCode = statusCode; }
}

function integer(value, fallback, name, maximum = Number.MAX_SAFE_INTEGER) {
  if (value === undefined || value === null || value === "") return fallback;
  if (!/^(0|[1-9]\d*)$/.test(String(value))) throw new QueryError(`${name} must be a nonnegative integer`);
  const result = Number(value);
  if (!Number.isSafeInteger(result) || result > maximum) throw new QueryError(`${name} is out of range`);
  return result;
}

function pagination(options = {}) {
  const offset = integer(options.offset, 0, "offset");
  const limit = integer(options.limit, 50, "limit", MAX_LIMIT);
  if (!limit) throw new QueryError("limit must be at least one");
  return { offset, limit };
}

function address(config, value) {
  const configured = (config.nodes || []).find(node => node.id === value);
  try { return ethers.utils.getAddress(configured ? configured.address : value); }
  catch (_) { throw new QueryError("Unknown node ID or invalid address"); }
}

function identity(config, who) {
  return (config.nodes || []).find(node => node.address.toLowerCase() === who.toLowerCase())?.id || who;
}

function decimal(value) { return value.toString(); }
function field(value, name, position) { return value[name] === undefined ? value[position] : value[name]; }

async function optional(contract, name, args, blockTag, fallback) {
  if (typeof contract[name] !== "function") return fallback;
  try { return await contract[name](...args, { blockTag }); }
  catch (error) {
    // The earlier deployed ABI has no retirement/enumeration selectors. Only
    // an empty-data unknown-selector revert is treated as absent capability.
    if (error.code === "CALL_EXCEPTION" && error.data === "0x") return fallback;
    throw error;
  }
}

async function snapshot(ctx, options, read) {
  const blockTag = integer(options.blockNumber, undefined, "blockNumber");
  const block = await ctx.provider.getBlock(blockTag === undefined ? "latest" : blockTag);
  if (!block) throw new QueryError("Requested block does not exist", 404);
  const at = { blockNumber: block.number, blockHash: block.hash };
  const result = await read(block.number, at);
  const confirmation = await ctx.provider.getBlock(block.number);
  if (!confirmation || confirmation.hash !== block.hash) throw new QueryError("Ledger changed during the read; retry the request", 409);
  return { snapshot: at, ...result };
}

async function scan(ctx, names, blockTag, options, consume) {
  const fromBlock = integer(options.fromBlock, 0, "fromBlock");
  if (fromBlock > blockTag) throw new QueryError("fromBlock exceeds the snapshot block");
  const range = integer(options.blockRange, DEFAULT_BLOCK_RANGE, "blockRange", MAX_BLOCK_RANGE);
  if (!range) throw new QueryError("blockRange must be at least one");
  const toBlock = Math.min(blockTag, fromBlock + range - 1);
  for (let start = fromBlock; start <= toBlock; start += LOG_CHUNK) {
    const end = Math.min(toBlock, start + LOG_CHUNK - 1);
    for (const name of names) {
      if (!ctx.contract.filters[name]) continue;
      const events = await ctx.contract.queryFilter(ctx.contract.filters[name](), start, end);
      for (const event of events) consume(name, event);
    }
  }
  return { fromBlock, toBlock, complete: toBlock === blockTag, nextFromBlock: toBlock === blockTag ? null : toBlock + 1 };
}

async function readNode(ctx, who, blockTag) {
  const call = { blockTag };
  const registered = await ctx.contract.nodeRegistered(who, call);
  const [deleted, publicKey, level, required, published, generation, predecessors, successors] = await Promise.all([
    optional(ctx.contract, "nodeDeleted", [who], blockTag, false),
    ctx.contract.getPubKey(who, call), ctx.contract.nodeLevel(who, call),
    ctx.contract.requiredKeyEpoch(who, call), ctx.contract.publishedKeyEpoch(who, call),
    ctx.contract.keyGeneration(who, call),
    ctx.contract.getParents(who, call), ctx.contract.getChildren(who, call),
  ]);
  return {
    id: identity(ctx.config, who), address: who, registered, deleted,
    level: Number(level), publicKey,
    requiredKeyEpoch: decimal(required), publishedKeyEpoch: decimal(published), keyGeneration: decimal(generation),
    status: deleted ? "deleted" : !registered ? "unregistered" : decimal(required) !== decimal(published) ? "pending-rekey" : "active",
    predecessors, successors,
  };
}

async function nodeInfo(ctx, id, options = {}) {
  const who = address(ctx.config, id);
  return snapshot(ctx, options, async blockTag => ({ node: await readNode(ctx, who, blockTag) }));
}

async function listNodes(ctx, options = {}) {
  const { offset, limit } = pagination(options);
  return snapshot(ctx, options, async blockTag => {
    const found = new Map((ctx.config.nodes || []).map(node => [node.address.toLowerCase(), ethers.utils.getAddress(node.address)]));
    const registered = await optional(ctx.contract, "getRegisteredNodes", [], blockTag, null);
    let discovery = { complete: true, nextFromBlock: null };
    if (registered) for (const who of registered) found.set(who.toLowerCase(), who);
    else discovery = await scan(ctx, ["NodeRegistered"], blockTag, options, (_, event) => {
      const who = event.args.who;
      found.set(who.toLowerCase(), who);
    });
    const all = [...found.values()].sort((a, b) => a.toLowerCase().localeCompare(b.toLowerCase()));
    const nodes = [];
    for (const who of all.slice(offset, offset + limit)) nodes.push(await readNode(ctx, who, blockTag));
    return { nodes, page: { offset, limit, total: all.length, nextOffset: offset + nodes.length < all.length ? offset + nodes.length : null }, discovery };
  });
}

function label(value, index) {
  return {
    index: String(index), from: field(value, "from_", 0), to: field(value, "to_", 1),
    enc_pk_to: field(value, "enc_pk_to", 2), e_under: field(value, "e_under", 3),
    version: decimal(field(value, "version", 4)), timestamp: decimal(field(value, "timestamp", 5)),
    deleted: field(value, "deleted", 6),
  };
}

async function readEdge(ctx, from, to, blockTag) {
  const call = { blockTag };
  const [active, synchronized, count, pending, fromRegistered, toRegistered, fromDeleted, toDeleted] = await Promise.all([
    ctx.contract.getRelationship(from, to, call), ctx.contract.isSynchronizedEdge(from, to, call),
    ctx.contract.getEdgeCount(from, to, call), ctx.contract.pendingRequest(from, to, call),
    ctx.contract.nodeRegistered(from, call), ctx.contract.nodeRegistered(to, call),
    optional(ctx.contract, "nodeDeleted", [from], blockTag, false), optional(ctx.contract, "nodeDeleted", [to], blockTag, false),
  ]);
  const latest = count.isZero() ? null : label(await ctx.contract.getLatestEdge(from, to, call), count.sub(1));
  const request = pending.isZero() ? null : await ctx.contract.getRequest(pending, call);
  const pendingRequest = request ? { id: decimal(request.id), adding: request.adding, resolved: request.resolved } : null;
  const generations = await optional(ctx.contract, "getLabelGenerations", [from, to], blockTag, null);
  const existed = await optional(ctx.contract, "hasRelationshipHistory", [from, to], blockTag, !count.isZero());
  const legacy = !fromRegistered && !toRegistered;
  const deleted = fromDeleted || toDeleted || Boolean(latest?.deleted) || (existed && !active && !legacy);
  return {
    from, to, fromId: identity(ctx.config, from), toId: identity(ctx.config, to),
    relationshipActive: active, synchronized, deleted,
    status: deleted ? "deleted" : request?.adding && !active ? "pending-approval" : active ? (synchronized ? "active" : "pending-rekey") : legacy && latest ? "legacy" : "absent",
    versionCount: decimal(count), latest, pendingRequest,
    labelGenerations: generations ? {
      authorizer: decimal(field(generations, "authorizerGeneration", 0)), resource: decimal(field(generations, "resourceGeneration", 1)),
    } : null,
  };
}

async function listEdges(ctx, options = {}) {
  const { offset, limit } = pagination(options);
  return snapshot(ctx, options, async blockTag => {
    const pairs = new Map();
    const add = (from, to) => {
      pairs.set(`${from.toLowerCase()}:${to.toLowerCase()}`, [from, to]);
      if (pairs.size > 16384) throw new QueryError("Too many discovered pairs; narrow blockRange");
    };
    const discovery = await scan(ctx, ["EdgePublished", "RelationshipChanged", "RelationshipChangeRequested"], blockTag, options, (name, event) => {
      add(name === "EdgePublished" ? event.args.from : event.args.authorizer, name === "EdgePublished" ? event.args.to : event.args.resource);
    });
    // New bypass edges are visible immediately, before the resource/parent
    // workers have produced their first encrypted label.
    const registered = await optional(ctx.contract, "getRegisteredNodes", [], blockTag, []);
    for (const from of registered) {
      for (const to of await ctx.contract.getChildren(from, { blockTag })) add(from, to);
    }
    const all = [...pairs.values()].sort((a, b) => a.join(":").toLowerCase().localeCompare(b.join(":").toLowerCase()));
    const edges = [];
    for (const [from, to] of all.slice(offset, offset + limit)) edges.push(await readEdge(ctx, from, to, blockTag));
    return { edges, page: { offset, limit, total: all.length, nextOffset: offset + edges.length < all.length ? offset + edges.length : null }, discovery };
  });
}

async function edgeHistory(ctx, fromId, toId, options = {}) {
  const from = address(ctx.config, fromId), to = address(ctx.config, toId);
  const { offset, limit } = pagination(options);
  return snapshot(ctx, options, async blockTag => {
    const count = await ctx.contract.getEdgeCount(from, to, { blockTag });
    const total = BigInt(count.toString());
    const versions = [];
    for (let index = BigInt(offset); index < total && versions.length < limit; index++) {
      const item = label(await ctx.contract.getEdgeByIndex(from, to, index.toString(), { blockTag }), index);
      item.superseded = index + 1n < total;
      versions.push(item);
    }
    const next = BigInt(offset) + BigInt(versions.length);
    return { edge: await readEdge(ctx, from, to, blockTag), versions, page: { offset, limit, total: total.toString(), nextOffset: next < total ? next.toString() : null } };
  });
}

async function blockchainInfo(ctx, options = {}) {
  return snapshot(ctx, options, async blockTag => {
    const [network, clientVersion, peers, validators, epoch] = await Promise.all([
      ctx.provider.getNetwork(), ctx.provider.send("web3_clientVersion", []), ctx.provider.send("net_peerCount", []),
      ctx.provider.send("qbft_getValidatorsByBlockNumber", [ethers.utils.hexValue(blockTag)]).catch(error => {
        // Non-QBFT test providers do not implement this read method.
        if (error.code === -32601 || /not supported|not found|does not exist/i.test(error.message || "")) return null;
        throw error;
      }),
      ctx.contract.rekeyEpoch({ blockTag }),
    ]);
    return { blockchain: { chainId: network.chainId, contractAddress: ctx.address || ctx.contract.address, clientVersion, peerCount: Number(BigInt(peers)), validators, rekeyEpoch: decimal(epoch) } };
  });
}

function getSchemas() {
  return JSON.parse(fs.readFileSync(path.join(__dirname, "../schemas/ledger.schema.json"), "utf8"));
}

module.exports = { blockchainInfo, listNodes, nodeInfo, listEdges, edgeHistory, getSchemas, QueryError, pagination };
