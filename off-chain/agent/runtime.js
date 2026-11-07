const fs = require("fs");
const path = require("path");
const { ethers } = require("ethers");
const { loadNetwork, getNode, assertRelationship } = require("./config/nodes");
const { keygen } = require("./crypto/keys");
const { TX, RUN_DIR, readArtifact, deploymentPath, connect } = require("./context");
const { cryptoRequest, bindKeystore, mined, retryableSyncError, activeEpoch, requireSameEpoch, requireSamePath, protectedFile, synchronizeNode, requireActiveNode } = require("./synchronization");
const { listen } = require("./listeners/worker");

// A phase-one offer is a request, never an authorization edge.
const OFFER_MARKER = ethers.utils.hexlify(ethers.utils.toUtf8Bytes("HKAS:offer:v1"));
async function nextVersion(contract, from, to) {
  if ((await contract.getEdgeCount(from, to)).isZero()) return ethers.BigNumber.from(1);
  return (await contract.getLatestEdge(from, to)).version.add(1);
}

async function latestOrNull(contract, from, to) {
  if ((await contract.getEdgeCount(from, to)).isZero()) return null;
  return contract.getLatestEdge(from, to);
}

function isLabel(edge) {
  return edge && !edge.deleted && ethers.utils.hexDataLength(edge.e_under) === 60 && ethers.utils.hexDataLength(edge.enc_pk_to) === 125;
}

function findPath(graph, start, target) {
  const queue = [[start]];
  const visited = new Set([start]);
  for (let index = 0; index < queue.length; index++) {
    const current = queue[index];
    const tail = current[current.length - 1];
    if (tail === target) return current;
    for (const neighbor of graph.get(tail) || []) {
      if (!visited.has(neighbor)) {
        visited.add(neighbor);
        queue.push([...current, neighbor]);
      }
    }
  }
  return null;
}

async function currentGraph(ctx) {
  if (await ctx.contract.nodeRegistered(ctx.node.address)) {
    const graph = new Map();
    const labels = new Map();
    const addresses = ctx.contract.getRegisteredNodes ? await ctx.contract.getRegisteredNodes() : ctx.config.nodes.map(node => node.address);
    for (const address of addresses) {
      const from = address.toLowerCase();
      for (const child of await ctx.contract.getChildren(address)) {
        if (!await ctx.contract.isSynchronizedEdge(address, child)) continue;
        const to = child.toLowerCase();
        const edge = await ctx.contract.getLatestEdge(address, child);
        graph.set(from, [...(graph.get(from) || []), to]);
        labels.set(`${from}:${to}`, { enc_pk_to: edge.enc_pk_to, e_under: edge.e_under });
      }
    }
    return { graph, labels };
  }
  const events = await ctx.contract.queryFilter(ctx.contract.filters.EdgePublished(), 0, "latest");
  const pairs = new Map();
  for (const event of events) {
    const from = event.args.from.toLowerCase();
    const to = event.args.to.toLowerCase();
    pairs.set(`${from}:${to}`, { from, to });
  }
  const graph = new Map();
  const labels = new Map();
  for (const [pair, { from, to }] of pairs) {
    let parent, resource;
    try {
      parent = getNode(ctx.config, from);
      resource = getNode(ctx.config, to);
      assertRelationship(parent, resource);
    } catch (_) { continue; }
    const edge = await ctx.contract.getLatestEdge(from, to);
    if (!isLabel(edge)) continue;
    // Generalized labels retain the resource's offer to this authorizer.
    // Exclude historical labels that exposed the authorizer EK to the resource.
    const offer = await latestOrNull(ctx.contract, to, from);
    if (!offer || offer.deleted || offer.e_under !== OFFER_MARKER || offer.enc_pk_to !== edge.enc_pk_to) continue;
    graph.set(from, [...(graph.get(from) || []), to]);
    labels.set(pair, { enc_pk_to: edge.enc_pk_to, e_under: edge.e_under });
  }
  return { graph, labels };
}

async function acceptOffer(ctx, resourceId, expectedOffer) {
  const resource = getNode(ctx.config, resourceId);
  assertRelationship(ctx.node, resource);
  const own = cryptoRequest(ctx, "public_key").pubHex;
  if ((await ctx.contract.getPubKey(ctx.node.address)).toLowerCase() !== `0x${own}`.toLowerCase()) throw new Error("Local and registered public key differ");
  const offer = await latestOrNull(ctx.contract, resource.address, ctx.node.address);
  if (!offer || offer.deleted || offer.e_under !== OFFER_MARKER) throw new Error("No current resource key offer; the resource must run request-edge first");
  if (expectedOffer && offer.enc_pk_to !== expectedOffer) return;
  const existing = await latestOrNull(ctx.contract, ctx.node.address, resource.address);
  // A previously consumed offer cannot recreate an edge after deletion when a
  // worker replays old events. The resource must publish a fresh offer first.
  if (existing && existing.enc_pk_to === offer.enc_pk_to) return;
  const label = cryptoRequest(ctx, "label", { offerHex: offer.enc_pk_to });
  const version = await nextVersion(ctx.contract, ctx.node.address, resource.address);
  const receipt = await (await ctx.contract.publishEdge(resource.address, `0x${label.enc_pk_to}`, `0x${label.e_under}`, version, TX)).wait();
  console.log(`Authorized ${ctx.node.id} -> ${resource.id}; block ${receipt.blockNumber}`);
}

function agentStateDir(ctx) {
  const suffix = path.basename(deploymentPath(ctx.config), ".json");
  return path.join(RUN_DIR, "agents", suffix, ctx.address.toLowerCase(), ctx.node.id);
}

const HELP = `Usage: node agent/index.js <command> <node-id> [arguments]
  config                         Validate and show public node configuration
  deploy node1                      Deploy the existing contract to Besu
  register node1                    Load/create local keys and publish the public key
  request-edge node4 node2           Resource requests authorization of node2
  add-edge node2 node4               Accept a pending request (workers do this automatically)
  fetch-edge node2 node4             Read the latest encrypted edge label
  derive node1 node4 [output-file]   Derive via current on-chain labels; save key locally
  delete-edge node2 node4            Remove authorization and trigger subtree rekeying
  encrypt node4 input output        Encrypt using this resource's current epoch
  decrypt node1 node4 input output  Derive node4's current key and decrypt locally
  sync node1                        Reconcile this node once, including rekeying
  listen node1 [--once] [--observe]  Automatic worker; --observe only reads logs
  delete-node node3                 Voluntarily retire this node; preserve surviving paths
  node-status node3                 Read node state using an available peer
  blockchain-info [rpc-node]        Read chain, contract and validator information
  list-nodes [rpc-node]             Read public node records, including retired nodes
  list-edges [rpc-node]             Read relationships and latest label status
  edge-history node1 node2 [offset] [limit]  Read versioned labels, including tombstones
  schema                           Print node, edge and response schemas
  serve [rpc-node] [port]           Serve read-only JSON on 127.0.0.1 (default 8080)
Set HAC_NETWORK_CONFIG to select another JSON configuration.`;

async function run(args) {
  let filename;
  if (args[0] === "--config") {
    if (!args[1]) throw new Error("--config requires a filename");
    filename = args[1];
    args = args.slice(2);
  }
  const [command, id, target, ...rest] = args;
  if (!command || ["help", "--help", "-h"].includes(command)) { console.log(HELP); return; }
  if (["schema", "blockchain-info", "list-nodes", "list-edges", "node-info", "node-status", "edge-history", "serve"].includes(command)) {
    return readCommand(command, args.slice(1), filename);
  }
  if (!["config", "deploy", "register", "request-edge", "add-edge", "fetch-edge", "derive", "delete-edge", "delete-node", "listen", "sync", "encrypt", "decrypt"].includes(command)) throw new Error("Unknown command; use --help");
  const pairCommands = ["request-edge", "add-edge", "fetch-edge", "delete-edge"];
  if ((command === "config" && args.length !== 1)
      || (["deploy", "register", "sync", "delete-node"].includes(command) && args.length !== 2)
      || (pairCommands.includes(command) && args.length !== 3)
      || (command === "derive" && ![3, 4].includes(args.length))
      || (command === "encrypt" && args.length !== 4)
      || (command === "decrypt" && args.length !== 5)
      || (command === "listen" && (args.length < 2 || args.slice(2).some(flag => !["--once", "--process-requests", "--observe"].includes(flag))))) {
    throw new Error("Invalid command arguments; use --help");
  }
  const config = loadNetwork(filename);
  if (command === "config") {
    console.log(JSON.stringify({ chainId: config.chainId, nodes: config.nodes.map(({ id, address, level, rpcUrl }) => ({ id, address, level, rpcUrl })) }, null, 2));
    return;
  }
  if (!id) throw new Error("A node ID is required");
  const needsTarget = ["request-edge", "add-edge", "fetch-edge", "derive", "delete-edge"].includes(command);
  if (needsTarget && !target) throw new Error("A target node ID is required");
  const signed = ["deploy", "register", "request-edge", "add-edge", "delete-edge", "delete-node", "sync"].includes(command) || (command === "listen" && !args.includes("--observe"));
  const ctx = await connect(config, id, signed, command !== "deploy");
  if (command === "deploy") {
    const artifact = readArtifact();
    const contract = await new ethers.ContractFactory(artifact.abi, artifact.bytecode, ctx.wallet).deploy({ gasPrice: 0 });
    await mined(ctx, contract.deployTransaction);
    fs.mkdirSync(RUN_DIR, { recursive: true });
    fs.writeFileSync(deploymentPath(config), JSON.stringify({ chainId: config.chainId, genesisHash: (await ctx.provider.getBlock(0)).hash, address: contract.address }, null, 2));
    console.log(`Contract deployed: ${contract.address}`);
  } else if (command === "register") {
    if (ctx.node.retired) throw new Error("A retired node cannot register again");
    await requireActiveNode(ctx);
    bindKeystore(ctx);
    const registered = await ctx.contract.nodeRegistered(ctx.node.address);
    let pubHex;
    if (registered) {
      ctx.keyEpoch = (await ctx.contract.publishedKeyEpoch(ctx.node.address)).toNumber();
      pubHex = cryptoRequest(ctx, "public_key").pubHex;
      if (Number(await ctx.contract.nodeLevel(ctx.node.address)) !== ctx.node.level) throw new Error("The configured hierarchy level differs from registration");
    } else {
      ({ pubHex } = keygen(ctx.node.address, null, { keystoreDir: ctx.node.cryptoKeyDir }));
    }
    const published = await ctx.contract.getPubKey(ctx.node.address);
    if (published !== "0x" && published.toLowerCase() !== `0x${pubHex}`.toLowerCase()) throw new Error("A different public key is already registered; reconcile local state before updating it");
    if (!registered) await mined(ctx, ctx.contract.registerNode(`0x${pubHex}`, ctx.node.level, TX));
    console.log(`${id}: public key registered; local keys preserved`);
  } else if (command === "delete-node") {
    if (!await ctx.contract.nodeDeleted(ctx.node.address)) await mined(ctx, ctx.contract.removeNode(ctx.node.address, TX));
    console.log(`${id}: retired from HAC; validator membership and local processes are managed by scripts/delete-node.sh`);
  } else if (command === "request-edge") {
    const authorizer = getNode(config, target);
    assertRelationship(authorizer, ctx.node);
    await mined(ctx, ctx.contract.requestRelationship(authorizer.address, ctx.node.address, true, TX));
    console.log(`${id}: relationship requested; automatic workers will rotate affected keys and synchronize labels`);
  } else if (command === "add-edge") {
    const resource = getNode(config, target);
    assertRelationship(ctx.node, resource);
    const pending = await ctx.contract.pendingRequest(ctx.node.address, resource.address);
    if (pending.isZero()) {
      if (await ctx.contract.getRelationship(ctx.node.address, resource.address)) { console.log("Relationship already accepted"); return; }
      throw new Error("No pending relationship request");
    }
    const request = await ctx.contract.getRequest(pending);
    if (!request.adding) throw new Error("The pending request is for removal");
    if (!pending.isZero()) {
      try { await mined(ctx, ctx.contract.resolveRelationship(pending, TX)); }
      catch (error) {
        if (!retryableSyncError(error) || !await ctx.contract.getRelationship(ctx.node.address, resource.address)) throw error;
      }
    }
  } else if (command === "fetch-edge") {
    const resource = getNode(config, target);
    const edge = await ctx.contract.getLatestEdge(ctx.node.address, resource.address);
    console.log(JSON.stringify({ from: id, to: target, enc_pk_to: edge.enc_pk_to, e_under: edge.e_under, version: edge.version.toString(), deleted: edge.deleted }, null, 2));
  } else if (command === "delete-edge") {
    const resource = getNode(config, target);
    const isParent = ctx.node.level < resource.level;
    const authorizer = isParent ? ctx.node : resource;
    const child = isParent ? resource : ctx.node;
    assertRelationship(authorizer, child);
    await mined(ctx, ctx.contract.requestRelationship(authorizer.address, child.address, false, TX));
    const pending = await ctx.contract.pendingRequest(authorizer.address, child.address);
    if (!pending.isZero()) {
      try { await mined(ctx, ctx.contract.resolveRelationship(pending, TX)); }
      catch (error) {
        if (!retryableSyncError(error) || await ctx.contract.getRelationship(authorizer.address, child.address)) throw error;
      }
    }
    console.log(`Removed ${authorizer.id} -> ${child.id}; affected workers must finish rekeying before new data is protected`);
  } else if (command === "derive" || command === "decrypt") {
    await activeEpoch(ctx);
    const resource = getNode(config, target);
    if (resource.id === ctx.node.id) throw new Error("Choose a distinct resource node");
    const { graph, labels } = await currentGraph(ctx);
    const route = findPath(graph, ctx.node.address.toLowerCase(), resource.address.toLowerCase());
    if (!route) throw new Error("No current authorization path");
    const edges = route.slice(1).map((address, index) => labels.get(`${route[index]}:${address}`));
    const resourceEpoch = await ctx.contract.publishedKeyEpoch(resource.address);
    const verifyResourceEpoch = () => requireSameEpoch({ contract: ctx.contract, node: resource }, resourceEpoch);
    if (command === "decrypt") {
      await protectedFile(ctx, "decrypt_file", rest[0], rest[1], { edges }, async () => {
        await requireSamePath(ctx, route, edges);
        await verifyResourceEpoch();
      });
      console.log(`Decrypted using ${route.map(address => getNode(config, address).id).join(" -> ")}`);
    } else {
      const result = cryptoRequest(ctx, "derive", { edges });
      await requireSameEpoch(ctx, ctx.keyEpoch);
      await requireSamePath(ctx, route, edges);
      await verifyResourceEpoch();
      const epoch = resourceEpoch.toString();
      const output = rest[0] ? path.resolve(rest[0]) : path.join(agentStateDir(ctx), `derived-${resource.id}-epoch-${epoch}.key`);
      fs.mkdirSync(path.dirname(output), { recursive: true });
      fs.writeFileSync(output, Buffer.from(result.ekHex, "hex"), { mode: 0o600, flag: "wx" });
      console.log(`Derived along ${route.map(address => getNode(config, address).id).join(" -> ")}; saved to ${output}`);
    }
  } else if (command === "encrypt") {
    await activeEpoch(ctx);
    await protectedFile(ctx, "encrypt_file", target, rest[0]);
    console.log(`${id}: encrypted with epoch ${ctx.keyEpoch}`);
  } else if (command === "sync") {
    await synchronizeNode(ctx);
  } else if (command === "listen") {
    await listen(ctx, args.includes("--once"), !args.includes("--observe"), agentStateDir(ctx));
  }
}

async function readCommand(command, args, filename) {
  const queries = require("./queries");
  const invalid = () => { throw new Error("Invalid read command arguments; use --help"); };
  if (command === "schema") {
    if (args.length) invalid();
    console.log(JSON.stringify(queries.getSchemas(), null, 2));
    return;
  }
  const pair = command === "edge-history";
  const single = ["node-info", "node-status"].includes(command);
  if ((pair && (args.length < 2 || args.length > 4)) || (single && args.length !== 1)
      || (command === "serve" && args.length > 2)
      || (!pair && !single && command !== "serve" && args.length > 1)) invalid();
  const config = loadNetwork(filename);
  const peer = config.nodes.find(node => !node.retired && !node.joining) || config.nodes[0];
  const rpcNode = !pair && !single && args[0] ? args[0] : peer.id;
  if (command === "serve") {
    const port = args[1] === undefined ? 8080 : Number(args[1]);
    if (!Number.isSafeInteger(port) || port < 1 || port > 65535) invalid();
    const server = await require("./server").startServer({ config, nodeId: rpcNode, port });
    console.log(`Public ledger API: http://127.0.0.1:${server.address().port}/api/blockchain`);
    return server;
  }
  const ctx = await connect(config, rpcNode, false);
  let result;
  if (command === "blockchain-info") result = await queries.blockchainInfo(ctx);
  if (command === "list-nodes") result = await queries.listNodes(ctx);
  if (command === "list-edges") result = await queries.listEdges(ctx);
  if (single) result = await queries.nodeInfo(ctx, args[0]);
  if (pair) {
    const options = {};
    if (args[2] !== undefined) options.offset = Number(args[2]);
    if (args[3] !== undefined) options.limit = Number(args[3]);
    result = await queries.edgeHistory(ctx, args[0], args[1], options);
  }
  if (command === "node-status") result = result.node;
  console.log(JSON.stringify(result, null, 2));
  return result;
}

module.exports = { run, connect, currentGraph, findPath, isLabel, OFFER_MARKER, acceptOffer, synchronizeNode, cryptoRequest, activeEpoch, retryableSyncError, protectedFile, bindKeystore };
