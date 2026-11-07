#!/usr/bin/env node
"use strict";

// This harness requires an actual six-validator Besu network and independently
// running workers. It never supplies a local chain or performs worker duties.
const crypto = require("node:crypto");
const fs = require("node:fs");
const path = require("node:path");
const { ethers } = require("ethers");
const { loadNetwork, getNode } = require("../agent/config/nodes");
const { readArtifact } = require("../agent/context");
const runtime = require("../agent/runtime");

class VerificationFailure extends Error {}

function check(condition, message) {
  if (!condition) throw new VerificationFailure(message);
}

const delay = milliseconds => new Promise(resolve => setTimeout(resolve, milliseconds));
const digest = value => crypto.createHash("sha256").update(value).digest("hex");

// Scenario positions follow config.nodes order, independent of participant IDs:
// 1=root, 2=initial parent, 3=alternate parent, 4=resource,
// 5=initially disconnected/recovery resource, 6=descendant.
// Required level inequalities: 1<2, 1<3, 2<4, 3<4, 4<6, and 3<5.
function scenarioNodes(config) {
  check(Array.isArray(config.nodes) && config.nodes.length === 6, "Verification requires six configured nodes in scenario order");
  check(new Set(config.nodes.map(node => node.id)).size === 6, "Verification requires six distinct node IDs");
  const [n1, n2, n3, n4, n5, n6] = config.nodes;
  for (const [authorizer, resource] of [[n1, n2], [n1, n3], [n2, n4], [n3, n4], [n4, n6], [n3, n5]]) {
    check(authorizer.level < resource.level, `${authorizer.id} must have a smaller hierarchy level than ${resource.id}; verification uses config.nodes scenario order`);
  }
  return config.nodes;
}

async function main(args = process.argv.slice(2)) {
  if (args.length < 2 || args.length > 3 || (args[2] && args[2] !== "--check-only")) {
    throw new VerificationFailure("Usage: node scripts/verifyBesuLive.js CONFIG_PATH EVIDENCE_DIR [--check-only]");
  }
  const filename = path.resolve(args[0]);
  const evidenceDirectory = path.resolve(args[1]);
  const checkOnly = args[2] === "--check-only";
  const config = loadNetwork(filename);
  const [n1, n2, n3, n4, n5, n6] = scenarioNodes(config);
  fs.mkdirSync(path.dirname(evidenceDirectory), { recursive: true });
  fs.mkdirSync(evidenceDirectory, { mode: 0o700 }); // Intentionally refuses an existing directory.
  const reportPath = path.join(evidenceDirectory, "report.json");
  const report = {
    schemaVersion: 1, startedAt: new Date().toISOString(), status: "running",
    mode: checkOnly ? "post-restart-check" : "live-workflow", configPath: filename,
    chainId: config.chainId, scenarioNodeIds: config.nodes.map(node => node.id), steps: [],
    boundaries: {
      chain: "Actual configured Besu JSON-RPC endpoints; no Hardhat or mock chain",
      workers: "Separate existing worker processes; this harness does not synchronize nodes",
      restart: "Process restart is performed separately before --check-only",
    },
  };
  let stage = "connect";
  let contexts = [];
  const record = (name, details = {}) => report.steps.push({ name, passed: true, ...details });
  const artifact = name => path.join(evidenceDirectory, name);
  const run = (...command) => runtime.run(["--config", filename, ...command]);

  try {
    const compiled = readArtifact();
    check(/^0x(?:[0-9a-fA-F]{2})+$/.test(compiled.deployedBytecode), "Compiled contract runtime bytecode is unavailable");
    const expectedCodeHash = digest(Buffer.from(compiled.deployedBytecode.slice(2), "hex"));
    const expectedValidators = config.nodes.map(node => node.address.toLowerCase()).sort();
    report.expectedContractCodeHash = expectedCodeHash;
    report.expectedValidators = expectedValidators;
    contexts = await Promise.all(config.nodes.map(node => runtime.connect(config, node.id)));
    const primary = contexts.find(context => context.node.id === n1.id);
    const contract = primary.contract;
    report.contractAddress = primary.address;
    check(contexts.every(context => context.address.toLowerCase() === primary.address.toLowerCase()), "Nodes disagree about the deployed contract");

    async function networkEvidence() {
      const nodes = await Promise.all(contexts.map(async context => {
        const [client, chainId, head, peers] = await Promise.all([
          context.provider.send("web3_clientVersion", []),
          context.provider.send("eth_chainId", []),
          context.provider.getBlockNumber(),
          context.provider.send("net_peerCount", []),
        ]);
        check(/besu/i.test(String(client)), `${context.node.id} is not Hyperledger Besu`);
        check(Number(chainId) === config.chainId, `${context.node.id} has an unexpected chain ID`);
        check(Number(peers) > 0, `${context.node.id} has no connected peers`);
        return { id: context.node.id, address: context.node.address, client, chainId: Number(chainId), head, peers: Number(peers) };
      }));
      const commonHeight = Math.min(...nodes.map(node => node.head));
      const common = await Promise.all(contexts.map(async context => {
        const [block, validators, code] = await Promise.all([
          context.provider.getBlock(commonHeight),
          context.provider.send("qbft_getValidatorsByBlockNumber", [ethers.utils.hexValue(commonHeight)]),
          context.provider.getCode(primary.address, commonHeight),
        ]);
        const normalized = validators.map(address => address.toLowerCase()).sort();
        check(normalized.length === 6 && new Set(normalized).size === 6, `${context.node.id} does not report six distinct QBFT validators`);
        check(JSON.stringify(normalized) === JSON.stringify(expectedValidators), `${context.node.id} reports a QBFT validator set different from the configured nodes`);
        check(code !== "0x", `${context.node.id} has no deployed contract at the common ledger height`);
        const codeHash = digest(Buffer.from(code.slice(2), "hex"));
        check(codeHash === expectedCodeHash, `${context.node.id} is not running the current compiled contract`);
        return { id: context.node.id, hash: block.hash, validators: normalized, codeHash };
      }));
      check(common.every(node => node.hash === common[0].hash), "Ledger hashes disagree at the common block height");
      check(common.every(node => JSON.stringify(node.validators) === JSON.stringify(common[0].validators)), "Nodes disagree about the QBFT validator set");
      check(common.every(node => node.codeHash === common[0].codeHash), "Nodes disagree about deployed contract code");
      return { nodes, commonHeight, commonHash: common[0].hash, validators: common[0].validators, contractCodeHash: common[0].codeHash };
    }

    async function snapshot() {
      return Promise.all(config.nodes.map(async node => {
        const [required, published, generation] = await Promise.all([
          contract.requiredKeyEpoch(node.address), contract.publishedKeyEpoch(node.address), contract.keyGeneration(node.address),
        ]);
        return { id: node.id, address: node.address, requiredEpoch: required.toString(), publishedEpoch: published.toString(), generation: generation.toString() };
      }));
    }

    async function waitFor(predicate, label, timeout = 180000) {
      const start = Date.now();
      let progressAt = start;
      while (Date.now() - start < timeout) {
        if (await predicate()) return;
        if (Date.now() - progressAt >= 15000) {
          console.log(`Waiting for independent Besu workers: ${label}`);
          progressAt = Date.now();
        }
        await delay(1000);
      }
      throw new VerificationFailure(`Timed out waiting for ${label}`);
    }

    async function synchronized() {
      const state = await snapshot();
      report.lastObservedEpochs = state;
      if (state.some(node => node.requiredEpoch !== node.publishedEpoch || node.generation === "0")) return false;
      for (const context of contexts) {
        const expected = state.find(node => node.id === context.node.id);
        const [required, published, generation] = await Promise.all([
          context.contract.requiredKeyEpoch(context.node.address),
          context.contract.publishedKeyEpoch(context.node.address),
          context.contract.keyGeneration(context.node.address),
        ]);
        if (required.toString() !== expected.requiredEpoch || published.toString() !== expected.publishedEpoch || generation.toString() !== expected.generation) return false;
      }
      for (const authorizer of config.nodes) {
        const children = await contract.getChildren(authorizer.address);
        for (const resource of children) if (!await contract.isSynchronizedEdge(authorizer.address, resource)) return false;
        for (const resource of config.nodes) {
          if (authorizer.level < resource.level && !(await contract.pendingRequest(authorizer.address, resource.address)).isZero()) return false;
        }
      }
      // A node whose own epoch did not change can still be behind the updated
      // relationship or another node's key. Wait for every CLI endpoint to
      // receive the block covering all the readiness observations above.
      const throughBlock = await primary.provider.getBlockNumber();
      const heads = await Promise.all(contexts.map(context => context.provider.getBlockNumber()));
      report.lastObservedHeads = contexts.map((context, index) => ({ id: context.node.id, head: heads[index], requiredHeight: throughBlock }));
      if (heads.some(head => head < throughBlock)) return false;
      const blocks = await Promise.all(contexts.map(context => context.provider.getBlock(throughBlock)));
      check(blocks.every(block => block && block.hash === blocks[0].hash), "Nodes disagree about the synchronized ledger block");
      return true;
    }

    async function currentRoute(authorizerId, resourceId) {
      const { graph } = await runtime.currentGraph(primary);
      const authorizer = getNode(config, authorizerId).address.toLowerCase();
      const resource = getNode(config, resourceId).address.toLowerCase();
      const route = runtime.findPath(graph, authorizer, resource);
      return route && route.map(address => getNode(config, address).id);
    }

    async function change(authorizerId, resourceId, adding) {
      const authorizer = getNode(config, authorizerId);
      const resource = getNode(config, resourceId);
      const before = await snapshot();
      const previousCount = await contract.requestCount();
      if (adding) await run("request-edge", resourceId, authorizerId);
      else {
        // Submit only the resource's request. The existing workers must resolve
        // it and complete every rekey/offer/label transaction independently.
        const signer = await runtime.connect(config, resourceId, true);
        try {
          const transaction = await signer.contract.requestRelationship(authorizer.address, resource.address, false, { gasPrice: 0 });
          console.log(`${resourceId}: removal request transaction ${transaction.hash}`);
          const receipt = await signer.provider.waitForTransaction(transaction.hash, 1, 120000);
          check(receipt && receipt.status === 1, "Resource removal request did not succeed");
        } finally { signer.provider.removeAllListeners(); }
      }
      await waitFor(async () => (await contract.requestCount()).gt(previousCount), `resource request propagation to ${n1.id}`);
      const id = await contract.requestCount();
      check(id.gt(previousCount), "Relationship request was not recorded");
      await waitFor(async () => {
        const request = await contract.getRequest(id);
        return request.resolved && await contract.getRelationship(authorizer.address, resource.address) === adding;
      }, `${authorizerId} -> ${resourceId} ${adding ? "addition" : "removal"}`);
      await waitFor(synchronized, `rekeying after ${authorizerId} -> ${resourceId}`);
      const after = await snapshot();
      record(`${adding ? "add" : "delete"} ${authorizerId} -> ${resourceId}`, { requestId: id.toString(), before, after });
      return { before, after };
    }

    async function expectDenied(operation, output, pattern, name) {
      let denied = false;
      let expectedReason = false;
      try {
        await operation();
      } catch (error) {
        expectedReason = pattern.test(String(error.reason || error.message || ""));
        denied = true;
      }
      const outputExists = fs.existsSync(output);
      // A broken implementation must not leave a derived key in the report's
      // artifact directory, even when this negative assertion fails.
      if (outputExists) fs.unlinkSync(output);
      check(denied, `${name} unexpectedly succeeded`);
      check(expectedReason, `${name} failed for an unexpected reason`);
      check(!outputExists, `${name} left an output file`);
      record(name);
    }

    async function cachedKey(authorizerId, resourceId, name) {
      const filename = artifact(name);
      try {
        await run("derive", authorizerId, resourceId, filename);
        const key = fs.readFileSync(filename);
        check(key.length === 32, "Derived key has an invalid length");
        return key;
      } finally {
        if (fs.existsSync(filename)) fs.unlinkSync(filename);
      }
    }

    function decryptCached(key, filename) {
      const bundle = fs.readFileSync(filename);
      const decipher = crypto.createDecipheriv("aes-256-gcm", key, bundle.subarray(0, 12));
      decipher.setAuthTag(bundle.subarray(-16));
      return Buffer.concat([decipher.update(bundle.subarray(12, -16)), decipher.final()]);
    }

    async function verifyCurrentFile(authorizerId, input, name, expectedDigest) {
      const output = artifact(name);
      await run("decrypt", authorizerId, n6.id, input, output);
      check(digest(fs.readFileSync(output)) === expectedDigest, "Authorized file decryption recovered unexpected bytes");
      record(`${authorizerId} decrypts current ${n6.id} file`, { ciphertextFile: path.basename(input), outputDigest: expectedDigest });
    }

    stage = "validate native Besu network";
    report.initialNetwork = await networkEvidence();
    record("six native Besu endpoints and identical QBFT ledger");

    stage = "register independent nodes";
    if (!checkOnly) for (const node of config.nodes) await run("register", node.id);
    const publicKeys = await Promise.all(config.nodes.map(node => contract.getPubKey(node.address)));
    check(publicKeys.every(key => key !== "0x") && new Set(publicKeys.map(key => key.toLowerCase())).size === 6, "Six independent public keys were not registered");
    await waitFor(synchronized, "initial node readiness");
    record("six independent registered public keys", { publicKeyHashes: publicKeys.map((key, index) => ({ id: config.nodes[index].id, sha256: digest(Buffer.from(key.slice(2), "hex")) })) });

    const input = artifact("verification-input.txt");
    fs.writeFileSync(input, `Synthetic ${n6.id} report for native Besu verification.\n`, { flag: "wx", mode: 0o600 });
    const expectedDigest = digest(fs.readFileSync(input));

    if (checkOnly) {
      stage = "verify retained access after external restart";
      const route = await currentRoute(n3.id, n6.id);
      check(route !== null, `No retained ${n3.id} to ${n6.id} authorization path after restart`);
      check(await currentRoute(n2.id, n6.id) === null, "Restart restored a removed authorization path");
      const ciphertext = artifact("after-restart.enc");
      await run("encrypt", n6.id, input, ciphertext);
      await verifyCurrentFile(n3.id, ciphertext, "after-restart-recovered.txt", expectedDigest);
      record("independent workers ready after external restart", { route, epochs: await snapshot() });
    } else {
      stage = "build initial DAG through automatic workers";
      for (const node of config.nodes) check((await contract.getChildren(node.address)).length === 0, "Live workflow requires a fresh relationship graph");
      for (const [authorizer, resource] of [[n1.id, n2.id], [n1.id, n3.id], [n2.id, n4.id], [n4.id, n6.id]]) {
        check(!await contract.getRelationship(getNode(config, authorizer).address, getNode(config, resource).address), "Live workflow requires a fresh relationship graph");
        await change(authorizer, resource, true);
      }
      const initialRoute = await currentRoute(n1.id, n6.id);
      check(JSON.stringify(initialRoute) === JSON.stringify([n1.id, n2.id, n4.id, n6.id]), "Initial BFS path does not match the requested hierarchy");
      record("multi-hop BFS on the native ledger", { route: initialRoute });

      stage = "verify reverse and disconnected denial";
      for (const [authorizer, resource] of [[n6.id, n1.id], [n5.id, n6.id], [n3.id, n6.id]]) {
        const output = artifact(`denied-${authorizer}-${resource}.key`);
        await expectDenied(() => run("derive", authorizer, resource, output), output, /No current authorization path/, `${authorizer} cannot derive ${resource}`);
      }
      const beforeAddition = artifact("before-addition.enc");
      await run("encrypt", n6.id, input, beforeAddition);
      const rootKey = await cachedKey(n1.id, n6.id, "temporary-root-derived.key");
      try {
        check(digest(decryptCached(rootKey, beforeAddition)) === expectedDigest, "Multi-hop derivation did not recover the encryption key");
      } finally { rootKey.fill(0); }

      stage = "verify automatic addition rekey and backward secrecy";
      const addition = await change(n3.id, n4.id, true);
      for (const id of [n4.id, n6.id]) {
        check(BigInt(addition.after.find(node => node.id === id).publishedEpoch) > BigInt(addition.before.find(node => node.id === id).publishedEpoch), "Adding a parent did not rotate the complete resource subtree");
      }
      const afterAddition = artifact("after-addition.enc");
      await run("encrypt", n6.id, input, afterAddition);
      await verifyCurrentFile(n3.id, afterAddition, "new-parent-recovered.txt", expectedDigest);
      const oldOutput = artifact("forbidden-before-addition.txt");
      await expectDenied(() => run("decrypt", n3.id, n6.id, beforeAddition, oldOutput), oldOutput, /crypto operation failed/i, "new parent cannot decrypt data from before its grant");

      stage = "cache currently authorized key before removal";
      const removedParentKey = await cachedKey(n2.id, n6.id, "temporary-removed-parent.key");
      try {
        check(digest(decryptCached(removedParentKey, afterAddition)) === expectedDigest, "The removed parent's cached key was not current before removal");
        stage = "verify automatic removal rekey and forward secrecy";
        const removal = await change(n2.id, n4.id, false);
        for (const id of [n4.id, n6.id]) {
          check(BigInt(removal.after.find(node => node.id === id).publishedEpoch) > BigInt(removal.before.find(node => node.id === id).publishedEpoch), "Removal did not rotate the complete resource subtree");
        }
        check(await currentRoute(n2.id, n6.id) === null, "The removed parent still has an authorization path");
        const afterDeletion = artifact("after-deletion.enc");
        await run("encrypt", n6.id, input, afterDeletion);
        let cachedRejected = false;
        try { decryptCached(removedParentKey, afterDeletion); }
        catch (_) { cachedRejected = true; }
        check(cachedRejected, "A removed parent's cached key decrypts newly protected information");
        record("removed parent's current cached key cannot decrypt future data");
        const denied = artifact("forbidden-after-deletion.key");
        await expectDenied(() => run("derive", n2.id, n6.id, denied), denied, /No current authorization path/, "removed parent cannot derive the current descendant key");
        await verifyCurrentFile(n3.id, afterDeletion, "surviving-parent-recovered.txt", expectedDigest);
        await verifyCurrentFile(n1.id, afterDeletion, "root-recovered.txt", expectedDigest);
        record("surviving alternate path", { route: await currentRoute(n1.id, n6.id) });

        stage = "verify authenticated-ciphertext tamper denial";
        const tampered = fs.readFileSync(afterDeletion);
        tampered[tampered.length - 1] ^= 1;
        const tamperedFile = artifact("tampered.enc");
        fs.writeFileSync(tamperedFile, tampered, { flag: "wx" });
        const tamperedOutput = artifact("forbidden-tampered.txt");
        await expectDenied(() => run("decrypt", n3.id, n6.id, tamperedFile, tamperedOutput), tamperedOutput, /crypto operation failed/i, "tampered ciphertext is rejected");
      } finally { removedParentKey.fill(0); }
    }

    stage = "verify idempotent registration after rekey";
    const before = { key: await contract.getPubKey(n6.address), generation: (await contract.keyGeneration(n6.address)).toString(), epoch: (await contract.publishedKeyEpoch(n6.address)).toString() };
    await run("register", n6.id);
    check(await contract.getPubKey(n6.address) === before.key && (await contract.keyGeneration(n6.address)).toString() === before.generation && (await contract.publishedKeyEpoch(n6.address)).toString() === before.epoch, "Repeated registration changed a published epoch identity");
    record("registration preserves the published epoch identity", { id: n6.id, generation: before.generation, epoch: before.epoch });

    stage = "capture final consensus and transaction evidence";
    await waitFor(synchronized, "final ledger synchronization");
    await waitFor(async () => {
      report.finalNetwork = await networkEvidence();
      return report.finalNetwork.commonHeight > report.initialNetwork.commonHeight;
    }, "new common QBFT block", 60000);
    report.finalEpochs = await snapshot();
    const logs = [];
    for (let fromBlock = 0; fromBlock <= report.finalNetwork.commonHeight; fromBlock += 1000) {
      logs.push(...await primary.provider.getLogs({ address: primary.address, fromBlock, toBlock: Math.min(fromBlock + 999, report.finalNetwork.commonHeight) }));
    }
    const counts = {};
    for (const log of logs) {
      const event = contract.interface.parseLog(log);
      counts[event.name] = (counts[event.name] || 0) + 1;
    }
    report.eventCounts = counts;
    const transactions = [...new Set(logs.map(log => log.transactionHash))];
    report.transactions = await Promise.all(transactions.map(async hash => {
      const receipt = await primary.provider.getTransactionReceipt(hash);
      check(receipt && receipt.status === 1, "A recorded protocol transaction did not succeed");
      return { hash, blockNumber: receipt.blockNumber, blockHash: receipt.blockHash, from: receipt.from, to: receipt.to, status: receipt.status, gasUsed: receipt.gasUsed.toString(), eventCount: receipt.logs.length };
    }));
    if (!checkOnly) check(counts.RelationshipChanged >= 6 && counts.RekeyRequired > 0 && counts.NodeKeyPublished > 0 && counts.KeyOffered > 0, "Expected automatic rekey protocol events were not recorded");
    record("successful mined protocol transactions", { count: report.transactions.length });
    report.status = "passed";
    return report;
  } catch (error) {
    report.status = "failed";
    report.failure = {
      stage,
      reason: error instanceof VerificationFailure ? error.message : "An operation failed; inspect the node logs and the last successful verification step",
      code: typeof error.code === "string" && /^[A-Z_]+$/.test(error.code) ? error.code : undefined,
    };
    throw new VerificationFailure(`${stage}: ${report.failure.reason}`);
  } finally {
    report.completedAt = new Date().toISOString();
    fs.writeFileSync(reportPath, JSON.stringify(report, null, 2), { flag: "wx", mode: 0o600 });
    for (const context of contexts) context.provider.removeAllListeners();
    console.log(`Sanitized live verification report: ${reportPath}`);
  }
}

if (require.main === module) {
  main().then(() => console.log("Native Besu verification passed")).catch(error => {
    console.error(error instanceof VerificationFailure ? error.message : "Live verification could not start; check configuration and the new evidence directory");
    process.exitCode = 1;
  });
}

module.exports = { main, scenarioNodes, VerificationFailure };
