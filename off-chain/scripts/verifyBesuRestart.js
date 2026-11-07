#!/usr/bin/env node
"use strict";

// Run only against an actual Linux Besu deployment after verifyBesuLive.js.
// Existing workers must perform all synchronization; this harness never does.
const fs = require("node:fs");
const path = require("node:path");
const { execFileSync } = require("node:child_process");
const { ethers } = require("ethers");
const { ROOT, loadNetwork } = require("../agent/config/nodes");
const { RUN_DIR, deploymentPath } = require("../agent/context");
const { scenarioNodes, VerificationFailure } = require("./verifyBesuLive");
const runtime = require("../agent/runtime");

class PendingNetworkReadiness extends Error {}
const check = (condition, message) => { if (!condition) throw new VerificationFailure(message); };
const delay = milliseconds => new Promise(resolve => setTimeout(resolve, milliseconds));

function sanitizedOutput(value) {
  return String(value || "").replace(/\b(?:0x)?[a-fA-F0-9]{64,}\b/g, "[redacted-hex]").slice(-16000);
}

async function main(args = process.argv.slice(2)) {
  check(process.platform === "linux", "Restart verification requires Linux with /proc and the native Besu managers");
  check(args.length === 2, "Usage: node scripts/verifyBesuRestart.js CONFIG_PATH NEW_EVIDENCE_DIR");
  const filename = path.resolve(args[0]);
  const evidenceDirectory = path.resolve(args[1]);
  const config = loadNetwork(filename);
  // Use the same documented config.nodes scenario order as the main harness.
  const [n1, , n3, n4, n5] = scenarioNodes(config);
  fs.mkdirSync(path.dirname(evidenceDirectory), { recursive: true });
  fs.mkdirSync(evidenceDirectory, { mode: 0o700 });
  const report = {
    schemaVersion: 1, startedAt: new Date().toISOString(), status: "running",
    mode: "native-besu-worker-and-validator-recovery", configPath: filename,
    chainId: config.chainId, scenarioNodeIds: config.nodes.map(node => node.id), steps: [], managerCalls: [],
    boundaries: { chain: "Six actual Besu endpoints", synchronization: "Existing independent workers only", data: "No database, keystore, or epoch deletion" },
  };
  const record = (name, details = {}) => report.steps.push({ name, passed: true, ...details });
  const artifact = name => path.join(evidenceDirectory, name);
  const run = (...command) => runtime.run(["--config", filename, ...command]);
  let contexts = [];
  let stage = "connect to native Besu";
  let restoreWorker = false;
  let restoreValidator = false;

  function manager(script, action, id, recovery = false) {
    const entry = { script, action, id, recovery, startedAt: new Date().toISOString() };
    report.managerCalls.push(entry);
    console.log(`Native recovery: ${script} ${action} ${id}${recovery ? " (restore)" : ""}`);
    const arguments_ = [path.join(ROOT, "scripts", script), action, id, "--config", filename];
    if (script === "network.sh" && action === "start") arguments_.push("--timeout", "55");
    try {
      entry.stdout = sanitizedOutput(execFileSync("bash", arguments_, {
        cwd: ROOT, encoding: "utf8", timeout: 60000,
        stdio: ["ignore", "pipe", "pipe"], maxBuffer: 1024 * 1024,
      }));
      entry.exitCode = 0;
    } catch (error) {
      entry.stdout = sanitizedOutput(error.stdout);
      entry.stderr = sanitizedOutput(error.stderr);
      entry.exitCode = Number.isInteger(error.status) ? error.status : null;
      entry.timedOut = error.code === "ETIMEDOUT";
      throw new VerificationFailure(`${script} ${action} ${id} failed; inspect the sanitized manager evidence`);
    } finally { entry.completedAt = new Date().toISOString(); }
  }

  function workerIdentity(id) {
    const recordPath = path.join(RUN_DIR, "agents-processes", `${id}.pid.json`);
    check(!fs.lstatSync(recordPath).isSymbolicLink(), `${id} worker PID record is a symbolic link`);
    const state = JSON.parse(fs.readFileSync(recordPath, "utf8"));
    check(Number.isSafeInteger(state.pid) && state.pid > 1 && /^\d+$/.test(String(state.startTime)), `${id} has an invalid worker PID record`);
    check(state.configPath === filename && state.observe === false, `${id} is not an automatic worker for this configuration`);
    process.kill(state.pid, 0);
    const stat = fs.readFileSync(`/proc/${state.pid}/stat`, "utf8");
    const fields = stat.slice(stat.lastIndexOf(")") + 1).trim().split(/\s+/);
    check(fields[0] !== "Z" && fields[19] === String(state.startTime), `${id} worker process identity changed`);
    return { pid: state.pid, startTicks: fields[19] };
  }

  function sameWorker(expected, id) {
    const actual = workerIdentity(id);
    check(actual.pid === expected.pid && actual.startTicks === expected.startTicks, `${id} worker restarted instead of recovering its RPC connection`);
    return actual;
  }

  async function waitFor(predicate, label, timeout = 180000, tolerateUnavailable = false) {
    const started = Date.now();
    let progress = started;
    while (Date.now() - started < timeout) {
      try { if (await predicate()) return; }
      catch (error) { if (!tolerateUnavailable || error instanceof VerificationFailure) throw error; }
      if (Date.now() - progress >= 15000) {
        console.log(`Waiting for native recovery: ${label}`);
        progress = Date.now();
      }
      await delay(1000);
    }
    throw new VerificationFailure(`Timed out waiting for ${label}`);
  }

  try {
    contexts = await Promise.all(config.nodes.map(node => runtime.connect(config, node.id)));
    const primary = contexts.find(context => context.node.id === n1.id);
    const contract = primary.contract;
    report.contractAddress = primary.address;
    check(contexts.every(context => context.address.toLowerCase() === primary.address.toLowerCase()), "Nodes disagree about the deployed contract");
    const expectedValidators = config.nodes.map(node => node.address.toLowerCase()).sort();

    async function epoch(node) {
      const [required, published, generation] = await Promise.all([
        contract.requiredKeyEpoch(node.address), contract.publishedKeyEpoch(node.address), contract.keyGeneration(node.address),
      ]);
      return { id: node.id, required: required.toString(), published: published.toString(), generation: generation.toString() };
    }

    async function networkEvidence() {
      const nodes = await Promise.all(contexts.map(async context => {
        const [client, chainId, head, peers] = await Promise.all([
          context.provider.send("web3_clientVersion", []), context.provider.send("eth_chainId", []),
          context.provider.getBlockNumber(), context.provider.send("net_peerCount", []),
        ]);
        check(/besu/i.test(String(client)), `${context.node.id} is not Hyperledger Besu`);
        check(Number(chainId) === config.chainId, `${context.node.id} has an unexpected chain ID`);
        if (Number(peers) === 0) throw new PendingNetworkReadiness(`${context.node.id} has no connected peers yet`);
        return { id: context.node.id, client, head, peers: Number(peers) };
      }));
      const commonHeight = Math.min(...nodes.map(node => node.head));
      const ledger = await Promise.all(contexts.map(async context => {
        const [block, validators] = await Promise.all([
          context.provider.getBlock(commonHeight),
          context.provider.send("qbft_getValidatorsByBlockNumber", [ethers.utils.hexValue(commonHeight)]),
        ]);
        if (!block) throw new PendingNetworkReadiness(`${context.node.id} has not served the common ledger block yet`);
        const normalized = validators.map(address => address.toLowerCase()).sort();
        check(JSON.stringify(normalized) === JSON.stringify(expectedValidators), `${context.node.id} reports a different QBFT validator set`);
        return { id: context.node.id, hash: block.hash };
      }));
      check(ledger.every(node => node.hash === ledger[0].hash), "Validator ledgers disagree at the common height");
      return { nodes, commonHeight, commonHash: ledger[0].hash, nodeHashes: ledger, validators: expectedValidators };
    }

    function checkpoint(id) {
      const deployment = path.basename(deploymentPath(config), ".json");
      const cursor = path.join(RUN_DIR, "agents", deployment, primary.address.toLowerCase(), id, "worker-cursor.json");
      if (!fs.existsSync(cursor)) return null;
      const state = JSON.parse(fs.readFileSync(cursor, "utf8"));
      check(Number.isSafeInteger(state.nextBlock) && state.nextBlock >= 0, `${id} has an invalid event checkpoint`);
      return state.nextBlock;
    }

    report.initialNetwork = await networkEvidence();
    record("six actual Besu endpoints share a QBFT ledger", report.initialNetwork);
    check(!await contract.getRelationship(n3.address, n5.address), `${n3.id} -> ${n5.id} must be absent before the restart test`);
    check((await contract.getParents(n5.address)).length === 0 && (await contract.getChildren(n5.address)).length === 0, `${n5.id} must begin disconnected`);
    const before = await epoch(n5);
    check(before.required === before.published, `${n5.id} must begin with its current key epoch published`);
    const workerBefore = workerIdentity(n5.id);

    stage = `stop ${n5.id} worker before its authorization request`;
    restoreWorker = true;
    manager("agents.sh", "stop", n5.id);
    check(!fs.existsSync(path.join(RUN_DIR, "agents-processes", `${n5.id}.pid.json`)), `${n5.id} worker did not stop`);
    record(`${n5.id} worker stopped while its validator remains available`, { workerBefore, epoch: before });

    stage = `request a grant while ${n5.id} worker is offline`;
    await run("request-edge", n5.id, n3.id);
    await waitFor(async () => {
      const state = await epoch(n5);
      report.offlineEpoch = state;
      return await contract.getRelationship(n3.address, n5.address) && BigInt(state.required) > BigInt(state.published);
    }, `${n3.id} worker resolves the request while ${n5.id} cannot publish its new epoch`);
    check(!await contract.isSynchronizedEdge(n3.address, n5.address), "An offline resource unexpectedly synchronized its new key");
    const input = artifact("restart-input.txt");
    const deniedOutput = artifact("forbidden-offline-resource.enc");
    fs.writeFileSync(input, "Synthetic file for native Besu restart verification.\n", { flag: "wx", mode: 0o600 });
    let readinessDenied = false;
    try { await run("encrypt", n5.id, input, deniedOutput); }
    catch (error) { readinessDenied = error.code === "HAC_RETRYABLE_STATE" && /rekeying/.test(error.message || ""); }
    check(readinessDenied, "Offline resource encryption was not denied for its pending key epoch");
    check(!fs.existsSync(deniedOutput), "Offline resource encryption left an output file");
    record("unpublished required epoch prevents encryption without creating output", { before, pending: report.offlineEpoch });

    stage = `restart ${n5.id} worker and recover missed ledger work`;
    manager("agents.sh", "start", n5.id);
    restoreWorker = false;
    await waitFor(async () => {
      const state = await epoch(n5);
      report.recoveredEpoch = state;
      return state.required === state.published && BigInt(state.generation) > BigInt(before.generation)
        && await contract.isSynchronizedEdge(n3.address, n5.address);
    }, `${n5.id} independently publishes its staged epoch and ${n3.id} publishes the current label`);
    record(`restarted ${n5.id} worker reconciles the missed request and rekeys independently`, {
      before, after: report.recoveredEpoch, workerBefore, workerAfter: workerIdentity(n5.id),
    });

    stage = `capture ${n4.id} worker before validator RPC disconnection`;
    report.beforeValidatorStop = await networkEvidence();
    const n4Worker = workerIdentity(n4.id);
    const checkpointBefore = checkpoint(n4.id);
    check(checkpointBefore !== null, `${n4.id} worker has no checkpoint before the outage`);
    const workerLog = path.join(RUN_DIR, "agents-processes", `${n4.id}.log`);
    const logOffset = fs.existsSync(workerLog) ? fs.statSync(workerLog).size : 0;
    stage = `stop native ${n4.id} validator while retaining its worker`;
    restoreValidator = true;
    manager("network.sh", "stop", n4.id);
    sameWorker(n4Worker, n4.id);
    const baseline = await primary.provider.getBlockNumber();
    let continuingHead = baseline;
    stage = `verify QBFT progress and worker survival while ${n4.id} RPC is offline`;
    await waitFor(async () => {
      sameWorker(n4Worker, n4.id);
      continuingHead = await primary.provider.getBlockNumber();
      return continuingHead >= baseline + 3;
    }, `QBFT advances at least three blocks with ${n4.id} validator stopped`);
    let retryMessages = [];
    if (fs.existsSync(workerLog)) {
      const descriptor = fs.openSync(workerLog, "r");
      try {
        const size = Math.min(Math.max(fs.fstatSync(descriptor).size - logOffset, 0), 1024 * 1024);
        const buffer = Buffer.alloc(size);
        fs.readSync(descriptor, buffer, 0, size, logOffset);
        retryMessages = buffer.toString("utf8").split(/\r?\n/).filter(line => line === `${n4.id}: ledger state changed or RPC unavailable; retrying synchronization`);
      } finally { fs.closeSync(descriptor); }
    }
    record(`five remaining validators continue QBFT while ${n4.id} worker survives RPC loss`, {
      worker: sameWorker(n4Worker, n4.id), checkpointBefore, baselineAfterStop: baseline,
      headWhileStopped: continuingHead, blocksAdvanced: continuingHead - baseline, retryMessages,
    });

    stage = `restart native ${n4.id} validator and verify unchanged worker reconnects`;
    manager("network.sh", "start", n4.id);
    restoreValidator = false;
    await waitFor(async () => {
      sameWorker(n4Worker, n4.id);
      report.finalNetwork = await networkEvidence();
      return report.finalNetwork.commonHeight > continuingHead && checkpoint(n4.id) > continuingHead;
    }, `all six ledgers converge and ${n4.id}'s original worker advances its checkpoint`, 180000, true);
    report.finalEpochs = await Promise.all(config.nodes.map(epoch));
    check(report.finalEpochs.every(state => state.required === state.published), "A required key epoch remains unpublished after recovery");
    record(`${n4.id} validator catches up and the same worker resumes ledger processing`, {
      workerBefore: n4Worker, workerAfter: sameWorker(n4Worker, n4.id),
      checkpointBefore, checkpointAfter: checkpoint(n4.id), network: report.finalNetwork,
    });
    report.status = "passed";
    return report;
  } catch (error) {
    report.status = "failed";
    report.failure = {
      stage, reason: error instanceof VerificationFailure ? error.message : "An operation failed; inspect sanitized manager evidence and native node logs",
      code: typeof error.code === "string" && /^[A-Z_]+$/.test(error.code) ? error.code : undefined,
    };
    throw new VerificationFailure(`${stage}: ${report.failure.reason}`);
  } finally {
    // Restore only services this invocation may have stopped. Never delete data.
    for (const [needed, script, id] of [[restoreValidator, "network.sh", n4.id], [restoreWorker, "agents.sh", n5.id]]) {
      if (!needed) continue;
      try { manager(script, "start", id, true); }
      catch (_) {
        report.restorationFailures = [...(report.restorationFailures || []), `${script} start ${id} failed; inspect native logs`];
      }
    }
    report.completedAt = new Date().toISOString();
    fs.writeFileSync(artifact("report.json"), JSON.stringify(report, null, 2), { flag: "wx", mode: 0o600 });
    for (const context of contexts) context.provider.removeAllListeners();
    console.log(`Sanitized native recovery report: ${artifact("report.json")}`);
  }
}

if (require.main === module) {
  main().then(() => console.log("Native Besu restart verification passed")).catch(error => {
    console.error(error instanceof VerificationFailure ? error.message : "Restart verification could not start; check Linux, configuration, and the new evidence directory");
    process.exitCode = 1;
  });
}

module.exports = { main };
