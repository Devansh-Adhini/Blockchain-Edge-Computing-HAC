const fs = require("fs");
const path = require("path");
const { synchronizeNode, retryableSyncError } = require("../synchronization");

async function listen(ctx, once, processRequests, directory) {
  fs.mkdirSync(directory, { recursive: true });
  const cursorPath = path.join(directory, processRequests ? "worker-cursor.json" : "watch-cursor.json");
  let cursor = fs.existsSync(cursorPath) ? JSON.parse(fs.readFileSync(cursorPath, "utf8")).nextBlock : 0;
  if (!Number.isSafeInteger(cursor) || cursor < 0) throw new Error("Invalid listener checkpoint");
  let stopped = false;
  const stop = () => { stopped = true; };
  process.once("SIGINT", stop);
  process.once("SIGTERM", stop);
  console.log(`${ctx.node.id} listening from block ${cursor}${processRequests ? "; processing requests and rekeying" : ""}`);
  try {
    do {
      try {
        if (processRequests && (await synchronizeNode(ctx))?.retired) {
          console.log(`${ctx.node.id}: retired; automatic worker stopped`);
          return;
        }
        const head = await ctx.provider.getBlockNumber();
        const end = Math.min(head, cursor + 999);
        if (end >= cursor) {
          const logs = await ctx.provider.getLogs({ address: ctx.address, fromBlock: cursor, toBlock: end });
          for (const log of logs) {
            const event = ctx.contract.interface.parseLog(log);
            console.log(`${ctx.node.id}: ${event.name} at block ${log.blockNumber}`);
          }
          cursor = end + 1;
          const temp = `${cursorPath}.${process.pid}.tmp`;
          fs.writeFileSync(temp, JSON.stringify({ nextBlock: cursor }), { mode: 0o600 });
          fs.renameSync(temp, cursorPath);
        }
        if (!once && !stopped && cursor > head) await new Promise(resolve => setTimeout(resolve, 2000));
      } catch (error) {
        if (processRequests && error.code === "HAC_NODE_RETIRED") {
          console.log(`${ctx.node.id}: retired; automatic worker stopped`);
          return;
        }
        if (once || !retryableSyncError(error)) throw error;
        console.error(`${ctx.node.id}: ledger state changed or RPC unavailable; retrying synchronization`);
        if (!stopped) await new Promise(resolve => setTimeout(resolve, 2000));
      }
    } while (!stopped && (!once || cursor <= await ctx.provider.getBlockNumber()));
  } finally {
    process.removeListener("SIGINT", stop);
    process.removeListener("SIGTERM", stop);
  }
}

module.exports = { listen };
