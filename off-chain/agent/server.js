"use strict";

const http = require("node:http");
const { connect } = require("./context");
const queries = require("./queries");

// The server binds only to loopback and exposes no transaction, key, or file
// operations. Use a reverse proxy with authentication for remote deployments.
function createServer({ config, nodeId = config.nodes[0].id, connectRead = connect, maxResponseBytes = 4 * 1024 * 1024 }) {
  let busy = false;
  return http.createServer(async (request, response) => {
    const send = (status, body) => {
      response.writeHead(status, { "Content-Type": "application/json; charset=utf-8", "Cache-Control": "no-store", "X-Content-Type-Options": "nosniff" });
      response.end(JSON.stringify(body));
    };
    if (request.method !== "GET") {
      response.setHeader("Allow", "GET");
      send(405, { error: "Only GET requests are supported" });
      return;
    }
    if (!request.url || request.url.length > 8192) { send(414, { error: "Request URL is too long" }); return; }
    // Bound concurrent log scans, including requests from browser tabs. Clients
    // can retry after the current snapshot response completes.
    if (busy) { send(429, { error: "A ledger query is in progress; retry shortly" }); return; }
    busy = true;
    try {
      const url = new URL(request.url, "http://localhost");
      const allowed = new Set(["blockNumber", "offset", "limit", "fromBlock", "blockRange", "id", "from", "to"]);
      for (const key of url.searchParams.keys()) {
        if (!allowed.has(key) || url.searchParams.getAll(key).length !== 1) throw new queries.QueryError("Unsupported or repeated query parameter");
      }
      const options = Object.fromEntries(url.searchParams);
      let body;
      if (url.pathname === "/api/schema") body = queries.getSchemas();
      else {
        if (!["/api/blockchain", "/api/nodes", "/api/node", "/api/edges", "/api/edge-history"].includes(url.pathname)) {
          send(404, { error: "Unknown API endpoint" }); return;
        }
        const ctx = await connectRead(config, nodeId, false);
        if (url.pathname === "/api/blockchain") body = await queries.blockchainInfo(ctx, options);
        if (url.pathname === "/api/nodes") body = await queries.listNodes(ctx, options);
        if (url.pathname === "/api/node") body = await queries.nodeInfo(ctx, options.id, options);
        if (url.pathname === "/api/edges") body = await queries.listEdges(ctx, options);
        if (url.pathname === "/api/edge-history") body = await queries.edgeHistory(ctx, options.from, options.to, options);
      }
      const serialized = JSON.stringify(body);
      if (Buffer.byteLength(serialized) > maxResponseBytes) throw new queries.QueryError("Response exceeds the size limit; reduce limit or blockRange", 413);
      send(200, body);
    } catch (error) {
      if (error instanceof queries.QueryError) send(error.statusCode, { error: error.message });
      else send(502, { error: "Ledger query failed; check the selected RPC endpoint and contract deployment" });
    } finally { busy = false; }
  });
}

async function startServer({ host = "127.0.0.1", port = 8080, ...options }) {
  if (!["127.0.0.1", "::1"].includes(host)) throw new queries.QueryError("The ledger API must bind to a loopback address");
  if (!Number.isInteger(port) || port < 0 || port > 65535) throw new queries.QueryError("Invalid API port");
  const server = createServer(options);
  server.requestTimeout = 30000;
  server.headersTimeout = 10000;
  await new Promise((resolve, reject) => {
    server.once("error", reject);
    server.listen(port, host, resolve);
  });
  return server;
}

module.exports = { createServer, startServer };
