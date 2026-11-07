# Public ledger queries

`queries.js` exposes `blockchainInfo`, `listNodes`, `nodeInfo`, `listEdges`,
`edgeHistory` and `getSchemas`. Pass a read-only context returned by
`connect(config, nodeId, false)`. These functions never open node signing keys,
crypto keystores or private files and never submit transactions.

`server.js` exports `startServer({config, nodeId, port: 8080})`, which returns a
listening Node HTTP server on `127.0.0.1`. Only loopback binding and GET requests
are supported. Routes return JSON:

| Route | Result |
| --- | --- |
| `/api/blockchain` | Chain ID, contract address, client, peers, QBFT validators, global rekey epoch |
| `/api/nodes` | Registered addresses plus configured unregistered participants |
| `/api/node?id=node1` | One public node, direct predecessors/successors and key readiness |
| `/api/edges` | Current state of discovered edge pairs, including deleted pairs |
| `/api/edge-history?from=node1&to=node2` | Paginated immutable versions and current edge state |
| `/api/schema` | JSON Schema definitions for all response fields |

IDs resolve through public configuration. An Ethereum address also works,
including for participants absent from local configuration. IDs returned for
unconfigured participants equal their addresses. Predecessors and successors
contain addresses of immediate active neighbours, not full ancestor/descendant
closures. Private filesystem paths are omitted.

## Snapshots and pagination

Every ledger response includes `snapshot.blockNumber` and `snapshot.blockHash`.
All contract calls use that block number; the API checks its hash again before
responding. A changed hash returns HTTP 409 and should be retried. Client version
and peer count are current endpoint observations. Use `blockNumber=N` to pin
subsequent page requests to the same snapshot. Historic state reads require an
RPC endpoint that retains the requested state.

`offset` defaults to zero; `limit` defaults to 50 and must be 1–200. Results
include `page.nextOffset`, or null at the end. Version/epoch/generation/request
IDs and timestamps are decimal strings to preserve full EVM precision. History
indices and counts are strings; never parse key epochs or versions as floating
point numbers.

Edge discovery scans **only the first 10,000 blocks by default**; it does not
silently claim to return the complete chain history. `fromBlock` selects the
starting block, and `blockRange` selects 1–100,000 blocks. RPC logs are requested
in chunks of at most 1,000 blocks. Inspect `discovery.complete`. If false,
continue from `discovery.nextFromBlock` using the **same** snapshot block number
and merge results by `(from,to)`. `page.total` describes only the discovered set
for this range. Active adjacency is added immediately when the contract
supports node enumeration, so fresh bypass relationships appear even before
workers publish their first labels. On older contracts without enumeration,
node discovery also reports this bounded event range.

`edgeHistory` reads the requested pair directly from contract storage; its
version pagination does not depend on the event discovery range.

## Edge and node states

An edge can be `active`, `pending-rekey`, `pending-approval`, `deleted`, `absent`
or `legacy`. `relationshipActive` is the on-chain adjacency flag;
`synchronized` means its label uses both endpoints' current published keys.
`latest.deleted` is the stored soft-deletion flag on the latest label, while
`deleted` also accounts for retired endpoints or a removed relationship. A
never-existing pair has `status: "absent"`, `deleted: false`, and no label.
New contracts also distinguish a relationship removed before its first label;
older contracts cannot always recover that distinction without scanning events.
History marks older versions `superseded`; this does not change their original
`deleted` flags.

Node states are `unregistered`, `active`, `pending-rekey` and `deleted`. A
registered node remains in audit history after retirement. `requiredKeyEpoch`
must match `publishedKeyEpoch` before its current encryption identity is ready.

The server allows one query at a time and limits responses to 4 MiB. It returns
429 for concurrent requests, 413 for oversized results, 400 for invalid input
and 502 for RPC/deployment failures. Reduce `limit` or `blockRange` for large
responses. The service provides no signing endpoints, CORS bypass or remote
authentication; use a same-origin frontend/proxy for browser clients.
