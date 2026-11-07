# Node lifecycle and public ledger queries

Nodes have configurable IDs and their own local signing key, encryption keys,
database and private files. Adding an application record is distinct from
joining Besu's QBFT validator set. The lifecycle scripts verify both steps.

## Start or stop the system

Run these Bash commands inside Linux/WSL or the supplied Linux Docker runner,
with Besu, Node.js and the Python cryptography dependency installed. Prepare a
fresh network using `scripts/prepare_besu_live.js` or the Docker setup guide
first. Set `CONFIG` to its generated network JSON:

```bash
CONFIG=/absolute/path/to/network.json
bash scripts/system.sh up --deploy --config "$CONFIG"
bash scripts/system.sh status --config "$CONFIG"
bash scripts/system.sh down --config "$CONFIG"
```

`up` starts validators, registers each active node and starts independent
automatic workers. `--deploy` permits an initial contract deployment and reuses
an existing verified deployment on subsequent starts. Without it, a deployed
contract is required. Failure stops only processes started by that invocation;
it keeps keys, databases and transaction history. `down` stops workers before
validators and includes nodes left joining by an interrupted admission.

These features require the updated contract; an earlier deployed contract cannot
gain retirement methods by updating its local ABI. Use a fresh isolated network
for this version rather than overwriting an existing deployment's keystore binding.

## Add a node

```bash
bash scripts/add-node.sh node7 --level 1 --config "$CONFIG" --timeout 180
```

The script reserves an unused ID, ports and directory, generates a new signing
identity, starts a peer against the unchanged genesis, proposes its validator
admission through the local operator's existing validator RPC endpoints, and
waits for the current validator sets to confirm membership. Only then does it
register the node's public encryption key in HAC and start its worker.

Default fixture storage is `Blockchain/node7/{data,crypto,private}`. Isolated
generated networks keep new nodes beside their existing node directories in the
run's writable storage. No private keys are written to the public configuration
or journals. `joining: true` keeps partially admitted nodes out of ordinary
`start all` operations until admission completes. Operators must control the
local voting RPC endpoints; this is not a remote production admission service.

Failures retain a phase journal under `.runtime/hac/membership/`. Rerun the same
command to resume; do not delete a partially admitted validator's key or database.
Membership confirmation is based on current validator sets, not a successful
vote RPC or a mined HAC registration alone. Configuration changes restart only
already managed workers and preserve their automatic/observer modes.

## Remove a node while preserving HAC

```bash
bash scripts/delete-node.sh node7 --config "$CONFIG" --timeout 180
```

Removal is **voluntary only**: the transaction must be signed with the retiring
node's own key. There is no administrator or forced-removal voting function.
The script first confirms HAC retirement, then obtains QBFT removal votes and
waits for validator exclusion, and finally stops the node's worker and validator.
It refuses to reduce the validator set below four. The `retired: true` config
entry, keys and database remain for audit and recovery.

For a node `v`, let `P(v)` be its direct predecessors and `S(v)` its direct
successors. The contract performs one atomic operation:

1. Snapshot `P(v)` and `S(v)` and check the bypass bound before changing state.
2. Mark `v` permanently retired and cancel pending requests involving it.
3. Remove all incident relationships and tombstone their latest labels.
4. Add each missing `p -> s` for `p` in `P(v)` and `s` in `S(v)`, cancelling
   superseded pending requests for those bypass pairs.
5. Invalidate the union of successor subtrees under one new key epoch. Workers
   rotate their own keys and rebuild labels for the surviving relationships.

```mermaid
flowchart LR
  p[Predecessor] --> v[Retiring node]
  v --> s[Successor]
  p -. new bypass .-> s
  s --> d[Descendant: rekey required]
```

Every new bypass replaces a path `p -> v -> s` that already existed, so it
preserves reachability between surviving nodes without granting a previously
unreachable survivor access. Strict level ordering preserves acyclicity. A
shared descendant is invalidated once. Labels remain unusable until affected
nodes publish current keys and the independent workers synchronize the edges.
The retired node's old cached descendant keys cannot decrypt newly protected
data. Old ciphertext and already known plaintext cannot be revoked retroactively.

Limits are explicit: at most 128 lifetime registered identities, including
tombstones, and at most 64 **new** bypass relationships per atomic retirement.
An oversized operation reverts before changing state; a larger graph needs a
separately designed batched retirement protocol. Retired identities cannot be
re-registered; a replacement node needs a new identity and ID.

The supplied paper's sections 4.1 and 4.3 describe removing incident edges,
keeping direct neighbor sets and rekeying affected nodes. The predecessor ×
successor splice above is an implementation extension for preserving survivor
reachability. The paper uses inconsistent direction/level notation in places;
this framework consistently defines `a -> b` as “a may derive b's current key,”
with `level(a) < level(b)`. The existing P-256 ECIES/HKDF/AES-GCM implementation
is retained; it is not a new implementation of the paper's ElGamal/hash formulas.

## Read blockchain, node and edge data

```bash
node off-chain/agent/index.js --config "$CONFIG" blockchain-info
node off-chain/agent/index.js --config "$CONFIG" list-nodes
node off-chain/agent/index.js --config "$CONFIG" list-edges
node off-chain/agent/index.js --config "$CONFIG" node-status node7
node off-chain/agent/index.js --config "$CONFIG" edge-history node1 node4 0 50
node off-chain/agent/index.js schema
node off-chain/agent/index.js --config "$CONFIG" serve node1 8080
```

The GET-only API binds to `127.0.0.1`. Inside the Docker runner this is container
loopback; it is not automatically exposed on the Windows host.

| Endpoint | Data |
| --- | --- |
| `/api/blockchain` | Chain ID, contract, validator set, client, peers, rekey epoch |
| `/api/nodes` | Public node records, retirement flags and direct neighbors |
| `/api/node?id=node7` | One node, epochs, generation, predecessors/successors |
| `/api/edges` | Active, pending, absent or deleted relationship/label state |
| `/api/edge-history?from=node1&to=node4` | Versioned ciphertext labels and tombstones |
| `/api/schema` | JSON Schema for public node, edge and response records |

Reads never load wallets or private files. Contract state is pinned to a block
number/hash and checked for reorganization. Client and peer metadata are current
RPC observations. Big integer epochs, versions and timestamps use decimal strings.
Deleted latest labels and superseded historical versions have distinct flags.

List/history responses are paginated (default 50, maximum 200). Event discovery
scans 10,000 blocks by default, at most 100,000 per request. Follow
`discovery.nextFromBlock` at the same `blockNumber` until `discovery.complete`
is true to discover all historical pairs; follow `page.nextOffset` within each
result set. Current adjacency is included even before bypass labels are published.
See [API details](../off-chain/agent/API.md) and the
[schema](../off-chain/schemas/ledger.schema.json).

Existing edge grant/removal, key derivation, file encryption/decryption,
single-node synchronization, observation and restart commands remain available.

The [native lifecycle validation](LIVE_NODE_LIFECYCLE_VALIDATION.md) records the
actual seven-to-six validator experiment, public API checks and recovery steps.
