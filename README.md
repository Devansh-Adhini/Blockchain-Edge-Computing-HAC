# Hierarchical access control with Besu and independent edge nodes

For node admission, voluntary retirement that preserves existing access paths,
one-command startup, and public node/edge queries, see the
[node lifecycle guide](docs/NODE_LIFECYCLE.md).

Start a fresh network using the [native Besu setup](scripts/besu-live/README.md).
The published repository contains source, tests and public validation evidence.
Each installation generates its own validator identities and local encryption
keys; databases, secrets, dependencies and compiler output are excluded.

The initial prototype commit contained demo private keys. They remain in Git
history and must be treated as exposed. Generate fresh keys for every new
network; the cleanup commit does not rewrite history.

This repository contains the recovered six-participant research prototype and a
reconstructed generalized implementation. Participants use configurable IDs such
as `node1` and `node2`; academic roles are not part of the supported protocol.
Each participant has its own directory below `Blockchain/`, containing its Besu
data and identity plus a separate local cryptographic keystore.

The later generalized source was lost. The automatic request, rekeying, and
synchronization workflow below reconstructs the described behavior; it is not a
byte-for-byte recovery of that source. A live deployment has now exercised six
native Besu JVM validators and six independent edge workers inside one Linux
Docker runner. Its main workflow passed 22 recorded checks with 44 successful
mined protocol transactions. See [live validation](docs/LIVE_BESU_VALIDATION.md)
and [reconstruction notes](docs/RECONSTRUCTION.md) for the evidence and boundaries.
Those reports retain their original `N1` through `N6` experiment IDs and
isolated runtime paths. They have not been relabeled as evidence for the
default `Blockchain/node1` through `Blockchain/node6` directory layout.

## Architecture and authorization direction

Each participant operates its own Besu validator and edge agent. Besu QBFT records
requests, relationships, public keys, key epochs, and encrypted labels. JavaScript
submits transactions and follows ledger events; Python performs cryptography
with that participant's local keys. Bash entrypoints manage the processes.
There is no central authorization service or rekeying coordinator.

```mermaid
flowchart LR
  A[node1 agent] --> B[node1 Besu validator]
  C[node2 agent] --> D[node2 Besu validator]
  B <--> D
  A <--> E[node1 local Python and own keys]
  C <--> F[node2 local Python and own keys]
```

An edge `node1 -> node2` means node1 may derive node2's encryption key. Smaller
level numbers represent higher authority. `registerNode` records an immutable level;
the contract permits only strict lower-number-to-higher-number edges. This
prevents self-edges and cycles. The contract supports at most 128 registered
participants, bounding subtree traversal.

| ID | Level | HTTP RPC | Besu data directory | Local crypto directory |
| --- | --- | --- | --- | --- |
| node1 | 0 | 8545 | `Blockchain/node1/data` | `Blockchain/node1/crypto` |
| node2 | 1 | 8546 | `Blockchain/node2/data` | `Blockchain/node2/crypto` |
| node3 | 1 | 8547 | `Blockchain/node3/data` | `Blockchain/node3/crypto` |
| node4 | 2 | 8548 | `Blockchain/node4/data` | `Blockchain/node4/crypto` |
| node5 | 2 | 8549 | `Blockchain/node5/data` | `Blockchain/node5/crypto` |
| node6 | 2 | 8550 | `Blockchain/node6/data` | `Blockchain/node6/crypto` |

The default storage layout keeps each node's files together:

```text
Blockchain/
  genesis.json
  node1/
    data/                 # node1 Besu database, key, and key.pub
    crypto/               # node1 initial ECC/EK file; its own epochs and binding
    private/              # node1 local private files and derived-key outputs
  node2/
    data/                 # node2 Besu database, key, and key.pub
    crypto/               # node2 initial ECC/EK file; its own epochs and binding
    private/              # node2 local private files and derived-key outputs
  node3/ ... node6/        # same independent data/, crypto/, and private/ layout
```

Each `crypto/` directory contains only that participant's address-named key file
and its own generated `.epochs/` and `.bindings/` metadata. Its agent receives
that directory through `cryptoKeyDir`; the supported commands do not share a
central `off-chain/keys` directory. Validator identities, ledger contents, and
the distinction between transaction-signing keys and ECIES keys are preserved.
Configuration validation rejects shared crypto-key directories. Secret signing
keys, `crypto/` and `private/` are ignored by Git. See
[node storage](Blockchain/README.md) for the directory layout and migration.

Application registration does not add a validator to Besu or change network
permissioning. The example uses the validators already represented by the
recovered genesis and identities.
Registration is self-service within the permissioned experiment. Account/network
admission must restrict who can submit registrations; the 128-node bound is not
an admission policy.

## Installation and configuration

Install Node.js/npm, Python, and Hyperledger Besu with its compatible JVM. The
recovered databases identify Besu 25.9.0; the live experiment used that release
with OpenJDK 21 on Linux and fresh isolated network data. Another release or
migration of the recovered databases has not been validated. Network and agent
lifecycle management requires Linux
with `/proc` and `flock`, including Linux inside WSL. JavaScript/Python local
checks also run on Windows.

From the repository root:

```bash
python3 -m venv .venv
source .venv/bin/activate
python3 -m pip install -r off-chain/requirements.txt
cd off-chain
npm ci
npm run compile
npm test
cd ..
```

Use `network.example.json`, or copy it to ignored `network.json` and edit it.
`HAC_NETWORK_CONFIG=/absolute/path/network.json` selects another configuration.
Paths inside JSON resolve relative to that JSON file. The local lifecycle
managers require resolved paths to remain within this repository.

Configuration contains public identities, levels, endpoints, and file paths.
Signing keys are read only for the selected node; its Python keystore is
separate from its Ethereum signing key. The example reuses recovered identities
and keys as experimental fixtures. These are not fresh deployment credentials.
No manager silently resets databases or replaces validator keys.

The launchers manage a same-machine, loopback-only experiment. Independent hosts
can run their own agent commands, but remote Besu connectivity and permissioning
must be configured separately. Give each host its participant's private files
and the required public network metadata.

## Besu network lifecycle

```bash
export BESU_BIN=/absolute/path/besu/bin/besu
bash scripts/network.sh validate
bash scripts/network.sh start all --timeout 120
bash scripts/network.sh status all
bash scripts/network.sh logs node2 --lines 100
bash scripts/network.sh restart node2
bash scripts/network.sh stop all
```

`start node2` starts an individual validator; block production still requires QBFT
quorum. `start all` checks configured chain IDs, validator membership, and fresh
block progress before reporting readiness. `status` reads peers, block heights,
chain IDs, and validators.

Logs and process records live under `.runtime/hac/`. The manager verifies process
identity before signaling, uses graceful termination, and rolls back only
processes started by a failed invocation. Existing unmanaged processes must be
stopped through their original launcher. There is no database reset command.
See [script details](scripts/README.md).

## Deployment and registration

```bash
bash scripts/node.sh config
bash scripts/node.sh deploy node1
for node in node1 node2 node3 node4 node5 node6; do
  bash scripts/node.sh register "$node"
done
```

Deploy the reconstructed contract for the automatic protocol. An old deployment
does not gain new functions when local source files change; no in-place upgrade
or historical-state migration is provided.
Each node's keystore is bound to one chain ID and contract deployment so epoch
numbers cannot silently reuse keys from another deployment. Select a fresh
`cryptoKeyDir` for a separate deployment, retaining the old directory for history.

Deployment uses node1's configured RPC endpoint and signing identity. Its address is
saved locally with the configuration identity and genesis hash. A second host
can use that public address in its configuration. Registration loads or
exclusively creates the selected node's initial keys; it does not rotate them
on repeat invocation. Local/registered key disagreement stops the operation.

## Automatic agents and relationship creation

Start one worker for each registered participant:

```bash
bash scripts/agents.sh start all
bash scripts/agents.sh status all
bash scripts/agents.sh logs node2 --lines 100
bash scripts/agents.sh restart node2
```

Each worker runs with one node's signing identity and reads that node's own
cryptographic material. It reconciles current chain state on each polling pass
and records event-log checkpoints for restart recovery. The current automatic
policy accepts valid resource requests addressed to the authorizer. The
contract still authenticates which endpoint may request or approve a change.

Create a sample `node1 -> node2 -> node4` path:

```bash
bash scripts/node.sh request-edge node2 node1
bash scripts/node.sh request-edge node4 node2
bash scripts/agents.sh logs all --lines 100
# After the affected workers converge:
bash scripts/node.sh fetch-edge node2 node4
bash scripts/node.sh derive node1 node4
```

The distributed sequence is:

1. The resource calls `requestRelationship`; its authorizer resolves the grant.
2. The contract updates the graph and marks the resource and all current
   descendants as requiring a new key epoch.
3. Each affected worker stages its own fresh ECIES keypair and EK locally, then
   publishes its new public key using `publishNodeKey`.
4. The resource sends its EK encrypted to each currently authorized parent's
   public key using `submitKeyOffer`.
5. Each authorizer decrypts the offer locally with its own private key and
   publishes C2, the resource EK encrypted under the authorizer EK, through
   `publishSynchronizedEdge`.

C1 retains the resource's offer encrypted to its authorizer. It never exposes
the authorizer EK encrypted to a lower-authority node. This corrects the
parent-key disclosure in the historical phase-two demo.

The contract associates offers and labels with both endpoints' current key
generations. Stale generations, unauthorized publishers, inactive relationships,
and invalid levels are rejected. The graph reader uses only synchronized current
edges; it does not revive old labels while rekeying is incomplete.

Derivation reads that graph from the ledger, finds a path with BFS, and decrypts
C2 hop by hop using only the requesting node's own local key. The derived key is
saved under its ignored runtime directory, rather than printed. An optional
output filename is supported; existing files are never overwritten.

For an individual node, or a shell-controlled experiment:

```bash
bash scripts/node.sh listen node2
bash scripts/node.sh sync node2
bash scripts/node.sh listen node2 --once
bash scripts/node.sh listen node2 --observe
bash scripts/agents.sh start node2 --observe
```

`sync` performs one reconciliation pass. Multiple participants may need further
passes as offers and publications arrive. `listen` processes requests and
rekeying by default; `--observe` only reads logs. Run one active worker per node,
and serialize other transactions from that account while its worker sends
transactions. The agent manager checks process survival at startup; it does
not declare the authorization graph synchronized merely because a worker runs.

## Encryption, removal, and secrecy boundaries

After synchronization, use existing input files and fresh output paths:

```bash
bash scripts/node.sh encrypt node4 resource.txt resource.enc
bash scripts/node.sh decrypt node1 node4 resource.enc recovered.txt
bash scripts/node.sh delete-edge node2 node4
bash scripts/agents.sh logs all --lines 100
# Once node4's required epoch is published, encrypt subsequent data with its new key.
bash scripts/node.sh encrypt node4 later.txt later.enc
```

Either endpoint can request removal. Resolution removes the authorization edge,
marks its latest label deleted, and advances the required epoch for the resource
and every current descendant. Their independent workers generate new local
material and synchronize remaining authorized parents. The removed edge cannot
be used for current derivation; another valid DAG path may still grant access.

Encryption requires the resource's published epoch to equal its required epoch.
Authorized decryption additionally requires a fully synchronized current path.
A worker can publish a resource key before every parent finishes its labels, so
reader availability can lag while synchronization completes.

Fresh epoch keys separate subsequently encrypted data from previously shared
keys. Newly authorized participants receive current epoch keys, not historical
keys. This does not erase ledger history, historical ciphertext, cached keys, or
plaintext already obtained. Formerly authorized participants can still decrypt
old data for which they retained valid material. Local epoch history is retained
under `cryptoKeyDir/.epochs/<identity>/<epoch>/`; restarting a worker reuses a
staged epoch rather than generating another key for it.

The Python engine remains P-256 ECIES (ECDH/HKDF/AES-GCM), with random EKs or
HKDF-derived EKs for explicitly supplied legacy scalars. It is not the pasted
description's secp256k1 ElGamal or `EK = SHA256(SKI)`. C1 uses
`ephemeral public key || nonce || ciphertext/tag`; C2 and encrypted files use
`nonce || ciphertext/tag`. AES-GCM authentication completes before a plaintext
output is published. File outputs are exclusive and atomic; the local filesystem
must support hard links.
The CLI rechecks epochs and path labels before publishing protected outputs and
rejects results invalidated during processing. Ledger changes and local file
publication are separate operations, so use the reported epoch and serialize
hierarchy changes with application publication when the experiment requires a
strict cutover.

## Source, tests, and troubleshooting

The supported entrypoint is `off-chain/agent/index.js`, with command dispatch in
`runtime.js`, connection helpers in `context.js`, rekeying in `synchronization.js`,
and event recovery in `listeners/worker.js`. Configuration uses `config/nodes.js`
and cryptography uses `crypto_engine_wrapper.py`. The JavaScript bridge sends
JSON on stdin to Python without invoking a shell or placing keys in arguments.
Historical role-based scripts were removed from the published tree. Do not mix them with
the reconstructed protocol's registered nodes or labels.

The contract appends protocol storage and functions while preserving the old
function/event signatures and earlier storage fields. Legacy operations remain
available to unregistered participants. Registered nodes cannot use those
operations to bypass epoch or relationship coordination.

```bash
cd off-chain
npm test
python3 -B test/crypto_bridge_test.py
cd ..
python3 -B -m unittest discover -s scripts -p 'test_*manager.py' -v
bash -n scripts/network.sh scripts/node.sh scripts/agents.sh
```

Tests exercise legacy registry compatibility, registered-node authorization,
automatic subtree rekeying, generation checks, independent local key stores,
directed derivation, AES-GCM tampering, epoch-separated file access, restart-safe
staging, configuration, and process-management guards. Contract integration
in the local suites uses an ephemeral Hardhat chain as a test fixture.

A separate live run on 2026-10-31 deployed six native Besu 25.9.0 JVMs and six
edge workers in one Linux Docker runner using the historical experiment IDs
`N1` through `N6`. That experiment's configuration and evidence remain
unchanged by the default-folder reorganization. The [main workflow report](docs/live-validation/2026-10-31-339c6bd9/workflow.json)
records 22 passed checks and 44 successful protocol transactions on chain 1337,
with a common ledger progressing from block 101 to 238. It checks the compiled
contract bytecode, the six configured QBFT validators, ledger agreement,
automatic grant/removal rekeying, directed key derivation, forward/backward
secrecy scenarios, tampering rejection, and registration after key rotation.
See [live validation details](docs/LIVE_BESU_VALIDATION.md).

The [recovery report](docs/live-validation/2026-10-31-339c6bd9/restart.json)
records six passed checks for missed-grant worker recovery, continued consensus
during a validator outage, and catch-up by that validator and its surviving
worker. The [final check](docs/live-validation/2026-10-31-339c6bd9/final.json)
passed six further checks for ledger agreement, current access and retained
revocation. This same-host run does not establish multi-host recovery, load
limits, formal cryptographic security,
or exact compatibility with the lost implementation or manuscript protocol.

If startup fails, inspect the selected node's logs, verify Besu/JVM availability
inside Linux, and check configured ports. A chain ID or validator mismatch is an
error; do not delete databases to bypass it. For Python bridge failures, install
`cryptography`, select the interpreter with `PYTHON_BIN`, and check the selected
node's keystore and epoch. If a path is unavailable during an update, inspect
worker logs and finish affected nodes' synchronization before retrying.

Stop agents separately from validators:

```bash
bash scripts/agents.sh stop all
bash scripts/network.sh stop all
```
