# Reconstruction notes and validation boundaries

The recovered demonstration was captured at baseline commit
`c7d95e46db9737bf56a71ab1df79a6d52e65921b`. The generalized source was lost.
The main README describes the reconstructed supported commands. The automatic
protocol now implemented is a concrete reconstruction of the supplied behavior,
not evidence that its exact historical source or complete manuscript protocol
has been recovered.

## Recovered evidence

The original Solidity contract was an address-based registry, independent of
academic role names. It stored sender public keys and versioned encrypted
labels; its public operations were registration, publication, soft deletion,
rotation announcements, and getters. Its events were `KeyRegistered`,
`EdgePublished`, `EdgeDeleted`, and `KeyRotated`.

The baseline artifact ABI and embedded build-info source matched that registry.
The saved compiler was Solidity 0.8.19. The recovered npm lockfile resolved
Hardhat 2.22.10 and ethers 5.7.2. Historical version numbers in supplied prose do
not justify replacing these dependencies.

Python implemented public-key encryption, AES-GCM, key generation, and several
experimental derivation flows. JavaScript supplied contract interaction.
Besu genesis files and six validator data directories were separate from the
Hardhat development environment. Existing database metadata identifies Besu
25.9.0. A fresh six-validator deployment of that release has now been exercised
on Linux with OpenJDK 21 inside one Docker runner. Migration or reuse of the
recovered blockchain databases was not part of that validation.

## Current default node storage

The supported default IDs are `node1` through `node6`. Each has a physical
`Blockchain/nodeX/` directory with its own `data/` and `crypto/` subdirectories.
`data/` retains that validator's existing database and signing identity;
`crypto/` contains only its address-named ECC/EK file and its own epoch/binding
metadata. Configuration supplies each agent's individual `cryptoKeyDir`.
The generalized runtime does not use a shared `off-chain/keys` keystore.

This directory reorganization preserves the recovered identities and database
contents. It does not establish that recovered databases were used in the
separate live validation. The published live reports retain their original
`N1` through `N6` IDs and isolated runtime configuration; their recorded paths,
checks, and results have not been rewritten to match the current default layout.

## Cryptographic and directional discrepancies

The engine uses `SECP256R1` (P-256), ephemeral ECDH, HKDF-SHA256, and AES-GCM.
It does not use secp256k1 ElGamal. New default EKs are random; the legacy
explicit-scalar path derives EK with HKDF and the entity ID, rather than
`SHA256(SKI)`. These algorithms remain compatible with existing keys.

Historical phase one encrypted the resource/child EK to the authorizer/parent
public key. Historical phase two correctly wrapped the child EK under the
parent EK, but also encrypted the parent EK to the child's public key.
`edge_ops.py` and several demos retain this reverse-disclosure behavior.
Renaming roles alone cannot repair it.

The reconstructed direction is explicit: authorizer -> resource. C1 retains the
resource's EK encrypted to the authorizer public key. C2 wraps that EK under the
authorizer EK. Only the resource's public metadata is read by another agent;
private operations use that agent's own keystore. Existing ECIES and AES-GCM
wire encodings are retained. Old demos and low-level compatibility helpers are
historical references, not supported routes for new registered-node labels.

## Original registry limitations

These were limitations of the baseline registry, not the new registered-node
protocol:

- It had no levels, graph adjacency, node enumeration, relationship requests,
  approval state, or descendant traversal.
- It did not prevent self-edges, cycles, or invalid hierarchy directions.
- Publishers supplied versions without monotonicity enforcement.
- Public-key replacement could use `registerPublicKey` without a rotation event.
- Soft deletion retained ciphertext and all historical versions.
- Key registration/rotation announcements did not generate fresh EKs,
  re-encrypt descendant labels, or revoke cached keys.

The legacy method signatures and event signatures remain. Their earlier storage
fields are retained in place, with protocol storage appended. Registered nodes
cannot use legacy registration, publication, deletion, or rotation to bypass
the new protocol. Legacy publication/deletion involving a registered endpoint is
also rejected. This is an expanded ABI and a new deployment; preserving earlier
storage fields does not provide an upgrade mechanism for an existing deployment.

## Reconstructed automatic protocol

The new namespace registers at most 128 independent participant addresses.
Each registers an immutable level. Every relationship must proceed from a
strictly smaller level to a larger level, which makes cycles impossible.

For a grant, the resource creates an authenticated relationship request and its
authorizer resolves it. Either endpoint may request and resolve removal.
Resolution changes the graph and advances the required key epoch of the
resource and all nodes reachable below it. Removal also marks the latest label
deleted. Shared descendants are visited once during the bounded traversal.

Each agent reconciles ledger state independently:

1. Resolve requests for which its node is an authorized endpoint. The current
   worker policy accepts valid grant requests addressed to that authorizer.
2. For a required unpublished epoch, exclusively stage a fresh own keypair and
   random EK, then publish its new public key.
3. As a resource, offer its current EK encrypted to each currently authorized
   parent's current public key.
4. As an authorizer, decrypt current offers locally and publish synchronized C2
   labels encrypted under its own current EK.

`requiredKeyEpoch`, `publishedKeyEpoch`, and endpoint `keyGeneration` values
distinguish key readiness and stale messages. The contract rejects stale offers
and labels, invalid endpoints, inactive edges, and attempts to skip its version
coordination. `isSynchronizedEdge` gates current graph construction; BFS and
decryption use only current synchronized edges.

This coordination is recorded through `RelationshipChangeRequested`,
`RelationshipChanged`, `RekeyRequired`, `NodeKeyPublished`, and `KeyOffered`
in addition to the retained registration/edge events. Workers poll current
state and record log checkpoints; missed or replayed logs do not require
generating another key for an already staged epoch. No agent holds every
participant's private material or directs their complete rekeying operation.

Epoch zero uses that node's selected `Blockchain/nodeX/crypto/` keystore.
Positive epochs use immutable
files below `cryptoKeyDir/.epochs/<canonical-identity>/<epoch>/`. Preparation
returns public material only; private/EK data stays local. Atomic exclusive
publication prevents concurrent preparation from replacing a completed staged
identity. Losing a published epoch's private file is not recoverable from the
public ledger; the worker reports an error rather than inventing matching keys.

## Secrecy and operational boundaries

Fresh random keys throughout the affected subtree prevent old authorization
material from deriving new epoch data. A newly admitted authorizer receives
current keys without receiving old epoch material. This guarantee requires the
affected nodes to complete the prescribed rekeying and applications to encrypt
subsequent data with the current key.

Ledger history and cached keys cannot be erased. Revocation does not make old
ciphertext unreadable to a participant that already retained a valid old key or
plaintext. Local historical keys are retained intentionally. Secret deletion or
retrospective denial is not claimed.

The encrypt command requires the resource's required epoch to be published.
Current decryption requires every edge along the selected path to be synchronized.
Publication may precede completion of parent labels, temporarily delaying
authorized readers. Encryption/authentication runs locally; the contract checks
coordination, metadata lengths, and generations rather than executing ECIES or
proving that a participant supplied correct ciphertext. Malicious participants
can withhold or corrupt their own contributions and affect availability.

Application node registration is separate from Besu validator admission and
permissioning. The launcher configures a loopback-only local experiment, not a
multi-host production deployment. The recovered repository contains literal
experimental wallet keys and local key files; their values must never appear in
logs or documentation.

## Historical orchestration

The original role map and event listener assumed six academic roles and opened
their wallets together. The listener logged events without implementing rekeying.
Other old entrypoints contained mismatched helper APIs and import paths, and
several simulations used recipients' private keys while claiming hierarchical
derivation. Those programs were removed from the published tree during repository cleanup.

The supported path is the generic JavaScript CLI, its single-node runtime and
configuration loader, and the JSON-over-stdin Python bridge. Network commands
manage existing Besu directories without resetting them. The separate agent
manager starts one automatic worker per selected node and checks process
identity before stopping it; startup survival is not ledger readiness.

## Validation evidence and remaining work

The contract suites cover baseline registry behavior alongside registered-node
relationships, key epochs, current generations, subtree invalidation, and
restrictions on legacy bypasses. Integration tests use actual JavaScript
reconciliation, Python cryptography, and separate temporary keystores to exercise
grant, removal, convergence, directed derivation, and epoch-separated file access.

Local Python tests cover authenticated encryption, wrong-key/tampering rejection,
independent-node derivation, persistent epoch staging, concurrent preparation,
exclusive outputs, and old/new key separation. Manager tests cover configuration,
PID/process checks, and lifecycle safeguards without launching Besu. Shell syntax
checks do not establish a real Linux process lifecycle.

The local contract integration suites execute on Hardhat's temporary chain.
Hardhat is a test fixture; the separate live validation uses native Besu. The removed
`scripts/testHAC.js` uses dummy bytes, `demoHACEncryptDecrypt.js` uses reversible
hex as a simulation, and `test_student_to_director.py` uses other participants'
private keys. Their success would not establish distributed security.

The [main live workflow report](live-validation/2026-10-31-339c6bd9/workflow.json)
records a successful run on 2026-10-31: six native Besu 25.9.0 JVM validators and
six independent edge workers inside one Linux Docker runner under the
experiment IDs `N1` through `N6`, with 22 passed
recorded checks and 44 successful mined protocol transactions. The six RPC
endpoints reported the configured QBFT validator set and agreed on common
ledger hashes; deployed runtime bytecode matched the current compiled artifact.
The common ledger advanced from block 101 to 238 on chain 1337.

The run exercised resource-originated grants and removal, automatic subtree
rekeying by the existing workers, multi-hop BFS derivation, retained access
through another parent, rejection of reverse/disconnected derivation,
forward/backward secrecy scenarios, tampered-ciphertext rejection, and
registration preserving the current epoch identity. See
[live validation details](LIVE_BESU_VALIDATION.md) for the environment and evidence.

The separate [recovery report](live-validation/2026-10-31-339c6bd9/restart.json)
passed six checks: an offline worker caught up with a missed grant, five
validators continued producing blocks during the sixth validator's outage,
and the restarted validator and its surviving worker resumed processing.
The [final report](live-validation/2026-10-31-339c6bd9/final.json) passed six
further checks, including ledger agreement, current descendant access and
retained revocation. The same-host experiment does not validate multi-host
recovery, load limits, formal cryptographic security,
other Besu releases or recovered-database migration, or exact agreement with the
lost implementation or manuscript protocol.
