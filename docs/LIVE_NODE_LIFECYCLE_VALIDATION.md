# Native node lifecycle validation — 7 November 2026

The new lifecycle and query features passed a fresh native Besu experiment.
The [machine-readable report](live-validation/2026-11-07-node-lifecycle/report.json)
contains six successful integration checks; the
[final ledger check](live-validation/2026-11-07-node-lifecycle/final-state.json)
confirms agreement among all six surviving endpoints.

## Environment

- Besu 25.9.0 and Java 21 in the existing Linux runner
  `hac-besu-run-20261031-339c6bd9`.
- Fresh run `.runtime/besu-live/run-20261107-node-lifecycle`, independent of the
  previous experiment and the recovered `Blockchain/` databases.
- Initially six independent QBFT JVMs and six automatic workers; admission
  expanded the validator set to seven and retirement returned it to six.
- New contract `0x7310F61d8c62C0b733eFa7bc99a66Edab4Ba95e6`. The integration
  verifier checked that deployed runtime bytes matched the current artifact.
- Single host, separate per-node identities/databases, runner-loopback RPC,
  no published host ports. This is not multi-host or production validation.

## Verified operations

1. `system.sh up --deploy` started the validators, deployed the contract,
   registered participants and started workers. A subsequent invocation reused
   that deployment and its key bindings.
2. `add-node.sh node7 --level 1` created an independent local identity, started a
   peer, obtained actual QBFT admission, registered HAC and started its worker.
   All seven endpoints reported node7 as a validator and HAC participant. The
   [admission journal](live-validation/2026-11-07-node-lifecycle/admission.json)
   records the completed phases.
3. Requests created `node1 -> node7 -> node4 -> node6`. Independent workers
   published current epochs, offers and labels; the verifier did not reconcile
   them directly. The verifier cached node7's current descendant key in memory.
4. `delete-node.sh node7` submitted node7's voluntary retirement, confirmed QBFT
   exclusion and stopped its processes. The
   [retirement journal](live-validation/2026-11-07-node-lifecycle/retirement.json)
   records completion. Removal transaction:
   `0x0d16fcb9634122fe28212d88a166d6cdea57b98e5679b13f7cd90edaf9e876d3`,
   block 12797, gas used 291328.
5. The contract added `node1 -> node4`, deleted node7's incident relationships,
   retained their tombstones and required descendant rekeying. Current-file
   decryption succeeded through `node1 -> node4 -> node6`. Node7's cached prior
   key failed authenticated decryption. Node6's current epoch was 4.
6. The GET API returned chain, nodes, edges, node7's retirement, deleted edge
   history and schemas. POST returned 405. Public query records excluded private
   files and key material.

The workflow covered blocks 12746–12819. The final independent check found all
six surviving endpoints at common block 12841 with hash
`0xd285a73abe18d5df46a21cdf3ef61dcd6c24c8973c7033f745f5629cb356382a`.

## Recovery observations and limits

The first startup attempt timed out waiting for the first registration while
consensus continued producing empty blocks. Its rollback stopped only the
processes it had started and retained the deployment/data. After restarting the
validators, resubmitting the same registration mined successfully. Subsequent
startup reused the same deployment without resetting keys or genesis.

During admission, one existing worker (node6) exited after an RPC call returned
an empty revert without a reason. It was explicitly restarted through the worker
manager before the hierarchy test converged. The exact RPC failure cause was not
established. The successful workflow therefore includes these operator recovery
steps; it is not evidence of uninterrupted recovery from every RPC failure.

The final six validators and workers were left running. The original experiment
and recovered databases were retained. No private keys or derived cached keys
are included in these reports.

Other checks executed during development included the full contract/runtime
suite, focused retirement/query regressions after runtime changes, 41 Node.js
configuration/runtime/API/preparer checks, 17 Python crypto tests and all 34
process-manager tests inside Linux. Bash/JavaScript syntax and diff checks
passed. The 64-new-bypass bound was tested at 6,767,663 gas; getter-inclusive
deployment used 4,175,889 gas in the contract suite. These measurements do not
establish performance for arbitrary dense graphs.

For another fresh seven-node experiment, run admission first, then:

```bash
node off-chain/scripts/verifyNodeLifecycle.js "$CONFIG" /absolute/path/to/new-evidence
```

This integration scenario expects node1/7/4/6 at strictly increasing relevant
levels and no existing relationships for those three pairs. It creates those
edges and retires node7; it is not a read-only inspection command. See the
[lifecycle guide](NODE_LIFECYCLE.md) for normal operations and protocol limits.
