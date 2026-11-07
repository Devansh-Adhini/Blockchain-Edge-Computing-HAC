# Live Besu validation — 31 October 2026

The reconstructed generalized contract was deployed on a fresh six-validator
Besu QBFT network. Registration, relationship additions/removal, automatic
subtree rekeying, multihop derivation and authenticated file access passed on
the native ledger. The public [workflow report](live-validation/2026-10-31-339c6bd9/workflow.json)
records 22 passed checks and 44 successful mined protocol transactions.

## Environment and deployment

| Item | Observed value |
| --- | --- |
| Run | `run-20261031-339c6bd9` |
| Runner container | `hac-besu-run-20261031-339c6bd9` |
| Native clients | Besu 25.9.0, OpenJDK 21.0.8 |
| Agent runtime | Node.js 18.19.1, Python 3.12.3, cryptography 50.0.2 |
| Consensus | Six independent Besu JVM processes, QBFT, chain ID 1337 |
| Workers | Six separate automatic Node/Python workers, one identity each |
| Genesis | Berlin at block zero, two-second blocks, gas limit 30,000,000 |
| Contract | `0x0908cda7616270686CF974eE0640B418ed174041` |
| Deployment block | 36 |
| Deployment transaction | `0x8cb531b17761ea291d3e93ffcc83ca670503011e4081148b12ba72365c87dc48` |
| Deployed code | 16,335 bytes; matches the freshly compiled artifact |

The six processes have separate validator keys, databases, P2P ports and RPC
endpoints. They run on one Linux Docker runner on the Windows host. All RPC
endpoints bind to loopback inside that runner; no host ports are published.
This validates real Besu consensus and transaction execution on a single host.
Multi-host deployment, production capacity and Byzantine fault injection remain
unverified.

The source, historical `Blockchain/` directories and original key files are
mounted read-only. Fresh databases, runtime key epochs, dependencies, artifacts
and compiler cache are held in four new named Docker volumes. No original chain
was reset or migrated. Public [environment](live-validation/2026-10-31-339c6bd9/environment.json),
[deployment](live-validation/2026-10-31-339c6bd9/deployment.json),
[network summary](live-validation/2026-10-31-339c6bd9/network.json) and
[genesis](live-validation/2026-10-31-339c6bd9/genesis.json) files accompany this
report. Private keys and derived encryption keys are excluded.

## Verified workflow

`verifyBesuLive.js` used each node's configured native Besu endpoint. Separately
running workers resolved requests, published new key epochs and synchronized
encrypted edge labels; the verifier did not perform their synchronization work.

1. Six participants registered independent public keys. All clients reported
   Besu, the expected six validators and identical block hashes at common
   heights. Initial and final common heights were 101 and 238, with five peers
   per node.
2. Requests created `N1 -> N2`, `N1 -> N3`, `N2 -> N4` and `N4 -> N6`.
   Workers automatically rekeyed the affected nodes and synchronized labels.
   N1 derived N6's key through multiple hops; reverse and disconnected access
   failed.
3. Adding `N3 -> N4` rekeyed N4 and N6. N3 gained current descendant access and
   could not decrypt the file protected before its grant.
4. Removing `N2 -> N4` rekeyed N4 and N6 again. N2's cached prior key could not
   decrypt new data, and N2 could not derive the current descendant key. N3 and
   N1 retained access through the surviving branch.
5. Tampered ciphertext failed authentication without publishing a plaintext
   output. Repeating registration preserved the current published identity.

The recorded events include six registrations, six resolved relationship
changes, eight key publications, nine offers, nine synchronized edge
publications and one edge deletion. At the end of this workflow, N4 and N6 both
had required/published epoch 6 and key generation 4.

## Recovery validation

The first recovery attempt proved that N5 could miss a grant while offline,
refuse encryption with an unpublished epoch, and automatically converge on
restart. It also showed continued block production with N4's validator stopped
and its original worker still alive. Restart exposed a launcher port-probe bug:
TCP `TIME_WAIT` was mistaken for an active listener. The probe now uses
`SO_REUSEADDR`, with Linux regression tests covering both `TIME_WAIT` and a real
active listener.

The [complete recovery rerun](live-validation/2026-10-31-339c6bd9/restart.json)
passed all six recorded checks:

- N5's worker stopped at epoch 8 while its validator stayed available. N3's
  worker resolved the grant, raising N5's required epoch to 9 while its published
  epoch remained 8. Encryption was refused without creating an output file.
- Restarting N5's worker automatically published epoch 9, generation 4, and
  synchronized the new `N3 -> N5` label.
- Stopping N4's validator left the other five producing blocks, advancing from
  block 490 to 493 during the measured outage. N4's worker remained the same
  process and retried its unavailable RPC connection.
- N4 restarted with the corrected port probe. All six validators agreed at block
  496, and the same N4 worker advanced its event checkpoint from 490 to 497.

The [final verification](live-validation/2026-10-31-339c6bd9/final.json) then
passed six further checks, including compiled bytecode and ledger agreement,
worker readiness, successful current-file decryption through `N3 -> N4 -> N6`,
and continued absence of an `N2 -> N6` authorization path. All six nodes agreed
at block 503, with five peers each. The
[first failed attempt](live-validation/2026-10-31-339c6bd9/restart-first-attempt.json)
is retained separately; its failure was not counted as a pass. N3's initial N5
grant was removed through the normal protocol, and N5's removal rekey completed
before the fresh rerun. No history or epoch material was erased.

The retained final graph is `N1 -> N2`, `N1 -> N3`, `N3 -> N4`, `N4 -> N6`
and `N3 -> N5`. Current required/published epochs are N1=0, N2=1, N3=2,
N4=6, N5=9 and N6=6.

## Operational fixes and retained state

Live setup required a Linux runtime because the lifecycle managers use `/proc`
and `flock`. The Dockerfile installs dependencies through HTTPS Ubuntu package
sources and retains BuildKit package caches. Worker retry handling recognizes
nested RPC transport errors and a key epoch invalidated by a concurrent subtree
change, while leaving local key/configuration errors actionable.

Docker Desktop initially failed on stale Windows Unix socket files, and the same
startup failure recurred when resuming this experiment. After confirming the
engine/WSL was stopped, the affected socket directories were renamed and kept;
empty replacement directories allowed Desktop to start. Images, volumes and
Docker settings were retained. These machine-specific backups are listed in
`.runtime/besu-live-host/run-20261031-339c6bd9.json`.

After the runner was reopened, old worker PID numbers had been reused by
unrelated JVM tasks. The manager refused to signal those processes. Only the
six inspected stale worker PID records were moved into
`.runtime/hac/agents-processes/stale-before-container-restart-20261031` inside
the runtime volume. Keys, bindings, event checkpoints and ledgers were preserved.
All validators resumed the deployed chain and advanced beyond saved block 361.
The existing container's inspection reported `OOMKilled=false`; the cause of
the earlier Docker stop was not established.

Focused checks executed during environment validation included 35 Node.js
configuration/runtime/preparation tests, 17 Python cryptography tests, and
18 Linux process-manager tests (12 network, six worker), all passing. The
network suite includes the actual Linux `TIME_WAIT` regression. Bash and Node.js
syntax checks also passed. Contract compilation succeeded inside
the Linux runner. The native workflow, restart and final-check reports above
provide the live integration evidence separately from these local suites.

## Inspect or stop this experiment

The six validators and six automatic workers were left running after successful
verification. The runner used approximately 2.94 GiB of its 8 GiB memory limit at
the final process-status check; this observation is not a capacity benchmark.
Open PowerShell in the `HAC` repository. The existing-run values are:

```powershell
$container = 'hac-besu-run-20261031-339c6bd9'
$config = '/workspace/HAC/.runtime/besu-live/run-20261031-339c6bd9/network.json'
$execOptions = @('--workdir', '/workspace/HAC', '--env', "HAC_NETWORK_CONFIG=$config", $container)

docker exec @execOptions bash scripts/network.sh status all
docker exec @execOptions bash scripts/agents.sh status all
docker exec @execOptions bash scripts/agents.sh logs N4 --lines 100
```

To stop services while retaining the deployment and all data:

```powershell
docker exec @execOptions bash scripts/agents.sh stop all
if ($LASTEXITCODE -ne 0) { throw 'Inspect worker logs before continuing.' }
docker exec @execOptions bash scripts/network.sh stop all
if ($LASTEXITCODE -ne 0) { throw 'Inspect validator logs before continuing.' }
docker stop --time 30 $container
```

For reproducible setup of a separate fresh network, use the
[runner instructions](../scripts/besu-live/README.md). The full workflow and
restart harnesses create relationships and require fresh evidence directories;
inspect their preconditions before rerunning them against this retained graph.
The validation establishes the reconstructed behavior, not exact recovery of
the lost source or a formal security proof.
