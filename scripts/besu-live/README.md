This pinned Linux runner contains Besu 25.9.0, Java 21, Node.js, Python and a
Python virtual environment with the project's cryptography dependency. It copies
no source, data or credentials into the image. Run all six Besu processes and
their edge workers inside this runner's network and PID namespace; the existing
management scripts use loopback peers and Linux process identity checks.

The following commands are for PowerShell, opened in the `HAC` repository
directory, after Docker Desktop is running in Linux-container mode. They create
a unique run ID and four new named volumes. The source bind mount is read-only;
Linux runtime data, dependencies, artifacts and compiler cache use their own
writable volumes. Historical source files and `Blockchain/` databases therefore
remain unavailable for writes from this container. No ports are published.

```powershell
$hacRoot = (Resolve-Path .).Path
if (-not (Test-Path -LiteralPath (Join-Path $hacRoot 'scripts/besu-live/Dockerfile'))) {
    throw 'Open PowerShell in the HAC repository directory first.'
}
$image = 'hac-besu-live:25.9.0'
$runId = 'run-{0}-{1}' -f (Get-Date -Format 'yyyyMMdd'), ([guid]::NewGuid().ToString('N').Substring(0, 8))
$container = "hac-besu-$runId"
$volumes = @{
    runtime = "hac-$runId-runtime"
    modules = "hac-$runId-modules"
    artifacts = "hac-$runId-artifacts"
    cache = "hac-$runId-cache"
}

docker build -t $image -f scripts/besu-live/Dockerfile scripts/besu-live
if ($LASTEXITCODE -ne 0) { throw 'Image build failed.' }

foreach ($name in $volumes.Values) {
    docker volume inspect $name *> $null
    if ($LASTEXITCODE -eq 0) { throw "Volume $name already exists; choose a new run ID." }
    docker volume create $name
    if ($LASTEXITCODE -ne 0) { throw "Cannot create volume $name." }
}

# These newly created volumes are empty. Change only their root ownership.
docker run --rm --user 0 --entrypoint /bin/bash `
    --mount "type=volume,source=$($volumes.runtime),target=/runtime" `
    --mount "type=volume,source=$($volumes.modules),target=/modules" `
    --mount "type=volume,source=$($volumes.artifacts),target=/artifacts" `
    --mount "type=volume,source=$($volumes.cache),target=/cache" `
    $image -lc 'chown 1000:1000 /runtime /modules /artifacts /cache'
if ($LASTEXITCODE -ne 0) { throw 'Volume initialization failed.' }

docker run -d --name $container --init --memory 8g --cpus 4 `
    --mount "type=bind,source=$hacRoot,target=/workspace/HAC,readonly" `
    --mount "type=volume,source=$($volumes.runtime),target=/workspace/HAC/.runtime" `
    --mount "type=volume,source=$($volumes.modules),target=/workspace/HAC/off-chain/node_modules" `
    --mount "type=volume,source=$($volumes.artifacts),target=/workspace/HAC/off-chain/artifacts" `
    --mount "type=volume,source=$($volumes.cache),target=/workspace/HAC/off-chain/cache" `
    $image
if ($LASTEXITCODE -ne 0) { throw 'Runner startup failed.' }

docker exec --workdir /workspace/HAC/off-chain $container npm ci
if ($LASTEXITCODE -ne 0) { throw 'Linux dependency installation failed.' }
docker exec --workdir /workspace/HAC/off-chain $container npm run compile
if ($LASTEXITCODE -ne 0) { throw 'Contract compilation failed.' }
```

The Dockerfile uses HTTPS Ubuntu mirrors, IPv4 and bounded APT retries. Its
BuildKit cache mounts retain package indexes and downloads across image rebuilds;
keep BuildKit enabled when building this image. A first base-image download can
take time on a slow connection. Resuming an existing run below reuses its image
and volumes without rebuilding or reinstalling dependencies.

The final image user is `besu` (UID 1000). The one initialization container above
changes only the four empty volume roots; it does not recursively change
permissions or touch the source bind mount. The runner defaults to an idle Bash
process, allowing persistent Besu and edge-worker child processes to be managed
through separate `docker exec` calls.

Continue in the same PowerShell session to prepare the fresh six-validator chain,
deploy the updated contract, register participants and start their automatic
workers:

```powershell
$runDir = "/workspace/HAC/.runtime/besu-live/$runId"
$config = "$runDir/network.json"
docker exec --workdir /workspace/HAC $container node scripts/prepare_besu_live.js ".runtime/besu-live/$runId"
if ($LASTEXITCODE -ne 0) { throw 'Fresh network preparation failed; partial run retained.' }

# Forward this configuration explicitly in every subsequent container invocation.
$execOptions = @('--workdir', '/workspace/HAC', '--env', "HAC_NETWORK_CONFIG=$config", $container)
docker exec @execOptions bash scripts/network.sh validate
if ($LASTEXITCODE -ne 0) { throw 'Network configuration validation failed.' }
docker exec @execOptions bash scripts/network.sh start all --timeout 180
if ($LASTEXITCODE -ne 0) { throw 'Validator startup or consensus readiness failed.' }
docker exec @execOptions node off-chain/agent/index.js deploy node1
if ($LASTEXITCODE -ne 0) { throw 'Contract deployment failed.' }
foreach ($number in 1..6) {
    docker exec @execOptions node off-chain/agent/index.js register "node$number"
    if ($LASTEXITCODE -ne 0) { throw "Registration of node$number failed." }
}
docker exec @execOptions bash scripts/agents.sh start all
if ($LASTEXITCODE -ne 0) { throw 'Edge-worker process startup failed.' }
docker exec @execOptions bash scripts/network.sh status all
docker exec @execOptions bash scripts/agents.sh status all
```

`network.sh start all` requires fresh block progress on every configured
validator. `agents.sh start/status` confirms process survival, while worker logs
and the integration verifier establish synchronization outcomes. Deployment and
RPC checks execute inside the runner, where the loopback endpoints are reachable.

Run the comprehensive verifier on this fresh hierarchy, followed by restart
recovery and a fresh post-restart check. Every evidence directory below must be
new. These commands use actual configured Besu endpoints and the separately
running edge workers; the verifier does not perform the workers' synchronization
duties.

```powershell
$verifyOptions = @('--workdir', '/workspace/HAC/off-chain', $container)
docker exec @verifyOptions node scripts/verifyBesuLive.js $config "$runDir/evidence"
if ($LASTEXITCODE -ne 0) { throw 'Live workflow verification failed; inspect the retained evidence/report.json.' }
docker exec @verifyOptions node scripts/verifyBesuRestart.js $config "$runDir/restart-evidence"
if ($LASTEXITCODE -ne 0) { throw 'Restart verification failed; inspect the retained restart evidence.' }
docker exec @verifyOptions node scripts/verifyBesuLive.js $config "$runDir/final-evidence" --check-only
if ($LASTEXITCODE -ne 0) { throw 'Post-restart verification failed; inspect the retained final evidence.' }
docker exec @execOptions cat "$runDir/evidence/report.json"
docker exec @execOptions cat "$runDir/final-evidence/report.json"
```

The full verifier creates its sample hierarchy, exercises automatic add/delete
rekeying and file access, and records node/ledger evidence. The restart verifier
is responsible for process restart; `--check-only` subsequently checks the
retained state and access. Inspect the reports' recorded outcomes before claiming
success. All evidence remains in the run's runtime volume.

As an alternative to the comprehensive verifier, a small manual workflow can
request access and inspect the processing node's log on a separate fresh run:

```powershell
docker exec @execOptions node off-chain/agent/index.js request-edge node4 node2
docker exec @execOptions bash scripts/agents.sh logs node2 --lines 100
docker exec @execOptions bash scripts/agents.sh logs node4 --lines 100
```

Wait for affected nodes' epochs and edge labels to synchronize before deriving
keys or encrypting new files. The request command returns after recording the
request; it does not itself assert completion by all independent workers. Use a
separate fresh run for the comprehensive live verifier, which builds its own
sample hierarchy.

Stop the workers first, then validators, and finally the runner:

```powershell
docker exec @execOptions bash scripts/agents.sh stop all
if ($LASTEXITCODE -ne 0) { throw 'A worker did not stop; inspect its log before continuing.' }
docker exec @execOptions bash scripts/network.sh stop all
if ($LASTEXITCODE -ne 0) { throw 'A validator did not stop; inspect its log before continuing.' }
docker stop --time 30 $container
```

Stopping the container retains all four named volumes. Keep the recorded
`$runId`, `$container`, `$volumes` and `$config` values to inspect or resume that
experiment. No pruning, volume deletion, chain reset or historical-data overwrite
is part of this procedure.

To resume a preserved experiment after stopping the runner or restarting Docker
Desktop, use the recorded run ID and existing container. The example below names
the validation run; substitute your own recorded ID when resuming another run.
Its existing volume mounts, genesis, keys, deployment and contract state remain
in use. Start validators before edge workers:

```powershell
$runId = 'run-20261031-339c6bd9'
$container = "hac-besu-$runId"
$runDir = "/workspace/HAC/.runtime/besu-live/$runId"
$config = "$runDir/network.json"
$execOptions = @('--workdir', '/workspace/HAC', '--env', "HAC_NETWORK_CONFIG=$config", $container)
docker start $container
if ($LASTEXITCODE -ne 0) { throw 'Existing runner could not start; inspect Docker Desktop first.' }
docker exec @execOptions bash scripts/network.sh start all --timeout 180
if ($LASTEXITCODE -ne 0) { throw 'Validator recovery needs inspection; retain the run data and PID records.' }
docker exec @execOptions bash scripts/agents.sh start all
if ($LASTEXITCODE -ne 0) { throw 'Worker recovery needs inspection; retain the run data and PID records.' }
docker exec @execOptions bash scripts/network.sh status all
docker exec @execOptions bash scripts/agents.sh status all
```

Linux can reuse process IDs after a container restart. The managers deliberately
refuse to signal a recorded PID when its start time or command identity differs.
Inspect the saved PID metadata and current `/proc` identity before recovery. If
the record is demonstrably stale, preserve only that inspected PID metadata in a
separate quarantine directory before retrying the manager. Never kill a process
solely because its PID appears in an old record, or reset keys/databases to clear
this refusal. The observed worker-record quarantine and recovery are documented
in [LIVE_BESU_VALIDATION.md](../../docs/LIVE_BESU_VALIDATION.md).

On this Windows host, Docker Desktop also encountered a startup failure involving
stale AF_UNIX runtime socket reparse points. A missing Linux-engine pipe warrants
inspection of Desktop's startup logs. See the same validation report for the
specific evidence and inspected recovery; it is a host-runtime issue and the
existing experiment volumes should be retained. No general socket-directory
cleanup or Docker reset is part of these instructions.

The preparer invokes the official native Besu operator to generate fresh
validator identities and QBFT genesis metadata. It funds those public addresses
in the experiment's genesis. The fresh chain uses chain ID 1337, Berlin from
block zero, two-second blocks, epoch length 30000, and a deliberately increased
block gas limit of 30,000,000. Its default six generic node IDs are `node1`
through `node6`, with levels `0,1,1,2,2,3`, HTTP ports 18545–18550, WebSocket ports
19545–19550, and P2P ports 31303–31308. Every node owns its own
`nodes/node1/data` and `nodes/node1/crypto` directory pair (substitute the
corresponding node ID). Configuration paths are relative to the new run
directory. Existing experiments keep the IDs and directories already recorded
in their configuration, including earlier `N1`-style IDs; the CLI and managers
continue to accept arbitrary valid configured IDs.

Existing target directories and symbolic-link paths are refused. A failed
generation retains its partial run and operator log for inspection. There is no
automatic cleanup, reset or reuse of historical keys/databases. The original
`Blockchain/` directories are not used. Keep the named runtime volume when
removing the runner container to retain experiment keys, ledgers and logs.

Offline preparer tests mock only the generator output and never run Besu:

```bash
node --test scripts/prepare_besu_live.test.js
```
