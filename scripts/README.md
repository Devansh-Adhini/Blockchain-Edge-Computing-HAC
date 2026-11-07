Run the existing validators on Linux with Java and Besu installed. The recovered
databases identify Besu 25.9.0; use that version to reproduce the original
environment. The manager does not install software or migrate databases.

Use `system.sh up --deploy`, `add-node.sh NODE --level LEVEL`, and
`delete-node.sh NODE` with `--config CONFIG` for the integrated lifecycle.
Deletion is a voluntary exit signed by that node. See the
[node lifecycle guide](../docs/NODE_LIFECYCLE.md) for admission voting,
predecessor/successor preservation, resumable failures and API commands.

The example network uses physical `Blockchain/node1/` through
`Blockchain/node6/` directories and matching IDs `node1` through `node6`.
Every node has its own `data/` directory for Besu storage/signing identity
and its own `crypto/` directory for its ECC/EK file, epochs, and deployment
binding. Agents receive their own `cryptoKeyDir`; the default configuration
does not share `off-chain/keys`. Copy `network.example.json` to `network.json`
to customize it, or set
`HAC_NETWORK_CONFIG` to a configuration path. Relative paths inside the JSON
resolve from the configuration file's directory, consistently with the off-chain
CLI. The manager requires the resolved genesis, data, identity and crypto-key
paths to stay inside the repository. A relative configuration filename itself
resolves from the current working directory. Configuration contains public
metadata and file paths only.

```bash
export BESU_BIN=/path/to/besu/bin/besu
bash scripts/network.sh validate
bash scripts/network.sh start all --timeout 120
bash scripts/network.sh status all
bash scripts/network.sh logs node2 --lines 100
bash scripts/network.sh restart node2
bash scripts/network.sh stop all
```

Use `start node2` to launch an individual configured validator. Each validator uses
its own existing data directory, identity, HTTP/WS endpoints and P2P port. Peer
bootnode URLs are formed from the other nodes' public key files. HTTP and WS RPC
bind to loopback with ETH, NET, WEB3 and QBFT APIs. This configuration describes a
local experiment: remote hosts need their own explicitly reviewed networking
configuration.

`start all` checks chain IDs, validator membership and fresh block progress on
every node. Starting one node checks its RPC readiness and validator membership;
block production still requires the network's QBFT quorum. `status` reports
chain ID, peer count, block height and current validators, returning a failure
exit code when any selected endpoint is unavailable or inconsistent.

Management state and append-only logs live in `.runtime/hac/`. A nonblocking lock
prevents simultaneous lifecycle commands. Stopping signals only a recorded
process whose Linux start time and data/key command arguments still match. It
requests graceful termination and retains the PID record if shutdown times out.
A failed start rolls back only the processes started by that invocation. Existing
unmanaged Besu processes must be stopped through their original launcher. There
is no reset/delete command; genesis, keys and blockchain data are preserved.

The earlier live validation used a separate isolated configuration with
`N1` through `N6` IDs. Its [published evidence](../docs/LIVE_BESU_VALIDATION.md)
retains those names and paths. Use the IDs belonging to the configuration
selected for that experiment; they are not aliases in the default
`node1` through `node6` configuration.

The off-chain CLI can be called through the Bash entrypoint:

```bash
bash scripts/node.sh register node1
bash scripts/node.sh listen node1
```

After deploying the contract and registering each node, launch independent
automatic workers with the process manager:

```bash
bash scripts/agents.sh start all
bash scripts/agents.sh status all
bash scripts/agents.sh logs node2 --lines 100
bash scripts/agents.sh restart node2
bash scripts/agents.sh stop all
```

`agents.sh start node2 --observe` starts an observer without signing or rekeying.
Changing an existing worker between observer and automatic mode requires an
explicit `restart`. Each process receives one node ID and the absolute network
configuration filename; the worker uses only that node's local cryptographic
material. Worker PID records and logs are under
`.runtime/hac/agents-processes/`. Process startup confirms survival after launch;
it does not assert ledger connectivity or completed synchronization. Inspect the
logs and on-chain state for those outcomes. As with the Besu manager, worker
control requires Linux and refuses mismatched PID identities or a conflicting
configuration using the same node IDs. Stop workers before stopping validators.

`PYTHON_BIN` and `NODE_BIN` may specify interpreter executable paths, including
paths containing spaces. They are not shell command strings. Python 3.9 or newer
is required by the helper. Use Linux Python when launching Besu under WSL.

Offline manager checks (never start Besu):

```bash
python3 -B -m unittest discover -s scripts -p 'test_network_manager.py' -v
python3 -B -m unittest discover -s scripts -p 'test_edge_manager.py' -v
bash -n scripts/network.sh scripts/node.sh scripts/agents.sh
```
