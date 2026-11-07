# Generic blockchain nodes

The framework uses `node1`, `node2`, and other configurable node IDs. Each node
keeps its own local material under its directory:

```text
Blockchain/
  genesis.json
  node1/
    data/
      key                 Besu signing / validator private key
      key.pub             Public validator key
      database/           This node's ledger database
    crypto/               This node's encryption identity and immutable key epochs
    private/              Local private files and derived-key outputs
  node2/
    data/
    crypto/
    private/
  ...
```

`network.example.json` configures each node's ID, public address, level, ports,
data directory and key locations. IDs have no built-in job or academic role.
The supported CLI and workers use these configured locations. For example:

```bash
bash scripts/network.sh start node1
bash scripts/node.sh register node1
bash scripts/agents.sh start node1
```

The six recovered node directories were renamed without changing their
identities, keys or database contents. Each node's existing encryption-key JSON
was moved from the shared `off-chain/keys` directory into its own `crypto`
directory. File hashes were checked before and after the move. Historical `networkFiles/` generator output and all database/key directories
are local-only and excluded from the published tree. Fresh networks generate
their own identities; running nodes use their own configured key files.

The renamed layout passed configuration validation on Windows and Linux; all
six signing identities and encryption identities were checked. The recovered
databases were not started as part of this file relocation. The separate native
Besu experiment continued to pass its current-access and ledger-agreement check.

Private signing keys, `crypto/` and `private/` are ignored by Git. The ledger
stores public keys, relationship events and encrypted key labels; keep plaintext
files and secret keys in local storage. A directory boundary organizes storage;
separate OS accounts or hosts are needed to isolate nodes from other processes
with the same filesystem permissions. Recovered demo keys already existed in
prototype history; fresh networks generate new independent keys with
`scripts/prepare_besu_live.js`.

See the repository README for deployment and rekeying commands, and
[`scripts/besu-live/README.md`](../scripts/besu-live/README.md) for a fresh native
Besu network. The previously verified Docker experiment retains its original
`N1`–`N6` configuration, paths, deployed contract and evidence.

A fresh clone contains node directory placeholders only. Follow the native Besu
setup to generate keys and databases before starting validators. The example
configuration describes the recovered local fixture and cannot start that
fixture without its local-only data.
