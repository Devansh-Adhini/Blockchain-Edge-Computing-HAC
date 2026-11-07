#!/usr/bin/env bash
set -euo pipefail
REPO_ROOT="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")/.." && pwd)"
cd -- "$REPO_ROOT"
exec "${NODE_BIN:-node}" "$REPO_ROOT/off-chain/agent/index.js" "$@"
