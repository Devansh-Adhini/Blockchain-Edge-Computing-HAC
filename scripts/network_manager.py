#!/usr/bin/env python3
"""Manage existing local Besu validators without changing keys, genesis or databases.

Lifecycle commands require Linux (/proc and flock). validate/status/logs are also
usable on other platforms. BESU_BIN names the installed Besu executable; it is
passed directly to Popen, never interpreted as a shell command.
"""

import argparse
import contextlib
import json
import os
from pathlib import Path
import re
import shutil
import signal
import socket
import subprocess
import sys
import time
from urllib.parse import urlsplit
from urllib.request import Request, build_opener, ProxyHandler

ROOT = Path(__file__).resolve().parent.parent
RUNTIME = ROOT / ".runtime" / "hac"


class NetworkError(Exception):
    pass


def repo_path(value, label, base=None):
    if not isinstance(value, str) or not value:
        raise NetworkError(f"{label} must be a nonempty path")
    result = ((base or ROOT) / value).resolve()
    if not result.is_relative_to(ROOT):
        raise NetworkError(f"{label} must stay inside the repository")
    return result


def endpoint(value, scheme):
    if not isinstance(value, str):
        raise NetworkError(f"Expected a local {scheme} URL")
    parsed = urlsplit(value)
    try:
        port = parsed.port
    except ValueError as exc:
        raise NetworkError("Invalid RPC port") from exc
    if (parsed.scheme != scheme or parsed.hostname not in ("127.0.0.1", "localhost")
            or not port or parsed.username or parsed.password or parsed.query
            or parsed.fragment or parsed.path not in ("", "/")):
        raise NetworkError(f"Expected an explicit local {scheme}://127.0.0.1:PORT URL")
    return port


def config_path(path=None):
    default = ROOT / "network.json"
    path = Path(path or os.environ.get("HAC_NETWORK_CONFIG") or
                (default if default.exists() else ROOT / "network.example.json"))
    return path.resolve()


def load_config(path=None):
    path = config_path(path)
    try:
        config = json.loads(path.read_text(encoding="utf-8"))
        chain_id = config["chainId"]
        if type(chain_id) is not int or chain_id <= 0:
            raise NetworkError("chainId must be a positive integer")
        genesis = repo_path(config["genesis"], "genesis", path.parent)
        config["genesis"] = str(genesis)
        genesis_data = json.loads(genesis.read_text(encoding="utf-8"))
        if genesis_data["config"]["chainId"] != chain_id or "qbft" not in genesis_data["config"]:
            raise NetworkError("Genesis must use QBFT and the configured chainId")
        if not isinstance(config["nodes"], list) or not config["nodes"]:
            raise NetworkError("nodes must be a nonempty array")
        seen_ids, seen_addresses, seen_ports, seen_dirs, seen_keys = set(), set(), set(), set(), set()
        seen_crypto_dirs = set()
        for node in config["nodes"]:
            node_id, address = node["id"], node["address"]
            if not isinstance(node_id, str) or not re.fullmatch(r"[A-Za-z][A-Za-z0-9_-]{0,63}", node_id):
                raise NetworkError("Invalid node id")
            if node_id == "all" or node_id in seen_ids:
                raise NetworkError("Node ids must be unique and cannot be 'all'")
            if not isinstance(address, str) or not re.fullmatch(r"0x[0-9a-fA-F]{40}", address):
                raise NetworkError(f"Invalid address for {node_id}")
            if address.lower() in seen_addresses:
                raise NetworkError("Node addresses must be unique")
            if type(node["level"]) is not int or node["level"] < 0:
                raise NetworkError(f"Invalid level for {node_id}")
            for flag in ("joining", "retired"):
                if flag in node and type(node[flag]) is not bool:
                    raise NetworkError(f"{flag} must be boolean for {node_id}")
            p2p = node["p2pPort"]
            if type(p2p) is not int or not 1 <= p2p <= 65535:
                raise NetworkError(f"Invalid p2pPort for {node_id}")
            ports = [p2p, endpoint(node["rpcUrl"], "http")]
            if node.get("wsUrl"):
                ports.append(endpoint(node["wsUrl"], "ws"))
            if len(set(ports)) != len(ports) or seen_ports.intersection(ports):
                raise NetworkError("P2P, HTTP and WS ports must be unique across local nodes")
            for field in ("dataDir", "keyFile", "cryptoKeyDir"):
                node[field] = str(repo_path(node[field], field, path.parent))
            data_dir = Path(node["dataDir"])
            key_file = Path(node["keyFile"])
            crypto_dir = Path(node["cryptoKeyDir"])
            if crypto_dir in seen_crypto_dirs:
                raise NetworkError("Nodes must have distinct crypto key directories")
            if data_dir in seen_dirs or not data_dir.is_dir() or not key_file.is_file():
                raise NetworkError(f"Missing or duplicate data directory / key file for {node_id}")
            # Only public key contents are read. Existing private files are untouched.
            public_key = key_file.with_suffix(".pub").read_text(encoding="utf-8").strip().removeprefix("0x")
            if not re.fullmatch(r"[0-9a-fA-F]{128}", public_key):
                raise NetworkError(f"Invalid Besu public key for {node_id}")
            if public_key.lower() in seen_keys:
                raise NetworkError("Nodes must have independent Besu public keys")
            node["_enode"] = f"enode://{public_key}@127.0.0.1:{p2p}"
            seen_ids.add(node_id)
            seen_addresses.add(address.lower())
            seen_ports.update(ports)
            seen_dirs.add(data_dir)
            seen_crypto_dirs.add(crypto_dir)
            seen_keys.add(public_key.lower())
        return config
    except (OSError, ValueError, KeyError, TypeError) as exc:
        raise NetworkError(f"Cannot load network configuration: {exc}") from exc


def select_nodes(config, target):
    selected = [n for n in config["nodes"] if (target == "all" and not n.get("joining") and not n.get("retired")) or n["id"] == target]
    if not selected:
        raise NetworkError(f"Unknown node: {target}")
    return selected


def rpc(node, method, params=None, timeout=2):
    body = json.dumps({"jsonrpc": "2.0", "id": 1, "method": method, "params": params or []}).encode()
    request = Request(node["rpcUrl"], data=body, headers={"Content-Type": "application/json"})
    # Local validator checks must not be routed through HTTP_PROXY.
    with build_opener(ProxyHandler({})).open(request, timeout=timeout) as response:
        result = json.load(response)
    if "error" in result or "result" not in result:
        raise NetworkError(f"{method} failed: {result.get('error', 'missing result')}")
    return result["result"]


def health(node, chain_id, require_validator=True):
    actual = int(rpc(node, "eth_chainId"), 16)
    if actual != chain_id:
        raise NetworkError(f"{node['id']} serves chain {actual}, expected {chain_id}")
    validators = rpc(node, "qbft_getValidatorsByBlockNumber", ["latest"])
    if require_validator and node["address"].lower() not in {v.lower() for v in validators}:
        raise NetworkError(f"{node['id']} is not a validator in the current ledger")
    return {"chainId": actual, "peers": int(rpc(node, "net_peerCount"), 16),
            "block": int(rpc(node, "eth_blockNumber"), 16), "validators": validators}


def command(config, node, binary):
    args = [binary, f"--data-path={repo_path(node['dataDir'], 'dataDir')}",
            f"--node-private-key-file={repo_path(node['keyFile'], 'keyFile')}",
            f"--genesis-file={repo_path(config['genesis'], 'genesis')}",
            f"--network-id={config['chainId']}", "--p2p-host=127.0.0.1",
            f"--p2p-port={node['p2pPort']}", "--nat-method=NONE", "--min-gas-price=0",
            "--rpc-http-enabled=true", "--rpc-http-host=127.0.0.1",
            f"--rpc-http-port={endpoint(node['rpcUrl'], 'http')}",
            "--rpc-http-api=ETH,NET,WEB3,QBFT", "--host-allowlist=localhost,127.0.0.1"]
    peers = [n["_enode"] for n in config["nodes"] if n["id"] != node["id"] and not n.get("retired")]
    if peers:
        args.append("--bootnodes=" + ",".join(peers))
    if node.get("wsUrl"):
        args += ["--rpc-ws-enabled=true", "--rpc-ws-host=127.0.0.1",
                 f"--rpc-ws-port={endpoint(node['wsUrl'], 'ws')}", "--rpc-ws-api=ETH,NET,WEB3,QBFT"]
    return args


def process_info(pid):
    """Linux start ticks identify the process even when a PID is recycled."""
    try:
        proc = Path("/proc") / str(pid)
        stat = (proc / "stat").read_text().rsplit(")", 1)[1].split()
        if stat[0] == "Z":
            return None
        return {"startTime": stat[19], "args": (proc / "cmdline").read_bytes().split(b"\0")[:-1]}
    except FileNotFoundError:
        return None


def state_path(node):
    return RUNTIME / (node["id"] + ".pid.json")


def owned_state(node):
    path = state_path(node)
    if not path.exists():
        return None
    if path.is_symlink() or path.stat().st_uid != os.getuid():
        raise NetworkError(f"Untrusted PID file for {node['id']}")
    state = json.loads(path.read_text(encoding="utf-8"))
    if type(state.get("pid")) is not int or state["pid"] <= 1:
        raise NetworkError(f"Invalid PID file for {node['id']}")
    info = process_info(state["pid"])
    if info is None:
        return None
    data_arg = f"--data-path={repo_path(node['dataDir'], 'dataDir')}".encode()
    key_arg = f"--node-private-key-file={repo_path(node['keyFile'], 'keyFile')}".encode()
    if (state.get("startTime") != info["startTime"] or data_arg not in info["args"]
            or key_arg not in info["args"]):
        raise NetworkError(f"PID identity mismatch for {node['id']}; refusing to signal it")
    return state


@contextlib.contextmanager
def lifecycle_lock():
    if sys.platform != "linux":
        raise NetworkError("Besu lifecycle management requires Linux with /proc and flock; use Bash on Linux/WSL")
    import fcntl
    if RUNTIME.is_symlink() or (ROOT / ".runtime").is_symlink():
        raise NetworkError("Runtime directories cannot be symlinks")
    RUNTIME.mkdir(parents=True, exist_ok=True, mode=0o700)
    lock_path = RUNTIME / "manager.lock"
    if lock_path.is_symlink():
        raise NetworkError("Lock file cannot be a symlink")
    with lock_path.open("a") as lock:
        try:
            fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
        except BlockingIOError as exc:
            raise NetworkError("Another network management command is running") from exc
        yield


def stop_node(node, timeout=25):
    state = owned_state(node)
    if state is None:
        state_path(node).unlink(missing_ok=True)
        print(f"{node['id']}: stopped")
        return
    os.kill(state["pid"], signal.SIGTERM)
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        if owned_state(node) is None:
            state_path(node).unlink(missing_ok=True)
            print(f"{node['id']}: stopped")
            return
        time.sleep(0.2)
    raise NetworkError(f"{node['id']} has not exited after SIGTERM; PID file retained, no forced kill performed")


def port_free(port):
    with socket.socket() as sock:
        # A cleanly stopped listener can leave accepted connections in TIME_WAIT.
        # Match Besu's reusable bind while still rejecting an active listener.
        sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        try:
            sock.bind(("127.0.0.1", port))
        except OSError as exc:
            raise NetworkError(f"Local port {port} is already occupied") from exc


def start_nodes(config, nodes, timeout, require_validator=True):
    binary = shutil.which(os.environ.get("BESU_BIN", "besu"))
    if not binary:
        raise NetworkError("Besu executable not found; set BESU_BIN to its path")
    started = []
    try:
        for node in nodes:
            if node.get("retired"):
                raise NetworkError(f"{node['id']} is retired; its retained files cannot be restarted as an active node")
            if node.get("joining") and require_validator:
                raise NetworkError(f"{node['id']} is joining; resume add-node before normal startup")
            if owned_state(node):
                print(f"{node['id']}: already managed")
                continue
            ports = [node["p2pPort"], endpoint(node["rpcUrl"], "http")]
            if node.get("wsUrl"):
                ports.append(endpoint(node["wsUrl"], "ws"))
            for port in ports:
                port_free(port)
            log_path = RUNTIME / (node["id"] + ".log")
            temporary = state_path(node).with_suffix(".tmp")
            if log_path.is_symlink() or temporary.is_symlink():
                raise NetworkError("Log and temporary PID files cannot be symlinks")
            with log_path.open("ab") as log:
                process = subprocess.Popen(command(config, node, binary), cwd=ROOT,
                                           stdin=subprocess.DEVNULL, stdout=log, stderr=log,
                                           start_new_session=True)
            try:
                info = process_info(process.pid)
                if info is None:
                    raise NetworkError(f"{node['id']} exited during launch; inspect {log_path}")
                state = {"pid": process.pid, "startTime": info["startTime"]}
                temporary.write_text(json.dumps(state), encoding="utf-8")
                temporary.replace(state_path(node))
            except BaseException:
                # The direct Popen handle is still ours even if saving its PID fails.
                if process.poll() is None:
                    process.terminate()
                    try:
                        process.wait(timeout=25)
                    except subprocess.TimeoutExpired:
                        print(f"Unrecorded launch PID {process.pid} did not stop after SIGTERM", file=sys.stderr)
                raise
            started.append(node)
            print(f"{node['id']}: launched PID {process.pid}", flush=True)
        deadline = time.monotonic() + timeout
        pending, last_errors, heights = list(nodes), {}, {}
        while pending and time.monotonic() < deadline:
            for node in pending[:]:
                if owned_state(node) is None:
                    raise NetworkError(f"{node['id']} exited; inspect its runtime log")
                try:
                    status = health(node, config["chainId"]) if require_validator else health(node, config["chainId"], False)
                    heights[node["id"]] = status["block"]
                    pending.remove(node)
                except (OSError, ValueError, NetworkError) as exc:
                    last_errors[node["id"]] = str(exc)
            if pending:
                time.sleep(0.5)
        if pending:
            raise NetworkError("Readiness timeout: " + "; ".join(f"{n['id']}: {last_errors.get(n['id'], 'unresponsive')}" for n in pending))
        # A complete-network start additionally requires fresh consensus progress.
        active_count = sum(not n.get("joining") and not n.get("retired") for n in config["nodes"])
        if require_validator and len(nodes) == active_count:
            baseline = max(heights.values())
            while time.monotonic() < deadline:
                current = [health(n, config["chainId"])["block"] for n in nodes]
                if min(current) > baseline:
                    print(f"Consensus verified: all {len(nodes)} validators advanced beyond block {baseline}")
                    break
                time.sleep(0.5)
            else:
                raise NetworkError("RPC is ready but validators did not all advance before the timeout")
        for node in nodes:
            print(f"{node['id']}: ready (chain {config['chainId']})")
    except BaseException:
        for node in reversed(started):
            try:
                stop_node(node)
            except (OSError, ValueError, NetworkError) as exc:
                print(f"Rollback could not stop {node['id']}: {exc}", file=sys.stderr)
        raise


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("action", choices=["validate", "start", "stop", "restart", "status", "logs"])
    parser.add_argument("node", nargs="?", default="all", help="configured node id, or all")
    parser.add_argument("--config", help="network JSON; defaults to HAC_NETWORK_CONFIG")
    parser.add_argument("--timeout", type=float, default=120, help="start/readiness deadline in seconds")
    parser.add_argument("--lines", type=int, default=50, help="log tail lines")
    args = parser.parse_args(argv)
    if not 1 <= args.timeout <= 600 or not 1 <= args.lines <= 10000:
        parser.error("timeout must be 1..600 and lines must be 1..10000")
    try:
        config = load_config(args.config)
        nodes = select_nodes(config, args.node)
        if args.action == "validate":
            print(f"Validated QBFT chain {config['chainId']}: {', '.join(n['id'] for n in nodes)}")
        elif args.action == "logs":
            from collections import deque
            for node in nodes:
                print(f"--- {node['id']} ---")
                path = RUNTIME / (node["id"] + ".log")
                if path.is_symlink():
                    raise NetworkError("Log file cannot be a symlink")
                if path.exists():
                    with path.open(encoding="utf-8", errors="replace") as log:
                        print("".join(deque(log, maxlen=args.lines)), end="")
                else:
                    print("No managed log")
        elif args.action == "status":
            failed = False
            for node in nodes:
                try:
                    print(f"{node['id']}: " + json.dumps(health(node, config["chainId"])))
                except (OSError, ValueError, NetworkError) as exc:
                    failed = True
                    print(f"{node['id']}: unavailable: {exc}")
            return 1 if failed else 0
        else:
            with lifecycle_lock():
                if args.action in ("stop", "restart"):
                    for node in reversed(nodes):
                        stop_node(node)
                if args.action in ("start", "restart"):
                    start_nodes(config, nodes, args.timeout)
        return 0
    except (OSError, ValueError, NetworkError) as exc:
        print(f"Network error: {exc}", file=sys.stderr)
        return 1


if __name__ == "__main__":
    raise SystemExit(main())
