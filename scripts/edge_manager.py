#!/usr/bin/env python3
"""Start and stop independent edge workers on Linux; never centralize their keys.

Worker startup checks process survival only. Use network.sh status and the worker
logs to inspect ledger connectivity and cryptographic synchronization.
"""

import argparse
import hashlib
import json
import os
from pathlib import Path
import shutil
import signal
import subprocess
import sys
import time

import network_manager as network

ROOT = network.ROOT
STATE_DIR = network.RUNTIME / "agents-processes"
ENTRY = ROOT / "off-chain" / "agent" / "index.js"


def paths(node):
    return STATE_DIR / (node["id"] + ".pid.json"), STATE_DIR / (node["id"] + ".log")


def argv(config_file, node, observe=False):
    arguments = [str(ENTRY), "--config", str(config_file), "listen", node["id"]]
    if observe:
        arguments.append("--observe")
    return arguments


def owned_state(config_file, node):
    filename, _ = paths(node)
    if not filename.exists():
        return None
    if filename.is_symlink() or filename.stat().st_uid != os.getuid():
        raise network.NetworkError(f"Untrusted worker PID file for {node['id']}")
    state = json.loads(filename.read_text(encoding="utf-8"))
    if type(state.get("pid")) is not int or state["pid"] <= 1 or type(state.get("observe")) is not bool:
        raise network.NetworkError(f"Invalid worker PID record for {node['id']}")
    if state.get("configPath") != str(config_file):
        raise network.NetworkError(f"{node['id']} belongs to another configuration; manage it with that configuration first")
    info = network.process_info(state["pid"])
    if info is None:
        return None
    expected = [part.encode() for part in argv(config_file, node, state["observe"])]
    if info["startTime"] != state.get("startTime") or info["args"][1:] != expected:
        raise network.NetworkError(f"Worker PID identity mismatch for {node['id']}; refusing to signal it")
    return state


def stop_node(config_file, node, timeout=25):
    state = owned_state(config_file, node)
    filename, _ = paths(node)
    if state is None:
        filename.unlink(missing_ok=True)
        print(f"{node['id']}: worker stopped")
        return
    os.kill(state["pid"], signal.SIGTERM)
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        if owned_state(config_file, node) is None:
            filename.unlink(missing_ok=True)
            print(f"{node['id']}: worker stopped")
            return
        time.sleep(0.2)
    raise network.NetworkError(f"{node['id']} worker did not exit after SIGTERM; PID retained, no forced kill performed")


def start_nodes(config_file, nodes, observe=False):
    binary = shutil.which(os.environ.get("NODE_BIN", "node"))
    if not binary:
        raise network.NetworkError("Node.js not found; set NODE_BIN to its executable path")
    fingerprint = hashlib.sha256(config_file.read_bytes()).hexdigest()
    started = []
    try:
        for node in nodes:
            if node.get("retired") or node.get("joining"):
                raise network.NetworkError(f"{node['id']} is not active; finish its membership operation before starting a worker")
            state = owned_state(config_file, node)
            if state:
                if state["observe"] != observe or state.get("configDigest") != fingerprint:
                    raise network.NetworkError(f"{node['id']} worker has different mode/configuration; use restart")
                print(f"{node['id']}: worker already managed")
                continue
            filename, log_path = paths(node)
            temporary = filename.with_suffix(".tmp")
            if any(candidate.is_symlink() for candidate in (filename, log_path, temporary)):
                raise network.NetworkError("Worker state/log files cannot be symlinks")
            with log_path.open("ab") as log:
                process = subprocess.Popen([binary, *argv(config_file, node, observe)], cwd=ROOT,
                                           stdin=subprocess.DEVNULL, stdout=log, stderr=log,
                                           start_new_session=True)
            try:
                info = network.process_info(process.pid)
                if info is None:
                    raise network.NetworkError(f"{node['id']} worker exited at launch; inspect {log_path}")
                state = {"pid": process.pid, "startTime": info["startTime"], "observe": observe,
                         "configPath": str(config_file), "configDigest": fingerprint}
                temporary.write_text(json.dumps(state), encoding="utf-8")
                temporary.replace(filename)
            except BaseException:
                if process.poll() is None:
                    process.terminate()
                    try:
                        process.wait(timeout=25)
                    except subprocess.TimeoutExpired:
                        print(f"Unrecorded worker PID {process.pid} did not stop after SIGTERM", file=sys.stderr)
                raise
            started.append(node)
            print(f"{node['id']}: launched {'observer' if observe else 'automatic worker'} PID {process.pid}", flush=True)
        time.sleep(0.5)
        for node in nodes:
            if owned_state(config_file, node) is None:
                raise network.NetworkError(f"{node['id']} worker exited; inspect its managed log")
        print("Worker processes are alive; ledger and synchronization readiness have not been asserted")
    except BaseException:
        for node in reversed(started):
            try:
                stop_node(config_file, node)
            except (OSError, ValueError, network.NetworkError) as exc:
                print(f"Rollback could not stop worker {node['id']}: {exc}", file=sys.stderr)
        raise


def main(arguments=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("action", choices=["start", "stop", "restart", "status", "logs"])
    parser.add_argument("node", nargs="?", default="all")
    parser.add_argument("--config", help="network JSON; defaults to HAC_NETWORK_CONFIG")
    parser.add_argument("--observe", action="store_true", help="start an observer without signing or rekeying")
    parser.add_argument("--lines", type=int, default=50)
    args = parser.parse_args(arguments)
    if not 1 <= args.lines <= 10000:
        parser.error("lines must be 1..10000")
    try:
        config_file = network.config_path(args.config)
        config = network.load_config(config_file)
        nodes = network.select_nodes(config, args.node)
        if args.action == "logs":
            from collections import deque
            for node in nodes:
                print(f"--- {node['id']} worker ---")
                _, log_path = paths(node)
                if log_path.is_symlink():
                    raise network.NetworkError("Worker log cannot be a symlink")
                if log_path.exists():
                    with log_path.open(encoding="utf-8", errors="replace") as log:
                        print("".join(deque(log, maxlen=args.lines)), end="")
                else:
                    print("No managed worker log")
            return 0
        with network.lifecycle_lock():
            if STATE_DIR.is_symlink():
                raise network.NetworkError("Worker state directory cannot be a symlink")
            STATE_DIR.mkdir(parents=True, exist_ok=True, mode=0o700)
            if args.action == "status":
                failed = False
                for node in nodes:
                    state = owned_state(config_file, node)
                    if state:
                        print(f"{node['id']}: {'observer' if state['observe'] else 'automatic worker'} PID {state['pid']} alive (ledger readiness unknown)")
                    else:
                        failed = True
                        print(f"{node['id']}: worker stopped")
                return 1 if failed else 0
            if args.action in ("stop", "restart"):
                for node in reversed(nodes):
                    stop_node(config_file, node)
            if args.action in ("start", "restart"):
                start_nodes(config_file, nodes, args.observe)
        return 0
    except (OSError, ValueError, network.NetworkError) as exc:
        print(f"Edge worker error: {exc}", file=sys.stderr)
        return 1


if __name__ == "__main__":
    raise SystemExit(main())
