#!/usr/bin/env python3
"""Create/admit or retire local nodes without replacing genesis or erasing data.

Membership is proved through current QBFT validator sets, never inferred from a
successful vote RPC or an application registration receipt. Failed operations
retain a public phase journal and can be resumed with the same arguments.
"""
import argparse
import hashlib
import json
import os
from pathlib import Path
import re
import shutil
import subprocess
import sys
import tempfile
import time

import network_manager as network
import edge_manager as edge

ROOT = network.ROOT


def active_nodes(config):
    return [node for node in config["nodes"] if not node.get("joining") and not node.get("retired")]


def atomic_json(filename, value):
    if filename.is_symlink():
        raise network.NetworkError("Cannot replace symbolic-link metadata")
    temporary = None
    try:
        # A process interruption may leave an orphan temporary file. A unique
        # name lets a retry use the last atomic state without overwriting or
        # following an orphan from a previous attempt.
        with tempfile.NamedTemporaryFile(mode="w", encoding="utf-8", prefix=filename.name + ".",
                                         suffix=".new", dir=filename.parent, delete=False) as stream:
            temporary = Path(stream.name)
            json.dump(value, stream, indent=2)
            stream.write("\n")
            stream.flush()
            os.fsync(stream.fileno())
        temporary.replace(filename)
    finally:
        if temporary is not None:
            temporary.unlink(missing_ok=True)


def raw_config(filename):
    if filename.is_symlink():
        raise network.NetworkError("Network configuration cannot be a symbolic link")
    return json.loads(filename.read_text(encoding="utf-8"))


def journal_for(filename, action, node_id):
    suffix = hashlib.sha256(str(filename).encode()).hexdigest()[:12]
    directory = network.RUNTIME / "membership" / suffix
    if directory.is_symlink() or directory.parent.is_symlink():
        raise network.NetworkError("Membership journal directory cannot be a symbolic link")
    directory.mkdir(parents=True, exist_ok=True, mode=0o700)
    path = directory / f"{action}-{node_id}.json"
    if path.is_symlink():
        raise network.NetworkError("Membership journal cannot be a symbolic link")
    state = json.loads(path.read_text(encoding="utf-8")) if path.exists() else {
        "action": action, "nodeId": node_id, "configPath": str(filename), "phases": [],
    }
    if state.get("configPath") != str(filename) or state.get("nodeId") != node_id or state.get("action") != action or not isinstance(state.get("phases"), list):
        raise network.NetworkError("Invalid membership operation journal")
    return path, state


def phase(path, state, name):
    if name not in state["phases"]:
        state["phases"].append(name)
        atomic_json(path, state)
    print(f"{state['nodeId']}: {name}", flush=True)


def agent(filename, *arguments, capture=False):
    binary = shutil.which(os.environ.get("NODE_BIN", "node"))
    if not binary:
        raise network.NetworkError("Node.js executable not found")
    result = subprocess.run([binary, str(ROOT / "off-chain/agent/index.js"), "--config", str(filename), *arguments],
                            cwd=ROOT, encoding="utf-8", timeout=180,
                            stdout=subprocess.PIPE if capture else None, stderr=subprocess.PIPE)
    if result.returncode:
        # Do not echo unrestricted subprocess diagnostics, which may include
        # implementation-specific exception payloads. The public journal remains.
        raise network.NetworkError(f"Node command {' '.join(arguments[:3])} did not complete; inspect node state and retry the voluntary operation")
    return json.loads(result.stdout) if capture else None


def managed_workers(filename, nodes):
    result = []
    for node in nodes:
        state = edge.owned_state(filename, node)
        if state:
            result.append((node, state["observe"]))
    return result


def replace_configuration(filename, value, config):
    workers = managed_workers(filename, active_nodes(config))
    # Existing workers load their own configuration at launch. Preserve mode
    # while restarting those already managed, rather than editing PID digests.
    for node, _ in workers:
        edge.stop_node(filename, node)
    try:
        atomic_json(filename, value)
    finally:
        current = network.load_config(filename)
        by_id = {node["id"]: node for node in active_nodes(current)}
        for node, observe in workers:
            if node["id"] in by_id:
                edge.start_nodes(filename, [by_id[node["id"]]], observe)


def validator_snapshot(config, exclude=None):
    nodes = [node for node in config["nodes"] if not node.get("retired") and node["id"] != exclude]
    observations = []
    for node in nodes:
        try:
            if int(network.rpc(node, "eth_chainId"), 16) != config["chainId"]:
                raise network.NetworkError(f"Chain ID mismatch at {node['id']}")
            validators = {value.lower() for value in network.rpc(node, "qbft_getValidatorsByBlockNumber", ["latest"])}
            genesis = network.rpc(node, "eth_getBlockByNumber", ["0x0", False])
            if not isinstance(genesis, dict) or not isinstance(genesis.get("hash"), str):
                raise network.NetworkError("Endpoint did not return a genesis block hash")
            observations.append((node, validators, genesis["hash"]))
        except (OSError, ValueError, network.NetworkError):
            continue
    if not observations:
        raise network.NetworkError("No reachable QBFT endpoint")
    validators = observations[0][1]
    if any(actual != validators for _, actual, _ in observations):
        raise network.NetworkError("QBFT endpoints do not yet agree on the validator set; retry")
    if len({genesis for _, _, genesis in observations}) != 1:
        raise network.NetworkError("Endpoint genesis hashes disagree; membership votes refused")
    voters = [node for node, _, _ in observations if node["address"].lower() in validators]
    if len(voters) <= len(validators) // 2:
        raise network.NetworkError("A majority of current validators must be reachable for membership voting")
    return validators, voters


def change_membership(config, node, adding, timeout):
    validators, voters = validator_snapshot(config, exclude=node["id"] if not adding else None)
    address = node["address"].lower()
    if (address in validators) == adding:
        return
    if not adding and len(validators) - 1 < 4:
        raise network.NetworkError("Refusing to reduce the QBFT validator set below four")
    # These are votes by this local operator's existing validator RPCs. HAC
    # removal approvals are separate and never signed on others' behalf here.
    for voter in voters:
        if network.rpc(voter, "qbft_proposeValidatorVote", [node["address"], adding]) is not True:
            raise network.NetworkError(f"Validator {voter['id']} did not accept the membership vote")
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        try:
            current, _ = validator_snapshot(config, exclude=node["id"] if not adding else None)
            if (address in current) == adding:
                for voter in voters:
                    network.rpc(voter, "qbft_discardValidatorVote", [node["address"]])
                return
        except (OSError, ValueError, network.NetworkError):
            pass
        time.sleep(1)
    raise network.NetworkError("Membership votes remain pending; operation retained, rerun to resume")


def validate_new_id(node_id):
    if not re.fullmatch(r"[A-Za-z][A-Za-z0-9_-]{0,63}", node_id) or node_id.lower() == "all":
        raise network.NetworkError("Use a safe, non-reserved node ID")


def reserve_node(filename, node_id, level, config, state):
    raw = raw_config(filename)
    existing = next((node for node in raw["nodes"] if node["id"].lower() == node_id.lower()), None)
    if existing:
        if existing["id"] != node_id or state.get("address", "").lower() != existing["address"].lower():
            raise network.NetworkError("Node ID already belongs to another configured identity")
        if existing["level"] != level or existing.get("retired"):
            raise network.NetworkError("Cannot change a node's immutable level or reuse a retired identity")
        return config, next(node for node in config["nodes"] if node["id"] == node_id)
    if len(raw["nodes"]) >= 128:
        raise network.NetworkError("The framework supports at most 128 registered identities, including retired history")
    # Keep fresh isolated runs in their existing writable nodes/ volume, while
    # the repository fixture naturally resolves to Blockchain/<node-id>/.
    storage_root = Path(config["nodes"][0]["dataDir"]).parent.parent
    if not storage_root.is_relative_to(ROOT) or storage_root.is_symlink():
        raise network.NetworkError("Node storage root must be a real directory inside the repository")
    directory = storage_root / node_id
    if not directory.resolve().is_relative_to(storage_root) or directory.is_symlink():
        raise network.NetworkError("Node storage must stay inside the existing node storage root")
    if directory.exists() and not state.get("storageReserved"):
        raise network.NetworkError("Node directory already exists; existing data will not be reused")
    state["storageReserved"] = True
    # journal is saved by caller before filesystem creation
    used = {node["p2pPort"] for node in config["nodes"]}
    used.update(network.endpoint(node["rpcUrl"], "http") for node in config["nodes"])
    used.update(network.endpoint(node["wsUrl"], "ws") for node in config["nodes"] if node.get("wsUrl"))
    ports = []
    for base in (18545, 19545, 31303):
        port = None
        for candidate in range(base, 65536):
            if candidate in used:
                continue
            try:
                network.port_free(candidate)
            except network.NetworkError:
                continue
            port = candidate
            break
        if port is None:
            raise network.NetworkError("No unallocated local port remains")
        ports.append(port)
        used.add(port)
    return raw, {"id": node_id, "level": level, "directory": directory, "ports": ports}


def add_node(filename, node_id, level, timeout):
    config = network.load_config(filename)
    path, state = journal_for(filename, "add", node_id)
    if "complete" in state["phases"]:
        existing = next((node for node in config["nodes"] if node["id"] == node_id), None)
        if (not existing or existing.get("retired") or existing["level"] != level
                or existing["address"].lower() != state.get("address", "").lower()):
            raise network.NetworkError("Completed admission cannot change a level, reuse a retired node, or replace its identity")
        print(f"{node_id}: already admitted; journal {path}")
        return
    prepared, node = reserve_node(filename, node_id, level, config, state)
    if "directory" in node:
        atomic_json(path, state)
        directory = node["directory"]
        for name in ("data", "crypto", "private"):
            child = directory / name
            if child.is_symlink():
                raise network.NetworkError("Node storage cannot contain symbolic links")
            child.mkdir(parents=True, exist_ok=True, mode=0o700)
        binary = shutil.which(os.environ.get("NODE_BIN", "node"))
        if not binary:
            raise network.NetworkError("Node.js executable not found")
        result = subprocess.run([binary, str(ROOT / "scripts/create_node_identity.js"), str(directory / "data")],
                                cwd=ROOT, encoding="utf-8", capture_output=True, timeout=30)
        if result.returncode:
            raise network.NetworkError("Could not prepare the node identity; partial files retained")
        identity = json.loads(result.stdout)
        state["address"] = identity["address"]
        atomic_json(path, state)
        rpc_port, ws_port, p2p_port = node["ports"]
        entry = {"id": node_id, "address": identity["address"], "level": level,
                 "rpcUrl": f"http://127.0.0.1:{rpc_port}", "wsUrl": f"ws://127.0.0.1:{ws_port}",
                 "p2pPort": p2p_port, "dataDir": os.path.relpath(directory / "data", filename.parent),
                 "keyFile": os.path.relpath(directory / "data/key", filename.parent),
                 "cryptoKeyDir": os.path.relpath(directory / "crypto", filename.parent), "joining": True}
        prepared["nodes"].append(entry)
        replace_configuration(filename, prepared, config)
        config = network.load_config(filename)
        node = next(value for value in config["nodes"] if value["id"] == node_id)
    phase(path, state, "identity-and-configuration-prepared")
    network.start_nodes(config, [node], timeout, require_validator=False)
    phase(path, state, "peer-rpc-ready")
    change_membership(config, node, True, timeout)
    phase(path, state, "qbft-validator-confirmed")
    agent(filename, "register", node_id)
    phase(path, state, "hac-registration-mined")
    raw = raw_config(filename)
    next(value for value in raw["nodes"] if value["id"] == node_id).pop("joining", None)
    replace_configuration(filename, raw, config)
    config = network.load_config(filename)
    node = next(value for value in config["nodes"] if value["id"] == node_id)
    edge.STATE_DIR.mkdir(parents=True, exist_ok=True, mode=0o700)
    edge.start_nodes(filename, [node])
    phase(path, state, "complete")


def delete_node(filename, node_id, timeout):
    config = network.load_config(filename)
    node = next((node for node in config["nodes"] if node["id"] == node_id), None)
    if not node:
        raise network.NetworkError(f"Unknown node: {node_id}")
    path, state = journal_for(filename, "delete", node_id)
    if "complete" in state["phases"]:
        print(f"{node_id}: already retired; retained files and journal {path}")
        return
    validators, _ = validator_snapshot(config, exclude=node_id)
    if node["address"].lower() in validators and len(validators) - 1 < 4:
        raise network.NetworkError("Refusing removal: at least four QBFT validators must remain")
    status = agent(filename, "node-status", node_id, capture=True)
    if not status.get("deleted"):
        agent(filename, "delete-node", node_id)
        status = agent(filename, "node-status", node_id, capture=True)
        if not status.get("deleted"):
            raise network.NetworkError("HAC node removal is not final; retry the node's own voluntary exit")
    phase(path, state, "hac-retirement-confirmed")
    change_membership(config, node, False, timeout)
    phase(path, state, "qbft-removal-confirmed")
    edge.stop_node(filename, node)
    network.stop_node(node)
    raw = raw_config(filename)
    entry = next(value for value in raw["nodes"] if value["id"] == node_id)
    entry["retired"] = True
    entry.pop("joining", None)
    replace_configuration(filename, raw, config)
    phase(path, state, "complete")


def existing_deployment(filename, config, node):
    suffix = hashlib.sha256(str(filename).encode()).hexdigest()[:12]
    metadata_path = network.RUNTIME / f"deployment-{suffix}.json"
    address = config.get("contractAddress")
    if metadata_path.exists() or metadata_path.is_symlink():
        if metadata_path.is_symlink():
            raise network.NetworkError("Deployment metadata cannot be a symbolic link")
        metadata = json.loads(metadata_path.read_text(encoding="utf-8"))
        genesis = network.rpc(node, "eth_getBlockByNumber", ["0x0", False])
        if metadata.get("chainId") != config["chainId"] or metadata.get("genesisHash") != genesis.get("hash"):
            raise network.NetworkError("Deployment metadata belongs to another chain; use a fresh configuration instead of overwriting it")
        address = metadata.get("address")
    if address:
        if not isinstance(address, str) or not re.fullmatch(r"0x[0-9a-fA-F]{40}", address):
            raise network.NetworkError("Invalid existing deployment address")
        if network.rpc(node, "eth_getCode", [address, "latest"]) != "0x":
            return address
    return None


def system(filename, action, deploy, timeout):
    config = network.load_config(filename)
    # Shutdown includes an interrupted joining operation: its JVM may already
    # be running even though admission and worker activation are unfinished.
    nodes = config["nodes"] if action == "down" else active_nodes(config)
    if not nodes:
        raise network.NetworkError("No active nodes configured")
    if action == "status":
        for node in nodes:
            print(node["id"] + ": " + json.dumps(network.health(node, config["chainId"])))
        return
    if action == "down":
        for node in reversed(nodes):
            edge.stop_node(filename, node)
        for node in reversed(nodes):
            network.stop_node(node)
        return
    previously_running = {node["id"] for node in nodes if network.owned_state(node)}
    previous_workers = {node["id"] for node in nodes if edge.owned_state(filename, node)}
    try:
        network.start_nodes(config, nodes, timeout)
        if deploy:
            deployed = existing_deployment(filename, config, nodes[0])
            if deployed:
                print(f"Reusing deployed HAC contract {deployed}; existing key bindings retained")
            else:
                agent(filename, "deploy", nodes[0]["id"])
        for node in nodes:
            agent(filename, "register", node["id"])
        edge.STATE_DIR.mkdir(parents=True, exist_ok=True, mode=0o700)
        edge.start_nodes(filename, nodes)
    except BaseException:
        for node in reversed(nodes):
            try:
                if node["id"] not in previous_workers:
                    edge.stop_node(filename, node)
                if node["id"] not in previously_running:
                    network.stop_node(node)
            except (OSError, ValueError, network.NetworkError) as error:
                print(f"Rollback left {node['id']} retained for inspection: {error}", file=sys.stderr)
        raise


def main(arguments=None):
    parser = argparse.ArgumentParser(description=__doc__)
    subparsers = parser.add_subparsers(dest="action", required=True)
    add = subparsers.add_parser("add")
    add.add_argument("node")
    add.add_argument("--level", type=int, required=True)
    delete = subparsers.add_parser("delete")
    delete.add_argument("node")
    for name in ("up", "down", "status"):
        command = subparsers.add_parser(name)
        if name == "up":
            command.add_argument("--deploy", action="store_true", help="explicitly deploy a new HAC contract before registration")
    for command in subparsers.choices.values():
        command.add_argument("--config")
        command.add_argument("--timeout", type=float, default=180)
    args = parser.parse_args(arguments)
    try:
        if not 1 <= args.timeout <= 600:
            raise network.NetworkError("Timeout must be 1..600 seconds")
        filename = network.config_path(args.config)
        if not filename.is_relative_to(ROOT):
            raise network.NetworkError("Network configuration must stay inside the repository")
        if args.action in ("add", "delete"):
            validate_new_id(args.node)
        if args.action == "add" and not 0 <= args.level <= 2**32 - 1:
            raise network.NetworkError("Level must be an unsigned 32-bit integer")
        with network.lifecycle_lock():
            if args.action == "add":
                add_node(filename, args.node, args.level, args.timeout)
            elif args.action == "delete":
                delete_node(filename, args.node, args.timeout)
            else:
                system(filename, args.action, getattr(args, "deploy", False), args.timeout)
        return 0
    except (OSError, ValueError, network.NetworkError, subprocess.SubprocessError) as exc:
        print(f"Node lifecycle error: {exc}. Existing data and operation journals retained.", file=sys.stderr)
        return 1


if __name__ == "__main__":
    raise SystemExit(main())
