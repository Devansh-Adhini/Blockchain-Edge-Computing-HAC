"""Offline lifecycle/configuration checks. These tests never launch Besu."""

import copy
import importlib.util
import json
from pathlib import Path
import socket
import sys
import tempfile
import unittest
from unittest.mock import patch, Mock

SPEC = importlib.util.spec_from_file_location("network_manager", Path(__file__).with_name("network_manager.py"))
manager = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(manager)


class NetworkManagerTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.root = Path(self.temp.name).resolve()
        self.runtime = self.root / ".runtime" / "hac"
        self.runtime.mkdir(parents=True)
        self.root_patch = patch.object(manager, "ROOT", self.root)
        self.runtime_patch = patch.object(manager, "RUNTIME", self.runtime)
        self.root_patch.start()
        self.runtime_patch.start()
        self.addCleanup(self.root_patch.stop)
        self.addCleanup(self.runtime_patch.stop)
        self.addCleanup(self.temp.cleanup)
        (self.root / "genesis.json").write_text(json.dumps({"config": {"chainId": 1337, "qbft": {}}}))
        self.config = {"chainId": 1337, "genesis": "genesis.json", "nodes": []}
        for index in range(2):
            data = self.root / f"node{index}"
            data.mkdir()
            (data / "key").write_text("test fixture only")
            (data / "key.pub").write_text("0x" + str(index + 1) * 128)
            self.config["nodes"].append({"id": f"N{index+1}", "address": "0x" + str(index+1)*40,
                "rpcUrl": f"http://127.0.0.1:{8545+index}", "wsUrl": f"ws://127.0.0.1:{9545+index}",
                "p2pPort": 30303 + index, "dataDir": f"node{index}", "keyFile": f"node{index}/key",
                "cryptoKeyDir": f"node{index}/crypto", "level": index})

    def load(self, config=None):
        path = self.root / "config.json"
        path.write_text(json.dumps(config or self.config))
        return manager.load_config(path)

    def test_existing_data_is_preserved_and_args_are_separate(self):
        config = self.load()
        args = manager.command(config, config["nodes"][0], "/opt/Besu Installation/bin/besu")
        self.assertEqual(args[0], "/opt/Besu Installation/bin/besu")
        self.assertIn("--rpc-http-host=127.0.0.1", args)
        self.assertIn("--rpc-http-api=ETH,NET,WEB3,QBFT", args)
        self.assertIn("--bootnodes=" + config["nodes"][1]["_enode"], args)
        self.assertEqual((self.root / "node0/key").read_text(), "test fixture only")

    def test_unsafe_and_conflicting_config_rejected(self):
        mutations = [
            ("rpcUrl", "http://0.0.0.0:8545"), ("rpcUrl", "http://user:pass@localhost:8545"),
            ("rpcUrl", "http://localhost:8545/path"), ("dataDir", "../outside"),
            ("p2pPort", 8545), ("id", "../node"), ("id", "all"), ("level", -1),
            ("cryptoKeyDir", "../outside"), ("cryptoKeyDir", ""), ("cryptoKeyDir", None),
        ]
        for key, value in mutations:
            with self.subTest(key=key, value=value):
                config = copy.deepcopy(self.config)
                config["nodes"][0][key] = value
                with self.assertRaises(manager.NetworkError):
                    self.load(config)
        duplicate = copy.deepcopy(self.config)
        duplicate["nodes"][1]["rpcUrl"] = duplicate["nodes"][0]["rpcUrl"]
        with self.assertRaises(manager.NetworkError):
            self.load(duplicate)

    def test_wrong_chain_rejected(self):
        config = copy.deepcopy(self.config)
        config["chainId"] = 999
        with self.assertRaises(manager.NetworkError):
            self.load(config)

    def test_nested_config_paths_resolve_from_config_directory(self):
        config = copy.deepcopy(self.config)
        config["genesis"] = "../genesis.json"
        for node in config["nodes"]:
            for field in ("dataDir", "keyFile", "cryptoKeyDir"):
                node[field] = "../" + node[field]
        directory = self.root / "config"
        directory.mkdir()
        path = directory / "network.json"
        path.write_text(json.dumps(config))
        loaded = manager.load_config(path)
        self.assertEqual(loaded["genesis"], str(self.root / "genesis.json"))
        self.assertEqual(loaded["nodes"][0]["dataDir"], str(self.root / "node0"))
        self.assertEqual(loaded["nodes"][0]["keyFile"], str(self.root / "node0/key"))
        self.assertEqual(loaded["nodes"][0]["cryptoKeyDir"], str(self.root / "node0/crypto"))

    def test_shared_crypto_key_directory_rejected(self):
        config = copy.deepcopy(self.config)
        config["nodes"][1]["cryptoKeyDir"] = "node1/../node0/crypto"
        with self.assertRaisesRegex(manager.NetworkError, "distinct crypto key directories"):
            self.load(config)

    def test_missing_crypto_key_directory_field_rejected(self):
        config = copy.deepcopy(self.config)
        config["nodes"][0].pop("cryptoKeyDir")
        with self.assertRaises(manager.NetworkError):
            self.load(config)

    def test_optional_ws(self):
        config = copy.deepcopy(self.config)
        config["nodes"][0].pop("wsUrl")
        loaded = self.load(config)
        self.assertFalse(any(arg.startswith("--rpc-ws") for arg in manager.command(loaded, loaded["nodes"][0], "besu")))

    def test_status_checks_chain_and_validator_membership(self):
        node = self.load()["nodes"][0]
        with patch.object(manager, "rpc", side_effect=["0x539", [node["address"]], "0x2", "0x123"]):
            status = manager.health(node, 1337)
        self.assertEqual(status["peers"], 2)
        self.assertEqual(status["block"], 291)
        with patch.object(manager, "rpc", return_value="0x1"):
            with self.assertRaises(manager.NetworkError):
                manager.health(node, 1337)
        with patch.object(manager, "rpc", side_effect=["0x539", []]):
            with self.assertRaises(manager.NetworkError):
                manager.health(node, 1337)

    def test_pid_reuse_or_wrong_arguments_never_signaled(self):
        node = self.load()["nodes"][0]
        manager.state_path(node).write_text(json.dumps({"pid": 12345, "startTime": "10"}))
        for info in ({"startTime": "11", "args": []}, {"startTime": "10", "args": []}):
            with self.subTest(info=info), patch.object(manager.os, "getuid", return_value=manager.state_path(node).stat().st_uid, create=True), patch.object(manager, "process_info", return_value=info), patch.object(manager.os, "kill") as kill:
                with self.assertRaises(manager.NetworkError):
                    manager.stop_node(node)
                kill.assert_not_called()

    def test_stop_signals_only_owned_pid_and_preserves_data(self):
        node = self.load()["nodes"][0]
        manager.state_path(node).write_text(json.dumps({"pid": 12345, "startTime": "10"}))
        args = [f"--data-path={self.root / 'node0'}".encode(), f"--node-private-key-file={self.root / 'node0/key'}".encode()]
        with patch.object(manager.os, "getuid", return_value=manager.state_path(node).stat().st_uid, create=True), patch.object(manager, "process_info", side_effect=[{"startTime": "10", "args": args}, None]), patch.object(manager.os, "kill") as kill:
            manager.stop_node(node)
        kill.assert_called_once_with(12345, manager.signal.SIGTERM)
        self.assertFalse(manager.state_path(node).exists())
        self.assertTrue((self.root / "node0/key").exists())

    def test_failed_launch_rolls_back_only_new_owned_nodes(self):
        config = self.load()
        old, new = config["nodes"]
        process = Mock(pid=12345)
        process.poll.return_value = None
        with patch.object(manager.shutil, "which", return_value="besu"), patch.object(manager, "owned_state", side_effect=[{"pid": 55}, None, {"pid": 55}, None]), patch.object(manager, "port_free"), patch.object(manager.subprocess, "Popen", return_value=process), patch.object(manager, "process_info", return_value={"startTime": "10", "args": []}), patch.object(manager, "health", return_value={"block": 0}), patch.object(manager, "stop_node") as stop:
            with self.assertRaises(manager.NetworkError):
                manager.start_nodes(config, config["nodes"], 1)
        stop.assert_called_once_with(new)
        self.assertNotEqual(old["id"], stop.call_args.args[0]["id"])

    def test_port_probe_rejects_an_active_listener(self):
        with socket.socket() as listener:
            if hasattr(socket, "SO_EXCLUSIVEADDRUSE"):
                listener.setsockopt(socket.SOL_SOCKET, socket.SO_EXCLUSIVEADDRUSE, 1)
            else:
                listener.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
            listener.bind(("127.0.0.1", 0))
            listener.listen(1)
            with self.assertRaisesRegex(manager.NetworkError, "already occupied"):
                manager.port_free(listener.getsockname()[1])

    @unittest.skipUnless(sys.platform == "linux", "Linux TIME_WAIT bind regression")
    def test_port_probe_accepts_a_clean_listener_port_in_time_wait(self):
        with socket.socket() as listener, socket.socket() as client:
            listener.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
            listener.bind(("127.0.0.1", 0))
            port = listener.getsockname()[1]
            listener.listen(1)
            client.settimeout(2)
            client.connect(("127.0.0.1", port))
            accepted, _ = listener.accept()
            with accepted:
                accepted.settimeout(2)
                # The server actively closes first and receives the peer's FIN,
                # placing its local port in TIME_WAIT without any mock sockets.
                accepted.shutdown(socket.SHUT_WR)
                self.assertEqual(client.recv(1), b"")
                client.shutdown(socket.SHUT_WR)
                self.assertEqual(accepted.recv(1), b"")
        rows = [line.split() for line in Path("/proc/net/tcp").read_text().splitlines()[1:]]
        self.assertTrue(any(int(row[1].split(":")[1], 16) == port and row[3] == "06" for row in rows), "Fixture must reach actual Linux TCP TIME_WAIT")
        with socket.socket() as old_probe:
            with self.assertRaises(OSError):
                old_probe.bind(("127.0.0.1", port))
        manager.port_free(port)


if __name__ == "__main__":
    unittest.main()
