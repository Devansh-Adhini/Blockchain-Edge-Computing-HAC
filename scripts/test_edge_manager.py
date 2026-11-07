"""Offline edge-process ownership tests; no Node/Besu processes are launched."""

import hashlib
import json
from pathlib import Path
import tempfile
import unittest
from unittest.mock import Mock, patch

import edge_manager as edge


class EdgeManagerTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory(prefix="hac-edge-manager-test-")
        self.addCleanup(self.temp.cleanup)
        self.root = Path(self.temp.name).resolve()
        self.state_dir = self.root / "state"
        self.state_dir.mkdir()
        self.config = self.root / "network config.json"
        self.config.write_text("{}")
        self.node = {"id": "Lab_A"}
        self.entry = self.root / "off-chain" / "agent" / "index.js"
        for name, value in (("ROOT", self.root), ("STATE_DIR", self.state_dir), ("ENTRY", self.entry)):
            patcher = patch.object(edge, name, value)
            patcher.start()
            self.addCleanup(patcher.stop)

    def record(self, observe=False):
        filename, _ = edge.paths(self.node)
        state = {"pid": 12345, "startTime": "10", "configPath": str(self.config), "observe": observe,
                 "configDigest": hashlib.sha256(self.config.read_bytes()).hexdigest()}
        filename.write_text(json.dumps(state))
        return filename, state

    def process(self, start="10", observe=False):
        return {"startTime": start, "args": [b"node", *[arg.encode() for arg in edge.argv(self.config, self.node, observe)]]}

    def uid(self):
        return patch.object(edge.os, "getuid", return_value=self.state_dir.stat().st_uid, create=True)

    def test_arguments_preserve_spaces_and_select_one_node(self):
        self.assertEqual(edge.argv(self.config, self.node), [str(self.entry), "--config", str(self.config), "listen", "Lab_A"])
        self.assertEqual(edge.argv(self.config, self.node, True)[-1], "--observe")

    def test_other_config_is_not_stopped(self):
        self.record()
        with self.uid(), patch.object(edge.os, "kill") as kill:
            with self.assertRaisesRegex(edge.network.NetworkError, "another configuration"):
                edge.stop_node(self.root / "other.json", self.node)
        kill.assert_not_called()

    def test_pid_reuse_and_modified_arguments_are_not_stopped(self):
        self.record()
        wrong_args = self.process()
        wrong_args["args"][-1] = b"different-node"
        for info in (self.process(start="11"), wrong_args):
            with self.subTest(info=info), self.uid(), patch.object(edge.network, "process_info", return_value=info), patch.object(edge.os, "kill") as kill:
                with self.assertRaisesRegex(edge.network.NetworkError, "identity mismatch"):
                    edge.stop_node(self.config, self.node)
                kill.assert_not_called()

    def test_graceful_stop_preserves_configuration_and_logs(self):
        filename, _ = self.record()
        _, logfile = edge.paths(self.node)
        logfile.write_text("worker history")
        with self.uid(), patch.object(edge.network, "process_info", side_effect=[self.process(), None]), patch.object(edge.os, "kill") as kill:
            edge.stop_node(self.config, self.node)
        kill.assert_called_once_with(12345, edge.signal.SIGTERM)
        self.assertFalse(filename.exists())
        self.assertEqual(logfile.read_text(), "worker history")
        self.assertEqual(self.config.read_text(), "{}")

    def test_mode_change_requires_explicit_restart(self):
        _, state = self.record(observe=True)
        with patch.object(edge.shutil, "which", return_value="node"), patch.object(edge, "owned_state", return_value=state), patch.object(edge.subprocess, "Popen") as popen:
            with self.assertRaisesRegex(edge.network.NetworkError, "use restart"):
                edge.start_nodes(self.config, [self.node], observe=False)
        popen.assert_not_called()

    def test_failed_start_rolls_back_only_new_workers(self):
        old = {"id": "AlreadyRunning"}
        _, state = self.record()
        process = Mock(pid=12345)
        process.poll.return_value = None
        with patch.object(edge.shutil, "which", return_value="node"), patch.object(edge, "owned_state", side_effect=[state, None, state, None]), patch.object(edge.network, "process_info", return_value=self.process()), patch.object(edge.subprocess, "Popen", return_value=process), patch.object(edge.time, "sleep"), patch.object(edge, "stop_node") as stop:
            with self.assertRaisesRegex(edge.network.NetworkError, "worker exited"):
                edge.start_nodes(self.config, [old, self.node])
        stop.assert_called_once_with(self.config, self.node)


if __name__ == "__main__":
    unittest.main()
