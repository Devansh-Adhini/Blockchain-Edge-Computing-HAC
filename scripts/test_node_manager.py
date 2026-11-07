"""Offline membership failure/recovery tests; never launch a node or vote on a chain."""
import copy
import json
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch

import node_manager as manager


class NodeLifecycleTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.root = Path(self.temp.name).resolve()
        self.runtime = self.root / ".runtime/hac"
        self.runtime.mkdir(parents=True)
        self.filename = self.root / "network.json"
        self.config = {"chainId": 1337, "nodes": []}
        for index in range(6):
            directory = self.root / "Blockchain" / f"node{index+1}"
            (directory / "data").mkdir(parents=True)
            self.config["nodes"].append({"id": f"node{index+1}", "address": "0x" + str(index+1) * 40,
                "level": index, "dataDir": str(directory / "data"), "keyFile": str(directory / "data/key"),
                "cryptoKeyDir": str(directory / "crypto"), "p2pPort": 31303+index,
                "rpcUrl": f"http://127.0.0.1:{18545+index}", "wsUrl": f"ws://127.0.0.1:{19545+index}"})
        self.filename.write_text(json.dumps(self.config))
        for module, name, value in [(manager, "ROOT", self.root), (manager.network, "ROOT", self.root),
                                     (manager.network, "RUNTIME", self.runtime)]:
            fixture_patch = patch.object(module, name, value)
            fixture_patch.start()
            self.addCleanup(fixture_patch.stop)
        self.target = self.config["nodes"][-1]
        self.validators = {node["address"].lower() for node in self.config["nodes"]}

    def test_validators_require_matching_genesis_not_only_same_chain_id(self):
        def rpc(node, method, params=None):
            if method == "eth_chainId":
                return "0x539"
            if method == "qbft_getValidatorsByBlockNumber":
                return list(self.validators)
            return {"hash": "other" if node["id"] == "node2" else "genesis"}
        with patch.object(manager.network, "rpc", side_effect=rpc):
            with self.assertRaisesRegex(manager.network.NetworkError, "genesis hashes disagree"):
                manager.validator_snapshot(self.config)

    def test_accepted_rpc_votes_do_not_prove_membership(self):
        before = self.validators - {self.target["address"].lower()}
        with patch.object(manager, "validator_snapshot", return_value=(before, self.config["nodes"][:-1])), \
                patch.object(manager.network, "rpc", return_value=True) as rpc, \
                patch.object(manager.time, "monotonic", side_effect=[0, 2]):
            with self.assertRaisesRegex(manager.network.NetworkError, "votes remain pending"):
                manager.change_membership(self.config, self.target, True, 1)
        self.assertTrue(all(entry.args[1] == "qbft_proposeValidatorVote" for entry in rpc.call_args_list))

    def test_membership_success_requires_observed_set_and_discards_votes(self):
        before = self.validators - {self.target["address"].lower()}
        voters = self.config["nodes"][:-1]
        with patch.object(manager, "validator_snapshot", side_effect=[(before, voters), (self.validators, voters)]), \
                patch.object(manager.network, "rpc", return_value=True) as rpc:
            manager.change_membership(self.config, self.target, True, 1)
        self.assertEqual([entry.args[1] for entry in rpc.call_args_list],
                         ["qbft_proposeValidatorVote"] * 5 + ["qbft_discardValidatorVote"] * 5)

    def test_delete_refuses_to_reduce_validators_below_four_before_hac_mutation(self):
        four = set(list(self.validators - {self.target["address"].lower()})[:3]) | {self.target["address"].lower()}
        with patch.object(manager.network, "load_config", return_value=self.config), \
                patch.object(manager, "validator_snapshot", return_value=(four, self.config["nodes"][:3])), \
                patch.object(manager, "agent") as agent:
            with self.assertRaisesRegex(manager.network.NetworkError, "at least four"):
                manager.delete_node(self.filename, self.target["id"], 1)
        agent.assert_not_called()

    def test_delete_never_stops_a_node_when_hac_retirement_is_not_final(self):
        with patch.object(manager.network, "load_config", return_value=self.config), \
                patch.object(manager, "validator_snapshot", return_value=(self.validators, self.config["nodes"])), \
                patch.object(manager, "agent", side_effect=[{"deleted": False}, None, {"deleted": False}]), \
                patch.object(manager, "change_membership") as membership, \
                patch.object(manager.network, "stop_node") as stop:
            with self.assertRaisesRegex(manager.network.NetworkError, "not final"):
                manager.delete_node(self.filename, self.target["id"], 1)
        membership.assert_not_called()
        stop.assert_not_called()

    def test_delete_never_stops_a_node_when_validator_removal_is_pending(self):
        with patch.object(manager.network, "load_config", return_value=self.config), \
                patch.object(manager, "validator_snapshot", return_value=(self.validators, self.config["nodes"])), \
                patch.object(manager, "agent", return_value={"deleted": True}), \
                patch.object(manager, "change_membership", side_effect=manager.network.NetworkError("pending")), \
                patch.object(manager.network, "stop_node") as stop, patch.object(manager.edge, "stop_node") as worker_stop:
            with self.assertRaisesRegex(manager.network.NetworkError, "pending"):
                manager.delete_node(self.filename, self.target["id"], 1)
        stop.assert_not_called()
        worker_stop.assert_not_called()
        state = json.loads(next((self.runtime / "membership").rglob("delete-*.json")).read_text())
        self.assertEqual(state["phases"], ["hac-retirement-confirmed"])

    def test_resumed_retirement_confirms_membership_before_stop_and_keeps_config_history(self):
        events = []
        with patch.object(manager.network, "load_config", return_value=self.config), \
                patch.object(manager, "validator_snapshot", return_value=(self.validators, self.config["nodes"])), \
                patch.object(manager, "agent", return_value={"deleted": True}) as agent, \
                patch.object(manager, "change_membership", side_effect=lambda *args: events.append("membership")), \
                patch.object(manager.edge, "stop_node", side_effect=lambda *args: events.append("worker-stop")), \
                patch.object(manager.network, "stop_node", side_effect=lambda *args: events.append("validator-stop")), \
                patch.object(manager, "replace_configuration", side_effect=lambda filename, value, config: events.append(value)):
            manager.delete_node(self.filename, self.target["id"], 1)
        self.assertEqual(events[:3], ["membership", "worker-stop", "validator-stop"])
        self.assertTrue(events[3]["nodes"][-1]["retired"])
        self.assertEqual(len(events[3]["nodes"]), 6)
        self.assertEqual(agent.call_count, 1)  # already retired; no repeat on-chain transaction

    def test_config_reload_restarts_only_managed_workers_preserving_mode(self):
        worker = self.config["nodes"][0]
        with patch.object(manager, "managed_workers", return_value=[(worker, True)]), \
                patch.object(manager.edge, "stop_node") as stop, \
                patch.object(manager.edge, "start_nodes") as start, \
                patch.object(manager.network, "load_config", return_value=self.config):
            manager.replace_configuration(self.filename, self.config, self.config)
        stop.assert_called_once_with(self.filename, worker)
        start.assert_called_once_with(self.filename, [worker], True)

    def test_preparation_rejects_existing_directory_and_identity_reuse(self):
        directory = self.root / "Blockchain/node7"
        directory.mkdir()
        with self.assertRaisesRegex(manager.network.NetworkError, "already exists"):
            manager.reserve_node(self.filename, "node7", 1, self.config, {})
        with self.assertRaisesRegex(manager.network.NetworkError, "another configured identity"):
            manager.reserve_node(self.filename, "node1", 0, self.config, {})

    def test_all_selection_excludes_joining_and_retired_but_retains_explicit_lookup(self):
        config = copy.deepcopy(self.config)
        config["nodes"][0]["joining"] = True
        config["nodes"][1]["retired"] = True
        self.assertEqual(len(manager.network.select_nodes(config, "all")), 4)
        self.assertEqual(manager.network.select_nodes(config, "node2")[0]["id"], "node2")

    def test_interrupted_metadata_temporary_does_not_block_or_override_retry(self):
        orphan = self.filename.with_name(self.filename.name + ".previous.new")
        orphan.write_text("partial interrupted metadata")
        manager.atomic_json(self.filename, {"resumed": True})
        self.assertEqual(json.loads(self.filename.read_text()), {"resumed": True})
        self.assertEqual(orphan.read_text(), "partial interrupted metadata")

    def test_system_failure_rolls_back_only_processes_it_started(self):
        config = {**self.config, "nodes": self.config["nodes"][:2]}
        def existing(node):
            return {"pid": 7} if node["id"] == "node1" else None
        with patch.object(manager.network, "load_config", return_value=config), \
                patch.object(manager.network, "owned_state", side_effect=existing), \
                patch.object(manager.edge, "owned_state", side_effect=lambda filename, node: existing(node)), \
                patch.object(manager.network, "start_nodes"), \
                patch.object(manager, "agent", side_effect=manager.network.NetworkError("registration failed")), \
                patch.object(manager.edge, "stop_node") as worker_stop, \
                patch.object(manager.network, "stop_node") as stop:
            with self.assertRaisesRegex(manager.network.NetworkError, "registration failed"):
                manager.system(self.filename, "up", False, 1)
        stop.assert_called_once_with(config["nodes"][1])
        worker_stop.assert_called_once_with(self.filename, config["nodes"][1])

    def test_system_shutdown_includes_pending_joining_nodes(self):
        config = copy.deepcopy(self.config)
        config["nodes"][-1]["joining"] = True
        with patch.object(manager.network, "load_config", return_value=config), \
                patch.object(manager.edge, "stop_node") as worker_stop, \
                patch.object(manager.network, "stop_node") as stop:
            manager.system(self.filename, "down", False, 1)
        self.assertEqual(stop.call_count, 6)
        stop.assert_any_call(config["nodes"][-1])
        self.assertEqual(worker_stop.call_count, 6)

    def test_existing_deployment_is_reused_without_overwriting_chain_domain(self):
        suffix = manager.hashlib.sha256(str(self.filename).encode()).hexdigest()[:12]
        address = "0x" + "a" * 40
        path = self.runtime / f"deployment-{suffix}.json"
        path.write_text(json.dumps({"chainId": 1337, "genesisHash": "genesis", "address": address}))
        original = path.read_bytes()
        with patch.object(manager.network, "rpc", side_effect=[{"hash": "genesis"}, "0x6060"]):
            self.assertEqual(manager.existing_deployment(self.filename, self.config, self.target), address)
        self.assertEqual(path.read_bytes(), original)
        with patch.object(manager.network, "rpc", return_value={"hash": "different"}):
            with self.assertRaisesRegex(manager.network.NetworkError, "another chain"):
                manager.existing_deployment(self.filename, self.config, self.target)
        self.assertEqual(path.read_bytes(), original)

    def test_completed_admission_cannot_change_level_or_reactivate_retired_identity(self):
        path, state = manager.journal_for(self.filename, "add", self.target["id"])
        state.update(address=self.target["address"], phases=["complete"])
        manager.atomic_json(path, state)
        with patch.object(manager.network, "load_config", return_value=self.config):
            with self.assertRaisesRegex(manager.network.NetworkError, "Completed admission"):
                manager.add_node(self.filename, self.target["id"], self.target["level"] + 1, 1)
            self.target["retired"] = True
            with self.assertRaisesRegex(manager.network.NetworkError, "Completed admission"):
                manager.add_node(self.filename, self.target["id"], self.target["level"], 1)


if __name__ == "__main__":
    unittest.main()
