"""Local bridge tests use isolated temporary keystores, never repository keys."""
import importlib.util
from concurrent.futures import ThreadPoolExecutor
import json
import os
from pathlib import Path
import shutil
import subprocess
import sys
import tempfile
import unittest

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "crypto-engine"))
SPEC = importlib.util.spec_from_file_location("crypto_bridge", ROOT / "agent" / "crypto_engine_wrapper.py")
BRIDGE = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(BRIDGE)

from cryptography.exceptions import InvalidTag
from ecc_elgamal import ecc_decrypt, load_private_from_scalar_hex
from key_manager import epoch_keystore_dir, load_node_keys, load_or_create_node_keys, node_key_path


class CryptoBridgeTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.directory = Path(self.temp.name)

    def node(self, name):
        request = {"entityId": name, "keystoreDir": str(self.directory / name)}
        return request, BRIDGE.dispatch("keygen", request)

    def edge(self, resource_request, authorizer_request, authorizer_keys):
        offer = BRIDGE.dispatch("offer", {**resource_request, "recipientPubHex": authorizer_keys["pubHex"]})
        return BRIDGE.dispatch("label", {**authorizer_request, "offerHex": offer["offerHex"]})

    def test_keygen_reuses_existing_material_without_rewriting(self):
        request, first = self.node("N1")
        path = node_key_path(request["entityId"], request["keystoreDir"])
        before = path.read_bytes()
        second = BRIDGE.dispatch("keygen", request)
        self.assertEqual(first, second)
        self.assertEqual(before, path.read_bytes())
        self.assertEqual({"pubHex": first["pubHex"]}, BRIDGE.dispatch("public_key", request))

    def test_rejects_traversal_and_unsafe_node_ids(self):
        for identity in ("../N1", "..\\N1", "N1/child", "N1;echo", "", "0x123", "CON", "com1", "LPT9"):
            with self.subTest(identity=identity), self.assertRaises(ValueError):
                load_or_create_node_keys(identity, self.directory)
        with self.assertRaises(ValueError):
            load_or_create_node_keys("N1")
        self.assertEqual([], list(self.directory.iterdir()))

    def test_does_not_replace_corrupted_or_different_identity_keys(self):
        request, _ = self.node("N1")
        path = node_key_path(request["entityId"], request["keystoreDir"])
        data = json.loads(path.read_text())
        data["entity_id"] = "another-node"
        path.write_text(json.dumps(data))
        before = path.read_bytes()
        with self.assertRaises(ValueError):
            BRIDGE.dispatch("keygen", request)
        self.assertEqual(before, path.read_bytes())

    def test_rejects_private_public_mismatch(self):
        request, _ = self.node("N1")
        _, other = self.node("N2")
        path = node_key_path(request["entityId"], request["keystoreDir"])
        data = json.loads(path.read_text())
        data["pub_hex"] = other["pubHex"]
        path.write_text(json.dumps(data))
        with self.assertRaises(ValueError):
            load_node_keys(request["entityId"], request["keystoreDir"])

    def test_supplied_scalar_cannot_replace_an_existing_identity(self):
        request, _ = self.node("N1")
        path = node_key_path(request["entityId"], request["keystoreDir"])
        before = path.read_bytes()
        with self.assertRaises(ValueError):
            BRIDGE.dispatch("keygen", {**request, "skiHex": "01"})
        self.assertEqual(before, path.read_bytes())

    def test_existing_checksum_address_filename_is_loaded(self):
        address = "0x" + "aB" * 20
        keys = load_or_create_node_keys(address, self.directory)
        canonical = node_key_path(address, self.directory)
        existing = self.directory / (address + ".json")
        # On Windows the rename only changes filename casing.
        canonical.rename(existing)
        self.assertEqual(keys, load_or_create_node_keys(address.lower(), self.directory))
        self.assertEqual(1, len(list(self.directory.iterdir())))

    def test_staged_epoch_is_random_persistent_and_preserves_previous_keys(self):
        request, initial = self.node("N1")
        initial_path = node_key_path("N1", request["keystoreDir"])
        original = initial_path.read_bytes()
        staged_request = {**request, "keyEpoch": 1}
        staged = BRIDGE.dispatch("prepare_epoch", staged_request)
        self.assertEqual({"pubHex"}, set(staged))
        self.assertNotEqual(initial["pubHex"], staged["pubHex"])
        epoch_dir = epoch_keystore_dir("N1", request["keystoreDir"], 1)
        epoch_path = node_key_path("N1", epoch_dir)
        staged_bytes = epoch_path.read_bytes()
        staged_keys = load_node_keys("N1", epoch_dir)
        self.assertNotEqual(initial["ekHex"], staged_keys["ek_hex"])
        self.assertEqual(staged, BRIDGE.dispatch("prepare_epoch", staged_request))
        self.assertEqual(staged_bytes, epoch_path.read_bytes())
        self.assertEqual(original, initial_path.read_bytes())
        self.assertEqual(staged, BRIDGE.dispatch("public_key", staged_request))
        newer = BRIDGE.dispatch("prepare_epoch", {**request, "keyEpoch": 2})
        self.assertNotEqual(staged["pubHex"], newer["pubHex"])
        self.assertEqual(staged_bytes, epoch_path.read_bytes())

    def test_concurrent_epoch_preparation_publishes_one_complete_identity(self):
        request = {"entityId": "N1", "keystoreDir": str(self.directory), "keyEpoch": 1}
        with ThreadPoolExecutor(max_workers=4) as pool:
            prepared = list(pool.map(lambda _: BRIDGE.dispatch("prepare_epoch", request), range(8)))
        self.assertTrue(all(value == prepared[0] for value in prepared))
        self.assertEqual(prepared[0], BRIDGE.dispatch("public_key", request))
        epoch_dir = epoch_keystore_dir("N1", self.directory, 1)
        self.assertEqual(["N1.json"], [path.name for path in epoch_dir.iterdir()])

    def test_key_epochs_are_validated_and_initial_keys_are_not_staged(self):
        request, _ = self.node("N1")
        for epoch in (-1, "1", 1.5, True, None):
            with self.subTest(epoch=epoch), self.assertRaises(ValueError):
                BRIDGE.dispatch("prepare_epoch", {**request, "keyEpoch": epoch})
            with self.subTest(epoch=epoch), self.assertRaises(ValueError):
                BRIDGE.dispatch("public_key", {**request, "keyEpoch": epoch})
        with self.assertRaises(ValueError):
            BRIDGE.dispatch("prepare_epoch", {**request, "keyEpoch": 0})
        with self.assertRaises(ValueError):
            BRIDGE.dispatch("keygen", {**request, "keyEpoch": 1})
        with self.assertRaises(FileNotFoundError):
            BRIDGE.dispatch("public_key", {**request, "keyEpoch": 99})

    def test_epoch_specific_offers_and_derivation_require_matching_keys(self):
        parent_request, _ = self.node("N1")
        child_request, _ = self.node("N2")
        parent_epoch = {**parent_request, "keyEpoch": 1}
        child_epoch = {**child_request, "keyEpoch": 1}
        parent = BRIDGE.dispatch("prepare_epoch", parent_epoch)
        BRIDGE.dispatch("prepare_epoch", child_epoch)
        edge = self.edge(child_epoch, parent_epoch, parent)
        expected = load_node_keys("N2", epoch_keystore_dir("N2", child_request["keystoreDir"], 1))["ek_hex"]
        self.assertEqual(expected, BRIDGE.dispatch("derive", {**parent_epoch, "edges": [edge]})["ekHex"])
        with self.assertRaises(InvalidTag):
            BRIDGE.dispatch("derive", {**parent_request, "edges": [edge]})
        with self.assertRaises(InvalidTag):
            BRIDGE.dispatch("label", {**parent_request, "offerHex": edge["enc_pk_to"]})

    def test_old_and_new_epoch_keys_cannot_decrypt_each_others_files(self):
        request, _ = self.node("N1")
        epoch_request = {**request, "keyEpoch": 1}
        BRIDGE.dispatch("prepare_epoch", epoch_request)
        plaintext = self.directory / "message.txt"
        plaintext.write_bytes(b"Private data protected under an epoch")
        old_file = self.directory / "old.enc"
        new_file = self.directory / "new.enc"
        for version_request, encrypted in ((request, old_file), (epoch_request, new_file)):
            BRIDGE.dispatch("encrypt_file", {**version_request, "inputPath": str(plaintext), "outputPath": str(encrypted)})
        for wrong_keys, encrypted, output_name in ((request, new_file, "revoked.txt"), (epoch_request, old_file, "newly-authorized.txt")):
            output = self.directory / output_name
            with self.assertRaises(InvalidTag):
                BRIDGE.dispatch("decrypt_file", {**wrong_keys, "inputPath": str(encrypted), "outputPath": str(output)})
            self.assertFalse(output.exists())
        restored = self.directory / "restored.txt"
        BRIDGE.dispatch("decrypt_file", {**epoch_request, "inputPath": str(new_file), "outputPath": str(restored)})
        self.assertEqual(plaintext.read_bytes(), restored.read_bytes())

    def test_file_decryption_uses_derived_key_and_preserves_outputs_on_failure(self):
        parent_request, parent = self.node("N1")
        child_request, _ = self.node("N2")
        edge = self.edge(child_request, parent_request, parent)
        plaintext = self.directory / "message.txt"
        plaintext.write_bytes(b"Hierarchically authorized content")
        encrypted = self.directory / "message.enc"
        output = self.directory / "decrypted.txt"
        BRIDGE.dispatch("encrypt_file", {**child_request, "inputPath": str(plaintext), "outputPath": str(encrypted)})
        decrypt = {**parent_request, "edges": [edge], "inputPath": str(encrypted), "outputPath": str(output)}
        BRIDGE.dispatch("decrypt_file", decrypt)
        self.assertEqual(plaintext.read_bytes(), output.read_bytes())
        original = output.read_bytes()
        with self.assertRaises(FileExistsError):
            BRIDGE.dispatch("decrypt_file", decrypt)
        self.assertEqual(original, output.read_bytes())
        with self.assertRaises(FileExistsError):
            BRIDGE.dispatch("encrypt_file", {**child_request, "inputPath": str(plaintext), "outputPath": str(encrypted)})
        tampered = bytearray(encrypted.read_bytes())
        tampered[-1] ^= 1
        encrypted.write_bytes(tampered)
        absent_output = self.directory / "tampered.txt"
        with self.assertRaises(InvalidTag):
            BRIDGE.dispatch("decrypt_file", {**decrypt, "outputPath": str(absent_output)})
        self.assertFalse(absent_output.exists())
        self.assertEqual([], list(self.directory.glob(".hac-output-*")))

    def test_downward_derivation_needs_only_root_private_material(self):
        root_request, root = self.node("N1")
        middle_request, middle = self.node("N2")
        leaf_request, leaf = self.node("N3")
        first = self.edge(middle_request, root_request, root)
        second = self.edge(leaf_request, middle_request, middle)
        # Remove all descendant private keystores before root derivation.
        node_key_path("N2", middle_request["keystoreDir"]).unlink()
        node_key_path("N3", leaf_request["keystoreDir"]).unlink()
        derived = BRIDGE.dispatch("derive", {**root_request, "edges": [first, second]})
        self.assertEqual(leaf["ekHex"], derived["ekHex"])

    def test_resource_cannot_decrypt_authorizer_offer_or_reverse_label(self):
        parent_request, parent = self.node("N1")
        child_request, child = self.node("N2")
        outsider_request, _ = self.node("N3")
        edge = self.edge(child_request, parent_request, parent)
        child_private = load_private_from_scalar_hex(child["privHex"])
        with self.assertRaises(InvalidTag):
            ecc_decrypt(child_private, BRIDGE.unpack_ecc(edge["enc_pk_to"]))
        for request in (child_request, outsider_request):
            with self.assertRaises(InvalidTag):
                BRIDGE.dispatch("derive", {**request, "edges": [edge]})

    def test_tampered_offers_labels_and_missing_paths_are_rejected(self):
        parent_request, parent = self.node("N1")
        child_request, _ = self.node("N2")
        edge = self.edge(child_request, parent_request, parent)
        for field, command in (("enc_pk_to", "label"), ("e_under", "derive")):
            raw = bytearray.fromhex(edge[field])
            raw[-1] ^= 1
            request = {**parent_request}
            if command == "label":
                request["offerHex"] = raw.hex()
            else:
                request["edges"] = [{"e_under": raw.hex()}]
            with self.assertRaises(InvalidTag):
                BRIDGE.dispatch(command, request)
        for edges in (None, [], "not-a-path", [{"e_under": "00"}]):
            with self.assertRaises(ValueError):
                BRIDGE.dispatch("derive", {**parent_request, "edges": edges})

    def test_subprocess_protocol_and_errors_do_not_log_request(self):
        request = {"entityId": "N1", "keystoreDir": str(self.directory)}
        success = subprocess.run([sys.executable, str(ROOT / "agent" / "crypto_engine_wrapper.py"), "keygen"],
                                 input=json.dumps(request), text=True, capture_output=True, check=True)
        self.assertEqual("", success.stderr)
        self.assertEqual({"privHex", "pubHex", "ekHex"}, set(json.loads(success.stdout)))
        secret_marker = "PRIVATE_MATERIAL_SHOULD_NOT_APPEAR"
        failure = subprocess.run([sys.executable, str(ROOT / "agent" / "crypto_engine_wrapper.py"), "label"],
                                 input=json.dumps({**request, "offerHex": secret_marker}),
                                 text=True, capture_output=True)
        self.assertNotEqual(0, failure.returncode)
        self.assertEqual("", failure.stdout)
        self.assertNotIn(secret_marker, failure.stderr)
        self.assertNotIn("Traceback", failure.stderr)

    @unittest.skipUnless(shutil.which("node"), "Node.js is not installed")
    def test_javascript_bridge_operates_without_shell_or_working_directory_dependency(self):
        script = r"""
const fs = require('fs');
const path = require('path');
const assert = require('assert/strict');
const input = JSON.parse(fs.readFileSync(0, 'utf8'));
const {keygen, callCrypto} = require(input.module);
const parentRequest = {entityId: 'N1', keystoreDir: path.join(input.directory, 'parent')};
const childRequest = {entityId: 'N2', keystoreDir: path.join(input.directory, 'child')};
const parent = keygen('N1', null, parentRequest);
const child = keygen('N2', null, childRequest);
assert.deepEqual(parent, keygen('N1', null, parentRequest));
const offer = callCrypto('offer', {...childRequest, recipientPubHex: parent.pubHex});
const label = callCrypto('label', {...parentRequest, offerHex: offer.offerHex});
assert.equal(callCrypto('derive', {...parentRequest, edges: [label]}).ekHex, child.ekHex);
assert.throws(() => callCrypto('derive', {...childRequest, edges: [label]}), /Local crypto operation failed/);
assert.throws(() => callCrypto('keygen', {entityId: 'N1;echo PRIVATE_MARKER', keystoreDir: input.directory}), /Local crypto operation failed/);
process.stdout.write('ok');
"""
        request = {"module": str(ROOT / "agent" / "crypto" / "keys.js"), "directory": str(self.directory)}
        result = subprocess.run([shutil.which("node"), "--eval", script], input=json.dumps(request),
                                cwd=self.directory, env={**os.environ, "PYTHON_BIN": sys.executable},
                                text=True, capture_output=True)
        # Avoid assertion diagnostics that would echo subprocess private output.
        self.assertTrue(result.returncode == 0, "JavaScript crypto bridge integration failed")
        self.assertEqual("ok", result.stdout)
        self.assertEqual("", result.stderr)


if __name__ == "__main__":
    unittest.main()
