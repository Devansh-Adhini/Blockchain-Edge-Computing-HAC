#!/usr/bin/env python3
"""JSON-over-stdin bridge to the existing local P-256 / AES-GCM engine.

Only a command name belongs in argv. Private material travels through pipes and
is returned only to the calling process, never printed as diagnostic output.
"""
import json
import os
import sys
import tempfile
from pathlib import Path

ENGINE_DIR = Path(__file__).resolve().parent.parent / "crypto-engine"
sys.path.insert(0, str(ENGINE_DIR))

from aes_gcm import aes_gcm_encrypt, aes_gcm_decrypt
from ecc_elgamal import ecc_encrypt, ecc_decrypt, load_private_from_scalar_hex
from edge_ops import make_edge_add_payload, decode_edge_add_payload_for_target
from key_manager import epoch_keystore_dir, load_node_keys, load_or_create_node_keys


def from_hex(value):
    if not isinstance(value, str):
        raise ValueError("Expected hexadecimal text")
    return bytes.fromhex(value[2:] if value.startswith("0x") else value)


def pack_ecc(package):
    return (package["ephemeral_pub"] + package["nonce"] + package["ciphertext"]).hex()


def unpack_ecc(value):
    raw = from_hex(value)
    if len(raw) != 125:
        raise ValueError("Invalid encrypted key offer length")
    return {"ephemeral_pub": raw[:65], "nonce": raw[65:77], "ciphertext": raw[77:]}


def own_keys(request):
    directory = epoch_keystore_dir(request["entityId"], request.get("keystoreDir"), request.get("keyEpoch", 0))
    return load_node_keys(request["entityId"], directory)


def derive_key(request):
    edges = request.get("edges")
    if not isinstance(edges, list) or not edges:
        raise ValueError("A nonempty authorized path is required")
    key = from_hex(own_keys(request)["ek_hex"])
    for edge in edges:
        if not isinstance(edge, dict):
            raise ValueError("Invalid path edge")
        label = from_hex(edge["e_under"])
        if len(label) != 60:
            raise ValueError("Invalid encrypted key label length")
        key = aes_gcm_decrypt(key, label[:12], label[12:])
        if len(key) != 32:
            raise ValueError("Invalid derived encryption key")
    return key


def write_file_exclusive(output_path, data):
    """Publish a complete private file atomically, without replacing anything."""
    output = Path(output_path)
    temporary = None
    try:
        with tempfile.NamedTemporaryFile(prefix=".hac-output-", dir=output.parent, delete=False) as handle:
            temporary = Path(handle.name)
            handle.write(data)
            handle.flush()
            os.fsync(handle.fileno())
        # Linking within one directory is atomic and fails if output exists.
        # Do not fall back to rename/replace: those can overwrite user files.
        os.link(temporary, output)
    finally:
        if temporary is not None:
            temporary.unlink(missing_ok=True)
    return {"outputPath": str(output)}


def dispatch(command, request):
    if not isinstance(request, dict):
        raise ValueError("Expected a JSON object")
    if command == "keygen":
        if request.get("keyEpoch", 0) != 0 or type(request.get("keyEpoch", 0)) is not int:
            raise ValueError("Use prepare_epoch to stage a new key epoch")
        data = load_or_create_node_keys(request["entityId"], request.get("keystoreDir"), request.get("skiHex"))
        return {"privHex": data["priv_scalar_hex"], "pubHex": data["pub_hex"], "ekHex": data["ek_hex"]}
    if command == "prepare_epoch":
        epoch = request["keyEpoch"]
        directory = epoch_keystore_dir(request["entityId"], request.get("keystoreDir"), epoch)
        if epoch == 0:
            raise ValueError("Initial keys use keygen; staged epochs must be positive")
        data = load_or_create_node_keys(request["entityId"], directory)
        return {"pubHex": data["pub_hex"]}
    if command == "public_key":
        return {"pubHex": own_keys(request)["pub_hex"]}
    if command == "make_payload":
        # Historical low-level API. New nodes use offer/label instead, to keep
        # the authorizer's key out of ciphertext decryptable by the resource.
        return make_edge_add_payload(request["fromId"], from_hex(request["toPubHex"]),
                                     from_hex(request["ekFromHex"]), from_hex(request["ekToHex"]))
    if command == "decode_payload":
        private = load_private_from_scalar_hex(request["recipientPrivHex"])
        parent, child = decode_edge_add_payload_for_target(private, request["payload"])
        return {"ekFromHex": parent.hex(), "ekToHex": child.hex()}
    if command == "offer":
        data = own_keys(request)
        package = ecc_encrypt(from_hex(request["recipientPubHex"]), from_hex(data["ek_hex"]))
        offer = pack_ecc(package)
        return {"offerHex": offer, "enc_pk_to": offer}
    if command == "label":
        data = own_keys(request)
        private = load_private_from_scalar_hex(data["priv_scalar_hex"])
        offer_hex = request["offerHex"]
        resource_key = ecc_decrypt(private, unpack_ecc(offer_hex))
        if len(resource_key) != 32:
            raise ValueError("Invalid offered encryption key")
        nonce, ciphertext = aes_gcm_encrypt(from_hex(data["ek_hex"]), resource_key)
        # Retain the offer to the authorizer, rather than wrapping the
        # authorizer EK to a lower-authority node as the historical demo did.
        return {"enc_pk_to": from_hex(offer_hex).hex(), "e_under": (nonce + ciphertext).hex()}
    if command == "derive":
        return {"ekHex": derive_key(request).hex()}
    if command == "encrypt_file":
        key = from_hex(own_keys(request)["ek_hex"])
        plaintext = Path(request["inputPath"]).read_bytes()
        nonce, ciphertext = aes_gcm_encrypt(key, plaintext)
        return write_file_exclusive(request["outputPath"], nonce + ciphertext)
    if command == "decrypt_file":
        key = derive_key(request) if "edges" in request else from_hex(own_keys(request)["ek_hex"])
        encrypted = Path(request["inputPath"]).read_bytes()
        if len(encrypted) < 28:
            raise ValueError("Invalid encrypted file length")
        plaintext = aes_gcm_decrypt(key, encrypted[:12], encrypted[12:])
        # Authentication completes before a plaintext output is even staged.
        return write_file_exclusive(request["outputPath"], plaintext)
    raise ValueError("Unknown crypto command")


def main():
    try:
        if len(sys.argv) != 2:
            raise ValueError("Expected one command name")
        request = json.load(sys.stdin)
        result = dispatch(sys.argv[1], request)
        sys.stdout.write(json.dumps(result))
        return 0
    except Exception:
        # Exception details may contain secret input or file contents.
        sys.stderr.write("Crypto operation failed: invalid request, key material, or ciphertext.\n")
        return 1


if __name__ == "__main__":
    sys.exit(main())
