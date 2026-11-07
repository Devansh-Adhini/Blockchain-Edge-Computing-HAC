# key_manager.py
import os, json, re, tempfile
from pathlib import Path
from typing import Tuple
from hash_module import sha256
from ecc_elgamal import generate_keypair, pubkey_bytes_from_private, load_private_from_scalar_hex
from cryptography.hazmat.primitives.kdf.hkdf import HKDF
from cryptography.hazmat.primitives import hashes

# === CONFIG ===
KEYSTORE_DIR = "keys"

# Optional: map role → Ethereum address for convenience
ROLE_TO_ADDR = {
    "Director": "0x4BdbbFD674ee2ed57db4D058Ed5cA04B858EF461",
    "Professor1": "0x8E6410E5c1c433D9C545025d7bD21F780605C81f",
    "Professor2": "0x08F20e403B2813A326221781D4420242a5DB452b",
    "Student1": "0x6681D6eB6128F6Ef8E0792Ca53271F7a5c84873B",
    "Student2": "0x733123064C38bfB70F939f4763e359E0d512b9bA",
    "Student3": "0xCf9d739f438C36bD6E769595cDF4794dc84996C3"
}

# === CORE HELPERS ===

def ensure_keystore_dir():
    os.makedirs(KEYSTORE_DIR, exist_ok=True)

def resolve_entity_filename(entity_id: str) -> str:
    """
    Determine which keystore file to load:
    - If entity_id is a role name, use ROLE_TO_ADDR mapping.
    - If entity_id is already an Ethereum address (starts with 0x), use directly.
    """
    if not entity_id.startswith("0x"):
        # convert role name to its Ethereum address
        addr = ROLE_TO_ADDR.get(entity_id)
        if not addr:
            raise FileNotFoundError(f"No address mapping found for entity '{entity_id}' in ROLE_TO_ADDR")
        filename = f"{addr}.json"
    else:
        filename = f"{entity_id}.json"

    return os.path.join(KEYSTORE_DIR, filename)

def save_entity_keys(entity_id: str, priv_obj, pub_bytes: bytes, ek: bytes):
    ensure_keystore_dir()
    path = resolve_entity_filename(entity_id)
    priv_num = priv_obj.private_numbers().private_value
    data = {
        "entity_id": entity_id,
        "priv_scalar_hex": format(priv_num, "x"),
        "pub_hex": pub_bytes.hex(),
        "ek_hex": ek.hex()
    }
    with open(path, "w") as f:
        json.dump(data, f, indent=2)
    print(f"✅ Saved keys for {entity_id} → {path}")

def load_entity_keys(entity_id: str):
    path = resolve_entity_filename(entity_id)
    with open(path, "r") as f:
        data = json.load(f)
    return data

def derive_ek_from_ski(ski_hex: str, entity_id: str, length: int = 32) -> bytes:
    d = int(ski_hex, 16)
    raw = d.to_bytes((d.bit_length() + 7) // 8, byteorder="big")
    info = entity_id.encode() + b":ek"
    hkdf = HKDF(algorithm=hashes.SHA256(), length=length, salt=None, info=info)
    return hkdf.derive(raw)

def keygen_from_user_ski(entity_id: str, ski_hex: str = None) -> Tuple:
    if ski_hex:
        priv = load_private_from_scalar_hex(ski_hex)
        pub_bytes = pubkey_bytes_from_private(priv)
        ek = derive_ek_from_ski(ski_hex, entity_id)
    else:
        priv, pub_bytes = generate_keypair()
        ek = os.urandom(32)
    return priv, pub_bytes, ek

def export_pub_hex(pub_bytes: bytes) -> str:
    return pub_bytes.hex()


def node_key_path(entity_id: str, keystore_dir=None) -> Path:
    """Resolve a node identity without allowing filenames to escape its keystore."""
    if not isinstance(entity_id, str) or not entity_id:
        raise ValueError("A node identity is required")
    identity = ROLE_TO_ADDR.get(entity_id, entity_id)
    if identity.startswith("0x"):
        if not re.fullmatch(r"0x[0-9a-fA-F]{40}", identity):
            raise ValueError("Invalid node address")
        filename = identity.lower() + ".json"
    elif (keystore_dir is not None
          and re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9_-]{0,63}", identity)
          and not re.fullmatch(r"(?i:CON|PRN|AUX|NUL|COM[1-9]|LPT[1-9])", identity)):
        filename = identity + ".json"
    else:
        raise ValueError("Use a node address, or a safe node ID with an explicit keystore directory")
    directory = Path(keystore_dir if keystore_dir is not None else KEYSTORE_DIR)
    # Existing research keystores used checksum-cased address filenames.
    if identity.startswith("0x") and directory.is_dir():
        matches = [path for path in directory.iterdir() if path.name.lower() == filename]
        if len(matches) > 1:
            raise ValueError("Multiple keystore files exist for this node")
        if matches:
            return matches[0]
    return directory / filename


def epoch_keystore_dir(entity_id: str, keystore_dir=None, key_epoch=0):
    """Select immutable local key material for a blockchain key epoch."""
    if type(key_epoch) is not int or key_epoch < 0:
        raise ValueError("Key epoch must be a nonnegative integer")
    base_key = node_key_path(entity_id, keystore_dir)
    if key_epoch == 0:
        return keystore_dir
    identity = ROLE_TO_ADDR.get(entity_id, entity_id)
    if identity.startswith("0x"):
        identity = identity.lower()
    return base_key.parent / ".epochs" / identity / str(key_epoch)


def validate_node_keys(data: dict, entity_id: str) -> dict:
    """Reject corrupt/mismatched material before publishing a public key."""
    if not isinstance(data, dict):
        raise ValueError("Invalid node keystore")
    try:
        private = load_private_from_scalar_hex(data["priv_scalar_hex"])
        public = bytes.fromhex(data["pub_hex"])
        encryption_key = bytes.fromhex(data["ek_hex"])
    except (KeyError, TypeError, ValueError):
        raise ValueError("Invalid node key material") from None
    if pubkey_bytes_from_private(private) != public or len(encryption_key) != 32:
        raise ValueError("Inconsistent node key material")
    stored_id = data.get("entity_id")
    requested = ROLE_TO_ADDR.get(entity_id, entity_id)
    stored = ROLE_TO_ADDR.get(stored_id, stored_id) if isinstance(stored_id, str) else None
    if requested.startswith("0x"):
        matches = isinstance(stored, str) and stored.lower() == requested.lower()
    else:
        matches = stored == requested
    if not matches:
        raise ValueError("Keystore identity does not match the requested node")
    return data


def load_node_keys(entity_id: str, keystore_dir=None) -> dict:
    path = node_key_path(entity_id, keystore_dir)
    if path.is_symlink():
        raise ValueError("Node keystore cannot be a symbolic link")
    with path.open("r", encoding="utf-8") as handle:
        return validate_node_keys(json.load(handle), entity_id)


def load_or_create_node_keys(entity_id: str, keystore_dir=None, ski_hex=None) -> dict:
    """Load existing identity, or exclusively create it; never rotate on startup."""
    path = node_key_path(entity_id, keystore_dir)
    try:
        data = load_node_keys(entity_id, keystore_dir)
    except FileNotFoundError:
        private, public, encryption_key = keygen_from_user_ski(entity_id, ski_hex)
        data = {
            "entity_id": entity_id,
            "priv_scalar_hex": format(private.private_numbers().private_value, "064x"),
            "pub_hex": public.hex(),
            "ek_hex": encryption_key.hex(),
        }
        path.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
        temporary = None
        try:
            # A crash before publication leaves no partially written identity.
            # NamedTemporaryFile creates owner-only files where supported.
            with tempfile.NamedTemporaryFile(mode="w", encoding="utf-8", prefix=".hac-keys-",
                                             dir=path.parent, delete=False) as handle:
                temporary = Path(handle.name)
                json.dump(data, handle, indent=2)
                handle.flush()
                os.fsync(handle.fileno())
            try:
                os.link(temporary, path)
            except FileExistsError:
                data = load_node_keys(entity_id, keystore_dir)
        finally:
            if temporary is not None:
                temporary.unlink(missing_ok=True)
    if ski_hex is not None:
        requested_private = load_private_from_scalar_hex(ski_hex)
        if pubkey_bytes_from_private(requested_private).hex() != data["pub_hex"]:
            raise ValueError("Existing identity does not match the supplied private scalar")
    return validate_node_keys(data, entity_id)


if __name__ == "__main__":
    import argparse, sys
    parser = argparse.ArgumentParser(description="Return public key hex for an entity")
    parser.add_argument("--entity", required=True, help="Entity ID (role name or Ethereum address)")
    parser.add_argument("--ski", help="Optional SKI hex to deterministically derive key")
    args = parser.parse_args()

    try:
        data = load_or_create_node_keys(args.entity, ski_hex=args.ski)
        print(data["pub_hex"])
    except Exception as e:
        print(f"❌ error: {e}", file=sys.stderr)
        sys.exit(1)
