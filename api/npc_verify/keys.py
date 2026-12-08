"""Key management: Ed25519 signing keys with rotation history.

- Private keys live ONLY in files under keys_dir (chmod 600), never in the
  database and never in code. These are TEST keys for local development.
- Public keys + rotation history live in SQLite (key_registry table) and are
  published via GET /v1/keys so anyone can verify responses offline.
- Purposes: "api_signing" (signs every response) and "issuer"
  (signs attestations recorded via POST /v1/attestations).

Rotation: rotate() generates a fresh keypair, marks the old key retired
(with retired_at) instead of deleting it — old signatures stay verifiable.
"""
import base64
import os
import secrets
from datetime import datetime, timezone

from . import ed25519
from .models import utcnow_iso

PURPOSES = ("api_signing", "issuer")

# Signature algorithms (crypto-agility seam, roadmap P2-5, 2026-12-02).
# Ed25519 is the only implemented algorithm today. Records name the
# algorithm they were signed with (pact records carry it inside the
# signed payload as "sig_alg"; attestations carry it as a field), and
# verification dispatches on that name through this registry and fails
# closed on a name it does not know. A future algorithm (ML-DSA,
# FIPS 204) plugs in here, beside Ed25519, without touching record
# formats or re-signing history: old keys stay published with their
# algorithm labeled (see publish()), so old records verify forever
# under the algorithm they were minted with.
DEFAULT_ALGORITHM = "Ed25519"

_ALGORITHMS = {
    "Ed25519": (ed25519.sign, ed25519.verify),
}


def known_algorithm(name) -> bool:
    """True when `name` is an implemented signature algorithm."""
    return name in _ALGORITHMS

# Deployment-supplied signing keys (audit item D1): when BOTH of a
# purpose's environment variables are set, the deployment's key for
# that purpose is loaded from them instead of being generated or
# bundled, so the production seed never lives in a deploy artifact.
# The bundled/demo key stays published alongside it (see
# KeyRegistry.register_external_key). api_signing came first (v5.5);
# the issuer pair beside it is the Gate G2 cutover change (v6.6).
SIGNING_SEED_ENV = "NPC_SIGNING_SEED"
SIGNING_KEY_ID_ENV = "NPC_SIGNING_KEY_ID"
ISSUER_SEED_ENV = "NPC_ISSUER_SEED"
ISSUER_KEY_ID_ENV = "NPC_ISSUER_KEY_ID"


def _key_id(purpose: str) -> str:
    stamp = datetime.now(timezone.utc).strftime("%Y%m%d")
    rand = secrets.token_hex(3)
    return f"npc-{purpose}-{stamp}-{rand}"


def env_key(seed_env, key_id_env, env=None):
    """The deployment-supplied key named by an env pair, or None.

    Reads the seed variable (base64 of the 32-byte Ed25519 seed) and
    the key-id variable from `env` (default os.environ). Both or
    neither: a half-configured deployment raises ValueError, because
    silently falling back to a bundled key is exactly the failure D1
    exists to remove. The key id is restricted to alphanumerics,
    dash, and underscore, max 128 chars.
    """
    env = os.environ if env is None else env
    seed_b64 = (env.get(seed_env) or "").strip()
    key_id = (env.get(key_id_env) or "").strip()
    if not seed_b64 and not key_id:
        return None
    if not seed_b64 or not key_id:
        raise ValueError(
            f"{seed_env} and {key_id_env} must be "
            "set together (or both left unset)")
    if len(key_id) > 128 or any(
            not (c.isalnum() or c in "-_") for c in key_id):
        raise ValueError(f"{key_id_env} is not a safe key id")
    try:
        seed = base64.b64decode(seed_b64, validate=True)
    except Exception as exc:
        raise ValueError(
            f"{seed_env} is not valid base64") from exc
    if len(seed) != 32:
        raise ValueError(
            f"{seed_env} must decode to a 32-byte seed")
    return key_id, seed


def env_signing_key(env=None):
    """The deployment-supplied api_signing key, or None when unset.

    Reads NPC_SIGNING_SEED (base64 of the 32-byte Ed25519 seed) and
    NPC_SIGNING_KEY_ID from `env` (default os.environ). Both or
    neither: a half-configured deployment raises ValueError, because
    silently falling back to a bundled key is exactly the failure D1
    exists to remove.
    """
    return env_key(SIGNING_SEED_ENV, SIGNING_KEY_ID_ENV, env)


def env_issuer_key(env=None):
    """The deployment-supplied issuer key, or None when unset.

    Reads NPC_ISSUER_SEED (base64 of the 32-byte Ed25519 seed) and
    NPC_ISSUER_KEY_ID from `env` (default os.environ), with the same
    both-or-neither validation as the api_signing pair: a
    half-configured deployment raises ValueError rather than
    silently signing records with the bundled demo issuer key.
    """
    return env_key(ISSUER_SEED_ENV, ISSUER_KEY_ID_ENV, env)


class KeyRegistry:
    def __init__(self, store, keys_dir: str):
        self.store = store
        self.keys_dir = keys_dir
        os.makedirs(keys_dir, exist_ok=True)

    # -- private key files -------------------------------------------------
    def _priv_path(self, key_id: str) -> str:
        # key_id is generated by _key_id (safe charset); still sanitize.
        safe = "".join(c for c in key_id if c.isalnum() or c in "-_")
        return os.path.join(self.keys_dir, safe + ".seed")

    def _write_seed(self, key_id: str, seed: bytes):
        path = self._priv_path(key_id)
        tmp = path + ".tmp"
        with open(tmp, "wb") as f:
            f.write(seed)
        os.chmod(tmp, 0o600)
        os.replace(tmp, path)

    def _read_seed(self, key_id: str) -> bytes:
        path = self._priv_path(key_id)
        with open(path, "rb") as f:
            seed = f.read()
        if len(seed) != 32:
            raise ValueError(f"corrupt seed file for key {key_id}")
        return seed

    # -- lifecycle ----------------------------------------------------------
    def generate(self, purpose: str) -> dict:
        """Create a new keypair for purpose; it becomes the active key."""
        if purpose not in PURPOSES:
            raise ValueError(f"purpose must be one of {PURPOSES}")
        seed = secrets.token_bytes(32)
        pub = ed25519.publickey(seed)
        key_id = _key_id(purpose)
        self._write_seed(key_id, seed)
        pub_b64 = base64.b64encode(pub).decode()
        self.store.register_key(key_id, purpose, pub_b64, utcnow_iso())
        return {"key_id": key_id, "public_key_b64": pub_b64}

    def rotate(self, purpose: str) -> dict:
        """Rotate = generate a fresh key; the old one retires, never deleted."""
        return self.generate(purpose)

    def register_external_key(self, purpose: str, key_id: str,
                              seed: bytes, created_at: str) -> str:
        """Register a signing key whose seed the deployment supplies
        (audit D1; see env_signing_key).

        The seed is written to the keys dir like any private key —
        the store only ever holds the public half. The key becomes
        the purpose's active signer; the previously active key (the
        bundled demo key at first cutover) retires into the published
        history, so GET /v1/keys lists BOTH keys and old signatures
        stay verifiable. Idempotent across cold starts: a key already
        on record with the same public half is reactivated in place,
        and one on record with a DIFFERENT public half is a
        configuration error that fails loudly.
        """
        if purpose not in PURPOSES:
            raise ValueError(f"purpose must be one of {PURPOSES}")
        if len(seed) != 32:
            raise ValueError("external signing seed must be 32 bytes")
        pub_b64 = base64.b64encode(ed25519.publickey(seed)).decode()
        existing = self.store.public_key_b64(key_id)
        if existing is not None and existing != pub_b64:
            raise ValueError(
                f"key id {key_id} is already registered with a "
                "different public key")
        self._write_seed(key_id, seed)
        if existing is None:
            self.store.register_key(key_id, purpose, pub_b64,
                                    created_at)
        elif self.store.active_key_id(purpose) != key_id:
            if not self.store.activate_key(key_id, purpose,
                                           created_at):
                raise RuntimeError(
                    f"could not activate external key {key_id}")
        return key_id

    def active_key_id(self, purpose: str):
        return self.store.active_key_id(purpose)

    def public_key(self, key_id: str):
        b64 = self.store.public_key_b64(key_id)
        return base64.b64decode(b64) if b64 else None

    def sign(self, purpose: str, message: bytes) -> tuple:
        """Sign with the active key for purpose. Returns (key_id, signature)."""
        key_id = self.active_key_id(purpose)
        if not key_id:
            raise RuntimeError(f"no active key for purpose '{purpose}'")
        seed = self._read_seed(key_id)
        return key_id, ed25519.sign(seed, message)

    def verify(self, key_id: str, message: bytes, signature: bytes) -> bool:
        pub = self.public_key(key_id)
        if pub is None:
            return False
        return ed25519.verify(pub, message, signature)

    def algorithm_for(self, key_id: str):
        """The signature algorithm of a registered key, or None.

        Every key in the registry today is Ed25519. When a key of a
        second algorithm is registered it will carry its algorithm in
        its registry entry, and this stays the one place that reads it,
        so callers never hardcode an algorithm per key.
        """
        if key_id and self.store.public_key_b64(key_id):
            return DEFAULT_ALGORITHM
        return None

    def verify_as(self, key_id: str, algorithm, message: bytes,
                  signature: bytes) -> bool:
        """Verify a signature under a named algorithm.

        Fails closed: an unknown or unsupported algorithm name never
        verifies, whatever the signature bytes say.
        """
        impl = _ALGORITHMS.get(algorithm or "")
        if impl is None:
            return False
        pub = self.public_key(key_id)
        if pub is None:
            return False
        return impl[1](pub, message, signature)

    def ensure_bootstrap(self):
        """Create keys for every purpose that lacks an active key."""
        created = []
        for purpose in PURPOSES:
            if not self.active_key_id(purpose):
                created.append(self.generate(purpose)["key_id"])
        return created

    def publish(self) -> dict:
        """Public key material for GET /v1/keys. No private material."""
        out = {"api_signing": {"current": None, "history": []},
               "issuers": []}
        for r in self.store.all_keys():
            entry = {
                "key_id": r["key_id"],
                "public_key": r["public_key_b64"],
                "algorithm": (self.algorithm_for(r["key_id"])
                              or DEFAULT_ALGORITHM),
                "status": r["status"],
                "created_at": r["created_at"],
                "retired_at": r["retired_at"],
            }
            if r["purpose"] == "api_signing":
                if r["status"] == "active":
                    out["api_signing"]["current"] = entry
                else:
                    out["api_signing"]["history"].append(entry)
            else:
                out["issuers"].append(entry)
        return out
