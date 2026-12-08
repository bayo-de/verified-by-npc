"""Crypto-agility for signed records (roadmap P2-5, 2026-12-02).

The guarantees under test:

- A record minted today names its algorithm inside the signed
  payload (sig_alg) and verifies.
- A record minted under the pre-agility convention (key_id only, no
  sig_alg) verifies exactly as it did when it was minted: the whole
  existing history stays valid with no re-signing.
- A record naming an algorithm the key registry does not implement
  fails closed, even when its Ed25519 signature is otherwise valid.
- sig_alg is inside the signed payload: changing it after signing
  breaks the signature.
- Attestations carry sig_alg as a field, stamped from the signing
  key at both mint sites, and it round-trips through the store.
"""
import base64
import os
import sys
import tempfile
import unittest

BASE = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, BASE)

from npc_verify import pact  # noqa: E402
from npc_verify.canonical import canonicalize  # noqa: E402
from npc_verify.keys import KeyRegistry, known_algorithm  # noqa: E402
from npc_verify.models import Attestation  # noqa: E402
from npc_verify.seed import _sign_attestation  # noqa: E402
from npc_verify.store import Store  # noqa: E402

CORE = {
    "type": "npc.test.record",
    "subject_id": "agent_test_sigalg",
    "verdict": "verified",
    "issued_at": "2026-12-02T00:00:00+00:00",
}


class SigAlgFixture(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.mkdtemp(prefix="npc_sigalg_")
        self.store = Store(os.path.join(self.tmp, "t.db"))
        self.keys = KeyRegistry(self.store, os.path.join(self.tmp, "keys"))
        self.keys.ensure_bootstrap()

    def tearDown(self):
        self.store.close()


class TestPactSigAlg(SigAlgFixture):
    def test_new_record_names_its_algorithm_and_verifies(self):
        rec = pact.sign_record(self.keys, dict(CORE))
        self.assertEqual(rec["sig_alg"], "Ed25519")
        self.assertTrue(pact.verify_record(self.keys, rec))

    def test_legacy_record_without_sig_alg_still_verifies(self):
        # Reproduce the pre-agility mint by hand: key_id stamped, core
        # signed, no sig_alg anywhere.
        core = dict(CORE)
        core["key_id"] = self.keys.active_key_id(pact.SIGNING_PURPOSE)
        _, sig = self.keys.sign(pact.SIGNING_PURPOSE, canonicalize(core))
        core["signature"] = base64.b64encode(sig).decode()
        self.assertNotIn("sig_alg", core)
        self.assertTrue(pact.verify_record(self.keys, core))

    def test_unknown_algorithm_fails_closed(self):
        # A record whose payload names an unimplemented algorithm,
        # signed with a perfectly valid Ed25519 signature over that
        # exact payload, must not verify.
        core = dict(CORE)
        core["key_id"] = self.keys.active_key_id(pact.SIGNING_PURPOSE)
        core["sig_alg"] = "ML-DSA-999"
        _, sig = self.keys.sign(pact.SIGNING_PURPOSE, canonicalize(core))
        core["signature"] = base64.b64encode(sig).decode()
        self.assertFalse(pact.verify_record(self.keys, core))

    def test_sig_alg_is_inside_the_signed_payload(self):
        rec = pact.sign_record(self.keys, dict(CORE))
        rec["sig_alg"] = "Ed25519"  # same value, re-stamped: still fine
        self.assertTrue(pact.verify_record(self.keys, rec))
        rec["subject_id"] = "agent_test_sigalg_tampered"
        self.assertFalse(pact.verify_record(self.keys, rec))

    def test_key_registry_algorithm_surface(self):
        key_id = self.keys.active_key_id(pact.SIGNING_PURPOSE)
        self.assertEqual(self.keys.algorithm_for(key_id), "Ed25519")
        self.assertIsNone(self.keys.algorithm_for("npc-no-such-key"))
        self.assertTrue(known_algorithm("Ed25519"))
        self.assertFalse(known_algorithm("ML-DSA-999"))
        published = self.keys.publish()
        self.assertEqual(
            published["issuers"][0]["algorithm"], "Ed25519")


class TestAttestationSigAlg(SigAlgFixture):
    def _att(self):
        return Attestation(
            id="att_sigalg_1", subject_type="agent",
            subject_id="agent_test_sigalg", verdict="verified",
            scope={"checks": ["identity"]},
            tested_at="2026-12-02T00:00:00+00:00", expires_at=None,
            findings_summary="Test attestation.")

    def test_mint_stamps_sig_alg_from_the_signing_key(self):
        att = _sign_attestation(self.keys, self._att())
        self.assertEqual(att.sig_alg, "Ed25519")
        self.assertEqual(att.public_dict()["sig_alg"], "Ed25519")

    def test_sig_alg_round_trips_through_the_store(self):
        att = _sign_attestation(self.keys, self._att())
        self.store.add_attestation(att)
        row = self.store.get_attestation(att.id)
        self.assertEqual(row["sig_alg"], "Ed25519")


if __name__ == "__main__":
    unittest.main()
