"""Store: schema, attestation lifecycle, revocation append-only, lookups."""
import hashlib
import json
import os
import sys
import tempfile
import unittest

BASE = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, BASE)

from npc_verify.store import Store  # noqa: E402
from npc_verify.keys import KeyRegistry  # noqa: E402
from npc_verify.models import Attestation  # noqa: E402
from npc_verify.seed import seed_all, _sign_attestation  # noqa: E402


def _att(**kw):
    base = dict(id="att_x1", subject_type="claim", subject_id="s1",
                verdict="verified", scope={}, tested_at="2026-01-01T00:00:00+00:00",
                expires_at=None, findings_summary="ok")
    base.update(kw)
    return Attestation(**base)


class TestStore(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.mkdtemp(prefix="npc_store_test_")
        self.store = Store(os.path.join(self.tmp, "t.db"))
        self.reg = KeyRegistry(self.store, os.path.join(self.tmp, "keys"))
        self.reg.ensure_bootstrap()

    def tearDown(self):
        self.store.close()

    def test_seed_fixtures_present(self):
        seed_all(self.store, self.reg)
        self.assertIsNotNone(self.store.get_credential("cred_test_001"))
        self.assertIsNotNone(self.store.get_product("tag_test_authentic"))
        self.assertIsNotNone(self.store.get_agent("agent_test_scout"))

    def test_latest_attestation_wins(self):
        a1 = _sign_attestation(self.reg, _att(id="att_old"))
        a2 = _sign_attestation(self.reg, _att(id="att_new"))
        self.store.add_attestation(a1)
        self.store.add_attestation(a2)
        latest = self.store.latest_attestation("claim", "s1")
        self.assertEqual(latest["id"], "att_new")

    def test_revocation_is_append_only(self):
        a = _sign_attestation(self.reg, _att(id="att_r1"))
        self.store.add_attestation(a)
        ok = self.store.revoke_attestation("att_r1", "rev_1", "mistake",
                                           "sig", "kid", "2026-01-02T00:00:00+00:00")
        self.assertTrue(ok)
        row = self.store.get_attestation("att_r1")
        self.assertEqual(row["revoked"], 1)
        # revocation record exists alongside, original row not edited otherwise
        rev = self.store._fetchone(
            "SELECT * FROM revocations WHERE attestation_id=?", ("att_r1",))
        self.assertIsNotNone(rev)
        self.assertEqual(rev["reason"], "mistake")
        # revoked attestations are excluded from lookups
        self.assertIsNone(self.store.latest_attestation("claim", "s1"))
        # double revoke fails closed
        self.assertFalse(self.store.revoke_attestation(
            "att_r1", "rev_2", "x", "sig", "kid", "2026-01-03T00:00:00+00:00"))

    def test_claim_hash_lookup(self):
        from npc_verify.canonical import claim_hash_for_text
        ch = claim_hash_for_text("some claim")
        a = _sign_attestation(self.reg, _att(id="att_c1", claim_hash=ch))
        self.store.add_attestation(a)
        rows = self.store.attestations_by_claim_hash(ch)
        self.assertEqual(len(rows), 1)
        self.assertEqual(self.store.attestations_by_claim_hash("0" * 64), [])

    def test_model_validation(self):
        bad = _att(verdict="maybe", tested_at="not-a-date",
                   findings_summary="")
        problems = bad.validate()
        self.assertGreaterEqual(len(problems), 3)
        good = _att()
        self.assertEqual(good.validate(), [])


class TestStoreRegistrationsByClaimHash(unittest.TestCase):
    """registrations_by_claim_hash: the registration-layer index the
    claims/verify fallback reads. A registration answers to the hash
    of its locator address and to the content hash from intake."""

    URL = "https://example.com/images/cover.webp"
    CONTENT_SHA = "cd" * 32

    def setUp(self):
        self.tmp = tempfile.mkdtemp(prefix="npc_store_reg_test_")
        self.store = Store(os.path.join(self.tmp, "t.db"))

    def tearDown(self):
        self.store.close()

    def _content_record(self, record_id="reg_lookup_1", **over):
        rec = {
            "record_id": record_id, "kind": "content",
            "record_type": "npc.registry.content_registration",
            "status": "registered_checks_pending",
            "status_label": "registered, checks pending",
            "title": "Cover", "content_kind": "image",
            "locator": self.URL, "locator_kind": "url",
            "creator_name": "Maker",
            "registered_at": "2026-10-28T00:00:00+00:00",
            "checks_run": [{
                "check": "content_fetch", "status": "fetched",
                "sha256": self.CONTENT_SHA, "bytes": 10}],
            "checks_not_run": [],
            "signature": "c2ln", "key_id": "kid",
        }
        rec.update(over)
        return rec

    def test_match_by_locator_address_hash(self):
        self.store.add_registration(
            self._content_record(), "m@example.com", "203.0.113.9")
        address_hash = hashlib.sha256(
            self.URL.encode("utf-8")).hexdigest()
        rows = self.store.registrations_by_claim_hash(address_hash)
        self.assertEqual([r["record_id"] for r in rows],
                         ["reg_lookup_1"])

    def test_match_by_content_bytes_hash(self):
        self.store.add_registration(
            self._content_record(), "m@example.com", "203.0.113.9")
        rows = self.store.registrations_by_claim_hash(self.CONTENT_SHA)
        self.assertEqual([r["record_id"] for r in rows],
                         ["reg_lookup_1"])

    def test_match_by_provided_content_hash_locator(self):
        rec = self._content_record(
            locator="sha256:" + "ab" * 32, locator_kind="content_hash",
            checks_run=[{
                "check": "content_hash",
                "status": "provided_by_creator",
                "locator": "sha256:" + "ab" * 32}])
        self.store.add_registration(rec, "m@example.com", "203.0.113.9")
        rows = self.store.registrations_by_claim_hash("ab" * 32)
        self.assertEqual([r["record_id"] for r in rows],
                         ["reg_lookup_1"])

    def test_no_match_and_agent_records_excluded(self):
        self.store.add_registration(
            self._content_record(), "m@example.com", "203.0.113.9")
        agent = self._content_record(
            record_id="reg_agent_1", kind="agent", locator=None,
            checks_run=[])
        self.store.add_registration(agent, "m@example.com",
                                    "203.0.113.9")
        self.assertEqual(
            self.store.registrations_by_claim_hash("0" * 64), [])
        address_hash = hashlib.sha256(
            self.URL.encode("utf-8")).hexdigest()
        rows = self.store.registrations_by_claim_hash(address_hash)
        self.assertEqual([r["record_id"] for r in rows],
                         ["reg_lookup_1"])


class TestStoreOldestRegistrationSince(unittest.TestCase):
    """oldest_registration_since: the cap companion the content
    lane's honest retry_after is computed from."""

    def setUp(self):
        self.tmp = tempfile.mkdtemp(prefix="npc_store_oldest_test_")
        self.store = Store(os.path.join(self.tmp, "t.db"))

    def tearDown(self):
        self.store.close()

    def _add(self, record_id, registered_at, email, ip):
        rec = {"record_id": record_id, "kind": "content",
               "registered_at": registered_at}
        self.store.add_registration(rec, email, ip)

    def test_oldest_in_window(self):
        self._add("reg_a", "2026-11-01T01:00:00+00:00",
                  "a@example.com", "203.0.113.9")
        self._add("reg_b", "2026-11-01T05:00:00+00:00",
                  "a@example.com", "203.0.113.10")
        since = "2026-11-01T00:00:00+00:00"
        self.assertEqual(
            self.store.oldest_registration_since(
                "email", "a@example.com", since),
            "2026-11-01T01:00:00+00:00")
        self.assertEqual(
            self.store.oldest_registration_since(
                "ip", "203.0.113.10", since),
            "2026-11-01T05:00:00+00:00")

    def test_window_and_misses(self):
        self._add("reg_a", "2026-11-01T01:00:00+00:00",
                  "a@example.com", "203.0.113.9")
        # A window that starts after the only row holds nothing.
        self.assertIsNone(self.store.oldest_registration_since(
            "email", "a@example.com", "2026-11-01T02:00:00+00:00"))
        # An email / IP with no rows at all.
        self.assertIsNone(self.store.oldest_registration_since(
            "email", "nobody@example.com",
            "2026-11-01T00:00:00+00:00"))
        self.assertIsNone(self.store.oldest_registration_since(
            "ip", "198.51.100.4", "2026-11-01T00:00:00+00:00"))


if __name__ == "__main__":
    unittest.main()
