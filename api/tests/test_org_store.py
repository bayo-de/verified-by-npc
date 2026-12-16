"""Organization store methods (org server layer, 2026-12-12): the
same round-trips proven against the SQLite store and the DynamoDB
store (fake boto3 table, no AWS calls), so the two backends cannot
drift apart on the tables every org read depends on.
"""
import os
import sys
import tempfile
import unittest

BASE = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, BASE)
FAKE_DIR = os.path.join(BASE, "serverless", "lambda_v3", "fake_boto3")
sys.path.insert(0, FAKE_DIR)

import boto3 as fake_boto3  # noqa: E402  (the fake; see FAKE_DIR)

from npc_verify.ddb_store import DynamoDBStore  # noqa: E402
from npc_verify.store import Store  # noqa: E402

NOW = "2026-12-12T00:00:00+00:00"
LATER = "2026-12-12T01:00:00+00:00"


def _org(**kw):
    row = {"org_id": "org_1", "name": "Harbor Lane Studio",
           "tier": "business", "instance_id": "inst_1",
           "owner_account_id": "acct_owner", "pool_period": "December 2026",
           "revision": 1, "created_at": NOW, "updated_at": NOW}
    row.update(kw)
    return row


def _membership(**kw):
    row = {"grant_id": "grant_1", "org_id": "org_1",
           "account_id": "acct_owner", "level": 40, "level_name": "owner",
           "status": "active", "granted_by": "acct_owner",
           "granted_at": NOW, "revoked_at": "", "revoked_by": "",
           "signature": "c2ln", "key_id": "kid",
           "revoked_signature": "", "revoked_key_id": ""}
    row.update(kw)
    return row


def _brain(**kw):
    row = {"entry_id": "brain_1", "org_id": "org_1",
           "text": "The wholesale list goes out on the first Monday.",
           "filed_by": "acct_owner", "added_by": "acct_owner",
           "min_level": 20, "source_json": "{}", "created_at": NOW}
    row.update(kw)
    return row


def _review(**kw):
    row = {"review_id": "rev_1", "org_id": "org_1",
           "subject_account_id": "acct_maya",
           "engagement": "The Fifth Street samples run",
           "text": "Got samples to both shops a day early.",
           "issued_by": "acct_owner", "issued_at": NOW,
           "reply_json": "", "disclosure": "hidden",
           "signature": "c2ln", "key_id": "kid"}
    row.update(kw)
    return row


class OrgStoreRoundTrips:
    """The shared contract, run once per backend below."""

    def test_org_round_trip_and_update(self):
        self.assertTrue(self.store.add_org(_org()))
        self.assertFalse(self.store.add_org(_org()))  # same id, ignored
        self.assertEqual(self.store.get_org("org_1"), _org())
        self.assertIsNone(self.store.get_org("org_missing"))
        changed = _org(name="Renamed Studio", revision=2, updated_at=LATER)
        self.store.update_org(changed)
        self.assertEqual(self.store.get_org("org_1"), changed)

    def test_membership_round_trip_and_lists(self):
        self.assertTrue(self.store.add_org_membership(_membership()))
        self.assertFalse(self.store.add_org_membership(_membership()))
        self.assertEqual(self.store.get_org_membership("grant_1"),
                         _membership())
        self.assertIsNone(self.store.get_org_membership("grant_missing"))
        second = _membership(grant_id="grant_2", account_id="acct_maya",
                             level=20, level_name="member",
                             granted_by="acct_owner")
        self.assertTrue(self.store.add_org_membership(second))
        other_org = _membership(grant_id="grant_3", org_id="org_2",
                                account_id="acct_maya")
        self.assertTrue(self.store.add_org_membership(other_org))
        by_org = self.store.list_org_memberships("org_1")
        self.assertEqual([r["grant_id"] for r in by_org],
                         ["grant_1", "grant_2"])
        by_account = self.store.list_org_memberships_for_account("acct_maya")
        self.assertEqual(sorted(r["grant_id"] for r in by_account),
                         ["grant_2", "grant_3"])
        revoked = _membership(status="revoked", revoked_at=LATER,
                              revoked_by="acct_owner",
                              revoked_signature="c2ln", revoked_key_id="kid")
        self.store.update_org_membership(revoked)
        self.assertEqual(self.store.get_org_membership("grant_1"), revoked)

    def test_brain_round_trip_newest_first_and_scoped(self):
        self.assertTrue(self.store.add_org_brain_entry(_brain()))
        self.assertFalse(self.store.add_org_brain_entry(_brain()))
        newer = _brain(entry_id="brain_2", text="Winter hours: open at nine.",
                       created_at=LATER)
        self.assertTrue(self.store.add_org_brain_entry(newer))
        foreign = _brain(entry_id="brain_3", org_id="org_2")
        self.assertTrue(self.store.add_org_brain_entry(foreign))
        entries = self.store.list_org_brain("org_1")
        self.assertEqual([e["entry_id"] for e in entries],
                         ["brain_2", "brain_1"])

    def test_review_round_trip_update_and_scoped(self):
        self.assertTrue(self.store.add_org_review(_review()))
        self.assertFalse(self.store.add_org_review(_review()))
        foreign = _review(review_id="rev_2", org_id="org_2")
        self.assertTrue(self.store.add_org_review(foreign))
        reviews = self.store.list_org_reviews("org_1")
        self.assertEqual(reviews, [_review()])
        answered = _review(reply_json='{"text": "Thank you.", "at": "%s"}'
                           % LATER, disclosure="shown")
        self.store.update_org_review(answered)
        self.assertEqual(self.store.list_org_reviews("org_1"), [answered])


class TestOrgStoreSQLite(OrgStoreRoundTrips, unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.mkdtemp(prefix="npc_org_store_")
        self.store = Store(os.path.join(self.tmp, "t.db"))

    def tearDown(self):
        self.store.close()


class TestOrgStoreDynamoDB(OrgStoreRoundTrips, unittest.TestCase):
    def setUp(self):
        self.table = fake_boto3.FakeTable("npc-verify-store-test")
        self.store = DynamoDBStore(table=self.table)


if __name__ == "__main__":
    unittest.main()
