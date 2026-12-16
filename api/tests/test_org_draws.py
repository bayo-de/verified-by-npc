"""Org pool draws (org server layer, stage 2, S2-T3 route): the
shared token pool as one ledger. Business draws against a
3,000,000,000-token allotment per pool period, Enterprise is
uncapped, and state_for carries the pool beside members, brain,
and reviews. Store round-trips run on both backends, like the
other org tables, so the ledger cannot drift between them.
"""
import os
import re
import sys
import tempfile
import unittest

BASE = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, BASE)
FAKE_DIR = os.path.join(BASE, "serverless", "lambda_v3", "fake_boto3")
sys.path.insert(0, FAKE_DIR)

import boto3 as fake_boto3  # noqa: E402  (the fake; see FAKE_DIR)

from npc_verify.ddb_store import DynamoDBStore  # noqa: E402
from npc_verify.mailer import StubMailer  # noqa: E402
from npc_verify.orgs import (  # noqa: E402
    TIER_POOL_TOKENS, OrgError, OrgService)
from npc_verify.server import create_app  # noqa: E402
from npc_verify.store import Store  # noqa: E402

NOW = "2026-12-12T00:00:00Z"
LATER = "2026-12-12T01:00:00Z"
ALLOTMENT = 3000000000


def _draw(**kw):
    row = {"draw_id": "draw_1", "org_id": "org_1",
           "account_id": "acct_maya", "tokens": 100000,
           "label": "verification", "created_at": NOW}
    row.update(kw)
    return row


class OrgDrawStoreRoundTrips:
    """The shared store contract, run once per backend below."""

    def test_draw_round_trip_newest_first_and_scoped(self):
        self.assertTrue(self.store.add_org_draw(_draw()))
        self.assertFalse(self.store.add_org_draw(_draw()))
        newer = _draw(draw_id="draw_2", tokens=250000,
                      label="", created_at=LATER)
        self.assertTrue(self.store.add_org_draw(newer))
        foreign = _draw(draw_id="draw_3", org_id="org_2")
        self.assertTrue(self.store.add_org_draw(foreign))
        draws = self.store.list_org_draws("org_1")
        self.assertEqual(draws, [newer, _draw()])
        self.assertEqual(self.store.list_org_draws("org_missing"), [])


class TestOrgDrawStoreSQLite(OrgDrawStoreRoundTrips, unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.mkdtemp(prefix="npc_org_draws_store_")
        self.store = Store(os.path.join(self.tmp, "t.db"))

    def tearDown(self):
        self.store.close()


class TestOrgDrawStoreDynamoDB(OrgDrawStoreRoundTrips,
                               unittest.TestCase):
    def setUp(self):
        self.table = fake_boto3.FakeTable("npc-verify-store-test")
        self.store = DynamoDBStore(table=self.table)


class OrgDrawsServiceTestCase(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.tmp = tempfile.mkdtemp(prefix="npc_org_draws_")
        cls.mailer = StubMailer()
        cls.app = create_app(os.path.join(cls.tmp, "t.db"),
                             os.path.join(cls.tmp, "keys"),
                             mailer=cls.mailer)
        cls.orgs = OrgService(cls.app.store, cls.app.keys)

    @classmethod
    def tearDownClass(cls):
        cls.app.store.close()

    def make_account(self, email):
        row = self.app.store.get_account_by_email(email)
        if row:
            return row
        self.app.accounts.request_email_link(email)
        text = self.mailer.outbox[-1]["text"]
        token = re.search(r"token=([A-Za-z0-9_\-]+)", text).group(1)
        return self.app.accounts.redeem_email_link(token)["account"]

    def setUp(self):
        self.owner = self.make_account("owner@example.com")
        self.maya = self.make_account("maya@example.com")
        self.tom = self.make_account("tom@example.com")

    def create(self, tier="business"):
        out = self.orgs.create_org(self.owner, "Harbor Lane Studio",
                                   tier=tier)
        return out["org"]["org_id"]

    def assert_org_error(self, status, error, fn, *args, **kw):
        with self.assertRaises(OrgError) as ctx:
            fn(*args, **kw)
        self.assertEqual(ctx.exception.status, status)
        if error:
            self.assertEqual(ctx.exception.body["error"], error)
        return ctx.exception

    def test_business_pool_allotment_is_three_billion(self):
        self.assertEqual(TIER_POOL_TOKENS["business"], ALLOTMENT)
        self.assertIsNone(TIER_POOL_TOKENS["enterprise"])

    def test_record_draw_and_pool_in_state(self):
        org_id = self.create()
        self.orgs.add_member(self.owner, org_id, "maya@example.com",
                             "member")
        before = self.orgs.state_for(self.maya, org_id)
        self.assertEqual(before["pool"]["allotment_tokens"], ALLOTMENT)
        self.assertEqual(before["pool"]["used_tokens"], 0)
        self.assertEqual(before["pool"]["remaining_tokens"], ALLOTMENT)
        self.assertEqual(before["pool"]["draws"], [])
        self.assertEqual(before["pool"]["period"],
                         before["pool_period"])
        out = self.orgs.record_draw(self.maya, org_id, 100000,
                                    "verification")
        self.assertTrue(out["draw"]["draw_id"].startswith("draw_"))
        self.assertEqual(out["draw"]["account_id"],
                         self.maya["account_id"])
        self.assertEqual(out["draw"]["tokens"], 100000)
        self.assertEqual(out["draw"]["label"], "verification")
        self.assertEqual(out["pool"]["used_tokens"], 100000)
        self.assertEqual(out["pool"]["remaining_tokens"],
                         ALLOTMENT - 100000)
        self.assertEqual(out["revision"], before["revision"] + 1)
        # The label is optional; draws accumulate on one ledger and
        # read back in state (newest first by timestamp; two draws
        # in the same second order by id, as brain entries do).
        self.orgs.record_draw(self.owner, org_id, 50000)
        state = self.orgs.state_for(self.maya, org_id)
        self.assertEqual(state["pool"]["used_tokens"], 150000)
        self.assertEqual(
            sorted(d["tokens"] for d in state["pool"]["draws"]),
            [50000, 100000])
        labels = {d["tokens"]: d["label"]
                  for d in state["pool"]["draws"]}
        self.assertEqual(labels[50000], "")

    def test_draw_beyond_remaining_pool_refused(self):
        org_id = self.create()
        out = self.orgs.record_draw(self.owner, org_id,
                                    ALLOTMENT - 100000, "bulk")
        self.assertEqual(out["pool"]["remaining_tokens"], 100000)
        self.assert_org_error(
            409, "pool_short", self.orgs.record_draw,
            self.owner, org_id, 100001, "one too many")
        # Exactly the remainder still fits; then the pool is dry.
        self.orgs.record_draw(self.owner, org_id, 100000)
        self.assert_org_error(
            409, "pool_short", self.orgs.record_draw,
            self.owner, org_id, 1)

    def test_enterprise_pool_uncapped(self):
        org_id = self.create(tier="enterprise")
        out = self.orgs.record_draw(self.owner, org_id,
                                    ALLOTMENT * 2, "bulk")
        self.assertIsNone(out["pool"]["allotment_tokens"])
        self.assertIsNone(out["pool"]["remaining_tokens"])
        self.assertEqual(out["pool"]["used_tokens"], ALLOTMENT * 2)

    def test_draw_requires_active_member_and_positive_tokens(self):
        org_id = self.create()
        self.orgs.add_member(self.owner, org_id, "maya@example.com",
                             "viewer")
        # Any active member draws, viewer included; a stranger and
        # a revoked member are told the org is not on their record.
        self.orgs.record_draw(self.maya, org_id, 1000)
        self.assert_org_error(
            404, "not_found", self.orgs.record_draw,
            self.tom, org_id, 1000)
        self.orgs.revoke_member(self.owner, org_id,
                                self.maya["account_id"])
        self.assert_org_error(
            404, "not_found", self.orgs.record_draw,
            self.maya, org_id, 1000)
        for bad in (0, -5, 1.5, "1000", True, None):
            self.assert_org_error(
                400, "bad_request", self.orgs.record_draw,
                self.owner, org_id, bad)


if __name__ == "__main__":
    unittest.main()
