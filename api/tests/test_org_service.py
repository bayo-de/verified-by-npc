"""Org service (org server layer, stage 1): signed membership
grants, the permission filter on brain and work-history reads,
partition isolation, and the seat/level rules on member-add.
Exercised directly against the service, on the SQLite store,
with accounts created through the real account service (stub
mailer, the test_accounts.py pattern).
"""
import base64
import os
import re
import sys
import tempfile
import unittest

BASE = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, BASE)

from npc_verify.canonical import canonicalize  # noqa: E402
from npc_verify.mailer import StubMailer  # noqa: E402
from npc_verify.orgs import LEVELS, OrgError, OrgService  # noqa: E402
from npc_verify.server import create_app  # noqa: E402


class OrgServiceTestCase(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.tmp = tempfile.mkdtemp(prefix="npc_org_service_")
        cls.mailer = StubMailer()
        cls.app = create_app(os.path.join(cls.tmp, "t.db"),
                             os.path.join(cls.tmp, "keys"),
                             mailer=cls.mailer)
        cls.orgs = OrgService(cls.app.store, cls.app.keys)

    @classmethod
    def tearDownClass(cls):
        cls.app.store.close()

    # -- helpers ---------------------------------------------------------
    def make_account(self, email):
        row = self.app.store.get_account_by_email(email)
        if row:
            return row
        self.app.accounts.request_email_link(email)
        text = self.mailer.outbox[-1]["text"]
        token = re.search(r"token=([A-Za-z0-9_\-]+)", text).group(1)
        body = self.app.accounts.redeem_email_link(token)
        return body["account"]

    def setUp(self):
        self.owner = self.make_account("owner@example.com")
        self.maya = self.make_account("maya@example.com")
        self.tom = self.make_account("tom@example.com")

    def create(self, name="Harbor Lane Studio"):
        return self.orgs.create_org(self.owner, name)

    def grant_core(self, membership):
        return {
            "grant_id": membership["grant_id"],
            "org_id": membership["org_id"],
            "account_id": membership["account_id"],
            "level": membership["level"],
            "granted_by": membership["granted_by"],
            "granted_at": membership["granted_at"],
        }

    # -- creation and the signed grant ------------------------------------
    def test_create_org_grants_signed_owner_membership(self):
        out = self.create()
        org, membership = out["org"], out["membership"]
        self.assertTrue(org["org_id"].startswith("org_"))
        self.assertTrue(org["instance_id"].startswith("inst_"))
        self.assertEqual(org["revision"], 1)
        self.assertEqual(membership["account_id"],
                         self.owner["account_id"])
        self.assertEqual(membership["level"], LEVELS["owner"])
        self.assertEqual(membership["level_name"], "owner")
        self.assertEqual(membership["status"], "active")
        self.assertEqual(membership["granted_by"], self.owner["account_id"])
        sig = base64.b64decode(membership["signature"])
        self.assertTrue(self.app.keys.verify(
            membership["key_id"],
            canonicalize(self.grant_core(membership)), sig))

    def test_add_member_by_email_with_level(self):
        out = self.create()
        org_id = out["org"]["org_id"]
        added = self.orgs.add_member(self.owner, org_id,
                                     "maya@example.com", "member")
        membership = added["membership"]
        self.assertEqual(membership["account_id"], self.maya["account_id"])
        self.assertEqual(membership["level"], LEVELS["member"])
        self.assertEqual(membership["granted_by"], self.owner["account_id"])
        sig = base64.b64decode(membership["signature"])
        self.assertTrue(self.app.keys.verify(
            membership["key_id"],
            canonicalize(self.grant_core(membership)), sig))
        state = self.orgs.state_for(self.maya, org_id)
        self.assertEqual(state["you"]["level"], LEVELS["member"])
        self.assertEqual(len(state["members"]), 2)
        with self.assertRaises(OrgError) as ctx:
            self.orgs.add_member(self.owner, org_id,
                                 "ghost@example.com", "member")
        self.assertEqual(ctx.exception.status, 404)
        self.assertEqual(ctx.exception.body["error"], "account_not_found")

    def test_add_member_cannot_escalate_or_overflow_seats(self):
        out = self.create()
        org_id = out["org"]["org_id"]
        self.orgs.add_member(self.owner, org_id, "maya@example.com",
                             "admin")
        # An admin cannot grant above their own level, and nobody
        # grants owner through add at all.
        with self.assertRaises(OrgError) as ctx:
            self.orgs.add_member(self.maya, org_id, "tom@example.com",
                                 "owner")
        self.assertEqual(ctx.exception.status, 403)
        # A plain member cannot add anyone.
        self.orgs.add_member(self.owner, org_id, "tom@example.com",
                             "member")
        extra = self.make_account("extra@example.com")
        with self.assertRaises(OrgError) as ctx:
            self.orgs.add_member(self.tom, org_id, "extra@example.com",
                                 "viewer")
        self.assertEqual(ctx.exception.status, 403)
        # Business holds 3 seats and all are taken.
        with self.assertRaises(OrgError) as ctx:
            self.orgs.add_member(self.owner, org_id, "extra@example.com",
                                 "member")
        self.assertEqual(ctx.exception.status, 409)
        self.assertEqual(ctx.exception.body["error"], "seats_full")
        # Adding the same account twice is a conflict, not a dupe.
        with self.assertRaises(OrgError) as ctx:
            self.orgs.add_member(self.owner, org_id, "maya@example.com",
                                 "member")
        self.assertEqual(ctx.exception.status, 409)
        self.assertEqual(ctx.exception.body["error"], "already_member")
        self.assertIsNotNone(extra)

    # -- partition and filters ---------------------------------------------
    def test_org_state_never_crosses_partitions(self):
        a = self.create("Studio A")
        b = self.create("Studio B")
        self.orgs.add_member(self.owner, a["org"]["org_id"],
                             "maya@example.com", "member")
        self.orgs.file_brain(self.owner, a["org"]["org_id"],
                             "A's wholesale list day.")
        self.orgs.file_brain(self.owner, b["org"]["org_id"],
                             "B's supplier terms.")
        state_a = self.orgs.state_for(self.maya, a["org"]["org_id"])
        texts = [e["text"] for e in state_a["brain"]]
        self.assertEqual(texts, ["A's wholesale list day."])
        with self.assertRaises(OrgError) as ctx:
            self.orgs.state_for(self.maya, b["org"]["org_id"])
        self.assertEqual(ctx.exception.status, 404)

    def test_brain_filter_applies_on_every_read_path(self):
        out = self.create()
        org_id = out["org"]["org_id"]
        self.orgs.add_member(self.owner, org_id, "maya@example.com",
                             "member")
        self.orgs.add_member(self.owner, org_id, "tom@example.com",
                             "admin")
        self.orgs.file_brain(self.owner, org_id, "Team-visible note.")
        self.orgs.file_brain(self.owner, org_id, "Owners-only note.",
                             min_level="owner")
        member_state = self.orgs.state_for(self.maya, org_id)
        self.assertEqual([e["text"] for e in member_state["brain"]],
                         ["Team-visible note."])
        admin_state = self.orgs.state_for(self.tom, org_id)
        self.assertEqual([e["text"] for e in admin_state["brain"]],
                         ["Team-visible note."])
        owner_state = self.orgs.state_for(self.owner, org_id)
        self.assertEqual(len(owner_state["brain"]), 2)
        # The org list is a read path too: it carries no brain or
        # review content at all, at any level.
        for entry in self.orgs.list_orgs(self.maya)["orgs"]:
            self.assertNotIn("brain", entry)
            self.assertNotIn("reviews", entry)

    def test_file_brain_above_own_level_refused(self):
        out = self.create()
        org_id = out["org"]["org_id"]
        self.orgs.add_member(self.owner, org_id, "maya@example.com",
                             "member")
        with self.assertRaises(OrgError) as ctx:
            self.orgs.file_brain(self.maya, org_id, "Secret plans.",
                                 min_level="owner")
        self.assertEqual(ctx.exception.status, 403)
        self.assertEqual(ctx.exception.body["error"], "above_own_level")

    def test_revoked_member_reads_nothing(self):
        out = self.create()
        org_id = out["org"]["org_id"]
        added = self.orgs.add_member(self.owner, org_id,
                                     "maya@example.com", "member")
        # Revocation itself is a stage-2 verb; here the grant row
        # is flipped directly, exactly as that verb will write it,
        # and the stage-1 read contract is what is on trial.
        row = self.app.store.get_org_membership(
            added["membership"]["grant_id"])
        row["status"] = "revoked"
        row["revoked_at"] = "2026-12-12T02:00:00Z"
        row["revoked_by"] = self.owner["account_id"]
        self.app.store.update_org_membership(row)
        with self.assertRaises(OrgError) as ctx:
            self.orgs.state_for(self.maya, org_id)
        self.assertEqual(ctx.exception.status, 404)
        listed = self.orgs.list_orgs(self.maya)["orgs"]
        self.assertNotIn(org_id, [o["org_id"] for o in listed])
        owner_state = self.orgs.state_for(self.owner, org_id)
        self.assertEqual(
            [m["account_id"] for m in owner_state["members"]],
            [self.owner["account_id"]])

    def test_work_history_filtered_in_state(self):
        out = self.create()
        org_id = out["org"]["org_id"]
        self.orgs.add_member(self.owner, org_id, "maya@example.com",
                             "member")
        self.orgs.add_member(self.owner, org_id, "tom@example.com",
                             "member")
        # Reviews are issued by a stage-2 verb; the row is written
        # through the store here, as that verb will write it, and
        # the read filter is what is on trial.
        self.app.store.add_org_review({
            "review_id": "rev_test_1", "org_id": org_id,
            "subject_account_id": self.maya["account_id"],
            "engagement": "The Fifth Street samples run",
            "text": "Got samples to both shops a day early.",
            "issued_by": self.owner["account_id"],
            "issued_at": "2026-12-12T01:00:00Z", "reply_json": "",
            "disclosure": "hidden", "signature": "c2ln",
            "key_id": "kid"})
        tom_state = self.orgs.state_for(self.tom, org_id)
        self.assertEqual(tom_state["reviews"], [])
        maya_state = self.orgs.state_for(self.maya, org_id)
        self.assertEqual(len(maya_state["reviews"]), 1)
        owner_state = self.orgs.state_for(self.owner, org_id)
        self.assertEqual(len(owner_state["reviews"]), 1)
        # The subject choosing to show it opens it to the team.
        row = self.app.store.list_org_reviews(org_id)[0]
        row["disclosure"] = "shown"
        self.app.store.update_org_review(row)
        tom_state = self.orgs.state_for(self.tom, org_id)
        self.assertEqual(len(tom_state["reviews"]), 1)


if __name__ == "__main__":
    unittest.main()
