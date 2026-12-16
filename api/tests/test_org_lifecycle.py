"""Membership lifecycle (org server layer, stage 2, S2-T1): level
change, revoke, restore, and ownership transfer, with the design
section 3 rules (strictly below your own level, except the owner;
the last active owner is never revoked or demoted; ownership is
transferred, never granted through level/add). Service-level tests
on the SQLite store, plus one HTTP flow over the new routes.
"""
import base64
import http.client
import json
import os
import re
import sys
import tempfile
import threading
import unittest
from http.server import ThreadingHTTPServer

BASE = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, BASE)

from npc_verify.canonical import canonicalize  # noqa: E402
from npc_verify.mailer import StubMailer  # noqa: E402
from npc_verify.orgs import LEVELS, OrgError, OrgService  # noqa: E402
from npc_verify.seed import seed_all  # noqa: E402
from npc_verify.server import Handler, create_app  # noqa: E402


class OrgLifecycleTestCase(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.tmp = tempfile.mkdtemp(prefix="npc_org_lifecycle_")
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
        self.ana = self.make_account("ana@example.com")

    def create(self, tier="business"):
        out = self.orgs.create_org(self.owner, "Harbor Lane Studio",
                                   tier=tier)
        return out["org"]["org_id"]

    def add(self, org_id, email, level, actor=None):
        return self.orgs.add_member(actor or self.owner, org_id,
                                    email, level)["membership"]

    def assert_org_error(self, status, error, fn, *args, **kw):
        with self.assertRaises(OrgError) as ctx:
            fn(*args, **kw)
        self.assertEqual(ctx.exception.status, status)
        if error:
            self.assertEqual(ctx.exception.body["error"], error)
        return ctx.exception

    def grant_core(self, membership):
        return {
            "grant_id": membership["grant_id"],
            "org_id": membership["org_id"],
            "account_id": membership["account_id"],
            "level": membership["level"],
            "granted_by": membership["granted_by"],
            "granted_at": membership["granted_at"],
        }

    def assert_grant_signed(self, membership):
        sig = base64.b64decode(membership["signature"])
        self.assertTrue(self.app.keys.verify(
            membership["key_id"],
            canonicalize(self.grant_core(membership)), sig))

    # -- level change ------------------------------------------------------
    def test_level_change_by_member_refused(self):
        org_id = self.create()
        self.add(org_id, "maya@example.com", "member")
        self.add(org_id, "tom@example.com", "viewer")
        # A plain member changes nobody's level, not even a viewer's.
        self.assert_org_error(
            403, "not_permitted", self.orgs.set_level,
            self.maya, org_id, self.tom["account_id"], "member")
        # And a non-member is told the org is not on their record.
        self.assert_org_error(
            404, "not_found", self.orgs.set_level,
            self.ana, org_id, self.tom["account_id"], "member")

    def test_level_change_resigns_and_bumps_revision(self):
        org_id = self.create()
        added = self.add(org_id, "maya@example.com", "member")
        before = self.orgs.state_for(self.owner, org_id)["revision"]
        out = self.orgs.set_level(self.owner, org_id,
                                  self.maya["account_id"], "admin")
        membership = out["membership"]
        self.assertEqual(membership["level"], LEVELS["admin"])
        self.assertEqual(membership["level_name"], "admin")
        self.assertEqual(membership["grant_id"], added["grant_id"])
        self.assertEqual(membership["granted_by"],
                         self.owner["account_id"])
        self.assert_grant_signed(membership)
        self.assertEqual(out["revision"], before + 1)
        state = self.orgs.state_for(self.maya, org_id)
        self.assertEqual(state["you"]["level"], LEVELS["admin"])

    def test_level_change_cannot_grant_owner_or_reach_own_level(self):
        org_id = self.create()
        self.add(org_id, "maya@example.com", "admin")
        self.add(org_id, "tom@example.com", "member")
        # Nobody grants owner through level; transfer is the only path.
        self.assert_org_error(
            403, "not_permitted", self.orgs.set_level,
            self.owner, org_id, self.maya["account_id"], "owner")
        # An admin sets levels strictly below their own: promoting a
        # member to admin (their own level) is refused, demoting a
        # member to viewer is allowed.
        self.assert_org_error(
            403, "not_permitted", self.orgs.set_level,
            self.maya, org_id, self.tom["account_id"], "admin")
        out = self.orgs.set_level(self.maya, org_id,
                                  self.tom["account_id"], "viewer")
        self.assertEqual(out["membership"]["level"], LEVELS["viewer"])
        self.assert_grant_signed(out["membership"])
        # An admin cannot touch another admin, nor themselves.
        self.assert_org_error(
            403, "not_permitted", self.orgs.set_level,
            self.maya, org_id, self.maya["account_id"], "member")

    def test_stale_base_revision_conflicts_and_changes_nothing(self):
        org_id = self.create()
        self.add(org_id, "maya@example.com", "member")
        current = self.orgs.state_for(self.owner, org_id)["revision"]
        exc = self.assert_org_error(
            409, "revision_conflict", self.orgs.set_level,
            self.owner, org_id, self.maya["account_id"], "admin",
            base_revision=current - 1)
        self.assertEqual(exc.body["revision"], current)
        state = self.orgs.state_for(self.maya, org_id)
        self.assertEqual(state["you"]["level"], LEVELS["member"])
        # The matching base_revision goes through.
        out = self.orgs.set_level(self.owner, org_id,
                                  self.maya["account_id"], "admin",
                                  base_revision=current)
        self.assertEqual(out["revision"], current + 1)

    # -- revoke / restore ----------------------------------------------------
    def test_revoke_by_equal_level_refused(self):
        org_id = self.create()
        self.add(org_id, "maya@example.com", "admin")
        self.add(org_id, "tom@example.com", "admin")
        self.assert_org_error(
            403, "not_permitted", self.orgs.revoke_member,
            self.maya, org_id, self.tom["account_id"])
        # A plain member revokes nobody either.
        self.orgs.set_level(self.owner, org_id,
                            self.tom["account_id"], "member")
        self.assert_org_error(
            403, "not_permitted", self.orgs.revoke_member,
            self.tom, org_id, self.maya["account_id"])

    def test_revoke_signs_statement_and_revoked_member_reads_nothing(self):
        org_id = self.create()
        self.add(org_id, "maya@example.com", "member")
        self.orgs.file_brain(self.owner, org_id, "Team-visible note.")
        out = self.orgs.revoke_member(self.owner, org_id,
                                      self.maya["account_id"])
        membership = out["membership"]
        self.assertEqual(membership["status"], "revoked")
        self.assertEqual(membership["revoked_by"],
                         self.owner["account_id"])
        self.assertTrue(membership["revoked_at"])
        core = {"grant_id": membership["grant_id"],
                "revoked_by": membership["revoked_by"],
                "revoked_at": membership["revoked_at"]}
        sig = base64.b64decode(membership["revoked_signature"])
        self.assertTrue(self.app.keys.verify(
            membership["revoked_key_id"], canonicalize(core), sig))
        # The revoked member reads nothing: state 404s, the org is
        # off their list, and the owner's member list drops them.
        self.assert_org_error(404, "not_found", self.orgs.state_for,
                              self.maya, org_id)
        listed = self.orgs.list_orgs(self.maya)["orgs"]
        self.assertNotIn(org_id, [o["org_id"] for o in listed])
        owner_state = self.orgs.state_for(self.owner, org_id)
        self.assertEqual(
            [m["account_id"] for m in owner_state["members"]],
            [self.owner["account_id"]])
        # Revoking again is a conflict, not a second statement.
        self.assert_org_error(
            409, "already_revoked", self.orgs.revoke_member,
            self.owner, org_id, self.maya["account_id"])

    def test_restore_resigns_and_member_reads_again(self):
        org_id = self.create()
        added = self.add(org_id, "maya@example.com", "member")
        self.orgs.file_brain(self.owner, org_id, "Team-visible note.")
        self.orgs.revoke_member(self.owner, org_id,
                                self.maya["account_id"])
        out = self.orgs.restore_member(self.owner, org_id,
                                       self.maya["account_id"])
        membership = out["membership"]
        self.assertEqual(membership["status"], "active")
        self.assertEqual(membership["level"], LEVELS["member"])
        self.assertEqual(membership["grant_id"], added["grant_id"])
        self.assertEqual(membership["revoked_at"], "")
        self.assertEqual(membership["revoked_by"], "")
        self.assertEqual(membership["revoked_signature"], "")
        self.assert_grant_signed(membership)
        state = self.orgs.state_for(self.maya, org_id)
        self.assertEqual([e["text"] for e in state["brain"]],
                         ["Team-visible note."])
        # Restoring an active member is a conflict.
        self.assert_org_error(
            409, "already_member", self.orgs.restore_member,
            self.owner, org_id, self.maya["account_id"])

    def test_restore_enforces_seat_cap(self):
        org_id = self.create()  # business: 3 seats
        self.add(org_id, "maya@example.com", "member")
        self.add(org_id, "tom@example.com", "member")
        self.orgs.revoke_member(self.owner, org_id,
                                self.maya["account_id"])
        self.add(org_id, "ana@example.com", "member")  # seat refilled
        self.assert_org_error(
            409, "seats_full", self.orgs.restore_member,
            self.owner, org_id, self.maya["account_id"])

    # -- last owner / transfer -------------------------------------------------
    def test_last_owner_cannot_be_revoked_or_demoted(self):
        org_id = self.create()
        self.add(org_id, "maya@example.com", "admin")
        # Not by an admin, and not by the owner themselves.
        self.assert_org_error(
            403, "not_permitted", self.orgs.revoke_member,
            self.maya, org_id, self.owner["account_id"])
        self.assert_org_error(
            403, "last_owner", self.orgs.revoke_member,
            self.owner, org_id, self.owner["account_id"])
        self.assert_org_error(
            403, "last_owner", self.orgs.set_level,
            self.owner, org_id, self.owner["account_id"], "admin")
        state = self.orgs.state_for(self.owner, org_id)
        self.assertEqual(state["you"]["level"], LEVELS["owner"])

    def test_transfer_to_non_member_refused(self):
        org_id = self.create()
        self.add(org_id, "maya@example.com", "member")
        self.orgs.revoke_member(self.owner, org_id,
                                self.maya["account_id"])
        # A revoked member is not an active member; neither is a
        # stranger who never held a grant.
        self.assert_org_error(
            404, "member_not_found", self.orgs.transfer_ownership,
            self.owner, org_id, self.maya["account_id"])
        self.assert_org_error(
            404, "member_not_found", self.orgs.transfer_ownership,
            self.owner, org_id, self.ana["account_id"])
        # Only the owner transfers.
        self.orgs.restore_member(self.owner, org_id,
                                 self.maya["account_id"])
        self.assert_org_error(
            403, "not_permitted", self.orgs.transfer_ownership,
            self.maya, org_id, self.maya["account_id"])

    def test_transfer_works_and_old_owner_demoted(self):
        org_id = self.create()
        self.add(org_id, "maya@example.com", "member")
        before = self.orgs.state_for(self.owner, org_id)["revision"]
        out = self.orgs.transfer_ownership(self.owner, org_id,
                                           self.maya["account_id"])
        self.assertEqual(out["membership"]["level"], LEVELS["owner"])
        self.assertEqual(out["membership"]["level_name"], "owner")
        self.assert_grant_signed(out["membership"])
        previous = out["previous_owner_membership"]
        self.assertEqual(previous["account_id"],
                         self.owner["account_id"])
        self.assertEqual(previous["level"], LEVELS["admin"])
        self.assert_grant_signed(previous)
        self.assertEqual(out["org"]["owner_account_id"],
                         self.maya["account_id"])
        self.assertEqual(out["revision"], before + 1)
        # Both read at their new levels, and the org row agrees.
        self.assertEqual(
            self.orgs.state_for(self.maya, org_id)["you"]["level"],
            LEVELS["owner"])
        self.assertEqual(
            self.orgs.state_for(self.owner, org_id)["you"]["level"],
            LEVELS["admin"])
        self.assertEqual(self.app.store.get_org(org_id)
                         ["owner_account_id"], self.maya["account_id"])
        # The new owner is now the last owner and holds the guard.
        self.assert_org_error(
            403, "last_owner", self.orgs.revoke_member,
            self.maya, org_id, self.maya["account_id"])


class OrgLifecycleHttpTestCase(unittest.TestCase):
    """The stage-2 routes over loopback HTTP, signed envelope and
    all: lifecycle, reviews, work history, and draws in one flow."""

    @classmethod
    def setUpClass(cls):
        cls.tmp = tempfile.mkdtemp(prefix="npc_org_lifecycle_http_")
        cls.mailer = StubMailer()
        cls.app = create_app(os.path.join(cls.tmp, "t.db"),
                             os.path.join(cls.tmp, "keys"),
                             mailer=cls.mailer)
        seed_all(cls.app.store, cls.app.keys)
        Handler.app = cls.app
        cls.server = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
        cls.port = cls.server.server_address[1]
        cls.thread = threading.Thread(target=cls.server.serve_forever,
                                      daemon=True)
        cls.thread.start()

    @classmethod
    def tearDownClass(cls):
        cls.server.shutdown()
        cls.app.store.close()

    def request(self, method, path, body=None, tok=None):
        conn = http.client.HTTPConnection("127.0.0.1", self.port,
                                          timeout=10)
        headers = {}
        payload = None
        if body is not None:
            payload = json.dumps(body).encode()
            headers["Content-Type"] = "application/json"
        if tok:
            headers["Authorization"] = "Bearer " + tok
        conn.request(method, path, body=payload, headers=headers)
        resp = conn.getresponse()
        data = resp.read()
        conn.close()
        return resp.status, dict(resp.getheaders()), \
            json.loads(data) if data else {}

    def sign_in(self, email):
        status, _h, _b = self.request(
            "POST", "/v1/auth/email/request", {"email": email})
        self.assertEqual(status, 200)
        text = self.mailer.outbox[-1]["text"]
        token = re.search(r"token=([A-Za-z0-9_\-]+)", text).group(1)
        status, _h, body = self.request(
            "POST", "/v1/auth/email/redeem",
            {"token": token, "surface": "desktop",
             "device_label": "Test desktop"})
        self.assertEqual(status, 200, body)
        return body["session_token"], body["account"]

    def test_stage2_routes_over_http(self):
        owner_tok, owner = self.sign_in("owner@example.com")
        maya_tok, maya = self.sign_in("maya@example.com")
        status, _h, body = self.request(
            "POST", "/v1/orgs", {"name": "Harbor Lane Studio"},
            tok=owner_tok)
        self.assertEqual(status, 200, body)
        org_id = body["org"]["org_id"]
        status, _h, body = self.request(
            "POST", "/v1/orgs/%s/members" % org_id,
            {"email": "maya@example.com", "level": "member"},
            tok=owner_tok)
        self.assertEqual(status, 200, body)

        # Level change, then a stale base_revision conflict.
        status, headers, body = self.request(
            "POST", "/v1/orgs/%s/members/%s/level"
            % (org_id, maya["account_id"]),
            {"level": "admin"}, tok=owner_tok)
        self.assertEqual(status, 200, body)
        self.assertIn("X-NPC-Signature", headers)
        self.assertEqual(body["membership"]["level_name"], "admin")
        status, _h, body = self.request(
            "POST", "/v1/orgs/%s/members/%s/level"
            % (org_id, maya["account_id"]),
            {"level": "member", "base_revision": 1}, tok=owner_tok)
        self.assertEqual(status, 409, body)
        self.assertEqual(body["error"], "revision_conflict")

        # A review about Maya, her reply, her disclosure choice.
        status, _h, body = self.request(
            "POST", "/v1/orgs/%s/reviews" % org_id,
            {"subject_account_id": maya["account_id"],
             "engagement": "The Fifth Street samples run",
             "text": "Got samples to both shops a day early."},
            tok=owner_tok)
        self.assertEqual(status, 200, body)
        review_id = body["review"]["review_id"]
        status, _h, body = self.request(
            "POST", "/v1/orgs/%s/reviews/%s/reply" % (org_id, review_id),
            {"text": "Thank you. The shops made it easy."},
            tok=maya_tok)
        self.assertEqual(status, 200, body)
        self.assertEqual(body["review"]["reply"]["text"],
                         "Thank you. The shops made it easy.")
        status, _h, body = self.request(
            "POST", "/v1/orgs/%s/reviews/%s/disclosure"
            % (org_id, review_id),
            {"disclosure": "shown"}, tok=maya_tok)
        self.assertEqual(status, 200, body)
        self.assertEqual(body["review"]["disclosure"], "shown")
        status, _h, body = self.request(
            "GET", "/v1/accounts/me/work-history", tok=maya_tok)
        self.assertEqual(status, 200, body)
        self.assertEqual(len(body["reviews"]), 1)
        self.assertEqual(body["reviews"][0]["org_name"],
                         "Harbor Lane Studio")

        # A draw against the shared pool, read back in state.
        status, _h, body = self.request(
            "POST", "/v1/orgs/%s/draws" % org_id,
            {"tokens": 100000, "label": "verification"},
            tok=maya_tok)
        self.assertEqual(status, 200, body)
        self.assertEqual(body["draw"]["tokens"], 100000)
        self.assertEqual(body["pool"]["used_tokens"], 100000)
        self.assertEqual(body["pool"]["remaining_tokens"],
                         3000000000 - 100000)
        status, _h, body = self.request(
            "GET", "/v1/orgs/%s/state" % org_id, tok=maya_tok)
        self.assertEqual(status, 200, body)
        self.assertEqual(body["pool"]["used_tokens"], 100000)
        self.assertEqual(len(body["pool"]["draws"]), 1)

        # Revoke, restore, transfer: Maya ends as owner.
        status, _h, body = self.request(
            "POST", "/v1/orgs/%s/members/%s/revoke"
            % (org_id, maya["account_id"]), {}, tok=owner_tok)
        self.assertEqual(status, 200, body)
        self.assertEqual(body["membership"]["status"], "revoked")
        status, _h, body = self.request(
            "GET", "/v1/orgs/%s/state" % org_id, tok=maya_tok)
        self.assertEqual(status, 404, body)
        # Her work history survives the revocation.
        status, _h, body = self.request(
            "GET", "/v1/accounts/me/work-history", tok=maya_tok)
        self.assertEqual(len(body["reviews"]), 1)
        status, _h, body = self.request(
            "POST", "/v1/orgs/%s/members/%s/restore"
            % (org_id, maya["account_id"]), {}, tok=owner_tok)
        self.assertEqual(status, 200, body)
        self.assertEqual(body["membership"]["status"], "active")
        status, _h, body = self.request(
            "POST", "/v1/orgs/%s/transfer" % org_id,
            {"account_id": maya["account_id"]}, tok=owner_tok)
        self.assertEqual(status, 200, body)
        self.assertEqual(body["membership"]["level_name"], "owner")
        self.assertEqual(body["previous_owner_membership"]
                         ["level_name"], "admin")
        self.assertEqual(owner["account_id"],
                         body["previous_owner_membership"]["account_id"])


if __name__ == "__main__":
    unittest.main()
