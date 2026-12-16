"""Org reviews and portable work history (org server layer,
stage 2, S2-T2): signed issuance by an admin or the owner, the
subject's signed right of reply on the same record, selective
disclosure by the subject alone, and the work-history read that
follows the person across orgs, revoked grants included. The
single _review_visible filter serves both state_for and the
work-history read; the named comparison test pins that.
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
from npc_verify.orgs import OrgError, OrgService  # noqa: E402
from npc_verify.server import create_app  # noqa: E402


class OrgReviewsTestCase(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.tmp = tempfile.mkdtemp(prefix="npc_org_reviews_")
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

    def create(self, name="Harbor Lane Studio", tier="business"):
        out = self.orgs.create_org(self.owner, name, tier=tier)
        return out["org"]["org_id"]

    def add(self, org_id, email, level):
        return self.orgs.add_member(self.owner, org_id, email,
                                    level)["membership"]

    def assert_org_error(self, status, error, fn, *args, **kw):
        with self.assertRaises(OrgError) as ctx:
            fn(*args, **kw)
        self.assertEqual(ctx.exception.status, status)
        if error:
            self.assertEqual(ctx.exception.body["error"], error)
        return ctx.exception

    def issue(self, org_id, subject=None, actor=None,
              engagement="The Fifth Street samples run",
              text="Got samples to both shops a day early."):
        return self.orgs.issue_review(
            actor or self.owner, org_id,
            (subject or self.maya)["account_id"], engagement,
            text)["review"]

    # -- issuance --------------------------------------------------------------
    def test_issue_review_signed_and_hidden_by_default(self):
        org_id = self.create()
        self.add(org_id, "maya@example.com", "member")
        review = self.issue(org_id)
        self.assertTrue(review["review_id"].startswith("rev_"))
        self.assertEqual(review["org_id"], org_id)
        self.assertEqual(review["subject_account_id"],
                         self.maya["account_id"])
        self.assertEqual(review["issued_by"], self.owner["account_id"])
        self.assertEqual(review["disclosure"], "hidden")
        self.assertIsNone(review["reply"])
        core = {"review_id": review["review_id"], "org_id": org_id,
                "subject_account_id": review["subject_account_id"],
                "engagement": review["engagement"],
                "text": review["text"],
                "issued_by": review["issued_by"],
                "issued_at": review["issued_at"]}
        sig = base64.b64decode(review["signature"])
        self.assertTrue(self.app.keys.verify(
            review["key_id"], canonicalize(core), sig))

    def test_issue_review_requires_admin_and_active_subject(self):
        org_id = self.create()
        self.add(org_id, "maya@example.com", "member")
        self.add(org_id, "tom@example.com", "member")
        # A plain member issues no reviews.
        self.assert_org_error(
            403, "not_permitted", self.orgs.issue_review,
            self.tom, org_id, self.maya["account_id"],
            "An engagement", "Some text.")
        # The subject must be an active member of this org.
        self.assert_org_error(
            404, "member_not_found", self.orgs.issue_review,
            self.owner, org_id, self.ana["account_id"],
            "An engagement", "Some text.")
        self.orgs.revoke_member(self.owner, org_id,
                                self.maya["account_id"])
        self.assert_org_error(
            404, "member_not_found", self.orgs.issue_review,
            self.owner, org_id, self.maya["account_id"],
            "An engagement", "Some text.")
        # An admin issues; a stranger is told nothing (404).
        self.orgs.restore_member(self.owner, org_id,
                                 self.maya["account_id"])
        self.orgs.set_level(self.owner, org_id,
                            self.tom["account_id"], "admin")
        review = self.issue(org_id, actor=self.tom)
        self.assertEqual(review["issued_by"], self.tom["account_id"])
        self.assert_org_error(
            404, "not_found", self.orgs.issue_review,
            self.ana, org_id, self.maya["account_id"],
            "An engagement", "Some text.")

    def test_issue_review_needs_engagement_and_text(self):
        org_id = self.create()
        self.add(org_id, "maya@example.com", "member")
        self.assert_org_error(
            400, "bad_request", self.orgs.issue_review,
            self.owner, org_id, self.maya["account_id"], "", "Text.")
        self.assert_org_error(
            400, "bad_request", self.orgs.issue_review,
            self.owner, org_id, self.maya["account_id"],
            "An engagement", "  ")

    # -- reply and disclosure ----------------------------------------------------
    def test_reply_is_subject_only_and_signed(self):
        org_id = self.create()
        self.add(org_id, "maya@example.com", "member")
        self.add(org_id, "tom@example.com", "admin")
        review = self.issue(org_id)
        # Not the issuer, not another admin: the subject alone.
        self.assert_org_error(
            403, "not_permitted", self.orgs.reply_review,
            self.owner, org_id, review["review_id"], "Reply.")
        self.assert_org_error(
            403, "not_permitted", self.orgs.reply_review,
            self.tom, org_id, review["review_id"], "Reply.")
        # A stranger learns nothing, not even that the review exists.
        self.assert_org_error(
            404, "not_found", self.orgs.reply_review,
            self.ana, org_id, review["review_id"], "Reply.")
        out = self.orgs.reply_review(
            self.maya, org_id, review["review_id"],
            "Thank you. The shops made it easy.")
        reply = out["review"]["reply"]
        self.assertEqual(reply["text"],
                         "Thank you. The shops made it easy.")
        self.assertEqual(reply["subject_account_id"],
                         self.maya["account_id"])
        core = {"review_id": review["review_id"], "org_id": org_id,
                "subject_account_id": self.maya["account_id"],
                "text": reply["text"], "replied_at": reply["at"]}
        sig = base64.b64decode(reply["signature"])
        self.assertTrue(self.app.keys.verify(
            reply["key_id"], canonicalize(core), sig))
        # The reply rides the record on every later read.
        state = self.orgs.state_for(self.maya, org_id)
        self.assertEqual(state["reviews"][0]["reply"]["text"],
                         reply["text"])

    def test_disclosure_is_subject_only_and_validated(self):
        org_id = self.create()
        self.add(org_id, "maya@example.com", "member")
        self.add(org_id, "tom@example.com", "member")
        review = self.issue(org_id)
        # Hidden: Tom (member) does not see it; Maya and owner do.
        self.assertEqual(self.orgs.state_for(self.tom, org_id)
                         ["reviews"], [])
        self.assert_org_error(
            403, "not_permitted", self.orgs.set_review_disclosure,
            self.owner, org_id, review["review_id"], "shown")
        self.assert_org_error(
            400, "bad_disclosure", self.orgs.set_review_disclosure,
            self.maya, org_id, review["review_id"], "everyone")
        out = self.orgs.set_review_disclosure(
            self.maya, org_id, review["review_id"], "shown")
        self.assertEqual(out["review"]["disclosure"], "shown")
        self.assertEqual(len(self.orgs.state_for(self.tom, org_id)
                             ["reviews"]), 1)
        # Hiding it again closes it to the team, not to the subject.
        self.orgs.set_review_disclosure(
            self.maya, org_id, review["review_id"], "hidden")
        self.assertEqual(self.orgs.state_for(self.tom, org_id)
                         ["reviews"], [])
        self.assertEqual(len(self.orgs.state_for(self.maya, org_id)
                             ["reviews"]), 1)

    def test_viewer_sees_own_reviews_only_even_when_shown(self):
        org_id = self.create()
        self.add(org_id, "maya@example.com", "member")
        self.add(org_id, "tom@example.com", "viewer")
        review = self.issue(org_id)
        self.orgs.set_review_disclosure(
            self.maya, org_id, review["review_id"], "shown")
        # Design section 3: a viewer sees their own reviews only;
        # "shown" opens a review to members, not to viewers.
        self.assertEqual(self.orgs.state_for(self.tom, org_id)
                         ["reviews"], [])

    # -- work history --------------------------------------------------------------
    def test_work_history_across_orgs_including_revoked(self):
        org_a = self.create("Studio A")
        org_b = self.create("Studio B")
        self.add(org_a, "maya@example.com", "member")
        self.add(org_b, "maya@example.com", "member")
        self.issue(org_a, engagement="Engagement A")
        self.issue(org_b, engagement="Engagement B")

        def history_here():
            return [r for r in
                    self.orgs.work_history(self.maya)["reviews"]
                    if r["org_id"] in (org_a, org_b)]

        self.assertEqual(
            sorted((r["org_name"], r["engagement"])
                   for r in history_here()),
            [("Studio A", "Engagement A"), ("Studio B", "Engagement B")])
        # Revocation ends the place in the instance, not the history:
        # the portable record follows the person.
        self.orgs.revoke_member(self.owner, org_a,
                                self.maya["account_id"])
        self.assertEqual(len(history_here()), 2)
        self.assertIn("Studio A",
                      [r["org_name"] for r in history_here()])
        # Someone else's history is empty; reviews never leak across.
        self.assertEqual(self.orgs.work_history(self.tom)["reviews"],
                         [])
        self.assertEqual(
            [r["subject_account_id"]
             for r in self.orgs.work_history(self.owner)["reviews"]],
            [])

    def test_work_history_filter_applies_on_state_and_history_reads(self):
        """Review Focus 2: one filter, both read paths. The set of
        Maya's reviews visible in org state (to Maya, and the hidden
        one invisible to a teammate) must match the work-history
        read for the same org, before and after disclosure flips
        and after revocation."""
        org_id = self.create()
        self.add(org_id, "maya@example.com", "member")
        self.add(org_id, "tom@example.com", "member")
        hidden = self.issue(org_id, engagement="Hidden engagement")
        shown = self.issue(org_id, engagement="Shown engagement")
        self.orgs.set_review_disclosure(
            self.maya, org_id, shown["review_id"], "shown")

        def state_ids(account):
            return sorted(r["review_id"] for r in
                          self.orgs.state_for(account, org_id)
                          ["reviews"])

        def history_ids(account):
            return sorted(r["review_id"] for r in
                          self.orgs.work_history(account)["reviews"]
                          if r["org_id"] == org_id)

        # The subject's two reads agree exactly, hidden included.
        self.assertEqual(state_ids(self.maya),
                         sorted([hidden["review_id"],
                                 shown["review_id"]]))
        self.assertEqual(history_ids(self.maya), state_ids(self.maya))
        # The teammate's state read holds only the shown review, and
        # their own work history holds none of Maya's.
        self.assertEqual(state_ids(self.tom), [shown["review_id"]])
        self.assertEqual(history_ids(self.tom), [])
        # Flipping disclosure moves both reads together.
        self.orgs.set_review_disclosure(
            self.maya, org_id, hidden["review_id"], "shown")
        self.assertEqual(len(state_ids(self.tom)), 2)
        self.assertEqual(history_ids(self.maya), state_ids(self.maya))
        self.orgs.set_review_disclosure(
            self.maya, org_id, shown["review_id"], "hidden")
        self.assertEqual(state_ids(self.tom), [hidden["review_id"]])
        self.assertEqual(history_ids(self.maya), state_ids(self.maya))
        # After revocation the state read closes entirely while the
        # portable history still carries both reviews, whole.
        self.orgs.revoke_member(self.owner, org_id,
                                self.maya["account_id"])
        self.assert_org_error(404, "not_found", self.orgs.state_for,
                              self.maya, org_id)
        self.assertEqual(history_ids(self.maya),
                         sorted([hidden["review_id"],
                                 shown["review_id"]]))


if __name__ == "__main__":
    unittest.main()
