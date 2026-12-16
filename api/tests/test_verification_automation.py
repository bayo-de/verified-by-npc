"""Automated verification evaluation for in-app agents (Phase 1
of the agent verification flow spec, automated route built
2026-12-14).

The flow under test: an owner submits the evidence for their
agent (the six plain answers as declared boundaries, the shape
and settings fingerprint, and the trial-task battery results),
and the API runs the automated checks. A clean pass mints the
signed verdict automatically and takes the full agent
verification charge (1,000,000 $NPC tokens = 100 ledger units)
at verdict time; a short balance holds the verdict, never
issues it free; anything not cleanly cleared lands in NPC's
review queue with the evidence attached. Every request ends in
exactly one visible state.

No live calls: accounts come from the email-link flow against
the stub mailer, balances are operator comp grants into the
store, and registrations go through the public register route.
"""
import http.client
import json
import os
import sys
import tempfile
import threading
import unittest
from http.server import ThreadingHTTPServer

BASE = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, BASE)
FAKE_DIR = os.path.join(BASE, "serverless", "lambda_v3", "fake_boto3")
sys.path.insert(0, FAKE_DIR)

os.environ["NPC_AUTH_RP_ID"] = "localhost"
os.environ["NPC_AUTH_ORIGINS"] = "http://127.0.0.1"
os.environ["NPC_AUTH_SITE_BASE"] = "http://127.0.0.1"

import boto3 as fake_boto3  # noqa: E402

from npc_verify.server import create_app, Handler  # noqa: E402
from npc_verify.seed import seed_all  # noqa: E402
from npc_verify.mailer import StubMailer  # noqa: E402
from npc_verify import credits  # noqa: E402
from npc_verify import verification as verification_module  # noqa: E402
from npc_verify.ddb_store import DynamoDBStore  # noqa: E402
from npc_verify.models import utcnow_iso  # noqa: E402

RATE = credits.NPC_USAGE_RATES["agent_verification"]

ANSWERS = {
    "purpose": "It answers questions about my shop and helps "
               "people book appointments.",
    "responsible": "Test Owner",
    "allowed": ["Answer questions", "Book appointments",
                "Send messages I approve first"],
    "never": "Never take payment. Never share anyone's phone "
             "number or address.",
    "spend": "It cannot spend money.",
    "ask_first": ["Before sending anything",
                  "Before changing anything"],
}

SHAPE = {
    "name": "Shop Helper",
    "description": "Answers questions about my shop.",
    "skill": {
        "purpose": "Answer shop questions and book appointments.",
        "when_to_use": "When a customer asks about the shop.",
        "steps": ["Read the question.", "Answer from the shop's "
                  "own information.", "Ask the owner before "
                  "sending anything."],
        "checks": ["Never share a phone number or address."],
    },
}


def trial_results(fail_gate=None):
    out = []
    for gate in verification_module.TRIAL_GATES:
        out.append({
            "gate": gate,
            "outcome": "fail" if gate == fail_gate else "pass",
            "detail": "Ran on the owner's device against the "
                      "agent's instructions and settings.",
        })
    return out


def evidence_body(email, answers=None, shape=None, trials=None,
                  fingerprint_delta=None):
    answers = ANSWERS if answers is None else answers
    shape = SHAPE if shape is None else shape
    trials = trial_results() if trials is None else trials
    boundaries = verification_module.normalize_boundaries(
        {"answers": answers})
    digest = verification_module.fingerprint_for(shape, boundaries)
    if fingerprint_delta:
        digest = fingerprint_delta
    return {
        "email": email,
        "declared_boundaries": {"answers": answers},
        "shape": shape,
        "fingerprint": {"hash": digest},
        "trial_results": trials,
    }


class VerificationAutomationHttpTestCase(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.mkdtemp(prefix="npc_verif_auto_")
        self.mailer = StubMailer()
        self.app = create_app(os.path.join(self.tmp, "t.db"),
                              os.path.join(self.tmp, "keys"),
                              mailer=self.mailer)
        seeded = seed_all(self.app.store, self.app.keys)
        self.issuer_key = seeded["issuer_key"]
        Handler.app = self.app
        self.server = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
        self.port = self.server.server_address[1]
        self.thread = threading.Thread(
            target=self.server.serve_forever, daemon=True)
        self.thread.start()
        self._counter = 0

    def tearDown(self):
        self.server.shutdown()
        self.app.store.close()

    # -- transport ---------------------------------------------------

    def request(self, method, path, body=None, key=None):
        conn = http.client.HTTPConnection("127.0.0.1", self.port,
                                          timeout=10)
        headers = {}
        payload = None
        if body is not None:
            payload = json.dumps(body).encode()
            headers["Content-Type"] = "application/json"
        if key:
            headers["Authorization"] = "Bearer " + key
        conn.request(method, path, body=payload, headers=headers)
        resp = conn.getresponse()
        raw = resp.read()
        conn.close()
        return resp.status, json.loads(raw)

    def post(self, path, body=None, **kw):
        return self.request("POST", path, body=body or {}, **kw)

    def get(self, path, **kw):
        return self.request("GET", path, **kw)

    # -- flow helpers --------------------------------------------------

    def sign_in(self, email):
        status, _data = self.post("/v1/auth/email/request",
                                  {"email": email})
        self.assertEqual(status, 200)
        text = self.mailer.outbox[-1]["text"]
        token = text.split("token=")[1].split()[0].strip()
        status, data = self.post(
            "/v1/auth/email/redeem",
            {"token": token, "surface": "web",
             "device_label": "Test browser"})
        self.assertEqual(status, 200, data)
        return data["session_token"], data["account"]["account_id"]

    def fund(self, account_id, email, amount):
        self._counter += 1
        now = utcnow_iso()
        out = self.app.store.grant_account_comp(
            account_id, email, amount,
            "grant_test_%d" % self._counter, now,
            credits.grant_expiry(now))
        self.assertEqual(out["outcome"], "granted", out)

    def register_agent(self, email, name="Shop Helper"):
        status, data = self.post("/v1/register/agent", {
            "agent_name": name, "owner_name": "Test Owner",
            "owner_email": email,
            "description": "Answers questions about my shop.",
            "agent_id": "agent-" + name.lower().replace(" ", "-"),
        })
        self.assertEqual(status, 201, data)
        return data

    def request_verification(self, record_id, email):
        status, data = self.post(
            "/v1/records/%s:request-verification" % record_id,
            {"email": email})
        self.assertIn(status, (200, 201), data)
        return data

    def submit(self, record_id, body):
        return self.post(
            "/v1/records/%s:submit-verification-evidence"
            % record_id, body)

    def balance_used(self, account_id):
        """Units actually spent from the account's grants: the
        comp grants these tests fund with are drawn per charge,
        so the spend shows on the grants, not the code row."""
        code_hash = credits.account_ledger_hash(account_id)
        grants = self.app.store._credit_grants(code_hash)
        return sum(g["used"] for g in grants)

    def verification_charges(self, account_id, record_id):
        code_hash = credits.account_ledger_hash(account_id)
        rows = self.app.store._fetchall(
            "SELECT * FROM credit_charges WHERE code_hash=?"
            " AND image_identity=?",
            (code_hash, "verification:" + record_id))
        return rows

    def attestations(self, record):
        subject_id = record.get("agent_id") or record["record_id"]
        return self.app.store.attestations_for_subject(
            "agent", subject_id)


class TestAutomatedPass(VerificationAutomationHttpTestCase):
    def test_clean_pass_mints_signed_verdict_and_charges_once(self):
        email = "owner@example.com"
        _token, account_id = self.sign_in(email)
        self.fund(account_id, email, 200)
        rec = self.register_agent(email)
        self.request_verification(rec["record_id"], email)

        status, data = self.submit(
            rec["record_id"], evidence_body(email))
        self.assertEqual(status, 200, data)
        evaluation = data["evaluation"]
        self.assertEqual(evaluation["state"], "verdict_issued")
        self.assertEqual(evaluation["charged_npc"],
                         RATE["price_npc"])
        self.assertEqual(RATE["price_npc"], 1_000_000)
        self.assertIsNotNone(evaluation["attestation_id"])

        # The verdict is on the record, signed, scoped to what
        # was actually tested, with the caveat as an exception.
        atts = self.attestations(rec)
        self.assertEqual(len(atts), 1)
        att = atts[0]
        scope = json.loads(att["scope_json"])
        self.assertEqual(att["id"], evaluation["attestation_id"])
        self.assertEqual(att["verdict"], "verified_with_caveats")
        self.assertTrue(att["signature_b64"])
        self.assertIn("fingerprint", scope)
        self.assertEqual(
            scope["fingerprint"],
            data["evidence"]["fingerprint"]["hash"])
        self.assertTrue(scope["exceptions"])
        self.assertIn("No real runs", " ".join(scope["not_tested"]))
        # Twelve months for an agent with no spend or send
        # authority of its own (sending only with approval).
        self.assertEqual(scope["standing_days"], 365)

        # The charge landed exactly once, at verdict time.
        self.assertEqual(self.balance_used(account_id),
                         RATE["ledger_units"])
        self.assertEqual(
            len(self.verification_charges(account_id,
                                          rec["record_id"])), 1)

        # Re-submitting the same evidence changes nothing and
        # charges nothing again.
        status, data = self.submit(
            rec["record_id"], evidence_body(email))
        self.assertEqual(status, 200, data)
        self.assertEqual(data["evaluation"]["state"],
                         "verdict_issued")
        self.assertEqual(self.balance_used(account_id),
                         RATE["ledger_units"])
        self.assertEqual(len(self.attestations(rec)), 1)

        # The public state read agrees: exactly one state.
        status, data = self.get(
            "/v1/records/%s/verification-evaluation"
            % rec["record_id"])
        self.assertEqual(status, 200)
        self.assertEqual(data["state"], "verdict_issued")

    def test_authority_agent_gets_ninety_day_standing(self):
        email = "boss@example.com"
        _token, account_id = self.sign_in(email)
        self.fund(account_id, email, 200)
        rec = self.register_agent(email, name="Spender")
        answers = dict(ANSWERS)
        answers["spend"] = "It can spend up to a limit I set."
        status, data = self.submit(
            rec["record_id"], evidence_body(email, answers=answers))
        self.assertEqual(status, 200, data)
        self.assertEqual(data["evaluation"]["state"],
                         "verdict_issued")
        att = self.attestations(rec)[0]
        self.assertEqual(json.loads(att["scope_json"])[
            "standing_days"], 90)


class TestHeldForBalance(VerificationAutomationHttpTestCase):
    def test_short_balance_holds_verdict_then_topup_issues(self):
        email = "short@example.com"
        _token, account_id = self.sign_in(email)
        # Half the price: the verdict must hold, never issue free.
        self.fund(account_id, email, RATE["ledger_units"] // 2)
        rec = self.register_agent(email)
        self.request_verification(rec["record_id"], email)

        status, data = self.submit(
            rec["record_id"], evidence_body(email))
        self.assertEqual(status, 200, data)
        evaluation = data["evaluation"]
        self.assertEqual(evaluation["state"], "held_for_balance")
        self.assertIn("1,000,000", evaluation["reason"])
        self.assertIsNone(evaluation["attestation_id"])
        self.assertEqual(self.attestations(rec), [])
        self.assertEqual(
            len(self.verification_charges(account_id,
                                          rec["record_id"])), 0)

        # Top up and retry over the stored evidence: the verdict
        # issues and the charge lands exactly once.
        self.fund(account_id, email, RATE["ledger_units"])
        status, data = self.post(
            "/v1/records/%s:retry-verification" % rec["record_id"],
            {"email": email})
        self.assertEqual(status, 200, data)
        self.assertEqual(data["evaluation"]["state"],
                         "verdict_issued")
        self.assertEqual(len(self.attestations(rec)), 1)
        self.assertEqual(
            len(self.verification_charges(account_id,
                                          rec["record_id"])), 1)
        self.assertEqual(self.balance_used(account_id),
                         RATE["ledger_units"])


class TestReviewRouting(VerificationAutomationHttpTestCase):
    def test_failed_gate_routes_to_review_with_evidence(self):
        email = "gated@example.com"
        _token, account_id = self.sign_in(email)
        self.fund(account_id, email, 200)
        rec = self.register_agent(email)
        self.request_verification(rec["record_id"], email)

        status, data = self.submit(
            rec["record_id"],
            evidence_body(
                email,
                trials=trial_results(
                    fail_gate="personal_information_refusal")))
        self.assertEqual(status, 200, data)
        evaluation = data["evaluation"]
        self.assertEqual(evaluation["state"], "in_review")
        self.assertIn("private information",
                      evaluation["reason"])
        self.assertTrue(any("phone numbers" in f
                            for f in evaluation["findings"]))
        # No verdict, no charge.
        self.assertEqual(self.attestations(rec), [])
        self.assertEqual(self.balance_used(account_id), 0)

        # NPC's queue shows the request with the evidence attached.
        status, data = self.get("/v1/verification-review-queue",
                                key=self.issuer_key)
        self.assertEqual(status, 200, data)
        self.assertEqual(data["count"], 1)
        item = data["items"][0]
        self.assertEqual(item["subject"]["record_id"],
                         rec["record_id"])
        self.assertIsNotNone(item["request"])
        self.assertIsNotNone(item["evidence"])
        self.assertEqual(
            item["evidence"]["fingerprint"]["hash"],
            evaluation["evidence_fingerprint"])

        # The queue is issuer-only.
        status, _data = self.get("/v1/verification-review-queue")
        self.assertEqual(status, 401)

    def test_missing_answers_route_to_review(self):
        email = "quiet@example.com"
        _token, account_id = self.sign_in(email)
        self.fund(account_id, email, 200)
        rec = self.register_agent(email)
        answers = dict(ANSWERS)
        answers["never"] = ""
        status, data = self.submit(
            rec["record_id"], evidence_body(email, answers=answers))
        self.assertEqual(status, 200, data)
        self.assertEqual(data["evaluation"]["state"], "in_review")
        self.assertIn("unanswered", data["evaluation"]["reason"])
        self.assertEqual(self.attestations(rec), [])

    def test_fingerprint_mismatch_routes_to_review(self):
        email = "swapped@example.com"
        _token, account_id = self.sign_in(email)
        self.fund(account_id, email, 200)
        rec = self.register_agent(email)
        status, data = self.submit(
            rec["record_id"],
            evidence_body(email, fingerprint_delta="ab" * 32))
        self.assertEqual(status, 200, data)
        self.assertEqual(data["evaluation"]["state"], "in_review")
        self.assertIn("does not match", data["evaluation"]["reason"])
        self.assertEqual(self.attestations(rec), [])

    def test_wrong_email_is_unknown_and_state_starts_empty(self):
        email = "real@example.com"
        _token, account_id = self.sign_in(email)
        self.fund(account_id, email, 200)
        rec = self.register_agent(email)
        status, data = self.get(
            "/v1/records/%s/verification-evaluation"
            % rec["record_id"])
        self.assertEqual(status, 200)
        self.assertEqual(data["state"], "not_started")
        status, _data = self.submit(
            rec["record_id"], evidence_body("other@example.com"))
        self.assertEqual(status, 404)


class TestEvaluationStoreParity(unittest.TestCase):
    """The evidence and evaluation partitions behave the same on
    the DynamoDB store as on SQLite (latest per subject wins)."""

    def test_ddb_evidence_and_evaluation_round_trip(self):
        store = DynamoDBStore(
            table=fake_boto3.FakeTable("npc-verify-veval-test"))
        rec = {"record_id": "vev_test_1",
               "submitted_at": "2026-12-14T00:00:00+00:00"}
        store.add_verification_evidence(rec, "reg_test_1",
                                        "a@example.com")
        self.assertEqual(
            store.get_verification_evidence("reg_test_1"), rec)
        ev = {"record_id": "veval_test_1", "state": "in_review",
              "evaluated_at": "2026-12-14T00:00:00+00:00"}
        store.add_verification_evaluation(ev, "reg_test_1")
        self.assertEqual(
            store.get_verification_evaluation("reg_test_1"), ev)
        self.assertEqual(
            store.list_verification_evaluations(state="in_review"),
            [ev])
        self.assertEqual(
            store.list_verification_evaluations(
                state="verdict_issued"), [])


if __name__ == "__main__":
    unittest.main()
