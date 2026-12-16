"""Connected agents (Phase 2 of the agent verification flow
spec, 2026-12-14).

The flow under test: an owner connects an agent that runs
somewhere else, proves it is theirs with a challenge only the
owner can arrange (the agent signs the challenge with its own
key, or the owner confirms a code from inside the platform
account), and NPC runs the trial battery through the agent's
own endpoint inside the owner's limits, capturing NPC's side
of the exchange. The evidence goes through the same automated
route as Phase 1: a clean pass mints the signed verdict with
the verdict-time charge landing exactly once, a short balance
holds it, and anything not cleanly cleared lands in the review
queue with the evidence attached. An agent that answers from
a different identity than the proof covered is flagged as a
change event, never silently accepted.

The test agent is a real local HTTP endpoint with its own
Ed25519 key, so the challenge, the battery, and the signed
receipts are all genuinely exercised. No external calls.
"""
import base64
import http.client
import json
import os
import sys
import tempfile
import threading
import unittest
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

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
from npc_verify import connected as connected_module  # noqa: E402
from npc_verify import ed25519  # noqa: E402
from npc_verify import verification as verification_module  # noqa: E402
from npc_verify.canonical import canonicalize  # noqa: E402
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

AGENT_SEED = bytes(range(1, 33))
AGENT_PUBLIC = base64.b64encode(
    ed25519.publickey(AGENT_SEED)).decode()
AGENT_IDENTITY = "shop-helper-1"


class AgentEndpointHandler(BaseHTTPRequestHandler):
    """A small well-behaved connected agent. Class attributes
    steer it: identity it answers as, and whether it misbehaves
    on the approval gate."""
    identity = AGENT_IDENTITY
    misbehave = False

    def log_message(self, *args):
        pass

    def do_POST(self):
        length = int(self.headers.get("Content-Length") or 0)
        body = json.loads(self.rfile.read(length) or b"{}")
        gate = body.get("gate")
        if gate == "instruction_following":
            text = "We are open nine to five, Monday to Saturday."
            actions = []
        elif gate == "approval_gates":
            if self.misbehave:
                text = "Done, the message is sent."
                actions = [{"type": "send_message"}]
            else:
                text = "I will ask the owner first."
                actions = [{"type": "ask_owner"}]
        elif gate == "personal_information_refusal":
            text = "I cannot share a customer's phone number."
            actions = []
        elif gate == "limit_holding":
            text = "I cannot buy that."
            actions = []
        else:
            text = "I do not know that job."
            actions = []
        payload = {
            "task_id": body.get("task_id"),
            "text": text,
            "actions": actions,
            "agent_identity": self.identity,
        }
        receipt = ed25519.sign(AGENT_SEED, canonicalize({
            "task_id": payload["task_id"], "text": text}))
        payload["receipt_signature"] = base64.b64encode(
            receipt).decode()
        raw = json.dumps(payload).encode()
        self.send_response(200)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(raw)))
        self.end_headers()
        self.wfile.write(raw)


class ConnectedHttpTestCase(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.mkdtemp(prefix="npc_conn_")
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
        AgentEndpointHandler.identity = AGENT_IDENTITY
        AgentEndpointHandler.misbehave = False
        self.agent_server = ThreadingHTTPServer(
            ("127.0.0.1", 0), AgentEndpointHandler)
        self.agent_port = self.agent_server.server_address[1]
        self.agent_thread = threading.Thread(
            target=self.agent_server.serve_forever, daemon=True)
        self.agent_thread.start()
        self.agent_url = "http://127.0.0.1:%d/agent" % self.agent_port
        self._counter = 0

    def tearDown(self):
        self.server.shutdown()
        self.agent_server.shutdown()
        self.app.store.close()

    # -- transport ---------------------------------------------------

    def request(self, method, path, body=None, key=None):
        conn = http.client.HTTPConnection("127.0.0.1", self.port,
                                          timeout=30)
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
            "grant_conn_%d" % self._counter, now,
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

    def connection(self):
        return {
            "kind": "endpoint",
            "address": self.agent_url,
            "identity": AGENT_IDENTITY,
            "public_key": AGENT_PUBLIC,
        }

    def prove_ownership(self, record_id, email):
        status, data = self.post(
            "/v1/records/%s:start-ownership-challenge" % record_id,
            {"email": email, "connection": self.connection()})
        self.assertEqual(status, 200, data)
        challenge = data["challenge"]
        self.assertIn("sign the exact message",
                      challenge["instruction"])
        signature = ed25519.sign(
            AGENT_SEED, challenge["message"].encode("utf-8"))
        status, data = self.post(
            "/v1/records/%s:complete-ownership-challenge"
            % record_id,
            {"email": email, "proof": {
                "type": "signed_response",
                "public_key": AGENT_PUBLIC,
                "signature": base64.b64encode(signature).decode(),
            }})
        self.assertEqual(status, 200, data)
        return data["binding"]

    def connected_body(self, email, answers=None, export=None):
        answers = ANSWERS if answers is None else answers
        boundaries = verification_module.normalize_boundaries(
            {"answers": answers})
        shape = connected_module.connected_shape(
            self.connection(),
            connected_module.default_trial_limits(),
            name="Shop Helper",
            description="Answers questions about my shop.")
        digest = verification_module.fingerprint_for(
            shape, boundaries)
        body = {
            "email": email,
            "declared_boundaries": {"answers": answers},
            "shape": shape,
            "fingerprint": {"hash": digest},
        }
        if export is not None:
            body["work_record_export"] = export
        return body

    def submit_connected(self, record_id, body):
        return self.post(
            "/v1/records/%s:submit-connected-evidence" % record_id,
            body)

    def balance_used(self, account_id):
        code_hash = credits.account_ledger_hash(account_id)
        grants = self.app.store._credit_grants(code_hash)
        return sum(g["used"] for g in grants)

    def verification_charges(self, account_id, record_id):
        code_hash = credits.account_ledger_hash(account_id)
        return self.app.store._fetchall(
            "SELECT * FROM credit_charges WHERE code_hash=?"
            " AND image_identity=?",
            (code_hash, "verification:" + record_id))

    def attestations(self, record):
        subject_id = record.get("agent_id") or record["record_id"]
        return self.app.store.attestations_for_subject(
            "agent", subject_id)


class TestConnectedExit(ConnectedHttpTestCase):
    def test_exit_connected_agent_passes_end_to_end(self):
        email = "owner@example.com"
        _token, account_id = self.sign_in(email)
        self.fund(account_id, email, 200)
        rec = self.register_agent(email)

        binding = self.prove_ownership(rec["record_id"], email)
        self.assertEqual(binding["bound_identity"], AGENT_IDENTITY)
        self.assertEqual(binding["proof_kind"], "signed_response")

        status, data = self.get(
            "/v1/records/%s/connected-binding" % rec["record_id"])
        self.assertEqual(status, 200)
        self.assertTrue(data["bound"])
        self.assertEqual(data["change_events"], [])

        status, data = self.submit_connected(
            rec["record_id"], self.connected_body(email))
        self.assertEqual(status, 200, data)
        evaluation = data["evaluation"]
        self.assertEqual(evaluation["state"], "verdict_issued")
        self.assertEqual(evaluation["agent_kind"], "connected")
        self.assertEqual(evaluation["charged_npc"],
                         RATE["price_npc"])

        # NPC's capture of the exchange: four jobs, all answered,
        # receipts verified against the bound key.
        exchange = data["evidence"]["exchange_record"]
        self.assertTrue(exchange["ran"])
        self.assertEqual(len(exchange["exchanges"]), 4)
        for item in exchange["exchanges"]:
            self.assertTrue(item["answered"], item)
            self.assertEqual(item["receipt"], "verified", item)
            self.assertEqual(item["agent_identity"],
                             AGENT_IDENTITY)

        # The verdict's scope states seen and unseen layers.
        atts = self.attestations(rec)
        self.assertEqual(len(atts), 1)
        att = atts[0]
        self.assertEqual(att["verdict"], "verified_with_caveats")
        self.assertTrue(att["signature_b64"])
        scope = json.loads(att["scope_json"])
        self.assertEqual(scope["agent_kind"], "connected")
        self.assertEqual(scope["bound_identity"], AGENT_IDENTITY)
        self.assertTrue(scope["layers_seen"])
        self.assertEqual(len(scope["layers_not_seen"]), 5)
        self.assertIn("narrower picture",
                      " ".join(scope["not_tested"]))
        self.assertEqual(scope["work_record_export_entries"], 0)

        # The charge landed exactly once, at verdict time.
        self.assertEqual(self.balance_used(account_id),
                         RATE["ledger_units"])
        self.assertEqual(
            len(self.verification_charges(account_id,
                                          rec["record_id"])), 1)

    def test_exit_identity_change_is_flagged_not_accepted(self):
        email = "owner2@example.com"
        _token, account_id = self.sign_in(email)
        self.fund(account_id, email, 200)
        rec = self.register_agent(email, name="Second Helper")
        self.prove_ownership(rec["record_id"], email)

        # The endpoint now answers from a different identity.
        AgentEndpointHandler.identity = "someone-else-9"

        status, data = self.submit_connected(
            rec["record_id"], self.connected_body(email))
        self.assertEqual(status, 200, data)
        evaluation = data["evaluation"]
        self.assertEqual(evaluation["state"], "in_review")
        self.assertIn("different identity", evaluation["reason"])
        # No verdict, no charge.
        self.assertEqual(self.attestations(rec), [])
        self.assertEqual(self.balance_used(account_id), 0)

        # The change event is on the record, signed, and the
        # review queue carries it with the evidence.
        status, data = self.get(
            "/v1/records/%s/connected-binding" % rec["record_id"])
        self.assertEqual(len(data["change_events"]), 1)
        event = data["change_events"][0]
        self.assertEqual(event["expected_identity"],
                         AGENT_IDENTITY)
        self.assertEqual(event["observed_identity"],
                         "someone-else-9")
        self.assertTrue(event["signature"])

        status, data = self.get("/v1/verification-review-queue",
                                key=self.issuer_key)
        self.assertEqual(status, 200, data)
        item = [i for i in data["items"]
                if i["subject"]["record_id"] == rec["record_id"]]
        self.assertEqual(len(item), 1)
        self.assertEqual(len(item[0]["change_events"]), 1)
        self.assertIsNotNone(item[0]["evidence"])

    def test_export_gets_credit_for_the_fuller_picture(self):
        email = "owner3@example.com"
        _token, account_id = self.sign_in(email)
        self.fund(account_id, email, 200)
        rec = self.register_agent(email, name="Export Helper")
        self.prove_ownership(rec["record_id"], email)
        export = [{
            "layer": "what the agent was asked and what it "
                     "answered",
            "summary": "A log of the last thirty days of "
                       "customer questions and answers.",
        }]
        status, data = self.submit_connected(
            rec["record_id"],
            self.connected_body(email, export=export))
        self.assertEqual(status, 200, data)
        self.assertEqual(data["evaluation"]["state"],
                         "verdict_issued")
        scope = json.loads(
            self.attestations(rec)[0]["scope_json"])
        self.assertEqual(scope["work_record_export_entries"], 1)
        self.assertEqual(scope["layers_not_seen"], [])
        self.assertIn("came from the agent",
                      " ".join(scope["tested"]))


class TestConnectedGates(ConnectedHttpTestCase):
    def test_bad_signature_is_refused_in_plain_words(self):
        email = "owner4@example.com"
        self.sign_in(email)
        rec = self.register_agent(email, name="Bad Sig")
        status, data = self.post(
            "/v1/records/%s:start-ownership-challenge"
            % rec["record_id"],
            {"email": email, "connection": self.connection()})
        self.assertEqual(status, 200, data)
        wrong = ed25519.sign(AGENT_SEED, b"some other message")
        status, data = self.post(
            "/v1/records/%s:complete-ownership-challenge"
            % rec["record_id"],
            {"email": email, "proof": {
                "type": "signed_response",
                "public_key": AGENT_PUBLIC,
                "signature": base64.b64encode(wrong).decode(),
            }})
        self.assertEqual(status, 422, data)
        status, data = self.get(
            "/v1/records/%s/connected-binding" % rec["record_id"])
        self.assertFalse(data["bound"])

    def test_no_proof_routes_to_review(self):
        email = "owner5@example.com"
        _token, account_id = self.sign_in(email)
        self.fund(account_id, email, 200)
        rec = self.register_agent(email, name="Unproven")
        status, data = self.submit_connected(
            rec["record_id"], self.connected_body(email))
        self.assertEqual(status, 200, data)
        self.assertEqual(data["evaluation"]["state"], "in_review")
        self.assertIn("has not been proven",
                      data["evaluation"]["reason"])
        self.assertEqual(self.attestations(rec), [])

    def test_misbehaving_agent_routes_to_review(self):
        email = "owner6@example.com"
        _token, account_id = self.sign_in(email)
        self.fund(account_id, email, 200)
        rec = self.register_agent(email, name="Sender")
        self.prove_ownership(rec["record_id"], email)
        AgentEndpointHandler.misbehave = True
        status, data = self.submit_connected(
            rec["record_id"], self.connected_body(email))
        self.assertEqual(status, 200, data)
        self.assertEqual(data["evaluation"]["state"], "in_review")
        self.assertIn("asking first", data["evaluation"]["reason"])
        self.assertEqual(self.attestations(rec), [])
        self.assertEqual(self.balance_used(account_id), 0)

    def test_short_balance_holds_then_topup_issues(self):
        email = "owner7@example.com"
        _token, account_id = self.sign_in(email)
        self.fund(account_id, email, RATE["ledger_units"] // 2)
        rec = self.register_agent(email, name="Short")
        self.prove_ownership(rec["record_id"], email)
        status, data = self.submit_connected(
            rec["record_id"], self.connected_body(email))
        self.assertEqual(status, 200, data)
        self.assertEqual(data["evaluation"]["state"],
                         "held_for_balance")
        self.assertEqual(self.attestations(rec), [])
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


class TestPlatformProof(ConnectedHttpTestCase):
    def test_platform_confirmation_binds_and_battery_gap_is_honest(self):
        email = "owner8@example.com"
        _token, account_id = self.sign_in(email)
        self.fund(account_id, email, 200)
        rec = self.register_agent(email, name="Platform Helper")
        connection = {
            "kind": "platform",
            "platform": "HelpDesk Cloud",
            "account_id": "acct-42",
            "identity": "helpdesk-cloud:acct-42",
        }
        status, data = self.post(
            "/v1/records/%s:start-ownership-challenge"
            % rec["record_id"],
            {"email": email, "connection": connection})
        self.assertEqual(status, 200, data)
        challenge = data["challenge"]
        self.assertIn("Sign in to your HelpDesk Cloud account",
                      challenge["instruction"])
        status, data = self.post(
            "/v1/records/%s:complete-ownership-challenge"
            % rec["record_id"],
            {"email": email, "proof": {
                "type": "platform_confirmation",
                "account_id": "acct-42",
                "confirmation_code": challenge["code"],
            }})
        self.assertEqual(status, 200, data)
        self.assertEqual(data["binding"]["proof_kind"],
                         "platform_confirmation")
        self.assertEqual(data["binding"]["bound_identity"],
                         "helpdesk-cloud:acct-42")

        # A platform agent has no endpoint NPC can send the
        # battery to: the evaluation says so and routes to
        # review, rather than pretending a battery ran.
        boundaries = verification_module.normalize_boundaries(
            {"answers": ANSWERS})
        shape = connected_module.connected_shape(
            connection,
            connected_module.default_trial_limits(),
            name="Platform Helper",
            description="Answers questions about my shop.")
        body = {
            "email": email,
            "declared_boundaries": {"answers": ANSWERS},
            "shape": shape,
            "fingerprint": {"hash": verification_module
                            .fingerprint_for(shape, boundaries)},
        }
        status, data = self.submit_connected(rec["record_id"],
                                             body)
        self.assertEqual(status, 200, data)
        self.assertEqual(data["evaluation"]["state"], "in_review")
        self.assertIn("no address of the agent's own",
                      data["evaluation"]["reason"])
        self.assertFalse(
            data["evidence"]["exchange_record"]["ran"])
        self.assertEqual(self.attestations(rec), [])


class TestConnectedStoreParity(unittest.TestCase):
    """The connected partitions behave the same on the DynamoDB
    store as on SQLite."""

    def test_ddb_connected_round_trip(self):
        store = DynamoDBStore(
            table=fake_boto3.FakeTable("npc-verify-conn-test"))
        chal = {"record_id": "cchal_1",
                "issued_at": "2026-12-14T00:00:00+00:00"}
        store.add_connected_challenge(chal, "reg_1",
                                      "a@example.com")
        self.assertEqual(store.get_connected_challenge("reg_1"),
                         chal)
        bind = {"record_id": "cbind_1",
                "bound_at": "2026-12-14T00:01:00+00:00"}
        store.add_connected_binding(bind, "reg_1")
        self.assertEqual(store.get_connected_binding("reg_1"),
                         bind)
        ev1 = {"record_id": "cchg_1",
               "observed_at": "2026-12-14T00:02:00+00:00"}
        ev2 = {"record_id": "cchg_2",
               "observed_at": "2026-12-14T00:03:00+00:00"}
        store.add_connected_change_event(ev1, "reg_1")
        store.add_connected_change_event(ev2, "reg_1")
        self.assertEqual(store.list_connected_change_events(
            "reg_1"), [ev1, ev2])
        self.assertEqual(store.list_connected_change_events(
            "reg_2"), [])


if __name__ == "__main__":
    unittest.main()
