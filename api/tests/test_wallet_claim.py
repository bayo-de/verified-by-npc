"""Per-record wallet-claim tests.

The claim layer over SIWE wallet control: the owner signs one
readable statement naming the exact record and its fingerprint,
and NPC mints the claim as its own signed record. These tests pin:

- the happy path: challenge, sign, claim minted, state served,
  and the same signature standing behind the wallet-control link;
- fail-closed paths: wrong wallet, expired challenge, replay,
  a challenge spent on a different record, a statement that names
  a different record;
- the boundary: claiming never edits the record and never
  changes its verification status;
- a repeat claim by the same wallet returns the claim already on
  record instead of minting a second one;
- everything stays behind NPC_IDENTITY_SIGNALS=1;
- the DynamoDB store keeps the same claim contract.

No test touches the network.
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
sys.path.insert(0, os.path.join(
    BASE, "serverless", "lambda_v3", "fake_boto3"))

os.environ.setdefault("NPC_ALLOW_LOOPBACK_FETCH", "1")

from npc_verify import ethkeys, linking, pact, registry  # noqa: E402
from npc_verify.server import Handler, create_app  # noqa: E402
from npc_verify.seed import seed_all  # noqa: E402

FLAG = registry.IDENTITY_SIGNALS_ENV
WALLET_KEY = 1
WALLET = "0x7E5F4552091A69125d5DfCb7b8C2659029395Bdf"
OTHER_KEY = 2

ENV_KEYS = (FLAG, "NPC_PUBLIC_BASE_URL")


class ClaimTestCase(unittest.TestCase):
    """An app over real HTTP, with the linking flag switched on."""

    @classmethod
    def setUpClass(cls):
        cls.tmp = tempfile.mkdtemp(prefix="npc_claim_test_")
        cls.app = create_app(
            os.path.join(cls.tmp, "t.db"),
            os.path.join(cls.tmp, "keys"))
        seed_all(cls.app.store, cls.app.keys)
        Handler.app = cls.app
        cls.server = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
        cls.port = cls.server.server_address[1]
        cls.thread = threading.Thread(
            target=cls.server.serve_forever, daemon=True)
        cls.thread.start()

    @classmethod
    def tearDownClass(cls):
        cls.server.shutdown()
        cls.app.store.close()

    def setUp(self):
        self._saved = {k: os.environ.get(k) for k in ENV_KEYS}
        os.environ[FLAG] = "1"
        os.environ["NPC_PUBLIC_BASE_URL"] = "https://api.npclabs.xyz"

    def tearDown(self):
        for key, value in self._saved.items():
            if value is None:
                os.environ.pop(key, None)
            else:
                os.environ[key] = value

    # -- HTTP plumbing ------------------------------------------------
    def request(self, method, path, body=None):
        conn = http.client.HTTPConnection("127.0.0.1", self.port,
                                          timeout=10)
        payload = None
        headers = {}
        if body is not None:
            payload = json.dumps(body).encode()
            headers["Content-Type"] = "application/json"
        conn.request(method, path, body=payload, headers=headers)
        resp = conn.getresponse()
        data = resp.read()
        out = resp.status, data
        conn.close()
        return out

    def get(self, path):
        return self.request("GET", path)

    def post(self, path, body=None):
        return self.request("POST", path, body=body)

    # -- domain helpers -------------------------------------------------
    _counter = [0]

    def fresh_email(self, tag):
        ClaimTestCase._counter[0] += 1
        return "%s-%d@example.com" % (tag, ClaimTestCase._counter[0])

    def register_agent(self, email):
        status, data = self.post("/v1/register/agent", body={
            "agent_name": "Harbor Helper",
            "owner_name": "Test Owner",
            "owner_email": email,
            "homepage": "https://example.com/harbor-helper",
        })
        self.assertEqual(status, 201, data)
        return json.loads(data)

    def challenge(self, record_id, email, wallet=WALLET):
        status, data = self.post(
            "/v1/records/%s/wallet-claim/challenge" % record_id,
            body={"email": email, "wallet_address": wallet})
        self.assertEqual(status, 201, data)
        return json.loads(data)["challenge"]

    def sign(self, key, message):
        return "0x" + ethkeys.sign_personal(
            key, message.encode()).hex()

    def verify(self, record_id, email, challenge, signature,
               message=None):
        return self.post(
            "/v1/records/%s/wallet-claim/verify" % record_id,
            body={"email": email,
                  "challenge_id": challenge["challenge_id"],
                  "message": message or challenge["message"],
                  "signature": signature})

    def claim_state(self, record_id):
        status, data = self.get(
            "/v1/records/%s/wallet-claim" % record_id)
        self.assertEqual(status, 200, data)
        return json.loads(data)


class WalletClaimFlowTests(ClaimTestCase):

    def test_happy_path_claims_and_links(self):
        email = self.fresh_email("claim-ok")
        rec = self.register_agent(email)
        rid = rec["record_id"]
        before = json.loads(self.get("/v1/records/" + rid)[1])

        challenge = self.challenge(rid, email)
        # the signed statement binds the record and its fingerprint
        self.assertIn(rid, challenge["message"])
        fingerprint = linking.record_fingerprint(before)
        self.assertEqual(challenge["record_fingerprint"], fingerprint)
        self.assertIn(fingerprint, challenge["message"])
        self.assertIn(WALLET, challenge["message"])

        status, data = self.verify(
            rid, email, challenge,
            self.sign(WALLET_KEY, challenge["message"]))
        self.assertEqual(status, 201, data)
        out = json.loads(data)
        self.assertTrue(out["created"])
        claim = out["claim"]
        self.assertTrue(pact.verify_record(self.app.keys, claim))
        self.assertEqual(claim["record_type"],
                         "npc.wallet.record_claim")
        self.assertEqual(claim["subject_record_id"], rid)
        self.assertEqual(claim["wallet_claimed_by"], WALLET)
        self.assertEqual(claim["record_fingerprint"], fingerprint)
        self.assertEqual(claim["verification_status"],
                         before["status"])

        # the public state names the claimant
        state = self.claim_state(rid)
        self.assertTrue(state["claimed"])
        self.assertEqual(state["wallet_claimed_by"], WALLET)
        self.assertEqual(state["claim_count"], 1)
        self.assertIn("Verification is separate", state["boundary"])

        # one signature also stood behind the wallet-control link
        links = self.app.store.list_identity_links(rid)
        siwe = [r for r in links
                if r["signal"]["provider"] == "siwe"]
        self.assertEqual(len(siwe), 1)
        self.assertEqual(siwe[0]["signal"]["subject_ref"], WALLET)

    def test_claim_does_not_alter_the_record_or_its_status(self):
        email = self.fresh_email("claim-status")
        rec = self.register_agent(email)
        rid = rec["record_id"]
        before = json.loads(self.get("/v1/records/" + rid)[1])
        challenge = self.challenge(rid, email)
        status, data = self.verify(
            rid, email, challenge,
            self.sign(WALLET_KEY, challenge["message"]))
        self.assertEqual(status, 201, data)
        after = json.loads(self.get("/v1/records/" + rid)[1])
        self.assertEqual(after, before)
        self.assertEqual(after["status"],
                         "registered_checks_pending")
        self.assertNotIn("wallet_claimed_by", after)

    def test_wrong_wallet_signature_fails_closed(self):
        email = self.fresh_email("claim-wrong")
        rec = self.register_agent(email)
        rid = rec["record_id"]
        challenge = self.challenge(rid, email)
        status, data = self.verify(
            rid, email, challenge,
            self.sign(OTHER_KEY, challenge["message"]))
        self.assertEqual(status, 422, data)
        self.assertFalse(self.claim_state(rid)["claimed"])

    def test_replay_of_a_used_challenge_fails(self):
        email = self.fresh_email("claim-replay")
        rec = self.register_agent(email)
        rid = rec["record_id"]
        challenge = self.challenge(rid, email)
        signature = self.sign(WALLET_KEY, challenge["message"])
        status, _ = self.verify(rid, email, challenge, signature)
        self.assertEqual(status, 201)
        status, data = self.verify(rid, email, challenge, signature)
        self.assertEqual(status, 422, data)
        self.assertIn("already used", data.decode())
        self.assertEqual(self.claim_state(rid)["claim_count"], 1)

    def test_challenge_for_another_record_fails(self):
        email_a = self.fresh_email("claim-mismatch-a")
        email_b = self.fresh_email("claim-mismatch-b")
        rec_a = self.register_agent(email_a)
        rec_b = self.register_agent(email_b)
        challenge = self.challenge(rec_a["record_id"], email_a)
        status, data = self.verify(
            rec_b["record_id"], email_b, challenge,
            self.sign(WALLET_KEY, challenge["message"]))
        self.assertEqual(status, 422, data)
        self.assertFalse(
            self.claim_state(rec_b["record_id"])["claimed"])

    def test_statement_for_another_record_fails(self):
        email = self.fresh_email("claim-stmt")
        rec = self.register_agent(email)
        other = self.register_agent(email)
        rid = rec["record_id"]
        challenge = self.challenge(rid, email)
        subject = self.app.store.get_registration(rid)
        wrong_statement = linking.claim_statement(
            other["record_id"],
            linking.record_fingerprint(
                self.app.store.get_registration(
                    other["record_id"])))
        message = linking.build_siwe_message(
            challenge["domain"], WALLET,
            linking.public_base_url(), challenge["chain_id"],
            challenge["nonce"],
            "2026-10-19T00:00:00+00:00", challenge["expires_at"],
            statement=wrong_statement)
        self.assertIsNotNone(subject)
        status, data = self.verify(
            rid, email, challenge,
            self.sign(WALLET_KEY, message), message=message)
        self.assertEqual(status, 422, data)
        self.assertIn("claim statement", data.decode())
        self.assertFalse(self.claim_state(rid)["claimed"])

    def test_repeat_claim_returns_the_existing_claim(self):
        email = self.fresh_email("claim-again")
        rec = self.register_agent(email)
        rid = rec["record_id"]
        first = self.challenge(rid, email)
        status, data = self.verify(
            rid, email, first, self.sign(WALLET_KEY, first["message"]))
        self.assertEqual(status, 201, data)
        claim_id = json.loads(data)["claim"]["record_id"]
        second = self.challenge(rid, email)
        status, data = self.verify(
            rid, email, second,
            self.sign(WALLET_KEY, second["message"]))
        self.assertEqual(status, 200, data)
        out = json.loads(data)
        self.assertFalse(out["created"])
        self.assertEqual(out["claim"]["record_id"], claim_id)
        self.assertEqual(self.claim_state(rid)["claim_count"], 1)

    def test_wrong_email_gets_the_unknown_answer(self):
        email = self.fresh_email("claim-owner")
        rec = self.register_agent(email)
        status, _ = self.post(
            "/v1/records/%s/wallet-claim/challenge" % rec["record_id"],
            body={"email": self.fresh_email("claim-stranger"),
                  "wallet_address": WALLET})
        self.assertEqual(status, 404)

    def test_flag_off_refuses(self):
        email = self.fresh_email("claim-flag")
        rec = self.register_agent(email)
        os.environ[FLAG] = "0"
        status, _ = self.post(
            "/v1/records/%s/wallet-claim/challenge" % rec["record_id"],
            body={"email": email, "wallet_address": WALLET})
        self.assertEqual(status, 503)
        status, _ = self.get(
            "/v1/records/%s/wallet-claim" % rec["record_id"])
        self.assertEqual(status, 503)


class WalletClaimUnitTests(ClaimTestCase):

    def test_expired_challenge_fails(self):
        email = self.fresh_email("claim-expired")
        rec = self.register_agent(email)
        subject = self.app.store.get_registration(rec["record_id"])
        out = linking.start_wallet_claim_challenge(
            self.app.store, subject, email, WALLET,
            "2026-10-19T00:00:00+00:00")
        signature = "0x" + ethkeys.sign_personal(
            WALLET_KEY, out["message"].encode()).hex()
        claim, created, problems = linking.complete_wallet_claim(
            self.app.store, self.app.keys, subject,
            out["challenge_id"], out["message"], signature,
            "2026-10-19T00:11:00+00:00")
        self.assertIsNone(claim)
        self.assertFalse(created)
        self.assertTrue(any("expired" in p for p in problems),
                        problems)

    def test_fingerprint_changes_with_the_record(self):
        email = self.fresh_email("claim-fp")
        rec = self.register_agent(email)
        subject = self.app.store.get_registration(rec["record_id"])
        fp = linking.record_fingerprint(subject)
        changed = dict(subject)
        changed["agent_name"] = "A Different Agent"
        self.assertNotEqual(fp, linking.record_fingerprint(changed))
        # the signature envelope is not part of the fingerprint
        stripped = {k: v for k, v in subject.items()
                    if k not in ("signature", "key_id")}
        self.assertEqual(fp, linking.record_fingerprint(stripped))


class WalletClaimDynamoTests(unittest.TestCase):

    def test_ddb_claim_flow_end_to_end(self):
        # The full claim flow on the DynamoDB backend, not just the
        # record round trip: challenge rows there carry no default
        # consumed_at, and the flow must still fail and succeed in
        # the right places.
        import tempfile as _tempfile
        import boto3 as fake_boto3
        from npc_verify.ddb_store import DynamoDBStore
        from npc_verify.keys import KeyRegistry
        tmp = _tempfile.mkdtemp(prefix="npc_claim_ddb_")
        os.environ[FLAG] = "1"
        store = DynamoDBStore(
            table=fake_boto3.FakeTable("npc-verify-claim-flow"))
        keys = KeyRegistry(store, os.path.join(tmp, "keys"))
        keys.ensure_bootstrap()
        seed_all(store, keys)
        email = "ddb-claim@example.com"
        rec = registry.mint_agent_registration(
            store, keys,
            {"agent_name": "Harbor Helper",
             "owner_name": "Test Owner",
             "owner_email": email,
             "homepage": "https://example.com/harbor-helper"},
            email, "203.0.113.9")
        subject = store.get_registration(rec["record_id"])
        out = linking.start_wallet_claim_challenge(
            store, subject, email, WALLET,
            "2026-10-19T00:00:00+00:00")
        bad = "0x" + ethkeys.sign_personal(
            OTHER_KEY, out["message"].encode()).hex()
        claim, created, problems = linking.complete_wallet_claim(
            store, keys, subject, out["challenge_id"],
            out["message"], bad, "2026-10-19T00:01:00+00:00")
        self.assertIsNone(claim)
        self.assertTrue(problems)
        out = linking.start_wallet_claim_challenge(
            store, subject, email, WALLET,
            "2026-10-19T00:02:00+00:00")
        sig = "0x" + ethkeys.sign_personal(
            WALLET_KEY, out["message"].encode()).hex()
        claim, created, problems = linking.complete_wallet_claim(
            store, keys, subject, out["challenge_id"],
            out["message"], sig, "2026-10-19T00:03:00+00:00")
        self.assertEqual(problems, [])
        self.assertTrue(created)
        self.assertEqual(claim["wallet_claimed_by"], WALLET)
        state = linking.build_wallet_claim_state(store, subject)
        self.assertTrue(state["claimed"])
        self.assertEqual(state["claim_count"], 1)

    def test_ddb_claim_round_trip(self):
        import boto3 as fake_boto3
        from npc_verify.ddb_store import DynamoDBStore
        store = DynamoDBStore(
            table=fake_boto3.FakeTable("npc-verify-claim-test"))
        claim = {"record_id": "wclaim_test_1",
                 "subject_record_id": "reg_test_1",
                 "wallet_claimed_by": WALLET,
                 "claimed_at": "2026-10-19T00:00:00+00:00",
                 "record_type": "npc.wallet.record_claim"}
        self.assertTrue(store.add_wallet_claim(claim))
        self.assertFalse(store.add_wallet_claim(claim))
        self.assertEqual(store.get_wallet_claim("wclaim_test_1"),
                         claim)
        self.assertEqual(
            [c["record_id"]
             for c in store.list_wallet_claims("reg_test_1")],
            ["wclaim_test_1"])
        self.assertEqual(store.list_wallet_claims("reg_other"), [])


if __name__ == "__main__":
    unittest.main()
