"""NPC-hosted model calls (npc_verify.hosted_models).

GET /v1/account/models and POST /v1/account/models/{provider}/chat
serve the desktop's two named model choices (Ergo on Bedrock,
Muse Wonder on Meta) on NPC's own provider keys, charged to the
signed-in account's balance in $NPC on measured usage at the
PROPOSED NPC_HOSTED_MODEL_RATES.

No live calls: the hosted providers are injected fakes, accounts
come from the email-link flow against the stub mailer (the
test_agent_runs pattern), and balances are funded with operator
comp grants straight into the store. The resting-provider case
runs a default app, whose environment carries no hosted keys.
"""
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
from npc_verify import hosted_models  # noqa: E402
from npc_verify.ddb_store import DynamoDBStore  # noqa: E402
from npc_verify.models import utcnow_iso  # noqa: E402

NOW = "2026-12-02T00:00:00+00:00"
MESSAGES = [
    {"role": "system", "content": "You are Biblo."},
    {"role": "user", "content": "Say hello."},
]


class FakeHostedProvider:
    """The hosted provider's shape: complete(messages,
    max_tokens) -> (text, usage, model). Scripted per test."""

    model = "fake-hosted-1"

    def __init__(self, fn=None):
        self.calls = []
        self.fn = fn or (lambda messages, max_tokens: (
            "hello back",
            {"tokens_in": 2000, "cached_tokens_in": 0,
             "tokens_out": 500},
            "fake-hosted-1"))

    def complete(self, messages, max_tokens):
        self.calls.append((messages, max_tokens))
        return self.fn(messages, max_tokens)


class HostedModelsHttpTestCase(unittest.TestCase):
    providers = None  # subclasses override; None means default env

    def setUp(self):
        self.tmp = tempfile.mkdtemp(prefix="npc_hosted_")
        self.mailer = StubMailer()
        kwargs = {"mailer": self.mailer}
        if self.providers is not None:
            kwargs["hosted_model_providers"] = self.providers
        self.app = create_app(os.path.join(self.tmp, "t.db"),
                              os.path.join(self.tmp, "keys"), **kwargs)
        seed_all(self.app.store, self.app.keys)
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

    # -- transport ------------------------------------------------------

    def request(self, method, path, body=None, token=None,
                headers=None):
        conn = http.client.HTTPConnection("127.0.0.1", self.port,
                                          timeout=10)
        hdrs = dict(headers or {})
        payload = None
        if body is not None:
            payload = json.dumps(body).encode()
            hdrs["Content-Type"] = "application/json"
        if token:
            hdrs["Authorization"] = "Bearer " + token
        conn.request(method, path, body=payload, headers=hdrs)
        resp = conn.getresponse()
        raw = resp.read()
        conn.close()
        return resp.status, json.loads(raw)

    def post(self, path, body=None, **kw):
        return self.request("POST", path, body=body or {}, **kw)

    def get(self, path, **kw):
        return self.request("GET", path, **kw)

    # -- flow helpers -----------------------------------------------------

    def sign_in(self, email):
        status, _data = self.post("/v1/auth/email/request",
                                  {"email": email})
        self.assertEqual(status, 200)
        text = self.mailer.outbox[-1]["text"]
        token = re.search(r"token=([A-Za-z0-9_\-]+)", text).group(1)
        status, data = self.post(
            "/v1/auth/email/redeem",
            {"token": token, "surface": "web",
             "device_label": "Test browser"})
        self.assertEqual(status, 200, data)
        return data["session_token"], data["account"]["account_id"]

    def fund(self, account_id, email, amount=100):
        self._counter += 1
        now = utcnow_iso()
        out = self.app.store.grant_account_comp(
            account_id, email, amount,
            "grant_hosted_%d" % self._counter, now,
            credits.grant_expiry(now))
        self.assertEqual(out["outcome"], "granted", out)

    def ledger_row(self, account_id):
        return self.app.store.get_credit_code(
            credits.account_ledger_hash(account_id), utcnow_iso())

    def hosted_usage(self, account_id):
        return self.app.store.hosted_model_usage(
            credits.account_ledger_hash(account_id))


class TestRateMath(unittest.TestCase):
    """The proposed table's arithmetic, proven on known usage."""

    def test_ergo_full_million(self):
        # 1M input at 8,000,000 + 1M output at 24,000,000 $NPC.
        self.assertEqual(
            credits.hosted_model_cost_npc("bedrock", 1_000_000, 0,
                                          1_000_000),
            32_000_000)

    def test_wonder_cached_split(self):
        # 10,000 in of which 8,000 cached, 100 out:
        # 2,000*32 + 8,000*1.6 + 100*160 (thousands of $NPC).
        self.assertEqual(
            credits.hosted_model_cost_npc("meta", 10_000, 8_000, 100),
            92_800)

    def test_fractional_cost_rounds_up(self):
        # One Ergo input token is 8 $NPC exactly; one output
        # token is 24; a single cached Wonder token is 1.6, so 2.
        self.assertEqual(
            credits.hosted_model_cost_npc("bedrock", 1, 0, 0), 8)
        self.assertEqual(
            credits.hosted_model_cost_npc("meta", 1, 1, 0), 2)

    def test_units_for_total(self):
        self.assertEqual(credits.hosted_units_for_total(0), 0)
        self.assertEqual(credits.hosted_units_for_total(1), 1)
        self.assertEqual(credits.hosted_units_for_total(10_000), 1)
        self.assertEqual(credits.hosted_units_for_total(10_001), 2)
        self.assertEqual(credits.hosted_units_for_total(28_000), 3)


class TestRestingProviders(HostedModelsHttpTestCase):
    """No hosted keys configured (the production state today):
    the providers rest and answer plainly, charging nothing."""

    providers = None

    def test_models_lists_both_not_available_yet(self):
        token, _account_id = self.sign_in("rest@example.com")
        status, body = self.get("/v1/account/models", token=token)
        self.assertEqual(status, 200, body)
        by_id = {p["id"]: p for p in body["providers"]}
        for provider_id in ("bedrock", "meta"):
            self.assertFalse(by_id[provider_id]["hosted"]["available"])
            self.assertEqual(by_id[provider_id]["hosted"]["state"],
                             "not_available_yet")
            self.assertTrue(by_id[provider_id]["rates_proposed"])
        self.assertEqual(body["balance_npc"], 0)
        self.assertEqual(body["hosted_usage"]["calls"], 0)

    def test_chat_answers_503_and_charges_nothing(self):
        token, account_id = self.sign_in("rest@example.com")
        self.fund(account_id, "rest@example.com")
        status, body = self.post(
            "/v1/account/models/bedrock/chat",
            {"messages": MESSAGES}, token=token)
        self.assertEqual(status, 503, body)
        self.assertEqual(body["error"], "hosted_model_unavailable")
        self.assertEqual(self.hosted_usage(account_id)["calls"], 0)
        self.assertEqual(
            self.ledger_row(account_id)["ai_balance"], 100)


class TestHostedChat(HostedModelsHttpTestCase):
    def setUp(self):
        self.bedrock = FakeHostedProvider()
        self.meta = FakeHostedProvider()
        self.providers = {"bedrock": self.bedrock, "meta": self.meta}
        super().setUp()

    def test_routes_require_a_session(self):
        status, _ = self.get("/v1/account/models")
        self.assertEqual(status, 401)
        status, _ = self.post("/v1/account/models/bedrock/chat",
                              {"messages": MESSAGES})
        self.assertEqual(status, 401)
        self.assertEqual(self.bedrock.calls, [])

    def test_models_body_carries_proposed_rates(self):
        token, _account_id = self.sign_in("rates@example.com")
        status, body = self.get("/v1/account/models", token=token)
        self.assertEqual(status, 200, body)
        by_id = {p["id"]: p for p in body["providers"]}
        self.assertEqual(by_id["bedrock"]["model"],
                         "global.amazon.ergo-1.0")
        self.assertEqual(by_id["bedrock"]["input_npc_per_mtok"],
                         8_000_000)
        self.assertEqual(by_id["bedrock"]["output_npc_per_mtok"],
                         24_000_000)
        self.assertEqual(by_id["meta"]["model"], "muse-wonder-1.0")
        self.assertEqual(by_id["meta"]["input_npc_per_mtok"],
                         32_000_000)
        self.assertEqual(
            by_id["meta"]["cached_input_npc_per_mtok"], 1_600_000)
        self.assertEqual(by_id["meta"]["output_npc_per_mtok"],
                         160_000_000)
        self.assertTrue(by_id["meta"]["hosted"]["available"])
        self.assertEqual(body["min_call_npc"],
                         credits.HOSTED_MIN_CALL_NPC)

    def test_happy_path_meters_exactly(self):
        token, account_id = self.sign_in("happy@example.com")
        self.fund(account_id, "happy@example.com")  # 100 units
        status, body = self.post(
            "/v1/account/models/bedrock/chat",
            {"messages": MESSAGES}, token=token)
        self.assertEqual(status, 200, body)
        self.assertEqual(body["reply"], "hello back")
        self.assertTrue(body["hosted"])
        # 2,000 in at 8/M + 500 out at 24/M = 28,000 $NPC exact.
        self.assertEqual(body["cost_npc"], 28_000)
        self.assertEqual(body["usage"]["tokens_in"], 2000)
        self.assertEqual(body["usage"]["tokens_out"], 500)
        # 100 units = 1,000,000 $NPC; spendable after the call.
        self.assertEqual(body["balance_npc"], 1_000_000 - 28_000)
        usage = self.hosted_usage(account_id)
        self.assertEqual(usage["calls"], 1)
        self.assertEqual(usage["total_cost_npc"], 28_000)
        # ceil(28,000 / 10,000) = 3 whole units settled.
        self.assertEqual(usage["settled_units"], 3)
        self.assertEqual(body["units_charged"], 3)
        self.assertEqual(
            self.ledger_row(account_id)["ai_balance"], 97)
        # The settlement charge is keyed by the call id, once.
        rows = self.app.store._fetchall(
            "SELECT * FROM credit_charges WHERE image_identity=?",
            (body["call_id"],))
        self.assertEqual(len(rows), 1)
        self.assertEqual(rows[0]["kind"], "ai")

    def test_accumulator_settles_exactly_across_small_calls(self):
        tiny = FakeHostedProvider(lambda m, mt: (
            "ok", {"tokens_in": 100, "cached_tokens_in": 0,
                   "tokens_out": 10}, "fake-hosted-1"))
        self.app.hosted_models.providers["bedrock"] = tiny
        token, account_id = self.sign_in("tiny@example.com")
        self.fund(account_id, "tiny@example.com")
        # One call: 100*8 + 10*24 = 1,040 $NPC.
        last = None
        for _ in range(10):
            status, last = self.post(
                "/v1/account/models/bedrock/chat",
                {"messages": MESSAGES}, token=token)
            self.assertEqual(status, 200, last)
            self.assertEqual(last["cost_npc"], 1_040)
        usage = self.hosted_usage(account_id)
        self.assertEqual(usage["total_cost_npc"], 10_400)
        # ceil(10,400 / 10,000) = 2 units settled across 10 calls.
        self.assertEqual(usage["settled_units"], 2)
        self.assertEqual(
            self.ledger_row(account_id)["ai_balance"], 98)
        self.assertEqual(last["balance_npc"], 1_000_000 - 10_400)

    def test_meta_cached_usage_prices_cached_line(self):
        self.meta.fn = lambda m, mt: (
            "ok", {"tokens_in": 10_000, "cached_tokens_in": 8_000,
                   "tokens_out": 100}, "muse-wonder-1.0")
        token, account_id = self.sign_in("cached@example.com")
        self.fund(account_id, "cached@example.com")
        status, body = self.post(
            "/v1/account/models/meta/chat",
            {"messages": MESSAGES}, token=token)
        self.assertEqual(status, 200, body)
        self.assertEqual(body["cost_npc"], 92_800)
        self.assertEqual(body["usage"]["cached_tokens_in"], 8_000)

    def test_insufficient_balance_refuses_before_provider(self):
        token, account_id = self.sign_in("short@example.com")
        status, body = self.post(
            "/v1/account/models/bedrock/chat",
            {"messages": MESSAGES}, token=token)
        self.assertEqual(status, 402, body)
        self.assertEqual(body["error"], "insufficient_credits")
        self.assertEqual(body["required_npc"],
                         credits.HOSTED_MIN_CALL_NPC)
        self.assertEqual(self.bedrock.calls, [])
        self.assertEqual(self.hosted_usage(account_id)["calls"], 0)

    def test_provider_failure_charges_nothing(self):
        def boom(messages, max_tokens):
            raise hosted_models.HostedProviderError(
                "provider answered status 402", status=402)
        self.bedrock.fn = boom
        token, account_id = self.sign_in("fail@example.com")
        self.fund(account_id, "fail@example.com")
        status, body = self.post(
            "/v1/account/models/bedrock/chat",
            {"messages": MESSAGES}, token=token)
        self.assertEqual(status, 503, body)
        self.assertEqual(body["error"], "hosted_model_unavailable")
        self.assertEqual(self.hosted_usage(account_id)["calls"], 0)
        self.assertEqual(
            self.ledger_row(account_id)["ai_balance"], 100)

    def test_identity_comes_from_the_session_only(self):
        token, account_id = self.sign_in("owner@example.com")
        _token2, other_id = self.sign_in("other@example.com")
        self.fund(account_id, "owner@example.com")
        self.fund(other_id, "other@example.com")
        # A body naming the other account in every field a client
        # could try moves nothing: identity is the session.
        status, body = self.post(
            "/v1/account/models/bedrock/chat",
            {"messages": MESSAGES, "account_id": other_id,
             "email": "other@example.com", "code": "NPC-XXXX",
             "account": other_id},
            token=token)
        self.assertEqual(status, 200, body)
        self.assertEqual(self.hosted_usage(account_id)["calls"], 1)
        self.assertEqual(self.hosted_usage(other_id)["calls"], 0)
        self.assertEqual(self.ledger_row(other_id)["ai_balance"], 100)

    def test_unknown_provider_and_bad_body(self):
        token, account_id = self.sign_in("shape@example.com")
        self.fund(account_id, "shape@example.com")
        status, _body = self.post(
            "/v1/account/models/nope/chat",
            {"messages": MESSAGES}, token=token)
        self.assertEqual(status, 422)
        status, _body = self.post(
            "/v1/account/models/bedrock/chat",
            {"nope": True}, token=token)
        self.assertEqual(status, 422)
        status, _body = self.post(
            "/v1/account/models/bedrock/chat",
            {"messages": [{"role": "tool", "content": "x"}]},
            token=token)
        self.assertEqual(status, 422)
        self.assertEqual(self.bedrock.calls, [])

    def test_idempotent_replay_calls_and_charges_once(self):
        token, account_id = self.sign_in("replay@example.com")
        self.fund(account_id, "replay@example.com")
        headers = {"Idempotency-Key": "hosted-turn-1"}
        status1, body1 = self.post(
            "/v1/account/models/bedrock/chat",
            {"messages": MESSAGES}, token=token, headers=headers)
        status2, body2 = self.post(
            "/v1/account/models/bedrock/chat",
            {"messages": MESSAGES}, token=token, headers=headers)
        self.assertEqual(status1, 200, body1)
        self.assertEqual(status2, 200, body2)
        self.assertEqual(body1["call_id"], body2["call_id"])
        self.assertEqual(len(self.bedrock.calls), 1)
        self.assertEqual(self.hosted_usage(account_id)["calls"], 1)


class TestDynamoDBHostedCalls(unittest.TestCase):
    """The hosted-call log on the DynamoDB backend: the same
    contract the SQLite store proves above."""

    def setUp(self):
        self.table = fake_boto3.FakeTable("npc-verify-store-test")
        self.store = DynamoDBStore(table=self.table)

    def _call(self, call_id, cost):
        return {"call_id": call_id, "provider": "bedrock",
                "model": "global.amazon.ergo-1.0", "tokens_in": 10,
                "cached_tokens_in": 0, "tokens_out": 5,
                "usage_estimated": False, "cost_npc": cost,
                "units_charged": 0, "created_at": NOW}

    def test_record_totals_and_units_round_trip(self):
        code_hash = "a" * 64
        self.assertEqual(
            self.store.hosted_model_usage(code_hash),
            {"calls": 0, "total_cost_npc": 0, "settled_units": 0})
        self.assertTrue(self.store.add_hosted_model_call(
            code_hash, self._call("hmc_1", 28_000)))
        # A replayed record of the same call lands nothing twice.
        self.assertFalse(self.store.add_hosted_model_call(
            code_hash, self._call("hmc_1", 28_000)))
        self.assertTrue(self.store.add_hosted_model_call(
            code_hash, self._call("hmc_2", 1_040)))
        self.store.update_hosted_model_call_units(
            code_hash, "hmc_1", 3)
        usage = self.store.hosted_model_usage(code_hash)
        self.assertEqual(usage["calls"], 2)
        self.assertEqual(usage["total_cost_npc"], 29_040)
        self.assertEqual(usage["settled_units"], 3)


if __name__ == "__main__":
    unittest.main()
