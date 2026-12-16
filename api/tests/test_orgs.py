"""Organization routes (org server layer, stage 1) end to end over
loopback HTTP: two accounts signed in through the email-link flow
(stub mailer), org create, member add with a permission level,
brain filed at two floors, and the state read filtered by the
requester's level. Every answer rides the signed envelope.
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

from npc_verify.mailer import StubMailer  # noqa: E402
from npc_verify.seed import seed_all  # noqa: E402
from npc_verify.server import Handler, create_app  # noqa: E402


class OrgHttpTestCase(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.tmp = tempfile.mkdtemp(prefix="npc_orgs_test_")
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

    # -- transport ---------------------------------------------------------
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
        match = re.search(r"token=([A-Za-z0-9_\-]+)", text)
        link_secret = match.group(1)
        status, _h, body = self.request(
            "POST", "/v1/auth/email/redeem",
            {"token": link_secret, "surface": "desktop",
             "device_label": "Test desktop"})
        self.assertEqual(status, 200, body)
        return body["session_token"], body["account"]

    # -- the flow ------------------------------------------------------------
    def test_org_flow_over_http(self):
        owner_tok, owner = self.sign_in("owner@example.com")
        maya_tok, maya = self.sign_in("maya@example.com")

        # Signed out, the routes do not answer.
        status, _h, _b = self.request("GET", "/v1/orgs")
        self.assertEqual(status, 401)

        status, headers, body = self.request(
            "POST", "/v1/orgs", {"name": "Harbor Lane Studio"},
            tok=owner_tok)
        self.assertEqual(status, 200, body)
        self.assertIn("X-NPC-Signature", headers)
        org_id = body["org"]["org_id"]
        self.assertEqual(body["membership"]["level_name"], "owner")

        status, _h, body = self.request(
            "POST", "/v1/orgs/%s/members" % org_id,
            {"email": "maya@example.com", "level": "member"},
            tok=owner_tok)
        self.assertEqual(status, 200, body)
        self.assertEqual(body["membership"]["account_id"],
                         maya["account_id"])

        status, _h, body = self.request(
            "POST", "/v1/orgs/%s/brain" % org_id,
            {"text": "Team-visible note."}, tok=owner_tok)
        self.assertEqual(status, 200, body)
        status, _h, body = self.request(
            "POST", "/v1/orgs/%s/brain" % org_id,
            {"text": "Owners-only note.", "min_level": "owner"},
            tok=owner_tok)
        self.assertEqual(status, 200, body)

        # The member's state is filtered to her level; the owner's
        # is not. The org list names her org and her level.
        status, _h, body = self.request(
            "GET", "/v1/orgs/%s/state" % org_id, tok=maya_tok)
        self.assertEqual(status, 200, body)
        self.assertEqual([e["text"] for e in body["brain"]],
                         ["Team-visible note."])
        self.assertEqual(body["you"]["level_name"], "member")
        status, _h, body = self.request(
            "GET", "/v1/orgs/%s/state" % org_id, tok=owner_tok)
        self.assertEqual(status, 200, body)
        self.assertEqual(len(body["brain"]), 2)
        self.assertEqual(body["revision"], 4)
        status, _h, body = self.request("GET", "/v1/orgs", tok=maya_tok)
        self.assertEqual([o["org_id"] for o in body["orgs"]], [org_id])
        self.assertEqual(body["orgs"][0]["level_name"], "member")

        # A stranger with an account reads nothing and is told the
        # org is not on their record.
        tom_tok, _tom = self.sign_in("tom@example.com")
        status, _h, body = self.request(
            "GET", "/v1/orgs/%s/state" % org_id, tok=tom_tok)
        self.assertEqual(status, 404)
        self.assertEqual(body["error"], "not_found")


if __name__ == "__main__":
    unittest.main()
