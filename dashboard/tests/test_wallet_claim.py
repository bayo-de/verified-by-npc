"""Wallet claim (per-record wallet claiming): the dashboard half.

Pins: a registration card carries the claim container; the
live-lookup scripts ship the claim module and its page wiring and
invoke the box builder for the looked-up record; the verify-yours
result offers the box too; and the shipped module text carries the
boundary words (a claim is not verification) and the message-only
signing rule (personal_sign, never a transaction call).
"""
import unittest

try:
    from tests import helpers  # noqa: F401  (puts the package on path)
except ImportError:  # pragma: no cover - direct invocation
    import helpers  # noqa: F401

from dashboard import views  # noqa: E402


REC = {
    "record_type": "npc.registry.agent_registration",
    "record_id": "reg_abc",
    "kind": "agent", "agent_name": "Harbor Helper",
    "owner_name": "Test Owner",
    "registered_at": "2026-10-19T00:00:00+00:00",
    "key_id": "k1", "checks_run": [], "checks_not_run": [],
}


class WalletClaimHtmlTests(unittest.TestCase):

    def test_container_markup(self):
        html = views.wallet_claim_html("reg_abc",
                                       "https://api.example")
        self.assertIn('class="npc-wallet-claim"', html)
        self.assertIn('data-record-id="reg_abc"', html)
        self.assertIn('data-api-base="https://api.example"', html)

    def test_registration_card_carries_the_container(self):
        html = views.registration_result(REC)
        self.assertIn('class="npc-wallet-claim"', html)
        self.assertIn('data-record-id="reg_abc"', html)


class WalletClaimWiringTests(unittest.TestCase):

    def test_live_lookup_ships_module_and_wiring(self):
        html = views.live_lookup_marker("https://api.example")
        self.assertIn("NPCWalletClaim", html)
        self.assertIn("npcWalletClaimBox", html)
        self.assertIn("/wallet-claim/challenge", html)
        self.assertIn("/wallet-claim/verify", html)

    def test_lookup_flow_invokes_the_box(self):
        self.assertIn("window.npcWalletClaimBox(id, base)",
                      views.LIVE_LOOKUP_JS)

    def test_verify_result_offers_the_box(self):
        self.assertIn("window.npcWalletClaimBox(rec.record_id, base)",
                      views.VERIFY_JS)

    def test_verify_page_ships_module_and_wiring(self):
        # The Verify yours result calls window.npcWalletClaimBox;
        # the page itself must define it, or the claim box can
        # never appear there.
        html = views.verify_view("https://api.example")
        self.assertIn("NPCWalletClaim", html)
        self.assertIn("window.npcWalletClaimBox = buildBox", html)
        self.assertIn("Connect wallet and sign to claim", html)

    def test_file_result_offers_the_box(self):
        self.assertIn("window.npcWalletClaimBox(rec.record_id, base)",
                      views.FILE_REGISTER_JS)

    def test_no_wallet_guidance_ships(self):
        self.assertIn("No wallet was found in this browser",
                      views.WALLET_CLAIM_DOM_JS)

    def test_module_signs_messages_only(self):
        js = views.WALLET_CLAIM_JS
        self.assertIn("personal_sign", js)
        self.assertIn("eth_requestAccounts", js)
        self.assertNotIn("eth_sendTransaction", js)
        self.assertNotIn("eth_signTypedData", js)

    def test_boundary_words_ship(self):
        self.assertIn("Verification is separate",
                      views.WALLET_CLAIM_JS)
        self.assertIn("Claim this record with your wallet",
                      views.WALLET_CLAIM_DOM_JS)
        self.assertIn("moves ", views.WALLET_CLAIM_DOM_JS)
        self.assertIn("no funds", views.WALLET_CLAIM_DOM_JS)


class WalletClaimServerPageTests(unittest.TestCase):
    """The server-rendered record page (Search resolving an
    API-issued ID) must ship the claim module and its wiring with
    the claim container, or the container is an inert box and no
    claim can ever be started from that page."""

    def test_search_result_page_ships_claim_wiring(self):
        import http.client
        import json as _json

        try:
            from tests.helpers import DashTestCase
        except ImportError:  # pragma: no cover - direct invocation
            from helpers import DashTestCase

        DashTestCase.setUpClass()
        try:
            conn = http.client.HTTPConnection(
                "127.0.0.1", DashTestCase.api_port, timeout=10)
            conn.request("POST", "/v1/register/content",
                         body=_json.dumps({
                             "title": "Claim wiring record",
                             "kind": "text",
                             "locator": "sha256:" + "cd" * 32,
                             "creator_name": "Claim Tester",
                             "creator_email": "claim@example.com"}
                         ).encode(),
                         headers={"Content-Type": "application/json"})
            resp = conn.getresponse()
            reg = _json.loads(resp.read())
            conn.close()
            self.assertEqual(resp.status, 201)
            case = DashTestCase("run")
            status, body = case.get("/search?id=" + reg["record_id"])
            self.assertEqual(status, 200)
            self.assertIn('class="npc-wallet-claim"', body)
            self.assertIn("NPCWalletClaim", body)
            self.assertIn("window.npcWalletClaimBox = buildBox", body)
        finally:
            DashTestCase.tearDownClass()


if __name__ == "__main__":
    unittest.main()
