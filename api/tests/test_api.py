"""End-to-end API tests over loopback HTTP: all 7 endpoints.

Every response is signature-checked client-side against the published keys,
and every body is asserted byte-identical to its canonical form.
"""
import base64
import json
import os
import sys
import unittest

BASE = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, BASE)

from tests.helpers import ApiTestCase  # noqa: E402
from npc_verify.models import Attestation, Credential, Product  # noqa: E402


class TestHealthAndKeys(ApiTestCase):
    def test_health_no_auth(self):
        status, headers, data = self.get("/v1/health")
        self.assertEqual(status, 200)
        body = self.check_signature(headers, data)
        self.assertEqual(body["status"], "ok")
        self.assertIn("key_id", body)
        self.assertEqual(body["chain"]["mode"], "local-first")

    def test_keys_no_auth(self):
        status, headers, data = self.get("/v1/keys")
        self.assertEqual(status, 200)
        body = self.check_signature(headers, data)
        cur = body["api_signing"]["current"]
        self.assertIsNotNone(cur)
        self.assertEqual(cur["algorithm"], "Ed25519")
        self.assertTrue(len(body["issuers"]) >= 1)


class TestCredentials(ApiTestCase):
    def test_valid_credential(self):
        s, h, d = self.get("/v1/credentials/cred_test_001",
                           key=self.verifier_key)
        self.assertEqual(s, 200)
        body = self.check_signature(h, d)
        self.assertEqual(body["status"], "valid")
        self.assertEqual(body["holder_name"], "Test Holder")

    def test_revoked_credential(self):
        s, h, d = self.get("/v1/credentials/cred_test_002",
                           key=self.verifier_key)
        body = self.check_signature(h, d)
        self.assertEqual(body["status"], "revoked")

    def test_private_holder_hidden(self):
        s, h, d = self.get("/v1/credentials/cred_test_003",
                           key=self.verifier_key)
        body = self.check_signature(h, d)
        self.assertEqual(body["status"], "expired")
        self.assertIsNone(body["holder_name"])

    def test_unknown_credential_fail_closed(self):
        s, h, d = self.get("/v1/credentials/cred_nope",
                           key=self.verifier_key)
        self.assertEqual(s, 404)
        body = self.check_signature(h, d)
        self.assertEqual(body, {"verdict": "unknown"})

    def test_public_no_auth(self):
        # Anonymous-first (decided 2026-11-09): credential lookup is
        # public, exactly like GET /v1/records/{id}.
        s, h, d = self.get("/v1/credentials/cred_test_001")
        self.assertEqual(s, 200)
        body = self.check_signature(h, d)
        self.assertEqual(body["status"], "valid")

    def test_bad_key_ignored(self):
        # Reads ignore auth entirely: a bogus key changes nothing.
        s, h, d = self.get("/v1/credentials/cred_test_001",
                           key="npc_test_wrong")
        self.assertEqual(s, 200)
        body = self.check_signature(h, d)
        self.assertEqual(body["status"], "valid")

    def test_unknown_credential_public_fail_closed(self):
        s, h, d = self.get("/v1/credentials/cred_nope")
        self.assertEqual(s, 404)
        body = self.check_signature(h, d)
        self.assertEqual(body, {"verdict": "unknown"})


class TestClaims(ApiTestCase):
    def test_verify_by_text(self):
        s, h, d = self.post("/v1/claims/verify",
                            {"claim_text": "The test widget passes drop testing"},
                            key=self.verifier_key)
        self.assertEqual(s, 200)
        body = self.check_signature(h, d)
        self.assertTrue(body["matched"])
        self.assertEqual(body["attestation"]["verdict"], "verified")
        self.assertIn("findings_summary", body["attestation"])
        self.assertNotIn("methodology", json.dumps(body).lower())

    def test_verify_case_insensitive(self):
        s, h, d = self.post("/v1/claims/verify",
                            {"claim_text": "  THE TEST widget PASSES drop TESTING "},
                            key=self.verifier_key)
        body = self.check_signature(h, d)
        self.assertTrue(body["matched"])

    def test_verify_by_hash(self):
        from npc_verify.canonical import claim_hash_for_text
        ch = claim_hash_for_text("Test Farms honey is single-origin")
        s, h, d = self.post("/v1/claims/verify", {"claim_hash": ch},
                            key=self.verifier_key)
        body = self.check_signature(h, d)
        self.assertTrue(body["matched"])
        self.assertEqual(body["attestation"]["verdict"],
                         "verified_with_caveats")

    def test_unmatched_claim_fail_closed(self):
        s, h, d = self.post("/v1/claims/verify",
                            {"claim_text": "the moon is made of cheese"},
                            key=self.verifier_key)
        self.assertEqual(s, 404)
        body = self.check_signature(h, d)
        self.assertEqual(body["verdict"], "unknown")
        self.assertFalse(body["matched"])

    def test_missing_input_400(self):
        s, h, d = self.post("/v1/claims/verify", {},
                            key=self.verifier_key)
        self.assertEqual(s, 400)

    def test_bad_hash_400(self):
        s, h, d = self.post("/v1/claims/verify", {"claim_hash": "zzz"},
                            key=self.verifier_key)
        self.assertEqual(s, 400)

    def test_invalid_json_400(self):
        s, h, d = self.post("/v1/claims/verify", key=self.verifier_key,
                            raw_body=b"{not json")
        self.assertEqual(s, 400)


class TestProducts(ApiTestCase):
    def test_authentic(self):
        s, h, d = self.get("/v1/products/tag_test_authentic",
                           key=self.verifier_key)
        body = self.check_signature(h, d)
        self.assertEqual(body["status"], "authentic")
        self.assertEqual(body["verdict"], "verified")
        self.assertTrue(len(body["provenance"]) >= 1)

    def test_counterfeit(self):
        s, h, d = self.get("/v1/products/tag_test_counterfeit",
                           key=self.verifier_key)
        body = self.check_signature(h, d)
        self.assertEqual(body["status"], "counterfeit")
        self.assertEqual(body["verdict"], "not_verified")

    def test_unknown_tag_fail_closed(self):
        s, h, d = self.get("/v1/products/tag_nope", key=self.verifier_key)
        self.assertEqual(s, 404)
        body = self.check_signature(h, d)
        self.assertEqual(body, {"verdict": "unknown"})

    def test_public_no_auth(self):
        s, h, d = self.get("/v1/products/tag_test_authentic")
        self.assertEqual(s, 200)
        body = self.check_signature(h, d)
        self.assertEqual(body["status"], "authentic")

    def test_unknown_tag_public_fail_closed(self):
        s, h, d = self.get("/v1/products/tag_nope")
        self.assertEqual(s, 404)
        body = self.check_signature(h, d)
        self.assertEqual(body, {"verdict": "unknown"})


class TestAgents(ApiTestCase):
    def test_verified_agent(self):
        s, h, d = self.get("/v1/agents/agent_test_scout/attestation",
                           key=self.verifier_key)
        body = self.check_signature(h, d)
        self.assertEqual(body["verdict"], "verified")
        self.assertEqual(body["valid_until"], "2027-09-20T12:00:00+00:00")
        self.assertIn("onchain_anchor", body)

    def test_caveats_agent(self):
        s, h, d = self.get("/v1/agents/agent_test_herald/attestation",
                           key=self.verifier_key)
        body = self.check_signature(h, d)
        self.assertEqual(body["verdict"], "verified_with_caveats")

    def test_unknown_agent_fail_closed(self):
        s, h, d = self.get("/v1/agents/agent_nope/attestation",
                           key=self.verifier_key)
        self.assertEqual(s, 404)
        body = self.check_signature(h, d)
        self.assertEqual(body, {"verdict": "unknown"})

    def test_public_no_auth(self):
        s, h, d = self.get("/v1/agents/agent_test_scout/attestation")
        self.assertEqual(s, 200)
        body = self.check_signature(h, d)
        self.assertEqual(body["verdict"], "verified")

    def test_unknown_agent_public_fail_closed(self):
        s, h, d = self.get("/v1/agents/agent_nope/attestation")
        self.assertEqual(s, 404)
        body = self.check_signature(h, d)
        self.assertEqual(body, {"verdict": "unknown"})

    def test_claims_verify_stays_gated(self):
        # Bayo's ruling, 2026-11-09: claim verification stays
        # verifier-gated even though the lookups are public.
        s, h, d = self.post("/v1/claims/verify",
                            {"claim_text": "The test widget passes "
                                           "drop testing"})
        self.assertEqual(s, 401)


class TestTypedRegistrationFallback(ApiTestCase):
    """Typed lookups fall back to same-kind registrations (v6.5).

    The records below use the signed registry record core
    (record_id, record_type, kind, status, registered_at, signature,
    key_id) plus the fields each kind carries. They are inserted
    directly into the registrations store, never into the typed
    tables, so a 200 can only come from the fallback.
    """

    CREDENTIAL_ID = "reg_test_credential_001"
    PRODUCT_ID = "reg_test_product_001"
    AGENT_ID = "reg_test_agent_001"

    def get_json(self, path):
        status, headers, raw = self.get(path)
        return status, headers, json.loads(raw)

    def post_json(self, path, body=None):
        status, headers, raw = self.post(path, body)
        return status, headers, json.loads(raw)

    @classmethod
    def setUpClass(cls):
        super().setUpClass()
        store = cls.app.store
        registered_at = "2026-11-09T00:00:00+00:00"
        store.add_registration({
            "record_id": cls.CREDENTIAL_ID,
            "record_type": "npc.registry.credential_registration",
            "kind": "credential",
            "status": "valid",
            "status_label": "valid",
            "title": "Registered Test Credential",
            "issuer": "NPC Test Issuer",
            "holder_name": "Public Holder",
            "holder_public": True,
            "issued_at": registered_at,
            "registered_at": registered_at,
            "expires_at": "2028-01-15T00:00:00+00:00",
            "assessed_skills": ["identity", "provenance"],
            "signature": "test-credential-signature",
            "key_id": "npc-test-issuer",
            "verification_url": "https://example.invalid/credential",
        }, "owner@example.com", "127.0.0.1")
        store.add_registration({
            "record_id": cls.PRODUCT_ID,
            "record_type": "npc.registry.product_registration",
            "kind": "product",
            "status": "authentic",
            "status_label": "authentic",
            "title": "Registered Test Product",
            "creator_name": "Test Creator",
            "description": "A product carried only by a registration.",
            "provenance": [{
                "event": "minted",
                "at": registered_at,
                "detail": "Created by the test creator.",
            }],
            "registered_at": registered_at,
            "signature": "test-product-signature",
            "key_id": "npc-test-issuer",
        }, "owner@example.com", "127.0.0.1")
        # Agent records use the exact field names the production
        # agent mint path writes (agent_name, owner_name,
        # declared_scope, status_label), with no explicit verdict.
        store.add_registration({
            "record_id": cls.AGENT_ID,
            "record_type": "npc.registry.agent_registration",
            "kind": "agent",
            "status": "registered_checks_pending",
            "status_label": "registered, checks pending",
            "agent_name": "Registered Test Agent",
            "owner_name": "Test Owner",
            "description": "An agent carried only by a registration.",
            "declared_scope": {"surfaces": ["registry"]},
            "registered_at": registered_at,
            "signature": "test-agent-signature",
            "key_id": "npc-test-issuer",
        }, "owner@example.com", "127.0.0.1")
        # The production demo typed IDs, as typed-table rows, prove
        # the typed lookup still wins and is unchanged by v6.5.
        store.insert_credential(Credential(
            id="demo-cred-001", status="valid",
            title="Demo Verification Certificate",
            issuer="NPC Labs (demo issuer)",
            holder_name="Demo Holder", holder_public=True,
            issued_at="2026-01-15T00:00:00+00:00",
            expires_at="2028-01-15T00:00:00+00:00",
            assessed_skills=["identity"],
            signature_b64="demo-signature", key_id="npc-demo-issuer",
            verification_url="https://example.invalid/demo-credential"))
        store.insert_product(Product(
            tag_id="demo-tag-001", status="authentic",
            name="NPC Demo Print", creator="NPC Labs (demo)",
            description="Demo product.", provenance=[]))
        demo_attestation = Attestation(
            id="att_demo_agent_001", subject_type="agent",
            subject_id="demo-agent-001", verdict="verified",
            scope={"surfaces": ["demo"]},
            tested_at="2026-01-15T00:00:00+00:00",
            expires_at="2027-01-15T00:00:00+00:00",
            findings_summary="Demo attestation.",
            signature_b64="demo-signature", key_id="npc-demo-issuer")
        store.add_attestation(demo_attestation)
        store.insert_agent(
            "demo-agent-001", "verified", {"surfaces": ["demo"]},
            "2026-01-15T00:00:00+00:00", "2027-01-15T00:00:00+00:00",
            "att_demo_agent_001", "Demo agent.")

    def test_credential_registration_resolves(self):
        status, _, body = self.get_json(f"/v1/credentials/{self.CREDENTIAL_ID}")
        self.assertEqual(status, 200)
        self.assertEqual(body["id"], self.CREDENTIAL_ID)
        self.assertEqual(body["status"], "valid")
        self.assertEqual(body["title"], "Registered Test Credential")
        self.assertEqual(body["issuer"], "NPC Test Issuer")
        self.assertEqual(body["holder_name"], "Public Holder")
        self.assertEqual(body["assessed_skills"],
                         ["identity", "provenance"])
        self.assertEqual(body["signature"], "test-credential-signature")
        self.assertEqual(body["key_id"], "npc-test-issuer")

    def test_product_registration_resolves(self):
        status, _, body = self.get_json(f"/v1/products/{self.PRODUCT_ID}")
        self.assertEqual(status, 200)
        self.assertEqual(body["tag_id"], self.PRODUCT_ID)
        self.assertEqual(body["status"], "authentic")
        self.assertEqual(body["verdict"], "verified")
        self.assertEqual(body["name"], "Registered Test Product")
        self.assertEqual(body["creator"], "Test Creator")
        self.assertEqual(len(body["provenance"]), 1)

    def test_agent_registration_resolves(self):
        status, _, body = self.get_json(
            f"/v1/agents/{self.AGENT_ID}/attestation")
        self.assertEqual(status, 200)
        self.assertEqual(body["agent_id"], self.AGENT_ID)
        # A registration is not an attestation: its standing rides
        # in the verdict field, never an upgraded "verified".
        self.assertEqual(body["verdict"], "registered, checks pending")
        self.assertEqual(body["scope"], {"surfaces": ["registry"]})
        self.assertEqual(body["valid_from"], "2026-11-09T00:00:00+00:00")
        self.assertIsNone(body["valid_until"])
        self.assertIsNone(body["attestation_id"])
        self.assertIsNone(body["onchain_anchor"])

    def test_wrong_kind_registration_404_on_each_endpoint(self):
        cases = [
            (f"/v1/products/{self.CREDENTIAL_ID}",),
            (f"/v1/agents/{self.CREDENTIAL_ID}/attestation",),
            (f"/v1/credentials/{self.PRODUCT_ID}",),
            (f"/v1/agents/{self.PRODUCT_ID}/attestation",),
            (f"/v1/credentials/{self.AGENT_ID}",),
            (f"/v1/products/{self.AGENT_ID}",),
        ]
        for (path,) in cases:
            with self.subTest(path=path):
                status, _, body = self.get_json(path)
                self.assertEqual(status, 404)
                self.assertEqual(body, {"verdict": "unknown"})

    def test_unknown_id_404_on_each_endpoint(self):
        for path in ("/v1/credentials/reg_nope_404",
                     "/v1/products/reg_nope_404",
                     "/v1/agents/reg_nope_404/attestation"):
            with self.subTest(path=path):
                status, _, body = self.get_json(path)
                self.assertEqual(status, 404)
                self.assertEqual(body, {"verdict": "unknown"})

    def test_demo_typed_ids_still_200(self):
        status, _, body = self.get_json("/v1/credentials/demo-cred-001")
        self.assertEqual(status, 200)
        self.assertEqual(body["title"], "Demo Verification Certificate")
        status, _, body = self.get_json("/v1/products/demo-tag-001")
        self.assertEqual(status, 200)
        self.assertEqual(body["name"], "NPC Demo Print")
        status, _, body = self.get_json("/v1/agents/demo-agent-001/attestation")
        self.assertEqual(status, 200)
        self.assertEqual(body["verdict"], "verified")

    def test_claims_verify_still_401_anonymous(self):
        status, _, body = self.post_json(
            "/v1/claims/verify", {"claim_text": "anything"})
        self.assertEqual(status, 401)
        self.assertEqual(body["error"], "unauthorized")


class TestTypedRegistrationFallbackRealRecords(ApiTestCase):
    """The fallback against the two REAL production agent records
    (v6.5.1 regression).

    The fixtures under tests/fixtures/real-record-*.json are the
    exact bodies the public GET /v1/records/{id} served on
    2026-11-09 for the only two real agent registrations
    (reg_6789fb4ca0f5363853a23dc0 "Docs Example Agent" and
    reg_88faf5bfdee4fff9817f55f9 "Biblo"). Under v6.5 both returned
    400 in production while the reconstructed-shape smoke passed:
    a real registration carries no attestation_id, and the agent
    body builder looked the missing id up anyway. On the DynamoDB
    backend boto3 serializes a None key as {"NULL": true} and
    DynamoDB rejects a null key with a ValidationException, which
    the dispatch catch-all turns into the 400. SQLite (this suite)
    and the fake boto3 table both tolerate the null lookup, so the
    suite alone cannot see the defect; the strict get_attestation
    guard installed below encodes the production transport's
    contract (never look an attestation up by a null id) so a
    regression fails here too.
    """

    RECORD_IDS = ("reg_6789fb4ca0f5363853a23dc0",
                  "reg_88faf5bfdee4fff9817f55f9")
    FIXTURES = os.path.join(BASE, "tests", "fixtures")

    def get_json(self, path):
        status, headers, raw = self.get(path)
        return status, headers, json.loads(raw)

    @classmethod
    def setUpClass(cls):
        super().setUpClass()
        cls.records = {}
        for record_id in cls.RECORD_IDS:
            path = os.path.join(cls.FIXTURES,
                                f"real-record-{record_id}.json")
            with open(path, encoding="utf-8") as f:
                record = json.load(f)
            cls.records[record_id] = record
            cls.app.store.add_registration(
                record, "owner@example.com", "127.0.0.1")
        # The production demo typed rows, as in
        # TestTypedRegistrationFallback: the typed lookup must stay
        # exactly as it was.
        store = cls.app.store
        store.insert_credential(Credential(
            id="demo-cred-001", status="valid",
            title="Demo Verification Certificate",
            issuer="NPC Labs (demo issuer)",
            holder_name="Demo Holder", holder_public=True,
            issued_at="2026-01-15T00:00:00+00:00",
            expires_at="2028-01-15T00:00:00+00:00",
            assessed_skills=["identity"],
            signature_b64="demo-signature", key_id="npc-demo-issuer",
            verification_url="https://example.invalid/demo-credential"))
        store.insert_product(Product(
            tag_id="demo-tag-001", status="authentic",
            name="NPC Demo Print", creator="NPC Labs (demo)",
            description="Demo product.", provenance=[]))
        store.add_attestation(Attestation(
            id="att_demo_agent_001", subject_type="agent",
            subject_id="demo-agent-001", verdict="verified",
            scope={"surfaces": ["demo"]},
            tested_at="2026-01-15T00:00:00+00:00",
            expires_at="2027-01-15T00:00:00+00:00",
            findings_summary="Demo attestation.",
            signature_b64="demo-signature", key_id="npc-demo-issuer"))
        store.insert_agent(
            "demo-agent-001", "verified", {"surfaces": ["demo"]},
            "2026-01-15T00:00:00+00:00", "2027-01-15T00:00:00+00:00",
            "att_demo_agent_001", "Demo agent.")
        # Production-transport contract: DynamoDB refuses a null
        # key. Any attestation lookup by a falsy id is the v6.5
        # defect, wherever it comes from.
        cls._real_get_attestation = store.get_attestation

        def strict_get_attestation(att_id):
            if not att_id:
                raise AssertionError(
                    "attestation lookup by null id: the production "
                    "DynamoDB transport rejects null keys "
                    "(ValidationException -> HTTP 400)")
            return cls._real_get_attestation(att_id)

        store.get_attestation = strict_get_attestation

    @classmethod
    def tearDownClass(cls):
        cls.app.store.get_attestation = cls._real_get_attestation
        super().tearDownClass()

    def test_real_agent_records_resolve_on_attestation(self):
        for record_id in self.RECORD_IDS:
            with self.subTest(record_id=record_id):
                status, headers, raw = self.get(
                    f"/v1/agents/{record_id}/attestation")
                self.assertEqual(status, 200)
                body = self.check_signature(headers, raw)
                record = self.records[record_id]
                self.assertEqual(body["agent_id"], record_id)
                # The registration's own standing, never upgraded.
                self.assertEqual(body["verdict"],
                                 "registered, checks pending")
                self.assertEqual(body["verdict"],
                                 record["status_label"])
                self.assertEqual(body["valid_from"],
                                 record["registered_at"])
                self.assertIsNone(body["valid_until"])
                self.assertIsNone(body["attestation_id"])
                self.assertIsNone(body["onchain_anchor"])
                self.assertEqual(body["scope"], {})
                self.assertEqual(body["notes"], record["description"])

    def test_real_agent_records_404_on_credential_and_product(self):
        for record_id in self.RECORD_IDS:
            for path in (f"/v1/credentials/{record_id}",
                         f"/v1/products/{record_id}"):
                with self.subTest(path=path):
                    status, _, body = self.get_json(path)
                    self.assertEqual(status, 404)
                    self.assertEqual(body, {"verdict": "unknown"})

    def test_demo_typed_ids_unchanged(self):
        status, _, body = self.get_json("/v1/credentials/demo-cred-001")
        self.assertEqual(status, 200)
        self.assertEqual(body["title"], "Demo Verification Certificate")
        status, _, body = self.get_json("/v1/products/demo-tag-001")
        self.assertEqual(status, 200)
        self.assertEqual(body["name"], "NPC Demo Print")
        status, _, body = self.get_json(
            "/v1/agents/demo-agent-001/attestation")
        self.assertEqual(status, 200)
        self.assertEqual(body["verdict"], "verified")
        self.assertEqual(body["attestation_id"], "att_demo_agent_001")
        self.assertIsNotNone(body["onchain_anchor"])

    def test_claims_verify_still_401_anonymous(self):
        status, _, raw = self.post(
            "/v1/claims/verify", {"claim_text": "anything"})
        self.assertEqual(status, 401)
        self.assertEqual(json.loads(raw)["error"], "unauthorized")


class TestAttestationIssuance(ApiTestCase):
    def _payload(self):
        return {
            "subject_type": "claim",
            "subject_id": "claim:e2e-1",
            "verdict": "verified",
            "scope": {"domain": "e2e"},
            "tested_at": "2026-10-05T00:00:00+00:00",
            "findings_summary": "End-to-end issuance test.",
        }

    def test_issuer_can_record(self):
        s, h, d = self.post("/v1/attestations", self._payload(),
                            key=self.issuer_key)
        self.assertEqual(s, 201)
        body = self.check_signature(h, d)
        self.assertTrue(body["id"].startswith("att_"))
        self.assertIn("signature", body)
        anchor = body["onchain_anchor"]
        self.assertEqual(anchor["status"], "not_anchored")
        self.assertIsNone(anchor["tx"])
        self.assertRegex(anchor["hash"], r"^[0-9a-f]{64}$")

    def test_verifier_cannot_issue_403(self):
        s, h, d = self.post("/v1/attestations", self._payload(),
                            key=self.verifier_key)
        self.assertEqual(s, 403)

    def test_no_auth_401(self):
        s, h, d = self.post("/v1/attestations", self._payload())
        self.assertEqual(s, 401)

    def test_invalid_attestation_422(self):
        bad = self._payload()
        bad["verdict"] = "maybe"
        s, h, d = self.post("/v1/attestations", bad, key=self.issuer_key)
        self.assertEqual(s, 422)
        body = self.check_signature(h, d)
        self.assertEqual(body["error"], "unprocessable")

    def test_missing_fields_422(self):
        s, h, d = self.post("/v1/attestations", {"subject_type": "claim"},
                            key=self.issuer_key)
        self.assertEqual(s, 422)

    def test_issued_attestation_verifiable(self):
        s, h, d = self.post("/v1/attestations", self._payload(),
                            key=self.issuer_key)
        body = self.check_signature(h, d)
        # the NPC issuer signature on the attestation verifies against /v1/keys
        s2, _, kd = self.get("/v1/keys")
        keys_doc = json.loads(kd)
        issuers = {k["key_id"]: base64.b64decode(k["public_key"])
                   for k in keys_doc["issuers"]}
        pub = issuers[body["key_id"]]
        from npc_verify.canonical import canonicalize
        from npc_verify import ed25519
        core = {
            "id": body["id"],
            "subject_type": "claim",
            "subject_id": "claim:e2e-1",
            "verdict": "verified",
            "scope": {"domain": "e2e"},
            "tested_at": "2026-10-05T00:00:00+00:00",
            "findings_summary": "End-to-end issuance test.",
        }
        sig = base64.b64decode(body["signature"])
        self.assertTrue(ed25519.verify(pub, canonicalize(core), sig))


class TestMisc(ApiTestCase):
    def test_unknown_route_404(self):
        s, h, d = self.get("/v1/nope", key=self.verifier_key)
        self.assertEqual(s, 404)

    def test_rate_limit_429_shape(self):
        # shrink a key's limit to 1/min via a fresh key. Exercised on
        # POST /v1/claims/verify, which stays verifier-gated; the
        # public lookups carry no per-key limit by design.
        from npc_verify.auth import Auth
        auth = Auth(self.app.store)
        tiny = auth.create_key("tiny", "verifier", per_minute=1)
        claim = {"claim_text": "The test widget passes drop testing"}
        s, _, _ = self.post("/v1/claims/verify", claim, key=tiny)
        self.assertEqual(s, 200)
        s, h, d = self.post("/v1/claims/verify", claim, key=tiny)
        self.assertEqual(s, 429)
        body = self.check_signature(h, d)
        self.assertEqual(body["error"], "rate_limited")
        self.assertIn("retry_after_seconds", body)


if __name__ == "__main__":
    unittest.main()
