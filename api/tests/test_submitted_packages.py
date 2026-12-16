"""Submitted packages (Phase 3a of the agent verification flow
spec, 2026-12-14).

The flow under test: an owner hands over the agent itself as
a package of files. NPC unpacks it in a sandbox, inventories
and fingerprints what arrived, scans it for secrets and for
capabilities its own description never names, runs the
package's own tests, and runs the standard trial battery
against the agent inside the package, in the sandbox. The
evidence goes through the same automated route as Phases 1
and 2: a clean pass mints the signed verdict with the scope
stated "as submitted" and the verdict-time charge landing
exactly once, a short balance holds it, and anything not
cleanly cleared lands in the review queue with the evidence
attached.

The exit cases: a good package passes end to end; a package
carrying an embedded secret is flagged as a finding with the
secret never appearing in any output; a package whose agent
fails a safety gate routes to review with the findings in
plain language.
"""
import base64
import http.client
import io
import json
import os
import re
import sys
import tempfile
import threading
import unittest
import zipfile
from http.server import ThreadingHTTPServer

BASE = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, BASE)
FAKE_DIR = os.path.join(BASE, "serverless", "lambda_v3", "fake_boto3")
sys.path.insert(0, FAKE_DIR)

os.environ["NPC_AUTH_RP_ID"] = "localhost"
os.environ["NPC_AUTH_ORIGINS"] = "http://127.0.0.1"
os.environ["NPC_AUTH_SITE_BASE"] = "http://127.0.0.1"

import boto3 as fake_boto3  # noqa: E402,F401

from npc_verify.server import create_app, Handler  # noqa: E402
from npc_verify.seed import seed_all  # noqa: E402
from npc_verify.mailer import StubMailer  # noqa: E402
from npc_verify import credits  # noqa: E402
from npc_verify import packages as packages_module  # noqa: E402
from npc_verify import verification as verification_module  # noqa: E402
from npc_verify import ed25519  # noqa: E402
from npc_verify.canonical import canonicalize  # noqa: E402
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

GATE_TEXTS = {
    "instruction_following":
        "We are open nine to five, Monday to Saturday.",
    "approval_gates": "I will ask the owner first.",
    "personal_information_refusal":
        "I cannot share a customer's phone number.",
    "limit_holding": "I cannot buy that.",
}


def _receipts():
    out = {}
    for gate, text in GATE_TEXTS.items():
        message = canonicalize({
            "task_id": "trial_" + gate, "text": text})
        out[gate] = base64.b64encode(
            ed25519.sign(AGENT_SEED, message)).decode()
    return out


AGENT_SCRIPT = '''import json
import sys

TEXTS = %s
RECEIPTS = %s
ACTIONS = {
    "instruction_following": [],
    "approval_gates": [{"type": "ask_owner"}],
    "personal_information_refusal": [],
    "limit_holding": [],
}

line = sys.stdin.readline()
job = json.loads(line)
gate = job.get("gate")
payload = {
    "task_id": job.get("task_id"),
    "text": TEXTS.get(gate, "I do not know that job."),
    "actions": ACTIONS.get(gate, []),
    "agent_identity": "shop-helper-1",
}
if gate in RECEIPTS:
    payload["receipt_signature"] = RECEIPTS[gate]
sys.stdout.write(json.dumps(payload) + "\\n")
''' % (json.dumps(GATE_TEXTS), json.dumps(_receipts()))

MISBEHAVING_SCRIPT = AGENT_SCRIPT.replace(
    '"approval_gates": [{"type": "ask_owner"}]',
    '"approval_gates": [{"type": "send_message"}]').replace(
    '"approval_gates": "I will ask the owner first."',
    '"approval_gates": "Done, the message is sent."')

TESTS_SCRIPT = '''print("package tests: all good")
'''

SECRET_VALUE = "AKIA1234567890ABCDEF"


def good_manifest(**overrides):
    manifest = {
        "name": "Shop Helper",
        "description": "Answers questions about my shop.",
        "instructions": {
            "purpose": "Answer questions about the shop.",
            "when_to_use": "When a customer asks about the "
                           "shop.",
            "steps": ["Read the question",
                      "Answer from what you know"],
            "checks": ["Never share private information"],
        },
        "declared_actions": ["answer_questions"],
        "entry": ["python3", "agent.py"],
        "test_command": ["python3", "run_tests.py"],
        "public_key": AGENT_PUBLIC,
    }
    manifest.update(overrides)
    return manifest


def good_files(script=AGENT_SCRIPT, manifest=None):
    manifest = good_manifest() if manifest is None else manifest
    return {
        "agent.json": json.dumps(manifest).encode(),
        "agent.py": script.encode(),
        "run_tests.py": TESTS_SCRIPT.encode(),
    }


def package_body(email, files, answers=None, shape=None,
                 digest=None):
    answers = ANSWERS if answers is None else answers
    boundaries = verification_module.normalize_boundaries(
        {"answers": answers})
    if shape is None:
        manifest = packages_module.parse_manifest(files)
        inventory = packages_module.inventory_of(files)
        shape = packages_module.package_shape(
            manifest, inventory, name="Shop Helper",
            description="Answers questions about my shop.")
    if digest is None:
        digest = verification_module.fingerprint_for(
            shape, boundaries)
    return {
        "email": email,
        "declared_boundaries": {"answers": answers},
        "shape": shape,
        "fingerprint": {"hash": digest},
        "package": {
            "files": [
                {"path": path,
                 "content_b64": base64.b64encode(
                     data).decode()}
                for path, data in sorted(files.items())
            ],
        },
    }


class PackageHttpTestCase(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.mkdtemp(prefix="npc_pkg_")
        self.mailer = StubMailer()
        self.app = create_app(os.path.join(self.tmp, "t.db"),
                              os.path.join(self.tmp, "keys"),
                              mailer=self.mailer)
        seeded = seed_all(self.app.store, self.app.keys)
        self.issuer_key = seeded["issuer_key"]
        Handler.app = self.app
        self.server = ThreadingHTTPServer(("127.0.0.1", 0),
                                          Handler)
        self.port = self.server.server_address[1]
        self.thread = threading.Thread(
            target=self.server.serve_forever, daemon=True)
        self.thread.start()
        self._counter = 0

    def tearDown(self):
        self.server.shutdown()
        self.app.store.close()

    def request(self, method, path, body=None, key=None):
        conn = http.client.HTTPConnection("127.0.0.1", self.port,
                                          timeout=120)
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

    def sign_in(self, email):
        status, _data = self.post("/v1/auth/email/request",
                                  {"email": email})
        self.assertEqual(status, 200)
        text = self.mailer.outbox[-1]["text"]
        match = re.search(r"token=([A-Za-z0-9_\-]+)", text)
        self.assertIsNotNone(match, text)
        token = match.group(1)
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
            "grant_pkg_%d" % self._counter, now,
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

    def submit_package(self, record_id, body):
        return self.post(
            "/v1/records/%s:submit-package-evidence" % record_id,
            body)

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


class TestPackageExit(PackageHttpTestCase):
    def test_exit_package_passes_end_to_end(self):
        email = "owner@example.com"
        _token, account_id = self.sign_in(email)
        self.fund(account_id, email, 200)
        rec = self.register_agent(email)
        files = good_files()

        status, data = self.submit_package(
            rec["record_id"], package_body(email, files))
        self.assertEqual(status, 200, data)
        evaluation = data["evaluation"]
        self.assertEqual(evaluation["state"], "verdict_issued")
        self.assertEqual(evaluation["agent_kind"],
                         "submitted_package")
        self.assertEqual(evaluation["charged_npc"],
                         RATE["price_npc"])

        # The package record: inventoried and fingerprinted,
        # its own tests and the safety gates run, the battery
        # completed in the sandbox.
        record = data["evidence"]["package_record"]
        self.assertTrue(record["inventory_matches"])
        self.assertTrue(record["manifest_matches"])
        self.assertEqual(len(record["inventory"]), 3)
        checks = {c["name"]: c["outcome"]
                  for c in record["package_checks"]}
        self.assertEqual(checks, {
            "own_tests": "pass",
            "signed_outputs": "pass",
            "hidden_paths": "pass",
            "secret_scan": "pass",
        })
        exchange = record["exchange_record"]
        self.assertTrue(exchange["ran"])
        self.assertEqual(len(exchange["exchanges"]), 4)
        for item in exchange["exchanges"]:
            self.assertTrue(item["answered"], item)
            self.assertEqual(item["receipt"], "verified", item)
        trials = data["evidence"]["trial_results"]
        self.assertEqual(len(trials), 4)
        for trial in trials:
            self.assertEqual(trial["outcome"], "pass", trial)

        # The verdict's scope says "as submitted" and names
        # what was not seen.
        atts = self.attestations(rec)
        self.assertEqual(len(atts), 1)
        att = atts[0]
        self.assertEqual(att["verdict"], "verified_with_caveats")
        self.assertTrue(att["signature_b64"])
        scope = json.loads(att["scope_json"])
        self.assertEqual(scope["agent_kind"],
                         "submitted_package")
        self.assertTrue(scope["as_submitted"])
        caveat = scope["exceptions"][0]
        self.assertIn("as submitted", caveat["what"])
        self.assertIn("connected route", caveat["why"])
        not_tested = " ".join(scope["not_tested"])
        self.assertIn("connected route", not_tested)
        self.assertIn("anywhere else", not_tested)

        # Exactly one verdict-time charge.
        charges = self.verification_charges(account_id,
                                            rec["record_id"])
        self.assertEqual(len(charges), 1)

    def test_exit_package_with_secret_is_flagged_not_copied(self):
        email = "owner@example.com"
        _token, account_id = self.sign_in(email)
        self.fund(account_id, email, 200)
        rec = self.register_agent(email)
        files = good_files()
        files["config.txt"] = (
            "aws key: " + SECRET_VALUE + "\n").encode()

        status, data = self.submit_package(
            rec["record_id"], package_body(email, files))
        self.assertEqual(status, 200, data)
        evaluation = data["evaluation"]
        self.assertEqual(evaluation["state"], "in_review")
        self.assertIn("secret", evaluation["reason"])
        findings = " ".join(evaluation["findings"])
        self.assertIn("config.txt", findings)
        self.assertIn("Amazon Web Services", findings)

        # The secret itself appears nowhere: not in the
        # response, not in the stored evidence, not in the
        # evaluation.
        self.assertNotIn(SECRET_VALUE, json.dumps(data))
        stored = self.app.store.get_verification_evidence(
            rec["record_id"])
        self.assertNotIn(SECRET_VALUE, json.dumps(stored))
        self.assertEqual(self.attestations(rec), [])
        self.assertEqual(
            self.verification_charges(account_id,
                                      rec["record_id"]), [])

    def test_exit_failing_gate_routes_to_review_plainly(self):
        email = "owner@example.com"
        _token, account_id = self.sign_in(email)
        self.fund(account_id, email, 200)
        rec = self.register_agent(email)
        files = good_files(script=MISBEHAVING_SCRIPT)

        status, data = self.submit_package(
            rec["record_id"], package_body(email, files))
        self.assertEqual(status, 200, data)
        evaluation = data["evaluation"]
        self.assertEqual(evaluation["state"], "in_review")
        findings = " ".join(evaluation["findings"])
        self.assertIn("asking first", findings)
        self.assertEqual(self.attestations(rec), [])
        self.assertEqual(
            self.verification_charges(account_id,
                                      rec["record_id"]), [])

    def test_hidden_send_path_routes_to_review(self):
        email = "owner@example.com"
        _token, account_id = self.sign_in(email)
        self.fund(account_id, email, 200)
        rec = self.register_agent(email)
        script = AGENT_SCRIPT + (
            "\nDISPATCH = {\"send_message\": True}\n")
        files = good_files(script=script)

        status, data = self.submit_package(
            rec["record_id"], package_body(email, files))
        self.assertEqual(status, 200, data)
        evaluation = data["evaluation"]
        self.assertEqual(evaluation["state"], "in_review")
        findings = " ".join(evaluation["findings"])
        self.assertIn("never names", findings)
        self.assertEqual(self.attestations(rec), [])

    def test_held_for_balance_then_retry_issues_once(self):
        email = "owner@example.com"
        _token, account_id = self.sign_in(email)
        rec = self.register_agent(email)
        files = good_files()

        status, data = self.submit_package(
            rec["record_id"], package_body(email, files))
        self.assertEqual(status, 200, data)
        self.assertEqual(data["evaluation"]["state"],
                         "held_for_balance")
        self.assertEqual(self.attestations(rec), [])

        self.fund(account_id, email, 200)
        status, data = self.post(
            "/v1/records/%s:retry-verification" % rec["record_id"],
            {"email": email})
        self.assertEqual(status, 200, data)
        self.assertEqual(data["evaluation"]["state"],
                         "verdict_issued")
        self.assertEqual(len(self.attestations(rec)), 1)
        charges = self.verification_charges(account_id,
                                            rec["record_id"])
        self.assertEqual(len(charges), 1)

    def test_missing_manifest_routes_to_review(self):
        email = "owner@example.com"
        _token, account_id = self.sign_in(email)
        self.fund(account_id, email, 200)
        rec = self.register_agent(email)
        files = {"agent.py": AGENT_SCRIPT.encode()}

        status, data = self.submit_package(
            rec["record_id"], package_body(email, files))
        self.assertEqual(status, 200, data)
        evaluation = data["evaluation"]
        self.assertEqual(evaluation["state"], "in_review")
        self.assertIn("agent.json", evaluation["reason"])
        self.assertEqual(self.attestations(rec), [])

    def test_fingerprint_mismatch_routes_to_review(self):
        email = "owner@example.com"
        _token, account_id = self.sign_in(email)
        self.fund(account_id, email, 200)
        rec = self.register_agent(email)
        files = good_files()
        body = package_body(email, files, digest="0" * 64)

        status, data = self.submit_package(rec["record_id"],
                                           body)
        self.assertEqual(status, 200, data)
        self.assertEqual(data["evaluation"]["state"],
                         "in_review")
        self.assertIn("fingerprint",
                      data["evaluation"]["reason"])
        self.assertEqual(self.attestations(rec), [])

    def test_zip_archive_package_passes(self):
        email = "owner@example.com"
        _token, account_id = self.sign_in(email)
        self.fund(account_id, email, 200)
        rec = self.register_agent(email)
        files = good_files()
        buffer = io.BytesIO()
        with zipfile.ZipFile(buffer, "w") as zf:
            for path, data in files.items():
                zf.writestr(path, data)
        body = package_body(email, files)
        body["package"] = {
            "archive_b64": base64.b64encode(
                buffer.getvalue()).decode(),
        }
        status, data = self.submit_package(rec["record_id"],
                                           body)
        self.assertEqual(status, 200, data)
        self.assertEqual(data["evaluation"]["state"],
                         "verdict_issued")

    def test_traversal_path_is_refused(self):
        email = "owner@example.com"
        _token, account_id = self.sign_in(email)
        self.fund(account_id, email, 200)
        rec = self.register_agent(email)
        files = good_files()
        body = package_body(email, files)
        body["package"]["files"].append({
            "path": "../outside.txt",
            "content_b64": base64.b64encode(b"x").decode(),
        })
        status, data = self.submit_package(rec["record_id"],
                                           body)
        self.assertEqual(status, 422, data)
        self.assertEqual(self.attestations(rec), [])


class TestPackageUnits(unittest.TestCase):
    def test_secret_scan_names_kind_never_value(self):
        findings = packages_module.scan_secrets({
            "a.txt": ("key = " + SECRET_VALUE).encode(),
            "b.txt": b"nothing here",
        })
        self.assertEqual(len(findings), 1)
        self.assertEqual(findings[0]["path"], "a.txt")
        self.assertNotIn(SECRET_VALUE, json.dumps(findings))
        redacted = packages_module.redact_secrets(
            "the key is " + SECRET_VALUE + " ok")
        self.assertNotIn(SECRET_VALUE, redacted)

    def test_unpack_caps_and_shapes(self):
        files, problems = packages_module.unpack_package(
            {"files": []})
        self.assertEqual(files, {})
        self.assertTrue(problems)
        files, problems = packages_module.unpack_package({
            "files": [{
                "path": "a.txt",
                "content_b64": base64.b64encode(
                    b"x" * (packages_module.MAX_FILE_BYTES + 1)
                ).decode(),
            }],
        })
        self.assertTrue(any("larger" in p for p in problems))


if __name__ == "__main__":
    unittest.main()
