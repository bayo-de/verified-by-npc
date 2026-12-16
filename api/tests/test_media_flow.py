"""Media records (Phase 3b of the agent and media verification
flow spec, 2026-12-14): spec Part 2, the media flow.

The flow under test: the owner of a piece of media put on
record as work answers nine plain questions about it, signs a
declaration bound to the record, and NPC runs its own checks
(fingerprint, the file's facts, provenance credentials parsed
and validated honestly, the AI signal recorded as a signal,
prior records) kept visibly separate from the answers. The
record carries one of four standings: complete, complete
with gaps, escalated (protection work, reason and next step
named), or declined by NPC.

The exit cases: all nine answers and a signed declaration
reach Complete with the checks recorded separately from the
answers; "I do not know" answers reach Complete with gaps
and the gaps show on the reader view; the same bytes under a
different declared owner produce a conflict finding (and a
decline while unexplained); a correction supersedes rather
than edits; an escalation condition lands in Escalated with
the reason and next step named.
"""
import base64
import hashlib
import http.client
import json
import os
import struct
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

import boto3 as fake_boto3  # noqa: E402,F401

from npc_verify.server import create_app, Handler  # noqa: E402
from npc_verify.seed import seed_all  # noqa: E402
from npc_verify.mailer import StubMailer  # noqa: E402
from npc_verify import media as media_module  # noqa: E402
from npc_verify import pact  # noqa: E402
from npc_verify.ddb_store import DynamoDBStore  # noqa: E402


def make_png(width=800, height=600):
    ihdr = struct.pack(">II", width, height) \
        + b"\x08\x06\x00\x00\x00"
    return (b"\x89PNG\r\n\x1a\n"
            + struct.pack(">I", len(ihdr)) + b"IHDR" + ihdr
            + b"\x00\x00\x00\x00" + b"npc-media-test" * 4)


def make_wav(seconds=1):
    rate = 8000
    data = b"\x00\x00" * rate * seconds
    fmt = struct.pack("<HHIIHH", 1, 1, rate, rate * 2, 2, 16)
    body = (b"WAVE" + b"fmt " + struct.pack("<I", len(fmt)) + fmt
            + b"data" + struct.pack("<I", len(data)) + data)
    return b"RIFF" + struct.pack("<I", len(body)) + body


PNG_BYTES = make_png()
PNG_SHA = hashlib.sha256(PNG_BYTES).hexdigest()
WAV_BYTES = make_wav()
WAV_SHA = hashlib.sha256(WAV_BYTES).hexdigest()

OWNER = "owner@example.com"
OTHER = "other@example.com"


class FakeImageDetector:
    provider = "sightengine"
    model = "genai"
    configured = True

    def __init__(self, prob=0.87):
        self.prob = prob
        self.calls = []

    def check_ai(self, image_bytes=None, image_url=None):
        self.calls.append((image_bytes, image_url))
        return self.prob


def full_answers(**overrides):
    answers = {
        "creator": {"name": "Test Maker",
                    "relationship": "self"},
        "rights_owner": {"owner_kind": "me"},
        "permissions": {
            "text": "I made it, so my own permission covers "
                    "it."},
        "third_party": {"present": "no"},
        "trademarks": {"present": "no"},
        "people": {"present": "no"},
        "use": {"places": ["On my own pages and channels"]},
        "changes": {
            "text": "Nothing was changed or made by a tool. "
                    "I took this photo."},
        "prior": {"status": "no", "dispute": "no"},
    }
    answers.update(overrides)
    return answers


def submit_body(email, answers, data=PNG_BYTES, **extra):
    body = {
        "email": email,
        "answers": answers,
        "declaration": {"confirmed": True},
        "media_b64": base64.b64encode(data).decode(),
    }
    body.update(extra)
    return body


class MediaHttpTestCase(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.mkdtemp(prefix="npc_media_")
        self.mailer = StubMailer()
        self.detector = FakeImageDetector()
        self.app = create_app(os.path.join(self.tmp, "t.db"),
                              os.path.join(self.tmp, "keys"),
                              mailer=self.mailer,
                              detector=self.detector)
        seed_all(self.app.store, self.app.keys)
        Handler.app = self.app
        self.server = ThreadingHTTPServer(("127.0.0.1", 0),
                                          Handler)
        self.port = self.server.server_address[1]
        self.thread = threading.Thread(
            target=self.server.serve_forever, daemon=True)
        self.thread.start()

    def tearDown(self):
        self.server.shutdown()
        self.app.store.close()

    def request(self, method, path, body=None):
        conn = http.client.HTTPConnection("127.0.0.1", self.port,
                                          timeout=120)
        headers = {}
        payload = None
        if body is not None:
            payload = json.dumps(body).encode()
            headers["Content-Type"] = "application/json"
        conn.request(method, path, body=payload, headers=headers)
        resp = conn.getresponse()
        raw = resp.read()
        conn.close()
        return resp.status, json.loads(raw)

    def post(self, path, body=None):
        return self.request("POST", path, body=body or {})

    def get(self, path):
        return self.request("GET", path)

    def register(self, email=OWNER, kind="image",
                 locator=PNG_SHA, name="Test Maker",
                 title="Sunrise over the shop"):
        status, rec = self.post("/v1/register/content", {
            "title": title, "kind": kind, "locator": locator,
            "creator_name": name, "creator_email": email})
        self.assertEqual(status, 201, rec)
        return rec

    def submit(self, record_id, body):
        return self.post(
            "/v1/records/%s:submit-media-record" % record_id,
            body)

    # -- the exit cases -----------------------------------------

    def test_complete_record_checks_kept_separate(self):
        rec = self.register()
        status, data = self.submit(
            rec["record_id"], submit_body(OWNER, full_answers()))
        self.assertEqual(status, 200, data)
        self.assertEqual(data["standing"], "complete")
        record = data["media_record"]
        self.assertEqual(record["status"], "complete")
        self.assertEqual(record["status_label"], "Complete")
        self.assertTrue(pact.verify_record(self.app.keys, record))
        # The declaration is bound to the record, word for word.
        self.assertEqual(record["declaration"]["text"],
                         media_module.DECLARATION_TEXT)
        self.assertTrue(record["declaration"]["confirmed"])
        self.assertIsNone(record["declaration"]["supersedes"])
        # The checks are NPC's own, recorded separately from
        # the owner's answers.
        checks = {e["check"]: e for e in record["checks_run"]}
        self.assertEqual(checks["media_fingerprint"]["sha256"],
                         PNG_SHA)
        self.assertEqual(record["media"]["fingerprint"], PNG_SHA)
        self.assertEqual(checks["media_facts"]["format"], "PNG")
        self.assertEqual(checks["media_facts"]["width"], 800)
        self.assertEqual(checks["media_facts"]["height"], 600)
        # Presence is never printed as validation.
        self.assertEqual(checks["c2pa_credentials"]["status"],
                         "not_present")
        self.assertFalse(checks["c2pa_credentials"]["validated"])
        # The AI signal is a signal, with its uncertainty.
        signal = checks["ai_generation_signal"]
        self.assertEqual(signal["ai_generated_percent"], 87)
        self.assertIn("not a verdict", signal["detail"])
        self.assertEqual(checks["prior_records"]["status"],
                         "no_conflict")
        self.assertEqual(record["gaps"], [])
        self.assertIsNone(record["escalation"])
        self.assertEqual(record["decline_reasons"], [])
        # The declared answers are the owner's, untouched.
        self.assertEqual(
            record["declared"]["creator"]["name"], "Test Maker")
        # The honest limit rides on the record itself.
        self.assertIn("not a legal clearance", record["detail"])
        # The reader view shows the same standing.
        status, view = self.get(
            "/v1/records/%s/media-record" % rec["record_id"])
        self.assertEqual(status, 200)
        self.assertEqual(view["standing"], "complete")
        self.assertEqual(view["media_record"]["record_id"],
                         record["record_id"])
        self.assertEqual(len(view["history"]), 1)

    def test_do_not_know_answers_complete_with_gaps(self):
        rec = self.register()
        answers = full_answers(
            creator={"unknown": True},
            people={"present": "yes", "consent": "not_sure"})
        status, data = self.submit(
            rec["record_id"], submit_body(OWNER, answers))
        self.assertEqual(status, 200, data)
        self.assertEqual(data["standing"], "complete_with_gaps")
        record = data["media_record"]
        questions = [g["question"] for g in record["gaps"]]
        self.assertIn("creator", questions)
        self.assertIn("people", questions)
        # The gaps show on the reader view, word for word.
        status, view = self.get(
            "/v1/records/%s/media-record" % rec["record_id"])
        self.assertEqual(status, 200)
        self.assertEqual(view["standing"], "complete_with_gaps")
        self.assertEqual(view["media_record"]["gaps"],
                         record["gaps"])
        for gap in view["media_record"]["gaps"]:
            self.assertTrue(gap["detail"])

    def test_same_bytes_other_owner_conflict_then_explained(self):
        first = self.register()
        status, _ = self.submit(
            first["record_id"], submit_body(OWNER, full_answers()))
        self.assertEqual(status, 200)
        second = self.register(
            email=OTHER, name="Different Person")
        answers = full_answers(
            creator={"name": "Different Person",
                     "relationship": "self"},
            rights_owner={"owner_kind": "someone_else",
                          "owner_name": "Different Person",
                          "basis": "They hired me to register "
                                   "it."})
        status, data = self.submit(
            second["record_id"], submit_body(OTHER, answers))
        self.assertEqual(status, 200, data)
        record = data["media_record"]
        checks = {e["check"]: e for e in record["checks_run"]}
        self.assertEqual(checks["prior_records"]["status"],
                         "conflict_found")
        self.assertEqual(
            checks["prior_records"]["conflicts"][0]
            ["declared_owner"], "Test Maker")
        self.assertTrue(record["findings"])
        # Unexplained, the conflict declines the record.
        self.assertEqual(data["standing"], "declined")
        self.assertTrue(any(
            "different declared owner" in r
            for r in record["decline_reasons"]))
        # Explained in the owner's own words, the new
        # declaration supersedes and the record stands, with
        # the conflict still on it as a finding.
        body = submit_body(OTHER, answers)
        body["declaration"] = {
            "confirmed": True,
            "explanation": "Both records are mine to send. "
                           "The first names the maker; this "
                           "one names the owner, who is the "
                           "same person."}
        status, data = self.submit(second["record_id"], body)
        self.assertEqual(status, 200, data)
        self.assertEqual(data["standing"], "complete")
        record2 = data["media_record"]
        self.assertEqual(record2["declaration"]["supersedes"],
                         record["record_id"])
        checks2 = {e["check"]: e for e in record2["checks_run"]}
        self.assertEqual(checks2["prior_records"]["status"],
                         "conflict_found")

    def test_correction_supersedes_never_edits(self):
        rec = self.register()
        status, first = self.submit(
            rec["record_id"], submit_body(OWNER, full_answers()))
        self.assertEqual(status, 200)
        corrected = full_answers(changes={
            "text": "A tool cropped the edges. Nothing else "
                    "was changed."})
        status, second = self.submit(
            rec["record_id"], submit_body(OWNER, corrected))
        self.assertEqual(status, 200, second)
        first_rec = first["media_record"]
        second_rec = second["media_record"]
        self.assertEqual(second_rec["declaration"]["supersedes"],
                         first_rec["record_id"])
        # The original is untouched, and the history keeps both.
        history = self.app.store.list_media_records(
            rec["record_id"])
        self.assertEqual(len(history), 2)
        self.assertEqual(
            history[0]["declared"]["changes"]["text"],
            full_answers()["changes"]["text"])
        self.assertEqual(
            history[1]["declared"]["changes"]["text"],
            corrected["changes"]["text"])
        status, view = self.get(
            "/v1/records/%s/media-record" % rec["record_id"])
        self.assertEqual(view["media_record"]["record_id"],
                         second_rec["record_id"])
        self.assertEqual(len(view["history"]), 2)
        self.assertEqual(
            view["history"][1]["supersedes"],
            first_rec["record_id"])

    def test_escalation_names_reason_and_next_step(self):
        rec = self.register()
        answers = full_answers(prior={
            "status": "yes",
            "text": "I published it on my site last year.",
            "dispute": "yes"})
        status, data = self.submit(
            rec["record_id"], submit_body(OWNER, answers))
        self.assertEqual(status, 200, data)
        self.assertEqual(data["standing"], "escalated")
        record = data["media_record"]
        self.assertIsNotNone(record["escalation"])
        self.assertTrue(any(
            "dispute" in r
            for r in record["escalation"]["reasons"]))
        self.assertIn("Anibal Suriel",
                      record["escalation"]["next_step"])
        self.assertEqual(record["escalation"]["first_call"],
                         "Anibal Suriel")
        self.assertEqual(record["status_label"],
                         "Open, needs protection work")

    def test_kind_mismatch_is_declined(self):
        rec = self.register(
            kind="video", locator="https://example.com/clip.mp4")
        status, data = self.submit(
            rec["record_id"],
            submit_body(OWNER, full_answers(), data=WAV_BYTES))
        self.assertEqual(status, 200, data)
        self.assertEqual(data["standing"], "declined")
        record = data["media_record"]
        checks = {e["check"]: e for e in record["checks_run"]}
        self.assertEqual(
            checks["media_facts"]["detected_kind"], "audio")
        self.assertFalse(checks["media_facts"]["kind_match"])
        self.assertTrue(any(
            "reads as a recording" in r
            for r in record["decline_reasons"]))

    def test_audio_record_honest_not_run_checks(self):
        rec = self.register(kind="audio", locator=WAV_SHA,
                            title="A voice note")
        status, data = self.submit(
            rec["record_id"],
            submit_body(OWNER, full_answers(), data=WAV_BYTES))
        self.assertEqual(status, 200, data)
        self.assertEqual(data["standing"], "complete")
        record = data["media_record"]
        not_run = {e["check"] for e in record["checks_not_run"]}
        self.assertIn("c2pa_credentials", not_run)
        self.assertIn("ai_generation_signal", not_run)
        checks = {e["check"]: e for e in record["checks_run"]}
        self.assertEqual(checks["media_facts"]["format"], "wav")
        self.assertIsNotNone(
            checks["media_facts"]["duration_ms"])

    def test_document_fingerprint_only(self):
        rec = self.register()
        answers = full_answers(permissions={"text": ""})
        secret = b"THE LICENSE TEXT ITSELF 12345"
        body = submit_body(OWNER, answers)
        body["documents"] = [{
            "name": "License.pdf",
            "content_b64": base64.b64encode(secret).decode()}]
        status, data = self.submit(rec["record_id"], body)
        self.assertEqual(status, 200, data)
        record = data["media_record"]
        self.assertEqual(len(record["documents"]), 1)
        doc = record["documents"][0]
        self.assertEqual(doc["name"], "License.pdf")
        self.assertEqual(doc["sha256"],
                         hashlib.sha256(secret).hexdigest())
        # The document itself is nowhere on the record.
        self.assertNotIn("LICENSE TEXT",
                         json.dumps(record))
        # And a provided document answers the permissions
        # question on the record.
        questions = [g["question"] for g in record["gaps"]]
        self.assertNotIn("permissions", questions)

    def test_media_url_is_fetched_once(self):
        calls = []

        def fetcher(url):
            calls.append(url)
            return PNG_BYTES

        self.app.fetcher = fetcher
        rec = self.register(locator="https://example.com/pic.png")
        # Registration's own intake fetched the address once
        # already; the submit below is what this test counts.
        calls.clear()
        body = submit_body(OWNER, full_answers())
        del body["media_b64"]
        status, data = self.submit(rec["record_id"], body)
        self.assertEqual(status, 200, data)
        self.assertEqual(data["standing"], "complete")
        self.assertEqual(calls, ["https://example.com/pic.png"])

    # -- the gate and the refusals -------------------------------

    def test_wrong_email_gets_the_unknown_answer(self):
        rec = self.register()
        status, data = self.submit(
            rec["record_id"],
            submit_body("stranger@example.com", full_answers()))
        self.assertEqual(status, 404, data)
        self.assertEqual(
            self.app.store.list_media_records(rec["record_id"]),
            [])

    def test_agent_record_is_refused_in_plain_words(self):
        status, agent = self.post("/v1/register/agent", {
            "agent_name": "Shop Helper",
            "owner_name": "Test Owner",
            "owner_email": OWNER,
            "agent_identity": "shop-helper-1",
            "description": "Answers questions about my shop."})
        self.assertEqual(status, 201, agent)
        status, data = self.submit(
            agent["record_id"], submit_body(OWNER, full_answers()))
        self.assertEqual(status, 422, data)
        self.assertIn("piece of media", data["detail"])

    def test_unconfirmed_declaration_is_refused(self):
        rec = self.register()
        body = submit_body(OWNER, full_answers())
        body["declaration"] = {"confirmed": False}
        status, data = self.submit(rec["record_id"], body)
        self.assertEqual(status, 422, data)
        self.assertIn("declaration", data["detail"])

    def test_bytes_that_do_not_match_the_record_are_refused(self):
        rec = self.register()
        status, data = self.submit(
            rec["record_id"],
            submit_body(OWNER, full_answers(), data=WAV_BYTES))
        self.assertEqual(status, 422, data)
        self.assertIn("not the file this record was opened "
                      "with", data["detail"])

    def test_not_started_reads_as_not_started(self):
        rec = self.register()
        status, view = self.get(
            "/v1/records/%s/media-record" % rec["record_id"])
        self.assertEqual(status, 200)
        self.assertEqual(view["standing"], "not_started")
        self.assertIsNone(view["media_record"])
        self.assertEqual(view["history"], [])


class MediaUnitTestCase(unittest.TestCase):
    """The standing computation and the gap rules, directly."""

    def _checks(self, **overrides):
        checks = {"conflicts": [], "c2pa_invalid": False,
                  "kind_mismatch": False, "facts": None,
                  "declared_kind": "image"}
        checks.update(overrides)
        return checks

    def test_c2pa_invalid_declines_until_explained(self):
        checks = self._checks(c2pa_invalid=True)
        outcome = media_module.compute_standing(
            full_answers(), checks, {"explanation": ""})
        self.assertEqual(outcome["standing"], "declined")
        outcome = media_module.compute_standing(
            full_answers(), checks,
            {"explanation": "The tool that wrote the "
                            "credentials is mine."})
        self.assertEqual(outcome["standing"], "complete")

    def test_missing_permission_escalates(self):
        answers = full_answers(third_party={
            "present": "yes",
            "items": [{"what": "a song by another artist",
                       "has_permission": "no",
                       "permission": ""}]})
        outcome = media_module.compute_standing(
            answers, self._checks(), {"explanation": ""})
        self.assertEqual(outcome["standing"], "escalated")
        self.assertTrue(any(
            "a song by another artist" in r
            for r in outcome["escalation_reasons"]))

    def test_unregistered_mark_wanted_protected_escalates(self):
        answers = full_answers(trademarks={
            "present": "yes", "whose": "mine",
            "mark_state": "not_registered",
            "wants_protection": True, "permission": ""})
        outcome = media_module.compute_standing(
            answers, self._checks(), {"explanation": ""})
        self.assertEqual(outcome["standing"], "escalated")

    def test_every_question_can_be_a_gap(self):
        answers = media_module.normalize_media_answers(
            {key: {"unknown": True}
             for key in media_module.MEDIA_ANSWER_KEYS})
        gaps = media_module.media_gaps(answers)
        self.assertEqual(
            {g["question"] for g in gaps},
            set(media_module.MEDIA_ANSWER_KEYS))

    def test_answers_normalize_unknown_shapes(self):
        self.assertIsNone(
            media_module.normalize_media_answers("nope"))
        answers = media_module.normalize_media_answers(
            {"creator": {"name": "A", "relationship": "bogus"},
             "third_party": {"present": "yes", "items": [
                 {"what": "a photo", "has_permission": "maybe",
                  "permission": "x"}]}})
        self.assertEqual(answers["creator"]["relationship"], "")
        self.assertEqual(
            answers["third_party"]["items"][0]
            ["has_permission"], "")


class MediaStoreParityTestCase(unittest.TestCase):
    """The media partitions behave the same on the DynamoDB
    backend as on SQLite."""

    def test_ddb_media_round_trip(self):
        store = DynamoDBStore(
            table=fake_boto3.FakeTable("npc-verify-media-test"))
        record = {
            "record_id": "med_test1",
            "subject_record_id": "reg_test",
            "declared_at": "2026-12-14T00:00:00Z",
            "media": {"fingerprint": "ab" * 32},
            "declared": full_answers(),
        }
        store.add_media_record(record, "reg_test", OWNER)
        self.assertEqual(
            store.get_media_record("reg_test")["record_id"],
            "med_test1")
        self.assertEqual(
            len(store.list_media_records("reg_test")), 1)
        found = store.find_media_records_by_fingerprint(
            "ab" * 32)
        self.assertEqual(len(found), 1)
        self.assertEqual(found[0]["record_id"], "med_test1")
        self.assertEqual(
            store.find_media_records_by_fingerprint("cd" * 32),
            [])


if __name__ == "__main__":
    unittest.main()
