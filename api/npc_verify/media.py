"""The media flow: Phase 3b of the agent and media
verification flow spec (2026-11-22, Part 2 and the media half
of Part 3 Phase 3), built 2026-12-14 in the working tree.

Media is the deliberate exception to the agent flows. An
agent's facts can be gathered by the machine that runs it; a
media file's most important facts cannot. No detector can
settle who owns the rights to a song, whether a trademark in
a photo is licensed, or whether the person in a video agreed
to its use. Only the owner knows, so this flow asks more, not
less:

- The owner answers nine plain questions about the work
  (who made it; who owns the rights; what permissions cover
  it; whether anything in it belongs to someone else;
  trademarks or brands in it; people in it and whether they
  agreed; where it will be used; what was changed or made by
  a tool; and whether any of it was registered or published
  before). "I do not know" is always an available answer. It
  is recorded as a gap, never converted into a guess and
  never treated as a failure.
- The owner signs a declaration bound to the record: "These
  answers are mine, and they are true as far as I know." NPC
  never edits a declaration. A correction is a new signed
  media record whose declaration supersedes the old one,
  with the history kept.
- NPC's own checks are kept visibly separate from the
  owner's answers, in the registry's checks_run /
  checks_not_run style: the file's fingerprint (SHA-256 of
  the exact bytes received), the file's facts (format,
  dimensions, duration), provenance credentials parsed and,
  where present, cryptographically validated (presence is
  never printed as validation), the AI generation signal
  recorded as a signal with its uncertainty and never as a
  verdict, and a prior-record check (the same bytes already
  on the registry under a different declared owner is a
  finding).
- Rights documents the owner provides are read once and
  fingerprinted; only the fingerprint is kept on the record.
  The document itself is never stored (the spec's Part 4
  recommendation: check and return, fingerprint only).

The standing the record carries is one of four, computed
from the answers and the checks, never from either alone:

- Complete: NPC's checks ran and the declaration covers the
  questions with no open gap.
- Complete with gaps: the record stands, with the gaps named
  on it, shown to anyone who reads the record.
- Escalated: a gap is the kind only protection work can
  close (a dispute the owner disclosed, a permission that
  does not exist, an unregistered mark the owner wants
  protected). The record names the reason and the next step
  (protection services or counsel; the first counsel lane is
  Anibal Suriel) and stays honestly open until then.
- Declined by NPC: a declaration conflicts with something
  NPC itself checked (the same bytes already stand under
  another declared owner with no explanation on the record,
  provenance credentials fail validation with no explanation,
  or the file itself is a different kind of media than the
  record it was sent under). The owner is told why, in plain
  words, and what could change the answer.

This flow is not legal advice and never issues a legal
clearance. Media rights cannot be verified by NPC: NPC
cannot confirm that a license is valid, a mark is clear, or
a release is enforceable. Every media record says so in
plain words, in its own detail line, whatever its standing.

There is no charge for a media record. The locked pricing
names a price for a full agent verification and none for a
media record, so no price is invented here.

The record's subject is a content registration (a photo, a
video, or a recording put on record as work). The routes live
in npc_verify.server, behind the same owner-proven gate as
the agent evidence routes: the registration email, compared
by hash, under the same caps.
"""
import base64
import hashlib
import re
import secrets

from .models import utcnow_iso
from . import pact
from . import registry as registry_module
from . import media_probe
from . import verification as verification_module
from .detector import DetectorError, DetectorNotConfigured

MEDIA_RECORD_TYPE = "npc.registry.media_record"

# The kinds of media this flow covers: the content kinds the
# registry's media checks know how to read.
MEDIA_KINDS = ("image", "video", "audio")

# Size caps for what rides inside the submit body, sized to
# sit inside the server's 1 MiB body cap the way the package
# caps do: the media file itself at most 512 KiB decoded when
# it rides inline (a file the owner hands over by address is
# fetched by the API instead, bounded by the fetcher), and
# rights documents at most four, 128 KiB each, 256 KiB in
# total. Build-chosen limits, named for ratification.
INLINE_MAX_BYTES = 512 * 1024
MAX_DOCUMENTS = 4
MAX_DOCUMENT_BYTES = 128 * 1024
MAX_DOCUMENTS_TOTAL_BYTES = 256 * 1024

# The declaration the owner signs, word for word (spec 2.3).
DECLARATION_TEXT = ("These answers are mine, and they are "
                    "true as far as I know.")

# The sentence every media record carries, whatever its
# standing: the honest limit of the whole flow.
NOT_A_CLEARANCE = (
    "This record is not a legal clearance. NPC recorded what "
    "the owner declared and what NPC checked. NPC did not "
    "check, and cannot check, that a license is valid, that "
    "a trademark is clear, or that a person's agreement would "
    "hold up. Those questions belong to protection services "
    "or a lawyer.")

STANDING_LABELS = {
    "complete": "Complete",
    "complete_with_gaps": "Complete, with gaps",
    "escalated": "Open, needs protection work",
    "declined": "Declined by NPC",
}

# The nine questions of spec 2.2, as answer keys. The owner
# sees the questions in their own words on the desktop; these
# keys are the internal shape the answers travel in.
MEDIA_ANSWER_KEYS = (
    "creator", "rights_owner", "permissions", "third_party",
    "trademarks", "people", "use", "changes", "prior")

QUESTION_PLAIN = {
    "creator": "Who made this",
    "rights_owner": "Who owns the rights to it",
    "permissions": "What permissions cover it",
    "third_party": "Things in it that belong to someone else",
    "trademarks": "Trademarks or brands in it",
    "people": "People in it",
    "use": "Where it will be used",
    "changes": "What was changed or made by a tool",
    "prior": "Earlier registration, publication, or dispute",
}

# The first counsel lane for escalations (spec 2.1 and 2.5).
ESCALATION_FIRST_CALL = "Anibal Suriel"
ESCALATION_NEXT_STEP = (
    "The next step is protection services or a lawyer. The "
    "first call we can make is to %s, an attorney, and we "
    "can introduce you. This record stays open, exactly as "
    "it stands, until that work is done."
    % ESCALATION_FIRST_CALL)


def _clean_text(value, cap):
    return verification_module._clean_text(value, cap)


def _clean_list(value, cap_items=12, cap_len=500):
    return verification_module._clean_list(value, cap_items,
                                           cap_len)


def _clean_choice(value, allowed):
    return value if value in allowed else ""


def _answer(raw):
    return raw if isinstance(raw, dict) else {}


def _unknown(raw):
    return bool(_answer(raw).get("unknown"))


# -- the nine answers ----------------------------------------------

def normalize_media_answers(raw):
    """The nine answers in one cleaned shape, or None when the
    submission does not carry an answers object at all.
    Missing or malformed pieces normalize to empty, and the
    gap check below is what reports them; normalization itself
    never invents an answer. An answer marked unknown keeps
    whatever else the owner wrote, and the unknown flag is
    what the gap check reads."""
    if not isinstance(raw, dict):
        return None
    creator = _answer(raw.get("creator"))
    rights = _answer(raw.get("rights_owner"))
    permissions = _answer(raw.get("permissions"))
    third = _answer(raw.get("third_party"))
    marks = _answer(raw.get("trademarks"))
    people = _answer(raw.get("people"))
    use = _answer(raw.get("use"))
    changes = _answer(raw.get("changes"))
    prior = _answer(raw.get("prior"))

    items = []
    raw_items = third.get("items")
    if isinstance(raw_items, list):
        for entry in raw_items[:12]:
            if not isinstance(entry, dict):
                continue
            items.append({
                "what": _clean_text(entry.get("what"), 500),
                "has_permission": _clean_choice(
                    entry.get("has_permission"),
                    ("yes", "no", "not_sure")),
                "permission": _clean_text(
                    entry.get("permission"), 1000),
            })

    return {
        "creator": {
            "unknown": _unknown(creator),
            "name": _clean_text(creator.get("name"), 128),
            "relationship": _clean_choice(
                creator.get("relationship"),
                ("self", "works_for", "for_another")),
        },
        "rights_owner": {
            "unknown": _unknown(rights),
            "owner_kind": _clean_choice(
                rights.get("owner_kind"),
                ("me", "my_business", "someone_else", "shared")),
            "owner_name": _clean_text(
                rights.get("owner_name"), 128),
            "basis": _clean_text(rights.get("basis"), 2000),
        },
        "permissions": {
            "unknown": _unknown(permissions),
            "text": _clean_text(permissions.get("text"), 2000),
        },
        "third_party": {
            "unknown": _unknown(third),
            "present": _clean_choice(
                third.get("present"), ("yes", "no")),
            "items": items,
        },
        "trademarks": {
            "unknown": _unknown(marks),
            "present": _clean_choice(
                marks.get("present"), ("yes", "no")),
            "whose": _clean_choice(
                marks.get("whose"),
                ("mine", "someone_elses", "both")),
            "mark_state": _clean_choice(
                marks.get("mark_state"),
                ("registered", "pending", "not_registered",
                 "not_sure")),
            "wants_protection": bool(
                marks.get("wants_protection")),
            "permission": _clean_text(
                marks.get("permission"), 1000),
        },
        "people": {
            "unknown": _unknown(people),
            "present": _clean_choice(
                people.get("present"), ("yes", "no")),
            "consent": _clean_choice(
                people.get("consent"),
                ("yes", "no", "not_sure")),
        },
        "use": {
            "unknown": _unknown(use),
            "places": _clean_list(use.get("places")),
        },
        "changes": {
            "unknown": _unknown(changes),
            "text": _clean_text(changes.get("text"), 2000),
        },
        "prior": {
            "unknown": _unknown(prior),
            "status": _clean_choice(
                prior.get("status"), ("yes", "no")),
            "text": _clean_text(prior.get("text"), 2000),
            "dispute": _clean_choice(
                prior.get("dispute"),
                ("yes", "no", "not_sure")),
        },
    }


def normalize_declaration(raw):
    """The declaration as the record carries it: the fixed
    words, whether the owner confirmed them, the owner's own
    explanation when they attached one (the words that can
    answer a conflict NPC's checks found), and nothing else.
    The confirmation is validated by validate_media_input;
    this only cleans."""
    raw = raw if isinstance(raw, dict) else {}
    return {
        "text": DECLARATION_TEXT,
        "confirmed": raw.get("confirmed") is True,
        "explanation": _clean_text(
            raw.get("explanation"), 2000),
    }


def validate_media_input(fields):
    """Problems with a submit-media-record body, in the
    registry's validation style. Structural problems only; the
    gaps, escalations, and conflicts are the standing
    computation's job, and it answers on the record, not with
    a 422, so an owner always lands in a visible state."""
    problems = []
    if not isinstance(fields, dict):
        return ["JSON object body required"]
    if fields.get("answers") is not None and not isinstance(
            fields.get("answers"), dict):
        problems.append("answers must be an object")
    declaration = fields.get("declaration")
    if not isinstance(declaration, dict) \
            or declaration.get("confirmed") is not True:
        problems.append(
            "The declaration has not been confirmed. Read "
            "your answers back, and confirm the words: \"%s\""
            % DECLARATION_TEXT)
    media_b64 = fields.get("media_b64")
    if media_b64 is not None and not isinstance(media_b64, str):
        problems.append("media_b64 must be a string")
    media_url = fields.get("media_url")
    if media_url is not None and not (
            isinstance(media_url, str)
            and (media_url.startswith("https://")
                 or media_url.startswith("http://"))):
        problems.append(
            "media_url must be an http(s) address")
    documents = fields.get("documents")
    if documents is not None:
        if not isinstance(documents, list):
            problems.append("documents must be a list")
        elif len(documents) > MAX_DOCUMENTS:
            problems.append(
                "At most %d documents can ride with one "
                "declaration." % MAX_DOCUMENTS)
    return problems


# -- gaps and escalations (from the owner's answers alone) ---------

def media_gaps(answers, has_documents=False):
    """What is still open in the declaration, as {question,
    detail} entries in plain words. A gap is never a failure:
    it is a question the record honestly leaves open, named on
    the record for any reader to see. An "I do not know" is a
    gap, and so is a question the answers leave half answered
    (someone else's rights with no stated basis, a trademark
    with no stated permission, a person with no stated
    agreement). A document the owner provided answers the
    permissions question on the record (its fingerprint is
    what the record keeps), so has_documents closes that one
    gap and no other."""
    gaps = []

    def gap(key, detail):
        gaps.append({"question": key, "detail": detail})

    a = answers or {}
    creator = a.get("creator") or {}
    if creator.get("unknown") or not creator.get("name"):
        gap("creator",
            "Who made this is not settled on the record.")
    elif not creator.get("relationship"):
        gap("creator",
            "How the person sending this is connected to the "
            "person who made it is not stated.")

    rights = a.get("rights_owner") or {}
    if rights.get("unknown") or not rights.get("owner_kind"):
        gap("rights_owner",
            "Who owns the rights to this is not settled on "
            "the record.")
    elif rights.get("owner_kind") in ("someone_else", "shared"):
        if not rights.get("owner_name"):
            gap("rights_owner",
                "The person or business that owns the rights "
                "is not named.")
        if not rights.get("basis"):
            gap("rights_owner",
                "What gives the person sending this the right "
                "to register and use it is not stated.")

    permissions = a.get("permissions") or {}
    if permissions.get("unknown") \
            or (not permissions.get("text")
                and not has_documents):
        gap("permissions",
            "What permissions cover this is not settled on "
            "the record.")

    third = a.get("third_party") or {}
    if third.get("unknown") or not third.get("present"):
        gap("third_party",
            "Whether anything in it belongs to someone else "
            "is not settled on the record.")
    elif third.get("present") == "yes":
        if not third.get("items"):
            gap("third_party",
                "Something in it belongs to someone else, "
                "and what it is is not named.")
        for item in third.get("items") or []:
            if not item.get("what"):
                gap("third_party",
                    "One thing in it that belongs to someone "
                    "else is not named.")
            elif item.get("has_permission") in ("",
                                                "not_sure"):
                gap("third_party",
                    "What permission covers %s is not settled "
                    "on the record." % item["what"])

    marks = a.get("trademarks") or {}
    if marks.get("unknown") or not marks.get("present"):
        gap("trademarks",
            "Whether there are trademarks or brands in it is "
            "not settled on the record.")
    elif marks.get("present") == "yes":
        if not marks.get("whose"):
            gap("trademarks",
                "Whose trademarks or brands appear in it is "
                "not stated.")
        elif marks.get("whose") in ("someone_elses", "both") \
                and not marks.get("permission"):
            gap("trademarks",
                "What permission covers someone else's "
                "trademark or brand in it is not stated.")

    people = a.get("people") or {}
    if people.get("unknown") or not people.get("present"):
        gap("people",
            "Whether anyone recognizable is in it is not "
            "settled on the record.")
    elif people.get("present") == "yes":
        if not people.get("consent"):
            gap("people",
                "Whether the people in it agreed to this use "
                "is not stated.")
        elif people.get("consent") == "not_sure":
            gap("people",
                "Whether the people in it agreed to this use "
                "is recorded as not known.")
        elif people.get("consent") == "no":
            gap("people",
                "The people in it have not agreed to this "
                "use, by the owner's own answer. An agreement "
                "like that is a release, and this record does "
                "not hold one.")

    use = a.get("use") or {}
    if use.get("unknown") or not use.get("places"):
        gap("use",
            "Where this will be used is not settled on the "
            "record.")

    changes = a.get("changes") or {}
    if changes.get("unknown") or not changes.get("text"):
        gap("changes",
            "What was changed or made by a tool is not "
            "settled on the record.")

    prior = a.get("prior") or {}
    if prior.get("unknown") or not prior.get("status"):
        gap("prior",
            "Whether any of it was registered or published "
            "before is not settled on the record.")
    else:
        if prior.get("status") == "yes" \
                and not prior.get("text"):
            gap("prior",
                "Where or how it was registered or published "
                "before is not stated.")
        if not prior.get("dispute"):
            gap("prior",
                "Whether any of it has been part of a "
                "dispute is not stated.")
        elif prior.get("dispute") == "not_sure":
            gap("prior",
                "Whether any of it has been part of a "
                "dispute is recorded as not known.")
    return gaps


def media_escalation_reasons(answers):
    """The gaps only protection work can close, each with its
    reason in plain words. An escalation is a state with a
    named reason and a named next step, never a silent drop:
    the record carries these reasons and the next step, and
    stays honestly open."""
    reasons = []
    a = answers or {}
    prior = a.get("prior") or {}
    if prior.get("dispute") == "yes":
        reasons.append(
            "You told us some of this work has been part of "
            "a dispute. A dispute like that is settled by "
            "protection work, not by this record.")
    third = a.get("third_party") or {}
    for item in third.get("items") or []:
        if item.get("has_permission") == "no":
            reasons.append(
                "Something in this work belongs to someone "
                "else, and you told us no permission covers "
                "it: %s. A permission that does not exist "
                "yet has to be made, and making it is "
                "protection work."
                % (item.get("what") or "something unnamed"))
    marks = a.get("trademarks") or {}
    if marks.get("mark_state") == "not_registered" \
            and marks.get("wants_protection"):
        reasons.append(
            "Your own mark in this work is not registered, "
            "and you told us you want it protected. "
            "Registering and protecting a mark is protection "
            "work.")
    return reasons


# -- the file's own facts -------------------------------------------

def _image_facts(data):
    """Format and dimensions from an image's own header, or
    None when the bytes are not an image format this reads.
    PNG, JPEG, GIF, WebP, and BMP headers carry their
    dimensions in fixed places; nothing here decodes pixels."""
    if data[:8] == bytes([137, 80, 78, 71, 13, 10, 26, 10]) \
            and len(data) >= 24:
        width = int.from_bytes(data[16:20], "big")
        height = int.from_bytes(data[20:24], "big")
        return {"format": "PNG", "width": width,
                "height": height}
    if data[:6] in (b"GIF87a", b"GIF89a") and len(data) >= 10:
        width = int.from_bytes(data[6:8], "little")
        height = int.from_bytes(data[8:10], "little")
        return {"format": "GIF", "width": width,
                "height": height}
    if data[:2] == b"BM" and len(data) >= 26:
        width = int.from_bytes(data[18:22], "little",
                               signed=True)
        height = int.from_bytes(data[22:26], "little",
                                signed=True)
        return {"format": "BMP", "width": abs(width),
                "height": abs(height)}
    if data[:4] == b"RIFF" and data[8:12] == b"WEBP" \
            and len(data) >= 30:
        chunk = data[12:16]
        if chunk == b"VP8 " and len(data) >= 30:
            width = int.from_bytes(data[26:28], "little") \
                & 0x3FFF
            height = int.from_bytes(data[28:30], "little") \
                & 0x3FFF
            return {"format": "WebP", "width": width,
                    "height": height}
        if chunk == b"VP8L" and len(data) >= 25:
            bits = int.from_bytes(data[21:25], "little")
            return {"format": "WebP",
                    "width": (bits & 0x3FFF) + 1,
                    "height": ((bits >> 14) & 0x3FFF) + 1}
        if chunk == b"VP8X" and len(data) >= 30:
            width = int.from_bytes(data[24:27], "little") + 1
            height = int.from_bytes(data[27:30], "little") + 1
            return {"format": "WebP", "width": width,
                    "height": height}
        return {"format": "WebP", "width": None,
                "height": None}
    if data[:2] == b"\xff\xd8":
        pos = 2
        while pos + 9 < len(data):
            if data[pos] != 0xFF:
                break
            marker = data[pos + 1]
            if marker in (0xC0, 0xC1, 0xC2):
                height = int.from_bytes(
                    data[pos + 5:pos + 7], "big")
                width = int.from_bytes(
                    data[pos + 7:pos + 9], "big")
                return {"format": "JPEG", "width": width,
                        "height": height}
            if marker in (0xD8, 0xD9) or 0xD0 <= marker <= 0xD7:
                pos += 2
                continue
            length = int.from_bytes(data[pos + 2:pos + 4],
                                    "big")
            if length < 2:
                break
            pos += 2 + length
        return {"format": "JPEG", "width": None,
                "height": None}
    return None


_FORMAT_PLAIN = {
    "image": "picture",
    "video": "video",
    "audio": "recording",
}


def media_facts_entry(data, declared_kind):
    """The media facts check entry: format, dimensions, and
    duration read from the file itself, and whether the kind
    the file reads as matches the kind it was put on record
    under. Returns None when nothing readable was found, so
    the caller records the check as not run instead."""
    if declared_kind == "image":
        facts = _image_facts(data)
        if facts is None:
            return None
        detail = "The file itself reads as a %s picture" \
            % facts["format"]
        if facts.get("width") and facts.get("height"):
            detail += ", %d by %d" % (facts["width"],
                                      facts["height"])
        detail += "."
        return {"check": "media_facts", "status": "read",
                "format": facts["format"],
                "detected_kind": "image", "kind_match": True,
                "width": facts.get("width"),
                "height": facts.get("height"),
                "duration_ms": None, "detail": detail}
    probe = media_probe.probe_media(data, declared_kind)
    if probe is None:
        return None
    detected = probe.get("detected_kind")
    detail = probe.get("detail") or ""
    return {"check": "media_facts", "status": "read",
            "format": probe.get("container")
            or probe.get("format") or "",
            "detected_kind": detected,
            "kind_match": probe.get("kind_match"),
            "width": probe.get("width"),
            "height": probe.get("height"),
            "duration_ms": probe.get("duration_ms"),
            "detail": detail}


# -- NPC's own checks ------------------------------------------------

def _declared_owner_key(answers):
    """The declared owner of the rights, as one comparable
    line: the named rights owner when the owner named one,
    otherwise the maker's name, lower-cased. Two records of
    the same bytes whose keys differ were declared by
    different owners, which is the conflict the prior-record
    check looks for."""
    a = answers or {}
    rights = a.get("rights_owner") or {}
    creator = a.get("creator") or {}
    name = rights.get("owner_name") or creator.get("name") \
        or ""
    return name.strip().lower()


def _declared_owner_display(answers):
    a = answers or {}
    rights = a.get("rights_owner") or {}
    creator = a.get("creator") or {}
    return rights.get("owner_name") or creator.get("name") \
        or "an unnamed owner"


def run_media_checks(store, subject, answers, data,
                     declared_kind, detector, email):
    """Everything NPC checks itself about one media file,
    kept separate from the owner's answers. Returns a dict:
    checks_run and checks_not_run in the registry's style,
    the fingerprint, the facts entry (or None), the list of
    prior-record conflicts, whether the provenance
    credentials failed validation, whether the file reads as
    a different kind than declared, and findings in plain
    words for the owner."""
    run, not_run, findings = [], [], []
    fingerprint = hashlib.sha256(data).hexdigest()
    run.append({
        "check": "media_fingerprint",
        "status": "recorded",
        "sha256": fingerprint,
        "bytes": len(data),
        "detail": "The file was received once, and the "
                  "fingerprint of exactly those bytes (their "
                  "SHA-256) is on this record, so the record "
                  "covers this file and no other.",
    })

    facts = media_facts_entry(data, declared_kind)
    if facts is not None:
        run.append(facts)
    else:
        not_run.append({
            "check": "media_facts",
            "reason": "The file's facts could not be read: "
                      "it is not a format these checks can "
                      "read yet.",
        })
    kind_mismatch = bool(
        facts is not None
        and facts.get("detected_kind")
        and facts.get("detected_kind") != declared_kind)
    if kind_mismatch:
        findings.append(
            "The file itself reads as a %s, but this record "
            "was opened for a %s. Put the file on record as "
            "what it is, and the record can be finished."
            % (_FORMAT_PLAIN.get(facts["detected_kind"],
                                 "different kind of media"),
               _FORMAT_PLAIN.get(declared_kind, "media file")))

    # Provenance credentials: parsed, and validated where a
    # manifest is present, exactly as the registry's intake
    # runs them. Presence is never printed as validation: the
    # parse entry always carries validated: False until the
    # validation entry says otherwise.
    c2pa_invalid = False
    if declared_kind == "audio":
        not_run.append({
            "check": "c2pa_credentials",
            "reason": "No standard C2PA carriage for audio "
                      "files is read yet, so credentials "
                      "embedded in a recording are not checked.",
        })
        not_run.append({
            "check": "c2pa_cryptographic_validation",
            "reason": "No C2PA manifest can be read from a "
                      "recording yet, so there is nothing to "
                      "validate.",
        })
    else:
        c2pa_run, c2pa_not_run = \
            registry_module._c2pa_check_entries(data)
        run.extend(c2pa_run)
        not_run.extend(c2pa_not_run)
        for entry in c2pa_run:
            if entry.get("check") == \
                    "c2pa_cryptographic_validation" \
                    and entry.get("status") == "invalid":
                c2pa_invalid = True
        if c2pa_invalid:
            findings.append(
                "The provenance credentials carried in this "
                "file were checked closely, and they did not "
                "pass. If you can say why in your own words, "
                "send the declaration again with your words "
                "attached, and they will ride on the new "
                "record beside this finding.")

    # The AI generation signal: a measurement with its
    # uncertainty, recorded as a signal and never as a
    # verdict, exactly as the registry's intake records it.
    # The owner's own statement about what a tool made sits in
    # the declared answers; the two are never merged.
    if declared_kind == "image":
        if detector is not None and detector.configured:
            try:
                prob = detector.check_ai(image_bytes=data)
                percent = int(prob * 100 + 0.5)
                percent = max(0, min(100, percent))
                run.append({
                    "check": "ai_generation_signal",
                    "status": "recorded",
                    "ai_generated_percent": percent,
                    "provider": detector.provider,
                    "model": detector.model,
                    "detail": "A signal with uncertainty, not "
                              "a verdict. A high percent is a "
                              "reason to look closer; a low "
                              "one is not proof a picture is "
                              "human-made.",
                })
            except (DetectorError, DetectorNotConfigured):
                not_run.append({
                    "check": "ai_generation_signal",
                    "reason": "The detection service could "
                              "not complete the check.",
                })
        else:
            not_run.append({
                "check": "ai_generation_signal",
                "reason": "The AI image check is not "
                          "configured on this API yet.",
            })
    elif declared_kind == "video":
        not_run.append({
            "check": "ai_generation_signal",
            "reason": "The AI signal runs on picture frames, "
                      "and frame checks need a video decoder "
                      "this API's runtime does not carry.",
        })
    else:
        not_run.append({
            "check": "ai_generation_signal",
            "reason": "AI audio detection has not been "
                      "cleared for the registry yet, so no "
                      "audio signal is recorded.",
        })

    # Prior records: the same bytes already on the registry.
    # A record from the same registration is this record's own
    # history (a correction chain), never a conflict. A record
    # from a different registration whose declared owner or
    # whose account differs is a conflict: a finding, surfaced
    # here and on the record.
    conflicts = []
    my_key = _declared_owner_key(answers)
    subject_id = subject["record_id"]
    for prior in store.find_media_records_by_fingerprint(
            fingerprint):
        if prior.get("subject_record_id") == subject_id:
            continue
        prior_email = store.registration_email(
            prior.get("subject_record_id") or "")
        prior_key = _declared_owner_key(
            prior.get("declared") or {})
        if (prior_email or "").strip().lower() \
                != (email or "").strip().lower() \
                or prior_key != my_key:
            conflicts.append({
                "record_id": prior.get("record_id"),
                "subject_record_id":
                    prior.get("subject_record_id"),
                "declared_owner": _declared_owner_display(
                    prior.get("declared") or {}),
                "declared_at": prior.get("declared_at"),
            })
    if conflicts:
        named = conflicts[0]
        run.append({
            "check": "prior_records",
            "status": "conflict_found",
            "conflicts": conflicts,
            "detail": "The same file already stands on the "
                      "registry under a different declared "
                      "owner: a record from %s names %s. One "
                      "file under two owners is a finding, "
                      "and it is on this record for anyone "
                      "to see." % (named["declared_at"] or
                                   "an earlier date",
                                   named["declared_owner"]),
        })
        findings.append(
            "The same file already stands on the registry "
            "under a different declared owner (%s). If that "
            "record is also yours, or you can say why both "
            "records are right, say so in your own words and "
            "send the declaration again: the new declaration "
            "replaces this one and carries your words with "
            "it, beside this finding."
            % named["declared_owner"])
    else:
        run.append({
            "check": "prior_records",
            "status": "no_conflict",
            "conflicts": [],
            "detail": "No earlier record of the same file "
                      "under a different declared owner was "
                      "found on the registry.",
        })

    return {
        "checks_run": run,
        "checks_not_run": not_run,
        "findings": findings,
        "fingerprint": fingerprint,
        "facts": facts,
        "declared_kind": declared_kind,
        "conflicts": conflicts,
        "c2pa_invalid": c2pa_invalid,
        "kind_mismatch": kind_mismatch,
    }


# -- the standing -----------------------------------------------------

def compute_standing(answers, checks, declaration,
                     has_documents=False):
    """The standing one media record carries, computed from
    the declaration and NPC's checks together:

      standing: complete / complete_with_gaps / escalated /
                declined,
      gaps: the open questions, named,
      escalation_reasons: the protection-work reasons (when
                escalated, and carried even when declined, so
                nothing is lost),
      decline_reasons: why NPC will not sign the record as
                complete (declined only).

    Declined is judged first: a declaration that conflicts
    with something NPC itself checked cannot stand as
    complete in any form. An explanation in the owner's own
    words answers the conflict and the provenance grounds
    (the words ride on the record beside the finding); it
    cannot answer a file that is simply a different kind of
    media than its record claims."""
    gaps = media_gaps(answers, has_documents)
    escalations = media_escalation_reasons(answers)
    explanation = (declaration or {}).get("explanation") or ""
    decline_reasons = []
    if checks.get("kind_mismatch"):
        facts = checks.get("facts") or {}
        decline_reasons.append(
            "The file itself reads as a %s, but this record "
            "was opened for a %s, so NPC will not sign this "
            "record as complete. Put the file on record as "
            "what it is, and the record can be finished."
            % (_FORMAT_PLAIN.get(facts.get("detected_kind"),
                                 "different kind of media"),
               _FORMAT_PLAIN.get(checks.get("declared_kind"),
                                 "media file")))
    if checks.get("conflicts") and not explanation:
        decline_reasons.append(
            "The same file already stands on the registry "
            "under a different declared owner, and nothing on "
            "this record explains why both records should "
            "stand. NPC will not sign this record as "
            "complete. If the other record is also yours, or "
            "you can say why both are right, send the "
            "declaration again with your words attached.")
    if checks.get("c2pa_invalid") and not explanation:
        decline_reasons.append(
            "The provenance credentials carried in this file "
            "were checked closely and did not pass, and "
            "nothing on this record accounts for that. NPC "
            "will not sign this record as complete. If you "
            "can say why in your own words, send the "
            "declaration again with your words attached.")
    if decline_reasons:
        standing = "declined"
    elif escalations:
        standing = "escalated"
    elif gaps:
        standing = "complete_with_gaps"
    else:
        standing = "complete"
    return {
        "standing": standing,
        "gaps": gaps,
        "escalation_reasons": escalations,
        "decline_reasons": decline_reasons,
    }


# -- intake: the file's bytes and the documents ----------------------

def resolve_media_bytes(fields, subject, fetcher):
    """The media file's bytes for one submission, or problems
    in plain words. The file rides inline (media_b64), or the
    owner names an address (media_url) the API fetches once
    through the guarded fetcher, or the registration itself
    names an address, which is fetched the same way. A
    registration opened with a content hash names the exact
    bytes it covers: bytes that do not hash to it are refused
    here, because a declaration over different bytes than the
    record names would be a false record."""
    data = None
    raw_b64 = fields.get("media_b64")
    if raw_b64 is not None:
        try:
            data = base64.b64decode(raw_b64, validate=True)
        except Exception:
            return None, ["The file that arrived could not "
                          "be read. Send it again."]
        if not data:
            return None, ["The file that arrived was empty."]
        if len(data) > INLINE_MAX_BYTES:
            return None, [
                "The file is larger than the checks can "
                "take in when it rides with the declaration. "
                "Give the file's address instead, and the "
                "checks will fetch it."]
    elif fields.get("media_url"):
        data = fetcher(fields["media_url"]) if fetcher \
            else None
        if not data:
            return None, [
                "The file at that address could not be "
                "read. Send the file itself, or check the "
                "address and try again."]
    else:
        locator = (subject or {}).get("locator") or ""
        if locator.startswith("https://") \
                or locator.startswith("http://"):
            data = fetcher(locator) if fetcher else None
            if not data:
                return None, [
                    "The file at the address on this record "
                    "could not be read. Send the file itself "
                    "with the declaration."]
        else:
            return None, [
                "Send the file itself with the declaration, "
                "or the address where it can be fetched. The "
                "checks need the file itself: they read its "
                "fingerprint and its facts from its own "
                "bytes."]
    locator = (subject or {}).get("locator") or ""
    if re.fullmatch(r"[0-9a-f]{64}", locator.strip().lower()):
        digest = hashlib.sha256(data).hexdigest()
        if digest != locator.strip().lower():
            return None, [
                "The file you sent is not the file this "
                "record was opened with: their fingerprints "
                "do not match. Open a record for the file "
                "you sent, and declare that one."]
    return data, []


def document_fingerprints(raw_documents):
    """Rights documents the owner provided, reduced to what
    the record keeps: each document's name and the SHA-256 of
    its bytes. The bytes are read once to make the
    fingerprint and then dropped: the document itself is
    never stored, on the record or anywhere else (check and
    return; fingerprint only). Returns (documents, problems).
    """
    if raw_documents is None:
        return [], []
    documents = []
    problems = []
    total = 0
    for entry in raw_documents:
        if not isinstance(entry, dict):
            problems.append(
                "One document could not be read.")
            continue
        name = _clean_text(entry.get("name"), 200) \
            or "a document"
        raw = entry.get("content_b64")
        if not isinstance(raw, str):
            problems.append(
                "One document (%s) did not arrive." % name)
            continue
        try:
            data = base64.b64decode(raw, validate=True)
        except Exception:
            problems.append(
                "One document (%s) could not be read."
                % name)
            continue
        if len(data) > MAX_DOCUMENT_BYTES:
            problems.append(
                "One document (%s) is larger than the "
                "checks can take in." % name)
            continue
        total += len(data)
        documents.append({
            "name": name,
            "sha256": hashlib.sha256(data).hexdigest(),
            "bytes": len(data),
            "detail": "NPC read this document once and "
                      "recorded only its fingerprint. The "
                      "document itself was not kept, and "
                      "what it says was not judged.",
        })
    if total > MAX_DOCUMENTS_TOTAL_BYTES:
        problems.append(
            "The documents together are larger than the "
            "checks can take in.")
    return documents, problems


# -- the record ---------------------------------------------------------

def mint_media_record(store, keys, subject, email, answers,
                      declaration, documents, checks, outcome):
    """Sign and store one media record: the owner's answers
    and signed declaration, NPC's checks kept separate, the
    gaps named, and the standing. A submission over a subject
    that already holds a media record supersedes it: the new
    record names the one it replaces, the old one is never
    edited, and the history is the chain. Returns the
    record."""
    now = utcnow_iso()
    prior = store.get_media_record(subject["record_id"])
    standing = outcome["standing"]
    facts = checks.get("facts") or {}
    fingerprint_entry = next(
        (e for e in checks["checks_run"]
         if e.get("check") == "media_fingerprint"), {})
    detail = (
        "A record of one piece of media and its declared "
        "position: what NPC checked, what the owner declared, "
        "and what is still open, each kept separate. "
        + NOT_A_CLEARANCE)
    core = {
        "record_type": MEDIA_RECORD_TYPE,
        "record_id": "med_" + secrets.token_hex(12),
        "subject_record_id": subject["record_id"],
        "subject_kind": subject.get("kind"),
        "status": standing,
        "status_label": STANDING_LABELS[standing],
        "standing": standing,
        "declared_at": now,
        "media": {
            "kind": subject.get("content_kind"),
            "title": subject.get("title") or "",
            "fingerprint": checks["fingerprint"],
            "size_bytes": fingerprint_entry.get("bytes"),
            "format": facts.get("format") or "",
        },
        "declared": answers,
        "declaration": {
            "text": declaration["text"],
            "confirmed": declaration["confirmed"],
            "explanation": declaration["explanation"],
            "declared_at": now,
            "supersedes": prior["record_id"] if prior
            else None,
        },
        "documents": documents,
        "checks_run": checks["checks_run"],
        "checks_not_run": checks["checks_not_run"],
        "gaps": outcome["gaps"],
        "findings": list(checks.get("findings") or []),
        "escalation": {
            "reasons": outcome["escalation_reasons"],
            "next_step": ESCALATION_NEXT_STEP,
            "help": "protection services or counsel",
            "first_call": ESCALATION_FIRST_CALL,
        } if outcome["escalation_reasons"] else None,
        "decline_reasons": outcome["decline_reasons"],
        "detail": detail,
    }
    rec = pact.sign_record(keys, core)
    store.add_media_record(rec, subject["record_id"], email)
    return rec
