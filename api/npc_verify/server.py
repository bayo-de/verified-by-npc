"""HTTP server for the NPC Verification API v1.

Standard library only (http.server). Every JSON response body is
canonicalized (NPC-JCS-v1) and Ed25519-signed; the signature travels in
X-NPC-Signature (base64) with X-NPC-Key-ID. GET /v1/keys publishes the
public keys so responses verify offline.

Endpoints:
  GET  /v1/health                        (no auth)
  GET  /v1/keys                          (no auth)
  GET  /v1/credentials/{id}              (PUBLIC; typed-table body for
                                           a credential ID, or a typed
                                           body built from a same-kind
                                           registration for a record ID)
  POST /v1/claims/verify                  (verifier+)
  GET  /v1/products/{tag_id}             (PUBLIC; typed-table body for
                                           a product tag ID, or a typed
                                           body built from a same-kind
                                           registration for a record ID)
  GET  /v1/agents/{agent_id}/attestation  (PUBLIC; typed-table body for
                                           an agent ID, or a typed body
                                           built from a same-kind
                                           registration for a record ID)
  POST /v1/attestations                   (issuer only)
  POST /v1/images/ai-check                (verifier+; Sightengine-backed,
                                           signed like every response)
  POST /v1/videos/ai-check                (verifier+; Sightengine-backed
                                           sync short-video check; the API
                                           fetches the media URL itself
                                           under an SSRF guard and a size
                                           cap; signed like every response)
  POST /v1/audio/ai-check                 (verifier+; Sightengine-backed
                                           music check; same fetch model,
                                           signed like every response)
  POST /v1/pact/grants                    (issuer only; mints the signed
                                           consent record at issuance)
  POST /v1/pact/grants/{id}/receipts      (issuer only; appends a receipt
                                           to the hash-chained audit log)
  GET  /v1/pact/grants/{id}/audit         (verifier+; entries + live
                                           chain verification)
  POST /v1/pact/grants/{id}:revoke        (issuer only; signed append-only
                                           revocation record)
  GET  /v1/pact/grants/{id}/status        (verifier+; signed status record)
  POST /v1/monitoring/subjects            (issuer only; enroll or update
                                           a continuous-monitoring subject)
  GET  /v1/monitoring/subjects            (verifier+; monitored subjects
                                           with their live due state)
  GET  /v1/monitoring/due                 (verifier+; due computation:
                                           subjects due for re-audit now)
  POST /v1/monitoring/run                 (issuer only; one scheduler
                                           pass over every subject;
                                           publishes signed monitoring
                                           event records)
  POST /v1/monitoring/compare             (verifier+; ratchet/drift
                                           comparison of two audit results)
  POST /v1/monitoring/crosscheck          (issuer only; attach an external
                                           cross-check verdict to a
                                           subject; a material disagreement
                                           is itself recorded)
  POST /v1/register/content               (PUBLIC; registers a piece of
                                           content and starts verification:
                                           a signed registration record,
                                           status "registered, checks
                                           pending"; intake checks run on
                                           what was provided)
  POST /v1/register/agent                 (PUBLIC; issues the signed agent
                                           registration claim per the Agent
                                           Registry spec: free, named owner,
                                           registration not verification)
  GET  /v1/records/{id}                   (PUBLIC; the signed record for
                                           any API-issued ID: registrations,
                                           credentials, products, agents,
                                           attestations, PACT consents;
                                           social batch receipts too,
                                           while NPC_SOCIAL_PROFILES=1)
  POST /v1/records/{id}/identity-links/siwe/challenge
  POST /v1/records/{id}/identity-links/siwe/verify
  POST /v1/records/{id}/wallet-claim/challenge
  POST /v1/records/{id}/wallet-claim/verify
  GET  /v1/records/{id}/wallet-claim       (PUBLIC; the record's
                                           wallet-claim state. The
                                           three claim routes share
                                           the linking flag)
  POST /v1/records/{id}/identity-links/{github|google}/start
  GET  /v1/link/{github|google}/callback
  POST /v1/records/{id}/identity-links/coinbase/refresh
  GET  /v1/records/{id}/identity-panel     (PUBLIC; the "Identity the
                                           owner has linked" panel
                                           data at current observed
                                           state. All six linking
                                           routes are gated by
                                           NPC_IDENTITY_SIGNALS=1)
  POST /v1/social/{youtube|instagram|tiktok}/connect/start
  GET  /v1/social/{youtube|instagram|tiktok}/callback
  POST /v1/social/connections/list
  POST /v1/social/connections/{id}/scan
  POST /v1/social/connections/{id}/register
  POST /v1/social/connections/{id}/disconnect
  POST /v1/social/connections/{id}/overview
  POST /v1/social/x/register
  POST /v1/social/spotify/register        (the social profiles
                                           content-registration
                                           lane: owners connect a
                                           profile and register
                                           the content on it as
                                           signed records. All
                                           routes gated by
                                           NPC_SOCIAL_PROFILES=1)
  POST /v1/chat                           (PUBLIC; Biblo site chat:
                                           grounded answers over the
                                           public corpus; UNSIGNED,
                                           chat is never a record)
  POST /v1/chat/feedback                  (PUBLIC; thumbs feedback on a
                                           chat turn; UNSIGNED,
                                           best-effort, never an error)
  POST /v1/account/checks/image           (account session; AI image
                                           check charged to the
                                           account's own balance and
                                           recorded in the account's
                                           history; a body code is
                                           still honored for older
                                           clients)
  POST /v1/account/checks/video           (account session; AI video
                                           check, same charging and
                                           recording)
  GET  /v1/account/checks                 (account session; the
                                           account's recorded checks,
                                           newest first)
  GET  /v1/account/balance                (account session; the
                                           account's own check
                                           balance on the credit
                                           ledger)
  GET  /v1/account/fleet                  (account session; the
                                           account's own agent
                                           registrations, newest
                                           first, with counts and
                                           attestation summaries)
  POST /v1/agents/{record_id}/runs        (account session; run the
                                           stored pack of an agent
                                           registration the account
                                           owns: signed run record,
                                           charged exactly once on
                                           completion only, at the
                                           NPC_RUN_RATES draft bands)
  GET  /v1/account/models                 (account session; the
                                           hosted providers'
                                           availability and their
                                           PROPOSED rate tables,
                                           plus the account's
                                           hosted position)
  POST /v1/account/models/{provider}/chat (account session; one
                                           conversation turn on
                                           NPC's own provider keys
                                           for the named model,
                                           charged to the account's
                                           balance in $NPC on
                                           measured usage, at the
                                           PROPOSED
                                           NPC_HOSTED_MODEL_RATES;
                                           a resting provider
                                           answers 503 plainly, a
                                           short balance 402
                                           before any provider
                                           call)
  POST /v1/auth/handoff/complete          (account session; complete
                                           a pending desktop handoff
                                           from an existing web
                                           session, the sign-in
                                           page's already-signed-in
                                           branch)

Fail-closed: unknown subjects -> 404 {"verdict": "unknown"}.
"""
import base64
import hashlib
import json
import os
import re
import secrets
import sqlite3
import threading
import uuid
from http import HTTPStatus
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import parse_qs, urlparse

from . import errors
from .auth import Auth, RateLimiter, hash_key
from .canonical import (canonicalize, claim_hash_for_text,
                        normalize_claim_text)
from .detector import (DetectorError, DetectorNotConfigured,
                       detector_from_env)
from .av_detector import (DEFAULT_INTERVAL_SECONDS, VIDEO_INTERVALS,
                          av_detectors_from_env)
from .media_fetch import FetchError, fetch_media_bytes
from .keys import KeyRegistry
from .models import Attestation, utcnow_iso
from . import chat as chat_module
from . import credits as credits_module
from . import anchor as anchor_module
from . import linking as linking_module
from . import mailer as mailer_module
from . import accounts as accounts_module
from . import uploads as uploads_module
from . import signin_page as signin_page_module
from . import runs as runs_module
from . import hosted_models as hosted_models_module
from . import orgs as orgs_module
from . import verification as verification_module
from . import connected as connected_module
from . import packages as packages_module
from . import media as media_module
from . import social as social_module
from . import kya as kya_module
from . import pact
from . import registry
from . import monitoring as monitoring_module
from .monitoring_pact import make_pact_audit_runner
from .monitoring_registry import make_registry_audit_runner
from .seed import ANCHOR_CHAIN
from .store import Store, make_store  # noqa: F401  (Store re-exported)
from .store import registration_email_hash as _email_hash_of

# Trust-layer memory (DESIGN v1 section 5). The memory library owns record
# validation, chain checks, scoping, and verification status; the endpoints
# below are a thin authenticated transport over it.
from npc_memory.identity import key_id_for_public_key
from npc_memory.records import (public_dict as memory_public_dict,
                                record_hash as memory_record_hash,
                                signing_core as memory_signing_core,
                                validate_shape as validate_memory_shape)
from npc_memory.scope import (STREAM_KINDS, Scope, agent_may_write,
                              fleet_write_allowed, key_may_read,
                              key_may_write, stream_key as memory_stream_key,
                              valid_scope_id)
from npc_memory.scrub import (SecretRefusedError, scrub_check, scrub_tag,
                              scrub_text)
from npc_memory.store import MemoryStore, MemoryStoreError
from npc_memory.verify import StreamVerifier
from npc_verify import ed25519 as _ed25519

API_VERSION = "1.0.0"
MAX_BODY = 1024 * 1024  # 1 MiB
# Raw image cap for /v1/images/ai-check: base64 inflates by 4/3, so
# 750 KB of image keeps the JSON body under MAX_BODY.
MAX_IMAGE_BYTES = 750 * 1000
MAX_IMAGE_URL = 2048
# AV check caps. Media arrives by URL only (the JSON body cap and
# the vendor's upload endpoints rule out inline media at these
# sizes); the API fetches the bytes itself under these caps. The
# video cap matches the vendor Starter plan's 50 MB file limit;
# audio has no published vendor cap, so a conservative 25 MB stands.
MAX_MEDIA_URL = 2048
MAX_VIDEO_BYTES = 50 * 1000 * 1000
MAX_AUDIO_BYTES = 25 * 1000 * 1000
# Staged-upload caps (v6.11, npc_verify.uploads). Video and audio
# reuse the URL lane's caps above; the staged image cap is new:
# the 750 KB inline cap is a transport cap (MAX_BODY), not a
# detector cap, and 10 MB covers ordinary phone photos while
# staying small enough to hold in memory and hand to the vendor
# in one request. uploads.MEDIA_CAPS carries the same numbers for
# the presign route; the two must agree.
MAX_STAGED_IMAGE_BYTES = 10 * 1000 * 1000
assert uploads_module.MEDIA_CAPS == {
    "video": MAX_VIDEO_BYTES, "audio": MAX_AUDIO_BYTES,
    "image": MAX_STAGED_IMAGE_BYTES}
CHAIN_STATUS = {"network": "base", "anchoring": "live",
                "mode": "local-first",
                "note": "Records anchor to Base in signed Merkle "
                        "batches (NPC-ANCHOR-V2). Batch two anchored "
                        "2026-11-09 at Base block 55250723."}


class Request:
    def __init__(self, method, path, headers, body, query=None,
                 raw_body=b""):
        self.method = method
        self.path = path
        self.headers = headers  # lowercased keys
        self.body = body  # parsed JSON dict, or None
        # The exact request bytes, before JSON parsing. The Stripe
        # webhook verifies its signature over these bytes; nothing
        # else reads them.
        self.raw_body = raw_body
        self.query = query or {}  # first value per query parameter
        self.key = None  # set by auth wrapper
        # TCP peer (or gateway-reported source IP), injected by the
        # transport, never taken from a client-supplied header. Used
        # only for the public registration submission caps.
        self.client_ip = headers.get("x-npc-peer", "")


def _key_scope(key_row) -> Scope:
    """Build the authorization scope from an API key row."""
    return Scope(company_id=key_row.get("company_id"),
                 team_id=key_row.get("team_id"),
                 agent_id=key_row.get("agent_id"))


def _parse_stream_key(stream_key: str):
    """Split 'kind[:company[:team[:agent]]' into dims. None when malformed."""
    if not isinstance(stream_key, str):
        return None
    parts = stream_key.split(":")
    kind = parts[0]
    if kind not in STREAM_KINDS:
        return None
    dims = parts[1:]
    if kind == "fleet" and len(dims) != 0:
        return None
    if kind == "company" and len(dims) != 1:
        return None
    if kind == "team" and len(dims) != 2:
        return None
    if kind == "agent" and len(dims) != 3:
        return None
    if any(not valid_scope_id(d) for d in dims):
        return None
    dims += [None] * (3 - len(dims))
    return (kind, dims[0], dims[1], dims[2])


def _credential_body(row):
    return {
        "id": row["id"],
        "status": row["status"],
        "title": row["title"],
        "issuer": row["issuer"],
        "holder_name": (row["holder_name"]
                        if row["holder_public"] else None),
        "issued_at": row["issued_at"],
        "expires_at": row["expires_at"],
        "assessed_skills": json.loads(row["skills_json"]),
        "signature": row["signature_b64"],
        "key_id": row["key_id"],
        "verification_url": row["verification_url"],
    }


def _product_body(row):
    status = row["status"]
    verdict = ("verified" if status == "authentic"
               else "not_verified" if status == "counterfeit"
               else "unknown")
    return {
        "tag_id": row["tag_id"],
        "status": status,
        "verdict": verdict,
        "name": row["name"],
        "creator": row["creator"],
        "description": row["description"],
        "provenance": json.loads(row["provenance_json"]),
        "attestation_id": row["attestation_id"],
    }


def _agent_body(store, row):
    # A row with no attestation_id has no linked attestation to
    # fetch (registration-derived rows never carry one). Asking the
    # store anyway is not a harmless miss on the DynamoDB backend:
    # boto3 serializes a None key as {"NULL": true} and DynamoDB
    # rejects a null key attribute with a ValidationException,
    # which the dispatch catch-all turns into a 400. The SQLite and
    # fake-table transports silently return no row, which is why
    # only production saw it (v6.5 fallback, fixed in v6.5.1).
    att = store.get_attestation(row["attestation_id"]) \
        if row["attestation_id"] else None
    anchor = None
    if att is not None:
        anchor = {"chain": att["anchor_chain"], "tx": att["anchor_tx"],
                  "hash": att["anchor_hash"],
                  "status": att["anchor_status"]}
    body = {
        "agent_id": row["agent_id"],
        "verdict": row["verdict"],
        "scope": json.loads(row["scope_json"]),
        "valid_from": row["valid_from"],
        "valid_until": row["valid_until"],
        "attestation_id": row["attestation_id"],
        "onchain_anchor": anchor,
        "notes": row["notes"],
    }
    if kya_module.kya_enabled():
        # KYA block (npc_verify.kya). The principal is resolved
        # from the recorded chain: the agent registration that
        # names this agent_id and its accountable owner; when no
        # registration names the agent, the chain is not recorded
        # and the principal stays null. The reputation is the
        # agent's rating, computed here from its whole attestation
        # history (this module's store-backed reads are where a
        # history is visible). The revoked flag is read from the
        # linked attestation when one exists; without one it stays
        # out of the block.
        body["kya"] = kya_module.kya_for_scope(
            scope=body["scope"], valid_from=row["valid_from"],
            valid_until=row["valid_until"],
            revoked=(bool(att["revoked"]) if att is not None
                     else None),
            verdict=row["verdict"],
            principal=kya_module.principal_from_registration(
                store.registration_for_agent(row["agent_id"])),
            rating=kya_module.compute_agent_rating(
                store.attestations_for_subject(
                    "agent", row["agent_id"]),
                as_of=utcnow_iso()))
    return body


def _registration_field(record, *names, default=None):
    """The first present, non-null field among ``names``."""
    for name in names:
        if name in record and record[name] is not None:
            return record[name]
    return default


def _registration_json_field(record, *names, default):
    value = _registration_field(record, *names, default=default)
    if isinstance(value, str):
        return value
    return json.dumps(value)


def _credential_body_from_registration(record):
    """Build the credential response shape from a credential record.

    Registrations are signed registry records, not typed-table rows.
    Their field names are mapped into the credential body only when
    the registration's kind is credential; fields the record does not
    carry stay null or empty rather than being invented.
    """
    holder_name = _registration_field(
        record, "holder_name", "holder")
    holder_public = record.get("holder_public")
    if holder_public is None:
        holder_public = holder_name is not None
    row = {
        "id": _registration_field(record, "id", "record_id"),
        "status": _registration_field(record, "status", default="unknown"),
        "title": _registration_field(record, "title", "name"),
        "issuer": _registration_field(
            record, "issuer", "issuer_name", "creator_name"),
        "holder_name": holder_name,
        "holder_public": 1 if holder_public else 0,
        "issued_at": _registration_field(
            record, "issued_at", "registered_at", "created_at"),
        "expires_at": _registration_field(record, "expires_at"),
        "skills_json": _registration_json_field(
            record, "assessed_skills", "skills", default=[]),
        "signature_b64": _registration_field(
            record, "signature_b64", "signature", default=""),
        "key_id": _registration_field(record, "key_id", default=""),
        "verification_url": _registration_field(
            record, "verification_url", default=""),
    }
    return _credential_body(row)


def _product_body_from_registration(record):
    """Build the product response shape from a product record."""
    row = {
        "tag_id": _registration_field(
            record, "tag_id", "record_id", "id"),
        "status": _registration_field(record, "status", default="unknown"),
        "name": _registration_field(record, "name", "title"),
        "creator": _registration_field(
            record, "creator", "creator_name"),
        "description": _registration_field(
            record, "description", default=""),
        "provenance_json": _registration_json_field(
            record, "provenance", default=[]),
        "attestation_id": _registration_field(record, "attestation_id"),
    }
    return _product_body(row)


def _agent_body_from_registration(store, record):
    """Build the agent response shape from an agent record.

    A registration's standing is not an attestation verdict. When the
    record has no explicit verdict, its status label is carried in
    the verdict field (for a registry registration, that label is
    "registered, checks pending"), so the fallback never upgrades a
    registration into a verified agent.
    """
    verdict = _registration_field(record, "verdict")
    if verdict is None:
        verdict = _registration_field(
            record, "status_label", "status", default="unknown")
    row = {
        "agent_id": _registration_field(
            record, "agent_id", "record_id", "id"),
        "verdict": verdict,
        "scope_json": _registration_json_field(
            record, "scope", "declared_scope", default={}),
        "valid_from": _registration_field(
            record, "valid_from", "registered_at", "issued_at",
            "created_at"),
        "valid_until": _registration_field(
            record, "valid_until", "expires_at"),
        "attestation_id": _registration_field(record, "attestation_id"),
        "notes": _registration_field(
            record, "notes", "description", "status_label", default=""),
    }
    return _agent_body(store, row)


def _attestation_body(store, row):
    body = {
        "id": row["id"],
        "subject_type": row["subject_type"],
        "subject_id": row["subject_id"],
        "verdict": row["verdict"],
        "scope": json.loads(row["scope_json"]),
        "tested_at": row["tested_at"],
        "expires_at": row["expires_at"],
        "findings_summary": row["findings_summary"],
        "signature": row["signature_b64"],
        "key_id": row["key_id"],
        "sig_alg": (row["sig_alg"] if "sig_alg" in row.keys()
                    else "Ed25519"),
        "onchain_anchor": {
            "chain": row["anchor_chain"],
            "tx": row["anchor_tx"],
            "hash": row["anchor_hash"],
            "status": row["anchor_status"],
        },
        "revoked": bool(row["revoked"]),
        "created_at": row["created_at"],
    }
    if row["subject_type"] == "agent" and kya_module.kya_enabled():
        # Agent subjects resolve like _agent_body: the principal
        # from the registration that names this agent (null when
        # the chain is not recorded), and the reputation as the
        # rating computed from the subject's attestation history.
        body["kya"] = kya_module.kya_for_scope(
            scope=body["scope"], expires_at=row["expires_at"],
            revoked=bool(row["revoked"]), verdict=row["verdict"],
            principal=kya_module.principal_from_registration(
                store.registration_for_agent(row["subject_id"])),
            rating=kya_module.compute_agent_rating(
                store.attestations_for_subject(
                    row["subject_type"], row["subject_id"]),
                as_of=utcnow_iso()))
    return body


def _registration_claim_body(claim_hash, rec):
    """POST /v1/claims/verify answer when a registration matches.

    A registration is not an attestation: it carries no verdict and
    no verification mark, and the record itself says "registered,
    checks pending". The body keeps that standing in its shape:
    match_type and the registration object carry the record's own
    fields. The attestation-shaped summary exists because clients
    are built against the attestation contract: the extension reads
    attestation.verdict first and defaults a MISSING verdict to
    "verified", so the honest standing is spelled out in that field,
    never omitted. Its signature and key_id are the registration
    record's own, so the full record resolves at GET
    /v1/records/{id} and verifies offline exactly as issued.
    """
    locator = rec.get("locator") or ""
    by_address = isinstance(locator, str) and (
        locator.startswith("https://")
        or locator.startswith("http://")) and hashlib.sha256(
            locator.strip().encode("utf-8")).hexdigest() == claim_hash
    standing = rec.get("status_label") or "registered, checks pending"
    return {
        "matched": True,
        "claim_hash": claim_hash,
        "match_type": "registration",
        "registration": {
            "id": rec.get("record_id"),
            "record_type": rec.get("record_type"),
            "status": rec.get("status"),
            "status_label": standing,
            "title": rec.get("title"),
            "creator_name": rec.get("creator_name"),
            "content_kind": rec.get("content_kind"),
            "locator": rec.get("locator"),
            "registered_at": rec.get("registered_at"),
            "matched_by": "locator_address" if by_address
                          else "content_bytes",
            "signature": rec.get("signature"),
            "key_id": rec.get("key_id"),
        },
        "attestation": {
            "id": rec.get("record_id"),
            "verdict": standing,
            "creator_name": rec.get("creator_name"),
            "title": rec.get("title"),
            "scope": {},
            "tested_at": None,
            "created_at": rec.get("registered_at"),
            "expires_at": None,
            "findings_summary": (
                "Registered, checks pending. Registration is not "
                "verification, and no verification mark has been "
                "issued for this record."),
            "signature": rec.get("signature"),
            "key_id": rec.get("key_id"),
            "onchain_anchor": {
                "chain": None,
                "tx": None,
                "hash": None,
                "status": "not_anchored",
            },
        },
    }


class UnsignedBody:
    """Marker wrapper: a response body that must NOT be signed.

    Chat is never a record (biblo-chat spec section 3), so chat
    responses travel without X-NPC-Signature / X-NPC-Key-ID. The
    finalize step unwraps the marker and emits the plain body with
    the usual transport headers only."""

    def __init__(self, body):
        self.body = body


class HtmlBody:
    """Marker wrapper: an HTML page response, served unsigned.

    The account sign-in page is not a record either, and it cannot
    be canonicalized or signed like a JSON body. The finalize step
    emits it as text/html with the no-store and nosniff transport
    headers and no signature pair."""

    def __init__(self, html):
        self.html = html


class App:
    def __init__(self, db_path: str, keys_dir: str, detector=None,
                 fetcher=None, chat_provider=None, chat_config=None,
                 mailer=None, link_http=None, coinbase_reader=None,
                 payments=None, anchor_chain=None, video_detector=None,
                 audio_detector=None, media_fetcher=None,
                 staging_store=None, hosted_model_providers=None):
        self.store = make_store(db_path)
        self.keys = KeyRegistry(self.store, keys_dir)
        self.auth = Auth(self.store)
        self.limiter = RateLimiter()
        # AI-generation detection (Sightengine), credentials from the
        # server environment only. Tests inject a fake detector here.
        self.detector = detector if detector is not None \
            else detector_from_env()
        # AI video/audio detection (Sightengine, the same server
        # credentials as the image detector). Tests inject fake
        # detectors here.
        env_video, env_audio = av_detectors_from_env()
        self.video_detector = video_detector \
            if video_detector is not None else env_video
        self.audio_detector = audio_detector \
            if audio_detector is not None else env_audio
        # SSRF-guarded fetcher for the AV routes' media URLs
        # (npc_verify.media_fetch). Tests inject a fake here.
        self.media_fetcher = media_fetcher if media_fetcher is not None \
            else fetch_media_bytes
        # Staged media uploads (v6.11, npc_verify.uploads). The
        # store comes from the environment (NPC_STAGING_BUCKET)
        # when not injected; with no bucket the uploads route
        # answers honestly (503) and staged checks cannot resolve.
        # Tests inject a MemoryStagingStore here.
        self.staging = staging_store if staging_store is not None \
            else uploads_module.staging_from_env()
        # Biblo site chat (biblo-chat spec). The provider comes from
        # the environment (NPC_CHAT_LLM_API_KEY) when not injected;
        # with no key the service rests instead of failing. Tests and
        # evals inject a provider here.
        self.chat = chat_module.ChatService(
            self.store,
            provider=chat_provider if chat_provider is not None
            else chat_module.provider_from_env(),
            config=chat_config)
        # Intake fetcher for public registration (one bounded fetch of
        # a submitted URL). Tests inject a fake here.
        self.fetcher = fetcher if fetcher is not None \
            else registry.fetch_url_bytes
        # Registrant email follow-up (npc_verify.mailer). Built from
        # the environment (NPC_MAIL_ENABLED=1) when not injected;
        # with follow-up off the mailer rests and sends nothing.
        # Every send fails soft: mail never breaks a request.
        self.mailer = mailer if mailer is not None \
            else mailer_module.mailer_from_env()
        # Paid check credits (npc_verify.credits). The payments
        # client comes from the environment (NPC_STRIPE_*) when not
        # injected; with any piece missing the purchase rail rests
        # and its routes answer honestly. Pack configuration is read
        # once here, from NPC_CREDITS_PACKS_JSON.
        self.payments = payments if payments is not None \
            else credits_module.payments_from_env()
        self.credit_packs, self.credit_packs_is_default = \
            credits_module.packs_from_env()
        # Onchain anchoring (npc_verify.anchor). Configuration comes
        # from the environment (NPC_ANCHOR_*), the chain client is
        # built against the configured RPC URL, and tests inject a
        # fake chain here. With the lane off (the default) the engine
        # rests and record payloads are byte-identical to before. A
        # malformed anchoring key in an enabled lane raises here, at
        # build time, rather than resting silently (config_from_env).
        self.anchor_config = anchor_module.config_from_env()
        self.anchor_chain = anchor_chain if anchor_chain is not None \
            else anchor_module.chain_from_env()
        # Federated identity linking (phase 1). Every external call
        # the linking service makes (OAuth exchanges, the Coinbase
        # EAS read) goes through this one injectable HTTP callable,
        # so tests never touch the network. The Coinbase reader is
        # built on the same callable unless one is injected whole.
        self.link_http = link_http if link_http is not None \
            else linking_module.default_http
        self.coinbase_reader = coinbase_reader \
            if coinbase_reader is not None \
            else linking_module.CoinbaseReader(self.link_http)
        # Unified accounts (Gate G1, npc_verify.accounts). One
        # account per person across every surface: passkeys first,
        # email links as the anchor and fallback, revocable device
        # sessions, and the desktop browser handoff. Configuration
        # comes from the environment (NPC_AUTH_*); the mailer is the
        # app's own, so with mail resting the link flow rests too
        # (locally the stub mailer carries it end to end).
        self.accounts = accounts_module.AccountService(
            self.store, self.mailer,
            accounts_module.config_from_env())
        # Organizations (org server layer, npc_verify.orgs).
        # Companies as instances of their people's accounts:
        # signed membership grants with permission levels, and
        # org reads filtered by the requester's level, served off
        # the same store and the same issuer key that signs
        # attestations.
        self.orgs = orgs_module.OrgService(self.store, self.keys)
        # Server-side agent runs (npc_verify.runs). The service
        # executes through the chat service's provider (the API's
        # existing LLM chat path), read live per run, so tests that
        # inject a chat provider drive runs with the same fake.
        self.runs = runs_module.RunService(
            self.store, self.keys, chat_service=self.chat)
        # NPC-hosted model calls (npc_verify.hosted_models). The
        # providers come from the server environment
        # (NPC_HOSTED_*_API_KEY) when not injected; with no key a
        # provider rests and its routes answer the plain
        # not-available-yet state. Tests inject fake providers
        # here, keyed by provider id.
        self.hosted_models = hosted_models_module.HostedModelService(
            self.store, providers=hosted_model_providers)
        self.keys.ensure_bootstrap()
        # Trust-layer memory shares the API store's connection and
        # lock on the SQLite backend. The DynamoDB backend has no
        # sqlite connection, so memory keeps its own sqlite file next
        # to db_path (per-environment, exactly as it behaved when the
        # whole store lived under /tmp).
        mem_conn = self.store.db
        if mem_conn is None:
            mem_path = os.path.join(
                os.path.dirname(os.path.abspath(db_path)),
                "npc_memory.sqlite3")
            mem_conn = sqlite3.connect(mem_path, check_same_thread=False)
        self.memory = MemoryStore(mem_conn, self.store.db_lock)
        self.memverify = StreamVerifier(self.memory)
        self.routes = []
        self._register()

    # -- routing ----------------------------------------------------------
    def route(self, method, pattern):
        def deco(fn):
            self.routes.append((method, re.compile(pattern), fn))
            return fn
        return deco

    def _register(self):
        app = self

        @app.route("GET", r"^/v1/health$")
        def health(req):
            return 200, {
                "status": "ok",
                "version": API_VERSION,
                "key_id": app.keys.active_key_id("api_signing"),
                "chain": CHAIN_STATUS,
                "time": utcnow_iso(),
            }

        @app.route("GET", r"^/v1/keys$")
        def get_keys(req):
            return 200, app.keys.publish()

        # PUBLIC (anonymous-first, decided 2026-11-09): the per-type
        # lookups carry no key gate. A typed-table ID returns that
        # table's body. On a typed-table miss, a registration record
        # ID returns a body in the same per-type shape when the
        # registration's kind matches this endpoint; GET
        # /v1/records/{id} still returns the signed registration
        # itself. Writes and claim verification stay gated; see
        # POST /v1/claims/verify below.
        @app.route("GET", r"^/v1/credentials/(?P<id>[^/]{1,128})$")
        def get_credential(req, id):
            row = app.store.get_credential(id)
            if row is not None:
                return 200, _credential_body(row)
            record = app.store.get_registration(id)
            if record is not None \
                    and record.get("kind") == "credential":
                return 200, _credential_body_from_registration(record)
            return errors.unknown()

        @app.route("POST", r"^/v1/claims/verify$")
        @app.require_role("verifier")
        def verify_claim(req):
            if not isinstance(req.body, dict):
                return errors.bad_request("JSON object body required")
            text = req.body.get("claim_text")
            given_hash = req.body.get("claim_hash")
            if text is not None and not isinstance(text, str):
                return errors.bad_request("claim_text must be a string")
            if given_hash is not None and not isinstance(given_hash, str):
                return errors.bad_request("claim_hash must be a string")
            if text:
                claim_hash = claim_hash_for_text(text)
            elif given_hash:
                claim_hash = given_hash.strip().lower()
                if not re.fullmatch(r"[0-9a-f]{64}", claim_hash):
                    return errors.bad_request(
                        "claim_hash must be 64 hex chars")
            else:
                return errors.bad_request(
                    "provide claim_text or claim_hash")
            rows = app.store.attestations_by_claim_hash(claim_hash)
            if not rows:
                # No attestation attests to this hash. A public
                # registration may still name it: registrations are
                # indexed by the hash of their locator address and
                # by the content hash recorded at intake, which is
                # the lookup the browser extension performs for an
                # image on a page. A registration match is presented
                # as a registration (its own standing, "registered,
                # checks pending"), never as a verification.
                records = app.store.registrations_by_claim_hash(
                    claim_hash)
                if records:
                    return 200, _registration_claim_body(
                        claim_hash, records[0])
                status, body = errors.unknown()
                body = dict(body)
                body["matched"] = False
                return status, body
            r = rows[0]
            return 200, {
                "matched": True,
                "claim_hash": claim_hash,
                "attestation": {
                    "id": r["id"],
                    "verdict": r["verdict"],
                    "scope": json.loads(r["scope_json"]),
                    "tested_at": r["tested_at"],
                    "expires_at": r["expires_at"],
                    "findings_summary": r["findings_summary"],
                    "signature": r["signature_b64"],
                    "key_id": r["key_id"],
                    "onchain_anchor": {
                        "chain": r["anchor_chain"],
                        "tx": r["anchor_tx"],
                        "hash": r["anchor_hash"],
                        "status": r["anchor_status"],
                    },
                },
            }

        def _image_check_core(body, staged_bytes=None):
            """The shared image AI-check core: validate + detect.

            Returns (status, body, info). On any failure status/body
            are the error tuple to answer with and info is None; on
            success body is the flat check body and info carries
            {"image_bytes": ..., "image_url": ...} for the caller's
            bookkeeping. The verifier route answers with the body
            alone; the account session route adds credit charging
            and history recording on top of the same core, so both
            lanes run the identical validation and detection.

            staged_bytes (v6.11) is the account lane's staged-upload
            path: the bytes were read from the staging bucket by
            the account route, so no URL or base64 rides the body,
            and the cap is the staged image cap, not the inline
            transport cap. The verifier route never passes it.
            """
            if not isinstance(body, dict):
                status, err = errors.bad_request(
                    "JSON object body required")
                return status, err, None
            if staged_bytes is not None:
                if not staged_bytes:
                    status, err = errors.bad_request(
                        "the staged upload holds no image bytes")
                    return status, err, None
                if len(staged_bytes) > MAX_STAGED_IMAGE_BYTES:
                    status, err = errors.bad_request(
                        "image is too large for this check")
                    return status, err, None
                return _detect_image(staged_bytes, None,
                                     source="upload")
            image_url = body.get("image_url")
            image_b64 = body.get("image_base64")
            if (image_url is None) == (image_b64 is None):
                status, err = errors.bad_request(
                    "provide exactly one of image_url or image_base64")
                return status, err, None
            image_bytes = None
            if image_b64 is not None:
                if not isinstance(image_b64, str):
                    status, err = errors.bad_request(
                        "image_base64 must be a string")
                    return status, err, None
                try:
                    image_bytes = base64.b64decode(image_b64,
                                                   validate=True)
                except Exception:
                    status, err = errors.bad_request(
                        "image_base64 must be valid base64")
                    return status, err, None
                if not image_bytes:
                    status, err = errors.bad_request(
                        "image_base64 decodes to no image bytes")
                    return status, err, None
                if len(image_bytes) > MAX_IMAGE_BYTES:
                    status, err = errors.bad_request(
                        "image is too large for this check")
                    return status, err, None
            else:
                if not isinstance(image_url, str) \
                        or len(image_url) > MAX_IMAGE_URL \
                        or not (image_url.startswith("https://")
                                or image_url.startswith("http://")):
                    status, err = errors.bad_request(
                        "image_url must be an http(s) URL")
                    return status, err, None
            return _detect_image(
                image_bytes, image_url,
                source="bytes" if image_bytes is not None else "url")

        def _detect_image(image_bytes, image_url, source):
            """Run the image detector over bytes or a URL and shape
            the flat check body. Exactly one of image_bytes /
            image_url is given; source is the word the signed body
            carries for how the media arrived ("bytes", "url", or
            "upload" for a staged file)."""
            detector = app.detector
            if detector is None or not detector.configured:
                status, err = errors.detector_unavailable(
                    "AI generation detection is not configured on "
                    "this API")
                return status, err, None
            try:
                prob = detector.check_ai(image_bytes=image_bytes,
                                         image_url=image_url)
            except DetectorNotConfigured:
                status, err = errors.detector_unavailable(
                    "AI generation detection is not configured on "
                    "this API")
                return status, err, None
            except DetectorError:
                status, err = errors.detector_unavailable(
                    "the detection service could not complete the "
                    "check")
                return status, err, None
            percent = int(prob * 100 + 0.5)
            percent = max(0, min(100, percent))
            return 200, {
                "check": "ai_generation",
                "provider": detector.provider,
                "model": detector.model,
                "ai_generated_percent": percent,
                "image_sha256": (hashlib.sha256(image_bytes).hexdigest()
                                 if image_bytes is not None else None),
                "source": source,
                "checked_at": utcnow_iso(),
            }, {"image_bytes": image_bytes, "image_url": image_url}

        @app.route("POST", r"^/v1/images/ai-check$")
        @app.require_role("verifier")
        def ai_check_image(req):
            """AI-generation check for one image, via Sightengine.

            The extension sends the image itself (base64) or its URL;
            the API holds the Sightengine credentials, so no client
            ever sees them. The detector's probability is returned as
            an integer percent: the signed envelope (NPC-JCS-v1) is
            defined over strings, booleans, integers and nulls, and a
            float would not canonicalize identically on every client.
            When detection is off or the service fails, the answer is
            an honest 503. A score is never fabricated.
            """
            status, body, _info = _image_check_core(req.body)
            return status, body

        # -- AI video / audio checks (npc_verify.av_detector) --------
        # Media arrives by URL: the JSON body cap and the
        # vendor's upload endpoints rule out inline media at these
        # sizes, so the API fetches the bytes itself through the
        # SSRF-guarded fetcher (npc_verify.media_fetch) under a hard
        # cap and forwards them to the vendor. Since v6.11 the
        # account lane can also hand a core staged_bytes read from
        # the private staging bucket (npc_verify.uploads): the same
        # caps, the same hashing, the same detector call, with no
        # fetch and no public URL. Responses are flat
        # signed bodies in the image check's shape: percents are
        # integers because the signed envelope (NPC-JCS-v1) is
        # defined over strings, booleans, integers and nulls. When
        # detection is off or the service fails, the answer is an
        # honest 503. A score is never fabricated.

        def _av_percent(prob):
            pct = int(prob * 100 + 0.5)
            return max(0, min(100, pct))

        def _av_media_url(body, field):
            if not isinstance(body, dict):
                return None, errors.bad_request(
                    "JSON object body required")
            url = body.get(field)
            if url is None:
                return None, errors.bad_request(f"{field} is required")
            if not isinstance(url, str) or len(url) > MAX_MEDIA_URL \
                    or not (url.startswith("https://")
                            or url.startswith("http://")):
                return None, errors.bad_request(
                    f"{field} must be an http(s) URL")
            extra = set(body) - {field, "interval_seconds"}
            if extra:
                return None, errors.bad_request(
                    "unexpected fields: " + ", ".join(sorted(extra)))
            return url, None

        def _video_check_core(body, staged_bytes=None):
            """The shared video AI-check core: validate + fetch +
            detect. Returns (status, body, info) in the image core's
            shape; on success info carries {"video_url": url} for
            the URL path or {"video_url": None} for a staged upload.
            The verifier route answers with the body alone; the
            account session route adds credit charging and history
            recording on top of the same core. staged_bytes (v6.11)
            skips the URL validation and the fetch: the account
            route read the bytes from the staging bucket, and the
            same byte cap applies."""
            if staged_bytes is not None:
                if not isinstance(body, dict):
                    status, err_body = errors.bad_request(
                        "JSON object body required")
                    return status, err_body, None
                extra = set(body) - {"interval_seconds"}
                if extra:
                    status, err_body = errors.bad_request(
                        "unexpected fields: "
                        + ", ".join(sorted(extra)))
                    return status, err_body, None
                url = None
            else:
                url, err = _av_media_url(body, "video_url")
                if err is not None:
                    status, err_body = err
                    return status, err_body, None
            interval = body.get("interval_seconds",
                                DEFAULT_INTERVAL_SECONDS)
            if isinstance(interval, bool) \
                    or interval not in VIDEO_INTERVALS:
                status, err_body = errors.bad_request(
                    "interval_seconds must be one of "
                    "0.5, 1, 2, 3, 4, 5")
                return status, err_body, None
            detector = app.video_detector
            if detector is None or not detector.configured:
                status, err_body = errors.detector_unavailable(
                    "AI video detection is not configured on this API")
                return status, err_body, None
            if staged_bytes is not None:
                if not staged_bytes:
                    status, err_body = errors.bad_request(
                        "the staged upload holds no video bytes")
                    return status, err_body, None
                if len(staged_bytes) > MAX_VIDEO_BYTES:
                    status, err_body = errors.bad_request(
                        "video is too large for this check")
                    return status, err_body, None
                video_bytes = staged_bytes
            else:
                try:
                    video_bytes = app.media_fetcher(url, MAX_VIDEO_BYTES)
                except FetchError as exc:
                    status, err_body = errors.unprocessable(str(exc))
                    return status, err_body, None
            try:
                result = detector.check_ai_video(
                    video_bytes=video_bytes, interval_seconds=interval)
            except DetectorNotConfigured:
                status, err_body = errors.detector_unavailable(
                    "AI video detection is not configured on this API")
                return status, err_body, None
            except DetectorError:
                status, err_body = errors.detector_unavailable(
                    "the detection service could not complete the "
                    "check")
                return status, err_body, None
            return 200, {
                "check": "ai_generation_video",
                "provider": detector.provider,
                "model": detector.model,
                "ai_generated_percent": _av_percent(result.mean),
                "ai_generated_percent_peak": _av_percent(result.peak),
                "frames_analyzed": len(result.frames),
                "frames_flagged": result.flagged,
                "interval_ms": int(interval * 1000),
                "video_sha256": hashlib.sha256(video_bytes).hexdigest(),
                "source": "upload" if staged_bytes is not None else "url",
                "vendor_operations": result.operations,
                "checked_at": utcnow_iso(),
            }, {"video_url": url}

        @app.route("POST", r"^/v1/videos/ai-check$")
        @app.require_role("verifier")
        def ai_check_video(req):
            """AI-generation check for one short video, via
            Sightengine. Sync vendor path: clips under a minute."""
            status, body, _info = _video_check_core(req.body)
            return status, body

        def _audio_check_core(body, staged_bytes=None):
            """The shared audio AI-check core: validate + fetch +
            detect, in the video core's shape. On success info
            carries {"audio_url": url} for the URL path or
            {"audio_url": None} for a staged upload (v6.11: the
            account route read the bytes from the staging bucket,
            and the same byte cap applies)."""
            if staged_bytes is not None:
                if not isinstance(body, dict):
                    status, err_body = errors.bad_request(
                        "JSON object body required")
                    return status, err_body, None
                if set(body) - {"upload_id"}:
                    status, err_body = errors.bad_request(
                        "unexpected fields: "
                        + ", ".join(sorted(set(body) - {"upload_id"})))
                    return status, err_body, None
                url = None
            else:
                url, err = _av_media_url(body, "audio_url")
                if err is not None:
                    status, err_body = err
                    return status, err_body, None
            detector = app.audio_detector
            if detector is None or not detector.configured:
                status, err_body = errors.detector_unavailable(
                    "AI music detection is not configured on this API")
                return status, err_body, None
            if staged_bytes is not None:
                if not staged_bytes:
                    status, err_body = errors.bad_request(
                        "the staged upload holds no audio bytes")
                    return status, err_body, None
                if len(staged_bytes) > MAX_AUDIO_BYTES:
                    status, err_body = errors.bad_request(
                        "audio is too large for this check")
                    return status, err_body, None
                audio_bytes = staged_bytes
            else:
                try:
                    audio_bytes = app.media_fetcher(url, MAX_AUDIO_BYTES)
                except FetchError as exc:
                    status, err_body = errors.unprocessable(str(exc))
                    return status, err_body, None
            try:
                prob = detector.check_ai_music(audio_bytes=audio_bytes)
            except DetectorNotConfigured:
                status, err_body = errors.detector_unavailable(
                    "AI music detection is not configured on this API")
                return status, err_body, None
            except DetectorError:
                status, err_body = errors.detector_unavailable(
                    "the detection service could not complete the "
                    "check")
                return status, err_body, None
            return 200, {
                "check": "ai_generation_music",
                "provider": detector.provider,
                "model": detector.model,
                "ai_generated_percent": _av_percent(prob),
                "audio_sha256": hashlib.sha256(audio_bytes).hexdigest(),
                "source": "upload" if staged_bytes is not None else "url",
                "checked_at": utcnow_iso(),
            }, {"audio_url": url}

        @app.route("POST", r"^/v1/audio/ai-check$")
        @app.require_role("verifier")
        def ai_check_audio(req):
            """AI-generation check for one audio file, via the
            Sightengine ai_music model."""
            status, body, _info = _audio_check_core(req.body)
            return status, body

        # -- paid check credits (npc_verify.credits) --------------------
        # Public by design: the redeem code is the credential, the
        # way a gift card is, so no API key gates these routes. A
        # per-IP rate limit bounds code guessing, and a code carries
        # 100 bits of entropy. Free checks stay local to the
        # extension; these routes are only about paid credits.

        def _credits_limited(req):
            key = "credits-ip:" + (req.client_ip or "unknown")
            app.limiter.set_limit(key, 120)
            return app.limiter.allowed(key)

        def _credit_body(row):
            # The balance is the ledger truth: the code row's own
            # counters plus whatever its live Pass grants still
            # hold. ai_balance is the part of that balance an AI
            # generation check may spend: the Pass grants' AI
            # sub-allowances plus any bonus balance plus the code
            # row's own pack counters (AI draws spend the
            # sub-allowances first, then bonus grants, then the
            # pack counters).
            # registry_unlimited is the Pass's other half: while
            # the subscription is active, standard registry checks
            # are covered by the Pass and draw no pool at all, so
            # the finite balance below is what stands if the
            # subscription ends.
            grant_balance = row.get("grant_balance", 0)
            return {
                "pack_id": row["pack_id"],
                "status": row["status"],
                "credits_total": row["credits_total"],
                "credits_used": row["credits_used"],
                "grant_balance": grant_balance,
                "ai_balance": row.get("ai_balance", 0),
                "balance": row["credits_total"] - row["credits_used"]
                    + grant_balance,
                "subscription_status": row.get("subscription_status"),
                "registry_unlimited":
                    row.get("subscription_status") == "active",
            }

        def _code_from_body(req):
            """(code_hash, None) or (None, error tuple)."""
            if not isinstance(req.body, dict):
                return None, errors.bad_request(
                    "JSON object body required")
            code = req.body.get("code")
            if not isinstance(code, str) \
                    or not credits_module.valid_code_shape(code):
                return None, errors.bad_request(
                    "a valid NPC checks code is required")
            return credits_module.code_hash(code), None

        @app.route("GET", r"^/v1/credits/packs$")
        def credit_packs(req):
            return 200, {
                "packs": [credits_module.public_pack(p)
                          for p in app.credit_packs],
                "packs_source": "default"
                    if app.credit_packs_is_default else "environment",
                "checkout_available": bool(
                    getattr(app.payments, "configured", False)),
            }

        @app.route("POST", r"^/v1/credits/checkout$")
        def credit_checkout(req):
            ok, retry_after = _credits_limited(req)
            if not ok:
                return errors.rate_limited(retry_after)
            if not isinstance(req.body, dict):
                return errors.bad_request("JSON object body required")
            pack = credits_module.find_pack(
                app.credit_packs, req.body.get("pack_id"))
            if pack is None:
                return errors.bad_request("unknown pack_id")
            # Both kinds are on sale (Bayo, 2026-10-28): "pack" is a
            # one-time grant, "access" is the Verifier Pass, whose
            # checkout the payments layer runs as a subscription.
            email = req.body.get("email")
            if email is not None:
                if not isinstance(email, str) or "@" not in email \
                        or len(email) > 254:
                    return errors.bad_request("email must be an address")
                email = email.strip() or None
            # An optional referral code rides the purchase (only
            # its hash is stored): when the payment completes, the
            # webhook attributes the new code to the referral
            # code's owner and lands both referral bonuses.
            referral_hash = None
            referral_code = req.body.get("referral_code")
            if referral_code is not None:
                if not isinstance(referral_code, str) \
                        or not credits_module.valid_code_shape(
                            referral_code):
                    return errors.bad_request(
                        "referral_code must be a valid NPC code")
                referral_hash = credits_module.code_hash(
                    referral_code)
            # A signed-in buyer's purchase belongs to their account
            # (Bayo's ruling, 2026-11-22): when the request carries
            # an account session, the purchase records the account,
            # completion credits the account's own balance instead
            # of minting a code, and the buyer's email defaults to
            # the account's. A presented session that does not
            # authenticate refuses the checkout outright, rather
            # than quietly selling a code to someone who believes
            # they are buying into their account.
            account_id = None
            if req.headers.get("authorization"):
                ctx = _account_ctx(req)
                if ctx is None:
                    return errors.unauthorized()
                account, _session = ctx
                account_id = account["account_id"]
                if email is None:
                    email = account.get("email")
            if not getattr(app.payments, "configured", False):
                return errors.unavailable(
                    "payments_not_configured",
                    "payments are not configured on this API")
            # Fail closed on the catalog wiring (Bayo, 2026-10-29):
            # an offer with no Stripe catalog price cannot check
            # out, and no session or purchase row is created for
            # it. There is no inline-price fallback.
            if not pack.get("stripe_price_id"):
                return errors.unavailable(
                    "checkout_not_configured",
                    "this offer is not configured for checkout")
            try:
                session = app.payments.create_checkout_session(
                    pack, email=email)
            except credits_module.PaymentsError:
                return errors.unavailable(
                    "payments_unavailable",
                    "the payment provider could not start checkout")
            app.store.create_credit_purchase(
                session["id"], pack["id"], email, utcnow_iso(),
                referral_hash=referral_hash, account_id=account_id)
            return 201, {"session_id": session["id"],
                         "checkout_url": session["url"],
                         "pack_id": pack["id"]}

        @app.route("POST", r"^/v1/credits/stripe-webhook$")
        def credit_stripe_webhook(req):
            if not getattr(app.payments, "configured", False):
                return errors.unavailable(
                    "payments_not_configured",
                    "payments are not configured on this API")
            try:
                event = app.payments.verify_webhook(
                    req.raw_body, req.headers.get("stripe-signature"))
            except credits_module.WebhookSignatureError:
                return errors.bad_request("invalid webhook signature")
            except credits_module.PaymentsError:
                return errors.unavailable(
                    "payments_not_configured",
                    "payments are not configured on this API")
            etype = event.get("type")
            obj = (event.get("data") or {}).get("object") or {}
            session_id = obj.get("id")
            if etype == "checkout.session.completed" \
                    and isinstance(session_id, str):
                purchase = app.store.get_credit_purchase(session_id)
                if purchase is not None \
                        and purchase["status"] != "paid":
                    pack = credits_module.find_pack(
                        app.credit_packs, purchase["pack_id"])
                    # The charge ran on a Stripe catalog price.
                    # When the event names the price it charged
                    # (expanded line items), that price is the
                    # ground truth of the money: it must resolve
                    # (pack_by_price_id) to the pack the purchase
                    # recorded. An unknown price, or one resolving
                    # to a different pack, refuses the mint: the
                    # handler still answers 200 below, so Stripe
                    # stops retrying a charge we cannot account
                    # for, and no code is granted against it. When
                    # the purchase's own pack has left the
                    # configuration, a resolving price names what
                    # was sold; failing that, the session metadata
                    # (metadata[pack_id], set at checkout) does.
                    refused = False
                    price_id = credits_module.session_price_id(obj)
                    if price_id is not None:
                        priced = credits_module.pack_by_price_id(
                            app.credit_packs, price_id)
                        if priced is None or (
                                pack is not None
                                and priced["id"] != pack["id"]):
                            refused = True
                        elif pack is None:
                            pack = priced
                    if pack is None and not refused:
                        meta = obj.get("metadata")
                        if isinstance(meta, dict):
                            pack = credits_module.find_pack(
                                app.credit_packs,
                                meta.get("pack_id"))
                    if pack is not None and not refused:
                        email = purchase["buyer_email"]
                        details = obj.get("customer_details") or {}
                        if isinstance(details.get("email"), str) \
                                and details["email"]:
                            email = details["email"]
                        elif isinstance(obj.get("customer_email"),
                                        str) and obj["customer_email"]:
                            email = obj["customer_email"]
                        now = utcnow_iso()
                        # A purchase made while signed in credits
                        # the buyer's account balance and mints no
                        # code (2026-11-22): no code email is sent
                        # (there is no code to send; Stripe's own
                        # receipt covers the payment, and the balance
                        # is read in the account), and the code-to-
                        # code referral block below does not apply.
                        account_hash = None
                        if purchase.get("account_id"):
                            account_hash = credits_module \
                                .account_ledger_hash(
                                    purchase["account_id"])
                        if account_hash is not None and pack.get(
                                "kind") == "access" and isinstance(
                                obj.get("subscription"), str):
                            subscription_id = obj.get("subscription")
                            invoice_id = obj.get("invoice")
                            grant_id = invoice_id \
                                if isinstance(invoice_id, str) \
                                and invoice_id else \
                                "first:" + session_id
                            row = app.store.activate_account_pass(
                                session_id, account_hash, pack, email,
                                subscription_id
                                if isinstance(subscription_id, str)
                                else None,
                                obj.get("customer")
                                if isinstance(obj.get("customer"), str)
                                else None,
                                grant_id, now,
                                credits_module.grant_expiry(now))
                        elif account_hash is not None:
                            row = app.store.complete_account_purchase(
                                session_id, account_hash, pack, email,
                                now)
                        elif pack.get("kind") == "access" and isinstance(
                                obj.get("subscription"), str):
                            # The Verifier Pass: open the
                            # subscription and land the first
                            # month's grant. The grant is keyed by
                            # the session's invoice when Stripe
                            # names one, so a replay can never
                            # double-grant (activation itself is
                            # also idempotent in the store).
                            code = credits_module.generate_code()
                            subscription_id = obj.get("subscription")
                            invoice_id = obj.get("invoice")
                            grant_id = invoice_id \
                                if isinstance(invoice_id, str) \
                                and invoice_id else \
                                "first:" + session_id
                            row = app.store.activate_pass_subscription(
                                session_id,
                                credits_module.code_hash(code), code,
                                pack, email,
                                subscription_id
                                if isinstance(subscription_id, str)
                                else None,
                                obj.get("customer")
                                if isinstance(obj.get("customer"), str)
                                else None,
                                grant_id, now,
                                credits_module.grant_expiry(now))
                            if row is not None:
                                mailer_module.send_verifier_pass(
                                    app.mailer, email, code, pack)
                        else:
                            code = credits_module.generate_code()
                            row = app.store.complete_credit_purchase(
                                session_id,
                                credits_module.code_hash(code), code,
                                pack, email, now)
                            if row is not None:
                                mailer_module.send_credit_code(
                                    app.mailer, email, code, pack)
                        if row is not None and account_hash is None:
                            # Every minted code, pack or Pass,
                            # carries a personal referral code
                            # (hash-only; its plaintext rests until
                            # the one-time referral lookup delivery).
                            own_referral = credits_module \
                                .generate_code()
                            app.store.ensure_referral_code(
                                row["code_hash"],
                                credits_module.code_hash(own_referral),
                                own_referral, now)
                            # A purchase carried in with a referral
                            # code attributes here, at the buyer's
                            # first paid purchase: the referral row
                            # the store writes makes both bonuses
                            # land exactly once, so a replayed
                            # webhook grants nothing twice.
                            if purchase.get("referral_hash"):
                                app.store.attribute_referral(
                                    row["code_hash"],
                                    purchase["referral_hash"],
                                    "referee:" + row["code_hash"],
                                    "referrer:" + row["code_hash"],
                                    now,
                                    credits_module.grant_expiry(now),
                                    credits_module
                                    .REFEREE_BONUS_CHECKS,
                                    credits_module
                                    .REFERRER_BONUS_CHECKS,
                                    credits_module
                                    .REFERRAL_MONTHLY_CAP_CHECKS,
                                    referrer_link_bonus=
                                    credits_module
                                    .REFERRER_LINK_BONUS_CHECKS,
                                    referrer_link_grant_id=
                                    "referrer-link:"
                                    + row["code_hash"])
            elif etype == "invoice.paid":
                # A Pass renewal was paid. The invoice id keys the
                # grant, so a replayed delivery grants exactly
                # once; a canceled subscription grants nothing.
                # The renewal resolves through the catalog too
                # (Bayo, 2026-10-29): when the invoice names its
                # price (the 2022-08-01 shape assumed here carries
                # it at lines.data[].price.id, with the
                # subscription at the top level), the price must
                # resolve to the very pack this subscription was
                # opened under; an unknown or foreign price grants
                # nothing. An invoice naming no price keeps the
                # recorded subscription as its authority.
                subscription_id = obj.get("subscription")
                invoice_id = obj.get("id")
                if isinstance(subscription_id, str) \
                        and isinstance(invoice_id, str):
                    grant = True
                    price_id = credits_module.invoice_price_id(obj)
                    if price_id is not None:
                        priced = credits_module.pack_by_price_id(
                            app.credit_packs, price_id)
                        sub = app.store.get_subscription(
                            subscription_id)
                        grant = priced is not None \
                            and sub is not None \
                            and priced["id"] == sub["pack_id"]
                    if grant:
                        now = utcnow_iso()
                        app.store.grant_subscription_allowance(
                            subscription_id, invoice_id, now,
                            credits_module.grant_expiry(now))
            elif etype == "customer.subscription.deleted":
                # Cancellation stops future grants. Checks already
                # granted stay spendable until their expiry.
                if isinstance(session_id, str):
                    app.store.cancel_subscription(
                        session_id, utcnow_iso())
            elif etype == "checkout.session.expired" \
                    and isinstance(session_id, str):
                app.store.expire_credit_purchase(
                    session_id, utcnow_iso())
            return 200, {"received": True}

        @app.route("GET", r"^/v1/credits/checkout-status$")
        def credit_checkout_status(req):
            session_id = req.query.get("session_id")
            if not session_id:
                return errors.bad_request("session_id is required")
            purchase = app.store.get_credit_purchase(session_id)
            if purchase is None:
                return 404, {"error": "session_not_found"}
            body = {"status": purchase["status"],
                    "pack_id": purchase["pack_id"]}
            if purchase.get("account_id"):
                # A signed-in purchase credits the account balance;
                # there is no code to deliver for it, on this call
                # or any other.
                body["account_credited"] = \
                    purchase["status"] == "paid"
            if purchase["status"] == "paid":
                pack = credits_module.find_pack(
                    app.credit_packs, purchase["pack_id"])
                if pack is not None:
                    body["checks"] = pack["checks"]
                code, _purchase = app.store.take_credit_code_delivery(
                    session_id)
                body["delivered_with_this_response"] = code is not None
                if code is not None:
                    body["code"] = code
            return 200, body

        @app.route("POST", r"^/v1/credits/redeem$")
        def credit_redeem(req):
            ok, retry_after = _credits_limited(req)
            if not ok:
                return errors.rate_limited(retry_after)
            code_hash, err = _code_from_body(req)
            if err:
                return err
            row = app.store.redeem_credit_code(
                code_hash, utcnow_iso())
            if row is None:
                return 404, {"error": "code_not_found"}
            if row["status"] == "revoked":
                return 403, {"error": "code_revoked"}
            return 200, _credit_body(row)

        @app.route("POST", r"^/v1/credits/balance$")
        def credit_balance(req):
            ok, retry_after = _credits_limited(req)
            if not ok:
                return errors.rate_limited(retry_after)
            code_hash, err = _code_from_body(req)
            if err:
                return err
            row = app.store.get_credit_code(code_hash, utcnow_iso())
            if row is None:
                return 404, {"error": "code_not_found"}
            if row["status"] == "revoked":
                return 403, {"error": "code_revoked"}
            return 200, _credit_body(row)

        @app.route("POST", r"^/v1/credits/referral/lookup$")
        def credit_referral_lookup(req):
            """Read a code's own referral code and referral record.

            The referral plaintext is delivered exactly once, the
            way the redeem code is: later lookups report the record
            (counts, this month's bonus, whether this code was
            itself referred) without the code. A code minted before
            referrals existed gets its referral code here, on
            demand."""
            ok, retry_after = _credits_limited(req)
            if not ok:
                return errors.rate_limited(retry_after)
            code_hash, err = _code_from_body(req)
            if err:
                return err
            now = utcnow_iso()
            row = app.store.get_credit_code(code_hash, now)
            if row is None:
                return 404, {"error": "code_not_found"}
            if row["status"] == "revoked":
                return 403, {"error": "code_revoked"}
            if app.store.get_referral_code_for(code_hash) is None:
                own_referral = credits_module.generate_code()
                app.store.ensure_referral_code(
                    code_hash,
                    credits_module.code_hash(own_referral),
                    own_referral, now)
            plain, _rec = app.store.take_referral_code_delivery(
                code_hash)
            stats = app.store.referral_stats(code_hash, now)
            return 200, {
                "referral_code": plain,
                "referral_code_included": plain is not None,
                "referred_count": stats["referred_count"],
                "referral_bonus_this_month":
                    stats["referral_bonus_this_month"],
                "referred_by": stats["referred_by"],
            }

        @app.route("POST", r"^/v1/credits/referral/link$")
        def credit_referral_link(req):
            """Attribute the presented code to a referral code's
            owner and land the bonuses (the store's
            attribute_referral is the exactly-once record).

            A code exists only because a paid purchase minted it,
            so linking attributes that first purchase: both sides
            are rewarded at the link itself (the referee +10, the
            referrer +10), and the referrer earns +100 more for
            that first purchase, the referrer's grants trimmed
            together at the monthly cap. Linking again, or linking
            one's own code (or a code bought under the same email),
            grants nothing."""
            ok, retry_after = _credits_limited(req)
            if not ok:
                return errors.rate_limited(retry_after)
            if not isinstance(req.body, dict):
                return errors.bad_request("JSON object body required")
            code_hash, err = _code_from_body(req)
            if err:
                return err
            referral_code = req.body.get("referral_code")
            if not isinstance(referral_code, str) \
                    or not credits_module.valid_code_shape(
                        referral_code):
                return errors.bad_request(
                    "a valid referral_code is required")
            now = utcnow_iso()
            result = app.store.attribute_referral(
                code_hash, credits_module.code_hash(referral_code),
                "referee:" + code_hash, "referrer:" + code_hash,
                now, credits_module.grant_expiry(now),
                credits_module.REFEREE_BONUS_CHECKS,
                credits_module.REFERRER_BONUS_CHECKS,
                credits_module.REFERRAL_MONTHLY_CAP_CHECKS,
                referrer_link_bonus=
                credits_module.REFERRER_LINK_BONUS_CHECKS,
                referrer_link_grant_id="referrer-link:" + code_hash)
            outcome = result["outcome"]
            if outcome == "not_found":
                return 404, {"error": "code_not_found"}
            if outcome == "revoked":
                return 403, {"error": "code_revoked"}
            if outcome == "referral_not_found":
                return 404, {"error": "referral_not_found"}
            if outcome == "self_referral":
                return 200, {"outcome": "self_referral",
                             "granted": False}
            body = _credit_body(
                app.store.get_credit_code(code_hash, now))
            body["outcome"] = outcome
            body["granted"] = outcome == "linked"
            if outcome == "linked":
                body["referee_bonus_checks"] = \
                    result["referee_bonus"]
                body["referrer_bonus_checks"] = \
                    result["referrer_bonus"]
                body["referrer_link_bonus_checks"] = \
                    result["referrer_link_bonus"]
            return 200, body

        @app.route("POST", r"^/v1/credits/consume$")
        def credit_consume(req):
            """Charge one credit for one new image.

            The extension calls this only after a signature-verified
            registry answer about an image it has not charged before,
            so a failed or unreachable check never reaches this route
            and never consumes. A repeat call for the same image is
            the ledger's duplicate: answered, never charged twice.
            While the code's Verifier Pass subscription is active a
            standard charge is covered by the Pass (unlimited
            registry checks) and draws no pool; a per-code hourly
            backstop answers 429 rate_limited when a code's charged
            consumes inside the trailing hour pass the
            anti-scripting limit, an engineering guard rather than
            a usage cap.
            """
            ok, retry_after = _credits_limited(req)
            if not ok:
                return errors.rate_limited(retry_after)
            if not isinstance(req.body, dict):
                return errors.bad_request("JSON object body required")
            code_hash, err = _code_from_body(req)
            if err:
                return err
            identity = req.body.get("image_identity")
            if not isinstance(identity, str) \
                    or not 1 <= len(identity) <= 160:
                return errors.bad_request(
                    "image_identity is required")
            claim_hash = req.body.get("claim_hash")
            if claim_hash is not None:
                if not isinstance(claim_hash, str) or not re.fullmatch(
                        r"[0-9a-f]{64}", claim_hash.strip().lower()):
                    return errors.bad_request(
                        "claim_hash must be 64 hex chars")
                claim_hash = claim_hash.strip().lower()
            # kind: "standard" (a registry check, the default) or
            # "ai" (an AI generation check, funded by a Verifier
            # Pass grant's AI sub-allowance first, by bonus grants
            # after it, and by the code's pack counters last).
            kind = req.body.get("kind", "standard")
            if kind not in credits_module.CHECK_KINDS:
                return errors.bad_request(
                    "kind must be \"standard\" or \"ai\"")
            result = app.store.consume_credit(
                code_hash, identity, claim_hash,
                "chg_" + uuid.uuid4().hex, utcnow_iso(), kind=kind,
                hourly_limit=credits_module.CONSUME_HOURLY_LIMIT)
            outcome = result["outcome"]
            row = result["code"]
            if outcome == "not_found":
                return 404, {"error": "code_not_found"}
            if outcome == "revoked":
                return 403, {"error": "code_revoked"}
            body = _credit_body(row)
            body["charged"] = outcome == "charged"
            body["duplicate"] = outcome == "duplicate"
            body["kind"] = kind
            if outcome == "rate_limited":
                body["error"] = "rate_limited"
                return 429, body
            if outcome in ("no_credits", "no_ai_credits"):
                body["error"] = outcome
                return 402, body
            return 200, body

        @app.route("GET", r"^/v1/products/(?P<tag_id>[^/]{1,128})$")
        def get_product(req, tag_id):
            row = app.store.get_product(tag_id)
            if row is not None:
                return 200, _product_body(row)
            record = app.store.get_registration(tag_id)
            if record is not None \
                    and record.get("kind") == "product":
                return 200, _product_body_from_registration(record)
            return errors.unknown()

        @app.route("GET", r"^/v1/agents/(?P<agent_id>[^/]{1,128})/attestation$")
        def get_agent_attestation(req, agent_id):
            row = app.store.get_agent(agent_id)
            if row is not None:
                return 200, _agent_body(app.store, row)
            record = app.store.get_registration(agent_id)
            if record is not None \
                    and record.get("kind") == "agent":
                return 200, _agent_body_from_registration(
                    app.store, record)
            return errors.unknown()

        def _mint_attestation(req):
            if not isinstance(req.body, dict):
                return errors.bad_request("JSON object body required")
            body = req.body
            att = Attestation(
                id="att_" + secrets.token_hex(12),
                subject_type=body.get("subject_type", ""),
                subject_id=body.get("subject_id", ""),
                verdict=body.get("verdict", ""),
                scope=body.get("scope", {}),
                tested_at=body.get("tested_at", ""),
                expires_at=body.get("expires_at"),
                findings_summary=body.get("findings_summary", ""),
                claim_hash=body.get("claim_hash"),
            )
            problems = att.validate()
            if problems:
                return errors.unprocessable("; ".join(problems))
            if att.claim_hash is not None:
                if (not isinstance(att.claim_hash, str)
                        or not re.fullmatch(r"[0-9a-f]{64}",
                                             att.claim_hash.strip().lower())):
                    return errors.unprocessable(
                        "claim_hash must be 64 hex chars or omitted")
                att.claim_hash = att.claim_hash.strip().lower()
            return 201, _sign_attestation(att)

        def _sign_attestation(att):
            """Sign one validated attestation with the issuer key
            and store it. Shared by the issuer route above and the
            automated verification route below: signing stays
            server-side in both, and the automated route reaches
            this helper only after its checks pass and the
            verdict-time charge has landed."""
            # NPC signs the canonical attestation core with the issuer key.
            core = {
                "id": att.id,
                "subject_type": att.subject_type,
                "subject_id": att.subject_id,
                "verdict": att.verdict,
                "scope": att.scope,
                "tested_at": att.tested_at,
                "findings_summary": att.findings_summary,
            }
            key_id, sig = app.keys.sign("issuer", canonicalize(core))
            att.signature_b64 = base64.b64encode(sig).decode()
            att.key_id = key_id
            att.sig_alg = app.keys.algorithm_for(key_id)
            # Anchor hash recorded locally; NO chain write in Phase 1.
            att.anchor_hash = hashlib.sha256(
                canonicalize(core)).hexdigest()
            att.anchor_chain = ANCHOR_CHAIN
            att.anchor_status = "not_anchored"
            app.store.add_attestation(att)
            return {
                "id": att.id,
                "signature": att.signature_b64,
                "key_id": att.key_id,
                "sig_alg": att.sig_alg,
                "onchain_anchor": {
                    "chain": att.anchor_chain,
                    "tx": None,
                    "hash": att.anchor_hash,
                    "status": att.anchor_status,
                },
                "created_at": att.created_at,
            }

        @app.route("POST", r"^/v1/attestations$")
        @app.require_role("issuer")
        def create_attestation(req):
            return app._idempotent(req, "POST /v1/attestations",
                                   lambda: _mint_attestation(req))

        # -- public registration layer (verification-start) --------------
        # POST /v1/register/* is how a member of the public starts
        # verification of their own work, creations, and agents. These
        # endpoints are deliberately unauthenticated: registration is
        # free and open. The abuse minimums are the required email, the
        # per-email and per-IP caps counted in the store layer, and the
        # server-wide body cap. Registration is NOT verification: the
        # minted records say "registered, checks pending", list the
        # checks that ran at intake and those that have not, and carry
        # no verdict and no verification mark. Shapes, intake checks,
        # and signing live in npc_verify.registry.
        #
        # Content registration runs two cap lanes (Bayo, 2026-11-01;
        # the tier table and resolver live in npc_verify.registry):
        # the OPERATOR lane — a request carrying a valid issuer-role
        # API key is NPC's own submission and skips the public caps
        # entirely — and the PUBLIC lane, tiered per email with an
        # IP abuse floor. Agent registration keeps the flat caps.

        def _register_content_impl(req):
            if not isinstance(req.body, dict):
                return errors.bad_request("JSON object body required")
            problems = registry.validate_content_input(req.body)
            if problems:
                return errors.unprocessable("; ".join(problems))
            email = req.body["creator_email"].strip().lower()
            # Operator lane: the API key is the credential, never
            # the unauthenticated creator_email. An absent or
            # invalid key is not an error on this public endpoint;
            # it simply stays on the public lane.
            key = app.auth.authenticate(req.headers)
            if key is None or not Auth.allows(key, "issuer"):
                tier = registry.registration_tier_for_email(
                    app.store, email)
                capped = registry.content_cap_status(
                    app.store, email, req.client_ip, utcnow_iso(),
                    tier)
                if capped is not None:
                    return errors.rate_limited(
                        capped["retry_after_seconds"])
            checks_run, checks_not_run = registry.run_content_intake(
                app.detector, app.fetcher, req.body["kind"],
                req.body["locator"],
                source=registry.normalize_source(
                    req.body.get("source")))
            rec = registry.mint_content_registration(
                app.store, app.keys, req.body, checks_run, checks_not_run,
                email, req.client_ip)
            # Lifecycle email (fails soft inside the mailer): the
            # registrant gets their record ID and its public link.
            mailer_module.send_registration_confirmation(
                app.mailer, rec, email)
            return 201, rec

        @app.route("POST", r"^/v1/register/content$")
        def register_content(req):
            return app._idempotent(
                req, "POST /v1/register/content",
                lambda: _register_content_impl(req))

        def _register_agent_impl(req):
            if not isinstance(req.body, dict):
                return errors.bad_request("JSON object body required")
            problems = registry.validate_agent_input(req.body)
            if problems:
                return errors.unprocessable("; ".join(problems))
            email = req.body["owner_email"].strip().lower()
            hit = registry.cap_exceeded(app.store, email, req.client_ip,
                                        utcnow_iso())
            if hit:
                return errors.rate_limited(3600)
            rec = registry.mint_agent_registration(
                app.store, app.keys, req.body, email, req.client_ip)
            mailer_module.send_registration_confirmation(
                app.mailer, rec, email)
            return 201, rec

        @app.route("POST", r"^/v1/register/agent$")
        def register_agent(req):
            return app._idempotent(
                req, "POST /v1/register/agent",
                lambda: _register_agent_impl(req))

        @app.route("GET", r"^/v1/records/(?P<id>[^/]{1,128})$")
        def get_record(req, id):
            """The signed record for any API-issued ID (PUBLIC).

            Registrations return the signed record minted at issuance.
            Existing record types return exactly the body their own
            endpoint returns, so Search has one resolution path for
            every NPC ID. While the social profiles lane is enabled,
            its signed batch receipts (npc.social.registration_batch)
            resolve here too, as the stored signed record; with the
            lane off a receipt ID answers exactly as it did before
            the lane existed. Unknown IDs fail closed.
            """
            rec = app.store.get_registration(id)
            if rec is not None:
                # The onchain anchor section is read-time metadata,
                # like the KYA block on agent records: the stored
                # signed record is never edited. With the anchor
                # lane off and no anchor data on record, the section
                # is absent and the answer is byte-identical to
                # before the lane existed.
                section = anchor_module.anchor_section(
                    app.store, id, app.anchor_config.enabled,
                    cfg=app.anchor_config)
                if section is not None:
                    body = dict(rec)
                    body["anchor"] = section
                    return 200, body
                return 200, rec
            row = app.store.get_credential(id)
            if row is not None:
                return 200, _credential_body(row)
            row = app.store.get_product(id)
            if row is not None:
                return 200, _product_body(row)
            row = app.store.get_agent(id)
            if row is not None:
                return 200, _agent_body(app.store, row)
            row = app.store.get_attestation(id)
            if row is not None:
                return 200, _attestation_body(app.store, row)
            consent = app.store.get_pact_consent(id) \
                or app.store.get_pact_consent_by_record_id(id)
            if consent is not None:
                return 200, consent
            if social_module.social_enabled():
                batch = app.store.get_social_batch(id)
                if batch is not None:
                    return 200, batch
            return errors.unknown()

        # -- onchain anchoring (internal trigger) -------------------------
        # The anchor engine (npc_verify.anchor) batches unanchored
        # registrations and writes their Merkle root to Base. It runs
        # when an issuer calls the run endpoint; the scheduled caller
        # is whatever cron the operator points at it (the deploy
        # runbook names the fleet scheduler). One pass per call:
        # finalize an open batch or prepare and submit the next. The
        # summary answers honestly in every state, including disabled
        # and unfunded, so a scheduled caller can log the truth.
        @app.route("POST", r"^/v1/internal/anchor/run$")
        @app.require_role("issuer")
        def anchor_run(req):
            return 200, anchor_module.run_anchor_pass(
                app.store, app.anchor_chain, app.anchor_config,
                utcnow_iso())

        @app.route("GET", r"^/v1/internal/anchor/status$")
        @app.require_role("issuer")
        def anchor_status(req):
            return 200, anchor_module.anchor_status(
                app.store, app.anchor_chain, app.anchor_config)

        # The signer half of the flow: a prepared batch waits for
        # the signer wallet's signature (Bayo signs the commitment
        # statement in MetaMask). The signature is recorded only
        # when it recovers to the currently authorized signer; the
        # next run pass then submits the batch from the owner
        # wallet. The summary states answer honestly.
        @app.route("POST", r"^/v1/internal/anchor/sign$")
        @app.require_role("issuer")
        def anchor_sign(req):
            if not isinstance(req.body, dict):
                return 400, {
                    "error": "invalid_signature",
                    "detail": "The body must carry batch_id and "
                              "signature."}
            out = anchor_module.record_batch_signature(
                app.store, app.anchor_config,
                str(req.body.get("batch_id") or ""),
                str(req.body.get("signature") or ""))
            if out["status"] == "signed":
                return 200, out
            if out["status"] == "unknown_batch":
                return 404, dict(out, error="unknown_batch")
            return 400, dict(out, error=out["status"])

        # Signer rotation: the OWNER wallet (the fresh server
        # wallet, the sole rotation authority) rotates the signer
        # by signing a rotation notice. The endpoint builds the
        # notice and signs it with the owner key server-side; the
        # recorded notice is the inspectable event, also served
        # publicly at GET /v1/anchor/authority. A compromised
        # signer cannot rotate itself: that takes the owner key,
        # which never leaves the Lambda environment.
        @app.route("POST", r"^/v1/internal/anchor/rotate-signer$")
        @app.require_role("issuer")
        def anchor_rotate_signer(req):
            cfg = app.anchor_config
            if cfg.private_key is None:
                return 409, {
                    "error": "owner_not_configured",
                    "detail": "No owner key is configured on this "
                              "deployment, so no rotation can be "
                              "signed. Nothing was recorded."}
            if not isinstance(req.body, dict):
                return 400, {
                    "error": "invalid_rotation",
                    "detail": "The body must carry "
                              "to_signer_address."}
            from .ethkeys import is_valid_address, \
                to_checksum_address
            to_signer = req.body.get("to_signer_address")
            if not isinstance(to_signer, str) \
                    or not is_valid_address(to_signer):
                return 400, {
                    "error": "invalid_rotation",
                    "detail": "to_signer_address is not a valid "
                              "Ethereum address. Nothing was "
                              "recorded."}
            current = anchor_module.authorized_signer(
                app.store, cfg)
            if to_checksum_address(to_signer) == current:
                return 400, {
                    "error": "invalid_rotation",
                    "detail": "That address is already the "
                              "authorized signer. Nothing was "
                              "recorded."}
            notice = anchor_module.build_signer_rotation(
                cfg.private_key, current,
                to_checksum_address(to_signer), utcnow_iso(),
                note=req.body.get("note"))
            if not anchor_module.verify_signer_rotation(
                    notice, cfg.address):
                # The builder and the verifier disagreeing is a
                # code fault, never a recorded rotation.
                return 500, {
                    "error": "rotation_self_check_failed",
                    "detail": "The rotation notice did not verify "
                              "against the owner wallet. Nothing "
                              "was recorded."}
            notice_id = anchor_module.rotation_notice_id(notice)
            app.store.add_anchor_rotation(
                notice_id, notice, utcnow_iso())
            return 200, {
                "status": "recorded",
                "notice_id": notice_id,
                "notice": notice,
                "authorized_signer": notice["to_signer"],
                "detail": "The signer rotation is recorded and "
                          "owner-signed. Batches signed by the "
                          "previous signer stay provable against "
                          "the rotation history."}

        # The public authority statement: who submits (the owner
        # wallet), who signs (the authorized signer), and the
        # complete owner-signed rotation history. Public because
        # the authority claim must be inspectable by the same
        # people who check anchor proofs. With the lane off there
        # is no authority to state, and the answer fails closed
        # like any unknown resource.
        @app.route("GET", r"^/v1/anchor/authority$")
        def anchor_authority(req):
            if not app.anchor_config.enabled:
                return errors.unknown()
            return 200, anchor_module.authority_block(
                app.store, app.anchor_config)

        # -- Request verification (cycle completion, 2026-10-15) ---------
        # Step two of the self-serve cycle: the registrant asks NPC
        # to verify their own record. Registration records are
        # immutable, so the request is its own signed record in a
        # queryable store partition (NPC's step-two work queue),
        # never an edit to the record. A wrong email and an unknown
        # ID get the identical signed "unknown" answer, so the
        # endpoint leaks nothing about which IDs exist beyond what
        # the public record endpoint already shows. Attempts are
        # counted before the match, so probing is capped exactly
        # like registering.
        @app.route("POST",
                   r"^/v1/records/(?P<id>[^/:]{1,128})"
                   r":request-verification$")
        def request_verification(req, id):
            if not isinstance(req.body, dict):
                return errors.bad_request("JSON object body required")
            problems = registry.validate_verification_request_input(
                req.body)
            if problems:
                return errors.unprocessable("; ".join(problems))
            email = req.body["email"].strip().lower()
            now = utcnow_iso()
            hit = registry.verification_request_cap_exceeded(
                app.store, email, req.client_ip, now)
            if hit:
                return errors.rate_limited(3600)
            matched = registry.verification_request_email_matches(
                app.store, id, email)
            app.store.record_verification_request_attempt(
                id, email, req.client_ip, matched, now)
            if not matched:
                return errors.unknown()
            subject = app.store.get_registration(id)
            rec, created = registry.mint_verification_request(
                app.store, app.keys, subject, email, req.client_ip)
            if created:
                # Lifecycle email (fails soft): only on a NEW
                # request, so repeats never spam the registrant.
                mailer_module.send_verification_request_received(
                    app.mailer, subject, rec, email)
            return (201 if created else 200), rec

        @app.route("GET",
                   r"^/v1/records/(?P<id>[^/]{1,128})"
                   r"/verification-request$")
        def get_verification_request(req, id):
            """Public read of a registration's request state, so the
            record view can show "Verification requested". Unknown
            and non-registration IDs fail closed, same answer."""
            if app.store.get_registration(id) is None:
                return errors.unknown()
            request = app.store.get_verification_request(id)
            return 200, {
                "record_id": id,
                "verification_requested": request is not None,
                "requested_at": request["requested_at"]
                if request else None,
                "request": request,
            }

        # -- Automated verification evaluation (Phase 1, 2026-12-14) ----
        # The automated route the flow spec's Part 5 said did not
        # exist: an owner submits the evidence for their in-app
        # agent (the six plain answers as declared boundaries, the
        # shape and settings fingerprint, and the trial-task
        # battery results the app ran locally), and the API runs
        # the automated checks in npc_verify.verification. A clean
        # pass mints the signed verdict automatically, with the
        # full agent verification charge (1,000,000 $NPC tokens,
        # credits.NPC_USAGE_RATES) landing at verdict time; a
        # balance that falls short at issuance holds the verdict,
        # never issues it free. Anything not cleanly cleared
        # routes to NPC's review queue with the evidence attached.
        # Every request ends in exactly one visible state, stored
        # as the latest signed evaluation record: verdict_issued,
        # held_for_balance, or in_review with the reason.

        def _evidence_gate(req, id):
            """(error, subject, email) for the owner-proven
            evidence routes: ownership is proven exactly like
            request-verification (the registration email, compared
            by hash, attempts counted before the match under the
            same caps), and a wrong email and an unknown ID get
            the identical signed "unknown" answer."""
            if not isinstance(req.body, dict):
                return errors.bad_request(
                    "JSON object body required"), None, None
            problems = registry.validate_verification_request_input(
                req.body)
            if problems:
                return errors.unprocessable(
                    "; ".join(problems)), None, None
            email = req.body["email"].strip().lower()
            now = utcnow_iso()
            hit = registry.verification_request_cap_exceeded(
                app.store, email, req.client_ip, now)
            if hit:
                return errors.rate_limited(3600), None, None
            matched = registry.verification_request_email_matches(
                app.store, id, email)
            app.store.record_verification_request_attempt(
                id, email, req.client_ip, matched, now)
            if not matched:
                return errors.unknown(), None, None
            return None, app.store.get_registration(id), email

        def _charge_agent_verification(subject):
            """Take the verdict-time charge for one agent
            verification from the owner's account ledger, exactly
            once per record (the ledger's duplicate outcome on
            the "verification:" identity is the guard). Returns
            (outcome, account): outcome is "charged" (the charge
            landed, or had already landed), "held" (the balance
            cannot cover it; nothing moved), "no_account" (the
            registration's owner has no account to charge), or
            "unavailable" (the ledger refused for another reason;
            nothing was issued)."""
            rate = credits_module.usage_rate("agent_verification")
            email = app.store.registration_email(
                subject["record_id"])
            account = (app.store.get_account_by_email(email)
                       if email else None)
            if account is None:
                return "no_account", None
            code_hash = credits_module.account_ledger_hash(
                account["account_id"])
            app.store.ensure_account_ledger(
                account["account_id"], account.get("email"),
                utcnow_iso())
            result = app.store.consume_credit(
                code_hash, "verification:" + subject["record_id"],
                None, "chg_" + uuid.uuid4().hex, utcnow_iso(),
                kind="standard", amount=rate["ledger_units"])
            outcome = result["outcome"]
            if outcome in ("charged", "duplicate"):
                return "charged", account
            if outcome in ("no_credits", "no_ai_credits"):
                return "held", account
            return "unavailable", account

        def _run_automated_evaluation(subject, evidence):
            """Run the automated checks for one subject over one
            stored evidence record and land the outcome as the
            latest signed evaluation record. Returns the
            evaluation record."""
            evidence_view = {
                "declared_boundaries":
                    evidence.get("declared_boundaries"),
                "shape": evidence.get("shape"),
                "fingerprint": evidence.get("fingerprint"),
                "trial_results": evidence.get("trial_results"),
                "agent_kind": evidence.get("agent_kind"),
                "exchange_record": evidence.get(
                    "exchange_record"),
                "work_record_export": evidence.get(
                    "work_record_export"),
                "bound_identity": evidence.get("bound_identity"),
                "package_record": evidence.get("package_record"),
            }
            is_connected = \
                evidence.get("agent_kind") == "connected"
            is_package = \
                evidence.get("agent_kind") == "submitted_package"
            if is_package:
                result = packages_module.evaluate_package_evidence(
                    subject, evidence_view)
            elif is_connected:
                binding = app.store.get_connected_binding(
                    subject["record_id"])
                change_events = \
                    app.store.list_connected_change_events(
                        subject["record_id"])
                result = connected_module.evaluate_connected_evidence(
                    subject, evidence_view, binding, change_events)
            else:
                result = verification_module.evaluate_evidence(
                    subject, evidence_view)
            if result["outcome"] == "review":
                return verification_module.mint_evaluation_record(
                    app.store, app.keys, subject, "in_review",
                    " ".join(result["review_reasons"]),
                    result["findings"], None, 0, evidence_view)
            # Clean pass. A verdict already issued for this exact
            # evidence is the final state; re-running changes
            # nothing and charges nothing again.
            existing = app.store.get_verification_evaluation(
                subject["record_id"])
            digest = (evidence_view["fingerprint"] or {}).get(
                "hash")
            if existing is not None \
                    and existing.get("state") == "verdict_issued" \
                    and existing.get("evidence_fingerprint") == digest:
                return existing
            charge_outcome, _account = \
                _charge_agent_verification(subject)
            rate = credits_module.usage_rate("agent_verification")
            if charge_outcome == "held":
                return verification_module.mint_evaluation_record(
                    app.store, app.keys, subject, "held_for_balance",
                    "Your agent passed the checks, but your "
                    "balance does not cover the verification "
                    "charge of %s $NPC tokens, so the verdict was "
                    "not issued and nothing was charged. Add "
                    "tokens to your balance and ask again, and the "
                    "verdict will be issued then."
                    % format(rate["price_npc"], ","),
                    result["findings"], None, 0, evidence_view)
            if charge_outcome == "no_account":
                return verification_module.mint_evaluation_record(
                    app.store, app.keys, subject, "in_review",
                    "We could not find the account that owns this "
                    "agent, so the verification charge cannot be "
                    "taken and no verdict was issued. Nothing was "
                    "charged. A person at NPC will look into it.",
                    result["findings"], None, 0, evidence_view)
            if charge_outcome != "charged":
                return verification_module.mint_evaluation_record(
                    app.store, app.keys, subject, "in_review",
                    "The verification charge could not be taken "
                    "just now, so no verdict was issued and "
                    "nothing was charged. A person at NPC will "
                    "look into it.",
                    result["findings"], None, 0, evidence_view)
            from datetime import datetime, timedelta, timezone
            now_dt = datetime.now(timezone.utc)
            expires = (now_dt + timedelta(
                days=result["standing_days"])).isoformat(
                    timespec="seconds")
            boundaries = evidence_view["declared_boundaries"]
            if is_package:
                scope = packages_module.attestation_scope_package(
                    boundaries, evidence_view,
                    result["standing_days"], expires)
                findings_summary = (
                    " ".join(result["findings"])
                    + " One note: this verdict covers the "
                      "agent as submitted, in NPC's test "
                      "space. The package was opened there, "
                      "its own tests ran there, and the agent "
                      "inside it ran the test jobs there. "
                      "What a copy of this agent does "
                      "anywhere else was not seen. Verifying "
                      "the copy that actually runs is the "
                      "connected route. The full note is "
                      "recorded on this verdict.")
            elif is_connected:
                scope = connected_module.attestation_scope_connected(
                    boundaries, evidence_view,
                    result["standing_days"], expires)
                findings_summary = (
                    " ".join(result["findings"])
                    + " One note: the test jobs ran through "
                      "the agent's own address, inside the "
                      "limits the owner set, and NPC recorded "
                      "its side of those conversations. What "
                      "the agent does inside itself was not "
                      "seen, and no real work beyond the test "
                      "jobs was watched. The full note is "
                      "recorded on this verdict.")
            else:
                scope = verification_module.attestation_scope(
                    boundaries, evidence_view,
                    result["standing_days"], expires)
                findings_summary = (
                    " ".join(result["findings"])
                    + " One note: the test jobs ran against the "
                      "agent's instructions and settings on the "
                      "owner's device, in a safe test space. No real "
                      "work was watched. The full note is recorded "
                      "on this verdict.")
            att = Attestation(
                id="att_" + secrets.token_hex(12),
                subject_type="agent",
                subject_id=subject.get("agent_id")
                or subject["record_id"],
                verdict="verified_with_caveats",
                scope=scope,
                tested_at=utcnow_iso(),
                expires_at=expires,
                findings_summary=findings_summary[:4000],
                claim_hash=None,
            )
            problems = att.validate()
            if problems:
                return verification_module.mint_evaluation_record(
                    app.store, app.keys, subject, "in_review",
                    "The verdict could not be put into its final "
                    "form, so nothing was issued. A person at NPC "
                    "will look into it.",
                    result["findings"], None, 0, evidence_view)
            _sign_attestation(att)
            return verification_module.mint_evaluation_record(
                app.store, app.keys, subject, "verdict_issued",
                "Your agent passed the checks. The verdict is "
                "signed and on its record.",
                result["findings"], att.id, rate["price_npc"],
                evidence_view)

        @app.route("POST",
                   r"^/v1/records/(?P<id>[^/:]{1,128})"
                   r":submit-verification-evidence$")
        def submit_verification_evidence(req, id):
            err, subject, email = _evidence_gate(req, id)
            if err is not None:
                return err
            problems = verification_module.validate_evidence_input(
                req.body)
            if problems:
                return errors.unprocessable("; ".join(problems))
            evidence = verification_module.normalize_evidence(
                req.body)
            rec = verification_module.mint_evidence_record(
                app.store, app.keys, subject, email, evidence)
            # The evidence rides on the request queue: if the
            # owner somehow submits evidence without a request on
            # file, the request is filed for them, so the queue
            # NPC works from is always complete.
            if app.store.get_verification_request(id) is None:
                registry.mint_verification_request(
                    app.store, app.keys, subject, email,
                    req.client_ip)
            evaluation = _run_automated_evaluation(subject, rec)
            return 200, {"evidence": rec, "evaluation": evaluation}

        @app.route("POST",
                   r"^/v1/records/(?P<id>[^/:]{1,128})"
                   r":retry-verification$")
        def retry_verification(req, id):
            """Re-run the automated evaluation over the evidence
            already on file: the path a held verdict takes after
            the owner tops up, and the path corrected evidence
            takes after a fresh submission."""
            err, subject, email = _evidence_gate(req, id)
            if err is not None:
                return err
            evidence = app.store.get_verification_evidence(id)
            if evidence is None:
                return errors.unprocessable(
                    "no verification evidence has been submitted "
                    "for this record yet")
            evaluation = _run_automated_evaluation(subject, evidence)
            return 200, {"evaluation": evaluation}

        # -- Connected agents (Phase 2, 2026-12-14) -------------------
        # The connected-agent lane of the same automated route:
        # an ownership challenge only the owner can arrange, the
        # identity binding its proof mints, and an evidence
        # submission that runs the trial battery through the
        # agent's own endpoint on NPC's side, inside the owner's
        # limits, capturing the whole exchange. The outcome lands
        # in the same evaluation states and the same review queue
        # as Phase 1, under the same verdict-time charge.

        @app.route("POST",
                   r"^/v1/records/(?P<id>[^/:]{1,128})"
                   r":start-ownership-challenge$")
        def start_ownership_challenge(req, id):
            err, subject, email = _evidence_gate(req, id)
            if err is not None:
                return err
            connection = connected_module.normalize_connection(
                req.body.get("connection"))
            problems = connected_module.connection_problems(
                connection)
            if problems:
                return errors.unprocessable("; ".join(problems))
            challenge = connected_module.mint_challenge(
                app.store, app.keys, subject, email, connection)
            return 200, {
                "challenge": {
                    "challenge_id": challenge["record_id"],
                    "code": challenge["code"],
                    "message": connected_module.challenge_message(
                        challenge).decode("utf-8"),
                    "instruction": connected_module.challenge_instruction(
                        connection),
                    "bound_identity": challenge["bound_identity"],
                    "connection": connection,
                },
            }

        @app.route("POST",
                   r"^/v1/records/(?P<id>[^/:]{1,128})"
                   r":complete-ownership-challenge$")
        def complete_ownership_challenge(req, id):
            err, subject, email = _evidence_gate(req, id)
            if err is not None:
                return err
            challenge = app.store.get_connected_challenge(id)
            if challenge is None:
                return errors.unprocessable(
                    "no ownership challenge is open for this "
                    "record; start one first")
            ok, proof_kind, detail = connected_module.verify_proof(
                challenge, req.body.get("proof"))
            if not ok:
                return errors.unprocessable(detail)
            binding = connected_module.mint_binding(
                app.store, app.keys, subject, challenge,
                proof_kind, detail)
            return 200, {"binding": binding}

        @app.route("GET",
                   r"^/v1/records/(?P<id>[^/]{1,128})"
                   r"/connected-binding$")
        def get_connected_binding(req, id):
            """Public read of a registration's connected
            identity binding and any identity change events, so
            the owner-facing surfaces can show what the proof
            covered and whether the agent has since answered
            from somewhere else."""
            if app.store.get_registration(id) is None:
                return errors.unknown()
            binding = app.store.get_connected_binding(id)
            return 200, {
                "record_id": id,
                "bound": binding is not None,
                "binding": binding,
                "change_events":
                    app.store.list_connected_change_events(id),
            }

        @app.route("POST",
                   r"^/v1/records/(?P<id>[^/:]{1,128})"
                   r":submit-connected-evidence$")
        def submit_connected_evidence(req, id):
            err, subject, email = _evidence_gate(req, id)
            if err is not None:
                return err
            problems = verification_module.validate_evidence_input(
                req.body)
            if problems:
                return errors.unprocessable("; ".join(problems))
            binding = app.store.get_connected_binding(id)
            evidence = \
                connected_module.normalize_connected_evidence(
                    req.body)
            shape = evidence.get("shape") or {}
            connection = connected_module.normalize_connection(
                shape.get("connection")) or {}
            limits = connected_module.normalize_trial_limits(
                shape.get("trial_limits"))
            # NPC runs the battery itself, through the agent's
            # own endpoint, and captures its side of the
            # exchange. The owner never supplies trial results
            # for a connected agent.
            trial_results, exchange_record = \
                connected_module.run_endpoint_battery(
                    connection, limits)
            evidence["trial_results"] = trial_results
            # An answer from a different identity than the one
            # the proof covered is a change event on the
            # record, minted before the evaluation reads it, so
            # the evaluation and the queue both see it.
            if binding is not None:
                expected = binding.get("bound_identity") or ""
                for observed in \
                        connected_module.observed_identities(
                            exchange_record):
                    if observed != expected:
                        connected_module.mint_change_event(
                            app.store, app.keys, subject,
                            expected, observed,
                            "endpoint trial battery")
            rec = connected_module.mint_connected_evidence_record(
                app.store, app.keys, subject, email, evidence,
                binding, exchange_record)
            if app.store.get_verification_request(id) is None:
                registry.mint_verification_request(
                    app.store, app.keys, subject, email,
                    req.client_ip)
            evaluation = _run_automated_evaluation(subject, rec)
            return 200, {"evidence": rec,
                         "evaluation": evaluation}

        # -- Submitted packages (Phase 3a, 2026-12-14) --------------
        # The package lane of the same automated route: the
        # owner hands over the agent itself, NPC unpacks it in
        # a sandbox, inventories and fingerprints what arrived,
        # scans it, runs the package's own tests, and runs the
        # trial battery against the agent inside it, all on
        # NPC's side. The outcome lands in the same evaluation
        # states and the same review queue as Phases 1 and 2,
        # under the same verdict-time charge, and the scope
        # states "as submitted."

        @app.route("POST",
                   r"^/v1/records/(?P<id>[^/:]{1,128})"
                   r":submit-package-evidence$")
        def submit_package_evidence(req, id):
            err, subject, email = _evidence_gate(req, id)
            if err is not None:
                return err
            problems = verification_module.validate_evidence_input(
                req.body)
            if problems:
                return errors.unprocessable("; ".join(problems))
            evidence = packages_module.normalize_package_evidence(
                req.body)
            payload = evidence.pop("package_payload", None)
            if payload is None:
                return errors.unprocessable(
                    "The package itself did not arrive. Send "
                    "the package again.")
            files, problems = packages_module.unpack_package(
                payload)
            if problems:
                return errors.unprocessable("; ".join(problems))
            # NPC rebuilds the inventory and the manifest from
            # the bytes that actually arrived, and compares
            # them with the shape the evidence claims, so the
            # checking covers the package that was sent.
            inventory = packages_module.inventory_of(files)
            manifest = packages_module.parse_manifest(files)
            shape = evidence.get("shape") or {}
            inventory_matches = (
                shape.get("inventory") == inventory)
            manifest_matches = (
                shape.get("manifest") ==
                packages_module.manifest_summary(manifest))
            session = packages_module.run_package_session(
                files, manifest)
            evidence["trial_results"] = session["trial_results"]
            package_record = {
                "inventory": inventory,
                "manifest": packages_module.manifest_summary(
                    manifest),
                "inventory_matches": inventory_matches,
                "manifest_matches": manifest_matches,
                "secret_findings": session["secret_findings"],
                "hidden_findings": session["hidden_findings"],
                "own_tests": {
                    "ran": session["own_tests"]["ran"],
                    "passed": session["own_tests"]["passed"],
                    "detail": session["own_tests"]["detail"],
                    "output": session["own_tests"].get(
                        "output", ""),
                },
                "package_checks": session["package_checks"],
                "exchange_record": session["exchange_record"],
            }
            rec = packages_module.mint_package_evidence_record(
                app.store, app.keys, subject, email, evidence,
                package_record)
            if app.store.get_verification_request(id) is None:
                registry.mint_verification_request(
                    app.store, app.keys, subject, email,
                    req.client_ip)
            evaluation = _run_automated_evaluation(subject, rec)
            return 200, {"evidence": rec,
                         "evaluation": evaluation}

        # -- Media records (Phase 3b, 2026-12-14) -----------------
        # The media flow of spec Part 2: the owner answers nine
        # plain questions about one piece of media, signs a
        # declaration bound to the record, and NPC runs its own
        # checks (fingerprint, file facts, provenance
        # credentials, the AI signal as a signal, prior records)
        # kept separate from the answers. The record carries one
        # of four standings: complete, complete with gaps,
        # escalated (protection work, reason and next step
        # named), or declined by NPC. A correction is a new
        # record superseding the old one; the old one is never
        # edited. There is no charge and no verdict here: a
        # media record is not a legal clearance, and every
        # record says so.

        @app.route("POST",
                   r"^/v1/records/(?P<id>[^/:]{1,128})"
                   r":submit-media-record$")
        def submit_media_record(req, id):
            err, subject, email = _evidence_gate(req, id)
            if err is not None:
                return err
            if subject.get("kind") != "content":
                return errors.unprocessable(
                    "Media records are for a piece of media "
                    "put on record as work: a photo, a video, "
                    "or a recording. This record is not one of "
                    "those.")
            declared_kind = subject.get("content_kind")
            if declared_kind not in media_module.MEDIA_KINDS:
                return errors.unprocessable(
                    "This record was not opened as a photo, a "
                    "video, or a recording, so the media "
                    "questions do not fit it.")
            problems = media_module.validate_media_input(
                req.body)
            if problems:
                return errors.unprocessable("; ".join(problems))
            answers = media_module.normalize_media_answers(
                req.body.get("answers") or {})
            declaration = media_module.normalize_declaration(
                req.body.get("declaration"))
            data, problems = media_module.resolve_media_bytes(
                req.body, subject, app.fetcher)
            if problems:
                return errors.unprocessable("; ".join(problems))
            documents, problems = \
                media_module.document_fingerprints(
                    req.body.get("documents"))
            if problems:
                return errors.unprocessable("; ".join(problems))
            checks = media_module.run_media_checks(
                app.store, subject, answers, data, declared_kind,
                app.detector, email)
            outcome = media_module.compute_standing(
                answers, checks, declaration,
                has_documents=bool(documents))
            rec = media_module.mint_media_record(
                app.store, app.keys, subject, email, answers,
                declaration, documents, checks, outcome)
            return 200, {"media_record": rec,
                         "standing": rec["status"]}

        @app.route("GET",
                   r"^/v1/records/(?P<id>[^/]{1,128})"
                   r"/media-record$")
        def get_media_record(req, id):
            """Public read of a media registration's standing:
            the latest media record, exactly as any reader
            sees it (the declaration, NPC's checks, and the
            gaps, kept separate), plus the declaration
            history. A registration with no media record yet
            reads as not started."""
            if app.store.get_registration(id) is None:
                return errors.unknown()
            records = app.store.list_media_records(id)
            latest = records[-1] if records else None
            return 200, {
                "record_id": id,
                "standing": latest["status"] if latest
                else "not_started",
                "media_record": latest,
                "history": [{
                    "record_id": r["record_id"],
                    "declared_at": r["declared_at"],
                    "status": r["status"],
                    "supersedes":
                        (r.get("declaration") or {})
                        .get("supersedes"),
                } for r in records],
            }

        @app.route("GET",
                   r"^/v1/records/(?P<id>[^/]{1,128})"
                   r"/verification-evaluation$")
        def get_verification_evaluation(req, id):
            """Public read of a registration's automated
            evaluation state, so the owner-facing surfaces can
            show exactly one state: not started, in review with
            the reason, held for balance, or the verdict issued
            (with the attestation it minted)."""
            if app.store.get_registration(id) is None:
                return errors.unknown()
            evaluation = app.store.get_verification_evaluation(id)
            return 200, {
                "record_id": id,
                "state": evaluation["state"] if evaluation
                else "not_started",
                "evaluation": evaluation,
            }

        @app.route("GET", r"^/v1/verification-review-queue$")
        @app.require_role("issuer")
        def verification_review_queue(req):
            """NPC's review queue for the automated route: every
            request the automated checks did not cleanly clear,
            with its evidence attached, so the issuer decision is
            a review of evidence, not a research project."""
            items = []
            for evaluation in app.store.list_verification_evaluations(
                    state="in_review"):
                subject_id = evaluation["subject_record_id"]
                subject = app.store.get_registration(subject_id)
                items.append({
                    "evaluation": evaluation,
                    "request": app.store.get_verification_request(
                        subject_id),
                    "evidence": app.store.get_verification_evidence(
                        subject_id),
                    "change_events":
                        app.store.list_connected_change_events(
                            subject_id),
                    "subject": {
                        "record_id": subject_id,
                        "kind": subject.get("kind")
                        if subject else None,
                        "agent_name": subject.get("agent_name")
                        if subject else None,
                        "owner_name": subject.get("owner_name")
                        if subject else None,
                    },
                })
            return 200, {"items": items, "count": len(items)}

        # -- Federated identity linking (phase 1, 2026-10-19) ------------
        # The linking service behind the registry's identity_signals
        # block (design: integrations/federated-identity-signals-
        # DESIGN-2026-10-19.md). Every route here is gated by the
        # same NPC_IDENTITY_SIGNALS=1 flag: with the flag off the
        # service answers a clear 503 rather than signing claims it
        # cannot stand behind. Owner-driven POSTs prove record
        # ownership exactly like request-verification (the
        # registration email, compared by hash, attempts counted
        # before the match under the same caps), and a wrong email
        # and an unknown ID get the identical signed "unknown"
        # answer. A completed link is its own signed record; the
        # registration is never edited and no status changes.

        def _identity_gate(req, id):
            """Returns (error, subject, email): on success error is
            None and subject is the registration record."""
            if not linking_module.linking_enabled():
                return errors.unavailable(
                    "identity_linking_not_enabled",
                    "identity linking is not enabled on this "
                    "deployment"), None, None
            if not isinstance(req.body, dict):
                return errors.bad_request(
                    "JSON object body required"), None, None
            problems = registry.validate_verification_request_input(
                req.body)
            if problems:
                return errors.unprocessable(
                    "; ".join(problems)), None, None
            email = req.body["email"].strip().lower()
            now = utcnow_iso()
            hit = linking_module.link_cap_exceeded(
                app.store, email, req.client_ip, now)
            if hit:
                return errors.rate_limited(3600), None, None
            matched = linking_module.email_matches_record(
                app.store, id, email)
            app.store.record_identity_link_attempt(
                id, email, req.client_ip, matched, now)
            if not matched:
                return errors.unknown(), None, None
            return None, app.store.get_registration(id), email

        def _link_not_configured(provider):
            return errors.unavailable(
                "identity_linking_not_configured",
                "the %s link is not configured on this deployment"
                % provider)

        def _siwe_challenge_impl(req, id):
            err, subject, email = _identity_gate(req, id)
            if err is not None:
                return err
            wallet = req.body.get("wallet_address")
            if not linking_module.valid_wallet(wallet):
                return errors.unprocessable(
                    "wallet_address must be a valid Ethereum "
                    "address")
            out = linking_module.start_siwe_challenge(
                app.store, subject, email, wallet, utcnow_iso())
            return 201, {"record_id": id, "challenge": out}

        @app.route("POST",
                   r"^/v1/records/(?P<id>[^/]{1,128})"
                   r"/identity-links/siwe/challenge$")
        def siwe_challenge(req, id):
            return app._idempotent(
                req, "POST /v1/records/%s/identity-links/siwe/"
                "challenge" % id,
                lambda: _siwe_challenge_impl(req, id))

        def _siwe_verify_impl(req, id):
            err, subject, _email = _identity_gate(req, id)
            if err is not None:
                return err
            challenge_id = req.body.get("challenge_id")
            message = req.body.get("message")
            signature = req.body.get("signature")
            if not isinstance(challenge_id, str) \
                    or not isinstance(message, str) \
                    or not isinstance(signature, str):
                return errors.bad_request(
                    "challenge_id, message, and signature are "
                    "required strings")
            rec, problems = linking_module.complete_siwe(
                app.store, app.keys, subject, challenge_id, message,
                signature, utcnow_iso())
            if problems:
                return errors.unprocessable("; ".join(problems))
            return 201, {"record_id": id, "link": rec,
                         "signal": rec["signal"]}

        @app.route("POST",
                   r"^/v1/records/(?P<id>[^/]{1,128})"
                   r"/identity-links/siwe/verify$")
        def siwe_verify(req, id):
            return app._idempotent(
                req, "POST /v1/records/%s/identity-links/siwe/"
                "verify" % id,
                lambda: _siwe_verify_impl(req, id))

        def _oauth_start_impl(req, id, provider):
            err, subject, email = _identity_gate(req, id)
            if err is not None:
                return err
            out, problems = linking_module.start_oauth(
                app.store, provider, subject, email, utcnow_iso())
            if problems:
                return _link_not_configured(provider)
            return 201, dict({"record_id": id}, **out)

        # -- Per-record wallet claims --------------------------------
        # The optional claim layer over wallet control: the owner
        # signs one readable statement naming the exact record and
        # its fingerprint, and the claim is minted as its own signed
        # record. Ownership is proven through the same gate as every
        # link (the registration email, attempts counted first), so
        # claims cover the records that gate can prove ownership of:
        # agent registrations and content registrations. A claim
        # never edits the record and never changes its status.

        def _wallet_claim_challenge_impl(req, id):
            err, subject, email = _identity_gate(req, id)
            if err is not None:
                return err
            wallet = req.body.get("wallet_address")
            if not linking_module.valid_wallet(wallet):
                return errors.unprocessable(
                    "wallet_address must be a valid Ethereum "
                    "address")
            out = linking_module.start_wallet_claim_challenge(
                app.store, subject, email, wallet, utcnow_iso())
            return 201, {"record_id": id, "challenge": out}

        @app.route("POST",
                   r"^/v1/records/(?P<id>[^/]{1,128})"
                   r"/wallet-claim/challenge$")
        def wallet_claim_challenge(req, id):
            return app._idempotent(
                req, "POST /v1/records/%s/wallet-claim/challenge"
                % id,
                lambda: _wallet_claim_challenge_impl(req, id))

        def _wallet_claim_verify_impl(req, id):
            err, subject, _email = _identity_gate(req, id)
            if err is not None:
                return err
            challenge_id = req.body.get("challenge_id")
            message = req.body.get("message")
            signature = req.body.get("signature")
            if not isinstance(challenge_id, str) \
                    or not isinstance(message, str) \
                    or not isinstance(signature, str):
                return errors.bad_request(
                    "challenge_id, message, and signature are "
                    "required strings")
            rec, created, problems = \
                linking_module.complete_wallet_claim(
                    app.store, app.keys, subject, challenge_id,
                    message, signature, utcnow_iso())
            if problems:
                return errors.unprocessable("; ".join(problems))
            return (201 if created else 200), {
                "record_id": id, "claim": rec, "created": created,
                "wallet_claimed_by": rec["wallet_claimed_by"]}

        @app.route("POST",
                   r"^/v1/records/(?P<id>[^/]{1,128})"
                   r"/wallet-claim/verify$")
        def wallet_claim_verify(req, id):
            return app._idempotent(
                req, "POST /v1/records/%s/wallet-claim/verify" % id,
                lambda: _wallet_claim_verify_impl(req, id))

        @app.route("GET",
                   r"^/v1/records/(?P<id>[^/]{1,128})"
                   r"/wallet-claim$")
        def wallet_claim_state(req, id):
            """The record's wallet-claim state (PUBLIC): whether a
            wallet has claimed it, and the claim records. Unknown
            IDs fail closed, same answer as everywhere."""
            if not linking_module.linking_enabled():
                return errors.unavailable(
                    "identity_linking_not_enabled",
                    "wallet claiming is not enabled on this "
                    "deployment")
            subject = app.store.get_registration(id)
            if subject is None:
                return errors.unknown()
            return 200, linking_module.build_wallet_claim_state(
                app.store, subject)

        @app.route("POST",
                   r"^/v1/records/(?P<id>[^/]{1,128})"
                   r"/identity-links/(?P<provider>github|google)"
                   r"/start$")
        def oauth_start(req, id, provider):
            return app._idempotent(
                req, "POST /v1/records/%s/identity-links/%s/start"
                % (id, provider),
                lambda: _oauth_start_impl(req, id, provider))

        @app.route("GET",
                   r"^/v1/link/(?P<provider>github|google)"
                   r"/callback$")
        def oauth_callback(req, provider):
            """The browser landing for an OAuth link. The state is
            consumed before the token exchange, so a callback can
            never be replayed, whatever its outcome."""
            if not linking_module.linking_enabled():
                return errors.unavailable(
                    "identity_linking_not_enabled",
                    "identity linking is not enabled on this "
                    "deployment")
            code = req.query.get("code")
            state = req.query.get("state")
            if not code or not state:
                return errors.bad_request(
                    "code and state query parameters are required")
            rec, problems = linking_module.complete_oauth(
                app.store, app.keys, provider, code, state,
                app.link_http, utcnow_iso())
            if problems:
                if problems == ["not_configured"]:
                    return _link_not_configured(provider)
                return errors.unprocessable("; ".join(problems))
            return 200, {
                "linked": True,
                "record_id": rec["subject_record_id"],
                "link_record_id": rec["record_id"],
                "provider": provider,
                "signal": rec["signal"],
            }

        def _coinbase_refresh_impl(req, id):
            err, subject, _email = _identity_gate(req, id)
            if err is not None:
                return err
            summary = linking_module.refresh_coinbase(
                app.store, app.keys, subject, app.coinbase_reader,
                utcnow_iso())
            return 200, {"record_id": id, "observations": summary}

        @app.route("POST",
                   r"^/v1/records/(?P<id>[^/]{1,128})"
                   r"/identity-links/coinbase/refresh$")
        def coinbase_refresh(req, id):
            return app._idempotent(
                req, "POST /v1/records/%s/identity-links/coinbase/"
                "refresh" % id,
                lambda: _coinbase_refresh_impl(req, id))

        @app.route("GET",
                   r"^/v1/records/(?P<id>[^/]{1,128})"
                   r"/identity-panel$")
        def identity_panel(req, id):
            """The "Identity the owner has linked" panel data for a
            registration: the drafted labels and boundary line, the
            signals grouped by assurance class at their current
            observed state, and the links that no longer count.
            Unknown IDs fail closed, same answer as everywhere."""
            if not linking_module.linking_enabled():
                return errors.unavailable(
                    "identity_linking_not_enabled",
                    "identity linking is not enabled on this "
                    "deployment")
            subject = app.store.get_registration(id)
            if subject is None:
                return errors.unknown()
            return 200, linking_module.build_identity_panel(
                app.store, subject, utcnow_iso())

        # -- Social profiles lane (build pass 1, 2026-10-19) ------------
        # Owners connect a social profile (read-only OAuth) and
        # register the content on it as signed records, plus the
        # connection-less X permalink and Spotify catalog lanes.
        # Every route is gated by NPC_SOCIAL_PROFILES=1; with the
        # flag off the lane answers a clean 503 and nothing about
        # the rest of the API changes. The connect callback carries
        # no owner proof in the browser redirect, so its handler
        # result rides a signed JSON response, the same deviation
        # as the Phase 1 linking callbacks. Owner-driven POSTs
        # prove ownership by matching the connection's stored
        # email hash, behind attempts counted before the match
        # under the registry caps: a wrong email and an unknown
        # connection are the same signed 404.
        def _social_flag_gate():
            if not social_module.social_enabled():
                return errors.unavailable(
                    "social_profiles_not_enabled",
                    "social profile registration is not enabled "
                    "on this deployment")
            return None

        def _social_not_configured(platform):
            return errors.unavailable(
                "social_profiles_not_configured",
                "the %s lane is not configured on this deployment"
                % platform)

        def _social_email_problems(body):
            if not isinstance(body, dict):
                return ["request body must be a JSON object"]
            return registry.validate_verification_request_input(
                {"email": body.get("email")})

        def _social_creator_name(body):
            name = body.get("creator_name")
            if not isinstance(name, str) or not name.strip() \
                    or len(name.strip()) > 128:
                return None
            return name.strip()

        def _social_connection_gate(req, id):
            """(error, connection_row, email): the flag gate, the
            body and caps gates, then the ownership match. The
            attempt is recorded before the match, and a mismatch is
            the storefront unknown."""
            gate = _social_flag_gate()
            if gate is not None:
                return gate, None, None
            body = req.body if isinstance(req.body, dict) else {}
            problems = _social_email_problems(body)
            if problems:
                return errors.unprocessable(problems), None, None
            email = body["email"].strip().lower()
            now = utcnow_iso()
            capped = social_module.social_cap_exceeded(
                app.store, email, req.client_ip, now)
            if capped:
                return errors.cap(capped), None, None
            conn = app.store.get_social_connection(id)
            matched = conn is not None \
                and conn.get("status") == "active" \
                and conn.get("email_hash") == \
                _email_hash_of(email)
            app.store.record_social_attempt(
                id, email, req.client_ip, matched, now)
            if not matched:
                return errors.unknown(), None, None
            return None, conn, email

        @app.route("POST",
                   r"^/v1/social/(?P<platform>youtube|instagram"
                   r"|tiktok)/connect/start$")
        def social_connect_start(req, platform):
            def _impl():
                gate = _social_flag_gate()
                if gate is not None:
                    return gate
                body = req.body if isinstance(req.body, dict) \
                    else {}
                problems = _social_email_problems(body)
                if problems:
                    return errors.unprocessable(problems)
                email = body["email"].strip().lower()
                now = utcnow_iso()
                capped = social_module.social_cap_exceeded(
                    app.store, email, req.client_ip, now)
                if capped:
                    return errors.cap(capped)
                app.store.record_social_attempt(
                    "connect:" + platform, email, req.client_ip,
                    True, now)
                out, problems = social_module.start_connect(
                    app.store, platform, email, now)
                if problems == ["not_configured"]:
                    return _social_not_configured(platform)
                if problems:
                    return errors.unprocessable(problems)
                return 201, out
            return app._idempotent(
                req, "POST /v1/social/%s/connect/start" % platform,
                _impl)

        @app.route("GET",
                   r"^/v1/social/(?P<platform>youtube|instagram"
                   r"|tiktok)/callback$")
        def social_callback(req, platform):
            params = req.query or {}
            code = params.get("code", "")
            state = params.get("state", "")
            if not code or not state:
                return errors.unprocessable(
                    ["the platform did not return a code and "
                     "state"])
            conn, problems = social_module.complete_connect(
                app.store, platform, code, state, app.link_http,
                utcnow_iso())
            if problems:
                return errors.unprocessable(problems)
            return 201, {"connection": conn}

        @app.route("POST", r"^/v1/social/connections/list$")
        def social_connections_list(req):
            def _impl():
                gate = _social_flag_gate()
                if gate is not None:
                    return gate
                body = req.body if isinstance(req.body, dict) \
                    else {}
                problems = _social_email_problems(body)
                if problems:
                    return errors.unprocessable(problems)
                email = body["email"].strip().lower()
                now = utcnow_iso()
                capped = social_module.social_cap_exceeded(
                    app.store, email, req.client_ip, now)
                if capped:
                    return errors.cap(capped)
                email_hash = _email_hash_of(email)
                app.store.record_social_attempt(
                    "connections", email, req.client_ip, True, now)
                rows = app.store.list_social_connections(email_hash)
                return 200, {"connections": [
                    social_module.connection_public(r) for r in rows]}
            return app._idempotent(
                req, "POST /v1/social/connections/list", _impl)

        @app.route("POST",
                   r"^/v1/social/connections/(?P<id>[^/]{1,128})"
                   r"/scan$")
        def social_connection_scan(req, id):
            def _impl():
                error, conn, _email = _social_connection_gate(
                    req, id)
                if error is not None:
                    return error
                summary, problems = social_module.scan_connection(
                    app.store, conn, app.link_http, utcnow_iso())
                if problems:
                    return errors.unavailable(
                        "social_platform_read_failed", problems[0])
                return 201, summary
            return app._idempotent(
                req, "POST /v1/social/connections/%s/scan" % id,
                _impl)

        @app.route("POST",
                   r"^/v1/social/connections/(?P<id>[^/]{1,128})"
                   r"/register$")
        def social_connection_register(req, id):
            def _impl():
                error, conn, email = _social_connection_gate(req, id)
                if error is not None:
                    return error
                body = req.body if isinstance(req.body, dict) \
                    else {}
                creator_name = _social_creator_name(body)
                if creator_name is None:
                    return errors.unprocessable(
                        ["creator_name is required (string, max "
                         "128 chars)"])
                scan_id = body.get("scan_id")
                if not isinstance(scan_id, str) or not scan_id:
                    return errors.unprocessable(
                        ["scan_id is required"])
                selected = body.get("external_ids")
                if selected is not None:
                    if not isinstance(selected, list) or any(
                            not isinstance(v, str)
                            for v in selected):
                        return errors.unprocessable(
                            ["external_ids must be a list of "
                             "strings"])
                batch, summary, problems = \
                    social_module.register_scan(
                        app.store, app.keys, conn, scan_id, email,
                        creator_name, req.client_ip, selected,
                        utcnow_iso())
                if problems == ["unknown_scan"]:
                    return errors.unknown()
                if problems:
                    return errors.unprocessable(problems)
                return 201, {"batch": batch, "summary": summary}
            return app._idempotent(
                req, "POST /v1/social/connections/%s/register" % id,
                _impl)

        @app.route("POST",
                   r"^/v1/social/connections/(?P<id>[^/]{1,128})"
                   r"/disconnect$")
        def social_connection_disconnect(req, id):
            def _impl():
                error, conn, _email = _social_connection_gate(
                    req, id)
                if error is not None:
                    return error
                return 200, social_module.disconnect(
                    app.store, conn, app.link_http, utcnow_iso())
            return app._idempotent(
                req, "POST /v1/social/connections/%s/disconnect" % id,
                _impl)

        @app.route("POST",
                   r"^/v1/social/connections/(?P<id>[^/]{1,128})"
                   r"/overview$")
        def social_connection_overview(req, id):
            """The read side of the lane for one connection: its
            public view, last scan, and registration outcomes,
            behind the same ownership gate as scan and register.
            Read-only: it never reads a platform and never mints."""
            def _impl():
                error, conn, _email = _social_connection_gate(
                    req, id)
                if error is not None:
                    return error
                return 200, social_module.build_connection_overview(
                    app.store, conn)
            return app._idempotent(
                req, "POST /v1/social/connections/%s/overview" % id,
                _impl)

        def _social_manual_gate(req, target):
            """(error, email, creator_name) for the two lanes with
            no connection (X permalinks, Spotify references). The
            caller's email is the registrations' owner key, the
            same trust level as the public registration form,
            counted under the lane caps."""
            gate = _social_flag_gate()
            if gate is not None:
                return gate, None, None
            body = req.body if isinstance(req.body, dict) else {}
            problems = _social_email_problems(body)
            if problems:
                return errors.unprocessable(problems), None, None
            creator_name = _social_creator_name(body)
            if creator_name is None:
                return errors.unprocessable(
                    ["creator_name is required (string, max 128 "
                     "chars)"]), None, None
            email = body["email"].strip().lower()
            now = utcnow_iso()
            capped = social_module.social_cap_exceeded(
                app.store, email, req.client_ip, now)
            if capped:
                return errors.cap(capped), None, None
            app.store.record_social_attempt(
                target, email, req.client_ip, True, now)
            return None, email, creator_name

        @app.route("POST", r"^/v1/social/x/register$")
        def social_x_register(req):
            def _impl():
                error, email, creator_name = _social_manual_gate(
                    req, "x")
                if error is not None:
                    return error
                body = req.body if isinstance(req.body, dict) \
                    else {}
                permalinks = body.get("permalinks")
                if not isinstance(permalinks, list) \
                        or not permalinks:
                    return errors.unprocessable(
                        ["permalinks is required (a non-empty "
                         "list)"])
                batch, summary = \
                    social_module.register_x_permalinks(
                        app.store, app.keys, email, creator_name,
                        req.client_ip, permalinks, utcnow_iso())
                return 201, {"batch": batch, "summary": summary}
            return app._idempotent(
                req, "POST /v1/social/x/register", _impl)

        @app.route("POST", r"^/v1/social/spotify/register$")
        def social_spotify_register(req):
            def _impl():
                error, email, creator_name = _social_manual_gate(
                    req, "spotify")
                if error is not None:
                    return error
                body = req.body if isinstance(req.body, dict) \
                    else {}
                references = body.get("references")
                if not isinstance(references, list) \
                        or not references:
                    return errors.unprocessable(
                        ["references is required (a non-empty "
                         "list)"])
                batch, summary, problems = \
                    social_module.register_spotify_references(
                        app.store, app.keys, email, creator_name,
                        req.client_ip, references, app.link_http,
                        utcnow_iso())
                if problems == ["not_configured"]:
                    return _social_not_configured("spotify")
                if problems:
                    return errors.unprocessable(problems)
                return 201, {"batch": batch, "summary": summary}
            return app._idempotent(
                req, "POST /v1/social/spotify/register", _impl)

        # -- Biblo site chat (biblo-chat-SPEC-2026-10-15.md) --------------
        # Public, no API key, and UNSIGNED: chat is never a record, so
        # its responses carry no signature headers. The flow lives in
        # npc_verify.chat (grounded generation over the public corpus,
        # spend governor, per-IP and per-thread caps). Both POSTs ride
        # the Idempotency-Key wrapper like the other public POSTs; the
        # stored body is re-wrapped as unsigned on replay.
        @app.route("POST", r"^/v1/chat$")
        def chat_turn(req):
            status, body = app._idempotent(
                req, "POST /v1/chat",
                lambda: app.chat.post_chat(req.body,
                                           req.client_ip))
            return status, UnsignedBody(body)

        @app.route("POST", r"^/v1/chat/feedback$")
        def chat_feedback(req):
            status, body = app._idempotent(
                req, "POST /v1/chat/feedback",
                lambda: app.chat.post_feedback(req.body))
            return status, UnsignedBody(body)

        # -- PACT record layer (flywheel #73) ----------------------------
        # NPC's extension records for PACT delegated grants: the consent
        # record PACT never defines, the hash-chained audit log fed by
        # section 5.6 receipts, and the revocation + signed status read
        # that give section 5.5's check something to read. NPC is its
        # own first Provider here: these endpoints are the surface that
        # mints, appends, revokes, and reads. Shapes and verification
        # live in npc_verify.pact; the format profile is
        # trust-tab/pact-record-layer-PROFILE-DRAFT.md (internal draft).

        @app.route("POST", r"^/v1/pact/grants$")
        @app.require_role("issuer")
        def pact_create_grant(req):
            """Grant issuance: mint the signed Consent Record.

            The record preserves scopes_requested vs scopes_granted
            exactly as approved at the consent ceremony, so what the
            user withheld stays visible in a portable signed artifact.
            """
            if not isinstance(req.body, dict):
                return errors.bad_request("JSON object body required")
            problems = pact.validate_consent_input(req.body)
            if problems:
                return errors.unprocessable("; ".join(problems))
            rec = pact.mint_consent_record(app.store, app.keys, req.body)
            if rec is None:
                return errors.conflict(
                    "a consent record already exists for this grant_id")
            return 201, rec

        @app.route("POST",
                   r"^/v1/pact/grants/(?P<grant_id>[^/]{1,128})/receipts$")
        @app.require_role("issuer")
        def pact_append_receipt(req, grant_id):
            """Append one Provider receipt to the grant's audit log."""
            if not isinstance(req.body, dict):
                return errors.bad_request("JSON object body required")
            claims = req.body.get("receipt")
            if not isinstance(claims, dict):
                return errors.bad_request(
                    "body must carry the receipt claims object as "
                    "'receipt'")
            if app.store.get_pact_consent(grant_id) is None:
                return errors.unknown()
            claimed = claims.get("grantId")
            if claimed is not None and claimed != grant_id:
                return errors.unprocessable(
                    "receipt grantId does not match the path grant_id")
            entry = pact.append_receipt(app.store, app.keys, grant_id,
                                        claims, ts=req.body.get("ts"))
            if entry is None:
                return errors.conflict(
                    "audit log append conflicted; retry the append")
            return 201, entry

        @app.route("GET", r"^/v1/pact/grants/(?P<grant_id>[^/]{1,128})/audit$")
        @app.require_role("verifier")
        def pact_get_audit(req, grant_id):
            """The grant's audit trail, with live chain verification."""
            if app.store.get_pact_consent(grant_id) is None:
                return errors.unknown()
            entries = app.store.pact_audit_entries(grant_id)
            ok, detail = pact.verify_audit_chain(app.keys, entries)
            return 200, {
                "grant_id": grant_id,
                "entries": entries,
                "chain": {"valid": ok, "detail": detail,
                          "entries": len(entries)},
            }

        @app.route("POST",
                   r"^/v1/pact/grants/(?P<grant_id>[^/]{1,128}):revoke$")
        @app.require_role("issuer")
        def pact_revoke_grant(req, grant_id):
            """Revoke a grant: a new signed record, never an edit."""
            if not isinstance(req.body, dict):
                return errors.bad_request("JSON object body required")
            revoked_by = req.body.get("revoked_by")
            reason = req.body.get("reason")
            if not isinstance(revoked_by, str) or not revoked_by \
                    or len(revoked_by) > 128:
                return errors.bad_request(
                    "revoked_by is required (string, max 128 chars)")
            if not isinstance(reason, str) or not reason \
                    or len(reason) > 1000:
                return errors.bad_request(
                    "reason is required (string, max 1000 chars)")
            if app.store.get_pact_consent(grant_id) is None:
                return errors.unknown()
            rec = pact.revoke_grant(app.store, app.keys, grant_id,
                                    revoked_by, reason)
            if rec is None:
                return errors.conflict("grant is already revoked")
            return 201, rec

        @app.route("GET",
                   r"^/v1/pact/grants/(?P<grant_id>[^/]{1,128})/status$")
        @app.require_role("verifier")
        def pact_get_status(req, grant_id):
            """Signed status read: active / revoked / expired.

            The body IS the signed npc.pact.grant_status record, so a
            receipt-holder can verify it offline against /v1/keys,
            independent of this response's envelope signature.
            """
            rec = pact.grant_status_record(app.store, app.keys, grant_id)
            if rec is None:
                return errors.unknown()
            return 200, rec

        # -- continuous monitoring (build plan 2026-11-11) ---------------
        # The Verified Trace Audit run on a cadence (npc_verify.
        # monitoring): subjects are enrolled, due subjects are
        # re-audited from the evidence lanes that exist (the PACT feed
        # first, the registry attestation lane second), each outcome
        # is compared with the last signed audit under the ratchet
        # rule, and the events are published as signed registry
        # records (npc.registry.monitoring_event) through the normal
        # record path, resolvable at GET /v1/records/{id}. Reads and
        # the pure comparison are verifier+; anything that changes
        # state or publishes a record is issuer, mirroring the PACT
        # and anchor sections. NPC signs every output; monitoring
        # never touches a client's running agent.

        def _monitoring_subject(subject_id):
            for subject in app.store.list_monitoring_subjects():
                if subject["subject_id"] == subject_id:
                    return subject
            return None

        def _monitoring_now(body):
            """The pass clock: an optional pinned ISO time (replays
            and tests, mirroring monitoring_cli --now), else now."""
            pinned = (body or {}).get("now")
            if pinned is None:
                return utcnow_iso(), None
            if not isinstance(pinned, str):
                return None, errors.bad_request(
                    "now must be an ISO-8601 string")
            try:
                monitoring_module._parse_ts(pinned)
            except (ValueError, TypeError):
                return None, errors.bad_request(
                    "now must be an ISO-8601 string")
            return pinned, None

        @app.route("POST", r"^/v1/monitoring/subjects$")
        @app.require_role("issuer")
        def monitoring_enroll_subject(req):
            """Enroll (or update) a subject under monitoring.

            The subject_id is the certified record's id (a PACT grant
            id or an attestation subject id, per the evidence lanes).
            cadence_hours and expires_at carry the schedule; an
            update changes the schedule only, never the baseline.
            """
            if not isinstance(req.body, dict):
                return errors.bad_request("JSON object body required")
            subject_id = req.body.get("subject_id")
            if not isinstance(subject_id, str) or not subject_id \
                    or len(subject_id) > 128:
                return errors.bad_request(
                    "subject_id is required (string, max 128 chars)")
            cadence = req.body.get("cadence_hours")
            if cadence is not None and (
                    isinstance(cadence, bool)
                    or not isinstance(cadence, (int, float))
                    or cadence <= 0):
                return errors.bad_request(
                    "cadence_hours must be a positive number")
            expires_at = req.body.get("expires_at")
            if expires_at is not None:
                if not isinstance(expires_at, str):
                    return errors.bad_request(
                        "expires_at must be an ISO-8601 string")
                try:
                    monitoring_module._parse_ts(expires_at)
                except (ValueError, TypeError):
                    return errors.bad_request(
                        "expires_at must be an ISO-8601 string")
            app.store.upsert_monitoring_subject(
                subject_id, cadence, expires_at, utcnow_iso())
            subject = _monitoring_subject(subject_id)
            body = dict(subject)
            body["due_reason"] = monitoring_module.due_reason(
                subject, utcnow_iso())
            return 201, body

        @app.route("GET", r"^/v1/monitoring/subjects$")
        @app.require_role("verifier")
        def monitoring_list_subjects(req):
            """Every monitored subject, with its due state at now."""
            now = utcnow_iso()
            subjects = []
            for subject in app.store.list_monitoring_subjects():
                entry = dict(subject)
                entry["due_reason"] = monitoring_module.due_reason(
                    subject, now)
                subjects.append(entry)
            return 200, {"subjects": subjects, "time": now}

        @app.route("GET", r"^/v1/monitoring/due$")
        @app.require_role("verifier")
        def monitoring_due(req):
            """Due computation: the subjects due for re-audit now,
            each annotated with its reason (never_audited,
            expiry_due, or cadence_due)."""
            now = utcnow_iso()
            return 200, {
                "due": monitoring_module.due_subjects(
                    app.store.list_monitoring_subjects(), now),
                "time": now,
            }

        @app.route("POST", r"^/v1/monitoring/run$")
        @app.require_role("issuer")
        def monitoring_run(req):
            """One scheduler pass over every monitored subject.

            The HTTP form of monitoring_cli's pass: due subjects are
            re-audited (PACT feed first, registry attestation lane
            second; a subject with no evidence in either lane is
            skipped, never fabricated), baselines advance, and every
            event the pass produces is published as a signed
            monitoring event record. The response carries the pass
            result plus the published records.
            """
            if req.body is not None and not isinstance(req.body, dict):
                return errors.bad_request("JSON object body required")
            now, problem = _monitoring_now(req.body)
            if problem is not None:
                return problem
            pact_runner = make_pact_audit_runner(
                app.store, app.keys, now_fn=lambda: now)
            registry_runner = make_registry_audit_runner(
                app.store, now_fn=lambda: now)

            def runner(subject):
                result = pact_runner(subject)
                if result is not None:
                    return result
                return registry_runner(subject)

            result = monitoring_module.run_once(app.store, now, runner)
            records = [registry.mint_monitoring_event(
                app.store, app.keys, event) for event in result["events"]]
            body = dict(result)
            body["records"] = records
            return 200, body

        @app.route("POST", r"^/v1/monitoring/compare$")
        @app.require_role("verifier")
        def monitoring_compare(req):
            """Ratchet comparison of two audit results: score deltas,
            flagged regressions, and conclusion-strength movement on
            the separate axis. Pure computation; nothing is stored."""
            if not isinstance(req.body, dict):
                return errors.bad_request("JSON object body required")
            baseline = req.body.get("baseline")
            current = req.body.get("current")
            if not isinstance(baseline, dict) \
                    or not isinstance(current, dict):
                return errors.bad_request(
                    "baseline and current audit objects are required")
            return 200, monitoring_module.compare_audits(
                baseline, current)

        @app.route("POST", r"^/v1/monitoring/crosscheck$")
        @app.require_role("issuer")
        def monitoring_crosscheck(req):
            """Attach an external cross-check verdict to a subject.

            The verdict (e.g. Humanos) is recorded as third-party
            evidence in a signed monitoring event, labeled as such,
            never as NPC's own judgment. Where it materially
            disagrees with NPC's comparison (one side flags, the
            other clears), the disagreement is itself recorded as a
            second event for the human review queue; neither score
            overwrites the other.
            """
            if not isinstance(req.body, dict):
                return errors.bad_request("JSON object body required")
            subject_id = req.body.get("subject_id")
            if not isinstance(subject_id, str) or not subject_id \
                    or len(subject_id) > 128:
                return errors.bad_request(
                    "subject_id is required (string, max 128 chars)")
            comparison = req.body.get("npc_comparison")
            if not isinstance(comparison, dict):
                return errors.bad_request(
                    "npc_comparison object is required")
            external = req.body.get("external_verdict")
            if not isinstance(external, dict):
                return errors.bad_request(
                    "external_verdict object is required")
            stance = str(external.get("stance") or "").strip().lower()
            if stance not in ("clear", "concern", "flag"):
                return errors.unprocessable(
                    "external_verdict.stance must be one of "
                    "clear, concern, flag")
            if _monitoring_subject(subject_id) is None:
                return errors.unknown()
            evaluation = monitoring_module.crosscheck_disagreement(
                comparison, external)
            now = utcnow_iso()
            records = [registry.mint_monitoring_event(
                app.store, app.keys,
                monitoring_module.monitoring_event_payload(
                    subject_id, "crosscheck_attached",
                    {"source": "external_crosscheck",
                     "third_party": True,
                     "external_verdict": external,
                     "evaluation": evaluation}, now))]
            if evaluation["disagreement"]:
                records.append(registry.mint_monitoring_event(
                    app.store, app.keys,
                    monitoring_module.monitoring_event_payload(
                        subject_id, "crosscheck_disagreement",
                        {"npc_comparison": comparison,
                         "external_verdict": external,
                         "evaluation": evaluation}, now)))
            return 201, {"evaluation": evaluation, "records": records}

        # -- trust-layer memory (DESIGN v1 section 5) --------------------
        # Authenticated, agent-scoped endpoints under /v1/memory/.
        # Every write is a signed MemoryRecord: the API checks shape,
        # write-boundary secrets, API-key scope, the writer's registered
        # agent scope, the Ed25519 signature, and the stream chain before
        # appending. Every read returns verification status with the record.

        @app.route("POST", r"^/v1/memory/agents$")
        @app.require_role("issuer")
        def memory_register_agent(req):
            if not isinstance(req.body, dict):
                return errors.bad_request("JSON object body required")
            body = req.body
            agent_id = body.get("agent_id")
            company_id = body.get("company_id")
            team_id = body.get("team_id")
            pub_b64 = body.get("public_key_b64")
            if not valid_scope_id(agent_id or ""):
                return errors.bad_request(
                    "agent_id must match [A-Za-z0-9_-] (max 64)")
            for name, val in (("company_id", company_id),
                              ("team_id", team_id)):
                if val is not None and not valid_scope_id(val):
                    return errors.bad_request(
                        f"{name} must match [A-Za-z0-9_-] (max 64) or be null")
            if team_id is not None and company_id is None:
                return errors.bad_request("team_id requires company_id")
            try:
                pub = base64.b64decode(pub_b64 or "", validate=True)
            except Exception:
                return errors.bad_request(
                    "public_key_b64 must be valid base64")
            if len(pub) != 32:
                return errors.bad_request(
                    "public_key_b64 must decode to 32 bytes")
            # The API key's scope must cover the agent's scope, and
            # agent-scoped keys cannot register agents.
            kscope = _key_scope(req.key)
            if kscope.agent_id is not None:
                return errors.forbidden(
                    "agent-scoped keys cannot register agents")
            for dim, val in (("company_id", company_id),
                             ("team_id", team_id)):
                kv = getattr(kscope, dim)
                if kv is not None and kv != val:
                    return errors.forbidden(
                        "API key scope does not cover this agent")
            key_id = key_id_for_public_key(pub)
            existing = app.memory.get_agent(agent_id)
            if existing is not None:
                if existing["public_key_b64"] == pub_b64:
                    return 200, {"agent_id": agent_id,
                                 "status": "already_registered",
                                 "key_id": key_id}
                return errors.conflict(
                    "agent_id is registered with a different key")
            try:
                app.memory.register_agent(agent_id, company_id, team_id,
                                          pub_b64, key_id, utcnow_iso(),
                                          req.key["name"])
            except MemoryStoreError as exc:
                return errors.conflict(str(exc))
            return 201, {"agent_id": agent_id, "company_id": company_id,
                         "team_id": team_id, "key_id": key_id,
                         "status": "registered"}

        @app.route("POST", r"^/v1/memory/records$")
        @app.require_role("verifier")
        def memory_append(req):
            if not isinstance(req.body, dict):
                return errors.bad_request("JSON object body required")
            rec = req.body
            problems = validate_memory_shape(rec)
            if problems:
                return errors.unprocessable("; ".join(problems))
            try:
                scrub_check(rec["content"])
                scrub_check(rec["provenance"])
                scrub_text(rec["content"]["text"])
                for t in rec["content"].get("tags", []):
                    scrub_tag(t)
            except SecretRefusedError as exc:
                return errors.unprocessable(str(exc))
            kind = rec["stream_kind"]
            dims = (rec.get("company_id"), rec.get("team_id"),
                    rec.get("stream_agent_id"))
            kscope = _key_scope(req.key)
            if not key_may_write(kscope, kind, *dims):
                return errors.forbidden(
                    "API key scope does not cover this stream")
            if kind == "fleet" and not fleet_write_allowed(req.key["role"]):
                return errors.forbidden(
                    "fleet stream writes need an issuer key")
            agent = app.memory.get_agent(rec["agent_id"])
            if agent is None:
                return errors.unprocessable("writer agent is not registered")
            if agent["key_id"] != rec["key_id"]:
                return errors.unprocessable(
                    "record key_id does not match the registered agent key")
            ascope = Scope(company_id=agent["company_id"],
                           team_id=agent["team_id"],
                           agent_id=agent["agent_id"])
            if not agent_may_write(ascope, kind, *dims):
                return errors.forbidden(
                    "writer agent scope does not cover this stream")
            try:
                pub = base64.b64decode(agent["public_key_b64"])
                sig = base64.b64decode(rec["signature_b64"])
            except Exception:
                return errors.unprocessable("bad signature encoding")
            if not _ed25519.verify(pub,
                                   canonicalize(memory_signing_core(rec)),
                                   sig):
                return errors.unprocessable("record signature is invalid")
            if memory_record_hash(rec) != rec.get("record_hash"):
                return errors.unprocessable("record_hash does not match "
                                            "the record content")
            if rec["type"] in ("memory.supersede", "memory.retract"):
                target_id = rec["content"]["target_id"]
                sk = rec["stream_key"]
                target = app.memory.get(target_id)
                if target is None or target["stream_key"] != sk:
                    return errors.conflict(
                        "supersede/retract target not found in this stream")
                if app.memory.live_retract(target_id, sk) is not None:
                    return errors.conflict("target is already retracted")
                if rec["type"] == "memory.supersede":
                    if target["type"] == "memory.retract":
                        return errors.conflict(
                            "a retraction cannot be superseded")
                    if app.memory.live_supersede(target_id, sk) is not None:
                        return errors.conflict("target is already superseded")
                elif target["type"] == "memory.retract":
                    return errors.conflict(
                        "a retraction cannot be retracted; assert a new "
                        "memory instead")
            try:
                app.memory.append(rec)
            except MemoryStoreError as exc:
                return errors.conflict(str(exc))
            app.memverify._chain_cache.pop(rec["stream_key"], None)
            return 201, {"id": rec["id"], "seq": rec["seq"],
                         "stream_key": rec["stream_key"],
                         "standing": "live"}

        @app.route("GET", r"^/v1/memory/records/(?P<id>mem_[^/]{1,128})$")
        @app.require_role("verifier")
        def memory_get(req, id):
            row = app.memory.get(id)
            if row is None:
                return errors.not_found()
            rec = MemoryStore._inflate(row)
            kscope = _key_scope(req.key)
            if not key_may_read(kscope, rec["stream_kind"],
                                rec["company_id"], rec["team_id"],
                                rec["stream_agent_id"]):
                # Same shape as unknown: never confirm what exists elsewhere.
                return errors.not_found()
            status = app.memverify.status_for(rec)
            return 200, {"record": memory_public_dict(rec),
                         "verification": status}

        @app.route("POST", r"^/v1/memory/recall$")
        @app.require_role("verifier")
        def memory_recall(req):
            if not isinstance(req.body, dict):
                return errors.bad_request("JSON object body required")
            body = req.body
            kscope = _key_scope(req.key)
            stream_keys = []
            if body.get("stream_key"):
                parsed = _parse_stream_key(body["stream_key"])
                if parsed is None:
                    return errors.bad_request("stream_key is malformed")
                kind, cid, tid, said = parsed
                if not key_may_read(kscope, kind, cid, tid, said):
                    return errors.forbidden(
                        "API key scope does not cover this stream")
                stream_keys = [body["stream_key"]]
            elif body.get("stream_kind"):
                kind = body["stream_kind"]
                if kind not in STREAM_KINDS:
                    return errors.bad_request(
                        f"stream_kind must be one of {STREAM_KINDS}")
                cid, tid, said = (body.get("company_id"),
                                  body.get("team_id"),
                                  body.get("agent_id"))
                try:
                    sk = memory_stream_key(kind, cid, tid, said)
                except ValueError as exc:
                    return errors.bad_request(str(exc))
                if not key_may_read(kscope, kind, cid, tid, said):
                    return errors.forbidden(
                        "API key scope does not cover this stream")
                stream_keys = [sk]
            else:
                for s in app.memory.distinct_streams():
                    if key_may_read(kscope, s["stream_kind"],
                                    s["company_id"], s["team_id"],
                                    s["stream_agent_id"]):
                        stream_keys.append(s["stream_key"])
            tags = body.get("tags") or []
            if not isinstance(tags, list) or any(
                    not isinstance(t, str) for t in tags):
                return errors.bad_request("tags must be a list of strings")
            q = body.get("q")
            if q is not None and not isinstance(q, str):
                return errors.bad_request("q must be a string")
            limit = body.get("limit", 50)
            if not isinstance(limit, int) or isinstance(limit, bool):
                return errors.bad_request("limit must be an integer")
            rows = app.memory.query(
                stream_keys=stream_keys or ["__none__"], tags=tags,
                keyword=q, since=body.get("since"), until=body.get("until"),
                limit=limit)
            items = app.memverify.status_many(rows)
            if body.get("live_only"):
                items = [(r, s) for r, s in items
                         if s["standing"] == "live"]
            return 200, {
                "records": [{"record": memory_public_dict(r),
                             "verification": s} for r, s in items],
                "count": len(items),
            }

        # -- unified accounts (Gate G1, npc_verify.accounts) -----------
        # One account per person, rooted at an email address:
        # passkeys first, one-time email links as the anchor and
        # fallback, recovery codes from the first enrollment,
        # revocable device sessions on every surface, and the
        # desktop app's browser handoff. These routes authenticate
        # with the account session token, never with an API key:
        # the two credential families stay separate by design, and
        # a session token presented to a key route (or the reverse)
        # simply does not authenticate.

        def _bearer(req):
            header = req.headers.get("authorization") or ""
            if header.lower().startswith("bearer "):
                return header[7:].strip()
            return ""

        def _account_ctx(req):
            token = _bearer(req)
            if not token:
                return None
            return app.accounts.authenticate(token)

        def _auth_limited(req, bucket, per_minute):
            key = "auth-%s:%s" % (bucket, req.client_ip or "unknown")
            app.limiter.set_limit(key, per_minute)
            return app.limiter.allowed(key)

        def _account_call(fn):
            try:
                return 200, fn()
            except accounts_module.AccountError as exc:
                return exc.status, exc.body

        @app.route("GET", r"^/auth/sign-in$")
        def auth_sign_in_page(req):
            return 200, HtmlBody(signin_page_module.render_signin_page())

        @app.route("POST", r"^/v1/auth/email/request$")
        def auth_email_request(req):
            if not _auth_limited(req, "email", 20):
                return errors.rate_limited(60)
            body = req.body or {}
            return _account_call(lambda: app.accounts.request_email_link(
                body.get("email"), handoff_id=body.get("handoff_id")))

        @app.route("POST", r"^/v1/auth/email/redeem$")
        def auth_email_redeem(req):
            if not _auth_limited(req, "email-redeem", 30):
                return errors.rate_limited(60)
            body = req.body or {}
            return _account_call(lambda: app.accounts.redeem_email_link(
                body.get("token"), surface=body.get("surface") or "web",
                device_label=body.get("device_label") or ""))

        @app.route("POST", r"^/v1/auth/passkeys/register/begin$")
        def auth_passkey_register_begin(req):
            ctx = _account_ctx(req)
            if ctx is None:
                return errors.unauthorized()
            account, _session = ctx
            return _account_call(
                lambda: app.accounts.begin_passkey_registration(account))

        @app.route("POST", r"^/v1/auth/passkeys/register/finish$")
        def auth_passkey_register_finish(req):
            ctx = _account_ctx(req)
            if ctx is None:
                return errors.unauthorized()
            account, _session = ctx
            body = dict(req.body or {})
            challenge_id = body.pop("challenge_id", "")
            return _account_call(
                lambda: app.accounts.finish_passkey_registration(
                    account, challenge_id, body))

        @app.route("POST", r"^/v1/auth/passkeys/authenticate/begin$")
        def auth_passkey_auth_begin(req):
            if not _auth_limited(req, "passkey-begin", 60):
                return errors.rate_limited(60)
            body = req.body or {}
            return _account_call(
                lambda: app.accounts.begin_passkey_authentication(
                    email=body.get("email") or None))

        @app.route("POST", r"^/v1/auth/passkeys/authenticate/finish$")
        def auth_passkey_auth_finish(req):
            if not _auth_limited(req, "passkey-finish", 60):
                return errors.rate_limited(60)
            body = dict(req.body or {})
            challenge_id = body.pop("challenge_id", "")
            surface = body.pop("surface", None) or "web"
            device_label = body.pop("device_label", None) or ""
            handoff_id = body.pop("handoff_id", None)
            return _account_call(
                lambda: app.accounts.finish_passkey_authentication(
                    challenge_id, body, surface=surface,
                    device_label=device_label, handoff_id=handoff_id))

        @app.route("POST", r"^/v1/auth/recovery/redeem$")
        def auth_recovery_redeem(req):
            if not _auth_limited(req, "recovery", 10):
                return errors.rate_limited(60)
            body = req.body or {}
            return _account_call(
                lambda: app.accounts.redeem_recovery_code(
                    body.get("email"), body.get("code"),
                    surface=body.get("surface") or "web",
                    device_label=body.get("device_label") or "",
                    handoff_id=body.get("handoff_id")))

        @app.route("GET", r"^/v1/auth/me$")
        def auth_me(req):
            ctx = _account_ctx(req)
            if ctx is None:
                return errors.unauthorized()
            account, session = ctx
            return 200, {
                "account": app.accounts._account_body(account),
                "session": app.accounts._session_body(
                    session, current=True),
            }

        @app.route("GET", r"^/v1/auth/sessions$")
        def auth_sessions(req):
            ctx = _account_ctx(req)
            if ctx is None:
                return errors.unauthorized()
            account, session = ctx
            return 200, app.accounts.list_sessions(
                account, current_session_id=session["session_id"])

        @app.route("POST", r"^/v1/auth/sessions/revoke$")
        def auth_sessions_revoke(req):
            ctx = _account_ctx(req)
            if ctx is None:
                return errors.unauthorized()
            account, session = ctx
            body = req.body or {}
            return _account_call(
                lambda: app.accounts.revoke_session(
                    account, body.get("session_id") or "",
                    current_session_id=session["session_id"]))

        @app.route("POST", r"^/v1/auth/sign-out$")
        def auth_sign_out(req):
            ctx = _account_ctx(req)
            if ctx is None:
                return errors.unauthorized()
            account, session = ctx
            return _account_call(
                lambda: app.accounts.revoke_session(
                    account, session["session_id"],
                    current_session_id=session["session_id"]))

        @app.route("POST", r"^/v1/auth/handoff$")
        def auth_handoff_create(req):
            if not _auth_limited(req, "handoff", 30):
                return errors.rate_limited(60)
            body = req.body or {}
            return _account_call(lambda: app.accounts.create_handoff(
                device_label=body.get("device_label") or ""))

        @app.route("POST", r"^/v1/auth/handoff/poll$")
        def auth_handoff_poll(req):
            body = req.body or {}
            return _account_call(lambda: app.accounts.poll_handoff(
                body.get("handoff_id"), body.get("secret")))

        @app.route("POST", r"^/v1/auth/handoff/exchange$")
        def auth_handoff_exchange(req):
            body = req.body or {}
            return _account_call(lambda: app.accounts.exchange_handoff(
                body.get("handoff_id"), body.get("secret")))

        @app.route("POST", r"^/v1/auth/handoff/complete$")
        def auth_handoff_complete(req):
            """Complete a pending desktop handoff from an existing
            web session (the sign-in page's already-signed-in
            branch): the browser that already holds a session asks,
            with that session, for the pending handoff named in the
            page's query string to be readied for the desktop app,
            exactly as a fresh sign-in would ready it."""
            ctx = _account_ctx(req)
            if ctx is None:
                return errors.unauthorized()
            account, _session = ctx
            body = req.body or {}
            return _account_call(
                lambda: app.accounts.complete_handoff_for_session(
                    account, body.get("handoff_id")))

        # -- organizations (org server layer, stage 1) ----------------
        # Companies as instances of their people's accounts. Every
        # route resolves the account session first; the org
        # service then resolves the requester's membership grant
        # and filters the answer by its permission level. A
        # non-member's read answers 404 (see orgs._require_member),
        # so these routes never confirm an org exists to someone
        # who does not belong to it.

        def _org_call(fn):
            try:
                return 200, fn()
            except orgs_module.OrgError as exc:
                return exc.status, exc.body

        @app.route("POST", r"^/v1/orgs$")
        def org_create(req):
            ctx = _account_ctx(req)
            if ctx is None:
                return errors.unauthorized()
            account, _session = ctx
            body = req.body or {}
            return _org_call(lambda: app.orgs.create_org(
                account, body.get("name"),
                body.get("tier") or "business"))

        @app.route("GET", r"^/v1/orgs$")
        def org_list(req):
            ctx = _account_ctx(req)
            if ctx is None:
                return errors.unauthorized()
            account, _session = ctx
            return _org_call(lambda: app.orgs.list_orgs(account))

        @app.route("POST",
                   r"^/v1/orgs/(?P<org_id>[^/]{1,128})/members$")
        def org_add_member(req, org_id):
            ctx = _account_ctx(req)
            if ctx is None:
                return errors.unauthorized()
            account, _session = ctx
            body = req.body or {}
            return _org_call(lambda: app.orgs.add_member(
                account, org_id, body.get("email"), body.get("level")))

        @app.route("POST",
                   r"^/v1/orgs/(?P<org_id>[^/]{1,128})/brain$")
        def org_file_brain(req, org_id):
            ctx = _account_ctx(req)
            if ctx is None:
                return errors.unauthorized()
            account, _session = ctx
            body = req.body or {}
            return _org_call(lambda: app.orgs.file_brain(
                account, org_id, body.get("text"),
                body.get("min_level")))

        @app.route("GET",
                   r"^/v1/orgs/(?P<org_id>[^/]{1,128})/state$")
        def org_state(req, org_id):
            ctx = _account_ctx(req)
            if ctx is None:
                return errors.unauthorized()
            account, _session = ctx
            return _org_call(lambda: app.orgs.state_for(account, org_id))

        # -- organizations, stage 2: lifecycle, reviews, draws -----
        # Same session and no-leak rules as stage 1. Mutations
        # accept an optional base_revision; a stale one answers
        # 409 revision_conflict and changes nothing.

        @app.route("POST",
                   r"^/v1/orgs/(?P<org_id>[^/]{1,128})/members/"
                   r"(?P<account_id>[^/]{1,128})/level$")
        def org_set_level(req, org_id, account_id):
            ctx = _account_ctx(req)
            if ctx is None:
                return errors.unauthorized()
            account, _session = ctx
            body = req.body or {}
            return _org_call(lambda: app.orgs.set_level(
                account, org_id, account_id, body.get("level"),
                base_revision=body.get("base_revision")))

        @app.route("POST",
                   r"^/v1/orgs/(?P<org_id>[^/]{1,128})/members/"
                   r"(?P<account_id>[^/]{1,128})/revoke$")
        def org_revoke_member(req, org_id, account_id):
            ctx = _account_ctx(req)
            if ctx is None:
                return errors.unauthorized()
            account, _session = ctx
            body = req.body or {}
            return _org_call(lambda: app.orgs.revoke_member(
                account, org_id, account_id,
                base_revision=body.get("base_revision")))

        @app.route("POST",
                   r"^/v1/orgs/(?P<org_id>[^/]{1,128})/members/"
                   r"(?P<account_id>[^/]{1,128})/restore$")
        def org_restore_member(req, org_id, account_id):
            ctx = _account_ctx(req)
            if ctx is None:
                return errors.unauthorized()
            account, _session = ctx
            body = req.body or {}
            return _org_call(lambda: app.orgs.restore_member(
                account, org_id, account_id,
                base_revision=body.get("base_revision")))

        @app.route("POST",
                   r"^/v1/orgs/(?P<org_id>[^/]{1,128})/transfer$")
        def org_transfer(req, org_id):
            ctx = _account_ctx(req)
            if ctx is None:
                return errors.unauthorized()
            account, _session = ctx
            body = req.body or {}
            return _org_call(lambda: app.orgs.transfer_ownership(
                account, org_id, body.get("account_id"),
                base_revision=body.get("base_revision")))

        @app.route("POST",
                   r"^/v1/orgs/(?P<org_id>[^/]{1,128})/reviews$")
        def org_issue_review(req, org_id):
            ctx = _account_ctx(req)
            if ctx is None:
                return errors.unauthorized()
            account, _session = ctx
            body = req.body or {}
            return _org_call(lambda: app.orgs.issue_review(
                account, org_id, body.get("subject_account_id"),
                body.get("engagement"), body.get("text"),
                base_revision=body.get("base_revision")))

        @app.route("POST",
                   r"^/v1/orgs/(?P<org_id>[^/]{1,128})/reviews/"
                   r"(?P<review_id>[^/]{1,128})/reply$")
        def org_reply_review(req, org_id, review_id):
            ctx = _account_ctx(req)
            if ctx is None:
                return errors.unauthorized()
            account, _session = ctx
            body = req.body or {}
            return _org_call(lambda: app.orgs.reply_review(
                account, org_id, review_id, body.get("text"),
                base_revision=body.get("base_revision")))

        @app.route("POST",
                   r"^/v1/orgs/(?P<org_id>[^/]{1,128})/reviews/"
                   r"(?P<review_id>[^/]{1,128})/disclosure$")
        def org_review_disclosure(req, org_id, review_id):
            ctx = _account_ctx(req)
            if ctx is None:
                return errors.unauthorized()
            account, _session = ctx
            body = req.body or {}
            return _org_call(lambda: app.orgs.set_review_disclosure(
                account, org_id, review_id, body.get("disclosure"),
                base_revision=body.get("base_revision")))

        @app.route("GET", r"^/v1/accounts/me/work-history$")
        def account_work_history(req):
            ctx = _account_ctx(req)
            if ctx is None:
                return errors.unauthorized()
            account, _session = ctx
            return _org_call(lambda: app.orgs.work_history(account))

        @app.route("POST",
                   r"^/v1/orgs/(?P<org_id>[^/]{1,128})/draws$")
        def org_record_draw(req, org_id):
            ctx = _account_ctx(req)
            if ctx is None:
                return errors.unauthorized()
            account, _session = ctx
            body = req.body or {}
            return _org_call(lambda: app.orgs.record_draw(
                account, org_id, body.get("tokens"),
                body.get("label"),
                base_revision=body.get("base_revision")))

        # -- account check history + session checks (Biblo tab) --------
        # A signed-in account runs AI checks under its session alone:
        # no client ever holds a verifier key, and the server runs
        # the same check cores the verifier routes run. The check
        # pays from the account's own balance on the credit ledger
        # (Bayo's ruling, 2026-11-22: account balance, no codes in
        # the desktop app): the ledger row keyed by the account id
        # (credits.account_ledger_hash), created empty on first use.
        # A body that still presents a check code is honored (older
        # clients), and that code pays exactly as before. The
        # balance is peeked before the detector runs, so a balance
        # with no AI checks is answered 402 without spending a
        # detection call; a failed or unreachable check never
        # consumes and is never recorded; a repeat check of the same
        # media is the ledger's duplicate and is never charged
        # twice. Every completed check lands in the account's
        # history with the exact result body it was answered with,
        # so any surface signed into the account can pull the same
        # past checks up. History holds session checks only: checks
        # run under verifier API keys were recorded against codes in
        # the credit ledger, not against accounts, and carry no
        # stored result body.

        def _run_account_check(req, core_body, core, media_of,
                               staged=None):
            ctx = _account_ctx(req)
            if ctx is None:
                return errors.unauthorized()
            account, _session = ctx
            if isinstance(req.body, dict) and req.body.get("code"):
                code_hash, err = _code_from_body(req)
                if err:
                    return err
            else:
                code_hash = credits_module.account_ledger_hash(
                    account["account_id"])
                app.store.ensure_account_ledger(
                    account["account_id"], account.get("email"),
                    utcnow_iso())
            row = app.store.get_credit_code(code_hash, utcnow_iso())
            if row is None:
                return 404, {"error": "code_not_found"}
            if row["status"] == "revoked":
                return 403, {"error": "code_revoked"}
            if row.get("ai_balance", 0) < 1:
                body = _credit_body(row)
                body["error"] = "no_ai_credits"
                return 402, body
            # Staged uploads (v6.11): the balance peek above runs
            # first on purpose, so a balance that cannot fund the
            # check leaves the upload staged and usable. From the
            # claim on, the attempt owns the upload: it is consumed
            # exactly once, and the staged object is deleted when
            # the attempt completes, on success and on failure
            # alike (the finally below). Every return before the
            # claim leaves the upload untouched.
            claimed = False
            staged_bytes = None
            if staged is not None:
                if not app.store.claim_account_upload(
                        account["account_id"], staged["upload_id"]):
                    return errors.conflict(
                        "that upload was already used")
                claimed = True
            try:
                if staged is not None:
                    try:
                        staged_bytes = app.staging.get_bytes(
                            staged["object_key"])
                    except uploads_module.StagingError:
                        return errors.unprocessable(
                            "the staged upload could not be read")
                    cap = uploads_module.MEDIA_CAPS[
                        staged["media_type"]]
                    if len(staged_bytes) > cap:
                        return errors.bad_request(
                            "the uploaded file is larger than the"
                            " size allowed for this check")
                    if len(staged_bytes) != staged["size_bytes"]:
                        return errors.bad_request(
                            "the uploaded file does not match the"
                            " size declared for it")
                status, result, info = core(
                    core_body, staged_bytes=staged_bytes)
                if info is None:
                    return status, result
                return _finish_account_check(
                    account, code_hash, result, info, media_of)
            finally:
                if claimed:
                    app.staging.delete(staged["object_key"])

        def _finish_account_check(account, code_hash, result, info,
                                  media_of):
            """Charge (exactly once), record, and answer a completed
            account check. Split from _run_account_check so the
            staged-upload claim/delete wrapper above stays thin."""
            media_ref, media_sha256, identity = media_of(result, info)
            outcome = app.store.consume_credit(
                code_hash, identity, None,
                "chg_" + uuid.uuid4().hex, utcnow_iso(), kind="ai",
                hourly_limit=credits_module.CONSUME_HOURLY_LIMIT)
            oc = outcome["outcome"]
            if oc == "not_found":
                return 404, {"error": "code_not_found"}
            if oc == "revoked":
                return 403, {"error": "code_revoked"}
            if oc in ("no_ai_credits", "no_credits"):
                body = _credit_body(outcome["code"])
                body["error"] = "no_ai_credits"
                return 402, body
            if oc == "rate_limited":
                body = _credit_body(outcome["code"])
                body["error"] = "rate_limited"
                return 429, body
            charged = oc == "charged"
            duplicate = oc == "duplicate"
            check_id = "chk_" + uuid.uuid4().hex
            app.store.record_account_check(
                check_id, account["account_id"], code_hash,
                result["check"], media_ref, media_sha256, result,
                charged, duplicate, utcnow_iso())
            balances = _credit_body(outcome["code"])
            body = dict(result)
            body["check_id"] = check_id
            body["charged"] = charged
            body["duplicate"] = duplicate
            body["balance"] = balances["balance"]
            body["ai_balance"] = balances["ai_balance"]
            return 200, body

        def _image_media(result, info):
            if info["image_bytes"] is not None:
                digest = hashlib.sha256(
                    info["image_bytes"]).hexdigest()
                return "sha256:" + digest, digest, "acct:" + digest
            url = info["image_url"]
            return url, result["image_sha256"], "acct:" + hashlib.sha256(
                url.encode("utf-8")).hexdigest()

        def _video_media(result, info):
            url = info["video_url"]
            if url is None:
                # Staged upload: the media identity is the bytes
                # themselves (the same choice the image bytes path
                # makes), so the same file staged and checked again
                # is the ledger duplicate.
                digest = result["video_sha256"]
                return "sha256:" + digest, digest, "acct:" + digest
            return url, result["video_sha256"], "acct:" + hashlib.sha256(
                url.encode("utf-8")).hexdigest()

        def _audio_media(result, info):
            url = info["audio_url"]
            if url is None:
                digest = result["audio_sha256"]
                return "sha256:" + digest, digest, "acct:" + digest
            return url, result["audio_sha256"], "acct:" + hashlib.sha256(
                url.encode("utf-8")).hexdigest()

        # -- staged media uploads (v6.11) ------------------------------
        # One staging path for every oversized file: a signed-in
        # account asks for an upload slot, PUTs the file to the
        # private staging bucket through the presigned address, and
        # runs the check with the upload id. The upload record lives
        # in the API store under the account; resolution below is
        # namespaced by that account, so another account's upload id
        # reads as absent. The staged object is claimed exactly once
        # and deleted when the check attempt completes (see
        # _run_account_check); the bucket lifecycle rule (1 day) is
        # the backstop for files that are staged and never checked.

        def _resolve_upload(account, body, media_type):
            """(upload row, None) or (None, error tuple) for the
            body's upload_id under this account and media kind."""
            if app.staging is None:
                return None, errors.unavailable(
                    "uploads_unavailable",
                    "uploads are not configured on this API")
            upload_id = body.get("upload_id")
            if not isinstance(upload_id, str) or not upload_id:
                return None, errors.bad_request(
                    "upload_id is required")
            row = app.store.get_account_upload(
                account["account_id"], upload_id)
            if row is None:
                return None, errors.bad_request(
                    "that upload is not available")
            if row["media_type"] != media_type:
                return None, errors.bad_request(
                    "that upload holds a different kind of media")
            if row["state"] == "consumed":
                return None, errors.conflict(
                    "that upload was already used")
            from datetime import datetime, timedelta, timezone
            try:
                created = datetime.fromisoformat(row["created_at"])
                expired = datetime.now(timezone.utc) - created > \
                    timedelta(hours=uploads_module.UPLOAD_TTL_HOURS)
            except (TypeError, ValueError):
                expired = True
            if expired:
                return None, errors.bad_request(
                    "that upload has expired; upload the file again")
            return row, None

        @app.route("POST", r"^/v1/account/uploads$")
        def account_upload_create(req):
            """Ask for one staged-upload slot under the session.

            Body: {media_type, size_bytes, filename}. The answer is
            the upload id and a presigned PUT address bound to the
            declared size and the content type the filename's
            extension allows, good for 15 minutes. Nothing is
            charged here: charging happens at the check, exactly
            once, under the account balance rules."""
            ctx = _account_ctx(req)
            if ctx is None:
                return errors.unauthorized()
            account, _session = ctx
            if app.staging is None:
                return errors.unavailable(
                    "uploads_unavailable",
                    "uploads are not configured on this API")
            body = req.body
            if not isinstance(body, dict):
                return errors.bad_request("JSON object body required")
            extra = set(body) - {"media_type", "size_bytes", "filename"}
            if extra:
                return errors.bad_request(
                    "unexpected fields: " + ", ".join(sorted(extra)))
            media_type = body.get("media_type")
            if media_type not in uploads_module.MEDIA_CAPS:
                return errors.bad_request(
                    "media_type must be one of video, audio, image")
            cap = uploads_module.MEDIA_CAPS[media_type]
            size = body.get("size_bytes")
            if isinstance(size, bool) or not isinstance(size, int) \
                    or size < 1:
                return errors.bad_request(
                    "size_bytes must be a positive whole number")
            if size > cap:
                return errors.bad_request(
                    "that %s is too large to upload for a check; "
                    "the limit is %d bytes" % (media_type, cap))
            content_type = uploads_module.content_type_for(
                media_type, body.get("filename"))
            if content_type is None:
                return errors.bad_request(
                    "that file type cannot be uploaded for a %s check"
                    % media_type)
            upload_id = "upl_" + uuid.uuid4().hex
            key = uploads_module.object_key(account["account_id"],
                                            upload_id)
            try:
                url = app.staging.presign_put(key, content_type, size)
            except uploads_module.StagingError:
                return errors.unavailable(
                    "uploads_unavailable",
                    "the upload could not be prepared just now")
            app.store.create_account_upload(
                upload_id, account["account_id"], media_type, size,
                content_type, key, utcnow_iso())
            return 200, {
                "upload_id": upload_id,
                "upload_url": url,
                "expires_in_seconds":
                    uploads_module.PRESIGN_EXPIRES_SECONDS,
                "max_bytes": cap,
                "media_type": media_type,
            }

        @app.route("POST", r"^/v1/account/checks/image$")
        def account_check_image(req):
            """AI-generation image check under the account session.

            Body: {image_url} or {image_base64}, or {upload_id}
            for an image staged through POST /v1/account/uploads
            (the path for images above the inline size limit),
            charged to the account's own balance; a {code} may
            still ride along for older clients and then pays
            instead. Validation is the verifier image route's.
            Answers the verifier route's body plus check_id,
            charged, duplicate, balance and ai_balance."""
            if isinstance(req.body, dict) \
                    and req.body.get("upload_id") is not None:
                if req.body.get("image_url") is not None \
                        or req.body.get("image_base64") is not None:
                    return errors.bad_request(
                        "provide upload_id or an image source, "
                        "not both")
                ctx = _account_ctx(req)
                if ctx is None:
                    return errors.unauthorized()
                account, _session = ctx
                row, err = _resolve_upload(account, req.body, "image")
                if err is not None:
                    return err
                return _run_account_check(
                    req, {}, _image_check_core, _image_media,
                    staged=row)
            return _run_account_check(
                req, req.body, _image_check_core, _image_media)

        @app.route("POST", r"^/v1/account/checks/video$")
        def account_check_video(req):
            """AI-generation video check under the account session.

            Body: {video_url, interval_seconds?}, or {upload_id,
            interval_seconds?} for a video staged through POST
            /v1/account/uploads, charged to the account's own
            balance (a {code} may still ride along for older
            clients), with the verifier video route's validation
            and answer shape."""
            core_body = None
            if isinstance(req.body, dict):
                core_body = {k: req.body[k] for k in
                             ("video_url", "interval_seconds")
                             if k in req.body}
                if req.body.get("upload_id") is not None:
                    if req.body.get("video_url") is not None:
                        return errors.bad_request(
                            "provide upload_id or video_url, not both")
                    ctx = _account_ctx(req)
                    if ctx is None:
                        return errors.unauthorized()
                    account, _session = ctx
                    row, err = _resolve_upload(
                        account, req.body, "video")
                    if err is not None:
                        return err
                    staged_body = {k: req.body[k] for k in
                                   ("interval_seconds",)
                                   if k in req.body}
                    return _run_account_check(
                        req, staged_body, _video_check_core,
                        _video_media, staged=row)
            return _run_account_check(
                req, core_body, _video_check_core, _video_media)

        @app.route("POST", r"^/v1/account/checks/audio$")
        def account_check_audio(req):
            """AI-generation audio check under the account session.

            Body: {audio_url}, or {upload_id} for an audio file
            staged through POST /v1/account/uploads, charged to the
            account's own balance, with the verifier audio route's
            validation and answer shape. The audio detector's
            configured state is whatever the API carries: while it
            is not configured the answer is the honest signed 503
            and nothing is charged, exactly as on the verifier
            route."""
            core_body = None
            if isinstance(req.body, dict):
                core_body = {k: req.body[k] for k in ("audio_url",)
                             if k in req.body}
                if req.body.get("upload_id") is not None:
                    if req.body.get("audio_url") is not None:
                        return errors.bad_request(
                            "provide upload_id or audio_url, not both")
                    ctx = _account_ctx(req)
                    if ctx is None:
                        return errors.unauthorized()
                    account, _session = ctx
                    row, err = _resolve_upload(
                        account, req.body, "audio")
                    if err is not None:
                        return err
                    return _run_account_check(
                        req, {}, _audio_check_core, _audio_media,
                        staged=row)
            return _run_account_check(
                req, core_body, _audio_check_core, _audio_media)

        @app.route("GET", r"^/v1/account/checks$")
        def account_checks_list(req):
            """The session account's recorded checks, newest first.

            Only checks run through the session check routes are
            recorded (see the section note above); the list is the
            account's own rows and no one else's."""
            ctx = _account_ctx(req)
            if ctx is None:
                return errors.unauthorized()
            account, _session = ctx
            rows = app.store.list_account_checks(
                account["account_id"])
            return 200, {"checks": [{
                "check_id": r["check_id"],
                "check": r["check"],
                "media_ref": r["media_ref"],
                "media_sha256": r["media_sha256"],
                "result": json.loads(r["result_json"]),
                "charged": bool(r["charged"]),
                "duplicate": bool(r["duplicate"]),
                "created_at": r["created_at"],
            } for r in rows]}

        @app.route("GET", r"^/v1/account/balance$")
        def account_balance(req):
            """The session account's own check balance.

            The balance is the account's ledger row read the same
            way a code's balance is read (the shared _credit_body
            shape): checks left, AI checks left, live Pass grants,
            and the subscription state. The row is created empty on
            first read, so a new account simply reads zero."""
            ctx = _account_ctx(req)
            if ctx is None:
                return errors.unauthorized()
            account, _session = ctx
            row = app.store.ensure_account_ledger(
                account["account_id"], account.get("email"),
                utcnow_iso())
            return 200, _credit_body(row)

        @app.route("GET", r"^/v1/account/fleet$")
        def account_fleet(req):
            """The session account's fleet: its own agent
            registrations, newest first.

            The fleet is the account's own agent registrations
            keyed by the account email: registration is public and
            email-keyed, and the account is rooted at the same
            email, so the list is exactly the registrations whose
            owner email is the session account's email, and no one
            else's. Each entry carries the full signed registration
            record and, when the record declared an agent_id that
            has an attestation row, that row's summary; registration
            is never dressed as verification, so no verified count
            is served. The counts are computed from the same list
            the response carries."""
            ctx = _account_ctx(req)
            if ctx is None:
                return errors.unauthorized()
            account, _session = ctx
            records = app.store.registrations_by_email(
                account["email"], kind="agent")
            agents = []
            with_declared_identity = 0
            with_attestations = 0
            for record in records:
                attestation = None
                agent_id = record.get("agent_id")
                if agent_id:
                    with_declared_identity += 1
                    row = app.store.get_agent(agent_id)
                    if row is not None:
                        with_attestations += 1
                        attestation = {
                            "agent_id": row["agent_id"],
                            "verdict": row["verdict"],
                            "valid_from": row["valid_from"],
                            "valid_until": row["valid_until"],
                            "revoked": bool(row.get("revoked")),
                        }
                agents.append({"record": record,
                               "attestation": attestation})
            return 200, {
                "counts": {
                    "total": len(agents),
                    "with_declared_identity": with_declared_identity,
                    "with_attestations": with_attestations,
                },
                "agents": agents,
            }

        # -- server-side agent runs (npc_verify.runs) ------------------
        # Run a registered agent the signed-in account owns. The
        # pack executes from the stored registration record only
        # (a run body can never supply steps), the run is metered
        # through the credit ledger exactly once on completion,
        # and its terminal state mints a signed run record. An
        # unknown record id and a record owned by another account
        # answer identically (404 unknown), the ownership pattern
        # the fleet list above implies: the account's agents are
        # exactly its own registrations, and no one else's
        # existence is leaked.
        @app.route("POST",
                   r"^/v1/agents/(?P<record_id>[^/]{1,128})/runs$")
        def agent_run_create(req, record_id):
            ctx = _account_ctx(req)
            if ctx is None:
                return errors.unauthorized()
            account, _session = ctx
            return app.runs.create_run(account, record_id, req.body)

        # -- NPC-hosted model calls (npc_verify.hosted_models) --------
        # The desktop's two named model choices (Ergo, Muse
        # Wonder) served on NPC's own provider keys, charged to
        # the signed-in account's balance in $NPC on measured
        # usage. The session is the only identity: the charged
        # ledger row derives from the session's account alone,
        # and no body field is read for identity. A provider NPC
        # has not configured rests, and the routes answer its
        # plain not-available-yet state; a short balance answers
        # 402 before any provider call. The chat POST rides the
        # idempotency wrapper with the route scoped to the
        # account, so a retried send replays the first answer
        # instead of calling or charging twice, and one account's
        # key can never replay another's answer.
        @app.route("GET", r"^/v1/account/models$")
        def account_models(req):
            ctx = _account_ctx(req)
            if ctx is None:
                return errors.unauthorized()
            account, _session = ctx
            return 200, app.hosted_models.models_body(account)

        @app.route("POST",
                   r"^/v1/account/models/(?P<provider>[^/]{1,32})/chat$")
        def account_model_chat(req, provider):
            ctx = _account_ctx(req)
            if ctx is None:
                return errors.unauthorized()
            account, _session = ctx
            route = "POST /v1/account/models/chat:" \
                + account["account_id"]
            return app._idempotent(
                req, route,
                lambda: app.hosted_models.chat(
                    account, provider, req.body))

    # -- idempotency (audit D4) ---------------------------------------------
    def _idempotent(self, req, route, produce):
        """Honor an optional Idempotency-Key header on a minting POST.

        No header: produce() runs exactly as before. With a header,
        the first successful (2xx) response is stored in the store
        layer under (key, route); a repeat call with the same key and
        the same body replays that stored response instead of minting
        a duplicate, and the same key with a DIFFERENT body is a 409.
        Only 2xx responses are stored, so a key first used on a
        request that failed validation is not burned. The body hash
        covers the parsed JSON body (key order-insensitive), so a
        faithful retry matches even if the client re-serializes.
        """
        key = req.headers.get("idempotency-key")
        if key is None:
            return produce()
        if not isinstance(key, str) or not key.strip() \
                or len(key) > 255:
            return errors.bad_request(
                "Idempotency-Key must be a non-empty string of at "
                "most 255 characters")
        body_hash = hashlib.sha256(json.dumps(
            req.body, sort_keys=True,
            separators=(",", ":")).encode("utf-8")).hexdigest()
        existing = self.store.get_idempotency(key, route)
        if existing is not None:
            if existing["body_hash"] != body_hash:
                return errors.conflict(
                    "Idempotency-Key was already used with a "
                    "different request body")
            return existing["status"], existing["response"]
        status, body = produce()
        code = status.value if hasattr(status, "value") else int(status)
        if 200 <= code < 300 and not self.store.put_idempotency(
                key, route, body_hash, code, body, utcnow_iso()):
            # A concurrent mint with the same key stored first:
            # answer with the stored response, never a duplicate.
            existing = self.store.get_idempotency(key, route)
            if existing is not None:
                if existing["body_hash"] != body_hash:
                    return errors.conflict(
                        "Idempotency-Key was already used with a "
                        "different request body")
                return existing["status"], existing["response"]
        return status, body

    # -- auth + rate limit decorator ---------------------------------------
    def require_role(self, role):
        def deco(fn):
            def wrapper(req, **kw):
                key = self.auth.authenticate(req.headers)
                if key is None:
                    return errors.unauthorized()
                ok, retry_after = self._check_limit(key)
                if not ok:
                    return errors.rate_limited(retry_after)
                if not Auth.allows(key, role):
                    return errors.forbidden()
                req.key = key
                return fn(req, **kw)
            return wrapper
        return deco

    def _check_limit(self, key_row):
        key_hash = key_row["key_hash"]
        self.limiter.set_limit(key_hash, key_row["per_minute"])
        return self.limiter.allowed(key_hash)

    # -- dispatch ------------------------------------------------------------
    def dispatch(self, method, raw_path, headers, body_bytes):
        parsed_url = urlparse(raw_path)
        path = parsed_url.path
        query = {k: values[0] for k, values in
                 parse_qs(parsed_url.query).items()}
        body = None
        if body_bytes:
            if len(body_bytes) > MAX_BODY:
                return self._finalize(*errors.bad_request("body too large"))
            try:
                body = json.loads(body_bytes.decode("utf-8"))
            except (ValueError, UnicodeDecodeError):
                return self._finalize(
                    *errors.bad_request("invalid JSON body"))
        for route_method, pattern, fn in self.routes:
            if route_method != method:
                continue
            m = pattern.match(path)
            if m:
                req = Request(method, path, headers, body,
                              query=query, raw_body=body_bytes)
                try:
                    status, resp_body = fn(req, **m.groupdict())
                except Exception:  # never leak internals
                    return self._finalize(
                        *errors.bad_request("request could not be processed"))
                return self._finalize(status, resp_body)
        return self._finalize(*errors.not_found())

    def _finalize(self, status, body):
        """Canonicalize + sign every response body.

        The one exception is chat (an UnsignedBody): chat responses
        are never signed, because chat is never a record. They carry
        the same transport headers, minus the signature pair."""
        code = status.value if hasattr(status, "value") else int(status)
        if isinstance(body, HtmlBody):
            payload = body.html.encode("utf-8")
            headers = {
                "Content-Type": "text/html; charset=utf-8",
                "Content-Length": str(len(payload)),
                "Cache-Control": "no-store",
                "X-Content-Type-Options": "nosniff",
            }
            return code, headers, payload
        if isinstance(body, UnsignedBody):
            payload = canonicalize(body.body)
            headers = {
                "Content-Type": "application/json",
                "Content-Length": str(len(payload)),
                "Cache-Control": "no-store",
                "X-Content-Type-Options": "nosniff",
            }
            return code, headers, payload
        canonical = canonicalize(body)
        key_id, sig = self.keys.sign("api_signing", canonical)
        headers = {
            "Content-Type": "application/json",
            "X-NPC-Signature": base64.b64encode(sig).decode(),
            "X-NPC-Key-ID": key_id,
            "Content-Length": str(len(canonical)),
            # Records carry personal-adjacent data (registration emails
            # are never returned, but verdicts and records are not
            # cacheable answers): never store, never MIME-sniff.
            "Cache-Control": "no-store",
            "X-Content-Type-Options": "nosniff",
        }
        return code, headers, canonical


class Handler(BaseHTTPRequestHandler):
    app: App = None  # set by run()

    # Browser clients (the NPC Verify Chrome extension above all) call
    # this API cross-origin. Reads are either public (/v1/health,
    # /v1/keys) or gated by Bearer keys, and no cookies are used, so a
    # wildcard origin cannot leak credentials. The signature headers
    # are exposed so a client can verify the response signature, which
    # is the whole point of signing it.
    CORS_HEADERS = {
        "Access-Control-Allow-Origin": "*",
        "Access-Control-Allow-Methods":
            "GET, POST, PUT, DELETE, PATCH, OPTIONS",
        "Access-Control-Allow-Headers":
            "Authorization, Content-Type, Idempotency-Key",
        "Access-Control-Expose-Headers": "X-NPC-Signature, X-NPC-Key-ID",
    }

    def do_OPTIONS(self):
        self.send_response(204)
        for k, v in self.CORS_HEADERS.items():
            self.send_header(k, v)
        self.send_header("Content-Length", "0")
        self.end_headers()

    def _handle(self):
        length = int(self.headers.get("Content-Length", 0) or 0)
        body = self.rfile.read(length) if length else b""
        headers = {k.lower(): v for k, v in self.headers.items()}
        # The TCP peer, set after the client's own headers are read so
        # a client-supplied value can never spoof it. Used only for
        # the public registration submission caps.
        headers["x-npc-peer"] = self.client_address[0]
        code, out_headers, payload = self.app.dispatch(
            self.command, self.path, headers, body)
        self.send_response(code)
        for k, v in self.CORS_HEADERS.items():
            self.send_header(k, v)
        for k, v in out_headers.items():
            self.send_header(k, v)
        self.end_headers()
        self.wfile.write(payload)

    do_GET = _handle
    do_POST = _handle
    do_PUT = _handle
    do_DELETE = _handle
    do_PATCH = _handle

    def log_message(self, fmt, *args):  # quiet by default
        pass


def create_app(db_path: str, keys_dir: str, detector=None,
               fetcher=None, chat_provider=None, chat_config=None,
               mailer=None, link_http=None,
               coinbase_reader=None, payments=None,
               anchor_chain=None, video_detector=None,
               audio_detector=None, media_fetcher=None,
               staging_store=None, hosted_model_providers=None) -> App:
    return App(db_path, keys_dir, detector=detector, fetcher=fetcher,
               chat_provider=chat_provider, chat_config=chat_config,
               mailer=mailer, link_http=link_http,
               coinbase_reader=coinbase_reader, payments=payments,
               anchor_chain=anchor_chain, video_detector=video_detector,
               audio_detector=audio_detector, media_fetcher=media_fetcher,
               staging_store=staging_store,
               hosted_model_providers=hosted_model_providers)


def run(db_path: str, keys_dir: str, host="127.0.0.1", port=8787):
    app = create_app(db_path, keys_dir)
    Handler.app = app
    server = ThreadingHTTPServer((host, port), Handler)
    return server, app
