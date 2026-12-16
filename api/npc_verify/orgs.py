"""Organizations (org server layer, stages 1-2, 2026-12-12).

One account per person (npc_verify.accounts); a company is a
separate instance of its people's accounts. The only bridge
between an account and a company is a membership grant: a signed,
revocable row in org_memberships carrying the member's permission
level. Every org read resolves the requester's active grant first
and filters by its level, at read time, in this module — there is
no pre-filtered copy anywhere.

The grant is signed at issuance with the API's issuer key over the
canonical grant core (the same NPC-JCS-v1 + Ed25519 path as
attestation issuance), so a membership is provable to anyone
holding the published keys, and no key material ever leaves the
server. Revocation writes its own signed statement onto the same
row, and a restore re-signs the grant; the record is never
deleted. Reviews are signed at issuance, carry the subject's
signed reply on the same record, and follow the person as
portable work history. Pool draws record against the org's shared
token allotment as one ledger.

Seat counts mirror the desktop's ORG_TIERS and the Business pack:
Business holds 3 people, Enterprise is unlimited. Agents never
hold seats; only account grants count.
"""
import base64
import json
import secrets
from datetime import datetime, timezone

from .canonical import canonicalize

LEVELS = {"viewer": 10, "member": 20, "admin": 30, "owner": 40}
LEVEL_NAMES = {value: name for name, value in LEVELS.items()}
TIER_SEATS = {"business": 3, "enterprise": None}
# The shared pool: Business draws against the tier's own allotment
# (3B $NPC per pool period, shared across seats); Enterprise pools
# are custom, so the ledger records draws without a cap here.
TIER_POOL_TOKENS = {"business": 3000000000, "enterprise": None}

_NAME_MAX = 120
_TEXT_MAX = 2000
_ENGAGEMENT_MAX = 200
_LABEL_MAX = 120


class OrgError(Exception):
    """A domain failure with its public error shape attached, in
    the (status, body) form npc_verify.errors produces."""

    def __init__(self, status, body):
        super().__init__(body.get("detail") or body.get("error"))
        self.status = status
        self.body = body


def _err(status, error, detail):
    return OrgError(status, {"error": error, "detail": detail})


def _now():
    return datetime.now(timezone.utc)


def _iso(moment):
    return moment.strftime("%Y-%m-%dT%H:%M:%SZ")


def _new_id(prefix):
    return prefix + secrets.token_hex(8)


def _level_value(level):
    """A level as given (name or integer) -> its integer value."""
    if isinstance(level, str) and level in LEVELS:
        return LEVELS[level]
    if isinstance(level, int) and level in LEVEL_NAMES:
        return level
    raise _err(400, "bad_level",
               "level must be one of: viewer, member, admin, owner")


class OrgService:
    def __init__(self, store, keys):
        self.store = store
        self.keys = keys

    # -- bodies ------------------------------------------------------------
    def _org_body(self, row):
        return {
            "org_id": row["org_id"],
            "name": row["name"],
            "tier": row["tier"],
            "instance_id": row["instance_id"],
            "owner_account_id": row["owner_account_id"],
            "pool_period": row["pool_period"],
            "revision": row["revision"],
            "created_at": row["created_at"],
            "updated_at": row["updated_at"],
        }

    def _membership_body(self, row):
        account = self.store.get_account(row["account_id"])
        return {
            "grant_id": row["grant_id"],
            "org_id": row["org_id"],
            "account_id": row["account_id"],
            "email": account["email"] if account else "",
            "level": row["level"],
            "level_name": row["level_name"],
            "status": row["status"],
            "granted_by": row["granted_by"],
            "granted_at": row["granted_at"],
            "revoked_at": row["revoked_at"],
            "revoked_by": row["revoked_by"],
            "signature": row["signature"],
            "key_id": row["key_id"],
            "revoked_signature": row.get("revoked_signature", ""),
            "revoked_key_id": row.get("revoked_key_id", ""),
        }

    def _entry_body(self, row):
        try:
            source = json.loads(row["source_json"] or "{}")
        except ValueError:
            source = {}
        return {
            "entry_id": row["entry_id"],
            "text": row["text"],
            "filed_by": row["filed_by"],
            "added_by": row["added_by"],
            "min_level": row["min_level"],
            "min_level_name": LEVEL_NAMES.get(row["min_level"], "member"),
            "source": source or None,
            "created_at": row["created_at"],
        }

    def _review_body(self, row):
        reply = None
        if row.get("reply_json"):
            try:
                reply = json.loads(row["reply_json"])
            except ValueError:
                reply = None
        return {
            "review_id": row["review_id"],
            "org_id": row["org_id"],
            "subject_account_id": row["subject_account_id"],
            "engagement": row["engagement"],
            "text": row["text"],
            "issued_by": row["issued_by"],
            "issued_at": row["issued_at"],
            "reply": reply,
            "disclosure": row["disclosure"],
            "signature": row["signature"],
            "key_id": row["key_id"],
        }

    def _draw_body(self, row):
        return {
            "draw_id": row["draw_id"],
            "org_id": row["org_id"],
            "account_id": row["account_id"],
            "tokens": int(row["tokens"]),
            "label": row.get("label", ""),
            "created_at": row["created_at"],
        }

    # -- signing -------------------------------------------------------------
    def _sign_statement(self, core):
        """One signed statement over a canonical core, issuer key,
        server-side only. Returns (signature_b64, key_id)."""
        key_id, sig = self.keys.sign("issuer", canonicalize(core))
        return base64.b64encode(sig).decode(), key_id

    def _sign_grant(self, row):
        core = {
            "grant_id": row["grant_id"],
            "org_id": row["org_id"],
            "account_id": row["account_id"],
            "level": row["level"],
            "granted_by": row["granted_by"],
            "granted_at": row["granted_at"],
        }
        row["signature"], row["key_id"] = self._sign_statement(core)
        return row

    def _sign_revocation(self, row):
        core = {
            "grant_id": row["grant_id"],
            "revoked_by": row["revoked_by"],
            "revoked_at": row["revoked_at"],
        }
        row["revoked_signature"], row["revoked_key_id"] = \
            self._sign_statement(core)
        return row

    # -- grants --------------------------------------------------------------


    def _active_grant(self, org_id, account_id):
        for row in self.store.list_org_memberships(org_id):
            if row["account_id"] == account_id \
                    and row["status"] == "active":
                return row
        return None

    def _require_member(self, account, org_id):
        """The requester's active grant, or the org does not exist
        for them: a non-member, a revoked member, and a stranger
        all get the same 404, so membership itself is not leaked."""
        org = self.store.get_org(org_id)
        grant = None
        if org is not None:
            grant = self._active_grant(org_id, account["account_id"])
        if org is None or grant is None:
            raise _err(404, "not_found",
                       "that organization is not on this account's record")
        return org, grant

    def _bump(self, org):
        org = dict(org)
        org["revision"] = int(org["revision"]) + 1
        org["updated_at"] = _iso(_now())
        self.store.update_org(org)
        return org

    def _check_base_revision(self, org, base_revision):
        """Optimistic concurrency (design section 4): a mutation
        carrying a stale base_revision changes nothing and answers
        409 with the current revision."""
        if base_revision is None:
            return
        if isinstance(base_revision, bool) \
                or not isinstance(base_revision, int):
            raise _err(400, "bad_request",
                       "base_revision must be an integer")
        if base_revision != int(org["revision"]):
            raise OrgError(409, {
                "error": "revision_conflict",
                "detail": "the organization has changed since "
                          "revision %d" % base_revision,
                "revision": int(org["revision"]),
            })

    def _membership_row(self, org_id, account_id):
        for row in self.store.list_org_memberships(org_id):
            if row["account_id"] == account_id:
                return row
        return None

    def _active_owners(self, org_id):
        return [r for r in self.store.list_org_memberships(org_id)
                if r["status"] == "active"
                and r["level"] >= LEVELS["owner"]]

    def _require_can_act_on(self, grant, target):
        """Level changes, revocations, and restores act strictly
        below the actor's own level, except the owner, who may act
        on any grant (the last-owner guard is separate). Members
        and viewers act on nobody."""
        if grant["level"] < LEVELS["admin"]:
            raise _err(403, "not_permitted",
                       "only an admin or the owner can change "
                       "memberships")
        if grant["level"] < LEVELS["owner"] \
                and target["level"] >= grant["level"]:
            raise _err(403, "not_permitted",
                       "you can only act on members below your "
                       "own level")

    def _require_not_last_owner(self, org_id, target):
        if target["level"] >= LEVELS["owner"] \
                and len(self._active_owners(org_id)) <= 1:
            raise _err(403, "last_owner",
                       "the last active owner cannot be revoked "
                       "or demoted; transfer ownership instead")

    # -- verbs -----------------------------------------------------------------
    def create_org(self, account, name, tier="business"):
        if not isinstance(name, str) or not name.strip():
            raise _err(400, "bad_request", "give the organization a name")
        if tier not in TIER_SEATS:
            raise _err(400, "bad_tier",
                       "tier must be business or enterprise")
        moment = _iso(_now())
        org = {
            "org_id": _new_id("org_"),
            "name": name.strip()[:_NAME_MAX],
            "tier": tier,
            "instance_id": _new_id("inst_"),
            "owner_account_id": account["account_id"],
            "pool_period": _now().strftime("%B %Y"),
            "revision": 1,
            "created_at": moment,
            "updated_at": moment,
        }
        grant = self._sign_grant({
            "grant_id": _new_id("grant_"),
            "org_id": org["org_id"],
            "account_id": account["account_id"],
            "level": LEVELS["owner"],
            "level_name": "owner",
            "status": "active",
            "granted_by": account["account_id"],
            "granted_at": moment,
            "revoked_at": "",
            "revoked_by": "",
            "signature": "",
            "key_id": "",
            "revoked_signature": "",
            "revoked_key_id": "",
        })
        self.store.add_org(org)
        self.store.add_org_membership(grant)
        return {"org": self._org_body(org),
                "membership": self._membership_body(grant)}

    def list_orgs(self, account):
        out = []
        rows = self.store.list_org_memberships_for_account(
            account["account_id"])
        for row in rows:
            if row["status"] != "active":
                continue
            org = self.store.get_org(row["org_id"])
            if org is None:
                continue
            out.append({
                "org_id": org["org_id"],
                "name": org["name"],
                "tier": org["tier"],
                "level": row["level"],
                "level_name": row["level_name"],
                "revision": org["revision"],
            })
        return {"orgs": out}

    def add_member(self, account, org_id, email, level):
        org, grant = self._require_member(account, org_id)
        level_value = _level_value(level)
        if grant["level"] < LEVELS["admin"]:
            raise _err(403, "not_permitted",
                       "only an admin or the owner can add members")
        if level_value >= LEVELS["owner"]:
            raise _err(403, "not_permitted",
                       "ownership is transferred, not granted; "
                       "add at admin or below")
        if level_value > grant["level"]:
            raise _err(403, "not_permitted",
                       "you cannot grant a level above your own")
        if not isinstance(email, str) or not email.strip():
            raise _err(400, "bad_request", "an email address is required")
        target = self.store.get_account_by_email(email.strip().lower())
        if target is None:
            raise _err(404, "account_not_found",
                       "no NPC account holds that email address yet")
        existing = [r for r in self.store.list_org_memberships(org_id)
                    if r["account_id"] == target["account_id"]]
        if existing:
            raise _err(409, "already_member",
                       "that account already holds a membership here")
        seats = TIER_SEATS[org["tier"]]
        if seats is not None:
            active = [r for r in self.store.list_org_memberships(org_id)
                      if r["status"] == "active"]
            if len(active) >= seats:
                raise _err(409, "seats_full",
                           "every seat in this tier is taken")
        row = self._sign_grant({
            "grant_id": _new_id("grant_"),
            "org_id": org_id,
            "account_id": target["account_id"],
            "level": level_value,
            "level_name": LEVEL_NAMES[level_value],
            "status": "active",
            "granted_by": account["account_id"],
            "granted_at": _iso(_now()),
            "revoked_at": "",
            "revoked_by": "",
            "signature": "",
            "key_id": "",
            "revoked_signature": "",
            "revoked_key_id": "",
        })
        self.store.add_org_membership(row)
        self._bump(org)
        return {"membership": self._membership_body(row)}

    def file_brain(self, account, org_id, text, min_level=None):
        org, grant = self._require_member(account, org_id)
        if not isinstance(text, str) or not text.strip():
            raise _err(400, "bad_request", "the entry needs its text")
        floor = LEVELS["member"] if min_level is None \
            else _level_value(min_level)
        if floor > grant["level"]:
            raise _err(403, "above_own_level",
                       "you cannot file an entry you could not read back")
        row = {
            "entry_id": _new_id("brain_"),
            "org_id": org_id,
            "text": text.strip()[:_TEXT_MAX],
            "filed_by": account["account_id"],
            "added_by": account["account_id"],
            "min_level": floor,
            "source_json": "{}",
            "created_at": _iso(_now()),
        }
        self.store.add_org_brain_entry(row)
        self._bump(org)
        return {"entry": self._entry_body(row)}

    # -- membership lifecycle (stage 2) -----------------------------------------
    def set_level(self, account, org_id, account_id, level,
                  base_revision=None):
        org, grant = self._require_member(account, org_id)
        self._check_base_revision(org, base_revision)
        level_value = _level_value(level)
        target = self._membership_row(org_id, account_id)
        if target is None or target["status"] != "active":
            raise _err(404, "member_not_found",
                       "that account holds no active membership here")
        self._require_can_act_on(grant, target)
        if level_value >= LEVELS["owner"]:
            raise _err(403, "not_permitted",
                       "ownership is transferred, not granted; "
                       "set admin or below")
        if level_value >= grant["level"]:
            raise _err(403, "not_permitted",
                       "you cannot set a level at or above your own")
        if level_value < target["level"]:
            self._require_not_last_owner(org_id, target)
        # The new level is a new signed grant statement on the same
        # row: granted_by/granted_at name this act, and the body
        # stays coherent with the core anyone can verify.
        target = dict(target)
        target["level"] = level_value
        target["level_name"] = LEVEL_NAMES[level_value]
        target["granted_by"] = account["account_id"]
        target["granted_at"] = _iso(_now())
        self._sign_grant(target)
        self.store.update_org_membership(target)
        org = self._bump(org)
        return {"membership": self._membership_body(target),
                "revision": org["revision"]}

    def revoke_member(self, account, org_id, account_id,
                      base_revision=None):
        org, grant = self._require_member(account, org_id)
        self._check_base_revision(org, base_revision)
        target = self._membership_row(org_id, account_id)
        if target is None:
            raise _err(404, "member_not_found",
                       "that account holds no membership here")
        if target["status"] != "active":
            raise _err(409, "already_revoked",
                       "that membership is already revoked")
        self._require_can_act_on(grant, target)
        self._require_not_last_owner(org_id, target)
        target = dict(target)
        target["status"] = "revoked"
        target["revoked_at"] = _iso(_now())
        target["revoked_by"] = account["account_id"]
        self._sign_revocation(target)
        self.store.update_org_membership(target)
        org = self._bump(org)
        return {"membership": self._membership_body(target),
                "revision": org["revision"]}

    def restore_member(self, account, org_id, account_id,
                       base_revision=None):
        org, grant = self._require_member(account, org_id)
        self._check_base_revision(org, base_revision)
        target = self._membership_row(org_id, account_id)
        if target is None:
            raise _err(404, "member_not_found",
                       "that account holds no membership here")
        if target["status"] == "active":
            raise _err(409, "already_member",
                       "that membership is already active")
        self._require_can_act_on(grant, target)
        seats = TIER_SEATS[org["tier"]]
        if seats is not None:
            active = [r for r in self.store.list_org_memberships(org_id)
                      if r["status"] == "active"]
            if len(active) >= seats:
                raise _err(409, "seats_full",
                           "every seat in this tier is taken")
        # Restore is a new signed grant statement at the level the
        # member held; the revocation statement is cleared with it.
        target = dict(target)
        target["status"] = "active"
        target["granted_by"] = account["account_id"]
        target["granted_at"] = _iso(_now())
        target["revoked_at"] = ""
        target["revoked_by"] = ""
        target["revoked_signature"] = ""
        target["revoked_key_id"] = ""
        self._sign_grant(target)
        self.store.update_org_membership(target)
        org = self._bump(org)
        return {"membership": self._membership_body(target),
                "revision": org["revision"]}

    def transfer_ownership(self, account, org_id, account_id,
                           base_revision=None):
        org, grant = self._require_member(account, org_id)
        self._check_base_revision(org, base_revision)
        if grant["level"] < LEVELS["owner"]:
            raise _err(403, "not_permitted",
                       "only the owner can transfer ownership")
        target = self._membership_row(org_id, account_id)
        if target is None or target["status"] != "active":
            raise _err(404, "member_not_found",
                       "ownership transfers to an active member; "
                       "that account holds no active membership here")
        if account_id == account["account_id"]:
            raise _err(400, "bad_request",
                       "you already hold ownership of this "
                       "organization")
        moment = _iso(_now())
        target = dict(target)
        target["level"] = LEVELS["owner"]
        target["level_name"] = "owner"
        target["granted_by"] = account["account_id"]
        target["granted_at"] = moment
        self._sign_grant(target)
        previous = dict(grant)
        previous["level"] = LEVELS["admin"]
        previous["level_name"] = "admin"
        previous["granted_by"] = account["account_id"]
        previous["granted_at"] = moment
        self._sign_grant(previous)
        self.store.update_org_membership(target)
        self.store.update_org_membership(previous)
        org = dict(org)
        org["owner_account_id"] = account_id
        org = self._bump(org)
        return {"membership": self._membership_body(target),
                "previous_owner_membership":
                    self._membership_body(previous),
                "org": self._org_body(org),
                "revision": org["revision"]}

    # -- reviews (stage 2) ---------------------------------------------------------
    def issue_review(self, account, org_id, subject_account_id,
                     engagement, text, base_revision=None):
        org, grant = self._require_member(account, org_id)
        self._check_base_revision(org, base_revision)
        if grant["level"] < LEVELS["admin"]:
            raise _err(403, "not_permitted",
                       "only an admin or the owner can issue reviews")
        if not isinstance(engagement, str) or not engagement.strip() \
                or not isinstance(text, str) or not text.strip():
            raise _err(400, "bad_request",
                       "a review names its engagement and its text")
        subject = self._membership_row(org_id, subject_account_id)
        if subject is None or subject["status"] != "active":
            raise _err(404, "member_not_found",
                       "that account holds no active membership here")
        row = {
            "review_id": _new_id("rev_"),
            "org_id": org_id,
            "subject_account_id": subject_account_id,
            "engagement": engagement.strip()[:_ENGAGEMENT_MAX],
            "text": text.strip()[:_TEXT_MAX],
            "issued_by": account["account_id"],
            "issued_at": _iso(_now()),
            "reply_json": "",
            "disclosure": "hidden",
            "signature": "",
            "key_id": "",
        }
        core = {field: row[field] for field in (
            "review_id", "org_id", "subject_account_id", "engagement",
            "text", "issued_by", "issued_at")}
        row["signature"], row["key_id"] = self._sign_statement(core)
        self.store.add_org_review(row)
        org = self._bump(org)
        return {"review": self._review_body(row),
                "revision": org["revision"]}

    def _subject_review(self, account, org_id, review_id):
        """The review, for its subject alone. The subject's right of
        reply and disclosure choice ride the portable record, so
        they survive revocation; anyone else who is not an active
        member learns nothing (404), and a fellow member who is not
        the subject is refused plainly (403)."""
        org = self.store.get_org(org_id)
        review = None
        if org is not None:
            for row in self.store.list_org_reviews(org_id):
                if row["review_id"] == review_id:
                    review = row
                    break
        if org is None or review is None:
            raise _err(404, "not_found",
                       "that review is not on this account's record")
        if review["subject_account_id"] != account["account_id"]:
            if self._active_grant(org_id, account["account_id"]) \
                    is None:
                raise _err(404, "not_found",
                           "that review is not on this account's "
                           "record")
            raise _err(403, "not_permitted",
                       "only the subject of a review can answer it "
                       "or set its disclosure")
        return org, review

    def reply_review(self, account, org_id, review_id, text,
                     base_revision=None):
        org, review = self._subject_review(account, org_id, review_id)
        self._check_base_revision(org, base_revision)
        if not isinstance(text, str) or not text.strip():
            raise _err(400, "bad_request", "the reply needs its text")
        reply = {
            "text": text.strip()[:_TEXT_MAX],
            "at": _iso(_now()),
            "subject_account_id": account["account_id"],
        }
        core = {"review_id": review_id, "org_id": org_id,
                "subject_account_id": account["account_id"],
                "text": reply["text"], "replied_at": reply["at"]}
        reply["signature"], reply["key_id"] = \
            self._sign_statement(core)
        review = dict(review)
        review["reply_json"] = json.dumps(reply)
        self.store.update_org_review(review)
        org = self._bump(org)
        return {"review": self._review_body(review),
                "revision": org["revision"]}

    def set_review_disclosure(self, account, org_id, review_id,
                              disclosure, base_revision=None):
        org, review = self._subject_review(account, org_id, review_id)
        self._check_base_revision(org, base_revision)
        if disclosure not in ("shown", "hidden"):
            raise _err(400, "bad_disclosure",
                       "disclosure must be shown or hidden")
        review = dict(review)
        review["disclosure"] = disclosure
        self.store.update_org_review(review)
        org = self._bump(org)
        return {"review": self._review_body(review),
                "revision": org["revision"]}

    # -- pool draws (stage 2) -------------------------------------------------------
    def _pool_body(self, org):
        draws = self.store.list_org_draws(org["org_id"])
        used = sum(int(r["tokens"]) for r in draws)
        allotment = TIER_POOL_TOKENS[org["tier"]]
        return {
            "period": org["pool_period"],
            "allotment_tokens": allotment,
            "used_tokens": used,
            "remaining_tokens": None if allotment is None
            else allotment - used,
            "draws": [self._draw_body(r) for r in draws],
        }

    def record_draw(self, account, org_id, tokens, label=None,
                    base_revision=None):
        org, _grant = self._require_member(account, org_id)
        self._check_base_revision(org, base_revision)
        if isinstance(tokens, bool) or not isinstance(tokens, int) \
                or tokens <= 0:
            raise _err(400, "bad_request",
                       "a draw is a positive whole number of tokens")
        if label is None:
            label = ""
        if not isinstance(label, str):
            raise _err(400, "bad_request",
                       "a draw label is text, when given")
        pool = self._pool_body(org)
        if pool["remaining_tokens"] is not None \
                and tokens > pool["remaining_tokens"]:
            raise _err(409, "pool_short",
                       "that draw exceeds what is left in the "
                       "shared pool for this period")
        row = {
            "draw_id": _new_id("draw_"),
            "org_id": org_id,
            "account_id": account["account_id"],
            "tokens": tokens,
            "label": label.strip()[:_LABEL_MAX],
            "created_at": _iso(_now()),
        }
        self.store.add_org_draw(row)
        org = self._bump(org)
        return {"draw": self._draw_body(row),
                "pool": self._pool_body(org),
                "revision": org["revision"]}

    # -- reads -------------------------------------------------------------------
    def _review_visible(self, review, grant):
        """The one work-history filter, shared by org state and the
        portable work-history read (design section 3): the subject
        always, admins and the owner always, members where the
        subject chose to show it. Viewers see their own only."""
        if review["subject_account_id"] == grant["account_id"]:
            return True
        if grant["level"] >= LEVELS["admin"]:
            return True
        return review["disclosure"] == "shown" \
            and grant["level"] >= LEVELS["member"]

    def work_history(self, account):
        """The subject's reviews across every org they have held a
        grant in, revoked grants included: the record follows the
        person. Each review passes the same _review_visible filter
        org state uses, with the subject's own grant row (active or
        revoked) as the viewing grant."""
        out = []
        seen = set()
        rows = self.store.list_org_memberships_for_account(
            account["account_id"])
        for grant in rows:
            org_id = grant["org_id"]
            if org_id in seen:
                continue
            seen.add(org_id)
            org = self.store.get_org(org_id)
            if org is None:
                continue
            for review in self.store.list_org_reviews(org_id):
                if review["subject_account_id"] \
                        != account["account_id"]:
                    continue
                if not self._review_visible(review, grant):
                    continue
                body = self._review_body(review)
                body["org_name"] = org["name"]
                out.append(body)
        out.sort(key=lambda r: (r["issued_at"], r["review_id"]),
                 reverse=True)
        return {"reviews": out}

    def state_for(self, account, org_id):
        org, grant = self._require_member(account, org_id)
        members = [self._membership_body(r)
                   for r in self.store.list_org_memberships(org_id)
                   if r["status"] == "active"]
        brain = [self._entry_body(r)
                 for r in self.store.list_org_brain(org_id)
                 if grant["level"] >= r["min_level"]]
        reviews = [self._review_body(r)
                   for r in self.store.list_org_reviews(org_id)
                   if self._review_visible(r, grant)]
        return {
            "org_id": org["org_id"],
            "name": org["name"],
            "tier": org["tier"],
            "instance_id": org["instance_id"],
            "pool_period": org["pool_period"],
            "revision": org["revision"],
            "you": {
                "account_id": account["account_id"],
                "level": grant["level"],
                "level_name": grant["level_name"],
            },
            "members": members,
            "brain": brain,
            "reviews": reviews,
            "pool": self._pool_body(org),
        }
