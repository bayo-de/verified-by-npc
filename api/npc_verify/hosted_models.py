"""NPC-hosted model calls: the gateway half of hosted mode.

The desktop app's two named model choices (Ergo on Amazon
Bedrock, Muse Wonder on Meta) can run two ways: with the user's
own key on their machine (bring-your-own-key, unchanged), or
hosted by NPC, where the desktop calls these routes with the
user's signed-in NPC account session and NPC's own provider keys
do the work. This module is the hosted half
(hosted-model-gateway-spec-2026-12-02.md):

- GET /v1/account/models answers each hosted provider's
  availability and its PROPOSED rate table, plus the account's
  hosted position. POST /v1/account/models/{provider}/chat runs
  one conversation turn through the provider and charges it to
  the account.
- Identity is the session alone. The account comes from the
  session the route resolved; the ledger row charged is
  credits.account_ledger_hash of that account's id, computed
  server-side. Nothing in a request body can name a different
  account, email, code, or balance, and no body field is read
  for identity at all.
- Provider keys come from the server environment only
  (NPC_HOSTED_BEDROCK_API_KEY, NPC_HOSTED_META_API_KEY; the
  base addresses may be overridden by NPC_HOSTED_BEDROCK_BASE_URL
  and NPC_HOSTED_META_BASE_URL). A key is used only in the
  Authorization header of calls this module makes; it is never
  logged, never returned, and never accepted from a client. With
  no key configured the provider rests: the routes answer the
  plain not-available-yet state and nothing is called or
  charged, the fail-closed posture of the detector, the mailer,
  and the payments rail.
- Metering settles on actual usage, exactly, in $NPC: the
  provider's reported token counts price at the ONE proposed
  rate table (credits.NPC_HOSTED_MODEL_RATES, through
  credits.hosted_model_cost_npc) and the call lands one row in
  the store's hosted-call log (usage and cost, never the
  conversation text). The ledger counts whole units of 10,000
  $NPC, so the exact cost settles through the accumulator the
  spec describes: the units a lifetime total owes are
  credits.hosted_units_for_total of it, and each call charges
  the not-yet-settled difference through consume_credit as an
  AI draw (the agent runs' draw order and all-or-nothing
  contract), keyed by the call id so a call settles exactly
  once. The sub-unit remainder is arithmetic on the recorded
  totals, visible in the spendable figure, never a second
  balance and never silently forgiven.
- Balance discipline mirrors the runs route: before any
  provider call, the account's spendable $NPC (its AI balance
  in $NPC, less the unsettled hosted remainder) must cover the
  sane minimum credits.HOSTED_MIN_CALL_NPC, or the route
  answers 402 and nothing runs. A failed provider call is
  never charged, exactly like a failed check or a failed run.
  A completed call whose exact cost settles past the remaining
  balance charges what the balance can cover and leaves the
  rest as the recorded remainder; the reply is still served,
  because the call happened and the toll follows the answer.
- The conversation is never a record: no transcript is stored,
  nothing is signed, and the messages are carried to the
  provider and nowhere else.
"""
import json
import logging
import math
import os
import secrets
import urllib.request

from . import credits as credits_module
from . import errors
from .models import utcnow_iso

log = logging.getLogger("npc_verify.hosted_models")

# The providers this gateway carries, in answer order. The rate
# table (credits.NPC_HOSTED_MODEL_RATES) is keyed by the same
# ids; a provider named here but absent from the table is a
# configuration error and answers as unavailable rather than
# inventing a price.
PROVIDER_IDS = ("bedrock", "meta")

# The fixed provider endpoints, the same defaults the desktop's
# BYOK adapters use. Bedrock's is the OpenAI-compatible Chat
# Completions surface in us-east-1 (the region NPC's account
# work runs in); Meta's is the Model API's v1 surface.
DEFAULT_BASE_URLS = {
    "bedrock": "https://bedrock-runtime.us-east-1.amazonaws.com"
               "/openai/v1",
    "meta": "https://api.meta.ai/v1",
}

KEY_ENV_VARS = {
    "bedrock": "NPC_HOSTED_BEDROCK_API_KEY",
    "meta": "NPC_HOSTED_META_API_KEY",
}

BASE_URL_ENV_VARS = {
    "bedrock": "NPC_HOSTED_BEDROCK_BASE_URL",
    "meta": "NPC_HOSTED_META_BASE_URL",
}

# Request caps: the bounded worst case of one hosted call. The
# message caps keep one call's input under about 20,000 tokens;
# the output cap is credits.HOSTED_MAX_OUTPUT_TOKENS.
MAX_MESSAGES = 64
MAX_MESSAGE_CHARS = 20_000
MAX_TOTAL_CHARS = 80_000
MESSAGE_ROLES = ("system", "user", "assistant")

# The charge kind a hosted call lands under on the credit
# ledger: a model call draws like an AI check (a Pass grant's
# AI sub-allowance first, then bonus grants, then pack
# counters). A hosted call is never covered by the Pass's
# unlimited standard side.
HOSTED_CHARGE_KIND = "ai"


class HostedProviderError(Exception):
    """The hosted provider failed. Carries the upstream HTTP
    status when known, so the failure can be logged (never the
    response body, never any credential material)."""

    def __init__(self, message, status=None):
        super().__init__(message)
        self.status = status


def _urlopen_transport(method, url, headers, body_bytes, timeout=30):
    """Default transport: one HTTPS call. Returns (status,
    parsed). Mirrors the credits transport's shape so tests can
    inject the same kind of fake."""
    req = urllib.request.Request(url, data=body_bytes, method=method)
    for k, v in headers.items():
        req.add_header(k, v)
    try:
        with urllib.request.urlopen(req, timeout=timeout) as resp:
            return resp.status, json.loads(resp.read().decode("utf-8"))
    except urllib.error.HTTPError as exc:
        try:
            parsed = json.loads(exc.read().decode("utf-8"))
        except Exception:
            parsed = None
        return exc.code, parsed
    except Exception as exc:
        raise HostedProviderError(
            "provider could not be reached: %s" % type(exc).__name__)


class OpenAIChatProvider:
    """One hosted provider behind the OpenAI-shaped chat surface
    both Bedrock and the Meta Model API expose. The key arrives
    from the environment at construction and is held in memory
    only. `transport` may be injected (tests pass a fake);
    otherwise one real HTTPS call is made per completion."""

    def __init__(self, provider_id, api_key, base_url, model,
                 transport=None):
        self.provider_id = provider_id
        self.model = model
        self.base_url = (base_url or "").rstrip("/")
        self._api_key = api_key
        self._transport = transport or _urlopen_transport

    def complete(self, messages, max_tokens):
        """Run one conversation turn. Returns (reply_text,
        usage, model) where usage is {"tokens_in": int,
        "cached_tokens_in": int, "tokens_out": int} from the
        provider's own report, or None when the provider
        answered without one (the caller then estimates and
        marks the call estimated). Raises HostedProviderError
        on any failure."""
        body = json.dumps({
            "model": self.model,
            "messages": messages,
            "max_tokens": int(max_tokens),
        }).encode("utf-8")
        status, parsed = self._transport(
            "POST", self.base_url + "/chat/completions",
            {"Authorization": "Bearer " + self._api_key,
             "Content-Type": "application/json"}, body)
        if status != 200 or not isinstance(parsed, dict):
            raise HostedProviderError(
                "provider answered status %s" % status,
                status=status)
        choices = parsed.get("choices") or []
        text = ""
        if choices and isinstance(choices[0], dict):
            message = choices[0].get("message") or {}
            if isinstance(message.get("content"), str):
                text = message["content"]
        text = (text or "").strip()
        if not text:
            raise HostedProviderError("provider returned no text")
        usage = None
        raw_usage = parsed.get("usage")
        if isinstance(raw_usage, dict) \
                and raw_usage.get("prompt_tokens") is not None:
            details = raw_usage.get("prompt_tokens_details") or {}
            usage = {
                "tokens_in": int(raw_usage.get("prompt_tokens")
                                 or 0),
                "cached_tokens_in": int(
                    details.get("cached_tokens") or 0),
                "tokens_out": int(
                    raw_usage.get("completion_tokens") or 0),
            }
        return text, usage, parsed.get("model") or self.model


def providers_from_env(env=None):
    """The hosted provider set from the environment: one entry
    per provider id, an OpenAIChatProvider when its key is
    configured and None when it is not (the provider then rests,
    and the routes answer not-available-yet)."""
    env = os.environ if env is None else env
    out = {}
    for provider_id in PROVIDER_IDS:
        key = (env.get(KEY_ENV_VARS[provider_id]) or "").strip()
        if not key:
            out[provider_id] = None
            continue
        base = (env.get(BASE_URL_ENV_VARS[provider_id]) or "").strip() \
            or DEFAULT_BASE_URLS[provider_id]
        rates = credits_module.NPC_HOSTED_MODEL_RATES.get(provider_id)
        out[provider_id] = OpenAIChatProvider(
            provider_id, key, base,
            rates["model"] if rates else "")
    return out


def _estimate_tokens(text):
    return max(1, math.ceil(len(text or "") / 4))


class HostedModelService:
    """The hosted flow, store-backed and provider-pluggable.
    `providers` maps provider id to a provider object (the
    OpenAIChatProvider shape: complete(messages, max_tokens) ->
    (text, usage, model)) or None for a resting provider; tests
    inject fakes exactly as the chat and runs tests do."""

    def __init__(self, store, providers=None, env=None):
        self.store = store
        self.providers = providers if providers is not None \
            else providers_from_env(env)

    # -- shared reads ---------------------------------------------------

    def _provider(self, provider_id):
        if provider_id not in credits_module.NPC_HOSTED_MODEL_RATES:
            return None
        return self.providers.get(provider_id)

    def _spendable_npc(self, account_id, now):
        """(spendable_npc, usage): the account's hosted spending
        position. Spendable is the AI balance in $NPC less the
        unsettled hosted remainder (which may be negative, a
        sub-unit prepayment the accumulator has already settled);
        usage is the store's hosted totals for the account."""
        code_hash = credits_module.account_ledger_hash(account_id)
        row = self.store.get_credit_code(code_hash, now)
        ai_balance = row.get("ai_balance", 0) if row else 0
        usage = self.store.hosted_model_usage(code_hash)
        remainder = usage["total_cost_npc"] \
            - usage["settled_units"] \
            * credits_module.NPC_PER_LEDGER_UNIT_NPC
        spendable = ai_balance \
            * credits_module.NPC_PER_LEDGER_UNIT_NPC - remainder
        return spendable, usage

    # -- GET /v1/account/models ------------------------------------------

    def models_body(self, account):
        now = utcnow_iso()
        self.store.ensure_account_ledger(
            account["account_id"], account.get("email"), now)
        spendable, usage = self._spendable_npc(
            account["account_id"], now)
        providers = []
        for provider_id in PROVIDER_IDS:
            available = self._provider(provider_id) is not None
            entry = {
                "id": provider_id,
                "hosted": {
                    "available": available,
                    "state": "available" if available
                             else "not_available_yet",
                },
            }
            entry.update(credits_module.public_hosted_rates(
                provider_id))
            providers.append(entry)
        return {
            "providers": providers,
            "hosted_usage": {
                "calls": usage["calls"],
                "total_cost_npc": usage["total_cost_npc"],
                "settled_units": usage["settled_units"],
            },
            "balance_npc": spendable,
            "min_call_npc": credits_module.HOSTED_MIN_CALL_NPC,
        }

    # -- POST /v1/account/models/{provider}/chat --------------------------

    def _validate_messages(self, body):
        """The conversation to carry, or None when the body is
        not a usable messages list. The words are the client's
        own conversation (its system words included); the server
        adds nothing and keeps nothing."""
        if not isinstance(body, dict):
            return None
        messages = body.get("messages")
        if not isinstance(messages, list) or not messages \
                or len(messages) > MAX_MESSAGES:
            return None
        total = 0
        out = []
        for entry in messages:
            if not isinstance(entry, dict) \
                    or entry.get("role") not in MESSAGE_ROLES \
                    or not isinstance(entry.get("content"), str):
                return None
            content = entry["content"]
            if len(content) > MAX_MESSAGE_CHARS:
                return None
            total += len(content)
            out.append({"role": entry["role"], "content": content})
        if total > MAX_TOTAL_CHARS:
            return None
        return out

    def chat(self, account, provider_id, body):
        if provider_id not in credits_module.NPC_HOSTED_MODEL_RATES:
            return errors.unprocessable(
                "that model is not one the hosted service carries")
        provider = self._provider(provider_id)
        if provider is None:
            return errors.unavailable(
                "hosted_model_unavailable",
                "Hosted mode is not available yet for this model: "
                "NPC has not finished setting it up. Nothing was "
                "charged.")
        messages = self._validate_messages(body)
        if messages is None:
            return errors.unprocessable(
                "messages must be a list of role and content "
                "turns, within the size limits for one call")

        now = utcnow_iso()
        self.store.ensure_account_ledger(
            account["account_id"], account.get("email"), now)
        spendable, _usage = self._spendable_npc(
            account["account_id"], now)
        if spendable < credits_module.HOSTED_MIN_CALL_NPC:
            return 402, {
                "error": "insufficient_credits",
                "detail": "the account balance cannot cover a "
                          "hosted call; a hosted call is charged "
                          "on its measured usage when it "
                          "completes, and the balance must cover "
                          "the minimum before it starts",
                "balance_npc": spendable,
                "required_npc":
                    credits_module.HOSTED_MIN_CALL_NPC,
            }

        try:
            text, usage, model = provider.complete(
                messages, credits_module.HOSTED_MAX_OUTPUT_TOKENS)
        except HostedProviderError as exc:
            # Type and status only: never the provider's message
            # body, never key material (the chat module's
            # discipline). A failed call is never charged.
            log.warning(
                "hosted provider failure: provider=%s status=%s",
                provider_id, getattr(exc, "status", None))
            return errors.unavailable(
                "hosted_model_unavailable",
                "That model could not answer just now through "
                "NPC hosting. Nothing was charged.")
        except Exception as exc:
            log.warning(
                "hosted provider failure: provider=%s error=%s",
                provider_id, type(exc).__name__)
            return errors.unavailable(
                "hosted_model_unavailable",
                "That model could not answer just now through "
                "NPC hosting. Nothing was charged.")

        estimated = usage is None
        if estimated:
            usage = {
                "tokens_in": _estimate_tokens(
                    "".join(m["content"] for m in messages)),
                "cached_tokens_in": 0,
                "tokens_out": _estimate_tokens(text),
            }
        cost_npc = credits_module.hosted_model_cost_npc(
            provider_id, usage["tokens_in"],
            usage["cached_tokens_in"], usage["tokens_out"])

        # Record, then settle (the module header's accumulator):
        # the call row lands with its exact cost, and the units
        # the new lifetime total owes beyond what earlier calls
        # settled are charged once, keyed by this call's id.
        account_id = account["account_id"]
        code_hash = credits_module.account_ledger_hash(account_id)
        call_id = "hmc_" + secrets.token_hex(12)
        created = utcnow_iso()
        self.store.add_hosted_model_call(code_hash, {
            "call_id": call_id, "provider": provider_id,
            "model": model or provider.model,
            "tokens_in": usage["tokens_in"],
            "cached_tokens_in": usage["cached_tokens_in"],
            "tokens_out": usage["tokens_out"],
            "usage_estimated": estimated, "cost_npc": cost_npc,
            "units_charged": 0, "created_at": created,
        })
        totals = self.store.hosted_model_usage(code_hash)
        owed = credits_module.hosted_units_for_total(
            totals["total_cost_npc"]) - totals["settled_units"]
        charged_units = 0
        if owed > 0:
            result = self.store.consume_credit(
                code_hash, call_id, "", "chg_" + secrets.token_hex(12),
                created, kind=HOSTED_CHARGE_KIND, amount=owed)
            if result["outcome"] in ("charged", "duplicate"):
                charged_units = owed
                self.store.update_hosted_model_call_units(
                    code_hash, call_id, charged_units)
        spendable_after, _ = self._spendable_npc(account_id,
                                                 utcnow_iso())
        return 200, {
            "reply": text,
            "model": model or provider.model,
            "hosted": True,
            "provider": provider_id,
            "usage": {
                "tokens_in": usage["tokens_in"],
                "cached_tokens_in": usage["cached_tokens_in"],
                "tokens_out": usage["tokens_out"],
                "estimated": estimated,
            },
            "cost_npc": cost_npc,
            "units_charged": charged_units,
            "balance_npc": spendable_after,
            "call_id": call_id,
        }
