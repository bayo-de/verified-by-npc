/*
 * wallet_claim.js: the optional per-record wallet claim.
 *
 * One standalone module, no dependencies, shared by:
 *   - the record pages on verify.npclabs.xyz (inlined into the page
 *     at render time; the site ships no external scripts),
 *   - Node tests that drive the whole flow against a fake injected
 *     wallet provider and a fake fetch (tests/wallet_claim.test.js).
 *
 * The flow, in plain words: the owner connects a wallet through the
 * standard injected-provider interface (an EIP-1193 provider, chosen
 * by the EIP-6963 discovery below when the browser holds several
 * wallets), the API
 * issues a one-time claim challenge whose readable statement names
 * the exact record and its fingerprint, the wallet signs that
 * statement as a message (personal_sign: no transaction, no token
 * approval, no gas, and never a request for a seed phrase or any
 * wallet secret), and the API mints the claim as its own signed
 * record. A claim shows who claimed a record. It is not a
 * verification decision, and this module never words it as one.
 *
 * In the browser it lands on window.NPCWalletClaim. Under Node it
 * is a CommonJS module (module.exports). The flow functions take
 * the provider and the fetch function as arguments, so the exact
 * same code runs on the page and in the tests.
 */
(function (global) {
  "use strict";

  var BOUNDARY = "Claiming shows who claimed this record. " +
    "Verification is separate: NPC signs every verification " +
    "decision, and a claim does not change a record's status.";

  function shortenWallet(address) {
    var a = String(address == null ? "" : address);
    if (a.length <= 13) return a;
    return a.slice(0, 6) + "..." + a.slice(-4);
  }

  function validWallet(address) {
    return typeof address === "string" &&
      /^0x[0-9a-fA-F]{40}$/.test(address);
  }

  function baseOf(apiBase) {
    return String(apiBase == null ? "" : apiBase).replace(/\/+$/, "");
  }

  function challengeUrl(apiBase, recordId) {
    return baseOf(apiBase) + "/v1/records/" +
      encodeURIComponent(recordId) + "/wallet-claim/challenge";
  }

  function verifyUrl(apiBase, recordId) {
    return baseOf(apiBase) + "/v1/records/" +
      encodeURIComponent(recordId) + "/wallet-claim/verify";
  }

  function stateUrl(apiBase, recordId) {
    return baseOf(apiBase) + "/v1/records/" +
      encodeURIComponent(recordId) + "/wallet-claim";
  }

  function claimError(message, status) {
    var err = new Error(message);
    if (status) err.status = status;
    err.isClaimError = true;
    return err;
  }

  /* A wallet request the person said no to (the standard
   * provider rejection, code 4001, or the wallet's own wording)
   * is not a failure of the record or the service: nothing was
   * signed, and the person can simply try again. */
  function isRejection(err) {
    if (!err) return false;
    if (err.code === 4001) return true;
    var msg = String(err.message || err);
    return /user (rejected|denied)|request rejected|user cancelled/i
      .test(msg);
  }

  function rejectionError(stage) {
    if (stage === "sign") {
      return claimError(
        "You closed the signing request, so nothing was signed " +
        "and nothing was claimed. You can try again when you " +
        "are ready.");
    }
    return claimError(
      "You closed the wallet connection request, so no wallet " +
      "was connected and nothing was claimed. You can try " +
      "again when you are ready.");
  }

  /* The wallet already has a request of this kind open (the
   * standard provider code -32002): that request has to be
   * finished or closed in the wallet before this one can run,
   * and saying so beats a generic failure. */
  function isPending(err) {
    return !!err && err.code === -32002;
  }

  function pendingError(stage) {
    if (stage === "sign") {
      return claimError(
        "Your wallet already has a request open. Finish or " +
        "close it in your wallet, then try again. Nothing " +
        "was claimed.");
    }
    return claimError(
      "Your wallet already has a request open. Finish or " +
      "close it in your wallet, then try again. Nothing " +
      "was signed, and nothing was claimed.");
  }

  /* How long the page waits on the wallet before it speaks.
   * A wallet request is answered in the wallet's own window,
   * which can sit out of sight (behind the browser, in another
   * window), and an unanswered request can leave the provider
   * promise open forever: without a limit the page would sit
   * on "Connecting your wallet." with its button disabled and
   * nothing more to say, which reads as a dead button. When
   * the wait runs out, the words name the way out and the
   * page's retry works again. */
  var CONNECT_TIMEOUT_MS = 60000;
  var SIGN_TIMEOUT_MS = 120000;

  /* One wallet request with a limit on the wait. A late answer
   * from the wallet after the limit is ignored: nothing rides
   * on it, because the claim only moves when this flow submits
   * the signature, and a retry starts from a fresh challenge. */
  function walletCall(provider, request, timeoutMs, timeoutMessage) {
    var call;
    try {
      call = provider.request(request);
    } catch (e) {
      return Promise.reject(e);
    }
    return new Promise(function (resolve, reject) {
      var settled = false;
      var timer = setTimeout(function () {
        if (settled) return;
        settled = true;
        reject(claimError(timeoutMessage));
      }, timeoutMs);
      Promise.resolve(call).then(function (value) {
        if (settled) return;
        settled = true;
        clearTimeout(timer);
        resolve(value);
      }, function (err) {
        if (settled) return;
        settled = true;
        clearTimeout(timer);
        reject(err);
      });
    });
  }

  /* Choosing which wallet to talk to (EIP-6963).
   *
   * A browser can hold several wallet extensions at once, and the
   * single injected window.ethereum belongs to whichever one
   * claimed it, which may not be the wallet the person is looking
   * at: the connection request then opens somewhere out of sight
   * and the page can only wait out its timeout. EIP-6963 lets each
   * wallet announce itself by name, so the page asks every wallet
   * to announce, makes one fixed choice, and can tell the person
   * which wallet to look in. The order:
   *   1. an announced MetaMask (its rdns is io.metamask, or its
   *      announced name is MetaMask),
   *   2. the first wallet that announced itself,
   *   3. window.ethereum's own provider list, when it carries one
   *      (a MetaMask entry there wins, else the first entry),
   *   4. window.ethereum itself.
   * With one wallet installed the result is that same wallet,
   * exactly as before. Discovery never calls a provider; it only
   * listens, briefly, and what it returns is a plain EIP-1193
   * provider the claim flow already speaks to. */
  var ANNOUNCE_EVENT = "eip6963:announceProvider";
  var REQUEST_EVENT = "eip6963:requestProvider";
  var DISCOVERY_WAIT_MS = 150;

  function usableProvider(p) {
    return !!p && typeof p.request === "function";
  }

  function isMetaMaskInfo(info) {
    if (!info) return false;
    return info.rdns === "io.metamask" || info.name === "MetaMask";
  }

  function announcedName(info) {
    var name = info && typeof info.name === "string"
      ? info.name.trim() : "";
    return name ? name : null;
  }

  /* The fixed choice over what discovery heard.
   * announced: [{info, provider}] in the order they announced.
   * ethereum: the injected window.ethereum, if any.
   * Returns {provider, walletName}, or null when the browser
   * holds no wallet at all. walletName is null when the chosen
   * wallet never gave a name the page can honestly use, so the
   * page keeps its generic words for that wallet. */
  function selectProvider(announced, ethereum) {
    var usable = [];
    var i, entry;
    for (i = 0; i < announced.length; i++) {
      if (usableProvider(announced[i].provider)) usable.push(announced[i]);
    }
    for (i = 0; i < usable.length; i++) {
      if (isMetaMaskInfo(usable[i].info)) {
        return {provider: usable[i].provider, walletName: "MetaMask"};
      }
    }
    if (usable.length) {
      entry = usable[0];
      return {provider: entry.provider,
              walletName: announcedName(entry.info)};
    }
    if (ethereum && typeof ethereum === "object") {
      var list = ethereum.providers;
      if (Array.isArray(list)) {
        for (i = 0; i < list.length; i++) {
          if (usableProvider(list[i]) && list[i].isMetaMask) {
            return {provider: list[i], walletName: "MetaMask"};
          }
        }
        for (i = 0; i < list.length; i++) {
          if (usableProvider(list[i])) {
            return {provider: list[i], walletName: null};
          }
        }
      }
      if (usableProvider(ethereum)) {
        return {provider: ethereum,
                walletName: ethereum.isMetaMask ? "MetaMask" : null};
      }
    }
    return null;
  }

  function providerRequestEvent() {
    try {
      return new Event(REQUEST_EVENT);
    } catch (e) {
      return {type: REQUEST_EVENT};
    }
  }

  /* Ask the browser's wallets to announce themselves, wait a
   * short moment for the answers, and make the fixed choice.
   * env: {events, ethereum}, where events is the window (any
   * target with addEventListener, removeEventListener and
   * dispatchEvent) and ethereum is window.ethereum. Resolves to
   * selectProvider's answer and never rejects: a browser where
   * nothing announces simply falls back to the injected
   * provider, as before. waitMs overrides the wait; it exists
   * for tests. */
  function discoverProvider(env, waitMs) {
    env = env || {};
    var target = env.events;
    var announced = [];
    var seen = [];
    function onAnnounce(event) {
      var detail = event && event.detail;
      if (!detail || !usableProvider(detail.provider)) return;
      if (seen.indexOf(detail.provider) !== -1) return;
      seen.push(detail.provider);
      announced.push({info: detail.info || {},
                      provider: detail.provider});
    }
    return new Promise(function (resolve) {
      var wait = typeof waitMs === "number"
        ? waitMs : DISCOVERY_WAIT_MS;
      var listening = false;
      if (target &&
          typeof target.addEventListener === "function" &&
          typeof target.removeEventListener === "function") {
        try {
          target.addEventListener(ANNOUNCE_EVENT, onAnnounce);
          listening = true;
        } catch (e) { /* no discovery; the fallback still applies */ }
      }
      if (listening && typeof target.dispatchEvent === "function") {
        try {
          target.dispatchEvent(providerRequestEvent());
        } catch (e) { /* answers already heard still count */ }
      }
      setTimeout(function () {
        if (listening) {
          try {
            target.removeEventListener(ANNOUNCE_EVENT, onAnnounce);
          } catch (e) { /* nothing to clean up */ }
        }
        resolve(selectProvider(announced, env.ethereum));
      }, wait);
    });
  }

  /* The API's verify problems, in plain words. The API answers
   * with short technical phrases; the page shows these instead. */
  function verifyProblemWords(detail) {
    var d = String(detail || "").toLowerCase();
    if (d.indexOf("expired") !== -1 ||
        d.indexOf("already used") !== -1 ||
        d.indexOf("not open") !== -1) {
      return "That signing window has closed. Nothing was " +
        "claimed. Start again and sign the fresh statement " +
        "your wallet shows you.";
    }
    if (d.indexOf("signature") !== -1 ||
        d.indexOf("statement") !== -1 ||
        d.indexOf("message") !== -1) {
      return "The signature did not match the statement for " +
        "this record, so nothing was claimed. Please try " +
        "again, and sign the statement exactly as it is shown.";
    }
    return null;
  }

  function postJson(fetchFn, url, body) {
    return fetchFn(url, {
      method: "POST",
      headers: {"Content-Type": "application/json"},
      body: JSON.stringify(body)
    }).then(function (r) {
      return r.json().then(function (parsed) {
        return {ok: r.ok, status: r.status, body: parsed};
      }, function () {
        return {ok: r.ok, status: r.status, body: null};
      });
    });
  }

  /* Read the record's claim state. Resolves to the state object,
   * or to null when the claim service is not answering for this
   * record (the feature is behind a deployment flag; a 503 or 404
   * means the page shows no claim section rather than guessing). */
  function fetchClaimState(opts) {
    return opts.fetchFn(stateUrl(opts.apiBase, opts.recordId))
      .then(function (r) {
        if (!r.ok) return null;
        return r.json();
      })
      .then(function (state) {
        if (!state || typeof state.claimed !== "boolean") {
          return null;
        }
        return state;
      })
      .catch(function () { return null; });
  }

  /* Run one claim end to end.
   *
   * opts: {provider, fetchFn, apiBase, recordId, email, onStatement,
   *        connectTimeoutMs, signTimeoutMs}
   * onStatement, when given, is called with the exact readable
   * statement after the challenge arrives and before the wallet is
   * asked to sign, so the page can show the words first. The two
   * timeout overrides exist for tests; the page uses the defaults.
   * Resolves to {claim, created, wallet}. Rejects with a plain-word
   * Error whose message the page can show as-is. */
  function runClaimFlow(opts) {
    var provider = opts.provider;
    if (!provider || typeof provider.request !== "function") {
      return Promise.reject(claimError(
        "No wallet was found in this browser. Claiming is " +
        "optional: your record stands on its own, and you can " +
        "claim it later from a browser with a wallet."));
    }
    var connectTimeoutMs =
      typeof opts.connectTimeoutMs === "number"
        ? opts.connectTimeoutMs : CONNECT_TIMEOUT_MS;
    var signTimeoutMs =
      typeof opts.signTimeoutMs === "number"
        ? opts.signTimeoutMs : SIGN_TIMEOUT_MS;
    var wallet = null;
    return walletCall(provider, {method: "eth_requestAccounts"},
        connectTimeoutMs,
        "Your wallet did not answer the connection request. " +
        "If a wallet window is open, finish or close it " +
        "there. Nothing was signed, and nothing was claimed. " +
        "Then try again.")
      .then(function (accounts) {
        wallet = accounts && accounts[0];
        if (!validWallet(wallet)) {
          throw claimError(
            "The wallet did not share an account to claim with.");
        }
      }, function (err) {
        if (err && err.isClaimError) throw err;
        if (isRejection(err)) throw rejectionError("connect");
        if (isPending(err)) throw pendingError("connect");
        throw claimError(
          "Your wallet did not answer the connection request. " +
          "Nothing was signed, and nothing was claimed. Please " +
          "unlock your wallet, then try again.");
      })
      .then(function () {
        return postJson(opts.fetchFn,
          challengeUrl(opts.apiBase, opts.recordId),
          {email: opts.email, wallet_address: wallet});
      })
      .then(function (res) {
        if (res.status === 404) {
          throw claimError(
            "That email does not match this registration. Use " +
            "the address you registered with.", 404);
        }
        if (res.status === 429) {
          throw claimError(
            "Too many tries for now. Please wait, then try again.",
            429);
        }
        if (res.status === 503) {
          throw claimError(
            "Wallet claiming is not open on this service yet. " +
            "Your record stands on its own without a claim.", 503);
        }
        if (!res.ok || !res.body || !res.body.challenge ||
            !res.body.challenge.message) {
          throw claimError(
            "The claim could not be started. Nothing was signed, " +
            "and nothing was claimed. Please try again.");
        }
        var challenge = res.body.challenge;
        if (typeof opts.onStatement === "function") {
          opts.onStatement(challenge.message, challenge);
        }
        /* The challenge is tied to the account that connected.
         * If the person switched accounts in the wallet since
         * connecting, that account cannot sign this challenge:
         * say so in plain words instead of letting the wallet
         * or the API fail in technical ones. A wallet that
         * cannot answer eth_accounts skips the check: the
         * signature itself is still verified by the API.
         * No network switch is asked for: signing a message
         * does not depend on the network the wallet is on, and
         * the API checks the chain named inside the signed
         * statement itself. */
        var recheck = Promise.resolve(null);
        try {
          recheck = provider.request({method: "eth_accounts"});
        } catch (e) { /* the check below treats this as no answer */ }
        return Promise.resolve(recheck).then(function (now) {
          var current = now && now[0];
          if (validWallet(current) &&
              current.toLowerCase() !== wallet.toLowerCase()) {
            throw claimError(
              "Your wallet is now using a different account. " +
              "The claim was started for " +
              shortenWallet(wallet) + ". Switch back to that " +
              "account in your wallet, then try again. Nothing " +
              "was signed, and nothing was claimed.");
          }
        }, function () { /* no answer: the signature decides */ })
        .then(function () {
          return walletCall(provider, {
            method: "personal_sign",
            params: [challenge.message, wallet]
          }, signTimeoutMs,
            "Your wallet did not answer the signing request. " +
            "If a wallet window is open, finish or close it " +
            "there. Nothing was claimed. Then try again.");
        }, function (err) { throw err; })
        .then(function (signature) {
          return postJson(opts.fetchFn,
            verifyUrl(opts.apiBase, opts.recordId),
            {email: opts.email,
             challenge_id: challenge.challenge_id,
             message: challenge.message,
             signature: signature});
        }, function (err) {
          if (err && err.isClaimError) throw err;
          if (isRejection(err)) throw rejectionError("sign");
          if (isPending(err)) throw pendingError("sign");
          throw claimError(
            "Your wallet did not complete the signing request. " +
            "Nothing was claimed. Please try again.");
        });
      })
      .then(function (res) {
        if (!res.ok || !res.body || !res.body.claim) {
          var words = verifyProblemWords(
            res.body && res.body.detail);
          throw claimError(
            words ||
            "The claim did not go through. Nothing was claimed. " +
            "Please try again.", res.status);
        }
        return {claim: res.body.claim,
                created: res.body.created !== false,
                wallet: res.body.wallet_claimed_by || wallet};
      })
      .catch(function (err) {
        if (err && err.isClaimError) throw err;
        throw claimError(
          "The claim service did not answer. Nothing was " +
          "claimed. Please try again.");
      });
  }

  var api = {
    BOUNDARY: BOUNDARY,
    CONNECT_TIMEOUT_MS: CONNECT_TIMEOUT_MS,
    SIGN_TIMEOUT_MS: SIGN_TIMEOUT_MS,
    shortenWallet: shortenWallet,
    validWallet: validWallet,
    challengeUrl: challengeUrl,
    verifyUrl: verifyUrl,
    stateUrl: stateUrl,
    fetchClaimState: fetchClaimState,
    runClaimFlow: runClaimFlow,
    DISCOVERY_WAIT_MS: DISCOVERY_WAIT_MS,
    selectProvider: selectProvider,
    discoverProvider: discoverProvider
  };

  if (typeof module !== "undefined" && module.exports) {
    module.exports = api;
  }
  global.NPCWalletClaim = api;
})(typeof window !== "undefined" ? window : globalThis);
