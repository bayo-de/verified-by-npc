/* Unit tests for dashboard/wallet_claim.js (the record wallet
 * claim flow).
 *
 * Run: node --test dashboard/tests/wallet_claim.test.js
 *
 * The flow is driven against a fake injected wallet provider and a
 * fake fetch that plays the API's part, so the exact calls the page
 * makes are pinned: connect, challenge, show the statement, sign
 * the message (personal_sign only: no transaction, no approval),
 * verify, and the claim state read. Failure words are pinned too.
 */
"use strict";

const test = require("node:test");
const assert = require("node:assert");
const path = require("node:path");

const WC = require(path.join(__dirname, "..", "wallet_claim.js"));

const WALLET = "0x7E5F4552091A69125d5DfCb7b8C2659029395Bdf";
const MESSAGE = "api.npclabs.xyz wants you to sign in with your " +
  "Ethereum account:\n" + WALLET + "\n\nClaim Verified by NPC " +
  "record reg_abc. Record fingerprint: sha256:ab12. Signing " +
  "proves you control this wallet and claim this exact record.";

function fakeProvider(accounts, overrides) {
  const calls = [];
  const o = overrides || {};
  return {
    calls,
    request: async ({method, params}) => {
      calls.push({method, params});
      if (o[method]) return o[method](params);
      if (method === "eth_requestAccounts") {
        return accounts === undefined ? [WALLET] : accounts;
      }
      if (method === "eth_accounts") {
        return accounts === undefined ? [WALLET] : accounts;
      }
      if (method === "personal_sign") return "0xsignature";
      throw new Error("unexpected method " + method);
    }
  };
}

function rejection() {
  const err = new Error("User rejected the request.");
  err.code = 4001;
  return err;
}

function pending() {
  const err = new Error("Request of type 'wallet_request' " +
    "already pending for origin https://verify.example. " +
    "Please wait.");
  err.code = -32002;
  return err;
}

function jsonResponse(status, body) {
  return {
    ok: status >= 200 && status < 300,
    status,
    json: async () => body
  };
}

function fakeFetch(handler) {
  const calls = [];
  const fn = async (url, init) => {
    calls.push({url, init});
    return handler(url, init);
  };
  fn.calls = calls;
  return fn;
}

function happyFetch(claimOverrides) {
  return fakeFetch(async (url, init) => {
    if (url.endsWith("/wallet-claim/challenge")) {
      const body = JSON.parse(init.body);
      assert.strictEqual(body.email, "owner@example.com");
      assert.strictEqual(body.wallet_address, WALLET);
      return jsonResponse(201, {challenge: {
        challenge_id: "lchg_1", message: MESSAGE}});
    }
    if (url.endsWith("/wallet-claim/verify")) {
      const body = JSON.parse(init.body);
      assert.strictEqual(body.challenge_id, "lchg_1");
      assert.strictEqual(body.message, MESSAGE);
      assert.strictEqual(body.signature, "0xsignature");
      return jsonResponse(201, Object.assign({
        claim: {record_id: "wclaim_1",
                record_type: "npc.wallet.record_claim"},
        created: true, wallet_claimed_by: WALLET
      }, claimOverrides || {}));
    }
    throw new Error("unexpected url " + url);
  });
}

test("shortenWallet keeps the edges", () => {
  assert.strictEqual(WC.shortenWallet(WALLET), "0x7E5F...5Bdf");
  assert.strictEqual(WC.shortenWallet(""), "");
  assert.strictEqual(WC.shortenWallet(null), "");
});

test("urls target the claim routes", () => {
  assert.strictEqual(
    WC.challengeUrl("https://api.example/", "reg a"),
    "https://api.example/v1/records/reg%20a/wallet-claim/challenge");
  assert.strictEqual(
    WC.verifyUrl("https://api.example", "reg_abc"),
    "https://api.example/v1/records/reg_abc/wallet-claim/verify");
  assert.strictEqual(
    WC.stateUrl("https://api.example", "reg_abc"),
    "https://api.example/v1/records/reg_abc/wallet-claim");
});

test("happy path: connect, challenge, statement shown, sign, claim",
  async () => {
    const provider = fakeProvider();
    const fetchFn = happyFetch();
    const seen = [];
    const out = await WC.runClaimFlow({
      provider, fetchFn, apiBase: "https://api.example",
      recordId: "reg_abc", email: "owner@example.com",
      onStatement: (message) => seen.push(message)
    });
    assert.strictEqual(out.wallet, WALLET);
    assert.strictEqual(out.created, true);
    assert.strictEqual(out.claim.record_id, "wclaim_1");
    // the exact statement was shown before the sign request
    assert.deepStrictEqual(seen, [MESSAGE]);
    // the provider saw exactly three calls: connect, the
    // account recheck, then a message signature. No transaction,
    // no approval, nothing else.
    assert.deepStrictEqual(
      provider.calls.map((c) => c.method),
      ["eth_requestAccounts", "eth_accounts", "personal_sign"]);
    assert.deepStrictEqual(provider.calls[2].params,
      [MESSAGE, WALLET]);
  });

test("user closes the connect request: plain words, no fetch",
  async () => {
    const provider = fakeProvider(undefined, {
      eth_requestAccounts: async () => { throw rejection(); }
    });
    const fetchFn = happyFetch();
    await assert.rejects(
      WC.runClaimFlow({
        provider, fetchFn, apiBase: "https://api.example",
        recordId: "reg_abc", email: "owner@example.com"
      }),
      /closed the wallet connection request/);
    assert.strictEqual(fetchFn.calls.length, 0);
  });

test("user closes the signing request: plain words, no verify",
  async () => {
    const provider = fakeProvider(undefined, {
      personal_sign: async () => { throw rejection(); }
    });
    const fetchFn = happyFetch();
    await assert.rejects(
      WC.runClaimFlow({
        provider, fetchFn, apiBase: "https://api.example",
        recordId: "reg_abc", email: "owner@example.com"
      }),
      /closed the signing request/);
    // the challenge was fetched, the verify call was not made
    assert.strictEqual(fetchFn.calls.length, 1);
    assert.ok(fetchFn.calls[0].url.endsWith("/challenge"));
  });

test("account switched after connect: named, nothing signed",
  async () => {
    const OTHER = "0x" + "1".repeat(40);
    const provider = fakeProvider(undefined, {
      eth_accounts: async () => [OTHER]
    });
    const fetchFn = happyFetch();
    await assert.rejects(
      WC.runClaimFlow({
        provider, fetchFn, apiBase: "https://api.example",
        recordId: "reg_abc", email: "owner@example.com"
      }),
      /different account/);
    assert.deepStrictEqual(
      provider.calls.map((c) => c.method),
      ["eth_requestAccounts", "eth_accounts"]);
  });

test("expired challenge at verify: fresh statement words",
  async () => {
    const provider = fakeProvider();
    const fetchFn = fakeFetch(async (url) => {
      if (url.endsWith("/wallet-claim/challenge")) {
        return jsonResponse(201, {challenge: {
          challenge_id: "lchg_1", message: MESSAGE}});
      }
      return jsonResponse(422, {
        detail: "this claim challenge has expired"});
    });
    await assert.rejects(
      WC.runClaimFlow({
        provider, fetchFn, apiBase: "https://api.example",
        recordId: "reg_abc", email: "owner@example.com"
      }),
      /signing window has closed/);
  });

test("no wallet in the browser: plain words, no fetch", async () => {
  const fetchFn = happyFetch();
  await assert.rejects(
    WC.runClaimFlow({
      provider: null, fetchFn, apiBase: "https://api.example",
      recordId: "reg_abc", email: "owner@example.com"
    }),
    /No wallet was found in this browser/);
  assert.strictEqual(fetchFn.calls.length, 0);
});

test("wrong email: the 404 becomes the matching words", async () => {
  const provider = fakeProvider();
  const fetchFn = fakeFetch(async () =>
    jsonResponse(404, {detail: "unknown"}));
  await assert.rejects(
    WC.runClaimFlow({
      provider, fetchFn, apiBase: "https://api.example",
      recordId: "reg_abc", email: "other@example.com"
    }),
    /does not match this registration/);
  // nothing was signed
  assert.deepStrictEqual(
    provider.calls.map((c) => c.method), ["eth_requestAccounts"]);
});

test("flag off: the 503 says claiming is not open yet", async () => {
  const provider = fakeProvider();
  const fetchFn = fakeFetch(async () =>
    jsonResponse(503, {detail: "not enabled"}));
  await assert.rejects(
    WC.runClaimFlow({
      provider, fetchFn, apiBase: "https://api.example",
      recordId: "reg_abc", email: "owner@example.com"
    }),
    /not open on this service yet/);
});

test("wallet never answers the connection request: the wait " +
  "ends with plain words", async () => {
    // A provider promise that never settles is the dead-button
    // failure: the wallet's window sat out of sight and the page
    // used to wait forever. The flow must give up waiting, say
    // what happened, and leave the page able to retry.
    const provider = fakeProvider(undefined, {
      eth_requestAccounts: () => new Promise(() => {})
    });
    const fetchFn = happyFetch();
    await assert.rejects(
      WC.runClaimFlow({
        provider, fetchFn, apiBase: "https://api.example",
        recordId: "reg_abc", email: "owner@example.com",
        connectTimeoutMs: 25
      }),
      /did not answer the connection request/);
    assert.strictEqual(fetchFn.calls.length, 0);
  });

test("wallet never answers the signing request: the wait " +
  "ends with plain words", async () => {
    const provider = fakeProvider(undefined, {
      personal_sign: () => new Promise(() => {})
    });
    const fetchFn = happyFetch();
    await assert.rejects(
      WC.runClaimFlow({
        provider, fetchFn, apiBase: "https://api.example",
        recordId: "reg_abc", email: "owner@example.com",
        signTimeoutMs: 25
      }),
      /did not answer the signing request/);
    // the challenge was fetched, the verify call was not made
    assert.strictEqual(fetchFn.calls.length, 1);
    assert.ok(fetchFn.calls[0].url.endsWith("/challenge"));
  });

test("a request already open in the wallet at connect: its " +
  "own words", async () => {
    const provider = fakeProvider(undefined, {
      eth_requestAccounts: async () => { throw pending(); }
    });
    const fetchFn = happyFetch();
    await assert.rejects(
      WC.runClaimFlow({
        provider, fetchFn, apiBase: "https://api.example",
        recordId: "reg_abc", email: "owner@example.com"
      }),
      /already has a request open/);
    assert.strictEqual(fetchFn.calls.length, 0);
  });

test("a request already open in the wallet at signing: its " +
  "own words", async () => {
    const provider = fakeProvider(undefined, {
      personal_sign: async () => { throw pending(); }
    });
    const fetchFn = happyFetch();
    await assert.rejects(
      WC.runClaimFlow({
        provider, fetchFn, apiBase: "https://api.example",
        recordId: "reg_abc", email: "owner@example.com"
      }),
      /already has a request open/);
    assert.strictEqual(fetchFn.calls.length, 1);
  });

test("fetchClaimState reads claimed and unclaimed states",
  async () => {
    const claimed = await WC.fetchClaimState({
      fetchFn: fakeFetch(async () => jsonResponse(200, {
        claimed: true, wallet_claimed_by: WALLET, claim_count: 1
      })),
      apiBase: "https://api.example", recordId: "reg_abc"
    });
    assert.strictEqual(claimed.wallet_claimed_by, WALLET);
    const off = await WC.fetchClaimState({
      fetchFn: fakeFetch(async () => jsonResponse(503, {})),
      apiBase: "https://api.example", recordId: "reg_abc"
    });
    assert.strictEqual(off, null);
    const down = await WC.fetchClaimState({
      fetchFn: async () => { throw new Error("offline"); },
      apiBase: "https://api.example", recordId: "reg_abc"
    });
    assert.strictEqual(down, null);
});

test("the boundary copy never words a claim as verification", () => {
  assert.match(WC.BOUNDARY, /Verification is separate/);
  assert.match(WC.BOUNDARY, /does not change a record's status/);
});

/* Provider discovery (EIP-6963): the fixed choice among the
 * browser's wallets, driven against a fake event target whose
 * wallets announce themselves when asked, the way real wallets
 * answer eip6963:requestProvider. */

function fakeEventTarget() {
  const listeners = {};
  return {
    addEventListener(type, fn) {
      (listeners[type] = listeners[type] || []).push(fn);
    },
    removeEventListener(type, fn) {
      const arr = listeners[type] || [];
      const i = arr.indexOf(fn);
      if (i !== -1) arr.splice(i, 1);
    },
    dispatchEvent(event) {
      for (const fn of (listeners[event.type] || []).slice()) {
        fn(event);
      }
      return true;
    }
  };
}

function announcingWallet(target, info, provider) {
  target.addEventListener("eip6963:requestProvider", () => {
    target.dispatchEvent({
      type: "eip6963:announceProvider",
      detail: {info, provider}
    });
  });
}

test("discovery prefers MetaMask among announced wallets",
  async () => {
    const target = fakeEventTarget();
    const other = fakeProvider();
    const metamask = fakeProvider();
    announcingWallet(target,
      {name: "Phantom", rdns: "app.phantom"}, other);
    announcingWallet(target,
      {name: "MetaMask", rdns: "io.metamask"}, metamask);
    const found = await WC.discoverProvider({events: target}, 30);
    assert.strictEqual(found.provider, metamask);
    assert.strictEqual(found.walletName, "MetaMask");
  });

test("discovery recognizes MetaMask by its rdns alone",
  async () => {
    const target = fakeEventTarget();
    const other = fakeProvider();
    const metamask = fakeProvider();
    announcingWallet(target, {name: "Wallet A", rdns: "com.a"},
      other);
    announcingWallet(target, {name: "Wallet B", rdns: "io.metamask"},
      metamask);
    const found = await WC.discoverProvider({events: target}, 30);
    assert.strictEqual(found.provider, metamask);
    assert.strictEqual(found.walletName, "MetaMask");
  });

test("discovery uses a lone announced wallet that is not " +
  "MetaMask, ahead of the injected provider", async () => {
    const target = fakeEventTarget();
    const rainbow = fakeProvider();
    announcingWallet(target,
      {name: "Rainbow", rdns: "me.rainbow"}, rainbow);
    const found = await WC.discoverProvider(
      {events: target, ethereum: fakeProvider()}, 30);
    assert.strictEqual(found.provider, rainbow);
    assert.strictEqual(found.walletName, "Rainbow");
  });

test("discovery falls back to window.ethereum when nothing " +
  "announces", async () => {
    const target = fakeEventTarget();
    const injected = fakeProvider();
    const found = await WC.discoverProvider(
      {events: target, ethereum: injected}, 30);
    assert.strictEqual(found.provider, injected);
    assert.strictEqual(found.walletName, null);
  });

test("discovery picks MetaMask out of the injected provider " +
  "list", async () => {
    const target = fakeEventTarget();
    const first = fakeProvider();
    const metamask = fakeProvider();
    metamask.isMetaMask = true;
    const injected = fakeProvider();
    injected.providers = [first, metamask];
    const found = await WC.discoverProvider(
      {events: target, ethereum: injected}, 30);
    assert.strictEqual(found.provider, metamask);
    assert.strictEqual(found.walletName, "MetaMask");
  });

test("discovery finds no wallet in an empty browser", async () => {
  const target = fakeEventTarget();
  const found = await WC.discoverProvider({events: target}, 30);
  assert.strictEqual(found, null);
});
