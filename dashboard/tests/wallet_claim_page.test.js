/* Page-level tests for the wallet claim flow (Node + jsdom).
 *
 * Run: node --test dashboard/tests/wallet_claim_page.test.js
 * (needs the jsdom package and python3; both tests skip cleanly
 * when jsdom is not installed.)
 *
 * The pages under test are the real rendered pages, produced by
 * tests/render_fixtures.py: the server-rendered Search result for
 * a registered record, and the Verify yours page. The wallet is a
 * fake injected provider and fetch is stubbed to the API's claim
 * contract, so the whole connect, challenge, sign, verify walk is
 * exercised in the DOM the visitor actually gets.
 */
"use strict";

const test = require("node:test");
const assert = require("node:assert");
const fs = require("node:fs");
const os = require("node:os");
const path = require("node:path");
const { execFileSync } = require("node:child_process");

let JSDOM = null;
try { ({ JSDOM } = require("jsdom")); } catch (e) { /* skip */ }

const WALLET = "0x7E5F4552091A69125d5DfCb7b8C2659029395Bdf";
const MESSAGE = "api.npclabs.xyz wants you to sign in with your " +
  "Ethereum account:\n" + WALLET + "\n\nClaim Verified by NPC " +
  "record. Signing proves you control this wallet.";

let fixtures = null;
function loadFixtures() {
  if (fixtures) return fixtures;
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), "npc-pages-"));
  execFileSync("python3", [
    path.join(__dirname, "render_fixtures.py"), dir
  ], { stdio: "pipe" });
  fixtures = {
    dir,
    recordId: fs.readFileSync(path.join(dir, "record_id.txt"), "utf8").trim(),
    read: (name) => fs.readFileSync(path.join(dir, name), "utf8")
  };
  return fixtures;
}

function jsonRes(status, body) {
  return { ok: status >= 200 && status < 300, status,
           json: async () => body };
}

function claimFetch(calls) {
  return async (url, init) => {
    calls.push({ url, method: (init && init.method) || "GET" });
    if (url.endsWith("/wallet-claim/challenge")) {
      return jsonRes(201, { challenge: {
        challenge_id: "lchg_1", message: MESSAGE } });
    }
    if (url.endsWith("/wallet-claim/verify")) {
      return jsonRes(201, { claim: {
        record_id: "wclaim_1", claimed_at: "2026-11-23T00:01:00Z" },
        created: true, wallet_claimed_by: WALLET });
    }
    if (url.endsWith("/wallet-claim")) {
      return jsonRes(200, { claimed: false, wallet_claimed_by: null,
                            claim_count: 0, claims: [] });
    }
    if (url.endsWith("/identity-panel")) {
      return jsonRes(200, { panel: { groups: [], not_current: [] } });
    }
    return jsonRes(200, {});
  };
}

function makeProvider(calls, rejectAt) {
  return { request: async ({ method, params }) => {
    calls.push({ method, params });
    if (rejectAt === method) {
      const err = new Error("User rejected the request.");
      err.code = 4001;
      throw err;
    }
    if (method === "eth_requestAccounts" ||
        method === "eth_accounts") return [WALLET];
    if (method === "personal_sign") return "0xsignature";
    throw new Error("unexpected method " + method);
  } };
}

function loadPage(html, opts) {
  const fetchCalls = [];
  const providerCalls = [];
  const dom = new JSDOM(html, {
    url: "https://verify.example/search?id=x",
    runScripts: "dangerously",
    pretendToBeVisual: true,
    beforeParse(window) {
      window.fetch = claimFetch(fetchCalls);
      if (!opts.noWallet) {
        window.ethereum = makeProvider(providerCalls, opts.rejectAt);
      }
      window.HTMLElement.prototype.scrollIntoView = function () {};
    }
  });
  return { dom, fetchCalls, providerCalls };
}

const sleep = (ms) => new Promise((r) => setTimeout(r, ms));

test("server-rendered record page: connect, sign, claimed",
  { skip: !JSDOM }, async () => {
    const fx = loadFixtures();
    const { dom, providerCalls } = loadPage(fx.read("record.html"), {});
    await sleep(400);
    const doc = dom.window.document;
    const form = doc.querySelector(".npc-claim-form");
    assert.ok(form, "claim form is offered on the record page");
    const button = form.querySelector("button");
    assert.match(button.textContent, /Connect wallet/);
    form.elements["email"].value = "claim@example.com";
    form.dispatchEvent(
      new dom.window.Event("submit", { bubbles: true, cancelable: true }));
    await sleep(400);
    const box = doc.querySelector(".npc-wallet-claim");
    assert.match(box.textContent, /was claimed by wallet/);
    assert.deepStrictEqual(
      providerCalls.map((c) => c.method),
      ["eth_requestAccounts", "eth_accounts", "personal_sign"]);
  });

test("server-rendered record page with no wallet: guidance, no form",
  { skip: !JSDOM }, async () => {
    const fx = loadFixtures();
    const { dom } = loadPage(fx.read("record.html"), { noWallet: true });
    await sleep(400);
    const doc = dom.window.document;
    const box = doc.querySelector(".npc-wallet-claim");
    assert.ok(box, "claim section still shows");
    assert.match(box.textContent, /No wallet was found in this browser/);
    assert.match(box.textContent, /MetaMask/);
    assert.strictEqual(doc.querySelector(".npc-claim-form"), null);
  });

test("server-rendered record page: signing rejected in plain words",
  { skip: !JSDOM }, async () => {
    const fx = loadFixtures();
    const { dom } = loadPage(fx.read("record.html"),
                             { rejectAt: "personal_sign" });
    await sleep(400);
    const doc = dom.window.document;
    const form = doc.querySelector(".npc-claim-form");
    assert.ok(form, "claim form is offered");
    form.elements["email"].value = "claim@example.com";
    form.dispatchEvent(
      new dom.window.Event("submit", { bubbles: true, cancelable: true }));
    await sleep(400);
    const status = doc.querySelector(".npc-claim-status");
    assert.match(status.textContent, /closed the signing request/);
  });

/* A browser holding two wallets: the injected window.ethereum
 * belongs to a wallet that would answer, and MetaMask announces
 * itself the EIP-6963 way. The claim must run through MetaMask,
 * the injected provider must never be called, and the status
 * line must name MetaMask so the person knows where to look.
 * MetaMask's answers are slowed so the status can be read
 * mid-flight. */
function loadMultiWalletPage(html) {
  const fetchCalls = [];
  const mmCalls = [];
  const injectedCalls = [];
  const dom = new JSDOM(html, {
    url: "https://verify.example/search?id=x",
    runScripts: "dangerously",
    pretendToBeVisual: true,
    beforeParse(window) {
      window.fetch = claimFetch(fetchCalls);
      window.ethereum = { request: async ({ method }) => {
        injectedCalls.push(method);
        if (method === "eth_requestAccounts" ||
            method === "eth_accounts") return [WALLET];
        if (method === "personal_sign") return "0xsignature";
        throw new Error("unexpected method " + method);
      } };
      const mm = { request: async ({ method }) => {
        await sleep(600);
        mmCalls.push(method);
        if (method === "eth_requestAccounts" ||
            method === "eth_accounts") return [WALLET];
        if (method === "personal_sign") return "0xsignature";
        throw new Error("unexpected method " + method);
      } };
      window.addEventListener("eip6963:requestProvider", () => {
        window.dispatchEvent(new window.CustomEvent(
          "eip6963:announceProvider", {
            detail: {
              info: { uuid: "mm-1", name: "MetaMask",
                      rdns: "io.metamask" },
              provider: mm
            }
          }));
      });
      window.HTMLElement.prototype.scrollIntoView = function () {};
    }
  });
  return { dom, mmCalls, injectedCalls };
}

test("record page with two wallets: MetaMask is chosen and named",
  { skip: !JSDOM }, async () => {
    const fx = loadFixtures();
    const { dom, mmCalls, injectedCalls } =
      loadMultiWalletPage(fx.read("record.html"));
    await sleep(400);
    const doc = dom.window.document;
    const form = doc.querySelector(".npc-claim-form");
    assert.ok(form, "claim form is offered on the record page");
    form.elements["email"].value = "claim@example.com";
    form.dispatchEvent(
      new dom.window.Event("submit", { bubbles: true, cancelable: true }));
    // Discovery takes a short listen, then the slowed connect
    // holds the connecting line, which names the wallet.
    await sleep(450);
    const status = doc.querySelector(".npc-claim-status");
    assert.match(status.textContent, /Connecting to MetaMask/);
    // The slowed signing request holds the statement line,
    // which names the wallet too.
    await sleep(650);
    assert.match(status.textContent,
                 /MetaMask is showing this statement/);
    await sleep(1400);
    const box = doc.querySelector(".npc-wallet-claim");
    assert.match(box.textContent, /was claimed by wallet/);
    assert.deepStrictEqual(mmCalls,
      ["eth_requestAccounts", "eth_accounts", "personal_sign"]);
    assert.deepStrictEqual(injectedCalls, []);
  });

test("Verify yours page defines the claim box builder",
  { skip: !JSDOM }, async () => {
    const fx = loadFixtures();
    const { dom } = loadPage(fx.read("verify.html"), {});
    await sleep(200);
    assert.strictEqual(
      typeof dom.window.npcWalletClaimBox, "function",
      "npcWalletClaimBox must exist on the Verify yours page");
    const box = dom.window.npcWalletClaimBox("reg_abc",
                                             "https://api.example");
    dom.window.document.body.appendChild(box);
    await sleep(400);
    assert.ok(box.querySelector(".npc-claim-form"),
              "the built box wires up its claim form");
  });
