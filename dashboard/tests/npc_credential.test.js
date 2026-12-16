/* Unit tests for dashboard/npc_credential.js (the .npc exporter).
 *
 * Run: node --test dashboard/tests/npc_credential.test.js
 * (from the repo root, or anywhere: paths resolve from this file.)
 *
 * Covers: the incremental SHA-256 against published vectors and
 * against node:crypto on chunked random inputs, kind inference,
 * file naming, and the npc/1.0 envelope shape, including the null
 * attestation and anchor of a fresh registration.
 */
"use strict";

const test = require("node:test");
const assert = require("node:assert");
const crypto = require("node:crypto");
const path = require("node:path");

const NPC = require(path.join(__dirname, "..", "npc_credential.js"));

function hashWith(chunks) {
  const h = new NPC.Sha256();
  for (const c of chunks) h.update(c);
  return h.digestHex();
}

function chunked(buf, size) {
  const out = [];
  for (let i = 0; i < buf.length; i += size) {
    out.push(buf.subarray(i, i + size));
  }
  if (buf.length === 0) out.push(new Uint8Array(0));
  return out;
}

test("sha256: published vectors", () => {
  const enc = new TextEncoder();
  assert.strictEqual(
    hashWith([enc.encode("")]),
    "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855");
  assert.strictEqual(
    hashWith([enc.encode("abc")]),
    "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad");
  assert.strictEqual(
    hashWith([enc.encode("abcdbcdecdefdefgefghfghighijhijkijkljklm" +
                         "klmnlmnomnopnopq")]),
    "248d6a61d20638b8e5c026930c3e6039a33ce45964ff2167f6ecedd419db06c1");
  assert.strictEqual(
    hashWith(chunked(new Uint8Array(1000000).fill(0x61), 65536)),
    "cdc76e5c9914fb9281a1c7e284d73e67f1809a48a497200e046d39ccc7112cd0");
});

test("sha256: matches node:crypto on random data, odd chunk sizes", () => {
  for (const size of [0, 1, 55, 56, 63, 64, 65, 119, 120, 1000]) {
    const buf = crypto.randomBytes(size);
    const want = crypto.createHash("sha256").update(buf).digest("hex");
    for (const step of [1, 7, 63, 64, 65, 8192]) {
      assert.strictEqual(hashWith(chunked(buf, step)), want,
        `size=${size} step=${step}`);
    }
  }
  const big = crypto.randomBytes(1048576 + 12345);
  const want = crypto.createHash("sha256").update(big).digest("hex");
  assert.strictEqual(hashWith(chunked(big, 65536)), want);
  assert.strictEqual(hashWith(chunked(big, 8388608)), want);
});

test("inferKind: mime first, extension fallback, document as text", () => {
  assert.strictEqual(NPC.inferKind("photo.bin", "image/png"), "image");
  assert.strictEqual(NPC.inferKind("song.bin", "audio/mpeg"), "audio");
  assert.strictEqual(NPC.inferKind("clip.bin", "video/mp4"), "video");
  assert.strictEqual(NPC.inferKind("paper.pdf", "application/pdf"), "text");
  assert.strictEqual(NPC.inferKind("notes.txt", ""), "text");
  assert.strictEqual(NPC.inferKind("track.flac", ""), "audio");
  assert.strictEqual(NPC.inferKind("cover.webp", ""), "image");
  assert.strictEqual(NPC.inferKind("movie.mkv", ""), "video");
  assert.strictEqual(NPC.inferKind("mystery.zzz", ""), "other");
  assert.strictEqual(NPC.inferKind("noext", ""), "other");
});

test("slugify and credentialFilename", () => {
  assert.strictEqual(NPC.slugify("One Light (Final) v2!"),
    "one-light-final-v2");
  assert.strictEqual(NPC.slugify("   "), "npc-record");
  assert.strictEqual(NPC.slugify("Café del Mar"), "caf-del-mar");
  assert.strictEqual(
    NPC.credentialFilename("One Light",
      "50d617d6635f715f417554154a6ba95092cd40cdb85970ec4617239ed7e468b7"),
    "one-light-50d617d6635f.npc");
  assert.strictEqual(
    NPC.credentialFilename("One Light", "sha256:50d617d6635f715f"),
    "one-light-50d617d6635f.npc");
});

const RECORD = {
  record_type: "npc.registry.content_registration",
  record_id: "reg_0123456789abcdef01234567",
  kind: "content",
  status: "registered_checks_pending",
  status_label: "registered, checks pending",
  title: "One Light",
  content_kind: "image",
  locator: "sha256:50d617d6635f715f417554154a6ba95092cd40cdb859" +
           "70ec4617239ed7e468b7",
  locator_kind: "hash",
  creator_name: "B-BLO (Bayode Okusanya and Biblo)",
  registered_at: "2026-11-01T14:14:00Z",
  checks_run: [{check: "content_hash", status: "provided_by_creator",
                detail: "The creator provided this content hash."}],
  checks_not_run: [{check: "human_review",
                    reason: "A person has not reviewed this yet."}],
  key_id: "issuer_test_1",
  signature: "dGVzdHNpZ25hdHVyZQ=="
};

test("buildCredential: envelope shape for a fresh registration", () => {
  const env = NPC.buildCredential({
    record: RECORD,
    siteBase: "https://verify.npclabs.xyz",
    issuedAt: "2026-11-01T15:00:00.000Z"
  });
  assert.strictEqual(env.spec, "npc/1.0");
  assert.strictEqual(env.issuer, "did:web:npclabs.xyz");
  assert.deepStrictEqual(env.type,
    ["VerifiableCredential", "NPCContentRegistration"]);
  assert.ok(Array.isArray(env["@context"]));
  assert.strictEqual(env.issuedAt, "2026-11-01T15:00:00.000Z");
  assert.strictEqual(env.subject.contentSha256,
    "sha256:50d617d6635f715f417554154a6ba95092cd40cdb859" +
    "70ec4617239ed7e468b7");
  assert.strictEqual(env.subject.kind, "image");
  assert.strictEqual(env.subject.title, "One Light");
  assert.strictEqual(env.subject.creatorName,
    "B-BLO (Bayode Okusanya and Biblo)");
  assert.strictEqual(env.registration.recordId, RECORD.record_id);
  assert.strictEqual(env.registration.recordUrl,
    "https://verify.npclabs.xyz/search?id=" + RECORD.record_id);
  // the signed record rides verbatim, same object content
  assert.deepStrictEqual(env.registration.record, RECORD);
  // a fresh registration has neither attestation nor anchor yet
  assert.strictEqual(env.attestation, null);
  assert.strictEqual(env.anchor, null);
  // the summary is plain words and carries the honest standing
  assert.ok(env.summary.includes("registered, checks pending"));
  assert.ok(env.summary.includes("Verification is a separate step"));
  assert.ok(!env.summary.includes("—"), "no em dashes");
});

test("buildCredential: explicit recordUrl and contentSha256 win", () => {
  const env = NPC.buildCredential({
    record: RECORD,
    recordUrl: "http://127.0.0.1:8790/search?id=" + RECORD.record_id,
    contentSha256: "ab".repeat(32),
    issuedAt: "2026-11-01T15:00:00.000Z"
  });
  assert.strictEqual(env.registration.recordUrl,
    "http://127.0.0.1:8790/search?id=" + RECORD.record_id);
  assert.strictEqual(env.subject.contentSha256,
    "sha256:" + "ab".repeat(32));
});

test("buildCredential: anchored section maps, pending does not", () => {
  const anchored = NPC.buildCredential({
    record: RECORD,
    issuedAt: "2026-11-01T15:00:00.000Z",
    anchorSection: {
      status: "anchored", chain: "base", chain_id: 8453,
      batch_id: "anchor_f385ab44d4f70ef3",
      merkle_root: "8867ce8e", tx_hash: "0x1428",
      proof: [{side: "left", hash: "abcd"}],
      block_number: 53308536, block_timestamp: "2026-10-30T00:00:00Z"
    }
  });
  assert.deepStrictEqual(anchored.anchor, {
    chain: "eip155:8453",
    batch: "anchor_f385ab44d4f70ef3",
    tx: "0x1428",
    merkleRoot: "8867ce8e",
    merkleProof: [{side: "left", hash: "abcd"}]
  });
  const pending = NPC.buildCredential({
    record: RECORD,
    issuedAt: "2026-11-01T15:00:00.000Z",
    anchorSection: {status: "not_anchored", chain: "base",
                    chain_id: 8453}
  });
  assert.strictEqual(pending.anchor, null);
});

test("buildCredential: attestation passes through when present", () => {
  const att = {id: "att_1", verdict: "verified", signature: "x"};
  const env = NPC.buildCredential({
    record: RECORD, attestation: att,
    issuedAt: "2026-11-01T15:00:00.000Z"
  });
  assert.deepStrictEqual(env.attestation, att);
});

test("buildCredential: refuses to build without a signed record", () => {
  assert.throws(() => NPC.buildCredential({}), /record is required/);
  assert.throws(() => NPC.buildCredential({record: {}}),
    /record is required/);
});

test("serialize: valid JSON, round trips through parse", () => {
  const env = NPC.buildCredential({
    record: RECORD, issuedAt: "2026-11-01T15:00:00.000Z"});
  const text = NPC.serialize(env);
  assert.deepStrictEqual(JSON.parse(text), env);
});
