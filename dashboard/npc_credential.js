/*
 * npc_credential.js: the .npc credential file (spec npc/1.0).
 *
 * One standalone module, no dependencies, shared by:
 *   - the Verify yours page on verify.npclabs.xyz (inlined into the
 *     page at render time; the site ships no external scripts),
 *   - Node tooling that mints .npc files in batch (the album rollout
 *     assets use the same code path as the page).
 *
 * A .npc file is a W3C Verifiable Credentials shaped JSON envelope.
 * It carries the signed NPC registration record verbatim, plus the
 * fields a holder needs to check the claim anywhere: the content
 * fingerprint (SHA-256), the record's public page, and, once they
 * exist, the attestation and the onchain anchor. Registration is
 * the signed starting record, not verification; the summary inside
 * the envelope says exactly that, in plain words.
 *
 * In the browser it lands on window.NPCCredential. Under Node it is
 * a CommonJS module (module.exports). Keep it free of DOM and fetch
 * calls: hashing feeds and envelope building only, so the exact
 * same bytes come out on the page and in batch tooling.
 */
(function (global) {
  "use strict";

  var SPEC = "npc/1.0";
  var ISSUER = "did:web:npclabs.xyz";
  var DEFAULT_SITE_BASE = "https://verify.npclabs.xyz";
  var ANCHOR_CHAIN = "eip155:8453";

  /* -- SHA-256 ----------------------------------------------------
   * Incremental SHA-256 in plain JavaScript. WebCrypto's digest is
   * one-shot: the whole file would have to sit in memory at once.
   * This hasher takes chunks of any size, so a page can read a file
   * slice by slice (a few MB at a time) and hash files of any size
   * at a steady, small memory footprint. Correctness is pinned by
   * the unit tests against published vectors and against Node's
   * crypto on chunked random inputs.
   */
  var K = [
    0x428a2f98, 0x71374491, 0xb5c0fbcf, 0xe9b5dba5, 0x3956c25b,
    0x59f111f1, 0x923f82a4, 0xab1c5ed5, 0xd807aa98, 0x12835b01,
    0x243185be, 0x550c7dc3, 0x72be5d74, 0x80deb1fe, 0x9bdc06a7,
    0xc19bf174, 0xe49b69c1, 0xefbe4786, 0x0fc19dc6, 0x240ca1cc,
    0x2de92c6f, 0x4a7484aa, 0x5cb0a9dc, 0x76f988da, 0x983e5152,
    0xa831c66d, 0xb00327c8, 0xbf597fc7, 0xc6e00bf3, 0xd5a79147,
    0x06ca6351, 0x14292967, 0x27b70a85, 0x2e1b2138, 0x4d2c6dfc,
    0x53380d13, 0x650a7354, 0x766a0abb, 0x81c2c92e, 0x92722c85,
    0xa2bfe8a1, 0xa81a664b, 0xc24b8b70, 0xc76c51a3, 0xd192e819,
    0xd6990624, 0xf40e3585, 0x106aa070, 0x19a4c116, 0x1e376c08,
    0x2748774c, 0x34b0bcb5, 0x391c0cb3, 0x4ed8aa4a, 0x5b9cca4f,
    0x682e6ff3, 0x748f82ee, 0x78a5636f, 0x84c87814, 0x8cc70208,
    0x90befffa, 0xa4506ceb, 0xbef9a3f7, 0xc67178f2
  ];

  function rotr(x, n) { return (x >>> n) | (x << (32 - n)); }

  function Sha256() {
    this._h = [0x6a09e667, 0xbb67ae85, 0x3c6ef372, 0xa54ff53a,
               0x510e527f, 0x9b05688c, 0x1f83d9ab, 0x5be0cd19];
    this._w = new Array(64);
    this._buf = new Uint8Array(64);
    this._bufLen = 0;
    this._len = 0;      // total bytes fed, for the length padding
    this._done = false;
  }

  Sha256.prototype._block = function (block, off) {
    var w = this._w;
    var i, t;
    for (i = 0; i < 16; i++) {
      var j = off + i * 4;
      w[i] = ((block[j] << 24) | (block[j + 1] << 16) |
              (block[j + 2] << 8) | block[j + 3]) | 0;
    }
    for (i = 16; i < 64; i++) {
      var x = w[i - 15], y = w[i - 2];
      var s0 = (rotr(x, 7) ^ rotr(x, 18) ^ (x >>> 3)) | 0;
      var s1 = (rotr(y, 17) ^ rotr(y, 19) ^ (y >>> 10)) | 0;
      w[i] = (w[i - 16] + s0 + w[i - 7] + s1) | 0;
    }
    var a = this._h[0], b = this._h[1], c = this._h[2], d = this._h[3];
    var e = this._h[4], f = this._h[5], g = this._h[6], h = this._h[7];
    for (t = 0; t < 64; t++) {
      var bs1 = (rotr(e, 6) ^ rotr(e, 11) ^ rotr(e, 25)) | 0;
      var ch = ((e & f) ^ (~e & g)) | 0;
      var t1 = (h + bs1 + ch + K[t] + w[t]) | 0;
      var bs0 = (rotr(a, 2) ^ rotr(a, 13) ^ rotr(a, 22)) | 0;
      var maj = ((a & b) ^ (a & c) ^ (b & c)) | 0;
      var t2 = (bs0 + maj) | 0;
      h = g; g = f; f = e; e = (d + t1) | 0;
      d = c; c = b; b = a; a = (t1 + t2) | 0;
    }
    var H = this._h;
    H[0] = (H[0] + a) | 0; H[1] = (H[1] + b) | 0;
    H[2] = (H[2] + c) | 0; H[3] = (H[3] + d) | 0;
    H[4] = (H[4] + e) | 0; H[5] = (H[5] + f) | 0;
    H[6] = (H[6] + g) | 0; H[7] = (H[7] + h) | 0;
  };

  Sha256.prototype.update = function (chunk) {
    if (this._done) throw new Error("sha256: update after digest");
    if (!(chunk instanceof Uint8Array)) chunk = new Uint8Array(chunk);
    this._len += chunk.length;
    var i = 0;
    if (this._bufLen) {
      var take = Math.min(64 - this._bufLen, chunk.length);
      this._buf.set(chunk.subarray(0, take), this._bufLen);
      this._bufLen += take;
      i = take;
      if (this._bufLen === 64) {
        this._block(this._buf, 0);
        this._bufLen = 0;
      }
    }
    for (; i + 64 <= chunk.length; i += 64) this._block(chunk, i);
    if (i < chunk.length) {
      this._buf.set(chunk.subarray(i), 0);
      this._bufLen = chunk.length - i;
    }
    return this;
  };

  Sha256.prototype.digestHex = function () {
    if (this._done) throw new Error("sha256: digest called twice");
    this._done = true;
    var bitLen = this._len * 8;
    var padLen = (this._bufLen < 56 ? 56 : 120) - this._bufLen;
    var pad = new Uint8Array(padLen + 8);
    pad[0] = 0x80;
    var hi = Math.floor(bitLen / 4294967296);
    var lo = bitLen - hi * 4294967296;
    var n = padLen;
    pad[n] = (hi >>> 24) & 0xff; pad[n + 1] = (hi >>> 16) & 0xff;
    pad[n + 2] = (hi >>> 8) & 0xff; pad[n + 3] = hi & 0xff;
    pad[n + 4] = (lo >>> 24) & 0xff; pad[n + 5] = (lo >>> 16) & 0xff;
    pad[n + 6] = (lo >>> 8) & 0xff; pad[n + 7] = lo & 0xff;
    // Feed the padding through the buffered path by hand: _len no
    // longer matters once the length block is written.
    var chunk = pad, i = 0;
    if (this._bufLen) {
      var take = Math.min(64 - this._bufLen, chunk.length);
      this._buf.set(chunk.subarray(0, take), this._bufLen);
      this._bufLen += take;
      i = take;
      if (this._bufLen === 64) { this._block(this._buf, 0); this._bufLen = 0; }
    }
    for (; i + 64 <= chunk.length; i += 64) this._block(chunk, i);
    var out = "";
    for (var j = 0; j < 8; j++) {
      var word = this._h[j] >>> 0;
      var hex = word.toString(16);
      out += ("00000000" + hex).slice(-8);
    }
    return out;
  };

  /* -- kind inference ----------------------------------------------
   * The registry's kinds are image, text, audio, video, other.
   * Document shaped files (PDF, office documents, plain text) ride
   * as "text", and the page labels that choice "Document".
   */
  var DOC_MIMES = {
    "application/pdf": 1, "application/msword": 1,
    "application/rtf": 1, "text/rtf": 1, "application/json": 1,
    "application/vnd.openxmlformats-officedocument.wordprocessingml.document": 1,
    "application/vnd.openxmlformats-officedocument.spreadsheetml.sheet": 1,
    "application/vnd.openxmlformats-officedocument.presentationml.presentation": 1,
    "application/vnd.oasis.opendocument.text": 1,
    "application/vnd.oasis.opendocument.spreadsheet": 1,
    "application/vnd.oasis.opendocument.presentation": 1,
    "application/epub+zip": 1
  };
  var EXT_KIND = {
    jpg: "image", jpeg: "image", png: "image", gif: "image",
    webp: "image", svg: "image", avif: "image", bmp: "image",
    tif: "image", tiff: "image", heic: "image",
    mp3: "audio", wav: "audio", flac: "audio", ogg: "audio",
    oga: "audio", m4a: "audio", aac: "audio", opus: "audio",
    mp4: "video", mov: "video", webm: "video", mkv: "video",
    avi: "video", m4v: "video",
    txt: "text", md: "text", markdown: "text", csv: "text",
    json: "text", pdf: "text", doc: "text", docx: "text",
    odt: "text", rtf: "text", epub: "text", xls: "text",
    xlsx: "text", ppt: "text", pptx: "text", ods: "text"
  };

  function inferKind(fileName, mime) {
    mime = (mime || "").toLowerCase();
    if (mime.indexOf("image/") === 0) return "image";
    if (mime.indexOf("audio/") === 0) return "audio";
    if (mime.indexOf("video/") === 0) return "video";
    if (mime.indexOf("text/") === 0 || DOC_MIMES[mime]) return "text";
    var m = /\.([A-Za-z0-9]+)$/.exec(fileName || "");
    if (m && EXT_KIND[m[1].toLowerCase()]) {
      return EXT_KIND[m[1].toLowerCase()];
    }
    return "other";
  }

  function kindLabel(kind) {
    return {image: "image", audio: "audio", video: "video",
            text: "document", other: "file"}[kind] || "file";
  }

  /* -- file naming -------------------------------------------------- */
  function slugify(title) {
    var slug = String(title || "").toLowerCase()
      .replace(/[^a-z0-9]+/g, "-")
      .replace(/^-+|-+$/g, "")
      .slice(0, 48)
      .replace(/-+$/g, "");
    return slug || "npc-record";
  }

  function credentialFilename(title, sha256hex) {
    var hex = String(sha256hex || "").replace(/^sha256:/, "");
    return slugify(title) + "-" + hex.slice(0, 12) + ".npc";
  }

  /* -- the envelope --------------------------------------------------
   * buildCredential(opts):
   *   record       the signed registration record, exactly as the
   *                API returned it. Embedded verbatim. Required.
   *   contentSha256  the file fingerprint, bare hex or "sha256:hex".
   *                Optional when the record's locator carries it.
   *   recordUrl    the record's public page. Optional: derived from
   *                siteBase (default the public site) plus the
   *                record ID, on the /search?id= pattern the site
   *                itself uses.
   *   siteBase     origin of the verify site, no trailing slash.
   *   issuedAt     ISO timestamp for the envelope. Defaults to now.
   *   attestation  a signed attestation object, or null (the state
   *                of every fresh registration).
   *   anchor       an anchor object, or null. When anchorSection (a
   *                record's read-time anchor section, as GET
   *                /v1/records/{id} returns it) is given instead, it
   *                is mapped here, and only an anchored section
   *                produces a non-null anchor.
   */
  function anchorFromSection(section) {
    if (!section || section.status !== "anchored") return null;
    return {
      chain: ANCHOR_CHAIN,
      batch: section.batch_id || null,
      tx: section.tx_hash || null,
      merkleRoot: section.merkle_root || null,
      merkleProof: section.proof || null
    };
  }

  function summarize(subject, record, recordUrl) {
    var date = String(record.registered_at || "").slice(0, 10);
    var lines = [
      "This file is the NPC credential for the " +
        kindLabel(subject.kind) + " \"" + subject.title + "\", " +
        "registered by " + subject.creatorName +
        (date ? " on " + date : "") + ".",
      "It carries the signed NPC registration record for the file " +
        "whose SHA-256 fingerprint is " + subject.contentSha256 + ".",
      "Its standing is registered, checks pending. NPC has signed " +
        "the starting record. Verification is a separate step, and " +
        "it has not happened yet.",
      "Anyone can look the record up at " + recordUrl + ", and " +
        "anyone holding the file can work out its fingerprint and " +
        "compare it with the one written here."
    ];
    return lines.join(" ");
  }

  function buildCredential(opts) {
    opts = opts || {};
    var record = opts.record;
    if (!record || !record.record_id) {
      throw new Error("npc credential: the signed record is required");
    }
    var hex = String(opts.contentSha256 ||
      (String(record.locator || "").indexOf("sha256:") === 0
        ? record.locator.slice(7) : "")).replace(/^sha256:/, "");
    var subject = {
      contentSha256: hex ? "sha256:" + hex : null,
      kind: record.content_kind || opts.kind || null,
      title: record.title || "",
      creatorName: record.creator_name || ""
    };
    var siteBase = String(opts.siteBase || DEFAULT_SITE_BASE)
      .replace(/\/+$/, "");
    var recordUrl = opts.recordUrl ||
      (siteBase + "/search?id=" + encodeURIComponent(record.record_id));
    var anchor = null;
    if (opts.anchor) anchor = opts.anchor;
    else if (opts.anchorSection) {
      anchor = anchorFromSection(opts.anchorSection);
    }
    var envelope = {
      "@context": [
        "https://www.w3.org/ns/credentials/v2",
        "https://npclabs.xyz/ns/npc-credentials/v1"
      ],
      "type": ["VerifiableCredential", "NPCContentRegistration"],
      "spec": SPEC,
      "issuer": ISSUER,
      "issuedAt": opts.issuedAt || new Date().toISOString(),
      "subject": subject,
      "registration": {
        "recordId": record.record_id,
        "recordUrl": recordUrl,
        "record": record
      },
      "attestation": opts.attestation || null,
      "anchor": anchor,
      "summary": ""
    };
    envelope.summary = summarize(subject, record, recordUrl);
    return envelope;
  }

  function serialize(envelope) {
    return JSON.stringify(envelope, null, 2) + "\n";
  }

  var api = {
    SPEC: SPEC,
    ISSUER: ISSUER,
    ANCHOR_CHAIN: ANCHOR_CHAIN,
    Sha256: Sha256,
    inferKind: inferKind,
    kindLabel: kindLabel,
    slugify: slugify,
    credentialFilename: credentialFilename,
    anchorFromSection: anchorFromSection,
    buildCredential: buildCredential,
    serialize: serialize
  };

  if (typeof module !== "undefined" && module.exports) {
    module.exports = api;
  }
  global.NPCCredential = api;
})(typeof window !== "undefined" ? window : globalThis);
