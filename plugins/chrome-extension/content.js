/* NPC Verify: content script.
 * Collects the page's images, videos, and audio so the popup can
 * offer them for checking. Reads the DOM only. Sends nothing anywhere.
 */

function npcCollectImages() {
  const seen = new Set();
  const out = [];
  for (const img of document.images) {
    const src = img.currentSrc || img.src;
    if (!src || !src.startsWith("http") || seen.has(src)) continue;
    const w = img.naturalWidth || img.width || 0;
    const h = img.naturalHeight || img.height || 0;
    if (w < 160 || h < 160) continue; // skip icons, pixels, spacers
    seen.add(src);
    out.push({ src, alt: (img.alt || "").slice(0, 120), w, h, area: w * h });
  }
  out.sort((a, b) => b.area - a.area);
  return out.slice(0, 8);
}

function npcMediaSrc(el) {
  if (el.currentSrc) return el.currentSrc;
  if (el.src) return el.src;
  const source = el.querySelector && el.querySelector("source[src]");
  return source ? source.src : "";
}

/* Videos and audio on the page, for the AI generation check. The
 * popup sends the address to the NPC API, which fetches the file
 * itself; nothing is read or sent from here. Streaming-manifest
 * addresses (blob: and .m3u8) cannot be fetched by the API, so they
 * are not offered. */
function npcCollectMedia() {
  const seen = new Set();
  const out = [];
  const add = (kind, el) => {
    const src = npcMediaSrc(el);
    if (!src || !src.startsWith("http") || seen.has(src)) return;
    if (/\.m3u8($|\?)/i.test(src)) return;
    seen.add(src);
    out.push({
      kind,
      src,
      title: (el.getAttribute("title") || el.getAttribute("aria-label")
        || "").slice(0, 120),
      duration: (typeof el.duration === "number" && isFinite(el.duration))
        ? Math.round(el.duration) : null,
      poster: kind === "video" ? (el.poster || "") : ""
    });
  };
  for (const v of document.querySelectorAll("video")) add("video", v);
  for (const a of document.querySelectorAll("audio")) add("audio", a);
  return out.slice(0, 8);
}

chrome.runtime.onMessage.addListener((msg, sender, sendResponse) => {
  if (msg.type === "NPC_COLLECT_IMAGES") {
    try {
      sendResponse({ images: npcCollectImages(), media: npcCollectMedia() });
    } catch (e) {
      sendResponse({ images: [], media: [], error: String(e && e.message || e) });
    }
  }
  return false;
});
