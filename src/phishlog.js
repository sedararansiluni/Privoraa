// Serialized storage of phishing statistics (service worker only).
import { dayKey, sanitizeUrl } from "./common.js";
import { tally } from "./detector.js";
let chain = Promise.resolve();
export function log(kind, r, s) {
  return (chain = chain.then(async () => {
    const { phish } = await chrome.storage.local.get("phish");
    const p = tally(phish, kind, r, dayKey(r.time));
    // Unflagged search results are counted but never stored, to avoid keeping browsing history.
    const keep = kind !== "search" || r.verdict === "malicious" || r.verdict === "suspicious";
    if (s.recordActivity && keep) p.history.unshift({ kind, time: r.time, verdict: r.verdict, url: sanitizeUrl(r.url, s.storeFullUrls), source: r.source });
    p.history = s.recordActivity ? p.history.filter((e) => e.time > Date.now() - s.retentionDays * 86400000).slice(0, 100) : [];
    await chrome.storage.local.set({ phish: p });
  }).catch((e) => console.error("[Privora] phishing log failed", e)));
}
export const clearLog = () => (chain = chain.then(() => chrome.storage.local.remove("phish")));
