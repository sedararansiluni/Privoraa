// Shared detection engine. Pure functions; feed matches and heuristics are kept separate.
import { hostnameOf, isWebUrl, isAllowlisted } from "./common.js";
import { lookup } from "./threats.js";
import { analyzePhishingUrl } from "./phishing/phishingEngine.js";
import { registrableDomain } from "./phishing/domainAnalysis.js";


export function normalizeUrl(input) {
  let v = String(input || "").trim();
  if (!v || v.length > 2048 || /\s/.test(v)) return "";
  if (!/^[a-z][a-z0-9+.-]*:\/\//i.test(v)) v = "https://" + v;
  if (!isWebUrl(v)) return "";
  const u = new URL(v);
  if (!u.hostname.includes(".") && !u.hostname.startsWith("[")) return "";
  u.hash = "";
  return u.href;
}

// Google /url?q= and Bing /ck/a?u=a1<base64url>; never makes a network request.
export function unwrapRedirect(href) {
  try {
    const u = new URL(href);
    let t = "";
    if (/(^|\.)google\./.test(u.hostname) && u.pathname === "/url") t = u.searchParams.get("q") || u.searchParams.get("url");
    if (/(^|\.)bing\.com$/.test(u.hostname) && u.pathname === "/ck/a") {
      const p = u.searchParams.get("u") || "";
      if (p.startsWith("a1")) t = atob(p.slice(2).replace(/-/g, "+").replace(/_/g, "/"));
    }
    return t && isWebUrl(t) ? t : href;
  } catch { return href; }
}

export function registrable(host) {
  return registrableDomain(host);
}

// A single weak sign (brand name, odd domain) is never enough: a score of 2 is needed.
export function heuristics(url) {
  const result = analyzePhishingUrl(url);

  if (!result.valid) {
    return {
      risky: false,
      score: 0,
      level: "low",
      found: []
    };
  }

  return {
    risky: result.risky,
    score: result.score,
    level: result.level,
    found: result.reasons
  };
}

export function scan(index, input, { allowlist = [], feedsLoaded = false } = {}) {
  const url = normalizeUrl(input);
  const out = { url: url || String(input || "").slice(0, 300), domain: "", verdict: "error", category: "None", source: "None", reason: "This is not a valid web address.", time: Date.now() };
  if (!url) return out;
  out.domain = hostnameOf(url);
  const hit = lookup(index, url, []);
  if (hit) return { ...out, verdict: "malicious", category: hit.category, source: hit.label, reason: hit.reason };

  if (isAllowlisted(out.domain, allowlist)) {
    return {
      ...out,
      verdict: "no_known",
      source: "Your allowlist",
      reason: "You marked this domain as trusted, so heuristic checks were skipped."
    };
  }
  const h = heuristics(url);
  if (h.risky) return { ...out, verdict: "suspicious", category: "Risk indicators (not confirmed)", source: "Privora address checks", reason: h.found.join("; ") + "." };
  if (!feedsLoaded) return { ...out, verdict: "not_checked", reason: "No threat feed data is available. Update it in Settings." };
  return { ...out, verdict: "no_known", source: "Local threat feeds", reason: "No match in the currently available local feeds. This does not establish that the site is safe." };
}

// kind: "manual" | "search" | "blocked"
export function tally(data, kind, result, day) {
  const p = data || { manual: 0, search: 0, blocked: 0, verdicts: {}, sources: {}, daily: {}, history: [] };
  p[kind]++;
  (p.daily[day] ||= { manual: 0, search: 0, blocked: 0 })[kind]++;
  for (const k of Object.keys(p.daily).sort().slice(0, -60)) delete p.daily[k];
  if (kind !== "blocked") p.verdicts[result.verdict] = (p.verdicts[result.verdict] || 0) + 1;
  if (result.verdict === "malicious" || kind === "blocked") p.sources[result.source] = (p.sources[result.source] || 0) + 1;
  return p;
}
