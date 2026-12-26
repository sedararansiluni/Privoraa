// Shared detection engine. Pure functions; feed matches and heuristics are kept separate.
import { hostnameOf, isWebUrl, isAllowlisted } from "./common.js";
import { lookup } from "./threats.js";

const BRANDS = { amazon: "amazon", paypal: "paypal", google: "google", apple: "apple", microsoft: "microsoft", facebook: "facebook", netflix: "netflix", instagram: "instagram" };
const LURES = /(log-?in|sign-?in|verify|secure|account|update|confirm|wallet|password)/i;
const SECOND = /^(co|com|net|org|gov|edu|ac)$/;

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
  const p = host.split(".");
  return p.slice(p.length > 2 && p.at(-1).length === 2 && SECOND.test(p.at(-2)) ? -3 : -2).join(".");
}

const oneEdit = (a, b) => {
  if (a === b || Math.abs(a.length - b.length) > 1) return false;
  let i = 0; while (a[i] === b[i]) i++;
  return a.slice(i + 1) === b.slice(i + 1) || a.slice(i) === b.slice(i + 1) || a.slice(i + 1) === b.slice(i);
};

// A single weak sign (brand name, odd domain) is never enough: a score of 2 is needed.
export function heuristics(url) {
  const u = new URL(url), host = hostnameOf(url), found = [];
  let score = 0;
  const add = (n, why) => { score += n; found.push(why); };
  const reg = registrable(host), label = reg.split(".")[0];
  if (u.username) add(2, "text before @ hides the real destination");
  if (/^\d+(\.\d+){3}$/.test(host) || host.startsWith("[")) add(2, "uses a raw IP address");
  if (/(^|\.)xn--/.test(host)) add(2, "internationalised characters can imitate other letters");
  const swapped = label.replace(/0/g, "o").replace(/1/g, "l").replace(/3/g, "e").replace(/5/g, "s").replace(/rn/g, "m");
  for (const b of Object.keys(BRANDS)) {
    if (label === b) break;
    if (swapped === b || (b.length >= 6 && oneEdit(label, b))) add(2, `spelling closely resembles "${b}"`);
    else if (host.includes(b)) add(1, `mentions "${b}" outside that brand's usual domain name`);
  }
  if (LURES.test(host)) add(1, "address uses login or verification wording");
  if (host.split(".").length >= 5) add(1, "unusually many subdomains");
  if (u.protocol === "http:" && LURES.test(u.pathname)) add(1, "login-style page without encryption");
  return { risky: score >= 2, found };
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
