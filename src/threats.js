// Threat intelligence: feed download/parsing, local index and lookups.
// Sources:
//   - OpenPhish community feed  https://openphish.com/feed.txt        (phishing URLs)
//   - URLhaus authenticated v2 hostfile export API
import { hostnameOf, isWebUrl, parentDomains, isAllowlisted } from "./common.js";

export const LIMITS = { maxDomains: 100000, maxUrls: 800 };

// Always-present entries so the warning flow can be tested safely (reserved ".example" TLD, never resolves).
export const BUILTIN_DOMAINS = ["privora-phishing-test.example", "privora-malware-test.example"];

export const SOURCE_INFO = {
  b: { category: "Test entry", label: "Privora built-in test list", reason: "This address is on Privora's built-in test list. It is harmless and exists only to verify that warnings work." },
  o: { category: "Phishing", label: "OpenPhish community feed", reason: "Reported as a phishing page that imitates a trusted service to steal logins or personal data." },
  u: { category: "Malware distribution", label: "abuse.ch URLhaus", reason: "Listed as a host that distributes malware." }
};

// Shared hosting / big platforms: never blocked at domain level (would break legitimate sites).
// Phishing pages on these hosts are only matched by their exact URL.
const SHARED_HOSTS = ["google.com", "googleapis.com", "googleusercontent.com", "gstatic.com", "forms.gle", "github.com", "github.io", "githubusercontent.com", "gitlab.io", "pages.dev", "workers.dev", "netlify.app", "vercel.app", "weebly.com", "wixsite.com", "wix.com", "blogspot.com", "wordpress.com", "herokuapp.com", "firebaseapp.com", "web.app", "azurewebsites.net", "windows.net", "amazonaws.com", "cloudfront.net", "dropbox.com", "box.com", "bit.ly", "t.co", "tinyurl.com", "microsoft.com", "live.com", "office.com", "sharepoint.com", "apple.com", "icloud.com", "facebook.com", "instagram.com", "twitter.com", "x.com", "linkedin.com", "youtube.com", "yahoo.com", "amazon.com", "paypal.com", "cloudflare.com", "ipfs.io", "notion.site", "canva.com", "typeform.com", "webflow.io", "000webhostapp.com", "godaddysites.com", "square.site", "sites.google.com", "mailchimp.com", "sendgrid.net", "wikipedia.org"];

export function isShared(host) { return SHARED_HOSTS.some((s) => host === s || host.endsWith("." + s)); }

const HOST_RE = /^(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z][a-z0-9-]{1,62}$/;
export function isValidHost(h) { return HOST_RE.test(h); } // rejects IP literals, ports, junk

export function parseOpenPhish(text) {
  const domains = new Set(), urls = new Set();
  for (const line of text.split(/\r?\n/)) {
    const raw = line.trim();
    if (!raw || raw.startsWith("#") || raw.length > 300) continue;
    let u; try { u = new URL(raw); } catch { continue; }
    if (!/^https?:$/.test(u.protocol)) continue;
    const host = u.hostname.toLowerCase();
    if (!isValidHost(host)) continue;
    const root = u.pathname === "/" && !u.search;
    // Whole domain only when the page is the site's root (dedicated phishing host).
    // Deep links may sit on a compromised legitimate site, so they are matched by exact URL.
    if (root) { if (!isShared(host)) domains.add(host); }
    else urls.add(u.href.split("#")[0]);
  }
  return { domains: [...domains], urls: [...urls] };
}


export function buildUrlhausExportUrl(authKey) {
  const key = String(authKey ?? "").trim();

  if (!key) {
    throw new Error("URLhaus Auth-Key is not configured");
  }

  return (
    "https://urlhaus-api.abuse.ch/v2/files/exports/" +
    encodeURIComponent(key) +
    "/hostfile.txt"
  );
}


export function parseHostfile(text) {
  const domains = new Set();
  for (const line of text.split(/\r?\n/)) {
    const t = line.trim();
    if (!t || t.startsWith("#")) continue;
    const parts = t.split(/\s+/);
    const host = (parts.length > 1 ? parts[1] : parts[0]).toLowerCase();
    if (isValidHost(host) && !isShared(host)) domains.add(host);
  }
  return [...domains];
}

async function fetchText(url, timeoutMs = 30000) {
  const ctl = new AbortController();
  const t = setTimeout(() => ctl.abort(), timeoutMs);
  try {
    const res = await fetch(url, { signal: ctl.signal, cache: "no-store", credentials: "omit" });
    if (!res.ok) throw new Error(`HTTP ${res.status}`);
    const text = await res.text();
    if (text.length > 25e6) throw new Error("feed too large");
    return text;
  } finally { clearTimeout(t); }
}

/**
 * Evaluate the age of a threat source's last successful update.
 * This does not determine whether cached threat entries are usable.
 */
export function getSourceFreshness(source, intervalHours, now = Date.now()) {
  if (source?.enabled === false) return "disabled";

  const lastSuccess = source?.lastSuccess;

  if (
    typeof lastSuccess !== "number" ||
    !Number.isFinite(lastSuccess) ||
    lastSuccess <= 0
  ) {
    return "never_updated";
  }

  const intervalMs =
    (Number.isFinite(Number(intervalHours)) && Number(intervalHours) > 0
      ? Number(intervalHours)
      : 12) * 60 * 60 * 1000;

  const ageMs = Math.max(0, now - lastSuccess);

  if (ageMs <= intervalMs * 1.5) return "fresh";
  if (ageMs <= intervalMs * 2) return "aging";

  return "stale";
}

// Downloads enabled sources and stores the result. A failed or empty source keeps its previous data.
export async function updateThreats(settings) {
  const {
  threats: prev,
  threatStatus: previousStatus,
  urlhausAuthKey
} = await chrome.storage.local.get([
  "threats",
  "threatStatus",
  "urlhausAuthKey"
]);
  const next = {
    domains: {
      o: settings.sources.openphish ? (prev?.domains?.o || []) : [],
      u: settings.sources.urlhaus ? (prev?.domains?.u || []) : []
    },
    urls: settings.sources.openphish ? (prev?.urls || []) : []
  };
  const status = { at: Date.now(), ok: true, counts: {}, errors: [], sources: {} };
  const jobs = [];
  if (settings.sources.openphish) jobs.push(["openphish", "https://openphish.com/feed.txt", (t) => {
    const r = parseOpenPhish(t);
    if (!r.domains.length && !r.urls.length) throw new Error("feed contained no usable entries");
    next.domains.o = r.domains.slice(0, LIMITS.maxDomains);
    next.urls = r.urls.slice(0, LIMITS.maxUrls);
    return r.domains.length + r.urls.length;
  }]);
  if (settings.sources.urlhaus) {
  if (!urlhausAuthKey || !String(urlhausAuthKey).trim()) {
    status.sources.urlhaus = {
      ok: false,
      attemptedAt: status.at,
      lastSuccess: previousStatus?.sources?.urlhaus?.lastSuccess || null,
      entries: next.domains.u.length,
      error: "URLhaus Auth-Key is not configured"
    };

    status.errors.push("urlhaus: URLhaus Auth-Key is not configured");
  } else {
    jobs.push([
      "urlhaus",
      buildUrlhausExportUrl(urlhausAuthKey),
      (t) => {
        const d = parseHostfile(t);

        if (!d.length) {
          throw new Error("feed contained no usable entries");
        }

        next.domains.u = d.slice(0, LIMITS.maxDomains);
        return d.length;
      }
    ]);
  }
}
  let okCount = 0;
  for (const [name, url, apply] of jobs) {
    try {
      status.counts[name] = apply(await fetchText(url));
      const succeededAt = Date.now();
      status.sources[name] = { ok: true, attemptedAt: status.at, lastSuccess: succeededAt, entries: status.counts[name] };
      okCount++;
    }
    catch (e) {
      const message = name === "urlhaus" && /HTTP 410/.test(e.message || "")
        ? "legacy hostfile endpoint returned HTTP 410; URLhaus requires an Auth-Key for its current API"
        : e.message || String(e);
      const previous = previousStatus?.sources?.[name];
      status.sources[name] = {
        ok: false,
        attemptedAt: status.at,
        lastSuccess: previous?.lastSuccess || null,
        entries: name === "openphish"
          ? (next.domains.o.length + next.urls.length)
          : next.domains.u.length,
        error: message
      };
      status.errors.push(`${name}: ${message}`);
    }
  }
  if (!jobs.length && !status.errors.length) {
    status.ok = false;
    status.errors.push("No threat sources are enabled");
  }
  if (status.errors.length) status.ok = false;
  if (jobs.length && okCount !== jobs.length) status.ok = false;
  if (!settings.sources.openphish) status.sources.openphish = { enabled: false };
  if (!settings.sources.urlhaus) status.sources.urlhaus = { enabled: false };
  if (okCount) await chrome.storage.local.set({ threats: next });
  if (status.errors.length === 0 && okCount === jobs.length && jobs.length) status.lastSuccess = status.updatedAt = status.at;
  else status.lastSuccess = previousStatus?.lastSuccess || null;
  await chrome.storage.local.set({ threatStatus: status });
  return status;
}

let indexPromise = null;
let indexKey = "";
export function invalidateIndex() { indexPromise = null; }
export function getIndex(sources = { openphish: true, urlhaus: true }) {
  const key = `${!!sources.openphish}:${!!sources.urlhaus}`;
  if (indexKey !== key) { indexKey = key; indexPromise = null; }
  return (indexPromise ||= (async () => {
    const { threats } = await chrome.storage.local.get("threats");
    const hosts = new Map(), urls = new Map();
    for (const d of BUILTIN_DOMAINS) hosts.set(d, "b");
    if (sources.openphish) {
      for (const d of threats?.domains?.o || []) hosts.set(d, "o");
      for (const u of threats?.urls || []) urls.set(u, "o");
    }
    if (sources.urlhaus) for (const d of threats?.domains?.u || []) hosts.set(d, "u");
    return { hosts, urls };
  })());
}

// Returns { source, category, label, reason, match } or null.
export function lookup(index, url, allowlist = []) {
  if (!isWebUrl(url)) return null;
  const host = hostnameOf(url);
  if (!host || isAllowlisted(host, allowlist)) return null;
  const clean = new URL(url).href.split("#")[0];
  let src = index.urls.get(clean), match = clean;
  if (!src) for (const p of parentDomains(host)) { if (index.hosts.has(p)) { src = index.hosts.get(p); match = p; break; } }
  return src ? { source: src, match, ...SOURCE_INFO[src] } : null;
}
