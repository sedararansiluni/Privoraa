// Shared helpers: settings, URL utilities. Used by the service worker and all pages.
export const CATEGORIES = ["ads", "banners", "popups", "redirects", "trackers", "phishing"];
export const CATEGORY_LABELS = { ads: "Ad request", banners: "Banner hidden", popups: "Popup prevented", redirects: "Redirect blocked", trackers: "Tracker", phishing: "Phishing" };

export const DEFAULT_SETTINGS = {
  enabled: true,
  ads: true,
  trackers: true,
  phishing: true,
  popupGuard: true,
  popupStrict: false,     // also block every script-opened cross-site window
  searchWarnings: true,
  sources: { openphish: true, urlhaus: false },
  updateIntervalHours: 12,
  recordActivity: true,   // keep the local activity history
  storeFullUrls: false,   // false = store origin + path only (query strings removed)
  retentionDays: 30,
  maxEvents: 1000,
  allowlist: []           // domains the user explicitly marked as safe (phishing check skipped)
};

const clamp = (n, lo, hi) => Math.min(hi, Math.max(lo, n));

export function normalizeSettings(s = {}) {
  const d = DEFAULT_SETTINGS;
  const n = { ...d, ...s, sources: { ...d.sources, ...(s.sources || {}) } };
  for (const k of ["enabled", "searchWarnings", "ads", "trackers", "phishing", "popupGuard", "popupStrict", "recordActivity", "storeFullUrls"]) n[k] = !!n[k];
  n.sources = { openphish: !!n.sources.openphish, urlhaus: !!n.sources.urlhaus };
  n.updateIntervalHours = clamp(Number(n.updateIntervalHours) || d.updateIntervalHours, 1, 168);
  n.retentionDays = clamp(Number(n.retentionDays) || d.retentionDays, 1, 365);
  n.maxEvents = clamp(Number(n.maxEvents) || d.maxEvents, 100, 5000);
  n.allowlist = Array.isArray(n.allowlist) ? n.allowlist.filter((x) => typeof x === "string") : [];
  return n;
}

export async function getSettings() {
  const { settings } = await chrome.storage.local.get("settings");
  return normalizeSettings(settings);
}

export async function saveSettings(patch) {
  const cur = await getSettings();
  const next = normalizeSettings({ ...cur, ...patch, sources: { ...cur.sources, ...(patch.sources || {}) } });
  await chrome.storage.local.set({ settings: next });
  return next;
}

const pad = (n) => String(n).padStart(2, "0");
export function dayKey(ts) {
  const d = new Date(ts);
  return `${d.getFullYear()}-${pad(d.getMonth() + 1)}-${pad(d.getDate())}`;
}

export function isWebUrl(url) {
  try { return /^https?:$/.test(new URL(url).protocol); } catch { return false; }
}

export function hostnameOf(url) {
  try { return new URL(url).hostname.toLowerCase().replace(/\.$/, ""); } catch { return ""; }
}

// "a.b.example.com" -> ["a.b.example.com", "b.example.com", "example.com"]
export function parentDomains(host) {
  const p = host.split(".");
  const out = [];
  for (let i = 0; i <= p.length - 2; i++) out.push(p.slice(i).join("."));
  return out;
}

export function normalizeDomain(input) {
  let v = String(input || "").trim().toLowerCase();
  if (!v) return "";
  try { v = new URL(v.includes("://") ? v : "http://" + v).hostname; } catch { return ""; }
  v = v.replace(/\.$/, "");
  return /^(?:[a-z0-9-]+\.)+[a-z0-9-]{2,}$/.test(v) ? v : "";
}

export function isAllowlisted(host, list) {
  return list.some((a) => host === a || host.endsWith("." + a));
}

// Privacy: by default query strings/fragments are never stored.
export function sanitizeUrl(url, full) {
  try {
    const u = new URL(url);
    return (full ? u.href.split("#")[0] : u.origin + u.pathname).slice(0, 300);
  } catch { return ""; }
}
