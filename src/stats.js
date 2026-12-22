// Statistics + activity history storage (service worker side).
// Writes are batched (1s) and serialized so counters never race each other.
import { dayKey, normalizeSettings, CATEGORIES } from "./common.js";
import { clearPopupGuardEvents } from "./popupGuardStorage.js";

let buffer = [];
let timer = null;
let chain = Promise.resolve();
const DAILY_KEEP_DAYS = 400;

export function recordEvent(ev) {
  if (!ev || !CATEGORIES.includes(ev.category)) return;
  buffer.push(ev);
  if (!timer) timer = setTimeout(flush, 1000);
}

export function flush() {
  if (timer) { clearTimeout(timer); timer = null; }
  const batch = buffer;
  buffer = [];
  if (batch.length) chain = chain.then(() => write(batch)).catch((e) => console.error("[Privora] stats write failed", e));
  return chain;
}

async function write(batch) {
  const data = await chrome.storage.local.get(["stats", "events", "settings"]);
  const s = normalizeSettings(data.settings);
  const stats = data.stats || { since: Date.now(), totals: { ads: 0, trackers: 0, phishing: 0 }, daily: {} };
  for (const ev of batch) {
    const n = ev.n || 1;
    stats.totals[ev.category] = (stats.totals[ev.category] || 0) + n;
    const k = dayKey(ev.t);
    const day = (stats.daily[k] ||= { ads: 0, trackers: 0, phishing: 0 });
    day[ev.category] = (day[ev.category] || 0) + n;
  }
  const keys = Object.keys(stats.daily).sort();
  for (const k of keys.slice(0, Math.max(0, keys.length - DAILY_KEEP_DAYS))) delete stats.daily[k];

  const out = { stats };
  if (s.recordActivity) {
    const cutoff = Date.now() - s.retentionDays * 86400000;
    out.events = batch.slice().reverse().concat(data.events || []).filter((e) => e.t >= cutoff).slice(0, s.maxEvents);
  } else {
    out.events = [];
  }
  await chrome.storage.local.set(out);
}

export async function clearActivityHistory() {
  await chrome.storage.local.remove("events");
}

export async function pruneEvents() {
  const { events, settings } = await chrome.storage.local.get(["events", "settings"]);
  if (!events) return;
  const s = normalizeSettings(settings);
  if (!s.recordActivity) {
    await chrome.storage.local.remove("events");
    return;
  }
  const cutoff = Date.now() - s.retentionDays * 86400000;
  await chrome.storage.local.set({ events: events.filter((e) => e.t >= cutoff).slice(0, s.maxEvents) });
}

export function clearStats() {
  buffer = [];
  if (timer) { clearTimeout(timer); timer = null; }
  chain = chain
    .then(() => chrome.storage.local.remove(["stats", "events"]))
    .then(() => clearPopupGuardEvents());
  return chain;
}
