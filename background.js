// Privora service worker (Manifest V3, ES module). All listeners are registered synchronously at top level.
import { getSettings, normalizeSettings, hostnameOf, sanitizeUrl, isWebUrl, isAllowlisted } from "./src/common.js";
import { applySettings, getRuleMeta } from "./src/engine.js";
import { recordEvent, flush, clearStats, pruneEvents, clearActivityHistory } from "./src/stats.js";
import { updateThreats, getIndex, invalidateIndex, lookup } from "./src/threats.js";
import { isPopupGuardEventMessage, isPopupGuardContentSender, BLOCK_REASONS } from "./src/popupGuardValidation.js";
import { storePopupGuardEvent, prunePopupGuardEvents, clearPopupGuardEvents } from "./src/popupGuardStorage.js";
import { classifyPopupEvent } from "./src/popupClassifier.js";
import { decidePopup } from "./src/popupDecisionEngine.js";

import { AD_DOMAINS } from "./src/adDomains.js";
import { parentDomains } from "./src/common.js";

const dnr = chrome.declarativeNetRequest;
const adSet = new Set(AD_DOMAINS);
const REASONS = { ads: "Known advertising network", trackers: "Known tracking service" };
let settingsCache = null;
const getCached = async () => (settingsCache ||= await getSettings());

import { scan, unwrapRedirect } from "./src/detector.js";
import { log, clearLog } from "./src/phishlog.js";

// ---------- lifecycle ----------
chrome.runtime.onInstalled.addListener(async (details) => {
  const { settings } = await chrome.storage.local.get("settings");
  const next = normalizeSettings(settings);
  // 1.2.0: Popup Guard used to default to off; turn it on once for existing installs.
  if (details.reason === "update" && parseFloat(details.previousVersion) < 1.2) next.popupGuard = true;
  await chrome.storage.local.set({ settings: next });
  await applySettings();
  await scheduleAlarms();
  if (details.reason === "install") updateAndApply();
});
chrome.runtime.onStartup.addListener(async () => {
  await applySettings();
  await scheduleAlarms();
  await pruneEvents();
  await prunePopupGuardEvents(await getCached());
});

async function scheduleAlarms() {
  const s = await getCached();
  const period = s.updateIntervalHours * 60;
  const a = await chrome.alarms.get("threat-update");
  if (!a || a.periodInMinutes !== period) chrome.alarms.create("threat-update", { delayInMinutes: 5, periodInMinutes: period });
  chrome.alarms.create("maintenance", { periodInMinutes: 24 * 60 });
  if (!dnr.onRuleMatchedDebug) chrome.alarms.create("poll-matches", { periodInMinutes: 1 });
}

chrome.alarms.onAlarm.addListener(async (alarm) => {
  const s = await getCached();
  if (alarm.name === "threat-update" && s.enabled && s.phishing) await updateAndApply();
  if (alarm.name === "maintenance") {
    await pruneEvents();
    await prunePopupGuardEvents(s);
  }
  if (alarm.name === "poll-matches") await pollMatches();
});

chrome.storage.onChanged.addListener((changes, area) => {
  if (area !== "local") return;
  if (changes.settings) {
    settingsCache = null;
    applySettings().then(scheduleAlarms);
    const next = changes.settings.newValue;
    if (next && !next.recordActivity) {
      clearActivityHistory();
      clearPopupGuardEvents();
    }
    if (next) pruneEvents();
    if (next) prunePopupGuardEvents(normalizeSettings(next));
  }
  if (changes.threats) invalidateIndex();
});

async function updateAndApply() {
  const s = await getCached();
  const status = await updateThreats(s);
  invalidateIndex();
  const protection = await applySettings();
  return { ...status, protectionOk: protection.ok, protectionErrors: protection.errors };
}

// ---------- counting blocked requests ----------
// Chrome only reports matched DNR rules through (a) onRuleMatchedDebug, available to unpacked extensions
// and giving the exact URL, or (b) getMatchedRules(), rate-limited and without URLs. We use (a) when
// present and fall back to (b) polling.
let tabCounts = null;
const loadTabs = async () => (tabCounts ||= (await chrome.storage.session.get("tabCounts")).tabCounts || {});
let tabTimer = null;
function bumpTab(tabId) {
  if (tabId < 0) return;
  loadTabs().then((t) => { t[tabId] = (t[tabId] || 0) + 1; clearTimeout(tabTimer); tabTimer = setTimeout(() => chrome.storage.session.set({ tabCounts: t }), 500); });
}
chrome.tabs.onUpdated.addListener(async (tabId, change) => {
  if (change.status === "loading" && change.url) { const t = await loadTabs(); if (t[tabId]) { delete t[tabId]; chrome.storage.session.set({ tabCounts: t }); } }
});
chrome.tabs.onRemoved.addListener(async (tabId) => { const t = await loadTabs(); delete t[tabId]; chrome.storage.session.set({ tabCounts: t }); });

// ---------- safety net: close opener-created tabs that head to an ad network ----------
const watched = new Set();
async function closeAdTab(tabId, url) {
  if (!watched.has(tabId) || !isWebUrl(url)) return;
  watched.delete(tabId); // only the first real navigation of a new tab is judged
  const host = hostnameOf(url);
  if (!parentDomains(host).some((d) => adSet.has(d))) return;
  const s = await getCached();
  if (!s.enabled || !s.popupGuard) return;
  try { await chrome.tabs.remove(tabId); } catch { return; }
  recordEvent({ t: Date.now(), category: "popups", status: "Closed", domain: host,
    url: sanitizeUrl(url, s.storeFullUrls), reason: "New tab to a known advertising destination was closed" });
}
chrome.tabs.onCreated.addListener((tab) => {
  const first = tab.pendingUrl || tab.url || "";
  if (tab.openerTabId == null || !(first === "" || first === "about:blank" || isWebUrl(first))) return;
  watched.add(tab.id);
  closeAdTab(tab.id, first);
});
chrome.tabs.onUpdated.addListener((tabId, change) => { if (change.url) closeAdTab(tabId, change.url); });
chrome.tabs.onRemoved.addListener((tabId) => watched.delete(tabId));

async function handleMatch({ rulesetId, ruleId, url, tabId, t }) {
  const category = rulesetId === "ads" ? "ads" : rulesetId === "trackers" ? "trackers" : null;
  if (!category) return; // phishing redirects are counted when the warning page is actually shown
  const s = await getCached();
  const meta = await getRuleMeta();
  const ruleDomain = meta[category].get(ruleId) || "";
  let kind = category;
  if (rulesetId === "ads" && ruleId === 200) {
    // A blocked new tab is counted once, by closeAdTab; a blocked same-tab navigation is a redirect.
    try { if ((await chrome.tabs.get(tabId)).openerTabId != null && s.popupGuard) return; } catch { return; }
    kind = "redirects";
  }
  recordEvent({
    t, category: kind, status: "Blocked",
    domain: url ? hostnameOf(url) : ruleDomain,
    url: url ? sanitizeUrl(url, s.storeFullUrls) : "",
    reason: `${REASONS[category]}${ruleDomain ? ` (${ruleDomain})` : ""} · rule ${rulesetId}#${ruleId}`
  });
  bumpTab(tabId);
}

if (dnr.onRuleMatchedDebug) {
  dnr.onRuleMatchedDebug.addListener((info) =>
    handleMatch({ rulesetId: info.rule.rulesetId, ruleId: info.rule.ruleId, url: info.request.url, tabId: info.request.tabId, t: Date.now() }));
}

async function pollMatches() {
  const { lastPoll } = await chrome.storage.local.get("lastPoll");
  const since = lastPoll || Date.now() - 60000;
  const now = Date.now();
  try {
    const { rulesMatchedInfo } = await dnr.getMatchedRules({ minTimeStamp: since });
    for (const m of rulesMatchedInfo) if (m.timeStamp > since) await handleMatch({ rulesetId: m.rule.rulesetId, ruleId: m.rule.ruleId, url: "", tabId: m.tabId, t: m.timeStamp });
    await chrome.storage.local.set({ lastPoll: now });
  } catch (e) { console.warn("[Privora] getMatchedRules failed", e.message); }
}

// ---------- scanning ----------
async function check(url) {
  const s = await getCached();
  const { threats } = await chrome.storage.local.get("threats");
  const feedsLoaded = !!(
    (s.sources.openphish && (threats?.urls?.length || threats?.domains?.o?.length))
    || (s.sources.urlhaus && threats?.domains?.u?.length)
  );
  return scan(await getIndex(s.sources), url, { allowlist: s.allowlist, feedsLoaded });
}
let seenChain = Promise.resolve(); // counts each result URL once per browser session
function checkLinks(urls, s) {
  return (seenChain = seenChain.catch(() => {}).then(async () => {
    const seen = new Set((await chrome.storage.session.get("seen")).seen || []);
    const results = [];
    for (const raw of urls.slice(0, 50)) {
      const r = await check(unwrapRedirect(String(raw)));
      results.push(r);
      if (r.verdict !== "error" && !seen.has(r.url)) { seen.add(r.url); await log("search", r, s); }
    }
    await chrome.storage.session.set({ seen: [...seen].slice(-2000) });
    return { results };
  }));
}

// ---------- messages ----------
const recentWarnings = new Map();
async function handle(msg, sender) {
  if (sender.id !== chrome.runtime.id) throw new Error("untrusted sender");
  const s = await getCached();
  if (msg?.type === "POPUP_GUARD_EVENT") {
    if (!isPopupGuardEventMessage(msg) || !isPopupGuardContentSender(sender, chrome.runtime.id)) {
      throw new Error("invalid popup guard event");
    }
    if (!s.enabled || !s.popupGuard) return { ignored: true };
    let senderOrigin;
    try { senderOrigin = new URL(/^https?:/.test(sender.url) ? sender.url : sender.origin).origin; } catch { throw new Error("invalid popup guard sender URL"); }
    if (msg.event.pageOrigin !== senderOrigin) throw new Error("popup guard page origin mismatch");
    const verifiedEvent = { ...msg.event, pageOrigin: senderOrigin };
    let index = null;
    try { index = await getIndex(s.sources); } catch {}
    const classification = classifyPopupEvent(verifiedEvent, {
      index,
      allowlist: s.allowlist,
      sourcesEnabled: !!(s.sources.openphish || s.sources.urlhaus)
    });
    const decision = decidePopup(classification, s);
    await storePopupGuardEvent(verifiedEvent, s, classification, decision);
    if (verifiedEvent.blocked) {
      const redirect = verifiedEvent.method === "redirect";
      recordEvent({ t: Date.now(), category: redirect ? "redirects" : "popups", status: "Blocked",
        domain: hostnameOf(verifiedEvent.destination), url: sanitizeUrl(verifiedEvent.destination, s.storeFullUrls),
        reason: `${BLOCK_REASONS[verifiedEvent.blockReason] || "Advertising"} on ${hostnameOf(senderOrigin)}` });
    }
    return { ok: true };
  }
  if (msg?.type === "ADS_HIDDEN") {
    if (!isPopupGuardContentSender(sender, chrome.runtime.id) || !Number.isInteger(msg.count) || msg.count < 1 || msg.count > 200) {
      throw new Error("invalid hidden-ad report");
    }
    if (!s.enabled || !s.ads) return { ignored: true };
    const host = hostnameOf(/^https?:/.test(sender.url) ? sender.url : sender.origin);
    recordEvent({ t: Date.now(), n: msg.count, category: "banners", status: "Hidden", domain: host, url: "",
      reason: `${msg.count} ad element${msg.count === 1 ? "" : "s"} hidden` });
    return { ok: true };
  }
  // Content scripts may only ask for link checks.
  if (!sender.url?.startsWith(chrome.runtime.getURL("")) && msg?.type !== "checkLinks") throw new Error("not allowed");
  switch (msg?.type) {
    case "checkLinks": return s.enabled && s.phishing && s.searchWarnings && Array.isArray(msg.urls) ? checkLinks(msg.urls, s) : { off: true };
    case "scan": { const r = await check(msg.url); if (r.verdict !== "error") await log("manual", r, s); return r; }
    case "warningShown": {
      // Re-run the local scanner so feed matches and heuristic redirects are
      // both verified before the warning is displayed or counted.
      const result = isWebUrl(msg.url) && s.enabled && s.phishing
        ? await check(msg.url)
        : null;

      if (!result || !["malicious", "suspicious"].includes(result.verdict)) {
        return { verified: false };
      }

      const info = {
        category: result.category,
        label: result.source,
        reason: result.reason,
        verdict: result.verdict
      };

      const key = new URL(msg.url).href, last = recentWarnings.get(key) || 0;
      if (Date.now() - last > 10000) {
        recentWarnings.set(key, Date.now());
        await log("blocked", {
          verdict: result.verdict,
          url: msg.url,
          source: info.label,
          time: Date.now()
        }, s);
        recordEvent({ t: Date.now(), category: "phishing", status: "Blocked", domain: hostnameOf(msg.url),
          url: sanitizeUrl(msg.url, s.storeFullUrls), reason: `${info.category} · ${info.label}` });
      }
      return { verified: true, info };
    }
    case "siteStatus": {
      const tabs = await loadTabs();
      const blocked = tabs[msg.tabId] || 0;
      if (!isWebUrl(msg.url)) return { kind: "internal", blocked };
      const host = hostnameOf(msg.url);
      if (isAllowlisted(host, s.allowlist) && lookup(await getIndex(s.sources), msg.url, [])) return { kind: "allowlisted", host, blocked };
      return { kind: "ok", host, blocked };
    }
    case "updateNow": return await updateAndApply();
    case "clearStats": await clearStats(); await clearLog(); return { ok: true };
    case "pruneStats": await pruneEvents(); return { ok: true };
    case "applySettings": return await applySettings();
    default: throw new Error("unknown message");
  }
}
chrome.runtime.onMessage.addListener((msg, sender, send) => {
  handle(msg, sender).then(send).catch((e) => send({ error: String(e.message || e) }));
  return true;
});

