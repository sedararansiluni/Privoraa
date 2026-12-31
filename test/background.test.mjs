// Service worker behaviour against a mock chrome.* API, plus static rule checks.
import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import { AD_DOMAINS } from "../src/adDomains.js";
import { flush } from "../src/stats.js";

const store = {}, session = {}, listeners = {}, removed = [], tabs = new Map();
const area = (o) => ({
  get: async (k) => Object.fromEntries([].concat(k).filter((x) => x in o).map((x) => [x, structuredClone(o[x])])),
  set: async (v) => Object.assign(o, structuredClone(v)),
  remove: async (k) => [].concat(k).forEach((x) => delete o[x])
});
const pending = [];
const event = (name) => ({
  addListener: (fn) => (listeners[name] ||= []).push(
    (...args) => {
      const result = fn(...args);
      if (result && typeof result.then === "function") pending.push(result);
      return result;
    }
  )
});
const settle = async () => {
  while (pending.length) {
    await Promise.all(pending.splice(0));
  }
};
globalThis.chrome = {
  runtime: { id: "me", getURL: (p) => "chrome-extension://me/" + p, onInstalled: event("installed"), onStartup: event("startup"), onMessage: event("message") },
  storage: { local: area(store), session: area(session), onChanged: event("changed") },
  alarms: { onAlarm: event("alarm"), get: async () => null, create() {} },
  tabs: { onCreated: event("created"), onUpdated: event("updated"), onRemoved: event("removed"),
    remove: async (id) => removed.push(id), get: async (id) => { if (!tabs.has(id)) throw new Error("no tab"); return tabs.get(id); } },
  declarativeNetRequest: { onRuleMatchedDebug: event("match") }
};
const nativeFetch = globalThis.fetch;
globalThis.fetch = async (url, ...args) => {
  const value = String(url);
  if (value.startsWith("chrome-extension://me/")) {
    const file = value.split("/").pop();
    if (file === "rules.json" || file === "rules_trackers.json") {
      const data = readFileSync(new URL("../" + file, import.meta.url), "utf8");
      return new Response(data, {
        status: 200,
        headers: { "Content-Type": "application/json" }
      });
    }
  }
  return nativeFetch(url, ...args);
};

await import("../background.js");
const wait = () => new Promise((r) => setTimeout(r, 1400));
const emit = (name, ...args) => listeners[name].forEach((f) => f(...args));
const send = (msg, sender) => new Promise((r) => listeners.message[0](msg, sender, r));
const page = { id: "me", tab: { id: 1 }, url: "https://shop.test/p", origin: "https://shop.test" };
const popup = { method: "window_open", pageOrigin: "https://shop.test", destination: "https://popads.net/x", timestamp: Date.now(), userActivationActive: true, blocked: true, blockReason: "KNOWN_AD_DOMAIN" };

assert.ok((await send({ type: "POPUP_GUARD_EVENT", event: popup }, page)).ok);
assert.ok((await send({ type: "POPUP_GUARD_EVENT", event: { ...popup, method: "redirect" } }, page)).ok);
assert.ok((await send({ type: "POPUP_GUARD_EVENT", event: { ...popup, blocked: false, blockReason: "" } }, page)).ok);
assert.ok((await send({ type: "ADS_HIDDEN", count: 3 }, page)).ok);
for (const count of [0, -1, 1.5, 9999, "3"]) assert.ok((await send({ type: "ADS_HIDDEN", count }, page)).error);
assert.ok((await send({ type: "ADS_HIDDEN", count: 1 }, { ...page, id: "other" })).error);
assert.ok((await send({ type: "clearStats" }, page)).error, "web pages cannot clear statistics");

// opener-created tab to an ad network is closed; unrelated and browser-UI tabs are not
emit("created", { id: 7, openerTabId: 1, pendingUrl: "https://popads.net/a" });
emit("created", { id: 8, openerTabId: 1, pendingUrl: "https://partner.test/" });
emit("created", { id: 9, openerTabId: 1, pendingUrl: "chrome://newtab/" });
emit("updated", 9, { url: "https://popads.net/typed" });
await wait();
assert.deepEqual(removed, [7]);

const match = (ruleId, tabId) => emit("match", { rule: { rulesetId: "ads", ruleId }, request: { url: "https://popads.net/", tabId } });
tabs.set(1, { id: 1 });
match(200, 1);
match(200, 99);
match(1, 1);
await settle();
await flush();
await wait();
assert.deepEqual(store.stats.totals, { ads: 1, trackers: 0, phishing: 0, popups: 2, redirects: 2, banners: 3 });

// upgrade from 1.1 turns the guard on once
store.settings = { popupGuard: false };
chrome.declarativeNetRequest.updateEnabledRulesets = async () => {};
await listeners.installed[0]({ reason: "update", previousVersion: "1.1.0" }).catch(() => {});
assert.equal(store.settings.popupGuard, true);

for (const file of ["rules.json", "rules_trackers.json"]) {
  const rules = JSON.parse(readFileSync(new URL("../" + file, import.meta.url)));
  assert.equal(new Set(rules.map((r) => r.id)).size, rules.length, file + " ids unique");
  assert.equal(new Set(rules.map((r) => JSON.stringify(r.condition))).size, rules.length, file + " no duplicates");
}
for (const file of ["popup_guard_main.js", "cosmetic.js"])
  assert.ok(readFileSync(new URL("../" + file, import.meta.url), "utf8").includes(JSON.stringify(AD_DOMAINS)), file + " domain list in sync");
// The warning page can verify a suspicious heuristic result, not only feed entries.
const extensionWarningPage = {
  id: "me",
  url: "chrome-extension://me/warning.html",
  tab: { id: 1 }
};
const heuristicWarning = await send(
  { type: "warningShown", url: "https://amaz0n.example/" },
  extensionWarningPage
);
assert.equal(heuristicWarning.verified, true);
assert.equal(heuristicWarning.info.verdict, "suspicious");
assert.equal(heuristicWarning.info.label, "Privora address checks");

const unverifiedWarning = await send(
  { type: "warningShown", url: "https://ordinary.example/" },
  extensionWarningPage
);
assert.equal(unverifiedWarning.verified, false);

// The warning page can verify a suspicious heuristic result, not only feed entries.
const extensionWarningPage = {
  id: "me",
  url: "chrome-extension://me/warning.html",
  tab: { id: 1 }
};
const heuristicWarning = await send(
  { type: "warningShown", url: "https://amaz0n.example/" },
  extensionWarningPage
);
assert.equal(heuristicWarning.verified, true);
assert.equal(heuristicWarning.info.verdict, "suspicious");
assert.equal(heuristicWarning.info.label, "Privora address checks");

const unverifiedWarning = await send(
  { type: "warningShown", url: "https://ordinary.example/" },
  extensionWarningPage
);
assert.equal(unverifiedWarning.verified, false);

console.log("background and rule tests passed");
process.exit(0);
