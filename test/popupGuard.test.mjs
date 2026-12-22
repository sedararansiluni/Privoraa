import assert from "node:assert/strict";
import { isPopupGuardEventMessage, isPopupGuardContentSender, isPopupGuardEnabled } from "../src/popupGuardValidation.js";
import { sanitizePopupGuardEvent, storePopupGuardEvent, clearPopupGuardEvents } from "../src/popupGuardStorage.js";
import { clearStats } from "../src/stats.js";

const storage = new Map([
  ["popupGuardEvents", []]
]);

globalThis.chrome = {
  storage: {
    local: {
      get: async (keys) => {
        const names = Array.isArray(keys) ? keys : typeof keys === "string" ? [keys] : Object.keys(keys || {});
        return Object.fromEntries(names.filter((key) => storage.has(key)).map((key) => [key, storage.get(key)]));
      },
      set: async (values) => {
        for (const [key, value] of Object.entries(values)) storage.set(key, value);
      },
      remove: async (keys) => {
        for (const key of Array.isArray(keys) ? keys : [keys]) storage.delete(key);
      }
    }
  }
};

const event = {
  pageOrigin: "https://example.com",
  destination: "https://ads.example/path?secret=1",
  trusted: true,
  timestamp: Date.now(),
  method: "target_blank_click"
};

assert.equal(isPopupGuardEventMessage({ type: "POPUP_GUARD_EVENT", event }), true);
assert.equal(isPopupGuardEventMessage({ type: "POPUP_GUARD_EVENT", event: { ...event, destination: "http://example.com/path" } }), true);
assert.equal(isPopupGuardEventMessage({ type: "POPUP_GUARD_EVENT", event: { ...event, destination: "javascript:alert(1)" } }), false);
assert.equal(isPopupGuardEventMessage({ type: "OTHER", event }), false);
assert.equal(isPopupGuardEventMessage({ type: "POPUP_GUARD_EVENT", event: { ...event, trusted: "yes" } }), false);
const windowOpenEvent = {
  pageOrigin: "https://example.com",
  destination: "https://ads.example/path?secret=1",
  timestamp: Date.now(),
  method: "window_open",
  userActivationActive: true
};
assert.equal(isPopupGuardEventMessage({ type: "POPUP_GUARD_EVENT", event: windowOpenEvent }), true);
assert.equal(isPopupGuardEventMessage({ type: "POPUP_GUARD_EVENT", event: { ...windowOpenEvent, blocked: true, blockReason: "KNOWN_AD_DOMAIN" } }), true);
assert.equal(isPopupGuardEventMessage({ type: "POPUP_GUARD_EVENT", event: { ...windowOpenEvent, blocked: "yes" } }), false);
assert.equal(isPopupGuardEventMessage({
  type: "POPUP_GUARD_EVENT",
  event: { ...windowOpenEvent, userActivationActive: "yes" }
}), false);
assert.equal(isPopupGuardEventMessage({ type: "POPUP_GUARD_EVENT", event: { ...windowOpenEvent, trusted: true } }), true);
assert.equal(isPopupGuardEventMessage({
  type: "POPUP_GUARD_EVENT",
  padding: "x".repeat(2500),
  event: windowOpenEvent
}), false);
assert.equal(isPopupGuardContentSender({ id: "runtime-id", tab: {}, url: "https://example.com/page" }, "runtime-id"), true);
assert.equal(isPopupGuardContentSender({ id: "other", tab: {}, url: "https://example.com/page" }, "runtime-id"), false);
assert.equal(isPopupGuardEnabled({ enabled: true, popupGuard: true }), true);
assert.equal(isPopupGuardEnabled({ enabled: false, popupGuard: true }), false);
assert.equal(isPopupGuardEnabled({ enabled: true, popupGuard: false }), false);

const privateEvent = sanitizePopupGuardEvent(event, { storeFullUrls: false });
assert.equal(privateEvent.destination, "https://ads.example/path");
const fullEvent = sanitizePopupGuardEvent(event, { storeFullUrls: true });
assert.equal(fullEvent.destination, "https://ads.example/path?secret=1");
const sanitizedWindowOpen = sanitizePopupGuardEvent(windowOpenEvent, { storeFullUrls: false });
assert.equal(sanitizedWindowOpen.destination, "https://ads.example/path");
assert.equal(sanitizedWindowOpen.userActivationActive, true);
const blockedStored = sanitizePopupGuardEvent({ ...windowOpenEvent, blocked: true, blockReason: "KNOWN_AD_DOMAIN" }, { storeFullUrls: false });
assert.equal(blockedStored.blocked, true);
assert.equal(blockedStored.blockReason, "KNOWN_AD_DOMAIN");
assert.equal("trusted" in sanitizedWindowOpen, false);

const classified = sanitizePopupGuardEvent(windowOpenEvent, { storeFullUrls: false }, {
  activation: "USER_ACTIVATED",
  origin: "EXTERNAL_DESTINATION",
  threat: "KNOWN_THREAT",
  provenance: "DOM_BRIDGE_UNVERIFIED",
  reasons: ["Browser reported active user activation."],
  threatEvidence: ["Verified threat index match: https://ads.example/path?secret=1"]
});
assert.equal(classified.destination, "https://ads.example/path");
assert.equal(classified.classification.threat, "KNOWN_THREAT");
assert.doesNotMatch(classified.classification.threatEvidence.join(" "), /secret=1/);

const storedDecision = sanitizePopupGuardEvent(windowOpenEvent, { storeFullUrls: false }, {
  activation: "USER_ACTIVATED",
  origin: "EXTERNAL_DESTINATION",
  threat: "NOT_KNOWN_THREAT",
  provenance: "DOM_BRIDGE_UNVERIFIED"
}, {
  decision: "ALLOW",
  confidence: "low",
  reasons: [{ code: "NO_VERIFIED_THREAT_MATCH", text: "No verified threat index match was found." }],
  evidence: {
    activation: "USER_ACTIVATED",
    origin: "EXTERNAL_DESTINATION",
    threat: "NOT_KNOWN_THREAT",
    provenance: "DOM_BRIDGE_UNVERIFIED"
  },
  advisory: true
});
assert.equal(storedDecision.destination, "https://ads.example/path");
assert.equal(storedDecision.decision.decision, "ALLOW");

const settings = { recordActivity: true, retentionDays: 30, maxEvents: 100, storeFullUrls: false };
const now = Date.now();
await Promise.all([
  storePopupGuardEvent({ ...event, timestamp: now - 2 }, settings),
  storePopupGuardEvent({ ...event, timestamp: now - 1 }, settings),
  storePopupGuardEvent({ ...event, timestamp: now }, settings)
]);
assert.equal(storage.get("popupGuardEvents").length, 3);

await clearPopupGuardEvents();
assert.equal(storage.has("popupGuardEvents"), false);

storage.set("popupGuardEvents", [event]);
await clearStats();
assert.equal(storage.has("popupGuardEvents"), false);
