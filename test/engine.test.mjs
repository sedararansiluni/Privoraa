import assert from "node:assert/strict";

const data = {
  settings: {
    enabled: true,
    ads: true,
    trackers: true,
    phishing: true,
    allowlist: [],
    sources: { openphish: true, urlhaus: false }
  },
  threats: {
    domains: { o: ["known.example"], u: ["cached-malware.example"] },
    urls: ["https://known.example/a?campaign=1", "https://known.example/bad-pattern"]
  }
};
const dynamicRules = new Map();
let enabledRulesets = ["ads", "trackers"];

globalThis.chrome = {
  declarativeNetRequest: {
    async updateEnabledRulesets({ enableRulesetIds, disableRulesetIds }) {
      enabledRulesets = enabledRulesets.filter((id) => !disableRulesetIds.includes(id));
      enabledRulesets.push(...enableRulesetIds.filter((id) => !enabledRulesets.includes(id)));
    },
    async getEnabledRulesets() { return enabledRulesets; },
    async setExtensionActionOptions() {},
    async getDynamicRules() { return [...dynamicRules.values()]; },
    async isRegexSupported({ regex }) {
      return regex.includes("bad-pattern")
        ? { isSupported: false, reason: "simulated regex memory limit" }
        : { isSupported: true };
    },
    async updateDynamicRules({ removeRuleIds = [], addRules = [] }) {
      if (addRules.some((rule) => rule.condition.urlFilter?.includes("bad-pattern"))) {
        throw new Error("Invalid value for 'rules[0].condition.urlFilter': simulated unsupported URL filter");
      }
      for (const id of removeRuleIds) dynamicRules.delete(id);
      for (const rule of addRules) dynamicRules.set(rule.id, rule);
    }
  },
  action: {
    async setBadgeBackgroundColor() {},
    async setBadgeText() {}
  },
  runtime: { getURL: (path) => `chrome-extension://fixture/${path}` },
  storage: {
    local: {
      async get(keys) {
        if (typeof keys === "string") return { [keys]: data[keys] };
        return Object.fromEntries(keys.map((key) => [key, data[key]]));
      },
      async set(values) { Object.assign(data, values); }
    }
  }
};

const { applySettings, buildPhishingRules } = await import("../src/engine.js");
const { updateThreats, getIndex, invalidateIndex } = await import("../src/threats.js");
const rules = await buildPhishingRules(data.settings, data.threats);
assert.equal(new Set(rules.map((rule) => rule.id)).size, rules.length);
assert.ok(rules.every((rule) => Number.isInteger(rule.id) && rule.id > 0));
assert.ok(rules.every((rule) => [1, 2].includes(rule.priority)));
assert.ok(rules.every((rule) => rule.action.type === "redirect"));
assert.ok(rules.every((rule) => rule.condition.resourceTypes.includes("main_frame")));
assert.ok(rules.some((rule) => rule.condition.urlFilter));
assert.ok(rules.every((rule) => rule.action.redirect.regexSubstitution || rule.action.redirect.url));

const status = await applySettings();
assert.equal(status.ok, false);
assert.equal(status.features.ads.applied, true);
assert.equal(status.features.trackers.applied, true);
assert.equal(status.features.phishing.appliedRules, 2);
assert.equal(status.features.phishing.expectedRules, 3);
assert.deepEqual([...dynamicRules.keys()], [1, 2]);
assert.ok(status.errors.some((message) => message.includes("Phishing rule 3, condition.urlFilter") && message.includes("simulated unsupported URL filter")));
assert.equal(data.protectionState.ok, false);

globalThis.fetch = async (url) => url.includes("openphish.com")
  ? { ok: true, status: 200, text: async () => "https://fresh-threat.invalid/" }
  : { ok: false, status: 410, text: async () => "" };
const feedStatus = await updateThreats({ sources: { openphish: true, urlhaus: true } });
assert.equal(feedStatus.ok, false);
assert.equal(feedStatus.sources.openphish.ok, true);
assert.equal(feedStatus.sources.urlhaus.ok, false);
assert.match(feedStatus.sources.urlhaus.error, /HTTP 410/);
assert.ok(data.threats.domains.u.includes("cached-malware.example"));
invalidateIndex();
const filteredIndex = await getIndex({ openphish: true, urlhaus: false });
assert.ok(filteredIndex.hosts.has("fresh-threat.invalid"));
assert.ok(!filteredIndex.hosts.has("cached-malware.example"));

// Threat-feed resilience: preserve cached data when every source fails.
const cachedBeforeFailure = structuredClone(data.threats);
const previousOpenPhishSuccess =
  feedStatus.sources.openphish.lastSuccess;

globalThis.fetch = async () => {
  throw new Error("simulated network failure");
};

const failedStatus = await updateThreats({
  sources: { openphish: true, urlhaus: true }
});

assert.equal(failedStatus.ok, false);
assert.equal(failedStatus.sources.openphish.ok, false);
assert.equal(failedStatus.sources.urlhaus.ok, false);

// Existing threat intelligence must remain intact.
assert.deepEqual(data.threats, cachedBeforeFailure);

// Previous successful source timestamp must be preserved.
assert.equal(
  failedStatus.sources.openphish.lastSuccess,
  previousOpenPhishSuccess
);

assert.match(failedStatus.errors.join(" "), /simulated network failure/);

// Empty feeds must also be rejected without replacing cached data.
globalThis.fetch = async (url) =>
  url.includes("openphish.com")
    ? { ok: true, status: 200, text: async () => "" }
    : { ok: false, status: 503, text: async () => "" };

const emptyStatus = await updateThreats({
  sources: { openphish: true, urlhaus: true }
});

assert.equal(emptyStatus.ok, false);
assert.match(emptyStatus.sources.openphish.error, /no usable entries/i);
assert.deepEqual(data.threats, cachedBeforeFailure);

console.log('all DNR engine tests passed');
console.log('all threat-feed resilience tests passed');
