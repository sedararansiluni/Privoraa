// Applies user settings to Chrome's Declarative Net Request rules.
//  - Static rulesets "ads" (rules.json) and "trackers" (rules_trackers.json) are toggled on/off.
//  - Phishing/malware protection uses dynamic rules that redirect top-level navigations to warning.html.
import { getSettings, isAllowlisted, hostnameOf } from "./common.js";
import { BUILTIN_DOMAINS } from "./threats.js";
import { buildHeuristicNavigationRules } from "./phishing/navigationRules.js";

const dnr = chrome.declarativeNetRequest;
const DOMAINS_PER_RULE = 1000;
let chain = Promise.resolve();

export function applySettings() {
  chain = chain.then(doApply).catch(async (e) => {
    const result = { ok: false, errors: [e.message || String(e)], appliedAt: Date.now() };
    await chrome.storage.local.set({ protectionState: result });
    console.error("[Privora] applySettings failed", e);
    return result;
  });
  return chain;
}

async function doApply() {
  const s = await getSettings();
  const enable = [], disable = [];
  const errors = [];
  (s.enabled && s.ads ? enable : disable).push("ads");
  (s.enabled && s.trackers ? enable : disable).push("trackers");
  try {
    await dnr.updateEnabledRulesets({ enableRulesetIds: enable, disableRulesetIds: disable });
  } catch (e) {
    errors.push(`Static rule sets: ${e.message || String(e)}`);
  }
  let enabledRulesets = [];
  try {
    enabledRulesets = await dnr.getEnabledRulesets();
  } catch (e) {
    errors.push(`Read enabled static rule sets: ${e.message || String(e)}`);
  }
  for (const id of ["ads", "trackers"]) {
    const shouldBeEnabled = enable.includes(id);
    if (enabledRulesets.includes(id) !== shouldBeEnabled) {
      errors.push(`Static ${id} ruleset: expected ${shouldBeEnabled ? "enabled" : "disabled"}, found ${enabledRulesets.includes(id) ? "enabled" : "disabled"}`);
    }
  }
  // Badge shows how many requests were blocked on the current tab (counted natively by Chrome).
  try {
    await dnr.setExtensionActionOptions({ displayActionCountAsBadgeText: s.enabled && (s.ads || s.trackers) });
  } catch (e) {
    errors.push(`Badge configuration: ${e.message || String(e)}`);
  }
  try {
    await chrome.action.setBadgeBackgroundColor({ color: "#2563eb" });
    await chrome.action.setBadgeText({ text: s.enabled ? "" : "OFF" });
  } catch (e) {
    errors.push(`Badge text: ${e.message || String(e)}`);
  }
  const phishing = await rebuildPhishingRules(s);
  if (!phishing.ok) errors.push(...phishing.errors);
  const result = {
    ok: errors.length === 0,
    errors,
    appliedAt: Date.now(),
    features: {
      ads: { enabled: !!(s.enabled && s.ads), applied: enabledRulesets.includes("ads") },
      trackers: { enabled: !!(s.enabled && s.trackers), applied: enabledRulesets.includes("trackers") },
      phishing: {
        enabled: !!(s.enabled && s.phishing),
        appliedRules: phishing.appliedRules,
        expectedRules: phishing.expectedRules
      }
    }
  };
  await chrome.storage.local.set({ protectionState: result });
  return result;
}

const ruleTarget = (rule) => rule.condition.requestDomains
  ? `${rule.condition.requestDomains.length} domains (${rule.condition.requestDomains.slice(0, 5).join(", ")}${rule.condition.requestDomains.length > 5 ? ", ..." : ""})`
  : rule.condition.urlFilter
    ? `exact URL filter ${rule.condition.urlFilter.slice(0, 180)}`
    : `exact URL pattern ${rule.condition.regexFilter?.slice(0, 180) || "not identified"}`;

const exactUrlFilter = (url) => "|" + url
  .replace(/\*/g, "%2A")
  .replace(/\^/g, "%5E")
  .replace(/\|/g, "%7C") + "|";

export async function buildPhishingRules(s, threats) {
  const warn = chrome.runtime.getURL("warning.html");
  const allow = s.allowlist;
  const domains = [...new Set([
    ...BUILTIN_DOMAINS,
    ...(s.sources.openphish ? (threats?.domains?.o || []) : []),
    ...(s.sources.urlhaus ? (threats?.domains?.u || []) : [])
  ])]
    .filter((d) => !isAllowlisted(d, allow));
  const urls = (s.sources.openphish ? (threats?.urls || []) : [])
    .filter((u) => !isAllowlisted(hostnameOf(u), allow));
  const rules = [];
  let id = 1;
  const redirect = { type: "redirect", redirect: { regexSubstitution: warn + "#\\1" } };
  for (let i = 0; i < domains.length; i += DOMAINS_PER_RULE) {
    rules.push({ id: id++, priority: 1, action: redirect,
      condition: { regexFilter: "^(https?://.*)$", requestDomains: domains.slice(i, i + DOMAINS_PER_RULE), resourceTypes: ["main_frame"] } });
  }
  for (const u of urls) {
    rules.push({ id: id++, priority: 2,
      action: { type: "redirect", redirect: { url: chrome.runtime.getURL("warning.html") + "?target=" + encodeURIComponent(u) } },
      condition: { urlFilter: exactUrlFilter(u), resourceTypes: ["main_frame"] } });
  }

  // DNR matches high-confidence brand and IDN lookalikes before the
  // destination request leaves the browser. The warning page re-verifies
  // each redirect with the full local phishing scanner.
  rules.push(...buildHeuristicNavigationRules({
    startId: id,
    warningUrl: warn,
    allowlist: allow
  }));

  return rules;
}

async function rebuildPhishingRules(s) {
  const empty = { ok: false, errors: [], appliedRules: null, expectedRules: 0 };
  let existing;
  try {
    existing = await dnr.getDynamicRules();
  } catch (e) {
    return { ...empty, errors: [`Read phishing rules: ${e.message || String(e)}`] };
  }
  const removeRuleIds = existing.map((r) => r.id);
  if (!(s.enabled && s.phishing)) {
    try {
      if (removeRuleIds.length) await dnr.updateDynamicRules({ removeRuleIds });
      const appliedRules = (await dnr.getDynamicRules()).length;
      return {
        ok: appliedRules === 0,
        errors: appliedRules === 0 ? [] : [`Phishing rules: expected 0 applied rules, found ${appliedRules}`],
        appliedRules,
        expectedRules: 0
      };
    } catch (e) {
      return { ...empty, errors: [`Phishing rules: ${e.message || String(e)}`] };
    }
  }
  const { threats } = await chrome.storage.local.get("threats");
  const addRules = await buildPhishingRules(s, threats);
  const expectedRules = addRules.length;
  let bulkError = null;
  try {
    await dnr.updateDynamicRules({ removeRuleIds, addRules });
  } catch (e) {
    bulkError = e;
  }
  if (!bulkError) {
    try {
      const appliedRules = (await dnr.getDynamicRules()).length;
      const errors = appliedRules === expectedRules
        ? []
        : [`Phishing rules: expected ${expectedRules} applied rules, found ${appliedRules}`];
      return { ok: errors.length === 0, errors, appliedRules, expectedRules };
    } catch (e) {
      return { ok: false, errors: [`Verify applied phishing rules: ${e.message || String(e)}`], appliedRules: null, expectedRules };
    }
  } else {
    // One malformed entry must not disable all protection: retry rule by rule and skip the bad ones.
    console.warn("[Privora] bulk rule update failed, retrying individually:", bulkError.message || bulkError);
    const errors = [];
    try {
      if (removeRuleIds.length) await dnr.updateDynamicRules({ removeRuleIds });
    } catch (removeError) {
      errors.push(`Remove old phishing rules: ${removeError.message || String(removeError)}`);
      let appliedRules = null;
      try { appliedRules = (await dnr.getDynamicRules()).length; }
      catch (readError) { errors.push(`Read remaining phishing rules: ${readError.message || String(readError)}`); }
      return { ok: false, errors, appliedRules, expectedRules };
    }
    for (const rule of addRules) {
      if (rule.condition.regexFilter && typeof dnr.isRegexSupported === "function") {
        try {
          const support = await dnr.isRegexSupported({ regex: rule.condition.regexFilter });
          if (!support.isSupported) {
            errors.push(`Phishing rule ${rule.id}, condition.regexFilter, target ${ruleTarget(rule)}: Chrome rejected this regex (${support.reason || "unsupported regex"})`);
            continue;
          }
        } catch (validationError) {
          errors.push(`Phishing rule ${rule.id}, condition.regexFilter validation unavailable: ${validationError.message || String(validationError)}`);
        }
      }
      try {
        await dnr.updateDynamicRules({ addRules: [rule] });
      } catch (ruleError) {
        const message = ruleError.message || String(ruleError);
        const field = message.match(/rules\[\d+\]\.([A-Za-z0-9_.]+)/)?.[1] || "field not identified by Chrome";
        errors.push(`Phishing rule ${rule.id}, ${field}, target ${ruleTarget(rule)}: ${message}`);
      }
    }
    let applied;
    try {
      applied = await dnr.getDynamicRules();
    } catch (e) {
      errors.push(`Verify applied phishing rules: ${e.message || String(e)}`);
      return { ok: false, errors, appliedRules: null, expectedRules };
    }
    const appliedIds = new Set(applied.map((rule) => rule.id));
    for (const rule of addRules) {
      if (!appliedIds.has(rule.id) && !errors.some((error) => error.startsWith(`Phishing rule ${rule.id},`))) {
        errors.push(`Phishing rule ${rule.id}, unknown field, was not present after applying the rule set`);
      }
    }
    return {
      ok: errors.length === 0 && applied.length === expectedRules,
      errors,
      appliedRules: applied.length,
      expectedRules
    };
  }
}

// rule id -> domain for the static rulesets (used to explain *why* something was blocked)
let metaPromise = null;
export function getRuleMeta() {
  return (metaPromise ||= (async () => {
    const out = { ads: new Map(), trackers: new Map() };
    for (const [set, file] of [["ads", "rules.json"], ["trackers", "rules_trackers.json"]]) {
      try {
        const rules = await (await fetch(chrome.runtime.getURL(file))).json();
        for (const r of rules) {
          const d = r.condition.requestDomains;
          out[set].set(r.id, d?.length === 1 ? d[0] : d ? "pop-up network list" : r.condition.urlFilter || "");
        }
      } catch (e) { console.warn("[Privora] could not load rule metadata", file, e); }
    }
    return out;
  })());
}
