import assert from "node:assert/strict";
import { buildHeuristicNavigationRules } from "../src/phishing/navigationRules.js";

const warningUrl = "chrome-extension://privora/warning.html";
const rules = buildHeuristicNavigationRules({
  startId: 100,
  warningUrl,
  allowlist: ["trusted.example"]
});

assert.ok(rules.length > 10, "heuristic navigation rules should be generated");
assert.ok(rules.length < 900, "heuristic rules must stay below the regex-rule budget");
assert.equal(new Set(rules.map(rule => rule.id)).size, rules.length);
assert.ok(rules.every(rule => rule.priority === 3));
assert.ok(rules.every(rule => rule.action.type === "redirect"));
assert.ok(rules.every(rule => rule.condition.resourceTypes.includes("main_frame")));
assert.ok(rules.every(rule => rule.condition.regexFilter.length < 500), "each DNR regex should remain compact");
assert.ok(rules.every(rule => rule.condition.excludedRequestDomains.includes("trusted.example")));

function matches(url) {
  const parsed = new URL(url);
  return rules.some(rule => {
    const excluded = rule.condition.excludedRequestDomains.some(domain =>
      parsed.hostname === domain || parsed.hostname.endsWith("." + domain)
    );
    return !excluded && new RegExp(rule.condition.regexFilter).test(url);
  });
}

const amazonMatchRules = rules.filter(rule =>
  new RegExp(rule.condition.regexFilter).test("https://amaz0n.example/")
);
console.log("Amazon rules generated:", rules.filter(rule =>
  rule.condition.regexFilter.includes("amaz0n")
).length);
console.log("Amazon rules matching test URL:", amazonMatchRules.map(rule => ({
  id: rule.id,
  regex: rule.condition.regexFilter
})));

// ASCII brand substitution and typo variants.
assert.equal(matches("https://amaz0n.example/"), true);
assert.equal(matches("https://amaz0n.example"), true);
assert.equal(matches("https://login.amaz0n.example/"), true);
assert.equal(matches("https://amaz0n.co.uk/"), true);
assert.equal(matches("https://paypa1.example/"), true);

// Lure wording in a registrable label and in a subdomain.
assert.equal(matches("https://amazon-login.example/"), true);
assert.equal(matches("https://paypal-login.attacker.example/"), true);
assert.equal(matches("https://amazon-login.attacker.example/"), true);

// Mixed-script IDNs are converted to their ASCII Punycode form for DNR matching.
assert.equal(matches("https://xn--pple-43d.example/"), true);
assert.equal(matches(new URL("https://p\u0430ypal.example/").href), true);

// Legitimate brand domains and ordinary domains must not match.
assert.equal(matches("https://amazon.com/"), false);
assert.equal(matches("https://www.paypal.com/"), false);
assert.equal(matches("https://google.example/"), false);
assert.equal(matches("https://safe.example/?next=amaz0n.example"), false);
assert.equal(matches("https://safe.example/amaz0n.example"), false);
assert.equal(matches("https://amaz0n.trusted.example/"), false);

// A typo-like label deeper than the registrable domain must not be matched.
assert.equal(matches("https://amaz0n.example.com/"), false);
assert.equal(matches("https://a.amaz0n.example.com/"), false);

console.log("Heuristic navigation rule tests passed.");
