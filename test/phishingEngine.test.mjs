import assert from "node:assert/strict";
import { analyzePhishingUrl } from "../src/phishing/phishingEngine.js";

// Legitimate brand domains
for (const url of [
  "https://www.amazon.com/",
  "https://login.microsoft.com/",
  "https://accounts.google.com/",
  "https://www.paypal.com/"
]) {
  const result = analyzePhishingUrl(url);
  assert.equal(result.valid, true);
  assert.equal(result.risky, false, `${url} should not be suspicious`);
}

// Brand impersonation
const fakeAmazon = analyzePhishingUrl("https://amaz0n.example/");
assert.equal(fakeAmazon.risky, true);
assert.ok(fakeAmazon.score >= 20);
assert.ok(fakeAmazon.reasons.length > 0);

// IP destination
const ip = analyzePhishingUrl("https://192.0.2.10/login");
assert.equal(ip.risky, true);
assert.ok(ip.signals.some(s => s.code === "IP_HOST"));

// URL credentials
const credentials = analyzePhishingUrl("https://user@example.com/");
assert.equal(credentials.risky, true);

// Deep hostname
const deep = analyzePhishingUrl("https://a.b.c.d.example.com/");
assert.equal(deep.risky, false);

// Invalid URL
const invalid = analyzePhishingUrl("javascript:alert(1)");
assert.equal(invalid.valid, false);
assert.equal(invalid.risky, false);

// Unicode homograph detection
const fakePaypal = analyzePhishingUrl(
  "https://p\u0430ypal.example/"
);

assert.equal(fakePaypal.valid, true);

assert.ok(
  fakePaypal.signals.some(
    signal => signal.code === "HOMOGRAPH_LOOKALIKE"
  ),
  "Unicode lookalike should produce a homograph signal"
);

assert.ok(
  fakePaypal.risky,
  "Unicode lookalike should contribute to phishing risk"
);

// Mixed-script hostname
const mixedScript = analyzePhishingUrl(
  "https://ab\u0430c.example/"
);

assert.ok(
  mixedScript.signals.some(
    signal => signal.code === "HOMOGRAPH_MIXED_SCRIPT"
  ),
  "Mixed-script hostname should be detected"
);

console.log("Unified phishing engine tests passed.");
