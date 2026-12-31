import assert from "node:assert/strict";
import { calculateRisk } from "../src/phishing/riskScoring.js";

// No evidence
const safe = calculateRisk([]);
assert.equal(safe.score, 0);
assert.equal(safe.level, "low");
assert.equal(safe.risky, false);

// One weak signal
const weak = calculateRisk([
  { code: "MANY_SUBDOMAINS", weight: 1, reason: "Many subdomains." }
]);
assert.equal(weak.score, 10);
assert.equal(weak.risky, false);

// One stronger signal
const moderate = calculateRisk([
  { code: "IP_HOST", weight: 2, reason: "IP address used." }
]);
assert.equal(moderate.score, 20);
assert.equal(moderate.level, "caution");
assert.equal(moderate.risky, true);

// Multiple independent signals
const high = calculateRisk([
  { code: "IP_HOST", weight: 2, reason: "IP address used." },
  { code: "URL_CREDENTIALS", weight: 3, reason: "URL credentials." },
  { code: "PUNYCODE_HOST", weight: 2, reason: "Punycode hostname." }
]);
assert.equal(high.score, 70);
assert.equal(high.level, "critical");

// Duplicate signals must not inflate the score.
const duplicate = calculateRisk([
  { code: "IP_HOST", weight: 2, reason: "IP address used." },
  { code: "IP_HOST", weight: 2, reason: "IP address used again." }
]);
assert.equal(duplicate.score, 20);
assert.equal(duplicate.signals.length, 1);

// Score is capped
const capped = calculateRisk([
  { code: "A", weight: 20, reason: "A" },
  { code: "B", weight: 20, reason: "B" }
]);
assert.equal(capped.score, 100);

console.log("Risk scoring tests passed.");
