import assert from "node:assert/strict";
import { detectBrandImpersonation } from "../src/phishing/brandDetection.js";

// Legitimate brand domains
for (const host of [
  "amazon.com",
  "www.amazon.com",
  "paypal.com",
  "login.microsoft.com",
  "accounts.google.com",
  "apple.com",
  "www.netflix.com"
]) {
  const result = detectBrandImpersonation(host);
  assert.equal(result.detected, false, `${host} should not be flagged`);
}

// Character substitution
assert.equal(
  detectBrandImpersonation("amaz0n.example").brand,
  "amazon"
);

assert.equal(
  detectBrandImpersonation("paypa1.example").brand,
  "paypal"
);

// Small spelling changes
assert.equal(
  detectBrandImpersonation("amazom.example").brand,
  "amazon"
);

// Brand embedded in an unrelated registrable domain
assert.equal(
  detectBrandImpersonation("amazon-login.example").brand,
  "amazon"
);

// Brand appearing only in a subdomain of an unrelated domain
assert.equal(
  detectBrandImpersonation("paypal.attacker.example").detected,
  false
);

// Empty and IP hosts
assert.equal(detectBrandImpersonation("").detected, false);
assert.equal(detectBrandImpersonation("192.0.2.10").detected, false);

console.log("Brand detection tests passed.");

assert.equal(
  detectBrandImpersonation("amazon-reviews.example").detected,
  false
);

assert.equal(
  detectBrandImpersonation("amazon-login.example").brand,
  "amazon"
);

// Additional legitimate brand domains
for (const host of [
  "binance.com",
  "www.linkedin.com",
  "github.com",
  "dropbox.com",
  "www.x.com"
]) {
  assert.equal(
    detectBrandImpersonation(host).detected,
    false,
    `${host} should not be flagged`
  );
}

// Additional brand character substitutions
assert.equal(
  detectBrandImpersonation("g00gle.example").brand,
  "google"
);

assert.equal(
  detectBrandImpersonation("arnazon.example").brand,
  "amazon"
);

// Additional brand typo detection
assert.equal(
  detectBrandImpersonation("linkedln.example").brand,
  "linkedin"
);

// Additional deceptive brand domains
assert.equal(
  detectBrandImpersonation("binance-login.example").brand,
  "binance"
);

// Suspicious brand subdomain
assert.equal(
  detectBrandImpersonation("paypal-login.attacker.example").brand,
  "paypal"
);

// Ordinary brand mention in subdomain must remain unflagged
assert.equal(
  detectBrandImpersonation("paypal.attacker.example").detected,
  false
);
