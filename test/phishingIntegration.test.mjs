import assert from "node:assert/strict";
import { scan } from "../src/detector.js";

const index = {
  hosts: new Map([["bad.example", "o"]]),
  urls: new Map()
};

const cases = [
  ["Legitimate Google", "https://www.google.com/", "no_known"],
  ["Legitimate Microsoft login", "https://login.microsoft.com/", "no_known"],
  ["Legitimate Google account", "https://accounts.google.com/", "no_known"],
  ["Amazon review domain", "https://amazon-reviews.example/", "no_known"],
  ["Amazon character substitution", "https://amaz0n.example/", "suspicious"],
  ["PayPal character substitution", "https://paypa1.example/", "suspicious"],
  ["IP address", "https://192.0.2.10/login", "suspicious"],
  ["Punycode hostname", "https://xn--pple-43d.example/", "suspicious"],
  ["Deep hostname", "https://a.b.c.d.example/", "no_known"],
  ["Generic login hostname", "https://login.example/", "no_known"],
  ["Known threat feed match", "https://bad.example/", "malicious"]
];

for (const [name, url, expected] of cases) {
  const result = scan(index, url, { feedsLoaded: true });

  console.log(
    `${result.verdict === expected ? "PASS" : "FAIL"} | ${name} | ${result.verdict}`
  );

  assert.equal(result.verdict, expected, name);
}

// Threat-feed match must override allowlisting.
assert.equal(
  scan(index, "https://bad.example/", {
    allowlist: ["bad.example"],
    feedsLoaded: true
  }).verdict,
  "malicious"
);

// Allowlisting must still work.
assert.equal(
  scan(index, "https://trusted.example/", {
    allowlist: ["trusted.example"],
    feedsLoaded: true
  }).verdict,
  "no_known"
);

// Heuristics must still operate when feeds are unavailable.
assert.equal(
  scan(index, "https://amaz0n.example/", {
    feedsLoaded: false
  }).verdict,
  "suspicious"
);

// Unknown URLs without feeds must remain not_checked.
assert.equal(
  scan(index, "https://unknown.example/", {
    feedsLoaded: false
  }).verdict,
  "not_checked"
);

console.log("Integrated phishing matrix passed.");
