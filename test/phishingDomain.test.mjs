import assert from "node:assert/strict";
import {
  analyzeDomain,
  registrableDomain
} from "../src/phishing/domainAnalysis.js";

// Ordinary domains
assert.equal(
  registrableDomain("www.example.com"),
  "example.com"
);

// Multi-label public suffix examples
assert.equal(
  registrableDomain("shop.example.co.uk"),
  "example.co.uk"
);

assert.equal(
  registrableDomain("www.example.com.au"),
  "example.com.au"
);

// Brand subdomains should not themselves be treated as impersonation.
const microsoft = analyzeDomain("login.microsoft.com");
assert.equal(microsoft.registrableDomain, "microsoft.com");
assert.deepEqual(microsoft.subdomains, ["login"]);
assert.equal(microsoft.signals.some(s => s.code === "MANY_SUBDOMAINS"), false);

// Deep hostname
const deep = analyzeDomain("a.b.c.d.example.com");
assert.equal(deep.registrableDomain, "example.com");
assert.equal(deep.signals.some(s => s.code === "MANY_SUBDOMAINS"), true);

// Long numeric subdomain
const numeric = analyzeDomain("123456.example.com");
assert.equal(numeric.signals.some(s => s.code === "NUMERIC_SUBDOMAIN"), true);

// Long hostname label
const longLabel = analyzeDomain(
  "this-is-an-unusually-long-hostname-label.example.com"
);
assert.equal(
  longLabel.signals.some(s => s.code === "LONG_HOST_LABEL"),
  true
);

// IP addresses
const ip = analyzeDomain("192.0.2.10");
assert.equal(ip.registrableDomain, "192.0.2.10");
assert.deepEqual(ip.subdomains, []);

console.log("Domain analysis tests passed.");
