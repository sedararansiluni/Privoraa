
import assert from "node:assert/strict";
import {
  parseOpenPhish,
  parseHostfile,
  buildUrlhausExportUrl
} from "../src/threats.js";

// 1. Valid root-domain phishing entry
const root = parseOpenPhish(
  "https://phish-fixture.invalid/"
);
assert.deepEqual(root.domains, ["phish-fixture.invalid"]);
assert.deepEqual(root.urls, []);

// 2. Valid deep-link phishing entry
const deepLink = parseOpenPhish(
  "https://compromised.example/login"
);
assert.deepEqual(deepLink.domains, []);
assert.deepEqual(deepLink.urls, [
  "https://compromised.example/login"
]);

// 3. Duplicate entries are deduplicated
const duplicates = parseOpenPhish(
  "https://duplicate.example/\nhttps://duplicate.example/"
);
assert.equal(duplicates.domains.length, 1);

// 4. Shared hosting is not blocked at domain level
const sharedRoot = parseOpenPhish(
  "https://example.pages.dev/"
);
assert.deepEqual(sharedRoot.domains, []);
assert.deepEqual(sharedRoot.urls, []);

// 5. Deep links on shared hosting remain exact URL entries
const sharedDeepLink = parseOpenPhish(
  "https://example.pages.dev/login"
);
assert.deepEqual(sharedDeepLink.urls, [
  "https://example.pages.dev/login"
]);

// 6. Invalid URLs and unsupported protocols are rejected
const invalid = parseOpenPhish(
  "not-a-url\nftp://invalid.example/file"
);
assert.deepEqual(invalid, { domains: [], urls: [] });

// 7. URL fragments are removed
const fragment = parseOpenPhish(
  "https://fragment.example/login#tracking"
);
assert.deepEqual(fragment.urls, [
  "https://fragment.example/login"
]);

// 8. Overlength entries are rejected
const longEntry = "https://long.example/" + "a".repeat(300);
assert.deepEqual(
  parseOpenPhish(longEntry),
  { domains: [], urls: [] }
);

// 9. Hostfile parsing
const hosts = parseHostfile(
  "127.0.0.1 malware-fixture.invalid\n" +
  "127.0.0.1 malware-fixture.invalid\n" +
  "127.0.0.1 example.pages.dev\n" +
  "# comment"
);
assert.deepEqual(hosts, ["malware-fixture.invalid"]);

// URLhaus authenticated export URL
const fakeAuthKey = "TEST_KEY_123";

assert.equal(
  buildUrlhausExportUrl(fakeAuthKey),
  "https://urlhaus-api.abuse.ch/v2/files/exports/TEST_KEY_123/hostfile.txt"
);

// Reject missing credentials
assert.throws(
  () => buildUrlhausExportUrl(""),
  /Auth-Key is not configured/
);

assert.throws(
  () => buildUrlhausExportUrl(null),
  /Auth-Key is not configured/
);

console.log("all threat-feed parser tests passed");
