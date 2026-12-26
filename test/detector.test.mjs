import assert from "node:assert/strict";
import { scan, unwrapRedirect, normalizeUrl, tally } from "../src/detector.js";
import { parseOpenPhish } from "../src/threats.js";
const index = { hosts: new Map([["bad.example", "o"]]), urls: new Map() };
const v = (u, o = { feedsLoaded: true }) => scan(index, u, o).verdict;
assert.equal(v("http://login.bad.example/a"), "malicious");
// Known malicious entries must take priority over the allowlist.
assert.equal(
  scan(index, "https://bad.example/", {
    allowlist: ["bad.example"],
    feedsLoaded: true
  }).verdict,
  "malicious"
);

// Allowlisted domains without known threat matches remain trusted.
const allowlisted = scan(index, "https://trusted.example/", {
  allowlist: ["trusted.example"],
  feedsLoaded: true
});
assert.equal(allowlisted.verdict, "no_known");
assert.equal(allowlisted.source, "Your allowlist");
assert.equal(v("notbad.example"), "no_known");
assert.equal(v("https://www.amazon.com/"), "no_known");
assert.equal(v("https://amazon-reviews.example/"), "no_known");
assert.equal(v("https://amaz0n.example/"), "suspicious");
assert.equal(v("https://paypal-login.example/"), "suspicious");
assert.equal(v("https://unknown.example/", {}), "not_checked");
assert.equal(v("javascript:alert(1)"), "error");
assert.equal(normalizeUrl("not a url"), "");
const feedFixture = parseOpenPhish("https://fixture-phish.invalid/login?campaign=controlled#fragment");
assert.deepEqual(feedFixture, { domains: [], urls: ["https://fixture-phish.invalid/login?campaign=controlled"] });
const fixtureIndex = { hosts: new Map(), urls: new Map([[feedFixture.urls[0], "o"]]) };
assert.equal(scan(fixtureIndex, feedFixture.urls[0] + "#ignored").verdict, "malicious");
const safeBrowsingTest = scan(index, "https://testsafebrowsing.appspot.com/s/phishing.html", { feedsLoaded: true });
assert.equal(safeBrowsingTest.verdict, "no_known");
assert.match(safeBrowsingTest.reason, /does not establish that the site is safe/i);
const t = "https://bad.example/x";
assert.equal(unwrapRedirect("https://www.google.com/url?q=" + encodeURIComponent(t)), t);
assert.equal(unwrapRedirect("https://www.bing.com/ck/a?u=a1" + Buffer.from(t).toString("base64url")), t);
const p = tally(tally(null, "manual", { verdict: "malicious", source: "x" }, "d"), "blocked", { verdict: "malicious", source: "x" }, "d");
assert.deepEqual([p.manual, p.blocked, p.search, p.verdicts.malicious], [1, 1, 0, 1]);
console.log("all detector tests passed");
