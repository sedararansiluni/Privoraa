import assert from "node:assert/strict";
import { classifyPopupEvent } from "../src/popupClassifier.js";
import { BUILTIN_DOMAINS, parseOpenPhish } from "../src/threats.js";

const base = {
  pageOrigin: "https://source.example",
  destination: "https://destination.example/path",
  timestamp: 123
};

function classify(event, extra = {}) {
  return classifyPopupEvent(event, {
    index: { hosts: new Map(), urls: new Map() },
    allowlist: [],
    sourcesEnabled: true,
    ...extra
  });
}

let r = classify({ ...base, method: "window_open", userActivationActive: true });
assert.equal(r.activation, "USER_ACTIVATED");
assert.equal(r.origin, "EXTERNAL_DESTINATION");
assert.equal(r.threat, "NOT_KNOWN_THREAT");

r = classify({ ...base, method: "window_open", userActivationActive: false });
assert.equal(r.activation, "NO_USER_ACTIVATION");

r = classify({ ...base, method: "window_open" });
assert.equal(r.activation, "ACTIVATION_UNKNOWN");

r = classify({ ...base, method: "target_blank_click", trusted: true });
assert.equal(r.activation, "USER_ACTIVATED");
r = classify({ ...base, method: "target_blank_click", trusted: false });
assert.equal(r.activation, "NO_USER_ACTIVATION");

r = classify({ ...base, pageOrigin: "https://destination.example", method: "window_open", userActivationActive: true });
assert.equal(r.origin, "SAME_ORIGIN");

r = classify({ ...base, pageOrigin: "not a url", method: "window_open", userActivationActive: true });
assert.equal(r.origin, "ORIGIN_UNKNOWN");
assert.equal(classify({ ...base, destination: "javascript:alert(1)", method: "window_open", userActivationActive: true }).origin, "ORIGIN_UNKNOWN");

const builtin = BUILTIN_DOMAINS[0];
r = classify({
  ...base,
  destination: `https://${builtin}/`,
  method: "window_open",
  userActivationActive: true
}, {
  index: { hosts: new Map([[builtin, "b"]]), urls: new Map() },
  sourcesEnabled: false
});
assert.equal(r.threat, "KNOWN_THREAT");

r = classify({
  ...base,
  destination: "https://allowed.example/login",
  method: "window_open",
  userActivationActive: true
}, { allowlist: ["allowed.example"] });
assert.equal(r.threat, "ALLOWLISTED");
assert.equal(r.allowlisted, true);

r = classify({
  ...base,
  destination: `https://${builtin}/`,
  method: "window_open",
  userActivationActive: true
}, {
  index: { hosts: new Map([[builtin, "b"]]), urls: new Map() },
  allowlist: [builtin],
  sourcesEnabled: false
});
assert.equal(r.threat, "KNOWN_THREAT");
assert.equal(r.allowlisted, true);

r = classify(base, { index: null, sourcesEnabled: true });
assert.equal(r.threat, "UNAVAILABLE");

r = classify({ ...base, destination: "https://accounts.google.com/login", method: "window_open", userActivationActive: true }, {
  index: {
    hosts: new Map(),
    urls: new Map([["https://accounts.google.com/login", "o"]])
  }
});
assert.equal(r.threat, "KNOWN_THREAT");

const sharedFeed = parseOpenPhish([
  "https://google.com/",
  "https://accounts.google.com/oauth/callback"
].join("\n"));
assert.deepEqual(sharedFeed.domains, []);
assert.equal(sharedFeed.urls.includes("https://accounts.google.com/oauth/callback"), true);

r = classify({ ...base, destination: "https://login.example/oauth", method: "window_open", userActivationActive: true });
assert.equal(r.activation, "USER_ACTIVATED");
assert.equal(r.origin, "EXTERNAL_DESTINATION");
assert.equal(r.threat, "NOT_KNOWN_THREAT");

r = classify({ ...base, destination: "https://payments.example/checkout", method: "window_open", userActivationActive: false });
assert.equal(r.activation, "NO_USER_ACTIVATION");
assert.equal(r.origin, "EXTERNAL_DESTINATION");
assert.equal(r.threat, "NOT_KNOWN_THREAT");
