import assert from "node:assert/strict";
import { decidePopup } from "../src/popupDecisionEngine.js";

const settings = { enabled: true, popupGuard: true };
const base = {
  activation: "USER_ACTIVATED",
  origin: "EXTERNAL_DESTINATION",
  threat: "NOT_KNOWN_THREAT",
  provenance: "DOM_BRIDGE_UNVERIFIED"
};

for (const activation of ["USER_ACTIVATED", "NO_USER_ACTIVATION", "ACTIVATION_UNKNOWN"]) {
  const result = decidePopup({ ...base, activation, threat: "KNOWN_THREAT" }, settings);
  assert.equal(result.decision, "BLOCK_RECOMMENDED");
}

let result = decidePopup({ ...base, threat: "KNOWN_THREAT", allowlisted: true }, settings);
assert.equal(result.decision, "BLOCK_RECOMMENDED");

result = decidePopup(base, settings);
assert.equal(result.decision, "REVIEW");
assert.equal(result.reasons.some((r) => r.code === "DOM_BRIDGE_UNVERIFIED"), true);
assert.equal(result.reasons.some((r) => r.code === "USER_ACTIVATION_NOT_SAFETY"), true);

result = decidePopup({ ...base, method: "target_blank_click" }, settings);
assert.equal(result.decision, "ALLOW");

result = decidePopup({ ...base, activation: "NO_USER_ACTIVATION" }, settings);
assert.equal(result.decision, "WARN_USER");

result = decidePopup({ ...base, activation: "ACTIVATION_UNKNOWN" }, settings);
assert.equal(result.decision, "REVIEW");

result = decidePopup({ ...base, origin: "ORIGIN_UNKNOWN" }, settings);
assert.equal(result.decision, "REVIEW");

result = decidePopup({ ...base, destination: "javascript:alert(1)", origin: "ORIGIN_UNKNOWN" }, settings);
assert.equal(result.decision, "REVIEW");

result = decidePopup({ ...base, threat: "UNAVAILABLE" }, settings);
assert.equal(result.decision, "REVIEW");
assert.equal(result.reasons.some((r) => r.code === "THREAT_LOOKUP_UNAVAILABLE"), true);

result = decidePopup(base, { enabled: false, popupGuard: true });
assert.equal(result.decision, "REVIEW");
assert.equal(result.reasons.some((r) => r.code === "POPUP_GUARD_DISABLED"), true);

result = decidePopup(base, { enabled: true, popupGuard: false });
assert.equal(result.decision, "REVIEW");

result = decidePopup({ ...base, provenance: "DOM_BRIDGE_UNVERIFIED" }, settings);
assert.equal(result.reasons.some((r) => r.code === "DOM_BRIDGE_UNVERIFIED"), true);

result = decidePopup({ ...base, threat: "ALLOWLISTED", allowlisted: true }, settings);
assert.equal(result.decision, "ALLOW");

result = decidePopup(null, settings);
assert.equal(result.decision, "REVIEW");
