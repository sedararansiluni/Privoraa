import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import { decidePopup } from "../src/popupDecisionEngine.js";

const base = {
  provenance: "DOM_BRIDGE_UNVERIFIED",
  threat: "NOT_KNOWN_THREAT",
  activation: "USER_ACTIVATED"
};

assert.equal(decidePopup({ ...base, method: "window_open", origin: "EXTERNAL_DESTINATION" }, { enabled: true, popupGuard: true }).decision, "REVIEW");
assert.equal(decidePopup({ ...base, method: "target_blank_click", origin: "EXTERNAL_DESTINATION" }, { enabled: true, popupGuard: true }).decision, "ALLOW");
assert.equal(decidePopup({ ...base, method: "target_blank_click", origin: "SAME_ORIGIN" }, { enabled: true, popupGuard: true }).decision, "ALLOW");

for (const destination of ["aliexpress.com", "paypal.com", "netflix.com"]) {
  assert.equal(decidePopup({ ...base, method: "target_blank_click", origin: "EXTERNAL_DESTINATION", destination }, { enabled: true, popupGuard: true }).decision, "ALLOW");
}

assert.equal(decidePopup({
  ...base,
  method: "window_open",
  origin: "EXTERNAL_DESTINATION",
  threat: "KNOWN_THREAT"
}, { enabled: true, popupGuard: true }).decision, "BLOCK_RECOMMENDED");

const guard = readFileSync(new URL("../popup_guard_main.js", import.meta.url), "utf8");
for (const marker of ["CLICK_OVERLAY", "MULTIPLE_POPUPS", "SCRIPTED_EXTERNAL_POPUP", "LINK_CLICK_HIJACK"]) {
  assert.ok(guard.includes(marker), marker);
}

console.log("popup policy tests passed");
