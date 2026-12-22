import assert from "node:assert/strict";
import { readFileSync } from "node:fs";

const source = readFileSync(new URL("../cosmetic.js", import.meta.url), "utf8");
assert.ok(source.includes("MutationObserver"));
assert.ok(source.includes("script[src]"));
assert.ok(source.includes("protectedContent"));
assert.ok(source.includes("data-privora-hidden"));
assert.ok(!source.includes("querySelector(\".ad"));

for (const marker of ["ad-banner", "ad-container", "advertisement", "sticky", "fixed"]) {
  assert.ok(source.includes(marker), marker);
}

console.log("cosmetic policy tests passed");
