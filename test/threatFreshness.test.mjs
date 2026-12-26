
import assert from "node:assert/strict";
import { getSourceFreshness } from "../src/threats.js";

const now = 1_800_000_000_000;
const hour = 60 * 60 * 1000;

const source = (ageHours) => ({
  enabled: true,
  lastSuccess: now - ageHours * hour
});

// Freshness boundaries for a 12-hour update interval.
assert.equal(getSourceFreshness(source(0), 12, now), "fresh");
assert.equal(getSourceFreshness(source(12), 12, now), "fresh");
assert.equal(getSourceFreshness(source(18), 12, now), "fresh");
assert.equal(getSourceFreshness(source(18.1), 12, now), "aging");
assert.equal(getSourceFreshness(source(24), 12, now), "aging");
assert.equal(getSourceFreshness(source(24.1), 12, now), "stale");

// Other supported update intervals.
assert.equal(getSourceFreshness(source(9), 6, now), "fresh");
assert.equal(getSourceFreshness(source(36), 24, now), "fresh");
assert.equal(getSourceFreshness(source(36.1), 24, now), "aging");
assert.equal(getSourceFreshness(source(145), 72, now), "stale");

// Missing, invalid and disabled sources.
assert.equal(getSourceFreshness(undefined, 12, now), "never_updated");
assert.equal(getSourceFreshness({ enabled: true }, 12, now), "never_updated");
assert.equal(
  getSourceFreshness({ enabled: true, lastSuccess: "invalid" }, 12, now),
  "never_updated"
);
assert.equal(getSourceFreshness({ enabled: false }, 12, now), "disabled");

console.log("all threat freshness tests passed");
