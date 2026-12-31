import assert from "node:assert/strict";
import { analyzeHomograph } from "../src/phishing/homographDetection.js";

// Ordinary Latin domain
assert.equal(analyzeHomograph("example.com").detected, false);

// Cyrillic character resembling Latin "a"
assert.ok(
  analyzeHomograph("p\u0430ypal.example").signals.some(
    signal => signal.code === "HOMOGRAPH_LOOKALIKE"
  )
);

// Greek character resembling Latin "o"
assert.ok(
  analyzeHomograph("g\u03bfogle.example").signals.some(
    signal => signal.code === "HOMOGRAPH_LOOKALIKE"
  )
);

// Mixed Latin and Cyrillic scripts
assert.ok(
  analyzeHomograph("ab\u0430c.example").signals.some(
    signal => signal.code === "HOMOGRAPH_MIXED_SCRIPT"
  )
);

// Punycode encoding of a Latin/Cyrillic lookalike: "аpple"
const encodedApple = analyzeHomograph("xn--pple-43d.example");
assert.equal(encodedApple.detected, true);
assert.ok(
  encodedApple.signals.some(
    signal => signal.code === "HOMOGRAPH_MIXED_SCRIPT"
  )
);

// A genuine Cyrillic IDN must not be flagged just because it is Punycode.
assert.equal(
  analyzeHomograph("xn--e1afmkfd.example").detected,
  false
);

// A genuine accented Latin IDN must not be flagged.
assert.equal(
  analyzeHomograph("xn--caf-dma.example").detected,
  false
);

// Empty input
assert.equal(analyzeHomograph("").detected, false);

console.log("Homograph detection tests passed.");