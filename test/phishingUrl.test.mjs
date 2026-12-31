import assert from "node:assert/strict";
import { analyzeUrl } from "../src/phishing/urlAnalysis.js";

function hasSignal(result, code) {
  return result.signals.some(signal => signal.code === code);
}

// Normal URLs
const normal = analyzeUrl("https://www.example.com/");
assert.equal(normal.valid, true);
assert.equal(normal.hostname, "www.example.com");
assert.equal(normal.signals.length, 0);

// URL credentials
assert.equal(
  hasSignal(analyzeUrl("https://user:password@example.com/"), "URL_CREDENTIALS"),
  true
);

// IP destination
assert.equal(
  hasSignal(analyzeUrl("https://192.0.2.10/login"), "IP_HOST"),
  true
);

// Punycode alone is not a risk signal; decoded lookalikes are
// checked by the homograph detector.
assert.equal(
  hasSignal(analyzeUrl("https://xn--pple-43d.example/"), "PUNYCODE_HOST"),
  false
);

// Repeated encoding
assert.equal(
  hasSignal(analyzeUrl("https://example.com/%252e%252e/login"), "DOUBLE_ENCODING"),
  true
);

// Unusual port
assert.equal(
  hasSignal(analyzeUrl("https://example.com:8443/login"), "UNCOMMON_PORT"),
  true
);

// Unsupported schemes and malformed input
assert.equal(analyzeUrl("javascript:alert(1)").valid, false);
assert.equal(analyzeUrl("not a valid URL").valid, false);
assert.equal(analyzeUrl("").valid, false);

console.log("URL analysis tests passed.");
