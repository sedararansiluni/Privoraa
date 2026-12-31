import { BRANDS, detectBrandImpersonation } from "./brandDetection.js";
import { LOOKALIKE_MAP, analyzeHomograph } from "./homographDetection.js";
import { COMMON_MULTI_LABEL_SUFFIXES } from "./domainAnalysis.js";

const ALPHANUMERIC = "abcdefghijklmnopqrstuvwxyz0123456789";
const DNS_LABEL = /^(?!-)[a-z0-9-]{1,63}(?<!-)$/;
const LURE_WORDS = [
  "login",
  "signin",
  "verify",
  "secure",
  "account",
  "update",
  "confirm",
  "wallet",
  "password"
];
const COMMON_SUBSTITUTIONS = {
  o: ["0"],
  l: ["1"],
  e: ["3"],
  s: ["5"],
  m: ["rn"],
  w: ["vv"]
};

// Leave room for the fixed URL/host portions of the DNR regex.
// Chrome limits each compiled regex rule to less than 2 KB.
const MAX_ALTERNATION_LENGTH = 900;
let cachedVariants = null;

function safeLabel(value) {
  return typeof value === "string" && DNS_LABEL.test(value);
}

function addIfDetected(brand, label, target) {
  const candidate = String(label).toLowerCase();
  if (!safeLabel(candidate)) return;

  const result = detectBrandImpersonation(candidate + ".example");
  if (result.detected && result.brand === brand) {
    target.add(candidate);
  }
}

function generateAsciiVariants(brand) {
  const detected = new Set();

  // Single-character insertions, deletions and substitutions mirror
  // the one-edit typo rule used by detectBrandImpersonation().
  if (brand.length >= 6) {
    for (let index = 0; index < brand.length; index++) {
      addIfDetected(brand, brand.slice(0, index) + brand.slice(index + 1), detected);

      for (const character of ALPHANUMERIC) {
        if (character !== brand[index]) {
          addIfDetected(
            brand,
            brand.slice(0, index) + character + brand.slice(index + 1),
            detected
          );
        }
      }
    }

    for (let index = 0; index <= brand.length; index++) {
      for (const character of ALPHANUMERIC) {
        addIfDetected(
          brand,
          brand.slice(0, index) + character + brand.slice(index),
          detected
        );
      }
    }
  }

  // Generate the common character substitutions that the scanner normalizes.
  function visit(index, replacements, value) {
    if (index === brand.length) {
      if (replacements > 0) addIfDetected(brand, value, detected);
      return;
    }

    visit(index + 1, replacements, value + brand[index]);

    if (replacements >= 2) return;
    for (const replacement of COMMON_SUBSTITUTIONS[brand[index]] || []) {
      visit(index + 1, replacements + 1, value + replacement);
    }
  }

  visit(0, 0, "");

  // The existing detector explicitly treats these lure combinations as
  // suspicious both in the registrable label and in a subdomain.
  const lureLabels = new Set();
  for (const word of LURE_WORDS) {
    for (const label of [brand + "-" + word, word + "-" + brand]) {
      addIfDetected(brand, label, detected);
      if (detected.has(label)) lureLabels.add(label);
    }
  }

  return { direct: detected, lure: lureLabels };
}

function encodeUnicodeLookalike(label) {
  try {
    const hostname = new URL("https://" + label + ".example/").hostname;
    const asciiLabel = hostname.split(".")[0].toLowerCase();
    return safeLabel(asciiLabel) ? asciiLabel : "";
  } catch {
    return "";
  }
}

function generateUnicodeVariants(brand) {
  const aliasesByLatin = new Map();

  for (const [unicode, latin] of Object.entries(LOOKALIKE_MAP)) {
    const aliases = aliasesByLatin.get(latin) || [];
    aliases.push(unicode);
    aliasesByLatin.set(latin, aliases);
  }

  const variants = new Set();

  for (let index = 0; index < brand.length; index++) {
    for (const unicode of aliasesByLatin.get(brand[index]) || []) {
      const lookalike = brand.slice(0, index) + unicode + brand.slice(index + 1);

      if (!analyzeHomograph(lookalike + ".example").detected) continue;

      const ascii = encodeUnicodeLookalike(lookalike);
      if (ascii) variants.add(ascii);
    }
  }

  return variants;
}

function getBrandVariantSets() {
  if (cachedVariants) return cachedVariants;

  const result = new Map();

  for (const brand of Object.keys(BRANDS)) {
    const ascii = generateAsciiVariants(brand);
    const direct = new Set([...ascii.direct, ...generateUnicodeVariants(brand)]);

    result.set(brand, {
      direct: [...direct].sort(),
      lure: [...ascii.lure].sort()
    });
  }

  cachedVariants = result;
  return result;
}

function chunkAlternatives(values) {
  const chunks = [];
  let chunk = [];
  let length = 0;

  for (const value of values) {
    const addition = value.length + (chunk.length ? 1 : 0);

    if (chunk.length && length + addition > MAX_ALTERNATION_LENGTH) {
      chunks.push(chunk);
      chunk = [];
      length = 0;
    }

    chunk.push(value);
    length += value.length + (chunk.length > 1 ? 1 : 0);
  }

  if (chunk.length) chunks.push(chunk);
  return chunks;
}

function escapeRegex(value) {
  return value.replace(/[.*+?^${}()|[\]\\]/g, "\\$&");
}

function makeRule(id, warningUrl, alternatives, suffixPattern, excludedDomains, allowSubdomains) {
  const alternation = alternatives.map(escapeRegex).join("|");
  // Anchor the suspicious label immediately before the suffix. Wildcarded
  // preceding labels permit real subdomains while the suffix boundary prevents
  // a typo in a deeper unrelated hostname from matching.
  // The recognized suffix anchors the variant as the registrable label.
  const labelMatch = "(?:[a-z0-9-]{1,63}\\\\.)*(?:" + alternation + ")";

  const regexFilter =
    "^(https?://)(" +
    labelMatch +
    "\\." +
    suffixPattern +
    "(?::[0-9]{1,5})?)(/.*)$";

  return {
    id,
    priority: 3,
    action: {
      type: "redirect",
      redirect: {
        regexSubstitution: warningUrl + "#\\\\1\\\\2\\\\3"
      }
    },
    condition: {
      regexFilter,
      resourceTypes: ["main_frame"],
      excludedRequestDomains: excludedDomains
    }
  };
}

export function buildHeuristicNavigationRules({
  startId = 1,
  warningUrl,
  allowlist = []
} = {}) {
  if (!warningUrl) throw new Error("A warning page URL is required.");

  const suffixes = [...COMMON_MULTI_LABEL_SUFFIXES]
    .sort((a, b) => b.length - a.length)
    .map(escapeRegex);

  const suffixPattern =
    "(?:[a-z][a-z0-9-]{1,62}" +
    (suffixes.length ? "|" + suffixes.join("|") : "") +
    ")";

  const userAllowlist = allowlist
    .map(value => {
      let domain = String(value ?? "").toLowerCase();
      if (domain.startsWith(".")) domain = domain.slice(1);
      if (domain.endsWith(".")) domain = domain.slice(0, -1);
      return domain;
    })
    .filter(safeLabelOrDomain);

  const rules = [];
  let id = startId;

  for (const [brand, officialDomains] of Object.entries(BRANDS)) {
    const variants = getBrandVariantSets().get(brand);
    const excludedDomains = [...new Set([...officialDomains, ...userAllowlist])];

    for (const chunk of chunkAlternatives(variants.direct)) {
      rules.push(
        makeRule(id++, warningUrl, chunk, suffixPattern, excludedDomains, false)
      );
    }

    for (const chunk of chunkAlternatives(variants.lure)) {
      const anySuffix =
        "(?:[a-z0-9-]{2,63}\\.)*[a-z][a-z0-9-]{1,62}";

      rules.push(
        makeRule(id++, warningUrl, chunk, anySuffix, excludedDomains, true)
      );
    }
  }

  return rules;
}

function safeLabelOrDomain(value) {
  return typeof value === "string" &&
    value.length <= 253 &&
    value.split(".").every(safeLabel);
}
