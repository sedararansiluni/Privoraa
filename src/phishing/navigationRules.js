import { BRANDS, detectBrandImpersonation } from "./brandDetection.js";
import { LOOKALIKE_MAP, analyzeHomograph } from "./homographDetection.js";
import { COMMON_MULTI_LABEL_SUFFIXES } from "./domainAnalysis.js";

// Navigation DNR rules use compact, anchored patterns. The manual scanner
// intentionally remains broader than the patterns installed in Chrome.
const COMMON_SUBSTITUTIONS = {
  o: ["0"],
  l: ["1"],
  e: ["3"],
  s: ["5"],
  m: ["rn"],
  w: ["vv"]
};

const LURE_WORDS = [
  "login", "signin", "verify", "secure", "account",
  "update", "confirm", "wallet", "password"
];

// We enumerate a few common leading labels instead of using an unbounded
// subdomain wildcard. This keeps RE2 compilation small and bounded.
const DIRECT_HOST_PREFIXES = ["", "www.", "login."];
const LURE_HOST_PREFIXES = [""];

const DNS_LABEL = /^(?!-)[a-z0-9-]{1,63}(?<!-)$/;
const MAX_HEURISTIC_REGEX_RULES = 800;

function safeLabel(value) {
  return typeof value === "string" && DNS_LABEL.test(value);
}

function normaliseDomain(value) {
  let domain = String(value ?? "").trim().toLowerCase();
  if (domain.startsWith(".")) domain = domain.slice(1);
  if (domain.endsWith(".")) domain = domain.slice(0, -1);
  return domain;
}

function safeDomain(value) {
  return typeof value === "string" &&
    value.length <= 253 &&
    value.split(".").every(safeLabel);
}

function addDetectedLabel(brand, candidate, labels) {
  const label = String(candidate).toLowerCase();
  if (!safeLabel(label)) return;

  const result = detectBrandImpersonation(label + ".example");
  if (result.detected && result.brand === brand) labels.add(label);
}

function encodeUnicodeLabel(label) {
  try {
    const host = new URL("https://" + label + ".example/").hostname;
    const ascii = host.split(".")[0].toLowerCase();
    return safeLabel(ascii) ? ascii : "";
  } catch {
    return "";
  }
}

function generateDirectLookalikes(brand) {
  const labels = new Set();

  // Only generate character substitutions explicitly supported by the
  // scanner's normalizer. Exhaustive one-edit typos remain scanner-only.
  for (let index = 0; index < brand.length; index++) {
    for (const replacement of COMMON_SUBSTITUTIONS[brand[index]] || []) {
      addDetectedLabel(
        brand,
        brand.slice(0, index) + replacement + brand.slice(index + 1),
        labels
      );
    }
  }

  const aliasesByLatin = new Map();
  for (const [unicode, latin] of Object.entries(LOOKALIKE_MAP)) {
    const aliases = aliasesByLatin.get(latin) || [];
    aliases.push(unicode);
    aliasesByLatin.set(latin, aliases);
  }

  for (let index = 0; index < brand.length; index++) {
    for (const unicode of aliasesByLatin.get(brand[index]) || []) {
      const unicodeLabel = brand.slice(0, index) + unicode + brand.slice(index + 1);
      if (!analyzeHomograph(unicodeLabel + ".example").detected) continue;

      const asciiLabel = encodeUnicodeLabel(unicodeLabel);
      if (asciiLabel) labels.add(asciiLabel);
    }
  }

  return [...labels].sort();
}

function generateLureLabels(brand) {
  // The single-letter "x" brand is too generic for domain-wide navigation rules.
  if (brand.length < 3) return [];

  const labels = new Set();
  for (const word of LURE_WORDS) {
    for (const candidate of [brand + "-" + word, word + "-" + brand]) {
      addDetectedLabel(brand, candidate, labels);
    }
  }
  return [...labels].sort();
}

function escapeRegex(value) {
  return value.replace(/[.*+?^${}()|[\]\\]/g, "\\$&");
}

const TWO_PART_PUBLIC_SUFFIXES = [
  "co.uk", "org.uk", "ac.uk", "gov.uk",
  "com.au", "net.au", "org.au", "edu.au",
  "co.nz", "org.nz", "govt.nz",
  "co.jp", "ne.jp",
  "com.br", "com.cn", "com.hk", "com.sg",
  "co.in", "firm.in", "net.in", "org.in",
  "co.za", "org.za",
  "com.mx", "com.tr", "com.tw", "com.ar",
  "com.my", "com.ph", "com.id", "com.pl"
].map(escapeRegex);

const PUBLIC_SUFFIX_PATTERN =
  "(?:[a-z0-9-]{2,63}|(?:" +
  TWO_PART_PUBLIC_SUFFIXES.join("|") +
  "))";

function makeRule(id, warningUrl, label, prefix, excludedDomains, allowOneSubdomain) {
  const hostPrefix = escapeRegex(prefix);
  const suspiciousLabel = escapeRegex(label);

  // Match one ordinary suffix (example.com) or one of the compact,
  // explicitly listed two-part suffixes (example.co.uk). Lure labels
  // may additionally appear one label below the registrable domain.
  const domainTail = allowOneSubdomain
    ? "(?:[a-z0-9-]{1,63}\\\\.)?" + PUBLIC_SUFFIX_PATTERN
    : PUBLIC_SUFFIX_PATTERN;

  // Capture the complete original URL for warning.html#<original-url>.
  // This pattern avoids the large suffix alternation that Chrome's
  // regex compiler previously rejected with memoryLimitExceeded.
  const regexFilter =
    "^((?:https?://)" +
    hostPrefix +
    suspiciousLabel +
    "\\\\." +
    domainTail +
    "(?::[0-9]{1,5})?(?:[/?#].*)?)$";

  return {
    id,
    priority: 3,
    action: {
      type: "redirect",
      redirect: {
        regexSubstitution: warningUrl + "#\\\\1"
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

  const userAllowlist = [
    ...new Set(allowlist.map(normaliseDomain).filter(safeDomain))
  ];

  const rules = [];
  let id = startId;

  for (const [brand, officialDomains] of Object.entries(BRANDS)) {
    const excludedDomains = [...new Set([...officialDomains, ...userAllowlist])];

    for (const label of generateDirectLookalikes(brand)) {
      for (const prefix of DIRECT_HOST_PREFIXES) {
        rules.push(
          makeRule(id++, warningUrl, label, prefix, excludedDomains, false)
        );
      }
    }

    for (const label of generateLureLabels(brand)) {
      for (const prefix of LURE_HOST_PREFIXES) {
        rules.push(
          makeRule(id++, warningUrl, label, prefix, excludedDomains, true)
        );
      }
    }
  }

  if (rules.length > MAX_HEURISTIC_REGEX_RULES) {
    throw new Error(
      `Heuristic navigation generated ${rules.length} regex rules; limit is ${MAX_HEURISTIC_REGEX_RULES}.`
    );
  }

  return rules;
}
