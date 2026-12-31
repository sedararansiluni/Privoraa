import { BRANDS, detectBrandImpersonation } from "./brandDetection.js";
import { LOOKALIKE_MAP, analyzeHomograph } from "./homographDetection.js";
import { COMMON_MULTI_LABEL_SUFFIXES } from "./domainAnalysis.js";

// Keep DNR navigation rules deliberately narrower than manual scanning.
// A user-initiated scan can evaluate broader typo heuristics in JavaScript;
// DNR needs compact patterns that Chrome can compile reliably.
const COMMON_SUBSTITUTIONS = {
  o: ["0"],
  l: ["1"],
  e: ["3"],
  s: ["5"],
  m: ["rn"],
  w: ["vv"]
};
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
const DNS_LABEL = /^(?!-)[a-z0-9-]{1,63}(?<!-)$/;
const MAX_HEURISTIC_REGEX_RULES = 900;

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

  // Only generate substitutions explicitly recognized by the current
  // brand detector. Avoid exhaustive one-character mutations: they create
  // huge rule sets and are better left to the manual scanner.
  for (let index = 0; index < brand.length; index++) {
    const replacements = COMMON_SUBSTITUTIONS[brand[index]] || [];

    for (const replacement of replacements) {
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
  // The single-letter "x" brand is too generic for domain-wide navigation
  // rules. The scanner may still report it during a manual check.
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

function getSuffixPattern() {
  const multiLabel = [...COMMON_MULTI_LABEL_SUFFIXES]
    .sort((a, b) => b.length - a.length)
    .map(escapeRegex);

  // A generic one-label suffix plus known common multi-label public suffixes.
  // Keep this list small until the full Public Suffix List is integrated.
  return "(?:[^./:?#]+" +
    (multiLabel.length ? "|" + multiLabel.join("|") : "") +
    ")";
}

function makeRule(id, warningUrl, label, excludedDomains, includeSubdomains) {
  const escapedLabel = escapeRegex(label);

  // The loose prefix allows www/lookalike-domain subdomains. For direct
  // brand variants the suspicious label must sit immediately before a
  // recognized public suffix; it won't match only-deeper labels such as
  // amaz0n.example.com. Lure labels can also occur in a subdomain.
  const prefix = "(?:[^./:?#]+\\\\.)*";
  const hostPattern = includeSubdomains
    ? prefix + escapedLabel + "(?:\\\\.[^./:?#]+)+"
    : prefix + escapedLabel + "\\\\." + getSuffixPattern();

  const regexFilter =
    "^(https?://)(" +
    hostPattern +
    ")([/?#].*)?$";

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

  const userAllowlist = [...new Set(allowlist.map(normaliseDomain).filter(safeDomain))];
  const rules = [];
  let id = startId;

  for (const [brand, officialDomains] of Object.entries(BRANDS)) {
    const excludedDomains = [...new Set([...officialDomains, ...userAllowlist])];

    for (const label of generateDirectLookalikes(brand)) {
      rules.push(makeRule(id++, warningUrl, label, excludedDomains, false));
    }

    for (const label of generateLureLabels(brand)) {
      rules.push(makeRule(id++, warningUrl, label, excludedDomains, true));
    }
  }

  if (rules.length > MAX_HEURISTIC_REGEX_RULES) {
    throw new Error(
      `Heuristic navigation generated ${rules.length} regex rules; limit is ${MAX_HEURISTIC_REGEX_RULES}.`
    );
  }

  return rules;
}
