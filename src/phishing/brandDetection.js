
import { registrableDomain } from "./domainAnalysis.js";

export export const BRANDS = {
  amazon: ["amazon.com", "amazon.co.uk"],
  paypal: ["paypal.com"],
  google: ["google.com"],
  apple: ["apple.com"],
  microsoft: ["microsoft.com"],
  facebook: ["facebook.com"],
  netflix: ["netflix.com"],
  instagram: ["instagram.com"],
  binance: ["binance.com"],
  linkedin: ["linkedin.com"],
  github: ["github.com"],
  dropbox: ["dropbox.com"],
  x: ["x.com"]
};

const SUSPICIOUS_WORDS =
  /(^|[-_])(login|signin|verify|secure|account|update|confirm|wallet|password)([-_]|$)/i;

const CHARACTER_MAP = {
  "0": "o",
  "1": "l",
  "3": "e",
  "5": "s",
  "rn": "m",
  "vv": "w"
};

function addSignal(signals, code, weight, reason) {
  signals.push({ code, weight, reason });
}

function normaliseLookalikes(value) {
  let result = value.toLowerCase().replace(/rn/g, "m");

  for (const [from, to] of Object.entries(CHARACTER_MAP)) {
    if (from !== "rn") result = result.replaceAll(from, to);
  }

  return result;
}

function oneEditApart(a, b) {
  if (a === b || Math.abs(a.length - b.length) > 1) return false;

  let i = 0;
  let j = 0;
  let edits = 0;

  while (i < a.length && j < b.length) {
    if (a[i] === b[j]) {
      i++;
      j++;
      continue;
    }

    edits++;
    if (edits > 1) return false;

    if (a.length > b.length) i++;
    else if (b.length > a.length) j++;
    else {
      i++;
      j++;
    }
  }

  if (i < a.length || j < b.length) edits++;

  return edits === 1;
}

function isLegitimateBrandHost(host, legitimateDomains) {
  return legitimateDomains.some(domain =>
    host === domain || host.endsWith("." + domain)
  );
}

function inspectBrandLabel(label, brand) {
  const normalised = normaliseLookalikes(label);

  if (normalised === brand && label !== brand) {
    return {
      code: "BRAND_CHARACTER_SUBSTITUTION",
      weight: 3,
      reason: `The domain label resembles ${brand} through character substitution.`
    };
  }

  if (brand.length >= 6 && oneEditApart(label, brand)) {
    return {
      code: "BRAND_TYPO",
      weight: 3,
      reason: `The domain label is very similar to the ${brand} brand name.`
    };
  }

  if (
    label.includes(brand) &&
    label !== brand &&
    SUSPICIOUS_WORDS.test(label)
  ) {
    return {
      code: "BRAND_IN_DECEPTIVE_DOMAIN",
      weight: 2,
      reason: `The unrelated domain combines the ${brand} brand name with suspicious wording.`
    };
  }

  return null;
}

export function detectBrandImpersonation(hostname) {
  const host = String(hostname ?? "").toLowerCase().replace(/\.$/, "");
  const signals = [];

  if (!host || host.startsWith("[") || /^\d{1,3}(?:\.\d{1,3}){3}$/.test(host)) {
    return { detected: false, brand: null, signals };
  }

  const registrable = registrableDomain(host);
  const domainLabel = registrable.split(".")[0];
  const labels = host.split(".");

  for (const [brand, legitimateDomains] of Object.entries(BRANDS)) {
    if (isLegitimateBrandHost(host, legitimateDomains)) {
      continue;
    }

    const domainSignal = inspectBrandLabel(domainLabel, brand);

    if (domainSignal) {
      addSignal(signals, domainSignal.code, domainSignal.weight, domainSignal.reason);
      return { detected: true, brand, signals };
    }

    // Only flag a brand in a subdomain when it is combined
    // with suspicious wording. A plain brand mention is not enough.
    const suspiciousSubdomain = labels
      .slice(0, -2)
      .some(label =>
        label.includes(brand) &&
        label !== brand &&
        SUSPICIOUS_WORDS.test(label)
      );

    if (suspiciousSubdomain) {
      addSignal(
        signals,
        "BRAND_IN_DECEPTIVE_SUBDOMAIN",
        3,
        `A subdomain combines the ${brand} brand name with suspicious wording.`
      );

      return { detected: true, brand, signals };
    }
  }

  return { detected: false, brand: null, signals };
}
