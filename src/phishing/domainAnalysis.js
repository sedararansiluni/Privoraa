export const COMMON_MULTI_LABEL_SUFFIXES = new Set([
  "co.uk",
  "org.uk",
  "ac.uk",
  "gov.uk",
  "com.au",
  "net.au",
  "org.au",
  "co.nz",
  "com.br",
  "com.sg",
  "com.my",
  "co.jp",
  "co.in",
  "com.cn",
  "com.hk",
  "com.tr",
  "com.mx",
  "com.ar",
  "co.za"
]);

function addSignal(signals, code, weight, reason) {
  signals.push({ code, weight, reason });
}

export function registrableDomain(hostname) {
  const host = String(hostname ?? "")
    .toLowerCase()
    .replace(/\.$/, "");

  if (!host || host.startsWith("[") || /^\d{1,3}(?:\.\d{1,3}){3}$/.test(host)) {
    return host;
  }

  const labels = host.split(".");
  if (labels.length <= 2) return host;

  const suffix2 = labels.slice(-2).join(".");
  const suffix3 = labels.slice(-3).join(".");

  if (COMMON_MULTI_LABEL_SUFFIXES.has(suffix2) && labels.length >= 3) {
    return suffix3;
  }

  return suffix2;
}

export function analyzeDomain(hostname) {
  const host = String(hostname ?? "")
    .toLowerCase()
    .replace(/\.$/, "");

  const signals = [];

  if (!host) {
    return {
      valid: false,
      hostname: "",
      registrableDomain: "",
      subdomains: [],
      signals
    };
  }

  if (host.startsWith("[") || /^\d{1,3}(?:\.\d{1,3}){3}$/.test(host)) {
    return {
      valid: true,
      hostname: host,
      registrableDomain: host,
      subdomains: [],
      signals
    };
  }

  const labels = host.split(".");
  const registrable = registrableDomain(host);
  const registrableLabels = registrable.split(".");
  const subdomains = labels.slice(0, Math.max(0, labels.length - registrableLabels.length));

  if (labels.some(label => !label || label.length > 63)) {
    addSignal(
      signals,
      "INVALID_LABEL_STRUCTURE",
      2,
      "The hostname contains an invalid or unusually long label."
    );
  }

  if (labels.length >= 5) {
    addSignal(
      signals,
      "MANY_SUBDOMAINS",
      1,
      "The hostname contains an unusually large number of subdomain labels."
    );
  }

  if (subdomains.some(label => /^\d{5,}$/.test(label))) {
    addSignal(
      signals,
      "NUMERIC_SUBDOMAIN",
      1,
      "The hostname contains a long numeric subdomain."
    );
  }

  if (labels.some(label => label.length >= 25 && !label.startsWith("xn--"))) {
    addSignal(
      signals,
      "LONG_HOST_LABEL",
      1,
      "The hostname contains an unusually long label."
    );
  }

  if (labels.some(label => label.startsWith("-") || label.endsWith("-"))) {
    addSignal(
      signals,
      "HYPHEN_EDGE_LABEL",
      1,
      "A hostname label begins or ends with a hyphen."
    );
  }

  return {
    valid: true,
    hostname: host,
    registrableDomain: registrable,
    subdomains,
    signals
  };
}
