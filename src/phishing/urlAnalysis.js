const MAX_URL_LENGTH = 2048;

function addSignal(signals, code, weight, reason) {
  signals.push({ code, weight, reason });
}

export function analyzeUrl(input) {
  const signals = [];
  const raw = String(input ?? "");

  if (!raw || raw.length > MAX_URL_LENGTH) {
    return {
      valid: false,
      signals,
      reason: "URL is empty or exceeds the supported length."
    };
  }

  let url;

  try {
    url = new URL(raw);
  } catch {
    return {
      valid: false,
      signals,
      reason: "URL could not be parsed."
    };
  }

  if (!["http:", "https:"].includes(url.protocol)) {
    return {
      valid: false,
      signals,
      reason: "Only HTTP and HTTPS URLs are supported."
    };
  }

  if (url.username || url.password) {
    addSignal(
      signals,
      "URL_CREDENTIALS",
      3,
      "The URL contains user information before the destination hostname."
    );
  }

  const host = url.hostname.toLowerCase().replace(/\.$/, "");

  const isIPv4 = /^(?:\d{1,3}\.){3}\d{1,3}$/.test(host);
  const isIPv6 = host.startsWith("[") && host.endsWith("]");

  if (isIPv4 || isIPv6) {
    addSignal(
      signals,
      "IP_HOST",
      2,
      "The destination uses an IP address instead of a domain name."
    );
  }


  if (/%(?:25){1,}/i.test(raw)) {
    addSignal(
      signals,
      "DOUBLE_ENCODING",
      2,
      "The URL contains repeated percent-encoding patterns."
    );
  }

  if (/%[0-9a-f]{2}/i.test(host)) {
    addSignal(
      signals,
      "ENCODED_HOST",
      2,
      "The hostname contains percent-encoded characters."
    );
  }

  if (raw.includes("\\") && !raw.startsWith("http")) {
    addSignal(
      signals,
      "BACKSLASH_URL",
      1,
      "The URL contains backslashes that may make its structure harder to interpret."
    );
  }

  if (url.port && !["80", "443"].includes(url.port)) {
    addSignal(
      signals,
      "UNCOMMON_PORT",
      1,
      "The URL uses a non-standard web port."
    );
  }

  return {
    valid: true,
    hostname: host,
    protocol: url.protocol,
    signals
  };
}
