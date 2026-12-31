export const LOOKALIKE_MAP = {
  "\u0430": "a",
  "\u0435": "e",
  "\u043e": "o",
  "\u0440": "p",
  "\u0441": "c",
  "\u0445": "x",
  "\u0443": "y",
  "\u0456": "i",
  "\u03bf": "o",
  "\u03b1": "a",
  "\u03b5": "e"
};

const SCRIPT_PATTERNS = {
  latin: /\p{Script=Latin}/u,
  cyrillic: /\p{Script=Cyrillic}/u,
  greek: /\p{Script=Greek}/u
};

const BASE = 36;
const TMIN = 1;
const TMAX = 26;
const SKEW = 38;
const DAMP = 700;
const INITIAL_BIAS = 72;
const INITIAL_N = 128;
const MAX_INT = 0x7fffffff;

function addSignal(signals, code, weight, reason) {
  signals.push({ code, weight, reason });
}

function decodeDigit(code) {
  if (code >= 97 && code <= 122) return code - 97;
  if (code >= 48 && code <= 57) return code - 48 + 26;
  return -1;
}

function adaptBias(delta, numberOfPoints, firstTime) {
  delta = firstTime ? Math.floor(delta / DAMP) : Math.floor(delta / 2);
  delta += Math.floor(delta / numberOfPoints);

  let k = 0;

  while (delta > Math.floor(((BASE - TMIN) * TMAX) / 2)) {
    delta = Math.floor(delta / (BASE - TMIN));
    k += BASE;
  }

  return k + Math.floor(
    ((BASE - TMIN + 1) * delta) / (delta + SKEW)
  );
}

// RFC 3492 Punycode decoder. Used only to inspect domain labels.
function decodePunycode(input) {
  const output = [];
  const delimiter = input.lastIndexOf("-");
  let index = 0;

  if (delimiter >= 0) {
    for (let j = 0; j < delimiter; j++) {
      const code = input.charCodeAt(j);
      if (code >= 128) throw new Error("Invalid Punycode basic character");
      output.push(code);
    }
    index = delimiter + 1;
  }

  let n = INITIAL_N;
  let i = 0;
  let bias = INITIAL_BIAS;

  while (index < input.length) {
    const oldI = i;
    let weight = 1;

    for (let k = BASE; ; k += BASE) {
      if (index >= input.length) throw new Error("Incomplete Punycode label");

      const digit = decodeDigit(input.charCodeAt(index++));
      if (digit < 0) throw new Error("Invalid Punycode digit");

      if (digit > Math.floor((MAX_INT - i) / weight)) {
        throw new Error("Punycode integer overflow");
      }

      i += digit * weight;

      const threshold =
        k <= bias ? TMIN :
        k >= bias + TMAX ? TMAX :
        k - bias;

      if (digit < threshold) break;

      const factor = BASE - threshold;

      if (weight > Math.floor(MAX_INT / factor)) {
        throw new Error("Punycode weight overflow");
      }

      weight *= factor;
    }

    const outputLength = output.length + 1;

    bias = adaptBias(i - oldI, outputLength, oldI === 0);

    const increment = Math.floor(i / outputLength);

    if (n > 0x10ffff - increment) {
      throw new Error("Punycode code point overflow");
    }

    n += increment;
    i %= outputLength;

    if (n >= 0xd800 && n <= 0xdfff) {
      throw new Error("Invalid Unicode scalar value");
    }

    output.splice(i, 0, n);
    i++;
  }

  return String.fromCodePoint(...output);
}

function decodeDomainLabel(label) {
  if (!label.toLowerCase().startsWith("xn--")) return label;

  try {
    return decodePunycode(label.slice(4).toLowerCase());
  } catch {
    // An invalid label is not interpreted as a valid decoded hostname.
    return label;
  }
}

function extractHostname(input) {
  const value = String(input ?? "").trim();
  const match = value.match(/^[a-z][a-z0-9+.-]*:\/\/([^/?#]*)/i);

  if (!match) {
    return value.toLowerCase().replace(/\.$/, "");
  }

  let authority = match[1];
  authority = authority.slice(authority.lastIndexOf("@") + 1);

  if (authority.startsWith("[")) return "";

  authority = authority.replace(/:\d+$/, "");

  return authority.toLowerCase().replace(/\.$/, "");
}

function detectScripts(label) {
  return Object.entries(SCRIPT_PATTERNS)
    .filter(([, pattern]) => pattern.test(label))
    .map(([script]) => script);
}

function containsNonLatinLookalike(label) {
  return Array.from(label).some(character =>
    Object.hasOwn(LOOKALIKE_MAP, character)
  );
}

export function analyzeHomograph(input) {
  const host = extractHostname(input);
  const signals = [];

  if (!host || host.startsWith("[")) {
    return { detected: false, signals };
  }

  for (const encodedLabel of host.split(".")) {
    if (!encodedLabel) continue;

    const label = decodeDomainLabel(encodedLabel);
    const scripts = detectScripts(label);

    if (scripts.length > 1) {
      addSignal(
        signals,
        "HOMOGRAPH_MIXED_SCRIPT",
        3,
        "A hostname label combines characters from multiple writing systems."
      );
    }

    // A lookalike is relevant when a non-Latin character appears
    // alongside Latin characters. A wholly Cyrillic or Greek word
    // is not suspicious simply because its letters resemble Latin.
    if (
      scripts.includes("latin") &&
      containsNonLatinLookalike(label)
    ) {
      addSignal(
        signals,
        "HOMOGRAPH_LOOKALIKE",
        3,
        "The hostname combines Latin letters with Unicode characters that resemble them."
      );
    }
  }

  return {
    detected: signals.length > 0,
    signals
  };
}