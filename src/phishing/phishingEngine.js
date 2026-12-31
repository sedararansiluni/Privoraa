import { analyzeUrl } from "./urlAnalysis.js";
import { analyzeDomain } from "./domainAnalysis.js";
import { detectBrandImpersonation } from "./brandDetection.js";
import { calculateRisk } from "./riskScoring.js";
import { analyzeHomograph } from "./homographDetection.js";

const LURE_PATTERN =
  /(log-?in|sign-?in|verify|secure|account|update|confirm|wallet|password)/i;

function addSignal(signals, code, weight, reason) {
  signals.push({ code, weight, reason });
}

export function analyzePhishingUrl(input) {
  const urlResult = analyzeUrl(input);

  if (!urlResult.valid) {
    return {
      valid: false,
      risky: false,
      score: 0,
      level: "low",
      signals: [],
      reasons: [],
      error: urlResult.reason
    };
  }

  const domainResult = analyzeDomain(urlResult.hostname);
  const brandResult = detectBrandImpersonation(urlResult.hostname);
  const homographResult = analyzeHomograph(input);

  const signals = [
    ...urlResult.signals,
    ...domainResult.signals,
    ...brandResult.signals,
    ...homographResult.signals
  ];

  const parsed = new URL(input);

  if (LURE_PATTERN.test(urlResult.hostname)) {
    addSignal(
      signals,
      "SUSPICIOUS_HOST_WORDING",
      1,
      "The hostname uses login or verification-related wording."
    );
  }

  if (parsed.protocol === "http:" && LURE_PATTERN.test(parsed.pathname)) {
    addSignal(
      signals,
      "HTTP_LOGIN_PATH",
      1,
      "The URL uses login-related path wording without HTTPS."
    );
  }

  const risk = calculateRisk(signals);

  return {
    valid: true,
    hostname: urlResult.hostname,
    registrableDomain: domainResult.registrableDomain,
    risky: risk.risky,
    score: risk.score,
    level: risk.level,
    signals: risk.signals,
    reasons: risk.reasons
  };
}
