const REASON_TEXT = {
  VERIFIED_THREAT_MATCH: "A verified phishing or malware threat index match was found.",
  ACTIVE_USER_ACTIVATION_REPORTED: "The popup call reported active browser user activation.",
  NO_USER_ACTIVATION_REPORTED: "The popup call explicitly reported no active browser user activation.",
  ACTIVATION_UNKNOWN: "Popup activation could not be verified.",
  DESTINATION_INVALID: "The popup destination URL is invalid.",
  ORIGIN_UNAVAILABLE: "The source or destination origin could not be verified.",
  THREAT_LOOKUP_UNAVAILABLE: "Threat intelligence could not be checked.",
  NO_VERIFIED_THREAT_MATCH: "No verified threat index match was found.",
  ALLOWLIST_ENTRY: "The destination host is allowlisted.",
  DOM_BRIDGE_UNVERIFIED: "The observation came through an unverified MAIN-world DOM bridge.",
  POPUP_GUARD_DISABLED: "Popup Guard or master protection is disabled.",
  CLASSIFICATION_UNAVAILABLE: "Popup classification is unavailable or ambiguous.",
  EXTERNAL_DESTINATION: "The destination has an external origin.",
  USER_ACTIVATION_NOT_SAFETY: "Active user activation is not evidence that the destination is safe."
};

function reason(code) {
  return { code, text: REASON_TEXT[code] || code };
}

function enabled(settings) {
  return !!(settings?.enabled && settings?.popupGuard);
}

export function decidePopup(classification, settings = { enabled: true, popupGuard: true }) {
  if (!enabled(settings)) {
    return {
      decision: "REVIEW",
      confidence: "low",
      reasons: [reason("POPUP_GUARD_DISABLED")],
      evidence: classification && typeof classification === "object" ? {
        activation: classification.activation,
        origin: classification.origin,
        threat: classification.threat,
        provenance: classification.provenance
      } : {},
      advisory: true
    };
  }

  if (!classification || typeof classification !== "object") {
    return {
      decision: "REVIEW",
      confidence: "low",
      reasons: [reason("CLASSIFICATION_UNAVAILABLE")],
      evidence: {},
      advisory: true
    };
  }

  const evidence = {
    method: classification.method,
    activation: classification.activation,
    origin: classification.origin,
    threat: classification.threat,
    provenance: classification.provenance
  };

  if (classification.threat === "KNOWN_THREAT") {
    const reasons = [reason("VERIFIED_THREAT_MATCH")];
    if (classification.allowlisted) reasons.push(reason("ALLOWLIST_ENTRY"));
    if (classification.provenance === "DOM_BRIDGE_UNVERIFIED") reasons.push(reason("DOM_BRIDGE_UNVERIFIED"));
    return { decision: "BLOCK_RECOMMENDED", confidence: "high", reasons: reasons.slice(0, 20), evidence, advisory: true };
  }

  if (classification.threat === "UNAVAILABLE") {
    return {
      decision: "REVIEW",
      confidence: "low",
      reasons: [reason("THREAT_LOOKUP_UNAVAILABLE"), ...(classification.provenance === "DOM_BRIDGE_UNVERIFIED" ? [reason("DOM_BRIDGE_UNVERIFIED")] : [])].slice(0, 20),
      evidence,
      advisory: true
    };
  }

  if (classification.origin === "ORIGIN_UNKNOWN") {
    return {
      decision: "REVIEW",
      confidence: "low",
      reasons: [reason("DESTINATION_INVALID"), reason("ORIGIN_UNAVAILABLE")].slice(0, 20),
      evidence,
      advisory: true
    };
  }

  if (classification.activation === "ACTIVATION_UNKNOWN") {
    const reasons = [reason("ACTIVATION_UNKNOWN")];
    if (classification.provenance === "DOM_BRIDGE_UNVERIFIED") reasons.push(reason("DOM_BRIDGE_UNVERIFIED"));
    return { decision: "REVIEW", confidence: "low", reasons: reasons.slice(0, 20), evidence, advisory: true };
  }

  if (classification.activation === "NO_USER_ACTIVATION") {
    if (classification.threat === "NOT_KNOWN_THREAT" || classification.threat === "ALLOWLISTED") {
      const reasons = [reason("NO_USER_ACTIVATION_REPORTED")];
      if (classification.origin === "EXTERNAL_DESTINATION") reasons.push(reason("EXTERNAL_DESTINATION"));
      if (classification.provenance === "DOM_BRIDGE_UNVERIFIED") reasons.push(reason("DOM_BRIDGE_UNVERIFIED"));
      return { decision: "WARN_USER", confidence: "low", reasons: reasons.slice(0, 20), evidence, advisory: true };
    }
  }

  if (classification.activation === "USER_ACTIVATED"
    && (classification.threat === "NOT_KNOWN_THREAT" || classification.threat === "ALLOWLISTED")
    && classification.origin === "SAME_ORIGIN") {
    const reasons = [reason("NO_VERIFIED_THREAT_MATCH"), reason("USER_ACTIVATION_NOT_SAFETY")];
    if (classification.threat === "ALLOWLISTED") reasons.push(reason("ALLOWLIST_ENTRY"));
    if (classification.provenance === "DOM_BRIDGE_UNVERIFIED") reasons.push(reason("DOM_BRIDGE_UNVERIFIED"));
    return { decision: "ALLOW", confidence: "low", reasons: reasons.slice(0, 20), evidence, advisory: true };
  }

  if (classification.activation === "USER_ACTIVATED"
    && classification.method === "target_blank_click"
    && (classification.threat === "NOT_KNOWN_THREAT" || classification.threat === "ALLOWLISTED")
    && classification.origin === "EXTERNAL_DESTINATION") {
    const reasons = [reason("NO_VERIFIED_THREAT_MATCH"), reason("USER_ACTIVATION_NOT_SAFETY"), reason("EXTERNAL_DESTINATION")];
    if (classification.threat === "ALLOWLISTED") reasons.push(reason("ALLOWLIST_ENTRY"));
    if (classification.provenance === "DOM_BRIDGE_UNVERIFIED") reasons.push(reason("DOM_BRIDGE_UNVERIFIED"));
    return { decision: "ALLOW", confidence: "low", reasons: reasons.slice(0, 20), evidence, advisory: true };
  }

  if (classification.activation === "USER_ACTIVATED"
    && classification.threat === "ALLOWLISTED"
    && classification.origin === "EXTERNAL_DESTINATION") {
    const reasons = [reason("ALLOWLIST_ENTRY"), reason("USER_ACTIVATION_NOT_SAFETY")];
    if (classification.provenance === "DOM_BRIDGE_UNVERIFIED") reasons.push(reason("DOM_BRIDGE_UNVERIFIED"));
    return { decision: "ALLOW", confidence: "low", reasons: reasons.slice(0, 20), evidence, advisory: true };
  }

  if (classification.activation === "USER_ACTIVATED"
    && classification.origin === "EXTERNAL_DESTINATION"
    && (classification.threat === "NOT_KNOWN_THREAT" || classification.threat === "ALLOWLISTED")) {
    return {
      decision: "REVIEW",
      confidence: "low",
      reasons: [reason("EXTERNAL_DESTINATION"), reason("USER_ACTIVATION_NOT_SAFETY"), ...(classification.provenance === "DOM_BRIDGE_UNVERIFIED" ? [reason("DOM_BRIDGE_UNVERIFIED")] : [])].slice(0, 20),
      evidence,
      advisory: true
    };
  }

  return {
    decision: "REVIEW",
    confidence: "low",
    reasons: [reason("CLASSIFICATION_UNAVAILABLE")],
    evidence,
    advisory: true
  };
}
