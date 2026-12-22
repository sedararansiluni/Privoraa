import { sanitizeUrl } from "./common.js";

let chain = Promise.resolve();

function sanitizeClassification(classification, settings) {
  if (!classification || typeof classification !== "object") return undefined;
  const sanitizeText = (text) => settings.storeFullUrls
    ? text
    : String(text).replace(/https?:\/\/[^\s]+/g, (url) => sanitizeUrl(url, false) || "[private URL]");
  return {
    activation: classification.activation,
    origin: classification.origin,
    threat: classification.threat,
    allowlisted: classification.allowlisted === true,
    provenance: classification.provenance,
    reasons: Array.isArray(classification.reasons)
      ? classification.reasons.slice(0, 20).map(sanitizeText)
      : [],
    threatEvidence: Array.isArray(classification.threatEvidence)
      ? classification.threatEvidence.slice(0, 20).map(sanitizeText)
      : []
  };
}

function sanitizeDecision(decision, settings) {
  if (!decision || typeof decision !== "object") return undefined;
  const sanitizeText = (text) => settings.storeFullUrls
    ? text
    : String(text).replace(/https?:\/\/[^\s]+/g, (url) => sanitizeUrl(url, false) || "[private URL]");
  return {
    decision: decision.decision,
    confidence: decision.confidence,
    reasons: Array.isArray(decision.reasons)
      ? decision.reasons.slice(0, 20).map((item) => ({
        code: String(item.code || "UNKNOWN").slice(0, 80),
        text: sanitizeText(item.text || "").slice(0, 300)
      }))
      : [],
    evidence: decision.evidence && typeof decision.evidence === "object" ? {
      activation: decision.evidence.activation,
      origin: decision.evidence.origin,
      threat: decision.evidence.threat,
      provenance: decision.evidence.provenance
    } : {},
    advisory: decision.advisory === true
  };
}

export function sanitizePopupGuardEvent(event, settings, classification, decision) {
  let pageOrigin = "";
  try {
    const page = new URL(event.pageOrigin);
    if (/^https?:$/.test(page.protocol)) pageOrigin = page.origin;
  } catch {}

  const stored = {
    t: event.timestamp,
    pageOrigin,
    destination: sanitizeUrl(event.destination, settings.storeFullUrls),
    method: event.method
  };
  if (event.method === "target_blank_click") stored.trusted = event.trusted;
  if (event.method !== "target_blank_click") stored.userActivationActive = event.userActivationActive;
  if (event.blocked === true) {
    stored.blocked = true;
    stored.blockReason = event.blockReason || "KNOWN_AD_DOMAIN";
  } else {
    stored.blocked = false;
  }
  if (classification) stored.classification = sanitizeClassification(classification, settings);
  if (decision) stored.decision = sanitizeDecision(decision, settings);
  return stored;
}

export function storePopupGuardEvent(event, settings, classification, decision) {
  if (!settings.recordActivity) return Promise.resolve();
  chain = chain.then(async () => {
    const { popupGuardEvents } = await chrome.storage.local.get("popupGuardEvents");
    const cutoff = Date.now() - settings.retentionDays * 86400000;
    const stored = sanitizePopupGuardEvent(event, settings, classification, decision);
    const prior = Array.isArray(popupGuardEvents) ? popupGuardEvents : [];
    await chrome.storage.local.set({
      popupGuardEvents: [stored, ...prior]
        .filter((entry) => entry.t >= cutoff)
        .slice(0, settings.maxEvents)
    });
  }).catch((e) => console.error("[Privora] popup guard event write failed", e));
  return chain;
}

export function prunePopupGuardEvents(settings) {
  chain = chain.then(async () => {
  if (!settings.recordActivity) {
    await chrome.storage.local.remove("popupGuardEvents");
    return;
  }
  const { popupGuardEvents } = await chrome.storage.local.get("popupGuardEvents");
  if (!Array.isArray(popupGuardEvents)) return;
  const cutoff = Date.now() - settings.retentionDays * 86400000;
  await chrome.storage.local.set({
    popupGuardEvents: popupGuardEvents.filter((entry) => entry.t >= cutoff).slice(0, settings.maxEvents)
  });
  }).catch((e) => console.error("[Privora] popup guard event prune failed", e));
  return chain;
}

export function clearPopupGuardEvents() {
  chain = chain.then(() => chrome.storage.local.remove("popupGuardEvents"))
    .catch((e) => console.error("[Privora] popup guard event clear failed", e));
  return chain;
}
