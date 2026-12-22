import { hostnameOf, isAllowlisted } from "./common.js";
import { lookup } from "./threats.js";

function validHttpUrl(value) {
  try {
    const url = new URL(value);
    return /^https?:$/.test(url.protocol) ? url : null;
  } catch {
    return null;
  }
}

export function classifyPopupEvent(event, context = {}) {
  const page = validHttpUrl(event?.pageOrigin);
  const destination = validHttpUrl(event?.destination);
  let origin;
  if (!page || !destination) origin = "ORIGIN_UNKNOWN";
  else origin = page.origin === destination.origin ? "SAME_ORIGIN" : "EXTERNAL_DESTINATION";

  let activation = "ACTIVATION_UNKNOWN";
  if (["window_open", "form_submit", "redirect"].includes(event?.method)) {
    if (typeof event.userActivationActive === "boolean") {
      activation = event.userActivationActive ? "USER_ACTIVATED" : "NO_USER_ACTIVATION";
    }
  } else if (event?.method === "target_blank_click" && typeof event.trusted === "boolean") {
    activation = event.trusted ? "USER_ACTIVATED" : "NO_USER_ACTIVATION";
  }

  let threat = "UNAVAILABLE";
  let threatEvidence = [];
  let allowlisted = false;
  if (destination) {
    const host = hostnameOf(destination.href);
    allowlisted = !!(host && isAllowlisted(host, context.allowlist || []));
    if (context.index) {
      let match = null;
      try { match = lookup(context.index, destination.href, []); } catch {}
      if (match) {
        threat = "KNOWN_THREAT";
        threatEvidence = [`Verified threat index match: ${match.match}`, `Source: ${match.label}`];
      } else if (context.sourcesEnabled) {
        if (allowlisted) {
          threat = "ALLOWLISTED";
          threatEvidence = ["No verified threat index match; destination host is allowlisted"];
        } else {
          threat = "NOT_KNOWN_THREAT";
          threatEvidence = ["No verified threat index match"];
        }
      } else {
        threat = "UNAVAILABLE";
        threatEvidence = ["Threat sources are disabled"];
      }
    } else {
      threat = "UNAVAILABLE";
      threatEvidence = ["Threat index unavailable"];
    }
  } else {
    threatEvidence = ["Destination URL is invalid"];
  }

  const reasons = [];
  if (activation === "USER_ACTIVATED") reasons.push("Browser reported active user activation.");
  if (activation === "NO_USER_ACTIVATION") reasons.push("Browser reported no active user activation.");
  if (activation === "ACTIVATION_UNKNOWN") reasons.push("Reliable browser activation observation is unavailable.");
  if (origin === "SAME_ORIGIN") reasons.push("Destination origin equals the source page origin.");
  if (origin === "EXTERNAL_DESTINATION") reasons.push("Destination origin differs from the source page origin.");
  if (origin === "ORIGIN_UNKNOWN") reasons.push("Source or destination URL could not be verified.");
  reasons.push(...threatEvidence);

  return {
    method: event?.method,
    activation,
    origin,
    threat,
    allowlisted,
    provenance: "DOM_BRIDGE_UNVERIFIED",
    reasons,
    threatEvidence
  };
}
