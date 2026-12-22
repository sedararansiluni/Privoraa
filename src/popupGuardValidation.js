export const BLOCK_REASONS = {
  KNOWN_AD_DOMAIN: "Known advertising destination",
  CLICK_OVERLAY: "Click captured by an invisible full-page overlay",
  LINK_CLICK_HIJACK: "Script diverted a click on a normal link",
  SCRIPTED_EXTERNAL_POPUP: "Script opened an external popup without a verified intended link",
  MULTIPLE_POPUPS: "Extra window from a single click",
  STRICT_MODE: "Strict mode: script-opened cross-site window"
};

export function isPopupGuardEventMessage(msg) {
  if (msg?.type !== "POPUP_GUARD_EVENT" || !msg.event || typeof msg.event !== "object") return false;
  let payloadSize;
  try {
    payloadSize = JSON.stringify(msg).length;
  } catch {
    return false;
  }
  if (payloadSize > 2048) return false;
  const event = msg.event;
  if (!["target_blank_click", "window_open", "form_submit", "redirect"].includes(event.method)) return false;
  if (event.method === "target_blank_click" && typeof event.trusted !== "boolean") return false;
  if (event.method !== "target_blank_click" && typeof event.userActivationActive !== "boolean") return false;
  if (event.blocked !== undefined && typeof event.blocked !== "boolean") return false;
  if (event.blockReason !== undefined && (!["", ...Object.keys(BLOCK_REASONS)].includes(event.blockReason))) return false;
  if (!Number.isFinite(event.timestamp) || event.timestamp < 0) return false;
  if (typeof event.pageOrigin !== "string" || typeof event.destination !== "string") return false;
  try {
    const page = new URL(event.pageOrigin);
    if (!/^https?:$/.test(page.protocol) || page.origin !== event.pageOrigin) return false;
    const destination = new URL(event.destination, event.pageOrigin);
    if (!/^https?:$/.test(destination.protocol)) return false;
  } catch {
    return false;
  }
  return true;
}

export function isPopupGuardContentSender(sender, runtimeId) {
  if (!sender || sender.id !== runtimeId || !sender.tab) return false;
  // about:blank / srcdoc frames report their inherited origin in sender.origin.
  return [sender.url, sender.origin].some((v) => typeof v === "string" && /^https?:\/\//.test(v));
}

export function isPopupGuardEnabled(settings) {
  return !!(settings?.enabled && settings?.popupGuard);
}
