import { getSettings, saveSettings, normalizeSettings, normalizeDomain, DEFAULT_SETTINGS } from "./src/common.js";
import { getSourceFreshness } from "./src/threats.js";

const $ = (id) => document.getElementById(id);
let s;

function render() {
  for (const k of ["enabled", "ads", "trackers", "phishing", "popupGuard", "popupStrict", "recordActivity", "storeFullUrls"]) $(k).checked = s[k];
  $("popupGuard").disabled = !s.enabled;
  $("popupStrict").disabled = !s.enabled || !s.popupGuard;
  $("src-openphish").checked = s.sources.openphish; $("src-urlhaus").checked = s.sources.urlhaus;
  const pick = (id, v) => { const sel = $(id); if (![...sel.options].some((o) => o.value === String(v))) sel.add(new Option(String(v), String(v))); sel.value = String(v); };
  pick("interval", s.updateIntervalHours); pick("retentionDays", s.retentionDays); pick("maxEvents", s.maxEvents);
  $("allowlist").replaceChildren(...s.allowlist.map((d) => {
    const li = document.createElement("li"), span = document.createElement("span"), b = document.createElement("button");
    span.textContent = d; b.className = "btn"; b.textContent = "Remove"; b.setAttribute("aria-label", "Remove " + d);
    b.addEventListener("click", async () => { s = await saveSettings({ allowlist: s.allowlist.filter((x) => x !== d) }); render(); });
    li.append(span, b); return li;
  }));
}


async function renderUrlhausKeyStatus() {
  const { urlhausAuthKey } = await chrome.storage.local.get(["urlhausAuthKey"]);
  const configured =
    typeof urlhausAuthKey === "string" && urlhausAuthKey.trim().length > 0;

  $("urlhaus-key-status").textContent = configured
    ? "Auth-Key is saved in this browser."
    : "No Auth-Key is saved.";

  $("urlhaus-clear").disabled = !configured;
}
async function renderStatus() {
  const { threatStatus: st, threats, protectionState } =
    await chrome.storage.local.get([
      "threatStatus",
      "threats",
      "protectionState"
    ]);

  const labels = {
    fresh: "Fresh",
    aging: "Aging",
    stale: "STALE",
    never_updated: "Never updated",
    disabled: "Disabled"
  };

  const sourceText = (name) => {
    const enabled = !!s?.sources?.[name];

    if (!enabled) return `${name}: Disabled`;

    const source = st?.sources?.[name] || {};
    const freshness = getSourceFreshness(
      { ...source, enabled: true },
      s?.updateIntervalHours
    );

    const label = labels[freshness] || "Unknown";
    const lastSuccess =
      typeof source.lastSuccess === "number" &&
      Number.isFinite(source.lastSuccess) &&
      source.lastSuccess > 0
        ? new Date(source.lastSuccess).toLocaleString()
        : "no successful update";

    const entries = Number.isFinite(source.entries)
      ? `${source.entries.toLocaleString()} entries`
      : "entry count unavailable";

    let detail = `${label} \u00B7 ${entries} \u00B7 last success: ${lastSuccess}`;

    if (source.ok === false) {
      detail += ` \u00B7 latest update failed: ${source.error || "unknown error"}`;
    } else if (source.ok === true) {
      detail += " \u00B7 latest update succeeded";
    }

    return `${name}: ${detail}`;
  };

  const text = ["openphish", "urlhaus"]
    .map(sourceText)
    .join(" \u00B7 ");

  $("update-status").textContent = text;

  const protectionError = $("protection-error");

  if (protectionError) {
    if (!protectionState) {
      protectionError.textContent =
        "Protection status is not available yet. Reload the extension to verify applied rules.";
      return;
    }

    const features = protectionState?.features;
    const unapplied = features && Object.entries(features)
      .filter(([, state]) =>
        state.enabled &&
        (state.applied === false ||
          state.appliedRules < state.expectedRules)
      )
      .map(([name]) => `${name} protection is not fully applied`);

    const errors = [
      ...(protectionState?.errors || []),
      ...(unapplied || [])
    ];

    protectionError.textContent = errors.length
      ? "Protection could not be fully applied: " + errors.join("; ")
      : "";
  }
}


for (const k of ["enabled", "ads", "trackers", "phishing", "popupGuard", "popupStrict", "recordActivity", "storeFullUrls"])
  $(k).addEventListener("change", async (e) => {
    s = await saveSettings({ [k]: e.target.checked });
    const result = await chrome.runtime.sendMessage({ type: "applySettings" }).catch((error) => ({ ok: false, errors: [String(error)] }));
    if (k === "enabled") render();
    if (k === "recordActivity" && !e.target.checked) await chrome.runtime.sendMessage({ type: "pruneStats" });
    if (k === "retentionDays" || k === "maxEvents") await chrome.runtime.sendMessage({ type: "pruneStats" });
    await renderStatus();
    if (!result?.ok) $("protection-error").textContent = "Protection could not be applied: " + (result.errors?.join("; ") || "Unknown DNR error");
  });
for (const k of ["openphish", "urlhaus"])
  $("src-" + k).addEventListener("change", async (e) => {
    s = await saveSettings({ sources: { [k]: e.target.checked } });
    await chrome.runtime.sendMessage({ type: "applySettings" }).catch((error) => ({ ok: false, errors: [String(error)] }));
    await renderStatus();
  });
$("urlhaus-save").addEventListener("click", async () => {
  const input = $("urlhaus-key");
  const key = input.value.trim();
  const status = $("urlhaus-key-status");

  if (!key) {
    status.textContent = "Paste your URLhaus Auth-Key first.";
    return;
  }

  await chrome.storage.local.set({ urlhausAuthKey: key });
  input.value = "";

  await renderUrlhausKeyStatus();
  status.textContent = "Auth-Key saved. Select URLhaus and choose Update now.";
});

$("urlhaus-clear").addEventListener("click", async () => {
  await chrome.storage.local.remove("urlhausAuthKey");
  $("urlhaus-key").value = "";
  await renderUrlhausKeyStatus();
});
$("interval").addEventListener("change", async (e) => { s = await saveSettings({ updateIntervalHours: Number(e.target.value) }); });
$("retentionDays").addEventListener("change", async (e) => { s = await saveSettings({ retentionDays: Number(e.target.value) }); await chrome.runtime.sendMessage({ type: "pruneStats" }); });
$("maxEvents").addEventListener("change", async (e) => { s = await saveSettings({ maxEvents: Number(e.target.value) }); await chrome.runtime.sendMessage({ type: "pruneStats" }); });

$("update-now").addEventListener("click", async () => {
  const b = $("update-now"); b.disabled = true; b.textContent = "Updating\u2026";
  const r = await chrome.runtime.sendMessage({ type: "updateNow" }).catch((e) => ({ error: String(e) }));
  b.disabled = false; b.textContent = "Update now";
  await renderStatus();
  if (r?.error || r?.ok === false || r?.protectionOk === false) {
    const message = r.error || r.errors?.join("; ") || r.protectionErrors?.join("; ") || "unknown error";
    $("update-status").textContent = "Update failed: " + message;
  }
});

function confirmDialog(title, text, okLabel) {
  return new Promise((resolve) => {
    $("dlg-title").textContent = title; $("dlg-text").textContent = text; $("dlg-ok").textContent = okLabel;
    const dlg = $("dlg");
    dlg.addEventListener("close", () => resolve(dlg.returnValue === "ok"), { once: true });
    dlg.showModal();
  });
}
$("clear").addEventListener("click", async () => {
  if (await confirmDialog("Clear all statistics?", "This permanently deletes totals, charts and activity history on this device.", "Clear statistics"))
    await chrome.runtime.sendMessage({ type: "clearStats" });
});
$("reset").addEventListener("click", async () => {
  if (await confirmDialog("Reset settings?", "All options return to their defaults, including the allowed-sites list.", "Reset settings")) {
    await chrome.storage.local.set({ settings: normalizeSettings(DEFAULT_SETTINGS) }); s = await getSettings(); render();
  }
});

$("allow-add").addEventListener("click", async () => {
  const msg = $("allow-msg"), d = normalizeDomain($("allow-domain").value);
  if (!d) { msg.textContent = "Enter a valid domain such as example.com."; return; }
  if (!$("allow-confirm").checked) { msg.textContent = "Tick the box to confirm you trust this site."; return; }
  if (!s.allowlist.includes(d)) s = await saveSettings({ allowlist: [...s.allowlist, d] });
  $("allow-domain").value = ""; $("allow-confirm").checked = false; msg.textContent = `${d} is now allowed: no phishing check, popup guard or element hiding there.`; render();
});

async function init() {
  s = await getSettings(); render(); renderStatus(); renderUrlhausKeyStatus();
  for (const [id, file] of [["n-ads", "rules.json"], ["n-trackers", "rules_trackers.json"]])
    fetch(chrome.runtime.getURL(file)).then((r) => r.json()).then((j) => { $(id).textContent = j.length; }).catch(() => {});
  // Deep link from the warning page: #allow=domain pre-fills the false-positive form (never auto-applied).
  const m = location.hash.match(/^#allow=(.+)$/);
  if (m) { $("allow-domain").value = normalizeDomain(decodeURIComponent(m[1])); $("allow-domain").scrollIntoView(); $("allow-msg").textContent = "Check the domain, then confirm to allow it."; }
  chrome.storage.onChanged.addListener((c, area) => {
    if (area !== "local") return;
    if (c.threatStatus || c.threats || c.protectionState) renderStatus();
    if (c.urlhausAuthKey) renderUrlhausKeyStatus();
  });
}
init();
