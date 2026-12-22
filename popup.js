import { getSettings, saveSettings } from "./src/common.js";

const $ = (id) => document.getElementById(id);
const fmt = (n) => (n || 0).toLocaleString();

function renderSettings(s, protectionState) {
  $("t-enabled").checked = s.enabled;
  for (const k of ["ads", "trackers", "phishing"]) { $("t-" + k).checked = s[k]; $("t-" + k).disabled = !s.enabled; }
  $("t-popupGuard").checked = s.popupGuard;
  $("t-popupGuard").disabled = !s.enabled;
  $("toggles").classList.toggle("dim", !s.enabled);
  const active = ["ads", "trackers", "phishing"].filter((k) => s[k]).length;
  const hero = $("hero");
  const failed = protectionState?.ok === false;
  const unknown = !protectionState;
  hero.className = "hero " + (failed || unknown || !s.enabled || active === 0 ? "off" : active < 3 ? "partial" : "on");
  const [t, sub] = failed ? ["Protection could not be applied", protectionState.errors?.join("; ") || "Check Settings for rule application details"]
    : unknown ? ["Protection status unavailable", "Reload the extension to verify applied protection"]
    : !s.enabled ? ["Protection is off", "Turn it on to block ads, trackers and threats"]
    : active === 0 ? ["Nothing is being blocked", "Enable at least one feature below"]
    : active < 3 ? ["Partially protected", `${active} of 3 protections on`]
    : ["You're protected", "Ads, trackers and phishing sites are blocked"];
  $("hero-title").textContent = t; $("hero-sub").textContent = sub;
  $("status-text").textContent = failed ? "Application failed" : unknown ? "Status unavailable" : !s.enabled ? "Paused" : active === 3 ? "All protections active" : `${active} of 3 active`;
}

async function renderStats() {
  const { stats } = await chrome.storage.local.get("stats");
  const t = stats?.totals || {};
  for (const k of ["ads", "trackers", "phishing"]) $("n-" + k).textContent = fmt(k === "ads" ? ["ads", "banners", "popups", "redirects"].reduce((a, c) => a + (t[c] || 0), 0) : t[k]);
}

async function renderSite(s, protectionState) {
  const [tab] = await chrome.tabs.query({ active: true, currentWindow: true });
  const chip = $("site-chip");
  const set = (cls, text) => { chip.className = "chip " + cls; chip.textContent = text; };
  if (!tab?.url) { $("site-host").textContent = "No page"; set("", "—"); return; }
  const r = await chrome.runtime.sendMessage({ type: "siteStatus", url: tab.url, tabId: tab.id }).catch(() => null);
  if (!r || r.error) { $("site-host").textContent = "Unknown"; set("", "—"); return; }
  $("site-host").textContent = r.host || (tab.title || "Browser page");
  if (r.kind === "internal") set("", "Not filtered");
  else if (!protectionState) set("warn", "Status unknown");
  else if (!s.enabled) set("off", "Paused");
  else if (protectionState?.ok === false) set("warn", "Failed");
  else if (r.kind === "allowlisted") set("warn", "Allowlisted by you");
  else set("ok", "Protected");
  $("site-blocked").textContent = r.kind === "internal" ? "Browser pages are not filtered."
    : s.enabled ? `${fmt(r.blocked)} request${r.blocked === 1 ? "" : "s"} blocked on this page` : "";
}

async function init() {
  let s = await getSettings();
  let protectionState = (await chrome.storage.local.get("protectionState")).protectionState;
  renderSettings(s, protectionState); renderStats(); renderSite(s, protectionState);
  const bind = (key) => $("t-" + key).addEventListener("change", async (e) => {
    s = await saveSettings({ [key]: e.target.checked });
    protectionState = await chrome.runtime.sendMessage({ type: "applySettings" }).catch((error) => ({ ok: false, errors: [String(error)] }));
    renderSettings(s, protectionState); renderSite(s, protectionState);
  });
  ["enabled", "ads", "trackers", "phishing", "popupGuard"].forEach(bind);
  chrome.storage.onChanged.addListener((c, area) => {
    if (area !== "local") return;
    if (c.stats) renderStats();
    if (c.settings) getSettings().then((n) => { s = n; renderSettings(n, protectionState); renderSite(n, protectionState); });
    if (c.protectionState) {
      protectionState = c.protectionState.newValue;
      renderSettings(s, protectionState);
      renderSite(s, protectionState);
    }
  });
  $("open-dashboard").addEventListener("click", async () => {
    try {
      await chrome.tabs.create({ url: chrome.runtime.getURL("dashboard.html"), active: true });
    } catch (error) {
      console.error("[Privora] Could not open dashboard", error);
      window.open(chrome.runtime.getURL("dashboard.html"), "_blank");
    }
  });
  $("open-settings").addEventListener("click", () => { chrome.runtime.openOptionsPage(); window.close(); });
}
init();
