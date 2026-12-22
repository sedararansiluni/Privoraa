// Scanner (popup + dashboard) and phishing analytics (dashboard).
import { getSettings, saveSettings, dayKey } from "./src/common.js";
const $ = (id) => document.getElementById(id);
const NAMES = { malicious: "Malicious", suspicious: "Suspicious", no_known: "Not listed in local feeds", not_checked: "Not checked", error: "Scan error" };
const el = (tag, text, cls) => Object.assign(document.createElement(tag), { textContent: text, className: cls || "" });

const scanForm = $("scan-form");
if (scanForm) scanForm.addEventListener("submit", async (e) => {
  e.preventDefault();
  const box = $("scan-result"), btn = e.target.querySelector("button");
  btn.disabled = true; box.className = "scan-result"; box.textContent = "Scanning…";
  let r;
  try { r = await chrome.runtime.sendMessage({ type: "scan", url: $("scan-url").value }); if (r.error) throw new Error(r.error); }
  catch (err) { r = { verdict: "error", url: $("scan-url").value, domain: "", category: "None", source: "None", reason: String(err.message), time: Date.now() }; }
  box.className = "scan-result v-" + r.verdict;
  const dl = el("dl", "");
  for (const [k, v] of [["URL", r.url], ["Domain", r.domain || "—"], ["Category", r.category], ["Source", r.source], ["Reason", r.reason], ["Scanned", new Date(r.time).toLocaleString()]]) dl.append(el("dt", k), el("dd", v));
  box.replaceChildren(el("strong", NAMES[r.verdict]), dl);
  btn.disabled = false;
});

async function render() {
  if (!$("ph-stats")) return;
  const { phish: p = { manual: 0, search: 0, blocked: 0, verdicts: {}, sources: {}, daily: {}, history: [] } } = await chrome.storage.local.get("phish");
  const pairs = [["Manual scans", p.manual], ["Search results checked", p.search], ["Navigations blocked", p.blocked], ["Confirmed", p.verdicts.malicious || 0], ["Suspicious", p.verdicts.suspicious || 0], ["Not listed in local feeds", p.verdicts.no_known || 0]];
  $("ph-stats").replaceChildren(...pairs.map(([k, v]) => { const d = el("div", ""); d.append(el("b", String(v)), el("span", k, "muted")); return d; }));
  const days = [...Array(7)].map((_, i) => dayKey(Date.now() - i * 86400000));
  const week = { manual: 0, search: 0, blocked: 0 };
  const rows = days.map((k) => { const d = p.daily[k] || { manual: 0, search: 0, blocked: 0 }; for (const n in week) week[n] += d[n]; return `${k}: ${d.manual} manual, ${d.search} search, ${d.blocked} blocked`; });
  $("ph-days").replaceChildren(el("li", `Last 7 days: ${week.manual} manual, ${week.search} search, ${week.blocked} blocked`), ...rows.map((t) => el("li", t)));
  const src = Object.entries(p.sources);
  $("ph-sources").replaceChildren(...(src.length ? src.map(([k, v]) => el("li", `${k}: ${v}`)) : [el("li", "No confirmed detections yet.")]));
  $("ph-history").replaceChildren(...(p.history.length ? p.history.slice(0, 20).map((h) => el("li", `${new Date(h.time).toLocaleString()} · ${h.kind} · ${NAMES[h.verdict]} · ${h.url}`)) : [el("li", "Scan a URL to start the history.")]));
}
if ($("ph-search")) {
  $("ph-search").checked = (await getSettings()).searchWarnings;
  $("ph-search").addEventListener("change", (e) => saveSettings({ searchWarnings: e.target.checked }));
}
chrome.storage.onChanged.addListener((c) => c.phish && render());
render();
