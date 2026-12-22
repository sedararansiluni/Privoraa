import { CATEGORY_LABELS, CATEGORIES, dayKey } from "./src/common.js";
import { stackedBars, donut } from "./src/charts.js";

const $ = (id) => document.getElementById(id);
const CATS = CATEGORIES;
const PAGE = 50;
let stats = null, events = [], range = "day", shown = PAGE;
let popupEvents = [];

const sumDays = (daily, keys) => {
  const o = Object.fromEntries(CATS.map((c) => [c, 0]));
  for (const k of keys) for (const c of CATS) o[c] += daily[k]?.[c] || 0;
  return o;
};

function buckets() {
  const daily = stats?.daily || {}, out = [], now = new Date(), y = now.getFullYear(), m = now.getMonth(), d = now.getDate();
  if (range === "day") {
    for (let i = 13; i >= 0; i--) { const dt = new Date(y, m, d - i); out.push({ label: `${dt.getMonth() + 1}/${dt.getDate()}`, title: dt.toDateString(), ...sumDays(daily, [dayKey(dt)]) }); }
  } else if (range === "week") {
    const mondayOffset = (now.getDay() + 6) % 7;
    for (let i = 11; i >= 0; i--) {
      const start = new Date(y, m, d - mondayOffset - i * 7);
      const keys = Array.from({ length: 7 }, (_, j) => dayKey(new Date(start.getFullYear(), start.getMonth(), start.getDate() + j)));
      out.push({ label: `${start.getMonth() + 1}/${start.getDate()}`, title: `Week of ${start.toDateString()}`, ...sumDays(daily, keys) });
    }
  } else {
    for (let i = 11; i >= 0; i--) {
      const dt = new Date(y, m - i, 1), prefix = `${dt.getFullYear()}-${String(dt.getMonth() + 1).padStart(2, "0")}-`;
      out.push({ label: dt.toLocaleString(undefined, { month: "short" }), title: dt.toLocaleString(undefined, { month: "long", year: "numeric" }), ...sumDays(daily, Object.keys(daily).filter((k) => k.startsWith(prefix))) });
    }
  }
  return out;
}

function renderSummary() {
  const t = stats?.totals || {};
  const total = CATS.reduce((a, c) => a + (t[c] || 0), 0);
  $("s-total").textContent = total.toLocaleString();
  const adTotal = ["ads", "banners", "popups", "redirects"].reduce((a, c) => a + (t[c] || 0), 0);
  $("s-adtotal").textContent = adTotal.toLocaleString();
  $("s-network").textContent = ((t.ads || 0) + (t.trackers || 0)).toLocaleString();
  for (const c of CATS) $("s-" + c).textContent = (t[c] || 0).toLocaleString();
  $("since").textContent = stats?.since ? `Counting since ${new Date(stats.since).toLocaleDateString()} · only confirmed actions are counted` : "No blocking events recorded yet";
  donut($("donut"), t);
  $("catlist").replaceChildren(...CATS.map((c) => {
    const li = document.createElement("li"); li.className = "c-" + c;
    const pct = total ? Math.round(((t[c] || 0) / total) * 100) : 0;
    li.innerHTML = "<span></span><span class='muted'></span><div class='bar'><i></i></div>";
    li.children[0].textContent = CATEGORY_LABELS[c]; li.children[1].textContent = `${(t[c] || 0).toLocaleString()} · ${pct}%`;
    li.querySelector("i").style.width = pct + "%";
    return li;
  }));
}

function renderDomains() {
  const seen = new Map();
  for (const e of events) { if (!seen.has(e.domain)) seen.set(e.domain, { ...e, n: 0 }); seen.get(e.domain).n++; if (seen.size >= 14 && !seen.has(e.domain)) break; }
  const list = [...seen.values()].slice(0, 14);
  $("domains").replaceChildren(...(list.length ? list.map((e) => {
    const li = document.createElement("li"); li.className = "c-" + e.category; li.textContent = `${e.domain} ×${e.n}`; return li;
  }) : [Object.assign(document.createElement("li"), { textContent: "Nothing blocked yet." })]));
}

function filtered() {
  const cat = $("f-cat").value, from = $("f-from").value, to = $("f-to").value;
  const lo = from ? new Date(from + "T00:00:00").getTime() : 0;
  const hi = to ? new Date(to + "T23:59:59.999").getTime() : Infinity;
  return events.filter((e) => (!cat || e.category === cat) && e.t >= lo && e.t <= hi);
}

function renderTable() {
  const rows = filtered();
  const body = $("rows"); body.replaceChildren();
  for (const e of rows.slice(0, shown)) {
    const tr = document.createElement("tr");
    const cell = (text, cls) => { const td = document.createElement("td"); if (cls) td.className = cls; td.textContent = text; tr.append(td); return td; };
    cell(new Date(e.t).toLocaleString(), "time"); cell(e.domain); cell(e.url || "—", "url");
    const pill = document.createElement("span"); pill.className = "pill c-" + e.category; pill.textContent = CATEGORY_LABELS[e.category];
    tr.append(Object.assign(document.createElement("td"), {})); tr.lastChild.append(pill);
    cell(e.reason); cell(e.status || "Blocked");
    body.append(tr);
  }
  const empty = $("empty");
  empty.hidden = rows.length > 0;
  empty.textContent = events.length ? "No activity matches these filters." : "No activity recorded yet. Blocked requests will appear here.";
  $("count").textContent = rows.length ? `Showing ${Math.min(shown, rows.length)} of ${rows.length}` : "";
  $("more").hidden = rows.length <= shown;
}

function renderAll() { renderSummary(); stackedBars($("bars"), buckets()); renderDomains(); renderTable(); }

function textCell(tr, text, className) {
  const td = document.createElement("td");
  if (className) td.className = className;
  td.textContent = text == null || text === "" ? "—" : String(text);
  tr.append(td);
  return td;
}

function popupActivation(event) {
  if (typeof event.classification?.activation === "string") {
    const classified = POPUP_DISPLAY_LABELS[event.classification.activation];
    if (classified) return classified;
    return event.classification.activation.toLowerCase().replace(/_/g, " ").replace(/^\w/, (c) => c.toUpper());
  }
  if (event.method === "window_open") {
    if (typeof event.userActivationActive !== "boolean") return "Unknown";
    return event.userActivationActive ? "User activated" : "No user activation";
  }
  if (event.method === "target_blank_click") {
    if (typeof event.trusted !== "boolean") return "Unknown";
    return event.trusted ? "Trusted click" : "Untrusted click";
  }
  return "Unknown";
}

const POPUP_DISPLAY_LABELS = {
  EXTERNAL_DESTINATION: "External destination",
  SAME_ORIGIN: "Same origin",
  NOT_KNOWN_THREAT: "No known threat match",
  KNOWN_THREAT: "Known threat",
  USER_ACTIVATED: "User activated",
  NO_USER_ACTIVATION: "No user activation",
  ACTIVATION_UNKNOWN: "Unknown"
};

function popupDisplayLabel(value) {
  if (typeof value !== "string" || !value) return "Unknown";
  if (POPUP_DISPLAY_LABELS[value]) return POPUP_DISPLAY_LABELS[value];
  return value.toLowerCase().replace(/_/g, " ").replace(/^\w/, (c) => c.toUpper());
}

function popupReasonText(event) {
  const parts = [];
  const decisionReasons = event.decision?.reasons;
  if (Array.isArray(decisionReasons) && decisionReasons.length) {
    parts.push(...decisionReasons.map((reason) => typeof reason === "string" ? reason : reason?.text).filter(Boolean));
  } else {
    const classificationReasons = event.classification?.reasons;
    if (Array.isArray(classificationReasons) && classificationReasons.length) {
      parts.push(...classificationReasons.map((reason) => typeof reason === "string" ? reason : reason?.text).filter(Boolean));
    }
  }
  if (event.classification?.provenance === "DOM_BRIDGE_UNVERIFIED") {
    parts.push("DOM_BRIDGE_UNVERIFIED: observation provenance is unverified.");
  }
  return parts.length ? parts.join("; ") : "—";
}

function renderPopupGuard() {
  const counts = { ALLOW: 0, WARN_USER: 0, REVIEW: 0, BLOCK_RECOMMENDED: 0 };
  for (const event of popupEvents) {
    const decision = event?.decision?.decision;
    if (Object.prototype.hasOwnProperty.call(counts, decision)) counts[decision]++;
  }
  $("popup-total").textContent = popupEvents.length.toLocaleString();
  $("popup-blocked").textContent = (stats?.totals?.popups || 0).toLocaleString();
  $("popup-allow").textContent = counts.ALLOW.toLocaleString();
  $("popup-warn").textContent = counts.WARN_USER.toLocaleString();
  $("popup-review").textContent = counts.REVIEW.toLocaleString();
  $("popup-block").textContent = counts.BLOCK_RECOMMENDED.toLocaleString();

  const body = $("popup-rows");
  const mobileBody = $("popup-mobile-rows");
  body.replaceChildren();
  mobileBody.replaceChildren();
  $("popup-empty").hidden = popupEvents.length > 0;
  for (const event of popupEvents) {
    const tr = document.createElement("tr");
    const timestamp = Number.isFinite(event.t) ? new Date(event.t).toLocaleString() : "—";
    textCell(tr, timestamp, "time");
    textCell(tr, event.destination, "url");
    textCell(tr, event.method);
    textCell(tr, popupActivation(event));
    textCell(tr, popupDisplayLabel(event.classification?.origin));
    textCell(tr, popupDisplayLabel(event.classification?.threat));

    const decision = event.decision?.decision;
    const decisionText = decision || "Unknown";
    const decisionCell = textCell(tr, decisionText === "BLOCK_RECOMMENDED" ? "BLOCK_RECOMMENDED (advisory)" : decisionText);
    if (decision) decisionCell.className = "popup-decision popup-decision-" + decision.toLowerCase().replaceAll("_", "-");

    textCell(tr, event.decision?.confidence);
    const reasons = popupReasonText(event) + (event.blocked === true ? "; Privora blocked this before it opened." : "");
    
    const reasonCell = textCell(tr, "", "popup-reasons");
    const details = document.createElement("details");
    const summary = document.createElement("summary");
    summary.textContent = "Reasons";
    const reasonText = document.createElement("span");
    reasonText.textContent = reasons;
    details.append(summary, reasonText);
    reasonCell.append(details);
    body.append(tr);

    const card = document.createElement("article");
    card.className = "popup-event-card";
    const fields = [
      ["Timestamp", timestamp],
      ["Destination", event.destination || "—"],
      ["Method", event.method || "—"],
      ["Activation status", popupActivation(event)],
      ["Origin classification", popupDisplayLabel(event.classification?.origin)],
      ["Threat classification", popupDisplayLabel(event.classification?.threat)],
      ["Confidence", event.decision?.confidence || "—"],
      ["Enforcement", event.blocked === true ? `Blocked (${event.blockReason || "known ad domain"})` : "Not blocked"]
    ];
    for (const [label, value] of fields) {
      const field = document.createElement("div");
      field.className = "popup-card-field";
      const name = document.createElement("span");
      name.className = "popup-card-label";
      name.textContent = label;
      const content = document.createElement("span");
      content.className = "popup-card-value";
      content.textContent = value;
      field.append(name, content);
      card.append(field);
    }
    const decisionField = document.createElement("div");
    decisionField.className = "popup-card-field popup-card-decision";
    const decisionLabel = document.createElement("span");
    decisionLabel.className = "popup-card-label";
    decisionLabel.textContent = "Decision";
    const decisionValue = document.createElement("span");
    decisionValue.className = "popup-card-value " + (decision ? "popup-decision popup-decision-" + decision.toLowerCase().replaceAll("_", "-") : "");
    decisionValue.textContent = decisionText === "BLOCK_RECOMMENDED" ? "BLOCK_RECOMMENDED (advisory)" : decisionText;
    decisionField.append(decisionLabel, decisionValue);
    card.append(decisionField);

    const reasonsDetails = document.createElement("details");
    reasonsDetails.className = "popup-card-reasons";
    const reasonsSummary = document.createElement("summary");
    reasonsSummary.textContent = "Reasons";
    const reasonsValue = document.createElement("span");
    reasonsValue.textContent = reasons;
    reasonsDetails.append(reasonsSummary, reasonsValue);
    card.append(reasonsDetails);
    mobileBody.append(card);
  }
}

async function load() {
  const d = await chrome.storage.local.get(["stats", "events", "protectionState", "popupGuardEvents"]);
  stats = d.stats; events = d.events || []; renderAll();
  popupEvents = Array.isArray(d.popupGuardEvents) ? d.popupGuardEvents : [];
  renderPopupGuard();
  renderProtectionStatus(d.protectionState);
}

function renderProtectionStatus(state) {
  const status = $("protection-status");
  const errors = $("protection-errors");
  errors.replaceChildren();
  if (!state) {
    status.textContent = "Protection status is not available yet. Reload the extension from chrome://extensions.";
    return;
  }
  const features = state.features || {};
  const featureNames = { ads: "Ads", trackers: "Trackers", phishing: "Phishing" };
  const details = Object.entries(features).map(([name, feature]) => {
    const active = feature.enabled && (name === "phishing"
      ? feature.appliedRules === feature.expectedRules
      : feature.applied);
    return `${featureNames[name] || name}: ${active ? "applied" : feature.enabled ? "not fully applied" : "off"}`;
  });
  if (!details.length) {
    status.textContent = "Protection status lacks per-feature details. Reapply protection from Settings.";
    return;
  }
  status.textContent = state.ok
    ? `Protection applied · ${details.join(" · ")}`
    : `Protection is partially applied · ${details.join(" · ")}`;
  for (const message of state.errors || []) {
    const li = document.createElement("li");
    li.textContent = message;
    errors.append(li);
  }
}

for (const b of document.querySelectorAll(".seg button")) b.addEventListener("click", () => {
  range = b.dataset.range;
  document.querySelectorAll(".seg button").forEach((x) => x.setAttribute("aria-selected", String(x === b)));
  stackedBars($("bars"), buckets());
});
for (const id of ["f-cat", "f-from", "f-to"]) $(id).addEventListener("change", () => { shown = PAGE; renderTable(); });
$("f-reset").addEventListener("click", () => { $("f-cat").value = ""; $("f-from").value = ""; $("f-to").value = ""; shown = PAGE; renderTable(); });
$("more").addEventListener("click", () => { shown += PAGE; renderTable(); });
$("clear").addEventListener("click", () => $("confirm").showModal());
$("confirm").addEventListener("close", async () => {
  if ($("confirm").returnValue === "ok") { await chrome.runtime.sendMessage({ type: "clearStats" }); await load(); }
});
let t = null;
chrome.storage.onChanged.addListener((c, area) => { if (area === "local" && (c.stats || c.events || c.popupGuardEvents)) { clearTimeout(t); t = setTimeout(load, 300); } });
chrome.storage.onChanged.addListener((c, area) => {
  if (area === "local" && c.protectionState) renderProtectionStatus(c.protectionState.newValue);
});
load().catch((error) => {
  console.error("[Privora] Dashboard initialization failed", error);
  const status = $("protection-status");
  if (status) status.textContent = "Dashboard data could not be loaded. Reload the dashboard and check the extension service worker.";
});
