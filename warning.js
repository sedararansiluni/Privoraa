// The blocked URL arrives in the hash (set by the redirect rule). It is only ever rendered with textContent
// and is verified against the local threat index in the service worker before anything is displayed as a threat.
const $ = (id) => document.getElementById(id);
// Domain rules use the hash captured by regexSubstitution. Exact-URL rules use
// a fixed redirect URL and put the known threat URL in the query string.
const url = new URL(location.href).searchParams.get("target") || location.hash.slice(1);

let host = "";
try { const u = new URL(url); if (/^https?:$/.test(u.protocol)) host = u.hostname; } catch {}

$("url").textContent = host ? url.slice(0, 500) : "Unknown";

async function init() {
  const r = host ? await chrome.runtime.sendMessage({ type: "warningShown", url }).catch(() => null) : null;
  if (r?.verified) {
    const suspicious = r.info.verdict === "suspicious";
    document.title = (suspicious ? "Privora Suspicious Site Warning · " : "Privora Security Warning · ") + host;
    $("title").textContent = suspicious
      ? "Suspicious website blocked"
      : "Dangerous website blocked";
    if (suspicious) $("panel").classList.add("suspicious");
    $("type").textContent = r.info.category;
    $("reason").textContent = r.info.reason;
    $("source").textContent = r.info.label;
  } else {
    // Someone linked to this page without a real detection: show nothing alarming and count nothing.
    $("panel").classList.add("unverified");
    $("title").textContent = "No threat verified for this address";
    $("type").textContent = "None";
    $("reason").textContent = "This address is not on Privora's current threat list, so no block was recorded. It may have been removed after a list update.";
    $("source").textContent = "—";
  }
}

$("back").addEventListener("click", async () => {
  if (history.length > 1) history.back();
  else await chrome.tabs.update({ url: "chrome://newtab/" });
});
$("fp").addEventListener("click", (e) => {
  e.preventDefault();
  chrome.tabs.create({ url: chrome.runtime.getURL("settings.html") + (host ? "#allow=" + encodeURIComponent(host) : "") });
});
init();
