// Smart Popup Guard, isolated world: relays settings to the page guard and its reports to the worker.
(() => {
  const secret = crypto.getRandomValues(new Uint32Array(4)).join("-");
  const hello = () => document.dispatchEvent(new CustomEvent("privora-hello", { detail: secret }));
  let config = null;
  const publish = () => config && document.dispatchEvent(new CustomEvent("privora-cfg-" + secret, { detail: JSON.stringify(config) }));

  // Both load orders are covered; both run before page scripts.
  document.addEventListener("privora-main-ready", () => { hello(); publish(); }, { once: true });
  hello();

  let sent = 0;
  document.addEventListener("privora-obs-" + secret, (e) => {
    if (!config?.enabled && config !== null) return;
    if (typeof e.detail !== "string" || e.detail.length > 1900 || sent++ > 200) return;
    try {
      chrome.runtime.sendMessage({ type: "POPUP_GUARD_EVENT", event: JSON.parse(e.detail) }).catch(() => {});
    } catch {}
  });

  // The top-level site decides "allowed sites", so embedded players follow the page they are on.
  const topHost = () => {
    try { return new URL(location.ancestorOrigins?.[location.ancestorOrigins.length - 1] || location.href).hostname; }
    catch { return location.hostname; }
  };
  async function refresh() {
    const { settings: s } = await chrome.storage.local.get("settings");
    const host = topHost();
    const allowed = (s?.allowlist || []).some((d) => host === d || host.endsWith("." + d));
    config = { enabled: !!(s?.enabled !== false && s?.popupGuard !== false && !allowed), strict: !!s?.popupStrict };
    publish();
  }
  chrome.storage.onChanged.addListener((c, area) => { if (area === "local" && c.settings) refresh(); });
  refresh();
})();
