// Badges Google and Bing results. Sends only result links to the worker, never the search query.
(() => {
  const SEL = location.hostname.endsWith("bing.com") ? "#b_results li.b_algo h2 a" : "#search a:has(h3), #rso a:has(h3)";
  const TEXT = { malicious: "FAKE / PHISHING: do not click", suspicious: "SUSPICIOUS", no_known: "NOT LISTED IN LOCAL FEEDS", not_checked: "NOT CHECKED" };
  const COLOR = { malicious: "#dc2626", suspicious: "#d97706", no_known: "#64748b", not_checked: "#64748b" };
  const done = new WeakSet();
  let timer;
  async function run() {
    const links = [...document.querySelectorAll(SEL)].filter((a) => !done.has(a)).slice(0, 50);
    if (!links.length) return;
    links.forEach((a) => done.add(a));
    let res;
    try { res = await chrome.runtime.sendMessage({ type: "checkLinks", urls: links.map((a) => a.href) }); } catch { res = null; }
    if (res?.off) return;
    links.forEach((a, i) => {
      const r = res?.results?.[i] || { verdict: "not_checked", reason: "Privora could not check this link.", source: "None" };
      const v = TEXT[r.verdict] ? r.verdict : "not_checked";
      const flagged = v === "malicious" || v === "suspicious";
      const b = document.createElement("div");
      b.textContent = `Privora: ${TEXT[v]}` + (flagged ? `. ${r.reason} Source: ${r.source}` : "");
      b.title = r.reason;
      b.style.cssText = `display:table;max-width:100%;margin:4px 0;padding:2px 8px;border-radius:6px;font:600 12px/1.5 system-ui,sans-serif;color:#fff;background:${COLOR[v]}`;
      a.after(b);
      if (flagged) {
        const box = a.closest("li.b_algo, .g, [data-hveid]") || a.parentElement;
        box.style.outline = `2px solid ${COLOR[v]}`;
        box.style.outlineOffset = "4px";
      }
    });
  }
  new MutationObserver(() => { clearTimeout(timer); timer = setTimeout(run, 300); }).observe(document.documentElement, { childList: true, subtree: true });
  run();
})();
