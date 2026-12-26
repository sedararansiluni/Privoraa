
// Privora Google and Bing search result protection.
// Uses Shadow DOM to isolate badge styling from website CSS.

(() => {
  const SEL = location.hostname.endsWith("bing.com")
    ? "#b_results li.b_algo h2 a"
    : "#search a:has(h3), #rso a:has(h3)";

  const STATUS = {
    malicious: {
      label: "Dangerous site",
      foreground: "#991b1b",
      background: "#fef2f2",
      border: "#fecaca",
      dot: "#dc2626"
    },
    suspicious: {
      label: "Suspicious site",
      foreground: "#92400e",
      background: "#fffbeb",
      border: "#fde68a",
      dot: "#d97706"
    },
    no_known: {
      label: "No known threats",
      foreground: "#166534",
      background: "#f0fdf4",
      border: "#bbf7d0",
      dot: "#16a34a"
    },
    not_checked: {
      label: "Check unavailable",
      foreground: "#475569",
      background: "#f8fafc",
      border: "#cbd5e1",
      dot: "#64748b"
    }
  };

  const done = new WeakSet();
  let timer;

  function addBadge(link, result) {
    const verdict = STATUS[result?.verdict]
      ? result.verdict
      : "not_checked";

    const status = STATUS[verdict];

    // Host element: reset page-level styling.
    const host = document.createElement("span");

    host.style.setProperty("all", "initial", "important");
    host.style.setProperty("display", "block", "important");
    host.style.setProperty("width", "fit-content", "important");
    host.style.setProperty("margin", "6px 0 0", "important");
    host.style.setProperty("padding", "0", "important");
    host.style.setProperty("transform", "none", "important");
    host.style.setProperty("direction", "ltr", "important");
    host.style.setProperty("unicode-bidi", "isolate", "important");

    // Isolate the actual badge from Google/Bing styles.
    const shadow = host.attachShadow({ mode: "closed" });

    const style = document.createElement("style");
    style.textContent = `
    :host {
  all: initial !important;
  display: inline-block !important;
  direction: ltr !important;
  writing-mode: horizontal-tb !important;
  transform: none !important;
  unicode-bidi: isolate !important;
}

.badge {
  all: initial !important;
  display: inline-flex !important;
  align-items: center !important;
  gap: 6px !important;

  max-width: 100% !important;
  box-sizing: border-box !important;
  padding: 3px 8px !important;

  border: 1px solid ${status.border} !important;
  border-radius: 999px !important;
  background: ${status.background} !important;
  color: ${status.foreground} !important;

  font-family: Arial, Helvetica, sans-serif !important;
  font-size: 11px !important;
  font-weight: 600 !important;
  line-height: 1.4 !important;

  direction: ltr !important;
  writing-mode: horizontal-tb !important;
  text-orientation: mixed !important;
  unicode-bidi: isolate !important;

  transform: none !important;
  -webkit-transform: none !important;

  text-align: left !important;
  text-transform: none !important;
  white-space: normal !important;
}

.dot {
  flex: 0 0 6px !important;
  width: 6px !important;
  height: 6px !important;
  border-radius: 50% !important;
  background: ${status.dot} !important;
}

    `;

    const badge = document.createElement("span");
    badge.className = "badge";

    const dot = document.createElement("span");
    dot.className = "dot";
    dot.setAttribute("aria-hidden", "true");

    const label = document.createElement("span");
    label.textContent = `Privora · ${status.label}`;

    badge.append(dot, label);
    shadow.append(style, badge);

    // Explanation is available on hover.
    host.title = [
      status.label,
      result?.reason,
      result?.source ? `Source: ${result.source}` : ""
    ].filter(Boolean).join(" — ");

    host.setAttribute(
      "aria-label",
      `Privora status: ${status.label}`
    );

    const resultCard =
      link.closest("li.b_algo") ||
      link.closest(".MjjYud") ||
      link.closest(".g") ||
      link.parentElement;

    if (resultCard) {
      resultCard.insertAdjacentElement("afterend", host);
    }

    // Keep a visible outline for flagged results.
    if (verdict === "malicious" || verdict === "suspicious") {
      const box = link.closest("li.b_algo, .g, [data-hveid]")
        || link.parentElement;

      if (box) {
        box.style.setProperty(
          "outline",
          `2px solid ${status.dot}`,
          "important"
        );
        box.style.setProperty(
          "outline-offset",
          "4px",
          "important"
        );
      }
    }
  }

  async function run() {
    const links = [
      ...document.querySelectorAll(SEL)
    ].filter((link) => {
      return !done.has(link) && link.href;
    }).slice(0, 50);

    if (!links.length) return;

    links.forEach((link) => done.add(link));

    let response;

    try {
      response = await chrome.runtime.sendMessage({
        type: "checkLinks",
        urls: links.map((link) => link.href)
      });
    } catch {
      response = null;
    }

    if (response?.off) return;

    links.forEach((link, index) => {
      const result = response?.results?.[index] || {
        verdict: "not_checked",
        reason: "Privora could not check this link.",
        source: "None"
      };

      addBadge(link, result);
    });
  }

  const observer = new MutationObserver(() => {
    clearTimeout(timer);
    timer = setTimeout(run, 300);
  });

  if (document.documentElement) {
    observer.observe(document.documentElement, {
      childList: true,
      subtree: true
    });
  }

  run();
})();
