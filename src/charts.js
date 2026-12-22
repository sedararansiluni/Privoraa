// Dependency-free SVG charts (extension CSP forbids remote scripts). Interactive via hover tooltips.
const NS = "http://www.w3.org/2000/svg";
const CATS = [["ads", "Ad requests", "#4c9aff"], ["banners", "Banners hidden", "#a78bfa"], ["popups", "Popups prevented", "#f59e0b"], ["redirects", "Redirects blocked", "#84cc16"], ["trackers", "Trackers", "#2dd4bf"], ["phishing", "Phishing", "#fb7185"]];

function el(tag, attrs = {}, text) {
  const e = document.createElementNS(NS, tag);
  for (const [k, v] of Object.entries(attrs)) e.setAttribute(k, v);
  if (text != null) e.textContent = text;
  return e;
}

function tip(container) {
  let t = container.querySelector(".tip");
  if (!t) { t = document.createElement("div"); t.className = "tip"; t.hidden = true; container.append(t); }
  return {
    show(e, lines) {
      t.replaceChildren(...lines.map((l) => { const d = document.createElement("div"); d.textContent = l; return d; }));
      t.hidden = false;
      const r = container.getBoundingClientRect();
      t.style.left = Math.min(e.clientX - r.left + 12, r.width - 170) + "px";
      t.style.top = e.clientY - r.top + 12 + "px";
    },
    hide() { t.hidden = true; }
  };
}

// buckets: [{label, ads, trackers, phishing}]
export function stackedBars(container, buckets) {
  container.replaceChildren();
  const W = 640, H = 240, L = 36, B = 28, T = 10, R = 8;
  const svg = el("svg", { viewBox: `0 0 ${W} ${H}`, role: "img", "aria-label": "Blocking activity over time" });
  const totals = buckets.map((b) => CATS.reduce((sum, [key]) => sum + (b[key] || 0), 0));
  const max = Math.max(1, ...totals);
  const step = Math.pow(10, Math.floor(Math.log10(max)));
  const top = Math.ceil(max / step) * step;
  for (let i = 0; i <= 4; i++) {
    const y = T + (H - T - B) * (1 - i / 4);
    svg.append(el("line", { x1: L, x2: W - R, y1: y, y2: y, stroke: "#1e3a69", "stroke-width": 1 }));
    svg.append(el("text", { x: L - 6, y: y + 4, "text-anchor": "end", fill: "#8da5cc", "font-size": 11 }, Math.round((top * i) / 4)));
  }
  const slot = (W - L - R) / buckets.length, bw = Math.min(34, slot * 0.64), tp = tip(container);
  buckets.forEach((b, i) => {
    const x = L + slot * i + (slot - bw) / 2;
    let y = H - B;
    for (const [k, name, color] of CATS) {
      const h = (b[k] / top) * (H - T - B);
      if (h > 0) { y -= h; svg.append(el("rect", { x, y, width: bw, height: h, fill: color, rx: 2 })); }
    }
    if (i % Math.ceil(buckets.length / 12) === 0 || buckets.length <= 14)
      svg.append(el("text", { x: x + bw / 2, y: H - 8, "text-anchor": "middle", fill: "#8da5cc", "font-size": 11 }, b.label));
    const hit = el("rect", { x: L + slot * i, y: T, width: slot, height: H - T - B, fill: "transparent", tabindex: 0 });
    const lines = [b.title || b.label, ...CATS.map(([k, n]) => `${n}: ${b[k].toLocaleString()}`)];
    hit.addEventListener("mousemove", (e) => tp.show(e, lines));
    hit.addEventListener("mouseleave", tp.hide);
    hit.addEventListener("focus", () => { const r = hit.getBoundingClientRect(); tp.show({ clientX: r.left + r.width / 2, clientY: r.top + 20 }, lines); });
    hit.addEventListener("blur", tp.hide);
    svg.append(hit);
  });
  container.prepend(svg);
  if (!totals.some(Boolean)) {
    const n = document.createElement("p"); n.className = "empty"; n.textContent = "No blocking activity in this period yet."; container.append(n);
  }
}

export function donut(container, totals) {
  container.replaceChildren();
  const sum = CATS.reduce((a, [k]) => a + (totals[k] || 0), 0);
  const svg = el("svg", { viewBox: "0 0 160 160", role: "img", "aria-label": "Blocked requests by category" });
  const r = 60, C = 2 * Math.PI * r, tp = tip(container);
  svg.append(el("circle", { cx: 80, cy: 80, r, fill: "none", stroke: "#17345f", "stroke-width": 22 }));
  let off = 0;
  if (sum) for (const [k, name, color] of CATS) {
    const len = ((totals[k] || 0) / sum) * C;
    if (!len) continue;
    const c = el("circle", { cx: 80, cy: 80, r, fill: "none", stroke: color, "stroke-width": 22, "stroke-dasharray": `${len} ${C - len}`, "stroke-dashoffset": -off, transform: "rotate(-90 80 80)" });
    const lines = [name, `${(totals[k] || 0).toLocaleString()} (${Math.round(((totals[k] || 0) / sum) * 100)}%)`];
    c.addEventListener("mousemove", (e) => tp.show(e, lines)); c.addEventListener("mouseleave", tp.hide);
    svg.append(c); off += len;
  }
  svg.append(el("text", { x: 80, y: 78, "text-anchor": "middle", fill: "#e8f0ff", "font-size": 22, "font-weight": 700 }, sum.toLocaleString()));
  svg.append(el("text", { x: 80, y: 96, "text-anchor": "middle", fill: "#8da5cc", "font-size": 11 }, "blocked"));
  container.prepend(svg);
}
