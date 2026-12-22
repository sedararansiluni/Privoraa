// Cosmetic filtering. An element is counted only if it was visibly rendered and is then hidden.
(() => {
  const AD = new Set(/*AD_DOMAINS*/["2mdn.net","33across.com","a-ads.com","ad.gt","adblade.com","adcash.com","adcolony.com","adform.net","admixer.net","adnxs.com","adpushup.com","adroll.com","ads-twitter.com","ads.linkedin.com","ads.tiktok.com","ads.yahoo.com","adsafeprotected.com","adsco.re","adservice.google.com","adskeeper.com","adsrvr.org","adsterra.com","adsymptotic.com","adtechus.com","adtrafficquality.google","advertising.amazon.com","advertising.com","amazon-adsystem.com","applovin.com","bidswitch.net","bidvertiser.com","buysellads.com","casalemedia.com","chartboost.com","clickadu.com","content.ad","contextweb.com","conversantmedia.com","criteo.com","criteo.net","doubleclick.net","doubleverify.com","effectivecpmnetwork.com","exoclick.com","exosrv.com","fundingchoicesmessages.google.com","googleadservices.com","googlesyndication.com","gumgum.com","highperformanceformat.com","hilltopads.com","hilltopads.net","improvedigital.com","indexww.com","infolinks.com","inmobi.com","ironsrc.com","juicyads.com","kargo.com","lijit.com","loopme.me","magsrv.com","media.net","mgid.com","monetag.com","mopub.com","nativo.com","onclickalgo.com","onclickperformance.com","onetag-sys.com","openx.net","outbrain.com","popads.net","popcash.net","popmyads.com","propellerads.com","propu.sh","pubmatic.com","realsrv.com","revcontent.com","revrtb.com","richaudience.com","rubiconproject.com","servedby-buysellads.com","serving-sys.com","sharethrough.com","smaato.net","smartadserver.com","sovrn.com","spotxchange.com","springserve.com","taboola.com","teads.tv","tidaltv.com","trafficjunky.net","trafficstars.com","triplelift.com","tubemogul.com","turn.com","undertone.com","vungle.com","yahoo-ads.com","yieldmo.com","zedo.com","zemanta.com"]/*END*/);
  // Ad-network markup only. No generic ".ad" / "[class*=ad]" selectors: they hit real content.
  const SELECTOR = [
    "ins.adsbygoogle", "[id^='div-gpt-ad']", "[id^='google_ads_iframe']", "iframe[id^='aswift_']",
    "[data-ad-slot][data-ad-client]", "[id^='taboola-']", ".trc_related_container", ".OUTBRAIN[data-widget-id]",
    "[id^='rcjsload_']", "[id^='M'][id*='ScriptRootC']", "#carbonads", "amp-ad", "amp-sticky-ad",
    "[data-ad-slot]", "[data-ad-client]", "[data-ad-container]", ".ad-banner", ".ad-container",
    ".advertisement", "[id='advertisement']", "[id='sponsored-content']", "[class~='sponsored-content']"
  ].join(",");
  const LINKED = "iframe[src], script[src], a[href] > img, a[href]";
  const MARK = "data-privora-hidden";

  const isAd = (value) => {
    try {
      const u = new URL(value, location.href);
      if (!/^https?:$/.test(u.protocol)) return false;
      const p = u.hostname.split(".");
      for (let i = 0; i < p.length - 1; i++) if (AD.has(p.slice(i).join("."))) return true;
    } catch {}
    return false;
  };

  // A full-page transparent link to another site is a click trap.
  function isClickTrap(a) {
    if (a.hostname === location.hostname || a.textContent.trim() || a.querySelector("img,video,svg")) return false;
    const s = getComputedStyle(a), r = a.getBoundingClientRect();
    return /fixed|absolute/.test(s.position) && Number(s.zIndex) >= 1000 &&
      r.width >= innerWidth * 0.8 && r.height >= innerHeight * 0.8;
  }

  function target(el) {
    if (el.matches(SELECTOR)) return el;
    if (el.tagName === "IFRAME" && isAd(el.src)) return el;
    if (el.tagName === "SCRIPT" && isAd(el.src)) {
      const container = el.parentElement?.closest("[data-ad-slot], [data-ad-container], .ad-banner, .ad-container, .advertisement");
      return container || null;
    }
    if (el.matches("section,aside,div") && el.querySelector("iframe[src], script[src], a[href]")) {
      const protectedContent = el.querySelector("video,audio,form,canvas,[role='navigation'],nav,.player,.video-player,[data-testid='checkout']");
      if (protectedContent) return null;
      const confirmed = [...el.querySelectorAll("iframe[src], script[src], a[href]")].some((child) =>
        (child instanceof HTMLIFrameElement && isAd(child.src)) ||
        (child instanceof HTMLScriptElement && isAd(child.src)) ||
        (child instanceof HTMLAnchorElement && isAd(child.href)));
      if (confirmed) {
        const style = getComputedStyle(el);
        if (/fixed|sticky|absolute/.test(style.position) || el.matches("[data-ad-container], .ad-banner, .ad-container")) return el;
        const adMarkup = el.matches(SELECTOR) || el.querySelector("[data-ad-slot], [data-ad-client], ins.adsbygoogle");
        if (adMarkup) return el;
      }
    }
    if (el.tagName === "A") {
      // Only image banners; plain text links are left for the user to decide.
      if (el.querySelector(":scope > img") && !el.textContent.trim() && isAd(el.href)) return el;
      if (isClickTrap(el)) return el;
    }
    return null;
  }

  let active = false, observer, resizer, pending = 0, timer = 0, queued = new Set(), flushTimer = 0;
  let style;

  function hide(el) {
    if (el.hasAttribute(MARK)) return;
    const r = el.getBoundingClientRect();
    if (r.width < 2 || r.height < 2) return void resizer.observe(el); // not rendered yet: nothing to count
    resizer.unobserve(el);
    const nested = el.parentElement?.closest(`[${MARK}]`);
    el.setAttribute(MARK, "");
    if (nested) return;
    pending++;
    clearTimeout(timer);
    timer = setTimeout(report, 700);
  }
  function report() {
    const count = Math.min(pending, 200);
    pending = 0;
    if (count) { try { chrome.runtime.sendMessage({ type: "ADS_HIDDEN", count }).catch(() => {}); } catch {} }
  }
  function scan(root) {
    if (!root.isConnected) return;
    const list = [...root.querySelectorAll(`${SELECTOR}, ${LINKED}`)];
    if (root.matches?.(`${SELECTOR}, ${LINKED}`)) list.push(root);
    for (const el of list) {
      if (el.tagName === "IMG") continue;
      const t = target(el);
      if (t) hide(t);
    }
  }
  function schedule(node) {
    queued.add(node);
    if (flushTimer) return;
    flushTimer = setTimeout(() => {
      flushTimer = 0;
      const batch = queued;
      queued = new Set();
      if (active) batch.forEach(scan);
    }, 100);
  }

  function start() {
    if (active) return;
    if (!document.documentElement) return void document.addEventListener("readystatechange", refresh, { once: true });
    active = true;
    style = document.createElement("style");
    style.textContent = `[${MARK}]{display:none!important}`;
    (document.head || document.documentElement).append(style);
    resizer = new ResizeObserver((entries) => entries.forEach((e) => { if (active) hide(e.target); }));
    // Only child/identity changes are observed; our own marker attribute cannot retrigger it.
    observer = new MutationObserver((records) => {
      for (const m of records) {
        if (m.type === "attributes") schedule(m.target);
        else for (const n of m.addedNodes) if (n.nodeType === 1 && n !== style) schedule(n);
      }
    });
    observer.observe(document.documentElement, {
      childList: true, subtree: true, attributes: true, attributeFilter: ["id", "class", "src", "href"]
    });
    schedule(document.documentElement);
  }
  function stopFiltering() {
    active = false;
    observer?.disconnect();
    resizer?.disconnect();
    document.querySelectorAll(`[${MARK}]`).forEach((el) => el.removeAttribute(MARK));
    style?.remove();
  }

  async function refresh() {
    const { settings: s } = await chrome.storage.local.get("settings");
    let host = location.hostname;
    try { host = new URL(location.ancestorOrigins?.[location.ancestorOrigins.length - 1] || location.href).hostname; } catch {}
    const allowed = (s?.allowlist || []).some((d) => host === d || host.endsWith("." + d));
    (s?.enabled !== false && s?.ads !== false && !allowed) ? start() : stopFiltering();
  }
  chrome.storage.onChanged.addListener((c, area) => { if (area === "local" && c.settings) refresh(); });
  refresh();
})();
