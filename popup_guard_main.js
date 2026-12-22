// Smart Popup Guard, page (MAIN) world, every frame, document_start.
// Blocks only on evidence: (1) known ad destination, (2) click-hijack signals, or (3) opt-in strict mode.
(() => {
  const AD = new Set(/*AD_DOMAINS*/["2mdn.net","33across.com","a-ads.com","ad.gt","adblade.com","adcash.com","adcolony.com","adform.net","admixer.net","adnxs.com","adpushup.com","adroll.com","ads-twitter.com","ads.linkedin.com","ads.tiktok.com","ads.yahoo.com","adsafeprotected.com","adsco.re","adservice.google.com","adskeeper.com","adsrvr.org","adsterra.com","adsymptotic.com","adtechus.com","adtrafficquality.google","advertising.amazon.com","advertising.com","amazon-adsystem.com","applovin.com","bidswitch.net","bidvertiser.com","buysellads.com","casalemedia.com","chartboost.com","clickadu.com","content.ad","contextweb.com","conversantmedia.com","criteo.com","criteo.net","doubleclick.net","doubleverify.com","effectivecpmnetwork.com","exoclick.com","exosrv.com","fundingchoicesmessages.google.com","googleadservices.com","googlesyndication.com","gumgum.com","highperformanceformat.com","hilltopads.com","hilltopads.net","improvedigital.com","indexww.com","infolinks.com","inmobi.com","ironsrc.com","juicyads.com","kargo.com","lijit.com","loopme.me","magsrv.com","media.net","mgid.com","monetag.com","mopub.com","nativo.com","onclickalgo.com","onclickperformance.com","onetag-sys.com","openx.net","outbrain.com","popads.net","popcash.net","popmyads.com","propellerads.com","propu.sh","pubmatic.com","realsrv.com","revcontent.com","revrtb.com","richaudience.com","rubiconproject.com","servedby-buysellads.com","serving-sys.com","sharethrough.com","smaato.net","smartadserver.com","sovrn.com","spotxchange.com","springserve.com","taboola.com","teads.tv","tidaltv.com","trafficjunky.net","trafficstars.com","triplelift.com","tubemogul.com","turn.com","undertone.com","vungle.com","yahoo-ads.com","yieldmo.com","zedo.com","zemanta.com"]/*END*/);
  // Sign-in and payment providers that legitimately open windows or redirect.
  const TRUSTED = ["accounts.google.com", "appleid.apple.com", "login.microsoftonline.com", "login.live.com",
    "facebook.com", "github.com", "twitter.com", "x.com", "auth0.com", "okta.com", "paypal.com", "stripe.com",
    "adyen.com", "braintreegateway.com", "razorpay.com", "klarna.com", "payhere.lk", "pay.google.com"];

  // Capture natives before any page script can replace them.
  const nativeOpen = window.open;
  const add = EventTarget.prototype.addEventListener;
  const dispatch = EventTarget.prototype.dispatchEvent;
  const Evt = CustomEvent;
  const doc = document;

  // On until the settings arrive, so early popups to ad networks are not missed.
  let cfg = { enabled: true, strict: false };
  let secret = "";
  const queue = [];

  // Handshake happens synchronously at document_start, before page scripts, so they never learn the secret.
  function accept(e) {
    if (secret || typeof e.detail !== "string") return;
    secret = e.detail;
    add.call(doc, "privora-cfg-" + secret, (ev) => {
      try { cfg = JSON.parse(ev.detail); } catch {}
    });
    queue.splice(0).forEach(send);
  }
  add.call(doc, "privora-hello", accept);
  dispatch.call(doc, new Evt("privora-main-ready"));

  function send(data) {
    if (!secret) return void queue.push(data);
    dispatch.call(doc, new Evt("privora-obs-" + secret, { detail: JSON.stringify(data) }));
  }

  const parse = (v) => {
    try { return new URL(v == null || v === "" ? "about:blank" : String(v), doc.baseURI); } catch { return null; }
  };
  const within = (host, d) => host === d || host.endsWith("." + d);
  const isAd = (host) => {
    const p = host.replace(/\.$/, "").split(".");
    for (let i = 0; i < p.length - 1; i++) if (AD.has(p.slice(i).join("."))) return true;
    return false;
  };
  const site = (host) => {
    const p = host.split(".");
    const two = p.length > 2 && p.at(-1).length === 2 && /^(co|com|org|net|gov|edu|ac)$/.test(p.at(-2));
    return p.slice(two ? -3 : -2).join(".");
  };
  const pageHost = () => location.hostname || parse(window.origin)?.hostname || "";

  // ---------- what did the user actually click? ----------
  let gesture = null;
  function isInvisibleOverlay(el) {
    for (; el && el !== doc.body && el !== doc.documentElement; el = el.parentElement) {
      const s = getComputedStyle(el);
      if (s.position !== "fixed" && s.position !== "absolute") continue;
      const r = el.getBoundingClientRect();
      if (r.width < innerWidth * 0.8 || r.height < innerHeight * 0.8 || Number(s.zIndex) < 1000) continue;
      const bg = s.backgroundColor;
      const clear = Number(s.opacity) < 0.05 ||
        ((bg === "transparent" || /,\s*0\)$/.test(bg)) && s.backgroundImage === "none");
      if (clear && !el.textContent.trim() && !el.querySelector("img,video,iframe,input,button,canvas,svg")) return true;
    }
    return false;
  }
  function remember(e) {
    if (!e.isTrusted || !(e.target instanceof Element)) return;
    if (gesture && performance.now() - gesture.at < 800 && gesture.target === e.target) return;
    const a = e.target.closest("a[href]");
    const raw = a?.getAttribute("href") || "";
    const url = a && raw && !raw.startsWith("#") ? parse(a.href) : null;
    gesture = {
      at: performance.now(), target: e.target, popups: 0,
      link: url && /^https?:$/.test(url.protocol) ? url.href : "",
      overlay: isInvisibleOverlay(e.target)
    };
  }
  for (const type of ["pointerdown", "mousedown", "click", "auxclick", "keydown"]) add.call(window, type, remember, true);
  const recent = () => (gesture && performance.now() - gesture.at < 1500 ? gesture : null);

  // Returns a block reason code, or "" to allow.
  function judge(url, { scripted, popup }) {
    if (!cfg.enabled || !url) return "";
    const web = /^https?:$/.test(url.protocol);
    if (!web && url.href !== "about:blank") return "";
    if (web && isAd(url.hostname)) return "KNOWN_AD_DOMAIN";
    if (web && (site(url.hostname) === site(pageHost()) || TRUSTED.some((d) => within(url.hostname, d)))) return "";
    const g = recent();
    if (g?.overlay) return "CLICK_OVERLAY";
    if (popup && web && scripted) {
      if (g?.link) {
        const intended = parse(g.link);
        if (intended?.href === url.href) return "";
        return "LINK_CLICK_HIJACK";
      }
      return "SCRIPTED_EXTERNAL_POPUP";
    }
    if (!scripted) return "";
    // The user clicked an ordinary link to X, but a script is sending them somewhere else.
    if (g?.link && g.link !== url.href && site(parse(g.link).hostname) === site(pageHost())) return "LINK_CLICK_HIJACK";
    if (popup && g && g.popups >= 1) return "MULTIPLE_POPUPS";
    if (popup && web && cfg.strict) return "STRICT_MODE";
    return "";
  }

  function report(method, url, reason, trusted) {
    if (!cfg.enabled || !/^https?:$/.test(url.protocol)) return;
    const origin = location.origin !== "null" ? location.origin : window.origin;
    const event = { method, pageOrigin: origin, destination: url.href.slice(0, 1200), timestamp: Date.now(),
      blocked: !!reason, blockReason: reason };
    if (method === "target_blank_click") event.trusted = !!trusted;
    else event.userActivationActive = navigator.userActivation?.isActive === true;
    send(event);
  }

  // A harmless stand-in: returning null makes many ad scripts redirect the current tab instead.
  const fakeWindow = () => ({
    closed: false, focus() {}, blur() {}, postMessage() {}, close() { this.closed = true; },
    location: { href: "about:blank", assign() {}, replace() {} },
    document: { write() {}, open() {}, close() {} }
  });

  window.open = function open(...args) {
    const url = parse(args[0]);
    const target = String(args[1] ?? "");
    // _self/_top/_parent is a navigation; the navigate handler below covers it.
    if (url && !["_self", "_top", "_parent"].includes(target)) {
      const reason = judge(url, { scripted: true, popup: true });
      report("window_open", url, reason);
      if (reason) return fakeWindow();
      if (recent()) gesture.popups++;
    }
    return Reflect.apply(nativeOpen, window, args);
  };

  const opensNewTab = (el) => {
    const t = (el.getAttribute("target") || doc.querySelector("base[target]")?.target || "").toLowerCase();
    return t !== "" && !["_self", "_top", "_parent"].includes(t) && !window.frames[t];
  };

  function checkAnchor(a, e) {
    const url = parse(a.href);
    if (!url || !/^https?:$/.test(url.protocol)) return false;
    const newTab = opensNewTab(a) || e.ctrlKey || e.metaKey || e.shiftKey || e.button === 1;
    if (!newTab) return false;
    const reason = judge(url, { scripted: !e.isTrusted, popup: true });
    report("target_blank_click", url, reason, e.isTrusted);
    return !!reason;
  }

  const stop = (e) => { e.preventDefault(); e.stopImmediatePropagation(); };
  for (const type of ["click", "auxclick"]) {
    add.call(window, type, (e) => {
      if (type === "auxclick" && e.button !== 1) return;
      const a = e.target instanceof Element && e.target.closest("a[href]");
      if (a && checkAnchor(a, e)) stop(e);
    }, true);
  }

  // Detached anchors never reach window listeners.
  const nativeClick = HTMLElement.prototype.click;
  HTMLAnchorElement.prototype.click = function click() {
    if (!this.isConnected && checkAnchor(this, { isTrusted: false })) return;
    return Reflect.apply(nativeClick, this, []);
  };
  HTMLAnchorElement.prototype.dispatchEvent = function dispatchEvent(e) {
    if (!this.isConnected && e?.type === "click" && checkAnchor(this, e)) return false;
    return Reflect.apply(dispatch, this, [e]);
  };

  function checkForm(form, scripted, submitter) {
    const url = parse(submitter?.getAttribute("formaction") || form.getAttribute("action") || location.href);
    if (!url || !opensNewTab(form)) return false;
    const reason = judge(url, { scripted, popup: true });
    report("form_submit", url, reason);
    return !!reason;
  }
  add.call(window, "submit", (e) => {
    if (e.target instanceof HTMLFormElement && checkForm(e.target, !e.isTrusted, e.submitter)) stop(e);
  }, true);
  const nativeSubmit = HTMLFormElement.prototype.submit;
  HTMLFormElement.prototype.submit = function submit() {
    if (checkForm(this, true)) return;
    return Reflect.apply(nativeSubmit, this, []);
  };

  // Same-tab redirects (location = ..., meta refresh, tab-under). HTTP 3xx is handled by DNR only.
  if (window.navigation) {
    add.call(window.navigation, "navigate", (e) => {
      if (!e.cancelable || e.hashChange || e.downloadRequest != null || e.userInitiated) return;
      if (e.navigationType === "traverse" || e.navigationType === "reload") return;
      const url = parse(e.destination.url);
      if (!url || !/^https?:$/.test(url.protocol)) return;
      const reason = judge(url, { scripted: true, popup: false });
      if (!reason) return;
      e.preventDefault();
      report("redirect", url, reason);
    });
  }
})();
