"""Runs the real content scripts in Chromium against fixture sites, with a stand-in chrome.* API.
It does NOT install the extension: DNR rules, the service worker and world isolation are not covered.
pip install playwright && playwright install chromium ; python test/e2e/run.py
Every request is answered locally; nothing leaves the machine."""
import json, os, sys
from urllib.parse import urlsplit
from playwright.sync_api import sync_playwright

EXT = os.path.abspath(os.path.join(os.path.dirname(__file__), "..", ".."))
AD = "http://popads.net/landing"
UNKNOWN = "http://unknown-promo.test/offer"
TRAP = "position:fixed;inset:0;z-index:99999"

SHOP = f"""<!doctype html><body>
<ins class="adsbygoogle" style="display:block;width:300px;height:90px">AD</ins>
<div id="div-gpt-ad-1" style="width:300px;height:90px">AD</div>
<a id="banner" href="{AD}"><img width=300 height=60 alt=""></a>
<div id="product" class="ad-style-product" style="width:200px;height:50px">Real product</div>
<button id="cart" onclick="this.textContent='Added'">Add to cart</button>
<a id="nav" href="/category">Category</a>
<a id="ext" href="http://partner.test/page" target="_blank">Partner</a>
<a id="adlink" href="{AD}" target="_blank">Offer</a>
<button id="adopen" onclick="window.open('{AD}')">x</button>
<button id="login" onclick="window.open('http://accounts.google.com/o','l','width=400')">Sign in</button>
<button id="pay" onclick="var w=window.open('');w.location='http://paypal.com/checkout'">Pay</button>
<button id="redir" onclick="location.href='{AD}'">r</button>
<button id="double" onclick="window.open('/ok');window.open('{UNKNOWN}')">d</button>
<button id="unknown" onclick="window.open('{UNKNOWN}')">u</button>
<a id="hijack" href="/category" onclick="window.open('{UNKNOWN}')">Watch movie</a>
<button id="synthetic" onclick="var a=document.createElement('a');a.href='{AD}';a.target='_blank';a.click()">s</button>
<button id="dyn" onclick="var d=document.createElement('div');d.id='div-gpt-ad-late';d.style.cssText='width:300px;height:90px';document.body.append(d)">load</button>
<iframe id="player" src="http://player.test/embed" width=300 height=100></iframe>
<script>
  // hostile script: tries to switch the guard off
  document.dispatchEvent(new CustomEvent('privora-popup-guard-state',{{detail:{{nonce:'x',enabled:false}}}}));
</script>"""
PAGES = {
  ("shop.test", "/"): SHOP,
  ("shop.test", "/category"): "<h1 id=ok>Category page</h1>",
  ("shop.test", "/overlay"): f"<div id=trap style='{TRAP}' onclick=\"this.remove();window.open('{UNKNOWN}')\"></div><button>Play</button>",
  ("player.test", "/embed"): f"<div id=play onclick=\"window.open('{AD}');this.textContent='playing'\" style='width:250px;height:60px'>Play</div>",
}

failures = 0

def check(name, ok):
    global failures
    failures += not ok
    print(("PASS " if ok else "FAIL ") + name)

def serve(route):
    url = urlsplit(route.request.url)
    route.fulfill(content_type="text/html", body=PAGES.get((url.hostname, url.path), "<p>page</p>"))

SHIM = """window.chrome = {
  storage: { local: { get: () => new Promise(r => setTimeout(() => r({settings: SETTINGS}), 0)) }, onChanged: { addListener() {} } },
  runtime: { sendMessage: (m) => { __report(JSON.stringify(m)); return Promise.resolve(); } }
};"""
SCRIPTS = [open(os.path.join(EXT, f)).read() for f in ["popup_guard_main.js", "popup_guard.js", "cosmetic.js"]]

with sync_playwright() as p:
    browser = p.chromium.launch()
    messages, errors, state = [], [], {}

    def load(path="/", **settings):
        if state.get("ctx"): state["ctx"].close()
        ctx = state["ctx"] = browser.new_context()
        ctx.route("**/*", serve)
        ctx.expose_function("__report", lambda m: messages.append(json.loads(m)))
        cfg = {"enabled": True, "ads": True, "popupGuard": True, "popupStrict": False, "allowlist": [], **settings}
        ctx.add_init_script(SHIM.replace("SETTINGS", json.dumps(cfg)))
        for script in SCRIPTS: ctx.add_init_script("(() => {" + script + "})()")
        page = state["page"] = ctx.new_page()
        page.on("pageerror", lambda e: errors.append(str(e)))
        page.goto("http://shop.test" + path); page.wait_for_timeout(400)
        return page

    def click(selector):
        page = state["page"]
        page.click(selector); page.wait_for_timeout(900)
        return [x.url for x in state["ctx"].pages if x != page]

    page = load()
    hidden = lambda s: not page.locator(s).is_visible()
    check("banner slots hidden", all(map(hidden, ["ins.adsbygoogle", "#div-gpt-ad-1", "#banner"])))
    check("look-alike content kept", page.locator("#product").is_visible())
    click("#dyn"); check("dynamically inserted ad hidden", hidden("#div-gpt-ad-late"))
    check("add to cart works, no popup", not click("#cart") and page.inner_text("#cart") == "Added")
    page.wait_for_timeout(900)
    count = sum(m["count"] for m in messages if m["type"] == "ADS_HIDDEN")
    check(f"each hidden banner counted once ({count} == 4)", count == 4)
    for sel, label in [("#adopen", "window.open to ad"), ("#adlink", "target=_blank ad link"), ("#synthetic", "detached synthetic anchor")]:
        page = load(); messages.clear()
        check(label + " blocked (hostile disable ignored)", not click(sel))
        check(label + " reported once", sum(m.get("event", {}).get("blocked") is True for m in messages) == 1)
    page = load(); check("script redirect to ad network cancelled", not click("#redir") and page.url == "http://shop.test/")
    page = load(); click("#nav"); check("same-site section navigation works", page.url.endswith("/category"))
    page = load(); check("legitimate external link opens", any("partner.test" in u for u in click("#ext")))
    page = load(); check("sign-in popup opens", any("accounts.google.com" in u for u in click("#login")))
    page = load(); check("blank-then-payment popup opens", any("paypal.com" in u for u in click("#pay")))
    page = load(); urls = click("#double"); check("second popup from one click blocked", len(urls) == 1 and "/ok" in urls[0])
    page = load(); urls = click("#hijack"); check("link-click hijack blocked, navigation kept", not urls and page.url.endswith("/category"))
    page = load("/overlay"); check("invisible-overlay popunder blocked", not click("#trap"))
    page = load(); frame = page.frame_locator("#player"); frame.locator("#play").click(); page.wait_for_timeout(900)
    check("ad popup from player iframe blocked, player still responds",
          len(state["ctx"].pages) == 1 and frame.locator("#play").inner_text() == "playing")
    page = load(); check("unknown popup allowed by default (known limit)", any("unknown-promo" in u for u in click("#unknown")))
    page = load(popupStrict=True); check("unknown popup blocked in strict mode", not click("#unknown"))
    page = load(popupStrict=True); check("strict mode keeps sign-in", bool(click("#login")))
    page = load(popupStrict=True); check("strict mode keeps real links", bool(click("#ext")))
    page = load(popupGuard=False, ads=False)
    check("toggles off: banners visible", page.locator("#div-gpt-ad-1").is_visible())
    check("toggles off: popups pass", bool(click("#adopen")))
    page = load(allowlist=["shop.test"]); check("allowed site is left alone", bool(click("#adopen")))
    check("no script errors " + str(errors[:3]), not errors)
    browser.close()
sys.exit(1 if failures else 0)
