# Privora Privacy Protection (Chrome, Manifest V3)

Blocks ads and trackers, warns before you open phishing or malware sites, and shows exactly what was blocked. No account, no analytics, no remote server: settings, statistics and history never leave your browser.

## Install
1. Extract the ZIP.
2. Open `chrome://extensions`, switch on **Developer mode**.
3. Click **Load unpacked** and select the `Privora_Privacy_Extension_FIXED` folder inside the extracted project — the folder that contains `manifest.json`. Do not select the outer `Privora_Advanced_Phishing_Protection` folder.
4. Pin the shield icon. Requires Chrome 110 or newer.

> Load it **unpacked**. Exact blocked URLs in the activity history rely on `onRuleMatchedDebug`, which Chrome only provides to unpacked extensions (see Limitations).

## How it works
| Feature | Mechanism |
|---|---|
| Ad blocking | `rules.json` network rules (third-party ad resources, plus tab navigations to pop-under networks) and `cosmetic.js` element hiding with ad-network-specific selectors. |
| Tracker blocking | Static ruleset `rules_trackers.json` (81 analytics/tracking/domains, including Sentry and Bugsnag). |
| Phishing & malware | Threat lists are downloaded into local storage and compiled into dynamic DNR redirect rules. A matching top-level navigation is redirected to `warning.html` **before the page loads**. |
| Threat sources | OpenPhish community feed (phishing URLs) is enabled by default. URLhaus hostfile now returns HTTP 410; the current URLhaus API requires an Auth-Key, so that source is disabled by default and reports its failure rather than pretending to update. A failed/empty download never wipes the previous list. |
| False-positive safety | Dedicated phishing hosts are blocked by domain. Deep links (which may sit on a compromised legitimate site) are blocked by exact URL only, and big shared platforms (github.io, google.com, …) are never domain-blocked. Users can allow a domain in **Settings → Allowed sites**; the warning page has no bypass button, only a link that opens that form pre-filled (it is never applied automatically). |
| Smart Popup Guard | On by default, all frames. Blocks known ad destinations and click-hijack patterns; optional strict mode. See below. |
| Statistics | Separate counts for ad requests, banners hidden, popups prevented, redirects blocked, trackers and phishing. Only performed actions are counted. |
| Storage | `chrome.storage.local`: settings, totals, daily counters (400 days), activity history (default 30 days / 1,000 records, both configurable). Query strings are stripped from stored URLs unless enabled. |

## Permissions (and why)
- `declarativeNetRequest`: blocking and redirect rules.
- `declarativeNetRequestFeedback`: tab badge count and rule-match reporting for statistics.
- `storage`, `alarms`: settings/statistics and scheduled list updates.
- `<all_urls>` host access: Chrome requires it for redirect rules and for downloading the threat lists. Privora never reads page content, injects scripts, or records your browsing; only blocked requests are logged locally.

## Limitations (please read)
- **Counting blocked requests.** MV3 does not let extensions observe blocked requests. Privora uses `declarativeNetRequest.onRuleMatchedDebug` (unpacked installs only; gives the exact URL). If it is unavailable (e.g. a packed install), it falls back to polling `getMatchedRules` once a minute: rule-level counts without full URLs, and Chrome rate-limits that call, so counts can be slightly lower in heavy bursts. The toolbar badge uses Chrome's own per-tab counter.
- Statistics are buffered for ~1 s before being saved; closing Chrome within that second can lose the last events.
- Static rulesets are a curated starter list, not a full EasyList. To extend, add rules to the JSON files (rule ids must be unique per file).
- Domain blocklists do not catch brand-new phishing pages that are not yet listed, and sub-resources/iframes are not redirected, only top-level navigations. IP-address hosts are skipped. The scanner checks local feeds only; it does not query Google Safe Browsing, and a no-match verdict is not a safety verdict.
- Blocking some trackers can occasionally break a site; turn Tracker blocking off in the popup if so.
- DNR limits: at most 100,000 domains per enabled feed and 800 exact URLs are compiled. Chrome reports any rejected regex with its rule ID and field; protection status shows the applied-versus-expected rule count.

## Testing (all safe)
1. **Ads/trackers:** open `test/test-page.html` in Chrome. Rows should read *Blocked / failed*; turn protection off in the popup and reload to compare. Then open the dashboard: new Advertisement/Tracker events appear with domain, URL, reason and time.
2. **Phishing warning:** click the two links on the test page (reserved `.example` domains, no real site involved) or type `http://privora-phishing-test.example/login`. The warning page shows URL, threat type and reason, and the dashboard records a Phishing event. Reload within 10 s is not double-counted.
3. **Toggles:** switch Ad blocking / Tracker blocking / Phishing off in the popup; the matching test rows or warning stop. Master switch off shows an `OFF` badge.
4. **False positives:** on the warning page click *Review it in Settings*, confirm, and the test domain loads (a normal "can't be reached" page). Remove it again from the allowed list.
5. **Persistence:** change settings, quit Chrome fully, reopen, and check Settings and the dashboard totals.
6. **Statistics management:** use the date/category filters, switch Daily/Weekly/Monthly, then **Clear statistics** and confirm all totals return to 0.
7. **Threat updates:** Settings → *Update now* shows the last update time and entry count (needs internet).

## Project structure
```
manifest.json  background.js  rules.json  rules_trackers.json
popup.html/.css/.js          dashboard.html/.css/.js
settings.html/.css/.js       warning.html/.css/.js   common.css
src/  common.js (settings, URL utils)  engine.js (DNR rules)  threats.js (feeds, lookup)
      stats.js (counters, history)     charts.js (SVG charts)
assets/  icons + logo        test/test-page.html
```

## Advanced phishing protection (1.1.0)

Install: extract, open chrome://extensions, enable Developer mode, Load unpacked, and choose the `Privora_Privacy_Extension_FIXED` folder that contains `manifest.json`. Then Settings > update threat feeds. No backend or database is used; URLhaus requires an Auth-Key and is disabled by default.

- URL scanner: popup and dashboard. Verdicts: Malicious (feed match), Suspicious (address checks only), Not listed in local feeds, Not checked, Scan error. A local-feed no-match is not a safety verdict.
- Search badges: Google (.com, .lk, .co.uk, .co.in, .com.au, .ca) and Bing.
- Blocking: the existing DNR redirect to the warning page.

Testing: `node test/detector.test.mjs`. In Chrome, scan and then visit http://privora-phishing-test.example (reserved, harmless).

Limitations: unknown phishing can be missed; address checks can be wrong; search page markup may change; only common two-part suffixes are recognised; feed endpoints were not re-verified for this release; not browser-tested by the author.


## Smart Popup Guard (1.2.0)

Blocks a popup or script redirect when at least one of these holds:
1. The destination is in the ad-domain list built from `rules.json`.
2. The click landed on an invisible full-page overlay.
3. The click was on a normal same-site link, but a script tried to send you to another site.
4. It is a second window from a single click.
5. Strict mode (off by default) is on and a script opens another site.

Same-site destinations and common sign-in/payment providers are exempt from 2-5.

### Known limitations
- In default mode, a single popup from an ordinary button to an ad domain that is not listed is allowed.
- Domains rotate; the built-in list is small and hand-maintained, not a subscribed filter list.
- HTTP 3xx redirects are stopped only when the target is covered by a network rule.
- Scripts that obtain `window.open` from a freshly created blank iframe can bypass the page wrapper; the tab safety net then only covers listed domains.
- Video ads served from the same servers as the video (for example YouTube) are not blocked.
- Typing the address of a listed pop-under network is also blocked.

## Tests
- `for f in test/*.mjs; do node $f; done` - logic, service worker (mock `chrome`), rule checks.
- `python test/e2e/run.py` - content scripts in real Chromium with a stand-in `chrome` API (needs Playwright).
- After editing `rules.json`: `node tools/sync-domains.mjs`.

### Manual checks still required in installed Chrome
Load unpacked, confirm no errors on `chrome://extensions`, then check: network rules block and are counted; a new tab to `popads.net` is blocked and closed; real shopping checkout, social/bank sign-in, and video players on sites you use; dashboard counts after browsing.
