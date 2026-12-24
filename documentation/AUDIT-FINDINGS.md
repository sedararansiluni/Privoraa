# Privora — Technical Audit Findings

**Date:** 22 December 2026  
**Version:** 1.2.2  
**Branch:** develop  
**Baseline:** 843df95  
**Audit type:** Initial source-code and architecture review

> This is a preliminary audit based on source inspection and available test results. Findings marked as requiring verification must not be treated as confirmed runtime defects or security vulnerabilities.

## 1. Architecture

### Positive observations
- Manifest V3 architecture with an ES module service worker.
- Protection logic is separated into modules.
- Declarative Net Request is used for browser-native request blocking.
- Background lifecycle and scheduled maintenance are handled through alarms.
- Settings and protection state are coordinated through extension storage.

### Items requiring further review
- Service-worker suspension and restart behaviour.
- Broad host permissions and content-script injection scope.
- Interaction between MAIN-world scripts and websites.
- Dynamic rule ownership and future maintainability.

## 2. UI and Dashboard

### Positive observations
- Popup, dashboard and settings are separated.
- Dynamic content generally uses textContent.
- Dashboard displays activity and protection information.
- Settings are persisted through extension storage.

### Findings
- UI-01: Popup protection wording may overstate the effectiveness of phishing protection.
- UI-02: Dashboard contains an unnecessary loop condition when collecting unique domains.
- UI-03: Settings code contains unreachable retentionDays and maxEvents conditions inside a loop that does not process those keys.

## 3. Ad and Tracker Protection

### Positive observations
- Static DNR rulesets are used for advertisements and trackers.
- Cosmetic filtering is separated from request blocking.
- Known ad domains and targeted selectors are used.
- Cosmetic filtering avoids several sensitive page elements such as forms, navigation and media players.

### Items requiring further review
- Performance on pages with frequent DOM mutations.
- Behaviour inside third-party frames.
- Allowlist behaviour across parent pages and embedded frames.
- False positives and compatibility with legitimate website elements.

## 4. Popup Protection

### Positive observations
- Popup classification, decision logic, validation and storage are separated.
- Popup-related events are validated before processing.
- The extension uses different handling paths for suspicious destinations.

### Findings
- POP-01: Allowlist behaviour and known-threat decisions need explicit verification.
- POP-02: MAIN-world API interception may affect website compatibility.
- POP-03: Popup behaviour should be tested with legitimate authentication, payment and external-link workflows.

## 5. Phishing Protection

### Positive observations
- Threat feeds are used to identify known malicious destinations.
- Exact URL and domain matching are supported.
- Shared hosting protections help reduce domain-level false positives.
- Failed feed updates preserve previously available threat data.
- Allowlist checks are part of threat lookup.

### Findings
- PH-01: URLhaus integration uses a legacy endpoint documented as unavailable.
- PH-02: Detection coverage and false-positive rates require dedicated testing.
- PH-03: URL matching and allowlist behaviour should be tested against edge cases.

## 6. Statistics and Storage

### Positive observations
- Statistics are batched before writing.
- Activity retention and maximum event counts are configurable.
- Full URL storage is optional.
- URL sanitisation removes query strings and fragments by default.

### Findings
- DATA-01: In-memory statistics buffers may lose recent events if the service worker stops before flushing.
- DATA-02: Packaged-extension statistics accuracy needs comparison against actual blocked requests.
- DATA-03: Storage behaviour under high event volume needs stress testing.

## 7. Security and Permissions

### Positive observations
- Manifest uses a restrictive extension Content Security Policy.
- External content is generally rendered using safe DOM text APIs.
- Settings have normalisation and validation.
- URL and popup event validation are implemented.

### Findings
- SEC-01: Broad host permissions and all-frame content-script injection require a documented justification and compatibility review.
- SEC-02: README privacy statements do not accurately describe the extension's content-script activity and local activity recording.
- SEC-03: Warning-page input handling and navigation safety require additional review.
- SEC-04: MAIN-world API interception needs compatibility and security regression tests.

## 8. Browser Compatibility

### Current status
- Chrome installation and basic smoke tests have passed.
- Chrome restart and settings persistence have been checked.

### Outstanding work
- Edge installation and regression testing.
- Firefox manifest and API compatibility assessment.
- Browser-specific Declarative Net Request behaviour.
- Popup and content-script compatibility across browsers.

## 9. Testing Coverage

### Existing tests
- Background and rule tests.
- Cosmetic policy tests.
- Detector tests.
- DNR engine tests.
- Popup classifier tests.
- Popup decision engine tests.
- Popup guard tests.
- Popup policy tests.

### Findings
- TEST-01: Node.js tests report extension-local URL fetch warnings because the test environment cannot directly fetch chrome-extension URLs.
- TEST-02: Browser E2E testing has not been completed because the Playwright browser executable is unavailable.
- TEST-03: False-positive and false-negative scenarios need broader coverage.
- TEST-04: Service-worker restart and persistence scenarios need dedicated tests.

## 10. Prioritised Findings

| ID | Finding | Severity | Evidence | Recommended action | Owner |
|---|---|---|---|---|---|
| SEC-02 | README privacy claims do not accurately describe implementation | Medium | Content scripts and local activity recording exist | Correct privacy documentation | Developer A |
| POP-01 | Allowlist and known-threat decision behaviour needs verification | Medium | Classifier and decision-engine source review | Define expected behaviour and add tests | Developer B |
| UI-01 | Protection wording may overstate phishing coverage | Medium | Popup status rendering | Use accurate protection wording | Developer A |
| PH-01 | URLhaus uses a legacy unavailable endpoint | Medium | Threat feed implementation and documentation | Keep disabled or investigate current API | Developer B |
| DATA-01 | Buffered events may be lost on service-worker termination | Medium | In-memory statistics buffer | Test and improve persistence if needed | Developer B |
| SEC-01 | Broad host permissions and all-frame injection need review | Medium | manifest.json | Document necessity and test compatibility | Shared |
| SEC-03 | Warning-page input and navigation safety need review | Medium | Warning-page implementation | Inspect validation and navigation paths | Developer B |
| PH-02 | Phishing detection coverage is not fully validated | Medium | Threat feed and detector implementation | Build false-positive and false-negative tests | Developer B |
| DATA-02 | Statistics accuracy needs real-browser verification | Medium | DNR statistics implementation | Compare actual matches and dashboard counts | Developer B |
| TEST-01 | Node extension URL fetch warnings | Medium | Background test output | Improve extension API mocks | Developer B |
| TEST-02 | Browser E2E environment unavailable | Medium | Playwright executable missing | Prepare browser test environment | Shared |
| POP-02 | MAIN-world API interception may affect website compatibility | Medium | popup_guard_main.js | Test legitimate website workflows | Shared |
| UI-02 | Unnecessary dashboard loop condition | Low | dashboard.js | Simplify loop | Developer A |
| UI-03 | Unreachable settings conditions | Low | settings.js | Remove redundant conditions | Developer A |

## 11. Audit Status

**Completed:**
- Initial architecture review.
- Initial UI and dashboard review.
- Initial engine, storage and threat-feed review.
- Initial popup protection source review.
- Initial test-suite inspection.

**Pending:**
- Runtime verification of identified risks.
- Browser E2E testing.
- Cross-browser compatibility.
- Performance testing.
- Final security review.

**Overall conclusion:** Privora has a modular foundation and has passed initial Chrome smoke tests. Further testing and targeted improvements are required before it can be considered production-ready.


