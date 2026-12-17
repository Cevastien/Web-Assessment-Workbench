# Workbench QA — 17 December 2026

Scope: current Next.js/FastAPI Workbench, local Docker deployment. Real assessor decisions were preserved. Browser checks used desktop 1440 × 900 and mobile 390 × 844 in Chromium, light and dark themes. This is a record of observed results, not a guarantee against every possible defect.

## Verification

| Area | Result and evidence |
|---|---|
| Backend regression | 110 tests: 109 passed; the opt-in scanner test skipped in the ordinary suite and was run separately below. |
| Frontend regression | All 16 tests passed; TypeScript and production build passed. |
| Theme contrast | All configured light/dark text, placeholder, status, focus, and primary-button contrast checks passed. |
| Real scanner integration | Isolated Docker network and deliberately vulnerable checked-in fixture; all five scanning tools completed. Six scoped URLs and 21 observations: Nmap 1, passive ZAP 17, SQL injection 1, Dir Bruter 2. Excluded private routes were absent. No public target was scanned during this QA. |
| Real AI integration | The real Groq consolidated report completed for fixture observations. The subsequent confidence request hit the provider rate limit; this remains an external availability limit. A separate real confidence request completed and returned a validated integer estimate for the supplied test observation. |
| Authentication | Wrong-password feedback, successful login with saved state, and sign-out back to the sign-in page verified in a separate loopback-origin session. The main user's session was preserved. |
| Assessment navigation | History search and empty/reset behavior, scan isolation, selected-tool pipeline, Quick/Standard selections, findings tabs, and advanced scan controls checked. |
| Review synchronization | Regression tests compare workspace, saved decisions, PDF, and HTML after confirmation, rejection, severity changes, fix implementation, retest, reopening, and deletion. Different runs of the same target retain independent decisions. Prior synthetic browser lifecycle check verified immediate dashboard updates. |
| Exports | Current report export from individual finding review verified through browser download. The confirmed assessment PDF showed 367 findings, 365 to review, 1 confirmed, 1 false positive, 0 verified fixes. Cover and confirmed detail page visually inspected. Downloaded files remain snapshots; new exports read saved state. |
| Audit log | Search, empty result, clear/reset, server pagination to page 2, and recorded export/assessor events verified. |
| Responsive UI | Desktop navigation, mobile services and scan modal, theme switching, page-width overflow checks, and mobile menu keyboard handling verified. |

## Fixes made during QA

- Do not display zero-valued dashboard cards or an empty history while the first workspace snapshot is still loading. Show loading/error/retry states instead.
- Hide closed mobile navigation from keyboard and accessibility navigation; trap focus while the menu is open, support Escape, restore focus, and lock background scrolling.
- Disable report export while a finding decision is being saved.
- Show useful sign-in connection feedback during service interruptions.
- Retry transient confidence-provider failures once, honor a bounded Retry-After delay, expose safe diagnostic codes, and identify provider rate limits without inventing percentages.
- Update the opt-in real scanner test to include all five tools and the mandatory AI stage; enable optional real AI verification explicitly.

## Limits

Groq quota, network outages, and provider availability can still make AI guidance or confidence unavailable. Missing percentages are reported honestly. Authenticated/JavaScript-only target coverage and ownership authorization are separate from passing software tests. No new live Contnental scan, deployment setting change, or real finding decision was performed for this QA. Other browser engines were not tested. Disposable scanner containers and the private test key file were cleaned after testing.
