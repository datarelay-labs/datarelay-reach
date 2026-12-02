# Steel/Playwright real-DP PoC evidence - 2026-12-02 (KST 09:12-09:45)

Scope: user-authenticated live DP session (`https://remote.isoc.ooo:6002`) controlled by the AI through Playwright over the Steel Browser Chromium CDP endpoint; read-only. The user typed all credentials/MFA directly into the Steel browser through the owner-paired viewer; the AI never received or stored them. Raw captures and generated documents are on dev-atlas under `/tmp/isoc-poc-out/` (not committed).

## Result matrix (only what was actually executed)

| Item | Result | Evidence / note |
|---|---|---|
| User logs in to real DP via Steel live viewer (incl. MFA) | PASS | DP `/home` loaded in the Steel session after the user's login |
| AI controls the same authenticated session | PASS (Playwright over CDP) | `connectOverCDP` attached to the logged-in page; navigated /home, /alerts, /cases, case detail, alert detail, threat-hunting. Steel MCP tools were NOT used against the authenticated session |
| Viewer "Hand back" button (lease release) on real login | FAIL (gate defect) | Gate required `Origin == https://dp.isoc.ooo`, but the page sent `Referrer-Policy: no-referrer`, so browsers POST `Origin: null` -> 403. Fix required: `Referrer-Policy: same-origin` on gate responses. Workaround used: user verbally confirmed hand-back, public `/steel-poc/` nginx location removed first, then CDP control |
| Dashboard, Alert list, Alert detail, Case list, Case detail | PASS | Case 2312 "Uncommon Application Anomaly and 1 other", Root Tenant, 2 associated alerts (07:01:18, 08:05:27), score 23.2, status New |
| Search / filter application | NOT_RUN | |
| Panoramic View / Analysis | NOT_RUN | only /investigate/threat-hunting opened |
| Original PNG capture: full viewport 1280x713, 2x CDP clip 2560x1426, region 2x | PASS | 14 PNGs, valid PNG signature and dimensions, SHA-256 in `/tmp/isoc-poc-out/SHA256SUMS.txt`. Locator-based element capture partially failed (selectors); used bounding-box clip instead |
| PNG -> PPTX and DOCX | PASS (byte identity) | 4 slides / 3 images in PPTX, 3 images in DOCX; every embedded image SHA-256 equals its source PNG |
| Rendered-page check of PPTX/DOCX | NOT_RUN | no LibreOffice on dev-atlas |
| User-provided PPTX/DOCX template | NOT_RUN | none supplied; blank generated documents used |
| Transfer of PNG to the Claude chat authoring environment | FAIL for real captures | DataRelay `download_file` returns base64 inline (~300 KB PNG -> ~400 KB of context); impractical. Documents were therefore built on dev-atlas (npm pptxgenjs/docx). A gateway must hand binaries to the client as native attachments/artifacts |
| Session end and cleanup | PASS | service self-expired 00:43:04 UTC; 19300/19301/9222 closed, no Chromium, run dir/profile removed, nginx `/steel-poc/` location absent (HTTP 404). Backup of the PoC nginx variant kept as `dp.isoc.ooo.with-steel-poc` |

## Defects found
1. Gate: `Origin: null` on hand-back POST (above).
2. Gate: login window was capped by the 15-minute public window (first attempt lost its session after approval with ~2 min left); fixed in v3 launcher (`maxEnd` extended to approval + 10 min).
3. Fixed-window design leaves the AI ~4 minutes after login before the temporary service ends; the gateway needs an explicit session TTL independent of the human-login window.

## PoC completion
Not complete. Open: Steel lease hand-back on a real login, search/filter, Panoramic/Analysis, rendered document check with a user template, native binary delivery to the client. Do not treat the architecture as frozen on this evidence alone.
