# Current findings and closure — Rev20

Authority: the open-finding register. It is not a roadmap; findings are closed inside ROADMAP stages. Basis: source at 2d4bafb (code identical to 903bf49) and the real defects reported from actual ChatGPT and Claude runs. VERIFIED means read in source. HYPOTHESIS means a plausible cause not yet reproduced. Record the exact candidate, reproduction, affected test, real result, CI and remaining limitation when closing; do not repeat verified work.

## Reported defects
| ID | Finding | Status and basis | Closure |
|---|---|---|---|
| F01 | Member Console input lost on refresh | 903bf49 replaces full-page refresh with pending-region polling. CI passed; deployed behavior unverified. | Real input over 3/10/30 s, new pending request, saved values and focus (T02). |
| F02 | Ordinary UI masked in captures | 903bf49 leaves only credential-input masks in capture. VERIFIED in playwright_navigation.mjs and playwright_capture.mjs. Deployed result unverified. | Real DP preview and PNG show ordinary controls and embedded content (T07). |
| F03 | Observation omits visible controls and rows | VERIFIED causes: per-response caps of 160 items and 16 KiB, role whitelist, text 180 characters. See F09–F11. | Required witnesses match the native view (T05). |
| F04 | Navigation reported unverified although the page changed | HYPOTHESIS consistent with VERIFIED code: History API route changes fire `framenavigated` and force `OUTCOME_UNVERIFIED`; every exception maps to the same status. Cases #2344 and #2349 must be reproduced. | Outcome facts separate dispatch, route change, document change and loading (T06). |
| F05 | References stale after capture | HYPOTHESIS: the viewport resize makes the application re-render and replace nodes, which removes Playwright's ref binding (a source comment in playwright_semantics.mjs states that replacing a node without navigation removes its ref); the 60 s TTL also applies. VERIFIED: the capture path itself does not call `invalidate`. Not reproduced. | Reproduce the exact sequence; unchanged refs usable or an actionable reobserve (T06). |
| F06 | Chart layout and clipping in evidence | HYPOTHESIS: the viewport resize in `renderOriginalPng` reflows responsive charts; `animations:"disabled"` may also alter rendering. VERIFIED: resize and two-frame wait exist. Not proven. | Same data and layout as normal Chromium, readable chart, state restored (T07). |
| F07 | Single profile, mandatory site, no durable registry | VERIFIED: one profile per member in committed code. The development server holds uncommitted registry work. | Durable batch registry and public access (T02, T04). |
| F08 | File and client quality | Existing materializer and fixtures; real client qualification incomplete. | CLIENT_FILE_CHECK and rendered report evidence (T08). |

## Findings from the source audit
| ID | Finding | Status and basis | Closure |
|---|---|---|---|
| F09 | Observation caps are per response with no way to read more of a dense page | VERIFIED caps; no region, row or cursor views. | Scoped views and pagination; measure recall before changing caps. |
| F10 | Clickable nodes without ARIA role are invisible | VERIFIED: Playwright 1.63 reports `cursor:"pointer"` on ref nodes; projection ignores it and drops generic nodes. Real impact on DP unmeasured. | Include and mark them; compare with the native view. |
| F11 | Iframe and frame content is not projected in the universal profile; `ready` and frame capture depend on product adapter callbacks | VERIFIED. | Frame-aware refs and capture in the core. |
| F12 | Action vocabulary lacks double click, context click, drag, coordinates, typing, chords and targeted wheel scroll | VERIFIED. | Staged additions (DESIGN); B and C stages. |
| F13 | `open` can navigate back after a non-OK result | VERIFIED code path. Effect on a real successful transition unmeasured. | Remove automatic return unless the page left the approved site. |
| F14 | Readiness is exact-name witnesses and `aria-busy` only; universal mode never reports `LOADING` | VERIFIED. | In-flight request, quiet period, and region witnesses. |
| F15 | Capture uses viewport resize; default DPR 1 only; FHD/QHD/UHD are layout widths | VERIFIED. | Experiments in DESIGN. |
| F16 | PNG artifact limit 8 MiB (24 MiB per session); UHD PNG may exceed it | VERIFIED limit; size effect unmeasured. | Measure; adjust the limit from data. |
| F17 | Any password or one-time-code input blocks observe, act and capture of the whole page | VERIFIED. Pages with a password field in ordinary settings cannot be observed. | O-03 confirmed: ordinary authorized mixed pages remain observable, operable and capturable with credential-only field protection. Preserve human-only sign-in and actual secret exclusion. Verify T03/T05/T07/T11; implementation and real evidence pending. |
| F18 | Each binding is bound to one site; public browsing across domains is refused | VERIFIED. | Public session binding (DESIGN). |
| F19 | One Chromium process and tmpfs profile per binding; no restoration after restart | VERIFIED. About 7.1 GiB summed RSS for ten synthetic bindings. | O-04 confirmed encrypted native-state persistence permitted; restoration matrix, lifecycle and topology experiment (A2). Mechanism, retention and actual restoration remain unverified. |
| F20 | Docs site requires email-OTP sign-in | Existing Web MCP documentation. The browser mission includes native sign-in. | E2E-01 includes native human sign-in; ordinary-page credential handling follows O-03/F17. |
| F21 | Regression identifiers in tests are not defined in current documents | VERIFIED. | Mapping in TEST_PLAN. |
| F22 | Uncommitted worktree edits to docs/UNIVERSAL_BROWSER.md and docs/P5_OWNER_GUIDE_KO.md were made against the pre-Rev20 text | VERIFIED. They will conflict with the rewritten documents. | Discard or rebase those two documents' local edits; do not overwrite other uncommitted files. |
