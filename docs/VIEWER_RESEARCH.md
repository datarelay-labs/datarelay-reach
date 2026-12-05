# Native Login Viewer — engineering research and selection (2026-12-02)

> Rev19 (2026-12-05): current commands/verified capabilities and prior research remain implementation evidence. Single-site binding, fixed idle logout, product-specific API requirements and earlier transport choices are historical implementation limitations, not future product requirements. The authentication-only viewer is retained by owner amendment: one initial hand-back, then AI-exclusive browser; no repeated takeover. First acceptance includes a real external-IdP SSO app among the two non-Stellar apps. Final technology selection is in DESIGN; current commands and past evidence are unchanged. For current scope and priorities see [PROJECT_CHARTER](PROJECT_CHARTER.md) and [ROADMAP](ROADMAP.md). Existing service safeguards and verification authority remain.


Scope: self-hosted central Stellar Cyber ISOC MCP; one existing Gateway, up to 10 concurrent members, same or mixed validated DPs. Current inspected implementation HEAD 07dc01e, deployed feature 668e9bf. This document is a design recommendation and verification plan, not implementation evidence.

## Evidence and options

| Technology | Reuse value | Fit / decision |
|---|---|---|
| Microsoft Playwright Screencast | Already installed 1.63.0; local types.d.ts declares page.screencast and onFrame JPEG buffer with timestamp/viewport dimensions. API introduced in 1.59; no recording path needed. Apache-2.0. | Preferred: reuse same browser and private page API, benchmark real callback behavior; no version upgrade required for initial qualification. Do not rely on options introduced after 1.63. |
| Steel Browser | Open-source Apache-2.0 browser platform; public casting.handler.ts uses Chromium screencast events. Earlier project reference PoC demonstrated real DP login/hand-back. | Reference for live-view UX and bounded frame/input lifecycle only. D08 excludes full runtime dependency, additional qualification or raw protocol exposure. |
| Browserbase Live View | Hosted Chromium session observability and human-in-the-loop interaction. | UX reference, not an adopted SaaS: avoid sending DP sessions or data to a new third party. |
| Cloudflare Browser Run Live View | Hosted real-time viewing and interaction, selectable live-view modes. | UX reference, not runtime dependency or alternate authentication. |
| noVNC / websockify | Mature browser RFB client over WebSocket; primarily MPL-2.0, component-specific licenses. | Alternative if browser-only streaming is proven inadequate; headed desktop/VNC stack adds processes, resource use and attack surface. Not selected under current D08; no user-side installation or public desktop access. |
| ws | Maintained Node WebSocket server/client, MIT. | Candidate minimal server transport; prefer browser native WebSocket and existing service; qualify/pin license and security before adding dependency. |
| WebRTC / video streaming | Potential better performance under lossy WAN and high frame rates. | Defer unless measured browser-only JPEG delivery cannot meet agreed usability; avoid premature signaling/TURN/codec infrastructure. |

Sources (public, checked 2026-12-02): [Playwright Screencast](https://playwright.dev/docs/api/class-screencast), [Playwright license](https://github.com/microsoft/playwright/blob/main/LICENSE), [Steel cast source](https://github.com/steel-dev/steel-browser/blob/main/api/src/plugins/browser-socket/casting.handler.ts), [Steel license](https://github.com/steel-dev/steel-browser/blob/main/LICENSE), [Browserbase observability](https://www.browserbase.com/observability), [Cloudflare Live View](https://developers.cloudflare.com/browser-run/features/live-view/), [noVNC](https://github.com/novnc/noVNC), [noVNC license](https://github.com/novnc/noVNC/blob/master/LICENSE.txt), [ws](https://github.com/websockets/ws). Upstream feature descriptions do not establish equivalence to our security model or performance.

## Baseline and design decision

native_login_view.mjs displays PNG in an img element, fixed text cursor and full-image focus ring from a hidden textarea. It schedules next fetch 500 ms after previous iteration; input pauses frame refresh. native_human_channel.mjs shares entry.flight between screenshot and input. Full PNG encoding, sequential requests and scale mismatch are measurable candidates for latency; actual latency/CPU have not been measured. HUMAN mode blocks ordinary DP read calls, including /api/devices, by design; live user saw incomplete Dashboard. Do not widen this policy. Present verified-ready state and explicit hand-back rather than fake a fully loaded dashboard. After hand-back verify supported AI browsing.

Preferred candidate: official onFrame stream with bounded ephemeral binary frames, latest-frame replacement for slow consumers; independent ordered input lifecycle. Benchmark before adding a video stack. Keep pointer/click alignment using frame viewport geometry, explicit input acknowledgement, resize and accessibility. Keep the existing user-bound login lease, no public debug channel or general remote desktop. No recording, telemetry of entered text, frame storage, credential export or policy bypass. Exact dependency and transport design subject to security review. Original report PNG remains byte-preserved, not transcoded to live-view JPEG.

Measure baseline and candidate on same host/fixture, repeat with 1 and 10 users, document WAN simulation, resolution, quality, active/idle frame behavior, latency distribution, bandwidth, CPU/RSS/tmpfs/swap and resource cleanup. Propose budgets based on measured data and owner UX feedback. Do not claim performance gains without results. Actual ChatGPT and Claude end-to-end and all D09/U14 gates remain open. ROADMAP P1-V0 through V4 owns execution; TEST_PLAN V01 through V07 owns evidence.

## Pinned Chromium baseline, V01

The credential-free fixture exercises four click-driven color changes in each independent browser context at 640×480 and observes 600 ms of idle time. Both methods use the same local browser build and page. Times run from input dispatch to a changed image in the Node process. The test does not include network or viewer rendering latency.

| Contexts | Method | First frame p50 / p95 / p99 (ms) | Input to changed frame p50 / p95 / p99 (ms) | Frames / idle frames | Total image bytes | Node CPU (ms) | Peak summed process-tree RSS (KiB) |
|---|---|---|---|---|---|---|---|
| 1 | 500 ms PNG polling | 52.7 / 52.7 / 52.7 | 537.3 / 544.7 / 544.7 | 6 / 1 | 20,944 | 200.9 | 550,628 |
| 1 | JPEG Screencast | 136.1 / 136.1 / 136.1 | 31.9 / 42.6 / 42.6 | 5 / 0 | 30,636 | 74.3 | 560,272 |
| 10 | 500 ms PNG polling | 176.2 / 270.9 / 270.9 | 563 / 619 / 634.9 | 60 / 10 | 209,440 | 1,017.2 | 1,529,564 |
| 10 | JPEG Screencast | 116.9 / 195.6 / 195.6 | 101 / 234.4 / 285 | 54 / 0 | 330,248 | 440.3 | 1,539,524 |

SYNTHETIC_TEST_PASS for JPEG callbacks, viewport metadata, changed frames and context cleanup. This sample used one Chromium process with separate contexts. CPU is for the Node test driver and RSS includes shared pages. Gateway transport, isolated process capacity, WAN behavior and real-product login remain NOT_RUN.

Harness note (2026-12-03): the original change detection compared frame byte digests and failed about one run in three with "Changed frame not observed" at ten contexts. A decoded-pixel check of 150 sessions showed the latest frame was correct every time (14 digest misses, 0 wrong views), so the fault was the byte comparison, not lost frames; a real-Chromium run through the product channel (1,080 clicks) also never left a stale view. The fixture now recognises a change by the decoded centre pixel and measures input to arrival time of that frame. It adds one idle decoder context, so CPU and RSS columns above are slightly lower than a rerun of the current test would report, and latency is unaffected.

## Native readiness and cancellation

IMPLEMENTED / SYNTHETIC_TEST_PASS. Readiness uses the fixed native identity proof against the approved DP account in HUMAN mode. The viewer gets only a readiness status. At the recorded candidate, product data requests were blocked by the HUMAN path policy. This is historical implementation evidence, not the target rendering policy. P1-G requires normal approved login boot while retaining human-only credential exposure. Hand-back independently verifies readiness, closes human input and streaming, then verifies native identity again before granting AI control. Cancellation and expiry close the isolated browser and discard the pending authorization. The Gateway owns OS signal handling so Playwright leaves browsers open until ordered shutdown runs. The real-launcher fixture proved cancellation denies the OAuth grant, the member can reopen a viewer, and shutdown removes the reopened browser profiles. Real DP login and MFA through this candidate are NOT_RUN.

If the approved account passed native readiness before cancellation or expiry, cleanup rechecks its exact private identity before attempting native logout. The synthetic test verifies one logout for that session and no logout for a replacement identity.

The real Chromium input fixture also checked native hover and cursor shape, Select All, typing, paste, IME and code submission. Chromium can encode a JPEG smaller than the source CSS viewport. The viewer uses the viewport metadata from the stream for input and decodes the next image before replacing the displayed frame. The fixture uses independent source viewport measurements to verify the mapped button location.

The synthetic human context used DPR 2. Before submitting the verification code, the fixture narrowed the viewer viewport from 1280 to 760 CSS pixels and zoomed the page to 125%. The subsequent native click reached the correct verification button.

## Ten simultaneous service viewers

SYNTHETIC_TEST_PASS on the current local service fixture. Ten real Chromium DP profiles held ten separate authenticated HTTPS viewer streams at once. The test clicked the correct account in each synthetic DP, waited for a visible color change in the viewer, verified native identity and handed back all ten sessions. The eleventh request was refused, a later request reused a slot after logout, and shutdown removed the remaining profiles.

| Local service measurement | Result |
|---|---|
| Navigation to first displayed frame, p50 / p95 / p99 | 143 / 175 / 175 ms |
| Automation click start to changed displayed frame, p50 / p95 / p99 | 1,044 / 1,119 / 1,119 ms |
| Payload from the trusted stream routes, including binary headers | 523,206 bytes |
| Node fixture and Gateway CPU during the sampled multi-viewer phase | 14,356 ms |
| Summed process-tree RSS at ten open viewers | 7,756,828 KiB across 99 processes |
| Open viewer streams after hand-back | 0 |

The loopback case uses one Chromium process for the synthetic human clients and separate DP browser profiles. RSS includes the fixture clients and shared pages. The input measurement includes Playwright actionability and a synthetic DP navigation. The earlier 1/10-context comparison isolates browser delivery and has a different timing boundary. The ten-viewer result establishes concurrency and cleanup in the fixture. Real WAN performance, deployment-host sizing and real DP acceptance remain NOT_RUN.

The earlier ten-binding run at `a1a9310` failed once with ECONNRESET. Three focused Rev.15 runs and a fourth with relay diagnostics passed without reproducing the reset. The instrumented run measured first viewer frame p50/p95/p99 of 162/236/236 ms, changed viewer frame of 1,319/1,363/1,363 ms and zero open viewer streams after hand-back. A failure now records the fixture stage, open-viewer count and proxy error counts by fixed route category. The root cause remains open.

The service relay now reports a bounded failure category and stage without request paths, headers or session identifiers. A controlled upstream disconnect through Chromium produced an upstream `connection_reset` diagnostic and a 502. Compare that signal with viewer stream closure and the D09 fixture stage for any recurrence. This verifies the diagnostic, while the original concurrent reset cause remains open.

At `a7c2b9e`, one suite run again recorded `ECONNRESET` during the ten-client fixture's MCP POST measurement. Viewer streams were already closed and the fixture proxy recorded no upstream request error. The immediate retry and the later instrumented saturation run passed. On recurrence, the fixture records the exact tool and batch stage plus counts for received MCP POSTs, completed responses, early client closures and aborted gateway responses. The transport cause remains unresolved.

## G01 credential-free real DP comparison

On December 3 the development host ran ordinary Chromium and isolated Chromium against the approved DP. Both showed the sign-in page. The pinned renderer harness at the `85ffbca` change compared the prior path policy with the human sign-in policy. In both variants the login fields accepted harmless test input and the renderer continued emitting frames after boot. No credentials were entered or submitted.

| Check | Prior login policy | Candidate human login policy |
|---|---:|---:|
| Pinned renderer, time to visible sign-in field | 12,850 ms | 12,607 ms |
| Real launcher and viewer, first visible frame | 9,412 ms | 9,435 ms |
| Redacted relay denials | Fonts under `/media`, `GET /api/system_info`, `GET /api/ui-settings-default` | None observed |

The launcher viewer progressed from initial loading to sign-in with Return disabled while native readiness was pending. These runs distinguish successful renderer progress from successful frame delivery in the harness. They did not reproduce the user's perpetual loader. The earlier ChatGPT failure remains open. The candidate adds viewer lifecycle diagnostics for a later reproduction. Actual login, MFA and client acceptance remain NOT_RUN.

After restricting submissions in the human phase to the reviewed sign-in contract, the same credential-free real DP probe again reached actionable fields. It recorded 13,827 ms to the visible field, 40 screencast frames, 228 admitted requests and zero denials. The probe cleared its input without submitting it. This verifies the renderer boot of the tightened policy on the approved DP. The earlier actual-client loader failure and G06 remain open.

For a subsequent reproduction, compare relay `stream_started` and `first_frame` with `first_painted` from the authenticated viewer. The latter is reported once per stream after image decode and browser paint callbacks. A first frame without a viewer report narrows the investigation to delivery, decode or client-side display. A paint report still requires checking whether the native page moved beyond its loader. These events carry only time and frame counters. They do not determine hand-back eligibility.

Repeat the credential-free renderer check with `node poc/browser/prelogin_probe.mjs <approved-target.json>`. The private input contains only the approved HTTPS `origin` and SPKI `pin`. The probe fills and clears an empty non-password field without submitting it. Its output is limited to stage, input readiness, frame count and aggregate request counts. The approved DP run recorded 12,467 ms to a visible field, 32 frames, and zero denied requests. G01 remains PARTIAL because this probe did not reproduce the original client failure.

The direct pinned binding now attaches the trusted viewer after the top-level document commits. A real Chromium fixture held a deferred login resource and confirmed the viewer could attach before DOMContentLoaded. The launcher logs these two milestones with elapsed time and without URLs, content or credentials.

A credential-free run of this binding on the approved real DP committed its login document at 295 ms and reached DOMContentLoaded at 7,964 ms from navigation start. The trusted screencast attached between those milestones, emitted 34 frames, and accepted and cleared text in an empty non-password field. The relay admitted 228 read requests with zero denials. This exercised the direct binding and screencast. The historical ChatGPT loader root cause and actual client paint, login, MFA and hand-back remain unverified.

The trusted viewer retries the existing stream after three missed heartbeat periods of transport silence. A real Chromium fixture held the first HTTP response open without sending bytes. The viewer reconnected to the same verified sign-in lease, displayed its first image and completed hand-back. This verifies the recovery path for a silent transport. The historical actual-client loader remains unresolved.

The local trusted HTTPS viewer rendered the approved real DP while testing the ordinary-browser route family candidate. From browser allocation, the main document committed at 690 ms, the viewer attached at 691 ms, and DOMContentLoaded arrived at 7,032 ms. From stream start, the first frame arrived at 90 ms and the first paint was reported at 225 ms. The probe entered and cleared a non-password field with 236 admitted reads and zero denials. It found no direct frames and the page remained protected from AI observation. No login was submitted. The two sets of times use different clocks. G01 remains PARTIAL and the historical client loader cause remains unknown.
