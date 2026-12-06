# Current findings and closure — Rev20

This is the current open-finding register, not an additional roadmap. Resolve within ROADMAP stages. Actual deployment and real-client status must be checked on the exact candidate.

| Finding | Source/evidence | Closure |
|---|---|---|
| F01 member page input loss | 903bf49 replaces full-page refresh with pending-region polling. Ordinary CI passed; real deployment unverified. | Real input 3/10/30s, new pending request, saved DP and app values/focus. |
| F02 normal UI pink masks | 903bf49 changes capture/semantic behavior; no ordinary masking requirement. | Actual DP preview/PNG show normal controls and embedded content; credential-only boundary retained. |
| F03 observation omits visible controls/rows | Actual DP report and browser E2E, semantic source. | Required controls and data match native view; hybrid geometry/visual fallback. |
| F04 navigation false negative | Case #2344/#2349 actual transition despite OUTCOME_UNVERIFIED. | Dispatch and observed outcome accurate; no replay of uncertain writes. |
| F05 stale references after capture | Actual observation/capture/action sequence. | Reproduce exact revision/DOM condition; unchanged refs remain usable or actionable reobserve. |
| F06 chart/layout evidence | Actual report graphs/clipping; viewport resize is hypothesis, not proven cause. | Same native layout/data comparison; targeted readable capture and state restore. |
| F07 single registry and public access | member_channel single profile, gateway admission/profileKey, site_add flow. | Durable batch registry and native profile distinction; public access within service boundaries. |
| F08 file/client quality | Existing materializer/fixtures; actual full client qualification incomplete. | CLIENT_FILE_CHECK and rendered report evidence. |

Record exact candidate, reproduction, affected test, actual result, CI, status and remaining limitation; no repeated audit work once verified.
