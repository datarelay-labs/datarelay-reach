# DataRelay Reach — Bounded technical feasibility — Rev20

Authority: the finite list of experiments and their stop conditions. There is no separate PoC roadmap; each experiment belongs to a ROADMAP stage. Record for each: hypothesis, exact candidate, baseline, sample, observed result, alternative, decision and limits. Stop when the design choice has adequate evidence. No internal AI engine, security product, broad API discovery or unrelated rewrite.

Already measured on synthetic fixtures (2026-12-06, DESIGN "Feasibility evidence" E1–E9) and not repeated: snapshot content for clickable generic, unnamed, frame and shadow nodes; credential value present in the raw snapshot; viewport resize versus CDP clip capture; session-cookie behavior of a profile versus `storageState`; process memory (PSS) for ten processes versus ten contexts; `framenavigated` and `timeOrigin` for SPA routes; dense-table snapshot cost and timeout; scoped snapshot ref-map replacement. Fixture results show mechanisms only. The experiments below validate them on the real targets.

| # | Experiment | Stage | Decision it produces | Stop when |
|---|---|---|---|---|
| 1 | Recheck 903bf49 refresh behavior and verify unmasked captures in the deployed real client | R20-0 | F01, F02 closed or reopened | one real run per fix recorded |
| 2 | Native Chromium baseline and the candidate on frozen Docs and DP cases; reproduce F03–F05, F09–F14; node counts and dense-page threshold on real DP pages | A1 | Observation views, snapshot budget, outcome facts | CS-A1 baseline recorded |
| 3 | E-RESOLVE: `aria-ref` locator plus CDP identity check versus full re-snapshot on real pages | A1 | Ref resolution method | identity matches on CS-A1, latency compared |
| 4 | Login-page recognition: DP login, Docs email-OTP page, DP settings pages with password fields | A1, A2 | Threshold K, `auth_required` rule | no misclassification on the sample |
| 5 | Capture: the F05 and F06 sequences on DP; viewport resize versus CDP clip scale versus context DPR; chart readiness; PNG sizes at QHD and UHD | A3 | Capture technique and artifact limits (F05, F06, F15, F16) | selection rule in DESIGN satisfied |
| 6 | Public context: admission for HTTP and HTTPS, ports and redirects; first connection without a site | A2 | Public access design (F18) | design and security review recorded |
| 7 | Restoration matrix for `storageState` on Docs and DP; snapshot interval and age | A2 | Restoration mechanism confirmed or re-authenticate only (F19) | matrix in NATIVE_AUTH_FEASIBILITY complete |
| 8 | Process topology for ten users on the mixed workload (TEST_PLAN) | A2 | Topology and limits (F19) | budgets met by the simplest candidate |
| 9 | Docs search: browser-native versus MadCap index parsing; original file materialization in both clients | A2, A3 | Reuse boundary with the Web MCP | frozen queries compared |
| 10 | Finite Stage A report missions in both clients, then B and C | A4, B, C | Stage exits | exits in ROADMAP |
