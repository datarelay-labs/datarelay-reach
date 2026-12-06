# Bounded technical feasibility — Rev20

Authority: the finite list of experiments and their stop conditions. There is no separate PoC roadmap; each experiment belongs to a ROADMAP stage. Record for each: hypothesis, exact candidate, baseline, sample, observed result, alternative, decision and limits. Stop when the design choice has adequate evidence. No internal AI engine, security product, broad API discovery or unrelated rewrite.

| # | Experiment | Stage | Decision it produces |
|---|---|---|---|
| 1 | Recheck 903bf49 refresh and masking behavior in the deployed real client | A1 | F01, F02 closed or reopened |
| 2 | Native Chromium baseline and the candidate on frozen Docs and DP navigation cases; reproduce F03–F05, F09–F14 | A1 | Observation views and outcome facts to build |
| 3 | Capture: viewport resize versus device scale factor versus CDP clip scale; chart readiness; PNG sizes | A3 | Capture technique and artifact limits (F06, F15, F16) |
| 4 | Public session binding and first connection without a site; inspect admission coupling and migration of the single profile | A2 | Public access design (F18) |
| 5 | Restoration matrix for options A, B and C on Docs and DP | A2 | Restoration mechanism or re-authenticate only (F19) |
| 6 | Process topology for ten users on the mixed workload | A2 | Topology and limits (F19) |
| 7 | Docs search: browser-native versus index parsing, and original file materialization in both clients | A2, A3 | Reuse boundary with the Web MCP |
| 8 | Finite Stage A report missions in both clients, then B and C | A4, B, C | Stage exits |
