# DataRelay Reach — Current decisions — Rev20

## O-21 — Restore P0 workflow priority (2026-12-17)
Owner selected the revised roadmap after review found configuration implementation had overtaken ATH/SOC. Adopt ROADMAP O-21 five large delivery groups; preserve existing configuration code and 66+5 compatibility; defer nonessential expansion, retain platform independence and O-20 feature-first discipline. No authorization or acceptance changes.

## O-18 — ATH mandatory; selective configuration coverage (2026-12-15)
Owner requires ATH automation and broad setting automation, recognizing low-frequency settings are covered by Browser MCP. Adopt P0 ATH/data/query/Alert/Case before P1 repeatable configuration and P2 selective management (NATIVE_API_SCOPE.md). The priority subdivision is engineering interpretation of this instruction, not a claim that every external action or version is supported. Existing authorization and acceptance unchanged.

## O-17 — Owner directive 2026-12-15
Start independent Stellar Native API development immediately; ChatGPT owns it, Claude retains Browser/RDP/Rust Core. Replace patchwork milestones with root-cause architecture and complete workflow slices. Supersedes older no-parallel-API and post-platform-start language. Standalone platform acceptance remains independent and final integration waits for compatible Core/worker contracts; no auth/permission changes, production deployment or release authorized. Keep one MCP, existing Native Login, no separate API worker, 66-operation contract and five helper contracts. See NATIVE_API_ARCHITECTURE.md.

## O-23 — Owner-accepted portal direction (2026-12-17)
Reuse Foundation public SDK and common login/admin UX. Reach retains Identity, MCP OAuth, registry and runtime authority. One gateway, per-member grants/connections; Browser/Native API reuse compatible same-account auth, other providers independently authenticate. Default no saved passwords; optional Vault separately gated. [Contract](PORTAL_AUTHENTICATION_CONTRACT.md); ROADMAP PH1–PH6. No historical evidence or existing gates superseded.

Authority: [PROJECT_CHARTER](PROJECT_CHARTER.md) holds the ten owner-confirmed decisions R20-D01–D10. This register records their engineering consequences, the engineering decisions already taken from evidence, the dependencies that genuinely remain, and the decisions still to settle from evidence. It is not a second product scope and authorizes no implementation or release.

## O-12 — Owner-confirmed direct Native RDP replacement
2026-12-12: IronRDP is the sole RDP engine. Direct replacement, no interim provider or fallback. Native RDP supports IronRDP only. No further engine-selection approval required; production/release and credential/permission changes remain separately governed. Open engineering choices are bounded IPC, worker lifecycle, viewer/NLA hand-back, reconnect and measured performance. M-RUST stays deferred.

## O-16 — Owner-approved integrated architecture (2026-12-13)
Accepts the reconciliation of the ChatGPT [7671540462](https://github.com/datarelay-labs/datarelay-reach/issues/2#issuecomment-7671540462) and Claude [7671967157](https://github.com/datarelay-labs/datarelay-reach/issues/2#issuecomment-7671967157) audits: Rust Reach Core + per-member Node Browser Worker + per-session Rust RDP Worker, no API Worker, A0–A5 order. M-RUST changes from Deferred to the integrated architecture improvement milestone. Engineering consequences taken from evidence: (1) busy sessions are no longer superseded when a connection is at its session bound; the answer is admission control with retry guidance (A1-3); (2) the ten-member CPU baseline is 92.42 CPU-seconds, and the earlier “71 CPU-s” sizing figure was the process count; (3) the 24–34 week estimate is withdrawn in favour of work units, dependencies and Claude/Codex parallelism; (4) G-CORE stays and may not be cancelled automatically by sufficient current-scale Node performance; a recommendation to stop or shrink it goes to the owner with the comparison; (5) each state domain has one owner at a time, no long dual Node/Rust management; (6) spool storage is a memory and disk policy with quotas, not unconditional tmpfs; (7) no extra governance or RBAC layer. Supersedes the “M-RUST stays deferred” wording of O-12 and O-13 for the milestone state only; their other decisions stand.

## O-13 — Owner-approved Hybrid Browser/API architecture
2026-12-12: accept the combined ChatGPT PoC and Claude independent audit direction (Issue #2 comments [7628066647](https://github.com/datarelay-labs/datarelay-reach/issues/2#issuecomment-7628066647), [7641321489](https://github.com/datarelay-labs/datarelay-reach/issues/2#issuecomment-7641321489)). Browser → IronRDP → H07/M-NATIVE → M-API-DISCOVERY → M-ADAPTIVE-ACCESS; M-RUST remains deferred. Use existing Reach authenticated in-page transport and typed operations first. No competitor binary/runtime embedding; Vercel agent-browser (Apache-2.0), mtbun/api-anything (MIT; not the unrelated npm namesake), Browserbase browser-to-api (MIT), OpenWeb (MIT) are MODIFY/reference-only; Tencent BrowserSkill (MIT) REJECT as dependency, ADOPT Intent WAL pattern; Unbrowse (Apache-2.0 at 9a91e1d9) REJECT for incompatible sharing/credential model, not source availability. Offline candidate generation during M-NATIVE must not become permanent human approval for each ordinary read in the later automatic discovery phase. Initial in-page execution is not a permanent prohibition on separately justified Direct HTTP. No arbitrary inferred writes, blind retries or new authentication/permission policy. Evidence is synthetic L1 only; no DP L3 or integrated performance claim. See DESIGN and TEST_PLAN. No separate engine-selection/research approval required for the accepted direction; later units follow roadmap gates and existing effect approvals.

## O-14 — Retire legacy product-specific Web browser
Owner explicitly directed removal of the initial DP-specific browser remnants while preserving the DP Native API. Source audit at c8edfc35f7af681fa2ff838764da4414ab4f9c01 found dp_browser_surfaces.mjs (fixed routes and locators), dp_browser_tools.mjs (mixed legacy UI and API-backed tools), reviewed_binding.mjs and the optional reviewed profile in the launcher, plus product hooks in navigation/session and schema selection. The public API catalog is gated on non-universal policy; split this coupling before removing UI. DP account metadata and DP Native API identity proof are not proof of a second UI engine. Preserve stored registrations and authorized sessions; no automatic identity/permission migration or service restart. The existing generic composition has adapter-free tests, but their existence does not establish deletion of legacy code. Mandatory source cleanup and qualification in ROADMAP O-14; no further design approval needed for this scope.

## Engineering dispositions
| Decision | Disposition |
|---|---|
| D01 / D05 / D08 | Browser-native search and content access first. Reuse proven code, design and interfaces of the existing Web MCP selectively after source inspection and the A2 comparison (O-08); no independent crawler or index; existing verified API adapters stay optional for browser use, with separate regression and actual exposed-surface qualification (O-05). Source inspection result (DESIGN, Web MCP decision table): contract reuse for pagination and file delivery, no crate dependency, MadCap parser ported only if the A2 comparison requires it. |
| D02 / D10 | A→B→C order. The owner-confirmed E2E-01 Technical Research Report (Docs), E2E-02 Security Investigation Report (DP Alert/Case) and E2E-03 Operational Status Report (DP Dashboard/Sensor/Connector/System) are the first representative qualification; other applications and real external SSO are follow-up. |
| D03 | The AI client alone plans, analyzes and writes reports. Reports demonstrate that supplied evidence is sufficient, not an internal report feature. |
| D04 / D07 | Semantic access, visual preview, geometry and native pointer and keyboard, with adaptive views and explicit outcome facts. No internal inference engine, no AI-supplied script execution. |
| D06 | Registry, native session state, live context and connector are separate. Public HTTP and HTTPS browsing, including cross-domain links, needs no per-site registration; private-network access remains subject to existing service network and authorization boundaries (O-02 confirmed). Native authentication only; no password replay; reuse or restore a valid session where the target allows; encrypted at-rest session persistence on the service host is permitted by O-04. |
| D09 | Ten concurrent users. Process and context topology, registration limit and active limits are derived from measurement. |
| Ordinary UI | Faithful and visible; no masking of rendered content, duplicate RBAC, speculative protection work or repeated approvals (owner scope reset 2026-12-08, O-09). Captures and previews are the browser's own rendering. Password and one-time-code values are not placed in text outputs (a browser shows them obscured). Actual sign-in and credential entry remain human-only; native authorization and existing applicable confirmations remain. |

## Owner decisions — confirmed
| ID | Decision | Stage or disposition |
|---|---|---|
| O-01 (resolved 2026-12-06) | Three representative E2E workflows (E2E-01 Docs technical research, E2E-02 DP security investigation, E2E-03 DP operational status), each run in ChatGPT and Claude. The concrete report requests, templates where supplied, time windows and required fields are supplied by the Owner and frozen before the A4 measurement; engineering never invents them. They do not block A1 to A3. | Needed before R20-A4 only |
| O-02 (resolved) | Public HTTP and HTTPS sites and ordinary cross-domain links without per-site registration or domain-by-domain approval; native sign-in only when needed; private-network websites follow existing service reachability and authorization; reuse valid sessions of registered sites. Runtime remains subject to existing service and platform boundaries and applicable review. | A2 PC1 execution approved 2026-12-07 |
| O-03 (resolved; capture part superseded by O-09) | Ordinary authorized pages remain observable, operable and capturable even when a password or OTP field exists. Password and OTP values are never placed in text outputs; actual sign-in remains human-only through native login and hand-back, and login-page recognition routes to native login. Captures and previews are the unmodified browser rendering: no mask, overlay, mask metadata or isolation-based refusal. No new sensitivity engine or additional permission policy. | A1 observation, A3 capture, B ordinary forms |
| O-04 (resolved) | Encrypted at-rest native session state on the service host is permitted to enable valid-session reuse across reconnect, site switch, idle or process close and service restart. Native expiry, MFA and conditional access remain authoritative; logout and revocation invalidate retained state. No password storage, automated credential replay or artificial session extension. | A2; mechanism selected below |
| O-05 (resolved) | Browser is the mandatory product path; existing supported Native API adapters remain optional accelerators with separate regression and exposed-surface verification. No new product-specific API development, completeness target or Dynamic API Discovery in initial scope. Formal Surface Reconciliation and Full User E2E remain mandatory for release; a missing required or advertised capability is a finding, not an automatic N/A. | Confirmed |
| O-06 (resolved) | Central hosted browser; temporary human-only native login and hand-back; AI-exclusive delegated context thereafter, independent of the user's local browser and input devices. No routine co-browsing or Control Manager. Stop, revoke and temporary human authentication kept. | Verify in A2 and Stage A |
| O-07 (resolved) | Outcome-based completion: no fixed attempt ceiling; a changed approach after an identical failure; bounded experiments; escalation only for a verified dependency or a genuine boundary; stop once the required exit is met. Formal gate convergence unchanged. | ROADMAP governs exits |
| O-09 (owner directive 2026-12-08) | Product scope reset. The product is a Universal AI Browser MCP Gateway: it lets an external AI use websites as an ordinary browser does and delivers the rendered screen and original files exactly. Website authentication and RBAC are the target's; interpretation, analysis and reports are the external AI's. All masking of ordinary content, inputs and screenshots (capture and preview masking, mask regions and overlay, `masked` and `masked_regions` metadata, mask settings, schema, descriptions, tests) is removed, not disabled. Only the Native Login authentication boundary, MCP authentication, session ownership and user isolation remain. No self-judged data classification, content filtering or business-level permission logic is added. | Executed in Issue #2 under the existing Rev20 Work Packet |
| O-10 (owner decisions 2026-12-08 20:18 KST) | (1) Observe and act refusal is scoped: an ordinary page is never refused because one frame cannot be read or proven. A frame that is unreadable, stalled, navigating, detached or churning is left out of what is read and projected, and a pointer into it is stale; the main document must still be proven, and credential values and cross-user isolation are unchanged. (2) O-05 stays. The DP Native API remains an optional layer for future Stellar Cyber Sensor, ATH, system-setting and operations automation; the Universal Browser and the Native API are independent layers; no new Native API feature is built now. (3) Clipboard: no access across users. Each binding owns its own Chromium process and Chromium keeps one clipboard per process, so ordinary Control/Meta + c, x, v chords are allowed inside a binding; a topology guard test fails if a binding ever attaches to or shares a browser process. No clipboard product, history or management feature. |
| O-08 (resolved) | Claude and Codex choose among shared dependency, selective code reuse, design and interface reuse, and native implementation by evidence. Preserve browser-native human authentication; no forced product merger, standalone search engine or API expansion. | A2 comparison, A3 delivery; no further Owner decision |

## Engineering decisions taken from evidence (2026-12-06)
Taken from source reading and the bounded fixture experiments in DESIGN. They are the plan, not a verified product result; each is verified in the stage shown, and a contrary measurement on the real target reopens it.
| Decision | Basis | Verified in |
|---|---|---|
| Session persistence mechanism: encrypted Playwright `storageState` (AES-256-GCM, `node:crypto`, key file in the 0700 state directory, AAD binds member, site and origin). A disk-backed profile is not the primary mechanism. | A profile lost the session cookie on restart while `storageState` restored it (E5); no new dependency; deletion is one file. | A2 restart matrix on Docs and DP |
| Initial process topology: keep one process per binding for A1 and A2 persistence; multiple contexts per process only if the ten-user experiment shows a need. | E4: PSS, not RSS, is the budget; one process with ten contexts used about 60% of the PSS; pinned-certificate sites need their own process. | A2 ten-user run |
| Registry persistence: adopt the uncommitted per-member JSON store; add `schema_version`. | Existing code and nine tests; no second registry. | R20-0, A2 |
| Capture: no method chosen until the A3 experiment; the current viewport-resize path is kept only for an explicit layout width. | Reflow and ref loss measured on a fixture (E2/E3); real DP unmeasured. | A3 |
| Ref resolution without a full snapshot, snapshot budget and DOM extractors for dense pages. | E7–E9. | A1 |
| Web MCP reuse: contract reuse for pagination and file delivery; no Rust crate dependency; MadCap parser ported only on measured need. | Toolchain, edition and dependency mismatch with `poc/rust-core`; delivery already equivalent. | A2 comparison |
| Frozen-set thresholds are adopted by engineering at the baseline review, recorded in Issue #2, and not Owner-adopted. | O-07; Owner informed, asked only to waive a requirement. | A1 baseline |

## Genuine remaining dependencies
| Item | Owner or environment action | Needed before |
|---|---|---|
| Report request content for E2E-01 to E2E-03 (topic, template if any, time window, required fields), per O-01 | Supplied by the Owner 2026-12-07; frozen in `docs/A4_E2E_REQUESTS.md` | R20-A4 |
| Human native sign-in on Docs (email OTP) and on DP for the real runs and the restart matrix | Owner or a delegated human at the viewer | A1 real cases, A2 |
| Authority for any runtime, service-setting, permission or admission change (public destination class, state directory and key, deployment) | Separate Owner approval and applicable review | A2 deployment |
| Owner command to start implementation | Required; none given | all stages |

## Decisions to settle from evidence
- Capture technique that avoids reflow and the PNG size limit (A3).
- Process and context topology, per-user and global active limits, memory and latency budgets (A2).
- Snapshot interval and maximum snapshot age (A2 restart matrix); dense-page threshold and snapshot budget (A1).
- Minimal MCP tool and schema additions after inspecting the exposed surface; tab tool only if the workflows need it.
- Docs search method: browser-native versus MadCap index parsing, measured (A2).
- Login-page recognition threshold K (A1, A2).
- Frozen case sets and thresholds in TEST_PLAN.
- Broader application and SSO selection, commercial deployment and pricing: later.

## Owner decisions 2026-12-24 — work session isolation and tool contract changes

Owner directives of 2026-12-24 (full-audit follow-up). They change two frozen tool contracts (`authenticate`, `logout`) and
one deployment default; the differential tests are named with each.

- A sign-out or sign-in problem one work session reports is that work session's alone. `authenticate` with `signed_out: true`
  replaces only the calling work session's browser. Test: `tools::tests::authenticate_accepts_only_signed_out_true_…`.
- `logout` ends the calling work session's browser for the site, as `site_close` does. Signing the member out of the site in
  every work session, and forgetting the saved sign-in, is the separate explicit form `logout` with
  `all_work_sessions: true` (additive argument). The same holds for a desktop. A plain `logout` takes `work_session` like
  `site_close`, and is refused without one where one is required; the one for all needs none. Tests:
  `tools::tests::closing_keeps_the_saved_sign_in_and_logout_discards_it`,
  `runtime::tests::where_a_work_session_is_required_…`, `work_sessions.rs` `viewer_isolation`.
- `work_binding` is `required` when a deployment says nothing: a call that names no work session is refused with
  `work_session_required` and no shared work session is opened. `default` is an explicit compatibility setting. Tests:
  `config` (`work_binding`), the connector flow in `reach-core/src/lib.rs`.
- A revoked or ended grant ends its MCP sessions at once (calls in flight, open streams) and the work sessions it opened.
  Test: `reach-gateway/tests/mcp.rs` `a_revoked_connection_loses_its_sessions_at_once_and_only_its_own`.
- The public context never reaches a private, loopback or link-local address, whatever the operator's `allow_cidrs` names;
  those ranges are for registered sites only. Tests: `reach-compose` `decisions`, `netproxy-policy.vectors.json`,
  `poc/browser/public_context.test.mjs` PC1.
- An ended saved sign-in keeps only the word that says why it ended (no cookie or storage), so a site is still told as
  expired, with its reason, after a read or an opening found it unusable.
- A refused `execute_operation` names what is wrong with its arguments (`data.reason`, `data.accepted_parameters`).

## Integration of #128 and #129 with the full-audit repairs — 2026-12-24

The candidate joins work session isolation (#128) and resting browsers (#129) and repairs what the full source audit found. What a
client or an operator sees differently:

- **Tool list.** A client is shown plain object schemas: no `oneOf`, `allOf`, `not` or `if` at the top level (several clients and
  model interfaces refuse those). A field only some calls take says which. Arguments are still judged by the whole frozen schema
  and a refusal names the field. Tool names are unchanged. Merging the overlapping tools (`browser_snapshot`, `browser_preview`,
  `authenticate`) would break clients that use them and saves little once the schemas are plain, so they stay.
- **Statuses.** `SITE_UNAVAILABLE`, `ROUTE_UNAVAILABLE`, `BROWSER_UNAVAILABLE`, `CONTROL_UNAVAILABLE`, `NOT_IMPLEMENTED` and a few
  more say which tool brings back what is missing. A call a desktop has no use for answers `NOT_IMPLEMENTED`.
- **Actions.** An action refused before anything went to the page carries `effect: "none"`. `fill` takes 10,000 characters. `type`
  on a desktop takes several lines and 10,000 characters, and a desktop drag passes the way between its two ends.
- **Analysis.** One set of limits holds from `soc.analysis.admit` to the kept analysis; a refusal names the field
  (`analysis.assessment.mitre_attack[1]:not_a_technique_id_like_T1059.001`). The answer says whether the Case comment would fit
  (`case_comment.fits`), while the summary can still be shortened.
- **Work sessions.** `work_list` lists the open ones; `include_closed` adds the rest.
- **Portal.** What a person ends is what the action names; see "Who is signed in where" below. Removing, disconnecting and
  disabling in the team page ask as well. An enrollment code can be tried ten times in fifteen minutes.
- **Connections.** 40 for the service and 8 for a member when nothing is configured. A connection store that cannot be written
  keeps everybody connected and is written again as soon as it can be.
- **Restore.** A restored backup does not bring back connections, members, work sessions or sign-ins that ended after it was made.
- **Write history.** Nothing is dropped from it: a request identifier that was used must never run again. The journal says
  `native_history_filling` from half of its capacity on (100,000 writes or 64 MiB).

Known and kept on purpose: the RDP client has no automatic reconnect (it would have to keep the Windows password) and signs in with
NTLM only; the desktop is always asked for at 100 % scale so that a point in the picture is a point on the desktop; internal names
(`/var/lib/isoc-mcp-core`, the server name in the handshake) stay until clients are moved together (`PRODUCT_IDENTITY.md`).

### How a call stays short when several browsers work

Measured causes of the slow calls with ten members, and what replaced them:

1. Every call took the state store exclusively several times and wrote it. Reads share it now, activity lives in memory.
2. A periodic sign-in save and a proxy accept loop woke every browser and one core all the time.
3. An observation asked the page for every button on its own; the reference already finds the one element that was seen.
4. Before one click the element's role and name were asked of the whole page three to five times. They are asked once; after that
   the element is asked whether anything they are computed from has changed.
5. A Native read sent its half-megabyte function with every call (107 ms against 16 ms). The function is put into a document once.

## Who is signed in where — 2026-12-24 (owner instruction)

The limit of four portal sessions per member (`79d4a93`, 2026-12-14) had no product reason, and its refusal looked like the
one after wrong codes: HTTP 429 "Too many attempts". A member who used several browsers could not sign in at all. The limit
is gone and the four things a member has are kept apart.

| Layer | Says | Made by | Kept in | Ends by |
|---|---|---|---|---|
| Reach sign-in | who the person at this browser is | the member's code, once per browser | Core state `portal-sign-ins` (digest of the cookie, invitation proof, kind of browser, times) | 24 h without use, 30 days after the code was entered, Sign out, Sign out everywhere, the person from another browser, a changed invitation or removed membership |
| AI connection | which AI client may call for that member | the person's approval, with the sign-in the browser has | sealed grant file | Revoke, its own expiry, a changed invitation or removed membership |
| Work | one job of one connection | `work_open` | lease record | End Work, `work_close`, its idle time, the end of its connection |
| Target sign-in | that a target site or desktop accepted the person | the person in the trusted viewer | sealed saved sign-in (web); nothing for desktops | sign-out at the target, Disconnect, the target's own expiry |

| Action | Reach sign-in | AI connections | Works | Target sign-ins | Evidence |
|---|---|---|---|---|---|
| Sign out | this browser | stay | stay | stay | stays |
| Sign out everywhere | all of the person | stay | stay | stay | stays |
| End one sign-in (Sign-ins page) | that browser | stay | stay | stay | stays |
| Revoke a connection | stays | that one | its own | stay | stays |
| End Work / `work_close` | stays | stay | that one | stay (saved first) | temporary files of that Work go |
| `logout` in a Work | stays | stay | its browser of that site | that Work's; saved one as before | stays |
| Disconnect an application | stays | stay | browsers of that site | that site | stays |
| Close everything and forget target sign-ins | stays | stay | all of the member | all of the member | kept files go |
| Invitation replaced, membership removed | all of the person | all of the member | all of the member | all of the member | as TEAM_ADMINISTRATION says |

No row touches another member.

- **No new sign-in for a connection or a Work.** A browser that signs in again as the same person keeps the sign-in it has.
  The consent page comes from another site, so the browser does not send the `SameSite=Strict` cookie with it; it now goes on
  to Reach's own page by itself, where a person who is signed in continues without a form.
- **No sign-in is refused for how many there are.** Unused ones end by time; one whose cookie never came back ends after ten
  minutes. The state file holds at most 100 for one person, the one used longest ago makes room and is told so. That is a
  bound of the file, not a rule for people: 24 hours of use on 100 browsers is not a person.
- **A restart signs nobody out.** Sign-ins are written when one is made or ended, and times of use every five minutes and at a
  stop. A process that starts takes over those that still last and whose member has the same access; a damaged record signs
  everybody out and stops nothing. A restored backup takes the present record along, so it brings no ended sign-in back.
  A sign-out that cannot be written holds, is said to be unrecorded and is written as soon as the disk takes it.
- **Guessing.** Five wrong codes for a name pause signing in with it for 60 s, as before; the right code is not looked at
  either. Browsers that are signed in, connections and Works go on. The code for joining a team keeps its own limit.
- **Each refusal says its reason.** Wrong name or code (403); paused, with the seconds and `Retry-After` (429); Reach starting
  or stopping (503); signed out, and why (401); connection request over, invalid or crowded out; as many connections as a
  member may have (409, with the page to revoke one). The form is on the page and keeps where the person was going.
- **Limits are independent.** Connections (`max_grants_per_member`), Works (`work_sessions`), browsers and desktops
  (`max_workers`, `member_workers`, memory) are counted where they run and never by portal sign-ins.
- **Requests to connect** are counted per person who is signed in, and together only for everybody who is not. The page that
  waits for a target sign-in asks once a second and was counted too: 100 s of waiting used up the service's 15 minutes for
  everybody.
- **Found on the way:** "Sign out everywhere" had been added to the page model but not to its schema, so the portal showed its
  plain fallback. The gateway tests now check every page model against the schema.

## Product builds, long Native calls and restarts with people connected — 2026-12-24 (owner instruction)

- **A build is approved by data** (`build_approvals.json` of the release, `native_builds_file` of the deployment) with its
  address and its abilities as properties. The code knows abilities, not builds or addresses. An unknown build is refused as
  before, and says which it is. A new build is a candidate first: it can be read and never written to, and it is approved
  only when it answered every read of the trial in the form that is checked.
- **Who is signed in, on which build, for which tenant is asked at the start of a call that reads and again at its end.**
  In between the product itself says so with 401 and 403. What was asked at the start is held in the page by an object that
  no page script can reach. A write takes nothing from it: everything is asked again right before the request.
- **Reads that do not depend on each other go together**, up to ten Alerts at a time, on every product. The definitions of
  the whole organization are read once per look, not once per ATH.
- **A Case too large for one call is read on by the next one.** The call says `reading_unfinished`; the same call again goes
  on from there while the Case still has the same Alerts. Nothing partial is given out.
- **A comment reads the Alerts of its Case once when it is planned and once when it is written.** Right before the request
  the Case, the Alerts that belong to it, its comments and its owner are compared again. Reading every Alert a third time
  only widened the time between the last look and the request.
- **Calls for one site of one Work wait their turn** instead of being refused as busy. Different sites, and different Works,
  do not wait for each other.
- **A refusal by the product (400, 409, 422) is told as `UPSTREAM_REFUSED`** with its words, after the object was read again
  and found unchanged. Without that second reading the outcome stays unknown.
- **What is there in another form is `DEFINITION_UNSUPPORTED`**, and only what is not there is `NOT_OBSERVED`.
- **A deploy makes room** instead of waiting for nobody (REACH_OPERATIONS, "A restart, an upgrade").

## Accounts and administration in the portal — 2026-12-27 (owner instruction after the UAT)

- **People have accounts with a password; codes end.** An administrator makes, changes, disables and deletes them. A person of
  before keeps the ID and the storage key, so nothing of theirs moves. The code opens the door once more, to choose a password.
- **Three settings, not one:** role, team, and what a person may use. A Team Administrator reaches the own team only, and a
  Platform Administrator is named on the server, never by an upgrade.
- **Pages of the Foundation where its contract fits, Reach's own where it does not.** HTTPS, Network, Retention and Backup of the
  Foundation carry Control's data model (a self-signed certificate for a list of names, two ports, delivery categories, a
  workspace as JSON). Bending them would have shown fields Reach does not have. What a second product needs in User Management
  was added in the Foundation and not beside it.
- **The address is changed by a service that is not the Core.** The Core stays without rights to nginx, certificates and
  services. The other one takes checked settings and no commands.
- **An address counts when somebody opened it.** The confirmation has to come in through the new configuration, which nginx
  states on every request. Without it the former address comes back by itself, so nobody is locked out by a typing error.
- **A restore does not bring back who was removed.** Accounts, teams and connections stay as they are now, as before.
- **A password reset does not end AI connections.** The review says so, and disabling the account ends them.

## Detection rules and original events over the Native API — 2026-12-28 (owner instruction after the PoC APAC check)

- **A plan reads, a change writes, and the two are approved apart.** Every approved product build can plan every change. Whether
  it admits sending one is said with the plan (`build_admits_change`), and a change it does not admit ends before anything is
  recorded. A candidate build plans nothing.
- **Counting and run history have words of their own** (`query.preview`, `ath.history`) and can be for named tenants. On PoC
  APAC they are for Rick Test alone.
- **A preview goes up to seven days and proves its number.** The window is counted as a whole and again in parts that lie side
  by side. Only when both agree is it `verified`. A part that is too much for one count is halved; one that could not be
  counted is a named gap and never a zero.
- **The tenant is part of the question.** A preview is for the tenant that is named or the one the Work reads. Without either,
  only the fixed account's own preview of up to an hour is left, as before.
- **The original comes with the Alert.** `original_event` is the record itself, or the reason it could not be read. It is taken
  only when it names the same tenant.
- **A new rule looks where its query looks,** and an Alert Type that is not there ends the plan instead of making a rule that
  raises nothing.
- **What an ATH would have found is counted by event time,** while the product runs it by the time it stored the event. The
  answer says so (`time_basis`), because the two can differ for events that arrive late.

## Remote desktops are registered in the portal (2026-12-29)

- **What was missing.** *Add application* offered a web application and a DP only. A desktop could be registered by nobody but the
  operator, in a file, with a restart, although RDP is one of the three things Reach does.
- **One kind of desktop.** A desktop registered in the portal is the same `Row` as one of the members file: the same address policy,
  pin, choice of people in the accounts, sign-in, sessions and limits. Only the place it is written in differs, because the file is
  the operator's and the service does not write it.
- **Who.** Registering opens a way into the network of the server, so it takes a Platform Administrator, inside the networks that are
  allowed. Everybody else chooses among what they were given and is never shown an address.
- **The certificate is looked at by the worker** that makes the connection later (`--certificate`), so what is accepted is exactly
  what is held against the desktop at every sign-in. Nothing is trusted silently: a new certificate is accepted by an administrator.
- **An id of its own.** A desktop of the file has the digest of its name for an id. One of the portal has a random one, so that it can
  be renamed, and a new desktop under the name of a deleted one is not anybody's by accident.

## The networks of Remote Desktop change while the server runs (2026-12-29)

- **Why a restart was needed.** The networks were a list made once at the start and held by everything that opens a desktop. A reload
  of the file could not put another list in its place, so it refused every file with another desktop section. The way to allow one
  more address was to restart the Core, which ends the desktops of everybody and interrupts all other work.
- **What it is now.** The list is one value that is replaced as a whole. Every connection asks the one of that moment, and a session
  remembers the address it was connected to. So a new network ends nothing, and one that is taken away ends what is open there: a
  connection that is just being made either sees the new list or is found by its address.
- **The file is where it begins, not a second truth.** Taking the file over once and ignoring it afterwards would make an edit of the
  operator do nothing, silently. Keeping both would make a network that was removed in the portal come back. So the state keeps what
  the file said, and only a difference to that is taken over.
- **SIGHUP takes the desktops of the file as well**, by the same means. What did not change stays the very row a session holds on to.
- **Who.** Only a Platform Administrator, with the password again, because it decides what this server connects to. That is the rule of
  the other pages that administer the server, and no new one.
- **Web applications and DPs** have the same since the same day, by a value of their own (next section).

## What applications may be opened changes while the server runs (2026-12-29)

- **One policy, asked at every decision** (`LivePolicy` in `reach-netproxy`). The registration, the question of a browser for an
  address and the proxy that dials it had a copy each, made at the start. They hold one handle now, and a change replaces the value as
  a whole. The rules themselves did not change: nothing is allowed that was not allowed before, and the blocks that are never allowed
  stay in the code.
- **A connection is judged by what it was made with.** A browser remembers the address and the key it was opened by
  (`Target`), and a connection of the proxy its address. After a change each is held against the new policy (`upholds`, `reaches`)
  without asking a name service again: a name can lead elsewhere meanwhile, the connection does not.
- **No gap between the answer and the connection.** A connection is put on record first and asks then whether its address is still
  allowed, and a browser asks under the lock it is registered with. A change either finds it on record or is seen by it.
- **An approval is for a key, given by a person who saw the certificate.** The page never sends a key: it sends the digest of the
  certificate it showed, and the server looks again before it writes. An authority's certificate needs no approval, and an approval
  for a web application narrows it to that key.
- **The file and a restore** work as for the desktops: only what the file says anew is taken over, and a restored state allows only
  what is allowed now as well.
- **An unreadable state** does not fall back to the file. While the server runs, the last policy stays in force; a start is refused.
- **Who sees what.** The page names addresses of registered applications and how many people have one. It does not name the people,
  their accounts or the names they gave.

## Foundation rework: signing in, sizes, networks, address, time (2026-12-29)

- **Signing in is not browsing.** Native API works with the person's own sign-in to a DP. The permission for the browser was asked at
  the sign-in link, at the viewer, at three routes of the portal and in the Core, so somebody with Native API alone was offered
  tools that could never work. `MemberAuth::signs_in_to` is now the one question. It is yes for a DP with either of the two, and for
  a web application with the browser only. The page tools ask for the browser as before, and a browser that is signed in cannot be
  taken over by somebody who may only sign in.
- **One table of sizes** (`reach-gateway/src/limits.rs`). The schema of `file_put` allowed 512 KiB, the Core and the web server
  before it 64 KiB. `reach-edge` compiles the same file, and a test sends what the schema allows.
- **State that cannot be read decides nothing.** A reload took the networks of the file when the state was unreadable. It is refused
  as a whole now, and what was in force stays in force.
- **`restored` is what the running service answered.** The way back to a former address is kept as `returning` until the web server
  and the Core answer there. It survives a restart of `reach-edge`, is tried again with growing pauses, and nothing else is
  changed meanwhile. A right file does not pass for a running configuration at the start either.
- **A browser has the zone of its person,** else the one of the server, else UTC. `Asia/Seoul` was a constant in the worker. The
  answer names what the page has, not what was asked for. A change holds for browsers that are opened after it.
- **Over several Works the worst state is shown and counted.** One that is refused disappeared behind one that is verified.

## Foundation rework: installation, groups, what is kept (2026-12-29)

- **The customer's installation is an archive and one program** (`reach-install`), not the deploy scripts of the development service.
  The archive holds the programs, Node.js and the browser at pinned digests. Nothing is built or fetched on the customer's server.
  The scripts of the development service stay as they are for dev.
- **Every step can be taken back.** The step is written down before it is taken. An installation that fails leaves the server as it
  was, an upgrade that fails leaves the former version serving, and one that was cut off is settled by the next run.
- **An empty list of networks is a server where nobody allowed one yet,** not a mistake. It used to refuse the start. Desktops in a
  file that allows no network are still refused.
- **A deleted group gives its name back and nothing else.** A new group under the same name is another group: it has no applications,
  people or history of the former one. What the former one had is still found by a Platform Administrator.
- **What Reach sent to products is kept until somebody deletes it.** Sealed parts are at least 30 days old when they can go, and a
  change without a known outcome never goes.
- **One person may hold three of four browser places when nobody decided otherwise** (`admission.rs`). The number four, which was
  the limit of one connection once, stopped a person with several chats although the server was empty. While people wait, the fair
  share decides.
- **An access token does not outlive the Core.** The sealed receipt of a renewal keeps the pair for a client that never got it. That
  client shows the refresh token it still has, and only then the access token of the receipt holds.
- **A journal that is away costs a line and nothing else.** `println!` ends the task it stands in when its stream is closed, and a
  reload of the members would have stopped half way.
- **The Core and its worker read one file of approved product builds,** the one the release ships beside the worker.
- **“Not sent” is said of a change that is not in the sealed history and that no call can send any more.** “Unknown” for it would
  have held one of the few uncertain changes a person may have, for ever.

## One call for a step and the look after it, on pages and desktops (2026-12-29)

- **The time of a task is mostly round trips.** An AI client looks after nearly everything it does. `then_observe` puts that look into
  the call that acted, for pages and for desktops. No tool was added: a client chooses among fewer, not more.
- **What the action says and what the look shows stay apart.** `observation` and `screen` stand beside the result. That inputs were
  delivered never says that the program did what was meant, and a look never turns a failed step into a good one.
- **The desktop is watched, not waited for by the clock.** The worker already gets every change of the picture. It answers as soon as
  the desktop has changed and rested for a moment, says so when it has not changed, and gives up after a limit. A blinking caret is
  neither an answer nor unrest. Before, a client guessed, and a guess that was too short showed the desktop before its answer.
- **The rest is made sure of while the picture is taken.** The picture is taken after the first 50 milliseconds in which nothing
  moved. If the desktop moved before all of them were over, that picture is thrown away and the desktop is waited for again.
- **The control answers first, the result comes later.** After a click, Enter or a shortcut the desktop has to be still for 400
  milliseconds, after a text or the wheel for 120. Measured with a spreadsheet: up to 330 milliseconds lay between the cell and the
  sum in the status bar, and the shorter rest showed the desktop without it in 1.3 percent of the looks. In a batch the longer rest
  is asked for where so little changed that it may be only a button drawn pressed.
- **After the second part the long rest is not asked for again.** Such programs draw in two parts, not in three. When the desktop moves
  again after a pause of 150 milliseconds, 200 more are enough. Taken from 465 recorded steps with five programs: nothing more was
  missed than with the whole rest again, while a rest of 250 from the start would have doubled what is missed. So the first is kept.
- **Before a step that is aimed at a place the desktop has to be still for 250 milliseconds.** With ten people on two processors an
  editor was still scrolling 80 milliseconds after it had begun, and a double click hit the line below. Speed is given up for that.
- **A picture to work with is not evidence.** It is reduced, a JPEG where a PNG would be large, and is not stored. `browser_capture` is
  unchanged: the original pixels as PNG with their SHA-256. The two never share a request format, so one cannot stand in for the other.
- **A batch on a desktop is several calls in one, not a script.** All steps are read before the first is sent. Each goes under the
  rules of a call of its own: who has control, which epoch, which revision and size. A person who takes control, a caller who has
  gone, a step that was refused or may have been taken in part ends it. Nothing is sent twice, and the answer says what was sent.
- **What real clients did decides what an answer carries.** Two of five models that worked on a desktop took the revision from the
  picture and had no reference for the keyboard: refused, then a call only to ask for it. The picture now brings `ref` too. Two of six
  sent eleven or twelve steps at once, so a batch takes twelve; the 30 seconds, the typed characters and the checks stay.
  Writing eleven steps took a model 22 seconds, much of it for the same revision and reference in every one. A step without a revision
  takes the one of the step before it and is checked with it.
- **Fields of a form are filled in a row without a pause after each.** The pause is there for what a page does later by itself. The last
  field keeps it, and then every field is read once more, so a value the page took back is found, where before it was only looked for
  after the field itself. A step that was refused before it sent anything is tried once more on the page at rest; nothing else is.
- **A page on which only a clock ticks is answered when nothing else happens,** with the words it had at the limit before: it is
  there, and it is still moving (`loading: true`). A list that grows, a loader, or an open request is waited for as before.
- **Whether a page has a credential field is asked once, not once per kind of field.** Playwright's CSS engine walks the whole document
  for every part of a selector list. A selector engine of our own walks once, in the world the page cannot reach, and sees the same
  open shadow trees. It only answers “nothing at all”. Where there is something, the count and the place come from the old question.
- **Clients have to read the tool list again** to use this. A client with the old list goes on working: every new field is optional.

## One final candidate: settings that hold at once, one contract for input (2026-12-30)

- **What an administrator decides is a record of its own,** beside the installation file and before it (`operating.rs`). The file says
  how Reach was installed; nobody edits it to run Reach. The record holds only what was decided, so a later version can change what
  nobody decided. Everything in a request is checked, written and taken over in one step, or nothing is.
- **A damaged record is stricter, not looser.** It may have turned Remote Desktop off. Until somebody decides again, Remote Desktop is
  off and the rest works as installed.
- **A change of format is a step of the reader.** The record of desktop sign-ins changed its shape, the new version could not read the
  old one, took it for lost and let nobody sign in for an hour. It reads both now. Lost means lost: then accounts wait for the account
  window, not for the longer one of a person, and one damaged entry is about one account.
- **A shared Windows account stays shared.** Windows counts wrong passwords per account, so Reach does, too. An administrator can let one
  account try again after having read what may happen; there is no way to clear all of them.
- **Room of a person and room of everybody are two questions,** and one person never has more than half. The disk is a third one: it is
  asked before anything is written, and a limit that the disk cannot hold is not accepted. A limit that shrinks deletes nothing.
- **A person who takes control stops the call, not only the next one** (`AiCall`, `CANCEL` with `HUMAN_CONTROL`). One deadline and one
  signal go with a call through all of its steps, for pages and desktops. What was sent until then is said.
- **Coordinates belong to a size.** A press of an AI on a desktop names the size it saw. If the desktop has another one when the press
  arrives, nothing is pressed.
- **One limit for text, 10,000 characters, and parts below it.** A long text goes in parts, each confirmed before the next. A stop is
  told to the character, or as a range where only that is known, and the rest is never sent by itself: a text that is there twice
  is worse than one that is cut, because nobody looks for it.
- **A batch that stopped is an error to the caller** (`PARTIAL`), so a client that reads only the status does not go on as if all was done.
- **Tests that take longer than their limit are split, not given more time.** The browser fixtures had grown from one test to 570 under
  a limit for one. They are five groups of what belongs together, each within the old limit.
