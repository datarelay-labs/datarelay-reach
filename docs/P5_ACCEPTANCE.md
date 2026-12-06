# P5 acceptance kit: first usable product qualification

> **Current scope: Rev20 (2026-12-06).** See [PROJECT_CHARTER](PROJECT_CHARTER.md) and [DECISIONS](DECISIONS.md) R20-D01–D10. First representative browser-quality acceptance is Stellar Cyber Docs + authorized DP Web UI, with A→B→C staged scope and measurable browser fidelity. Earlier three-app/external-IdP SSO product milestone language below is retained only as broader compatibility history/follow-up; it is not a prerequisite for this initial milestone. Do not waive applicable Engineering System gates. AI planning, analysis and report composition are outside gateway implementation scope.

Current first representative acceptance follows TEST_PLAN Rev20: Docs and DP real report tasks in ChatGPT/Claude, original evidence and native comparison; A before B/C. Freeze actual owner report scope and metrics before execution. The older three-app runbook below is a follow-up compatibility reference, not a current execution plan.


> D19-09 (owner scope correction, 2026-12-06): no invented product-side masking, redaction or sensitivity classification of ordinary authenticated UI, duplicate permission/effect restrictions, or extra ordinary-task approval workflows. Use native browser behavior and target-native RBAC. A normal application search box, selected filter, date range, checkbox, page number, slider, chart or table obscured by the product is a fidelity defect, not PASS. For capture fidelity, compare the original PNG with the native browser at the same viewport, filter and control state, including embedded application content. Confirm that ordinary control values are visible in semantic observation when those controls are exposed. Keep authentication-only credential exclusion, session isolation, service authorization and existing applicable platform/user-action requirements; no runtime enforcement change is authorized by this document.

For screenshot qualification, compare actual normal authorized app view and captured image at the same layout, verify charts are complete and labels, time/filter values, table rows and control states are readable. Include meaningful element/region evidence in the actual PPTX/DOCX. Hash/size success alone is not visual acceptance. Existing runtime defect remains open until fixed and tested.

Status: prepared 2026-12-06. Subsequent live Stellar Cyber checks were partial (Dashboard, Cases, original PNG delivery); full formal P5 remains incomplete. The live report exposed an ordinary-UI fidelity defect; see D19-09. This document adds no feature, policy or constraint. It fixes the order, the evidence and the pass rules for the real verification that the roadmap already requires (ROADMAP P5, UB11 to UB15, FT5). Synthetic fixtures never count as PASS here.

Owner guide in Korean (connector setup, sign-in, step prompts S0 to S12): [P5_OWNER_GUIDE_KO](P5_OWNER_GUIDE_KO.md).

## 1. Candidate and environment

Record these first and repeat them in every result: the dev revision (`source_revision` in the service start log), the date, the client (ChatGPT or Claude, surface and version), the MCP URL `https://dp.isoc.ooo/mcp`, and the document environment each client uses for files.

The service is the dev `isoc-mcp-dev.service` on dev-atlas. Deploy a new revision only at zero occupancy. There is no production access in this kit.

## 2. Operator preparation (done by the engineer, not by the member)

| Item | Action | State |
|---|---|---|
| Members | Roster ids `rick`, `tester2`, `tester3`; invitation codes live in `/home/aella/isoc-mcp-dev/invitations.txt` (mode 0600). Rotate with `members_cli.mjs rotate <id>` then `systemctl reload isoc-mcp-dev`. | Ready |
| Stellar Cyber | DP `remote.isoc.ooo:6002` is approved with its SPKI pin. | Ready |
| GitHub, Azure Portal | No operator action. The member types each origin on the first-connection page ("Web application HTTPS origin") or adds it through `site_add`; both use the same site validation (public CA certificate, hostname match, address policy) and neither reads `genericTargets`. Checked 2026-12-06 against the live roster: `https://github.com`, `https://portal.azure.com` and `https://login.microsoftonline.com` are accepted with an empty `genericTargets`. | Ready |
| Accounts | Real accounts and MFA belong to the owner. The engineer never holds credentials. | Owner |

## 3. Run order

Each step names the gate it serves, what to do, and what counts as PASS. A step is PASS only on a real application and a real client. A step the client or the application prevents is recorded as BLOCKED with the exact last result. A step not executed is NOT RUN.

| # | Gate | Do | PASS when |
|---|---|---|---|
| R1 | UB13, FR-04 | Add the connector in the client, sign in to the team page, approve the app, sign in natively in the viewer, press Return control. | The client receives control without re-entering credentials, `auth_status` is authenticated, and the viewer is revoked after hand-back. |
| R2 | UB11, P1 | Stellar Dashboard, Alerts, Alert detail, Cases, Case detail, Sensors and every other top-level menu: navigate, observe, read values. | Each page renders its real content. A failure caused by the upstream (for example Cloudflare KIX 522) is recorded separately with the response and is neither PASS nor an ISOC failure. |
| R3 | UB15, P4-B | `browser_capture` viewport at `fhd`, `qhd`, `uhd`. Fetch each original with `artifact_fetch` in ordered chunks. | Actual pixel size matches the preset; every chunk hash, the size and the whole-file SHA-256 match what the service reported. |
| R4 | UB15, P4 | Create a PPTX and a DOCX from the owner's template with the original PNG, using the client's own tools. | The PNG extracted from the Office package has the same SHA-256 as the capture. A rewrite by the document generator is recorded, not hidden. |
| R5 | FT5, UB10 | Download a real file from a real application, materialize it in the client, then upload a real file back (`file_put` then `browser_act_ref` upload). | Download hash equals the file the application serves; the application accepts the upload; readback hash matches when the application offers one. |
| R6 | UB12 | `site_add` for GitHub and for Azure Portal (Microsoft Entra ID SSO and MFA); open the returned link; confirm only the app origin; sign in natively, including real federated SSO with an external IdP and MFA when the app uses them; Return control. | Each site reaches `ready` with no pre-registered IdP or CDN domain. A redirect or popup returns to the application. |
| R7 | UB12 | Use two or more sites in one conversation: read in one, act in another, switch with `site_id` and `page_id`. | Results identify the right site; no re-login is asked. |
| R8 | UB14 | Disconnect and Reconnect the connector; wait through at least one OAuth refresh; keep working. | The same sites stay `ready` without DP or app re-login while their own sessions are valid. |
| R9 | UB14 | Close one site (`site_close`), log out of one (`logout({site_id})`), and let the application's own session expire if the application allows. Use `authenticate({site_id, signed_out:true})` to sign in again. | Only the affected site changes state; the others keep working; re-sign-in is per site. |
| R10 | UB07, P3 | Ten real users or ten authorized members connect, mixed and same application, each doing R2 and R5 steps. | No ISOC-attributable error; record P50, P95, P99, CPU and RSS; cleanup leaves no browser process or spool file. |
| R11 | P5 gate | Exact-candidate CI on the revision that ran R1 to R10. | CI passes on that revision. |
| R12 | Formal | Owner acceptance of the results. | Owner states the result. |

## 4. Defects found during R1 to R12

Fix within the existing roadmap and repeat the failed step plus the regression it touches. Do not add a requirement, a policy or an approval step. If the cause is the target application or its network, record it as upstream.

## 5. Result record

Keep one row per step and client in the project doc `claude/isoc-p5-results-<date>.md`.

| Step | Client | Application | Date | Revision | Result (PASS, FAIL, BLOCKED, UPSTREAM, NOT RUN) | Exact evidence (tool status, hash, size, time, error text) |
|---|---|---|---|---|---|---|

## 6. Known limits carried into P5

`showOpenFilePicker`, `showSaveFilePicker` and directory upload are follow-up roadmap items (ROADMAP, "Follow-up roadmap"). The configured private-certificate app pin uses a separate pre-connect check that is not the Chromium connection (DESIGN, UB11). Cloudflare KIX 522 on `aio.isoc.ooo` is an external fault.
The first connection (primary site) is either a DP or any HTTPS web application the member types on the sign-in page. It is validated by the same function as `site_add`, needs no `genericTargets` entry, operator edit or restart, and the operator-pinned private-certificate path is unchanged. Every later site is added with `site_add`. Implemented on the owner's directive on 2026-12-06; the evidence is synthetic fixtures until the real GitHub and Azure first-connection checks run (NOT RUN).
