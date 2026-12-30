# Reach portal implementation boundary

> Sign-in and Administration changed on 2026-12-27: accounts have a password, invitation codes are gone, and Administration works. [ADMINISTRATION.md](ADMINISTRATION.md) is current where this page differs.

F03 extends the existing server-rendered member console. This branch is unqualified. The console remains the sign-in and viewer entry point. No second shell, client authentication authority or browser token store was added.

## G1 development consumer

The Owner approved `@datarelay-labs/foundation@0.1.0-rc.3` for development and verification, then approved a private `0.1.0-rc.4` (Foundation main `8aac1c76e9cdf418ef3fcacacecf4684ff361d7c`, `UNLICENSED`, Private RC Publication run 50604212318) that adds AdministrationHub. Reach pins `0.1.0-rc.4`. Earlier distribution findings below describe previous stages. Production adoption, release approval and real-user qualification remain open.

The island in `poc/reach-core/portal-ui` expects a server-rendered fallback in `#reach-root`, a sibling `script#reach-model[type="application/json"]`, deferred script `/native-login/member/assets/portal.js` and stylesheet `/native-login/member/assets/portal.css`. G2 must escape every less-than character in serialized JSON as `\u003c`, use the exact header in `csp.json`, and serve the reviewed dist bytes. The bundle uses no inline bootstrap, client API or session store. Missing, malformed and out-of-version models leave the fallback intact. The viewer remains separate.

### G3 presentation

ProductShell and AuthLayout identify Reach as the Member portal. The shared frame in `src/ui` centers member content at 72rem with a 44rem prose option. The grid stacks below 768px. AuthLayout centers its identity and form together from 768px. Each member page supplies a Reach subtitle. Section headings sit above a single divided list. Row names use semibold text with a focus ring and hover surface. Stat tiles use equal columns and tabular numbers at least 28px tall. A native More disclosure groups secondary forms and separates danger actions. Escape restores focus to the summary and an outside click dismisses the disclosure.

AI clients pairs the selectable MCP address with Copy and keeps clipboard failure feedback in a live status region. The ChatGPT and Claude guide leads to connection rows. Client ID digest uses the existing 12-character projection. Raw client identifiers stay out of the model. Sessions retains per-browser control, Native API state and desktop Work facts. Only an AI client can start Work. Evidence exposes Download first and offers Keep only where the server supplies it. The digest summary shows 12 characters and the detail offers the entire selectable SHA. Optional bounded `grant` and `evidence` objects carry member-scoped facts. Artifact list MIME and download MIME use the same gateway filename function, including the invalid-digest fallback. Retention follows member versus Work scope. Expiry and sign-out cleanup still apply.

Target login presents three steps, the existing live pending region and registered targets. The original DOM node moves with its polling reference intact. Viewer URLs and continuation values stay outside the model. Desktop Work rows identify each Work by label and show sign-in, link progress when present, and control separately. Details holds the Work ID and raw values. Eligible rows show Start desktop login beside the required confirmation on desktop and below it on mobile. Public pages keep their trusted HTML and use the prose wrapper. The sign-in layout retains the invitation form and server notices.

Overview places one attention card above the three figures when any application is waiting for sign-in or has an expired saved sign-in. Each row names the application and reason, identifies a requested DP account when present and links to that registration with `?app=<site id>`. Each full-width row is one neutral link with a visible View app cue and a minimum height of 44px. Requested accounts always say “not verified”. Readiness lists only registered apps and desktop targets. Work control and desktop sign-in remain on Sessions, Target login and in the server HTML fallback. Each optional block `kind` is one of `Web application`, `DP` or `Desktop target`. Optional `engines` carries 1–256 characters from the registration projection.

Applications selects an existing member registration using `?app=<site id>` or its original `#site-<uuid>` fragment. Desktop entries use a separate `desktop-` prefix. Selection and history changes use the current response without fetching data. Desktop defaults to a sign-in task or the first entry. Mobile starts on the list and offers a back link in detail. The selected web or DP header shows the status and reason, origin, requested account when supplied and one login form. Expired uses “Sign in again”. Waiting, saved and never signed in use “Start sign-in”. Other states use secondary “Redo sign-in”. Waiting applications with a pending link point to the existing trusted login list. The optional `account` is a registration request, never proof of identity. The header and Registration identify the requested account as unverified. The application pill, tone and reason come from `src/ui/status.ts`. “No saved sign-in” and “Saved sign-in expired” describe distinct states. The Authentication section repeats the header reason for web and DP applications. Disconnect explains the effect only in its action menu, immediately above submission. The form references the note with `aria-describedby`.

Desktop Authentication shows sign-in and optional link progress per Work. Work shows control separately. Each section keeps its raw values and Work ID under Details. Optional `sessions` entries carry `work_label`, `work_id`, `created_ms`, `state`, `control`, optional `client` and optional `login` (`link_pending` or `form_open`). A missing summary is unavailable. An empty list means no matching sessions. A session state of `none` means “Not signed in”, while control of `none` means “No one has control”.

Sessions projects `work` with `id`, `label`, `generation`, `created_ms`, `last_used_ms` and optional `client`. Browser entries in `browsers` supply the site display name, control and Native API status. Human control identifies the browser or desktop on the Work row. Full IDs, generation, last use and raw control stay in Details.

Sessions and Target login show the browser-local start time and, on other days, the date before each action. The optional client label uses the AI clients callback-host mapping for an active grant matching the opening connection, member and current fingerprint. No match leaves the label absent. No connection identifier is projected into Work facts. Distinct Works with identical labels and start lines show the first eight ID digits after `ws_`. The button copies the full ID. If clipboard access fails, Details opens with the ID selected for Ctrl+C.

Registration editing, adding applications and destructive actions use native disclosures. The gateway supplies all form fields. Existing confirmed /portal actions retain their required checkboxes. The baseline /sites actions remove, disconnect and close have no confirm field and retain their existing POST contract.

Administration uses the public rc.4 group metadata and access helpers with Reach descriptions and read-only cards. The four sections use two columns from 1024px and one below 768px. No operator controls are exposed.

Overview v1 optionally supplies exactly three `stats` entries with `label`, decimal string `value` and optional `detail` (64, 20 and 1024 characters maximum). Ready names come from the same scoped site list as the count. Active grants use the member’s client labels. Open Work is a count only. Readiness rows omit Work and session facts. Lists that exceed the display budget end in an ellipsis. Only `login_required` and `expired` applications trigger `attention` with `title` (80), `text` (1100) and the fixed Applications `path`. Readiness state labels are presentation only. Older models omit these optional fields.

### G2 gateway integration

With the portal enabled, the gateway renders the ten v1 pages from the same request-scoped facts as the no-JS HTML. It embeds escaped JSON beside the fallback and serves the bundled files with manifest SHA-256 ETags, nosniff and no-cache. The Foundation mount disables the fallback stylesheet only after a valid render. The existing hidden resume field and pending viewer links stay out of serialized JSON. The client carries the continuation into the corresponding form and moves the original pending region into the mounted page. Applications shows a snapshot. Target keeps pending.js polling and changes only connect-src from 'none' to 'self' in the shared csp.json policy.

Gateway tests cover HTTP boundaries, form projections, escaping and asset integrity. Set REACH_PORTAL_MODEL_DUMP to an empty directory for the gateway test run and reuse it for npm run test:models in portal-ui. The Chromium fixture exercises Target polling after mount. Real service behavior, real login and mobile Safari remain unverified.

### Version 1 adapter

Use `model.schema.json`, `src/model.ts` and the rich, empty and error JSON fixtures for each route. All objects are closed. Send only authorized facts from the current request. Map the navigation paths in `foundation.manifest.json` to WORKSPACE, SYSTEM and SCREENS with one current item. Use root-relative paths for links, including the path and query of already validated same-origin trusted links. Supply principal and logout only on member pages.

- Send title, optional subtitle and notice, then ordered cards with section titles, plain text lines, badges, links and forms. Project the original labels, IDs, control states, coverage caveats, dates, sizes, hashes and generation strings without parsing or deriving privileges in React. Preserve `site-<uuid>`, `pending-logins` and the authentication badge's `auth` code. Overview adds readiness blocks. Clients adds the common MCP address. Administration supplies read_only or unavailable tasks.
- Forms use method post. Send successful hidden name/value pairs in fields, including the selected action. Supply editable controls in inputs with initial values only for editable registration data. Never prefill an invitation code. A required confirm control sends confirm=yes. The server still enforces scope, generation, origin and confirmation. Keep acquisition as a native attachment POST.
- Login accepts the invitation form and optional hidden resume. Only public and docs accept html. TrustedHtml requires the existing constant document body including its h1, never composed member data. Keep the runtime schema interpreter aligned with the draft-07 keywords used in v1.

### Reproduction

Only Actions resolves the private registry lock. On the first run review the portal-ui-lock artifact and commit it separately. That run deliberately fails. Subsequent runs use npm ci, doctor, typecheck, build, a dist diff, the existing browser lock and sandboxed Chromium. Review and track dist/portal.js, dist/portal.css and dist/manifest.json together. The gateway consumes these assets without package access. The local build is a development candidate until the locked Actions rebuild matches.

For development on the designated host run `bash scripts/local-deps.sh` in portal-ui. It verifies SHA256SUMS, extracts the approved package family and installs pinned public dependencies separately without a lock or lifecycle scripts. Run `npm run typecheck`, `npm run build` and the host-locked `npm test` with poc/browser dependencies installed. CI never invokes this helper. The CLI doctor checks package versions, available lock entries and the product manifest. Compatibility-lab conformance requires an external request and pinned source evidence for both projects.

## Server interface

All paths below except the public documents and CSS are under `/native-login/member`. Console sessions use MemberAuth and the existing invitation, consent, sign-out and rotation rules. Cookie renewal and same-origin POST validation stay in the gateway. Responses use no-store, CSP and escaped values. Never log form bodies, viewer redirects or authentication headers.

| View | Data and allowed operations |
| --- | --- |
| GET /reach and /reach/docs at the gateway root | Separate static product and documentation pages with member entry. No state lookup. |
| GET / and POST /session, /logout | Invitation sign-in and existing consent resume. No self-registration or password management. |
| GET /portal/overview | Ready count excludes unverified restores. Attention links select a registration UUID. |
| GET / and POST /target, /batch, /sites | Application registration, edit, network validation, login, close, disconnect and removal. Network validation establishes no account identity. |
| GET /portal/clients | Common endpoint, setup, client digest, opaque grant ID, scope and expiry. No raw client metadata or bearer material. |
| GET /portal/sessions | Owned open Work and browser control, member desktop status and control. |
| GET /portal/files | List accessible live stores separately from retained member evidence. Unknown coverage stays unknown. |
| GET /portal/administration | Four fixed read-only groups. Member capacity and engine availability only. No operator actions or cross-member visibility. |
| GET /portal/target | Existing trusted pending links, website reconnect, desktop one-use login and human handback state. Only the trusted viewer can return input. |

POST /portal accepts a bounded URL-encoded form with action, id, generation, work and site. Revoke, end, desktop close, desktop login replacement and delete require explicit confirmation. Only the authenticated actor selects ownership. Core matches grant extra to member and invitation fingerprint under the grant lock. Revoke removes that grant's access, refresh and replay entries, cancels its refresh and persists through Enrollment. A failed save reports an unknown outcome. Closing a Work resolves its recorded principal server-side and closes only that Work. Desktop operations resolve the actor's exact target ID.

Acquire streams an attachment. Each chunk checks the active session, scoped store, expiry and Work generation. Retain moves a supported capture through EvidenceVault. Delete discards the selected item and invalidates a durable record before removal. Member evidence has member and site scope after retention. The old vault does not supply original Work or source coverage. Never invent either field. Native capability defaults off. Neither a DP label nor a ready browser proves a provider subject. No new cross-Work credential reuse or automated handback is enabled.

## Migration and rollback

Use the existing StateStore snapshot/backup procedure before rollout. On read, legacy registered-sites arrays remain unchanged. The next transactional write emits application version 1 on each row, Browser enabled and Native candidate only for DP. The reader rejects duplicate UUIDs, unknown versions, extra flags and inconsistent combinations. No worker is opened by schema migration. The member key, UUID, origin and account label remain distinct even for duplicate origins. Saved session envelopes and OAuth grants retain their original formats. Disconnect advances the registration revision and removes its own sealed sign-in in one transaction.

For rollback stop writes under the existing operator procedure, verify the snapshot, and return to the previous Rust reader. It ignores the additive application field and reserializes legacy Site rows. The rollback fixture tests both directions. Restore a prior snapshot only under approved recovery procedures and reconcile subsequent revocations and deletions first. Node rollback and real migration remain unqualified.

## F04 integration

F01 contract read at `ea60103aea214831aa225b97170ea1cd0c4c19cd`. Keep its member-aware WorkRegistry fence. Portal derives Scope from an owned Record, never from form values. workers.rs, desktop.rs, evidence.rs, runtime.rs and lib.rs are reconciled with #92. No operator membership authority exists in MemberRecord.

## F05 Work-specific desktop, evidence origin and Native state

- Desktop (IronRDP). A desktop session belongs to the Work that opened it: the Portal builds one row per owned Work and target from the Work-bound `Row`, whose session key is `work:generation:id`. Login, End and file access name that bound row only, after the Work is re-read as owned by the member and current. The same target in another Work, or unbound, shows no session. The console form carries a hidden `surface=desktop` field so a Browser scope can never reach a desktop action. A session with no capture yet lists no files and is not refused. Read, Retain and Delete stay denied without a store.
- Evidence origin. Retained evidence records the Work it came from as `work_session`. The Files screen shows that Work; legacy items without it show "Original Work not recorded" and are never given an origin.
- Native state. The Sessions page shows `unavailable`, `off`, `candidate` or `tenant verified` per browser. `unavailable` means the site is not reviewed-eligible, `off` means `native_reads` is not deployed, `candidate` means eligible and enabled but no provider-confirmed proof, and `tenant verified` requires a provider-confirmed record for the exact Work generation, worker generation and control epoch. A contended lock reports `unavailable` rather than guessing.

BLOCKED, not mocked: Foundation SDK production wiring (approved distribution and Control, Link, Grant acceptance first); provider-confirmed binding of the Native account to the registered DP account (needs live DP wire evidence); real DP evidence for Alert and Case writers, Summary, Verdict, Key Findings and Tags.

Q1/Q2 still cover the integrated candidate, actual SDK, sign-in, mobile and keyboard behavior, stale generations, live provider equivalence, revocation races, restart and rollback, required user gates, regression and load.

## F06 Screen-by-screen connection status on the integrated candidate

The baseline's nine screens are the existing server-rendered Reach console (`/native-login/member`, `/portal/*`, `/reach`). Nothing was redrawn. PR #98 (`cd25d1d`) and PR #101 (`9b3e2ad`) are ancestors of the integrated branch, so their code is already in this candidate and neither branch was touched. Every row below is read from source, not from a live run.

| Screen | Connected to real Reach state | Not connected / external dependency |
|---|---|---|
| 01 Overview | Registered and ready applications (workspace site status, so saved or unverified never counts as ready), active grants, open Work, desktop target count, and a path that names the next real step (register, connect an AI client, wait for the client to start Work, open Evidence). Sign-in attention selects the exact affected registration. The HTML fallback also links Work attention to Target login. | Foundation ProductShell presentation: no approved SDK artifact. |
| 02 Applications | F10 separates Registration, Authentication and Work for browser and desktop entries. Pending links are member-scoped, so in-progress sign-ins point to the member list. Browser registration, edit, test, login, disconnect with per-application Native API state; IronRDP targets of the member are listed even when no Work exists. Same URL with a different account stays a separate row. | Account label is not identity proof. RDP targets come from the operator roster; the member cannot register one here. Public API provider is later scope. Provider-confirmed Native account binding needs live DP wire evidence. |
| 03 AI Clients | F10 adds endpoint copy with manual selection fallback and registered callback hosts. A label requires one recognized host. StoredGrant records neither the chosen redirect nor approval time. Common endpoint, own grants by opaque id and expiry, own-grant revoke with confirmation. | Real-client OAuth re-approval, supersede and logout L3 (needs a real client and a person). |
| 04 Sessions | Open Work, per-Work browser control and Native state, per-Work desktop state and control owner, End Work and End desktop. Applications and desktop targets are shown by the member's own name, not by id. | Work is opened only by the AI client connection that owns it (a Work binds member and OAuth principal), so the console shows Work and cannot start it. Multi-user Windows RDP: NOT RUN. |
| 05 Artifacts | Live stores and kept member evidence listed apart, download, keep, delete, original Work when recorded, application or target by name. Unknown coverage stays unknown. | Real DP evidence for Alert and Case writers, Summary, Verdict, Key Findings and Tags (PR #98 lane). |
| 06 Administration | Four fixed read-only groups from actual capacity, grants, Work slots, the member's desktop target count (targets, not per-Work rows) and which engines this deployment runs (IronRDP deployed or not, Native API deployed or off). | Lifecycle and Recovery, operator audit and member administration have no backend operation, so they stay unavailable. |
| 07 Reach Login | Invitation sign-in, consent resume, logout. | MFA, password management and self-registration do not exist and are not offered. |
| 08 Target login / handback | Trusted pending links, website reconnect, desktop one-use login, explicit handback. | RDP NLA and handback on a real Windows target (NR-T01 to T08). |
| 09 Public | `/reach` links to the distinct `/reach/docs` guide and member sign-in. Both pages are static with no state lookup. | Dev ingress returns 404 |

The single flow is: Reach sign-in, register an application, AI client connection (grant), the client opens Work, the client signs in to the application or desktop target with the member's trusted link, Sessions shows state, Evidence lists captures. Each step above reads the same registry, grant, Work and artifact authority that the MCP tools use. Blocked, not mocked: Foundation SDK production wiring (no approved distribution), provider-confirmed Native account binding and DP writer evidence (live DP), Windows RDP live checks.

## F07 Portal connections

Source review of the integrated server-rendered console. Synthetic tests do not establish live acceptance.

| Screen | Connected | Not connected or external dependency |
|---|---|---|
| 01 Overview | Registration readiness, grants, open Work, desktop targets and per-application sign-in links | Foundation ProductShell |
| 02 Applications | F10 separates registration, authentication and Work. Registration and authentication, Browser and Native status, open Work counts and labels by site ID, IronRDP state and control per matching Work generation. Summary failure shows “Work state unavailable”. | Operator-managed desktop roster, provider-confirmed Native account binding |
| 03 AI Clients | Common endpoint, member grants, confirmed revoke | Real-client OAuth L3 |
| 04 Sessions | Work, browser control, Native status, desktop state, End Work and End desktop | Windows RDP live checks |
| 05 Artifacts | Live and retained evidence, keep, delete and attachment download. Names use a fixed kind and SHA prefix. Only PNG captures with stored image/png receive .png. | Live DP writer evidence |
| 06 Administration | Access, deployed engines and capacity are read_only. Recovery is operator-only and unavailable. Process-wide audit is unavailable to members. | No member management, backup, restore or audit controls |
| 07 Reach Login | Invitation sign-in, consent resume and logout | No self-registration, MFA or password management |
| 08 Target login and handback | Trusted links, website reconnect, one-use desktop login and explicit handback | Windows RDP live checks |
| 09 Public | Product page at `/reach` and separate setup, ChatGPT, Claude, Work, evidence, safety and support guides at `/reach/docs`. Both link to member sign-in. | Dev ingress returns 404 |

The console cannot start Work. Work is opened by the AI client. Member-side application selection for Work would change the O-22 contract and requires an Owner decision. It is not implemented.

**BLOCKED** pending approved Foundation SDK production wiring, provider-confirmed Native account binding and live DP writer evidence, Windows RDP live checks, and real-client OAuth L3.

## F08 — Public product and documentation (screen 09)

The gateway serves a three-step introduction at `/reach`. The guide at `/reach/docs` covers invitation setup, application registration, trusted sign-in, ChatGPT and Claude OAuth connections, Work and evidence expiry, safety, deployment availability and operator contacts for licensing and support. Both pages use the existing stylesheet, CSP and no-store policy. Neither reads member state or sets a cookie.

**Open deployment item.** The unversioned dev nginx configuration for `dp.isoc.ooo` is outside this repository. The supervisor reports HTTP 404 for both paths there. Gateway tests do not establish ingress publication.
