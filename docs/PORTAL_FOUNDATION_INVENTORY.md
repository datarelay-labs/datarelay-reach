# O-23 PH1 — Portal integration inventory

> Sign-in and Administration changed on 2026-12-27: accounts have a password, invitation codes are gone, and Administration works. [ADMINISTRATION.md](ADMINISTRATION.md) is current where this page differs.

Historical PH1 observation: source inventory for the sampled boundaries; PH1 remains IN PROGRESS (SDK exact package qualification, full adapter and migration acceptance pending). 2026-12-17 KST. Platform source baseline `ba3a8e6d0215ca455dbe773140086a6852484773` (PR #92); Foundation source baseline `e861cf0f03976b580089ee372a1327906ec96cd0`. No source/runtime/auth changes or installation performed.

## G1 verified package surface for development

The approved GitHub Packages umbrella is `@datarelay-labs/foundation@0.1.0-rc.4` (Foundation main `8aac1c76`, private, `UNLICENSED`; rc.3 before it) with React 19.3.1. This supersedes the distribution uncertainty in the historical source survey below for development only. See [the G1 adapter and build procedure](PORTAL_F03.md#g1-development-consumer). ThemeRoot and the umbrella stylesheet provide theme and tokens throughout. Member routes use ProductShell with server navigation and a sign-out form.

| Screen | Foundation use and server projection |
| --- | --- |
| 01 Overview | Shared StatTile and ItemList with Card and StatusBadge for counts and readiness |
| 02 Applications | Card, TextField, Button and StatusBadge for registration, authentication and Work, including independent IronRDP targets |
| 03 AI clients | Inline address and Copy, two-column guide, grant key/value rows and confirmed revocation in More |
| 04 Sessions | Divided Work and desktop rows with control facts, quiet help, confirmed end actions and an AI clients empty-state link |
| 05 Evidence | Filename, source, retention pill, selectable SHA detail, secondary Download and scoped Keep/Delete forms in More |
| 06 Administration | ADMINISTRATION_CORE_GROUPS, validateAdministrationHub, effectiveAdministrationAvailability, Card and neutral status pills. View access only. Unsupported tasks remain unavailable |
| 07 Login | AuthLayout, TextField, Button and Alert for invitation POST. LoginForm assumes a password |
| 08 Target login | Three-step guide, original polling region and secondary reconnect forms. Trusted viewer remains separate |
| 09 Product and docs | Card and 44rem ContentWidth around unchanged public HTML outside ProductShell |

The shared Reach frame supplies 72rem centered member content, shell subtitles, tabular metrics, responsive grids, divided rows, key/value details and keyboard-accessible More disclosures. Reach uses Foundation theme tokens for spacing, typography, borders and focus surfaces. The rc.4 AdministrationHub fixes the group descriptions. AdminTaskCatalog has no task body slot for the Reach description and status layout. Reach composes public Card bodies in `src/pages/administration.tsx` and takes group ids, headings and order from ADMINISTRATION_CORE_GROUPS. validateAdministrationHub checks the catalog before rendering. effectiveAdministrationAvailability combines capability and access. Reach describes member sign-in, connections, engines, operator recovery, capacity and audit boundaries. No Foundation output is hidden and no callback offers an operator action. English copy differs from the Korean mock. Reauthentication deadlines, approval times, revocation previews and tab hints have no backing projection. There are no MFA, role, member-management, upgrade, backup or restore actions. Native availability follows Core. Fixtures are synthetic and establish no live interoperability.

## Observed Reach authority and gaps

| Surface | Existing implementation observed | PH1 disposition |
|---|---|---|
| Member identity | `reach-gateway/src/member.rs`: MemberRecord is id and code_hash; invitation-based sign-in, one persistent sign-in per browser (`member/sign_in.rs`), rate limit, cancellation, logout, roster reload handles added/removed/rotated members. | Preserve MemberAuth; do not describe invitation code as a password or claim MFA/role/registration APIs. Add only missing member/admin authority after design and applicable approval. |
| Personal portal | `member/console.rs`: GET /native-login/member and pending view; POST session, logout, target, sites and batch. Existing Registered sites render status and login link. | Foundation adapter replaces presentation, not authentication mechanics. Preserve existing trusted login URL, same-origin POST, CSRF/origin checks, pending/resume and logout semantics. No direct reuse of HTML as second shell. |
| Application connection | `sites.rs`: member-keyed transactional StateStore, Site UUID/alias/origin/kind(Generic,Dp)/optional account/timestamps; list, prepare, add, change and reservation. | Extend existing registry with capability projection and explicit versioned migration; no parallel connection DB. Account label is not verified account proof. Current record has no independent engine flags or generic API/RDP credential provider. |
| MCP identity and grant | `oauth/provider.rs`: authorize/register/token/revoke routes, authorize_grant, revoke_connection, expiry, persistence. | Reuse OAuth authority. Member-owned metadata-only grant list/revoke API and client-specific setup are gaps to verify/implement; never expose grant secrets. |
| Auth state | `workspace.rs`: SavedKey, park/unpark, member forget, serialized saved record operations. Existing native login and encrypted state policy remain. | Distinguish saved/unverified and live ready. Test account binding, generation, revocation, upstream tenant/refresh isolation before cross-work reuse. |
| Work and artifacts | `reach-core/src/work.rs`: explicit work argument, resolve, record projection, tool dispatch and artifact URI stamping. | Use O-22 authority; no independent portal work registry. Portal visibility/termination must use owner-scoped APIs; admin operations require distinct permission. |
| Native API and RDP | Separate existing native and IronRDP authority; current O-21/O-22 contract and active PR #98 govern integration. | Do not alter effect, RBAC, one-use credential or acceptance policies to simplify UI. |

Source paths above are relative to `poc/reach-core/crates/`. This inventory proves source structure only, not live readiness or completeness of all management APIs. Existing CLI/operator procedures remain authoritative pending approved backend operations.

## Foundation package and dependency decision

The public `packages/foundation/package.json` at the observed Foundation HEAD identifies version `0.1.0-dev`, private workspace, React 19 peer dependency and public exports root, ui, shell, auth, admin, contracts, tokens, icons and styles.css. The Foundation contract identifies AuthAdapter, AccountsAdapter and capability/extension contracts. Its distribution policy requires one exact version family and GitHub Packages, forbids floating versions and source-ref dependencies for controlled releases, and requires publication approval. GitHub release list returned no releases at this observation; this does not establish package registry availability. Do not adopt a guessed stable version or publish/install packages in this design batch.

Use only the public SDK with the existing product template / conformance tooling after exact compatible candidate identification. Freeze import surface, lockfile and adapter contract only after verifying the exact package artifact closure and actual consumer build. Keep unsupported capability unavailable; no copied Foundation internals, no extra frontend framework, no fallback fork. Coordinate proposed fourth consumer through PF-5B/PF-8; do not reorder Control/Link/Grant qualification or bypass PF-7B publication.

## Adapter map and migration checks

- AuthAdapter: map existing invitation sign-in, identify/renew/logout and native login link; show MFA/password changes only when an actual authoritative capability exists. Keep portal identity separate from target auth and MCP grants.
- AccountsAdapter: existing roster reload is not a web admin API. Inventory operator add/rotate/remove and authorization; design explicit admin-only operations and member-disable/revoke fencing before implementing. No implicit role upgrade.
- Applications: preserve UUID and member ownership, same URL/different-account records and target validation. Add versioned capability flags with safe defaults only for verified supported combinations; old records remain readable, unknown flags fail closed. No migration of target secrets into registry. Plan snapshot/rollback and old-client compatibility before enabling changes.
- AI Clients: project metadata and allowed actions from current grant authority; list own connections, revoke by opaque ID, verify stale-grant refusal; preserve existing MCP OAuth protocol and callbacks.
- Sessions/Artifacts: project O-22 owner-scoped state and existing artifact authority; no independent state or cross-member listing. Health/admin diagnostics must not expose credentials or private target data.
- AdministrationHub: map actual supported capability/actor access to four Foundation groups; unsupported backup, upgrade, MFA, password reset, role or user management controls stay unavailable until implemented.

Historical PH1 next action: confirm exact Foundation SDK candidate/distribution and public type contracts, complete endpoint/capability inventory and versioned migration/rollback design; run applicable conformance tests only on the exact authorized candidate. Do not start PH2 production code by bypassing this gate. Continue existing O-21/O-22 work independently. No live auth or credential policy change, release or deployment authorized.

## Evidence references
- [Platform source](https://github.com/datarelay-labs/datarelay-reach/tree/ba3a8e6d0215ca455dbe773140086a6852484773/poc/reach-core/crates)
- [Foundation SDK package](https://github.com/datarelay-labs/datarelay-product-foundation/blob/e861cf0f03976b580089ee372a1327906ec96cd0/packages/foundation/package.json)
- [Foundation contract](https://github.com/datarelay-labs/datarelay-product-foundation/blob/e861cf0f03976b580089ee372a1327906ec96cd0/docs/FOUNDATION_CONTRACT.md)
- [Distribution strategy](https://github.com/datarelay-labs/datarelay-product-foundation/blob/e861cf0f03976b580089ee372a1327906ec96cd0/docs/DISTRIBUTION_STRATEGY.md)
