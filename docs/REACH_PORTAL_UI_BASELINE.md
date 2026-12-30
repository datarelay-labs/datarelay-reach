# Reach external web UI — screen baseline

> Sign-in and Administration changed on 2026-12-27: accounts have a password, invitation codes are gone, and Administration works. [ADMINISTRATION.md](ADMINISTRATION.md) is current where this page differs.

Status: O-23 design baseline, 2026-12-18 KST. The nine-screen mock-up is a visual proposal with synthetic data, not a deployed UI, Foundation SDK build or backend acceptance result. PH1 inventories the existing console, registry and OAuth; verify the exact usable package and public exports before writing production adapters.

## Foundation code and Reach boundaries

Use the pinned compatible public `@datarelay-labs/foundation` SDK: ProductShell, brand/tokens/icons, responsive navigation, AuthLayout and supported auth/session components, common controls, and AdministrationHub. The Control visual standard is the reference for shared areas. Do not fork Foundation components, create a second data store, or make the frontend authoritative. Reach Gateway/Core supplies capability declarations, validated Identity/scope, same-account target authorization, OAuth grant management, Work ownership, backend permission checks, audit, and Artifact data. UI states are projections, not privileges.

Reach brand: the Reach symbol (teal browser window with a pointer, from the DataRelay Labs portfolio) and the simplified 16 px favicon are repository SVG assets in `poc/reach-core/portal-ui/assets/brand/`. The portal passes the symbol through the Foundation's product-owned `product.mark` and `AuthLayout.brandMark`; the sidebar reads `[symbol] DataRelay Reach` with `Member portal` below, a collapsed sidebar shows the symbol only, and the sign-in page uses the same symbol and name. No Foundation default, the Labs site logo or another product's mark is changed.

| Screen | User-facing content and actions | Boundary / blocking state |
| --- | --- | --- |
| 01 Overview | Ready applications, connected AI clients, active work and actions needing attention; jump to the affected item. | Read-only owner-scoped status. Saved/unverified and expired must not appear Ready. |
| 02 Applications | Register/inspect apps; canonical target, alias, confirmed account, independent Browser/Native API/RDP capabilities; connect, test, reauthenticate, disconnect. | Render Registration, Authentication and Work separately. Same URL with different verified accounts must remain separate. Public API provider is later scope. |
| 03 AI Clients | Common MCP endpoint, ChatGPT/Claude setup, grant list and own grant revocation with scope confirmation. | Never show token values. Revoking one grant is not website logout or revocation of unrelated grants. |
| 04 Sessions | Own Browser Work and IronRDP desktop status, control owner, elapsed state and explicitly scoped end. | Denied, expired and reconnect states; ending Work does not disconnect the app or reveal other sessions. |
| 05 Artifacts | Own captures, originals, and evidence/analysis with app, Work, SHA, coverage, retention/expiry and permitted retrieval/deletion. | Do not imply completed source coverage, current freshness or cross-member access. |
| 06 Administration | Foundation's fixed groups: Access & Security; Platform & Network; Lifecycle & Recovery; Operations & Audit. Show Reach membership, engine/status, capacity/session and audit capability, where supported. | Use actual `supported/read_only/unavailable` and actor access. No impersonation or other member secrets. Do not expose an unsupported Manage/Backup/Restore control. |
| 07 Reach Login | Foundation AuthLayout, current supported member sign-in, errors and account options; simple mobile entry. | Reach principal/session is separate from target/app auth and MCP grant. Do not offer unsupported MFA/password management or public sign-up. |
| 08 Target Native Login / Return Control | Existing trusted viewer/link; human sign-in, verified target/account, explicit handback where human owns control, expiry/error/reconnect. | No target passwords/OTP stored or displayed. RDP NLA is separate, one-use. No automatic control transfer inferred from login alone. |
| 09 Public product / docs | Reach product and support scope; setup and client guides; license, documentation and portal entry. | Public content only; no access URLs, target credentials, actual sessions, tenant details or artifacts. Keep public web/docs distinct from the customer shell. |

First product walkthrough: public entry → Reach sign-in → Application registration → target login/handback → AI Client connection → own Work → own Artifact → scoped end/revoke. Also verify admin permission states and mobile/keyboard layout. Only PH5 and the same-candidate acceptance described in [implementation handoff](REACH_IMPLEMENTATION_HANDOFF.md) can close this gate.

References: [PH1 inventory](PORTAL_FOUNDATION_INVENTORY.md) · [Portal contract](PORTAL_AUTHENTICATION_CONTRACT.md) · [Foundation shared-surface standard](https://github.com/datarelay-labs/datarelay-product-foundation/blob/e861cf0f03976b580089ee372a1327906ec96cd0/docs/SHARED_PRODUCT_SURFACE_STANDARD.md).
