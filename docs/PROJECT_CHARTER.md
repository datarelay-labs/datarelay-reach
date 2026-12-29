# DataRelay Reach — Product charter — Rev20

## O-21 — Owner-selected delivery priorities (2026-12-17)
ATH and independent on-premises AI SOC are the two P0 Native API outcomes, ahead of further selective repeatable configuration. The Universal Browser and IronRDP platform remain independently mandatory; external AI owns reasoning and report authoring. Preserve prior implementation and all existing acceptance gates; no blanket internal API coverage requirement. See ROADMAP O-21 for the five current delivery groups.

## O-18 — Owner scope: ATH first, broad configuration selectively
ATH and its data/query/correlation/alert verification chain are mandatory product completion criteria. Native APIs handle repeated, bulk and deterministic work; the universal Browser remains the preferred path for infrequent administration and UI-only tasks. Broad configuration automation is included without a blanket endpoint-coverage requirement. Existing contracts, authentication/authorization and platform gates remain unchanged. See NATIVE_API_SCOPE.md for priorities and ROADMAP O-18 for order.

## O-17 — Owner direction, 2026-12-15: independent fundamental Native API development
ChatGPT implements the Stellar Cyber Native API lane now, independently of Claude's Web/IronRDP/Rust Core work. This supersedes O-13/O-14/O-16 sequencing restrictions on starting API development, not the standalone platform gate, existing authorization, or actual-client acceptance. The optional plugin remains in the same repository and same MCP, executes inside the authenticated Browser Worker, requires no API key or parallel authentication stack, and adds no API worker. The target is complete authorized workflows, not a growing list of one-off endpoints. Fundamental replacement of duplicated native execution architecture takes precedence over preserving its internals. See NATIVE_API_ARCHITECTURE.md and ROADMAP O-17. No production/release, permission change or credential export authorized.

## O-23 amendment — Universal self-service access
Adopt Foundation as common frontend with user-owned Applications, AI Clients, Sessions, Artifacts and capability-driven Administration. One Reach Identity/shared gateway; independent engines with compatible authentication reuse. Native Login and target RBAC remain authoritative; no additional target approval layer. [Scope and non-goals](PORTAL_AUTHENTICATION_CONTRACT.md). Implementation/acceptance pending.

Status: owner-confirmed requirements, 2026-12-06; O-12 amendment 2026-12-12. Implementation and acceptance are separately measured.

## Product identity
DataRelay Reach (DR Reach) is the DataRelay Universal AI Application Access Gateway. The standalone Universal Access Platform covers the universal browser and Windows Native RDP via IronRDP; the optional Stellar Cyber Native API Plugin follows that gate. Rev20 browser requirements and acceptance remain unchanged. See ROADMAP for implementation status; product naming is not qualification evidence.

## O-12 — Native RDP replacement
Owner decision 2026-12-12 (O-12): IronRDP is the sole Windows RDP engine. Replace the browser-mediated RDP architecture directly; no parallel provider, interim compatibility mode or fallback. Preserve generic Web capabilities. This is the final target, not implementation or release evidence. Native RDP requires human-only NLA, native framebuffer, exclusive control, keyboard/mouse/Unicode, true dynamic resolution, isolated sessions, original artifacts and actual-client/ten-user qualification. M-NATIVE follows the platform gate; M-RUST remains deferred.

## O-13 — Hybrid Browser/API architecture (owner approved 2026-12-12)
Keep O-12 and the standalone Browser → IronRDP platform gate unchanged. H07/M-NATIVE remains the first post-gate product plugin; use the existing authenticated browser-context Native API path, typed operations and identity/session infrastructure. Follow it with browser-assisted automatic read capability discovery, verification and reuse, then adaptive application access (M-API-DISCOVERY and M-ADAPTIVE-ACCESS). These are approved product direction and sequenced roadmap entries, not current implementation or release acceptance. No third-party runtime engine, separate credential vault/auth stack, mandatory internal LLM, duplicated RBAC or additional ordinary-task approval. Keep native authorization, ordinary-page/capture fidelity and existing service boundaries. Direct HTTP is not part of the initial API implementation; later consider only on measured benefit and equivalent session/egress contracts. See DESIGN, PRODUCT_SPEC, ROADMAP and TEST_PLAN. Do not delay current Web/RDP work for these follow-ups.

## O-14 — Single universal browser; retire DP-specific Web legacy (owner directive 2026-12-12)
All Web applications, including Stellar Cyber DP, use the same product-independent browser execution and public Browser MCP contract. Remove the legacy reviewed/DP-specific Web routes, controls, profile, UI tool schemas, review channel and duplicate implementations; do not retain a second DP browser as a fallback. DP Native API operations, their reviewed typed contracts, identity/authorization and effect safeguards are explicitly preserved. Separate these from Web policy selection before retiring the legacy profile. Do not turn browser cleanup into API expansion or change existing permission/credential/network boundaries. Complete this within the current Web milestone before standalone Browser acceptance and IronRDP; O-12 and O-13 order otherwise unchanged. See DESIGN and ROADMAP O-14.

## O-16 — Integrated architecture (owner decision 2026-12-13)
Adopt the integrated architecture reconciled from the ChatGPT and Claude audits: a single Rust Reach Core, a per-member Node Browser Worker and a per-session Rust IronRDP Worker, with no separate API Worker; Native API execution stays in the authenticated Browser Worker context. M-RUST is a roadmap milestone (A0–A5), not deferred. Fundamental structure, performance, stability, resource efficiency and long-term maintainability take priority over schedule and over keeping existing code. The G-CORE gate stays and is judged on structure, isolation, state management and operations, not on current-scale throughput alone. Existing authentication and permission boundaries, the 66 Native API operations and the public MCP contract are preserved. Production deployment, release and authentication or permission policy changes remain separate approvals. See ROADMAP (O-16), DESIGN, TEST_PLAN and DECISIONS.

## Purpose
One normally connected MCP enables an external AI client to use a real browser for public information discovery and authenticated web applications. Its primary value is accurate screen representation and precise navigation, not autonomous business reasoning. Representative use: technical research in Stellar Cyber Docs, security investigation in DP Alerts/Cases and DP operational status review, obtaining original evidence for user-requested reports. Future use includes EDR, asset systems and TI; these are applications of the browser, not built-in investigation modules.

## Owner decisions
| ID | Requirement |
|---|---|
| R20-D01 | One MCP for web browsing, document search, content and file access; reuse proven Web MCP code and functions selectively, with technical reuse choices delegated under O-08. |
| R20-D02 | Ultimate general browser interaction (C); qualify A read/navigation/capture/download, then B ordinary authorized input/upload/change, then C complex visual UI. |
| R20-D03 | External AI owns planning, selection, interpretation, correlation and report authoring. Gateway provides browser primitives and evidence only. |
| R20-D04 | Hybrid DOM/ARIA/text/state and actual viewport pixels/geometry, element and coordinate input; no internal LLM. |
| R20-D05 | Page/region content, original images and files, structured rows/cells, pagination and dynamic search/filter; optional verified API optimization. |
| R20-D06 | Durable multi-site batch registry, public HTTP/HTTPS browsing and cross-domain link navigation without individual registration within existing service boundaries; private-network sites subject to existing network and authorization scope; native human login only when genuinely required; supported native profile/session restoration including restart, with encrypted at-rest persistence permitted on the service host (O-04); native expiry and explicit logout/revocation remain authoritative. |
| R20-D07 | Adaptive overview, interactive, content/region/element, delta and visual observation; accuracy before latency/token optimization. |
| R20-D08 | Browser first; reuse proven Web MCP/API selectively; existing supported Native API regression and actual exposed-surface verification remain separate (O-05); no initial product-specific API expansion or completeness target; dynamic API discovery deferred. |
| R20-D09 | Central Linux first; ten concurrent users; measure resource topology; separate registered sites, profiles and active contexts. |
| R20-D10 | Representative completion on actual Stellar Cyber Docs and authorized DP UI, supporting owner-requested reports; finite real-client browser-quality metrics. |

## Boundaries
Native First, Browser First, Product Agnostic, Minimal Custom Implementation, Functionality First, API Optimized. Use Chromium and Playwright, target-native authentication/MFA/SSO and RBAC. No masking of rendered content (owner scope reset 2026-12-08), duplicate product permission engine, mandatory per-page registration, internal AI/vision model, workflow engine, security investigation engine or report generator. Existing service identity, approved destination boundaries, authentication-secret handling (O-03: native human sign-in unchanged; password and OTP values are not placed in text outputs; ordinary authorized pages are neither blocked nor masked), session ownership and applicable user-action obligations remain.

O-06 confirmed: the browser runs on the central service host. The user authenticates in a temporary native viewer and hands back once per necessary authentication; AI exclusively operates the delegated server-side browser thereafter. The user's local browser and input devices remain available for independent work; AI browsing does not take over local input. No routine co-browsing or separate Control Manager. Preserve stop/revoke and temporary human authentication when genuinely needed.

## Completion
Stage A qualifies the three owner-confirmed representative E2E workflows defined in TEST_PLAN (E2E-01 Technical Research Report, E2E-02 Security Investigation Report, E2E-03 Operational Status Report) in actual ChatGPT and Claude, with accurate navigation, extraction, original evidence and measured quality; B and C follow. Evaluate browser milestone completion independently of API expansion. Preserve separate regression and actual exposed-surface verification for existing supported Native API functions, plus all formal Engineering System release gates. Broader non-Stellar/SSO compatibility, dynamic API discovery, personal installation and commercial launch are follow-up, not extra Stage A prerequisites. No release or deployment authorization is implied.

Requirements: [PRODUCT_SPEC](PRODUCT_SPEC.md). Design: [DESIGN](DESIGN.md). Sequence: [ROADMAP](ROADMAP.md). Acceptance: [TEST_PLAN](TEST_PLAN.md).
