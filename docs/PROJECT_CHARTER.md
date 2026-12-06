# ISOC Universal Browser MCP — Project Charter

## Rev20 — owner interview decisions (2026-12-06)

These ten decisions (R20-D01–D10) govern current product scope, architecture and staged acceptance. They supersede conflicting earlier Rev19 product targets, not historical evidence, applicable engineering gates or service/platform authorization. The first representative acceptance sites are Stellar Cyber Docs (https://docs.stellarcyber.ai) and the authorized Stellar Cyber DP Web UI (current lab example https://aio.isoc.ooo). Other products, EDR/CMDB/TI and external-IdP SSO remain compatibility/future workflow targets, not additional prerequisites to the first representative browser-quality milestone. No product-specific investigation or reporting engine.

| Decision | Owner-confirmed requirement |
|---|---|
| R20-D01 | One normally connected MCP for document search, public browsing, authenticated application browsing, data/files and evidence. Reuse proven Web MCP techniques where feasible; no separate search engine. |
| R20-D02 | Ultimate goal C: general browser user operations, including complex visual interactions. Validate in order A (search/read/navigation/capture/download), B (input/upload/ordinary authorized changes), C (complex UI manipulation). Do not expand later-stage implementation before the current stage exit. |
| R20-D03 | Gateway supplies browser access, observations, control, extraction, sessions and artifacts. AI client owns planning, target selection, business decisions, correlation and report authoring; these are use-case evidence, not gateway features. |
| R20-D04 | Hybrid browser: semantic DOM/ARIA/text/state and visual pixels/geometry, with native element- and coordinate-based input. No internal LLM or vision inference engine. |
| R20-D05 | Ultimate content access: page/region text, original images and attachments, structured table rows/columns, pagination, dynamic search/filter results and optional native API optimization. Preserve original file bytes. |
| R20-D06 | Multiple pre-registered sites in one member registry, durable registration across service restart; public pages without per-site registration within existing service destination boundaries; request registration/native human authentication only when access genuinely requires it. Retain/restore valid native profile state where supported across reconnect, resource shutdown and restart; do not promise indefinite login or store passwords for replay. |
| R20-D07 | Adaptive observation: overview, interactive elements, content/region detail, delta and visual preview on demand. Optimize latency, calls and tokens without sacrificing fidelity. |
| R20-D08 | Browser first; selectively reuse existing verified Web MCP/API capabilities as acceleration. Dynamic API discovery is later, not an initial gate. |
| R20-D09 | Hosted service first, ten concurrent users; registration and active resource limits separated; measure workload, memory, latency, profile restore and isolation before choosing process/context topology. |
| R20-D10 | First representative qualification uses actual Stellar Cyber Docs and DP UI to support owner-requested reports. Define measured, finite browser-function quality criteria; no universal all-sites promise. Actual AI client workflows and readable evidence, not merely successful tool calls. |

D19-09 continues: no invented ordinary-UI masking or duplicate product policies. Native authentication, existing credential exclusions, service isolation, authorized destination boundaries and applicable user-action requirements remain. This is a requirements/design update, not runtime enforcement change.


Status: Rev20 (2026-12-06), owner interview decisions above govern; Rev19 below is retained as historical baseline. This is the current product definition, not a claim of implementation or release readiness.

## 1. Product purpose

ISOC is a universal browser automation MCP service connecting an AI client to real web applications through Chromium and Playwright. Long-term audience: general users of a commercial service. Stellar Cyber is the first real verification application, not a dependency or restriction on the product. Initial rollout can use the existing invited lab/SE/partner group; public availability, commercial plans and release approval are later decisions.

**Native First, Browser First, Product Agnostic, Minimal Custom Implementation, Functionality First, API Optimized.** Prefer maintained Chromium/Playwright/MCP capabilities and default behavior. Implement only the missing integration, user experience, lifecycle and file-delivery capabilities. Do not recreate HTTP/TLS, DOM, rendering, browser interaction or a target application's permission system. Target-native login and authorization remain authoritative. Do not introduce new speculative product security work, duplicate RBAC, endpoint allowlists, handler review, or repeated ordinary-task approval as development requirements. Existing service isolation, credential handling, user authority and engineering obligations still apply; the charter does not grant unrestricted destinations, credential exposure or unsafe changes.

## Owner scope correction — 2026-12-06

Owner scope correction (2026-12-06): ISOC is a native-browser automation and evidence-delivery product, not a target-application security product. Do not invent or reintroduce product-side automatic masking, redaction, sensitivity classification, duplicate permission/effect policies or additional approval workflows for ordinary authenticated browser tasks. Normal visible search text, selected filters, time ranges, checkbox states, pagination, sliders, charts, tables and embedded application content must remain usable and faithfully represented in requested evidence. Do not treat a blanket selector for ordinary form controls as a product requirement or acceptance criterion. Target-native authentication/RBAC and denials remain authoritative. Existing authentication-only credential exclusion, session/tenant isolation, service authorization, applicable platform/user-action requirements and original artifact ownership remain in force. This is a product scope decision, not a runtime authorization change. Any proposed new product restriction requires a specific owner-approved requirement and demonstrated need; never derive one from historical code, audit findings or an AI's assumption.

## 2. Historical Rev19 decisions (superseded where Rev20 differs)

| ID | Decision |
|---|---|
| D19-01 | Long-term universal commercial service for general users, not limited to Stellar SE/partners. |
| D19-02 | Centrally hosted Linux service first; personal installation later using the same core. |
| D19-03 | One AI connection/workflow can use multiple web applications, independently authenticated by the same user, with explicit target/tab context. |
| D19-04 | Temporary user-only native login/MFA/SSO, explicit initial hand-back, then AI-exclusive browser operation. User uses their own separate browser for manual work. No shared browser, recurring takeover, always-on viewer or standalone Control Manager. Reauthenticate only when necessary; user can stop/revoke. |
| D19-05 | Long-term generic API discovery/use as optional acceleration; do not block first browser delivery on it. Preserve existing verified DP API adapters. |
| D19-06 | ISOC supplies faithful original screenshots of normal authorized application views and original files; AI client creates Word, PowerPoint and other deliverables. No ISOC report engine or automatic masking of ordinary UI. |
| D19-07 | Preserve valid native login sessions as long as practical, minimize unnecessary reauthentication. Transport reconnect and idle resource management are not automatically target logout. |
| D19-08 | First usable product: real Stellar Cyber and two distinct non-Stellar apps on the same core; at least one of the two uses real federated SSO with an external IdP. |

## 3. Scope and boundaries

Initial central-service capacity target remains ten concurrent users; measure actual mixed-target workloads. Each user may operate multiple independently authenticated site sessions; no cross-user session, artifact or credential sharing. Exact per-user active-site limits and durable storage/restart recovery are engineering decisions to benchmark, not owner-approved fixed values. Live session reuse is required; Rev20 adds supported native profile restoration and durable registration across restart. Choose explicit target/tab handles and user-driven target addition. The user completes native login/MFA/SSO in the temporary trusted authentication viewer, then explicitly hands the authenticated context to AI. Close human input and the viewer after successful hand-back. AI alone operates that browser for the authorized task/session; the user works in their own separate browser. Reopen the authentication flow only if native reauthentication is genuinely needed. Preserve explicit stop/revoke, ordered input drain at initial hand-back, existing service/user boundaries and no credential export.

Chromium owns web rendering, HTTP negotiation, connection reuse, TLS, JavaScript, cookies/cache/storage, native browser networking and web platform features. Playwright owns browser/context/page management, locators/actionability, input, observation, screenshots and native file operations. ISOC owns the MCP interface, target/session routing, temporary authentication viewer and session hand-back, compact AI observations and references, readiness/outcome reporting, original artifact delivery, multi-user lifecycle, and optional API adapters. Prefer existing primitives; any custom transport or constraint must have demonstrated product need and evidence of native-equivalent behavior. Do not weaken existing access or credential safeguards to achieve test PASS.

## 4. First product completion

A real user connects with supported ChatGPT and Claude clients and uses Stellar Cyber Docs and authorized DP UI, explicitly hands each authenticated context to AI, completes representative browser workflows without product-specific core changes, switches target/tab context, retains valid sessions through ordinary reconnect, transfers original files, and generates a client-side report using original evidence. Existing real user gates and exact-candidate qualification remain; ten-user sizing evidence and existing verified optional API regression are retained. No API substitution for failed browser tests. First usable product is not public commercial launch.

## 5. Deferred or excluded

Personal installation, public commercial onboarding/billing, generic API discovery and optimization beyond existing adapters follow a proven browser product. No separate Control Manager, interactive post-login viewer, recurring takeover, duplicate browser engine/network stack, product permission engine, SOC platform, custom report generator, OS/DB bypass, or unnecessary product-specific catalog. Broader non-Stellar app/SSO qualification, measured quotas, persistence implementation, pricing and public release are later or engineering decisions. Retain documented existing service protections and approvals for consequential actions; do not use this product roadmap as authority to alter production or authentication controls.

Current requirements: PRODUCT_SPEC.md. Architecture: DESIGN.md. Prioritized work: ROADMAP.md. Owner decisions: DECISIONS.md. Acceptance: TEST_PLAN.md, FULL_USER_E2E.md, SURFACE_RECONCILIATION.md. Prior decision history and evidence remain in Git and docs/evidence.
