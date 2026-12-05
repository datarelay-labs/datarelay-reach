# ISOC Universal Browser MCP — Project Charter

Status: Rev19 (2026-12-05), eight product decisions explicitly confirmed by owner. This is the current product definition, not a claim of implementation or release readiness.

## 1. Product purpose

ISOC is a universal browser automation MCP service connecting an AI client to real web applications through Chromium and Playwright. Long-term audience: general users of a commercial service. Stellar Cyber is the first real verification application, not a dependency or restriction on the product. Initial rollout can use the existing invited lab/SE/partner group; public availability, commercial plans and release approval are later decisions.

**Native First, Browser First, Product Agnostic, Minimal Custom Implementation, Functionality First, API Optimized.** Prefer maintained Chromium/Playwright/MCP capabilities and default behavior. Implement only the missing integration, user experience, lifecycle and file-delivery capabilities. Do not recreate HTTP/TLS, DOM, rendering, browser interaction or a target application's permission system. Target-native login and authorization remain authoritative. Do not introduce new speculative product security work, duplicate RBAC, endpoint allowlists, handler review, or repeated ordinary-task approval as development requirements. Existing service isolation, credential handling, user authority and engineering obligations still apply; the charter does not grant unrestricted destinations, credential exposure or unsafe changes.

## 2. Eight confirmed product decisions

| ID | Decision |
|---|---|
| D19-01 | Long-term universal commercial service for general users, not limited to Stellar SE/partners. |
| D19-02 | Centrally hosted Linux service first; personal installation later using the same core. |
| D19-03 | One AI connection/workflow can use multiple web applications, independently authenticated by the same user, with explicit target/tab context. |
| D19-04 | User can view the live browser, take control at any time and return it to AI repeatedly without unnecessary reconnect or login. |
| D19-05 | Long-term generic API discovery/use as optional acceleration; do not block first browser delivery on it. Preserve existing verified DP API adapters. |
| D19-06 | ISOC supplies original screenshots and files; AI client creates Word, PowerPoint and other deliverables. No ISOC report engine. |
| D19-07 | Preserve valid native login sessions as long as practical, minimize unnecessary reauthentication. Transport reconnect and idle resource management are not automatically target logout. |
| D19-08 | First usable product acceptance: real workflows on Stellar Cyber and two distinct other web applications with the same core. |

## 3. Scope and boundaries

Initial central-service capacity target remains ten concurrent users; measure actual mixed-target workloads. Each user may operate multiple independently authenticated site sessions; no cross-user session, artifact or credential sharing. Exact per-user active-site limits and durable storage/restart recovery are engineering decisions to benchmark, not owner-approved fixed values. Live session reuse is the first goal; persistence across server restarts is not implied. Choose explicit target/tab handles and user-driven target addition. Human/AI interaction is exclusive per controlled browser at a time, with repeatable handoff and no silent action replay. This is a proposed implementation seam, not a requirement for concurrent human and AI input.

Chromium owns web rendering, HTTP negotiation, connection reuse, TLS, JavaScript, cookies/cache/storage, native browser networking and web platform features. Playwright owns browser/context/page management, locators/actionability, input, observation, screenshots and native file operations. ISOC owns the MCP interface, target/session routing, human viewer and control ownership, compact AI observations and references, readiness/outcome reporting, original artifact delivery, multi-user lifecycle, and optional API adapters. Prefer existing primitives; any custom transport or constraint must have demonstrated product need and evidence of native-equivalent behavior. Do not weaken existing access or credential safeguards to achieve test PASS.

## 4. First product completion

A real user connects with supported ChatGPT and Claude clients, logs into Stellar Cyber plus two authorized non-Stellar applications, completes representative browser workflows without product-specific core changes, switches target/tab context and control between user and AI, retains valid sessions through ordinary reconnect, transfers original files, and generates a client-side report using original evidence. Existing real user gates and exact-candidate qualification remain; ten-user sizing evidence and existing verified optional API regression are retained. No API substitution for failed browser tests. First usable product is not public commercial launch.

## 5. Deferred or excluded

Personal installation, public commercial onboarding/billing, generic API discovery and optimization beyond existing adapters follow a proven browser product. No duplicate browser engine/network stack, product permission engine, SOC platform, custom report generator, OS/DB bypass, or unnecessary product-specific catalog. Specific two non-Stellar apps, quotas, persistence policy, pricing and public release are not yet decided. Retain documented existing service protections and approvals for consequential actions; do not use this product roadmap as authority to alter production or authentication controls.

Current requirements: PRODUCT_SPEC.md. Architecture: DESIGN.md. Prioritized work: ROADMAP.md. Owner decisions: DECISIONS.md. Acceptance: TEST_PLAN.md, FULL_USER_E2E.md, SURFACE_RECONCILIATION.md. Prior decision history and evidence remain in Git and docs/evidence.
