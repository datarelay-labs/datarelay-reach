# Native API architecture — O-17

## O-18 — ATH first
The domain scope in NATIVE_API_SCOPE.md is normative. Shared data/query discovery and bounded read collection are built before the complete ATH vertical slice (N4a); N4b is Alert/Case, N4c repeatable configuration, N4d selective management. Keep common execution/identity/effect state and native authorization; no parallel ATH engine, guessed API or permanent UI/API duplication. Existing N1–N3/N5–N6 quality gates remain.

Status: owner-authorized development, 2026-12-15; not an acceptance claim. Baseline 5b788116453bc566fda2fc58b13f20f64759ca90. ChatGPT owns this component; Claude owns active platform integration. One MCP, optional Stellar Cyber plugin; zero plugins remains valid.

## Root causes and replacement
The previous 5,074-line evaluator combines endpoint selection, session probes, request shaping, business semantics and effects. The public catalog, dispatch switches and helper schemas duplicate facts. Adding more endpoint-specific branches, auth retries or alternate transports would multiply failure modes. Replace them with one immutable typed operation registry, one engine, explicit effect and collection contracts, and cohesive domain modules. Keep proven semantics and the frozen public contracts as migration witnesses, not permanent competing engines. Migrate a complete vertical slice and remove its replaced implementation after parity. No speculative framework or language rewrite: JS for in-page execution; Rust for durable state, scheduling and resource-intensive work when evidence warrants it.

## Boundaries
Core owns member/site/lease/intent and durable state. Existing authenticated Browser Worker performs same-origin requests under current account/tenant, with no API key, cookie export, independent login, API worker, alternate HTTP fallback or RBAC bypass. Native Login is the sole human credential path. Worker receives only server-selected registered operation and validated inputs under a current lease. Descriptor data has no secrets or arbitrary caller routes. A single revision is captured before dispatch; no switching version mid-operation. Every externally returned success requires schema, semantic identity and relevant coverage/effect evidence. Auth expiry, native denial, nonce/CSRF, timeout and unknown are distinct. A failed read is not a reason to bypass a target restriction.

## Component progression
N1: immutable catalog revision and binding contract; use existing 66 entries and five helpers, no private promotion. Then generic validation from descriptor schemas (not a second custom validator per endpoint).
N2: engine and authenticated context contract; typed read descriptor, actual current-run bindings, bounded collection, response validation and explicit completeness. No guessed entity ID or silent first-page result.
N3: durable intent before write dispatch, atomic state and reconciliation, no automatic replay of unresolved intent. Target readback and cleanup. Core owns persistence; worker never invents exactly-once semantics.
N4: migrate complete domain modules and workflows, prioritize Sensor, ATH, Receiver, Parser, Threat Hunting, Case/Alert, Connector, System. Classify private candidates as verified/promote, duplicate/reject, unsupported or pending with evidence. Support specific builds only after witness; no hard-coded fallback to older version.
N5: coordinate frozen IPC/catalog interface with Claude, exact candidate integrated tests and real authorized DP verification, separate standalone platform gate, actual clients and 1/5/10-member metrics.
N6: authorized browser-assisted read discovery, verification, provenance/revision/invalidation, then adaptive selection with measured equivalent outcomes. No inferred mutation.

## Completion
Existing API-T01–08, authorization and platform gates remain mandatory. Preserve 66 operation contracts and five helpers until compatible replacement is proven; never label synthetic test PASS as real DP success. No production deploy, release, permission changes or credential changes. Keep all evidence under the existing Issue #2, separate branch and stacked PR. At baseline, remote Reach dev worktree not reachable through available host list; use isolated tests and GitHub CI, report live validation as pending.

## N2 first execution slice — current implementation
The existing optional Native API carrier routes `query.saved.test` and `ath.query.preview` through the revision-pinned read engine via the public dispatcher; the existing `native_preview_query` helper delegates to the same dispatcher. The retained guarded proof supplies identity, tenant, transport and native result evidence. The shared engine enforces descriptor and semantic contracts and the existing one-hour/nonfuture window, with no additional request or fallback. Lazy load the optional schema compiler only for the query slice; Core-only Browser import stays independent. No change to the 66+5 public schemas, no new private operation promotion, and no claim that the new Rust Core Worker IPC is integrated. Real DP compound queries and full ATH remain pending.
