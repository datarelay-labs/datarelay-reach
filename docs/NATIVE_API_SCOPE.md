# Stellar Cyber Native API support scope — O-18

Status: active development scope, 2026-12-15. Owner requires ATH automation as essential, broad configuration automation without duplicating infrequent Browser MCP work. Continuing the proposed priority order is the implementation interpretation; native endpoint and version availability are not established by this document.

## Product boundary
One Reach MCP, shared Native Login and authenticated Browser Worker. Use native APIs for repeated, high-volume, structured, deterministic and verifiable work. Use the universal Browser for infrequent administration, visual evidence and unsupported UI operations where authorized. No duplicate authentication, raw request tool or bypass of a native denial; no API-key dependency. Existing authorization and effect controls remain unchanged. Preserve the existing 66 operation and five helper public contracts through migration and regression; this is not evidence of live compatibility.

| Priority | Required scope |
|---|---|
| P0 release gate | Data/index/field discovery, typed compound saved queries, historical query testing, bounded event search/count/aggregation, ATH complete lifecycle including correlation/calculation/conditions, schedule, template reuse, custom Alert generation, run history and readback, tenant-scoped configuration, Alert/Case retrieval and investigation. |
| P1 broad configuration | Watchlist, Detection Profile and preferences, enrichment (Private IP/DNS Tracking/Custom Geo), Sensor Profile and assignment, Receiver, Log Source and Parser, Connector, custom Applications/Groups/Traffic and Log Filters, Auto Triage, System Action Center. Prioritize repeatable deployment, comparison, bulk management and post-install verification. |
| P2 selective configuration | Dashboard/Chart, scheduled report, system configuration and operations/health/license inventory. Native coverage when repeated use, structured data or deterministic verification justify it; otherwise Browser MCP. Existing supported operations retain parity. |
| Browser first | Infrequent UI-only administration, user/role/authentication administration, upgrade, exceptional operations and visual evidence. No new auth/permission/production/upgrade authority is granted. |

## ATH P0 workflow
1. Discover actual authorized indexes, fields, types and sample events; validate field existence and tenant scope.
2. List/read saved queries and templates; construct and update native compound query definitions using supported fields/operators, with exact semantic readback. Execute over an explicit time range and return bounded results, aggregation, completeness and provenance.
3. Construct playbook with native queries, supported correlations, calculations, conditions, schedule, tenant scope and configured actions. Read back the complete definition and compare normalized intent; never silently drop unsupported fields.
4. Preview/historical test and tune thresholds without firing actions. Distinguish a true preview from Run Now, which can execute configured actions; never use Run Now as a dry-run substitute.
5. Create/update/clone, enable/disable, run, inspect last status/history, correlate produced test alerts with source evidence, and compare/export/import/restore definitions where the version supports them. Distinguish built-in immutable templates and unsupported delete/restore behavior. Only owned disposable lab objects may be removed under applicable approval.
6. Custom Alert action and safe end-to-end alert witness are P0. Email/notification/webhook and other supported actions are capability-discovered and validated according to native semantics; do not claim all external response actions supported. Blocking, isolation, scripts, destructive or irreversible external effects are not authorized by this roadmap and require the applicable existing approval. Use lab-only inert destinations for external action tests.
7. Multi-tenant configuration must use explicit authorized tenant scopes and version-specific constraints; never assume all-tenant support, impersonate a tenant, or share bindings.

Public product behavior references (not private endpoint evidence):
- https://docs.stellarcyber.ai/prod-docs/6.5.x/Using/Respond/Automation-Main.htm — lifecycle, Run Now, import and last status.
- https://docs.stellarcyber.ai/7.0.x/Using/Alerts/Alert-Creating.htm — custom alert deduplication and case correlation conditions.
Actual DP build capability and supported API request/response contracts require authorized real-site witnesses. No guessed routes.

## Source inventory and migration
At 5574cf9, 66 frozen operations and five helpers exist. ATH has three operation IDs (ath.definition.create, ath.definition.schedule, ath.query.preview); first two are inactive/action-free only. Saved Query has four IDs (create single event type, test, detail ID/name, rename); manual run and history have candidate code, not public qualification. Full compound query, configuration round-trip, active playbook lifecycle, Create Alert action and live evidence are gaps. Private candidates are neither automatically promoted nor counted as supported. Exact version, operation, request/result, authorization, semantics and L1/L2/L3 evidence belong in the versioned capability registry. Existing baseline operations are migration input, not a cap or proof of readiness.

## Execution order
N1 registry and common validation, N2 authenticated read/data discovery and query/collection, N3 durable effect intent/readback, then N4a P0 ATH vertical slice, N4b P0 Alert/Case, N4c P1 repeatable configuration, N4d P2 selective management. N5 actual AIO/POC APAC and client/scale qualification, N6 adaptive read discovery. Do not expand low-frequency settings ahead of P0. P0 must pass real workflow, not just a count of endpoints; P1/P2 require explicit coverage and unsupported inventory, not blanket implementation of every internal route.
