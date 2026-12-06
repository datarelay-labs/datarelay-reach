# Current decisions — Rev20

[PROJECT_CHARTER](PROJECT_CHARTER.md) contains the authoritative ten owner-confirmed decisions R20-D01–D10. This register records their engineering consequences; it is not a second product scope.

| Decision | Engineering disposition |
|---|---|
| D01 / D05 / D08 | Reuse Web MCP search/extraction and file-delivery techniques after inspecting actual implementation; no independent crawler or index. Browser native search and content access first. Existing supported API adapters remain optional. |
| D02 / D10 | A→B→C gates; real Docs + DP reports are the first representative browser-quality qualification. Other apps and real federated SSO receive follow-up compatibility qualification. |
| D03 | AI client alone plans and analyzes. Reports demonstrate usefulness of supplied evidence, not an internal report feature or guaranteed AI reasoning. |
| D04 / D07 | DOM/ARIA + visual preview + geometry + native pointer/keyboard; adaptive views and reliable state/outcome. No internal inference engine. |
| D06 | Separate durable registry, native profile, live browser and connector. Public use need not enroll a website; existing service access boundaries still apply. Use browser-native authentication; no password replay; restore valid profiles only where supported. |
| D09 | Ten concurrent users; topology, registration and active limits derived from actual workload measurement. |

Ordinary authorized UI is faithful and visible; no automatic blanket masking, independent application RBAC, speculative protection work or repeated ordinary-task approvals. Preserve credential-only handling, native and service authorization, existing applicable action approvals and Engineering System obligations.

## Decisions to resolve from evidence, not assumptions
- Lightweight registry persistence and migration; supported native profile persistence mechanism and lifecycle.
- Actual browser process/context topology, per-user and global active limits, memory and latency budgets.
- Minimal compatible MCP tool/schema changes after inspecting exposed surface; no duplicate tool catalog.
- Frozen report requests, dataset and finite metric samples in TEST_PLAN; provisional thresholds until measured.
- Exact reusable Web MCP code and dependency boundary; inspect source before selecting.
- Broader application/SSO selection, commercial deployment and pricing are later.

No implementation or release authorization derives from this register.
