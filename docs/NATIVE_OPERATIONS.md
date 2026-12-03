# Native operations in the central service

The central DP binding uses the version-specific Native proof and the public registry in `poc/mcp/public_native_operations.mjs`. The original Rust execution path still handles `auth.status` and `user.current`. The new registry exposes only the entries explicitly promoted into the central binding. The remaining development candidates in `poc/browser/read_catalog.mjs` and `poc/mcp/bound_identity.mjs` retain their private scope.

The [candidate inventory](NATIVE_CANDIDATE_INVENTORY.md) records guarded mutation and execution callbacks separately.

| Requirement | Operation | Native contract | Public path | Evidence |
|---|---|---|---|---|
| System inventory and initial post-install audit | `system.version` | Reviewed build, native GET `/api/software/version`, current identity before and after | Discover, describe and execute through MCP | SYNTHETIC_TEST_PASS in central runtime; real DP NOT_RUN |
| Receiver saved configuration | `receiver.detail` | Reviewed build, native GET by exact receiver ID in the session's tenant, bounded metadata projection | Discover, describe and execute through MCP | SYNTHETIC_TEST_PASS in central runtime; real DP readback and telemetry NOT_RUN |
| Ordinary Case handling | `case.rename` | Reviewed build, native PUT by exact Case ID and name, tenant and expected-name preflight, native RBAC and saved-state comparison | Discover, describe and execute through MCP | SYNTHETIC_TEST_PASS for denial, stale baseline and saved name; real authorized change and cleanup NOT_RUN |
| Case investigation status | `case.status.update` | Reviewed build, native PUT by exact Case ID, tenant and expected status/resolution preflight, native RBAC. Only the normalized status body is permitted once; alert updates are never requested. The saved status, resolution and preserved Case fields are read back. | Discover, describe and execute through MCP | SYNTHETIC_TEST_PASS for stale baseline, foreign tenant, native denial, invalid resolution, exact body and readback; real authorized change and cleanup NOT_RUN |
| Case investigation notes | `case.comment.create` | Reviewed build, native POST to the exact Case's comments in the session's tenant. The signed-in user is the author, one exact comment body is permitted once, and the saved comment and Case are read back. | Discover, describe and execute through MCP | SYNTHETIC_TEST_PASS for foreign tenant, empty input, exact body and readback; real authorized change and cleanup NOT_RUN |
| System notification baseline | `system.notification.settings` | Read four native trigger flags and the recipient toggle. Recipient details are excluded. | Discover, describe and execute through MCP | SYNTHETIC_TEST_PASS for saved metadata; delivery NOT_RUN |
| Saved query maintenance | `query.saved.detail`, `query.saved.rename` | Read by exact ID. Rename validates the current name, sends only the new name, checks native authorization, and verifies conditions and scope are preserved. | Discover, describe and execute through MCP | SYNTHETIC_TEST_PASS for native dispatch and readback; real DP NOT_RUN |
| Ingestion and parser check | `ingestion.syslog.verify` | Native read-only query with fixed Syslog index, exact tenant/source/parser/event type, and bounded time window | Discover, describe and execute through MCP | SYNTHETIC_TEST_PASS for a normalized sample and empty result; live ingestion NOT_RUN |
| Custom dashboard creation | `dashboard.custom.create` | Native tenant and saved-chart preflight. A second check must reproduce the exact permitted POST bytes. Saved layout and chart references are read back. | Discover, describe and execute through MCP | SYNTHETIC_TEST_PASS for v2 chart attachment, visible fixture readback, duplicate name and changed preflight; actual Visualizer rendering and cleanup NOT_RUN |

Results retain native denial and errors. The public dispatcher rejects caller-supplied tenant scope and unknown operations, preserves the authenticated binding, and invalidates a hung operation on timeout.

The Case rename handler grants a single exact request in the private relay. It binds the normalized bytes to a short-lived marker that the relay strips before forwarding to the DP. An ordinary page request with identical bytes cannot use that permit. The handler rereads the Case and compares the saved name and preserved fields. Transport failure after a possible write returns `OUTCOME_UNKNOWN`.

## PR verification

The affected PR integration scenario exercises the authenticated member console, exact Case write and denial, and original PNG paths in Chromium and the central Gateway. The scenario requires the pinned browser and Rust binary so missing prerequisites fail the check.

GitHub started blocking `pull_request_target` by default for public repositories on December 2, 2026. This repository is public, its Actions policies API listed zero configured policies, and its governance workflow started failing before job creation while ordinary PR checks continued running. The pinned Engineering System requires the base-owned trigger. The local governance checker passed, and the separate GitHub gate remains unresolved. [GitHub's enforcement notice](https://github.blog/changelog/2026-11-02-pull_request_target-blocked-by-default-december-2/).
