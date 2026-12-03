# Native operations in the central service

The central DP binding uses the version-specific Native proof and the public registry in `poc/mcp/public_native_operations.mjs`. The original Rust execution path still handles `auth.status` and `user.current`. The new registry exposes only the entries explicitly promoted into the central binding. The remaining development candidates in `poc/browser/read_catalog.mjs` and `poc/mcp/bound_identity.mjs` retain their private scope.

| Requirement | Operation | Native contract | Public path | Evidence |
|---|---|---|---|---|
| System inventory and initial post-install audit | `system.version` | Reviewed build, native GET `/api/software/version`, current identity before and after | Discover, describe and execute through MCP | SYNTHETIC_TEST_PASS in central runtime; real DP NOT_RUN |
| Receiver saved configuration | `receiver.detail` | Reviewed build, native GET by exact receiver ID in the session's tenant, bounded metadata projection | Discover, describe and execute through MCP | SYNTHETIC_TEST_PASS in central runtime; real DP readback and telemetry NOT_RUN |
| Ordinary Case handling | `case.rename` | Reviewed build, native PUT by exact Case ID and name, tenant and expected-name preflight, native RBAC and saved-state comparison | Discover, describe and execute through MCP | SYNTHETIC_TEST_PASS for denial, stale baseline and saved name; real authorized change and cleanup NOT_RUN |

Results retain native denial and errors. The public dispatcher rejects caller-supplied tenant scope and unknown operations, preserves the authenticated binding, and invalidates a hung operation on timeout.

The Case rename handler grants a single exact request in the private relay. It binds the normalized bytes to a short-lived marker that the relay strips before forwarding to the DP. An ordinary page request with identical bytes cannot use that permit. The handler rereads the Case and compares the saved name and preserved fields. Transport failure after a possible write returns `OUTCOME_UNKNOWN`.
