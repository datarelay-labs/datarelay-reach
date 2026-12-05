# Linux deployment candidates (personal and central)

> Rev19 (2026-12-05): current commands/verified capabilities and prior research remain implementation evidence. Single-site binding, fixed idle logout, product-specific API requirements and earlier transport choices are historical implementation limitations, not future product requirements. The authentication-only viewer is retained by owner amendment: one initial hand-back, then AI-exclusive browser; no repeated takeover. First acceptance includes a real external-IdP SSO app among the two non-Stellar apps. Final technology selection is in DESIGN; current commands and past evidence are unchanged. For current scope and priorities see [PROJECT_CHARTER](../docs/PROJECT_CHARTER.md) and [ROADMAP](../docs/ROADMAP.md). Existing service safeguards and verification authority remain.


D09 first delivery is centrally hosted Linux service, maximum ten concurrent distinct users with isolated same/mixed-DP sessions; personal installation is later. Existing examples and fixed-account owner-secret launcher are historical/test candidates, not the final multi-user deployment path. The member enrollment and session lifecycle are implemented; verify approved-team admission, 30-minute idle expiry, bounded resources and measured 10-user sizing before service release. No live configuration change authorized.

Direct Playwright is the selected runtime with the existing Rust Core. P1-V/P1-A improve trusted streaming and AI control inside this service; no extra browser engine, Steel, Electron or VNC product dependency.

The central first release has a product capacity of 10 independent pending/active member bindings. Lower configured limits are valid for development; values supported by a parser are not a product sizing guarantee. No credentials or native sessions belong in the deployment config. Personal fixed-owner examples are later/test-only, not the central user flow.

Use the selected direct Playwright launcher for the central service. Connection consent is not product authentication; missing/unready trusted login controller is a hard failure. Do not treat a preflight or transport health check as actual client/DP acceptance. No production approval.

## Prepare direct Playwright

From the repository root, install the lockfile-pinned Node dependencies and Chromium, then build the configured Rust profile.

```sh
deploy/prepare-playwright-runtime.sh release
node poc/cert-verify/deployment_preflight.mjs --playwright deploy/central.example.json
```

The Playwright preflight checks the pinned library and browser executable, Linux tmpfs, OpenSSL, configuration, Rust binary and point-in-time listener availability. Use the launcher below; it owns startup and graceful cleanup. Preflight exit 0 proves prerequisites only; exit 1 is unavailable prerequisite, exit 2 is invalid configuration. A nonconflicting port is required. Legacy fixed-target and personal fixture commands are preserved in the [historical deployment guide](https://github.com/isoc-labs/stellar-cyber-isoc-mcp/blob/07dc01ed3faf322c3dd4d5f62d7fce57b996f480/deploy/README.md), not current central instructions.

## Run the central service (D09, members)

The central service has no shared owner secret and no fixed DP: every member has an independent invitation, their own DP address and DP account, one binding slot, and sees only their own trusted login links.

```sh
# Operator: one independent invitation per member (shown once; only its SHA-256 is stored, file mode 0600)
node poc/cert-verify/members_cli.mjs --members-file /etc/isoc-mcp/members.json add alice
node poc/cert-verify/members_cli.mjs --members-file /etc/isoc-mcp/members.json rotate alice
node poc/cert-verify/members_cli.mjs --members-file /etc/isoc-mcp/members.json remove alice   # then: systemctl reload isoc-mcp-playwright (SIGHUP) to apply
node poc/cert-verify/members_cli.mjs --members-file /etc/isoc-mcp/members.json list
# Service: deployment mode "central", maxSessions up to 10 (pending + active)
node poc/cert-verify/launcher.mjs --config /etc/isoc-mcp/central.json --members-file /etc/isoc-mcp/members.json
```

Roster reload (SIGHUP) takes effect for new sign-ins and new connections at once and drops a removed or re-keyed member's open consoles and pending login links. A removed or re-keyed member's running or pending connections are ended at once: their MCP token stops working, the DP session is logged out and the browser profile is removed, and the capacity slot is freed. Other members are not affected. A bad roster file is rejected and the current roster stays in force.

The example central unit is `deploy/isoc-mcp-playwright.service.example`. Install the pinned Playwright Chromium at the service-readable path in `PLAYWRIGHT_BROWSERS_PATH`, outside the home directories protected by the unit. The unit uses `KillMode=mixed` so the Gateway can complete native logout and remove profiles before systemd stops the child processes. Verify the hardened unit and host-level egress on the deployment host.

`members.json` also holds the operator's DP destination policy: `dp.allowCidrs` (private ranges members may reach; metadata, link-local, unspecified and multicast are never allowed), `dp.allowHosts` (optional exact or `*.suffix` names), and `dp.approvedPins` (`"host:port": "sha256//<SPKI>"` for DPs with a self-signed or private-CA certificate; a CA-valid certificate is pinned automatically at entry time). The Gateway revalidates the destination at admission and the Playwright relay dials that exact numeric address, preserving the original HTTPS origin for SNI, Host and pin verification. Enforce the operator's destination policy independently in the Gateway host egress firewall and verify it on the deployment host.

For host qualification, verify the effective rules for the Gateway service identity and its browser children. Check an approved DP, a denied private range and a name that resolves to both approved and denied fixture addresses. Check that TLS still rejects an unauthorized key at an approved address. Use controlled test destinations to verify denial of direct browser egress and preserve access to the required listener and resolver. Record the service identity, policy revision and observed results. Deployment-host enforcement is NOT_RUN.

For additional reviewed browser pages, the operator may provision `reviewedBrowserReads` in the private roster. Each entry names an `id`, exact `origin`, `pin`, `build_sha256` and `reads` with exact `method`, `path` and browser `destination`. Include only independently checked GET or HEAD contracts with a verified read effect. The member opens **Review browser reads** after native sign-in and can approve or revoke a contract for the active binding. Approval expires with the binding and is cleared on OAuth adoption. An independently verified ordinary family can be declared with `activation: ordinary` and a whole `{uuid}` path segment. Add `query: native_cust_id` only for a verified ordinary background GET using the signed-in native tenant's single `cust_id`. Record route, request destination, native build, scope/role proof, response data class and absent write effect for every provisioned family. An anonymous build probe can match the candidate build and capture boot categories. Authenticated dependencies, response data and native effects still need authorized evidence before provisioning. A roster without `reviewedBrowserReads` keeps the baseline DP policy. The launcher snapshots read contracts at startup. Roster reload updates membership.

Member flow: connect from the assistant, use trusted team sign-in and the validated DP address/account, consent, follow the same-tab native sign-in viewer, complete normal DP login/MFA and explicitly Return control. The gateway verifies native identity before issuing the grant. The DP password is entered only on the actual DP login view. The reported pre-login loader failure at `a1a9310` remains open. Credential-free probes reached actionable fields in the later candidate. Qualify G01–G05 before a new formal acceptance login. Normal boot and rendering need no DP page-resource inventory. The network and effect rules still govern requests. On valid same-member/same-DP reauthorization the candidate can adopt the verified live binding without unnecessary native login. The native session lifetime is independent of MCP transport and OAuth grant expiry. The native session closes on explicit logout, actual native expiry, 30 minutes of inactivity, security revocation, member removal or service stop. Background polling does not extend idle time. Explicit client revoke/retry semantics require owner review. Ten pending or active bindings exhaust capacity. Admission refuses the next request without evicting a member. See [ROADMAP](../docs/ROADMAP.md) and [Viewer Research](../docs/VIEWER_RESEARCH.md).

## Dedicated development ingress candidate

The repository's deploy/dev/dp.isoc.ooo.conf and deploy/dev/dp.example.json
now use a dedicated loopback port, 18548. The previously designated port
18545 is occupied by the separate Web MCP staging service; do not stop,
reconfigure or route traffic to that service for this project. Port 18548
is a development candidate, not a permanent reservation.

Run the existing preflight on the development example, replace its
fictional callback with the approved client callback, and start the trusted
native runtime only when its login controller is available. Require the
exact resource/issuer and anonymous denial health checks on that backend
before applying the development ingress configuration. Recheck port
availability at startup. Do not install this configuration or reload any
live ingress merely because preflight passes. No production deployment
or authentication setting change is authorized by this example.

Legacy Electron preparation is retained only in [historical documentation](https://github.com/isoc-labs/stellar-cyber-isoc-mcp/blob/07dc01ed3faf322c3dd4d5f62d7fce57b996f480/deploy/README.md) and legacy fixture code. Use the direct Playwright preparation above for current service; do not install or start the retired runtime for this roadmap.

## Running transport health and shutdown

After an authorized operator starts the configured native runtime, run:

```sh
node poc/cert-verify/deployment_health_cli.mjs /path/to/operator-config.json
```

The probe makes three bounded, anonymous requests to the configured loopback
port: protected-resource metadata, issuer metadata and anonymous MCP denial.
It checks the exact expected HTTPS resource/issuer and OAuth routes, not merely
TCP connectivity. Exit 0 means transport contract PASS; exit 1 means transport
not qualified; exit 2 means invalid configuration. It never follows redirects,
sends credentials, emits upstream bodies, or claims authenticated DP readiness.

The trusted in-process runtime handle also provides `health()` with
RUNNING/STOPPING/STOPPED/STOP_INCOMPLETE/STOP_FAILED lifecycle state. Shutdown is idempotent.
STOPPED requires the listener to close, transport and native reservations to be
cleared, and the trusted controller to acknowledge cleanup. Incomplete cleanup
returns an explicit failure; only aggregate counts are exposed to the operator.
This is not proof of remote DP logout. No new public health route
or user tool is installed.

## Private product read observations

The trusted lab operator can use `verifyReadCandidates` from
`poc/cert-verify/read_acceptance.mjs` with a dedicated, already authenticated
native binding and explicit `labConfirmed: true`. It runs the fixed reviewed
read candidates sequentially, records only sanitized status categories, and
stops on lost or uncertain native identity. It does not obtain credentials,
allocate a session, expose a public tool, prove role/scope behavior, or replace
the actual integrated acceptance gate. The operator retains responsibility for
closing the dedicated native binding. No automated login or product write is
performed.

## Private upload preparation candidate

`prepareUpload` in `poc/mcp/upload_intake.mjs` prepares only in-memory
multipart artifacts. The legacy parser candidate uses a JSON/CONF pair and
the reviewed tenant, parser name and version form fields. The IDS candidate
uses one text rules file. The local per-file limit is 1 MiB, not a claim
about product limits. The manifest binds exact filenames, bytes and metadata
with SHA-256. The returned handle can build the fixed multipart form for the
same digest and discard its retained buffer copies on disposal; already
created Blob/form objects remain the caller's responsibility.

Format checks do not establish parser or IDS grammar validity, safe code
execution, target tenant authorization, product-side validation or human
approval. Do not dispatch these forms until the corresponding verified
native operation, product validation, authorization and required approval
are established. No network request, upload, executable catalog exposure
or product-side validation is performed by this module.

## Private structured event search candidate

The trusted native adapter accepts `inspectInventoryCandidate("event.search",
{start, end, limit, offset, min_score})` with integer epoch-millisecond start
and end, a nonfuture window up to one hour, 1–50 rows, offset plus limit at
most 500, and optional numeric minimum score (0–100). These are conservative
candidate limits, not verified product limits. The request uses the existing
fixed event route and code-defined query template; no arbitrary DSL, index,
tenant selector or scroll. Pagination is explicitly not snapshot-consistent.
Actual score mapping, backend resource bounds, native scope and response
contract still require live product acceptance. Not registered as an MCP tool.
The private read observation batch also exercises this operation with a fixed
15-minute window, 20-row limit, zero offset and minimum score 70. It records
only the outcome category; an empty result is not proof of filter correctness.
All fourteen candidates remain subject to authenticated product acceptance.


### Dev maintenance evidence

On versions whose startup event includes `source_revision`, a local operator may send `SIGUSR2` to the central launcher after startup. The journal reports only aggregate native reservations, pending native preparation, MCP transports, pending allocations, disposing, quarantined and open sockets. Require all zero immediately before a dev restart. Never send this signal to older launchers without the handler. For those versions, inspect the dev unit's browser profile/process counts, established gateway connections and recent journal activity. An unconfirmed count blocks the restart. Verify the new process, the startup revision and the anonymous loopback probe before inviting a dev user to run the limited browser check.
