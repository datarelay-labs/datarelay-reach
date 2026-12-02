# Linux deployment candidates (personal and central)

D09 first delivery is centrally hosted Linux service, maximum ten concurrent distinct users with isolated same/mixed-DP sessions; personal installation is later. Existing examples and fixed-account owner-secret launcher are historical/test candidates, not the final multi-user deployment path. Implement trusted user-entered validated DP enrollment without a separate service account, approved-team admission, 30-minute idle expiry, bounded resources and measured 10-user sizing before service release. No live configuration change authorized.

Owner Revision 12 selects direct Playwright in both modes, sharing the existing Rust Core and one session manager. Steel Browser/MCP, Playwright MCP and the temporary reference viewer are not deployment dependencies. Existing Electron preparation commands below describe the historical native-runtime candidate; they remain available for regression/transition until the direct Playwright deployment path is implemented and verified. Update packaging, pinned runtime prerequisites, preflight, health and cleanup for that path in the P1 implementation. Do not claim those old commands install the selected product runtime. No separate end-user client or production ingress changes.

Both deployment modes share the existing native runtime and Rust execution
backend. Copy the appropriate example to an operator-managed regular JSON file,
and replace the fictional HTTPS MCP resource, registered client callback
templates and loopback port with approved configuration. Personal mode requires
one session; central mode allows up to 20 independent sessions (candidate bound,
not a production sizing recommendation). No credentials or native sessions
belong in this file.

Run the prerequisites check from the repository root:

```sh
node poc/cert-verify/deployment_preflight.mjs deploy/personal.example.json
node poc/cert-verify/deployment_preflight.mjs deploy/central.example.json
```

It validates bounded configuration, the configured fixed Rust binary and
point-in-time loopback port availability. It does not change another service,
configure ingress, authenticate, or install anything. Exit 0 means only those
prerequisites passed; exit 1 means an unavailable prerequisite; exit 2 means
invalid configuration. The port probe briefly binds loopback and releases it;
actual startup must still handle bind failure. Use a nonconflicting port and
coordinate ingress separately.

The trusted server assembly can call `openConfiguredNativeRuntime` with the
validated configuration and an actual trusted login controller. The configured
assembly enables the existing browser connection-consent page; it cannot
combine that page with a custom consent router. Connection approval is not
product authentication. Missing or unready controllers remain a hard startup failure. No default controller,
synthetic login fallback, public deployment, user client installation or
production approval is implied. Native product login and live client acceptance
remain outstanding.

## Prepare direct Playwright

From the repository root, install the lockfile-pinned Node dependencies and Chromium, then build the configured Rust profile.

```sh
deploy/prepare-playwright-runtime.sh release
node poc/cert-verify/deployment_preflight.mjs --playwright deploy/personal.example.json
node poc/cert-verify/deployment_preflight.mjs --playwright deploy/central.example.json
```

The Playwright preflight also checks the pinned library and browser executable, Linux tmpfs, and OpenSSL. Start the existing Gateway with `openConfiguredPlaywrightRuntime(config, {ownerChannel})`. Pass the returned runtime to `installGracefulShutdown(runtime)` from `poc/cert-verify/graceful_shutdown.mjs` so SIGTERM/SIGINT closes every binding (native logout, profile removal) once within a deadline and exits non-zero if cleanup fails or times out. The deployment supplies the independently authenticated owner-channel readiness check, enrollment admission, owner lookup, and login-link delivery. Configure login and session TTLs separately. Each admitted browser profile and its artifacts are removed when the session closes. A passing preflight establishes local prerequisites. Real DP login and client delivery require their own acceptance evidence.

## Run the Gateway (launcher)

`poc/cert-verify/launcher.mjs` is the process entrypoint: it reads the deployment config, a fixed target file, and an owner secret file, requires the Playwright preflight to pass, opens the configured runtime with the owner channel, and installs graceful shutdown (SIGTERM/SIGINT run native logout and profile cleanup; non-zero exit if cleanup fails).

```sh
install -m 600 /dev/null /etc/isoc-mcp/owner.secret   # then write >= 32 random characters
node poc/cert-verify/launcher.mjs --config deploy/personal.example.json \
  --target /etc/isoc-mcp/target.json --owner-secret-file /etc/isoc-mcp/owner.secret
```

The central systemd example is in the next section.

`target.json` is secret-free: `{"version":1,"origin":"https://<dp>","pin":"sha256//<base64 SPKI>","account":"<label>","captureSurfaces":["dashboard"]}`. The owner secret file must be a regular, non-symlink file owned by the service user with no group/other access. Clients never choose the target.

Owner flow: open `https://<gateway>/native-login/owner/`, sign in once with the owner secret (HttpOnly session, lockout after repeated failures), then approve the connection in the assistant. The console lists the one-time trusted login link for that request; the owner completes the product login/MFA in the fixed viewer and returns control. Connections are admitted only while the owner console session is active. The owner has up to 5 minutes (270 s of login wait) from approval to finish the product login/MFA and return control; the ingress `/authorize` read window is 330 s. The ingress must forward `/native-login/` (see `deploy/dev/dp.isoc.ooo.conf`).

## Run the central service (D09, members)

The single-owner launcher above is the fixed-DP development path. The central service has no shared owner secret and no fixed DP: every member has an independent invitation, their own DP address and DP account, one binding slot, and sees only their own trusted login links.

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

Member flow: sign in at `https://<gateway>/native-login/member/` with the member's own invitation, enter the DP address and the DP account name, then connect from the assistant. When connecting before signing in, follow the team sign-in link in the same browser. After sign-in and DP selection, the Gateway returns to the original connection request. The consent request is bound to the signed-in member; the member's console lists only their own one-time trusted login link, they complete the DP's own login/MFA there, and return control. A member holds one binding at a time and the DP password is never entered on the Gateway pages. A binding closes after 30 minutes without real tool use (background status polling does not count) or when the Gateway observes native expiry or the bounded OAuth grant expires, whichever is first, and then the member's slot and the shared capacity are free again. Members never evict each other: when ten bindings exist, further requests are refused until one ends.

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

## Prepare the server-side development runtime

From a dedicated, non-root Linux x64 build checkout:

```sh
bash deploy/prepare-runtime.sh --offline
# Optional backend-only build and smoke when Electron cannot run on this host.
bash deploy/prepare-runtime.sh --offline --build-only
```

The optional offline mode requires previously cached locked dependencies
and the pinned Electron runtime. Without that flag, preparation can fetch
the pinned archive and dependency packages. The script reuses the existing
Electron version/archive checks, installs the locked server SDK dependencies
with lifecycle scripts disabled, and builds the fixed Rust execution binary
with Cargo's locked dependency graph and optimized release profile. The build
places the executable at `poc/rust-core/target/release/native_execution`
and exercises the inherited-stream protocol with an anonymous local fixture.
The example configurations select this artifact via `"rustProfile":"release"`.
Existing configurations without `rustProfile` continue to select the debug
artifact. Preflight reports the selected profile, and a missing optimized
binary causes startup to fail for that profile.

Use a dedicated build checkout. Preparation uses the pinned Electron cache and
the locked server dependencies in that checkout. The checkout is the private
Linux candidate layout. Preparation starts no listener and requires no
end-user installation. Distribution packaging and product acceptance remain
separate gates.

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
