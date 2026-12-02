# Native authentication feasibility — current decision record

D09: existing owner-secret console with fixed DP/account is an isolated development candidate, not the service user enrollment contract. Implement independently trusted team admission plus normal DP-native login in the user-selected verified DP session; bind each connection and its login hand-back to the actual DP identity. Ten simultaneous same/mixed-DP users and native role/scope checks remain NOT_RUN.

**Current disposition:** historical PoC evidence below; interactive SSH/VNC, terminal-code enrollment and private socket launchers are retired. Do not execute historical instructions. Continue with trusted web authentication under DESIGN/PRODUCT_SPEC. Historical passes do not constitute current product acceptance.

Status: investigation, not a production architecture or release decision.

D08 update: browser control is now a bounded product capability *after* trusted human login, not an authentication bypass. Earlier historical references to no general browser control remain applicable to unrestricted control; reviewed browser navigation/capture is in scope. Revision 12: two real-DP reference runs passed normal human login/MFA, exclusive hand-back and authenticated Playwright control. The product-owned native binding is still unimplemented/unaccepted. Steel is a reference for login/hand-back only; implement the trusted path directly in the selected Playwright runtime, not the temporary viewer or retired transports. See docs/evidence/2026-12-02-steel-real-dp-poc.md (relative to repository root). See TECHNICAL_POC B01–B04.

## Actual observations

- Owner: native root Web UI login succeeds; direct /home entry and retired HTTP
  Local CLI failed. The product performs a client-side password transformation.
- Browser observation without credentials: root navigation, identifier field and
  Next control are present. Password control visibility varies by login stage.
- Do not replay credentials, extract product cryptographic material, import existing
  browser cookies, or call a deprecated authentication endpoint.
- The previously blocked credential-handling browser implementation is not present.
  The separate read-only surface probe does not log in or capture secrets.

## Reuse assessment (P10, preliminary)

Existing private isoc-authenticated-web-mcp README, PRODUCT_SPEC and Cargo
workspace were inspected. Its current approved design is HTTP-only Rust with
five documentation-oriented MCP tools, short-lived human login link, per-connection
OAuth consent and encrypted persistent site-session storage. Browser-dependent
sites are expressly unsupported there.

| Component | Candidate disposition |
|---|---|
| MCP HTTP transport and connection consent | Evaluate reuse after live PoC; actual DP client acceptance not verified |
| Per-connection isolation and expiry | Reuse concepts; check implementation before claiming compatibility |
| Persistent encrypted website cookies | Exclude from this project: D05 memory-only session contract |
| HTTP website login relay | Not a demonstrated DP login path; direct attempt failed |
| Documentation search/fetch | Not required for DP operation gateway |
| Browser runtime | Not present in the existing product; no changes to that repository |

Existing service acceptance evidence is historical and does not satisfy this
project's P10. No code copied, no existing service modified, and no final language
or SDK decision made.

## Next feasibility gate

Candidate: a dedicated, human-controlled native product browser session,
isolated per connection and DP. The operator performs ordinary Local/MFA/SSO
interaction in the actual DP UI; the AI channel does not accept passwords or OTPs.
An eventual gateway must preserve native authorization, keep session state only
for its lifetime, and expose only separately verified operations. No exported
cookies, debugging endpoint exposure, or general browser control granted to AI.

Before any such implementation is accepted, demonstrate the trusted user-visible
login surface and actual same-user read, then reversible admin write, denied
read-only write, tenant scope, expiry and logout. Linux server currently has
no graphical DISPLAY. The authenticated gateway integration is not implemented.
The owner-confirmed root login is not evidence that the gateway can use the
session. Browser preflight does not establish identity or authority.

If a normal UI integration is unavailable or blocked by the platform, record
that limitation; no alternative executor or transport may be used to evade a
denial. Per the owner-approved 2026-11-30 ROADMAP revision, independent MVP implementation may proceed; authenticated product acceptance remains gated by actual native proof.

## Follow-up evidence

The corrected read-only probe executed successfully on main 803cd12:
root/login navigation, username and Next present, password field present but
hidden, credentials not submitted. Previous surface execution denial no
longer prevents this specific diagnostic. It does not establish login.

A loopback-only synthetic Chromium integration test passed with three
independent contexts and a fresh context. Admin write/restore, reader denial
with unchanged state, both cross-tenant denials, current-session logout,
synthetic expiry and fresh-context denial passed. This validates browser
session mechanics with fictional fixtures, not actual DP permissions or
server-side session expiry. No real session or cookie was accessed.

DEV DR Atlas has Xvfb/xauth and Chromium but no DISPLAY or WAYLAND_DISPLAY;
DRLink exposes shell/file operations, not a human-operated graphical
surface. SSH forwarding was not confirmed. Do not expose a remote desktop,
change SSH access, or deploy a public login service without a separately
authorized security boundary. A trusted interactive Linux browser
environment is required for the next real native-session PoC; no credentials
should be provided to AI. No final architecture selected.

A later effective sshd read confirmed X11 forwarding enabled and bound to
localhost. A distinct human-operated graphical proof CLI was added; it
does not collect, fill or submit credentials, or export browser session data.
It requires a real graphical SSH client, opens the native DP UI, waits for
the human to finish normal login and logout, and checks fixed status/current
user operations only. No remote desktop or SSH configuration changes.
Noninteractive rejection is tested; actual X11 display forwarding and
authenticated DP execution are NOT_RUN. No claim of supported MFA/SSO or
complete memory-only storage verification.

## Control-style server automation

Owner requested using the same server-side Playwright CLI workflow as Control.
Actual Control main-v2 d909b32ae61360bf7a34490cfab0d2803cc2b193 source
(e2e/README.md, package.json, playwright.config.ts) confirms @playwright/test,
single worker, explicit projects and zero automatic retries. noVNC use was
not established from those files. DEV DR Atlas already has Chromium and
Playwright; x11vnc, websockify and noVNC assets were not found.

Added pinned Playwright Test CLI projects fixture and dp. Synthetic UI 1/1
PASS and actual approved AIO headless tests 2/2 PASS: native entry, anonymous
status and current-user API denial; staged Next/Sign In with password empty,
Sign In disabled, two non-read requests blocked and zero native Local
credential submissions attempted. This is actual browser coverage, not
actual authenticated DP session coverage. No external desktop or SSH
changes were made. Optional graphical proof is still unverified. A new
private remote handoff is a candidate pending security authorization;
do not publish a remote browser/debug endpoint or collect credentials.

## Approved temporary private browser handoff

Owner approved temporary noVNC environment on DEV DR Atlas, with existing SSH
tunnel only and no public listener. Installed Ubuntu x11vnc 0.9.16-10,
noVNC 1:1.3.0-2 and websockify 0.10.0+dfsg1-5build2. Package installation
timed out after unpacking; dpkg configuration was completed and audit clean.
No SSH/firewall changes or persistent service. The user starts the bounded
foreground launcher from their trusted SSH terminal; the VNC password is
separate and entered by the operator, not a DP credential. Private Xvfb,
loopback VNC/proxy, mandatory RFB auth, no clipboard exchange, and tmpfs
workspace are used. A dedicated temporary D-Bus session and pinned browser
cache location solved actual headed launch issues. Actual synthetic
transport smoke PASS including successful noVNC authentication and canvas.
Transport does not establish DP identity; actual operator tunnel/native
login/read/logout still NOT_RUN. No release claim or production design.

## Actual native login and versioned read proof

Owner-operated real AIO proof on 22a5961 returned three true values:
native_login_verified, current_user_read, native_logout_verified. Server
listener and temporary workspace cleanup independently confirmed. No API
key used; no session export. P02 core feasibility PASS; P03/P08 partial.

Version-specific PoC read catalog binds two previously observed operations
to the live build hash response SHA-256. Browser-side evaluator gates
current-user read on full native authentication, uses fixed paths, strict
response shapes, bounded body/time, exact operator-observed UI account
identifier, and returns booleans only. Synthetic Chromium evaluator tests
passed, including mismatched build and oversize response. Actual AIO
anonymous catalog check passed after waiting for the native login surface
to settle; the previous context-destroyed navigation race is recorded.
Actual authenticated comparison and post-logout denial remain NOT_RUN.

The generated route registration and controller annotations expose
user-settings GET/PUT and scoped PATCH, with model locale/timezone/language
and namespaced settings. These are unvalidated candidates, not executable
catalog entries. A personal preference is not necessarily admin-only;
do not infer P05 denial from a read-only label. Need exact operation effect,
role, original-value readback/restore contract and real authorized session.
No real product setting was changed.

## P03 batch and reversible operation selection

Read-only route/controller/model metadata confirms the candidate GET
/api/user-settings returns top-level locale.timezone and locale.language;
the service scopes by native req.user.user_id and org_id. The controller
can return defaults (UTC/en) without persisted settings. Add an optional
operator-only candidate comparison after exact identity match in the same
browser context. It is separate from the two verified catalog operations.
Synthetic browser checks cover native auth and build gating, exact value
match/mismatch, and no raw settings returned. Actual candidate read NOT_RUN.

Do not use dashboard PATCH for P04: product controller/service/test metadata
indicates dashboard ACL-related behavior, which is outside the ordinary
reversible setting scope. Personal settings PUT may upsert the settings
document; personal preference permission cannot establish admin-only
authorization or read-only denial. No write candidate is enabled.

Next batch: owner logs in normally once as the designated lab user, compares
the visible account identifier and optionally exact UI locale, logs out and
verifies protected read denial. For P04/P05/P06 select an existing disposable
lab object and designated accounts with known native roles and tenant
assignments. Do not create accounts, modify role/ACL configuration, or touch
real shared dashboards merely to make the test pass. Verify the specific
object's mutation schema and restore preconditions first. P04 must compare
pre/change/restore state; P05 the actual denied same operation and unchanged
state; P06 actual own vs other authorized test scope. No actual change yet.

## Current roadmap disposition — Native web authentication

Owner explicitly reaffirmed that built-in MCP, API keys and Public API
are outside scope. Read-only deployed AIO source inspection confirms the
built-in MCP uses the Public API and is feature-gated. Do not enable it
or substitute its tokens for the normal Web UI session. No native product
configuration changed.

The new pre-grant native-binding mode of the shared remote Gateway is
a prerequisite for trusted web authentication. A trusted login controller
must return a dedicated native adapter, not merely a successful gateway
consent flag. Check final native authentication and the identity-bound
current-user proof before issuing an OAuth authorization code and again
before token exchange. Authorization code is consumed before asynchronous
verification. Abandoned/expired codes release their native binding.
Bounded approval/validation and cancellation; late prepared contexts are
disposed, not exposed, and an unsettled context reserves capacity.
The verified binding is reused rather than allocating a new browser at
MCP initialization. Revocation disposes it. Existing post-grant anonymous
mode is historical fixture support only, not the user-facing flow.

Tests exercise SDK transport and synthetic native auth/identity failures,
auth lost before token exchange, one-use code, same binding on MCP reads,
code expiry and late context cleanup. The native browser adapter has no
credential collection or remote display interface. The actual trusted
web login controller is still missing. The earlier credential-handling
implementation was safety-blocked and retired; do not recreate it through
another tool or transport. A supported normal native login integration
within the approved trust boundary is required for real acceptance.
No deployment, no actual credentials, no user login request, no Public API.

### System Internal API contract inspection (P01/P03)

Deployed AIO static inspection confirms the consolidated router mounts
generated UI routes at /api, distinct from /connect/api/v1. Candidate
GET /api/software/version returns data.software_version and an optional
untyped upgrade field. GET /api/system_info returns data with an
is_dark_site number and sensitive fields including token. Implement
candidate-only browser read projection for software_version and
boolean dark-site status, requiring existing bound native identity,
matching product build and final auth before and after the read.
No raw response or untyped upgrade/customer/token fields leave the
browser evaluator. Synthetic Chromium tests cover identity mismatch,
account change, expiry, denied and malformed responses, projection,
and rejection of public API path. Browser units 12/12, affected
Chromium 1/1 PASS. Actual authenticated read NOT_RUN; candidates
remain absent from MCP executable catalog. No credential handling,
DP configuration change or public deployment.

### Independent work while trusted web login is blocked

Owner directed independent implementation before the unresolved login
integration. P01: deployed AIO source confirms generated custom sensor
security rule existence GET and upload POST under /api/custom-rules.
The controller returns a boolean existence response and accepts a
multipart file for sensor rules. Add metadata only, now twelve discovered
candidates spanning ten areas; no upload execution, no actual validation
or sensor-side rule activation proven. Existing executable catalog remains
two PoC reads.

T07 candidate: trusted confirmation store binds server-issued single-use
approval to normalized input digest, account, connection, approved DP,
operation, build and impact; reject altered, expired, denied, reused,
other connection/target, unknown impact and invalid shape. Bounded memory,
no raw input stored. Trusted human UI and operation-level normalization,
native authorization/effect classification and actual dispatch integration
are still required. No live write or approval tool exposed.

T08/T12: discovered transport-level expiration state could otherwise
be lost on reconnect. Native expiry (including before first call),
read deadline and logout now invalidate OAuth connection access and refresh
tokens, not just a transport. The same terminal connection cannot allocate
a replacement browser. Disposal remains once-only; failed native logout is
reported as OUTCOME_UNKNOWN, not upstream success. Hung native logout can
delay underlying disposal; no claim of confirmed upstream invalidation.
T10: service-private bounded metadata audit survives transport reconnect;
no MCP audit retrieval or payload/token logging. Final DP/account audit
fields and retention/access policy are not yet established. No changes
to native permission policy, actual products, public ingress or retired
launchers. MCP SDK tests with synthetic native state 35/35 PASS before
final catalog change. Actual web login/OTP, real P04-P08/P10 remain open.

### Independent catalog and HTTP transport completion (candidate)

FR-05/T04: bounded search_operations query, area, page and page size,
ordinary_read risk metadata and success result schema in describe_operation.
The fixed two-operation PoC list is preserved; discovered-only routes
remain invisible and cannot be executed. No native API needed for search.

FR-02/T12: bounded private HTTP allocation wait, cancellation on disconnect,
owner revocation and shutdown, 401/503/504 classification. Unresolved
allocation reserves capacity until eventual cleanup; a late context cannot
initialize a session. Shutdown waits a bounded time for pending allocation
cleanup; a non-cooperative adapter can remain unresolved, and existing
active adapter shutdown under hung disposal is not fully proven.
Trusted factories receive an AbortSignal, not AI input. MCP 39/39 PASS,
including SDK search and cancellation/late disposal. No actual authenticated
product operation, public deployment or real client acceptance.


### Active cleanup follow-up

Reproduced active adapter cleanup exceeding its configured deadline on PR #39
main using an actual SDK client and a synthetic stalled adapter (30ms limit,
still pending at 150ms). Start all active invalidations synchronously and wait
for transport/adapter cleanup concurrently under the existing bounded wait.
Revoked session disappears immediately; its capacity stays held until disposal
settles. Two affected regression fixtures verify stalled shutdown, independent
cleanup, revocation and eventual capacity release. No forced termination or
claim that a non-cooperative native adapter actually released its resources.


### Native user-operated login readiness (next integration slice)

The owner reaffirmed that a prior scoped safety denial is not a permanent
block on a normal user-operated product UI login; do not recreate the retired
credential-handling implementation. The existing trusted adapter remains the
only source of native proof. `openRemoteGateway` now has an optional trusted
`nativeLoginWaitMs` (default disabled) and `nativeLoginPollMs` configuration
for a bounded wait after operator consent and native adapter creation. A
positive result requires `authenticated` and `current_user_read`; identity
loss, malformed proof, cancellation or deadline fail closed. Late results
cannot issue a grant; token exchange still performs a separate immediate
native proof. Failed or missing adapter disposal retains capacity rather
than admitting a replacement. A rejecting factory owns its partial cleanup.

The readiness tests exercise synthetic proof only and the actual SDK OAuth
route with delayed successful native proof, token recheck, timeout, and
cleanup failure. No password/OTP collection, form automation, remote display,
new login surface, cookie transfer or real DP authentication was introduced.
DEV DR Atlas has no user-visible DISPLAY. The actual trusted web UI controller
and interactive client-to-product path still require implementation and
verification. The readiness wait is not itself a login implementation.


### Rust native proof interface — actual anonymous AIO

The Rust SDK OwnerRouter now exercises the existing Electron native adapter
through fixed, bounded inherited-stream proof messages. The actual approved
AIO anonymous fixture passed certificate validation, protected native API
denial, SDK status and protected-tool denial, and revocation/disposal.
No credentials submitted; no cookie/token/account fingerprint or raw
response transferred. The existing Electron fixture bootstrap remains
credential-free. Normal user-operated product login, a user-visible trusted
controller and real authenticated role/scope/write/client evidence are still
open. The current development shell has no user-visible display, and the
retired SSH/VNC/terminal workflow is not an accepted product surface.


### Private HTTP allocation and cleanup race follow-up

The JavaScript SDK private HTTP allocation now retains the pending flight
through post-factory authorization and the SDK initialization callback.
Revocation, disconnect and allocation deadline abort admission; a delayed
authorization result cannot publish a session. A binding with missing or
failed disposal quarantines its owner reservation until runtime shutdown;
late and active cleanup failure cannot admit additional native contexts.
A rejected factory remains responsible for its own partial cleanup. Tests
cover both reauthorization boundaries, active/late/missing disposal and
prior timeout, isolation and teardown contracts. Targeted 10/10 and full
MCP 48/48 PASS on the candidate. No actual authenticated DP or public
listener qualification.


### Actual native pre-grant and closure boundary

`run-runtime-fixture.sh --native-pregrant` uses only the existing fixed
approved AIO origin and SPKI, anonymous GET/HEAD, and private loopback
OAuth SDK. The synthetic test-only approval callback permits allocation,
not a product grant. On dev-dratlas all results were true: rejected consent
creates no context, native anonymous proof and protected API denial, valid
TLS pin, no OAuth code/token issued, unissued bearer denied, context disposed.
`credentials_submitted=false`. This exercises the actual pre-grant path,
not the earlier anonymous post-grant synthetic enrollment. No interactive
user surface, real authentication or remote client acceptance is claimed.

Native browser proof is now gated immediately when closure starts; delayed
success is discarded, and the trusted close callback is notified before
potentially slow cleanup. The browser window remains hidden until anonymous
preflight completes. All cleanup steps are attempted; incomplete allocation
cleanup explicitly quarantines the native reservation. During authorization
code exchange an exact pending flight is abortable by native revocation,
invalidation and shutdown. Cleanup runs once and late native proof cannot
issue a grant. Token exchange still uses immediate proof revalidation, not
a fresh interactive wait. No credential collection, new login controller,
public deployment or product settings change.


### Browser-only login feasibility and private runtime assembly (2026-11-30)

Actual approved AIO anonymous HTTPS GET requests, using the existing
independently confirmed SPKI, returned HTTP 200 for `/` and
`/auth/is_authenticated`. Only selected non-secret headers were inspected.
Both returned `Content-Security-Policy: frame-ancestors 'none'` and
`X-Frame-Options: SAMEORIGIN`; the latter request sent the designated
Gateway origin and received no Access-Control-Allow-Origin or
Access-Control-Allow-Credentials header. This does not prove every
product route's behavior, but the tested login-page framing and direct
cross-origin browser API path are not supported by the observed policy.
Do not strip CSP, alter CORS, expose cookies, replay credentials, or
substitute built-in public-API MCP/API keys. Product-supported delegated
native Web session establishment has not been demonstrated. An authorized
product documentation search was attempted and returned an internal tool
error; no conclusion that such a feature does not exist is asserted.
DEV DR Atlas has no human-visible DISPLAY/WAYLAND; reserved loopback port
18545 was free, public development endpoint HTTP503 with valid TLS.

`runtime_service.mjs` now assembles the existing private JS SDK OAuth/HTTP
service and fixed Rust execution backend. A trusted controller must be
supplied by the caller, report readiness before listener creation, and own
approval, native binding preparation and shutdown. There is no default
approval, login UI, dynamic module loading or public listener. Controller
readiness alone cannot issue an OAuth grant: native proof remains required
before code and again before token. Runtime children start only after
verified grant use. Service close is idempotent. Startup gate and actual
SDK synthetic owner runtime tests pass, as does the existing fixed actual
AIO anonymous pre-grant fixture using this assembly. No credentials
submitted and no public deployment. This is an integration candidate, not
an implemented user-facing login controller or final deployment decision.

E02/E03 remain unresolved under the existing browser-only, memory-only,
no SSH/VNC/terminal and no credential relay constraints. A normal supported
product-side native session handoff (if available) or an explicitly approved
trusted interactive host architecture must be established before real
P04-P08/P10. Neither scope-changing installation nor authentication/security
configuration change is authorized by this record. Do not continue adding
unrelated core fixtures to disguise this gating dependency.


### Browser connection consent implementation (2026-11-30)

The existing design's human web connection approval is implemented as an
optional component of the private runtime assembly, with no terminal code,
client installation, product credential field, or product authentication
change. The registered OAuth request is held in bounded memory for at most
120 seconds; the page submits only a one-use random request reference and
approve/cancel decision. Exact registered callback, origin, PKCE and scope
validation remain mandatory. The existing trusted controller's independent
approval and native final authentication/identity checks remain required
before an OAuth code, and native proof is rechecked before token issuance.
Consent alone does not confer product permission or authorize opening a
context if the trusted controller denies. No public service activation.

Actual SDK HTTP tests cover approval/cancel, replay, foreign origin,
request substitution, expiration/capacity, native proof denial and the
normal synthetic code/token/revoke sequence. The real fixed AIO anonymous
pre-grant fixture now uses the same browser consent route through the private
runtime assembly and confirms no code or Rust execution before native login.
The trusted browser-only product login handoff is still unimplemented;
this component is not a substitute for that handoff. No change to the
owner-approved architecture or any retired credential path.


### D05 native memory partition evidence (2026-11-30)

The existing Electron native binding now rejects a session before
navigation unless the runtime reports a nonpersistent partition and a
null storage path. Random per-binding partition names remain internal;
no profile import or product cookie access is added. The existing cleanup
sequence still attempts connection closure, storage and cache clearing
even if an earlier step fails. `--memory-session` exercises the exact
partition allocator and cleanup functions using only fictional non-secret
markers at a reserved `.invalid` origin (no network request). Two markers
are isolated, removing one does not remove the other, a new partition has
neither, and cleanup removes both. The same fixture opens two independent
read-only anonymous contexts against the previously approved AIO. Both
report nonpersistent memory partitions and protected API denial; closing
one does not close the other, and both subsequently reject proof after
closure. All nine checks passed. No product cookies were inspected, no
credentials submitted, no product settings changed. This is actual
Electron allocation/cleanup and anonymous DP evidence, not a full proof
of authenticated storage, memory forensics, swap/crash behavior, process
restart or actual logged-in user isolation. Those acceptance conditions
remain open. No alternative login mechanism or public service introduced.


### Native system candidate acceptance path (2026-11-30)

The two existing system read candidates are now callable only by the
trusted acceptance runner through an already verified native binding.
The account fingerprint stays inside the bound identity closure; fixed
operation IDs, actual browser build/identity checks and before/after
verification remain required. Only the recognized software version or
Dark Site boolean can be returned; native 403 remains FORBIDDEN and
identity loss or closure suppresses results. Neither candidate is promoted
or exposed through MCP. Targeted synthetic tests verify both projections,
denial, identity loss and delayed result rejection. The actual AIO
anonymous native-execution fixture verifies both candidate reads are
blocked before authentication; all eight checks passed. Positive
authenticated operation proof and UI comparison remain NOT_RUN. This
prepares P03 without asking the user to repeat individual operations.


### Native identity and shutdown race corrections

Overlapping initial identity proofs must agree on the first committed
identity fingerprint. A differing result terminally invalidates the
binding; a delayed result cannot revive it. The trusted Rust HTTP router
closes ledger admission before draining attached sessions and reports
shutdown success only when no reservation remains. Unattached pending
allocations are still the allocating owner's cleanup responsibility;
shutdown cannot attest their cleanup. Targeted identity tests 5/5 and
Rust router tests 4/4 passed using synthetic adapters and actual local SDK
transport. No new authentication method, actual DP grant or public service
is claimed.


### P06 native role acceptance integration

The existing designated read-only lab role evaluator is now connected to
the native binding through an explicit trusted acceptance-only flag for
the approved AIO and three existing designated account names. The
evaluator requires the exact bound identity fingerprint before and after
the read; closure or identity loss suppresses results. A private
coordinator accepts three separate bindings, verifies the administrator
reference first, then uses only the two admin-observed designated tenant
references for the reader and restricted tenant checks. The summary
contains no tenant identifiers or account fingerprint. No writes, new
role assignments, authentication handler or public MCP operation added.
Targeted tests cover the fixed evaluator, successful synthetic observations,
missing/invalid admin reference, duplicate bindings, identity changes and
closure. Actual anonymous AIO native runtime denies the role candidate
without an authenticated binding. Positive P06 metadata checks, actual
business-data scope and P04/P05 writes remain NOT_RUN. The normal user
login handoff remains unimplemented.


### P04/P05 native reversible chart acceptance candidate

The existing designated disposable Chart proof now has a shared private
action coordinator and an explicit trusted native acceptance adapter.
The latter is disabled by default, requires role-acceptance mode and the
previously designated lab AIO/admin or reader account, and cannot run
with a read-only native context. The acceptance batch requires explicit
disposable lab object designation and two distinct native bindings.
The exact test tenant is discovered from the native administrator's
existing role proof. Only the existing fixed Chart discovery, read,
validate-only, name-change, reader-denial and restore actions are used.
The evaluator verifies the bound account/scope and required role before
and after reads and immediately before and after writes. The batch
retains baseline comparison and conflict-safe reconciliation; interrupted
mutation is OUTCOME_UNKNOWN, not success or a reason to retry blindly.
No public MCP operation, credential handler or live product write was
added to the active runtime. Synthetic coordinator/evaluator tests 3/3
and existing Chromium chart regression 7/7 passed. Actual P04/P05,
disposable object existence, live native authorization, concurrent write
semantics and restored state remain NOT_RUN; no CAS or crash recovery
guarantee is claimed. Normal user-operated login remains unimplemented.

### P10 native MCP client callback compatibility

The development OAuth gateway previously accepted only HTTPS callback
configuration. The candidate now accepts administrator-configured port-free
HTTP loopback host/path templates (IPv4, IPv6 or localhost for client
compatibility). Default HTTPS-only behavior is unchanged. Only the port
may vary for the same explicitly configured and client-registered loopback
host/path; unapproved host/path, query, fragment and userinfo are rejected.
The token exchange remains bound to the exact authorization request URI,
client, resource and S256 PKCE. HTTP loopback callbacks do not enlarge the
MCP HTTP Origin allowlist. Prefer IP literals as described in RFC 8252
sections 7.3 and 8.3 (https://www.rfc-editor.org/rfc/rfc8252.html).
This is a client OAuth transport capability, not a product login mechanism.
No public deployment or actual external client qualification is implied.
