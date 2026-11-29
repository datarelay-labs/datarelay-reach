# Phase 1 read-only authentication probe

This dependency-free Python prototype uses installed curl, not a production architecture decision. It sends one fixed GET to the native authentication-status endpoint. It accepts no credential, never uses a cookie jar, never follows redirects, suppresses response bodies, and does not establish a session. Run on Linux with Python 3 and curl:

```sh
python3 -B -m poc.dp_probe --origin https://YOUR_APPROVED_DP
python3 -B -m poc.dp_probe --origin https://YOUR_APPROVED_DP --pin 'sha256//YOUR_VERIFIED_SPKI'
python3 -B -m unittest discover -s tests -v
```

D06 mode is only for an explicitly configured DP origin with independently verified public key. Do not reuse a pin from an untrusted network probe. HTTP 200 with authenticated=false is an unauthenticated baseline, not successful login. Normal login and session lifecycle remain unverified; no cookie import, password capture, authentication bypass, or generic API access is supported.

## Direct Local login experiment — retired

The actual AT Secu AIO attempt returned HTTP 401. Native root URL login
succeeds according to the operator, while a direct /home entry failed.
The product UI uses a client-side password transformation not implemented
by the direct HTTP experiment. Do not retry this tool with real credentials.
The historical Session class remains only for synthetic transport regression;
the CLI accepts only --preflight. No product key extraction or authentication
protocol emulation is planned for this PoC.

## Native browser surface preflight (credential-free)

Linux, Node.js, locked Playwright 1.63.0 and matching Chromium are required.
In poc/browser install the locked dependency with npm ci --ignore-scripts,
then use the matching Chromium installation. The probe starts a fresh headless
browser and inspects the native root-to-login surface, without filling fields
or submitting forms. The initial identifier stage requires the username field
and Next button, not a visible password field. Password field presence and
visibility are diagnostic only. It blocks cross-origin requests, non-GET/HEAD requests
and WebSockets. Only an independently verified SPKI pin may enable D06.
This is not a login service, an authenticated browser integration or a user
acceptance test.

```sh
cd poc/browser
npm ci --ignore-scripts
npm test
node surface_probe.mjs https://YOUR_APPROVED_DP 'sha256//YOUR_VERIFIED_SPKI'
```

Actual login must remain human-controlled in the normal product UI. A future
browser-backed gateway must use a trusted interactive browser surface without
collecting credentials or exporting cookies. DEV DR Atlas currently has no
graphical DISPLAY. No remote login UI has been deployed. Actual authenticated
API access and logout remain unverified.

## Synthetic browser session lifecycle

Run on a development Linux host with the locked Playwright dependency and
matching installed Chromium, using `cd poc/browser && npm run test:fixture`.
A random-port loopback-only synthetic HTTP server supplies fictional role and
tenant profiles. Independent nonpersistent Chromium contexts exercise native
cookie delivery, admin change/readback/restore, reader and cross-tenant
denials, logout, synthetic expiry, and fresh-context unauthenticated state.
No real DP, credentials, cookie export or production policy is involved.
This is browser feasibility evidence, not P02–P08 real DP acceptance or
proof of production memory-only browser storage. The routine policy tests
do not require Chromium; the fixture is registered as a separate nightly
integration scenario with explicit browser setup.

## Optional human-operated native GUI proof (experimental; actual login pending)

DEV DR Atlas effective sshd settings report X11Forwarding yes, X11UseLocalhost
yes and /usr/bin/xauth. A graphical SSH client is needed (Linux X server or
macOS XQuartz). A terminal-only mobile SSH client is insufficient. No new
listener, remote desktop service or SSH settings were installed or changed.
X11 forwarding from an actual operator client and headed browser launch remain
unverified.

In a trusted graphical SSH terminal (not an AI tool or recorded terminal),
confirm `test -n "$DISPLAY" && echo "DISPLAY available"`, then run:

```sh
cd /home/aella/stellar-cyber-isoc-mcp/poc/browser
node operator_ui_proof.mjs https://YOUR_APPROVED_DP 'sha256//YOUR_VERIFIED_SPKI'
```

The tool opens the actual DP root in a new graphical Chromium context. Use its
visible native login UI; no login field is filled, read or submitted by the
tool. After normal login press Enter in the terminal. Only full-auth status
and a fixed current-user read are checked. Then use the product's normal
current-session Logout and press Enter again. The tool prints only three
booleans and a generic error if needed, then closes its own browser and removes
its temporary workspace. No password/OTP is accepted, no cookie or raw user
record is exported. The browser temporary workspace is created in tmpfs;
D05 complete runtime storage isolation and egress behavior remain unverified.
This limited PoC is not an MCP gateway, SSO proof, same-user UI-equivalence
proof, or production login service. The operator must verify the browser is on
the approved DP and stop on unexpected redirects or certificate warnings.
Do not disable Chromium sandboxing or change SSH policy to make it work.

## Control-style server browser testing (default automation path)

Reference: datarelay-labs/datarelay-control main-v2 at
d909b32ae61360bf7a34490cfab0d2803cc2b193, e2e/playwright.config.ts,
e2e/package.json and e2e/README.md. Reuse its Playwright Test CLI pattern:
one worker, explicit projects, no automatic product retries and separate
local/live checks. Do not copy its broad certificate-ignore or trace settings.
No noVNC deployment was verified in that reference; do not claim it exists.

The locked @playwright/test and Playwright versions are both 1.63.0.
The default browser automation is headless on DEV DR Atlas, no X11/desktop
required. Existing Node policy and browser lifecycle tests remain separate.

```sh
cd poc/browser
npm ci --ignore-scripts
npm run test:cli:fixture
```

Explicitly authorized real lab test (operator/engineering executor only):

```sh
ISOC_TEST_ORIGIN=https://YOUR_APPROVED_DP \
ISOC_TEST_SPKI='sha256//YOUR_VERIFIED_SPKI' \
ISOC_TEST_IDENTIFIER=YOUR_DESIGNATED_LAB_IDENTIFIER \
npm run test:cli:dp
```

The identifier is used only for the Next stage, not to authenticate. No
password or OTP input is accepted; all non-GET/HEAD browser requests are
blocked. The live tests check root-to-login navigation, the native
unauthenticated status, protected current-user API denial, Next-to-Sign-In
transition, and an empty password field/disabled Sign In. The test asserts
zero attempted native Local credential submissions; other blocked non-read
requests are counted separately. Trace, screenshot, and video are disabled;
failure output is local, not a published artifact. Live authentication,
role-based operation tests and MCP session delegation are still NOT_RUN.

Actual login needs a trusted operator-controlled native UI; headless
Playwright alone cannot create a valid session without authentication.
The earlier graphical SSH proof remains optional, not a prerequisite for
ordinary CLI tests. The owner subsequently approved a temporary SSH-only noVNC handoff;
see the following operator procedure. No persistent remote desktop is deployed.

## Owner-approved temporary noVNC login proof

DEV DR Atlas dependencies: Ubuntu packages x11vnc, novnc, websockify,
Xvfb, xauth and dbus-run-session; locked Playwright and existing Chromium.
The launcher runs as the regular user with a private Xvfb display, Xauthority,
tmpfs workspace, and one authenticated VNC viewer. It verifies exact
loopback listeners owned by the launched processes. It never exposes a
public listener, changes SSH/firewall policy, starts a system service,
or asks for DP credentials. Clipboard exchange and recording are disabled.
VNC transport is protected by the SSH tunnel; VNC password is separate
and limited to eight characters, so use a fresh random eight-character
password. This is a trusted single development host PoC, not hardened
multi-user production isolation. Host root and the same OS account
remain trusted; complete D05 storage/egress proof is pending.

First create local port forwarding over the existing DEV DR Atlas SSH
connection (use the same SSH host/port/account as normal):
```sh
ssh -o ExitOnForwardFailure=yes -L 127.0.0.1:16080:127.0.0.1:16080 aella@YOUR_EXISTING_SSH_HOST
```
A Termius local forwarding profile can use local 16080 and remote
127.0.0.1:16080 on the existing saved DEV DR Atlas connection. Client support
is not verified. No XQuartz is required.

Inside the SSH terminal:
```sh
cd /home/aella/stellar-cyber-isoc-mcp/poc/browser
./private_novnc.sh https://YOUR_APPROVED_DP 'sha256//YOUR_VERIFIED_SPKI'
```

Set a **new temporary VNC password**, not a DP password, at the hidden
interactive prompt. Confirm creation if prompted. Wait for "Private noVNC
ready", open http://127.0.0.1:16080/vnc.html on the same client with the
SSH forwarding active, click Connect, and enter the temporary VNC password.
Use the real DP UI in the displayed browser to authenticate normally;
do not send credentials to the terminal or AI. After normal login, press
Enter in the SSH terminal for the fixed status/current-user proof. Then
use the native current-session Logout button and press Enter again.
Return only the final JSON booleans/error. This proof closes the browser
afterward and does not leave a reusable authenticated session.

The display, VNC and proxy terminate at proof completion or the bounded
20-minute limit; disconnect cleanup is best-effort. Do not leave the
terminal open unattended. Ctrl-C to cancel. No secret or raw account record
is returned. Existing unrelated processes are not stopped. The actual
operator connection and real DP login are still NOT_RUN.

Local transport smoke (no real DP, only synthetic temporary VNC password):
```sh
npm run test:novnc
```
Checks actual loopback bindings, RFB auth type, headed Chromium, noVNC
password prompt, successful synthetic VNC connection and visible canvas.
Confirm no owned listener or temporary workspace remains after exit.

### Interactive terminal regression (2026-11-29)

An actual operator attempt exposed a GNU timeout process-group error: the
original outer timeout moved the entire display stack out of the SSH
foreground group; the interactive Node readline stopped it on terminal input.
The old listeners were present but unresponsive. Keep Xvfb and the worker in
the SSH terminal group and use timeout --foreground around the bounded proof.
The 20-minute bound applies to the proof process after display readiness.
The launcher cleans owned resources after normal completion or failure;
disconnect and forced termination remain best-effort.

Synthetic regression with a real pseudo-terminal, no DP access:
```sh
printf 'fixture-ready\n' | script -q -e -c './private_novnc.sh --self-test-tty' /dev/null
```

## 버전별 조회 Catalog 및 UI/API 일치 PoC

기존 사용자 로그인/조회/로그아웃 증거는 보존한다. 새 PoC는
`operation_catalog.json`에 등록된 두 GET operation만 실행한다.
실제 AIO의 `/auth/build_hash` 응답 값의 SHA-256 지문을 비교하고,
잘못된 빌드 또는 대상은 거절한다. 조회는 브라우저 내부에서 수행하며
응답 크기와 요청 제한시간을 적용하고, 원본 계정 데이터나 쿠키는
출력하지 않는다. 이는 PoC 전용 Catalog이며 일반 MCP tool은 아니다.

기존 noVNC 실행 명령은 동일하다. 정상 로그인 뒤 계정/프로필 화면에서
실제 표시되는 정확한 username 또는 email을 확인한다. 터미널의 질문에는 UI에 표시된 사용자 이름 또는 이메일 하나만 입력한다. 필드 이름이나 user_id는 필요하지 않다.
표시용 별칭을 실제 계정 ID라고 가정하지 않는다. 비밀번호, OTP, 세션
값은 입력하지 않는다. API 결과와의 정확한 일치 여부만 출력한다.
이후 정상 로그아웃 후 Enter를 누르면 인증 해제 및 보호 API 거절을
함께 검증한다. 실제 UI에서 정확한 계정 ID를 확인할 수 없으면 중단하고
그 사실을 보고한다. 역할/테넌트/업무 데이터의 동일성은 별도 검증이다.

새 출력은 기존 로그인·조회·로그아웃 booleans 외에
`ui_identity_match`와 `post_logout_read_denied`를 포함한다.
실제 AIO에서 새 Catalog의 빌드 확인 및 비인증 거절은 PASS.
인증 후 비교 및 로그아웃 후 거절은 아직 실행되지 않았다.
개인 환경설정 API는 조사 후보일 뿐이고 Catalog에 등록하지 않았다.

### 다음 인증 세션에서 함께 수행할 개인 환경설정 조회 후보

기존 사용자 식별자 비교가 성공하면 선택적으로 본인 UI 환경설정의
정확한 시간대(IANA 값)와 언어 코드가 API 응답과 일치하는지 확인한다.
확인할 수 없으면 Enter로 건너뛴다. 비교 결과만 출력하며 비밀번호,
OTP, 원본 사용자 데이터는 입력하거나 출력하지 않는다.
이 조회는 PoC 후보 검증이며, 검증된 operation_catalog.json에는
등록하지 않는다. 제품의 기본값 응답도 가능하므로 저장된 설정의 존재를
입증하지 않는다. 실제 설정 변경은 수행하지 않는다.

### 사용자 식별자 입력 개선 (2026-11-29)

로그인 후 `UI username or email (e.g. admin; Enter to skip):` 질문에는
`admin`처럼 사용자 이름 하나 또는 이메일 하나만 입력한다. 슬래시로
구분된 여러 값은 다시 입력하도록 안내한다. 사용자 이름과 이메일은
제품 API의 실제 name/email 값과 정확히 비교한다. Enter 또는 잘못된
입력 3회는 비교만 건너뛰고 현재 사용자 조회와 정상 로그아웃 검증을
계속한다. 비교 실패 및 미실행은 성공으로 계산하지 않는다.
원본 식별자는 출력하지 않는다. 조회 오류가 발생해도 정상 로그아웃
단계로 진행한다.

로그아웃 검증은 특정 로그인 입력창 표시 여부 대신 Native 인증 상태와 보호 API의 401/403 응답을 사용한다. 최대 3회 읽기 관찰만 수행하며 로그인·로그아웃 요청을 재실행하지 않는다. `logout_check`에 PASS, STILL_AUTHENTICATED, STATUS_UNAVAILABLE, DENIAL_CHECK_UNAVAILABLE 또는 PROTECTED_READ_NOT_DENIED를 표시한다. 실제 인증 해제와 보호 API 거절을 별도 판정한다. 시간대/언어 불일치는 조회 실패가 아니며 정확한 UI 값의 비교는 미완료로 남긴다.

## P10 local MCP SDK protocol-only fixture

```sh
cd poc/mcp
npm ci --ignore-scripts --no-audit --no-fund
npm test
```

The pinned MCP SDK starts a separate stdio server process and exercises
the actual SDK handshake, listTools and callTool. All responses explicitly
carry fixture=true. The synthetic-active startup flag is only for this
isolated fixture; there is no real authentication or DP network access.
No credential, API key, target, arbitrary path or header input is accepted.
This is not a product MCP server, remote transport, real role proof, or
a demonstration that ChatGPT/Claude is connected. The SDK low-level API
is a protocol experiment, not a final architecture choice.

## Owner-minimized one-login SDK batch

Use the existing authorized SSH local-forwarding noVNC procedure and the
same approved DP origin/pin, adding `--batch`:

```sh
./private_novnc.sh --batch https://YOUR_APPROVED_DP 'sha256//YOUR_VERIFIED_SPKI'
```

Prerequisite: npm ci --ignore-scripts has been completed in both poc/browser
and poc/mcp. Set a separate temporary VNC password and use the native UI to
sign in. Press Enter once in the existing SSH terminal after login.
No username/email, timezone, language or further logout input is needed.
The runner uses an in-process MCP SDK client/server pair with the same
native browser context, executes fixed read-only tools, rejects unknown
operations and invalid arguments, then attempts the fixed native current
session logout once (no clear-all option). It observes native status and
protected read denial, and tests subsequent MCP read denial. The logout
request uses the previously identified native route and body; its actual
execution is not yet verified. A failed or uncertain logout is not replayed
or deemed successful merely because the browser closes. Report only final
sanitized JSON. No network MCP listener, browser remote debug endpoint or
cookie export is introduced. Actual ChatGPT/Claude client connection is
not established. The old manual proof remains available.

This batch is a P08/P10 feasibility slice, not P04-P06 write/role/scope
acceptance. Actual lab writes need an identified disposable object and
an exact reversible contract; read-only and scoped users must be
designated with existing native permissions, no new accounts or ACL changes
unless separately approved. Do not provide credentials to AI.

### Streamable HTTP transport proof

```sh
cd poc/mcp
node --test http_transport.test.mjs
```

The test creates an ephemeral loopback listener and tears it down.
Only disposable synthetic connection credentials exist in process
memory. The SDK establishes two distinct sessions, and the fixture
requires the correct connection binding on each request, checks
Host/Origin/path, and denies a terminated session. No real DP session,
external endpoint, OAuth provider or permanent service is involved.
Do not deploy or expose this test fixture.

## Designated lab role/tenant metadata batch

The owner reported the requested test accounts and tenants were created.
The proof assumes exactly the earlier requested names:
admin (root/Super Admin), mcp-reader (root/User), mcp-tenant
(tenant/User), MCP-Test-A and MCP-Test-B. If names or profiles differ,
do not substitute another account silently; report the mismatch.

Use the approved SSH-only noVNC launcher with `--roles` and the existing
approved DP origin and SPKI. One launcher, three independent browser
contexts; sign in normally to each named account as prompted, press
Enter once after each login. The script automatically checks the
account and actual native scope/profile metadata, projected tenant
list and exact admin-confirmed tenant A/B metadata GET, then logs out
the current session and checks denial before closing its context.
No password/OTP or tenant identifier is requested in the terminal.
Return the final JSON only. The admin-confirmed tenant IDs stay in
process memory, never appear in the report. No other tenant detail
requests, no setting writes except current-session logout.

This is a candidate read-only native metadata proof. List omission
alone is not denial; actual detail 403/404 is counted separately, with
admin existence and own tenant success required. Native products may
allow tenant metadata even if event/case data is restricted; record
actual results rather than claiming all scope enforcement. P04/P05
write/restore/denial and P06 business-data scope are explicitly NOT_RUN.
The candidate is not a callable MCP catalog entry. Actual lab role
batch remains unexecuted until the designated accounts sign in.

### Native Local privilege profile correction

The real owner run confirmed all three native identities/scopes and logout/denial, but the prior assumed top-level profile field/display label failed for all three. Actual deployed Local login/controller/rank source identifies `profile_info.name` and internal built-in names `super_admin` / `user`. Compare the exact native field; only enumerated built-in names or OTHER/UNAVAILABLE are reported. A mismatched profile remains a failed privilege check, not a grant. The read-only candidate independently observes designated tenant metadata when identity and scope match; a profile mismatch or denied list no longer suppresses known-target read evidence, and summary PASS still requires matching privileges. No writes. Real corrected role/tenant proof remains NOT_RUN.

## Combined actual role and disposable chart candidate

Owner has approved ordinary lab chart testing and created the three
accounts/two tenants. Before the new `--roles-chart` run, owner creates
one **disposable, unused, custom chart** named exactly `MCP-Test-Chart`
in `MCP-Test-A`. Do not attach it to any dashboard, report, rule or other
object. Leave both temporary names `MCP-Test-Chart-Renamed` and
`MCP-Test-Chart-Denied` unused. Do not edit the fixture concurrently.
Do not designate a real chart by renaming it to the test name.
Use the same approved SSH-only noVNC procedure and origin/pin as before,
with `--roles-chart`; login once per prompted account (admin, mcp-reader,
mcp-tenant), press Enter after each. No further terminal inputs are needed.
Admin context is retained only through the reader test, then both sessions
log out; tenant session follows. The old `--roles` mode stays read-only
apart from logout.

This is explicitly a first controlled trial of the actual chart update
contract on the disposable chart, **not yet a verified MCP operation**.
The deployed controller has a chart validate_only branch that does not
call persistence; the model permits name-only PUT, and body cust_id can
signal a move, so the body is exactly {name} and tenant is fixed in query.
Downstream update preservation is not yet proven. Recheck exact product
build, native account, scope and built-in profile on each step. Admin
confirms test tenant and unique chart; reject known usage references and
temporary-name collisions. Read both accounts, compare canonical content
fingerprints (exclude name/audit changes and role-dependent permissions
for cross-role comparisons; preserve admin permission fingerprint).
Verify dry-run state unchanged, rename, reader's same name-update
operation denied with 403 and still-authenticated read, state unchanged,
then restore and verify. Only known changed states are automatically
restored; no blind overwrite or retry. If state has unexpected content,
session is lost, or process is interrupted, original state may require
manual recovery of the disposable object. The test does not provide
atomic compare-and-swap; no concurrent edits. All output is sanitized
status only; identifiers/hashes remain in memory. No ACL/body tenant
changes, arbitrary API path, creation/deletion or shared objects.
No product writes have been performed by this development turn.
Actual test execution requires the owner-designated chart and native
logins. P06 business-data scope, MFA/SSO, expiry/restart, full TLS
enforcement and external AI client remain separate gates.

### Shared read Gateway candidate

The native in-process MCP proof and the loopback HTTP SDK fixture share
`read_gateway.mjs` and `createReadMcpServer`. The four tools are
auth_status, search_operations, describe_operation and execute_operation;
only auth.status and user.current are discoverable, with poc-only
verification labels. Each core is constructed with a trusted adapter
and closes independently. It keeps a bounded sanitized audit ring,
rejects concurrent calls and rejects reuse after observed expiry or
closure. This is a PoC, not a deployable Gateway: the HTTP adapter is
synthetic, identity continuity across an unobserved account switch is
unproven, and external client authentication, trusted login initiation,
actual natural expiry/restart, full TLS enforcement and live write
authorization remain incomplete. No new operator login is required for
this change.

### Personal graphical Linux stdio candidate (not release-ready)

Run `poc/mcp/setup-personal.sh` as a non-root development user on
Linux with Node 22+ and existing Chromium system dependencies.
The script installs locked Node packages and the pinned Playwright browser;
it does not configure a service, certificate trust, OS permissions or firewall.
For a trusted local stdio client on a graphical Linux desktop, its
operator-selected command is `poc/mcp/launch-personal.sh HTTPS_ORIGIN USERNAME`.
Only a normal-trust HTTPS DP is accepted. No password, pin exception,
arbitrary URL, target switching or browser remote-debugging port is exposed.
Use the visible native DP login browser. `authenticate` gives instructions
only; `logout` closes the local binding and attempts current-session
native logout once, with a sanitized verification result. Closing the
client/browser also attempts cleanup; forced termination or closed browser
can prevent native logout. A new process requires a new native login.
The fixed account name, user ID and scope fingerprint are checked
inside the trusted adapter and not exposed to MCP. Observed expiry or
identity change invalidates the binding; an unobserved same-account
re-login between requests is not proven distinguishable.
Normal TLS trust was tested against the approved AIO and rejected its
self-signed certificate; the entrypoint failed closed and removed its
tmpfs directory. Do not disable certificate verification. The approved
D06 strict per-origin exception is not yet implemented in this entrypoint.
No successful authenticated graphical launch or real ChatGPT/Claude
connection yet. The stdio SDK child tests use synthetic adapters.
The remote/headless Linux server and private tunnel deployment remain
open; this local graphical candidate does not replace them.

### Catalog discovery and activation boundary

`poc/mcp/discovered_catalog.json` records only private development
route metadata from the approved 7.0.0 build. It is not a supported
API list or executable registry. Custom IDS management remains
unresolved. `catalog_registry.mjs` validates discovery metadata and
derives the two fixed PoC-only executable entries from the existing
version-bound read catalog. The SDK schema and read core consume the
same list. Discovery entries cannot be described or executed through
MCP, even when guessed by ID. Promotion requires actual native
contract/role/scope and safety evidence and reviewed adapter changes.
No raw product source or customer data is included.

Self-signed certificate support is mandatory under D06, not a future optional feature. The existing noVNC proof supports the approved SPKI exception, but is not full strict pin enforcement. The personal stdio candidate must not be treated as complete until D06's positive and negative runtime tests pass. Do not use global certificate verification bypass or install trust anchors silently.

### D06 certificate policy candidate and lifecycle deadlines

`poc/cert-verify/verifier.mjs` is a dependency-free offline evaluation of
a possible browser-native certificate verification callback, not a live
certificate adapter. Tests use locally generated certificates and simulated
verification callback arguments. Exact origin and port enforcement must be
integrated separately, and real browser verification, caching, all relevant
certificate errors and both positive/negative TLS cases must be verified.
The optional Electron binary installer failed with Illegal instruction
on DEV DR Atlas; Electron is not a project dependency. No credential or
real AIO request was involved. Do not silently replace the existing browser
runtime, lower TLS verification, or claim D06 PASS.

Read Gateway calls have a trusted 30-second overall deadline; the deadline
closes the binding, discards late results and requires a new trusted session.
The lifecycle logout tool returns OUTCOME_UNKNOWN after its trusted 60-second
deadline; it cannot guarantee remote logout or cancel an already dispatched
request. Duplicate calls reuse the outcome rather than issue another logout.
The bounded audit contains sanitized UTC time and duration.

### SSH-only personal Gateway transport candidate

For a trusted operator on a graphical Linux desktop, the previous stdio
launch is unchanged. The new `poc/browser/private_novnc.sh --gateway
HTTPS_ORIGIN USERNAME` mode uses the existing temporary SSH-only noVNC
transport, launches the personal Gateway with `--socket`, and prints the
private Unix socket path to the operator's terminal. It does not accept
a pin argument yet: the browser still requires normal certificate trust.
**Do not run this mode on the self-signed AIO until D06 is implemented.**

A trusted local stdio MCP client under the same Linux UID can execute
`node /absolute/repo/poc/mcp/attach_private.mjs /dev/shm/.../mcp.sock`;
a remote stdio client may run that exact command through an existing
authorized SSH account. The bridge accepts only an exact owned socket
inside its private tmpfs workspace, not arbitrary sockets or TCP
destinations. No DP password, cookie, session ID, new TCP listener or
public MCP URL is exposed. The socket permits one client, denies a
second connection and never reattaches after disconnect. The existing
operator terminal and private display remain required; closing the
client triggers binding closure and best-effort current-session logout.
The local OS account is the trust boundary, not isolation from another
process with the same UID or root. The wrapper's 20-minute limit still
applies; forced termination can prevent native logout. Local cleanup
does not prove remote revocation.

Verified a real MCP SDK child through the socket with a synthetic
anonymous adapter, second-peer denial, disconnect and removal; actual
noVNC transport/TTY self-test PASS. Real SSH client, authenticated
native Gateway through this path, D06 support, ChatGPT/Claude app
connection, and remote HTTP/OAuth remain NOT_RUN. This is a PoC
transport, not a deployed service or completed personal product.

### Private Streamable HTTP transport boundary

`private_http.mjs` separates the loopback SDK transport from its
caller-provided authorization validator and isolated DP binding factory.
No real OAuth implementation, real DP browser factory, login handoff
service or public URL is included. The validator must enforce issuer,
audience/resource, expiration, scope and connection ownership and must
not log raw credentials. Trusted factory/validator/disposal lifecycle
deadlines and revocation-driven session disposal remain integration work.
Use `node --test private_http.test.mjs` to test the synthetic SDK path.
The existing documentation MCP deployment is a reference for remote
OAuth/HTTPS only; do not reuse its live state or persist DP sessions.

## Single-operator remote development Gateway

Development resource: `https://dp.isoc.ooo/mcp` on DEV DR Atlas.
This is a bounded PoC (not release-ready) for one authorized AI
connection and one DP. Install the official pinned Electron runtime
with `poc/cert-verify/setup-runtime.sh` (optional verified local release
archive argument); setup and actual certificate/native SDK fixture
were verified on DEV DR Atlas. Existing locked Node dependencies are
installed with `poc/mcp/setup-personal.sh`. The runtime fixture script
`poc/cert-verify/run-runtime-fixture.sh` defaults to local generated
certificates; `--real-targets` explicitly checks only the approved
AIO and public dev ingress without credentials.

For the real operator trial, use the existing trusted Termius SSH
local tunnel (127.0.0.1:16080 -> DEV DR Atlas 127.0.0.1:16080),
open an interactive SSH terminal as the regular development user,
and run:

```bash
cd /home/aella/stellar-cyber-isoc-mcp/poc/browser
./private_novnc.sh --remote-gateway \
  https://remote.isoc.ooo:6002 \
  'sha256//S/tCRfR+wX9Nb97J9qu/TbEC1lcyWws9sH98AzwMQgg=' admin
```

Set the separate temporary VNC password as prompted. The Gateway
binds only 127.0.0.1:18545, not a public port; the dedicated HTTPS
vhost must route only the MCP and OAuth paths to it. The Gateway
prints its short-lived one-time enrollment code **only in the trusted
operator terminal**. Add a new custom MCP connection in ChatGPT using
the resource URL and OAuth (DCR, public client). Enter the enrollment
code only on the HTTPS consent page, never in AI chat. Then open
`http://127.0.0.1:16080/vnc.html` via the existing tunnel and sign
into the displayed native DP UI as the configured account. Password
and any OTP remain entirely in that native UI. Ask the connected
client to run auth_status and execute_operation user.current. Do not
send credentials, authorization codes, bearer tokens or raw user
data in evidence. Return only the sanitized status. Ctrl+C ends the
trial; the wrapper enforces 20 minutes. Closing the product window
revokes the connection. DP session cleanup is best-effort; forced
termination can prevent upstream logout. No reconnect across process
restart. Register one client at a time: do not try ChatGPT and Claude
simultaneously in the single-operator candidate. Claude callback is
allowlisted but actual client behavior has not been verified.

Current evidence: actual local SDK + OAuth/consent + strict-pinned
Electron + real anonymous AIO PASS. No actual remote client or
authenticated user read in this new path yet; the interactive
operator launcher was not executed by AI or automated with a fake TTY.
Only auth.status/user.current are callable PoC reads; all business
candidates remain unavailable until verified. D06 now has actual
native runtime positive/negative proof; full production security,
permission and release gates remain incomplete.

### DEV DR Atlas ingress activation (2026-11-29)

The dedicated vhost `deploy/dev/dp.isoc.ooo.conf` is deployed at
`/etc/nginx/sites-available/dp.isoc.ooo`. Exact MCP/OAuth protocol
routes only are proxied to loopback 127.0.0.1:18545; all other HTTPS
paths are 404. With no operator-launched Gateway the protocol paths
return 503. Do not run a different service on that reserved local
port; the development OS account/host remains a trusted boundary.
No public DP login proxy, VNC port or persistent service was added.
The dedicated access log is disabled, error log is critical-only,
and request bodies are bounded. Existing ACME webroot remains.
Rollback: restore the saved dedicated vhost
`/etc/nginx/sites-available/dp.isoc.ooo.before-gateway` after checking
its expected contents, validate Nginx configuration, then reload.
Do not change other virtual hosts.

Public HTTPS validation used a temporary actual SDK OAuth/HTTP
backend with a deny-all approval callback and a factory that cannot
allocate a native DP binding. Verified protected-resource metadata,
matching issuer and RFC 9207 indicator, anonymous 401 with
WWW-Authenticate metadata link, foreign Origin 403, unknown DP API
404, and 503 after the temporary backend was stopped. Existing
local vhost responses before/after unchanged (parser 200,
exporter 200, browser 502 pre-existing). No live DP session.
Actual one-operator launch, real ChatGPT/Claude registration,
native authenticated read and logout remain operator acceptance work.
The 20-minute on-demand development trial is not an always-on
centralized service; restart requires fresh OAuth registration.

Operator trial clarification: noVNC is only the private native DP display, not the MCP consent page. Do not open it until the terminal prints 'Native DP login window ready'. First finish ChatGPT OAuth enrollment with the freshly issued code. If a code was exposed, terminate the trial and start a new one. Browser consent regression covers actual form submission and callback request with a synthetic client. The SSH/noVNC launcher is a development-only trial, not the target customer onboarding experience.
