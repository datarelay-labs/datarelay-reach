# Phase 1 — Technical PoC Plan

D09 service acceptance adds trusted user DP selection, native account verification, 10 independent concurrent users across same/mixed DPs, capacity and 30-minute idle/native expiry. Existing reference PoC and single-owner launcher fixture are evidence only; actual service acceptance is NOT_RUN. No repeat Steel qualification.

**Current disposition:** historical PoC evidence below; interactive SSH/VNC, terminal-code enrollment and private socket launchers are retired. Do not execute historical instructions. Continue with trusted web authentication under DESIGN/PRODUCT_SPEC. Historical passes do not constitute current product acceptance.

## Priority feasibility slice (D08; runtime selected by owner Revision 12)

Actual two-run reference evidence: [2026-12-02 real DP PoC](evidence/2026-12-02-steel-real-dp-poc.md). Real login/MFA, hand-back, authenticated Playwright read/control, capture and logout passed; server-side document embedding passed, client binary delivery failed, template/render not run, filter partial. Direct Playwright is selected now; no further Steel qualification prerequisite. B02 must be revalidated against the implemented product, B03 and B04 remain independent implementation/acceptance obligations. Historical synthetic and real-reference results are not product acceptance.
B01: pinned Playwright native runtime in isolated synthetic fixture: accessibility snapshot, click and changed visible state, viewport and element capture at device scale; record dimensions/bytes/hash.
B02: native user completes normal trusted web sign-in to the authorized lab DP; verify same user/session; AI navigates Alert list, detail, Case, associated Alert/Timeline, capture permitted view, then normal logout. No credential relay or prior retired SSH/VNC.
B03: use a small synthetic PNG first to test the original binary route into ChatGPT/Claude authoring environments. Then actual authorized DP PNG of report-quality resolution: original file available in each client, generate PPTX and DOCX, extract embedded bytes and compare SHA-256; no manual copying for acceptance. MCP image preview or raw Base64 is insufficient.
B04: repeat within native role/tenant scope, verify stale and foreign references, high-risk effect denial, logout/expiry cleanup, TLS/destination and resource limits. Do not change real product state during the minimal read-only slice.

2026-12-02 earlier evidence (synthetic only; superseded for reference login/control by the linked real-DP runs): existing Chromium/Playwright 1.63.0 executed on development host. Accessibility snapshot and click showed synthetic Alert A-1; full PNG 360x180, 5197 bytes, SHA-256 43433181d4761b6a047d3b945ed77766ec8cd5e6b8c165e1fb149e40b8869488; DataRelay download returned Base64. Earlier credential-free Playwright fixture verified viewport and element capture at 2x (1600x1200 / 640x240). Separate compact 160x90 PNG 342 bytes, SHA-256 a81f53ec672cc843434cd0d5aa6c8d0c37f4f1818929b8a29bddfba36e3d1f55 was reconstructed via assistant transcription (first attempt hash mismatch, second exact) and embedded unchanged in local ChatGPT PPTX/DOCX; archive media hashes and renders checked. This proves byte-preserving document embedding, not automatic artifact materialization, product MCP support or live DP capture. No real account used. Development MCP probe HTTP 503, TLS valid; root/login 404; trusted native controller not ready. B02, automatic B03, actual Claude and B04 remain NOT_RUN/BLOCKED as applicable. No customer data in this evidence. Proceed with minimal missing controller/transfer implementation via Claude/Codex; user participation only at a verified trusted login surface.

## 1. 가설 및 현재 증거

상태: PoC 진행 중. 실제 Native UI 로그인·현재 사용자 조회·로그아웃은 Owner가 실행한 PoC에서 확인했다. MCP Gateway와 일반 업무 API 권한은 미검증. 최초 대상은 D03에서 확정한 기존 AT Secu AIO 7.0.0.

목표: 정상 사용자 로그인 세션으로 제품의 기존 웹 기능을 AI Gateway에서 안전하게 호출할 수 있는지 실제 환경에서 입증한다. 이 단계는 전체 제품 구현이나 운영 설정 변경이 아니다.

Owner 차터에 보고된 AT Secu AIO 7.0.0 조사: Node.js/Express/TypeScript, Passport.js, express-session, MongoDB Session Store, Internal API `/api`, Public API `/connect/api/v1`. 생성 라우트 등록 수는 각각 648/294로 보고되었으나 고유 API 개수·활성화·실제 권한은 미검증이다. 레거시와 Proxy route도 별도 존재한다고 보고되었다. 소스 경로와 원본 스키마는 승인된 비공개 조사 자료에서만 참조하며 외부 공개하지 않는다. 초기 라우트 메타데이터 및 제품 빌드는 실제 조사로 확인했다. 상세 증거와 실패 이력은 docs/evidence/2026-11-29-bootstrap-poc.md 및 ACTIVE Issue #2 참조.

## 2. 사전 조건

- D01 저장소와 D03 PoC 대상은 확정 완료. Public 저장소 확인, 실제 AIO 7.0.0 빌드·대상 주소·제품 UI 접근·테스트 데이터/계정 준비가 필요하다.
- Admin·Read-only 테스트 계정 및 제한된 스코프 테스트 계정 확보(실제 제품이 지원하는 권한 기준). 정상 로그인 및 필요한 MFA/SSO는 사용자가 신뢰된 UI로 수행. 자격증명은 문서·채팅·Git·작업 로그에 기록하지 않음.
- 테스트 변경 범위와 원복 방법 사전 정의. 비운영 테스트 데이터만 사용. 시스템 초기화·업그레이드·삭제·외부 차단 등은 PoC 실행 대상에서 제외.
- 기존 ISOC MCP/DRLink를 승인된 읽기 조사에 사용 가능. SSH나 DB 접근을 제품 로그인 인증의 대체 또는 API 권한 실패의 우회 수단으로 사용하지 않는다.

공식 문서 조회는 Owner가 지정한 기존 ISOC MCP 경로 `/var/lib/drlink-mcp/stellar-docs`, `./stellar_docs.py fetch "<문서 URL>"`, 공식 문서 시작점 `https://docs.stellarcyber.ai/7.1.xs/Home.htm`을 이용하는 기존 절차를 따른다. 이 명령의 현재 설치 상태는 미확인이다. 7.1 문서 설명과 7.0.0 실동작을 분리하여 기록한다.

## 3. 순차 검증

| ID | 실행 | 통과 증거 |
|---|---|---|
| P01 | 실제 빌드/정상 UI의 로그인 및 API 흐름을 승인된 방법으로 조사 | 정확한 버전, 인증 유형, 요청 계약; 소스 라우트와 실제 관찰 API를 구분 |
| P02 | Local 계정의 정상 로그인, 필요한 CSRF/쿠키 상태 확인 | AI와 비밀 저장소 분리, 정상 세션으로 제품 조회 성공 |
| P03 | 동일 사용자의 UI 조회와 Adapter 후보 조회 비교 | 같은 대상·필터에서 데이터/권한 의미 일치, API Key 미사용 |
| P04 | Admin으로 가역적 대표 설정 변경 | 변경 전/후 상태 및 원복 확인, 제품에서 실제 반영 |
| P05 | Read-only로 동일 조회 및 변경 요청 검증 | 허용된 조회 성공, 변경 거절 및 제품 상태 불변 |
| P06 | 제한된 User/Tenant/Org Scope 검증 | 자신의 범위 성공, 타 범위 비노출/거절; 실제 계정 구조 확인 |
| P07 | 실제 지원 MFA/SSO 인증 경로 | 정상 challenge/redirect 및 사용자 완료, 우회 없음; 환경에 없는 방식은 NOT_RUN |
| P08 | 로그인 만료·로그아웃·재인증 | 만료 감지, 기존 세션 무효화 범위 확인, 재로그인 정상; Gateway 프로세스 재시작 후 DP 세션 미복구 및 정상 재로그인 |
| P09 | TLS/대상 제한·비밀 제거·미검증 operation 차단 | 기본 검증 및 D06 DP별 예외, 올바른 공개키 연결 성공/다른 공개키 차단, 기타 통제 fixture 및 안전한 Lab 검증. |
| P10 | Linux 서버 기반 개인 설치형의 실제 Client 연결 가능성 및 기존 코드 재사용 검토 | ChatGPT/Claude 지원 transport, 신뢰된 로그인 경로, 운영 환경 요구 기록 |

실행 순서: P01~03 성공 후 P04~06 진행; P07~10으로 인증/보안/연결 리스크를 확인한다. 사용자의 정상 인증이 불가능하면 해당 방식에 대해 실패 원인을 기록하고 정식 지원으로 표시하지 않는다. 제품 Native Authorization 결함이 발견되면 해당 operation 등록 중단 및 보안 보고; 더 높은 권한/SSH/DB로 대체하지 않는다.

## 4. 결과 기록 형식

검증 ID / 제품 버전·빌드 / 날짜 / 대상 별칭 / 계정 역할(비밀 제외) / 기대 / 실제 / UI 비교 / 상태 변경 및 정리 / 증적 위치 / PASS·FAIL·BLOCKED·NOT_RUN / 결함 및 다음 조치.

PASS는 실제 성공/거절/상태의 증거가 있어야 한다. 소스 코드 존재나 mock HTTP 성공은 AIO 실증 PASS가 아니다. 결과에는 원본 인증정보·전체 고객 로그·비공개 제품 소스가 포함되지 않는다.

## 5. PoC 종료 게이트

핵심 성공: 정상 세션 조회/변경, 제품 인가 일치, 비밀 미노출, 만료 처리, 실제 MCP 접속 경로의 실현 가능성. MFA/SSO 검증 환경의 부재는 지원 완료로 계산하지 않으며 미검증 기능의 처리는 Owner가 결정한다. 보안 경계가 충족되지 않으면 해당 기능을 제공하지 않는다. 핵심 가설 실패 시 원인 및 정상적으로 가능한 대안만 제시하고 설계를 재검토한다.

PoC 후 최소 설계 확정: 언어/SDK, 로그인 UX, transport, 메모리 세션 관리 구현, Catalog 형식·검증 절차, 버전 호환 전략, 중앙형 접속 인증/격리. 기존 Rust 코드 재사용/직접 구현의 비용·적합성을 실제 결과로 평가한다. 임의로 전체 플랫폼을 설계하거나 업무 엔진을 추가하지 않는다.

## 6. 현재 검증 범위 (2026-11-29)

- P02: Owner가 정상 제품 UI에서 인증하고 동일한 브라우저 세션으로 현재 사용자 조회에 성공했다. 실제 PoC 증거이며 전체 MCP 인수 테스트가 아니다.
- P03: 버전별 조회 Catalog와 UI 계정 식별자 일치 검증 도구 구현. 실제 UI/API 비교는 다음 사용자 세션에서 검증한다.
- P08: 실제 UI 로그아웃 확인 완료. 새 Catalog를 통한 로그아웃 후 보호 API 거절, 자연 만료, 재인증, 재시작 이후 상태는 별도 검증한다.
- P04/P05: 사용자 개인 설정 API는 가역적 설정 후보일 뿐이며 관리자 전용 인가와 동일 operation의 읽기 전용 거절을 아직 입증할 수 없다. 변경·원복 계약 및 적합한 역할별 테스트 대상이 확정되기 전 쓰기 금지.

## 7. 직접 실행 증거 및 남은 실제 환경 조건

- P03: 실제 UI 계정 식별자와 버전별 현재 사용자 조회 일치 확인 완료(Owner 실행, ab4179b). 개인 환경설정 조회 성공, 입력한 시간대와 언어 값은 불일치. 전체 업무 데이터/권한 범위 일치는 미완료.
- P08: 이전 실제 Native 로그아웃 성공 증거는 유지한다. 후속 검증의 로그아웃 관찰 미완료는 실제 제품 결함으로 단정하지 않는다.
- P09: 실제 자체 서명 DP에 다른 SPKI를 지정한 Chromium preflight 실패(예상된 거절), 정상 pin 성공 증거는 이전 실행에 존재. Chromium의 SPKI 예외 옵션은 일반적인 유효 인증서에 대한 강제 pinning 계약과 같지 않다. 최종 transport의 모든 연결에 대한 pin 강제, egress 및 메모리 저장 통제는 아직 검증되지 않았다.
- P10: 고정 @modelcontextprotocol/sdk 1.32.2로 Linux stdio 프로토콜 실험 구현. 실제 SDK Client가 별도 자식 Server 프로세스를 시작하여 initialize/listTools/callTool 및 입력 거절을 검증했다. 합성 세션 전용이며 실제 DP 세션·ChatGPT/Claude Client 연결 또는 최종 transport 결정은 아니다.
- Owner는 반복 테스트를 직접 수행하지 않고 AI가 남은 구현/검증을 맡도록 요청했다. 이미 확보한 실제 증거는 재사용하고, 자체 수행 가능한 작업을 먼저 진행한다. 마지막 인증 브라우저가 종료되었으므로 현재 이용할 수 있는 승인된 실제 DP 세션은 없다. 새로운 비밀 조회/세션 탈취/권한 변경 없이 실제 P04~P08 검증을 수행하려면 정상 인증이 가능한 지정 계정과 테스트 대상이 필요하다. 합성 결과를 실제 성공으로 승격하지 않는다. 새로운 사용자 테스트 요청은 불가피한 실제 환경 조건을 제외하고 하지 않는다.

- Owner-minimized batch: a separate `--batch` launcher uses the approved
  noVNC surface for human native login, then automatically runs the actual
  in-process SDK client against fixed read-only operations in that browser,
  tests invalid/unregistered operation rejection, attempts native
  current-session logout once and verifies native and MCP read denial.
  No network listener or secret export. SDK tests 4/4, browser policy 19/19,
  synthetic Chromium CLI 3/3 PASS. Real batch and logout POST NOT_RUN.
  P04–P06 are not part of the batch: actual disposable lab object and
  existing role/scope accounts have not been designated.

- P10 Streamable HTTP: actual pinned SDK Client/Server over ephemeral
  127.0.0.1 HTTP. Two synthetic connection identities and independent
  MCP sessions. Missing synthetic connection credential, mismatched
  connection/session binding, unauthorized Origin/Host/path, and reuse
  after session termination all rejected; other connection remains
  usable. Five SDK tests passed including existing stdio and in-process
  tests. This is a test-local HTTP fixture, not a deployable OAuth
  service or actual external ChatGPT/Claude connection. It does not
  validate DP role/tenant permissions or DP expiry.

- P09: credential-free curl transport tested against a local trusted
  TLS fixture with valid IP SAN. Correct normal trust and correct pin
  succeed; a different SPKI fails with curl 90 before any HTTP request,
  even when the fixture certificate is otherwise trusted. Remove
  inherited SSLKEYLOGFILE from the probe child environment; regression
  confirms no TLS key-log file. Python 23/23 PASS. This is the bounded
  anonymous curl probe, not a complete pin-enforcing authenticated
  Chromium transport. The previously observed browser SPKI exception
  limitation remains open; do not claim D06 full runtime enforcement.

- Owner confirmed creation of previously requested test accounts and
  tenants; exact names/profile assignments assumed from earlier
  request pending native observation. Actual route/model metadata
  confirms tenant list fields projection, cust_name/cust_id, detail
  GET, native user_role and priv_profile_name fields; scope root/tenant.
  Added separate --roles read-only candidate, three independent native
  browser contexts, fixed account expectations and admin-confirmed
  A/B identifiers, sanitized per-role observations and automatic
  current-session logout/denial. Browser policy 19/19, synthetic
  Chromium CLI 4/4 PASS. Actual role metadata and tenant detail tests
  NOT_RUN. No write operation or actual P04/P05 denial proof; no
  inference of all business-data scope from tenant metadata alone.

- Actual role batch at 63ce959: three native login/identity/scope and logout/read denial PASS; privilege comparison false (incorrect assumed field/display naming); tenant tests NOT_RUN. Source-grounded correction uses Local profile_info.name and built-in internal identifiers, with explicit profile outcome and independent read-only tenant observations under matching identity/scope. Synthetic regression PASS; actual corrected privilege and tenant metadata NOT_RUN. No authorization expansion or writes.

- P04/P05 reversible test orchestration: actual chart PUT controller/model/service metadata confirms name and optional fields, validation, exact existing ID and cust_id and downstream repository. It does not prove name-only PUT preserves all other fields; no live adapter is enabled. Added synthetic-only orchestration of designated disposable chart read, rename, readback, still-authenticated reader 403, unchanged state and verified restore. Unexpected collateral changes cause conflict, not blind overwrite; unknown mutation result is reconciled before a bounded restore. Compare all fixture fields except modified_at/modified_by; actual role-specific projection, API semantics, exact disposable object and concurrency contract still require confirmation. Seven synthetic cases PASS; actual P04/P05 NOT_RUN. No actual product mutation.

- P04/P05 combined live candidate: deployed update controller exposes
  chart validate_only=true (validation without persistence); update model
  permits optional name, body cust_id may signal tenant move. Added
  explicit --roles-chart operator mode for owner-created unused
  MCP-Test-A / MCP-Test-Chart only, fixed name-only PUT with verified
  identity/scope/profile/build and baseline fingerprints. Admin and
  reader separate contexts retained until bounded change/denial/restore
  completes. Dry-run readback, actual change readback, reader 403 plus
  continued authorized read, unchanged admin state, known-state restore;
  wrong role/target, collateral state changes, unexpected reader write,
  expired session and dry-run mutation covered by 7 Chromium fixtures.
  Browser policy 19/19, total synthetic Chromium CLI 11/11 PASS.
  No live write executed; actual preservation/authorization is the
  purpose of the isolated trial. No CAS, no guaranteed restoration on
  interruption or unexpected state; operator must use disposable unused
  chart without concurrent edits. Not exposed as MCP catalog operation.

- Owner requested no repeated manual role/login tests and continuation of
  independent Gateway work before combined real acceptance. P08/P10
  reusable read core candidate now replaces the inline native MCP
  handlers and is also used by the actual SDK Streamable HTTP fixture.
  Fixed two PoC-only read operations; auth_status, search_operations,
  describe_operation, execute_operation. Per trusted adapter instance,
  bounded single in-flight read, observed expiry latched until a new
  trusted binding, close invalidates in-flight results; sanitized
  metadata-only in-memory audit ring (64 records). SDK/fixture suite
  17/17 and affected synthetic Chromium native batch 1/1 PASS.
  The adapter still relies on native browser build/auth checks and
  trusted caller context ownership; no verified persistent identity
  binding across an unobserved account switch, production timeout/
  cancellation or complete session manager. No real external MCP
  connection, new DP mutation or login. No deployable service, no
  new public port, no final stack or Phase 2 gate decision. The previous
  combined --roles-chart trial is deferred until combined acceptance.

- P08/P10 continuation: graphical Linux personal stdio entrypoint and
  non-root locked dependency setup script, successfully executed setup
  on DEV DR Atlas. Shared native/HTTP/stdio MCP core; stdio adds fixed
  authenticate guidance and once-only logout, no credentials or session
  IDs in tools. Trusted identity checks exact operator-selected name,
  stable user ID, user role and optional org/tenant IDs; memory-only
  fingerprint, scope/account changes rejected, no raw identifier in MCP.
  21/21 MCP, 19/19 browser unit, 11/11 synthetic Chromium before final
  affected fix, affected Chromium 2/2 afterward. npm production
  dependency audits 0 reported vulnerabilities in both packages.
  Actual anonymous strict TLS curl against approved AIO exit 60
  (self-signed), personal entrypoint exit 1 and no tmpfs residue.
  No credential submission; positive authenticated personal launch and
  real external AI client not verified. D06 strict SPKI exception,
  remote/headless Linux transport, full browser egress, same-account
  unobserved session replacement, natural expiry/restart remain open.
  No production/configuration/permission changes or external listener.

- P01/P10 catalog preparation: actual deployed route-registration
  metadata inspected for System, Sensor, Connector, Enrichment,
  Detection, Event Search, Case, Parser and Report. Ten route candidates
  recorded in private offline discovery catalog; custom IDS rule
  management route not established (explicit unresolved area).
  Registration is not a validated request/response contract, native
  authorization, supported endpoint, or proven effect. Event search
  POST is not classified executable. The shared MCP read core/tool
  schema now use a common validated executable catalog derived from the
  two existing PoC entries, with separate fixed browser adapter gates.
  Discovery metadata cannot be listed/described/executed by MCP; reject
  invalid routes, duplicate identifiers, unsupported promotion, and
  build mismatch. 23/23 MCP/fixture and affected Chromium 1/1 PASS.
  No actual business API call, data export or mutation. Phase 1 open.

- Owner reaffirmed D06: self-signed DP certificates are a required
  deployment scenario, not an optional future enhancement.
  Existing private noVNC native browser PoC previously succeeded
  with the approved DP SPKI exception; this is not full pin
  enforcement for otherwise trusted but mismatched certificates.
  Actual approved AIO TLS 1.2 handshake support confirmed without
  credentials. Experimental opaque CONNECT handshake gate failed
  closed with no verified tunnel: Chromium negotiated an unsupported
  TLS version despite the requested maximum. The follow-up browser
  experiment was blocked by execution safety controls; not retried
  through a different path. Experimental implementation not retained
  as runtime code. No trust-store changes, TLS downgrade policy,
  generic certificate bypass or authenticated traffic interception.
  Normal CA-only personal entrypoint remains incomplete for D06.
  Mandatory acceptance: approved self-signed positive connection,
  mismatched key rejection (including otherwise trusted certificates),
  origin isolation and actual native client/session proof.

- D06 native verifier alternative investigated using the official
  Electron session certificate callback API
  (https://www.electronjs.org/docs/latest/api/session#setcertificateverifyprocproc).
  It can receive certificate/error metadata without a TLS-terminating
  proxy; its hostname-only callback and cached results require separate
  exact-origin request enforcement and runtime verification. Offline
  candidate policy checks leaf SPKI, date validity, exact hostname,
  permits only known authority/name error codes, preserves default
  Chromium verification for normally trusted matching certificates,
  and denies all other keys/origins. Tested using generated synthetic
  X.509 certificates, including otherwise-trusted mismatch as simulated
  callback input. No Electron runtime test: pinned 45.5.0 npm package
  installed in isolated scratch directory, official binary installer
  exited 132 (Illegal instruction); exact cause not established. Installer
  source mentions possible OS policy restriction of its native extractor;
  do not bypass or infer this was the cause. Removed experimental
  dependency and local node_modules. No browser/OS trust configuration
  change or AIO session. This offline code is not connected to production
  or personal stdio, not an accepted D06 implementation. The previous
  blocked opaque TLS experiment was discarded and not rerun via another
  path. D06 remains mandatory and incomplete.
- Independent Gateway fix: overall read deadline (default 30 seconds)
  permanently closes the local binding and suppresses late results;
  logout deadline (default 60 seconds) reports OUTCOME_UNKNOWN and never
  replays native logout. Neither implies cancellation of already-dispatched
  upstream work or successful native revocation. Add UTC timestamp and
  elapsed time to bounded sanitized audit, including lifecycle tools.
  MCP 25/25 and browser unit 20/20 before final affected cleanup;
  affected synthetic Chromium 1/1 and final changed-test subset 10/10 PASS.
  No actual DP login or external client acceptance; no final stack decision.

- P10 independent remote/headless transport candidate: add one-shot
  same-UID private Unix socket in owned mode-0700 tmpfs and a fixed
  stdio attach process, use actual MCP SDK across separate processes.
  No TCP listener, arbitrary relay or credentials. Integrate optional
  --socket personal launch and trusted --gateway noVNC wrapper mode;
  browser normal TLS remains mandatory in this mode, no D06 exception.
  Verify exact owned socket/ancestor paths, mode-0600 socket, reject
  untrusted path/permissions and concurrent/second/reconnect attempts,
  disconnect closes binding and cleans socket. Personal cleanup now
  bounds once-only native logout; no remote revocation guarantee.
  MCP 29/29, browser unit 21/21, actual synthetic noVNC transport/TTY
  PASS. Actual SDK child is synthetic DP adapter, not a live SSH or AI
  client. New wrapper positive authenticated mode, D06, actual
  ChatGPT/Claude and remote HTTP/OAuth still NOT_RUN. No public
  exposure, real DP login/write, or system auth/config change.

- P10 remote HTTPS preparation: extracted a private loopback Streamable HTTP
  boundary with injected trusted authorize and isolated binding factory.
  Real SDK clients exercised two synthetic connections, cross-owner session
  rejection, absent/revoked token denial, duplicate connection, bounded
  capacity and request size, recheck during allocation, termination and
  disposal. This is not an OAuth issuer or deployed service. Trusted
  callback lifetime/deadline, revocation disposal, actual native per-user
  browser factory and remote TLS/OAuth remain integration gates.
  MCP 31/31 PASS, final affected HTTP 2/2 PASS.
- Existing isoc-authenticated-web-mcp README/OPERATIONS/PRODUCT_SPEC
  confirm actual ChatGPT and Claude development acceptance via separate
  HTTPS endpoint, loopback backend, accountless OAuth consent and private
  login links. Reuse its protocol and ingress pattern selectively, not
  its persisted profiles or HTTP-only site login. Do not modify or share
  its live service/state. DP gateway requires separately approved
  development endpoint and restricted enrollment/connection authentication,
  explicit DP target and memory-only product sessions.
- D06 remains unresolved: read-only host inventory confirms x86_64
  Xeon E5-2620 VMware development host, no installed system Electron;
  no visible matching coredump metadata for previous install failure.
  Exact exit132 cause remains unknown. Do not ask owner to bypass a
  runtime security restriction. A supported, designated lab runtime
  with native certificate verification needs positive and negative
  credential-free tests before actual login. No new DP mutation,
  authentication changes or public deployment in this turn.

## Native TLS runtime and remote development integration

The previous native npm installer exit132 was overcome using the
official same-version Electron 45.5.0 release archive and its published
SHA-256 (36b44cd0c3d355ee74557bea2353e4539f96e1a09733a52a052bd093134a6142).
This is the documented official download alternative, not a security
policy bypass. Verified executable version; non-root sandbox enabled.
Initial app fixture timed out due to awaiting readiness at module top
level; minimal CJS app confirmed readiness, then nonblocking main and
window-all-closed handling fixed the actual test. Runtime installed in
the development user's private cache, no system trust or sandbox changes.
`setup-runtime.sh` verifies the pinned official artifact;
`run-runtime-fixture.sh --real-targets` is the explicit approved
credential-free real-target test.

Actual Electron native certificate callback PASS: local generated
self-signed correct pin succeeds; wrong pin fails before fixture HTTP
request; same-host different-port redirect denied with zero target
requests. Approved AIO correct pin returns anonymous auth status 200;
wrong pin denied with no completed HTTP. Public dp.isoc.ooo normally
trusted correct pin returns 503 (intentional offline ingress); wrong pin
denied despite Chromium normal trust errorCode=0, no completed HTTP.
The public test pin came from a normally verified public TLS connection;
AIO pin was previously independently approved. No global TLS bypass,
certificate downgrade or interception. Real native binding using the
same certificate policy and isolated-world fixed evaluator obtains
anonymous state and protected API denial. This proves the core D06
runtime feasibility and integration, not all possible certificate error
combinations, complete egress/storage proof or authenticated acceptance.

Single-operator development Gateway now combines SDK OAuth and private
Streamable HTTP in one loopback listener, exact public resource, exact
redirect allowlist, RFC 9207 issuer on successful/error redirects,
S256, one-time authorization code, bounded hashed access/refresh grants,
rotation/replay revocation and grant cleanup. Trusted code consent
page (no DP credentials) is required before grant issuance, no
registration alone opens a browser. One connection owns one native
binding across MCP transport termination/reconnection. Revocation or
grant expiry disposes that binding. Operator launch starts a sandboxed
Electron process in the existing SSH-only noVNC wrapper, with a
nonpersistent partition, tmpfs workspace, explicit DP/account/pin,
default session network denied, no arbitrary script or URL tool.
Fixed native evaluators only; two PoC-only read operations; no business
API or write activation. Development 20-minute wrapper, in-memory
client registrations and tokens; restart requires re-enrollment and
native login. Real external client and operator interactive launch
NOT_RUN; do not treat the local SDK as ChatGPT/Claude.

Actual integrated proof on real AIO with read-only native binding:
missing OAuth and wrong enrollment denied; synthetic enrollment code
accepted; issuer match, six tools, anonymous native status, protected
API denied, MCP reconnect preserves binding, OAuth revoke disposes
binding and rejects stale token. All nine observations true.
No DP credentials, OTP, writes or authenticated user read performed.
Final regression MCP 34/34, browser policy 22/22, Chromium fixture 11/11,
actual Electron TLS/native Gateway PASS. Remaining P04/P05/P06 actual
chart/roles/business scope, P07 MFA/SSO, P08 actual authenticated expiry/
restart/re-login, P10 real ChatGPT/Claude, and final product acceptance.

- PR #31 merged c9537b2 with exact-head CI 2/2 success. DEV DR Atlas
  dedicated HTTPS ingress activated for exact MCP/OAuth routes to
  127.0.0.1:18545; no arbitrary DP proxy. Actual public validation
  through a temporary deny-all SDK OAuth/HTTP fixture: metadata and
  issuer PASS, anonymous 401 and metadata challenge PASS, foreign
  Origin 403, arbitrary DP API 404, offline 503 after cleanup.
  Existing vhost response statuses unchanged. No actual native
  binding allocated or credential/secret processed. The human
  operator must initiate the bounded trusted terminal launch and
  complete one real AI-client OAuth/native login for P10/P03.
  No real client or authenticated read claimed. P04–P08 real
  acceptance remains separate. No production or release changes.

### ChatGPT registration incident (2026-11-29)

Owner reported the generic MCP rejection during actual ChatGPT add, not
direct URL navigation. Existing active Gateway remained untouched.
Server observations: anonymous /mcp 401 with resource metadata challenge,
path-specific metadata 200, root protected-resource metadata 404.
Compared the established working authenticated-web MCP source and current
OpenAI auth guidance. Compatibility changes: root discovery alias,
canonical slashless issuer consistent with metadata and RFC9207 redirect,
scope challenge and bearer metadata, public-client revocation metadata,
restricted ChatGPT callback-ID path (exact client registration binding,
no other host/path), sanitized diagnostic events with fixed paths/status
and rejection reasons only. No bearer, state, client ID, request body,
query, enrollment code or credentials logged. This fixes identified
differences; the exact cause of the user's registration failure remains
unconfirmed until an actual client retry. No downgrade of authentication.
The operator must terminate the old process and launch the new candidate
after merge; no automatic restart of the human session.

### Browser consent regression (actual owner retry)

Owner reached the enrollment page, but submitting the one-time code returned
the generic MCP rejection and no native DP window. Reproduced with actual
Chromium on a private synthetic Gateway: Referrer-Policy no-referrer caused
Origin:null on native form POST; shared origin gate returned 403.
After changing to same-origin (no cross-origin referrer), Chromium exposed
a second failure: form-action 'self' blocked the validated OAuth callback
redirect after HTTP302. Both were real browser-only bugs missed by earlier
HTTP-only consent tests. Preserve null/foreign-origin rejection; configure
CSP form-action only for self and trusted HTTPS callback origins, preserve
exact per-client registered callback validation. The form POST remains
same-origin; callback navigation is GET and does not carry the consent code.
New actual Chromium regression verifies valid POST Origin, 302, callback
navigation request with no referrer, token exchange, SDK initialization,
native binding allocation after OAuth, replay/foreign-origin denial and
revocation. Fixture callback uses reserved .invalid, not real ChatGPT.
Operator terminal reports native window ready/failure; noVNC is a temporary
private test display, blank until the OAuth connection initializes.
Owner-shared one-time code treated as exposed, never used or copied to repo.
Existing operator process not restarted automatically. Owner should end
that process, relaunch once and retry only OAuth before opening noVNC.
Actual ChatGPT/native authenticated acceptance still NOT_RUN.

## Parser Studio dry-run contract

Stellar Cyber's 7.0.0s release notes identify a Parser Studio dry-run operation. The Parser Studio guide describes previewing output before saving and separately describes the upload flow, which creates a parser after validation. The documented preview is a candidate for contract review on the exact lab build. Its request and response schemas, native role and tenant enforcement, absence of persisted changes, and applicability to legacy parser or IDS artifacts still require evidence before Gateway dispatch.

[Stellar Cyber 7.0.0s release notes](https://docs.stellarcyber.ai/7.0.xs/Release-Notes/Stellar-Cyber-7.0.0-Release-Notes.htm) · [Parser Studio guide](https://docs.stellarcyber.ai/7.0.xs/Configure/LogParser/Parser-Studio-Parsers.htm)

The deployed `SecurityRulesCtrl` exposes `GET /api/custom-rules/exists` and a multipart `POST /api/custom-rules` with field `file`. The POST passes the file to the native `uploadcustom_rules` repository operation. The existence check reports a boolean. The Sensor Overview workflow deploys the imported rules to selected sensors and replaces their existing custom rule sets. The inspected controller provides no validation-only route or atomic replacement guard. The write remains gated on an approved replacement and a safe native validation and readback contract. [Stellar Cyber Sensor Overview](https://docs.stellarcyber.ai/prod-docs/7.0.x/Configure/Sensors/Sensor-List-Main.htm)

The legacy custom-log upload persists files before parser metadata readback. Its inspected validation checks the exact extensionless parser and companion `.conf` names and can screen regex patterns when the native flag is enabled. The standalone legacy path does not establish a non-persisting CONFIG validator. The implemented modular Parser Studio draft flow uses its own dry-run, staged creation and separate activation. [Stellar Cyber Parser Studio](https://docs.stellarcyber.ai/7.0.xs/Configure/LogParser/Parser-Studio-Parsers.htm)

## ATH and Custom Dashboard contract discovery

Stellar Cyber's 7.0.xs ATH example documents interval scheduling, a named query and a consecutive-hit condition. The authorized lab investigation must identify how the native UI creates and reads back a definition, what a test run executes, and where the product returns its status and results. Confirm the effects of any configured action before running a test. [ATH example](https://docs.stellarcyber.ai/7.0.xs/Using/Respond/Automation-Example-No-Data-Sensor.htm)

The 7.0.xs dashboard guide documents creating a tenant-scoped dashboard and then saving components and layout through the editor. It describes Classic and New Layout, including configurable grid columns for New Layout. Inspect creation, component save, dashboard layout save and reopened rendering separately on the lab build. Earlier Dashboard PATCH review identified an ACL operation, which provides no contract for these saves. [Working with Dashboards](https://docs.stellarcyber.ai/7.0.xs/Using/Visualizer/Visualizer-Using-Dashboards.htm)

These sources establish UI workflows. Exact lab request and response schemas, permissions, scope checks, product effects and cleanup for both features remain unverified.

## IDS network and IP/Geo Enrichment contract discovery

The 7.0.xs Modular Sensor Profile guide documents separate Home and External Network selectors with address ranges for Specific. Verify the exact accepted mode and CIDR encoding independently for each field, including address-family support and whether Specific retains default ranges. Observe both the saved profile and the configuration applied to the designated sensor. [Modular Sensor Profiles](https://docs.stellarcyber.ai/7.0.xs/Configure/Sensors/Sensor-Profile-Modular-Config.htm)

Earlier Data Enrichment documentation describes Private IP as event classification and Custom Geo as a tenant-scoped location override. These are leads for lab verification. Confirm the corresponding 7.0.0 schemas, default classification and precedence on new events, and any separately supported built-in GeoIP management. The exact 7.0.xs enrichment documentation URL redirected to sign-in during this review. [Data Enrichment, 5.4.xs](https://docs.stellarcyber.ai/prod-docs/5.4.xs/Configure/Data-Enrichment.htm)
