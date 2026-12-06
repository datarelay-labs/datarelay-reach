# Minimal System Design

> **Current scope: Rev20 (2026-12-06).** See [PROJECT_CHARTER](PROJECT_CHARTER.md) and [DECISIONS](DECISIONS.md) R20-D01–D10. First representative browser-quality acceptance is Stellar Cyber Docs + authorized DP Web UI, with A→B→C staged scope and measurable browser fidelity. Earlier three-app/external-IdP SSO product milestone language below is retained only as broader compatibility history/follow-up; it is not a prerequisite for this initial milestone. Do not waive applicable Engineering System gates. AI planning, analysis and report composition are outside gateway implementation scope.

## Rev20 architecture delta — feasibility and minimal changes

Baseline source at 903bf49: member_channel stores one profile per member; saving another replaces it. browser_workspace manages live sites, defaults to 3, reserves capacity even for pending site requests; site_add opens a trusted approval/login request and site_list enumerates workspace handles. browser_gateway initial admission/adoption depends on profileKey. site_close disposes browser state and artifacts. Existing in-memory/native browser lifecycle does not establish durable profile recovery. The 903bf49 commit fixes full-page refresh and general UI masking; ordinary hosted CI passed, live deployed verification remains unknown. Do not reimplement fixed changes without reproduction.

- Separate durable member-owned site registry (stable ID, alias, canonical URL, optional account distinction) from authenticated native profile lifecycle and active workspace handles. Reuse existing workspace/transport. Migrate the single profile without dropping it. Registration creates no Chromium process; support batch registration and independent auth. Select a lightweight storage mechanism after measuring actual need; profile data is not ordinary registration metadata. Native credential/session material stays in the browser-owned authorized profile, not MCP outputs or a password-replay store.
- Decouple service connection from selection of an initial app. Public browsing opens an ephemeral native context within existing destination/authorization controls; do not force registration for ordinary public content. Use actual app responses and observed page state to identify authentication needs; a login link alone is not proof. Request native user login only for required access. Reuse existing login/hand-back; do not build an auth-detection AI or weaken platform/network boundaries.
- Prove restart continuity with representative native profiles and an idle-close/reopen/reconnect/restart matrix. Measure supported cookies/storage/SSO behavior; expired or device-bound sessions may require human login. Select persistent browser profile or supported native state mechanisms only after evidence; no credential replay, export, or claimed universal session restoration. Define profile lifecycle and ownership before implementation.
- Hybrid observation first: reuse existing ARIA/DOM snapshots, element refs, preview and capture. Extend only observed gaps: ordinary values and selected state, nested/unnamed interactive controls, rows/cells, geometry, scroll containers, canvas/SVG visual evidence. Pair coordinate actions with current viewport/frame and observed revision; report stale/reobserve rather than guess. For dynamic UI, distinguish action dispatch, visible change, native error, readiness and unknown outcome; no automatic replay of uncertain changes.
- Adaptive observation: baseline whole-page overview, targeted element/content/region inspection, interactive view, delta with full fallback, actual preview. Measure tool count, response bytes, latency, reference failure and task success. No mandatory full DOM dump or screenshot every step; no internal LLM.
- Capture: current playwright_capture changes CSS viewport and waits two animation frames; causal link to graph mislayout must be tested, not assumed. Compare same host/profile/view/filter and normal Chromium; separate viewport, DPR, region and real PNG dimensions. Validate complete chart/text, restore state, use element/region/tile when appropriate and original-byte delivery. Fix actual generic deficiencies; no product-specific renderer or fixed sleep-only closure.
- Content: inspect existing ISOC Web MCP search/extraction/image/file implementation for portable, authorized reusable functions; use native site search and DOM text/table extraction with pagination and explicit completeness. Do not merge entire products or introduce a crawler/search index by default. Existing verified API remains optional; dynamic discovery deferred.
- Capacity: distinguish registered sites, retained profiles, live contexts, tabs and concurrent operations. Benchmark 10 users, representative Docs/DP workload, CPU/RSS and latency; choose process topology and quotas from evidence. Current 3/20 live limits are implementation defaults, not registry limits. External reachability, site policy and AI model limitations are not browser-core defects.



## Rev19 baseline design — retained where consistent with Rev20

Authoritative target architecture for D19-01 through D19-08. Current implementation and older D07–D10 details below are retained as implementation history and regression reference, not instructions to restore single-site or fixed idle-logout behavior. Owner amendments D19-04/D19-08 govern: login-only viewer, AI-exclusive browser, and real SSO acceptance.

```text
ChatGPT / Claude / other MCP client
              |
        ISOC MCP Gateway
              |
  User workspace / target-context registry
    |         |         |
  Site A    Site B    Site C    (independent native sessions)
    |         |         |
  Playwright BrowserContext / Page (AI-exclusive after sign-in)
              |
       Chromium native network/rendering stack
              |
       Authorized web applications

  Temporary authentication viewer -> initial hand-back -> AI session
  Original artifacts <-> scoped artifact engine <-> AI client
  Optional API discovery/adapter (separate, later acceleration)
```

Owner scope correction (2026-12-06): ISOC is a native-browser automation and evidence-delivery product, not a target-application security product. Do not invent or reintroduce product-side automatic masking, redaction, sensitivity classification, duplicate permission/effect policies or additional approval workflows for ordinary authenticated browser tasks. Normal visible search text, selected filters, time ranges, checkbox states, pagination, sliders, charts, tables and embedded application content must remain usable and faithfully represented in requested evidence. Do not treat a blanket selector for ordinary form controls as a product requirement or acceptance criterion. Target-native authentication/RBAC and denials remain authoritative. Existing authentication-only credential exclusion, session/tenant isolation, service authorization, applicable platform/user-action requirements and original artifact ownership remain in force. This is a product scope decision, not a runtime authorization change. Any proposed new product restriction requires a specific owner-approved requirement and demonstrated need; never derive one from historical code, audit findings or an AI's assumption.

### Responsibility and migration

- Chromium: native TLS/ALPN, HTTP/1.1/2/3 where supported, network connection management, cache, cookies, rendering, JavaScript, browser protocol behavior. Prefer maintained browser behavior rather than custom HTTP reserialization.
- Playwright: native context/page lifecycle, navigation, locators, accessibility/DOM observation, actionability, input, download/file chooser and screenshots. Reuse existing working primitives.
- ISOC: existing MCP/OAuth Gateway; Workspace Manager, Session Manager (initial authentication hand-back, stop/revoke and reauthentication when required), Artifact Manager, thin MCP Tool Adapter, resource accounting and cleanup. The user completes native login/MFA/SSO in the temporary trusted authentication viewer, then explicitly hands the authenticated context to AI. Close human input and the viewer after successful hand-back. AI alone operates that browser for the authorized task/session; the user works in their own separate browser. Reopen the authentication flow only if native reauthentication is genuinely needed. Preserve explicit stop/revoke, ordered input drain at initial hand-back, existing service/user boundaries and no credential export. No separate Control Manager.
- Target app: native login, MFA/SSO and RBAC. Site-specific identity or API helpers optional, not necessary for generic rendering. Do not add product endpoint approvals or URL catalogs as browser prerequisites. Broader compatibility follow-up includes a real federated SSO application (SAML 2.0 or OIDC with external IdP). Normal IdP redirect, callback, popup/tab and required resource origins must work within the same site session and existing validated destination/service boundaries; return to the authorized app before hand-back. A single-authority P1 tunnel is not sufficient evidence of general SSO. Use maintained browser primitives, not custom federation or credential handling; no unrestricted egress or blanket trust exception.
- Multi-site: one authorized user workspace with independently authenticated site contexts; opaque site/page handles, selected target shown on every result, reference and file bound to proper context. Cross-site workflows use explicit user-authorized data transfers, not shared cookies or credentials. Do not design separate user RBAC for target operations.
- Session: MCP disconnects and token refresh leave the native sites in place. A trusted same-member replacement grant acquires the live workspace once, revalidates each approved profile, clears prior-client references and artifacts, and cancels pending sign-ins. Explicit grant and member revocation dispose the full workspace. Site stop, logout and idle close just the selected binding, including its Chromium, tmpfs profile and files. The central deployment accepts `idleTtlMs` and `maxSitesPerConnection` with engineering defaults of 30 minutes and three. Status calls do not renew idle time. Closed site handles remain visible briefly with a fixed reason.
- Reauthentication: an explicit signed-out report for an existing universal site gates AI dispatch, drains admitted work and opens a fresh member-owned viewer in the existing context. An explicit hand-back revokes the new viewer and input before AI access resumes. Other bindings continue operating. Generic application expiry has no portable browser signal, so app-provided evidence is reported by the user or AI. Retained sessions live only in memory and in the running browser's tmpfs profile.
- Artifact: retain UB05/UB10 original bytes, hash, metadata, chunking and cleanup. AI clients create Office/report documents, not ISOC.
- Capacity: retain ten concurrent user target; measure number of active contexts/tabs, CPU/RSS, latency and spool resources rather than assume ten users equals ten contexts. No new arbitrary limits as acceptance conditions.

## Final technology selection (Rev19 amended, 2026-12-05)

Use installed Chromium and Playwright 1.63.0 with native BrowserContext, Page, Locator/actionability, ARIA, screenshot, download/file chooser, screencast for authentication only, and Playwright/browser regression tests. Keep the existing MCP SDK 1.32.2, Node/Express gateway, artifact engine and Rust core where already useful. CDP is a narrow helper where public Playwright APIs do not cover a required capability. Prefer native networking; P1 CONNECT candidate is not yet qualified. No custom HTTP/2/3 stack.

Playwright MCP is a selective reuse reference, not a second mandatory server or a rewrite milestone. The installed backend yielded 24 tools, 9/9 isolated fixture checks and 4/4 same-context reconnect checks; native goto then MCP snapshot reached real credential-free aio input in 6.669 s, snapshot 162 ms, while upstream browser_navigate and stdio action timed out. This is diagnostic evidence, not real authenticated/client acceptance. Preserve working semantic delta, typed batch, references, capture and file transfer; replace only measured duplication using a maintainable interface. Evidence: Issue #2 comment 7432818628. No blind alpha upgrade or indiscriminate tool exposure.

Do not reopen broad platform selection: Steel/OpenBrowser/Popcorn/Browserless/Browserbase, agent-browser, Stagehand, Browser Use, noVNC/KasmVNC and a separate Browser Fleet are not dependencies; historical research remains reference material. WebRTC, MCP Apps, Chrome DevTools MCP, generic API discovery, personal installation and commercial rollout are later/conditional on an evidenced need, not first-product prerequisites. No always-on viewer, co-browsing or standalone Control Manager. Do not add speculative product-security policy or weaken existing mandatory service safeguards.

### Trusted site consent and native SSO destinations

**Owner decision (2026-12-05).** A signed-in member reviews and confirms only the canonical HTTPS app origin on a one-use site request. Chromium and Playwright handle native sign-in, including redirect and popup SSO. Each site has an independent browser context, authenticated loopback tunnel, spool and viewer lease. At hand-back, the selected app page still supplies readiness.

CONNECT admission uses the same destination address checks as DP enrollment. The tunnel accepts port 443 and the app origin's own port. It validates every resolved address before dialing a numeric address, with a five-second success cache and a 64-authority limit per binding. The app can use the numeric address already checked during enrollment. The operator host list applies to member-selected app origins. Dynamic dependencies use the operator CIDR policy without a hostname inventory. The rules apply throughout sign-in, verification and AI operation, so Chromium can reach an IdP during session renewal. A denied destination receives 403 and contributes a masked transport diagnostic.

Chromium verifies IdP and resource certificates using its native trust store. Apps admitted with native CA trust launch without the Chromium SPKI flag. Apps admitted with an operator pin can use the existing process-wide Chromium SPKI flag alongside those dependencies. Chromium applies the flag when the configured key occurs anywhere in the peer's chain, including at a different authority. The flag therefore cannot impose an app-only pin policy. The configured app pin still uses the existing preflight while actual-connection verification is pending.

### Immediate transport remediation (UB11, measured 2026-12-05)

Measured on dev-atlas, same Chromium, credential-free `/` of aio.isoc.ooo, tool `poc/browser/native_transport_probe.mjs` (modes native, h2, h1, relay, relay_pool, tunnel):

- **The login failure's 522 is upstream, not relay-induced.** Plain `curl` (no browser, no relay) returns 522 after about 19.5s for `/chunk-A3YCMLQ2.js` whenever the request is served by Cloudflare colo KIX; colo HKG serves the same object from cache (HIT). New flows from this host land on KIX or HKG about equally, so any client on this host fails about half the time: native default 5/9, h2-only 0/3, h1-only 1/3, plain CONNECT tunnel 5/9, relay 6/9, relay with the experimental read pool 6/6 (small samples; every failure is the same chunk with cf-ray ...-KIX). In a 369-request scan of every page asset, KIX served 180 successful responses (85 cache MISS); only that chunk failed. Cause inside Cloudflare/origin is not established; it needs the owner's Cloudflare/origin side (ray ids kept in the Work Packet). No transport change can remove it.
- **The relay is still measurably worse than native.** On successful loads the login input appears at median 11.96s through the relay versus 6.4s through a plain CONNECT tunnel and 6.1-6.7s for direct Chromium (about 240 requests; HTTP/1.1, a new TLS connection per request, 6 connections instead of 1-4). h2 and h3 are equivalent for this page.
- In the measured single-authority baseline, CONNECT denied analytics hosts that were unnecessary for login.

**Decision (Rev19 Native First).** The universal binding uses an authenticated loopback CONNECT tunnel under the destination policy above. Chromium handles TLS, HTTP, connection reuse, caching, WebSocket and SSE. The reviewed binding continues to use the existing pinned relay and remains available with `ISOC_BROWSER_POLICY=reviewed`.

With a configured pin, the tunnel first opens a TLS connection on the approved port to the validated numeric address, using the target hostname as SNI for DNS names. The shared verifier requires the configured leaf SPKI even on a normally trusted chain, checks leaf validity and retains the relay's trust and hostname exception mapping. The preflight carries no HTTP and closes before the Chromium connection is opened to the verified IP and port. Concurrent CONNECTs can share an in-flight preflight. A successful result is reused for up to five seconds or until leaf expiry, whichever comes first. Verification failures and the ten-second preflight deadline return CONNECT 403 with masked `tls_verification` or `tls_timeout` evidence. An unpinned tunnel uses Chromium's native trust with no preflight.

For operator-pinned apps, Chromium receives `--ignore-certificate-errors-spki-list` so a matching private or self-signed certificate can load. The two TLS connections can still receive different certificates at the same IP and port. A server that presents different certificates can pass the preflight and then serve Chromium a different normally trusted leaf or a chain that Chromium accepts under its SPKI exception. The five-second reuse window can also overlap a certificate change.

The owner requires configured app pins to be checked against Chromium's actual connection, including for CA-valid apps. This remains pending. CDP supplies a response connection ID and a separate origin-scoped certificate lookup. The lookup can return the chain for another same-origin resource, so it cannot establish the leaf for each connection. A response-based replacement would begin after Chromium sent the HTTP request and received headers. The proposed viewer and AI result gates would have to withhold delivery until verification. Later connections could already carry cookies or request data before response evidence arrives. The current candidate has no such actual-connection gate.

Playwright context events retain masked target HTTP failures and native request failure categories for tool diagnostics and the Native Login Viewer. Download MIME uses successful same-origin response headers in AI mode, with Chromium network headers as a fallback when Playwright omits a download navigation response. Chromium handles page-initiated HTTP without relay body caps. The browser spool monitors in-progress file, binding and global byte usage, including stored artifacts, cancels downloads on overflow and rechecks the limits at ingest. Polling can observe an overage after it has already occupied disk space.

UB11 reports an upstream 522 with its ray ID separately from ISOC failures and successful runs.

## Existing implementation record (historical D07–D10; not target design)

Historical implementation references below describe what was built or tested; they are not current product requirements. Blanket normal-UI masking and duplicate ordinary-operation restrictions are superseded by the 2026-12-06 owner scope correction. Preserve historical evidence; do not restore these behaviors merely to satisfy an old fixture.

Where older transport, viewer or site assumptions differ, the current amended target and operative ROADMAP govern; prior implementation/evidence remains for regression. P1 candidate source and reported KIX measurements are uncommitted development evidence until integrated and verified. The actual live 77cf040 code is unchanged.


Historical D09 implementation: one Linux Gateway with up to 10 active independent user/DP bindings; user enters approved DP address during trusted enrollment; verify actual DP identity and native permissions before issuing the connection grant. Separate trusted team admission without a second service account, no fixed operator account or shared owner secret. Use existing OAuth transport, Rust/API and direct Playwright in each bound session; same-DP users must be isolated just as mixed-DP users. Capacity counts pending/active resources; 30-minute inactivity cleanup honors earlier DP expiry, background traffic cannot extend it. No raw CDP or arbitrary AI destinations. Personal installation follows central service. Exact implementation and resource budget subject to verification; see D09.

> **Rev18 (Rev18, 2026-12-04):** the product is a Universal Browser MCP. The browser core is generic and needs no product adapter, route list, handler review or approval step; the target's native authorization decides, and target denials are shown as the target's. Native API tools, the catalog and product adapters are optional optimizations (P6). Sections below that gate browser operation on reviewed request contracts, effect leases or confirmations are Historical. See [UNIVERSAL_BROWSER](UNIVERSAL_BROWSER.md).

상태: Owner 확정 경계 반영. D07에 따라 성능 민감 서버 Core는 Rust를 우선 적용하며 현재 Rust/Node/Playwright 경계를 유지하며 P1-V/P1-A의 세부 transport와 확장 도구 계약은 검증으로 확정한다.

## 1. 논리 구조

```mermaid
flowchart LR
  U[사용자] --> L[신뢰된 로그인 및 확인 UI]
  A[AI MCP Client] --> M[MCP Server]
  M --> C[Tool Registry / API Catalog]
  M --> G[Security Guardrails]
  L --> S[Authentication / Session Manager]
  G --> D[공통 API Adapter / Playwright]
  C --> D
  S --> D
  D --> P[세션별 지정 Stellar Cyber DP]
  P --> D
  D --> O[응답 검증 및 비밀 제거]
  O --> M
  G --> J[Audit Log]
  D --> J
```

DP는 Native Authentication/Authorization을 최종 집행한다. Gateway는 사용자 계정 권한을 독립적으로 부여하지 않는다. 단, 제품 측 권한 결함을 발견한 API는 검증 통과로 표시하거나 우회하여 제공하지 않는다. AI는 DP 인증정보·내부 세션 저장소·OS/DB에 접근하지 않는다.

## 2. 컴포넌트 계약

| 구성 | 책임 | 하지 않는 일 |
|---|---|---|
| MCP Server | transport, 연결 바인딩, tool schema, 요청 수신/결과 제공 | 제품 비즈니스 로직 구현 |
| Authentication / Session Manager | 정상 로그인, 쿠키/CSRF 등 필요한 세션 상태, 만료 및 폐기, 대상/사용자 바인딩 | MFA 우회, 세션 탈취, DB 직접 세션 생성 |
| API Adapter | 검증된 operation의 HTTP 구성, TLS, 타임아웃, 응답 처리 | 임의 URL, 요청 헤더/쿠키 주입, 임의 shell/DB 호출 |
| Tool Registry / Catalog | 기능 탐색, 계약/버전/위험/검증 상태 | 사용자 권한 추정·별도 RBAC |
| Security Guardrails | 입력/목적지/범위/위험 검사, 확인, 출력 비밀 제거 | AI 의도 추측, 정상 권한의 중복 차단 |
| Audit Log | 최소 작업 증적, 결과/정책 결정 추적 | 원문 토큰·로그·고객 데이터 무제한 저장 |

출력 검증, 확인 UI 등은 위 모듈의 일부이며 별도 서비스나 업무 엔진을 의미하지 않는다.

## 3. Tool 계약 후보

> **Rev18 note (Rev18, 2026-12-04):** This API-first tool contract is the optional Native API surface (P6); the browser tools are the primary interface. See [UNIVERSAL_BROWSER](UNIVERSAL_BROWSER.md).

소수의 공통 도구를 기본안으로 삼는다. MCP Client가 동적 도구 등록 없이 사용할 수 있도록 고정된 발견/호출 인터페이스를 우선 검증한다. 사용성이 떨어질 때만 일부 대표 도구의 직접 노출을 검토한다.

| 제안 도구명 | 입력 | 출력 |
|---|---|---|
| `authenticate` | 현재 연결의 Native 로그인 상태 조회 | 신뢰된 사용자용 로그인 안내; 비밀 없음 |
| `auth_status` | 없음 | 인증 상태, 대상 표시, 제품 버전, 재인증 필요 여부 |
| `logout` | 없음 | 세션 제거/제품 로그아웃 결과 |
| `search_operations` | 검색어, 기능 영역, 페이지 | 검증된 operation의 목록과 위험·버전 |
| `describe_operation` | operation_id | 입력 schema, 결과 schema, 제약·위험·검증 상태 |
| `execute_operation` | operation_id, parameters | 구조화된 결과 또는 오류/사용자 확인 필요 |

호출 인자에 사용자 쿠키, 임의 URL/HTTP method, Authorization 헤더, 임의 tenant impersonation, shell 명령, 승인 우회 플래그를 포함하지 않는다. 고위험 확인은 신뢰된 사용자 인터페이스와 서버측 상태로 처리한다. 필요 시 확인 상태 조회 인터페이스를 추가하되 모델 자체가 승인할 수 있는 도구는 만들지 않는다.

결과 계약 후보: `request_id`, `operation_id`, `status`, `data`, `pagination`, `warnings`, `error`(정규화 분류 및 비밀 제거된 제품 메시지). 오류 분류 후보: `AUTH_REQUIRED`, `SESSION_EXPIRED`, `FORBIDDEN`, `UNSUPPORTED_VERSION`, `UNVERIFIED_OPERATION`, `INVALID_INPUT`, `APPROVAL_REQUIRED`, `POLICY_DENIED`, `UPSTREAM_ERROR`, `OUTCOME_UNKNOWN`, `LIMIT_EXCEEDED`. 로그인 만료 및 제품 권한 거절 매핑은 실제 응답 검증 후 결정한다.

## 4. Catalog 메타데이터

> **Rev18 note (Rev18, 2026-12-04):** The catalog and its verified-status lifecycle apply to the optional Native API only; the browser does not require a catalog entry or build hash. See [UNIVERSAL_BROWSER](UNIVERSAL_BROWSER.md).

아래는 내부 저장 형식에 대한 예시(가상 operation)이며 실제 제품 API 정보는 아니다.

```yaml
operation_id: example.status.read
summary: Example status query
area: system
http_method: GET
endpoint_template: <verified internal endpoint>
request_schema: <typed schema>
response_schema: <validated schema>
product_versions: []
auth_mode: user_session
risk_class: ordinary_read
risk_conditions: []
effect: read
verified_status: discovered
verification_evidence: []
response_redaction: <reviewed rules>
limits_profile: standard
```

상태: `discovered` → `verified` → 필요 시 `disabled`/`stale`. 호출 가능 조건은 신뢰된 Catalog에 등록, 해당 실제 버전에서 검증, 명확한 입력·효과·위험 분류, 정상 인증 필요 여부 및 검증 증거 존재이다. 경로 템플릿 치환 후에도 고정 DP origin과 등록된 route 제약을 재검사한다. UI에서 관찰되지 않은 API나 단순 route 등록 수는 verified로 승격하지 않는다. 버전별 차이는 최소 metadata/adapter 변형으로 처리한다. 공개 미승인 제품 내부 경로·스키마·증적은 별도의 승인된 접근 제한 저장소에만 보관한다. Public 개발 저장소에는 공개 가능한 구현과 합성 증적만 반영한다.

검증 증거는 제품 버전/빌드, 역할, 관찰된 상태 코드/의미, 변경 전후 상태, 시간, 검증 방법, 비밀 제거된 증적 참조를 기록한다. 권한표는 테스트 증거이지 Gateway의 별도 인가표가 아니다.

## 5. 세션·요청 흐름

세션 상태 제안: `UNAUTHENTICATED` → `AUTHENTICATING` → `ACTIVE` → `EXPIRED`/`LOGGED_OUT`. 필요 시 `MFA_REQUIRED`/`SSO_REQUIRED`를 로그인 진행 상태로 제공한다. 실제 제품의 리다이렉트·CSRF·MFA·SSO 지원 방식에 맞춰 확정한다. Gateway 로그인 UI는 실제 제품의 정상 흐름만 사용하며 비밀번호/OTP는 모델로 전달되지 않는다. 세션 갱신은 제품이 지원하는 정상 흐름에 한정한다.

1. 요청 연결에 바인딩된 사용자와 DP 확인.
2. Catalog 버전 및 operation 검증 상태 확인.
3. 입력 schema, 경로, 부작용 및 조건부 위험 검사.
4. 필요 시 사용자 확인을 받고 실행 직전 동일 범위 재검증.
5. 사용자 세션으로 DP 호출(제품 인가 결과가 최종).
6. 크기/형식/비밀 제거, 부분 결과 및 불확실한 변경 여부 표시.
7. 결과 감사.

세션 만료/권한 거절/네트워크 문제는 별도 분류한다. 다른 사용자 또는 DP로 세션을 전용하지 않는다. 동일 회원·동일 DP·동일 Native identity의 검증된 재인가 시에만 기존 세션을 인계할 수 있다. 변경 재시도는 실제 중복 방지 계약이 검증된 경우만 허용한다.

## 6. 배포 및 상태

사용자 인증은 신뢰된 웹 기반 인터페이스에서 완료한다. SSH, VNC, 원격 데스크톱, 터미널 명령 및 터미널에서 발급되는 승인 코드는 제품 사용자 여정에서 제외한다. 서버 설치·운영 작업과 최종 사용자 인증을 구분한다.

개인형: 단일 사용자, 최소 설정과 로그인 UI, Linux 서버 우선 설치. 다른 OS는 초기 필수 지원 범위에서 제외. 로컬 전용 경계와 실제 원격 AI Client에서 접근 가능한 MCP transport는 구별한다. HTTPS 원격 OAuth transport가 현재 중앙 서비스 경로이며 개인형 transport는 후속 검증한다. 인터넷 공개 포트를 인증 없이 열지 않는다.

중앙형: 동일 Core + 사용자별 연결 인증·세션 격리 + 제한된 상태 보관. 중앙형 사용자 ID는 제품 계정 권한을 대체하지 않는다. 각 연결의 대상 DP 및 제품 세션을 분리하며 다른 사용자의 식별자 지정으로 접근하지 못한다. 중앙 서비스에서 여러 사용자가 동시에 일하더라도 개별 작업 세션은 단일 DP이다.

상태 최소화: D05에 따라 개인형·중앙형 모두 DP 로그인 세션과 그 인증 비밀은 메모리에만 보관한다. 프로세스 재시작 후 정상 재로그인이 필수이며 디스크/DB/백업에 세션 원본을 남기지 않는다. 영속 세션은 초기 범위에서 제외한다. 메모리 상태와 별개로 비밀이 없는 설정·Catalog·감사 기록은 필요에 따라 영속 보관할 수 있다. Audit은 비밀 제거된 제한된 메타데이터만 보관. 사용자 데이터 DB, 별도 관리자 Dashboard 및 복잡한 정책 엔진은 도입하지 않는다. 업그레이드 시 Catalog 호환성 및 설정 마이그레이션 검증. Gateway의 배포 복구와 제품 설정의 자동 Rollback Engine은 별개이다.

## 7. 구현 선택 및 재사용

현재 기존 문서용 MCP의 README에서 Rust 기반 HTTP 서비스, connection별 웹 세션, private login link 및 OAuth 동의 경계를 확인했다. Rust와 해당 코드의 선택적 재사용을 우선 평가 후보로 삼되 제품 DP의 Local/MFA/SSO, API 호출 계약 및 보안 요구에 적합한지 먼저 검증한다. 기존 문서 MCP를 수정하거나 의존 서비스로 강제하지 않는다. 기술 스택, SDK/프로토콜 버전, transport와 비밀 없는 영속 상태의 구현 방식은 PoC 결과로 확정하고 변경 비용이 큰 선택만 ADR로 남긴다.

## Browser Adapter and Artifact Delivery (D08)
Reuse the pinned Playwright 1.63.0 and existing native browser runtime first; [Microsoft Playwright MCP](https://github.com/microsoft/playwright-mcp) is a reference for accessibility snapshots, element references and bounded screenshot tools, not a security boundary. Prefer a small adapter in the existing runtime and typed Rust/native IPC over an unrestricted upstream MCP server or whole fork. Consider [Agent Browser](https://github.com/vercel-labs/agent-browser) only if measured limitations justify comparison; [Chrome DevTools MCP](https://github.com/ChromeDevTools/chrome-devtools-mcp) is a future diagnostic reference. No additional AI agent or separate service required. Owner Revision 12 selects direct Playwright as the single product browser runtime, retaining the existing Rust Core and one session manager; Steel login/hand-back patterns are reference only, not deployed dependencies. Exact trusted UI, artifact materialization and public tool contracts remain subject to product verification.

Browser tool families: preserve existing verified tools and extend semantic observation, scoped dynamic references, readiness, bounded interaction and native capture per P1-A below; scoped artifact metadata/fetch remains. Optional object-navigation helpers optimize exact Alert/Case IDs; generic browser mechanics must not require a per-menu adapter. See Generic Browser Core below. Use accessibility structure first, visual evidence for canvas/graph, and structured APIs for large searches. Do not expose general evaluate, arbitrary JS/OS/path, raw CDP, cookies, tokens or session exports.

The trusted human login and AI execution channel remain separate; use the existing owner-bound native session after successful identity/scope verification. Verify identity and authorization before and after actions, origin/TLS/egress policy throughout, and session invalidation. P1-A is the detailed control/capture contract. Browser actions are not privileged shortcuts: unknown effect or destination fails closed, verified read effects may include POST search, writes use the existing effect/confirmation policy; a click cannot bypass it. Initially prioritize read/navigation/capture. Existing approved ordinary configuration remains available through verified API and later verified UI paths.

For captures, create bounded lossless PNG bytes and metadata (opaque artifact ID, dimensions, byte count, SHA-256, capture time, relevant visible object/scope and masking state). Revalidate current owner/connection/DP/tenant authorization and expiry on retrieval. Keep artifacts ephemeral with bounded per-session resources; discard on logout/expiry; no persistent authentication state or public URLs. Compare MCP image content for vision, embedded binary resource or authenticated artifact fetch for original file delivery. Client attachment materialization is separate from MCP protocol support. No user credentials in tool inputs or image capture. Actual artifact insertion with equal hashes in PPTX and DOCX for both clients is the acceptance criterion; avoid manual Base64 transcription and do not label previews as originals.

Original delivery in chunks: artifact_fetch accepts only `id` and an optional integer `offset`. A file up to 512 KiB is returned as one binary resource; a larger file is returned as ordered chunks of at most 512 KiB, each with a text block carrying total bytes, whole-file sha256, offset, length, chunk SHA-256, `next_offset` and `complete`. The caller concatenates chunks unmodified and compares the whole-file SHA-256 (the same pattern the existing document MCP verified for large originals). Invalid offsets return INVALID_OFFSET, and every chunk repeats the owner/session/expiry recheck. resources/read still returns the whole file. The chunk result also carries the completion contract of the ISOC Web MCP (verified with actual ChatGPT and Claude), as `structuredContent` and in the text block: `content_kind`, `offset_unit`, `total_bytes`, `revision`, `chunk_bytes`, `truncated`, `payload_kind`, `payload_complete` (the single payload is the whole file), `is_final_chunk` (end of file), `transfer_complete` (alias), `chunk_limit_bytes`, `payload_filename`, `continuation` (the exact next request, or null) and `resource_uri`; a partial payload is an opaque `application/octet-stream` resource. Whether a given client writes the returned bytes to a file remains the U14 acceptance item; this change is IMPLEMENTED/SYNTHETIC_TEST_PASS only.

For live model vision, browser_preview captures a masked, bounded JPEG of the authorized AI viewport. It returns MCP image content and creates no stored artifact. The trusted viewer's ephemeral JPEG stream uses a separate route and lease. An explicit artifact_view call lets a model inspect a saved original PNG up to 3 MiB after the same owner, session and expiry checks as artifact_fetch. Original file delivery uses the binary resource and artifact_fetch routes. Actual client rendering remains a U14 acceptance item.

## 8. 설계 검증

PRODUCT_SPEC FR-01~19 및 SECURITY의 정책은 TEST_PLAN에 연결된다. PoC 성공 후 최소 설계 게이트(목표, 비목표, 공개 계약, 상태/마이그레이션, 보안/운영, 아키텍처 경계, 인수 기준)를 재검토하고 확정되지 않은 항목을 Owner 결정 없이 정식 계약으로 만들지 않는다.

## Performance-oriented implementation boundary (D07)

Rust core owns bounded transport/concurrency, request/response projection,
large JSON processing, catalog validation and resource accounting where
measured or expected load warrants it. Native browser integration remains
in the existing browser runtime; no cookie, password or OTP export into
Rust or MCP tools. Prefer one core shared by personal and central deployment;
choose an interface after PoC, not a new network service by default.

Measure on the same host with equivalent synthetic fixtures and limits:
small and large payloads, 1/4/16 concurrent requests, throughput, p50/p95/p99
latency, CPU time and peak RSS; report browser/DP wait separately. Preserve
all identity, scope, timeout, resource caps, failure and redaction contracts.
Rust adoption cannot replace actual DP and AI client acceptance. No speedup
claim without measurements. Retain the JavaScript PoC as parity reference.

## Central service member path (D09)

The service uses a per-member admission path. `member_channel` holds an operator roster of independent invitation hashes; a member signs in on a Gateway page (HttpOnly `__Host-` session, per-member lockout), enters their own DP address and DP account, and sees only their own login links. `dp_target` validates the typed address (HTTPS only, SSRF policy over every resolved address, TLS handshake against the validated address, CA-valid certificate pinned or an operator-approved pin). The consent nonce is bound to the signed-in member and the member rides to admission as a context value, never as client input. Admission takes a lease (one per member, total = `maxSessions`, counted from admission so pending requests consume capacity) that is released exactly when the request can no longer become a binding or when the binding closes. A binding expires after 30 minutes without real tool use; successful scoped tool use renews inactivity. Background proof polling, rejected browser inputs and missed artifact reads leave the deadline in place. Observed native expiry closes the binding; ordinary OAuth grant expiry may detach it for verified same-member/same-target adoption under the candidate session-lifecycle policy. Personal-install variants remain deferred.

## Native Login Viewer streaming refinement (P1-V)

Keep the same isolated Playwright/Chromium page and DP session. The preferred candidate consumes Playwright 1.63.0 Screencast JPEG callbacks (without recording) and forwards ephemeral frames over the existing authenticated service. Use bounded latest-frame delivery and backpressure; an input queue must not wait on frame encoding or slow consumers. Use a maintained minimal transport library if needed, pin reviewed versions, and keep the browser integration in JS/TS; measure before moving any hot path into Rust. Do not add a new service or an externally exposed debugging endpoint. Compare transport choices in VIEWER_RESEARCH.

The viewer maps the displayed image to the source viewport and provides native cursor feedback, resize and zoom support, ordered acknowledged input and clear reconnect states. At hand-back the Gateway closes input and frame delivery, drains pending actions and verifies native identity again. The sign-in viewer displays verified readiness using the native account proof. The human channel is login-only in control and data exposure; necessary approved browser-native boot/render requests must work. The former path-blocking implementation is a regression finding, not the target policy; see Generic Browser Core. Valid session adoption reuses DP sign-in. Logout, revocation and expiry close native resources. The human viewer uses ephemeral JPEG frames and report evidence uses original post-hand-back PNGs.

Separate viewer transport, MCP transport, OAuth grant and DP native session. Ordinary transport loss must not be treated as explicit user logout. Current session-adoption implementation is a candidate pending full real-client acceptance and owner review of explicit revoke semantics. Retain the 30-minute genuine inactivity/native expiry policy, no keepalive-based renewal. Do not extend privileges or persist sessions to improve UX.

## AI browser control and evidence capture (P1-A)

Architecture: browser first through visible DOM and accessibility, with vision for charts and canvas. Native API operations optimize structured data and exact readback. Native lossless PNG supplies evidence. One existing Gateway, Rust core and direct Playwright runtime; no extra browser platform, LLM, service or report engine. Human login screencast (P1-V), AI observation/control (P1-A), and original artifact delivery (P2) are independent responsibilities inside the existing product. Maintain existing API operations and compatibility; never turn an upstream automation toolkit into the authorization boundary.

### Semantic observation and references
Use installed Playwright 1.63.0 public ariaSnapshot/ariaSnapshotJSON (AI mode, optional boxes, bounded depth/time) first. Qualify actual reference resolution against that pinned version; do not rely on undocumented selectors without tests. Build a bounded, filtered projection of approved, visible same-origin DP surfaces; role/name/state, accessible text, table headers/current rows and actionable elements. Reject credential-bearing views and unapproved frames. Treat page text as untrusted data. Add compact/interactive/scoped observation first, then delta relative to a known snapshot with full refresh fallback. Never send raw DOM, secrets, hidden fields or unrestricted frame trees to the model. Use DOM/geometry supplements for approved non-semantic controls only after proving coverage. Canvas/graphs may use a separate lightweight, masked vision preview; not all semantic trees describe canvas content.

Issue opaque references bound to member, native binding, DP, page/document and observation generation. Limit lifetime/count/bytes. Resolve uniquely against the current observed element and verified surface, recheck state/actionability and target identity. Reject stale, ambiguous, detached, changed-context or foreign references; never fall back to guessed coordinates or a different matching element. Navigation, scope change and terminal invalidation revoke affected references. Existing fixed controls remain backward-compatible verified shortcuts, not the sole supported interaction model. Dynamic discovery is not authorization: reviewed effect/operation scope and native permission checks still apply to every action. Unknown effects fail closed; no arbitrary evaluate, JS, selectors that bypass scope, raw CDP or general remote browser control.

### Execution and readiness
Use Playwright locators and actionability, bounded waits for relevant visible state and product data; DOMContentLoaded alone is not READY. Define NAVIGATING/LOADING/READY/PARTIAL/FORBIDDEN/AUTH_REQUIRED/UPSTREAM_ERROR with evidence of required UI, object, time/filter and scope. Avoid blanket sleeps and global network-idle assumptions. Return post-action observation/delta when useful. Compare UI with the verified API object and readback; never report success solely because an input event was dispatched. Maintain per-binding serialized state-changing browser actions with bounded queues/cancellation, while independent authorized reads may overlap where proven safe. Optimize redundant round trips by measurement, not weakening identity proof, native RBAC or effect enforcement.

Use structured API queries for large datasets and exact object IDs, then open the same authorized object in the browser and verify readiness. A bounded typed batch may combine reviewed navigation/read-only interactions/observation/capture, with preconditions, per-step validation, deadline, ordered results and stop on failure. No arbitrary scripts, unverified mutations, automatic uncertain-write replay, privilege expansion or approval reuse. Report partial outcomes and whether an effect is uncertain.

### Evidence and delivery
Separate ephemeral login JPEG, AI visual preview, and original report PNG. Render genuine device pixels, not upscaled screenshots. Candidate presets: Full HD 1920x1080 DPR1; detail 1280x720 DPR2 -> 2560x1440; wide 2560x1440 DPR1; ultra detail 1920x1080 DPR2 -> 3840x2160. Qualify pinned browser behavior, CSS versus device geometry, actual render quality, responsive reflow and state restoration. Choose safe bounded region/element, viewport, or full-page/tiled capture where supported; virtualized rows are not automatically captured. Revalidate visible object, role/scope, filters, readiness and secret masking before/after. Keep actual PNG dimensions, bytes, SHA-256, capture time, scope and masking state; previews/annotations are distinct artifacts, never substituted for original bytes.

Existing 8 MiB/file, 24 MiB/session, eight items, five-minute expiry, 3 MiB preview and 512 KiB chunks are implementation baselines, not permanent product targets. Size caps and retention by measured concurrent workload; bound aggregate memory and avoid unnecessary copies. Preserve existing scoped MCP resource/chunk fallback. Qualify actual client-supported authenticated binary materialization in ChatGPT and Claude before selecting a new route. No anonymous files, public signed links that bypass identity, external uploads, secret exposure or manual Base64 transcription as acceptance. Actual template PPTX and DOCX media hashes and rendering must match original captures (P2/U14).

D07: JS/TS owns Playwright/DOM/reference/readiness/UI integration. Rust owns existing core and measured hot-path projection, bounded transport, hashing/resource processing where beneficial. Prefer official APIs and small adapters to forks. No blanket Rust rewrite. See BROWSER_RESEARCH and TEST_PLAN A01-A08 for verification.

### Universal file transfer (Core, Rev18 addendum 2026-12-05)

**Decision.** File download and upload are ordinary browser behavior. They live in the Generic Browser Core and work on any approved web application without product code. They are not a Stellar Cyber feature, not a Product Adapter feature, and have no URL allowlist, no per-product adapter and no per-file-type adapter. The target application's own authorization and file handling decide what may be downloaded or uploaded; a target denial is returned as the target's denial. ISOC keeps the existing service boundary: destination and TLS pin, per-member isolation, size and time bounds, cleanup, masking of diagnostics. Files are opaque bytes: ISOC never parses, executes, transcodes, validates the format of, or content-filters them. The reviewed download/upload contracts (text-only, 2 MiB, exact name; single-form upload with confirmation) stay as the reviewed profile and rollback path and are neither extended nor imported by the Core (UB09).

**Investigated state at `3f11715`.** (1) `pinned_browser_proxy.mjs` answers any response whose `Content-Disposition` contains `attachment` with 403, except an exact reviewed download marker. (2) `browser_binding.mjs` launches the persistent context with `acceptDownloads:false`; `blob:` URLs never cross the relay, so blob and `a[download]` downloads are cancelled by Playwright. (3) On the universal act path `playwright_navigation.mjs` returns `FILE_TRANSFER_UNAVAILABLE` for `input[type=file]` and `a[download]`; `upload`, `request_upload` and `download` act kinds exist only for the reviewed profile. (4) The relay buffers a request body up to 2 MiB and a response up to 32 MiB; browser profile and relay directories are on `/dev/shm` (tmpfs, startup sweep of stale directories). (5) `session_artifacts.mjs` keeps PNG captures and validated text downloads in memory (8 MiB per file, 24 MiB per session, eight items, five-minute TTL); `artifact_fetch(id, offset)` already delivers 512 KiB chunks with per-chunk and whole-file SHA-256 and re-authenticates each read. (6) The MCP surface has no way for a client to hand file bytes to the browser.

**Download (Core).**
- Accept every Chromium download: attachment responses from links, form POST, `window.open`, navigations to non-renderable content, `a[download]`, `blob:` and `data:` URLs created by page scripts, and fetch/XHR-then-blob patterns. Use Playwright `acceptDownloads:true` with a per-binding download directory and consume the `download` event; forward attachment responses through the relay unmodified in the universal profile (no 403). The reviewed profile keeps its current behavior.
- Stream the bytes into the Artifact Engine spool (below) as kind `download`; delete Playwright's temporary file immediately after ingest, also on failure, cancellation and timeout. Never alter bytes.
- Metadata (all verifiable): `id`, `uri`, `kind`, `name` (the filename the browser derived from `Content-Disposition` or the `download` attribute, preserved including non-ASCII; only the on-disk leaf is sanitized and `name_adjusted` is reported when that differs), `mime_type` with `mime_source` (precedence: response `Content-Type` observed by the browser for that download, `Blob.type` observed for blob downloads, extension map, `application/octet-stream`), `bytes`, `sha256` (computed while streaming over exactly the stored bytes), `captured_at`, `expires_at`, `scope.origin`.
- Discovery: an act or navigation that triggers a download returns the completed downloads in its result (`downloads` array of metadata) within the action settle window; a read-only `artifact_list` tool lists current artifacts of the caller's own binding for late or earlier files. Typed outcomes: `DOWNLOAD_FAILED`, `DOWNLOAD_CANCELED`, `FILE_TOO_LARGE`, `FILE_QUOTA`, `ARTIFACT_LIMIT`, `AUTH_REQUIRED`. A target denial (403 page, in-app error) is not rewritten.
- Delivery to the client reuses `artifact_fetch(id, offset)` and `resources/read`: ordered chunks of at most 512 KiB, each with chunk SHA-256, whole-file SHA-256, `next_offset`, `complete`; the existing whole-read concurrency bound and `ARTIFACT_READ_BUSY` redirect to chunks apply. Serving reads must read the spool file by range, never buffer a whole large file.

**Upload (Core).**
- Staging: a client-to-service chunked path (new minimal tool, for example `file_put` with `upload_id`, `name`, `mime_type`, `total_bytes`, `sha256`, `offset`, `data_base64`; each call at most 512 KiB decoded; commit when the last range arrives and size and SHA-256 match) creates an artifact of kind `upload` in the same store. Out-of-order, duplicate-conflicting, oversized or mismatching input is rejected with a typed error and the partial upload is removed. Any existing artifact of the caller's binding (a download from another application, a capture) may also be supplied by `id` without re-sending bytes.
- Attachment to the page: the universal `act_ref` action `upload` takes the element reference and one or more `file_ids`. Targets: (a) `input[type=file]`, visible or hidden, `multiple` honored; (b) any clickable reference whose activation opens a native file chooser (the Core arms the Playwright `filechooser` event with the click and answers it); (c) drag-and-drop zones are supported only if a faithful `DataTransfer` drop is implementable within the same bounds, otherwise they return `UPLOAD_TARGET_UNSUPPORTED` and are listed as a known limit (never silently ignored). `input.files` change and `input`/`change` events are native.
- Fidelity: name, MIME type, size and bytes must reach the page as the staged file. Playwright rejects in-memory payloads above about 50 MB, so use a buffer payload (exact name and MIME) for small files and a path-based `setInputFiles` from a spool leaf with the preserved name for large ones; where the path variant makes the browser infer the MIME type from the extension, record that in the result and test it. Chromium sends the application's multipart/XHR body directly through the universal tunnel. Staged files remain subject to the artifact quotas.
- Result: `SUBMITTED`-style status is not claimed. The act returns the files attached (`id`, `name`, `bytes`, `sha256`) and the observed outcome of the browser event; whether the application accepted the upload is read back from the page, like any other UI result. A target denial is the target's.

**Artifact Engine reuse and limits.** Extend `session_artifacts.mjs` rather than adding a second store. New kinds `download` and `upload` use a private per-binding spool directory (mode 0700, random name, owner marker with PID and start time, same stale-sweep mechanism as browser profiles); bytes are never written under user-chosen names except as a sanitized leaf inside a UUID directory. Streaming SHA-256; range reads; hashes and sizes are fixed at ingest. Starting values, all configurable and to be tuned by the ten-user measurement, not product targets: spool root on tmpfs (`/dev/shm`) by default to keep the memory-only property, with an optional operator-set root; 64 MiB per file, 128 MiB per binding, 1 GiB global, 16 items per binding, TTL 5 minutes extended while chunks are being read up to 30 minutes, delivered files evicted as today. Limits answer with typed errors and never silently truncate. Existing PNG capture limits are unchanged.

**Isolation and cleanup.** Artifact IDs are random UUIDs and every read, list and attach re-verifies the caller's binding and AI authentication; no operation accepts a path, URL or another member's ID. Spool and Playwright download directories belong to one binding and are removed on delivery completion, expiry, logout, hand-back loss, binding disposal, idle expiry, roster removal (SIGHUP), service stop, and by a startup sweep after a crash or `kill -9`. File names, contents and URLs are not written to logs or diagnostics; counts, sizes and typed outcomes only.

**Verification (gate UB10).** Real Chromium fixtures on two apps: attachment by link, by form POST, by `window.open`; blob by `a[download]` and by script-created object URL; data URL; CSV, JSON, PDF, ZIP, PCAP and random binary byte-identical with equal SHA-256; non-ASCII and spaced names; a file above one chunk and above the buffer boundary; upload through visible and hidden inputs, multiple files and a button-triggered chooser, with the server-received bytes, name, MIME type, size and SHA-256 compared; staging error cases; two-member isolation; cleanup after logout, disposal and a killed service; quota and limit errors; ten users transferring concurrently with RSS and spool measurements; the chunked service round trip over MCP HTTP; the reviewed-profile download/upload tests unchanged; UB09 ratchet unchanged. Real ChatGPT and Claude file use is real E2E only and stays NOT RUN until a user login is available.


## Generic Browser Core — mandatory P1 architecture correction (2026-12-03)

> **HISTORICAL / SUPERSEDED (Rev18, 2026-12-04):** The layer table below is partly superseded: the 'Effect enforcement' layer and the reviewed-contract role of the 'Optional DP adapter' are replaced by destination-bound pass-through and native authorization. 'Destination/session', 'Generic renderer + Human Viewer' and 'Generic AI observation/control' stay. Kept as a factual record; it is not a development instruction. Operative direction: [UNIVERSAL_BROWSER](UNIVERSAL_BROWSER.md) and the ROADMAP section "Operative roadmap (Rev18)".

This is a correction of P1-V/P1-A, not a second browser product. A browser must render the approved application normally without a hand-maintained per-page resource/API inventory. Separate reusable browser mechanics from optional product adapters. The supported service remains Stellar Cyber; a non-DP controlled web fixture proves reusable core behavior (DR Control is a possible future consumer, not an authorized deployment target). No new service, browser engine or unrestricted public browsing proxy.

| Layer | Responsibility | Boundary |
|---|---|---|
| Destination/session | Approved enrollment target, isolated browser, origin, DNS, TLS, approved dependent origins, limits and cleanup | Always enforced, including redirects/subresources, popups, workers and downloads; no arbitrary destination or secret export |
| Generic renderer + Human Viewer | Browser-native document, script, style, font, media, asynchronous data and normal login/MFA/SSO behavior within the validated destination policy; accurate input and streaming | Human-only login views; do not expose login pixels, credentials or session to AI. Stop human control at verified hand-back. Necessary rendering traffic is not a new AI operation |
| Generic AI observation/control | Visible DOM/ARIA, dynamic references, native actionability, scroll, input, selection, navigation and bounded visual fallback, readiness and original PNG | No fixed per-menu control registry as prerequisite for safe interactions. Separate observation from authorization. Before dispatch verify context, authority and applicable effects; recheck actual outcome |
| Effect enforcement | Reliable execution-boundary policy for AI-triggered effects, including delayed/indirect browser requests | Unknown or prohibited effects remain denied; confirmation remains bound to exact approved effect; HTTP verb, DOM label, same origin or user role alone are insufficient |
| Optional DP adapter | Reviewed direct API operations, native identity/scope proof, exact business-object verification, product-specific readiness or effect contracts when needed | Keep verified existing operations and shortcuts; no adapter dependency for ordinary rendering, discovery or generic safe controls |

Do not solve the failure by accumulating /media, /api/system_info, /api/ui-settings-default or new product routes one by one. Inspect actual unauthenticated boot and native browser dependencies first. Compare normal Chromium rendering and the candidate on the same approved target; classify missing resources and evidence. Allow necessary browser-native rendering under the existing approved network/data boundaries. Human login traffic and AI-triggered effects are different concerns, but page scripts can generate both; do not infer safe effects from background timing, HTTP method or request initiator alone. AI-phase rendering must not gain mutation authority. If a proposed transport/policy design cannot reliably distinguish permitted effects, retain fail-closed enforcement for those actions, identify the precise limitation, and qualify an alternative. Do not remove the existing enforcement until equivalent protection is demonstrated; changes that expand authentication/permission authority require separate owner approval. No blanket route allow-all, raw HTTP, arbitrary JS or credential access.

Implementation seam: generic renderer, viewer, semantic/ref registry, action executor, readiness and capture have no imports of DP route/control catalog. Inject bounded destination/session and effect interfaces plus optional product adapter. Generic browser tools must be able to discover new visible controls and execute permitted interactions without adding product-specific source constants. Product helpers can optimize, not replace the common path. Use native browser primitives and verified action results; do not infer all arbitrary UI actions are harmless. For controlled fixtures provide a known effect oracle independent of page-specific route lists. Production actions lacking trustworthy effect evidence are explicitly unavailable, not silently executed. No broad native-effect safety claim solely from a fixture.

The binding enters `HUMAN` for trusted login, `HUMAN_VERIFIED` after native account proof and `AI` after explicit hand-back. In the credential-free real DP comparison both login policies rendered the fields and advanced frames. The earlier policy blocked fonts and two background reads. The historical client loader failure remains unexplained. Bounded viewer diagnostics distinguish rendering progress from delivery.

The native composition injects a DP surface adapter for exact object routes, control shortcuts and readback validation. The generic engine also runs without that adapter against two fixture revisions. For additional DP pages, one operator-reviewed ordinary browser profile can cover a document family, its rendering resources and its asynchronous reads. Each rule has an exact method and browser destination. An ordinary background GET may explicitly opt in to one canonical `cust_id`, matched against the tenant digest from the trusted native identity proof. All other query variations require their own reviewed support. Where verified, a whole UUID path segment represents an object identifier and avoids registering every object. The profile is bound to the DP origin, TLS pin and observed native build. Reviewed ordinary render/data requests (not document navigation or manual approvals) can initialize after full native identity proof and while exclusive hand-back is being verified; AI control and ordinary document discovery activate only after trusted hand-back. A separately reviewed ordinary POST read may declare exact JSON body and native tenant digests. No dynamic body inference or live contract is implied. Exceptional reviewed reads use the existing member approval channel. Same-origin GET requests can still have server-side effects or expose secrets. Chromium metadata and route names cannot establish read-only behavior, so unreviewed requests remain denied. Live authenticated coverage for the ordinary profile remains NOT_RUN.

Completion requires TEST_PLAN G01–G06 plus V01–V07, A01–A08 and existing user gates. Reproduce the actual DP pre-login loading regression without credentials, prove ready-to-input page and stream updates, then run a second non-DP app without a product adapter (new routes, labels, asynchronous resources and controls) and negative effect/isolation tests. Record actual results, blocked effects, latency and resource usage. Only then request live user login; real DP and actual ChatGPT/Claude acceptance remain separate.
