# Development Roadmap

**Service-first scope (D09):** up to 10 concurrent users, same or different user-entered approved DPs, native DP login only, approved SE/partners, 30-minute inactivity expiry. P1 prioritizes replacement of the single-owner/fixed-account admission path and P3/P5 require 10-user isolation and capacity evidence. P6 (later): personal Linux installation using the same core; not a first-release gate. Do not change existing functional or security requirements.

## P1-V — Native Login Viewer productization (2026-12-02, owner-directed roadmap refinement)

**Priority:** immediate P1 usability remediation before the next complete live-client acceptance. P2 original PNG delivery and independent P3/P4 work continue where unblocked. D07/D08/D09 and all existing security/user gates remain. Do not launch a competing product worker.

Baseline: implementation HEAD 07dc01e; service feature commit 668e9bf, CI success at 07dc01e and independent session tests 17/17 PASS. Owner's actual ChatGPT login and hand-back previously succeeded, but reported slow rendering, whole-image focus outline, unnatural pointer/click and empty post-login Dashboard. Latest live login/hand-back log at 22:52 KST is historical partial evidence, not full product acceptance. Source inspection confirms whole PNG polling with a 500 ms delay plus capture/transfer, shared frame/input flight, hidden textarea focus and fixed text cursor. HUMAN-mode denial of ordinary DP requests explains the incomplete post-login page; it is not evidence of DP RBAC failure. Do not relax that policy to make a loading screen look functional.

| Work | Priority / deliverable | Exit evidence | State |
|---|---|---|---|
| P1-V0 | Measure baseline and qualify installed Playwright 1.63.0 Screencast | Synthetic, credential-free Chromium fixture; actual JPEG callback and viewport metadata; compare input-to-render latency, bytes, CPU/RSS, changed-frame throughput; no recording | PLANNED |
| P1-V1 | Replace screenshot polling with event-driven browser-only live view | Existing Playwright screencast callback, bounded binary frame transport, independent ordered input, correct viewport mapping, responsive pointer/focus; no unbounded buffers or raw protocol exposure | PLANNED |
| P1-V2 | Product-grade trusted sign-in journey and exclusive hand-back | Human authentication through existing DP UI; explicit consent and hand-back; verified ready state instead of incomplete Dashboard, clear cancel/timeout/reconnect/completion; no repeated login on valid native-session reuse | PLANNED |
| P1-V3 | Security, resource and lifecycle regression | Two-member isolation, expiry/revoke/hand-back closure, no recording or secret telemetry, slow-client/backpressure/disconnect tests; 1 and 10-user fixture measurements and cleanup | PLANNED |
| P1-V4 | Actual ChatGPT and Claude acceptance | Real DP login/MFA, hand-back, 10–15 min active operation and legitimate reconnect without unnecessary login, ordinary UI/API reads, original PNG delivery remains separate P2; independent audit of exact candidate | NOT_RUN |

Preferred engineering direction: use the official installed Playwright Screencast API (onFrame, no recording path) and a small authenticated binary streaming adapter in the existing service. Compare mature WebSocket library ws and existing Steel cast UX as reference; no new browser engine/service, external SaaS, raw CDP, VNC dependency, or blanket language rewrite. The exact transport and quality/frame policy are evidence-led, not a new owner-approved authentication policy. See [viewer research](VIEWER_RESEARCH.md), DESIGN and TEST_PLAN. Keep the existing approved login and native authorization boundary, separate live-view JPEG from original report PNG; no claims of measured performance or completion yet. Supersede stale P1 NOT_RUN-only statements with the partial live evidence above.


## Current execution order — D08/D09 / Owner Revision 13
Browser First, API Optimized. Older numbered phases remain acceptance obligations, not the current implementation priority. Preserve all existing API work, including draft PR #92 and uncommitted changes; no competing product implementation. Claude coordinates Codex; ChatGPT owns documents and bounded feasibility verification.

| Priority | Deliverable | Exit evidence | Current evidence |
|---|---|---|---|
| P0 | Select direct Playwright using actual reference PoC | Real human login/MFA, exclusive hand-back, same-session authenticated DP control and capture | Runtime decision COMPLETE by owner; reference feasibility PASS; full PoC NOT_COMPLETE (see evidence) |
| P1 | Central service native login and direct Playwright | Per-connection trusted enrollment, user-selected validated DP, own native account/role, exclusive hand-back, bounded browser and 30-minute idle expiry | Launcher and single-owner candidate (fixture/dev path) PASS; D09 member path implemented: per-member invitation, own DP address/account with SSRF + TLS-pin validation, consent bound to member, lease-bounded admission (cap = maxSessions), 30-minute idle expiry; real-stack two-member/two-DP synthetic test PASS; roster removal ends a member's running session at once and idle expiry closes real sessions (real-stack synthetic PASS); development service running at `https://dp.isoc.ooo/mcp` and reaches the real DP login page through the product (docs/evidence/2026-12-02-dev-service-e2e-readiness.md); real DP login/MFA/hand-back NOT_RUN |
| P2 | Original artifact delivery (independent of P1 implementation) | Actual ChatGPT + Claude, each PPTX + DOCX using user template, rendered pages and matching embedded PNG bytes; authorization, TTL/cleanup | Server embedding PASS; chunked original delivery (512 KiB) IMPLEMENTED/SYNTHETIC_TEST_PASS; client-native delivery NOT_RUN for the new path; template/render NOT_RUN |
| P3 | Hybrid API/UI and 10-user isolation | Same-user API/browser; same-DP and mixed-DP concurrent users; capacity saturation/recovery and native role/tenant/TLS/effect tests | Candidate fixtures; unit-level same-DP/mixed-DP/capacity/foreign-access tests PASS, real-stack two-member, ten-binding saturation/recovery and cross-member artifacts SYNTHETIC_TEST_PASS; local idle resource sample recorded; real-DP ten-user acceptance and service-host sizing NOT_RUN |
| P4 | Remaining approved product functionality | Preserve API candidates; supported UI or API for all approved post-installation, ATH, dashboards, IDS, enrichment and previous representative operations; actual readback/propagation/denial/cleanup | Draft PR #92, unaccepted |
| P5 | Central service delivery and final qualification | 10 concurrent users, actual two-client/DP acceptance, measured resource sizing, exact candidate CI, independent security audit and separate release approval | Central example and local systemd smoke SYNTHETIC_TEST_PASS. Deployment-host qualification, independent audit and release approval NOT_RUN |

D08/D09 authorize proceeding directly to P1 and independent P2 work using the real-DP reference proof. Steel login/hand-back is reference only; do not ship or continue qualifying Steel/Steel MCP or Playwright MCP. One existing ISOC gateway and direct Playwright, existing Rust Core, one session manager. No additional architecture-freeze gate for Steel MCP or artifact delivery; those actual product artifact and security acceptance requirements remain. Do not reuse the temporary reference viewer as production code or expose raw CDP. Claude coordinates Codex in the existing workstream, preserving PR #92 and dirty files. Continue P3–P5 as dependencies permit; no release or production approval. Scope remains Stellar Cyber only, no report engine or additional LLM.

P0 evidence 2026-12-02: user login/MFA, fixed viewer hand-back, same-session Playwright Dashboard/Alert/Case/Panoramic/Analysis, search, 24 PNGs, byte-identical server-side PPTX/DOCX embedding, logout and teardown PASS; client-native binary delivery FAIL; discriminating filter PARTIAL; rendered documents and user templates NOT_RUN. Steel MCP authenticated control NOT_RUN, removed as a required gate by Revision 12. Full product acceptance is still outstanding. See docs/evidence/2026-12-02-steel-real-dp-poc.md.


## 범용 표준 MCP 호환성 (2026-12-02 Owner 지시)

ISOC MCP는 ChatGPT/Claude 전용이 아니라 표준 원격 MCP로 개발한다. 기존 ISOC Authenticated Web MCP(crates/isoc-oauth)에서 검증한 OAuth/DCR/CIMD/Redirect 정책을 기준으로 삼고, 특정 클라이언트 하드코딩 없이 보안 정책(PKCE S256, resource 바인딩, 구성원 바인딩 1회용 nonce, scope `mcp:tools`, 등록 callback 검증)을 유지한다. 1차 사용자 E2E는 ChatGPT와 Claude, 이후 Claude Code·Codex·기타 클라이언트.

| 항목 | 기존 Web MCP | 이전 상태(a4db928) | 현재 | 상태 |
|---|---|---|---|---|
| Redirect 정책 | 번들 데이터(ChatGPT/Claude/Cursor 정확 일치 + `chatgpt.com/connector/oauth/<id>`) + 추가 설정 | 배포 설정에 callback을 직접 나열해야 하며 ChatGPT 계열은 설정 의존 | `redirect_policy.mjs` 번들 기본값, 설정은 추가만 가능(빈 목록 허용) | 구현·단위/실스택 테스트 |
| Native loopback (Claude Code, Codex) | `http://localhost/127.0.0.1/[::1]`, 임의 단순 경로, 포트 가변, 토큰 교환 시 정확 일치 | 설정에 호스트+경로 템플릿 등록 필요 | RFC 8252 일반 규칙(설정 불필요), 등록된 호스트·경로 고정, 포트만 가변, 토큰 교환 시 실제 callback 정확 일치 | 구현·테스트 (실제 Claude Code/Codex 클라이언트는 NOT_RUN) |
| CIMD (client_id = HTTPS URL) | 지원(ChatGPT `https://chatgpt.com/oauth/client.json`) | 미지원 → URL client_id는 `client_unknown` | `client_metadata.mjs`: 엄격한 id 문법, 공인 주소만, 리다이렉트·쿠키·프록시 없음, 4s/8s·64KiB·동시 8·캐시 128/≤300s, 문서 redirect_uris는 서버 redirect 정책을 만족해야 함, auth method `none`만 | 구현·테스트 (실제 ChatGPT 연결은 사용자 재시도 대기) |
| AS 메타데이터 | `client_id_metadata_document_supported` 광고 | 없음 | `true` 광고, DCR(`/register`)도 유지 | 구현·테스트 |
| 알 수 없는 authorize 파라미터 | 무시 | a4db928에서 무시로 수정 | 유지 | 완료 |
| `resource` | 정확 일치 또는 생략 | 동일 | 동일 | 일치 |
| Refresh 재사용 탐지 | 있음 | 있음(spent 토큰 재사용 시 grant 폐기) | 동일 | 일치 |
| CORS 허용 origin | 정책에서 파생 | 배포 설정 redirect에서 파생 | 번들·추가 정책의 HTTPS origin에서 파생 | 구현 |
| Origin `null` POST | request-bound 쿠키+fetch metadata 조건부 허용 | 거부(`post_origin` 진단) | 증거 없이 완화하지 않음. 실제 거부가 `post_origin`으로 관찰되면 구성원 쿠키·nonce 조건부로 검토 | 보류(증거 대기) |
| 같은 origin의 임의 CIMD callback | 허용(단순 경로) | 해당 없음 | 허용하지 않음: 문서 callback은 서버 정책/추가 설정에만 허용(범용 클라이언트는 `redirects`에 정확 callback 추가) | 의도적 차이 |

남은 검증: 실제 ChatGPT·Claude·Claude Code·Codex 클라이언트 연결은 사용자 재시도 또는 클라이언트 설치 환경이 필요하므로 NOT_RUN으로 유지한다. 거부 원인은 `journalctl -u isoc-mcp-dev | grep -E 'consent_rejected|client_metadata'`로 확인한다.


## 실사용 E2E 1차 결과 후속 (ChatGPT: Continue 후 "Connection wasn't completed")

관측(사용자 보고 2026-12-02 18:43 KST): 플러그인 등록·회원 인증·DP 주소 등록 성공 → Continue → ChatGPT로 복귀하며 오류. 서버 로그는 `POST /authorize 302` 뒤 `/token` 없음, 회원 화면에 Pending trusted logins 없음.

| 항목 | 내용 |
|---|---|
| 확인된 구조 결함 | Continue(`POST /authorize`)가 Native DP 로그인 완료까지 최대 5분간 열린 채로 대기했고, 로그인 링크는 별도 탭의 회원 화면에서 찾아야 했다. 장시간 열린 요청은 ChatGPT 웹뷰·프록시·브라우저의 연결 종료에 취약하며, 종료되면 승인이 abort → 바인딩 폐기 → 오류 302가 되고 로그에는 사유가 남지 않았다(관측 증상과 일치). |
| 원인 확정 여부 | **미확정.** 같은 서버 코드·실제 DP(`remote.isoc.ooo:6002`)·CIMD(ChatGPT) 조합을 로컬 HTTPS 앞단으로 재현했을 때는 링크가 약 8초 뒤 정상 게시됨(바인딩·DP 접속·상태 조회 모두 정상, systemd 샌드박스 제약 하에서도 Chromium 기동 확인). 실서버 nginx 경로 재현은 운영 로스터를 변경해야 해 수행하지 않음. 따라서 근본 원인을 추측으로 단정하지 않고, 취약한 구조 자체를 제거하고 거부 단계 진단을 추가했다. |
| 수정 1: 같은 탭 연속 흐름 | Continue는 즉시 `303 → /authorize?continue=1`. 서버는 승인(Native DP 바인딩·로그인 대기)을 서버 내부에서 진행. 같은 탭이 "Preparing your DP sign-in" 대기 화면(1초 자동 갱신) → 회원 본인의 Trusted login 뷰어로 자동 이동 → DP 로그인/MFA → Return control → 같은 탭이 Gateway로 복귀 → 인증 코드와 함께 ChatGPT/Claude callback으로 `302`. 별도 탭에서 링크를 찾을 필요 없음(회원 화면 링크는 보조로 유지). |
| 보안(유지/추가) | 인증·권한 검증 약화 없음. 연속 페이지는 로그인한 회원 + 같은 브라우저(HttpOnly·Secure·SameSite=Strict 쿠키) + 해당 회원의 진행 중 승인 1건에만 응답. 최종 redirect는 기존과 동일 규칙으로 봉인(등록 callback·code xor error·RFC 9207 `iss`), 코드는 1회용 hand-off(120초). 로그인 링크는 이 Gateway의 `/native-login/` 경로일 때만 따라감. 뷰어의 복귀 경로는 고정 same-origin 경로만 허용(`//host` 형태 거부 테스트 포함). 같은 회원의 새 Continue는 이전 시도를 취소하고 DP 슬롯 반납을 기다린 뒤 시작. |
| 수정 2: 거부 사유 진단 | 로그에 고정 어휘만 기록: `native_approval`(`consent_not_approved`/`admission_refused`/`capacity`/`aborted`/`binding_failed`/`login_not_verified`/`login_verified`), `consent_flight`(`failed` + OAuth 오류 코드), `consent_rejected`(`flight_unknown` 등). 사용자 입력값·토큰·주소 미기록. |
| 검증 | `same_tab_flow.test.mjs`(5 tests, 변이 5종 모두 검출), 뷰어/채널 테스트, 실제 DP 화면이 같은 탭 뷰어에 표시되는 재현(1280x720), 로그인 검증 실패 시 같은 탭이 `…?error=access_denied&state=…&iss=…`로 복귀 확인. |
| NOT_RUN | 실제 ChatGPT/Claude에서의 Continue→DP 로그인→MFA→Return control→`/token`→MCP 연결 완료(사용자 E2E). 실제 DP 계정 로그인·MFA는 사용자만 가능. 서버 nginx 경유 재현. |

## 인증·세션 수명주기 재검토 (실사용 E2E 3차: 로그인 후 약 2분 뒤 Reconnect)

세 수명을 분리한다. 상세 원인·수정·테스트는 `docs/evidence/2026-12-02-dev-service-e2e-readiness.md` 후속 4.

| 수명 | 단위 | 끝나는 조건 | 끝나도 유지되는 것 |
|---|---|---|---|
| MCP transport | HTTP 세션(`Mcp-Session-Id`) | 재`initialize`(새 세션이 대체), Grant 종료, 서비스 종료 | OAuth Grant, DP 세션 |
| OAuth Grant | 토큰(Access 10분, Refresh 회전) | 사용된 Refresh의 Replay(보안), 1시간 무갱신, 절대 8시간, 클라이언트 revoke, 회전 한도 | **DP 세션**(Replay 제외) |
| DP Native Session | 회원별 서버 측 브라우저 | DP 세션 종료·30분 유휴(binding 자체 종료), explicit logout, 멤버 제거·키 교체, 서비스 종료, Replay | 없음 |

- 갱신: 같은 Refresh Token의 병렬 요청은 하나의 갱신에 합류, 응답 유실 재시도는 60초 이내·후속 토큰 미사용 시 같은 응답. 이전 Access Token은 30초 유예. 그 밖의 재사용은 Grant 폐기(`replay`, DP 세션도 폐기)를 유지한다.
- 재인가: Grant가 보안 이벤트 없이 끝나면 DP 세션을 회원 기준으로 보관하고, 같은 회원이 다시 승인하면(회원 로그인·동의 유지) DP 로그인 없이 이어받는다. DP 로그인 상태·DP 대상이 달라졌으면 폐기 후 새 로그인.
- 정책 결정(오너 확인 필요): Grant 슬라이딩 1시간·절대 8시간, 클라이언트 revoke를 소프트(DP 세션 유지, 30분 유휴로 한정)로 취급, Replay는 DP 세션도 폐기. 기존 Web MCP는 연결 30일·Access 15분·사용된 Refresh 재사용 시 연결 폐기.
- 한계(NOT_RUN): 실제 ChatGPT/Claude 장시간 연결·재연결, 실제 DP에서 로그인 유지 시간, 로그인 뒤 DP 화면 차단(HUMAN 모드 403)의 실제 DP 거동.

## 독립 감사 후속 (ChatGPT 감사, 기준 HEAD 4ce82a2: CI PASS, 43/43 PASS, CONDITIONAL PASS)

D07/D08/D09, Native DP 인증·RBAC, Rust Core, 직접 Playwright, 최대 동시 사용자 10명은 그대로 유지한다. 전체 재설계 없이 아래 항목만 처리한다.

| ID | 발견 사항 | 처리 | 상태 |
|---|---|---|---|
| F-01 | MCP 2026-07-28(stateless: `initialize`·`Mcp-Session-Id`·GET stream 제거, `server/discover`, `Mcp-Method`/`Mcp-Name` 헤더, `resultType`, DCR deprecated → CIMD 권장) 호환성 | 현재 서버는 SDK 1.32.2(최대 2025-11-25)로 2025 era만 제공. 규격상 신규 클라이언트는 modern 요청 후 400이면서 modern 오류 본문(-32020..-32099)이 아닐 때 `initialize`로 폴백하므로, 폴백 계약을 `protocol_compat.test.mjs`로 고정(modern 요청 → 400 비-modern 본문, `server/discover` 4xx, `initialize` 2026-07-28 제안 시 2025-11-25로 협상, 2025-11-25·2025-06-18 SDK 클라이언트 정상). CIMD/RFC 9207 `iss`는 이미 구현. 재연결 시 이전 MCP 세션을 대체(이전: 409 잠김). Stateless 프로파일(SDK v2 `createMcpHandler` 또는 per-request 핸들러, `server/discover`, 헤더 검증, `resultType`)은 실제 ChatGPT/Claude의 2026-07-28 협상이 관찰되고 v2 안정성이 확인되면 별도 작업으로 진행(OAuth connection이 이미 native binding을 소유하므로 세션 제거와 충돌하지 않음) | 폴백 호환 구현·테스트 완료 / stateless 프로파일 PLANNED |
| F-02 | 신규 테스트 3종이 기본 `npm test`·CI에 미등록 | `poc/mcp/package.json` test 스크립트 등록 + `test_registration.test.mjs`가 모든 `poc/**/*.test.mjs`가 package.json 또는 `.engineering/tests.yaml`에 등록됐는지 강제 | 완료 |
| F-03 | 중앙 서비스 Egress 격리·SSRF 방어 검증 | 코드 방어: DP 주소(dp_target: 금지/비공인 대역 차단, 검증된 IP로만 연결·pin)·CIMD(공인 주소만, 검증 주소로 연결, 리다이렉트·쿠키·프록시 없음, 전체 deadline) 단위 테스트 PASS. 실 DNS 실측(dev-atlas): `127.0.0.1.nip.io`, `10.0.0.1.nip.io`, `169.254.169.254.nip.io`, `192.168.1.1.nip.io`, `localtest.me` 모두 `address_forbidden` 거부. **네트워크 계층 egress 강제(방화벽/nftables/systemd IPAddressDeny, Chromium 포함)는 운영자 설정이며 NOT_RUN** — 허용 DP 대역은 `members.json` dpPolicy(allowCidrs/allowHosts)와 일치하도록 별도 승인 후 적용 | 코드·실측 완료 / 네트워크 강제 NOT_RUN |
| F-04 | 실제 ChatGPT/Claude 원본 파일 materialization | 서버측 바이트 동일성·SHA-256·512 KiB 분할은 합성/실스택 PASS. 클라이언트가 실제 로컬 파일로 저장하는지는 클라이언트 동작이므로 사용자 E2E(시나리오 C, ChatGPT·Claude 각각 PPTX+DOCX)가 필요 | NOT_RUN(사용자 E2E) |
| F-05 | OAuth resume token 120초 vs 로그인 제한시간 | 로그인 복귀 창(`resumeTtlMs`, 기본 10분, 1초~15분, 배포에서는 member loginTtl과 동기화)과 승인 클릭 nonce(120초)를 분리. 복귀 목록은 별도 용량(256)·만료 정리 | 완료 |
| F-06 | CIMD DNS 조회 포함 전체 deadline | DNS+연결+응답 단일 deadline(기본 8초, 1ms~30s), 초과 시 작업 폐기·슬롯 즉시 반납, 요청에는 남은 시간만 부여 | 완료 |
| F-07 | OAuth 진단 로그의 사용자 입력값 | 진단은 고정 범주만 기록: resource/scope/response_type/method/redirect/Origin은 종류(kind)·개수, redirect origin은 서버가 아는 origin만, 알 수 없는 파라미터는 개수와 널리 알려진 이름만. 공격자 문자열 미포함을 테스트로 고정 | 완료 |
| 추가 | 같은 연결의 재접속(새 대화/탭)이 `409`로 잠기던 문제 | `private_http`가 같은 OAuth 연결의 새 `initialize`를 이전 MCP 세션 대체로 처리(capacity는 연결 수 기준 유지, native binding은 OAuth 연결이 소유). 거부 사유(`session_exists`/`capacity`)를 로그에 기록 | 완료(실제 클라이언트 관찰 대기) |

Phase 0 완료: 2026-11-30 Owner가 D01 Public 유지로 개정했다. Phase 1~4는 독립 구현 트랙으로 관리하며, Phase 5는 통합 인수 게이트다. 구현 상태와 실제 인수 상태를 분리한다. 수치 진행률을 임의 산정하지 않는다. Phase 완료는 아래 게이트의 객관적 증거로 판단한다.

| 단계 | 작업 단위 | 완료 기준 | 상태 |
|---|---|---|---|
| 0. Bootstrap | 확정된 문서 반영, 지정 Public 저장소 생성/확인, Engineering System 채택, 현재 Work Packet | 저장소/기준 SHA/실행 프로파일 확인, PoC 작업의 대상·범위 기록 | COMPLETE (D01 Public 유지 승인 및 실제 상태 확인) |
| 1. Technical PoC | 정상 로그인/세션, 대표 조회·변경, 권한·scope·MFA·SSO·만료, Client 접근, 코드 재사용 조사 | TECHNICAL_POC 핵심 가설 실증 및 남은 미검증 사항 명시, 최소 설계 확정 | IN_PROGRESS (P02 과거 실제 정상 로그인/조회 성공; P01/P03/P08/P09/P10 부분 검증; P04~P07 실제 미검증; 웹 로그인 연동 미구현) |
| 2. Minimum Viable Gateway | Session Manager, MCP Server, Adapter, Catalog/Tool Discovery, 보호, 감사, Linux 중앙 서비스형 및 메모리 세션 | 실제 AI Client로 기본 조회와 가역 설정, 부정 테스트 및 설치/로그아웃 통과 | IN_PROGRESS (독립 Core 후보; 실제 인수 NOT_RUN) |
| 3. Product Capability Expansion | 대표 기능과 추가 API 검증/등록, Parser/IDS 관리, ATH 및 Custom Dashboard 생성, 센서 IDS 네트워크 및 IP/Geo Enrichment 관리, Native 권한 일치 | 영역별 실제 검증, API 확장에 불필요한 업무 엔진 없음, 미검증 API 미노출 | IN_PROGRESS (Catalog 및 adapter 후보; 실제 인수 NOT_RUN) |
| 4. Centralized Deployment | 동일 Core, 서비스 접속 인증, 개인 메모리 세션/승인/감사 분리, 동시 사용 | 실제 중앙형 Client 연결·사용자 격리·동시 요청·비밀 보호 입증 | IN_PROGRESS (격리/전송 후보; 실제 인수 NOT_RUN) |
| 5. Validation & Release Readiness | 정확한 후보 HEAD 전체 검증, 실사용 E2E, 독립 보안 감사, 문서 및 운영 절차 | TEST_PLAN 최종 게이트, 실제 두 배포 및 두 Client, Owner 릴리즈 승인 | NOT_STARTED |

## 개발 실행 정책 (2026-11-30 Owner 승인)

기존 Phase 1 선행 완료 강제는 폐기한다. 단계 번호는 통합 인수 의존성을 나타내며 독립 코드 구현을 차단하지 않는다. 실제 인증 미완료, 외부 Client 미검증, CI 대기 또는 개별 작업 완료는 전체 개발 중단 사유가 아니다.

- 구현 상태: NOT_STARTED / IN_PROGRESS / IMPLEMENTED. 실제 인수 상태: NOT_RUN / BLOCKED / PASS / FAIL. 합성 테스트 통과를 실제 DP 인수 PASS로 승격하지 않는다.
- 각 트랙에서 실제 의존성이 없는 작업을 먼저 구현하고 영향 테스트, commit/push, PR/CI를 수행한다. 대기 중 다른 실행 가능한 작업을 진행하고, 각 배치 뒤 다음 작업을 선택한다.
- Native 로그인 연동은 우선순위가 높지만 실제로 차단된 작업만 보류한다. 이전 도구 차단은 해당 범위에 한정하며 우회하지 않는다.
- D01~D07, SECURITY, Native Authorization, 메모리 전용 세션, 정상 인증, 비밀 보호 및 실제 제품 인수 조건은 변경하지 않는다. 미검증 API는 개발 후보로 격리하고 실제 검증 전 실행 가능 Catalog에 등록하지 않는다.
- 인증 독립 구현은 허용하되 미검증 가정을 최종 외부 계약으로 확정하지 않는다. 공통 Rust Core와 기존 SDK/adapter를 재사용하며 불필요한 별도 엔진을 추가하지 않는다.
- 운영 배포, 고위험 변경, 릴리즈 승인 및 실제 E2E 게이트는 그대로 유지한다. 다른 프로젝트의 서비스나 포트는 임의로 변경하지 않는다.

| 실행 트랙 | 구현 상태 | 실제 인수 상태 | 다음 산출물 |
|---|---|---|---|
| A. Native 인증 | IMPLEMENTED / SYNTHETIC_TEST_PASS | REAL_PRODUCT_VERIFIED: NOT_RUN | 실제 DP 로그인·MFA와 서버 소유 세션의 신뢰된 연동 검증 |
| B. 공통 Gateway | IN_PROGRESS | NOT_RUN | 기존 Rust Core 기반 공통 실행 계약 및 중앙 서비스형 후보 |
| C. 제품 기능 | IN_PROGRESS | NOT_RUN | 대표 기능별 검증 전 Catalog/adapter 후보, 제한된 공통 실행 |
| D. 중앙 서비스 | IN_PROGRESS | NOT_RUN | 사용자별 격리, 용량 및 설치/운영 구성 후보 |
| E. 통합 인수 | NOT_STARTED | NOT_RUN | 실제 인증, 권한, Client, 전체 E2E 및 독립 감사 |

2026-12-02 D09 구현 및 합성 테스트 결과는 [Draft PR #92](https://github.com/isoc-labs/stellar-cyber-isoc-mcp/pull/92)와 [서비스 근거](evidence/2026-12-02-d09-service-member-path.md)에 기록한다. 실제 DP·Client 통합 인수는 NOT_RUN이다.

## 개발 운영 방식

대상 저장소 AGENTS.md와 .engineering/project.yaml을 먼저 읽고 필요한 표준/테스트/릴리즈 계약만 확인한다. 현재 Engineering System 1.7.0을 실제 immutable baseline과 함께 채택하고, 현재 사용자 지시 및 execution profile에 따라 ChatGPT Chat을 구현 경로로 사용한다. 새 저장소는 canonical adoption 절차를 적용하며 빈 저장소의 테스트 면제는 임시 bootstrap으로만 취급한다.

단일 현재 Work Packet에 목표, 상태, 검증 근거, 다음 실행 작업을 기록한다. 기존 변경사항 보존, 영향 테스트 우선, coherent commit/push, PR/CI 검증 및 actionable review 조치. 현재 상태의 재조회로 완료 여부를 판단하고 반복적인 전체 테스트와 작업 단위마다 Issue를 생성하는 행위를 피한다.

## 현재 Work Packet

- [ACTIVE Issue #2](https://github.com/isoc-labs/stellar-cyber-isoc-mcp/issues/2): 전체 로드맵 구현 및 통합 인수; P01~P10 실제 검증 유지.
- 현재 HEAD, PR/CI, 결과 및 다음 작업은 해당 Issue를 기준으로 확인한다.
- D01~D06 확정. 기존 직접 HTTP 로그인 CLI는 실제 인증 실패 후 폐기했으며 Native UI 흐름을 조사 중이다.
- 독립 MVP 구현을 즉시 진행한다. 최종 SDK/프레임워크 및 외부 계약의 확정에는 실제 인수 증거가 필요하다. D07 Rust 방향은 유지한다.

Track C includes version-specific native contracts for ATH list/detail, creation, query or correlation, conditions, schedule, supported options and approved test run/results. It also includes Custom Dashboard list/detail, creation, supported charts/widgets and layout, saved readback and native UI rendering. Both require native role/scope denial and cleanup of lab objects before integrated acceptance.

Track C also covers native Sensor Profile HOME_NET and EXTERNAL_NET options and custom CIDRs, Private IP Enrichment, built-in GeoIP settings where manageable, and Custom Geo overrides. Verify each operation on the exact lab build, including scope, defaults, IPv4/IPv6 behavior, saved readback, applied sensor or enrichment behavior, denial and restoration.

Post-installation configuration spans Tracks B–E. Track C establishes version-specific native contracts for the configuration areas in PRODUCT_SPEC. Track B exposes verified operations through the shared catalog and gateway, Track D verifies deployment and scope differences, and Track E exercises customer-provided intent through actual supported clients. Use 7.1 documentation as a discovery lead and establish 7.0.0 support separately. Acceptance requires approved settings, readback, applicable propagation and a report of observed outcomes, including unsupported or blocked items.

## Rust adoption tracks (D07; independent implementation)

- Phase 1: preserve native PoC and fix independent defects; verify Rust
  toolchain and benchmark harness using credential-free fixtures.
- Phase 2: implement shared Rust hot-path core, compare with existing SDK
  fixtures and require equivalent limits, failures and native identity checks.
- Phase 3: bounded API responses, JSON projection, catalog/schema processing;
  promote only actual verified operation contracts.
- Phase 4: concurrency, CPU/RSS and tail latency under isolated multi-user load.
- Phase 5: exact-candidate parity, load, actual client/DP E2E and independent
  security acceptance. No performance or release claim before evidence.
