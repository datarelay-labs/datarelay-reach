# Development service E2E readiness (2026-12-02)

Development only. Not a production deployment, release or security audit.

## What runs

- Service: systemd `isoc-mcp-dev.service` on dev-atlas (User `aella`, hardened: `NoNewPrivileges`, `ProtectSystem=strict`, `ProtectHome=read-only`, `PrivateTmp`, empty capability set; reload = SIGHUP), launcher `poc/cert-verify/launcher.mjs` in central mode, 10 sessions, Rust `release` profile.
- Ingress: nginx `dp.isoc.ooo` to `127.0.0.1:18548`, from `deploy/dev/dp.isoc.ooo.conf` (adds `/authorize` with a long read window and `/native-login/`). The previous live file is kept as `dp.isoc.ooo.before-d09-member-20261202`.
- MCP URL: `https://dp.isoc.ooo/mcp`. Callbacks are bundled defaults, not per-deployment configuration: ChatGPT (`connector_platform_oauth_redirect`, `connector/oauth/<id>`), Claude (`claude.ai`/`claude.com` `/api/mcp/auth_callback`), Cursor, and RFC 8252 loopback callbacks for CLI clients (Claude Code, Codex). `redirects` in the deployment config is additive and may be empty. Clients may identify with DCR or with an HTTPS client-ID metadata document (CIMD); see the ROADMAP compatibility table.
- Operator files (service user only, mode 0600): `/home/aella/isoc-mcp-dev/central.json`, `members.json` (invitation hashes, DP policy), `invitations.txt` (plain invitations, delete after delivery).
- DP policy: `remote.isoc.ooo:6002` (self-signed certificate) is approved by an operator-approved SPKI pin taken from the certificate it served on 2026-12-02. Another self-signed DP needs its own pin in `dp.approvedPins`, and a service restart (the roster reload re-reads members only). CA-valid DPs are pinned automatically.

## Observed against the running service (no DP credentials used)

- Public checks: protected-resource and authorization-server metadata 200, anonymous `/mcp` 401 with `WWW-Authenticate`, member sign-in page 200, CORS preflight accepted for claude.ai and chatgpt.com and refused (403) for another origin.
- Real product path to the real DP: dynamic client registration, anonymous authorize 401 with team sign-in link, member sign-in, DP address `remote.isoc.ooo:6002` accepted (HTTPS, address policy, pin), return to the consent request, approval, one-time trusted login link, viewer screen 1280x720 from the real DP's login page via the pinned relay; after the probe closed, the browser and profile were gone. DP login, MFA and hand-back were not performed.
- Real-stack fixture tests (real launcher, Gateway, Chromium, Rust, synthetic DPs): removal plus SIGHUP ends that member's running session at once (browser and profile removed, DP logout, token 401, sign-in refused, other member unaffected); idle sessions closed by the inactivity limit (shortened to 8 s in the test) with DP logout and zero reservations; existing two-member, cross-member artifact denial and ten-binding saturation tests still pass.

## Not verified

Real DP login and MFA through the product, native identity and role checks on a real DP, real tool use, capture and original-file delivery to ChatGPT and Claude, rendered PPTX/DOCX with user templates, ten real users, host egress firewall for the DP policy, independent audit.

## 후속 1: 감사 F-01..F-07 처리 (HEAD 4ce82a2 이후)

| 항목 | 상태 | 근거 |
|---|---|---|
| F-02 | 완료 | `poc/mcp/package.json` test 스크립트에 3종 등록, `test_registration.test.mjs`가 모든 `poc/**/*.test.mjs`의 등록 여부를 강제 |
| F-05 | 완료 | 로그인 복귀 창(`resumeTtlMs`)을 승인 클릭 nonce(120초)와 분리, 배포값은 member loginTtl과 동기화(기본 10분) |
| F-06 | 완료 | CIMD DNS+연결+응답 단일 deadline(기본 8초), 초과 시 슬롯 즉시 반납, 단위 테스트 4종 |
| F-07 | 완료 | OAuth 진단은 고정 범주만 기록(사용자 입력 문자열 미포함, 테스트로 고정) |
| F-01 | 호환 구현·테스트 / stateless 프로파일 PLANNED | `protocol_compat.test.mjs`: 2026-07-28 modern 탐색 요청은 400(비-modern 본문)으로 응답해 클라이언트가 `initialize`로 폴백, 2025-11-25/2025-06-18 클라이언트 정상 |
| F-03 | 코드·실측 완료 / 네트워크 격리 NOT_RUN | dev-atlas 실 DNS로 `127.0.0.1.nip.io`, `10.0.0.1.nip.io`, `169.254.169.254.nip.io`, `192.168.1.1.nip.io`, `localtest.me` 모두 `address_forbidden`. 방화벽 수준 egress 강제는 운영자 설정 |
| F-04 | NOT_RUN | 실제 ChatGPT/Claude 사용자 E2E 필요 |

## 후속 2: Continue 후 연결 미완료 (사용자 E2E 1차 실패)

- 같은 탭 연속 흐름(Continue → 대기 → 본인 Trusted login → DP 로그인/MFA → Return control → 자동 복귀 → callback)으로 변경. 상세와 NOT_RUN은 ROADMAP "실사용 E2E 1차 결과 후속".
- 실제 DP(`remote.isoc.ooo:6002`, pin 일치)와 CIMD(ChatGPT)로 로컬 HTTPS 앞단에서 재현: 링크 게시 약 8초, 같은 탭에서 뷰어가 실제 DP 화면(1280x720)을 표시, 로그인 없이 Return control 시 같은 탭이 `error=access_denied&state&iss`와 함께 client callback으로 복귀.
- 새 진단 로그: `native_approval`(단계), `consent_flight`(실패 코드), `consent_rejected`(`flight_unknown` 등).
- 같은 연결의 두 번째 `initialize`는 409 대신 이전 MCP 세션을 대체(재접속 막힘 방지).

## 후속 3: Native Login Viewer 입력 (실사용 E2E 블로커)

- 원인(실제 Chromium 재현): 뷰어가 화면 위 일반 글자를 전달하지 않음(특수키·클릭만), 붙여넣기는 별도 마스킹 입력칸만 가능, 서버가 텍스트를 한 번에 삽입해 칸 단위 자동 이동 MFA 입력이 깨짐, 화면 갱신 중 입력이 버려짐.
- 수정: 숨은 캡처 입력칸(타이핑·Ctrl/Cmd+V 붙여넣기·IME 조합 확정 처리), 순서 보장 입력 큐(연속 텍스트 병합, 409 재시도, Return control 전에 큐 비움), 서버는 `keyboard.type`(키 단위 이벤트)로 전달. 정책 유지: 허용 키 목록, 제어문자 거부, 2048자 제한, 화면 내 정수 좌표만, Origin·소유자 검사, 입력값 로그 없음.
- 검증: `native_login_input.fixture.test.mjs`(양쪽 모두 실제 Chromium: 클릭·타이핑·비ASCII·IME·Backspace·Tab·실제 클립보드 붙여넣기(후행 개행 제거)·Enter 제출·칸 이동 MFA 코드·빠른 혼합 입력 순서·150자 입력/삭제), `native_human_channel.test.mjs` 정책 단위 테스트(변이: insertText 회귀, 조합 가드 제거, 제어문자 제거 삭제 모두 검출).
- 실제 DP(`remote.isoc.ooo:6002`) 로그인 화면(자격증명·제출 없음): 아이디칸은 뷰어 입력 정상. 비밀번호칸은 뷰어 없이 직접 클릭해도 포커스되지 않음 — 2단계(아이디 → Next → 비밀번호) 화면으로 추정(Next 이후는 NOT_RUN, 사용자 확인 필요).

