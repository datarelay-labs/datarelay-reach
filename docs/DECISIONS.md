# Owner Decisions and PoC-dependent Decisions

상태: D01~D06 CONFIRMED | 2026-11-29 (KST) | D06 추가 확정; D01 2026-11-30 Public으로 개정

## 1. 확정된 Owner 결정

| ID | 확정 사항 | 적용 범위 |
|---|---|---|
| D01 | `isoc-labs/stellar-cyber-isoc-mcp` Public 저장소 유지 (2026-11-30 Owner 승인) | 기존 `isoc-authenticated-web-mcp` 유지. 공개 가능 코드와 문서만 반영. 인증 비밀, 고객 데이터, 제조사 기밀 및 공개 미승인 제품 내부 자료는 공개 금지. |
| D02 | Linux 서버 우선 | 개인 설치형 초기 지원 환경. macOS/Windows는 후속 요구사항에 따라 검토. 실제 AI Client 접속 transport는 PoC에서 검증. |
| D03 | 기존 AT Secu AIO 7.0.0 | 최초 Technical PoC. Lab 데이터, 정상 로그인 및 가역적인 테스트 변경만 포함. 실제 계정·빌드·테스트 범위는 실행 전 확인. |
| D04 | Lab 및 승인된 고객 환경 | PoC는 Lab 데이터만 사용. 고객 환경에서 데이터 처리 및 외부 AI 사용은 회사·고객의 승인 범위 준수. 개별 고객 승인이나 제품 배포 권한을 이 결정으로 대체하지 않음. |
| D05 | 메모리 기반 세션 | 개인형·중앙형 모두 DP 로그인 세션과 인증 비밀을 영속 저장하지 않음. 프로세스 재시작 시 정상 재로그인. 비밀 없는 설정 및 감사 메타데이터의 보관과 구분. |
| D06 | 사설/자체 서명 DP 인증서 허용 | Owner 요청으로 승인된 DP의 인증서 신뢰 체인 및 호스트명 오류를 접속 차단 사유에서 제외한다. 기본 검증은 유지하고 DP별 예외를 적용한다. SEC-10 참조. |

Owner가 D01~D05를 확정하고 D06을 추가 승인하였다. 2026-11-29 Owner 재확인: 실제 설치 환경의 다수가 자체 서명 인증서를 사용하므로 D06은 개인형·중앙형의 필수 인수 조건이며 정상 CA 인증서만 지원하는 후보는 완료로 간주하지 않는다. 이 결정은 구현 언어, 구체적인 접속 방식, 고객별 승인, 감사 보존 기간, 운영 배포를 확정한 것이 아니다. 제품 계정 비밀번호 및 OTP는 신뢰된 로그인 인터페이스에서만 처리한다.

2026-11-30: Owner는 D01을 Public 유지로 변경했다. 이 결정은 다른 보안 요구, 제품 데이터 공개 권한 또는 운영 배포 권한을 변경하지 않는다.

## 2. PoC로 결정하고 ADR은 필요한 경우에만 작성

| ID | 결정 | 판단 증거 |
|---|---|---|
| E01 | Rust 재사용 vs 최소 독립 구현 | 기존 Rust 인증·세션·MCP 구성과 실제 DP 인증 적합성, 테스트/유지 비용 |
| E02 | 정상 Local/MFA/SSO 로그인 UX | 실제 제품 흐름 및 세션 유지 가능성, 사용자 비밀 비노출 |
| E03 | MCP SDK/transport 및 접속 인증 | 실제 ChatGPT/Claude 연결 및 안전한 개인형·중앙형 접근 가능성 |
| E04 | Catalog의 정확한 스키마 및 버전 관리 | 실제 API 계약 차이와 검증 절차, 고정/동적 tool 방식의 사용성 |
| E05 | 사용자 확인 방식 및 위험 조건 | 실제 Client 연결에서 신뢰된 확인 채널, 테스트된 작업 범위 바인딩 |
| E06 | 메모리 세션/감사 구현 및 제한값 | D05 메모리 전용 원칙, 감사 보존 기간(30일 제안, 미확정), 실제 환경·응답량·장애 복구 실측 |
| E07 | 후속 제품 버전 지원 | 초기 7.0.0 검증 후 실제 7.1 등 테스트 가능 여부와 호환 차이. 검증하지 않은 버전 지원 선언 금지 |
| E08 | 중앙형 배포 호스트/주소/접속 인증 | Phase 4 전 사용자 수, 네트워크, 승인 범위 및 배포 보안 경계 확인. 기존 Web MCP 서비스 변경은 자동으로 포함하지 않음 |

초기 범위 추가 및 정책 완화는 Owner 결정 없이 실시하지 않는다. 기술 선택은 실제 결과로 확정하되 제품 의도와 보안/운영 경계가 달라지는 경우 Owner에게 필요한 최소 결정을 요청한다.

## Development deployment clarification (2026-11-29)

Owner selected `dp.isoc.ooo` and DEV DR Atlas for development before
production, and configured its DNS. Separate public HTTPS certificate and
development ingress are approved; existing MCP endpoints remain separate.
D06 and D05 remain unchanged. Electron 45.5.0 native verification is the
current proven runtime candidate, not a final production stack decision.
The former SSH/noVNC single-operator development trial is retired by
Owner direction. No product user SSH/VNC/terminal commands or terminal
enrollment code. Browser-based trusted login/OTP and connection approval
are the intended user experience; exact architecture remains E02/E03.
The reusable SDK OAuth, native TLS verifier, API/session components and
historical evidence remain. Synthetic consent is a test fixture only.
No production approval or general public enrollment.

## D07 — Owner-directed Rust performance boundary (2026-11-29)

Rust is the default implementation language for performance-sensitive server
core: MCP transport/concurrency, bounded request/response processing, large
JSON filtering, catalog/schema processing and session resource lifecycle.
Existing JavaScript SDK/browser PoC remains the behavioral reference, and
JavaScript/TypeScript remains appropriate for native browser integration and
web UI. Python/shell remain development and verification tooling. No blanket
rewrite, additional service, credential/session export, or policy relaxation.
Exact Rust SDK, async runtime, interface and toolchain are still evidence-led
choices; this decision supersedes only the earlier language deferral in E01.

## D08 — Owner-approved Browser First, API Optimized (2026-12-02)
Current scope remains Stellar Cyber DP. Preserve prior API candidates, Rust Core, D01–D07 and all approved post-installation, ATH, dashboard, IDS and enrichment requirements; use verified UI or API as appropriate instead of requiring an adapter per menu. Browser navigation, capture and original artifact delivery take priority. AI clients own investigation, template interpretation, comments and report generation; no report engine, added LLM, multi-product service or separate repository. Reuse Playwright first; compare alternatives only if evidence warrants; exact backend, tools and transfer route remain feasibility decisions. The owner Revision 12 below selects direct Playwright after the actual login/capture evidence; original artifact transfer remains an independent implementation and acceptance item, not a precondition to starting development. Owner directs Claude to coordinate Codex implementation; ChatGPT maintains design/roadmap and conducts bounded feasibility/independent verification. No additional worker against the existing dirty worktree. This decision does not alter release or production approval.

### D08 final runtime decision — owner Revision 12 (2026-12-02)

**Effective immediately:** the owner selects direct Playwright integration as the product implementation. Steel is only a reference for normal human login and exclusive control hand-back; neither Steel Browser, Steel MCP nor Playwright MCP is a production dependency. The two real-DP PoC runs establish login/MFA, hand-back, same-session Playwright control, read-only Alert/Case/Analysis/Panoramic navigation, search, PNG capture, server-side byte-identical document embedding and logout/cleanup. See [real-DP evidence](evidence/2026-12-02-steel-real-dp-poc.md). This is sufficient to select the runtime and proceed with implementation, not full product acceptance. Steel MCP authenticated control is NOT_RUN and is no longer a required gate. Do not spend further work repairing or qualifying Steel as a product. The temporary reference gateway is retired, not production code.

One ISOC MCP Gateway, existing Rust Core and one owner-bound Playwright browser/session manager. Reuse only necessary verified login and hand-back design patterns; retain original authentication, MFA, identity/tenant/role verification, privacy, TTL, revocation, origin/TLS and effect controls. Do not reproduce prior blocked operations or expose raw CDP. Existing API candidates remain; browser-first, API-optimized. Independent artifact delivery is still FAIL for actual client materialization and must be implemented and tested separately, alongside native login integration. User templates, rendered document verification, discriminating filter, role/scope and full product E2E remain outstanding; no false PASS. No report engine or new LLM. Claude coordinates Codex in the existing PR #92 workstream, ChatGPT owns documentation and independent review. This supersedes earlier Steel-first architecture-freeze prerequisites, not release/security/acceptance requirements.

### D08 historical clarification — single browser engine; prove Steel first (superseded by Revision 12)

Owner requires the normal human-login and subsequent authenticated DP control feasibility test before transferring any implementation pattern. Steel Browser/MCP and Playwright MCP are reference/qualification tools, not mandatory deployed services. The intended product retains one existing ISOC MCP gateway, one directly integrated Playwright runtime and existing Rust Core. Adopt only the necessary proven patterns, with upstream licenses/attribution and existing security contracts. Do not introduce a second session manager, external browser platform or report engine. Exact trusted human UI integration and artifact route remain subject to real acceptance.

Reference qualification: Steel Browser 0.5.4 (e7e4a475), Steel MCP 3.0.0 (f28a1757), Playwright MCP 0.0.86. Upstream targeted integration 164/164 PASS; actual synthetic browser navigation/click/JPEG/release PASS; Playwright whole/element PNG and byte equality PASS; same synthetic session capture PASS. Actual approved DP anonymous navigation PASS, sign-in text observed; user authentication and post-login UI NOT_RUN. The Steel self-hosted external viewer returned HTTP 200 but its cast WebSocket handshake was rejected: generated path has no session ID, while the handler at e7e4a475 and v0.5.5-beta (9fb9b923) requires a matching session ID. No weakening or downgrading of that check. The separate inline MCP App uses WSS and a control lease; its actual secure remote DP handoff is unverified. Do not expose raw local browser control endpoints or assume a successful HTML response proves working viewer/authentication.

2026-12-02 owner clarification: ChatGPT may implement only necessary isolated feasibility test code before formal Claude/Codex handoff. Local reference-only Steel patch corrects the viewer-generated session-qualified cast URL and registry routing; exact active session-ID check unchanged. No production or product implementation change. Build PASS; local real Chromium Viewer click to same Steel session PASS; wrong and absent session ID rejected; agent snapshot blocked during acquired human lease, local viewer closed before hand-back, post-handback snapshot PASS. Actual approved DP anonymous Viewer canvas rendering, exact origin and post-handback origin PASS. No credentials entered or viewed, no authenticated DP claim. Inline app targeted checks: browser 7/7, registry 8/8, app integration 5/5. External Viewer is not itself a trusted authentication boundary; local test does not prove server-enforced viewer revocation or authenticated remote access. No public raw viewer/CDP exposure. Existing development gateway HTTP 503; live owner login still needs a verified authorized human-control access path, without relaxing SEC-01–10. Final product uses direct Playwright, not the patched Steel runtime.

2026-12-02 temporary viewer qualification: owner approved a restricted development-only HTTPS viewer, not anonymous exposure or production changes. Steel's LOG_STORAGE_ENABLED=false still selected InMemoryStorage, and headless defaults requested a recorder extension. The isolated reference patch explicitly uses null event storage, disables console event logging and the event emitter path, and omits default recorder extensions. Build PASS; synthetic event logger test returned zero console and emitted events and null storage. Real local viewer/lease fixture remained PASS; fixture marker absent from runtime log; cleanup PASS. This does not prove all credential-bearing browser paths are safe: browser instrumentation and profiles require further independent verification before actual human login. Development HTTPS vhost exists, but /mcp, /authorize and /.well-known/oauth-authorization-server each returned 503; no existing authenticated viewer admission was available. No Nginx or public listener change. Do not substitute a URL secret or anonymous viewer for a trusted authenticated owner. Prioritize restoring the supported trusted development admission path and binding the temporary viewer to it, including lease revocation and expiry tests, before real DP authentication. Reference-only patches remain isolated; formal product is direct Playwright.

Local admission fixture follow-up: the actual missing DP gateway is not a stopped Web MCP service; openNativeRuntime requires an unimplemented trusted login controller. Existing document Web MCP/staging services left unchanged. A loopback-only synthetic admission gate now verifies owner-cookie presence, exact cast path, rejects unrelated HTTP routes, forwards fixture input, and terminates both live sockets before returning the Steel MCP control lease. First handshake failed because the MCP opaque handle was mistaken for Steel's internal session ID; fixed by matching the locally generated reference session path. Cleanup harness had an undefined session_id variable; corrected and actual MCP release returned released=true. Anonymous access 403, unrelated endpoint 404, same-session synthetic click PASS, active sockets 2 to 0 on revocation, revoked and expired HTTP requests 403, actual release PASS. No leftover listeners or ephemeral profiles. This proves only a local synthetic admission/revocation pattern, not trusted remote identity, full event validation, live expiry disconnection or real DP login. Do not deploy synthetic cookie admission. A genuine independently authenticated owner access channel is the remaining prerequisite; no existing supported one was found on the development host. User may designate an existing restricted identity service for the test. No public ingress changes.

## D09 — Service-first, per-user DP binding (Owner Revision 13, 2026-12-02)

Owner selects: user-entered DP address; DP native authentication without a separate service account; 30-minute inactivity timeout honoring native DP expiry; Stellar Cyber SE and approved partners only. Initial delivery is a centrally hosted Linux service for up to **10 concurrent distinct users**, including users on the same DP and users on different DPs simultaneously. Personal installation is deferred to a subsequent milestone. D08 direct Playwright, existing Rust Core and existing API capabilities remain.

Each enrollment binds exactly one user-selected, validated and authorized DP endpoint, one authenticated DP identity and its native role/tenant scope to one MCP connection and isolated browser session. Same DP does not mean shared sessions or credentials. Different DPs may be used concurrently; this is not a multi-DP management platform. DP selection is in the trusted user flow, not arbitrary AI tool input; changing DP requires a fresh authenticated binding. Same-user API and browser use native authorization. Reject unauthorized network destinations, SSRF, unsafe redirects, DNS rebinding and invalid TLS; D06 exceptions remain per approved DP and pin, not global bypass.

DP login is the only product-account authentication; MCP OAuth remains transport authorization. Restrict service admission to the approved team/partners via an independently trusted invitation or equivalent existing access boundary, without requiring a second user account or shared owner secret. Exact admission mechanism requires implementation verification; no open anonymous proxy. Replace the single-owner/fixed-target/fixed-account ownerChannel as the service user path. Retain it only as historical development evidence or isolated fixture. Pending login, consent, hand-back and artifact access must bind to the initiating connection/identity; no globally visible pending list.

Close sessions after 30 minutes without genuine authorized user/AI activity or earlier native DP expiry/logout/revocation; background keepalive/polling does not refresh inactivity. Distinguish idle timeout from fixed absolute TTL; never extend native expiry or silently reauthenticate. Invalidate associated MCP authorization, pending leases/approvals and ephemeral artifacts; close the browser and remove its memory profile. Bound concurrent active and pending browser resources; first release supports ten independent sessions (capacity model: one active DP session per user for the initial sizing), rejects/queues excess without cross-user eviction or resource leakage. Multiple connections by one user must never gain extra authority; document actual capacity accounting. A later multi-session policy is not implied.

Initial service acceptance: ten concurrent distinct identities, both same-DP and mixed-DP scenarios, native role/tenant parity for API/UI, no foreign login/approval/reference/artifact access, timeout/logout isolation, capacity saturation/recovery, actual ChatGPT and Claude, user templates and original PNG materialization, and exact-HEAD independent security/user gates. Measure CPU, peak/RSS memory and shared-memory consumption, browser count, capture latency, throughput, swap/OOM and cleanup under realistic workloads. Size from measurements, not unsupported performance claims. No personal installation gate for first service release; keep that milestone separately. No production deployment or release authorization.

## D08/D09 implementation refinement — Native Login Viewer (2026-12-02)

Owner requests root-cause UX improvement and roadmap update based on real E2E. Existing D07 Rust core, D08 direct Playwright and D09 central 10-user session boundary are unchanged. Prefer official Playwright Screencast in the installed 1.63.0 runtime over repeated full PNG capture, with a bounded, authenticated live-view adapter. Steel/noVNC and hosted browser platforms are comparison references, not new product dependencies. Exact transport, encoding, quality and performance budgets are candidate choices pending fixture measurements and review (VIEWER_RESEARCH, ROADMAP P1-V). No recording, credential export, raw remote browser protocol or expansion of HUMAN/AI privileges. Maintain exclusive verified hand-back and original lossless artifact path. Owner has not approved changes to grant/revoke/replay policy or deployment authority through this refinement.
