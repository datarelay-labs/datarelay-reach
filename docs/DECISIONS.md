# Owner Decisions and PoC-dependent Decisions

## Rev20 — owner interview decisions (2026-12-06)

These ten decisions (R20-D01–D10) govern current product scope, architecture and staged acceptance. They supersede conflicting earlier Rev19 product targets, not historical evidence, applicable engineering gates or service/platform authorization. The first representative acceptance sites are Stellar Cyber Docs (https://docs.stellarcyber.ai) and the authorized Stellar Cyber DP Web UI (current lab example https://aio.isoc.ooo). Other products, EDR/CMDB/TI and external-IdP SSO remain compatibility/future workflow targets, not additional prerequisites to the first representative browser-quality milestone. No product-specific investigation or reporting engine.

| Decision | Owner-confirmed requirement |
|---|---|
| R20-D01 | One normally connected MCP for document search, public browsing, authenticated application browsing, data/files and evidence. Reuse proven Web MCP techniques where feasible; no separate search engine. |
| R20-D02 | Ultimate goal C: general browser user operations, including complex visual interactions. Validate in order A (search/read/navigation/capture/download), B (input/upload/ordinary authorized changes), C (complex UI manipulation). Do not expand later-stage implementation before the current stage exit. |
| R20-D03 | Gateway supplies browser access, observations, control, extraction, sessions and artifacts. AI client owns planning, target selection, business decisions, correlation and report authoring; these are use-case evidence, not gateway features. |
| R20-D04 | Hybrid browser: semantic DOM/ARIA/text/state and visual pixels/geometry, with native element- and coordinate-based input. No internal LLM or vision inference engine. |
| R20-D05 | Ultimate content access: page/region text, original images and attachments, structured table rows/columns, pagination, dynamic search/filter results and optional native API optimization. Preserve original file bytes. |
| R20-D06 | Multiple pre-registered sites in one member registry, durable registration across service restart; public pages without per-site registration within existing service destination boundaries; request registration/native human authentication only when access genuinely requires it. Retain/restore valid native profile state where supported across reconnect, resource shutdown and restart; do not promise indefinite login or store passwords for replay. |
| R20-D07 | Adaptive observation: overview, interactive elements, content/region detail, delta and visual preview on demand. Optimize latency, calls and tokens without sacrificing fidelity. |
| R20-D08 | Browser first; selectively reuse existing verified Web MCP/API capabilities as acceleration. Dynamic API discovery is later, not an initial gate. |
| R20-D09 | Hosted service first, ten concurrent users; registration and active resource limits separated; measure workload, memory, latency, profile restore and isolation before choosing process/context topology. |
| R20-D10 | First representative qualification uses actual Stellar Cyber Docs and DP UI to support owner-requested reports. Define measured, finite browser-function quality criteria; no universal all-sites promise. Actual AI client workflows and readable evidence, not merely successful tool calls. |

D19-09 continues: no invented ordinary-UI masking or duplicate product policies. Native authentication, existing credential exclusions, service isolation, authorized destination boundaries and applicable user-action requirements remain. This is a requirements/design update, not runtime enforcement change.


상태: D01~D09 확정; P1-V/P1-A 기술 개선 및 검증 계획 반영 | 2026-12-02 (KST)

## 1. 확정된 Owner 결정

| ID | 확정 사항 | 적용 범위 |
|---|---|---|
| D01 | `isoc-labs/stellar-cyber-isoc-mcp` Public 저장소 유지 (2026-11-30 Owner 승인) | 기존 `isoc-authenticated-web-mcp` 유지. 공개 가능 코드와 문서만 반영. 인증 비밀, 고객 데이터, 제조사 기밀 및 공개 미승인 제품 내부 자료는 공개 금지. |
| D02 | Linux 서버 우선 | 중앙 서비스형 우선, 개인 설치형은 후속(D09). macOS/Windows는 후속 요구사항에 따라 검토. 실제 AI Client 접속 transport는 PoC에서 검증. |
| D03 | 기존 AT Secu AIO 7.0.0 | 최초 Technical PoC. Lab 데이터, 정상 로그인 및 가역적인 테스트 변경만 포함. 실제 계정·빌드·테스트 범위는 실행 전 확인. |
| D04 | Lab 및 승인된 고객 환경 | PoC는 Lab 데이터만 사용. 고객 환경에서 데이터 처리 및 외부 AI 사용은 회사·고객의 승인 범위 준수. 개별 고객 승인이나 제품 배포 권한을 이 결정으로 대체하지 않음. |
| D05 | 메모리 기반 세션 | 개인형·중앙형 모두 DP 로그인 세션과 인증 비밀을 영속 저장하지 않음. 프로세스 재시작 시 정상 재로그인. 비밀 없는 설정 및 감사 메타데이터의 보관과 구분. |
| D06 | 사설/자체 서명 DP 인증서 허용 | Owner 요청으로 승인된 DP의 인증서 신뢰 체인 및 호스트명 오류를 접속 차단 사유에서 제외한다. 기본 검증은 유지하고 DP별 예외를 적용한다. SEC-10 참조. |

Owner가 D01~D05를 확정하고 D06을 추가 승인하였다. 2026-11-29 Owner 재확인: 실제 설치 환경의 다수가 자체 서명 인증서를 사용하므로 D06은 개인형·중앙형의 필수 인수 조건이며 정상 CA 인증서만 지원하는 후보는 완료로 간주하지 않는다. 이 결정은 구현 언어, 구체적인 접속 방식, 고객별 승인, 감사 보존 기간, 운영 배포를 확정한 것이 아니다. 제품 계정 비밀번호 및 OTP는 신뢰된 로그인 인터페이스에서만 처리한다.

2026-11-30: Owner는 D01을 Public 유지로 변경했다. 이 결정은 다른 보안 요구, 제품 데이터 공개 권한 또는 운영 배포 권한을 변경하지 않는다.

## 2. PoC로 결정하고 ADR은 필요한 경우에만 작성

| ID | 결정 | 판단 증거 |
|---|---|---|
| E01 | Rust hot-path 재사용/최적화 (D07) | 기존 Rust 인증·세션·MCP 구성과 실제 DP 인증 적합성, 테스트/유지 비용 |
| E02 | 정상 Local/MFA/SSO 로그인 UX | 실제 제품 흐름 및 세션 유지 가능성, 사용자 비밀 비노출 |
| E03 | MCP SDK/transport 및 접속 인증 | 실제 ChatGPT/Claude 연결 및 안전한 중앙형 접근 가능성; 개인형은 후속 |
| E04 | Catalog의 정확한 스키마 및 버전 관리 | 실제 API 계약 차이와 검증 절차, 고정/동적 tool 방식의 사용성 |
| E05 | 사용자 확인 방식 및 위험 조건 | 실제 Client 연결에서 신뢰된 확인 채널, 테스트된 작업 범위 바인딩 |
| E06 | 메모리 세션/감사 구현 및 제한값 | D05 메모리 전용 원칙, 감사 보존 기간(30일 제안, 미확정), 실제 환경·응답량·장애 복구 실측 |
| E07 | 후속 제품 버전 지원 | 초기 7.0.0 검증 후 실제 7.1 등 테스트 가능 여부와 호환 차이. 검증하지 않은 버전 지원 선언 금지 |
| E08 | 중앙형 배포 호스트/주소/접속 인증 | Phase 4 전 사용자 수, 네트워크, 승인 범위 및 배포 보안 경계 확인. 기존 Web MCP 서비스 변경은 자동으로 포함하지 않음 |

초기 범위 추가 및 정책 완화는 Owner 결정 없이 실시하지 않는다. 기술 선택은 실제 결과로 확정하되 제품 의도와 보안/운영 경계가 달라지는 경우 Owner에게 필요한 최소 결정을 요청한다.

## Development deployment

Owner selected the separate HTTPS development service at dp.isoc.ooo on DEV DR Atlas. Existing Web MCP remains separate. D08 selects direct Playwright; legacy Electron, direct credential CLI and SSH/noVNC are historical fixtures only, not user/deployment instructions. No production approval or general public enrollment. See deploy/README.md for current operator instructions.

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
Current scope remains Stellar Cyber DP. Preserve prior API candidates, Rust Core, D01–D07 and all approved post-installation, ATH, dashboard, IDS and enrichment requirements; use verified UI or API as appropriate instead of requiring an adapter per menu. Browser navigation, capture and original artifact delivery take priority. AI clients own investigation, template interpretation, comments and report generation; no report engine, added LLM, multi-product service or separate repository. Reuse Playwright first; compare alternatives only if evidence warrants; exact backend, tools and transfer route remain feasibility decisions. The owner Revision 12 below selects direct Playwright after the actual login/capture evidence; original artifact transfer remains an independent implementation and acceptance item, not a precondition to starting development. Owner directs Claude to implement directly; ChatGPT maintains design/roadmap and conducts bounded feasibility/independent verification. No additional worker against the existing dirty worktree. This decision does not alter release or production approval.

### D08 final runtime decision — owner Revision 12 (2026-12-02)

**Effective immediately:** the owner selects direct Playwright integration as the product implementation. Steel is only a reference for normal human login and exclusive control hand-back; neither Steel Browser, Steel MCP nor Playwright MCP is a production dependency. The two real-DP PoC runs establish login/MFA, hand-back, same-session Playwright control, read-only Alert/Case/Analysis/Panoramic navigation, search, PNG capture, server-side byte-identical document embedding and logout/cleanup. See [real-DP evidence](evidence/2026-12-02-steel-real-dp-poc.md). This is sufficient to select the runtime and proceed with implementation, not full product acceptance. Steel MCP authenticated control is NOT_RUN and is no longer a required gate. Do not spend further work repairing or qualifying Steel as a product. The temporary reference gateway is retired, not production code.

One ISOC MCP Gateway, existing Rust Core and one per-member Playwright browser/session manager. Reuse only necessary verified login and hand-back design patterns; retain original authentication, MFA, identity/tenant/role verification, privacy, TTL, revocation, origin/TLS and effect controls. Do not reproduce prior blocked operations or expose raw CDP. Existing API candidates remain; browser-first, API-optimized. Independent artifact delivery is still FAIL for actual client materialization and must be implemented and tested separately, alongside native login integration. User templates, rendered document verification, discriminating filter, role/scope and full product E2E remain outstanding; no false PASS. No report engine or new LLM. Claude implements directly in the existing PR #92 workstream, ChatGPT owns documentation and independent review. This supersedes earlier Steel-first architecture-freeze prerequisites, not release/security/acceptance requirements.

Historical reference trials: [real DP evidence](evidence/2026-12-02-steel-real-dp-poc.md) and [previous decision record](https://github.com/isoc-labs/stellar-cyber-isoc-mcp/blob/07dc01ed3faf322c3dd4d5f62d7fce57b996f480/docs/DECISIONS.md). No outstanding Steel qualification gate.

## D09 — Service-first, per-user DP binding (Owner Revision 13, 2026-12-02)

Owner selects: user-entered DP address; DP native authentication without a separate service account; 30-minute inactivity timeout honoring native DP expiry; Stellar Cyber SE and approved partners only. Initial delivery is a centrally hosted Linux service for up to **10 concurrent distinct users**, including users on the same DP and users on different DPs simultaneously. Personal installation is deferred to a subsequent milestone. D08 direct Playwright, existing Rust Core and existing API capabilities remain.

Each enrollment binds one user-selected, validated and authorized DP endpoint and authenticated native identity/role/tenant scope to an isolated member browser session. A verified same-member/same-target reauthorization may adopt a still-valid binding; transport or grant alone does not confer native authority. Same DP does not mean shared sessions or credentials. Different DPs may be used concurrently; this is not a multi-DP management platform. DP selection is in the trusted user flow, not arbitrary AI tool input; changing DP requires a fresh authenticated binding. Same-user API and browser use native authorization. Reject unauthorized network destinations, SSRF, unsafe redirects, DNS rebinding and invalid TLS; D06 exceptions remain per approved DP and pin, not global bypass.

DP login is the only product-account authentication; MCP OAuth remains transport authorization. Restrict service admission to the approved team/partners via an independently trusted invitation or equivalent existing access boundary, without requiring a second user account or shared owner secret. Per-member invitation admission is implemented and requires live acceptance; no open anonymous proxy. The fixed-owner channel is an isolated legacy fixture, not the service user path. Pending login, consent, hand-back and artifact access must bind to the initiating connection/identity; no globally visible pending list.

Close sessions after 30 minutes without genuine authorized user/AI activity or earlier native DP expiry/logout/revocation; background keepalive/polling does not refresh inactivity. Distinguish idle timeout from fixed absolute TTL; never extend native expiry or silently reauthenticate. Invalidate associated MCP authorization, pending leases/approvals and ephemeral artifacts; close the browser and remove its memory profile. Bound concurrent active and pending browser resources; first release supports ten independent sessions (capacity model: one active DP session per user for the initial sizing), rejects/queues excess without cross-user eviction or resource leakage. Multiple connections by one user must never gain extra authority; document actual capacity accounting. A later multi-session policy is not implied.

Initial service acceptance: ten concurrent distinct identities, both same-DP and mixed-DP scenarios, native role/tenant parity for API/UI, no foreign login/approval/reference/artifact access, timeout/logout isolation, capacity saturation/recovery, actual ChatGPT and Claude, user templates and original PNG materialization, and exact-HEAD independent security/user gates. Measure CPU, peak/RSS memory and shared-memory consumption, browser count, capture latency, throughput, swap/OOM and cleanup under realistic workloads. Size from measurements, not unsupported performance claims. No personal installation gate for first service release; keep that milestone separately. No production deployment or release authorization.

## D08/D09 implementation refinement — Native Login Viewer (2026-12-02)

Owner requests root-cause UX improvement and roadmap update based on real E2E. Existing D07 Rust core, D08 direct Playwright and D09 central 10-user session boundary are unchanged. Prefer official Playwright Screencast in the installed 1.63.0 runtime over repeated full PNG capture, with a bounded, authenticated live-view adapter. Steel/noVNC and hosted browser platforms are comparison references, not new product dependencies. Exact transport, encoding, quality and performance budgets are candidate choices pending fixture measurements and review (VIEWER_RESEARCH, ROADMAP P1-V). No recording, credential export, raw remote browser protocol or expansion of HUMAN/AI privileges. Maintain exclusive verified hand-back and original lossless artifact path. Owner has not approved changes to grant/revoke/replay policy or deployment authority through this refinement.

## D07/D08 implementation refinement — AI browser control and evidence (P1-A)

Owner requests the integrated AI control/capture design in the roadmap. Use installed Playwright semantic observation, scoped dynamic references, verified readiness/actionability, API/DOM/vision hybrid and native device-pixel PNG. Existing fixed verified controls remain compatible; fixed-only discovery is not the target. Prefer measured compact/delta and bounded typed batch optimization; Rust only for suitable core hot paths, JS/TS for direct browser integration. Reference upstream projects selectively, not additional runtimes. Existing authorization/effect boundaries, explicit hand-back, session expiry and original-byte requirements remain. DESIGN, ROADMAP P1-A and TEST_PLAN are canonical. Exact performance budgets and transfer mechanisms are candidates pending evidence. No new authorization, deployment or release decision.

## D08 implementation correction — generic browser mechanics (2026-12-03)

Owner reiterates the already intended generic browser support. Browser-native rendering, viewer, semantic discovery, permitted interactions and evidence are reusable and independent of DP page/route registries; DP adapter is for optional optimized API/business/identity/effect contracts. Correct P1-V/P1-A under P1-G. No expansion of release scope beyond Stellar Cyber, no additional service, no change to D01–D09 authorization/approval/egress/session constraints. Replace obsolete assumptions that all normal browser requests must be pre-registered by product path, or that fixed controls define generic interaction. DESIGN and SECURITY specify the reliable effect boundary; G01–G06 are mandatory. Do not widen authorization until equivalent enforcement is proven and any required owner approval obtained.

## D10 — Universal Browser MCP direction (Owner Rev18, 2026-12-04)

ISOC is a Universal Browser MCP; Stellar Cyber DP is the first verification target. Principles: Browser First, Product Agnostic, API Optimized, Native Authorization (the target's authentication, RBAC and denials are authoritative and shown as the target's). ISOC does not duplicate product RBAC, add a product permission policy engine, add per-URL/route allowlists, require handler analysis, a build hash, an API catalog or a product adapter for browser operation, or add approvals for ordinary work. Native API and adapters are optional optimizations and never substitute for a failed browser operation. Existing service-boundary protections stay as implemented; no new security roadmap items. Earlier decisions D08 (Browser First) and the 2026-12-03 correction are consistent; their per-product reviewed-contract implications are superseded. Priorities and gates: ROADMAP "Operative roadmap (Rev18)" and [UNIVERSAL_BROWSER](UNIVERSAL_BROWSER.md). Codex implements when available; when it is genuinely unavailable Claude implements directly and the independent audit is recorded as NOT RUN, never attributed to Codex.

## D19 — Owner Rev19 confirmed product definition (2026-12-05)

The eight explicit owner decisions D19-01 through D19-08 are recorded in PROJECT_CHARTER.md section 2. Supersedes D09's single-site/user and fixed 30-minute native logout as product targets; those remain historical implementation facts. Native-first means use Chromium and Playwright directly where proven, implement only the missing MCP integration. Prioritize normal browser operation; no speculative additional product security policies. Long-term commercial user audience and generic API discovery are future milestones; existing optional APIs preserved. Hosted first, personal later. First real acceptance: Stellar Cyber and two other distinct applications (at least one real federated SSO application), with actual supported clients and no mandatory product adapter. Exact non-Stellar apps, per-user context sizing, durable session persistence and commercial launch details remain open; do not invent fixed values. Claude supervises/designs/audits, Codex implements when the owner launches the development workflow. No production or live policy change is authorized by this document.

### D19-04 and D19-08 — owner amendments (2026-12-05)

The user completes native login/MFA/SSO in the temporary trusted authentication viewer, then explicitly hands the authenticated context to AI. Close human input and the viewer after successful hand-back. AI alone operates that browser for the authorized task/session; the user works in their own separate browser. Reopen the authentication flow only if native reauthentication is genuinely needed. Preserve explicit stop/revoke, ordered input drain at initial hand-back, existing service/user boundaries and no credential export. At least one of the two non-Stellar apps must use real federated SSO (SAML 2.0 or OIDC with an external IdP). Total remains three real apps, specific two additional apps and IdP undecided. No independent Control Manager or post-login shared viewer. Final technology disposition in DESIGN: reuse native Chromium/Playwright/current MCP SDK, optional selective upstream backend only when evidence supports it, no new browser platform. Move original-file client feasibility early within P4, not a new workstream. Preserve initial hand-back, revocation, existing service boundaries, exact-candidate gate authority and prior evidence.


## D19-09 — Owner scope correction: faithful browser evidence (2026-12-06)

Owner scope correction (2026-12-06): ISOC is a native-browser automation and evidence-delivery product, not a target-application security product. Do not invent or reintroduce product-side automatic masking, redaction, sensitivity classification, duplicate permission/effect policies or additional approval workflows for ordinary authenticated browser tasks. Normal visible search text, selected filters, time ranges, checkbox states, pagination, sliders, charts, tables and embedded application content must remain usable and faithfully represented in requested evidence. Do not treat a blanket selector for ordinary form controls as a product requirement or acceptance criterion. Target-native authentication/RBAC and denials remain authoritative. Existing authentication-only credential exclusion, session/tenant isolation, service authorization, applicable platform/user-action requirements and original artifact ownership remain in force. This is a product scope decision, not a runtime authorization change. Any proposed new product restriction requires a specific owner-approved requirement and demonstrated need; never derive one from historical code, audit findings or an AI's assumption.

Observed defect: live Stellar DP captures contain magenta bars across ordinary search, time selection, checkbox and pagination controls. The existing fixture asserting magenta pixels for generic inputs is historical implementation evidence, not an acceptance requirement. Resolve this as a browser fidelity defect in existing P4/P5; no separate security feature or work packet. Keep the previous decisions and evidence as history.
