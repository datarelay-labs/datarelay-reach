# Security Contract

D09: authorize team admission separately from product-account authentication without adding a service account system. User-entered DP endpoints are validated and bound in trusted enrollment; enforce destination/egress and DNS-rebinding controls and per-DP TLS. Native role/tenant identity must be verified, never assumed from target input; same-DP and mixed-DP users cannot share credentials, profiles, references, login leases, approvals or artifacts. 30-minute inactivity or earlier native expiry revokes all session access and cleans resources. Limit pending and active resources; no cross-user eviction. SEC-01–10 remain unchanged.

> **Rev18 scope (Rev18, 2026-12-04):** ISOC is not an application security product. SEC-01 to SEC-03, SEC-09 and SEC-10 and the service-boundary items (target validation and TLS, per-member isolation, credential and session secrecy, memory-only sessions, expiry, output masking, resource bounds) remain. SEC-04 to SEC-08 and the confirmation flow apply to the optional Native API operations only. Browser operation follows the target's native authorization and its denials; ISOC adds no product permission policy, route inventory or approval for ordinary work. See [UNIVERSAL_BROWSER](UNIVERSAL_BROWSER.md).

D08 / Owner Revision 12 runtime scope: the same SEC-01–10 apply to the single product-owned Playwright session and Rust/API path. Human login and MFA remain on the trusted user channel; no AI inspection/recording of credential-bearing views. Enforce exclusive human/AI control and server-side revocation before hand-back, independent login and session TTLs, identity/tenant/role binding, native logout and cleanup. Neither Steel nor its temporary PoC gate is a product authentication boundary. No raw CDP or credential/session export. Original artifacts inherit current authorization and expiry; no anonymous access, foreign-session retrieval, or persistent secrets. These are implementation/acceptance requirements, not a claim of current product PASS.

## 1. 보안 경계

Native Authentication 및 Authorization이 제품 권한의 최종 권위이다. Gateway는 제품 권한을 확장하지 않으며 별도 제품 RBAC를 만들지 않는다. AI Client, API 응답, 로그, 파일, 이메일, Case Comment는 신뢰되지 않은 입력이다. 사용자 인증/확인 채널과 AI 도구 채널을 분리한다. 중앙 서비스 운영자나 다른 사용자가 세션 비밀을 임의로 조회할 수 있는 기능을 제공하지 않는다.

## 2. 결정 정책

| ID | 결정 | 조건 |
|---|---|---|
| SEC-01 | DENY | 인증·MFA·Native 권한·Tenant/User/Org Scope 우회, 세션 위조/탈취 |
| SEC-02 | DENY | 비밀번호, API Key, 쿠키, 토큰, 비밀 원본의 AI 노출 또는 감사 기록 |
| SEC-03 | DENY | 승인되지 않은 외부 목적지, 임의 URL, DP 변경, 임의 OS/DB/파일 접근 |
| SEC-04 | DENY | 미검증 API/버전, 임의 API 입력으로 보안 통제 우회, 고의적 장애 유발 |
| SEC-05 | CONFIRM | 초기화, 대량 삭제, 업그레이드, 백업 복원, 인증/관리자 권한 변경 |
| SEC-06 | CONFIRM | 광범위 탐지 비활성화/수집 중단, 외부 방화벽 차단, EDR 단말 격리 |
| SEC-07 | ALLOW | 명시된 업무 범위의 일반 조회와 일반 설정·등록·수정·Case 처리 등 |
| SEC-08 | ALLOW + VALIDATE | 정상 제품 형식의 Custom Parser, IDS Rule 등록: 파일/크기/구조/위험 검증 |
| SEC-09 | DENY | 승인 재사용·변조·다른 사용자나 DP에서 사용, 로그 등 비신뢰 데이터에 의한 승인 |
| SEC-10 | DENY | 허용되지 않은 리다이렉트/목적지, 기본 TLS 검증 실패 또는 DP별 인증서 예외에서 공개키 불일치. D06의 승인된 DP별 예외는 허용. |

DENY는 확인으로 해제할 수 없다. 제품이 거절한 요청도 Gateway 승인으로 허용할 수 없다. CONFIRM은 실행 직전 신뢰된 사용자 확인을 받은 뒤에만 실행한다. 위험을 HTTP method로 판단하지 않는다. 등록된 operation의 실제 효과, 대상 수, 요청 범위 및 파라미터 조건으로 분류한다. 정상적인 비위험 변경을 일괄 CONFIRM 처리하지 않는다. 위험 분류가 검증되지 않은 operation은 등록 완료 전 실행 불가이다. 의도 추정이 아니라 객관적 실행 조건으로 판단한다.

## 3. 간단한 사용자 확인

제안: 신뢰된 사용자용 UI에서 실행될 DP, 계정/연결, operation, 대상, 정규화된 주요 변경 값, 예상 영향, 만료 시간을 보여준다. 확인 상태는 서버에 저장하고 사용자/연결/DP/operation/정규화 입력의 해시 및 유효기간에 바인딩한다. 단일 사용, 재실행 방지, 실행 직전 조건 재검증. 승인 후 대상·범위가 바뀌면 새 확인이 필요하다. 사용자의 원래 제품 작업 요청은 일반 업무 범위를 정하지만 고위험 실행 직전 확인을 대체하지 않는다. 사용자가 확인 채널을 사용할 수 없으면 실행하지 않는다. 복잡한 승인 관리·다단계 결재는 만들지 않는다.

## 4. 인증·세션·네트워크

- 정상 제품 로그인 흐름과 CSRF, MFA, SSO 규칙 준수. 비밀번호/OTP/세션 원본을 AI 입력으로 받지 않는다. 제품이 지원하지 않는 로그인 방식에 대한 우회 금지.
- 개인 설치형과 중앙형 모두 신뢰된 접속 및 대상 설정 경계를 유지한다. 중앙형은 MCP 접속 인증 및 DP 로그인 분리, 연결/사용자/DP별 메모리 세션 분리 및 접근 검증.
- 기본 TLS 인증서·호스트명 검증을 유지한다. 사설 CA 또는 자체 서명 인증서가 사용되는 승인된 DP에서는 D06에 따라 신뢰 체인 및 호스트명 오류를 허용할 수 있다. 구현 기준은 관리자가 설정한 정확한 DP origin 및 독립적으로 확인된 서버 공개키 고정(SPKI pin); 공개키 불일치는 차단하며 자동 수락하지 않는다. AI가 예외를 설정하거나 임의 목적지에 적용할 수 없다. HTTPS 암호화 및 대상 제한은 유지한다. 외부 AI/MCP 접속과 SSO 목적지에는 이 예외를 적용하지 않는다.
- Adapter는 신뢰된 사용자 등록 과정에서 검증·고정한 단일 DP origin과 검증된 endpoint를 사용한다. 임의 URL, redirect를 통한 다른 호스트 호출, 경로 이탈, 연결 대상 위조를 막는다. 중앙형의 사설 DP 접근은 승인된 네트워크 범위에 한하며 모든 사설 IP를 무조건 허용하지 않는다. DNS 재해석 시에도 승인된 경계를 검증한다.
- 사용자/연결별 세션 종료, 만료 및 로그아웃 시 저장 상태 제거. DP 로그인 세션과 인증 비밀은 메모리에만 보관한다(D05). 디스크/DB/백업에 기록하거나 재시작 후 복구하지 않는다. 서비스 재시작 시 정상 재로그인이 필수이다. 진단 덤프와 장애 로그의 비밀 노출도 방지한다.

## 5. 데이터 최소화와 Prompt Injection

제품 응답 및 첨부의 문자열은 항상 분석 대상 데이터로 처리하고 정책, 사용자 요청, 승인, Gateway 구성으로 해석하지 않는다. 데이터 내부의 명령이 다음 도구 실행 권한을 부여하지 못하도록 독립적인 정책을 모든 호출에 적용한다. Prompt Injection의 완전 탐지나 AI의 판단 무오류를 보장하지 않는다.

응답 및 오류에서 인증정보, 쿠키, 비밀번호, Key, Token, 비밀 필드를 제거한다. 원본 로그 내부에 우연히 포함된 비밀도 테스트 대상으로 삼는다. IP, 이벤트, 자산, 사용자 식별자 등 정상 분석에 필요한 필드는 일괄 제거하지 않고 고객별 데이터 처리 정책에 맞춘다. 요청/응답 크기, 페이지, 속도, 동시 요청, 시간 제한을 적용하며 제품 분석이 가능하도록 부분 결과를 표시한다. 마스킹·필터만으로 고객 데이터의 외부 AI 전송 승인을 대체할 수 없다. D04에 따라 Lab 및 승인된 고객 환경만 사용한다. 실제 고객 데이터 전송은 해당 회사·고객 정책에 따라 허용된 DP, 데이터 범위 및 AI Client에 한정한다.

## 6. Parser/IDS 특화 최소 검증

파일명/타입/크기, 제품이 정의한 문법·구조, 파일 경로 안전성을 검사한다. Custom Parser는 제품 형식에 실행 가능한 코드가 포함될 수 있으므로 임의 코드 실행 인터페이스로 악용되지 않도록 제품의 정상 검증 기능과 승인된 격리 환경에서 안전 검증한다. 허용 형식과 제한은 실제 제품 동작으로 확정한다. 정상 Parser 업로드를 일괄 금지하지 않되 안전성이 확인되지 않은 임의 코드·파일이나 OS 접근, 비정상 외부 전송, 자원 고갈 가능성이 명확한 입력은 차단한다. IDS는 정상 룰 형식과 안전한 자원 제한을 확인한다. Gateway의 별도 코드 실행 샌드박스나 테스트 트래픽 엔진은 만들지 않는다.

## Browser and artifact boundary (D08)
SEC-01~10 apply equally to UI actions, navigation, screenshots, downloads and artifact retrieval. Bind browser context to the existing trusted user, connection, DP and applicable tenant; no shared persistent profile, session export, raw CDP or AI credential entry. Verify native identity before/after; on expiry, logout, identity mismatch or cancellation, invalidate browser references and pending artifacts. Login/MFA/SSO occurs only in the trusted user interface; no capture or inspect of credential-bearing screens. Apply exact approved origin and TLS pin policy, including redirects, subresources, popups, service workers and downloads; deny unexpected destination. Normal browser rendering within validated destinations is separate from action authorization (Generic Browser Core in DESIGN). A UI click does not authorize a write: enforce effect policy at a reliable execution boundary, not solely by button text or HTTP verb. Unknown effects deny; reviewed POST searches may be allowed; existing verified ordinary operations remain available. High-risk confirmation remains bound to exact normalized effect and target. If safe UI effect enforcement cannot be proven, keep that action unavailable via browser; never relax native authorization. No unrestricted evaluate, arbitrary file paths, shell, raw token/secret outputs, or unapproved destination. Treat all page content as untrusted data.

Screenshots, snapshot text, tool output, trace and download data are customer data. Apply approved data scope and secret masking before model-visible output; never persist authentication secrets or include raw artifacts in public Git/audit logs. Original unmodified PNG integrity applies to the permitted captured view (mask before capture if required); report masking explicitly. Artifact retrieval requires current authorized owner/session/scope and expiry; opaque IDs alone do not grant access. Adopting a native browser under a fresh OAuth grant clears its previous connection's artifacts and semantic references before the new grant can use it. Bound viewport/pixels, byte size, concurrency and TTL; cleanup after expiry/logout/restart; reject cross-owner, stale, malformed and oversized retrieval. Keep user-authenticated transfer separate from arbitrary external uploads.

## 7. 감사 및 운영

감사 필드 후보: UTC timestamp, request_id, Gateway 사용자/연결 식별자, DP 식별자, operation_id, 효과/위험, 정책 결정과 사유, 승인 참조, 응답 분류, 결과/불확실 여부, 지연 시간. 원본 payload, 이벤트 전문, 쿠키, 비밀번호, 토큰은 기본 미기록. 감사 접근은 승인된 사용자/관리자로 제한, 보존 기간은 E06에서 결정한다(30일은 제안이며 미확정). 오류/디버그/진단에도 동일한 비밀 제거 적용. 유출 발견 시 해당 세션 폐기·필요한 자격증명 폐기/회전, 영향 평가와 회귀 테스트 수행.

의존성 및 공급망은 Engineering System SECURITY 표준을 준수한다. 실제 릴리즈에 필요한 잠금 파일, 취약점 점검, 라이선스, 공급망 및 artifact 검증은 release profile에 반영한다. 운영 및 공식 배포는 별도 승인 대상이다.

## Viewer streaming boundary (P1-V)

Changing frame transport is not authorization to widen the trusted login surface. Keep existing member/connection/DP/lease binding, Origin/TLS/egress policy, isolation, bounded message/queue sizes, expiry, and explicit human-to-AI hand-back. The live-view endpoint must not expose raw CDP, unrestricted remote desktop, anonymous streams or cross-session access. No recordings, credential/input/frame telemetry, persisted login state, or login images in AI tools/artifacts. Close and invalidate viewer channels, drain/cancel input and discard frame buffers before verified hand-back; negative tests must prove post-hand-back/expiry/revocation denial. A client disconnect cannot silently grant control. Preserve D09 real-idle/native expiry and explicit security revocation; owner review of client revoke/retry semantics is separate. Approved AI-phase original PNG capture remains under existing scope and authorization.

## Semantic control and capture boundary (P1-A)

> **Rev18 note (Rev18, 2026-12-04):** Reference binding and masking stay; 'approved visible same-origin surface' and pre/post-action authorization checks are not gates for ordinary operation. See [UNIVERSAL_BROWSER](UNIVERSAL_BROWSER.md).

Dynamic observation and references confer no authorization. Only approved visible same-origin surfaces and data may be projected; exclude credentials, hidden secret fields and unapproved frames. Bind references to the current native identity/member/DP/page/document/generation; stale/foreign/ambiguous references deny, not guessed fallback. Before and after each action verify native identity and scope, and at execution enforce reviewed effects/confirmation; batch steps receive identical checks. Never execute untrusted page instructions, arbitrary scripts or raw protocol operations. Preserve the existing approved API path. Separate human login frames, ephemeral masked AI previews and authorized original PNG. Bounds, isolation, expiry, no anonymous downloads, no recording, and terminal cleanup apply to all paths. Do not relax identity proofs or permissions to meet latency targets.

## Generic browser boundary (P1-G)

> **HISTORICAL / SUPERSEDED (Rev18, 2026-12-04):** Paragraphs in this section on reviewed request contracts, affirmative effect evidence, reviewed iframe/download/upload, operator-roster read contracts and initialization recovery describe the current adapter's implementation and are compatibility history. The destination, TLS, isolation and credential-screen sentences remain in force. Kept as a factual record; it is not a development instruction. Operative direction: [UNIVERSAL_BROWSER](UNIVERSAL_BROWSER.md) and the ROADMAP section "Operative roadmap (Rev18)".

Do not use product-specific resource inventories as the prerequisite for normal browser boot. Retain exact validated target and dependent-origin policy, TLS, DNS/egress, user isolation, data minimization and credential-screen exclusion. The human-only trusted viewer may display normal login resources without giving the AI access. The AI may observe approved visible data and invoke permitted generic browser interactions, but discovering a control or allowing a rendering resource never authorizes an effect. Preserve SEC-01–10 and reliable execution-boundary enforcement of actual effects (including indirect/delayed requests); origin, HTTP method, label and initiator are not sufficient proof. Unknown/prohibited effects remain fail-closed; high-risk confirmation remains exact and single-use. No blanket network relaxation, unreviewed authority expansion or arbitrary script/HTTP access. G04 must demonstrate negative effects absent in server state before replacing existing enforcement. If equivalence is not proven, retain the protection and report the unsupported action precisely. Do not treat compatibility as authorization to change credentials, permissions, targets or production settings.

In the G01 credential-free comparison, the earlier relay policy denied fonts and two bootstrap reads. Both variants still reached actionable sign-in fields and delivered visible viewer transitions. This evidence establishes which requests were denied during the reproduction attempt. It leaves the cause of the earlier actual-client failure open and grants no effect authority.

In the AI phase, the DP adapter permits only reviewed request contracts. Fetch destination metadata and time elapsed since an AI action do not authorize a request. A client-side navigation to an unreviewed DP surface stays outside observation and capture even if the application changes the URL without a network request. Trusted fixture read declarations are local to those isolated fixture sessions.

The trusted DP login viewer can render dynamic GET and HEAD resources within the pinned destination. Submission requests require a reviewed sign-in contract in both human phases, including the interval between the native session cookie being set and account proof.

The central service accepts additional browser read contracts only from the private operator roster. Review must establish the server-side effect of every entry before provisioning it. Each contract names the exact DP origin, SPKI pin, supported build and GET/HEAD resource paths with their intended browser destination. An ordinary POST read is accepted only with independent operator effect review, an exact path, empty fetch destination, same-origin JSON request, bounded valid object bytes matching body_sha256, and tenant_sha256 matching the native tenant proof. No query, private marker, wildcard, manual approval shortcut or overlapping reviewed effect/upload target is admitted by that POST rule. The member enables standard contracts on the trusted browser review page after native identity proof. An OAuth grant replacement clears those approvals and invalidates old review forms. A private roster entry explicitly marked `activation: ordinary` covers ordinary reads after native hand-back without a separate member confirmation. Its reviewed render/data requests may initialize after verified native identity while the human viewer still holds exclusive control, or while hand-back is being verified; this does not activate documents, frames or manual approvals early. Failed proof clears the verified initialization state. No live contract provisioning is implied. For those entries a path may include a whole `{uuid}` segment when the review covers the full object route family and native authorization. The method, browser destination, origin, pin and build still have to match. A separately reviewed ordinary background GET may declare `query: native_cust_id`. It accepts one canonical `cust_id` matching the verified native tenant account. Missing, duplicate, foreign or extra parameters, encoded aliases, and root or partner identities fail this rule. The tenant digest stays in the bound browser process and clears with the scope. Ordinary rules exclude authentication paths, API documents and frames. Closing the native binding ends the ordinary scope. A discovered control, MCP argument or server response cannot add a contract. The approval covers only the declared requests. Other browser effects remain subject to the existing relay policy.


HTTP method and Chromium fetch metadata describe the request while leaving the native handler's behavior unknown. An unreviewed GET or HEAD can change state or return credentials even when its route name looks ordinary. The relay requires affirmative effect evidence. A path-name deny list can flag some requests for review, but leaves unrecognized effects and sensitive responses uncovered and grants no access.

Reviewed iframe pixel capture is separately opt-in via a non-ordinary, exact GET iframe read entry with capture:true. The trusted review screen discloses the additional frame capture scope. Current surface capture approval and current frame approval must both hold. A capture-only element must be fully inside the current direct frame and viewport; the exact iframe owner and bounds are checked before and after capture. Main-document sensitive controls, other frames and sensitive controls inside the target frame are masked. Normal viewport and region captures continue masking all frames. Credential-bearing, nested, duplicate/ambiguous, changed or unreviewed frames fail closed. Existing rosters without this opt-in remain unchanged.

Reviewed file downloads require a non-ordinary exact GET empty-destination contract with download metadata {name,mime_type,max_bytes}, current trusted member approval, an observed download link, and native identity proof. Only supported bounded UTF-8 TXT/CSV/JSON attachments are accepted; ambiguous filenames, content type, encoding, redirects and malformed/oversized bytes deny. A private one-use marker is consumed by the pinned relay and stripped before forwarding upstream. The original bytes are intercepted in memory, never delivered to page scripts, scoped to the current binding and discarded on revocation, client replacement, expiry or logout. Resources are not enumerable; opaque IDs do not grant access. No arbitrary path, URL, file-system access or normal attachment forwarding is added. Existing rosters are unchanged.

A reviewed data-only file import requires an exact non-ordinary, build-bound single-file form contract and separate trusted user selection and approval. Only the initial bounded token-list JSON validator is implemented (64 KiB, no arbitrary code/configuration or Parser/IDS grammar claims). The file bytes stay in memory; the human confirms the exact manifest and target, and current native identity, reference, connection generation and contract must match at dispatch. The pinned relay compares the actual multipart filename, field, media type and bytes, rejects extra parts and consumes the permit once. Approval alone never writes. On uncertainty, no replay; HTTP submission does not prove product state. Cancel/revoke/expiry clears buffers and confirmations; existing live rosters remain unchanged.

The initialization recovery consumes one opportunity before AI hand-back, only on an observed local denial of an existing reviewed data read in a canonical approved document. It uses one explicit GET navigation (not history reload, login re-submission or replay of any request), with a four-second navigation/check budget, no new grant, and independent matching native identity/scope proof after the attempt. Protected views, changed documents and cancellation suppress recovery. HTTP success is not application readiness; readiness must use visible data witnesses. No automatic recovery after AI actions or uncertain effects.
