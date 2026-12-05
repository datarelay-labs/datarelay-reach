# Phase 1 — Technical PoC Plan

> Rev19 (2026-12-05): current commands/verified capabilities and prior research remain implementation evidence. Single-site binding, fixed idle logout, product-specific API requirements and earlier transport choices are historical implementation limitations, not future product requirements. The authentication-only viewer is retained by owner amendment: one initial hand-back, then AI-exclusive browser; no repeated takeover. First acceptance includes a real external-IdP SSO app among the two non-Stellar apps. Final technology selection is in DESIGN; current commands and past evidence are unchanged. For current scope and priorities see [PROJECT_CHARTER](PROJECT_CHARTER.md) and [ROADMAP](ROADMAP.md). Existing service safeguards and verification authority remain.


> **Rev18 note (Rev18, 2026-12-04):** The 'effect isolation per G01 to G06' wording is superseded; qualify adapter-free generic mechanics and native authorization behavior per UB01 to UB09. See [UNIVERSAL_BROWSER](UNIVERSAL_BROWSER.md).

D09 service acceptance adds trusted user DP selection, native account verification, 10 independent concurrent users across same/mixed DPs, capacity and 30-minute idle/native expiry. Existing reference PoC and single-owner launcher fixture are evidence only; actual ChatGPT login/hand-back has partial evidence; integrated service acceptance remains incomplete. No repeat Steel qualification.

**Current disposition:** historical PoC evidence below; interactive SSH/VNC, terminal-code enrollment and private socket launchers are retired. Do not execute historical instructions. Continue with trusted web authentication under DESIGN/PRODUCT_SPEC. Historical passes do not constitute current product acceptance.

## Priority feasibility slice (D08; runtime selected by owner Revision 12)

Actual two-run reference evidence: [2026-12-02 real DP PoC](evidence/2026-12-02-steel-real-dp-poc.md). Real login/MFA, hand-back, authenticated Playwright read/control, capture and logout passed; server-side document embedding passed, client binary delivery failed, template/render not run, filter partial. Direct Playwright is selected now; no further Steel qualification prerequisite. B02 must be revalidated against the implemented product, B03 and B04 remain independent implementation/acceptance obligations. Historical synthetic and real-reference results are not product acceptance.
B01: pinned Playwright native runtime in isolated synthetic fixture: accessibility snapshot, click and changed visible state, viewport and element capture at device scale; record dimensions/bytes/hash.
B02: native user completes normal trusted web sign-in to the authorized lab DP; verify same user/session; AI navigates Alert list, detail, Case, associated Alert/Timeline, capture permitted view, then normal logout. No credential relay or prior retired SSH/VNC.
B03: use a small synthetic PNG first to test the original binary route into ChatGPT/Claude authoring environments. Then actual authorized DP PNG of report-quality resolution: original file available in each client, generate PPTX and DOCX, extract embedded bytes and compare SHA-256; no manual copying for acceptance. MCP image preview or raw Base64 is insufficient.
B04: repeat within native role/tenant scope, verify stale and foreign references, high-risk effect denial, logout/expiry cleanup, TLS/destination and resource limits. Do not change real product state during the minimal read-only slice.

Historical synthetic and real-DP reference results: see [prior PoC record](https://github.com/isoc-labs/stellar-cyber-isoc-mcp/blob/07dc01ed3faf322c3dd4d5f62d7fce57b996f480/docs/TECHNICAL_POC.md) and docs/evidence. Reference captures and document embedding are not actual client file materialization.

## 1. 가설 및 현재 증거

상태: PoC 진행 중. 실제 Native UI 로그인·현재 사용자 조회·로그아웃은 Owner가 실행한 PoC에서 확인했다. 실제 ChatGPT 연결 및 일부 조회는 확인되었으며 전체 업무·역할·Client 인수는 미완료. 최초 대상은 D03에서 확정한 기존 AT Secu AIO 7.0.0.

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
| P10 | 중앙 Linux 서비스형의 실제 Client 연결 및 기존 코드 재사용 검증 (개인형은 후속) | ChatGPT/Claude 지원 transport, 신뢰된 로그인 경로, 운영 환경 요구 기록 |

실제 변경 인수는 정상 인증과 해당 계약 확인 이후 진행한다. 독립 구현과 합성 검증은 병행하며 현재 실행 순서는 ROADMAP을 따른다. 사용자의 정상 인증이 불가능하면 해당 방식에 대해 실패 원인을 기록하고 정식 지원으로 표시하지 않는다. 제품 Native Authorization 결함이 발견되면 해당 operation 등록 중단 및 보안 보고; 더 높은 권한/SSH/DB로 대체하지 않는다.

## 4. 결과 기록 형식

검증 ID / 제품 버전·빌드 / 날짜 / 대상 별칭 / 계정 역할(비밀 제외) / 기대 / 실제 / UI 비교 / 상태 변경 및 정리 / 증적 위치 / PASS·FAIL·BLOCKED·NOT_RUN / 결함 및 다음 조치.

PASS는 실제 성공/거절/상태의 증거가 있어야 한다. 소스 코드 존재나 mock HTTP 성공은 AIO 실증 PASS가 아니다. 결과에는 원본 인증정보·전체 고객 로그·비공개 제품 소스가 포함되지 않는다.

## 5. PoC 종료 게이트

핵심 성공: 정상 세션 조회/변경, 제품 인가 일치, 비밀 미노출, 만료 처리, 실제 MCP 접속 경로의 실현 가능성. MFA/SSO 검증 환경의 부재는 지원 완료로 계산하지 않으며 미검증 기능의 처리는 Owner가 결정한다. 보안 경계가 충족되지 않으면 해당 기능을 제공하지 않는다. 핵심 가설 실패 시 원인 및 정상적으로 가능한 대안만 제시하고 설계를 재검토한다.

Selected runtime and product scope follow D07/D08/D09. P1-V/P1-A qualify the existing Playwright browser runtime, semantic observation and genuine high-resolution capture against measured fixtures; P2 qualifies actual client files. The existing product acceptance and role/tenant requirements remain.

## 6. Current evidence and open acceptance

Actual reference login/MFA, hand-back, read-only UI navigation, PNG and server-side byte-preserving embedding are historical PASS slices. Current service has actual ChatGPT login/hand-back, OAuth and initial reads; sustained session behavior, actual Claude, native role/tenant parity, real workflow operations, high-resolution production captures, original-file materialization and ten-user performance remain incomplete. Refer to ROADMAP for current priority and TEST_PLAN for exact gates.

- [Bootstrap evidence](evidence/2026-11-29-bootstrap-poc.md)
- [Reference DP browser evidence](evidence/2026-12-02-steel-real-dp-poc.md)
- [Member path](evidence/2026-12-02-d09-service-member-path.md)
- [Dev service and incident evidence](evidence/2026-12-02-dev-service-e2e-readiness.md)
- [Historical technical investigations and detailed prior results](https://github.com/isoc-labs/stellar-cyber-isoc-mcp/blob/07dc01ed3faf322c3dd4d5f62d7fce57b996f480/docs/TECHNICAL_POC.md) — retained in Git; not current implementation instructions.

Current P1-G correction: first reproduce the actual DP pre-login loading failure without credentials and compare normal browser rendering. Qualify adapter-free generic mechanics and effect isolation per G01–G06. Historical successful login is not current candidate PASS.
