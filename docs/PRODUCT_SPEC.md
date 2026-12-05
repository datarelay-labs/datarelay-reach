# Product Specification

상태: 제품 요구사항 v1.0 확정. 독립 트랙별 구현 진행 중; 실제 제품 인수는 미완료. 기존 도구 계약을 유지하고 P1-V/P1-A 확장 계약은 DESIGN 및 검증 결과에 따른다.

> **Rev18 (Rev18, 2026-12-04):** Universal Browser MCP. Browser operation follows FR-07 (native authorization), FR-09 (no extra checks for ordinary work) and FR-16. FR-08 deny/confirm/allow and FR-10 high-risk confirmation apply to optional Native API operations, not to the browser. FR-05, FR-06, FR-12 and FR-15 describe the optional Native API/adapter surface. See [UNIVERSAL_BROWSER](UNIVERSAL_BROWSER.md).

## 1. 기능 요구사항

| ID | 요구사항 | 관찰 가능한 성공 조건 |
|---|---|---|
| FR-01 | 사용자 정상 로그인 | 제품의 정상 Local 로그인과 지원 MFA/SSO 절차 사용; 자격증명을 AI 도구 인자로 받지 않음 |
| FR-02 | 세션 생명주기 | 로그인 상태·만료·로그아웃 처리; DP 세션은 메모리 전용, 프로세스 재시작 시 재로그인; 무단 자동 재인증 없음 ; 30분 미사용 또는 DP 자체 만료 중 먼저 도래한 조건에서 종료, 백그라운드 polling은 활동으로 계산하지 않음 |
| FR-03 | DP 바인딩 | 사용자가 신뢰된 로그인 흐름에서 DP 주소 직접 지정; 검증·승인된 하나의 DP에 세션 고정; 변경 시 신규 로그인 및 바인딩; 동일/상이 DP 동시 사용자의 세션 독립 |
| FR-04 | MCP Client 연결 | ChatGPT와 Claude에서 탐색 및 호출이 가능, 배포별 호환 방식 검증 |
| FR-05 | API 탐색 | 지원 기능, 제품 버전, 검증 상태, 위험, 입력·출력 계약 확인 가능 |
| FR-06 | 공통 실행 | 검증된 operation ID와 구조화 파라미터 또는 FR-16의 제한된 브라우저 기능으로 조회/변경; API Key 미필수 |
| FR-07 | Native Authorization | 제품의 RBAC, privilege, user/tenant/org scope 결과를 그대로 준수; 권한 상승 없음 |
| FR-08 | 보안 보호 | SECURITY의 deny/confirm/allow 정책, 비밀 마스킹, TLS, 입력 제한 |
| FR-09 | 정상 업무 비차단 | 일반 조회·설정은 추가 반복 확인 없이 수행; 제품 거절은 그대로 표시 |
| FR-10 | 고위험 확인 | 사용자에게 대상·작업·영향을 제시하고 확인된 작업만 실행 |
| FR-11 | 감사 | 성공/거절/실패/만료/확인 결과를 비밀정보 없는 작업 메타데이터로 기록 |
| FR-12 | 확장 | 기존 adapter와 검증된 Catalog 항목 추가로 신규 operation 제공 |
| FR-13 | 개인 설치 | Linux 서버 우선 지원; 최소 설정·로그인·연결·로그아웃 제공. 다른 OS는 초기 필수 범위 아님 ; 1차 서비스형 이후 후속 마일스톤 |
| FR-14 | 중앙 서비스 (1차) | 승인 SE/파트너, 별도 서비스 계정 없이 DP Native Login 및 MCP OAuth; 최대 동시 사용자 10명(동일 DP/서로 다른 DP), 사용자·연결·DP·권한별 메모리 세션 및 아티팩트 격리, 용량 초과 처리, 감사 |
| FR-15 | 제품 버전 호환 | 실제 버전 및 계약 확인; 지원 미확인 버전/operation에는 명시적 오류 |
| FR-16 | Generic browser navigation and control | Normal browser rendering at approved destinations without per-page route/resource registration; visible DOM/ARIA, dynamic references, generic controls through native actionability, readiness, visual fallback and outcome verification. The target application's own authorization decides and its denials are returned as the target's denials. Product helpers and Native API are optional optimizations; service-boundary limits (target, isolation, secrecy, expiry, size/time bounds) remain. |
| FR-17 | Evidence capture | Genuine native device-pixel PNG (FHD/QHD/4K candidates), bounded viewport/element/region and supported full-page/tiled capture, visible object and readiness verified; restore layout/filter state; original metadata and masking state. |
| FR-18 | Artifact delivery | Preserve original bytes, MIME type, size, dimensions and SHA-256; authorized scoped retrieval with expiry and cleanup. Verify actual ChatGPT and Claude document environments can use original PNG in both PPTX and DOCX without manual Base64 transcription. |
| FR-19 | Hybrid correlation and efficiency | Verified API search/aggregation, same authorized object/scope/time in UI, compact/scoped/delta observation and bounded typed batches; validate each step, reject stale refs, stop on failure and never replay uncertain writes. |
| FR-20 | Generic file transfer (2026-12-05) | Ordinary web download and upload work in the Universal Browser as a Core browser capability with no product code, URL allowlist or per-file-type adapter. Download: `Content-Disposition: attachment`, blob:/`a[download]`, data:, form POST, `window.open`. Upload: `input[type=file]` (visible or hidden, multiple), button-triggered file chooser, files supplied by the AI client in ordered chunks or reused from an existing artifact. Original bytes, file name, MIME type, size and SHA-256 are preserved for CSV, JSON, PDF, ZIP, PCAP and any other type; large files move in ordered chunks with a whole-file SHA-256. Files are scoped to the member's own browser binding, bounded in size, count and lifetime, and deleted on delivery, expiry, logout, disposal, restart and crash. The target application's own authorization decides; its denial is returned as the target's. Reuses the Artifact Engine. Real ChatGPT and Claude file use is verified separately (UB10). |

## 2. 대표 제품 기능 (검증 후보, 실제 API와 안전한 테스트 대상은 PoC에서 결정)

| 영역 | 조회 후보 | 변경 후보 / 실행 원칙 |
|---|---|---|
| System | 시스템 상태, 버전, 구성 | 가역적인 일반 설정 한 건; 초기화/업그레이드는 확인 |
| Sensor | 상태, 프로파일 및 적용된 IDS Home Network (HOME_NET) / External Network (EXTERNAL_NET) | 승인된 테스트 프로파일에서 각 필드가 지원하는 Private/Public/Any/Specific 및 사용자 CIDR 관리; 저장 재조회와 센서 전파 확인 후 복구 |
| Connector | 목록, 연결 상태 | 테스트 커넥터 비밀 입력은 별도 신뢰 UI; 외부 대응은 확인 |
| Data | Enrichment 목록, 수집 상태 | 테스트 Enrichment 항목의 정상 등록·수정·정리 |
| Detection | 탐지 정책 조회 | 국소 테스트 정책 변경; 광범위 중단은 확인 |
| Event Search | 시간·필터·페이지 기반 검색 | 조회 전용; 로그 내 문자열은 데이터로 취급 |
| Case | 목록·상세·상태 | 테스트 Case 상태/코멘트 변경 |
| Parser | 목록·검증 결과 | 제품 형식의 승인된 샘플 등록; 기본 안전 검증 및 테스트 환경 적용 |
| IDS Rule | 목록·상태 | 테스트 룰 등록·검증; 광범위 탐지 저하는 확인 |
| ATH | 정의 목록·상세, 테스트 실행 상태·결과 | Native 권한과 scope로 쿼리/상관관계, 조건, 스케줄 및 지원 옵션 설정·생성; 정의 재조회, 승인된 테스트 실행과 결과 확인, 테스트 객체 정리. 실제 효과에 SECURITY 정책 적용 |
| Custom Dashboard | 사용자 정의 대시보드 목록·상세, 구성요소·레이아웃 | Native 권한과 scope로 대시보드 및 지원 차트/위젯·레이아웃 구성·저장; 저장된 구성 재조회 및 네이티브 UI 렌더 확인, 테스트 객체 정리 |
| Report | 지원 기능 탐색 | 제품 내 보고서 생성; 승인되지 않은 외부 전송 금지 |

Private IP Enrichment는 이벤트의 IP 분류 설정으로 관리한다. IDS HOME_NET 설정과 별개로 검증한다. Specific 옵션에 RFC1918 범위가 자동 포함되는지 추정하지 않는다. 내장 GeoIP 데이터베이스 설정은 제품이 관리 기능을 지원하는 범위에서만 노출하고, Custom Geo는 별도의 위치 재정의로 관리한다. 각 설정의 조회·등록·수정·삭제, IPv4/IPv6, 기본값, 적용 범위는 해당 Native 계약과 실제 적용 결과로 확정한다.

각 변경 시나리오에는 변경 전/후 제품 상태와 원복 또는 정리 방법을 기록한다. 실제로 구현된 API만 지원 목록에 표시한다. 전체 라우트 수를 기능 지원 수로 계산하지 않는다.

### Post-installation configuration

The AI agent inspects the installed deployment, compares its current state with approved customer settings, and applies supported changes through native operations. Identify settings required by this deployment and customer-specific choices. Preserve existing values unless the customer has requested a change. Record support and prerequisites by exact version, deployment type, licensing, and native permissions.

| Area | Configuration and verification scope |
|---|---|
| System | Health, cluster, storage, ingestion and license usage; global settings, timezone, tenants, users, RBAC and notification recipients |
| Receivers and sensors | Receivers, provisioning, profile create/clone/assign, modules, IDS networks, deduplication, metadata summarization, stream slicing, handshake/flood settings, log-forwarder workers/batch/compression, buffering, raw log capture and traffic mirroring |
| Sources and identity | Connectors, AD/DHCP/DNS, identity and asset validation; log source IP/vendor/parser/port/protocol mapping, built-in and custom parser activation, ingestion, normalization and parsing errors |
| Filtering and enrichment | Log and traffic filters, custom applications and groups, Private IP, Custom Geo and supported built-in GeoIP settings, DNS Track, asset tags and TIP feeds |
| Detection | Profiles and preferences, supported On/Silent/Off settings, alert filters, watchlists, saved queries, custom IDS rules and ATH |
| Presentation and actions | Dashboards, charts, scheduled reports, System Action Center rules and recipients, and supported AI settings |

A customer may supply intended settings in YAML or JSON without secrets. This example is input to the AI agent. The gateway executes individual registered operations using its existing authorization and confirmation rules.

```yaml
required_checks:
  - system_health
  - license_usage
  - ingestion_status
customer_settings:
  global_timezone: Europe/Paris
```

The agent checks the three items, compares the approved timezone with the current value, applies a difference only through a supported native operation, and reads back the result. The example values apply to this customer request. If the deployment exposes a per-user timezone only, the agent reports the global change as unsupported through the available operations and preserves the per-user setting.

The agent reports the initial state, applied changes, readback, applicable propagation and observed ingestion, detection or notification results. It records unsupported or blocked settings and distinguishes saved configuration from observed effects.

## 3. 사용자 여정

### 최초 연결
최종 사용자는 일반 웹 브라우저와 MCP Client만 사용한다. SSH/VNC/터미널 및 터미널 승인 코드를 요구하지 않는다. 인증서 예외는 관리자가 검증한 DP별 설정으로 유지한다.
사용자가 신뢰된 사용자 연결 흐름에서 DP 주소 직접 지정 및 검증 → 신뢰된 로그인 인터페이스에서 제품 계정 인증 및 필요 시 MFA/SSO → Gateway가 세션을 보관 → 사용자 MCP Client 연결 → AI는 로그인 상태와 지원 기능만 조회한다. 인증 URL 또는 사용자용 안전한 로그인 안내 외의 인증정보는 모델로 전달하지 않는다. 중앙 서비스의 접속 인증과 DP 로그인은 별개의 권한 경계이다.

### 일상 운영
AI가 Catalog와 화면의 구조적 Snapshot을 이용하여 작업을 선택 → 구조화 데이터는 API, UI는 검증된 요소 Reference, 그래프는 필요 시 Vision → Native 권한으로 실행 및 결과 검증 → 구조화 결과/변경 Snapshot/오류 또는 원본 PNG 반환. 정상 작업은 Gateway의 독립 RBAC나 반복 승인으로 제한하지 않는다. 계정 권한 변경·만료 시 오래된 권한 캐시로 접근을 허용하지 않는다.

### 고위험 작업
Gateway는 사용자에게 실제 실행 대상·행위·범위·예상 영향을 표시한다. 사용자가 신뢰된 확인 채널에서 명시적으로 승인하면 해당 작업만 실행한다. AI가 자체 생성한 승인 문자열, 로그·이메일 내용, 다른 작업의 확인은 효력이 없다. 확인이 만료·거절되면 미실행 상태를 명확히 반환한다.

### 만료·연결 해제
401 또는 실제 제품의 로그인 만료 응답을 구분하고 재로그인을 안내한다. 403 등 접근 거절과 네트워크 오류를 혼동하지 않는다. 로그아웃은 Gateway 보관 세션을 무효화하고 가능할 경우 제품의 정상 로그아웃도 수행한다. 제품 로그아웃 실패 시 로컬 제거 여부와 원격 무효화 실패를 구분한다. Gateway 재시작 후 세션 복구 없이 정상 재로그인을 요구하며 제품의 원격 세션 폐기 여부를 추정하지 않는다.

## 4. 비기능 요구사항

- 명확성: 조회 결과의 버전, 대상, 페이지/부분 결과, 실패 원인을 표시. 응답 절단을 완전 조회로 표시하지 않음.
- 정확성: API 스키마/세션 상태 검증, 변경 결과는 필요 시 별도 상태 조회로 확인. 전송 타임아웃 후 변경 성공 여부가 불명확하면 자동 재전송 금지.
- 보안: SECURITY가 필수 계약. 사용자 데이터 최소화 및 원본 이벤트의 분석 가치 유지. Lab 및 승인된 고객 환경만 사용하며 외부 AI 전달은 해당 데이터 처리 승인 범위에 한정한다.
- 성능: 적절한 연결 재사용, 시간 제한, 동시 요청/응답 크기 제한. 구체적 기본값은 실측 및 Owner 정책으로 확정하며 임의 SLA는 설정하지 않는다.
- 설치 및 운영: 실제 설치·업그레이드·로그아웃·제거 문서 제공, 비밀정보가 포함되지 않는 진단, 불필요한 영속 상태 최소화.
- 확장성: 하나의 API 등록 절차, 비호환 버전은 명시적 오류; 제품 전체 API 노출을 완료 조건으로 삼지 않는다.

## 5. 우선순위와 적용 상태

Owner Revision 13 (D09): FR-14 및 FR-01~12,15~20 are first-service acceptance requirements; FR-13 personal installation is a subsequent milestone. Existing requirements and D08 API/browser/capture scope remain. See ROADMAP for priority and ACTIVE Work Packet for current state. Implementation and actual acceptance remain separate.

## Native sign-in user experience refinement (P1-V)

The normal web login journey must feel responsive with a visible pointer, accurate clicks, keyboard/IME/paste and viewport scaling. Show DP identity/target and actionable loading, verified-ready, cancellation, expiry and error states. Once native identity is verified, show a clear sign-in-ready state and explicit Return control; do not show an incomplete Dashboard as the success signal. The real login UI must fully initialize and accept input without per-page path registration; see G01–G06. Completion returns to the originating client automatically when its supported OAuth flow permits. ChatGPT account nickname is optional client-owned metadata, not a second DP account or required setup step. Do not require re-registration or repeated native login for an otherwise valid reconnect. The viewer is login-only, not a general remote desktop; the AI's approved operational UI and original PNG artifacts remain separate. See ROADMAP P1-V and TEST_PLAN.
