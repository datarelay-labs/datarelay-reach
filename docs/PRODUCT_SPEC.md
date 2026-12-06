# Product Specification

> **Current scope: Rev20 (2026-12-06).** See [PROJECT_CHARTER](PROJECT_CHARTER.md) and [DECISIONS](DECISIONS.md) R20-D01–D10. First representative browser-quality acceptance is Stellar Cyber Docs + authorized DP Web UI, with A→B→C staged scope and measurable browser fidelity. Earlier three-app/external-IdP SSO product milestone language below is retained only as broader compatibility history/follow-up; it is not a prerequisite for this initial milestone. Do not waive applicable Engineering System gates. AI planning, analysis and report composition are outside gateway implementation scope.

## Rev20 functional deltas

FR-02: durable registration and supported native session restoration, including service restart; actual app expiry still authoritative. FR-03: batch register multiple sites; separate registered IDs from active workspace handles; authenticated service connection independent of initial site; public site access without registration within existing authorized destination boundaries. FR-16/19: hybrid semantic + visual + coordinate interaction and adaptive observation; page/region/element state and structured data extraction, dynamic search, pagination and original images. FR-23: first representative Docs + DP report workflows; staged A→B→C, measured quality; later broader compatibility. AI reasoning and report creation stay in client. See DESIGN and TEST_PLAN.


Status: Rev19 (2026-12-05, owner-confirmed product definition). Central first; commercial general-user direction; actual acceptance remains incomplete. Native-first product definition: [PROJECT_CHARTER](PROJECT_CHARTER.md).

Owner scope correction (2026-12-06): ISOC is a native-browser automation and evidence-delivery product, not a target-application security product. Do not invent or reintroduce product-side automatic masking, redaction, sensitivity classification, duplicate permission/effect policies or additional approval workflows for ordinary authenticated browser tasks. Normal visible search text, selected filters, time ranges, checkbox states, pagination, sliders, charts, tables and embedded application content must remain usable and faithfully represented in requested evidence. Do not treat a blanket selector for ordinary form controls as a product requirement or acceptance criterion. Target-native authentication/RBAC and denials remain authoritative. Existing authentication-only credential exclusion, session/tenant isolation, service authorization, applicable platform/user-action requirements and original artifact ownership remain in force. This is a product scope decision, not a runtime authorization change. Any proposed new product restriction requires a specific owner-approved requirement and demonstrated need; never derive one from historical code, audit findings or an AI's assumption.

## 1. 기능 요구사항

| ID | 요구사항 | 관찰 가능한 성공 조건 |
|---|---|---|
| FR-01 | Native login/MFA/SSO | User-only temporary authentication viewer uses normal app and external IdP authentication, including legitimate redirects and popups/new tabs. MFA when required; return to intended app. No credential input via AI tools. |
| FR-02 | Native session lifecycle | Retain independent valid site sessions across ordinary MCP reconnect and site switching after initial hand-back; native expiry, explicit logout/revocation and actual resource shutdown are distinct. Do not mandate the old 30-minute logout for every valid session. No credential replay; resource retention/restart behavior measured and explicitly documented. |
| FR-03 | Multi-site workspace | One AI connection can select and use multiple independently authenticated authorized web applications in one workflow; stable target/context/tab handles, explicit switching, per-user isolation and correct native identity. |
| FR-04 | MCP Client 연결 | ChatGPT와 Claude에서 탐색 및 호출이 가능, 배포별 호환 방식 검증 |
| FR-05 | Optional API discovery | Preserve supported verified adapter discovery; future generic API exploration/use is a separate optimization milestone, not a browser prerequisite. |
| FR-06 | Common execution | Default real browser navigation and actions; optional verified API when helpful and authorized; no mandatory API key or product catalog for ordinary browser use. |
| FR-07 | Native Authorization | 제품의 RBAC, privilege, user/tenant/org scope 결과를 그대로 준수; 권한 상승 없음 |
| FR-08 | Service protection | Existing service identity, user/session isolation, credential exclusion, native authorization and applicable user-action protections; see SECURITY. Do not implement a second product permission system. |
| FR-09 | 정상 업무 비차단 | 일반 조회·설정은 추가 반복 확인 없이 수행; 제품 거절은 그대로 표시 |
| FR-10 | Consequential actions | Honor existing applicable user authorization/confirmation for consequential actions; no new product-specific approval workflow or repeated approval of ordinary work. |
| FR-11 | 감사 | 성공/거절/실패/만료/확인 결과를 비밀정보 없는 작업 메타데이터로 기록 |
| FR-12 | Extensibility | Generic browser works without product-specific core changes; optional API/adapter additions are independent. |
| FR-13 | 개인 설치 | Linux 서버 우선 지원; 최소 설정·로그인·연결·로그아웃 제공. 다른 OS는 초기 필수 범위 아님 ; 1차 서비스형 이후 후속 마일스톤 |
| FR-14 | Hosted service (first delivery) | Central Linux service, initial invited cohort, long-term general commercial users; initial ten concurrent users with multiple independently authenticated site contexts, correct session/artifact ownership and capacity handling. |
| FR-15 | Compatibility | Generic browser not gated by product version/build or API catalog; optional verified API adapters report unsupported versions clearly. |
| FR-16 | Generic browser navigation and control | Normal browser rendering at approved destinations without per-page route/resource registration; visible DOM/ARIA, dynamic references, generic controls through native actionability, readiness, visual fallback and outcome verification. The target application's own authorization decides and its denials are returned as the target's denials. Product helpers and Native API are optional optimizations; service-boundary limits (target, isolation, secrecy, expiry, size/time bounds) remain. |
| FR-17 | Evidence capture | Genuine native device-pixel PNG (FHD/QHD/4K candidates), bounded viewport/element/region and supported full-page/tiled capture, visible object and readiness verified; restore layout/filter state; original metadata and faithful normal application pixels; no blanket masking of ordinary UI controls. Verify readable selected time range, filters, labels and chart geometry against the same authorized native browser view. |
| FR-18 | Artifact delivery | Preserve original bytes, MIME type, size, dimensions and SHA-256; authorized scoped retrieval with expiry and cleanup. Verify actual ChatGPT and Claude document environments can use original PNG in both PPTX and DOCX without manual Base64 transcription. |
| FR-19 | Hybrid efficiency | Browser first; optional authorized API optimization, compact/scoped/delta observations and bounded batches; context-aware results and no replay of uncertain writes. |
| FR-20 | Generic file transfer (2026-12-05) | Ordinary web download and upload work in the Universal Browser as a Core browser capability with no product code, URL allowlist or per-file-type adapter. Download: `Content-Disposition: attachment`, blob:/`a[download]`, data:, form POST, `window.open`. Upload: `input[type=file]` (visible or hidden, multiple), button-triggered file chooser, files supplied by the AI client in ordered chunks or reused from an existing artifact. Original bytes, file name, MIME type, size and SHA-256 are preserved for CSV, JSON, PDF, ZIP, PCAP and any other type; large files move in ordered chunks with a whole-file SHA-256. Files are scoped to the member's own browser binding, bounded in size, count and lifetime, and deleted on delivery, expiry, logout, disposal, restart and crash. The target application's own authorization decides; its denial is returned as the target's. Reuses the Artifact Engine. Real ChatGPT and Claude file use is verified separately (UB10). |
| FR-21 | AI-exclusive session delegation | After successful native login, explicitly hand back the same context to AI; drain acknowledged input and revoke human input/viewer. No ongoing live viewer or repeat takeover. User can stop/revoke; request native reauthentication only when needed. |
| FR-22 | Native-first browser compatibility | Use Chromium/Playwright native networking and browser features wherever possible. Per the 2026-12-05 owner decision, members confirm only the app origin. Apply existing destination checks dynamically to SSO and resource traffic. For configured app pins, require verification on the Chromium connection. Compare against normal Chromium on the same host. Resolve transport-induced loading/compatibility failures before adding unrelated features. No custom HTTP stack or product-specific exception without a demonstrated need. |
| FR-23 | First usable product | Real Stellar Cyber Docs and DP Web UI for representative report tasks, same generic core; actual ChatGPT and Claude workflows, multi-site switch, initial hand-back, valid-session reconnect, original files and client-created documents. No fixture-only PASS. |

## 2. Stellar Cyber optional adapter and first-target representative workflows

The following product-specific inventory is retained for existing functionality and real Stellar workflow validation, not a universal-core prerequisite or a requirement to add API endpoints.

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
Connect the central MCP service once. Access public sites without per-site registration within existing destination boundaries; batch-register authenticated sites, select one when needed, and complete native login/MFA/SSO only as required in the user-controlled viewer. Each retains its independent identity. No client installation required for the hosted service.

### 일상 운영
AI observes and operates live browser pages, switches explicit site/tab handles, reports actual readiness and results, and retrieves original artifacts. After initial hand-back, AI exclusively uses the remote authenticated context. The user uses their own separate browser; no co-browsing. Report results and requested original captures; user can stop/revoke. Existing verified APIs are optional; do not use them to mask browser failure.

### 고위험 작업
기존 사용자 확인이 적용되는 작업에서는 Gateway가 실제 실행 대상·행위·범위·예상 영향을 표시한다. 사용자가 신뢰된 확인 채널에서 명시적으로 승인하면 해당 작업만 실행한다. AI가 자체 생성한 승인 문자열, 로그·이메일 내용, 다른 작업의 확인은 효력이 없다. 확인이 만료·거절되면 미실행 상태를 명확히 반환한다.

### 만료·연결 해제
Distinguish MCP transport loss, service resource lifecycle and site-native expiry. Reuse a valid session on authorized reconnect; ask for login only when genuinely needed. Explicit logout closes the relevant site session; service shutdown and restart recovery must be documented, not falsely represented as preserved. Never transfer another user's session.

## 4. 비기능 요구사항

- 명확성: 조회 결과의 버전, 대상, 페이지/부분 결과, 실패 원인을 표시. 응답 절단을 완전 조회로 표시하지 않음.
- 정확성: API 스키마/세션 상태 검증, 변경 결과는 필요 시 별도 상태 조회로 확인. 전송 타임아웃 후 변경 성공 여부가 불명확하면 자동 재전송 금지.
- 보안: SECURITY가 필수 계약. 사용자 데이터 최소화 및 원본 이벤트의 분석 가치 유지. Lab 및 승인된 고객 환경만 사용하며 외부 AI 전달은 해당 데이터 처리 승인 범위에 한정한다.
- 성능: 적절한 연결 재사용, 시간 제한, 동시 요청/응답 크기 제한. 구체적 기본값은 실측 및 Owner 정책으로 확정하며 임의 SLA는 설정하지 않는다.
- 설치 및 운영: 실제 설치·업그레이드·로그아웃·제거 문서 제공, 비밀정보가 포함되지 않는 진단, 불필요한 영속 상태 최소화.
- 확장성: 하나의 API 등록 절차, 비호환 버전은 명시적 오류; 제품 전체 API 노출을 완료 조건으로 삼지 않는다.

## 5. Priority and current state
FR-01–12,14–23 are current central-service scope subject to the ROADMAP's explicit milestone split: generic API discovery beyond existing adapters and commercial onboarding are later; FR-13 personal installation is later. Existing mandatory verification contracts remain and are extended for FR-21–23. Current implementation at 77cf040 has synthetic evidence for generic actions and file transfer; actual pre-login failure persists. Multi-site workspace, real federated SSO and revised session continuity are remaining requirements, not implemented claims.
