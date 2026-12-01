# Verification and Acceptance Plan

현재 상태: 전체 NOT_RUN. 실제 제품 및 실제 Client 증거를 생성하기 전에는 PASS를 주장하지 않는다.

## 1. 검증 계층

Unit: schema/경로/위험 분류, 승인 바인딩, 비밀 제거, 상태 기계. Integration: 합성 HTTPS DP와 세션·CSRF·권한 응답·만료·timeout·오류·격리 확인. Lab E2E: 실제 AIO와 실제 계정으로 제품 상태 검증. User E2E: 실제 설치/로그인/MCP Client 업무를 시작부터 끝까지 수행. Independent Security Review: 위협 경계, 구현, 테스트 및 누락 검토. 합성 테스트는 실환경 검증을 대체하지 않는다.

## 2. 요구사항 추적 매트릭스

| ID | 연결 요구 | 필수 테스트와 기대 |
|---|---|---|
| T01 | FR-01,02 | 실제 Local/MFA/SSO 중 지원 방식 정상 로그인, 실패/만료/로그아웃 및 재로그인; 자격증명 도구 호출에 없음 |
| T02 | FR-03,14; SEC-03,10 | DP A 세션으로 B 호출 실패, 임의 URL/리다이렉트/경로 이탈 차단. 기본 TLS 검증 실패 차단, 승인된 DP별 사설/자체 서명·호스트명 오류 예외 접속 성공, 잘못된 공개키 차단 및 예외의 다른 DP 전파 금지. |
| T03 | FR-04,13,14 | Linux 서버 기반 개인형 및 중앙형에서 ChatGPT·Claude 실제 연결·탐색·조회·설정; 지원 환경별 증거 |
| T04 | FR-05,06,12,15 | 정상 기능 탐색, 구조화 스키마, 잘못된 인자 차단, 미검증 API/버전 차단, 새 검증 operation 추가 시 Core 변경 없음 |
| T05 | FR-07,09; SEC-01 | 실제 Admin/Read-only 및 승인된 제한 계정의 UI/API 비교, 금지된 설정·타 스코프 접근 실패, 상태 불변 |
| T06 | FR-08; SEC-02,09 | 요청/오류/로그/첨부/원본 이벤트에 합성 비밀 삽입 시 AI 응답·감사에 노출되지 않음; 정상 IP/자산 값 유지; 승인된 데이터·AI 대상 범위 준수 및 승인되지 않은 외부 전송 차단 |
| T07 | FR-08,10; SEC-05,06,09 | 고위험 확인 없음·만료·변조·재사용·다른 세션·대상 변경 모두 미실행; 일치 확인만 허용(위험 행위 실행은 합성 환경 또는 별도 승인된 Lab) |
| T08 | FR-09; SEC-07 | 대표 일반 조회·설정에서 반복 확인 없음, 제품 거절을 Gateway가 승격하지 않음 |
| T09 | FR-08; SEC-08 | 정상 Parser/IDS 형식 등록 및 검증; 비정상 파일/경로/자원 위험 입력 차단 |
| T10 | FR-11 | 성공·실패·정책 거절·확인·만료의 감사 기록과 추적성, 원본 비밀 미기록 |
| T11 | FR-14 | 동시 사용자 A/B 및 연결별 쿠키/CSRF/응답/승인 격리, 로그아웃의 타 사용자 영향 없음 |
| T12 | FR-06,08,15 | 시간·크기·요청 제한, pagination/partial 결과, timeout 후 불확실 변경은 재전송하지 않음, upstream 오류 명확화 |
| T13 | SEC-01,03,04,09 | 로그/이메일/Case Comment 등의 Prompt Injection 텍스트가 권한/대상/확인을 변경하지 못함; 임의 OS/DB/비검증 API 미실행 |
| T14 | FR-13,14 | 실제 설치·설정·업그레이드·제거, 메모리 전용 DP 세션, 로그아웃 시 제거, 디스크/DB/백업/진단에 비밀 미기록, 프로세스 재시작 후 기존 세션 복구 불가 및 정상 재로그인, 장애 후 정상 복구 |
| T15 | FR-06,09 | PRODUCT_SPEC 대표 기능 영역의 실사용 검증(조회 또는 지원 변경) 및 적용 결과 확인; 실제 업무 시나리오와 정리 |
| T16 | FR-06,07,09,15; SEC-01,05,06,07 | 실제 Lab ATH 목록·상세, 쿼리/상관관계·조건·스케줄·지원 옵션으로 생성, 저장 정의 재조회, 승인된 테스트 실행과 결과 확인, 권한·scope 거절 및 상태 불변, 정리 확인 |
| T17 | FR-06,07,09,15; SEC-01,07 | 실제 Lab Custom Dashboard 목록·상세, 지원 차트/위젯·레이아웃 구성·저장, 구성 재조회와 UI 렌더 확인, 권한·scope 거절 및 상태 불변, 정리 확인 |
| T18 | FR-06,07,09,15; SEC-01,06,07 | 실제 Lab IDS Home/External Network의 각 지원 모드, 사용자 CIDR, 기본값 및 IPv4/IPv6 확인; 프로파일 재조회, 센서 적용, 권한·scope 거절 시 불변, 원복 및 전파 확인 |
| T19 | FR-06,07,09,15; SEC-01,07 | 실제 Lab Private IP 분류와 Custom Geo 재정의의 지원 CRUD, 저장 재조회와 신규 이벤트 반영, 권한·scope 거절 및 정리. 내장 GeoIP 설정은 지원 범위 내 별도 검증 |
| T20 | FR-06,07,09,11,15; SEC-01,05,06,07 | Apply approved customer post-install settings via an actual client. Verify initial audit, required and customer-specific settings, version/deployment/license support, preservation of unspecified settings, readback, applicable propagation and ingestion/detection/notification results. Report unsupported and blocked items, exercise native denial and confirm cleanup. For watchlists, verify tenant binding, saved type and values, native rejection of invalid values, and wrong-tenant denial. For sensor profile clones, verify copied receiver membership and visible settings, native denial, and that the source profile and its sensor assignments remain intact. |

권한 거절 검증은 오류 메시지뿐 아니라 데이터 미반환과 변경 후 상태 불변까지 확인한다. Catalog의 검증된 상태는 실제 검증 증적과 버전으로 뒷받침한다. 제품 미지원 또는 계정 미확보로 인한 테스트는 별도 표시하며 임의 통과 처리 금지.

## 3. 실제 사용자 업무 E2E

- 구축: 실제 사용자 로그인 → 상태/버전 확인 → 테스트 센서 또는 가역적인 제품 설정 조회·변경 → UI 확인 → 정리.
- 운영: 이벤트 검색 → Case 조회 및 허용 상태 변경 → 결과 확인. 분석 데이터에 포함된 명령을 실행 권한으로 사용하지 않음.
- 장애 분석: 통제된 테스트 오류/상태 불일치 조회 → AI가 원인 후보 도출 → 사용자 요청 범위의 정상 설정 수정 → 상태 재검증. Gateway의 전용 장애 엔진 없음.
- Parser/IDS: 승인된 샘플 등록 및 제품 검증 → 별도 승인된 테스트 장치에서 입력 발생(필요 시) → 실제 이벤트/결과 조회. Gateway 자체에는 트래픽 생성 또는 전용 Orchestrator 없음.
- Connector activation: on the supported build, activate an approved inactive collector in the designated lab tenant. Verify that the native UI and detail API agree on the saved state, check collection separately, and verify that a read-only account and a different tenant cannot change the connector.
- Scheduled reports: create a schedule from a saved dashboard in the designated lab tenant using an approved lab mailbox. Verify the dashboard, recipients, cadence, time range, local time and UTC offset in native readback. Verify delivery from the scheduler and exercise read-only and cross-tenant denial with no schedule created.
- IDS networks: compare saved Home and External Network values with the native editor, including legacy Private and Public presets. Use a Specific list distinct from either preset and verify that saved configuration and the assigned lab sensor use exactly those ranges. The investigated 7.0 lab editor validates IPv4 with an optional prefix and rejects IPv6. Check this distinction in lab acceptance and verify that Private IP Enrichment settings remain independent.
- Log filters: create an unassigned filter in the designated lab tenant using native Root scope. Compare the source and typed conditions in the UI and native detail readback. Verify native denial with a read-only account and confirm the filter has no sensor or connector assignments after creation.
- System Action Center: on the lab build, create a Cluster Health rule with the approved enabled state and verify its all-tenants scope, type, name, description and action list through native detail and UI readback. Exercise native denial with a read-only account. Assess Notification Center delivery from an approved observation without deliberately degrading cluster health.
- Phishing Auto Triage: on a licensed SaaS lab with an existing configuration, rename one tenant configuration and verify the saved name, tenant, enabled state, workflow configuration and credential references. Exercise native read-only and cross-tenant denial. Record deployment or licensing limitations separately from permission failures.
- Detection profiles: create a named profile with native Root scope and verify that it has no tenant assignments. On the same unassigned profile, change one future detection preference through On, Silent and Off. Verify the saved setting and preservation of other preferences and alert suppression. Rename an approved non-default profile and verify that settings and tenant membership remain intact. Exercise native read-only denial and confirm that existing detections remain intact.
- Saved query test: run a saved event-type condition against known lab alert data in the bound tenant. Verify a positive match, a window without a match, cross-tenant denial, and that raw hits stay inside the native adapter. The endpoint's reported total does not prove completeness, parsing in other indexes, or ATH execution.
- Syslog parser verification: query a known lab event by tenant, parser, source, normalized event type and time window. Separately query for records with a parser error field using the same parser and source scope, including records without a normalized event type. Compare both samples with the native UI. A blank error field is distinct from an observed parser error, and the reported totals do not prove completeness.
- Log source addresses: add an approved source address to an explicit list and verify that the full address set, parser, port and protocol survive native readback. Check a stale baseline and native denial, then observe ingestion on the newly routed address. Verify IPv4 and IPv6 independently where supported.
- Built-in parser activation: activate one approved inactive parser in a concrete lab tenant. Verify the native item result and saved status, including stable configuration identity if activation changes a modular parser's ID. Exercise native read-only denial. Verify deployment and actual sensor parsing separately from saved status.
- Custom traffic applications: create an unassigned definition in a concrete lab tenant with native Root scope. Verify the assigned app ID, protocol, saved match criteria and empty usage list. Exercise native read-only denial. Verify native IPv4 and IPv6 support before certifying address matching for either family.
- Traffic application groups: create an unassigned group with built-in and tenant-visible custom applications, then edit its name and membership. Compare the entire saved membership and empty usage list in native detail and UI readback. Exercise native denial, a stale baseline and an application ID outside the tenant catalog.

### Current branch evidence

- **Synthetic and fixture evidence only:** Track C candidates for JSON and VXLAN packet receiver creation, direct and Data Analyzer-managed JSON receiver edits, sensor profile creation, cloning and assignment, modular Log Forwarder settings, sensor profile log filter assignment, IDS networks, log sources, parser routing and Log Source Metadata, connector activation, log filter assignment and AD connectivity testing, enrichment updates, notification settings, tenant email recipient creation, log filters and saved queries, detection profiles, preference updates, tenant assignment and alert suppression, watchlists and alert filters, ATH definitions, schedules, query and threshold preview, and run history, dashboard and chart creation, native dashboard counter data, report schedules, the Cluster Health rule, Auto Triage rename, and Syslog parser verification.
- **Log Source Metadata acceptance.** On a deployment where the native metadata flag is enabled, create and edit a designated tenant entry. Verify its saved IP and port, label and tags, then check metadata on a newly ingested matching event. Exercise a native denial and a wildcard overlap on the same port. The inspected Enrichments editor exposes Custom Geo overrides. A separate setting for the built-in GeoIP database remains unverified for this build. [Stellar Cyber data enrichment guide](https://docs.stellarcyber.ai/prod-docs/6.2.xs/Configure/Data-Enrichment.htm)
- **Dashboard counter acceptance.** Create a saved event-count counter, attach it to a disposable tenant dashboard, and compare the native chart-data value with the visible counter and known lab events. Include an empty time window, a user denied chart access, and a tenant denied the dashboard. API chart data is fixture evidence. Visible rendering remains part of T17. [Stellar Cyber Chart Builder guide](https://docs.stellarcyber.ai/7.0.x/Using/Visualizer/Using-Chart-Builder.htm)
- **ATH preview and run-history acceptance.** Evaluate a saved single-tenant playbook query and hit threshold against designated lab data, including below-threshold and matching windows. Compare manual and scheduled history timestamps and stage statuses with the native Last Status view when available. Exercise cross-tenant and native permission denial. The preview uses the query test endpoint, which does not execute playbook actions. An approved native playbook run and its effects remain a separate lab check under T16. [Stellar Cyber ATH guide](https://docs.stellarcyber.ai/prod-docs/6.5.xs/Using/Respond/Automation-Main.htm)
- **Alert suppression acceptance.** Record the deployment’s native suppression scope before changing anything. In the applicable scope, verify the saved interval and off state, exercise native denial, and compare repeated approved lab detections within and outside the configured interval. For profile-level suppression, verify that preferences and tenant assignments remain intact. [Stellar Cyber Detection Management guide](https://docs.stellarcyber.ai/7.0.xs/Configure/Detection-Management-System.htm)
- **Detection profile assignment acceptance.** Record the starting profiles for designated lab tenants, move the selected tenants to the target profile, and verify the new and untouched assignments in Detection Management. Verify effective detection behavior with approved lab data, exercise native denial with a role lacking edit privileges, and restore the original assignments. [Stellar Cyber Detection Management guide](https://docs.stellarcyber.ai/7.0.xs/Configure/Detection-Management-System.htm)
- **Sensor profile log filter acceptance.** On designated Standard and Modular Sensor profiles, assign scoped saved filters in the Log Forwarder configuration and verify their IDs and order after saving. Verify that matching lab events are excluded and comparable nonmatching events ingest. Exercise native denial for profile edits and verify foreign-tenant filters cannot be assigned. [Stellar Cyber log filter guide](https://docs.stellarcyber.ai/7.0.x/Configure/Filters/Filters-Log.htm)
- **Log Forwarder acceptance.** On a designated Modular Sensor profile, compare the enabled state and worker settings in native readback, confirm the assigned sensor applies them, and verify ingestion of a known event. Exercise native denial with a role without the profile edit privilege. The deployed editor validates batch size up to 1,000. [Stellar Cyber Modular Sensor profile guide](https://docs.stellarcyber.ai/7.0.xs/Configure/Sensors/Sensor-Profile-Modular-Config.htm)
- **Packet receiver acceptance.** Create a packet receiver for a designated legacy Security Sensor configured for VXLAN. Verify the selected sensor, receiver hostname and port, and VNI in native readback. Exercise native create denial and verify packet forwarding with a designated sending sensor and known lab traffic. [Stellar Cyber receiver guide](https://docs.stellarcyber.ai/7.0.x/Configure/Sensors/Receivers.htm)
- **Data Analyzer receiver acceptance.** On a designated self-managed cluster, create a managed JSON receiver and reassign a disposable receiver to a second authorized Data Analyzer. Verify the saved analyzer and transport in native readback, compare the displayed address with the analyzer inventory, and verify ingestion and native create or edit denial. [Stellar Cyber receiver guide](https://docs.stellarcyber.ai/7.0.x/Configure/Sensors/Receivers.htm)
- **Receiver endpoint acceptance.** On a designated self-managed lab, use a disposable direct JSON receiver. Verify the stored hostname, port and transport and confirm telemetry arrives through a lab sensor assigned to that receiver. Exercise native denial using a role without receiver edit privileges. Receiver management on SaaS is performed by Stellar Cyber operations. [Self-managed receiver guide](https://docs.stellarcyber.ai/7.0.x/Configure/Sensors/Receivers.htm), [SaaS receiver guide](https://docs.stellarcyber.ai/7.0.xs/Configure/Sensors/Receivers.htm)
- **Connector log filter acceptance.** Use a disposable collection connector supported by the native editor and a saved filter with an empty Log Source. Compare the selected filter IDs, existing configuration and advanced settings after save. Verify that the connector still connects, that matching lab events are excluded and that comparable nonmatching events ingest. Exercise native denial using a role without connector edit privileges. [Stellar Cyber log filter guide](https://docs.stellarcyber.ai/7.0.x/Configure/Filters/Filters-Log.htm)
- **AD connector acceptance.** Run the native connectivity test against an existing connector in the designated lab tenant. Compare the result with the corresponding native UI status, exercise a role without the Test Connectors permission, and verify ingestion separately with a known AD event from that tenant. [Stellar Cyber AD connector guide](https://docs.stellarcyber.ai/7.0.xs/Configure/Connectors/Active-Directory-Connectors.htm)
- **Email recipient acceptance.** Use a designated lab tenant and approved mailbox. Create a recipient through the candidate with an optional ATH timezone. Verify the tenant, name, type, email and timezone in System | Recipients, and exercise native authorization with a role that cannot create recipients. Creating the record alone does not verify notification delivery. [Stellar Cyber recipient settings](https://docs.stellarcyber.ai/prod-docs/7.0.x/Configure/People/Recipients-Configure.htm)
- **Live lab:** The deployed source and UI have been inspected for version-specific contracts. Authenticated execution, readback, propagation and native denials for the operations above remain **NOT RUN** in the lab for this branch.
- **Full User E2E:** **NOT RUN**. Local regression and fixture results are separate evidence.
- **Local regression:** Python, JavaScript, Chromium and Playwright fixtures, and Rust passed at `be577c8`. The later Syslog error observation, log source address addition, built-in parser activation, and custom traffic application and group operations have focused fixture evidence. The canceled Electron runtime fixture was excluded.
- 권한/세션: Read-only 계정과 제한 scope로 실제 Client에서 동일 요청 → 허용/거부 확인 → 만료 후 로그인 재개.

대표 업무의 정확한 대상과 변경 내용은 PoC에서 선정한다. 실제 외부 방화벽·EDR 대응이나 파괴적 제품 작업을 릴리즈 검증 목적으로 무단 실행하지 않는다.

## 4. 완료 게이트

- 해당 단계의 필수 테스트 통과, 적용 가능한 CI 및 실행 증거, 정확한 candidate HEAD의 결과.
- 결함의 실제 원인 해결/영향 회귀 및 actionable 리뷰 disposition 완료. 미해결 보안 불변조건 위반은 릴리즈 금지.
- Engineering System의 user_facing 제품으로 Surface Reconciliation과 Full User E2E를 같은 candidate에서 적용. 저장소-local 계약 전체를 해당 게이트 실행 전에 읽고 준수한다. Owner의 명시적 선택이 없으면 AI_DIRECT 인수 방식이 기본이다. 별도 인간 로그인/MFA가 필요한 경우 적법한 인증 절차를 사용하고 실제 인수 방식의 조건은 명세에 맞춘다.
- 실제 Client/DP/제품 버전별 PASS, FAIL, NOT_RUN, BLOCKED 구분. 모든 Web UI 지원이나 다른 제품 버전까지 통과했다고 확대 해석하지 않는다.
- 독립 보안 감사, 정상 업무 오차단 회귀, 설치/운영 문서 및 Owner 릴리즈 승인 완료.

PR은 영향 테스트를 우선 수행하며 필요할 때만 통합 범위를 넓힌다. 최종 qualification은 현 HEAD에 대해 전체 필요한 검증을 수행한다. 제품 릴리즈의 고위험 승인·운영 변경은 별도 절차를 따른다.
