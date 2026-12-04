# Project Charter

상태: D01~D09 및 P1-V/P1-A 개선 방향 반영 | 2026-12-02

> **Rev18 (Rev18, 2026-12-04):** the product is the ISOC Universal Browser MCP; Stellar Cyber is the first verification target. Where this charter describes the product as Stellar-specific or gates browser use on product catalogs, reviewed requests or approvals, read it as the optional Stellar adapter. See [UNIVERSAL_BROWSER](UNIVERSAL_BROWSER.md).

## 1. 제품 정의

**Stellar Cyber ISOC MCP**는 Stellar Cyber SE와 승인된 파트너 엔지니어가 정상적으로 로그인한 Stellar Cyber 사용자 계정의 권한을 AI Client(ChatGPT, Claude 등)가 활용할 수 있도록 연결하는 경량 MCP Gateway이다. 공식 Public API 기반 접근의 기능 제약을 보완하기 위해 Web UI가 정상적으로 사용하는 Internal API와 사용자 세션에 바인딩된 Browser Automation을 함께 지원한다. 대량 데이터 검색·집계에는 API를 우선 사용하고 실제 화면 탐색·증적은 Browser를 사용한다. Public API는 필요하고 인증 방식이 적합한 경우 보완적으로 사용한다.

목표: Maximum Capability, Native Authorization, Minimal Security Guardrails.

AI는 구축·운영·분석·장애 처리의 계획과 실행 순서를 결정한다. Gateway는 안전한 API 탐색·요청·응답, 구조적 화면 인식·정확한 브라우저 조작·렌더링 검증·고해상도 원본 캡처, 원본 파일 전달 및 세션 관리만 담당한다. Stellar Cyber가 제품 기능과 권한 판단을 담당한다. 범용 Browser Core는 제품별 페이지·리소스·UI 등록 없이 승인된 웹 환경을 정상 렌더링하고 허용된 제어를 수행해야 한다. 제품별 Adapter는 최적화 및 업무 검증용으로 분리한다. 기존 권한·효과 검증은 유지한다. 새로운 통합 관리 제품을 만들지 않는다.

## 2. 범위

초기 기반: 로그인(Local/MFA/SSO의 제품 지원 절차), 세션 유지/만료, MCP 연결, 검증된 API 검색 및 호출, 구조화된 데이터, Native 권한 준수, 최소 보호, 감사 기록.

대표 검증 영역: System Management, Sensor Management, Connector Management, Data Management(Enrichment 등), Detection Management, Security Event Search, Case Management, Custom Parser Management, Custom IDS Rule Management. Report 생성 등 실제 제품의 기타 기능도 검증된 Catalog에 추가 가능하다. 대표 영역은 전체 제품 기능의 구현 완료 선언이 아니다.

1차 제품은 Linux 중앙 서비스형이다. 최대 동시 사용자 10명이 동일 DP 또는 서로 다른 DP에 각자 정상 로그인한다. 한 작업 세션은 사용자가 직접 지정하고 검증한 하나의 DP 및 개별 사용자 권한에 바인딩된다. 별도 서비스 계정은 만들지 않고 승인된 SE·파트너만 접근하도록 한다. 30분 미사용 또는 DP 자체 만료 시 세션과 리소스를 종료한다. 개인 설치형은 후속 개발이며, 양쪽 모두 메모리 기반 세션과 재시작 후 정상 재로그인 원칙을 유지한다.

## 3. 비목표

다중 DP 통합 관리, 고객 관리, 독립 RBAC/Organization 플랫폼, 복잡한 승인 워크플로, 통합 Dashboard, Configuration Drift 관리, 자동 Health Check/Troubleshooting/SOC Workflow/보고서 엔진, Parser Studio/Suricata 전용 E2E Orchestrator, 트래픽 생성 시스템, 자동 Rollback Engine, SSH/Root/DB 우회는 제외한다. AI가 승인된 도구를 조합하여 업무를 수행하는 것은 허용하되 Gateway 자체의 전용 업무 엔진은 만들지 않는다.

## 4. 책임 경계

- Owner: 제품 범위, 고객 데이터 사용 승인, 테스트 대상 및 고위험 작업 승인, 최종 릴리즈 판단.
- AI Agent: 사용자가 요청한 업무 계획·분석, Catalog 탐색, 작업 수행 및 결과 해석.
- Gateway: 세션/대상 바인딩, API Adapter, Catalog, Browser Adapter, Artifact Delivery, 입력·출력 검증, 위험 확인, 감사.
- DP: Native Authentication/Authorization, RBAC, Privilege Profile, User/Tenant/Organization Scope, 제품 동작 및 데이터의 최종 권위.

## 5. 단계와 완료 기준

단계별 세부 게이트는 ROADMAP 참조. 1차 제품 완료는 중앙 서비스형 전체 인수를 의미하며 개인 설치형은 후속 마일스톤이다.

- 실제 사용자 로그인 세션으로 대표 Internal API의 조회/변경을 수행하고, API Key가 필수 조건이 아님을 입증한다.
- Admin·Read-only 등 실사용 권한의 차이가 직접 제품 사용과 일치하며 권한/스코프 우회를 차단한다.
- 인증정보가 AI에 노출되지 않으며 보안 위반 차단과 정상 운영 작업의 비차단을 함께 검증한다.
- 고위험 작업에는 범위에 바인딩된 사용자 확인이 적용된다.
- 1차 중앙 서비스형(동시 10명) 및 ChatGPT·Claude 실제 연결과 대표 구축·운영·장애 처리 업무를 검증한다. 개인 설치형은 별도 후속 인수.
- 검증된 API를 Core 변경 없이 추가할 수 있는 구조를 입증한다.
- Engineering System의 정확한 HEAD 검증, 사용자 인수, 독립 보안 감사, 릴리즈 승인을 완료한다.

- 반응성 높은 신뢰된 로그인 Viewer, 동적 요소 인식과 정확한 제어, API/DOM/Vision 결합 및 렌더링 검증을 제공한다. 실제 DP Alert/Case/연관 Alert/Timeline 및 기타 접근 가능한 화면을 탐색하고 실제 Device Pixel 기반 고해상도 원본 PNG를 제공한다. ChatGPT와 Claude에서 각각 해당 PNG를 PPTX와 DOCX에 삽입하고 원본 해시 일치를 검증한다.
- 기존 API 후보와 승인된 구축/운영 범위는 보존하고 실제 지원되는 UI 또는 API로 검증한다. 별도 보고서/AI 분석 엔진, 다른 제품 지원 및 별도 저장소는 현 릴리즈 범위 밖이다.

## 6. 전제와 제한

개발 저장소는 `isoc-labs/stellar-cyber-isoc-mcp` (Public)로 확정한다 (2026-11-30 D01 개정). 최초 실환경 검증 대상은 기존 AT Secu AIO 7.0.0이며 PoC에는 Lab 데이터와 승인된 가역 작업만 사용한다.

차터에서 보고된 AIO 7.0.0 기술 조사 결과는 PoC의 출발점이며 이번에 재현하지 않았다. 비공개 API는 버전 변경과 제품 업데이트로 달라질 수 있다. 공식 API 지원 보장이나 Stellar Cyber의 공식 제품임을 주장하지 않는다. 사용 대상은 Lab 및 승인된 고객 환경이다. 실제 고객 데이터의 외부 AI 제공, 내부 API 사용 및 파트너 배포는 회사와 고객의 해당 정책 및 승인 범위를 준수한다. 이 범위 결정은 개별 고객의 데이터 전송이나 운영 변경에 대한 포괄 승인이 아니다. 운영 환경 변경, 공식 배포는 별도 승인 범위이다.

## D06 — 사설 인증서 지원

승인된 DP에서 인증서 신뢰 체인 및 호스트명 오류를 허용한다. 상세 예외 경계는 SECURITY.md SEC-10을 따른다.

Owner Revision 12 (2026-12-02): direct Playwright is the selected product browser runtime with existing Rust Core and one session manager. Steel is solely a reference for user login and control hand-back. Continue implementation without additional Steel qualification; native artifact delivery and full security/user acceptance remain required. See D08 and ROADMAP.
