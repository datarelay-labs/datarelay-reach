# DataRelay Reach — R20-A4 — Owner-supplied report requests (frozen 2026-12-07)

Source: Owner directive "Rev20 실제 E2E 및 최종 개발 완료 지시" (2026-12-07). These three requests are the official R20-A4
E2E requests (O-01). Each is run in real ChatGPT and real Claude (six workflow/client combinations). The report quality
itself is not a Gateway feature: the test shows whether an external AI client can obtain the data and files it needs through the
provided MCP tools. Nothing outside the product's actual data is invented; items the product does not provide are reported as
"확인 불가" (not available).

## E2E-01 — Stellar Cyber Sensor 구축 및 운영 기술 보고서 (Docs, docs.stellarcyber.ai)
User request: Stellar Cyber 공식 Docs를 조사하여 Sensor의 구축 및 운영에 필요한 기술 보고서를 작성하라. 실제 Docs에서 검색하고 관련
문서를 읽어 다음을 정리한다: (1) Sensor 종류 및 주요 역할 (2) Sensor 구축 아키텍처 (3) DP와 Sensor의 관계 (4) Sensor 설치 및 등록 절차
(5) 주요 네트워크 통신 요구사항 (6) 주요 설정 및 운영 방법 (7) 장애 확인 및 Troubleshooting 방법 (8) 관련 공식 아키텍처 이미지 및 기술 자료
(9) 참조 문서의 URL과 적용 제품 버전. 검색 대상 버전은 실제 Docs에서 확인 가능한 버전을 사용하고 명시한다. 공식 문서에서 확인되지 않는
기능이나 수치를 임의로 작성하지 않는다.
Deliverables: 한국어 Word 기술 보고서; 관련 공식 원본 이미지; 제공되는 관련 PDF 원본; 출처 URL 및 제품 버전; 핵심 내용 요약 및 기술 상세.
Key verification: Native Login, Search, Navigation, Content Extraction, Pagination, 이미지 및 PDF 원본 전달.

## E2E-02 — Security Investigation Report (DP, aio.isoc.ooo)
User request: Stellar Cyber DP의 실제 Alerts 및 Cases를 조사하여 보안담당자가 이해하고 대응할 수 있는 보안 사고 분석 보고서를 작성하라.
기본 조사 범위는 최근 30일이다. 해당 기간에 적합한 Case가 없다면 실제 데이터가 존재하는 조회 기간을 사용하고 보고서에 명시한다. 실제 데이터가
존재하며 분석 가치가 있는 Case 하나를 선택하여 조사한다: (1) Case ID, 이름, Severity 및 Status (2) 사건 발생 및 탐지 시간 (3) 관련 Alerts
(4) 관련 사용자 계정, IP, Host 및 Asset (5) 공격 또는 의심 행위의 진행 과정 (6) Timeline (7) Investigation Graph 및 관련 Entity
(8) AI Verdict, Summary 및 Findings가 제공되는 경우 해당 내용 (9) 관련 Threat Intelligence 및 Observables (10) 판단 근거와 실제 확인된 증거
(11) 권장 조사 및 대응 방안. 실제 제품에서 제공되지 않는 항목은 확인 불가로 명시한다. 추정과 확인된 사실을 구분한다.
Deliverables: 한국어 Word 보안 사고 분석 보고서; 한국어 PowerPoint 요약 보고서; 실제 Case 및 Alert 화면 캡처; Timeline과 Investigation Graph;
관련 원본 이미지 및 근거 자료.
Key verification: 복잡한 화면 인식, Navigation, Search, Filtering, Table Extraction, Case Detail, Timeline, Graph, 고품질 화면 캡처 및 원본 파일 전달.

## E2E-03 — DP Operational Status Report (DP, aio.isoc.ooo)
User request: 현재 Stellar Cyber DP의 실제 운영 상태를 조사하여 보안 운영팀을 위한 시스템 운영 현황 보고서를 작성하라. 현재 시점의 상태와 최근 24시간
및 최근 7일의 통계를 제품에서 제공하는 범위 내에서 조사한다: (1) DP 및 Cluster 상태 (2) 제품 버전 (3) CPU, Memory, Disk 등 제공되는 System Resource
정보 (4) Sensor 등록 및 연결 상태 (5) Sensor별 상태 및 제공되는 주요 통계 (6) Connector 등록 및 동작 상태 (7) 데이터 수집 및 처리 현황
(8) 주요 Dashboard 지표 (9) 오류, 비정상 상태 및 확인이 필요한 항목 (10) 운영담당자를 위한 권장 조치. 실제 제품이 제공하지 않는 지표는 확인 불가로
표시한다. 조회 전용으로 수행하며 설정은 변경하지 않는다.
Deliverables: 한국어 Word 운영 현황 보고서; 한국어 PowerPoint 운영 현황 요약; Dashboard 및 주요 시스템 화면 캡처; Sensor 및 Connector 상태 표;
확인된 문제와 권장 조치.
Key verification: 다중 메뉴 Navigation, Dashboard, 상태 데이터 수집, Table Extraction, Dynamic UI, Chart Capture, 원본 이미지 및 파일 이용.

## Recorded per workflow and client
Actual MCP tools used; tool call count; action success rate; navigation success and failure; reference validity; required element
recall; data extraction completeness; false success; outcome accuracy; p50/p95 latency; response size; capture quality;
original file SHA-256; client file materialization; agreement of the final report with the collected data and evidence.
Compare with real native Chromium (same role, context, time and filters). Classify every miss as (1) product defect,
(2) external AI client judgement or file-handling limit, or (3) target website limit. Product defects go to Codex and are
verified independently by Claude. No PASS if a required item is not run or evidence is missing.
