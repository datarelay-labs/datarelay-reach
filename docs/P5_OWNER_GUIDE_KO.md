# DataRelay Reach — 사용자 실제 검증 가이드 — Rev20

## O-23 향후 사용자 포털 (계획)
Foundation 공통 로그인 및 Administration과 Reach의 Applications, AI Clients, Sessions, Artifacts를 통합한다. 현재 검증 절차는 그대로 유지한다. 동일 계정의 유효한 웹 인증을 Browser와 Native API에서 재사용하는 것은 신규 통합 검증 대상이며, 일반 웹 로그인에서 사람이 제어 중이면 기존 Return Control을 사용한다. [설계](PORTAL_AUTHENTICATION_CONTRACT.md).

개발 환경: https://dp.isoc.ooo/mcp. 실제 운영 환경 변경은 포함하지 않는다.

## 시작
1. ChatGPT 또는 Claude에 MCP를 연결한다. 팀 계정 인증과 대상 사이트 Native Login을 구분한다.
2. 로그인 필요 시 사용자 본인이 브라우저의 정상 로그인/MFA를 수행하고 Return control을 누른다. 비밀번호나 OTP를 AI 채팅에 입력하지 않는다. O-03에 따라 일반 업무 화면에 인증 필드가 있더라도 나머지 화면의 관찰·조작·캡처는 정상 지원하는 것이 목표이며, 실제 인증정보와 입력은 사용자 전용으로 보호한다. 구현 여부는 후보 버전에서 검증한다.
3. 공개 HTTP/HTTPS 사이트 및 다른 공개 도메인으로의 링크 이동은 개별 등록 없이 이용하는 것이 확정된 목표다(O-02). 인증이 필요한 경우에만 Native Login을 수행하고 등록 사이트의 유효한 세션은 재사용한다. 사설망 사이트는 기존 서비스의 네트워크 및 접근 권한 범위를 따른다. 실제 지원 여부는 후보 버전에서 확인한다.

4. O-04에 따라 유효한 사이트별 인증 상태는 MCP 재연결·사이트 전환·브라우저 종료·서비스 재시작 이후 가능한 범위에서 복원하는 것이 목표다. 서비스 호스트의 암호화된 Native Profile/Session State 저장은 허용하되, 실제 인증 만료·MFA 요구 시에는 사용자 Native Login을 수행한다. 명시적 로그아웃 또는 권한 철회 이후 기존 상태를 복원해서는 안 된다. 구현 및 실제 복원 범위는 후보 버전에서 검증한다.

5. O-06 확정: Return control 이후 AI는 중앙 서비스 호스트의 전용 브라우저를 이용한다. 사용자는 자신의 로컬 브라우저에서 독립적으로 업무를 수행하며 AI가 로컬 마우스·키보드 제어를 가져가지 않는지 확인한다. 공동 조작이나 별도 Control Manager는 개발 대상이 아니다. 중지·권한 철회 및 필요한 경우의 임시 Native Login은 유지한다.

## 대표 검증
- **E2E-01 — Technical Research Report:** Docs (https://docs.stellarcyber.ai)에서 실제 기술 조사 보고서를 요청한다. 이메일 OTP 등 인증이 필요하면 Native Login 후 진행하고, 문서 버전·출처·관련 원문·원본 이미지/PDF를 확인한다.
- **E2E-02 — Security Investigation Report:** 승인된 DP Lab(예: https://aio.isoc.ooo)에서 실제 Alert/Case 분석 보고서를 요청한다. 검색·기간·필터·상세 화면·테이블·Timeline·Graph·Observable 및 관련 원본 증적을 확인한다.
- **E2E-03 — Operational Status Report:** DP Dashboard, Sensor, Connector, System을 조회하여 운영 현황 보고서를 요청한다. 실제 표시된 상태·수치·조회 범위·시간과 관련 화면을 확인한다. 설정 변경은 수행하지 않는다.
- 세 업무는 Owner 확정 사항이다. 구체적인 요청 주제, 기간, 템플릿, 필수 필드 및 데이터는 실제 검증 전에 확정하며 임의로 만들지 않는다.
- 세 가지 사용자 요청을 각각 ChatGPT와 Claude에서 수행한다. 각 단계의 검색/메뉴/필터/상세 탐색, 정확한 UI 상태, 고해상도 캡처, 파일 전달을 평가한다.
- 캡처의 그래프/텍스트/컨트롤이 실제 화면과 일치하고 보고서 내 이미지가 읽히는지 확인한다. 원본 해시도 검증한다.
- MCP 기능 실패, AI의 판단/편집 오류, 사이트 자체 제약을 구분한다. 불필요한 재인증이나 전체 페이지 새로고침으로 입력이 초기화되면 결함으로 기록한다.

## 결과
TEST_PLAN 및 P5_ACCEPTANCE에 따라 정확한 후보 Revision, Client, 실제 요청, 조회 범위, 성공/실패 증거를 기록한다. Stage A는 조회/검색/캡처 중심이고 B(일반 변경), C(복잡한 UI)는 그 이후 검증한다. 별도 계정이나 외부 SSO가 필요한 추가 사이트는 후속 호환성 검증 대상이다.

## Native RDP 최종 제품 범위 (O-12)
Windows 원격 데스크톱은 IronRDP 단일 엔진으로 직접 전환한다. Native RDP는 IronRDP만 지원하며 다른 RDP 엔진이나 대체 경로를 두지 않는다. 실제 NLA 로그인은 사용자만 수행하며, 제어권 인계·원본 화면·입력·해상도·세션 격리 및 실제 AI Client 검증은 TEST_PLAN NR-T01~NR-T08을 따른다. 구현 완료를 의미하지 않으며 기존 Web 검증은 유지한다.
