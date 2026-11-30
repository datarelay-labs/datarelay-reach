# Development Roadmap

Phase 0은 초기 완료되었으나 2026-11-30 재검증에서 D01 저장소 공개 범위 불일치가 확인되어 REOPENED 상태다. Phase 1 IN_PROGRESS; Phase 2~5 NOT_STARTED. 수치 진행률을 임의 산정하지 않는다. Phase 완료는 아래 게이트의 객관적 증거로 판단한다.

| 단계 | 작업 단위 | 완료 기준 | 상태 |
|---|---|---|---|
| 0. Bootstrap | 확정된 문서 반영, 지정 Private 저장소 생성/확인, Engineering System 채택, 현재 Work Packet | 저장소/기준 SHA/실행 프로파일 확인, PoC 작업의 대상·범위 기록 | REOPENED (초기 완료 후 D01 Private 요구와 현재 PUBLIC 상태 불일치; 별도 승인 필요) |
| 1. Technical PoC | 정상 로그인/세션, 대표 조회·변경, 권한·scope·MFA·SSO·만료, Client 접근, 코드 재사용 조사 | TECHNICAL_POC 핵심 가설 실증 및 남은 미검증 사항 명시, 최소 설계 확정 | IN_PROGRESS (P02 과거 실제 정상 로그인/조회 성공; P01/P03/P08/P09/P10 부분 검증; P04~P07 실제 미검증; 웹 로그인 연동 미구현) |
| 2. Minimum Viable Gateway | Session Manager, MCP Server, Adapter, Catalog/Tool Discovery, 보호, 감사, Linux 서버 개인형 설치 및 메모리 세션 | 실제 AI Client로 기본 조회와 가역 설정, 부정 테스트 및 설치/로그아웃 통과 | NOT_STARTED |
| 3. Product Capability Expansion | 9개 영역의 대표 기능과 추가 API 검증/등록, Parser/IDS 관리, Native 권한 일치 | 영역별 실제 검증, API 확장에 불필요한 업무 엔진 없음, 미검증 API 미노출 | NOT_STARTED |
| 4. Centralized Deployment | 동일 Core, 서비스 접속 인증, 개인 메모리 세션/승인/감사 분리, 동시 사용 | 실제 중앙형 Client 연결·사용자 격리·동시 요청·비밀 보호 입증 | NOT_STARTED |
| 5. Validation & Release Readiness | 정확한 후보 HEAD 전체 검증, 실사용 E2E, 독립 보안 감사, 문서 및 운영 절차 | TEST_PLAN 최종 게이트, 실제 두 배포 및 두 Client, Owner 릴리즈 승인 | NOT_STARTED |

## 2026-11-30 로드맵 재검증 (로컬 기록)

- GitHub API 및 개발서버 gh 조회: 저장소 PUBLIC, D01 요구 Private. 기존 Owner 결정 변경 승인 미확인. 공개 범위 변경과 추가 원격 반영은 승인 및 Private 재확인 전까지 보류한다.
- Main 및 origin/main: `807f7ad6d9437e92f5b24c846d6898502a5d4e96`; 열린 PR 없음. 개발서버의 기존 미반영 구현 커밋 `8cebf06` 및 로컬 검증 커밋 `3227123` 보존.
- 네이티브 할당 취소: 실제 Electron의 로컬 합성 HTTPS에서 시작 전/탐색 중 취소 및 창 회수 모두 PASS. 관련 lifecycle/runtime 단위 5/5 PASS. 인증된 제품 검증 및 원격 CI 미실행.
- 사용자용 일반 웹 로그인과 서버 측 native session 연동이 미구현이며 개발 MCP endpoint HTTP 503 (TLS 검증 정상). 기존 사용자 계정 권한, 메모리 세션, 추가 클라이언트 금지 조건은 그대로 유지.
- 다음: 공개 범위 승인 문제 해소 후 보존된 변경 PR/CI 반영; 기존 설계의 신뢰된 웹 로그인 연동을 완성한 뒤 실제 P03~P08/P10 및 Phase 2~5 순서 진행. 인증된 제품 세션 없는 합성 결과를 실제 사용자 인수 증거로 승격하지 않는다.

## 구현 우선순위

Phase 1이 끝나기 전 다중 기능 구현이나 최종 프레임워크 확정 금지. Owner D07에 따라 성능 민감 서버 Core는 Rust를 기본으로 한다. Phase 2는 수백 개 API 개별 tool 구현이 아니라 하나의 공통 실행 흐름을 먼저 입증한다. Phase 3의 API 등록은 동일 Catalog 계약으로 수행하며 불필요한 신규 서비스/Workflow 추가 금지. Phase 4의 추가 기능은 중앙형에 꼭 필요한 경계만 포함한다.

## 개발 운영 방식

대상 저장소 AGENTS.md와 .engineering/project.yaml을 먼저 읽고 필요한 표준/테스트/릴리즈 계약만 확인한다. 현재 Engineering System 1.7.0을 실제 immutable baseline과 함께 채택하고, 현재 사용자 지시 및 execution profile에 따라 ChatGPT Chat을 구현 경로로 사용한다. 새 저장소는 canonical adoption 절차를 적용하며 빈 저장소의 테스트 면제는 임시 bootstrap으로만 취급한다.

단일 현재 Work Packet에 목표, 상태, 검증 근거, 다음 실행 작업을 기록한다. 기존 변경사항 보존, 영향 테스트 우선, coherent commit/push, PR/CI 검증 및 actionable review 조치. 현재 상태의 재조회로 완료 여부를 판단하고 반복적인 전체 테스트와 작업 단위마다 Issue를 생성하는 행위를 피한다.

## 현재 Work Packet

- [ACTIVE Issue #2](https://github.com/isoc-labs/stellar-cyber-isoc-mcp/issues/2): Technical PoC P01~P10.
- 현재 HEAD, PR/CI, 결과 및 다음 작업은 해당 Issue를 기준으로 확인한다.
- D01~D06 확정. 기존 직접 HTTP 로그인 CLI는 실제 인증 실패 후 폐기했으며 Native UI 흐름을 조사 중이다.
- Phase 1 종료 전 MVP 구현 및 최종 SDK/프레임워크 선택을 확정하지 않는다. D07 Rust 방향은 확정한다.

## Rust adoption sequence (D07)

- Phase 1: preserve native PoC and fix independent defects; verify Rust
  toolchain and benchmark harness using credential-free fixtures.
- Phase 2: implement shared Rust hot-path core, compare with existing SDK
  fixtures and require equivalent limits, failures and native identity checks.
- Phase 3: bounded API responses, JSON projection, catalog/schema processing;
  promote only actual verified operation contracts.
- Phase 4: concurrency, CPU/RSS and tail latency under isolated multi-user load.
- Phase 5: exact-candidate parity, load, actual client/DP E2E and independent
  security acceptance. No performance or release claim before evidence.
