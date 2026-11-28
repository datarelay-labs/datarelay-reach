# Development Roadmap

Phase 0 완료: Private 저장소, 문서, Engineering System, ACTIVE Work Packet 검증 완료. Phase 1 IN_PROGRESS; Phase 2~5 NOT_STARTED. 수치 진행률을 임의 산정하지 않는다. Phase 완료는 아래 게이트의 객관적 증거로 판단한다.

| 단계 | 작업 단위 | 완료 기준 | 상태 |
|---|---|---|---|
| 0. Bootstrap | 확정된 문서 반영, 지정 Private 저장소 생성/확인, Engineering System 채택, 현재 Work Packet | 저장소/기준 SHA/실행 프로파일 확인, PoC 작업의 대상·범위 기록 | COMPLETE (PR #1, D01~D06 확정, Git/채택 및 Work Packet 검증) |
| 1. Technical PoC | 정상 로그인/세션, 대표 조회·변경, 권한·scope·MFA·SSO·만료, Client 접근, 코드 재사용 조사 | TECHNICAL_POC 핵심 가설 실증 및 남은 미검증 사항 명시, 최소 설계 확정 | IN_PROGRESS (P01/P09 PARTIAL) |
| 2. Minimum Viable Gateway | Session Manager, MCP Server, Adapter, Catalog/Tool Discovery, 보호, 감사, Linux 서버 개인형 설치 및 메모리 세션 | 실제 AI Client로 기본 조회와 가역 설정, 부정 테스트 및 설치/로그아웃 통과 | NOT_STARTED |
| 3. Product Capability Expansion | 9개 영역의 대표 기능과 추가 API 검증/등록, Parser/IDS 관리, Native 권한 일치 | 영역별 실제 검증, API 확장에 불필요한 업무 엔진 없음, 미검증 API 미노출 | NOT_STARTED |
| 4. Centralized Deployment | 동일 Core, 서비스 접속 인증, 개인 메모리 세션/승인/감사 분리, 동시 사용 | 실제 중앙형 Client 연결·사용자 격리·동시 요청·비밀 보호 입증 | NOT_STARTED |
| 5. Validation & Release Readiness | 정확한 후보 HEAD 전체 검증, 실사용 E2E, 독립 보안 감사, 문서 및 운영 절차 | TEST_PLAN 최종 게이트, 실제 두 배포 및 두 Client, Owner 릴리즈 승인 | NOT_STARTED |

## 구현 우선순위

Phase 1이 끝나기 전 다중 기능 구현이나 특정 언어/프레임워크 확정 금지. Phase 2는 수백 개 API 개별 tool 구현이 아니라 하나의 공통 실행 흐름을 먼저 입증한다. Phase 3의 API 등록은 동일 Catalog 계약으로 수행하며 불필요한 신규 서비스/Workflow 추가 금지. Phase 4의 추가 기능은 중앙형에 꼭 필요한 경계만 포함한다.

## 개발 운영 방식

대상 저장소 AGENTS.md와 .engineering/project.yaml을 먼저 읽고 필요한 표준/테스트/릴리즈 계약만 확인한다. 현재 Engineering System 1.7.0을 실제 immutable baseline과 함께 채택하고, 현재 사용자 지시 및 execution profile에 따라 ChatGPT Chat을 구현 경로로 사용한다. 새 저장소는 canonical adoption 절차를 적용하며 빈 저장소의 테스트 면제는 임시 bootstrap으로만 취급한다.

단일 현재 Work Packet에 목표, 상태, 검증 근거, 다음 실행 작업을 기록한다. 기존 변경사항 보존, 영향 테스트 우선, coherent commit/push, PR/CI 검증 및 actionable review 조치. 현재 상태의 재조회로 완료 여부를 판단하고 반복적인 전체 테스트와 작업 단위마다 Issue를 생성하는 행위를 피한다.

## 최초 Work Packet 내용 (저장 전 초안)

- Objective: 실제 AT Secu AIO의 정상 사용자 로그인 기반 Internal API Gateway 실현 가능성 검증.
- Scope: TECHNICAL_POC P01~P10, 승인된 비운영 테스트 계정/DP 및 변경 범위.
- Non-goals: 제품 소스 외부 게시, Root/SSH/DB 인증 우회, 전체 API 등록, 중앙 배포, 제품 운영 변경.
- Next Action: 지정 Private 저장소 `isoc-labs/stellar-cyber-isoc-mcp` 생성/확인 → 확정 문서 반영 → Engineering System 채택 → Work Packet 등록 → P01부터 실행. D01~D05 재질문 불필요.
- Done: PoC 결과 및 증적 기록, 실제 관찰 결과로 최소 설계 결정, Phase 2 첫 구현 단위 식별.

실제 Issue 번호, branch, HEAD, CI/Worktree는 아직 존재 또는 상태를 확인하지 못했으므로 이 문서에서 가정하지 않는다. Work Packet은 저장소 생성 및 기준 확인 후 실제 GitHub에 생성하고 재조회 검증한다.
