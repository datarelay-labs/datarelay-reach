# Stellar Cyber ISOC MCP — 프로젝트 설계 문서

작성일: 2026-11-29 (KST) | 버전: 1.0 | 상태: 제품 범위 및 Owner 결정 확정; 기술 설계는 PoC 이후 확정

사용자의 정상 로그인 세션과 Stellar Cyber의 Native Authorization을 이용하는 경량 MCP Gateway의 개발 기준이다. 기존 문서 조회용 `isoc-authenticated-web-mcp`와 별도 제품으로 설계한다. Public 저장소: `isoc-labs/stellar-cyber-isoc-mcp` (D01). 기존 문서 MCP와 분리한다. 저장소의 Public 상태는 2026-11-30 Owner가 재확정했다.

## 문서 구성 및 권위

| 문서 | 역할 |
|---|---|
| [PROJECT_CHARTER](docs/PROJECT_CHARTER.md) | 제품 목적, 범위, 완료 기준 |
| [PRODUCT_SPEC](docs/PRODUCT_SPEC.md) | 기능·사용자 경험·공개 계약 요구사항 |
| [DESIGN](docs/DESIGN.md) | 최소 설계 게이트, 컴포넌트 및 API Catalog 설계 후보 |
| [SECURITY](docs/SECURITY.md) | 필수 보안 불변조건, 위험 분류 및 실행 정책 |
| [TECHNICAL_POC](docs/TECHNICAL_POC.md) | 실제 AIO 검증 계획 및 기술 의사결정 게이트 |
| [TEST_PLAN](docs/TEST_PLAN.md) | 요구사항별 테스트·실제 사용자 인수 기준 |
| [ROADMAP](docs/ROADMAP.md) | 단계별 산출물, 완료 조건 및 개발 순서 |
| [DECISIONS](docs/DECISIONS.md) | Owner 확정 사항 및 PoC 기반 기술 결정 |

문서 중 MUST는 제공된 차터의 필수 요구사항 또는 그 실현에 필요한 보안 불변조건을 뜻한다. `제안`은 검토 전 구현 확정 사항이 아니며 `미검증`은 증거가 없는 상태이다. 본 패키지는 확정된 제품 요구사항의 기준선이다. DESIGN의 구현 후보와 PRODUCT_SPEC의 미확정 인터페이스는 PoC 결과에 따라 구체화한다. 확정된 제품 범위와 보안 경계는 Owner 승인 없이 변경하지 않는다. 중복 규정은 생성하지 않고 해당 문서를 참조한다.

## 확정된 프로젝트 기준

- 저장소: `isoc-labs/stellar-cyber-isoc-mcp` (Public).
- 개인 설치형: Linux 서버 우선.
- 최초 PoC: 기존 AT Secu AIO 7.0.0, Lab 데이터 및 가역적 작업.
- 사용 범위: Lab 및 회사·고객 정책에 따라 승인된 고객 환경.
- DP 로그인 세션: 개인형·중앙형 모두 메모리 기반, 재시작 시 재로그인.

## 라이선스 및 기업 사용 정책 — 검토 중

**개발 프리뷰입니다. 정식 제품 라이선스는 아직 발표되지 않았습니다.**

DataRelay Labs는 DataRelay Source Available License 2.0의 채택을 준비하고 있습니다. 제안된 정책은 **개인 비상업적 사용 무료, 기업·조직·업무 및 상업적 사용 별도 서면 계약**입니다. 소스 공개는 오픈소스를 의미하지 않습니다.

- [라이선스 2.0 검토 원문](LICENSE-2.0-DRAFT.md)은 아직 효력이 없으며 새로운 사용권을 부여하지 않습니다.
- 정식 적용 대상 버전과 시행일은 권리자, 외부 구성요소의 라이선스 및 배포 조건 확인 후 발표합니다.
- 기존에 적법하게 부여된 권리와 제3자 라이선스는 유지됩니다.
- [제품 문서 라이선스 안내](https://reach.datarelay.run/reference/license)는 현재 공개 상태를 설명합니다.

### 외부 구성요소 및 배포 검증

검토 기준 main 커밋 `99652a691cd972929cf55308dc9290c267d852e9`에서 확인한 후보 인벤토리:

| 범위 | 확인 결과 |
| --- | --- |
| Browser PoC npm lock | non-dev 2개, Apache-2.0 |
| MCP PoC npm lock | non-dev 95개: MIT 85, ISC 7, BSD-3-Clause 2, BSD-2-Clause 1 |
| Rust Core Cargo.lock | registry 145개, 로컬 패키지 1개; lockfile에 라이선스 필드 없음 |

이 수치는 lockfile에 기록된 의존성 후보 수이며 실제 배포 구성요소 전수검증이나 법적 호환성 승인 결과가 아닙니다. 릴리즈 후보의 실제 바이너리·브라우저 런타임·Rust 의존성·번들된 자산 및 라이선스 원문을 검증하고 필요한 고지를 함께 배포해야 합니다. 별도 라이선스 구성요소에 DataRelay 제품 조건을 소급 적용하지 않습니다.

## Engineering System 적용

- [Canonical Engineering System](https://github.com/datarelay-labs/engineering-system), 현재 확인한 버전 1.7.0.
- 참조: [AGENTS.md](https://github.com/datarelay-labs/engineering-system/blob/main/AGENTS.md), [.engineering/project.yaml](https://github.com/datarelay-labs/engineering-system/blob/main/.engineering/project.yaml), [DESIGN](https://github.com/datarelay-labs/engineering-system/blob/main/standards/DESIGN.md), [KNOWLEDGE](https://github.com/datarelay-labs/engineering-system/blob/main/standards/KNOWLEDGE.md), [SECURITY](https://github.com/datarelay-labs/engineering-system/blob/main/standards/SECURITY.md).
- 기존 [ISOC Authenticated Web MCP](https://github.com/isoc-labs/isoc-authenticated-web-mcp)의 README, AGENTS.md, 프로젝트 메타데이터를 읽었다. 문서용 MCP는 Rust, HTTP 기반, 독립적인 사이트 로그인, connection별 세션 분리를 사용한다고 명시한다. 실제 코드의 재사용 적합성은 미검증이다.
- Public 저장소 생성 및 접근 범위 확인 후 canonical adoption 도구로 실제 immutable baseline을 고정한다. AGENTS.md, .engineering/project.yaml, tests/release profile 등을 임의로 생성해 adoption PASS로 간주하지 않는다.
- 제품 수준 명세는 PRODUCT_SPEC, 보안 계약은 SECURITY, 설계 후보는 DESIGN에 유지한다. ADR은 PoC 이후 되돌리기 어려운 결정을 확정할 때만 작성한다. Work Packet은 현재 작업 상태를 담고 제품 명세를 복제하지 않는다.

## 첫 실행

1. DECISIONS의 D01~D05 확정 완료.
2. 지정된 Public 저장소 생성/확인 및 Engineering System 채택.
3. TECHNICAL_POC 순서로 승인된 AIO에서 검증하고 근거 기록.
4. ROADMAP의 독립 구현 트랙을 진행하고 실제 PoC 결과로 통합 인수 및 최종 설계를 확정.

본 패키지에는 제품 내부 소스 코드, 실제 비공개 API 경로·요청 스키마, 고객 데이터, 인증정보를 포함하지 않는다. 실제 AIO 호출·테스트·코드 구현·GitHub 변경은 이번 문서 작성에서 수행하지 않았다.
