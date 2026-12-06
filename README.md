# ISOC Universal Browser MCP — 프로젝트 설계 문서

> **Product scope (D19-09, 2026-12-06):** native browser automation and faithful evidence, not a target-app security product. No invented blanket masking of ordinary authenticated UI, duplicate product policy or extra approvals for normal work. Target-native authorization, authentication-only credential exclusion, session isolation and service boundaries remain. See [current charter](docs/PROJECT_CHARTER.md) and [owner decisions](docs/DECISIONS.md).

작성일: 2026-11-29 (KST) | 버전: 1.0 | 상태: 제품 범위 및 Owner 결정 확정; Playwright 직접 통합 확정; 제품 통합 인수 미완료

사용자의 정상 웹 로그인 세션을 위임받아 AI가 독립적으로 여러 웹 애플리케이션을 사용하는 범용 Browser MCP Gateway의 개발 기준이다. 기존 문서 조회용 `isoc-authenticated-web-mcp`와 별도 제품으로 설계한다. Public 저장소: `isoc-labs/stellar-cyber-isoc-mcp` (D01). 기존 문서 MCP와 분리한다. 저장소의 Public 상태는 2026-11-30 Owner가 재확정했다.

## Current product — Rev19 (2026-12-05)

ISOC Universal Browser MCP connects AI clients to real web applications via Chromium and Playwright. Native First, Browser First, Product Agnostic, Minimal Custom Implementation, Functionality First, API Optimized. Central service first, personal installation later; long-term general commercial users. One user may independently authenticate multiple sites in one workflow, explicitly delegate each native login/MFA/SSO session to AI-exclusive operation after a temporary authentication viewer, and retain valid native login sessions across reconnect. AI clients create reports from original screenshots/files; optional generic API discovery is later. First usable product requires Stellar Cyber plus two other real web applications, at least one with real federated SSO. No Control Manager or persistent interactive viewer. Native Chromium/Playwright and existing MCP SDK are the core; selective upstream reuse only when proven. Existing verified APIs are optional. Current baseline 77cf040 has synthetic file transfer and core evidence; real login failure still open. See [PROJECT_CHARTER](docs/PROJECT_CHARTER.md), [PRODUCT_SPEC](docs/PRODUCT_SPEC.md), [DESIGN](docs/DESIGN.md), [ROADMAP](docs/ROADMAP.md) and [CODEX_IMPLEMENTATION](docs/CODEX_IMPLEMENTATION.md).

## 문서 구성 및 권위

| 문서 | 역할 |
|---|---|
| [PROJECT_CHARTER](docs/PROJECT_CHARTER.md) | 제품 목적, 범위, 완료 기준 |
| [PRODUCT_SPEC](docs/PRODUCT_SPEC.md) | 기능·사용자 경험·공개 계약 요구사항 |
| [UNIVERSAL_BROWSER](docs/UNIVERSAL_BROWSER.md) | Current product principles, historical conflict register, module classification, completion gates |
| [DESIGN](docs/DESIGN.md) | 최소 설계 게이트, 컴포넌트 및 API Catalog 설계 후보 |
| [SECURITY](docs/SECURITY.md) | 필수 보안 불변조건, 위험 분류 및 실행 정책 |
| [TECHNICAL_POC](docs/TECHNICAL_POC.md) | 실제 AIO 검증 계획 및 기술 의사결정 게이트 |
| [TEST_PLAN](docs/TEST_PLAN.md) | 요구사항별 테스트·실제 사용자 인수 기준 |
| [ROADMAP](docs/ROADMAP.md) | 단계별 산출물, 완료 조건 및 개발 순서 |
| [DECISIONS](docs/DECISIONS.md) | Owner 확정 사항 및 PoC 기반 기술 결정 |
| [VIEWER_RESEARCH](docs/VIEWER_RESEARCH.md), [BROWSER_RESEARCH](docs/BROWSER_RESEARCH.md) | 검증된 기존 기술의 재사용 방향과 성능 측정 계획 |

문서 중 MUST는 제공된 차터의 필수 요구사항 또는 그 실현에 필요한 보안 불변조건을 뜻한다. `제안`은 검토 전 구현 확정 사항이 아니며 `미검증`은 증거가 없는 상태이다. 본 패키지는 확정된 제품 요구사항의 기준선이다. DESIGN의 구현 후보와 PRODUCT_SPEC의 미확정 인터페이스는 PoC 결과에 따라 구체화한다. 확정된 제품 범위와 보안 경계는 Owner 승인 없이 변경하지 않는다. 중복 규정은 생성하지 않고 해당 문서를 참조한다.

## 기존 구현 및 결정 기록 (Rev19 이전)

- 저장소: `isoc-labs/stellar-cyber-isoc-mcp` (Public).
- 1차 제품: Linux 중앙 서비스형, 최대 동시 사용자 10명. 개인 설치형은 후속 개발.
- 최초 PoC: 기존 AT Secu AIO 7.0.0, Lab 데이터 및 가역적 작업.
- 사용 범위: Lab 및 회사·고객 정책에 따라 승인된 고객 환경.
- DP 로그인 세션: 개인형·중앙형 모두 메모리 기반, 재시작 시 재로그인.

## Engineering System 적용

- [Canonical Engineering System](https://github.com/datarelay-labs/engineering-system), 현재 확인한 버전 1.7.0.
- 참조: [AGENTS.md](https://github.com/datarelay-labs/engineering-system/blob/main/AGENTS.md), [.engineering/project.yaml](https://github.com/datarelay-labs/engineering-system/blob/main/.engineering/project.yaml), [DESIGN](https://github.com/datarelay-labs/engineering-system/blob/main/standards/DESIGN.md), [KNOWLEDGE](https://github.com/datarelay-labs/engineering-system/blob/main/standards/KNOWLEDGE.md), [SECURITY](https://github.com/datarelay-labs/engineering-system/blob/main/standards/SECURITY.md).
- 기존 [ISOC Authenticated Web MCP](https://github.com/isoc-labs/isoc-authenticated-web-mcp)의 README, AGENTS.md, 프로젝트 메타데이터를 읽었다. 문서용 MCP는 Rust, HTTP 기반, 독립적인 사이트 로그인, connection별 세션 분리를 사용한다고 명시한다. 실제 코드의 재사용 적합성은 미검증이다.
- Engineering System adoption 완료; 실제 고정 baseline과 실행 규약은 AGENTS.md 및 .engineering/project.yaml 참조.
- 제품 수준 명세는 PRODUCT_SPEC, 보안 계약은 SECURITY, 설계 후보는 DESIGN에 유지한다. ADR은 PoC 이후 되돌리기 어려운 결정을 확정할 때만 작성한다. Work Packet은 현재 작업 상태를 담고 제품 명세를 복제하지 않는다.

## Development and acceptance

The central product path is the direct Playwright launcher with the per-member service roster. The reviewed browser profile remains an optional compatibility path; the universal profile is the current default. Do not expand product-specific request catalogs. The public Native MCP catalog exposes selected system, receiver, Case and saved-query operations. See the [deployment guide](deploy/README.md) and [Native operations matrix](docs/NATIVE_OPERATIONS.md).

Follow AGENTS.md, the current ACTIVE Work Packet and ROADMAP. Current product service is deployed for development; actual ChatGPT login/hand-back and initial reads observed, full product and client artifact acceptance remain open. Use the current Playwright deployment guide and exact-candidate TEST_PLAN/SURFACE_RECONCILIATION/FULL_USER_E2E contracts. Dated files under docs/evidence and prior Git revisions are immutable historical evidence, not current execution instructions. The sole current execution order is ROADMAP; DECISIONS, PRODUCT_SPEC, DESIGN, SECURITY and TEST_PLAN define the active contracts. No release or production approval.
