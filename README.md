# Stellar Cyber ISOC MCP — 프로젝트 설계 문서

작성일: 2026-11-29 (KST) | 버전: 1.0 | 상태: 제품 범위 및 Owner 결정 확정; Playwright 직접 통합 확정; 제품 통합 인수 미완료

사용자의 정상 로그인 세션과 Stellar Cyber의 Native Authorization을 이용하는 경량 MCP Gateway의 개발 기준이다. 기존 문서 조회용 `isoc-authenticated-web-mcp`와 별도 제품으로 설계한다. Public 저장소: `isoc-labs/stellar-cyber-isoc-mcp` (D01). 기존 문서 MCP와 분리한다. 저장소의 Public 상태는 2026-11-30 Owner가 재확정했다.

## Current direction — D07/D08/D09 + P1-V/P1-A (2026-12-02)
Browser First, API Optimized: provide authenticated DP Web UI navigation and native evidence capture alongside existing Internal API operations. Prefer structured API search/aggregation for large data; use browser for actual UI and otherwise supported product workflows. ChatGPT/Claude investigate, select evidence and compose reports using user-provided templates; the Gateway is not a document generator. Stellar Cyber only for this release; Generic Browser Core must be reusable without product-specific page/resource/control registration, optional DP adapter for optimized API/business/identity/effect contracts; no separate product. See ROADMAP for execution order, DESIGN for tool boundaries and TEST_PLAN for actual two-client PNG-to-document acceptance.

**Rev18 direction (2026-12-04):** ISOC is a Universal Browser MCP (Browser First, Product Agnostic, API Optimized, Native Authorization). Stellar Cyber is the first verification target. See [docs/UNIVERSAL_BROWSER.md](docs/UNIVERSAL_BROWSER.md).

**Service-first (D09):** SE and approved partners only; users enter their own authorized DP address and authenticate using DP native login (no separate service account). Up to 10 concurrent users on the same or different DPs; isolated sessions, 30-minute idle expiry, native RBAC. See DECISIONS D09.

**Selected runtime:** one ISOC MCP Gateway, direct Playwright library integration, existing Rust Core and one per-member native session manager. Steel is a login/hand-back reference only, not a deployed dependency. Real DP reference login/MFA, authenticated UI control and PNG capture passed; actual client binary delivery failed. Prioritize P1-G generic-core correction and real DP pre-login regression before another user login; P1-V responsive trusted login and P1-A semantic AI control, verified readiness, hybrid API/DOM/vision and native high-resolution capture, with P2 actual client file delivery in parallel. Existing verified API functionality and security remain. Full product acceptance remains outstanding. See [D08](docs/DECISIONS.md) and [real-DP reference evidence](docs/evidence/2026-12-02-steel-real-dp-poc.md).

## 문서 구성 및 권위

| 문서 | 역할 |
|---|---|
| [PROJECT_CHARTER](docs/PROJECT_CHARTER.md) | 제품 목적, 범위, 완료 기준 |
| [PRODUCT_SPEC](docs/PRODUCT_SPEC.md) | 기능·사용자 경험·공개 계약 요구사항 |
| [UNIVERSAL_BROWSER](docs/UNIVERSAL_BROWSER.md) | Rev18 direction, conflict register, module classification, completion gates |
| [DESIGN](docs/DESIGN.md) | 최소 설계 게이트, 컴포넌트 및 API Catalog 설계 후보 |
| [SECURITY](docs/SECURITY.md) | 필수 보안 불변조건, 위험 분류 및 실행 정책 |
| [TECHNICAL_POC](docs/TECHNICAL_POC.md) | 실제 AIO 검증 계획 및 기술 의사결정 게이트 |
| [TEST_PLAN](docs/TEST_PLAN.md) | 요구사항별 테스트·실제 사용자 인수 기준 |
| [ROADMAP](docs/ROADMAP.md) | 단계별 산출물, 완료 조건 및 개발 순서 |
| [DECISIONS](docs/DECISIONS.md) | Owner 확정 사항 및 PoC 기반 기술 결정 |
| [VIEWER_RESEARCH](docs/VIEWER_RESEARCH.md), [BROWSER_RESEARCH](docs/BROWSER_RESEARCH.md) | 검증된 기존 기술의 재사용 방향과 성능 측정 계획 |

문서 중 MUST는 제공된 차터의 필수 요구사항 또는 그 실현에 필요한 보안 불변조건을 뜻한다. `제안`은 검토 전 구현 확정 사항이 아니며 `미검증`은 증거가 없는 상태이다. 본 패키지는 확정된 제품 요구사항의 기준선이다. DESIGN의 구현 후보와 PRODUCT_SPEC의 미확정 인터페이스는 PoC 결과에 따라 구체화한다. 확정된 제품 범위와 보안 경계는 Owner 승인 없이 변경하지 않는다. 중복 규정은 생성하지 않고 해당 문서를 참조한다.

## 확정된 프로젝트 기준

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

The central product path is the direct Playwright launcher with the per-member service roster. The authenticated member console can approve operator-reviewed browser read contracts for its active DP binding. The public Native MCP catalog exposes selected system, receiver, Case and saved-query operations. See the [deployment guide](deploy/README.md) and [Native operations matrix](docs/NATIVE_OPERATIONS.md).

Follow AGENTS.md, the current ACTIVE Work Packet and ROADMAP. Current product service is deployed for development; actual ChatGPT login/hand-back and initial reads observed, full product and client artifact acceptance remain open. Use the current Playwright deployment guide and exact-candidate TEST_PLAN/SURFACE_RECONCILIATION/FULL_USER_E2E contracts. Dated files under docs/evidence and prior Git revisions are immutable historical evidence, not current execution instructions. The sole current execution order is ROADMAP; DECISIONS, PRODUCT_SPEC, DESIGN, SECURITY and TEST_PLAN define the active contracts. No release or production approval.
