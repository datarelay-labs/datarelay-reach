# Rev19 execution brief — Claude supervises, Codex implements

## Objective and authority

The owner confirmed D19-01–D19-08 in PROJECT_CHARTER.md on 2026-12-05. Deliver a working Native First universal browser MCP, not another browser/network stack or application security product. Use the existing repository, branch, PR #92 and ACTIVE Issue #2. Read AGENTS.md and .engineering/project.yaml first, then current PROJECT_CHARTER, PRODUCT_SPEC, DESIGN, ROADMAP, UNIVERSAL_BROWSER, DECISIONS, and affected acceptance contracts. Historical sections and earlier packet evidence do not select the next action. Do not weaken existing mandatory safeguards or test authority.

- Repository: isoc-labs/stellar-cyber-isoc-mcp
- Worktree: /home/aella/stellar-cyber-isoc-mcp-codex-20261130 on dev-atlas (dev-dratlas)
- Branch: codex/remaining-goal-20261130
- Codex CLI: /home/aella/.local/bin/codex (installed; recheck login/runtime)
- Last verified executable baseline: 77cf04047eacc1411b4be836630f5d0527532ccb, CI 47477570087 SUCCESS, dev https://dp.isoc.ooo/mcp. The current documentation HEAD is newer; read exact Git and runtime state.
- No source changes or deployment in Rev19 documentation batch. Do not restart an occupied service or change production.

Claude owns scope/design, evidence reconciliation, Codex work instructions, integration and independent review. Codex owns implementation and affected tests. Use actual CLI, existing authorized environment and normal permissions; if a runtime or quota issue arises, record the exact result and continue independent available work without falsely attributing implementation. Preserve dirty work and avoid concurrent overlapping edits. Commit/push to existing branch; no new work packet or PR. Follow current engineering contracts.

## 1. Native First baseline and transport (P1, immediate)

Do not ask for another user login until pre-login works. The actual 77cf040 viewer failed with one upstream script 522 at 19.697 seconds. Independently, direct default Chromium on dev-atlas reached login input at 7.1 seconds (18 h2 + 193 h3 responses), direct h2-only and h1-only had 95 responses and no input by ~20 seconds, and current relay did not show input by ~21 seconds (one relay 502). Counts may differ in instrumentation; the underlying 522 cause is not proven.

Inspect pinned_browser_proxy.mjs, pinned_transport.mjs, browser_binding.mjs, playwright_session.mjs, browser_controller.mjs, target validation, readiness/navigation, and artifact integration. The relay terminates TLS, creates new HTTP/1.1 requests with default no keep-alive, disables QUIC, blocks workers/upgrades and reprocesses HTTP headers/bodies. Determine which functions actually require custom mediation and which can use native Chromium/Playwright capabilities. Prefer native transport, not a new HTTP/2/QUIC stack. Compare candidate structures on the same approved target, same browser and observation conditions; record actual protocols, connection/resource timing, critical resource completion and visible input. Use maintained primitives and preserve service boundaries and existing user authorization. Do not simply remove destination or credential safeguards; do not add speculative product policies. Do not assume direct unrestricted browsing or arbitrary external destinations are needed. Validate any proposed architecture change in isolation and preserve original file delivery, response errors, session cleanup and optional adapter compatibility.

Exit: repeated exact-candidate credential-free actual aio pre-login PASS with native-like compatibility and usable viewer, not just a first frame or HTML 200. No product route additions, timeout-only closure, API substitution or synthetic-only PASS. Then request targeted real user login and verify real Dashboard, Alerts and Cases.

## 2. Multi-site workspace and control (P2)

One AI connection can use several independently authenticated sites and their tabs in one workflow. Reuse native contexts/pages; explicit stable site/page handles and correct ownership in tool results, references and artifacts. Add/select/close individual site contexts. Validate genuine multi-site native login/MFA without credential access. User can open the live viewer after login, take control and return repeatedly; use exclusive control ownership with acknowledged input and deterministic drain. No unnecessary login or reconnection on handoff. Reuse existing viewer/screencast/input and observation/ref logic. Do not invent simultaneous competing input. Keep existing native DP adapter optional. Exit UB12/13, T26/27, U16/17 and S13/14 with real evidence when available.

## 3. Session continuity and capacity (P3)

Separate MCP transport, grant, browser context and native login lifecycle. Reattach authorized still-valid site contexts after transport reconnect; site switching is not logout. Respect actual native expiry, explicit logout/revocation and actual service shutdown. Old fixed 30-minute idle logout is not the target. Benchmark resource retention and reaping under existing service protections; no fabricated TTL, no credential replay, no assumption of persistence across process restart. Initial ten concurrent users remains; multi-context users change resource sizing, not an automatic unlimited concurrency promise. Validate UB07/14 with per-context identity, capacity/recovery and measured P50/P95/P99/RSS/spool use. Preserve isolation and cleanup.

## 4. Files and AI clients (P4)

Preserve existing UB05/UB10: FHD/QHD/4K native PNG, ordinary Playwright upload/download, exact bytes, filename/MIME/size/hash, chunked retrieval, per-owner file lifetime and cleanup. Verify actual client materialization in ChatGPT and Claude, not preview or manual Base64. Clients create PPTX/DOCX and other deliverables; no new report engine. No file-type/product URL allowlists. Test affected real paths when transport changes.

## 5. First usable product (P5) and later work

Real Stellar Cyber and two distinct owner-authorized non-Stellar applications; no product-specific core changes. Real ChatGPT and Claude work through native login, navigation, multi-site use, repeated takeover, reconnect, original files and report generation. Select the two additional apps with available authorized test accounts; do not invent targets/credentials. Retain existing mandatory formal exact-candidate gates and independent evidence, optional API regression and real ten-user capacity evidence; fixtures are development evidence only. First usable product is not public commercial launch. P6: generic API exploration/use as optional acceleration after browser works, personal installation and commercial onboarding/pricing later. Do not develop unrelated features or duplicate security policy now.

## 6. Execution and verification

Continue on existing P1–P6 in ROADMAP; use small testable batches, reuse current passing evidence and rerun affected tests, exact CI, independent review. Compare actual direct browser and product behavior before claiming fixes. After verified prechecks and fresh zero occupancy, deploy only approved dev candidate; verify exact runtime source revision, service status and unauthenticated health behavior. Update Issue #2 (including latest evidence, next action and NEXT_CHAT_START), not just append contradictory historical status. No false completion or blind repeated login. Record real blockers, untested limits, implementation decisions and actual owner-dependent work. No new speculative security workstream, per-route policy or report engine. No production/release actions without separate approval.
