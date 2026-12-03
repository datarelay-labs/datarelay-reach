# December 3 audit remediation

This tracker links the active findings to implemented behavior and the evidence still required. [Issue #2](https://github.com/isoc-labs/stellar-cyber-isoc-mcp/issues/2) and [Draft PR #92](https://github.com/isoc-labs/stellar-cyber-isoc-mcp/pull/92) track the workstream.

| Finding | Current evidence | Open |
|---|---|---|
| R01 Generic DP browser operation | IMPLEMENTED / SYNTHETIC_TEST_PASS. The central composition uses generic observation and actions on a member-approved, independently reviewed page. | Authenticated real DP workflow with an additional reviewed page and new controls. |
| R02 Trusted effect review | IMPLEMENTED / SYNTHETIC_TEST_PASS for member approval of read contracts and exact ordinary write enforcement. Foreign and previous-grant approvals deny. | Verified high-risk confirmation and execution through the trusted channel, using an independently reviewed effect contract. |
| R03 Native MCP dispatch | IMPLEMENTED / SYNTHETIC_TEST_PASS for the promoted operations in [Native Operations](NATIVE_OPERATIONS.md). | Native build, permission, readback and effect evidence for remaining candidates and live verification of promoted operations. |
| R04 Post-install configuration | PARTIAL. Public saved-state operations and the focused audit supply initial inventory and selected updates. | Complete representative apply, readback, propagation, ingestion, detection, notification and cleanup across supported functions. |
| R05 Original PNG delivery | Server fixture evidence covers authenticated original bytes, SHA-256 and chunk boundaries. A checkout-local renderer smoke rendered synthetic DOCX and PPTX containing the same PNG and verified both embedded hashes. | Actual ChatGPT and Claude user-template PPTX and DOCX, rendered outputs and embedded-image hashes. |
| R06 Capture and file boundaries | IMPLEMENTED / SYNTHETIC_TEST_PASS for masked element capture by current reference, in addition to viewport, region and bounded layouts. | Approved same-origin frame scope and verified upload/download contracts. Protected or unapproved frames stay denied. |
| R07 Initial loader | PARTIAL. Credential-free real DP rendered. Fixture separates the Gateway first frame from the viewer's first paint report. | Root cause of the historical actual-client loader. |
| R08 Concurrent reset | PARTIAL. Ten-binding reruns passed. A controlled upstream reset produced the expected relay category. | Root cause of the original intermittent reset and actual concurrent DP qualification. |
| R09 Actual acceptance | NOT_RUN for the audited product path. | Named product, client, workload, egress and independent assessment gates in [TEST_PLAN](TEST_PLAN.md). |
| R10 CI governance | Hosted affected, adoption and reconciliation checks passed at code candidate `2c4d385` in [run 47045093761](https://github.com/isoc-labs/stellar-cyber-isoc-mcp/actions/runs/47045093761). The pinned governance checker passes locally. The [base-owned governance run](https://github.com/isoc-labs/stellar-cyber-isoc-mcp/actions/runs/47045090507) failed before job creation. | Authorized event policy or a compatible canonical governance update, then an exact-candidate GitHub run. |
| R11 Current contracts | Central launcher, trusted browser review and public Native matrix are documented. The credential-free G01 probe is tracked and three earlier diagnostic scripts were archived privately. The legacy Native binding is still used by explicit historical lab fixtures. | Reconcile remaining acceptance claims after live verification. |

## R05 rendering environment

An isolated LibreOffice 24.2.7.2 runtime rendered one synthetic DOCX and one synthetic PPTX to PDF. Poppler rasterized the pages at 80 DPI and the expected image was visible in both. The existing Office verifier found an image relationship referencing the same original PNG SHA-256, `a8761a5f770423614eab6b4b6c5c81bebe95bba40de136f60eb2b20c1eccc334`, in each document. The renderer ran from a private temporary directory with its own profile. R05 real client materialization and U14 remain NOT_RUN.

## Local integration at `2c4d385`

SYNTHETIC_TEST_PASS for 25 Python, 181 MCP, 147 browser unit, 41 Native Node, the registered Rust and parity suites, 30 direct Chromium fixtures and 12 Chromium CLI fixtures. The ten-binding saturation scenario passed, including capacity refusal and recovery. The original intermittent connection reset remains unresolved. The canceled Electron fixture and real DP acceptance were not run.
