# Native authentication feasibility — current disposition

> Rev19 (2026-12-05): current commands/verified capabilities and prior research remain implementation evidence. Single-site binding, fixed idle logout, product-specific API requirements and earlier transport choices are historical implementation limitations, not future product requirements. The authentication-only viewer is retained by owner amendment: one initial hand-back, then AI-exclusive browser; no repeated takeover. First acceptance includes a real external-IdP SSO app among the two non-Stellar apps. Final technology selection is in DESIGN; current commands and past evidence are unchanged. For current scope and priorities see [PROJECT_CHARTER](PROJECT_CHARTER.md) and [ROADMAP](ROADMAP.md). Existing service safeguards and verification authority remain.


D07/D08/D09 select direct Playwright, existing Rust core, a central Linux service and one isolated native DP binding per admitted member (10 concurrent users, same or mixed DP). The separate team admission and MCP OAuth boundaries do not replace DP native login/RBAC. Normal human login and MFA happen only in the trusted UI; explicit exclusive hand-back and independent native identity proof precede AI access. No credentials, raw browser protocol or session export to the model. SECURITY and DECISIONS define the boundary.

Actual reference DP login/MFA, authenticated browser control and logout passed; actual product ChatGPT login, hand-back, OAuth and initial reads observed. Subsequent reconnect and Viewer usability findings motivated the session-lifecycle changes and P1-V. Transport, OAuth grant and DP native session lifetimes are separate; valid same-member/DP native adoption must reverify identity, with no background idle renewal. Explicit logout, genuine 30-minute inactivity, native expiry, member removal and security revocation remain terminal. Candidate client-revoke/retry policy requires owner review, not silent approval. Actual sustained client use, real Claude, native RBAC/scope parity and original file delivery remain open.

The retired direct credential CLI, graphical stdio, SSH/noVNC, Electron and temporary Steel harness are historical investigation paths only. Do not restart them for product implementation. Existing approved candidate evidence remains useful; preserve legitimate API discovery and acceptance obligations. Follow ROADMAP P1-V, P1-A and P2; use TEST_PLAN for qualification, deploy/README.md for actual service prerequisites.

## Evidence

- [Real DP reference](evidence/2026-12-02-steel-real-dp-poc.md)
- [Service member path](evidence/2026-12-02-d09-service-member-path.md)
- [Dev service readiness and incidents](evidence/2026-12-02-dev-service-e2e-readiness.md)
- [Historical investigation record](https://github.com/isoc-labs/stellar-cyber-isoc-mcp/blob/07dc01ed3faf322c3dd4d5f62d7fce57b996f480/docs/NATIVE_AUTH_FEASIBILITY.md) — full prior observations preserved in Git; no current execution authority.

Current correction: a1a9310 actual ChatGPT pre-login FAIL at initial loading. P1-G/G01–G05 must prove actual credential-free login boot and generic-core compatibility before another user sign-in. No per-route workaround as final closure.
