# Development verification (not a user installation guide)

> Rev19 (2026-12-05): current commands/verified capabilities and prior research remain implementation evidence. Single-site binding, fixed idle logout, product-specific API requirements and earlier transport choices are historical implementation limitations, not future product requirements. The authentication-only viewer is retained by owner amendment: one initial hand-back, then AI-exclusive browser; no repeated takeover. First acceptance includes a real external-IdP SSO app among the two non-Stellar apps. Final technology selection is in DESIGN; current commands and past evidence are unchanged. For current scope and priorities see [PROJECT_CHARTER](../docs/PROJECT_CHARTER.md) and [ROADMAP](../docs/ROADMAP.md). Existing service safeguards and verification authority remain.


The temporary SSH/VNC, graphical stdio, private Unix socket and terminal
enrollment-code launchers have been retired. The final product must offer
trusted web authentication and connection approval, with no SSH/VNC or
terminal interaction by the end user. The authenticated development Gateway is available to approved members at https://dp.isoc.ooo/mcp. No public enrollment or production approval.

## Retained components

- Native browser credential-free preflight, fixed API catalog, identity,
  logout, tenant and chart proof helpers; no live business write activation.
- Common read Gateway, SDK stdio test fixture, private Streamable HTTP,
  OAuth/PKCE, per-connection binding and revocation.
- Legacy Electron TLS verification and anonymous real-AIO integration fixture (historical/regression only).
- Synthetic consent regression under mcp/fixtures (not a product UI).
- Historical results in docs/TECHNICAL_POC.md and docs/evidence.

## Developer verification

From the repository root, install locked dependencies with
`poc/mcp/setup-dev.sh` as a regular Linux development user.
Run `python3 -B -m unittest discover -s tests -v`,
`cd poc/mcp && npm test`, and
`cd poc/browser && npm test && npm run test:fixture && npm run test:cli:fixture`
in separate shells. For legacy fixtures only, the pinned Electron runtime installer is
`poc/cert-verify/setup-runtime.sh`.
`poc/cert-verify/run-runtime-fixture.sh` runs generated local certificates;
`--real-targets` is explicitly approved credential-free lab verification
against the configured AIO and public development ingress only. No actual
user credentials, OTP, session export or authenticated product changes.
Do not claim fixture results as real client acceptance.

## Current development gate

Use ROADMAP P1-V/P1-A/P2, the direct Playwright runtime in deploy/README.md and existing test registrations. The dev service has actual ChatGPT login/hand-back and initial tool observations; full real-client and role/tenant acceptance is incomplete. Credential-free fixtures and legacy Electron/preflight tests are regression tools only, not deployment paths. Preserve approved native API coverage and security.

Current priority: ROADMAP P1-G, including actual unauthenticated DP login render and independent non-DP fixture with no adapter, before further human E2E. Follow DESIGN/SECURITY; no removal of proven effect protection without equivalent verification.
