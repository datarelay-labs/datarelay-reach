# Development verification (not a user installation guide)

The temporary SSH/VNC, graphical stdio, private Unix socket and terminal
enrollment-code launchers have been retired. The final product must offer
trusted web authentication and connection approval, with no SSH/VNC or
terminal interaction by the end user. No usable public Gateway backend
is currently deployed. Do not register the development endpoint yet.

## Retained components

- Native browser credential-free preflight, fixed API catalog, identity,
  logout, tenant and chart proof helpers; no live business write activation.
- Common read Gateway, SDK stdio test fixture, private Streamable HTTP,
  OAuth/PKCE, per-connection binding and revocation.
- Native Electron TLS verification and anonymous real-AIO integration fixture.
- Synthetic consent regression under mcp/fixtures (not a product UI).
- Historical results in docs/TECHNICAL_POC.md and docs/evidence.

## Developer verification

From the repository root, install locked dependencies with
`poc/mcp/setup-dev.sh` as a regular Linux development user.
Run `python3 -B -m unittest discover -s tests -v`,
`cd poc/mcp && npm test`, and
`cd poc/browser && npm test && npm run test:fixture && npm run test:cli:fixture`
in separate shells. The pinned Electron runtime installer is
`poc/cert-verify/setup-runtime.sh`.
`poc/cert-verify/run-runtime-fixture.sh` runs generated local certificates;
`--real-targets` is explicitly approved credential-free lab verification
against the configured AIO and public development ingress only. No actual
user credentials, OTP, session export or authenticated product changes.
Do not claim fixture results as real client acceptance.

## Next development gate

Implement the trusted web login/OTP and consent flow, preserving D05/D06,
native authorization, approved target isolation and no secrets in AI.
Only enable external access after the new authentication boundary has
been reviewed and verified. P04–P08 actual role/write/tenant/auth/lifecycle
and P10 actual ChatGPT/Claude remain open.

For the next native-authentication integration, use the shared remote
Gateway's `prepareNativeBinding` mode with a trusted web login controller.
The controller must complete normal product authentication and produce
an identity-bound native adapter before an OAuth grant is issued. A
synthetic approval alone is not real DP authentication. The controller
itself has not been implemented or deployed; no user action yet.
