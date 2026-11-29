# Native authentication feasibility — current decision record

Status: investigation, not a production architecture or release decision.

## Actual observations

- Owner: native root Web UI login succeeds; direct /home entry and retired HTTP
  Local CLI failed. The product performs a client-side password transformation.
- Browser observation without credentials: root navigation, identifier field and
  Next control are present. Password control visibility varies by login stage.
- Do not replay credentials, extract product cryptographic material, import existing
  browser cookies, or call a deprecated authentication endpoint.
- The previously blocked credential-handling browser implementation is not present.
  The separate read-only surface probe does not log in or capture secrets.

## Reuse assessment (P10, preliminary)

Existing private isoc-authenticated-web-mcp README, PRODUCT_SPEC and Cargo
workspace were inspected. Its current approved design is HTTP-only Rust with
five documentation-oriented MCP tools, short-lived human login link, per-connection
OAuth consent and encrypted persistent site-session storage. Browser-dependent
sites are expressly unsupported there.

| Component | Candidate disposition |
|---|---|
| MCP HTTP transport and connection consent | Evaluate reuse after live PoC; actual DP client acceptance not verified |
| Per-connection isolation and expiry | Reuse concepts; check implementation before claiming compatibility |
| Persistent encrypted website cookies | Exclude from this project: D05 memory-only session contract |
| HTTP website login relay | Not a demonstrated DP login path; direct attempt failed |
| Documentation search/fetch | Not required for DP operation gateway |
| Browser runtime | Not present in the existing product; no changes to that repository |

Existing service acceptance evidence is historical and does not satisfy this
project's P10. No code copied, no existing service modified, and no final language
or SDK decision made.

## Next feasibility gate

Candidate: a dedicated, human-controlled native product browser session,
isolated per connection and DP. The operator performs ordinary Local/MFA/SSO
interaction in the actual DP UI; the AI channel does not accept passwords or OTPs.
An eventual gateway must preserve native authorization, keep session state only
for its lifetime, and expose only separately verified operations. No exported
cookies, debugging endpoint exposure, or general browser control granted to AI.

Before any such implementation is accepted, demonstrate the trusted user-visible
login surface and actual same-user read, then reversible admin write, denied
read-only write, tenant scope, expiry and logout. Linux server currently has
no graphical DISPLAY. The authenticated gateway integration is not implemented.
The owner-confirmed root login is not evidence that the gateway can use the
session. Browser preflight does not establish identity or authority.

If a normal UI integration is unavailable or blocked by the platform, record
that limitation; no alternative executor or transport may be used to evade a
denial. Do not begin the MVP until the actual PoC gate is satisfied.
