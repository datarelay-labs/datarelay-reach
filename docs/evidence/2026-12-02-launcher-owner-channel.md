# Launcher, owner channel and chunked original delivery (2026-12-02)

Scope: product integration units on branch `codex/remaining-goal-20261130`. Status vocabulary: IMPLEMENTED / SYNTHETIC_TEST_PASS / REAL_PRODUCT_VERIFIED. Nothing here is REAL_PRODUCT_VERIFIED: no real DP login, client or document was exercised.

| Unit | Status | Evidence |
|---|---|---|
| Graceful shutdown helper (`poc/cert-verify/graceful_shutdown.mjs`) | SYNTHETIC_TEST_PASS | Unit: single close, deadline, repeated signals, non-zero exit on failure/timeout, no error detail logged |
| Owner channel (`poc/mcp/owner_channel.mjs`): operator-secret sign-in, `__Host-` HttpOnly Strict session, lockout, admission only while signed in, pending trusted login links | SYNTHETIC_TEST_PASS | Unit (5) and real Chromium fixture `poc/browser/owner_console.fixture.test.mjs` (sign-in, cookie flags, listing refresh, viewer navigation, sign-out) |
| Launcher (`poc/cert-verify/launcher.mjs`) | SYNTHETIC_TEST_PASS | Unit (4) plus `launcher.runtime.test.mjs`: real process, real Gateway listener, real Rust Core check; anonymous `/mcp` 401, owner console, SIGTERM exit 0, port released |
| `/native-login/*` forwarded by the private listener and dev ingress | SYNTHETIC_TEST_PASS | Before the fix the login viewer and owner console returned 404 on the real Gateway (unit tests mounted routers directly) |
| Five-minute trusted login window | IMPLEMENTED | Approval and login readiness bounds 300 s, 270 s login wait, `/authorize` ingress read window 330 s |
| Front half of the product login on the real stack (`poc/browser/product_login_flow.fixture.test.mjs`) | SYNTHETIC_TEST_PASS | Real launcher process, OAuth register/authorize, connection consent, owner console, trusted login link, human viewer showing the actual (synthetic HTTPS) DP page through the pinned relay, return control; the synthetic DP cannot satisfy the production identity proof, so the connection is refused with an OAuth error redirect, the browser profile is removed and SIGTERM exits 0. A second case stops the service during a pending human login: the active binding is closed, the profile removed and the process exits 0 within the deadline. Skipped where native prerequisites are absent |
| Chunked original delivery (`artifact_fetch` offset) | SYNTHETIC_TEST_PASS | 1.3 MiB synthetic original reassembles byte-for-byte; chunk and whole SHA-256; invalid offsets denied |

Defects found by running the real thing and fixed: private listener 404 for `/native-login/*`; form POST `Origin: null` under `Referrer-Policy: no-referrer` (owner console sign-in refused in Chromium); approval window too short for login plus MFA.

NOT_RUN: real DP login/MFA and hand-back through the product, same-session product control and capture on a real DP, client-native materialization of chunked originals in ChatGPT and Claude, user templates, rendered PPTX/DOCX, Full User E2E, systemd run of the example unit.
