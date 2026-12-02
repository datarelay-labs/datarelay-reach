# Development service E2E readiness (2026-12-02)

Development only. Not a production deployment, release or security audit.

## What runs

- Service: systemd `isoc-mcp-dev.service` on dev-atlas (User `aella`, hardened: `NoNewPrivileges`, `ProtectSystem=strict`, `ProtectHome=read-only`, `PrivateTmp`, empty capability set; reload = SIGHUP), launcher `poc/cert-verify/launcher.mjs` in central mode, 10 sessions, Rust `release` profile.
- Ingress: nginx `dp.isoc.ooo` to `127.0.0.1:18548`, from `deploy/dev/dp.isoc.ooo.conf` (adds `/authorize` with a long read window and `/native-login/`). The previous live file is kept as `dp.isoc.ooo.before-d09-member-20261202`.
- MCP URL: `https://dp.isoc.ooo/mcp`. Callbacks are bundled defaults, not per-deployment configuration: ChatGPT (`connector_platform_oauth_redirect`, `connector/oauth/<id>`), Claude (`claude.ai`/`claude.com` `/api/mcp/auth_callback`), Cursor, and RFC 8252 loopback callbacks for CLI clients (Claude Code, Codex). `redirects` in the deployment config is additive and may be empty. Clients may identify with DCR or with an HTTPS client-ID metadata document (CIMD); see the ROADMAP compatibility table.
- Operator files (service user only, mode 0600): `/home/aella/isoc-mcp-dev/central.json`, `members.json` (invitation hashes, DP policy), `invitations.txt` (plain invitations, delete after delivery).
- DP policy: `remote.isoc.ooo:6002` (self-signed certificate) is approved by an operator-approved SPKI pin taken from the certificate it served on 2026-12-02. Another self-signed DP needs its own pin in `dp.approvedPins`, and a service restart (the roster reload re-reads members only). CA-valid DPs are pinned automatically.

## Observed against the running service (no DP credentials used)

- Public checks: protected-resource and authorization-server metadata 200, anonymous `/mcp` 401 with `WWW-Authenticate`, member sign-in page 200, CORS preflight accepted for claude.ai and chatgpt.com and refused (403) for another origin.
- Real product path to the real DP: dynamic client registration, anonymous authorize 401 with team sign-in link, member sign-in, DP address `remote.isoc.ooo:6002` accepted (HTTPS, address policy, pin), return to the consent request, approval, one-time trusted login link, viewer screen 1280x720 from the real DP's login page via the pinned relay; after the probe closed, the browser and profile were gone. DP login, MFA and hand-back were not performed.
- Real-stack fixture tests (real launcher, Gateway, Chromium, Rust, synthetic DPs): removal plus SIGHUP ends that member's running session at once (browser and profile removed, DP logout, token 401, sign-in refused, other member unaffected); idle sessions closed by the inactivity limit (shortened to 8 s in the test) with DP logout and zero reservations; existing two-member, cross-member artifact denial and ten-binding saturation tests still pass.

## Not verified

Real DP login and MFA through the product, native identity and role checks on a real DP, real tool use, capture and original-file delivery to ChatGPT and Claude, rendered PPTX/DOCX with user templates, ten real users, host egress firewall for the DP policy, independent audit.
