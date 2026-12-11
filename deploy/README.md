# DataRelay Reach — Central Linux deployment — Rev20

Current selected runtime: direct Playwright/Chromium and existing Rust core. Central hosted first; ten-user target is a measured product goal, not a default config guarantee. No production/release authorization.

## Prepare development runtime
From repository root:
```sh
deploy/prepare-playwright-runtime.sh release
node poc/cert-verify/deployment_preflight.mjs --playwright deploy/central.example.json
```
Preflight checks locked dependencies/browser, Linux tmpfs, OpenSSL, config, Rust binary and listener. Exit 0 prerequisites only, 1 unavailable, 2 invalid config. Example config uses a fictional callback; set approved actual values only via authorized operator. Development endpoint https://dp.isoc.ooo/mcp, example loopback port 18548 in deploy/dev/dp.example.json. Check current runtime/config and occupancy before changes; do not disrupt another service.

## Member and service operation
Use deploy/isoc-mcp-playwright.service.example and configured service-readable PLAYWRIGHT_BROWSERS_PATH; preserve existing systemd and destination/TLS settings.
```sh
node poc/cert-verify/members_cli.mjs --members-file /etc/isoc-mcp/members.json list
node poc/cert-verify/launcher.mjs --config /etc/isoc-mcp/central.json --members-file /etc/isoc-mcp/members.json
node poc/cert-verify/deployment_health_cli.mjs /path/to/operator-config.json
```
Membership add/rotate/remove and reload are existing operator-controlled functions; inspect CLI help/source and require applicable approval for authorization changes. Do not put invitation, passwords or native secrets in logs/config shared with AI. Existing service destination/TLS policy is authoritative, including approved private network/certificate handling. No automatic new authorization or ingress changes.

Health CLI verifies exact anonymous transport metadata and denial; exit 0 transport only, not native login or real client PASS. Check actual revision, listener, process and cleanup. Graceful shutdown must acknowledge resources; incomplete cleanup is failure. Deploy authorized dev candidate only when safe/idle, confirm actual health and real affected workflows. Registered sites/native profile persistence are Rev20 target capabilities, not current deployment promises; select storage and lifecycle after feasibility.

## Native RDP deployment target (O-12; not implemented)
Final deployment adds a pinned reproducible IronRDP worker, strict TLS/NLA, scoped transport, member/target isolation and bounded cleanup. RDP requires no Chromium, Guacamole or guacd. Remove legacy RDP-specific configuration/dependencies in replacement candidate; retain Chromium for Web. Register actual build/preflight/health/cleanup commands once implemented. No production/release approval implied.
