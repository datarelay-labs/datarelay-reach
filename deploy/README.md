# DataRelay Reach — Central Linux deployment — Rev20

## O-23 planned deployment integration
Foundation frontend will be served with Reach and its authoritative Core/Gateway; no per-user gateway or extra IAM/DB. Preserve current deployment, TLS, session-state and operator procedures until accepted. [Portal contract](../docs/PORTAL_AUTHENTICATION_CONTRACT.md). No deployment authorized.

**What serves is Reach Core**: it is built, deployed and rolled back with [`poc/reach-core/deploy`](../poc/reach-core/deploy/README.md) and operated as [REACH_OPERATIONS](../docs/REACH_OPERATIONS.md) says. The rest of this page is about the Node gateway it replaced, which is kept only as the first installation's way back.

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

## Native RDP configuration (O-12)

Native RDP supports IronRDP only; there is no engine selector and no alternative or fallback RDP path. C40 enables desktop listing, human NLA sign-in and session close in the central service. Build the IronRDP worker and compute the digest of the executable you install.

```sh
cd poc/rdp/worker
cargo build --release --locked
sha256sum target/release/reach-rdp-worker
```

Install the executable where the service account can execute it and only the operator can replace it. Create an absolute, service-private runtime directory (mode `0700`). Use a short path to leave room for the per-worker directory and Unix socket name.

Add this top-level section to the `--config` file. Replace the paths and digest before starting the service.

```json
{
  "rdp": {
    "worker": "/absolute/path/to/reach-rdp-worker",
    "workerSha256": "<lowercase SHA-256 of the installed executable>",
    "directory": "/run/<private-directory>",
    "capacity": 4,
    "memberCapacity": 1
  }
}
```

Add this top-level section to the private `--members-file`. Use IP literals within approved RDP CIDRs, a numeric port, the 64-character lowercase SHA-256 of the endpoint's leaf certificate, and member IDs already in the roster. The owner may define up to 16 targets, with aliases unique per member ignoring case.

```json
{
  "rdp": {
    "allowCidrs": ["<approved CIDR>"],
    "targets": [
      {
        "alias": "<member-facing name>",
        "host": "<approved IP literal>",
        "port": 3389,
        "certificateSha256": "<lowercase leaf certificate SHA-256>",
        "members": ["<existing member ID>"]
      }
    ]
  }
}
```

Omit both sections to leave Native RDP off. The supervisor compares the installed executable with the configured digest before each spawn. For a certificate rotation, obtain and verify the new leaf fingerprint through a trusted channel, update `certificateSha256`, and restart before issuing new login links. Changes to either RDP section take effect at restart. A successful reload that detects a changed RDP section retires desktop sessions and invalidates their links until restart.

For an authorized development deployment, keep proxy logging of desktop login URLs and form bodies disabled. Forward `Origin`
and `Sec-Fetch-Site` and allow at least 100 seconds for an upstream response on `/native-login/desktop/`. A form submission
can have to repeat endpoint verification before starting NLA if the prepared worker expired.

Members sign in to Reach and enter remote credentials on the one-use desktop login page. Rolling submission limits are two per member and target in 15 minutes, and six per member in an hour. Authentication failure or account restriction adds a five-minute pause for that target. Restarting clears the in-memory submission limits and login links.

### Reach team bootstrap

With Core stopped and its private state initialized, use `reach-core team list --config /path/to/core.json` and `reach-core team bootstrap --config /path/to/core.json --team research --member existing-id`. Only verified roster members qualify. Additional administrators require `--add-admin`. Back up state first and follow the [team operator procedure](../docs/TEAM_ADMINISTRATION.md).
