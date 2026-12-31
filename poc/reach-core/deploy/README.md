# Development release sets

Run `deploy.sh SHA` as root after separate cutover approval. Supply a full lowercase Git commit ID. The bootstrap creates a dedicated clone in `SRC` (default `/home/aella/reach-core-src`) from `ORIGIN_URL` or the starting checkout's single remote origin. It fetches origin branches, checks reachability, and starts the candidate's own script from a detached tree under `BUILD_ROOT`. Keep the clone and build tree separate from all interactive checkouts. Retain the candidate scripts for rollback. In the table, R is `/home/aella/reach-core-release`, C is `/etc/reach-core`, and S is the full SHA.

| Component | Built from | Stored at | Selected by | Pinned by | Verified how |
|---|---|---|---|---|---|
| Core | S, locked offline Cargo build | R/reach-core.S | R/reach-core link in systemd ExecStart | Binary SHA-256 sidecar | MainPID executable path, live executable hash, arguments, readiness and stability |
| RDP worker | S, poc/rdp/worker | R/reach-rdp-worker.S | rdp.worker when desktop targets are enabled | Binary sidecar and rdp.worker_sha256 | Digest and Core desktop preflight |
| Browser worker | S, worker_main.mjs closure and browser lock | R/reach-worker.S | worker_script | worker_manifest_sha256 | Core checks files and versions. Deploy verifies package inventory, Chromium revision, source SHA and child handshake |
| Portal UI | S, portal-ui/dist | Embedded in Core | Core routes | Core digest | Verified running executable |
| Viewer assets | S, contract/viewer_assets.json and favicon | Embedded in Core | Viewer routes | Core digest | Verified running executable |
| Address service (optional) | S, reach-edge | R/reach-edge.S | R/reach-edge link in reach-edge.service | Binary SHA-256 sidecar | `edge.sh install S` after the Core serves S; checked by the page that it serves, and put back when that fails |
| Config | Candidate executable paths plus existing site policy and state bindings, or candidate example on first install | C/core.json, C/core.json.pre-S | Unit argument | Config digest in R/config.S.sha256 and rollback digest in R/previous.set | check-config, process arguments, live file hash and exact worker paths |
| State | Current store or one-time legacy adoption | /var/lib/isoc-mcp-core/state | state_dir | State key and authenticated Native history | Verified backup, startup checks and previous binary compatibility with current history |

A host without a Core or the Node gateway is installed with `FIRST_CONFIG=/path/core.json deploy.sh SHA`; see "A first installation" in [the operations guide](../../../docs/REACH_OPERATIONS.md#a-first-installation).

## Preparation and proof

Keep Node, npm, OpenSSL, curl, the locked Cargo dependencies and the Playwright browser cache available to the service account. The browser cache path comes from the candidate unit. The Chromium revision is the entry named `chromium` in the installed `playwright-core/browsers.json`. A missing revision directory aborts preparation. The check does not launch Chromium.

The walker uses Node VM module metadata for static imports, re-exports and side effects. It follows literal dynamic imports and relative data URLs used by the browser modules. Nonliteral dynamic imports fail closed. It copies the browser package files, runs `npm ci --omit=dev --ignore-scripts`, and compares installed production names and versions with the lock. The tree digest uses sorted UTF-8 lines of the form `path sha256` with LF terminators. Keep `NPM_CI` unset outside isolated tests.

The probe follows `reach-core/src/lib.rs`, `reach-supervisor/src/{process,env,core}.rs`, `worker-host/{stdio,channel,worker_main}.mjs` and `worker-protocol/codec.mjs`. It starts a separate child as the service user with the bundle as cwd, checks the child's Linux proc entries and exchanges HELLO, HELLO_ACK and GOODBYE over stdin/stdout. It sends no page request. Only successful loaded verification advances `current-sha`.

A previous release whose manifest was written before manifests named `modules_sha256` and `browsers` is held to everything it does name, and stays the way back. A manifest that names only one of them is refused, and a candidate must name both. What those trees held cannot be checked for such a release: nothing was written down when it was made. Its lock, its package versions, its own files and a browser that can be started are.

A first upgrade from an unpinned installation reconstructs the prior bundle from the previous Git commit if needed. Its saved fallback configuration points into that bundle. For old binaries that reject unknown fields, the manifest pin lives in `previous.set` and is checked by the deployment scripts. Never edit a managed configuration in place. A digest mismatch blocks the next upgrade.

## Recovery

A switch writes a marker before its first change and removes it after its last check. While it is there, every script that changes something refuses with exit code 8. `deploy-core.sh --recover` ends the switch: it asks what serves now, finishes when that is the new release and passes every check of a deploy, and puts the previous set back otherwise. `edge.sh recover` does the same for the address service; `deploy-core.sh --recover` goes there when the marker is one of the address service. A recovery that is cut off is run again.

Use `rollback-core.sh --previous-release` for a Core rollback. Keep all files referenced by `previous.set` and the state backups. Automatic and explicit recovery recheck the old binary, RDP digest, browser bundle, saved configuration, initialized-mode fence and **current** state. The switch, manual rollback and automatic recovery apply the same three-state check before selecting a release and recheck after shutdown. Only `verified` and `absent` are valid in `previous.set`. Neither result exempts a release from a fresh check.

- **absent** requires confirmed normal legacy state. Both configurations must parse as legacy (omission defaults to legacy), with identical absolute `state_dir` and `state_key_file` paths. The configured metadata directory must be real and contain no `native-intents` entry. The default metadata directory must satisfy the same conditions if it exists. Only then can Core skip the strict command and record `absent`.
- **present** requires the selected binary to pass `check-native-history` before recording `verified`. Any namespace entry counts, including an empty directory, a file or a dangling symlink. An explicit `existing_native` mode also requires authentication. A missing anchor is a failure.
- **unknown** refuses the operation without invoking the strict command or recording a result. This includes missing or unreadable live configuration, invalid modes or paths, conflicting bindings, dropping an initialized startup fence, missing configured metadata, metadata symlinks, non-directories and inspection errors. Unsafe bindings take precedence over a namespace signal.

Node return refuses both `present` and `unknown`. Only initial Node adoption can proceed on a pristine host without a live config or metadata at either location, using a valid legacy candidate. This exception never authorizes Core rollback.

The scripts never copy old state over current state. The backup path is for operator recovery only. A separate manual `restore-state` requires authorization, a stopped Core, a verified current backup and compatible authenticated history. Startup and maintenance remove only the exact retired site IDs and corresponding saved sign-ins.

Bare `rollback-core.sh` retains the guarded legacy Node return. It cannot serve Native intent history. A failed upgrade exits nonzero even when the old Core is healthy again. If compatibility fails, keep the service stopped and investigate the recorded set and current state.

Run `bash deploy/test-deploy.sh` from poc/reach-core with the production packages available in npm's offline cache. The tests use temporary Git, service, proc and browser-cache fixtures, real locked JS dependencies and a real browser-worker handshake. They do not exercise a live unit, remote origin, Chromium or customer data.
