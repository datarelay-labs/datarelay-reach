# DataRelay Reach: operations and deployment readiness

## O-23 future portal operations
Use Foundation AdministrationHub to expose only implemented Reach health, member/grant revocation, work termination, capacity and audit operations. Preserve existing operator-controlled procedures until UI is verified. Do not expose target credentials or imply admin impersonation. See [O-23](PORTAL_AUTHENTICATION_CONTRACT.md).

Status: written 2026-12-16 from what was measured and run on the development host (`dev-atlas`). Reach Core has never been deployed to Production; nothing here has been run on `prod-atlas`. Where a statement rests on a test or a live run, the TEST_PLAN row is named. Status words: VERIFIED (run, result recorded), DESIGNED (implemented, not run in the stated setting), UNVERIFIED.

A customer installs Reach from its release archive: [INSTALLATION](INSTALLATION.md). This guide is for the development service
and for what both have in common: configuration, keys, backups, monitoring and incidents. What Reach does not do, and the
sizes at which something ends, are in [LIMITS](LIMITS.md).

## 1. What is supported and what has been verified

| Area | Supported | Verified on dev |
|---|---|---|
| Browser sessions | Per member sites, saved sign-in restore, observe, act, capture, artifacts | VERIFIED (WP3 runs, live use); 5 and 10 member load VERIFIED |
| Native RDP desktops | Sign-in by the Owner in the native login view, observe, click, keys (71 key vocabulary), text, resize (FHD, QHD, UHD), capture, take over and hand back | VERIFIED live against the customer jumphost (read-only actions) and by the Windows-free suites (496 workspace tests, 51 worker tests, 144 Node tests); real Windows behavior (DPI, layouts, reconnect on drop) UNVERIFIED, TEST_PLAN RW-01 to RW-08 |
| Artifact Engine | Temporary artifacts (session, memory or spool), explicit `artifact_retain` into sealed persistent evidence (24 h and 4 GiB as installed; Administration, Operation) | VERIFIED live for Browser captures across a service restart and an upgrade (AL-PERSIST-LIVE); RDP frame live DESIGNED |
| Production | Not deployed, not changed | UNVERIFIED |

## 2. Hardware

Measured on dev (8 vCPU, 29 GB) with Browser workers (TEST_PLAN, WP-D re-measure):

| Concurrent members | Average cores | Peak memory (PSS) | Peak processes | Peak FDs |
|---|---|---|---|---|
| 5 | 1.94 | 1.96 GB | 41 | 1025 |
| 10 | 3.24 | 3.40 GB | 81 | 2010 |

Recommended: 5 users 8 vCPU and 16 GB; 10 users 16 vCPU and 32 GB (about 4 GB headroom for RDP sessions, which are not in the measurement). Disk: the Core state directory plus 1.5 GiB of working files and 4 GiB of evidence (more when Operation says so) plus up to 80 MiB of spool per desktop session; keep at least twice the evidence cap free. The service unit limits memory at 6 GB (high) and 7 GB (max); size those from the measured peaks before a bigger deployment. A trial with one or two members would fit in 4 vCPU and 8 GB (an estimate, not measured). Each desktop session may use up to 512 MiB of worker memory by its budget (not measured at that level). These are measurements on one host, not a guarantee for another.

### 2.1 Candidate host prod-atlas (read-only survey, 2026-12-16)

Facts: 4 vCPU (AMD EPYC guest), 7.9 GB RAM without swap (7.1 GB available), 87 GB free disk, Ubuntu 24.04, load average about 0.9. It already runs the DRLink control plane (`drlink-*`, `frps`), `isoc-web` and PostgreSQL, none of them with CPU or memory limits, and it has no node, Chromium or Rust toolchain. Reach is not installed there.

| Option | 5 members (1.94 cores, 1.96 GB PSS, RSS tree up to 5.2 GB) | 10 members (3.24 cores, 3.40 GB PSS) | Verdict |
|---|---|---|---|
| Co-located, no limits | about 2.8 of 4 cores on average before bursts; no fence around the control plane; OOM killer without swap | 4.1 cores needed, more than the host has | Not recommended |
| Co-located with a cgroup limit (about 250 % CPU, about 4.5 GB) | 1.94 cores leaves little headroom in the quota and the cap is below the RSS tree seen in the soak; not measured at these limits | not possible | Trial of 3 to 5 members at most, only after a rehearsal under the same limits on dev; UNVERIFIED |
| Dedicated server | 8 vCPU and 16 GB | 16 vCPU and 32 GB | Recommended for Production |

The numbers come from dev (8 vCPU Xeon E5-2620); the speed of one EPYC core relative to it was not measured. Raw survey: `/home/aella/reach-work/reports/prod-atlas-survey-20261216.md` on the development host.

## 3. Packaging

A release is a git SHA. `deploy.sh SHA` builds it in a separate worktree and installs: the Core binary (`/home/aella/reach-core-release/reach-core`), the RDP worker binary named by SHA and pinned by its SHA-256 in `core.json` (`rdp.worker_sha256`; a replaced binary is refused before anything starts), and the SHA-specific [browser worker bundle](../poc/reach-core/deploy/README.md) pinned by `worker_manifest_sha256`. The host also needs Node, OpenSSL, the Playwright browsers and `curl`. No other service or database is used.

## 4. Install and upgrade

1. The development rules: no E2E marker. Connected clients wait a moment ("A restart, an upgrade, and the people who are connected"). Browser sign-ins come back from the saved sign-in when the upstream application session is still valid, RDP desktops must be signed in again.
   During upgrades the script checks HTTP 200 and valid session counters before preparation and again before switching. Missing or contradictory counts, an open or opening desktop, a human holding a browser or an unsaved sign-in block a normal upgrade. Investigate failed probes. For delegated dev work also confirm no active user task or login, including saved sessions, and never set `ALLOW_SESSION_LOSS`.
2. `deploy.sh SHA` as root: builds, writes the configuration, runs `check-config`, makes a verified backup of the Core state (the first run adopts the Node gateway's state by copy and never writes to it), switches the service, waits for readiness and a stability window. On failure the scripts verify the previous set against current state before restoring it. For a manual Core rollback use `rollback-core.sh --previous-release`.
3. Check `systemctl is-active reach-core-dev`, `/health` and the journal line `reach-core <sha> is serving`; after a restart the journal says `evidence_restored kept=N discarded=M`.
4. Production is a separate approval; no Production deploy script has been run.

### A first installation

On a host that has neither a Core nor the Node gateway, name the configuration the first time:

1. An account for the service (`SERVICE_USER`, `aella` when it is not named) with Rust, and `node`, `npm`, `openssl`, `curl`,
   `jq`, `git` and `iproute2` on the host. As that account, install the browser once into its cache:
   `npx playwright install chromium` at the version `poc/browser/package-lock.json` names, and its system libraries as root
   (`npx playwright install-deps chromium`).
2. A roster file for `members_file`, owned by the account and with mode 0600, that holds `[]`. People are accounts, made in the
   portal; the file only names those of an installation from before there were accounts.
3. A configuration, starting from `poc/reach-core/deploy/core.dev.example.json`: `origin` (the public https address), `listen`
   (`127.0.0.1` and the port), `members_file`, `redirects`. Paths to the state, its key and the workers are filled in.
4. `FIRST_CONFIG=/root/core.json deploy.sh SHA` as root. It refuses when it finds anything of an installation, makes the
   session key, builds, installs the unit, starts it, waits until it is ready and stable, and enables it. When the Core does
   not come up, everything is taken back (exit 4) and the command can be repeated.
5. A reverse proxy with the certificate in front of `listen`: `poc/reach-core/deploy/nginx.example.conf`. The Core answers to
   its own address only, so the proxy has to send `Host: 127.0.0.1:PORT`.

The key (`session-state.key`) opens the saved sign-ins and the write history. Keep a copy of it apart from the backups of the
state. Writes to a product need the write history once: `provision-native-history.sh --first-use`. The first administrator and
the service for the address come next: "Administration of a server". The places can be changed with the variables at the top of `deploy-lib.sh`
(`RELEASE_DIR`, `CONFIG_DIR`, `CORE_STATE`, `BACKUPS`, `CORE_UNIT`, `PORT`, `RESTART_REPORT`, `BROWSERS`). Give the same ones to
every later deploy and rollback.

### Node.js

Browser workers run on Node.js. The least version of every supported line is in `poc/worker-host/node_floor.json`: **24.24.0** (the line in use), 22.24.0 and 26.15.1, the security releases of December 2026. A line that is not in the file is refused, however new. Nothing in Reach accepts an older one:

| Where a Node.js is chosen | Which one | What looks at it |
|---|---|---|
| Browser workers of a running Core | `node` in `/etc/reach-core/core.json` (`/usr/bin/node`) | `reach-core check-config`, every start of the Core, and every worker at its own start (it ends with status 78 and says why) |
| Release tools: worker bundle, checks of a deploy | the same path, from `deploy/core.dev.example.json` | `worker-bundle.mjs`, when a bundle is built and each time it is verified |
| CI of the portal and the browser tests | `actions/setup-node`, `>=22.24.0 <23` in `.github/workflows/reach-portal-ui.yml` | the workflow |
| Development commands on a host | the `node` of the `PATH` | nothing; `node --version` |

The Core itself, the remote desktop worker and `reach-edge` do not use Node.js.

**Updating it on a server that is in use.** The package is replaced under a running Core: open browsers keep the program they were started with until they end, and the next one starts with the new version. The Core has not to be started again for it. So that nobody notices and there is a way back:

1. See what there is: `node --version`, `apt-cache policy nodejs`, and that the earlier package can still be installed (`apt-cache madison nodejs`). Write both versions down.
2. In Administration, wait until no Work is open and nobody is signing in, and back up now. With open Works the update is still safe for them, but a failing new version would then be met by people first.
3. `apt-get install --only-upgrade nodejs=<version>` for the exact version, of the same line. Not another line, and not together with other packages.
4. `reach-core check-config /etc/reach-core/core.json` as the user of the service, with `PLAYWRIGHT_BROWSERS_PATH` of its unit. It names a version it does not accept, and checks that packages and browser are those of the release.
5. Open one application, sign in, and close it. System Health stays good.
6. Way back: `apt-get install --allow-downgrades nodejs=<earlier version>` and step 4. A version below the floor is refused, so after a bad update go to another patched one of the line instead.

A worker bundle says which version it was built with. It stays valid with a later version of the same line, so the way back to the release before stays open after an update. For another line every bundle has to be built anew.

### Administration of a server

What the pages do is in [ADMINISTRATION](ADMINISTRATION.md). Two things are done on the server once.

**The first administrator.** With the Core stopped, as its user. The password is asked for and never an argument; the person
replaces it at the first sign-in.

```sh
systemctl stop reach-core-dev
runuser -u aella -- /home/aella/reach-core-release/reach-core account create /etc/reach-core/core.json rick Operations --server-admin
# or, for somebody who had an invitation code: account grant-admin /etc/reach-core/core.json rick
systemctl start reach-core-dev
```

**The address service.** `deploy/edge.sh` takes over the address nginx serves now, after the Core of the same revision was
deployed. It sets the present nginx site aside, adds `edge` to `core.json`, restarts the Core and waits until Reach answers. When
a step fails, everything is put back.

```sh
EDGE_HOST=reach.example EDGE_SITE=/etc/nginx/sites-enabled/reach.example \
EDGE_CERT=/etc/letsencrypt/live/reach.example/fullchain.pem EDGE_KEY=/etc/letsencrypt/live/reach.example/privkey.pem \
EDGE_CERTBOT_NAME=reach.example EDGE_WEBROOT=/var/www/reach-acme \
  bash deploy/edge.sh install SHA
bash deploy/edge.sh remove          # back to that nginx site; refuses while another address is in use
```

`/etc/reach-edge/edge.json` holds what only the operator decides: the commands for nginx, the Core and certbot, the webroot and
how long a trial lasts. The certificates and the state are in `/var/lib/reach-edge`; back them up with the server. When an
address was applied and nobody can open it, wait for the end of the trial, or run
`reach-edge restore /etc/reach-edge/edge.json`. An upgrade of the Core keeps the service; `edge.sh install SHA` replaces its
program.

## 5. Configuration and data migration

`core.json` (mode 0600, service user): `listen`, `origin`, `state_dir`, `state_key_file`, `members_file`, `node`, `openssl`, `worker_script`, `worker_manifest_sha256`, `redirects`, `client_metadata`, `max_workers`, `member_workers`, `member_sites`, `work_sessions`, `member_contexts`, `work_idle_ms`, `work_binding`, `work_audit`, `max_grants_per_member`, `idle_ms`, and `rdp` (worker path and SHA-256, desktop directory, capacity, member capacity, and optionally `idle_ms` and `lifetime_ms`: how long a signed-in desktop may go unused and may last, 5 and 60 minutes when absent). Each deploy keeps the previous file as `core.json.pre-<sha>`; retain all files referenced by `previous.set`.

**Where a desktop may lie (`rdp.allowCidrs` in the members file).** The networks a Remote Desktop may be in to begin with. A
Platform Administrator changes them in the portal without a restart ([Remote Desktop networks](ADMINISTRATION.md#remote-desktop-networks));
from the first change on the state holds them, and the file is compared with what it said before: only what was added to it or taken
out of it since is taken over. `{"rdp": {"allowCidrs": ["10.20.30.0/24"], "targets": []}}` offers the registration without naming a
desktop.

**Which applications may be opened (`dp` in the members file, or `network` in `core.json`).** `allowCidrs`, `allowHosts` and
`approvedPins` are where it begins. A Platform Administrator changes them in the portal without a restart
([Application access](ADMINISTRATION.md#application-access)), and the file is followed by its differences as with the networks of
desktops. SIGHUP reads the `dp` section again; `network` in `core.json` is read at a start. `genericTargets` stay in the file alone.
The Core refuses to start when `access/applications.json` in the state cannot be read: restore a backup instead of deleting it.

**The desktop section and SIGHUP.** `systemctl kill -s HUP --kill-whom=main reach-core-dev` reads the members file again without ending
anything that did not change: networks, desktops and who has them hold at once, a desktop that moved, went away or is not somebody's any
more is closed for them, and a file with a mistake in it is refused as a whole (`roster_reload_failed`). A missing roster `rdp` section means no file desktops. Add or remove it with SIGHUP.
The verified worker runtime in `core.json` still requires a restart. Use Administration → Operation to turn Remote Desktop
off or on without changing network rules or registrations. The journal says `desktops_reloaded` with what changed and what ended.

**Worker policy.** At first start Core writes generation 1 to `administration/capacity.json` in the state store.
The total comes from `max_workers`. The personal limit comes from `member_workers`, then the legacy
`member_contexts` if supplied, otherwise three quarters of the total and at least four. The desktop reserve starts at `rdp.capacity` with room
for one browser where possible. The desktop limit per account starts at `rdp.member_capacity`.
With total 10, desktop capacity 2 and member capacity 1 the initial floors are 1 and 2.
Each account can queue two starts across its groups. Starts wait up to three seconds. Change the stored
policy in Administration. A state read failure stops initialization. A lower limit affects new starts only.

**OAuth connections.** Remove the old `max_grants` key. Core multiplies the current account count by
`max_grants_per_member` (1–64, default 8). Each connection may have several Works. The consent page keeps
up to eight pending requests per account and 128 in total. Login returns have eight places per client ID and
256 in total. At either boundary the oldest unapproved request in the affected pool goes first.
Existing connections survive a lower admission limit. A metadata host may occupy two of eight concurrent fetches.

When the grants cannot be written for a moment (a full disk), nobody is signed out: the Core goes on with what it holds, tries
again every second, and answers a token refresh `503 temporarily_unavailable` meanwhile, which clients repeat.

**Restoring a backup.** Same-installation restore keeps the authenticated live Native record, including the floor.
It keeps current accounts, MFA, connections, team memberships, registered sites, saved sign-ins, desktop pins and
lockouts. Desktop access is restricted to the intersection of the two network policies. An unreadable live access
record can stop restore. Preserve both copies for investigation.

**Empty-machine recovery (development).** Provision the configuration, private roster and edge credentials separately.
Use `reach-core recover CONFIG FILE < PRIVATE_PASSPHRASE_FILE` with a format 2 export, an empty state directory and
an unused state key path. The command reads descriptor 0. It refuses an existing key. The exporting administrator
reviews the other restored accounts before they sign in. AI connections, portal sessions and Works must be opened
again. Recovery excludes the entire recovery second from old Native requests. A failed publication may leave a key
without metadata. Preserve it and investigate before attempting recovery again.

**Native history.** Set `native_uncertain_per_person` from 1 through 128 (default 16). The admission count includes
requests that have yet to be sent. System Health exposes `info.native` with counts, oldest known uncertain request time,
floor, cumulative segment bytes and admission status. The active window is 30 days. Retired segments are held in
`metadata.native-past/` beside the metadata. An administrator can request `retention/archive` with a Unix
`before_seconds` value. Only authenticated segments covered by the committed floor are eligible.

State directory (mode 0700): `metadata/` (grants, registered sites, saved sign-ins), `artifacts/` (session spools, swept at start), `evidence/<member sha-256>/<id>/{file, record.rcev}` (kept artifacts, sealed), `core.lock`. Evidence needs no migration step: the directory is created empty at the first start of a version that has it.

## 6. Encryption key management

The Core state key (`state_key_file`, `/etc/reach-core/session-state.key` on dev, 32 bytes, mode 0600, owned by the service user) is the root of the at-rest keys: the saved sign-in store and the evidence store each derive their own key from it by a domain-separated SHA-256, and every evidence file adds a random per-file salt. The key file is outside the state directory, so a copy of the state directory alone (including the deploy backups) cannot be opened.

- The state is tied to its key. With another key file, or none, the Core does not start and says so; nothing that is sealed is taken for useless and removed. Put the right key back, or recover from a backup file.
- A backup file (*Administration > Backup & Restore > Download*, format 2, sealed with a passphrase) holds the state and the key it was sealed with. It is what a lost or a leaked key is answered with. Kept evidence is not in it.
- **A recovery always makes a new key.** `reach-install recover FILE` opens the file with its passphrase, seals everything again under a random key and writes only that one. The former key opens and signs nothing on the recovered server. In detail:

| What | After a recovery |
|---|---|
| Accounts, passwords, groups | as in the backup; everybody except the administrator who made the file waits for review and cannot sign in until released |
| Authenticator apps | go on; the recovery codes do not, each person makes new ones |
| Connections of AI clients, open Works, signed-in browsers | ended |
| Saved sign-ins to applications | sealed again; one that did not open is left out, and the person signs in there |
| Record of native changes | every record stays. No request ID of before is accepted. A change whose outcome was not known still keeps its object from being changed again |
| Count of desktop sign-ins that failed | not known, so desktop sign-ins wait until the longest limit has passed |

**The key is lost, or the state is.** On an empty server: `./reach-install recover FILE --host NAME`.

**The key got into other hands, and the server runs.**

1. Download a backup in Administration, and keep its passphrase apart from it.
2. Stop Reach (`systemctl stop reach-core reach-edge`) and move `/var/lib/reach` and `/etc/reach` to a place only root reads. The copy is the evidence of what happened; it is not used again.
3. `./reach-install recover FILE --host NAME`.
4. Whoever had the key *and* a copy of the state could read the secrets of the authenticator apps and the saved sign-ins. Unless a copy of the state can be ruled out, reset the authenticator of everybody when they are released, sign out of the applications there, and delete backup files that were made before.
5. Release the people one by one, and connect the AI clients again.

There is no change of the key while the Core serves.
- The key is never logged or placed in a document.

## 7. Artifact backup and recovery

- Kept artifacts expire 24 h after they were kept, or earlier when the member signs out; a backup older than that holds nothing readable beyond what restore discards as `expired`.
- Every upgrade makes a verified, byte-for-byte backup of the Core state, evidence included (checked on the 11:53 UTC upgrade: both kept captures were in the backup).
- Every upgrade also writes a second set with the suffix `-native`: the StateStore backup of `reach-core backup-state` (OAuth grants, registered sites, saved sign-ins, desktop attempts, leases). It does not hold evidence; restore evidence from the first set (`state/evidence`, with a SHA-256 manifest). Checked on the 11:53 UTC backup: 4 evidence files and 830,473 bytes in the backup, the same as in the live store.
- A manual backup is a copy of the state directory (any time; an item copied mid-save has no `record.rcev` yet and is discarded on restore) plus the key file.
- Start time grows with the vault: restore verifies every byte at about 70 MiB/s (measured 62 to 70 MiB/s, TEST_PLAN WP-D), so a vault near its 4 GiB cap needs about one minute at start (extrapolated, not measured at that size). Keeping a 14.4 MB UHD frame took 281 ms and reading it back 74 ms.
- Recover: stop the service, restore the state directory and the key file with their owner and modes, start the service, and read `evidence_restored kept=N discarded=M` in the journal. Items that fail their size or SHA-256 check, belong to another member, are expired or are not sealed with this key are removed and counted.
- Limits: the room for kept files of one person and of everybody ([LIMITS](LIMITS.md#files-and-evidence)), changed under Administration, Operation. A save beyond them is refused with `ARTIFACT_LIMIT` or `FILE_QUOTA`, one the disk has no room for with `DISK_FULL`, and the file stays with its session.

## 8. Monitoring

- `/health` (local): `artifacts.evidence` (per member items, files, bytes), `held_bytes`, `file_bytes`, `sessions` and desktops.
- Journal events to watch: `evidence_restored` (kept and discarded counts at start), `evidence_discarded reason=` (`not a member`, `not an item`, `not its own`, `expired`, `does not open`), `desktop_ended reason=`, `desktop_reclaimed clean=`, `session_restore reason=`.
- Suggested alerts: a start with `discarded` above 0 that was not an expected expiry; `FILE_QUOTA` refusals; free disk under twice the evidence cap; Core memory near the unit's high limit; a `desktop_reclaimed clean=false`.
- The tick (every 250 ms) ends idle and over-age sessions: browsers by `idle_ms` (900000 ms in the dev configuration), desktops by 5 min idle and 60 min lifetime unless Operation says otherwise, and a desktop session over its budget (512 MiB worker memory, 64 open files, 80 MiB spool) is ended.

### Portal sign-ins

Members stay signed in across a restart and an upgrade. The journal says at every start how many were taken over
(`portal_sign_ins_restored`: `kept`, `ended`, `unreadable`). `unreadable: true` means that the record
(`metadata/portal-sign-ins`) was damaged and everybody signs in once more; nothing else is affected.
`portal_sign_ins_not_written` means that the state directory takes no writes: sign-ins and sign-outs hold in the running
process and are written every minute as soon as it does.

To end everything of one person, disable the account in User Management. A person ends single browsers under Administration,
Sessions. The first upgrade from a build before
2026-12-24 asks every member to sign in to the portal once, because those builds kept sign-ins in memory only. AI
connections, Works and saved target sign-ins are not affected by that.

### Product builds

The Native API of a product is used only on builds somebody checked. A build is named by the SHA-256 of what the product
answers at `/auth/build_hash`; the address it runs at is a property of the approval, never a condition in the code. The
approvals of a release come with it (`poc/browser/build_approvals.json`). A deployment adds its own without a release, in
the file `native_builds_file` of the configuration names (owner-only, mode 0600). An unknown build is refused as
`UNSUPPORTED_BUILD`, and the answer and the journal (`native_build`: `site`, `build_sha256`, `standing`) say which it is.

When a product was updated:

```sh
reach-core native-builds /etc/reach-core/core.json list
# 1. Read only. Nothing can be planned or written on a candidate.
reach-core native-builds /etc/reach-core/core.json candidate BUILD_SHA256 https://product.example "8.0.1 (lab)"
systemctl reload reach-core-dev        # native_builds_reloaded; a browser opened from now on knows it
# 2. In a Work on that product: soc.case.list, soc.case.inventory, soc.case.evidence, soc.alert.detail. Every answer is
#    checked field by field; `list` shows which of them the build has answered.
# 3. Name what may be done there: alert.read, ath.create, case.comment, case.tags, alert.status, alert.tag,
#    query.preview, ath.history. The last two only read; in the file, "tenants" can narrow each to named tenants.
reach-core native-builds /etc/reach-core/core.json approve BUILD_SHA256 https://product.example alert.read case.comment
systemctl reload reach-core-dev
```

`approve` refuses a build that has not answered all four reads. A write that was approved is still tried on an approved
test tenant before anybody relies on it. `withdraw` takes a build out again, one that a release approved too. No command
lifts the fixed list of requests a build may receive, and no approval can.

A change can be planned on every approved build, because a plan only reads. Whether the build admits the change itself is
said with the plan (`build_admits_change`), and a change it does not admit ends before anything is recorded or sent.

`query.preview` and `ath.history` can be for some tenants alone. In the approvals of a release and in the file of the
operator an entry then names them, and a word that is not named there is for every tenant of the account:

```json
"allow": ["alert.read", "query.preview"], "tenants": {"query.preview": ["TENANT_ID"]}
```

Another tenant is refused as `OPERATION_UNAVAILABLE_ON_BUILD` with the reason `not_approved_for_this_tenant`.

### Writes to a product

This is about Native API only. What an AI client does on the DP's own pages in the browser follows the rights of the signed-in
DP account and what the person asked for; no setting here opens or closes it.

A write goes on when the configuration opens its tenant: `native_write_tenants` for Case comments and new ATHs, and
`native_change_actions` beside it for each object change. That is the everyday setting. It holds for everybody who may sign
in there and asks nobody for anything more. Both are read again with `systemctl reload` (`native_writes_reloaded` in the
journal); a file that does not load changes nothing. Openings do not need the setting and are not affected by it.

For a test, or for one job on a tenant that stays closed, open one write for one Work instead. The plan the AI made
(`soc.case.comment.plan`, `ath.create.plan`, `change.plan`) names it in `write_target`, and the AI knows its Work and site:

```sh
C=/etc/reach-core/core.json        # run it as the user the Core runs as
reach-core native-writes $C open WORK SITE TENANT case.comment case:CASE_ID 15      # 15 minutes, one request
reach-core native-writes $C list
reach-core native-writes $C withdraw ID
reach-core native-writes $C history 20
```

- It covers that Work, with the member and the connection it belongs to, and that site, tenant, operation and object. Another
  Work of the same person, another connection and another person do not get it. It lasts at most 24 hours and ends with the
  Work. A reconnection of the same AI client and a restart of the Core keep it for the time that is left.
- It counts from the next request on, and so does `withdraw`: no restart, no signal. It is asked again in the step that marks
  the request as sent. A request that has not reached that step stays here (`write_closed_before_sending`), and one that has
  is followed to its end. Closing a write never keeps anybody from asking what became of it (`recover_only`).
- One request is one use, also when its outcome is unknown. One that provably never left gives its use back.
- It adds no right. The product's own roles, the build approval, the plan and the readback stay as they are.

`history` prints every request that was let through, the oldest first: request ID, member, connection, Work, site, tenant,
operation, object, the opening, when it was asked and marked as sent, the outcome (`confirmed`, `refused_by_product`,
`not_sent`, `unknown`), the reason, the ID the product gave, and how often it was asked about again. A request without
`sent_ms` was not sent. The rows are the Core's own state: they survive a restart, an upgrade and a restored backup, and up to
1,024 are kept. The journal says the same as it happens, and also what was refused before it got that far:
`native_write_refused` (with `reason`), `native_write_sent`, `native_write_settled`, `native_write_checked`. Neither holds what
was written; a new object is named by a digest of its name.

### A restart, an upgrade, and the people who are connected

`deploy-core.sh` and `rollback-core.sh --previous-release` do not wait for nobody to be there. They

1. read `/run/reach-core/restart.json` and `/health`, and refuse with exit 3 when a restart would end something that
   nothing brings back. The output names it: the member, the site or desktop, and what it is (a person signing in or holding
   the browser, a sign-in that could not be saved, a desktop session, because a Windows sign-in is never saved);
2. ask the Core for room (SIGUSR1). It answers new calls with `TRANSPORT_CLOSING` and `retry_after_ms`, opens no new
   sign-in, finishes the calls under way and saves the sign-ins that were not saved yet. SIGUSR2 takes it back;
3. wait up to `DRAIN_WAIT` seconds (150) until no call and no save is left, and ask once more what would be lost. When a
   call does not end or somebody began to sign in meanwhile, the Core takes calls again and nothing was changed;
4. stop, replace and start the Core. AI connections, Works and saved sign-ins are taken over; an open page is opened anew.

`ALLOW_SESSION_LOSS=1` accepts the loss that was named. A Core from before 2026-12-24 cannot make room (`/health` has no
`draining`): it is replaced only while no client is connected, as before.

#### Security updates of the host restart it too

Ubuntu's `unattended-upgrades` restarts every service that uses a library it replaced, the Core included, at a time nobody
chose. It did so on the dev host on 2026-12-25 06:14 UTC (`libc6`), in the middle of a Work. The stop was orderly, the Core
listened again within a second, the portal sign-ins and the saved DP sign-in were kept, and the Work's client went on 39
seconds later without a sign-in. What such a restart does cost is what any restart costs: open pages are opened again, Windows
sessions end, and a write that was under way is answered `OUTCOME_UNKNOWN` until it is looked up by its `request_id`.

The installer and the deploy script therefore leave Reach's own services out: `/etc/needrestart/conf.d/reach.conf` (deploy script:
`reach-core.conf`) says so. `remove` takes the installer's file away again, and a file somebody else wrote under that name stays as it is.
Restart Reach at a quiet time after such an update, when nobody works in it:

```sh
needrestart -b | grep -i reach      # is it waiting for a restart?
systemctl restart reach-core        # the service's name on this host
```

`needrestart -b` then still lists it (`NEEDRESTART-SVC`), so the update is not forgotten: an upgrade or the ordinary restart
steps above bring the new library in. Until then the Core runs with the old one.

## 9. Incident response and rollback

| Situation | Action |
|---|---|
| Upgrade fails readiness or stability | The script restores the previous release itself, with its unit file; read its output and the journal |
| `refusing: still under way after 150 s` | A call does not end. The Core serves on. The journal names the call; run the deploy again later |
| A deploy or rollback was cut off (killed, power lost) | Every script that changes something refuses with exit code 8 and names the marker. Run `deploy-core.sh --recover` as root: it finishes the switch when the new release serves and passes every check, and otherwise puts the previous one back. For the address service it goes on in `edge.sh recover` by itself. Never delete the marker by hand |
| An installation or upgrade from the archive was cut off | Run the same `reach-install` command again: it takes back what the last one left before it begins |
| Return to the Node gateway | `rollback-core.sh` as root: stops the Core, verifies the legacy state is untouched, backs up what the Core changed, starts the Node gateway, deletes nothing; sign-ins or grants made while the Core served must be made again |
| Service does not start | `check-config` output; key file mode or path; state directory owner |
| Evidence missing after a start | Journal `evidence_discarded` reasons; a wrong or replaced key file; a restore from the wrong backup; the 24 h lifetime |
| Disk full | `DISK_FULL` refusals leave artifacts with their sessions, and System Health warns before; free space, sign members out (deletes their evidence) or wait for expiry |
| A desktop session stuck | Close it with `desktop_close`; the Core reclaims its worker, spool and slot (`desktop_reclaimed`) |
| Account lockout risk | Sign-in attempts are counted per account and survive a restart; wait for the stated retry time |

## 10. What is not done

Production deployment and a Production capacity check (UNVERIFIED; the host survey of section 2.1 recommends a dedicated server); a real Windows host for the RW-01 to RW-08 list; the 1/5/10 mixed Web and RDP 24 h matrix (the [five-member worker run](TEST_PLAN.md#wp-d-five-member-worker-soak-final) passed separately); a key rotation command; retention of `core.json.pre-<sha>` and of the deploy backups (no pruning exists; the rule waits for the PR #98 deploy-script integration, see TEST_PLAN WP-C); removal of the Node RDP stack (retained with conditions, RUST_TARGET_ARCHITECTURE section 6).
