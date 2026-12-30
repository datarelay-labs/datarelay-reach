# What Reach limits, and what it does not do

Each limit protects somebody: another person on the same server, a Windows account from being locked, or a record from being
wrong. This page says what the limit is, what a person sees when it is reached, and what to do. The numbers come from the code;
`tests/test_limits_page.py` holds the ones with a source in the last column against it.

## Signing in to Reach, and accounts

| Limit | What happens, and what to do | Source |
|---|---|---|
| 1024 accounts | A new account is refused. An account that is deleted makes room | `reach-gateway/src/member/accounts.rs MAX_ACCOUNTS` |
| 3 roles: User, Group Administrator, Platform Administrator | Roles are fixed. There is no self-registration and no e-mail: an administrator creates each account | |
| A browser stays signed in 30 days, and 24 hours without use | The person signs in again. AI clients and Work are not affected | |
| 100 signed-in browsers per person | The one unused longest is signed out, and says so | `reach-gateway/src/member/sign_in.rs KEPT_PER_MEMBER` |
| 5 codes of the authenticator app may be asked for at a time | The oldest question ends; sign in again | `reach-gateway/src/member/mfa.rs WAITING` |
| 8 wrong codes | The factor pauses for 5 minutes, and the page says until when. The lost app is replaced by one of 8 recovery codes, or an administrator resets it | `reach-gateway/src/member/mfa.rs MAX_MISSES` |

**A password reset by an administrator** signs the person's browsers out. AI connections and Work go on: they never used that
password. To end them too, disable the account. **An authenticator app** protects signing in to Reach, not the AI connections that
exist already. **Another group** means storage of its own ([ADMINISTRATION](ADMINISTRATION.md)).

## Work, browsers and sign-ins to applications

| Limit | What happens, and what to do | Source |
|---|---|---|
| 12 open Works per person (`work_sessions`) | `LIMIT_EXCEEDED` names it. Close one in Sessions | |
| 3 application browsers and 1 public browser per Work (`member_sites`) | The own browser unused longest gives way, with its sign-in saved. One that works, or that a person holds, never does | |
| Three of four browser places of the server for one person, until an administrator says otherwise | A new browser waits three seconds for a place. Then the answer is `CAPACITY_WAIT` with the reason, the place in the line and when to ask again. Capacity in Administration changes it without a restart | |
| 50 registered applications per person | Adding one is refused with the number. This is not how many can be open at once | `reach-gateway/src/sites.rs LIMIT` |
| A browser unused for 15 minutes ends (`idle_ms`) | The next call opens it again from the saved sign-in | |
| A Work unused for 24 hours ends (`work_idle_ms`) | Its files that were not kept go with it. Open a new one | |
| A saved sign-in is used for 24 hours (`session_state.max_age_ms`) | The person signs in again. The application itself may end it earlier, and Reach says which of the two it was | |
| 8 steps and 30 seconds in one `browser_batch`; on a desktop also 2,000 typed characters | It stops at the first step that fails, when the person takes control, or when the caller has gone, and says what was done and what was not. No step is sent twice | `reach-core/src/desktop/steps.rs MAX_STEPS` |
| `then_observe` on a desktop waits 10 seconds at most (`wait_ms`), 2 by itself | The answer says `still_changing`, or `unchanged`, and shows the desktop as it is then | `reach-core/src/desktop/steps.rs MAX_WAIT_MS / 1000` |
| A working picture of a desktop is 1280 pixels at its longest side | `browser_preview` with `rect` shows a part at its own size or larger; `browser_capture` stores the original pixels | `reach-core/src/desktop/mcp.rs PREVIEW_EDGE` |
| `fill` 10,000 characters, `type` 1,000 | Refused before anything is typed. For more, use several calls or a file | |

**One sign-in, several Works.** The saved sign-in to an application is the person's: every Work of theirs begins with it and has a
browser of its own. What the application itself keeps per account (a chosen customer, a filter that is saved there) is shared, as
it is between two windows of any browser. Signing out *here* ends one browser; *Sign out everywhere* also deletes the saved
sign-in; a new sign-in that is asked for replaces it for all of them. An AI client sees only the Works it opened, unless the same
connection is used for several chats: then a Work is addressed by its id.

**What a page may do.** Reach opens pages in Chromium on the server. Reach's messages keep three things apart: the page itself is
slow or refuses (it says what the page said), Reach is busy (`BROWSER_BUSY`: nothing was sent, ask again), and it is not known
whether something was done (`OUTCOME_UNKNOWN`: look first, never repeat blindly).

## Native API and the browser are two ways with two rules

| | Native API | Browser |
|---|---|---|
| What may be read | what the operation reads, in the tenant that is named | what the person's account sees |
| What may be changed | only operations an operator opened for a tenant, and each one after a plan that was shown | whatever the person's account may do in the product |
| Decided by | Reach and the product | the product alone |

So “Native API is read-only here” does not mean that nothing can be changed: the browser of a signed-in person can. Who must not
change anything needs a read-only account in the product. A product version Reach does not know yet is used in the browser, and
Native API says that this build is not approved; an operator approves it ([REACH_OPERATIONS](REACH_OPERATIONS.md)). An answer
never claims to be complete when a page, a time range or a list of customers was cut: it says what is missing and how to go on.
Query Preview reads at most 7 days, up to 8 indexes and offsets up to 100,000; lists of Cases and Alerts at most 31 days at a time.

## Remote Desktop

| Limit | What happens, and what to do | Source |
|---|---|---|
| 1024 desktops registered in the portal | Refused with the number | `reach-core/src/desktop/registry.rs LIMIT` |
| 64 networks | Put several into one | `reach-core/src/desktop/networks.rs LIMIT` |
| A desktop unused for 5 minutes ends, and any after 60 minutes (`rdp.idle_ms`, `rdp.lifetime_ms`, up to 24 hours) | The person signs in to Windows again: a Windows password is never kept | |
| 2 failed Windows sign-ins of one account within 30 minutes | Reach sends no further password for it until the time it shows. Domain controllers lock accounts after a few more, and Windows cannot tell Reach how many are left. An account is counted over all desktops and people | `reach-core/src/desktop/policy.rs DEFAULT_FAILURES` |
| 12 Windows sign-ins per person and hour | The page says when the next one is possible | `reach-core/src/desktop/policy.rs DEFAULT_MEMBER_SUBMISSIONS` |
| 512 characters of text in one action | The text is typed up to there and the answer says how far. Read the screen, then go on | `reach-core/src/desktop/control.rs MAX_TEXT_CODE_POINTS` |
| 512 MiB of memory per desktop worker | That desktop ends and says so; others go on | `reach-core/src/desktop/budget.rs MEMORY_BYTES / 1024 / 1024` |

These protect Windows accounts and the server; an operator can change the sign-in policy per desktop (`rdp.auth_policy`). A page
for it does not exist on purpose: loosening it can lock people out of their company's network.

## Files and evidence

| Limit | What happens, and what to do | Source |
|---|---|---|
| 320 MiB for a file, 384 MiB per browser | The download is refused and the reason named. Others that run go on | |
| 96 files a browser keeps at a time | The oldest one that was read gives way. One that nobody read is not deleted for a new one without telling | |
| 32 kept files, 512 MiB per person, for 24 hours | Keeping another one is refused aloud, or makes room from files that were read. The page shows until when each is kept | `reach-artifact/src/store.rs MAX_EVIDENCE_ITEMS` |
| 4 GiB of kept files on the server | The same, for everybody together | `reach-core/src/evidence.rs VAULT_BYTES / 1024 / 1024 / 1024` |

“Downloaded” means that Reach has the file. Whether ChatGPT or Claude has it is a second step: the client fetches it, and its
answer says how many bytes arrived.

## The server

| Limit | What happens, and what to do | Source |
|---|---|---|
| 50 backups | The next one by hand is refused until one is deleted. Turn on deleting by age in Retention: it always keeps the newest | `reach-core/src/platform.rs BACKUPS` |
| Deleting by age is off at first | Nothing an administrator did not ask for is deleted. System Health tells when backups or the audit pile up | |
| 5 or 10 people who work at the same time need the sizes of [REACH_OPERATIONS](REACH_OPERATIONS.md#2-hardware) | People wait, and see that they wait and why. Capacity in Administration shows who waits | |

- **Restart.** An update waits up to 150 seconds for calls under way, saves the sign-ins of browsers, and stops when somebody
  works at a desktop. A restart by the operating system or by hand does not ask: turn automatic restarts of services off for
  `reach-core.service` (`needrestart`, unattended upgrades) and restart it after a look at System Health. After any restart a call
  that was cut off is reported as unknown and is never sent again by itself.
- **Another address of Reach.** AI clients keep the address they were given and have to be connected again. A new address is on
  trial for five minutes and goes back by itself when nobody keeps it.
- **Alerts** go to one webhook, at most one per kind and hour, tried three times. Reach cannot report its own death: watch
  `https://<address>/health` from another machine. The support file holds health, settings and the last 100 audit entries, and never
  pages, files or registered applications.
- **The key of the state** (`session-state.key`) opens saved sign-ins, second factors and the record of changes. Without it the
  state is lost; a sealed backup file holds it. It is not replaced while the server runs: a recovery from a backup file makes a new
  one, and everybody is let in anew ([how](REACH_OPERATIONS.md#6-encryption-key-management)).
- **An earlier version** is not put over a newer one. A rollback after an update brings back the version before and the state of
  that moment, and never people, access or networks that were taken away since. Where the version before would not honour a
  restriction that was set since, the update is not taken back; the way on is a newer version.

## What needs a restart

Administration changes take effect while Reach runs. Operation stores only the choices an administrator made.
Clearing a choice uses the installation setting, then the built-in default. Editing the installation file itself
requires a restart except where the table says SIGHUP. A lower count leaves existing sessions open.

| Setting | When and why |
|---|---|
| `listen`, `origin` | Restart to bind the listener and construct the trusted public origin, OAuth issuer and browser checks. Use Network for a managed address change. |
| `state_dir`, `state_startup`, `state_key_file` | Restart to lock the store, check its history and derive the keys for sealed data. Changing a key alone cannot move a store. |
| `members_file` | Restart to change the path. SIGHUP rereads members, application policy and the optional desktop list at the current path. |
| `node`, `worker_script`, `worker_manifest_sha256`, `PLAYWRIGHT_BROWSERS_PATH` | Restart to verify the installed browser program and packages and construct the worker launcher. |
| `openssl`, `client_metadata` | Restart to build the certificate probe and the OAuth metadata resolver with their program paths and trust rules. |
| `owner` | Restart to install or remove the owner routes and load the secret, account, target and pin. |
| `edge` | Restart to select the management socket and origin file. The edge service manages addresses and certificates live. |
| `redirects` | Restart to rebuild the OAuth callback allow-list used throughout authorization. |
| `network` | Restart to change the installation policy used to seed application access. Use Application access to change networks, names and pins live. |
| `headed` | Restart to change how browser processes launch. |
| `work_binding`, `work_audit` | Restart to change how the router assigns calls to Work and records them. |
| `native_reads` | Restart to enable the Native read implementation and its worker bindings. |
| `native_builds_file`, `native_write_tenants`, `native_change_actions` | Restart to change the builds path. SIGHUP reads its contents and the write permissions again. |
| `native_dormant` | Test builds only. The fixture selects inactive Native operations at startup. |
| `max_workers`, `member_workers`, `member_contexts`, `rdp.capacity`, `rdp.member_capacity` | Startup seeds for the scheduler. Use Capacity to change the stored worker policy live. |
| `ISOC_BROWSER_WORKER_MAX`, `ISOC_BROWSER_WORKER_MAX_FDS`, `ISOC_BROWSER_WORKER_RETRY_AFTER_S` | Restart to read the scheduler environment and calculate resource budgets. |
| `idle_ms`, `work_idle_ms`, `work_sessions`, `member_sites`, `max_grants_per_member`, `native_uncertain_per_person` | Change live under Operation, Work and browsers. |
| `session_state` | Change `max_age_ms` in Operation. Restart to set the periodic save interval `periodic_ms` used by the browser save loop. |
| `rdp` | Restart to verify the worker program and digest and prepare its private directory. Operation changes availability, idle time, lifetime and sign-in protection live. File overrides under `rdp.auth_policy.targets` use aliases. |
| `RUNTIME_DIRECTORY` | The service manager supplies the directory for restart status when starting Core. |

## Not part of this version

| | Now | Decision |
|---|---|---|
| Desktops behind an RD Connection Broker that redirects | The session ends with that reason. Register the computer itself | Direct connections only, with TLS and NLA. Tests with a broker: NOT_RUN |
| RemoteApp, sound, microphone, several monitors, files over RDP | Not there, and nothing offers it | Out of scope of the first release. Files go through the browser |
| Security keys (FIDO2), client certificates, Kerberos, extensions of the browser | The browser runs on the server, so a key in the person's computer cannot be used. Such a sign-in fails on the page of the application | UNVERIFIED per product. Use an account with a password and a code, or a passcode the application offers instead |
| Pages that refuse a browser on a server, or need a camera, printing or a local program | The page's own message is shown | Reach does not disguise its browser |
| Two servers for one Reach | One server | Out of scope. Recovery is a new server from a backup file |
