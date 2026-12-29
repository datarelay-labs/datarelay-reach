# Foundation rework before the first release (WP1–WP7)

Owner directive of 2026-12-29. This page is the one ledger, the design and the acceptance criteria of that work. [ROADMAP](ROADMAP.md) points here; [TEST_PLAN](TEST_PLAN.md) and the journey plan carry the checks. It starts from `bdf54e8` (PR #133).

**Status words.** `CONFIRMED`: read in the source of `bdf54e8`. `CHECK`: stated by an audit, not confirmed here yet. `BUILT`: implemented, with its focused tests. `PROVEN`: shown on the pinned candidate at the level its criterion names. Nothing is `PROVEN` because it is `BUILT`.

**Kinds.** `DEFECT` is to be repaired. `LIMIT` is a protection that stays, and has to be visible. `OUT` is outside the product. `LIVE` needs a real product, person or machine.

## 1. What the owner decided

- No released user exists. Earlier unreleased formats, invitations, the Node gateway migration and unconditional rollback need not be kept. The accounts, data and access now in use on dev are not deleted or changed on the way.
- Browser, Native API, RDP, Administration, ChatGPT and Claude access and the isolation of people stay. Target RBAC, authentication and the safety boundaries stay.
- Out of scope: running other products on the same machine, shared hardware sizing, high availability, RDP audio, several monitors, RemoteApp.
- Merging to main, production, release and changes to real data, ATH or webhooks need the owner.

## 2. State model

Six things that were partly one. Each has its own life, and ending one ends only what depends on it.

| Thing | Key | Ends by | Never ended by |
|---|---|---|---|
| Portal session | person, browser | sign-out, password or MFA change, disabling | an AI connection, a Work |
| AI connection | person, client | revocation, expiry, disabling | a portal sign-out |
| Provider sign-in | person, site | sign-out at the target, expiry there, removal of the site | closing a Work, another Work's failure |
| Work | person, connection, id | close, expiry, revocation of its connection | another Work |
| Engine binding | Work, site, engine | its Work, its provider sign-in, withdrawal of the engine | a binding of another Work |
| Capability | person, engine, target | an administrator | the state of a session |

**Provider sign-in** has the states `none`, `awaiting_person`, `with_person`, `saving`, `saved`, `save_failed`, `expired`, `refused`. *Handed back* and *saved* are two facts: an answer says `saved` only after the write was read back. `save_failed` keeps the live session usable, says so, and is tried again.

**Engine binding** has `off`, `not_offered`, `sign_in_due`, `preparing`, `ready`, `refused`, `failed`, `unknown`, `timed_out`. A sum over Works is its own value (`counts` for each state). It is never the best one of them.

**A changed setting** has `desired`, `active` and one of `pending`, `applying`, `verified`, `restoring`, `restored`, `failed`, `restore_failed`, each with the generation it belongs to. `verified` and `restored` are written after the running service was asked, never from the content of a file.

## 3. Boundaries of permission

1. An engine is a permission of its own. Browser tools need Browser, Native operations need Native API, desktops need RDP.
2. **Signing in is not browsing.** Whoever has Browser *or* Native API for a DP may open its sign-in page, sign in and hand back. The worker that serves this for a person without Browser is opened for the purpose `provider_sign_in`. It shows its viewer only while a sign-in is due, and no page tool reaches it.
3. A Native request is answered by the Native API or refused with the reason. It is never answered by the browser. What the Browser does is allowed or denied by the target's own RBAC, and no text of the product calls the product read-only while the Browser can write.
4. A permission that is withdrawn ends what rests on it at once, and nothing else.
5. No setting widens access silently. State that cannot be read stops the change and keeps what is in force. It is never replaced by the content of a file.

## 4. Capacity contract

One policy with a generation is kept in the state and changed in Administration without a restart. Configuration values are only its first content.

- **Classes.** `browser`, `desktop`. Each has a floor that the other cannot take and may borrow what is free above it. `floor(browser) + floor(desktop) <= total`.
- **Fair share.** A person's share is `max(1, free-for-class / people who hold or wait)`. While nobody waits, a person may go above it up to the personal limit. While somebody waits, whoever is above the share gets nothing new. Work that runs is never ended to make room.
- **Waiting.** What does not fit waits in a line, one line for a class, served in turn by person and not by request. A person has a bounded number of places. An answer after the wait is over is `CAPACITY_WAIT` with the reason, the place and `retry_after_s`; cancelling a call leaves the line.
- **Reasons** are `class_full`, `over_share`, `personal_limit`, `memory`, `memory_pressure`, `files`, `cpu`, `usage_unavailable`. The person, the AI and Administration get the same word.
- **Registered is not active.** Accounts, sites, desktops and networks are limited by what the store is measured to carry. What runs at once is limited by the policy.
- **Connections.** Requests that nobody has approved have a pool of their own and never use a place of a person. The number for the server follows the number of accounts times the personal limit.
- **Password hashing** has a bounded line, in turn by source, with a time limit that answers "busy" and does not hold a thread for ever. A person who confirms a password in a session is not behind a flood of strangers.
- **Target for the first release:** 100 accounts with three AI clients each, ten people at work at once with mixed Browser, Native and RDP Work. The measured supported range is published with the machine it was measured on.

## 5. Files and input

- One table of limits (`limits` in the gateway) makes the schema, the HTTP body limit, the check in the store and the documents. A test builds the largest call the schema allows and sends it over HTTP.
- An upload is `offset`, `sha256` of the chunk, `total` and `sha256` of the file. Sending a chunk again is harmless; a file exists only when size and digest are right. An answer names the next offset, so a transfer goes on after an interruption.
- A result and its original are two answers: `original: held | not_obtained(reason) | expired`.
- Text input answers with what was read back: `confirmed`, `differs(at)`, `unreadable`. A partly entered text is never `OK`, and is not sent again by itself.

## 6. The record of changes sent to products (WP4)

The danger is one: a request that was sent once is sent again. A record for ever was the way to exclude it. The way now has two parts.

1. **Every request id carries when it was made** and a MAC of this installation. The store has a **floor**. A request from before the floor, from another installation or with a wrong MAC is refused before anything is looked up. The floor only rises.
2. **Active and past are apart.** Active are the unfinished and uncertain changes and the finished ones younger than the window. Finished ones older than the window go into sealed, chained archive segments, which no call reads. After a segment is written and read back, the floor rises over it. Its content may then be kept, moved away or deleted by retention, because the floor protects what the record protected.

An uncertain change (`dispatched`, no readback) never becomes past by age. It stays, blocks its own target and is shown to an administrator until it is settled. A person has a bounded number of uncertain changes, so one person cannot fill the active part. The number of changes over the life of an installation has no limit.

Clock: the floor compares with the largest time the store has seen, never with a clock that went back.

## 7. Backup and recovery (WP5)

- **Format 2** is a stream: header, Argon2id parameters, chunks with authenticated position and an authenticated end. It takes and gives any size with bounded memory. The old format is not read.
- **Content.** Accounts, groups, engines, registered sites, desktops, networks, pins, policies, capacity, retention, alerts settings, the active record of changes with its floor, revocations, saved sign-ins, the state key, the address settings and its certificate with key. Keys are wrapped by the passphrase. **Not in it, and said so:** evidence files, archive segments unless chosen, the audit unless chosen. The list a person sees is made from the same table the code uses.
- **Same installation.** The present state wins wherever access shrank: deleted accounts, sites and desktops stay deleted, networks are the intersection, pins and engines are the present ones, and the record of changes is always the present one. A backup from before the last change can therefore be restored.
- **New machine** (`reach-core recover`, only into an empty state). The floor rises to the time of recovery, so no old request runs again. Uncertain changes stay uncertain. AI connections, portal sessions and Works do not come back. Because revocations after the backup cannot be known, every account but the recovering administrator waits for one review ("Recovery review"), which lists people, engines, desktops, networks and pins with what they open. Saved sign-ins stay sealed until their person is released.
- **MFA** state is part of an account. A recovery that lacks it refuses the account; it never drops the second factor.
- Alerts for no backup, failed backup, low disk and an export that was never taken away. *Made*, *checked*, *exported* and *restored in a trial* are four facts with four times.

## 8. Settings that apply while running (WP6)

- Networks and approved certificates of web applications and DPs get the form the desktops have: one value with a generation, replaced as a whole, asked by registration, address decision and proxy. Taking one away ends the connections that rest on it and nothing else. The present policy is taken over unchanged. **Only the way it is administered changes, not what is allowed.**
- The file is read once to begin with. If the state cannot be read, the last good value stays in force, changes are refused, and health says `policy_unreadable`. A start without a readable policy allows no desktop.
- The address service writes `restoring` before it acts, asks the running web server and Core at the former address and only then writes `restored`. When that fails it is `restore_failed`, is tried again and raises an alert.

## 9. Product, time and installation (WP7)

- The effective zone of a browser is the person's zone, else the zone of the server setting, else UTC. It is passed at every start, read back from the page and named in answers. `Asia/Seoul` as a value in the code goes. Native times stay UTC with the zone beside them.
- The release bundle holds Core, worker, desktop worker, portal, address service, a pinned Browser runtime and Node with a manifest of digests. `install.sh` has `preflight`, `install`, `upgrade`, `recover`, `remove`. Nothing is built on the customer's machine, and no Docker is used.

## 10. Ledger

| ID | Finding | Evidence in `bdf54e8` | Kind | State |
|---|---|---|---|---|
| FW-101 | A person with Native API only sees its tools and cannot sign in | `runtime.rs` `tool_enabled`, dispatch `ROUTE_UNAVAILABLE`; `workers.rs` `open`; `site_ticket.rs`; `lib.rs` `MemberViewer`; three routes in `member/console.rs` | DEFECT | BUILT |
| FW-102 | A sign-in, its saving and the return of control are not separate facts for every caller | `session_saved`, S-4, S-9 of the audit of 12-24 | DEFECT | BUILT |
| FW-103 | Sign-ins of several Works for one site at the same time | S-9 repaired in part | DEFECT | BUILT |
| FW-104 | Words that promise read-only while the Browser writes | documents and tool texts | DEFECT | BUILT: no such text in the portal, the tools or the product pages (searched 2026-12-29) |
| FW-201 | `member_workers` can only raise a sum of other limits, so the set value is not the limit | `lib.rs` `with_member_workers(max(contexts + works))` | DEFECT | BUILT |
| FW-202 | Browser and RDP use one budget without a floor; desktops are not counted for the person | `reach-scheduler` `admit_additional`, `refusal_for` | DEFECT | BUILT |
| FW-203 | No fairness and no line: first come takes all | `reach-scheduler` `refusal_for` | DEFECT | BUILT |
| FW-204 | 40 connections for the server by default, 200 at most, eight for a person | `config.rs`, `oauth/provider.rs` `MAX_GRANTS` | DEFECT | BUILT |
| FW-205 | Four hashing slots for everybody, waiting without end or order, one thread each | `accounts.rs` `Slots` | DEFECT | BUILT |
| FW-206 | Registered desktops of the file at most 16; accounts at most 256 | `desktop.rs`, `accounts.rs` | DEFECT / LIMIT | BUILT |
| FW-207 | Client metadata: eight fetches, 128 kept, for everybody | `client_metadata.rs` | LIMIT | BUILT |
| FW-208 | Capacity cannot be seen or changed in full in Administration | `administration`, `platform.rs` | DEFECT | BUILT |
| FW-209 | The store refuses more than 32 connections and 64 clients, below the default of 40: the 33rd AI client of a server cannot be saved | `reach-state` `legacy.rs` `grant_snapshot` | DEFECT | BUILT |
| FW-301 | `file_put` declares 512 KiB, the Core refuses a body above 64 KiB, and so does the web server before it | `runtime.rs` `file_staging: false`, `mcp.rs` `NORMAL_BODY`, `reach-edge` `render.rs` and `nginx.example.conf` `client_max_body_size 64k` | DEFECT | BUILT |
| FW-302 | An original that was not obtained can read like success | download, export and capture answers | DEFECT | BUILT |
| FW-303 | Desktop text 512 characters, browser text another limit, documents a third | `desktop/control.rs` `MAX_TEXT_CODE_POINTS` | DEFECT | BUILT: 10,000 characters for both; an entry that stops says how much is there |
| FW-304 | PWA, service workers, QUIC, RDS Broker, RDP file transfer | `serviceWorkers: "block"` | OUT | named in [LIMITS](LIMITS.md) |
| FW-401 | New Native writes stop at 64 MiB, 100,000 records or 32,768 workflows | `native_intent.rs` | DEFECT | BUILT |
| FW-402 | Every read of the record walks all of it | `visit_history`, `history_percent` | DEFECT | BUILT |
| FW-501 | A portable backup ends at 32 MiB while the record may have 64 MiB; all of it in memory | `parcel.rs` `LIMIT / 2` | DEFECT | BUILT |
| FW-502 | Restore only with an identical record of changes | `reach-state` `restore_backup_carrying` | DEFECT | BUILT |
| FW-503 | The state key is in no backup, so a new machine cannot open what comes back | `ADMINISTRATION.md`, `migrate.rs` | DEFECT | BUILT |
| FW-504 | Deleted desktops, smaller networks and changed pins come back with a restore | `migrate.rs` `keep_what_was_ended` has no `desktops` | DEFECT | BUILT |
| FW-505 | Recovery was shown on the same machine only | history | LIVE | NOT_RUN: [INSTALLATION_VM_TEST](INSTALLATION_VM_TEST.md) needs an approved new VM |
| FW-506 | Ways to lose MFA without a word | `member/mfa.rs`, restore, rollback | DEFECT | BUILT |
| FW-601 | An unreadable state lets a reload put the networks of the file in force | `desktop/registry.rs` `adopt` (`ok()`, `is_some_and`) | DEFECT | BUILT |
| FW-602 | `restored` is written before the web server is reloaded and asked | `reach-edge` `go_back` | DEFECT | BUILT |
| FW-603 | Networks and pins for web and DP need a file and a restart | `config.rs` `dp`, `DECISIONS.md` | DEFECT | BUILT: Application access |
| FW-701 | Over several Works the state of the Native API puts a verified one before one that is refused or not approved | `member/console/connection.rs` (`REQUIRED`, `CONNECTED`, then everything else); `workers.rs` `portal_native_state` said the same and had no caller | DEFECT | BUILT |
| FW-702 | The zone of the browser is a constant; the Core never sends one | `browser_binding.mjs` `timezoneId="Asia/Seoul"`, `workers.rs` `launch` | DEFECT | BUILT |
| FW-703 | Effect of a change of role, group, MFA or password on open sessions is not shown before | `api.rs` `preview` | DEFECT | BUILT |
| FW-704 | Installation is a build from source on a development server | `deploy-core.sh` | DEFECT | BUILT: `poc/reach-core/release`, [INSTALLATION](INSTALLATION.md); a new VM is FW-505 |
| FW-801 | The journey generator does not read the Admin JSON API and drops pages with a hyphen | `reach_user_journey_plan.py`: `"([a-z]+)"` in `TASKS`, `api.rs` not in its sources | DEFECT | BUILT |
| FW-802 | A measurement above its limit can pass | bench reports, `reach_user_journey_run.py` takes a PASS without the number | DEFECT | BUILT |
| FW-803 | The result of some gates reads as coverage of all | summary of the runner | DEFECT | BUILT |
| FW-804 | Declared, enabled and proven tools are not told apart | plan surfaces | DEFECT | BUILT |
| FW-805 | Browser tests that pass on a second run | `target_locate` (`nat28e`, `projection_failed`) and `big_table` (its second run, `lookup_deadline`; other builds ran beside it, load 15 to 19). Both are limits of two seconds by the wall clock on a machine that has no processor free. `bdf54e8` is not counted as passed | DEFECT | BUILT: on a busy machine the product answers that the page is still at work or that the search ran out of time, and says so. The tests now ask again as a client does, and still fail on any other answer; the limits are as they were |

The findings of the audits of 2026-12-24 (F, N, G, S, B, R, D) are settled in the tracker of that audit, with `55e6c24` and later. What was left open there and belongs here: F-07 (event search as a public tool) is the owner's decision; R-02 (reconnecting a desktop) would keep a Windows password and is not done; R-03, N-32 and F-08 are `LIVE`.

## 11. Acceptance

| WP | Shown by |
|---|---|
| 1 | A person with Native API only signs in to a DP, reads, outlives the expiry, signs in again, and is refused every page tool. Two Works and two people sign in to one site at once; no other Work is reset |
| 2 | One person asks for everything; nine others still start in turn. Desktops start while browsers fill their part, and the other way round. Changing the policy ends nothing. 100 accounts with 300 connections, a flood of unapproved requests beside them |
| 3 | The largest declared chunk over real HTTP, a cut transfer that goes on, a wrong digest, 64 MiB; Korean, line breaks and 10,000 characters read back in Browser and RDP |
| 4 | One test: more than the former maximum, many people, uncertain changes, a killed Core at each step, a restart, a restore, a new machine. No request is sent twice, and new ones are accepted at the end |
| 5 | The largest normal state through a stream with bounded memory; every access that shrank stays so; recovery on an empty machine. On the **approved new VM** for `PROVEN` |
| 6 | Every change with open Browser, Native, MCP and RDP Work and one Core process; the state made unreadable; the web server that refuses the reload on the way back |
| 7 | Two Works with different states; Seoul, New York at both changes of the clock, Kathmandu, a day boundary; installation, upgrade, recovery and removal on a new test VM |

Order: checks (FW-801 to FW-804) first, then WP3 to WP7 defects that stand alone, the capacity and sign-in work, then the record and recovery, then the bundle. Each package has its focused tests. The full regression and required CI run once on the pinned candidate.
