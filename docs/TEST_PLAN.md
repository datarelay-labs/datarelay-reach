# DataRelay Reach — Verification and acceptance plan — Rev20

Authority: the normative definition of cases, metrics and evidence. P5_ACCEPTANCE is only the run sheet for Stage A and does not redefine anything. Use .engineering/tests.yaml for affected deterministic regressions and the canonical Engineering System gates. Fixtures prove only the tested implementation behavior; real browser and real client acceptance is separate. Scope and order are in ROADMAP; the design under test is in DESIGN.

## Work session isolation acceptance — O-22 (P0)

Contract: WORK_SESSION_CONTRACT. Real verification is read-only on an approved PoC-APAC tenant with Reach Chat and AI-SOC Analyst Chat as two distinct work sessions; the directive is not approval for any new write. Mock and fixture tests alone never complete an item. Status words: IMPLEMENTED (in source), L1 (unit or fake-plane test passed), L2 (Chromium fixture), L3 (real chats, real site).

| # | Case | Required result | Status |
|---|---|---|---|
| W1 | Two work sessions, different tenants, concurrent | 0 mixing of tenant, case, alert, search state | L2 (two works, two tenants, cookie and storage, switch in one leaves the other); L3 NOT RUN |
| W2 | Same tenant, different cases | 0 mixing | L3 NOT RUN |
| W3 | Concurrent Threat Hunting, independent query and time range | Each keeps its own | L3 NOT RUN |
| W4 | Navigation in one work session | The others' URL, page and state unchanged | L2 (a work switches tenant, the other's page unmoved); L3 NOT RUN |
| W5 | A DOM reference, page id or artifact of work A used in B | Rejected clearly, never resolved against B's page | L1 for artifact URI and plane scoping; L2 (real Chromium: another work's page id, reference and revision, artifact id and URI, a second connection, an unknown and a malformed id are refused and the work that owns them is unmoved) |
| W6 | `work_close` of one | The others stay open and signed in | L1 (plane close); L2 (the others stay open and unmoved, the closed id answers closed, its browser is gone) |
| W7 | MCP reconnect on the same connection | The same work session and browser | L2 (new MCP session and refreshed token: same work sessions, same page); L3 with real ChatGPT and Claude clients NOT RUN |
| W8 | Core or worker restart | No mixing; generation moves; browsers reopen from the saved sign-in | L1 (registry); L2 (Core restart: old access token refused, grant refreshes, work sessions listed, old pages not found and never another work's, both reopen from the saved sign-in and are independent); real-site restart NOT RUN |
| W9 | Auth refresh and restore | Existing policy kept; older snapshot never overwrites a newer one | L1 (ordering); L2 (two works ending together leave one whole saved sign-in, three restores consistent); real refresh and real-site races NOT RUN |
| W10 | Screenshot and artifact provenance | 0 mixing; URI and answer carry the work session | L1 (stamping, URI parse); L2 (capture of work A is listed only in A, not fetched in B, its URI names A and another connection cannot read it); L3 NOT RUN |
| W11 | 2, 5 and 10 work sessions of one member | Independent; compare CPU, PSS, p50/p95, success rate, context count and reclaim after close with the existing baseline | L2 functional (2, 5, 10 open at once, each its own tenant, all closed and reclaimed to 0 browsers) and L2 same-condition benchmark against the baseline Core c0d52b2 (section "O-22 same-condition benchmark" below: no difference in per-call latency, PSS per browser, CPU or success; the Core process is 9 MB larger, not attributed). Real tenant NOT RUN |
| W12 | Native API tenant mismatch | Blocked by the plugin using the Scope interface | Interface and migration conditions in NATIVE_API_WORK_SESSION_INTEGRATION; depends on PR #98; NOT RUN |
| W13 | RBAC and Credential Isolation | No regression: full existing suites unchanged and green | L1 in progress (full workspace gate on the exact candidate pending) |

Also L2 (fixture, real Chromium and real Gateway, `tests/work_sessions.rs`): a member at `member_contexts` is refused a further browser by name and none of its open browsers is closed for it; `work_binding: "required"` refuses a browser, page, artifact or site call that names no work session with `work_session_required` and creates no default; one tenant selected in the fixture does not follow into another work after both are open (the new work starts from the saved sign-in copy and shares nothing afterwards). Public Browser (two work sessions of one person, real public network, `work_sessions_of_one_person_keep_their_own_public_browsers_and_pages`): each has its own browser and public context, a page id of one is refused in the other, closing one leaves the other. Not covered by L2: RDP/desktop (a desktop target is the member's, not one job's, and is not work-scoped by the contract), a live tenant.

Server-side evidence required on the real site (read-only, WS3): whether a restored sign-in shares the server session; where tenant selection lives (cookie, storage, server session, account); tenant consistency after reload and in API responses; token refresh races; effect of `work_close` versus a real site sign-out; concurrent save and restore of the saved sign-in. An unavoidable site-side limit is recorded with its evidence and the supported alternative; the auth policy is never bypassed and credential isolation is never weakened.

Incident reference (2026-12-17 KST): `page_busy` at 10:10:24, 10:11:11, 10:11:35 and 10:16:09 on one site, page and session, and repeated `scan_deadline` of about 8.25 s with the main frame unresponsive. The `scan_deadline` events are a separate symptom (an unresponsive renderer) and are not assumed to be contention; per-chat attribution is unproven.

### Live run sequence for WS5

All live rows below remain NOT RUN on the delegated candidate. Use the [rollout contract](WORK_BINDING_ROLLOUT.md) for V1–V8 and the W table above for the acceptance criteria. Record SHA, client, UTC window, approved test aliases, connection and work prefixes, outcome and sanitized evidence per step. Keep original sensitive material on the approved system.

1. For each real client, open two chats (V1), record every tool argument and reply stamp throughout (V2), then check saved sign-in reuse with independent browsers (V7). Record whether the grants differ. Compare different tenants (W1), distinct cases on one tenant (W2), independent hunting filters and time windows (W3), and navigation/reload without moving the other page (W4). Read back actual tenant, Alerts and Cases after each transition. Do not mutate customer data.
2. Check cross-job page, reference and artifact denial (V5/W5), screenshot provenance, own retrieval and hash agreement (W10). Distinguish a foreign grant from a wrong identifier owned by the same grant. Verify the missing argument refusal with no effect (V8). Reconnect and refresh (V3/V4, W7/W9), close one job and verify the survivor (V6/W6). Reconcile each client record against its journal window, including intentional refusals.
3. Measure one member with 2/5/10 jobs (W11) separately from 2/5/10 invited members. Record counts, failures, CPU, PSS, RSS, descriptors, open/operation latency percentiles and reclaim. After test jobs end, only in an authorized quiet window, check restart fencing and restore (W8/W9). No restart with a person connected. W12 requires the native lane and verified tenant mismatch refusal. W13 requires current RBAC and credential suites. Neither is implied by browser isolation.

### Independent quality checks (2026-12-18)

At `8033822` [PR CI](https://github.com/datarelay-labs/datarelay-reach/actions/runs/50209902549) passed affected tests, adoption and reconciliation. The separate target workflow failed at startup. UB01 did not recur in that run. Keep the no-op assertion and its outcome facts unchanged until reproduced. The work registry tests cover principal ownership, idle expiry, tombstones, member revocation and restart generation. Restore stops at the configured global grant ceiling, so lowering it may strand existing connections. No per-member eviction policy is assumed. Compare Core anonymous PSS and descriptor counts during work and after close separately from Chromium. A worker-only soak cannot diagnose Core memory.

## O-22 operations findings (2026-12-17, read-only investigation of the dev host and the repository)

| Item | Finding |
|---|---|
| 24 h soak interrupted | NOT a leak, memory or process defect. At 06:18:15 UTC `unattended-upgrade` (apt-daily-upgrade; packages listed from 06:16:19, dpkg upgrades 06:18 to 06:19) stopped and restarted `drlink-ai-agent.service`, `drlink-lifecycle` and `drlink-client`. The soak had been started from a session of that service, so it lived in the service's cgroup (`KillMode=control-group`, `Restart=always`) and the stop ended it together with the five workers of run 81. Evidence: run 80 ended 06:09:37 UTC (18 h 44 min after the 11:25 start); run 81 left only its start record; `series.csv` ends 06:17:59; the `running` marker is the stale one of run 81; no OOM or kernel kill in dmesg or the journal; the Core (pid 251146) was untouched. The soak is not passed and not complete (about 18.9 of 24 h). Criteria unchanged (ARCH-10: 24 h, 5 members, no memory, FD or process leak, 0 abnormal session ends). |
| Measured part of the interrupted run | 80 complete runs of the 5-member by 100-round worker bench (11:25 UTC to 06:09 UTC next day, about 18.7 h), 160,000 calls, 0 errors, 0 processes lost from the bench tree, from `worker-5x100-N/worker-bench.json`. Per-run values, median with minimum to maximum: navigate p50 767 ms (749 to 843), p95 868 ms (844 to 1,365), p99 937 ms (899 to 1,492); observe_compact p95 332 ms (297 to 679); observe_interactive p95 633 ms (575 to 1,322); average CPU 1.92 cores (1.83 to 2.02); peak PSS 2.33 GiB (2.03 to 2.50); peak process count 41 in every run; peak descriptors 1,021 to 1,029. First 20 runs against last 20 runs show no drift: navigate p95 887 against 859 ms, interactive p95 650 against 622 ms, peak PSS 2.32 against 2.34 GiB, 1.91 cores in both. The three slowest runs (p95 1.15 to 1.36 s) are runs 1 to 3, which share the window of the c0d52b2 release build and upgrade on this host; load interference is the likely reason and is not proven. The host-wide sampler `series.csv` (it counts every process on the host, external member sessions and builds included): idle Core RSS 29 to 40 MB, flat at 40 MB for the last samples, idle descriptors 11 (peak 105 inside external sessions, back to 11), bench-tree RSS 3.2 to 6.8 GB with peaks only in external-session windows, and no profile directory of a Core session left after any session ended. 14 of the 80 runs exited 1, all by the leftover false positive (0 of 2000 calls failed in each). The Core service was upgraded to c0d52b2 at 11:53 to 11:54 UTC, 29 minutes into the run (its start time is 11:54:34); the bench starts its own workers and does not call the Core service, so the runs are not affected, but this interval is not a clean one. This is a measurement of an interrupted run, not a pass of ARCH-10. |
| Run 79 leftovers | Run 79 exited 1 with 0 of 2000 calls failing because two profile directories and some processes were new on the host. They belong to a real member session that the Core served on site 98a63b5f (restored 05:41:32 UTC, hand-back 05:47:18, saves until 05:57:32 in the Core journal), which overlaps the run's window. Cause: the benchmark counted every new Chromium process and every new profile directory on the host as its own leftover (the false positive already recorded as OPS-WP3-02 and in `dev-events.log` CHECK-1 and CHECK-2; 13 of the first 75 runs). Fixed in the harness (d02b987): leftovers are the profile directories that a process of the run's own tree worked in and the processes of that tree still alive; anything else that is new is printed on stderr and not counted. A unit test shows that nine foreign Chromium processes (this host's L2 runs) and a foreign profile directory no longer fail a run, and a real two-member smoke run reports `own profile directories seen 2, left 0`. Not exercised: an injected leak of the run's own (only the attribution function is unit-tested). The host-wide sampler (`series.csv`: chromium, node, /dev/shm, /tmp, Core RSS and FD) is unchanged and still shows every process and directory on the host. |
| Soak restart | `reach-soak24h.service`, a transient systemd unit (`systemd-run`, `KillMode=control-group`, `RuntimeMaxSec=27h`; no Docker, no container), runs `/home/aella/scripts/soak24h-v2.sh 24 5 /home/aella/o22-soak` since 2026-12-17 09:47 UTC from a pinned worktree at 39f0469. A restart of another service no longer ends it; a reboot would, and is recorded. Output `/home/aella/reach-work/benchmarks/soak24h-20261217-0947/`. The dev service still runs c0d52b2 and is untouched. |
| CI `startup_failure` | Every `pull_request_target` run of `Engineering System` ends `startup_failure` with no jobs (100 of 100 recent runs on all branches, PR #98 included); the `pull_request` runs of the same commits succeed. The workflow file is identical on main and on the branch; its only `pull_request_target` job, `governance-floor`, calls `datarelay-labs/engineering-system/.github/workflows/governance-floor.yml@58c2aef219f30a3da8ab75a2f14b2578507d81f9`, a commit that is on that repository's main and whose file has not changed since 2026-10-01. That reusable workflow, unlike the other three it sits beside, also declares `on: pull_request_target`, and sets `permissions: contents: read`. The last success was 2026-12-02 19:58 UTC. The reason is shown only on the Actions run page; the log API answers 401 and the sandbox cannot reach the page, so the cause is NOT determined and it is a repository or organization matter for the Owner (workflow permissions or a policy on reusable workflows invoked from `pull_request_target`). No workaround was applied; exact-HEAD evidence uses the three `pull_request` jobs (affected-tests, adoption-compliance, enforcement-reconcile). Checked again in the final round and **ruled out** as the cause: (1) permissions: the caller grants `contents: read` and the called workflow asks for `contents: read` only, at its top level; (2) the called file exists at that SHA and has not changed since 2026-10-01; (3) both required inputs (`base_sha`, `head_sha`) are passed; (4) the other three reusable workflows of the same repository at the same SHA run on `pull_request` without trouble; (5) the run has no job, no check run and no annotation, `referenced_workflows` is empty and its `display_title` is the workflow's own name, not the pull request's title, which is how a run that GitHub rejected before creating any job looks. Hypothesis, **not verified**: the Actions policy of the organization or of `engineering-system` (allowed actions and reusable workflows, which can list workflow files one by one) changed after 2026-12-02 19:58 UTC and no longer admits `governance-floor.yml` while it still admits the other three. The Owner can confirm it on the run's own page, whose annotation names the cause, and under Settings, Actions, General. |
| CI `affected-tests` at 45005e8 | Failed once in scenario POC-BROWSER-POLICY-PR-001: `poc/browser/generic_browser.fixture.test.mjs` UB01, assertion `loading` (`true !== false`, line 1627) in the no-op click of a page just loaded. The commit changes only `docs/ROADMAP.md` and `docs/TEST_PLAN.md`; `poc/browser` is byte-identical to 39f0469, whose run 50024067389 passed `affected-tests` (429/426, 599, 65, 155 tests, 0 failures) and to the earlier green heads. A re-run of the failed job is not permitted for this token (403), so the cause is NOT proven: a timing dependence in UB01 (a page still loading when the action starts) is the working explanation, to be reproduced and fixed in the test or the product rather than retried. The next push gives the exact-HEAD result for the new head. |
| Completion notification failed | `tools/terminal_completion_notify.py` answered `OWNER_NOTIFICATION=RETRY_PENDING reason=identity` because the `--workstream` value had spaces; the identifier must match `^[A-Za-z0-9][A-Za-z0-9._-]{0,119}$`. It was a wrong argument, not a notification outage. The script also needs the checkout's HEAD to equal `--head`, `origin` to be the repository, and the trusted `/usr/lib/engineering-system/owner-notify` and `/usr/bin/sudo`. A second attempt with a valid identity ended `OWNER_NOTIFICATION=RETRY_PENDING reason=trusted_helper`: `/usr/lib/engineering-system/owner-notify` does not exist on dev-atlas (that directory holds only `trusted-owner-runtime-override-issuer`), so the script's own trust check (`trusted()`: a root-owned regular file in a root-owned directory, not group or world writable) fails before it calls sudo. Installing the helper and the sudoers entry for it is host provisioning and the Owner's; it was not created here, because a helper that the script trusts is part of the owner-notification trust boundary. The one attempt that AGENTS.md allows is spent and no notification went out. |
| Journal evidence for work sessions | The Core now writes `work_opened` and `work_closed` (connection and work session by their first 8 characters) and `work_binding ... how=refused_<reason>`; `tests/work_sessions.rs` `where_a_work_session_is_required...` asserts that they appear and that no line names a whole work session. Used by WORK_BINDING_ROLLOUT for the client verification. |

### WP-D five-member worker soak final

**PASS for the five-member worker run only. ARCH-10 FAIL for incomplete coverage.** The 1/5/10-member mixed Web and RDP matrix has not run. The earlier interrupted attempt remains separate. Source `39f0469`, dev-atlas, `/home/aella/reach-work/benchmarks/soak24h-20261217-0947/`. From 2026-12-17 09:47:22 to 2026-12-18 09:59:22 UTC (24 h 12 min), `soak.log` records 104 consecutive exits of 0 including run 4, then DONE. The unit deactivated successfully at 09:59:27. Zero restarts, no OOM event observed. No successor timer or user cron identified.

All 104 run logs and JSON reports agree on five members, 100 rounds and 2,000 calls each. Across 208,000 calls there were zero errors, lost processes or close errors. Each run saw five owned profiles and left zero profiles and processes. The unit cgroup disappeared. The remaining sampler exited separately. No Chromium remained. Host shared memory fell to 48 KiB of root-owned objects.

| Source and measure | Quarter medians in chronological order |
|---|---|
| Per-run peak RSS / PSS, MiB | 4371 / 2345 · 4412 / 2413 · 4429 / 2421 · 4467 / 2455 |
| Cgroup current / anonymous memory, MB | 1906 / 1806 · 2021 / 1914 · 1999 / 1892 · 1986.5 / 1877.5 |
| Cgroup processes / Chromium / FDs | 46 / 35 / 1054 in every quarter |
| Host-wide shared memory, MB | 53 · 20 · 21 · 21 |

The 1,410 cgroup samples span 10:19:12 to 09:59:03 UTC, missing the first 32 minutes. Peak RSS and PSS drifted upward, but the final run was 4377 / 2375 MiB, cgroup memory fell after the second quarter and each process tree was reclaimed. No accumulating leak was observed. The per-run peaks cover the initial sampling gap. Cgroup current memory is not RSS. The host-wide series includes unrelated builds, UB01 and L2 runs documented in `dev-events.log`, so it cannot establish worker ownership or Core stability.

## O-22 same-condition benchmark (L2 fixture, 2026-12-17, dev-atlas 8 vCPU, no soak running)

Method: the same driver (`tests/support/work_sessions_driver.mjs`, scenarios `members` and `concurrency`) and the same fixture site against two release builds of the Core, each built here with `cargo build --release`: the baseline c0d52b2 (the dev service's revision, which predates work sessions; the table uses a build made here from that commit; the deployed binary, measured the same way, gave the same figures within the run-to-run spread, for example Core PSS 17.6 MB and four-member operation p50 of 589, 650 and 781 ms) and the candidate (HEAD plus the touch-grain change below). The baseline has no work sessions, so N independent browsers there are N members, each with its own OAuth grant; a Core serves at most four grants (`EnrollmentConfig::max_grants`), so the baseline is measured at N = 2 and 4. The candidate is measured with N members (same shape) and with N work sessions of one member at N = 2, 5, 10. Three runs of each; calls are navigate to a tenant page, navigate to `/who` and an observe, concurrent across the N. PSS is summed over the browsers' process trees; CPU is their user plus system time. Success: every check of the scenario passed in every run (members 6/6, work sessions 8/8, zero failed calls).

| Condition (median of 3) | open p50 | op p50 | op p95 | PSS, browsers | CPU, browsers | Core PSS | reclaim after close |
|---|---|---|---|---|---|---|---|
| baseline, 2 members | 2.54 s | 331 ms | 1.64 s | 211 MB | 3.4 s | 17.6 MB | 0 browsers |
| candidate, 2 members | 2.59 s | 371 ms | 1.62 s | 212 MB | 3.5 s | 26.5 MB | 0 browsers |
| candidate, 2 work sessions | 5.4 s (restores the saved sign-in) | 266 ms | 1.54 s | 210 MB | 3.2 s | 26.7 MB | 0 browsers |
| baseline, 4 members | 3.18 s | 587 ms | 2.09 s | 361 MB | 7.1 s | 19.0 MB | 0 browsers |
| candidate, 4 members | 2.85 s | 626 ms | 2.13 s | 361 MB | 6.7 s | 27.8 MB | 0 browsers |
| candidate, 5 work sessions | 6.2 s | 487 ms | 2.06 s | 430 MB | 8.7 s | 28.0 MB | 0 browsers |
| candidate, 10 work sessions | 8.2 s (opens overlap 9.3x) | 786 ms | 2.49 s | 767 MB | 18.7 s | 30.1 MB | 0 browsers |

- Reopening a browser from the saved sign-in costs about 5.4 to 6.1 s on the baseline as well (2 members: 5.4 s; 4 members: 5.9 s), so the 5.4 s of an N = 2 work session open is the existing restore cost and not work session overhead. A first sign-in is 2.5 to 3.2 s.
- Per browser, PSS is about 90 MB (4 browsers) and 77 MB (10) and CPU about 1.7 to 1.9 s per browser over the run in both builds; N work sessions of one member cost the same per browser as N members.
- Found by this comparison and fixed at the root: every work-scoped call moved the work session's recorded last use with a durable StateStore commit (several fsyncs under the store's one transaction), so calls of all members queued behind one another. First candidate run, 4 members: op p50 651, 913 and 792 ms against 588, 609 and 609 ms on the baseline (about +30 %). `WorkRegistry` now records the last use at most once per grain (one hundredth of `work_idle_ms`, at most 60 s; unit test `a_work_session_used_again_within_the_grain_is_not_written_again`), and the three-run medians above are within the run-to-run spread of the baseline.
- Not explained: the Core process is about 9 MB larger (PSS 26.5 against 17.6 MB at two, 27.8 against 19.0 at four) and grows about 0.4 MB per additional work session (30.1 MB at ten). The only source commits between c0d52b2 and HEAD are the two work session commits; no attribution was made, and it is small against 77 to 90 MB per browser.
- Limits of this evidence: one fixture site on loopback; no real site, tenant or latency to one; the Core limit of four grants means members cannot be compared with the baseline beyond four browsers; the Core RSS growth over hours is the 24 h soak's question, not this one's.

## Post-soak concurrency and recovery (2026-12-18 UTC)

Synthetic L2 only, release build `c35fdc3` on dev-atlas (8 vCPU, load1 1.79 before build). The first sweep below ran serially after the soak. Members sign in cold with separate grants and sites. Jobs are one member's work sessions restoring the same saved sign-in. Member runs above four use `max_grants=20` and `max_workers=40`. The dev service has ten workers and was not used. Every row opened the expected browser count and returned to zero. All six scenarios passed.

| Group | Open p50/95/99 ms | Operation p50/95/99 ms | Reopen p50/95/99 ms | Close all ms | Browser CPU s | Browser RSS/PSS MiB, FDs | Core RSS/PSS MiB, FDs working → closed |
|---|---|---|---|---:|---:|---|---|
| 2 members | 2813/2877/2877 | 358/2146/2146 | 5853/5881/5881 | 822 | 3.6 | 858/218, 396 | 20.8/18.3, 31 → 21.1/18.6, 13 |
| 5 members | 3711/3970/3970 | 757/2385/2385 | 6986/7096/7096 | 2165 | 8.7 | 2151/437, 990 | 22.8/20.4, 61 → 23.5/21.0, 16 |
| 10 members | 7908/9155/9155 | 2213/5248/5344 | 9307/10441/10441 | 5330 | 18.5 | 4293/785, 1980 | 25.8/23.3, 109 → 27.3/24.9, 12 |
| 2 jobs | 5737/5798/5798 | 357/1624/1624 | — | 841 | 3.4 | 855/216, 392 | 21.0/18.5, 31 → 21.3/18.8, 13 |
| 5 jobs | 6751/6889/6889 | 576/2144/2144 | — | 1971 | 9.3 | 2138/454, 980 | 22.4/19.8, 61 → 23.0/20.5, 16 |
| 10 jobs | 8381/8865/8865 | 858/2565/2593 | — | 3470 | 18.0 | 4279/781, 1960 | 24.5/22.0, 111 → 25.7/23.3, 21 |

Operations pool tenant navigation and observation timings. Nearest-rank tails on these small samples often coincide with the maximum. RSS double-counts shared pages. CPU sums ticks in live browser trees at measurement. Close includes sequential requests and the wait for zero browsers. Core memory stayed allocated immediately after close. The worker soak did not measure Core retention.

The two-member comparison against `c0d52b2` used three runs per build, alternating order after the first sweep. Median per-run operation p50/p95 was 358/1613 ms vs 350/1610 ms. First-run candidate p95 of 2146 ms did not repeat (1613 and 1561 ms). Median cold-open p50 increased from 2310 to 2623 ms (+13.5%, attribution unresolved). Median Core PSS was 18.3 vs 17.6 MiB, so the earlier 9 MiB difference did not recur. The baseline cannot accommodate five or ten grants. Do not extrapolate the 10-member tail to a production service.

The separate Gateway test `full_grant_pool_refuses_without_eviction_and_reuses_a_revoked_slot` issues four grants at the default and twenty at the configured maximum. At both limits the next authorization redirects to the registered callback with `temporarily_unavailable` and no code. Every existing token stays valid. After revocation the old token fails and a new grant restores the original count of distinct connections. This is a synthetic single-client capacity check. It does not establish actual dual-client readiness.

Also passed on the fixture: required binding and journal reconciliation (15 checks), reconnect and restart (9 + 8), foreign reference/artifact rejection and close isolation (29). Server logs are in `~/reach-work/codex-delegation/{wp2,paired}.log`. Real client, PoC-APAC and Windows acceptance are still pending.

## O-22 final integration round (2026-12-17, after the independent review of 9c0eae5)

Scope of this round: the OAuth grant ceiling, request-level evidence for work binding, how the running soak and other work on
the dev host affect each other, and the remaining quality items. Nothing here was deployed to the dev service.

| Item | Finding and what was done |
|---|---|
| OAuth grant ceiling (4) | **Root cause**: `EnrollmentConfig::new` in `reach-gateway/src/oauth/provider.rs` sets `max_grants: 4`, a value that the Node gateway's tests used (`maxGrants: 4`, `contract/gen_oauth_flow.mjs`) and that the Rust Core took over as a default without ever exposing it. The Node deployment instead passed its `maxSessions` (1 to 20) as the ceiling, so the dev Core with `max_workers: 10` could serve ten browsers but only four AI client connections. Capacity counts pending approvals and code exchanges as well, and a later consent is answered `temporarily_unavailable` (`Enrollment capacity reached`). **Change**: `core.json` takes `max_grants` (1 to 20, validated; unset keeps 4, so a deploy of this build changes nothing by itself) and the environment mode now also parses `MAX_GRANTS`, `WORK_SESSIONS`, `MEMBER_CONTEXTS` and `WORK_IDLE_MS` as numbers (they were read as strings and refused). **Product fit**: five members with a ChatGPT and a Claude connection each need 10, ten members need 20, which is the validated maximum. A grant is an AI client connection, not a member, a browser or a work session: ten work sessions of one member are one grant, ten independent members are ten or more, and the two are verified separately (`five_members_open_and_work_at_once`, `ten_members_open_and_work_at_once` against `ten_work_sessions_open_and_work_at_once`). **Policy kept**: every grant is still approved by its member's console and bound to that member; raising the ceiling grants nobody anything. **Gap, not changed**: the Core has no per-member share of the ceiling, so one member can take all of it (the Node gateway had `maxConnectionsPerMember`, default 3, with replacement of the least recently used grant); adding it is an Owner decision. Lowering `max_grants` below the stored grants drops the surplus at the next start. Config unit tests cover the bounds; the 5- and 10-member L2 tests are written (see status below). |
| Request-level work-binding evidence | The `work_binding` journal lines are once per connection and way, and say only that a connection made at least one named call. **Added**: `work_audit: "calls"` (off by default) writes one `work_call` line for every work-scoped call, refused ones included (connection and work session by their first 8 characters, the tool, `how=named\|default\|refused\|refused_<reason>`). The L2 driver now keeps its own record of every work-scoped call (what it sent and the work session the reply is stamped with) and `tests/support/reconcile_work_calls.mjs` compares it with the journal call by call; the `required` L2 test asserts `RECONCILE PASS`. The same script is the method for a real ChatGPT or Claude run (`WORK_BINDING_ROLLOUT.md`, 2b). Not evidence for a real client until it is run with one. |
| Authority versus isolation | A connection may name every work session it opened, so a chat that passes the wrong id of its own connection acts in the other job's browser; contexts keep two work sessions from sharing state, not a client from naming the wrong one. Written in `WORK_SESSION_CONTRACT.md`, 4b; the evidence for a client's discipline is the call-by-call reconciliation, and the only way to make a wrong id unusable is a connection per job. |
| Soak and dev E2E: how they affect each other | The soak (`reach-soak24h.service`) runs `worker_bench` with its own Chromium and `worker_main` per member; it does not go through `reach-core-dev.service` and shares no port, state directory or service with it. They share CPU (8 vCPU; the soak holds about 2 cores and 2 GB), memory, `/dev/shm` and `/tmp`. **Pollution channel**: the soak's host sampler (`series.csv`) counts every `chrome-headless-shell`, `worker_main` and `worker_bench` process and the load of the whole host, so a browser started by anyone else (an L2 test, a real E2E on the dev service) shows there as soak processes. **Mitigation, started 2026-12-17 10:19 UTC, read-only, its own unit**: `reach-soak24h-cgroup.service` samples only the soak unit's cgroup every 60 s (`series-cgroup.csv`: memory, pids, processes, Chromium, descriptors), which other work cannot change; every other use of the host is logged in the soak's `dev-events.log`. The ARCH-10 leak verdict is read from the cgroup series, the host series is informational. **Deploys**: a deploy restarts only `reach-core-dev.service`; the soak's cgroup is unaffected, and the host sampler's `reach_core_*` columns then follow the new process (a step, not a leak). **Latency**: anything measured while the soak runs is taken under its load and is labelled so; isolation and correctness results do not depend on latency. Parallel real-environment verification is therefore possible once the existing approval and deploy-safety conditions hold (no live connection or Native Login at the restart, the Owner's acceptance, the exact HEAD); it is not yet done. |
| 5 and 10 independent members | `members(5)` and `members(10)` L2 tests (`max_grants: 20`, `max_workers: 40` set by the test; fixture site, own invitation, own OAuth connection, own saved sign-in and own browser per member) complement the 2/5/10 work sessions of one member. Real people are another matter: five and ten real concurrent users need people with invitations, `max_grants` of 10 and 20, and the sizing in `REACH_OPERATIONS.md` (8 vCPU and 16 GB for five; 16 vCPU and 32 GB for ten, and this host has 8 vCPU). They remain NOT RUN. |
| UB01 `loading` assertion, intermittent | **Not reproduced; cause unproven.** The failing assertion is the no-op click in `UB01 A01`: `loading` is `stillBusy`, and `stillBusy` stays true when the outcome tracker's settle ceiling (`maxMs=3000`) is reached; the one CI failure took 3.4 s, which fits that ceiling. The page is trivial, and the test ran inside `test:fixture:policy` with `--test-concurrency=2`, so CPU starvation delaying the frame or mutation signal is a working hypothesis only. Tried on the dev host while the soak ran: the test alone with CI flags and four busy loops, **40 of 40 passed**; a full policy run pinned to two CPUs failed other tests, but for an unrelated reason (`prerequisites_ready:false` in that worktree, which turns skipped tests into failures under `ISOC_POLICY_FIXTURE_REQUIRED=1`), and `UB01 A01` passed in it. **Done**: the assertion message now carries the outcome data, so the next occurrence shows which signal was missing. No product code was changed and no precondition was added without evidence. Open until it occurs again or is reproduced. |
| Core PSS about +9 MB | **Root cause found and removed.** The tool catalog parsed the frozen `gateway_catalog.json` (about 686 KB of profile text, several MB as a `serde_json::Value` tree) and then built a second, extended copy of every profile with the work-session argument, so both stayed resident. The profiles are now moved out of the parsed value into their served form instead of cloned. Measured on the 2-member L2 test, release builds, same host, two rounds each: idle PSS 6.4 to 6.5 MB (baseline) against 6.6 to 6.8 MB; after the first connection anon heap 9.7 MB against 18.1 to 18.2 MB before the fix and **10.0 to 10.1 MB after it**; PSS with two members working 17.5 to 17.7 MB against 26.3 to 26.4 MB before and **18.1 to 18.2 MB after**. About 0.5 MB remains, which is the work-session state itself. Threads (6) and open files (13) are the same in all builds. The measurement is on one host while the soak ran, so treat it as a comparison between builds and not as an absolute figure. |

## Native RDP acceptance — O-12 (mandatory standalone platform gate)

| Case | Required witness |
|---|---|
| NR-T01 | Trusted endpoint accepts; untrusted/changed certificate rejects; strict TLS/NLA, human-only credentials, unauthorized target/identity denied. The C38 marker test checks that credential markers stay out of snapshots, events, errors and worker output, and that sent buffers are zero-filled. C39 witnesses reject a changed leaf before the credential sink, wipe the rejected worker-owned secret, check fixed NTLM failure codes and verify startup dump protection and panic redaction. Dependency-owned heap copies can persist until worker exit. Wiping those copies requires an upstream change or patch. C40 submits markers through the member-authenticated form and fake worker and checks response bodies and headers, cookies, redirects, journal, MCP outputs, state and worker output. It also checks one-use link isolation and expiry, rolling submission limits and cooldown with an injected clock, and zero worker contact on refusal. Real-browser sign-in and endpoint authentication remain acceptance witnesses. |
| NR-T02 | Human viewer, same-session hand-back/takeover/stop, exclusive control, no local-input takeover, isolated ownership. MS-5 fixtures verify Node and worker epochs, old-owner rejection, pending settlement and owner release. The Core gate (MS-6E 2) is tested with its own epochs: the worker is told of a hand-over first, an old owner is refused by the gate and by the worker, waiting inputs end as unknown, and an unconfirmed hand-over ends the session. |
| NR-T03 | Mouse/click/double-click/drag/scroll, chords, English/Korean/mixed Unicode and supported IME; actual Windows readback, zero false success or uncertain-write replay. MS-5 fixtures exercise IronRDP wheel, held mouse and scancodes, modifier release, and UTF-16 including supplementary characters. The Core (MS-6E 2) checks the closed input vocabulary and bounds before anything reaches the worker, and reports delivered, unknown or the worker's refusal reason without replaying an input. Live Windows effect readback remains required. |
| NR-T04 | True FHD/QHD and repeated dynamic resize, actual framebuffer dimensions/pixels, stale coordinates/generation denied, no DPR proxy. MS-5 fixtures refuse invalid dimensions and dispatch a resize while an encoder is held, then verify original and new desktop sizes and revisions. |
| NR-T05 | Original PNG and chunk reconstruction SHA-256 100%, actual clients embed originals in rendered reports; foreign/expired artifact denial and cleanup. C54 fixture evidence checks handle-only replies, PNG hash and length verification, binding-local storage, byte-identical chunk reconstruction and spool cleanup. Real-client report rendering remains an acceptance witness. MS-5 adds empty no-change responses and crop metadata with independently checked PNG dimensions. |
| NR-T06 | Disconnect/reconnect, native expiry, revoke/logout, worker crash and gateway restart; supported continuity or explicit AUTH_REQUIRED; bounded cleanup, no password replay. C39 fixture witnesses cover cancellation during setup, graceful-close dispatch for an active session, one terminal server-end reply and worker retirement after credentials. C54 preserves the capture assertions by decoding the worker-spooled PNG inside Rust tests and matching the revision, damage and fixture pixels. Oversized input is refused. MS-5 ends lost active transports with `DISCONNECTED_BY_SERVER` and requires fresh Native Login. The fake worker covers normal exit, crash, SIGKILL and abandoned spool startup recovery. |
| NR-T07 | Ten authenticated concurrent users, mixed Web/RDP workload, cross-member denial and no unintended cross-target interference; p50/p95, CPU/PSS, throughput and cleanup. MS-5 starts ten concurrent fake workers and refuses an eleventh while the ten complete captures. Live mixed workload and resource evidence remain required. |
| NR-T08 | Exact candidate proves no Guacamole-specific RDP runtime, dependency, active config or fallback; generic Web and existing Native API regression green. See the MS-5 tracked reference inventory below. |

Freeze case inputs, workload, timing scope and thresholds before tests. Measure initial connect-to-stable-frame, click-to-frame, capture, input accuracy, impaired network and sustained operation separately. L1/L2/L3 remain independent. No PoC or idle-daemon substitution for actual user gates.

### Outstanding Windows checks

Preserve the 2026-12-16 single-login evidence below (human NLA, FHD/UHD and region capture, hover, idle reclaim, retention fix and 813-second resource sample). It does not qualify the following live cases. Run only the missing witnesses, with no customer input, fault injection or network changes.

| Gate | Remaining real evidence |
|---|---|
| NR-T01/T02/T06 | On dedicated test targets, check link/form and auth-wait expiry, unauthorized access denial, exclusive hand-back/takeover, stop and revoke. Exercise logoff, disconnect, fresh human reconnect, worker abnormal end and controlled Core shutdown/recovery, with one end event, worker/slot reclamation and no credential replay (RW-05). |
| NR-T03/T04 | In a disposable Windows application only, verify click/drag/scroll and input-to-frame timing, keyboard layouts, shortcuts, Korean IME and Unicode readback (RW-01/02). Check QHD and repeated FHD/QHD/UHD changes with a window open, actual pixels, stale coordinates, 125–200% DPI and repaint (RW-03/04). |
| NR-T05 | Both clients reconstruct original captures from all chunks, verify full SHA-256 and rendered originals, then check foreign/expired denial and cleanup. |
| NR-T07 | Independent accounts on one host and across targets, 5/10 busy sessions and ten authenticated mixed Web/RDP users. Measure connect, click, capture, p50/p95, throughput, CPU/PSS and teardown under normal and lab-impaired networking (RW-06–08). Check active desktop deploy refusal without stopping the live service. Desktop tools are outside browser work binding. Do not infer per-job desktop isolation. |
| NR-T08 and NR5 | Final candidate removal audit, affected Web/native regression and named acceptance gates remain separate from Windows observations. ARCH-10 requires the full 1/5/10 mixed 24-hour matrix. |

## MS-5 IronRDP qualification for integration

Run the focused checks from the candidate root. On the approved Linux qualification host these commands exercise real Unix socket lifecycle, existing Native Login token and lockout behavior, TCP loopback X.224/TLS pinning, and shared protocol conformance.

```sh
npm --prefix poc/mcp ci --ignore-scripts
(cd poc/rdp/worker && cargo build --locked && cargo fmt --check && cargo clippy --locked -- -D warnings && cargo test --locked)
npm --prefix poc/rdp test
node --test poc/mcp/desktop.test.mjs
npm --prefix poc/worker-protocol test
node poc/worker-protocol/cross_check.mjs
cargo test --locked --manifest-path poc/worker-protocol-rs/Cargo.toml
```

For the live component run, use an approved development-only registered Windows target, the owner’s private roster and development runtime JSON, and an existing trusted localhost HTTPS keypair. Point the development JSON’s `rdp.worker` at the candidate executable and set `rdp.workerSha256` to the printed digest. Use a dedicated private runtime directory for this run and set `capacity:10` for the ten-member case. Keep each member’s distinct approved Windows login and approved transport unchanged.

```sh
(cd poc/rdp/worker && cargo build --release --locked && sha256sum target/release/reach-rdp-worker)
npm --prefix poc/rdp run test:live:ms5 -- /absolute/dev/central.json /absolute/dev/members.json /absolute/dev/localhost.key /absolute/dev/localhost.crt 18549
```

The harness binds to loopback and presents the existing authenticated Native Login form. Browser operators open their one-use links and submit only in that form. Use a private terminal for the harness. The operator-only stdin commands exercise the same Node gate, supervisor, worker and spool verifier used by the component. Product viewer and actual MCP-client acceptance are separate integrated NR witnesses.

| Step | Harness command or operator action | Expected outcome and evidence |
|---|---|---|
| 1. NLA | `login member01 Windows Lab`. Open the resulting one-use link in the browser and sign in as the selected Reach member. Enter the remote credentials in the desktop form. Then run `capture member01`. | The browser reports `ACTIVE` and capture reports real width, height, revision, byte count and SHA-256. This exercises endpoint pinning, the real Windows NLA handshake and worker activation. Use a separate approved lab pin-mismatch fixture to verify refusal before Native Login. |
| 2. Input | Focus an empty scratch editor before giving up control. Run `human member01`, `input member01 ai`, `input member01 human`, then `ai member01`. With the approved scratch surface at coordinates (200, 180), run `pointer member01 ai click 200 180 left` and `pointer member01 ai wheel 200 180 -120`. Adjust coordinates to the fixture as needed. | Three rejected AI commands during human ownership. The human commands move the pointer, send the right-arrow scancode and enter `MS5 Windows 한글 🙂` verbatim. Read back the scratch editor and confirm the reverse-direction click and scroll on Windows. Component fixtures separately cover held-input release. |
| 3. Resize and UHD | `resize member01 2560 1440` and `capture member01` until the actual size is 2560×1440. Then `resize member01 3840 2160` and poll again. Have the lab fixture display a deterministic high-entropy 3840×2160 image at 1:1. Run `capture member01`, `capture member01 <revision>` on the stable view, and `capture member01 <revision> damage` after a localized update. | Each accepted layout reaches the actual negotiated dimensions at an increasing revision. The UHD PNG exceeds the small-capture tier (8 MiB), the original hash matches the hash reconstructed in 512 KiB chunks, and the PNG header matches the observed dimensions. The stable poll reports only `NOT_MODIFIED`. The changed capture reports a desktop-relative region and verifies the PNG region dimensions and hash. |
| 4. Ten sessions | In ten authorized browser contexts run `login <member> <registered-alias>` for each member, complete each human Native Login, then run `resources`, `capture-all`, and `resources`. Repeat under the agreed concurrent mixed Web/RDP workload for NR-T07. | Ten simultaneous distinct worker processes and ten verified captures with p50/p95. Record CPU ticks, PSS, descriptors, throughput and cleanup. Preserve each member’s session under an excess-capacity attempt and verify cross-member denial on the integrated surface. |
| 5. Teardown | `close member01`, `resources`. In a dedicated run use `kill -KILL <worker-pid-from-resources>` in a second terminal and check the worker and directory counts. Repeat by killing the harness PID printed at startup and restarting the harness with the same private directory. Finish with `quit`. | Other sessions remain active after a worker loss. A Core restart reaps its predecessor’s spool. Final output reports zero workers and directories. Loss of a live transport ends the session with a fixed outcome and a fresh link is required to start a replacement. |

### NR4 tracked reference inventory

Run the following against the integration tree.

```sh
git grep -inE 'guacamole|guacd|freerdp|xrdp|legacy_protocol|rdp_frame_evidence\.mjs|rdpUrl|rdpProvider|rdpEnabled|RDP_(URL|PROVIDER|ENABLED)|BR06|dedicated RDP'
git ls-files 'poc/rdp/**' 'deploy/**'
```

The base already removed the dedicated runtime and inline-pixel transport. The candidate contains no matching legacy provider code, deploy keys or dependency pins. Existing `rdp` config in `deploy/README.md`, `poc/mcp/desktop_targets.mjs`, deployment parsing and its tests configures only the current IronRDP path. The references retained by the audit have the following purposes.

| Reference | Reason retained |
|---|---|
| `docs/CODEX_IMPLEMENTATION.md` NR0–NR4, `docs/DECISIONS.md` O-12 and `docs/ROADMAP.md` O-12/BR06 | Owner directive, historical provider decision, and superseded deferral. |
| `docs/P5_OWNER_GUIDE_KO.md` and `docs/PRODUCT_SPEC.md` RDP-FR-01/RDP-FR-10 | Operator guidance and current single-engine requirements. |
| `docs/TEST_PLAN.md` NR-T08 and this inventory | Removal acceptance criterion and reproducible audit. |
| `poc/rdp/fixtures/legacy_protocol.mjs` and its only tracked import in `poc/rdp/rdp_worker_protocol.test.mjs` | Test-only C54 compatibility evidence. Preserves the historical split-frame, binary bounds, malformed input and fixed-outcome assertions. No runtime loads this fixture. Current v1 tests cover the handle-only transport separately. |

MS-5 removes the unused legacy JSON shutdown variant and stale documentation that described input and Dynamic Resolution as pending. Current control teardown uses v1 GOODBYE. No tests were moved or removed. The gate close assertion now requires a released owner.

## Hybrid Browser/API acceptance — O-13 (future milestone; NOT RUN on Reach)
Freeze cases, ground truth, exact candidate, workload and metric scopes before implementation tests. These are prospective owner-approved direction and engineering acceptance criteria, not competitor-test PASS or waiver of the existing Web/RDP gates.

| Case | Required witness |
|---|---|
| API-T01 | ≥20 semantic mismatch/ambiguous/missing entity and unused/missing input cases; zero false semantic success, 100% invalid required/unused input rejection; explicit output and current-run binding. Distinguish structure, identity and coverage. |
| API-T02 | ≥24 cursor/offset/link combinations including lowercase, numeric, base64, UUID, rotation, stale cursor returning first page or 400, duplicate and loop, page limits; zero silent wrong or false complete; total matches when known, otherwise prove termination or report limits/partial/truncated. |
| API-T03 | Five effect fault classes × 200 runs (1000 total), including response lost/hang, post-commit 5xx, HTML and schema change; zero automatic duplicate dispatch of the same unresolved intent across calls/restart/concurrency. Verify read-back, intentional new action distinction and one-time CSRF acquisition where supported; no exactly-once claim absent native support. |
| API-T04 | Separate identities, 48-way parallel stress across ≥1000 total invocations, no cross-identity exposure or descriptor race; revision pinning and crash recovery. Distinguish expired session, native RBAC denial and request nonce/CSRF errors, zero false login prompts in frozen nonce cases; no denial bypass; test same-user concurrency and supported session restore. |
| API-T05 | Authorized offline corpus with noise, precision ≥0.8, record recall and false dependencies; zero unreviewed candidate promotion in M-NATIVE; no candidate-only write or credential export. |
| API-T06 | Exact-candidate supported API inventory, actual DP native authorized read/write/read-back in run-owned lab state, cleanup, evidence for supported DP builds and actual clients; retain current exposed-surface and formal gates. Core-only and Core-plus-plugin verified independently; synthetic L1/L2 is not L3. |
| API-T07 | Later automatic read learning on representative unfamiliar authorized applications: freeze discovery/selection corpus and thresholds; verify current intent, coverage, identity, authorization, schema drift and invalidation; zero false verified promotions in negative cases; no mandatory developer approval per ordinary read; unverified capabilities cannot be trusted; no arbitrary inferred writes. |
| API-T08 | Compare same tasks and data using Browser-only vs verified hybrid on actual clients: semantic/coverage equality, end-to-end p50/p95, tool calls, tokens, bytes, success and resource usage; qualify concurrent workloads. Admit additional transport only on material measured benefit and equivalent existing boundary. |

The independent Claude audit was synthetic L1 only; do not treat its results as Reach acceptance. Existing ten authenticated-user platform gate is unchanged. Real DP L3, token refresh, exact release/source equivalence and product-level concurrency remain separate evidence items.

## Integrated architecture acceptance — O-16 (A0–A5; NOT RUN)

Targets are provisional until A0 freezes the comparison conditions; a result is recorded as PASS/PARTIAL/FAIL/NOT_RUN against the exact HEAD, and the test scope or fixture is never reduced to pass.

| ID | Check | Target |
|---|---|---|
| ARCH-01 | Interactive observe, 6k-node fixture, one member | p50 ≤ 500 ms |
| ARCH-02 | Ten-member compact observe against the equivalent-function raw Playwright run (A0-3) | p95 ≤ 3× |
| ARCH-03 | Action overhead outside the settle window | ≤ 50 ms |
| ARCH-04 | Ten-member mixed workload CPU-seconds against the 92.42 baseline | −50% |
| ARCH-05 | Node worker event-loop delay, ten members (NOT RUN). C46 adds bounded journal samples and socket-free sampler, config, sanitization and shutdown checks. | p99 ≤ 50 ms |
| ARCH-06 | Rust Core scheduler delay | p99 ≤ 10 ms |
| ARCH-07 | RDP capture: raw frame bytes through Node; UHD high-entropy capture; SHA-256 of the artifact. C54 in-memory witness requires a metadata-and-handle-only Node API and rejects inline capture pixels; live capture remains pending. | 0 bytes; passes; 100% match |
| ARCH-08 | Navigation accuracy; False Success; uncertain-write replay; cross-user mix-up | ≥ 99%; 0; 0; 0 |
| ARCH-09 | Worker `kill -9` and crash injection: effect on other members; recovery | none; ≤ 10 s |
| ARCH-10 | 1, 5 and 10 members, 24 h mixed Web and RDP soak: leaks of memory, FD and processes; abnormal session ends | none; 0 |
| ARCH-11 | Admission control: connection at its session bound with every session busy | working sessions kept; newcomer receives a capacity response with retry guidance |
| ARCH-12 | Observe-call reduction matrix: iframe, nested iframe, Shadow DOM, popup, SPA route change, dynamic UI, credential isolation boundary, document replacement | each case equals the pre-change observation; any regression stops the change |
| ARCH-13 | Public contract freeze (A0-5): tool catalog and schemas, status vocabulary and error contract, the 66 Native operation identifiers and effect classes, state formats (NOT RUN for architecture acceptance). C46 adds an in-memory MCP tools/list snapshot, separate description hashes, status and state metadata checks, and the shared Native catalog baseline. | snapshot unchanged or additive with differential tests |
| ARCH-14 | G-CORE: CPU and memory, fault isolation, state-machine consistency, scheduling, secret lifetime, copy and IPC cost, maintainability, deployment, growth, debt | decision recorded with the comparison; owner informed if it favours stopping or shrinking |
| ARCH-15 | Spool policy: memory and disk placement, per-binding and global quotas, cleanup, restart | no unbounded RAM residency; originals byte-identical |

### C49 Worker protocol v1 conformance (A1-1)

| Test | Required witness |
|---|---|
| `poc/worker-protocol/codec.test.mjs` | All 149 shared cases (115 frame and 34 sequence vectors). Every split point, one byte at a time, fixed-seed chunking with a maximum payload, bounded buffering under oversized declarations, optional-frame accounting and the request capacity bound. |
| `poc/worker-protocol-rs/tests/conformance.rs` | Same 149 cases and incremental, memory-bound, accounting and request capacity checks under `cargo test --locked`. |
| `poc/worker-protocol/cross_check.mjs` | Both encoders match wire hex or expected rejection for every encode case in the shared files. |
| `POC-WORKER-PROTOCOL-001` | Shared affected-test workflow runs the Node suite, locked Rust suite and byte comparison. |

These checks exercise the spool handle as control metadata under NR-T05 and the request lifecycle used by ARCH-07 through ARCH-09. Integrated original-byte delivery, worker migration, and process fault isolation remain NOT RUN.
### C54 IronRDP v1 and frame spool (A3-1)

| Test | Required witness |
|---|---|
| `POC-RDP-V1-001` | In-memory supervisor and Rust worker tests for the v1 handshake, bounded frames, deadline and cancellation outcomes, one-use credentials, revision and damage, atomic spool publication, corrupt and stale handles, and original-byte artifact delivery. Raw frame bytes through Node: 0 at the tested API. |
| Host follow-up | Run the Unix-socket and TCP loopback suites, then the existing Native Login against the authorized Windows development target. Measure live UHD high-entropy capture and the ten-member workload separately. |

### C51 Browser Worker boundary inventory (A1-2 step 1)

| Test | Required witness |
|---|---|
| `poc/worker-protocol/boundary_inventory.test.mjs` | Every allocator input and exposed return member, including conditional members, has exactly one inventory row. Added inputs and return members, stale names and duplicates fail the check. No listener or browser launch. |
| `POC-WORKER-BOUNDARY-001` | Shared affected-test workflow runs the source-only Node inventory check. |

### C52 Public Browser Worker host (A1-2b)

| Test | Required witness |
|---|---|
| `POC-WORKER-HOST-001` | Fake worker exercises stdio negotiation, deadlines, cancellation, credit exhaustion, loss evidence, peer continuity, environment allow-list and reaping order. Parked decision checks exercise expiry, generation, replay and unknown correlations. The MCP workspace regression verifies client-visible dispatch evidence after worker loss. |
| `worker_browser.test.mjs` parity | Chromium through the public worker and in-process paths returns matching navigation and observe shapes, matching credential-safe projection and matching denied destination and registered origin decisions. An observation crosses the out-of-line result path. |
| `worker_browser.test.mjs` fault and p99 | Kill a worker while a fixture navigation is pending. The client receives `OUTCOME_UNKNOWN` with unknown dispatch, the peer keeps navigating and scoped processes and marked directories are gone after close. Core event-loop p99 stays below 50 ms with two concurrent members. |

Run from the repository root on a Linux host with sandboxed Chromium and loopback. The Chromium rows are pending host verification.

```sh
node --test poc/worker-host/worker_host.test.mjs
WORKER_REAL_BROWSER=1 node --test poc/worker-host/worker_browser.test.mjs
WORKER_REAL_BROWSER=1 node --test --test-name-pattern='Core p99' poc/worker-host/worker_browser.test.mjs
```

For the subsequent 1/5/10-member comparison, record the existing equivalent-function baseline on the same Linux host. The full benchmark includes actions and original artifact delivery. A worker-backed run of that workload requires those operations in a later slice.

```sh
c52_results="$PWD/c52-equivalent-results"
for members in 1 5 10; do
  for mode in reach raw raw-shared; do
    npm --prefix poc/browser run bench:equivalent -- --mode "$mode" --members "$members" --out "$c52_results" --json
  done
done
```

Hardware sizing is re-derived from A0 measurements with wall time recorded; the audit's fixture figures (about 4.2 cores average, peak PSS 1.24 GiB, 71 processes, 2,254 FD at ten members and no think time) are lower bounds only.

### C47 equivalent-function benchmark (ARCH-02 and ARCH-04, NOT RUN)

On one Linux host with sandboxed Chromium and loopback available, run the following from the repository root. Use a fresh output directory for the matrix and keep the same source, Node version and Chromium build for all nine runs.

```sh
npm --prefix poc/browser ci --ignore-scripts --no-audit --no-fund
(cd poc/browser && npx --no-install playwright install chromium)
out="$PWD/c47-results"
npm --prefix poc/browser run bench:equivalent -- --mode reach      --members 1  --out "$out" --json
npm --prefix poc/browser run bench:equivalent -- --mode raw        --members 1  --out "$out" --json
npm --prefix poc/browser run bench:equivalent -- --mode raw-shared --members 1  --out "$out" --json
npm --prefix poc/browser run bench:equivalent -- --mode reach      --members 5  --out "$out" --json
npm --prefix poc/browser run bench:equivalent -- --mode raw        --members 5  --out "$out" --json
npm --prefix poc/browser run bench:equivalent -- --mode raw-shared --members 5  --out "$out" --json
npm --prefix poc/browser run bench:equivalent -- --mode reach      --members 10 --out "$out" --json
npm --prefix poc/browser run bench:equivalent -- --mode raw        --members 10 --out "$out" --json
npm --prefix poc/browser run bench:equivalent -- --mode raw-shared --members 10 --out "$out" --json
```

Defaults are ten members, five rounds and 1,500 ms of think time between rounds. `--members` accepts an explicit positive integer for diagnostics. `--rounds` accepts 1–100 and `--think-ms` accepts 0–60,000. Members run concurrently within each round. Rounds rotate through the 6k-node observation fixture, the overflowing grid and the grid with both pinned panes. Each member navigates, observes interactive controls, clicks a bound reference, waits for a visible witness, observes compact and reads an original viewport PNG. Capture timing includes delivery and byte-count and SHA-256 verification. Reach uses the browser navigation object directly. Reach and raw use a separate Chromium process per member. Raw-shared uses one Chromium with separate member contexts.

Each launch checks Reach against raw on all three fixtures before timing. The check compares control sets, truncation and scope, navigation and click decisions, stale-reference refusal and readiness with present and missing witnesses. A difference invalidates the comparison. Measured runs also check successful operation results against the fixture reference. Keep the fixture layouts and all six operations when investigating a difference. This fixture-only raw adapter withholds content when a credential scan is incomplete or detects a credential field.

Record ARCH-02 from `comparison.arch_02` in `raw-10-5-1500.json` after both separate-process modes complete. The combined p95 compact-observe ratio must be at most 3. Per-fixture latency summaries retain the dense interactive p50 for ARCH-01. Raw-shared measures the effect of Chromium sharing and has its own report. The browser-level benchmark records total action latency. ARCH-03 requires separate settle-phase evidence.

For ARCH-04, record the paired run's Reach and raw CPU-seconds, wall time and average cores, plus the reported comparison to 92.42 CPU-seconds and the 46.21 CPU-second target. The historical audit used a ten-member fixture workload. Confirm that its operation mix and measurement window match before treating the numeric flag as architecture acceptance. The timed window includes think time and excludes fixture preflight, launch and cleanup. Process-tree CPU uses Linux clock ticks, with the harness and its Chromium descendants sampled at the start, end and every 250 ms. A process born inside the window is charged from zero. A process lost before the end contributes through its last sampled tick, so CPU is a lower bound. Short-lived processes between any two samples may be missed. An incomplete endpoint leaves CPU unavailable. Partial CPU evidence can establish a miss if the measured lower bound already exceeds the target. PSS and descriptor peaks are sampled and may be unavailable when Linux denies reads. Record any mismatch, metric gaps or missed targets alongside the reports. ARCH-02 and ARCH-04 remain NOT RUN until Chromium measurements are recorded and audited.

### C47 recorded measurements (dev-atlas, 8 vCPU, source e690e4c, 2026-12-14)

Nine runs, defaults (five rounds, 1,500 ms think time); reports kept in `/home/aella/reach-work/benchmarks/c47-20261214/`. The first Chromium run exposed two harness defects (cleanup scope, masked failures), fixed in e690e4c; the process-tree sample bound is 5 s in the harness.

| Mode | Members | Wall s | CPU s | Avg cores | Error rate | Dense interactive p95 s | Compact p95 s | Equivalence |
|---|---|---|---|---|---|---|---|---|
| reach | 1 | 24 | 24.8 | 1.05 | 0 | 4.4 | 0.39 | PASS |
| raw | 1 | 27 | 29.8 | 1.10 | 0 | 4.9 | 1.28 | PASS |
| raw-shared | 1 | 26 | 28.9 | 1.10 | 0 | 4.6 | 1.05 | PASS |
| reach | 5 | 185 | 218.9 | 1.18 | 0.49 | 14.1 | 6.6 | FAIL (10 mismatches) |
| raw | 5 | 671 | 751.3 | 1.12 | 0.27 | 177.0 | 69.6 | PASS (CPU lower bound) |
| raw-shared | 5 | 64 | 127.4 | 2.0 | 0 | 11.6 | 4.2 | PASS |
| reach | 10 | 450 | 514.8 | 1.15 | 0.66 | 22.9 | 20.1 | FAIL (47 mismatches) |
| raw | 10 | 2,997 | 3,181.2 | 1.06 | 0.60 | 678.2 | 247.5 | PASS |
| raw-shared | 10 | 190 | 340.5 | 1.8 | 0 | 43.1 | 12.1 | PASS |

Reading, and its limits:
- ARCH-02 is **not decided**. At one member Reach's compact-observe p95 is 0.31 times raw's and its CPU is 0.83 times raw's. At five and ten members neither separate-process baseline is clean (raw errors 27% and 60%; Reach fails its own equivalence check), so the pairwise ratio the criterion needs is not defined. Do not read the 10-member raw latency as a baseline.
- ARCH-04 is **not decided**: Reach's ten-member run used 514.8 CPU-seconds in a 450 s window, but that run failed equivalence, and the 92.42 CPU-second audit workload has not been matched to this one.
- **Superseded 2026-12-14 (see C53 recorded measurements): not supported.** The C47 harness sampled the process tree on the main thread, which blocked the event loop it was measuring. Finding: one Node process driving N Chromium processes stays at about 1.1 cores whatever N is (the Node main thread is saturated; the Chromium processes are mostly idle), and latency grows roughly with N times the single-member cost or worse. One shared Chromium with separate contexts reaches 1.8 to 2.0 cores and has no errors at ten members. This is the measured case for one worker process per member (A1), and for A2 to attack the dense-page observation cost.
- Finding to investigate under load: Reach's answers degrade with `WITNESS_UNVERIFIED`, `PARTIAL`, `DEADLINE_REACHED` and, for the 6k-node page, controls missing from `observe_interactive` (equivalence mismatch). Cause of the equivalence mismatches, found with the harness now logging the result's status, truncation and reason: under five concurrent members the dense `observe_interactive` returns `OK` with `truncated:true`, `reason:"snapshot_budget"` and 8 or 9 controls instead of 96. The 8 s snapshot budget is spent while the saturated Node main thread waits its turn, so the omission is reported, not silent; a single member and a plain five-member observation without the surrounding navigation load return 96 controls marked `viewport_scope`. The degradation is a consequence of the one-process ceiling above, which is why A1 (a worker process per member) is the remedy and why the snapshot budget must not be raised to hide it.

### C53 public Browser Worker benchmark (A1-2)

Each member opens a fresh generic public context and independently repeats dense navigation, compact observation, interactive observation and small navigation. The think time applies between consecutive calls for each member, including across rounds. Both backends exercise only navigate and observe. The worker backend uses one C52 supervisor and process per member. The fixture runs on loopback through the existing destination policy. `POC-WORKER-BENCH-001` exercises report assembly, comparison and the socket-free C52 fake worker.

Run on a quiet Linux host with the browser package's Playwright dependencies and bundled Chromium installed. From the repository root, use a fresh output directory and run each pair sequentially on the same host and source:

```bash
results=$(mktemp -d /tmp/c53-worker.XXXXXX)
for n in 1 5 10; do
  npm --prefix poc/worker-host run bench:worker -- --backend inproc --members "$n" --rounds 5 --think-ms 1500 --out "$results/inproc-$n"
  npm --prefix poc/worker-host run bench:worker -- --backend worker --members "$n" --rounds 5 --think-ms 1500 --out "$results/worker-$n"
  npm --prefix poc/worker-host run bench:worker -- --compare "$results/inproc-$n" "$results/worker-$n"
done
```

Each run writes `worker-bench.json`. Add `--json` for JSON on stdout from the Node CLI. Per-operation latency includes every attempt, and the overall error rate divides non-OK results by all attempts. Wall time covers concurrent open, workload and concurrent close. CPU, summed tree RSS, peak Chromium process count and Core event-loop delay cover the workload window, including think time. Core own CPU comes from `process.cpuUsage`. Tree CPU and RSS use the C47 process sampler at window boundaries and every 250 ms. Tree CPU can undercount processes that disappear between samples. The report carries completeness flags, and the comparison labels incomplete tree CPU. RSS sums resident memory across processes and can count shared pages more than once. Sampled peaks can miss short-lived processes.

Cleanup compares live process identities and `/dev/shm/isoc-playwright-*` directories against a baseline captured before launch. Use a dedicated measurement host or stop unrelated Chromium launches during the runs so new detached Chromium processes and profiles can be attributed to the benchmark.

Comparison requires matching member count, rounds, think time, commit, source hash, Node, Chromium and host identity. It prints worker/inproc ratios for operation p95, wall time, Core event-loop p99 and sampled tree CPU, plus the measured values and outcome of each gate. At every member count, worker Core p99 must be measured and at most 50 ms, worker error rate must be at most the inproc rate, and both runs must leave zero new profiles and zero live orphan processes. At five or more members, worker wall time must also be at most inproc wall time. A failed gate exits with status 1.

#### C53 recorded measurements

Measured 2026-12-14 on dev-atlas (8 vCPU), 5 rounds, think 1500 ms, one run per cell, commit 8e93de0 plus the harness (sampler on its own thread). Reports: `/home/aella/reach-work/benchmarks/c53-20261214/` (`inproc-N`, `worker-N`, `compare-N.txt`). Operations: navigate, observe compact, observe interactive on a dense fixture, public context only.

| Members | Inproc: wall s / Core loop p99 ms / Core CPU s / tree cores | Worker: wall s / Core loop p99 ms / Core CPU s / tree cores | Worker/inproc (navigate p95, compact p95, interactive p95, wall) | Gate outcomes |
| ---: | --- | --- | --- | --- |
| 1 | 50.8 / 11.8 / 26.5 / 0.85 | 52.0 / 11.2 / 20.8 / 0.89 | 0.98, 1.17, 0.97, 1.02 | all PASS |
| 5 | 62.1 / 18.4 / 72.3 / 2.53 | 62.4 / 12.7 / 35.6 / 2.74 | 1.04, 1.05, 0.89, 1.005 | wall-time gate FAIL by 0.5% (62.36 s vs 62.06 s, within run-to-run noise; no tolerance in the gate); others PASS |
| 10 | 81.1 / 31.7 / 122.2 / 3.72 | 79.3 / 13.7 / 53.6 / 4.41 | 0.98, 1.19, 0.88, 0.98 | all PASS |

Findings (stated as measured):
- Error rate 0 on both backends at 1, 5 and 10 members; no leftover profiles or orphan processes after close.
- On this workload the worker backend neither slows nor speeds the calls (ratios 0.88 to 1.19; single runs). The measurable differences are in the Core process: its own CPU seconds fall by 21%, 51% and 56% (1, 5, 10 members) and its event-loop p99 stays 11 to 14 ms where in-process rises to 18 and 32 ms. Both stay under the 50 ms gate at ten members.
- The in-process public path did **not** reproduce the C47 saturation (10 members: 81 s, 3.7 cores, no errors). The C47 harness sampled the process tree on the main thread with a 5 s scan bound, which blocks the event loop it measures; a first C53 run with the same arrangement showed Core p99 of 110 to 345 ms on both backends. Results from that arrangement are kept in `c53-20261214-sampler-on-main-thread/` and must not be used. C47's "single Node process saturates at about 1.1 cores" conclusion is therefore **not supported**; C47's equivalence mismatches (Reach `OK truncated snapshot_budget`) are unaffected.
- The 10-member interactive observe p95 of 7.4 to 8.4 s on the dense fixture is the same on both backends: it is the cost of the in-page projection and Chromium, which is A2's subject, not a Node scheduling effect.

#### C54 recorded measurements (2026-12-15, commit b905667, same harness)

dev-atlas (8 vCPU, about 30 GB), 5 rounds, think 1500 ms; reports in `/home/aella/reach-work/benchmarks/c54-20261215/` (`inproc-N`, `worker-N`, `-10b`/`-10c` repeats, `compare-*.txt`). The dev service was serving on the same host and one real client session was restored during the 1-member run and again during the soak, so the harness's "leftover" gate reported that session's Chromium (parent `worker_main.mjs` of `reach-core`, started during the run) as a leftover; it is not a benchmark leak (parent and start time checked). Run-to-run variation is large against C53 (10 members: 80 s then, 53-59 s now), so the cells below are repeated three times.

| Members | Inproc: wall s / Core loop p99 ms / Core CPU s | Worker: wall s / Core loop p99 ms / Core CPU s | Worker/inproc (navigate p95, compact p95, interactive p95, wall) | Open / close (median s) inproc, worker |
| ---: | --- | --- | --- | --- |
| 1 | 40.1 / 13.6 / - | 42.6 / 11.6 / - | 1.13, 0.94, 1.07, 1.06 | 0.5 / 0.1, 1.9 / 0.8 |
| 5 | 48.4 / 57.8 / - | 50.0 / 14.5 / - | 1.02, 0.99, 0.82, 1.03 | 1.0 / 0.2, 3.0 / 2.4 |
| 10 (3 runs) | 52.5-53.6 / 66.6-69.2 / 60-62 | 55.7-59.1 / 15.7-17.4 / 38-39 | 0.95-0.98, 1.0-1.22, 0.62-1.16, 1.05-1.12 | 1.2-1.5 / 0.4-0.5, 4.6-4.7 / 4.0-4.5 |

Findings (as measured):
- Zero errors on both backends; per-call latency is equal within run-to-run noise. The worker backend keeps the Core's event loop at 12-17 ms where in-process rises to 58-69 ms at five and ten members (the 50 ms gate is passed only by the worker backend), and spends 37% less Core CPU at ten members.
- The "worker wall time not above in-process" gate FAILS in all three ten-member runs (+3 % to +12 %), and at five members by 3 %. The whole difference is session open and close, not the calls: opening a worker costs 1.3 s more with one member and 3.1 s more with ten concurrent members, closing 0.7 s and 3.6 s more. Each worker is a Node process that imports `playwright` (measured 1.0-1.3 s CPU, no gain from Node's compile cache), and ten starts compete for eight cores. Candidate, not applied: start the worker when the lease is issued so the import overlaps the person's first steps (needs a policy for idle pre-started workers).
- Memory: summed RSS at ten members peaks at 7.15 GB with workers against 5.5 GB in process (about 160 MB per worker); at five members the soak measured PSS 2.43 GB against summed RSS 4.55 GB, so summed RSS overstates by about 1.9x.
- Soak, five members, 100 rounds, 2000 calls, 854 s (`soak-20261215`): 0 errors; navigate p95 952 ms, compact p95 387 ms, interactive p95 731 ms; summed RSS median 5215 MB in the first third and 5163 MB in the last (no growth); Chromium process count 42 and Node 6 throughout; `/dev/shm` 50 and 51 MB; Core idle RSS 23 to 24 MB; event-loop p99 13.7 ms; nothing left after close that the benchmark started.
- Not comparable and recorded separately: RDP. The Node RDP (Guacamole) path was discarded, so there is no like-for-like Node baseline; the IronRDP worker figures are in ROADMAP (FHD full capture 455 to 156 ms, PNG encode 430 to 132 ms, region about 5 ms; 2560x1440 synthetic photo `encode_png` 224 ms). The earlier ChatGPT `ironrdp-agent` PoC measured FHD capture at 600-690 ms with about 154 MB per live session and about 10 MB per idle daemon; its architecture differs. RDP at 1, 5 and 10 concurrent sessions needs separate Windows targets and an Owner sign-in each: NOT_RUN.
- Consequence for ARCH decisions: the per-member worker is justified by isolation (crash, memory, per-member limits) and a lighter Core, not by an event-loop throughput gain at ten members on this workload.

#### C55 worker capacity (A1-3)

POC-WORKER-CAPACITY-001 (`poc/worker-host/{capacity,usage,worker_admission,worker_backend}.test.mjs`, 20 tests, no poc/mcp dependency):

| ID | Check | Evidence |
|---|---|---|
| WCAP-01 | Worker count, one worker per member, free memory, service-cgroup memory, descriptors and /dev/shm each refuse with their own reason and retry guidance; limits are inclusive exactly at the stated edge | capacity.test.mjs |
| WCAP-02 | Unreadable, empty, negative or non-finite usage refuses (`usage_unavailable`) and never leaks the source error text | capacity.test.mjs, usage.test.mjs |
| WCAP-03 | A place is returned once on clean disconnect or dispose, kept on unclean disconnect or incomplete cleanup, and a failed open returns it | worker_admission.test.mjs |
| WCAP-04 | Invalid capacity settings fail at construction; no worker members builds nothing and reads no capacity setting | worker_backend.test.mjs |
| WCAP-05 (pending) | Real-host admission: with `ISOC_BROWSER_WORKER_MAX=2`, a third member's public open is refused with `WORKER_CAPACITY` while two members keep working, and a freed place is reusable | dev-atlas run after deploy |

#### MS-1 Reach Core kernel

POC-REACH-CORE-001 runs the Rust workspace checks and regenerates the Node vectors in memory.

| ID | Check | Evidence |
|---|---|---|
| CORE-STATE-01 | Read Node-written registry, OAuth grants, saved sign-ins and roster. Preserve file bytes, verify AES-GCM envelope parity and reject wrong keys or associated data. | `reach-state`, `gen_vectors.test.mjs` |
| CORE-STATE-02 | Multi-file commits remain atomic when killed after syncing staged files. Concurrent transactions serialize and corruption preserves the damaged bytes. | `reach-state` |
| CORE-STATE-03 | Backup checks the bytes and modes of every file and directory. Restore rejects tampering and replaces the tree with the verified backup. | `reach-state` |
| CORE-LEASE-01 | C50 replays LRU idle eviction and refusal when running and pending work occupy all slots. | `admission.vectors.json`, `reach-lease` |
| CORE-LEASE-02 | Fixed-seed transitions preserve site ownership, idempotent release, member revocation and busy-session expiry across restart. | `reach-lease` |
| CORE-SCHED-01 | C55 replays refusal ordering, configured defaults, strict cgroup paths and cleanup-dependent release. Missing usage refuses. CPU exhaustion is opt-in. | `capacity.vectors.json`, `reach-scheduler` |

#### MS-2 Worker plane

`reach-supervisor` runs under the same POC-REACH-CORE-001 command. Its integration tests drive an in-memory protocol-v1 worker double over pipes and, when `node` is installed, the real Node worker host stack (`poc/worker-host/fake_worker.mjs`) over child-process pipes.

| ID | Check | Evidence |
|---|---|---|
| CORE-SUP-01 | The capability HELLO carries versions, worker kind, capability, credit, max payload and the `monotonic-ms` clock; a refused, wrong-version, wrong-clock, wrong-kind, wrong-capability or malformed ACK, and a silent worker, never become a worker and release the scheduler slot after confirmed cleanup. | `reach-supervisor` `link.rs`, `node_worker.rs` |
| CORE-SUP-02 | Every request resolves exactly once. A worker lost mid-request gives `WORKER_LOST` with `dispatched` `No` only before the frame left Core and `Unknown` afterwards; no partial payload is returned; nothing is replayed. | `link.rs`, `node_worker.rs` |
| CORE-SUP-03 | A caller cancel or a deadline withdraws a queued request without writing it (`dispatched` No); a sent request is cancelled on the wire (`CANCELLED`, Unknown) and one the worker never answers becomes `WORKER_LOST` after the deadline plus grace and the worker is killed. | `link.rs` |
| CORE-SUP-04 | Credit back-pressure queues requests in order and writes nothing without credit; the application request limit returns `BUSY` (No); decision and close are exempt. | `link.rs` |
| CORE-SUP-05 | A malformed frame, bad magic, oversize payload, future generation or an invalid response shape fails the worker with the exact protocol error code; stale generations are dropped and counted; a second answer is a counted late response. | `link.rs` |
| CORE-SUP-06 | Parked decisions are validated (kind, target, expiry window, correlation order, numeric IPs, site id), bound to the parked deadline, single-use, and fail closed: an invalid registered-origin value sends nothing and the worker denies at its own deadline. A Node worker round-trips a destination decision. | `parked.rs` tests, `link.rs`, `node_worker.rs` |
| CORE-SUP-07 | Two-phase close runs `snapshot`, `dispose`, GOODBYE; an unresponsive worker is killed within a bounded time; dropping a handle kills the worker; the scheduler grant is released only when the worker is gone and its profile deleted. | `link.rs`, `node_worker.rs` |
| CORE-SUP-08 | The worker starts with the five-name environment allow-list only; the whole process group dies with the worker. | `env.rs` tests, `node_worker.rs` |
| CORE-SUP-09 | Reaping kills the browser sessions of a dead worker, never a reused PID, and a profile directory is removed only for a dead owner with the worker marker (never a link, foreign UID, unmarked or young directory). | `reap.rs` tests |
| CORE-NET-01 | Destination policy decides exactly like `mcp/dp_target.mjs` for DP, generic and site modes under restricted, open and conflicting-pin configurations (forbidden, non-public, operator ranges, translation prefixes, rebinding, unresolved, TLS untrusted/unreachable). | `crates/reach-netproxy/tests/vectors.rs` over `contract/netproxy-policy.vectors.json` |
| CORE-NET-02 | The certificate verifier decision, request-origin check and constructor refusals equal `cert-verify/verifier.mjs` (pin mismatch, validity window, error-code allow-list, missing or oversized certificate). | `tests/vectors.rs` over `contract/netproxy-verifier.vectors.json` |
| CORE-NET-03 | The vectors stay equal to the Node implementations. | `node --test contract/gen_netproxy_vectors.test.mjs` |
| CORE-NET-04 | Address, URL, IP and pin readers refuse every spelling that a URL parser would normalize. | unit tests in `address.rs`, `url.rs`, `ip.rs`, `pin.rs` |
| CORE-ART-01 | The artifact store answers every operation of the recorded scenarios exactly like `browser/session_artifacts.mjs`: upload lifecycle and refusals, quotas and reclaim order, ranged delivery and redelivery window, lifetime, session loss, captures and their memory limits, original and browser downloads, attachments and relay quota. | `crates/reach-artifact/tests/vectors.rs` over `contract/artifact.vectors.json` |
| CORE-ART-02 | The vectors stay equal to the Node store. | `node --test contract/gen_artifact_vectors.test.mjs` |
| CORE-ART-03 | File ids, media types, leaf names, URI components and PNG/source/tile rules follow the Node validators. | unit tests in `text.rs`, `png.rs` |
| CORE-SUP-CHROMIUM | The Rust supervisor drives the real Browser Worker with Chromium end to end, and a destination the Core refuses is never dialled. | `cargo test -p reach-supervisor --test chromium_worker -- --ignored` on a Chromium/loopback host |
| CORE-REG-01 | A registered site opens in a worker with a pinned origin, a viewer socket that is owner-only, no AI access before hand-back, a hand-back that needs the Core's verdict, a state snapshot with cookie and localStorage, and a restore from a staged handle that is read once. | `reach-supervisor/tests/chromium_registered.rs` (ignored; Node, Chromium, OpenSSL, loopback) |
| CORE-REG-02 | A hand-back the Core refuses, or answers out of order, never gives the AI the page. | same file, `a_hand_back_the_core_refuses_never_gives_the_ai_the_page` |
| CORE-REG-03 | A registered worker captures the viewport, serves the stored PNG by `read_artifact`, returns a JPEG preview, refuses captures while the person holds the browser, and refuses an unknown or malformed artifact ID; a public worker refuses `capture`, `preview`, `artifact_list`, `file_put` and `read_artifact` as `ROUTE_UNAVAILABLE`. | `poc/reach-core/crates/reach-supervisor/tests/chromium_registered.rs` (`a_registered_site_captures_previews_and_serves_artifact_bytes_by_the_worker`) and `chromium_worker.rs` (real Chromium, ignored by default); mutation: dropping the registered-only gate fails the public refusal. |
| CORE-PROXY-01 | The Core proxy refuses without its credentials, decides before it dials, tunnels a registered site only after the pinned peer is checked, admits only the site's port and 443 in canonical form, bounds authorities (64) and sockets (256), relays public plain HTTP without hop headers and tears every socket down on close. | `poc/reach-core/crates/reach-netproxy/src/proxy/tests.rs`; mutations: pin skipped, auth open, cap off by one, port limit lifted. |
| CORE-PROXY-02 | The worker's denial question is answered only with the proxy credentials, never relays, and a proxy of a registered site answers it too; every accepted connection is counted. | `reach-netproxy/src/proxy/tests.rs` (the denial question and accepted-connection tests) |
| CORE-PROXY-03 | A worker behind the Core's proxy gets the same decisions as a parked worker, refused tunnels end FORBIDDEN with the reason, one member's proxy refuses another's credentials, and no socket stays open after graceful close or kill. | `cargo test -p reach-compose --test chromium -- --ignored`; `cargo test -p reach-compose decisions` |
| CORE-PROXY-04 | The composed Core listens on its own address plus one proxy port per worker, starts Chromium with that port, reaches the pinned HTTPS fixture through it, and closes the port with the site. | `crates/reach-core/tests/chromium.rs` (run under `systemd-run --scope`; see ROADMAP MS-2g) |
| CORE-PROXY-05 | Public CONNECT admission equals the Node in-process proxy for the frozen authority list; recorded differences stay stricter or equal. | `cargo test -p reach-netproxy --test proxy_vectors`; `node --test contract/gen_netproxy_proxy_vectors.test.mjs` |
| BRW-PROXY-01 | The worker's external-proxy arguments are validated, produce the same Chromium flags and challenge credentials as the in-process proxy, treat a missing or failed answer as "not denied", and a navigation reads the verdict only after the questions in flight are answered. | `poc/browser/external_proxy.test.mjs`; `playwright_navigation.test.mjs` (barrier test) |
| CORE-ART-ADOPT-01 | A store adopts an artifact only with matching size and SHA-256, keeps the worker's descriptive fields, issues its own identity, refuses foreign origins, malformed descriptions and quota excess, and leaves nothing behind after a short, long, tampered or failing source. | `crates/reach-artifact/tests/adopt.rs` |
| CORE-ART-ADOPT-02 | A worker's export is a private regular file of exactly the stated size with a handle of exact keys; a mismatched, oversized or missing export is refused and leaves no file; the Core deletes the export after reading it and refuses links, other owners, wrong lengths, foreign generations and media types. | `poc/worker-host/result_spool.test.mjs`; `crates/reach-supervisor/src/spool.rs` tests |
| CORE-ART-ADOPT-03 | The worker's copy is released only after the Core's store holds the artifact; a failed take-over changes nothing; a failed release does not undo the take-over. A public worker routes neither `artifact_export` nor `artifact_drop`. | `cargo test -p reach-compose artifacts`; `poc/worker-host/worker_host.test.mjs` |
| CORE-ART-ADOPT-04 | Against a real registered site, a capture is taken over as the same bytes (PNG, equal SHA-256 to `read_artifact`), read back by range from the Core's store, and the worker then reports it `NOT_OBSERVED` with no export file left in its directory. | `crates/reach-supervisor/tests/chromium_registered.rs` (run under `systemd-run --scope`) |
| CORE-ART-LEND-01 | A file the Core lends is taken over by the worker only as its handle describes it (generation, media type, exact length, digest, regular file, owner, no links); a described file that is not right is removed, an unparsed handle names nothing; the worker's store verifies the digest while importing, accounts the quota, creates an `upload` with a new id and consumes the staged file on every outcome, leaving no residue after a refusal. A public worker routes `artifact_import` nowhere. | `poc/browser/session_artifacts.test.mjs`; `poc/worker-host/result_spool.test.mjs`; `poc/worker-host/worker_host.test.mjs` |
| CORE-ART-LEND-02 | The Core stages a lent file with size and digest verified while copying (short, long, different or failing sources leave no file; a taken name is never overwritten); `lend_artifacts` is all-or-nothing, releases the store's hold at once, maps worker statuses to the store's vocabulary, and `return_lent` counts copies the worker could not release. | `crates/reach-supervisor/src/spool.rs` tests; `cargo test -p reach-compose artifacts` |
| CORE-ART-LEND-03 | Against a real registered site, a file bigger than one chunk is lent from a reader and the worker holds the same bytes (SHA-256 equal) as an upload, a mismatching source is refused with no staged file left, and the upload is released on request (`NOT_OBSERVED` afterwards). | `crates/reach-supervisor/tests/chromium_registered.rs` (run under `systemd-run --scope`) |
| BRW-DL-01 | A download that outlasts the call's wait, or whose browser announcement has not arrived, is reported as `downloads_pending` (never silently absent), is delivered by `artifact_list` once finished, and is never counted both as running and as delivered. A loaded machine (UB10 download variants and original-file retrieval) neither loses nor misreports files. | `poc/browser/file_transfer.test.mjs`; `generic_browser.fixture.test.mjs` (`--test-name-pattern='UB10 '`, also under CPU overload: `/home/aella/scripts/dlstress2.sh`) |
| CORE-DEC-01 | A parked decision is answered for the member whose worker asked; registered origins come only from that member's registry and a failed lookup is never "not registered". | `reach-supervisor/tests/node_worker.rs` (member decision), `reach-compose` unit tests |
| CORE-DEC-02 | With real Chromium, destinations follow the netproxy policy, a refused destination is never dialled and a member's registered site is AUTH_REQUIRED for that member only. | `cargo test -p reach-compose --test chromium -- --ignored` on a Chromium/loopback host |

#### MS-2g Core binary composition

| ID | Check | Evidence |
|---|---|---|
| CORE-BIN-01 | Strict nested configuration rejects unknown and inline secret keys, non-loopback bind and non-private secret files. | `crates/reach-core/src/config.rs` |
| CORE-BIN-02 | A missing, foreign or expired viewer session refuses hand-back. An unavailable registry leaves the worker parked. A rejected hand-back sends a false verdict without dispatching return control. | `crates/reach-core/src/workers.rs` |
| CORE-BIN-03 | Health, owner refusal and member routes use the composed Gateway. Shutdown stops admission, ends leases, closes workers and flushes state even when a stage fails. | `crates/reach-core/src/lib.rs` |
| CORE-BIN-04 | Start the binary on an ephemeral loopback port, check health and owner-secret refusal, sign in to the member console, register and open a pinned HTTPS Chromium fixture, close the worker and send SIGTERM. | `crates/reach-core/tests/chromium.rs` (ignored by default, requires Node, Chromium, OpenSSL and loopback) |

Run the Cargo build, fmt, clippy and test gate with the binary crate's manifest until the binary is added to the parent workspace. Run the opt-in smoke with `cargo test --locked --offline --manifest-path crates/reach-core/Cargo.toml --test chromium -- --ignored` from `poc/reach-core`.

#### MS-3b Gateway browser and metadata contracts

| ID | Check | Evidence |
|---|---|---|
| CORE-GW-01 | Member invitation lockout, same-origin submissions, cookie renewal and clearing, roster rotation, authenticated pending polling and per-member link isolation. | `reach-gateway/tests/browser_contract.rs`, `gateway_browser.vectors.json` |
| CORE-GW-02 | Registered-site list, add, batch, rename and remove preserve member ownership. Foreign IDs fail, certificate policy and pins stay out of the response, and roster rotation during a probe prevents publication. | `node_member_channel_and_site_exchanges`, `site_validation_cannot_commit_after_roster_rotation` |
| CORE-GW-03 | OAuth resume is browser-bound, approval is member-bound and single-use, and continue still requires native authorization. A writer can consume only a matching, approved, live confirmation once. | `node_consent_exchanges_bind_resume_member_and_native_approval`, `node_confirmation_vectors` |
| CORE-GW-04 | CIMD rejects disallowed or mixed DNS answers, uses the checked numeric address, refuses redirects and invalid documents, and observes cache expiry. | `node_metadata_vectors_and_netproxy_refusals`, `fetch_framing_bounds_headers_and_body` |
| CORE-GW-05 | Regenerate Member Console, site registry, trusted consent, confirmation and CIMD witnesses from the unchanged Node modules. | `node --test contract/gen_gateway_browser.test.mjs` |
| CORE-GW-06 | Real loopback Member Console HTTP and Chromium cookie and pending form checks. | `cargo test --locked -p reach-gateway --test browser_contract -- --ignored` on a host with loopback and Playwright Chromium |

#### MS-3c Gateway composition contracts

| ID | Check | Evidence |
|---|---|---|
| CORE-GW-07 | Owner proof, lockout, strict cookie flags, cancellation and sign-out. Foreign owners and consoles cannot open pending links or viewer routes. Viewer driver status, Origin checks, readiness headers and parser failures follow the Node exchanges. | `owner_node_exchanges`, `viewer_node_http_status_and_owner_session`, existing viewer/socket tests |
| CORE-GW-08 | Desktop ticket and CSRF bind credential submission to one member console. Malformed forms and replay never dispatch credentials. Only the desktop credential POST can use the referrerless Origin exception. | `desktop_node_exchanges_and_one_use_console_bound_credentials`, `gateway_limits_null_origin_exception_to_desktop_post` |
| CORE-GW-09 | Registered direct links preserve the same-site hop, scope, per-member ticket isolation, viewer reuse, fixed failure text and the legacy registered-site POST. Logout during restoration cancels the binding. | `direct_site_node_exchanges_and_member_isolation`, `site_logout_during_restoration_cancels_the_binding` |
| CORE-GW-10 | Binding readiness and end status match Node. Parked marks require the same member and origin. Operations on one member/site saved record serialize. | `workspace_node_mapping_and_saved_record_serialization` |
| CORE-GW-11 | Extract the leaf SPKI and validity window using OpenSSL and compare with Node X509. On loopback check name and trust failures while dialing only the numeric address. | `certificate_facts_match_node_x509_fixture`, `openssl_loopback_pins_address_and_checks_original_name` (ignored in the managed sandbox) |
| CORE-GW-12 | Regenerate owner, viewer, desktop, direct-site, readiness, end-state and certificate facts from the Node references. Exercise real Chromium cookie and desktop form submission and verify one-use ticket isolation. | `node --test contract/gen_gateway_composition.test.mjs`; `gateway_chromium_owner_and_desktop_isolation` (ignored in the managed sandbox) |
| CORE-GW-13 | The Core binds a connection to the member who approved it and to that member's invitation fingerprint (kept with the grant): no console cookie, no approval; a removed member, a rotated invitation, a foreign or padded record ends the grant; a restarted Core honours the grant's own record. Through the assembled router a connector completes consent, approval, PKCE token exchange and MCP initialize and lists that member's tools; no token or a forged token is refused. | `cargo test -p reach-core` (`runtime::tests`, `tests::a_connector_authorizes_through_the_member_and_lists_that_members_tools`) |
| CORE-GW-14 | The member's site tools: list (state, control, evidence, stable link only while sign-in is pending), selection by identifier/alias/only site, add (reuse, prepare, batch lazy, strict keys, limit), login by site or origin with boolean `force`, authenticate (`signed_out: true` only), close keeps and logout discards the saved sign-in, update/remove need an explicit site and a valid change, `page_id` refused. | `cargo test -p reach-core` (`tools::tests`) and the assembled-router test |
| CORE-GW-15 | The member's page tools: only `browser_*` page operations are answered; `site_id`/`page_id` validated and removed from the worker input; page alone names its site; human control and sign-in gating; closed site opened; unreported page refused; deadline margin; result stamping and artifact URI qualification; timeout effect none/unknown; busy/lost/cancelled; stale browser result dropped; preview JPEG validation. | `cargo test -p reach-core` (`pages::tests`) and the assembled-router test |
| CORE-GW-16 | The TLS probe reads one verification result from a transcript however many session tickets add the same line; none, unreadable or differing lines are refused. | `cargo test -p reach-gateway --lib tls_probe` and the real-Chromium Core binary test run repeatedly |
| CORE-GW-17 | Artifact tools and adoption: whole capture / chunked file fetch joins to the original with per-chunk acknowledgement; every refusal (bad id/keys/limit/offset, closed site, expiry) carries its reason; viewing is only for small PNG/JPEG and never acknowledges a spooled preview; list qualifies URIs by site; `file_put` is refused under HUMAN_CONTROL and otherwise lands in the list; page results' captures/downloads are adopted once per worker id and an unadoptable one is not delivered; adopted ids pass `is_file_id`. | `cargo test -p reach-core --lib artifacts pages workers` |
| CORE-EVID-01 | A capture kept with `artifact_retain` outlives its site: it moves to the member's evidence store, stays listed/readable (original bytes, equal SHA-256) after the site and worker are gone; an unkept capture ends with its site; keeping twice holds it once; the 16-item/64 MiB limit refuses and loses nothing; evidence expires 24 hours after the retain; another member never sees it; sign-out deletes it; a signed-out store gives nothing to keep. | `cargo test -p reach-artifact --test evidence`; `cargo test -p reach-core --lib evidence` |
| CORE-EVID-02 | The tool: `artifact_retain` takes exactly `id` (a file id is refused as session-only), names its site or the one open site, answers the refusal status or `ARTIFACT_UNAVAILABLE`; after a site closed, list shows kept items stamped with their own `site_id`, each inside its own site. Node catalog, annotations, gateway catalog and contract differential carry the new tool (Native API carrier profiles unchanged). | `cargo test -p reach-core --lib artifacts`; `node --test mcp/tool_contract_differential.test.mjs mcp/tool_annotations.test.mjs mcp/native_read_batch.test.mjs reach-core/contract/gen_gateway.test.mjs` |
| CORE-EVID-03 | `/health` `artifacts` counts Browser and RDP captures as held bytes and splits preserved and temporary, with reclaim counts and per-member/per-session usage; the counters equal the stored items after save, remove, retain and expiry. L3: compare against the real stored files after a live run (NOT_RUN until the integrated deploy). | `cargo test -p reach-artifact --test evidence` |
| CORE-GW-18 | An upload action's files are lent to the browser for the call and given back after it, never after a timeout/cancellation; the caller sees the Core's file ids; ordinary calls and non-upload steps lend nothing; unknown/refused/nameless/non-string files stop the call before the page. | `cargo test -p reach-core --lib pages` |
| CORE-GW-19 | A public address opens the member's public context and is stamped with it; a registered origin goes to its site; batches, page ids, the context id and the lone open browser decide the route; invalid addresses/keys/surfaces are refused before a browser opens; a public page reaching a registered origin is redirected or told to use the registered context; a context ended meanwhile is not answered; site_list shows the context and all pages; site_close/logout end it. | `cargo test -p reach-core --lib` |
| CORE-GW-20 | site_request_control: argument validation, already-human browser answers with the sign-in state, AI-held browser is handed over (OK with the sign-in state and control url), refused as BUSY, CONTROL_UNAVAILABLE or SESSION_REQUIRED by what the worker says and left with the AI, no/other open site is SESSION_REQUIRED. | `cargo test -p reach-core --lib tools` |
| SCHED-6 | Footprint vs working set vs ceiling from cgroup files (22 GiB cold cache = 1 GiB footprint; hot cache visible in the working set; shared memory and unreclaimable memory count; reclaimable slab does not; wrap-free); memory.pressure/events parsing and malformed files; stress refusal lasts only while it lasts and only when enabled; memory use is reported before stress. | `cargo test -p reach-scheduler` |
| CORE-GW-21 | OAuth grants persist across a Core restart: a connector authorizes, the Core is rebuilt on the same state directory and the refresh token issues a working access token without consent; the sealed file and a 32-byte key are written where the Node gateway keeps them; the grant's member record is `{m,f}` (Node-written records accepted, long-key records refused); the key is created once, never replaced, and never invented for sealed grants whose key is gone. | `cargo test -p reach-core --lib`, `cargo test -p reach-gateway --test oauth` |
| CORE-GW-22 | Legacy state adoption: only the three Core namespaces are copied (source unchanged, others reported ignored, files 0600); identical re-run is a no-op without backup; a different live file is a conflict that writes nothing; empty, missing, overlapping, symlinked or invalid sources and short keys are refused with the store unchanged and no backup; the backup restores the previous store; `migrate-state` refuses a mismatched or missing session key and a running Core, and the Core assembles on the adopted state. | `cargo test -p reach-state`, `cargo test -p reach-core --lib migrate` |
| CORE-GW-23 | Deployment-compatible configuration: plain and central rosters parse to members, network policy and desktop targets; unreadable central rosters (version, size limits, unknown keys, credential-like desktop keys, wrong permissions) are refused whole; a central roster plus a `network` section is refused; owner-less configuration and `redirects` are accepted; the RDP worker runtime is validated (absolute paths, digest, capacity bounds, unknown keys); the Core assembles a central deployment without an owner and refuses desktop targets without the worker runtime and the reverse; SIGHUP reload counts added/removed/re-keyed members and refuses bad files and a changed desktop section. | `cargo test -p reach-core --lib config`, `cargo test -p reach-core --lib central` |
| CORE-GW-24 | Deploy safety: `reach-core check-config` refuses a short or loose key, an unreadable roster, a loose or parentless state directory and creates nothing; the switch refuses with a connection or an E2E marker or an unhealthy baseline and changes nothing; a refused configuration or key stops it before the Node gateway is stopped; every failure after the stop (migration, start, not ready, restarting, panic, even an exit) brings the Node gateway back with its state and backup intact; an upgrade backs up the Core state and a failed upgrade restores the previous release; rollback keeps and verifies the Core state, reports differences and never deletes; a backup that differs from its source is refused; a configured RDP worker is rebuilt from the deployed revision, pinned in the configuration and restored with it after a failed upgrade; `check-config` refuses a worker that is not the pinned build. The Core's launcher meets the real IronRDP worker (ignored test, run by g2 after building `poc/rdp/worker`). | `cargo test -p reach-core --lib check::`, `cargo test -p reach-core --lib -- --ignored the_real_worker`, `bash poc/reach-core/deploy/test-deploy.sh` |
| CORE-RDP-01 | Desktop targets: address policy (allow-list, forbidden ranges, mapped IPv4, names and zones refused), alias/pin/port/member rules, ≤ 16, member isolation by ID or alias, credential-like keys refused. | `cargo test -p reach-core --lib desktop::tests::targets` |
| CORE-RDP-02 | Credential record: exact worker format, escaping, size and control-character refusals, never reaches the worker unless a login is awaiting it; an RDP worker's events reach the Core as bounded vocabulary only and a browser link neither takes a credential nor forwards them. | `cargo test -p reach-core --lib desktop`, `cargo test -p reach-supervisor --test link` |
| CORE-RDP-03 | Desktop sessions: login to active, refused attempt and cooldown, retry windows, server disconnect, worker death, close, capacity and per-member capacity, worker start failures, verification failures, attempt timeout, idle tick, shutdown, member close, tools (list/login/close, input refusals, other members' desktops), gateway backend, profile `desktop` only for members with targets. | `cargo test -p reach-core --lib desktop`, `cargo test -p reach-core --lib runtime` |
| CORE-RDP-04 | Worker process start: changed or missing binary refused before anything starts, a worker that never connects is killed and leaves nothing, empty environment and private modes, startup sweep removes only dead launchers' private directories, strict directory-name parsing, runtime directory must be private. | `cargo test -p reach-core --lib desktop` |
| CORE-RDP-05 | The public tools on a desktop: a desktop is named only by an explicit `site_id` of the member's own, never implicitly, and a name shared with a browser site is `AMBIGUOUS_SITE`; sign-in required before anything reaches a worker; observe, capture (viewport, resolution resize, artifact kept and readable by the artifact tools), point, drag (button released after an unknown outcome), type, press, scroll under the controller's epoch; unissued, stale, expired and epoch-changed revisions refused before any input; a person in control stops the AI; browser-only tools say `ROUTE_UNAVAILABLE`; statuses stay in the catalogue's vocabulary. | `cargo test -p reach-core --lib desktop`, `cargo test -p reach-core --lib runtime`, `cargo test -p reach-core --lib artifacts` |
| CORE-RDP-RES-01 | A capture that asks for a resolution waits for state, not for a fixed time: the desktop must have the size (`resolution_applied`), then its picture must stay unchanged for the quiet time (500 ms; revision of 64-px looks every 100 ms, at most 10 s). `resolution_painted: true` says the server had stopped repainting; `false` with `resolution_applied: true` says the time was over while it was still painting (the picture may be incomplete); `resolution_applied: false` says the server kept its own size. | `cargo test -p reach-core --lib desktop` (the three resolution tests and `a_desktop_that_is_still_being_repainted_when_the_time_is_over_says_so`); L3: the QHD/UHD sequence in the next Owner sign-in |
| CORE-RDP-06 | The person's desktop viewer: `site_request_control` hands an active desktop to the person and answers with the viewer link (nothing to hand over before sign-in; extra arguments refused); the link opens nothing without the member's console session, the member it was made for, the page's current proof, the same origin and JSON for a POST; a new request retires the old link; the page shows the whole picture with revision, size and controller headers (204 when unchanged), CSP without inline script or style; the person's input reaches the desktop as the human of the epoch shown (older epoch, invalid input and out-of-bounds input reach nothing) while the AI is told `HUMAN_CONTROL`; hand-back gives the desktop to the AI at the next epoch and ends the viewer; a link nobody opened or left is reclaimed by the AI after its idle life, a used one is renewed; closing or ending the desktop ends the viewer; the page script sends only the Core's input vocabulary, in order, only while the person has control. | `cargo test -p reach-core --lib desktop`, `cargo test -p reach-gateway --lib desktop_next`, `node --test contract/gen_desktop_viewer.test.mjs` |
| CORE-RES-01 | Resources: the URI grammar (kind, optional site, id, a file's `?offset=N` only in canonical form); a read hands out exactly the artifact named (whole, chunk, or nothing for another kind, site, member, desktop, an ambiguous name or past the end); an answer that names artifacts links each one (captures, tiles, downloads, `file_put`, only batch steps that succeeded, only what the store describes) and an answer that names none is unchanged; only a session of protocol 2025-06-18 or later is offered links; the desktop reads its own frames. | `reach-core` artifacts, desktop and runtime tests, `reach-gateway/tests/mcp.rs`. |
| CORE-RES-02 | Resource read failures: an expired artifact answers -32602 with the expiry data only to a URI naming its kind (the tool's own answer shows no kind); a whole read over 8 MiB, or beyond 2 whole reads of one member at once, answers -32603 `ARTIFACT_READ_BUSY` with `use: artifact_fetch`; a place is given back when a read ends; another member's reads and a range read are not counted; the gateway turns a typed failure into the protocol error and anything else into `Resource unavailable`. | `reach-core` artifacts and runtime tests, `reach-gateway/tests/mcp.rs`. |
| CORE-UPL-01 | Real Chromium (ignored test, `chromium_registered`): a file the Core lends to a registered worker reaches the page's `<input type=file>` through `act_ref upload`; the page reports the same name, size and SHA-256 as the Core held (700 000 bytes), so the Core lending path replaces the worker `inputSpool` |
| CORE-BAK-01 | `backup-state`: a running Core (instance lock held) is not copied and leaves no directory; an existing target and a target inside the state root are refused; after damage to a sealed file `restore-state` puts it back byte for byte. `test-deploy.sh` (62 checks): an upgrade takes the plain copy and the `-native` backup, and an upgrade whose native backup fails exits 4 with the previous release still serving |
| CORE-MBR-01 | A member holds up to `member_workers` browsers (scheduler unit; real Chromium: two at once with separate profiles, a third refused, a place given back on close); the limit is 1..=4 in the configuration, unset means 4 |
| CORE-SCH-01 | Host worker budget: a desktop worker is admitted from the host's one scheduler before anything starts (a refusal starts nothing); a member holds a desktop beside its browser and each counts toward `max_workers`, the memory limit and the descriptor limit; an unattached grant is released. | `reach-scheduler` lib tests, `reach-core` desktop tests. |
| CORE-CTRL-01 | Browser hand-over: only a browser the AI has can be given, once; a refused hand-over leaves it with the AI; a returned hand-over keeps a restored session unconfirmed while a person's own sign-in replaces it; the real worker hands the signed-in session to a viewer for one lease, the AI has no page meanwhile, a second request is `BUSY`, and after the return the page and the sign-in are back. | `reach-core` workers and tools tests, `reach-supervisor/tests/chromium_registered.rs` (ignored, real Chromium). |
| CORE-CIMD-01 | Client metadata documents: with `client_metadata` configured the discovery announces them and a client named by an HTTPS address reaches the consent page when its document names an allowed callback; a document naming another callback is refused; without the setting nothing is announced or fetched and the client is unknown. The setting needs an absolute existing `curl` and a deadline of 1 to 30000 ms (default 8000). | `reach-core` lib tests `a_client_named_by_a_metadata_document_is_accepted_only_when_the_core_may_fetch_it` and `client_metadata_needs_an_absolute_existing_curl_and_a_bounded_deadline`. |

## Case freezing
Two kinds of case sets, both committed before any measurement:
- Technical sets CS-A1 (observation, navigation, outcome, mixed credential pages) and CS-A3 (capture, extraction, files) are authored by engineering from a native Chromium walk of Docs and DP and need no Owner input. Each case lists required witnesses (control, state, field, row, label, chart series) taken from the native view with the same role, data, viewport and filters.
- Report workflows E2E-01 to E2E-03 are frozen in `docs/A4_E2E_REQUESTS.md` (Owner-supplied 2026-12-07) from the Owner-supplied report requests (topic, template when supplied, time window, required fields) and the data actually present in the lab. Nothing is invented. These are needed before R20-A4 only; they do not block A1 to A3.
Thresholds are adopted by engineering at the baseline review of the first measurement, recorded in Issue #2 with the data, and not changed afterward merely to pass a failed case. The Owner is informed, and is asked only to waive a requirement.

## Stage A representative missions — owner-confirmed 2026-12-06
All three workflows are required Stage A qualifications, using actual Stellar Cyber Docs and an authorized Stellar Cyber DP Web UI (lab example aio.isoc.ooo). Run each in ChatGPT and Claude (six combinations). They are read, search, navigation, capture and download tasks; the AI client writes the report, not the gateway.
| ID | Report / target | Required browser capabilities and evidence |
|---|---|---|
| E2E-01 (A-DOC) | Technical Research Report — Stellar Cyber Docs (docs.stellarcyber.ai) | Native human sign-in and hand-back when required (including email OTP); navigate and search, identify the requested documentation version, extract exact sections and source links, retrieve relevant original images and PDF when available, deliver readable evidence and original files. |
| E2E-02 (A-DP security) | Security Investigation Report — DP Alerts and Cases | Navigate Dashboard, Alerts and Cases, set the requested time window and filters, select actual matching records, inspect distinct detail views, table rows and cells, Timeline, graph and observables where present; obtain targeted original captures and source identifiers. |
| E2E-03 (A-DP operations) | Operational Status Report — DP Dashboard, Sensor, Connector, System | Navigate the four UI areas, inspect visible system, cluster, sensor and connector status and other requested available metrics, retain actual status, time and scope and relevant table rows, capture readable original evidence; report missing or inaccessible values as such. No configuration changes. |
A-DP in existing regression references denotes the two DP workflows collectively; A-DOC denotes E2E-01. Compare required data and images against normal Chromium with the same role, context, time and filters. No API substitution for a failed browser step. Inspect client-rendered reports and original file hashes. Classify AI reasoning and formatting errors separately from observation, action, extraction and delivery failures. The workflows are browser milestone acceptance, independent of API expansion. T09 (O-05) is the separate adapter regression and exposed-surface qualification; all formal release-gate missions remain, and no missing required or advertised capability is automatically N/A.

Execution procedure per workflow and client: (1) frozen request file and witness list; (2) native baseline recorded by an independent human run (steps, final data, screenshots, file hashes); (3) the client runs the request through the MCP with the exact candidate; (4) the gateway trace (calls, bytes, latency, outcome facts) and the client transcript are kept; (5) compare data, images and files with the baseline; (6) classify each deviation by responsibility; (7) fix product defects and rerun only the affected case; (8) record the result with the evidence classes below.

## Metric definitions
| Metric | Definition |
|---|---|
| Required Element Recall | witnesses present in the observation output ÷ required witnesses (from the native view) |
| Data Extraction Completeness | rows, cells and fields returned equal to the native view ÷ native total; the `complete` flag must be correct |
| First-attempt Success | frozen actions whose first dispatch produced the expected native state ÷ frozen actions |
| Eventual Success | frozen actions reaching the expected native state within the case call budget, retrying only reads and non-executed dispatches |
| Action Outcome Accuracy | actions whose reported facts (document or route change, loading, ready, error) equal the observed truth ÷ actions |
| False Success | an action reported as done or changed while the native state shows otherwise (count) |
| Capture Fidelity | per capture: required witness boxes within 1 CSS pixel of the native layout, required labels and series legible to an independent reviewer, no clipping, requested pixel size and DPR delivered, pixels equal to the native Chromium screenshot (no mask or overlay) |
| Original File Integrity | files whose delivered SHA-256 equals the source ÷ files |
| Latency | p50 and p95 per tool operation and per workflow, same host and role as the native baseline |
| Tool Call Count, Response Size, Estimated Tokens | per workflow; tokens = UTF-8 bytes of tool results ÷ 4, an estimate |
| Resource Consumption | system CPU, PSS per browser process tree and per context (RSS is reported but not used for decisions, E4), process and context counts, start time, cleanup residue |

## Artifact lifecycle checks
| ID | Event | Expected | Level and status |
|---|---|---|---|
| AL-01 | MCP session replaced, grant unchanged | existing ids read back with the same SHA-256; site stays ready; login saves continue | L3 PASS (aio, Claude, three replacements); ChatGPT NOT_RUN |
| AL-02 | in-flight call when its MCP session is replaced | a call in flight is not cut off by a new session (C50): the newcomer gets 429 `session_capacity` with `Retry-After` and the call returns its own result; a revoked grant still ends it with `AUTH_REQUIRED`; no corrupted state | L2 PASS (`browser_http_supersede.test.mjs`, `browser_http_admission.test.mjs`: newcomer refused, working call finishes, a disconnected client's session is evicted, idle sessions still make room); real-client response L3 NOT_RUN |
| AL-03 | same member approves a new grant | old grant token 401; target login kept, no DP logout; earlier ids `ARTIFACT_UNAVAILABLE`, refs `STALE_REFERENCE`; new capture works | L1 UB14, L2 D09 PASS; real-client re-approval NOT_RUN |
| AL-04 | idle or absolute expiry | `ARTIFACT_EXPIRED` with the capture-again message; at most 64 expired ids remembered | L1 PASS |
| AL-05 | capacity (Node store: 8 items, 24 MiB, 8 MiB per PNG) | Node: only fully delivered captures are evicted, oldest first; otherwise `ARTIFACT_LIMIT`. Rust Core store: see AL-08; the Node behaviour is kept as the recorded vector and its deliberate differences are listed in `tests/vectors.rs` (`OBSERVATION_POLICY`) | L1 PASS |
| AL-06 | parallel reads on one binding | the later read is refused as busy, never as unavailable | L1 test added with 945e6d0; L3 PASS (aio) |
| AL-07 | logout, revoke, close, then service restart | artifacts deleted; spool removed; no state carried over | L1 PASS for the storage half (`file_spool.test.mjs`: clear and close leave no staged file in the spool, old ids read `NOT_OBSERVED`, a file still being attached is removed when the attachment ends; dead-owner spool sweep); real logout/revoke then service restart L3 NOT_RUN |
| AL-08 | Rust Core store under pressure (repeated observation; unread captures and spool frames) | a new capture is never refused for older unread observations: the oldest are replaced (never the newest batch, never one being read, never a file asked for, never a pinned item); `ARTIFACT_LIMIT` only when everything left is a deliverable not yet delivered or pinned | L1 PASS (`reach-artifact/tests/lifecycle.rs`: 9 tests); L3 NOT_RUN |
| AL-09 | pinned items (`retain`) | at most 4 per binding, never replaced, live up to 24 h; others end with the normal lifetime and leave nothing in the spool | L1 PASS (store API); MCP tool wiring not yet exposed (tool catalogue change) |
| AL-10 | one member over several sessions | per-member quota (256 MiB) over all of the member's sessions: the next session gets `FILE_QUOTA`, another member is unaffected, the share returns on close | L1 PASS |
| AL-11 | Core start after a crash | the browser artifact spool root is swept at start (`artifact_spool_swept` event); `/health` shows `artifacts.held_bytes`, `reclaimed_items`, `reclaimed_bytes`; desktop stores are ticked so a desktop session's pictures expire with their lifetime | L1 PASS (sweep, tick); L3 NOT_RUN |
| AL-12 | RDP session spool budget (80 MiB for frames and artifacts together) | the session's store is capped at 32 MiB (`ARTIFACT_BYTES`, with a compile-time check that it plus one 40 MiB frame stays below the budget), so unread captures never end the session with `SESSION_LIMIT` | L1 PASS (`lifecycle.rs`, const assertion); L3 NOT_RUN |
| DG-01 | deploy guard session count (`deploy/deploy-core.sh`: `with_person + desktops + (signed_in − saved)`) | a desktop session stops counting on close, server disconnect or idle expiry, for every member, and counts again on a new login; shutdown reads 0 | L1 PASS (`reach-core` desktop test `the_count_the_deploy_asks_for_follows_every_way_a_desktop_session_ends`; `deploy/test-deploy.sh` 70 checks) |

## Quality criteria
Immediate requirements (adopted now; no baseline needed):
| Requirement | Criterion |
|---|---|
| Zero false success | 0 in every frozen set |
| No replay of an uncertain write | 0 |
| Credential secrets | 0 canary values in any tool output, artifact metadata, diagnostic or log; password and OTP values absent from every text output; ordinary controls on the same page returned and operable |
| Original integrity | 100% SHA-256 match; no upscaling without `upscaled:true` |
| Required witnesses | 100% recall and completeness on the frozen sets; any omission is stated by `truncated` or `complete:false` |
| Ordinary UI | no mask or overlay anywhere; no whole-page refusal because of a credential field; captures equal the native screenshot |
| Isolation | no cross-owner access to sessions, refs, artifacts or state files |
| Session lifecycle | logout and revocation delete retained state; native expiry and MFA respected; no password replay |
| Client workflows | all three workflows in both clients, every required browser step, no invented result |
Baseline-calibrated (starting values are proposals; set after the first baseline review):
| Metric | Starting value | Calibrate by |
|---|---|---|
| First-attempt Success | at least 95% over at least 20 representative actions per site and client | native baseline and the first measured run |
| Eventual Success | 100% of required actions | fixed |
| Action Outcome Accuracy | 100% of frozen actions; every `unknown` justified by a failed reobserve | fixed once the facts exist |
| Latency, calls, bytes, tokens per workflow | none until measured | baseline versus candidate |
| Snapshot budget, dense-page threshold, view sizes | 8 s, from E7/E8 | A1 measurement on real DP pages |
| PNG limits | 8 MiB per artifact today | A3 measured sizes at QHD and UHD |
| Active context and process limits, topology | none until measured | A2 ten-user run |
| Snapshot interval and maximum snapshot age | none until measured | A2 restart matrix |

## Ten-user mixed workload
Ten distinct member identities (separate OAuth members and separate native sessions; the lab accounts may be shared where the target allows concurrent sessions), each with one Docs context and one DP context. Each user loops through scripted segments replayed from recorded E2E traces with think time: DP Alerts list, filter, open detail, capture; DP Dashboard and Sensor review; Docs search, read, fetch an image; idle periods that cross the idle timeout; one reconnect and one site switch per user. Sampling every 5 s: CPU, PSS per context and total, process count, tmp and state file counts. Record per-tool p50 and p95, error rate by class (product, target, client), and cleanup residue 5 minutes after the last close. Run once per topology candidate (DESIGN), then once on the final candidate in A4.

## Regression matrix
| ID | Contract |
|---|---|
| T01 | MCP connection, discovery and invalid input; no initial site selection needed for public access. |
| C43 | MCP JSON error contract: ratchet every browser and MCP status literal, distinguish denial from unproven isolation, verify that a dispatched unverified action requires observation, and check additive guidance through in-memory generic, artifact and workspace calls. Preserve existing errors, successful bodies, content order and `isError`. |
| T02 | Member Console input stays intact over 3/10/30 s while the pending region updates; multi-site registration, stable aliases, no overwrite, registry survives restart. |
| T03 | Native login, MFA and SSO as required; hand-back; viewer closure; O-06 central AI-exclusive continuation while the user's separate local browser stays usable without AI taking over local input; stop and revoke, temporary reauthentication; identity; expiry, revoke, reconnect; popup and tab sign-in; same-site two accounts; actual authentication and credential entry remain human-only (O-03). O-04: reconnect, switch, idle close, capacity eviction, service restart and `kill -9` matrix on Docs and DP; unit tests for the encrypted state (tamper, wrong key, wrong AAD, permissions, deletion on logout, revoke, remove and failed restore); identity isolation; native expiry and MFA; cleanup; no password replay. Record retention and restoration limits. |
| T04 | Public HTTP and HTTPS access without registration; links between public domains without enrollment; auth-required recovery and reuse of valid registered-site sessions; existing authorized private-network access and rejection outside that scope; destination, redirect and TLS behavior and upstream versus DataRelay Reach errors; native transport timing against direct Chromium. Only within approved test destinations and service boundaries. |
| T05 | Observation and action: named and unnamed controls, pointer-clickable generics, nested menus, table rows, selected values, scroll containers, virtualized lists, iframes, open shadow DOM, geometry, canvas and chart preview, tabs, popups, modals; dense-page budget (3000-row fixture returns a bounded result without error); ref resolution without full snapshot (E-RESOLVE); mixed pages with credential fields: non-credential controls and text remain available and credential canaries never appear in any view, in frames and shadow roots (O-03). |
| C45 | Raw text observation through MCP on a loopback Chromium fixture. Verify JSON, vendor JSON, XML and Markdown, decoded Unicode fidelity, BOM and invalid UTF-8 (NUL and CSV decoding are unit-level only: Chromium downloads NUL-bearing text and CSV instead of displaying it), lone surrogate replacement, empty body, bounded 10 MiB line, deep JSON, offset reconstruction, stale generation, isolation denial, unchanged attachment handling and stable output bytes for all existing views after masking opaque IDs and timing. Pure tests cover fixed limits, media types, decoder, JSON structure and viewer paging. |
| T-DET | Determinism of timing-sensitive fixtures. A state that a test needs (a document awaited, a follow-up navigation running, a viewer settled) is reached by an event and held by a barrier; a clock never decides which legitimate answer the product gives. Shared invariants for a refused read or action (`poc/browser/isolation_invariants.mjs`): exact body (STILL_LOADING `document_loading` or FORBIDDEN, both `credential_isolation:"unavailable"`, nothing of the page), the answer agrees with the journalled cause (`navigation_pending` only for STILL_LOADING), an action that already went in says `effect:"dispatched"` with `outcome_facts {dispatched:true}`, no credential or page text in any answer, no uncertain action is replayed (server request counts), a stale reference never acts, and the same session observes and is ready once the document arrives. Acceptance for a redesigned test: 30 consecutive passing runs on the real Chromium fixture, no deadline raised, no sleep added, no retry. Results: C29 never-settles 30/30, document_loading 30/30, native_login_handback 30/30, native_login_press 30/30, native_login_input 15/15, ready_deadline 8/8; public_popup, reference_stale_reason, dialog_control, native_screencast, action_settle, browser_semantics and the other native_login fixtures 8/8. |
| T06 | Outcome facts and ref lifecycle: route change versus document change, loading and error, selection confirmed by state during a route change, capture followed by action, no stale guess, no uncertain replay, no automatic return after a non-OK result. |
| T07 | Viewport, DPR, FHD, QHD and UHD device pixels, region, element and tile, complete charts, no ref loss after capture, `render` metadata and `upscaled` flag, PNG size limits, original PNG delivery; mixed-page evidence identical to the native screenshot; no mask, overlay or mask metadata on any path. |
| T08 | Text, structured rows, pagination, source metadata, original images and attachments; chunked transfer and client materialization. |
| T09 | O-05 separate adapter regression: existing exposed supported Native API catalog, discovery, native role and tenant scope, applicable approvals, actual results, readback and cleanup, through the actual public MCP surface. At fixture level, verify the 66-operation catalog freeze and exercise a Native API carrier alongside a Universal Browser Session at the same site, including independent session state and Native API logout. No new API implementation; never substitutes for a required browser step. |
| T10 | Ten concurrent users, independent contexts, lifecycle, capacity and error cleanup, no cross-owner access. |
| T11 | B: ordinary input, upload and reversible run-owned DP configuration with exact readback and cleanup, including non-credential controls on pages containing credential fields; credential entry remains human-only. |
| T12 | C: complex native visual manipulation with saved and rendered state and cleanup. |
| T13 | Follow-up compatibility: other applications and real external-IdP SSO. |
| T14 | Core and adapter separation: registered sites with or without a DP account use the same Universal Browser profile. Browser core modules do not import product adapters, and product URL and label catalogs stay in the Native API boundary. |

## Independent audit confirmation checks (2026-12-11)
Real-Chromium fixture tests registered in `poc/browser` `test:fixture`: `dialog_control.fixture.test.mjs` and `dialog_mcp.fixture.test.mjs` (D1: alert reported, beforeunload asked while the AI holds the page (accept leaves, dismiss and timeout stay) and reported in the human phase, confirm and prompt answered only explicitly, timeout, duplicate and foreign ids, batch stop, no wait behind a dialog); `generic_order.fixture.test.mjs` (D4: toolbar on the first page, 11/11 clickable elements once, native order and references kept); `dense_clickable.fixture.test.mjs` (D4 on a dense page: the 11 on-screen clickable elements once each with working references, children and inherited pointers not listed, controls below the screen kept out); `dense_snapshot_serial.fixture.test.mjs` (D3: one control snapshot at a time, controls inside controls, references usable, no selector intersection). `session_restore.fixture.test.mjs` and `session_persistence_wiring.test.mjs` cover the D2 storage counts. Measurement tool: `bench_observe_stages.mjs` (wall p50/p95, bytes, per-stage call counts on a shared fixture, `FILLER`, `BELOW` and `DENSE_THRESHOLD` variables); same fixture, alternating before and after runs.

MS-4 A2-1 compares dense batch items and serial AX items including order and reference presence. Each in-page name is checked against its candidate’s AI snapshot. The fixtures cover ambiguous names, nested controls, grid panes, disclosure ordering and a password/OTP value-read canary. MS-4 A2-2 projects pointer-cursor generic targets in page when they hold their own text; a wrapper with only element children, a role, an author label or a title stays on the AX path, and a credential-dependent candidate stays a candidate and takes the AX path instead of being dropped. The serial fixture therefore expects exactly 9 control snapshots (six group wrappers and three aria-labelledby buttons; before A2-2: 17 for six wrappers and eleven pointer targets) and at least 3 handle resolutions by reference (before: 11), which is the true fallback count, not a relaxed bound. The plain-button fixture requires zero control snapshots and selector-based handle resolutions during observation. Run the stage benchmark with `BELOW=0` and `BELOW=300` and record interactive p50 and p95, with a p50 target of 500 ms on the 6,103-node fixture.

## Legacy regression identifiers
tests.yaml and test names use earlier identifiers. Mapping: UB01, UB02 → T05; UB03, UB12, UB13, UB14 → T03; UB04 → T06; UB05, G05 → T07; UB06, UB15, A07 → T08 and the real client mission; UB07, V05, A08 → T10; UB08 → A-DP; UB09 → T14; UB10 → T08; UB11, G01 → T04; G02, G03 → T05; A01–A05 → T05, T06; A06 → T07; V01–V04 → T03 (viewer). Identifiers are kept in test names; this table is the only place they are interpreted.

## Responsibility attribution
For each failure record whether it is a product defect (observation, action, outcome, capture, delivery), AI-client behavior (planning, selection, report composition, client file handling), or a target-site limit (denial, outage, CAPTCHA, missing data, rejecting a restored session). Only the first counts against the product exit.

## Existing Web MCP reuse (O-08)
Compare browser-native Docs search and extraction with the existing Web MCP search technique under DESIGN. Record required-witness recall, source fidelity, pagination, calls, latency and maintenance. Select code, crate, interface reuse or native implementation by evidence and record it in DECISIONS. Reused delivery components are verified for original bytes and real client materialization under T08. No separate HTTP credential flow, product merger or independent search engine; reuse does not waive browser acceptance or add an API requirement.

## Remediation and completion (O-07)
Use the outcome-based rules in ROADMAP. Do not change a frozen witness or threshold merely to pass a failed case. Reproduce and correct in-scope product defects, run the cheapest relevant regression, then verify the affected real case. A repeated identical failure requires a different evidence-driven approach. Report genuine unresolved dependencies accurately and continue independent safe work. Do not repeat valid evidence without an invalidation reason. Formal gates keep their exact-candidate, affected-convergence and fresh complete confirmation requirements. Stop when the applicable frozen exits are satisfied.

## Evidence discipline
Use IMPLEMENTED, SYNTHETIC_TEST_PASS, REAL_BROWSER_PASS, REAL_CLIENT_PASS, FAIL, PARTIAL, NOT_RUN or BLOCKED with candidate, client, inputs, native comparison and actual result. Formal [SURFACE_RECONCILIATION](SURFACE_RECONCILIATION.md) and [FULL_USER_E2E](FULL_USER_E2E.md) keep canonical exact-candidate authority; Stage A is not a formal PASS.

## L3 live run, 2026-12-15 (dev service at 72eb542, one login session)

RDP target: customer jumphost (read-only actions only: capture, preview, hover).

| ID | Result | Evidence |
|---|---|---|
| CORE-RDP-RES-01 (L3) | PASS | FHD -> QHD -> UHD -> FHD -> QHD in one session; every change answered `resolution_applied: true`, `resolution_painted: true`; session stayed active. Capture rounds (full frame): FHD 134-253 ms, QHD 228-326 ms, UHD 515-657 ms (encode 465-626 ms; 1.02 s before the resolution work). Public tool offers only fhd/qhd/uhd; HD (1280x720) is not selectable, so it stays L1 only. |
| Region capture, 3 sizes | PASS | `region` + `picture_to_desktop` (divisor 1-3, origin) correct at FHD, QHD, UHD; the zoomed crop shows the window buttons right after a size change. Region round 4-8 ms. |
| Pointer coordinates | PASS (hover only) | hover at the window close button at UHD, QHD and FHD: the button is highlighted in a region capture taken afterwards (the "Close" tooltip also shows at UHD). Click and keyboard input were not run (customer system). |
| AL-08 / AL-12 (L3) | PASS | 6 unread UHD captures in a row (~14.2 MB each, ~85 MB in total): no `ARTIFACT_LIMIT`, no `SESSION_LIMIT`, session active; `/health.artifacts` held 28.4 MB (<= 32 MiB), `reclaimed_items` 5 -> 13, `reclaimed_bytes` 71 MB. Identical screen -> identical SHA-256 on every repeat. |
| Browser read-only checks | PASS | AIO (`/home`, `/cases`: row 2487 matches `listCases`), Docs (`/7.1.xs/Home.htm`), POC APAC (`/investigate/threat-hunting/search`): all signed in with no credential field and no new login. |
| BROWSER-BUSY-01 | OPEN (cause not confirmed; made observable) | The refusal body (`data.hint`) is made by the Node page guard, so the Core journal has no line for it by design (Core logged nothing for page calls). Audit: `run()` releases `busy` in `finally` on every exit; `goto` is bounded (15 s + 3 s settle); a read waits up to 5 s for the holder, an action is refused at once (spec C21). The incident fits an overlapping operation on the same page (an action is refused while any read or action runs; a polling client or parallel calls keep it held), not a stuck lock, but no log proved who held it, so it is not claimed as the cause. `page_id` is not the difference: the Core always forwards the page. Changes: the refusal now says `busy_by` (`read`/`action`/`batch`) and `busy_ms`, and the Core writes `page_busy site= page= op= busy_by= busy_ms=`. Tests: `browser_busy_lifecycle.test.mjs` (7), `pages.rs` unit test. Next: if it recurs, `busy_by`/`busy_ms` and the journal line name the holder. |
| MCP-API-01 | CLASSIFIED: Native API | `aio_mcp getCaseDetail` answers `Validation failed` when `include` holds two or more sections separated by commas (`summary,alerts`, `summary,scores`), though each section alone, and no `include`, work, and the tool description documents comma lists. Not a Reach defect; evidence for the Native API work, no change made there. |
| Not run | NOT_RUN | Gmail (closed for capacity, needs `site_login`; test mail needs an explicit recipient), MCP-13 dense page, Word/PPT report writing, DPI/scale, RDP 1/5/10 concurrency (needs separate Windows targets). |

## L3 live run part 2, 2026-12-16 (dev service at 72eb542, read-only except the Gmail test mail)

| Item | Result | Evidence |
|---|---|---|
| AIO case work (list, detail, related alerts, 3 UHD-free viewport captures, Word + PPT) | PASS | Case 2487; captures sha-checked against the sandbox copies; case data from `aio_mcp getCaseDetail`; Word 3 pages, PPT 5 slides |
| POC APAC case work (list 253 open, case 11508 detail, captures, Word + PPT) | PASS with limit | The app showed `Failed to retrieve alerts` and the Associated Alerts table stayed empty, so the reports stop at case summary level; Run Analysis and the Analysis/Response tabs were not run (state-changing risk) |
| Stellar Cyber Docs (search 59 hits, detail 20 337 chars read by offset paging, sizing page, captures, Word guide) | PASS | `/7.1.xs/Installation/SaaS/Server-Sensor-SaaS-Linux.htm`, `.../Virtual-Appliance-Sizing-Specifications.htm` |
| Gmail (saved sign-in restored, test mail to rick4u@rick.kr and rlee@stellarcyber.ai, Sent item) | PASS | Sent list shows `[TEST] DataRelay Reach Gmail send verification` at 12:56 AM to both |
| App-side self navigation | OBSERVED | POC APAC moved from case 11508 to 11507 with no call from us (`url_before` was the new case); same pattern as the AIO `/home` to `/respond/automation` redirect. Supports the BROWSER-BUSY-01 reading that the page URL can differ from the client's last navigation |
| Evidence survives site close | OPEN (risk) | Closing a site for capacity drops that site's captures from `artifact_list`: the 3 AIO captures were listed, then gone after Docs opened and the AIO site was closed to make room. The reports were safe only because the originals were already copied into the sandbox. Evidence must be pulled before a site can close |
| `/health.artifacts.held_bytes` | OPEN (observability) | Reads 0 while browser captures exist; it counts the desktop store only |
| `browser_observe` readiness | OPEN | `render.state` was READY with a visible Loading spinner (POC APAC alerts table), and on Gmail an `interactive` observe returned 0 items under `snapshot_budget` (479 controls, 8 s) |
| `browser_act_ref fill` on Gmail Subject | OPEN | Returned `outcome_unverified` although the value was set (seen in the screenshot) |
| `getCaseDetail include` with two or more sections | Native API defect | See MCP-API-01; evidence handed over, no change made |
| RDP remaining checks (DPI, input accuracy, latency, long session, multi-session) | NOT_RUN | The RDP session ended (desktops 0); needs a new owner login and a controlled Windows target |
| Concurrency 1/5/10, MCP-13 state matrix, ROADMAP and Work Packet update | NOT_RUN in this pass | Planned next |

| BROWSER-TAB-01 | FIXED (unit-level; live multi-tab run pending) | `tabAction` in `playwright_session.mjs` made every call in a tab hold a context-wide slot, so a read (observe, capture) in tab B refused an action in tab A with BROWSER_BUSY and the other way round, against C21 (a read waits on its own page's operation). The slot exists only so one tab's finished download is not attributed to another tab's action. Now `tab_action_gate.mjs`: reads (`observe`, `snapshot`, `capture`, `preview`, `inspect_ref`, `scroll`, `ready`) neither wait for nor hold another tab, actions in different tabs are still refused, and any call in flight still keeps the sign-in hand-back waiting. Tests: `tab_action_gate.test.mjs` (6); session suites 39/10/10/4/1/6 pass. |

## Final stabilization, WP1 and WP2 (2026-12-15, implemented and tested at L1/L2; dev service still at 72eb542, nothing deployed)

| ID | Result | Evidence |
|---|---|---|
| WP1-EVID-01 | L1 PASS, L3 NOT_RUN | `artifact_retain` keeps a browser capture in the member's evidence store (16 items, 64 MiB, 24 h, deleted on sign-out); it stays listed and readable after `site_close`, a closed worker and a site closed for capacity. See CORE-EVID-01..03 |
| WP1-HEALTH-01 | L1 PASS, L3 NOT_RUN | `/health.artifacts.held_bytes` counts files and captures; `browser_capture_bytes`, `rdp_capture_bytes`, `preserved_bytes`, `temporary_bytes`, `reclaimed_items`, `reclaimed_bytes`, usage per member and per session (digest, never the id). The L3 comparison with the real stored files is part of the integrated deploy run |
| WP1-RDP-01 | KNOWN LIMIT | An RDP frame kept with `artifact_retain` is held for its desktop session only (the desktop manager does not share the evidence store). Reports from RDP evidence copy the original PNG into the client first, as before |
| WP2-DENSE-01 | L2 PASS (4 fixtures), L3 NOT_RUN | `dense_snapshot_degrade.fixture.test.mjs`. Gmail `interactive` returned 0 items under `snapshot_budget` because the whole-page accessibility snapshot did not finish in 8 s and the answer fell back to nothing. An interactive read now degrades to the viewport-scoped DOM read with a fresh budget (`reason: snapshot_budget`, `truncated: true`, refs usable), and a document that was slow is read that way for 60 s. Compact keeps its fallback (it names `overview`, `rows`, `content`). The budget was not raised |
| WP2-READY-01 | L2 PASS (4 fixtures), L3 NOT_RUN | `render_readiness.fixture.test.mjs`. `render.state` also reports a visible unfinished progress indicator (`role=progressbar`, indeterminate `<progress>`), a pending main navigation and a child frame still loading. READY carries `basis` (what was checked) and `certainty: no_loading_signal`: it is the absence of signals, not proof that an application has drawn everything. Nothing site-specific, no sleep, no network-idle wait |
| WP2-FILL-01 | L2 PASS (6 fixtures), L3 NOT_RUN | `fill_settle.fixture.test.mjs`. Root cause of `outcome_unverified` with the value set: a single-page app that rewrites its own address as the person types (Gmail writes the draft into the URL) ended the observed scope, and the value check required the scope to be unchanged. The value is now confirmed against the element that was filled (same document, element still connected, not a credential field). Rewrites by the page within about 400 ms are caught as `changed`/`emptied`; a rewrite after about 0.9 s is not seen by any generic read. A real navigation to another document is still not confirmed. Fill is never replayed |
| WP2-BUSY-01 | VERIFIED SCOPE, root cause still OPEN | Multi-tab fix kept (`tab_action_gate`, `browser_busy_lifecycle`): reads in different tabs and a read beside an action run together; overlapping actions in different tabs and in one tab are refused with `busy_by`/`busy_ms`/`page_busy`; every end of an action (return, throw, cancel, deadline) releases the page and the gate; the gate belongs to the session and goes with it when the worker exits. The cross-tab action limit stays: Playwright attributes a download to the context, so two actions in flight could swap their results; there is no global lock for reads. Not proved: the exact holder in the earlier live BROWSER_BUSY (the app navigated itself, see the POC APAC case 11508 to 11507 observation) |
| WP2-CURSOR-01 | L2 PASS (4 fixtures), L3 NOT_RUN | `cursor_matrix.fixture.test.mjs` (MCP-13): 400 controls page once each, in order, in one revision; a control added between pages never mixes into a continuation; an address change, a new document and a closed tab refuse the cursor; a viewport-scoped answer on a dense page pages without repeats. No defect found; session restore and worker abnormal exit are covered by the registered-site and worker tests, not by this matrix |
| Test-suite hygiene | FIXED | `address_relation`, `browser_busy_lifecycle` and `tab_action_gate` tests were not in `npm test` (the registration test failed); registered. `worker_bench` C52 "two members and two rounds" fails in the full run and passes alone: it counts orphan processes on the host, so it needs a host without other browser runs (noted, not changed) |

### WP3 performance: Node in-process, Node supervisor and Rust supervisor (2026-12-16)

| ID | Result | Evidence |
|---|---|---|
| WP3-PERF-01 | MEASURED, no defect | Same host (dev-atlas, 8 vCPU), same fixture (`denseObservationHtml()` and a small page, served on loopback), same operations (navigate dense, observe compact, observe interactive, navigate small), 5 rounds, think 1500 ms, one real Chromium per member, members 1, 5 and 10, one backend at a time. Backends: Node in-process (`worker_bench.mjs --backend inproc`), Node supervisor with one Node Browser Worker per member (`--backend worker`) and the Rust supervisor with the same Node Browser Worker (`reach-supervisor/tests/bench_worker.rs`, ignored test, settings from `BENCH_MEMBERS`, `BENCH_ROUNDS`, `BENCH_THINK_MS`, `BENCH_DENSE_HTML`, `BENCH_OUT`). Reports: `/home/aella/reach-work/benchmarks/wp3-20261216/` (`node-*`, `rust-*.json` first run, `rust-e2e-*.json` with end-to-end times, `summary.txt`). Zero errors and no leftover profiles or processes in all 9 runs (20, 100 and 200 calls per backend). |
| WP3-PERF-02 | MEASURED | Measurement accuracy. A large result travels as a spool handle with no inline body; the first Rust harness counted that as an error and was fixed. A handle is no success on its own: the harness then reads and parses the spooled result (`read_result`) and records both times. Interactive observe is 14.4 KB here, so reading the spool adds 1-3 ms (10 members p50 673 reply, 674 end to end). The Node worker backend reads the spool inside the call (`worker-host/supervisor.mjs`), so its numbers are end to end already; Node in-process has no spool. Artifact capture and retain are NOT in this workload (see not measured). |

Per-call latency in ms (p50 / p95 / p99), end to end:

| Members | Operation | Node in-process | Node supervisor + worker | Rust supervisor + worker |
|---|---|---|---|---|
| 1 | navigate | 736 / 1029 / 1029 | 745 / 913 / 913 | 758 / 982 / 982 |
| 1 | observe compact | 225 / 312 / 312 | 238 / 308 / 308 | 242 / 257 / 257 |
| 1 | observe interactive | 444 / 605 / 605 | 464 / 555 / 555 | 490 / 572 / 572 |
| 5 | navigate | 830 / 1085 / 1099 | 805 / 1148 / 1236 | 820 / 1111 / 1262 |
| 5 | observe compact | 284 / 369 / 372 | 259 / 362 / 428 | 270 / 409 / 412 |
| 5 | observe interactive | 796 / 1166 / 1185 | 608 / 849 / 888 | 652 / 876 / 963 |
| 10 | navigate | 1096 / 1517 / 1552 | 874 / 1493 / 1524 | 815 / 1228 / 1549 |
| 10 | observe compact | 426 / 883 / 954 | 317 / 594 / 685 | 232 / 393 / 407 |
| 10 | observe interactive | 1187 / 1762 / 1785 | 775 / 1263 / 1281 | 674 / 1021 / 1119 |

Whole process tree (supervisor or Core process, Node workers, Chromium), same window:

| Members | Backend | Wall s | CPU s (average cores) | Supervisor-process CPU s | Peak tree RSS GB | Peak Chromium processes | Open (s) | Close (s) | Errors |
|---|---|---|---|---|---|---|---|---|---|
| 1 | Node in-process | 40.0 | 27.0 (0.68) | 19.3 | 0.79 | 7 | 0.58 | 0.09 | 0/20 |
| 1 | Node supervisor | 39.9 | 28.7 (0.72) | 18.1 | 0.93 | 7 | 2.14 | 0.56 | 0/20 |
| 1 | Rust supervisor | 42.2 | 19.5 (0.46) | 5.1 | 0.72 | 7 | 1.99 | 0.22 | 0/20 |
| 5 | Node in-process | 43.9 | 77.5 (1.77) | 38.4 | 2.92 | 35 | 0.76 | 0.18 | 0/100 |
| 5 | Node supervisor | 42.4 | 85.4 (2.01) | 29.4 | 3.68 | 35 | 2.49 | 2.08 | 0/100 |
| 5 | Rust supervisor | 44.9 | 84.5 (1.88) | 6.8 | 3.49 | 35 | 2.62 | 0.23 | 0/100 |
| 10 | Node in-process | 50.1 | 142.2 (2.84) | 60.2 | 5.49 | 70 | 1.28 | 0.32 | 0/200 |
| 10 | Node supervisor | 45.7 | 153.3 (3.35) | 39.2 | 7.28 | 70 | 3.72 | 3.69 | 0/200 |
| 10 | Rust supervisor | 46.6 | 146.8 (3.15) | 7.9 | 7.01 | 70 | 3.69 | 0.24 | 0/200 |

Open and close are the mean per member for the Node reports and the p50 for the Rust run.

Reading of the result (measured, one run per cell, run-to-run variation not removed: the first and second Rust run of the same cells differed by up to about 30% on p95 (5 members, observe compact)):

- Per-call latency is equal within noise at 1 and 5 members. At 10 members the worker backends are faster than in-process on observe (interactive p50 674 and 775 against 1187 ms) because the in-process backend shares one event loop.
- The whole system cost is not improved by the Rust supervisor: total CPU (147 against 153 s) and tree RSS (7.0 against 7.3 GB at 10 members) are within noise of the Node supervisor, and in-process is cheapest (142 s, 5.5 GB) because it has no worker process per member. Chromium and the Node worker are the cost; the supervisor-process CPU falls from 39 s (26% of the tree) to 8 s (5%), so the supervisor is not the bottleneck.
- Session open is slower with workers (10 members p50 3.7 s against 1.3 s); close is fast with the Rust supervisor (0.24 s against 3.7 s). Open is the `playwright` import plus ten Chromium launches on 8 cores. The known candidate (start the worker at lease time) is not applied; no measurement shows it is blocking.
- Per Browser Worker (10 members, tree): about 0.70 GB RSS and 14.7 CPU-s per member over the 46 s window (about 0.3 core), 7 Chromium processes each.
- Not directly comparable, kept separate: Node in-process runs the browser in the Core process (no worker, no IPC), so its supervisor-process CPU contains the browser driver work; Node supervisor and Rust supervisor run the same worker, so the supervisor-process CPU and open/close cells compare the supervisors only.
- Not measured: disk and network I/O (loopback fixture, Chromium profile on tmpfs), IPC cost on its own (inside the call latency), artifact capture, retain and reclaim cost, real remote sites. The dev service was idle but present on the host during the runs.
- No performance regression found, so no bottleneck change was made, and no Rust conversion beyond the existing plan is proposed on this evidence.

| ID | Result | Evidence |
|---|---|---|
| WP3-CHURN-01 | PASS (Rust supervisor, real Chromium) | `session_churn_and_abnormal_exit_leave_nothing_behind` in `bench_worker.rs`: members start a worker, open, navigate the dense page, observe interactive, navigate, close; every third cycle the worker is killed (`CloseMode::Immediate`) while an interactive observe is in flight. After every cycle the test waits (10 s bound) for zero Chromium and Node processes below the test process, checks that the scheduler holds no capacity and, at the end, that no `isoc-playwright-*` profile directory is left. 3 members x 6 cycles, 5 x 30 and 10 x 12: 288 sessions, 16 killed, 0 failures, 0 leftover profiles, tree RSS 0 after every cycle (no growth across 30 cycles), session ready p50 2.1 / 2.6 / 4.4 s (p95 2.4 / 3.7 / 5.4 s, max 6.4 s at 10 members). A request in flight at the kill returns (it does not hang) and the next session of the same member starts normally. Reports `rust-churn-*.json` in the WP3 benchmark directory. |
| WP3-SOAK-01 | REUSED | Earlier soak (5 members x 100 rounds): 0 errors, no RSS growth, PSS 2.43 GB. Not repeated: the churn run above and the 5-user mixed run cover the new code paths; a 24 h run is NOT_RUN (the milestone target stays open). |
| WP3-RDP-01 | NOT_RUN | No controlled multi-user Windows target is available to this session (the customer jumphost is read-only and single-seat). The IronRDP worker numbers stay the single-session ones recorded in MS-7c; nothing synthetic is presented as a Windows multi-session result. |
| WP3-MIXED-01 | PARTIAL | Multi-tab reads and actions, BROWSER_BUSY refusal and lock release are covered by the fixture suites (`tab_action_gate`, `browser_busy_lifecycle`, `cursor_matrix`). Artifact create, retain and reclaim under load is covered at unit level (`reach-artifact/tests/evidence.rs`: limits, expiry, repeat, isolation) and live proof is part of the integrated deploy. A Browser plus RDP mixed load needs the Windows target above (NOT_RUN). |

## Real-use findings of 2026-12-16 (ChatGPT on a customer console, nine problems)

Source: the Work Packet of the AI-SOC Analyst project (sections 45-88) and the Core journal of the dev service
(`journalctl -u reach-core-dev`, 2026-12-15). The dev service still runs 72eb542; nothing below is deployed yet.

| Problem | Classification | Evidence |
|---|---|---|
| P0-1 page_unresponsive, BROWSER_UNAVAILABLE after a click | PARTIALLY_FIXED (answer wording fixed, cause is the page) | about 25 journal events, all `cause=scan_deadline` at 8.25 s, nearly all with `main=unresponsive` and most at `stage=scan rounds=0` (the first read never answered): the page's main thread did not answer for more than 8 s right after the click. The session is not disposed by this answer (a hung call is, by its own timeout). Reproduced with a real Chromium: PAGE-STALL-01 |
| P0-2 credential_isolation_unavailable on read-only navigation | NOT_AN_ISOLATION_DEFECT, answer fixed | The same events: the isolation check could not read a page that does not answer. No state is reset by a DOM change. Skipping the O(N) dominance walk on pages without a credential field was tried and rejected: it shortens the window in which a changing frame tree is caught and fails two C29 tests, so the boundary stays as it is |
| P0-3 click reported failed but the page navigated | FIXED in this change | PAGE-STALL-01: a click the page received is answered OUTCOME_UNVERIFIED reason `page_unresponsive`, `effect=dispatched`, `outcome_facts.dispatched=true`, never BROWSER_UNAVAILABLE; the page received it once and nothing is replayed. Fill/search verification: WP2 (implemented, not deployed) |
| P0-4 artifact_fetch ARTIFACT_UNAVAILABLE after capture | IMPLEMENTED_NOT_DEPLOYED | The store is per site session; a capture ends with its session. `artifact_retain` (12a5469) moves it to the member's evidence store (one ordinary ArtifactStore, no new store). Real MCP check after deploy |
| P1-1 UPSTREAM_EXPIRED, saved sign-in without a session | EXPECTED_BEHAVIOR (upstream cookie expiry) | `session_ended reason=UPSTREAM_EXPIRED` ends the session when a login cookie expires; the journal shows `session_restore result=restored kept=true` from the periodic saved state. Context recovered after a restore is not verified |
| P1-2 stage total 9 against Associated Alerts 0 of 0 | UPSTREAM_ISSUE, not reproduced here | The console's own "Failed to retrieve alerts". Reach reports what is on the screen. READY is no claim that data finished loading (WP2 render signals, implemented, not deployed) |
| P1-3 Date Picker, modal close, large Alert JSON | IMPLEMENTED_NOT_DEPLOYED | WP2 cursor matrix and dense degrade. Real E2E pending |
| P1-4 TIMEOUT "agent did not complete the job" | NOT_REACH (DataRelay Link / agent exec layer) | Reproduced in this session: a foreground command above about 30 s is killed, and a call can time out even for a 28 s sleep. job_start/job_poll exists and is the way for long work. Separate improvement item, not changed here |

PAGE-STALL-01 (`poc/browser/page_stall_after_click.fixture.test.mjs`, real Chromium): the page receives the click, then
its main thread is busy for 9.5 s. Before the change the answer was `BROWSER_UNAVAILABLE reason=page_unresponsive`
(reproduced); after it, `OUTCOME_UNVERIFIED reason=page_unresponsive effect=dispatched`. The same session reads again once
the page answers and the click was received once.

### Live checks on the dev service at cfb776d (2026-12-16)

The dev service was upgraded from 72eb542 to cfb776d after the deploy guard passed (no desktop session, no person at a screen, every sign-in saved). The restart ended every browser session and the in-memory Evidence vault, so saved sign-ins came back as `restored_unverified` (AIO, Gmail) or as login required (POC APAC, Docs, RDP). No mail was sent.

| Check | Result |
|---|---|
| Running binary | `reach-core.cfb776d6...` serves on 18548; `/health` shows the new keys `evidence`, `preserved_bytes`, `browser_capture_bytes` and every session count 0 |
| Gmail dense interactive observe | 483 items of a 5471-node page, truncated with `next_cursor`, render READY (`no_loading_signal`), snapshot 1.5 s |
| Gmail viewport capture then fetch | OK, 1280x720, 158784 bytes |
| `artifact_retain` through the real MCP | `retained:true`, `preserved:"member"`, 24 h from retain |
| After `site_close` | `artifact_list` still lists the capture and `artifact_fetch` returns the whole file; local `sha256sum` and size equal the capture metadata |
| `/health` against holdings | evidence 1 item 158784 B equals `held_bytes` and `preserved_bytes` |
| CI on cfb776d | `affected-tests / affected` success, `enforcement-reconcile` success, `adoption-compliance` success, `governance-floor` skipped. It had failed on de3d7ca, 12a5469, 1c389be and 8497624; the C51 boundary-inventory row fixed in cfb776d is the likely cause (the earlier logs need authentication, so the cause is not verified) |

Observation, not a defect: the capture's `uri` carries the site id while the fetch resource uri omits it; both read the same artifact.

NOT RUN (login by the Owner is still pending, not re-requested): the POC APAC Case, Alert, Alert JSON, Find Original Records, capture, retain, site close and re-fetch run; multi-tab and READY accuracy on AIO and POC APAC; live BROWSER_BUSY diagnostics; RDP read-only checks; Word and PPT from preserved images; multi-user isolation. They stay unverified and are not counted as passed.

Classification of the remainder:

- Blocking defects: none known.
- Operable, needs improvement: the O(N) dominance walk keeps a page-stall window of several seconds before the answer (the answer is now truthful, `OUTCOME_UNVERIFIED page_unresponsive`); the Core restart ends the Evidence vault and every saved sign-in becomes `restored_unverified`.
- Optional optimisation: skipping the dominance walk when a page has 0 credential fields needs a design that keeps the two C29 invariants; the first attempt was rejected.
- Unverified for lack of an external environment: prod-atlas sizing, real RDP concurrency, 24 h run, PR checks that need authentication.

### Real E2E on POC APAC, AIO and Docs at cfb776d (2026-12-16, one Owner login, read-only)

POC APAC (case 2660, JJNET, an XDR alert), no data changed. Every step ran through the real MCP on the dev service at cfb776d.

| Step | Result |
|---|---|
| Case list, case detail, Associated Alerts | OK; 1 alert, the table was shown (no "Failed to retrieve alerts" this time) |
| Alert detail and Alert JSON | OK; the whole JSON (11931 characters) came in one `content` read |
| Find original records, search conditions | OK; the search URL carries alert_id 2821636, tenant JJNET, the 120 s window around the alert timestamp and the Syslog index, all equal to the alert JSON; 1 original event |
| Capture of the alert and of the original event | OK; 1280x720, 118349 and 75273 bytes |
| `artifact_retain`, then `site_close`, then `artifact_list` and `artifact_fetch` | OK; both kept captures were fetched whole after the site closed and the SHA-256 equals the capture metadata (6426b631..., f3431c37...); `/health` evidence 3 items 352406 B equals 158784 (Gmail, earlier) + 118349 + 75273 |

Real-use findings in the same run:

- Opening the case from the list was applied, and the answer was `OUTCOME_UNVERIFIED credential_isolation_unavailable`. The Core journal says `isolation_denied cause=scan_deadline main=complete stage=dominance ms=8153`: on a page of about 2000 nodes the dominance walk alone used the 8 s budget while the main thread was fine. This is the optional optimisation of the remainder (skip the walk when a page has no credential field, with a design that keeps the C29 invariants) seen on a real page; it is not a stalled page. The answer is truthful and the page state was right.
- Following "Find original records" opened a threat-hunting search page that held the main thread for about one minute (renderer 70 % CPU, 1.5 GB). The answer was `OUTCOME_UNVERIFIED page_unresponsive effect=dispatched` and `browser_ready` said `BROWSER_UNAVAILABLE page_unresponsive`; nothing was replayed; after the page answered the click had been applied exactly once (the cfb776d answer fix, seen on a real page). The search results were then read normally.
- Two clicks on the row's "Find original records" link while the alert drawer was open had no effect, because the drawer covers the row actions; both were answered `OUTCOME_UNVERIFIED` and the page did not change, which is true. Closing the drawer first made the link reachable.
- 4 `isolation_denied` journal events in about 12 minutes of the session.

AIO `/cases` straight after the navigation: the table was empty on screen and `observe` said `LOADING` (`requests_in_flight`); once the rows were there it said `READY`. No false READY and no false LOADING was seen in this run. Note for callers: `browser_ready` with only the page heading as witness answers READY while the table is still empty; the witness has to be a data element. The AIO app again moved the page by itself (`url_before` was `/respond/automation`). Docs: home page read OK.

RDP: the desktop session closed on its own 5 minutes after the Owner's login because nothing touched it (`IDLE` in `desktop.rs`, inherited from the Node supervisor's `idleMs`) while POC APAC was being worked; Core wrote no `desktop_ended` line for this idle close, so the journal cannot tell it from a host that hung up (an observability gap to fix). Order of the next session: RDP first, immediately after the login.

NOT RUN in this run: multi-tab on real pages (no MCP tool opens a second tab and `browser_act_ref` takes no click modifier), live BROWSER_BUSY, multi-user isolation, Word and PPT from the kept images, the RDP read-only checks (see above).

## RDP login lifecycle, 2026-12-16 (implemented and tested at L1/L2, not deployed)

Finding: the 120 s `AUTH_WAIT` only governs the wait for the worker's NLA result after the credential was handed over; it is not the time before the person opens the link. The real defects were: (1) the link issue started a worker and dialled the host, so a prepared `auth_required` session sat idle and the 5 minute `IDLE` tick could close it; (2) the form never started a 10 minute clock when opened, so it stayed valid until issue plus 30 minutes; (3) `retire` took the live handle first, so the pump's guard failed and no `desktop_ended` line was written for idle, close and shutdown, and an auth wait expiry wrote nothing but the attempt line.

Tests (reach-core `desktop::tests`, reach-gateway): a link holds no worker and no slot until submit; the form is good for 10 minutes from the first GET and a HEAD does not start it; 25 minutes away from the link still works until the form is opened; every way a session ends leaves exactly one line with a reason and no `reason=unspecified`; a line per state entered; no credential in any line. Existing assertions that expected an eager `auth_required` after link issue were replaced by the stronger contract (`spawned == 0`, state `none`, `login == link_pending`); none were removed.

Mutation checks (each made the intended new tests fail, then the sources were restored and compared): eager `begin` at issue (5 failures), no once-guard on the end line (1), form does not start its 10 minutes (1), close writes no reason (1).

Results: `cargo test -p reach-core --lib desktop::` 113 passed, 0 failed, 1 ignored; `cargo test -p reach-gateway` all passed; `cargo fmt --check` clean; clippy with `-D warnings` clean.

NOT_RUN (lacking environment, not a product defect): real RDP against the jumphost after the new lifecycle (needs one Owner login): DPI and scaling, click and keyboard accuracy, input to screen latency, long session, multi-session isolation, artifact retention and re-fetch, and the auth-wait-expiry and normal-end events in the real journal. No new login link was issued.

## RDP real E2E on at-secu-jumphost at 4023365, 2026-12-16 (one Owner login, read-only)

One login link was issued once, after code, tests, deploy and scenario were ready. The Owner signed in at 02:20 UTC and the session was worked immediately. Customer jumphost: read-only actions only.

Passed (real session):
- Lifecycle journal in order: `desktop_login link_issued`, `form_opened`, `form_submitted`, then `desktop_state` none>connecting>auth_required>authenticating>active. Before the form was submitted `desktop_list` said `state none`, `login link_pending`: the link held no worker and no connection.
- Capture FHD 1920x1080 (round 162-173 ms, 2.9 MB), region 640x360 (42 ms), 160x100 at zoom 4 (17 ms), 160x40 (7 ms), UHD 3840x2160 (528 ms, 14.4 MB), back to FHD (162 ms). `artifact_fetch` of a region capture: size and SHA-256 equal to the capture answer. `artifact_view` shows the PowerShell window and desktop correctly.
- Pointer accuracy (hover only, 1920x1080): (38,30) highlighted the Recycle Bin, (1021,256) highlighted the window's close button.
- Idle end: untouched for 5 minutes the session ended with `desktop_ended phase=active reason=idle how=ACTIVE last=status:active worker_alive=yes lasted_s=408` and `desktop_reclaimed clean=true`; exactly one end line. This is the line that was missing before the lifecycle fix.

Defect found by the real run (product defect, fixed): `artifact_retain` on a desktop answered `SITE_UNAVAILABLE`. Cause: `artifact_retain` was missing from `ROUTED` in `desktop/mcp.rs`, so the call went to the browser artifact store; no test had called it for a desktop. Test first (failed: the desktop route returned nothing), then the one-line fix (`ROUTED` 24 to 25); `desktop::` 113 passed, workspace 450 passed, clippy clean. Not yet verified live: needs a new login after the fix is deployed.

NOT_RUN, lacking environment or safe controls (not product defects): click and keyboard accuracy (typing or clicking on a customer jumphost is not read-only; needs a controlled Windows host), input-to-screen latency for input (hover was delivered, the capture shows the effect, but no timed input loop), DPI scaling other than the capture resolutions above, long session beyond 7 minutes (idle ended it), multi-session isolation (one member only), `artifact_retain` and re-fetch after the fix, `auth_wait_expired` in the real journal (needs a host that never answers NLA), `core_shutdown` on a real session (the deploy of the fix will end no session because none is open).

## Final operations stabilization, 2026-12-16 (c8ea63a and the docs commit 0e20ded were deployed to dev at 03:06 UTC)

| ID | Result | Evidence |
|---|---|---|
| OPS-AUTH-01 | ROOT CAUSE FOUND, no data loss | After the 4023365 and 504fefc deploys AIO, POC APAC and Docs showed no login while Gmail did. The four encrypted snapshots and `state.key` are byte-identical in both pre-upgrade backups and the live state (manifests compared; each commit re-creates the files, which explains the new mtimes). Metadata decrypted from the backup, values never printed: AIO saved 01:51 and its upstream session ended about 01:55; Docs ended about 01:58; POC APAC saved at the deploy stop (02:11:46, `session_saved trigger=close result=saved`) and its upstream ended about 02:26; Gmail upstream is valid for 167 more hours. The three lost logins were the upstream application sessions (about 1 hour) ending, not the deploy. The deploy guard judged correctly (only POC APAC was live and it saved). Gmail came back across two deploys with no login (`site_login` ready, `auth_evidence restored_unverified`, inbox observed). |
| OPS-AUTH-02 | FIXED, L2 | Product gap found on the way: a saved sign-in that `restore` judged unusable (upstream expired, too old, native expiry passed, no cookie left, unreadable) was deleted without a word, so "nothing saved" and "saved but expired" looked the same. `workers.rs` now returns a reason (`upstream_expired`, `too_old`, `native_expired`, `empty`, `unreadable`), writes `session_restore ... result=discarded reason=... kept=false` to the journal, and `site_login` answers `restore_failed` with `saved_sign_in:false`. No site-specific code, nothing about credential protection changed. Tests: `a_saved_sign_in_that_cannot_be_used_says_why`, `restoring_a_sign_in_that_aged_out_reports_why_and_removes_it_once`. Not changed and recorded: `site_list` is built from live workers only, so a site with a saved snapshot and no worker still shows `auth_state none`. |
| OPS-ROUTE-01 | FIXED, L2 contract | `artifact_retain` had no desktop route (504fefc). The audit now derives the expectation from the catalogue: `a_desktop_claims_every_tool_the_catalogue_binds_to_a_site_and_no_other` reads `contract/gateway_catalog.json`, takes every tool whose schema carries `site_id` (25) and requires that the desktop router claims each one, that every `ROUTED` name is bound and that no never-bound tool is claimed. Mutation: removing one `ROUTED` name made this test and the capture test fail; the source was restored and compared. `runtime.rs` adds MCP entry-point assertions: `artifact_retain`, `artifact_fetch` and `artifact_view` with a desktop `site_id` answer `ARTIFACT_UNAVAILABLE` for an unknown id (not `SITE_UNAVAILABLE`), and `artifact_list` with a desktop `site_id` is routed. Note: that runtime test alone did not fail under the mutation, so the contract test is the one that guards the registration. |
| OPS-ROUTE-02 | CONFIRMED live at 0e20ded (see the RDP live section below) | The live `artifact_list` that answered an empty list was called without `site_id`; without it the call reads the Browser artifact store, which holds nothing for an RDP desktop. With a desktop `site_id` the list returns the desktop's frames at L2. Live confirmation is part of the next RDP login. |
| OPS-RDP-01 | L2 (clock control and fault injection), not live | Link 30 min (`link_expired`), form 10 min from the first GET (a HEAD does not start it), NLA response 120 s (`auth_wait_expired`; the 120 s is the NLA response timeout after the credential was handed over, not the time before the person opens the link), Core shutdown (`core_shutdown`), worker error and worker gone, exactly one `desktop_ended` per session, and reclaim lines are covered by existing tests in `desktop::tests` with a controllable clock; no new test was needed. Live-verified earlier (02:20 UTC at 4023365): link, form, allocation at submit, state transitions, FHD/UHD/region capture, SHA-256, hover, idle end after 408 s and `desktop_reclaimed clean=true`. NOT_RUN live: link expiry, form expiry, NLA expiry, Core shutdown, worker abnormal end. |
| OPS-WP3-01 | REUSED, no re-measure | The WP3 comparison and churn results above stand; nothing changed in the measured paths. 5 members: about 1.7-2.0 average cores, 3.5 GB summed RSS, 1.6 GB PSS; 10 members: about 3.2-3.4 cores, 7.0 GB summed RSS, 3.0 GB PSS, p95 observe interactive 0.9-1.3 s. Recommended server sizes in DESIGN (8 vCPU/16 GB for 5, 16 vCPU/32 GB for 10) stay. `prod-atlas` is not reachable from this session: UNVERIFIED. |
| OPS-WP3-02 | EXPLAINED, not a defect (attribution from the journal, not by pid) | The 5-member x 100-round soak report lists one profile directory and 7 processes under `leftovers`. The harness counts new profile directories and Chromium processes that appeared after its baseline, whoever started them. The dev service started its own Browser session (`session=8c643e7d`, POC APAC) inside the soak window and closed it at 15:23:56 (`session_saved trigger=close`), after the soak ended at 15:19. One Chromium family is 7 processes. The processes are gone now, so a pid match is not possible. The Rust churn run (288 sessions, 16 killed, no dev session alive) left nothing. |
| OPS-GIT-01 | REMOTE HEAD VERIFIED, CI UNVERIFIED | `git ls-remote` over the session's read-only git access: `codex/remaining-goal-20261130` was 504fefc before this push; the push of c8ea63a went through the normal aella credential. The check results for c8ea63a cannot be read from this session (`gh` is not installed on the dev host, the Claude session API answers 403 for an unattached repository, and attaching with push credentials was not needed for a read). CI for c8ea63a stays unverified. No change was made to the ChatGPT Native API branches. |

Gate for c8ea63a: `cargo fmt --check` clean, clippy `-D warnings` clean, full `cargo test` 453 passed, 0 failed, pre-push `PREPUSH-OK`.

## RDP live E2E at 0e20ded, 2026-12-16 03:10-03:24 UTC (one Owner login, read-only, no click or typing)

| ID | Result | Evidence |
|---|---|---|
| RDP-LIVE-01 | PASS | `artifact_retain` through the real MCP on a desktop answers `OK` (the 504fefc routing fix works live). `artifact_list` with the desktop `site_id` lists every capture (5 over 13 minutes); the same call without `site_id` answers an empty list, because it reads the Browser store and the member's evidence, and the frames were in neither (see RDP-LIVE-04). The captured id is the same one `artifact_view` and `artifact_fetch` answer for. |
| RDP-LIVE-02 | PASS | Capture bytes: FHD viewport 3096511 and 3096983 B (round 141 ms), regions 101977, 45188 and 102200 B. `artifact_view` returned a file whose SHA-256 (373c4b9f...) and size equal the capture metadata; `artifact_fetch` returned the first 1 KiB chunk with `chunk_sha256` and the same total and sha256. |
| RDP-LIVE-03 | PASS | Long session: 813 s active (`desktop_ended reason=closed lasted_s=813`), a read-only capture about every 3.5 minutes kept it alive past the 5 minute idle limit and past the 7 minutes of the earlier run. Resources over the run: Core RSS 30.5 MB at start, 40.0 MB after the second full-frame capture and 40.3 MB at the end (flat); RDP worker 22 MB, 25 MB, 29 MB, then 44.8 MB at 03:20 and 44.8 MB at 03:23 (flat); Core fds 13 and worker fds 8 throughout, Core threads 17; `held_bytes` 6.3 MB for the two full frames. After `desktop_close`: one `desktop_ended`, one `desktop_reclaimed clean=true`, Core fds 11 and threads 13, `/health` desktops 0 and held 0. |
| RDP-LIVE-04 | DEFECT FOUND, fixed in 3d3f848, PASSED live at 3d3f848 (03:47 UTC, second Owner login) | `artifact_retain` answered `preserved:"session"` with a 24 h expiry. After `desktop_close` the kept frame was gone: `artifact_list` (with and without `site_id`) was empty and `artifact_view` and `artifact_fetch` answered `ARTIFACT_UNAVAILABLE`. Cause: the desktop retain went to the session's own store only (`desktop/mcp.rs`, `Manager::artifact`) and never through the member's evidence store the browsers use, so the tool's promise (kept beyond the session until 24 h) was not kept. Fix: the desktop manager shares the Core's evidence vault (`share_evidence`, wired in `lib.rs`), `Manager::artifact` serves through the vault like the browser path, so a kept frame moves into the member's evidence (`preserved:"member"`), is listed and read after the session ended, is listed without `site_id`, and is the member's alone. A frame over the in-memory capture limit (8 MiB, for example a UHD full frame) still cannot leave the session and the answer says `preserved:"session"`. Test `a_frame_kept_on_request_outlives_the_desktop_session_in_the_members_evidence` (red first on `preserved` `session`, then green); gate: fmt, clippy `-D warnings`, 454 tests passed. The `lib.rs` wiring is not reached by a unit test, so only a live run proves it. Live result at 3d3f848: a FHD capture (2916728 B) kept with `artifact_retain` answered `preserved:"member"`, expiry 24 h; after `desktop_close` (`desktop_ended reason=closed lasted_s=22`, `desktop_reclaimed clean=true`, desktops 0) `artifact_list` with and without `site_id` listed it (`retained:true`), `artifact_view` returned a file whose SHA-256 (abecad6e...) equals the capture metadata and the pre-close file, the first fetch chunk equals the first 1024 bytes of the pre-close file, and `/health` shows `evidence` 1 item 2916728 B equal to `preserved_bytes`. |
| RDP-LIVE-05 | NOT_RUN | Click, keyboard and input latency (customer system, read-only), DPI beyond resolutions, multi-session isolation, auth_wait_expired, core_shutdown and worker abnormal end on a real session, link and form expiry live. |

## WP-A / WP-B / WP-C, 2026-12-16 (dev serves b163dda)

| ID | Level | What | Result |
|---|---|---|---|
| AUTH-SAVED-01 | L2 | `a_saved_sign_in_is_read_without_a_worker_and_is_left_where_it_is` | PASS |
| AUTH-SAVED-02 | L2 | `a_site_without_a_browser_still_says_what_is_saved_and_whether_it_can_be_used` | PASS |
| AUTH-SAVED-LIVE | L3 | After a deploy, Gmail and POC APAC list as `saved`; `site_login` restores without a link; POC APAC dashboard opens without sign-in | PASS (04:11 UTC) |
| AL-13 | L1 | `reach-artifact/tests/evidence_files.rs`: large frame outlives its session and is counted once; a failed move leaves the frame with its session; a changed file is refused; member byte limit refuses without leaving a file; no cross-member reach | PASS (5) |
| AL-14 | L2 | 9 MiB desktop frame kept with `artifact_retain`, session closed, list and fetch return the same SHA-256 | PASS |
| RDP-FAULT-01 | L2 | worker dies after a retain: kept frame whole, unkept frame gone, other member sees nothing | PASS |
| RDP-FAULT-02 | L2 | 12 open, capture, close rounds: worker gone, directory gone, held bytes 0 each round | PASS |
| RDP-FAULT-03 | L1 | startup sweep removes session spools and evidence files | PASS |
| AL-LIVE-BIG | L3 | UHD frame (14.4 MB, over 8 MiB) kept, session closed, listed and fetched | PASS at 0a12e0c (05:21 UTC, read-only RDP login): `artifact_retain` answered `preserved:"member"`; the file in the member evidence directory had the same SHA-256 as the capture; after `desktop_close` (`desktop_ended reason=closed`, `desktop_reclaimed clean=true`) `artifact_list` with the desktop `site_id` and `artifact_fetch` still answered and the SHA-256 matched. The first attempt at 05:10 UTC (dev at b163dda) FAILED: retain succeeded but list and fetch were empty because `EvidenceVault::tick` judged a member with only files empty and dropped the store; fixed in 0a12e0c with a regression test that runs the upkeep while the session is open and after it ends. |
| AL-RESTART | L3 | Kept evidence after a Core restart | PASS for Browser captures (see AL-PERSIST-LIVE); RDP frame live NOT_RUN (needs one RDP login; the 9, 12 and 14.4 MiB frame cases pass at L2) |
| WP-D-5 / WP-D-10 / WP-D-24H | L3 | 5 and 10 concurrent users re-measure, 24 h soak | 5 and 10 users PASS (2026-12-16 re-measure above); the first 24 h soak (2026-12-16 11:25 UTC, `soak24h.sh`) was ABORTED at 18 h 44 min by a restart of the service whose cgroup it ran in, and is NOT passed; a new 24 h soak has run as its own unit since 2026-12-17 09:47 UTC (section "O-22 operations findings"), result not yet recorded; no Production load |
| WP-E-WIN | L3 | Click accuracy, keyboard, DPI, multi-session, reconnect on a real Windows host | BLOCKED (no Windows environment) |

Gate for this change: fmt, clippy -D warnings, workspace tests 467 passed and 0 failed, prepush OK.

### WP-D re-measure, 2026-12-16 (Browser sessions, Rust supervisor with Node workers, dev-atlas 8 vCPU/29 GB, head c1a81d2, no other load)

Reports in `/home/aella/reach-work/benchmarks/wpd-20261216-five/` and `-ten/` (`/home/aella/scripts/wpd_run.sh <members> <rounds> <label>` on the development host samples every 30 s).

| Members | Calls | Errors | navigate p50/p95/p99 (ms) | compact p95 (ms) | interactive p95 (ms) | Avg cores | Peak PSS | Peak processes | Peak FDs | Leftovers |
|---|---|---|---|---|---|---|---|---|---|---|
| 5 x 40 rounds | 800 | 0 | 800 / 911 / 1130 | 355 | 732 | 1.94 | 1.96 GB | 41 | 1025 | none |
| 10 x 25 rounds | 1000 | 0 | 841 / 1040 / 1530 | 460 | 1045 | 3.24 | 3.40 GB | 81 | 2010 | none |

Session open median at ten members 3.8 s, close median 4.2 s (workers start together, so they queue on 8 cores). Core event loop p99 13 to 15 ms. Core RSS stayed near 24 MB; Core FDs 95 to 281 and falling back as sessions closed. The recommended sizes stand: 5 users 8 vCPU/16 GB, 10 users 16 vCPU/32 GB (10 members used 3.2 cores and 3.4 GB PSS, about 4 GB with margin for RDP). Not measured here: RDP sessions and a mixed Browser plus RDP run (no Windows target), multi-user artifact create and query under load, a 24 h run. `wpd_run.sh 5 10000 soak24h` is the prepared 24 h profile (about 8.5 s per round at five members); it was not started: it would hold the shared development host for a day and needs an approved window. `prod-atlas` is unreachable, so its sizing is unverified, and no Production load test was made.

### WP-D sealed evidence vault, 2026-12-16 (release build, real AES-256-GCM and real disk, dev-atlas 8 vCPU while the 24 h soak and a build were running, so numbers are a pessimistic floor)

Run: `cargo test --release -p reach-core --lib bench_the_durable_vault -- --ignored --nocapture` (ignored test in `evidence/durable_tests.rs`, written output kept in `/tmp/w16/wpd_vault.out`).

| Case | Result |
|---|---|
| Keep one 9 MiB frame (median of 4) | 175.5 ms; read back whole 52.3 ms |
| Keep one 14.4 MB UHD frame (median of 4) | 280.8 ms; read back whole 73.5 ms |
| 1 member x 3 x 9 MiB (27 MiB) | keep 1254 ms, read all 178 ms, restore 434 ms (62 MiB/s verified) |
| 5 members x 3 x 9 MiB (135 MiB) | keep 3074 ms, read all 209 ms, restore 1965 ms (69 MiB/s verified) |
| 10 members x 3 x 9 MiB (270 MiB) | keep 6231 ms, read all 232 ms, restore 3832 ms (70 MiB/s verified) |

Reading: keep cost grows with bytes, not with members; restore verifies every byte at about 70 MiB/s, so a full 4 GiB vault would take about one minute to verify at start (extrapolated, not measured at that size). The 64 MiB per session evidence limit refuses the fifth 14.4 MB frame with `ARTIFACT_LIMIT`, which is why the bench keeps four. Not measured: kept artifacts while Browser and RDP sessions load the CPU, a 4 GiB vault, and a Windows frame (RW list).

## WP-A Artifact Engine persistence, 2026-12-16 (second round; dev serves eae67a4)

| ID | Level | What | Result |
|---|---|---|---|
| AL-SEAL-01 | L1 | `reach-seal`: roundtrip across chunk edges, no plain bytes or `.part` left, source shorter or longer than declared refused, a flipped, cut, longer or swapped chunk, a wrong key or a wrong binding never opens, the record size limit, a golden first-version file still opens | PASS (6) |
| AL-SEAL-02 | L1 | `reach-artifact/tests/evidence_sealed.rs`: kept pictures and frames sealed in the spool, SHA-256 and byte charge checked, adopt and discard, a kept picture is read whole whatever range is asked while a frame is read by range | PASS (9; the whole-picture test was red first) |
| AL-PERSIST-01 | L2 | `evidence/durable_tests.rs`: restart keeps 3 KB, 9 MiB, 12 MiB, 14.4 MiB items and a picture; no plain bytes on disk; after upkeep | PASS |
| AL-PERSIST-02 | L2 | Wrong key, killed save leftovers, corrupted or truncated file, damaged record, other member, moved directory: discarded with a reason, never read | PASS |
| AL-PERSIST-03 | L2 | Full disk (FILE_QUOTA, session copy kept, logout frees room); unwritable record leaves nothing kept | PASS |
| AL-PERSIST-04 | L2 | Expiry at restore (+25 h discarded, +23 h kept); logout deletes the member directory | PASS |
| AL-PERSIST-05 | L2 | 4 members x 3 saves with concurrent reads, then restart | PASS |
| AL-PERSIST-06 | L2 | The artifact tools over a restarted durable vault: `artifact_fetch` a picture whole (also with `offset 0, limit 1024`), a 9 MiB frame by range to its end, `artifact_list` | PASS (red first as a live defect, see below) |
| AL-PERSIST-LIVE | L3 | Browser capture kept with `artifact_retain`, listed, fetched, service restarted, fetched | PASS at eae67a4 (2026-12-16 11:3x UTC): UHD 582,441 B, SHA-256 e40535f9... equal after fetching two chunks; sealed file 582,621 B = 36 + 582,441 + 16 x 9, magic `RCEV1`, no PNG magic on disk; `systemctl restart` logged `evidence_restored kept=2 discarded=0`; the FHD capture (245,718 B) was fetched after the restart with SHA-256 c8a48088... equal |
| AL-PERSIST-DEFECT | L3 | At e1e39de `artifact_list` worked after retain but `artifact_fetch` answered `ARTIFACT_UNAVAILABLE`. Cause: the tool layer reads a capture picture whole, the sealed store served a range. Fixed in eae67a4 (a sealed picture is served whole; frames stay ranged) with a store test and a tool-level test over the durable vault; the unit tests of e1e39de had missed it | FIXED, PASS live |

Gate at eae67a4: fmt, clippy `-D warnings`, workspace tests 494 passed and 0 failed, prepush OK. CI of e1e39de: adoption-compliance, enforcement-reconcile and affected-tests succeeded; CI of eae67a4 is read directly from GitHub before any claim.

## WP-B Native RDP audit (IronRDP worker), 2026-12-16 (second round)

Scope: the Rust worker (`poc/rdp/worker`, IronRDP at a pinned revision), the Core desktop manager (`desktop/*`), the Node protocol reference and the person's viewer. No real Windows is reachable; each row says what a synthetic test proves and what only a real Windows host can. Levels: L1 unit, L2 Core-with-fake-worker, L3 live.

| ID | Requirement | Evidence | Status |
|---|---|---|---|
| RDP-AUD-01 | Mouse coordinates and click accuracy | Core refuses negative, fractional, string and out-of-desktop points before the worker; interior points arrive exactly (`browser_act_point` test), the corners (0,0), (w-1,0), (0,h-1), (w-1,h-1) arrive exactly and one past them never reaches the worker at FHD, QHD and UHD (`the_corners_of_every_resolution_are_pointable_and_one_past_them_is_not`, new); region and zoom map back to desktop pixels; worker accepts 0 to 8191 and a wheel of -256 to 255 (not 0) and encodes move, button and wheel (`input.rs`) | PASS L1/L2; hit accuracy on a real window is RW-01 |
| RDP-AUD-02 | Keyboard, combinations, special keys | Closed vocabulary of 71 keys in one contract file (`reach-core/contract/desktop_keys.json`) read by Core, worker, Node module and fixture, and the viewer (5 conformance tests; a key added in one place only fails); Space, Home, End, PageUp, PageDown and Insert added (they were missing: a checkbox toggles on the Space key, not on a typed space; Shift+End needs End); scancodes pinned by `space_and_the_navigation_keys_are_the_keyboards_own_scancodes` (extended flag on the navigation block); modifiers alphabetical, 0 to 4 unique, pressed before and released in reverse after the key; Unicode text up to 512 characters with surrogate pairs, control characters refused; held input released on stale or lost control | PASS L1; layouts, IME and AltGr are RW-02; Ctrl+Alt+Delete (the secure attention sequence) is not provided by design |
| RDP-AUD-03 | Resolution and DPI | Presets fhd, qhd, uhd and explicit sizes 640 to 3840 (even width) by 480 to 2160; 1 s spacing; capture waits until the desktop has the size and the repaint is quiet; worker sets `desktop_scale_factor` 0 and no device scale factor, so Windows renders at 100% scaling and DPI is not negotiated | PASS for resolutions (L2); DPI scaling beyond resolution NOT_RUN, RW-03 |
| RDP-AUD-04 | Screen changes, dynamic resolution | Reactivation in a send state steps without input, a failed reactivation says where it failed, resize during capture keeps snapshot and revision, damage-only captures | PASS L1/L2; Windows' own deactivate-reactivate sequence is RW-04 |
| RDP-AUD-05 | Multi-session isolation | Capacity per member and in total, freed at session end; closing a member closes only that member's desktops; a frame is read by resource for its member only; per worker empty environment, private socket and spool; a domain account shares its budget across desktops and a local one does not; a member's desktop and browser share one host budget | PASS L2 |
| RDP-AUD-06 | Disconnect and reconnect | A server-side disconnect ends the session and removes the worker; a worker that dies takes the session down with a non-success state; no automatic reconnect by design (a new sign-in, counted in the account budget) | PASS L2; a real network drop and a server logoff are RW-05 |
| RDP-AUD-07 | Authentication failure | Wrong password ends the session, one typo may be corrected at once, lockout words map to the fixed vocabulary, the failed-authentication worker exits instead of retrying, the budget survives a Core restart, a second submission in flight is refused, the credential has no formatter and is wiped after use | PASS L1/L2 |
| RDP-AUD-08 | Worker lifecycle and reclaim | Retire on terminal and expiry, startup sweep of dead launchers' directories, 12 open and close rounds leave nothing, a worker that never connects is killed; live 813 s run with flat resources (RDP-LIVE-03) | PASS L1/L2/L3 |
| RDP-AUD-09 | Large capture | High-entropy UHD PNG round trip, banded zlib equal to one stream, frames over 8 MiB kept as files, kept frames sealed on disk and read by range (WP-A); encoder on a noisy 2560x1440 desktop: 183 ms and a 4.6 MB PNG (release build, shared dev host under load); live 14.4 MB UHD frame kept and read (AL-LIVE-BIG) | PASS L1/L2/L3 |
| RDP-AUD-10 | Network latency and failure | Silent server times out in negotiation, a closed port and a non-RDP server fail with fixed codes, the TLS pin is compared exactly, a standard-security confirm is refused before TLS; per command deadlines (input 5 s, capture 15 s, resize 10 s) end in a stated outcome and an input the worker may not have taken is reported unknown with held buttons released | PASS L1/L2; latency and loss against a real RDP server are RW-06 |
| RDP-AUD-11 | CPU and memory per session | Live (RDP-LIVE-03): worker 22 to 45 MB RSS over 813 s, 8 fds, Core fds 13; encoder time above; no Windows-free way to load a full RDP stream | PARTIAL; sustained per-session numbers are RW-07 |

Decision on a self-built RDP server: an IronRDP server fixture (`ironrdp-server`) is possible but would pair the worker's IronRDP client with the same library's server, so it cannot show how Windows behaves and would only repeat what the encode tests already prove; it also adds a large dependency tree. It was not built. What a real Windows host is needed for, kept separate from everything above:

| ID | Needs a real Windows host (read-only on customer systems) |
|---|---|
| RW-01 | A click lands on the intended control of a real window at FHD, QHD and UHD |
| RW-02 | Keyboard layouts, Korean IME input through Unicode events, AltGr, the Windows key, the new navigation keys in a real application |
| RW-03 | DPI scaling 125% to 200% and its effect on pointer mapping |
| RW-04 | Resolution change while a window is open (server-side deactivate and reactivate) |
| RW-05 | Network drop, server-side logoff and idle disconnect on a live session |
| RW-06 | Added latency and packet loss on a live session |
| RW-07 | Sustained CPU and memory of a busy session (video, scrolling) for 5 and 10 sessions |
| RW-08 | Multi-session isolation with several accounts on one host |

### WP-C: Browser and RDP common components, audit of 2026-12-16

Method: read the code of both paths side by side (`desktop.rs`, `workers.rs`, `reach-supervisor`, `reach-artifact`, `evidence/`), list every policy that exists twice, and for each decide whether the difference is a protocol fact (kept) or an accident (unified). The full workspace gate (496 passed, 0 failed) and the earlier live runs are the regression evidence; no separate integrated Browser plus RDP live run was made this round (it needs a Windows target, RW-07).

| Area | Browser | RDP | Verdict |
|---|---|---|---|
| Credential isolation | Saved sign-in is an encrypted snapshot (key file outside the state directory, deleted on logout and revoke); no password ever reaches Core | Windows credentials are handed to the worker once in a `Zeroizing` buffer (2048 B record), never stored, never logged; a restart needs a new sign-in | Different on purpose: a browser has cookies to save, a desktop has none. Neither path stores or logs a password |
| Auth lifecycle and restore | Restore from the snapshot, with a logged reason when it is discarded (`session_restore result=discarded reason=`) | No restore; four separate sign-in clocks (link 30 min, form 10 min, connect 30 s, credential attempt 120 s) | Intentional |
| Worker and session management | Rust supervisor, one process group per worker, `SIGKILL` of the group, pending requests settle as `WORKER_LOST` | Rust worker per desktop, reclaimed through `desktop_reclaimed clean=`; an unconfirmed cleanup keeps its slot so capacity is never handed out twice | Same pattern (group kill, idempotent close, settle pending). Not merged: the protocols differ |
| Artifact and capture engines | `reach-artifact` store and the sealed durable vault | The same store and vault; `contract/gateway_catalog.json` plus the desktop router test requires every `site_id` tool to be claimed | UNIFIED (one engine). WP-A persistence therefore covers both |
| Resource management | Idle 900 s for saved sessions (reclaimed, restored on next use); unsaved 24 h; host memory pool | Idle 5 min, lifetime 60 min; per session 512 MiB RSS, 64 files, 80 MiB spool; shared host budget | Numbers differ on purpose (an RDP desktop costs a Windows session, a browser costs a profile); one budget mechanism |
| Timeouts and cancellation | Worker hello 10 s | Worker hello 5 s; input 5 s, capture 15 s, resize 10 s | Intentional; both end a call with a typed result, never silence |
| Fault recovery | `WORKER_LOST`, session restore from the snapshot | `desktop_ended reason=`, close clean or kept slot | Same shape |
| Shutdown and restart | One 250 ms tick drives workers and desktops; `shutdown_in_order`; member logout closes only that member's desktops | same tick, same order | UNIFIED |
| Health | `/health` fields | same endpoint | UNIFIED |
| Key vocabulary (found twice, six copies) | n/a | Core, worker, Node worker protocol, Node fixture, viewer and README | FIXED: one contract file with five conformance tests (c0d52b2) |
| Node legacy RDP stack (`poc/rdp/*.mjs`, `poc/rdp/fixtures`, `poc/mcp/desktop_*.mjs`, `poc/mcp/rdp_live_check.mjs`) | n/a | Not on any run-time path: `reach-core-dev.service` runs the Rust Core, the Node Browser Worker (`poc/worker-host/worker_main.mjs`) and the Rust RDP worker, and `deploy-core.sh` ships none of the Node RDP modules (audit of imports, systemd units, deploy script and `tests.yaml`, 2026-12-16). Its duplicated logic (control gate, frame spool, evidence registry, session budget, target validation) is the Node source the Rust modules in `desktop/` were ported from | RETAINED, with the reason and the removal conditions in RUST_TARGET_ARCHITECTURE section 6. Deleting only the RDP part would break three contracts that still have a Node owner: the Rust gateway catalog is hash-pinned to `poc/mcp/contract/tool_catalog.snapshot.json`, which the legacy gateway generates and which contains the `desktop_*` tools; `gen_vectors.test.mjs` takes its roster from `poc/cert-verify/launcher.mjs`, which wires the desktop runtime; and the Rust worker test `reply_vocabulary_matches_node` reads `poc/rdp/rdp_reply_vocabulary.json`. PR #98 changes the same snapshot and `gateway_catalog.json`, so the oracle move waits for that integration |
| `/etc/reach-core/core.json.pre-<sha>` and `/home/aella/backups` | n/a | n/a | RESIDUAL, cause found: `deploy-core.sh` writes one pre-file per deployed SHA (line 203) and one verified state backup set per upgrade, and nothing prunes either (25 pre-files of 961 bytes and 111 backup entries, 38 MB, on dev). They are valid recovery data and were not deleted. PR #98 changes the same scripts and reads the pre-file as the configuration of the compatible rollback (`previous_config`), so the retention rule is written once, after that integration: keep the pre-file of the serving SHA and of its predecessor and the newest N backup sets, and never touch a file the deploy does not create (`members.json.*`, patches) |

CI finding of this round (WP-F): the heads 61f5e17 and c0d52b2 failed `affected-tests` (scenario POC-RDP-V1-001 runs `cargo fmt --check` and `cargo clippy -- -D warnings` in `poc/rdp/worker`). The immediate cause was one unformatted array in a new worker test. The root cause was that the gate was defined twice: CI runs the scenarios of `.engineering/tests.yaml`, while the local gate was a hand-written subset (`/tmp/w16/gate2.sh`) that covered the Core workspace but not the worker crate, and `prepush.sh` only checks whitespace. Structural fix: `tests/test_verification_coverage.py` (run by POC-AUTH-001 on every pull request) reads the registry and requires every Rust root (a Cargo.toml that is not a workspace member; four today) to have `cargo fmt --check`, `cargo clippy ... -- -D warnings` and `cargo test` in a scenario that runs on pull requests, and its own tests prove that a `cargo fmt` without `--check`, a clippy without `-D warnings` and a build do not count. Against the registry of 7828735 it reported `poc/worker-protocol-rs` (the wire crate shared by Core and the RDP worker) and `poc/rust-core`, both with `cargo test` only. POC-WORKER-PROTOCOL-001 now runs fmt, clippy (clean, measured) and test for the wire crate. The local gate is the same definition as CI: `python3 -B tools/affected_test_selection.py --manifest .engineering/tests.yaml --base "$(git merge-base origin/main HEAD)" --trigger pr`, which runs every scenario registered for pull requests; the `/tmp/w16` scripts are not a gate. CI of 7828735: affected-tests, adoption-compliance and enforcement-reconcile success, governance-floor skipped. Separate from the product: the workflow run `Engineering System` for the event `pull_request_target` ends `startup_failure` with no job on every branch, PR #98 included (the last of 794 such runs that succeeded was 2026-12-02 19:58 UTC; `engineering-system.yml` has not changed since 2026-11-28, is identical to main and pins the reusable workflows by SHA). The log token returns 401 and the failure has no job, so its message is only on the GitHub Actions page; it is a repository or Engineering System matter for the Owner, not a product defect, and nothing was changed to work around it.

### Native API integration audit, 2026-12-16 (read-only)

Method: the branch `chatgpt/stellar-native-api` (PR #98, head 44f7ec1, 142 commits, 102 files, +29,422 and -300, stacked on this branch with merge base 184ce71, behind this branch by five commits) was fetched without being checked out; the diff of every shared crate was read and both heads were merged in memory with `git merge-tree`. Nothing on the Native API branch was changed or re-implemented. Not audited: the Native API logic itself (`native/`, `native_intent`, `head_witness_candidate`, `sqlite_candidate`).

| Area | Finding | Verdict |
|---|---|---|
| Textual merge | `git merge-tree` of 9781a8b and 44f7ec1 reports no conflict; `docs/ROADMAP.md` and `docs/TEST_PLAN.md`, the only files both sides changed, merge cleanly | OK. Build and tests of the merged tree are NOT_RUN (after the soak) |
| Artifact persistence | `reach-artifact` gains `store_generated_json`, which goes through the existing `adopt_file` (same range-readable store, quotas, SHA-256, lifetime and 4 MiB envelope) behind a final authorization fence; there is no second store. Keeping such a file with `artifact_retain` and restoring it from the sealed vault is not tested yet | Reuse, no duplicate; one open check |
| Instance Lock | `config::lock_state` now calls `reach_state::StateInstance::acquire`. It keeps O_NOFOLLOW, the owner and 0600 check and the non-blocking flock, and adds: the state directory must be 0700 and owned by the user, link count 1, canonical path, inode re-check after the lock. The dev state directory is 0700 | Stronger, compatible |
| Start mode | New `state_startup` (default `legacy`, or `existing_native`) and `reach-core check-native-history`. In `existing_native` the check needs a private `state_dir` and `state_dir/metadata`; it does not look at `evidence/` or `artifacts/` | Compatible by reading; start `existing_native` with a populated `evidence/` after the soak |
| Worker plane | `reach-supervisor` `process.rs`, `core.rs` and `reap.rs` change the kill and reap order: `waitid` with `WNOWAIT` retried on `EINTR`, group `SIGKILL` under a signal lock, a positive reap confirmation and a strict profile sweep | The soak and every worker-reclamation number in this plan belong to the build before this change; repeat the worker bench with its leftover check on the merged tree |
| Tool catalog | The PR changes `poc/mcp/contract/tool_catalog.snapshot.json` and `poc/reach-core/contract/gateway_catalog.json` and adds `native_catalog_freeze.test.mjs`; the `reach-gateway` catalog test is hash pinned to that snapshot | Shared oracle; retiring the Node oracle waits for this PR (WP-C) |
| Deploy scripts | `deploy-core.sh`, `deploy-lib.sh`, `rollback-core.sh` and `test-deploy.sh` change; `core.json.pre-<sha>` becomes the configuration of a compatible rollback | Backup retention is written after this integration (WP-C) |
| CI of the PR head | `affected-tests` failed at 44f7ec1. The branch lacks 61f5e17 to 9781a8b, so it is not the worker formatting defect; the log token returns 401 and the failing scenario is unknown | Reproduce in a scratch worktree after the soak; the fix belongs to the Native API lane |

Sequence proposed for the Owner: integrate PR #98 (rebase or merge, which is clean), run the full gate on the merged tree, run `existing_native` start with a populated evidence directory, repeat the worker bench, then write the backup retention rule and retire the Node oracle.

### ARCH-10-MIXED — Q2 planned, not run in F0

The manual scenario uses `poc/reach-core/crates/reach-core/tests/support/arch10.mjs`
and the adjacent `arch10.fixture.json` template. The scheduler unit fixture
`mixed_matrix_reuses_only_a_confirmed_release` covers grant accounting only.

Use separately approved isolated HTTPS candidates on the same Git SHA. Set
`REACH_ARCH10_TELEMETRY=1` in the candidate Core before launch. Each stage has
one Web and one IronRDP allocation per member in the same Work. Configure
`max_workers` to 2, 10 and 20 respectively, allow two registered browser sites
per Work and sufficient desktop capacity. Use one extra registered Web site
with saved sign-in as the capacity probe. No other jobs may share these candidates.
The operator must approve targets, login, duration and load resources first.

Supply a private 0600 file outside Git derived from the template. Populate the
three stage origins, distinct actual member IDs, authorized bearer and initialized
MCP session, Work ID, open Web page ID, registered site and desktop selectors
and approved round count. Set disposable true only for dedicated test Works.
The driver closes those Works, including on failure. It never provisions accounts
or logs credentials. Set REACH_ARCH10_Q2=approved only for an approved run.
REACH_ARCH10_FIXTURE selects the file. For repeated cycles pass a dash instead
and stream one private file path per fresh matrix on stdin. The fixture provider
must renew sessions and prepare fresh disposable Works between cycles. No automatic
login, effect replay or restart is performed.

Collect JSON lines from each stage. Inspect p50/p95 milliseconds in Web and RDP
latency arrays, combined operations per second, cross-member refusals, capture
isolation, survival through rejected admission, release, reuse and final drain.
Use the before/full/released/reused snapshots to correlate the hashed Work IDs
with per-allocation Linux CPU ticks, summed RSS bytes, process and FD counts.
Web payload counters count proxy traffic including tunneled TLS. RDP counts active
protocol bytes, excluding negotiation and TLS overhead, sampled once per second
by the non-dumpable worker. These are distinct counters, not NIC totals. A null
sample is unavailable. Missing measurements invalidate coverage. Monitor session
end diagnostics, PSS, disk and resource trends independently for the complete
approved 24-hour matrix. Neither a cycle, the scheduler fixture nor the previous
five-worker result qualifies ARCH-10. Record interruptions and reconcile any
unconfirmed cleanup before another cycle.
