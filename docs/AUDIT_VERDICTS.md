# Verdict on every audit item (2026-12-30)

The owner's audit of 2026-12-29 names 151 items of Reach, beside the work on the viewer (UI-R01) and the least version of Node.js. This page has one row for each. [FOUNDATION_REWORK](FOUNDATION_REWORK.md) has the design behind them, [LIMITS](LIMITS.md) what stays as it is, [AUDIT_REMEDIATION](AUDIT_REMEDIATION.md) the earlier register.

133 REPAIRED, 10 LIMIT, 3 PARTLY, 4 SCOPE, 1 NO DEFECT.

- **REPAIRED**: the cause is gone and the test in the last column shows what holds now. It says nothing about a real product, a real Windows or a new server, unless the row does.
- **PARTLY**: repaired as far as a test can show it. What is left is named in the row.
- **LIMIT**: a protection or a bound that stays. A person can read of it.
- **SCOPE**: decided to be outside, or to stay as it is.
- **NO DEFECT**: looked at, and right before.

What ran on the pinned candidate, and what did not run, is in the report of that candidate and not here.

| ID | What was asked for | Verdict | What was done | Shown by |
|---|---|---|---|---|
| UI-R01 | A viewer that feels like a browser on a laptop, light and dark, with sign-in, keys, and control that is taken and given back | REPAIRED | `poc/mcp/viewer/`: one page for browser and desktop, where the person goes on watching after returning control ([LIVE_VIEWER](LIVE_VIEWER.md)) | `a_person_watches_the_ai_takes_control_and_returns_it_in_one_viewer`; `viewer_flow.fixture.test.mjs`: laptop sizes, light and dark, a lost click, a lost connection. On a real product: NOT_RUN |
| Node.js | Nothing runs on a Node.js without its security fixes | REPAIRED | `node_floor.json`: 22.24.0, 24.24.0, 26.15.1. The Core, every worker, the release tools and CI ask it, before anything is stopped. The archive for customers brings its own | `a_node_below_the_security_floor_or_of_an_unknown_line_is_refused_by_name`, `an_outdated_node_is_found_before_anything_is_stopped` |

## Safety and correctness (47)

| ID | What was found | Verdict | What was done | Shown by |
|---|---|---|---|---|
| R8-01 | An unused consent and a former sign-in outlive the account being switched off | REPAIRED | `oauth/provider.rs`, `member/accounts.rs`: a code and a grant carry the generation of the account | `an_account_that_was_off_for_a_moment_has_nothing_of_before` |
| R8-02 | A Work was called closed when its browser was not | REPAIRED | `runtime.rs`, `workers.rs`: what is left is counted and tried again, and the answer says so | `a_work_whose_browser_did_not_end_cleanly_is_closed_and_not_called_done` |
| R9-03 | An administrator's order took effect after the role was gone | REPAIRED | `member/console/api.rs`: actor and subject are looked at again under the lock that writes | `delayed_changes_require_the_same_browser_authority_and_zone_revision` |
| R10-01 | An opened write was bound to a name and not to its destination | REPAIRED | `reach-lease/src/openings.rs`, `native_writes.rs`: address, account and engine are one digest of the opening | `public_soc_opened_for_one_work`, `restoring_api_access_does_not_restore_write_openings` |
| R10-03 | A revocation that was not written was answered as done | REPAIRED | `oauth/provider/routes.rs`: an answer of failure, and nothing is served meanwhile | `reach-gateway/tests/oauth.rs` |
| R11-03 | A late end of an old desktop session took a new one with it | REPAIRED | `desktop.rs`, `desktop_viewer.rs`: an end names its session and its link | `an_old_end_does_not_take_a_new_session_with_it`, `a_desktop_view_ends_with_its_own_link_and_not_with_an_older_one`, `a_delayed_hand_back_finishes_before_the_new_link_takes_control` |
| R12-02 | A refused old sign-in deleted a newer one of another Work | REPAIRED | `workers.rs`: only the one that was offered is ended | tests of the saved sign-in in `workers.rs` |
| R12-04 | A desktop sign-in link was not bound to its place | REPAIRED | `desktop.rs`: address and certificate are one digest of the link | `a_link_signs_in_only_at_the_place_it_was_made_for` |
| R13-01 | A password change was not bound to the present password and browser | REPAIRED | `member/accounts.rs` | `delayed_changes_require_the_same_browser_authority_and_zone_revision` |
| R13-02 | The set-up of the second factor was not bound to a browser | REPAIRED | `member/mfa.rs`: one set-up for each sign-in | `reach-gateway/tests/mfa.rs` |
| R13-03 | After a failed write a restart could undo a change of the second factor | REPAIRED | `member/sign_in.rs`, `mfa.rs` | `stale_sign_in_file_cannot_reverse_a_factor_change` |
| R14-01 | A renewed token was given out before it was kept | REPAIRED | `oauth/provider.rs`: written first; a lost answer gives the same pair again | `reach-gateway/tests/oauth.rs` |
| R14-04 | An old picture of the activity could replace a newer one | REPAIRED | `reach-lease/src/lib.rs`: changes are published in the order they are made | `delayed_publication_cannot_restore_a_removed_session` |
| R16-01 | Nothing ended expired grants in a running Core | REPAIRED | `reach-core/src/lib.rs`: it runs with the Core and ends with it | `one_member_cannot_take_every_place_and_a_store_that_cannot_be_written_signs_nobody_out` runs it and ends it |
| R18-01 | An approval of a hunting rule did not cover the query it uses | REPAIRED | `object_change.mjs`, `object_change.rs`: the content of every dependency is a part of the plan | `a change of the object, or a run, after the plan stops the request` |
| R18-08 | Text for a desktop stayed for the next person at the browser | REPAIRED | `desktopDraft.ts`, `drafts.ts`: a draft belongs to a person and goes at the sign-in | `another sign-in in this tab cannot inherit a desktop draft even with the same display name` |
| R20-01 | After a lost click, keys went to the field before | REPAIRED | `viewer/browser.js`: what follows an unknown click is not sent | `what is typed behind a click nobody can account for is not sent anywhere` |
| R20-03 | A sign-out with a wrong argument ended the public browser | REPAIRED | `tools.rs`: it ends nothing | `invalid_logout_keeps_the_only_public_browser` |
| R20-04 | Of several accounts at one address the first was taken | REPAIRED | `tools.rs`, `publicweb.rs`: refused until one is named, or the one this Work has open | `one_address_with_several_accounts_is_never_chosen_for_the_caller` |
| R12-01 | Room was made by ending a browser that was at work | REPAIRED | `workers.rs`: a browser with a call under way is never taken | `a_browser_nobody_uses_ends_by_itself_and_comes_back_signed_in`, `a_public_browser_with_a_call_is_not_idle` |
| R12-03 | A desktop that was not cleaned up lost its place for good, or was called ended | REPAIRED | `desktop.rs`: tried again, and the place comes back when it is really gone | `what_cannot_be_cleaned_up_keeps_its_place_and_gives_it_back_when_it_can` |
| R23-01 | A capture that never ended held its browser | REPAIRED | `worker_main.mjs`: every call to a page is watched after its deadline | `worker_host.test.mjs` (a hung capture and preview beside a healthy browser) |
| R7-01 | Sending a part of a file again deleted what was there | REPAIRED | `reach-artifact/src/store.rs`, `file_spool.mjs` | `a_part_whose_answer_was_lost_is_sent_again_and_the_file_is_the_same` |
| R7-04 | A file that could not be kept took the result of the whole batch with it | REPAIRED | `pages.rs` | `a_missing_download_does_not_discard_other_steps`, `a_file_that_could_not_be_taken_over_does_not_take_the_rest_of_the_answer_with_it` |
| R10-06 | Room was given back for files that could not be deleted | REPAIRED | `reach-artifact/src/store.rs`, `evidence.rs` | `what_cannot_be_deleted_goes_on_counting_until_it_is_gone`, `what_a_sign_out_could_not_delete_never_comes_back` |
| R13-06 | Secret input stayed in memory when it could not be sent | REPAIRED | `reach-supervisor/src/core.rs`: overwritten wherever it ends | `losing_the_worker_wipes_queued_credentials`, `credential_bytes_are_zeroed_in_place` |
| R14-06 | A failed action was OK because of a download | REPAIRED | `playwright_navigation.mjs`, `file_transfer.mjs` | `a download is told to the call that began it, not to one that came later or went on beside it`, `delayed announcements on one page cannot be assigned by order or swallowed by another tab` |
| R15-01 | A reference to a row could mean another row | REPAIRED | `playwright_semantics.mjs`, `page_extract.mjs`: a row is its element and the value it was found by | `a row that was found by its value is not taken for the row that its element shows later` |
| R15-02 | A press at a point could reach what came over it | REPAIRED | `playwright_semantics.mjs` | `a press at a point does not reach a control that came over it after the page was looked at` |
| R15-03 | Some reads showed what a secret field holds | REPAIRED | `page_secrets.mjs`: one rule for every read | `text that a page keeps as a secret is left out of every way to read it` |
| R15-08 | Typing went on after it was called off | REPAIRED | `poc/rdp/worker/src/worker.rs` | `a_text_that_is_called_off_or_out_of_time_stops_and_says_how_much_is_there` |
| R19-02 | “Nothing was done” was said after something was done | REPAIRED | `pages.rs` | tests of `pages.rs` |
| R14-05 | A finished change could be told as never sent | REPAIRED | `reach-state/src/native_intent.rs`: phase and identifier come from one reading of the history. `public_soc.rs`: “not sent” only when nobody can send it any more | `settlement_between_reads_changes_pending_to_cancelled`, `public_soc_opened_for_one_work` |
| R17-02 | A result was taken for ours because it looked the same | REPAIRED | `object_change.mjs`, `read_catalog.mjs`: only the identifier the product gave counts | `a_run_requires_the_receipt_even_for_a_later_manual_run`, `an identical concurrent comment cannot stand in for a missing receipt` |
| R5-03 | A restore brought back withdrawn desktops, networks and certificates | REPAIRED | `migrate.rs`, `desktop/networks.rs`, `access.rs`: what was taken away stays away | `restore_keeps_a_withdrawal_and_the_new_certificate`, `restore_intersects_nested_and_disjoint_networks`, `a_restored_state_brings_back_nothing_that_was_taken_away` |
| R10-05 | Evidence that could not be read for a moment was deleted | REPAIRED | `evidence.rs` | `what_cannot_be_read_at_a_start_is_left_where_it_is_and_served_once_it_can`. With another key the Core does not start: `a_wrong_key_and_an_unknown_restriction_stop_the_start_before_anything_is_touched` |
| R10-08 | Old evidence went before the new one was safe | REPAIRED | `evidence.rs` | `a_download_makes_room_only_when_what_it_makes_room_for_is_safe` |
| R16-02 | Two restores shared one file, and a restart did not know the outcome | REPAIRED | `platform.rs`: one at a time, on the disk before anything starts, followed by its identifier | `restore_drains_existing_calls_and_takes_no_new_ones`, tests of `platform.rs`, `test-admin.mjs` |
| R16-04 | An uploaded backup could be old, or another person's | REPAIRED | `platform.rs`: an upload has a time, a person and an identifier, and only that one is taken | `a_file_that_comes_in_is_a_backup_or_leaves_nothing` |
| R5-01 | “Restored” was said before the former address answered | REPAIRED | `reach-edge/src/service.rs` | `going_back_is_said_only_after_the_former_address_answered` and five more |
| R5-02 | Unreadable networks fell back to those of the file | REPAIRED | `desktop/networks.rs` | `a_state_that_cannot_be_read_never_lets_the_file_decide` |
| R9-01 | Approving a product build at one address changed the others | REPAIRED | `native_builds.rs`, `build_policy.mjs`; the Core reads the approvals of the release from the file its worker reads | `build_approval.test.mjs` |
| R9-05 | A switch that was cut off left no way on | REPAIRED | `deploy-lib.sh`, `deploy-core.sh --recover`, `edge.sh recover` | `test-switch.sh`: killed at every step |
| R15-05 | Networks were changed on what somebody saw before | REPAIRED | `desktop/networks.rs`: the review is a part of the change | `desktop/tests.rs`, `test-admin.mjs` |
| R17-05 | Address changes overtook each other | REPAIRED | `reach-edge/src/service.rs`: one after the other, written before they count | `what_was_started_for_one_trial_does_nothing_to_the_next` |
| R18-07 | A page called a change undone when only the answer was lost | REPAIRED | `console/outcomes.rs`, `admin/api.ts`: it asks what became of it | `a_page_that_lost_the_answer_learns_what_became_of_its_change` |
| R20-05 | A refused or unproven sign-in was called signed in | REPAIRED | `tools.rs`: being signed in and a browser that is there are two facts | tests of `tools.rs` |

## Functions that did not do what they say (56)

| ID | What was found | Verdict | What was done | Shown by |
|---|---|---|---|---|
| R10-04 | Two stores could both take the last room | REPAIRED | `reach-artifact/src/store.rs`: looked for and taken under one lock | `reach-artifact/tests/evidence_files.rs` |
| R17-01 | The viewer waited without end for a browser that hangs | REPAIRED | `viewer/socket.rs` | `a_browser_that_does_not_answer_holds_nobody_up_and_is_let_go` |
| R3-02 | The part of a file the schema allows did not pass | REPAIRED | `reach-gateway/src/limits.rs`: one table, also for the web server | `the_largest_chunk_the_schema_allows_goes_through_and_nothing_else_grows_with_it` |
| R7-02 | A download was OK although it could not be kept | REPAIRED | `workers.rs`, `pages.rs`: the answer says so | `a_download_that_cannot_be_kept_lives_until_close` |
| R14-09 | A dialog was called answered before the browser had done it | REPAIRED | `dialog_control.mjs` | `nothing is called accepted or dismissed that the browser did not do`, `failed expiry leaves both interrupted actions accounted for` |
| R16-08 | A preview with gaps said that a threshold is not met | REPAIRED | `native_lookup.mjs`, `lookup.rs`: unknown | `native_lookup.test.mjs` |
| R18-03 | Times and order of a list of Cases were not checked | REPAIRED | `read_catalog.mjs`, `soc.rs` | `registered_native_reads.test.mjs`, `read_catalog.test.mjs` |
| B01 | The record of changes was full after so many of them | REPAIRED | `reach-state/src/lifecycle.rs`: finished ones move into sealed parts | `a_busy_server_keeps_finished_changes_for_a_shorter_time_and_never_stops`, `native_lifecycle_beyond_former_maximum` |
| R18-04 | A later failure hid an analysis that was kept | REPAIRED | `soc_analysis.rs` | `public_soc_opened_for_one_work` admits twice and compares |
| R19-01 | A large Case was collected and could not be analysed | REPAIRED | `soc_analysis.rs`: parts of 64 Alerts, 1,000 in a Case | `analysis_segments_round_trip_through_retained_review_and_handoff` |
| R05 | A backup was no recovery of a lost server | PARTLY | `migrate.rs`, `reach-install recover` | `empty_machine_recovery_quarantines_roster_and_keeps_the_floor`, `test-install.sh`. On a new server: NOT_RUN |
| B02 | A portable backup could not hold a full state | REPAIRED | `parcel.rs`: written and read as a stream | `a_backup_round_trips_more_than_twenty_thousand_entries`, `stream_round_trip_and_authenticated_end` |
| R13-04 | A process that cannot be looked at was taken for gone | REPAIRED | `reach-supervisor/src/reap.rs` | `what_cannot_be_looked_at_is_not_taken_for_gone`, `a profile stays when its owner cannot be inspected` |
| R13-07 | What cut-off changes left was never cleared | REPAIRED | `reach-state/src/lib.rs` | `what_a_cut_off_change_left_is_taken_away_and_nothing_else` |
| R18-06 | After a failed choice the former certificate was sent | REPAIRED | `admin/address.tsx` | `test-admin.mjs` |
| R5-04 | A sign-in that was not kept looked like one that was | REPAIRED | `workers.rs`, `member/sign_in.rs`, System Health | `a_state_that_cannot_be_written_keeps_nobody_out_and_does_not_hide_a_sign_out` |
| R10-10 | “Can write” was shown where nothing could be written | REPAIRED | `console/connection.rs`, `console/portal.rs` | tests of `connection.rs` |
| R14-07 | A page that still loads was called ready after 15 seconds | REPAIRED | `outcome_tracker.mjs` | `application readiness waits for a long request, and not for a stream, a long poll or one that was forgotten` |
| R15-09 | A desktop was ready before its first picture | REPAIRED | `poc/rdp/worker/src/engine.rs`, `desktop/drive.rs` | tests of the RDP worker. On a real Windows: NOT_RUN |
| R3-01 | Who has only Native API could not sign in | REPAIRED | `MemberAuth::signs_in_to` | `public_soc_without_the_browser` |
| R9-06 | An empty page was called a restored sign-in | REPAIRED | `restore_quiet.mjs` | `restore_quiet.test.mjs` |
| R12-05 | The record of failed desktop sign-ins was miscounted | REPAIRED | `desktop/policy.rs` | `a_success_settles_its_own_attempt_and_not_one_that_is_still_under_way` |
| R14-10 | A sign-in that was cut to size was called complete | REPAIRED | `session_restore.mjs`, `workers.rs`: `saved_partial` | `a_truncated_save_is_restorable_but_incomplete`, `session_restore.test.mjs` |
| R20-02 | One lost message kept the viewer shut | REPAIRED | `viewer/browser.js` | `the word that the first picture was shown is said again until it arrives` |
| R09 | The number of workers was not the number that was set | REPAIRED | `admission.rs`: one limit, changed in Administration | `the_configured_personal_limit_refuses_only_that_person`, `capacity_preview_save_conflict_and_restart` |
| R9-02 | Ended write approvals took the room of new ones | REPAIRED | `reach-lease/src/openings.rs` | tests of `openings.rs` |
| R10-02 | A second connection replaced the consent page of the first | REPAIRED | `oauth/provider/browser.rs` | `reach-gateway/tests/browser_contract.rs` |
| R11-02 | The line of desktop inputs had no real limit | REPAIRED | `desktop/drive.rs` | `a_full_input_queue_reports_busy_without_sending` |
| R16-07 | A failed Native call left its page handle behind | REPAIRED | `registered_native_reads.mjs` | `each failed inventory releases its page handle` |
| R7-03 | The files of an ended Work ended at ten | REPAIRED | `workers.rs`: every one is listed | `all_downloads_of_an_ended_work_are_listed_and_readable` |
| R10-07 | One file that is too large ended the others | REPAIRED | `file_transfer.mjs` | `one download that is too large ends alone, and one that nobody can measure ends in time` |
| R11-04 | Text for a desktop went on over an unknown state | REPAIRED | `viewer/desktop.js`: one line of changes | `gen_desktop_viewer.test.mjs`. Korean input on a real Windows: NOT_RUN |
| R15-06 | One ending Work made the whole list of files fail | REPAIRED | `runtime/portal.rs` | `runtime/portal/tests.rs` |
| R17-03 | A hunting rule could be made and not read | REPAIRED | `read_catalog.mjs` | `the selected rule comes back through definition detail with its hit threshold` |
| R18-10 | An address that lost a repeated parameter was “kept” | REPAIRED | `address_relation.mjs` | `repeated values retain both order and multiplicity` |
| R23-02 | The tool that puts files together ended below the product's sizes | REPAIRED | `tools/materialize_artifact.py` | its tests |
| R25-01 | Typing ignored where the caret was put | REPAIRED | `playwright_navigation.mjs` | `browser_semantics.fixture.test.mjs` |
| R18-02 | Asking for a kept result needed a page | REPAIRED | `native.rs` | `durable_request_lookup_does_not_open_or_select_a_page` |
| R16-03 | A deleted backup could still be there | REPAIRED | `platform.rs` | `turning_retention_off_before_removal_keeps_the_backup`, `a_deleted_backup_is_gone_at_once_and_its_files_are_tried_again` |
| R11-01 | A restart did not wait for files under way | REPAIRED | `runtime.rs` | `restart_waits_for_an_unfinished_resource_read`, `a_resource_read_counts_as_a_call_and_none_begins_while_the_service_goes_down` |
| R16-06 | Numbers and switches from variables were text | REPAIRED | `config.rs` | `every_setting_has_the_same_value_from_a_variable_as_from_the_file` |
| R17-06 | A command held the address service after its end | REPAIRED | `reach-edge/src/system.rs` | `what_a_command_left_behind_does_not_hold_the_answer_up` |
| R17-09 | A changed alert setting did not reach messages under way | REPAIRED | `alerts.rs` | `a_change_of_the_settings_ends_what_was_on_its_way` |
| B05 | The installation was the developer's deployment | PARTLY | `poc/reach-core/release` | `test-install.sh`, and `test-install-real.sh` with real programs. On a new server: NOT_RUN |
| R3-03 | The state of Native API hid that of single Works | REPAIRED | `console/connection.rs` | `a_work_that_is_refused_does_not_disappear_behind_one_that_is_verified` |
| R3-06 | The name of a deleted group could not be used, and its history was unclear | REPAIRED | `member/team.rs`, `accounts.rs` | `a_new_group_under_the_name_of_a_deleted_one_has_nothing_of_it`, `group_changes_and_refusals_reach_the_journal` |
| R6-01 | Every browser had the time of Seoul | REPAIRED | `worker_main.mjs`, `workers.rs` | `browser_zone.fixture.test.mjs` |
| R9-04 | A time zone could be overwritten, and one that does not exist kept | REPAIRED | `member/accounts.rs` | `timezones_are_real_zone_files` |
| R9-07 | A list that failed was shown as an empty one | REPAIRED | `console/groups.rs`, `admin/groups.tsx` | `a group distinguishes an unreadable registry from an empty one and recovers` |
| R10-09 | A new display name ended the sign-in | REPAIRED | `reach-gateway/src/sites.rs` | `a_name_is_not_a_new_destination` |
| R14-03 | Some right addresses were refused | REPAIRED | `reach-netproxy/src/url.rs` | `escaped_path_and_query_reach_the_server_unchanged`, `escapes_belong_only_in_the_request_target` |
| R15-07 | A desktop was counted for Works that never used it | REPAIRED | `runtime/portal.rs` | `runtime/portal/tests.rs` |
| R16-05 | Open browsers were counted twice | REPAIRED | `workers.rs` | `both_kinds_of_browser_count_once` |
| R17-08 | A test message kept a real one back | REPAIRED | `alerts.rs` | `a_test_and_a_former_webhook_do_not_keep_a_real_message_back` |
| R18-05 | The 51st address of a list disappeared | REPAIRED | `pages/add.tsx`: all are kept, and how many go at once is said | `test-admin.mjs` |
| R18-09 | Two texts about writing contradicted each other | REPAIRED | `console/connection.rs` | `configured_changes_do_not_prove_write_access`, `portal_http_permissions_and_stream_integrity` |

## Limits that stay, and are told (16)

| ID | What was found | Verdict | What was done | Shown by |
|---|---|---|---|---|
| R12 | Sessions and their ends | REPAIRED | How long a desktop, a browser and a Work stay open is set in Administration, Operation, for all desktops or for one, and holds at once. To watch keeps nothing open ([Operation](ADMINISTRATION.md#operation)) | `a_new_time_holds_for_open_desktops_and_one_desktop_can_have_its_own`, `only_the_reviewed_risks_apply_and_the_same_sparse_settings_return_after_restart` |
| R14 | Native API and Browser follow different rules for writing | LIMIT | Intended. Native API knows what a call changes and has approvals of its own; in the Browser the target's rights decide. Administrators read what follows from it in [ADMINISTRATION](ADMINISTRATION.md#what-an-ai-may-change-in-a-product) | `build_approval.test.mjs` |
| R17 | What one browser call can do | LIMIT | It stays as it is, and is told | [LIMITS](LIMITS.md) |
| R20 | What one Native question can cover | LIMIT | It stays as it is, and is told | [LIMITS](LIMITS.md), `native_lookup.test.mjs` |
| R03 | A restart interrupts for a moment | LIMIT | It stays as it is, and is told | [LIMITS](LIMITS.md), [REACH_OPERATIONS](REACH_OPERATIONS.md) |
| R04 | After a change of address, AI clients are connected again | LIMIT | It stays as it is, and is told | [LIMITS](LIMITS.md) |
| R3-05 | Sign-ins to the portal have a fixed end | LIMIT | It stays as it is, and is told | [LIMITS](LIMITS.md) |
| R18 | What an administrator's change ends | LIMIT | It is shown before it is done | [LIMITS](LIMITS.md), [ADMINISTRATION](ADMINISTRATION.md) |
| R19 | What the alerts and records cover | LIMIT | It stays as it is, and is told | [LIMITS](LIMITS.md) |
| B03 | Nothing is deleted by age until somebody says so | REPAIRED | That stays, so nothing is lost unasked. The number of backups, the room for files and their time are set in Administration; one that is full or has no disk left refuses aloud, before anything is written, and System Health warns before. A backup file goes on after a lost answer | `a_lost_backup_reply_can_be_requested_again_in_either_direction`, `what_does_not_fit_is_refused_with_the_range_and_changes_nothing`, `turning_retention_off_before_removal_keeps_the_backup` |
| B07 | Attempts at a shared desktop account are counted together | REPAIRED | Together is right, because Windows locks the account for everybody. Now the numbers and times can be changed, an administrator sees which accounts wait and lets one try again, and an update no longer makes everybody wait: the record of the version before is read, and one damaged entry holds up one account | `upgrading_keeps_each_members_and_accounts_exact_wait`, `one_broken_account_only_holds_that_account_for_the_account_window`, `one_account_may_try_again_and_the_others_go_on_waiting` |
| R13 | What a desktop worker may use | LIMIT | It stays as it is, and is told | [LIMITS](LIMITS.md) |
| R15 | Private addresses are closed until they are allowed | REPAIRED | Application access: `access.rs`, `live.rs` | `access/tests.rs`, `test-admin.mjs` |
| R11 | Works of a person share the sign-in of a site | LIMIT | It stays as it is, and is told | [LIMITS](LIMITS.md) |
| R16 | Sizes of files and evidence | REPAIRED | Set in Administration, Operation, up to 2 GiB for one file and never beyond the disk. The room of a person and of everybody are apart, and a refusal says whose is full | `changing_the_quota_and_lifetime_leaves_old_files_and_other_people_alone`, `quotas_leave_a_reserve_and_one_person_cannot_take_more_than_half`, `keeping_100_mib_does_not_delay_another_members_list_or_keep`, `a_gibibyte_keep_does_not_stop_another_members_list_or_keep`, `who_waits_for_their_own_large_file_keeps_nobody_else_waiting` |
| R4-01 | The documents named other sizes for text | REPAIRED | One limit, 10,000 characters, for `fill`, `type`, a desktop and a batch ([UNIVERSAL_BROWSER](UNIVERSAL_BROWSER.md)). Long text goes in parts, and one that did not arrive whole says how far it came; nothing is sent again by itself | `test_browser_and_desktop_text_limits`, `a long text goes in at the caret in order, and a stop in it is told to the character and never repaired by itself`, `desktop_text_counts_the_confirmed_prefix_and_never_replays_a_lost_part` |

## Scope (8)

| ID | What was found | Verdict | What was done | Shown by |
|---|---|---|---|---|
| R01 | Changes of networks without a restart | REPAIRED | For desktops and for applications. What a restart is still for is in [LIMITS](LIMITS.md) | `access/tests.rs`, `public_soc_opened_for_one_work` |
| R02 | Settings that are read at the start | REPAIRED | Everything an administrator decides holds while Reach runs, Remote Desktop on and off, too. Only sockets, paths, keys and the programs themselves are read at the start; each is listed with its reason ([LIMITS](LIMITS.md#what-needs-a-restart)) | `remote_desktop_is_turned_off_and_on_while_everything_else_runs`, `test_every_core_setting_says_when_it_changes`, `settings_that_cannot_be_read_turn_remote_desktop_off_until_somebody_decides_again` |
| R06 | The key of the state could not be replaced: a recovery wrote the former one back, and a wrong key deleted evidence | REPAIRED | `migrate.rs` `recover`, `reach-state/src/rekey.rs`, `guard.rs`, `mfa.rs`: a recovery makes a new key and seals everything again under it; with another key the Core does not start and removes nothing. Procedure for a lost and for a leaked key in [REACH_OPERATIONS](REACH_OPERATIONS.md#6-encryption-key-management) | `empty_machine_recovery_quarantines_roster_and_keeps_the_floor`, `a_new_key_keeps_every_record_and_still_refuses_a_second_change_of_an_uncertain_target`, `a_factor_goes_under_a_new_key_without_its_recovery_codes`, `a_wrong_key_and_an_unknown_restriction_stop_the_start_before_anything_is_touched` |
| R07 | An older release passed over restrictions it does not know, and going back to fewer security fixes was not refused | REPAIRED | `guard.rs`: a restriction leaves its name in the state, and a release that does not honour it does not start on it. `deploy-lib.sh`, `rollback-core.sh`: the release before is asked first; fewer security fixes only on the word of the operator. `reach-install`: an update that had come up is finished and not taken back. Accounts, second factors, ended connections and the record of changes always stay as they are now | `a_wrong_key_and_an_unknown_restriction_stop_the_start_before_anything_is_touched`, `what_was_ended_after_the_backup_stays_ended`, `an_unreadable_grant_store_never_revives_backup_connections`, `test-deploy.sh` (what was withdrawn stays withdrawn), `test-install.sh` (updated again after it had come up) |
| B08 | RDS Broker and other modes of RDP | SCOPE | Not supported | [LIMITS](LIMITS.md) |
| B09 | Sound, several monitors, RemoteApp, drives | SCOPE | Not a part of the product (owner, 2026-12-29) | [LIMITS](LIMITS.md) |
| B10 | Sign-ins with client certificates, Kerberos and the like | SCOPE | Not supported | [LIMITS](LIMITS.md) |
| R6-02 | Which web applications work | SCOPE | It stays as it is, and is told | [LIMITS](LIMITS.md) |

## Tools of the tests (13)

| ID | What was found | Verdict | What was done | Shown by |
|---|---|---|---|---|
| T-R01 | Administration was missing in the plan | REPAIRED | `reach_user_journey_spec.py` | `test_a_new_portal_action_is_noticed`, `test_delegated_administration_actions_are_discovered_or_refused` |
| T-R02 | A number above its limit passed | REPAIRED | `reach_user_journey_run.py` | its tests |
| T-R03 | One figure stood for four kinds of coverage | REPAIRED | `reach_user_journey_plan.py`: declared, enabled and proven apart | its tests |
| T-R04 | Reasons of failures were not kept | REPAIRED | A failure needs its cause before the row can pass | its tests |
| T-R05 | Ten people at once were never shown | PARTLY | `ten_people_fill_the_server_an_eleventh_waits_for_room_and_one_who_is_disabled_is_out`, real browsers and stand-in targets | With Browser, Native API and real Windows together: NOT_RUN |
| T-R06 | Changed files of a worker went unnoticed | REPAIRED | `config.rs`, `worker-bundle.mjs`: every byte of packages and browser | `a pinned manifest must name both installed trees`, `installed_packages_and_browser_need_digests` |
| T-R07 | A benchmark of nothing was a result | REPAIRED | `bench_stats.mjs` | `a benchmark of nothing and one with a failed step are no result` |
| T-R08 | A comparison accepted any difference | REPAIRED | `deliberate.json`: each has to be the one that is meant | `reach-artifact/tests/vectors.rs` |
| T-R09 | Deleted files did not select their tests | REPAIRED | `.engineering/tests.yaml`; the shared selection tool is as it was | `tests/test_verification_coverage.py` |
| T-R10 | Two runs could write one ledger | REPAIRED | `reach_user_journey_run.py` | its tests |
| T-R11 | Names of scenarios promised more than they did | REPAIRED | `work_sessions.rs`, its driver and the plan | its tests |
| T-R12 | Calls were compared by their number | REPAIRED | `reconcile_work_calls.mjs` | `equal counts are not enough: exchanged, missing and doubled calls are found one by one` |
| R17-04 | The worker did not check the least score | NO DEFECT | The Core refuses such a result. The worker checks as well now | `alert_list.test.mjs` |

## Measured first (11)

| ID | What was found | Verdict | What was done | Shown by |
|---|---|---|---|---|
| R08 | Browsers and desktops took each other's places | REPAIRED | `reach-scheduler`: each has a floor and borrows above it | `capacity_random_orders_preserve_floors_and_exact_accounting` |
| R10 | One connection could fill the limits of all | REPAIRED | `oauth/provider.rs`: unapproved ones have a pool of their own | `capacity_mixed_load` |
| B06 | More could be registered than could be kept | REPAIRED | As much as the limits allow is written and read back: 1,024 accounts, 1,024 desktops, 50 applications for a person | `capacity_account_book_round_trip`, `capacity_registered_desktops_round_trip`, `capacity_site_registry_round_trip` |
| R3-04 | Strangers could hold up everybody's sign-in | REPAIRED | `accounts/slots.rs`: a line in turn by source, with an end | `a_full_public_line_leaves_room_for_another_source_and_a_password_change`, `deadline_removes_a_turn` |
| R3-07 | One host could fill the reading of client metadata | REPAIRED | `client_metadata.rs` | `capacity_one_host_cannot_fill_metadata_flights` |
| R13-05 | Slow name lookups of one person held up the others | REPAIRED | `sites.rs` | `slow_lookups_leave_space_for_other_members` |
| R14-08 | Large files were held in memory first | REPAIRED | `session_artifacts.mjs`: written as they come | `session_artifacts.test.mjs` |
| R15-04 | A page of a large table read all of its rows | REPAIRED | `page_extract.mjs`: bounded time, and the next page goes on where this one ended | `big_table.fixture.test.mjs` |
| R14-02 | Client metadata was asked at the first address only | REPAIRED | `client_metadata.rs`: every address that passed the check | `node_metadata_vectors_and_netproxy_refusals` (unreachable first address) |
| R24-01 | Readiness could not be asked of a frame | REPAIRED | `playwright_navigation.mjs` | `readiness is asked of the frame that is named, and says what it still waits for`, `right_target.fixture.test.mjs` |
| R17-07 | A redirect on another port than 80 left Let's Encrypt without an answer | REPAIRED | `reach-edge/src/render.rs` | `nginx_serves_a_challenge_on_the_port_80_listener` |
