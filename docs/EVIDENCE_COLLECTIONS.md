# Evidence and original files

Open **Evidence** to find captures and files from your Works, including public web pages. Expand **Collected 2 times** to see who collected each copy, the Work and page, the time, and each collection's actions. Two images that look alike can have different bytes. Reach groups only matching SHA-256 and byte counts for the same member.

**Temporary** files can end with the browser, Work or a restart. Download the original or choose **Keep as member evidence** before closing. **Kept** files stay available until the expiry shown, deletion or a full cleanup. Reach automatically tries to keep downloads. If that fails, the answer says why and the live file stays temporary. Automatic downloads can make room for explicit saves. Download a copy for long-term storage.

## From an AI connection

1. Use the Work that made the capture. Check the returned evidence ID, state and expiry. For evidence or a file, use `artifact_retain` before closing the Work.
2. Use `artifact_fetch` with the ID. Decode the chunks in offset order, check each chunk digest, then compare the byte count and SHA-256 of the complete file. A chat preview or a reconstructed CSV cannot establish that you received the original.
3. After closing the Work, omit `work_session` for `artifact_list`, `artifact_view` and `artifact_fetch`. This lists kept files from ended Works, including those made by another connection of the same member. A kept file in another open Work stays with that Work. A temporary file cannot be recovered after closure.
4. For a long page, follow the plan's next index with `from_tile`. Each tile is an original PNG with its own ID, range, overlap and digest. No composite is presented as an original.

## Capacity and storage

A browser store holds at most eight captures and 24 MiB in memory, with an 8 MiB PNG limit. The Core seals overflow in the Work spool under the existing file, session, member, server and disk limits. Expiry still applies. Under pressure, only fully delivered, unpinned items that are free can make room. The capture's `room` reports bytes used, byte limit and remaining item slots for this session. At 80% the answer lists candidates in `will_remove_next`. A shared limit or low disk space can stop a save sooner. For `CAPTURE_STORE_FULL`, fetch files, keep important captures or delete unneeded files before retrying.

Kept collections count separately against the record limit. The vault charges the original once per member. Each collection has a sealed record and its own link to the sealed bytes. Deleting the last link releases the original. Temporary working copies have separate session limits. The vault remains capped at 4 GiB under the default policy. Names and page details are metadata. A filename uses the member's timezone at collection, with the system timezone as fallback.

## What survives

| Event | Effect | Local regression |
|---|---|---|
| Revoke an AI connection | Its access ends. Kept records stay with the member and show the saved nickname. | a_revoked_connection_leaves_its_last_name_on_kept_collections |
| Sign out of Reach | That browser loses access. Other authorized connections and kept files stay. Closing everything and forgetting target sign-ins also clears evidence. | a_person_sees_their_sign_ins_and_ends_one_or_all_and_erases_only_when_asked, signing_out_is_the_deletion_and_nothing_comes_back_at_the_next_start |
| Forget target sign-in | Saved login goes. Kept originals remain. | forgetting_a_login_and_removing_an_application_leave_kept_bytes |
| Remove application | The registration goes. Kept originals remain. | forgetting_a_login_and_removing_an_application_leave_kept_bytes |
| Delete a kept collection | Its record goes. Other collections keep their own access. | portal_kept_scope_and_durable_delete, collections_share_only_the_members_original |
| Expiry | Each expired record is removed independently. | what_has_outlived_its_lifetime_is_not_taken_back_and_what_has_not_is |
| Restart | Temporary spools are swept. Valid, unexpired sealed records reopen after verification. | collections_share_only_the_members_original |
| Restore metadata backup | The vault stays on disk. The metadata backup cannot restore lost originals or undo deletion. Connections must authorize again. | team_upgrade_removal_and_process_restart |

## Compatibility

The reader still accepts legacy and version 2 records individually. A version 3 record identifies the original seal binding inside the authenticated collection record. Before writing a shared collection, the Core commits the `evidence-collections` state guard. Metadata restore carries it forward. Release `3b64e462` refuses guarded state at startup, before vault cleanup. Keep the matching metadata, vault and key together. Never remove the guard to force a downgrade.
