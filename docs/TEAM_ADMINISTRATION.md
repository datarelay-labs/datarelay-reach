# Team administration (PH4-A..C, PH5) — design and invariants

**Accounts replaced the enrollment codes on 2026-12-27.** An administrator makes a person's account with a team, a role and an initial
password; there is no page to join with a code any more. What is written here about codes, joining and `team bootstrap` as the way to
a first administrator is history. The team scope, the storage keys, the epochs and the engine switches below are in force. The current
rules are in [ADMINISTRATION](ADMINISTRATION.md).

**People read "group" and "user" since 2026-12-28.** `team` and `member` below are the names in storage, in the code and in the
journal, and stay. The page `/portal/team` leads to Administration > Groups (`/portal/administration/groups`): a group holds its
users, and under each user stand their registered applications, open Work and AI connections. An AI connection is a program a user
let in, not one of the people of the group. The page is made from `api/groups` (`member/console/groups.rs`); what may be seen and
ended there is what this document says.

## Existing facts this builds on
- Member identity today = roster entry `{id, invitation code hash}` from `members_file`, loaded into `reach_gateway::member::MemberAuth` (console cookie sessions in memory, `reload()` on SIGHUP returns `ended` members whose workers, saved sign-ins, desktop logins and stale OAuth grants are revoked).
- The original authorization choke point was `MemberAuth::member_fingerprint(member)`: OAuth grants, Works (`runtime.rs`), desktop logins, workers and Portal (`runtime/portal.rs`) store the fingerprint at creation and re-check it on every use.
- Durable Core state is `reach_state::StateStore` (namespaced key/value, transactions, verified backup/restore, instance lock).
- The candidate adds team, role and per-team policy to these components. No second account system, no second permission store, no new secret vault.

## Model (all in StateStore, one new namespace family, included in backup/restore/migration)
- `team`: id (slug), display name, created_at, `engines {browser, rdp, api}` (default all enabled so an upgrade changes nothing), policy revision.
- `membership`: (team, member) -> role `member | team_admin`, status `active`, since, epoch. A removal leaves a tombstone `removed` (who, when, epoch) so stale credentials cannot revive.
- `enrollment`: one-time, expiring enrollment code hash created by a Team Admin for a new member id in that team. Redeemed once at a public join page; redemption creates the member's own sign-in code, shown once to the invitee only. The Team Admin never sees it. Redemption and expiry are audited. (Residual risk to document: whoever holds the enrollment code can redeem it; the audit shows redeemed/not redeemed and an admin can revoke and reissue.)
- `audit`: history of actions and refusals per team (bounded: the latest 5000 applied and 500 refused records are kept; page views and join attempts that match no pending enrollment are not recorded; the page shows the latest 200): actor member, team, target member, action (invite, enrollment_revoked, redeemed, role_changed, removed, engine_changed, bootstrap), outcome (applied | refused:<reason>), revision before/after, time. Never contains codes, tokens, passwords, saved logins, evidence.
- Dynamic (invited) members live in StateStore and are merged with the roster file into the `MemberAuth` roster. The roster file stays authoritative for existing members and is never rewritten.

## Roles and rules (enforced on the server in one authorization function, not in the UI)
- `Team Admin` may manage only its own team: invite, revoke enrollment, list members and status, change role, remove, read audit, set engines.
- `Member` and members of other teams are refused (and the refusal is audited for admin endpoints reached by direct URL/POST).
- Last active Team Admin of a team can neither be removed nor demoted, including two concurrent requests (decision and write in one StateStore transaction on one instance lock). Self-removal and self-demotion follow the same rule.
- First Team Admin: only through an operator command run on the server (`reach-core team bootstrap --config ... --team <id> --member <existing member id>`; refuses unknown member, refuses if team already has an admin unless `--add-admin` is explicit). Never automatic. Existing members are not promoted by an upgrade.
- Upgrade: existing members, console logins, OAuth grants and Works keep working unchanged until an operator explicitly assigns them to a team. A member with no membership is "legacy" and behaves as today.

## Team scope at the choke point
- `MemberAuth` exposes `access(member, team) -> Option<Fingerprint>` which is the old fingerprint combined with the membership epoch. Console sessions, OAuth grants, Works, viewer/desktop tickets record the team they were created under and every re-check goes through `access`. No call site may check the member alone for team data.
- A member's primary team = oldest active membership. Records created before the member had a membership resolve to that primary team once one exists, so they cannot bypass team policy.
- Removing member M from team T: membership tombstoned; console sessions, OAuth grants, Works, workers, saved desktop logins and viewer tickets bound to T are revoked with the existing revoke paths; M's records bound to other teams and preserved evidence/artifacts are untouched; if M has no remaining team and was invited (dynamic), the dynamic member record is deleted, otherwise M is denied until re-added. Restart does not revive anything (tombstone and epoch are durable).
- Multi-team switching UI is out of scope; the data model and revocation are team-scoped and tested with two teams.

## Engines (PH4-C)
- Effective availability = server policy AND team setting. A team setting can only restrict. It is enforced in Core (tool dispatch and desktop/native entry) and in the MCP catalog (disabled engines are not offered and calls are refused), and shown in Portal. It cannot widen target allow-lists, DP tenant rights or RBAC. Turning Browser off also removes the browser sign-in tools, so a Native API session that needs a new browser sign-in cannot be started while Browser is off.
- Browser = target-site sign-in, RDP = NLA, API = provider authentication. Three paths stay separate; there is no combined password form.

## UI
- Existing read-only Administration page is renamed `Workspace status` (route and labels), visible to every member.
- `Team administration` is a separate page shown only to Team Admins; it is reused Foundation UI (table, form, status, dialog patterns). Hiding the menu is not a control: every handler checks.

## Acceptance (PH5)
Team Admin / Member / other-team admin tested against menu AND direct URL, write and MCP call. invite -> join -> role -> remove, with UI wired to real handlers. Concurrent demotion/removal keeps one admin. Removed member's browser session, OAuth token and open Work are denied, also after Core restart; other team intact. Engine disable visible in MCP catalog and call. Audit lists who/team/target/change/result without secrets.

## Candidate implementation and operator procedure

On the initialized, stopped Core use the same private config and state directory as the service. Both commands take the Core instance lock. Start by making a verified backup. Run the following with the intended roster member, then start Core through the normal operator procedure.

```sh
reach-core team list --config /path/to/core.json
reach-core team bootstrap --config /path/to/core.json --team research --member existing-id
reach-core team bootstrap --config /path/to/core.json --team research --member second-id --add-admin
```

The list prints active team, member and role only. The operator must verify roster ownership and review the last admin before changing roster files. The roster remains authoritative. No automatic promotion occurs. Team membership data and invitation digests live in private metadata under team/directory.json. Treat backups as sensitive. What ended after a backup was taken stays ended when it is restored: removed members, revoked connections, closed Works and ended sign-ins do not come back (docs/DECISIONS.md, REACH_OPERATIONS.md). Where the state being replaced cannot be read, the restore says so in `state_restored`; review the members before serving it.

The signed-in Team Admin opens /native-login/member/portal/team. The route /native-login/member/portal/workspace-status replaces the read-only label and retains the old administration path as a compatibility alias. Team actions use the existing Portal POST, require the existing console and exact Origin, and check the team on the server. The new member submits the team, member ID and enrollment code to /native-login/member/join. The invitation lasts 24 hours. The page with the code names the person, the team and the full address to send. Deliver it privately. Whoever has the code can redeem it first. Cancel an unredeemed invitation before reissuing. On redemption only the joining browser receives the new sign-in code. The roster limit remains 64 including dynamic identities.

Only scoped connection metadata and open Work identifiers are projected to the Team Admin. A verified callback host determines the recognized client label. Older records with no display metadata show unknown. A team can end one Work or revoke one grant. Neither action grants access to the member's evidence, passwords, target sessions or tools. Administrative changes use the console only. MCP exposes no administrative tools.

## Storage and removal invariants

A membership epoch has an immutable storage owner key. An existing roster member’s first epoch keeps the original member key for backward compatibility. A new invitee gets a fresh key even if the ID once belonged to a retired roster entry. Later epochs receive a distinct internal key outside the roster alphabet, including re-entry to the first team. An old grant without a team must still match its original invitation. Works and grants written for team members include a team, while tickets and worker maps use the immutable owner key. There is no team switcher. The oldest active membership is used for a new sign-in. A roster-only desktop assignment that cannot be matched to the new scoped owner is unavailable. Browser sign-ins never migrate to a second scope. This Core holds Windows sign-ins in desktop sessions and tickets only. It has no persistent Windows password store.

Membership removal writes the tombstone, audit and Work closure in one StateStore transaction. A late Work open checks the tombstone under the same store lock. In-memory cleanup cancels that scope's consoles and closes browsers, desktop sessions, viewer tickets and OAuth grants. A cleanup failure is reported as unavailable. Durable authorization remains denied. The separate global sign-out and roster paths retain member-wide cleanup. Scoped cleanup never calls EvidenceVault::forget. Engine switches limit the deployed policy. Disabling an engine does not grant any new network, tenant or target rights.

### Authorization call-site map

Paths below start at `poc/reach-core/crates`. External member IDs and internal storage owners are different types of input. HTTP never accepts an owner key for resource selection. An active membership supplies that key after authorization.

| File | Scope checked |
| --- | --- |
| reach-gateway/src/member.rs and member/team.rs | Sign-in selects the oldest active epoch. Session renewal and access check the immutable key and current invitation. The old method delegates for API compatibility. |
| reach-gateway/src/member/console.rs | Profile preparation, pending login issue, post-issue check and sweep use the scoped invitation. |
| reach-gateway/src/desktop_login.rs | Ticket issue, recheck after backend call, form proof and submission use desktop_access with the RDP restriction. |
| reach-gateway/src/desktop_viewer.rs | Takeover, post-transfer check and both viewer validations use desktop_access. |
| reach-core/src/runtime.rs | Grant validation, consent, persistence, capabilities, resource read and dispatch check scope. The provider uses EnrollmentRuntime for exchange and refresh. |
| reach-core/src/runtime/portal.rs | Session actor, grant ownership, team resources and management validate access before returning metadata or acting. |
| reach-core/src/workers.rs | Site directory and connector liveness check scope. |
| reach-core/src/runtime.rs tests, runtime/portal/tests.rs, workers/native_fixture.rs | Synthetic records use scope_access. |
| reach-gateway/tests/member.rs | Two old method calls intentionally exercise the public compatibility method and invitation rotation. |
