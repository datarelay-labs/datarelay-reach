# DataRelay Reach — Work Session contract (O-22)

## O-23 integration note (planned)
Portal login, MCP grant, application connection and provider authentication are not work sessions. Compatible saved auth may be reused across O-22 works only after account proof and upstream isolation/refresh compatibility are evidenced. No shared mutable page/tenant/ref state or stale grant/generation after revoke. Preserve O-22 wire and isolation requirements. See [O-23](PORTAL_AUTHENTICATION_CONTRACT.md).

Authority: the one contract that says what a work session is, how a call is bound to it and what every consumer of it must check. The platform (PR #92) implements it in `reach-lease::work` and `reach-core`; the Native API lane (PR #98, `chatgpt/stellar-native-api`) consumes it. Order and exit conditions are in ROADMAP O-22; the reasoning is in DESIGN "Work sessions"; tests are in TEST_PLAN "O-22". Status words here describe what is implemented in source; none of it is a test PASS until TEST_PLAN says so.

## 1. What a work session is

A work session is one job of an AI client: a Reach development chat, an AI-SOC Analyst report chat, one script of a client. It is an application-level identity the platform issues; it is not a chat id, an OAuth client, an OAuth grant or an MCP transport session, and none of those is inferred to be one.

| Property | Rule |
|---|---|
| Identifier | Opaque `ws_` followed by 32 lowercase hexadecimal digits, issued only by `work_open` (or by the platform as a connection's default). The platform never derives one from anything a client sends. |
| Binding | Bound at issue to the authenticated member and to one principal: the OAuth connection that opened it. Only that member through that connection may use or close it. |
| Default | Where the deployment serves defaults (`work_binding: "default"`, the unset value), a call that names no work session uses the connection's own default work session, created on first use. A default is never an explicit job's work session, and a call is never attached to another active job. Where the deployment sets `work_binding: "required"`, such a call is refused (below) and no default work session is created. |
| Limits | A member holds at most `work_sessions` open work sessions (default 12, bound 1–64). Opening another is refused with `LIMIT_EXCEEDED`. |
| Lifetime | Open until closed, ended by member revocation, or idle for `work_idle_ms` (default 24 h, minimum 60 s). Closed work sessions are remembered for 24 h so a late call is told it is closed. The recorded last use lags the real one by at most one hundredth of `work_idle_ms` (at most 60 s), so that a busy work session costs one durable write per grain and not one per call: the idle limit closes a work session at most that much early, and `work_list` shows `last_used_ms` to that precision. |
| Generation | Starts at 1 and moves forward whenever the Core restarts (`renew_all` at start). Every browser, page, reference and artifact the Core handed out belongs to one generation. Identity and binding survive a restart; the contexts do not. |

## 2. Wire contract

New tools (served wherever browser, page, artifact or site tools are served):

| Tool | Input | Answer |
|---|---|---|
| `work_open` | optional `label` (1–64 characters) | `{work_session, label, state:"open", generation, limit}` |
| `work_close` | `work_session` | `{work_session, state:"closed", already_closed}`. Ends the work session's browsers, public context, pages and artifacts. Saved sign-ins and other work sessions are untouched. Closing a closed work session answers success. |
| `work_list` | optional `include_closed` | The connection's open work sessions (with `include_closed: true` also those closed within the last day) with `state`, `default`, `last_used_ms` and, for an open one, `sites` (site id, ready). |

`work_session` is an optional argument of `desktop_*`, `browser_*`, `artifact_*`, `file_put`, `authenticate`, `auth_status`, `site_list`, `site_login`, `site_close`, `logout` and `site_request_control`. It is removed from the arguments before the tool sees them. Not scoped: `logout` with `all_work_sessions: true` (every work session; naming none), `site_add`, `site_update`, `site_remove`, the native operation tools (see section 5).

Refusals reuse the frozen status contract (the snapshot is unchanged). The reason is in `data.reason`; every refusal carries `data.effect:"none"`.

| Case | Status | `data.reason` |
|---|---|---|
| Malformed identifier | `INVALID_INPUT` | `work_session_malformed` |
| No such work session for this member (including another member's identifier) | `NOT_FOUND` | `work_session_unknown` |
| The member's own work session, opened by another connection | `FORBIDDEN` | `work_session_forbidden` |
| Closed or expired | `NOT_FOUND` | `work_session_closed` |
| Member's limit reached | `LIMIT_EXCEEDED` | `work_session_limit` |
| No work session named where the deployment requires one (`work_binding: "required"`) | `INVALID_INPUT` | `work_session_required` (`data.next` says to call `work_open`) |
| Work session ended or renewed while the call ran | `OUTCOME_UNKNOWN` | `work_session_ended` (`effect:"unknown"`) |

Every answer of a work-scoped tool names its work session (`work_session`). Every artifact URI in an answer leads with it: `isoc-artifact://<kind>/<ws_…>/<site>/<id>`. A resource read resolves the work session from the URI (the connection's default when the URI names none) and finds nothing for a URI of another work session, member or connection. Page ids, DOM references, observation revisions and artifact ids are scoped by the browser they came from, and a browser belongs to exactly one work session, so using one in another work session finds nothing; it is never resolved against whatever is open there.

Clients are told in the MCP `instructions`: call `work_open` once when a job starts, pass `work_session` on every call of the job, call `work_close` when done. A client that does not do so keeps working exactly as before on its connection's default work session where the deployment allows defaults; two chats of that client then share it, which is the pre-O-22 behaviour and is stated, not hidden. Instructions are advice, not a guarantee: a model may skip `work_open`, and an MCP client cannot be assumed to open one work session per chat. So a deployment that serves independent jobs through one connection sets `work_binding: "required"`: a browser, page, artifact or site call without `work_session` is then refused with `work_session_required` and `effect: "none"`, nothing is attached to any work session, and the answer tells the AI what to do. The journal records once per connection and way (`work_binding connection=<first 8 characters> how=named|default|refused`) how a client binds its calls, which is the evidence for whether a given client opens work sessions by itself.

## 3. Compatibility and migration

| Situation | Behaviour |
|---|---|
| Existing client, no `work_session` anywhere | Everything runs in the connection's default work session. Answers gain a `work_session` field; artifact URIs gain the work segment; URIs without it still parse and mean the connection's default. |
| Core restart | Work sessions keep identity and binding and move to the next generation. Their browsers are gone; a registered site reopens from its saved sign-in on the next call. A call admitted before the restart answers `work_session_ended`. |
| MCP reconnect on the same OAuth connection | The same work session identifiers work, across a new MCP session, a refreshed access token and a Core restart (the grant and its refresh digests are persisted; an access token is short and kept in memory, so after a restart the old one is refused and the client refreshes under the same grant). A new OAuth connection (new consent) cannot use the old connection's work sessions: it opens its own. |
| Upgrade | Registry state is a new file (`works.json`) in the lease namespace; no existing state format changes. Lease connections are now work sessions; the service-wide connection bound is raised to the members' work session allowance. |

## 4. Isolation rules the platform guarantees

1. A registered-site browser, its page set, action gate, observation and reference state, viewer, handoff, pending downloads and uploads, and temporary artifacts are keyed by (member, work session, site).
2. A work session cannot see another's page ids, DOM references or artifacts, even for the same site and member.
3. Opening or reusing a site never waits for another work session's job (no global member or site lock). The only gate of an open is keyed by (member, work session, site): it orders two opens of the same site of the same work session. Capacity is reserved atomically under one lock together with the eviction decision, so concurrent opens cannot oversubscribe; the browser launch, its proxy and its worker run outside every shared lock.
4. Sign-in: one sign-in screen at a time per member and site, enforced by a gate that is held only when no usable saved sign-in exists. With one, nothing waits. If another work session of the member is already waiting for an ordinary first sign-in to the site, a second open answers with the same sign-in link and launches nothing. After a person signs in, other work sessions restore from the same encrypted saved sign-in without asking again, as far as the site's own session policy allows.
   - A forced `site_login` replaces the requesting Work's browser and clears the shared saved sign-in. If another Work already has an ordinary first sign-in pending, it reuses that screen. While a forced sign-in is pending, a new Work receives `SITE_BUSY` from `site_login` without a link. Its `auth_status` reports no active browser and no restorable sign-in. Other open browsers keep their pages, but snapshots from before the reset cannot repopulate the saved sign-in.
   - After sign-in, `site_request_control` is per Work. Its `site-add` link carries an opaque `workspace` value for that handoff only. The authenticated member can reopen it until control returns or the viewer ends. An expired or unknown handoff never selects another Work's viewer.
5. `logout` with `all_work_sessions: true` and a registration change end the site's browsers in every work session of the member and forget the saved sign-in. `work_close`, `site_close` and a plain `logout` end only that work session's browsers and keep the saved sign-in.
6. Revoking a member closes all its work sessions.
7. Resource caps: a work session holds at most three registered-site browsers (`member_sites`, ≤ 4) and a public context; a member holds at most `member_contexts` (default 16) registered-site browsers across all its work sessions. At the cap the only browsers that may close for room are the member's ended ones, and the opening work session's own ready idle ones (least recently used first, sign-in saved, caller told). A browser of another work session that is live, a browser that is running an operation, and a browser a person is signing in to are never closed to make room: the open is refused instead, naming the limit (`work_session_sites` or `member_contexts`, status `LIMIT_EXCEEDED`, `effect: "none"`).

8. A new work session's browser starts from the member's saved sign-in, which is a copy of the cookies and storage of the last browser saved for the site: a tenant that was selected there is the initial state of the next work session, not a live link. After it opens the two share nothing; tenant selection stored only in the page or in the browser is the work session's own. Two work sessions that end together leave one whole saved sign-in (never a cookie of one and a storage of the other).

What this contract does not claim: whether a site keeps tenant selection or tokens on the server for the whole account. A copied sign-in can share the site's server session. That is established per site by read-only evidence (TEST_PLAN O-22), and where the site cannot be isolated the answer is a documented limit and a supported alternative, never a bypass of its policy.

## 4b. Authority is not isolation

Two different things hold a work session apart, and only one of them is a guarantee against a wrong id:

- **Authority**: who may *name* a work session. It is the pair (member, connection): the connection that opened a work
  session may use it, close it and list it; another connection of the same member, and every other member, is refused
  (`work_session_forbidden`). The id is a capability held by the connection, not a secret between the AI and the user.
- **Isolation**: what a work session *contains* once named: its browsers, cookies, storage, pages, references, artifacts,
  viewer and lease, none of which another work session can reach by any id of its own.

The consequence is stated plainly. Within one connection the platform cannot tell which job a call was meant for: if one
chat passes the id of another work session *of the same connection*, the call is valid and acts in that other work
session's browser. Independent contexts protect two work sessions from each other's *state*; they do not protect a job from
a client that names the wrong id. Two chats that share one OAuth connection (a client may serve every chat of an account
through one connector connection) are in this position, which is why `work_binding: "required"` exists: it removes the
shared default, so that each chat must open its own work session and cannot be silently attached to another's.

What the platform can offer against a wrong id is evidence, not prevention: the reply of every work-scoped call is stamped
with the work session that served it, and `work_audit: "calls"` writes the same fact to the journal per call
(`WORK_BINDING_ROLLOUT.md`, section 2b). Whether a client keeps its ids straight is verified per client with a real chat,
never assumed from the instructions it was given. The only way to make a wrong id unusable is a connection per job.

## 5. What a native operation (PR #98) must do under this contract

The Universal Browser stays product-neutral: it knows work sessions, not tenants, cases or alerts. Everything product-specific belongs to the Stellar Cyber Native API plugin, which uses the platform interface below.

Interface (`reach_lease::work`):

```text
WorkRegistry::scope(member, principal, Option<work_session>) -> Result<Scope, Error>
WorkRegistry::current(&Scope) -> bool
Scope { member, work, generation }
```

The platform resolves the scope once per call at the Gateway boundary (member and connection from the authenticated identity, never from arguments) and hands it to the operation. The plugin must:

| # | Obligation |
|---|---|
| N1 | Bind every request and its result to the call's `Scope`: operation state, caches, pagination cursors and artifacts are keyed by `Scope.work`. |
| N2 | Treat a tenant or object identifier as verified only when the platform's own read in this work session returned it; the UI's selected tenant is never evidence, and a tenant that is not the work session's verified one is refused. |
| N3 | Verify case and alert membership (object belongs to the tenant and to the case) before any read that names both and before any write. |
| N4 | Immediately before a mutation, re-read the target and compare its revision and tenant with what the caller verified; refuse on any difference. |
| N5 | Check the result's tenant against the request's; a mismatch is `FORBIDDEN`, never returned as data. |
| N6 | Artifacts carry provenance (work session, tenant, operation, request hash, content hash) and are served only inside their work session. Retained member-level evidence keeps its existing policy and gains the work provenance. |
| N7 | After dispatch, call `current(&Scope)` before delivering an answer; a work session that ended answers `OUTCOME_UNKNOWN`. |
| N8 | An uncertain mutation (deadline, disconnect, restart after dispatch) is never replayed automatically. It answers `OUTCOME_UNKNOWN` and requires a fresh read. |

PR #98 and its uncommitted work are not modified or duplicated by PR #92. The native tools gain the optional `work_session` argument only when PR #98 adopts this contract; until then they keep their current schemas and run in the connection's default work session.

## F01 shared boundary (normative for integration)

Resolve the authenticated member and OAuth connection once via WorkRegistry::scope.
Required mode rejects omission before any routing, including desktop aliases and resource
reads. Optional omission selects only the connection default. A foreign member sees unknown.
The registry owns lifetime. Never construct Scope from caller fields. Check current(scope)
at dispatch and before publishing results, bytes or evidence. The allocation key is
(member, work, canonical site/target). Work generation changes on Core restart. A worker
replacement within one generation invalidates its previous handle and original lease.
A control transfer invalidates prior observations even after handback. Keep the running
guard until the worker actually finishes, including after caller cancellation.

For #98, bind fresh in-Work reads to that entire snapshot plus tenant, object and revision.
Saved sign-in or inherited UI selection alone never establishes tenant. Refuse a stale
pre-dispatch snapshot without sending. After possible dispatch suppress stale results,
return OUTCOME_UNKNOWN with reason work_session_ended on Work loss, and never replay.
Reconcile uncertain effects from the original intent in #98.

Portal code derives member from authenticated identity. Project only owned Work ID,
label, state, generation and timestamps. Artifact rows carry Work, site, ID, SHA,
coverage when known and expiry. Recheck ownership and expiry on acquire, retain and
delete. Omit credentials, storage paths, leases and raw worker handles. Member ownership
of a projection does not grant another OAuth connection execution rights.

### Portal adapter and restart

POST JSON to `/native-login/member/work-artifacts` with the member cookie and exact
Origin. Unknown fields are rejected. No member selector is accepted.

* `{"action":"list"}` returns `works` and `artifacts` (owned live and retained items).
  A null coverage field is unknown. An unbound legacy item has null Work.
* `retain` takes `work_session`, canonical `site_id` and `id` of a live capture.
  Wait for OK before reading the retained copy. A concurrent end can produce HTTP 409,
  so reconcile against the list before taking any further action.
* `acquire` takes those three fields and a nonnegative byte `offset`. It returns
  `artifact`, `offset` and `base64`. Files are chunked, pictures are whole.
* `delete` takes those three fields and removes retained evidence. Foreign or
  unavailable items return HTTP 404. For owner-only legacy reads and deletion use
  the empty Work string. A named Work can never inherit unbound evidence.

Core validates and upgrades unversioned works.json to work_format 2 under the
instance lock. The verified pre-upgrade metadata tree is a sibling named
metadata.work-v1-<uuid>. Offline restore_state uses that tree. Restore only with
the service stopped, after preserving newer data. The sealed evidence directory
has its own lifecycle. Record version 2 carries Work in sealed metadata. Legacy
records remain owner-only. Unknown newer records are left on disk and unserved.
Worker sessions and desktop credentials are never restored or replayed.
