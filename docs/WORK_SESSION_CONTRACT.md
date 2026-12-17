# DataRelay Reach — Work Session contract (O-22)

Authority: the one contract that says what a work session is, how a call is bound to it and what every consumer of it must check. The platform (PR #92) implements it in `reach-lease::work` and `reach-core`; the Native API lane (PR #98, `chatgpt/stellar-native-api`) consumes it. Order and exit conditions are in ROADMAP O-22; the reasoning is in DESIGN "Work sessions"; tests are in TEST_PLAN "O-22". Status words here describe what is implemented in source; none of it is a test PASS until TEST_PLAN says so.

## 1. What a work session is

A work session is one job of an AI client: a Reach development chat, an AI-SOC Analyst report chat, one script of a client. It is an application-level identity the platform issues; it is not a chat id, an OAuth client, an OAuth grant or an MCP transport session, and none of those is inferred to be one.

| Property | Rule |
|---|---|
| Identifier | Opaque `ws_` followed by 32 lowercase hexadecimal digits, issued only by `work_open` (or by the platform as a connection's default). The platform never derives one from anything a client sends. |
| Binding | Bound at issue to the authenticated member and to one principal: the OAuth connection that opened it. Only that member through that connection may use or close it. |
| Default | A call that names no work session uses the connection's own default work session, created on first use. A default is never an explicit job's work session, and a call is never attached to another active job. |
| Limits | A member holds at most `work_sessions` open work sessions (default 12, bound 1–64). Opening another is refused with `LIMIT_EXCEEDED`. |
| Lifetime | Open until closed, ended by member revocation, or idle for `work_idle_ms` (default 24 h, minimum 60 s). Closed work sessions are remembered for 24 h so a late call is told it is closed. |
| Generation | Starts at 1 and moves forward whenever the Core restarts (`renew_all` at start). Every browser, page, reference and artifact the Core handed out belongs to one generation. Identity and binding survive a restart; the contexts do not. |

## 2. Wire contract

New tools (served wherever browser, page, artifact or site tools are served):

| Tool | Input | Answer |
|---|---|---|
| `work_open` | optional `label` (1–64 characters) | `{work_session, label, state:"open", generation, limit}` |
| `work_close` | `work_session` | `{work_session, state:"closed", already_closed}`. Ends the work session's browsers, public context, pages and artifacts. Saved sign-ins and other work sessions are untouched. Closing a closed work session answers success. |
| `work_list` | none | The connection's work sessions with `state`, `default`, `last_used_ms` and, for an open one, `sites` (site id, ready). |

`work_session` is an optional argument of `browser_*`, `artifact_*`, `file_put`, `authenticate`, `auth_status`, `site_list`, `site_login`, `site_close` and `site_request_control`. It is removed from the arguments before the tool sees them. Not scoped: `logout` (the site's session, every work session), `site_add`, `site_update`, `site_remove`, the desktop tools and the native operation tools (see section 5).

Refusals reuse the frozen status contract (the snapshot is unchanged). The reason is in `data.reason`; every refusal carries `data.effect:"none"`.

| Case | Status | `data.reason` |
|---|---|---|
| Malformed identifier | `INVALID_INPUT` | `work_session_malformed` |
| No such work session for this member (including another member's identifier) | `NOT_FOUND` | `work_session_unknown` |
| The member's own work session, opened by another connection | `FORBIDDEN` | `work_session_forbidden` |
| Closed or expired | `NOT_FOUND` | `work_session_closed` |
| Member's limit reached | `LIMIT_EXCEEDED` | `work_session_limit` |
| Work session ended or renewed while the call ran | `OUTCOME_UNKNOWN` | `work_session_ended` (`effect:"unknown"`) |

Every answer of a work-scoped tool names its work session (`work_session`). Every artifact URI in an answer leads with it: `isoc-artifact://<kind>/<ws_…>/<site>/<id>`. A resource read resolves the work session from the URI (the connection's default when the URI names none) and finds nothing for a URI of another work session, member or connection. Page ids, DOM references, observation revisions and artifact ids are scoped by the browser they came from, and a browser belongs to exactly one work session, so using one in another work session finds nothing; it is never resolved against whatever is open there.

Clients are told in the MCP `instructions`: call `work_open` once when a job starts, pass `work_session` on every call of the job, call `work_close` when done. A client that does not do so keeps working exactly as before on its connection's default work session; two chats of that client then share it, which is the pre-O-22 behaviour and is stated, not hidden.

## 3. Compatibility and migration

| Situation | Behaviour |
|---|---|
| Existing client, no `work_session` anywhere | Everything runs in the connection's default work session. Answers gain a `work_session` field; artifact URIs gain the work segment; URIs without it still parse and mean the connection's default. |
| Core restart | Work sessions keep identity and binding and move to the next generation. Their browsers are gone; a registered site reopens from its saved sign-in on the next call. A call admitted before the restart answers `work_session_ended`. |
| MCP reconnect on the same OAuth connection | The same work session identifiers work. A new OAuth connection (new consent) cannot use the old connection's work sessions: it opens its own. |
| Upgrade | Registry state is a new file (`works.json`) in the lease namespace; no existing state format changes. Lease connections are now work sessions; the service-wide connection bound is raised to the members' work session allowance. |

## 4. Isolation rules the platform guarantees

1. A registered-site browser, its page set, action gate, observation and reference state, viewer, handoff, pending downloads and uploads, and temporary artifacts are keyed by (member, work session, site).
2. A work session cannot see another's page ids, DOM references or artifacts, even for the same site and member.
3. Opening or reusing a site never waits for another work session's job (no global member or site lock). The per-member open gate serialises only the short admission step of an open.
4. Sign-in: one sign-in screen at a time per member and site. If another work session of the member is already waiting for the person to sign in to the site, a second open answers with the same sign-in link and launches nothing. After a person signs in, other work sessions restore from the same encrypted saved sign-in without asking again, as far as the site's own session policy allows.
5. `logout`, a real site sign-out and a registration change end the site's browsers in every work session of the member and forget the saved sign-in. `work_close` and `site_close` end only that work session's browsers and keep the saved sign-in.
6. Revoking a member closes all its work sessions.
7. Resource caps: a work session holds at most three registered-site browsers (`member_sites`, ≤ 4) and a public context; a member holds at most `member_contexts` (default 16) registered-site browsers across all its work sessions. At the cap the member's least recently used idle browser closes with its sign-in saved, and the caller is told.

What this contract does not claim: whether a site keeps tenant selection or tokens on the server for the whole account. A copied sign-in can share the site's server session. That is established per site by read-only evidence (TEST_PLAN O-22), and where the site cannot be isolated the answer is a documented limit and a supported alternative, never a bypass of its policy.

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
