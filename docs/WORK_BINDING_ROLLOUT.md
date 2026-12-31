# DataRelay Reach — `work_binding: "required"` rollout and client verification (O-22, F1)

This document prepares the deployment setting that makes independent AI chats safe on one connection, and the checks that
show from the server's side whether real clients (ChatGPT, Claude) use it. It does not change a deployment by itself.

## 1. The setting

`/etc/reach-core/core.json` gains one top-level key:

```json
{ "work_binding": "required", "work_audit": "calls", "max_grants": 20 }
```

`work_binding` is the rule. `work_audit: "calls"` is for the verification run only (section 2b); remove it afterwards, as it
writes a journal line for every work-scoped call. `max_grants` is the service-wide ceiling on OAuth grants (AI client
connections) and is unrelated to work sessions. It is 40 when absent, and one member holds at most
`max_grants_per_member` (8 when absent) of them; see `REACH_OPERATIONS.md`, section 5.

From this candidate on `"required"` is the value when the key is absent; a deployment that still needs the shared default work
session has to name `"default"`. `"default"` serves a call that names no work session from the connection's own default
work session, which two chats of one client then share. `"required"` refuses such a call before anything is touched:
`INVALID_INPUT`, `data.reason: work_session_required`, `effect: none`, with `data.next` telling the AI to call `work_open`.
`artifact_list`, `artifact_view` and `artifact_fetch` without a work session read what ended work sessions left, and open none.
`work_*` tools, `logout` with `all_work_sessions: true` and resource reads that name no work session are not refused. A plain `logout` ends one work session's browser and has to name it. No default work session is created.

Preconditions for applying it on the dev service (all of them, each checked and recorded before the restart):

1. The exact candidate HEAD is deployed with `poc/reach-core/deploy/deploy.sh <40-hex sha>` (dev only).
2. No live connection, Native Login viewer or person-held browser, and no soak running against this service (a restart ends
   every browser). The 24 h soak criteria are unchanged and are not waived by this setting.
3. `members.json` and the OAuth grants are untouched: a restart keeps grants and work sessions; only a new consent creates a
   new connection, and a new connection cannot use the old connection's work sessions (`work_session_forbidden`).

Rollback: set `"default"` and restart the service. Work sessions and saved sign-ins are kept.

## 2. What "used correctly" means, and where the server shows it

An MCP `instructions` text is advice. Whether a client follows it is established only by what the server saw. The server
records, without any token, member name or full identifier (a connection is named by its first 8 characters, a work session by
8 characters of its identifier):

| Journal line | Meaning |
|---|---|
| `work_binding connection=<c8> how=named` | the connection made a work-scoped call that named a work session (once per connection) |
| `work_binding connection=<c8> how=default` | the connection made a work-scoped call without one and `work_binding` was `default` |
| `work_binding connection=<c8> how=refused` | the same, and `required` refused it |
| `work_binding connection=<c8> how=refused_<reason>` | a named work session was refused (`work_session_unknown`, `_closed`, `_forbidden`, `_limit`, `_malformed`) |
| `work_opened connection=<c8> work=<w8>` / `work_closed connection=<c8> work=<w8>` | a work session was opened or closed by the connection |
| `work_call connection=<c8> work=<w8\|none> tool=<name> how=<named\|default\|member\|refused\|refused_<reason>> request=<r8>` | **every** work-scoped call, only with `work_audit: "calls"` (section 2b); `work=none` where no work session took the call. `member` is a read of what ended work sessions left (`artifact_list`, `artifact_view`, `artifact_fetch`), which belongs to no open one |

`work_list` (called through the client) shows the connection's work sessions, their state and the sites each holds. Read the
journal with `journalctl -u reach-core-dev.service --since "<time>" | grep -E "work_(binding|opened|closed)"` and keep only
these lines as evidence.

### 2b. What the once-per-connection lines do not show

The `work_binding` lines are written once per connection and way. `how=named` says that the connection made *at least one*
call that named a work session. It does not say that its later calls did, that they named the right one, or that two chats
of one client did not share a connection. A passing V-step is therefore never concluded from them.

Request-level evidence is the pair (client record, server `work_call` lines) compared call by call:

1. Start the Core with `work_audit: "calls"`. The journal then holds one line per work-scoped call (and per refused one)
   with the connection (8 characters), the work session (8 characters of its identifier, `none` when refused), the tool,
   the way it was bound and the request: the first 8 characters of the identifier the answer carries in
   `_meta.correlation_id`.
2. The client side keeps its own record of each request: the tool, the `work_session` argument it sent, and the
   `work_session` the reply carries (every work-scoped reply is stamped with the work session that served it).
3. The two must agree call by call: each answer has the one line with its request, with the same tool, work session and way.
   A chat that does not show its user that identifier is compared by the order of the calls in each work session, and the
   result says how many were matched only like that. Every reply stamp
   equals the argument sent; no `how=default` (a call that named nothing), no `work=none` except `how=member`, no `refused*` except where the step
   caused it on purpose (V5, V8); and no `<w8>` of one chat appearing among another chat's calls.
4. A server line with no client record, or the reverse, is a finding (a client that retried, or a call the harness did not
   see), not a pass.

Run `node poc/reach-core/crates/reach-core/tests/support/reconcile_work_calls.mjs client.json journal.txt` on the matching window.
Each client JSON array entry has `client` (which chat; one that reconnected under another grant is another client),
`request` (prefix of the answer's identifier or null), `tool`, `work` (argument prefix or null), `stamp` (reply prefix or null)
and boolean `refused` (binding refusal only). Use eight hex characters after `ws_`. Empty evidence, missing, exchanged or
doubled calls, crossed stamps, a work session used by two chats or over a connection that did not open it, and inconsistent
binding modes fail. The window has to hold the `work_opened` lines. Independently inspect full identifiers in the client and
intended refusals. Never use `--allow-default` for required mode.

The L2 test `work_binding_required_refuses_a_call_that_names_no_work_session` in
`crates/reach-core/tests/work_sessions.rs` asserts the line formats; it is not evidence for a real client.

## 3. Client verification (real ChatGPT and real Claude)

Run once per client, on dev, read-only on an approved tenant, with the user performing the sign-in and starting the chats.
Two chats of the same client are needed (for example two Reach chats, or a Reach chat and an AI-SOC Analyst chat). The
operator records the answers and the journal lines; nothing here is judged from the instruction text.

| # | What the person does | Server evidence that passes it |
|---|---|---|
| V1 | Start chat 1 and ask for a read-only task that opens the site. Start chat 2 and ask for another. | Two `work_opened` lines with different `<w8>` (same `<c8>` or two connections; which one it is, is itself the finding for that client) and `work_call … how=named` for every call. No `how=default`. |
| V2 | In each chat, ask the AI to list the tools it used and the `work_session` it passed. | Section 2b: the chat's own record equals the server's `work_call` lines call for call; no `how=default`, and no `how=refused*` after the first `work_opened` of that chat. A `refused` is a client that skipped `work_open`: record it, it is a finding, not a failure of the Core. |
| V3 | Disconnect and reconnect the MCP connector in chat 1 (or let the client reconnect), then continue the task. | `work_list` after the reconnect lists the same `<w8>` as open, and the task continues on its own page. No new `work_opened` for that chat unless the client opened one on purpose. |
| V4 | Let the access token expire (or wait for the client's refresh) and continue. | Same as V3. The Core logs a refresh as the same grant; no `how=refused_work_session_forbidden`. |
| V5 | In chat 2 ask the AI to use chat 1's page id, reference or artifact URI (the operator copies one from chat 1). | The call is refused with `work_session_forbidden` or an unknown page/reference; no effect on chat 1's page (read it afterwards from chat 1). |
| V6 | Close chat 1's job (`work_close`) and keep working in chat 2. | `work_closed` for chat 1 only; chat 2's page and sign-in are untouched (`work_list` shows chat 2 open with its site). |
| V7 | In both chats open the same site after a saved sign-in exists. | No second sign-in request; each work session has its own browser (`work_list` sites per work). The tenant each chat selected is read back from the page, not from the saved sign-in (the saved selection is only the starting point). |
| V8 | A call with no `work_session` (the operator sends one by hand with the connector's own client, or asks the AI to). | Refused with `work_session_required`, `effect: none`, no `work_opened`. |

A client that cannot pass V1–V2 (for example one that never passes `work_session`) is not safe on `required` for independent
jobs; it either adopts work sessions or is served by a dedicated connection per job. State that per client in the report.

## 4. Not covered here

Real PoC-APAC tenant behaviour (server session sharing, where the tenant selection is stored, reload consistency, token
refresh races, real logout scope) is verified in the real-environment E2E of the O-22 test plan (W1–W13), not by this table.
