# DataRelay Reach — Native API integration with work sessions (O-22, WS4)

The Work tool `execute_operation` publishes a flat object schema because clients such as Claude may omit tools with conflicting top-level `oneOf` branches. Its description lists both evidence forms and the other operation parameters. Core validates each operation’s required fields, types and patterns and rejects unknown or extra inputs before Worker dispatch.

## O-23 future portal integration
Native API-only and combined Browser/API capabilities use the existing compatible authenticated worker, never a second login/credential path by default. Preserve native account proof, tenant/revision/effect and O-22 fences; API-only need not expose Browser tools. Official API credentials are independent and future. See [O-23](PORTAL_AUTHENTICATION_CONTRACT.md). Active PR #98 is not modified by this documentation batch.

For: the developer of the Native API lane (PR #98, `chatgpt/stellar-native-api`). Authority: `WORK_SESSION_CONTRACT.md` (this file only says how to adopt it). PR #92 does not modify or duplicate PR #98; nothing here is a change request against its uncommitted work. The contract and this interface alone are not the WS4 integration: WS4 is done when a native operation runs under a work session in a real E2E (conditions in section 5), and until then it is not claimed.

## 1. What the platform hands a native operation

A native operation is a tool call at the Gateway boundary like any other. The platform resolves who and which work session once, from the authenticated identity and the optional `work_session` argument, and never from anything else a client sends:

```rust
use reach_lease::work::{Scope, WorkRegistry};

// Scope { member: String, work: WorkId /* "ws_<32 hex>" */, generation: u64 }
let scope: Scope = works.scope(&identity.member, &identity.connection, named.as_deref())?;
// ... dispatch the operation with `scope` ...
if !works.current(&scope) { /* answer OUTCOME_UNKNOWN, reason work_session_ended */ }
```

`works.scope` refuses with `Error::Refused(Unknown | Closed | Forbidden | Capacity | InvalidLabel)`; `reach_core::work::refusal(&error)` turns each into the contract's answer, so a native lane does not write its own. `work_session` is taken out of the arguments before the operation sees them (`work::take_argument`).

## 2. What a native operation must do

These are N1–N8 of the contract, stated as checks a reviewer can run on the lane:

| # | Check |
|---|---|
| N1 | The operation takes a `Scope` argument end to end. Operation state, caches, cursors and artifacts are keyed by `Scope.work`; nothing is keyed by member alone. |
| N2 | A tenant (or any object id) is *verified* only when this lane's own read in this work session returned it. The UI's selected tenant is never evidence, and neither is the tenant a new work session inherits: its browser starts from a copy of the member's last saved sign-in, which carries the tenant the last browser had selected (contract rule 8). That initial selection is not a verified tenant, not even for the first call of a work session, and a native call relying on it is refused as an unverified tenant. |
| N3 | A case or alert named together with a tenant is checked to belong to both before any read that names both and before any write. |
| N4 | A mutation re-reads its target immediately before dispatch and compares revision and tenant with what the caller verified; any difference refuses with no effect. |
| N5 | The tenant of a result is compared with the request's; a mismatch is `FORBIDDEN` and is never returned as data. |
| N6 | An artifact carries provenance (work session, tenant, operation, request hash, content hash) and is served only inside its work session. A resource URI is `isoc-artifact://<kind>/<ws_…>/<site>/<id>`; use `reach_core::work::{stamp, without_work}` rather than building it. |
| N7 | `works.current(&scope)` is asked after dispatch and before the answer; an ended work session answers `OUTCOME_UNKNOWN` (`effect: "unknown"`). |
| N8 | An uncertain mutation (deadline, disconnect, restart after dispatch) is never replayed; it answers `OUTCOME_UNKNOWN` and the caller must read afresh. |

The native lane stays product-specific and the Universal Browser stays neutral: the lane owns tenants, cases and alerts; the platform owns work sessions. No Stellar Cyber code belongs in `reach-core`, `reach-lease` or the browser worker.

## 3. Wire and catalog changes the lane adopts

1. Each native tool's input schema gains the optional argument `work_session` (string, `ws_` plus 32 lowercase hex). It is optional so a client that has not adopted work sessions keeps working on its connection's default work session, unless the deployment sets `work_binding: "required"`.
2. The native tool names are added to the Gateway's work-scoped set (`reach_gateway::catalog::work_scoped`). Until they are, `work_binding: "required"` does not cover them and they are *not* isolated by it. This is the one platform line PR #92 holds for the lane, and it changes only on adoption, because the native catalog snapshot is shared with PR #98 and PR #92 does not edit it.
3. Refusals reuse the frozen status contract. Do not add statuses. The reasons are `work_session_malformed | unknown | closed | forbidden | limit | required` and `work_session_ended`; every refusal carries `effect: "none"` except `work_session_ended` (`"unknown"`).

## 4. Migration

| Situation | Behaviour |
|---|---|
| Lane not adopted | Native tools keep their schemas and run as today; they are outside `work_scoped`, so they are not isolated by work sessions and the deployment must not claim they are. |
| Adopted, client names no `work_session`, `work_binding: "default"` | The call runs in the connection's default work session (shared by that connection's un-named calls, same as the browser tools). |
| Adopted, `work_binding: "required"` | The call is refused with `work_session_required` and `effect: "none"` before the lane sees it. This is the setting for a connection that serves independent jobs. |
| Core restart | Work sessions move to the next generation; a lane must not keep any operation state across it, and a call admitted before the restart answers `work_session_ended`. |
| New OAuth connection | Cannot use the old connection's work sessions (`work_session_forbidden`); it opens its own. |

On AIO 7.0.0 (build `1d34e22e`), the observed `GET /api/tenants?fields=cust_name,cust_id` response contained four ordinary tenants and one exact `{"cust_name":"root_tenant","cust_id":""}` row. The native roster excludes that DP root row from listing and selection. A duplicate or extended root row fails validation. Membership establishes neither roster completeness nor authorization.

## 5. Conditions for calling WS4 done

All of these on the exact PR #98 candidate that adopts the interface, not on this repository alone:

1. The lane compiles against `reach_lease::work::Scope` and `WorkRegistry::{scope, current}` with no copy of either.
2. A fixture test proves N2–N5 (wrong tenant, wrong case, changed revision, result tenant mismatch) refuse without an effect. It includes a new work session whose browser inherited a tenant selection from a saved sign-in: its first native call naming that tenant is refused until the lane's own read in that work session has returned it.
   The lane also runs with `work_binding: "required"`: a native call with no `work_session` is refused with `work_session_required` and the lane's code is not reached.
3. A restart test proves N7/N8: an in-flight call answers `OUTCOME_UNKNOWN` and is not replayed.
4. The native tool names are in `work_scoped` and `work_binding: "required"` refuses a native call that names no work session.
5. Real E2E, read-only, on approved PoC-APAC tenants: two work sessions (a Reach chat and an AI-SOC Analyst chat) read different tenants concurrently with 0 mixing, and a native call whose tenant differs from the work session's verified tenant is blocked.

Until then the state is "interface and contract ready; integration not done".

## 6. Lane status (2026-12-18)

State: **interface and contract ready; integration not done.** PR #98 (`chatgpt/stellar-native-api`) was read only and not changed from here. At draft head `f239021afd23930e802b5a0e1fb64f091e53baef`, the Gateway scopes `native_preview_query` and adds the argument. Core runtime passes the scoped plane and shared Scope to preview, checks generation after dispatch and stamps the reply. Its required-mode test includes preview. This is source evidence for parts of N1 and N7. It does not establish tenant and object validation (N2–N5), artifact provenance and retrieval (N6), restart and no replay (N7–N8), or live acceptance. The catalog still explicitly excludes `execute_operation`. Check the actual exposed tools before rollout.

The follow-up read through `b589344088a56ec83a9e2bb917614de06f204d5f` found additional case evidence, provenance and native worker changes. The Gateway catalog and Core dispatch boundary were unchanged. Keep the exact native candidate and its live N1–N8 evidence separate from the platform fixture results.

Integration checklist for every additional native operation:

1. Take `reach_lease::work::Scope` and `WorkRegistry::{scope, current}` as they are (section 3, point 1 of section 5). Do not copy either.
2. Add the optional `work_session` argument to each native tool's input schema in the native catalog snapshot that PR #98 owns.
3. Put the native tool names into `reach_gateway::catalog::work_scoped`. The native tool `execute_operation` is deliberately outside it today, and the existing catalog test asserts that (`!work_scoped("execute_operation")`). That assertion is the line the lane flips when it adopts. Until then `work_binding: "required"` does not cover native calls, and the deployment must not say it does.
4. Carry N1 to N8 as fixture tests, and run the lane with `work_binding: "required"`.
5. For the real PoC-APAC check, run with `work_audit: "calls"` and reconcile call by call (`WORK_BINDING_ROLLOUT.md`, section 2b). The once-per-connection `work_binding` line is not evidence that each call was bound.

Authority and isolation are different things here (`WORK_SESSION_CONTRACT.md`, section 4b). A chat on one connection may name any work session that connection opened. Only a connection per independent job keeps a wrong id from acting in the other job's context.

Until all five are done on the exact PR #98 candidate, WS4 stays open.


## 7. Native development integration update (2026-12-17)

Owner-approved PR #92 (ace0597) incorporation into PR #98 now connects the shared registry, Native Scope routing, exact work lease/ledger transactions, temporary artifact provenance and the existing opt-in native_preview_query to work_scoped. Private effect methods and the historical execute_operation catalog are not promoted to the public Core tool surface. The required-mode native omission test is included in the runtime suite. No production change. The strict inherited-tenant/verified-tenant binding and real two-work approved DP acceptance remain outstanding. The earlier section records the platform lane's historical pre-integration state. WS4 and WS5 remain open.

## 8. N5W public Work operations (F0, synthetic only)

The opt-in Core profiles serve one Work-scoped `execute_operation`. Set
`native_reads` to true only for approved DP use. With it off the operation is
unavailable. Browser and IronRDP remain independent. Pass `selected_tenant_id` on
every call. The first read of a Work verifies that tenant by itself, with the same
`work.tenant.verify` a client may also call; it is no longer refused as `FORBIDDEN`
because the client did not ask first (UAT-13, 2026-12-28). A Work keeps to one tenant:
another one is refused with `reason: "work_has_another_tenant"`, and one the account does
not have with `tenant_not_available_to_this_dp_account`. A refusal of the DP itself is
passed on and never retried another way. A saved browser sign-in supplies no proof.

`work.tenant.verify` answers `dp_account_role`: the role the DP gives this *DP account*. It
is no role on the server and none in Reach. `access` says what that proves: the tenant is in
the list the DP gave this account. Whether the account may read one kind of object is
decided by the DP at each read.

**From a name to a tenant, without a browser** (UAT 2026-12-31). A person says "tenant Rick
Test". Three read operations take no tenant ID:

| Operation | Answer |
|---|---|
| `work.tenant.lookup` {`name`} | `MATCHED` with one `tenant` when the name is written exactly as the DP writes it, `NOT_EXACT` with the one in `candidates` that differs in case or spaces only and is not taken by itself, `AMBIGUOUS` with all `candidates` and none chosen, or `NOT_FOUND` with up to five near names |
| `work.tenant.list` {`offset`, `limit`} | The tenants this DP account sees, by pages of at most 100, with `total`, `next_offset` and a `revision` |
| `work.tenant.current` | The tenant this Work has with its present name, or `bound: false` |

`work.tenant.verify` also takes `tenant_name` instead of the ID and binds only when the name
means exactly one tenant. Each answer is the DP's own roster, asked anew under the rights of
the signed-in DP account, with the checks of every other Native read before and after it.
Nothing is kept between calls, people, Works or sign-ins. A tenant the account does not see is
`NOT_FOUND`: Reach does not say whether it exists. A lookup binds nothing.

**Two scores.** `event_score` is the score the screens of the product show, `score` the one of
the raw detection. An Alert can have 54 and 60. `soc.alert.list` and the `facts` of
`soc.alert.detail` and of the Alerts of `soc.case.inventory` give each under its own name;
`min_score` of the list goes by `event_score`. `facts` also has the name, status, verdict,
severity, fidelity and hosts, so that a first look needs no `include_source`.

**What was read, and when.** The answers of Cases and Alerts have `observed_at`. An inventory
also has `relation_revision`, a digest of the Alerts of the Case at that time, and
`completeness_reason`. A Case can get another Alert between two questions: a different
`relation_revision` says so. `completeness` stays `unverified`.

**Browser and Native API have boundaries of their own.** What Native API offers is this
closed list, and its writes are closed until an operator opens them (below). That says
nothing about the browser: on the pages of the DP an AI client may do what the signed-in DP
account may do and the person asked for, with the DP's own rights and the checks of the
browser actions (exact target, one submit, an uncertain outcome is read back and not
repeated). A closed Native write is therefore no answer to "may I write", and an open
browser is no way around a closed Native write without the person asking for it there.
The closed parameter shapes live in `poc/mcp/contract/work_operation.json`.
ATH inventory, detail and lifecycle and `soc.original_reference` remain available.

| Operation | Parameters beyond the tenant and result |
|---|---|
| `ath.create.plan` | `name`, `query_id`, `interval_minutes`, `minimum_hits` and `alert` (`type`, `fidelity`, `severity`). Returns a plan receipt and preview. No POST |
| `ath.create` | A `plan` receipt creates one inactive ATH playbook at most once and reads it back. `recover_only: true` only reads, see [Unknown outcomes](#unknown-outcomes) |
| `change.plan` | `object` (`ath`, `query`, `case`, `alert`, `alert_type`), `action` and their fields. Returns a plan receipt with the object before and after. No write. A refusal says why in `data.reason`, such as `shared_by_all_tenants_clone_it_to_change_a_copy`. A condition that asks whether a field is there is `{field, type, op}` with `exists` or `does not exist` and no value |
| `change.apply` | A `plan` receipt sends that one request at most once and reads the object back. `recover_only: true` only reads, see [Unknown outcomes](#unknown-outcomes) |
| `soc.case.list` | Bounded selected Case list, newest `created_at` first |
| `soc.alert.list` | The Alerts of the tenant by the call behind the DP's own search table (`POST /api/queries/_test` on `aella-ser-*`; the search index itself answers 403 on PoC APAC), newest `timestamp` first, in pages. Alerts a verdict hid are left out; where the DP refuses that condition they are listed with `hidden_by_verdict`. Without a window it is the last 24 hours, and the answer says so in `window.defaulted`. Each row has the `index` and `id` `soc.alert.detail` takes. `total` is what the DP counted and `total_is_exact` whether it counted all; none is answered as 0 |
| `soc.case.inventory` | Case `id`, associated Alerts and relation revision |
| `soc.alert.detail` | Exact SER `index` and `id`. Optional `include_source: true` stores bounded native JSON |
| `soc.case.evidence` | Case `id` returns inventory and ordered source bundle receipts. For a retained prefix supply `target`, ordered `sources` and `resume: false`. Use `resume: true` to collect the next segment and append its source receipts. Caller offsets have no authority |
| `soc.analysis.admit` | Inventory or Alert `target`, ordered `sources`, external `analysis` including model, timestamp, assessment, evidence references, Alert assessments and optional proposed tags. Returns analysis, review and handoff receipts. Review may re-read evidence. No DP mutation |
| `soc.case.comment.plan` | An admitted Case `analysis` receipt produces a preview and immutable plan. No POST |
| `soc.case.comment.write` | A `plan` receipt sends one comment at most once and finds it again in the Case. `recover_only: true` only reads, see [Unknown outcomes](#unknown-outcomes) |

Pass only `id` and `sha256` from each Core receipt. Small reads return inline
(up to 16 KiB). Larger reads and requested sources use the Work Artifact Engine.
Fetch with `artifact_fetch` in that Work, or use `artifact_view` for supported
media. Member Portal Evidence lists the same live files. N6 scopes each URI as
`isoc-artifact://download/<ws_…>/<site>/<id>`. Evidence records Work, tenant,
operation and request digest. The receipt SHA-256 covers the actual stored bytes.
Coverage describes observed evidence only. SER source does not prove original
event coverage. External verdicts and proposed tags remain analyst content.

`native_write_tenants` is a Core JSON array of exact DP tenant IDs. Omitted or
`[]` closes every comment write and ATH creation for everybody, except what the operator
opens for one Work ([Writes to a product](REACH_OPERATIONS.md#writes-to-a-product)). It grants no authority.
A plan says in `write_enabled` whether its write is open in this Work, and in `write_target`
(`operation`, `object`) what would have to be. A closed write answers `WRITE_NOT_ENABLED` with
`effect: "none"` and a `reason`: `write_not_open`, `write_opening_expired`,
`write_opening_withdrawn`, `write_opening_used`, `write_closed_before_sending` or
`write_history_missing`.
The live allocation, page proof, source checks, actor, build and revisions must
still match. A verified POST returns the assigned ID and independent readback.
A used plan cannot POST again. On `OUTCOME_UNKNOWN` use recovery only. Never
automatically submit a replacement. A mismatched readback cannot establish
success. Closing Work mid-call returns `work_session_ended` with unknown effect.

### Unknown outcomes

A write whose outcome could not be learned answers `OUTCOME_UNKNOWN` with its
`request_id`, the same one its plan answered with. The object stays held until the
request is settled, so a second write to it answers `TARGET_BUSY`.

- **Settle by ID.** Call the same operation with `request_id` and
  `recover_only: true`. The plan receipt works too while its browser is open. The
  ID still works after the browser, its artifacts or its Work are gone, and after a
  Core restart or upgrade. It needs a signed-in session of the same person on the
  same site and a fresh `work.tenant.verify`. It only reads, so it does not need
  the write to be open any more.
- **Whose request.** The Work that sent it settles it. Once that Work has ended,
  any Work of the same member may. While it is open, another Work gets
  `FORBIDDEN`. Another member gets `NOT_OBSERVED`, like an unknown ID. The
  operation and the tenant must be the recorded ones.
- **Answers.** `OK`: confirmed (`confirmed: "earlier"` repeats a stored
  confirmation without a new read). `CANCELLED`: it was never sent.
  `NOT_OBSERVED`: no such request on record. `OUTCOME_UNKNOWN`: still not known.
- **What confirms a comment.** One comment in that Case, by the same product user,
  with exactly the planned text, which carries the SHA-256 of the analysis. The
  plan and the send both refuse a Case that already holds this analysis
  (`CONFLICT`), so such a comment can only be the one that was sent. The assigned
  ID, when it was received, must match. Two such comments confirm nothing, and
  neither does none: absence is never taken as proof that nothing was sent.
- **What does not matter.** Comments, Alerts or status changes by others after the
  send. They are not evidence about the comment. `other_comments_unchanged` reports
  whether the other comments are as they were. The Case, its Alerts and the source
  records are compared before the send, where a difference still stops it.
- An ATH creation or a change that was sent without a usable answer is confirmed
  only by the existing exact readback. A creation without its assigned ID stays
  unknown, because an ATH cannot be told apart by its content.
- After the send, Core follows the request for up to 25 s even when the caller has
  left or its time ran out. The late result is stored and answers the next
  `recover_only`.
- A refusal that provably happened before the send (the Case changed, the session
  ended) frees the object at once.

`TARGET_BUSY` on a Case comment lists the member's own open requests for that Case
in `unsettled_request_ids`.

State: `native-origins.json` in the lease namespace maps a request to its member,
site and Work, and keeps what became of it (`reach-core native-writes CONFIG history`).
It is written before the send. Up to 1,024 are kept; settled ones make room for new
ones, open ones never do (`CAPACITY`, nothing is sent).
It carries no authority: the authenticated history is sealed to the original owner,
and an older Core ignores the file.

A write also needs the native intent history, which records every write before it
is sent. A Core that never had one answers `WRITE_NOT_ENABLED` and sends nothing,
and `write_enabled` in a plan is false. `deploy/provision-native-history.sh
--first-use` creates it once, with the Core stopped and backed up. That is an
Owner decision: the Node fallback is refused afterwards. It enables no tenant.
A lost or damaged history is never replaced this way.

`ath.create` needs a Root session with an explicit organization and a tenant of
that organization. The query must belong to the selected tenant or be shared.
The playbook holds that one query, one total-hits condition and one Create
Alert action for an existing Custom Alert Type. It is created inactive and
stays so until a separate `change.apply`. A name that already exists
returns `CONFLICT`. The Worker, Node and Core each rebuild the exact body, and
the readback must match the whole definition. After `OUTCOME_UNKNOWN` settle it by
ID. If it stays unknown, look at the Automation list, because the playbook may exist.

### Object changes

| Object | Actions |
|---|---|
| `ath` | `edit` (interval, minimum hits, query, alert), `enable`, `disable`, `clone`, `delete`, `run` |
| `query` | `create`, `edit`, `clone`, `delete` |
| `case` | `tags` (add, remove) |
| `alert` | `status` (`New`, `In Progress`, `Ignored`, `Closed`), `tag` (add or remove one) |
| `alert_type` | `create`, `delete` |

`native_write_tenants` alone never opens a change. The Core setting
`native_change_actions` lists each one by its exact name, for example
`["ath.edit","ath.disable"]`. It is empty by default, and an unknown name stops
the Core from starting. An opening for one Work names its change itself. A closed change can still be planned, with
`write_enabled: false`.

- Same session, organization, tenant and history rules as `ath.create`. Only the
  tenant's own object can be changed. A shared definition can be cloned into the
  tenant, nothing else.
- Node derives the request from the object it read. Core derives it again from
  the same observation and refuses any difference. The page only sends it.
- The object is read again right before the request. If it changed since the
  plan, nothing is sent.
- An active ATH has to be disabled before `edit` or `delete`. A clone is always
  inactive. A query that something uses is not deleted (`IN_USE`).
- Only ATHs whose actions all create alerts can be edited, enabled, cloned or
  run. One that mails, blocks, calls a webhook or correlates answers
  `DEFINITION_UNSUPPORTED`.
- Success means a readback of the whole expected definition, a confirmed
  absence, or a manual run recorded after the request. A lost reply is settled by
  that readback and is never sent again.
- `UPSTREAM_REFUSED` means the product answered this request with 400 or 422 and
  the object was read again unchanged. The answer carries the product's own
  words in `product_message`, and the object is free for a corrected plan. Any
  other answer without a matching readback stays `OUTCOME_UNKNOWN`.
- The product refuses a new name for an existing ATH. Clone it under the new
  name instead.
- After an ATH is deleted, the product can list it as a user of its query for a
  short while. `IN_USE` right after that is worth one more plan.
- A run is attributed by order only: it is the next manual run recorded for that
  ATH. The product does not return a run ID with its answer. `change.apply`
  answers `observed_run` with `run_id_sha256` and `start_ts`. The same
  `run_id_sha256` in the history of `ath.lifecycle` carries its `hits` and
  `emitted_events`. A recovery does not name a run, because a later one can be
  someone else's.
- An Alert is named by `id` and its dated `index`, which has to end in the
  selected tenant. Each request carries one status or one tag through the
  product's bulk route, never the whole record, so another analyst's change to
  another field stays. The product can show the change a moment later. The
  readback looks again for about eight seconds and never sends again.
- A new Custom Alert Type belongs to the one selected tenant. Its stage, tactic
  and technique have to belong together in the product's own list, and its name
  has to be free. The answer's `assigned_id` is the type name that an ATH uses.
  It has no key fields. When the product deletes a type it also edits or
  deletes the playbooks that use it, so Reach deletes only an unused one
  (`IN_USE`).
- PoC APAC admits only what its build approval lists: `ath.create`, `case.tags`,
  `alert.status`, `alert.tag` and the one Case comment that carries an admitted
  analysis (`soc.analysis.admit`, `soc.case.comment.plan`,
  `soc.case.comment.write`). Every other change, and a comment without that
  evidence or an edit of one, answers `OPERATION_UNAVAILABLE_ON_BUILD` there.

| DP field | Case | Alert |
|---|---|---|
| Summary | unsupported | unsupported |
| Verdict | unsupported | unsupported |
| Key Findings | unsupported | unsupported |
| Tags | `case.tags`, PASS on PoC APAC | `alert.tag`, PASS on PoC APAC |
| Comment | supported (comment), gated | observation only |

Tests use synthetic loopback fixtures only. Approved real runs are recorded in
`NATIVE_API_AIO_WITNESS.md`. Every further real run,
a dedicated test tenant ID, dev login, config changes and any real POST require
separate Owner approval. No deployment or real tenant is selected here.
