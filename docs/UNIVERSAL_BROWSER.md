# Universal browser capability contract — Rev20

Authority: the interface intent, the MCP surface plan and the implementation status of each browser capability. Normative requirements are PRODUCT_SPEC; architecture is DESIGN; units are CODEX_IMPLEMENTATION; defects are AUDIT_REMEDIATION. The product is a browser interface for an external AI, not a reasoning or security product. Exact current schemas are in `poc/mcp/browser_tools.mjs` and `browser_mcp_server.mjs`; runtime discovery is authoritative.

Status values: IMPLEMENTED, PARTIAL, REUSE (existing technique to adapt), NEW, VERIFY (feasibility must be tested), EXTERNAL (client or target constraint).

| Capability | Interface intent | Stage | Status |
|---|---|---|---|
| Connect and discover | One MCP; registered sites, public context and live page handles listed separately; no site needed to connect. | A2 | Implemented in A2 PC1. `site_list` returns `sites`, `public_context` and `pages`; the member can connect before opening a browser. |
| Public access | Public HTTP/HTTPS and cross-domain links without per-site registration; private sites within existing authorized network scope (O-02). | A2 | Implemented in A2 PC1. The public context supports ordinary cross-domain browsing and is created on the first URL-only navigation. Registered sites use separate contexts. |
| Native sign-in | Human login, MFA, SSO in the temporary viewer, then AI-exclusive central browser independent of local user input (O-06); reuse of a valid session; encrypted state persistence and restoration across process close and restart, native expiry and logout/revocation respected (O-04). | A2 | PARTIAL (live reuse implemented; restart restoration NEW; mechanism selected, verification pending) |
| Registry | Batch add, list, alias, edit, delete; same-URL accounts; durable. | A2 | PARTIAL (uncommitted development work exists; adopt) |
| Observe | Overview, interactive controls, content and rows, region, element detail, delta, visual preview with geometry. | A1, A3 | PARTIAL (compact and interactive views and delta exist) |
| Navigate and act | Native page, tab and element interaction by ref (and ref-relative point where needed); readiness; outcome facts. | A1 (B, C) | IMPLEMENTED on fixtures (typing, chords, dblclick, contextclick, drag, slider, `browser_act_point`); real-DP T11/T12 pending |
| Extract | Native search, text, rows and cells, pagination, original images and files with source and completeness. | A1, A3 | PARTIAL (files, downloads, references exist; rows and pagination NEW) |
| Capture | Viewport, element, region, full page, tile PNG; readable layout and controls; resolution without reflow. | A3 | PARTIAL (VERIFY technique) |
| File | Original bytes, chunked transfer, hash; chooser and drop upload. | A3, B | IMPLEMENTED (client materialization EXTERNAL, verify per client) |
| Recover | Clear reobserve, expired, auth-required, upstream and capacity states; no guessed or silently repeated effect. | A1 | PARTIAL |
| Optional API | Existing supported Stellar operations for speed and exact readback; separate regression and exposed-surface verification (O-05); no initial expansion, never a substitute for a failed browser step. | existing | IMPLEMENTED |
| Dynamic API discovery, other applications, DataRelay Link | Later milestone. | follow-up | NOT STARTED |

## MCP surface plan
Rule: extend existing tools with optional parameters and additive result fields; add a tool only when a different input contract is needed. Existing names, required parameters and the `page_id` and `site_id` routing stay valid for current clients. Descriptions must state actual behavior (F23). Every row needs schema tests, error cases and, for changes, a regression in T01 and the row's test.
| Tool | Decision | Change |
|---|---|---|
| `browser_snapshot` | keep | compatibility alias of `observe` `view:compact`; description marked as such; no new features |
| `browser_observe` | extend (A1) | `view` adds `overview`, `content`, `rows`, `region`; optional `scope` (ref or rect), `cursor`, `limit`, `frames` (default true), existing `since`. Result envelope: `revision`, `view`, `scope`, `items` or `blocks` or `rows`, `counts`, `truncated`, `reason`, `next_cursor`, `complete`, `scroll`. Interactive cursors share one revision and page the projected controls in batches of at most 160 items and 16 KiB per observation page. Dense interactive views project a bounded set of controls in the top-level viewport and report `viewport_scope`. Scroll and observe again for another viewport. A terminal partial view reports the applicable scope or projection limit and tells the caller how to reach omitted controls. Dense compact views retain the overview, rows, content and region fallback. |
| `browser_inspect_ref` | keep, extend | element detail adds description, link target, bounded attributes, `credential` state |
| `browser_act_ref` | extend (A1 A, B, C) | A: `click` and `hover` accept `at:{x,y}` relative to the ref box (kept only if the A1 case discovery needs it); result adds `facts`. B: `type`, `press` with `modifiers`. C: `dblclick`, `contextclick`, `drag` (to ref), slider. The legacy `outcome` string is retained for one release. |
| `browser_act_point` | new (C), IMPLEMENTED | `{revision,x,y,kind,to?}` bound to viewport, DPR, scroll and frame; separate because it has no ref; kinds click, hover, dblclick, contextclick, drag |
| `browser_navigate` | extend (A2) | absolute public `url` without a registered site opens or reuses the public context; `site_id` optional; returns `page_id` and `facts`; no automatic return after a non-OK result |
| `browser_ready` | extend (A1) | witness `nth` or `scope`; quiet-period option; returns `facts` including loading |
| `browser_preview` | extend (A1/A3) | reports whether credential regions were masked and how many; optional `overlay:"refs"` (EXPERIMENT) |
| `browser_scroll` | extend (A1) | `ref` of a container, `to` (`top`, `bottom`, offset), returns scroll position and height |
| `browser_capture` | extend (A3) | output `resolution` is pixels; optional explicit `layout_width`; result `render:{css_viewport,dpr,scale,method,upscaled,layout_changed}`; tiles carry overlap metadata |
| `browser_batch` | keep | allowed steps unchanged; the observe views are batchable |
| `artifact_list`, `artifact_fetch`, `artifact_view`, `file_put` | keep | fetch returns the original bytes or a 512 KiB chunk in the first resource block, then matching JSON text and structured metadata with size, hashes and completion |
| `site_list`, `site_add`, `site_update`, `site_remove`, `site_login`, `site_close` | adopt the uncommitted tools (A2) | `site_add` batch with per-entry result; aliases; registry and active-context limits separate |
| `auth_status`, `authenticate`, `logout` | keep | auth state also reports `auth_required` with a login link and `state:"restored"` after restoration |
| tab handling | decide in A2 | popups already register as page handles; add a `browser_tab` list, select and close action only if the Docs and DP workflows need it |
| search | no new tool | browser-native search through observe and act; a MadCap index method is adopted only through the A2 decision |
Client usage pattern for the AI: `site_list` (or `browser_navigate` to a public URL) → `browser_observe view:overview` → `observe` `interactive` or `content` or `rows` for the needed region → `inspect_ref` before a consequential step → `act_ref` → read `facts`, then `ready` or a delta `observe` → `capture` and `artifact_fetch` for original evidence.

No product URL catalog and no blanket UI masking. O-03: ordinary authorized pages are not blocked merely because they contain a password or one-time-code field; credential fields are emitted without ref or value and masked in captures, and human-only native authentication is unchanged. Universal credential scans retry up to 12 times within an 8-second wall-clock budget per scan (the snapshot budget; a longer scan is refused, never skipped). Within that budget they reuse results for unchanged frame documents and child lists, drop detached frames, and require a credential count for every frame in the final tree. If the tree cannot be verified, the tool returns `FORBIDDEN` with `credential_isolation: "unavailable"`. Observations scan before and after projection. A late frame must be verified, and a frame whose document changed during projection cannot contribute items from that projection. F17 remains a verified implementation gap. Existing service and authentication boundaries remain; no access bypass. Cases and gates are in TEST_PLAN and ROADMAP.

For universal observations, main-frame navigation, including History API navigation, invalidates all semantic refs and observation state. Child-frame attachment, navigation, and detachment leave unrelated refs usable and invalidate refs in the affected frame and descendants, including mappings into those documents and cached projections that include them. A replaced DOM node loses its ARIA ref even without navigation. A coordinate action into an iframe requires the hit frame to match a document verified for that revision.
