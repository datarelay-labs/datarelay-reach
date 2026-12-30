# DataRelay Reach — Skill text for AI clients — Rev20

Owner direction 2026-12-11 22:23 KST (inside Issue #2 and PR #92): keep the general Reach skill and the Stellar Cyber skill apart, and write them as documents first. A packaged Skill is made from these texts only after they have been used in a real AI client; nothing here adds a tool, an agent or a workflow engine. The capability contract stays in `UNIVERSAL_BROWSER.md`.

## Part 1 — General Reach skill (any site, no product knowledge)

Use these tools to work a website the way a person would, through the user's own authorized session.

1. Find the page: `site_list` for registered sites, or `browser_navigate` with an absolute public URL.
2. Look first, cheaply: `browser_observe view:"overview"`, then `interactive` (controls), `content`, `rows` or `region` for the part you need. A page that is too large returns a bounded answer with `truncated`, `reason` and `next_cursor`; continue with the cursor or scroll and observe again.
3. Act through references: `browser_act_ref` with the `revision` and `ref` from the latest observe. A reference that no longer matches returns `STALE_REFERENCE` with a reason; observe again, do not guess. `browser_act_point` is only for what has no reference.
   Use `fill` to replace what a field holds. `type` adds behind it, or where your last `press` or point click left the caret. One action or batch takes 10,000 Unicode code points. A text that did not go through whole answers `PARTIAL` with `delivered`, or `OUTCOME_UNKNOWN` with `delivered_at_least` and `delivered_at_most`: look first, then go on from the first character that is missing.
4. Read the result, not the intention: every action returns `outcome` and `facts`. `DISPATCHED` with an unknown effect is never repeated automatically; check the page (`ready`, a delta `observe`) before acting again.
5. Several steps that need no decision between them go in one `browser_batch`; it stops at the first step that did not run as expected and says which steps were dispatched. When you will look at the result anyway, add `then_observe` to the action (or to the batch) instead of a second call: `rows` with `table_name` for a table, `interactive` with `since` for what changed. On a page or desktop, `OK` means all steps completed. A stopped batch returns `PARTIAL` with `isError: true`. Check `data.results`, `data.stop_reason`, `data.not_executed` and `data.recovery`. With `HUMAN_CONTROL`, wait for control to return and observe again. Never replay an uncertain step.
6. A JavaScript dialog: an `alert` is already accepted and reported in `data.dialogs`. A `confirm`, a `prompt`, and a `beforeunload` (a page asking before it is left, with unsaved changes) wait for you; `accept` on a beforeunload leaves the page, `dismiss` stays on it: the call that opened it returns a `dialog` with a `dialog_id`; answer with `browser_dialog` `accept` or `dismiss` (`text` for a prompt). Do not accept a confirm you have not read. An unanswered dialog is dismissed after 30 seconds and reported as `timed_out_dismissed`.
7. Evidence: `browser_capture` and `artifact_fetch` return the original bytes; say what you saw, not what you assume.
8. Never ask the user for a password or one-time code in chat. When sign-in is needed, give the sign-in link from `auth_status`, `site_add` or `site_login`; the person signs in themselves and then returns control.

## Part 2 — Stellar Cyber skill (product knowledge, only where the product is the target)

Applies only when the target is Stellar Cyber (the Docs site and the Data Processor, DP). It adds knowledge; it does not change how Part 1 works.

- Two sites, two sign-ins: Stellar Cyber Docs signs in by email one-time code, DP by ID and password. Both are completed by the person in the trusted viewer; the AI never receives them.
- DP pages are dense tables and dashboards. Prefer `observe view:"rows"` for Alerts and Cases lists and `view:"target"` (a named control) over a full `interactive` pass.
- The Stellar Cyber Native API (cases, alerts, tenants) is a separate, optional layer with its own authorization. Use the browser for what a person does in the DP interface and the Native API only where it is connected and authorized; do not present one as the other.
- Product URLs and menu paths are not fixed in the tools: discover them from the page, and tell the person when a page differs from what this text says.

Both parts are kept short on purpose. When a real client shows that a step is misread, change the sentence that was misread, not the tool.

## Native RDP usage (target instructions; not an available-tool claim)
A desktop takes about 200 characters a second, and one call types for 45 seconds at most (a batch 30). The answer says how far the text came: look at the screen and go on from there. A line feed presses Enter; for Tab use a `press` between two texts.

Use the same Reach MCP and registered authorized desktop target; discover actual supported tools at runtime. Human NLA login and explicit hand-back; use native framebuffer and coordinates, verify visible/readback results, never guess DOM refs or replay uncertain writes. Work with `then_observe` `view:"preview"` (or `changes`) on each step, or one `browser_batch` for steps that need no look between them, and take the `revision` of its `screen` for the next step; a point in the picture is `origin + point * scale` on the desktop. `state` says what the desktop did (`changed`, `unchanged`, `still_changing`), never that the program did what was meant: read that from the picture. For small text use `browser_preview` with `rect`. Keep `browser_capture` for evidence. Capture original artifacts and verify hashes. IronRDP is the only RDP engine; use after integrated qualification.
