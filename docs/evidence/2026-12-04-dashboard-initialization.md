# Dashboard initialization 403s — root-cause evidence (2026-12-04)

Scope: Issue #2 / PR #92, existing P1-G workstream. Candidate analysed: `f3bf394`. No credentials, cookies or
session data were used; no production system was touched.

## Observed (owner ChatGPT E2E, gateway journal for one binding)

`HUMAN_VERIFIED`: 64 upstream 200, **25 policy 403**. `AI`: 23 upstream 200, 9 policy 403. Shapes of the 25:
3 font loads (render/font), 1 `GET /api/software_version`, 17 data reads (read/empty), 1 GET classified as effect
(destination `other`), 3 non-GET effects (2 POST, 1 PATCH). Paths other than fixed public routes are logged as a
per-binding keyed alias (`route:<hmac>`), so the journal alone cannot name them. The Cases-click block
(`route:f6c99f…`, GET/read/empty) carries the same alias as a Dashboard-initialization denial in this binding, i.e. the
request is issued on every page, not by the Cases page itself.

## Independent evidence (static, credential-free)

The DP serves its UI bundle without authentication (login page). Build hash `1d34e22e` matches the deployed UI image.
All 288 referenced files were fetched and analysed offline.

- Fonts are requested from `/media/<name>.woff2|ttf` (FontAwesome, Inter). The policy admitted only single-segment
  `*.js|css|ico` and `/assets/**` fonts, so `/media` fonts were denied. This also removes icon glyphs from the
  icon-only sidebar the semantic observer then cannot name.
- `getSoftwareVersion()` issues `GET /api/software_version`. The UI never calls `/api/software/version`, which only
  the native catalog uses. The UI retries (`getVersionRetries++`), so a 403 produces repeated denials.
- The application shell's data service reads `GET /api/ui-settings`, `/api/ui-settings/support_portal`,
  `/api/tenant_groups`, `/api/global_tenant_group`, `/api/running_mode/deployment_mode`, `/api/running_mode/forensic`,
  `/api/organization_name`, and the header reads `/api/software_license[?cust_id=]`. None were in the reviewed read set.
- Telemetry/tracking (`POST /api/ui-telemetry`, `/api/user_track`) are effects and stay denied.

Interpretation (not yet runtime-proven): the shell reads are preconditions for widget rendering; denial leaves loading
state set. Whether any Dashboard widget needs an additional unreviewed read is **not established**.

## Change (this commit)

1. `/media/*.{woff2,woff,ttf,otf,svg,png,gif,webp,jpg,ico}`: single-segment build assets, same-origin fetch metadata.
2. Alias `/api/software_version` → canonical `/api/software/version`, resolved before any rule, no query allowed.
3. The eight exact shell reads above (software_license also accepts the existing tenant query shape).
4. AI mode: refuse cross-site fetch metadata; a GET with a body is never a read (operator-precedence fix).
5. Route shapes: relay events add `shape` (fixed DP route words only, other segments `:x`) beside the keyed alias.

Unchanged: all effects, login submissions, native grants, tenant/owner scopes, origin pinning, effect gate.

## Limits and residual items

- Unauthenticated probes return 401 for every route, including nonexistent ones, so route existence and
  `/api/software/version` vs `/api/software_version` upstream compatibility are **not verifiable offline**.
- Static analysis shows the UI uses these routes with GET; it does not prove the DP handler has no side effect.
- Pre-existing, not changed: reviewed `readApis` routes accept arbitrary query strings; AI-mode native markers on
  reads are resolved by the adapter chain; AI-mode raw-API document navigation is governed by the navigation layer.
- Closure requires one owner login on the deployed candidate; the new `shape` field attributes any remaining denial.

## Cases click reported as EFFECT_BLOCKED (second commit)

Root cause in `playwright_navigation.mjs`: an action arms the effect gate, dispatches the event, waits for network
settle, then drains every request the gate refused during the window and reports `EFFECT_BLOCKED` for any of them,
including *read-class* denials. On a Cases click the SPA navigates (the later capture reports surface `cases`) and
re-issues the application-shell reads, which the policy denied; those two reads were reported as an effect block.
Event delivery and the page load were therefore fine; the denied reads were the problem, and the status hid that.

Change (additive, status contract unchanged): results that carry blocked requests now include
`data.denial = {kind: READ_DENIED | EFFECT_BLOCKED | MIXED, source: GATEWAY_POLICY, counts}`; tool descriptions tell the
caller to confirm completion with `ready`. Descriptors, statuses and masking are unchanged. A click is still not
reported as complete on dispatch or URL change; `ready` with exact UI witnesses remains the completion check.
