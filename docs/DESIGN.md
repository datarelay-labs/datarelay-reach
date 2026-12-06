# System design — Rev20

## Architecture
```text
AI client (planning / reasoning / report authoring)
  |
MCP/OAuth Gateway — user workspace
  |-- durable member Site Registry
  |-- Native Profile / Session lifecycle
  |-- active Site / Page routing
  |-- hybrid browser observation + interaction + extraction
  |-- Artifact Engine (original files / PNG)
  |-- optional existing verified API adapters
  |
Playwright / Chromium — target web apps
  Temporary human native authentication -> hand-back -> AI-exclusive
```

## Confirmed source baseline
Source 903bf499e208eff9f4637f2c7f0cd024a780151c: member_channel stores one profile per member; another save replaces it. browser_gateway binds initial admission/adoption to profileKey. browser_workspace tracks live sites (default 3) and pending site requests consume capacity; previous service setting 20 global active sites must be rechecked. site_add requests user enrollment/consent, site_list lists live handles, site_close cleans browser/files. Current code does not establish durable multi-site registration or restart restoration. Commit 903bf49 fixes full-document refresh and general UI masks; ordinary CI 47640274859 passed, actual deployed validation remains unverified. Do not redo fixes without reproduction.

## Registry and native lifecycle
RegisteredSite: opaque stable member-owned ID, display alias, canonical app URL, optional account/tenant distinction; no passwords or MFA material. Migration preserves existing profile as one entry. Batch add with explicit per-entry result, list/edit/delete; independent same-URL identities where needed. Registration alone creates no browser. Use lightweight durable storage selected after inspecting current service constraints. Native profile state is distinct, browser-owned and not exposed through MCP; verify supported restoration across reconnect, idle-close/reopen and restart, native expiry/logout/revoke, ownership and cleanup. Do not promise universal restoration, replay credentials, or export secrets. Preserve current service protections; storage/lifecycle change requires applicable review and tests before runtime activation.

Connect MCP independently of a selected app. Public URL access is ephemeral and uses existing destination and transport boundaries. Distinguish a public page with login links from genuinely required authentication. AI may inspect available public content; if authentication required, request normal human login using existing viewer, then hand back. No separate classifier. Respect actual site denials, CAPTCHA, unsupported private reachability and native SSO constraints.

## Hybrid and adaptive browser
Existing components: browser_workspace, browser_tools, playwright_session, playwright_semantics, playwright_navigation, playwright_capture, artifact/file components. Reuse Playwright DOM/ARIA snapshots and refs; expand only demonstrated gaps (ordinary values/selected states, unnamed controls, nested menu, row/cell, geometry, scroll container). Provide visual preview and native pointer/keyboard fallback with current viewport/frame identity. Coordinate actions use observed geometry, not guessed stale coordinates; clear reobserve/retry guidance, never replay uncertain writes. Distinguish dispatch, actual visible transition, native error, readiness and unknown outcome. Stable document/revision identity; capture must not invalidate unchanged references unnecessarily.

Observation modes: overview, interactive controls, content/region/element, delta with full fallback, visual preview. Measure p50/p95, tool count and response bytes; optimize after correctness. No internal LLM or mandatory full DOM dump. Content extraction uses native search and page/region text, structured rows/cells, pagination and original images/download. Inspect existing ISOC Web MCP code before reuse; no generic index/crawler. Existing verified API acceleration optional, dynamic discovery later.

## Capture and artifacts
Current capture code changes CSS viewport for resolution and waits two animation frames. Test whether this causes graph mislayout against normal Chromium, not assumed causality. Separate CSS viewport, DPR, resolution, scroll and region. Preserve filter/selection/layout; use stable native render, targeted element/region/tile, original lossless bytes, metadata and hash. Compare same role, data, time and viewport. Do not upscale or replace a failed browser step with API. Native preview and original files are different outputs; deliver complete chunked originals to real AI client and verify embedded media. Ensure needed artifacts retrieved before closing their context.

## Resource and compatibility
Measure registered sites, retained profiles, live contexts/tabs and in-flight work separately; ten concurrent users on mixed Docs/DP workload. Choose process topology, retention and capacity limits from measured CPU/RSS/latency and restoration results. Current limits are not registration limits. Preserve existing session ownership and applicable platform/user-action boundaries. No independent browser stack, product-specific renderer, workflow engine or report engine. Details in TEST_PLAN, SECURITY and ROADMAP.
