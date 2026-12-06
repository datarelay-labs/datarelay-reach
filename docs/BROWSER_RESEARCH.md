# Browser technology evaluation — Rev20

Authority: technique selection and the experiment each technique needs. Selected foundation: direct Playwright 1.63.0 and Chromium, with CDP only as a narrow helper where a public API is missing. Do not add a second browser engine or an agent framework. Platform alternatives researched earlier (Steel, Browserless, Browserbase, Stagehand, Browser Use, noVNC/KasmVNC, Playwright MCP as a server) are not dependencies; the record is in Git history.

| Technique | Use | Constraint and experiment |
|---|---|---|
| Playwright ARIA snapshot (AI mode, boxes) | Role, name, state, geometry, refs; `cursor:"pointer"` hint for clickable generic nodes | Compare DP unnamed controls, nested menus, rows and cells against the native view; measure recall, bytes and calls. |
| Scoped and delta observations | Fewer calls and bytes | Compare against the full fallback by required-witness recall, not token size alone. |
| Visual preview with geometry | Canvas, SVG, charts, spatial UI; coordinate fallback | Bind viewport, frame, DPR and revision; optional numbered ref overlay; measure action accuracy and reobserve rate. |
| Native pointer and keyboard | Double and context click, drag, chords, wheel at a target | Separate dispatch from visible outcome; verify on DP widgets. |
| Device-pixel PNG | Original viewport, element, region, full page, tile | Compare layout and DPR modes (DESIGN capture experiments); no upscaling; no fixed-sleep correction. |
| Existing Web MCP techniques | Text pagination, references, original-byte fetch, MadCap index search | O-08: inspect Rust crates and existing interfaces; compare with browser-native search on docs.stellarcyber.ai. Choose shared dependency, selective code, design/interface reuse or native implementation by measured accuracy, latency/calls, compatibility, maintenance and coupling; no mandatory merger. |
| Existing verified API | Optional acceleration | Never a substitute for a failed browser step. |

Measure same-host normal Chromium and the candidate on Docs and DP with cases frozen first. External framework research only when a demonstrated gap cannot be solved with maintained native primitives.
