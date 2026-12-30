# DataRelay Reach — Browser technology evaluation — Rev20

Authority: technique selection and the experiment each technique needs. Selected foundation: direct Playwright 1.63.0 and Chromium, with CDP only as a narrow helper where a public API is missing (for example `Page.captureScreenshot` clip scale and `Accessibility.getPartialAXTree`). Do not add a second browser engine or an agent framework. Platform alternatives researched earlier (Steel, Browserless, Browserbase, Stagehand, Browser Use, noVNC/KasmVNC, Playwright MCP as a server) are not dependencies; the record is in Git history.

"Measured" means observed on a synthetic fixture on 2026-12-06 (DESIGN "Feasibility evidence"); the real-target check is the experiment named in the last column.

| Technique | Use | Constraint, measured fact and experiment |
|---|---|---|
| Playwright ARIA snapshot (AI mode, boxes) | Role, name, state, geometry, refs; `cursor:"pointer"` hint for clickable generic nodes | Measured: frames and open shadow DOM appear, closed shadow and canvas do not, a clickable generic reports `cursor:pointer`, a password node carries its value in `text`, and a full snapshot costs about 1 s per 1000 table rows. Compare DP unnamed controls, nested menus, rows and cells against the native view; measure recall, bytes and calls. |
| Scoped and delta observations | Fewer calls and bytes | A locator-scoped snapshot replaces the ref map (measured), so it cannot be used to verify refs. Compare against the full fallback by required-witness recall, not token size alone. |
| DOM extractors (product-owned) | Overview, content, rows, region | Measured: 50 of 3000 rows in 25 ms. Read only text, attributes and geometry; never credential values. |
| Visual preview with geometry | Canvas, SVG, charts, spatial UI; coordinate fallback | Bind viewport, frame, DPR and revision; the preview stays the unmodified rendering; measure action accuracy and reobserve rate. |
| Native pointer and keyboard | Double and context click, drag, chords, wheel at a target | Separate dispatch from visible outcome; verify on DP widgets. |
| Device-pixel PNG | Original viewport, element, region, full page, tile | Measured: CDP clip scale gives 2560×1440 and 3840×2160 without reflow but upscales canvas bitmaps; viewport resize reflows and fires `resize`; `captureBeyondViewport` fires `resize`. Compare modes on real DP charts (DESIGN capture experiment); report upscaling; no fixed-sleep correction. |
| Session state | O-04 persistence | Measured: `storageState` restores session cookies, a disk profile does not. Verify on Docs and DP (NATIVE_AUTH_FEASIBILITY). |
| Existing Web MCP techniques | Text pagination, references, original-byte fetch, MadCap index search | O-08: contract reuse; no crate dependency. Compare browser-native search with the index method on docs.stellarcyber.ai; choose by measured accuracy, latency and calls, compatibility, maintenance and coupling; no mandatory merger. |
| Existing verified API | Optional acceleration | Never a substitute for a failed browser step. |

Measure same-host normal Chromium and the candidate on Docs and DP with cases frozen first. External framework research only when a demonstrated gap cannot be solved with maintained native primitives.
