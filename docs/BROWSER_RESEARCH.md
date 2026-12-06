# Browser technology evaluation — Rev20

Selected foundation: direct Playwright and Chromium. Do not introduce a second browser engine or agent framework.

| Technique | Use | Constraint / experiment |
|---|---|---|
| Playwright DOM/ARIA | Element role/name/state and locators | Compare actual DP unnamed controls, nested menus, rows/cells against native view. |
| Native visual preview + geometry | Canvas/SVG, charts and spatial UI; coordinate fallback | Bind viewport/frame/revision; measure accurate action and reobserve. |
| Scoped/delta observations | Reduce response size and calls | Compare full fallback and required witness recall, not token size alone. |
| Native pointer/keyboard and actionability | Precise ordinary/complex interaction | Separate dispatch from visible outcome, native errors and unknown state. |
| Device-pixel PNG | Original viewport/element/region/full-page/tile | Compare layout and DPR; no upscaling or fixed sleep-only correction. |
| Existing Web MCP techniques | Document search, extraction, original images/files | Inspect implementation and compatible auth/context integration before reuse. |
| Existing verified API | Optional acceleration | No substitute for failed browser E2E; dynamic discovery later. |

Measure same-host native Chromium and candidate on Docs/DP; freeze cases before selecting implementation. Source modules and known constraints in DESIGN. External framework research only when a demonstrated gap cannot be solved with maintained native primitives.
