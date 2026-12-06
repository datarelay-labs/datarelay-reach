# Universal browser capability contract — Rev20

The product is a browser interface for an external AI, not an AI reasoning or security product. See PROJECT_CHARTER, PRODUCT_SPEC and DESIGN for normative architecture.

| Capability | Interface intent |
|---|---|
| Connect and discover | One MCP; list registered sites and live page handles separately. |
| Open and authenticate | Public access within service boundaries; native human authentication only when required; reuse valid session. |
| Observe | Semantic overview, interactive state, focused content/region/detail, delta, actual visual preview and geometry. |
| Navigate and act | Native page/tab/element and coordinate interaction; verify transition/readiness, return truthful unknown outcome. |
| Extract | Native search, text/rows/cells, pagination, original images and files with source and completeness. |
| Capture | Native viewport/element/region/full-page/tile evidence, actual layout and readable controls. |
| File | Original bytes, chunked transfer and hash; client authoring separate. |
| Recover | Clear reobserve/expired/auth-required/upstream/capacity states; no guessed or silently repeated effect. |

No product URL catalog or ordinary UI masking requirement. Existing service and authentication boundaries remain; no access bypass. Current actual tool schemas are discovered at runtime; do not assume proposed operations already exist. Minimal schema changes only after source inspection and real reproduction. Representative Docs/DP gates and A→B→C in TEST_PLAN and ROADMAP.
