# Capture method experiment

Run from the repository root with the browser package dependencies and the pinned Playwright Chromium installed.

```bash
node poc/browser/experiments/capture_methods.mjs > /home/aella/isoc-reports/r20-a3/capture-methods.json
```

The routed fixture runs offline. Each preset has a normal Chromium baseline at the common 1280 × 720 CSS viewport and the target output DPR. C0 uses the preset CSS viewport and DPR. C1 scales the common viewport from DPR 1. C2 overrides the DPR in place. C3 opens a context at the target DPR. All four target the same output pixel dimensions within each preset. The JSON includes measured dimensions, layout boxes, resize events, old and freshly resolved accessibility references, stripe-row levels, and coverage of the credential mask. The field order is stable for diffing. Context and fixture setup are timed separately from capture. Elapsed times will vary.
