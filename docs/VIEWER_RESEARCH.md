# Native login viewer — Rev20

Selected runtime: existing direct Chromium/Playwright viewer, temporary user-only input. No permanent live viewer, co-browsing or separate Control Manager. Preserve initial native sign-in, MFA/SSO when needed, ordered input drain and explicit hand-back to AI-exclusive context. Stop/revoke remains supported. Member Console pending polling must not reload or interrupt entry forms.

Verify actual login-page readiness and asynchronous resource loading vs normal Chromium on same host; distinguish upstream timeout, transport failure, native auth and stream delivery. Test input focus, text, paste, click, pointer and native MFA progression; successful hand-back closes viewer/input, preserves authenticated context and allows real browser task. Test needed reauth and cancellation. Measure first/changed frame latency and representative concurrent load, avoid arbitrary timers. Do not treat anonymous boot or fixture PASS as authenticated workflow PASS.
