# Native authentication and session restoration — Rev20

Authority: the feasibility matrix for session continuity (R20-D06). Design context is in DESIGN "Access and registry design"; the owner-confirmed permission for encrypted at-rest native state is DECISIONS O-04 (2026-12-06). Mechanism and retention are evidence-driven, not yet implemented or verified.

Use the existing temporary human viewer and target-native login, MFA and SSO, then hand back to the AI-exclusive browser. No password replay, no credential or cookie export to the AI. The target's expiry and conditional access are authoritative.

## Facts
Registration, service session, native profile and running browser are independent. Today each binding has its own Chromium process and a profile on tmpfs that is deleted when the binding closes, so nothing survives a service restart or an idle close; reconnect to a live context works. Chromium drops session cookies when its process exits by default. The existing Web MCP stores encrypted session cookies for its HTTP sessions and is the at-rest precedent.

## Options (EXPERIMENT; select with evidence)
| Option | Mechanism | Limits |
|---|---|---|
| A | Disk-backed persistent profile per member and site (directory mode 0700, encrypted volume or key) | Session cookies still lost unless restored; disk holds secrets; per-profile cleanup and quota. |
| B | Playwright `storageState` snapshot taken while valid, encrypted at rest, injected into a new context | Captures cookies including session cookies and localStorage; IndexedDB only where supported; secrets stored on the service host. |
| C | Native reauthentication fallback where restoration is unsupported or authentication is invalid | No restored state; user signs in when required. Not a substitute for feasible O-04 continuity. |

## Test matrix
For Docs and DP: ordinary reconnect, switch between sites, idle close and reopen, service restart, explicit native logout, revocation, native expiry, MFA or conditional-access challenge. Record for each option which sessions survive, identity after restore, ownership, encrypted-at-rest protection, retention and cleanup. Verify explicit logout/revocation cannot restore prior authentication; verify expired or challenged sessions request human sign-in instead of replaying credentials. Select A or B where feasible; use C only for demonstrated constraints. Record limitations and request human sign-in when needed. Claim no universal or indefinite login. Real external-IdP SSO qualification is follow-up compatibility.
