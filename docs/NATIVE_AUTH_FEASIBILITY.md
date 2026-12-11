# DataRelay Reach — Native authentication and session restoration — Rev20

Authority: the feasibility matrix for session continuity (R20-D06). Design context is in DESIGN "Native session persistence"; the owner-confirmed permission for encrypted at-rest native state is DECISIONS O-04 (2026-12-06). The mechanism is selected from a fixture experiment; restoration on Docs and DP is not yet verified and nothing is implemented.

Use the existing temporary human viewer and target-native login, MFA and SSO, then hand back to the AI-exclusive browser. No password replay, no credential or cookie export to the AI. The target's expiry and conditional access are authoritative.

## Facts
Registration, service session, native session state and running browser are independent. Today each binding has its own Chromium process and a profile on tmpfs that is deleted when the binding closes, so nothing survives a service restart or an idle close; reconnect to a live context works. Chromium drops session cookies when its process exits by default. The existing Web MCP stores encrypted session cookies for its HTTP sessions and is the at-rest precedent.

Measured 2026-12-06 (fixture, Playwright 1.63.0, bundled Chromium; mechanism only): a disk-backed profile kept the persistent cookie across a restart and lost the session cookie; `context.storageState({indexedDB:true})` captured session and persistent cookies, localStorage and IndexedDB, and a new context created from it restored the cookies. Plaintext cookie values were not found in the profile files, which does not establish encryption.

## Options
| Option | Mechanism | Result |
|---|---|---|
| A | Disk-backed persistent profile per member and site (0700, encrypted volume or key) | Not selected as primary: session cookie lost on restart; one process per profile; `launchPersistentContext` has no `storageState` option; Chromium cookie obfuscation is not encryption. Fallback only if the real session needs state `storageState` cannot carry (sessionStorage, Service Worker). |
| B | Playwright `storageState` snapshot taken while valid, AES-256-GCM encrypted, injected into a new context | **Selected.** Captures session cookies, localStorage and IndexedDB; secrets stored encrypted on the service host; deletion is one file; works with several contexts per process. Not carried: sessionStorage, Service Workers, caches, HTTP auth, hardware-bound credentials. |
| C | Native reauthentication where restoration is unsupported or authentication is invalid | Not a substitute for feasible O-04 continuity; the outcome when a target rejects a restored session. |

## Test matrix (A2)
For Docs and DP with option B: ordinary reconnect, switch between sites, idle close and reopen, capacity eviction, service restart, `kill -9` of the service (snapshot staleness), explicit native logout, revocation, native expiry, MFA or conditional-access challenge. Record for each case which sessions survive, identity after restore, ownership, encrypted-at-rest protection, retention and cleanup, and the snapshot age at restore. Unit tests: tamper, wrong key, wrong AAD, file permissions, deletion on logout, revoke, site removal and failed restore. Verify logout and revocation cannot restore prior authentication; verify expired or challenged sessions request human sign-in instead of replaying credentials. Use option A only if the matrix shows a demonstrated gap, and C only for demonstrated target constraints (device or IP binding, refresh-token rotation faster than the snapshot interval). Claim no universal or indefinite login. Real external-IdP SSO qualification is follow-up compatibility.
