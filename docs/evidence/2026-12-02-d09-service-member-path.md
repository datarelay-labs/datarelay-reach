# D09 central service member path (2026-12-02)

Scope: replaces the service-side use of the single Owner Secret and fixed DP account with per-member authentication, DP target and session handling. Synthetic DPs only; no real DP login, MFA or identity proof is exercised.

| Area | Evidence | Result |
|---|---|---|
| Member sign-in, per-member lockout, foreign/unknown invitation, cookie flags | `poc/mcp/member_channel.test.mjs` | PASS |
| Own DP/account, same-DP and mixed-DP admission, one binding per member, total capacity without eviction, key change refused at admission | `member_channel.test.mjs` | PASS |
| DP address policy (HTTPS, SSRF, metadata/link-local never allowed, operator CIDR/host allowlist, CA-valid pin vs operator pin, real TLS handshake) | `poc/mcp/dp_target.test.mjs` | PASS |
| Consent nonce bound to member; anonymous consent refused with sign-in guidance; member reaches approve | `browser_consent.test.mjs`, `runtime_service.test.mjs` | PASS |
| Lease released on abort, refusal, failed launch, binding close and controller close | `playwright_controller.test.mjs` | PASS |
| 30-minute idle expiry: status polling, invalid navigation and foreign artifact lookups do not extend it; successful use renews it; earlier configured deadlines still win | `poc/browser/playwright_session.test.mjs` | PASS |
| Roster admin and service launcher (`--members-file`), no plain invitation stored or logged | `poc/cert-verify/service_launcher.test.mjs` | PASS |
| Real launcher + Gateway + Chromium, two members, two DPs, own links only, foreign viewer refused, refused hand-back cleaned up, slots reusable, clean SIGTERM | `poc/browser/service_multi_user.fixture.test.mjs` | PASS (synthetic) |

| Native hand-back on both synthetic DPs, cross-member artifact fetch and resource denial, byte-identical owner retrieval, active shutdown with both native logouts and profile cleanup | `service_multi_user.fixture.test.mjs`, original PNGs case | SYNTHETIC_TEST_PASS |

| TLS dial uses the admitted numeric destination and preserves the DP Host and SNI | `pinned_transport.test.mjs`, D09 original PNGs fixture | SYNTHETIC_TEST_PASS |

| Ten concurrent authenticated Chromium/Rust bindings, five members per synthetic DP with separate tenant identities; eleventh refused; logout leaves other nine live and admits the waiting member; same-DP artifact denial and shutdown | `service_multi_user.fixture.test.mjs`, ten simultaneous bindings case | SYNTHETIC_TEST_PASS |

| Pre-sign-in return to the original request after team sign-in and DP selection, with browser binding, expiry and replay denial | `browser_consent.test.mjs`, D09 original PNGs fixture | SYNTHETIC_TEST_PASS |

| Central example unit passes systemd static validation; transient local user unit launches the real service, serves OAuth metadata, denies unauthenticated MCP and stops cleanly on SIGTERM | Local systemd smoke using only a synthetic roster and loopback listener | SYNTHETIC_TEST_PASS |

The ten-binding fixture used Linux, bundled headless Chromium and the debug Rust worker. One idle-browser sample before admission counted 19 processes and 1,886,388 KiB summed RSS in the test process tree. With ten bindings it counted 109 processes and 7,418,592 KiB summed RSS, including the synthetic clients in both samples. Ten tmpfs browser profiles allocated 11,919,360 bytes. Summed RSS counts shared pages in each process and the samples measure idle snapshots. Measure peak CPU, memory and sustained tool traffic with the deployment build on the service host.

The integrated local regression passed at `453c3ea`. The ten-binding case passed again at `535902f` after adding the consent return flow. The dependency audit found a yanked transitive SHA-2 patch in Rust. The `1129a71` lockfile update passed the five affected Rust SDK transport tests, and Rust and both production npm audits reported zero advisories. The Playwright adapter's `page.evaluate` entry accepts only fixed internal functions with a phase and origin check. This review and the scans are preparation for the independent audit.

Not run: real DP login/MFA/hand-back through the product, real-DP ten-user acceptance and deployment sizing, hardened system unit on the deployment host, egress-firewall enforcement of the DP policy, production/release approval. Roster changes (add, rotate, remove) apply on SIGHUP without a restart (`member_channel.reload`, unit-tested); a running binding of a removed member ends on its own inactivity/session limit.
