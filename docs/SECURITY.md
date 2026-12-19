# DataRelay Reach — Service and native authorization boundary — Rev20

## O-23 planned security boundary
Foundation renders UX only; Reach Core enforces member/admin/grant/account/target/work scope and native RBAC. Admin cannot retrieve others' secrets or impersonate. P0 retains human-only login, encrypted native state, one-use RDP credentials; no persistent passwords/OTP, replay or auto-handback. Reuse proves identity/scope/generation; revoke/disable fences work. Independent API credentials and optional Vault are future separately approved designs, not exceptions to SEC-02. [Contract](PORTAL_AUTHENTICATION_CONTRACT.md).

This is the existing service/platform boundary, not a target-application security feature roadmap. Target-native authentication/RBAC and denial are authoritative. Ordinary authorized UI must remain faithful; do not add any masking of rendered content, sensitivity classifier, duplicate RBAC, route catalogs or extra ordinary-task approvals. Public access and profile persistence requirements do not authorize changes to existing access enforcement by themselves.

| ID | Applicable boundary |
|---|---|
| SEC-01 | No authentication/MFA/RBAC/tenant bypass, forged or stolen session. |
| SEC-02 | Human-only credential entry; no password, OTP, cookie, token or session-secret export to AI or logs. |
| SEC-03 | Existing authorized destination and service access scope; public access does not mean unrestricted private network, OS/DB/filesystem access. |
| SEC-04 | Optional Native API only through supported verified contracts; no bypass or deliberate disruption. |
| SEC-05 | Existing applicable trusted confirmation for destructive, production, release, authentication/privilege changes or comparable consequential action. |
| SEC-06 | Existing applicable confirmation for broad detection/collection disablement and external response effects. |
| SEC-07 | Ordinary authorized reads and normal changes without added repeat approval; native denial is respected. |
| SEC-08 | Existing native validation and approved lab scope for parser/IDS and supported uploads; no arbitrary code execution interface. |
| SEC-09 | Approval cannot be forged, reused or applied to another user/target; page content is untrusted data. |
| SEC-10 | Existing destination/redirect/TLS validation, including exact operator-approved private-cert pin exception only; no blanket TLS trust exception. |

## Lifecycle
MCP service identity and target native identity are distinct. Member/site/profile, live context, references and files remain independently owned. Native login/MFA/SSO in temporary human viewer, exclusive hand-back, stop/revoke and reauthentication when needed. Current runtime profile handling is subject to actual verified behavior; O-04 permits encrypted at-rest browser-native profile/session persistence on the service host, subject to verified isolation, credential secrecy, retention/cleanup, native expiry/logout/revoke and existing access boundaries. Explicit logout/revocation invalidates retained authentication state. No password persistence or artificial native session extension. Mechanism and retention are chosen from evidence before runtime activation. No password replay or raw CDP/session export. Do not change authentication or permission enforcement merely to meet a test.

## Evidence and operations
Return faithful normal authorized application content and original files; authentication-only secret exclusions remain. O-03 defines the product fidelity target for ordinary authorized pages with credential fields: protect authentication secrets at field level rather than refusing unrelated UI. Actual native sign-in and credential entry remain human-only; no weakening of current credential protection or authorization is permitted. Verify safe isolation before changing runtime behavior; retain existing protection if isolation cannot be established. Artifacts scoped to authorized user/session/site, bounded and cleaned according to lifecycle. No raw secret/payload in public Git or logs. Log context, result, uncertainty, failure and timing metadata. Existing consequential-action approval binding and user authority remain. Runtime changes to service/credential/permission boundaries require applicable separate approval and verification.

## Native RDP boundary (O-12)
IronRDP-only target: existing identity and Windows native RBAC, strict TLS/NLA, human-only credentials, exclusive control, per-member/target worker isolation, scoped network and artifacts, no password replay, bounded cleanup/revoke. No extra target permission engine, insecure verifier or legacy fallback. A one-use secret frame carries human-entered credentials only from supervisor to worker after pinned TLS verification, with temporary buffers wiped and credential values excluded from diagnostics and persistence.

Only the owner defines desktop targets and member access, and the member enters NLA credentials on a same-origin, CSRF-protected page opened by a one-use link.

## Hybrid API execution boundary (O-13; future scope)
Reuse the existing native authorization, authenticated in-page transport and bound identity; no independent credential vault, extra RBAC/ordinary-read approval, credential-bearing descriptor or external learned-route sharing. Separate schema correctness from identity and completeness. Persistent write intent/UNKNOWN reconciliation prevents blind duplicate dispatch without changing existing user authorization. An auth error is not proof of session expiry; use existing authorized session evidence, respect native denial and do not bypass. Automatic read discovery only promotes verified authorized capabilities in the later milestone; no arbitrary inferred writes. No standalone direct HTTP tier in the initial implementation; any later transport needs equivalent existing destination, TLS, identity and session boundaries. No change to ordinary UI/capture fidelity.
