# Native authentication and session restoration — Rev20

Use existing temporary human viewer and target-native login/MFA/SSO; hand back to AI-exclusive browser. No password replay or credential export. Native app expiry/conditional access is authoritative.

Registration, service session, native profile and running browser are independent. Current single profile/in-memory runtime does not prove restart persistence. Proposed feasibility matrix: ordinary reconnect, switch, idle/close and reopen, service restart, explicit logout/revocation, expired session; compare actual Docs and DP behavior. Verify native profile state, identity, ownership and cleanup. Browser-native profile mechanisms may restore supported cookies/storage; not every app restores. Keep live-session reuse as working path; select persistent mechanism only with evidence and applicable lifecycle/access review. Record native restrictions and request human auth only when required.

Broader real federated SSO qualification is follow-up compatibility. No claim of universal or indefinite login.
