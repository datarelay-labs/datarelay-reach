# Phase 1 read-only authentication probe

This dependency-free Python prototype uses installed curl, not a production architecture decision. It sends one fixed GET to the native authentication-status endpoint. It accepts no credential, never uses a cookie jar, never follows redirects, suppresses response bodies, and does not establish a session. Run on Linux with Python 3 and curl:

```sh
python3 -B -m poc.dp_probe --origin https://YOUR_APPROVED_DP
python3 -B -m poc.dp_probe --origin https://YOUR_APPROVED_DP --pin 'sha256//YOUR_VERIFIED_SPKI'
python3 -B -m unittest discover -s tests -v
```

D06 mode is only for an explicitly configured DP origin with independently verified public key. Do not reuse a pin from an untrusted network probe. HTTP 200 with authenticated=false is an unauthenticated baseline, not successful login. Normal login and session lifecycle remain unverified; no cookie import, password capture, authentication bypass, or generic API access is supported.

## Operator-only Local login feasibility (experimental)

The native Local login proof is a **single attempt** from an actual trusted,
non-recorded human-operated Linux terminal. This is not an AI-accessible tool or
a credential-import mechanism. Python 3 and OpenSSL are required. The operator
selects the identifier type used by their DP's native Local login (`name` or
`email`); do not guess or retry automatically. MFA-required, SSO, and unexpected
responses are not supported by this CLI and do not qualify as successful login.
Use a designated authorized lab account. The only authenticated read is the
native current-user query, whose raw data is suppressed and whose returned
identifier must match the entered identifier exactly. The tool attempts
current-session-only logout and clears the in-memory cookie jar even on failure.
A successful status after login must include native MFA completion.

First run the no-credential preflight:
```sh
python3 -B -m poc.local_login --origin https://YOUR_APPROVED_DP --identifier-field email --preflight
```
For D06, append `--pin 'sha256//YOUR_INDEPENDENTLY_VERIFIED_SPKI'`.
To run the actual Local login proof, remove `--preflight` and enter credentials
only in the trusted interactive terminal. Do not pass credentials in shell
arguments, environment variables, files, pipes, ChatGPT, or tool calls. Do not
run in a recorded terminal or an AI executor. If MFA or an error occurs, stop
and check the native UI; the tool never retries credentials. If native logout
cannot be verified, inspect the lab account's session state through normal
administrative UI, without clearing unrelated sessions.

Only a successful real run with all three summary booleans true is evidence
for the local login/current-user/logout slice. It does not demonstrate full
MFA/SSO support, same-user UI data equivalence beyond the returned identity,
server-side session revocation beyond the same client status, or product release readiness.
