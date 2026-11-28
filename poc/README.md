# Phase 1 read-only authentication probe

This dependency-free Python prototype uses installed curl, not a production architecture decision. It sends one fixed GET to the native authentication-status endpoint. It accepts no credential, never uses a cookie jar, never follows redirects, suppresses response bodies, and does not establish a session. Run on Linux with Python 3 and curl:

```sh
python3 -B -m poc.dp_probe --origin https://YOUR_APPROVED_DP
python3 -B -m poc.dp_probe --origin https://YOUR_APPROVED_DP --pin 'sha256//YOUR_VERIFIED_SPKI'
python3 -B -m unittest discover -s tests -v
```

D06 mode is only for an explicitly configured DP origin with independently verified public key. Do not reuse a pin from an untrusted network probe. HTTP 200 with authenticated=false is an unauthenticated baseline, not successful login. Normal login and session lifecycle remain unverified; no cookie import, password capture, authentication bypass, or generic API access is supported.
