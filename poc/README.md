# Phase 1 read-only authentication probe

This dependency-free Python prototype uses installed curl, not a production architecture decision. It sends one fixed GET to the native authentication-status endpoint. It accepts no credential, never uses a cookie jar, never follows redirects, suppresses response bodies, and does not establish a session. Run on Linux with Python 3 and curl:

```sh
python3 -B -m poc.dp_probe --origin https://YOUR_APPROVED_DP
python3 -B -m poc.dp_probe --origin https://YOUR_APPROVED_DP --pin 'sha256//YOUR_VERIFIED_SPKI'
python3 -B -m unittest discover -s tests -v
```

D06 mode is only for an explicitly configured DP origin with independently verified public key. Do not reuse a pin from an untrusted network probe. HTTP 200 with authenticated=false is an unauthenticated baseline, not successful login. Normal login and session lifecycle remain unverified; no cookie import, password capture, authentication bypass, or generic API access is supported.

## Direct Local login experiment — retired

The actual AT Secu AIO attempt returned HTTP 401. Native root URL login
succeeds according to the operator, while a direct /home entry failed.
The product UI uses a client-side password transformation not implemented
by the direct HTTP experiment. Do not retry this tool with real credentials.
The historical Session class remains only for synthetic transport regression;
the CLI accepts only --preflight. No product key extraction or authentication
protocol emulation is planned for this PoC.

## Native browser surface preflight (credential-free)

Linux, Node.js, locked Playwright 1.63.0 and matching Chromium are required.
In poc/browser install the locked dependency with npm ci --ignore-scripts,
then use the matching Chromium installation. The probe starts a fresh headless
browser and inspects the native root-to-login surface, without filling fields
or submitting forms. The initial identifier stage requires the username field
and Next button, not a visible password field. Password field presence and
visibility are diagnostic only. It blocks cross-origin requests, non-GET/HEAD requests
and WebSockets. Only an independently verified SPKI pin may enable D06.
This is not a login service, an authenticated browser integration or a user
acceptance test.

```sh
cd poc/browser
npm ci --ignore-scripts
npm test
node surface_probe.mjs https://YOUR_APPROVED_DP 'sha256//YOUR_VERIFIED_SPKI'
```

Actual login must remain human-controlled in the normal product UI. A future
browser-backed gateway must use a trusted interactive browser surface without
collecting credentials or exporting cookies. DEV DR Atlas currently has no
graphical DISPLAY. No remote login UI has been deployed. Actual authenticated
API access and logout remain unverified.

## Synthetic browser session lifecycle

Run on a development Linux host with the locked Playwright dependency and
matching installed Chromium, using `cd poc/browser && npm run test:fixture`.
A random-port loopback-only synthetic HTTP server supplies fictional role and
tenant profiles. Independent nonpersistent Chromium contexts exercise native
cookie delivery, admin change/readback/restore, reader and cross-tenant
denials, logout, synthetic expiry, and fresh-context unauthenticated state.
No real DP, credentials, cookie export or production policy is involved.
This is browser feasibility evidence, not P02–P08 real DP acceptance or
proof of production memory-only browser storage. The routine policy tests
do not require Chromium; the fixture is registered as a separate nightly
integration scenario with explicit browser setup.
