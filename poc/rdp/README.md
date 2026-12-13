# Native RDP worker (NR1-A)

IronRDP is the only RDP engine (O-12). This directory holds the Node side that supervises one worker process per member and target, the
control protocol, and the Rust worker. `connect` performs only the steps that need no credential (TCP, X.224 negotiation of
TLS-based security, TLS with the pinned leaf certificate) and answers `status` `auth_required`.

- `rdp_worker_protocol.mjs`: length-prefixed frames on a unix socket, strict control vocabulary and a dedicated credential frame.
- `rdp_worker_supervisor.mjs`: spawn, hello handshake, idle and absolute lifetime, capacity, cleanup. The worker gets a socket path in argv and
  an empty environment. The executable's bytes are hashed before every spawn and must equal the pinned build digest (`BAD_BINARY` otherwise);
  the worker's own `hello` must then report the same digest.
- `worker/`: Rust crate. IronRDP is pinned by git commit `8858824361c57f75bb7a59bf5854a7cf1e0a6f0c` (the commit the PoC measured), strict TLS
  only, toolchain `1.94.1` from `rust-toolchain.toml`, dependencies fixed by `Cargo.lock`.

Build: `cd worker && cargo build --release --locked`, then pin the digest of `target/release/reach-rdp-worker` in the deployment configuration.
Build record (2026-12-13, dev-atlas, toolchain 1.94.1, after C39 engine): sha256
`9492bee18c25cb933739ed5c138f9f42557b82b5841f12d0322813f8f4636dbe`. `cargo test --locked --offline` 30 passed, 1 ignored (the subprocess
hardening witness, run by its parent test); Node suite 126 passed. No real RDP server was contacted by these tests. The reproducible-build
check (same digest from a clean copy) has not been repeated for this build.
The worker requires an IP literal (`ADDRESS_REQUIRED`), rejects a non-TLS negotiation (`PROTOCOL_REJECTED`), and requires the configured
leaf certificate SHA-256 (`CERTIFICATE_MISMATCH` on TLS or pin failure). TCP failures report `CONNECT_FAILED`, and each network step
has a 10-second timeout (`CONNECT_TIMEOUT`). The Rust loopback tests use OpenSSL to generate a disposable certificate and exercise
X.224 and TLS with matching and mismatching pins, a standard RDP confirm, and a silent peer.

Node tests: `npm test` in this directory. Worker fixtures use Unix sockets under a temporary directory or an in-memory transport.

## Credentials

Human entry supplies one supervisor-to-worker `SECRET` frame (kind 3) after the worker reports `auth_required`.
The UTF-8 JSON object has exactly three string fields. Byte limits are 1–256 for `username`, 1–512 for
`password` and 0–255 for `domain`. The entire frame, including the length prefix and kind, is limited to
2,048 bytes. Control characters, including NUL, are rejected. A new attempt needs a new connection and
fresh human entry. Temporary Node and worker buffers are wiped, and credentials stay out of logs, events,
snapshots, errors, argv, environment and disk. Node form strings cannot be erased from memory.

The worker disables core dumps and process dumpability before opening its control socket. It uses a fixed panic message and
exits after any attempt that accepts a secret. The pinned IronRDP connector and SSPI keep dependency-owned credential copies in
heap allocations until process exit. The worker wipes the buffers it owns. Wiping dependency-owned copies requires an upstream
change or patch beyond C39.

## Engine

After `auth_required`, accepting a secret starts one fresh TCP connection. The worker negotiates X.224, upgrades to TLS and checks
the presented leaf SHA-256 against the same pin before starting CredSSP. Session login requires HYBRID or HYBRID_EX and uses NTLM.
Each connection transport step has a 10-second limit. CredSSP and connection finalization share a 30-second limit. The supervisor
owns idle and lifetime limits for active sessions.

The worker requests a 1920 × 1080 desktop at 32-bit colour and registers Display Control. IronRDP decodes graphics into one current
RGBA image and advances its revision on graphics updates and reactivation. Capture sends the current pixels and their revision.
It returns `NOT_READY` before activation and `BAD_FRAME` if the pixels plus the kind byte exceed 16 MiB. The engine sends a graceful
shutdown on active disconnect when the transport permits it. Input, resizing, the viewer and reconnect are pending.

Connection and session errors use fixed codes: `ADDRESS_REQUIRED`, `CONNECT_FAILED`, `CONNECT_TIMEOUT`, `PROTOCOL_REJECTED`,
`CERTIFICATE_MISMATCH`, `AUTH_FAILED`, `ACCOUNT_RESTRICTED`, `SESSION_LIMIT`, `DISCONNECTED_BY_SERVER` and `CANCELLED`.
A server end after activation produces one terminal error. A local interruption during authentication returns `CANCELLED`.
A local disconnect while active returns `status disconnected`.

## Input, resize and capture wire messages (C3)

| Message | Direction | Fields besides `type` | Limits |
| --- | --- | --- | --- |
| `input_pointer` | Supervisor → worker | `action`, `x`, `y`; conditional `button` or `delta` | Integer coordinates 0–8191. `move` has neither extra field. `down`, `up`, `click`, `double_click` require `button` (`left`, `right`, `middle`). `wheel` requires a nonzero integer `delta` of −256 to 255 RDP wheel units. |
| `input_key` | Supervisor → worker | `action`, `key`, `modifiers` | `press`, `down`, `up`. Keys use a fixed subset of `KeyboardEvent.code`: `KeyA`–`KeyZ`, `Digit0`–`Digit9`, `F1`–`F12`, arrows, `Enter`, `Tab`, `Escape`, `Backspace`, `Delete`, and left/right `Alt`, `Control`, `Meta`, `Shift`. Modifiers are a required array of 0–4 unique names (`Alt`, `Control`, `Meta`, `Shift`) in alphabetical order. |
| `input_text` | Supervisor → worker | `text` | 1–512 Unicode code points. Rejects control characters and unpaired surrogates. Preserves the original scalar sequence without NFC normalization. Secret entry belongs to Owner-only Native Login. |
| `resize` | Supervisor → worker | `width`, `height` | Even integer width 640–3840 and integer height 480–2160. IronRDP Display Control requires even width and accepts odd height. |
| `capture` | Supervisor → worker | `format` | `png` only. The supervisor can encode the returned raw pixels as PNG. |
| `frame` | Worker → supervisor | `width`, `height`, `format`, `capturedAt`, `bytes`, `revision` | 1–3840 × 1–2160, `rgba` or `bgra`, UTC ISO 8601 with milliseconds, `bytes = width × height × 4`, and integer revision from 1 through 2⁵³. Exactly one binary frame follows immediately with packed, top-down pixels. |
| `input_result` | Worker → supervisor | `code`, conditional `reason` | `DELIVERED`, `REJECTED`, `UNKNOWN`. Only `REJECTED` requires a reason (`NOT_READY`, `NOT_CONTROLLER`, `OUT_OF_BOUNDS`, `UNSUPPORTED`). `UNKNOWN` means delivery is uncertain and the caller must not replay the input. |

The supervisor checks coordinates against the current session dimensions and
enforces control ownership. C3 defines the wire messages. Dispatch and RDP I/O
belong to the worker and supervisor integration.

All controls keep the 4,096-byte JSON cap. The 16 MiB frame length cap includes
the kind byte and still applies to standalone binary frames. A validated
`frame` control permits the immediately following binary frame to carry exactly
the declared size, up to 33,177,600 payload bytes plus one kind byte. Use
`encodeFrame(metadata, pixels)` to build the pair. The decoder validates the
binary header before allocating the body and emits the control and binary
callbacks only after receiving the complete pair.

## Session input gate (C4)

Create one `rdp_control_gate.mjs` gate per member and target session. The gate
starts with AI ownership at epoch 0 and admits input after `markReady` records
the first frame size. `setSize` updates the bounds. The snapshot reports
ownership, epoch, readiness, closure, dimensions and pending count.

`requestHuman` and `returnControl` advance the epoch on an ownership change and
return an array of pending IDs settled as `UNKNOWN`. Same-owner calls return an
empty array. `close` disables admission and settles pending IDs the same way.
Late results for settled IDs are ignored. Never replay `UNKNOWN` input.

| Admission check in order | Rejection reason |
| --- | --- |
| Closed or awaiting the first frame | `NOT_READY` |
| Actor differs from the owner or epoch differs from the current epoch | `NOT_CONTROLLER` |
| Unsupported input type or invalid wire message | `UNSUPPORTED` |
| Pointer at or beyond the current width or height | `OUT_OF_BOUNDS` |
| Pending limit reached (default 8) | `NOT_READY` |

## Framebuffer evidence (NR3-A)

`rdp_frame_evidence.mjs` accepts packed, top-down 8-bit pixels as a Buffer or
Uint8Array. The worker supplies RGBA pixels. The encoder accepts either declared
channel order and stores RGBA in PNG. For BGRA input, encoding swaps red and blue
into PNG channel order and copies green and alpha unchanged. The encoder allows
up to 3840 pixels per axis and 3840 × 2160 total pixels.

`describeFrame` uses the browser capture fields `mime_type` and `captured_at`
(ISO 8601) and carries the worker revision into the returned evidence record with `source: "rdp"`. The binding-scoped Artifact store owns
session association when the PNG is registered.

NR3 registration is implemented in `rdp_evidence_registry.mjs` with socket-free tests against the existing Artifact store.
Call `registerRdpFrame({artifacts, frame, pixels, capturedAt, surface})` with the session's
Artifact store and frame metadata. The store retains the PNG bytes, SHA-256,
dimensions, capture time, RDP source and binding scope in both storage paths.

| Encoded PNG size | Storage and delivery |
| --- | --- |
| Up to 8 MiB | In-memory capture with original-byte fetch and image view within the MCP preview limit (3 MiB) |
| Over 8 MiB up to the configured file limit, capped at 64 MiB | File spool with original-byte fetch in chunks up to 512 KiB |
| Over the applicable file limit | `ARTIFACT_LIMIT` |

Run the socket-free evidence tests with
`node --test rdp_frame_evidence.test.mjs rdp_evidence_registry.test.mjs` from this directory.

`rdp_session.mjs` links the input gate to an injected worker channel with socket-free unit tests.
The wire has no input ID, so the session correlates `input_result` by send order (FIFO). A result for an input already settled as `UNKNOWN`
is consumed in order and never reaches a newer input; a result with nothing in flight, or a malformed one, closes the session (`BAD_RESULT`).

## RDP target validation (C6)

`rdp_target.mjs` validates pinned targets against the supplied address policy using a caller-provided resolver for DNS names.
At connect time it resolves a name once again and checks every answer against the same policy. The session sends the first checked address,
port, and leaf pin over the private worker channel. A literal address is checked without a DNS lookup.

| Code | Condition |
| --- | --- |
| `BAD_RECORD` | Expected a record with data properties. |
| `FORBIDDEN_FIELD` | Credential-related key, matched case-insensitively. |
| `UNKNOWN_FIELD` | Key outside the four allowed fields. |
| `BAD_ALIAS` | Expected 1–64 characters after trimming, with no control characters. |
| `BAD_HOST` | Expected a bare IP address or DNS name. |
| `BAD_PORT` | Expected an integer from 1 to 65535. An omitted port defaults to 3389. |
| `PIN_REQUIRED` | The certificate pin is absent or undefined. |
| `BAD_PIN` | The supplied pin is anything other than 64 lowercase hexadecimal characters. |
| `HOST_NOT_ALLOWED` | The normalized DNS name is absent from the configured host list. |
| `ADDRESS_UNRESOLVED` | The supplied resolver failed or returned no address array. |
| `ADDRESS_NOT_ALLOWED` | The CIDR policy is empty or invalid, an address is invalid, prohibited or outside the policy, or resolution returned more than 16 addresses. |

## Worker link (NR2-A)

The supervisor handle now offers `subscribe(listener)` and `send(message)`. One subscriber receives every decoded frame after `hello`; frames the
worker sends before anyone subscribes wait in a backlog of at most 8 frames and 16 MiB, and a worker that exceeds it is closed (`BAD_FRAME`). `send`
accepts only the closed control vocabulary. `rdp_session_link.mjs` joins one handle to one session: results and frame sizes go into the gate, raw
pixels go to `onFrame`, and the worker's closure closes the session. The Rust worker answers input without an RDP session by refusing it.
Pass the normalized `validatedTarget` from `validateRdpTarget` with the current `policy` and injected `resolve` to start pre-authentication
when opening the session. The returned `connection` promise and `session.snapshot().connectionState` report `AUTH_REQUIRED` or a fixed
failure code without the target name, address, or pin. At `AUTH_REQUIRED` the worker has verified the endpoint and dropped the TLS stream.
The first result or closure settles the promise and fixes the connection state. Late results cannot change it. `session.close()`
stops the worker, and worker retirement aborts pending resolution via the resolver's `{signal}` argument. Failed attempts
retire their worker. At `AUTH_REQUIRED` the worker remains supervised until close or exit. Cleanup releases the timers,
subscriber, socket and capacity reservation before `handle.closed` completes.
An optional `onEvent` receives `connect_started`, `connect_aborted` on closure before a result, and exactly one
`connect_settled` with the fixed result `code`. Events contain no target details or member identity.


## Member and target isolation (NR1-B)

The trusted caller authorizes the member and registered target before opening a session and supplies that binding's
Artifact store and target address policy. Handles are private capabilities for a particular worker.

| Boundary | Enforcement | Regression coverage |
| --- | --- | --- |
| Worker reuse and capacity | The supervisor keys reservations by the exact `[member, target]` pair. It counts reservations globally and per member and closes only the selected worker on stop. | `rdp_worker_supervisor.test.mjs` covers same-pair coalescing and both caps. `rdp_session_link.test.mjs` exercises same-target peers, same-member targets and survival after capacity denial and stop. |
| Socket path and permissions | The supervisor creates a per-worker directory using a hashed member prefix with mode `0700`, and sets `w.sock` to `0600` before spawn. | `rdp_worker_supervisor.test.mjs` checks modes and member opacity. `rdp_session_link.test.mjs` checks distinct paths and omission of both members and target names. |
| Input and frame routing | Handle `send` closes over its worker socket and validates the wire message. `subscribe` takes one listener. The session link feeds only that worker's frames, FIFO results and closure into the session. | `rdp_session_link.test.mjs` covers isolated input results, capture delivery and fixed handle errors. `rdp_session.test.mjs` covers FIFO and late results. |
| Control ownership | Each session creates its own default control gate. Admission requires the current actor and epoch, and a transfer settles pending input as `UNKNOWN`. | `rdp_control_gate.test.mjs` and `rdp_session.test.mjs` cover stale epochs and transfers. `rdp_session_link.test.mjs` checks that a takeover leaves peer input live. |
| Evidence ownership | The frame encoder emits PNG bytes and fixed metadata. Registration writes to the supplied binding's Artifact store. Lookups and cleanup use the store's own entries, including when stores share the file spool. | `rdp_frame_evidence.test.mjs` covers the PNG and metadata. `rdp_evidence_registry.test.mjs` checks foreign IDs and binding-local cleanup for memory and spool storage. |
| Target address policy | Target validation and session connect each check the supplied host and CIDR policy. The session sends only the checked address, port and pin over its worker channel. | `rdp_target.test.mjs` covers address denial and fixed errors without record content or console output. `rdp_session.test.mjs` covers changed DNS answers at connect time. |

## Reach integration (C40)

The central launcher reads the optional `rdp` sections in the deployment and member files. The deployment section supplies
`worker`, `workerSha256`, `directory`, `capacity` and `memberCapacity`. The member section supplies `allowCidrs` and `targets`.
Each target has an `alias`, IP-literal `host`, `port`, leaf `certificateSha256` and a list of roster IDs in `members`.
See [Native RDP configuration](../../deploy/README.md#native-rdp-configuration-o-12) for build and pin rotation.

`desktop_list` exposes only the member's targets and session state. `desktop_login` prepares a pinned connection and issues
a ten-minute, one-use link to the human-only member-authenticated form. `desktop_close` retires the worker. Each worker
belongs to one member and target. Form and secret buffers are wiped. JavaScript strings from parsing the form cannot be
reliably zeroed and their references are dropped as soon as possible.

The manager limits submissions to two per member and target in 15 minutes, and six per member per hour. `AUTH_FAILED` or
`ACCOUNT_RESTRICTED` blocks subsequent submissions for the same member and target for five minutes. These limits and login
tokens live in memory and reset on restart.
