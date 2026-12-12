# Native RDP worker (NR1-A)

IronRDP is the only RDP engine (O-12). This directory holds the Node side that supervises one worker process per member and target, the
control protocol, and the Rust worker skeleton. No RDP connection is made yet: `connect` answers `NOT_IMPLEMENTED`.

- `rdp_worker_protocol.mjs`: length-prefixed frames on a unix socket, strict control vocabulary, no credential field.
- `rdp_worker_supervisor.mjs`: spawn, hello handshake, idle and absolute lifetime, capacity, cleanup. The worker gets a socket path in argv and
  an empty environment. The executable's bytes are hashed before every spawn and must equal the pinned build digest (`BAD_BINARY` otherwise);
  the worker's own `hello` must then report the same digest.
- `worker/`: Rust crate. IronRDP is pinned by git commit `8858824361c57f75bb7a59bf5854a7cf1e0a6f0c` (the commit the PoC measured), strict TLS
  only, toolchain `1.94.1` from `rust-toolchain.toml`, dependencies fixed by `Cargo.lock`.

Build: `cd worker && cargo build --release --locked`, then pin the digest of `target/release/reach-rdp-worker` in the deployment configuration.
Build record (2026-12-12, dev-atlas, toolchain 1.94.1, after the C3 input/resize/capture messages): sha256
`f75e8f37864090f0355efcae153faa7c189afe0c0391a3d90a83f9a5042a5972`. The worker mirrors the Node wire validation for those messages; without an RDP
session it answers valid input with `input_result` `REJECTED`/`NOT_READY` and `resize`/`capture` with `NOT_IMPLEMENTED`. Checked against the real binary
over a unix socket with the Node codec (`cargo test --locked` 3/3 plus the socket exchange).
Whether two builds in different directories give the same digest has not been checked yet; until it has, the digest is a record of one build,
not a reproducibility claim.

Tests: `npm test` in this directory (no Chromium, no network; they listen on unix sockets under a temporary directory).

## Input, resize and capture wire messages (C3)

| Message | Direction | Fields besides `type` | Limits |
| --- | --- | --- | --- |
| `input_pointer` | Supervisor → worker | `action`, `x`, `y`; conditional `button` or `delta` | Integer coordinates 0–8191. `move` has neither extra field. `down`, `up`, `click`, `double_click` require `button` (`left`, `right`, `middle`). `wheel` requires a nonzero integer `delta` of −256 to 255 RDP wheel units. |
| `input_key` | Supervisor → worker | `action`, `key`, `modifiers` | `press`, `down`, `up`. Keys use a fixed subset of `KeyboardEvent.code`: `KeyA`–`KeyZ`, `Digit0`–`Digit9`, `F1`–`F12`, arrows, `Enter`, `Tab`, `Escape`, `Backspace`, `Delete`, and left/right `Alt`, `Control`, `Meta`, `Shift`. Modifiers are a required array of 0–4 unique names (`Alt`, `Control`, `Meta`, `Shift`) in alphabetical order. |
| `input_text` | Supervisor → worker | `text` | 1–512 Unicode code points. Rejects control characters and unpaired surrogates. Preserves the original scalar sequence without NFC normalization. Secret entry belongs to Owner-only Native Login. |
| `resize` | Supervisor → worker | `width`, `height` | Even integer width 640–3840 and integer height 480–2160. IronRDP Display Control requires even width and accepts odd height. |
| `capture` | Supervisor → worker | `format` | `png` only. The supervisor can encode the returned raw pixels as PNG. |
| `frame` | Worker → supervisor | `width`, `height`, `format`, `capturedAt`, `bytes` | 1–3840 × 1–2160, `rgba` or `bgra`, UTC ISO 8601 with milliseconds, and `bytes = width × height × 4`. Exactly one binary frame follows immediately with packed, top-down pixels. |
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
Uint8Array. The current worker has no framebuffer output to establish a channel
order, so callers pass the order from the IronRDP frame producer explicitly as
`rgba` or `bgra`. PNG stores RGBA. For BGRA input, encoding swaps red and blue
into PNG channel order and copies green and alpha unchanged. The encoder allows
up to 3840 pixels per axis and 3840 × 2160 total pixels.

`describeFrame` uses the browser capture fields `mime_type` and `captured_at`
(ISO 8601) and adds `source: "rdp"`. The binding-scoped Artifact store owns
session association when the PNG is registered.

Run the socket-free evidence tests with `node --test rdp_frame_evidence.test.mjs`
from this directory.

`rdp_session.mjs` links the input gate to an injected worker channel with socket-free unit tests. Supervisor integration is pending.
The wire has no input ID, so the session correlates `input_result` by send order (FIFO). A result for an input already settled as `UNKNOWN`
is consumed in order and never reaches a newer input; a result with nothing in flight, or a malformed one, closes the session (`BAD_RESULT`).
