# Worker protocol v1

The Core supervises a worker over a reliable, ordered, full-duplex byte stream (stdio pipes or Unix socket). Each stream belongs to one session. A write, read, or process exit is never evidence that an application operation succeeded.

## Frame envelope

All integers are unsigned and big-endian. Read the complete 36-byte header before allocating a payload. The payload length counts payload bytes alone.

| Offset | Size | Field | v1 rule |
|---|---:|---|---|
| 0 | 4 | Magic | ASCII `WIPC` (hex `57495043`) |
| 4 | 1 | Envelope version | 1, including negotiation frames |
| 5 | 1 | Kind | See below |
| 6 | 2 | Flags | Bit 0 is OPTIONAL. Bits 1–15 are reserved and must be zero. |
| 8 | 8 | Request ID | Nonzero for REQUEST, RESPONSE and CANCEL. ERROR may use zero for a stream failure. All other kinds use zero. |
| 16 | 8 | Generation | Current session generation, including during negotiation. |
| 24 | 8 | Deadline | REQUEST only. Zero means none. Other frames use zero. |
| 32 | 4 | Payload length | At most 4,096 bytes, further limited by the receiver's advertised maximum after negotiation. |
| 36 | length | Payload | One UTF-8 JSON object. The shortest is `{}` (2 bytes). |

Numbers stored in JSON that need full u64 precision use canonical decimal strings (0 or a nonzero digit followed by digits, within u64 range). JSON must have no BOM, must have valid Unicode scalar strings and finite binary64 numbers, and can nest at most 32 containers including the top-level object. When object names repeat, the last value wins, and all serialized values must still pass these rules. Payload bytes need no canonical whitespace or key ordering. Bulk bytes, including base64-encoded bulk, MUST stay out of control frames. Reject an oversized declaration before reading its body. Reject invalid UTF-8, invalid JSON and non-object payloads as BAD_CONTROL. A syntactically valid object carrying inline bulk violates its message schema and is also BAD_CONTROL.

## Messages and negotiation

| ID | Kind | Payload |
|---:|---|---|
| 1 | HELLO | `versions` (nonempty array of unique integers 1–255), `workerKind` (`browser` or `rdp`), `capabilities` (array of distinct strings), `credit`, `maxPayload`, `clock` |
| 2 | HELLO_ACK | `accepted` (boolean), `version`, `workerKind`, `capabilities`, `credit`, `maxPayload`, `clock` |
| 3 | REQUEST | `operation` (string), `args` (object) |
| 4 | RESPONSE | `status` (string), optional `result` (object) and optional `spool` (object) |
| 5 | EVENT | `event` (string), `data` (object) |
| 6 | CANCEL | `{}` |
| 7 | CREDIT | `frames`, `bytes` (decimal u64 strings, either may be zero) |
| 8 | ERROR | `code` (numeric ID from the table below) |
| 9 | PING | `nonce` (decimal u64 string) |
| 10 | PONG | The PING nonce echoed |
| 11 | GOODBYE | `{}` |

The Core sends HELLO first. Each endpoint advertises the maximum payload it accepts (`maxPayload`, integer 128–4096) and the initial receive credit it grants (`credit` with the CREDIT shape). Each grant applies to the opposite direction. The Core's capability list identifies offered capabilities and the worker replies with the supported subset. The worker echoes the worker kind and accepts the highest common version. For v1-only implementations, an offer containing 1 selects 1. The standalone negotiation helper can compare synthetic version sets to test future negotiation behavior. The frame encoders and decoders support envelope version 1. Otherwise the worker sends a v1 HELLO_ACK with `accepted:false` and its highest supported version, then GOODBYE and closes. No application traffic is allowed before acceptance. An incompatible **envelope** version is a framing error, independent of the versions offered inside HELLO.

For v1, `clock` is `"monotonic-ms"`. Both endpoints must use milliseconds from the same host monotonic clock origin (on Linux, CLOCK_MONOTONIC), rounded down. The worker echoes the clock or refuses the handshake. Process-relative time origins and wall clocks cannot be used.

A RESPONSE spool handle contains `id` (opaque string), `byteLength` (decimal u64 string), `sha256` (64 lowercase hex digits), `mediaType` (string) and `ownerGeneration` (decimal u64 string). The owner generation must equal the frame generation. The recipient reads by handle through the spool and verifies length and digest. Operations and spool access retain their existing trust, ownership and credential-isolation rules. A handle conveys no independent authority.

The reference codecs validate the envelope and JSON profile. The integrating endpoint validates the message schema, order, negotiated limit and credit, and applies generation checks before dispatch. Unknown kinds with OPTIONAL set are validated for envelope and JSON, debited as data frames and ignored. An unknown required kind is a fatal protocol error.

## Request lifetime and shutdown

- Core assigns nonzero request IDs in strictly increasing order within a generation. The worker keeps at most 256 requests pending. An over-capacity request gets RESPONSE `BUSY` before dispatch. An ID equal to or below the high-water mark is a fatal DUPLICATE_REQUEST. Use a stream-level ERROR (ID zero) so rejection of a duplicate cannot be mistaken for a terminal outcome for the original.
- Each accepted REQUEST has exactly one terminal RESPONSE or request-scoped protocol ERROR while the stream is viable. Application outcomes, including `CANCELLED`, `DEADLINE_EXCEEDED`, `DRAINING`, and `BUSY`, are RESPONSE statuses. Core resolves a failed stream's outstanding requests locally as `WORKER_LOST`, without affecting another worker's requests. A cancelled, expired, or lost operation may already have performed a side effect.
- Worker commits terminal outcomes and CANCEL in stream/event order. CANCEL before its REQUEST is a no-op and leaves no state. CANCEL for pending work stops it and commits one CANCELLED response. CANCEL after a committed terminal is a no-op. A completion after cancellation or expiry is dropped and counted. If Core already cancelled locally, it resolves locally at most once and drops and counts a subsequent terminal frame. Endpoints must release or discard any spool handle associated with a dropped result under the spool's ownership rules.
- The worker compares supplied monotonic time with the deadline on admission, before committing a completion, and while work is pending. At or after a nonzero deadline it stops work and commits DEADLINE_EXCEEDED itself. The Core never treats silence as success. Its response-receipt timestamp does not override a worker outcome committed before the deadline. Use zero as the time in the Core's reference tracker when tracking incoming outcomes.
- Core allocates a strictly higher generation when it replaces or rebinds a worker, with a fresh stream and handshake. IDs and credit start fresh. Advance resolves old pending requests as WORKER_LOST. Never wrap a generation or request ID. Drop and count a valid frame from an older generation before any message effect, including credit. A frame from a newer generation fails with FUTURE_GENERATION. Drop counters saturate at u64 max.
- Either peer may initiate orderly shutdown with GOODBYE. Stop sending new REQUESTs after sending or receiving GOODBYE. Allow already accepted requests and their terminal frames to drain, including CREDIT and CANCEL. New requests crossing GOODBYE get DRAINING before dispatch. The receiver replies with GOODBYE once drained if it has not already sent one. Each peer keeps reading until peer EOF and closes its write half once it has sent and received GOODBYE and sent all local terminal frames. A configured finite drain timeout forces closure and resolves pending requests as WORKER_LOST.

## Backpressure and framing failures

Maintain independent receive and send windows per direction. REQUEST, RESPONSE, EVENT and ignored optional kinds consume one frame and the entire wire size (header plus payload) in bytes. Both balances must suffice before sending. CREDIT independently adds frames and bytes with saturation at `2^64 − 1`; it never wraps. A failed debit changes neither balance. At zero or insufficient credit, wait, propagate backpressure upstream and resume after refill. The receiver charges the same amounts and replenishes credit only as capacity is freed. Sending beyond either balance is CREDIT_VIOLATION.

HELLO, HELLO_ACK, CANCEL, CREDIT, ERROR, PING, PONG and GOODBYE are credit-exempt so recovery and drain can proceed. Endpoints process exempt messages inline with bounded state, coalesce unsent credit and keep at most one outstanding PING per direction. Keep bounded send and receive queues and reserve terminal-result storage before dispatch. If a terminal cannot yet be sent, stop work at the deadline and retain its one terminal within that reservation until credit arrives or the stream closes. Withhold new grants when capacity is exhausted. Size the receive window so each already credited frame can be processed without waiting for an outbound slot. Keep reading through those frames to reach CREDIT and CANCEL. Give exempt frames priority ahead of queued data where doing so preserves causal order (for example, CANCEL follows its REQUEST). A decoder retains one header and one bounded payload and emits synchronously, so the caller controls consumption.

For a fatal protocol error, send ERROR then GOODBYE when the write half permits and close without trying to resynchronize. A decoder treats EOF with a partial header or body as TRUNCATED_FRAME. EOF exactly between frames is clean framing, but loss without orderly drain still fails outstanding requests. Framing checks run in this order: magic, envelope version, reserved flags, payload limit, required kind, then JSON after the full payload arrives. Subsequent use of a closed decoder is a local API failure.

| Code | Name | Retry without replaying a side effect |
|---:|---|---|
| 1 | BAD_MAGIC | Fresh stream only, with no replay. |
| 2 | VERSION_MISMATCH | Fresh handshake with a compatible envelope, with no replay. |
| 3 | UNKNOWN_KIND | Fresh stream using a supported kind, with no replay. |
| 4 | RESERVED_FLAGS | Fresh stream with corrected flags, with no replay. |
| 5 | PAYLOAD_TOO_LARGE | Fresh stream and a compliant message, before dispatch only. |
| 6 | TRUNCATED_FRAME | Fresh stream only, with no replay. |
| 7 | BAD_CONTROL | Correct the message, before dispatch only. |
| 8 | FIELD_RANGE | Local encoding/API rejection. Correct the value before dispatch. |
| 9 | DUPLICATE_REQUEST | No. The original may have executed. |
| 10 | FUTURE_GENERATION | Fresh handshake in the correct generation, with no replay. |
| 11 | CREDIT_VIOLATION | Fresh stream with correct accounting, with no replay. |
| 12 | BAD_HANDSHAKE | Correct the negotiation and open a fresh stream before dispatch. |

Never automatically replay a dispatched request. The same rule applies after a deadline, cancellation or worker loss.

## Public Browser Worker capability

The `public-browser` capability uses `open`, `navigate`, `observe` and `close` REQUESTs. Open reports browser settings and scoped page IDs. Navigate and observe select a page ID and supply the existing browser operation arguments. Close uses `phase:"snapshot"` followed by `phase:"dispose"`. A public snapshot has no persisted browser state. Projected JSON that exceeds the control frame uses a generation-owned result spool handle.

The worker sends `decision_required` EVENTs containing `kind`, `target`, `correlation` and `expires`. A destination target contains hostname and port. A registered-origin target contains an origin. Core evaluates its current policy and sends a `decision` REQUEST with the correlation and the policy value before expiry. The EVENT envelope has ID zero and the REQUEST has its own monotonic envelope ID. The worker binds the correlation to the parked check and generation, consumes it once, and denies on expiry, cancellation or stream loss. Destination values are validated numeric addresses or denial. Registry values are a current registration ID or a successful lookup with no registration. An unavailable registry decision fails closed.

## Mapping from the existing RDP worker protocol

This mapping describes a future migration. Application arguments, result vocabularies and credential handling retain their current semantics.

| Existing field or packet | v1 location |
|---|---|
| u32 length including kind, then 1-byte CONTROL/BINARY/SECRET kind | 36-byte header with payload-only length and message kind. No BINARY or SECRET control-frame kind. |
| `hello.type`, `version`, `buildSha256` | Core-initiated HELLO and worker HELLO_ACK. Version is negotiated. The worker build digest can be carried as HELLO_ACK `buildSha256` metadata, bound to the existing verification rules. |
| `connect.type`, `host`, `port`, `certificateSha256` | REQUEST `operation:"connect"`, remaining fields in `args`. |
| `status.type`, optional `state` | REQUEST `operation:"status"` with empty args. State is `result.state` in its response or `data.state` in an unsolicited EVENT. |
| `disconnect.type`, `shutdown.type` | REQUEST `operation:"disconnect"` with empty args. Process shutdown uses GOODBYE drain. |
| `input_pointer.type`, `action`, `x`, `y`, optional `button` or `delta` | REQUEST `operation:"input_pointer"`, remaining fields in `args`. |
| `input_key.type`, `action`, `key`, `modifiers` | REQUEST `operation:"input_key"`, remaining fields in `args`. |
| `input_text.type`, `text` | REQUEST `operation:"input_text"`, `args.text`. |
| `resize.type`, `width`, `height` | REQUEST `operation:"resize"`, dimensions in `args`. |
| `capture.type`, `format` | REQUEST `operation:"capture"`, `args.format`. |
| `frame.type`, `width`, `height`, `format`, `capturedAt`, `bytes`, `revision`, then raw BINARY pixels | Capture RESPONSE `result` carries dimensions, encoded format, capture time and revision. Worker encodes and spools the image. RESPONSE `spool.byteLength` counts encoded bytes. Pixel bytes have no inline equivalent. |
| `input_result.type`, `code`, optional `reason` | RESPONSE `status` carries DELIVERED, UNKNOWN or REJECTED, with optional `result.reason`. |
| `error.type`, string `code` from the RDP vocabulary | Existing application outcomes become RESPONSE `status` or unsolicited EVENT data. BAD_FRAME and BAD_CONTROL caused by wire errors map to numeric protocol ERROR codes according to the actual v1 violation. |
| SECRET `username`, `password`, `domain` | No mapping into v1 JSON. Migration must preserve the separate owner-only credential path and zeroization requirements. |

The legacy decoder uses a 4,096-byte control limit and separate limits for binary and secret packets. v1 uses only the control limit, which each endpoint can further lower. Generation, correlation, deadlines, cancellation, and credit are explicit in v1. Existing RDP connections continue to use their current framing until migration.
