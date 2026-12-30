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
| 6 | CANCEL | `{}` for cancellation. Browser only, `{"reason":"HUMAN_CONTROL"}` requests a stop after the current input. The worker returns the operation result and forgets the signal with the request ID. |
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
- Worker commits terminal outcomes and CANCEL in stream/event order. CANCEL before its REQUEST is a no-op and leaves no state. An empty CANCEL for pending work stops it and commits one CANCELLED response. CANCEL after a committed terminal is a no-op. A completion after cancellation or expiry is dropped and counted. If Core already cancelled locally, it resolves locally at most once and drops and counts a subsequent terminal frame. Endpoints must release or discard any spool handle associated with a dropped result under the spool's ownership rules.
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

### Registered site in a Browser Worker (A1-2c)

A worker that serves one registered site uses the same wire and these additional operations and events. They change no authentication, authorization or credential-isolation policy; each keeps today's check and moves where it runs.

| Name | Direction | Meaning |
|---|---|---|
| `allocate` REQUEST | Core to worker | Creates the worker's private directory and reports it by the existing `profile` EVENT, so the Core can stage a saved state before `open`. `open` creates it when `allocate` was not sent. |
| `open` REQUEST with `kind:"registered"` | Core to worker | Arguments `origin`, `pin`, optional `connectAddress`, `nativeCertificateException`, `headless`, `locale`, `timezoneId`, `loginTtlMs`, `sessionTtlMs` (or null) and optional `restore` (a result-spool handle for a state the Core staged: generation-bound, digest-checked, read once and deleted). The reply carries `viewer.socket` (a file name inside the worker's directory, an owner-only Unix socket serving the viewer driver), `pageIds` (empty until the AI has the browser) and `restore:{outcome,reason?}` when a state was given. A restored session needs no sign-in and the AI already has the page. The worker owns no idle timer; the Core does. |
| `open` argument `proxy` | Core to worker | Optional `{port,username,password}` (exact keys; port 1 to 65535; text without control characters or colon). When present the worker starts no proxy: Chromium uses `http://127.0.0.1:<port>` with these credentials, destinations are decided by the Core's proxy, and the worker asks that proxy `GET /isoc/denied/<host>:<port>` (Basic credentials) whether a failed request was just refused. An unanswered or failed question means "not denied". Invalid `proxy` arguments are `INVALID_INPUT`. |
| `site_destination` decision | worker to Core, then `decision` REQUEST | The address for a resource of the site's page. The target is a hostname; the value is a numeric address or null. A page of a registered site never reaches an address the Core did not decide. |
| `hand_back_requested` EVENT | worker to Core | The person asked to return control. The worker waits up to 120 s for the Core's verdict and gives the AI nothing meanwhile. |
| `return_control` REQUEST | Core to worker | After verifying the session, the Core asks the worker to do the return (readiness proof included). Refused unless a hand-back is waiting. |
| `hand_back_verdict` REQUEST | Core to worker | `granted:true` or `false` for the waiting hand-back. A refusal answers the person's request with 409 and leaves the AI without a page. |
| `reauthenticate` REQUEST | Core to worker | Registered site only, when the AI asked the person to take over its signed-in browser (`site_request_control`). The same browser, page and sign-in stay; the AI has no page (`pageIds` is empty, page operations answer `AUTH_REQUIRED`) and the worker serves a new `viewer.sock` for one lease, which the Core attaches to a viewer link. The person returns control through the same `hand_back_requested`, `return_control`, `hand_back_verdict` exchange as a first sign-in. Answers `{status:"OK", viewer:{socket:"viewer.sock"}}`; `BUSY` when a browser action is still running or the person already has the browser (nothing changed); `INVALID_STATE` for a public worker or an ended binding. |
| `pages` REQUEST | Core to worker | The page IDs the AI may use now. |
| `close` `phase:"snapshot"` | Core to worker | For a registered site returns `state` (cookies and localStorage scoped to the site, null when not capturable), `storage` usage counts and `sessionExpiresAt` (a number or null). A large state travels by the result spool. |
| `close` `phase:"dispose"` with `preserve` | Core to worker | `preserve:true` keeps the site's sign-in (a shared session); `false` signs out through the tunnel before disposal. |
| `download` EVENT | worker to Core | `{sequence, phase}` for every download the browser starts, whatever call caused it: `started`, then `ready` with the artifact `id`, or `failed` with a `status` (`DOWNLOAD_FAILED`, `DOWNLOAD_CANCELED`, `FILE_LIMIT`). The Core takes a `ready` file over by `artifact_export` and `artifact_drop`, also when no call waits for it any more, and tells the calls of the Work how many are under way and what failed. |
| `capture`, `preview`, `artifact_list`, `file_put` REQUESTs | Core to worker | `artifact_list` and `file_put`: registered site only (a public worker answers `ROUTE_UNAVAILABLE`); `capture` and `preview`: every worker. Same page-ID selection and results as the page operations, run on the worker's own artifact store, so capture authorization, scope checks, quotas and the AI-phase check are the existing ones. A `preview` image and any byte field travel as base64 text (`image_base64`) inside the result, which uses the result spool when it exceeds the frame. `file_put` takes its input either inline or as `inputSpool`, a Core-staged JSON handle (generation-bound, digest-checked, read once and deleted); both together are `INVALID_INPUT`. |
| `read_artifact` REQUEST `{id, offset?}` | Core to worker | Reads one stored artifact range by its server-generated ID through the existing store read (verification, expiry and delivery bookkeeping unchanged) and returns `{body:{status,data:{metadata,bytes_base64,range_start}}}`. A malformed ID is `INVALID_INPUT` before the store is reached. Chunks are at most 512 KiB, so a reply fits the result spool. |
| `artifact_export` REQUEST `{id}` | Core to worker | Authorizes and finds the artifact like `read_artifact` but records no delivery. Publishes its bytes (a capture) or a copy of its spool file as a file in the worker's private directory and answers `{body:{status:"OK",data:{metadata,export:{id,sha256,byteLength,mediaType:"application/octet-stream",ownerGeneration}}}}`; at most 320 MiB. The Core opens the file once with the spool checks, verifies length and digest, and deletes it. A malformed ID is `INVALID_INPUT`, an unknown or expired one `NOT_OBSERVED`, an export failure `ARTIFACT_UNAVAILABLE`. |
| `artifact_drop` REQUEST `{id}` | Core to worker | Removes the artifact from the worker's store once the Core's store holds it; `NOT_OBSERVED` when it is not there. |
| `artifact_import` REQUEST `{description:{name,mime_type,bytes,sha256}, import:handle}` | Core to worker | Registered site only. The Core lends a file: `handle` is `{id,sha256,byteLength,mediaType:"application/octet-stream",ownerGeneration}` for a private regular file the Core wrote in the worker's directory. The worker checks the handle and the description state the same file, imports it as an `upload` (digest and length verified while it takes the file; the staged file is consumed on every outcome) and answers `{status, data:{metadata}}` with its own record of the upload. `AUTH_REQUIRED` without an authenticated session, `INVALID_INPUT` for a bad handle or description, `FILE_HASH_MISMATCH`, `DOWNLOAD_FAILED` (length), `ROUTE_UNAVAILABLE` on a public worker. |

## RDP worker mapping

Core sends HELLO on the private Unix stream with `workerKind:"rdp"`, `versions:[1]`, `capabilities:["rdp-control"]`, `clock:"monotonic-ms"`, `credit` and `maxPayload`. HELLO_ACK carries these negotiated fields as specified above, using `accepted` and `version`, plus `buildSha256` for the running executable. Core checks that digest against the configured pin, which it also checks before spawning. Credit applies to control v1 traffic. Core assigns the stream generation, increasing it with each replacement, and supplies the request ID and monotonic deadline. A reply echoes the request ID. Events use ID zero.

| Existing operation or reply | v1 fields |
|---|---|
| `connect` | REQUEST `operation:"connect"`, `args:{host,port,certificateSha256}`. Endpoint verification success is RESPONSE `status:"OK", result:{state:"auth_required"}`. Failure uses the existing fixed code in `status`. |
| `status` | REQUEST `operation:"status", args:{}`. RESPONSE `status:"OK", result:{state}`. States are `idle`, `auth_required`, `authenticating`, `active`, and `disconnected`. |
| `disconnect` | REQUEST `operation:"disconnect", args:{}`. RESPONSE `status:"OK", result:{state:"disconnected"}`. An interrupted connect or authentication completes separately with `CANCELLED`. |
| `shutdown` | GOODBYE `{}`. Already accepted work completes or is cancelled before the peer closes its write half. |
| `input_pointer` | REQUEST `operation:"input_pointer"`, `args:{action,x,y,controller}` with `desktop_size:[width,height]` required for AI input (a mismatch returns `REJECTED` with reason `REVISION_CHANGED`), `button` for button actions or `delta` for wheel. |
| `input_key` | REQUEST `operation:"input_key", args:{action,key,modifiers,controller}`. |
| `input_text` | REQUEST `operation:"input_text", args:{text,controller}`. Core divides up to 10,000 Unicode code points per action or batch into requests of up to 512 Unicode code points. No control characters. The worker paces writes at eight code points per 40 ms, keeping grapheme clusters together. |
| `set_controller` | REQUEST `args:{owner,epoch}`. Each session starts at `{owner:"ai",epoch:0}`. An input carries an identical `controller:{owner,epoch}` stamp. An ownership change must alternate `ai` and `human` and increment the epoch by one. The worker releases held keys and buttons before acknowledging `status:"OK"` with no body and before admitting the next owner’s input. Core removes unsent old-owner requests and settles unresolved input as `UNKNOWN`. Missing or stale stamps return `REJECTED/NOT_CONTROLLER`. |
| `input_result` | RESPONSE `status:"DELIVERED"`, `"UNKNOWN"` or `"REJECTED"`. An interrupted text can carry `UNKNOWN` with `result.typed`, the confirmed prefix in this request. Only `REJECTED` carries `result:{reason}` with the existing `NOT_READY`, `NOT_CONTROLLER`, `OUT_OF_BOUNDS` or `UNSUPPORTED` vocabulary. A delivered result records a completed RDP transport write. Verifying the Windows effect requires readback. A queued write, a stream failure or a lost response supplies no evidence of delivery or replay safety. |
| `resize` | REQUEST `args:{width,height}`. Width must be even and 640–3840. Height must be 480–2160. Invalid dimensions return `BAD_CONTROL`. A closed or unavailable Display Control channel, reactivation, or a retry less than one second after the last dispatch returns `NOT_READY`. `status:"OK"` with no body means the Display Control request was written. Actual dimensions and revision come from the next framebuffer after server reactivation. |
| `capture` and `frame` | REQUEST `args:{format:"png",revision?,since_revision?,damage_only?}`. An exact revision must match the current framebuffer. `since_revision` is mutually exclusive with `revision` and accepts 0 through 2⁵³. Equality returns only `{status:"NOT_MODIFIED"}` and creates no spool file. A future revision returns `NOT_READY`. On change the worker unions the last 64 revisions of retained damage, using the full framebuffer when history is insufficient or crosses a resize. `status:"OK"` carries `result:{width,height,format:"png",capturedAt,revision,damage:{x,y,width,height}}`. The timestamp is UTC with milliseconds. The PNG covers the desktop by default. `damage_only:true` crops the PNG and adds `region:{x,y,width,height}` in desktop coordinates. Top-level width and height always describe the actual desktop. |
| `capture` with `format:"working"` | A picture to look at while working and never evidence: a PNG while that takes at most one bit for a pixel, otherwise a JPEG (quality 80, full colour resolution). `result.format` and the handle's `mediaType` say which. The Core refuses a JPEG for any request that asked for `png`, and never stores a working picture. |
| `settle` | REQUEST `args:{since_revision?,change_ms,quiet_ms,max_ms}` (each at most 10,000). Answers when the desktop has changed after `since_revision` and nothing new was drawn for `quiet_ms` (`state:"changed"`), when `change_ms` passed without a change (`unchanged`), or after `max_ms` (`still_changing`): `result:{state,revision,painted,waited_ms}`, and with a change also `damage`, `first_ms` (until the first of it was seen) and `still_ms` (since the last of it). `painted` is the last revision that drew anything. A change of at most 4 by 64 pixels may be a caret: something larger is waited for until `change_ms`, and then it is told as `changed` with its damage. Inputs, captures and a hand-over of control are served meanwhile. One at a time; another gets `BUSY`. A CANCEL ends it with `CANCELLED`. |
| Capture spool | The same RESPONSE carries `spool:{id,byteLength,sha256,mediaType,ownerGeneration}`. The ID is the 16-digit lowercase hexadecimal request ID. `byteLength` is the encoded file size as a decimal string, `sha256` is the worker's lowercase PNG digest, `mediaType` is `image/png`, and `ownerGeneration` is the envelope generation as a decimal string. |
| Session state and failure after Native Login | EVENT `event:"status", data:{state}` reports `authenticating` and `active`. EVENT `event:"error", data:{code}` reports an asynchronous authentication or session failure. Fixed authentication outcomes are `AUTH_FAILED`, `ACCOUNT_LOCKED`, `ACCOUNT_DISABLED`, `PASSWORD_EXPIRED`, `ACCOUNT_RESTRICTED`, `SESSION_LIMIT`, `DISCONNECTED_BY_SERVER`, `CANCELLED`, `CONNECT_TIMEOUT`, `CONNECT_FAILED`, `CERTIFICATE_MISMATCH`, `PROTOCOL_REJECTED` and `NOT_IMPLEMENTED` where applicable. Node retains the existing `AUTH_REQUIRED`, `ACTIVE` and one-use submission outcomes. |
| Application refusal and protocol faults | Application refusals use RESPONSE `status` or asynchronous EVENT `data.code`. Fatal v1 framing failures send the numeric ERROR and GOODBYE. Core surfaces the existing `BAD_FRAME` or `BAD_HELLO` vocabulary for those failures. |

The Native Login form still supplies one credential record on the private worker stream after a successful endpoint verification. This dedicated C38 record consists of a big-endian u32 length counting the kind byte plus body, kind byte 3, and the UTF-8 object with exactly `username` (1–256 bytes), `password` (1–512 bytes), and `domain` (0–255 bytes). The entire record is at most 2,048 bytes. The worker binds it to the parked target on the current stream and consumes the target once. It enters the existing zeroizing credential parser directly and is outside the v1 JSON codec, request IDs and credit. A malformed or out-of-state record terminates the credential path with `BAD_FRAME`. A fresh login requires fresh human entry through Native Login.

Core creates a mode-0700 `frames` directory beside the per-worker socket. The worker writes mode-0600 temporary files and renames completed PNGs to their handle IDs. Each worker admits one encoder at a time and reserves up to 40 MiB for its next capture. It returns `BUSY` when the encoder is occupied, resident memory reaches 256 MiB, or spool reservation would exceed eight files or 80 MiB total. The trusted artifact consumer checks size and SHA-256 on the encoded file before use and releases it. The worker deletes its remaining files on GOODBYE or exit. Core waits for child exit before removing its directory, including partial files. A restarted Core sweeps private directories whose recorded parent process identity is no longer live. The Linux worker sets its parent-death signal before opening the control socket. Every replacement receives a fresh spool directory and rejects handles from older generations. Frame pixels stay inside the IronRDP process. The Node control path carries metadata and handles, and the artifact path delivers the verified encoded original.

MS-5 keeps the C38 one-use credential lifetime. After authentication no Worker-owned credential buffer is available for reconnect. A lost active RDP transport ends the session with `DISCONNECTED_BY_SERVER` and a new connection uses fresh human Native Login.

### Optional typed argument v1

The v1 frame and legacy operations are unchanged. Only mutually supported operations may
use a typed argument with exactly schema (agreed string), version (positive integer) and
body (object). Validate with worker_protocol::typed_payload before operation-specific
decoding. Unknown schema/version fails closed without fallback or replay. The outer
frame limit still applies. The fixture schema confers no Native capability.
