# Dev MCP file delivery check for ChatGPT and Claude (delta only)

The ISOC Web MCP already verified original-file ingestion in actual ChatGPT and Claude: bytes saved from MCP resources, chunk assembly, DOCX/PPTX embedding with matching media hashes, completion flags, re-authentication (isoc-labs/isoc-authenticated-web-mcp Issue #4, production 1703be9). Do not repeat that research or those tests here. This service reuses that contract and its verified materializer; only what differs is checked below.

## What is reused and what differs

| Item | Source | Status here |
| --- | --- | --- |
| Response contract of a chunk: `status`, `content_kind`, `offset_unit`, `total_bytes`, `sha256`, `revision`, `offset`, `chunk_bytes`, `chunk_sha256`, `next_offset`, `truncated`, `payload_kind`, `payload_complete`, `is_final_chunk`, deprecated `transfer_complete`, `chunk_limit_bytes`, `payload_filename`, `continuation`, `resource_uri`, as MCP `structuredContent` and as the existing text block | Web MCP `files.rs` | `artifact_fetch` returns it additively; legacy keys `bytes`, `offset`, `length`, `next_offset`, `complete` are unchanged |
| A partial payload is an opaque `application/octet-stream` resource, a whole file keeps its type | Web MCP | applied to chunks of `artifact_fetch` and `resources/read?offset=N` |
| Chunk assembly and verification | Web MCP `scripts/materialize-file.py` | `tools/materialize_artifact.py`, same checks; identity is `resource_uri`, `filename`, `mime_type`, `total_bytes`, `sha256`, `revision` |
| Embedded media check for DOCX/PPTX | `tools/verify_client_png.py` | unchanged |
| Download from a browser, not an HTTP fetch; artifact creation by `browser_act_ref`, `browser_capture`; `site_id` scoping in workspace mode; 64 MiB limit | Browser MCP only | check D4, D6 |
| Upload from the client with `file_put` and `browser_act_ref` `kind: "upload"` | Browser MCP only | check D5 |

Synthetic evidence (not real clients): the new contract, the structured copy qualified per site, and the materializer fed with real `artifact_fetch` output (3 chunks, random local chunk names, byte-equal result).

## Delta checks

Run once in ChatGPT and once in Claude with a fresh connection each. Use a dev MCP URL and an approved web application that offers a known public file and accepts uploads to a disposable destination. Record the dev revision, target, date and client surface.

- **D1 Contract seen by the client.** Fetch one original of at least 1.2 MiB with `artifact_fetch`. Record whether `structuredContent` and the flags reach the model for each chunk: `payload_complete` false throughout, `is_final_chunk` true only on the last, `continuation` null at the end.
- **D2 Local chunk names.** Record the local file name each client gives every chunk. The resource URI ends in `<id>?offset=N`, not in a payload filename as on the Web MCP. If two chunks of one artifact receive the same name, record it; the fix then is the Web MCP's named URI, not new design. Matching is by `chunk_sha256` either way.
- **D3 Opaque chunks.** Record that each client accepts a chunk of a PNG labelled `application/octet-stream` as file bytes, and that a whole small file keeps its type.
- **D4 Download through the browser.** Activate the app's download control, then `artifact_list` and `artifact_fetch`. Materialize with `tools/materialize_artifact.py` in the client's environment and compare size and SHA-256 with the app's known file. Make a viewport capture, deliver it the same way and check the embedded media hash with `tools/verify_client_png.py` for a DOCX or PPTX the client creates.
- **D5 Upload from the client.** Compute size and SHA-256 of the client-created document. Send it with `file_put` using a fresh UUID `upload_id`, repeating name, MIME type, `total_bytes` and `sha256`, ordered `data_base64` chunks of at most 512 KiB decoded from offset 0, and `next_offset`. Use the final artifact `id` in `browser_act_ref` `kind: "upload"` with `file_ids` and the current reference. Record largest successful size, chunk count, elapsed time, acceptance by the app and, if it offers readback, the returned hash.
- **D6 Multi-site.** With two sites, fetch an artifact with its `site_id` and check that `resource_uri` and `continuation` carry that site.

Record a preview-only result or manual base64 transfer as incomplete. Record the last completed step and the exact blocker when a client cannot finish. Real-client results stay NOT RUN until run.
