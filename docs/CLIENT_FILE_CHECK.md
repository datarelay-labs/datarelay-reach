# DataRelay Reach — Original file delivery — Rev20

Reuse the existing Web MCP delivery contract and compatible materializer/code where justified under O-08; do not duplicate solved file-delivery functionality or force an incompatible dependency. The Browser MCP must qualify its own differences with real ChatGPT and Claude. Current code uses artifact_fetch, artifact_view, artifact_list, file_put and browser_act_ref upload; discover exact current schema. No preview-only or manual Base64 PASS.

| Check | Required evidence |
|---|---|
| D1 | Fetch a multi-chunk original (e.g. ≥1.2 MiB); verify offset, chunk hash, whole hash, completion/continuation and structuredContent in each client. |
| D2 | Check distinct local chunk names or reliable matching by hash; no overwriting another chunk. |
| D3 | Opaque partial payload accepted as file bytes; complete small file retains actual MIME. |
| D4 | Native download, materialize using tools/materialize_artifact.py, original size/SHA-256; capture and use original PNG in actual Office report, verify with tools/verify_client_png.py and visual rendering. |
| D5 | Stage B authorized upload: file_put ordered chunks within advertised size, fresh upload ID, name/MIME/total/hash, native chooser/drop via supported browser action, app acceptance and available readback. |
| D6 | Correct site-scoped retrieval and continuation in multi-site workspace; fetch needed evidence before site closes. |
| D7 | Capture PNG at QHD and UHD of a dense DP page: record byte size against the 8 MiB artifact limit and the client's own file size limit; no silent truncation. |

Record exact candidate, client, source, actual bytes/hash, largest successful size, count and timing, failures and limits. Stage A download/capture/report; B upload. Existing artifact ownership/expiry/cleanup remain. Actual real-client result must be independently observed; no blanket PASS.
