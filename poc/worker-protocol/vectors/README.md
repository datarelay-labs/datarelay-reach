# Worker protocol conformance vectors

Each JSON file contains an array of named cases. Keep names unique across files. Both test suites read every JSON file here.

- `encode` supplies a numeric `version`, `kind` and `flags` in `header`, with decimal strings for `id`, `generation` and `deadline`. `payloadHex` holds the exact serialized JSON bytes. Supply expected wire `hex` or an `error` code name. Build expected bytes from the wire specification independently of either codec.
- `decode` supplies wire `hex`, optionally a negotiated `limit`, and either an `expected` array of emitted frames (header fields plus parsed `payload`) or an `error`. End-of-input is part of each case.
- `sequence` supplies a `machine` (`tracker`, `credit` or `negotiation`) and ordered `steps`, each with `op`, positional `args` and an `expected` value or `error`. Trackers start at generation 1. Credits start at zero. u64 arguments and results use decimal strings. An expected API rejection has no transport side effect in the test harness. A tracker step can feed part or all of a RESPONSE using the `feed_response` operation with one hex argument. It returns the dispositions for frames emitted by that chunk.

For a new operation in a sequence, add its adapter in both runners. Run both suites and the byte cross-check from the checkout root.
