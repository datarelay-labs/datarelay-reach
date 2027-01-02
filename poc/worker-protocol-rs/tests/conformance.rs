mod support;

use serde_json::{json, Value};
use std::{collections::HashSet, fs, path::Path};
use support::{encode, u64_field, unhex};
use worker_protocol::{
    negotiate, CreditWindow, Disposition, ErrorCode, Frame, FrameDecoder, Kind, RequestTracker,
    HEADER_BYTES, MAX_IN_FLIGHT, MAX_PAYLOAD,
};

fn vectors() -> Vec<Value> {
    let directory = Path::new(env!("CARGO_MANIFEST_DIR")).join("../worker-protocol/vectors");
    fs::read_dir(directory)
        .unwrap()
        .map(|entry| entry.unwrap().path())
        .filter(|path| path.extension().is_some_and(|ext| ext == "json"))
        .flat_map(|path| serde_json::from_slice::<Vec<Value>>(&fs::read(path).unwrap()).unwrap())
        .collect()
}

fn frame_json(frame: Frame) -> Value {
    let h = frame.header;
    json!({
        "version": h.version, "kind": h.kind, "flags": h.flags,
        "id": h.id.to_string(), "generation": h.generation.to_string(),
        "deadline": h.deadline.to_string(), "payload": frame.payload,
    })
}

fn decode<'a>(
    chunks: impl IntoIterator<Item = &'a [u8]>,
    limit: usize,
) -> Result<Value, ErrorCode> {
    let mut frames = Vec::new();
    let mut decoder = FrameDecoder::new(limit)?;
    for chunk in chunks {
        decoder.feed(chunk, |frame, _| frames.push(frame_json(frame)))?;
    }
    decoder.finish()?;
    Ok(json!(frames))
}

fn check(name: &str, result: Result<Value, ErrorCode>, expected: &Value, error: &Value) {
    if let Some(error) = error.as_str() {
        assert_eq!(format!("{:?}", result.unwrap_err()), error, "{name}");
    } else {
        assert_eq!(
            &result.unwrap_or_else(|err| panic!("{name}: {err:?}")),
            expected,
            "{name}"
        );
    }
}

fn status(disposition: Disposition) -> Value {
    json!(match disposition {
        Disposition::Stale => "STALE",
        Disposition::DeadlineExceeded => "DEADLINE_EXCEEDED",
        Disposition::Draining => "DRAINING",
        Disposition::Busy => "BUSY",
        Disposition::Dispatch => "DISPATCH",
        Disposition::Cancelled => "CANCELLED",
        Disposition::Noop => "NOOP",
        Disposition::Late => "LATE",
        Disposition::Complete => "COMPLETE",
    })
}

fn strings(values: impl IntoIterator<Item = u64>) -> Value {
    json!(values
        .into_iter()
        .map(|id| id.to_string())
        .collect::<Vec<_>>())
}

fn run_step(
    tracker: &mut RequestTracker,
    credit: &mut CreditWindow,
    decoder: &mut FrameDecoder,
    step: &Value,
) -> Result<Value, ErrorCode> {
    let arg = |index: usize| u64_field(&step["args"][index]).unwrap();
    let result = match step["op"].as_str().unwrap() {
        "request" => status(tracker.request(arg(0), arg(1), arg(2), arg(3))?),
        "cancel" => status(tracker.cancel(arg(0), arg(1))?),
        "complete" => status(tracker.complete(arg(0), arg(1), arg(2))?),
        "feed_response" => {
            let mut dispositions = Vec::new();
            let bytes = unhex(step["args"][0].as_str().unwrap());
            decoder.feed(&bytes, |frame, _| {
                let header = frame.header;
                assert_eq!(header.kind, Kind::Response as u8);
                dispositions.push(
                    tracker
                        .complete(header.generation, header.id, 0)
                        .map(status),
                );
            })?;
            json!(dispositions.into_iter().collect::<Result<Vec<_>, _>>()?)
        }
        "generation" => json!(tracker.accept_generation(arg(0))?),
        "expire" => strings(tracker.expire(arg(0))),
        "goodbye" => {
            tracker.goodbye();
            Value::Null
        }
        "lost" => strings(tracker.lost()),
        "advance" => strings(tracker.advance(arg(0))?),
        "counters" => {
            let (stale, late) = tracker.counters();
            strings([stale, late])
        }
        "drained" => json!(tracker.drained()),
        "grant" => {
            credit.grant(arg(0), arg(1));
            Value::Null
        }
        "take" => json!(credit.take(arg(0))),
        "balance" => {
            let (frames, bytes) = credit.available();
            strings([frames, bytes])
        }
        "negotiate" => {
            let offers = serde_json::from_value::<Vec<u8>>(step["args"][0].clone())
                .map_err(|_| ErrorCode::BAD_HANDSHAKE)?;
            let supported = if let Some(versions) = step["args"].get(1) {
                serde_json::from_value::<Vec<u8>>(versions.clone())
                    .map_err(|_| ErrorCode::BAD_HANDSHAKE)?
            } else {
                vec![1]
            };
            let (accepted, version) = negotiate(&offers, &supported)?;
            json!({"accepted": accepted, "version": version})
        }
        op => panic!("unknown sequence operation {op}"),
    };
    Ok(result)
}

#[test]
fn shared_conformance_vectors() {
    let vectors = vectors();
    assert!(vectors.len() >= 80);
    let mut names = HashSet::new();
    for vector in &vectors {
        let name = vector["name"].as_str().unwrap();
        assert!(names.insert(name), "duplicate vector name {name}");
        match vector["kind"].as_str().unwrap() {
            "encode" => check(
                name,
                encode(vector).map(|hex| json!(hex)),
                &vector["hex"],
                &vector["error"],
            ),
            "decode" => {
                let bytes = unhex(vector["hex"].as_str().unwrap());
                let limit = vector["limit"].as_u64().map_or(MAX_PAYLOAD, |n| n as usize);
                check(
                    name,
                    decode([bytes.as_slice()], limit),
                    &vector["expected"],
                    &vector["error"],
                );
            }
            "sequence" => {
                let mut tracker = RequestTracker::new(1);
                let mut credit = CreditWindow::default();
                let mut decoder = FrameDecoder::default();
                for step in vector["steps"].as_array().unwrap() {
                    let label = format!("{name}: {}", step["op"]);
                    check(
                        &label,
                        run_step(&mut tracker, &mut credit, &mut decoder, step),
                        &step["expected"],
                        &step["error"],
                    );
                }
                decoder.finish().unwrap();
            }
            kind => panic!("{name}: unknown vector kind {kind}"),
        }
    }
}

fn sample(name: &str) -> (Vec<u8>, Value) {
    let vector = vectors().into_iter().find(|v| v["name"] == name).unwrap();
    (
        unhex(vector["hex"].as_str().unwrap()),
        vector["expected"].clone(),
    )
}

const STREAM_SAMPLE: &str = "decode coalesced optional frame between known frames";

#[test]
fn every_split_point_and_one_byte_at_a_time() {
    let (bytes, expected) = sample(STREAM_SAMPLE);
    for index in 0..=bytes.len() {
        let (first, second) = bytes.split_at(index);
        assert_eq!(decode([first, second], MAX_PAYLOAD).unwrap(), expected);
    }
    assert_eq!(decode(bytes.chunks(1), MAX_PAYLOAD).unwrap(), expected);
}

#[test]
fn seeded_random_chunking_with_maximum_payload() {
    let (bytes, expected) = sample(STREAM_SAMPLE);
    let (large, large_frame) = sample("decode maximum control length");
    let stream = [bytes.as_slice(), &large, &bytes].concat();
    let expected = json!([
        expected.as_array().unwrap().as_slice(),
        large_frame.as_array().unwrap().as_slice(),
        expected.as_array().unwrap().as_slice(),
    ]
    .concat());
    let mut seed = 49u32;
    for _ in 0..64 {
        let mut offset = 0;
        let chunks = std::iter::from_fn(|| {
            if offset == stream.len() {
                return None;
            }
            seed = seed.wrapping_mul(1664525).wrapping_add(1013904223);
            let next = stream.len().min(offset + ((seed >> 24) as usize) + 1);
            let chunk = &stream[offset..next];
            offset = next;
            Some(chunk)
        });
        assert_eq!(decode(chunks, MAX_PAYLOAD).unwrap(), expected);
    }
}

#[test]
fn oversized_length_flood_retains_only_header() {
    let (header, _) = sample("payload length u32 maximum");
    let flood = header.repeat(4096);
    for _ in 0..64 {
        let mut decoder = FrameDecoder::default();
        decoder
            .feed(&flood[..HEADER_BYTES - 1], |_, _| panic!())
            .unwrap();
        assert_eq!(decoder.retained_bytes(), HEADER_BYTES);
        assert_eq!(
            decoder.feed(&flood[HEADER_BYTES - 1..], |_, _| panic!()),
            Err(ErrorCode::PAYLOAD_TOO_LARGE)
        );
        assert_eq!(decoder.retained_bytes(), HEADER_BYTES);
        assert_eq!(
            decoder.feed(&flood, |_, _| panic!()),
            Err(ErrorCode::DECODER_CLOSED)
        );
    }
    let (large, _) = sample("decode maximum control length");
    let mut decoder = FrameDecoder::default();
    decoder
        .feed(&large[..HEADER_BYTES], |_, _| panic!())
        .unwrap();
    assert_eq!(decoder.retained_bytes(), HEADER_BYTES + MAX_PAYLOAD);
    assert_eq!(decoder.finish(), Err(ErrorCode::TRUNCATED_FRAME));
    assert_eq!(decoder.retained_bytes(), HEADER_BYTES);
}

#[test]
fn optional_frames_expose_accounting_metadata_without_emitting_a_message() {
    use std::cell::RefCell;
    let (bytes, _) = sample(STREAM_SAMPLE);
    let accounting = RefCell::new(Vec::new());
    let mut decoder = FrameDecoder::default();
    decoder
        .feed_with_skip(
            &bytes,
            |frame, size| accounting.borrow_mut().push((frame.header.kind, size)),
            |header, size| accounting.borrow_mut().push((header.kind, size)),
        )
        .unwrap();
    decoder.finish().unwrap();
    assert_eq!(
        accounting.into_inner(),
        [(Kind::Ping as u8, 49), (90, 38), (Kind::Pong as u8, 49)]
    );
}

#[test]
fn request_tracker_caps_pending_state_and_admits_again_after_completion() {
    let mut tracker = RequestTracker::new(1);
    let bound = MAX_IN_FLIGHT as u64;
    for id in 1..=bound {
        assert_eq!(tracker.request(1, id, 0, 0), Ok(Disposition::Dispatch));
    }
    assert_eq!(tracker.request(1, bound + 1, 0, 0), Ok(Disposition::Busy));
    assert_eq!(tracker.complete(1, 1, 0), Ok(Disposition::Complete));
    assert_eq!(
        tracker.request(1, bound + 2, 0, 0),
        Ok(Disposition::Dispatch)
    );
    assert_eq!(tracker.lost().len(), MAX_IN_FLIGHT);
}

#[test]
fn typed_payload_vectors() {
    use worker_protocol::typed_payload;
    for (wire, expected) in [
        (
            r#"{"schema":"fixture","version":1,"body":{}}"#,
            Ok(json!({})),
        ),
        (
            r#"{"schema":"fixture","version":2,"body":{}}"#,
            Err(ErrorCode::VERSION_MISMATCH),
        ),
        (
            r#"{"schema":"other","version":1,"body":{}}"#,
            Err(ErrorCode::VERSION_MISMATCH),
        ),
        (
            r#"{"schema":"fixture","version":1,"body":[]}"#,
            Err(ErrorCode::BAD_CONTROL),
        ),
    ] {
        assert_eq!(typed_payload(wire.as_bytes(), "fixture", 1), expected);
    }
}
