//! Replays the scenarios that `contract/gen_artifact_vectors.mjs` recorded from the Node store
//! (fake clock, real spool directory) and requires the Rust store to answer every operation the same way.

use std::cell::Cell;
use std::collections::HashMap;
use std::fs;
use std::path::{Path, PathBuf};
use std::rc::Rc;
use std::sync::Arc;

use base64::engine::general_purpose::STANDARD;
use base64::Engine;
use reach_artifact::{
    ArtifactStore, AttachOutcome, Capture, Env, Limits, OriginalDownload, Payload, ReadOptions,
    ReadOutcome, Reply, SharedUsage, Spool, StoreConfig, Ticket,
};
use serde_json::{json, Map, Value};
use sha2::{Digest, Sha256};

/// Expanded content with its SHA-256, so repeated chunks of a large file hash once.
type Content = (Rc<Vec<u8>>, String);

const START: i64 = 1_700_000_000_000;
const FIXED_PREFIX: &str = "aaaaaaaa-0000-4000-8000-";

struct Clock {
    now: Cell<i64>,
    authenticated: Cell<bool>,
    next_id: Cell<u64>,
}

struct TestEnv(Rc<Clock>);

impl Env for TestEnv {
    fn now_ms(&self) -> i64 {
        self.0.now.get()
    }

    fn new_id(&self) -> String {
        let n = self.0.next_id.get() + 1;
        self.0.next_id.set(n);
        format!("bbbbbbbb-1111-4111-9111-{n:012x}")
    }

    fn authenticated(&self) -> bool {
        self.0.authenticated.get()
    }
}

fn uuid(n: u64) -> String {
    format!("{FIXED_PREFIX}{n:012x}")
}

fn hex(bytes: &[u8]) -> String {
    Sha256::digest(bytes)
        .iter()
        .map(|b| format!("{b:02x}"))
        .collect()
}

fn png(width: u32, height: u32, size: usize) -> Vec<u8> {
    let mut out = vec![0u8; size.max(33)];
    out[..8].copy_from_slice(&[137, 80, 78, 71, 13, 10, 26, 10]);
    out[8..12].copy_from_slice(&13u32.to_be_bytes());
    out[12..16].copy_from_slice(b"IHDR");
    out[16..20].copy_from_slice(&width.to_be_bytes());
    out[20..24].copy_from_slice(&height.to_be_bytes());
    out
}

fn expand(value: &Value) -> Vec<u8> {
    let text = value["s"].as_str().expect("content text").as_bytes();
    text.repeat(value["n"].as_u64().expect("content repeat") as usize)
}

fn bytes_value(bytes: &[u8]) -> Value {
    if bytes.len() <= 64 {
        json!({ "$bytes": bytes.iter().map(|b| *b as char).collect::<String>() })
    } else {
        json!({ "$len": bytes.len(), "$sha256": hex(bytes) })
    }
}

fn reply_value(reply: &Reply) -> Value {
    let mut out = Map::new();
    out.insert("status".into(), json!(reply.status));
    if let Some(data) = &reply.data {
        out.insert("data".into(), data.clone());
    }
    Value::Object(out)
}

fn mask_spool(value: &mut Value, directory: &str) {
    match value {
        Value::String(text) => {
            if let Some(rest) = text.strip_prefix(directory) {
                *text = format!("$SPOOL{rest}");
            }
        }
        Value::Array(items) => items
            .iter_mut()
            .for_each(|item| mask_spool(item, directory)),
        Value::Object(map) => map
            .values_mut()
            .for_each(|item| mask_spool(item, directory)),
        _ => {}
    }
}

fn is_id_at(text: &[u8], at: usize) -> bool {
    const SHAPE: [usize; 5] = [8, 4, 4, 4, 12];
    let mut position = at;
    for (index, length) in SHAPE.iter().enumerate() {
        if index > 0 {
            if text.get(position) != Some(&b'-') {
                return false;
            }
            position += 1;
        }
        let Some(part) = text.get(position..position + length) else {
            return false;
        };
        if !part
            .iter()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(b))
        {
            return false;
        }
        position += length;
    }
    true
}

/// Replaces ids by `<id:N>` in order of first appearance, like the generator's tokenizer.
struct Names {
    ids: Vec<String>,
}

impl Names {
    fn normalize(&mut self, mut value: Value, directory: &str) -> Value {
        mask_spool(&mut value, directory);
        let text = serde_json::to_string(&value).expect("serialize");
        let bytes = text.as_bytes();
        let mut out = String::with_capacity(text.len());
        let mut at = 0;
        while at < bytes.len() {
            if is_id_at(bytes, at) {
                let id = &text[at..at + 36];
                if id.starts_with(FIXED_PREFIX) {
                    out.push_str(id);
                } else {
                    let index = self
                        .ids
                        .iter()
                        .position(|known| known == id)
                        .unwrap_or_else(|| {
                            self.ids.push(id.to_string());
                            self.ids.len() - 1
                        });
                    out.push_str(&format!("<id:{}>", index + 1));
                }
                at += 36;
            } else {
                let width = text[at..].chars().next().map_or(1, char::len_utf8);
                out.push_str(&text[at..at + width]);
                at += width;
            }
        }
        serde_json::from_str(&out).expect("reparse")
    }

    fn resolve(&self, reference: &Value) -> String {
        match reference.as_u64() {
            Some(number) => self.ids[number as usize - 1].clone(),
            None => "ffffffff-ffff-4fff-8fff-ffffffffffff".to_string(),
        }
    }
}

fn limits(config: &Value) -> Limits {
    let source = &config["limits"];
    let get = |key: &str| {
        source[key]
            .as_u64()
            .unwrap_or_else(|| panic!("limit {key}"))
    };
    Limits {
        file: get("file"),
        binding: get("binding"),
        global: get("global"),
        items: get("items"),
        ttl: get("ttl") as i64,
        max_lifetime: get("maxLifetime") as i64,
        relay: get("relay"),
        redelivery: get("redelivery") as i64,
        ..Limits::default()
    }
}

fn run(scenario: &Value, index: usize) -> Vec<Value> {
    let root = std::env::temp_dir().join(format!(
        "reach-artifact-vectors-{}-{index}",
        std::process::id()
    ));
    let _ = fs::remove_dir_all(&root);
    let spool_directory = root.join("spool");
    let downloads = spool_directory.join("browser");
    fs::create_dir_all(&downloads).expect("spool");
    let directory = spool_directory.to_string_lossy().to_string();

    let clock = Rc::new(Clock {
        now: Cell::new(START),
        authenticated: Cell::new(true),
        next_id: Cell::new(0),
    });
    let shared = Arc::new(SharedUsage::default());
    let mut store = ArtifactStore::new(
        TestEnv(clock.clone()),
        StoreConfig {
            origin: "https://fixture.invalid".into(),
            evict_delivered: scenario["config"]["evictDelivered"]
                .as_bool()
                .unwrap_or(false),
            spool: Some(Spool::new(spool_directory.clone(), shared.clone())),
            limits: limits(&scenario["config"]),
            shared,
        },
    );
    let mut names = Names { ids: Vec::new() };
    let mut contents: HashMap<(String, u64), Content> = HashMap::new();
    let mut expand_cached = |value: &Value| -> Content {
        let key = (
            value["s"].as_str().unwrap_or("").to_string(),
            value["n"].as_u64().unwrap_or(0),
        );
        contents
            .entry(key)
            .or_insert_with(|| {
                let bytes = expand(value);
                let digest = hex(&bytes);
                (Rc::new(bytes), digest)
            })
            .clone()
    };
    let mut last_ticket: Option<Ticket> = None;
    let mut attached: Vec<u64> = Vec::new();
    let mut results = Vec::new();

    for step in scenario["ops"].as_array().expect("ops") {
        let result: Value = match step["op"].as_str().expect("op") {
            "advance" => {
                clock
                    .now
                    .set(clock.now.get() + step["ms"].as_i64().expect("ms"));
                store.tick();
                json!({ "now": clock.now.get() })
            }
            "verify" => {
                clock
                    .authenticated
                    .set(step["value"].as_bool().expect("value"));
                json!({ "authenticated": clock.authenticated.get() })
            }
            "put" => {
                let (content, content_sha) = expand_cached(&step["content"]);
                let total = step["total"].as_u64().unwrap_or(content.len() as u64);
                let offset = step["offset"].as_u64().expect("offset") as usize;
                let length = step["len"].as_u64().expect("len") as usize;
                let end = (offset + length).min(content.len());
                let slice = &content[offset.min(end)..end];
                let sha = if step["sha"] == "bad" {
                    hex(b"bad")
                } else {
                    content_sha.clone()
                };
                reply_value(&store.put(&json!({
                    "upload_id": uuid(step["u"].as_u64().expect("u")),
                    "name": step["name"], "mime_type": step["mime"], "total_bytes": total,
                    "sha256": sha, "offset": offset, "data_base64": STANDARD.encode(slice)
                })))
            }
            "put_raw" => reply_value(&store.put(&step["input"])),
            "read" => {
                let id = names.resolve(&step["ref"]);
                let options = ReadOptions {
                    offset: step["offset"].as_i64(),
                    limit: step["limit"].as_u64(),
                    defer_delivery: step["defer"].as_bool().unwrap_or(false),
                };
                match store.read(&id, &options) {
                    ReadOutcome::Status(status) => json!({ "status": status }),
                    ReadOutcome::Expired(record) => record,
                    ReadOutcome::Data {
                        metadata,
                        bytes,
                        range_start,
                        ticket,
                    } => {
                        last_ticket = ticket;
                        let mut data = Map::new();
                        data.insert("bytes".into(), bytes_value(&bytes));
                        data.insert("metadata".into(), metadata);
                        if let Some(start) = range_start {
                            data.insert("range_start".into(), json!(start));
                        }
                        json!({ "status": "OK", "data": data })
                    }
                }
            }
            "ack" => {
                let (start, length) = (
                    step["start"].as_i64().expect("start"),
                    step["length"].as_i64().expect("length"),
                );
                if let Some(ticket) = &last_ticket {
                    store.acknowledge(ticket, start, length);
                }
                json!({ "acknowledged": [start, length] })
            }
            "list" => reply_value(&store.list()),
            "usage" => {
                let (binding, global) = store.file_usage();
                json!({ "binding": binding, "global": global })
            }
            "clear" => {
                store.clear();
                json!({ "cleared": true })
            }
            "close" => {
                store.close();
                json!({ "closed": true })
            }
            "capture" => {
                let captures: Vec<Capture> = step["items"]
                    .as_array()
                    .expect("items")
                    .iter()
                    .map(|item| Capture {
                        bytes: png(
                            item["w"].as_u64().expect("w") as u32,
                            item["h"].as_u64().expect("h") as u32,
                            item["pad"].as_u64().unwrap_or(0) as usize,
                        ),
                        expected: item.get("expected").map(|e| {
                            (
                                e["width"].as_u64().expect("ew") as u32,
                                e["height"].as_u64().expect("eh") as u32,
                            )
                        }),
                        tile: item.get("tile").cloned(),
                    })
                    .collect();
                reply_value(&store.store_captures(
                    &captures,
                    step["surface"].as_str().expect("surface"),
                    step.get("render"),
                    step.get("source"),
                    None,
                ))
            }
            "download" => {
                let chunks: Vec<Vec<u8>> = step["chunks"]
                    .as_array()
                    .expect("chunks")
                    .iter()
                    .map(|chunk| (*expand_cached(chunk).0).clone())
                    .collect();
                let all: Vec<u8> = chunks.concat();
                let contract = OriginalDownload {
                    url: step["url"].as_str().expect("url").to_string(),
                    kind: step["kind"].as_str().expect("kind").to_string(),
                    mime_type: step["mime"].as_str().expect("mime").to_string(),
                    bytes: step["bytes"].as_u64().unwrap_or(all.len() as u64),
                    sha256: if step["sha"] == "bad" {
                        hex(b"bad")
                    } else {
                        hex(&all)
                    },
                };
                reply_value(&store.store_original_download(
                    &chunks,
                    &contract,
                    step["surface"].as_str().expect("surface"),
                ))
            }
            "ingest" => {
                let path = downloads.join(step["file"].as_str().expect("file"));
                let content = expand_cached(&step["content"]).0;
                fs::write(&path, content.as_slice()).expect("write download");
                if let Some(spool) = store.spool() {
                    for pair in step["temporary"].as_array().into_iter().flatten() {
                        spool.set_temporary(
                            downloads.join(pair[0].as_str().expect("temporary name")),
                            pair[1].as_u64().expect("temporary size"),
                        );
                    }
                    spool.set_temporary(path.clone(), content.len() as u64);
                }
                reply_value(&store.ingest(
                    &path,
                    step["name"].as_str().expect("name"),
                    step["mime"].as_str(),
                ))
            }
            "attach" => {
                let ids: Vec<String> = step["refs"]
                    .as_array()
                    .expect("refs")
                    .iter()
                    .map(|reference| names.resolve(reference))
                    .collect();
                match store.attachments(&ids) {
                    AttachOutcome::Status(status) => json!({ "status": status }),
                    AttachOutcome::Files { files, release } => {
                        attached.push(release);
                        let files: Vec<Value> = files
                            .into_iter()
                            .map(|file| {
                                let payload = match file.payload {
                                    Payload::Path(path) => json!(path.to_string_lossy()),
                                    Payload::Buffer { name, mime_type, bytes } => json!({ "buffer": bytes_value(&bytes), "mimeType": mime_type, "name": name }),
                                };
                                json!({ "metadata": file.metadata, "payload": payload })
                            })
                            .collect();
                        json!({ "files": files, "status": "OK" })
                    }
                }
            }
            "release" => {
                let held = attached.pop();
                if let Some(release) = held {
                    store.release(release);
                }
                json!({ "released": held.is_some() })
            }
            other => panic!("unknown op {other}"),
        };
        results.push(names.normalize(result, &directory));
    }
    for release in attached {
        store.release(release);
    }
    store.close();
    let _ = fs::remove_dir_all(Path::new(&root));
    results
}

fn vectors() -> Value {
    let path: PathBuf =
        Path::new(env!("CARGO_MANIFEST_DIR")).join("../../contract/artifact.vectors.json");
    serde_json::from_str(&fs::read_to_string(path).expect("vectors file")).expect("vectors json")
}

/// Operations where the Rust store deliberately differs from the retired Node store, each with what the Rust store answers
/// instead (`deliberate.json`): "differs" alone would let any wrong answer pass.
///
/// * A capture nobody has read is an observation: when room is needed a newer capture replaces it, and the answer lists what was
///   replaced. Node refused the new capture with `ARTIFACT_LIMIT`, so a long job that looks at the screen again and again stopped
///   working (`tests/lifecycle.rs`).
/// * An upload goes on after a part that did not fit, where Node gave all of it up; the same part may come twice
///   (`tests/upload.rs`).
fn deliberate() -> Map<String, Value> {
    serde_json::from_str(include_str!("deliberate.json")).expect("deliberate differences")
}

#[test]
fn artifact_store_behaves_like_node() {
    let vectors = vectors();
    let scenarios = vectors["scenarios"].as_array().expect("scenarios");
    assert!(scenarios.len() >= 14);
    let mut failures = Vec::new();
    let (mut compared, mut excluded) = (0, 0);
    let mut deliberate = deliberate();
    for (index, scenario) in scenarios.iter().enumerate() {
        eprintln!("scenario {}", scenario["name"]);
        let actual = run(scenario, index);
        let expected = scenario["results"].as_array().expect("results");
        assert_eq!(
            actual.len(),
            expected.len(),
            "{}: result count",
            scenario["name"]
        );
        for (step, (got, want)) in actual.iter().zip(expected).enumerate() {
            compared += 1;
            let name = scenario["name"].as_str().unwrap_or_default();
            if let Some(instead) = deliberate.remove(&format!("{name} #{step}")) {
                excluded += 1;
                compared -= 1;
                if *got != instead {
                    failures.push(format!(
                        "{name} op #{step} is not what replaced node's answer\n  meant: {instead}\n  rust: {got}"
                    ));
                }
                if got == want {
                    failures.push(format!(
                        "{name} op #{step} no longer differs from node: remove it from deliberate.json"
                    ));
                }
                continue;
            }
            if got != want {
                failures.push(format!(
                    "{} op #{step} {}\n  node: {want}\n  rust: {got}",
                    scenario["name"], scenario["ops"][step]
                ));
            }
        }
    }
    println!("{compared} operations are as node's, {excluded} deliberately are not");
    assert!(compared > 200, "only {compared} operations replayed");
    assert!(
        deliberate.is_empty(),
        "no such operation: {:?}",
        deliberate.keys()
    );
    assert!(
        failures.is_empty(),
        "{} of {compared} operations differ:\n{}",
        failures.len(),
        failures
            .iter()
            .take(40)
            .map(|f| f.chars().take(1400).collect::<String>())
            .collect::<Vec<_>>()
            .join("\n")
    );
}
