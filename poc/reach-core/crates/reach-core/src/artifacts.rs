//! The member's artifact tools: what a connector may read of the captures and files its browser produced.
//!
//! This is the Rust form of `artifact_list`, `artifact_fetch` and `artifact_view` of `poc/mcp/browser_mcp_server.mjs`
//! (`artifactRead`, `deliveryInfo`). The artifacts are the Core's own: a worker's capture or download is taken over into the
//! member's store when the page tool that produced it answers (see `pages`), so nothing here asks the worker for bytes and
//! no frame carries them. A read is bounded (512 KiB a chunk, 3 MiB for a picture to look at), and the answer says exactly
//! which bytes it holds, so a client can join and verify them.
use crate::{
    pages::{annotate, ready_site},
    tools::{
        alias_length, invalid, select, status, ArtifactAnswer, ArtifactOp, ArtifactSource, Plane,
        ALIAS_LIMIT,
    },
};
use base64::{engine::general_purpose::STANDARD, Engine};
use reach_artifact::{text::is_file_id, ReadOptions, ReadOutcome, FILE_CHUNK};
use reach_gateway::mcp::BindingReply;
use serde_json::{json, Map, Value};
use sha2::{Digest, Sha256};

const CHUNK_MIN: u64 = 1024;
/// A picture a model can look at: larger ones are fetched as bytes and looked at elsewhere.
const PREVIEW_LIMIT: u64 = 3 * 1024 * 1024;
const MAX_PNG: u64 = 8 * 1024 * 1024;
const MAX_OFFSET: i64 = 67_108_863;

pub(crate) fn is_artifact_tool(name: &str) -> bool {
    matches!(
        name,
        "artifact_list" | "artifact_fetch" | "artifact_view" | "file_put"
    )
}

fn unavailable() -> Value {
    json!({"status": "ARTIFACT_UNAVAILABLE"})
}

fn hex(bytes: &[u8]) -> String {
    Sha256::digest(bytes)
        .iter()
        .map(|byte| format!("{byte:02x}"))
        .collect()
}

/// What the store says about an artifact, as far as this tool will serve it.
struct Descriptor {
    uri: String,
    name: String,
    mime: String,
    /// A file kept on disk, read by range; a capture is kept in memory and read whole.
    spooled: bool,
}

fn describe(metadata: &Value) -> Option<Descriptor> {
    let id = metadata["id"].as_str().filter(|id| is_file_id(id))?;
    let bytes = metadata["bytes"].as_u64()?;
    let kind = metadata["kind"].as_str().unwrap_or_default();
    if matches!(kind, "upload" | "download") {
        let uri = metadata["uri"].as_str()?;
        let name = metadata["name"].as_str()?;
        let mime = metadata["mime_type"]
            .as_str()
            .filter(|mime| !mime.is_empty())?;
        let sha256 = metadata["sha256"].as_str()?;
        return (uri == format!("isoc-artifact://{kind}/{id}")
            && sha256.len() == 64
            && sha256
                .bytes()
                .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b)))
        .then(|| Descriptor {
            uri: uri.to_owned(),
            name: name.to_owned(),
            mime: mime.to_owned(),
            spooled: true,
        });
    }
    let uri = format!("isoc-artifact://capture/{id}");
    (bytes > 0
        && bytes <= MAX_PNG
        && metadata["mime_type"] == "image/png"
        && metadata["uri"].as_str().is_none_or(|given| given == uri))
    .then(|| Descriptor {
        uri,
        name: format!("{id}.png"),
        mime: "image/png".to_owned(),
        spooled: false,
    })
}

struct Chunk {
    offset: u64,
    length: u64,
    chunk_sha256: String,
    next_offset: Option<u64>,
}

struct Read {
    summary: Map<String, Value>,
    uri: String,
    mime: String,
    resource: Value,
    chunk: Option<Chunk>,
}

struct Request {
    preview: bool,
    offset: Option<i64>,
    limit: Option<u64>,
}

/// Reads one artifact (or one chunk of it) from the member's store and checks what came back against what the store says
/// about it. `Err` is the tool's own answer.
async fn read<S: ArtifactSource + ?Sized>(
    source: &S,
    member: &str,
    site: &str,
    id: &str,
    request: &Request,
) -> Result<Read, Value> {
    if !is_file_id(id) {
        return Err(unavailable());
    }
    let chunk_size = request.limit.unwrap_or(FILE_CHUNK);
    let read_size = if request.preview {
        PREVIEW_LIMIT
    } else {
        chunk_size
    };
    let options = ReadOptions {
        // A picture is read whole; a file is read by range from the start unless the caller says where.
        offset: (!request.preview).then(|| request.offset.unwrap_or(0)),
        limit: Some(read_size),
        defer_delivery: true,
    };
    let outcome = match source
        .artifact_op(
            member,
            site,
            ArtifactOp::Read {
                id: id.to_owned(),
                options,
            },
        )
        .await
    {
        Some(ArtifactAnswer::Read(outcome)) => outcome,
        _ => return Err(unavailable()),
    };
    let (metadata, bytes, range_start, ticket) = match outcome {
        ReadOutcome::Expired(record) => {
            let mut answer = Map::new();
            for key in ["status", "expired_at", "message"] {
                if let Some(value) = record.get(key) {
                    answer.insert(key.into(), value.clone());
                }
            }
            return Err(Value::Object(answer));
        }
        ReadOutcome::Status("ARTIFACT_READ_BUSY") => {
            return Err(json!({"status": "ARTIFACT_READ_BUSY", "use": "artifact_fetch"}))
        }
        ReadOutcome::Status(code @ ("INVALID_OFFSET" | "AUTH_REQUIRED")) => {
            return Err(json!({"status": code}))
        }
        ReadOutcome::Status(_) => return Err(unavailable()),
        ReadOutcome::Data {
            metadata,
            bytes,
            range_start,
            ticket,
        } => (metadata, bytes, range_start, ticket),
    };
    let total = metadata["bytes"].as_u64().unwrap_or(0);
    let Some(descriptor) = describe(&metadata).filter(|_| metadata["id"] == id) else {
        return Err(unavailable());
    };
    let wanted = request.offset.unwrap_or(0);
    let held = bytes.len() as u64;
    let consistent = if descriptor.spooled {
        wanted >= 0
            && range_start == Some(wanted as u64)
            && held == read_size.min(total.saturating_sub(wanted as u64))
    } else {
        held == total
    };
    if !consistent {
        return Err(unavailable());
    }
    if request.preview && !matches!(descriptor.mime.as_str(), "image/png" | "image/jpeg") {
        return Err(unavailable());
    }
    if request.preview && held > PREVIEW_LIMIT {
        return Err(json!({"status": "PREVIEW_TOO_LARGE"}));
    }
    if let Some(offset) = request.offset {
        let past_end = offset as u64 >= total && !(descriptor.spooled && total == 0 && offset == 0);
        if offset < 0 || past_end {
            return Err(json!({"status": "INVALID_OFFSET"}));
        }
    }
    let mut summary = Map::new();
    summary.insert("id".into(), json!(id));
    summary.insert("bytes".into(), json!(total));
    for key in ["width", "height", "sha256"] {
        if let Some(value) = metadata.get(key) {
            summary.insert(key.into(), value.clone());
        }
    }
    if descriptor.spooled {
        summary.insert("name".into(), json!(descriptor.name));
        summary.insert("mime_type".into(), json!(descriptor.mime));
        summary.insert("uri".into(), json!(descriptor.uri));
    }
    let partial = !request.preview
        && (descriptor.spooled
            || request.offset.is_some()
            || request.limit.is_some()
            || held > chunk_size);
    let start = if partial { wanted as u64 } else { 0 };
    let body: &[u8] = if partial && !descriptor.spooled {
        let from = (start as usize).min(bytes.len());
        &bytes[from..bytes.len().min(from + chunk_size as usize)]
    } else {
        &bytes
    };
    let end = start + body.len() as u64;
    let next = (end < total).then_some(end);
    let opaque = partial && !(start == 0 && next.is_none());
    let resource = json!({
        "uri": format!("{}{}", descriptor.uri, if partial { format!("?offset={start}") } else { String::new() }),
        "mimeType": if opaque { "application/octet-stream" } else { descriptor.mime.as_str() },
        "blob": STANDARD.encode(body),
    });
    let chunk = partial.then(|| Chunk {
        offset: start,
        length: body.len() as u64,
        chunk_sha256: hex(body),
        next_offset: next,
    });
    let delivered = body.len() as i64;
    if let Some(ticket) = ticket.filter(|_| !request.preview || !descriptor.spooled) {
        source
            .artifact_op(
                member,
                site,
                ArtifactOp::Acknowledge {
                    ticket,
                    start: start as i64,
                    length: delivered,
                },
            )
            .await;
    }
    Ok(Read {
        summary,
        uri: descriptor.uri,
        mime: descriptor.mime,
        resource,
        chunk,
    })
}

/// The completion contract shared with the Web MCP: the same names and meanings, so one client workflow serves both.
fn delivery(id: &str, read: &Read, limit: u64) -> Value {
    let summary = &read.summary;
    let total = summary["bytes"].as_u64().unwrap_or(0);
    let (offset, length, chunk_sha256, next_offset) = match &read.chunk {
        Some(chunk) => (
            chunk.offset,
            chunk.length,
            json!(chunk.chunk_sha256),
            chunk.next_offset,
        ),
        None => (
            0,
            total,
            summary.get("sha256").cloned().unwrap_or(Value::Null),
            None,
        ),
    };
    let complete = next_offset.is_none();
    let whole = offset == 0 && complete;
    let filename = summary
        .get("name")
        .and_then(Value::as_str)
        .map_or_else(|| format!("{id}.png"), str::to_owned);
    let sha256 = summary.get("sha256").and_then(Value::as_str);
    let mut info = summary.clone();
    for (key, value) in [
        ("status", json!("OK")),
        ("offset", json!(offset)),
        ("length", json!(length)),
        ("chunk_sha256", chunk_sha256),
        ("next_offset", json!(next_offset)),
        ("complete", json!(complete)),
        ("uri", json!(read.uri)),
        ("name", json!(filename)),
        (
            "width",
            summary.get("width").cloned().unwrap_or(Value::Null),
        ),
        (
            "height",
            summary.get("height").cloned().unwrap_or(Value::Null),
        ),
        ("content_kind", json!("file")),
        ("offset_unit", json!("bytes")),
        ("filename", json!(filename)),
        ("mime_type", json!(read.mime)),
        ("total_bytes", json!(total)),
        ("revision", json!(sha256)),
        ("chunk_bytes", json!(length)),
        ("truncated", json!(!complete)),
        (
            "payload_filename",
            json!(if whole {
                filename.clone()
            } else {
                format!(
                    "{filename}.{}{offset}.bin",
                    sha256.map(|sha| format!("{sha}.")).unwrap_or_default()
                )
            }),
        ),
        (
            "payload_kind",
            json!(if whole { "complete_file" } else { "byte_chunk" }),
        ),
        ("payload_complete", json!(whole)),
        ("is_final_chunk", json!(complete)),
        ("transfer_complete", json!(complete)),
        ("chunk_limit_bytes", json!(limit)),
        (
            "continuation",
            match next_offset {
                None => Value::Null,
                Some(next) => json!({"id": id, "offset": next, "revision": sha256}),
            },
        ),
        ("resource_uri", read.resource["uri"].clone()),
    ] {
        info.insert(key.into(), value);
    }
    // `bytes` stays what it always meant: the size of the whole file.
    info.insert("bytes".into(), json!(total));
    Value::Object(info)
}

/// The live site an artifact tool reads from: the one named, else the member's open browser. `None` when nothing is open
/// for it.
async fn open_site(
    plane: &dyn Plane,
    member: &str,
    site_id: Option<&str>,
) -> Result<Option<String>, Value> {
    let live = plane.live(member).await.map(|live| live.site);
    let wanted = match site_id {
        None => live.clone(),
        Some(site_id) => {
            let sites = plane.sites(member).map_err(status)?;
            Some(select(&sites, Some(site_id))?.site_id.to_string())
        }
    };
    Ok(wanted.filter(|wanted| live.as_ref() == Some(wanted)))
}

/// Stages one chunk of a file the client is uploading, in the member's open browser. Nothing is staged while the person has
/// the browser.
async fn file_put(plane: &dyn Plane, member: &str, arguments: Value) -> Value {
    let Value::Object(mut input) = arguments else {
        return invalid();
    };
    let site_id = match input.remove("site_id") {
        None => None,
        Some(Value::String(id)) if !id.is_empty() && alias_length(&id) <= ALIAS_LIMIT => Some(id),
        Some(_) => return invalid(),
    };
    let sites = match plane.sites(member) {
        Ok(sites) => sites,
        Err(code) => return status(code),
    };
    let site = match select(&sites, site_id.as_deref()) {
        Ok(site) => site,
        Err(refusal) => return refusal,
    };
    if let Err(answer) = ready_site(plane, member, &site).await {
        return match answer {
            BindingReply::Status(body) | BindingReply::Result(body) => body,
        };
    }
    let id = site.site_id.to_string();
    match plane
        .artifact(
            member,
            &id,
            ArtifactOp::Put {
                input: Value::Object(input),
            },
        )
        .await
    {
        Some(ArtifactAnswer::Reply(reply)) if reply.status == "OK" => annotate(
            json!({"status": "OK", "data": reply.data.unwrap_or(Value::Null)}),
            &id,
            None,
        ),
        Some(ArtifactAnswer::Reply(refused)) => {
            annotate(json!({"status": refused.status}), &id, None)
        }
        _ => annotate(json!({"status": "BROWSER_UNAVAILABLE"}), &id, None),
    }
}

/// Answers an artifact tool for the member, or `None` when `name` is not one of them.
pub(crate) async fn artifact_tool(
    plane: &dyn Plane,
    member: &str,
    name: &str,
    arguments: Value,
) -> Option<BindingReply> {
    if !is_artifact_tool(name) {
        return None;
    }
    let reply = |body: Value| Some(BindingReply::Status(body));
    if name == "file_put" {
        return Some(BindingReply::Status(
            file_put(plane, member, arguments).await,
        ));
    }
    let list = name == "artifact_list";
    let Value::Object(mut input) = arguments else {
        return reply(if list { invalid() } else { unavailable() });
    };
    let site_id = match input.remove("site_id") {
        None => None,
        Some(Value::String(id)) if !id.is_empty() && alias_length(&id) <= ALIAS_LIMIT => Some(id),
        Some(_) => return reply(invalid()),
    };
    let site = match open_site(plane, member, site_id.as_deref()).await {
        Ok(site) => site,
        Err(refusal) => return reply(refusal),
    };
    Some(serve(plane, member, site, name, input).await)
}

/// The artifact tools over one artifact source (a browser lease, or a desktop session): `site` is the source's own name for
/// the place the artifacts are in, `None` when nothing is open there. `input` is the tool's arguments without `site_id`.
pub(crate) async fn serve<S: ArtifactSource + ?Sized>(
    source: &S,
    member: &str,
    site: Option<String>,
    name: &str,
    input: Map<String, Value>,
) -> BindingReply {
    let reply = BindingReply::Status;
    let list = name == "artifact_list";
    if list {
        if !input.is_empty() {
            return reply(invalid());
        }
        let answer = match &site {
            Some(site) => source.artifact_op(member, site, ArtifactOp::List).await,
            None => None,
        };
        return reply(match (site, answer) {
            (Some(site), Some(ArtifactAnswer::Reply(list))) if list.status == "OK" => annotate(
                json!({"status": "OK", "data": list.data.unwrap_or(Value::Null)}),
                &site,
                None,
            ),
            (Some(_), Some(ArtifactAnswer::Reply(refused))) => json!({"status": refused.status}),
            // Nothing is open, so nothing is stored.
            _ => json!({"status": "OK", "data": {"artifacts": []}}),
        });
    }
    let view = name == "artifact_view";
    let shaped = input.contains_key("id")
        && input
            .keys()
            .all(|key| key == "id" || !view && matches!(key.as_str(), "offset" | "limit"));
    let Some(site) = site.filter(|_| shaped) else {
        return reply(unavailable());
    };
    let Some(id) = input["id"].as_str() else {
        return reply(unavailable());
    };
    let limit = match input.get("limit") {
        None => None,
        Some(value) => match value
            .as_u64()
            .filter(|n| (CHUNK_MIN..=FILE_CHUNK).contains(n))
        {
            Some(limit) => Some(limit),
            None => return reply(invalid()),
        },
    };
    let offset = match input.get("offset") {
        None => None,
        Some(value) => match value.as_i64().filter(|n| (0..=MAX_OFFSET).contains(n)) {
            Some(offset) => Some(offset),
            None => return reply(json!({"status": "INVALID_OFFSET"})),
        },
    };
    let request = Request {
        preview: view,
        offset,
        limit,
    };
    let read = match read(source, member, &site, id, &request).await {
        Ok(read) => read,
        Err(answer) => return reply(answer),
    };
    if view {
        let mut facts = read.summary.clone();
        facts.insert("status".into(), json!("OK"));
        return BindingReply::Result(json!({
            "isError": false,
            "content": [
                {"type": "image", "data": read.resource["blob"], "mimeType": read.resource["mimeType"]},
                {"type": "text", "text": Value::Object(facts).to_string()},
            ],
        }));
    }
    let info = delivery(id, &read, limit.unwrap_or(FILE_CHUNK));
    BindingReply::Result(json!({
        "isError": false,
        "content": [
            {"type": "resource", "resource": read.resource},
            {"type": "text", "text": info.to_string()},
        ],
        "structuredContent": info,
    }))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::tools::tests::{hex, png, site, Fake};
    use reach_gateway::sites::{Kind, Site};

    fn docs_plane() -> (Site, Fake) {
        let docs = site("Docs", "https://docs.example", Kind::Generic, None);
        let plane = Fake::new(vec![docs.clone()])
            .with_live(true, false, &docs)
            .with_store();
        (docs, plane)
    }

    /// The body of a status answer, or of a full tool result.
    async fn call(plane: &Fake, name: &str, arguments: Value) -> Value {
        match artifact_tool(plane, "alice", name, arguments)
            .await
            .expect("an artifact tool")
        {
            BindingReply::Status(value) | BindingReply::Result(value) => value,
        }
    }

    fn file(plane: Fake, worker: &str, bytes: &[u8]) -> (Fake, String) {
        let plane = plane.worker_download(
            worker,
            "report.bin",
            "application/octet-stream",
            bytes.to_vec(),
        );
        let id = plane.stored(worker);
        (plane, id)
    }

    fn info(result: &Value) -> Value {
        let text: Value =
            serde_json::from_str(result["content"][1]["text"].as_str().unwrap()).unwrap();
        assert_eq!(
            result["structuredContent"], text,
            "the text and the structure say the same"
        );
        text
    }

    fn blob(result: &Value) -> Vec<u8> {
        STANDARD
            .decode(result["content"][0]["resource"]["blob"].as_str().unwrap())
            .unwrap()
    }

    #[tokio::test]
    async fn only_artifact_tools_are_answered_here() {
        let plane = Fake::new(vec![]);
        for name in ["site_list", "browser_observe", "artifact_x"] {
            assert!(
                artifact_tool(&plane, "alice", name, json!({}))
                    .await
                    .is_none(),
                "{name}"
            );
        }
        assert!(is_artifact_tool("file_put") && is_artifact_tool("artifact_view"));
    }

    #[tokio::test]
    async fn a_capture_is_fetched_whole_and_says_what_it_is() {
        let (_, plane) = docs_plane();
        let picture = png(10, 20, 4096);
        let plane = plane.worker_capture("w1", picture.clone());
        let id = plane.stored("w1");
        let result = call(&plane, "artifact_fetch", json!({"id": id})).await;
        assert_eq!(result["isError"], false, "{result}");
        let resource = &result["content"][0]["resource"];
        assert_eq!(resource["uri"], format!("isoc-artifact://capture/{id}"));
        assert_eq!(resource["mimeType"], "image/png");
        assert_eq!(blob(&result), picture);
        let info = info(&result);
        assert_eq!(info["status"], "OK");
        assert_eq!(
            (info["width"].clone(), info["height"].clone()),
            (json!(10), json!(20))
        );
        assert_eq!(info["total_bytes"], 4096);
        assert_eq!(info["bytes"], 4096);
        assert_eq!(info["sha256"], hex(&picture));
        assert_eq!(info["revision"], hex(&picture));
        assert_eq!(info["chunk_sha256"], hex(&picture));
        assert_eq!(info["filename"], format!("{id}.png"));
        assert_eq!(info["payload_kind"], "complete_file");
        assert_eq!(info["payload_complete"], true);
        assert_eq!(info["is_final_chunk"], true);
        assert_eq!(info["transfer_complete"], true);
        assert_eq!(info["truncated"], false);
        assert_eq!(info["next_offset"], Value::Null);
        assert_eq!(info["continuation"], Value::Null);
        assert_eq!(info["content_kind"], "file");
        assert_eq!(info["mime_type"], "image/png");
        assert_eq!(
            info["resource_uri"],
            format!("isoc-artifact://capture/{id}")
        );
    }

    #[tokio::test]
    async fn a_file_is_fetched_in_chunks_that_join_to_the_whole() {
        let (_, plane) = docs_plane();
        let content: Vec<u8> = (0..3000u32).map(|n| (n % 251) as u8).collect();
        let (plane, id) = file(plane, "d1", &content);
        let mut joined = Vec::new();
        let mut offset = 0u64;
        let mut chunks = 0;
        loop {
            let result = call(
                &plane,
                "artifact_fetch",
                json!({"id": id, "offset": offset, "limit": 1024}),
            )
            .await;
            assert_eq!(result["isError"], false, "{result}");
            let info = info(&result);
            let body = blob(&result);
            assert_eq!(info["offset"], offset);
            assert_eq!(info["length"], body.len());
            assert_eq!(info["chunk_sha256"], hex(&body));
            assert_eq!(info["total_bytes"], 3000);
            assert_eq!(info["revision"], hex(&content));
            assert_eq!(info["chunk_limit_bytes"], 1024);
            assert_eq!(info["payload_kind"], "byte_chunk");
            assert_eq!(info["name"], "report.bin");
            assert_eq!(info["mime_type"], "application/octet-stream");
            assert_eq!(
                info["payload_filename"],
                format!("report.bin.{}.{offset}.bin", hex(&content))
            );
            assert_eq!(
                result["content"][0]["resource"]["uri"],
                format!("isoc-artifact://download/{id}?offset={offset}")
            );
            assert_eq!(
                result["content"][0]["resource"]["mimeType"],
                "application/octet-stream"
            );
            assert_eq!(
                info["is_final_chunk"],
                info["next_offset"].is_null(),
                "{info}"
            );
            joined.extend(body);
            chunks += 1;
            match info["next_offset"].as_u64() {
                Some(next) => {
                    assert_eq!(info["complete"], false);
                    assert_eq!(info["truncated"], true);
                    assert_eq!(
                        info["continuation"],
                        json!({"id": id, "offset": next, "revision": hex(&content)})
                    );
                    offset = next;
                }
                None => {
                    assert_eq!(info["complete"], true);
                    assert_eq!(info["continuation"], Value::Null);
                    break;
                }
            }
        }
        assert_eq!((chunks, joined), (3, content));
        // Every chunk was confirmed to the store, so a delivered file can be let go.
        let calls = plane.store_calls.lock().unwrap().clone();
        let acknowledged: Vec<_> = calls
            .iter()
            .filter(|c| c.starts_with("acknowledge"))
            .collect();
        assert_eq!(
            acknowledged,
            [
                "acknowledge 0 1024",
                "acknowledge 1024 1024",
                "acknowledge 2048 952"
            ]
        );
    }

    #[tokio::test]
    async fn a_small_file_read_without_a_range_is_one_complete_payload() {
        let (_, plane) = docs_plane();
        let (plane, id) = file(plane, "d1", b"hello");
        let result = call(&plane, "artifact_fetch", json!({"id": id})).await;
        let info = info(&result);
        assert_eq!(info["payload_complete"], true);
        assert_eq!(info["payload_kind"], "complete_file");
        assert_eq!(info["payload_filename"], "report.bin");
        // One chunk that is the whole file keeps the file's own type; the URI still says where it starts.
        assert_eq!(
            result["content"][0]["resource"]["mimeType"],
            "application/octet-stream"
        );
        assert_eq!(
            result["content"][0]["resource"]["uri"],
            format!("isoc-artifact://download/{id}?offset=0")
        );
        assert_eq!(blob(&result), b"hello");
    }

    #[tokio::test]
    async fn a_read_the_store_or_the_caller_cannot_make_is_refused_with_its_reason() {
        let (_, plane) = docs_plane();
        let (plane, id) = file(plane, "d1", &[9u8; 3000]);
        let other = "dddddddd-2222-4222-8222-000000000009";
        let cases = [
            (json!({"id": "not-an-id"}), "ARTIFACT_UNAVAILABLE"),
            (json!({"id": other}), "ARTIFACT_UNAVAILABLE"),
            (json!({"id": id, "extra": 1}), "ARTIFACT_UNAVAILABLE"),
            (json!({}), "ARTIFACT_UNAVAILABLE"),
            (json!({"id": id, "limit": 1023}), "INVALID_INPUT"),
            (json!({"id": id, "limit": 524_289}), "INVALID_INPUT"),
            (json!({"id": id, "limit": "big"}), "INVALID_INPUT"),
            (json!({"id": id, "offset": -1}), "INVALID_OFFSET"),
            (json!({"id": id, "offset": 3000}), "INVALID_OFFSET"),
            (json!({"id": id, "offset": 1.5}), "INVALID_OFFSET"),
            (json!({"id": id, "site_id": 5}), "INVALID_INPUT"),
        ];
        for (arguments, expected) in cases {
            let result = call(&plane, "artifact_fetch", arguments.clone()).await;
            assert_eq!(result["status"], expected, "{arguments}: {result}");
        }
        // The picture view takes an identifier only.
        assert_eq!(
            call(&plane, "artifact_view", json!({"id": id, "limit": 2048})).await["status"],
            "ARTIFACT_UNAVAILABLE"
        );
        let answer = call(&plane, "artifact_fetch", json!([])).await;
        assert_eq!(answer["status"], "ARTIFACT_UNAVAILABLE");
    }

    #[tokio::test]
    async fn an_artifact_whose_time_has_passed_says_so() {
        let (_, plane) = docs_plane();
        let (plane, id) = file(plane, "d1", b"hello");
        plane.advance(2 * 60 * 60 * 1000);
        let result = call(&plane, "artifact_fetch", json!({"id": id})).await;
        assert_eq!(result["status"], "ARTIFACT_EXPIRED", "{result}");
        assert!(result["expired_at"].is_string() && result["message"].is_string());
        assert!(
            result.get("sha256").is_none(),
            "an expired record shows nothing of the file"
        );
    }

    #[tokio::test]
    async fn nothing_is_read_from_a_browser_that_is_not_open() {
        let docs = site("Docs", "https://docs.example", Kind::Generic, None);
        let closed = Fake::new(vec![docs.clone()]).with_store();
        let id = "dddddddd-2222-4222-8222-000000000001";
        assert_eq!(
            call(&closed, "artifact_fetch", json!({"id": id})).await["status"],
            "ARTIFACT_UNAVAILABLE"
        );
        assert_eq!(
            call(&closed, "artifact_view", json!({"id": id})).await["status"],
            "ARTIFACT_UNAVAILABLE"
        );
        let listed = call(&closed, "artifact_list", json!({})).await;
        assert_eq!(listed, json!({"status": "OK", "data": {"artifacts": []}}));
        assert!(closed.store_calls.lock().unwrap().is_empty());
        // A site that is registered but is not the open one has nothing either.
        let other = site("Other", "https://other.example", Kind::Generic, None);
        let plane = Fake::new(vec![docs.clone(), other.clone()])
            .with_live(true, false, &docs)
            .with_store();
        let by_other = call(&plane, "artifact_list", json!({"site_id": "Other"})).await;
        assert_eq!(by_other["data"]["artifacts"], json!([]));
        assert_eq!(
            call(&plane, "artifact_list", json!({"site_id": "Nowhere"})).await["status"],
            "SITE_UNAVAILABLE"
        );
        assert!(plane.store_calls.lock().unwrap().is_empty());
    }

    #[tokio::test]
    async fn a_picture_is_viewed_only_if_it_is_a_small_png_or_jpeg() {
        let (_, plane) = docs_plane();
        let picture = png(8, 6, 600);
        let plane = plane.worker_capture("w1", picture.clone());
        let capture = plane.stored("w1");
        let result = call(&plane, "artifact_view", json!({"id": capture})).await;
        assert_eq!(result["isError"], false, "{result}");
        assert_eq!(result["content"][0]["type"], "image");
        assert_eq!(result["content"][0]["mimeType"], "image/png");
        assert_eq!(
            STANDARD
                .decode(result["content"][0]["data"].as_str().unwrap())
                .unwrap(),
            picture
        );
        let facts: Value =
            serde_json::from_str(result["content"][1]["text"].as_str().unwrap()).unwrap();
        assert_eq!(
            (
                facts["status"].clone(),
                facts["id"].clone(),
                facts["bytes"].clone()
            ),
            (json!("OK"), json!(capture), json!(600))
        );
        // A downloaded JPEG can be looked at too; a file that is no picture cannot.
        let jpeg = [0xffu8, 0xd8, 1, 2, 3, 0xff, 0xd9];
        let plane = plane.worker_download("d1", "photo.jpg", "image/jpeg", jpeg.to_vec());
        let photo = plane.stored("d1");
        let viewed = call(&plane, "artifact_view", json!({"id": photo})).await;
        assert_eq!(viewed["content"][0]["mimeType"], "image/jpeg");
        let (plane, text) = file(plane, "d2", b"not a picture");
        assert_eq!(
            call(&plane, "artifact_view", json!({"id": text})).await["status"],
            "ARTIFACT_UNAVAILABLE"
        );
        // A big picture is fetched as bytes instead; viewing it is not an acknowledgement of delivery.
        let big = vec![1u8; 3 * 1024 * 1024 + 10];
        let plane = plane.worker_download("d3", "big.jpg", "image/jpeg", big);
        let huge = plane.stored("d3");
        let refused = call(&plane, "artifact_view", json!({"id": huge})).await;
        assert_eq!(
            refused,
            json!({"status": "ARTIFACT_READ_BUSY", "use": "artifact_fetch"})
        );
        let calls = plane.store_calls.lock().unwrap().clone();
        assert!(
            calls.iter().all(|call| !call.starts_with("acknowledge")),
            "{calls:?}"
        );
    }

    #[tokio::test]
    async fn the_list_names_each_artifact_inside_its_site() {
        let (docs, plane) = docs_plane();
        let plane = plane.worker_capture("w1", png(3, 3, 200));
        let capture = plane.stored("w1");
        let (plane, download) = file(plane, "d1", b"abc");
        let site = docs.site_id.to_string();
        let listed = call(&plane, "artifact_list", json!({})).await;
        assert_eq!(listed["status"], "OK");
        assert_eq!(listed["site_id"], json!(site));
        let artifacts = listed["data"]["artifacts"].as_array().unwrap();
        assert_eq!(artifacts.len(), 2);
        let uris: Vec<_> = artifacts
            .iter()
            .map(|a| a["uri"].as_str().unwrap().to_owned())
            .collect();
        assert!(
            uris.contains(&format!("isoc-artifact://capture/{site}/{capture}")),
            "{uris:?}"
        );
        assert!(
            uris.contains(&format!("isoc-artifact://download/{site}/{download}")),
            "{uris:?}"
        );
        // Named by identifier or alias, the same site answers; anything else is refused.
        assert_eq!(
            call(&plane, "artifact_list", json!({"site_id": "docs"})).await["data"]["artifacts"]
                .as_array()
                .unwrap()
                .len(),
            2
        );
        assert_eq!(
            call(&plane, "artifact_list", json!({"site_id": site})).await["status"],
            "OK"
        );
        for bad in [
            json!({"site_id": 1}),
            json!({"site_id": ""}),
            json!({"x": 1}),
            json!([]),
        ] {
            assert_eq!(
                call(&plane, "artifact_list", bad.clone()).await,
                invalid(),
                "{bad}"
            );
        }
    }

    #[tokio::test]
    async fn a_chunk_of_an_upload_is_staged_only_while_the_ai_has_the_browser() {
        let content = b"hello";
        let chunk = json!({
            "upload_id": "11111111-1111-4111-8111-111111111111", "name": "a.txt", "mime_type": "text/plain",
            "total_bytes": 5, "sha256": hex(content), "offset": 0, "data_base64": STANDARD.encode(content),
        });
        let docs = site("Docs", "https://docs.example", Kind::Generic, None);
        // While the person has the browser nothing is staged.
        let human = Fake::new(vec![docs.clone()])
            .with_live(false, false, &docs)
            .with_store();
        let refused = call(&human, "file_put", chunk.clone()).await;
        assert_eq!(refused["status"], "HUMAN_CONTROL");
        assert!(human.store_calls.lock().unwrap().is_empty());
        // Otherwise the store takes it and the list shows the finished file.
        let (docs, plane) = docs_plane();
        let mut with_site = chunk.clone();
        with_site["site_id"] = json!("Docs");
        let done = call(&plane, "file_put", with_site).await;
        assert_eq!(done["status"], "OK", "{done}");
        assert_eq!(done["site_id"], json!(docs.site_id));
        assert_eq!(plane.store_calls.lock().unwrap().clone(), ["put"]);
        let listed = call(&plane, "artifact_list", json!({})).await;
        let kinds: Vec<_> = listed["data"]["artifacts"]
            .as_array()
            .unwrap()
            .iter()
            .map(|a| a["kind"].clone())
            .collect();
        assert_eq!(kinds, [json!("upload")]);
        // What the store refuses, the caller is told; arguments that are no object are invalid.
        let mut wrong = chunk.clone();
        wrong["sha256"] = json!("0".repeat(64));
        wrong["upload_id"] = json!("22222222-2222-4222-8222-222222222222");
        let answer = call(&plane, "file_put", wrong).await;
        assert_ne!(answer["status"], "OK", "{answer}");
        assert_eq!(call(&plane, "file_put", json!([])).await, invalid());
        let none = Fake::new(vec![]);
        assert_eq!(
            call(&none, "file_put", chunk).await["status"],
            "SITE_REQUIRED"
        );
    }
}
