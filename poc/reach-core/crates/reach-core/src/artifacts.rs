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
use reach_gateway::mcp::{resource_failure, BindingReply};
use reach_sync::Mutex;
use serde_json::{json, Map, Value};
use sha2::{Digest, Sha256};
use std::collections::HashMap;

const CHUNK_MIN: u64 = 1024;
/// A picture a model can look at: larger ones are fetched as bytes and looked at elsewhere.
const PREVIEW_LIMIT: u64 = 3 * 1024 * 1024;
const MAX_PNG: u64 = 8 * 1024 * 1024;
const MAX_OFFSET: i64 = 2_147_483_647;

pub(crate) fn is_artifact_tool(name: &str) -> bool {
    matches!(
        name,
        "artifact_list" | "artifact_fetch" | "artifact_view" | "artifact_retain" | "file_put"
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
        name: metadata["name"]
            .as_str()
            .map(str::to_owned)
            .unwrap_or_else(|| format!("{id}.png")),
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
    native_json: bool,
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
            for key in ["status", "expired_at", "message", "kind"] {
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
    let native_json = descriptor.spooled
        && descriptor.mime == "application/json"
        && metadata["source"] == "native_api"
        && metadata["mime_source"] == "core_generated"
        && metadata["scope"]["surface"] == "native_api";
    if request.preview
        && !native_json
        && !matches!(descriptor.mime.as_str(), "image/png" | "image/jpeg")
    {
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
    for key in [
        "width",
        "height",
        "sha256",
        "source_url",
        "source_title",
        "source_url_redacted",
        "tile",
        "application",
        "ai_client",
        "work_label",
        "captured_at",
        "name",
    ] {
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
        native_json,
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

/// A file a resource read hands out in one piece (`artifact_fetch` is the way to read a larger one in chunks).
const WHOLE_LIMIT: u64 = 8 * 1024 * 1024;
const RESOURCE_KINDS: [&str; 3] = ["capture", "download", "upload"];

/// What an `isoc-artifact://` URI names: `kind/id` (the member's open browser) or `kind/site/id`, in the work session
/// the URI leads with (`kind/ws_…/site/id`; without one, the connection's default work session), and for a file a byte
/// offset (`?offset=N`) to read one chunk of it.
pub(crate) struct ResourceUri {
    kind: &'static str,
    /// The work session the artifact belongs to, when the URI names one.
    pub(crate) work: Option<String>,
    pub(crate) site: Option<String>,
    id: String,
    offset: Option<u64>,
}

pub(crate) fn parse_resource(uri: &str) -> Option<ResourceUri> {
    let rest = uri.strip_prefix("isoc-artifact://")?;
    let (kind, rest) = rest.split_once('/')?;
    let kind = RESOURCE_KINDS.iter().find(|known| **known == kind)?;
    let (path, query) = match rest.split_once('?') {
        Some((path, query)) => (path, Some(query)),
        None => (rest, None),
    };
    let offset = match query {
        None => None,
        // Only a file is read by range; a capture is one picture.
        Some(query) if *kind != "capture" => {
            let digits = query.strip_prefix("offset=")?;
            let plain = digits.len() <= 16
                && !digits.is_empty()
                && digits.bytes().all(|b| b.is_ascii_digit())
                && (digits == "0" || !digits.starts_with('0'));
            Some(digits.parse::<u64>().ok().filter(|_| plain)?)
        }
        Some(_) => return None,
    };
    let mut parts = path.split('/').peekable();
    let work = match parts.peek() {
        Some(first) if first.starts_with("ws_") => {
            let work = parts.next()?;
            reach_lease::work::valid_id(work).then_some(work)?;
            Some(work)
        }
        _ => None,
    };
    let (site, id) = match (parts.next(), parts.next(), parts.next()) {
        (Some(id), None, _) => (None, id),
        (Some(site), Some(id), None) => (Some(site), id),
        _ => return None,
    };
    let site_ok = |site: &str| {
        !site.is_empty()
            && site.len() <= 64
            && site.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-')
    };
    if !is_file_id(id) || !site.is_none_or(site_ok) {
        return None;
    }
    Some(ResourceUri {
        kind,
        work: work.map(str::to_owned),
        site: site.map(str::to_owned),
        id: id.to_owned(),
        offset,
    })
}

/// A resource read of one artifact in `site` of `source`: `{contents: [resource]}`, or `None` for anything that is not
/// exactly what the URI names (another kind, another site, too large to hand out whole, past the end).
pub(crate) async fn resource<S: ArtifactSource + ?Sized>(
    source: &S,
    member: &str,
    site: &str,
    wanted: &ResourceUri,
    uri: &str,
) -> Option<Value> {
    let request = Request {
        preview: false,
        offset: match wanted.offset {
            Some(offset) => Some(i64::try_from(offset).ok()?),
            // A file is read from its start; a capture is read whole.
            None => (wanted.kind != "capture").then_some(0),
        },
        limit: wanted.offset.is_none().then_some(WHOLE_LIMIT),
    };
    let read = match read(source, member, site, &wanted.id, &request).await {
        Ok(read) => read,
        Err(answer) => return failed(&answer, wanted),
    };
    if !read
        .uri
        .starts_with(&format!("isoc-artifact://{}/", wanted.kind))
    {
        return None;
    }
    let total = read.summary["bytes"].as_u64()?;
    let mut resource = read.resource;
    match wanted.offset {
        None => {
            // More than a message may carry: the client is told where to read it in pieces.
            if total > WHOLE_LIMIT {
                return Some(busy());
            }
            let whole = read
                .chunk
                .as_ref()
                .is_none_or(|chunk| chunk.offset == 0 && chunk.next_offset.is_none());
            if !whole {
                return None;
            }
        }
        Some(offset) => {
            if resource["uri"] != format!("{}?offset={offset}", read.uri) {
                return None;
            }
        }
    }
    resource["uri"] = json!(uri);
    Some(json!({"contents": [resource]}))
}

/// The protocol error for a whole read that is not offered now: too large to carry in one message, or too many whole
/// reads under way (the Node gateway's `maxWholeReads`). It points at the chunked tool.
/// The service is on its way out for a restart: nothing was read, and the same read works in a moment.
pub(crate) fn coming_back() -> Value {
    resource_failure(
        -32603,
        "The service restarts. Read it again in a moment",
        json!({"status": "TRANSPORT_CLOSING", "reason": "service_restarting", "retry_after_ms": 20_000}),
    )
}

pub(crate) fn busy() -> Value {
    resource_failure(
        -32603,
        "Artifact read busy; fetch large artifacts in chunks with artifact_fetch",
        json!({"status": "ARTIFACT_READ_BUSY", "use": "artifact_fetch"}),
    )
}

/// What a failed read means to a resource read: an artifact that has expired (and was this kind of artifact) says so,
/// a busy store points at the chunked tool, anything else is as if there were no such artifact.
fn failed(answer: &Value, wanted: &ResourceUri) -> Option<Value> {
    match answer["status"].as_str()? {
        "ARTIFACT_EXPIRED" if answer["kind"] == wanted.kind => {
            let message = answer["message"].as_str()?;
            Some(resource_failure(
                -32602,
                message,
                json!({
                    "status": "ARTIFACT_EXPIRED",
                    "expired_at": answer["expired_at"],
                    "message": message,
                }),
            ))
        }
        "ARTIFACT_READ_BUSY" => Some(busy()),
        _ => None,
    }
}

/// How many whole reads (up to 8 MiB each, copied and encoded) one member may have under way at once.
const MAX_WHOLE_READS: usize = 2;

/// The whole reads under way, by member, so parallel readers cannot hold several large responses at once.
#[derive(Default)]
pub(crate) struct WholeReads(Mutex<HashMap<String, usize>>);

/// A place among a member's whole reads; it is given back when dropped, however the read ends.
pub(crate) struct WholeRead<'a> {
    reads: &'a WholeReads,
    member: String,
}

impl WholeReads {
    pub(crate) fn enter(&self, member: &str) -> Option<WholeRead<'_>> {
        let mut held = self
            .0
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        let count = held.entry(member.to_owned()).or_insert(0);
        if *count >= MAX_WHOLE_READS {
            return None;
        }
        *count += 1;
        Some(WholeRead {
            reads: self,
            member: member.to_owned(),
        })
    }
}

impl Drop for WholeRead<'_> {
    fn drop(&mut self) {
        let mut held = self
            .reads
            .0
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        if let Some(count) = held.get_mut(&self.member) {
            *count -= 1;
            if *count == 0 {
                held.remove(&self.member);
            }
        }
    }
}

impl ResourceUri {
    /// Read from the start to the end in one message (a file read by range is not).
    pub(crate) fn whole(&self) -> bool {
        self.offset.is_none()
    }
}

/// A resource read for the member: the artifact the URI names, in the site it names (else the member's open browser).
pub(crate) async fn member_resource(
    plane: &dyn Plane,
    member: &str,
    wanted: &ResourceUri,
    uri: &str,
) -> Option<Value> {
    let site = open_site(plane, member, wanted.site.as_deref())
        .await
        .ok()??;
    resource(plane, member, &site, wanted, uri).await
}

/// The artifacts a tool's answer names, as links: a capture (and each tile of one), and what a step downloaded or uploaded.
fn result_links(name: &str, body: &Value) -> Vec<Value> {
    let operation = name.strip_prefix("browser_").unwrap_or(name);
    let data = &body["data"];
    let mut items: Vec<&Value> = Vec::new();
    fn captured<'a>(data: &'a Value, items: &mut Vec<&'a Value>) {
        match data["tiles"].as_array() {
            Some(tiles) => items.extend(tiles),
            None => items.push(data),
        }
    }
    match operation {
        "batch" => {
            for step in data["results"].as_array().into_iter().flatten() {
                let op = step["op"].as_str().unwrap_or_default();
                if matches!(op, "capture" | "act_ref") && step["status"] == "OK" {
                    captured(&step["data"], &mut items);
                }
            }
            for step in data["results"].as_array().into_iter().flatten() {
                items.extend(step["data"]["downloads"].as_array().into_iter().flatten());
            }
        }
        _ => {
            if matches!(operation, "capture" | "act_ref") {
                captured(data, &mut items);
            }
            match data["downloads"].as_array() {
                Some(downloads) => items.extend(downloads),
                None if operation == "file_put" => items.push(data),
                None => {}
            }
        }
    }
    items
        .into_iter()
        .filter_map(|item| {
            // The result names the artifact inside its site; the store knows it by its own URI.
            let mut plain = item.clone();
            let given = item["uri"].as_str()?;
            // The store knows the artifact by its own URI: neither the work session nor the site is part of it.
            let own = crate::work::without_work(given);
            plain["uri"] = json!(own);
            if let Some(site) = item["site_id"].as_str() {
                plain["uri"] = json!(own.replacen(&format!("/{site}/"), "/", 1));
            }
            let descriptor = describe(&plain)?;
            (plain["uri"] == descriptor.uri).then(|| {
                json!({
                    "type": "resource_link", "uri": given, "name": descriptor.name,
                    "mimeType": descriptor.mime, "size": item["bytes"],
                })
            })
        })
        .collect()
}

/// For a client that follows links (protocol 2025-06-18 and later): an answer that names artifacts also links them.
pub(crate) fn linked(name: &str, reply: BindingReply) -> BindingReply {
    let BindingReply::Status(body) = reply else {
        return reply;
    };
    if body["status"] != "OK" {
        return BindingReply::Status(body);
    }
    let links = result_links(name, &body);
    if links.is_empty() {
        return BindingReply::Status(body);
    }
    let mut content = vec![json!({"type": "text", "text": body.to_string()})];
    content.extend(links);
    BindingReply::Result(json!({"isError": false, "content": content}))
}

/// The live site an artifact tool reads from: the one named, else the member's open browser. `None` when nothing is open
/// for it.
async fn open_site(
    plane: &dyn Plane,
    member: &str,
    site_id: Option<&str>,
) -> Result<Option<String>, Value> {
    // Only this work session's own browsers hold artifacts.
    let lives: Vec<_> = plane
        .lives(member)
        .await
        .into_iter()
        .filter(|live| !live.elsewhere)
        .collect();
    let wanted = match site_id {
        None => lives.first().map(|live| live.site.clone()),
        // The public Web context has artifacts of its own.
        Some(site_id) if plane.public_context(member).await.as_deref() == Some(site_id) => {
            return Ok(Some(site_id.to_owned()));
        }
        Some(site_id) => {
            let sites = plane.sites(member).map_err(status)?;
            Some(select(&sites, Some(site_id))?.site_id.to_string())
        }
    };
    Ok(wanted.filter(|wanted| lives.iter().any(|live| &live.site == wanted)))
}

/// The places this work session has artifacts in: its open registered sites, then its public Web context.
async fn open_places(plane: &dyn Plane, member: &str) -> Vec<String> {
    let mut places: Vec<_> = plane
        .lives(member)
        .await
        .into_iter()
        .filter(|live| !live.elsewhere)
        .map(|live| live.site)
        .collect();
    places.extend(plane.public_context(member).await);
    places
}

/// The site an artifact tool is about, open or not: what the member kept of a site is there to ask for after the site closed.
/// A public Web context is named by the identifier its results carry, also when it has ended. An artifact asked for without
/// a site is looked for in every place this work session has. `None` when no site was named and none is open.
async fn named_site(
    plane: &dyn Plane,
    member: &str,
    site_id: Option<&str>,
    id: Option<&str>,
) -> Result<Option<String>, Value> {
    let Some(site_id) = site_id else {
        let mut places = open_places(plane, member).await;
        if places.len() > 1 {
            for place in &places {
                let listed = plane.artifact(member, place, ArtifactOp::List).await;
                let Some(ArtifactAnswer::Reply(list)) = listed else {
                    continue;
                };
                let held = list.data.is_some_and(|data| {
                    let mut items = data["artifacts"].as_array().into_iter().flatten();
                    items.any(|item| item["id"].as_str().is_some_and(|own| Some(own) == id))
                });
                if held {
                    return Ok(Some(place.clone()));
                }
            }
        }
        return Ok((!places.is_empty()).then(|| places.swap_remove(0)));
    };
    let sites = plane.sites(member).map_err(status)?;
    match select(&sites, Some(site_id)) {
        Ok(site) => Ok(Some(site.site_id.to_string())),
        Err(_) if plane.public_context(member).await.as_deref() == Some(site_id) => {
            Ok(Some(site_id.to_owned()))
        }
        // The context of an ended Work: what was kept of it is there under its own identifier, and nothing else is.
        Err(refusal)
            if refusal["status"] == "SITE_UNAVAILABLE" && id.is_some() && is_file_id(site_id) =>
        {
            Ok(Some(site_id.to_owned()))
        }
        Err(refusal) => Err(refusal),
    }
}

/// What every place of this work session holds, in one list: each artifact is named inside its own place.
async fn list_everything(plane: &dyn Plane, member: &str, places: Vec<String>) -> Value {
    let mut all = Map::new();
    let mut seen = std::collections::HashSet::new();
    for place in places {
        let answer = serve(plane, member, Some(place), "artifact_list", Map::new()).await;
        let (BindingReply::Status(answer) | BindingReply::Result(answer)) = answer;
        if answer["status"] != "OK" {
            return answer;
        }
        for (key, value) in answer["data"].as_object().into_iter().flatten() {
            match value {
                Value::Array(items) => {
                    let into = all.entry(key.clone()).or_insert_with(|| json!([]));
                    let into = into.as_array_mut().expect("a list");
                    into.extend(
                        items
                            .iter()
                            .filter(|item| {
                                item["id"]
                                    .as_str()
                                    .is_none_or(|id| seen.insert(id.to_owned()))
                            })
                            .cloned(),
                    );
                }
                Value::Number(count) => {
                    let sum = all.get(key).and_then(Value::as_u64).unwrap_or(0);
                    all.insert(key.clone(), json!(sum + count.as_u64().unwrap_or(0)));
                }
                other => {
                    all.insert(key.clone(), other.clone());
                }
            }
        }
    }
    json!({"status": "OK", "data": all})
}

/// A file a Work that has ended left the member, by the link its answer carried.
pub(crate) async fn left_resource(
    plane: &dyn Plane,
    member: &str,
    wanted: &ResourceUri,
    uri: &str,
) -> Option<Value> {
    resource(plane, member, wanted.site.as_deref()?, wanted, uri).await
}

fn refusal(reply: reach_artifact::Reply) -> Value {
    let mut result = json!({"status":reply.status});
    if let Some(data) = reply.data {
        result["data"] = data;
    }
    result
}

/// Keeps a picture the member's browser took, beyond the browser's own session: the answer says where it is kept.
async fn artifact_retain(plane: &dyn Plane, member: &str, arguments: Value) -> Value {
    let Value::Object(mut input) = arguments else {
        return invalid();
    };
    let site_id = match input.remove("site_id") {
        None => None,
        Some(Value::String(id)) if !id.is_empty() && alias_length(&id) <= ALIAS_LIMIT => Some(id),
        Some(_) => return invalid(),
    };
    let id = match input.remove("id") {
        Some(Value::String(id)) if is_file_id(&id) => id,
        _ => return invalid(),
    };
    if !input.is_empty() {
        return invalid();
    }
    let site = match named_site(plane, member, site_id.as_deref(), Some(&id)).await {
        Ok(site) => site.unwrap_or_default(),
        Err(refusal) => return refusal,
    };
    match plane
        .artifact(member, &site, ArtifactOp::Retain { id })
        .await
    {
        Some(ArtifactAnswer::Reply(kept)) if kept.status == "OK" => {
            json!({"status": "OK", "data": kept.data.unwrap_or(Value::Null)})
        }
        Some(ArtifactAnswer::Reply(refused)) => refusal(refused),
        _ => unavailable(),
    }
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
        Some(ArtifactAnswer::Reply(refused)) => annotate(refusal(refused), &id, None),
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
    if name == "artifact_retain" {
        return Some(BindingReply::Status(
            artifact_retain(plane, member, arguments).await,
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
    if list && site_id.is_none() && input.is_empty() {
        let places = open_places(plane, member).await;
        if places.len() > 1 {
            return reply(list_everything(plane, member, places).await);
        }
    }
    let id = input.get("id").and_then(Value::as_str);
    let site = match named_site(plane, member, site_id.as_deref(), id).await {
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
        let answer = source
            .artifact_op(
                member,
                site.as_deref().unwrap_or_default(),
                ArtifactOp::List,
            )
            .await;
        return reply(match (site, answer) {
            (Some(site), Some(ArtifactAnswer::Reply(list))) if list.status == "OK" => annotate(
                json!({"status": "OK", "data": list.data.unwrap_or(Value::Null)}),
                &site,
                None,
            ),
            // No site was named and none is open: what the member kept of any site, each as its own site's.
            (None, Some(ArtifactAnswer::Reply(list))) if list.status == "OK" => {
                let mut data = list.data.unwrap_or(Value::Null);
                if let Some(items) = data.get_mut("artifacts").and_then(Value::as_array_mut) {
                    for item in items {
                        let own = item["site_id"].as_str().unwrap_or_default().to_owned();
                        let stamped = annotate(json!({"data": item.clone()}), &own, None);
                        *item = stamped["data"].clone();
                    }
                }
                json!({"status": "OK", "data": data})
            }
            (_, Some(ArtifactAnswer::Reply(refused))) if refused.status != "OK" => refusal(refused),
            // Nothing is open and nothing was kept, so nothing is stored.
            _ => json!({"status": "OK", "data": {"artifacts": []}}),
        });
    }
    let view = name == "artifact_view";
    let shaped = input.contains_key("id")
        && input
            .keys()
            .all(|key| key == "id" || !view && matches!(key.as_str(), "offset" | "limit"));
    if !shaped {
        return reply(unavailable());
    }
    // A site that is not open (or none) is still asked: what the member kept of it is read from their evidence.
    let site = site.unwrap_or_default();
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
    let mut read = match read(source, member, &site, id, &request).await {
        Ok(read) => read,
        Err(mut answer) => {
            // The kind is for a resource read to match against its URI; the tool's answer never shows it.
            if let Some(answer) = answer.as_object_mut() {
                answer.remove("kind");
            }
            return reply(answer);
        }
    };
    // Native JSON files are Work/site resources even when served as chunks.
    // Preserve the unqualified descriptor used by the store and resource reader.
    if read.native_json {
        let qualified = crate::pages::annotate(
            json!({"data":{"uri":read.uri},"resource_uri":read.resource["uri"]}),
            &site,
            None,
        );
        read.uri = qualified["data"]["uri"]
            .as_str()
            .expect("qualified descriptor")
            .to_owned();
        read.resource["uri"] = qualified["resource_uri"].clone();
    }
    if view && !read.native_json {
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

/// An artifact a Work that has ended left, as a list of another Work names it: under its own Work and site.
pub(crate) fn left_item(item: &Value) -> Value {
    let mut row = Map::new();
    for key in [
        "id",
        "work_session",
        "site_id",
        "kind",
        "name",
        "mime_type",
        "bytes",
        "sha256",
        "source",
        "captured_at",
        "expires_at",
    ] {
        if let Some(value) = item.get(key) {
            row.insert(key.into(), value.clone());
        }
    }
    Value::Object(row)
}

/// Allowlist only display and retrieval metadata. Coverage is unknown unless independently supplied.
pub(crate) fn owner_item(item: &Value) -> Value {
    let mut row = Map::new();
    for key in [
        "id",
        "work_session",
        "site_id",
        "kind",
        "mime_type",
        "bytes",
        "sha256",
        "retained",
        "expires_at",
        "coverage",
    ] {
        row.insert(key.into(), item[key].clone());
    }
    Value::Object(row)
}

pub(crate) fn live_items(data: Option<Value>, work: &str, site: &str) -> Vec<Value> {
    data.and_then(|d| d["artifacts"].as_array().cloned())
        .unwrap_or_default()
        .iter()
        .map(|item| {
            let mut row = owner_item(item);
            row["work_session"] = json!(work);
            row["site_id"] = json!(site);
            row["retained"] = json!(false);
            row
        })
        .collect()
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

    async fn read_resource(plane: &Fake, uri: &str) -> Option<Value> {
        let wanted = parse_resource(uri)?;
        member_resource(plane, "alice", &wanted, uri).await
    }

    /// The store, the schema, the server and the web server before it are to mean the same chunk.
    #[test]
    fn a_chunk_is_the_same_size_wherever_it_is_counted() {
        assert_eq!(FILE_CHUNK, reach_gateway::limits::FILE_CHUNK as u64);
        let nginx = include_str!("../../../deploy/nginx.example.conf");
        let largest = reach_gateway::limits::FILE_CALL.div_ceil(1024);
        assert!(nginx.contains(&format!("client_max_body_size {largest}k;")));
    }

    #[test]
    fn a_resource_uri_names_one_artifact_and_nothing_else() {
        let id = "11111111-1111-4111-8111-111111111111";
        let site = "22222222-2222-4222-8222-222222222222";
        let desktop = "a".repeat(64);
        for uri in [
            format!("isoc-artifact://capture/{id}"),
            format!("isoc-artifact://download/{site}/{id}"),
            format!("isoc-artifact://capture/{desktop}/{id}"),
            format!("isoc-artifact://upload/{id}?offset=0"),
            format!("isoc-artifact://download/{id}?offset=4096"),
            format!("isoc-artifact://capture/ws_0123456789abcdef0123456789abcdef/{site}/{id}"),
            format!("isoc-artifact://download/ws_0123456789abcdef0123456789abcdef/{id}?offset=0"),
            format!("isoc-artifact://download/{site}/{id}?offset=9999999999999999"),
        ] {
            assert!(parse_resource(&uri).is_some(), "{uri}");
        }
        for uri in [
            "isoc-artifact://capture/not-an-id".to_owned(),
            format!("isoc-artifact://other/{id}"),
            format!("https://example.com/{id}"),
            format!("isoc-artifact://capture/{id}?offset=0"),
            format!("isoc-artifact://download/{id}?offset=01"),
            format!("isoc-artifact://download/{id}?offset=-1"),
            format!("isoc-artifact://download/{id}?offset="),
            format!("isoc-artifact://download/{id}?offset=0&x=1"),
            format!("isoc-artifact://download/{id}?range=1"),
            format!("isoc-artifact://download/{id}?offset=10000000000000000"),
            format!("isoc-artifact://download/{id}/"),
            format!("isoc-artifact://download/a/b/{id}"),
            format!("isoc-artifact://capture/ws_short/{site}/{id}"),
            format!("isoc-artifact://capture/ws_0123456789abcdef0123456789abcdef/{site}/{id}/x"),
            format!("isoc-artifact://capture/ws_0123456789abcdef0123456789abcdef/ws_0123456789abcdef0123456789abcdef/{id}"),
            format!("isoc-artifact://download//{id}"),
            format!("isoc-artifact://download/{}/{id}", "a".repeat(65)),
            format!("isoc-artifact://download/si%2Fte/{id}"),
        ] {
            assert!(parse_resource(&uri).is_none(), "{uri}");
        }
    }

    #[tokio::test]
    async fn a_resource_read_hands_out_the_artifact_the_uri_names_and_no_other() {
        let (docs, plane) = docs_plane();
        let picture = png(10, 20, 4096);
        let plane = plane.worker_capture("w1", picture.clone());
        let capture = plane.stored("w1");
        let content: Vec<u8> = (0..3000u32).map(|n| (n % 251) as u8).collect();
        let (plane, small) = file(plane, "d1", &content);
        let big: Vec<u8> = (0..600 * 1024u32).map(|n| (n % 241) as u8).collect();
        let (plane, large) = file(plane, "d2", &big);
        let site = docs.site_id.to_string();
        let blob_of = |read: &Value| {
            STANDARD
                .decode(read["contents"][0]["blob"].as_str().unwrap())
                .unwrap()
        };

        // A capture, by the URI a result names it with or the one the store knows.
        for uri in [
            format!("isoc-artifact://capture/{capture}"),
            format!("isoc-artifact://capture/{site}/{capture}"),
        ] {
            let read = read_resource(&plane, &uri).await.expect(&uri);
            assert_eq!(read["contents"].as_array().unwrap().len(), 1);
            assert_eq!(read["contents"][0]["uri"], json!(uri));
            assert_eq!(read["contents"][0]["mimeType"], "image/png");
            assert_eq!(blob_of(&read), picture);
        }
        // A file is read whole, even one larger than a chunk, and keeps its own type.
        for (id, expected) in [(&small, &content), (&large, &big)] {
            let uri = format!("isoc-artifact://download/{site}/{id}");
            let read = read_resource(&plane, &uri).await.expect(&uri);
            assert_eq!(read["contents"][0]["uri"], json!(uri));
            assert_eq!(read["contents"][0]["mimeType"], "application/octet-stream");
            assert_eq!(&blob_of(&read), expected);
        }
        // A range of a file is the bytes from there, under the URI that asked for them.
        let uri = format!("isoc-artifact://download/{small}?offset=1024");
        let read = read_resource(&plane, &uri).await.expect(&uri);
        assert_eq!(read["contents"][0]["uri"], json!(uri));
        assert_eq!(blob_of(&read), content[1024..]);
        // The URI names the kind, the site and the artifact exactly.
        let strangers = [
            format!("isoc-artifact://download/{capture}"),
            format!("isoc-artifact://capture/{small}"),
            format!("isoc-artifact://upload/{small}"),
            format!(
                "isoc-artifact://capture/{}",
                "33333333-3333-4333-8333-333333333333"
            ),
            format!(
                "isoc-artifact://capture/{}/{capture}",
                "44444444-4444-4444-8444-444444444444"
            ),
            format!("isoc-artifact://download/{small}?offset=3000"),
            format!("isoc-artifact://download/{small}?offset=99999"),
        ];
        for uri in strangers {
            assert!(read_resource(&plane, &uri).await.is_none(), "{uri}");
        }
        // Nothing is open for a member whose browser is closed.
        let closed = Fake::new(vec![]);
        let uri = format!("isoc-artifact://capture/{capture}");
        assert!(read_resource(&closed, &uri).await.is_none());
    }

    #[tokio::test]
    async fn a_resource_that_cannot_be_handed_out_says_why_and_where_to_read_it_instead() {
        let (_, plane) = docs_plane();
        let plane = plane.worker_capture("w1", png(10, 20, 4096));
        let capture = plane.stored("w1");
        let (plane, small) = file(plane, "d1", &[7u8; 300]);
        // More than one message may carry: the client is pointed at the chunked tool, and the chunk is still readable.
        let huge: Vec<u8> = vec![3u8; 8 * 1024 * 1024 + 1];
        let (plane, large) = file(plane, "d2", &huge);
        let uri = format!("isoc-artifact://download/{large}");
        assert_eq!(read_resource(&plane, &uri).await, Some(busy()));
        let error = &busy()["error"];
        assert_eq!(error["code"], -32603);
        assert_eq!(
            error["data"],
            json!({"status": "ARTIFACT_READ_BUSY", "use": "artifact_fetch"})
        );
        let ranged = read_resource(&plane, &format!("{uri}?offset=0"))
            .await
            .unwrap();
        assert!(ranged.get("error").is_none() && ranged["contents"][0]["blob"].is_string());

        // An artifact whose time has passed says so, but only to a URI that names its kind.
        plane.advance(2 * 60 * 60 * 1000);
        let gone = read_resource(&plane, &format!("isoc-artifact://download/{small}"))
            .await
            .expect("an expired file is not an unknown one");
        assert_eq!(gone["error"]["code"], -32602);
        assert_eq!(gone["error"]["data"]["status"], "ARTIFACT_EXPIRED");
        assert!(gone["error"]["data"]["expired_at"].is_string());
        assert_eq!(gone["error"]["message"], gone["error"]["data"]["message"]);
        assert!(gone["error"]["data"].get("kind").is_none());
        assert!(
            read_resource(&plane, &format!("isoc-artifact://capture/{small}"))
                .await
                .is_none()
        );
        let shot = read_resource(&plane, &format!("isoc-artifact://capture/{capture}"))
            .await
            .unwrap();
        assert_eq!(shot["error"]["message"], "Capture it again.");
        assert!(
            read_resource(&plane, &format!("isoc-artifact://download/{capture}"))
                .await
                .is_none()
        );
        // The tool's own answer for the same artifact does not show the kind.
        let fetched = call(&plane, "artifact_fetch", json!({"id": small})).await;
        assert_eq!(fetched["status"], "ARTIFACT_EXPIRED");
        assert!(fetched.get("kind").is_none(), "{fetched}");
    }

    #[test]
    fn a_member_has_a_few_whole_reads_under_way_and_gets_the_place_back_when_one_ends() {
        let reads = WholeReads::default();
        let first = reads.enter("alice").expect("first");
        let second = reads.enter("alice").expect("second");
        assert!(reads.enter("alice").is_none(), "a third is turned away");
        let other = reads
            .enter("bob")
            .expect("another member has places of their own");
        drop(first);
        let third = reads.enter("alice").expect("a place is given back");
        assert!(reads.enter("alice").is_none());
        drop((second, third, other));
        assert!(
            reads.0.lock().unwrap().is_empty(),
            "nothing is kept for members with no reads"
        );
        assert!(reads.enter("alice").is_some());
    }

    fn body_of(reply: BindingReply) -> (bool, Value) {
        match reply {
            BindingReply::Status(value) => (false, value),
            BindingReply::Result(value) => (true, value),
        }
    }

    #[tokio::test]
    async fn an_answer_that_names_artifacts_links_them_and_one_that_names_none_is_left_alone() {
        let (_, plane) = docs_plane();
        let plane = plane
            .worker_capture("w1", png(10, 20, 4096))
            .worker_capture("w2", png(10, 20, 2048));
        let (first, second) = (plane.stored("w1"), plane.stored("w2"));
        let (plane, report) = file(plane, "d1", &[1u8; 300]);
        let listed = call(&plane, "artifact_list", json!({})).await;
        let items = listed["data"]["artifacts"].as_array().unwrap().clone();
        let item = |id: &str| {
            items
                .iter()
                .find(|item| item["id"] == json!(id))
                .unwrap()
                .clone()
        };
        let (shot, other, download) = (item(&first), item(&second), item(&report));
        let ok = |data: Value| BindingReply::Status(json!({"status": "OK", "data": data}));
        let links = |reply: BindingReply| {
            let (result, value) = body_of(reply);
            assert!(result, "{value}");
            assert_eq!(value["isError"], false);
            let content = value["content"].as_array().unwrap();
            assert_eq!(content[0]["type"], "text");
            content[1..].to_vec()
        };

        // A capture links itself, under the URI the answer gave it.
        let found = links(linked("browser_capture", ok(shot.clone())));
        assert_eq!(
            found,
            [json!({
                "type": "resource_link", "uri": shot["uri"], "name": format!("{first}.png"),
                "mimeType": "image/png", "size": 4096,
            })]
        );
        // The text still says what the answer said.
        let (_, value) = body_of(linked("browser_capture", ok(shot.clone())));
        let said: Value =
            serde_json::from_str(value["content"][0]["text"].as_str().unwrap()).unwrap();
        assert_eq!(said, json!({"status": "OK", "data": shot}));
        // Each tile of a capture, and the downloads of any answer.
        let tiles = links(linked(
            "browser_capture",
            ok(json!({"tiles": [shot, other]})),
        ));
        assert_eq!(tiles.len(), 2);
        let downloaded = links(linked(
            "browser_act_ref",
            ok(json!({"downloads": [download]})),
        ));
        assert_eq!(downloaded.len(), 1);
        assert_eq!(downloaded[0]["name"], "report.bin");
        assert_eq!(downloaded[0]["mimeType"], "application/octet-stream");
        assert_eq!(downloaded[0]["size"], 300);
        // A batch links what its captures and its downloads name, and only the captures that succeeded.
        let batch = links(linked(
            "browser_batch",
            ok(json!({"results": [
                {"op": "capture", "status": "OK", "data": shot},
                {"op": "act_ref", "status": "TARGET_NOT_FOUND", "data": other},
                {"op": "observe", "status": "OK", "data": {"downloads": [download]}},
            ]})),
        ));
        assert_eq!(
            batch
                .iter()
                .map(|link| link["uri"].clone())
                .collect::<Vec<_>>(),
            [shot["uri"].clone(), download["uri"].clone()]
        );
        // A finished upload names its file.
        let put = links(linked("file_put", ok(download.clone())));
        assert_eq!(put.len(), 1);

        // Nothing to link, nothing changed: the answer stays a plain status.
        for (name, reply) in [
            ("browser_observe", ok(json!({"title": "Docs"}))),
            ("browser_navigate", ok(shot.clone())),
            (
                "browser_capture",
                BindingReply::Status(json!({"status": "HUMAN_CONTROL"})),
            ),
        ] {
            let (result, value) = body_of(linked(name, reply));
            assert!(!result, "{name}: {value}");
        }
        // What the answer names must be what the store says: a changed URI or a missing size links nothing.
        let mut forged = shot.clone();
        forged["uri"] = json!(format!(
            "isoc-artifact://capture/{}/{second}",
            shot["site_id"].as_str().unwrap()
        ));
        let mut sizeless = shot.clone();
        sizeless.as_object_mut().unwrap().remove("bytes");
        for item in [forged, sizeless] {
            let (result, value) = body_of(linked("browser_capture", ok(item)));
            assert!(!result, "{value}");
        }
        // An answer that is already a full result passes through.
        let (result, value) = body_of(linked(
            "browser_capture",
            BindingReply::Result(json!({"isError": false, "content": []})),
        ));
        assert!(result && value["content"].as_array().unwrap().is_empty());
    }

    #[tokio::test]
    async fn a_capture_is_kept_by_asking_for_it_by_id() {
        let (_, plane) = docs_plane();
        let plane = plane.worker_capture("w1", png(8, 6, 600));
        let capture = plane.stored("w1");
        let kept = call(&plane, "artifact_retain", json!({"id": capture})).await;
        assert_eq!(kept["status"], "OK", "{kept}");
        assert_eq!(kept["data"]["id"], json!(capture));
        assert_eq!(kept["data"]["retained"], true);
        // Asking again changes nothing, and the picture is still listed and readable.
        let again = call(&plane, "artifact_retain", json!({"id": capture})).await;
        assert_eq!(again["status"], "OK");
        let listed = call(&plane, "artifact_list", json!({})).await;
        assert_eq!(listed["data"]["artifacts"][0]["id"], json!(capture));
        assert_eq!(listed["data"]["artifacts"][0]["retained"], true);
    }

    #[tokio::test]
    async fn keeping_takes_an_id_and_a_site_and_nothing_else() {
        let (_, plane) = docs_plane();
        for bad in [
            json!({}),
            json!({"id": "not-an-id"}),
            json!({"id": 7}),
            json!({"id": "dddddddd-2222-4222-8222-000000000001", "extra": true}),
            json!({"id": "dddddddd-2222-4222-8222-000000000001", "site_id": 3}),
            json!({"id": "dddddddd-2222-4222-8222-000000000001", "site_id": ""}),
            json!("dddddddd-2222-4222-8222-000000000001"),
        ] {
            assert_eq!(
                call(&plane, "artifact_retain", bad.clone()).await["status"],
                "INVALID_INPUT",
                "{bad}"
            );
        }
        // What is not there cannot be kept, and a site nobody has is refused as every artifact tool does.
        let missing = "dddddddd-2222-4222-8222-0000000000ff";
        assert_eq!(
            call(&plane, "artifact_retain", json!({"id": missing})).await["status"],
            "NOT_OBSERVED"
        );
        assert_eq!(
            call(
                &plane,
                "artifact_retain",
                json!({"id": missing, "site_id": "Nowhere"})
            )
            .await["status"],
            "SITE_UNAVAILABLE"
        );
    }

    #[tokio::test]
    async fn nothing_is_kept_from_a_browser_that_is_not_open_unless_it_was_kept_before() {
        let docs = site("Docs", "https://docs.example", Kind::Generic, None);
        let closed = Fake::new(vec![docs]).with_store();
        let id = "dddddddd-2222-4222-8222-000000000001";
        assert_eq!(
            call(&closed, "artifact_retain", json!({"id": id})).await["status"],
            "ARTIFACT_UNAVAILABLE"
        );
        assert!(closed.store_calls.lock().unwrap().is_empty());
    }

    /// An artifact source that holds what the member kept of two sites, as the Core's evidence does once the sites closed.
    struct Kept;

    impl ArtifactSource for Kept {
        fn artifact_op<'a>(
            &'a self,
            _: &'a str,
            site: &'a str,
            operation: ArtifactOp,
        ) -> futures_util::future::BoxFuture<'a, Option<ArtifactAnswer>> {
            Box::pin(async move {
                assert!(matches!(operation, ArtifactOp::List));
                let items: Vec<Value> = [("docs", "a"), ("mail", "b")]
                    .into_iter()
                    .filter(|(own, _)| site.is_empty() || *own == site)
                    .map(|(own, id)| {
                        json!({"id": id, "uri": format!("isoc-artifact://capture/{id}"), "site_id": own})
                    })
                    .collect();
                Some(ArtifactAnswer::Reply(reach_artifact::Reply {
                    status: "OK",
                    data: Some(json!({"artifacts": items})),
                }))
            })
        }
    }

    #[tokio::test]
    async fn kept_evidence_is_listed_after_its_site_closed_each_inside_its_own_site() {
        let BindingReply::Status(listed) =
            serve(&Kept, "alice", None, "artifact_list", Map::new()).await
        else {
            panic!("a status answer");
        };
        assert_eq!(listed["status"], "OK");
        let items = listed["data"]["artifacts"].as_array().unwrap();
        assert_eq!(items.len(), 2);
        assert_eq!(items[0]["uri"], "isoc-artifact://capture/docs/a");
        assert_eq!(items[1]["uri"], "isoc-artifact://capture/mail/b");
        assert_eq!(items[1]["site_id"], "mail");
        // Naming a closed site lists that site's evidence only.
        let BindingReply::Status(named) = serve(
            &Kept,
            "alice",
            Some("mail".into()),
            "artifact_list",
            Map::new(),
        )
        .await
        else {
            panic!("a status answer");
        };
        assert_eq!(named["data"]["artifacts"].as_array().unwrap().len(), 1);
        assert_eq!(named["data"]["artifacts"][0]["site_id"], "mail");
    }
}
