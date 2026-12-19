use serde_json::Value;
use std::collections::BTreeMap;

pub const HEADER_BYTES: usize = 36;
pub const MAX_PAYLOAD: usize = 4096;
pub const MAX_IN_FLIGHT: usize = 256;
const MAGIC: &[u8; 4] = b"WIPC";

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
#[repr(u8)]
pub enum Kind {
    Hello = 1,
    HelloAck = 2,
    Request = 3,
    Response = 4,
    Event = 5,
    Cancel = 6,
    Credit = 7,
    Error = 8,
    Ping = 9,
    Pong = 10,
    Goodbye = 11,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
#[allow(non_camel_case_types)]
#[repr(u16)]
pub enum ErrorCode {
    BAD_MAGIC = 1,
    VERSION_MISMATCH = 2,
    UNKNOWN_KIND = 3,
    RESERVED_FLAGS = 4,
    PAYLOAD_TOO_LARGE = 5,
    TRUNCATED_FRAME = 6,
    BAD_CONTROL = 7,
    FIELD_RANGE = 8,
    DUPLICATE_REQUEST = 9,
    FUTURE_GENERATION = 10,
    CREDIT_VIOLATION = 11,
    BAD_HANDSHAKE = 12,
    // Local API error. It has no wire code.
    DECODER_CLOSED = 0,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Header {
    pub version: u8,
    pub kind: u8,
    pub flags: u16,
    pub id: u64,
    pub generation: u64,
    pub deadline: u64,
}

#[derive(Debug, PartialEq)]
pub struct Frame {
    pub header: Header,
    pub payload: Value,
}

fn known(kind: u8) -> bool {
    (Kind::Hello as u8..=Kind::Goodbye as u8).contains(&kind)
}

fn validate(header: Header, length: usize, limit: usize) -> Result<(), ErrorCode> {
    if header.version != 1 {
        return Err(ErrorCode::VERSION_MISMATCH);
    }
    if header.flags & !1 != 0 {
        return Err(ErrorCode::RESERVED_FLAGS);
    }
    if length > limit {
        return Err(ErrorCode::PAYLOAD_TOO_LARGE);
    }
    if !known(header.kind) && header.flags & 1 == 0 {
        return Err(ErrorCode::UNKNOWN_KIND);
    }
    Ok(())
}

fn parse_control(bytes: &[u8]) -> Result<Value, ErrorCode> {
    let value: Value = serde_json::from_slice(bytes).map_err(|_| ErrorCode::BAD_CONTROL)?;
    if !value.is_object() {
        return Err(ErrorCode::BAD_CONTROL);
    }

    // Scan serialized nesting so a last-wins duplicate key cannot hide excessive depth.
    let (mut depth, mut quoted, mut escaped) = (0, false, false);
    for &byte in bytes {
        if escaped {
            escaped = false;
        } else if quoted && byte == b'\\' {
            escaped = true;
        } else if byte == b'"' {
            quoted = !quoted;
        } else if !quoted {
            match byte {
                b'{' | b'[' => {
                    depth += 1;
                    if depth > 32 {
                        return Err(ErrorCode::BAD_CONTROL);
                    }
                }
                b'}' | b']' => depth -= 1,
                _ => (),
            }
        }
    }
    Ok(value)
}

pub fn encode_frame(header: Header, payload: &[u8]) -> Result<Vec<u8>, ErrorCode> {
    validate(header, payload.len(), MAX_PAYLOAD)?;
    parse_control(payload)?;
    let mut bytes = Vec::with_capacity(HEADER_BYTES + payload.len());
    bytes.extend_from_slice(MAGIC);
    bytes.extend([header.version, header.kind]);
    bytes.extend(header.flags.to_be_bytes());
    bytes.extend(header.id.to_be_bytes());
    bytes.extend(header.generation.to_be_bytes());
    bytes.extend(header.deadline.to_be_bytes());
    bytes.extend((payload.len() as u32).to_be_bytes());
    bytes.extend_from_slice(payload);
    Ok(bytes)
}

pub struct FrameDecoder {
    limit: usize,
    bytes: [u8; HEADER_BYTES],
    used: usize,
    body: Option<(Header, Vec<u8>, usize)>,
    closed: bool,
}

impl Default for FrameDecoder {
    fn default() -> Self {
        Self::new(MAX_PAYLOAD).expect("default payload limit is valid")
    }
}

impl FrameDecoder {
    pub fn new(limit: usize) -> Result<Self, ErrorCode> {
        if limit > MAX_PAYLOAD {
            return Err(ErrorCode::FIELD_RANGE);
        }
        Ok(Self {
            limit,
            bytes: [0; HEADER_BYTES],
            used: 0,
            body: None,
            closed: false,
        })
    }

    pub fn retained_bytes(&self) -> usize {
        HEADER_BYTES + self.body.as_ref().map_or(0, |(_, body, _)| body.capacity())
    }

    fn close(&mut self) {
        self.closed = true;
        self.body = None;
    }

    pub fn feed(&mut self, bytes: &[u8], emit: impl FnMut(Frame, usize)) -> Result<(), ErrorCode> {
        self.feed_with_skip(bytes, emit, |_, _| {})
    }

    pub fn feed_with_skip(
        &mut self,
        bytes: &[u8],
        emit: impl FnMut(Frame, usize),
        skip: impl FnMut(Header, usize),
    ) -> Result<(), ErrorCode> {
        if self.closed {
            return Err(ErrorCode::DECODER_CLOSED);
        }
        let result = self.consume(bytes, emit, skip);
        if result.is_err() {
            self.close();
        }
        result
    }

    fn consume(
        &mut self,
        mut bytes: &[u8],
        mut emit: impl FnMut(Frame, usize),
        mut skip: impl FnMut(Header, usize),
    ) -> Result<(), ErrorCode> {
        while !bytes.is_empty() {
            if self.body.is_none() {
                copy_prefix(&mut bytes, &mut self.bytes, &mut self.used);
                if self.used < HEADER_BYTES {
                    break;
                }
                let h = &self.bytes;
                if &h[..4] != MAGIC {
                    return Err(ErrorCode::BAD_MAGIC);
                }
                let header = Header {
                    version: h[4],
                    kind: h[5],
                    flags: u16::from_be_bytes(h[6..8].try_into().unwrap()),
                    id: u64::from_be_bytes(h[8..16].try_into().unwrap()),
                    generation: u64::from_be_bytes(h[16..24].try_into().unwrap()),
                    deadline: u64::from_be_bytes(h[24..32].try_into().unwrap()),
                };
                let length = u32::from_be_bytes(h[32..36].try_into().unwrap()) as usize;
                validate(header, length, self.limit)?;
                self.body = Some((header, vec![0; length], 0));
            }
            let (header, body, used) = self.body.as_mut().unwrap();
            copy_prefix(&mut bytes, body, used);
            if *used == body.len() {
                let payload = parse_control(body)?;
                let header = *header;
                let wire_bytes = HEADER_BYTES + body.len();
                self.used = 0;
                self.body = None;
                if known(header.kind) {
                    emit(Frame { header, payload }, wire_bytes);
                } else {
                    skip(header, wire_bytes);
                }
            }
        }
        Ok(())
    }

    pub fn finish(&mut self) -> Result<(), ErrorCode> {
        if self.closed {
            return Err(ErrorCode::DECODER_CLOSED);
        }
        self.close();
        if self.used != 0 {
            return Err(ErrorCode::TRUNCATED_FRAME);
        }
        Ok(())
    }
}

fn copy_prefix(source: &mut &[u8], target: &mut [u8], used: &mut usize) {
    let count = source.len().min(target.len() - *used);
    target[*used..*used + count].copy_from_slice(&source[..count]);
    *source = &source[count..];
    *used += count;
}

#[derive(Default)]
pub struct CreditWindow {
    frames: u64,
    bytes: u64,
}

impl CreditWindow {
    pub fn available(&self) -> (u64, u64) {
        (self.frames, self.bytes)
    }

    pub fn grant(&mut self, frames: u64, bytes: u64) {
        self.frames = self.frames.saturating_add(frames);
        self.bytes = self.bytes.saturating_add(bytes);
    }

    pub fn take(&mut self, wire_bytes: u64) -> bool {
        if self.frames == 0 || self.bytes < wire_bytes {
            return false;
        }
        self.frames -= 1;
        self.bytes -= wire_bytes;
        true
    }
}

fn version_set(versions: &[u8]) -> Result<[bool; 256], ErrorCode> {
    let mut seen = [false; 256];
    if versions.is_empty() {
        return Err(ErrorCode::BAD_HANDSHAKE);
    }
    for &version in versions {
        if version == 0 || std::mem::replace(&mut seen[usize::from(version)], true) {
            return Err(ErrorCode::BAD_HANDSHAKE);
        }
    }
    Ok(seen)
}

pub fn negotiate(offers: &[u8], supported: &[u8]) -> Result<(bool, u8), ErrorCode> {
    let offered = version_set(offers)?;
    version_set(supported)?;
    match supported
        .iter()
        .copied()
        .filter(|&v| offered[usize::from(v)])
        .max()
    {
        Some(common) => Ok((true, common)),
        None => Ok((false, *supported.iter().max().unwrap())),
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Disposition {
    Stale,
    DeadlineExceeded,
    Draining,
    Busy,
    Dispatch,
    Cancelled,
    Noop,
    Late,
    Complete,
}

pub struct RequestTracker {
    generation: u64,
    last_id: u64,
    pending: BTreeMap<u64, u64>,
    draining: bool,
    stale: u64,
    late: u64,
}

impl RequestTracker {
    pub fn new(generation: u64) -> Self {
        Self {
            generation,
            last_id: 0,
            pending: BTreeMap::new(),
            draining: false,
            stale: 0,
            late: 0,
        }
    }

    pub fn counters(&self) -> (u64, u64) {
        (self.stale, self.late)
    }

    pub fn drained(&self) -> bool {
        self.draining && self.pending.is_empty()
    }

    pub fn accept_generation(&mut self, generation: u64) -> Result<bool, ErrorCode> {
        if generation > self.generation {
            return Err(ErrorCode::FUTURE_GENERATION);
        }
        if generation == self.generation {
            return Ok(true);
        }
        self.stale = self.stale.saturating_add(1);
        Ok(false)
    }

    pub fn request(
        &mut self,
        generation: u64,
        id: u64,
        deadline: u64,
        now: u64,
    ) -> Result<Disposition, ErrorCode> {
        if !self.accept_generation(generation)? {
            return Ok(Disposition::Stale);
        }
        if id <= self.last_id {
            return Err(ErrorCode::DUPLICATE_REQUEST);
        }
        self.last_id = id;
        if deadline != 0 && now >= deadline {
            return Ok(Disposition::DeadlineExceeded);
        }
        if self.draining {
            return Ok(Disposition::Draining);
        }
        if self.pending.len() == MAX_IN_FLIGHT {
            return Ok(Disposition::Busy);
        }
        self.pending.insert(id, deadline);
        Ok(Disposition::Dispatch)
    }

    pub fn cancel(&mut self, generation: u64, id: u64) -> Result<Disposition, ErrorCode> {
        if !self.accept_generation(generation)? {
            return Ok(Disposition::Stale);
        }
        Ok(if self.pending.remove(&id).is_some() {
            Disposition::Cancelled
        } else {
            Disposition::Noop
        })
    }

    pub fn complete(
        &mut self,
        generation: u64,
        id: u64,
        now: u64,
    ) -> Result<Disposition, ErrorCode> {
        if !self.accept_generation(generation)? {
            return Ok(Disposition::Stale);
        }
        Ok(match self.pending.remove(&id) {
            None => {
                self.late = self.late.saturating_add(1);
                Disposition::Late
            }
            Some(deadline) if deadline != 0 && now >= deadline => Disposition::DeadlineExceeded,
            Some(_) => Disposition::Complete,
        })
    }

    pub fn expire(&mut self, now: u64) -> Vec<u64> {
        let mut ids = Vec::new();
        self.pending.retain(|id, deadline| {
            let expired = *deadline != 0 && now >= *deadline;
            if expired {
                ids.push(*id);
            }
            !expired
        });
        ids
    }

    pub fn goodbye(&mut self) {
        self.draining = true;
    }

    pub fn lost(&mut self) -> Vec<u64> {
        self.goodbye();
        std::mem::take(&mut self.pending).into_keys().collect()
    }

    pub fn advance(&mut self, generation: u64) -> Result<Vec<u64>, ErrorCode> {
        if generation <= self.generation {
            return Err(ErrorCode::FIELD_RANGE);
        }
        let lost = self.lost();
        self.generation = generation;
        self.last_id = 0;
        self.draining = false;
        Ok(lost)
    }
}

/// Optional request argument. Call only after both peers advertise the named schema.
pub fn typed_payload(bytes: &[u8], schema: &str, version: u64) -> Result<Value, ErrorCode> {
    if bytes.len() > MAX_PAYLOAD {
        return Err(ErrorCode::PAYLOAD_TOO_LARGE);
    }
    let mut object = parse_control(bytes)?;
    if schema.is_empty()
        || version == 0
        || object["schema"] != schema
        || object["version"].as_u64() != Some(version)
    {
        return Err(ErrorCode::VERSION_MISMATCH);
    }
    if object.as_object().unwrap().len() != 3 || !object["body"].is_object() {
        return Err(ErrorCode::BAD_CONTROL);
    }
    Ok(object["body"].take())
}
