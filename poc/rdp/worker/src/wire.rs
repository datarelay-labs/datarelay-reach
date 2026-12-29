use crate::{MAX_SECRET_BYTES, SECRET, Zeroizing};
use serde_json::{Value, json};
use std::{cell::Cell, collections::VecDeque, io};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use tokio::sync::mpsc;
use tokio::time::timeout;
use worker_protocol::{
    CreditWindow, ErrorCode, Frame, FrameDecoder, HEADER_BYTES, Header, Kind, MAX_PAYLOAD,
    encode_frame, negotiate,
};

const CLOCK: &str = "monotonic-ms";
const CAPABILITY: &str = "rdp-control";
const WINDOW: u64 = 16;
const WINDOW_BYTES: u64 = WINDOW * (HEADER_BYTES + MAX_PAYLOAD) as u64;

pub(crate) enum Packet {
    Frame(Header, Value, usize),
    Secret(Zeroizing<Vec<u8>>),
    Fatal(ErrorCode),
    InvalidSecret,
}

pub(crate) async fn read(reader: &mut (impl AsyncRead + Unpin)) -> io::Result<Option<Packet>> {
    let mut header = [0; HEADER_BYTES];
    if reader.read(&mut header[..1]).await? == 0 {
        return Ok(None);
    }
    if reader.read_exact(&mut header[1..5]).await.is_err() {
        return Ok(Some(Packet::Fatal(ErrorCode::TRUNCATED_FRAME)));
    }
    let size = u32::from_be_bytes(header[..4].try_into().unwrap()) as usize;
    if size <= MAX_PAYLOAD + 1 && header[4] == SECRET {
        if !(2..=MAX_SECRET_BYTES - 4).contains(&size) {
            return Ok(Some(Packet::InvalidSecret));
        }
        let mut payload = Zeroizing::new(vec![0; size - 1]);
        if reader.read_exact(&mut payload).await.is_err() {
            return Ok(Some(Packet::InvalidSecret));
        }
        return Ok(Some(Packet::Secret(payload)));
    }
    if reader.read_exact(&mut header[5..]).await.is_err() {
        return Ok(Some(Packet::Fatal(ErrorCode::TRUNCATED_FRAME)));
    }
    let mut decoder = FrameDecoder::default();
    if let Err(code) = decoder.feed(&header, |_, _| {}) {
        return Ok(Some(Packet::Fatal(code)));
    }
    let size = u32::from_be_bytes(header[32..].try_into().unwrap()) as usize;
    let mut body = [0; MAX_PAYLOAD];
    if reader.read_exact(&mut body[..size]).await.is_err() {
        return Ok(Some(Packet::Fatal(ErrorCode::TRUNCATED_FRAME)));
    }
    let packet = Cell::new(None);
    let emit =
        |Frame { header, payload }, size| packet.set(Some(Packet::Frame(header, payload, size)));
    let skip = |header, size| packet.set(Some(Packet::Frame(header, Value::Null, size)));
    if let Err(code) = decoder
        .feed_with_skip(&body[..size], emit, skip)
        .and_then(|()| decoder.finish())
    {
        return Ok(Some(Packet::Fatal(code)));
    }
    Ok(packet.into_inner())
}

pub(crate) fn now() -> u64 {
    let mut time = libc::timespec {
        tv_sec: 0,
        tv_nsec: 0,
    };
    // Linux CLOCK_MONOTONIC shares its origin with Core's process.hrtime.
    assert_eq!(
        unsafe { libc::clock_gettime(libc::CLOCK_MONOTONIC, &mut time) },
        0
    );
    time.tv_sec as u64 * 1000 + time.tv_nsec as u64 / 1_000_000
}

fn decimal(value: &Value) -> Option<u64> {
    let raw = value.as_str()?;
    let parsed = raw.parse::<u64>().ok()?;
    (parsed.to_string() == raw).then_some(parsed)
}

fn credit(value: &Value) -> Option<(u64, u64)> {
    if value.as_object()?.len() != 2 {
        return None;
    }
    Some((decimal(&value["frames"])?, decimal(&value["bytes"])?))
}

pub(crate) fn credit_payload(frames: u64, bytes: u64) -> Value {
    json!({"frames":frames.to_string(), "bytes":bytes.to_string()})
}

fn empty(value: &Value) -> bool {
    value.as_object().is_some_and(serde_json::Map::is_empty)
}

#[derive(Clone, Copy)]
pub(crate) struct Request {
    pub id: u64,
    pub deadline: u64,
}

impl Request {
    /// Whether less than `time` is left of what the Core gives the request.
    pub fn ends_within(self, time: std::time::Duration) -> bool {
        self.deadline != 0 && now().saturating_add(time.as_millis() as u64) >= self.deadline
    }

    pub fn expired(self) -> bool {
        self.deadline != 0 && now() >= self.deadline
    }
}

pub(crate) enum Incoming {
    Request(Request, Value),
    Secret(Zeroizing<Vec<u8>>),
    InvalidSecret,
    Cancel(u64),
    Goodbye,
    Progress,
}

pub(crate) struct Wire<W> {
    rx: mpsc::Receiver<Packet>,
    writer: W,
    pub generation: u64,
    max_payload: usize,
    outgoing: CreditWindow,
    incoming: CreditWindow,
    queue: VecDeque<Vec<u8>>,
    latest: u64,
    stale: u64,
    received_goodbye: bool,
    stopped: bool,
    sent_goodbye: bool,
    invalid_secret: bool,
    released: (u64, u64),
}

impl<W: AsyncWrite + Unpin> Wire<W> {
    pub fn new(rx: mpsc::Receiver<Packet>, writer: W) -> Self {
        let mut incoming = CreditWindow::default();
        incoming.grant(WINDOW, WINDOW_BYTES);
        Self {
            rx,
            writer,
            generation: 0,
            max_payload: MAX_PAYLOAD,
            incoming,
            outgoing: CreditWindow::default(),
            queue: VecDeque::new(),
            latest: 0,
            stale: 0,
            received_goodbye: false,
            stopped: false,
            sent_goodbye: false,
            invalid_secret: false,
            released: (0, 0),
        }
    }

    async fn write(&mut self, bytes: &[u8]) -> io::Result<()> {
        timeout(crate::connect::STEP_TIMEOUT, self.writer.write_all(bytes)).await?
    }

    pub fn fits(&self, payload: &Value) -> bool {
        serde_json::to_vec(payload).is_ok_and(|body| body.len() <= self.max_payload)
    }

    pub async fn send(&mut self, kind: Kind, id: u64, payload: Value) -> io::Result<()> {
        let body = serde_json::to_vec(&payload)?;
        if kind != Kind::HelloAck && body.len() > self.max_payload {
            return Err(io::ErrorKind::InvalidData.into());
        }
        let bytes = encode_frame(
            Header {
                version: 1,
                kind: kind as u8,
                flags: 0,
                id,
                generation: self.generation,
                deadline: 0,
            },
            &body,
        )
        .map_err(|_| io::ErrorKind::InvalidData)?;
        if matches!(kind, Kind::Response | Kind::Event)
            && (!self.queue.is_empty() || !self.outgoing.take(bytes.len() as u64))
        {
            if self.queue.len() >= worker_protocol::MAX_IN_FLIGHT {
                return Err(io::ErrorKind::WouldBlock.into());
            }
            self.queue.push_back(bytes);
            return Ok(());
        }
        self.write(&bytes).await
    }

    async fn flush(&mut self) -> io::Result<()> {
        while self
            .queue
            .front()
            .is_some_and(|bytes| self.outgoing.take(bytes.len() as u64))
        {
            let bytes = self.queue.pop_front().unwrap();
            self.write(&bytes).await?;
        }
        Ok(())
    }

    async fn fatal(&mut self, code: ErrorCode) -> io::Result<Option<Incoming>> {
        self.stopped = true;
        self.send(Kind::Error, 0, json!({"code":code as u16}))
            .await?;
        self.send(Kind::Goodbye, 0, json!({})).await?;
        Ok(None)
    }

    pub async fn hello(&mut self, build: String) -> io::Result<bool> {
        let Some(packet) = self.rx.recv().await else {
            return Ok(false);
        };
        let (header, payload) = match packet {
            Packet::Frame(header, payload, _) => (header, payload),
            Packet::Fatal(code) => {
                self.fatal(code).await?;
                return Ok(false);
            }
            _ => {
                self.fatal(ErrorCode::BAD_HANDSHAKE).await?;
                return Ok(false);
            }
        };
        self.generation = header.generation;
        let negotiated = (|| {
            if header.kind != Kind::Hello as u8
                || header.id != 0
                || header.deadline != 0
                || header.generation == 0
                || payload.as_object()?.len() != 6
                || payload["workerKind"] != "rdp"
            {
                return None;
            }
            let versions = serde_json::from_value::<Vec<u8>>(payload["versions"].clone()).ok()?;
            let caps = payload["capabilities"].as_array()?;
            let mut unique = std::collections::BTreeSet::new();
            for cap in caps {
                if !unique.insert(cap.as_str()?) {
                    return None;
                }
            }
            let (frames, bytes) = credit(&payload["credit"])?;
            let max = payload["maxPayload"].as_u64()? as usize;
            if !(128..=MAX_PAYLOAD).contains(&max) {
                return None;
            }
            let (common, version) = negotiate(&versions, &[1]).ok()?;
            Some((
                common && payload["clock"] == CLOCK && unique.contains(CAPABILITY),
                version,
                frames,
                bytes,
                max,
            ))
        })();
        let Some((accepted, version, frames, bytes, max)) = negotiated else {
            self.fatal(ErrorCode::BAD_HANDSHAKE).await?;
            return Ok(false);
        };
        self.max_payload = max;
        self.outgoing.grant(frames, bytes);
        self.send(Kind::HelloAck, 0, json!({
            "accepted":accepted, "version":version, "workerKind":"rdp",
            "capabilities":if accepted { vec![CAPABILITY] } else { vec![] },
            "credit":credit_payload(WINDOW,WINDOW_BYTES), "maxPayload":MAX_PAYLOAD, "clock":CLOCK,
            "buildSha256":build,
        })).await?;
        if !accepted {
            self.send(Kind::Goodbye, 0, json!({})).await?;
        }
        Ok(accepted)
    }

    pub async fn recv(&mut self) -> io::Result<Option<Incoming>> {
        while !self.stopped {
            self.replenish().await?;
            let packet = self.next_packet().await;
            match self.process(packet).await? {
                Some(Incoming::Progress) => {}
                other => return Ok(other),
            }
        }
        Ok(None)
    }

    // Only this cancellation-safe receive participates in races with RDP futures.
    pub async fn next_packet(&mut self) -> Option<Packet> {
        if self.stopped {
            None
        } else {
            self.rx.recv().await
        }
    }

    pub async fn process(&mut self, packet: Option<Packet>) -> io::Result<Option<Incoming>> {
        let Some(packet) = packet else {
            self.stopped = true;
            return Ok(None);
        };
        let (header, payload, size) = match packet {
            Packet::Frame(header, payload, size) => (header, payload, size),
            Packet::Secret(payload) => return Ok(Some(Incoming::Secret(payload))),
            Packet::InvalidSecret => {
                self.invalid_secret = true;
                return Ok(Some(Incoming::InvalidSecret));
            }
            Packet::Fatal(code) => return self.fatal(code).await,
        };
        if header.generation < self.generation {
            self.stale = self.stale.saturating_add(1);
            return Ok(Some(Incoming::Progress));
        }
        if header.generation > self.generation {
            return self.fatal(ErrorCode::FUTURE_GENERATION).await;
        }
        let (kind, id) = (header.kind, header.id);
        if kind != Kind::Request as u8 && header.deadline != 0 {
            return self.fatal(ErrorCode::BAD_CONTROL).await;
        }
        let request = kind == Kind::Request as u8;
        if request || payload.is_null() {
            if !self.incoming.take(size as u64) {
                return self.fatal(ErrorCode::CREDIT_VIOLATION).await;
            }
            if request {
                if id == 0 {
                    return self.fatal(ErrorCode::BAD_CONTROL).await;
                }
                if id <= self.latest {
                    return self.fatal(ErrorCode::DUPLICATE_REQUEST).await;
                }
                self.latest = id;
            }
            self.released.0 += 1;
            self.released.1 += size as u64;
            if request {
                if self.received_goodbye || self.sent_goodbye {
                    self.send(Kind::Response, id, json!({"status":"DRAINING"}))
                        .await?;
                    return Ok(Some(Incoming::Progress));
                }
                return Ok(Some(Incoming::Request(
                    Request {
                        id,
                        deadline: header.deadline,
                    },
                    payload,
                )));
            }
            return Ok(Some(Incoming::Progress));
        }
        match kind {
            n if n == Kind::Cancel as u8 && id > 0 && empty(&payload) => {
                return Ok(Some(Incoming::Cancel(id)));
            }
            n if n == Kind::Credit as u8 && id == 0 => {
                let Some((frames, bytes)) = credit(&payload) else {
                    return self.fatal(ErrorCode::BAD_CONTROL).await;
                };
                self.outgoing.grant(frames, bytes);
                self.flush().await?;
            }
            n if n == Kind::Goodbye as u8
                && id == 0
                && empty(&payload)
                && !self.received_goodbye =>
            {
                self.received_goodbye = true;
                return Ok(Some(Incoming::Goodbye));
            }
            n if n == Kind::Ping as u8
                && id == 0
                && payload.as_object().is_some_and(|o| o.len() == 1)
                && decimal(&payload["nonce"]).is_some() =>
            {
                self.send(Kind::Pong, 0, payload).await?
            }
            n if n == Kind::Error as u8
                && payload.as_object().is_some_and(|o| o.len() == 1)
                && payload["code"]
                    .as_u64()
                    .is_some_and(|code| (1..=12).contains(&code)) =>
            {
                self.stopped = true;
                return Ok(None);
            }
            _ => return self.fatal(ErrorCode::BAD_CONTROL).await,
        }
        Ok(Some(Incoming::Progress))
    }

    pub async fn replenish(&mut self) -> io::Result<()> {
        if self.queue.is_empty() && self.released.0 != 0 {
            let (frames, bytes) = std::mem::take(&mut self.released);
            self.incoming.grant(frames, bytes);
            self.send(Kind::Credit, 0, credit_payload(frames, bytes))
                .await?;
        }
        Ok(())
    }

    pub async fn drain(&mut self) -> io::Result<()> {
        if self.stopped {
            return Ok(());
        }
        timeout(crate::connect::STEP_TIMEOUT, async {
            self.sent_goodbye = true;
            while !self.queue.is_empty() {
                self.replenish().await?;
                let packet = self.next_packet().await;
                if self.process(packet).await?.is_none() {
                    return Ok(());
                }
            }
            self.replenish().await?;
            self.send(Kind::Goodbye, 0, json!({})).await?;
            if self.invalid_secret {
                return self.writer.shutdown().await;
            }
            while !self.received_goodbye || !self.queue.is_empty() {
                if self.recv().await?.is_none() {
                    return Ok(());
                }
            }
            self.writer.shutdown().await?;
            // The peer can still close its write half after reading our GOODBYE.
            while self.next_packet().await.is_some() {}
            Ok(())
        })
        .await?
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn fragmented_terminal_frame_and_oversized_declaration_are_distinct() {
        let runtime = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .unwrap();
        let mut frame = encode_frame(
            Header {
                version: 1,
                kind: Kind::Request as u8,
                id: 1,
                flags: 0,
                generation: 1,
                deadline: 0,
            },
            b"{}",
        )
        .unwrap();
        runtime.block_on(async {
            for cut in 1..frame.len() {
                let packet = read(&mut &frame[..cut]).await.unwrap();
                assert!(matches!(
                    packet,
                    Some(Packet::Fatal(ErrorCode::TRUNCATED_FRAME))
                ));
            }
            frame[32..36].copy_from_slice(&4097u32.to_be_bytes());
            let packet = read(&mut &frame[..HEADER_BYTES]).await.unwrap();
            assert!(matches!(
                packet,
                Some(Packet::Fatal(ErrorCode::PAYLOAD_TOO_LARGE))
            ));
        });
    }
}
