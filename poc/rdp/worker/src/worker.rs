use super::*;
use crate::{
    spool::{self, Spool},
    wire::{self, Incoming, Packet, Request, Wire},
};
use serde_json::{Value, json};
use std::{
    future::{Future, poll_fn},
    path::PathBuf,
    sync::{
        Arc,
        atomic::{AtomicBool, AtomicU64, Ordering},
    },
    task::Poll,
    time::{Duration, SystemTime, UNIX_EPOCH},
};
use tokio::{
    io::{AsyncRead, AsyncWrite},
    net::UnixStream,
    sync::{Semaphore, mpsc},
    time::timeout,
};
use worker_protocol::Kind;

#[cfg(test)]
const MAX_FRAME_BYTES: usize = 16 * 1024 * 1024;
const MAX_REVISION: u64 = 1 << 53;
/// How many characters of a text go to the desktop at once, and the pause before the next ones. Windows keeps about
/// fifty waiting characters for the program in front and overwrites the oldest when more come, with no error: the
/// pause is what lets the program take them. The longest text (512) takes 2.5 s of the five that Core gives it.
const TYPED_AT_ONCE: usize = 8;
const TYPING_PAUSE: Duration = Duration::from_millis(40);
/// What is left of the time given to a text for its answer: no piece of it goes to the desktop after that.
const ANSWER_TIME: Duration = Duration::from_millis(250);

pub(crate) struct Target {
    pub host: String,
    pub port: u16,
    pub pin: String,
}

pub(crate) trait Engine {
    type Active: Session;
    async fn verify(&self, target: &Target) -> Result<(), ErrorCode>;
    async fn connect(&self, target: Target, secret: Secret) -> Result<Self::Active, ErrorCode>;
}

pub(crate) trait Session {
    type Packet;
    // This future must leave partial input buffered when cancelled.
    async fn read(&mut self) -> Result<Self::Packet, ErrorCode>;
    async fn process(&mut self, packet: Self::Packet) -> Result<(), ErrorCode>;
    fn frame(&self) -> Option<Frame<'_>>;
    fn damage_since(&self, _revision: u64) -> Option<[u16; 4]> {
        None
    }
    async fn input(&mut self, _command: &Command) -> Result<(), ErrorCode>;
    async fn release_input(&mut self) -> Result<(), ErrorCode>;
    async fn resize(&mut self, width: u32, height: u32) -> Result<(), ErrorCode>;
    async fn close(&mut self);
    /// Where a session that failed was, as a fixed word, when the engine can say.
    fn failure_stage(&self) -> Option<&'static str> {
        None
    }
}

pub(crate) struct Frame<'a> {
    pub width: u16,
    pub height: u16,
    pub revision: u64,
    pub pixels: &'a [u8],
    pub damage: [u16; 4],
}

pub(crate) fn bump_revision(revision: &mut u64) -> Result<(), ErrorCode> {
    if *revision >= MAX_REVISION {
        return Err(ErrorCode::ConnectFailed);
    }
    *revision += 1;
    Ok(())
}

struct Control<W> {
    wire: Wire<W>,
    request: Option<Request>,
    spool: Spool,
    draining: bool,
    encoder: Arc<Semaphore>,
    controller: Controller,
    stop: Arc<StopInput>,
}

#[derive(Default)]
struct StopInput {
    goodbye_generation: AtomicU64,
    /// The newest request that was called off. The reader sees it while the dispatcher is still typing.
    cancelled: AtomicU64,
    eof: AtomicBool,
}

impl StopInput {
    fn requested(&self, generation: u64) -> bool {
        self.eof.load(Ordering::Relaxed)
            || self.goodbye_generation.load(Ordering::Relaxed) == generation
    }
}

fn decode_request(payload: Value) -> Option<Command> {
    if payload.as_object()?.len() != 2 {
        return None;
    }
    let operation = payload["operation"].as_str()?;
    let mut args = payload["args"].as_object()?.clone();
    if operation == "shutdown" || args.insert("type".into(), json!(operation)).is_some() {
        return None;
    }
    let command = serde_json::from_value(Value::Object(args)).ok()?;
    if matches!(command, Command::Capture { .. } | Command::Settle { .. }) && !valid_input(&command)
    {
        return None;
    }
    Some(command)
}

fn capture_memory_available() -> bool {
    const RSS_WATERMARK: usize = 256 * 1024 * 1024;
    let Ok(status) = std::fs::read_to_string("/proc/self/status") else {
        return false;
    };
    status
        .lines()
        .find_map(|line| line.strip_prefix("VmRSS:"))
        .and_then(|value| value.split_whitespace().next()?.parse::<usize>().ok())
        .is_some_and(|kib| kib < RSS_WATERMARK / 1024)
}

fn timestamp() -> io::Result<String> {
    let now = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_err(io::Error::other)?;
    let seconds = libc::time_t::try_from(now.as_secs()).map_err(io::Error::other)?;
    let mut utc = std::mem::MaybeUninit::<libc::tm>::uninit();
    // gmtime_r initializes the provided storage on success and uses no shared result buffer.
    let utc = unsafe {
        if libc::gmtime_r(&seconds, utc.as_mut_ptr()).is_null() {
            return Err(io::Error::last_os_error());
        }
        utc.assume_init()
    };
    Ok(format!(
        "{:04}-{:02}-{:02}T{:02}:{:02}:{:02}.{:03}Z",
        utc.tm_year + 1900,
        utc.tm_mon + 1,
        utc.tm_mday,
        utc.tm_hour,
        utc.tm_min,
        utc.tm_sec,
        now.subsec_millis()
    ))
}

impl<W: AsyncWrite + Unpin> Control<W> {
    async fn terminal(
        &mut self,
        status: &str,
        result: Option<Value>,
        spool: Option<Value>,
    ) -> io::Result<()> {
        let request = self.request.take().ok_or(io::ErrorKind::InvalidData)?;
        let late = request.expired();
        let mut payload = json!({"status": if late { "DEADLINE_EXCEEDED" } else { status }});
        if late {
            if spool.is_some() {
                self.spool.discard(request.id);
            }
        } else {
            if let Some(result) = result {
                payload["result"] = result;
            }
            if let Some(spool) = spool {
                payload["spool"] = spool;
                if !self.wire.fits(&payload) {
                    self.spool.discard(request.id);
                    payload = json!({"status":"BAD_FRAME"});
                }
            }
        }
        self.wire.send(Kind::Response, request.id, payload).await
    }

    async fn reply(&mut self, reply: Reply) -> io::Result<()> {
        match reply {
            Reply::Status { state } if self.request.is_some() => {
                self.terminal("OK", Some(json!({"state":state})), None)
                    .await
            }
            Reply::Error { code } if self.request.is_some() => {
                let status = serde_json::to_value(code)?;
                self.terminal(status.as_str().unwrap(), None, None).await
            }
            Reply::InputResult {
                code,
                reason,
                typed,
            } => {
                let result = reason
                    .map(|reason| json!({"reason":reason}))
                    .or_else(|| typed.map(|typed| json!({"typed":typed})));
                self.terminal(code, result, None).await
            }
            Reply::Status { state } => {
                self.wire
                    .send(
                        Kind::Event,
                        0,
                        json!({"event":"status","data":{"state":state}}),
                    )
                    .await
            }
            Reply::Error { code } => {
                self.wire
                    .send(
                        Kind::Event,
                        0,
                        json!({"event":"error","data":{"code":code}}),
                    )
                    .await
            }
        }
    }

    async fn error(&mut self, code: ErrorCode) -> io::Result<()> {
        self.reply(Reply::Error { code }).await
    }

    async fn status(&mut self, state: WorkerState) -> io::Result<()> {
        self.reply(Reply::Status { state }).await
    }

    /// Says where a session that is about to end with `code` was: two fixed words and nothing from the desktop, so that a
    /// failure the server's reply does not explain can be told apart from the others.
    async fn diagnose(&mut self, code: ErrorCode, stage: Option<&'static str>) -> io::Result<()> {
        let Some(stage) = stage else {
            return Ok(());
        };
        let cause = serde_json::to_value(code)?
            .as_str()
            .unwrap_or("unknown")
            .to_ascii_lowercase();
        self.wire
            .send(
                Kind::Event,
                0,
                json!({"event":"diagnostic","data":{"kind":"session_failed","cause":cause,"stage":stage}}),
            )
            .await
    }

    async fn capture(
        &mut self,
        session: &mut impl Session,
        // The revision it must be, or the one it must be newer than.
        (wanted_revision, since_revision): (Option<u64>, Option<u64>),
        damage_only: bool,
        region: Option<[u16; 4]>,
        scale: spool::Scale,
        working: bool,
    ) -> io::Result<bool> {
        let Some(frame) = session.frame().filter(|frame| {
            wanted_revision.is_none_or(|revision| revision == frame.revision)
                && since_revision.is_none_or(|revision| revision <= frame.revision)
        }) else {
            self.error(ErrorCode::NotReady).await?;
            return Ok(false);
        };
        if since_revision == Some(frame.revision) {
            self.error(ErrorCode::NotModified).await?;
            return Ok(false);
        }
        let request = self.request.ok_or(io::ErrorKind::InvalidData)?;
        let Ok(permit) = self.encoder.clone().try_acquire_owned() else {
            self.terminal("BUSY", None, None).await?;
            return Ok(false);
        };
        if !spool::valid_dimensions(&frame) {
            self.error(ErrorCode::BadFrame).await?;
            return Ok(false);
        }
        if !self.spool.can_reserve(spool::MAX_CAPTURE_BYTES) || !capture_memory_available() {
            self.terminal("BUSY", None, None).await?;
            return Ok(false);
        }
        let captured_at = timestamp()?;
        let Frame {
            width,
            height,
            revision,
            damage,
            pixels,
        } = frame;
        let full = [0, 0, width, height];
        let damage =
            since_revision.map_or(damage, |since| session.damage_since(since).unwrap_or(full));
        let [x, y, damage_width, damage_height] = damage;
        if damage_width == 0
            || damage_height == 0
            || x.saturating_add(damage_width) > width
            || y.saturating_add(damage_height) > height
        {
            self.error(ErrorCode::BadFrame).await?;
            return Ok(false);
        }
        let [x, y, png_width, png_height] = match (region, damage_only) {
            (Some(region), _) => region,
            (None, true) => damage,
            (None, false) => full,
        };
        // A region that is not wholly on the desktop, or a picture that could not be encoded, is refused before any pixel is read.
        let Some((out_width, out_height)) = spool::scaled_size(png_width, png_height, scale)
            .filter(|_| {
                png_width > 0
                    && png_height > 0
                    && x.saturating_add(png_width) <= width
                    && y.saturating_add(png_height) <= height
            })
        else {
            self.error(ErrorCode::BadFrame).await?;
            return Ok(false);
        };
        let copy_started = std::time::Instant::now();
        let stride = usize::from(width) * 4;
        let left = usize::from(x) * 4;
        let right = left + usize::from(png_width) * 4;
        let mut snapshot = Vec::with_capacity(usize::from(png_width) * usize::from(png_height) * 4);
        for row in pixels
            .chunks_exact(stride)
            .skip(usize::from(y))
            .take(usize::from(png_height))
        {
            snapshot.extend_from_slice(&row[left..right]);
        }
        let copy_us = copy_started.elapsed().as_micros() as u64;
        let cancelled = Arc::new(std::sync::atomic::AtomicBool::new(false));
        let stop = cancelled.clone();
        let job = tokio::task::spawn_blocking(move || {
            let _permit = permit;
            let shaping = std::time::Instant::now();
            let shaped = spool::resample(
                &snapshot,
                usize::from(png_width),
                usize::from(png_height),
                usize::from(out_width),
                usize::from(out_height),
            );
            let shape_us = shaping.elapsed().as_micros() as u64;
            let encoding = std::time::Instant::now();
            let picture = Frame {
                width: out_width,
                height: out_height,
                revision,
                damage,
                pixels: &shaped,
            };
            let over = || stop.load(std::sync::atomic::Ordering::Relaxed) || request.expired();
            let encoded = if working {
                spool::encode_working(&picture, over)
            } else {
                spool::encode_png(&picture, over)
            }?;
            Ok::<_, io::Error>((encoded, shape_us, encoding.elapsed().as_micros() as u64))
        });
        let outcome = self
            .pending(
                WorkerState::Active,
                async {
                    job.await
                        .map_err(|_| ErrorCode::BadFrame)?
                        .map_err(|_| ErrorCode::BadFrame)
                },
                Some(session),
            )
            .await;
        cancelled.store(true, std::sync::atomic::Ordering::Relaxed);
        match outcome? {
            Pending::Settled(Ok((encoded, shape_us, encode_us))) if !request.expired() => {
                let publishing = std::time::Instant::now();
                let format = encoded.format();
                let spool = match self
                    .spool
                    .publish(request.id, self.wire.generation, encoded)
                {
                    Ok(handle) => handle,
                    Err(error) if error.kind() == io::ErrorKind::WouldBlock => {
                        self.terminal("BUSY", None, None).await?;
                        return Ok(self.draining);
                    }
                    Err(_) => {
                        self.error(ErrorCode::BadFrame).await?;
                        // Core must reap any partial file after an I/O failure.
                        return Ok(true);
                    }
                };
                let publish_us = publishing.elapsed().as_micros() as u64;
                let [x, y, damage_width, damage_height] = damage;
                let mut result = json!({
                    "width":width, "height":height, "format":format,
                    "capturedAt":captured_at, "revision":revision,
                    "damage":{"x":x,"y":y,"width":damage_width,"height":damage_height},
                    // Where the time of this capture went inside the worker, in microseconds.
                    "timing":{"copy_us":copy_us,"shape_us":shape_us,"encode_us":encode_us,"publish_us":publish_us},
                });
                if let Some([rx, ry, rw, rh]) = region {
                    result["region"] = json!({"x":rx,"y":ry,"width":rw,"height":rh});
                } else if damage_only {
                    result["region"] = result["damage"].clone();
                }
                if (out_width, out_height) != (png_width, png_height) {
                    // What the picture itself measures, when it is not the region's own size.
                    result["image"] = json!({"width":out_width,"height":out_height});
                }
                self.terminal("OK", Some(result), Some(spool)).await?;
            }
            Pending::Settled(Ok(_)) | Pending::Expired => {
                self.terminal("DEADLINE_EXCEEDED", None, None).await?
            }
            Pending::Stop(ErrorCode::BadFrame) => {
                self.error(ErrorCode::BadFrame).await?;
                return Ok(true);
            }
            Pending::Settled(Err(code)) | Pending::Stop(code) => self.error(code).await?,
            Pending::Disconnect(disconnect) => {
                self.cancel_for_disconnect(disconnect).await?;
                return Ok(true);
            }
            Pending::Eof => return Ok(true),
        }
        Ok(self.draining)
    }

    async fn admit(&mut self, request: Request, payload: Value) -> io::Result<Option<Command>> {
        self.request = Some(request);
        if request.expired() {
            self.terminal("DEADLINE_EXCEEDED", None, None).await?;
        } else if let Some(command) = decode_request(payload) {
            return Ok(Some(command));
        } else {
            self.error(ErrorCode::BadControl).await?;
        }
        Ok(None)
    }

    async fn ordinary(&mut self, command: Command, state: WorkerState) -> io::Result<()> {
        match command {
            Command::Status {} => self.status(state).await,
            Command::SetController { owner, epoch } if self.next_controller(owner, epoch) => {
                self.controller = Controller { owner, epoch };
                self.terminal("OK", None, None).await
            }
            Command::Capture { .. } | Command::Settle { .. } => {
                self.error(ErrorCode::NotReady).await
            }
            Command::Resize { .. } if valid_input(&command) => {
                self.error(ErrorCode::NotReady).await
            }
            Command::ReleaseHeld { .. }
            | Command::InputPointer { .. }
            | Command::InputKey { .. }
            | Command::InputText { .. }
                if valid_input(&command) =>
            {
                let reason = if state == WorkerState::Active {
                    "UNSUPPORTED"
                } else {
                    "NOT_READY"
                };
                self.reply(Reply::InputResult {
                    code: "REJECTED",
                    reason: Some(reason),
                    typed: None,
                })
                .await
            }
            _ => self.error(ErrorCode::BadControl).await,
        }
    }

    fn next_controller(&self, owner: Owner, epoch: u64) -> bool {
        // A different viewer of the same person also has to release the old window's keys.
        (owner != self.controller.owner || owner == Owner::Human)
            && self.controller.epoch.checked_add(1) == Some(epoch)
    }

    /// Whether nothing more of the input in hand may go to the desktop: the session ends, the Core called the input off, or its
    /// time is over and the Core has already called it unknown.
    fn over(&self) -> bool {
        self.stop.requested(self.wire.generation)
            || self.request.is_some_and(|request| {
                request.ends_within(ANSWER_TIME)
                    || self.stop.cancelled.load(Ordering::Relaxed) == request.id
            })
    }

    /// Sends one input. A longer text goes in pieces with a pause between them; `Some` says how many characters went when the
    /// rest did not.
    async fn deliver(
        &self,
        session: &mut impl Session,
        command: &Command,
    ) -> Result<Option<usize>, ErrorCode> {
        if matches!(command, Command::ReleaseHeld { .. }) {
            return session.release_input().await.map(|()| None);
        }
        let Command::InputText { controller, text } = command else {
            return session.input(command).await.map(|()| None);
        };
        use unicode_segmentation::UnicodeSegmentation;
        let mut clusters = text.graphemes(true).peekable();
        let mut sent = 0;
        while let Some(first) = clusters.next() {
            let mut piece = first.to_owned();
            let mut count = first.chars().count();
            while let Some(next) = clusters.peek() {
                let more = next.chars().count();
                if count + more > TYPED_AT_ONCE {
                    break;
                }
                count += more;
                piece.push_str(clusters.next().unwrap());
            }
            if sent > 0 {
                tokio::time::sleep(TYPING_PAUSE).await;
                if self.over() {
                    return Ok(Some(sent));
                }
            }
            session
                .input(&Command::InputText {
                    controller: *controller,
                    text: piece,
                })
                .await?;
            sent += count;
        }
        Ok(None)
    }

    async fn active_command(
        &mut self,
        session: &mut impl Session,
        command: Command,
    ) -> io::Result<()> {
        match command {
            Command::SetController { owner, epoch } => {
                if !self.next_controller(owner, epoch) {
                    return self.error(ErrorCode::BadControl).await;
                }
                if session.release_input().await.is_err() {
                    self.draining = true;
                    return self.error(ErrorCode::DisconnectedByServer).await;
                }
                self.controller = Controller { owner, epoch };
                self.terminal("OK", None, None).await
            }
            Command::Resize { width, height } if valid_input(&command) => {
                match session.resize(width, height).await {
                    Ok(()) => self.terminal("OK", None, None).await,
                    Err(code) => {
                        self.error(code).await?;
                        if matches!(code, ErrorCode::ConnectFailed | ErrorCode::ConnectTimeout) {
                            self.draining = true;
                            self.error(ErrorCode::DisconnectedByServer).await?;
                        }
                        Ok(())
                    }
                }
            }
            Command::ReleaseHeld { controller }
            | Command::InputPointer { controller, .. }
            | Command::InputKey { controller, .. }
            | Command::InputText { controller, .. }
                if valid_input(&command) =>
            {
                let reason = if self.stop.requested(self.wire.generation) {
                    Some("NOT_READY")
                } else if controller != Some(self.controller) {
                    Some("NOT_CONTROLLER")
                } else if let Some(frame) = session.frame() {
                    match command {
                        Command::InputPointer { desktop_size, .. }
                            if controller.is_some_and(|stamp| stamp.owner == Owner::Ai)
                                && desktop_size
                                    != Some([frame.width.into(), frame.height.into()]) =>
                        {
                            Some("REVISION_CHANGED")
                        }
                        Command::InputPointer { x, y, .. }
                            if x >= u32::from(frame.width) || y >= u32::from(frame.height) =>
                        {
                            Some("OUT_OF_BOUNDS")
                        }
                        _ => None,
                    }
                } else {
                    Some("NOT_READY")
                };
                let mut typed = None;
                let code = if reason.is_some() {
                    "REJECTED"
                } else {
                    match self.deliver(session, &command).await {
                        Ok(None) => "DELIVERED",
                        // Part of the text is already there.
                        Ok(part) => {
                            typed = part;
                            "UNKNOWN"
                        }
                        Err(_) => {
                            self.draining = true;
                            "UNKNOWN"
                        }
                    }
                };
                self.reply(Reply::InputResult {
                    code,
                    reason,
                    typed,
                })
                .await?;
                if self.draining {
                    self.error(ErrorCode::DisconnectedByServer).await?;
                }
                Ok(())
            }
            Command::Capture { .. } | Command::Settle { .. } => {
                self.terminal("BUSY", None, None).await
            }
            _ => self.ordinary(command, WorkerState::Active).await,
        }
    }

    async fn cancel_for_disconnect(&mut self, disconnect: Request) -> io::Result<()> {
        self.error(engine::classify(engine::Failure::Cancelled))
            .await?;
        self.request = Some(disconnect);
        self.status(WorkerState::Disconnected).await
    }

    async fn pending<T, S: Session>(
        &mut self,
        state: WorkerState,
        operation: impl Future<Output = Result<T, ErrorCode>>,
        mut session: Option<&mut S>,
    ) -> io::Result<Pending<T>> {
        let original = self.request.take();
        let operation = async {
            if let Some(request) = original.filter(|request| request.deadline != 0) {
                match timeout(
                    Duration::from_millis(request.deadline.saturating_sub(wire::now())),
                    operation,
                )
                .await
                {
                    Ok(result) => Pending::Settled(result),
                    Err(_) => Pending::Expired,
                }
            } else {
                Pending::Settled(operation.await)
            }
        };
        let mut operation = std::pin::pin!(operation);
        let outcome = loop {
            if original.is_some_and(Request::expired) {
                break Pending::Expired;
            }
            self.wire.replenish().await?;
            match race(self.wire.next_packet(), operation.as_mut()).await {
                Race::Right(result) => break result,
                Race::Left(packet) => match self.wire.process(packet).await? {
                    None => break Pending::Eof,
                    Some(Incoming::InvalidSecret | Incoming::Secret(_)) => {
                        break Pending::Stop(ErrorCode::BadFrame);
                    }
                    Some(Incoming::Cancel(id))
                        if original.is_some_and(|request| request.id == id) =>
                    {
                        break Pending::Stop(ErrorCode::Cancelled);
                    }
                    Some(Incoming::Cancel(_) | Incoming::Progress) => {}
                    Some(Incoming::Goodbye) => {
                        self.draining = true;
                        break Pending::Stop(ErrorCode::Cancelled);
                    }
                    Some(Incoming::Request(request, payload)) => {
                        if let Some(command) = self.admit(request, payload).await? {
                            if matches!(command, Command::Disconnect {}) {
                                self.request = None;
                                break Pending::Disconnect(request);
                            }
                            if let Some(session) = session.as_deref_mut() {
                                self.active_command(session, command).await?;
                            } else {
                                self.ordinary(command, state).await?;
                            }
                            if self.draining {
                                break Pending::Stop(ErrorCode::Cancelled);
                            }
                        }
                    }
                },
            }
        };
        self.request = original;
        Ok(outcome)
    }
}

enum Pending<T> {
    Settled(Result<T, ErrorCode>),
    Stop(ErrorCode),
    Eof,
    Expired,
    Disconnect(Request),
}

enum Race<A, B> {
    Left(A),
    Right(B),
}

async fn race<A, B>(left: impl Future<Output = A>, right: impl Future<Output = B>) -> Race<A, B> {
    let mut left = std::pin::pin!(left);
    let mut right = std::pin::pin!(right);
    poll_fn(|cx| {
        if let Poll::Ready(value) = left.as_mut().poll(cx) {
            return Poll::Ready(Race::Left(value));
        }
        right.as_mut().poll(cx).map(Race::Right)
    })
    .await
}

/// Narrow damage may be a blinking caret. It is shown and told, but it is not taken for the answer of the desktop: something
/// larger is waited for as long as if nothing had been drawn.
fn may_be_caret([_, _, width, height]: [u16; 4]) -> bool {
    width <= 4 && height <= 64
}

/// What the desktop last showed that was new, and when.
struct Painted {
    revision: u64,
    /// The last revision that drew more than a caret, and when.
    large: u64,
    at: tokio::time::Instant,
}

impl Painted {
    fn new() -> Self {
        Self {
            revision: 0,
            large: 0,
            at: tokio::time::Instant::now(),
        }
    }

    /// Called after everything the server sent: each change of the picture has a revision of its own.
    fn follow(&mut self, session: &impl Session) {
        let Some(frame) = session.frame() else {
            return;
        };
        if frame.revision != self.revision {
            if self.revision == 0 || !may_be_caret(frame.damage) {
                self.at = tokio::time::Instant::now();
                self.large = frame.revision;
            }
            self.revision = frame.revision;
        }
    }
}

/// One settle that has not been answered yet.
struct Settling {
    request: Request,
    since: u64,
    start: tokio::time::Instant,
    change: Duration,
    quiet: Duration,
    max: Duration,
    /// When it was first seen that there is something new. What was there before the settle came counts from its start.
    first: Option<tokio::time::Instant>,
}

impl Settling {
    /// How it stands: an answer, or the moment to look again if nothing is sent before.
    fn judge(&mut self, painted: &Painted) -> Result<&'static str, tokio::time::Instant> {
        let now = tokio::time::Instant::now();
        let end = self.start + self.max;
        if painted.revision > self.since {
            self.first.get_or_insert(now);
        }
        if painted.large > self.since {
            let rest = painted.at + self.quiet;
            if now >= rest {
                Ok("changed")
            } else if now >= end {
                Ok("still_changing")
            } else {
                Err(rest.min(end))
            }
        } else {
            let until = self.start + self.change;
            if now >= until.min(end) {
                Ok(if painted.revision > self.since {
                    "changed"
                } else {
                    "unchanged"
                })
            } else {
                Err(until.min(end))
            }
        }
    }
}

impl<W: AsyncWrite + Unpin> Control<W> {
    /// Answers a settle: how it ended, what the desktop shows now, and where it changed.
    async fn settled(
        &mut self,
        session: &impl Session,
        settling: Settling,
        painted: &Painted,
        state: &str,
    ) -> io::Result<()> {
        self.request = Some(settling.request);
        let Some(frame) = session.frame() else {
            return self.error(ErrorCode::NotReady).await;
        };
        let mut result = json!({
            "state": state, "revision": frame.revision, "painted": painted.revision,
            "waited_ms": settling.start.elapsed().as_millis() as u64,
        });
        if painted.revision > settling.since {
            // Where the time went: until the first answer, and how long it has been still since the last.
            if let Some(first) = settling.first {
                result["first_ms"] = json!(first.duration_since(settling.start).as_millis() as u64);
            }
            result["still_ms"] = json!(painted.at.elapsed().as_millis() as u64);
            let [x, y, width, height] =
                session
                    .damage_since(settling.since)
                    .unwrap_or([0, 0, frame.width, frame.height]);
            result["damage"] = json!({"x":x,"y":y,"width":width,"height":height});
        }
        self.terminal("OK", Some(result), None).await
    }
}

async fn active(
    control: &mut Control<impl AsyncWrite + Unpin>,
    mut session: impl Session,
) -> io::Result<()> {
    control.status(WorkerState::Active).await?;
    let mut painted = Painted::new();
    let mut waiting: Option<Settling> = None;
    loop {
        control.wire.replenish().await?;
        painted.follow(&session);
        let mut again = None;
        if let Some(mut settling) = waiting.take() {
            if settling.request.expired() {
                control.request = Some(settling.request);
                control.terminal("DEADLINE_EXCEEDED", None, None).await?;
            } else {
                match settling.judge(&painted) {
                    Ok(state) => {
                        control.settled(&session, settling, &painted, state).await?;
                    }
                    Err(at) => {
                        again = Some(at);
                        waiting = Some(settling);
                    }
                }
            }
        }
        let later = async {
            match again {
                Some(at) => tokio::time::sleep_until(at).await,
                None => std::future::pending().await,
            }
        };
        let next = match race(race(control.wire.next_packet(), session.read()), later).await {
            Race::Left(next) => next,
            Race::Right(()) => continue,
        };
        match next {
            Race::Left(packet) => match control.wire.process(packet).await? {
                None | Some(Incoming::Goodbye) => {
                    session.close().await;
                    return Ok(());
                }
                Some(Incoming::Secret(_) | Incoming::InvalidSecret) => {
                    session.close().await;
                    return control.error(ErrorCode::BadFrame).await;
                }
                Some(Incoming::Cancel(id)) => {
                    if let Some(settling) = waiting.take_if(|settling| settling.request.id == id) {
                        control.request = Some(settling.request);
                        control.terminal("CANCELLED", None, None).await?;
                    }
                }
                Some(Incoming::Progress) => {}
                Some(Incoming::Request(request, payload)) => {
                    match control.admit(request, payload).await? {
                        Some(Command::Disconnect {}) => {
                            session.close().await;
                            return control.status(WorkerState::Disconnected).await;
                        }
                        Some(Command::Settle { .. }) if waiting.is_some() => {
                            control.terminal("BUSY", None, None).await?;
                        }
                        Some(Command::Settle {
                            since_revision,
                            change_ms,
                            quiet_ms,
                            max_ms,
                        }) => {
                            control.request = None;
                            waiting = Some(Settling {
                                request,
                                // Without a revision the question is only where the desktop stands now.
                                since: since_revision.unwrap_or(painted.revision),
                                start: tokio::time::Instant::now(),
                                change: Duration::from_millis(change_ms),
                                quiet: Duration::from_millis(quiet_ms),
                                max: Duration::from_millis(max_ms),
                                first: None,
                            });
                        }
                        Some(Command::Capture {
                            format,
                            revision,
                            since_revision,
                            damage_only,
                            region,
                            max_edge,
                            zoom,
                        }) => {
                            let region = region.map(|r| [r.x, r.y, r.width, r.height]);
                            let scale = spool::Scale { max_edge, zoom };
                            if control
                                .capture(
                                    &mut session,
                                    (revision, since_revision),
                                    damage_only,
                                    region,
                                    scale,
                                    matches!(format, crate::CaptureFormat::Working),
                                )
                                .await?
                            {
                                session.close().await;
                                return Ok(());
                            }
                        }
                        Some(command) => {
                            control.active_command(&mut session, command).await?;
                            if control.draining {
                                session.close().await;
                                return Ok(());
                            }
                        }
                        None => {}
                    }
                }
            },
            Race::Right(packet) => {
                let outcome = match packet {
                    Ok(packet) => session.process(packet).await,
                    Err(code) => Err(code),
                };
                if let Err(code) = outcome {
                    let stage = session.failure_stage();
                    drop(session);
                    let code = match code {
                        ErrorCode::ConnectFailed | ErrorCode::ConnectTimeout => {
                            ErrorCode::DisconnectedByServer
                        }
                        other => other,
                    };
                    control.diagnose(code, stage).await?;
                    return control.error(code).await;
                }
            }
        }
    }
}

async fn dispatch<E: Engine>(
    control: &mut Control<impl AsyncWrite + Unpin>,
    engine: E,
) -> io::Result<()> {
    let mut target = None;
    let mut state = WorkerState::Idle;
    while !control.draining {
        match control.wire.recv().await? {
            None | Some(Incoming::Goodbye) => break,
            Some(Incoming::Cancel(_) | Incoming::Progress) => {}
            Some(Incoming::InvalidSecret) => return control.error(ErrorCode::BadFrame).await,
            Some(Incoming::Secret(payload)) => {
                let Some(target) = target.take() else {
                    return control.error(ErrorCode::BadFrame).await;
                };
                let Some(secret) = Secret::parse(&payload) else {
                    return control.error(ErrorCode::BadFrame).await;
                };
                drop(payload);
                control.status(WorkerState::Authenticating).await?;
                // Dependency-owned credential copies die with this process.
                return match control
                    .pending::<_, E::Active>(
                        WorkerState::Authenticating,
                        engine.connect(target, secret),
                        None,
                    )
                    .await?
                {
                    Pending::Settled(Ok(mut session)) if control.draining => {
                        session.close().await;
                        Ok(())
                    }
                    Pending::Settled(Ok(session)) => active(control, session).await,
                    Pending::Settled(Err(code)) | Pending::Stop(code) => control.error(code).await,
                    Pending::Disconnect(request) => control.cancel_for_disconnect(request).await,
                    Pending::Eof => Ok(()),
                    Pending::Expired => unreachable!("credential exchange has the engine timeout"),
                };
            }
            Some(Incoming::Request(request, payload)) => {
                match control.admit(request, payload).await? {
                    Some(Command::Connect {
                        host,
                        port,
                        certificate_sha256,
                    }) if valid_host(&host) && port != 0 && valid_digest(&certificate_sha256) => {
                        target = None;
                        let candidate = Target {
                            host,
                            port,
                            pin: certificate_sha256,
                        };
                        match control
                            .pending::<_, E::Active>(
                                WorkerState::Idle,
                                engine.verify(&candidate),
                                None,
                            )
                            .await?
                        {
                            Pending::Settled(Ok(())) if !request.expired() => {
                                target = Some(candidate);
                                state = WorkerState::AuthRequired;
                                control.status(state).await?;
                            }
                            Pending::Settled(Ok(())) | Pending::Expired => {
                                control.terminal("DEADLINE_EXCEEDED", None, None).await?;
                            }
                            Pending::Settled(Err(code)) => {
                                state = WorkerState::Disconnected;
                                control.error(code).await?;
                            }
                            Pending::Stop(ErrorCode::Cancelled) => {
                                state = WorkerState::Idle;
                                control.error(ErrorCode::Cancelled).await?;
                            }
                            Pending::Stop(code) => return control.error(code).await,
                            Pending::Disconnect(request) => {
                                return control.cancel_for_disconnect(request).await;
                            }
                            Pending::Eof => return Ok(()),
                        }
                    }
                    Some(Command::Disconnect {}) => {
                        target = None;
                        state = WorkerState::Disconnected;
                        control.status(state).await?;
                    }
                    Some(command) => control.ordinary(command, state).await?,
                    None => {}
                }
            }
        }
    }
    Ok(())
}

pub(crate) async fn serve(
    stream: UnixStream,
    build_sha256: String,
    engine: impl Engine,
    directory: PathBuf,
) -> io::Result<()> {
    let (reader, writer) = stream.into_split();
    serve_halves(reader, writer, build_sha256, engine, Spool::new(directory)?).await
}

pub(crate) async fn serve_halves(
    mut reader: impl AsyncRead + Unpin + Send + 'static,
    writer: impl AsyncWrite + Unpin,
    build_sha256: String,
    engine: impl Engine,
    spool: Spool,
) -> io::Result<()> {
    let (tx, rx) = mpsc::channel(16);
    let stop = Arc::new(StopInput::default());
    let reader_stop = stop.clone();
    let reader_task = tokio::spawn(async move {
        while let Ok(Some(packet)) = wire::read(&mut reader).await {
            if let Packet::Frame(header, payload, _) = &packet
                && header.kind == Kind::Goodbye as u8
                && header.id == 0
                && header.deadline == 0
                && payload.as_object().is_some_and(serde_json::Map::is_empty)
            {
                // The reader can see GOODBYE before the dispatcher reaches older queued input.
                reader_stop
                    .goodbye_generation
                    .fetch_max(header.generation, Ordering::Relaxed);
            }
            if let Packet::Frame(header, ..) = &packet
                && header.kind == Kind::Cancel as u8
            {
                reader_stop.cancelled.store(header.id, Ordering::Relaxed);
            }
            let terminal = matches!(packet, Packet::Fatal(_) | Packet::InvalidSecret);
            if tx.send(packet).await.is_err() || terminal {
                break;
            }
        }
        reader_stop.eof.store(true, Ordering::Relaxed);
    });
    let mut control = Control {
        wire: Wire::new(rx, writer),
        request: None,
        spool,
        draining: false,
        encoder: Arc::new(Semaphore::new(1)),
        stop,
        controller: Controller {
            owner: Owner::Ai,
            epoch: 0,
        },
    };
    let result = async {
        if control.wire.hello(build_sha256).await? {
            dispatch(&mut control, engine).await?;
            control.spool.clear();
            control.wire.drain().await?;
        }
        Ok(())
    }
    .await;
    reader_task.abort();
    let _ = reader_task.await;
    result
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;
    use crate::tests::CONTROL;
    use std::sync::{
        Arc,
        atomic::{AtomicUsize, Ordering},
    };
    use tokio::io::{AsyncReadExt, AsyncWriteExt, DuplexStream};
    use tokio::sync::{Mutex, Notify};

    #[test]
    fn secret_wire_container_has_no_formatter() {
        crate::tests::assert_no_formatter!(Packet, std::fmt::Debug);
        crate::tests::assert_no_formatter!(Packet, std::fmt::Display);
    }

    #[derive(Default)]
    pub(crate) struct FakeEngine {
        pub verify_failure: bool,
        pub stop_at: Option<Phase>,
        pub entered: Arc<Notify>,
        pub auth_failure: Option<ErrorCode>,
        pub graceful_closes: Arc<AtomicUsize>,
        /// The text of every write the session was given, and when.
        pub typed: Arc<std::sync::Mutex<Vec<(tokio::time::Instant, String)>>>,
        pub actions: Mutex<Option<mpsc::Receiver<FakePacket>>>,
        pub closed: Arc<AtomicUsize>,
    }

    #[derive(Clone, Copy, PartialEq, Eq)]
    pub(crate) enum Phase {
        Verify,
        Tls,
        Credssp,
        Finalize,
    }

    impl FakeEngine {
        async fn pause(&self, phase: Phase) {
            if self.stop_at == Some(phase) {
                self.entered.notify_one();
                std::future::pending().await
            }
        }
    }

    struct Attempt(Arc<AtomicUsize>);
    impl Drop for Attempt {
        fn drop(&mut self) {
            self.0.fetch_add(1, Ordering::SeqCst);
        }
    }

    impl Engine for FakeEngine {
        type Active = FakeSession;
        async fn verify(&self, _: &Target) -> Result<(), ErrorCode> {
            self.pause(Phase::Verify).await;
            if self.verify_failure {
                Err(ErrorCode::ConnectFailed)
            } else {
                Ok(())
            }
        }

        async fn connect(&self, _: Target, _secret: Secret) -> Result<FakeSession, ErrorCode> {
            let attempt = Attempt(self.closed.clone());
            for phase in [Phase::Tls, Phase::Credssp, Phase::Finalize] {
                self.pause(phase).await;
            }
            if let Some(error) = self.auth_failure {
                return Err(error);
            }
            let Some(actions) = self.actions.lock().await.take() else {
                return std::future::pending().await;
            };
            Ok(FakeSession {
                actions,
                pixel: [0; 4],
                drawn: [0, 0, 1, 1],
                resized: None,
                revision: 1,
                oversized: None,
                _attempt: attempt,
                graceful_closes: self.graceful_closes.clone(),
                typed: self.typed.clone(),
            })
        }
    }

    pub(crate) enum FakePacket {
        Pixel(u8),
        /// Something larger than a caret is drawn.
        Drawn(u8),
        Oversized,
        End,
    }

    pub(crate) struct FakeSession {
        actions: mpsc::Receiver<FakePacket>,
        pixel: [u8; 4],
        drawn: [u16; 4],
        resized: Option<(u16, u16, Vec<u8>)>,
        revision: u64,
        oversized: Option<Vec<u8>>,
        _attempt: Attempt,
        graceful_closes: Arc<AtomicUsize>,
        typed: Arc<std::sync::Mutex<Vec<(tokio::time::Instant, String)>>>,
    }

    impl Session for FakeSession {
        type Packet = FakePacket;
        async fn read(&mut self) -> Result<Self::Packet, ErrorCode> {
            self.actions
                .recv()
                .await
                .ok_or(ErrorCode::DisconnectedByServer)
        }
        async fn process(&mut self, packet: FakePacket) -> Result<(), ErrorCode> {
            match packet {
                FakePacket::Pixel(value) => {
                    self.pixel.fill(value);
                    self.drawn = [0, 0, 1, 1];
                }
                FakePacket::Drawn(value) => {
                    self.pixel.fill(value);
                    self.drawn = [0, 0, 40, 12];
                }
                FakePacket::Oversized => self.oversized = Some(vec![0; MAX_FRAME_BYTES]),
                FakePacket::End => return Err(ErrorCode::DisconnectedByServer),
            }
            bump_revision(&mut self.revision)
        }
        fn frame(&self) -> Option<Frame<'_>> {
            if let Some((width, height, pixels)) = &self.resized {
                return Some(Frame {
                    width: *width,
                    height: *height,
                    revision: self.revision,
                    pixels,
                    damage: [1, 1, 2, 1],
                });
            }
            Some(Frame {
                width: 1,
                height: 1,
                revision: self.revision,
                pixels: self.oversized.as_deref().unwrap_or(&self.pixel),
                damage: self.drawn,
            })
        }
        async fn input(&mut self, command: &Command) -> Result<(), ErrorCode> {
            if let Command::InputText { text, .. } = command {
                let now = tokio::time::Instant::now();
                self.typed.lock().unwrap().push((now, text.clone()));
            }
            Ok(())
        }
        async fn release_input(&mut self) -> Result<(), ErrorCode> {
            Ok(())
        }
        async fn resize(&mut self, width: u32, height: u32) -> Result<(), ErrorCode> {
            self.resized = Some((
                width as u16,
                height as u16,
                vec![23; (width * height * 4) as usize],
            ));
            bump_revision(&mut self.revision)
        }
        async fn close(&mut self) {
            self.graceful_closes.fetch_add(1, Ordering::SeqCst);
        }
        fn failure_stage(&self) -> Option<&'static str> {
            Some("fake_step")
        }
    }

    fn runtime() -> tokio::runtime::Runtime {
        tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .unwrap()
    }

    pub(crate) struct Client {
        stream: DuplexStream,
        id: u64,
        pub spool: tempfile::TempDir,
    }

    impl Client {
        pub fn new(stream: DuplexStream) -> Self {
            use std::os::unix::fs::PermissionsExt;
            let spool = tempfile::tempdir().unwrap();
            std::fs::set_permissions(spool.path(), std::fs::Permissions::from_mode(0o700)).unwrap();
            Self {
                stream,
                id: 0,
                spool,
            }
        }

        pub fn worker_spool(&self) -> Spool {
            Spool::new(self.spool.path().to_path_buf()).unwrap()
        }

        pub async fn wire(&mut self, kind: Kind, id: u64, deadline: u64, payload: Value) {
            let header = worker_protocol::Header {
                version: 1,
                kind: kind as u8,
                flags: 0,
                id,
                generation: 1,
                deadline,
            };
            let bytes =
                worker_protocol::encode_frame(header, &serde_json::to_vec(&payload).unwrap())
                    .unwrap();
            self.stream.write_all(&bytes).await.unwrap();
        }

        pub async fn hello(&mut self) {
            self.hello_with_credit(wire::credit_payload(64, 64 * 4132))
                .await;
        }

        async fn hello_with_credit(&mut self, credit: Value) {
            self.wire(
                Kind::Hello,
                0,
                0,
                json!({"versions":[1],"workerKind":"rdp",
                "capabilities":["rdp-control"],"clock":"monotonic-ms","maxPayload":4096,
                "credit":credit}),
            )
            .await;
            let (header, payload) = self.frame().await;
            assert_eq!(header.kind, Kind::HelloAck as u8);
            assert_eq!(header.generation, 1);
            assert_eq!(payload["accepted"], true);
            assert_eq!(payload["workerKind"], "rdp");
            assert_eq!(payload["version"], 1);
            assert_eq!(payload["buildSha256"], "a".repeat(64));
        }

        async fn frame(&mut self) -> (worker_protocol::Header, Value) {
            loop {
                match wire::read(&mut self.stream).await.unwrap() {
                    Some(Packet::Frame(header, _, _)) if header.kind == Kind::Credit as u8 => {}
                    Some(Packet::Frame(header, payload, _)) => return (header, payload),
                    _ => panic!("expected v1 control"),
                }
            }
        }

        pub async fn fatal_secret(&mut self) {
            assert_eq!(self.frame().await.0.kind, Kind::Goodbye as u8);
            assert_eq!(self.stream.read(&mut [0]).await.unwrap(), 0);
        }
        pub async fn end(&mut self) {
            let (header, payload) = self.frame().await;
            assert_eq!(header.kind, Kind::Goodbye as u8);
            assert_eq!(payload, json!({}));
            self.wire(Kind::Goodbye, 0, 0, json!({})).await;
            self.stream.shutdown().await.unwrap();
            assert_eq!(self.stream.read(&mut [0]).await.unwrap(), 0);
        }
    }

    pub(crate) async fn reply(client: &mut Client) -> Value {
        let (header, mut payload) = client.frame().await;
        match header.kind {
            kind if kind == Kind::Event as u8 => {
                assert_eq!(header.id, 0);
                serde_json::Value::take(&mut payload["data"])
            }
            kind if kind == Kind::Response as u8 => {
                assert!(header.id > 0 && header.id <= client.id);
                if payload["status"] == "OK" {
                    let mut result = payload["result"].take();
                    if let Some(spool) = payload.get("spool") {
                        result["spool"] = spool.clone();
                    }
                    result
                } else {
                    json!({"code":payload["status"]})
                }
            }
            _ => panic!("expected RESPONSE or EVENT"),
        }
    }

    pub(crate) async fn send(client: &mut Client, kind: u8, bytes: &[u8]) {
        if kind == SECRET {
            client
                .stream
                .write_u32((bytes.len() + 1) as u32)
                .await
                .unwrap();
            client.stream.write_u8(kind).await.unwrap();
            client.stream.write_all(bytes).await.unwrap();
            return;
        }
        let mut args: serde_json::Map<String, Value> = serde_json::from_slice(bytes).unwrap();
        let operation = args.remove("type").unwrap();
        if operation == "shutdown" {
            client.wire(Kind::Goodbye, 0, 0, json!({})).await;
        } else {
            client.id += 1;
            client
                .wire(
                    Kind::Request,
                    client.id,
                    0,
                    json!({"operation":operation,"args":args}),
                )
                .await;
        }
    }

    async fn connect_command(client: &mut Client) {
        send(client, CONTROL, br#"{"type":"connect","host":"192.0.2.1","port":3389,"certificateSha256":"aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"}"#).await;
    }

    async fn login(client: &mut Client) {
        client.hello().await;
        connect_command(client).await;
        assert_eq!(reply(client).await["state"], "auth_required");
        send(
            client,
            SECRET,
            br#"{"username":"u","password":"p","domain":""}"#,
        )
        .await;
        assert_eq!(reply(client).await["state"], "authenticating");
    }

    #[test]
    fn active_controller_rejects_unstamped_stale_and_cross_owner_input() {
        runtime().block_on(async {
            timeout(Duration::from_secs(3), async {
                let (client, worker) = tokio::io::duplex(4096);
                let mut client = Client::new(client);
                let (reader, writer) = tokio::io::split(worker);
                let (_tx, rx) = mpsc::channel(1);
                let task = tokio::spawn(serve_halves(reader, writer, "a".repeat(64),
                    FakeEngine { actions: Mutex::new(Some(rx)), ..Default::default() }, client.worker_spool()));
                login(&mut client).await;
                assert_eq!(reply(&mut client).await["state"], "active");
                let ai = json!({"owner":"ai","epoch":0});
                let human = json!({"owner":"human","epoch":1});
                client.id+=1;
                client.wire(Kind::Request,client.id,0,json!({"operation":"input_pointer","args":{"action":"move","controller":ai,"x":0,"y":0,"desktop_size":[1920,1080]}})).await;
                assert_eq!(client.frame().await.1,json!({"status":"REJECTED","result":{"reason":"REVISION_CHANGED"}}));
                for (stamp, expected) in [(Value::Null, "REJECTED"), (ai.clone(), "DELIVERED")] {
                    client.id += 1;
                    client.wire(Kind::Request, client.id, 0, json!({"operation":"input_text",
                        "args":{"text":"fixture","controller":stamp}})).await;
                    assert_eq!(client.frame().await.1["status"], expected);
                }
                for (epoch, expected) in [(0, "DELIVERED"), (1, "REJECTED")] {
                    client.id += 1;
                    client.wire(Kind::Request, client.id, 0, json!({"operation":"release_held",
                        "args":{"controller":{"owner":"ai","epoch":epoch}}})).await;
                    assert_eq!(client.frame().await.1["status"], expected);
                }
                send(&mut client, CONTROL, br#"{"type":"set_controller","owner":"human","epoch":1}"#).await;
                assert_eq!(client.frame().await.1, json!({"status":"OK"}));
                send(&mut client, CONTROL, br#"{"type":"set_controller","owner":"ai","epoch":1}"#).await;
                assert_eq!(client.frame().await.1, json!({"status":"BAD_CONTROL"}));
                for (stamp, expected) in [(ai, "NOT_CONTROLLER"), (human, "OUT_OF_BOUNDS")] {
                    client.id += 1;
                    client.wire(Kind::Request, client.id, 0, json!({"operation":"input_pointer",
                        "args":{"action":"move","x":1,"y":0,"controller":stamp}})).await;
                    assert_eq!(client.frame().await.1, json!({"status":"REJECTED","result":{"reason":expected}}));
                }
                send(&mut client, CONTROL, br#"{"type":"set_controller","owner":"human","epoch":2}"#).await;
                assert_eq!(client.frame().await.1, json!({"status":"OK"}));
                send(&mut client, CONTROL, br#"{"type":"input_text","text":"late","controller":{"owner":"human","epoch":1}}"#).await;
                assert_eq!(client.frame().await.1, json!({"status":"REJECTED","result":{"reason":"NOT_CONTROLLER"}}));
                send(&mut client, CONTROL, br#"{"type":"set_controller","owner":"ai","epoch":3}"#).await;
                assert_eq!(client.frame().await.1, json!({"status":"OK"}));
                send(&mut client, CONTROL, br#"{"type":"input_key","action":"press","key":"KeyA","modifiers":[],"controller":{"owner":"ai","epoch":3}}"#).await;
                assert_eq!(client.frame().await.1, json!({"status":"DELIVERED"}));
                send(&mut client, CONTROL, br#"{"type":"input_text","text":"queued","controller":{"owner":"ai","epoch":3}}"#).await;
                client.wire(Kind::Goodbye, 0, 0, json!({})).await;
                assert_eq!(client.frame().await.1, json!({"status":"REJECTED","result":{"reason":"NOT_READY"}}));
                assert_eq!(client.frame().await.0.kind, Kind::Goodbye as u8);
                client.stream.shutdown().await.unwrap();
                task.await.unwrap().unwrap();
            }).await.unwrap();
        });
    }

    /// Windows keeps a short queue of the characters that wait for the program in front (fifty were seen to fit)
    /// and overwrites the oldest when more come: a long text sent at once arrives garbled, with no error.
    #[test]
    fn a_long_text_is_typed_in_short_pieces_with_a_pause_and_arrives_whole() {
        runtime().block_on(async {
            timeout(Duration::from_secs(100), async {
                let (client, worker) = tokio::io::duplex(8192);
                let mut client = Client::new(client);
                let (reader, writer) = tokio::io::split(worker);
                let (_tx, rx) = mpsc::channel(1);
                let typed = Arc::new(std::sync::Mutex::new(Vec::new()));
                let task = tokio::spawn(serve_halves(
                    reader,
                    writer,
                    "a".repeat(64),
                    FakeEngine {
                        actions: Mutex::new(Some(rx)),
                        typed: typed.clone(),
                        ..Default::default()
                    },
                    client.worker_spool(),
                ));
                login(&mut client).await;
                assert_eq!(reply(&mut client).await["state"], "active");
                let ai = json!({"owner":"ai","epoch":0});
                // The longest text there is, of characters that take two UTF-16 units each.
                let started_all = tokio::time::Instant::now();
                let mixed = "한😀é한가".repeat(62);
                for text in std::iter::repeat_n(mixed, 20).chain([
                    "한😀é한가".repeat(10),
                    "🙂".repeat(512),
                    "0123456789한글값".repeat(8),
                    "short".into(),
                ]) {
                    if text == "🙂".repeat(512) {
                        eprintln!("10000 sent in {:?}", started_all.elapsed());
                    }
                    typed.lock().unwrap().clear();
                    let started = tokio::time::Instant::now();
                    client.id += 1;
                    client
                        .wire(
                            Kind::Request,
                            client.id,
                            0,
                            json!({"operation":"input_text",
                                "args":{"text":text,"controller":ai}}),
                        )
                        .await;
                    assert_eq!(client.frame().await.1["status"], "DELIVERED");
                    // Core gives an input five seconds.
                    assert!(
                        started.elapsed() < Duration::from_secs(4),
                        "{:?}",
                        started.elapsed()
                    );
                    let typed = typed.lock().unwrap();
                    let whole: String = typed.iter().map(|(_, piece)| piece.as_str()).collect();
                    assert_eq!(whole, text);
                    for (_, piece) in typed.iter() {
                        if text.starts_with('한') {
                            assert!(piece.ends_with('가'));
                        }
                        assert!(piece.encode_utf16().count() <= 16, "{piece}");
                    }
                    for pair in typed.windows(2) {
                        assert!(pair[1].0 - pair[0].0 >= Duration::from_millis(30));
                    }
                }
                assert_eq!(typed.lock().unwrap().len(), 1, "a short text is one write");
                client.wire(Kind::Goodbye, 0, 0, json!({})).await;
                assert_eq!(client.frame().await.0.kind, Kind::Goodbye as u8);
                client.stream.shutdown().await.unwrap();
                task.await.unwrap().unwrap();
            })
            .await
            .unwrap();
        });
    }

    #[test]
    fn a_text_that_is_called_off_or_out_of_time_stops_and_says_how_much_is_there() {
        runtime().block_on(async {
            timeout(Duration::from_secs(5), async {
                let (client, worker) = tokio::io::duplex(8192);
                let mut client = Client::new(client);
                let (reader, writer) = tokio::io::split(worker);
                let (_tx, rx) = mpsc::channel(1);
                let typed = Arc::new(std::sync::Mutex::new(Vec::new()));
                let task = tokio::spawn(serve_halves(
                    reader,
                    writer,
                    "a".repeat(64),
                    FakeEngine {
                        actions: Mutex::new(Some(rx)),
                        typed: typed.clone(),
                        ..Default::default()
                    },
                    client.worker_spool(),
                ));
                login(&mut client).await;
                assert_eq!(reply(&mut client).await["state"], "active");
                for (called_off, character) in [(true, "x"), (false, "x"), (true, "🙂")] {
                    typed.lock().unwrap().clear();
                    client.id += 1;
                    let deadline = if called_off { 0 } else { wire::now() + 600 };
                    let text = json!({"operation":"input_text","args":{"text":character.repeat(512),
                        "controller":{"owner":"ai","epoch":0}}});
                    client.wire(Kind::Request, client.id, deadline, text).await;
                    while typed.lock().unwrap().is_empty() {
                        tokio::time::sleep(Duration::from_millis(1)).await;
                    }
                    if called_off {
                        client.wire(Kind::Cancel, client.id, 0, json!({})).await;
                    }
                    let answer = client.frame().await.1;
                    let sent: usize = typed
                        .lock()
                        .unwrap()
                        .iter()
                        .map(|(_, p)| p.chars().count())
                        .sum();
                    assert!(sent > 0 && sent < 512, "{sent}");
                    assert_eq!(answer, json!({"status":"UNKNOWN","result":{"typed":sent}}));
                    // Nothing more of it comes after the answer.
                    tokio::time::sleep(TYPING_PAUSE * 3).await;
                    let after: usize = typed
                        .lock()
                        .unwrap()
                        .iter()
                        .map(|(_, p)| p.chars().count())
                        .sum();
                    assert_eq!(after, sent);
                }
                client.wire(Kind::Goodbye, 0, 0, json!({})).await;
                assert_eq!(client.frame().await.0.kind, Kind::Goodbye as u8);
                client.stream.shutdown().await.unwrap();
                task.await.unwrap().unwrap();
            })
            .await
            .unwrap();
        });
    }

    #[test]
    fn a_text_cut_short_by_the_end_of_the_session_is_not_called_delivered() {
        runtime().block_on(async {
            timeout(Duration::from_secs(5), async {
                let (client, worker) = tokio::io::duplex(8192);
                let mut client = Client::new(client);
                let (reader, writer) = tokio::io::split(worker);
                let (_tx, rx) = mpsc::channel(1);
                let typed = Arc::new(std::sync::Mutex::new(Vec::new()));
                let task = tokio::spawn(serve_halves(
                    reader,
                    writer,
                    "a".repeat(64),
                    FakeEngine {
                        actions: Mutex::new(Some(rx)),
                        typed: typed.clone(),
                        ..Default::default()
                    },
                    client.worker_spool(),
                ));
                login(&mut client).await;
                assert_eq!(reply(&mut client).await["state"], "active");
                client.id += 1;
                client
                    .wire(
                        Kind::Request,
                        client.id,
                        0,
                        json!({"operation":"input_text","args":{"text":"x".repeat(512),
                            "controller":{"owner":"ai","epoch":0}}}),
                    )
                    .await;
                while typed.lock().unwrap().is_empty() {
                    tokio::time::sleep(Duration::from_millis(1)).await;
                }
                client.wire(Kind::Goodbye, 0, 0, json!({})).await;
                assert_eq!(client.frame().await.1["status"], "UNKNOWN");
                assert_eq!(client.frame().await.0.kind, Kind::Goodbye as u8);
                let sent: usize = typed.lock().unwrap().iter().map(|(_, p)| p.len()).sum();
                assert!(sent < 512, "{sent}");
                client.stream.shutdown().await.unwrap();
                task.await.unwrap().unwrap();
            })
            .await
            .unwrap();
        });
    }

    #[test]
    fn resize_during_capture_preserves_snapshot_and_revision_and_crops_real_png() {
        tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .max_blocking_threads(1)
            .build()
            .unwrap()
            .block_on(async {
                timeout(Duration::from_secs(3), async {
                    let (release, hold) = std::sync::mpsc::channel();
                    let blocker = tokio::task::spawn_blocking(move || {
                        let _ = hold.recv();
                    });
                    let (client, worker) = tokio::io::duplex(4096);
                    let mut client = Client::new(client);
                    let (reader, writer) = tokio::io::split(worker);
                    let (_tx, rx) = mpsc::channel(1);
                    let task = tokio::spawn(serve_halves(
                        reader,
                        writer,
                        "a".repeat(64),
                        FakeEngine {
                            actions: Mutex::new(Some(rx)),
                            ..Default::default()
                        },
                        client.worker_spool(),
                    ));
                    login(&mut client).await;
                    assert_eq!(reply(&mut client).await["state"], "active");
                    send(
                        &mut client,
                        CONTROL,
                        br#"{"type":"capture","format":"png"}"#,
                    )
                    .await;
                    send(
                        &mut client,
                        CONTROL,
                        br#"{"type":"resize","width":3842,"height":2160}"#,
                    )
                    .await;
                    assert_eq!(client.frame().await.1, json!({"status":"BAD_CONTROL"}));
                    send(
                        &mut client,
                        CONTROL,
                        br#"{"type":"resize","width":640,"height":481}"#,
                    )
                    .await;
                    let (header, payload) = client.frame().await;
                    assert_eq!(header.id, client.id);
                    assert_eq!(payload, json!({"status":"OK"}));
                    send(
                        &mut client,
                        CONTROL,
                        br#"{"type":"capture","format":"png"}"#,
                    )
                    .await;
                    assert_eq!(client.frame().await.1, json!({"status":"BUSY"}));
                    release.send(()).unwrap();
                    blocker.await.unwrap();
                    let old = reply(&mut client).await;
                    assert_eq!(
                        (
                            old["width"].as_u64(),
                            old["height"].as_u64(),
                            old["revision"].as_u64()
                        ),
                        (Some(1), Some(1), Some(1))
                    );
                    send(
                        &mut client,
                        CONTROL,
                        br#"{"type":"capture","format":"png","damage_only":true}"#,
                    )
                    .await;
                    let crop = reply(&mut client).await;
                    assert_eq!(
                        (
                            crop["width"].as_u64(),
                            crop["height"].as_u64(),
                            crop["revision"].as_u64()
                        ),
                        (Some(640), Some(481), Some(2))
                    );
                    assert_eq!(crop["region"], json!({"x":1,"y":1,"width":2,"height":1}));
                    let png = std::fs::read(
                        client
                            .spool
                            .path()
                            .join(crop["spool"]["id"].as_str().unwrap()),
                    )
                    .unwrap();
                    assert_eq!(&png[16..24], &[0, 0, 0, 2, 0, 0, 0, 1]);
                    let size = u32::from_be_bytes(png[33..37].try_into().unwrap()) as usize;
                    let mut scanline = Vec::new();
                    std::io::Read::read_to_end(
                        &mut flate2::read::ZlibDecoder::new(&png[41..41 + size]),
                        &mut scanline,
                    )
                    .unwrap();
                    assert_eq!(
                        crate::spool::unfilter(scanline[0], &scanline[1..], &[]),
                        [23, 23, 23, 23, 23, 23, 23, 23]
                    );
                    send(
                        &mut client,
                        CONTROL,
                        br#"{"type":"capture","format":"png","since_revision":2}"#,
                    )
                    .await;
                    assert_eq!(client.frame().await.1, json!({"status":"NOT_MODIFIED"}));
                    assert_eq!(std::fs::read_dir(client.spool.path()).unwrap().count(), 2);
                    send(&mut client, CONTROL, br#"{"type":"shutdown"}"#).await;
                    assert_eq!(client.frame().await.0.kind, Kind::Goodbye as u8);
                    assert_eq!(std::fs::read_dir(client.spool.path()).unwrap().count(), 0);
                    client.stream.shutdown().await.unwrap();
                    task.await.unwrap().unwrap();
                })
                .await
                .unwrap();
            });
    }

    /// Asks for a settle and gives the number of the request.
    async fn settle(client: &mut Client, args: Value) -> u64 {
        client.id += 1;
        let request = json!({"operation":"settle","args":args});
        client.wire(Kind::Request, client.id, 0, request).await;
        client.id
    }

    #[test]
    fn a_settle_says_what_the_desktop_did_and_holds_nothing_else_up() {
        runtime().block_on(async {
            timeout(Duration::from_secs(10), async {
                let (client, worker) = tokio::io::duplex(4096);
                let mut client = Client::new(client);
                let (reader, writer) = tokio::io::split(worker);
                let (tx, rx) = mpsc::channel(64);
                let task = tokio::spawn(serve_halves(
                    reader,
                    writer,
                    "a".repeat(64),
                    FakeEngine {
                        actions: Mutex::new(Some(rx)),
                        ..Default::default()
                    },
                    client.worker_spool(),
                ));
                login(&mut client).await;
                assert_eq!(reply(&mut client).await["state"], "active");
                // Where it stands, at once.
                settle(&mut client, json!({"change_ms":0,"quiet_ms":0,"max_ms":0})).await;
                let stands = reply(&mut client).await;
                assert_eq!(
                    (&stands["state"], &stands["revision"]),
                    (&json!("unchanged"), &json!(1))
                );
                assert!(stands.get("damage").is_none());
                // A narrow update could be a caret or a small light: something larger is waited for, and then it is told.
                settle(
                    &mut client,
                    json!({"since_revision":1,"change_ms":120,"quiet_ms":50,"max_ms":3000}),
                )
                .await;
                assert!(tx.send(FakePacket::Pixel(9)).await.is_ok());
                let blink = reply(&mut client).await;
                assert_eq!(blink["state"], "changed");
                assert_eq!(
                    (&blink["revision"], &blink["painted"]),
                    (&json!(2), &json!(2))
                );
                assert!(blink["waited_ms"].as_u64().unwrap() >= 119);
                assert!(blink["damage"].is_object());
                // A change is waited for and given a moment to rest, and what is asked meanwhile is answered first.
                let waiting = settle(
                    &mut client,
                    json!({"since_revision":2,"change_ms":3000,"quiet_ms":80,"max_ms":3000}),
                )
                .await;
                send(&mut client, CONTROL, br#"{"type":"status"}"#).await;
                let (header, _) = client.frame().await;
                assert_eq!(header.id, waiting + 1);
                let second =
                    settle(&mut client, json!({"change_ms":0,"quiet_ms":0,"max_ms":0})).await;
                let (header, payload) = client.frame().await;
                assert_eq!((header.id, payload), (second, json!({"status":"BUSY"})));
                assert!(tx.send(FakePacket::Drawn(1)).await.is_ok());
                assert!(tx.send(FakePacket::Drawn(2)).await.is_ok());
                let (header, payload) = client.frame().await;
                assert_eq!(header.id, waiting);
                assert_eq!(payload["result"]["state"], "changed");
                assert_eq!(payload["result"]["painted"], 4);
                assert_eq!(
                    payload["result"]["damage"],
                    json!({"x":0,"y":0,"width":1,"height":1})
                );
                assert!(payload["result"]["waited_ms"].as_u64().unwrap() < 2_000);
                // A desktop that never rests is not waited for beyond the limit.
                settle(
                    &mut client,
                    json!({"since_revision":4,"change_ms":400,"quiet_ms":200,"max_ms":400}),
                )
                .await;
                let busy = tokio::spawn(async move {
                    for value in 0..60 {
                        if tx.send(FakePacket::Drawn(value)).await.is_err() {
                            break;
                        }
                        tokio::time::sleep(Duration::from_millis(20)).await;
                    }
                    tx
                });
                let restless = reply(&mut client).await;
                assert_eq!(restless["state"], "still_changing");
                assert!((399..900).contains(&restless["waited_ms"].as_u64().unwrap()));
                let _tx = busy.await.unwrap();
                // One that is called off is over, and the next is taken.
                let called = settle(
                    &mut client,
                    json!({"since_revision":999,"change_ms":9000,"quiet_ms":0,"max_ms":9000}),
                )
                .await;
                client.wire(Kind::Cancel, called, 0, json!({})).await;
                let (header, payload) = client.frame().await;
                assert_eq!(
                    (header.id, payload),
                    (called, json!({"status":"CANCELLED"}))
                );
                // What cannot be asked is refused.
                for bad in [
                    json!({"change_ms":0,"quiet_ms":0,"max_ms":10001}),
                    json!({"change_ms":-1,"quiet_ms":0,"max_ms":0}),
                    json!({"change_ms":0,"quiet_ms":0}),
                    json!({"change_ms":2,"quiet_ms":0,"max_ms":1}),
                    json!({"change_ms":0,"quiet_ms":0,"max_ms":0,"more":1}),
                ] {
                    settle(&mut client, bad.clone()).await;
                    assert_eq!(client.frame().await.1["status"], "BAD_CONTROL", "{bad}");
                }
                send(&mut client, CONTROL, br#"{"type":"shutdown"}"#).await;
                assert_eq!(client.frame().await.0.kind, Kind::Goodbye as u8);
                client.stream.shutdown().await.unwrap();
                task.await.unwrap().unwrap();
            })
            .await
            .unwrap();
        });
    }

    #[test]
    fn a_working_picture_may_be_a_jpeg_and_evidence_never_is() {
        runtime().block_on(async {
            timeout(Duration::from_secs(10), async {
                let (client, worker) = tokio::io::duplex(4096);
                let mut client = Client::new(client);
                let (reader, writer) = tokio::io::split(worker);
                let (_tx, rx) = mpsc::channel(1);
                let task = tokio::spawn(serve_halves(
                    reader,
                    writer,
                    "a".repeat(64),
                    FakeEngine {
                        actions: Mutex::new(Some(rx)),
                        ..Default::default()
                    },
                    client.worker_spool(),
                ));
                login(&mut client).await;
                assert_eq!(reply(&mut client).await["state"], "active");
                send(
                    &mut client,
                    CONTROL,
                    br#"{"type":"resize","width":640,"height":480}"#,
                )
                .await;
                assert_eq!(client.frame().await.1["status"], "OK");
                for (format, asked) in [
                    ("working", r#"{"type":"capture","format":"working"}"#),
                    ("png", r#"{"type":"capture","format":"png"}"#),
                ] {
                    send(&mut client, CONTROL, asked.as_bytes()).await;
                    let taken = reply(&mut client).await;
                    let name = taken["spool"]["id"].as_str().unwrap();
                    let bytes = std::fs::read(client.spool.path().join(name)).unwrap();
                    let said = (
                        taken["format"].as_str().unwrap(),
                        taken["spool"]["mediaType"].as_str().unwrap(),
                    );
                    if bytes.starts_with(&[0xff, 0xd8, 0xff]) {
                        assert_eq!((format, said), ("working", ("jpeg", "image/jpeg")));
                    } else {
                        // One colour is smaller as a PNG, and then the working picture is one too.
                        assert!(bytes.starts_with(&[137, 80, 78, 71]));
                        assert_eq!(said, ("png", "image/png"));
                    }
                }
                send(
                    &mut client,
                    CONTROL,
                    br#"{"type":"capture","format":"jpeg"}"#,
                )
                .await;
                assert_eq!(client.frame().await.1["status"], "BAD_CONTROL");
                send(&mut client, CONTROL, br#"{"type":"shutdown"}"#).await;
                assert_eq!(client.frame().await.0.kind, Kind::Goodbye as u8);
                client.stream.shutdown().await.unwrap();
                task.await.unwrap().unwrap();
            })
            .await
            .unwrap();
        });
    }

    #[test]
    fn active_capture_and_both_terminal_paths_retire_the_worker() {
        runtime().block_on(async {
            timeout(Duration::from_secs(3), async {
                for end in ["disconnect", "server", "shutdown", "eof"] {
                    let (client, worker) = tokio::io::duplex(4096);
                    let mut client = Client::new(client);
                    let (reader, writer) = tokio::io::split(worker);
                    let (tx, rx) = mpsc::channel(2);
                    let closed = Arc::new(AtomicUsize::new(0));
                    let graceful_closes = Arc::new(AtomicUsize::new(0));
                    let task = tokio::spawn(serve_halves(
                        reader,
                        writer,
                        "a".repeat(64),
                        FakeEngine {
                            actions: Mutex::new(Some(rx)),
                            closed: closed.clone(),
                            graceful_closes: graceful_closes.clone(),
                            ..Default::default()
                        },
                        client.worker_spool(),
                    ));
                    login(&mut client).await;
                    assert_eq!(reply(&mut client).await["state"], "active");
                    for (revision, value) in [(1, 0), (2, 7), (3, 17)] {
                        if revision > 1 {
                            tx.send(FakePacket::Pixel(value)).await.unwrap();
                            tokio::task::yield_now().await;
                        }
                        send(
                            &mut client,
                            CONTROL,
                            br#"{"type":"capture","format":"png"}"#,
                        )
                        .await;
                        let meta = reply(&mut client).await;
                        assert_eq!(meta["width"], 1);
                        assert_eq!(meta["height"], 1);
                        assert_eq!(meta["format"], "png");
                        assert_eq!(meta["damage"], json!({"x":0,"y":0,"width":1,"height":1}));
                        let handle = &meta["spool"];
                        assert_eq!(handle["ownerGeneration"], "1");
                        assert_eq!(handle["mediaType"], "image/png");
                        let png =
                            std::fs::read(client.spool.path().join(handle["id"].as_str().unwrap()))
                                .unwrap();
                        assert_eq!(handle["byteLength"], png.len().to_string());
                        assert_eq!(handle["sha256"], format!("{:x}", Sha256::digest(&png)));
                        assert_eq!(&png[..8], b"\x89PNG\r\n\x1a\n");
                        use std::io::Read;
                        let size = u32::from_be_bytes(png[33..37].try_into().unwrap()) as usize;
                        let mut scanline = Vec::new();
                        flate2::read::ZlibDecoder::new(&png[41..41 + size])
                            .read_to_end(&mut scanline)
                            .unwrap();
                        assert_eq!(scanline, [0, value, value, value, value]);
                        assert_eq!(meta["revision"], revision);
                        assert_eq!(meta["capturedAt"].as_str().unwrap().len(), 24);
                    }
                    tx.send(FakePacket::Oversized).await.unwrap();
                    tokio::task::yield_now().await;
                    send(
                        &mut client,
                        CONTROL,
                        br#"{"type":"capture","format":"png"}"#,
                    )
                    .await;
                    assert_eq!(reply(&mut client).await["code"], "BAD_FRAME");
                    match end {
                        "server" => {
                            tx.send(FakePacket::End).await.unwrap();
                            // A session that fails says where it was, in fixed words, before it says why it ended.
                            assert_eq!(
                                reply(&mut client).await,
                                json!({"kind": "session_failed", "cause": "disconnected_by_server", "stage": "fake_step"})
                            );
                            assert_eq!(reply(&mut client).await["code"], "DISCONNECTED_BY_SERVER");
                        }
                        "disconnect" => {
                            send(&mut client, CONTROL, br#"{"type":"disconnect"}"#).await;
                            assert_eq!(reply(&mut client).await["state"], "disconnected");
                        }
                        "shutdown" => {
                            send(&mut client, CONTROL, br#"{"type":"shutdown"}"#).await;
                        }
                        "eof" => client.stream.shutdown().await.unwrap(),
                        _ => unreachable!(),
                    }
                    if end == "eof" {
                        while let Some(Packet::Frame(header, _, _)) =
                            wire::read(&mut client.stream).await.unwrap()
                        {
                            assert_eq!(header.kind, Kind::Credit as u8);
                        }
                    } else if end == "shutdown" {
                        assert_eq!(client.frame().await.0.kind, Kind::Goodbye as u8);
                        client.stream.shutdown().await.unwrap();
                        assert_eq!(client.stream.read(&mut [0]).await.unwrap(), 0);
                    } else {
                        client.end().await;
                    }
                    task.await.unwrap().unwrap();
                    assert_eq!(std::fs::read_dir(client.spool.path()).unwrap().count(), 0);
                    assert_eq!(closed.load(Ordering::SeqCst), 1);
                    assert_eq!(
                        graceful_closes.load(Ordering::SeqCst),
                        usize::from(end != "server")
                    );
                }
            })
            .await
            .unwrap()
        });
    }

    #[test]
    fn verification_and_credentials_can_be_interrupted() {
        runtime().block_on(async {
            timeout(Duration::from_secs(3), async {
                for phase in [Phase::Verify, Phase::Tls, Phase::Credssp, Phase::Finalize] {
                    let (client, worker) = tokio::io::duplex(4096);
                    let mut client = Client::new(client);
                    let (reader, writer) = tokio::io::split(worker);
                    let verify_pause = phase == Phase::Verify;
                    let entered = Arc::new(Notify::new());
                    let closed = Arc::new(AtomicUsize::new(0));
                    let task = tokio::spawn(serve_halves(
                        reader,
                        writer,
                        "a".repeat(64),
                        FakeEngine {
                            stop_at: Some(phase),
                            entered: entered.clone(),
                            closed: closed.clone(),
                            ..Default::default()
                        },
                        client.worker_spool(),
                    ));
                    if verify_pause {
                        client.hello().await;
                        connect_command(&mut client).await;
                    } else {
                        login(&mut client).await;
                    }
                    entered.notified().await;
                    send(
                        &mut client,
                        CONTROL,
                        br#"{"type":"capture","format":"png"}"#,
                    )
                    .await;
                    assert_eq!(reply(&mut client).await["code"], "NOT_READY");
                    send(&mut client, CONTROL, br#"{"type":"disconnect"}"#).await;
                    assert_eq!(reply(&mut client).await["code"], "CANCELLED");
                    assert_eq!(reply(&mut client).await["state"], "disconnected");
                    client.end().await;
                    task.await.unwrap().unwrap();
                    assert_eq!(closed.load(Ordering::SeqCst), usize::from(!verify_pause));
                }
            })
            .await
            .unwrap()
        });
    }
    #[test]
    fn zero_credit_queues_the_terminal_and_goodbye_drains_after_refill() {
        runtime().block_on(async {
            timeout(Duration::from_secs(3), async {
                let (client, worker) = tokio::io::duplex(4096);
                let mut client = Client::new(client);
                let (reader, writer) = tokio::io::split(worker);
                let task = tokio::spawn(serve_halves(
                    reader,
                    writer,
                    "a".repeat(64),
                    FakeEngine::default(),
                    client.worker_spool(),
                ));
                client.hello_with_credit(wire::credit_payload(0, 0)).await;
                client
                    .wire(Kind::Request, 1, 0, json!({"operation":"status","args":{}}))
                    .await;
                client.wire(Kind::Ping, 0, 0, json!({"nonce":"42"})).await;
                let (header, payload) = client.frame().await;
                assert_eq!(header.kind, Kind::Pong as u8);
                assert_eq!(payload, json!({"nonce":"42"}));
                client.wire(Kind::Goodbye, 0, 0, json!({})).await;
                client
                    .wire(Kind::Credit, 0, 0, wire::credit_payload(1, 4096))
                    .await;
                let (header, payload) = client.frame().await;
                assert_eq!((header.kind, header.id), (Kind::Response as u8, 1));
                assert_eq!(payload, json!({"status":"OK","result":{"state":"idle"}}));
                assert_eq!(client.frame().await.0.kind, Kind::Goodbye as u8);
                client.stream.shutdown().await.unwrap();
                task.await.unwrap().unwrap();
            })
            .await
            .unwrap()
        });
    }

    #[test]
    fn cancellation_expiry_and_duplicate_requests_have_distinct_outcomes() {
        runtime().block_on(async {
            timeout(Duration::from_secs(3), async {
                let (client, worker) = tokio::io::duplex(4096);
                let mut client = Client::new(client);
                let (reader, writer) = tokio::io::split(worker);
                let entered = Arc::new(Notify::new());
                let task = tokio::spawn(serve_halves(
                    reader,
                    writer,
                    "a".repeat(64),
                    FakeEngine {
                        stop_at: Some(Phase::Verify),
                        entered: entered.clone(),
                        ..Default::default()
                    },
                    client.worker_spool(),
                ));
                client.hello().await;
                client.wire(Kind::Cancel, 1, 0, json!({})).await;
                client
                    .wire(
                        Kind::Request,
                        1,
                        wire::now(),
                        json!({"operation":"status","args":{}}),
                    )
                    .await;
                let (header, payload) = client.frame().await;
                assert_eq!(header.id, 1);
                assert_eq!(payload, json!({"status":"DEADLINE_EXCEEDED"}));
                client
                    .wire(
                        Kind::Request,
                        2,
                        0,
                        json!({"operation":"connect","args":{
                            "host":"192.0.2.1","port":3389,"certificateSha256":"a".repeat(64)
                        }}),
                    )
                    .await;
                entered.notified().await;
                client.wire(Kind::Cancel, 2, 0, json!({})).await;
                let (header, payload) = client.frame().await;
                assert_eq!(header.id, 2);
                assert_eq!(payload, json!({"status":"CANCELLED"}));
                client
                    .wire(Kind::Request, 3, 0, json!({"operation":"status","args":{}}))
                    .await;
                assert_eq!(client.frame().await.1["result"]["state"], "idle");
                client.wire(Kind::Goodbye, 0, 0, json!({})).await;
                assert_eq!(client.frame().await.0.kind, Kind::Goodbye as u8);
                client.stream.shutdown().await.unwrap();
                task.await.unwrap().unwrap();

                let (client, worker) = tokio::io::duplex(4096);
                let mut client = Client::new(client);
                let (reader, writer) = tokio::io::split(worker);
                let task = tokio::spawn(serve_halves(
                    reader,
                    writer,
                    "a".repeat(64),
                    FakeEngine::default(),
                    client.worker_spool(),
                ));
                client.hello().await;
                for _ in 0..2 {
                    client
                        .wire(Kind::Request, 1, 0, json!({"operation":"status","args":{}}))
                        .await;
                }
                let (header, payload) = client.frame().await;
                assert_eq!(header.id, 1);
                assert_eq!(payload["result"]["state"], "idle");
                let (header, payload) = client.frame().await;
                assert_eq!((header.kind, header.id), (Kind::Error as u8, 0));
                assert_eq!(
                    payload["code"],
                    worker_protocol::ErrorCode::DUPLICATE_REQUEST as u16
                );
                assert_eq!(client.frame().await.0.kind, Kind::Goodbye as u8);
                task.await.unwrap().unwrap();
            })
            .await
            .unwrap()
        });
    }

    #[test]
    fn failed_authentication_exits_instead_of_allowing_a_fresh_connect() {
        runtime().block_on(async {
            timeout(Duration::from_secs(3), async {
                let (client, worker) = tokio::io::duplex(4096);
                let mut client = Client::new(client);
                let (reader, writer) = tokio::io::split(worker);
                let task = tokio::spawn(serve_halves(
                    reader,
                    writer,
                    "a".repeat(64),
                    FakeEngine {
                        auth_failure: Some(ErrorCode::AuthFailed),
                        ..Default::default()
                    },
                    client.worker_spool(),
                ));
                login(&mut client).await;
                assert_eq!(reply(&mut client).await["code"], "AUTH_FAILED");
                client.end().await;
                task.await.unwrap().unwrap();
            })
            .await
            .unwrap();
        });
    }
}
