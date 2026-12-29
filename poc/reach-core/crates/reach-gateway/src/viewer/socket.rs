use axum::body::Bytes;
use reach_sync::Mutex;
use serde_json::{json, Value};
use std::{
    collections::HashMap,
    io,
    path::Path,
    sync::{
        atomic::{AtomicU32, AtomicU64, Ordering},
        Arc, Weak,
    },
    time::Duration,
};
use tokio::{
    io::{AsyncRead, AsyncReadExt, AsyncWriteExt},
    net::UnixStream,
    sync::{mpsc, oneshot, watch, Semaphore},
};

const LIMIT: usize = 5 * 1024 * 1024;
/// How many calls wait for the browser at once, and how many places are kept for those that end what is under way.
const CALLS: usize = 32;
const LEAVING: usize = 4;
/// How long the browser has for an answer. A page that is still loading answers sooner, with that.
#[cfg(not(test))]
const ANSWER: Duration = Duration::from_secs(30);
#[cfg(test)]
const ANSWER: Duration = Duration::from_millis(150);
/// So many calls in a row without an answer, and the browser is not one that will answer.
const SILENT: u32 = 3;
const CALL: u8 = 1;
const REPLY: u8 = 2;
const FRAME: u8 = 3;
const STOPPED: u8 = 4;
const ENDED: u8 = 5;
const WROTE: u8 = 6;

#[derive(Clone)]
pub struct Frame {
    pub width: u16,
    pub height: u16,
    pub jpeg: Bytes,
}

pub struct ViewerStream {
    pub metadata: Value,
    pub offered: Arc<AtomicU64>,
    pub frames: watch::Receiver<Option<Frame>>,
}

#[derive(Clone)]
pub struct SocketDriver {
    shared: Arc<Shared>,
}

struct Shared {
    commands: mpsc::Sender<(u8, u32, Vec<u8>)>,
    permits: Semaphore,
    leaving: Semaphore,
    /// Calls in a row that got no answer in time.
    silent: AtomicU32,
    stream_operation: tokio::sync::Mutex<()>,
    live: watch::Sender<bool>,
    state: Mutex<State>,
}

#[derive(Default)]
struct State {
    next: u32,
    waiting: HashMap<u32, oneshot::Sender<Value>>,
    frames: Option<FrameChannel>,
    issue: Value,
}

struct FrameChannel {
    tx: watch::Sender<Option<Frame>>,
    offered: Arc<AtomicU64>,
}

impl Shared {
    fn finish(&self) {
        let mut state = self.state.lock().unwrap();
        self.live.send_replace(false);
        state.waiting.clear();
        state.frames.take();
    }
}

struct Pending<'a>(&'a Shared, u32);
impl Drop for Pending<'_> {
    fn drop(&mut self) {
        self.0.state.lock().unwrap().waiting.remove(&self.1);
    }
}

impl SocketDriver {
    pub async fn connect(path: impl AsRef<Path>) -> io::Result<Self> {
        Ok(Self::from_socket(UnixStream::connect(path).await?))
    }

    fn from_socket(socket: UnixStream) -> Self {
        let (commands, mut queue) = mpsc::channel::<(u8, u32, Vec<u8>)>(32);
        let (live, mut lifetime) = watch::channel(true);
        let shared = Arc::new(Shared {
            commands,
            permits: Semaphore::new(CALLS),
            leaving: Semaphore::new(LEAVING),
            silent: AtomicU32::new(0),
            stream_operation: tokio::sync::Mutex::new(()),
            live,
            state: Mutex::new(State::default()),
        });
        let weak = Arc::downgrade(&shared);
        let (mut reader, mut writer) = socket.into_split();
        tokio::spawn(async move {
            tokio::select! {
                _ = read_messages(&mut reader, &weak) => {}
                _ = lifetime.changed() => {}
                _ = async {
                    while let Some((kind, id, data)) = queue.recv().await {
                        let mut header = [kind; 9];
                        header[1..5].copy_from_slice(&id.to_be_bytes());
                        header[5..].copy_from_slice(&(data.len() as u32).to_be_bytes());
                        writer.write_all(&header).await?;
                        writer.write_all(&data).await?;
                    }
                    Ok::<_, io::Error>(())
                } => {}
            }
            if let Some(shared) = weak.upgrade() {
                shared.finish();
            }
        });
        Self { shared }
    }

    pub fn live(&self) -> bool {
        *self.shared.live.borrow()
    }

    pub fn lifetime(&self) -> watch::Receiver<bool> {
        self.shared.live.subscribe()
    }

    pub fn disconnect(&self) {
        self.shared.finish();
    }

    /// Asks the browser something. `Null` when no answer came: the connection ended, or the time for it was over. What was asked
    /// may still have been done then. Giving control back and ending do not wait behind the rest.
    async fn call(&self, method: &str, args: Value) -> Value {
        match tokio::time::timeout(ANSWER, self.ask(method, args)).await {
            Ok(answer) => {
                self.shared.silent.store(0, Ordering::Release);
                answer
            }
            Err(_) => {
                if self.shared.silent.fetch_add(1, Ordering::AcqRel) + 1 >= SILENT {
                    // The worker ends the person's lease when its connection goes, whatever hangs in it.
                    self.disconnect();
                }
                Value::Null
            }
        }
    }

    async fn ask(&self, method: &str, args: Value) -> Value {
        let line = if matches!(method, "giveBack" | "cancel" | "end" | "stopStream") {
            &self.shared.leaving
        } else {
            &self.shared.permits
        };
        let _permit = line.acquire().await.expect("semaphore is never closed");
        let payload = json!({"method":method,"args":args})
            .to_string()
            .into_bytes();
        if payload.len() > LIMIT {
            return Value::Null;
        }
        let (id, reply) = {
            let mut state = self.shared.state.lock().unwrap();
            if !self.live() {
                return Value::Null;
            }
            let Some(id) = state.next.checked_add(1) else {
                drop(state);
                self.disconnect();
                return Value::Null;
            };
            state.next = id;
            let (send, receive) = oneshot::channel();
            state.waiting.insert(id, send);
            (id, receive)
        };
        let _pending = Pending(&self.shared, id);
        if self
            .shared
            .commands
            .send((CALL, id, payload))
            .await
            .is_err()
        {
            return Value::Null;
        }
        reply.await.unwrap_or_default()
    }

    async fn status(&self, method: &str, args: Value) -> u16 {
        status(&self.call(method, args).await)
    }

    pub async fn readiness(&self, options: Value) -> bool {
        let ready = self.call("readiness", json!([options])).await == true;
        if !ready {
            let issue = self.call("loadIssue", json!([])).await;
            self.shared.state.lock().unwrap().issue = issue;
        }
        ready
    }

    pub fn load_issue(&self) -> Value {
        self.shared.state.lock().unwrap().issue.clone()
    }

    pub async fn tabs(&self) -> Value {
        self.call("tabs", json!([])).await
    }

    pub async fn open_stream(&self) -> Result<ViewerStream, u16> {
        let _operation = self.shared.stream_operation.lock().await;
        let (tx, frames) = watch::channel(None);
        let offered = Arc::new(AtomicU64::new(0));
        {
            let mut state = self.shared.state.lock().unwrap();
            if state.frames.is_some() {
                return Err(409);
            }
            state.frames = Some(FrameChannel {
                tx,
                offered: offered.clone(),
            });
        }
        let mut reservation = StreamReservation {
            driver: self,
            armed: true,
        };
        let metadata = self.call("openStream", json!([])).await;
        let code = status(&metadata["status"]);
        reservation.armed = false;
        if code != 200 {
            self.shared.state.lock().unwrap().frames.take();
            return Err(code);
        }
        Ok(ViewerStream {
            metadata,
            frames,
            offered,
        })
    }

    pub async fn wrote(&self, count: u32) {
        let data = json!({"count":count}).to_string().into_bytes();
        let _ = self.shared.commands.send((WROTE, 0, data)).await;
    }

    pub async fn stop_stream(&self) {
        let _operation = self.shared.stream_operation.lock().await;
        self.call("stopStream", json!([])).await;
    }

    pub(super) async fn stop_current(&self, frames: &watch::Receiver<Option<Frame>>) {
        let _operation = self.shared.stream_operation.lock().await;
        if self.is_current(frames) {
            self.call("stopStream", json!([])).await;
        }
    }

    pub(super) async fn wrote_current(&self, frames: &watch::Receiver<Option<Frame>>, count: u32) {
        let _operation = self.shared.stream_operation.lock().await;
        if self.is_current(frames) {
            self.wrote(count).await;
        }
    }

    fn is_current(&self, frames: &watch::Receiver<Option<Frame>>) -> bool {
        self.shared
            .state
            .lock()
            .unwrap()
            .frames
            .as_ref()
            .is_some_and(|current| current.tx.subscribe().same_channel(frames))
    }

    pub async fn paint(&self, input: Value) -> u16 {
        self.status("paint", json!([input])).await
    }

    pub async fn switch_tab(&self, input: Value) -> u16 {
        self.status("switchTab", json!([input])).await
    }

    pub async fn viewport(&self, input: Value) -> u16 {
        self.status("viewport", json!([input])).await
    }

    pub async fn input(&self, body: Value, acknowledged: Option<&str>) -> Value {
        let answer = self.call("input", json!([body, acknowledged])).await;
        if answer.is_null() {
            json!({"status":502})
        } else {
            answer
        }
    }

    pub async fn give_back(&self) -> u16 {
        self.status("giveBack", json!([])).await
    }

    pub async fn cancel(&self) -> u16 {
        self.status("cancel", json!([])).await
    }

    pub async fn end(&self) -> bool {
        let ended = self.call("end", json!([])).await == true;
        self.disconnect();
        ended
    }
}

struct StreamReservation<'a> {
    driver: &'a SocketDriver,
    armed: bool,
}
impl Drop for StreamReservation<'_> {
    fn drop(&mut self) {
        if self.armed {
            self.driver.disconnect();
        }
    }
}

pub(super) fn status(value: &Value) -> u16 {
    value
        .as_u64()
        .and_then(|code| u16::try_from(code).ok())
        .filter(|code| (100..600).contains(code))
        .unwrap_or(502)
}

async fn read_messages(
    reader: &mut (impl AsyncRead + Unpin),
    weak: &Weak<Shared>,
) -> io::Result<()> {
    loop {
        let mut header = [0; 9];
        reader.read_exact(&mut header).await?;
        let kind = header[0];
        let id = u32::from_be_bytes(header[1..5].try_into().unwrap());
        let length = u32::from_be_bytes(header[5..].try_into().unwrap()) as usize;
        if length > LIMIT || !matches!(kind, REPLY | FRAME | STOPPED | ENDED) {
            return Err(io::ErrorKind::InvalidData.into());
        }
        let mut body = vec![0; length];
        reader.read_exact(&mut body).await?;
        let Some(shared) = weak.upgrade() else {
            return Ok(());
        };
        let mut state = shared.state.lock().unwrap();
        match kind {
            REPLY => {
                if let Some(reply) = state.waiting.remove(&id) {
                    let value: Value =
                        serde_json::from_slice(&body).map_err(|_| io::ErrorKind::InvalidData)?;
                    let _ = reply.send(value.get("value").cloned().unwrap_or_default());
                }
            }
            FRAME if length >= 6 => {
                if let Some(send) = &state.frames {
                    let width = u16::from_be_bytes([body[0], body[1]]);
                    let height = u16::from_be_bytes([body[2], body[3]]);
                    send.offered.fetch_add(1, Ordering::Relaxed);
                    send.tx.send_replace(Some(Frame {
                        width,
                        height,
                        jpeg: Bytes::from(body).slice(4..),
                    }));
                }
            }
            STOPPED => {
                state.frames.take();
            }
            ENDED => return Ok(()),
            _ => {}
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn a_browser_that_does_not_answer_holds_nobody_up_and_is_let_go() {
        let (near, far) = UnixStream::pair().unwrap();
        let driver = SocketDriver::from_socket(near);
        // As many as may wait do, and none gets an answer.
        let waiting: Vec<_> = (0..CALLS)
            .map(|_| {
                let driver = driver.clone();
                tokio::spawn(async move { driver.input(json!({}), None).await })
            })
            .collect();
        let started = std::time::Instant::now();
        tokio::time::sleep(ANSWER / 5).await;
        // One who leaves is heard at once: the far side has their call although the line is full.
        let leaving = {
            let driver = driver.clone();
            tokio::spawn(async move { driver.give_back().await })
        };
        let mut read = vec![0; 1 << 16];
        let mut seen = String::new();
        let mut far = far;
        while !seen.contains("giveBack") {
            let n = far.read(&mut read).await.unwrap();
            seen.push_str(&String::from_utf8_lossy(&read[..n]));
        }
        assert!(started.elapsed() < ANSWER);
        for call in waiting {
            assert_eq!(call.await.unwrap()["status"], 502);
        }
        assert_eq!(leaving.await.unwrap(), 502);
        assert!(started.elapsed() < ANSWER * 4);
        assert!(!driver.live(), "it is not asked for ever");
    }

    #[tokio::test]
    async fn refuses_unknown_types_and_oversized_messages_from_header() {
        for (kind, length) in [(0xff, 0), (FRAME, LIMIT + 1), (REPLY, LIMIT + 1)] {
            let (mut sender, mut receiver) = tokio::io::duplex(9);
            let mut header = [0; 9];
            header[0] = kind;
            header[5..].copy_from_slice(&(length as u32).to_be_bytes());
            sender.write_all(&header).await.unwrap();
            let error = read_messages(&mut receiver, &Weak::new())
                .await
                .unwrap_err();
            assert_eq!(error.kind(), io::ErrorKind::InvalidData);
        }
    }
}
