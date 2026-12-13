use super::*;
use std::{
    future::{Future, poll_fn},
    task::Poll,
    time::{SystemTime, UNIX_EPOCH},
};
use tokio::{
    io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt},
    net::UnixStream,
    sync::mpsc,
    time::timeout,
};

pub(crate) const MAX_FRAME_BYTES: usize = 16 * 1024 * 1024;
const MAX_REVISION: u64 = 1 << 53;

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
    async fn close(&mut self);
}

pub(crate) struct Frame<'a> {
    pub width: u16,
    pub height: u16,
    pub revision: u64,
    pub pixels: &'a [u8],
}

pub(crate) fn bump_revision(revision: &mut u64) -> Result<(), ErrorCode> {
    if *revision >= MAX_REVISION {
        return Err(ErrorCode::ConnectFailed);
    }
    *revision += 1;
    Ok(())
}

enum Message {
    Control(Command),
    Secret(Zeroizing<Vec<u8>>),
    Invalid(ErrorCode),
}

async fn read_message(reader: &mut (impl AsyncRead + Unpin)) -> io::Result<Option<Message>> {
    let mut length = [0; 4];
    if reader.read(&mut length[..1]).await? == 0 {
        return Ok(None);
    }
    reader.read_exact(&mut length[1..]).await?;
    let size = u32::from_be_bytes(length) as usize;
    let invalid = |code| Ok(Some(Message::Invalid(code)));
    if !(2..=1 + MAX_CONTROL_BYTES).contains(&size) {
        return invalid(ErrorCode::BadFrame);
    }
    let kind = reader.read_u8().await?;
    match kind {
        SECRET if size + 4 <= MAX_SECRET_BYTES => {
            let mut payload = Zeroizing::new(vec![0; size - 1]);
            if reader.read_exact(&mut payload).await.is_err() {
                return invalid(ErrorCode::BadFrame);
            }
            Ok(Some(Message::Secret(payload)))
        }

        CONTROL => {
            let mut payload = Zeroizing::new([0; MAX_CONTROL_BYTES]);
            let payload = &mut payload[..size - 1];
            reader.read_exact(payload).await?;
            Ok(Some(match serde_json::from_slice::<Command>(payload) {
                Ok(command) => Message::Control(command),
                Err(_) => Message::Invalid(ErrorCode::BadControl),
            }))
        }
        _ => invalid(ErrorCode::BadFrame),
    }
}

struct Control<W> {
    rx: mpsc::Receiver<Message>,
    writer: W,
}

async fn write_packet(
    writer: &mut (impl AsyncWrite + Unpin),
    kind: u8,
    bytes: &[u8],
) -> io::Result<()> {
    writer.write_u32((bytes.len() + 1) as u32).await?;
    writer.write_u8(kind).await?;
    writer.write_all(bytes).await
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
    async fn reply(&mut self, reply: Reply) -> io::Result<()> {
        let bytes = serde_json::to_vec(&reply)?;
        timeout(
            connect::STEP_TIMEOUT,
            write_packet(&mut self.writer, CONTROL, &bytes),
        )
        .await?
    }

    async fn error(&mut self, code: ErrorCode) -> io::Result<()> {
        self.reply(Reply::Error { code }).await
    }

    async fn status(&mut self, state: WorkerState) -> io::Result<()> {
        self.reply(Reply::Status { state }).await
    }

    async fn capture(&mut self, frame: Option<Frame<'_>>) -> io::Result<()> {
        let Some(frame) = frame else {
            return self.error(ErrorCode::NotReady).await;
        };
        if frame.pixels.len() >= MAX_FRAME_BYTES {
            return self.error(ErrorCode::BadFrame).await;
        }
        self.reply(Reply::Frame {
            width: frame.width,
            height: frame.height,
            format: "rgba",
            captured_at: timestamp()?,
            bytes: frame.pixels.len(),
            revision: frame.revision,
        })
        .await?;
        // The session loop owns the image exclusively until the binary frame has been sent.
        timeout(
            connect::STEP_TIMEOUT,
            write_packet(&mut self.writer, 2, frame.pixels),
        )
        .await?
    }

    async fn ordinary(&mut self, command: Command, state: WorkerState) -> io::Result<()> {
        match command {
            Command::Status {} => self.status(state).await,
            Command::Capture { .. } => self.capture(None).await,
            Command::Resize { .. } if valid_input(&command) => {
                self.error(ErrorCode::NotImplemented).await
            }
            Command::InputPointer { .. } | Command::InputKey { .. } | Command::InputText { .. }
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
                })
                .await
            }
            _ => self.error(ErrorCode::BadControl).await,
        }
    }

    async fn pending<T>(
        &mut self,
        state: WorkerState,
        operation: impl Future<Output = Result<T, ErrorCode>>,
    ) -> io::Result<Pending<T>> {
        let mut operation = std::pin::pin!(operation);
        loop {
            match race(self.rx.recv(), operation.as_mut()).await {
                Race::Right(result) => return Ok(Pending::Settled(result)),
                Race::Left(None) => return Ok(Pending::Eof),
                Race::Left(Some(Message::Invalid(code))) => return Ok(Pending::Stop(code)),
                Race::Left(Some(Message::Secret(_))) => {
                    return Ok(Pending::Stop(ErrorCode::BadFrame));
                }
                Race::Left(Some(Message::Control(
                    Command::Disconnect {} | Command::Shutdown {},
                ))) => {
                    return Ok(Pending::Stop(engine::classify(engine::Failure::Cancelled)));
                }
                Race::Left(Some(Message::Control(command))) => {
                    self.ordinary(command, state).await?
                }
            }
        }
    }
}

enum Pending<T> {
    Settled(Result<T, ErrorCode>),
    Stop(ErrorCode),
    Eof,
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

async fn active(
    control: &mut Control<impl AsyncWrite + Unpin>,
    mut session: impl Session,
) -> io::Result<()> {
    control.status(WorkerState::Active).await?;
    loop {
        match race(control.rx.recv(), session.read()).await {
            Race::Left(None) => {
                session.close().await;
                return Ok(());
            }
            Race::Left(Some(Message::Invalid(code))) => {
                session.close().await;
                return control.error(code).await;
            }
            Race::Left(Some(Message::Secret(_))) => {
                session.close().await;
                return control.error(ErrorCode::BadFrame).await;
            }
            Race::Left(Some(Message::Control(Command::Disconnect {} | Command::Shutdown {}))) => {
                session.close().await;
                drop(session);
                return control.status(WorkerState::Disconnected).await;
            }
            Race::Left(Some(Message::Control(Command::Capture { .. }))) => {
                control.capture(session.frame()).await?;
            }
            Race::Left(Some(Message::Control(command))) => {
                control.ordinary(command, WorkerState::Active).await?
            }
            Race::Right(packet) => {
                let outcome = match packet {
                    Ok(packet) => session.process(packet).await,
                    Err(code) => Err(code),
                };
                if let Err(code) = outcome {
                    drop(session);
                    return control.error(code).await;
                }
            }
        }
    }
}

async fn dispatch(
    mut control: Control<impl AsyncWrite + Unpin>,
    build_sha256: String,
    engine: impl Engine,
) -> io::Result<()> {
    control
        .reply(Reply::Hello {
            version: VERSION,
            build_sha256,
        })
        .await?;
    let mut target = None;
    let mut state = WorkerState::Idle;
    while let Some(message) = control.rx.recv().await {
        match message {
            Message::Invalid(code) => return control.error(code).await,
            Message::Secret(payload) => {
                let Some(target) = target.take() else {
                    return control.error(ErrorCode::BadFrame).await;
                };
                let Some(secret) = Secret::parse(&payload) else {
                    return control.error(ErrorCode::BadFrame).await;
                };
                drop(payload);
                control.status(WorkerState::Authenticating).await?;
                // Every path from here returns. Dependency-owned credential copies die with this process.
                return match control
                    .pending(WorkerState::Authenticating, engine.connect(target, secret))
                    .await?
                {
                    Pending::Settled(Ok(session)) => active(&mut control, session).await,
                    Pending::Settled(Err(code)) | Pending::Stop(code) => control.error(code).await,
                    Pending::Eof => Ok(()),
                };
            }
            Message::Control(Command::Connect {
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
                    .pending(WorkerState::Idle, engine.verify(&candidate))
                    .await?
                {
                    Pending::Settled(Ok(())) => {
                        target = Some(candidate);
                        state = WorkerState::AuthRequired;
                        control.status(state).await?;
                    }
                    Pending::Settled(Err(code)) => {
                        state = WorkerState::Disconnected;
                        control.error(code).await?;
                    }
                    Pending::Stop(code) => return control.error(code).await,
                    Pending::Eof => return Ok(()),
                }
            }
            Message::Control(Command::Disconnect {}) => {
                target = None;
                state = WorkerState::Disconnected;
                control.status(state).await?;
            }
            Message::Control(Command::Shutdown {}) => return Ok(()),
            Message::Control(command) => control.ordinary(command, state).await?,
        }
    }
    Ok(())
}

pub(crate) async fn serve(
    stream: UnixStream,
    build_sha256: String,
    engine: impl Engine,
) -> io::Result<()> {
    let (reader, writer) = stream.into_split();
    serve_halves(reader, writer, build_sha256, engine).await
}

pub(crate) async fn serve_halves(
    mut reader: impl AsyncRead + Unpin + Send + 'static,
    writer: impl AsyncWrite + Unpin,
    build_sha256: String,
    engine: impl Engine,
) -> io::Result<()> {
    let (tx, rx) = mpsc::channel(2);
    let reader_task = tokio::spawn(async move {
        while let Ok(Some(message)) = read_message(&mut reader).await {
            let terminal = matches!(
                message,
                Message::Invalid(_) | Message::Control(Command::Shutdown {})
            );
            if tx.send(message).await.is_err() || terminal {
                break;
            }
        }
    });
    let result = dispatch(Control { rx, writer }, build_sha256, engine).await;
    reader_task.abort();
    let _ = reader_task.await;
    result
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;
    use std::time::Duration;
    use std::sync::{
        Arc,
        atomic::{AtomicUsize, Ordering},
    };
    use tokio::sync::{Mutex, Notify};

    #[test]
    fn secret_wire_container_has_no_formatter() {
        crate::tests::assert_no_formatter!(Message, std::fmt::Debug);
        crate::tests::assert_no_formatter!(Message, std::fmt::Display);
    }

    #[derive(Default)]
    pub(crate) struct FakeEngine {
        pub verify_failure: bool,
        pub stop_at: Option<Phase>,
        pub entered: Arc<Notify>,
        pub auth_failure: Option<ErrorCode>,
        pub graceful_closes: Arc<AtomicUsize>,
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
                revision: 1,
                oversized: None,
                _attempt: attempt,
                graceful_closes: self.graceful_closes.clone(),
            })
        }
    }

    pub(crate) enum FakePacket {
        Pixel(u8),
        Oversized,
        End,
    }

    pub(crate) struct FakeSession {
        actions: mpsc::Receiver<FakePacket>,
        pixel: [u8; 4],
        revision: u64,
        oversized: Option<Vec<u8>>,
        _attempt: Attempt,
        graceful_closes: Arc<AtomicUsize>,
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
                FakePacket::Pixel(value) => self.pixel.fill(value),
                FakePacket::Oversized => self.oversized = Some(vec![0; MAX_FRAME_BYTES]),
                FakePacket::End => return Err(ErrorCode::DisconnectedByServer),
            }
            bump_revision(&mut self.revision)
        }
        fn frame(&self) -> Option<Frame<'_>> {
            Some(Frame {
                width: 1,
                height: 1,
                revision: self.revision,
                pixels: self.oversized.as_deref().unwrap_or(&self.pixel),
            })
        }
        async fn close(&mut self) {
            self.graceful_closes.fetch_add(1, Ordering::SeqCst);
        }
    }

    fn runtime() -> tokio::runtime::Runtime {
        tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .unwrap()
    }

    async fn receive(stream: &mut tokio::io::DuplexStream) -> (u8, Vec<u8>) {
        let length = stream.read_u32().await.unwrap();
        let kind = stream.read_u8().await.unwrap();
        let mut bytes = vec![0; length as usize - 1];
        stream.read_exact(&mut bytes).await.unwrap();
        (kind, bytes)
    }

    async fn reply(stream: &mut tokio::io::DuplexStream) -> serde_json::Value {
        let (kind, bytes) = receive(stream).await;
        assert_eq!(kind, CONTROL);
        serde_json::from_slice(&bytes).unwrap()
    }

    async fn send(stream: &mut tokio::io::DuplexStream, kind: u8, bytes: &[u8]) {
        stream.write_u32((bytes.len() + 1) as u32).await.unwrap();
        stream.write_u8(kind).await.unwrap();
        stream.write_all(bytes).await.unwrap();
    }

    async fn connect_command(client: &mut tokio::io::DuplexStream) {
        send(client, CONTROL, br#"{"type":"connect","host":"192.0.2.1","port":3389,"certificateSha256":"aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"}"#).await;
    }

    async fn login(client: &mut tokio::io::DuplexStream) {
        assert_eq!(reply(client).await["type"], "hello");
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
    fn active_capture_and_both_terminal_paths_retire_the_worker() {
        runtime().block_on(async {
            timeout(Duration::from_secs(3), async {
                for end in ["disconnect", "server", "shutdown", "eof"] {
                    let (mut client, worker) = tokio::io::duplex(4096);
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
                        assert_eq!(meta["type"], "frame");
                        assert_eq!(meta["width"], 1);
                        assert_eq!(meta["height"], 1);
                        assert_eq!(meta["format"], "rgba");
                        assert_eq!(meta["bytes"], 4);
                        assert_eq!(meta["revision"], revision);
                        assert_eq!(meta["capturedAt"].as_str().unwrap().len(), 24);
                        assert_eq!(receive(&mut client).await, (2, vec![value; 4]));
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
                            assert_eq!(reply(&mut client).await["code"], "DISCONNECTED_BY_SERVER");
                        }
                        "disconnect" => {
                            send(&mut client, CONTROL, br#"{"type":"disconnect"}"#).await;
                            assert_eq!(reply(&mut client).await["state"], "disconnected");
                        }
                        "shutdown" => {
                            send(&mut client, CONTROL, br#"{"type":"shutdown"}"#).await;
                            assert_eq!(reply(&mut client).await["state"], "disconnected");
                        }
                        "eof" => client.shutdown().await.unwrap(),
                        _ => unreachable!(),
                    }
                    assert_eq!(client.read(&mut [0]).await.unwrap(), 0);
                    task.await.unwrap().unwrap();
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
                    let (mut client, worker) = tokio::io::duplex(4096);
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
                    ));
                    if verify_pause {
                        assert_eq!(reply(&mut client).await["type"], "hello");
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
                    assert_eq!(client.read(&mut [0]).await.unwrap(), 0);
                    task.await.unwrap().unwrap();
                    assert_eq!(closed.load(Ordering::SeqCst), usize::from(!verify_pause));
                }
            })
            .await
            .unwrap()
        });
    }
    #[test]
    fn failed_authentication_exits_instead_of_allowing_a_fresh_connect() {
        runtime().block_on(async {
            timeout(Duration::from_secs(3), async {
                let (mut client, worker) = tokio::io::duplex(4096);
                let (reader, writer) = tokio::io::split(worker);
                let task = tokio::spawn(serve_halves(
                    reader,
                    writer,
                    "a".repeat(64),
                    FakeEngine {
                        auth_failure: Some(ErrorCode::AuthFailed),
                        ..Default::default()
                    },
                ));
                login(&mut client).await;
                assert_eq!(reply(&mut client).await["code"], "AUTH_FAILED");
                assert_eq!(client.read(&mut [0]).await.unwrap(), 0);
                task.await.unwrap().unwrap();
            })
            .await
            .unwrap();
        });
    }
}
