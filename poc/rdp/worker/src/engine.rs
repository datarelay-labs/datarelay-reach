//! The only RDP engine. Credential-bearing dependency types stay behind this module.
use std::{
    error::Error,
    future::Future,
    io,
    net::{IpAddr, SocketAddr},
    pin::Pin,
    time::Duration,
};

use ironrdp::{
    connector::{
        AudioPlaybackMode, BitmapConfig, ClientConnector, ClientConnectorState, Config,
        ConnectionResult, ConnectorError, ConnectorErrorKind, ConnectorResult, Credentials,
        DesktopSize, Sequence, ServerName,
        connection_activation::{
            ConnectionActivationFactory, ConnectionActivationSequence, ConnectionActivationState,
        },
        credssp::{CredsspAuth, CredsspSequence},
        sspi::{credssp::NStatusCode, generator::NetworkRequest},
    },
    core::WriteBuf,
    displaycontrol::client::DisplayControlClient,
    dvc::DrdynvcClient,
    graphics::image_processing::PixelFormat,
    input::Database,
    pdu::{
        self, gcc,
        input::fast_path::FastPathInputEvent,
        nego::SecurityProtocol,
        rdp::capability_sets::{BitmapCodecs, MajorPlatformType, RailSupportLevel},
    },
    session::{
        ActiveStage, ActiveStageBuilder, ActiveStageOutput, DrawingOrdersConfig,
        encode_fastpath_input, image::DecodedImage,
    },
};
use ironrdp_tokio::{
    Framed, FramedRead, FramedWrite, NetworkClient, StreamWrapper, TokioFramed, TokioStream,
    bytes::{Bytes, BytesMut},
};
use tokio::{io::AsyncWriteExt, net::TcpStream, time::timeout};
use x509_cert::der::Encode;
use zeroize::Zeroize;

use crate::{
    Command, ErrorCode, Secret,
    connect::{self, STEP_TIMEOUT},
    worker::{Engine, Frame, Session, Target, bump_revision},
};

const FINALIZE_TIMEOUT: Duration = Duration::from_secs(30);
const SHUTDOWN_TIMEOUT: Duration = Duration::from_millis(500);
const TOO_MANY_SESSIONS: NStatusCode = NStatusCode(0xc000_00ce);
const ACCOUNT_EXPIRED: NStatusCode = NStatusCode(0xc000_0193);

pub(crate) enum Failure {
    Connect,
    Timeout,
    Protocol,
    Pin,
    Credssp(Option<NStatusCode>),
    RemoteDesktopDenied,
    ServerEnd,
    Cancelled,
}

/// Map only typed failures. Generic server denials may hide a session limit, and generic
/// NTLM errors may hide an account restriction. Neither exposes a reliable discriminator.
pub(crate) fn classify(failure: Failure) -> ErrorCode {
    match failure {
        Failure::Connect => ErrorCode::ConnectFailed,
        Failure::Timeout => ErrorCode::ConnectTimeout,
        Failure::Protocol => ErrorCode::ProtocolRejected,
        Failure::Pin => ErrorCode::CertificateMismatch,
        Failure::Credssp(Some(TOO_MANY_SESSIONS)) => ErrorCode::SessionLimit,
        // Reported by the server itself; each says who must act, so they are told apart from a wrong password.
        Failure::Credssp(Some(NStatusCode::ACCOUNT_LOCKED_OUT)) => ErrorCode::AccountLocked,
        Failure::Credssp(Some(NStatusCode::ACCOUNT_DISABLED)) => ErrorCode::AccountDisabled,
        Failure::Credssp(Some(
            NStatusCode::PASSWORD_EXPIRED | NStatusCode::PASSWORD_MUST_CHANGE,
        )) => ErrorCode::PasswordExpired,
        Failure::RemoteDesktopDenied
        | Failure::Credssp(Some(
            NStatusCode::ACCOUNT_RESTRICTION
            | NStatusCode::INVALID_LOGON_HOURS
            | NStatusCode::INVALID_WORKSTATION
            | NStatusCode::LOGON_NOT_GRANTED
            | NStatusCode::LOGON_TYPE_NOT_GRANTED
            | NStatusCode::CTX_LOGON_DISABLED
            | ACCOUNT_EXPIRED,
        )) => ErrorCode::AccountRestricted,
        Failure::Credssp(_) => ErrorCode::AuthFailed,
        Failure::ServerEnd => ErrorCode::DisconnectedByServer,
        Failure::Cancelled => ErrorCode::Cancelled,
    }
}

fn connector_failure(error: ConnectorError, negotiating: bool) -> ErrorCode {
    if error
        .source()
        .and_then(|source| source.downcast_ref::<io::Error>())
        .is_some_and(|error| error.kind() == io::ErrorKind::TimedOut)
    {
        return classify(Failure::Timeout);
    }
    classify(match error.kind() {
        ConnectorErrorKind::Credssp(error) => Failure::Credssp(error.nstatus),
        ConnectorErrorKind::AccessDenied => Failure::RemoteDesktopDenied,
        ConnectorErrorKind::Negotiation(_) => Failure::Protocol,
        _ if negotiating => Failure::Protocol,
        _ => Failure::Connect,
    })
}

struct OfflineNtlm;

impl NetworkClient for OfflineNtlm {
    async fn send(&mut self, _: &NetworkRequest) -> ConnectorResult<Vec<u8>> {
        Err(ConnectorError::new(
            "network authentication is disabled",
            ConnectorErrorKind::General,
        ))
    }
}

#[allow(deprecated)] // This pinned Config also requires the legacy audio field.
fn config() -> Config {
    Config {
        desktop_size: DesktopSize {
            width: 1920,
            height: 1080,
        },
        monitor_layout: None,
        desktop_scale_factor: 0,
        desktop_physical_size: None,
        desktop_orientation: None,
        device_scale_factor: None,
        monitor_extended_layout: None,
        relative_mouse_input: false,
        enable_tls: true,
        enable_credssp: true,
        enable_standard_rdp_security: false,
        credentials: Credentials::UsernamePassword {
            username: String::new(),
            password: String::new(),
        },
        domain: None,
        client_build: 0,
        client_name: "reach-rdp".into(),
        keyboard_type: gcc::KeyboardType::IBM_ENHANCED,
        keyboard_subtype: 0,
        keyboard_functional_keys_count: 12,
        keyboard_layout: 0x0409,
        connection_type: gcc::ConnectionType::Lan,
        ime_file_name: String::new(),
        bitmap: Some(BitmapConfig {
            lossy_compression: false,
            color_depth: 32,
            codecs: BitmapCodecs(Vec::new()),
            drawing_orders: true,
        }),
        dig_product_id: String::new(),
        client_dir: String::new(),
        alternate_shell: String::new(),
        work_dir: String::new(),
        remote_application_mode: false,
        rail_support_level: RailSupportLevel::empty(),
        platform: MajorPlatformType::UNIX,
        hardware_id: None,
        request_data: None,
        autologon: false,
        enable_audio_playback: false,
        enable_audio_capture: false,
        audio_playback_mode: Some(AudioPlaybackMode::Disabled),
        performance_flags: ironrdp::pdu::rdp::client_info::PerformanceFlags::empty(),
        license_cache: None,
        timezone_info: Default::default(),
        compression_type: None,
        enable_server_pointer: false,
        pointer_software_rendering: false,
        multitransport_flags: None,
        support_dyn_vc_gfx_protocol: false,
        rdp_version: gcc::RdpVersion::V5_PLUS,
    }
}

struct Connector(ClientConnector);

impl Connector {
    fn install(&mut self, secret: &mut Secret) {
        self.0.config.credentials = Credentials::UsernamePassword {
            username: std::mem::take(&mut *secret._username),
            password: std::mem::take(&mut *secret._password),
        };
        if !secret._domain.is_empty() {
            self.0.config.domain = Some(std::mem::take(&mut *secret._domain));
        }
    }
}

impl Drop for Connector {
    fn drop(&mut self) {
        if let Credentials::UsernamePassword { username, password } = &mut self.0.config.credentials
        {
            username.zeroize();
            password.zeroize();
        }
        self.0.config.domain.zeroize();
    }
}

fn with_pinned_secret<T>(
    leaf: &[u8],
    pin: &str,
    secret: &mut Secret,
    on_match: impl FnOnce(&mut Secret) -> T,
) -> Result<T, ErrorCode> {
    if !connect::digest_equal(&connect::sha256_hex(leaf), pin) {
        secret._username.zeroize();
        secret._password.zeroize();
        secret._domain.zeroize();
        return Err(classify(Failure::Pin));
    }
    Ok(on_match(secret))
}

type Tls = ironrdp_tls::TlsStream<TcpStream>;

// The outer CredSSP/finalization deadline bounds the whole exchange. This wrapper also bounds
// each individual transport operation while allowing an idle active session to await traffic.
struct HandshakeStream(TokioStream<Tls>);

impl StreamWrapper for HandshakeStream {
    type InnerStream = Tls;
    fn from_inner(stream: Tls) -> Self {
        Self(TokioStream::from_inner(stream))
    }
    fn into_inner(self) -> Tls {
        self.0.into_inner()
    }
    fn get_inner(&self) -> &Tls {
        self.0.get_inner()
    }
    fn get_inner_mut(&mut self) -> &mut Tls {
        self.0.get_inner_mut()
    }
}

impl FramedRead for HandshakeStream {
    type ReadFut<'a> = Pin<Box<dyn Future<Output = io::Result<usize>> + 'a>>;
    fn read<'a>(&'a mut self, buf: &'a mut BytesMut) -> Self::ReadFut<'a> {
        Box::pin(async {
            timeout(STEP_TIMEOUT, self.0.read(buf))
                .await
                .map_err(|_| io::Error::from(io::ErrorKind::TimedOut))?
        })
    }
}

impl FramedWrite for HandshakeStream {
    type WriteAllFut<'a> = Pin<Box<dyn Future<Output = io::Result<()>> + 'a>>;
    fn write_all<'a>(&'a mut self, buf: &'a [u8]) -> Self::WriteAllFut<'a> {
        Box::pin(async {
            timeout(STEP_TIMEOUT, self.0.write_all(buf))
                .await
                .map_err(|_| io::Error::from(io::ErrorKind::TimedOut))?
        })
    }
}

pub(crate) struct IronRdp;

impl Engine for IronRdp {
    type Active = Desktop;

    async fn verify(&self, target: &Target) -> Result<(), ErrorCode> {
        connect::verify_endpoint(&target.host, target.port, &target.pin)
            .await
            .map_err(Into::into)
    }

    async fn connect(&self, target: Target, mut secret: Secret) -> Result<Desktop, ErrorCode> {
        let address: IpAddr = target
            .host
            .parse()
            .map_err(|_| ErrorCode::AddressRequired)?;
        let tcp = timeout(
            STEP_TIMEOUT,
            TcpStream::connect(SocketAddr::new(address, target.port)),
        )
        .await
        .map_err(|_| classify(Failure::Timeout))?
        .map_err(|_| classify(Failure::Connect))?;
        connect::notice_silence(&tcp);
        let local = tcp.local_addr().map_err(|_| classify(Failure::Connect))?;
        let mut connector = Connector(
            ClientConnector::new(config(), local).with_static_channel(
                DrdynvcClient::new()
                    .with_dynamic_channel(DisplayControlClient::new(|_| Ok(Vec::new()))),
            ),
        );
        // No username cookie or other credential can appear in the cleartext X.224 request.
        let mut framed = TokioFramed::new(tcp);
        let upgrade = timeout(
            STEP_TIMEOUT,
            ironrdp_tokio::connect_begin(&mut framed, &mut connector.0),
        )
        .await
        .map_err(|_| classify(Failure::Timeout))?
        .map_err(|error| connector_failure(error, true))?;
        let ClientConnectorState::EnhancedSecurityUpgrade { selected_protocol } = connector.0.state
        else {
            return Err(classify(Failure::Protocol));
        };
        if !matches!(
            selected_protocol,
            SecurityProtocol::HYBRID | SecurityProtocol::HYBRID_EX
        ) {
            return Err(classify(Failure::Protocol));
        }
        let (tcp, leftover) = framed.into_inner();
        if !leftover.is_empty() {
            return Err(classify(Failure::Protocol));
        }

        let (tls, certificate) =
            connect::pinned_tls(tcp, &target.host, &target.pin, STEP_TIMEOUT).await?;
        let leaf = certificate.to_der().map_err(|_| classify(Failure::Pin))?;
        let key = ironrdp_tls::extract_tls_server_public_key(&certificate)
            .ok_or_else(|| classify(Failure::Pin))?
            .to_vec();
        with_pinned_secret(&leaf, &target.pin, &mut secret, |secret| {
            connector.install(secret)
        })?;
        drop(secret);

        ironrdp_tokio::mark_as_upgraded(upgrade, &mut connector.0);
        let mut framed = Framed::<HandshakeStream>::new(tls);
        let result = timeout(
            FINALIZE_TIMEOUT,
            finalize(&mut connector, &mut framed, target.host.into(), key),
        )
        .await
        .map_err(|_| classify(Failure::Timeout))??;
        drop(connector);
        let (tls, leftover) = framed.into_inner();

        let activation = ConnectionActivationFactory::new(
            config(),
            result.io_channel_id,
            result.user_channel_id,
        );
        let mut stage = ActiveStageBuilder {
            static_channels: result.static_channels,
            io_channel_id: result.io_channel_id,
            user_channel_id: result.user_channel_id,
            message_channel_id: result.message_channel_id,
            share_id: result.share_id,
            compression_type: result.compression_type,
            enable_server_pointer: false,
            pointer_software_rendering: false,
        }
        .build();
        stage.set_window_support_level(result.window_support_level);
        stage.set_drawing_orders(
            result
                .drawing_orders_color_depth
                .map(|color_depth| DrawingOrdersConfig { color_depth }),
        );
        Ok(Desktop {
            wire: TokioFramed::new_with_leftover(tls, leftover),
            stage,
            activation,
            reactivation: None,
            reactivation_deadline: None,
            image: new_image(result.desktop_size)?,
            revision: 1,
            painted: false,
            damage: None,
            damage_history: Default::default(),
            input: Database::new(),
            deferred_releases: Vec::new(),
            last_resize: None,
            mark: "active",
        })
    }
}

// The pinned convenience finalizer consumes the connector. Drive the same sequence with a
// borrowed connector so our guard keeps ownership of the credential allocations on cancellation.
async fn finalize(
    connector: &mut Connector,
    framed: &mut Framed<HandshakeStream>,
    server: ServerName,
    key: Vec<u8>,
) -> Result<ConnectionResult, ErrorCode> {
    let mut buf = WriteBuf::new();
    let (sequence, request) =
        CredsspSequence::init_for_connector(&connector.0, server, key, CredsspAuth::Ntlm)
            .map_err(|error| connector_failure(error, false))?;
    let sequence = ironrdp_tokio::perform_credssp_with_context(
        framed,
        &mut OfflineNtlm,
        &mut buf,
        sequence,
        request,
    )
    .await
    .map_err(|error| connector_failure(error, false))?;
    connector
        .0
        .complete_credssp(sequence)
        .map_err(|error| connector_failure(error, false))?;
    // CredSSP has already delegated the credentials. Keep only the identity used by licensing.
    if let Credentials::UsernamePassword { password, .. } = &mut connector.0.config.credentials {
        password.zeroize();
    }
    loop {
        if connector.0.should_perform_multitransport() {
            return Err(classify(Failure::Protocol));
        }
        ironrdp_tokio::single_sequence_step(framed, &mut connector.0, &mut buf)
            .await
            .map_err(|error| connector_failure(error, false))?;
        if let Some(outcome) = connector.0.state.take_outcome() {
            return outcome
                .into_connected()
                .map_err(|error| connector_failure(error, false));
        }
    }
}

fn new_image(size: DesktopSize) -> Result<DecodedImage, ErrorCode> {
    if !(1..=3840).contains(&size.width) || !(1..=2160).contains(&size.height) {
        return Err(classify(Failure::Protocol));
    }
    Ok(DecodedImage::new(
        PixelFormat::RgbA32,
        size.width,
        size.height,
    ))
}

pub(crate) struct Desktop {
    wire: TokioFramed<Tls>,
    stage: ActiveStage,
    activation: ConnectionActivationFactory,
    reactivation: Option<ConnectionActivationSequence>,
    reactivation_deadline: Option<tokio::time::Instant>,
    image: DecodedImage,
    revision: u64,
    /// Whether the server has sent anything of the picture since the desktop has its size. Until then the image is empty, or the one
    /// of before, and neither is what the desktop shows.
    painted: bool,
    damage: Option<[u16; 4]>,
    damage_history: std::collections::VecDeque<(u64, [u16; 4])>,
    input: Database,
    deferred_releases: Vec<FastPathInputEvent>,
    last_resize: Option<tokio::time::Instant>,
    /// What the session was doing when it last started a step that can fail, as a fixed word. Read only to say where a
    /// session that ended with a failure was; it never changes what the session does.
    mark: &'static str,
}

pub(crate) enum Packet {
    Active(pdu::Action, BytesMut),
    Reactivation(Bytes),
}

impl Desktop {
    async fn write_input(&mut self, events: &[FastPathInputEvent]) -> Result<(), ErrorCode> {
        for bytes in encode_fastpath_input(events).map_err(|_| ErrorCode::BadControl)? {
            self.write(&bytes).await?;
        }
        Ok(())
    }

    async fn write(&mut self, bytes: &[u8]) -> Result<(), ErrorCode> {
        timeout(STEP_TIMEOUT, self.wire.write_all(bytes))
            .await
            .map_err(|_| classify(Failure::Timeout))?
            .map_err(|_| classify(Failure::Connect))?;
        ACTIVE_BYTES.fetch_add(bytes.len() as u64, std::sync::atomic::Ordering::Relaxed);
        Ok(())
    }

    async fn reactivate(&mut self, pdu: Bytes) -> Result<(), ErrorCode> {
        self.mark = "reactivation_step";
        let Some(sequence) = &mut self.reactivation else {
            return Err(classify(Failure::Protocol));
        };
        let mut buf = WriteBuf::new();
        let stepped = if pdu.is_empty() {
            sequence.step_no_input(&mut buf)
        } else {
            sequence.step(&pdu, self.wire.last_read_at(), &mut buf)
        };
        let written = stepped.map_err(|error| connector_failure(error, false))?;
        match sequence.connection_activation_state() {
            ConnectionActivationState::Finalized {
                desktop_size,
                share_id,
                static_channel_chunk_size,
                window_support_level,
                drawing_orders_color_depth,
                ..
            } => {
                self.mark = "reactivation_stage";
                if !self.stage.reactivate(
                    sequence.io_channel_id(),
                    sequence.user_channel_id(),
                    share_id,
                    false,
                    false,
                    static_channel_chunk_size,
                ) {
                    return Err(classify(Failure::Protocol));
                }
                self.stage.set_window_support_level(window_support_level);
                self.stage.set_drawing_orders(
                    drawing_orders_color_depth
                        .map(|color_depth| DrawingOrdersConfig { color_depth }),
                );
                if (self.image.width(), self.image.height())
                    != (desktop_size.width, desktop_size.height)
                {
                    self.mark = "reactivation_image";
                    self.image = new_image(desktop_size)?;
                }
                bump_revision(&mut self.revision)?;
                self.painted = false;
                self.damage = None;
                self.damage_history.clear();
                self.reactivation = None;
                self.reactivation_deadline = None;
            }
            ConnectionActivationState::Redirected { .. } => {
                return Err(classify(Failure::ServerEnd));
            }
            _ => self.reactivation_deadline = Some(tokio::time::Instant::now() + STEP_TIMEOUT),
        }
        if written.size().is_some() {
            self.mark = "reactivation_write";
            self.write(buf.filled()).await?;
        }
        if self.reactivation.is_none() && !self.deferred_releases.is_empty() {
            let releases = std::mem::take(&mut self.deferred_releases);
            self.write_input(&releases).await?;
        }
        Ok(())
    }
}

impl Session for Desktop {
    type Packet = Packet;

    fn failure_stage(&self) -> Option<&'static str> {
        Some(self.mark)
    }

    async fn read(&mut self) -> Result<Packet, ErrorCode> {
        self.mark = if self.reactivation.is_some() {
            "reactivation_read"
        } else {
            "active_read"
        };
        if let Some(sequence) = &self.reactivation {
            let finalizing = matches!(
                sequence.connection_activation_state(),
                ConnectionActivationState::ConnectionFinalization { .. }
            );
            let Some(hint) = sequence.next_pdu_hint() else {
                return match reactivation_without_hint(finalizing) {
                    // The sequence is in a state where it sends its next PDU and waits for nothing: its step takes no
                    // input (IronRDP's own driver does the same with `step_no_input`). An empty packet says so.
                    ReactivationTurn::Send => Ok(Packet::Reactivation(Bytes::new())),
                    ReactivationTurn::Stuck => {
                        self.mark = "reactivation_no_hint";
                        Err(classify(Failure::Protocol))
                    }
                };
            };
            let read = self.wire.read_by_hint(hint);
            let Some(deadline) = self.reactivation_deadline else {
                self.mark = "reactivation_no_deadline";
                return Err(classify(Failure::Protocol));
            };
            let bytes = match tokio::time::timeout_at(deadline, read).await {
                Err(_) => return Err(classify(Failure::Timeout)),
                Ok(Ok(bytes)) => bytes,
                Ok(Err(error)) => {
                    // Where the read failed, in fixed words: which part of the sequence, what kind of failure, and what
                    // kind of frame was next on the wire (its first byte says only which framing it uses).
                    self.mark = reactivation_read_stage(
                        finalizing,
                        &error,
                        self.wire.peek().first().copied(),
                    );
                    return Err(active_read_failure(error));
                }
            };
            return Ok(Packet::Reactivation(bytes));
        }
        self.wire
            .read_pdu()
            .await
            .map(|(action, bytes)| Packet::Active(action, bytes))
            .map_err(active_read_failure)
    }

    async fn process(&mut self, packet: Packet) -> Result<(), ErrorCode> {
        let (action, bytes) = match packet {
            Packet::Reactivation(bytes) => return self.reactivate(bytes).await,
            Packet::Active(action, bytes) => (action, bytes),
        };
        ACTIVE_BYTES.fetch_add(bytes.len() as u64, std::sync::atomic::Ordering::Relaxed);
        self.mark = "update_process";
        let outputs = self
            .stage
            .process(&mut self.image, action, &bytes, self.wire.last_read_at())
            .map_err(|_| classify(Failure::Protocol))?;
        self.mark = "update_apply";
        let mut damage: Option<[u16; 4]> = None;
        for output in outputs {
            match output {
                ActiveStageOutput::ResponseFrame(bytes) => self.write(&bytes).await?,
                ActiveStageOutput::GraphicsUpdate(rect) => {
                    let [left, top, right, bottom] =
                        damage.unwrap_or([rect.left, rect.top, rect.right, rect.bottom]);
                    damage = Some([
                        left.min(rect.left),
                        top.min(rect.top),
                        right.max(rect.right),
                        bottom.max(rect.bottom),
                    ]);
                }
                ActiveStageOutput::DeactivateAll => {
                    self.reactivation = Some(self.activation.create());
                    self.reactivation_deadline = Some(tokio::time::Instant::now() + STEP_TIMEOUT);
                }
                ActiveStageOutput::Terminate(_) | ActiveStageOutput::ServerRedirection(_) => {
                    return Err(classify(Failure::ServerEnd));
                }
                _ => {}
            }
        }
        if let Some([left, top, right, bottom]) = damage {
            let right = right.min(self.image.width().saturating_sub(1));
            let bottom = bottom.min(self.image.height().saturating_sub(1));
            if left <= right && top <= bottom {
                bump_revision(&mut self.revision)?;
                self.painted = true;
                let bounds = [left, top, right - left + 1, bottom - top + 1];
                self.damage = Some(bounds);
                if self.damage_history.len() == 64 {
                    self.damage_history.pop_front();
                }
                self.damage_history.push_back((self.revision, bounds));
            }
        }
        // Pointer updates and transient damage rectangles are not retained.
        self.stage.take_damage_regions();
        Ok(())
    }

    async fn input(&mut self, command: &Command) -> Result<(), ErrorCode> {
        let operations = crate::input::operations(command, &self.input);
        let events = self.input.apply(operations);
        self.write_input(&events).await
    }

    async fn release_input(&mut self) -> Result<(), ErrorCode> {
        let events = self.input.release_all();
        if self.reactivation.is_some() {
            self.deferred_releases.extend(events);
            return Ok(());
        }
        self.write_input(&events).await
    }

    async fn resize(&mut self, width: u32, height: u32) -> Result<(), ErrorCode> {
        if self.reactivation.is_some()
            || self
                .last_resize
                .is_some_and(|last| last.elapsed() < Duration::from_secs(1))
        {
            return Err(ErrorCode::NotReady);
        }
        let bytes = self
            .stage
            .encode_resize(width, height, None, None)
            .ok_or(ErrorCode::NotReady)?
            .map_err(|_| ErrorCode::BadControl)?;
        self.last_resize = Some(tokio::time::Instant::now());
        self.write(&bytes).await
    }

    fn damage_since(&self, revision: u64) -> Option<[u16; 4]> {
        let first = self.damage_history.front()?.0;
        if revision < first.saturating_sub(1) {
            return None;
        }
        self.damage_history
            .iter()
            .filter(|(id, _)| *id > revision)
            .map(|(_, bounds)| *bounds)
            .reduce(|[x, y, w, h], [a, b, c, d]| {
                let left = x.min(a);
                let top = y.min(b);
                [
                    left,
                    top,
                    (x + w).max(a + c) - left,
                    (y + h).max(b + d) - top,
                ]
            })
    }

    fn frame(&self) -> Option<Frame<'_>> {
        if self.reactivation.is_some() || !self.painted {
            return None;
        }
        Some(Frame {
            width: self.image.width(),
            height: self.image.height(),
            revision: self.revision,
            pixels: self.image.data(),
            damage: self
                .damage
                .unwrap_or([0, 0, self.image.width(), self.image.height()]),
        })
    }

    async fn close(&mut self) {
        let _ = timeout(SHUTDOWN_TIMEOUT, async {
            let _ = self.release_input().await;
            if let Ok(outputs) = self.stage.graceful_shutdown() {
                for output in outputs {
                    if let ActiveStageOutput::ResponseFrame(bytes) = output {
                        let _ = self.wire.write_all(&bytes).await;
                    }
                }
            }
            let (tls, _) = self.wire.get_inner_mut();
            let _ = tls.shutdown().await;
        })
        .await;
    }
}

/// What the reactivation sequence does when it has no PDU shape to wait for.
#[derive(Debug, PartialEq, Eq)]
enum ReactivationTurn {
    /// It is in a "send" state of the connection finalization: its next step makes a PDU from no input.
    Send,
    /// It is in no state that can go on (consumed, finalized, redirected): a defect, not something to wait for.
    Stuck,
}

fn reactivation_without_hint(finalizing: bool) -> ReactivationTurn {
    if finalizing {
        ReactivationTurn::Send
    } else {
        ReactivationTurn::Stuck
    }
}

/// The words that say where a read of the reactivation sequence failed (see `Session::failure_stage`).
fn reactivation_read_stage(finalizing: bool, error: &io::Error, first: Option<u8>) -> &'static str {
    let source = error.get_ref();
    let decode = source.is_some_and(|source| source.is::<ironrdp::core::DecodeError>());
    let pdu = source.is_some_and(|source| source.is::<pdu::PduError>());
    // The framing of the next frame: an X.224 frame starts with 3, a fast-path frame with a zero action.
    let frame = match first {
        Some(3) => 0,
        Some(byte) if byte & 3 == 0 => 1,
        Some(_) => 2,
        None => 3,
    };
    const STAGES: [[&str; 8]; 2] = [
        [
            "reactivation_read_caps_decode_x224",
            "reactivation_read_caps_decode_fastpath",
            "reactivation_read_caps_decode_other",
            "reactivation_read_caps_decode_empty",
            "reactivation_read_caps_pdu",
            "reactivation_read_caps_invalid_data",
            "reactivation_read_caps_eof",
            "reactivation_read_caps_io",
        ],
        [
            "reactivation_read_final_decode_x224",
            "reactivation_read_final_decode_fastpath",
            "reactivation_read_final_decode_other",
            "reactivation_read_final_decode_empty",
            "reactivation_read_final_pdu",
            "reactivation_read_final_invalid_data",
            "reactivation_read_final_eof",
            "reactivation_read_final_io",
        ],
    ];
    let column = if decode {
        frame
    } else if pdu {
        4
    } else {
        match error.kind() {
            io::ErrorKind::InvalidData => 5,
            io::ErrorKind::UnexpectedEof => 6,
            _ => 7,
        }
    };
    STAGES[usize::from(finalizing)][column]
}

fn active_read_failure(error: io::Error) -> ErrorCode {
    // A frame the server sent that cannot be read (its header does not decode, a PDU is malformed) is a protocol
    // violation, whichever of IronRDP's two error types says so; the length of a frame is found with a decoder that
    // reports `DecodeError`, the PDUs themselves with `PduError`.
    if error.get_ref().is_some_and(|source| {
        source.is::<pdu::PduError>() || source.is::<ironrdp::core::DecodeError>()
    }) {
        return classify(Failure::Protocol);
    }
    classify(match error.kind() {
        io::ErrorKind::UnexpectedEof
        | io::ErrorKind::ConnectionReset
        | io::ErrorKind::ConnectionAborted => Failure::ServerEnd,
        io::ErrorKind::InvalidData => Failure::Protocol,
        _ => Failure::ServerEnd,
    })
}

// One active desktop per process. Count active protocol payload, excluding credentials and TLS overhead.
pub(crate) static ACTIVE_BYTES: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_reactivation_in_a_send_state_steps_without_input_until_it_waits_for_the_server() {
        use ironrdp::connector::{ConnectionFinalizationSequence, Sequence as _};
        let mut sequence = ConnectionFinalizationSequence::new(1003, 1004, 66_538);
        let mut buf = ironrdp::core::WriteBuf::new();
        let mut sent = 0;
        // Synchronize, Control Cooperate, Request Control and Font List are all sent with no PDU read in between.
        while sequence.next_pdu_hint().is_none() {
            assert!(sent < 8, "the sequence never came to wait for the server");
            buf.clear();
            let written = sequence
                .step_no_input(&mut buf)
                .expect("a send state steps");
            assert!(written.size().is_some());
            sent += 1;
        }
        assert_eq!(sent, 4);
        // That is what the engine does when the sequence is finalizing and has no hint; any other state is stuck.
        assert_eq!(reactivation_without_hint(true), ReactivationTurn::Send);
        assert_eq!(reactivation_without_hint(false), ReactivationTurn::Stuck);
    }

    #[test]
    fn a_failed_reactivation_read_says_where_in_the_sequence_and_what_framing_was_next() {
        let decode = |kind| {
            io::Error::other(ironrdp::core::DecodeError::new(
                "x",
                ironrdp::core::DecodeErrorKind::Other { description: kind },
            ))
        };
        assert_eq!(
            reactivation_read_stage(false, &decode("d"), Some(3)),
            "reactivation_read_caps_decode_x224"
        );
        assert_eq!(
            reactivation_read_stage(true, &decode("d"), Some(0x01)),
            "reactivation_read_final_decode_other"
        );
        assert_eq!(
            reactivation_read_stage(true, &decode("d"), Some(0x00)),
            "reactivation_read_final_decode_fastpath"
        );
        assert_eq!(
            reactivation_read_stage(true, &decode("d"), None),
            "reactivation_read_final_decode_empty"
        );
        let pdu = io::Error::other(pdu::PduError::new(
            "x",
            pdu::PduErrorKind::Other { description: "d" },
        ));
        assert_eq!(
            reactivation_read_stage(false, &pdu, Some(3)),
            "reactivation_read_caps_pdu"
        );
        assert_eq!(
            reactivation_read_stage(false, &io::ErrorKind::InvalidData.into(), Some(3)),
            "reactivation_read_caps_invalid_data"
        );
        assert_eq!(
            reactivation_read_stage(false, &io::ErrorKind::UnexpectedEof.into(), None),
            "reactivation_read_caps_eof"
        );
        assert_eq!(
            reactivation_read_stage(false, &io::ErrorKind::BrokenPipe.into(), Some(3)),
            "reactivation_read_caps_io"
        );
    }

    #[test]
    fn credential_bearing_connector_guard_has_no_formatter() {
        crate::tests::assert_no_formatter!(Connector, std::fmt::Debug);
        crate::tests::assert_no_formatter!(Connector, std::fmt::Display);
    }

    #[test]
    fn pin_mismatch_never_calls_the_credential_sink_and_wipes_the_secret() {
        let mut secret = Secret::parse(
            br#"{"username":"user-marker","password":"password-marker","domain":"domain-marker"}"#,
        )
        .unwrap();
        struct FakeTransport {
            leaf: &'static [u8],
            sent: Vec<u8>,
        }
        let mut peer = FakeTransport {
            leaf: b"presented leaf",
            sent: Vec::new(),
        };
        let result = with_pinned_secret(
            peer.leaf,
            &connect::sha256_hex(b"expected leaf"),
            &mut secret,
            |_| peer.sent.extend_from_slice(b"CredSSP"),
        );
        assert_eq!(result, Err(ErrorCode::CertificateMismatch));
        assert!(peer.sent.is_empty());
        assert!(
            secret._username.is_empty() && secret._password.is_empty() && secret._domain.is_empty()
        );

        let mut secret = Secret::parse(br#"{"username":"u","password":"p","domain":"d"}"#).unwrap();
        with_pinned_secret(
            peer.leaf,
            &connect::sha256_hex(peer.leaf),
            &mut secret,
            |_| {
                peer.sent.extend_from_slice(b"CredSSP");
            },
        )
        .unwrap();
        assert_eq!(peer.sent, b"CredSSP");
    }

    #[test]
    fn a_frame_that_cannot_be_read_is_a_protocol_violation_and_a_closed_connection_is_the_servers_end()
     {
        let decode = io::Error::other(ironrdp::core::DecodeError::new(
            "x",
            ironrdp::core::DecodeErrorKind::Other { description: "d" },
        ));
        let pdu = io::Error::other(pdu::PduError::new(
            "x",
            pdu::PduErrorKind::Other { description: "d" },
        ));
        assert_eq!(active_read_failure(decode), ErrorCode::ProtocolRejected);
        assert_eq!(active_read_failure(pdu), ErrorCode::ProtocolRejected);
        assert_eq!(
            active_read_failure(io::ErrorKind::InvalidData.into()),
            ErrorCode::ProtocolRejected
        );
        for kind in [
            io::ErrorKind::UnexpectedEof,
            io::ErrorKind::ConnectionReset,
            io::ErrorKind::BrokenPipe,
        ] {
            assert_eq!(
                active_read_failure(kind.into()),
                ErrorCode::DisconnectedByServer
            );
        }
    }

    #[test]
    fn failure_codes_depend_only_on_typed_discriminators() {
        use Failure::*;
        for (input, expected) in [
            (Connect, ErrorCode::ConnectFailed),
            (Timeout, ErrorCode::ConnectTimeout),
            (Protocol, ErrorCode::ProtocolRejected),
            (Pin, ErrorCode::CertificateMismatch),
            (Credssp(None), ErrorCode::AuthFailed),
            (
                Credssp(Some(NStatusCode::NO_SUCH_USER)),
                ErrorCode::AuthFailed,
            ),
            (
                Credssp(Some(NStatusCode::WRONG_PASSWORD)),
                ErrorCode::AuthFailed,
            ),
            (RemoteDesktopDenied, ErrorCode::AccountRestricted),
            (Credssp(Some(TOO_MANY_SESSIONS)), ErrorCode::SessionLimit),
            (ServerEnd, ErrorCode::DisconnectedByServer),
            (Cancelled, ErrorCode::Cancelled),
        ] {
            assert_eq!(classify(input), expected);
        }
        for (status, expected) in [
            (NStatusCode::ACCOUNT_DISABLED, ErrorCode::AccountDisabled),
            (NStatusCode::ACCOUNT_LOCKED_OUT, ErrorCode::AccountLocked),
            (NStatusCode::PASSWORD_EXPIRED, ErrorCode::PasswordExpired),
            (
                NStatusCode::PASSWORD_MUST_CHANGE,
                ErrorCode::PasswordExpired,
            ),
        ] {
            assert_eq!(classify(Credssp(Some(status))), expected);
        }
        for status in [
            NStatusCode::ACCOUNT_RESTRICTION,
            NStatusCode::INVALID_LOGON_HOURS,
            NStatusCode::INVALID_WORKSTATION,
            NStatusCode::LOGON_TYPE_NOT_GRANTED,
            ACCOUNT_EXPIRED,
        ] {
            assert_eq!(
                classify(Credssp(Some(status))),
                ErrorCode::AccountRestricted
            );
        }

        let denied = ConnectorError::new("private marker", ConnectorErrorKind::AccessDenied);
        assert_eq!(
            connector_failure(denied, false),
            ErrorCode::AccountRestricted
        );
        let generic = ConnectorError::new(
            "private marker",
            ConnectorErrorKind::Reason("server text".into()),
        );
        assert_eq!(connector_failure(generic, false), ErrorCode::ConnectFailed);
        let timed_out = ConnectorError::new("step", ConnectorErrorKind::Custom)
            .with_source(io::Error::from(io::ErrorKind::TimedOut));
        assert_eq!(
            connector_failure(timed_out, false),
            ErrorCode::ConnectTimeout
        );
    }
}
