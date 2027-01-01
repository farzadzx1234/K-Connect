use std::net::SocketAddr;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering};
use std::time::{Duration, Instant};

use aws_lc_rs::rand::SystemRandom;
use aws_lc_rs::signature::{ECDSA_P256_SHA256_ASN1_SIGNING, EcdsaKeyPair, KeyPair as _};
use kconnect_proto::{
    ChannelId, FrameKind, RelayEnvelope, ServerSignalingMsg, WireFrame, decode_frame,
    encode_frame, parse_header,
};
use quinn::crypto::rustls::{QuicClientConfig, QuicServerConfig};
use rustls::client::danger::{HandshakeSignatureValid, ServerCertVerified, ServerCertVerifier};
use rustls::crypto::{WebPkiSupportedAlgorithms, aws_lc_rs as rustls_aws_lc_rs, verify_tls13_signature};
use rustls::pki_types::{CertificateDer, PrivateKeyDer, PrivatePkcs8KeyDer, ServerName, UnixTime};
use rustls::{DigitallySignedStruct, Error as TlsError, SignatureScheme};
use tokio::io::AsyncWriteExt;
use tokio::net::TcpStream;
use tokio::sync::{Mutex, Notify, mpsc};
use tokio::task::JoinSet;
use tokio_rustls::client::TlsStream;

use crate::error::CoreError;
use crate::tls::{extract_spki_der, read_wire_frame};

/// Active transport path selected for a session.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TransportKind {
    LanDirect,
    WanP2pQuic,
    BlindRelay,
}

/// Transport-agnostic session frame link carrying Layer-2 `SessionHandshake` and `SessionEncrypted` frames.
#[derive(Clone)]
pub enum SessionTransport {
    LanDirect(Arc<LanDirectLink>),
    WanP2pQuic(Arc<QuicP2pLink>),
    BlindRelay(Arc<BlindRelayLink>),
}

impl SessionTransport {
    #[must_use]
    pub fn kind(&self) -> TransportKind {
        match self {
            Self::LanDirect(_) => TransportKind::LanDirect,
            Self::WanP2pQuic(_) => TransportKind::WanP2pQuic,
            Self::BlindRelay(_) => TransportKind::BlindRelay,
        }
    }

    pub async fn send_frame(
        &self,
        kind: FrameKind,
        payload: &[u8],
        channel_hint: Option<ChannelId>,
    ) -> Result<(), CoreError> {
        match self {
            Self::LanDirect(link) => link.send_frame(kind, payload).await,
            Self::WanP2pQuic(link) => link.send_frame(kind, payload, channel_hint).await,
            Self::BlindRelay(link) => link.send_frame_on_channel(kind, payload, channel_hint).await,
        }
    }

    pub async fn recv_frame(&self) -> Result<WireFrame, CoreError> {
        match self {
            Self::LanDirect(link) => link.recv_frame().await,
            Self::WanP2pQuic(link) => link.recv_frame().await,
            Self::BlindRelay(link) => link.recv_frame().await,
        }
    }

    /// Number of video frames currently queued or awaiting transport backpressure.
    #[must_use]
    pub fn video_queue_pressure(&self) -> usize {
        match self {
            Self::LanDirect(_) => 0,
            Self::WanP2pQuic(link) => link.video_queue_pressure(),
            Self::BlindRelay(link) => link.video_queue_pressure(),
        }
    }
}

/// Direct LAN TCP link carrying Layer-2 Hybrid PQC frames.
pub struct LanDirectLink {
    reader: Mutex<tokio::net::tcp::OwnedReadHalf>,
    writer: Mutex<tokio::net::tcp::OwnedWriteHalf>,
}

impl LanDirectLink {
    pub fn from_tcp(stream: TcpStream) -> Result<Self, CoreError> {
        let _ = stream.set_nodelay(true);
        let (rx, tx) = stream.into_split();
        Ok(Self {
            reader: Mutex::new(rx),
            writer: Mutex::new(tx),
        })
    }

    pub async fn connect(addr: SocketAddr, timeout: Duration) -> Result<Self, CoreError> {
        let stream = tokio::time::timeout(timeout, TcpStream::connect(addr))
            .await
            .map_err(|_| CoreError::Timeout("LAN direct connect timed out"))??;
        Self::from_tcp(stream)
    }

    pub async fn send_frame(&self, kind: FrameKind, payload: &[u8]) -> Result<(), CoreError> {
        let bytes = encode_frame(kind, payload)?;
        let mut w = self.writer.lock().await;
        w.write_all(&bytes).await?;
        w.flush().await?;
        Ok(())
    }

    pub async fn recv_frame(&self) -> Result<WireFrame, CoreError> {
        let mut r = self.reader.lock().await;
        read_wire_frame(&mut *r).await
    }
}

pub const BLIND_RELAY_PRIORITY_CAP: usize = 128;
pub const BLIND_RELAY_VIDEO_CAP: usize = 2;
const BLIND_RELAY_COALESCE_MAX_FRAMES: usize = 16;
const BLIND_RELAY_COALESCE_MAX_BYTES: usize = 128 * 1024;
const VIDEO_SEND_STALL_THRESHOLD_MS: u64 = 25;

/// Blind relay link tunneling Layer-2 frames inside Layer-1 `RelayEnvelope` over PQ-TLS,
/// separating priority lanes (`Control`, `Input`, `Audio`, etc.) from bounded `Video` frames
/// to eliminate head-of-line blocking and bufferbloat.
pub struct BlindRelayLink {
    session_id: [u8; 16],
    priority_tx: mpsc::Sender<Vec<u8>>,
    video_tx: mpsc::Sender<Vec<u8>>,
    created_at: Instant,
    video_writing: Arc<AtomicBool>,
    video_write_started_ms: Arc<AtomicU64>,
    rx_in: Mutex<mpsc::Receiver<WireFrame>>,
}

async fn dispatch_relay_inbound(
    frame: WireFrame,
    session_id: [u8; 16],
    in_tx: &mpsc::Sender<WireFrame>,
    signaling_tx: &Option<mpsc::Sender<ServerSignalingMsg>>,
) -> bool {
    match frame.kind {
        FrameKind::RelayEnvelope => {
            if let Ok(env) = RelayEnvelope::decode(&frame.payload)
                && env.session_id == session_id
                && let Ok((inner, consumed)) = decode_frame(&env.opaque_ciphertext)
                && consumed == env.opaque_ciphertext.len()
                && in_tx.send(inner).await.is_err()
            {
                return false;
            }
        }
        FrameKind::ServerSignaling => {
            if let Some(sig_tx) = signaling_tx
                && let Ok(msg) = ServerSignalingMsg::decode(&frame.payload)
            {
                let _ = sig_tx.try_send(msg);
            }
        }
        _ => {}
    }
    true
}

impl BlindRelayLink {
    /// Wrap an established Layer-1 PQ-TLS stream into a `BlindRelayLink`.
    ///
    /// Incoming `ServerSignaling` messages received during the session are forwarded to `signaling_tx`
    /// if provided, while `RelayEnvelope` payloads for `session_id` are decoded as `WireFrame`s.
    pub fn spawn_on_tls(
        session_id: [u8; 16],
        tls_stream: TlsStream<TcpStream>,
        signaling_tx: Option<mpsc::Sender<ServerSignalingMsg>>,
    ) -> Self {
        Self::spawn_on_tls_with_initial_frame(session_id, tls_stream, None, signaling_tx)
    }

    /// Wrap an established Layer-1 PQ-TLS stream into a `BlindRelayLink`, processing an already-read
    /// `initial_frame` (e.g., when racing `accept()` against `read_wire_frame` on Responder) before
    /// reading further frames from the stream.
    pub fn spawn_on_tls_with_initial_frame(
        session_id: [u8; 16],
        tls_stream: TlsStream<TcpStream>,
        initial_frame: Option<WireFrame>,
        signaling_tx: Option<mpsc::Sender<ServerSignalingMsg>>,
    ) -> Self {
        let (mut tls_rx, mut tls_tx) = tokio::io::split(tls_stream);
        let (priority_tx, mut priority_rx) = mpsc::channel::<Vec<u8>>(BLIND_RELAY_PRIORITY_CAP);
        let (video_tx, mut video_rx) = mpsc::channel::<Vec<u8>>(BLIND_RELAY_VIDEO_CAP);
        let (in_tx, in_rx) = mpsc::channel::<WireFrame>(256);
        let created_at = Instant::now();
        let video_writing = Arc::new(AtomicBool::new(false));
        let video_write_started_ms = Arc::new(AtomicU64::new(0));
        let writer_video_writing = Arc::clone(&video_writing);
        let writer_video_started_ms = Arc::clone(&video_write_started_ms);

        tokio::spawn(async move {
            loop {
                let (first, has_video) = tokio::select! {
                    biased;
                    maybe_prio = priority_rx.recv() => match maybe_prio {
                        Some(frame) => (frame, false),
                        None => break,
                    },
                    maybe_vid = video_rx.recv() => match maybe_vid {
                        Some(frame) => (frame, true),
                        None => break,
                    },
                };
                if has_video {
                    let now_ms = created_at
                        .elapsed()
                        .as_millis()
                        .clamp(1, u64::MAX as u128) as u64;
                    writer_video_started_ms.store(now_ms, Ordering::Release);
                    writer_video_writing.store(true, Ordering::Release);
                }
                let mut coalesced_bytes = first.len();
                if tls_tx.write_all(&first).await.is_err() {
                    writer_video_writing.store(false, Ordering::Release);
                    writer_video_started_ms.store(0, Ordering::Release);
                    break;
                }
                let mut coalesced = 0usize;
                let mut write_failed = false;
                while coalesced < BLIND_RELAY_COALESCE_MAX_FRAMES
                    && coalesced_bytes < BLIND_RELAY_COALESCE_MAX_BYTES
                {
                    if let Ok(next_prio) = priority_rx.try_recv() {
                        coalesced_bytes = coalesced_bytes.saturating_add(next_prio.len());
                        if tls_tx.write_all(&next_prio).await.is_err() {
                            write_failed = true;
                            break;
                        }
                        coalesced += 1;
                    } else if let Ok(next_vid) = video_rx.try_recv() {
                        if !writer_video_writing.load(Ordering::Relaxed) {
                            let now_ms = created_at
                                .elapsed()
                                .as_millis()
                                .clamp(1, u64::MAX as u128) as u64;
                            writer_video_started_ms.store(now_ms, Ordering::Release);
                            writer_video_writing.store(true, Ordering::Release);
                        }
                        coalesced_bytes = coalesced_bytes.saturating_add(next_vid.len());
                        if tls_tx.write_all(&next_vid).await.is_err() {
                            write_failed = true;
                            break;
                        }
                        coalesced += 1;
                    } else {
                        break;
                    }
                }
                let flush_failed = write_failed || tls_tx.flush().await.is_err();
                writer_video_writing.store(false, Ordering::Release);
                writer_video_started_ms.store(0, Ordering::Release);
                if flush_failed {
                    break;
                }
            }
        });

        tokio::spawn(async move {
            if let Some(first_frame) = initial_frame
                && !dispatch_relay_inbound(first_frame, session_id, &in_tx, &signaling_tx).await
            {
                return;
            }
            loop {
                let Ok(frame) = read_wire_frame(&mut tls_rx).await else {
                    break;
                };
                if !dispatch_relay_inbound(frame, session_id, &in_tx, &signaling_tx).await {
                    break;
                }
            }
        });

        Self {
            session_id,
            priority_tx,
            video_tx,
            created_at,
            video_writing,
            video_write_started_ms,
            rx_in: Mutex::new(in_rx),
        }
    }

    pub async fn send_frame(&self, kind: FrameKind, payload: &[u8]) -> Result<(), CoreError> {
        self.send_frame_on_channel(kind, payload, None).await
    }

    pub async fn send_frame_on_channel(
        &self,
        kind: FrameKind,
        payload: &[u8],
        channel_hint: Option<ChannelId>,
    ) -> Result<(), CoreError> {
        let inner = encode_frame(kind, payload)?;
        let env = RelayEnvelope {
            session_id: self.session_id,
            opaque_ciphertext: inner,
        };
        let outer = encode_frame(FrameKind::RelayEnvelope, &env.encode()?)?;
        let tx = if kind == FrameKind::SessionEncrypted
            && channel_hint == Some(ChannelId::Video)
        {
            &self.video_tx
        } else {
            &self.priority_tx
        };
        tx.send(outer).await.map_err(|_| {
            CoreError::Io(std::io::Error::new(
                std::io::ErrorKind::BrokenPipe,
                "relay writer closed",
            ))
        })
    }

    pub async fn recv_frame(&self) -> Result<WireFrame, CoreError> {
        let mut rx = self.rx_in.lock().await;
        rx.recv().await.ok_or_else(|| {
            CoreError::Io(std::io::Error::new(
                std::io::ErrorKind::UnexpectedEof,
                "relay reader closed",
            ))
        })
    }

    #[must_use]
    pub fn video_queue_pressure(&self) -> usize {
        let queued = BLIND_RELAY_VIDEO_CAP.saturating_sub(self.video_tx.capacity());
        let writing = self.video_writing.load(Ordering::Acquire);
        if writing {
            let started_ms = self.video_write_started_ms.load(Ordering::Acquire);
            let now_ms = self.created_at.elapsed().as_millis().min(u64::MAX as u128) as u64;
            if started_ms > 0
                && now_ms.saturating_sub(started_ms) > VIDEO_SEND_STALL_THRESHOLD_MS
            {
                return queued.max(2);
            }
        }
        queued
    }
}

/// WAN P2P QUIC link (`quinn`) over a punched UDP socket.
///
/// - Dedicated reliable bidirectional control stream carries `SessionHandshake` and `Control` (`ChannelId::Control`).
/// - Dedicated long-lived ordered unidirectional QUIC streams carry `Video`, `Audio`, `Input`, and `Bulk`
///   (`Clipboard`, `FileTransfer`, `Chat`, `Whiteboard`, `TcpTunnel`, `WakeOnLan`) without cross-lane HoL blocking.
pub struct QuicP2pLink {
    conn: quinn::Connection,
    reliable_tx: Arc<Mutex<Option<quinn::SendStream>>>,
    reliable_notify: Arc<Notify>,
    reliable_closed: Arc<AtomicBool>,
    video_tx: Mutex<Option<quinn::SendStream>>,
    audio_tx: Mutex<Option<quinn::SendStream>>,
    input_tx: Mutex<Option<quinn::SendStream>>,
    bulk_tx: Mutex<Option<quinn::SendStream>>,
    in_flight_video: AtomicUsize,
    video_send_started_ms: AtomicU64,
    stall_until_ms: AtomicU64,
    created_at: Instant,
    last_congestion_events: AtomicU64,
    congestion_until_ms: AtomicU64,
    last_lost_packets: AtomicU64,
    loss_until_ms: AtomicU64,
    in_rx: Mutex<mpsc::Receiver<WireFrame>>,
}

struct InFlightGuard<'a> {
    in_flight: &'a AtomicUsize,
    started_ms: &'a AtomicU64,
}

impl Drop for InFlightGuard<'_> {
    fn drop(&mut self) {
        self.started_ms.store(0, Ordering::Release);
        self.in_flight.fetch_sub(1, Ordering::Relaxed);
    }
}

fn spawn_quic_stream_reader(mut recv: quinn::RecvStream, tx_chan: mpsc::Sender<WireFrame>) {
    tokio::spawn(async move {
        loop {
            let mut hdr = [0u8; kconnect_proto::FRAME_HEADER_LEN];
            if recv.read_exact(&mut hdr).await.is_err() {
                break;
            }
            let Ok((kind, len)) = parse_header(&hdr) else {
                break;
            };
            let mut payload = vec![0u8; len];
            if recv.read_exact(&mut payload).await.is_err() {
                break;
            }
            if tx_chan.send(WireFrame { kind, payload }).await.is_err() {
                break;
            }
        }
    });
}

async fn send_on_uni_lane(
    conn: &quinn::Connection,
    lane: &Mutex<Option<quinn::SendStream>>,
    encoded: &[u8],
) -> Result<(), CoreError> {
    let mut guard = lane.lock().await;
    if guard.is_none() {
        let stream = conn
            .open_uni()
            .await
            .map_err(|e| CoreError::Quic(e.to_string()))?;
        *guard = Some(stream);
    }
    if let Some(stream) = guard.as_mut()
        && let Err(e) = stream.write_all(encoded).await
    {
        *guard = None;
        return Err(CoreError::Quic(e.to_string()));
    }
    Ok(())
}

impl QuicP2pLink {
    /// Wrap an already-connected `quinn::Connection`.
    ///
    /// Initiator opens the control bi-stream immediately; Responder accepts it asynchronously
    /// in the background so `QuicP2pLink::new` never blocks or deadlocks waiting on the first frame.
    pub async fn new(conn: quinn::Connection, is_initiator: bool) -> Result<Self, CoreError> {
        let (in_tx, in_rx) = mpsc::channel::<WireFrame>(512);
        let reliable_tx = Arc::new(Mutex::new(None));
        let reliable_notify = Arc::new(Notify::new());
        let reliable_closed = Arc::new(AtomicBool::new(false));

        if is_initiator {
            let (tx, rx) = conn
                .open_bi()
                .await
                .map_err(|e| CoreError::Quic(e.to_string()))?;
            *reliable_tx.lock().await = Some(tx);
            reliable_notify.notify_waiters();
            spawn_quic_stream_reader(rx, in_tx.clone());
        } else {
            let accept_conn = conn.clone();
            let r_tx = Arc::clone(&reliable_tx);
            let r_notify = Arc::clone(&reliable_notify);
            let r_closed = Arc::clone(&reliable_closed);
            let r_in_tx = in_tx.clone();
            tokio::spawn(async move {
                match accept_conn.accept_bi().await {
                    Ok((tx, rx)) => {
                        {
                            let mut guard = r_tx.lock().await;
                            *guard = Some(tx);
                        }
                        r_notify.notify_waiters();
                        spawn_quic_stream_reader(rx, r_in_tx);
                    }
                    Err(_) => {
                        r_closed.store(true, Ordering::Release);
                        r_notify.notify_waiters();
                    }
                }
            });
        }

        // Dedicated long-lived ordered unidirectional stream acceptor
        let uni_conn = conn.clone();
        let uni_tx_chan = in_tx.clone();
        tokio::spawn(async move {
            while let Ok(recv) = uni_conn.accept_uni().await {
                spawn_quic_stream_reader(recv, uni_tx_chan.clone());
            }
        });

        // Optional datagram reader for backward compatibility
        let dg_conn = conn.clone();
        tokio::spawn(async move {
            while let Ok(datagram) = dg_conn.read_datagram().await {
                if let Ok((frame, consumed)) = decode_frame(&datagram)
                    && consumed == datagram.len()
                    && in_tx.send(frame).await.is_err()
                {
                    break;
                }
            }
        });

        let initial_path = conn.stats().path;
        Ok(Self {
            conn,
            reliable_tx,
            reliable_notify,
            reliable_closed,
            video_tx: Mutex::new(None),
            audio_tx: Mutex::new(None),
            input_tx: Mutex::new(None),
            bulk_tx: Mutex::new(None),
            in_flight_video: AtomicUsize::new(0),
            video_send_started_ms: AtomicU64::new(0),
            stall_until_ms: AtomicU64::new(0),
            created_at: Instant::now(),
            last_congestion_events: AtomicU64::new(initial_path.congestion_events),
            congestion_until_ms: AtomicU64::new(0),
            last_lost_packets: AtomicU64::new(initial_path.lost_packets),
            loss_until_ms: AtomicU64::new(0),
            in_rx: Mutex::new(in_rx),
        })
    }

    async fn send_on_reliable(&self, encoded: &[u8]) -> Result<(), CoreError> {
        loop {
            let notified = self.reliable_notify.notified();
            tokio::pin!(notified);
            notified.as_mut().enable();
            {
                let mut tx_guard = self.reliable_tx.lock().await;
                if let Some(tx) = tx_guard.as_mut() {
                    return tx
                        .write_all(encoded)
                        .await
                        .map_err(|e| CoreError::Quic(e.to_string()));
                }
                if self.reliable_closed.load(Ordering::Acquire) {
                    return Err(CoreError::Quic("QUIC control stream closed".into()));
                }
            }
            notified.await;
        }
    }

    pub async fn send_frame(
        &self,
        kind: FrameKind,
        payload: &[u8],
        channel_hint: Option<ChannelId>,
    ) -> Result<(), CoreError> {
        let encoded = encode_frame(kind, payload)?;
        if kind == FrameKind::SessionEncrypted {
            match channel_hint {
                Some(ChannelId::Video) => {
                    self.in_flight_video.fetch_add(1, Ordering::Relaxed);
                    let send_started = Instant::now();
                    let started_ms = self
                        .created_at
                        .elapsed()
                        .as_millis()
                        .clamp(1, u64::MAX as u128) as u64;
                    self.video_send_started_ms
                        .store(started_ms, Ordering::Release);
                    let _guard = InFlightGuard {
                        in_flight: &self.in_flight_video,
                        started_ms: &self.video_send_started_ms,
                    };
                    let res = send_on_uni_lane(&self.conn, &self.video_tx, &encoded).await;
                    let elapsed_ms = send_started.elapsed().as_millis() as u64;
                    if elapsed_ms > VIDEO_SEND_STALL_THRESHOLD_MS {
                        let now_ms =
                            self.created_at.elapsed().as_millis().min(u64::MAX as u128) as u64;
                        let hold_ms = if elapsed_ms > 60 { 1_500 } else { 800 };
                        self.stall_until_ms
                            .fetch_max(now_ms.saturating_add(hold_ms), Ordering::AcqRel);
                    }
                    return res;
                }
                Some(ChannelId::Audio) => {
                    return send_on_uni_lane(&self.conn, &self.audio_tx, &encoded).await;
                }
                Some(ChannelId::Input) => {
                    return send_on_uni_lane(&self.conn, &self.input_tx, &encoded).await;
                }
                Some(
                    ChannelId::Clipboard
                    | ChannelId::FileTransfer
                    | ChannelId::Chat
                    | ChannelId::Whiteboard
                    | ChannelId::TcpTunnel
                    | ChannelId::WakeOnLan,
                ) => {
                    return send_on_uni_lane(&self.conn, &self.bulk_tx, &encoded).await;
                }
                Some(ChannelId::Control) | None => {}
            }
        }

        self.send_on_reliable(&encoded).await
    }

    pub async fn recv_frame(&self) -> Result<WireFrame, CoreError> {
        let mut rx = self.in_rx.lock().await;
        rx.recv()
            .await
            .ok_or_else(|| CoreError::Quic("QUIC session closed".into()))
    }

    #[must_use]
    pub fn remote_address(&self) -> SocketAddr {
        self.conn.remote_address()
    }

    #[must_use]
    pub fn video_queue_pressure(&self) -> usize {
        let in_flight = self.in_flight_video.load(Ordering::Relaxed);
        let stats = self.conn.stats();
        let path = stats.path;
        let now_ms = self.created_at.elapsed().as_millis().min(u64::MAX as u128) as u64;

        let mut prev_cong = self.last_congestion_events.load(Ordering::Acquire);
        while path.congestion_events > prev_cong {
            match self.last_congestion_events.compare_exchange_weak(
                prev_cong,
                path.congestion_events,
                Ordering::AcqRel,
                Ordering::Acquire,
            ) {
                Ok(_) => {
                    let delta = path.congestion_events - prev_cong;
                    let hold_ms = if delta >= 3 { 1_500 } else { 800 };
                    self.congestion_until_ms
                        .fetch_max(now_ms.saturating_add(hold_ms), Ordering::AcqRel);
                    break;
                }
                Err(cur) => prev_cong = cur,
            }
        }

        let mut prev_lost = self.last_lost_packets.load(Ordering::Acquire);
        while path.lost_packets > prev_lost {
            match self.last_lost_packets.compare_exchange_weak(
                prev_lost,
                path.lost_packets,
                Ordering::AcqRel,
                Ordering::Acquire,
            ) {
                Ok(_) => {
                    let delta = path.lost_packets - prev_lost;
                    let hold_ms = if delta >= 3 { 1_500 } else { 800 };
                    self.loss_until_ms
                        .fetch_max(now_ms.saturating_add(hold_ms), Ordering::AcqRel);
                    break;
                }
                Err(cur) => prev_lost = cur,
            }
        }

        let recent_congestion = now_ms < self.congestion_until_ms.load(Ordering::Acquire);
        let recent_loss = now_ms < self.loss_until_ms.load(Ordering::Acquire);
        let started_ms = self.video_send_started_ms.load(Ordering::Acquire);
        let active_stall = in_flight >= 1
            && started_ms > 0
            && now_ms.saturating_sub(started_ms) > VIDEO_SEND_STALL_THRESHOLD_MS;
        let send_stalled =
            active_stall || now_ms < self.stall_until_ms.load(Ordering::Acquire);
        let rtt_measured = stats.frame_rx.acks > 0 && path.sent_packets > 2;
        compute_quic_pressure_signals(
            in_flight,
            &path,
            recent_congestion,
            rtt_measured,
            send_stalled,
            recent_loss,
        )
    }
}

#[cfg(test)]
fn compute_quic_pressure(in_flight: usize, path: &quinn::PathStats, recent_congestion: bool) -> usize {
    compute_quic_pressure_with_rtt(in_flight, path, recent_congestion, path.sent_packets > 2)
}

#[cfg(test)]
fn compute_quic_pressure_with_rtt(
    in_flight: usize,
    path: &quinn::PathStats,
    recent_congestion: bool,
    rtt_measured: bool,
) -> usize {
    compute_quic_pressure_signals(
        in_flight,
        path,
        recent_congestion,
        rtt_measured,
        false,
        false,
    )
}

fn compute_quic_pressure_signals(
    in_flight: usize,
    path: &quinn::PathStats,
    recent_congestion: bool,
    rtt_measured: bool,
    send_stalled: bool,
    recent_loss: bool,
) -> usize {
    let mtu = u64::from(path.current_mtu.max(1200));

    if in_flight >= 2
        || send_stalled
        || (in_flight >= 1 && (recent_congestion || recent_loss))
        || (recent_congestion && recent_loss)
        || (recent_congestion && rtt_measured && path.rtt > Duration::from_millis(180))
        || (rtt_measured && path.rtt > Duration::from_millis(450))
        || (path.congestion_events > 0 && path.cwnd < 8 * mtu)
    {
        return in_flight.max(2);
    }

    if in_flight == 1
        || recent_congestion
        || recent_loss
        || (rtt_measured && path.rtt > Duration::from_millis(200))
    {
        return 1;
    }

    0
}

/// TLS 1.3 verifier for outer P2P QUIC transport where full peer identity & MitM protection
/// is cryptographically enforced by Layer-2 Hybrid PQC (`Ed25519 + ML-DSA-65`) on top.
#[derive(Debug)]
struct P2pQuicOuterVerifier {
    algs: WebPkiSupportedAlgorithms,
}

impl P2pQuicOuterVerifier {
    fn new() -> Self {
        Self {
            algs: rustls_aws_lc_rs::default_provider().signature_verification_algorithms,
        }
    }
}

impl ServerCertVerifier for P2pQuicOuterVerifier {
    fn verify_server_cert(
        &self,
        end_entity: &CertificateDer<'_>,
        _intermediates: &[CertificateDer<'_>],
        _server_name: &ServerName<'_>,
        _ocsp_response: &[u8],
        _now: UnixTime,
    ) -> Result<ServerCertVerified, TlsError> {
        // Validate certificate DER structure; Layer-2 Hybrid PQC authenticates peer identity.
        extract_spki_der(end_entity.as_ref())
            .map_err(|_| TlsError::InvalidCertificate(rustls::CertificateError::BadEncoding))?;
        Ok(ServerCertVerified::assertion())
    }

    fn verify_tls12_signature(
        &self,
        _message: &[u8],
        _cert: &CertificateDer<'_>,
        _dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, TlsError> {
        Err(TlsError::PeerIncompatible(
            rustls::PeerIncompatible::Tls12NotOffered,
        ))
    }

    fn verify_tls13_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, TlsError> {
        verify_tls13_signature(message, cert, dss, &self.algs)
    }

    fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
        self.algs.supported_schemes()
    }
}

/// Generate an ephemeral ECDSA P-256 self-signed X.509 certificate + PKCS#8 key for P2P QUIC outer TLS 1.3.
pub fn generate_ephemeral_p2p_cert()
-> Result<(Vec<CertificateDer<'static>>, PrivateKeyDer<'static>, [u8; 32]), CoreError> {
    let rng = SystemRandom::new();
    let pkcs8_doc = EcdsaKeyPair::generate_pkcs8(&ECDSA_P256_SHA256_ASN1_SIGNING, &rng)
        .map_err(|_| CoreError::Quic("ECDSA keygen failed".into()))?;
    let keypair = EcdsaKeyPair::from_pkcs8(&ECDSA_P256_SHA256_ASN1_SIGNING, pkcs8_doc.as_ref())
        .map_err(|_| CoreError::Quic("ECDSA pkcs8 parse failed".into()))?;

    let pub_bytes = keypair.public_key().as_ref(); // 65-byte uncompressed P-256 point
    let spki = der_seq(&[
        // AlgorithmIdentifier: id-ecPublicKey (1.2.840.10045.2.1) + prime256v1 (1.2.840.10045.3.1.7)
        &der_seq(&[
            &der_oid(&[0x2A, 0x86, 0x48, 0xCE, 0x3D, 0x02, 0x01]),
            &der_oid(&[0x2A, 0x86, 0x48, 0xCE, 0x3D, 0x03, 0x01, 0x07]),
        ]),
        &der_bit_string(pub_bytes),
    ]);
    let spk = *blake3::hash(&spki).as_bytes();

    // ecdsa-with-SHA256 OID: 1.2.840.10045.4.3.2
    let sig_alg = der_seq(&[&der_oid(&[0x2A, 0x86, 0x48, 0xCE, 0x3D, 0x04, 0x03, 0x02])]);
    // CN=kconnect-p2p
    let name = der_seq(&[&der_set(&[&der_seq(&[
        &der_oid(&[0x55, 0x04, 0x03]),
        &der_utf8_string(b"kconnect-p2p"),
    ])])]);
    // Validity 2020-01-01 to 2049-12-31
    let validity = der_seq(&[
        &der_tlv(0x17, b"200101000000Z"),
        &der_tlv(0x17, b"491231235959Z"),
    ]);

    // TBSCertificate
    let tbs = der_seq(&[
        &der_tlv(0xA0, &der_integer(&[0x02])), // v3
        &der_integer(&[0x01]),                 // serial 1
        &sig_alg,
        &name,
        &validity,
        &name,
        &spki,
    ]);

    let sig = keypair
        .sign(&rng, &tbs)
        .map_err(|_| CoreError::Quic("ECDSA sign cert failed".into()))?;
    let cert_der = der_seq(&[&tbs, &sig_alg, &der_bit_string(sig.as_ref())]);

    let cert = CertificateDer::from(cert_der);
    let key = PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(pkcs8_doc.as_ref().to_vec()));
    Ok((vec![cert], key, spk))
}

/// Build a `quinn::Endpoint` bound to an existing punched UDP socket capable of both
/// accepting incoming P2P QUIC connections and initiating outbound P2P QUIC connections.
pub fn build_p2p_quic_endpoint(udp_socket: std::net::UdpSocket) -> Result<quinn::Endpoint, CoreError> {
    let (certs, key, _) = generate_ephemeral_p2p_cert()?;
    let provider = Arc::new(rustls_aws_lc_rs::default_provider());

    let server_tls = rustls::ServerConfig::builder_with_provider(provider.clone())
        .with_protocol_versions(&[&rustls::version::TLS13])
        .map_err(|e| CoreError::Quic(e.to_string()))?
        .with_no_client_auth()
        .with_single_cert(certs, key)
        .map_err(|e| CoreError::Quic(e.to_string()))?;
    let quic_server = QuicServerConfig::try_from(Arc::new(server_tls))
        .map_err(|e| CoreError::Quic(e.to_string()))?;

    let client_tls = rustls::ClientConfig::builder_with_provider(provider)
        .with_protocol_versions(&[&rustls::version::TLS13])
        .map_err(|e| CoreError::Quic(e.to_string()))?
        .dangerous()
        .with_custom_certificate_verifier(Arc::new(P2pQuicOuterVerifier::new()))
        .with_no_client_auth();
    let quic_client = QuicClientConfig::try_from(Arc::new(client_tls))
        .map_err(|e| CoreError::Quic(e.to_string()))?;

    let mut bbr = quinn::congestion::BbrConfig::default();
    bbr.initial_window(64 * 1024);

    let mut transport_cfg = quinn::TransportConfig::default();
    transport_cfg.enable_segmentation_offload(false);
    transport_cfg.initial_rtt(Duration::from_millis(80));
    transport_cfg.stream_receive_window(quinn::VarInt::from_u32(8 * 1024 * 1024));
    transport_cfg.receive_window(quinn::VarInt::from_u32(16 * 1024 * 1024));
    transport_cfg.send_window(16 * 1024 * 1024);
    transport_cfg.congestion_controller_factory(Arc::new(bbr));
    transport_cfg.keep_alive_interval(Some(Duration::from_secs(5)));
    transport_cfg.max_idle_timeout(Some(
        Duration::from_secs(20)
            .try_into()
            .map_err(|e| CoreError::Quic(format!("invalid idle timeout: {e}")))?,
    ));
    let transport_arc = Arc::new(transport_cfg);

    let mut quinn_server_cfg = quinn::ServerConfig::with_crypto(Arc::new(quic_server));
    quinn_server_cfg.transport_config(Arc::clone(&transport_arc));

    let mut quinn_client_cfg = quinn::ClientConfig::new(Arc::new(quic_client));
    quinn_client_cfg.transport_config(transport_arc);

    let mut endpoint = quinn::Endpoint::new(
        quinn::EndpointConfig::default(),
        Some(quinn_server_cfg),
        udp_socket,
        quinn::default_runtime().ok_or_else(|| CoreError::Quic("no async runtime".into()))?,
    )
    .map_err(|e| CoreError::Quic(e.to_string()))?;
    endpoint.set_default_client_config(quinn_client_cfg);
    Ok(endpoint)
}

/// Priority transport connector:
/// 1. LAN Direct TCP
/// 2. WAN Direct P2P (`quinn` QUIC over punched UDP socket raced concurrently across candidates)
/// 3. Blind Relay Fallback (`kconnect-server` `RelayEnvelope`)
pub async fn connect_with_priority(
    lan_candidate: Option<SocketAddr>,
    quic_endpoint: Option<&quinn::Endpoint>,
    wan_candidates: &[SocketAddr],
    relay_fallback: Option<Arc<BlindRelayLink>>,
    p2p_timeout: Duration,
) -> Result<SessionTransport, CoreError> {
    // 1. LAN Direct
    if let Some(addr) = lan_candidate
        && let Ok(link) = LanDirectLink::connect(addr, Duration::from_millis(800)).await
    {
        return Ok(SessionTransport::LanDirect(Arc::new(link)));
    }

    // 2. WAN Direct P2P QUIC (concurrent race across deduplicated candidates)
    if let Some(endpoint) = quic_endpoint {
        let mut unique_cands: Vec<SocketAddr> = Vec::with_capacity(wan_candidates.len());
        for &cand in wan_candidates {
            if cand.port() != 0 && !cand.ip().is_unspecified() && !unique_cands.contains(&cand) {
                unique_cands.push(cand);
            }
        }
        if !unique_cands.is_empty() {
            let mut set = JoinSet::new();
            for cand in unique_cands {
                let ep = endpoint.clone();
                set.spawn(async move {
                    let connecting = ep.connect(cand, "kconnect-p2p").ok()?;
                    connecting.await.ok()
                });
            }
            let race_res = tokio::time::timeout(p2p_timeout, async {
                while let Some(joined) = set.join_next().await {
                    if let Ok(Some(conn)) = joined {
                        return Some(conn);
                    }
                }
                None
            })
            .await;
            set.abort_all();
            if let Ok(Some(conn)) = race_res
                && let Ok(link) = QuicP2pLink::new(conn, true).await
            {
                return Ok(SessionTransport::WanP2pQuic(Arc::new(link)));
            }
        }
    }

    // 3. Blind Relay Fallback
    if let Some(relay) = relay_fallback {
        return Ok(SessionTransport::BlindRelay(relay));
    }

    Err(CoreError::Timeout(
        "all transport paths (LAN, P2P QUIC, Relay) failed",
    ))
}

// --- Minimal DER encoders for ephemeral self-signed P2P QUIC cert ---
fn der_len(len: usize) -> Vec<u8> {
    if len < 128 {
        vec![len as u8]
    } else if len <= 0xff {
        vec![0x81, len as u8]
    } else {
        vec![0x82, (len >> 8) as u8, len as u8]
    }
}

fn der_tlv(tag: u8, val: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(1 + 4 + val.len());
    out.push(tag);
    out.extend_from_slice(&der_len(val.len()));
    out.extend_from_slice(val);
    out
}

fn der_seq(items: &[&[u8]]) -> Vec<u8> {
    let mut body = Vec::new();
    for item in items {
        body.extend_from_slice(item);
    }
    der_tlv(0x30, &body)
}

fn der_set(items: &[&[u8]]) -> Vec<u8> {
    let mut body = Vec::new();
    for item in items {
        body.extend_from_slice(item);
    }
    der_tlv(0x31, &body)
}

fn der_oid(bytes: &[u8]) -> Vec<u8> {
    der_tlv(0x06, bytes)
}

fn der_integer(bytes: &[u8]) -> Vec<u8> {
    der_tlv(0x02, bytes)
}

fn der_utf8_string(bytes: &[u8]) -> Vec<u8> {
    der_tlv(0x0C, bytes)
}

fn der_bit_string(bytes: &[u8]) -> Vec<u8> {
    let mut body = Vec::with_capacity(1 + bytes.len());
    body.push(0x00); // 0 unused bits
    body.extend_from_slice(bytes);
    der_tlv(0x03, &body)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn quic_pressure_derives_from_path_stats_and_in_flight() {
        let mut path = quinn::PathStats::default();
        path.current_mtu = 1200;
        path.cwnd = 64 * 1024;
        path.sent_packets = 20;
        path.rtt = Duration::from_millis(15);

        assert_eq!(compute_quic_pressure(0, &path, false), 0);
        assert_eq!(compute_quic_pressure(1, &path, false), 1);
        assert_eq!(compute_quic_pressure(2, &path, false), 2);
        assert_eq!(compute_quic_pressure(0, &path, true), 1);

        // Elevated RTT alone triggers moderate pressure, severe RTT triggers >= 2
        path.rtt = Duration::from_millis(240);
        assert_eq!(compute_quic_pressure(0, &path, false), 1);
        assert_eq!(compute_quic_pressure(0, &path, true), 2);

        path.rtt = Duration::from_millis(500);
        assert_eq!(compute_quic_pressure(0, &path, false), 2);

        // Collapsed cwnd after congestion event triggers >= 2
        path.rtt = Duration::from_millis(20);
        path.congestion_events = 3;
        path.cwnd = 4 * 1200;
        assert_eq!(compute_quic_pressure(0, &path, false), 2);

        // Unmeasured initial RTT (e.g. Quinn's 333ms before any ACK) does not trigger pressure
        path.congestion_events = 0;
        path.cwnd = 64 * 1024;
        path.sent_packets = 8;
        path.rtt = Duration::from_millis(333);
        assert_eq!(compute_quic_pressure_with_rtt(0, &path, false, false), 0);
        assert_eq!(compute_quic_pressure_with_rtt(0, &path, false, true), 1);

        // Single-sender stall (>25ms) or in_flight=1 + congestion/loss triggers >= 2
        path.rtt = Duration::from_millis(15);
        assert_eq!(
            compute_quic_pressure_signals(0, &path, false, true, true, false),
            2
        );
        assert_eq!(
            compute_quic_pressure_signals(1, &path, true, true, false, false),
            2
        );
        assert_eq!(
            compute_quic_pressure_signals(1, &path, false, true, false, true),
            2
        );
        assert_eq!(
            compute_quic_pressure_signals(0, &path, false, true, false, true),
            1
        );
    }

    #[tokio::test]
    async fn quic_p2p_endpoint_builds_and_reports_zero_idle_pressure() {
        let srv_sock = std::net::UdpSocket::bind("127.0.0.1:0").unwrap();
        let srv_addr = srv_sock.local_addr().unwrap();
        let srv_ep = build_p2p_quic_endpoint(srv_sock).unwrap();

        let cli_sock = std::net::UdpSocket::bind("127.0.0.1:0").unwrap();
        let cli_ep = build_p2p_quic_endpoint(cli_sock).unwrap();

        let accept_task = tokio::spawn(async move {
            let incoming = srv_ep.accept().await.unwrap();
            let conn = incoming.await.unwrap();
            QuicP2pLink::new(conn, false).await.unwrap()
        });

        let cli_conn = cli_ep
            .connect(srv_addr, "kconnect-p2p")
            .unwrap()
            .await
            .unwrap();
        let cli_link = QuicP2pLink::new(cli_conn, true).await.unwrap();
        let srv_link = accept_task.await.unwrap();

        assert_eq!(cli_link.video_queue_pressure(), 0);
        assert_eq!(srv_link.video_queue_pressure(), 0);
    }
}
