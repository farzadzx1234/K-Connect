use std::collections::{HashMap, VecDeque};
use std::net::{IpAddr, Ipv4Addr, SocketAddr, SocketAddrV4};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, AtomicU16, AtomicU32, Ordering};
use std::sync::{Arc, Condvar, Mutex as StdMutex};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use base64::{Engine as _, engine::general_purpose::URL_SAFE_NO_PAD};
use getrandom::SysRng;
use kconnect_core::{
    AddressBookEntry, AddressBookStore, BlindRelayLink, ChatRecord, ClipboardSync,
    CoreError, FileTransferManager, LAN_DISCOVERY_PORT, LanDiscoveryService, LanPeerCache,
    LanPeerInfo, Mp4Recorder, QuicP2pLink, ServerProfile, ServerProfileStore, SessionEngine,
    SessionEvent, SessionTransport, SettingsStore, TcpTunnelManager, TransportKind,
    VideoSource as _, WhiteboardManager, build_p2p_quic_endpoint,
    build_pq_tls_client_config, connect_with_priority, probe_reflexive_addr_with_retries,
    punch_udp_hole, read_signaling_frame, read_wire_frame, server_name_for_host,
    test_server_connection, write_signaling_frame,
};
use kconnect_crypto::{
    AuthRateLimiter, DeviceIdentity, KeyStore, UnattendedVerifier,
};
#[cfg(windows)]
use kconnect_crypto::{DpapiKeyStore, DpapiScope};
#[cfg(not(windows))]
use kconnect_crypto::MemoryKeyStore;
use kconnect_proto::{
    CAP_AUTH_TAKEOVER, CipherSuite, DeviceId, FrameKind, MonitorInfo, MouseBtn, PermissionProfile,
    ServerMode, ServerSignalingMsg, SessionMessage, WireFrame,
};
use rand_core::{TryRng as _, UnwrapErr};
use serde::{Deserialize, Serialize};
use tauri::{AppHandle, Emitter, Manager, UserAttentionType, ipc};
use tokio::net::{TcpListener, TcpStream, UdpSocket};
use tokio::sync::{Mutex, Notify, mpsc, oneshot, watch};
use tokio_rustls::TlsConnector;
use tokio_rustls::client::TlsStream;
use tracing::{info, warn};

const IDENTITY_KEY_NAME: &str = "device_identity_seeds";
const UNATTENDED_KEY_NAME: &str = "unattended_verifier";
pub const DEFAULT_DIRECT_LISTEN_PORT: u16 = 7446;

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct LocalDeskInfoDto {
    pub device_id: String,
    pub identity_fp_hex: String,
    pub display_name: String,
    pub direct_listen_port: u16,
    pub unattended_configured: bool,
    pub unattended_enabled: bool,
    pub lan_discovery_enabled: bool,
    pub pqc_algorithms: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ServerProfileDto {
    pub id: String,
    pub name: String,
    pub host: String,
    pub port: u16,
    pub spk_b64u: String,
    pub mode: String,
    pub has_token: bool,
    pub is_active: bool,
    pub last_rtt_ms: Option<u32>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct ServerConnectionStatusDto {
    pub server_id: Option<String>,
    pub server_name: Option<String>,
    /// One of `"no_server"`, `"connecting"`, `"connected"`, `"reconnecting"`, `"disconnected"`.
    pub state: String,
    pub rtt_ms: Option<u32>,
    pub detail: Option<String>,
}

impl Default for ServerConnectionStatusDto {
    fn default() -> Self {
        Self {
            server_id: None,
            server_name: None,
            state: "no_server".to_string(),
            rtt_ms: None,
            detail: None,
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ServerTestResultDto {
    pub server_id: String,
    pub rtt_ms: u32,
    pub accepted: bool,
    pub reason: Option<String>,
    pub observed_tcp_addr: String,
    pub udp_stun_port: u16,
    pub tls_kex: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct InviteQrDto {
    pub uri: String,
    pub svg: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct LanPeerDto {
    pub device_id: String,
    pub identity_fp_hex: String,
    pub display_name: String,
    pub addr: String,
    pub listen_port: u16,
    pub last_seen_unix_ms: u64,
    pub pqc_verified: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AddressBookEntryDto {
    pub device_id: String,
    pub identity_fp_hex: Option<String>,
    pub label: String,
    pub tags: Vec<String>,
    pub favorite: bool,
    pub mac_address: Option<String>,
    pub notes: Option<String>,
    pub last_connected_unix_ms: Option<u64>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SessionStateDto {
    pub state: String,
    pub session_id_hex: Option<String>,
    pub is_controller: bool,
    pub peer_device_id: Option<String>,
    pub peer_fp_hex: Option<String>,
    pub safety_number: Option<String>,
    pub transport_kind: Option<String>,
    pub cipher_suite: Option<String>,
    pub monitors: Vec<MonitorInfo>,
    pub selected_monitor_id: u32,
    pub permissions: Option<PermissionProfile>,
    pub view_only: bool,
    pub privacy_mode: bool,
    pub audio_enabled: bool,
    pub session_rtt_ms: Option<u32>,
    pub detail: Option<String>,
}

impl Default for SessionStateDto {
    fn default() -> Self {
        Self {
            state: "idle".to_string(),
            session_id_hex: None,
            is_controller: false,
            peer_device_id: None,
            peer_fp_hex: None,
            safety_number: None,
            transport_kind: None,
            cipher_suite: None,
            monitors: Vec::new(),
            selected_monitor_id: 1,
            permissions: None,
            view_only: false,
            privacy_mode: false,
            audio_enabled: true,
            session_rtt_ms: None,
            detail: None,
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct IncomingSessionPayload {
    pub session_id_hex: String,
    pub peer_device_id: String,
    pub peer_fp_hex: String,
    pub safety_number: String,
    pub transport_kind: String,
    pub requested: PermissionProfile,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct TofuKeyChangedPayload {
    pub session_id_hex: String,
    pub peer_device_id: String,
    pub expected_fp_hex: String,
    pub actual_fp_hex: String,
    pub safety_number: String,
    pub is_incoming: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum InputEventDto {
    MouseMove {
        x_norm: f32,
        y_norm: f32,
        monitor_id: u32,
    },
    MouseButton {
        button: MouseBtn,
        pressed: bool,
    },
    MouseWheel {
        delta_x: i32,
        delta_y: i32,
    },
    KeyEvent {
        scan_code: u16,
        vk_code: u16,
        extended: bool,
        pressed: bool,
    },
    ReleaseAllKeys,
}

pub struct ActiveSessionRuntime {
    pub session_id: [u8; 16],
    pub is_controller: bool,
    pub peer_device_id: DeviceId,
    pub peer_fp: [u8; 32],
    pub safety_number: String,
    pub transport_kind: TransportKind,
    pub cipher_suite: CipherSuite,
    pub permissions: PermissionProfile,
    pub view_only: bool,
    pub privacy_mode: bool,
    pub audio_enabled: bool,
    pub session_rtt_ms: Option<u32>,
    pub monitors: Vec<MonitorInfo>,
    pub selected_monitor_id: u32,
    pub transport: SessionTransport,
    pub engine: Arc<Mutex<SessionEngine>>,
    pub shutdown_tx: watch::Sender<bool>,
    pub permission_tx: Option<watch::Sender<PermissionProfile>>,
    pub force_idr: Arc<AtomicBool>,
    #[cfg(windows)]
    pub privacy_holder: Option<Arc<StdMutex<Option<kconnect_win_media::WinPrivacyController>>>>,
}

pub struct PendingIncomingSession {
    pub session_id: [u8; 16],
    pub peer_device_id: DeviceId,
    pub peer_fp: [u8; 32],
    pub safety_number: String,
    pub transport_kind: TransportKind,
    pub requested: PermissionProfile,
    pub transport: SessionTransport,
    pub engine: Arc<Mutex<SessionEngine>>,
}

pub struct PendingTofuSession {
    pub session_id: [u8; 16],
    pub is_incoming: bool,
    pub peer_device_id: DeviceId,
    pub expected_fp: [u8; 32],
    pub actual_fp: [u8; 32],
    pub safety_number: String,
    pub transport_kind: TransportKind,
    pub requested: PermissionProfile,
    pub transport: SessionTransport,
    pub engine: Arc<Mutex<SessionEngine>>,
}

pub struct WanConnectAcceptReady {
    pub peer_candidates: Vec<String>,
    pub relay_ready: bool,
    pub take_tls_tx: oneshot::Sender<Option<oneshot::Sender<TlsStream<TcpStream>>>>,
}

pub struct WanConnectRequest {
    pub target_device_id: DeviceId,
    pub session_id: [u8; 16],
    pub reflexive_candidates: Vec<String>,
    pub reply_tx: oneshot::Sender<Result<WanConnectAcceptReady, String>>,
}

pub struct SignalingHandle {
    pub shutdown_tx: watch::Sender<bool>,
    pub ping_tx: mpsc::Sender<oneshot::Sender<Result<u32, String>>>,
    pub connect_tx: mpsc::Sender<WanConnectRequest>,
    pub active_server_id: String,
    pub udp_stun_port: Arc<AtomicU16>,
    pub is_registered: Arc<AtomicBool>,
}

pub struct DesktopAppState {
    pub data_dir: PathBuf,
    pub identity: Arc<DeviceIdentity>,
    pub keystore: Arc<dyn KeyStore>,
    pub servers: Arc<Mutex<ServerProfileStore>>,
    pub address_book: Arc<Mutex<AddressBookStore>>,
    pub settings: Arc<Mutex<SettingsStore>>,
    pub unattended_verifier: Arc<Mutex<Option<UnattendedVerifier>>>,
    pub rate_limiter: Arc<Mutex<AuthRateLimiter>>,
    pub lan_cache: LanPeerCache,
    pub lan_service: Arc<Mutex<Option<LanDiscoveryService>>>,
    pub direct_listen_port: AtomicU16,
    pub active_session: Arc<Mutex<Option<ActiveSessionRuntime>>>,
    pub pending_incoming: Arc<Mutex<Option<PendingIncomingSession>>>,
    pub pending_tofu: Arc<Mutex<Option<PendingTofuSession>>>,
    pub video_channel: Arc<StdMutex<Option<ipc::Channel<ipc::InvokeResponseBody>>>>,
    pub video_prefer_h264: Arc<AtomicBool>,
    pub video_prefer_yuv: Arc<AtomicBool>,
    pub signaling: Arc<Mutex<Option<SignalingHandle>>>,
    pub signaling_task: Arc<Mutex<Option<tokio::task::JoinHandle<()>>>>,
    pub signaling_op_lock: Arc<Mutex<()>>,
    pub connect_in_progress: AtomicBool,
    pub inbound_handshaking: AtomicBool,
    pub viewport_grab_wanted: AtomicBool,
    pub recording_active: Arc<AtomicBool>,

    // M5 Productivity Extension Hooks
    pub chat_history: Arc<Mutex<Vec<ChatRecord>>>,
    pub file_transfers: Arc<Mutex<FileTransferManager>>,
    pub whiteboard: Arc<Mutex<WhiteboardManager>>,
    pub recorder: Arc<Mutex<Option<Mp4Recorder>>>,
    pub tunnels: Arc<Mutex<TcpTunnelManager>>,
    pub clipboard_sync: Arc<Mutex<ClipboardSync>>,
    pub server_status: Arc<Mutex<ServerConnectionStatusDto>>,
    pub features: Arc<crate::commands_features::FeatureHub>,
}

impl DesktopAppState {
    pub fn initialize(data_dir: PathBuf) -> Result<Arc<Self>, CoreError> {
        std::fs::create_dir_all(&data_dir)?;

        let keystore: Arc<dyn KeyStore> = create_platform_keystore(&data_dir)?;

        let identity = if let Some(seeds) = keystore.load(IDENTITY_KEY_NAME)? {
            if seeds.len() == 64 {
                let mut ed = [0u8; 32];
                let mut ml = [0u8; 32];
                ed.copy_from_slice(&seeds[..32]);
                ml.copy_from_slice(&seeds[32..64]);
                Arc::new(DeviceIdentity::from_seeds(&ed, &ml))
            } else {
                let generated = DeviceIdentity::generate()?;
                let raw = generated.to_seeds();
                keystore.store(IDENTITY_KEY_NAME, raw.as_ref())?;
                Arc::new(generated)
            }
        } else {
            let generated = DeviceIdentity::generate()?;
            let raw = generated.to_seeds();
            keystore.store(IDENTITY_KEY_NAME, raw.as_ref())?;
            Arc::new(generated)
        };

        let servers = ServerProfileStore::load(data_dir.join("servers.json"))?;
        let address_book = AddressBookStore::load(data_dir.join("address_book.json"))?;
        let settings = SettingsStore::load(data_dir.join("settings.json"))?;

        let unattended = if let Some(blob) = keystore.load(UNATTENDED_KEY_NAME)? {
            UnattendedVerifier::from_bytes(blob.as_ref()).ok()
        } else {
            None
        };

        let share_root = settings
            .get()
            .share_root_dir
            .clone()
            .unwrap_or_else(|| default_share_dir(&data_dir));
        let _ = std::fs::create_dir_all(&share_root);

        let allow_private_tunnels = settings.get().allow_private_tunnel_targets;

        Ok(Arc::new(Self {
            data_dir,
            identity,
            keystore,
            servers: Arc::new(Mutex::new(servers)),
            address_book: Arc::new(Mutex::new(address_book)),
            settings: Arc::new(Mutex::new(settings)),
            unattended_verifier: Arc::new(Mutex::new(unattended)),
            rate_limiter: Arc::new(Mutex::new(AuthRateLimiter::new())),
            lan_cache: LanPeerCache::new(),
            lan_service: Arc::new(Mutex::new(None)),
            direct_listen_port: AtomicU16::new(DEFAULT_DIRECT_LISTEN_PORT),
            active_session: Arc::new(Mutex::new(None)),
            pending_incoming: Arc::new(Mutex::new(None)),
            pending_tofu: Arc::new(Mutex::new(None)),
            video_channel: Arc::new(StdMutex::new(None)),
            video_prefer_h264: Arc::new(AtomicBool::new(false)),
            video_prefer_yuv: Arc::new(AtomicBool::new(false)),
            signaling: Arc::new(Mutex::new(None)),
            signaling_task: Arc::new(Mutex::new(None)),
            signaling_op_lock: Arc::new(Mutex::new(())),
            connect_in_progress: AtomicBool::new(false),
            inbound_handshaking: AtomicBool::new(false),
            viewport_grab_wanted: AtomicBool::new(false),
            recording_active: Arc::new(AtomicBool::new(false)),
            chat_history: Arc::new(Mutex::new(Vec::new())),
            file_transfers: Arc::new(Mutex::new(FileTransferManager::new(&share_root))),
            whiteboard: Arc::new(Mutex::new(WhiteboardManager::new())),
            recorder: Arc::new(Mutex::new(None)),
            tunnels: Arc::new(Mutex::new(TcpTunnelManager::new(allow_private_tunnels))),
            clipboard_sync: Arc::new(Mutex::new(ClipboardSync::new())),
            server_status: Arc::new(Mutex::new(ServerConnectionStatusDto::default())),
            features: Arc::new(crate::commands_features::FeatureHub::new()),
        }))
    }

    pub async fn update_server_status(
        &self,
        app: Option<&AppHandle>,
        next: ServerConnectionStatusDto,
    ) {
        let changed = {
            let mut guard = self.server_status.lock().await;
            if *guard != next {
                *guard = next.clone();
                true
            } else {
                false
            }
        };
        if changed && let Some(ah) = app {
            let _ = ah.emit("kconnect://server-status", next);
        }
    }

    pub async fn local_desk_info(&self) -> LocalDeskInfoDto {
        let settings = self.settings.lock().await;
        let s = settings.get();
        let unattended_configured = self.unattended_verifier.lock().await.is_some();
        LocalDeskInfoDto {
            device_id: self.identity.device_id().formatted(),
            identity_fp_hex: hex_encode(&self.identity.identity_fp()),
            display_name: s.display_name.clone(),
            direct_listen_port: self.direct_listen_port.load(Ordering::Relaxed),
            unattended_configured,
            unattended_enabled: s.unattended_enabled && unattended_configured,
            lan_discovery_enabled: s.lan_discovery_enabled,
            pqc_algorithms: "X25519+ML-KEM-768 / Ed25519+ML-DSA-65".to_string(),
        }
    }

    pub async fn session_state_dto(&self) -> SessionStateDto {
        if let Some(active) = self.active_session.lock().await.as_ref() {
            return SessionStateDto {
                state: "active".to_string(),
                session_id_hex: Some(hex_encode(&active.session_id)),
                is_controller: active.is_controller,
                peer_device_id: Some(active.peer_device_id.formatted()),
                peer_fp_hex: Some(hex_encode(&active.peer_fp)),
                safety_number: Some(active.safety_number.clone()),
                transport_kind: Some(format_transport_kind(active.transport_kind).to_string()),
                cipher_suite: Some(format_cipher(active.cipher_suite).to_string()),
                monitors: active.monitors.clone(),
                selected_monitor_id: active.selected_monitor_id,
                permissions: Some(active.permissions),
                view_only: active.view_only,
                privacy_mode: active.privacy_mode,
                audio_enabled: active.audio_enabled,
                session_rtt_ms: active.session_rtt_ms,
                detail: None,
            };
        }
        if let Some(tofu) = self.pending_tofu.lock().await.as_ref() {
            return SessionStateDto {
                state: "tofu_blocked".to_string(),
                session_id_hex: Some(hex_encode(&tofu.session_id)),
                is_controller: !tofu.is_incoming,
                peer_device_id: Some(tofu.peer_device_id.formatted()),
                peer_fp_hex: Some(hex_encode(&tofu.actual_fp)),
                safety_number: Some(tofu.safety_number.clone()),
                transport_kind: Some(format_transport_kind(tofu.transport_kind).to_string()),
                detail: Some("MITM Guard: Peer cryptographic identity key changed".to_string()),
                ..Default::default()
            };
        }
        if let Some(inc) = self.pending_incoming.lock().await.as_ref() {
            return SessionStateDto {
                state: "awaiting_permission".to_string(),
                session_id_hex: Some(hex_encode(&inc.session_id)),
                is_controller: false,
                peer_device_id: Some(inc.peer_device_id.formatted()),
                peer_fp_hex: Some(hex_encode(&inc.peer_fp)),
                safety_number: Some(inc.safety_number.clone()),
                transport_kind: Some(format_transport_kind(inc.transport_kind).to_string()),
                permissions: Some(inc.requested),
                detail: Some("Incoming remote access request awaiting approval".to_string()),
                ..Default::default()
            };
        }
        SessionStateDto::default()
    }

    pub async fn emit_session_state(&self, app: &AppHandle) {
        let dto = self.session_state_dto().await;
        let _ = app.emit("kconnect://session-state", dto);
    }

    pub async fn start_background_services(self: Arc<Self>, app: AppHandle) -> u16 {
        // 1. Bind direct TCP session listener (7446, fallback ephemeral if busy)
        let listener = match TcpListener::bind(SocketAddr::V4(SocketAddrV4::new(
            Ipv4Addr::UNSPECIFIED,
            DEFAULT_DIRECT_LISTEN_PORT,
        )))
        .await
        {
            Ok(l) => l,
            Err(_) => TcpListener::bind("0.0.0.0:0")
                .await
                .expect("bind ephemeral direct listener"),
        };
        let bound_port = listener.local_addr().map(|a| a.port()).unwrap_or(DEFAULT_DIRECT_LISTEN_PORT);
        self.direct_listen_port.store(bound_port, Ordering::Relaxed);

        // Spawn Direct TCP listener loop
        let state_tcp = Arc::clone(&self);
        let app_tcp = app.clone();
        tokio::spawn(async move {
            loop {
                match listener.accept().await {
                    Ok((stream, peer_addr)) => {
                        let st = Arc::clone(&state_tcp);
                        let ah = app_tcp.clone();
                        tokio::spawn(async move {
                            if let Ok(link) = kconnect_core::LanDirectLink::from_tcp(stream) {
                                let transport = SessionTransport::LanDirect(Arc::new(link));
                                let mut sid = [0u8; 16];
                                let _ = UnwrapErr(SysRng).try_fill_bytes(&mut sid);
                                // Wait: responder accepts session_id from ClientHello in direct TCP mode!
                                handle_inbound_transport(st, ah, transport, peer_addr.ip(), None).await;
                            }
                        });
                    }
                    Err(e) => {
                        warn!("Direct TCP accept error: {e}");
                        tokio::time::sleep(Duration::from_millis(100)).await;
                    }
                }
            }
        });

        // 2. Start LAN discovery if enabled
        let (lan_enabled, display_name) = {
            let s = self.settings.lock().await;
            (s.get().lan_discovery_enabled, s.get().display_name.clone())
        };
        if lan_enabled {
            self.restart_lan_discovery(&display_name, bound_port, app.clone())
                .await;
        }

        // 3. Connect to active server if configured (none by default!)
        self.restart_signaling_daemon(app).await;

        bound_port
    }

    pub async fn restart_lan_discovery(&self, display_name: &str, listen_port: u16, app: AppHandle) {
        {
            let mut guard = self.lan_service.lock().await;
            if let Some(old) = guard.take() {
                old.stop();
            }
        }
        match LanDiscoveryService::start(
            Arc::clone(&self.identity),
            display_name.to_string(),
            listen_port,
            0x0F,
            LAN_DISCOVERY_PORT,
            Duration::from_secs(3),
        )
        .await
        {
            Ok(svc) => {
                let cache = svc.cache();
                *self.lan_service.lock().await = Some(svc);
                // Forward LAN peer snapshots periodically to frontend
                tokio::spawn(async move {
                    let mut interval = tokio::time::interval(Duration::from_secs(3));
                    loop {
                        interval.tick().await;
                        let peers: Vec<LanPeerDto> = cache
                            .list()
                            .into_iter()
                            .map(lan_peer_to_dto)
                            .collect();
                        let _ = app.emit("kconnect://lan-peers", peers);
                    }
                });
            }
            Err(e) => {
                warn!("LAN Discovery UDP {LAN_DISCOVERY_PORT} unavailable ({e}); continuing without broadcast bind");
            }
        }
    }

    pub async fn stop_lan_discovery(&self) {
        let mut guard = self.lan_service.lock().await;
        if let Some(old) = guard.take() {
            old.stop();
        }
    }

    pub async fn stop_signaling_daemon(&self) {
        {
            let mut guard = self.signaling.lock().await;
            if let Some(h) = guard.take() {
                let _ = h.shutdown_tx.send(true);
            }
        }
        let task_opt = self.signaling_task.lock().await.take();
        if let Some(handle) = task_opt {
            let _ = tokio::time::timeout(Duration::from_secs(2), handle).await;
        }
    }

    pub fn ensure_signaling_daemon(
        self: &Arc<Self>,
        app: AppHandle,
    ) -> std::pin::Pin<Box<dyn std::future::Future<Output = ()> + Send + '_>> {
        Box::pin(async move {
            let active_server_id = {
                let srv = self.servers.lock().await;
                srv.active().map(|p| p.id.clone())
            };
            let Some(server_id) = active_server_id else {
                return;
            };
            let already_healthy = {
                let sig = self.signaling.lock().await;
                let task_running = self
                    .signaling_task
                    .lock()
                    .await
                    .as_ref()
                    .is_some_and(|h| !h.is_finished());
                task_running
                    && sig.as_ref().is_some_and(|h| {
                        h.active_server_id == server_id
                            && h.is_registered.load(Ordering::Acquire)
                    })
            };
            if !already_healthy {
                self.restart_signaling_daemon(app).await;
            }
        })
    }

    pub fn restart_signaling_daemon(
        self: &Arc<Self>,
        app: AppHandle,
    ) -> std::pin::Pin<Box<dyn std::future::Future<Output = ()> + Send + '_>> {
        self.restart_signaling_daemon_opt(Some(app))
    }

    pub(crate) fn restart_signaling_daemon_opt(
        self: &Arc<Self>,
        app: Option<AppHandle>,
    ) -> std::pin::Pin<Box<dyn std::future::Future<Output = ()> + Send + '_>> {
        Box::pin(async move {
        let _op_guard = self.signaling_op_lock.lock().await;
        self.stop_signaling_daemon().await;

        let active_profile = {
            let srv = self.servers.lock().await;
            srv.active().cloned()
        };
        let Some(profile) = active_profile else {
            self.update_server_status(app.as_ref(), ServerConnectionStatusDto::default())
                .await;
            return;
        };

        let token = {
            let srv = self.servers.lock().await;
            srv.load_token(&profile.id, &*self.keystore)
                .ok()
                .flatten()
                .map(|z| z.to_string())
        };

        let (shutdown_tx, shutdown_rx) = watch::channel(false);
        let (ping_tx, mut ping_rx) = mpsc::channel::<oneshot::Sender<Result<u32, String>>>(16);
        let (connect_tx, mut connect_rx) = mpsc::channel::<WanConnectRequest>(8);
        let udp_stun_port_shared = Arc::new(AtomicU16::new(0));
        let is_registered_shared = Arc::new(AtomicBool::new(false));

        *self.signaling.lock().await = Some(SignalingHandle {
            shutdown_tx,
            ping_tx,
            connect_tx,
            active_server_id: profile.id.clone(),
            udp_stun_port: Arc::clone(&udp_stun_port_shared),
            is_registered: Arc::clone(&is_registered_shared),
        });

        let state = Arc::clone(self);
        let handle = tokio::spawn(async move {
            let mut rx_shutdown = shutdown_rx;
            let network_changed_notify = Arc::new(Notify::new());

            // Poll local IPv4 interface candidates every 1.0s to detect VPN toggles / Wi-Fi drops immediately.
            let net_notify_watcher = Arc::clone(&network_changed_notify);
            let mut net_shutdown_rx = rx_shutdown.clone();
            let state_net = Arc::clone(&state);
            let app_net = app.clone();
            let srv_id_net = profile.id.clone();
            let srv_name_net = profile.name.clone();
            tokio::spawn(async move {
                let mut prev_ips = local_ipv4_snapshot();
                let mut poll = tokio::time::interval(Duration::from_millis(1000));
                poll.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
                loop {
                    tokio::select! {
                        _ = net_shutdown_rx.changed() => {
                            if *net_shutdown_rx.borrow() {
                                break;
                            }
                        }
                        _ = poll.tick() => {
                            let cur_ips = local_ipv4_snapshot();
                            if cur_ips.is_empty() && !prev_ips.is_empty() {
                                state_net
                                    .update_server_status(
                                        app_net.as_ref(),
                                        ServerConnectionStatusDto {
                                            server_id: Some(srv_id_net.clone()),
                                            server_name: Some(srv_name_net.clone()),
                                            state: "disconnected".to_string(),
                                            rtt_ms: None,
                                            detail: Some("Network offline".to_string()),
                                        },
                                    )
                                    .await;
                                net_notify_watcher.notify_one();
                            } else if cur_ips != prev_ips {
                                net_notify_watcher.notify_one();
                            }
                            prev_ips = cur_ips;
                        }
                    }
                }
            });

            const BACKOFF_STEPS_MS: [u64; 5] = [250, 500, 1000, 2000, 5000];
            let mut backoff_idx: usize = 0;
            let mut had_attempt = false;

            loop {
                is_registered_shared.store(false, Ordering::Release);
                udp_stun_port_shared.store(0, Ordering::Release);
                if *rx_shutdown.borrow() {
                    break;
                }
                let Ok(spk) = profile.spk_bytes() else {
                    state
                        .update_server_status(
                            app.as_ref(),
                            ServerConnectionStatusDto {
                                server_id: Some(profile.id.clone()),
                                server_name: Some(profile.name.clone()),
                                state: "disconnected".to_string(),
                                rtt_ms: None,
                                detail: Some("Invalid server public key".to_string()),
                            },
                        )
                        .await;
                    break;
                };
                let Ok(tls_cfg) = build_pq_tls_client_config(spk) else {
                    break;
                };
                let Ok(server_name) = server_name_for_host(&profile.host) else {
                    break;
                };

                state
                    .update_server_status(
                        app.as_ref(),
                        ServerConnectionStatusDto {
                            server_id: Some(profile.id.clone()),
                            server_name: Some(profile.name.clone()),
                            state: if had_attempt { "reconnecting" } else { "connecting" }
                                .to_string(),
                            rtt_ms: None,
                            detail: None,
                        },
                    )
                    .await;
                had_attempt = true;

                let reg_t0 = Instant::now();
                let reg_res = connect_and_register_signaling(
                    &profile.host,
                    profile.port,
                    spk,
                    tls_cfg,
                    server_name,
                    token.as_deref().unwrap_or(""),
                    &state.identity,
                )
                .await;

                let (mut tls, udp_stun_port) = match reg_res {
                    Ok(pair) => {
                        backoff_idx = 0;
                        pair
                    }
                    Err(err) => {
                        warn!(server = %profile.host, err = %err, "Signaling connect/register failed; backing off");
                        state
                            .update_server_status(
                                app.as_ref(),
                                ServerConnectionStatusDto {
                                    server_id: Some(profile.id.clone()),
                                    server_name: Some(profile.name.clone()),
                                    state: "disconnected".to_string(),
                                    rtt_ms: None,
                                    detail: Some(err.to_string()),
                                },
                            )
                            .await;
                        let delay = Duration::from_millis(BACKOFF_STEPS_MS[backoff_idx]);
                        backoff_idx = (backoff_idx + 1).min(BACKOFF_STEPS_MS.len() - 1);
                        tokio::select! {
                            _ = rx_shutdown.changed() => break,
                            _ = network_changed_notify.notified() => {
                                backoff_idx = 0;
                                continue;
                            }
                            _ = tokio::time::sleep(delay) => continue,
                        }
                    }
                };

                let reg_rtt_ms = reg_t0.elapsed().as_millis().min(u32::MAX as u128) as u32;
                {
                    let mut srv = state.servers.lock().await;
                    let _ = srv.update_rtt(&profile.id, reg_rtt_ms);
                }
                state
                    .update_server_status(
                        app.as_ref(),
                        ServerConnectionStatusDto {
                            server_id: Some(profile.id.clone()),
                            server_name: Some(profile.name.clone()),
                            state: "connected".to_string(),
                            rtt_ms: Some(reg_rtt_ms),
                            detail: None,
                        },
                    )
                    .await;

                udp_stun_port_shared.store(udp_stun_port, Ordering::Release);
                is_registered_shared.store(true, Ordering::Release);
                info!(server = %profile.host, rtt_ms = reg_rtt_ms, "Signaling daemon registered over PQ-TLS");

                let mut keepalive = tokio::time::interval(Duration::from_secs(3));
                keepalive.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
                keepalive.reset();
                let mut pong_watchdog = tokio::time::interval(Duration::from_millis(300));
                pong_watchdog.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
                let mut awaiting_pong_since: Option<Instant> = None;
                let mut keepalive_ping_sent_at: Option<Instant> = None;
                let mut last_reported_rtt: Option<u32> = Some(reg_rtt_ms);
                let mut pending_ping_reply: Option<(Instant, oneshot::Sender<Result<u32, String>>)> = None;
                let mut relay_takeover = false;
                let mut disconnect_detail: Option<String> = None;

                loop {
                    tokio::select! {
                        _ = rx_shutdown.changed() => {
                            if *rx_shutdown.borrow() {
                                is_registered_shared.store(false, Ordering::Release);
                                return;
                            }
                        }
                        _ = network_changed_notify.notified() => {
                            info!(server = %profile.host, "Network interface changed; dropping stale signaling TLS for immediate takeover reconnect");
                            disconnect_detail = Some("Network changed".to_string());
                            backoff_idx = 0;
                            break;
                        }
                        _ = pong_watchdog.tick() => {
                            if awaiting_pong_since.is_some_and(|t| t.elapsed() >= Duration::from_millis(2500)) {
                                warn!(server = %profile.host, "Signaling Pong timeout (2.5s); tearing down stale TLS transport");
                                disconnect_detail = Some("Server heartbeat timeout".to_string());
                                backoff_idx = 0;
                                break;
                            }
                        }
                        maybe_ping = ping_rx.recv() => {
                            if let Some(reply_tx) = maybe_ping {
                                let t0 = Instant::now();
                                if write_signaling_frame(&mut tls, &ServerSignalingMsg::Ping { timestamp_ms: now_unix_ms() }).await.is_ok() {
                                    pending_ping_reply = Some((t0, reply_tx));
                                    if awaiting_pong_since.is_none() {
                                        awaiting_pong_since = Some(t0);
                                    }
                                } else {
                                    disconnect_detail = Some("Ping write failed".to_string());
                                    let _ = reply_tx.send(Err("Ping write failed".into()));
                                    break;
                                }
                            }
                        }
                        maybe_connect = connect_rx.recv() => {
                            if let Some(req) = maybe_connect {
                                let outbound_req = ServerSignalingMsg::ConnectRequest {
                                    target_device_id: req.target_device_id,
                                    session_id: req.session_id,
                                    reflexive_candidates: req.reflexive_candidates,
                                };
                                if let Err(e) = write_signaling_frame(&mut tls, &outbound_req).await {
                                    let _ = req.reply_tx.send(Err(e.to_string()));
                                    break;
                                }

                                // Wait for matching ConnectAccept / ConnectReject / PeerOffline
                                let wait_res = tokio::time::timeout(Duration::from_secs(15), async {
                                    loop {
                                        tokio::select! {
                                            _ = rx_shutdown.changed() => {
                                                return Err("Signaling stopped".to_string());
                                            }
                                            frame_res = read_signaling_frame(&mut tls) => {
                                                let msg = frame_res.map_err(|e| e.to_string())?;
                                                match msg {
                                                    ServerSignalingMsg::ConnectAccept {
                                                        session_id: sid,
                                                        reflexive_candidates,
                                                        relay_ready,
                                                    } if sid == req.session_id => {
                                                        return Ok((reflexive_candidates, relay_ready));
                                                    }
                                                    ServerSignalingMsg::ConnectReject {
                                                        session_id: sid,
                                                        reason,
                                                    } if sid == req.session_id => {
                                                        return Err(format!("Peer rejected connection: {reason}"));
                                                    }
                                                    ServerSignalingMsg::PeerOffline { target_device_id: d } if d == req.target_device_id => {
                                                        return Err(format!("Peer {} is offline on server", d.formatted()));
                                                    }
                                                    ServerSignalingMsg::IncomingConnect { session_id: inc_sid, .. } => {
                                                        let _ = write_signaling_frame(
                                                            &mut tls,
                                                            &ServerSignalingMsg::ConnectReject {
                                                                session_id: inc_sid,
                                                                reason: "Busy".to_string(),
                                                            },
                                                        ).await;
                                                    }
                                                    ServerSignalingMsg::Pong { .. } => {
                                                        awaiting_pong_since = None;
                                                        if let Some((t0, tx)) = pending_ping_reply.take() {
                                                            let rtt = t0.elapsed().as_millis().min(u32::MAX as u128) as u32;
                                                            let _ = tx.send(Ok(rtt));
                                                        }
                                                    }
                                                    _ => {}
                                                }
                                            }
                                        }
                                    }
                                }).await;

                                match wait_res {
                                    Ok(Ok((peer_candidates, relay_ready))) => {
                                        let (take_tls_tx, take_tls_rx) = oneshot::channel();
                                        if req.reply_tx.send(Ok(WanConnectAcceptReady {
                                            peer_candidates,
                                            relay_ready,
                                            take_tls_tx,
                                        })).is_err() {
                                            continue;
                                        }
                                        // Wait up to 8s for Initiator to either succeed P2P QUIC or take TLS for BlindRelay
                                        let take_outcome = tokio::select! {
                                            _ = rx_shutdown.changed() => {
                                                is_registered_shared.store(false, Ordering::Release);
                                                return;
                                            }
                                            res = tokio::time::timeout(Duration::from_secs(8), take_tls_rx) => res,
                                        };
                                        if let Ok(Ok(Some(tls_return_tx))) = take_outcome {
                                            is_registered_shared.store(false, Ordering::Release);
                                            let _ = tls_return_tx.send(tls);
                                            relay_takeover = true;
                                            break;
                                        }
                                    }
                                    Ok(Err(e)) => {
                                        let _ = req.reply_tx.send(Err(e));
                                    }
                                    Err(_) => {
                                        let _ = req.reply_tx.send(Err("Timed out waiting for peer rendezvous".to_string()));
                                    }
                                }
                            }
                        }
                        _ = keepalive.tick() => {
                            if awaiting_pong_since.is_some_and(|t| t.elapsed() >= Duration::from_millis(2500)) {
                                warn!(server = %profile.host, "Signaling Pong overdue on keepalive tick; dropping stale TLS");
                                disconnect_detail = Some("Server heartbeat timeout".to_string());
                                backoff_idx = 0;
                                break;
                            }
                            let sent_at = Instant::now();
                            if write_signaling_frame(&mut tls, &ServerSignalingMsg::Ping { timestamp_ms: now_unix_ms() }).await.is_err() {
                                disconnect_detail = Some("Server connection lost".to_string());
                                break;
                            }
                            keepalive_ping_sent_at = Some(sent_at);
                            if awaiting_pong_since.is_none() {
                                awaiting_pong_since = Some(sent_at);
                            }
                        }
                        msg_res = read_signaling_frame(&mut tls) => {
                            let msg = match msg_res {
                                Ok(m) => m,
                                Err(e) => {
                                    disconnect_detail = Some(format!("Connection closed: {e}"));
                                    break;
                                }
                            };
                            match msg {
                                ServerSignalingMsg::Pong { .. } => {
                                    awaiting_pong_since = None;
                                    let live_rtt = if let Some((t0, tx)) = pending_ping_reply.take() {
                                        let rtt = t0.elapsed().as_millis().min(u32::MAX as u128) as u32;
                                        let _ = tx.send(Ok(rtt));
                                        Some(rtt)
                                    } else {
                                        keepalive_ping_sent_at
                                            .take()
                                            .map(|t0| t0.elapsed().as_millis().min(u32::MAX as u128) as u32)
                                    };
                                    if let Some(rtt) = live_rtt
                                        && last_reported_rtt.is_none_or(|p| p.abs_diff(rtt) >= 5)
                                    {
                                        last_reported_rtt = Some(rtt);
                                        state
                                            .update_server_status(
                                                app.as_ref(),
                                                ServerConnectionStatusDto {
                                                    server_id: Some(profile.id.clone()),
                                                    server_name: Some(profile.name.clone()),
                                                    state: "connected".to_string(),
                                                    rtt_ms: Some(rtt),
                                                    detail: None,
                                                },
                                            )
                                            .await;
                                    }
                                }
                                ServerSignalingMsg::IncomingConnect {
                                    from_device_id: _,
                                    session_id,
                                    reflexive_candidates,
                                    force_relay,
                                } => {
                                    // Check busy BEFORE sending ConnectAccept
                                    let is_busy = state.active_session.lock().await.is_some()
                                        || state.pending_incoming.lock().await.is_some()
                                        || state.pending_tofu.lock().await.is_some()
                                        || state.connect_in_progress.load(Ordering::Relaxed)
                                        || state.inbound_handshaking.load(Ordering::Relaxed);
                                    if is_busy {
                                        let reject = ServerSignalingMsg::ConnectReject {
                                            session_id,
                                            reason: "Busy".to_string(),
                                        };
                                        if write_signaling_frame(&mut tls, &reject).await.is_err() {
                                            break;
                                        }
                                        continue;
                                    }

                                    // Gather IPv4-matched STUN reflexive + local interface candidates on the UDP socket
                                    let mut our_candidates = Vec::new();
                                    let mut udp_opt: Option<UdpSocket> = None;
                                    if !force_relay && let Ok(udp) = UdpSocket::bind("0.0.0.0:0").await {
                                        let stun_sa_opt = if udp_stun_port > 0 {
                                            resolve_ipv4_stun_addr(&profile.host, udp_stun_port).await
                                        } else {
                                            None
                                        };
                                        if let Some(stun_sa) = stun_sa_opt {
                                            let mut fp_prefix = [0u8; 16];
                                            fp_prefix.copy_from_slice(&state.identity.identity_fp()[..16]);
                                            if let Ok(reflex) = probe_reflexive_addr_with_retries(
                                                &udp,
                                                stun_sa,
                                                fp_prefix,
                                                Duration::from_millis(600),
                                                2,
                                            ).await {
                                                our_candidates.push(reflex.to_string());
                                            }
                                        }
                                        if let Ok(local_addr) = udp.local_addr() {
                                            for local_cand in gather_local_ipv4_candidates(local_addr.port(), stun_sa_opt) {
                                                let s = local_cand.to_string();
                                                if !our_candidates.contains(&s) {
                                                    our_candidates.push(s);
                                                }
                                            }
                                        }
                                        udp_opt = Some(udp);
                                    }

                                    let accept = ServerSignalingMsg::ConnectAccept {
                                        session_id,
                                        reflexive_candidates: our_candidates,
                                        relay_ready: true,
                                    };
                                    if write_signaling_frame(&mut tls, &accept).await.is_err() {
                                        break;
                                    }

                                    // Punch UDP hole on BOTH peers on the exact UDP socket handed to quinn,
                                    // then race ep.accept() against RelayEnvelope arrival on tls!
                                    let parsed_cands: Vec<SocketAddr> = reflexive_candidates
                                        .iter()
                                        .filter_map(|s| s.parse::<SocketAddr>().ok())
                                        .filter(|sa| sa.is_ipv4() && sa.port() != 0 && !sa.ip().is_unspecified())
                                        .collect();

                                    let mut quic_ep_opt = None;
                                    if !force_relay && !parsed_cands.is_empty() && let Some(udp) = udp_opt {
                                        let punched_opt = punch_udp_hole(
                                            &udp,
                                            &parsed_cands,
                                            session_id,
                                            false,
                                            Duration::from_millis(1400),
                                        ).await;
                                        if punched_opt.is_some()
                                            && let Ok(std_udp) = udp.into_std()
                                            && let Ok(ep) = build_p2p_quic_endpoint(std_udp)
                                        {
                                            quic_ep_opt = Some(ep);
                                        }
                                    }

                                    enum ResponderRace {
                                        Quic(SessionTransport),
                                        RelayWithInitial(WireFrame),
                                        RelayPlain,
                                        TlsClosed,
                                    }

                                    let outcome = if let Some(ep) = quic_ep_opt {
                                        let race_fut = async {
                                            loop {
                                                tokio::select! {
                                                    inc_opt = ep.accept() => {
                                                        if let Some(inc) = inc_opt
                                                            && let Ok(conn) = inc.await
                                                            && let Ok(link) = QuicP2pLink::new(conn, false).await
                                                        {
                                                            break ResponderRace::Quic(SessionTransport::WanP2pQuic(Arc::new(link)));
                                                        }
                                                    }
                                                    frame_res = read_wire_frame(&mut tls) => {
                                                        match frame_res {
                                                            Ok(frame) if frame.kind == FrameKind::RelayEnvelope => {
                                                                break ResponderRace::RelayWithInitial(frame);
                                                            }
                                                            Ok(frame) if frame.kind == FrameKind::ServerSignaling => {
                                                                if let Ok(ServerSignalingMsg::Pong { .. }) = ServerSignalingMsg::decode(&frame.payload) {
                                                                    awaiting_pong_since = None;
                                                                    if let Some((t0, tx)) = pending_ping_reply.take() {
                                                                        let rtt = t0.elapsed().as_millis().min(u32::MAX as u128) as u32;
                                                                        let _ = tx.send(Ok(rtt));
                                                                    }
                                                                }
                                                            }
                                                            Ok(_) => {}
                                                            Err(_) => break ResponderRace::TlsClosed,
                                                        }
                                                    }
                                                }
                                            }
                                        };
                                        match tokio::time::timeout(Duration::from_secs(5), race_fut).await {
                                            Ok(res) => res,
                                            Err(_) => ResponderRace::RelayPlain,
                                        }
                                    } else {
                                        ResponderRace::RelayPlain
                                    };

                                    match outcome {
                                        ResponderRace::Quic(transport) => {
                                            if let Some(ah) = app.clone() {
                                                let st = Arc::clone(&state);
                                                tokio::spawn(async move {
                                                    handle_inbound_transport(
                                                        st,
                                                        ah,
                                                        transport,
                                                        IpAddr::V4(Ipv4Addr::UNSPECIFIED),
                                                        Some(session_id),
                                                    ).await;
                                                });
                                            }
                                        }
                                        ResponderRace::RelayWithInitial(initial_frame) => {
                                            is_registered_shared.store(false, Ordering::Release);
                                            let relay = Arc::new(BlindRelayLink::spawn_on_tls_with_initial_frame(
                                                session_id,
                                                tls,
                                                Some(initial_frame),
                                                None,
                                            ));
                                            let transport = SessionTransport::BlindRelay(relay);
                                            relay_takeover = true;
                                            if let Some(ah) = app.clone() {
                                                let st = Arc::clone(&state);
                                                tokio::spawn(async move {
                                                    handle_inbound_transport(
                                                        st,
                                                        ah,
                                                        transport,
                                                        IpAddr::V4(Ipv4Addr::UNSPECIFIED),
                                                        Some(session_id),
                                                    ).await;
                                                });
                                            }
                                            break;
                                        }
                                        ResponderRace::RelayPlain => {
                                            is_registered_shared.store(false, Ordering::Release);
                                            let relay = Arc::new(BlindRelayLink::spawn_on_tls(session_id, tls, None));
                                            let transport = SessionTransport::BlindRelay(relay);
                                            relay_takeover = true;
                                            if let Some(ah) = app.clone() {
                                                let st = Arc::clone(&state);
                                                tokio::spawn(async move {
                                                    handle_inbound_transport(
                                                        st,
                                                        ah,
                                                        transport,
                                                        IpAddr::V4(Ipv4Addr::UNSPECIFIED),
                                                        Some(session_id),
                                                    ).await;
                                                });
                                            }
                                            break;
                                        }
                                        ResponderRace::TlsClosed => {
                                            break;
                                        }
                                    }
                                }
                                _ => {}
                            }
                        }
                    }
                }

                is_registered_shared.store(false, Ordering::Release);
                if !relay_takeover {
                    state
                        .update_server_status(
                            app.as_ref(),
                            ServerConnectionStatusDto {
                                server_id: Some(profile.id.clone()),
                                server_name: Some(profile.name.clone()),
                                state: "disconnected".to_string(),
                                rtt_ms: None,
                                detail: disconnect_detail,
                            },
                        )
                        .await;
                }
                if relay_takeover {
                    backoff_idx = 0;
                    // Wait while relay session, pending prompts, or handshake run before reconnecting signaling
                    loop {
                        tokio::select! {
                            _ = rx_shutdown.changed() => return,
                            _ = tokio::time::sleep(Duration::from_secs(2)) => {
                                if state.active_session.lock().await.is_none()
                                    && state.pending_incoming.lock().await.is_none()
                                    && state.pending_tofu.lock().await.is_none()
                                    && !state.inbound_handshaking.load(Ordering::Relaxed)
                                    && !state.connect_in_progress.load(Ordering::Relaxed)
                                {
                                    break;
                                }
                            }
                        }
                    }
                }
            }
        });
        *self.signaling_task.lock().await = Some(handle);
        })
    }

    pub async fn test_server(&self, server_id: &str) -> Result<ServerTestResultDto, CoreError> {
        let (profile, token) = {
            let srv = self.servers.lock().await;
            let p = srv
                .get(server_id)
                .ok_or_else(|| CoreError::Store("server not found".into()))?
                .clone();
            let tok = srv
                .load_token(server_id, &*self.keystore)?
                .map(|z| z.to_string());
            (p, tok)
        };

        // If signaling daemon already holds an active registered connection to this server, ping through it
        let active_ping_tx = {
            let sig = self.signaling.lock().await;
            sig.as_ref()
                .filter(|h| {
                    h.active_server_id == server_id && h.is_registered.load(Ordering::Acquire)
                })
                .map(|h| h.ping_tx.clone())
        };

        if let Some(ping_tx) = active_ping_tx {
            let (tx, rx) = oneshot::channel();
            if ping_tx.send(tx).await.is_ok()
                && let Ok(Ok(Ok(rtt_ms))) = tokio::time::timeout(Duration::from_secs(5), rx).await
            {
                let mut srv = self.servers.lock().await;
                let _ = srv.update_rtt(server_id, rtt_ms);
                return Ok(ServerTestResultDto {
                    server_id: server_id.to_string(),
                    rtt_ms,
                    accepted: true,
                    reason: None,
                    observed_tcp_addr: format!("{}:{}", profile.host, profile.port),
                    udp_stun_port: 3478,
                    tls_kex: "X25519MLKEM768 (PQ-TLS 1.3)".to_string(),
                });
            }
        }

        let spk = profile.spk_bytes()?;
        let res = test_server_connection(
            &profile.host,
            profile.port,
            spk,
            token.as_deref(),
            &self.identity,
            Duration::from_secs(8),
        )
        .await?;

        if res.accepted {
            let mut srv = self.servers.lock().await;
            let _ = srv.update_rtt(server_id, res.rtt_ms);
        }

        Ok(ServerTestResultDto {
            server_id: server_id.to_string(),
            rtt_ms: res.rtt_ms,
            accepted: res.accepted,
            reason: res.reason,
            observed_tcp_addr: res.observed_tcp_addr,
            udp_stun_port: res.udp_stun_port,
            tls_kex: "X25519MLKEM768 (PQ-TLS 1.3)".to_string(),
        })
    }
}

struct BoolResetGuard(Arc<DesktopAppState>);
impl Drop for BoolResetGuard {
    fn drop(&mut self) {
        self.0.inbound_handshaking.store(false, Ordering::Relaxed);
    }
}

/// Handle an inbound Layer-2 connection (either direct LAN TCP or WAN P2P/Relay).
pub async fn handle_inbound_transport(
    state: Arc<DesktopAppState>,
    app: AppHandle,
    transport: SessionTransport,
    peer_ip: IpAddr,
    known_session_id: Option<[u8; 16]>,
) {
    // Reject if already in an active/pending session or an outbound connect is in progress
    if state.active_session.lock().await.is_some()
        || state.pending_incoming.lock().await.is_some()
        || state.pending_tofu.lock().await.is_some()
        || state.connect_in_progress.load(Ordering::Relaxed)
    {
        return;
    }

    if state
        .inbound_handshaking
        .compare_exchange(false, true, Ordering::SeqCst, Ordering::Relaxed)
        .is_err()
    {
        return;
    }
    let _hs_guard = BoolResetGuard(Arc::clone(&state));

    let (preferred_ciphers, unattended_enabled, privacy_on_unattended, default_full_drive_access) = {
        let s = state.settings.lock().await;
        let cfg = s.get();
        (
            cfg.preferred_ciphers.clone(),
            cfg.unattended_enabled,
            cfg.privacy_on_unattended,
            cfg.default_full_drive_access,
        )
    };

    let verifier_opt = if unattended_enabled {
        state.unattended_verifier.lock().await.clone()
    } else {
        None
    };

    let mut unattended_perms = PermissionProfile::interactive_default();
    unattended_perms.privacy_screen = privacy_on_unattended;
    unattended_perms.full_drive_access =
        default_full_drive_access && unattended_perms.file_transfer;

    // For Direct TCP where no Layer-1 signaling pre-negotiated session_id, peek ClientHello session_id
    let (transport, sid, _caller_fp_opt) = if let Some(ksid) = known_session_id {
        (transport, ksid, None)
    } else {
        match prepare_direct_tcp_session(transport).await {
            Ok(tuple) => tuple,
            Err(e) => {
                warn!("Direct TCP prepare failed: {e}");
                return;
            }
        }
    };

    // Snapshot pinned address-book fingerprints before responder handshake so WAN & LAN peers
    // are both TOFU-checked BEFORE unattended PermissionGrant is evaluated or sent.
    let fp_map: HashMap<DeviceId, [u8; 32]> = {
        let ab = state.address_book.lock().await;
        ab.list()
            .into_iter()
            .filter_map(|e| e.identity_fp.map(|fp| (e.device_id, fp)))
            .collect()
    };

    let mut engine = SessionEngine::new();
    let events = {
        let mut limiter = state.rate_limiter.lock().await;
        match engine
            .run_responder_handshake_with_lookup(
                &transport,
                &state.identity,
                sid,
                &preferred_ciphers,
                |peer_id| fp_map.get(&peer_id).copied(),
                verifier_opt.as_ref(),
                unattended_perms,
                &mut limiter,
                peer_ip,
            )
            .await
        {
            Ok(evs) => evs,
            Err(e) => {
                warn!("Inbound handshake failed: {e}");
                return;
            }
        }
    };

    for ev in events {
        match ev {
            SessionEvent::TofuKeyChangedAlert {
                peer_device_id,
                expected_fp,
                actual_fp,
                safety_number,
            } => {
                let payload = TofuKeyChangedPayload {
                    session_id_hex: hex_encode(&sid),
                    peer_device_id: peer_device_id.formatted(),
                    expected_fp_hex: hex_encode(&expected_fp),
                    actual_fp_hex: hex_encode(&actual_fp),
                    safety_number: safety_number.clone(),
                    is_incoming: true,
                };
                *state.pending_tofu.lock().await = Some(PendingTofuSession {
                    session_id: sid,
                    is_incoming: true,
                    peer_device_id,
                    expected_fp,
                    actual_fp,
                    safety_number,
                    transport_kind: transport.kind(),
                    requested: PermissionProfile::interactive_default(),
                    transport: transport.clone(),
                    engine: Arc::new(Mutex::new(engine)),
                });
                let _ = app.emit("kconnect://tofu-key-changed", payload);
                state.emit_session_state(&app).await;
                return;
            }
            SessionEvent::PermissionGranted(granted) => {
                let peer_fp = engine.peer_fp().unwrap_or([0u8; 32]);
                let peer_id = DeviceId::from_identity_fp(&peer_fp);
                let safety = engine.safety_number().unwrap_or_default().to_string();
                let engine_arc = Arc::new(Mutex::new(engine));
                activate_session_runtime(
                    Arc::clone(&state),
                    app,
                    sid,
                    false,
                    peer_id,
                    peer_fp,
                    safety,
                    transport,
                    engine_arc,
                    granted,
                )
                .await;
                return;
            }
            _ => {}
        }
    }

    // Interactive approval: wait briefly for Controller's PermissionRequest frame
    let requested = match tokio::time::timeout(Duration::from_secs(10), transport.recv_frame()).await
    {
        Ok(Ok(frame)) => match engine.handle_incoming_frame(&transport, frame).await {
            Ok(Some(SessionEvent::IncomingPermissionPrompt { requested, .. })) => requested,
            _ => PermissionProfile::interactive_default(),
        },
        _ => PermissionProfile::interactive_default(),
    };

    let peer_fp = engine.peer_fp().unwrap_or([0u8; 32]);
    let peer_id = DeviceId::from_identity_fp(&peer_fp);
    let safety_number = engine.safety_number().unwrap_or_default().to_string();
    let t_kind = transport.kind();

    let payload = IncomingSessionPayload {
        session_id_hex: hex_encode(&sid),
        peer_device_id: peer_id.formatted(),
        peer_fp_hex: hex_encode(&peer_fp),
        safety_number: safety_number.clone(),
        transport_kind: format_transport_kind(t_kind).to_string(),
        requested,
    };

    *state.pending_incoming.lock().await = Some(PendingIncomingSession {
        session_id: sid,
        peer_device_id: peer_id,
        peer_fp,
        safety_number,
        transport_kind: t_kind,
        requested,
        transport,
        engine: Arc::new(Mutex::new(engine)),
    });

    let _ = app.emit("kconnect://incoming-session", payload);
    bring_main_window_to_front(&app);
    state.emit_session_state(&app).await;
}

/// Pop the main K-Connect window to front when an incoming remote request arrives.
pub fn bring_main_window_to_front(app: &AppHandle) {
    if let Some(win) = app.get_webview_window("main") {
        let _ = win.unminimize();
        let _ = win.show();
        let _ = win.set_always_on_top(true);
        let _ = win.set_focus();
        let _ = win.request_user_attention(Some(UserAttentionType::Critical));
    }
}

pub fn release_main_window_topmost(app: &AppHandle) {
    if let Some(win) = app.get_webview_window("main") {
        let _ = win.set_always_on_top(false);
    }
}

/// Bridge a Direct TCP stream whose first `ClientHello` frame was peeked so `SessionEngine`
/// can run `run_responder_handshake` with the exact `ch.session_id`.
pub async fn prepare_direct_tcp_session(
    transport: SessionTransport,
) -> Result<(SessionTransport, [u8; 16], Option<[u8; 32]>), CoreError> {
    let ch_frame = loop {
        let f = transport.recv_frame().await?;
        if f.kind == FrameKind::SessionHandshake {
            break f;
        }
    };
    let (ch, _, _) = kconnect_crypto::ClientHello::decode_and_verify(&ch_frame.payload)?;
    let sid = ch.session_id;
    let caller_fp = kconnect_crypto::compute_identity_fp(
        &ch.client_id_ed25519_pk,
        &ch.client_id_mldsa65_pk,
    );

    let proxy_listener = TcpListener::bind("127.0.0.1:0").await?;
    let proxy_addr = proxy_listener.local_addr()?;
    let (client_res, accept_res) = tokio::join!(
        TcpStream::connect(proxy_addr),
        proxy_listener.accept()
    );
    let engine_tcp = client_res?;
    let (bridge_tcp, _) = accept_res?;
    let engine_link = Arc::new(kconnect_core::LanDirectLink::from_tcp(engine_tcp)?);
    let bridge_link = Arc::new(kconnect_core::LanDirectLink::from_tcp(bridge_tcp)?);

    // Feed the peeked ClientHello frame into the bridge
    bridge_link
        .send_frame(FrameKind::SessionHandshake, &ch_frame.payload)
        .await?;

    // Bidirectional frame pump between real `transport` and `bridge_link`
    let real_rx = transport.clone();
    let b_tx = Arc::clone(&bridge_link);
    tokio::spawn(async move {
        while let Ok(f) = real_rx.recv_frame().await {
            if b_tx.send_frame(f.kind, &f.payload).await.is_err() {
                break;
            }
        }
    });
    let real_tx = transport;
    let b_rx = bridge_link;
    tokio::spawn(async move {
        while let Ok(f) = b_rx.recv_frame().await {
            if real_tx.send_frame(f.kind, &f.payload, None).await.is_err() {
                break;
            }
        }
    });

    Ok((SessionTransport::LanDirect(engine_link), sid, Some(caller_fp)))
}

pub async fn send_encrypted_message(
    transport: &SessionTransport,
    engine: &Mutex<SessionEngine>,
    msg: &SessionMessage,
) -> Result<(), CoreError> {
    let frames = {
        let mut eng = engine.lock().await;
        eng.encrypt_outbound(msg)?
    };
    for (kind, payload, ch) in frames {
        transport.send_frame(kind, &payload, ch).await?;
    }
    Ok(())
}

pub async fn process_incoming_frame_lockfree(
    transport: &SessionTransport,
    engine: &Mutex<SessionEngine>,
    frame: WireFrame,
) -> Result<Option<SessionEvent>, CoreError> {
    let outcome = {
        let mut eng = engine.lock().await;
        eng.decrypt_and_process(frame)?
    };
    for (kind, payload, ch) in outcome.outbound_frames {
        transport.send_frame(kind, &payload, ch).await?;
    }
    Ok(outcome.event)
}

pub async fn resolve_ipv4_stun_addr(host: &str, port: u16) -> Option<SocketAddr> {
    if port == 0 {
        return None;
    }
    tokio::net::lookup_host((host, port))
        .await
        .ok()?
        .find(|sa| sa.is_ipv4())
}

pub fn gather_local_ipv4_candidates(local_port: u16, stun_addr: Option<SocketAddr>) -> Vec<SocketAddr> {
    if local_port == 0 {
        return Vec::new();
    }
    let mut probe_targets: Vec<SocketAddr> = Vec::with_capacity(5);
    if let Some(sa) = stun_addr
        && sa.is_ipv4()
    {
        probe_targets.push(sa);
    }
    for raw in ["1.1.1.1:80", "192.168.1.1:80", "10.0.0.1:80", "172.16.0.1:80"] {
        if let Ok(sa) = raw.parse::<SocketAddr>() {
            probe_targets.push(sa);
        }
    }

    let mut out = Vec::new();
    for target in probe_targets {
        if let Ok(sock) = std::net::UdpSocket::bind("0.0.0.0:0")
            && sock.connect(target).is_ok()
            && let Ok(local) = sock.local_addr()
            && let IpAddr::V4(v4) = local.ip()
            && !v4.is_loopback()
            && !v4.is_unspecified()
            && !v4.is_link_local()
        {
            let cand = SocketAddr::V4(SocketAddrV4::new(v4, local_port));
            if !out.contains(&cand) {
                out.push(cand);
            }
        }
    }
    out
}

#[allow(clippy::too_many_arguments)]
pub async fn activate_session_runtime(
    state: Arc<DesktopAppState>,
    app: AppHandle,
    session_id: [u8; 16],
    is_controller: bool,
    peer_device_id: DeviceId,
    peer_fp: [u8; 32],
    safety_number: String,
    transport: SessionTransport,
    engine: Arc<Mutex<SessionEngine>>,
    permissions: PermissionProfile,
) {
    let (shutdown_tx, shutdown_rx) = watch::channel(false);
    let transport_kind = transport.kind();
    let local_monitors = list_local_monitors();
    let selected_monitor_id = local_monitors
        .iter()
        .find(|m| m.is_primary)
        .or_else(|| local_monitors.first())
        .map(|m| m.id)
        .unwrap_or(1);

    let negotiated_cipher = engine
        .lock()
        .await
        .cipher_suite()
        .unwrap_or(CipherSuite::ChaCha20Poly1305);

    let force_idr = Arc::new(AtomicBool::new(true));
    let (perm_tx, perm_rx) = if is_controller {
        (None, None)
    } else {
        let (tx, rx) = watch::channel(permissions);
        (Some(tx), Some(rx))
    };

    #[cfg(windows)]
    let privacy_holder = if is_controller {
        None
    } else {
        Some(Arc::new(StdMutex::new(Some(
            kconnect_win_media::WinPrivacyController::new(),
        ))))
    };

    let runtime = ActiveSessionRuntime {
        session_id,
        is_controller,
        peer_device_id,
        peer_fp,
        safety_number,
        transport_kind,
        cipher_suite: negotiated_cipher,
        permissions,
        view_only: permissions.view_only,
        privacy_mode: permissions.privacy_screen,
        audio_enabled: permissions.audio,
        session_rtt_ms: None,
        monitors: if is_controller { Vec::new() } else { local_monitors.clone() },
        selected_monitor_id,
        transport: transport.clone(),
        engine: Arc::clone(&engine),
        shutdown_tx,
        permission_tx: perm_tx,
        force_idr: Arc::clone(&force_idr),
        #[cfg(windows)]
        privacy_holder: privacy_holder.clone(),
    };

    *state.active_session.lock().await = Some(runtime);
    {
        let allow_priv = state.settings.lock().await.get().allow_private_tunnel_targets;
        *state.tunnels.lock().await = TcpTunnelManager::new(allow_priv);
        *state.whiteboard.lock().await = WhiteboardManager::new();
    }

    if is_controller {
        // Spawn controller loops (including keyboard grab sink) BEFORE emitting "active"
        // so SessionViewport's mount-time set_keyboard_grab(true) never races ahead of sink registration.
        spawn_controller_loops(
            Arc::clone(&state),
            app.clone(),
            transport,
            engine,
            permissions,
            shutdown_rx,
        );
        state.emit_session_state(&app).await;
    } else {
        state.emit_session_state(&app).await;
        // Send initial MonitorList to controller outside mutex
        let _ = send_encrypted_message(
            &transport,
            &engine,
            &SessionMessage::MonitorList {
                monitors: local_monitors,
            },
        )
        .await;
        spawn_host_loops(
            state,
            app,
            transport,
            engine,
            permissions,
            perm_rx.expect("host perm_rx"),
            force_idr,
            #[cfg(windows)]
            privacy_holder.expect("host privacy_holder"),
            selected_monitor_id,
            shutdown_rx,
        )
        .await;
    }
}

#[cfg(windows)]
const MAX_SW_DECODE_QUEUE: usize = 3;

#[cfg(windows)]
struct SwQueuedFrame {
    is_keyframe: bool,
    data: Vec<u8>,
}

#[cfg(windows)]
struct SwDecodeQueueInner {
    frames: VecDeque<SwQueuedFrame>,
    closed: bool,
}

#[cfg(windows)]
struct SwDecodeQueue {
    inner: StdMutex<SwDecodeQueueInner>,
    cv: Condvar,
}

#[cfg(windows)]
impl SwDecodeQueue {
    fn new() -> Arc<Self> {
        Arc::new(Self {
            inner: StdMutex::new(SwDecodeQueueInner {
                frames: VecDeque::with_capacity(MAX_SW_DECODE_QUEUE),
                closed: false,
            }),
            cv: Condvar::new(),
        })
    }

    /// Bounded 3-slot queue with drop-stale-to-latest-keyframe policy.
    /// Returns `true` if frames were discarded without a keyframe recovery point
    /// so the caller should request an IDR keyframe.
    fn push(&self, is_keyframe: bool, data: Vec<u8>) -> bool {
        let mut guard = self.inner.lock().unwrap_or_else(|e| e.into_inner());
        if guard.closed {
            return false;
        }
        if is_keyframe {
            guard.frames.clear();
            guard.frames.push_back(SwQueuedFrame { is_keyframe: true, data });
            self.cv.notify_one();
            return false;
        }
        if guard.frames.len() < MAX_SW_DECODE_QUEUE {
            guard.frames.push_back(SwQueuedFrame {
                is_keyframe: false,
                data,
            });
            self.cv.notify_one();
            return false;
        }
        if let Some(kf_idx) = guard.frames.iter().rposition(|f| f.is_keyframe)
            && kf_idx > 0
        {
            guard.frames.drain(..kf_idx);
            if guard.frames.len() < MAX_SW_DECODE_QUEUE {
                guard.frames.push_back(SwQueuedFrame {
                    is_keyframe: false,
                    data,
                });
                self.cv.notify_one();
                return false;
            }
        }
        guard.frames.clear();
        self.cv.notify_one();
        true
    }

    fn pop_blocking(&self) -> Option<SwQueuedFrame> {
        let mut guard = self.inner.lock().unwrap_or_else(|e| e.into_inner());
        loop {
            if let Some(frame) = guard.frames.pop_front() {
                return Some(frame);
            }
            if guard.closed {
                return None;
            }
            guard = self.cv.wait(guard).unwrap_or_else(|e| e.into_inner());
        }
    }

    fn close(&self) {
        let mut guard = self.inner.lock().unwrap_or_else(|e| e.into_inner());
        guard.closed = true;
        guard.frames.clear();
        self.cv.notify_all();
    }
}

fn spawn_controller_loops(
    state: Arc<DesktopAppState>,
    app: AppHandle,
    transport: SessionTransport,
    engine: Arc<Mutex<SessionEngine>>,
    initial_permissions: PermissionProfile,
    mut shutdown_rx: watch::Receiver<bool>,
) {
    #[cfg(windows)]
    let dec_queue = SwDecodeQueue::new();
    #[cfg(windows)]
    let sw_need_idr = Arc::new(AtomicBool::new(false));
    #[cfg(windows)]
    {
        let dec_queue_worker = Arc::clone(&dec_queue);
        let st_dec = Arc::clone(&state);
        let need_idr_dec = Arc::clone(&sw_need_idr);
        std::thread::Builder::new()
            .name("kconnect-h264-dec".into())
            .spawn(move || {
                let mut dec = match kconnect_win_media::OpenH264Codec::new(16_000, 60) {
                    Ok(c) => c,
                    Err(e) => {
                        warn!("SW H.264 decoder init failed: {e}");
                        return;
                    }
                };
                let mut rgba_scratch = Vec::with_capacity(1920 * 1080 * 4);
                let mut yuv_scratch = Vec::with_capacity(1920 * 1080 * 3 / 2);
                while let Some(queued) = dec_queue_worker.pop_blocking() {
                    if need_idr_dec.load(Ordering::Acquire) && !queued.is_keyframe {
                        continue;
                    }
                    let prefer_yuv = st_dec.video_prefer_yuv.load(Ordering::Acquire);
                    if prefer_yuv {
                        match dec.decode_i420_into(&queued.data, &mut yuv_scratch) {
                            Ok(Some((w, h))) => {
                                if let Ok(ch_guard) = st_dec.video_channel.lock()
                                    && let Some(ch) = ch_guard.as_ref()
                                {
                                    let mut packet = Vec::with_capacity(12 + yuv_scratch.len());
                                    packet.extend_from_slice(b"KCYV");
                                    packet.extend_from_slice(&w.to_le_bytes());
                                    packet.extend_from_slice(&h.to_le_bytes());
                                    packet.extend_from_slice(&yuv_scratch);
                                    let _ = ch.send(ipc::InvokeResponseBody::Raw(packet));
                                }
                            }
                            Ok(None) => {}
                            Err(e) => {
                                warn!("SW H.264 I420 decode error (requesting IDR): {e}");
                                need_idr_dec.store(true, Ordering::Release);
                            }
                        }
                    } else {
                        match dec.decode_rgba_into(&queued.data, &mut rgba_scratch) {
                            Ok(Some((w, h))) => {
                                if let Ok(ch_guard) = st_dec.video_channel.lock()
                                    && let Some(ch) = ch_guard.as_ref()
                                {
                                    let mut packet = Vec::with_capacity(8 + rgba_scratch.len());
                                    packet.extend_from_slice(&w.to_le_bytes());
                                    packet.extend_from_slice(&h.to_le_bytes());
                                    packet.extend_from_slice(&rgba_scratch);
                                    let _ = ch.send(ipc::InvokeResponseBody::Raw(packet));
                                }
                            }
                            Ok(None) => {}
                            Err(e) => {
                                warn!("SW H.264 RGBA decode error (requesting IDR): {e}");
                                need_idr_dec.store(true, Ordering::Release);
                            }
                        }
                    }
                }
            })
            .ok();
    }

    #[cfg(windows)]
    let mut audio_sink_opt = match kconnect_win_media::CpalAudioSink::new() {
        Ok(sink) => Some(sink),
        Err(e) => {
            warn!("Audio playback sink unavailable: {e}");
            None
        }
    };

    crate::commands_features::spawn_clipboard_watcher(
        Arc::clone(&state),
        transport.clone(),
        Arc::clone(&engine),
        shutdown_rx.clone(),
    );
    let (tunnel_outbound_tx, tunnel_outbound_rx) = mpsc::channel::<SessionMessage>(128);
    crate::commands_features::spawn_tunnel_outbound_pump(
        transport.clone(),
        Arc::clone(&engine),
        tunnel_outbound_rx,
        shutdown_rx.clone(),
    );

    #[cfg(windows)]
    let controller_input_allowed = Arc::new(AtomicBool::new(
        initial_permissions.mouse_keyboard && !initial_permissions.view_only,
    ));
    #[cfg(not(windows))]
    let _ = initial_permissions;

    #[cfg(windows)]
    {
        let (kb_tx, mut kb_rx) =
            mpsc::channel::<kconnect_win_media::HookDispatchEvent>(256);
        kconnect_win_media::set_keyboard_grab_sink(Some(kb_tx));
        if controller_input_allowed.load(Ordering::Acquire)
            && kconnect_win_media::is_target_window_active()
        {
            state.viewport_grab_wanted.store(true, Ordering::Release);
            kconnect_win_media::set_keyboard_grab_enabled(true);
        }
        let st_kb = Arc::clone(&state);
        let app_kb = app.clone();
        let tr_kb = transport.clone();
        let eng_kb = Arc::clone(&engine);
        let kb_input_allowed = Arc::clone(&controller_input_allowed);
        let mut kb_shutdown_rx = shutdown_rx.clone();
        tokio::spawn(async move {
            let mut logged_first = false;
            loop {
                tokio::select! {
                    _ = kb_shutdown_rx.changed() => {
                        if *kb_shutdown_rx.borrow() {
                            break;
                        }
                    }
                    maybe_ev = kb_rx.recv() => {
                        let Some(dispatch_ev) = maybe_ev else { break; };
                        match dispatch_ev {
                            kconnect_win_media::HookDispatchEvent::EscapeChordReleased => {
                                info!("WH_KEYBOARD_LL escape chord (Ctrl+Alt+Shift+Esc) triggered; releasing local grab");
                                st_kb.viewport_grab_wanted.store(false, Ordering::Release);
                                let _ = send_encrypted_message(
                                    &tr_kb,
                                    &eng_kb,
                                    &SessionMessage::ReleaseAllKeys,
                                )
                                .await;
                                let _ = app_kb.emit(
                                    "kconnect://keyboard-grab-changed",
                                    serde_json::json!({
                                        "enabled": false,
                                        "reason": "escape_chord",
                                    }),
                                );
                            }
                            kconnect_win_media::HookDispatchEvent::Key(ev) => {
                                if !kb_input_allowed.load(Ordering::Acquire) {
                                    continue;
                                }
                                if !logged_first {
                                    logged_first = true;
                                    info!(
                                        scan_code = ev.scan_code,
                                        vk_code = ev.vk_code,
                                        extended = ev.extended,
                                        "WH_KEYBOARD_LL forwarded first captured key to host"
                                    );
                                }
                                let msg = SessionMessage::KeyEvent {
                                    scan_code: ev.scan_code,
                                    vk_code: ev.vk_code,
                                    extended: ev.extended,
                                    pressed: ev.pressed,
                                };
                                if let Err(e) = send_encrypted_message(&tr_kb, &eng_kb, &msg).await {
                                    warn!("Keyboard grab send failed: {e}");
                                    break;
                                }
                            }
                        }
                    }
                }
            }
        });
    }

    info!(transport = ?transport.kind(), "Controller session loops started");

    // Advertise DeskRT-style lossless 4:4:4 static refresh capability (scale_percent == 101)
    // and current user target bitrate/FPS immediately upon session start.
    {
        let st_hint = Arc::clone(&state);
        let tr_hint = transport.clone();
        let eng_hint = Arc::clone(&engine);
        tokio::spawn(async move {
            let (cfg_fps, cfg_kbps) = {
                let s = st_hint.settings.lock().await;
                (s.get().target_fps.clamp(10, 60), s.get().max_bitrate_kbps.clamp(400, 40_000))
            };
            let _ = send_encrypted_message(
                &tr_hint,
                &eng_hint,
                &SessionMessage::QualityHint {
                    target_fps: cfg_fps,
                    max_bitrate_kbps: cfg_kbps,
                    scale_percent: 101,
                },
            )
            .await;
        });
    }

    tokio::spawn(async move {
        let mut ping_interval = tokio::time::interval(Duration::from_secs(2));
        ping_interval.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
        let mut pending_ping: Option<(u64, Instant)> = None;
        let mut ping_seq: u64 = 1;
        let mut disconnect_reason: Option<String> = None;
        let mut last_sw_idr_req = Instant::now() - Duration::from_secs(5);
        let mut saw_first_video = false;

        loop {
            tokio::select! {
                _ = shutdown_rx.changed() => {
                    if *shutdown_rx.borrow() {
                        info!("Controller session loop shutting down cleanly");
                        break;
                    }
                }
                _ = ping_interval.tick() => {
                    let token = now_unix_ms() ^ ping_seq;
                    ping_seq = ping_seq.wrapping_add(1);
                    if send_encrypted_message(
                        &transport,
                        &engine,
                        &SessionMessage::Ping { timestamp_ms: token },
                    )
                    .await
                    .is_ok()
                    {
                        pending_ping = Some((token, Instant::now()));
                    }
                }
                frame_res = transport.recv_frame() => {
                    let frame = match frame_res {
                        Ok(f) => f,
                        Err(e) => {
                            let reason = format!("Connection closed while receiving data: {e}");
                            warn!("Controller recv_frame failed: {e}");
                            disconnect_reason = Some(reason);
                            break;
                        }
                    };
                    let ev = process_incoming_frame_lockfree(&transport, &engine, frame).await;
                    match ev {
                        Ok(Some(SessionEvent::PermissionGranted(granted))) => {
                            let mut emit_needed = false;
                            if let Some(active) = state.active_session.lock().await.as_mut() {
                                active.permissions = granted;
                                active.view_only = granted.view_only;
                                active.audio_enabled = granted.audio;
                                active.privacy_mode = granted.privacy_screen;
                                emit_needed = true;
                            }
                            #[cfg(windows)]
                            {
                                use kconnect_core::AudioSink as _;
                                let input_allowed = granted.mouse_keyboard && !granted.view_only;
                                controller_input_allowed.store(input_allowed, Ordering::Release);
                                if !input_allowed {
                                    state.viewport_grab_wanted.store(false, Ordering::Release);
                                    kconnect_win_media::set_keyboard_grab_enabled(false);
                                }
                                if !granted.audio {
                                    if let Some(mut sink) = audio_sink_opt.take() {
                                        let _ = sink.stop();
                                    }
                                } else if audio_sink_opt.is_none() {
                                    audio_sink_opt = kconnect_win_media::CpalAudioSink::new().ok();
                                }
                            }
                            if !granted.tcp_tunnel || granted.view_only {
                                state.features.close_all_tunnels(&state, &app).await;
                            }
                            if !granted.file_transfer {
                                state.features.cancel_all_transfers(&state, &app).await;
                            } else if !granted.full_drive_access {
                                state
                                    .features
                                    .cancel_out_of_sandbox_transfers(
                                        &state,
                                        Some(&app),
                                        &transport,
                                        &engine,
                                    )
                                    .await;
                            }
                            if emit_needed {
                                state.emit_session_state(&app).await;
                            }
                        }
                        Ok(Some(SessionEvent::Message(msg))) => match msg {
                            SessionMessage::MonitorList { monitors } => {
                                let primary = monitors.iter().find(|m| m.is_primary).or_else(|| monitors.first()).map(|m| m.id).unwrap_or(1);
                                if let Some(active) = state.active_session.lock().await.as_mut() {
                                    active.monitors = monitors;
                                    active.selected_monitor_id = primary;
                                }
                                state.emit_session_state(&app).await;
                            }
                            SessionMessage::PrivacyModeToggle { enabled } => {
                                if let Some(active) = state.active_session.lock().await.as_mut() {
                                    active.privacy_mode = enabled;
                                }
                                state.emit_session_state(&app).await;
                            }
                            SessionMessage::Ping { timestamp_ms } => {
                                let _ = send_encrypted_message(
                                    &transport,
                                    &engine,
                                    &SessionMessage::Pong { timestamp_ms },
                                )
                                .await;
                            }
                            SessionMessage::Pong { timestamp_ms } => {
                                if let Some((tok, t0)) = pending_ping
                                    && tok == timestamp_ms
                                {
                                    pending_ping = None;
                                    let rtt_ms = t0.elapsed().as_millis().min(u32::MAX as u128) as u32;
                                    let changed = if let Some(active) = state.active_session.lock().await.as_mut() {
                                        let prev = active.session_rtt_ms;
                                        active.session_rtt_ms = Some(rtt_ms);
                                        prev.is_none_or(|p| p.abs_diff(rtt_ms) >= 5)
                                    } else {
                                        false
                                    };
                                    if changed {
                                        state.emit_session_state(&app).await;
                                    }
                                }
                            }
                            SessionMessage::VideoFrame { monitor_id, width, height, is_keyframe, timestamp_us, codec, data } => {
                                if !saw_first_video {
                                    saw_first_video = true;
                                    info!(width, height, is_keyframe, ?codec, bytes = data.len(), "Controller received first VideoFrame");
                                }
                                if codec == kconnect_proto::VideoCodec::PngStill {
                                    if let Ok(ch_guard) = state.video_channel.lock()
                                        && let Some(ch) = ch_guard.as_ref()
                                    {
                                        let mut packet = Vec::with_capacity(12 + data.len());
                                        packet.extend_from_slice(b"KCPN");
                                        packet.extend_from_slice(&width.to_le_bytes());
                                        packet.extend_from_slice(&height.to_le_bytes());
                                        packet.extend_from_slice(&data);
                                        let _ = ch.send(ipc::InvokeResponseBody::Raw(packet));
                                    }
                                    continue;
                                }
                                if state.recording_active.load(Ordering::Relaxed)
                                {
                                    let _ = crate::commands_features::update_recording(
                                        &state, &app, Some((timestamp_us, is_keyframe, &data)),
                                    ).await;
                                }
                                if state.video_prefer_h264.load(Ordering::Acquire) {
                                    if let Ok(ch_guard) = state.video_channel.lock()
                                        && let Some(ch) = ch_guard.as_ref()
                                    {
                                        let mut packet = Vec::with_capacity(21 + data.len());
                                        packet.extend_from_slice(b"KC26");
                                        packet.extend_from_slice(&width.to_le_bytes());
                                        packet.extend_from_slice(&height.to_le_bytes());
                                        packet.extend_from_slice(&timestamp_us.to_le_bytes());
                                        packet.push(u8::from(is_keyframe));
                                        packet.extend_from_slice(&data);
                                        let _ = ch.send(ipc::InvokeResponseBody::Raw(packet));
                                    }
                                } else {
                                    #[cfg(windows)]
                                    {
                                        if is_keyframe {
                                            sw_need_idr.store(false, Ordering::Release);
                                        }
                                        if sw_need_idr.load(Ordering::Acquire) {
                                            if last_sw_idr_req.elapsed() > Duration::from_millis(250) {
                                                last_sw_idr_req = Instant::now();
                                                let _ = send_encrypted_message(
                                                    &transport,
                                                    &engine,
                                                    &SessionMessage::RequestKeyframe { monitor_id },
                                                )
                                                .await;
                                            }
                                        } else if dec_queue.push(is_keyframe, data) {
                                            warn!("SW decode queue saturated; dropped stale deltas and requesting IDR");
                                            sw_need_idr.store(true, Ordering::Release);
                                            if last_sw_idr_req.elapsed() > Duration::from_millis(250) {
                                                last_sw_idr_req = Instant::now();
                                                let _ = send_encrypted_message(
                                                    &transport,
                                                    &engine,
                                                    &SessionMessage::RequestKeyframe { monitor_id },
                                                )
                                                .await;
                                            }
                                        }
                                    }
                                    #[cfg(not(windows))]
                                    let _ = (monitor_id, width, height, is_keyframe, data, &mut last_sw_idr_req);
                                }
                            }
                            SessionMessage::AudioFrame { sample_rate, channels, format, data, .. } => {
                                let enabled = state
                                    .active_session
                                    .lock()
                                    .await
                                    .as_ref()
                                    .is_some_and(|a| a.permissions.audio && a.audio_enabled);
                                #[cfg(windows)]
                                if enabled && let Some(sink) = audio_sink_opt.as_mut() {
                                    use kconnect_core::AudioSink as _;
                                    let _ = sink.push_audio(sample_rate, channels, format, &data);
                                }
                                #[cfg(not(windows))]
                                let _ = (enabled, sample_rate, channels, format, data);
                            }
                            SessionMessage::TunnelOpen { .. } | SessionMessage::WolRelayReq { .. } => {
                                warn!("Ignored host-only Channel 8/9 request on controller");
                            }
                            other => {
                                if let Some(unhandled) = crate::commands_features::handle_incoming_feature_message(
                                    &state,
                                    &app,
                                    &transport,
                                    &engine,
                                    &tunnel_outbound_tx,
                                    other,
                                )
                                .await
                                {
                                    let _ = app.emit("kconnect://session-message", unhandled);
                                }
                            }
                        },
                        Ok(Some(SessionEvent::Disconnected(reason))) => {
                            info!(reason = %reason, "Controller received Disconnect from host");
                            disconnect_reason = Some(reason);
                            break;
                        }
                        Err(e) => {
                            let reason = format!("Session protocol/crypto error: {e}");
                            warn!("Controller decrypt_and_process failed: {e}");
                            disconnect_reason = Some(reason);
                            break;
                        }
                        _ => {}
                    }
                }
            }
        }
        #[cfg(windows)]
        if let Some(mut sink) = audio_sink_opt.take() {
            use kconnect_core::AudioSink as _;
            let _ = sink.stop();
        }
        #[cfg(windows)]
        {
            dec_queue.close();
            controller_input_allowed.store(false, Ordering::Release);
            state.viewport_grab_wanted.store(false, Ordering::Release);
            kconnect_win_media::set_keyboard_grab_enabled(false);
            kconnect_win_media::set_keyboard_grab_sink(None);
        }
        state.features.reset_on_session_end(&state, &app).await;
        *state.active_session.lock().await = None;
        if let Some(reason) = disconnect_reason {
            let _ = app.emit(
                "kconnect://session-state",
                SessionStateDto {
                    state: "disconnected".into(),
                    detail: Some(reason),
                    ..Default::default()
                },
            );
        } else {
            state.emit_session_state(&app).await;
        }
        if state.servers.lock().await.active().is_some() {
            Box::pin(state.ensure_signaling_daemon(app.clone())).await;
        }
    });
}

#[cfg(windows)]
#[allow(clippy::too_many_arguments)]
fn start_host_video_worker(
    app: AppHandle,
    state: Arc<DesktopAppState>,
    transport: SessionTransport,
    engine: Arc<Mutex<SessionEngine>>,
    capturer_holder: Arc<StdMutex<Option<kconnect_win_media::WinScreenCapturer>>>,
    force_idr: Arc<AtomicBool>,
    peer_supports_sharp_still: Arc<AtomicBool>,
    target_quality: Arc<StdMutex<(u32, u8, u32)>>,
    quality_dirty: Arc<AtomicBool>,
    monitor_id: u32,
    fps: u8,
    bitrate: u32,
    max_encode_width: u32,
) -> Option<(watch::Sender<bool>, Arc<kconnect_win_media::capture::LatestFrameSlot>)> {
    let latest_slot = kconnect_win_media::capture::LatestFrameSlot::new();
    let (recycle_tx, recycle_rx) = kconnect_win_media::WinScreenCapturer::create_recycle_pool();
    let mut cap = kconnect_win_media::WinScreenCapturer::new(fps);
    if let Err(e) = cap.start_capture_latest(monitor_id, Arc::clone(&latest_slot), Some(recycle_rx)) {
        warn!("Host video capture start failed: {e}");
        return None;
    }
    *capturer_holder.lock().unwrap() = Some(cap);
    force_idr.store(true, Ordering::Release);

    let (vid_stop_tx, mut vid_stop_rx) = watch::channel(false);
    let (enc_tx, mut enc_rx) = mpsc::channel::<SessionMessage>(4);

    let tr_pressure = transport.clone();
    let enc_stop_rx = vid_stop_rx.clone();
    let idr_flag = Arc::clone(&force_idr);
    let still_cap_flag = Arc::clone(&peer_supports_sharp_still);
    let tq_enc = Arc::clone(&target_quality);
    let qd_enc = Arc::clone(&quality_dirty);
    let slot_enc = Arc::clone(&latest_slot);

    std::thread::Builder::new()
        .name("kconnect-h264-enc".into())
        .spawn(move || {
            let mut codec = kconnect_win_media::HybridH264Encoder::new(bitrate, fps);
            codec.set_max_encode_width(max_encode_width);
            let mut logged_raw = false;
            let mut logged_backend = false;
            let mut last_raw: Option<kconnect_core::RawBgraFrame> = None;
            let mut still_sent_for_last = true;
            let mut wake_seq: u64 = 0;

            loop {
                let wait_outcome =
                    slot_enc.wait_or_take_timeout(&mut wake_seq, Duration::from_millis(200));
                if *enc_stop_rx.borrow() {
                    break;
                }
                let had_new_frame = match wait_outcome {
                    kconnect_win_media::capture::LatestFrameWait::Closed => break,
                    kconnect_win_media::capture::LatestFrameWait::Frame(mut newer) => {
                        while let Some(even_newer) = slot_enc.try_take() {
                            let _ = recycle_tx.try_send(newer.bgra);
                            newer = even_newer;
                        }
                        if !logged_raw {
                            logged_raw = true;
                            info!(
                                width = newer.width,
                                height = newer.height,
                                stride = newer.stride,
                                bytes = newer.bgra.len(),
                                "Host captured first raw frame"
                            );
                        }
                        if let Some(prev) = last_raw.replace(newer) {
                            let _ = recycle_tx.try_send(prev.bgra);
                        }
                        still_sent_for_last = false;
                        true
                    }
                    kconnect_win_media::capture::LatestFrameWait::Timeout => {
                        if !still_sent_for_last
                            && still_cap_flag.load(Ordering::Acquire)
                            && tr_pressure.video_queue_pressure() == 0
                            && let Some(raw) = last_raw.as_ref()
                            && let Some(png_bytes) = kconnect_win_media::encode_bgra_sharp_png(
                                raw.width,
                                raw.height,
                                raw.stride,
                                &raw.bgra,
                                1_500_000,
                            )
                        {
                            let msg = SessionMessage::VideoFrame {
                                monitor_id: raw.monitor_id,
                                width: raw.width,
                                height: raw.height,
                                timestamp_us: raw.timestamp_us,
                                is_keyframe: true,
                                codec: kconnect_proto::VideoCodec::PngStill,
                                data: png_bytes,
                            };
                            if enc_tx.try_send(msg).is_ok() {
                                still_sent_for_last = true;
                            }
                        }
                        false
                    }
                    kconnect_win_media::capture::LatestFrameWait::Woken => false,
                };

                if qd_enc.swap(false, Ordering::AcqRel)
                    && let Ok(q) = tq_enc.lock()
                {
                    let _ = codec.reconfigure_bitrate(q.0, q.1);
                    codec.set_max_encode_width(q.2);
                }

                let idr = idr_flag.swap(false, Ordering::AcqRel);
                if !had_new_frame && !idr {
                    continue;
                }

                // Pre-check transport backpressure before encoding delta frames:
                // skip delta encode cleanly without touching reference chain or forcing IDR.
                if tr_pressure.video_queue_pressure() >= 2 && !idr && !idr_flag.load(Ordering::Acquire) {
                    continue;
                }

                let Some(raw) = last_raw.as_ref() else {
                    continue;
                };
                let enc_res = codec.encode_bgra(raw.width, raw.height, raw.stride, &raw.bgra, idr);
                let frame_mon_id = raw.monitor_id;
                let frame_ts_us = raw.timestamp_us;
                match enc_res {
                    Ok(Some(enc)) => {
                        if !logged_backend {
                            logged_backend = true;
                            info!(
                                backend = %codec.backend_name(),
                                width = enc.width,
                                height = enc.height,
                                "Host video encoder streaming"
                            );
                        }
                        if enc.data.is_empty() {
                            continue;
                        }
                        let msg = SessionMessage::VideoFrame {
                            monitor_id: frame_mon_id,
                            width: enc.width,
                            height: enc.height,
                            timestamp_us: frame_ts_us,
                            is_keyframe: enc.is_keyframe,
                            codec: kconnect_proto::VideoCodec::H264,
                            data: enc.data,
                        };
                        match enc_tx.try_send(msg) {
                            Ok(()) => {}
                            Err(mpsc::error::TrySendError::Full(_)) => {
                                // Encoder already advanced reference picture state; request IDR on next frame.
                                idr_flag.store(true, Ordering::Release);
                            }
                            Err(mpsc::error::TrySendError::Closed(_)) => break,
                        }
                    }
                    Ok(None) => continue,
                    Err(e) => {
                        warn!("Host video encode frame failed: {e}");
                    }
                }
            }

            if let Some(prev) = last_raw.take() {
                let _ = recycle_tx.try_send(prev.bgra);
            }
        })
        .ok();

    let slot_stop = Arc::clone(&latest_slot);
    tokio::spawn(async move {
        let mut logged_sent = false;
        loop {
            tokio::select! {
                _ = vid_stop_rx.changed() => {
                    if *vid_stop_rx.borrow() {
                        slot_stop.close();
                        break;
                    }
                }
                maybe_msg = enc_rx.recv() => {
                    let Some(msg) = maybe_msg else { break; };
                    if !logged_sent
                        && let SessionMessage::VideoFrame { width, height, is_keyframe, ref data, .. } = msg
                    {
                        logged_sent = true;
                        info!(width, height, is_keyframe, bytes = data.len(), "Host sent first VideoFrame");
                    }
                    if state.recording_active.load(Ordering::Relaxed)
                        && let SessionMessage::VideoFrame { is_keyframe, timestamp_us, codec, ref data, .. } = msg
                        && codec == kconnect_proto::VideoCodec::H264
                    {
                        let _ = crate::commands_features::update_recording(
                            &state, &app, Some((timestamp_us, is_keyframe, data)),
                        ).await;
                    }
                    if let Err(e) = send_encrypted_message(&transport, &engine, &msg).await {
                        warn!("Host video worker send failed: {e}");
                        slot_stop.close();
                        break;
                    }
                }
            }
        }
    });

    Some((vid_stop_tx, latest_slot))
}

#[cfg(windows)]
fn start_host_audio_worker(
    state: Arc<DesktopAppState>,
    transport: SessionTransport,
    engine: Arc<Mutex<SessionEngine>>,
    audio_holder: Arc<StdMutex<Option<kconnect_win_media::WasapiLoopbackSource>>>,
) -> Option<watch::Sender<bool>> {
    use kconnect_core::AudioSource as _;
    let (aud_tx, aud_rx) = std::sync::mpsc::sync_channel::<kconnect_core::RawAudioChunk>(16);
    let mut audio_src = kconnect_win_media::WasapiLoopbackSource::new();
    if let Err(e) = audio_src.start_loopback(aud_tx) {
        warn!("Host WASAPI loopback start failed: {e}");
        return None;
    }
    *audio_holder.lock().unwrap() = Some(audio_src);

    let (aud_stop_tx, mut aud_stop_rx) = watch::channel(false);
    let (aud_async_tx, mut aud_async_rx) = mpsc::channel::<SessionMessage>(16);
    std::thread::Builder::new()
        .name("kconnect-wasapi-bridge".into())
        .spawn(move || {
            while let Ok(chunk) = aud_rx.recv() {
                let msg = SessionMessage::AudioFrame {
                    sample_rate: chunk.sample_rate,
                    channels: chunk.channels,
                    timestamp_us: chunk.timestamp_us,
                    format: chunk.format,
                    data: chunk.data,
                };
                if aud_async_tx.blocking_send(msg).is_err() {
                    break;
                }
            }
        })
        .ok();

    tokio::spawn(async move {
        loop {
            tokio::select! {
                _ = aud_stop_rx.changed() => {
                    if *aud_stop_rx.borrow() {
                        break;
                    }
                }
                maybe_msg = aud_async_rx.recv() => {
                    let Some(msg) = maybe_msg else { break; };
                    let audio_enabled = state
                        .active_session
                        .lock()
                        .await
                        .as_ref()
                        .is_some_and(|a| a.permissions.audio && a.audio_enabled);
                    if !audio_enabled {
                        continue;
                    }
                    if let Err(e) = send_encrypted_message(&transport, &engine, &msg).await {
                        warn!("Host audio worker send failed: {e}");
                        break;
                    }
                }
            }
        }
    });

    Some(aud_stop_tx)
}

#[allow(clippy::too_many_arguments)]
async fn spawn_host_loops(
    state: Arc<DesktopAppState>,
    app: AppHandle,
    transport: SessionTransport,
    engine: Arc<Mutex<SessionEngine>>,
    initial_permissions: PermissionProfile,
    mut perm_rx: watch::Receiver<PermissionProfile>,
    force_idr: Arc<AtomicBool>,
    #[cfg(windows)] privacy_holder: Arc<StdMutex<Option<kconnect_win_media::WinPrivacyController>>>,
    initial_monitor: u32,
    mut shutdown_rx: watch::Receiver<bool>,
) {
    #[cfg(windows)]
    let capturer_holder: Arc<StdMutex<Option<kconnect_win_media::WinScreenCapturer>>> =
        Arc::new(StdMutex::new(None));
    #[cfg(windows)]
    let audio_holder: Arc<StdMutex<Option<kconnect_win_media::WasapiLoopbackSource>>> =
        Arc::new(StdMutex::new(None));

    crate::commands_features::spawn_clipboard_watcher(
        Arc::clone(&state),
        transport.clone(),
        Arc::clone(&engine),
        shutdown_rx.clone(),
    );
    let (tunnel_outbound_tx, tunnel_outbound_rx) = mpsc::channel::<SessionMessage>(128);
    crate::commands_features::spawn_tunnel_outbound_pump(
        transport.clone(),
        Arc::clone(&engine),
        tunnel_outbound_rx,
        shutdown_rx.clone(),
    );

    let (raw_base_fps, raw_base_bitrate) = {
        let s = state.settings.lock().await;
        (s.get().target_fps, s.get().max_bitrate_kbps)
    };
    let is_direct_transport = matches!(
        transport.kind(),
        TransportKind::LanDirect | TransportKind::WanP2pQuic
    );
    let cfg_bitrate = raw_base_bitrate.clamp(400, 40_000);
    let cfg_fps = raw_base_fps.clamp(10, 60);
    // LAN/P2P starts crisp at 25-40 Mbps @ 60 FPS & 2560px (native 4K on HW MFT);
    // BlindRelay starts at 4-10 Mbps and ramps cleanly without false RTT-floor drops.
    let (base_bitrate, base_fps, base_max_width) = if is_direct_transport {
        (cfg_bitrate.max(25_000).min(40_000), cfg_fps.clamp(15, 60), 2560u32)
    } else {
        (cfg_bitrate.min(10_000).max(4_000), cfg_fps, 2560u32)
    };
    let target_quality = Arc::new(StdMutex::new((base_bitrate, base_fps, base_max_width)));
    let quality_dirty = Arc::new(AtomicBool::new(false));
    let peer_supports_sharp_still = Arc::new(AtomicBool::new(false));
    let configured_quality = Arc::new(StdMutex::new((cfg_bitrate, cfg_fps)));

    #[cfg(windows)]
    let (mut video_stop_tx, mut video_latest_slot) = if initial_permissions.view_screen {
        match start_host_video_worker(
            app.clone(),
            Arc::clone(&state),
            transport.clone(),
            Arc::clone(&engine),
            Arc::clone(&capturer_holder),
            Arc::clone(&force_idr),
            Arc::clone(&peer_supports_sharp_still),
            Arc::clone(&target_quality),
            Arc::clone(&quality_dirty),
            initial_monitor,
            base_fps,
            base_bitrate,
            base_max_width,
        ) {
            Some((tx, slot)) => (Some(tx), Some(slot)),
            None => (None, None),
        }
    } else {
        (None, None)
    };

    #[cfg(not(windows))]
    let _ = (initial_monitor, &force_idr, &target_quality, &quality_dirty);

    #[cfg(windows)]
    let mut audio_stop_tx = if initial_permissions.audio {
        start_host_audio_worker(
            Arc::clone(&state),
            transport.clone(),
            Arc::clone(&engine),
            Arc::clone(&audio_holder),
        )
    } else {
        None
    };

    // Enable privacy curtain if initial permission requested it
    #[cfg(windows)]
    if initial_permissions.privacy_screen
        && let Ok(mut guard) = privacy_holder.lock()
        && let Some(priv_ctrl) = guard.as_mut()
    {
        use kconnect_core::PrivacyController as _;
        let _ = priv_ctrl.set_privacy_screen(true);
    }

    // Host incoming command/input loop
    tokio::spawn(async move {
        #[cfg(windows)]
        let mut injector = kconnect_win_media::WinInputInjector::new();
        #[cfg(windows)]
        injector.set_protect_own_window(true);
        let mut current_perms = initial_permissions;
        let mut current_monitor = initial_monitor;
        let mut ping_interval = tokio::time::interval(Duration::from_secs(2));
        ping_interval.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
        let mut pending_ping: Option<(u64, Instant)> = None;
        let mut ping_seq: u64 = 1;
        let latest_rtt_ms = Arc::new(AtomicU32::new(0));
        let mut ewma_rtt_ms: Option<u32> = None;
        let mut baseline_rtt_ms: Option<u32> = None;
        let mut last_decrease = Instant::now() - Duration::from_secs(10);
        let mut clean_window_start: Option<Instant> = None;
        let mut disconnect_reason: Option<String> = None;
        info!(transport = ?transport.kind(), "Host session loops started");

        loop {
            tokio::select! {
                _ = shutdown_rx.changed() => {
                    if *shutdown_rx.borrow() {
                        info!("Host session loop shutting down cleanly");
                        break;
                    }
                }
                Ok(()) = perm_rx.changed() => {
                    let new_perms = *perm_rx.borrow_and_update();
                    let prev_perms = current_perms;
                    current_perms = new_perms;

                    if !new_perms.mouse_keyboard || new_perms.view_only {
                        #[cfg(windows)]
                        {
                            use kconnect_core::InputInjector as _;
                            let _ = crate::ipc_client::try_inject_elevated_input(&SessionMessage::ReleaseAllKeys);
                            let _ = injector.release_all_keys();
                        }
                    }

                    #[cfg(windows)]
                    if let Ok(mut pg) = privacy_holder.lock()
                        && let Some(pc) = pg.as_mut()
                    {
                        use kconnect_core::PrivacyController as _;
                        let _ = pc.set_privacy_screen(new_perms.privacy_screen);
                    }

                    #[cfg(windows)]
                    {
                        if !new_perms.view_screen && prev_perms.view_screen {
                            if let Some(tx) = video_stop_tx.take() {
                                let _ = tx.send(true);
                            }
                            if let Some(slot) = video_latest_slot.take() {
                                slot.close();
                            }
                            if let Ok(mut cg) = capturer_holder.lock()
                                && let Some(mut cap) = cg.take()
                            {
                                use kconnect_core::VideoSource as _;
                                let _ = cap.stop();
                            }
                        } else if new_perms.view_screen && (!prev_perms.view_screen || video_stop_tx.is_none()) {
                            let (q_kbps, q_fps, q_max_w) = target_quality
                                .lock()
                                .map(|g| *g)
                                .unwrap_or((base_bitrate, base_fps, base_max_width));
                            if let Some((tx, slot)) = start_host_video_worker(
                                app.clone(),
                                Arc::clone(&state),
                                transport.clone(),
                                Arc::clone(&engine),
                                Arc::clone(&capturer_holder),
                                Arc::clone(&force_idr),
                                Arc::clone(&peer_supports_sharp_still),
                                Arc::clone(&target_quality),
                                Arc::clone(&quality_dirty),
                                current_monitor,
                                q_fps,
                                q_kbps,
                                q_max_w,
                            ) {
                                video_stop_tx = Some(tx);
                                video_latest_slot = Some(slot);
                            }
                        }

                        if !new_perms.audio && prev_perms.audio {
                            if let Some(tx) = audio_stop_tx.take() {
                                let _ = tx.send(true);
                            }
                            if let Ok(mut ag) = audio_holder.lock()
                                && let Some(mut aud) = ag.take()
                            {
                                use kconnect_core::AudioSource as _;
                                let _ = aud.stop();
                            }
                        } else if new_perms.audio && (!prev_perms.audio || audio_stop_tx.is_none()) {
                            audio_stop_tx = start_host_audio_worker(
                                Arc::clone(&state),
                                transport.clone(),
                                Arc::clone(&engine),
                                Arc::clone(&audio_holder),
                            );
                        }
                    }
                    let _ = prev_perms;
                }
                _ = ping_interval.tick() => {
                    let token = now_unix_ms() ^ ping_seq;
                    ping_seq = ping_seq.wrapping_add(1);
                    if send_encrypted_message(
                        &transport,
                        &engine,
                        &SessionMessage::Ping { timestamp_ms: token },
                    )
                    .await
                    .is_ok()
                    {
                        pending_ping = Some((token, Instant::now()));
                    }
                }
                frame_res = transport.recv_frame() => {
                    let frame = match frame_res {
                        Ok(f) => f,
                        Err(e) => {
                            let reason = format!("Connection closed while receiving data: {e}");
                            warn!("Host recv_frame failed: {e}");
                            disconnect_reason = Some(reason);
                            break;
                        }
                    };
                    let ev = process_incoming_frame_lockfree(&transport, &engine, frame).await;
                    match ev {
                        Ok(Some(SessionEvent::Message(msg))) => match msg {
                            SessionMessage::SelectMonitor { monitor_id } => {
                                if !current_perms.view_screen {
                                    continue;
                                }
                                current_monitor = monitor_id;
                                #[cfg(windows)]
                                if let Ok(mut cap_g) = capturer_holder.lock()
                                    && let Some(cap) = cap_g.as_mut()
                                {
                                    let _ = cap.switch_monitor(monitor_id);
                                    force_idr.store(true, Ordering::Release);
                                    if let Some(slot) = video_latest_slot.as_ref() {
                                        slot.wake();
                                    }
                                }
                                if let Some(active) = state.active_session.lock().await.as_mut() {
                                    active.selected_monitor_id = monitor_id;
                                }
                                state.emit_session_state(&app).await;
                            }
                            SessionMessage::RequestKeyframe { .. } => {
                                if current_perms.view_screen {
                                    force_idr.store(true, Ordering::Release);
                                    #[cfg(windows)]
                                    if let Some(slot) = video_latest_slot.as_ref() {
                                        slot.wake();
                                    }
                                }
                            }
                            SessionMessage::QualityHint { target_fps, max_bitrate_kbps, scale_percent } => {
                                if scale_percent == 101 {
                                    peer_supports_sharp_still.store(true, Ordering::Release);
                                }
                                let clamped_kbps = max_bitrate_kbps.clamp(400, 40_000);
                                let clamped_fps = target_fps.clamp(10, 60);
                                let initial_kbps = if is_direct_transport {
                                    clamped_kbps.max(25_000).min(40_000)
                                } else {
                                    clamped_kbps.min(10_000).max(4_000)
                                };
                                let max_w = if initial_kbps < 1_500 { 1280 } else { 2560 };
                                let eff_fps = if initial_kbps < 2_500 { clamped_fps.min(30) } else { clamped_fps };
                                if let Ok(mut cfg) = configured_quality.lock() {
                                    *cfg = (clamped_kbps, clamped_fps);
                                }
                                if let Ok(mut tq) = target_quality.lock() {
                                    *tq = (initial_kbps, eff_fps, max_w);
                                }
                                quality_dirty.store(true, Ordering::Release);
                                #[cfg(windows)]
                                if let Some(slot) = video_latest_slot.as_ref() {
                                    slot.wake();
                                }
                            }
                            SessionMessage::Ping { timestamp_ms } => {
                                let _ = send_encrypted_message(
                                    &transport,
                                    &engine,
                                    &SessionMessage::Pong { timestamp_ms },
                                )
                                .await;
                            }
                            SessionMessage::Pong { timestamp_ms } => {
                                if let Some((tok, t0)) = pending_ping
                                    && tok == timestamp_ms
                                {
                                    pending_ping = None;
                                    let rtt_ms = t0.elapsed().as_millis().min(u32::MAX as u128) as u32;
                                    let smoothed_rtt =
                                        ewma_rtt_ms.map_or(rtt_ms, |prev| (prev * 3 + rtt_ms) / 4);
                                    ewma_rtt_ms = Some(smoothed_rtt);
                                    baseline_rtt_ms = Some(
                                        baseline_rtt_ms
                                            .map_or(smoothed_rtt, |b| b.min(smoothed_rtt)),
                                    );
                                    latest_rtt_ms.store(smoothed_rtt, Ordering::Relaxed);

                                    // RTT-inflation-aware AIMD controller:
                                    // Never penalize a clean high-RTT VPN/WAN link; back off only on real queue pressure
                                    // or sustained RTT inflation above the connection's own baseline.
                                    let pressure = transport.video_queue_pressure();
                                    let rtt_inflation =
                                        smoothed_rtt.saturating_sub(baseline_rtt_ms.unwrap_or(smoothed_rtt));
                                    if let Ok((cfg_kbps, cfg_fps)) = configured_quality.lock().map(|g| *g)
                                        && let Ok(mut tq) = target_quality.lock()
                                    {
                                        let (cur_kbps, cur_fps, cur_max_w) = *tq;
                                        let mut next_kbps = cur_kbps;
                                        let congested = pressure >= 2
                                            || (pressure >= 1 && rtt_inflation > 80)
                                            || rtt_inflation > 180;

                                        if congested {
                                            clean_window_start = None;
                                            if last_decrease.elapsed() >= Duration::from_millis(1500) {
                                                next_kbps = (cur_kbps.saturating_mul(65) / 100).max(600);
                                                last_decrease = Instant::now();
                                            }
                                        } else {
                                            let win_start = clean_window_start.get_or_insert_with(Instant::now);
                                            if win_start.elapsed() >= Duration::from_secs(3) {
                                                let ceiling = if is_direct_transport {
                                                    cfg_kbps.max(25_000).min(40_000)
                                                } else {
                                                    cfg_kbps.min(30_000)
                                                };
                                                next_kbps = ((cur_kbps.saturating_mul(120)) / 100)
                                                    .max(cur_kbps.saturating_add(250))
                                                    .min(ceiling);
                                                clean_window_start = Some(Instant::now());
                                            }
                                        }

                                        let next_fps = if next_kbps < 2_500
                                            || (pressure >= 2 && !is_direct_transport)
                                        {
                                            cfg_fps.min(30)
                                        } else {
                                            cfg_fps
                                        };
                                        let next_max_w = if next_kbps < 1_500 { 1280 } else { 2560 };

                                        if (next_kbps, next_fps, next_max_w) != (cur_kbps, cur_fps, cur_max_w) {
                                            *tq = (next_kbps, next_fps, next_max_w);
                                            quality_dirty.store(true, Ordering::Release);
                                            #[cfg(windows)]
                                            if let Some(slot) = video_latest_slot.as_ref() {
                                                slot.wake();
                                            }
                                        }
                                    }

                                    let changed = if let Some(active) = state.active_session.lock().await.as_mut() {
                                        let prev = active.session_rtt_ms;
                                        active.session_rtt_ms = Some(rtt_ms);
                                        prev.is_none_or(|p| p.abs_diff(rtt_ms) >= 5)
                                    } else {
                                        false
                                    };
                                    if changed {
                                        state.emit_session_state(&app).await;
                                    }
                                }
                            }
                            m @ (SessionMessage::MouseMove { .. }
                            | SessionMessage::MouseButton { .. }
                            | SessionMessage::MouseWheel { .. }
                            | SessionMessage::KeyEvent { .. }
                            | SessionMessage::ReleaseAllKeys) => {
                                if !current_perms.mouse_keyboard || current_perms.view_only {
                                    continue;
                                }
                                #[cfg(windows)]
                                {
                                    // Never let remote injected clicks/scrolls/keys manipulate the host's own K-Connect window
                                    if kconnect_win_media::WinInputInjector::should_block_for_own_window(&m) {
                                        continue;
                                    }
                                    if !crate::ipc_client::try_inject_elevated_input(&m)
                                        && let Err(e) = injector.inject_session_input(&m)
                                    {
                                        warn!("Host inject_session_input failed: {e}");
                                    }
                                }
                                #[cfg(not(windows))]
                                let _ = m;
                            }
                            SessionMessage::PrivacyModeToggle { .. } => {
                                // Host-authoritative: reject/ignore controller PrivacyModeToggle
                                warn!("Ignored controller PrivacyModeToggle on host");
                            }
                            other => {
                                if let Some(unhandled) = crate::commands_features::handle_incoming_feature_message(
                                    &state,
                                    &app,
                                    &transport,
                                    &engine,
                                    &tunnel_outbound_tx,
                                    other,
                                )
                                .await
                                {
                                    let _ = app.emit("kconnect://session-message", unhandled);
                                }
                            }
                        },
                        Ok(Some(SessionEvent::Disconnected(reason))) => {
                            info!(reason = %reason, "Host received Disconnect from controller");
                            disconnect_reason = Some(reason);
                            break;
                        }
                        Err(e) => {
                            let reason = format!("Session protocol/crypto error: {e}");
                            warn!("Host decrypt_and_process failed: {e}");
                            disconnect_reason = Some(reason);
                            break;
                        }
                        _ => {}
                    }
                }
            }
        }

        // Unconditional safety cleanup on disconnect
        #[cfg(windows)]
        {
            use kconnect_core::{AudioSource as _, InputInjector as _, PrivacyController as _};
            if let Some(tx) = video_stop_tx.take() {
                let _ = tx.send(true);
            }
            if let Some(slot) = video_latest_slot.take() {
                slot.close();
            }
            if let Some(tx) = audio_stop_tx.take() {
                let _ = tx.send(true);
            }
            let _ = injector.release_all_keys();
            if let Ok(mut pg) = privacy_holder.lock()
                && let Some(pc) = pg.as_mut()
            {
                let _ = pc.set_privacy_screen(false);
            }
            if let Ok(mut ag) = audio_holder.lock()
                && let Some(mut aud) = ag.take()
            {
                let _ = aud.stop();
            }
            if let Ok(mut cg) = capturer_holder.lock()
                && let Some(mut cap) = cg.take()
            {
                let _ = cap.stop();
            }
        }
        #[cfg(windows)]
        {
            state.viewport_grab_wanted.store(false, Ordering::Release);
            kconnect_win_media::set_keyboard_grab_enabled(false);
            kconnect_win_media::set_keyboard_grab_sink(None);
        }
        state.features.reset_on_session_end(&state, &app).await;
        *state.active_session.lock().await = None;
        if let Some(reason) = disconnect_reason {
            let _ = app.emit(
                "kconnect://session-state",
                SessionStateDto {
                    state: "disconnected".into(),
                    detail: Some(reason),
                    ..Default::default()
                },
            );
        } else {
            state.emit_session_state(&app).await;
        }
        if state.servers.lock().await.active().is_some() {
            Box::pin(state.ensure_signaling_daemon(app.clone())).await;
        }
    });
}

fn create_platform_keystore(data_dir: &Path) -> Result<Arc<dyn KeyStore>, CoreError> {
    #[cfg(windows)]
    {
        let dpapi = DpapiKeyStore::new(data_dir.join("keys"), DpapiScope::CurrentUser)?;
        Ok(Arc::new(dpapi))
    }
    #[cfg(not(windows))]
    {
        let _ = data_dir;
        Ok(Arc::new(MemoryKeyStore::new()))
    }
}

fn default_share_dir(data_dir: &Path) -> PathBuf {
    data_dir.join("shared_files")
}

pub fn list_local_monitors() -> Vec<MonitorInfo> {
    #[cfg(windows)]
    {
        kconnect_win_media::WinScreenCapturer::new(30)
            .list_monitors()
            .unwrap_or_default()
    }
    #[cfg(not(windows))]
    {
        Vec::new()
    }
}

pub fn server_to_dto(p: &ServerProfile, active_id: Option<&str>) -> ServerProfileDto {
    ServerProfileDto {
        id: p.id.clone(),
        name: p.name.clone(),
        host: p.host.clone(),
        port: p.port,
        spk_b64u: p.spk_b64u.clone(),
        mode: match p.mode {
            ServerMode::Private => "private".to_string(),
            ServerMode::Open => "open".to_string(),
        },
        has_token: p.has_token,
        is_active: active_id == Some(p.id.as_str()),
        last_rtt_ms: p.last_rtt_ms,
    }
}

pub fn lan_peer_to_dto(p: LanPeerInfo) -> LanPeerDto {
    LanPeerDto {
        device_id: p.device_id.formatted(),
        identity_fp_hex: hex_encode(&p.identity_fp),
        display_name: p.display_name,
        addr: p.addr.to_string(),
        listen_port: p.listen_port,
        last_seen_unix_ms: p.last_seen_unix_ms,
        pqc_verified: true,
    }
}

pub fn address_book_to_dto(e: &AddressBookEntry) -> AddressBookEntryDto {
    AddressBookEntryDto {
        device_id: e.device_id.formatted(),
        identity_fp_hex: e.identity_fp.map(|fp| hex_encode(&fp)),
        label: e.label.clone(),
        tags: e.tags.clone(),
        favorite: e.favorite,
        mac_address: e.mac_address.map(|m| {
            format!(
                "{:02X}:{:02X}:{:02X}:{:02X}:{:02X}:{:02X}",
                m[0], m[1], m[2], m[3], m[4], m[5]
            )
        }),
        notes: e.notes.clone(),
        last_connected_unix_ms: e.last_connected_unix_ms,
    }
}

pub fn format_transport_kind(k: TransportKind) -> &'static str {
    match k {
        TransportKind::LanDirect => "LAN Direct",
        TransportKind::WanP2pQuic => "P2P Direct",
        TransportKind::BlindRelay => "PQ-TLS Relay",
    }
}

pub fn format_cipher(c: CipherSuite) -> &'static str {
    match c {
        CipherSuite::Aes256Gcm => "AES-256-GCM",
        CipherSuite::ChaCha20Poly1305 => "ChaCha20-Poly1305",
    }
}

pub fn hex_encode(bytes: &[u8]) -> String {
    let mut s = String::with_capacity(bytes.len() * 2);
    for b in bytes {
        use std::fmt::Write as _;
        let _ = write!(&mut s, "{b:02x}");
    }
    s
}

pub fn hex_decode_32(hex: &str) -> Result<[u8; 32], String> {
    let clean = hex.trim();
    if clean.len() != 64 {
        return Err("expected 64-char hex fingerprint".into());
    }
    let mut out = [0u8; 32];
    for (i, chunk) in clean.as_bytes().as_chunks::<2>().0.iter().enumerate() {
        let s = std::str::from_utf8(chunk).map_err(|_| "invalid hex")?;
        out[i] = u8::from_str_radix(s, 16).map_err(|_| "invalid hex byte")?;
    }
    Ok(out)
}

pub fn parse_mac_str(s: &str) -> Result<[u8; 6], String> {
    let parts: Vec<&str> = s.trim().split([':', '-']).collect();
    if parts.len() != 6 {
        return Err("MAC address must have 6 octets (AA:BB:CC:DD:EE:FF)".into());
    }
    let mut out = [0u8; 6];
    for (i, p) in parts.iter().enumerate() {
        out[i] = u8::from_str_radix(p, 16).map_err(|_| "invalid MAC hex octet")?;
    }
    Ok(out)
}

pub fn now_unix_ms() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_millis() as u64)
        .unwrap_or(0)
}

pub fn build_qr_svg(uri: &str) -> Result<String, String> {
    let code = qrcode::QrCode::new(uri.as_bytes()).map_err(|e| e.to_string())?;
    Ok(code
        .render::<qrcode::render::svg::Color>()
        .min_dimensions(200, 200)
        .dark_color(qrcode::render::svg::Color("#000000"))
        .light_color(qrcode::render::svg::Color("#ffffff"))
        .build())
}

pub fn decode_spk_b64u(spk: &str) -> Result<[u8; 32], String> {
    let raw = URL_SAFE_NO_PAD
        .decode(spk.trim().as_bytes())
        .map_err(|_| "invalid base64url SPK pin".to_string())?;
    raw.try_into()
        .map_err(|_| "SPK pin must decode to exactly 32 bytes".to_string())
}

async fn gather_initiator_udp_and_candidates(
    state: &DesktopAppState,
    host: &str,
    udp_stun_port: u16,
) -> (Option<UdpSocket>, Vec<String>) {
    let mut our_candidates = Vec::new();
    let Ok(udp) = UdpSocket::bind("0.0.0.0:0").await else {
        return (None, our_candidates);
    };
    let stun_sa_opt = if udp_stun_port > 0 {
        resolve_ipv4_stun_addr(host, udp_stun_port).await
    } else {
        None
    };
    if let Some(stun_sa) = stun_sa_opt {
        let mut fp_prefix = [0u8; 16];
        fp_prefix.copy_from_slice(&state.identity.identity_fp()[..16]);
        if let Ok(reflex) = probe_reflexive_addr_with_retries(
            &udp,
            stun_sa,
            fp_prefix,
            Duration::from_millis(600),
            2,
        )
        .await
        {
            our_candidates.push(reflex.to_string());
        }
    }
    if let Ok(local_addr) = udp.local_addr() {
        for local_cand in gather_local_ipv4_candidates(local_addr.port(), stun_sa_opt) {
            let s = local_cand.to_string();
            if !our_candidates.contains(&s) {
                our_candidates.push(s);
            }
        }
    }
    (Some(udp), our_candidates)
}

async fn try_punched_quic_connect(
    udp_opt: Option<UdpSocket>,
    peer_cands: &[String],
    session_id: [u8; 16],
) -> Option<SessionTransport> {
    let udp = udp_opt?;
    let wan_cands: Vec<SocketAddr> = peer_cands
        .iter()
        .filter_map(|s| s.parse::<SocketAddr>().ok())
        .filter(|sa| sa.is_ipv4() && sa.port() != 0 && !sa.ip().is_unspecified())
        .collect();
    if wan_cands.is_empty() {
        return None;
    }
    let punched = punch_udp_hole(
        &udp,
        &wan_cands,
        session_id,
        true,
        Duration::from_millis(1200),
    )
    .await?;

    let std_udp = udp.into_std().ok()?;
    let ep = build_p2p_quic_endpoint(std_udp).ok()?;

    let mut ordered = Vec::with_capacity(1 + wan_cands.len());
    ordered.push(punched);
    for c in wan_cands {
        if !ordered.contains(&c) {
            ordered.push(c);
        }
    }
    connect_with_priority(
        None,
        Some(&ep),
        &ordered,
        None,
        Duration::from_millis(1800),
    )
    .await
    .ok()
}

fn local_ipv4_snapshot() -> Vec<Ipv4Addr> {
    let mut ips: Vec<Ipv4Addr> = gather_local_ipv4_candidates(1, None)
        .into_iter()
        .filter_map(|sa| match sa.ip() {
            IpAddr::V4(v4) => Some(v4),
            IpAddr::V6(_) => None,
        })
        .collect();
    ips.sort_unstable();
    ips.dedup();
    ips
}

async fn connect_and_register_signaling(
    host: &str,
    port: u16,
    spk: [u8; 32],
    tls_cfg: Arc<rustls::ClientConfig>,
    server_name: rustls::pki_types::ServerName<'static>,
    access_token: &str,
    identity: &DeviceIdentity,
) -> Result<(TlsStream<TcpStream>, u16), String> {
    let connector = TlsConnector::from(tls_cfg);
    let addr_str = format!("{host}:{port}");
    let tcp = tokio::time::timeout(Duration::from_secs(4), async {
        match addr_str.parse::<SocketAddr>() {
            Ok(sa) => TcpStream::connect(sa).await,
            Err(_) => TcpStream::connect(&addr_str).await,
        }
    })
    .await
    .map_err(|_| format!("Timed out connecting to server {addr_str}"))?
    .map_err(|e| format!("Failed to connect to server {addr_str}: {e}"))?;
    let _ = tcp.set_nodelay(true);

    let mut tls = tokio::time::timeout(Duration::from_secs(5), connector.connect(server_name, tcp))
        .await
        .map_err(|_| "PQ-TLS handshake with server timed out".to_string())?
        .map_err(|e| format!("PQ-TLS handshake with server failed: {e}"))?;

    let ts_ms = now_unix_ms();
    let (sig_ed, sig_ml) = identity.sign_register(&spk, ts_ms);
    let pub_id = identity.public_identity();
    let reg = ServerSignalingMsg::Register {
        protocol_version: 1,
        access_token: access_token.to_string(),
        device_id: identity.device_id(),
        ed25519_pk: pub_id.ed25519_pk,
        mldsa65_pk: pub_id.mldsa65_pk.clone(),
        timestamp_ms: ts_ms,
        reg_sig_ed25519: sig_ed,
        reg_sig_mldsa65: sig_ml,
        capability_flags: 0x0F | CAP_AUTH_TAKEOVER,
    };
    write_signaling_frame(&mut tls, &reg)
        .await
        .map_err(|e| e.to_string())?;

    let first_resp = tokio::time::timeout(Duration::from_secs(6), read_signaling_frame(&mut tls))
        .await
        .map_err(|_| "Timed out waiting for Register response".to_string())?
        .map_err(|e| e.to_string())?;

    let ack = match first_resp {
        ServerSignalingMsg::TakeoverChallenge { nonce, .. } => {
            let sig_ed25519 = identity.sign_takeover(&spk, &nonce);
            write_signaling_frame(
                &mut tls,
                &ServerSignalingMsg::TakeoverResponse { nonce, sig_ed25519 },
            )
            .await
            .map_err(|e| e.to_string())?;
            tokio::time::timeout(Duration::from_secs(6), read_signaling_frame(&mut tls))
                .await
                .map_err(|_| "Timed out waiting for RegisterAck after TakeoverResponse".to_string())?
                .map_err(|e| e.to_string())?
        }
        other => other,
    };

    match ack {
        ServerSignalingMsg::RegisterAck {
            accepted: true,
            udp_stun_port,
            ..
        } => Ok((tls, udp_stun_port)),
        ServerSignalingMsg::RegisterAck { reason, .. } => {
            Err(reason.unwrap_or_else(|| "Server rejected registration".into()))
        }
        _ => Err("Unexpected response to Register".into()),
    }
}

pub async fn initiate_wan_session_transport(
    state: &Arc<DesktopAppState>,
    target_device_id: DeviceId,
    session_id: [u8; 16],
) -> Result<SessionTransport, String> {
    let (profile, token) = {
        let srv = state.servers.lock().await;
        let p = srv
            .active()
            .ok_or_else(|| {
                "Peer not found on LAN (UDP 7444). Add a self-hosted server in Servers or enter IP:port for LAN Direct Mode."
                    .to_string()
            })?
            .clone();
        let tok = srv
            .load_token(&p.id, &*state.keystore)
            .map_err(|e| e.to_string())?
            .map(|z| z.to_string());
        (p, tok)
    };

    // Fast path: reuse active SignalingHandle (eliminates ~1.2s PQ-TLS reconnect and "device_id already active" races)
    let active_sig_opt = {
        let sig = state.signaling.lock().await;
        sig.as_ref()
            .filter(|h| h.active_server_id == profile.id && h.is_registered.load(Ordering::Acquire))
            .map(|h| (h.connect_tx.clone(), h.udp_stun_port.load(Ordering::Acquire)))
    };

    if let Some((connect_tx, stun_port)) = active_sig_opt {
        let (udp_opt, our_candidates) =
            gather_initiator_udp_and_candidates(state, &profile.host, stun_port).await;
        let (reply_tx, reply_rx) = oneshot::channel();
        let req = WanConnectRequest {
            target_device_id,
            session_id,
            reflexive_candidates: our_candidates,
            reply_tx,
        };
        if connect_tx.send(req).await.is_ok() {
            let ready = tokio::time::timeout(Duration::from_secs(16), reply_rx)
                .await
                .map_err(|_| "Timed out waiting for peer rendezvous".to_string())?
                .map_err(|_| "Signaling daemon closed during connect".to_string())??;

            if let Some(quic_transport) =
                try_punched_quic_connect(udp_opt, &ready.peer_candidates, session_id).await
            {
                let _ = ready.take_tls_tx.send(None);
                return Ok(quic_transport);
            }

            if ready.relay_ready {
                let (tls_ret_tx, tls_ret_rx) = oneshot::channel();
                if ready.take_tls_tx.send(Some(tls_ret_tx)).is_ok()
                    && let Ok(Ok(tls)) =
                        tokio::time::timeout(Duration::from_secs(3), tls_ret_rx).await
                {
                    let relay = Arc::new(BlindRelayLink::spawn_on_tls(session_id, tls, None));
                    return Ok(SessionTransport::BlindRelay(relay));
                }
            } else {
                let _ = ready.take_tls_tx.send(None);
            }
            return Err("P2P QUIC failed and relay was unavailable".into());
        }
    }

    // Fallback cold-connect path if signaling daemon was not yet registered
    state.stop_signaling_daemon().await;

    let spk = profile.spk_bytes().map_err(|e| e.to_string())?;
    let tls_cfg = build_pq_tls_client_config(spk).map_err(|e| e.to_string())?;
    let server_name = server_name_for_host(&profile.host).map_err(|e| e.to_string())?;

    let (mut tls, udp_stun_port) = connect_and_register_signaling(
        &profile.host,
        profile.port,
        spk,
        tls_cfg,
        server_name,
        token.as_deref().unwrap_or(""),
        &state.identity,
    )
    .await?;

    let (udp_opt, our_candidates) =
        gather_initiator_udp_and_candidates(state, &profile.host, udp_stun_port).await;

    let req = ServerSignalingMsg::ConnectRequest {
        target_device_id,
        session_id,
        reflexive_candidates: our_candidates,
    };
    write_signaling_frame(&mut tls, &req)
        .await
        .map_err(|e| e.to_string())?;

    let (peer_cands, relay_ready) = tokio::time::timeout(Duration::from_secs(15), async {
        loop {
            match read_signaling_frame(&mut tls)
                .await
                .map_err(|e| e.to_string())?
            {
                ServerSignalingMsg::ConnectAccept {
                    session_id: sid,
                    reflexive_candidates,
                    relay_ready,
                } if sid == session_id => {
                    return Ok((reflexive_candidates, relay_ready));
                }
                ServerSignalingMsg::ConnectReject {
                    session_id: sid,
                    reason,
                } if sid == session_id => {
                    return Err(format!("Peer rejected connection: {reason}"));
                }
                ServerSignalingMsg::PeerOffline { target_device_id: d } if d == target_device_id => {
                    return Err(format!("Peer {} is offline on server", d.formatted()));
                }
                _ => {}
            }
        }
    })
    .await
    .map_err(|_| "Timed out waiting for peer rendezvous".to_string())??;

    if let Some(quic_transport) = try_punched_quic_connect(udp_opt, &peer_cands, session_id).await
    {
        return Ok(quic_transport);
    }

    if relay_ready {
        let relay = Arc::new(BlindRelayLink::spawn_on_tls(session_id, tls, None));
        return Ok(SessionTransport::BlindRelay(relay));
    }

    Err("all transport paths (P2P QUIC, Relay) failed".into())
}

#[cfg(test)]
mod tests {
    use super::*;
    use kconnect_core::SessionTransport;
    use tokio::net::TcpListener;

    #[test]
    fn desktop_state_initializes_with_empty_servers_and_valid_pqc_id() {
        let dir = std::env::temp_dir().join(format!("kconnect_m4_state_{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);

        let state = DesktopAppState::initialize(dir.clone()).expect("init desktop state");
        let rt = tokio::runtime::Runtime::new().unwrap();
        rt.block_on(async {
            // Must NEVER ship with any hardcoded default server
            assert!(state.servers.lock().await.list().is_empty());
            let desk = state.local_desk_info().await;
            assert_eq!(desk.device_id.len(), 11); // "XXX XXX XXX"
            assert_eq!(desk.identity_fp_hex.len(), 64);
            assert!(!desk.unattended_configured);
        });

        // Re-opening same dir preserves the exact same DPAPI-protected PQC DeviceId
        let state2 = DesktopAppState::initialize(dir.clone()).expect("reopen desktop state");
        assert_eq!(state.identity.device_id(), state2.identity.device_id());
        assert_eq!(state.identity.identity_fp(), state2.identity.identity_fp());

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn qr_svg_and_spk_codec_roundtrip() {
        let spk = [0x2Au8; 32];
        let b64 = URL_SAFE_NO_PAD.encode(spk);
        assert_eq!(decode_spk_b64u(&b64).expect("decode spk"), spk);
        assert!(decode_spk_b64u("short").is_err());

        let svg = build_qr_svg("kconnect://relay.example.invalid:7443?spk=abc&mode=open").expect("qr svg");
        assert!(svg.contains("<svg"));
    }

    #[tokio::test]
    async fn direct_tcp_session_bridge_preserves_client_hello_sid() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();

        let client_id = DeviceIdentity::generate().unwrap();
        let host_id = DeviceIdentity::generate().unwrap();
        let sid = [0x42u8; 16];

        let expected_caller_fp = client_id.identity_fp();
        let host_id_srv = host_id.clone();
        let srv = tokio::spawn(async move {
            let (tcp, peer_addr) = listener.accept().await.unwrap();
            let raw_transport =
                SessionTransport::LanDirect(Arc::new(kconnect_core::LanDirectLink::from_tcp(tcp).unwrap()));
            let (bridged, extracted_sid, caller_fp) =
                prepare_direct_tcp_session(raw_transport).await.unwrap();
            assert_eq!(extracted_sid, sid);
            assert_eq!(caller_fp, Some(expected_caller_fp));

            let mut host_engine = SessionEngine::new();
            let mut limiter = AuthRateLimiter::new();
            let evs = host_engine
                .run_responder_handshake(
                    &bridged,
                    &host_id_srv,
                    extracted_sid,
                    &[CipherSuite::ChaCha20Poly1305],
                    None,
                    None,
                    PermissionProfile::interactive_default(),
                    &mut limiter,
                    peer_addr.ip(),
                )
                .await
                .unwrap();
            assert!(!evs.is_empty());
            host_engine
                .grant_permissions(&bridged, PermissionProfile::interactive_default())
                .await
                .unwrap();
        });

        let c_link = kconnect_core::LanDirectLink::connect(addr, Duration::from_secs(2))
            .await
            .unwrap();
        let c_transport = SessionTransport::LanDirect(Arc::new(c_link));
        let mut client_engine = SessionEngine::new();
        client_engine
            .run_initiator_handshake(
                &c_transport,
                &client_id,
                sid,
                host_id.device_id(),
                vec![CipherSuite::ChaCha20Poly1305],
                None,
                None,
            )
            .await
            .unwrap();

        let frame = c_transport.recv_frame().await.unwrap();
        let ev = client_engine
            .handle_incoming_frame(&c_transport, frame)
            .await
            .unwrap();
        assert!(matches!(ev, Some(SessionEvent::PermissionGranted(_))));

        srv.await.unwrap();
    }

    #[tokio::test]
    async fn session_after_host_grant_sustains_video_audio_input_and_ping_without_drop() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();

        let client_id = DeviceIdentity::generate().unwrap();
        let host_id = DeviceIdentity::generate().unwrap();
        let sid = [0x55u8; 16];

        let host_id_srv = host_id.clone();
        let srv = tokio::spawn(async move {
            let (tcp, peer_addr) = listener.accept().await.unwrap();
            let raw_transport =
                SessionTransport::LanDirect(Arc::new(kconnect_core::LanDirectLink::from_tcp(tcp).unwrap()));
            let (bridged, extracted_sid, _) =
                prepare_direct_tcp_session(raw_transport).await.unwrap();
            assert_eq!(extracted_sid, sid);

            let mut host_engine = SessionEngine::new();
            let mut limiter = AuthRateLimiter::new();
            host_engine
                .run_responder_handshake(
                    &bridged,
                    &host_id_srv,
                    extracted_sid,
                    &[CipherSuite::ChaCha20Poly1305],
                    None,
                    None,
                    PermissionProfile::interactive_default(),
                    &mut limiter,
                    peer_addr.ip(),
                )
                .await
                .unwrap();

            // Receive PermissionRequest from controller
            let req_frame = bridged.recv_frame().await.unwrap();
            let ev = host_engine.decrypt_and_process(req_frame).unwrap();
            assert!(matches!(
                ev.event,
                Some(SessionEvent::IncomingPermissionPrompt { .. })
            ));

            // Host accepts
            host_engine
                .grant_permissions(&bridged, PermissionProfile::interactive_default())
                .await
                .unwrap();

            let host_arc = Arc::new(Mutex::new(host_engine));
            send_encrypted_message(
                &bridged,
                &host_arc,
                &SessionMessage::MonitorList {
                    monitors: vec![MonitorInfo {
                        id: 1,
                        name: "Display 1".into(),
                        width: 1920,
                        height: 1080,
                        x: 0,
                        y: 0,
                        is_primary: true,
                    }],
                },
            )
            .await
            .unwrap();

            // Burst 60 VideoFrames + AudioFrames + Ping while reading controller input
            for i in 0u64..60 {
                send_encrypted_message(
                    &bridged,
                    &host_arc,
                    &SessionMessage::VideoFrame {
                        monitor_id: 1,
                        width: 1920,
                        height: 1080,
                        timestamp_us: i * 16_666,
                        is_keyframe: i == 0,
                        codec: kconnect_proto::VideoCodec::H264,
                        data: vec![0, 0, 0, 1, 0x65, 0x88, i as u8],
                    },
                )
                .await
                .unwrap();
                if i % 4 == 0 {
                    send_encrypted_message(
                        &bridged,
                        &host_arc,
                        &SessionMessage::AudioFrame {
                            sample_rate: 48_000,
                            channels: 2,
                            timestamp_us: i * 16_666,
                            format: kconnect_proto::AudioFormat::PcmI16Le,
                            data: vec![0u8; 960 * 2 * 2],
                        },
                    )
                    .await
                    .unwrap();
                }
            }
            send_encrypted_message(&bridged, &host_arc, &SessionMessage::Ping { timestamp_ms: 42 })
                .await
                .unwrap();

            // Drain controller Keyframe + MouseMove + KeyEvent + Pong without any error
            let mut got_kf = false;
            let mut got_mouse = false;
            let mut got_key = false;
            let mut got_pong = false;
            for _ in 0..4 {
                let f = bridged.recv_frame().await.unwrap();
                let out = process_incoming_frame_lockfree(&bridged, &host_arc, f)
                    .await
                    .unwrap();
                match out {
                    Some(SessionEvent::Message(SessionMessage::RequestKeyframe { .. })) => got_kf = true,
                    Some(SessionEvent::Message(SessionMessage::MouseMove { .. })) => got_mouse = true,
                    Some(SessionEvent::Message(SessionMessage::KeyEvent { .. })) => got_key = true,
                    Some(SessionEvent::Message(SessionMessage::Pong { timestamp_ms: 42 })) => got_pong = true,
                    other => panic!("unexpected host event: {other:?}"),
                }
            }
            assert!(got_kf && got_mouse && got_key && got_pong);
        });

        let c_link = kconnect_core::LanDirectLink::connect(addr, Duration::from_secs(2))
            .await
            .unwrap();
        let c_transport = SessionTransport::LanDirect(Arc::new(c_link));
        let mut client_engine = SessionEngine::new();
        client_engine
            .run_initiator_handshake(
                &c_transport,
                &client_id,
                sid,
                host_id.device_id(),
                vec![CipherSuite::ChaCha20Poly1305],
                None,
                None,
            )
            .await
            .unwrap();

        client_engine
            .send_message(
                &c_transport,
                &SessionMessage::PermissionRequest {
                    requested: PermissionProfile::interactive_default(),
                },
            )
            .await
            .unwrap();

        // Receive PermissionGrant
        let grant_frame = c_transport.recv_frame().await.unwrap();
        let grant_ev = client_engine
            .handle_incoming_frame(&c_transport, grant_frame)
            .await
            .unwrap();
        assert!(matches!(grant_ev, Some(SessionEvent::PermissionGranted(_))));

        let client_arc = Arc::new(Mutex::new(client_engine));
        // Controller immediately sends RequestKeyframe + MouseMove + KeyEvent (like SessionViewport mount)
        send_encrypted_message(
            &c_transport,
            &client_arc,
            &SessionMessage::RequestKeyframe { monitor_id: 1 },
        )
        .await
        .unwrap();
        send_encrypted_message(
            &c_transport,
            &client_arc,
            &SessionMessage::MouseMove {
                x_norm: 0.5,
                y_norm: 0.5,
                monitor_id: 1,
            },
        )
        .await
        .unwrap();
        send_encrypted_message(
            &c_transport,
            &client_arc,
            &SessionMessage::KeyEvent {
                scan_code: 0x1E,
                vk_code: 0x41,
                extended: false,
                pressed: true,
            },
        )
        .await
        .unwrap();

        let mut video_count = 0usize;
        let mut audio_count = 0usize;
        let mut got_monitors = false;
        let mut got_ping = false;
        while !got_ping {
            let f = c_transport.recv_frame().await.unwrap();
            let ev = process_incoming_frame_lockfree(&c_transport, &client_arc, f)
                .await
                .unwrap();
            match ev {
                Some(SessionEvent::Message(SessionMessage::MonitorList { .. })) => got_monitors = true,
                Some(SessionEvent::Message(SessionMessage::VideoFrame { .. })) => video_count += 1,
                Some(SessionEvent::Message(SessionMessage::AudioFrame { .. })) => audio_count += 1,
                Some(SessionEvent::Message(SessionMessage::Ping { timestamp_ms })) => {
                    got_ping = true;
                    send_encrypted_message(
                        &c_transport,
                        &client_arc,
                        &SessionMessage::Pong { timestamp_ms },
                    )
                    .await
                    .unwrap();
                }
                other => panic!("unexpected controller event: {other:?}"),
            }
        }
        assert!(got_monitors);
        assert_eq!(video_count, 60);
        assert_eq!(audio_count, 15);

        srv.await.unwrap();
    }

    #[tokio::test]
    async fn signaling_takeover_reconnect_succeeds_while_ghost_connection_is_open() {
        let dir = std::env::temp_dir().join(format!("kconnect_takeover_test_{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        let state = DesktopAppState::initialize(dir.clone()).expect("init state");

        let (certs, key, spk) = kconnect_core::generate_ephemeral_p2p_cert().expect("gen cert");
        let provider = Arc::new(rustls::crypto::aws_lc_rs::default_provider());
        let server_cfg = Arc::new(
            rustls::ServerConfig::builder_with_provider(provider)
                .with_safe_default_protocol_versions()
                .unwrap()
                .with_no_client_auth()
                .with_single_cert(certs, key)
                .unwrap(),
        );
        let acceptor = tokio_rustls::TlsAcceptor::from(server_cfg);
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();

        {
            let mut srv_store = state.servers.lock().await;
            srv_store
                .add_manual(
                    "Takeover Test".into(),
                    "127.0.0.1".into(),
                    addr.port(),
                    spk,
                    ServerMode::Open,
                    None,
                    &*state.keystore,
                )
                .unwrap();
        }

        let expected_dev_id = state.identity.device_id();
        let expected_ed_pk = state.identity.public_identity().ed25519_pk;

        // 1. Direct fallback takeover check while an active connection is held open
        let srv_task = tokio::spawn(async move {
            // Connection 1 (simulates still-open ghost socket on server)
            let (tcp1, _) = listener.accept().await.unwrap();
            let mut tls1 = acceptor.accept(tcp1).await.unwrap();
            let reg1 = read_signaling_frame(&mut tls1).await.unwrap();
            match reg1 {
                ServerSignalingMsg::Register {
                    device_id,
                    capability_flags,
                    ..
                } => {
                    assert_eq!(device_id, expected_dev_id);
                    assert_ne!(capability_flags & CAP_AUTH_TAKEOVER, 0);
                }
                other => panic!("expected Register on conn1, got {other:?}"),
            }
            write_signaling_frame(
                &mut tls1,
                &ServerSignalingMsg::RegisterAck {
                    accepted: true,
                    reason: None,
                    server_time_unix_ms: now_unix_ms(),
                    observed_tcp_addr: "127.0.0.1:1".into(),
                    udp_stun_port: 3478,
                },
            )
            .await
            .unwrap();

            // Hold tls1 open silently (never answer Ping) so watchdog fires on daemon
            let _ghost_task = tokio::spawn(async move {
                while let Ok(_frame) = read_signaling_frame(&mut tls1).await {}
            });

            // Connection 2 arrives while Connection 1 is still open on the server
            let (tcp2, _) = listener.accept().await.unwrap();
            let mut tls2 = acceptor.accept(tcp2).await.unwrap();
            let reg2 = read_signaling_frame(&mut tls2).await.unwrap();
            match reg2 {
                ServerSignalingMsg::Register {
                    device_id,
                    ed25519_pk,
                    capability_flags,
                    ..
                } => {
                    assert_eq!(device_id, expected_dev_id);
                    assert_eq!(ed25519_pk, expected_ed_pk);
                    assert_ne!(capability_flags & CAP_AUTH_TAKEOVER, 0);
                }
                other => panic!("expected Register on conn2, got {other:?}"),
            }

            let challenge_nonce = [0xA7u8; 32];
            write_signaling_frame(
                &mut tls2,
                &ServerSignalingMsg::TakeoverChallenge {
                    nonce: challenge_nonce,
                    server_time_unix_ms: now_unix_ms(),
                },
            )
            .await
            .unwrap();

            let resp = read_signaling_frame(&mut tls2).await.unwrap();
            match resp {
                ServerSignalingMsg::TakeoverResponse { nonce, sig_ed25519 } => {
                    assert_eq!(nonce, challenge_nonce);
                    kconnect_crypto::verify_takeover_ed25519(
                        &spk,
                        expected_dev_id,
                        &expected_ed_pk,
                        &challenge_nonce,
                        &sig_ed25519,
                    )
                    .expect("TakeoverResponse Ed25519 signature must verify");
                }
                other => panic!("expected TakeoverResponse on conn2, got {other:?}"),
            }

            write_signaling_frame(
                &mut tls2,
                &ServerSignalingMsg::RegisterAck {
                    accepted: true,
                    reason: None,
                    server_time_unix_ms: now_unix_ms(),
                    observed_tcp_addr: "127.0.0.1:2".into(),
                    udp_stun_port: 3478,
                },
            )
            .await
            .unwrap();

            // Connection 2 now answers Ping -> Pong cleanly
            let ping = read_signaling_frame(&mut tls2).await.unwrap();
            if let ServerSignalingMsg::Ping { timestamp_ms } = ping {
                write_signaling_frame(
                    &mut tls2,
                    &ServerSignalingMsg::Pong {
                        timestamp_ms,
                        server_time_unix_ms: now_unix_ms(),
                    },
                )
                .await
                .unwrap();
            } else {
                panic!("expected Ping on conn2 after takeover");
            }
        });

        // Start signaling daemon: Conn 1 registers, then goes silent on Ping,
        // 8s keepalive + 4s pong watchdog triggers Conn 2 takeover automatically.
        state.restart_signaling_daemon_opt(None).await;

        let reconnected = tokio::time::timeout(Duration::from_secs(18), async {
            loop {
                let ping_tx_opt = {
                    let sig = state.signaling.lock().await;
                    sig.as_ref()
                        .filter(|h| h.is_registered.load(Ordering::Acquire))
                        .map(|h| h.ping_tx.clone())
                };
                if let Some(ping_tx) = ping_tx_opt {
                    let (tx, rx) = oneshot::channel();
                    if ping_tx.send(tx).await.is_ok()
                        && let Ok(Ok(Ok(_rtt))) =
                            tokio::time::timeout(Duration::from_millis(600), rx).await
                    {
                        break;
                    }
                }
                tokio::time::sleep(Duration::from_millis(200)).await;
            }
        })
        .await;

        assert!(
            reconnected.is_ok(),
            "signaling daemon must recover via signed TakeoverChallenge without waiting for ghost expiry"
        );
        srv_task.await.unwrap();
        state.stop_signaling_daemon().await;
        let _ = std::fs::remove_dir_all(&dir);
    }
}
