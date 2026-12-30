pub mod config;
pub mod error;
pub mod health;
pub mod ratelimit;
pub mod state;
pub mod storage;
pub mod tcp_server;
pub mod tls;
pub mod udp_stun;

use std::net::SocketAddr;
use std::path::Path;
use std::sync::Arc;
use std::time::{Duration, Instant};

use kconnect_proto::InviteUri;
use tokio::net::{TcpListener, UdpSocket};
use tokio::task::JoinHandle;
use tokio_rustls::TlsAcceptor;
use tracing::{info, warn};

use crate::config::{AccessMode, ServerConfig};
use crate::error::ServerError;
use crate::health::run_health_server;
use crate::ratelimit::IpSecurityGuard;
use crate::state::ServerState;
use crate::storage::{
    load_access_token_hash, load_invite_token, load_or_generate_access_token,
    load_or_generate_tls_identity, load_tls_identity,
};
use crate::tcp_server::run_tcp_server;
use crate::tls::build_tls_server_config;
use crate::udp_stun::run_udp_stun;

/// Running server instance with bound local addresses and background tasks.
pub struct RunningServer {
    pub tcp_addr: SocketAddr,
    pub udp_stun_addr: SocketAddr,
    pub health_addr: Option<SocketAddr>,
    pub spk: [u8; 32],
    pub state: Arc<ServerState>,
    pub guard: Arc<IpSecurityGuard>,
    tasks: Vec<JoinHandle<()>>,
}

impl RunningServer {
    /// Gracefully abort background server tasks.
    pub fn shutdown(self) {
        for task in self.tasks {
            task.abort();
        }
    }
}

/// Start the signaling/relay PQ-TLS TCP server, UDP STUN-lite responder,
/// optional loopback health server, and periodic maintenance sweepers.
pub async fn start_server(cfg: ServerConfig) -> Result<RunningServer, ServerError> {
    cfg.validate()?;
    let cfg = Arc::new(cfg);

    let mut extra_sans = cfg.tls_san_hosts.clone();
    if let Some(pub_host) = &cfg.public_host {
        extra_sans.push(pub_host.clone());
    }

    let tls_identity = load_or_generate_tls_identity(&cfg.data_dir, &extra_sans)?;
    let spk = tls_identity.spk;

    let token_hash = match cfg.access_mode {
        AccessMode::Private => {
            let store = load_or_generate_access_token(&cfg.data_dir)?;
            Some(store.token_hash)
        }
        AccessMode::Open => None,
    };

    let tls_config = build_tls_server_config(tls_identity.cert_der, tls_identity.key_der)?;
    let acceptor = TlsAcceptor::from(tls_config);

    let tcp_listener = TcpListener::bind(&cfg.listen_addr).await?;
    let tcp_addr = tcp_listener.local_addr()?;

    let udp_socket = UdpSocket::bind(&cfg.udp_stun_addr).await?;
    let udp_stun_addr = udp_socket.local_addr()?;

    let state = ServerState::new(
        spk,
        cfg.access_mode,
        token_hash,
        udp_stun_addr.port(),
        cfg.pending_connect_ttl(),
        cfg.relay_queue_cap_bytes,
    );
    let guard = IpSecurityGuard::from_config(&cfg);

    let mut tasks = Vec::new();

    let health_addr = if let Some(addr) = &cfg.health_addr {
        let listener = TcpListener::bind(addr).await?;
        let bound = listener.local_addr()?;
        tasks.push(tokio::spawn(run_health_server(listener, Arc::clone(&state))));
        Some(bound)
    } else {
        None
    };

    tasks.push(tokio::spawn(run_tcp_server(
        tcp_listener,
        acceptor,
        Arc::clone(&cfg),
        Arc::clone(&state),
        Arc::clone(&guard),
    )));

    tasks.push(tokio::spawn(run_udp_stun(udp_socket, Arc::clone(&guard))));

    let sweep_state = Arc::clone(&state);
    let sweep_guard = Arc::clone(&guard);
    let sweep_data_dir = cfg.data_dir.clone();
    let is_private = cfg.access_mode == AccessMode::Private;
    tasks.push(tokio::spawn(async move {
        let mut interval = tokio::time::interval(Duration::from_secs(10));
        loop {
            interval.tick().await;
            sweep_state.sweep_expired_pending().await;
            sweep_guard.sweep_stale(Instant::now());
            if is_private
                && let Ok(updated) = load_access_token_hash(&sweep_data_dir)
            {
                sweep_state.set_token_hash(Some(updated.token_hash)).await;
            }
        }
    }));

    info!(
        tcp = %tcp_addr,
        udp_stun = %udp_stun_addr,
        mode = cfg.access_mode.as_str(),
        "kconnect-server started"
    );
    if let Some(h) = health_addr {
        info!(health = %h, "health endpoint listening");
    }
    if cfg.access_mode == AccessMode::Open {
        warn!("server running in OPEN access mode (no access token required)");
    }

    Ok(RunningServer {
        tcp_addr,
        udp_stun_addr,
        health_addr,
        spk,
        state,
        guard,
        tasks,
    })
}

/// Construct an `InviteUri` from persisted TLS identity and token in `data_dir`.
pub fn build_invite_uri(
    cfg: &ServerConfig,
    host_override: Option<&str>,
    port_override: Option<u16>,
    name_override: Option<&str>,
) -> Result<InviteUri, ServerError> {
    let tls_id = load_tls_identity(&cfg.data_dir)?;
    let host = host_override
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .or_else(|| {
            cfg.public_host
                .as_deref()
                .map(str::trim)
                .filter(|s| !s.is_empty())
        })
        .ok_or_else(|| {
            ServerError::Config(
                "public host required for invite URI (pass --host <host> or set public_host in config)"
                    .into(),
            )
        })?
        .to_string();

    let port = port_override
        .or_else(|| parse_port_from_addr(&cfg.listen_addr))
        .unwrap_or(kconnect_proto::DEFAULT_SERVER_PORT);

    let token = match cfg.access_mode {
        AccessMode::Private => load_invite_token(&cfg.data_dir)?.map(|z| z.to_string()),
        AccessMode::Open => None,
    };

    let name = name_override
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_string)
        .or_else(|| cfg.server_name.clone());

    Ok(InviteUri {
        host,
        port,
        spk: tls_id.spk,
        token,
        mode: cfg.access_mode.to_proto_mode(),
        name,
    })
}

fn parse_port_from_addr(addr: &str) -> Option<u16> {
    if let Ok(sock) = addr.parse::<SocketAddr>() {
        return Some(sock.port());
    }
    addr.rsplit_once(':').and_then(|(_, p)| p.parse::<u16>().ok())
}

/// Helper to check whether `data_dir` already has a persisted TLS identity.
#[must_use]
pub fn has_persisted_identity(data_dir: &Path) -> bool {
    data_dir.join("cert.pem").exists() && data_dir.join("key.pem").exists()
}
