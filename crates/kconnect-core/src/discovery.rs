use std::collections::HashMap;
use std::net::{Ipv4Addr, SocketAddr, SocketAddrV4};
use std::sync::{Arc, RwLock};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use kconnect_crypto::{DeviceIdentity, verify_lan_beacon};
use kconnect_proto::{
    DeviceId, FrameKind, LanDiscoveryBeacon, MAX_SIGNALING_FRAME_BYTES, decode_frame, encode_frame,
};
use tokio::net::UdpSocket;
use tokio::sync::watch;

use crate::error::CoreError;

/// Single unambiguous LAN discovery UDP port (signed beacons, zero mDNS daemon conflicts).
pub const LAN_DISCOVERY_PORT: u16 = 7444;

/// Maximum clock skew accepted on signed LAN discovery beacons (120 seconds).
pub const MAX_BEACON_SKEW_MS: u64 = 120_000;

/// Default peer expiry in the LAN discovery cache.
pub const LAN_PEER_TTL: Duration = Duration::from_secs(15);

/// Discovered LAN peer whose dual signature (`Ed25519 + ML-DSA-65`) verified cleanly.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LanPeerInfo {
    pub device_id: DeviceId,
    pub identity_fp: [u8; 32],
    pub display_name: String,
    pub addr: SocketAddr,
    pub listen_port: u16,
    pub capability_flags: u32,
    pub last_seen_unix_ms: u64,
}

fn now_unix_ms() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_millis() as u64)
        .unwrap_or(0)
}

/// Build and dual-sign a `FrameKind::LanDiscovery` UDP datagram for broadcasting.
pub fn encode_lan_beacon_frame(
    identity: &DeviceIdentity,
    display_name: &str,
    listen_port: u16,
    capability_flags: u32,
) -> Result<Vec<u8>, CoreError> {
    let mut beacon = LanDiscoveryBeacon {
        protocol_version: 1,
        device_id: identity.device_id(),
        display_name: display_name.chars().take(128).collect(),
        listen_port,
        capability_flags,
        timestamp_ms: now_unix_ms(),
        ed25519_pk: [0u8; 32],
        mldsa65_pk: Vec::new(),
        sig_ed25519: [0u8; 64],
        sig_mldsa65: Vec::new(),
    };
    identity.sign_lan_beacon(&mut beacon)?;
    let payload = beacon.encode()?;
    Ok(encode_frame(FrameKind::LanDiscovery, &payload)?)
}

/// Decode and cryptographically verify a `FrameKind::LanDiscovery` UDP datagram.
pub fn decode_and_verify_lan_beacon_frame(
    datagram: &[u8],
    src_addr: SocketAddr,
) -> Result<LanPeerInfo, CoreError> {
    if datagram.len() > MAX_SIGNALING_FRAME_BYTES + kconnect_proto::FRAME_HEADER_LEN {
        return Err(CoreError::Tls("oversized LAN beacon datagram".into()));
    }
    let (frame, consumed) = decode_frame(datagram)?;
    if frame.kind != FrameKind::LanDiscovery || consumed != datagram.len() {
        return Err(CoreError::Tls("invalid LAN beacon frame kind or trailing bytes".into()));
    }
    let beacon = LanDiscoveryBeacon::decode(&frame.payload)?;
    if beacon.protocol_version != 1 {
        return Err(CoreError::Tls("unsupported LAN beacon version".into()));
    }
    let now = now_unix_ms();
    if now.abs_diff(beacon.timestamp_ms) > MAX_BEACON_SKEW_MS {
        return Err(CoreError::Tls("stale LAN beacon timestamp".into()));
    }
    let identity_fp = verify_lan_beacon(&beacon)?;
    let connect_addr = SocketAddr::new(src_addr.ip(), beacon.listen_port);
    Ok(LanPeerInfo {
        device_id: beacon.device_id,
        identity_fp,
        display_name: beacon.display_name,
        addr: connect_addr,
        listen_port: beacon.listen_port,
        capability_flags: beacon.capability_flags,
        last_seen_unix_ms: now,
    })
}

type LanPeerMap = HashMap<[u8; 32], (LanPeerInfo, Instant)>;

/// Thread-safe cache of recently discovered LAN peers.
#[derive(Default, Clone)]
pub struct LanPeerCache {
    inner: Arc<RwLock<LanPeerMap>>,
}

impl LanPeerCache {
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    pub fn record(&self, peer: LanPeerInfo, now: Instant) {
        if let Ok(mut guard) = self.inner.write() {
            guard.insert(peer.identity_fp, (peer, now));
        }
    }

    pub fn prune_expired(&self, now: Instant, ttl: Duration) {
        if let Ok(mut guard) = self.inner.write() {
            guard.retain(|_, (_, seen)| now.duration_since(*seen) <= ttl);
        }
    }

    #[must_use]
    pub fn list(&self) -> Vec<LanPeerInfo> {
        let now = Instant::now();
        self.prune_expired(now, LAN_PEER_TTL);
        self.inner
            .read()
            .map(|g| g.values().map(|(p, _)| p.clone()).collect())
            .unwrap_or_default()
    }
}

/// Signed UDP `7444` LAN discovery broadcaster & listener.
pub struct LanDiscoveryService {
    cache: LanPeerCache,
    shutdown_tx: watch::Sender<bool>,
}

impl LanDiscoveryService {
    /// Start listening & periodically broadcasting on `0.0.0.0:<port>` (typically `LAN_DISCOVERY_PORT = 7444`).
    pub async fn start(
        identity: Arc<DeviceIdentity>,
        display_name: String,
        direct_listen_port: u16,
        capability_flags: u32,
        discovery_port: u16,
        broadcast_interval: Duration,
    ) -> Result<Self, CoreError> {
        let bind_addr = SocketAddr::V4(SocketAddrV4::new(Ipv4Addr::UNSPECIFIED, discovery_port));
        let socket = UdpSocket::bind(bind_addr).await?;
        socket.set_broadcast(true)?;
        let socket = Arc::new(socket);

        let cache = LanPeerCache::new();
        let (shutdown_tx, mut shutdown_rx) = watch::channel(false);

        // Listener task
        let recv_sock = socket.clone();
        let recv_cache = cache.clone();
        let self_fp = identity.identity_fp();
        let mut rx_shutdown = shutdown_rx.clone();
        tokio::spawn(async move {
            let mut buf = vec![0u8; 65_536];
            loop {
                tokio::select! {
                    _ = rx_shutdown.changed() => {
                        if *rx_shutdown.borrow() {
                            break;
                        }
                    }
                    res = recv_sock.recv_from(&mut buf) => {
                        match res {
                            Ok((n, src)) => {
                                if let Ok(peer) = decode_and_verify_lan_beacon_frame(&buf[..n], src)
                                    && peer.identity_fp != self_fp
                                {
                                    recv_cache.record(peer, Instant::now());
                                }
                            }
                            Err(e) if e.kind() == std::io::ErrorKind::ConnectionReset
                                || e.kind() == std::io::ErrorKind::WouldBlock
                                || e.kind() == std::io::ErrorKind::TimedOut =>
                            {
                                continue;
                            }
                            Err(_) => {
                                tokio::time::sleep(Duration::from_millis(50)).await;
                            }
                        }
                    }
                }
            }
        });

        // Broadcaster task
        let send_sock = socket;
        let broadcast_target =
            SocketAddr::V4(SocketAddrV4::new(Ipv4Addr::BROADCAST, discovery_port));
        tokio::spawn(async move {
            let mut ticker = tokio::time::interval(broadcast_interval);
            loop {
                tokio::select! {
                    _ = shutdown_rx.changed() => {
                        if *shutdown_rx.borrow() {
                            break;
                        }
                    }
                    _ = ticker.tick() => {
                        if let Ok(frame) = encode_lan_beacon_frame(
                            &identity,
                            &display_name,
                            direct_listen_port,
                            capability_flags,
                        ) {
                            let _ = send_sock.send_to(&frame, broadcast_target).await;
                        }
                    }
                }
            }
        });

        Ok(Self { cache, shutdown_tx })
    }

    #[must_use]
    pub fn peers(&self) -> Vec<LanPeerInfo> {
        self.cache.list()
    }

    #[must_use]
    pub fn cache(&self) -> LanPeerCache {
        self.cache.clone()
    }

    pub fn stop(&self) {
        let _ = self.shutdown_tx.send(true);
    }
}

impl Drop for LanDiscoveryService {
    fn drop(&mut self) {
        self.stop();
    }
}
