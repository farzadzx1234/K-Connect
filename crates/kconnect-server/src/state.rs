use std::collections::HashMap;
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, AtomicUsize, Ordering};
use std::time::{Duration, Instant};

use kconnect_proto::DeviceId;
use tokio::sync::{RwLock, mpsc, watch};

use crate::config::AccessMode;

/// Maximum concurrent outgoing `ConnectRequest`s per initiator `DeviceId`.
pub const MAX_PENDING_PER_PEER: usize = 16;

/// RAII reservation keeping per-session directional relay queue strictly byte-bounded.
#[derive(Debug)]
pub struct RelayByteReservation {
    counter: Arc<AtomicUsize>,
    len: usize,
}

impl Drop for RelayByteReservation {
    fn drop(&mut self) {
        self.counter.fetch_sub(self.len, Ordering::AcqRel);
    }
}

/// Outbound relay packet paired with its byte-queue reservation.
#[derive(Debug)]
pub struct QueuedRelayPacket {
    pub frame_bytes: Vec<u8>,
    pub _reservation: RelayByteReservation,
}

/// Directional byte counter enforcing the 16 MiB per-session directional cap.
#[derive(Debug)]
pub struct RelayDirQueue {
    queued_bytes: Arc<AtomicUsize>,
    cap_bytes: usize,
}

impl RelayDirQueue {
    #[must_use]
    pub fn new(cap_bytes: usize) -> Self {
        Self {
            queued_bytes: Arc::new(AtomicUsize::new(0)),
            cap_bytes,
        }
    }

    pub fn try_reserve(&self, len: usize) -> Option<RelayByteReservation> {
        let mut cur = self.queued_bytes.load(Ordering::Acquire);
        loop {
            let next = cur.checked_add(len)?;
            if next > self.cap_bytes {
                return None;
            }
            match self.queued_bytes.compare_exchange_weak(
                cur,
                next,
                Ordering::AcqRel,
                Ordering::Acquire,
            ) {
                Ok(_) => {
                    return Some(RelayByteReservation {
                        counter: Arc::clone(&self.queued_bytes),
                        len,
                    });
                }
                Err(actual) => cur = actual,
            }
        }
    }

    #[must_use]
    pub fn queued_bytes(&self) -> usize {
        self.queued_bytes.load(Ordering::Acquire)
    }
}

/// Handle to send control or relay frames to an authenticated peer connection.
#[derive(Clone)]
pub struct PeerHandle {
    pub conn_id: u64,
    pub device_id: DeviceId,
    pub identity_fp: [u8; 32],
    pub capability_flags: u32,
    pub ctrl_tx: mpsc::Sender<Vec<u8>>,
    pub relay_tx: mpsc::UnboundedSender<QueuedRelayPacket>,
    pub evict_tx: watch::Sender<bool>,
}

/// Pending `ConnectRequest` awaiting `ConnectAccept` / `ConnectReject` within TTL (`60s`).
#[derive(Clone)]
struct PendingConnect {
    from_device_id: DeviceId,
    from_conn_id: u64,
    target_device_id: DeviceId,
    target_conn_id: u64,
    expires_at: Instant,
}

struct RelayEndpoint {
    conn_id: u64,
    relay_tx: mpsc::UnboundedSender<QueuedRelayPacket>,
    inbound_queue: RelayDirQueue,
}

/// Authenticated two-party blind relay session.
struct RelaySession {
    a: RelayEndpoint,
    b: RelayEndpoint,
}

/// Result of attempting to forward a `RelayEnvelope` frame.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RelayForwardOutcome {
    Forwarded,
    Unauthorized,
    QueueFullOrClosed,
}

/// Snapshot of server health/metrics for `/healthz`.
#[derive(Debug, Clone, serde::Serialize)]
pub struct HealthSnapshot {
    pub status: &'static str,
    pub uptime_secs: u64,
    pub active_peers: usize,
    pub active_relays: usize,
    pub mode: &'static str,
}

/// Shared concurrent state for `kconnect-server`.
pub struct ServerState {
    pub server_spk: [u8; 32],
    pub access_mode: AccessMode,
    token_hash: RwLock<Option<[u8; 32]>>,
    pub udp_stun_port: u16,
    pub pending_ttl: Duration,
    pub relay_queue_cap_bytes: usize,
    pub started_at: Instant,
    next_conn_id: AtomicU64,
    peers: RwLock<HashMap<DeviceId, PeerHandle>>,
    pending_connects: RwLock<HashMap<[u8; 16], PendingConnect>>,
    relays: RwLock<HashMap<[u8; 16], RelaySession>>,
}

impl ServerState {
    #[must_use]
    pub fn new(
        server_spk: [u8; 32],
        access_mode: AccessMode,
        token_hash: Option<[u8; 32]>,
        udp_stun_port: u16,
        pending_ttl: Duration,
        relay_queue_cap_bytes: usize,
    ) -> Arc<Self> {
        Arc::new(Self {
            server_spk,
            access_mode,
            token_hash: RwLock::new(token_hash),
            udp_stun_port,
            pending_ttl,
            relay_queue_cap_bytes,
            started_at: Instant::now(),
            next_conn_id: AtomicU64::new(1),
            peers: RwLock::new(HashMap::new()),
            pending_connects: RwLock::new(HashMap::new()),
            relays: RwLock::new(HashMap::new()),
        })
    }

    #[must_use]
    pub fn alloc_conn_id(&self) -> u64 {
        self.next_conn_id.fetch_add(1, Ordering::Relaxed)
    }

    pub async fn set_token_hash(&self, token_hash: Option<[u8; 32]>) {
        *self.token_hash.write().await = token_hash;
    }

    pub async fn current_token_hash(&self) -> Option<[u8; 32]> {
        *self.token_hash.read().await
    }

    /// Atomically register `DeviceId` under first-owner lock. Returns `false` if already active.
    pub async fn try_register_peer(&self, peer: PeerHandle) -> bool {
        let mut peers = self.peers.write().await;
        if peers.contains_key(&peer.device_id) {
            return false;
        }
        peers.insert(peer.device_id, peer);
        true
    }

    /// Look up the `identity_fp` of a currently registered `DeviceId`, if online.
    pub async fn existing_identity_fp(&self, device_id: DeviceId) -> Option<[u8; 32]> {
        let peers = self.peers.read().await;
        peers.get(&device_id).map(|p| p.identity_fp)
    }

    /// Atomically replace an active `PeerHandle` for the same `identity_fp` on authenticated takeover.
    ///
    /// Re-checks `existing.identity_fp == peer.identity_fp` under the write lock to prevent TOCTOU races,
    /// and notifies the replaced connection via `evict_tx.send(true)`.
    pub async fn replace_peer_on_takeover(
        &self,
        peer: PeerHandle,
    ) -> Result<Option<PeerHandle>, PeerHandle> {
        let mut peers = self.peers.write().await;
        if let Some(existing) = peers.get(&peer.device_id)
            && existing.identity_fp != peer.identity_fp
        {
            return Err(peer);
        }
        let replaced = peers.insert(peer.device_id, peer);
        if let Some(ref old) = replaced {
            let _ = old.evict_tx.send(true);
        }
        Ok(replaced)
    }

    /// Remove peer, any pending connects involving `conn_id`, and any active relays for `conn_id`.
    pub async fn unregister_peer(&self, device_id: DeviceId, conn_id: u64) {
        {
            let mut peers = self.peers.write().await;
            if let Some(existing) = peers.get(&device_id)
                && existing.conn_id == conn_id
            {
                peers.remove(&device_id);
            }
        }
        {
            let mut pending = self.pending_connects.write().await;
            pending.retain(|_, p| p.from_conn_id != conn_id && p.target_conn_id != conn_id);
        }
        {
            let mut relays = self.relays.write().await;
            relays.retain(|_, r| r.a.conn_id != conn_id && r.b.conn_id != conn_id);
        }
    }

    /// Initiate a pending connection request from `from_peer` to `target_device_id`.
    /// Returns the target `PeerHandle` if online and session_id is unused.
    pub async fn create_pending_connect(
        &self,
        from_device_id: DeviceId,
        from_conn_id: u64,
        target_device_id: DeviceId,
        session_id: [u8; 16],
    ) -> Result<PeerHandle, Option<&'static str>> {
        if from_device_id == target_device_id {
            return Err(Some("cannot connect to self"));
        }

        let target_peer = {
            let peers = self.peers.read().await;
            peers.get(&target_device_id).cloned()
        };
        let Some(target) = target_peer else {
            return Err(None);
        };

        {
            let relays = self.relays.read().await;
            if relays.contains_key(&session_id) {
                return Err(Some("session_id already active"));
            }
        }

        let now = Instant::now();
        let mut pending = self.pending_connects.write().await;
        pending.retain(|_, p| p.expires_at > now);
        if pending.contains_key(&session_id) {
            return Err(Some("session_id already pending"));
        }
        let sender_pending_count = pending
            .values()
            .filter(|p| p.from_device_id == from_device_id || p.from_conn_id == from_conn_id)
            .count();
        if sender_pending_count >= MAX_PENDING_PER_PEER {
            return Err(Some("too many pending connect requests"));
        }
        pending.insert(
            session_id,
            PendingConnect {
                from_device_id,
                from_conn_id,
                target_device_id,
                target_conn_id: target.conn_id,
                expires_at: now + self.pending_ttl,
            },
        );
        Ok(target)
    }

    /// Resolve a `ConnectAccept` from `responder_conn_id`, activating a blind relay session.
    /// Returns the initiator's `PeerHandle` if valid and unexpired.
    pub async fn accept_pending_connect(
        &self,
        responder_device_id: DeviceId,
        responder_conn_id: u64,
        session_id: [u8; 16],
    ) -> Option<PeerHandle> {
        let now = Instant::now();
        let pending = {
            let mut map = self.pending_connects.write().await;
            let entry = map.remove(&session_id)?;
            if entry.expires_at <= now
                || entry.target_device_id != responder_device_id
                || entry.target_conn_id != responder_conn_id
            {
                return None;
            }
            entry
        };

        let (initiator_peer, responder_peer) = {
            let peers = self.peers.read().await;
            let init = peers.get(&pending.from_device_id)?.clone();
            let resp = peers.get(&pending.target_device_id)?.clone();
            if init.conn_id != pending.from_conn_id || resp.conn_id != pending.target_conn_id {
                return None;
            }
            (init, resp)
        };

        let session = RelaySession {
            a: RelayEndpoint {
                conn_id: initiator_peer.conn_id,
                relay_tx: initiator_peer.relay_tx.clone(),
                inbound_queue: RelayDirQueue::new(self.relay_queue_cap_bytes),
            },
            b: RelayEndpoint {
                conn_id: responder_peer.conn_id,
                relay_tx: responder_peer.relay_tx.clone(),
                inbound_queue: RelayDirQueue::new(self.relay_queue_cap_bytes),
            },
        };

        let mut relays = self.relays.write().await;
        relays.insert(session_id, session);
        Some(initiator_peer)
    }

    /// Resolve a `ConnectReject` from `responder_conn_id`.
    pub async fn reject_pending_connect(
        &self,
        responder_device_id: DeviceId,
        responder_conn_id: u64,
        session_id: [u8; 16],
    ) -> Option<PeerHandle> {
        let now = Instant::now();
        let pending = {
            let mut map = self.pending_connects.write().await;
            let entry = map.remove(&session_id)?;
            if entry.expires_at <= now
                || entry.target_device_id != responder_device_id
                || entry.target_conn_id != responder_conn_id
            {
                return None;
            }
            entry
        };

        let peers = self.peers.read().await;
        let init = peers.get(&pending.from_device_id)?.clone();
        if init.conn_id == pending.from_conn_id {
            Some(init)
        } else {
            None
        }
    }

    /// Blindly forward an already-framed `RelayEnvelope` wire packet to the other authenticated endpoint.
    /// Never inspects, logs, or stores `opaque_ciphertext`.
    pub async fn forward_relay_frame(
        &self,
        sender_conn_id: u64,
        session_id: &[u8; 16],
        wire_frame_bytes: Vec<u8>,
    ) -> RelayForwardOutcome {
        let should_remove = {
            let relays = self.relays.read().await;
            let Some(session) = relays.get(session_id) else {
                return RelayForwardOutcome::Unauthorized;
            };
            let target = if session.a.conn_id == sender_conn_id {
                &session.b
            } else if session.b.conn_id == sender_conn_id {
                &session.a
            } else {
                return RelayForwardOutcome::Unauthorized;
            };

            if target.relay_tx.is_closed() {
                true
            } else if let Some(reservation) = target.inbound_queue.try_reserve(wire_frame_bytes.len()) {
                let pkt = QueuedRelayPacket {
                    frame_bytes: wire_frame_bytes,
                    _reservation: reservation,
                };
                if target.relay_tx.send(pkt).is_err() {
                    true
                } else {
                    return RelayForwardOutcome::Forwarded;
                }
            } else {
                // Transient 16 MiB cap overflow while target is open: drop frame without
                // destroying the active RelaySession.
                return RelayForwardOutcome::QueueFullOrClosed;
            }
        };

        if should_remove {
            let mut relays = self.relays.write().await;
            if let Some(session) = relays.get(session_id)
                && (session.a.relay_tx.is_closed() || session.b.relay_tx.is_closed())
            {
                relays.remove(session_id);
            }
        }
        RelayForwardOutcome::QueueFullOrClosed
    }

    /// Sweep expired pending connect requests.
    pub async fn sweep_expired_pending(&self) {
        let now = Instant::now();
        let mut pending = self.pending_connects.write().await;
        pending.retain(|_, p| p.expires_at > now);
    }

    pub async fn health_snapshot(&self) -> HealthSnapshot {
        let active_peers = self.peers.read().await.len();
        let active_relays = self.relays.read().await.len();
        HealthSnapshot {
            status: "ok",
            uptime_secs: self.started_at.elapsed().as_secs(),
            active_peers,
            active_relays,
            mode: self.access_mode.as_str(),
        }
    }
}
