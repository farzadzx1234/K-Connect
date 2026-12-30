use std::collections::{HashMap, VecDeque};
use std::net::SocketAddr;

use kconnect_proto::{SessionMessage, is_blocked_tunnel_target};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpStream, lookup_host};
use tokio::sync::mpsc;

use crate::error::CoreError;

/// Bounded per-tunnel backpressure queue limit (2 MiB).
pub const MAX_TUNNEL_QUEUE_BYTES: usize = 2 * 1024 * 1024;

struct ActiveTunnel {
    tx_to_target: mpsc::Sender<Vec<u8>>,
    queued_bytes: usize,
    pending_queue: VecDeque<Vec<u8>>,
}

/// Host-side Channel 8 TCP tunnel manager enforcing SSRF blocking and 2 MiB per-tunnel backpressure.
pub struct TcpTunnelManager {
    allow_private_targets: bool,
    tunnels: HashMap<u32, ActiveTunnel>,
}

impl TcpTunnelManager {
    #[must_use]
    pub fn new(allow_private_targets: bool) -> Self {
        Self {
            allow_private_targets,
            tunnels: HashMap::new(),
        }
    }

    /// Validate `target_host` against SSRF policy AND resolve DNS to verify none of the
    /// resolved IP addresses violate loopback/link-local/metadata/private restrictions.
    pub async fn validate_and_resolve(
        &self,
        target_host: &str,
        target_port: u16,
    ) -> Result<SocketAddr, CoreError> {
        if target_port == 0 {
            return Err(CoreError::SsrfBlocked("port 0".into()));
        }
        if is_blocked_tunnel_target(target_host, self.allow_private_targets) {
            return Err(CoreError::SsrfBlocked(target_host.to_string()));
        }
        let addrs: Vec<SocketAddr> = lookup_host((target_host, target_port))
            .await
            .map_err(|e| CoreError::SsrfBlocked(format!("DNS resolve failed: {e}")))?
            .collect();
        for addr in &addrs {
            let ip_str = addr.ip().to_string();
            if is_blocked_tunnel_target(&ip_str, self.allow_private_targets) {
                return Err(CoreError::SsrfBlocked(format!(
                    "resolved IP {ip_str} blocked by SSRF policy"
                )));
            }
        }
        addrs
            .into_iter()
            .next()
            .ok_or_else(|| CoreError::SsrfBlocked("no resolved addresses".into()))
    }

    /// Open a host-side TCP tunnel after SSRF validation, forwarding target read bytes back to `outbound_tx`.
    pub async fn open_tunnel(
        &mut self,
        tunnel_id: u32,
        target_host: &str,
        target_port: u16,
        outbound_tx: mpsc::Sender<SessionMessage>,
    ) -> SessionMessage {
        let addr = match self.validate_and_resolve(target_host, target_port).await {
            Ok(a) => a,
            Err(e) => {
                return SessionMessage::TunnelOpenAck {
                    tunnel_id,
                    ok: false,
                    error: Some(e.to_string()),
                };
            }
        };

        let stream = match TcpStream::connect(addr).await {
            Ok(s) => s,
            Err(e) => {
                return SessionMessage::TunnelOpenAck {
                    tunnel_id,
                    ok: false,
                    error: Some(e.to_string()),
                };
            }
        };

        let (mut rd, mut wr) = stream.into_split();
        let (tx_to_target, mut rx_from_session) = mpsc::channel::<Vec<u8>>(64);

        tokio::spawn(async move {
            while let Some(chunk) = rx_from_session.recv().await {
                if wr.write_all(&chunk).await.is_err() {
                    break;
                }
            }
        });

        tokio::spawn(async move {
            let mut buf = vec![0u8; 32 * 1024];
            loop {
                match rd.read(&mut buf).await {
                    Ok(0) => {
                        let _ = outbound_tx
                            .send(SessionMessage::TunnelClose {
                                tunnel_id,
                                reason: None,
                            })
                            .await;
                        break;
                    }
                    Ok(n) => {
                        if outbound_tx
                            .send(SessionMessage::TunnelData {
                                tunnel_id,
                                data: buf[..n].to_vec(),
                            })
                            .await
                            .is_err()
                        {
                            break;
                        }
                    }
                    Err(e) => {
                        let _ = outbound_tx
                            .send(SessionMessage::TunnelClose {
                                tunnel_id,
                                reason: Some(e.to_string()),
                            })
                            .await;
                        break;
                    }
                }
            }
        });

        self.tunnels.insert(
            tunnel_id,
            ActiveTunnel {
                tx_to_target,
                queued_bytes: 0,
                pending_queue: VecDeque::new(),
            },
        );

        SessionMessage::TunnelOpenAck {
            tunnel_id,
            ok: true,
            error: None,
        }
    }

    /// Push incoming tunnel bytes with strict 2 MiB per-tunnel backpressure limit.
    pub fn push_data(&mut self, tunnel_id: u32, data: Vec<u8>) -> Result<(), CoreError> {
        let Some(tunnel) = self.tunnels.get_mut(&tunnel_id) else {
            return Err(CoreError::InvalidState("unknown tunnel_id"));
        };
        if tunnel.queued_bytes.saturating_add(data.len()) > MAX_TUNNEL_QUEUE_BYTES {
            self.tunnels.remove(&tunnel_id);
            return Err(CoreError::Provider(
                "tunnel backpressure limit (2 MiB) exceeded; tunnel closed".into(),
            ));
        }

        match tunnel.tx_to_target.try_send(data) {
            Ok(()) => Ok(()),
            Err(mpsc::error::TrySendError::Full(chunk)) => {
                tunnel.queued_bytes += chunk.len();
                tunnel.pending_queue.push_back(chunk);
                Ok(())
            }
            Err(mpsc::error::TrySendError::Closed(_)) => {
                self.tunnels.remove(&tunnel_id);
                Err(CoreError::Provider("tunnel target closed".into()))
            }
        }
    }

    /// Flush queued chunks for a tunnel when socket writer catches up.
    pub fn flush_pending(&mut self, tunnel_id: u32) {
        if let Some(tunnel) = self.tunnels.get_mut(&tunnel_id) {
            while let Some(front) = tunnel.pending_queue.front() {
                let len = front.len();
                if tunnel.tx_to_target.try_send(front.clone()).is_ok() {
                    tunnel.pending_queue.pop_front();
                    tunnel.queued_bytes = tunnel.queued_bytes.saturating_sub(len);
                } else {
                    break;
                }
            }
        }
    }

    pub fn close_tunnel(&mut self, tunnel_id: u32) {
        self.tunnels.remove(&tunnel_id);
    }
}
