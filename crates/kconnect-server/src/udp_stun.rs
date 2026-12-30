use std::sync::Arc;
use std::time::Instant;

use kconnect_proto::{UdpProbeReq, UdpProbeResp};
use tokio::net::UdpSocket;
use tracing::warn;

use crate::ratelimit::IpSecurityGuard;

/// Run the stateless, zero-log UDP STUN-lite probe responder (`UdpProbeReq` -> `UdpProbeResp`).
pub async fn run_udp_stun(socket: UdpSocket, guard: Arc<IpSecurityGuard>) {
    let mut buf = [0u8; 256];
    loop {
        let (len, peer_addr) = match socket.recv_from(&mut buf).await {
            Ok(pair) => pair,
            Err(e) => {
                warn!("UDP STUN-lite recv error: {e}");
                tokio::time::sleep(std::time::Duration::from_millis(20)).await;
                continue;
            }
        };

        if !guard.check_udp_stun_rate(peer_addr.ip(), Instant::now()) {
            continue;
        }

        let Ok(req) = UdpProbeReq::decode(&buf[..len]) else {
            continue;
        };

        let resp = UdpProbeResp::new(req.nonce, peer_addr).encode();
        let _ = socket.send_to(&resp, peer_addr).await;
    }
}
