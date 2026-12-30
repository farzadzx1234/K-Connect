use std::io::ErrorKind;
use std::net::SocketAddr;
use std::time::Duration;

use getrandom::SysRng;
use kconnect_proto::{UdpProbeReq, UdpProbeResp};
use rand_core::{Rng as _, UnwrapErr};
use subtle::ConstantTimeEq as _;
use tokio::net::UdpSocket;

use crate::error::CoreError;

const PUNCH_MAGIC_REQ: [u8; 8] = *b"KCPUNCH\0";
const PUNCH_MAGIC_ACK: [u8; 8] = *b"KCPACK\0\0";
const PUNCH_PACKET_LEN: usize = 8 + 32;

/// Probe a `kconnect-server` UDP STUN-lite endpoint (`3478`) from the local UDP socket
/// that will subsequently be handed to `quinn` for P2P hole punching.
pub async fn probe_reflexive_addr(
    socket: &UdpSocket,
    stun_addr: SocketAddr,
    client_identity_fp_prefix: [u8; 16],
    timeout: Duration,
) -> Result<SocketAddr, CoreError> {
    probe_reflexive_addr_with_retries(socket, stun_addr, client_identity_fp_prefix, timeout, 1).await
}

/// Probe a `kconnect-server` UDP STUN-lite endpoint with configurable retries (`attempts`, defaulting
/// to 2 if `0` is passed) and strict IP family matching against `socket.local_addr()`.
pub async fn probe_reflexive_addr_with_retries(
    socket: &UdpSocket,
    stun_addr: SocketAddr,
    client_identity_fp_prefix: [u8; 16],
    per_try_timeout: Duration,
    attempts: usize,
) -> Result<SocketAddr, CoreError> {
    if let Ok(local) = socket.local_addr()
        && local.is_ipv4() != stun_addr.is_ipv4()
    {
        return Err(CoreError::Io(std::io::Error::new(
            ErrorKind::AddrNotAvailable,
            "STUN address family does not match local UDP socket",
        )));
    }

    let tries = if attempts == 0 { 2 } else { attempts };
    let mut sent_nonces: Vec<[u8; 16]> = Vec::with_capacity(tries);
    let mut buf = [0u8; 128];

    for _ in 0..tries {
        let mut nonce = [0u8; 16];
        UnwrapErr(SysRng).fill_bytes(&mut nonce);
        sent_nonces.push(nonce);

        let req = UdpProbeReq::new(nonce, client_identity_fp_prefix);
        let bytes = req.encode();
        socket.send_to(&bytes, stun_addr).await?;

        let deadline = tokio::time::Instant::now() + per_try_timeout;
        loop {
            let remaining = deadline.saturating_duration_since(tokio::time::Instant::now());
            if remaining.is_zero() {
                break;
            }
            match tokio::time::timeout(remaining, socket.recv_from(&mut buf)).await {
                Ok(Ok((n, _from))) => {
                    if let Ok(resp) = UdpProbeResp::decode(&buf[..n])
                        && sent_nonces.contains(&resp.nonce)
                    {
                        return Ok(resp.reflexive_addr);
                    }
                }
                Ok(Err(e))
                    if matches!(e.kind(), ErrorKind::ConnectionReset | ErrorKind::WouldBlock) =>
                {
                    continue;
                }
                Ok(Err(e)) => return Err(CoreError::Io(e)),
                Err(_) => break,
            }
        }
    }

    Err(CoreError::Timeout("STUN-lite probe timed out"))
}

fn compute_punch_auth_tag(session_id: &[u8; 16]) -> [u8; 32] {
    let mut hasher = blake3::Hasher::new();
    hasher.update(session_id);
    hasher.update(b"kconnect-punch-v1");
    *hasher.finalize().as_bytes()
}

/// Exchange `BLAKE3(session_id || "kconnect-punch-v1")`-authenticated `KCPUNCH`/`KCPACK` packets
/// on the exact UDP socket that will be handed to `quinn::Endpoint`.
///
/// Once a verified peer address is observed, sends a short `KCPACK` burst and returns `Some(peer_addr)`
/// immediately so the socket can be transferred to `quinn` before QUIC Initial packets arrive.
/// Returns `None` quickly on timeout or if no family-compatible candidates are available.
pub async fn punch_udp_hole(
    socket: &UdpSocket,
    peer_candidates: &[SocketAddr],
    session_id: [u8; 16],
    is_initiator: bool,
    timeout: Duration,
) -> Option<SocketAddr> {
    let local_is_v4 = socket.local_addr().ok().map(|a| a.is_ipv4());
    let mut targets: Vec<SocketAddr> = Vec::with_capacity(peer_candidates.len());
    for &cand in peer_candidates {
        if cand.port() == 0 || cand.ip().is_unspecified() {
            continue;
        }
        if let Some(is_v4) = local_is_v4
            && cand.is_ipv4() != is_v4
        {
            continue;
        }
        if !targets.contains(&cand) {
            targets.push(cand);
        }
    }
    if targets.is_empty() || timeout.is_zero() {
        return None;
    }

    let auth_tag = compute_punch_auth_tag(&session_id);
    let mut req_pkt = [0u8; PUNCH_PACKET_LEN];
    req_pkt[..8].copy_from_slice(&PUNCH_MAGIC_REQ);
    req_pkt[8..].copy_from_slice(&auth_tag);

    let mut ack_pkt = [0u8; PUNCH_PACKET_LEN];
    ack_pkt[..8].copy_from_slice(&PUNCH_MAGIC_ACK);
    ack_pkt[8..].copy_from_slice(&auth_tag);

    let deadline = tokio::time::Instant::now() + timeout;
    let mut retry_tick = tokio::time::interval(Duration::from_millis(50));
    retry_tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);

    let mut buf = [0u8; 256];
    let mut verified_peer: Option<SocketAddr> = None;

    loop {
        let now = tokio::time::Instant::now();
        if now >= deadline {
            break;
        }
        let remaining = deadline.saturating_duration_since(now);

        tokio::select! {
            _ = retry_tick.tick() => {
                for &target in &targets {
                    let _ = socket.send_to(&req_pkt, target).await;
                }
            }
            recv_res = tokio::time::timeout(remaining, socket.recv_from(&mut buf)) => {
                match recv_res {
                    Ok(Ok((n, from))) => {
                        if let Some(is_v4) = local_is_v4
                            && from.is_ipv4() != is_v4
                        {
                            continue;
                        }
                        if n == PUNCH_PACKET_LEN
                            && bool::from(buf[8..PUNCH_PACKET_LEN].ct_eq(&auth_tag))
                            && (buf[..8] == PUNCH_MAGIC_REQ || buf[..8] == PUNCH_MAGIC_ACK)
                        {
                            verified_peer = Some(from);
                            break;
                        }
                    }
                    Ok(Err(e)) if matches!(e.kind(), ErrorKind::ConnectionReset | ErrorKind::WouldBlock) => {
                        continue;
                    }
                    Ok(Err(_)) | Err(_) => break,
                }
            }
        }
    }

    let peer_addr = verified_peer?;
    let spacing = if is_initiator {
        Duration::from_millis(5)
    } else {
        Duration::from_millis(2)
    };
    for idx in 0..3 {
        let _ = socket.send_to(&ack_pkt, peer_addr).await;
        if idx < 2 {
            tokio::time::sleep(spacing).await;
        }
    }

    Some(peer_addr)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

    #[tokio::test]
    async fn stun_probe_retries_and_checks_family_match() {
        let client = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let server = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let srv_addr = server.local_addr().unwrap();

        // Family mismatch rejected immediately
        let v6_addr = SocketAddr::new(IpAddr::V6(Ipv6Addr::LOCALHOST), 3478);
        assert!(
            probe_reflexive_addr_with_retries(&client, v6_addr, [0x11; 16], Duration::from_millis(50), 2)
                .await
                .is_err()
        );

        let expected_reflex = SocketAddr::new(IpAddr::V4(Ipv4Addr::new(198, 51, 100, 7)), 54321);
        let srv_task = tokio::spawn(async move {
            let mut buf = [0u8; 128];
            // Drop first probe packet, reply to second probe packet
            let (_n1, _from1) = server.recv_from(&mut buf).await.unwrap();
            let (n2, from2) = server.recv_from(&mut buf).await.unwrap();
            let req = UdpProbeReq::decode(&buf[..n2]).unwrap();
            let resp = UdpProbeResp::new(req.nonce, expected_reflex);
            server.send_to(&resp.encode(), from2).await.unwrap();
        });

        let got = probe_reflexive_addr_with_retries(
            &client,
            srv_addr,
            [0x22; 16],
            Duration::from_millis(100),
            2,
        )
        .await
        .expect("second attempt succeeds");
        assert_eq!(got, expected_reflex);
        srv_task.await.unwrap();
    }
}
