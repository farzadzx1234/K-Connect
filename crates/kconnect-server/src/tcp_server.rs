use std::net::SocketAddr;
use std::sync::Arc;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use getrandom::SysRng;
use kconnect_crypto::{verify_register, verify_takeover_ed25519};
use kconnect_proto::{
    CAP_AUTH_TAKEOVER, FRAME_HEADER_LEN, FrameKind, RelayEnvelope, ServerSignalingMsg, WireFrame,
    encode_frame, parse_header,
};
use rand_core::{TryRng as _, UnwrapErr};
use subtle::ConstantTimeEq as _;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::{mpsc, watch};
use tokio_rustls::TlsAcceptor;
use tracing::{debug, info, warn};

use crate::config::{AccessMode, ServerConfig};
use crate::ratelimit::{ConnPermit, IpSecurityGuard, SignalingRateLimiter};
use crate::state::{PeerHandle, QueuedRelayPacket, RelayForwardOutcome, ServerState};

const SIGNALING_RATE_BURST: u32 = 32;
const SIGNALING_RATE_PER_SEC: f64 = 10.0;
use crate::storage::verify_access_token;

#[derive(Debug)]
enum ReadFrameError {
    CleanEof,
    Failed,
}

async fn read_wire_frame<R: AsyncRead + Unpin>(reader: &mut R) -> Result<WireFrame, ReadFrameError> {
    let mut header = [0u8; FRAME_HEADER_LEN];
    let mut read = 0usize;
    while read < FRAME_HEADER_LEN {
        let n = reader
            .read(&mut header[read..])
            .await
            .map_err(|_| ReadFrameError::Failed)?;
        if n == 0 {
            if read == 0 {
                return Err(ReadFrameError::CleanEof);
            }
            return Err(ReadFrameError::Failed);
        }
        read += n;
    }

    let (kind, payload_len) = parse_header(&header).map_err(|_| ReadFrameError::Failed)?;
    let mut payload = vec![0u8; payload_len];
    if payload_len > 0 {
        reader
            .read_exact(&mut payload)
            .await
            .map_err(|_| ReadFrameError::Failed)?;
    }

    Ok(WireFrame { kind, payload })
}

async fn write_signaling_direct<W: AsyncWrite + Unpin>(
    writer: &mut W,
    msg: &ServerSignalingMsg,
) -> Result<(), std::io::Error> {
    let payload = msg
        .encode()
        .map_err(|e| std::io::Error::new(std::io::ErrorKind::InvalidData, e))?;
    let frame = encode_frame(FrameKind::ServerSignaling, &payload)
        .map_err(|e| std::io::Error::new(std::io::ErrorKind::InvalidData, e))?;
    writer.write_all(&frame).await?;
    writer.flush().await
}

fn encode_signaling_frame(msg: &ServerSignalingMsg) -> Option<Vec<u8>> {
    let payload = msg.encode().ok()?;
    encode_frame(FrameKind::ServerSignaling, &payload).ok()
}

fn current_unix_ms() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_millis() as u64
}

/// Run the PQ-TLS signaling and zero-knowledge blind relay TCP accept loop.
pub async fn run_tcp_server(
    listener: TcpListener,
    acceptor: TlsAcceptor,
    cfg: Arc<ServerConfig>,
    state: Arc<ServerState>,
    guard: Arc<IpSecurityGuard>,
) {
    loop {
        let (stream, peer_addr) = match listener.accept().await {
            Ok(pair) => pair,
            Err(e) => {
                warn!("TCP accept error: {e}");
                tokio::time::sleep(std::time::Duration::from_millis(50)).await;
                continue;
            }
        };

        let permit = match guard.try_accept_tcp(peer_addr.ip(), Instant::now()) {
            Ok(p) => p,
            Err(reason) => {
                debug!(ip = %peer_addr.ip(), "TCP connection rejected: {reason}");
                drop(stream);
                continue;
            }
        };

        let acceptor = acceptor.clone();
        let cfg = Arc::clone(&cfg);
        let state = Arc::clone(&state);
        let guard = Arc::clone(&guard);
        tokio::spawn(async move {
            handle_connection(stream, peer_addr, permit, acceptor, cfg, state, guard).await;
        });
    }
}

async fn handle_connection(
    stream: TcpStream,
    peer_addr: SocketAddr,
    _permit: ConnPermit,
    acceptor: TlsAcceptor,
    cfg: Arc<ServerConfig>,
    state: Arc<ServerState>,
    guard: Arc<IpSecurityGuard>,
) {
    let _ = stream.set_nodelay(true);
    {
        let sock_ref = socket2::SockRef::from(&stream);
        let keepalive = socket2::TcpKeepalive::new()
            .with_time(Duration::from_secs(15))
            .with_interval(Duration::from_secs(5));
        let _ = sock_ref.set_tcp_keepalive(&keepalive);
    }
    let peer_ip = peer_addr.ip();

    // Enforce strict pre-auth deadline covering both TLS handshake and initial Register.
    let pre_auth_deadline = tokio::time::Instant::now() + cfg.pre_auth_timeout();
    let tls_stream = match tokio::time::timeout_at(pre_auth_deadline, acceptor.accept(stream)).await
    {
        Ok(Ok(s)) => s,
        Ok(Err(e)) => {
            debug!(ip = %peer_ip, "PQ-TLS handshake failed: {e}");
            return;
        }
        Err(_) => {
            debug!(ip = %peer_ip, "PQ-TLS handshake timed out");
            return;
        }
    };

    let (mut reader, mut writer) = tokio::io::split(tls_stream);

    let first_frame =
        match tokio::time::timeout_at(pre_auth_deadline, read_wire_frame(&mut reader)).await {
            Ok(Ok(f)) => f,
            Ok(Err(_)) | Err(_) => {
                debug!(ip = %peer_ip, "pre-auth Register missing or timed out");
                return;
            }
        };

    if first_frame.kind != FrameKind::ServerSignaling {
        debug!(ip = %peer_ip, "unexpected pre-auth frame kind");
        return;
    }

    let Ok(ServerSignalingMsg::Register {
        protocol_version,
        access_token,
        device_id,
        ed25519_pk,
        mldsa65_pk,
        timestamp_ms,
        reg_sig_ed25519,
        reg_sig_mldsa65,
        capability_flags,
    }) = ServerSignalingMsg::decode(&first_frame.payload)
    else {
        debug!(ip = %peer_ip, "invalid pre-auth Register message");
        return;
    };

    let now_inst = Instant::now();
    let now_ms = current_unix_ms();

    if guard.check_auth_allowed(peer_ip, now_inst).is_err() {
        let _ = write_signaling_direct(
            &mut writer,
            &ServerSignalingMsg::RegisterAck {
                accepted: false,
                reason: Some("temporarily locked out".into()),
                server_time_unix_ms: now_ms,
                observed_tcp_addr: peer_addr.to_string(),
                udp_stun_port: state.udp_stun_port,
            },
        )
        .await;
        return;
    }

    if protocol_version != 1 {
        let _ = write_signaling_direct(
            &mut writer,
            &ServerSignalingMsg::RegisterAck {
                accepted: false,
                reason: Some("unsupported protocol version".into()),
                server_time_unix_ms: now_ms,
                observed_tcp_addr: peer_addr.to_string(),
                udp_stun_port: state.udp_stun_port,
            },
        )
        .await;
        return;
    }

    if state.access_mode == AccessMode::Private {
        let token_ok = state
            .current_token_hash()
            .await
            .as_ref()
            .is_some_and(|expected| verify_access_token(expected, &access_token));
        if !token_ok {
            let _ = guard.record_auth_failure(peer_ip, now_inst);
            let _ = write_signaling_direct(
                &mut writer,
                &ServerSignalingMsg::RegisterAck {
                    accepted: false,
                    reason: Some("invalid access token".into()),
                    server_time_unix_ms: now_ms,
                    observed_tcp_addr: peer_addr.to_string(),
                    udp_stun_port: state.udp_stun_port,
                },
            )
            .await;
            return;
        }
    }

    if now_ms.abs_diff(timestamp_ms) > cfg.register_clock_skew_ms {
        let _ = guard.record_auth_failure(peer_ip, now_inst);
        let _ = write_signaling_direct(
            &mut writer,
            &ServerSignalingMsg::RegisterAck {
                accepted: false,
                reason: Some("register timestamp outside allowed skew window".into()),
                server_time_unix_ms: now_ms,
                observed_tcp_addr: peer_addr.to_string(),
                udp_stun_port: state.udp_stun_port,
            },
        )
        .await;
        return;
    }

    let Ok(identity_fp) = verify_register(
        &state.server_spk,
        device_id,
        &ed25519_pk,
        &mldsa65_pk,
        timestamp_ms,
        &reg_sig_ed25519,
        &reg_sig_mldsa65,
    ) else {
        let _ = guard.record_auth_failure(peer_ip, now_inst);
        let _ = write_signaling_direct(
            &mut writer,
            &ServerSignalingMsg::RegisterAck {
                accepted: false,
                reason: Some("invalid register proof-of-possession signature".into()),
                server_time_unix_ms: now_ms,
                observed_tcp_addr: peer_addr.to_string(),
                udp_stun_port: state.udp_stun_port,
            },
        )
        .await;
        return;
    };

    let conn_id = state.alloc_conn_id();
    let (ctrl_tx, mut ctrl_rx) = mpsc::channel::<Vec<u8>>(256);
    let (relay_tx, mut relay_rx) = mpsc::unbounded_channel::<QueuedRelayPacket>();
    let (evict_tx, mut evict_rx) = watch::channel(false);

    let peer_handle = PeerHandle {
        conn_id,
        device_id,
        identity_fp,
        capability_flags,
        ctrl_tx: ctrl_tx.clone(),
        relay_tx,
        evict_tx,
    };

    let mut took_over = false;
    if !state.try_register_peer(peer_handle.clone()).await {
        let same_identity = (capability_flags & CAP_AUTH_TAKEOVER) != 0
            && state
                .existing_identity_fp(device_id)
                .await
                .is_some_and(|fp| bool::from(fp.ct_eq(&identity_fp)));
        if !same_identity {
            let _ = write_signaling_direct(
                &mut writer,
                &ServerSignalingMsg::RegisterAck {
                    accepted: false,
                    reason: Some("device_id already active".into()),
                    server_time_unix_ms: now_ms,
                    observed_tcp_addr: peer_addr.to_string(),
                    udp_stun_port: state.udp_stun_port,
                },
            )
            .await;
            return;
        }

        let mut challenge_nonce = [0u8; 32];
        if UnwrapErr(SysRng).try_fill_bytes(&mut challenge_nonce).is_err() {
            return;
        }
        let challenge_msg = ServerSignalingMsg::TakeoverChallenge {
            nonce: challenge_nonce,
            server_time_unix_ms: current_unix_ms(),
        };
        if !matches!(
            tokio::time::timeout_at(
                pre_auth_deadline,
                write_signaling_direct(&mut writer, &challenge_msg)
            )
            .await,
            Ok(Ok(()))
        ) {
            return;
        }

        let resp_frame =
            match tokio::time::timeout_at(pre_auth_deadline, read_wire_frame(&mut reader)).await {
                Ok(Ok(f)) => f,
                Ok(Err(_)) | Err(_) => {
                    debug!(ip = %peer_ip, "takeover response missing or timed out");
                    return;
                }
            };
        if resp_frame.kind != FrameKind::ServerSignaling {
            let _ = guard.record_auth_failure(peer_ip, Instant::now());
            let _ = write_signaling_direct(
                &mut writer,
                &ServerSignalingMsg::RegisterAck {
                    accepted: false,
                    reason: Some("expected TakeoverResponse".into()),
                    server_time_unix_ms: current_unix_ms(),
                    observed_tcp_addr: peer_addr.to_string(),
                    udp_stun_port: state.udp_stun_port,
                },
            )
            .await;
            return;
        }

        let Ok(ServerSignalingMsg::TakeoverResponse {
            nonce: resp_nonce,
            sig_ed25519,
        }) = ServerSignalingMsg::decode(&resp_frame.payload)
        else {
            let _ = guard.record_auth_failure(peer_ip, Instant::now());
            let _ = write_signaling_direct(
                &mut writer,
                &ServerSignalingMsg::RegisterAck {
                    accepted: false,
                    reason: Some("expected TakeoverResponse".into()),
                    server_time_unix_ms: current_unix_ms(),
                    observed_tcp_addr: peer_addr.to_string(),
                    udp_stun_port: state.udp_stun_port,
                },
            )
            .await;
            return;
        };

        let nonce_ok = bool::from(resp_nonce.ct_eq(&challenge_nonce));
        let sig_ok = nonce_ok
            && verify_takeover_ed25519(
                &state.server_spk,
                device_id,
                &ed25519_pk,
                &challenge_nonce,
                &sig_ed25519,
            )
            .is_ok();

        if !sig_ok {
            let _ = guard.record_auth_failure(peer_ip, Instant::now());
            let _ = write_signaling_direct(
                &mut writer,
                &ServerSignalingMsg::RegisterAck {
                    accepted: false,
                    reason: Some("invalid takeover challenge signature".into()),
                    server_time_unix_ms: current_unix_ms(),
                    observed_tcp_addr: peer_addr.to_string(),
                    udp_stun_port: state.udp_stun_port,
                },
            )
            .await;
            return;
        }

        if state.replace_peer_on_takeover(peer_handle).await.is_err() {
            let _ = write_signaling_direct(
                &mut writer,
                &ServerSignalingMsg::RegisterAck {
                    accepted: false,
                    reason: Some("device_id already active".into()),
                    server_time_unix_ms: current_unix_ms(),
                    observed_tcp_addr: peer_addr.to_string(),
                    udp_stun_port: state.udp_stun_port,
                },
            )
            .await;
            return;
        }
        took_over = true;
    }

    guard.record_auth_success(peer_ip);

    if write_signaling_direct(
        &mut writer,
        &ServerSignalingMsg::RegisterAck {
            accepted: true,
            reason: None,
            server_time_unix_ms: current_unix_ms(),
            observed_tcp_addr: peer_addr.to_string(),
            udp_stun_port: state.udp_stun_port,
        },
    )
    .await
    .is_err()
    {
        state.unregister_peer(device_id, conn_id).await;
        return;
    }

    if took_over {
        info!(device_id = %device_id, conn_id, "peer authenticated via takeover");
    } else {
        info!(device_id = %device_id, conn_id, "peer authenticated");
    }

    let writer_task = tokio::spawn(async move {
        loop {
            tokio::select! {
                biased;
                maybe_ctrl = ctrl_rx.recv() => {
                    let Some(bytes) = maybe_ctrl else { break; };
                    if writer.write_all(&bytes).await.is_err() {
                        break;
                    }
                    if writer.flush().await.is_err() {
                        break;
                    }
                }
                maybe_relay = relay_rx.recv() => {
                    let Some(pkt) = maybe_relay else { break; };
                    if writer.write_all(&pkt.frame_bytes).await.is_err() {
                        break;
                    }
                    let mut batch = 1usize;
                    let mut write_failed = false;
                    while batch < 16 {
                        match relay_rx.try_recv() {
                            Ok(next_pkt) => {
                                if writer.write_all(&next_pkt.frame_bytes).await.is_err() {
                                    write_failed = true;
                                    break;
                                }
                                batch += 1;
                            }
                            Err(_) => break,
                        }
                    }
                    if write_failed || writer.flush().await.is_err() {
                        break;
                    }
                }
            }
        }
        let _ = writer.shutdown().await;
    });

    let idle_timeout = cfg.idle_timeout();
    let mut signaling_limiter =
        SignalingRateLimiter::new(SIGNALING_RATE_BURST, SIGNALING_RATE_PER_SEC, Instant::now());
    loop {
        let frame = tokio::select! {
            biased;
            _ = evict_rx.changed() => {
                debug!(device_id = %device_id, conn_id, "evicting superseded peer connection");
                break;
            }
            res = tokio::time::timeout(idle_timeout, read_wire_frame(&mut reader)) => {
                match res {
                    Ok(Ok(f)) => f,
                    Ok(Err(_)) => break,
                    Err(_) => {
                        debug!(device_id = %device_id, conn_id, "evicting idle peer");
                        break;
                    }
                }
            }
        };

        match frame.kind {
            FrameKind::ServerSignaling => {
                if !signaling_limiter.try_consume(Instant::now()) {
                    warn!(
                        device_id = %device_id,
                        conn_id,
                        "peer exceeded signaling rate limit; closing connection"
                    );
                    break;
                }
                let Ok(msg) = ServerSignalingMsg::decode(&frame.payload) else {
                    break;
                };
                match msg {
                    ServerSignalingMsg::Ping { timestamp_ms } => {
                        let pong = ServerSignalingMsg::Pong {
                            timestamp_ms,
                            server_time_unix_ms: current_unix_ms(),
                        };
                        if let Some(bytes) = encode_signaling_frame(&pong)
                            && ctrl_tx.try_send(bytes).is_err()
                        {
                            break;
                        }
                    }
                    ServerSignalingMsg::ConnectRequest {
                        target_device_id,
                        session_id,
                        reflexive_candidates,
                    } => {
                        match state
                            .create_pending_connect(device_id, conn_id, target_device_id, session_id)
                            .await
                        {
                            Ok(target) => {
                                let incoming = ServerSignalingMsg::IncomingConnect {
                                    from_device_id: device_id,
                                    session_id,
                                    reflexive_candidates,
                                    force_relay: false,
                                };
                                if let Some(bytes) = encode_signaling_frame(&incoming) {
                                    let _ = target.ctrl_tx.try_send(bytes);
                                }
                            }
                            Err(None) => {
                                let offline = ServerSignalingMsg::PeerOffline { target_device_id };
                                if let Some(bytes) = encode_signaling_frame(&offline) {
                                    let _ = ctrl_tx.try_send(bytes);
                                }
                            }
                            Err(Some(reason)) => {
                                let rej = ServerSignalingMsg::ConnectReject {
                                    session_id,
                                    reason: reason.to_string(),
                                };
                                if let Some(bytes) = encode_signaling_frame(&rej) {
                                    let _ = ctrl_tx.try_send(bytes);
                                }
                            }
                        }
                    }
                    ServerSignalingMsg::ConnectAccept {
                        session_id,
                        reflexive_candidates,
                        relay_ready,
                    } => {
                        if let Some(initiator) = state
                            .accept_pending_connect(device_id, conn_id, session_id)
                            .await
                        {
                            let accept = ServerSignalingMsg::ConnectAccept {
                                session_id,
                                reflexive_candidates,
                                relay_ready,
                            };
                            if let Some(bytes) = encode_signaling_frame(&accept) {
                                let _ = initiator.ctrl_tx.try_send(bytes);
                            }
                        }
                    }
                    ServerSignalingMsg::ConnectReject { session_id, reason } => {
                        if let Some(initiator) = state
                            .reject_pending_connect(device_id, conn_id, session_id)
                            .await
                        {
                            let rej = ServerSignalingMsg::ConnectReject { session_id, reason };
                            if let Some(bytes) = encode_signaling_frame(&rej) {
                                let _ = initiator.ctrl_tx.try_send(bytes);
                            }
                        }
                    }
                    _ => break,
                }
            }
            FrameKind::RelayEnvelope => {
                // Validate envelope structure and session membership without inspecting/logging opaque_ciphertext.
                let Ok(env) = RelayEnvelope::decode(&frame.payload) else {
                    break;
                };
                let Ok(wire_bytes) = encode_frame(FrameKind::RelayEnvelope, &frame.payload) else {
                    break;
                };
                match state
                    .forward_relay_frame(conn_id, &env.session_id, wire_bytes)
                    .await
                {
                    RelayForwardOutcome::Forwarded => {}
                    RelayForwardOutcome::Unauthorized => {
                        warn!(
                            device_id = %device_id,
                            conn_id,
                            "rejected unauthorized RelayEnvelope; closing connection"
                        );
                        break;
                    }
                    RelayForwardOutcome::QueueFullOrClosed => {
                        debug!(
                            device_id = %device_id,
                            conn_id,
                            "relay session queue full or peer closed"
                        );
                    }
                }
            }
            _ => break,
        }
    }

    writer_task.abort();
    state.unregister_peer(device_id, conn_id).await;
    debug!(device_id = %device_id, conn_id, "peer disconnected");
}
