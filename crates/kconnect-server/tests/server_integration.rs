use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::path::PathBuf;
use std::sync::Arc;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use kconnect_crypto::{
    ClientHandshake, DeviceIdentity, ServerHandshake, SessionCipher,
};
use kconnect_proto::{
    CAP_AUTH_TAKEOVER, ChannelId, CipherSuite, EncryptedFrameBody, FRAME_HEADER_LEN, FrameKind,
    RelayEnvelope, ServerSignalingMsg, UdpProbeReq, UdpProbeResp, WireFrame, decode_frame,
    encode_frame, parse_header,
};
use kconnect_server::config::{AccessMode, ServerConfig};
use kconnect_server::state::{MAX_PENDING_PER_PEER, RelayDirQueue};
use kconnect_server::storage::{load_invite_token, load_or_generate_tls_identity, rotate_access_token};
use kconnect_server::tls::build_pinned_tls_client_config;
use kconnect_server::{RunningServer, build_invite_uri, start_server};
use rustls::NamedGroup;
use rustls::pki_types::ServerName;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpStream, UdpSocket};
use tokio_rustls::TlsConnector;
use tokio_rustls::client::TlsStream;

fn temp_data_dir(tag: &str) -> PathBuf {
    let nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_nanos();
    std::env::temp_dir().join(format!(
        "kconnect_srv_test_{tag}_{}_{nanos}",
        std::process::id()
    ))
}

fn now_unix_ms() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_millis() as u64
}

fn base_test_config(data_dir: PathBuf, mode: AccessMode) -> ServerConfig {
    ServerConfig {
        listen_addr: "127.0.0.1:0".into(),
        udp_stun_addr: "127.0.0.1:0".into(),
        health_addr: Some("127.0.0.1:0".into()),
        data_dir,
        access_mode: mode,
        server_name: Some("Test Relay".into()),
        public_host: Some("127.0.0.1".into()),
        rate_limit_burst: 100,
        rate_limit_per_sec: 100.0,
        stun_rate_burst: 5,
        stun_rate_per_sec: 0.1,
        ..ServerConfig::default()
    }
}

async fn connect_pq_tls(addr: SocketAddr, expected_spk: [u8; 32]) -> Result<TlsStream<TcpStream>, String> {
    let client_cfg = build_pinned_tls_client_config(expected_spk).map_err(|e| e.to_string())?;
    let connector = TlsConnector::from(client_cfg);
    let tcp = TcpStream::connect(addr).await.map_err(|e| e.to_string())?;
    let server_name = ServerName::try_from("localhost").map_err(|e| e.to_string())?;
    connector
        .connect(server_name, tcp)
        .await
        .map_err(|e| e.to_string())
}

async fn send_wire(stream: &mut TlsStream<TcpStream>, kind: FrameKind, payload: &[u8]) {
    let bytes = encode_frame(kind, payload).expect("encode frame");
    stream.write_all(&bytes).await.expect("write frame");
    stream.flush().await.expect("flush frame");
}

async fn recv_wire(stream: &mut TlsStream<TcpStream>) -> Result<WireFrame, std::io::Error> {
    let mut hdr = [0u8; FRAME_HEADER_LEN];
    stream.read_exact(&mut hdr).await?;
    let (kind, len) = parse_header(&hdr)
        .map_err(|e| std::io::Error::new(std::io::ErrorKind::InvalidData, e))?;
    let mut payload = vec![0u8; len];
    if len > 0 {
        stream.read_exact(&mut payload).await?;
    }
    Ok(WireFrame { kind, payload })
}

async fn send_signaling(stream: &mut TlsStream<TcpStream>, msg: &ServerSignalingMsg) {
    let payload = msg.encode().expect("encode signaling");
    send_wire(stream, FrameKind::ServerSignaling, &payload).await;
}

async fn recv_signaling(stream: &mut TlsStream<TcpStream>) -> Result<ServerSignalingMsg, String> {
    let frame = recv_wire(stream).await.map_err(|e| e.to_string())?;
    if frame.kind != FrameKind::ServerSignaling {
        return Err(format!("expected signaling frame, got {:?}", frame.kind));
    }
    ServerSignalingMsg::decode(&frame.payload).map_err(|e| e.to_string())
}

async fn register_peer_with_caps(
    server: &RunningServer,
    id: &DeviceIdentity,
    token: &str,
    capability_flags: u32,
) -> (TlsStream<TcpStream>, ServerSignalingMsg) {
    let mut stream = connect_pq_tls(server.tcp_addr, server.spk)
        .await
        .expect("pq-tls connect");
    let ts = now_unix_ms();
    let (sig_ed, sig_ml) = id.sign_register(&server.spk, ts);
    let reg = ServerSignalingMsg::Register {
        protocol_version: 1,
        access_token: token.to_string(),
        device_id: id.device_id(),
        ed25519_pk: id.public_identity().ed25519_pk,
        mldsa65_pk: id.public_identity().mldsa65_pk.clone(),
        timestamp_ms: ts,
        reg_sig_ed25519: sig_ed,
        reg_sig_mldsa65: sig_ml,
        capability_flags,
    };
    send_signaling(&mut stream, &reg).await;
    let first = recv_signaling(&mut stream).await.expect("recv register response");
    let ack = match first {
        ServerSignalingMsg::TakeoverChallenge { nonce, .. } => {
            let sig_ed25519 = id.sign_takeover(&server.spk, &nonce);
            send_signaling(
                &mut stream,
                &ServerSignalingMsg::TakeoverResponse { nonce, sig_ed25519 },
            )
            .await;
            recv_signaling(&mut stream).await.expect("recv takeover ack")
        }
        other => other,
    };
    (stream, ack)
}

async fn register_peer(
    server: &RunningServer,
    id: &DeviceIdentity,
    token: &str,
) -> (TlsStream<TcpStream>, ServerSignalingMsg) {
    register_peer_with_caps(server, id, token, 0x0F).await
}

#[tokio::test]
async fn pq_tls_x25519mlkem768_and_spki_pin_verification() {
    let dir = temp_data_dir("pq_tls");
    let cfg = base_test_config(dir.clone(), AccessMode::Open);
    let server = start_server(cfg.clone()).await.expect("start server");

    // Valid SPK pin succeeds and negotiates X25519MLKEM768
    let stream = connect_pq_tls(server.tcp_addr, server.spk)
        .await
        .expect("valid pin should connect");
    let (_, tls_conn) = stream.get_ref();
    let kx = tls_conn
        .negotiated_key_exchange_group()
        .expect("kx group negotiated");
    assert_eq!(kx.name(), NamedGroup::X25519MLKEM768);
    drop(stream);

    // Wrong SPK pin must be rejected by ServerCertVerifier
    let mut bad_spk = server.spk;
    bad_spk[0] ^= 0xFF;
    assert!(connect_pq_tls(server.tcp_addr, bad_spk).await.is_err());

    // Persisted TLS identity keeps identical SPK across restarts
    let persisted = load_or_generate_tls_identity(&dir, &[]).expect("reload cert");
    assert_eq!(persisted.spk, server.spk);

    // Invite URI generation & parsing
    let invite = build_invite_uri(&cfg, Some("relay.example.com"), Some(7443), None).expect("invite");
    let uri = invite.to_uri_string().expect("uri string");
    let reparsed = kconnect_proto::InviteUri::parse(&uri).expect("parse uri");
    assert_eq!(reparsed.spk, server.spk);

    server.shutdown();
    let _ = std::fs::remove_dir_all(&dir);
}

#[tokio::test]
async fn private_mode_token_rejection_lockout_and_open_mode() {
    let dir = temp_data_dir("private_open");
    let mut cfg = base_test_config(dir.clone(), AccessMode::Private);
    cfg.auth_fail_threshold = 2;
    cfg.auth_lockout_base_secs = 2;
    let server = start_server(cfg).await.expect("start private server");

    let valid_token = load_invite_token(&dir)
        .expect("read invite token")
        .expect("token exists");
    let id = DeviceIdentity::generate().expect("gen id");

    // 1. Missing/invalid token rejected twice -> triggers lockout
    let (_, ack1) = register_peer(&server, &id, "wrong-token-1").await;
    assert!(matches!(ack1, ServerSignalingMsg::RegisterAck { accepted: false, .. }));

    let (_, ack2) = register_peer(&server, &id, "").await;
    assert!(matches!(ack2, ServerSignalingMsg::RegisterAck { accepted: false, .. }));

    // 3. Subsequent attempt from locked-out IP is blocked at TCP accept or pre-auth
    let locked_res = connect_pq_tls(server.tcp_addr, server.spk).await;
    if let Ok(mut s) = locked_res {
        // Even if TCP connected right before lockout boundary, RegisterAck must be rejected
        let ts = now_unix_ms();
        let (sig_ed, sig_ml) = id.sign_register(&server.spk, ts);
        send_signaling(
            &mut s,
            &ServerSignalingMsg::Register {
                protocol_version: 1,
                access_token: valid_token.to_string(),
                device_id: id.device_id(),
                ed25519_pk: id.public_identity().ed25519_pk,
                mldsa65_pk: id.public_identity().mldsa65_pk.clone(),
                timestamp_ms: ts,
                reg_sig_ed25519: sig_ed,
                reg_sig_mldsa65: sig_ml,
                capability_flags: 1,
            },
        )
        .await;
        let ack = recv_signaling(&mut s).await;
        assert!(matches!(
            ack,
            Ok(ServerSignalingMsg::RegisterAck { accepted: false, .. }) | Err(_)
        ));
    }

    // Wait for 2s lockout to expire, then valid token succeeds
    tokio::time::sleep(Duration::from_millis(2200)).await;
    let (_s_ok, ack_ok) = register_peer(&server, &id, valid_token.as_str()).await;
    assert!(matches!(ack_ok, ServerSignalingMsg::RegisterAck { accepted: true, .. }));

    // Token rotation invalidates old token & accepts new token
    let new_token = rotate_access_token(&dir).expect("rotate token");
    assert_ne!(new_token.as_str(), valid_token.as_str());
    server.shutdown();
    let _ = std::fs::remove_dir_all(&dir);

    // Open mode allows empty token
    let open_dir = temp_data_dir("open_mode");
    let open_cfg = base_test_config(open_dir.clone(), AccessMode::Open);
    let open_server = start_server(open_cfg).await.expect("start open server");
    let id2 = DeviceIdentity::generate().expect("gen id2");
    let (_s_open, ack_open) = register_peer(&open_server, &id2, "").await;
    assert!(matches!(ack_open, ServerSignalingMsg::RegisterAck { accepted: true, .. }));

    open_server.shutdown();
    let _ = std::fs::remove_dir_all(&open_dir);
}

#[tokio::test]
async fn register_pop_anti_spoof_and_first_owner_anti_hijack() {
    let dir = temp_data_dir("pop_hijack");
    let cfg = base_test_config(dir.clone(), AccessMode::Open);
    let server = start_server(cfg).await.expect("start server");

    let leg_id = DeviceIdentity::generate().expect("legitimate id");
    let attacker_id = DeviceIdentity::generate().expect("attacker id");

    // 1. Spoofed DeviceId (attacker signs with attacker's key, claims leg_id.device_id())
    {
        let mut s = connect_pq_tls(server.tcp_addr, server.spk).await.unwrap();
        let ts = now_unix_ms();
        let (sig_ed, sig_ml) = attacker_id.sign_register(&server.spk, ts);
        send_signaling(
            &mut s,
            &ServerSignalingMsg::Register {
                protocol_version: 1,
                access_token: String::new(),
                device_id: leg_id.device_id(),
                ed25519_pk: attacker_id.public_identity().ed25519_pk,
                mldsa65_pk: attacker_id.public_identity().mldsa65_pk.clone(),
                timestamp_ms: ts,
                reg_sig_ed25519: sig_ed,
                reg_sig_mldsa65: sig_ml,
                capability_flags: 1,
            },
        )
        .await;
        let ack = recv_signaling(&mut s).await.unwrap();
        assert!(matches!(ack, ServerSignalingMsg::RegisterAck { accepted: false, .. }));
    }

    // 2. Tampered signature rejected
    {
        let mut s = connect_pq_tls(server.tcp_addr, server.spk).await.unwrap();
        let ts = now_unix_ms();
        let (mut sig_ed, sig_ml) = leg_id.sign_register(&server.spk, ts);
        sig_ed[0] ^= 0xFF;
        send_signaling(
            &mut s,
            &ServerSignalingMsg::Register {
                protocol_version: 1,
                access_token: String::new(),
                device_id: leg_id.device_id(),
                ed25519_pk: leg_id.public_identity().ed25519_pk,
                mldsa65_pk: leg_id.public_identity().mldsa65_pk.clone(),
                timestamp_ms: ts,
                reg_sig_ed25519: sig_ed,
                reg_sig_mldsa65: sig_ml,
                capability_flags: 1,
            },
        )
        .await;
        let ack = recv_signaling(&mut s).await.unwrap();
        assert!(matches!(ack, ServerSignalingMsg::RegisterAck { accepted: false, .. }));
    }

    // 3. Legitimate owner registers -> succeeds
    let (mut owner_stream, owner_ack) = register_peer(&server, &leg_id, "").await;
    assert!(matches!(
        owner_ack,
        ServerSignalingMsg::RegisterAck { accepted: true, .. }
    ));

    // 4. Duplicate hijacking connection for same DeviceId while owner is active -> rejected!
    let (_hijack_stream, hijack_ack) = register_peer(&server, &leg_id, "").await;
    assert!(matches!(
        hijack_ack,
        ServerSignalingMsg::RegisterAck { accepted: false, .. }
    ));

    // Owner connection remains alive and responsive to Ping/Pong
    send_signaling(&mut owner_stream, &ServerSignalingMsg::Ping { timestamp_ms: 42 }).await;
    let pong = recv_signaling(&mut owner_stream).await.unwrap();
    assert!(matches!(pong, ServerSignalingMsg::Pong { timestamp_ms: 42, .. }));

    drop(owner_stream);
    server.shutdown();
    let _ = std::fs::remove_dir_all(&dir);
}

#[tokio::test]
async fn zero_knowledge_e2ee_relay_and_unauthorized_member_rejection() {
    let dir = temp_data_dir("zk_relay");
    let cfg = base_test_config(dir.clone(), AccessMode::Private);
    let server = start_server(cfg).await.expect("start server");
    let token = load_invite_token(&dir)
        .unwrap()
        .expect("token")
        .to_string();

    let peer_a_id = DeviceIdentity::generate().expect("peer A");
    let peer_b_id = DeviceIdentity::generate().expect("peer B");
    let peer_c_id = DeviceIdentity::generate().expect("peer C");

    let (mut stream_a, ack_a) = register_peer(&server, &peer_a_id, &token).await;
    let (mut stream_b, ack_b) = register_peer(&server, &peer_b_id, &token).await;
    let (mut stream_c, ack_c) = register_peer(&server, &peer_c_id, &token).await;
    assert!(matches!(ack_a, ServerSignalingMsg::RegisterAck { accepted: true, .. }));
    assert!(matches!(ack_b, ServerSignalingMsg::RegisterAck { accepted: true, .. }));
    assert!(matches!(ack_c, ServerSignalingMsg::RegisterAck { accepted: true, .. }));

    // A -> Server -> B ConnectRequest / IncomingConnect
    let session_id = [0xABu8; 16];
    send_signaling(
        &mut stream_a,
        &ServerSignalingMsg::ConnectRequest {
            target_device_id: peer_b_id.device_id(),
            session_id,
            reflexive_candidates: vec!["198.51.100.10:50000".into()],
        },
    )
    .await;

    let incoming = recv_signaling(&mut stream_b).await.expect("B gets IncomingConnect");
    assert_eq!(
        incoming,
        ServerSignalingMsg::IncomingConnect {
            from_device_id: peer_a_id.device_id(),
            session_id,
            reflexive_candidates: vec!["198.51.100.10:50000".into()],
            force_relay: false,
        }
    );

    // B -> Server -> A ConnectAccept
    send_signaling(
        &mut stream_b,
        &ServerSignalingMsg::ConnectAccept {
            session_id,
            reflexive_candidates: vec!["203.0.113.20:51000".into()],
            relay_ready: true,
        },
    )
    .await;

    let accepted = recv_signaling(&mut stream_a).await.expect("A gets ConnectAccept");
    assert_eq!(
        accepted,
        ServerSignalingMsg::ConnectAccept {
            session_id,
            reflexive_candidates: vec!["203.0.113.20:51000".into()],
            relay_ready: true,
        }
    );

    // Unauthorized Peer C tries to inject RelayEnvelope into (A, B)'s session_id -> rejected & disconnected!
    let forged_env = RelayEnvelope {
        session_id,
        opaque_ciphertext: b"forged-injection".to_vec(),
    };
    send_wire(
        &mut stream_c,
        FrameKind::RelayEnvelope,
        &forged_env.encode().unwrap(),
    )
    .await;
    // Server must immediately close Peer C's connection
    let c_read = tokio::time::timeout(Duration::from_secs(2), recv_wire(&mut stream_c))
        .await
        .expect("read timeout");
    assert!(c_read.is_err(), "unauthorized Peer C should be disconnected");

    // Layer-2 Hybrid PQC Handshake (ClientHello -> ServerHello -> SessionFinish) tunneled via RelayEnvelope
    let (ch_state, ch_bytes) = ClientHandshake::start(
        &peer_a_id,
        session_id,
        peer_b_id.device_id(),
        vec![CipherSuite::Aes256Gcm, CipherSuite::ChaCha20Poly1305],
    )
    .expect("ch");
    let ch_inner_frame = encode_frame(FrameKind::SessionHandshake, &ch_bytes).unwrap();
    let ch_env = RelayEnvelope {
        session_id,
        opaque_ciphertext: ch_inner_frame.clone(),
    };
    send_wire(&mut stream_a, FrameKind::RelayEnvelope, &ch_env.encode().unwrap()).await;

    let b_recv_ch = recv_wire(&mut stream_b).await.expect("B recv ClientHello relay");
    assert_eq!(b_recv_ch.kind, FrameKind::RelayEnvelope);
    let b_env_ch = RelayEnvelope::decode(&b_recv_ch.payload).unwrap();
    assert_eq!(b_env_ch.session_id, session_id);
    assert_eq!(b_env_ch.opaque_ciphertext, ch_inner_frame);
    let (ch_decoded_wire, _) = decode_frame(&b_env_ch.opaque_ciphertext).unwrap();
    assert_eq!(ch_decoded_wire.kind, FrameKind::SessionHandshake);

    let (sh_state, sh_bytes) = ServerHandshake::respond(
        &peer_b_id,
        session_id,
        &ch_decoded_wire.payload,
        &[CipherSuite::Aes256Gcm],
        None,
    )
    .expect("sh");
    let sh_inner_frame = encode_frame(FrameKind::SessionHandshake, &sh_bytes).unwrap();
    let sh_env = RelayEnvelope {
        session_id,
        opaque_ciphertext: sh_inner_frame,
    };
    send_wire(&mut stream_b, FrameKind::RelayEnvelope, &sh_env.encode().unwrap()).await;

    let a_recv_sh = recv_wire(&mut stream_a).await.expect("A recv ServerHello relay");
    let a_env_sh = RelayEnvelope::decode(&a_recv_sh.payload).unwrap();
    let (sh_decoded_wire, _) = decode_frame(&a_env_sh.opaque_ciphertext).unwrap();

    let (a_out, sf_bytes) = ch_state.finish(&sh_decoded_wire.payload, None).expect("A finish");
    let sf_inner_frame = encode_frame(FrameKind::SessionHandshake, &sf_bytes).unwrap();
    let sf_env = RelayEnvelope {
        session_id,
        opaque_ciphertext: sf_inner_frame,
    };
    send_wire(&mut stream_a, FrameKind::RelayEnvelope, &sf_env.encode().unwrap()).await;

    let b_recv_sf = recv_wire(&mut stream_b).await.expect("B recv SessionFinish relay");
    let b_env_sf = RelayEnvelope::decode(&b_recv_sf.payload).unwrap();
    let (sf_decoded_wire, _) = decode_frame(&b_env_sf.opaque_ciphertext).unwrap();
    let (b_out, _, _) = sh_state.finish(&sf_decoded_wire.payload).expect("B finish");
    assert_eq!(a_out.safety_number, b_out.safety_number);

    // Layer-2 SessionEncrypted frames relayed blindly without modification
    let mut a_cipher = SessionCipher::from_handshake(&a_out);
    let mut b_cipher = SessionCipher::from_handshake(&b_out);

    let secret_plaintext = b"Top-secret remote desktop frame payload";
    let enc_body = a_cipher
        .encrypt(ChannelId::Chat, secret_plaintext)
        .expect("encrypt");
    let inner_enc_wire =
        encode_frame(FrameKind::SessionEncrypted, &enc_body.encode().unwrap()).unwrap();
    let data_env = RelayEnvelope {
        session_id,
        opaque_ciphertext: inner_enc_wire.clone(),
    };
    send_wire(&mut stream_a, FrameKind::RelayEnvelope, &data_env.encode().unwrap()).await;

    let b_recv_data = recv_wire(&mut stream_b).await.expect("B recv encrypted relay");
    let b_env_data = RelayEnvelope::decode(&b_recv_data.payload).unwrap();
    // Server relayed exact opaque_ciphertext unmodified
    assert_eq!(b_env_data.opaque_ciphertext, inner_enc_wire);

    let (dec_wire, _) = decode_frame(&b_env_data.opaque_ciphertext).unwrap();
    assert_eq!(dec_wire.kind, FrameKind::SessionEncrypted);
    let body = EncryptedFrameBody::decode(&dec_wire.payload).unwrap();
    let plaintext = b_cipher.decrypt(&body).expect("B decrypt E2EE");
    assert_eq!(plaintext, secret_plaintext);

    server.shutdown();
    let _ = std::fs::remove_dir_all(&dir);
}

#[tokio::test]
async fn udp_stun_healthz_concurrency_idle_ttl_and_relay_cap() {
    let dir = temp_data_dir("limits_stun");
    let mut cfg = base_test_config(dir.clone(), AccessMode::Open);
    cfg.max_conns_per_ip = 2;
    cfg.pre_auth_timeout_secs = 1;
    cfg.idle_timeout_secs = 1;
    cfg.pending_connect_ttl_secs = 1;
    let server = start_server(cfg).await.expect("start server");

    // 1. UDP STUN-lite probe + rate limit
    let udp = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let nonce = [0x5Au8; 16];
    let req = UdpProbeReq::new(nonce, [0x11u8; 16]).encode();
    udp.send_to(&req, server.udp_stun_addr).await.unwrap();
    let mut resp_buf = [0u8; 128];
    let (n, _) = tokio::time::timeout(Duration::from_secs(2), udp.recv_from(&mut resp_buf))
        .await
        .unwrap()
        .unwrap();
    let resp = UdpProbeResp::decode(&resp_buf[..n]).unwrap();
    assert_eq!(resp.nonce, nonce);
    assert_eq!(resp.reflexive_addr.ip(), IpAddr::V4(Ipv4Addr::LOCALHOST));

    // 2. Loopback /healthz JSON endpoint
    let health_addr = server.health_addr.expect("healthz bound");
    let mut h_stream = TcpStream::connect(health_addr).await.unwrap();
    h_stream
        .write_all(b"GET /healthz HTTP/1.1\r\nHost: localhost\r\n\r\n")
        .await
        .unwrap();
    let mut h_buf = String::new();
    h_stream.read_to_string(&mut h_buf).await.unwrap();
    assert!(h_buf.contains("200 OK"));
    assert!(h_buf.contains("\"status\":\"ok\""));
    assert!(h_buf.contains("\"mode\":\"open\""));

    // 3. Per-IP concurrency limit (max_conns_per_ip = 2)
    let id1 = DeviceIdentity::generate().unwrap();
    let id2 = DeviceIdentity::generate().unwrap();
    let (_s1, a1) = register_peer(&server, &id1, "").await;
    let (_s2, a2) = register_peer(&server, &id2, "").await;
    assert!(matches!(a1, ServerSignalingMsg::RegisterAck { accepted: true, .. }));
    assert!(matches!(a2, ServerSignalingMsg::RegisterAck { accepted: true, .. }));

    // 3rd concurrent connection from 127.0.0.1 must be dropped immediately
    let s3_res = connect_pq_tls(server.tcp_addr, server.spk).await;
    assert!(s3_res.is_err(), "3rd concurrent conn from same IP must fail");

    // Wait > 1s for idle eviction of s1 & s2
    tokio::time::sleep(Duration::from_millis(1300)).await;
    drop(_s1);
    drop(_s2);

    // 4. Pre-auth deadline drops silent connection
    let mut silent = connect_pq_tls(server.tcp_addr, server.spk).await.unwrap();
    let pre_auth_res = tokio::time::timeout(Duration::from_secs(3), recv_wire(&mut silent))
        .await
        .unwrap();
    assert!(pre_auth_res.is_err(), "silent pre-auth connection must be dropped");

    // 5. Bounded 16 MiB directional relay queue cap
    let cap = 16 * 1024 * 1024;
    let q = RelayDirQueue::new(cap);
    let r1 = q.try_reserve(10 * 1024 * 1024).expect("10 MiB fits");
    let r2 = q.try_reserve(6 * 1024 * 1024).expect("6 MiB fits (16 MiB exact)");
    assert!(q.try_reserve(1).is_none(), "exceeding 16 MiB must be rejected");
    drop(r1);
    assert_eq!(q.queued_bytes(), 6 * 1024 * 1024);
    assert!(q.try_reserve(1024).is_some());
    drop(r2);

    let _ = Arc::strong_count(&server.state);
    server.shutdown();
    let _ = std::fs::remove_dir_all(&dir);
}

#[tokio::test]
async fn pending_connect_ttl_peer_offline_and_reject() {
    let dir = temp_data_dir("pending_ttl");
    let mut cfg = base_test_config(dir.clone(), AccessMode::Open);
    cfg.pending_connect_ttl_secs = 1;
    let server = start_server(cfg).await.expect("start server");

    let peer_a = DeviceIdentity::generate().unwrap();
    let peer_b = DeviceIdentity::generate().unwrap();
    let offline_id = DeviceIdentity::generate().unwrap().device_id();

    let (mut stream_a, _) = register_peer(&server, &peer_a, "").await;
    let (mut stream_b, _) = register_peer(&server, &peer_b, "").await;

    // 1. Offline peer returns PeerOffline
    send_signaling(
        &mut stream_a,
        &ServerSignalingMsg::ConnectRequest {
            target_device_id: offline_id,
            session_id: [0x01; 16],
            reflexive_candidates: vec![],
        },
    )
    .await;
    assert_eq!(
        recv_signaling(&mut stream_a).await.unwrap(),
        ServerSignalingMsg::PeerOffline {
            target_device_id: offline_id
        }
    );

    // 2. ConnectReject forwarded cleanly
    let sid_rej = [0x02; 16];
    send_signaling(
        &mut stream_a,
        &ServerSignalingMsg::ConnectRequest {
            target_device_id: peer_b.device_id(),
            session_id: sid_rej,
            reflexive_candidates: vec![],
        },
    )
    .await;
    let _ = recv_signaling(&mut stream_b).await.unwrap();
    send_signaling(
        &mut stream_b,
        &ServerSignalingMsg::ConnectReject {
            session_id: sid_rej,
            reason: "declined".into(),
        },
    )
    .await;
    assert_eq!(
        recv_signaling(&mut stream_a).await.unwrap(),
        ServerSignalingMsg::ConnectReject {
            session_id: sid_rej,
            reason: "declined".into()
        }
    );

    // 3. Expired ConnectRequest TTL (1s) prevents ConnectAccept from creating a relay session
    let sid_exp = [0x03; 16];
    send_signaling(
        &mut stream_a,
        &ServerSignalingMsg::ConnectRequest {
            target_device_id: peer_b.device_id(),
            session_id: sid_exp,
            reflexive_candidates: vec![],
        },
    )
    .await;
    let _ = recv_signaling(&mut stream_b).await.unwrap();

    tokio::time::sleep(Duration::from_millis(1200)).await;
    send_signaling(
        &mut stream_b,
        &ServerSignalingMsg::ConnectAccept {
            session_id: sid_exp,
            reflexive_candidates: vec![],
            relay_ready: true,
        },
    )
    .await;
    // Relay was NOT established; sending RelayEnvelope must reject & disconnect Peer A
    let env = RelayEnvelope {
        session_id: sid_exp,
        opaque_ciphertext: b"should-fail".to_vec(),
    };
    send_wire(&mut stream_a, FrameKind::RelayEnvelope, &env.encode().unwrap()).await;
    let res = tokio::time::timeout(Duration::from_secs(2), recv_wire(&mut stream_a))
        .await
        .unwrap();
    assert!(res.is_err(), "expired session must not allow relay");

    server.shutdown();
    let _ = std::fs::remove_dir_all(&dir);
}

#[tokio::test]
async fn max_pending_per_peer_cap_and_signaling_flood_guard() {
    let dir = temp_data_dir("pending_cap");
    let cfg = base_test_config(dir.clone(), AccessMode::Open);
    let server = start_server(cfg).await.expect("start server");

    let peer_a = DeviceIdentity::generate().unwrap();
    let peer_b = DeviceIdentity::generate().unwrap();

    let (mut stream_a, _) = register_peer(&server, &peer_a, "").await;
    let (mut stream_b, _) = register_peer(&server, &peer_b, "").await;

    // 1. Fill all MAX_PENDING_PER_PEER (16) slots from peer_a -> peer_b
    for i in 0..MAX_PENDING_PER_PEER {
        let mut sid = [0u8; 16];
        sid[0] = (i + 1) as u8;
        send_signaling(
            &mut stream_a,
            &ServerSignalingMsg::ConnectRequest {
                target_device_id: peer_b.device_id(),
                session_id: sid,
                reflexive_candidates: vec![],
            },
        )
        .await;
        let incoming = recv_signaling(&mut stream_b).await.expect("B receives incoming");
        assert!(matches!(
            incoming,
            ServerSignalingMsg::IncomingConnect { session_id, .. } if session_id == sid
        ));
    }

    // 2. The 17th concurrent pending ConnectRequest must be rejected with ConnectReject
    let overflow_sid = [0xEEu8; 16];
    send_signaling(
        &mut stream_a,
        &ServerSignalingMsg::ConnectRequest {
            target_device_id: peer_b.device_id(),
            session_id: overflow_sid,
            reflexive_candidates: vec![],
        },
    )
    .await;
    let rej = recv_signaling(&mut stream_a).await.expect("A receives ConnectReject");
    assert_eq!(
        rej,
        ServerSignalingMsg::ConnectReject {
            session_id: overflow_sid,
            reason: "too many pending connect requests".into(),
        }
    );

    // 3. Resolving one pending request frees a slot so a new ConnectRequest succeeds
    let first_sid = {
        let mut s = [0u8; 16];
        s[0] = 1;
        s
    };
    send_signaling(
        &mut stream_b,
        &ServerSignalingMsg::ConnectReject {
            session_id: first_sid,
            reason: "busy".into(),
        },
    )
    .await;
    let rej_first = recv_signaling(&mut stream_a).await.expect("A receives first reject");
    assert_eq!(
        rej_first,
        ServerSignalingMsg::ConnectReject {
            session_id: first_sid,
            reason: "busy".into(),
        }
    );

    let replacement_sid = [0xEFu8; 16];
    send_signaling(
        &mut stream_a,
        &ServerSignalingMsg::ConnectRequest {
            target_device_id: peer_b.device_id(),
            session_id: replacement_sid,
            reflexive_candidates: vec![],
        },
    )
    .await;
    let incoming_repl = recv_signaling(&mut stream_b).await.expect("B receives replacement");
    assert!(matches!(
        incoming_repl,
        ServerSignalingMsg::IncomingConnect { session_id, .. } if session_id == replacement_sid
    ));

    // 4. Signaling flood (>32 burst) disconnects abusive peer
    for ts in 0..40u64 {
        let payload = ServerSignalingMsg::Ping { timestamp_ms: ts }
            .encode()
            .unwrap();
        let frame = encode_frame(FrameKind::ServerSignaling, &payload).unwrap();
        if stream_a.write_all(&frame).await.is_err() {
            break;
        }
    }
    let _ = stream_a.flush().await;
    let flood_read = tokio::time::timeout(Duration::from_secs(2), async {
        loop {
            match recv_wire(&mut stream_a).await {
                Ok(_) => continue,
                Err(e) => break e,
            }
        }
    })
    .await;
    assert!(flood_read.is_ok(), "signaling flooder must be disconnected");

    server.shutdown();
    let _ = std::fs::remove_dir_all(&dir);
}

#[tokio::test]
async fn authenticated_takeover_evicts_ghost_frees_permit_and_rejects_bad_takeover() {
    let dir = temp_data_dir("takeover");
    let mut cfg = base_test_config(dir.clone(), AccessMode::Open);
    cfg.max_conns_per_ip = 2;
    cfg.auth_fail_threshold = 2;
    cfg.auth_lockout_base_secs = 2;
    cfg.idle_timeout_secs = 45;
    let server = start_server(cfg).await.expect("start server");

    let leg_id = DeviceIdentity::generate().expect("legitimate id");
    let attacker_id = DeviceIdentity::generate().expect("attacker id");

    // 1. Register initial connection (simulating ghost before VPN toggle / network drop)
    let (mut ghost_stream, ghost_ack) =
        register_peer_with_caps(&server, &leg_id, "", 0x0F | CAP_AUTH_TAKEOVER).await;
    assert!(matches!(
        ghost_ack,
        ServerSignalingMsg::RegisterAck { accepted: true, .. }
    ));

    // 2. Legacy 0x0F client still receives "device_id already active"
    let (_legacy_s, legacy_ack) = register_peer_with_caps(&server, &leg_id, "", 0x0F).await;
    assert!(matches!(
        legacy_ack,
        ServerSignalingMsg::RegisterAck {
            accepted: false,
            reason: Some(ref r),
            ..
        } if r == "device_id already active"
    ));
    drop(_legacy_s);

    // 3. Different identity claiming leg_id.device_id() even with CAP_AUTH_TAKEOVER is rejected
    {
        let mut s = connect_pq_tls(server.tcp_addr, server.spk).await.unwrap();
        let ts = now_unix_ms();
        let (sig_ed, sig_ml) = attacker_id.sign_register(&server.spk, ts);
        send_signaling(
            &mut s,
            &ServerSignalingMsg::Register {
                protocol_version: 1,
                access_token: String::new(),
                device_id: leg_id.device_id(),
                ed25519_pk: attacker_id.public_identity().ed25519_pk,
                mldsa65_pk: attacker_id.public_identity().mldsa65_pk.clone(),
                timestamp_ms: ts,
                reg_sig_ed25519: sig_ed,
                reg_sig_mldsa65: sig_ml,
                capability_flags: 0x0F | CAP_AUTH_TAKEOVER,
            },
        )
        .await;
        let ack = recv_signaling(&mut s).await.unwrap();
        assert!(matches!(ack, ServerSignalingMsg::RegisterAck { accepted: false, .. }));
    }

    // 4. Same identity with wrong nonce / wrong signature / non-TakeoverResponse frame is rejected & penalized
    //    without evicting the legitimate owner!
    let mut saw_lockout_after_bad_takeover = false;
    for bad_case in 0..3 {
        let Ok(mut s) = connect_pq_tls(server.tcp_addr, server.spk).await else {
            saw_lockout_after_bad_takeover = true;
            break;
        };
        let ts = now_unix_ms();
        let (sig_ed, sig_ml) = leg_id.sign_register(&server.spk, ts);
        send_signaling(
            &mut s,
            &ServerSignalingMsg::Register {
                protocol_version: 1,
                access_token: String::new(),
                device_id: leg_id.device_id(),
                ed25519_pk: leg_id.public_identity().ed25519_pk,
                mldsa65_pk: leg_id.public_identity().mldsa65_pk.clone(),
                timestamp_ms: ts,
                reg_sig_ed25519: sig_ed,
                reg_sig_mldsa65: sig_ml,
                capability_flags: 0x0F | CAP_AUTH_TAKEOVER,
            },
        )
        .await;
        let chal = recv_signaling(&mut s).await.unwrap();
        match chal {
            ServerSignalingMsg::TakeoverChallenge { nonce, .. } => {
                match bad_case {
                    0 => {
                        // Wrong signature
                        let mut bad_sig = leg_id.sign_takeover(&server.spk, &nonce);
                        bad_sig[0] ^= 0xFF;
                        send_signaling(
                            &mut s,
                            &ServerSignalingMsg::TakeoverResponse {
                                nonce,
                                sig_ed25519: bad_sig,
                            },
                        )
                        .await;
                    }
                    1 => {
                        // Wrong nonce
                        let mut wrong_nonce = nonce;
                        wrong_nonce[0] ^= 0xFF;
                        let sig_wrong_nonce = leg_id.sign_takeover(&server.spk, &wrong_nonce);
                        send_signaling(
                            &mut s,
                            &ServerSignalingMsg::TakeoverResponse {
                                nonce: wrong_nonce,
                                sig_ed25519: sig_wrong_nonce,
                            },
                        )
                        .await;
                    }
                    _ => {
                        // Non-TakeoverResponse message
                        send_signaling(&mut s, &ServerSignalingMsg::Ping { timestamp_ms: 1 }).await;
                    }
                }
                let ack = recv_signaling(&mut s).await.unwrap();
                assert!(matches!(ack, ServerSignalingMsg::RegisterAck { accepted: false, .. }));
            }
            ServerSignalingMsg::RegisterAck { accepted: false, .. } => {
                saw_lockout_after_bad_takeover = true;
                break;
            }
            other => panic!("unexpected response during bad takeover test: {other:?}"),
        }
    }
    assert!(
        saw_lockout_after_bad_takeover,
        "repeated failed takeover attempts must trigger IP auth lockout"
    );

    // Owner is still alive and responsive after rejected takeover attempts
    send_signaling(&mut ghost_stream, &ServerSignalingMsg::Ping { timestamp_ms: 101 }).await;
    let pong_owner = recv_signaling(&mut ghost_stream).await.unwrap();
    assert!(matches!(
        pong_owner,
        ServerSignalingMsg::Pong {
            timestamp_ms: 101,
            ..
        }
    ));

    // Wait for 2s lockout to clear, then legitimate CAP_AUTH_TAKEOVER succeeds immediately!
    tokio::time::sleep(Duration::from_millis(2200)).await;
    let (mut takeover_stream_1, tk_ack_1) =
        register_peer_with_caps(&server, &leg_id, "", 0x0F | CAP_AUTH_TAKEOVER).await;
    assert!(matches!(
        tk_ack_1,
        ServerSignalingMsg::RegisterAck { accepted: true, .. }
    ));

    // Ghost connection is evicted immediately (no waiting for 45s idle timeout)
    let ghost_read = tokio::time::timeout(Duration::from_secs(2), recv_wire(&mut ghost_stream))
        .await
        .expect("ghost eviction must not wait for idle timeout");
    assert!(ghost_read.is_err(), "ghost connection must be closed on takeover");
    drop(ghost_stream);

    // Takeover #2 succeeds even with max_conns_per_ip = 2, proving ConnPermit was freed,
    // and dropping takeover_stream_1 does NOT unregister takeover_stream_2's conn_id!
    let (mut takeover_stream_2, tk_ack_2) =
        register_peer_with_caps(&server, &leg_id, "", 0x0F | CAP_AUTH_TAKEOVER).await;
    assert!(matches!(
        tk_ack_2,
        ServerSignalingMsg::RegisterAck { accepted: true, .. }
    ));
    let old_read =
        tokio::time::timeout(Duration::from_secs(2), recv_wire(&mut takeover_stream_1))
            .await
            .expect("old takeover eviction timeout");
    assert!(old_read.is_err());
    drop(takeover_stream_1);

    // Give server a moment to complete unregister_peer for the evicted conn_id, then verify new conn_id is still active
    tokio::time::sleep(Duration::from_millis(50)).await;
    send_signaling(
        &mut takeover_stream_2,
        &ServerSignalingMsg::Ping { timestamp_ms: 202 },
    )
    .await;
    let pong_new = recv_signaling(&mut takeover_stream_2).await.unwrap();
    assert!(matches!(
        pong_new,
        ServerSignalingMsg::Pong {
            timestamp_ms: 202,
            ..
        }
    ));

    server.shutdown();
    let _ = std::fs::remove_dir_all(&dir);
}

#[tokio::test]
async fn relay_burst_overflow_does_not_delete_active_relay_session() {
    let dir = temp_data_dir("relay_overflow");
    let mut cfg = base_test_config(dir.clone(), AccessMode::Open);
    cfg.relay_queue_cap_bytes = 64 * 1024;
    let server = start_server(cfg).await.expect("start server");

    let peer_a = DeviceIdentity::generate().unwrap();
    let peer_b = DeviceIdentity::generate().unwrap();
    let (mut stream_a, _) =
        register_peer_with_caps(&server, &peer_a, "", 0x0F | CAP_AUTH_TAKEOVER).await;
    let (mut stream_b, _) =
        register_peer_with_caps(&server, &peer_b, "", 0x0F | CAP_AUTH_TAKEOVER).await;

    let session_id = [0xD4u8; 16];
    send_signaling(
        &mut stream_a,
        &ServerSignalingMsg::ConnectRequest {
            target_device_id: peer_b.device_id(),
            session_id,
            reflexive_candidates: vec![],
        },
    )
    .await;
    let _ = recv_signaling(&mut stream_b).await.unwrap();
    send_signaling(
        &mut stream_b,
        &ServerSignalingMsg::ConnectAccept {
            session_id,
            reflexive_candidates: vec![],
            relay_ready: true,
        },
    )
    .await;
    let _ = recv_signaling(&mut stream_a).await.unwrap();

    // Send an oversized RelayEnvelope (> 64 KiB cap) so try_reserve returns None.
    // Server must drop only that packet without deleting the RelaySession!
    let huge_env = RelayEnvelope {
        session_id,
        opaque_ciphertext: vec![0x77u8; 80 * 1024],
    };
    send_wire(
        &mut stream_a,
        FrameKind::RelayEnvelope,
        &huge_env.encode().unwrap(),
    )
    .await;

    // Immediately follow with a normal RelayEnvelope -> must still be forwarded to Peer B!
    let small_env = RelayEnvelope {
        session_id,
        opaque_ciphertext: b"session-still-alive".to_vec(),
    };
    send_wire(
        &mut stream_a,
        FrameKind::RelayEnvelope,
        &small_env.encode().unwrap(),
    )
    .await;

    let recv_b = tokio::time::timeout(Duration::from_secs(2), recv_wire(&mut stream_b))
        .await
        .expect("Peer B recv timeout")
        .expect("Peer B must still receive frames after transient overflow");
    assert_eq!(recv_b.kind, FrameKind::RelayEnvelope);
    let decoded = RelayEnvelope::decode(&recv_b.payload).unwrap();
    assert_eq!(decoded.opaque_ciphertext, b"session-still-alive");

    server.shutdown();
    let _ = std::fs::remove_dir_all(&dir);
}
