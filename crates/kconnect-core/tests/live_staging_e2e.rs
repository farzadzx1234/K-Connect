use std::fs;
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::sync::{Arc, OnceLock};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use kconnect_core::{
    BlindRelayLink, CoreError, FileTransferManager, SessionEngine, SessionEvent, SessionTransport,
    build_pq_tls_client_config, probe_reflexive_addr, read_signaling_frame, server_name_for_host,
    test_server_connection, write_signaling_frame,
};
use kconnect_crypto::{AuthRateLimiter, ClientHandshake, DeviceIdentity, SessionCipher};
use kconnect_proto::{
    ChannelId, CipherSuite, EncryptedFrameBody, FrameKind, InviteUri, PermissionProfile,
    ServerMode, ServerSignalingMsg, SessionMessage,
};
use tokio::net::{TcpStream, UdpSocket, lookup_host};
use tokio::sync::Mutex;
use tokio_rustls::TlsConnector;
use tokio_rustls::client::TlsStream;

fn live_mutex() -> &'static Mutex<()> {
    static LOCK: OnceLock<Mutex<()>> = OnceLock::new();
    LOCK.get_or_init(|| Mutex::new(()))
}

fn load_live_invite() -> Option<InviteUri> {
    let raw = std::env::var("KCONNECT_LIVE_INVITE_URI").ok()?;
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return None;
    }
    Some(InviteUri::parse(trimmed).expect("KCONNECT_LIVE_INVITE_URI must be a valid kconnect:// URI"))
}

fn unix_ms() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_millis() as u64)
        .unwrap_or(0)
}

async fn connect_and_register(
    invite: &InviteUri,
    identity: &DeviceIdentity,
) -> Result<(TlsStream<TcpStream>, ServerSignalingMsg), CoreError> {
    let tls_cfg = build_pq_tls_client_config(invite.spk)?;
    let connector = TlsConnector::from(tls_cfg);
    let server_name = server_name_for_host(&invite.host)?;

    let tcp = tokio::time::timeout(
        Duration::from_secs(10),
        TcpStream::connect((invite.host.as_str(), invite.port)),
    )
    .await
    .map_err(|_| CoreError::Timeout("TCP connect timed out"))??;
    let _ = tcp.set_nodelay(true);

    let mut tls = tokio::time::timeout(Duration::from_secs(10), connector.connect(server_name, tcp))
        .await
        .map_err(|_| CoreError::Timeout("PQ-TLS handshake timed out"))?
        .map_err(|e| CoreError::Tls(e.to_string()))?;

    let ts = unix_ms();
    let (sig_ed, sig_ml) = identity.sign_register(&invite.spk, ts);
    let pub_id = identity.public_identity();
    let reg = ServerSignalingMsg::Register {
        protocol_version: 1,
        access_token: invite.token.clone().unwrap_or_default(),
        device_id: identity.device_id(),
        ed25519_pk: pub_id.ed25519_pk,
        mldsa65_pk: pub_id.mldsa65_pk.clone(),
        timestamp_ms: ts,
        reg_sig_ed25519: sig_ed,
        reg_sig_mldsa65: sig_ml,
        capability_flags: 0x0F,
    };
    write_signaling_frame(&mut tls, &reg).await?;
    let ack = tokio::time::timeout(Duration::from_secs(10), read_signaling_frame(&mut tls))
        .await
        .map_err(|_| CoreError::Timeout("RegisterAck timed out"))??;

    Ok((tls, ack))
}

#[tokio::test]
async fn live_staging_connection_pqtls_spk_ping_and_stun_probe() {
    let Some(invite) = load_live_invite() else {
        eprintln!("skipping live_staging_connection_pqtls_spk_ping_and_stun_probe: KCONNECT_LIVE_INVITE_URI not set");
        return;
    };
    let _guard = live_mutex().lock().await;

    let id = DeviceIdentity::generate().expect("generate identity");
    let res = test_server_connection(
        &invite.host,
        invite.port,
        invite.spk,
        invite.token.as_deref(),
        &id,
        Duration::from_secs(15),
    )
    .await
    .expect("live test_server_connection failed");

    assert!(res.accepted, "expected server acceptance, got reason: {:?}", res.reason);
    assert!(res.udp_stun_port > 0, "expected valid STUN port");
    let observed_tcp: SocketAddr = res
        .observed_tcp_addr
        .parse()
        .expect("observed_tcp_addr must parse as SocketAddr");
    if !observed_tcp.ip().is_loopback() {
        assert!(res.rtt_ms > 0, "expected Ping RTT > 0 ms over live WAN");
    }

    // Resolve UDP STUN-lite address and probe reflexive WAN IP
    let stun_addr = lookup_host((invite.host.as_str(), res.udp_stun_port))
        .await
        .expect("resolve STUN host")
        .find(|a| a.is_ipv4() == observed_tcp.is_ipv4())
        .expect("matching IP family for STUN endpoint");

    let bind_addr = if stun_addr.is_ipv4() {
        "0.0.0.0:0"
    } else {
        "[::]:0"
    };
    let udp_sock = UdpSocket::bind(bind_addr).await.expect("bind udp");
    let mut fp_prefix = [0u8; 16];
    fp_prefix.copy_from_slice(&id.identity_fp()[..16]);

    let reflexive = probe_reflexive_addr(&udp_sock, stun_addr, fp_prefix, Duration::from_secs(8))
        .await
        .expect("UDP STUN-lite probe failed");

    assert_eq!(
        reflexive.ip(),
        observed_tcp.ip(),
        "UDP STUN reflexive IP must match observed TCP WAN IP"
    );
    assert!(reflexive.port() > 0);
}

#[tokio::test]
async fn live_staging_negative_wrong_token_rejected_without_crash() {
    let Some(invite) = load_live_invite() else {
        eprintln!("skipping live_staging_negative_wrong_token_rejected_without_crash: KCONNECT_LIVE_INVITE_URI not set");
        return;
    };
    let _guard = live_mutex().lock().await;

    let bad_id = DeviceIdentity::generate().expect("generate id");
    if invite.mode == ServerMode::Private {
        let res = test_server_connection(
            &invite.host,
            invite.port,
            invite.spk,
            Some("invalid-adversarial-token-do-not-accept"),
            &bad_id,
            Duration::from_secs(15),
        )
        .await
        .expect("TLS handshake should succeed before server rejects invalid token");

        assert!(!res.accepted, "server MUST reject wrong access token");
        assert!(res.reason.is_some(), "server should return rejection reason");
    } else {
        // If server is running in Open mode, verify server rejects tampered Register PoP signature
        let tls_cfg = build_pq_tls_client_config(invite.spk).unwrap();
        let connector = TlsConnector::from(tls_cfg);
        let server_name = server_name_for_host(&invite.host).unwrap();
        let tcp = TcpStream::connect((invite.host.as_str(), invite.port))
            .await
            .unwrap();
        let mut tls = connector.connect(server_name, tcp).await.unwrap();
        let ts = unix_ms();
        let (mut sig_ed, sig_ml) = bad_id.sign_register(&invite.spk, ts);
        sig_ed[0] ^= 0xFF;
        let pub_id = bad_id.public_identity();
        let bad_reg = ServerSignalingMsg::Register {
            protocol_version: 1,
            access_token: String::new(),
            device_id: bad_id.device_id(),
            ed25519_pk: pub_id.ed25519_pk,
            mldsa65_pk: pub_id.mldsa65_pk.clone(),
            timestamp_ms: ts,
            reg_sig_ed25519: sig_ed,
            reg_sig_mldsa65: sig_ml,
            capability_flags: 0x0F,
        };
        write_signaling_frame(&mut tls, &bad_reg).await.unwrap();
        let ack = read_signaling_frame(&mut tls).await.unwrap();
        assert!(matches!(
            ack,
            ServerSignalingMsg::RegisterAck {
                accepted: false,
                ..
            }
        ));
    }

    // Immediately verify server remains healthy and valid auth clears the per-IP failure count
    let ok_id = DeviceIdentity::generate().expect("generate ok id");
    let ok_res = test_server_connection(
        &invite.host,
        invite.port,
        invite.spk,
        invite.token.as_deref(),
        &ok_id,
        Duration::from_secs(15),
    )
    .await
    .expect("valid auth after negative test should succeed");
    assert!(ok_res.accepted);
}

#[tokio::test]
async fn live_staging_negative_spk_pin_mismatch_rejected_before_token() {
    let Some(invite) = load_live_invite() else {
        eprintln!("skipping live_staging_negative_spk_pin_mismatch_rejected_before_token: KCONNECT_LIVE_INVITE_URI not set");
        return;
    };
    let _guard = live_mutex().lock().await;

    let mut flipped_spk = invite.spk;
    flipped_spk[0] ^= 0x01;

    let id = DeviceIdentity::generate().expect("generate id");
    let err = test_server_connection(
        &invite.host,
        invite.port,
        flipped_spk,
        invite.token.as_deref(),
        &id,
        Duration::from_secs(15),
    )
    .await
    .expect_err("PinnedServerCertVerifier MUST reject mismatched SPK pin during TLS handshake");

    assert!(
        matches!(err, CoreError::Tls(_)),
        "expected CoreError::Tls on SPK mismatch, got {err:?}"
    );
}

#[tokio::test]
async fn live_staging_full_e2e_relay_session_pqc_channels_file_and_rekey() {
    let Some(invite) = load_live_invite() else {
        eprintln!("skipping live_staging_full_e2e_relay_session_pqc_channels_file_and_rekey: KCONNECT_LIVE_INVITE_URI not set");
        return;
    };
    let _guard = live_mutex().lock().await;

    let controller_id = DeviceIdentity::generate().expect("controller id");
    let host_id = DeviceIdentity::generate().expect("host id");
    assert_ne!(controller_id.device_id(), host_id.device_id());

    let (mut host_tls, host_ack) = connect_and_register(&invite, &host_id)
        .await
        .expect("host connect/register");
    assert!(matches!(
        host_ack,
        ServerSignalingMsg::RegisterAck { accepted: true, .. }
    ));

    let (mut ctrl_tls, ctrl_ack) = connect_and_register(&invite, &controller_id)
        .await
        .expect("controller connect/register");
    assert!(matches!(
        ctrl_ack,
        ServerSignalingMsg::RegisterAck { accepted: true, .. }
    ));

    // Layer-1 Signaling rendezvous over live server
    let session_id = *blake3::hash(format!("live-e2e-{}", unix_ms()).as_bytes()).as_bytes();
    let session_id: [u8; 16] = session_id[..16].try_into().unwrap();

    write_signaling_frame(
        &mut ctrl_tls,
        &ServerSignalingMsg::ConnectRequest {
            target_device_id: host_id.device_id(),
            session_id,
            reflexive_candidates: Vec::new(),
        },
    )
    .await
    .expect("send ConnectRequest");

    let incoming = tokio::time::timeout(Duration::from_secs(10), read_signaling_frame(&mut host_tls))
        .await
        .expect("IncomingConnect timeout")
        .expect("read IncomingConnect");
    match incoming {
        ServerSignalingMsg::IncomingConnect {
            from_device_id,
            session_id: rx_sid,
            ..
        } => {
            assert_eq!(from_device_id, controller_id.device_id());
            assert_eq!(rx_sid, session_id);
        }
        other => panic!("expected IncomingConnect, got {other:?}"),
    }

    write_signaling_frame(
        &mut host_tls,
        &ServerSignalingMsg::ConnectAccept {
            session_id,
            reflexive_candidates: Vec::new(),
            relay_ready: true,
        },
    )
    .await
    .expect("send ConnectAccept");

    let accepted = tokio::time::timeout(Duration::from_secs(10), read_signaling_frame(&mut ctrl_tls))
        .await
        .expect("ConnectAccept timeout")
        .expect("read ConnectAccept");
    assert!(matches!(
        accepted,
        ServerSignalingMsg::ConnectAccept {
            session_id: s,
            relay_ready: true,
            ..
        } if s == session_id
    ));

    // Upgrade both peers to BlindRelayLink over the live VPS
    let ctrl_relay = Arc::new(BlindRelayLink::spawn_on_tls(session_id, ctrl_tls, None));
    let host_relay = Arc::new(BlindRelayLink::spawn_on_tls(session_id, host_tls, None));
    let ctrl_transport = SessionTransport::BlindRelay(ctrl_relay);
    let host_transport = SessionTransport::BlindRelay(host_relay);

    // Layer-2 Hybrid PQC Handshake (X25519 + ML-KEM-768, Ed25519 + ML-DSA-65)
    let host_transport_task = host_transport.clone();
    let host_id_task = host_id.clone();
    let host_task = tokio::spawn(async move {
        let mut host_engine = SessionEngine::new();
        let mut limiter = AuthRateLimiter::new();
        let events = host_engine
            .run_responder_handshake(
                &host_transport_task,
                &host_id_task,
                session_id,
                &[CipherSuite::ChaCha20Poly1305, CipherSuite::Aes256Gcm],
                None,
                None,
                PermissionProfile::interactive_default(),
                &mut limiter,
                IpAddr::V4(Ipv4Addr::UNSPECIFIED),
            )
            .await
            .expect("host responder handshake");
        (host_engine, events)
    });

    let (ch_state, ch_bytes) = ClientHandshake::start(
        &controller_id,
        session_id,
        host_id.device_id(),
        vec![CipherSuite::ChaCha20Poly1305, CipherSuite::Aes256Gcm],
    )
    .expect("client handshake start");
    ctrl_transport
        .send_frame(FrameKind::SessionHandshake, &ch_bytes, None)
        .await
        .expect("send ClientHello");

    let sh_frame = loop {
        let f = tokio::time::timeout(Duration::from_secs(10), ctrl_transport.recv_frame())
            .await
            .expect("ServerHello timeout")
            .expect("recv ServerHello");
        if f.kind == FrameKind::SessionHandshake {
            break f;
        }
    };
    let (c_out, sf_bytes) = ch_state.finish(&sh_frame.payload, None).expect("client finish");
    ctrl_transport
        .send_frame(FrameKind::SessionHandshake, &sf_bytes, None)
        .await
        .expect("send SessionFinish");

    let (mut host_engine, host_events) = host_task.await.expect("host handshake join");
    assert!(matches!(
        host_events.first(),
        Some(SessionEvent::HandshakeComplete { .. })
    ));

    // Verify matching 6-group SAS (XXXXX XXXXX XXXXX XXXXX XXXXX XXXXX)
    let host_sas = host_engine.safety_number().expect("host SAS present");
    assert_eq!(c_out.safety_number, host_sas);
    assert_eq!(c_out.safety_number.len(), 35);
    assert_eq!(c_out.safety_number.split(' ').count(), 6);

    let mut c_cipher = SessionCipher::from_handshake(&c_out);

    // Verify Channels 1..=9 are ALL dropped by Host before PermissionGrant
    let pre_grant_msgs = [
        SessionMessage::RequestKeyframe { monitor_id: 0 },
        SessionMessage::AudioFrame {
            sample_rate: 48_000,
            channels: 2,
            timestamp_us: 1,
            format: kconnect_proto::AudioFormat::PcmF32Le,
            data: vec![0u8; 16],
        },
        SessionMessage::ReleaseAllKeys,
        SessionMessage::ClipboardText("pre-grant".into()),
        SessionMessage::DirListReq {
            path: String::new(),
        },
        SessionMessage::ChatMessage {
            id: 1,
            timestamp_ms: 1,
            sender_name: "Rogue".into(),
            text: "pre-grant".into(),
        },
        SessionMessage::ClearBoard,
        SessionMessage::TunnelOpen {
            tunnel_id: 1,
            target_host: "93.184.216.34".into(),
            target_port: 80,
        },
        SessionMessage::WolRelayReq {
            mac: [0x11; 6],
            broadcast_addr: None,
            port: 9,
        },
    ];
    for msg in &pre_grant_msgs {
        let ch = msg.channel_id();
        let enc = c_cipher.encrypt(ch, &msg.encode().unwrap()).unwrap();
        ctrl_transport
            .send_frame(FrameKind::SessionEncrypted, &enc.encode().unwrap(), Some(ch))
            .await
            .unwrap();

        let f = tokio::time::timeout(Duration::from_secs(10), host_transport.recv_frame())
            .await
            .expect("pre-grant recv timeout")
            .unwrap();
        let ev = host_engine
            .handle_incoming_frame(&host_transport, f)
            .await
            .unwrap();
        assert!(
            matches!(
                ev,
                Some(SessionEvent::ChannelDroppedBeforeGrant { channel }) if channel == ch
            ),
            "channel {ch:?} MUST be dropped before PermissionGrant, got {ev:?}"
        );
    }

    // Grant interactive permissions from Host -> Controller
    host_engine
        .grant_permissions(&host_transport, PermissionProfile::interactive_default())
        .await
        .expect("grant permissions");

    let grant_frame = tokio::time::timeout(Duration::from_secs(10), ctrl_transport.recv_frame())
        .await
        .expect("PermissionGrant timeout")
        .unwrap();
    let grant_body = EncryptedFrameBody::decode(&grant_frame.payload).unwrap();
    let grant_pt = c_cipher.decrypt(&grant_body).unwrap();
    let grant_msg = SessionMessage::decode(grant_body.channel_id, &grant_pt).unwrap();
    assert!(matches!(grant_msg, SessionMessage::PermissionGrant { .. }));

    // Encrypted Control (Channel 0) + Chat (Channel 6) across live VPS
    let ping_msg = SessionMessage::Ping { timestamp_ms: 4242 };
    let enc_ping = c_cipher
        .encrypt(ChannelId::Control, &ping_msg.encode().unwrap())
        .unwrap();
    ctrl_transport
        .send_frame(
            FrameKind::SessionEncrypted,
            &enc_ping.encode().unwrap(),
            Some(ChannelId::Control),
        )
        .await
        .unwrap();
    let rx_ping = tokio::time::timeout(Duration::from_secs(10), host_transport.recv_frame())
        .await
        .unwrap()
        .unwrap();
    let ev_ping = host_engine
        .handle_incoming_frame(&host_transport, rx_ping)
        .await
        .unwrap();
    assert!(matches!(
        ev_ping,
        Some(SessionEvent::Message(SessionMessage::Ping { timestamp_ms: 4242 }))
    ));

    let chat_msg = SessionMessage::ChatMessage {
        id: 101,
        timestamp_ms: unix_ms(),
        sender_name: "LiveController".into(),
        text: "Hello over PQ-TLS + Hybrid PQC blind relay!".into(),
    };
    let enc_chat = c_cipher
        .encrypt(ChannelId::Chat, &chat_msg.encode().unwrap())
        .unwrap();
    ctrl_transport
        .send_frame(
            FrameKind::SessionEncrypted,
            &enc_chat.encode().unwrap(),
            Some(ChannelId::Chat),
        )
        .await
        .unwrap();
    let rx_chat = tokio::time::timeout(Duration::from_secs(10), host_transport.recv_frame())
        .await
        .unwrap()
        .unwrap();
    let ev_chat = host_engine
        .handle_incoming_frame(&host_transport, rx_chat)
        .await
        .unwrap();
    assert!(matches!(
        ev_chat,
        Some(SessionEvent::Message(SessionMessage::ChatMessage { id: 101, .. }))
    ));

    // Encrypted FileOffer / FileResumeReq / FileChunk / FileAck (Channel 5) across live VPS
    let tmp_base = std::env::temp_dir().join(format!(
        "kconnect_live_ft_{}_{}",
        std::process::id(),
        Instant::now().elapsed().as_nanos()
    ));
    let src_dir = tmp_base.join("src");
    let dst_dir = tmp_base.join("dst");
    fs::create_dir_all(&src_dir).unwrap();
    fs::create_dir_all(&dst_dir).unwrap();
    let sample_bytes: Vec<u8> = (0..140_000u32).map(|i| ((i * 31) % 253) as u8).collect();
    fs::write(src_dir.join("relay_payload.bin"), &sample_bytes).unwrap();

    let mut ctrl_ft = FileTransferManager::new(&src_dir);
    let mut host_ft = FileTransferManager::new(&dst_dir);

    let offer = ctrl_ft.create_offer(9001, "relay_payload.bin", 32_768).unwrap();
    let enc_offer = c_cipher
        .encrypt(ChannelId::FileTransfer, &offer.encode().unwrap())
        .unwrap();
    ctrl_transport
        .send_frame(
            FrameKind::SessionEncrypted,
            &enc_offer.encode().unwrap(),
            Some(ChannelId::FileTransfer),
        )
        .await
        .unwrap();

    let rx_offer = tokio::time::timeout(Duration::from_secs(10), host_transport.recv_frame())
        .await
        .unwrap()
        .unwrap();
    let Some(SessionEvent::Message(SessionMessage::FileOffer {
        transfer_id,
        remote_path,
        size,
        blake3_full,
        ..
    })) = host_engine
        .handle_incoming_frame(&host_transport, rx_offer)
        .await
        .unwrap()
    else {
        panic!("expected FileOffer");
    };

    let resume_req = host_ft
        .accept_offer(transfer_id, &remote_path, size, blake3_full)
        .unwrap();
    host_engine
        .send_message(&host_transport, &resume_req)
        .await
        .unwrap();

    let rx_resume = tokio::time::timeout(Duration::from_secs(10), ctrl_transport.recv_frame())
        .await
        .unwrap()
        .unwrap();
    let resume_body = EncryptedFrameBody::decode(&rx_resume.payload).unwrap();
    let resume_pt = c_cipher.decrypt(&resume_body).unwrap();
    let SessionMessage::FileResumeReq { start_offset, .. } =
        SessionMessage::decode(resume_body.channel_id, &resume_pt).unwrap()
    else {
        panic!("expected FileResumeReq");
    };
    ctrl_ft.handle_resume_req(transfer_id, start_offset).unwrap();

    let mut transfer_done = false;
    while let Some(chunk_msg) = ctrl_ft.read_next_chunk(transfer_id).unwrap() {
        let enc_chunk = c_cipher
            .encrypt(ChannelId::FileTransfer, &chunk_msg.encode().unwrap())
            .unwrap();
        ctrl_transport
            .send_frame(
                FrameKind::SessionEncrypted,
                &enc_chunk.encode().unwrap(),
                Some(ChannelId::FileTransfer),
            )
            .await
            .unwrap();

        let rx_chunk = tokio::time::timeout(Duration::from_secs(10), host_transport.recv_frame())
            .await
            .unwrap()
            .unwrap();
        let Some(SessionEvent::Message(SessionMessage::FileChunk {
            offset,
            blake3_chunk,
            data,
            ..
        })) = host_engine
            .handle_incoming_frame(&host_transport, rx_chunk)
            .await
            .unwrap()
        else {
            panic!("expected FileChunk");
        };

        let ack = host_ft
            .handle_chunk(transfer_id, offset, blake3_chunk, &data)
            .unwrap();
        let is_done = matches!(
            ack,
            SessionMessage::FileAck {
                complete: true,
                verified_ok: true,
                ..
            }
        );
        host_engine.send_message(&host_transport, &ack).await.unwrap();

        let rx_ack = tokio::time::timeout(Duration::from_secs(10), ctrl_transport.recv_frame())
            .await
            .unwrap()
            .unwrap();
        let ack_body = EncryptedFrameBody::decode(&rx_ack.payload).unwrap();
        let ack_pt = c_cipher.decrypt(&ack_body).unwrap();
        let ack_decoded = SessionMessage::decode(ack_body.channel_id, &ack_pt).unwrap();
        assert!(matches!(
            ack_decoded,
            SessionMessage::FileAck {
                verified_ok: true,
                ..
            }
        ));
        if is_done {
            transfer_done = true;
        }
    }
    assert!(transfer_done, "file transfer must complete and verify BLAKE3");
    assert_eq!(fs::read(dst_dir.join("relay_payload.bin")).unwrap(), sample_bytes);
    let _ = fs::remove_dir_all(&tmp_base);

    // Trigger Epoch Rekeying (RekeyNotice -> RekeyAck) across the live internet VPS
    let rekey_notice = SessionMessage::RekeyNotice { next_epoch: 1 };
    let enc_notice = c_cipher
        .encrypt(ChannelId::Control, &rekey_notice.encode().unwrap())
        .unwrap();
    ctrl_transport
        .send_frame(
            FrameKind::SessionEncrypted,
            &enc_notice.encode().unwrap(),
            Some(ChannelId::Control),
        )
        .await
        .unwrap();
    c_cipher.switch_tx_epoch(1).expect("controller switch tx epoch 1");
    assert_eq!(c_cipher.tx_epoch(), 1);
    assert_eq!(c_cipher.tx_counter(), 0);

    let rx_notice = tokio::time::timeout(Duration::from_secs(10), host_transport.recv_frame())
        .await
        .unwrap()
        .unwrap();
    let ev_rekey = host_engine
        .handle_incoming_frame(&host_transport, rx_notice)
        .await
        .expect("host handle RekeyNotice");
    assert!(matches!(
        ev_rekey,
        Some(SessionEvent::RekeyCompleted { epoch: 1 })
    ));

    // Receive Host's RekeyAck (encrypted under epoch 1)
    let rx_ack_frame = tokio::time::timeout(Duration::from_secs(10), ctrl_transport.recv_frame())
        .await
        .unwrap()
        .unwrap();
    let ack_body = EncryptedFrameBody::decode(&rx_ack_frame.payload).unwrap();
    assert_eq!(ack_body.epoch, 1);
    c_cipher
        .accept_rekey_ack(ack_body.epoch)
        .expect("controller accept RekeyAck epoch 1");
    let ack_pt = c_cipher.decrypt(&ack_body).expect("decrypt RekeyAck at epoch 1");
    assert_eq!(
        SessionMessage::decode(ack_body.channel_id, &ack_pt).unwrap(),
        SessionMessage::RekeyAck { epoch: 1 }
    );

    // Verify encrypted traffic continues seamlessly in Epoch 1 at counter = 0
    let epoch1_chat = SessionMessage::ChatMessage {
        id: 202,
        timestamp_ms: unix_ms(),
        sender_name: "LiveController".into(),
        text: "Post-rekey epoch 1 verified!".into(),
    };
    let enc_e1 = c_cipher
        .encrypt(ChannelId::Chat, &epoch1_chat.encode().unwrap())
        .unwrap();
    assert_eq!(enc_e1.epoch, 1);
    assert_eq!(enc_e1.counter, 0);
    ctrl_transport
        .send_frame(
            FrameKind::SessionEncrypted,
            &enc_e1.encode().unwrap(),
            Some(ChannelId::Chat),
        )
        .await
        .unwrap();

    let rx_e1 = tokio::time::timeout(Duration::from_secs(10), host_transport.recv_frame())
        .await
        .unwrap()
        .unwrap();
    let ev_e1 = host_engine
        .handle_incoming_frame(&host_transport, rx_e1)
        .await
        .unwrap();
    assert!(matches!(
        ev_e1,
        Some(SessionEvent::Message(SessionMessage::ChatMessage { id: 202, .. }))
    ));

    // Clean disconnect
    let disc = SessionMessage::Disconnect {
        reason: "live e2e complete".into(),
    };
    let enc_disc = c_cipher
        .encrypt(ChannelId::Control, &disc.encode().unwrap())
        .unwrap();
    ctrl_transport
        .send_frame(
            FrameKind::SessionEncrypted,
            &enc_disc.encode().unwrap(),
            Some(ChannelId::Control),
        )
        .await
        .unwrap();
    let rx_disc = tokio::time::timeout(Duration::from_secs(10), host_transport.recv_frame())
        .await
        .unwrap()
        .unwrap();
    let ev_disc = host_engine
        .handle_incoming_frame(&host_transport, rx_disc)
        .await
        .unwrap();
    assert!(matches!(
        ev_disc,
        Some(SessionEvent::Disconnected(_))
    ));
}
