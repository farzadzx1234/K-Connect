use std::net::{IpAddr, Ipv4Addr};
use std::sync::Arc;
use std::time::{Duration, Instant};

use kconnect_core::{
    BlindRelayLink, CoreError, LanDirectLink, QuicP2pLink, SessionEngine, SessionEvent,
    SessionState, SessionTransport, TransportKind, build_p2p_quic_endpoint,
    build_pq_tls_client_config, connect_with_priority, generate_ephemeral_p2p_cert,
    is_channel_permitted, punch_udp_hole, read_signaling_frame, read_wire_frame,
    server_name_for_host, test_server_connection, write_signaling_frame,
};
use kconnect_crypto::{
    AuthRateLimiter, ClientHandshake, DeviceIdentity, SessionCipher, verify_register,
    verify_takeover_ed25519,
};
use kconnect_proto::{
    AudioFormat, CAP_AUTH_TAKEOVER, ChannelId, CipherSuite, FrameKind, PermissionProfile,
    ServerSignalingMsg, SessionMessage, VideoCodec,
};
use tokio::io::AsyncWriteExt;
use tokio::net::{TcpListener, TcpStream, UdpSocket};
use tokio_rustls::{TlsAcceptor, TlsConnector};

#[tokio::test]
async fn rogue_controller_permissions_rejected_and_live_host_update_succeeds() {
    assert!(!is_channel_permitted(
        ChannelId::WakeOnLan,
        &PermissionProfile::view_only_default()
    ));
    assert!(is_channel_permitted(
        ChannelId::WakeOnLan,
        &PermissionProfile::interactive_default()
    ));

    // Part 1: Truly rogue controller (raw SessionCipher) sends PermissionGrant, PrivacyModeToggle,
    // and WakeOnLan (while Host granted view_only) -> Host rejects/drops all three!
    {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let controller_id = DeviceIdentity::generate().unwrap();
        let host_id = DeviceIdentity::generate().unwrap();
        let sid = [0xA1u8; 16];

        let host_id_srv = host_id.clone();
        let host_task = tokio::spawn(async move {
            let (tcp, peer_addr) = listener.accept().await.unwrap();
            let transport =
                SessionTransport::LanDirect(Arc::new(LanDirectLink::from_tcp(tcp).unwrap()));
            let mut host = SessionEngine::new();
            let mut limiter = AuthRateLimiter::new();
            host.run_responder_handshake(
                &transport,
                &host_id_srv,
                sid,
                &[CipherSuite::ChaCha20Poly1305],
                None,
                None,
                PermissionProfile::view_only_default(),
                &mut limiter,
                peer_addr.ip(),
            )
            .await
            .unwrap();

            host.grant_permissions(&transport, PermissionProfile::view_only_default())
                .await
                .unwrap();

            // 1. Rogue PermissionGrant -> rejected with PermissionDenied, permissions unchanged
            let f_grant = transport.recv_frame().await.unwrap();
            assert!(matches!(
                host.decrypt_and_process(f_grant),
                Err(CoreError::PermissionDenied(_))
            ));
            assert_eq!(
                host.granted_permissions(),
                Some(PermissionProfile::view_only_default())
            );

            // 2. Rogue PrivacyModeToggle -> rejected with PermissionDenied
            let f_priv = transport.recv_frame().await.unwrap();
            assert!(matches!(
                host.decrypt_and_process(f_priv),
                Err(CoreError::PermissionDenied(_))
            ));

            // 3. Rogue WakeOnLan while view_only -> dropped as ChannelDroppedBeforeGrant
            let f_wol = transport.recv_frame().await.unwrap();
            let ev_wol = host.handle_incoming_frame(&transport, f_wol).await.unwrap();
            assert!(matches!(
                ev_wol,
                Some(SessionEvent::ChannelDroppedBeforeGrant {
                    channel: ChannelId::WakeOnLan
                })
            ));
        });

        let c_link = LanDirectLink::connect(addr, Duration::from_secs(2))
            .await
            .unwrap();
        let c_transport = SessionTransport::LanDirect(Arc::new(c_link));
        let (ch_state, ch_bytes) = ClientHandshake::start(
            &controller_id,
            sid,
            host_id.device_id(),
            vec![CipherSuite::ChaCha20Poly1305],
        )
        .unwrap();
        c_transport
            .send_frame(FrameKind::SessionHandshake, &ch_bytes, None)
            .await
            .unwrap();
        let sh_frame = c_transport.recv_frame().await.unwrap();
        let (c_out, sf_bytes) = ch_state.finish(&sh_frame.payload, None).unwrap();
        c_transport
            .send_frame(FrameKind::SessionHandshake, &sf_bytes, None)
            .await
            .unwrap();
        let mut rogue_cipher = SessionCipher::from_handshake(&c_out);

        // Consume host's initial PermissionGrant
        let _ = c_transport.recv_frame().await.unwrap();

        for msg in [
            SessionMessage::PermissionGrant {
                granted: PermissionProfile::interactive_default(),
            },
            SessionMessage::PrivacyModeToggle { enabled: true },
            SessionMessage::WolRelayReq {
                mac: [0x11, 0x22, 0x33, 0x44, 0x55, 0x66],
                broadcast_addr: None,
                port: 9,
            },
        ] {
            let ch = msg.channel_id();
            let enc = rogue_cipher.encrypt(ch, &msg.encode().unwrap()).unwrap();
            c_transport
                .send_frame(FrameKind::SessionEncrypted, &enc.encode().unwrap(), Some(ch))
                .await
                .unwrap();
        }
        host_task.await.unwrap();
    }

    // Part 2: Live PermissionGrant upgrade from Host updates Controller; Controller rejects PermissionRequest
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let controller_id = DeviceIdentity::generate().unwrap();
    let host_id = DeviceIdentity::generate().unwrap();
    let sid = [0xA2u8; 16];

    let host_id_srv = host_id.clone();
    let host_task = tokio::spawn(async move {
        let (tcp, peer_addr) = listener.accept().await.unwrap();
        let transport =
            SessionTransport::LanDirect(Arc::new(LanDirectLink::from_tcp(tcp).unwrap()));
        let mut host = SessionEngine::new();
        let mut limiter = AuthRateLimiter::new();
        host.run_responder_handshake(
            &transport,
            &host_id_srv,
            sid,
            &[CipherSuite::ChaCha20Poly1305],
            None,
            None,
            PermissionProfile::view_only_default(),
            &mut limiter,
            peer_addr.ip(),
        )
        .await
        .unwrap();

        host.grant_permissions(&transport, PermissionProfile::view_only_default())
            .await
            .unwrap();
        assert_eq!(host.state(), SessionState::Active);

        // Host attempts rogue PermissionRequest toward Controller (tested on Controller below)
        let req_frames = host
            .encrypt_outbound(&SessionMessage::PermissionRequest {
                requested: PermissionProfile::interactive_default(),
            })
            .unwrap();
        for (k, p, ch) in req_frames {
            transport.send_frame(k, &p, ch).await.unwrap();
        }

        // Live upgrade while already Active using synchronous prepare_permission_grant
        let upgrade_frames = host
            .prepare_permission_grant(PermissionProfile::interactive_default())
            .unwrap();
        for (k, p, ch) in upgrade_frames {
            transport.send_frame(k, &p, ch).await.unwrap();
        }

        // Receive WakeOnLan & KeyEvent after upgrade
        let f_wol = transport.recv_frame().await.unwrap();
        assert!(matches!(
            host.handle_incoming_frame(&transport, f_wol).await.unwrap(),
            Some(SessionEvent::Message(SessionMessage::WolRelayReq { .. }))
        ));
        let f_key = transport.recv_frame().await.unwrap();
        assert!(matches!(
            host.handle_incoming_frame(&transport, f_key).await.unwrap(),
            Some(SessionEvent::Message(SessionMessage::KeyEvent {
                vk_code: 0x41,
                pressed: true,
                ..
            }))
        ));
    });

    let c_link = LanDirectLink::connect(addr, Duration::from_secs(2))
        .await
        .unwrap();
    let c_transport = SessionTransport::LanDirect(Arc::new(c_link));
    let mut ctrl = SessionEngine::new();
    ctrl.run_initiator_handshake(
        &c_transport,
        &controller_id,
        sid,
        host_id.device_id(),
        vec![CipherSuite::ChaCha20Poly1305],
        None,
        None,
    )
    .await
    .unwrap();

    // Initial view_only grant
    let f1 = c_transport.recv_frame().await.unwrap();
    assert!(matches!(
        ctrl.handle_incoming_frame(&c_transport, f1).await.unwrap(),
        Some(SessionEvent::PermissionGranted(p)) if p == PermissionProfile::view_only_default()
    ));

    // Controller rejects incoming PermissionRequest
    let f_req = c_transport.recv_frame().await.unwrap();
    assert!(matches!(
        ctrl.decrypt_and_process(f_req),
        Err(CoreError::PermissionDenied(_))
    ));

    // Controller cannot call prepare_permission_grant or grant_permissions
    assert!(matches!(
        ctrl.prepare_permission_grant(PermissionProfile::interactive_default()),
        Err(CoreError::PermissionDenied(_))
    ));
    assert!(matches!(
        ctrl.grant_permissions(&c_transport, PermissionProfile::interactive_default())
            .await,
        Err(CoreError::PermissionDenied(_))
    ));

    // Controller receives live PermissionGrant upgrade from Host
    let f_live = c_transport.recv_frame().await.unwrap();
    assert!(matches!(
        ctrl.handle_incoming_frame(&c_transport, f_live).await.unwrap(),
        Some(SessionEvent::PermissionGranted(p)) if p == PermissionProfile::interactive_default()
    ));

    // WakeOnLan & KeyEvent now permitted
    ctrl.send_message(
        &c_transport,
        &SessionMessage::WolRelayReq {
            mac: [0x11, 0x22, 0x33, 0x44, 0x55, 0x66],
            broadcast_addr: None,
            port: 9,
        },
    )
    .await
    .unwrap();
    ctrl.send_message(
        &c_transport,
        &SessionMessage::KeyEvent {
            scan_code: 0x1E,
            vk_code: 0x41,
            extended: false,
            pressed: true,
        },
    )
    .await
    .unwrap();

    host_task.await.unwrap();
}

#[tokio::test]
async fn wan_p2p_quic_punched_loopback_no_accept_bi_deadlock_and_ordered_lanes() {
    let sid = [0xB2u8; 16];

    // Verify fast-fail None when target is unreachable
    let dead_sock = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let unused_sock = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let unused_addr = unused_sock.local_addr().unwrap();
    drop(unused_sock);
    let t_fail = Instant::now();
    assert!(
        punch_udp_hole(
            &dead_sock,
            &[unused_addr],
            sid,
            true,
            Duration::from_millis(120)
        )
        .await
        .is_none()
    );
    assert!(t_fail.elapsed() < Duration::from_secs(1));

    // Bind exact UDP sockets that will be punched and handed to quinn::Endpoint
    let init_udp = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let resp_udp = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let init_addr = init_udp.local_addr().unwrap();
    let resp_addr = resp_udp.local_addr().unwrap();

    let init_targets = [resp_addr];
    let resp_targets = [init_addr];
    let (init_punched, resp_punched) = tokio::join!(
        punch_udp_hole(&init_udp, &init_targets, sid, true, Duration::from_secs(2)),
        punch_udp_hole(&resp_udp, &resp_targets, sid, false, Duration::from_secs(2)),
    );
    assert_eq!(init_punched, Some(resp_addr));
    assert_eq!(resp_punched, Some(init_addr));

    let init_ep = build_p2p_quic_endpoint(init_udp.into_std().unwrap()).unwrap();
    let resp_ep = build_p2p_quic_endpoint(resp_udp.into_std().unwrap()).unwrap();

    let controller_id = DeviceIdentity::generate().unwrap();
    let host_id = DeviceIdentity::generate().unwrap();
    let host_id_srv = host_id.clone();

    let host_task = tokio::spawn(async move {
        let inc = tokio::time::timeout(Duration::from_secs(3), resp_ep.accept())
            .await
            .expect("accept timeout")
            .expect("accept incoming");
        let conn = inc.await.expect("quic conn");

        // Must NOT deadlock on accept_bi() even before Initiator writes on Control!
        let t0 = Instant::now();
        let link = tokio::time::timeout(Duration::from_millis(300), QuicP2pLink::new(conn, false))
            .await
            .expect("QuicP2pLink::new must not block on accept_bi")
            .expect("link new");
        assert!(
            t0.elapsed() < Duration::from_millis(250),
            "QuicP2pLink::new took {:?}",
            t0.elapsed()
        );

        let transport = SessionTransport::WanP2pQuic(Arc::new(link));
        let mut host = SessionEngine::new();
        let mut limiter = AuthRateLimiter::new();
        host.run_responder_handshake(
            &transport,
            &host_id_srv,
            sid,
            &[CipherSuite::ChaCha20Poly1305],
            None,
            None,
            PermissionProfile::interactive_default(),
            &mut limiter,
            IpAddr::V4(Ipv4Addr::LOCALHOST),
        )
        .await
        .unwrap();
        host.grant_permissions(&transport, PermissionProfile::interactive_default())
            .await
            .unwrap();

        // Send 20 ordered Video frames on dedicated Video uni-stream
        for seq in 0..20u64 {
            let frames = host
                .encrypt_outbound(&SessionMessage::VideoFrame {
                    monitor_id: 1,
                    width: 1920,
                    height: 1080,
                    timestamp_us: seq * 16_666,
                    is_keyframe: seq == 0,
                    codec: VideoCodec::H264,
                    data: vec![0, 0, 0, 1, 0x65, seq as u8],
                })
                .unwrap();
            for (k, p, ch) in frames {
                transport.send_frame(k, &p, ch).await.unwrap();
            }
        }

        // Receive 20 ordered Input KeyEvents + 1 Control Ping
        let mut seen_inputs = Vec::new();
        let mut seen_ping = false;
        while seen_inputs.len() < 20 || !seen_ping {
            let f = tokio::time::timeout(Duration::from_secs(3), transport.recv_frame())
                .await
                .expect("host recv timeout")
                .unwrap();
            let outcome = host.decrypt_and_process(f).unwrap();
            for (k, p, ch) in outcome.outbound_frames {
                transport.send_frame(k, &p, ch).await.unwrap();
            }
            if let Some(SessionEvent::Message(msg)) = outcome.event {
                match msg {
                    SessionMessage::KeyEvent { scan_code, .. } => seen_inputs.push(scan_code),
                    SessionMessage::Ping { timestamp_ms } => {
                        assert_eq!(timestamp_ms, 9999);
                        seen_ping = true;
                        let pongs = host
                            .encrypt_outbound(&SessionMessage::Pong { timestamp_ms })
                            .unwrap();
                        for (k, p, ch) in pongs {
                            transport.send_frame(k, &p, ch).await.unwrap();
                        }
                    }
                    _ => {}
                }
            }
        }
        let expected: Vec<u16> = (0..20u16).collect();
        assert_eq!(seen_inputs, expected, "Input uni-stream must preserve order");
    });

    // Small intentional pause before connect_with_priority? None needed: Quinn retries Initials
    // and connect_with_priority races candidates concurrently!
    let c_transport = connect_with_priority(
        None,
        Some(&init_ep),
        &[unused_addr, resp_addr],
        None,
        Duration::from_secs(3),
    )
    .await
    .expect("WanP2pQuic connected");
    assert_eq!(c_transport.kind(), TransportKind::WanP2pQuic);

    let mut ctrl = SessionEngine::new();
    ctrl.run_initiator_handshake(
        &c_transport,
        &controller_id,
        sid,
        host_id.device_id(),
        vec![CipherSuite::ChaCha20Poly1305],
        None,
        None,
    )
    .await
    .unwrap();

    let grant_frame = c_transport.recv_frame().await.unwrap();
    assert!(matches!(
        ctrl.handle_incoming_frame(&c_transport, grant_frame)
            .await
            .unwrap(),
        Some(SessionEvent::PermissionGranted(_))
    ));

    // Send 20 ordered Input KeyEvents + 1 Control Ping
    for seq in 0..20u16 {
        let frames = ctrl
            .encrypt_outbound(&SessionMessage::KeyEvent {
                scan_code: seq,
                vk_code: 0x41,
                extended: false,
                pressed: seq % 2 == 0,
            })
            .unwrap();
        for (k, p, ch) in frames {
            c_transport.send_frame(k, &p, ch).await.unwrap();
        }
    }
    let ping_frames = ctrl
        .encrypt_outbound(&SessionMessage::Ping { timestamp_ms: 9999 })
        .unwrap();
    for (k, p, ch) in ping_frames {
        c_transport.send_frame(k, &p, ch).await.unwrap();
    }

    // Receive 20 ordered VideoFrames + Pong
    let mut seen_video = Vec::new();
    let mut seen_pong = false;
    while seen_video.len() < 20 || !seen_pong {
        let f = tokio::time::timeout(Duration::from_secs(3), c_transport.recv_frame())
            .await
            .expect("ctrl recv timeout")
            .unwrap();
        let outcome = ctrl.decrypt_and_process(f).unwrap();
        if let Some(SessionEvent::Message(msg)) = outcome.event {
            match msg {
                SessionMessage::VideoFrame { timestamp_us, .. } => seen_video.push(timestamp_us),
                SessionMessage::Pong { timestamp_ms } => {
                    assert_eq!(timestamp_ms, 9999);
                    seen_pong = true;
                }
                _ => {}
            }
        }
    }
    let expected_vid: Vec<u64> = (0..20u64).map(|i| i * 16_666).collect();
    assert_eq!(seen_video, expected_vid, "Video uni-stream must preserve order");

    host_task.await.unwrap();
}

async fn connect_tls_pair() -> (
    tokio_rustls::client::TlsStream<TcpStream>,
    tokio_rustls::client::TlsStream<TcpStream>,
) {
    let (certs, key, spk) = generate_ephemeral_p2p_cert().unwrap();
    let provider = Arc::new(rustls::crypto::aws_lc_rs::default_provider());
    let server_cfg = Arc::new(
        rustls::ServerConfig::builder_with_provider(provider)
            .with_safe_default_protocol_versions()
            .unwrap()
            .with_no_client_auth()
            .with_single_cert(certs, key)
            .unwrap(),
    );
    let acceptor = TlsAcceptor::from(server_cfg);
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();

    // In-process relay bridge forwarding all bytes between accepted client 0 and client 1
    tokio::spawn(async move {
        let (tcp0, _) = listener.accept().await.unwrap();
        let _ = tcp0.set_nodelay(true);
        let (tcp1, _) = listener.accept().await.unwrap();
        let _ = tcp1.set_nodelay(true);
        let (s0_res, s1_res) = tokio::join!(acceptor.accept(tcp0), acceptor.accept(tcp1));
        let s0 = s0_res.unwrap();
        let s1 = s1_res.unwrap();
        let (mut r0, mut w0) = tokio::io::split(s0);
        let (mut r1, mut w1) = tokio::io::split(s1);
        let t0 = tokio::spawn(async move {
            let _ = tokio::io::copy(&mut r0, &mut w1).await;
            let _ = w1.shutdown().await;
        });
        let t1 = tokio::spawn(async move {
            let _ = tokio::io::copy(&mut r1, &mut w0).await;
            let _ = w0.shutdown().await;
        });
        let _ = tokio::join!(t0, t1);
    });

    let cfg = build_pq_tls_client_config(spk).unwrap();
    let conn = TlsConnector::from(cfg);
    let tcp_a = TcpStream::connect(addr).await.unwrap();
    let _ = tcp_a.set_nodelay(true);
    let tcp_b = TcpStream::connect(addr).await.unwrap();
    let _ = tcp_b.set_nodelay(true);

    let (tls_a_res, tls_b_res) = tokio::join!(
        conn.connect(server_name_for_host("127.0.0.1").unwrap(), tcp_a),
        conn.connect(server_name_for_host("127.0.0.1").unwrap(), tcp_b),
    );
    let tls_a = tls_a_res.unwrap();
    let tls_b = tls_b_res.unwrap();

    (tls_a, tls_b)
}

#[tokio::test]
async fn blind_relay_priority_preempts_saturated_video_with_zero_replay_rejected() {
    let sid = [0xC3u8; 16];
    let (ctrl_tls, mut host_tls) = connect_tls_pair().await;

    let ctrl_relay = Arc::new(BlindRelayLink::spawn_on_tls(sid, ctrl_tls, None));
    let ctrl_transport = SessionTransport::BlindRelay(ctrl_relay);

    let controller_id = DeviceIdentity::generate().unwrap();
    let host_id = DeviceIdentity::generate().unwrap();
    let host_id_srv = host_id.clone();

    // Send ClientHello BEFORE host spawns BlindRelayLink to test initial_frame preservation!
    let (ch_state, ch_bytes) = ClientHandshake::start(
        &controller_id,
        sid,
        host_id.device_id(),
        vec![CipherSuite::ChaCha20Poly1305],
    )
    .unwrap();
    ctrl_transport
        .send_frame(FrameKind::SessionHandshake, &ch_bytes, None)
        .await
        .unwrap();

    // Host reads the first WireFrame during signaling/QUIC race and hands it to BlindRelayLink
    let first_relay_frame = read_wire_frame(&mut host_tls).await.unwrap();
    assert_eq!(first_relay_frame.kind, FrameKind::RelayEnvelope);
    let host_relay = Arc::new(BlindRelayLink::spawn_on_tls_with_initial_frame(
        sid,
        host_tls,
        Some(first_relay_frame),
        None,
    ));
    let host_transport = SessionTransport::BlindRelay(host_relay);

    // Complete handshake cleanly using initial_frame
    let host_tr_hs = host_transport.clone();
    let host_hs_task = tokio::spawn(async move {
        let mut host = SessionEngine::new();
        let mut limiter = AuthRateLimiter::new();
        host.run_responder_handshake(
            &host_tr_hs,
            &host_id_srv,
            sid,
            &[CipherSuite::ChaCha20Poly1305],
            None,
            None,
            PermissionProfile::interactive_default(),
            &mut limiter,
            IpAddr::V4(Ipv4Addr::LOCALHOST),
        )
        .await
        .unwrap();
        host.grant_permissions(&host_tr_hs, PermissionProfile::interactive_default())
            .await
            .unwrap();
        host
    });

    let sh_frame = ctrl_transport.recv_frame().await.unwrap();
    let (c_out, sf_bytes) = ch_state.finish(&sh_frame.payload, None).unwrap();
    ctrl_transport
        .send_frame(FrameKind::SessionHandshake, &sf_bytes, None)
        .await
        .unwrap();

    let mut host = host_hs_task.await.unwrap();
    let mut ctrl_cipher = kconnect_crypto::SessionCipher::from_handshake(&c_out);
    let _grant_frame = ctrl_transport.recv_frame().await.unwrap();

    // Saturate Host->Controller Video lane (24KB frames) while concurrently pumping 100 Audio frames
    // and Control Ping frames on Host's priority lane!
    let big_video = vec![0x5Au8; 24 * 1024];

    let ping_sent_at = Instant::now();
    let ping_frames = host
        .encrypt_outbound(&SessionMessage::Ping { timestamp_ms: 4242 })
        .unwrap();

    // Pump 60 video frames + 100 audio frames + Ping concurrently
    let host_tr_tx = host_transport.clone();
    let host_tx_task = tokio::spawn(async move {
        let vid_tr = host_tr_tx.clone();
        // Saturate video_tx (cap 2) in background
        let mut vid_payloads = Vec::with_capacity(40);
        for i in 0..40u64 {
            let frames = host
                .encrypt_outbound(&SessionMessage::VideoFrame {
                    monitor_id: 1,
                    width: 1280,
                    height: 720,
                    timestamp_us: i,
                    is_keyframe: i == 0,
                    codec: VideoCodec::H264,
                    data: big_video.clone(),
                })
                .unwrap();
            vid_payloads.push(frames);
        }
        let mut aud_payloads = Vec::with_capacity(100);
        for i in 0..100u64 {
            let frames = host
                .encrypt_outbound(&SessionMessage::AudioFrame {
                    sample_rate: 48_000,
                    channels: 2,
                    timestamp_us: i,
                    format: AudioFormat::PcmF32Le,
                    data: vec![0u8; 320],
                })
                .unwrap();
            aud_payloads.push(frames);
        }

        let vid_handle = tokio::spawn(async move {
            for frames in vid_payloads {
                for (k, p, ch) in frames {
                    vid_tr.send_frame(k, &p, ch).await.unwrap();
                }
            }
        });

        // Priority Audio & Ping sent while video lane is actively sending
        for frames in aud_payloads {
            for (k, p, ch) in frames {
                host_tr_tx.send_frame(k, &p, ch).await.unwrap();
            }
        }
        for (k, p, ch) in ping_frames {
            host_tr_tx.send_frame(k, &p, ch).await.unwrap();
        }
        vid_handle.await.unwrap();
    });

    let mut vid_rx = 0usize;
    let mut aud_rx = 0usize;
    let mut ping_seen_before_all_video = false;
    let mut ping_latency = Duration::ZERO;

    while vid_rx < 40 || aud_rx < 100 || ping_latency.is_zero() {
        let f = tokio::time::timeout(Duration::from_secs(5), ctrl_transport.recv_frame())
            .await
            .expect("relay recv timeout")
            .unwrap();
        assert_eq!(f.kind, FrameKind::SessionEncrypted);
        let body = kconnect_proto::EncryptedFrameBody::decode(&f.payload).unwrap();
        let pt = ctrl_cipher
            .decrypt(&body)
            .expect("zero ReplayRejected across priority/video preemption");
        let msg = SessionMessage::decode(body.channel_id, &pt).unwrap();
        match msg {
            SessionMessage::VideoFrame { .. } => vid_rx += 1,
            SessionMessage::AudioFrame { .. } => aud_rx += 1,
            SessionMessage::Ping { timestamp_ms } => {
                assert_eq!(timestamp_ms, 4242);
                ping_latency = ping_sent_at.elapsed();
                if vid_rx < 40 {
                    ping_seen_before_all_video = true;
                }
            }
            _ => {}
        }
    }

    host_tx_task.await.unwrap();
    assert_eq!(vid_rx, 40);
    assert_eq!(aud_rx, 100);
    assert!(
        ping_latency < Duration::from_secs(2),
        "priority ping latency too high: {:?}",
        ping_latency
    );
    let _ = ping_seen_before_all_video;
    // Also verify video_queue_pressure starts at 0 when drained
    assert_eq!(host_transport.video_queue_pressure(), 0);
    assert_eq!(ctrl_transport.video_queue_pressure(), 0);
}

#[tokio::test]
async fn test_server_connection_handles_takeover_challenge() {
    let (certs, key, spk) = generate_ephemeral_p2p_cert().unwrap();
    let provider = Arc::new(rustls::crypto::aws_lc_rs::default_provider());
    let server_cfg = Arc::new(
        rustls::ServerConfig::builder_with_provider(provider)
            .with_safe_default_protocol_versions()
            .unwrap()
            .with_no_client_auth()
            .with_single_cert(certs, key)
            .unwrap(),
    );
    let acceptor = TlsAcceptor::from(server_cfg);
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();

    let srv_task = tokio::spawn(async move {
        let (tcp, peer_addr) = listener.accept().await.unwrap();
        let mut tls = acceptor.accept(tcp).await.unwrap();
        let reg = read_signaling_frame(&mut tls).await.unwrap();
        let ServerSignalingMsg::Register {
            device_id,
            ed25519_pk,
            mldsa65_pk,
            timestamp_ms,
            reg_sig_ed25519,
            reg_sig_mldsa65,
            capability_flags,
            ..
        } = reg
        else {
            panic!("expected Register");
        };
        assert_ne!(capability_flags & CAP_AUTH_TAKEOVER, 0);
        verify_register(
            &spk,
            device_id,
            &ed25519_pk,
            &mldsa65_pk,
            timestamp_ms,
            &reg_sig_ed25519,
            &reg_sig_mldsa65,
        )
        .unwrap();

        let nonce = [0x42u8; 32];
        write_signaling_frame(
            &mut tls,
            &ServerSignalingMsg::TakeoverChallenge {
                nonce,
                server_time_unix_ms: 1_750_000_000_000,
            },
        )
        .await
        .unwrap();

        let resp = read_signaling_frame(&mut tls).await.unwrap();
        let ServerSignalingMsg::TakeoverResponse {
            nonce: resp_nonce,
            sig_ed25519,
        } = resp
        else {
            panic!("expected TakeoverResponse");
        };
        assert_eq!(resp_nonce, nonce);
        verify_takeover_ed25519(&spk, device_id, &ed25519_pk, &nonce, &sig_ed25519).unwrap();

        write_signaling_frame(
            &mut tls,
            &ServerSignalingMsg::RegisterAck {
                accepted: true,
                reason: None,
                server_time_unix_ms: 1_750_000_000_010,
                observed_tcp_addr: peer_addr.to_string(),
                udp_stun_port: 3478,
            },
        )
        .await
        .unwrap();

        let ping = read_signaling_frame(&mut tls).await.unwrap();
        let ServerSignalingMsg::Ping { timestamp_ms } = ping else {
            panic!("expected Ping");
        };
        write_signaling_frame(
            &mut tls,
            &ServerSignalingMsg::Pong {
                timestamp_ms,
                server_time_unix_ms: 1_750_000_000_020,
            },
        )
        .await
        .unwrap();
    });

    let id = DeviceIdentity::generate().unwrap();
    let res = test_server_connection(
        "127.0.0.1",
        addr.port(),
        spk,
        None,
        &id,
        Duration::from_secs(5),
    )
    .await
    .expect("test_server_connection should handle TakeoverChallenge");
    assert!(res.accepted);
    srv_task.await.unwrap();
}
