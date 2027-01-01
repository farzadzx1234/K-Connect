//! Platform-agnostic client engine, PQ-TLS verifier, LAN discovery, P2P QUIC/Relay
//! transport, session mux, and productivity features for K-Connect.
//!
//! Strictly OS-agnostic: compiles cleanly on all platforms without Win32 or Tauri dependencies.

pub mod discovery;
pub mod error;
pub mod features;
pub mod session;
pub mod store;
pub mod stun;
pub mod tls;
pub mod traits;
pub mod transport;

pub use discovery::{
    LAN_DISCOVERY_PORT, LAN_PEER_TTL, LanDiscoveryService, LanPeerCache, LanPeerInfo,
    decode_and_verify_lan_beacon_frame, encode_lan_beacon_frame,
};
pub use error::CoreError;
pub use features::{
    chat::{ChatManager, ChatRecord},
    clipboard::{CLIPBOARD_ECHO_SUPPRESSION, ClipboardSync, MAX_CLIPBOARD_BYTES},
    file_transfer::{
        DEFAULT_CHUNK_SIZE, FileTransferManager, hash_file_blake3, list_confined_dir,
        list_dir_with_scope, list_logical_drives, resolve_confined_path, resolve_full_drive_path,
    },
    recording::{Mp4Recorder, split_annexb_nals},
    tunnel::{MAX_TUNNEL_QUEUE_BYTES, TcpTunnelManager},
    whiteboard::{BoardPoint, WhiteboardManager, WhiteboardStroke},
    wol::{WOL_MAGIC_PACKET_LEN, build_magic_packet, handle_relayed_wol, send_direct_wol},
};
pub use session::{DecryptedOutcome, SessionEngine, SessionEvent, SessionState, is_channel_permitted};
pub use store::{
    AddressBookEntry, AddressBookStore, AppSettings, SETTINGS_SCHEMA_VERSION, ServerProfile,
    ServerProfileStore, SettingsStore, UiLanguage, UiTemplate, UiTheme,
};
pub use stun::{probe_reflexive_addr, probe_reflexive_addr_with_retries, punch_udp_hole};
pub use tls::{
    PinnedServerCertVerifier, ServerTestResult, build_pq_tls_client_config, extract_spki_der,
    read_signaling_frame, read_wire_frame, server_name_for_host, test_server_connection,
    write_signaling_frame,
};
pub use traits::{
    AudioSink, AudioSource, ClipboardData, ClipboardProvider, DecodedBgraFrame, EncodedVideoFrame,
    InputInjector, PrivacyController, RawAudioChunk, RawBgraFrame, VideoCodec, VideoSource,
};
pub use transport::{
    BLIND_RELAY_PRIORITY_CAP, BLIND_RELAY_VIDEO_CAP, BlindRelayLink, LanDirectLink, QuicP2pLink,
    SessionTransport, TransportKind, build_p2p_quic_endpoint, connect_with_priority,
    generate_ephemeral_p2p_cert,
};

#[cfg(test)]
mod tests {
    use super::*;
    use base64::{Engine as _, engine::general_purpose::URL_SAFE_NO_PAD};
    use kconnect_crypto::{AuthRateLimiter, DeviceIdentity, MemoryKeyStore};
    use kconnect_proto::{CipherSuite, PermissionProfile, ServerMode, SessionMessage};
    use rustls::client::danger::ServerCertVerifier as _;
    use rustls::pki_types::{ServerName, UnixTime};
    use std::fs;
    use std::net::{IpAddr, Ipv4Addr, SocketAddr};
    use std::sync::Arc;
    use std::time::{Duration, Instant};
    use tokio::net::TcpListener;

    #[test]
    fn server_profile_store_empty_by_default_and_crud() {
        let ks = MemoryKeyStore::new();
        let mut store = ServerProfileStore::in_memory();
        assert!(store.list().is_empty());
        assert!(store.active().is_none());

        let spk = [0x33u8; 32];
        let spk_b64 = URL_SAFE_NO_PAD.encode(spk);
        let uri = format!(
            "kconnect://relay.example.invalid:7443?spk={spk_b64}&token=tok_abc&mode=private&name=My%20Server"
        );
        let added = store.add_from_invite_uri(&uri, &ks).expect("add uri");
        assert_eq!(added.name, "My Server");
        assert_eq!(added.host, "relay.example.invalid");
        assert_eq!(added.port, 7443);
        assert_eq!(added.mode, ServerMode::Private);
        assert!(added.has_token);
        assert_eq!(store.list().len(), 1);
        assert_eq!(store.active_id(), Some(added.id.as_str()));
        assert_eq!(
            store.load_token(&added.id, &ks).expect("load").unwrap().as_str(),
            "tok_abc"
        );

        let manual = store
            .add_manual(
                "Second".into(),
                "192.0.2.10".into(),
                7443,
                [0x44u8; 32],
                ServerMode::Open,
                None,
                &ks,
            )
            .expect("add manual");
        store.set_active(&manual.id).expect("set active");
        assert_eq!(store.active_id(), Some(manual.id.as_str()));
        store.update_rtt(&manual.id, 18).expect("update rtt");
        assert_eq!(store.get(&manual.id).unwrap().last_rtt_ms, Some(18));

        assert!(store.remove(&added.id, &ks).expect("remove"));
        assert!(store.load_token(&added.id, &ks).expect("tok gone").is_none());
        assert_eq!(store.list().len(), 1);
    }

    #[test]
    fn pinned_server_cert_verifier_checks_spk_and_schemes() {
        let (certs, _key, spk) = generate_ephemeral_p2p_cert().expect("gen cert");
        let cert = &certs[0];
        let spki = extract_spki_der(cert.as_ref()).expect("extract spki");
        assert_eq!(*blake3::hash(spki).as_bytes(), spk);

        let verifier = PinnedServerCertVerifier::new(spk);
        assert!(!verifier.supported_verify_schemes().is_empty());
        let server_name = ServerName::try_from("relay.example.invalid").unwrap();
        verifier
            .verify_server_cert(cert, &[], &server_name, &[], UnixTime::now())
            .expect("valid spk pin");

        // Wrong SPK pin rejected
        let wrong_verifier = PinnedServerCertVerifier::new([0xFFu8; 32]);
        assert!(
            wrong_verifier
                .verify_server_cert(cert, &[], &server_name, &[], UnixTime::now())
                .is_err()
        );
    }

    #[tokio::test]
    async fn pinned_verifier_rejects_bad_signature_in_real_tls_handshake() {
        let (certs, key, spk) = generate_ephemeral_p2p_cert().expect("gen cert");
        let provider = Arc::new(rustls::crypto::aws_lc_rs::default_provider());
        let server_cfg = Arc::new(
            rustls::ServerConfig::builder_with_provider(provider)
                .with_safe_default_protocol_versions()
                .unwrap()
                .with_no_client_auth()
                .with_single_cert(certs, key)
                .unwrap(),
        );
        let acceptor = tokio_rustls::TlsAcceptor::from(server_cfg);
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();

        tokio::spawn(async move {
            if let Ok((tcp, _)) = listener.accept().await {
                let _ = acceptor.accept(tcp).await;
            }
        });

        // Valid pin connects cleanly
        let good_cfg = build_pq_tls_client_config(spk).unwrap();
        let good_conn = tokio_rustls::TlsConnector::from(good_cfg);
        let tcp = tokio::net::TcpStream::connect(addr).await.unwrap();
        good_conn
            .connect(server_name_for_host("127.0.0.1").unwrap(), tcp)
            .await
            .expect("valid pinned TLS handshake");

        // Wrong pin fails TLS handshake
        let listener2 = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr2 = listener2.local_addr().unwrap();
        let (certs2, key2, _spk2) = generate_ephemeral_p2p_cert().expect("gen cert2");
        let srv2 = Arc::new(
            rustls::ServerConfig::builder_with_provider(Arc::new(
                rustls::crypto::aws_lc_rs::default_provider(),
            ))
            .with_safe_default_protocol_versions()
            .unwrap()
            .with_no_client_auth()
            .with_single_cert(certs2, key2)
            .unwrap(),
        );
        let acc2 = tokio_rustls::TlsAcceptor::from(srv2);
        tokio::spawn(async move {
            if let Ok((tcp, _)) = listener2.accept().await {
                let _ = acc2.accept(tcp).await;
            }
        });
        let bad_cfg = build_pq_tls_client_config([0xAA; 32]).unwrap();
        let bad_conn = tokio_rustls::TlsConnector::from(bad_cfg);
        let tcp2 = tokio::net::TcpStream::connect(addr2).await.unwrap();
        assert!(
            bad_conn
                .connect(server_name_for_host("127.0.0.1").unwrap(), tcp2)
                .await
                .is_err()
        );
    }

    #[test]
    fn file_transfer_chunk_resume_and_path_traversal_rejection() {
        let base = std::env::temp_dir().join(format!("kconnect_ft_test_{}", std::process::id()));
        let src_dir = base.join("src");
        let dst_dir = base.join("dst");
        let _ = fs::remove_dir_all(&base);
        fs::create_dir_all(&src_dir).unwrap();
        fs::create_dir_all(&dst_dir).unwrap();

        let payload: Vec<u8> = (0..20_000u32).map(|i| (i % 251) as u8).collect();
        fs::write(src_dir.join("sample.bin"), &payload).unwrap();

        // Path traversal & reserved Windows device names rejected
        assert!(resolve_confined_path(&dst_dir, "../escape.bin", false).is_err());
        assert!(resolve_confined_path(&dst_dir, "CON.txt", false).is_err());
        assert!(resolve_confined_path(&dst_dir, "sub/file.txt:ads", false).is_err());

        let mut sender = FileTransferManager::new(&src_dir);
        let mut receiver = FileTransferManager::new(&dst_dir);

        let offer = sender.create_offer(42, "sample.bin", 4096).expect("offer");
        let SessionMessage::FileOffer {
            transfer_id,
            remote_path,
            size,
            blake3_full,
            ..
        } = offer
        else {
            panic!("expected FileOffer");
        };

        // Recover a crash between the last write and rename, including corrupt data.
        let part = dst_dir.join("sample.bin.part");
        fs::write(&part, &payload).unwrap();
        assert!(matches!(
            receiver.accept_offer(43, &remote_path, size, blake3_full).unwrap(),
            SessionMessage::FileAck {
                next_offset, complete: true, verified_ok: true, ..
            } if next_offset == size
        ));
        assert_eq!(fs::read(dst_dir.join("sample.bin")).unwrap(), payload);
        assert!(!part.exists());
        fs::remove_file(dst_dir.join("sample.bin")).unwrap();
        fs::write(&part, vec![0; payload.len()]).unwrap();
        assert!(matches!(
            receiver.accept_offer(44, &remote_path, size, blake3_full).unwrap(),
            SessionMessage::FileAck { complete: true, verified_ok: false, .. }
        ));
        assert!(!part.exists() && !dst_dir.join("sample.bin").exists());

        // Simulate partial first chunk written to .part before resume
        let resume_req = receiver
            .accept_offer(transfer_id, &remote_path, size, blake3_full)
            .expect("accept offer");
        let SessionMessage::FileResumeReq { start_offset, .. } = resume_req else {
            panic!("expected FileResumeReq");
        };
        assert_eq!(start_offset, 0);

        // Send 2 chunks then re-accept to test resume from offset 8192
        for _ in 0..2 {
            let chunk = sender.read_next_chunk(transfer_id).unwrap().unwrap();
            let SessionMessage::FileChunk {
                offset,
                blake3_chunk,
                data,
                ..
            } = chunk
            else {
                panic!();
            };
            let ack = receiver
                .handle_chunk(transfer_id, offset, blake3_chunk, &data)
                .unwrap();
            assert!(matches!(
                ack,
                SessionMessage::FileAck {
                    complete: false,
                    verified_ok: true,
                    ..
                }
            ));
        }

        // Simulate disconnect & resume on receiver
        let mut receiver_resumed = FileTransferManager::new(&dst_dir);
        let resume_req2 = receiver_resumed
            .accept_offer(transfer_id, &remote_path, size, blake3_full)
            .unwrap();
        let SessionMessage::FileResumeReq { start_offset, .. } = resume_req2 else {
            panic!();
        };
        assert_eq!(start_offset, 8192);
        sender.handle_resume_req(transfer_id, start_offset).unwrap();

        let mut completed = false;
        while let Some(chunk) = sender.read_next_chunk(transfer_id).unwrap() {
            let SessionMessage::FileChunk {
                offset,
                blake3_chunk,
                data,
                ..
            } = chunk
            else {
                panic!();
            };
            let ack = receiver_resumed
                .handle_chunk(transfer_id, offset, blake3_chunk, &data)
                .unwrap();
            if let SessionMessage::FileAck {
                complete: true,
                verified_ok,
                ..
            } = ack
            {
                assert!(verified_ok);
                completed = true;
            }
        }
        assert!(completed);
        assert_eq!(fs::read(dst_dir.join("sample.bin")).unwrap(), payload);
        assert!(!dst_dir.join("sample.bin.part").exists());

        let _ = fs::remove_dir_all(&base);
    }

    #[test]
    fn full_drive_scope_blocks_when_disabled_and_allows_verified_drive_transfers_when_enabled() {
        let base = std::env::temp_dir().join(format!("kconnect_full_drive_test_{}", std::process::id()));
        let share_dir = base.join("share");
        let drive_src_dir = base.join("drive_src");
        let drive_dst_dir = base.join("drive_dst");
        let _ = fs::remove_dir_all(&base);
        fs::create_dir_all(&share_dir).unwrap();
        fs::create_dir_all(&drive_src_dir).unwrap();
        fs::create_dir_all(&drive_dst_dir).unwrap();

        let src_file = drive_src_dir.join("payload.bin");
        let dst_file = drive_dst_dir.join("received.bin");
        let payload: Vec<u8> = (0..18_000u32).map(|i| ((i * 7) % 251) as u8).collect();
        fs::write(&src_file, &payload).unwrap();

        let src_str = src_file.to_string_lossy().into_owned();
        let dst_str = dst_file.to_string_lossy().into_owned();
        let dir_str = drive_src_dir.to_string_lossy().into_owned();

        // 1. When allow_full_drives == false, "__drives__" and absolute drive paths are strictly blocked
        let blocked_drives = list_dir_with_scope(&share_dir, kconnect_proto::DRIVES_ROOT_PATH, false);
        assert!(matches!(
            blocked_drives,
            SessionMessage::DirListResp { error: Some(_), entries, .. } if entries.is_empty()
        ));
        let blocked_abs = list_dir_with_scope(&share_dir, &dir_str, false);
        assert!(matches!(
            blocked_abs,
            SessionMessage::DirListResp { error: Some(_), entries, .. } if entries.is_empty()
        ));

        let mut sender = FileTransferManager::new(&share_dir);
        let mut receiver = FileTransferManager::new(&share_dir);
        assert!(matches!(
            sender.create_offer_with_scope(1, &src_str, 4096, false),
            Err(CoreError::PermissionDenied(_))
        ));
        assert!(matches!(
            receiver.accept_offer_with_scope(1, &dst_str, payload.len() as u64, [0u8; 32], false),
            Err(CoreError::PermissionDenied(_))
        ));

        // 2. When allow_full_drives == true, logical drives and validated user drive paths work with BLAKE3
        #[cfg(windows)]
        {
            let drives_resp = list_dir_with_scope(&share_dir, kconnect_proto::DRIVES_ROOT_PATH, true);
            let SessionMessage::DirListResp { entries, error, .. } = drives_resp else {
                panic!("expected DirListResp");
            };
            assert!(error.is_none());
            assert!(!entries.is_empty());
            assert!(entries.iter().any(|e| e.is_dir && e.name.ends_with(":\\")));

            let listed = list_dir_with_scope(&share_dir, &dir_str, true);
            let SessionMessage::DirListResp { entries: dir_entries, error: dir_err, .. } = listed else {
                panic!("expected DirListResp");
            };
            assert!(dir_err.is_none());
            assert!(dir_entries.iter().any(|e| e.name == "payload.bin"));

            // Protected system writes & device/null paths are ALWAYS blocked even when full_drive_access == true
            assert!(resolve_full_drive_path("C:\\Windows\\System32\\evil.dll", true).is_err());
            assert!(resolve_full_drive_path("D:\\pagefile.sys", true).is_err());
            assert!(resolve_full_drive_path("\\\\.\\PhysicalDrive0", false).is_err());
            assert!(resolve_full_drive_path("C:\\Users\\bad\0.txt", false).is_err());
            assert!(resolve_full_drive_path("C:\\Users\\CON.txt", true).is_err());
            assert!(
                receiver
                    .accept_offer_with_scope(99, "C:\\Windows\\System32\\evil.dll", 10, [0u8; 32], true)
                    .is_err()
            );

            // End-to-end BLAKE3 transfer across full-drive paths
            let offer = sender
                .create_offer_with_scope(77, &src_str, 4096, true)
                .expect("full-drive offer");
            let SessionMessage::FileOffer {
                transfer_id,
                size,
                blake3_full,
                ..
            } = offer
            else {
                panic!("expected FileOffer");
            };
            let resume = receiver
                .accept_offer_with_scope(transfer_id, &dst_str, size, blake3_full, true)
                .expect("accept full-drive offer");
            assert!(matches!(resume, SessionMessage::FileResumeReq { start_offset: 0, .. }));

            let mut done = false;
            while let Some(chunk) = sender.read_next_chunk(transfer_id).unwrap() {
                let SessionMessage::FileChunk {
                    offset,
                    blake3_chunk,
                    data,
                    ..
                } = chunk
                else {
                    panic!();
                };
                let ack = receiver
                    .handle_chunk(transfer_id, offset, blake3_chunk, &data)
                    .unwrap();
                if let SessionMessage::FileAck {
                    complete: true,
                    verified_ok,
                    ..
                } = ack
                {
                    assert!(verified_ok);
                    done = true;
                }
            }
            assert!(done);
            assert_eq!(fs::read(&dst_file).unwrap(), payload);
        }

        let _ = fs::remove_dir_all(&base);
    }

    #[test]
    fn clipboard_anti_echo_and_16mib_cap() {
        let mut sync = ClipboardSync::new();
        let t0 = Instant::now();

        let inbound = SessionMessage::ClipboardText("remote hello".into());
        let data = sync.accept_inbound_at(&inbound, t0).expect("accept inbound");
        assert_eq!(data, ClipboardData::Text("remote hello".into()));

        // Within 1.5s: suppressed as echo
        assert!(
            sync.prepare_outbound_at(ClipboardData::Text("remote hello".into()), t0 + Duration::from_millis(500))
                .unwrap()
                .is_none()
        );

        // Distinct local text goes out immediately
        let out = sync
            .prepare_outbound_at(ClipboardData::Text("local update".into()), t0 + Duration::from_millis(600))
            .unwrap()
            .expect("outbound");
        assert_eq!(out, SessionMessage::ClipboardText("local update".into()));

        // >16 MiB rejected
        let huge = ClipboardData::Text("x".repeat(MAX_CLIPBOARD_BYTES + 1));
        assert!(sync.prepare_outbound_at(huge, t0).is_err());
    }

    #[tokio::test]
    async fn ssrf_tunnel_block_enforced() {
        let mgr = TcpTunnelManager::new(false);
        assert!(mgr.validate_and_resolve("127.0.0.1", 80).await.is_err());
        assert!(mgr.validate_and_resolve("169.254.169.254", 80).await.is_err());
        assert!(mgr.validate_and_resolve("localhost", 8080).await.is_err());
        assert!(mgr.validate_and_resolve("::1", 22).await.is_err());
        assert!(mgr.validate_and_resolve("192.168.1.50", 443).await.is_err());
    }

    #[test]
    fn wol_magic_packet_format_and_lan_beacon_roundtrip() {
        let mac = [0x00, 0x11, 0x22, 0x33, 0x44, 0x55];
        let pkt = build_magic_packet(mac);
        assert_eq!(pkt.len(), 102);
        assert_eq!(&pkt[..6], &[0xFF; 6]);
        for chunk in pkt[6..].as_chunks::<6>().0 {
            assert_eq!(chunk, &mac);
        }

        let id = DeviceIdentity::generate().unwrap();
        let mut frame = encode_lan_beacon_frame(&id, "Studio Box", 7444, 0x07).unwrap();
        let src = SocketAddr::new(IpAddr::V4(Ipv4Addr::new(192, 168, 1, 25)), 7444);
        let peer = decode_and_verify_lan_beacon_frame(&frame, src).unwrap();
        assert_eq!(peer.device_id, id.device_id());
        assert_eq!(peer.identity_fp, id.identity_fp());
        assert_eq!(peer.display_name, "Studio Box");
        assert_eq!(peer.addr, SocketAddr::new(src.ip(), 7444));

        // Tamper payload -> rejected
        let last = frame.len() - 1;
        frame[last] ^= 0xFF;
        assert!(decode_and_verify_lan_beacon_frame(&frame, src).is_err());
    }

    #[tokio::test]
    async fn session_engine_tofu_block_on_key_change() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let client_id = DeviceIdentity::generate().unwrap();
        let host_id = DeviceIdentity::generate().unwrap();
        let wrong_expected_fp = [0x99u8; 32];
        let sid = [0x55u8; 16];

        let host_id_srv = host_id.clone();
        let srv = tokio::spawn(async move {
            let (tcp, peer_addr) = listener.accept().await.unwrap();
            let transport =
                SessionTransport::LanDirect(Arc::new(LanDirectLink::from_tcp(tcp).unwrap()));
            let mut host_engine = SessionEngine::new();
            let mut limiter = AuthRateLimiter::new();
            let _ = host_engine
                .run_responder_handshake(
                    &transport,
                    &host_id_srv,
                    sid,
                    &[CipherSuite::ChaCha20Poly1305],
                    None,
                    None,
                    PermissionProfile::interactive_default(),
                    &mut limiter,
                    peer_addr.ip(),
                )
                .await;
        });

        let c_link = LanDirectLink::connect(addr, Duration::from_secs(2))
            .await
            .unwrap();
        let c_transport = SessionTransport::LanDirect(Arc::new(c_link));
        let mut client_engine = SessionEngine::new();
        let evs = client_engine
            .run_initiator_handshake(
                &c_transport,
                &client_id,
                sid,
                host_id.device_id(),
                vec![CipherSuite::ChaCha20Poly1305],
                Some(wrong_expected_fp),
                None,
            )
            .await
            .unwrap();
        assert_eq!(client_engine.state(), SessionState::TofuBlocked);
        assert!(matches!(
            evs[0],
            SessionEvent::TofuKeyChangedAlert { .. }
        ));
        drop(c_transport);
        let _ = srv.await;
    }

    #[tokio::test]
    async fn initiator_tofu_override_sends_finish_and_completes_grant() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let client_id = DeviceIdentity::generate().unwrap();
        let host_id = DeviceIdentity::generate().unwrap();
        let wrong_expected_fp = [0x88u8; 32];
        let sid = [0x56u8; 16];

        let host_id_srv = host_id.clone();
        let srv = tokio::spawn(async move {
            let (tcp, peer_addr) = listener.accept().await.unwrap();
            let transport =
                SessionTransport::LanDirect(Arc::new(LanDirectLink::from_tcp(tcp).unwrap()));
            let mut host_engine = SessionEngine::new();
            let mut limiter = AuthRateLimiter::new();
            let evs = host_engine
                .run_responder_handshake(
                    &transport,
                    &host_id_srv,
                    sid,
                    &[CipherSuite::Aes256Gcm],
                    None,
                    None,
                    PermissionProfile::interactive_default(),
                    &mut limiter,
                    peer_addr.ip(),
                )
                .await
                .expect("responder finishes once initiator overrides TOFU");
            assert_eq!(host_engine.cipher_suite(), Some(CipherSuite::Aes256Gcm));
            assert!(matches!(evs[0], SessionEvent::HandshakeComplete { .. }));
            host_engine
                .grant_permissions(&transport, PermissionProfile::interactive_default())
                .await
                .expect("grant permissions");
        });

        let c_link = LanDirectLink::connect(addr, Duration::from_secs(2))
            .await
            .unwrap();
        let c_transport = SessionTransport::LanDirect(Arc::new(c_link));
        let mut client_engine = SessionEngine::new();
        let evs = client_engine
            .run_initiator_handshake(
                &c_transport,
                &client_id,
                sid,
                host_id.device_id(),
                vec![CipherSuite::Aes256Gcm],
                Some(wrong_expected_fp),
                None,
            )
            .await
            .unwrap();
        assert_eq!(client_engine.state(), SessionState::TofuBlocked);
        assert_eq!(client_engine.cipher_suite(), Some(CipherSuite::Aes256Gcm));
        assert!(matches!(evs[0], SessionEvent::TofuKeyChangedAlert { .. }));

        // User confirms key change -> sends buffered SessionFinish and enters AwaitingPermission
        client_engine
            .override_tofu_block_and_send_finish(&c_transport)
            .await
            .expect("override tofu and send finish");
        assert_eq!(client_engine.state(), SessionState::AwaitingPermission);

        // Receive PermissionGrant from responder without timeout
        let grant_frame = tokio::time::timeout(Duration::from_secs(2), c_transport.recv_frame())
            .await
            .expect("no timeout waiting for grant")
            .unwrap();
        let grant_ev = client_engine
            .handle_incoming_frame(&c_transport, grant_frame)
            .await
            .unwrap();
        assert!(matches!(grant_ev, Some(SessionEvent::PermissionGranted(_))));
        assert_eq!(client_engine.state(), SessionState::Active);

        srv.await.unwrap();
    }

    #[tokio::test]
    async fn responder_tofu_blocks_unattended_grant_until_approved() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let client_id = DeviceIdentity::generate().unwrap();
        let host_id = DeviceIdentity::generate().unwrap();
        let verifier = kconnect_crypto::UnattendedVerifier::from_password("TestSecret#99").unwrap();
        let wrong_caller_fp = [0x77u8; 32];
        let sid = [0x57u8; 16];

        let host_id_srv = host_id.clone();
        let srv = tokio::spawn(async move {
            let (tcp, peer_addr) = listener.accept().await.unwrap();
            let transport =
                SessionTransport::LanDirect(Arc::new(LanDirectLink::from_tcp(tcp).unwrap()));
            let mut host_engine = SessionEngine::new();
            let mut limiter = AuthRateLimiter::new();
            let evs = host_engine
                .run_responder_handshake_with_lookup(
                    &transport,
                    &host_id_srv,
                    sid,
                    &[CipherSuite::ChaCha20Poly1305],
                    |_| Some(wrong_caller_fp),
                    Some(&verifier),
                    PermissionProfile::interactive_default(),
                    &mut limiter,
                    peer_addr.ip(),
                )
                .await
                .unwrap();

            // MUST hard-block in TofuBlocked and NOT send PermissionGrant even though unattended was enabled!
            assert_eq!(host_engine.state(), SessionState::TofuBlocked);
            assert!(host_engine.granted_permissions().is_none());
            assert!(matches!(evs[0], SessionEvent::TofuKeyChangedAlert { .. }));
            assert_eq!(evs.len(), 1);
            assert!(host_engine.grant_permissions(&transport, PermissionProfile::interactive_default()).await.is_err());

            // Explicit user approval unblocks, then host can grant
            host_engine.override_tofu_block_ready().unwrap();
            assert_eq!(host_engine.state(), SessionState::AwaitingPermission);
            host_engine
                .grant_permissions(&transport, PermissionProfile::interactive_default())
                .await
                .unwrap();
        });

        let c_link = LanDirectLink::connect(addr, Duration::from_secs(2))
            .await
            .unwrap();
        let c_transport = SessionTransport::LanDirect(Arc::new(c_link));
        let mut client_engine = SessionEngine::new();
        client_engine
            .run_initiator_handshake(
                &c_transport,
                &client_id,
                sid,
                host_id.device_id(),
                vec![CipherSuite::ChaCha20Poly1305],
                None,
                Some("TestSecret#99"),
            )
            .await
            .unwrap();

        let grant_frame = c_transport.recv_frame().await.unwrap();
        let grant_ev = client_engine
            .handle_incoming_frame(&c_transport, grant_frame)
            .await
            .unwrap();
        assert!(matches!(grant_ev, Some(SessionEvent::PermissionGranted(_))));
        srv.await.unwrap();
    }

    #[tokio::test]
    async fn session_engine_live_rekey_roundtrip() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let client_id = DeviceIdentity::generate().unwrap();
        let host_id = DeviceIdentity::generate().unwrap();
        let sid = [0x58u8; 16];

        let host_id_srv = host_id.clone();
        let srv = tokio::spawn(async move {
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
                PermissionProfile::interactive_default(),
                &mut limiter,
                peer_addr.ip(),
            )
            .await
            .unwrap();
            host.grant_permissions(&transport, PermissionProfile::interactive_default())
                .await
                .unwrap();

            // 1. Receive RekeyNotice -> switches host to epoch 1 and sends RekeyAck { epoch: 1 }
            let f_notice = transport.recv_frame().await.unwrap();
            let ev_notice = host.handle_incoming_frame(&transport, f_notice).await.unwrap();
            assert!(matches!(ev_notice, Some(SessionEvent::RekeyCompleted { epoch: 1 })));

            // 2. Receive epoch 1 ChatMessage from initiator
            let f_chat = transport.recv_frame().await.unwrap();
            let ev_chat = host.handle_incoming_frame(&transport, f_chat).await.unwrap();
            assert!(matches!(
                ev_chat,
                Some(SessionEvent::Message(SessionMessage::ChatMessage { ref text, .. })) if text == "hello-epoch-1"
            ));

            // 3. Send epoch 1 reply back to initiator
            host.send_message(
                &transport,
                &SessionMessage::ChatMessage {
                    id: 2,
                    timestamp_ms: 200,
                    sender_name: "Host".into(),
                    text: "reply-epoch-1".into(),
                },
            )
            .await
            .unwrap();
        });

        let c_link = LanDirectLink::connect(addr, Duration::from_secs(2))
            .await
            .unwrap();
        let c_transport = SessionTransport::LanDirect(Arc::new(c_link));
        let mut client = SessionEngine::new();
        client
            .run_initiator_handshake(
                &c_transport,
                &client_id,
                sid,
                host_id.device_id(),
                vec![CipherSuite::ChaCha20Poly1305],
                None,
                None,
            )
            .await
            .unwrap();

        let grant_frame = c_transport.recv_frame().await.unwrap();
        let grant_ev = client
            .handle_incoming_frame(&c_transport, grant_frame)
            .await
            .unwrap();
        assert!(matches!(grant_ev, Some(SessionEvent::PermissionGranted(_))));

        // Arm rekey and call send_message -> sends RekeyNotice(1), switches TX to epoch 1, sends ChatMessage at epoch 1
        client.force_rekey_for_test();
        client
            .send_message(
                &c_transport,
                &SessionMessage::ChatMessage {
                    id: 1,
                    timestamp_ms: 100,
                    sender_name: "Client".into(),
                    text: "hello-epoch-1".into(),
                },
            )
            .await
            .unwrap();

        // Receive RekeyAck { epoch: 1 } from responder
        let f_ack = c_transport.recv_frame().await.unwrap();
        let ev_ack = client.handle_incoming_frame(&c_transport, f_ack).await.unwrap();
        assert!(matches!(ev_ack, Some(SessionEvent::RekeyCompleted { epoch: 1 })));

        // Receive bidirectional epoch 1 ChatMessage from responder
        let f_reply = c_transport.recv_frame().await.unwrap();
        let ev_reply = client.handle_incoming_frame(&c_transport, f_reply).await.unwrap();
        assert!(matches!(
            ev_reply,
            Some(SessionEvent::Message(SessionMessage::ChatMessage { ref text, .. })) if text == "reply-epoch-1"
        ));

        srv.await.unwrap();
    }
}
