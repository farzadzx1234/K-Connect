//! Platform-agnostic binary wire framing, signaling messages, invite URI codec,
//! multiplexed session channels, and safety validators for K-Connect.

pub mod codec;
pub mod error;
pub mod frame;
pub mod invite;
pub mod safety;
pub mod session;
pub mod signaling;
pub mod types;

pub use error::ProtoError;
pub use frame::{
    EncryptedFrameBody, FRAME_HEADER_LEN, FRAME_MAGIC, FRAME_VERSION, FrameKind,
    MAX_DATA_FRAME_BYTES, MAX_HANDSHAKE_FRAME_BYTES, MAX_SIGNALING_FRAME_BYTES, RelayEnvelope,
    WireFrame, decode_frame, encode_frame, parse_header,
};
pub use invite::{DEFAULT_SERVER_PORT, InviteUri, MAX_INVITE_URI_LEN, ServerMode};
pub use safety::{
    DRIVES_ROOT_PATH, is_blocked_tunnel_target, is_drive_or_absolute_path,
    is_protected_system_write_path, validate_confined_dir_path, validate_confined_relative_path,
    validate_full_drive_path,
};
pub use session::SessionMessage;
pub use signaling::{
    CAP_AUTH_TAKEOVER, LanDiscoveryBeacon, ServerSignalingMsg, UdpProbeReq, UdpProbeResp,
    register_signing_payload, takeover_signing_payload,
};
pub use types::{
    AudioFormat, ChannelId, CipherSuite, DeviceId, DirEntry, MonitorInfo, MouseBtn,
    PermissionProfile, VideoCodec,
};

#[cfg(test)]
mod tests {
    use super::*;
    use base64::{Engine as _, engine::general_purpose::URL_SAFE_NO_PAD};
    use core::net::{IpAddr, Ipv4Addr, SocketAddr};

    #[test]
    fn frame_roundtrip_and_bounds() {
        let payload = b"hello-signaling".to_vec();
        let encoded = encode_frame(FrameKind::ServerSignaling, &payload).expect("encode");
        let (frame, consumed) = decode_frame(&encoded).expect("decode");
        assert_eq!(consumed, encoded.len());
        assert_eq!(frame.kind, FrameKind::ServerSignaling);
        assert_eq!(frame.payload, payload);

        // Incomplete header & payload
        assert!(matches!(
            decode_frame(&encoded[..4]),
            Err(ProtoError::Incomplete { needed: 8 })
        ));
        assert!(matches!(
            decode_frame(&encoded[..encoded.len() - 1]),
            Err(ProtoError::Incomplete { .. })
        ));

        // Bad magic
        let mut bad_magic = encoded.clone();
        bad_magic[0] = b'X';
        assert_eq!(decode_frame(&bad_magic), Err(ProtoError::InvalidMagic));

        // Bad version
        let mut bad_ver = encoded.clone();
        bad_ver[2] = 0x02;
        assert_eq!(
            decode_frame(&bad_ver),
            Err(ProtoError::UnsupportedVersion(0x02))
        );

        // Unknown kind
        let mut bad_kind = encoded.clone();
        bad_kind[3] = 0xFE;
        assert_eq!(
            decode_frame(&bad_kind),
            Err(ProtoError::UnknownFrameKind(0xFE))
        );

        // Oversized header check BEFORE allocation (doesn't need huge buffer)
        let mut huge_sig = [0u8; FRAME_HEADER_LEN];
        huge_sig[0..2].copy_from_slice(&FRAME_MAGIC);
        huge_sig[2] = FRAME_VERSION;
        huge_sig[3] = FrameKind::ServerSignaling.as_u8();
        huge_sig[4..8].copy_from_slice(&((MAX_SIGNALING_FRAME_BYTES as u32) + 1).to_be_bytes());
        assert!(matches!(
            parse_header(&huge_sig),
            Err(ProtoError::FrameTooLarge { .. })
        ));

        let mut huge_hs = huge_sig;
        huge_hs[3] = FrameKind::SessionHandshake.as_u8();
        huge_hs[4..8].copy_from_slice(&((MAX_HANDSHAKE_FRAME_BYTES as u32) + 1).to_be_bytes());
        assert!(matches!(
            parse_header(&huge_hs),
            Err(ProtoError::FrameTooLarge { .. })
        ));

        let mut huge_data = huge_sig;
        huge_data[3] = FrameKind::SessionEncrypted.as_u8();
        huge_data[4..8].copy_from_slice(&((MAX_DATA_FRAME_BYTES as u32) + 1).to_be_bytes());
        assert!(matches!(
            parse_header(&huge_data),
            Err(ProtoError::FrameTooLarge { .. })
        ));
    }

    #[test]
    fn relay_and_encrypted_envelope_roundtrip() {
        let relay = RelayEnvelope {
            session_id: [0xAB; 16],
            opaque_ciphertext: vec![1, 2, 3, 4, 5],
        };
        let enc = relay.encode().expect("encode relay");
        assert_eq!(RelayEnvelope::decode(&enc).expect("decode relay"), relay);

        let body = EncryptedFrameBody {
            epoch: 3,
            counter: 42,
            channel_id: ChannelId::Video,
            ciphertext_and_tag: vec![0x99; 32],
        };
        let body_enc = body.encode().expect("encode body");
        assert_eq!(
            EncryptedFrameBody::decode(&body_enc).expect("decode body"),
            body
        );

        let too_short = EncryptedFrameBody {
            epoch: 0,
            counter: 0,
            channel_id: ChannelId::Control,
            ciphertext_and_tag: vec![1; 15],
        };
        assert!(too_short.encode().is_err());
    }

    #[test]
    fn invite_uri_parse_format_and_rejections() {
        let spk = [0x42u8; 32];
        let spk_b64 = URL_SAFE_NO_PAD.encode(spk);

        let uri = format!(
            "kconnect://relay.example.invalid:7443?spk={spk_b64}&token=secret123&mode=private&name=Office%20Relay"
        );
        let parsed = InviteUri::parse(&uri).expect("parse private uri");
        assert_eq!(parsed.host, "relay.example.invalid");
        assert_eq!(parsed.port, 7443);
        assert_eq!(parsed.spk, spk);
        assert_eq!(parsed.token.as_deref(), Some("secret123"));
        assert_eq!(parsed.mode, ServerMode::Private);
        assert_eq!(parsed.name.as_deref(), Some("Office Relay"));

        let roundtrip = parsed.to_uri_string().expect("format");
        let reparsed = InviteUri::parse(&roundtrip).expect("reparse");
        assert_eq!(parsed, reparsed);

        // IPv6 + default port + open mode
        let v6_uri = format!("kconnect://[2001:db8::1]?spk={spk_b64}&mode=open");
        let v6_parsed = InviteUri::parse(&v6_uri).expect("parse ipv6");
        assert_eq!(v6_parsed.host, "2001:db8::1");
        assert_eq!(v6_parsed.port, DEFAULT_SERVER_PORT);
        assert_eq!(v6_parsed.mode, ServerMode::Open);
        assert_eq!(
            InviteUri::parse(&v6_parsed.to_uri_string().expect("fmt v6")).expect("reparse v6"),
            v6_parsed
        );

        // Reject port 0
        assert!(InviteUri::parse(&format!("kconnect://host:0?spk={spk_b64}")).is_err());
        // Reject missing spk
        assert!(InviteUri::parse("kconnect://host:7443?mode=open").is_err());
        // Reject short spk
        let short_spk = URL_SAFE_NO_PAD.encode([1u8; 31]);
        assert!(InviteUri::parse(&format!("kconnect://host:7443?spk={short_spk}")).is_err());
        // Reject oversized URI > 2048
        let long_name = "a".repeat(2040);
        assert!(
            InviteUri::parse(&format!(
                "kconnect://host:7443?spk={spk_b64}&name={long_name}"
            ))
            .is_err()
        );
        // Reject wrong scheme & userinfo
        assert!(InviteUri::parse(&format!("https://host:7443?spk={spk_b64}")).is_err());
        assert!(InviteUri::parse(&format!("kconnect://user@host:7443?spk={spk_b64}")).is_err());
    }

    #[test]
    fn signaling_and_session_messages_roundtrip() {
        let dev = DeviceId::from_display_str("123 456 789").expect("dev id");
        assert_eq!(dev.formatted(), "123 456 789");

        let reg = ServerSignalingMsg::Register {
            protocol_version: 1,
            access_token: "tok".into(),
            device_id: dev,
            ed25519_pk: [1u8; 32],
            mldsa65_pk: vec![2u8; 1952],
            timestamp_ms: 1_700_000_000_000,
            reg_sig_ed25519: [3u8; 64],
            reg_sig_mldsa65: vec![4u8; 3309],
            capability_flags: 0x0F,
        };
        assert_eq!(
            ServerSignalingMsg::decode(&reg.encode().expect("enc")).expect("dec"),
            reg
        );

        let challenge = ServerSignalingMsg::TakeoverChallenge {
            nonce: [0xAB; 32],
            server_time_unix_ms: 1_700_000_000_999,
        };
        assert_eq!(
            ServerSignalingMsg::decode(&challenge.encode().expect("enc ch")).expect("dec ch"),
            challenge
        );

        let response = ServerSignalingMsg::TakeoverResponse {
            nonce: [0xAB; 32],
            sig_ed25519: [0xCD; 64],
        };
        assert_eq!(
            ServerSignalingMsg::decode(&response.encode().expect("enc resp")).expect("dec resp"),
            response
        );

        let tp = takeover_signing_payload(&[0x11; 32], dev, &[0xAB; 32]);
        assert_eq!(tp.len(), 20 + 32 + 4 + 32);
        assert!(tp.starts_with(b"kconnect-takeover-v1"));
        assert_eq!(CAP_AUTH_TAKEOVER, 1 << 7);

        let probe_req = UdpProbeReq::new([5u8; 16], [6u8; 16]);
        assert_eq!(
            UdpProbeReq::decode(&probe_req.encode()).expect("probe req"),
            probe_req
        );

        let probe_resp = UdpProbeResp::new(
            [5u8; 16],
            SocketAddr::new(IpAddr::V4(Ipv4Addr::new(203, 0, 113, 10)), 44444),
        );
        assert_eq!(
            UdpProbeResp::decode(&probe_resp.encode()).expect("probe resp"),
            probe_resp
        );

        let beacon = LanDiscoveryBeacon {
            protocol_version: 1,
            device_id: dev,
            display_name: "Workstation".into(),
            listen_port: 7444,
            capability_flags: 1,
            timestamp_ms: 1_700_000_000_123,
            ed25519_pk: [7u8; 32],
            mldsa65_pk: vec![8u8; 1952],
            sig_ed25519: [9u8; 64],
            sig_mldsa65: vec![10u8; 3309],
        };
        assert_eq!(
            LanDiscoveryBeacon::decode(&beacon.encode().expect("enc beacon")).expect("dec beacon"),
            beacon
        );

        let samples = [
            SessionMessage::PermissionGrant {
                granted: PermissionProfile::interactive_default(),
            },
            SessionMessage::VideoFrame {
                monitor_id: 1,
                width: 1920,
                height: 1080,
                timestamp_us: 12345,
                is_keyframe: true,
                codec: VideoCodec::H264,
                data: vec![0, 0, 0, 1, 0x67],
            },
            SessionMessage::AudioFrame {
                sample_rate: 48_000,
                channels: 2,
                timestamp_us: 999,
                format: AudioFormat::PcmF32Le,
                data: vec![0u8; 64],
            },
            SessionMessage::MouseMove {
                x_norm: 0.5,
                y_norm: 0.25,
                monitor_id: 0,
            },
            SessionMessage::ClipboardText("copied text".into()),
            SessionMessage::FileOffer {
                transfer_id: 77,
                remote_path: "folder/file.bin".into(),
                size: 4096,
                blake3_full: [0x11; 32],
                chunk_size: 65536,
            },
            SessionMessage::ChatMessage {
                id: 1,
                timestamp_ms: 555,
                sender_name: "Alice".into(),
                text: "Hi".into(),
            },
            SessionMessage::StrokeStart {
                stroke_id: 9,
                color_rgba: 0xFF0000FF,
                width_norm: 0.01,
                x_norm: 0.1,
                y_norm: 0.2,
            },
            SessionMessage::TunnelOpen {
                tunnel_id: 4,
                target_host: "93.184.216.34".into(),
                target_port: 8080,
            },
            SessionMessage::WolRelayReq {
                mac: [0xAA, 0xBB, 0xCC, 0xDD, 0xEE, 0xFF],
                broadcast_addr: Some("192.168.1.255".into()),
                port: 9,
            },
        ];

        for msg in samples {
            let ch = msg.channel_id();
            let enc = msg.encode().expect("encode session msg");
            let dec = SessionMessage::decode(ch, &enc).expect("decode session msg");
            assert_eq!(dec, msg);
        }

        // Channel mismatch rejection
        let ping_bytes = SessionMessage::Ping { timestamp_ms: 1 }
            .encode()
            .expect("enc");
        assert!(matches!(
            SessionMessage::decode(ChannelId::Video, &ping_bytes),
            Err(ProtoError::ChannelMismatch {
                expected: 1,
                actual: 0
            })
        ));
    }

    #[test]
    fn path_validation_rejects_traversal_and_reserved_names() {
        assert_eq!(
            validate_confined_relative_path("docs/2026/report.pdf").expect("valid path"),
            vec!["docs", "2026", "report.pdf"]
        );
        assert!(validate_confined_dir_path("").expect("empty dir").is_empty());

        let bad_paths = [
            "",
            "../secret.txt",
            "a/../../b",
            "/etc/passwd",
            "\\Windows\\System32",
            "C:\\Users\\test",
            "file.txt:Zone.Identifier",
            "bad\0name.txt",
            "CON",
            "dir/con.txt",
            "NUL.log",
            "sub/COM1",
            "sub/LPT9.bin",
            "trailing_dot.",
            "trailing_space ",
            ".",
        ];
        for bad in bad_paths {
            assert!(
                validate_confined_relative_path(bad).is_err(),
                "expected rejection for {bad:?}"
            );
        }
    }

    #[test]
    fn full_drive_path_validation_and_system_write_protection() {
        assert!(is_drive_or_absolute_path(DRIVES_ROOT_PATH));
        assert!(is_drive_or_absolute_path("C:\\"));
        assert!(is_drive_or_absolute_path("d:/work"));
        assert!(is_drive_or_absolute_path("C:relative"));
        assert!(is_drive_or_absolute_path("\\\\server\\share"));
        assert!(!is_drive_or_absolute_path("docs/report.pdf"));

        assert_eq!(validate_full_drive_path("c:\\").unwrap(), "C:\\");
        assert_eq!(validate_full_drive_path("d:/Projects/2026/a.txt").unwrap(), "D:\\Projects\\2026\\a.txt");

        let bad_drive_paths = [
            "",
            "relative/path.txt",
            "C:",
            "C:foo.txt",
            "1:\\foo",
            "/etc/passwd",
            "\\Windows\\System32",
            "\\\\server\\share\\x",
            "//server/share/x",
            "\\\\.\\PhysicalDrive0",
            "\\\\?\\C:\\Windows",
            "\\??\\C:\\Windows",
            "C:\\Users\\file.txt:ads",
            "C:\\Users\\bad\0.txt",
            "C:\\Users\\bad\n.txt",
            "C:\\Users\\..\\Windows",
            "C:\\Users\\.\\foo",
            "C:\\Users\\trailing ",
            "C:\\Users\\trailing.",
            "C:\\Users\\CON",
            "D:\\dir\\nul.txt",
            "E:\\COM1\\test",
            "F:\\LPT9.bin",
            "C:\\Users\\",
            "C:\\\\Users",
        ];
        for bad in bad_drive_paths {
            assert!(
                validate_full_drive_path(bad).is_err(),
                "expected validate_full_drive_path to reject {bad:?}"
            );
        }

        // Protected system write paths (case-insensitive across any drive letter)
        for protected in [
            "C:\\Windows",
            "c:\\windows\\System32\\drivers\\etc\\hosts",
            "D:\\Windows\\notepad.exe",
            "C:\\Program Files\\App\\bin.exe",
            "E:\\Program Files (x86)\\Legacy\\a.dll",
            "C:\\ProgramData\\Microsoft\\Defender\\x.dat",
            "D:\\Recovery\\rec.wim",
            "C:\\$Recycle.Bin\\S-1-5\\x",
            "F:\\System Volume Information\\data",
            "C:\\bootmgr",
            "D:\\pagefile.sys",
            "c:\\HIBERFIL.SYS",
            "E:\\swapfile.sys",
        ] {
            assert!(
                is_protected_system_write_path(protected),
                "expected protected system write block for {protected:?}"
            );
        }

        for allowed in [
            "C:\\Users\\Alice\\Desktop\\notes.txt",
            "D:\\Projects\\K-Connect\\build.zip",
            "C:\\ProgramData\\MyCompany\\config.json",
            "C:\\Windows_Backups\\2026\\file.tar",
            "C:\\Users\\Alice\\bootmgr",
        ] {
            assert!(
                !is_protected_system_write_path(allowed),
                "expected user write path allowed for {allowed:?}"
            );
        }
    }

    #[test]
    fn ssrf_tunnel_target_blocking() {
        let blocked = [
            "",
            "127.0.0.1",
            "127.255.0.1",
            "::1",
            "[::1]",
            "localhost",
            "api.localhost",
            "169.254.169.254",
            "169.254.0.1",
            "fe80::1",
            "[fe80::1]",
            "::ffff:127.0.0.1",
            "::ffff:169.254.169.254",
            "fd00:ec2::254",
            "metadata.google.internal",
            "10.0.0.5",
            "172.16.0.1",
            "192.168.1.1",
            "0.0.0.0",
        ];
        for target in blocked {
            assert!(
                is_blocked_tunnel_target(target, false),
                "expected {target:?} to be blocked by default"
            );
        }

        assert!(!is_blocked_tunnel_target("93.184.216.34", false));
        assert!(!is_blocked_tunnel_target("1.1.1.1", false));
        assert!(!is_blocked_tunnel_target("api.example.com", false));
        // Explicitly allowed private LAN target when host opts in
        assert!(!is_blocked_tunnel_target("192.168.1.10", true));
        // Loopback, link-local, and metadata remain unconditionally blocked even when private targets are enabled
        assert!(is_blocked_tunnel_target("127.0.0.1", true));
        assert!(is_blocked_tunnel_target("169.254.169.254", true));
        assert!(is_blocked_tunnel_target("::1", true));
        assert!(is_blocked_tunnel_target("fe80::1", true));
        assert!(is_blocked_tunnel_target("::ffff:127.0.0.1", true));
        assert!(is_blocked_tunnel_target("::ffff:169.254.169.254", true));
        assert!(is_blocked_tunnel_target("fd00:ec2::254", true));
    }
}
