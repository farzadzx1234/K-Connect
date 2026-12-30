use base64::{Engine as _, engine::general_purpose::URL_SAFE_NO_PAD};
use core::net::{IpAddr, Ipv4Addr, SocketAddr};
use kconnect_proto::codec::{BinReader, BinWriter, MAX_PROTOCOL_STRING_BYTES};
use kconnect_proto::session::{
    MAX_CLIPBOARD_FILES, MAX_DIR_ENTRIES_PER_MSG, MAX_MONITORS_PER_MSG,
};
use kconnect_proto::signaling::{MAX_MLDSA65_PK_BYTES, MAX_MLDSA65_SIG_BYTES, MAX_REFLEXIVE_CANDIDATES};
use kconnect_proto::{
    ChannelId, DEFAULT_SERVER_PORT, DRIVES_ROOT_PATH, DeviceId, DirEntry,
    EncryptedFrameBody, FRAME_HEADER_LEN, FRAME_MAGIC, FRAME_VERSION, FrameKind, InviteUri,
    LanDiscoveryBeacon, MAX_DATA_FRAME_BYTES, MAX_HANDSHAKE_FRAME_BYTES, MAX_INVITE_URI_LEN,
    MAX_SIGNALING_FRAME_BYTES, MonitorInfo, MouseBtn, PermissionProfile, ProtoError, RelayEnvelope,
    ServerMode, ServerSignalingMsg, SessionMessage, UdpProbeReq, UdpProbeResp, VideoCodec,
    decode_frame, encode_frame, is_blocked_tunnel_target, is_drive_or_absolute_path,
    is_protected_system_write_path, parse_header, validate_confined_dir_path,
    validate_confined_relative_path, validate_full_drive_path,
};

/// Deterministic SplitMix64 PRNG so adversarial fuzz cases are 100% reproducible.
struct SplitMix64(u64);

impl SplitMix64 {
    const fn new(seed: u64) -> Self {
        Self(seed)
    }

    fn next_u64(&mut self) -> u64 {
        self.0 = self.0.wrapping_add(0x9E37_79B9_7F4A_7C15);
        let mut z = self.0;
        z = (z ^ (z >> 30)).wrapping_mul(0xBF58_476D_1CE4_E5B9);
        z = (z ^ (z >> 27)).wrapping_mul(0x94D0_49BB_1331_11EB);
        z ^ (z >> 31)
    }

    fn next_usize(&mut self, upper_exclusive: usize) -> usize {
        (self.next_u64() as usize) % upper_exclusive
    }

    fn fill_bytes(&mut self, buf: &mut [u8]) {
        for chunk in buf.chunks_mut(8) {
            let v = self.next_u64().to_le_bytes();
            let n = chunk.len();
            chunk.copy_from_slice(&v[..n]);
        }
    }
}

fn make_header(kind_byte: u8, len: u32) -> [u8; FRAME_HEADER_LEN] {
    let mut hdr = [0u8; FRAME_HEADER_LEN];
    hdr[0..2].copy_from_slice(&FRAME_MAGIC);
    hdr[2] = FRAME_VERSION;
    hdr[3] = kind_byte;
    hdr[4..8].copy_from_slice(&len.to_be_bytes());
    hdr
}

fn sample_frames_for_all_kinds() -> Vec<(FrameKind, Vec<u8>)> {
    let dev = DeviceId::new(123_456_789).unwrap();

    let reg = ServerSignalingMsg::Register {
        protocol_version: 1,
        access_token: "token_value_123".into(),
        device_id: dev,
        ed25519_pk: [0x11; 32],
        mldsa65_pk: vec![0x22; 1952],
        timestamp_ms: 1_750_000_000_000,
        reg_sig_ed25519: [0x33; 64],
        reg_sig_mldsa65: vec![0x44; 3309],
        capability_flags: 0x0F,
    }
    .encode()
    .unwrap();

    let relay = RelayEnvelope {
        session_id: [0xAA; 16],
        opaque_ciphertext: vec![0x55; 128],
    }
    .encode()
    .unwrap();

    let handshake = vec![1u8; 256];

    let encrypted = EncryptedFrameBody {
        epoch: 2,
        counter: 99,
        channel_id: ChannelId::Video,
        ciphertext_and_tag: vec![0x77; 48],
    }
    .encode()
    .unwrap();

    let lan = LanDiscoveryBeacon {
        protocol_version: 1,
        device_id: dev,
        display_name: "Desk-01".into(),
        listen_port: 7444,
        capability_flags: 7,
        timestamp_ms: 1_750_000_000_100,
        ed25519_pk: [0x66; 32],
        mldsa65_pk: vec![0x77; 1952],
        sig_ed25519: [0x88; 64],
        sig_mldsa65: vec![0x99; 3309],
    }
    .encode()
    .unwrap();

    vec![
        (FrameKind::ServerSignaling, reg),
        (FrameKind::RelayEnvelope, relay),
        (FrameKind::SessionHandshake, handshake),
        (FrameKind::SessionEncrypted, encrypted),
        (FrameKind::LanDiscovery, lan),
    ]
}

#[test]
fn deterministic_prng_fuzz_600_mutated_frames_all_kinds_no_panic() {
    let mut rng = SplitMix64::new(0x4B43_4F4E_4E45_4354);
    let seeds = sample_frames_for_all_kinds();

    let all_channels = [
        ChannelId::Control,
        ChannelId::Video,
        ChannelId::Audio,
        ChannelId::Input,
        ChannelId::Clipboard,
        ChannelId::FileTransfer,
        ChannelId::Chat,
        ChannelId::Whiteboard,
        ChannelId::TcpTunnel,
        ChannelId::WakeOnLan,
    ];

    // 600 deterministic mutations across all 5 FrameKinds + inner decoders
    for iter in 0..600usize {
        let (kind, payload) = &seeds[iter % seeds.len()];
        let wire = encode_frame(*kind, payload).expect("seed frame must encode");

        let mut mutated = wire.clone();
        match iter % 5 {
            0 => {
                // Bit flip anywhere in header or payload
                let idx = rng.next_usize(mutated.len());
                let bit = 1u8 << (rng.next_usize(8) as u8);
                mutated[idx] ^= bit;
            }
            1 => {
                // Truncation to arbitrary prefix
                let cut = rng.next_usize(mutated.len());
                mutated.truncate(cut);
            }
            2 => {
                // Trailing junk appended
                let extra = 1 + rng.next_usize(64);
                let mut tail = vec![0u8; extra];
                rng.fill_bytes(&mut tail);
                mutated.extend_from_slice(&tail);
            }
            3 => {
                // Header length field mutated to adversarial values (0, max+1, u32::MAX, random)
                let adv_len: u32 = match iter % 4 {
                    0 => 0,
                    1 => (kind.max_payload_bytes() as u32).saturating_add(1),
                    2 => u32::MAX,
                    _ => rng.next_u64() as u32,
                };
                if mutated.len() >= 8 {
                    mutated[4..8].copy_from_slice(&adv_len.to_be_bytes());
                }
            }
            _ => {
                // Pure random noise frame (may or may not have KC magic)
                let len = rng.next_usize(256);
                mutated = vec![0u8; len];
                rng.fill_bytes(&mut mutated);
                if len >= 4 && iter % 10 == 4 {
                    mutated[0..2].copy_from_slice(&FRAME_MAGIC);
                    mutated[2] = FRAME_VERSION;
                    mutated[3] = kind.as_u8();
                }
            }
        }

        if let Ok((decoded, consumed)) = decode_frame(&mutated) {
            assert!(consumed <= mutated.len());
            assert!(decoded.payload.len() <= decoded.kind.max_payload_bytes());

            // Feed inner payload to the corresponding decoder; must never panic
            match decoded.kind {
                FrameKind::ServerSignaling => {
                    let _ = ServerSignalingMsg::decode(&decoded.payload);
                }
                FrameKind::RelayEnvelope => {
                    let _ = RelayEnvelope::decode(&decoded.payload);
                }
                FrameKind::SessionEncrypted => {
                    if let Ok(body) = EncryptedFrameBody::decode(&decoded.payload) {
                        let _ = SessionMessage::decode(body.channel_id, &body.ciphertext_and_tag);
                    }
                }
                FrameKind::LanDiscovery => {
                    let _ = LanDiscoveryBeacon::decode(&decoded.payload);
                }
                FrameKind::SessionHandshake => {}
            }
        }

        // Also fuzz inner decoders directly on arbitrary mutated slice
        let inner_slice = if mutated.len() > FRAME_HEADER_LEN {
            &mutated[FRAME_HEADER_LEN..]
        } else {
            &mutated[..]
        };
        let _ = ServerSignalingMsg::decode(inner_slice);
        let _ = RelayEnvelope::decode(inner_slice);
        let _ = EncryptedFrameBody::decode(inner_slice);
        let _ = LanDiscoveryBeacon::decode(inner_slice);
        let _ = UdpProbeReq::decode(inner_slice);
        let _ = UdpProbeResp::decode(inner_slice);
        let ch = all_channels[iter % all_channels.len()];
        let _ = SessionMessage::decode(ch, inner_slice);
    }
}

#[test]
fn header_length_boundaries_exact_max_and_overflow_before_allocation() {
    let cases = [
        (FrameKind::ServerSignaling, MAX_SIGNALING_FRAME_BYTES),
        (FrameKind::LanDiscovery, MAX_SIGNALING_FRAME_BYTES),
        (FrameKind::SessionHandshake, MAX_HANDSHAKE_FRAME_BYTES),
        (FrameKind::RelayEnvelope, MAX_DATA_FRAME_BYTES),
        (FrameKind::SessionEncrypted, MAX_DATA_FRAME_BYTES),
    ];

    for (kind, max_bytes) in cases {
        // Exact boundary passes parse_header
        let ok_hdr = make_header(kind.as_u8(), max_bytes as u32);
        assert_eq!(parse_header(&ok_hdr), Ok((kind, max_bytes)));

        // Exact boundary + 1 fails parse_header BEFORE allocating
        let over_hdr = make_header(kind.as_u8(), (max_bytes as u32) + 1);
        assert_eq!(
            parse_header(&over_hdr),
            Err(ProtoError::FrameTooLarge {
                len: max_bytes + 1,
                max: max_bytes,
            })
        );

        // u32::MAX length fails parse_header BEFORE allocating (even in 8-byte buffer)
        let u32_max_hdr = make_header(kind.as_u8(), u32::MAX);
        assert_eq!(
            parse_header(&u32_max_hdr),
            Err(ProtoError::FrameTooLarge {
                len: u32::MAX as usize,
                max: max_bytes,
            })
        );
        assert_eq!(
            decode_frame(&u32_max_hdr),
            Err(ProtoError::FrameTooLarge {
                len: u32::MAX as usize,
                max: max_bytes,
            })
        );

        // encode_frame enforces the exact same limit
        let exact_payload = vec![0xA5u8; max_bytes];
        let encoded = encode_frame(kind, &exact_payload).expect("exact max encode");
        let (decoded, consumed) = decode_frame(&encoded).expect("exact max decode");
        assert_eq!(consumed, encoded.len());
        assert_eq!(decoded.kind, kind);
        assert_eq!(decoded.payload.len(), max_bytes);

        let over_payload = vec![0xA5u8; max_bytes + 1];
        assert_eq!(
            encode_frame(kind, &over_payload),
            Err(ProtoError::FrameTooLarge {
                len: max_bytes + 1,
                max: max_bytes,
            })
        );
    }

    // Invalid magic, version, and all non-existent frame kinds
    let mut bad = make_header(FrameKind::ServerSignaling.as_u8(), 0);
    bad[0] = 0x00;
    assert_eq!(parse_header(&bad), Err(ProtoError::InvalidMagic));

    for ver in [0x00u8, 0x02, 0xFF] {
        let mut h = make_header(FrameKind::ServerSignaling.as_u8(), 0);
        h[2] = ver;
        assert_eq!(parse_header(&h), Err(ProtoError::UnsupportedVersion(ver)));
    }

    for k in [0x00u8, 0x03, 0x0F, 0x12, 0x1F, 0x21, 0xFF] {
        let h = make_header(k, 0);
        assert_eq!(parse_header(&h), Err(ProtoError::UnknownFrameKind(k)));
    }
}

#[test]
fn truncated_lengths_claiming_u32_max_never_oom_or_panic() {
    // Raw BinReader claiming u32::MAX bytes / string / collection count
    let mut w = BinWriter::default();
    w.write_u32(u32::MAX);
    w.write_fixed(&[1, 2, 3, 4]);
    let buf = w.into_vec();

    assert!(matches!(
        BinReader::new(&buf).read_bytes(1024),
        Err(ProtoError::FrameTooLarge {
            len: 4_294_967_295,
            max: 1024
        })
    ));
    // Even if max_len is usize::MAX, remaining() check stops allocation
    assert_eq!(
        BinReader::new(&buf).read_bytes(usize::MAX),
        Err(ProtoError::MalformedPayload("length exceeds remaining frame"))
    );
    assert_eq!(
        BinReader::new(&buf).read_str(usize::MAX),
        Err(ProtoError::MalformedPayload("length exceeds remaining frame"))
    );
    assert_eq!(
        BinReader::new(&buf).read_count(100),
        Err(ProtoError::MalformedPayload("collection count exceeds limit"))
    );

    // RelayEnvelope claiming u32::MAX inner ciphertext length
    let mut relay_huge = vec![0x11u8; 16];
    relay_huge.extend_from_slice(&u32::MAX.to_be_bytes());
    assert!(matches!(
        RelayEnvelope::decode(&relay_huge),
        Err(ProtoError::FrameTooLarge { .. })
    ));

    // EncryptedFrameBody claiming u32::MAX ciphertext length
    let mut enc_huge = BinWriter::default();
    enc_huge.write_u32(0);
    enc_huge.write_u64(0);
    enc_huge.write_u16(ChannelId::Control.as_u16());
    enc_huge.write_u32(u32::MAX);
    assert!(matches!(
        EncryptedFrameBody::decode(enc_huge.as_slice()),
        Err(ProtoError::FrameTooLarge { .. })
    ));

    // ServerSignalingMsg::Register claiming u32::MAX access_token length
    let mut sig_huge = BinWriter::default();
    sig_huge.write_u8(1); // Register
    sig_huge.write_u16(1);
    sig_huge.write_u32(u32::MAX);
    assert!(matches!(
        ServerSignalingMsg::decode(sig_huge.as_slice()),
        Err(ProtoError::FrameTooLarge { len: 4_294_967_295, max: 1024 })
    ));

    // ServerSignalingMsg::Register claiming oversized mldsa65_pk / sig
    let mut sig_ml_huge = BinWriter::default();
    sig_ml_huge.write_u8(1);
    sig_ml_huge.write_u16(1);
    sig_ml_huge.write_str("tok").unwrap();
    sig_ml_huge.write_u32(123_456_789);
    sig_ml_huge.write_fixed(&[0u8; 32]);
    sig_ml_huge.write_u32((MAX_MLDSA65_PK_BYTES as u32) + 1);
    assert!(matches!(
        ServerSignalingMsg::decode(sig_ml_huge.as_slice()),
        Err(ProtoError::FrameTooLarge { .. })
    ));

    let mut sig_mlsig_huge = BinWriter::default();
    sig_mlsig_huge.write_u8(1);
    sig_mlsig_huge.write_u16(1);
    sig_mlsig_huge.write_str("tok").unwrap();
    sig_mlsig_huge.write_u32(123_456_789);
    sig_mlsig_huge.write_fixed(&[0u8; 32]);
    sig_mlsig_huge.write_bytes(&[0u8; 1952]).unwrap();
    sig_mlsig_huge.write_u64(1);
    sig_mlsig_huge.write_fixed(&[0u8; 64]);
    sig_mlsig_huge.write_u32((MAX_MLDSA65_SIG_BYTES as u32) + 1);
    assert!(matches!(
        ServerSignalingMsg::decode(sig_mlsig_huge.as_slice()),
        Err(ProtoError::FrameTooLarge { .. })
    ));

    // ConnectRequest claiming MAX_REFLEXIVE_CANDIDATES + 1 (or u32::MAX)
    let mut cand_huge = BinWriter::default();
    cand_huge.write_u8(5);
    cand_huge.write_u32(123_456_789);
    cand_huge.write_fixed(&[0u8; 16]);
    cand_huge.write_u32((MAX_REFLEXIVE_CANDIDATES as u32) + 1);
    assert_eq!(
        ServerSignalingMsg::decode(cand_huge.as_slice()),
        Err(ProtoError::MalformedPayload("collection count exceeds limit"))
    );

    // SessionMessage collection limits & u32::MAX payloads
    let mut mon_over = BinWriter::default();
    mon_over.write_u8(0x04);
    mon_over.write_u32((MAX_MONITORS_PER_MSG as u32) + 1);
    assert_eq!(
        SessionMessage::decode(ChannelId::Control, mon_over.as_slice()),
        Err(ProtoError::MalformedPayload("collection count exceeds limit"))
    );

    let mut clip_over = BinWriter::default();
    clip_over.write_u8(0x42);
    clip_over.write_u32((MAX_CLIPBOARD_FILES as u32) + 1);
    assert_eq!(
        SessionMessage::decode(ChannelId::Clipboard, clip_over.as_slice()),
        Err(ProtoError::MalformedPayload("collection count exceeds limit"))
    );

    let mut dir_over = BinWriter::default();
    dir_over.write_u8(0x51);
    dir_over.write_str("sub").unwrap();
    dir_over.write_u32((MAX_DIR_ENTRIES_PER_MSG as u32) + 1);
    assert_eq!(
        SessionMessage::decode(ChannelId::FileTransfer, dir_over.as_slice()),
        Err(ProtoError::MalformedPayload("collection count exceeds limit"))
    );

    let mut vid_huge = BinWriter::default();
    vid_huge.write_u8(0x10);
    vid_huge.write_u32(0);
    vid_huge.write_u32(1920);
    vid_huge.write_u32(1080);
    vid_huge.write_u64(0);
    vid_huge.write_bool(true);
    vid_huge.write_u8(VideoCodec::H264 as u8);
    vid_huge.write_u32(u32::MAX);
    assert!(matches!(
        SessionMessage::decode(ChannelId::Video, vid_huge.as_slice()),
        Err(ProtoError::FrameTooLarge { .. })
    ));
}

#[test]
fn invalid_utf8_rejected_across_string_fields() {
    let invalid_sequences: &[&[u8]] = &[
        &[0xFF],
        &[0x80, 0x81],
        &[0xC0, 0xAF],       // overlong '/'
        &[0xE2, 0x82],       // truncated 3-byte sequence
        &[0xF4, 0x90, 0x80, 0x80], // out of Unicode range
    ];

    for bad in invalid_sequences {
        let mut w = BinWriter::default();
        w.write_bytes(bad).unwrap();
        assert_eq!(
            BinReader::new(w.as_slice()).read_str(MAX_PROTOCOL_STRING_BYTES),
            Err(ProtoError::MalformedPayload("invalid UTF-8"))
        );

        // ServerSignalingMsg::ConnectReject with invalid UTF-8 reason
        let mut rej = BinWriter::default();
        rej.write_u8(8);
        rej.write_fixed(&[0x11; 16]);
        rej.write_bytes(bad).unwrap();
        assert_eq!(
            ServerSignalingMsg::decode(rej.as_slice()),
            Err(ProtoError::MalformedPayload("invalid UTF-8"))
        );

        // SessionMessage::ClipboardText with invalid UTF-8
        let mut clip = BinWriter::default();
        clip.write_u8(0x40);
        clip.write_bytes(bad).unwrap();
        assert_eq!(
            SessionMessage::decode(ChannelId::Clipboard, clip.as_slice()),
            Err(ProtoError::MalformedPayload("invalid UTF-8"))
        );

        // SessionMessage::ChatMessage with invalid UTF-8 sender_name
        let mut chat = BinWriter::default();
        chat.write_u8(0x60);
        chat.write_u64(1);
        chat.write_u64(2);
        chat.write_bytes(bad).unwrap();
        chat.write_str("ok").unwrap();
        assert_eq!(
            SessionMessage::decode(ChannelId::Chat, chat.as_slice()),
            Err(ProtoError::MalformedPayload("invalid UTF-8"))
        );

        // LanDiscoveryBeacon with invalid UTF-8 display_name
        let mut lan = BinWriter::default();
        lan.write_u16(1);
        lan.write_u32(123_456_789);
        lan.write_bytes(bad).unwrap();
        assert_eq!(
            LanDiscoveryBeacon::decode(lan.as_slice()),
            Err(ProtoError::MalformedPayload("invalid UTF-8"))
        );
    }
}

#[test]
fn invite_uri_injection_oversized_and_malformed_matrix() {
    let spk = [0x5Au8; 32];
    let spk_b64 = URL_SAFE_NO_PAD.encode(spk);

    // Boundary: exact 2048-byte URI accepted, 2049-byte URI rejected
    let prefix = format!("kconnect://relay.example.invalid:7443?spk={spk_b64}&mode=open&unused=");
    let exact_pad = MAX_INVITE_URI_LEN - prefix.len();
    let uri_2048 = format!("{prefix}{}", "a".repeat(exact_pad));
    assert_eq!(uri_2048.len(), MAX_INVITE_URI_LEN);
    assert!(InviteUri::parse(&uri_2048).is_ok());

    let uri_2049 = format!("{uri_2048}a");
    assert_eq!(uri_2049.len(), MAX_INVITE_URI_LEN + 1);
    assert!(InviteUri::parse(&uri_2049).is_err());

    // Comprehensive adversarial matrix
    let bad_uris = [
        "".to_string(),
        format!("https://relay.example.invalid:7443?spk={spk_b64}"),
        format!("javascript://alert(1)?spk={spk_b64}"),
        format!("file:///etc/passwd?spk={spk_b64}"),
        format!("kconnect://user@relay.example.invalid:7443?spk={spk_b64}"),
        format!("kconnect://user:pass@relay.example.invalid:7443?spk={spk_b64}"),
        format!("kconnect://relay.example.invalid:7443/admin?spk={spk_b64}"),
        format!("kconnect://relay.example.invalid:7443?spk={spk_b64}#fragment"),
        format!("kconnect://relay.example.invalid:0?spk={spk_b64}"),
        format!("kconnect://relay.example.invalid:65536?spk={spk_b64}"),
        format!("kconnect://:7443?spk={spk_b64}"),
        format!("kconnect://[]?spk={spk_b64}"),
        "kconnect://relay.example.invalid:7443?mode=open".to_string(),
        format!("kconnect://relay.example.invalid:7443?spk={spk_b64}&spk={spk_b64}"),
        format!("kconnect://relay.example.invalid:7443?spk={}", URL_SAFE_NO_PAD.encode([1u8; 31])),
        format!("kconnect://relay.example.invalid:7443?spk={}", URL_SAFE_NO_PAD.encode([1u8; 33])),
        "kconnect://relay.example.invalid:7443?spk=***invalid_b64***".to_string(),
        format!("kconnect://relay.example.invalid:7443?spk={spk_b64}&mode=admin"),
        format!("kconnect://relay.example.invalid:7443?spk={spk_b64}&token={}", "t".repeat(257)),
        format!("kconnect://relay.example.invalid:7443?spk={spk_b64}&name={}", "n".repeat(129)),
        format!("kconnect://relay.example.invalid\r\nHost:evil.com:7443?spk={spk_b64}"),
    ];

    for bad in bad_uris {
        assert!(
            InviteUri::parse(&bad).is_err(),
            "expected InviteUri::parse to reject: {bad:?}"
        );
    }

    // Default port & IPv6 formatting roundtrip
    let v6 = InviteUri::parse(&format!("kconnect://[2001:db8::42]?spk={spk_b64}")).unwrap();
    assert_eq!(v6.port, DEFAULT_SERVER_PORT);
    assert_eq!(v6.mode, ServerMode::Open);
    assert_eq!(
        InviteUri::parse(&v6.to_uri_string().unwrap()).unwrap(),
        v6
    );
}

#[test]
fn windows_path_traversal_ads_unc_and_reserved_names_matrix() {
    let valid = [
        "report.pdf",
        "docs/2026/Q4/summary.txt",
        "a\\b\\c.bin",
        "CON_backup.txt",
        "my.nul.dat",
        "COM10/file.txt",
        "LPT0/file.txt",
    ];
    for p in valid {
        assert!(
            validate_confined_relative_path(p).is_ok(),
            "expected valid relative path: {p:?}"
        );
    }
    assert!(validate_confined_dir_path("").unwrap().is_empty());

    let mut oversized = String::from("a/");
    oversized.push_str(&"b".repeat(4100));

    let adversarial = [
        "",
        ".",
        "..",
        "./secret.txt",
        "../secret.txt",
        "..\\secret.txt",
        "a/../../b",
        "a\\..\\..\\b",
        "a/./b",
        "a//b",
        "a/",
        "/etc/passwd",
        "\\Windows\\System32\\cmd.exe",
        "\\\\server\\share\\payload.exe",
        "//server/share/payload.exe",
        "\\\\?\\C:\\Windows\\win.ini",
        "C:\\Users\\admin\\id_rsa",
        "D:relative_drive.txt",
        "file.txt:Zone.Identifier",
        "folder/stream.bin:$DATA",
        "bad\0name.txt",
        "line\nbreak.txt",
        "car\rret.txt",
        "tab\tchar.txt",
        "trailing_dot.",
        "trailing_space ",
        "dir/sub./file.txt",
        "dir/sub /file.txt",
        "CON",
        "PRN",
        "AUX",
        "NUL",
        "con.txt",
        "Prn.log",
        "aux.tar.gz",
        "dir/NUL.bin",
        "COM1",
        "COM2",
        "COM3",
        "COM4",
        "COM5",
        "COM6",
        "COM7",
        "COM8",
        "COM9",
        "sub/com9.dat",
        "LPT1",
        "LPT2",
        "LPT3",
        "LPT4",
        "LPT5",
        "LPT6",
        "LPT7",
        "LPT8",
        "LPT9",
        "sub/lpt1.exe",
        oversized.as_str(),
    ];

    for bad in adversarial {
        assert!(
            validate_confined_relative_path(bad).is_err(),
            "expected validate_confined_relative_path to reject: {bad:?}"
        );
        if !bad.is_empty() {
            assert!(
                validate_confined_dir_path(bad).is_err(),
                "expected validate_confined_dir_path to reject: {bad:?}"
            );
        }
    }
}

#[test]
fn ssrf_tunnel_target_comprehensive_matrix() {
    let always_blocked_default = [
        "",
        "   ",
        "127.0.0.1",
        "127.0.0.2",
        "127.255.255.254",
        "::1",
        "[::1]",
        "0:0:0:0:0:0:0:1",
        "::ffff:127.0.0.1",
        "[::ffff:127.0.0.1]",
        "169.254.169.254",
        "169.254.0.1",
        "::ffff:169.254.169.254",
        "fe80::1",
        "[fe80::1]",
        "10.0.0.1",
        "10.255.255.254",
        "172.16.0.1",
        "172.31.255.254",
        "192.168.1.1",
        "192.168.0.1",
        "100.64.0.1",
        "::ffff:10.0.0.1",
        "fc00::1",
        "fd12:3456:789a::1",
        "fd00:ec2::254",
        "[fd00:ec2::254]",
        "0.0.0.0",
        "::",
        "224.0.0.1",
        "ff02::1",
        "255.255.255.255",
        "localhost",
        "LOCALHOST",
        "api.localhost",
        "metadata",
        "metadata.google.internal",
        "instance-data",
        "service.internal",
    ];

    for target in always_blocked_default {
        assert!(
            is_blocked_tunnel_target(target, false),
            "expected SSRF block (default) for {target:?}"
        );
    }

    // Even when private targets are explicitly opted-in, localhost & cloud metadata remain blocked
    let blocked_even_when_private_allowed = [
        "localhost",
        "api.localhost",
        "metadata",
        "metadata.google.internal",
        "instance-data",
        "fd00:ec2::254",
        "[fd00:ec2::254]",
    ];
    for target in blocked_even_when_private_allowed {
        assert!(
            is_blocked_tunnel_target(target, true),
            "expected SSRF block (even with private allowed) for {target:?}"
        );
    }

    // Public targets allowed
    let public_targets = [
        "93.184.216.34",
        "1.1.1.1",
        "8.8.8.8",
        "2606:4700:4700::1111",
        "[2606:4700:4700::1111]",
        "api.example.com",
    ];
    for target in public_targets {
        assert!(
            !is_blocked_tunnel_target(target, false),
            "expected public target allowed: {target:?}"
        );
    }

    // Valid protocol messages sanity check for completeness
    let monitor = MonitorInfo {
        id: 1,
        name: "Primary".into(),
        width: 2560,
        height: 1440,
        x: 0,
        y: 0,
        is_primary: true,
    };
    let msg = SessionMessage::MonitorList {
        monitors: vec![monitor],
    };
    let enc = msg.encode().unwrap();
    assert_eq!(SessionMessage::decode(ChannelId::Control, &enc).unwrap(), msg);

    let dir_msg = SessionMessage::DirListResp {
        path: "docs".into(),
        entries: vec![DirEntry {
            name: "readme.md".into(),
            is_dir: false,
            size: 128,
            modified_unix_ms: 1_750_000_000_000,
        }],
        error: None,
    };
    let dir_enc = dir_msg.encode().unwrap();
    assert_eq!(
        SessionMessage::decode(ChannelId::FileTransfer, &dir_enc).unwrap(),
        dir_msg
    );

    let inp = SessionMessage::MouseButton {
        button: MouseBtn::Left,
        pressed: true,
    };
    let inp_enc = inp.encode().unwrap();
    assert_eq!(
        SessionMessage::decode(ChannelId::Input, &inp_enc).unwrap(),
        inp
    );

    let perm = SessionMessage::PermissionGrant {
        granted: PermissionProfile::view_only_default(),
    };
    let perm_enc = perm.encode().unwrap();
    assert_eq!(
        SessionMessage::decode(ChannelId::Control, &perm_enc).unwrap(),
        perm
    );

    let probe = UdpProbeResp::new(
        [9u8; 16],
        SocketAddr::new(IpAddr::V4(Ipv4Addr::new(198, 51, 100, 7)), 54321),
    );
    assert_eq!(UdpProbeResp::decode(&probe.encode()).unwrap(), probe);
}

#[test]
fn permission_profile_wire_v1_and_v2_full_drive_access_roundtrip() {
    // 1. Default & interactive presets always disable full_drive_access by default
    assert!(!PermissionProfile::default().full_drive_access);
    assert!(!PermissionProfile::view_only_default().full_drive_access);
    assert!(!PermissionProfile::interactive_default().full_drive_access);

    // 2. When full_drive_access == false, wire payload MUST be 100% byte-identical to v1 (1 tag + 8 bools = 9 bytes)
    let v1_grant = SessionMessage::PermissionGrant {
        granted: PermissionProfile::interactive_default(),
    };
    let enc_v1 = v1_grant.encode().unwrap();
    assert_eq!(enc_v1.len(), 9);
    assert_eq!(
        enc_v1,
        vec![0x02, 1, 1, 1, 1, 1, 0, 0, 0]
    );
    assert_eq!(
        SessionMessage::decode(ChannelId::Control, &enc_v1).unwrap(),
        v1_grant
    );

    // Legacy v1 8-byte PermissionRequest decodes with full_drive_access == false
    let legacy_req_bytes = vec![0x01, 1, 0, 1, 0, 1, 0, 0, 1];
    assert_eq!(
        SessionMessage::decode(ChannelId::Control, &legacy_req_bytes).unwrap(),
        SessionMessage::PermissionRequest {
            requested: PermissionProfile {
                view_screen: true,
                mouse_keyboard: false,
                audio: true,
                clipboard: false,
                file_transfer: true,
                privacy_screen: false,
                tcp_tunnel: false,
                view_only: true,
                full_drive_access: false,
            }
        }
    );

    // 3. When full_drive_access == true, 9th bool is appended (1 tag + 9 bools = 10 bytes) and roundtrips cleanly
    let full_drive_grant = SessionMessage::PermissionGrant {
        granted: PermissionProfile {
            full_drive_access: true,
            ..PermissionProfile::interactive_default()
        },
    };
    let enc_v2 = full_drive_grant.encode().unwrap();
    assert_eq!(enc_v2.len(), 10);
    assert_eq!(enc_v2[9], 1);
    assert_eq!(
        SessionMessage::decode(ChannelId::Control, &enc_v2).unwrap(),
        full_drive_grant
    );

    let full_drive_req = SessionMessage::PermissionRequest {
        requested: PermissionProfile {
            full_drive_access: true,
            ..PermissionProfile::view_only_default()
        },
    };
    let enc_req_v2 = full_drive_req.encode().unwrap();
    assert_eq!(enc_req_v2.len(), 10);
    assert_eq!(
        SessionMessage::decode(ChannelId::Control, &enc_req_v2).unwrap(),
        full_drive_req
    );

    // 4. Reject invalid 9th boolean byte and trailing extra bytes
    let invalid_bool = vec![0x02, 1, 1, 1, 1, 1, 0, 0, 0, 0x02];
    assert_eq!(
        SessionMessage::decode(ChannelId::Control, &invalid_bool),
        Err(ProtoError::MalformedPayload("invalid boolean byte"))
    );
    let trailing_extra = vec![0x02, 1, 1, 1, 1, 1, 0, 0, 0, 1, 0];
    assert_eq!(
        SessionMessage::decode(ChannelId::Control, &trailing_extra),
        Err(ProtoError::TrailingBytes(1))
    );
}

#[test]
fn full_drive_path_adversarial_matrix() {
    assert!(is_drive_or_absolute_path(DRIVES_ROOT_PATH));
    assert!(is_drive_or_absolute_path("C:\\"));
    assert!(is_drive_or_absolute_path("D:/docs"));
    assert!(is_drive_or_absolute_path("E:rel.txt"));
    assert!(is_drive_or_absolute_path("\\\\server\\share"));
    assert!(!is_drive_or_absolute_path("docs/report.pdf"));

    assert_eq!(validate_full_drive_path("c:\\").unwrap(), "C:\\");
    assert_eq!(validate_full_drive_path("d:/").unwrap(), "D:\\");
    assert_eq!(
        validate_full_drive_path("e:/Work/2026/Report.pdf").unwrap(),
        "E:\\Work\\2026\\Report.pdf"
    );

    let mut over_len = String::from("C:\\");
    over_len.push_str(&"a".repeat(4100));

    let adversarial = [
        "",
        over_len.as_str(),
        "relative/file.txt",
        "C:",
        "C:relative.txt",
        "1:\\bad_drive",
        "/etc/passwd",
        "\\Windows\\System32",
        "\\\\server\\share\\payload.exe",
        "//server/share/payload.exe",
        "\\\\.\\C:\\Windows\\win.ini",
        "\\\\.\\PhysicalDrive0",
        "\\\\?\\C:\\Windows\\win.ini",
        "\\??\\C:\\Windows\\win.ini",
        "C:\\Users\\test\\file.txt:Zone.Identifier",
        "C:\\Users\\test\0\\file.txt",
        "C:\\Users\\test\r\\file.txt",
        "C:\\Users\\test\n\\file.txt",
        "C:\\Users\\.",
        "C:\\Users\\..",
        "C:\\Users\\Alice\\..\\Administrator",
        "C:\\Users\\trailing ",
        "C:\\Users\\trailing.",
        "C:\\Users\\CON",
        "C:\\Users\\prn.txt",
        "C:\\Users\\Aux.log",
        "C:\\Users\\NUL",
        "C:\\Users\\COM1",
        "C:\\Users\\com9.bin",
        "C:\\Users\\LPT1",
        "C:\\Users\\lpt9.dat",
        "C:\\Users\\",
        "C:\\\\Users",
    ];
    for bad in adversarial {
        assert!(
            validate_full_drive_path(bad).is_err(),
            "expected validate_full_drive_path to reject {bad:?}"
        );
    }

    for protected in [
        "C:\\Windows",
        "D:\\windows\\System32\\cmd.exe",
        "E:\\Program Files\\Vendor\\app.exe",
        "F:\\Program Files (x86)\\Vendor\\app.dll",
        "C:\\ProgramData\\Microsoft\\Crypto\\key",
        "D:\\Recovery\\WindowsRE\\Winre.wim",
        "E:\\$Recycle.Bin\\S-1-5-21\\item",
        "C:\\System Volume Information\\MountPointManagerRemoteDatabase",
        "C:\\bootmgr",
        "D:\\pagefile.sys",
        "E:\\hiberfil.sys",
        "F:\\swapfile.sys",
    ] {
        assert!(
            is_protected_system_write_path(protected),
            "expected protected write rejection for {protected:?}"
        );
    }

    assert!(!is_protected_system_write_path("D:\\Users\\Alice\\Desktop\\file.txt"));
    assert!(!is_protected_system_write_path("C:\\ProgramData\\KConnect\\data.bin"));
}
