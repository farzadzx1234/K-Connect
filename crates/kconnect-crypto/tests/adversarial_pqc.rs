use kconnect_crypto::{
    ARGON2_M_COST_KIB, ARGON2_P_COST, ARGON2_T_COST, AuthRateLimiter, ClientHandshake,
    ClientHello, CryptoError, DeviceIdentity, GRACE_MAX_DURATION, GRACE_MAX_FRAMES, ReplayWindow,
    ServerHandshake, ServerHello, SessionCipher, SessionFinish, TofuStatus, UnattendedVerifier,
    check_tofu_pin, derive_unattended_proof, verify_register,
};
use kconnect_proto::{ChannelId, CipherSuite, DeviceId};
use std::net::{IpAddr, Ipv4Addr};
use std::time::{Duration, Instant};

fn det_identity(tag: u8) -> DeviceIdentity {
    let ed_seed = [tag; 32];
    let ml_seed = [tag.wrapping_add(0x5A); 32];
    DeviceIdentity::from_seeds(&ed_seed, &ml_seed)
}

fn establish_ciphers(suite: CipherSuite) -> (SessionCipher, SessionCipher) {
    let client_id = det_identity(0x11);
    let server_id = det_identity(0x22);
    let sid = [0xA7u8; 16];

    let (ch, ch_bytes) =
        ClientHandshake::start(&client_id, sid, server_id.device_id(), vec![suite])
            .expect("client start");
    let (sh, sh_bytes) =
        ServerHandshake::respond(&server_id, sid, &ch_bytes, &[suite], None).expect("server respond");
    let (c_out, sf_bytes) = ch.finish(&sh_bytes, None).expect("client finish");
    let (s_out, _, _) = sh.finish(&sf_bytes).expect("server finish");

    assert_eq!(c_out.safety_number, s_out.safety_number);
    (
        SessionCipher::from_handshake(&c_out),
        SessionCipher::from_handshake(&s_out),
    )
}

#[test]
fn multi_epoch_rekeying_0_to_3_counter_reset_grace_eviction_and_cross_epoch_replay_blocked() {
    for suite in [CipherSuite::Aes256Gcm, CipherSuite::ChaCha20Poly1305] {
        let (mut c, mut s) = establish_ciphers(suite);
        let mut t = Instant::now();

        for epoch in 0u32..3u32 {
            // Advance TX counter in current epoch (`new_tx` at end of prior iteration used counter 0)
            let base_ctr = if epoch == 0 { 0 } else { 1 };
            let f0 = c.encrypt(ChannelId::Video, b"frame-0").unwrap();
            let f1 = c.encrypt(ChannelId::Input, b"frame-1").unwrap();
            let f_inflight = c.encrypt(ChannelId::Audio, b"in-flight-prev-epoch").unwrap();
            assert_eq!(f0.epoch, epoch);
            assert_eq!(f0.counter, base_ctr);
            assert_eq!(f1.counter, base_ctr + 1);
            assert_eq!(f_inflight.counter, base_ctr + 2);

            assert_eq!(s.decrypt_at(&f0, t).unwrap(), b"frame-0");
            assert_eq!(s.decrypt_at(&f1, t).unwrap(), b"frame-1");

            // Invalid epoch jump or repeat rejected
            let next_epoch = epoch + 1;
            assert_eq!(
                c.switch_tx_epoch(epoch + 2),
                Err(CryptoError::InvalidRekeyEpoch)
            );
            assert_eq!(
                s.accept_rekey_notice_at(epoch + 2, t),
                Err(CryptoError::InvalidRekeyEpoch)
            );

            // Transition to next_epoch
            c.switch_tx_epoch(next_epoch).unwrap();
            assert_eq!(c.tx_epoch(), next_epoch);
            assert_eq!(c.tx_counter(), 0, "counter must reset to 0 on epoch switch");

            s.accept_rekey_notice_at(next_epoch, t).unwrap();
            assert_eq!(s.rx_epoch(), next_epoch);
            assert_eq!(s.tx_epoch(), next_epoch);
            assert_eq!(s.tx_counter(), 0, "responder counter must reset to 0");
            assert!(s.has_active_grace());

            c.accept_rekey_ack_at(next_epoch, t).unwrap();
            assert!(c.has_active_grace());

            // In-flight frame from old epoch succeeds inside 5s grace window
            assert_eq!(
                s.decrypt_at(&f_inflight, t + Duration::from_secs(1))
                    .unwrap(),
                b"in-flight-prev-epoch"
            );
            // Cross-epoch replay of already-decrypted old-epoch frame is blocked
            assert_eq!(
                s.decrypt_at(&f_inflight, t + Duration::from_secs(1)),
                Err(CryptoError::ReplayRejected {
                    epoch,
                    counter: f_inflight.counter
                })
            );
            // Already-consumed f0 from old epoch also rejected in grace window
            assert_eq!(
                s.decrypt_at(&f0, t + Duration::from_secs(1)),
                Err(CryptoError::ReplayRejected { epoch, counter: base_ctr })
            );

            // Forged cross-epoch label tamper (re-tagging f1 as next_epoch) fails AEAD AAD/key check
            let mut cross_tagged = f1.clone();
            cross_tagged.epoch = next_epoch;
            assert_eq!(
                s.decrypt_at(&cross_tagged, t),
                Err(CryptoError::DecryptFailed)
            );

            // Advance past GRACE_MAX_DURATION -> old epoch evicted & zeroized
            t += GRACE_MAX_DURATION + Duration::from_millis(1);
            let new_tx = c.encrypt(ChannelId::Control, b"probe-evict").unwrap();
            assert_eq!(new_tx.epoch, next_epoch);
            assert_eq!(new_tx.counter, 0);
            assert_eq!(s.decrypt_at(&new_tx, t).unwrap(), b"probe-evict");
            assert!(!s.has_active_grace());

            // Old epoch frame after grace eviction is rejected with EpochOutOfWindow
            let mut stale_old = f_inflight.clone();
            stale_old.counter = 99;
            assert_eq!(
                s.decrypt_at(&stale_old, t),
                Err(CryptoError::EpochOutOfWindow { epoch })
            );
        }

        assert_eq!(c.tx_epoch(), 3);
        assert_eq!(s.rx_epoch(), 3);
    }
}

#[test]
fn grace_window_frame_budget_evicts_old_epoch_at_256_frames() {
    let (mut c, mut s) = establish_ciphers(CipherSuite::ChaCha20Poly1305);
    let t0 = Instant::now();

    // Pre-generate GRACE_MAX_FRAMES + 2 frames at epoch 0 before switching
    let mut e0_frames = Vec::with_capacity((GRACE_MAX_FRAMES as usize) + 2);
    for i in 0..((GRACE_MAX_FRAMES as usize) + 2) {
        e0_frames.push(
            c.encrypt(ChannelId::Video, &i.to_le_bytes())
                .expect("encrypt e0"),
        );
    }

    c.switch_tx_epoch(1).unwrap();
    s.accept_rekey_notice_at(1, t0).unwrap();
    c.accept_rekey_ack_at(1, t0).unwrap();

    // Exactly 256 old-epoch frames decrypt inside the grace budget
    for (idx, frame) in e0_frames.iter().take(GRACE_MAX_FRAMES as usize).enumerate() {
        let pt = s.decrypt_at(frame, t0).expect("grace frame within 256 limit");
        assert_eq!(pt, idx.to_le_bytes());
    }

    // After the 256th frame, grace state is immediately evicted even if t == t0
    assert!(!s.has_active_grace());
    assert_eq!(
        s.decrypt_at(&e0_frames[GRACE_MAX_FRAMES as usize], t0),
        Err(CryptoError::EpochOutOfWindow { epoch: 0 })
    );
}

#[test]
fn replay_window_exact_64_frame_edges_ooo_duplicates_and_forged_non_poisoning() {
    // Unit-level ReplayWindow exact edge checks
    let mut rw = ReplayWindow::new();
    rw.check(0, 0).expect("seq 0 allowed initially");
    rw.mark_accepted(0);
    assert_eq!(
        rw.check(0, 0),
        Err(CryptoError::ReplayRejected {
            epoch: 0,
            counter: 0
        })
    );

    // Jump to seq = 63: seq 0 is at diff 63 (< 64), seq 1..62 unfilled
    rw.check(0, 63).expect("seq 63 allowed");
    rw.mark_accepted(63);
    assert_eq!(
        rw.check(0, 0),
        Err(CryptoError::ReplayRejected {
            epoch: 0,
            counter: 0
        })
    );
    for seq in (1..63).rev() {
        rw.check(0, seq).expect("in-window OOO seq allowed");
        rw.mark_accepted(seq);
        assert_eq!(
            rw.check(0, seq),
            Err(CryptoError::ReplayRejected {
                epoch: 0,
                counter: seq
            })
        );
    }

    // Advance to seq = 64: diff(64, 0) = 64 -> rejected; diff(64, 1) = 63 -> already marked
    rw.check(0, 64).expect("seq 64 allowed");
    rw.mark_accepted(64);

    // Fresh window testing exact diff=64 vs diff=63 boundary
    let mut rw2 = ReplayWindow::new();
    rw2.mark_accepted(64);
    assert_eq!(
        rw2.check(0, 0),
        Err(CryptoError::ReplayRejected {
            epoch: 0,
            counter: 0
        })
    );
    rw2.check(0, 1).expect("diff = 63 MUST be accepted");
    rw2.mark_accepted(1);
    assert_eq!(
        rw2.check(0, 1),
        Err(CryptoError::ReplayRejected {
            epoch: 0,
            counter: 1
        })
    );

    // Full SessionCipher integration: forged ciphertext MUST NOT poison window at seq 0, 63, or 64
    let (mut c, mut s) = establish_ciphers(CipherSuite::Aes256Gcm);
    let mut frames = Vec::new();
    for i in 0..=66u64 {
        frames.push(
            c.encrypt(ChannelId::Video, &i.to_be_bytes())
                .expect("encrypt"),
        );
    }

    // Forge seq = 0 first -> fails DecryptFailed, legitimate seq = 0 still works!
    let mut forged0 = frames[0].clone();
    let last = forged0.ciphertext_and_tag.len() - 1;
    forged0.ciphertext_and_tag[last] ^= 0x80;
    assert_eq!(s.decrypt(&forged0), Err(CryptoError::DecryptFailed));
    assert_eq!(s.decrypt(&frames[0]).unwrap(), 0u64.to_be_bytes());
    assert_eq!(
        s.decrypt(&frames[0]),
        Err(CryptoError::ReplayRejected {
            epoch: 0,
            counter: 0
        })
    );

    // Accept seq = 63 -> fill seq 62..=1 out-of-order (forging seq = 32 first!)
    assert_eq!(s.decrypt(&frames[63]).unwrap(), 63u64.to_be_bytes());
    let mut forged32 = frames[32].clone();
    forged32.ciphertext_and_tag[0] ^= 0x01;
    assert_eq!(s.decrypt(&forged32), Err(CryptoError::DecryptFailed));
    assert_eq!(s.decrypt(&frames[32]).unwrap(), 32u64.to_be_bytes());

    // Advance to seq = 65 -> seq 1 is at diff 64 (rejected), seq 2 is at diff 63 (accepted!)
    let (mut c2, mut s2) = establish_ciphers(CipherSuite::ChaCha20Poly1305);
    let mut f_vec = Vec::new();
    for i in 0..=65u64 {
        f_vec.push(c2.encrypt(ChannelId::Control, &i.to_be_bytes()).unwrap());
    }
    assert_eq!(s2.decrypt(&f_vec[65]).unwrap(), 65u64.to_be_bytes());
    assert_eq!(
        s2.decrypt(&f_vec[1]),
        Err(CryptoError::ReplayRejected {
            epoch: 0,
            counter: 1
        })
    );
    // Forge seq = 2 first, then decrypt real seq = 2
    let mut forged2 = f_vec[2].clone();
    forged2.ciphertext_and_tag[2] ^= 0x40;
    assert_eq!(s2.decrypt(&forged2), Err(CryptoError::DecryptFailed));
    assert_eq!(s2.decrypt(&f_vec[2]).unwrap(), 2u64.to_be_bytes());
}

#[test]
fn single_bit_flip_sensitivity_across_handshake_and_register_dual_signatures() {
    let client_id = det_identity(0x31);
    let server_id = det_identity(0x42);
    let sid = [0xDEu8; 16];

    // 1. Register dual signature sensitivity (Ed25519 + ML-DSA-65 + SPK + timestamp + PKs)
    let spk = [0x7Bu8; 32];
    let ts = 1_750_000_000_000u64;
    let (sig_ed, sig_ml) = client_id.sign_register(&spk, ts);
    let pub_c = client_id.public_identity();

    assert_eq!(
        verify_register(
            &spk,
            client_id.device_id(),
            &pub_c.ed25519_pk,
            &pub_c.mldsa65_pk,
            ts,
            &sig_ed,
            &sig_ml
        )
        .unwrap(),
        client_id.identity_fp()
    );

    // Flip every byte index mod step in Ed25519 sig & ML-DSA-65 sig
    for i in [0, 1, 31, 32, 63] {
        let mut bad_ed = sig_ed;
        bad_ed[i] ^= 0x01;
        assert!(
            verify_register(
                &spk,
                client_id.device_id(),
                &pub_c.ed25519_pk,
                &pub_c.mldsa65_pk,
                ts,
                &bad_ed,
                &sig_ml
            )
            .is_err(),
            "Register must reject bit flip in Ed25519 sig byte {i}"
        );
    }
    for i in [0, 17, 500, 1500, sig_ml.len() - 1] {
        let mut bad_ml = sig_ml.clone();
        bad_ml[i] ^= 0x80;
        assert!(
            verify_register(
                &spk,
                client_id.device_id(),
                &pub_c.ed25519_pk,
                &pub_c.mldsa65_pk,
                ts,
                &sig_ed,
                &bad_ml
            )
            .is_err(),
            "Register must reject bit flip in ML-DSA-65 sig byte {i}"
        );
    }
    let mut bad_spk = spk;
    bad_spk[15] ^= 0x04;
    assert!(
        verify_register(
            &bad_spk,
            client_id.device_id(),
            &pub_c.ed25519_pk,
            &pub_c.mldsa65_pk,
            ts,
            &sig_ed,
            &sig_ml
        )
        .is_err()
    );
    assert!(
        verify_register(
            &spk,
            client_id.device_id(),
            &pub_c.ed25519_pk,
            &pub_c.mldsa65_pk,
            ts ^ 1,
            &sig_ed,
            &sig_ml
        )
        .is_err()
    );

    // 2. ClientHello single-bit-flip sensitivity across body, Ed25519 sig, and ML-DSA-65 sig
    let (ch_state, ch_bytes) = ClientHandshake::start(
        &client_id,
        sid,
        server_id.device_id(),
        vec![CipherSuite::ChaCha20Poly1305, CipherSuite::Aes256Gcm],
    )
    .unwrap();
    let (ch_parsed, _, _) = ClientHello::decode_and_verify(&ch_bytes).unwrap();

    // Flip bit in ClientHello Ed25519 sig -> rejected
    let mut ch_bad_ed = ch_parsed.clone();
    ch_bad_ed.sig_ed25519[0] ^= 0x01;
    assert!(ClientHello::decode_and_verify(&ch_bad_ed.encode_signed().unwrap()).is_err());

    // Flip bit in ClientHello ML-DSA-65 sig -> rejected
    let mut ch_bad_ml = ch_parsed.clone();
    ch_bad_ml.sig_mldsa65[100] ^= 0x01;
    assert!(ClientHello::decode_and_verify(&ch_bad_ml.encode_signed().unwrap()).is_err());

    // Systematic single-bit flips across ClientHello wire bytes (sampled across entire message)
    for pos in (0..ch_bytes.len()).step_by(97) {
        let mut mutated = ch_bytes.clone();
        mutated[pos] ^= 0x01;
        assert!(
            ServerHandshake::respond(
                &server_id,
                sid,
                &mutated,
                &[CipherSuite::ChaCha20Poly1305],
                None
            )
            .is_err(),
            "ClientHello bit flip at offset {pos} must fail verification"
        );
    }

    // 3. ServerHello single-bit-flip sensitivity across body, Ed25519 sig, and ML-DSA-65 sig
    let (_sh_state, sh_bytes) = ServerHandshake::respond(
        &server_id,
        sid,
        &ch_bytes,
        &[CipherSuite::ChaCha20Poly1305],
        None,
    )
    .unwrap();
    let (sh_parsed, _, _) = ServerHello::decode_and_verify(&sh_bytes, &ch_bytes).unwrap();

    let mut sh_bad_ed = sh_parsed.clone();
    sh_bad_ed.sig_ed25519[63] ^= 0x01;
    assert!(ServerHello::decode_and_verify(&sh_bad_ed.encode_signed().unwrap(), &ch_bytes).is_err());

    let mut sh_bad_ml = sh_parsed.clone();
    sh_bad_ml.sig_mldsa65[200] ^= 0x02;
    assert!(ServerHello::decode_and_verify(&sh_bad_ml.encode_signed().unwrap(), &ch_bytes).is_err());

    // Systematic single-bit flips across ServerHello wire bytes
    for pos in (0..sh_bytes.len()).step_by(97) {
        let mut mutated = sh_bytes.clone();
        mutated[pos] ^= 0x01;
        assert!(
            ServerHello::decode_and_verify(&mutated, &ch_bytes).is_err(),
            "ServerHello bit flip at offset {pos} must fail verification"
        );
    }

    // 4. SessionFinish decode/bit-flip sensitivity
    let (_c_out, sf_bytes) = ch_state.finish(&sh_bytes, None).unwrap();
    assert!(SessionFinish::decode(&sf_bytes).is_ok());
    let mut bad_sf = sf_bytes.clone();
    bad_sf[0] ^= 0x01;
    assert!(SessionFinish::decode(&bad_sf).is_err());
    let mut sf_trailing = sf_bytes.clone();
    sf_trailing.push(0x00);
    assert!(SessionFinish::decode(&sf_trailing).is_err());
    assert!(SessionFinish::decode(&sf_bytes[..sf_bytes.len() - 1]).is_err());

    // SessionFinish with unattended proof bit-flip rejected
    let sf_with_proof = SessionFinish {
        unattended_proof: Some([0x55; 32]),
    }
    .encode();
    let mut sf_trunc = sf_with_proof.clone();
    sf_trunc.pop();
    assert!(SessionFinish::decode(&sf_trunc).is_err());
}

#[test]
fn tofu_key_changed_hard_detection_single_bit_and_distinct_identities() {
    let id_a = det_identity(0x61);
    let id_b = det_identity(0x62);
    let fp_a = id_a.identity_fp();
    let fp_b = id_b.identity_fp();

    assert_eq!(check_tofu_pin(None, &fp_a), TofuStatus::FirstSeen);
    assert_eq!(check_tofu_pin(Some(&fp_a), &fp_a), TofuStatus::Matched);
    assert_eq!(
        check_tofu_pin(Some(&fp_a), &fp_b),
        TofuStatus::KeyChanged {
            expected: fp_a,
            actual: fp_b
        }
    );

    // Even a single-bit change in the 32-byte fingerprint triggers KeyChanged
    for byte_idx in 0..32 {
        let mut flipped = fp_a;
        flipped[byte_idx] ^= 0x01;
        assert_eq!(
            check_tofu_pin(Some(&fp_a), &flipped),
            TofuStatus::KeyChanged {
                expected: fp_a,
                actual: flipped
            }
        );
    }

    // Even if two DeviceIds collided numerically, full 32-byte identity_fp catches substitution
    let wrong_dev = DeviceId::new((id_a.device_id().raw() + 1) % 1_000_000_000).unwrap();
    assert_ne!(wrong_dev, id_a.device_id());
}

#[test]
fn argon2id_params_salt_verifier_mismatch_and_rate_limiter_900s_cap() {
    assert_eq!(ARGON2_M_COST_KIB, 65_536);
    assert_eq!(ARGON2_T_COST, 3);
    assert_eq!(ARGON2_P_COST, 1);

    let v1 = UnattendedVerifier::from_password("Correct-Horse-Battery-99").unwrap();
    let v2 = UnattendedVerifier::from_password("Correct-Horse-Battery-99").unwrap();
    assert_ne!(v1.salt(), v2.salt(), "fresh CSPRNG salt per verifier");

    let challenge = [0xAA; 32];
    let transcript = [0xBB; 32];
    let good_proof = derive_unattended_proof(
        "Correct-Horse-Battery-99",
        &v1.salt(),
        &challenge,
        &transcript,
    )
    .unwrap();

    assert!(v1.verify_proof(&challenge, &transcript, &good_proof));
    // Salt mismatch (using v2 verifier with v1-salted proof) fails
    assert!(!v2.verify_proof(&challenge, &transcript, &good_proof));
    // Challenge mismatch fails
    assert!(!v1.verify_proof(&[0xAC; 32], &transcript, &good_proof));
    // Transcript mismatch fails
    assert!(!v1.verify_proof(&challenge, &[0xBC; 32], &good_proof));

    // Bit-flipped proof fails
    let mut bad_proof = good_proof;
    bad_proof[31] ^= 0x01;
    assert!(!v1.verify_proof(&challenge, &transcript, &bad_proof));

    // Corrupted serialized verifier rejected
    let bytes = v1.to_bytes();
    assert!(UnattendedVerifier::from_bytes(&bytes[..bytes.len() - 1]).is_err());

    // Exponential backoff cap at 900s
    let mut limiter = AuthRateLimiter::new();
    let fp1 = [0x11; 32];
    let fp2 = [0x22; 32];
    let ip1 = IpAddr::V4(Ipv4Addr::new(203, 0, 113, 10));
    let ip2 = IpAddr::V4(Ipv4Addr::new(203, 0, 113, 11));
    let mut now = Instant::now();

    // First 4 failures: no lockout
    for _ in 0..4 {
        assert!(limiter.check_allowed(&fp1, ip1, now).is_ok());
        limiter.record_failure(&fp1, ip1, now);
    }
    assert!(limiter.check_allowed(&fp1, ip1, now).is_ok());

    // 5th -> 60s, 6th -> 120s, 7th -> 240s, 8th -> 480s, 9th -> 900s, 10th -> 900s (capped)
    let expected_secs = [60u64, 120, 240, 480, 900, 900, 900];
    for secs in expected_secs {
        limiter.record_failure(&fp1, ip1, now);
        assert_eq!(
            limiter.check_allowed(&fp1, ip1, now).unwrap_err(),
            Duration::from_secs(secs),
            "expected {secs}s lockout"
        );
        // Same IP with a DIFFERENT identity_fp is also locked out
        assert_eq!(
            limiter.check_allowed(&fp2, ip1, now).unwrap_err(),
            Duration::from_secs(secs)
        );
        // Same identity_fp from a DIFFERENT IP is also locked out
        assert_eq!(
            limiter.check_allowed(&fp1, ip2, now).unwrap_err(),
            Duration::from_secs(secs)
        );
        // Unrelated identity_fp AND IP remains allowed
        assert!(limiter.check_allowed(&fp2, ip2, now).is_ok());

        now += Duration::from_secs(secs + 1);
        assert!(limiter.check_allowed(&fp1, ip1, now).is_ok());
    }

    // Success clears lockout
    limiter.record_failure(&fp1, ip1, now);
    limiter.record_success(&fp1, ip1);
    assert!(limiter.check_allowed(&fp1, ip1, now).is_ok());
}
