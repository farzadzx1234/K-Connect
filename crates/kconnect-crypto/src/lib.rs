//! Platform-agnostic Hybrid PQC identity, handshake, AEAD session cipher,
//! Argon2id unattended authentication, and secret keystore for K-Connect.

pub mod cipher;
pub mod error;
pub mod handshake;
pub mod identity;
pub mod keystore;
pub mod unattended;

pub use cipher::{
    GRACE_MAX_DURATION, GRACE_MAX_FRAMES, REKEY_MAX_AGE, REKEY_MAX_BYTES, REKEY_MAX_FRAMES,
    ReplayWindow, SessionCipher, SessionRole,
};
pub use error::CryptoError;
pub use handshake::{
    ClientHandshake, ClientHello, HandshakeOutcome, MLKEM768_CT_BYTES, MLKEM768_EK_BYTES,
    REKEY_SECRET_BYTES, ServerHandshake, ServerHello, SessionFinish, TofuStatus, check_tofu_pin,
    format_safety_number,
};
pub use identity::{
    DeviceIdentity, MLDSA65_PUBLIC_KEY_BYTES, MLDSA65_SIGNATURE_BYTES, PublicIdentity,
    compute_identity_fp, verify_lan_beacon, verify_register, verify_takeover_ed25519,
};
#[cfg(all(windows, feature = "dpapi"))]
pub use keystore::DpapiKeyStore;
pub use keystore::{DpapiScope, EncryptedFileKeyStore, KeyStore, MemoryKeyStore};
pub use unattended::{
    ARGON2_M_COST_KIB, ARGON2_P_COST, ARGON2_T_COST, AuthRateLimiter, UNATTENDED_KEY_LEN,
    UNATTENDED_SALT_LEN, UnattendedVerifier, compute_challenge_proof, derive_argon2id_key,
    derive_unattended_proof,
};

#[cfg(test)]
mod tests {
    use super::*;
    use kconnect_proto::{ChannelId, CipherSuite, DeviceId, LanDiscoveryBeacon};
    use std::net::{IpAddr, Ipv4Addr};
    use std::time::{Duration, Instant};

    #[test]
    fn identity_register_and_lan_beacon_dual_sigs() {
        let id = DeviceIdentity::generate().expect("generate id");
        let spk = [0x55u8; 32];
        let ts = 1_700_000_000_000u64;
        let (sig_ed, sig_ml) = id.sign_register(&spk, ts);

        let fp = verify_register(
            &spk,
            id.device_id(),
            &id.public_identity().ed25519_pk,
            &id.public_identity().mldsa65_pk,
            ts,
            &sig_ed,
            &sig_ml,
        )
        .expect("verify register");
        assert_eq!(fp, id.identity_fp());

        // Tamper Ed25519 signature -> reject
        let mut bad_ed = sig_ed;
        bad_ed[0] ^= 0xFF;
        assert!(verify_register(
            &spk,
            id.device_id(),
            &id.public_identity().ed25519_pk,
            &id.public_identity().mldsa65_pk,
            ts,
            &bad_ed,
            &sig_ml,
        )
        .is_err());

        // Tamper ML-DSA-65 signature -> reject
        let mut bad_ml = sig_ml.clone();
        bad_ml[10] ^= 0xFF;
        assert!(verify_register(
            &spk,
            id.device_id(),
            &id.public_identity().ed25519_pk,
            &id.public_identity().mldsa65_pk,
            ts,
            &sig_ed,
            &bad_ml,
        )
        .is_err());

        // Spoofed DeviceId -> reject
        let wrong_dev = DeviceId::new((id.device_id().raw() + 1) % 1_000_000_000).unwrap();
        assert!(matches!(
            verify_register(
                &spk,
                wrong_dev,
                &id.public_identity().ed25519_pk,
                &id.public_identity().mldsa65_pk,
                ts,
                &sig_ed,
                &sig_ml,
            ),
            Err(CryptoError::DeviceIdMismatch)
        ));

        // LAN beacon sign & verify
        let mut beacon = LanDiscoveryBeacon {
            protocol_version: 1,
            device_id: id.device_id(),
            display_name: "Lab PC".into(),
            listen_port: 7444,
            capability_flags: 3,
            timestamp_ms: ts,
            ed25519_pk: [0u8; 32],
            mldsa65_pk: Vec::new(),
            sig_ed25519: [0u8; 64],
            sig_mldsa65: Vec::new(),
        };
        id.sign_lan_beacon(&mut beacon).expect("sign beacon");
        assert_eq!(verify_lan_beacon(&beacon).expect("verify beacon"), id.identity_fp());
        beacon.listen_port = 7445;
        assert!(verify_lan_beacon(&beacon).is_err());

        // Takeover Ed25519 challenge-response sign & verify
        let nonce = [0x9Au8; 32];
        let takeover_sig = id.sign_takeover(&spk, &nonce);
        verify_takeover_ed25519(
            &spk,
            id.device_id(),
            &id.public_identity().ed25519_pk,
            &nonce,
            &takeover_sig,
        )
        .expect("verify takeover");

        // Wrong nonce / spk / device_id / tampered signature / wrong pk must fail
        assert!(verify_takeover_ed25519(
            &spk,
            id.device_id(),
            &id.public_identity().ed25519_pk,
            &[0x9Bu8; 32],
            &takeover_sig,
        )
        .is_err());
        assert!(verify_takeover_ed25519(
            &[0x56u8; 32],
            id.device_id(),
            &id.public_identity().ed25519_pk,
            &nonce,
            &takeover_sig,
        )
        .is_err());
        assert!(verify_takeover_ed25519(
            &spk,
            wrong_dev,
            &id.public_identity().ed25519_pk,
            &nonce,
            &takeover_sig,
        )
        .is_err());
        let mut bad_takeover = takeover_sig;
        bad_takeover[0] ^= 0xFF;
        assert!(verify_takeover_ed25519(
            &spk,
            id.device_id(),
            &id.public_identity().ed25519_pk,
            &nonce,
            &bad_takeover,
        )
        .is_err());
        let other_id = DeviceIdentity::generate().expect("other id");
        assert!(verify_takeover_ed25519(
            &spk,
            id.device_id(),
            &other_id.public_identity().ed25519_pk,
            &nonce,
            &takeover_sig,
        )
        .is_err());
    }

    #[test]
    fn hybrid_handshake_sas_tofu_and_tamper_rejection() {
        let client_id = DeviceIdentity::generate().expect("client id");
        let server_id = DeviceIdentity::generate().expect("server id");
        let session_id = [0x22u8; 16];

        let (ch_state, ch_bytes) = ClientHandshake::start(
            &client_id,
            session_id,
            server_id.device_id(),
            vec![CipherSuite::ChaCha20Poly1305, CipherSuite::Aes256Gcm],
        )
        .expect("client start");

        // Tampered ClientHello rejected by server
        let mut tampered_ch = ch_bytes.clone();
        let last = tampered_ch.len() - 1;
        tampered_ch[last] ^= 0x01;
        assert!(
            ServerHandshake::respond(
                &server_id,
                session_id,
                &tampered_ch,
                &[CipherSuite::Aes256Gcm],
                None,
            )
            .is_err()
        );

        let (sh_state, sh_bytes) = ServerHandshake::respond(
            &server_id,
            session_id,
            &ch_bytes,
            &[CipherSuite::Aes256Gcm],
            None,
        )
        .expect("server respond");

        // Wrong-identity / MITM check (impersonator tries to reply as server_id)
        let mitm_id = DeviceIdentity::generate().expect("mitm id");
        let (_, wrong_ch) = ClientHandshake::start(
            &client_id,
            session_id,
            mitm_id.device_id(),
            vec![CipherSuite::Aes256Gcm],
        )
        .expect("wrong ch");
        assert!(matches!(
            ServerHandshake::respond(
                &server_id,
                session_id,
                &wrong_ch,
                &[CipherSuite::Aes256Gcm],
                None
            ),
            Err(CryptoError::DeviceIdMismatch)
        ));

        // Tampered ServerHello rejected by client
        let mut tampered_sh = sh_bytes.clone();
        let sh_last = tampered_sh.len() - 1;
        tampered_sh[sh_last] ^= 0x01;
        let (ch_state2, ch_bytes2) = ClientHandshake::start(
            &client_id,
            session_id,
            server_id.device_id(),
            vec![CipherSuite::Aes256Gcm],
        )
        .expect("ch2");
        let (_, sh_bytes2) = ServerHandshake::respond(
            &server_id,
            session_id,
            &ch_bytes2,
            &[CipherSuite::Aes256Gcm],
            None,
        )
        .expect("sh2");
        let mut bad_sh2 = sh_bytes2;
        bad_sh2[100] ^= 0xFF;
        assert!(ch_state2.finish(&bad_sh2, None).is_err());

        // Complete valid handshake
        let (client_out, finish_bytes) = ch_state.finish(&sh_bytes, None).expect("client finish");
        let (server_out, proof, challenge) = sh_state.finish(&finish_bytes).expect("server finish");
        assert!(proof.is_none());
        assert!(challenge.is_none());

        assert_eq!(client_out.cipher_suite, CipherSuite::Aes256Gcm);
        assert_eq!(client_out.safety_number, server_out.safety_number);
        assert_eq!(client_out.safety_number.len(), 35); // 6*5 + 5 spaces
        assert_eq!(client_out.c2s_key.as_ref(), server_out.c2s_key.as_ref());
        assert_eq!(client_out.s2c_key.as_ref(), server_out.s2c_key.as_ref());
        assert_eq!(
            client_out.rekey_secret.as_ref(),
            server_out.rekey_secret.as_ref()
        );
        assert_eq!(client_out.peer_fp, server_id.identity_fp());
        assert_eq!(server_out.peer_fp, client_id.identity_fp());

        // TOFU pin check
        assert_eq!(
            check_tofu_pin(None, &client_out.peer_fp),
            TofuStatus::FirstSeen
        );
        assert_eq!(
            check_tofu_pin(Some(&server_id.identity_fp()), &client_out.peer_fp),
            TofuStatus::Matched
        );
        assert!(matches!(
            check_tofu_pin(Some(&mitm_id.identity_fp()), &client_out.peer_fp),
            TofuStatus::KeyChanged { .. }
        ));
    }

    #[test]
    fn x25519_all_zero_non_contributory_rejected() {
        let mut rng = rand_core::UnwrapErr(getrandom::SysRng);
        let sk = x25519_dalek::EphemeralSecret::random_from_rng(&mut rng);
        let zero_pk = x25519_dalek::PublicKey::from([0u8; 32]);
        let ss = sk.diffie_hellman(&zero_pk);
        assert!(!ss.was_contributory());
    }

    #[test]
    fn session_cipher_seq0_ooo_replay_aad_and_rekey_grace() {
        let client_id = DeviceIdentity::generate().expect("client");
        let server_id = DeviceIdentity::generate().expect("server");
        let sid = [0x99u8; 16];

        let (ch, ch_bytes) = ClientHandshake::start(
            &client_id,
            sid,
            server_id.device_id(),
            vec![CipherSuite::ChaCha20Poly1305],
        )
        .expect("ch");
        let (sh, sh_bytes) = ServerHandshake::respond(
            &server_id,
            sid,
            &ch_bytes,
            &[CipherSuite::ChaCha20Poly1305],
            None,
        )
        .expect("sh");
        let (c_out, sf) = ch.finish(&sh_bytes, None).expect("c finish");
        let (s_out, _, _) = sh.finish(&sf).expect("s finish");

        let mut c_cipher = SessionCipher::from_handshake(&c_out);
        let mut s_cipher = SessionCipher::from_handshake(&s_out);

        // Encrypt frames 0, 1, 2, 3
        let f0 = c_cipher.encrypt(ChannelId::Control, b"m0").expect("e0");
        let f1 = c_cipher.encrypt(ChannelId::Video, b"m1").expect("e1");
        let f2 = c_cipher.encrypt(ChannelId::Audio, b"m2").expect("e2");
        let f3 = c_cipher.encrypt(ChannelId::Input, b"m3").expect("e3");
        assert_eq!(f0.counter, 0);
        assert_eq!(f3.counter, 3);

        // Accept seq == 0 first, then out-of-order 3, 1, 2
        assert_eq!(s_cipher.decrypt(&f0).expect("d0"), b"m0");
        assert_eq!(s_cipher.decrypt(&f3).expect("d3"), b"m3");
        assert_eq!(s_cipher.decrypt(&f1).expect("d1"), b"m1");

        // Forged ciphertext at seq == 2 MUST fail AND must NOT mark seq == 2 as replayed!
        let mut forged_f2 = f2.clone();
        forged_f2.ciphertext_and_tag[0] ^= 0xFF;
        assert!(matches!(
            s_cipher.decrypt(&forged_f2),
            Err(CryptoError::DecryptFailed)
        ));
        // Legitimate f2 still succeeds!
        assert_eq!(s_cipher.decrypt(&f2).expect("d2"), b"m2");

        // Replay of seq == 0 and seq == 2 rejected
        assert!(matches!(
            s_cipher.decrypt(&f0),
            Err(CryptoError::ReplayRejected {
                epoch: 0,
                counter: 0
            })
        ));
        assert!(matches!(
            s_cipher.decrypt(&f2),
            Err(CryptoError::ReplayRejected {
                epoch: 0,
                counter: 2
            })
        ));

        // AAD tamper (changing channel_id) rejected
        let mut bad_aad = c_cipher.encrypt(ChannelId::Control, b"aad").expect("e4");
        bad_aad.channel_id = ChannelId::Chat;
        assert!(matches!(
            s_cipher.decrypt(&bad_aad),
            Err(CryptoError::DecryptFailed)
        ));

        // Too-old frame outside 64-frame window rejected
        for i in 0..70u8 {
            let f = c_cipher.encrypt(ChannelId::Video, &[i]).expect("fill");
            if i == 69 {
                assert_eq!(s_cipher.decrypt(&f).expect("d69"), vec![69]);
            }
        }
        let stale = c_cipher.encrypt(ChannelId::Video, b"stale").expect("stale");
        // Advance window past `stale`
        for _ in 0..65 {
            let f = c_cipher.encrypt(ChannelId::Video, b"adv").expect("adv");
            let _ = s_cipher.decrypt(&f).expect("d_adv");
        }
        assert!(matches!(
            s_cipher.decrypt(&stale),
            Err(CryptoError::ReplayRejected { .. })
        ));

        // Synchronized rekeying (epoch 0 -> epoch 1)
        let delayed_e0 = c_cipher
            .encrypt(ChannelId::Control, b"in-flight-e0")
            .expect("in flight");
        let t0 = Instant::now();
        c_cipher.switch_tx_epoch(1).expect("c switch tx 1");
        assert_eq!(c_cipher.tx_epoch(), 1);
        assert_eq!(c_cipher.tx_counter(), 0);

        s_cipher
            .accept_rekey_notice_at(1, t0)
            .expect("s accept notice 1");
        assert_eq!(s_cipher.rx_epoch(), 1);
        assert_eq!(s_cipher.tx_epoch(), 1);
        assert_eq!(s_cipher.tx_counter(), 0);
        assert!(s_cipher.has_active_grace());

        // Responder encrypts RekeyAck under epoch 1 BEFORE initiator calls accept_rekey_ack_at:
        let s_e1 = s_cipher.encrypt(ChannelId::Control, b"e1-s2c-ack").expect("e1 s2c");
        assert_eq!(s_e1.epoch, 1);
        assert_eq!(s_e1.counter, 0);

        // Forged epoch-1 frame must fail authentication AND must NOT promote rx_pending or poison replay!
        let mut forged_e1 = s_e1.clone();
        forged_e1.ciphertext_and_tag[0] ^= 0xFF;
        assert!(matches!(
            c_cipher.decrypt_at(&forged_e1, t0),
            Err(CryptoError::DecryptFailed)
        ));
        assert_eq!(c_cipher.rx_epoch(), 0);

        // Initiator decrypts RekeyAck encrypted under epoch 1 via rx_pending, promoting rx_active -> 1
        assert_eq!(c_cipher.decrypt_at(&s_e1, t0).expect("d e1 s2c"), b"e1-s2c-ack");
        assert_eq!(c_cipher.rx_epoch(), 1);
        assert!(c_cipher.has_active_grace());

        // Calling accept_rekey_ack_at afterward succeeds idempotently
        c_cipher
            .accept_rekey_ack_at(1, t0)
            .expect("c accept ack 1");

        // Epoch 1 traffic works at counter = 0
        let c_e1 = c_cipher.encrypt(ChannelId::Control, b"e1-c2s").expect("e1 c2s");
        assert_eq!(c_e1.epoch, 1);
        assert_eq!(c_e1.counter, 0);
        assert_eq!(s_cipher.decrypt_at(&c_e1, t0).expect("d e1 c2s"), b"e1-c2s");

        // Delayed epoch 0 frame succeeds inside 5s grace window
        assert_eq!(
            s_cipher.decrypt_at(&delayed_e0, t0 + Duration::from_secs(2)).expect("grace ok"),
            b"in-flight-e0"
        );
        // Replay of delayed epoch 0 frame still rejected inside grace window
        assert!(matches!(
            s_cipher.decrypt_at(&delayed_e0, t0 + Duration::from_secs(2)),
            Err(CryptoError::ReplayRejected { epoch: 0, .. })
        ));
        // After 5s grace expiry, epoch 0 key is zeroized & evicted
        let late_e0 = c_cipher.encrypt(ChannelId::Control, b"too-late").expect("late");
        // Wait: late_e0 was encrypted at epoch 1 above, so test grace expiry with expired timestamp on epoch 0
        let mut fake_e0 = delayed_e0.clone();
        fake_e0.counter += 1;
        assert!(matches!(
            s_cipher.decrypt_at(&fake_e0, t0 + Duration::from_secs(6)),
            Err(CryptoError::EpochOutOfWindow { epoch: 0 })
        ));
        assert!(!s_cipher.has_active_grace());
        let _ = late_e0;
    }

    #[test]
    fn unattended_argon2id_and_exponential_lockout() {
        let verifier = UnattendedVerifier::from_password("KConnect!Strong#2026").expect("verifier");
        let serialized = verifier.to_bytes();
        let loaded = UnattendedVerifier::from_bytes(serialized.as_ref()).expect("load verifier");

        let client_id = DeviceIdentity::generate().expect("client");
        let server_id = DeviceIdentity::generate().expect("server");
        let sid = [0x77u8; 16];

        let (ch, ch_bytes) = ClientHandshake::start(
            &client_id,
            sid,
            server_id.device_id(),
            vec![CipherSuite::Aes256Gcm],
        )
        .expect("ch");
        let (sh, sh_bytes) = ServerHandshake::respond(
            &server_id,
            sid,
            &ch_bytes,
            &[CipherSuite::Aes256Gcm],
            Some(loaded.salt()),
        )
        .expect("sh");

        let (_c_out, sf_good) = ch
            .finish(&sh_bytes, Some("KConnect!Strong#2026"))
            .expect("good pw finish");
        let (_s_out, proof_good, challenge) = sh.finish(&sf_good).expect("s finish");
        let proof_good = proof_good.expect("proof present");
        let challenge = challenge.expect("challenge present");

        assert!(loaded.verify_proof(&challenge, &_s_out.transcript_hash, &proof_good));

        // Wrong password proof rejected
        let wrong_proof = derive_unattended_proof(
            "WrongPassword!",
            &loaded.salt(),
            &challenge,
            &_s_out.transcript_hash,
        )
        .expect("wrong proof");
        assert!(!loaded.verify_proof(&challenge, &_s_out.transcript_hash, &wrong_proof));

        // AuthRateLimiter exponential lockout
        let mut limiter = AuthRateLimiter::new();
        let fp = client_id.identity_fp();
        let ip = IpAddr::V4(Ipv4Addr::new(198, 51, 100, 42));
        let t0 = Instant::now();

        for _ in 0..4 {
            assert!(limiter.check_allowed(&fp, ip, t0).is_ok());
            limiter.record_failure(&fp, ip, t0);
        }
        // 5th failure triggers 60s lockout
        limiter.record_failure(&fp, ip, t0);
        let err5 = limiter.check_allowed(&fp, ip, t0).unwrap_err();
        assert_eq!(err5, Duration::from_secs(60));

        // 6th failure after lockout doubles to 120s
        let t1 = t0 + Duration::from_secs(61);
        assert!(limiter.check_allowed(&fp, ip, t1).is_ok());
        limiter.record_failure(&fp, ip, t1);
        assert_eq!(
            limiter.check_allowed(&fp, ip, t1).unwrap_err(),
            Duration::from_secs(120)
        );

        // Success clears both fp & ip lockout state
        let t2 = t1 + Duration::from_secs(121);
        limiter.record_success(&fp, ip);
        assert!(limiter.check_allowed(&fp, ip, t2).is_ok());
    }

    #[test]
    fn keystores_roundtrip() {
        let mem = MemoryKeyStore::new();
        assert!(mem.load("device_seed").expect("load empty").is_none());
        mem.store("device_seed", b"super-secret-64-bytes")
            .expect("store");
        assert_eq!(
            mem.load("device_seed").expect("load").unwrap().as_slice(),
            b"super-secret-64-bytes"
        );
        mem.delete("device_seed").expect("delete");
        assert!(mem.load("device_seed").expect("deleted").is_none());

        let dir = std::env::temp_dir().join(format!(
            "kconnect_crypto_ks_{}",
            std::process::id()
        ));
        let file_ks = EncryptedFileKeyStore::new(&dir, [0x44u8; 32]).expect("file ks");
        file_ks.store("id_key", b"secret-material").expect("store file");
        assert_eq!(
            file_ks.load("id_key").expect("load file").unwrap().as_slice(),
            b"secret-material"
        );
        file_ks.delete("id_key").expect("delete file");
        let _ = std::fs::remove_dir_all(&dir);

        #[cfg(all(windows, feature = "dpapi"))]
        {
            let dpapi_dir = std::env::temp_dir().join(format!(
                "kconnect_dpapi_ks_{}",
                std::process::id()
            ));
            let dpapi_ks = DpapiKeyStore::new(&dpapi_dir, DpapiScope::CurrentUser)
                .expect("dpapi ks");
            dpapi_ks
                .store("dpapi_seed", b"dpapi-protected-secret")
                .expect("dpapi store");
            assert_eq!(
                dpapi_ks
                    .load("dpapi_seed")
                    .expect("dpapi load")
                    .unwrap()
                    .as_slice(),
                b"dpapi-protected-secret"
            );
            dpapi_ks.delete("dpapi_seed").expect("dpapi delete");
            let _ = std::fs::remove_dir_all(&dpapi_dir);
        }
    }
}
