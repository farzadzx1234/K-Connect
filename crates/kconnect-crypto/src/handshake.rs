use getrandom::SysRng;
use hkdf::Hkdf;
use ml_kem::kem::{Ciphertext, Decapsulate as _, Encapsulate as _, KeyExport as _, Kem as _};
use ml_kem::{EncapsulationKey as MlKemEk, MlKem768};
use rand_core::{Rng as _, UnwrapErr};
use sha2::Sha384;
use subtle::ConstantTimeEq as _;
use x25519_dalek::{EphemeralSecret as X25519Ephemeral, PublicKey as X25519Public};
use zeroize::{Zeroize, ZeroizeOnDrop, Zeroizing};

use kconnect_proto::codec::{BinReader, BinWriter};
use kconnect_proto::{CipherSuite, DeviceId};

use crate::error::CryptoError;
use crate::identity::{
    DeviceIdentity, MLDSA65_PUBLIC_KEY_BYTES, MLDSA65_SIGNATURE_BYTES, PublicIdentity,
};
use crate::unattended::derive_unattended_proof;

/// ML-KEM-768 encapsulation key length in bytes.
pub const MLKEM768_EK_BYTES: usize = 1184;

/// ML-KEM-768 ciphertext length in bytes.
pub const MLKEM768_CT_BYTES: usize = 1088;

/// Length of the HKDF-SHA-384 rekey secret chain state (matches SHA-384 HashLen = 48 B).
pub const REKEY_SECRET_BYTES: usize = 48;

/// TOFU peer verification result against locally saved contacts.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TofuStatus {
    FirstSeen,
    Matched,
    KeyChanged {
        expected: [u8; 32],
        actual: [u8; 32],
    },
}

/// Compare an incoming verified `peer_fp` against an optionally stored trusted fingerprint.
#[must_use]
pub fn check_tofu_pin(expected_fp: Option<&[u8; 32]>, peer_fp: &[u8; 32]) -> TofuStatus {
    match expected_fp {
        None => TofuStatus::FirstSeen,
        Some(exp) => {
            if bool::from(exp.ct_eq(peer_fp)) {
                TofuStatus::Matched
            } else {
                TofuStatus::KeyChanged {
                    expected: *exp,
                    actual: *peer_fp,
                }
            }
        }
    }
}

/// Parsed `ClientHello` wire message.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ClientHello {
    pub session_id: [u8; 16],
    pub target_device_id: DeviceId,
    pub client_eph_x25519_pk: [u8; 32],
    pub client_eph_mlkem768_ek: Vec<u8>,
    pub client_id_ed25519_pk: [u8; 32],
    pub client_id_mldsa65_pk: Vec<u8>,
    pub client_nonce: [u8; 32],
    pub supported_ciphers: Vec<CipherSuite>,
    pub sig_ed25519: [u8; 64],
    pub sig_mldsa65: Vec<u8>,
}

impl ClientHello {
    fn encode_body(&self) -> Result<Vec<u8>, CryptoError> {
        let mut w = BinWriter::with_capacity(3300);
        w.write_u8(1); // handshake msg tag = ClientHello
        w.write_fixed(&self.session_id);
        w.write_u32(self.target_device_id.raw());
        w.write_fixed(&self.client_eph_x25519_pk);
        w.write_bytes(&self.client_eph_mlkem768_ek)?;
        w.write_fixed(&self.client_id_ed25519_pk);
        w.write_bytes(&self.client_id_mldsa65_pk)?;
        w.write_fixed(&self.client_nonce);
        if self.supported_ciphers.is_empty() || self.supported_ciphers.len() > 8 {
            return Err(CryptoError::HandshakeInvalid("invalid cipher list"));
        }
        w.write_u32(self.supported_ciphers.len() as u32);
        for c in &self.supported_ciphers {
            w.write_u8(*c as u8);
        }
        Ok(w.into_vec())
    }

    fn signing_digest(&self, body: &[u8]) -> [u8; 32] {
        let mut h = blake3::Hasher::new();
        h.update(b"kconnect-ch-v1");
        h.update(&self.session_id);
        h.update(&self.target_device_id.raw().to_be_bytes());
        h.update(body);
        *h.finalize().as_bytes()
    }

    pub fn encode_signed(&self) -> Result<Vec<u8>, CryptoError> {
        let body = self.encode_body()?;
        let mut w = BinWriter::with_capacity(body.len() + 64 + 4 + self.sig_mldsa65.len());
        w.write_fixed(&body);
        w.write_fixed(&self.sig_ed25519);
        w.write_bytes(&self.sig_mldsa65)?;
        Ok(w.into_vec())
    }

    pub fn decode_and_verify(bytes: &[u8]) -> Result<(Self, Vec<u8>, PublicIdentity), CryptoError> {
        let mut r = BinReader::new(bytes);
        let tag = r.read_u8()?;
        if tag != 1 {
            return Err(CryptoError::HandshakeInvalid("expected ClientHello tag"));
        }
        let session_id = r.read_array::<16>()?;
        let target_device_id = DeviceId::new(r.read_u32()?)?;
        let client_eph_x25519_pk = r.read_array::<32>()?;
        let client_eph_mlkem768_ek = r.read_bytes(MLKEM768_EK_BYTES)?;
        if client_eph_mlkem768_ek.len() != MLKEM768_EK_BYTES {
            return Err(CryptoError::HandshakeInvalid("invalid ML-KEM-768 ek length"));
        }
        let client_id_ed25519_pk = r.read_array::<32>()?;
        let client_id_mldsa65_pk = r.read_bytes(MLDSA65_PUBLIC_KEY_BYTES)?;
        if client_id_mldsa65_pk.len() != MLDSA65_PUBLIC_KEY_BYTES {
            return Err(CryptoError::HandshakeInvalid("invalid ML-DSA-65 pk length"));
        }
        let client_nonce = r.read_array::<32>()?;
        let cipher_count = r.read_count(8)?;
        if cipher_count == 0 {
            return Err(CryptoError::NoCommonCipherSuite);
        }
        let mut supported_ciphers = Vec::with_capacity(cipher_count);
        for _ in 0..cipher_count {
            supported_ciphers.push(CipherSuite::from_u8(r.read_u8()?)?);
        }
        let sig_ed25519 = r.read_array::<64>()?;
        let sig_mldsa65 = r.read_bytes(MLDSA65_SIGNATURE_BYTES)?;
        r.finish()?;

        let ch = Self {
            session_id,
            target_device_id,
            client_eph_x25519_pk,
            client_eph_mlkem768_ek,
            client_id_ed25519_pk,
            client_id_mldsa65_pk,
            client_nonce,
            supported_ciphers,
            sig_ed25519,
            sig_mldsa65,
        };
        let body = ch.encode_body()?;
        let digest = ch.signing_digest(&body);
        let pub_id =
            PublicIdentity::from_raw(ch.client_id_ed25519_pk, ch.client_id_mldsa65_pk.clone())?;
        pub_id.verify_dual(&digest, &ch.sig_ed25519, &ch.sig_mldsa65)?;

        Ok((ch, bytes.to_vec(), pub_id))
    }
}

/// Parsed `ServerHello` wire message.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ServerHello {
    pub server_eph_x25519_pk: [u8; 32],
    pub mlkem768_ct: Vec<u8>,
    pub server_id_ed25519_pk: [u8; 32],
    pub server_id_mldsa65_pk: Vec<u8>,
    pub server_nonce: [u8; 32],
    pub chosen_cipher: CipherSuite,
    pub unattended_salt_and_challenge: Option<([u8; 16], [u8; 32])>,
    pub sig_ed25519: [u8; 64],
    pub sig_mldsa65: Vec<u8>,
}

impl ServerHello {
    fn encode_body(&self) -> Result<Vec<u8>, CryptoError> {
        let mut w = BinWriter::with_capacity(3300);
        w.write_u8(2); // handshake msg tag = ServerHello
        w.write_fixed(&self.server_eph_x25519_pk);
        w.write_bytes(&self.mlkem768_ct)?;
        w.write_fixed(&self.server_id_ed25519_pk);
        w.write_bytes(&self.server_id_mldsa65_pk)?;
        w.write_fixed(&self.server_nonce);
        w.write_u8(self.chosen_cipher as u8);
        match self.unattended_salt_and_challenge {
            Some((salt, challenge)) => {
                w.write_bool(true);
                w.write_fixed(&salt);
                w.write_fixed(&challenge);
            }
            None => {
                w.write_bool(false);
            }
        }
        Ok(w.into_vec())
    }

    fn signing_digest(client_hello_bytes: &[u8], body: &[u8]) -> [u8; 32] {
        let mut h = blake3::Hasher::new();
        h.update(b"kconnect-sh-v1");
        h.update(client_hello_bytes);
        h.update(body);
        *h.finalize().as_bytes()
    }

    pub fn encode_signed(&self) -> Result<Vec<u8>, CryptoError> {
        let body = self.encode_body()?;
        let mut w = BinWriter::with_capacity(body.len() + 64 + 4 + self.sig_mldsa65.len());
        w.write_fixed(&body);
        w.write_fixed(&self.sig_ed25519);
        w.write_bytes(&self.sig_mldsa65)?;
        Ok(w.into_vec())
    }

    pub fn decode_and_verify(
        bytes: &[u8],
        client_hello_bytes: &[u8],
    ) -> Result<(Self, Vec<u8>, PublicIdentity), CryptoError> {
        let mut r = BinReader::new(bytes);
        let tag = r.read_u8()?;
        if tag != 2 {
            return Err(CryptoError::HandshakeInvalid("expected ServerHello tag"));
        }
        let server_eph_x25519_pk = r.read_array::<32>()?;
        let mlkem768_ct = r.read_bytes(MLKEM768_CT_BYTES)?;
        if mlkem768_ct.len() != MLKEM768_CT_BYTES {
            return Err(CryptoError::HandshakeInvalid("invalid ML-KEM-768 ct length"));
        }
        let server_id_ed25519_pk = r.read_array::<32>()?;
        let server_id_mldsa65_pk = r.read_bytes(MLDSA65_PUBLIC_KEY_BYTES)?;
        if server_id_mldsa65_pk.len() != MLDSA65_PUBLIC_KEY_BYTES {
            return Err(CryptoError::HandshakeInvalid("invalid ML-DSA-65 pk length"));
        }
        let server_nonce = r.read_array::<32>()?;
        let chosen_cipher = CipherSuite::from_u8(r.read_u8()?)?;
        let unattended_salt_and_challenge = if r.read_bool()? {
            Some((r.read_array::<16>()?, r.read_array::<32>()?))
        } else {
            None
        };
        let sig_ed25519 = r.read_array::<64>()?;
        let sig_mldsa65 = r.read_bytes(MLDSA65_SIGNATURE_BYTES)?;
        r.finish()?;

        let sh = Self {
            server_eph_x25519_pk,
            mlkem768_ct,
            server_id_ed25519_pk,
            server_id_mldsa65_pk,
            server_nonce,
            chosen_cipher,
            unattended_salt_and_challenge,
            sig_ed25519,
            sig_mldsa65,
        };
        let body = sh.encode_body()?;
        let digest = Self::signing_digest(client_hello_bytes, &body);
        let pub_id =
            PublicIdentity::from_raw(sh.server_id_ed25519_pk, sh.server_id_mldsa65_pk.clone())?;
        pub_id.verify_dual(&digest, &sh.sig_ed25519, &sh.sig_mldsa65)?;

        Ok((sh, body, pub_id))
    }
}

/// `SessionFinish` carrying optional Argon2id keyed-BLAKE3 unattended access proof.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SessionFinish {
    pub unattended_proof: Option<[u8; 32]>,
}

impl SessionFinish {
    #[must_use]
    pub fn encode(&self) -> Vec<u8> {
        let mut w = BinWriter::with_capacity(34);
        w.write_u8(3); // handshake msg tag = SessionFinish
        match self.unattended_proof {
            Some(proof) => {
                w.write_bool(true);
                w.write_fixed(&proof);
            }
            None => w.write_bool(false),
        }
        w.into_vec()
    }

    pub fn decode(bytes: &[u8]) -> Result<Self, CryptoError> {
        let mut r = BinReader::new(bytes);
        let tag = r.read_u8()?;
        if tag != 3 {
            return Err(CryptoError::HandshakeInvalid("expected SessionFinish tag"));
        }
        let unattended_proof = if r.read_bool()? {
            Some(r.read_array::<32>()?)
        } else {
            None
        };
        r.finish()?;
        Ok(Self { unattended_proof })
    }
}

/// Completed Hybrid PQC handshake output (keys implement `ZeroizeOnDrop`).
#[derive(Clone)]
pub struct HandshakeOutcome {
    pub peer_identity: PublicIdentity,
    pub peer_fp: [u8; 32],
    pub cipher_suite: CipherSuite,
    pub c2s_key: Zeroizing<[u8; 32]>,
    pub s2c_key: Zeroizing<[u8; 32]>,
    pub rekey_secret: Zeroizing<[u8; REKEY_SECRET_BYTES]>,
    pub safety_number: String,
    pub transcript_hash: [u8; 32],
    pub is_initiator: bool,
}

impl Drop for HandshakeOutcome {
    fn drop(&mut self) {
        self.transcript_hash.zeroize();
    }
}

impl ZeroizeOnDrop for HandshakeOutcome {}

/// Initiator (Controller) handshake state machine.
pub struct ClientHandshake {
    target_device_id: DeviceId,
    client_identity: PublicIdentity,
    client_nonce: [u8; 32],
    eph_x25519_sk: X25519Ephemeral,
    eph_mlkem_dk: ml_kem::DecapsulationKey768,
    supported_ciphers: Vec<CipherSuite>,
    client_hello_bytes: Vec<u8>,
}

impl ClientHandshake {
    /// Start a new initiator handshake and return `(state, ClientHello_wire_bytes)`.
    pub fn start(
        identity: &DeviceIdentity,
        session_id: [u8; 16],
        target_device_id: DeviceId,
        supported_ciphers: Vec<CipherSuite>,
    ) -> Result<(Self, Vec<u8>), CryptoError> {
        if supported_ciphers.is_empty() {
            return Err(CryptoError::NoCommonCipherSuite);
        }
        let mut rng = UnwrapErr(SysRng);

        let eph_x25519_sk = X25519Ephemeral::random_from_rng(&mut rng);
        let client_eph_x25519_pk = X25519Public::from(&eph_x25519_sk).to_bytes();

        let (eph_mlkem_dk, eph_mlkem_ek) = MlKem768::generate_keypair_from_rng(&mut rng);
        let client_eph_mlkem768_ek = eph_mlkem_ek.to_bytes().to_vec();

        let mut client_nonce = [0u8; 32];
        rng.fill_bytes(&mut client_nonce);

        let mut ch = ClientHello {
            session_id,
            target_device_id,
            client_eph_x25519_pk,
            client_eph_mlkem768_ek,
            client_id_ed25519_pk: identity.public_identity().ed25519_pk,
            client_id_mldsa65_pk: identity.public_identity().mldsa65_pk.clone(),
            client_nonce,
            supported_ciphers: supported_ciphers.clone(),
            sig_ed25519: [0u8; 64],
            sig_mldsa65: Vec::new(),
        };
        let body = ch.encode_body()?;
        let digest = ch.signing_digest(&body);
        let (sig_ed, sig_ml) = identity.sign_dual(&digest);
        ch.sig_ed25519 = sig_ed;
        ch.sig_mldsa65 = sig_ml;

        let client_hello_bytes = ch.encode_signed()?;
        let state = Self {
            target_device_id,
            client_identity: identity.public_identity().clone(),
            client_nonce,
            eph_x25519_sk,
            eph_mlkem_dk,
            supported_ciphers,
            client_hello_bytes: client_hello_bytes.clone(),
        };
        Ok((state, client_hello_bytes))
    }

    /// Process `ServerHello`, verify dual signatures + target DeviceId + X25519/ML-KEM secrets,
    /// derive Epoch 0 keys + Safety Number, and return `(HandshakeOutcome, SessionFinish_wire_bytes)`.
    pub fn finish(
        self,
        server_hello_bytes: &[u8],
        unattended_password: Option<&str>,
    ) -> Result<(HandshakeOutcome, Vec<u8>), CryptoError> {
        let (sh, sh_body, server_pub) =
            ServerHello::decode_and_verify(server_hello_bytes, &self.client_hello_bytes)?;

        if server_pub.device_id() != self.target_device_id {
            return Err(CryptoError::DeviceIdMismatch);
        }
        if !self.supported_ciphers.contains(&sh.chosen_cipher) {
            return Err(CryptoError::NoCommonCipherSuite);
        }

        let server_x25519_pk = X25519Public::from(sh.server_eph_x25519_pk);
        let ss_x25519 = self.eph_x25519_sk.diffie_hellman(&server_x25519_pk);
        if !ss_x25519.was_contributory() {
            return Err(CryptoError::NonContributorySharedSecret);
        }

        let ct = Ciphertext::<MlKem768>::try_from(sh.mlkem768_ct.as_slice())
            .map_err(|_| CryptoError::KemFailure)?;
        let ss_mlkem = Zeroizing::new(self.eph_mlkem_dk.decapsulate(&ct));

        let client_fp = self.client_identity.identity_fp();
        let server_fp = server_pub.identity_fp();

        let Epoch0Secrets {
            transcript_hash,
            c2s_key,
            s2c_key,
            rekey_secret,
            safety_number,
        } = derive_epoch0_keys(
            &self.client_hello_bytes,
            &sh_body,
            ss_x25519.as_bytes(),
            ss_mlkem.as_slice(),
            &self.client_nonce,
            &sh.server_nonce,
            &client_fp,
            &server_fp,
        )?;

        let unattended_proof = match (unattended_password, sh.unattended_salt_and_challenge) {
            (Some(pw), Some((salt, challenge))) => Some(derive_unattended_proof(
                pw,
                &salt,
                &challenge,
                &transcript_hash,
            )?),
            _ => None,
        };

        let finish_bytes = SessionFinish { unattended_proof }.encode();
        let outcome = HandshakeOutcome {
            peer_identity: server_pub,
            peer_fp: server_fp,
            cipher_suite: sh.chosen_cipher,
            c2s_key,
            s2c_key,
            rekey_secret,
            safety_number,
            transcript_hash,
            is_initiator: true,
        };
        Ok((outcome, finish_bytes))
    }
}

/// Responder (Host) handshake state machine.
pub struct ServerHandshake {
    outcome: HandshakeOutcome,
    challenge: Option<[u8; 32]>,
}

/// Tuple returned by `ServerHandshake::finish`: `(outcome, unattended_proof, challenge)`.
pub type ServerFinishResult = (HandshakeOutcome, Option<[u8; 32]>, Option<[u8; 32]>);

struct Epoch0Secrets {
    transcript_hash: [u8; 32],
    c2s_key: Zeroizing<[u8; 32]>,
    s2c_key: Zeroizing<[u8; 32]>,
    rekey_secret: Zeroizing<[u8; REKEY_SECRET_BYTES]>,
    safety_number: String,
}

impl ServerHandshake {
    /// Process `ClientHello`, verify dual signatures and session/target binding, encapsulate
    /// `ML-KEM-768`, derive Epoch 0 keys + Safety Number, and return `(state, ServerHello_wire_bytes)`.
    pub fn respond(
        identity: &DeviceIdentity,
        expected_session_id: [u8; 16],
        client_hello_bytes: &[u8],
        preferred_ciphers: &[CipherSuite],
        unattended_salt: Option<[u8; 16]>,
    ) -> Result<(Self, Vec<u8>), CryptoError> {
        let (ch, ch_bytes, client_pub) = ClientHello::decode_and_verify(client_hello_bytes)?;

        if ch.session_id != expected_session_id {
            return Err(CryptoError::HandshakeInvalid("session_id mismatch"));
        }
        if ch.target_device_id != identity.device_id() {
            return Err(CryptoError::DeviceIdMismatch);
        }

        let chosen_cipher = preferred_ciphers
            .iter()
            .copied()
            .find(|c| ch.supported_ciphers.contains(c))
            .ok_or(CryptoError::NoCommonCipherSuite)?;

        let mut rng = UnwrapErr(SysRng);

        let eph_x25519_sk = X25519Ephemeral::random_from_rng(&mut rng);
        let server_eph_x25519_pk = X25519Public::from(&eph_x25519_sk).to_bytes();
        let client_x25519_pk = X25519Public::from(ch.client_eph_x25519_pk);
        let ss_x25519 = eph_x25519_sk.diffie_hellman(&client_x25519_pk);
        if !ss_x25519.was_contributory() {
            return Err(CryptoError::NonContributorySharedSecret);
        }

        let ek_arr = ml_kem::array::Array::try_from(ch.client_eph_mlkem768_ek.as_slice())
            .map_err(|_| CryptoError::KemFailure)?;
        let client_ek =
            MlKemEk::<MlKem768>::new(&ek_arr).map_err(|_| CryptoError::KemFailure)?;
        let (mlkem_ct, ss_mlkem_raw) = client_ek.encapsulate_with_rng(&mut rng);
        let ss_mlkem = Zeroizing::new(ss_mlkem_raw);

        let mut server_nonce = [0u8; 32];
        rng.fill_bytes(&mut server_nonce);

        let unattended_salt_and_challenge = unattended_salt.map(|salt| {
            let mut challenge = [0u8; 32];
            rng.fill_bytes(&mut challenge);
            (salt, challenge)
        });
        let challenge = unattended_salt_and_challenge.map(|(_, c)| c);

        let mut sh = ServerHello {
            server_eph_x25519_pk,
            mlkem768_ct: mlkem_ct.to_vec(),
            server_id_ed25519_pk: identity.public_identity().ed25519_pk,
            server_id_mldsa65_pk: identity.public_identity().mldsa65_pk.clone(),
            server_nonce,
            chosen_cipher,
            unattended_salt_and_challenge,
            sig_ed25519: [0u8; 64],
            sig_mldsa65: Vec::new(),
        };
        let sh_body = sh.encode_body()?;
        let sh_digest = ServerHello::signing_digest(&ch_bytes, &sh_body);
        let (sig_ed, sig_ml) = identity.sign_dual(&sh_digest);
        sh.sig_ed25519 = sig_ed;
        sh.sig_mldsa65 = sig_ml;

        let server_hello_bytes = sh.encode_signed()?;

        let client_fp = client_pub.identity_fp();
        let server_fp = identity.identity_fp();

        let Epoch0Secrets {
            transcript_hash,
            c2s_key,
            s2c_key,
            rekey_secret,
            safety_number,
        } = derive_epoch0_keys(
            &ch_bytes,
            &sh_body,
            ss_x25519.as_bytes(),
            ss_mlkem.as_slice(),
            &ch.client_nonce,
            &server_nonce,
            &client_fp,
            &server_fp,
        )?;

        let outcome = HandshakeOutcome {
            peer_identity: client_pub,
            peer_fp: client_fp,
            cipher_suite: chosen_cipher,
            c2s_key,
            s2c_key,
            rekey_secret,
            safety_number,
            transcript_hash,
            is_initiator: false,
        };

        Ok((
            Self { outcome, challenge },
            server_hello_bytes,
        ))
    }

    /// Inspect peer identity & Safety Number before/upon `SessionFinish`.
    #[must_use]
    pub fn peer_fp(&self) -> [u8; 32] {
        self.outcome.peer_fp
    }

    /// Finalize responder handshake with `SessionFinish`, returning
    /// `(HandshakeOutcome, unattended_proof, challenge)`.
    pub fn finish(
        self,
        session_finish_bytes: &[u8],
    ) -> Result<ServerFinishResult, CryptoError> {
        let sf = SessionFinish::decode(session_finish_bytes)?;
        Ok((self.outcome, sf.unattended_proof, self.challenge))
    }
}

#[allow(clippy::too_many_arguments)]
fn derive_epoch0_keys(
    client_hello_bytes: &[u8],
    server_hello_body_bytes: &[u8],
    ss_x25519: &[u8; 32],
    ss_mlkem: &[u8],
    client_nonce: &[u8; 32],
    server_nonce: &[u8; 32],
    client_fp: &[u8; 32],
    server_fp: &[u8; 32],
) -> Result<Epoch0Secrets, CryptoError> {
    let mut th = blake3::Hasher::new();
    th.update(b"kconnect-hs-v1");
    th.update(client_hello_bytes);
    th.update(server_hello_body_bytes);
    let transcript_hash = *th.finalize().as_bytes();

    let mut ikm = Zeroizing::new(Vec::with_capacity(32 + ss_mlkem.len() + 64));
    ikm.extend_from_slice(ss_x25519);
    ikm.extend_from_slice(ss_mlkem);
    ikm.extend_from_slice(client_nonce);
    ikm.extend_from_slice(server_nonce);

    let (mut prk, hk) = Hkdf::<Sha384>::extract(Some(&transcript_hash), &ikm);

    let mut c2s = Zeroizing::new([0u8; 32]);
    let mut s2c = Zeroizing::new([0u8; 32]);
    let mut rekey = Zeroizing::new([0u8; REKEY_SECRET_BYTES]);
    let mut sas_raw = Zeroizing::new([0u8; 24]);

    let epoch0 = 0u32.to_be_bytes();
    hk.expand_multi_info(&[b"kconnect-c2s-epoch-v1", &epoch0], c2s.as_mut())
        .map_err(|_| CryptoError::KdfFailure)?;
    hk.expand_multi_info(&[b"kconnect-s2c-epoch-v1", &epoch0], s2c.as_mut())
        .map_err(|_| CryptoError::KdfFailure)?;
    hk.expand_multi_info(&[b"kconnect-rekey-chain-v1", &epoch0], rekey.as_mut())
        .map_err(|_| CryptoError::KdfFailure)?;
    hk.expand_multi_info(&[b"kconnect-sas-v1", client_fp, server_fp], sas_raw.as_mut())
        .map_err(|_| CryptoError::KdfFailure)?;

    prk.zeroize();

    let safety_number = format_safety_number(&sas_raw);
    Ok(Epoch0Secrets {
        transcript_hash,
        c2s_key: c2s,
        s2c_key: s2c,
        rekey_secret: rekey,
        safety_number,
    })
}

/// Format 24-byte HKDF SAS output into 6 groups of 5 digits (`XXXXX XXXXX XXXXX XXXXX XXXXX XXXXX`).
#[must_use]
pub fn format_safety_number(sas_bytes: &[u8; 24]) -> String {
    let mut groups = [0u32; 6];
    for (i, chunk) in sas_bytes.as_chunks::<4>().0.iter().enumerate() {
        let v = u32::from_be_bytes(*chunk);
        groups[i] = v % 100_000;
    }
    format!(
        "{:05} {:05} {:05} {:05} {:05} {:05}",
        groups[0], groups[1], groups[2], groups[3], groups[4], groups[5]
    )
}
