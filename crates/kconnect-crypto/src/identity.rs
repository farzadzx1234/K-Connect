use core::fmt;

use ed25519_dalek::{
    Signature as EdSignature, Signer as _, SigningKey as EdSigningKey, Verifier as _,
    VerifyingKey as EdVerifyingKey,
};
use getrandom::SysRng;
use ml_dsa::{
    EncodedVerifyingKey, Keypair as _, MlDsa65, Seed as MlDsaSeed, Signature as MlDsaSignature,
    SigningKey as MlDsaSigningKey, VerifyingKey as MlDsaVerifyingKey,
};
use rand_core::{TryRng as _, UnwrapErr};
use zeroize::{Zeroize, ZeroizeOnDrop, Zeroizing};

use kconnect_proto::{
    DeviceId, LanDiscoveryBeacon, register_signing_payload, takeover_signing_payload,
};

use crate::error::CryptoError;

/// Exact byte length of an `ML-DSA-65` verifying (public) key.
pub const MLDSA65_PUBLIC_KEY_BYTES: usize = 1952;

/// Exact byte length of an `ML-DSA-65` signature.
pub const MLDSA65_SIGNATURE_BYTES: usize = 3309;

/// Domain-separated canonical 32-byte identity fingerprint:
/// `BLAKE3("kconnect-devid-v1" || ed25519_pk || mldsa65_pk)`.
#[must_use]
pub fn compute_identity_fp(ed25519_pk: &[u8; 32], mldsa65_pk: &[u8]) -> [u8; 32] {
    let mut hasher = blake3::Hasher::new();
    hasher.update(b"kconnect-devid-v1");
    hasher.update(ed25519_pk);
    hasher.update(mldsa65_pk);
    *hasher.finalize().as_bytes()
}

/// Public portion of a `DeviceIdentity` (`Ed25519` + `ML-DSA-65`).
#[derive(Clone, PartialEq, Eq)]
pub struct PublicIdentity {
    pub ed25519_pk: [u8; 32],
    pub mldsa65_pk: Vec<u8>,
}

impl fmt::Debug for PublicIdentity {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("PublicIdentity")
            .field("device_id", &self.device_id())
            .field("identity_fp_prefix", &&self.identity_fp()[..4])
            .finish()
    }
}

impl PublicIdentity {
    /// Construct and validate a `PublicIdentity` from raw public key bytes.
    pub fn from_raw(ed25519_pk: [u8; 32], mldsa65_pk: Vec<u8>) -> Result<Self, CryptoError> {
        let _ = EdVerifyingKey::from_bytes(&ed25519_pk)
            .map_err(|_| CryptoError::InvalidPublicKey)?;
        let enc = EncodedVerifyingKey::<MlDsa65>::try_from(mldsa65_pk.as_slice())
            .map_err(|_| CryptoError::InvalidPublicKey)?;
        let _ = MlDsaVerifyingKey::<MlDsa65>::decode(&enc);
        Ok(Self {
            ed25519_pk,
            mldsa65_pk,
        })
    }

    /// Canonical 32-byte `identity_fp`.
    #[must_use]
    pub fn identity_fp(&self) -> [u8; 32] {
        compute_identity_fp(&self.ed25519_pk, &self.mldsa65_pk)
    }

    /// Deterministic 9-digit display `DeviceId`.
    #[must_use]
    pub fn device_id(&self) -> DeviceId {
        DeviceId::from_identity_fp(&self.identity_fp())
    }

    /// Verify BOTH `Ed25519` and `ML-DSA-65` signatures over `message`.
    /// Fails if either signature is invalid or malformed.
    pub fn verify_dual(
        &self,
        message: &[u8],
        sig_ed25519: &[u8; 64],
        sig_mldsa65: &[u8],
    ) -> Result<(), CryptoError> {
        let ed_vk = EdVerifyingKey::from_bytes(&self.ed25519_pk)
            .map_err(|_| CryptoError::InvalidPublicKey)?;
        let ed_sig = EdSignature::from_bytes(sig_ed25519);
        ed_vk
            .verify(message, &ed_sig)
            .map_err(|_| CryptoError::SignatureVerificationFailed)?;

        let enc_vk = EncodedVerifyingKey::<MlDsa65>::try_from(self.mldsa65_pk.as_slice())
            .map_err(|_| CryptoError::InvalidPublicKey)?;
        let ml_vk = MlDsaVerifyingKey::<MlDsa65>::decode(&enc_vk);
        let ml_sig = MlDsaSignature::<MlDsa65>::try_from(sig_mldsa65)
            .map_err(|_| CryptoError::SignatureVerificationFailed)?;
        ml_vk
            .verify(message, &ml_sig)
            .map_err(|_| CryptoError::SignatureVerificationFailed)?;

        Ok(())
    }
}

/// Long-term Hybrid PQC device identity (`Ed25519` + `ML-DSA-65`).
#[derive(Clone)]
pub struct DeviceIdentity {
    ed25519_sk: EdSigningKey,
    mldsa65_sk: MlDsaSigningKey<MlDsa65>,
    public: PublicIdentity,
    identity_fp: [u8; 32],
    device_id: DeviceId,
}

impl fmt::Debug for DeviceIdentity {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("DeviceIdentity")
            .field("device_id", &self.device_id)
            .field("identity_fp_prefix", &&self.identity_fp[..4])
            .finish_non_exhaustive()
    }
}

impl Drop for DeviceIdentity {
    fn drop(&mut self) {
        // `ed25519_sk` and `mldsa65_sk` zeroize via their own Drop impls;
        // clear cached public/fp metadata conservatively.
        self.identity_fp.zeroize();
    }
}

impl ZeroizeOnDrop for DeviceIdentity {}

impl DeviceIdentity {
    /// Generate a fresh random Hybrid PQC device identity using the OS CSPRNG.
    pub fn generate() -> Result<Self, CryptoError> {
        let mut ed_seed = Zeroizing::new([0u8; 32]);
        let mut ml_seed = Zeroizing::new([0u8; 32]);
        let mut rng = UnwrapErr(SysRng);
        rng.try_fill_bytes(ed_seed.as_mut())
            .map_err(|_| CryptoError::RngFailure)?;
        rng.try_fill_bytes(ml_seed.as_mut())
            .map_err(|_| CryptoError::RngFailure)?;
        Ok(Self::from_seeds(&ed_seed, &ml_seed))
    }

    /// Reconstruct a `DeviceIdentity` deterministically from 32-byte `Ed25519` + 32-byte `ML-DSA-65` seeds.
    #[must_use]
    pub fn from_seeds(ed_seed: &[u8; 32], mldsa_seed: &[u8; 32]) -> Self {
        let ed25519_sk = EdSigningKey::from_bytes(ed_seed);
        let ml_seed_arr = MlDsaSeed::from(*mldsa_seed);
        let mldsa65_sk = MlDsaSigningKey::<MlDsa65>::from_seed(&ml_seed_arr);

        let ed25519_pk = ed25519_sk.verifying_key().to_bytes();
        let mldsa65_pk = mldsa65_sk.verifying_key().encode().to_vec();
        let identity_fp = compute_identity_fp(&ed25519_pk, &mldsa65_pk);
        let device_id = DeviceId::from_identity_fp(&identity_fp);
        let public = PublicIdentity {
            ed25519_pk,
            mldsa65_pk,
        };

        Self {
            ed25519_sk,
            mldsa65_sk,
            public,
            identity_fp,
            device_id,
        }
    }

    /// Export `[ed25519_seed(32) || mldsa65_seed(32)]` wrapped in `Zeroizing`.
    #[must_use]
    pub fn to_seeds(&self) -> Zeroizing<[u8; 64]> {
        let mut out = Zeroizing::new([0u8; 64]);
        out[0..32].copy_from_slice(&self.ed25519_sk.to_bytes());
        out[32..64].copy_from_slice(self.mldsa65_sk.to_seed().as_slice());
        out
    }

    #[must_use]
    pub fn public_identity(&self) -> &PublicIdentity {
        &self.public
    }

    #[must_use]
    pub const fn identity_fp(&self) -> [u8; 32] {
        self.identity_fp
    }

    #[must_use]
    pub const fn device_id(&self) -> DeviceId {
        self.device_id
    }

    /// Produce a dual signature `(Ed25519, ML-DSA-65)` over `message`.
    #[must_use]
    pub fn sign_dual(&self, message: &[u8]) -> ([u8; 64], Vec<u8>) {
        let ed_sig = self.ed25519_sk.sign(message).to_bytes();
        let ml_sig = self.mldsa65_sk.sign(message).encode().to_vec();
        (ed_sig, ml_sig)
    }

    /// Sign a `ServerSignalingMsg::Register` proof-of-possession bound to `server_spk`.
    #[must_use]
    pub fn sign_register(&self, server_spk: &[u8; 32], timestamp_ms: u64) -> ([u8; 64], Vec<u8>) {
        let payload = register_signing_payload(server_spk, self.device_id, timestamp_ms);
        self.sign_dual(&payload)
    }

    /// Sign a `ServerSignalingMsg::TakeoverResponse` proof-of-possession bound to `server_spk`, `device_id`, and `nonce`.
    #[must_use]
    pub fn sign_takeover(&self, server_spk: &[u8; 32], nonce: &[u8; 32]) -> [u8; 64] {
        let payload = takeover_signing_payload(server_spk, self.device_id, nonce);
        self.ed25519_sk.sign(&payload).to_bytes()
    }

    /// Sign a `LanDiscoveryBeacon` in place with both `Ed25519` and `ML-DSA-65`.
    pub fn sign_lan_beacon(&self, beacon: &mut LanDiscoveryBeacon) -> Result<(), CryptoError> {
        beacon.device_id = self.device_id;
        beacon.ed25519_pk = self.public.ed25519_pk;
        beacon.mldsa65_pk = self.public.mldsa65_pk.clone();
        let msg = beacon.signing_payload()?;
        let (sig_ed, sig_ml) = self.sign_dual(&msg);
        beacon.sig_ed25519 = sig_ed;
        beacon.sig_mldsa65 = sig_ml;
        Ok(())
    }
}

/// Verify a `Register` proof-of-possession on the signaling server.
///
/// Checks `identity_fp` derivation, `device_id == derive_device_id(identity_fp)`,
/// and BOTH `Ed25519` and `ML-DSA-65` signatures. Returns verified `identity_fp`.
pub fn verify_register(
    server_spk: &[u8; 32],
    device_id: DeviceId,
    ed25519_pk: &[u8; 32],
    mldsa65_pk: &[u8],
    timestamp_ms: u64,
    reg_sig_ed25519: &[u8; 64],
    reg_sig_mldsa65: &[u8],
) -> Result<[u8; 32], CryptoError> {
    let pub_id = PublicIdentity::from_raw(*ed25519_pk, mldsa65_pk.to_vec())?;
    let fp = pub_id.identity_fp();
    if DeviceId::from_identity_fp(&fp) != device_id {
        return Err(CryptoError::DeviceIdMismatch);
    }
    let payload = register_signing_payload(server_spk, device_id, timestamp_ms);
    pub_id.verify_dual(&payload, reg_sig_ed25519, reg_sig_mldsa65)?;
    Ok(fp)
}

/// Verify a `TakeoverResponse` Ed25519 signature against `server_spk`, `device_id`, `ed25519_pk`, and `nonce`.
pub fn verify_takeover_ed25519(
    server_spk: &[u8; 32],
    device_id: DeviceId,
    ed25519_pk: &[u8; 32],
    nonce: &[u8; 32],
    sig_ed25519: &[u8; 64],
) -> Result<(), CryptoError> {
    let ed_vk = EdVerifyingKey::from_bytes(ed25519_pk)
        .map_err(|_| CryptoError::InvalidPublicKey)?;
    let ed_sig = EdSignature::from_bytes(sig_ed25519);
    let payload = takeover_signing_payload(server_spk, device_id, nonce);
    ed_vk
        .verify(&payload, &ed_sig)
        .map_err(|_| CryptoError::SignatureVerificationFailed)
}

/// Verify a signed `LanDiscoveryBeacon`. Returns verified `identity_fp`.
pub fn verify_lan_beacon(beacon: &LanDiscoveryBeacon) -> Result<[u8; 32], CryptoError> {
    let pub_id = PublicIdentity::from_raw(beacon.ed25519_pk, beacon.mldsa65_pk.clone())?;
    let fp = pub_id.identity_fp();
    if DeviceId::from_identity_fp(&fp) != beacon.device_id {
        return Err(CryptoError::DeviceIdMismatch);
    }
    let payload = beacon.signing_payload()?;
    pub_id.verify_dual(&payload, &beacon.sig_ed25519, &beacon.sig_mldsa65)?;
    Ok(fp)
}
