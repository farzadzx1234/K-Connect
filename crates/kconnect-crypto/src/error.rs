use thiserror::Error;

/// Errors produced by `kconnect-crypto` operations.
///
/// Error variants intentionally omit secret material so they are safe to log.
#[derive(Debug, Clone, PartialEq, Eq, Error)]
pub enum CryptoError {
    #[error("system CSPRNG failure")]
    RngFailure,

    #[error("protocol framing or encoding error: {0}")]
    Proto(#[from] kconnect_proto::ProtoError),

    #[error("invalid public key encoding")]
    InvalidPublicKey,

    #[error("invalid signature encoding or verification failed")]
    SignatureVerificationFailed,

    #[error("device id does not match identity fingerprint")]
    DeviceIdMismatch,

    #[error("X25519 shared secret is non-contributory (all-zero)")]
    NonContributorySharedSecret,

    #[error("ML-KEM encapsulation or decapsulation failed")]
    KemFailure,

    #[error("key derivation failed")]
    KdfFailure,

    #[error("handshake state or message invalid: {0}")]
    HandshakeInvalid(&'static str),

    #[error("no common cipher suite supported")]
    NoCommonCipherSuite,

    #[error("AEAD encryption failed")]
    EncryptFailed,

    #[error("AEAD authentication failed")]
    DecryptFailed,

    #[error("replay or out-of-window frame rejected (epoch={epoch}, counter={counter})")]
    ReplayRejected { epoch: u32, counter: u64 },

    #[error("frame epoch {epoch} outside active/grace window")]
    EpochOutOfWindow { epoch: u32 },

    #[error("invalid rekey epoch transition")]
    InvalidRekeyEpoch,

    #[error("counter overflow; rekey required")]
    CounterExhausted,

    #[error("Argon2id key derivation failed")]
    Argon2Failure,

    #[error("keystore operation failed: {0}")]
    KeyStoreError(String),
}
