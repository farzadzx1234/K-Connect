use thiserror::Error;

/// Unified error type for `kconnect-core`.
#[derive(Debug, Error)]
pub enum CoreError {
    #[error("protocol error: {0}")]
    Proto(#[from] kconnect_proto::ProtoError),

    #[error("crypto error: {0}")]
    Crypto(#[from] kconnect_crypto::CryptoError),

    #[error("I/O error: {0}")]
    Io(#[from] std::io::Error),

    #[error("JSON serialization error: {0}")]
    Json(#[from] serde_json::Error),

    #[error("TLS error: {0}")]
    Tls(String),

    #[error("QUIC transport error: {0}")]
    Quic(String),

    #[error("MP4 container error: {0}")]
    Mp4(String),

    #[error("SPK pin mismatch")]
    SpkMismatch,

    #[error("invalid X.509 certificate DER: {0}")]
    InvalidCertificate(&'static str),

    #[error("signaling rejected: {0}")]
    SignalingRejected(String),

    #[error("timeout: {0}")]
    Timeout(&'static str),

    #[error("TOFU key changed for device {device_id}")]
    TofuKeyChanged { device_id: String },

    #[error("permission denied for channel or capability: {0}")]
    PermissionDenied(&'static str),

    #[error("invalid session state: {0}")]
    InvalidState(&'static str),

    #[error("store error: {0}")]
    Store(String),

    #[error("SSRF policy blocked tunnel target: {0}")]
    SsrfBlocked(String),

    #[error("file transfer error: {0}")]
    FileTransfer(String),

    #[error("clipboard error: {0}")]
    Clipboard(String),

    #[error("media/OS provider error: {0}")]
    Provider(String),
}
