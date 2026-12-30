use thiserror::Error;

/// Error type for `kconnect-win-service`.
#[derive(Debug, Error)]
pub enum ServiceError {
    #[error("crypto error: {0}")]
    Crypto(#[from] kconnect_crypto::CryptoError),

    #[error("I/O error: {0}")]
    Io(#[from] std::io::Error),

    #[error("JSON error: {0}")]
    Json(#[from] serde_json::Error),

    #[error("Windows API error: {0}")]
    Win32(String),

    #[error("named pipe connection error: {0}")]
    PipeConnect(String),

    #[error("IPC authentication failed")]
    IpcAuthFailed,

    #[error("unsupported on non-Windows platform")]
    UnsupportedPlatform,
}
