use thiserror::Error;

/// Errors returned by `kconnect-server`.
#[derive(Debug, Error)]
pub enum ServerError {
    #[error("I/O error: {0}")]
    Io(#[from] std::io::Error),

    #[error("protocol error: {0}")]
    Proto(#[from] kconnect_proto::ProtoError),

    #[error("crypto error: {0}")]
    Crypto(#[from] kconnect_crypto::CryptoError),

    #[error("TLS error: {0}")]
    Tls(#[from] rustls::Error),

    #[error("configuration error: {0}")]
    Config(String),

    #[error("certificate error: {0}")]
    Cert(String),

    #[error("token error: {0}")]
    Token(String),
}
