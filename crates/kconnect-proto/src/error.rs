use thiserror::Error;

/// Errors produced by `kconnect-proto` codecs and validators.
#[derive(Debug, Clone, PartialEq, Eq, Error)]
pub enum ProtoError {
    /// Incomplete frame header or payload; caller should read more bytes.
    #[error("incomplete frame (need at least {needed} bytes)")]
    Incomplete { needed: usize },

    /// Frame magic bytes did not match `b"KC"`.
    #[error("invalid frame magic")]
    InvalidMagic,

    /// Unsupported protocol version byte.
    #[error("unsupported protocol version: {0}")]
    UnsupportedVersion(u8),

    /// Unknown frame kind tag.
    #[error("unknown frame kind: 0x{0:02x}")]
    UnknownFrameKind(u8),

    /// Frame payload exceeded the hard limit for its kind.
    #[error("frame payload too large: {len} bytes (max {max} bytes)")]
    FrameTooLarge { len: usize, max: usize },

    /// Malformed or truncated binary payload.
    #[error("malformed payload: {0}")]
    MalformedPayload(&'static str),

    /// Trailing unparsed bytes remained after decoding a message.
    #[error("trailing bytes in message ({0} remaining)")]
    TrailingBytes(usize),

    /// Invalid 9-digit device ID.
    #[error("invalid device id")]
    InvalidDeviceId,

    /// Invalid `kconnect://` invite URI.
    #[error("invalid invite uri: {0}")]
    InvalidInviteUri(&'static str),

    /// Channel ID did not match the decoded session message variant.
    #[error("channel mismatch: expected {expected}, got {actual}")]
    ChannelMismatch { expected: u16, actual: u16 },

    /// Unknown channel ID.
    #[error("unknown channel id: {0}")]
    UnknownChannel(u16),

    /// Path failed root-confined relative path validation.
    #[error("invalid confined relative path: {0}")]
    InvalidPath(&'static str),
}
