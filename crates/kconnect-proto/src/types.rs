use core::fmt;
use serde::{Deserialize, Serialize};

use crate::error::ProtoError;

/// Maximum numeric value for a 9-digit K-Connect device ID (`999 999 999`).
pub const MAX_DEVICE_ID: u32 = 999_999_999;

/// Deterministic 9-digit display device identifier (`XXX XXX XXX`).
///
/// Cryptographic trust MUST always verify the full 32-byte `identity_fp`
/// and both `Ed25519` + `ML-DSA-65` public keys rather than relying solely on `DeviceId`.
#[derive(Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize)]
pub struct DeviceId(u32);

impl DeviceId {
    /// Construct a `DeviceId` from a raw `u32`, validating it fits in 9 decimal digits.
    pub const fn new(raw: u32) -> Result<Self, ProtoError> {
        if raw > MAX_DEVICE_ID {
            return Err(ProtoError::InvalidDeviceId);
        }
        Ok(Self(raw))
    }

    /// Derive a display `DeviceId` deterministically from the first 8 bytes of a 32-byte `identity_fp`.
    #[must_use]
    pub const fn from_identity_fp(identity_fp: &[u8; 32]) -> Self {
        let val = u64::from_be_bytes([
            identity_fp[0],
            identity_fp[1],
            identity_fp[2],
            identity_fp[3],
            identity_fp[4],
            identity_fp[5],
            identity_fp[6],
            identity_fp[7],
        ]);
        Self((val % 1_000_000_000) as u32)
    }

    /// Parse a user-entered device ID string (`"123 456 789"`, `"123-456-789"`, or `"123456789"`).
    pub fn from_display_str(input: &str) -> Result<Self, ProtoError> {
        let mut digits = [0u8; 9];
        let mut count = 0usize;
        for b in input.bytes() {
            match b {
                b' ' | b'-' => continue,
                b'0'..=b'9' => {
                    if count >= 9 {
                        return Err(ProtoError::InvalidDeviceId);
                    }
                    digits[count] = b - b'0';
                    count += 1;
                }
                _ => return Err(ProtoError::InvalidDeviceId),
            }
        }
        if count != 9 {
            return Err(ProtoError::InvalidDeviceId);
        }
        let mut val: u32 = 0;
        for d in digits {
            val = val * 10 + u32::from(d);
        }
        Self::new(val)
    }

    /// Return the underlying `u32`.
    #[must_use]
    pub const fn raw(self) -> u32 {
        self.0
    }

    /// Format as `"XXX XXX XXX"`.
    #[must_use]
    pub fn formatted(self) -> String {
        let a = self.0 / 1_000_000;
        let b = (self.0 / 1_000) % 1_000;
        let c = self.0 % 1_000;
        format!("{a:03} {b:03} {c:03}")
    }
}

impl fmt::Debug for DeviceId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "DeviceId({:09})", self.0)
    }
}

impl fmt::Display for DeviceId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.formatted())
    }
}

/// Supported Layer-2 AEAD cipher suites.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[repr(u8)]
pub enum CipherSuite {
    Aes256Gcm = 1,
    ChaCha20Poly1305 = 2,
}

impl CipherSuite {
    pub const fn from_u8(v: u8) -> Result<Self, ProtoError> {
        match v {
            1 => Ok(Self::Aes256Gcm),
            2 => Ok(Self::ChaCha20Poly1305),
            _ => Err(ProtoError::MalformedPayload("unknown cipher suite")),
        }
    }
}

/// Supported video codecs on Channel 1.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[repr(u8)]
pub enum VideoCodec {
    H264 = 1,
    /// Lossless RGB 4:4:4 PNG still refresh sent when desktop settles static (DeskRT-style crisp text).
    PngStill = 2,
}

impl VideoCodec {
    pub const fn from_u8(v: u8) -> Result<Self, ProtoError> {
        match v {
            1 => Ok(Self::H264),
            2 => Ok(Self::PngStill),
            _ => Err(ProtoError::MalformedPayload("unknown video codec")),
        }
    }
}

/// Supported audio formats on Channel 2.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[repr(u8)]
pub enum AudioFormat {
    PcmF32Le = 1,
    PcmI16Le = 2,
    Opus = 3,
}

impl AudioFormat {
    pub const fn from_u8(v: u8) -> Result<Self, ProtoError> {
        match v {
            1 => Ok(Self::PcmF32Le),
            2 => Ok(Self::PcmI16Le),
            3 => Ok(Self::Opus),
            _ => Err(ProtoError::MalformedPayload("unknown audio format")),
        }
    }
}

/// Mouse buttons on Channel 3.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[repr(u8)]
pub enum MouseBtn {
    Left = 1,
    Right = 2,
    Middle = 3,
    X1 = 4,
    X2 = 5,
}

impl MouseBtn {
    pub const fn from_u8(v: u8) -> Result<Self, ProtoError> {
        match v {
            1 => Ok(Self::Left),
            2 => Ok(Self::Right),
            3 => Ok(Self::Middle),
            4 => Ok(Self::X1),
            5 => Ok(Self::X2),
            _ => Err(ProtoError::MalformedPayload("unknown mouse button")),
        }
    }
}

/// Multiplexed session channels (`0..=9`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[repr(u16)]
pub enum ChannelId {
    Control = 0,
    Video = 1,
    Audio = 2,
    Input = 3,
    Clipboard = 4,
    FileTransfer = 5,
    Chat = 6,
    Whiteboard = 7,
    TcpTunnel = 8,
    WakeOnLan = 9,
}

impl ChannelId {
    pub const fn from_u16(v: u16) -> Result<Self, ProtoError> {
        match v {
            0 => Ok(Self::Control),
            1 => Ok(Self::Video),
            2 => Ok(Self::Audio),
            3 => Ok(Self::Input),
            4 => Ok(Self::Clipboard),
            5 => Ok(Self::FileTransfer),
            6 => Ok(Self::Chat),
            7 => Ok(Self::Whiteboard),
            8 => Ok(Self::TcpTunnel),
            9 => Ok(Self::WakeOnLan),
            _ => Err(ProtoError::UnknownChannel(v)),
        }
    }

    #[must_use]
    pub const fn as_u16(self) -> u16 {
        self as u16
    }
}

/// Explicit per-session permission profile negotiated on Channel 0.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
pub struct PermissionProfile {
    pub view_screen: bool,
    pub mouse_keyboard: bool,
    pub audio: bool,
    pub clipboard: bool,
    pub file_transfer: bool,
    pub privacy_screen: bool,
    pub tcp_tunnel: bool,
    pub view_only: bool,
    #[serde(default)]
    pub full_drive_access: bool,
}

impl PermissionProfile {
    /// Conservative view-only preset.
    #[must_use]
    pub const fn view_only_default() -> Self {
        Self {
            view_screen: true,
            mouse_keyboard: false,
            audio: true,
            clipboard: false,
            file_transfer: false,
            privacy_screen: false,
            tcp_tunnel: false,
            view_only: true,
            full_drive_access: false,
        }
    }

    /// Full interactive desktop preset (TCP tunnel and full drive access remain opt-in by default).
    #[must_use]
    pub const fn interactive_default() -> Self {
        Self {
            view_screen: true,
            mouse_keyboard: true,
            audio: true,
            clipboard: true,
            file_transfer: true,
            privacy_screen: false,
            tcp_tunnel: false,
            view_only: false,
            full_drive_access: false,
        }
    }
}

/// Display monitor descriptor shared on Channel 0.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct MonitorInfo {
    pub id: u32,
    pub name: String,
    pub width: u32,
    pub height: u32,
    pub x: i32,
    pub y: i32,
    pub is_primary: bool,
}

/// Remote directory entry returned on Channel 5.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DirEntry {
    pub name: String,
    pub is_dir: bool,
    pub size: u64,
    pub modified_unix_ms: u64,
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn video_codec_png_still_roundtrip() {
        assert_eq!(VideoCodec::from_u8(1).unwrap(), VideoCodec::H264);
        assert_eq!(VideoCodec::from_u8(2).unwrap(), VideoCodec::PngStill);
        assert!(VideoCodec::from_u8(99).is_err());
    }
}
