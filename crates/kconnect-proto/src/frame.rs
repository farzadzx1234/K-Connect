use crate::codec::{BinReader, BinWriter};
use crate::error::ProtoError;
use crate::types::ChannelId;

/// 2-byte wire frame magic (`"KC"`).
pub const FRAME_MAGIC: [u8; 2] = [0x4B, 0x43];

/// Current wire framing version.
pub const FRAME_VERSION: u8 = 0x01;

/// Fixed 8-byte wire frame header length.
pub const FRAME_HEADER_LEN: usize = 8;

/// Hard maximum payload length for `ServerSignaling` and `LanDiscovery` frames (64 KiB).
pub const MAX_SIGNALING_FRAME_BYTES: usize = 64 * 1024;

/// Hard maximum payload length for `SessionHandshake` frames (256 KiB).
pub const MAX_HANDSHAKE_FRAME_BYTES: usize = 256 * 1024;

/// Hard maximum payload length for `RelayEnvelope` and `SessionEncrypted` frames (8 MiB).
pub const MAX_DATA_FRAME_BYTES: usize = 8 * 1024 * 1024;

/// Wire frame kind tag (`u8`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[repr(u8)]
pub enum FrameKind {
    ServerSignaling = 0x01,
    RelayEnvelope = 0x02,
    SessionHandshake = 0x10,
    SessionEncrypted = 0x11,
    LanDiscovery = 0x20,
}

impl FrameKind {
    pub const fn from_u8(v: u8) -> Result<Self, ProtoError> {
        match v {
            0x01 => Ok(Self::ServerSignaling),
            0x02 => Ok(Self::RelayEnvelope),
            0x10 => Ok(Self::SessionHandshake),
            0x11 => Ok(Self::SessionEncrypted),
            0x20 => Ok(Self::LanDiscovery),
            _ => Err(ProtoError::UnknownFrameKind(v)),
        }
    }

    #[must_use]
    pub const fn as_u8(self) -> u8 {
        self as u8
    }

    /// Hard pre-allocation bound for this frame kind.
    #[must_use]
    pub const fn max_payload_bytes(self) -> usize {
        match self {
            Self::ServerSignaling | Self::LanDiscovery => MAX_SIGNALING_FRAME_BYTES,
            Self::SessionHandshake => MAX_HANDSHAKE_FRAME_BYTES,
            Self::RelayEnvelope | Self::SessionEncrypted => MAX_DATA_FRAME_BYTES,
        }
    }
}

/// Decoded wire frame.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct WireFrame {
    pub kind: FrameKind,
    pub payload: Vec<u8>,
}

/// Parse and validate the 8-byte wire header BEFORE allocating a payload buffer.
pub fn parse_header(header: &[u8; FRAME_HEADER_LEN]) -> Result<(FrameKind, usize), ProtoError> {
    if header[0..2] != FRAME_MAGIC {
        return Err(ProtoError::InvalidMagic);
    }
    if header[2] != FRAME_VERSION {
        return Err(ProtoError::UnsupportedVersion(header[2]));
    }
    let kind = FrameKind::from_u8(header[3])?;
    let payload_len = u32::from_be_bytes([header[4], header[5], header[6], header[7]]) as usize;
    let max = kind.max_payload_bytes();
    if payload_len > max {
        return Err(ProtoError::FrameTooLarge {
            len: payload_len,
            max,
        });
    }
    Ok((kind, payload_len))
}

/// Encode a wire frame with its 8-byte big-endian header, checking bounds.
pub fn encode_frame(kind: FrameKind, payload: &[u8]) -> Result<Vec<u8>, ProtoError> {
    let max = kind.max_payload_bytes();
    if payload.len() > max {
        return Err(ProtoError::FrameTooLarge {
            len: payload.len(),
            max,
        });
    }
    let len_u32 = u32::try_from(payload.len()).map_err(|_| ProtoError::FrameTooLarge {
        len: payload.len(),
        max,
    })?;
    let mut out = Vec::with_capacity(FRAME_HEADER_LEN + payload.len());
    out.extend_from_slice(&FRAME_MAGIC);
    out.push(FRAME_VERSION);
    out.push(kind.as_u8());
    out.extend_from_slice(&len_u32.to_be_bytes());
    out.extend_from_slice(payload);
    Ok(out)
}

/// Decode one wire frame from a byte buffer, returning `(frame, bytes_consumed)`.
pub fn decode_frame(input: &[u8]) -> Result<(WireFrame, usize), ProtoError> {
    if input.len() < FRAME_HEADER_LEN {
        return Err(ProtoError::Incomplete {
            needed: FRAME_HEADER_LEN,
        });
    }
    let header: [u8; FRAME_HEADER_LEN] = [
        input[0], input[1], input[2], input[3], input[4], input[5], input[6], input[7],
    ];
    let (kind, payload_len) = parse_header(&header)?;
    let total_len = FRAME_HEADER_LEN
        .checked_add(payload_len)
        .ok_or(ProtoError::FrameTooLarge {
            len: payload_len,
            max: kind.max_payload_bytes(),
        })?;
    if input.len() < total_len {
        return Err(ProtoError::Incomplete { needed: total_len });
    }
    let payload = input[FRAME_HEADER_LEN..total_len].to_vec();
    Ok((WireFrame { kind, payload }, total_len))
}

/// Layer-1 zero-knowledge blind relay wrapper (`FrameKind::RelayEnvelope`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RelayEnvelope {
    pub session_id: [u8; 16],
    pub opaque_ciphertext: Vec<u8>,
}

impl RelayEnvelope {
    pub fn encode(&self) -> Result<Vec<u8>, ProtoError> {
        let max_inner = MAX_DATA_FRAME_BYTES - 16 - 4;
        if self.opaque_ciphertext.len() > max_inner {
            return Err(ProtoError::FrameTooLarge {
                len: self.opaque_ciphertext.len(),
                max: max_inner,
            });
        }
        let mut w = BinWriter::with_capacity(20 + self.opaque_ciphertext.len());
        w.write_fixed(&self.session_id);
        w.write_bytes(&self.opaque_ciphertext)?;
        Ok(w.into_vec())
    }

    pub fn decode(bytes: &[u8]) -> Result<Self, ProtoError> {
        let mut r = BinReader::new(bytes);
        let session_id = r.read_array::<16>()?;
        let opaque_ciphertext = r.read_bytes(MAX_DATA_FRAME_BYTES - 20)?;
        r.finish()?;
        Ok(Self {
            session_id,
            opaque_ciphertext,
        })
    }
}

/// Layer-2 encrypted frame body (`FrameKind::SessionEncrypted`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct EncryptedFrameBody {
    pub epoch: u32,
    pub counter: u64,
    pub channel_id: ChannelId,
    pub ciphertext_and_tag: Vec<u8>,
}

impl EncryptedFrameBody {
    /// Minimum body overhead: epoch (4) + counter (8) + channel_id (2) + len (4) + tag (16).
    pub const MIN_TAG_BYTES: usize = 16;

    pub fn encode(&self) -> Result<Vec<u8>, ProtoError> {
        if self.ciphertext_and_tag.len() < Self::MIN_TAG_BYTES {
            return Err(ProtoError::MalformedPayload("ciphertext shorter than AEAD tag"));
        }
        let max_ct = MAX_DATA_FRAME_BYTES - 18;
        if self.ciphertext_and_tag.len() > max_ct {
            return Err(ProtoError::FrameTooLarge {
                len: self.ciphertext_and_tag.len(),
                max: max_ct,
            });
        }
        let mut w = BinWriter::with_capacity(18 + self.ciphertext_and_tag.len());
        w.write_u32(self.epoch);
        w.write_u64(self.counter);
        w.write_u16(self.channel_id.as_u16());
        w.write_bytes(&self.ciphertext_and_tag)?;
        Ok(w.into_vec())
    }

    pub fn decode(bytes: &[u8]) -> Result<Self, ProtoError> {
        let mut r = BinReader::new(bytes);
        let epoch = r.read_u32()?;
        let counter = r.read_u64()?;
        let channel_id = ChannelId::from_u16(r.read_u16()?)?;
        let ciphertext_and_tag = r.read_bytes(MAX_DATA_FRAME_BYTES - 18)?;
        if ciphertext_and_tag.len() < Self::MIN_TAG_BYTES {
            return Err(ProtoError::MalformedPayload("ciphertext shorter than AEAD tag"));
        }
        r.finish()?;
        Ok(Self {
            epoch,
            counter,
            channel_id,
            ciphertext_and_tag,
        })
    }
}
