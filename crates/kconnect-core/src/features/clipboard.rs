use std::time::{Duration, Instant};

use kconnect_proto::SessionMessage;

use crate::error::CoreError;
use crate::traits::ClipboardData;

/// Hard maximum clipboard payload size (16 MiB).
pub const MAX_CLIPBOARD_BYTES: usize = 16 * 1024 * 1024;

/// Echo-suppression window after applying remote clipboard data (1.5 seconds).
pub const CLIPBOARD_ECHO_SUPPRESSION: Duration = Duration::from_millis(1500);

/// Bidirectional clipboard sync helper enforcing the 16 MiB cap and `last_applied_blake3`
/// 1.5s anti-echo suppression.
pub struct ClipboardSync {
    last_local_blake3: Option<[u8; 32]>,
    last_applied_blake3: Option<[u8; 32]>,
    last_applied_at: Option<Instant>,
}

impl ClipboardSync {
    #[must_use]
    pub const fn new() -> Self {
        Self {
            last_local_blake3: None,
            last_applied_blake3: None,
            last_applied_at: None,
        }
    }

    /// Hash canonical clipboard content and validate size <= 16 MiB.
    pub fn digest_and_validate(data: &ClipboardData) -> Result<[u8; 32], CoreError> {
        let mut h = blake3::Hasher::new();
        match data {
            ClipboardData::Text(s) => {
                if s.len() > MAX_CLIPBOARD_BYTES {
                    return Err(CoreError::Clipboard("clipboard text exceeds 16 MiB".into()));
                }
                h.update(b"txt:");
                h.update(s.as_bytes());
            }
            ClipboardData::ImagePng {
                width,
                height,
                png_bytes,
            } => {
                if png_bytes.len() > MAX_CLIPBOARD_BYTES {
                    return Err(CoreError::Clipboard("clipboard image exceeds 16 MiB".into()));
                }
                h.update(b"img:");
                h.update(&width.to_be_bytes());
                h.update(&height.to_be_bytes());
                h.update(png_bytes);
            }
            ClipboardData::FileList(files) => {
                let total_len: usize = files.iter().map(String::len).sum();
                if total_len > MAX_CLIPBOARD_BYTES {
                    return Err(CoreError::Clipboard("clipboard file list exceeds 16 MiB".into()));
                }
                h.update(b"files:");
                for f in files {
                    h.update(f.as_bytes());
                    h.update(&[0]);
                }
            }
        }
        Ok(*h.finalize().as_bytes())
    }

    /// Check whether a locally observed clipboard change should be sent to the remote peer.
    /// Returns `Some(SessionMessage)` if new and not an echo of recently applied remote data.
    pub fn prepare_outbound_at(
        &mut self,
        data: ClipboardData,
        now: Instant,
    ) -> Result<Option<SessionMessage>, CoreError> {
        let digest = Self::digest_and_validate(&data)?;
        if self.last_local_blake3 == Some(digest) {
            return Ok(None);
        }
        if let (Some(applied), Some(applied_at)) = (self.last_applied_blake3, self.last_applied_at)
            && applied == digest
            && now.duration_since(applied_at) < CLIPBOARD_ECHO_SUPPRESSION
        {
            self.last_local_blake3 = Some(digest);
            return Ok(None);
        }
        self.last_local_blake3 = Some(digest);
        Ok(Some(match data {
            ClipboardData::Text(t) => SessionMessage::ClipboardText(t),
            ClipboardData::ImagePng {
                width,
                height,
                png_bytes,
            } => SessionMessage::ClipboardImage {
                width,
                height,
                png_bytes,
            },
            ClipboardData::FileList(files) => SessionMessage::ClipboardFileList(files),
        }))
    }

    /// Record a remotely received clipboard payload before applying it to the local OS clipboard.
    pub fn accept_inbound_at(
        &mut self,
        msg: &SessionMessage,
        now: Instant,
    ) -> Result<ClipboardData, CoreError> {
        let data = match msg {
            SessionMessage::ClipboardText(s) => ClipboardData::Text(s.clone()),
            SessionMessage::ClipboardImage {
                width,
                height,
                png_bytes,
            } => ClipboardData::ImagePng {
                width: *width,
                height: *height,
                png_bytes: png_bytes.clone(),
            },
            SessionMessage::ClipboardFileList(files) => ClipboardData::FileList(files.clone()),
            _ => return Err(CoreError::Clipboard("non-clipboard message".into())),
        };
        let digest = Self::digest_and_validate(&data)?;
        self.last_applied_blake3 = Some(digest);
        self.last_applied_at = Some(now);
        self.last_local_blake3 = Some(digest);
        Ok(data)
    }
}

impl Default for ClipboardSync {
    fn default() -> Self {
        Self::new()
    }
}
