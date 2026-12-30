use std::fs::{self, File};
use std::io::BufWriter;
use std::path::{Path, PathBuf};

use chacha20poly1305::{
    XChaCha20Poly1305, XNonce,
    aead::{Aead as _, KeyInit as _, Payload},
};
use getrandom::SysRng;
use mp4::{AvcConfig, Bytes, MediaConfig, Mp4Config, Mp4Sample, Mp4Writer, TrackConfig};
use rand_core::{Rng as _, UnwrapErr};

use crate::error::CoreError;

/// Local session recording container writer using `mp4 0.14` (standard H.264 MP4)
/// with optional XChaCha20-Poly1305 encryption-at-rest wrapper (`.kcrec`).
pub struct Mp4Recorder {
    output_path: PathBuf,
    temp_mp4_path: PathBuf,
    width: u16,
    height: u16,
    timescale: u32,
    writer: Option<Mp4Writer<BufWriter<File>>>,
    track_added: bool,
    start_timestamp_us: Option<u64>,
    last_pts_ms: u64,
    encryption_key: Option<[u8; 32]>,
}

impl Mp4Recorder {
    /// Create a new MP4 recorder targeting `output_path`.
    /// If `encryption_key` is `Some`, `finish()` encrypts the finalized MP4 into `output_path`
    /// with XChaCha20-Poly1305 and removes the plaintext temporary file.
    pub fn new(
        output_path: impl AsRef<Path>,
        width: u32,
        height: u32,
        encryption_key: Option<[u8; 32]>,
    ) -> Result<Self, CoreError> {
        let output_path = output_path.as_ref().to_path_buf();
        if let Some(parent) = output_path.parent() {
            fs::create_dir_all(parent)?;
        }
        let temp_mp4_path = if encryption_key.is_some() {
            output_path.with_extension("mp4.tmp")
        } else {
            output_path.clone()
        };

        let config = Mp4Config {
            major_brand: "isom".parse().map_err(|_| CoreError::Mp4("brand".into()))?,
            minor_version: 512,
            compatible_brands: vec![
                "isom".parse().map_err(|_| CoreError::Mp4("brand".into()))?,
                "iso2".parse().map_err(|_| CoreError::Mp4("brand".into()))?,
                "avc1".parse().map_err(|_| CoreError::Mp4("brand".into()))?,
                "mp41".parse().map_err(|_| CoreError::Mp4("brand".into()))?,
            ],
            timescale: 1000,
        };
        let file = File::create(&temp_mp4_path)?;
        let writer = Mp4Writer::write_start(BufWriter::new(file), &config)
            .map_err(|e| CoreError::Mp4(e.to_string()))?;

        Ok(Self {
            output_path,
            temp_mp4_path,
            width: u16::try_from(width).map_err(|_| CoreError::Mp4("width overflow".into()))?,
            height: u16::try_from(height).map_err(|_| CoreError::Mp4("height overflow".into()))?,
            timescale: 1000,
            writer: Some(writer),
            track_added: false,
            start_timestamp_us: None,
            last_pts_ms: 0,
            encryption_key,
        })
    }

    /// Write one Annex-B H.264 video frame (`00 00 00 01` / `00 00 01` NAL units).
    /// Extracts SPS/PPS on the first keyframe to initialize the MP4 `avc1` track, then converts
    /// video slice NALs to AVCC 4-byte length-prefixed format.
    pub fn write_h264_annexb(
        &mut self,
        timestamp_us: u64,
        is_keyframe: bool,
        annexb: &[u8],
    ) -> Result<(), CoreError> {
        let nals = split_annexb_nals(annexb);
        if nals.is_empty() {
            return Ok(());
        }

        let mut sps_opt: Option<&[u8]> = None;
        let mut pps_opt: Option<&[u8]> = None;
        let mut avcc_payload = Vec::with_capacity(annexb.len() + 16);

        for nal in &nals {
            if nal.is_empty() {
                continue;
            }
            let nal_type = nal[0] & 0x1F;
            match nal_type {
                7 => sps_opt = Some(nal),
                8 => pps_opt = Some(nal),
                _ => {
                    let len = u32::try_from(nal.len())
                        .map_err(|_| CoreError::Mp4("NAL too large".into()))?;
                    avcc_payload.extend_from_slice(&len.to_be_bytes());
                    avcc_payload.extend_from_slice(nal);
                }
            }
        }

        let writer = self
            .writer
            .as_mut()
            .ok_or_else(|| CoreError::Mp4("recorder already finalized".into()))?;

        if !self.track_added {
            let (Some(sps), Some(pps)) = (sps_opt, pps_opt) else {
                // Wait until SPS & PPS arrive (keyframe) before adding MP4 video track.
                return Ok(());
            };
            let track_cfg = TrackConfig::from(MediaConfig::AvcConfig(AvcConfig {
                width: self.width,
                height: self.height,
                seq_param_set: sps.to_vec(),
                pic_param_set: pps.to_vec(),
            }));
            writer
                .add_track(&track_cfg)
                .map_err(|e| CoreError::Mp4(e.to_string()))?;
            self.track_added = true;
        }

        if avcc_payload.is_empty() {
            return Ok(());
        }

        let base = *self.start_timestamp_us.get_or_insert(timestamp_us);
        let pts_ms = timestamp_us.saturating_sub(base) / 1000;
        let duration = pts_ms.saturating_sub(self.last_pts_ms).max(1) as u32;
        self.last_pts_ms = pts_ms;

        let sample = Mp4Sample {
            start_time: pts_ms,
            duration,
            rendering_offset: 0,
            is_sync: is_keyframe,
            bytes: Bytes::from(avcc_payload),
        };
        writer
            .write_sample(1, &sample)
            .map_err(|e| CoreError::Mp4(e.to_string()))?;
        let _ = self.timescale;
        Ok(())
    }

    /// Finalize MP4 headers (`moov` atom) and optionally encrypt at rest.
    pub fn finish(&mut self) -> Result<(), CoreError> {
        let Some(mut writer) = self.writer.take() else {
            return Ok(());
        };
        writer
            .write_end()
            .map_err(|e| CoreError::Mp4(e.to_string()))?;
        drop(writer);

        if let Some(key) = self.encryption_key {
            let plain = fs::read(&self.temp_mp4_path)?;
            let mut nonce_bytes = [0u8; 24];
            UnwrapErr(SysRng).fill_bytes(&mut nonce_bytes);
            let cipher = XChaCha20Poly1305::new((&key).into());
            let ct = cipher
                .encrypt(
                    &XNonce::from(nonce_bytes),
                    Payload {
                        msg: &plain,
                        aad: b"kconnect-rec-v1",
                    },
                )
                .map_err(|_| CoreError::Mp4("recording encryption failed".into()))?;
            let mut out = Vec::with_capacity(8 + 24 + ct.len());
            out.extend_from_slice(b"KCREC001");
            out.extend_from_slice(&nonce_bytes);
            out.extend_from_slice(&ct);
            fs::write(&self.output_path, &out)?;
            let _ = fs::remove_file(&self.temp_mp4_path);
        }
        Ok(())
    }
}

impl Drop for Mp4Recorder {
    fn drop(&mut self) {
        let _ = self.finish();
    }
}

/// Split an Annex-B byte stream into individual raw NAL slices (without start codes).
#[must_use]
pub fn split_annexb_nals(data: &[u8]) -> Vec<&[u8]> {
    let mut offsets = Vec::new();
    let mut i = 0;
    while i + 2 < data.len() {
        if data[i] == 0 && data[i + 1] == 0 {
            if i + 3 < data.len() && data[i + 2] == 0 && data[i + 3] == 1 {
                offsets.push((i, 4));
                i += 4;
                continue;
            }
            if data[i + 2] == 1 {
                offsets.push((i, 3));
                i += 3;
                continue;
            }
        }
        i += 1;
    }

    if offsets.is_empty() {
        if data.is_empty() {
            return Vec::new();
        }
        return vec![data];
    }

    let mut nals = Vec::with_capacity(offsets.len());
    for idx in 0..offsets.len() {
        let start = offsets[idx].0 + offsets[idx].1;
        let end = if idx + 1 < offsets.len() {
            offsets[idx + 1].0
        } else {
            data.len()
        };
        if start < end {
            nals.push(&data[start..end]);
        }
    }
    nals
}
