use serde::{Deserialize, Serialize};

use crate::codec::{BinReader, BinWriter, MAX_PROTOCOL_STRING_BYTES};
use crate::error::ProtoError;
use crate::frame::MAX_DATA_FRAME_BYTES;
use crate::types::{AudioFormat, ChannelId, DirEntry, MonitorInfo, MouseBtn, PermissionProfile, VideoCodec};

pub const MAX_MONITORS_PER_MSG: usize = 64;
pub const MAX_DIR_ENTRIES_PER_MSG: usize = 16_384;
pub const MAX_CLIPBOARD_FILES: usize = 1_024;
pub const MAX_MEDIA_PAYLOAD_BYTES: usize = MAX_DATA_FRAME_BYTES - 256;

/// Multiplexed Layer-2 session messages carried inside `SessionEncrypted` across Channels `0..=9`.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub enum SessionMessage {
    // Channel 0: Control
    PermissionRequest { requested: PermissionProfile },
    PermissionGrant { granted: PermissionProfile },
    PermissionReject { reason: String },
    MonitorList { monitors: Vec<MonitorInfo> },
    SelectMonitor { monitor_id: u32 },
    QualityHint { target_fps: u8, max_bitrate_kbps: u32, scale_percent: u8 },
    PrivacyModeToggle { enabled: bool },
    ElevationStatus { elevated: bool, on_secure_desktop: bool },
    RekeyNotice { next_epoch: u32 },
    RekeyAck { epoch: u32 },
    Ping { timestamp_ms: u64 },
    Pong { timestamp_ms: u64 },
    Disconnect { reason: String },

    // Channel 1: Video
    VideoFrame {
        monitor_id: u32,
        width: u32,
        height: u32,
        timestamp_us: u64,
        is_keyframe: bool,
        codec: VideoCodec,
        data: Vec<u8>,
    },
    RequestKeyframe { monitor_id: u32 },

    // Channel 2: Audio
    AudioFrame {
        sample_rate: u32,
        channels: u16,
        timestamp_us: u64,
        format: AudioFormat,
        data: Vec<u8>,
    },

    // Channel 3: Input
    MouseMove { x_norm: f32, y_norm: f32, monitor_id: u32 },
    MouseButton { button: MouseBtn, pressed: bool },
    MouseWheel { delta_x: i32, delta_y: i32 },
    KeyEvent { scan_code: u16, vk_code: u16, extended: bool, pressed: bool },
    ReleaseAllKeys,

    // Channel 4: Clipboard
    ClipboardText(String),
    ClipboardImage { width: u32, height: u32, png_bytes: Vec<u8> },
    ClipboardFileList(Vec<String>),

    // Channel 5: FileTransfer
    DirListReq { path: String },
    DirListResp { path: String, entries: Vec<DirEntry>, error: Option<String> },
    FileOffer {
        transfer_id: u64,
        remote_path: String,
        size: u64,
        blake3_full: [u8; 32],
        chunk_size: u32,
    },
    FileResumeReq { transfer_id: u64, start_offset: u64 },
    FileChunk {
        transfer_id: u64,
        offset: u64,
        blake3_chunk: [u8; 32],
        data: Vec<u8>,
    },
    FileAck {
        transfer_id: u64,
        next_offset: u64,
        complete: bool,
        verified_ok: bool,
    },
    FileCancel { transfer_id: u64, reason: String },

    // Channel 6: Chat
    ChatMessage { id: u64, timestamp_ms: u64, sender_name: String, text: String },

    // Channel 7: Whiteboard
    StrokeStart {
        stroke_id: u64,
        color_rgba: u32,
        width_norm: f32,
        x_norm: f32,
        y_norm: f32,
    },
    StrokePoint { stroke_id: u64, x_norm: f32, y_norm: f32 },
    StrokeEnd { stroke_id: u64 },
    ClearBoard,
    UndoStroke { stroke_id: u64 },

    // Channel 8: TcpTunnel
    TunnelOpen { tunnel_id: u32, target_host: String, target_port: u16 },
    TunnelOpenAck { tunnel_id: u32, ok: bool, error: Option<String> },
    TunnelData { tunnel_id: u32, data: Vec<u8> },
    TunnelClose { tunnel_id: u32, reason: Option<String> },

    // Channel 9: WakeOnLan
    WolRelayReq { mac: [u8; 6], broadcast_addr: Option<String>, port: u16 },
    WolRelayResp { sent: bool, error: Option<String> },
}

impl SessionMessage {
    /// Return the mandatory channel for this message variant.
    #[must_use]
    pub const fn channel_id(&self) -> ChannelId {
        match self {
            Self::PermissionRequest { .. }
            | Self::PermissionGrant { .. }
            | Self::PermissionReject { .. }
            | Self::MonitorList { .. }
            | Self::SelectMonitor { .. }
            | Self::QualityHint { .. }
            | Self::PrivacyModeToggle { .. }
            | Self::ElevationStatus { .. }
            | Self::RekeyNotice { .. }
            | Self::RekeyAck { .. }
            | Self::Ping { .. }
            | Self::Pong { .. }
            | Self::Disconnect { .. } => ChannelId::Control,

            Self::VideoFrame { .. } | Self::RequestKeyframe { .. } => ChannelId::Video,
            Self::AudioFrame { .. } => ChannelId::Audio,

            Self::MouseMove { .. }
            | Self::MouseButton { .. }
            | Self::MouseWheel { .. }
            | Self::KeyEvent { .. }
            | Self::ReleaseAllKeys => ChannelId::Input,

            Self::ClipboardText(_) | Self::ClipboardImage { .. } | Self::ClipboardFileList(_) => {
                ChannelId::Clipboard
            }

            Self::DirListReq { .. }
            | Self::DirListResp { .. }
            | Self::FileOffer { .. }
            | Self::FileResumeReq { .. }
            | Self::FileChunk { .. }
            | Self::FileAck { .. }
            | Self::FileCancel { .. } => ChannelId::FileTransfer,

            Self::ChatMessage { .. } => ChannelId::Chat,

            Self::StrokeStart { .. }
            | Self::StrokePoint { .. }
            | Self::StrokeEnd { .. }
            | Self::ClearBoard
            | Self::UndoStroke { .. } => ChannelId::Whiteboard,

            Self::TunnelOpen { .. }
            | Self::TunnelOpenAck { .. }
            | Self::TunnelData { .. }
            | Self::TunnelClose { .. } => ChannelId::TcpTunnel,

            Self::WolRelayReq { .. } | Self::WolRelayResp { .. } => ChannelId::WakeOnLan,
        }
    }

    pub fn encode(&self) -> Result<Vec<u8>, ProtoError> {
        let mut w = BinWriter::with_capacity(64);
        match self {
            Self::PermissionRequest { requested } => {
                w.write_u8(0x01);
                write_perm(&mut w, requested);
            }
            Self::PermissionGrant { granted } => {
                w.write_u8(0x02);
                write_perm(&mut w, granted);
            }
            Self::PermissionReject { reason } => {
                w.write_u8(0x03);
                w.write_str(reason)?;
            }
            Self::MonitorList { monitors } => {
                w.write_u8(0x04);
                if monitors.len() > MAX_MONITORS_PER_MSG {
                    return Err(ProtoError::MalformedPayload("too many monitors"));
                }
                w.write_u32(monitors.len() as u32);
                for m in monitors {
                    w.write_u32(m.id);
                    w.write_str(&m.name)?;
                    w.write_u32(m.width);
                    w.write_u32(m.height);
                    w.write_i32(m.x);
                    w.write_i32(m.y);
                    w.write_bool(m.is_primary);
                }
            }
            Self::SelectMonitor { monitor_id } => {
                w.write_u8(0x05);
                w.write_u32(*monitor_id);
            }
            Self::QualityHint {
                target_fps,
                max_bitrate_kbps,
                scale_percent,
            } => {
                w.write_u8(0x06);
                w.write_u8(*target_fps);
                w.write_u32(*max_bitrate_kbps);
                w.write_u8(*scale_percent);
            }
            Self::PrivacyModeToggle { enabled } => {
                w.write_u8(0x07);
                w.write_bool(*enabled);
            }
            Self::ElevationStatus {
                elevated,
                on_secure_desktop,
            } => {
                w.write_u8(0x08);
                w.write_bool(*elevated);
                w.write_bool(*on_secure_desktop);
            }
            Self::RekeyNotice { next_epoch } => {
                w.write_u8(0x09);
                w.write_u32(*next_epoch);
            }
            Self::RekeyAck { epoch } => {
                w.write_u8(0x0A);
                w.write_u32(*epoch);
            }
            Self::Ping { timestamp_ms } => {
                w.write_u8(0x0B);
                w.write_u64(*timestamp_ms);
            }
            Self::Pong { timestamp_ms } => {
                w.write_u8(0x0C);
                w.write_u64(*timestamp_ms);
            }
            Self::Disconnect { reason } => {
                w.write_u8(0x0D);
                w.write_str(reason)?;
            }

            // Channel 1
            Self::VideoFrame {
                monitor_id,
                width,
                height,
                timestamp_us,
                is_keyframe,
                codec,
                data,
            } => {
                w.write_u8(0x10);
                w.write_u32(*monitor_id);
                w.write_u32(*width);
                w.write_u32(*height);
                w.write_u64(*timestamp_us);
                w.write_bool(*is_keyframe);
                w.write_u8(*codec as u8);
                w.write_bytes(data)?;
            }
            Self::RequestKeyframe { monitor_id } => {
                w.write_u8(0x11);
                w.write_u32(*monitor_id);
            }

            // Channel 2
            Self::AudioFrame {
                sample_rate,
                channels,
                timestamp_us,
                format,
                data,
            } => {
                w.write_u8(0x20);
                w.write_u32(*sample_rate);
                w.write_u16(*channels);
                w.write_u64(*timestamp_us);
                w.write_u8(*format as u8);
                w.write_bytes(data)?;
            }

            // Channel 3
            Self::MouseMove {
                x_norm,
                y_norm,
                monitor_id,
            } => {
                w.write_u8(0x30);
                w.write_f32(*x_norm);
                w.write_f32(*y_norm);
                w.write_u32(*monitor_id);
            }
            Self::MouseButton { button, pressed } => {
                w.write_u8(0x31);
                w.write_u8(*button as u8);
                w.write_bool(*pressed);
            }
            Self::MouseWheel { delta_x, delta_y } => {
                w.write_u8(0x32);
                w.write_i32(*delta_x);
                w.write_i32(*delta_y);
            }
            Self::KeyEvent {
                scan_code,
                vk_code,
                extended,
                pressed,
            } => {
                w.write_u8(0x33);
                w.write_u16(*scan_code);
                w.write_u16(*vk_code);
                w.write_bool(*extended);
                w.write_bool(*pressed);
            }
            Self::ReleaseAllKeys => {
                w.write_u8(0x34);
            }

            // Channel 4
            Self::ClipboardText(text) => {
                w.write_u8(0x40);
                w.write_str(text)?;
            }
            Self::ClipboardImage {
                width,
                height,
                png_bytes,
            } => {
                w.write_u8(0x41);
                w.write_u32(*width);
                w.write_u32(*height);
                w.write_bytes(png_bytes)?;
            }
            Self::ClipboardFileList(files) => {
                w.write_u8(0x42);
                if files.len() > MAX_CLIPBOARD_FILES {
                    return Err(ProtoError::MalformedPayload("too many clipboard files"));
                }
                w.write_u32(files.len() as u32);
                for f in files {
                    w.write_str(f)?;
                }
            }

            // Channel 5
            Self::DirListReq { path } => {
                w.write_u8(0x50);
                w.write_str(path)?;
            }
            Self::DirListResp {
                path,
                entries,
                error,
            } => {
                w.write_u8(0x51);
                w.write_str(path)?;
                if entries.len() > MAX_DIR_ENTRIES_PER_MSG {
                    return Err(ProtoError::MalformedPayload("too many dir entries"));
                }
                w.write_u32(entries.len() as u32);
                for e in entries {
                    w.write_str(&e.name)?;
                    w.write_bool(e.is_dir);
                    w.write_u64(e.size);
                    w.write_u64(e.modified_unix_ms);
                }
                w.write_opt_str(error.as_deref())?;
            }
            Self::FileOffer {
                transfer_id,
                remote_path,
                size,
                blake3_full,
                chunk_size,
            } => {
                w.write_u8(0x52);
                w.write_u64(*transfer_id);
                w.write_str(remote_path)?;
                w.write_u64(*size);
                w.write_fixed(blake3_full);
                w.write_u32(*chunk_size);
            }
            Self::FileResumeReq {
                transfer_id,
                start_offset,
            } => {
                w.write_u8(0x53);
                w.write_u64(*transfer_id);
                w.write_u64(*start_offset);
            }
            Self::FileChunk {
                transfer_id,
                offset,
                blake3_chunk,
                data,
            } => {
                w.write_u8(0x54);
                w.write_u64(*transfer_id);
                w.write_u64(*offset);
                w.write_fixed(blake3_chunk);
                w.write_bytes(data)?;
            }
            Self::FileAck {
                transfer_id,
                next_offset,
                complete,
                verified_ok,
            } => {
                w.write_u8(0x55);
                w.write_u64(*transfer_id);
                w.write_u64(*next_offset);
                w.write_bool(*complete);
                w.write_bool(*verified_ok);
            }
            Self::FileCancel {
                transfer_id,
                reason,
            } => {
                w.write_u8(0x56);
                w.write_u64(*transfer_id);
                w.write_str(reason)?;
            }

            // Channel 6
            Self::ChatMessage {
                id,
                timestamp_ms,
                sender_name,
                text,
            } => {
                w.write_u8(0x60);
                w.write_u64(*id);
                w.write_u64(*timestamp_ms);
                w.write_str(sender_name)?;
                w.write_str(text)?;
            }

            // Channel 7
            Self::StrokeStart {
                stroke_id,
                color_rgba,
                width_norm,
                x_norm,
                y_norm,
            } => {
                w.write_u8(0x70);
                w.write_u64(*stroke_id);
                w.write_u32(*color_rgba);
                w.write_f32(*width_norm);
                w.write_f32(*x_norm);
                w.write_f32(*y_norm);
            }
            Self::StrokePoint {
                stroke_id,
                x_norm,
                y_norm,
            } => {
                w.write_u8(0x71);
                w.write_u64(*stroke_id);
                w.write_f32(*x_norm);
                w.write_f32(*y_norm);
            }
            Self::StrokeEnd { stroke_id } => {
                w.write_u8(0x72);
                w.write_u64(*stroke_id);
            }
            Self::ClearBoard => {
                w.write_u8(0x73);
            }
            Self::UndoStroke { stroke_id } => {
                w.write_u8(0x74);
                w.write_u64(*stroke_id);
            }

            // Channel 8
            Self::TunnelOpen {
                tunnel_id,
                target_host,
                target_port,
            } => {
                w.write_u8(0x80);
                w.write_u32(*tunnel_id);
                w.write_str(target_host)?;
                w.write_u16(*target_port);
            }
            Self::TunnelOpenAck {
                tunnel_id,
                ok,
                error,
            } => {
                w.write_u8(0x81);
                w.write_u32(*tunnel_id);
                w.write_bool(*ok);
                w.write_opt_str(error.as_deref())?;
            }
            Self::TunnelData { tunnel_id, data } => {
                w.write_u8(0x82);
                w.write_u32(*tunnel_id);
                w.write_bytes(data)?;
            }
            Self::TunnelClose { tunnel_id, reason } => {
                w.write_u8(0x83);
                w.write_u32(*tunnel_id);
                w.write_opt_str(reason.as_deref())?;
            }

            // Channel 9
            Self::WolRelayReq {
                mac,
                broadcast_addr,
                port,
            } => {
                w.write_u8(0x90);
                w.write_fixed(mac);
                w.write_opt_str(broadcast_addr.as_deref())?;
                w.write_u16(*port);
            }
            Self::WolRelayResp { sent, error } => {
                w.write_u8(0x91);
                w.write_bool(*sent);
                w.write_opt_str(error.as_deref())?;
            }
        }
        Ok(w.into_vec())
    }

    pub fn decode(expected_channel: ChannelId, bytes: &[u8]) -> Result<Self, ProtoError> {
        let mut r = BinReader::new(bytes);
        let tag = r.read_u8()?;
        let msg = match tag {
            0x01 => Self::PermissionRequest {
                requested: read_perm(&mut r)?,
            },
            0x02 => Self::PermissionGrant {
                granted: read_perm(&mut r)?,
            },
            0x03 => Self::PermissionReject {
                reason: r.read_str(MAX_PROTOCOL_STRING_BYTES)?,
            },
            0x04 => {
                let count = r.read_count(MAX_MONITORS_PER_MSG)?;
                let mut monitors = Vec::with_capacity(count);
                for _ in 0..count {
                    monitors.push(MonitorInfo {
                        id: r.read_u32()?,
                        name: r.read_str(256)?,
                        width: r.read_u32()?,
                        height: r.read_u32()?,
                        x: r.read_i32()?,
                        y: r.read_i32()?,
                        is_primary: r.read_bool()?,
                    });
                }
                Self::MonitorList { monitors }
            }
            0x05 => Self::SelectMonitor {
                monitor_id: r.read_u32()?,
            },
            0x06 => Self::QualityHint {
                target_fps: r.read_u8()?,
                max_bitrate_kbps: r.read_u32()?,
                scale_percent: r.read_u8()?,
            },
            0x07 => Self::PrivacyModeToggle {
                enabled: r.read_bool()?,
            },
            0x08 => Self::ElevationStatus {
                elevated: r.read_bool()?,
                on_secure_desktop: r.read_bool()?,
            },
            0x09 => Self::RekeyNotice {
                next_epoch: r.read_u32()?,
            },
            0x0A => Self::RekeyAck {
                epoch: r.read_u32()?,
            },
            0x0B => Self::Ping {
                timestamp_ms: r.read_u64()?,
            },
            0x0C => Self::Pong {
                timestamp_ms: r.read_u64()?,
            },
            0x0D => Self::Disconnect {
                reason: r.read_str(MAX_PROTOCOL_STRING_BYTES)?,
            },

            0x10 => Self::VideoFrame {
                monitor_id: r.read_u32()?,
                width: r.read_u32()?,
                height: r.read_u32()?,
                timestamp_us: r.read_u64()?,
                is_keyframe: r.read_bool()?,
                codec: VideoCodec::from_u8(r.read_u8()?)?,
                data: r.read_bytes(MAX_MEDIA_PAYLOAD_BYTES)?,
            },
            0x11 => Self::RequestKeyframe {
                monitor_id: r.read_u32()?,
            },

            0x20 => Self::AudioFrame {
                sample_rate: r.read_u32()?,
                channels: r.read_u16()?,
                timestamp_us: r.read_u64()?,
                format: AudioFormat::from_u8(r.read_u8()?)?,
                data: r.read_bytes(MAX_MEDIA_PAYLOAD_BYTES)?,
            },

            0x30 => Self::MouseMove {
                x_norm: r.read_f32()?,
                y_norm: r.read_f32()?,
                monitor_id: r.read_u32()?,
            },
            0x31 => Self::MouseButton {
                button: MouseBtn::from_u8(r.read_u8()?)?,
                pressed: r.read_bool()?,
            },
            0x32 => Self::MouseWheel {
                delta_x: r.read_i32()?,
                delta_y: r.read_i32()?,
            },
            0x33 => Self::KeyEvent {
                scan_code: r.read_u16()?,
                vk_code: r.read_u16()?,
                extended: r.read_bool()?,
                pressed: r.read_bool()?,
            },
            0x34 => Self::ReleaseAllKeys,

            0x40 => Self::ClipboardText(r.read_str(MAX_MEDIA_PAYLOAD_BYTES)?),
            0x41 => Self::ClipboardImage {
                width: r.read_u32()?,
                height: r.read_u32()?,
                png_bytes: r.read_bytes(MAX_MEDIA_PAYLOAD_BYTES)?,
            },
            0x42 => {
                let count = r.read_count(MAX_CLIPBOARD_FILES)?;
                let mut files = Vec::with_capacity(count);
                for _ in 0..count {
                    files.push(r.read_str(4096)?);
                }
                Self::ClipboardFileList(files)
            }

            0x50 => Self::DirListReq {
                path: r.read_str(4096)?,
            },
            0x51 => {
                let path = r.read_str(4096)?;
                let count = r.read_count(MAX_DIR_ENTRIES_PER_MSG)?;
                let mut entries = Vec::with_capacity(count);
                for _ in 0..count {
                    entries.push(DirEntry {
                        name: r.read_str(1024)?,
                        is_dir: r.read_bool()?,
                        size: r.read_u64()?,
                        modified_unix_ms: r.read_u64()?,
                    });
                }
                let error = r.read_opt_str(MAX_PROTOCOL_STRING_BYTES)?;
                Self::DirListResp {
                    path,
                    entries,
                    error,
                }
            }
            0x52 => Self::FileOffer {
                transfer_id: r.read_u64()?,
                remote_path: r.read_str(4096)?,
                size: r.read_u64()?,
                blake3_full: r.read_array::<32>()?,
                chunk_size: r.read_u32()?,
            },
            0x53 => Self::FileResumeReq {
                transfer_id: r.read_u64()?,
                start_offset: r.read_u64()?,
            },
            0x54 => Self::FileChunk {
                transfer_id: r.read_u64()?,
                offset: r.read_u64()?,
                blake3_chunk: r.read_array::<32>()?,
                data: r.read_bytes(MAX_MEDIA_PAYLOAD_BYTES)?,
            },
            0x55 => Self::FileAck {
                transfer_id: r.read_u64()?,
                next_offset: r.read_u64()?,
                complete: r.read_bool()?,
                verified_ok: r.read_bool()?,
            },
            0x56 => Self::FileCancel {
                transfer_id: r.read_u64()?,
                reason: r.read_str(MAX_PROTOCOL_STRING_BYTES)?,
            },

            0x60 => Self::ChatMessage {
                id: r.read_u64()?,
                timestamp_ms: r.read_u64()?,
                sender_name: r.read_str(256)?,
                text: r.read_str(MAX_PROTOCOL_STRING_BYTES)?,
            },

            0x70 => Self::StrokeStart {
                stroke_id: r.read_u64()?,
                color_rgba: r.read_u32()?,
                width_norm: r.read_f32()?,
                x_norm: r.read_f32()?,
                y_norm: r.read_f32()?,
            },
            0x71 => Self::StrokePoint {
                stroke_id: r.read_u64()?,
                x_norm: r.read_f32()?,
                y_norm: r.read_f32()?,
            },
            0x72 => Self::StrokeEnd {
                stroke_id: r.read_u64()?,
            },
            0x73 => Self::ClearBoard,
            0x74 => Self::UndoStroke {
                stroke_id: r.read_u64()?,
            },

            0x80 => Self::TunnelOpen {
                tunnel_id: r.read_u32()?,
                target_host: r.read_str(512)?,
                target_port: r.read_u16()?,
            },
            0x81 => Self::TunnelOpenAck {
                tunnel_id: r.read_u32()?,
                ok: r.read_bool()?,
                error: r.read_opt_str(MAX_PROTOCOL_STRING_BYTES)?,
            },
            0x82 => Self::TunnelData {
                tunnel_id: r.read_u32()?,
                data: r.read_bytes(MAX_MEDIA_PAYLOAD_BYTES)?,
            },
            0x83 => Self::TunnelClose {
                tunnel_id: r.read_u32()?,
                reason: r.read_opt_str(MAX_PROTOCOL_STRING_BYTES)?,
            },

            0x90 => Self::WolRelayReq {
                mac: r.read_array::<6>()?,
                broadcast_addr: r.read_opt_str(128)?,
                port: r.read_u16()?,
            },
            0x91 => Self::WolRelayResp {
                sent: r.read_bool()?,
                error: r.read_opt_str(MAX_PROTOCOL_STRING_BYTES)?,
            },

            _ => return Err(ProtoError::MalformedPayload("unknown session message tag")),
        };
        r.finish()?;
        let actual = msg.channel_id();
        if actual != expected_channel {
            return Err(ProtoError::ChannelMismatch {
                expected: expected_channel.as_u16(),
                actual: actual.as_u16(),
            });
        }
        Ok(msg)
    }
}

fn write_perm(w: &mut BinWriter, p: &PermissionProfile) {
    w.write_bool(p.view_screen);
    w.write_bool(p.mouse_keyboard);
    w.write_bool(p.audio);
    w.write_bool(p.clipboard);
    w.write_bool(p.file_transfer);
    w.write_bool(p.privacy_screen);
    w.write_bool(p.tcp_tunnel);
    w.write_bool(p.view_only);
    if p.full_drive_access {
        w.write_bool(true);
    }
}

fn read_perm(r: &mut BinReader<'_>) -> Result<PermissionProfile, ProtoError> {
    Ok(PermissionProfile {
        view_screen: r.read_bool()?,
        mouse_keyboard: r.read_bool()?,
        audio: r.read_bool()?,
        clipboard: r.read_bool()?,
        file_transfer: r.read_bool()?,
        privacy_screen: r.read_bool()?,
        tcp_tunnel: r.read_bool()?,
        view_only: r.read_bool()?,
        full_drive_access: if r.remaining() > 0 {
            r.read_bool()?
        } else {
            false
        },
    })
}
