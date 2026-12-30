use std::sync::mpsc as std_mpsc;

use kconnect_proto::{AudioFormat, MonitorInfo, MouseBtn};

use crate::error::CoreError;

/// Raw captured desktop frame in BGRA8 packed layout.
#[derive(Debug, Clone)]
pub struct RawBgraFrame {
    pub monitor_id: u32,
    pub width: u32,
    pub height: u32,
    pub stride: u32,
    pub timestamp_us: u64,
    pub bgra: Vec<u8>,
}

/// Encoded H.264 video frame ready for Channel 1 transmission or MP4 muxing.
#[derive(Debug, Clone)]
pub struct EncodedVideoFrame {
    pub width: u32,
    pub height: u32,
    pub is_keyframe: bool,
    pub data: Vec<u8>,
}

/// Decoded BGRA8 frame ready for Tauri IPC Channel delivery to `<canvas>`.
#[derive(Debug, Clone)]
pub struct DecodedBgraFrame {
    pub width: u32,
    pub height: u32,
    pub bgra: Vec<u8>,
}

/// Raw captured audio buffer.
#[derive(Debug, Clone)]
pub struct RawAudioChunk {
    pub sample_rate: u32,
    pub channels: u16,
    pub timestamp_us: u64,
    pub format: AudioFormat,
    pub data: Vec<u8>,
}

/// Platform-agnostic clipboard payload.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ClipboardData {
    Text(String),
    ImagePng {
        width: u32,
        height: u32,
        png_bytes: Vec<u8>,
    },
    FileList(Vec<String>),
}

/// Platform-agnostic screen capture source (`kconnect-win-media` on Windows, MediaProjection on Android).
pub trait VideoSource: Send + Sync {
    fn list_monitors(&self) -> Result<Vec<MonitorInfo>, CoreError>;
    fn start_capture(
        &mut self,
        monitor_id: u32,
        frame_tx: std_mpsc::SyncSender<RawBgraFrame>,
    ) -> Result<(), CoreError>;
    fn switch_monitor(&mut self, monitor_id: u32) -> Result<(), CoreError>;
    fn stop(&mut self) -> Result<(), CoreError>;
}

/// Platform-agnostic H.264 encoder/decoder abstraction.
pub trait VideoCodec: Send + Sync {
    fn encode_bgra(
        &mut self,
        width: u32,
        height: u32,
        stride: u32,
        bgra: &[u8],
        force_idr: bool,
    ) -> Result<EncodedVideoFrame, CoreError>;

    fn decode_h264(&mut self, nal_bytes: &[u8]) -> Result<Option<DecodedBgraFrame>, CoreError>;
}

/// Platform-agnostic loopback audio capture source.
pub trait AudioSource: Send + Sync {
    fn start_loopback(
        &mut self,
        audio_tx: std_mpsc::SyncSender<RawAudioChunk>,
    ) -> Result<(), CoreError>;
    fn stop(&mut self) -> Result<(), CoreError>;
}

/// Platform-agnostic audio playback sink.
pub trait AudioSink: Send + Sync {
    fn push_audio(
        &mut self,
        sample_rate: u32,
        channels: u16,
        format: AudioFormat,
        pcm_bytes: &[u8],
    ) -> Result<(), CoreError>;
    fn stop(&mut self) -> Result<(), CoreError>;
}

/// Platform-agnostic remote input injection trait (`SendInput` on Windows, AccessibilityService on Android).
pub trait InputInjector: Send + Sync {
    fn inject_mouse_move(
        &mut self,
        x_norm: f32,
        y_norm: f32,
        monitor_id: u32,
    ) -> Result<(), CoreError>;
    fn inject_mouse_button(&mut self, button: MouseBtn, pressed: bool) -> Result<(), CoreError>;
    fn inject_mouse_wheel(&mut self, delta_x: i32, delta_y: i32) -> Result<(), CoreError>;
    fn inject_key(
        &mut self,
        scan_code: u16,
        vk_code: u16,
        extended: bool,
        pressed: bool,
    ) -> Result<(), CoreError>;
    fn release_all_keys(&mut self) -> Result<(), CoreError>;
}

/// Platform-agnostic clipboard read/write trait.
pub trait ClipboardProvider: Send + Sync {
    fn read_clipboard(&self) -> Result<Option<ClipboardData>, CoreError>;
    fn write_clipboard(&self, data: &ClipboardData) -> Result<(), CoreError>;
}

/// Platform-agnostic privacy curtain + local input lockout controller.
pub trait PrivacyController: Send + Sync {
    fn set_privacy_screen(&mut self, enabled: bool) -> Result<(), CoreError>;
    fn is_active(&self) -> bool;
}
