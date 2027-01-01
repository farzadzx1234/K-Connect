//! Windows-only media capture, OpenH264 codec, WASAPI loopback + cpal playback,
//! multi-monitor `VIRTUALDESK` `SendInput` injection, clipboard, and privacy blackout screen.

pub mod audio;
pub mod capture;
pub mod clipboard;
pub mod codec;
pub mod input;
pub mod keyboard_hook;
pub mod mf_codec;
pub mod privacy;

#[cfg(windows)]
pub use audio::{CpalAudioSink, WasapiLoopbackSource};
#[cfg(windows)]
pub use capture::{WinScreenCapturer, enumerate_monitors_internal};
#[cfg(windows)]
pub use clipboard::WinClipboardProvider;
#[cfg(windows)]
pub use codec::{
    HybridH264Encoder, OpenH264Codec, encode_bgra_sharp_png, probe_media_foundation_hw_h264,
};
#[cfg(windows)]
pub use input::{
    ScreenRect, WinInputInjector, map_normalized_to_virtual_desktop, resolve_scan_code,
};
#[cfg(windows)]
pub use keyboard_hook::{
    CapturedKeyEvent, HookDecision, HookDispatchEvent, evaluate_hook_decision,
    is_keyboard_grab_escape_paused, is_target_window_active, keyboard_grab_stats,
    set_keyboard_grab_enabled, set_keyboard_grab_enabled_with_resume, set_keyboard_grab_hwnd,
    set_keyboard_grab_sink, uninstall_keyboard_grab_hook,
};
#[cfg(not(windows))]
pub use input::{ScreenRect, map_normalized_to_virtual_desktop};
#[cfg(windows)]
pub use privacy::WinPrivacyController;

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn virtual_desktop_mapping_handles_negative_multi_monitor_and_rejects_nan() {
        // Left monitor at x=-1920..0, primary at 0..2560
        let left_monitor = ScreenRect {
            x: -1920,
            y: 0,
            width: 1920,
            height: 1080,
        };
        let virtual_desktop = ScreenRect {
            x: -1920,
            y: 0,
            width: 1920 + 2560,
            height: 1440,
        };

        // Top-left of left monitor maps to (0, 0) in virtual desktop
        let (ax0, ay0) =
            map_normalized_to_virtual_desktop(0.0, 0.0, left_monitor, virtual_desktop).unwrap();
        assert_eq!((ax0, ay0), (0, 0));

        // Clamping beyond [0.0, 1.0] works safely
        let (ax_clamped, _) =
            map_normalized_to_virtual_desktop(-5.0, 0.5, left_monitor, virtual_desktop).unwrap();
        assert_eq!(ax_clamped, 0);

        // NaN / Infinity strictly rejected
        assert!(map_normalized_to_virtual_desktop(f32::NAN, 0.5, left_monitor, virtual_desktop).is_err());
        assert!(
            map_normalized_to_virtual_desktop(0.5, f32::INFINITY, left_monitor, virtual_desktop)
                .is_err()
        );
    }

    #[cfg(windows)]
    #[test]
    fn openh264_roundtrip_encode_and_decode() {
        use kconnect_core::VideoCodec as _;
        let mut codec = OpenH264Codec::new(2000, 30).expect("init openh264");
        let w = 64u32;
        let h = 64u32;
        let bgra = vec![0x80u8; (w * h * 4) as usize];
        let enc = codec.encode_bgra(w, h, w * 4, &bgra, true).expect("encode");
        assert!(enc.is_keyframe);
        assert!(!enc.data.is_empty());

        let dec = codec.decode_h264(&enc.data).expect("decode").expect("frame");
        assert_eq!(dec.width, w);
        assert_eq!(dec.height, h);
        assert_eq!(dec.bgra.len(), (w * h * 4) as usize);
    }

    #[cfg(windows)]
    #[test]
    fn vk_code_translates_to_nonzero_at_set1_scan_code() {
        // VK_A (0x41) -> 0x1E, VK_RETURN (0x0D) -> 0x1C on Windows AT Set-1
        assert_eq!(resolve_scan_code(0, 0x41), 0x1E);
        assert_eq!(resolve_scan_code(0, 0x0D), 0x1C);
        // Explicit non-zero scan code is preserved verbatim
        assert_eq!(resolve_scan_code(0x2A, 0x10), 0x2A);
    }
}
