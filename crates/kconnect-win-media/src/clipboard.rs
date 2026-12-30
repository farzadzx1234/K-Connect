#[cfg(windows)]
mod imp {
    use std::ptr;

    use kconnect_core::{ClipboardData, ClipboardProvider, CoreError, MAX_CLIPBOARD_BYTES};
    use windows::Win32::Foundation::{HANDLE, HGLOBAL, HWND};
    use windows::Win32::System::DataExchange::{
        CloseClipboard, EmptyClipboard, GetClipboardData, IsClipboardFormatAvailable,
        OpenClipboard, RegisterClipboardFormatW, SetClipboardData,
    };
    use windows::Win32::System::Memory::{GMEM_MOVEABLE, GlobalAlloc, GlobalLock, GlobalSize, GlobalUnlock};
    use windows::Win32::System::Ole::{CF_HDROP, CF_UNICODETEXT};
    use windows::Win32::UI::Shell::{DragQueryFileW, HDROP};
    use windows::core::w;

    /// Win32 clipboard provider supporting UTF-16 text (`CF_UNICODETEXT`),
    /// PNG images (`"PNG"` registered format), and file lists (`CF_HDROP`).
    pub struct WinClipboardProvider;

    impl WinClipboardProvider {
        #[must_use]
        pub const fn new() -> Self {
            Self
        }
    }

    impl Default for WinClipboardProvider {
        fn default() -> Self {
            Self::new()
        }
    }

    struct ClipboardGuard;
    impl Drop for ClipboardGuard {
        fn drop(&mut self) {
            unsafe {
                let _ = CloseClipboard();
            }
        }
    }

    impl ClipboardProvider for WinClipboardProvider {
        fn read_clipboard(&self) -> Result<Option<ClipboardData>, CoreError> {
            unsafe {
                if OpenClipboard(Some(HWND::default())).is_err() {
                    return Ok(None);
                }
                let _guard = ClipboardGuard;

                // 1. Text
                if IsClipboardFormatAvailable(u32::from(CF_UNICODETEXT.0)).is_ok()
                    && let Ok(handle) = GetClipboardData(u32::from(CF_UNICODETEXT.0))
                {
                    let hmem = HGLOBAL(handle.0);
                    let size = GlobalSize(hmem);
                    let ptr = GlobalLock(hmem) as *const u16;
                    if !ptr.is_null() && size >= 2 {
                        let max_u16 = (size / 2).min(MAX_CLIPBOARD_BYTES / 2);
                        let slice = std::slice::from_raw_parts(ptr, max_u16);
                        let len = slice.iter().position(|&c| c == 0).unwrap_or(slice.len());
                        let text = String::from_utf16_lossy(&slice[..len]);
                        let _ = GlobalUnlock(hmem);
                        return Ok(Some(ClipboardData::Text(text)));
                    }
                }

                // 2. PNG registered format
                let png_fmt = RegisterClipboardFormatW(w!("PNG"));
                if png_fmt != 0
                    && IsClipboardFormatAvailable(png_fmt).is_ok()
                    && let Ok(handle) = GetClipboardData(png_fmt)
                {
                    let hmem = HGLOBAL(handle.0);
                    let size = GlobalSize(hmem);
                    if size > 0 && size <= MAX_CLIPBOARD_BYTES {
                        let ptr = GlobalLock(hmem) as *const u8;
                        if !ptr.is_null() {
                            let bytes = std::slice::from_raw_parts(ptr, size).to_vec();
                            let _ = GlobalUnlock(hmem);
                            return Ok(Some(ClipboardData::ImagePng {
                                width: 0,
                                height: 0,
                                png_bytes: bytes,
                            }));
                        }
                    }
                }

                // 3. File list (CF_HDROP)
                if IsClipboardFormatAvailable(u32::from(CF_HDROP.0)).is_ok()
                    && let Ok(handle) = GetClipboardData(u32::from(CF_HDROP.0))
                {
                    let hdrop = HDROP(handle.0);
                    let count = DragQueryFileW(hdrop, u32::MAX, None);
                    let mut files = Vec::new();
                    for idx in 0..count.min(1024) {
                        let needed = DragQueryFileW(hdrop, idx, None);
                        if needed > 0 {
                            let mut buf = vec![0u16; (needed as usize) + 1];
                            let copied = DragQueryFileW(hdrop, idx, Some(&mut buf));
                            if copied > 0 {
                                files.push(String::from_utf16_lossy(&buf[..copied as usize]));
                            }
                        }
                    }
                    if !files.is_empty() {
                        return Ok(Some(ClipboardData::FileList(files)));
                    }
                }

                Ok(None)
            }
        }

        fn write_clipboard(&self, data: &ClipboardData) -> Result<(), CoreError> {
            unsafe {
                OpenClipboard(Some(HWND::default()))
                    .map_err(|e| CoreError::Clipboard(format!("OpenClipboard failed: {e}")))?;
                let _guard = ClipboardGuard;
                EmptyClipboard()
                    .map_err(|e| CoreError::Clipboard(format!("EmptyClipboard failed: {e}")))?;

                match data {
                    ClipboardData::Text(text) => {
                        if text.len() > MAX_CLIPBOARD_BYTES {
                            return Err(CoreError::Clipboard("clipboard text exceeds 16 MiB".into()));
                        }
                        let mut wide: Vec<u16> = text.encode_utf16().collect();
                        wide.push(0);
                        let byte_len = wide.len() * 2;
                        let hmem = GlobalAlloc(GMEM_MOVEABLE, byte_len)
                            .map_err(|e| CoreError::Clipboard(format!("GlobalAlloc failed: {e}")))?;
                        let ptr = GlobalLock(hmem) as *mut u16;
                        if ptr.is_null() {
                            return Err(CoreError::Clipboard("GlobalLock returned null".into()));
                        }
                        ptr::copy_nonoverlapping(wide.as_ptr(), ptr, wide.len());
                        let _ = GlobalUnlock(hmem);
                        SetClipboardData(u32::from(CF_UNICODETEXT.0), Some(HANDLE(hmem.0)))
                            .map_err(|e| CoreError::Clipboard(format!("SetClipboardData failed: {e}")))?;
                    }
                    ClipboardData::ImagePng { png_bytes, .. } => {
                        if png_bytes.len() > MAX_CLIPBOARD_BYTES {
                            return Err(CoreError::Clipboard("clipboard image exceeds 16 MiB".into()));
                        }
                        let png_fmt = RegisterClipboardFormatW(w!("PNG"));
                        if png_fmt == 0 {
                            return Err(CoreError::Clipboard("RegisterClipboardFormatW(PNG) failed".into()));
                        }
                        let hmem = GlobalAlloc(GMEM_MOVEABLE, png_bytes.len())
                            .map_err(|e| CoreError::Clipboard(format!("GlobalAlloc failed: {e}")))?;
                        let ptr = GlobalLock(hmem) as *mut u8;
                        if ptr.is_null() {
                            return Err(CoreError::Clipboard("GlobalLock returned null".into()));
                        }
                        ptr::copy_nonoverlapping(png_bytes.as_ptr(), ptr, png_bytes.len());
                        let _ = GlobalUnlock(hmem);
                        SetClipboardData(png_fmt, Some(HANDLE(hmem.0)))
                            .map_err(|e| CoreError::Clipboard(format!("SetClipboardData failed: {e}")))?;
                    }
                    ClipboardData::FileList(_) => {
                        // File transfer happens explicitly over Channel 5; avoid synthesizing local shell paths.
                    }
                }
                Ok(())
            }
        }
    }
}

#[cfg(windows)]
pub use imp::WinClipboardProvider;
