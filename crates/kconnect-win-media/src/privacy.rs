#[cfg(windows)]
mod imp {
    use std::sync::atomic::{AtomicBool, AtomicIsize, Ordering};
    use std::sync::{Arc, mpsc as std_mpsc};
    use std::thread::{self, JoinHandle};

    use kconnect_core::{CoreError, PrivacyController};
    use windows::Win32::Foundation::{HINSTANCE, HWND, LPARAM, LRESULT, WPARAM};
    use windows::Win32::Graphics::Gdi::GetStockObject;
    use windows::Win32::Graphics::Gdi::BLACK_BRUSH;
    use windows::Win32::Graphics::Gdi::HBRUSH;
    use windows::Win32::System::LibraryLoader::GetModuleHandleW;
    use windows::Win32::UI::Input::KeyboardAndMouse::VK_DELETE;
    use windows::Win32::UI::WindowsAndMessaging::{
        CS_HREDRAW, CS_VREDRAW, CallNextHookEx, CreateWindowExW, DefWindowProcW, DestroyWindow,
        DispatchMessageW, GetMessageW, GetSystemMetrics, HHOOK, KBDLLHOOKSTRUCT, LLKHF_INJECTED,
        LLMHF_INJECTED, MSG, MSLLHOOKSTRUCT, PostMessageW, PostQuitMessage, RegisterClassW,
        SM_CXVIRTUALSCREEN, SM_CYVIRTUALSCREEN, SM_XVIRTUALSCREEN, SM_YVIRTUALSCREEN, SW_SHOW,
        SetTimer, SetWindowDisplayAffinity, SetWindowsHookExW, ShowWindow, TranslateMessage,
        UnhookWindowsHookEx, WDA_EXCLUDEFROMCAPTURE, WH_KEYBOARD_LL, WH_MOUSE_LL, WM_CLOSE,
        WM_DESTROY, WM_TIMER, WNDCLASSW, WS_EX_NOACTIVATE, WS_EX_TOOLWINDOW, WS_EX_TOPMOST,
        WS_POPUP,
    };
    use windows::core::w;

    static PRIVACY_ACTIVE: AtomicBool = AtomicBool::new(false);

    unsafe extern "system" fn privacy_wnd_proc(
        hwnd: HWND,
        msg: u32,
        wparam: WPARAM,
        lparam: LPARAM,
    ) -> LRESULT {
        match msg {
            WM_TIMER => {
                // Watchdog: if privacy flag cleared, immediately tear down window & hooks
                if !PRIVACY_ACTIVE.load(Ordering::Relaxed) {
                    let _ = unsafe { DestroyWindow(hwnd) };
                }
                LRESULT(0)
            }
            WM_CLOSE => {
                let _ = unsafe { DestroyWindow(hwnd) };
                LRESULT(0)
            }
            WM_DESTROY => {
                unsafe { PostQuitMessage(0) };
                LRESULT(0)
            }
            _ => unsafe { DefWindowProcW(hwnd, msg, wparam, lparam) },
        }
    }

    unsafe extern "system" fn low_level_keyboard_proc(
        code: i32,
        wparam: WPARAM,
        lparam: LPARAM,
    ) -> LRESULT {
        if code >= 0 && PRIVACY_ACTIVE.load(Ordering::Relaxed) {
            let kb = unsafe { &*(lparam.0 as *const KBDLLHOOKSTRUCT) };
            let is_injected = (kb.flags.0 & LLKHF_INJECTED.0) != 0;
            // Allow SendInput-injected remote keystrokes and Delete (for Ctrl+Alt+Del SAS)
            let is_del = kb.vkCode == u32::from(VK_DELETE.0);
            if !is_injected && !is_del {
                return LRESULT(1); // Swallow local physical keyboard input
            }
        }
        unsafe { CallNextHookEx(None, code, wparam, lparam) }
    }

    unsafe extern "system" fn low_level_mouse_proc(
        code: i32,
        wparam: WPARAM,
        lparam: LPARAM,
    ) -> LRESULT {
        if code >= 0 && PRIVACY_ACTIVE.load(Ordering::Relaxed) {
            let ms = unsafe { &*(lparam.0 as *const MSLLHOOKSTRUCT) };
            let is_injected = (ms.flags & LLMHF_INJECTED) != 0;
            if !is_injected {
                return LRESULT(1); // Swallow local physical mouse input
            }
        }
        unsafe { CallNextHookEx(None, code, wparam, lparam) }
    }

    /// Windows Privacy Mode controller:
    /// - Creates a topmost blackout window marked with `WDA_EXCLUDEFROMCAPTURE` so DXGI/WGC
    ///   still captures the real desktop underneath.
    /// - Installs `WH_KEYBOARD_LL` / `WH_MOUSE_LL` hooks blocking local physical input while
    ///   allowing remote `SendInput` (`INJECTED`) and `Ctrl+Alt+Del`.
    /// - Unconditionally restores desktop & input on `disable`, watchdog timeout, or `Drop`.
    pub struct WinPrivacyController {
        active: bool,
        hwnd_raw: Arc<AtomicIsize>,
        worker: Option<JoinHandle<()>>,
    }

    impl WinPrivacyController {
        #[must_use]
        pub fn new() -> Self {
            Self {
                active: false,
                hwnd_raw: Arc::new(AtomicIsize::new(0)),
                worker: None,
            }
        }
    }

    impl Default for WinPrivacyController {
        fn default() -> Self {
            Self::new()
        }
    }

    impl PrivacyController for WinPrivacyController {
        fn set_privacy_screen(&mut self, enabled: bool) -> Result<(), CoreError> {
            if enabled == self.active {
                return Ok(());
            }
            if !enabled {
                PRIVACY_ACTIVE.store(false, Ordering::SeqCst);
                let raw = self.hwnd_raw.swap(0, Ordering::SeqCst);
                if raw != 0 {
                    unsafe {
                        let _ = PostMessageW(
                            Some(HWND(raw as *mut core::ffi::c_void)),
                            WM_CLOSE,
                            WPARAM(0),
                            LPARAM(0),
                        );
                    }
                }
                if let Some(h) = self.worker.take() {
                    let _ = h.join();
                }
                self.active = false;
                return Ok(());
            }

            PRIVACY_ACTIVE.store(true, Ordering::SeqCst);
            let hwnd_holder = self.hwnd_raw.clone();
            let (ready_tx, ready_rx) = std_mpsc::sync_channel::<Result<(), String>>(1);

            let handle = thread::Builder::new()
                .name("kconnect-privacy-curtain".into())
                .spawn(move || unsafe {
                    let hmod = GetModuleHandleW(None).unwrap_or_default();
                    let hinst = HINSTANCE(hmod.0);
                    let class_name = w!("KConnectPrivacyBlackout");
                    let wc = WNDCLASSW {
                        style: CS_HREDRAW | CS_VREDRAW,
                        lpfnWndProc: Some(privacy_wnd_proc),
                        hInstance: hinst,
                        hbrBackground: HBRUSH(GetStockObject(BLACK_BRUSH).0),
                        lpszClassName: class_name,
                        ..Default::default()
                    };
                    let _ = RegisterClassW(&wc);

                    let vx = GetSystemMetrics(SM_XVIRTUALSCREEN);
                    let vy = GetSystemMetrics(SM_YVIRTUALSCREEN);
                    let vw = GetSystemMetrics(SM_CXVIRTUALSCREEN).max(1);
                    let vh = GetSystemMetrics(SM_CYVIRTUALSCREEN).max(1);

                    let Ok(hwnd) = CreateWindowExW(
                        WS_EX_TOPMOST | WS_EX_TOOLWINDOW | WS_EX_NOACTIVATE,
                        class_name,
                        w!("K-Connect Privacy Mode"),
                        WS_POPUP,
                        vx,
                        vy,
                        vw,
                        vh,
                        None,
                        None,
                        Some(hinst),
                        None,
                    ) else {
                        PRIVACY_ACTIVE.store(false, Ordering::SeqCst);
                        let _ = ready_tx.send(Err("CreateWindowExW failed".into()));
                        return;
                    };

                    if let Err(e) = SetWindowDisplayAffinity(hwnd, WDA_EXCLUDEFROMCAPTURE) {
                        let _ = DestroyWindow(hwnd);
                        PRIVACY_ACTIVE.store(false, Ordering::SeqCst);
                        let _ = ready_tx.send(Err(format!("SetWindowDisplayAffinity failed: {e}")));
                        return;
                    }

                    let _ = ShowWindow(hwnd, SW_SHOW);
                    let _ = SetTimer(Some(hwnd), 1, 500, None);
                    hwnd_holder.store(hwnd.0 as isize, Ordering::SeqCst);

                    let kb_hook: Option<HHOOK> =
                        SetWindowsHookExW(WH_KEYBOARD_LL, Some(low_level_keyboard_proc), Some(hinst), 0).ok();
                    let ms_hook: Option<HHOOK> =
                        SetWindowsHookExW(WH_MOUSE_LL, Some(low_level_mouse_proc), Some(hinst), 0).ok();

                    let _ = ready_tx.send(Ok(()));

                    let mut msg = MSG::default();
                    while GetMessageW(&mut msg, None, 0, 0).0 > 0 {
                        let _ = TranslateMessage(&msg);
                        DispatchMessageW(&msg);
                    }

                    if let Some(h) = kb_hook {
                        let _ = UnhookWindowsHookEx(h);
                    }
                    if let Some(h) = ms_hook {
                        let _ = UnhookWindowsHookEx(h);
                    }
                    hwnd_holder.store(0, Ordering::SeqCst);
                })
                .map_err(|e| CoreError::Provider(format!("spawn privacy thread failed: {e}")))?;

            match ready_rx.recv() {
                Ok(Ok(())) => {
                    self.worker = Some(handle);
                    self.active = true;
                    Ok(())
                }
                Ok(Err(e)) => {
                    let _ = handle.join();
                    Err(CoreError::Provider(e))
                }
                Err(_) => {
                    let _ = handle.join();
                    Err(CoreError::Provider("privacy thread exited prematurely".into()))
                }
            }
        }

        fn is_active(&self) -> bool {
            self.active
        }
    }

    impl Drop for WinPrivacyController {
        fn drop(&mut self) {
            let _ = self.set_privacy_screen(false);
        }
    }
}

#[cfg(windows)]
pub use imp::WinPrivacyController;
