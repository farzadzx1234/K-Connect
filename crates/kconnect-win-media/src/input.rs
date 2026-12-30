use kconnect_core::CoreError;

/// Monitor or virtual desktop integer rectangle `(x, y, width, height)`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ScreenRect {
    pub x: i32,
    pub y: i32,
    pub width: i32,
    pub height: i32,
}

/// Strictly validate `[0.0..1.0]` normalized coordinates (rejecting `NaN`/non-finite),
/// map to `monitor_rect` (which may have negative multi-monitor coordinates), and convert
/// to `[0..65535]` over `virtual_rect` for `SendInput` with `MOUSEEVENTF_ABSOLUTE | MOUSEEVENTF_VIRTUALDESK`.
pub fn map_normalized_to_virtual_desktop(
    x_norm: f32,
    y_norm: f32,
    monitor_rect: ScreenRect,
    virtual_rect: ScreenRect,
) -> Result<(i32, i32), CoreError> {
    if !x_norm.is_finite() || !y_norm.is_finite() {
        return Err(CoreError::Provider("non-finite mouse coordinates rejected".into()));
    }
    if monitor_rect.width <= 0 || monitor_rect.height <= 0 {
        return Err(CoreError::Provider("invalid monitor rect dimensions".into()));
    }
    if virtual_rect.width <= 0 || virtual_rect.height <= 0 {
        return Err(CoreError::Provider("invalid virtual desktop dimensions".into()));
    }

    let xc = f64::from(x_norm.clamp(0.0, 1.0));
    let yc = f64::from(y_norm.clamp(0.0, 1.0));

    let px = f64::from(monitor_rect.x) + xc * f64::from((monitor_rect.width - 1).max(1));
    let py = f64::from(monitor_rect.y) + yc * f64::from((monitor_rect.height - 1).max(1));

    let vw = f64::from((virtual_rect.width - 1).max(1));
    let vh = f64::from((virtual_rect.height - 1).max(1));

    let abs_x = (((px - f64::from(virtual_rect.x)) * 65535.0) / vw)
        .round()
        .clamp(0.0, 65535.0) as i32;
    let abs_y = (((py - f64::from(virtual_rect.y)) * 65535.0) / vh)
        .round()
        .clamp(0.0, 65535.0) as i32;

    Ok((abs_x, abs_y))
}

#[cfg(windows)]
mod imp {
    use std::collections::HashSet;
    use std::mem;
    use std::time::{Duration, Instant};

    use kconnect_core::{CoreError, InputInjector};
    use kconnect_proto::{MonitorInfo, MouseBtn};
    use windows::Win32::Foundation::POINT;
    use windows::Win32::UI::Input::KeyboardAndMouse::{
        INPUT, INPUT_0, INPUT_KEYBOARD, INPUT_MOUSE, KEYBDINPUT, KEYBD_EVENT_FLAGS,
        KEYEVENTF_EXTENDEDKEY, KEYEVENTF_KEYUP, KEYEVENTF_SCANCODE, MAPVK_VK_TO_VSC,
        MOUSEEVENTF_ABSOLUTE, MOUSEEVENTF_HWHEEL, MOUSEEVENTF_LEFTDOWN, MOUSEEVENTF_LEFTUP,
        MOUSEEVENTF_MIDDLEDOWN, MOUSEEVENTF_MIDDLEUP, MOUSEEVENTF_MOVE, MOUSEEVENTF_RIGHTDOWN,
        MOUSEEVENTF_RIGHTUP, MOUSEEVENTF_VIRTUALDESK, MOUSEEVENTF_WHEEL, MOUSEEVENTF_XDOWN,
        MOUSEEVENTF_XUP, MOUSEINPUT, MapVirtualKeyW, SendInput, VIRTUAL_KEY,
    };
    use windows::Win32::UI::WindowsAndMessaging::{
        GA_ROOT, GetAncestor, GetCursorPos, GetForegroundWindow, GetSystemMetrics,
        GetWindowThreadProcessId, SM_CXVIRTUALSCREEN, SM_CYVIRTUALSCREEN, SM_XVIRTUALSCREEN,
        SM_YVIRTUALSCREEN, WindowFromPoint,
    };

    /// Return true if the OS mouse cursor currently hovers over a window owned by this process.
    #[must_use]
    pub fn is_cursor_over_own_process() -> bool {
        unsafe {
            let mut pt = POINT::default();
            if GetCursorPos(&mut pt).is_err() {
                return false;
            }
            let hwnd = WindowFromPoint(pt);
            if hwnd.is_invalid() || hwnd.0.is_null() {
                return false;
            }
            let root = GetAncestor(hwnd, GA_ROOT);
            let target = if root.is_invalid() || root.0.is_null() {
                hwnd
            } else {
                root
            };
            let mut pid = 0u32;
            GetWindowThreadProcessId(target, Some(&mut pid));
            pid == std::process::id()
        }
    }

    /// Return true if the currently focused foreground window belongs to this process.
    #[must_use]
    pub fn is_foreground_own_process() -> bool {
        unsafe {
            let hwnd = GetForegroundWindow();
            if hwnd.is_invalid() || hwnd.0.is_null() {
                return false;
            }
            let mut pid = 0u32;
            GetWindowThreadProcessId(hwnd, Some(&mut pid));
            pid == std::process::id()
        }
    }

    use super::{ScreenRect, map_normalized_to_virtual_desktop};
    use crate::capture::enumerate_monitors_internal;

    /// Translate a zero scan code from WebView2/React (`scan_code == 0, vk_code != 0`)
    /// into an AT Set-1 scan code via `MapVirtualKeyW(vk_code, MAPVK_VK_TO_VSC)`.
    #[must_use]
    pub fn resolve_scan_code(scan_code: u16, vk_code: u16) -> u16 {
        if scan_code != 0 || vk_code == 0 {
            return scan_code;
        }
        let mapped = unsafe { MapVirtualKeyW(u32::from(vk_code), MAPVK_VK_TO_VSC) };
        u16::try_from(mapped).unwrap_or(0)
    }

    fn build_keyboard_input(
        scan_code: u16,
        vk_code: u16,
        extended: bool,
        pressed: bool,
    ) -> INPUT {
        let mut flags = KEYBD_EVENT_FLAGS(0);
        let (w_vk, w_scan) = if scan_code != 0 {
            flags |= KEYEVENTF_SCANCODE;
            (VIRTUAL_KEY(0), scan_code)
        } else {
            (VIRTUAL_KEY(vk_code), 0)
        };
        if extended {
            flags |= KEYEVENTF_EXTENDEDKEY;
        }
        if !pressed {
            flags |= KEYEVENTF_KEYUP;
        }
        INPUT {
            r#type: INPUT_KEYBOARD,
            Anonymous: INPUT_0 {
                ki: KEYBDINPUT {
                    wVk: w_vk,
                    wScan: w_scan,
                    dwFlags: flags,
                    time: 0,
                    dwExtraInfo: 0,
                },
            },
        }
    }

    /// Win32 `SendInput` input injector supporting multi-monitor negative virtual desktop coordinates,
    /// scan-code keyboard events (with `MapVirtualKeyW` fallback), cached monitor geometry,
    /// and automatic release of held keys and mouse buttons on Drop.
    pub struct WinInputInjector {
        held_keys: HashSet<(u16, u16, bool)>,
        held_buttons: HashSet<MouseBtn>,
        protect_own_window: bool,
        cached_monitors: Option<(Instant, Vec<(isize, MonitorInfo)>)>,
        cached_virtual_rect: Option<(Instant, ScreenRect)>,
    }

    impl WinInputInjector {
        #[must_use]
        pub fn new() -> Self {
            Self {
                held_keys: HashSet::new(),
                held_buttons: HashSet::new(),
                protect_own_window: false,
                cached_monitors: None,
                cached_virtual_rect: None,
            }
        }

        fn monitor_and_virtual_rect(
            &mut self,
            monitor_id: u32,
        ) -> Result<(ScreenRect, ScreenRect), CoreError> {
            const CACHE_TTL: Duration = Duration::from_millis(500);
            let now = Instant::now();
            let needs_refresh = self.cached_monitors.as_ref().is_none_or(|(ts, mons)| {
                now.duration_since(*ts) >= CACHE_TTL
                    || !mons.iter().any(|(_, m)| m.id == monitor_id)
            });
            if needs_refresh {
                let mons = enumerate_monitors_internal()?;
                self.cached_monitors = Some((now, mons));
                let vr = unsafe {
                    ScreenRect {
                        x: GetSystemMetrics(SM_XVIRTUALSCREEN),
                        y: GetSystemMetrics(SM_YVIRTUALSCREEN),
                        width: GetSystemMetrics(SM_CXVIRTUALSCREEN),
                        height: GetSystemMetrics(SM_CYVIRTUALSCREEN),
                    }
                };
                self.cached_virtual_rect = Some((now, vr));
            }
            let (_, mons) = self
                .cached_monitors
                .as_ref()
                .ok_or_else(|| CoreError::Provider("no monitors available".into()))?;
            let mon = mons
                .iter()
                .find(|(_, m)| m.id == monitor_id)
                .or_else(|| mons.iter().find(|(_, m)| m.is_primary))
                .or_else(|| mons.first())
                .map(|(_, m)| m)
                .ok_or_else(|| CoreError::Provider("no monitors available".into()))?;
            let monitor_rect = ScreenRect {
                x: mon.x,
                y: mon.y,
                width: mon.width as i32,
                height: mon.height as i32,
            };
            let virtual_rect = self
                .cached_virtual_rect
                .map(|(_, r)| r)
                .unwrap_or(monitor_rect);
            Ok((monitor_rect, virtual_rect))
        }

        /// Prevent remote injected clicks, wheel scrolls, and key-downs from interacting
        /// with this process's own K-Connect window (e.g. host permission switches).
        pub fn set_protect_own_window(&mut self, protect: bool) {
            self.protect_own_window = protect;
        }

        /// Check whether an incoming remote input message should be blocked from hitting
        /// this process's own window. Always allows button-up and key-up releases.
        #[must_use]
        pub fn should_block_for_own_window(msg: &kconnect_proto::SessionMessage) -> bool {
            match msg {
                kconnect_proto::SessionMessage::MouseButton { pressed: true, .. }
                | kconnect_proto::SessionMessage::MouseWheel { .. } => {
                    is_cursor_over_own_process()
                }
                kconnect_proto::SessionMessage::KeyEvent { pressed: true, .. } => {
                    is_foreground_own_process()
                }
                _ => false,
            }
        }

        /// Dispatch a decoded Channel 3 `SessionMessage` input variant directly.
        pub fn inject_session_input(
            &mut self,
            msg: &kconnect_proto::SessionMessage,
        ) -> Result<(), CoreError> {
            match msg {
                kconnect_proto::SessionMessage::MouseMove {
                    x_norm,
                    y_norm,
                    monitor_id,
                } => self.inject_mouse_move(*x_norm, *y_norm, *monitor_id),
                kconnect_proto::SessionMessage::MouseButton { button, pressed } => {
                    self.inject_mouse_button(*button, *pressed)
                }
                kconnect_proto::SessionMessage::MouseWheel { delta_x, delta_y } => {
                    self.inject_mouse_wheel(*delta_x, *delta_y)
                }
                kconnect_proto::SessionMessage::KeyEvent {
                    scan_code,
                    vk_code,
                    extended,
                    pressed,
                } => self.inject_key(*scan_code, *vk_code, *extended, *pressed),
                kconnect_proto::SessionMessage::ReleaseAllKeys => self.release_all_keys(),
                _ => Err(CoreError::Provider("non-input session message".into())),
            }
        }

        fn send_single_input(input: INPUT) -> Result<(), CoreError> {
            let sent = unsafe { SendInput(&[input], mem::size_of::<INPUT>() as i32) };
            if sent == 0 {
                return Err(CoreError::Provider("SendInput sent 0 events".into()));
            }
            Ok(())
        }
    }

    impl Default for WinInputInjector {
        fn default() -> Self {
            Self::new()
        }
    }

    impl InputInjector for WinInputInjector {
        fn inject_mouse_move(
            &mut self,
            x_norm: f32,
            y_norm: f32,
            monitor_id: u32,
        ) -> Result<(), CoreError> {
            let (monitor_rect, virtual_rect) = self.monitor_and_virtual_rect(monitor_id)?;

            let (abs_x, abs_y) =
                map_normalized_to_virtual_desktop(x_norm, y_norm, monitor_rect, virtual_rect)?;

            let input = INPUT {
                r#type: INPUT_MOUSE,
                Anonymous: INPUT_0 {
                    mi: MOUSEINPUT {
                        dx: abs_x,
                        dy: abs_y,
                        mouseData: 0,
                        dwFlags: MOUSEEVENTF_MOVE | MOUSEEVENTF_ABSOLUTE | MOUSEEVENTF_VIRTUALDESK,
                        time: 0,
                        dwExtraInfo: 0,
                    },
                },
            };
            Self::send_single_input(input)
        }

        fn inject_mouse_button(&mut self, button: MouseBtn, pressed: bool) -> Result<(), CoreError> {
            if self.protect_own_window && pressed && is_cursor_over_own_process() {
                return Ok(());
            }
            if pressed {
                self.held_buttons.insert(button);
            } else {
                self.held_buttons.remove(&button);
            }
            let (flags, mouse_data) = match (button, pressed) {
                (MouseBtn::Left, true) => (MOUSEEVENTF_LEFTDOWN, 0),
                (MouseBtn::Left, false) => (MOUSEEVENTF_LEFTUP, 0),
                (MouseBtn::Right, true) => (MOUSEEVENTF_RIGHTDOWN, 0),
                (MouseBtn::Right, false) => (MOUSEEVENTF_RIGHTUP, 0),
                (MouseBtn::Middle, true) => (MOUSEEVENTF_MIDDLEDOWN, 0),
                (MouseBtn::Middle, false) => (MOUSEEVENTF_MIDDLEUP, 0),
                (MouseBtn::X1, true) => (MOUSEEVENTF_XDOWN, 1),
                (MouseBtn::X1, false) => (MOUSEEVENTF_XUP, 1),
                (MouseBtn::X2, true) => (MOUSEEVENTF_XDOWN, 2),
                (MouseBtn::X2, false) => (MOUSEEVENTF_XUP, 2),
            };
            let input = INPUT {
                r#type: INPUT_MOUSE,
                Anonymous: INPUT_0 {
                    mi: MOUSEINPUT {
                        dx: 0,
                        dy: 0,
                        mouseData: mouse_data,
                        dwFlags: flags,
                        time: 0,
                        dwExtraInfo: 0,
                    },
                },
            };
            Self::send_single_input(input)
        }

        fn inject_mouse_wheel(&mut self, delta_x: i32, delta_y: i32) -> Result<(), CoreError> {
            if self.protect_own_window && is_cursor_over_own_process() {
                return Ok(());
            }
            if delta_y != 0 {
                let input = INPUT {
                    r#type: INPUT_MOUSE,
                    Anonymous: INPUT_0 {
                        mi: MOUSEINPUT {
                            dx: 0,
                            dy: 0,
                            mouseData: delta_y as u32,
                            dwFlags: MOUSEEVENTF_WHEEL,
                            time: 0,
                            dwExtraInfo: 0,
                        },
                    },
                };
                Self::send_single_input(input)?;
            }
            if delta_x != 0 {
                let input = INPUT {
                    r#type: INPUT_MOUSE,
                    Anonymous: INPUT_0 {
                        mi: MOUSEINPUT {
                            dx: 0,
                            dy: 0,
                            mouseData: delta_x as u32,
                            dwFlags: MOUSEEVENTF_HWHEEL,
                            time: 0,
                            dwExtraInfo: 0,
                        },
                    },
                };
                Self::send_single_input(input)?;
            }
            Ok(())
        }

        fn inject_key(
            &mut self,
            scan_code: u16,
            vk_code: u16,
            extended: bool,
            pressed: bool,
        ) -> Result<(), CoreError> {
            if self.protect_own_window && pressed && is_foreground_own_process() {
                return Ok(());
            }
            let resolved_scan = resolve_scan_code(scan_code, vk_code);
            if pressed {
                self.held_keys.insert((resolved_scan, vk_code, extended));
            } else {
                self.held_keys.remove(&(resolved_scan, vk_code, extended));
            }

            let input = build_keyboard_input(resolved_scan, vk_code, extended, pressed);
            Self::send_single_input(input)
        }

        fn release_all_keys(&mut self) -> Result<(), CoreError> {
            let held: Vec<(u16, u16, bool)> = self.held_keys.drain().collect();
            for (resolved_scan, vk_code, extended) in held {
                let input = build_keyboard_input(resolved_scan, vk_code, extended, false);
                let _ = Self::send_single_input(input);
            }
            let buttons: Vec<MouseBtn> = self.held_buttons.drain().collect();
            for btn in buttons {
                let (flags, mouse_data) = match btn {
                    MouseBtn::Left => (MOUSEEVENTF_LEFTUP, 0),
                    MouseBtn::Right => (MOUSEEVENTF_RIGHTUP, 0),
                    MouseBtn::Middle => (MOUSEEVENTF_MIDDLEUP, 0),
                    MouseBtn::X1 => (MOUSEEVENTF_XUP, 1),
                    MouseBtn::X2 => (MOUSEEVENTF_XUP, 2),
                };
                let input = INPUT {
                    r#type: INPUT_MOUSE,
                    Anonymous: INPUT_0 {
                        mi: MOUSEINPUT {
                            dx: 0,
                            dy: 0,
                            mouseData: mouse_data,
                            dwFlags: flags,
                            time: 0,
                            dwExtraInfo: 0,
                        },
                    },
                };
                let _ = Self::send_single_input(input);
            }
            Ok(())
        }
    }

    impl Drop for WinInputInjector {
        fn drop(&mut self) {
            let _ = self.release_all_keys();
        }
    }
}

#[cfg(windows)]
pub use imp::{WinInputInjector, resolve_scan_code};
