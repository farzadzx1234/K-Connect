#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct CapturedKeyEvent {
    pub scan_code: u16,
    pub vk_code: u16,
    pub extended: bool,
    pub pressed: bool,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum HookDispatchEvent {
    Key(CapturedKeyEvent),
    EscapeChordReleased,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum HookDecision {
    PassThrough,
    SwallowKey { next_modifier_mask: u8 },
    TriggerEscapeChord,
}

const MOD_LCTRL: u8 = 1 << 0;
const MOD_RCTRL: u8 = 1 << 1;
const MOD_LALT: u8 = 1 << 2;
const MOD_RALT: u8 = 1 << 3;
const MOD_LSHIFT: u8 = 1 << 4;
const MOD_RSHIFT: u8 = 1 << 5;

const VK_SHIFT_U16: u16 = 0x10;
const VK_CONTROL_U16: u16 = 0x11;
const VK_MENU_U16: u16 = 0x12;
const VK_ESCAPE_U16: u16 = 0x1B;
const VK_LSHIFT_U16: u16 = 0xA0;
const VK_RSHIFT_U16: u16 = 0xA1;
const VK_LCONTROL_U16: u16 = 0xA2;
const VK_RCONTROL_U16: u16 = 0xA3;
const VK_LMENU_U16: u16 = 0xA4;
const VK_RMENU_U16: u16 = 0xA5;

#[inline]
const fn update_modifier_mask(mask: u8, vk_code: u16, extended: bool, pressed: bool) -> u8 {
    let bits = match vk_code {
        VK_LCONTROL_U16 => MOD_LCTRL,
        VK_RCONTROL_U16 => MOD_RCTRL,
        VK_CONTROL_U16 => {
            if pressed {
                if extended { MOD_RCTRL } else { MOD_LCTRL }
            } else {
                MOD_LCTRL | MOD_RCTRL
            }
        }
        VK_LMENU_U16 => MOD_LALT,
        VK_RMENU_U16 => MOD_RALT,
        VK_MENU_U16 => {
            if pressed {
                if extended { MOD_RALT } else { MOD_LALT }
            } else {
                MOD_LALT | MOD_RALT
            }
        }
        VK_LSHIFT_U16 => MOD_LSHIFT,
        VK_RSHIFT_U16 => MOD_RSHIFT,
        VK_SHIFT_U16 => {
            if pressed {
                if extended { MOD_RSHIFT } else { MOD_LSHIFT }
            } else {
                MOD_LSHIFT | MOD_RSHIFT
            }
        }
        _ => 0,
    };
    if bits == 0 {
        mask
    } else if pressed {
        mask | bits
    } else {
        mask & !bits
    }
}

/// Pure lock-free decision helper for `WH_KEYBOARD_LL` hook evaluation.
#[must_use]
pub const fn evaluate_hook_decision(
    grab_enabled: bool,
    escape_paused: bool,
    window_active: bool,
    vk_code: u16,
    extended: bool,
    pressed: bool,
    modifier_mask: u8,
) -> HookDecision {
    if !grab_enabled || escape_paused || !window_active {
        return HookDecision::PassThrough;
    }
    let next_modifier_mask = update_modifier_mask(modifier_mask, vk_code, extended, pressed);
    let has_ctrl = (next_modifier_mask & (MOD_LCTRL | MOD_RCTRL)) != 0;
    let has_alt = (next_modifier_mask & (MOD_LALT | MOD_RALT)) != 0;
    let has_shift = (next_modifier_mask & (MOD_LSHIFT | MOD_RSHIFT)) != 0;
    if vk_code == VK_ESCAPE_U16 && pressed && has_ctrl && has_alt && has_shift {
        return HookDecision::TriggerEscapeChord;
    }
    HookDecision::SwallowKey { next_modifier_mask }
}

#[cfg(windows)]
mod imp {
    use std::sync::atomic::{AtomicBool, AtomicIsize, AtomicU8, AtomicU32, AtomicU64, Ordering};
    use std::sync::{Mutex, OnceLock, mpsc as std_mpsc};
    use std::thread::{self, JoinHandle};

    use tokio::sync::mpsc as tokio_mpsc;
    use windows::Win32::Foundation::{HWND, LPARAM, LRESULT, WPARAM};
    use windows::Win32::System::LibraryLoader::GetModuleHandleW;
    use windows::Win32::System::Threading::GetCurrentThreadId;
    use windows::Win32::UI::WindowsAndMessaging::{
        CallNextHookEx, DispatchMessageW, GA_ROOT, GA_ROOTOWNER, GW_OWNER, GetAncestor,
        GetForegroundWindow, GetMessageW, GetParent, GetWindow, GetWindowThreadProcessId, HHOOK,
        IsIconic, IsWindowVisible, KBDLLHOOKSTRUCT, LLKHF_EXTENDED, LLKHF_INJECTED, MSG,
        PM_NOREMOVE, PeekMessageW, PostThreadMessageW, SetWindowsHookExW, TranslateMessage,
        UnhookWindowsHookEx, WH_KEYBOARD_LL, WM_KEYDOWN, WM_KEYUP, WM_QUIT, WM_SYSKEYDOWN,
        WM_SYSKEYUP,
    };

    use super::{CapturedKeyEvent, HookDecision, HookDispatchEvent, evaluate_hook_decision};

    #[derive(Debug, Clone, Copy)]
    struct HookEnvelope {
        epoch: u64,
        event: HookDispatchEvent,
    }

    static GRAB_ENABLED: AtomicBool = AtomicBool::new(false);
    static USER_ESCAPE_PAUSED: AtomicBool = AtomicBool::new(false);
    static MODIFIER_MASK: AtomicU8 = AtomicU8::new(0);
    static HOOK_RUNNING: AtomicBool = AtomicBool::new(false);
    static HOOK_THREAD_ID: AtomicU32 = AtomicU32::new(0);
    static TARGET_HWND: AtomicIsize = AtomicIsize::new(0);
    static SWALLOWED_COUNT: AtomicU64 = AtomicU64::new(0);
    static SKIPPED_COUNT: AtomicU64 = AtomicU64::new(0);
    static LAST_SKIP_FG_HWND: AtomicIsize = AtomicIsize::new(0);
    static LAST_SKIP_FG_PID: AtomicU32 = AtomicU32::new(0);
    static ACTIVE_EPOCH: AtomicU64 = AtomicU64::new(0);

    static HOOK_DISPATCH_TX: OnceLock<std_mpsc::SyncSender<HookEnvelope>> = OnceLock::new();
    static ACTIVE_SINK: OnceLock<Mutex<Option<(u64, tokio_mpsc::Sender<HookDispatchEvent>)>>> =
        OnceLock::new();
    static HOOK_THREAD_HANDLE: OnceLock<Mutex<Option<JoinHandle<()>>>> = OnceLock::new();

    #[cfg(test)]
    pub(super) static TEST_ACTIVE_OVERRIDE: std::sync::atomic::AtomicI8 =
        std::sync::atomic::AtomicI8::new(-1);

    fn active_sink_slot() -> &'static Mutex<Option<(u64, tokio_mpsc::Sender<HookDispatchEvent>)>> {
        ACTIVE_SINK.get_or_init(|| Mutex::new(None))
    }

    fn hook_thread_slot() -> &'static Mutex<Option<JoinHandle<()>>> {
        HOOK_THREAD_HANDLE.get_or_init(|| Mutex::new(None))
    }

    fn ensure_dispatcher_started() -> &'static std_mpsc::SyncSender<HookEnvelope> {
        HOOK_DISPATCH_TX.get_or_init(|| {
            let (tx, rx) = std_mpsc::sync_channel::<HookEnvelope>(512);
            let _ = thread::Builder::new()
                .name("kconnect-kb-grab-dispatch".into())
                .spawn(move || {
                    while let Ok(env) = rx.recv() {
                        let sink_opt = active_sink_slot().lock().ok().and_then(|g| {
                            g.as_ref()
                                .filter(|(ep, _)| *ep == env.epoch)
                                .map(|(_, sender)| sender.clone())
                        });
                        if let Some(sink) = sink_opt
                            && sink.blocking_send(env.event).is_err()
                            && let Ok(mut g) = active_sink_slot().lock()
                            && g.as_ref().is_some_and(|(ep, _)| *ep == env.epoch)
                        {
                            *g = None;
                        }
                    }
                });
            tx
        })
    }

    fn reset_counters_and_modifiers() {
        SWALLOWED_COUNT.store(0, Ordering::Relaxed);
        SKIPPED_COUNT.store(0, Ordering::Relaxed);
        LAST_SKIP_FG_HWND.store(0, Ordering::Relaxed);
        LAST_SKIP_FG_PID.store(0, Ordering::Relaxed);
        MODIFIER_MASK.store(0, Ordering::Release);
    }

    fn check_target_window_active() -> (bool, isize, u32) {
        #[cfg(test)]
        {
            let ov = TEST_ACTIVE_OVERRIDE.load(Ordering::Acquire);
            if ov == 1 {
                return (true, 0, std::process::id());
            }
            if ov == 0 {
                return (false, 0, 0);
            }
        }
        unsafe {
            let target = TARGET_HWND.load(Ordering::Acquire);
            if target == 0 {
                return (false, 0, 0);
            }
            let target_hwnd = HWND(target as *mut core::ffi::c_void);
            if IsIconic(target_hwnd).as_bool() || !IsWindowVisible(target_hwnd).as_bool() {
                return (false, 0, 0);
            }
            let fg = GetForegroundWindow();
            if fg.is_invalid() || fg.0.is_null() || IsIconic(fg).as_bool() {
                return (false, fg.0 as isize, 0);
            }
            let own_pid = std::process::id();
            let mut fg_pid = 0u32;
            GetWindowThreadProcessId(fg, Some(&mut fg_pid));
            if fg_pid == own_pid || (fg.0 as isize) == target {
                return (true, fg.0 as isize, fg_pid);
            }
            let root = GetAncestor(fg, GA_ROOT);
            if !root.is_invalid() && !root.0.is_null() {
                if (root.0 as isize) == target {
                    return (true, fg.0 as isize, fg_pid);
                }
                let mut root_pid = 0u32;
                GetWindowThreadProcessId(root, Some(&mut root_pid));
                if root_pid == own_pid {
                    return (true, fg.0 as isize, fg_pid);
                }
            }
            let root_owner = GetAncestor(fg, GA_ROOTOWNER);
            if !root_owner.is_invalid() && !root_owner.0.is_null() {
                if (root_owner.0 as isize) == target {
                    return (true, fg.0 as isize, fg_pid);
                }
                let mut owner_pid = 0u32;
                GetWindowThreadProcessId(root_owner, Some(&mut owner_pid));
                if owner_pid == own_pid {
                    return (true, fg.0 as isize, fg_pid);
                }
            }
            let mut cur = fg;
            for _ in 0..16 {
                let parent = GetParent(cur)
                    .ok()
                    .filter(|h| !h.is_invalid() && !h.0.is_null())
                    .or_else(|| {
                        GetWindow(cur, GW_OWNER)
                            .ok()
                            .filter(|h| !h.is_invalid() && !h.0.is_null())
                    });
                let Some(next) = parent else {
                    break;
                };
                if next == cur {
                    break;
                }
                if (next.0 as isize) == target {
                    return (true, fg.0 as isize, fg_pid);
                }
                let mut pid = 0u32;
                GetWindowThreadProcessId(next, Some(&mut pid));
                if pid == own_pid {
                    return (true, fg.0 as isize, fg_pid);
                }
                cur = next;
            }
            (false, fg.0 as isize, fg_pid)
        }
    }

    /// Return `true` when the recorded target window is visible, unminimized, and owns the OS foreground
    /// (including WebView2 child HWNDs, IME windows, and owned popups up to 16 parent/owner hops).
    #[must_use]
    pub fn is_target_window_active() -> bool {
        check_target_window_active().0
    }

    // Keep hook callback strictly lock-free/non-blocking (zero Mutex locks, allocations, or tracing I/O inside WH_KEYBOARD_LL).
    pub(super) unsafe extern "system" fn ll_keyboard_proc(
        code: i32,
        wparam: WPARAM,
        lparam: LPARAM,
    ) -> LRESULT {
        let grab_enabled = GRAB_ENABLED.load(Ordering::Acquire);
        let escape_paused = USER_ESCAPE_PAUSED.load(Ordering::Acquire);
        if code >= 0 && grab_enabled && !escape_paused {
            let msg = wparam.0 as u32;
            let pressed_opt = match msg {
                WM_KEYDOWN | WM_SYSKEYDOWN => Some(true),
                WM_KEYUP | WM_SYSKEYUP => Some(false),
                _ => None,
            };
            if let Some(pressed) = pressed_opt {
                let kbd = unsafe { &*(lparam.0 as *const KBDLLHOOKSTRUCT) };
                if (kbd.flags.0 & LLKHF_INJECTED.0) == 0 {
                    let (active, fg_hwnd, fg_pid) = check_target_window_active();
                    let vk_code = kbd.vkCode as u16;
                    let extended = (kbd.flags.0 & LLKHF_EXTENDED.0) != 0;
                    let prev_mask = MODIFIER_MASK.load(Ordering::Acquire);
                    match evaluate_hook_decision(
                        grab_enabled,
                        escape_paused,
                        active,
                        vk_code,
                        extended,
                        pressed,
                        prev_mask,
                    ) {
                        HookDecision::TriggerEscapeChord => {
                            USER_ESCAPE_PAUSED.store(true, Ordering::Release);
                            GRAB_ENABLED.store(false, Ordering::Release);
                            MODIFIER_MASK.store(0, Ordering::Release);
                            let epoch = ACTIVE_EPOCH.load(Ordering::Acquire);
                            if let Some(tx) = HOOK_DISPATCH_TX.get() {
                                let _ = tx.try_send(HookEnvelope {
                                    epoch,
                                    event: HookDispatchEvent::EscapeChordReleased,
                                });
                            }
                            SWALLOWED_COUNT.fetch_add(1, Ordering::Relaxed);
                            return LRESULT(1);
                        }
                        HookDecision::SwallowKey { next_modifier_mask } => {
                            MODIFIER_MASK.store(next_modifier_mask, Ordering::Release);
                            let ev = CapturedKeyEvent {
                                scan_code: (kbd.scanCode & 0xFF) as u16,
                                vk_code,
                                extended,
                                pressed,
                            };
                            let epoch = ACTIVE_EPOCH.load(Ordering::Acquire);
                            if let Some(tx) = HOOK_DISPATCH_TX.get() {
                                let _ = tx.try_send(HookEnvelope {
                                    epoch,
                                    event: HookDispatchEvent::Key(ev),
                                });
                            }
                            SWALLOWED_COUNT.fetch_add(1, Ordering::Relaxed);
                            return LRESULT(1);
                        }
                        HookDecision::PassThrough => {
                            if !active {
                                MODIFIER_MASK.store(0, Ordering::Release);
                                LAST_SKIP_FG_HWND.store(fg_hwnd, Ordering::Relaxed);
                                LAST_SKIP_FG_PID.store(fg_pid, Ordering::Relaxed);
                                SKIPPED_COUNT.fetch_add(1, Ordering::Relaxed);
                            }
                        }
                    }
                }
            }
        }
        unsafe { CallNextHookEx(Some(HHOOK(std::ptr::null_mut())), code, wparam, lparam) }
    }

    fn ensure_hook_thread() -> bool {
        let _ = ensure_dispatcher_started();
        if HOOK_RUNNING.load(Ordering::Acquire) {
            let dead = hook_thread_slot()
                .lock()
                .ok()
                .is_some_and(|g| g.as_ref().is_some_and(JoinHandle::is_finished));
            if !dead {
                return true;
            }
            if let Ok(mut g) = hook_thread_slot().lock()
                && let Some(h) = g.take()
            {
                let _ = h.join();
            }
            HOOK_THREAD_ID.store(0, Ordering::Release);
            HOOK_RUNNING.store(false, Ordering::Release);
        }

        if HOOK_RUNNING
            .compare_exchange(false, true, Ordering::AcqRel, Ordering::Acquire)
            .is_err()
        {
            return true;
        }
        let (ready_tx, ready_rx) = std_mpsc::sync_channel::<bool>(1);
        let spawned = thread::Builder::new()
            .name("kconnect-kb-grab".into())
            .spawn(move || unsafe {
                let mut msg = MSG::default();
                let _ = PeekMessageW(&mut msg, None, 0, 0, PM_NOREMOVE);
                let hmod = GetModuleHandleW(None).ok().map(Into::into);
                let hook = match SetWindowsHookExW(WH_KEYBOARD_LL, Some(ll_keyboard_proc), hmod, 0)
                {
                    Ok(h) => {
                        let tid = GetCurrentThreadId();
                        HOOK_THREAD_ID.store(tid, Ordering::Release);
                        tracing::info!(
                            target_hwnd = format_args!("0x{:x}", TARGET_HWND.load(Ordering::Relaxed)),
                            own_pid = std::process::id(),
                            hook_tid = tid,
                            "WH_KEYBOARD_LL keyboard grab hook installed"
                        );
                        h
                    }
                    Err(e) => {
                        tracing::warn!("SetWindowsHookExW(WH_KEYBOARD_LL) failed: {e}");
                        HOOK_THREAD_ID.store(0, Ordering::Release);
                        HOOK_RUNNING.store(false, Ordering::Release);
                        let _ = ready_tx.send(false);
                        return;
                    }
                };
                let _ = ready_tx.send(true);
                while GetMessageW(&mut msg, None, 0, 0).as_bool() {
                    let _ = TranslateMessage(&msg);
                    DispatchMessageW(&msg);
                }
                let _ = UnhookWindowsHookEx(hook);
                HOOK_THREAD_ID.store(0, Ordering::Release);
                HOOK_RUNNING.store(false, Ordering::Release);
            });
        match spawned {
            Ok(handle) => {
                if let Ok(mut g) = hook_thread_slot().lock() {
                    *g = Some(handle);
                }
            }
            Err(_) => {
                HOOK_THREAD_ID.store(0, Ordering::Release);
                HOOK_RUNNING.store(false, Ordering::Release);
                return false;
            }
        }
        let ok = ready_rx
            .recv_timeout(std::time::Duration::from_secs(1))
            .unwrap_or(false);
        if !ok {
            if let Ok(mut g) = hook_thread_slot().lock()
                && let Some(h) = g.take()
            {
                let _ = h.join();
            }
            HOOK_THREAD_ID.store(0, Ordering::Release);
            HOOK_RUNNING.store(false, Ordering::Release);
        }
        ok
    }

    /// Cleanly uninstall the `WH_KEYBOARD_LL` hook thread via `WM_QUIT` (`PostThreadMessageW`).
    pub fn uninstall_keyboard_grab_hook() {
        GRAB_ENABLED.store(false, Ordering::Release);
        MODIFIER_MASK.store(0, Ordering::Release);
        let tid = HOOK_THREAD_ID.load(Ordering::Acquire);
        if tid != 0 {
            unsafe {
                let _ = PostThreadMessageW(tid, WM_QUIT, WPARAM(0), LPARAM(0));
            }
        }
        if let Ok(mut g) = hook_thread_slot().lock()
            && let Some(handle) = g.take()
        {
            let _ = handle.join();
        }
        HOOK_THREAD_ID.store(0, Ordering::Release);
        HOOK_RUNNING.store(false, Ordering::Release);
    }

    /// Record the main Tauri window `HWND` so `WH_KEYBOARD_LL` matches foreground accurately even with WebView2 children.
    pub fn set_keyboard_grab_hwnd(hwnd: isize) {
        TARGET_HWND.store(hwnd, Ordering::Release);
    }

    /// Return `(swallowed_count, skipped_count, last_skip_fg_hwnd, last_skip_fg_pid)` for diagnostics outside the hook.
    #[must_use]
    pub fn keyboard_grab_stats() -> (u64, u64, isize, u32) {
        (
            SWALLOWED_COUNT.load(Ordering::Relaxed),
            SKIPPED_COUNT.load(Ordering::Relaxed),
            LAST_SKIP_FG_HWND.load(Ordering::Relaxed),
            LAST_SKIP_FG_PID.load(Ordering::Relaxed),
        )
    }

    /// Return `true` when the user disengaged keyboard grab via `Ctrl+Alt+Shift+Esc`.
    #[must_use]
    pub fn is_keyboard_grab_escape_paused() -> bool {
        USER_ESCAPE_PAUSED.load(Ordering::Acquire)
    }

    /// Register or clear the active session's epoch-tagged `tokio::sync::mpsc::Sender<HookDispatchEvent>`.
    pub fn set_keyboard_grab_sink(tx: Option<tokio_mpsc::Sender<HookDispatchEvent>>) {
        let _ = ensure_dispatcher_started();
        let next_epoch = ACTIVE_EPOCH.fetch_add(1, Ordering::AcqRel) + 1;
        let has_sink = tx.is_some();
        if let Ok(mut guard) = active_sink_slot().lock() {
            *guard = tx.map(|s| (next_epoch, s));
        }
        USER_ESCAPE_PAUSED.store(false, Ordering::Release);
        reset_counters_and_modifiers();
        if !has_sink {
            GRAB_ENABLED.store(false, Ordering::Release);
            uninstall_keyboard_grab_hook();
        }
    }

    /// Enable or disable OS-level keyboard capture with explicit escape-chord resume control.
    ///
    /// When `USER_ESCAPE_PAUSED` is `true`, passing `resume_from_escape = false` refuses to re-arm grab.
    pub fn set_keyboard_grab_enabled_with_resume(
        enabled: bool,
        resume_from_escape: bool,
    ) -> bool {
        if !enabled {
            let prev = GRAB_ENABLED.swap(false, Ordering::Release);
            MODIFIER_MASK.store(0, Ordering::Release);
            if prev {
                let (sw, sk, fg, pid) = keyboard_grab_stats();
                tracing::info!(
                    swallowed = sw,
                    skipped = sk,
                    last_skip_fg = format_args!("0x{fg:x}"),
                    last_skip_pid = pid,
                    "WH_KEYBOARD_LL keyboard grab disabled"
                );
            }
            return false;
        }

        if resume_from_escape {
            USER_ESCAPE_PAUSED.store(false, Ordering::Release);
        } else if USER_ESCAPE_PAUSED.load(Ordering::Acquire) {
            GRAB_ENABLED.store(false, Ordering::Release);
            return false;
        }

        let has_sink = active_sink_slot()
            .lock()
            .ok()
            .is_some_and(|g| g.is_some());
        if !has_sink {
            tracing::warn!("set_keyboard_grab_enabled(true) called before sink registered");
            GRAB_ENABLED.store(false, Ordering::Release);
            return false;
        }

        let ok = ensure_hook_thread();
        if !ok {
            GRAB_ENABLED.store(false, Ordering::Release);
            return false;
        }

        let was_enabled = GRAB_ENABLED.load(Ordering::Acquire);
        if !was_enabled {
            reset_counters_and_modifiers();
        }
        let prev = GRAB_ENABLED.swap(true, Ordering::Release);
        if !prev {
            tracing::info!(enabled = true, "WH_KEYBOARD_LL keyboard grab state changed");
        }
        true
    }

    /// Enable or disable OS-level keyboard capture when the K-Connect controller window is foreground.
    /// Refuses to enable if `USER_ESCAPE_PAUSED` is `true`; use `set_keyboard_grab_enabled_with_resume(true, true)` on explicit user resume.
    pub fn set_keyboard_grab_enabled(enabled: bool) -> bool {
        set_keyboard_grab_enabled_with_resume(enabled, false)
    }
}

#[cfg(windows)]
pub use imp::{
    is_keyboard_grab_escape_paused, is_target_window_active, keyboard_grab_stats,
    set_keyboard_grab_enabled, set_keyboard_grab_enabled_with_resume, set_keyboard_grab_hwnd,
    set_keyboard_grab_sink, uninstall_keyboard_grab_hook,
};

#[cfg(not(windows))]
pub fn set_keyboard_grab_enabled(_enabled: bool) -> bool {
    false
}

#[cfg(not(windows))]
pub fn set_keyboard_grab_enabled_with_resume(
    _enabled: bool,
    _resume_from_escape: bool,
) -> bool {
    false
}

#[cfg(not(windows))]
pub fn set_keyboard_grab_hwnd(_hwnd: isize) {}

#[cfg(not(windows))]
pub fn is_target_window_active() -> bool {
    false
}

#[cfg(not(windows))]
pub fn is_keyboard_grab_escape_paused() -> bool {
    false
}

#[cfg(not(windows))]
pub fn set_keyboard_grab_sink(
    _tx: Option<tokio::sync::mpsc::Sender<HookDispatchEvent>>,
) {
}

#[cfg(not(windows))]
pub fn uninstall_keyboard_grab_hook() {}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn evaluate_hook_decision_swallows_active_and_passes_through_inactive() {
        // Active foreground target swallows ordinary keys, Win, Alt+Tab, Ctrl+S
        assert_eq!(
            evaluate_hook_decision(true, false, true, 0x41, false, true, 0),
            HookDecision::SwallowKey {
                next_modifier_mask: 0
            }
        );
        assert_eq!(
            evaluate_hook_decision(true, false, true, 0x5B, true, true, 0), // VK_LWIN
            HookDecision::SwallowKey {
                next_modifier_mask: 0
            }
        );
        // Alt+Tab
        let mask_alt = match evaluate_hook_decision(true, false, true, 0xA4, false, true, 0) {
            HookDecision::SwallowKey { next_modifier_mask } => next_modifier_mask,
            other => panic!("unexpected: {other:?}"),
        };
        assert_eq!(
            evaluate_hook_decision(true, false, true, 0x09, false, true, mask_alt),
            HookDecision::SwallowKey {
                next_modifier_mask: mask_alt
            }
        );
        // Ctrl+S
        let mask_ctrl = match evaluate_hook_decision(true, false, true, 0xA2, false, true, 0) {
            HookDecision::SwallowKey { next_modifier_mask } => next_modifier_mask,
            other => panic!("unexpected: {other:?}"),
        };
        assert_eq!(
            evaluate_hook_decision(true, false, true, 0x53, false, true, mask_ctrl),
            HookDecision::SwallowKey {
                next_modifier_mask: mask_ctrl
            }
        );

        // Unfocused / minimized / hidden / disabled / escape-paused all pass through
        assert_eq!(
            evaluate_hook_decision(false, false, true, 0x41, false, true, 0),
            HookDecision::PassThrough
        );
        assert_eq!(
            evaluate_hook_decision(true, true, true, 0x41, false, true, 0),
            HookDecision::PassThrough
        );
        assert_eq!(
            evaluate_hook_decision(true, false, false, 0x41, false, true, 0),
            HookDecision::PassThrough
        );
    }

    #[test]
    fn evaluate_hook_decision_triggers_escape_chord_only_with_ctrl_alt_shift_esc() {
        let m1 = match evaluate_hook_decision(true, false, true, VK_LCONTROL_U16, false, true, 0) {
            HookDecision::SwallowKey { next_modifier_mask } => next_modifier_mask,
            other => panic!("unexpected: {other:?}"),
        };
        let m2 = match evaluate_hook_decision(true, false, true, VK_LMENU_U16, false, true, m1) {
            HookDecision::SwallowKey { next_modifier_mask } => next_modifier_mask,
            other => panic!("unexpected: {other:?}"),
        };
        // Without Shift, Esc is swallowed normally for remote host
        assert_eq!(
            evaluate_hook_decision(true, false, true, VK_ESCAPE_U16, false, true, m2),
            HookDecision::SwallowKey {
                next_modifier_mask: m2
            }
        );
        let m3 = match evaluate_hook_decision(true, false, true, VK_LSHIFT_U16, false, true, m2) {
            HookDecision::SwallowKey { next_modifier_mask } => next_modifier_mask,
            other => panic!("unexpected: {other:?}"),
        };
        // With Ctrl+Alt+Shift down, Esc keydown triggers escape chord
        assert_eq!(
            evaluate_hook_decision(true, false, true, VK_ESCAPE_U16, false, true, m3),
            HookDecision::TriggerEscapeChord
        );
        // Keyup does not trigger escape chord
        assert_eq!(
            evaluate_hook_decision(true, false, true, VK_ESCAPE_U16, false, false, m3),
            HookDecision::SwallowKey {
                next_modifier_mask: m3
            }
        );
    }

    #[cfg(windows)]
    #[test]
    fn live_hook_callback_dispatcher_escape_chord_and_multisession_lifecycle() {
        use std::sync::Mutex;
        use std::time::Duration;
        use windows::Win32::Foundation::{LPARAM, LRESULT, WPARAM};
        use windows::Win32::UI::WindowsAndMessaging::{
            KBDLLHOOKSTRUCT, KBDLLHOOKSTRUCT_FLAGS, LLKHF_EXTENDED, WM_KEYDOWN, WM_KEYUP,
            WM_SYSKEYDOWN,
        };

        static TEST_MUTEX: Mutex<()> = Mutex::new(());
        let _guard = TEST_MUTEX.lock().unwrap();

        struct ResetGuard;
        impl Drop for ResetGuard {
            fn drop(&mut self) {
                imp::TEST_ACTIVE_OVERRIDE.store(-1, std::sync::atomic::Ordering::Release);
                set_keyboard_grab_sink(None);
                set_keyboard_grab_hwnd(0);
            }
        }
        let _reset = ResetGuard;

        // Verify target window active checks reject invalid/zero HWND
        set_keyboard_grab_hwnd(0);
        imp::TEST_ACTIVE_OVERRIDE.store(-1, std::sync::atomic::Ordering::Release);
        assert!(!is_target_window_active());

        // Helper to invoke the real ll_keyboard_proc with a KBDLLHOOKSTRUCT
        let invoke_ll = |msg: u32, vk: u32, scan: u32, extended: bool| -> LRESULT {
            let mut kbd = KBDLLHOOKSTRUCT::default();
            kbd.vkCode = vk;
            kbd.scanCode = scan;
            kbd.flags = if extended {
                LLKHF_EXTENDED
            } else {
                KBDLLHOOKSTRUCT_FLAGS(0)
            };
            unsafe {
                imp::ll_keyboard_proc(
                    0,
                    WPARAM(msg as usize),
                    LPARAM((&raw const kbd) as isize),
                )
            }
        };

        // Session #1
        let (tx1, mut rx1) = tokio::sync::mpsc::channel::<HookDispatchEvent>(64);
        set_keyboard_grab_sink(Some(tx1));
        assert!(set_keyboard_grab_enabled(true));
        imp::TEST_ACTIVE_OVERRIDE.store(1, std::sync::atomic::Ordering::Release);

        // (a) Active target swallows A, VK_LWIN, Alt+Tab, Ctrl+S with LRESULT(1)
        assert_eq!(invoke_ll(WM_KEYDOWN, 0x41, 0x1E, false), LRESULT(1)); // A
        assert_eq!(invoke_ll(WM_KEYDOWN, 0x5B, 0x5B, true), LRESULT(1)); // VK_LWIN
        assert_eq!(invoke_ll(WM_KEYDOWN, 0xA4, 0x38, false), LRESULT(1)); // LAlt down
        assert_eq!(invoke_ll(WM_SYSKEYDOWN, 0x09, 0x0F, false), LRESULT(1)); // Tab
        assert_eq!(invoke_ll(WM_KEYUP, 0xA4, 0x38, false), LRESULT(1)); // LAlt up
        assert_eq!(invoke_ll(WM_KEYDOWN, 0xA2, 0x1D, false), LRESULT(1)); // LCtrl down
        assert_eq!(invoke_ll(WM_KEYDOWN, 0x53, 0x1F, false), LRESULT(1)); // S
        assert_eq!(invoke_ll(WM_KEYUP, 0xA2, 0x1D, false), LRESULT(1)); // LCtrl up

        let mut received = Vec::new();
        let deadline = std::time::Instant::now() + Duration::from_secs(2);
        while received.len() < 8 && std::time::Instant::now() < deadline {
            if let Ok(ev) = rx1.try_recv() {
                received.push(ev);
            } else {
                std::thread::sleep(Duration::from_millis(5));
            }
        }
        assert_eq!(received.len(), 8, "expected all 8 swallowed events from session #1");
        assert!(matches!(received[0], HookDispatchEvent::Key(k) if k.vk_code == 0x41 && k.pressed));
        assert!(matches!(received[1], HookDispatchEvent::Key(k) if k.vk_code == 0x5B && k.extended));
        assert!(matches!(received[3], HookDispatchEvent::Key(k) if k.vk_code == 0x09 && k.pressed));
        assert!(matches!(received[6], HookDispatchEvent::Key(k) if k.vk_code == 0x53 && k.pressed));

        // (b) Inactive / unfocused target passes through (does not return LRESULT(1) and increments skipped)
        imp::TEST_ACTIVE_OVERRIDE.store(0, std::sync::atomic::Ordering::Release);
        let (_, skipped_before, _, _) = keyboard_grab_stats();
        let res_inactive = invoke_ll(WM_KEYDOWN, 0x41, 0x1E, false);
        assert_ne!(res_inactive, LRESULT(1));
        let (_, skipped_after, _, _) = keyboard_grab_stats();
        assert_eq!(skipped_after, skipped_before + 1);

        // (c) Ctrl+Alt+Shift+Esc triggers EscapeChordReleased & sets USER_ESCAPE_PAUSED
        imp::TEST_ACTIVE_OVERRIDE.store(1, std::sync::atomic::Ordering::Release);
        assert_eq!(invoke_ll(WM_KEYDOWN, 0xA2, 0x1D, false), LRESULT(1)); // LCtrl
        assert_eq!(invoke_ll(WM_KEYDOWN, 0xA4, 0x38, false), LRESULT(1)); // LAlt
        assert_eq!(invoke_ll(WM_KEYDOWN, 0xA0, 0x2A, false), LRESULT(1)); // LShift
        assert_eq!(invoke_ll(WM_KEYDOWN, 0x1B, 0x01, false), LRESULT(1)); // Esc

        assert!(is_keyboard_grab_escape_paused());
        // Background set_keyboard_grab_enabled(true) MUST refuse to re-arm while escape-paused
        assert!(!set_keyboard_grab_enabled(true));
        // Passing through while escape-paused
        assert_ne!(invoke_ll(WM_KEYDOWN, 0x41, 0x1E, false), LRESULT(1));

        let mut saw_escape = false;
        let deadline = std::time::Instant::now() + Duration::from_secs(2);
        while std::time::Instant::now() < deadline {
            if let Ok(ev) = rx1.try_recv() {
                if matches!(ev, HookDispatchEvent::EscapeChordReleased) {
                    saw_escape = true;
                    break;
                }
            } else {
                std::thread::sleep(Duration::from_millis(5));
            }
        }
        assert!(saw_escape, "expected EscapeChordReleased from dispatcher");

        // Explicit resume clears pause
        assert!(set_keyboard_grab_enabled_with_resume(true, true));
        assert!(!is_keyboard_grab_escape_paused());

        // (d) Disconnect session #1 (also uninstalls hook via WM_QUIT), then start session #2 reusing dispatcher
        drop(rx1);
        set_keyboard_grab_sink(None);
        let (tx2, mut rx2) = tokio::sync::mpsc::channel::<HookDispatchEvent>(64);
        set_keyboard_grab_sink(Some(tx2));
        assert!(set_keyboard_grab_enabled(true));
        // Stats reset on sink attach / false->true transition
        let (sw2, sk2, _, _) = keyboard_grab_stats();
        assert_eq!((sw2, sk2), (0, 0));

        assert_eq!(invoke_ll(WM_KEYDOWN, 0x42, 0x30, false), LRESULT(1)); // B
        let mut got_b = false;
        let deadline = std::time::Instant::now() + Duration::from_secs(2);
        while std::time::Instant::now() < deadline {
            if let Ok(ev) = rx2.try_recv() {
                if matches!(ev, HookDispatchEvent::Key(k) if k.vk_code == 0x42) {
                    got_b = true;
                    break;
                }
            } else {
                std::thread::sleep(Duration::from_millis(5));
            }
        }
        assert!(got_b, "session #2 must receive events via reused process dispatcher");
        uninstall_keyboard_grab_hook();
    }
}
