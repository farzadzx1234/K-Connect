#[cfg(windows)]
mod win_helper {
    use std::ffi::OsStr;
    use std::mem;
    use std::os::windows::ffi::OsStrExt;
    use std::ptr;

    use windows::Win32::Foundation::{CloseHandle, HANDLE};
    use windows::Win32::Security::{
        DuplicateTokenEx, SECURITY_ATTRIBUTES, SecurityIdentification, TOKEN_ALL_ACCESS,
        TOKEN_ASSIGN_PRIMARY, TOKEN_DUPLICATE, TOKEN_QUERY, TokenPrimary, TokenSessionId,
        SetTokenInformation,
    };
    use windows::Win32::System::Environment::{CreateEnvironmentBlock, DestroyEnvironmentBlock};
    use windows::Win32::System::RemoteDesktop::{WTSGetActiveConsoleSessionId, WTSQueryUserToken};
    use windows::Win32::System::StationsAndDesktops::{
        CloseDesktop, DESKTOP_READOBJECTS, GetUserObjectInformationW, OpenInputDesktop,
        UOI_NAME,
    };
    use windows::Win32::System::Threading::{
        CREATE_UNICODE_ENVIRONMENT, CreateProcessAsUserW, GetCurrentProcess, OpenProcessToken,
        PROCESS_INFORMATION, STARTUPINFOW,
    };
    use windows::core::{PCWSTR, PWSTR};

    use crate::error::ServiceError;

    struct HandleGuard(HANDLE);
    impl Drop for HandleGuard {
        fn drop(&mut self) {
            if !self.0.is_invalid() {
                unsafe {
                    let _ = CloseHandle(self.0);
                }
            }
        }
    }

    fn to_wide_nul(s: &str) -> Vec<u16> {
        OsStr::new(s).encode_wide().chain(Some(0)).collect()
    }

    /// Detect whether the active input desktop is currently `Winlogon` (Lock screen / UAC secure desktop).
    #[must_use]
    pub fn is_secure_desktop_active() -> bool {
        unsafe {
            let Ok(hdesk) = OpenInputDesktop(Default::default(), false, DESKTOP_READOBJECTS) else {
                // Access denied from non-SYSTEM caller or Winlogon desktop active
                return true;
            };
            let mut buf = [0u16; 128];
            let mut needed = 0u32;
            let ok = GetUserObjectInformationW(
                HANDLE(hdesk.0),
                UOI_NAME,
                Some(buf.as_mut_ptr().cast()),
                (buf.len() * 2) as u32,
                Some(&mut needed),
            )
            .is_ok();
            let _ = CloseDesktop(hdesk);
            if !ok {
                return false;
            }
            let end = buf.iter().position(|&c| c == 0).unwrap_or(buf.len());
            let name = String::from_utf16_lossy(&buf[..end]);
            name.eq_ignore_ascii_case("Winlogon")
        }
    }

    /// Launch a `SYSTEM`-privileged interactive helper inside the active console session
    /// (`WinSta0\Default` or `WinSta0\Winlogon`) from Session-0 `LocalSystem` service.
    ///
    /// Uses `WTSGetActiveConsoleSessionId()`, checks `WTSQueryUserToken()` when a user is
    /// logged on, duplicates the `LocalSystem` process token with `TokenSessionId` set to the
    /// active console session, and invokes `CreateProcessAsUserW`.
    pub fn launch_console_helper_in_active_session(
        exe_path: &str,
        args: &str,
    ) -> Result<u32, ServiceError> {
        unsafe {
            let session_id = WTSGetActiveConsoleSessionId();
            if session_id == u32::MAX {
                return Err(ServiceError::Win32("no active console session".into()));
            }

            // Probe active user token (optional when on lock screen before logon)
            let mut user_tok = HANDLE::default();
            if WTSQueryUserToken(session_id, &mut user_tok).is_ok() {
                let _user_guard = HandleGuard(user_tok);
            }

            let mut cur_tok = HANDLE::default();
            OpenProcessToken(
                GetCurrentProcess(),
                TOKEN_DUPLICATE | TOKEN_QUERY | TOKEN_ASSIGN_PRIMARY,
                &mut cur_tok,
            )
            .map_err(|e| ServiceError::Win32(format!("OpenProcessToken failed: {e}")))?;
            let _cur_guard = HandleGuard(cur_tok);

            let mut dup_tok = HANDLE::default();
            let sa = SECURITY_ATTRIBUTES {
                nLength: mem::size_of::<SECURITY_ATTRIBUTES>() as u32,
                lpSecurityDescriptor: ptr::null_mut(),
                bInheritHandle: false.into(),
            };
            DuplicateTokenEx(
                cur_tok,
                TOKEN_ALL_ACCESS,
                Some(&sa),
                SecurityIdentification,
                TokenPrimary,
                &mut dup_tok,
            )
            .map_err(|e| ServiceError::Win32(format!("DuplicateTokenEx failed: {e}")))?;
            let _dup_guard = HandleGuard(dup_tok);

            SetTokenInformation(
                dup_tok,
                TokenSessionId,
                (&raw const session_id).cast(),
                mem::size_of::<u32>() as u32,
            )
            .map_err(|e| ServiceError::Win32(format!("SetTokenInformation(TokenSessionId) failed: {e}")))?;

            let mut env_block: *mut core::ffi::c_void = ptr::null_mut();
            let has_env = CreateEnvironmentBlock(&mut env_block, Some(dup_tok), false).is_ok();

            let desktop_name = if is_secure_desktop_active() {
                r"WinSta0\Winlogon"
            } else {
                r"WinSta0\Default"
            };
            let mut desktop_w = to_wide_nul(desktop_name);
            let exe_w = to_wide_nul(exe_path);
            let cmd_str = if args.trim().is_empty() {
                format!("\"{exe_path}\"")
            } else {
                format!("\"{exe_path}\" {args}")
            };
            let mut cmd_w = to_wide_nul(&cmd_str);

            let si = STARTUPINFOW {
                cb: mem::size_of::<STARTUPINFOW>() as u32,
                lpDesktop: PWSTR(desktop_w.as_mut_ptr()),
                ..Default::default()
            };
            let mut pi = PROCESS_INFORMATION::default();

            let creation_flags = if has_env {
                CREATE_UNICODE_ENVIRONMENT
            } else {
                Default::default()
            };

            let res = CreateProcessAsUserW(
                Some(dup_tok),
                PCWSTR(exe_w.as_ptr()),
                Some(PWSTR(cmd_w.as_mut_ptr())),
                None,
                None,
                false,
                creation_flags,
                if has_env { Some(env_block) } else { None },
                PCWSTR::null(),
                &si,
                &mut pi,
            );

            if has_env {
                let _ = DestroyEnvironmentBlock(env_block);
            }

            res.map_err(|e| ServiceError::Win32(format!("CreateProcessAsUserW failed: {e}")))?;
            let _ = CloseHandle(pi.hThread);
            let _ = CloseHandle(pi.hProcess);
            Ok(pi.dwProcessId)
        }
    }
}

#[cfg(windows)]
pub use win_helper::{is_secure_desktop_active, launch_console_helper_in_active_session};
