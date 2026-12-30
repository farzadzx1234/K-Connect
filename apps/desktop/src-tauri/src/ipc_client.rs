use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ServiceStatusDto {
    pub installed: bool,
    pub running: bool,
    pub running_as_system: bool,
    pub on_secure_desktop: bool,
    pub active_console_session_id: Option<u32>,
    pub detail: String,
}

#[cfg(windows)]
mod win_imp {
    use std::ffi::OsStr;
    use std::os::windows::ffi::OsStrExt;
    use std::path::PathBuf;
    use std::sync::Mutex as StdMutex;

    use kconnect_win_service::{
        ELEVATED_IPC_PIPE_NAME, ElevatedIpcRequest, ElevatedIpcResponse, IpcAuthChallenge,
        IpcAuthProof, MachineVault, SERVICE_NAME, compute_ipc_auth_proof,
    };
    use windows::Win32::Foundation::{CloseHandle, GENERIC_READ, GENERIC_WRITE, HANDLE};
    use windows::Win32::Storage::FileSystem::{
        CreateFileW, FILE_SHARE_NONE, OPEN_EXISTING, ReadFile, WriteFile,
    };
    use windows::Win32::System::Services::{
        CloseServiceHandle, OpenSCManagerW, OpenServiceW, QueryServiceStatusEx, SC_HANDLE,
        SC_MANAGER_CONNECT, SC_STATUS_PROCESS_INFO, SERVICE_QUERY_STATUS, SERVICE_RUNNING,
        SERVICE_START, SERVICE_STATUS_PROCESS, StartServiceW,
    };
    use windows::core::PCWSTR;

    use super::ServiceStatusDto;

    fn to_wide_nul(s: &str) -> Vec<u16> {
        OsStr::new(s).encode_wide().chain(Some(0)).collect()
    }

    struct ScHandleGuard(SC_HANDLE);
    impl Drop for ScHandleGuard {
        fn drop(&mut self) {
            if !self.0.is_invalid() {
                unsafe {
                    let _ = CloseServiceHandle(self.0);
                }
            }
        }
    }

    struct FileHandleGuard(HANDLE);
    impl Drop for FileHandleGuard {
        fn drop(&mut self) {
            if !self.0.is_invalid() {
                unsafe {
                    let _ = CloseHandle(self.0);
                }
            }
        }
    }

    fn query_scm_status() -> (bool, bool, Option<String>) {
        unsafe {
            let Ok(scm) = OpenSCManagerW(PCWSTR::null(), PCWSTR::null(), SC_MANAGER_CONNECT) else {
                return (false, false, Some("Could not open Windows Service Manager".into()));
            };
            let _scm_guard = ScHandleGuard(scm);
            let name_w = to_wide_nul(SERVICE_NAME);
            let Ok(svc) = OpenServiceW(scm, PCWSTR(name_w.as_ptr()), SERVICE_QUERY_STATUS) else {
                return (false, false, None);
            };
            let _svc_guard = ScHandleGuard(svc);

            let mut ssp = SERVICE_STATUS_PROCESS::default();
            let buf = std::slice::from_raw_parts_mut(
                (&raw mut ssp).cast::<u8>(),
                std::mem::size_of::<SERVICE_STATUS_PROCESS>(),
            );
            let mut needed = 0u32;
            if QueryServiceStatusEx(svc, SC_STATUS_PROCESS_INFO, Some(buf), &mut needed).is_err() {
                return (true, false, Some("Failed to query KConnectService status".into()));
            }
            (true, ssp.dwCurrentState == SERVICE_RUNNING, None)
        }
    }

    static CACHED_IPC_SECRET: StdMutex<Option<[u8; 32]>> = StdMutex::new(None);

    fn load_or_cached_ipc_secret() -> Result<[u8; 32], String> {
        if let Ok(guard) = CACHED_IPC_SECRET.lock()
            && let Some(sec) = *guard
        {
            return Ok(sec);
        }
        let vault_dir = std::env::var_os("ProgramData")
            .map(PathBuf::from)
            .unwrap_or_else(|| PathBuf::from(r"C:\ProgramData"))
            .join("K-Connect")
            .join("machine");
        let vault = MachineVault::open_local_machine(&vault_dir).map_err(|e| e.to_string())?;
        let ipc_secret = vault.get_or_create_ipc_secret().map_err(|e| e.to_string())?;
        let mut arr = [0u8; 32];
        arr.copy_from_slice(ipc_secret.as_ref());
        if let Ok(mut guard) = CACHED_IPC_SECRET.lock() {
            *guard = Some(arr);
        }
        Ok(arr)
    }

    fn send_elevated_ipc_request(req: &ElevatedIpcRequest) -> Result<ElevatedIpcResponse, String> {
        let ipc_secret = load_or_cached_ipc_secret()?;

        let pipe_w = to_wide_nul(ELEVATED_IPC_PIPE_NAME);
        let pipe = unsafe {
            CreateFileW(
                PCWSTR(pipe_w.as_ptr()),
                GENERIC_READ.0 | GENERIC_WRITE.0,
                FILE_SHARE_NONE,
                None,
                OPEN_EXISTING,
                Default::default(),
                None,
            )
        }
        .map_err(|e| format!("IPC pipe unavailable: {e}"))?;
        let _guard = FileHandleGuard(pipe);

        let mut buf = vec![0u8; 64 * 1024];
        let mut read = 0u32;
        unsafe { ReadFile(pipe, Some(&mut buf), Some(&mut read), None) }
            .map_err(|e| format!("IPC challenge read failed: {e}"))?;
        let challenge: IpcAuthChallenge =
            serde_json::from_slice(&buf[..read as usize]).map_err(|e| e.to_string())?;

        let proof = IpcAuthProof {
            mac: compute_ipc_auth_proof(&ipc_secret, &challenge.nonce),
        };
        let proof_bytes = serde_json::to_vec(&proof).map_err(|e| e.to_string())?;
        let mut written = 0u32;
        unsafe { WriteFile(pipe, Some(&proof_bytes), Some(&mut written), None) }
            .map_err(|e| format!("IPC proof write failed: {e}"))?;

        let req_bytes = serde_json::to_vec(req).map_err(|e| e.to_string())?;
        unsafe { WriteFile(pipe, Some(&req_bytes), Some(&mut written), None) }
            .map_err(|e| format!("IPC request write failed: {e}"))?;

        let mut resp_read = 0u32;
        unsafe { ReadFile(pipe, Some(&mut buf), Some(&mut resp_read), None) }
            .map_err(|e| format!("IPC response read failed: {e}"))?;
        let resp: ElevatedIpcResponse =
            serde_json::from_slice(&buf[..resp_read as usize]).map_err(|e| e.to_string())?;
        Ok(resp)
    }

    fn try_query_elevated_pipe() -> Result<(bool, bool, u32), String> {
        let resp = send_elevated_ipc_request(&ElevatedIpcRequest::GetElevationStatus)?;
        match resp {
            ElevatedIpcResponse::ElevationStatus {
                running_as_system,
                active_console_session_id,
                on_secure_desktop,
            } => Ok((running_as_system, on_secure_desktop, active_console_session_id)),
            ElevatedIpcResponse::Error(e) => Err(e),
            _ => Err("Unexpected IPC response".into()),
        }
    }

    /// Best-effort elevated input injection via `KConnectService` Named Pipe.
    /// Returns `true` if `KConnectService` injected the input, or `false` to fall back locally.
    pub fn try_inject_elevated_input(msg: &kconnect_proto::SessionMessage) -> bool {
        matches!(
            send_elevated_ipc_request(&ElevatedIpcRequest::InjectInput(msg.clone())),
            Ok(ElevatedIpcResponse::Ok)
        )
    }

    /// Best-effort synchronization of the unattended password to the `SYSTEM` machine vault
    /// when `KConnectService` is running.
    pub fn try_sync_unattended_password(password_or_bytes: impl AsRef<[u8]>) {
        let Ok(password) = std::str::from_utf8(password_or_bytes.as_ref()) else {
            return;
        };
        let _ = send_elevated_ipc_request(&ElevatedIpcRequest::SetUnattendedPassword {
            password: password.to_string(),
        });
    }

    pub fn query_service_status() -> ServiceStatusDto {
        let (installed, running, scm_err) = query_scm_status();
        let on_secure = kconnect_win_service::is_secure_desktop_active();

        if running {
            match try_query_elevated_pipe() {
                Ok((running_as_system, secure_dt, session_id)) => ServiceStatusDto {
                    installed: true,
                    running: true,
                    running_as_system,
                    on_secure_desktop: secure_dt,
                    active_console_session_id: Some(session_id),
                    detail: "SYSTEM elevation service active (UAC & Winlogon ready)".into(),
                },
                Err(pipe_err) => ServiceStatusDto {
                    installed: true,
                    running: true,
                    running_as_system: false,
                    on_secure_desktop: on_secure,
                    active_console_session_id: None,
                    detail: format!(
                        "Service running; run desktop as Administrator to bridge elevated IPC ({pipe_err})"
                    ),
                },
            }
        } else if installed {
            ServiceStatusDto {
                installed: true,
                running: false,
                running_as_system: false,
                on_secure_desktop: on_secure,
                active_console_session_id: None,
                detail: scm_err.unwrap_or_else(|| {
                    "KConnectService is installed but stopped. Start it for UAC/Lock-screen control."
                        .into()
                }),
            }
        } else {
            ServiceStatusDto {
                installed: false,
                running: false,
                running_as_system: false,
                on_secure_desktop: on_secure,
                active_console_session_id: None,
                detail: scm_err.unwrap_or_else(|| {
                    "Standard user mode (install KConnectService via MSI/Admin for UAC prompts)."
                        .into()
                }),
            }
        }
    }

    pub fn try_start_service() -> Result<ServiceStatusDto, String> {
        let (installed, running, _) = query_scm_status();
        if !installed {
            return Err(
                "KConnectService is not registered in Windows SCM yet. Install via the K-Connect MSI/Admin installer to enable SYSTEM Session-0 elevation."
                    .into(),
            );
        }
        if !running {
            unsafe {
                let scm = OpenSCManagerW(PCWSTR::null(), PCWSTR::null(), SC_MANAGER_CONNECT)
                    .map_err(|e| format!("OpenSCManagerW failed (elevation required): {e}"))?;
                let _scm_guard = ScHandleGuard(scm);
                let name_w = to_wide_nul(SERVICE_NAME);
                let svc = OpenServiceW(scm, PCWSTR(name_w.as_ptr()), SERVICE_START)
                    .map_err(|e| format!("OpenServiceW failed (Administrator rights required): {e}"))?;
                let _svc_guard = ScHandleGuard(svc);
                StartServiceW(svc, None)
                    .map_err(|e| format!("StartServiceW failed: {e}"))?;
            }
        }
        Ok(query_service_status())
    }
}

#[cfg(not(windows))]
mod win_imp {
    use super::ServiceStatusDto;

    pub fn query_service_status() -> ServiceStatusDto {
        ServiceStatusDto {
            installed: false,
            running: false,
            running_as_system: false,
            on_secure_desktop: false,
            active_console_session_id: None,
            detail: "Windows elevation service is only available on Windows hosts.".into(),
        }
    }

    pub fn try_start_service() -> Result<ServiceStatusDto, String> {
        Err("Windows elevation service is only supported on Windows.".into())
    }

    pub fn try_inject_elevated_input(_msg: &kconnect_proto::SessionMessage) -> bool {
        false
    }

    pub fn try_sync_unattended_password(_password_or_bytes: impl AsRef<[u8]>) {}
}

pub use win_imp::{
    query_service_status, try_inject_elevated_input, try_start_service,
    try_sync_unattended_password,
};
