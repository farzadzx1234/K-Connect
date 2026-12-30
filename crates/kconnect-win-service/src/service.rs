#[cfg(windows)]
mod win_scm {
    use std::ffi::OsStr;
    use std::os::windows::ffi::OsStrExt;
    use std::path::PathBuf;
    use std::sync::atomic::{AtomicBool, AtomicIsize, Ordering};
    use std::time::Duration;

    use windows::Win32::Foundation::NO_ERROR;
    use windows::Win32::System::Services::{
        RegisterServiceCtrlHandlerExW, SERVICE_ACCEPT_STOP, SERVICE_CONTROL_INTERROGATE,
        SERVICE_CONTROL_SHUTDOWN, SERVICE_CONTROL_STOP, SERVICE_RUNNING, SERVICE_START_PENDING,
        SERVICE_STATUS, SERVICE_STATUS_HANDLE, SERVICE_STOP_PENDING, SERVICE_STOPPED,
        SERVICE_TABLE_ENTRYW, SERVICE_WIN32_OWN_PROCESS, SetServiceStatus,
        StartServiceCtrlDispatcherW,
    };
    use windows::core::PWSTR;

    use crate::error::ServiceError;
    use crate::ipc::{PipeGuard, accept_and_serve_one, create_acl_named_pipe};
    use crate::vault::MachineVault;

    pub const SERVICE_NAME: &str = "KConnectService";

    static STOP_REQUESTED: AtomicBool = AtomicBool::new(false);
    static STATUS_HANDLE_RAW: AtomicIsize = AtomicIsize::new(0);

    fn to_wide_nul(s: &str) -> Vec<u16> {
        OsStr::new(s).encode_wide().chain(Some(0)).collect()
    }

    fn update_service_status(current_state: windows::Win32::System::Services::SERVICE_STATUS_CURRENT_STATE) {
        let raw = STATUS_HANDLE_RAW.load(Ordering::SeqCst);
        if raw == 0 {
            return;
        }
        let handle = SERVICE_STATUS_HANDLE(raw as *mut core::ffi::c_void);
        let controls = if current_state == SERVICE_RUNNING {
            SERVICE_ACCEPT_STOP
        } else {
            0
        };
        let status = SERVICE_STATUS {
            dwServiceType: SERVICE_WIN32_OWN_PROCESS,
            dwCurrentState: current_state,
            dwControlsAccepted: controls,
            dwWin32ExitCode: NO_ERROR.0,
            dwServiceSpecificExitCode: 0,
            dwCheckPoint: 0,
            dwWaitHint: 3000,
        };
        unsafe {
            let _ = SetServiceStatus(handle, &status);
        }
    }

    unsafe extern "system" fn service_ctrl_handler(
        control: u32,
        _event_type: u32,
        _event_data: *mut core::ffi::c_void,
        _context: *mut core::ffi::c_void,
    ) -> u32 {
        match control {
            SERVICE_CONTROL_STOP | SERVICE_CONTROL_SHUTDOWN => {
                STOP_REQUESTED.store(true, Ordering::SeqCst);
                update_service_status(SERVICE_STOP_PENDING);
                NO_ERROR.0
            }
            SERVICE_CONTROL_INTERROGATE => NO_ERROR.0,
            _ => NO_ERROR.0,
        }
    }

    unsafe extern "system" fn service_main(_argc: u32, _argv: *mut PWSTR) {
        let name_w = to_wide_nul(SERVICE_NAME);
        let Ok(handle) = (unsafe {
            RegisterServiceCtrlHandlerExW(
                PWSTR(name_w.as_ptr().cast_mut()),
                Some(service_ctrl_handler),
                None,
            )
        }) else {
            return;
        };
        STATUS_HANDLE_RAW.store(handle.0 as isize, Ordering::SeqCst);
        update_service_status(SERVICE_START_PENDING);

        let vault_dir = std::env::var_os("ProgramData")
            .map(PathBuf::from)
            .unwrap_or_else(|| PathBuf::from(r"C:\ProgramData"))
            .join("K-Connect")
            .join("machine");

        let Ok(vault) = MachineVault::open_local_machine(&vault_dir) else {
            update_service_status(SERVICE_STOPPED);
            return;
        };

        update_service_status(SERVICE_RUNNING);

        let mut pipe_opt: Option<PipeGuard> = None;
        while !STOP_REQUESTED.load(Ordering::SeqCst) {
            if pipe_opt.is_none() {
                match create_acl_named_pipe(true) {
                    Ok(pipe) => pipe_opt = Some(pipe),
                    Err(e) => {
                        tracing::error!("KConnectService pipe create error: {e}");
                        std::thread::sleep(Duration::from_millis(250));
                        continue;
                    }
                }
            }
            if let Some(ref pipe) = pipe_opt {
                match accept_and_serve_one(pipe.0, &vault) {
                    Ok(()) => {}
                    Err(ServiceError::PipeConnect(msg)) => {
                        tracing::error!("KConnectService fatal pipe connect error (reopening): {msg}");
                        pipe_opt = None;
                        std::thread::sleep(Duration::from_millis(250));
                    }
                    Err(e) => {
                        tracing::warn!("KConnectService IPC client error: {e}");
                    }
                }
            }
        }

        update_service_status(SERVICE_STOPPED);
    }

    /// Run under the Windows Service Control Manager (`LocalSystem` service entrypoint).
    pub fn run_windows_service() -> Result<(), ServiceError> {
        let mut name_w = to_wide_nul(SERVICE_NAME);
        let table = [
            SERVICE_TABLE_ENTRYW {
                lpServiceName: PWSTR(name_w.as_mut_ptr()),
                lpServiceProc: Some(service_main),
            },
            SERVICE_TABLE_ENTRYW::default(),
        ];
        unsafe {
            StartServiceCtrlDispatcherW(table.as_ptr())
                .map_err(|e| ServiceError::Win32(format!("StartServiceCtrlDispatcherW failed: {e}")))?;
        }
        Ok(())
    }
}

#[cfg(windows)]
pub use win_scm::{SERVICE_NAME, run_windows_service};
