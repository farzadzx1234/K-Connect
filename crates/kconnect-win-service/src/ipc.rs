use serde::{Deserialize, Serialize};
use subtle::ConstantTimeEq as _;

/// Named Pipe path for elevated Session-0 / UAC / Winlogon IPC.
pub const ELEVATED_IPC_PIPE_NAME: &str = r"\\.\pipe\KConnectElevatedIpc";

/// Explicit Windows SDDL DACL allowing ONLY `SYSTEM` (`SY`) and `Built-in Administrators` (`BA`).
pub const ELEVATED_IPC_SDDL: &str = "D:P(A;;GA;;;SY)(A;;GA;;;BA)";

/// Challenge sent by the service upon pipe connection.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct IpcAuthChallenge {
    pub nonce: [u8; 32],
}

/// Client proof demonstrating possession of the machine-scoped `LocalMachine` IPC secret.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct IpcAuthProof {
    pub mac: [u8; 32],
}

/// Compute keyed BLAKE3 proof over `"kconnect-ipc-v1" || nonce`.
#[must_use]
pub fn compute_ipc_auth_proof(ipc_secret: &[u8; 32], nonce: &[u8; 32]) -> [u8; 32] {
    let mut hasher = blake3::Hasher::new_keyed(ipc_secret);
    hasher.update(b"kconnect-ipc-v1");
    hasher.update(nonce);
    *hasher.finalize().as_bytes()
}

/// Constant-time verification of an `IpcAuthProof`.
#[must_use]
pub fn verify_ipc_auth_proof(
    ipc_secret: &[u8; 32],
    nonce: &[u8; 32],
    proof: &[u8; 32],
) -> bool {
    let expected = compute_ipc_auth_proof(ipc_secret, nonce);
    bool::from(expected.ct_eq(proof))
}

/// Framed IPC commands accepted over `\\.\pipe\KConnectElevatedIpc`.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub enum ElevatedIpcRequest {
    Ping,
    GetElevationStatus,
    LaunchConsoleHelper { helper_exe: String, args: String },
    InjectInput(kconnect_proto::SessionMessage),
    VerifyUnattendedProof {
        challenge: [u8; 32],
        transcript_hash: [u8; 32],
        proof: [u8; 32],
    },
    SetUnattendedPassword { password: String },
}

/// Framed IPC responses returned by `kconnect-win-service`.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub enum ElevatedIpcResponse {
    Pong,
    ElevationStatus {
        running_as_system: bool,
        active_console_session_id: u32,
        on_secure_desktop: bool,
    },
    HelperLaunched { pid: u32 },
    UnattendedVerified { valid: bool },
    Ok,
    Error(String),
}

#[cfg(windows)]
mod win_pipe {
    use std::ffi::OsStr;
    use std::os::windows::ffi::OsStrExt;

    use getrandom::SysRng;
    use rand_core::{Rng as _, UnwrapErr};
    use windows::Win32::Foundation::{CloseHandle, ERROR_PIPE_CONNECTED, HANDLE, HLOCAL, LocalFree};
    use windows::Win32::Security::Authorization::{
        ConvertStringSecurityDescriptorToSecurityDescriptorW, SDDL_REVISION_1,
    };
    use windows::Win32::Security::{PSECURITY_DESCRIPTOR, SECURITY_ATTRIBUTES};
    use windows::Win32::Storage::FileSystem::{
        FILE_FLAG_FIRST_PIPE_INSTANCE, FlushFileBuffers, PIPE_ACCESS_DUPLEX, ReadFile, WriteFile,
    };
    use windows::Win32::System::Pipes::{
        ConnectNamedPipe, CreateNamedPipeW, DisconnectNamedPipe, PIPE_READMODE_MESSAGE,
        PIPE_REJECT_REMOTE_CLIENTS, PIPE_TYPE_MESSAGE, PIPE_WAIT,
    };
    use windows::core::PCWSTR;

    use super::{
        ELEVATED_IPC_PIPE_NAME, ELEVATED_IPC_SDDL, ElevatedIpcRequest, ElevatedIpcResponse,
        IpcAuthChallenge, IpcAuthProof, verify_ipc_auth_proof,
    };
    use crate::error::ServiceError;
    use crate::helper::{is_secure_desktop_active, launch_console_helper_in_active_session};
    use crate::vault::MachineVault;

    const MAX_IPC_MSG_BYTES: usize = 64 * 1024;

    struct SdGuard(PSECURITY_DESCRIPTOR);
    impl Drop for SdGuard {
        fn drop(&mut self) {
            if !self.0.0.is_null() {
                unsafe {
                    let _ = LocalFree(Some(HLOCAL(self.0.0)));
                }
            }
        }
    }

    pub struct PipeGuard(pub HANDLE);
    impl Drop for PipeGuard {
        fn drop(&mut self) {
            if !self.0.is_invalid() {
                unsafe {
                    let _ = DisconnectNamedPipe(self.0);
                    let _ = CloseHandle(self.0);
                }
            }
        }
    }

    fn to_wide_nul(s: &str) -> Vec<u16> {
        OsStr::new(s).encode_wide().chain(Some(0)).collect()
    }

    /// Create an elevated Named Pipe instance with:
    /// - `FILE_FLAG_FIRST_PIPE_INSTANCE` (when `first_instance == true`)
    /// - `PIPE_REJECT_REMOTE_CLIENTS`
    /// - Explicit Windows SDDL DACL allowing ONLY `SY` (SYSTEM) and `BA` (Administrators).
    pub fn create_acl_named_pipe(first_instance: bool) -> Result<PipeGuard, ServiceError> {
        let pipe_name = to_wide_nul(ELEVATED_IPC_PIPE_NAME);
        let sddl = to_wide_nul(ELEVATED_IPC_SDDL);
        let mut sd = PSECURITY_DESCRIPTOR::default();

        unsafe {
            ConvertStringSecurityDescriptorToSecurityDescriptorW(
                PCWSTR(sddl.as_ptr()),
                SDDL_REVISION_1,
                &mut sd,
                None,
            )
            .map_err(|e| ServiceError::Win32(format!("SDDL conversion failed: {e}")))?;
        }
        let _sd_guard = SdGuard(sd);

        let sa = SECURITY_ATTRIBUTES {
            nLength: std::mem::size_of::<SECURITY_ATTRIBUTES>() as u32,
            lpSecurityDescriptor: sd.0,
            bInheritHandle: false.into(),
        };

        let mut open_mode = PIPE_ACCESS_DUPLEX;
        if first_instance {
            open_mode |= FILE_FLAG_FIRST_PIPE_INSTANCE;
        }
        let pipe_mode =
            PIPE_TYPE_MESSAGE | PIPE_READMODE_MESSAGE | PIPE_WAIT | PIPE_REJECT_REMOTE_CLIENTS;

        let handle = unsafe {
            CreateNamedPipeW(
                PCWSTR(pipe_name.as_ptr()),
                open_mode,
                pipe_mode,
                16,
                MAX_IPC_MSG_BYTES as u32,
                MAX_IPC_MSG_BYTES as u32,
                5000,
                Some(&sa),
            )
        };
        if handle.is_invalid() {
            return Err(ServiceError::Win32(format!(
                "CreateNamedPipeW failed: {}",
                std::io::Error::last_os_error()
            )));
        }
        Ok(PipeGuard(handle))
    }

    fn write_pipe_json<T: serde::Serialize>(pipe: HANDLE, value: &T) -> Result<(), ServiceError> {
        let bytes = serde_json::to_vec(value)?;
        if bytes.len() > MAX_IPC_MSG_BYTES {
            return Err(ServiceError::Win32("IPC message exceeds limit".into()));
        }
        let mut written = 0u32;
        unsafe {
            WriteFile(pipe, Some(&bytes), Some(&mut written), None)
                .map_err(|e| ServiceError::Win32(format!("WriteFile pipe failed: {e}")))?;
        }
        Ok(())
    }

    fn read_pipe_json<T: serde::de::DeserializeOwned>(pipe: HANDLE) -> Result<T, ServiceError> {
        let mut buf = vec![0u8; MAX_IPC_MSG_BYTES];
        let mut read = 0u32;
        unsafe {
            ReadFile(pipe, Some(&mut buf), Some(&mut read), None)
                .map_err(|e| ServiceError::Win32(format!("ReadFile pipe failed: {e}")))?;
        }
        let len = read as usize;
        if len == 0 {
            return Err(ServiceError::Win32("empty pipe read".into()));
        }
        Ok(serde_json::from_slice(&buf[..len])?)
    }

    /// Wait for one client on a persistent `pipe` handle, perform local challenge/token
    /// authentication, process one `ElevatedIpcRequest`, flush buffers, and disconnect the
    /// client instance so the same `FILE_FLAG_FIRST_PIPE_INSTANCE` handle stays open.
    pub fn accept_and_serve_one(pipe: HANDLE, vault: &MachineVault) -> Result<(), ServiceError> {
        let connected = unsafe { ConnectNamedPipe(pipe, None) };
        if let Err(e) = connected
            && e.code() != ERROR_PIPE_CONNECTED.into()
        {
            return Err(ServiceError::PipeConnect(format!("ConnectNamedPipe failed: {e}")));
        }

        let res = serve_connected_client(pipe, vault);
        unsafe {
            let _ = FlushFileBuffers(pipe);
            let _ = DisconnectNamedPipe(pipe);
        }
        res
    }

    fn serve_connected_client(pipe: HANDLE, vault: &MachineVault) -> Result<(), ServiceError> {
        // Per-connection challenge/token verification
        let ipc_secret = vault.get_or_create_ipc_secret()?;
        let mut nonce = [0u8; 32];
        UnwrapErr(SysRng).fill_bytes(&mut nonce);
        write_pipe_json(pipe, &IpcAuthChallenge { nonce })?;

        let proof: IpcAuthProof = read_pipe_json(pipe)?;
        if !verify_ipc_auth_proof(&ipc_secret, &nonce, &proof.mac) {
            let _ = write_pipe_json(
                pipe,
                &ElevatedIpcResponse::Error("IPC authentication rejected".into()),
            );
            return Err(ServiceError::IpcAuthFailed);
        }

        let req: ElevatedIpcRequest = read_pipe_json(pipe)?;
        let resp = handle_request(req, vault);
        write_pipe_json(pipe, &resp)?;
        Ok(())
    }

    fn handle_request(req: ElevatedIpcRequest, vault: &MachineVault) -> ElevatedIpcResponse {
        match req {
            ElevatedIpcRequest::Ping => ElevatedIpcResponse::Pong,
            ElevatedIpcRequest::GetElevationStatus => {
                let sid = unsafe {
                    windows::Win32::System::RemoteDesktop::WTSGetActiveConsoleSessionId()
                };
                ElevatedIpcResponse::ElevationStatus {
                    running_as_system: true,
                    active_console_session_id: sid,
                    on_secure_desktop: is_secure_desktop_active(),
                }
            }
            ElevatedIpcRequest::LaunchConsoleHelper { helper_exe, args } => {
                match launch_console_helper_in_active_session(&helper_exe, &args) {
                    Ok(pid) => ElevatedIpcResponse::HelperLaunched { pid },
                    Err(e) => ElevatedIpcResponse::Error(e.to_string()),
                }
            }
            ElevatedIpcRequest::InjectInput(msg) => {
                let mut injector = kconnect_win_media::WinInputInjector::new();
                match injector.inject_session_input(&msg) {
                    Ok(()) => ElevatedIpcResponse::Ok,
                    Err(e) => ElevatedIpcResponse::Error(e.to_string()),
                }
            }
            ElevatedIpcRequest::VerifyUnattendedProof {
                challenge,
                transcript_hash,
                proof,
            } => match vault.load_unattended_verifier() {
                Ok(Some(v)) => ElevatedIpcResponse::UnattendedVerified {
                    valid: v.verify_proof(&challenge, &transcript_hash, &proof),
                },
                Ok(None) => ElevatedIpcResponse::UnattendedVerified { valid: false },
                Err(e) => ElevatedIpcResponse::Error(e.to_string()),
            },
            ElevatedIpcRequest::SetUnattendedPassword { password } => {
                match vault.set_unattended_password(&password) {
                    Ok(()) => ElevatedIpcResponse::Ok,
                    Err(e) => ElevatedIpcResponse::Error(e.to_string()),
                }
            }
        }
    }
}

#[cfg(windows)]
pub use win_pipe::{PipeGuard, accept_and_serve_one, create_acl_named_pipe};
