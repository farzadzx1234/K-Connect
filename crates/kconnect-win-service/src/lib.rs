//! Optional Windows `LocalSystem` service, ACL-hardened Named Pipe IPC,
//! Session-0 -> Active Console Session helper launcher, and `LocalMachine` DPAPI vault.

pub mod error;
pub mod helper;
pub mod ipc;
pub mod service;
pub mod vault;

pub use error::ServiceError;
#[cfg(windows)]
pub use helper::{is_secure_desktop_active, launch_console_helper_in_active_session};
pub use ipc::{
    ELEVATED_IPC_PIPE_NAME, ELEVATED_IPC_SDDL, ElevatedIpcRequest, ElevatedIpcResponse,
    IpcAuthChallenge, IpcAuthProof, compute_ipc_auth_proof, verify_ipc_auth_proof,
};
#[cfg(windows)]
pub use ipc::{PipeGuard, accept_and_serve_one, create_acl_named_pipe};
#[cfg(windows)]
pub use service::{SERVICE_NAME, run_windows_service};
pub use vault::MachineVault;

#[cfg(test)]
mod tests {
    use super::*;
    use kconnect_crypto::MemoryKeyStore;

    #[test]
    fn ipc_auth_challenge_and_machine_vault_roundtrip() {
        let vault = MachineVault::from_keystore(Box::new(MemoryKeyStore::new()));
        let secret = vault.get_or_create_ipc_secret().expect("ipc secret");
        let secret2 = vault.get_or_create_ipc_secret().expect("same ipc secret");
        assert_eq!(secret.as_ref(), secret2.as_ref());

        let nonce = [0x5Au8; 32];
        let proof = compute_ipc_auth_proof(&secret, &nonce);
        assert!(verify_ipc_auth_proof(&secret, &nonce, &proof));

        let mut bad_proof = proof;
        bad_proof[0] ^= 0xFF;
        assert!(!verify_ipc_auth_proof(&secret, &nonce, &bad_proof));

        vault
            .set_unattended_password("ServiceMachine#2026")
            .expect("set pw");
        let verifier = vault
            .load_unattended_verifier()
            .expect("load")
            .expect("present");
        let challenge = [0x11u8; 32];
        let th = [0x22u8; 32];
        let pw_proof = kconnect_crypto::derive_unattended_proof(
            "ServiceMachine#2026",
            &verifier.salt(),
            &challenge,
            &th,
        )
        .unwrap();
        assert!(verifier.verify_proof(&challenge, &th, &pw_proof));

        assert_eq!(ELEVATED_IPC_SDDL, "D:P(A;;GA;;;SY)(A;;GA;;;BA)");
    }
}
