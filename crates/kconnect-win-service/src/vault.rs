use std::path::Path;

use getrandom::SysRng;
use kconnect_crypto::{DpapiScope, KeyStore, UnattendedVerifier};
use rand_core::{Rng as _, UnwrapErr};
use zeroize::Zeroizing;

use crate::error::ServiceError;

const UNATTENDED_KEY_NAME: &str = "machine_unattended_verifier";
const IPC_SECRET_KEY_NAME: &str = "machine_ipc_hmac_secret";

/// Machine-scoped vault isolating `SYSTEM` / `LocalMachine` secrets (unattended Argon2id
/// verifier & local Named Pipe challenge secret) from per-user `CurrentUser` DPAPI profiles.
pub struct MachineVault {
    store: Box<dyn KeyStore>,
}

impl MachineVault {
    /// Open a Windows `DpapiScope::LocalMachine` vault at `machine_dir` (e.g., `%ProgramData%\K-Connect\machine`).
    #[cfg(windows)]
    pub fn open_local_machine(machine_dir: impl AsRef<Path>) -> Result<Self, ServiceError> {
        let store = kconnect_crypto::DpapiKeyStore::new(machine_dir, DpapiScope::LocalMachine)?;
        Ok(Self {
            store: Box::new(store),
        })
    }

    /// Portable constructor for unit tests / non-Windows builds.
    pub fn from_keystore(store: Box<dyn KeyStore>) -> Self {
        let _ = DpapiScope::LocalMachine;
        Self { store }
    }

    /// Store a machine-scoped Argon2id unattended password verifier (no plaintext password stored).
    pub fn set_unattended_password(&self, password: &str) -> Result<(), ServiceError> {
        let verifier = UnattendedVerifier::from_password(password)?;
        let raw = verifier.to_bytes();
        self.store.store(UNATTENDED_KEY_NAME, raw.as_ref())?;
        Ok(())
    }

    /// Load the machine-scoped Argon2id unattended verifier if configured.
    pub fn load_unattended_verifier(&self) -> Result<Option<UnattendedVerifier>, ServiceError> {
        let Some(raw) = self.store.load(UNATTENDED_KEY_NAME)? else {
            return Ok(None);
        };
        Ok(Some(UnattendedVerifier::from_bytes(raw.as_ref())?))
    }

    /// Clear the machine-scoped unattended verifier.
    pub fn clear_unattended_password(&self) -> Result<(), ServiceError> {
        self.store.delete(UNATTENDED_KEY_NAME)?;
        Ok(())
    }

    /// Load or generate the 32-byte machine-scoped IPC challenge-response secret.
    pub fn get_or_create_ipc_secret(&self) -> Result<Zeroizing<[u8; 32]>, ServiceError> {
        if let Some(existing) = self.store.load(IPC_SECRET_KEY_NAME)?
            && existing.len() == 32
        {
            let mut arr = Zeroizing::new([0u8; 32]);
            arr.copy_from_slice(&existing);
            return Ok(arr);
        }
        let mut secret = Zeroizing::new([0u8; 32]);
        UnwrapErr(SysRng).fill_bytes(secret.as_mut());
        self.store.store(IPC_SECRET_KEY_NAME, secret.as_ref())?;
        Ok(secret)
    }
}
