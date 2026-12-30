use std::collections::HashMap;
use std::fs;
use std::path::{Path, PathBuf};
use std::sync::RwLock;

use chacha20poly1305::{
    XChaCha20Poly1305, XNonce,
    aead::{Aead as _, KeyInit as _, Payload},
};
use rand_core::Rng as _;
use zeroize::Zeroizing;

use crate::error::CryptoError;

/// DPAPI protection scope (applicable on Windows; preserved cross-platform as metadata).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DpapiScope {
    CurrentUser,
    LocalMachine,
}

/// Platform-agnostic secret storage trait (Memory, EncryptedFile, Windows DPAPI, future Android Keystore).
pub trait KeyStore: Send + Sync {
    fn load(&self, key_name: &str) -> Result<Option<Zeroizing<Vec<u8>>>, CryptoError>;
    fn store(&self, key_name: &str, secret: &[u8]) -> Result<(), CryptoError>;
    fn delete(&self, key_name: &str) -> Result<(), CryptoError>;
}

fn validate_key_name(key_name: &str) -> Result<(), CryptoError> {
    if key_name.is_empty()
        || key_name.len() > 128
        || !key_name
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'_' || b == b'-' || b == b'.')
        || key_name.contains("..")
    {
        return Err(CryptoError::KeyStoreError("invalid key name".into()));
    }
    Ok(())
}

/// In-memory thread-safe `KeyStore` for tests and ephemeral sessions.
#[derive(Default)]
pub struct MemoryKeyStore {
    entries: RwLock<HashMap<String, Zeroizing<Vec<u8>>>>,
}

impl MemoryKeyStore {
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }
}

impl KeyStore for MemoryKeyStore {
    fn load(&self, key_name: &str) -> Result<Option<Zeroizing<Vec<u8>>>, CryptoError> {
        validate_key_name(key_name)?;
        let guard = self
            .entries
            .read()
            .map_err(|_| CryptoError::KeyStoreError("lock poisoned".into()))?;
        Ok(guard.get(key_name).cloned())
    }

    fn store(&self, key_name: &str, secret: &[u8]) -> Result<(), CryptoError> {
        validate_key_name(key_name)?;
        let mut guard = self
            .entries
            .write()
            .map_err(|_| CryptoError::KeyStoreError("lock poisoned".into()))?;
        guard.insert(key_name.to_string(), Zeroizing::new(secret.to_vec()));
        Ok(())
    }

    fn delete(&self, key_name: &str) -> Result<(), CryptoError> {
        validate_key_name(key_name)?;
        let mut guard = self
            .entries
            .write()
            .map_err(|_| CryptoError::KeyStoreError("lock poisoned".into()))?;
        guard.remove(key_name);
        Ok(())
    }
}

/// Portable AEAD-encrypted file keystore using `XChaCha20Poly1305` with AAD bound to `key_name`.
pub struct EncryptedFileKeyStore {
    base_dir: PathBuf,
    master_key: Zeroizing<[u8; 32]>,
}

impl EncryptedFileKeyStore {
    pub fn new(base_dir: impl AsRef<Path>, master_key: [u8; 32]) -> Result<Self, CryptoError> {
        let dir = base_dir.as_ref().to_path_buf();
        fs::create_dir_all(&dir).map_err(|e| CryptoError::KeyStoreError(e.to_string()))?;
        Ok(Self {
            base_dir: dir,
            master_key: Zeroizing::new(master_key),
        })
    }

    fn path_for(&self, key_name: &str) -> Result<PathBuf, CryptoError> {
        validate_key_name(key_name)?;
        Ok(self.base_dir.join(format!("{key_name}.ksec")))
    }
}

impl KeyStore for EncryptedFileKeyStore {
    fn load(&self, key_name: &str) -> Result<Option<Zeroizing<Vec<u8>>>, CryptoError> {
        let path = self.path_for(key_name)?;
        if !path.exists() {
            return Ok(None);
        }
        let raw = fs::read(&path).map_err(|e| CryptoError::KeyStoreError(e.to_string()))?;
        if raw.len() < 24 + 16 {
            return Err(CryptoError::KeyStoreError("corrupt keystore blob".into()));
        }
        let nonce = XNonce::try_from(&raw[..24]).map_err(|_| CryptoError::DecryptFailed)?;
        let cipher = XChaCha20Poly1305::new((&*self.master_key).into());
        let pt = cipher
            .decrypt(
                &nonce,
                Payload {
                    msg: &raw[24..],
                    aad: key_name.as_bytes(),
                },
            )
            .map_err(|_| CryptoError::DecryptFailed)?;
        Ok(Some(Zeroizing::new(pt)))
    }

    fn store(&self, key_name: &str, secret: &[u8]) -> Result<(), CryptoError> {
        let path = self.path_for(key_name)?;
        let mut nonce_bytes = [0u8; 24];
        let mut rng = rand_core::UnwrapErr(getrandom::SysRng);
        rng.fill_bytes(&mut nonce_bytes);
        let nonce = XNonce::from(nonce_bytes);
        let cipher = XChaCha20Poly1305::new((&*self.master_key).into());
        let ct = cipher
            .encrypt(
                &nonce,
                Payload {
                    msg: secret,
                    aad: key_name.as_bytes(),
                },
            )
            .map_err(|_| CryptoError::EncryptFailed)?;

        let mut blob = Vec::with_capacity(24 + ct.len());
        blob.extend_from_slice(&nonce_bytes);
        blob.extend_from_slice(&ct);

        let tmp = self.base_dir.join(format!("{key_name}.ksec.tmp"));
        fs::write(&tmp, &blob).map_err(|e| CryptoError::KeyStoreError(e.to_string()))?;
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let _ = fs::set_permissions(&tmp, fs::Permissions::from_mode(0o600));
        }
        fs::rename(&tmp, &path).map_err(|e| CryptoError::KeyStoreError(e.to_string()))?;
        Ok(())
    }

    fn delete(&self, key_name: &str) -> Result<(), CryptoError> {
        let path = self.path_for(key_name)?;
        if path.exists() {
            fs::remove_file(&path).map_err(|e| CryptoError::KeyStoreError(e.to_string()))?;
        }
        Ok(())
    }
}

/// Windows DPAPI keystore (`CryptProtectData` / `CryptUnprotectData`), supporting both
/// `DpapiScope::CurrentUser` (desktop user profile) and `DpapiScope::LocalMachine` (SYSTEM service).
#[cfg(all(windows, feature = "dpapi"))]
pub struct DpapiKeyStore {
    base_dir: PathBuf,
    scope: DpapiScope,
}

#[cfg(all(windows, feature = "dpapi"))]
impl DpapiKeyStore {
    pub fn new(base_dir: impl AsRef<Path>, scope: DpapiScope) -> Result<Self, CryptoError> {
        let dir = base_dir.as_ref().to_path_buf();
        fs::create_dir_all(&dir).map_err(|e| CryptoError::KeyStoreError(e.to_string()))?;
        Ok(Self {
            base_dir: dir,
            scope,
        })
    }

    fn path_for(&self, key_name: &str) -> Result<PathBuf, CryptoError> {
        validate_key_name(key_name)?;
        Ok(self.base_dir.join(format!("{key_name}.dpapi")))
    }

    fn flags(&self) -> u32 {
        use windows::Win32::Security::Cryptography::{
            CRYPTPROTECT_LOCAL_MACHINE, CRYPTPROTECT_UI_FORBIDDEN,
        };
        match self.scope {
            DpapiScope::CurrentUser => CRYPTPROTECT_UI_FORBIDDEN,
            DpapiScope::LocalMachine => CRYPTPROTECT_UI_FORBIDDEN | CRYPTPROTECT_LOCAL_MACHINE,
        }
    }
}

#[cfg(all(windows, feature = "dpapi"))]
struct DpapiBlobGuard(*mut core::ffi::c_void, usize, bool);

#[cfg(all(windows, feature = "dpapi"))]
impl Drop for DpapiBlobGuard {
    fn drop(&mut self) {
        if !self.0.is_null() {
            unsafe {
                if self.2 && self.1 > 0 {
                    let slice = core::slice::from_raw_parts_mut(self.0.cast::<u8>(), self.1);
                    zeroize::Zeroize::zeroize(slice);
                }
                let _ = windows::Win32::Foundation::LocalFree(Some(
                    windows::Win32::Foundation::HLOCAL(self.0),
                ));
            }
        }
    }
}

#[cfg(all(windows, feature = "dpapi"))]
impl KeyStore for DpapiKeyStore {
    fn load(&self, key_name: &str) -> Result<Option<Zeroizing<Vec<u8>>>, CryptoError> {
        use windows::Win32::Security::Cryptography::{CRYPT_INTEGER_BLOB, CryptUnprotectData};

        let path = self.path_for(key_name)?;
        if !path.exists() {
            return Ok(None);
        }
        let mut cipher_bytes =
            fs::read(&path).map_err(|e| CryptoError::KeyStoreError(e.to_string()))?;
        let mut entropy_bytes = key_name.as_bytes().to_vec();

        let in_blob = CRYPT_INTEGER_BLOB {
            cbData: u32::try_from(cipher_bytes.len())
                .map_err(|_| CryptoError::KeyStoreError("blob too large".into()))?,
            pbData: cipher_bytes.as_mut_ptr(),
        };
        let entropy_blob = CRYPT_INTEGER_BLOB {
            cbData: u32::try_from(entropy_bytes.len())
                .map_err(|_| CryptoError::KeyStoreError("entropy too large".into()))?,
            pbData: entropy_bytes.as_mut_ptr(),
        };
        let mut out_blob = CRYPT_INTEGER_BLOB::default();

        unsafe {
            CryptUnprotectData(
                &in_blob,
                None,
                Some(&entropy_blob),
                None,
                None,
                self.flags(),
                &mut out_blob,
            )
        }
        .map_err(|e| CryptoError::KeyStoreError(format!("CryptUnprotectData failed: {e}")))?;

        let _guard = DpapiBlobGuard(out_blob.pbData.cast(), out_blob.cbData as usize, true);
        let out_slice = unsafe {
            core::slice::from_raw_parts(out_blob.pbData, out_blob.cbData as usize)
        };
        Ok(Some(Zeroizing::new(out_slice.to_vec())))
    }

    fn store(&self, key_name: &str, secret: &[u8]) -> Result<(), CryptoError> {
        use windows::Win32::Security::Cryptography::{CRYPT_INTEGER_BLOB, CryptProtectData};
        use windows::core::PCWSTR;

        let path = self.path_for(key_name)?;
        let mut plain_copy = Zeroizing::new(secret.to_vec());
        let mut entropy_bytes = key_name.as_bytes().to_vec();

        let in_blob = CRYPT_INTEGER_BLOB {
            cbData: u32::try_from(plain_copy.len())
                .map_err(|_| CryptoError::KeyStoreError("secret too large".into()))?,
            pbData: plain_copy.as_mut_ptr(),
        };
        let entropy_blob = CRYPT_INTEGER_BLOB {
            cbData: u32::try_from(entropy_bytes.len())
                .map_err(|_| CryptoError::KeyStoreError("entropy too large".into()))?,
            pbData: entropy_bytes.as_mut_ptr(),
        };
        let mut out_blob = CRYPT_INTEGER_BLOB::default();

        unsafe {
            CryptProtectData(
                &in_blob,
                PCWSTR::null(),
                Some(&entropy_blob),
                None,
                None,
                self.flags(),
                &mut out_blob,
            )
        }
        .map_err(|e| CryptoError::KeyStoreError(format!("CryptProtectData failed: {e}")))?;

        let _guard = DpapiBlobGuard(out_blob.pbData.cast(), out_blob.cbData as usize, false);
        let out_slice = unsafe {
            core::slice::from_raw_parts(out_blob.pbData, out_blob.cbData as usize)
        };

        let tmp = self.base_dir.join(format!("{key_name}.dpapi.tmp"));
        fs::write(&tmp, out_slice).map_err(|e| CryptoError::KeyStoreError(e.to_string()))?;
        fs::rename(&tmp, &path).map_err(|e| CryptoError::KeyStoreError(e.to_string()))?;
        Ok(())
    }

    fn delete(&self, key_name: &str) -> Result<(), CryptoError> {
        let path = self.path_for(key_name)?;
        if path.exists() {
            fs::remove_file(&path).map_err(|e| CryptoError::KeyStoreError(e.to_string()))?;
        }
        Ok(())
    }
}
