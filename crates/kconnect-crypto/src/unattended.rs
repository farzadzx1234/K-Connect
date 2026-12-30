use std::collections::HashMap;
use std::net::IpAddr;
use std::time::{Duration, Instant};

use argon2::{Algorithm, Argon2, Params, Version};
use getrandom::SysRng;
use rand_core::{Rng as _, UnwrapErr};
use subtle::ConstantTimeEq as _;
use zeroize::{Zeroize, ZeroizeOnDrop, Zeroizing};

use crate::error::CryptoError;

/// Mandatory Argon2id memory cost: 64 MiB (65,536 KiB).
pub const ARGON2_M_COST_KIB: u32 = 65_536;

/// Mandatory Argon2id time cost: 3 passes.
pub const ARGON2_T_COST: u32 = 3;

/// Mandatory Argon2id parallelism: 1 lane.
pub const ARGON2_P_COST: u32 = 1;

/// Derived key length in bytes.
pub const UNATTENDED_KEY_LEN: usize = 32;

/// Random salt length in bytes.
pub const UNATTENDED_SALT_LEN: usize = 16;

/// Maximum tracked peer entries in `AuthRateLimiter` to bound memory under Sybil/floods.
const MAX_RATE_LIMIT_ENTRIES: usize = 4096;

/// Failure count threshold before exponential lockout engages.
const LOCKOUT_THRESHOLD: u32 = 5;

/// Base lockout duration (60 seconds).
const BASE_LOCKOUT_SECS: u64 = 60;

/// Maximum lockout duration (15 minutes = 900 seconds).
const MAX_LOCKOUT_SECS: u64 = 900;

fn argon2id_params() -> Result<Params, CryptoError> {
    Params::new(
        ARGON2_M_COST_KIB,
        ARGON2_T_COST,
        ARGON2_P_COST,
        Some(UNATTENDED_KEY_LEN),
    )
    .map_err(|_| CryptoError::Argon2Failure)
}

/// Derive the 32-byte Argon2id base key from `password` and 16-byte `salt`.
pub fn derive_argon2id_key(
    password: &str,
    salt: &[u8; UNATTENDED_SALT_LEN],
) -> Result<Zeroizing<[u8; UNATTENDED_KEY_LEN]>, CryptoError> {
    let params = argon2id_params()?;
    let argon2 = Argon2::new(Algorithm::Argon2id, Version::V0x13, params);
    let mut out = Zeroizing::new([0u8; UNATTENDED_KEY_LEN]);
    argon2
        .hash_password_into(password.as_bytes(), salt, out.as_mut())
        .map_err(|_| CryptoError::Argon2Failure)?;
    Ok(out)
}

/// Compute `BLAKE3::keyed_hash(&argon2id_derived_key, &(challenge || transcript_hash))`.
#[must_use]
pub fn compute_challenge_proof(
    derived_key: &[u8; UNATTENDED_KEY_LEN],
    challenge: &[u8; 32],
    transcript_hash: &[u8; 32],
) -> [u8; 32] {
    let mut hasher = blake3::Hasher::new_keyed(derived_key);
    hasher.update(challenge);
    hasher.update(transcript_hash);
    *hasher.finalize().as_bytes()
}

/// Client-side unattended challenge proof helper (never sends plaintext password on wire).
pub fn derive_unattended_proof(
    password: &str,
    salt: &[u8; UNATTENDED_SALT_LEN],
    challenge: &[u8; 32],
    transcript_hash: &[u8; 32],
) -> Result<[u8; 32], CryptoError> {
    let key = derive_argon2id_key(password, salt)?;
    Ok(compute_challenge_proof(&key, challenge, transcript_hash))
}

/// Host-side unattended access verifier storing `(salt, derived_key)` without plaintext password.
#[derive(Clone)]
pub struct UnattendedVerifier {
    salt: [u8; UNATTENDED_SALT_LEN],
    derived_key: Zeroizing<[u8; UNATTENDED_KEY_LEN]>,
}

impl Drop for UnattendedVerifier {
    fn drop(&mut self) {
        self.salt.zeroize();
        self.derived_key.zeroize();
    }
}

impl ZeroizeOnDrop for UnattendedVerifier {}

impl UnattendedVerifier {
    /// Create a new verifier from a user-chosen unattended password with a fresh 16-byte CSPRNG salt.
    pub fn from_password(password: &str) -> Result<Self, CryptoError> {
        let mut salt = [0u8; UNATTENDED_SALT_LEN];
        UnwrapErr(SysRng).fill_bytes(&mut salt);
        let derived_key = derive_argon2id_key(password, &salt)?;
        Ok(Self { salt, derived_key })
    }

    /// Reconstruct from persisted `(salt, derived_key)` loaded out of `KeyStore`.
    #[must_use]
    pub fn from_parts(salt: [u8; UNATTENDED_SALT_LEN], derived_key: [u8; UNATTENDED_KEY_LEN]) -> Self {
        Self {
            salt,
            derived_key: Zeroizing::new(derived_key),
        }
    }

    /// Serialize to 48 bytes `[salt(16) || derived_key(32)]` for `KeyStore` persistence.
    #[must_use]
    pub fn to_bytes(&self) -> Zeroizing<[u8; UNATTENDED_SALT_LEN + UNATTENDED_KEY_LEN]> {
        let mut out = Zeroizing::new([0u8; UNATTENDED_SALT_LEN + UNATTENDED_KEY_LEN]);
        out[..UNATTENDED_SALT_LEN].copy_from_slice(&self.salt);
        out[UNATTENDED_SALT_LEN..].copy_from_slice(self.derived_key.as_ref());
        out
    }

    /// Deserialize from 48 bytes `[salt(16) || derived_key(32)]`.
    pub fn from_bytes(bytes: &[u8]) -> Result<Self, CryptoError> {
        if bytes.len() != UNATTENDED_SALT_LEN + UNATTENDED_KEY_LEN {
            return Err(CryptoError::KeyStoreError(
                "invalid unattended verifier length".into(),
            ));
        }
        let mut salt = [0u8; UNATTENDED_SALT_LEN];
        let mut key = Zeroizing::new([0u8; UNATTENDED_KEY_LEN]);
        salt.copy_from_slice(&bytes[..UNATTENDED_SALT_LEN]);
        key.copy_from_slice(&bytes[UNATTENDED_SALT_LEN..]);
        Ok(Self {
            salt,
            derived_key: key,
        })
    }

    #[must_use]
    pub const fn salt(&self) -> [u8; UNATTENDED_SALT_LEN] {
        self.salt
    }

    /// Constant-time verification of peer's `unattended_proof`.
    #[must_use]
    pub fn verify_proof(
        &self,
        challenge: &[u8; 32],
        transcript_hash: &[u8; 32],
        proof: &[u8; 32],
    ) -> bool {
        let expected = compute_challenge_proof(&self.derived_key, challenge, transcript_hash);
        bool::from(expected.ct_eq(proof))
    }
}

#[derive(Debug, Clone)]
struct FailureRecord {
    failures: u32,
    locked_until: Option<Instant>,
    last_seen: Instant,
}

/// Bounded per-`identity_fp` AND per-`IpAddr` exponential lockout tracker for unattended auth.
///
/// After 5 failed attempts, enforces a 60s lockout that doubles per failure up to 15 minutes (900s).
#[derive(Debug, Default)]
pub struct AuthRateLimiter {
    by_fp: HashMap<[u8; 32], FailureRecord>,
    by_ip: HashMap<IpAddr, FailureRecord>,
}

impl AuthRateLimiter {
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// Check whether either `identity_fp` or `peer_ip` is currently locked out.
    /// Returns `Ok(())` if allowed, or `Err(remaining_lockout_duration)` if locked.
    pub fn check_allowed(
        &mut self,
        identity_fp: &[u8; 32],
        peer_ip: IpAddr,
        now: Instant,
    ) -> Result<(), Duration> {
        let fp_rem = remaining_lockout(self.by_fp.get(identity_fp), now);
        let ip_rem = remaining_lockout(self.by_ip.get(&peer_ip), now);
        match (fp_rem, ip_rem) {
            (Some(a), Some(b)) => Err(a.max(b)),
            (Some(a), None) | (None, Some(a)) => Err(a),
            (None, None) => Ok(()),
        }
    }

    /// Record a failed unattended auth attempt for both `identity_fp` and `peer_ip`.
    pub fn record_failure(&mut self, identity_fp: &[u8; 32], peer_ip: IpAddr, now: Instant) {
        evict_if_full(&mut self.by_fp, now);
        evict_if_full(&mut self.by_ip, now);
        bump_record(self.by_fp.entry(*identity_fp).or_insert(FailureRecord {
            failures: 0,
            locked_until: None,
            last_seen: now,
        }), now);
        bump_record(self.by_ip.entry(peer_ip).or_insert(FailureRecord {
            failures: 0,
            locked_until: None,
            last_seen: now,
        }), now);
    }

    /// Clear failure counters upon successful unattended auth.
    pub fn record_success(&mut self, identity_fp: &[u8; 32], peer_ip: IpAddr) {
        self.by_fp.remove(identity_fp);
        self.by_ip.remove(&peer_ip);
    }
}

fn remaining_lockout(rec: Option<&FailureRecord>, now: Instant) -> Option<Duration> {
    let rec = rec?;
    let until = rec.locked_until?;
    if now < until {
        Some(until.duration_since(now))
    } else {
        None
    }
}

fn bump_record(rec: &mut FailureRecord, now: Instant) {
    rec.failures = rec.failures.saturating_add(1);
    rec.last_seen = now;
    if rec.failures >= LOCKOUT_THRESHOLD {
        let shift = (rec.failures - LOCKOUT_THRESHOLD).min(10);
        let secs = BASE_LOCKOUT_SECS
            .saturating_mul(1u64 << shift)
            .min(MAX_LOCKOUT_SECS);
        rec.locked_until = Some(now + Duration::from_secs(secs));
    }
}

fn evict_if_full<K: Eq + core::hash::Hash + Clone>(
    map: &mut HashMap<K, FailureRecord>,
    now: Instant,
) {
    if map.len() < MAX_RATE_LIMIT_ENTRIES {
        return;
    }
    map.retain(|_, v| {
        v.locked_until.is_some_and(|u| u > now)
            || now.duration_since(v.last_seen) < Duration::from_secs(MAX_LOCKOUT_SECS)
    });
    if map.len() >= MAX_RATE_LIMIT_ENTRIES
        && let Some(oldest_key) = map
            .iter()
            .min_by_key(|(_, v)| v.last_seen)
            .map(|(k, _)| k.clone())
    {
        map.remove(&oldest_key);
    }
}
