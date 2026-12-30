use std::fs::{self, OpenOptions};
use std::io::Write;
use std::path::Path;

use base64::{Engine as _, engine::general_purpose::URL_SAFE_NO_PAD};
use getrandom::SysRng;
use rand_core::{TryRng as _, UnwrapErr};
use rcgen::{
    CertificateParams, DistinguishedName, DnType, ExtendedKeyUsagePurpose, IsCa, KeyPair,
    KeyUsagePurpose, PKCS_ECDSA_P256_SHA256,
};
use rustls_pki_types::pem::PemObject;
use rustls_pki_types::{CertificateDer, PrivateKeyDer};
use subtle::ConstantTimeEq;
use zeroize::Zeroizing;

use crate::error::ServerError;

const CERT_FILE_NAME: &str = "cert.pem";
const KEY_FILE_NAME: &str = "key.pem";
const TOKEN_HASH_FILE_NAME: &str = "token.hash";
const INVITE_TOKEN_FILE_NAME: &str = "invite.token";

/// Persisted server TLS identity (`cert.pem`, `key.pem`, and derived 32-byte SPKI BLAKE3 pin).
pub struct TlsIdentity {
    pub cert_der: CertificateDer<'static>,
    pub key_der: PrivateKeyDer<'static>,
    pub spk: [u8; 32],
}

/// Persisted access token material.
#[derive(Clone)]
pub struct AccessTokenStore {
    pub token_hash: [u8; 32],
}

/// Ensure `data_dir` exists with restricted directory permissions (`0700` on Unix).
pub fn ensure_data_dir(data_dir: &Path) -> Result<(), ServerError> {
    fs::create_dir_all(data_dir)?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(data_dir, fs::Permissions::from_mode(0o700))?;
    }
    Ok(())
}

/// Load or auto-generate & persist the self-signed X.509 certificate and private key.
pub fn load_or_generate_tls_identity(
    data_dir: &Path,
    extra_san_hosts: &[String],
) -> Result<TlsIdentity, ServerError> {
    ensure_data_dir(data_dir)?;
    let cert_path = data_dir.join(CERT_FILE_NAME);
    let key_path = data_dir.join(KEY_FILE_NAME);

    if cert_path.exists() && key_path.exists() {
        return load_tls_identity(data_dir);
    }

    if cert_path.exists() != key_path.exists() {
        return Err(ServerError::Cert(format!(
            "incomplete TLS material in '{}': both {} and {} must exist or both be absent",
            data_dir.display(),
            CERT_FILE_NAME,
            KEY_FILE_NAME
        )));
    }

    let mut sans = vec!["localhost".to_string(), "127.0.0.1".to_string()];
    for host in extra_san_hosts {
        let trimmed = host.trim();
        if !trimmed.is_empty() && !sans.iter().any(|s| s == trimmed) {
            sans.push(trimmed.to_string());
        }
    }

    let mut params = CertificateParams::new(sans)
        .map_err(|e| ServerError::Cert(format!("invalid certificate SAN params: {e}")))?;
    let mut dn = DistinguishedName::new();
    dn.push(DnType::CommonName, "K-Connect Server");
    params.distinguished_name = dn;
    params.is_ca = IsCa::NoCa;
    params.key_usages = vec![
        KeyUsagePurpose::DigitalSignature,
        KeyUsagePurpose::KeyEncipherment,
    ];
    params.extended_key_usages = vec![ExtendedKeyUsagePurpose::ServerAuth];

    let key_pair = KeyPair::generate_for(&PKCS_ECDSA_P256_SHA256)
        .map_err(|e| ServerError::Cert(format!("failed to generate TLS keypair: {e}")))?;
    let cert = params
        .self_signed(&key_pair)
        .map_err(|e| ServerError::Cert(format!("failed to self-sign TLS cert: {e}")))?;

    let cert_pem = cert.pem();
    let key_pem = Zeroizing::new(key_pair.serialize_pem());

    atomic_write_secret(&cert_path, cert_pem.as_bytes(), false)?;
    atomic_write_secret(&key_path, key_pem.as_bytes(), true)?;

    let cert_der = cert.der().clone();
    let key_der = PrivateKeyDer::from_pem_slice(key_pem.as_bytes())
        .map_err(|e| ServerError::Cert(format!("failed to parse generated key PEM: {e}")))?;
    let spk = compute_spk_pin(cert_der.as_ref())?;

    Ok(TlsIdentity {
        cert_der,
        key_der,
        spk,
    })
}

/// Load an existing TLS identity from `data_dir` without generating a new one.
pub fn load_tls_identity(data_dir: &Path) -> Result<TlsIdentity, ServerError> {
    let cert_path = data_dir.join(CERT_FILE_NAME);
    let key_path = data_dir.join(KEY_FILE_NAME);
    if !cert_path.exists() || !key_path.exists() {
        return Err(ServerError::Cert(format!(
            "missing TLS identity files in '{}' (run `kconnect-server serve` first)",
            data_dir.display()
        )));
    }

    let cert_pem = fs::read(&cert_path)?;
    let key_pem = Zeroizing::new(fs::read(&key_path)?);

    let cert_der = CertificateDer::from_pem_slice(&cert_pem)
        .map_err(|e| ServerError::Cert(format!("invalid cert.pem: {e}")))?;
    let key_der = PrivateKeyDer::from_pem_slice(&key_pem)
        .map_err(|e| ServerError::Cert(format!("invalid key.pem: {e}")))?;
    let spk = compute_spk_pin(cert_der.as_ref())?;

    Ok(TlsIdentity {
        cert_der,
        key_der,
        spk,
    })
}

/// Compute `BLAKE3(SPKI_DER)` for an X.509 DER certificate.
pub fn compute_spk_pin(cert_der: &[u8]) -> Result<[u8; 32], ServerError> {
    let spki_der = extract_spki_der(cert_der)?;
    Ok(*blake3::hash(spki_der).as_bytes())
}

struct DerTlv<'a> {
    tag: u8,
    tlv: &'a [u8],
    value: &'a [u8],
    rest: &'a [u8],
}

/// Extract the exact DER TLV slice of `subjectPublicKeyInfo` from a DER-encoded X.509 Certificate.
pub fn extract_spki_der(cert_der: &[u8]) -> Result<&[u8], ServerError> {
    let outer = read_der_tlv(cert_der)?;
    if outer.tag != 0x30 || !outer.rest.is_empty() {
        return Err(ServerError::Cert(
            "X.509 certificate outer structure must be a single DER SEQUENCE".into(),
        ));
    }

    let tbs = read_der_tlv(outer.value)?;
    if tbs.tag != 0x30 {
        return Err(ServerError::Cert(
            "X.509 tbsCertificate must be a DER SEQUENCE".into(),
        ));
    }

    let mut cursor = tbs.value;
    if !cursor.is_empty() && cursor[0] == 0xA0 {
        cursor = read_der_tlv(cursor)?.rest;
    }

    // Skip: serialNumber (INTEGER 0x02), signature (SEQUENCE 0x30),
    // issuer (SEQUENCE 0x30), validity (SEQUENCE 0x30), subject (SEQUENCE 0x30)
    let expected_tags = [0x02u8, 0x30, 0x30, 0x30, 0x30];
    for expected in expected_tags {
        let elem = read_der_tlv(cursor)?;
        if elem.tag != expected {
            return Err(ServerError::Cert(format!(
                "unexpected DER tag 0x{:02x} in tbsCertificate (expected 0x{expected:02x})",
                elem.tag
            )));
        }
        cursor = elem.rest;
    }

    let spki = read_der_tlv(cursor)?;
    if spki.tag != 0x30 {
        return Err(ServerError::Cert(
            "subjectPublicKeyInfo must be a DER SEQUENCE".into(),
        ));
    }
    Ok(spki.tlv)
}

fn read_der_tlv(input: &[u8]) -> Result<DerTlv<'_>, ServerError> {
    if input.len() < 2 {
        return Err(ServerError::Cert("truncated DER TLV".into()));
    }
    let tag = input[0];
    let len_byte = input[1];
    let (header_len, value_len) = if (len_byte & 0x80) == 0 {
        (2usize, usize::from(len_byte))
    } else {
        let num_octets = usize::from(len_byte & 0x7F);
        if num_octets == 0 || num_octets > 4 || input.len() < 2 + num_octets {
            return Err(ServerError::Cert("invalid DER length encoding".into()));
        }
        if input[2] == 0 {
            return Err(ServerError::Cert("non-canonical DER length".into()));
        }
        let mut len = 0usize;
        for &b in &input[2..2 + num_octets] {
            len = (len << 8) | usize::from(b);
        }
        if len < 128 {
            return Err(ServerError::Cert("non-canonical DER long form length".into()));
        }
        (2 + num_octets, len)
    };

    let total_len = header_len
        .checked_add(value_len)
        .ok_or_else(|| ServerError::Cert("DER length overflow".into()))?;
    if input.len() < total_len {
        return Err(ServerError::Cert("truncated DER value".into()));
    }

    Ok(DerTlv {
        tag,
        tlv: &input[..total_len],
        value: &input[header_len..total_len],
        rest: &input[total_len..],
    })
}

/// Domain-separated BLAKE3 hash for access tokens.
#[must_use]
pub fn hash_access_token(token: &str) -> [u8; 32] {
    let mut hasher = blake3::Hasher::new();
    hasher.update(b"kconnect-server-token-v1");
    hasher.update(token.as_bytes());
    *hasher.finalize().as_bytes()
}

/// Constant-time verification of an incoming access token against the persisted hash.
#[must_use]
pub fn verify_access_token(expected_hash: &[u8; 32], candidate: &str) -> bool {
    let candidate_hash = hash_access_token(candidate);
    bool::from(candidate_hash.ct_eq(expected_hash))
}

/// Ensure a persisted access token exists in `data_dir`, generating one on first boot.
pub fn load_or_generate_access_token(data_dir: &Path) -> Result<AccessTokenStore, ServerError> {
    ensure_data_dir(data_dir)?;
    let hash_path = data_dir.join(TOKEN_HASH_FILE_NAME);
    if hash_path.exists() {
        return load_access_token_hash(data_dir);
    }
    let _ = rotate_access_token(data_dir)?;
    load_access_token_hash(data_dir)
}

/// Load the persisted access token BLAKE3 hash from `data_dir`.
pub fn load_access_token_hash(data_dir: &Path) -> Result<AccessTokenStore, ServerError> {
    let hash_path = data_dir.join(TOKEN_HASH_FILE_NAME);
    let raw = fs::read_to_string(&hash_path).map_err(|e| {
        ServerError::Token(format!(
            "failed to read token hash '{}': {e}",
            hash_path.display()
        ))
    })?;
    let trimmed = raw.trim();
    let bytes = hex_decode_32(trimmed)?;
    Ok(AccessTokenStore { token_hash: bytes })
}

/// Load the persisted invite token plaintext (if stored in `data_dir/invite.token`).
pub fn load_invite_token(data_dir: &Path) -> Result<Option<Zeroizing<String>>, ServerError> {
    let path = data_dir.join(INVITE_TOKEN_FILE_NAME);
    if !path.exists() {
        return Ok(None);
    }
    let raw = Zeroizing::new(fs::read_to_string(&path)?);
    let trimmed = raw.trim().to_string();
    if trimmed.is_empty() {
        return Ok(None);
    }
    Ok(Some(Zeroizing::new(trimmed)))
}

/// Generate and atomically persist a fresh cryptographic access token (`0600` perms on Unix).
pub fn rotate_access_token(data_dir: &Path) -> Result<Zeroizing<String>, ServerError> {
    ensure_data_dir(data_dir)?;
    let mut entropy = Zeroizing::new([0u8; 24]);
    let mut rng = UnwrapErr(SysRng);
    rng.try_fill_bytes(entropy.as_mut())
        .map_err(|_| ServerError::Token("OS CSPRNG failure generating access token".into()))?;
    let token = Zeroizing::new(URL_SAFE_NO_PAD.encode(entropy.as_ref()));
    let hash = hash_access_token(&token);
    let hex = hex_encode(&hash);

    atomic_write_secret(
        &data_dir.join(TOKEN_HASH_FILE_NAME),
        format!("{hex}\n").as_bytes(),
        true,
    )?;
    atomic_write_secret(
        &data_dir.join(INVITE_TOKEN_FILE_NAME),
        format!("{}\n", token.as_str()).as_bytes(),
        true,
    )?;

    Ok(token)
}

fn atomic_write_secret(path: &Path, data: &[u8], _secret: bool) -> Result<(), ServerError> {
    let parent = path
        .parent()
        .ok_or_else(|| ServerError::Io(std::io::Error::other("missing parent directory")))?;
    let file_name = path
        .file_name()
        .and_then(|s| s.to_str())
        .ok_or_else(|| ServerError::Io(std::io::Error::other("invalid file name")))?;
    let tmp_path = parent.join(format!(".{file_name}.tmp.{}", std::process::id()));

    let mut opts = OpenOptions::new();
    opts.write(true).create(true).truncate(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.mode(if _secret { 0o600 } else { 0o644 });
    }

    let mut f = opts.open(&tmp_path)?;
    f.write_all(data)?;
    f.sync_all()?;
    drop(f);

    #[cfg(unix)]
    if _secret {
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(&tmp_path, fs::Permissions::from_mode(0o600))?;
    }

    fs::rename(&tmp_path, path)?;
    Ok(())
}

fn hex_encode(bytes: &[u8]) -> String {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut out = String::with_capacity(bytes.len() * 2);
    for &b in bytes {
        out.push(HEX[(b >> 4) as usize] as char);
        out.push(HEX[(b & 0x0F) as usize] as char);
    }
    out
}

fn hex_decode_32(s: &str) -> Result<[u8; 32], ServerError> {
    if s.len() != 64 {
        return Err(ServerError::Token("invalid token hash length".into()));
    }
    let mut out = [0u8; 32];
    let bytes = s.as_bytes();
    for i in 0..32 {
        let hi = hex_nibble(bytes[i * 2])?;
        let lo = hex_nibble(bytes[i * 2 + 1])?;
        out[i] = (hi << 4) | lo;
    }
    Ok(out)
}

fn hex_nibble(b: u8) -> Result<u8, ServerError> {
    match b {
        b'0'..=b'9' => Ok(b - b'0'),
        b'a'..=b'f' => Ok(b - b'a' + 10),
        b'A'..=b'F' => Ok(b - b'A' + 10),
        _ => Err(ServerError::Token("invalid hex character in token hash".into())),
    }
}
