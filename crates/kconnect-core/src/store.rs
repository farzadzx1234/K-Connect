use std::collections::BTreeMap;
use std::fs;
use std::path::{Path, PathBuf};
use std::time::{SystemTime, UNIX_EPOCH};

use base64::{Engine as _, engine::general_purpose::URL_SAFE_NO_PAD};
use kconnect_crypto::KeyStore;
use kconnect_proto::{CipherSuite, DeviceId, InviteUri, ServerMode};
use serde::{Deserialize, Serialize};
use zeroize::Zeroizing;

use crate::error::CoreError;

fn now_unix_ms() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_millis() as u64)
        .unwrap_or(0)
}

fn atomic_write_json<T: Serialize>(path: &Path, value: &T) -> Result<(), CoreError> {
    if let Some(parent) = path.parent() {
        fs::create_dir_all(parent)?;
    }
    let json = serde_json::to_vec_pretty(value)?;
    let tmp = path.with_extension("json.tmp");
    fs::write(&tmp, &json)?;
    fs::rename(&tmp, path)?;
    Ok(())
}

/// Saved signaling/relay server profile (tokens are stored separately inside `KeyStore`, never in plaintext JSON).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ServerProfile {
    pub id: String,
    pub name: String,
    pub host: String,
    pub port: u16,
    pub spk_b64u: String,
    pub mode: ServerMode,
    pub has_token: bool,
    pub created_unix_ms: u64,
    pub last_rtt_ms: Option<u32>,
}

impl ServerProfile {
    /// Decode the 32-byte pinned SPK hash.
    pub fn spk_bytes(&self) -> Result<[u8; 32], CoreError> {
        let raw = URL_SAFE_NO_PAD
            .decode(self.spk_b64u.as_bytes())
            .map_err(|_| CoreError::Store("invalid base64url spk".into()))?;
        raw.try_into()
            .map_err(|_| CoreError::Store("spk must be 32 bytes".into()))
    }

    /// Reconstruct an `InviteUri` (optionally including a token from `KeyStore`).
    pub fn to_invite_uri(&self, token: Option<String>) -> Result<InviteUri, CoreError> {
        Ok(InviteUri {
            host: self.host.clone(),
            port: self.port,
            spk: self.spk_bytes()?,
            token,
            mode: self.mode,
            name: Some(self.name.clone()),
        })
    }
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
struct ServerStoreData {
    active_server_id: Option<String>,
    servers: Vec<ServerProfile>,
}

/// Persistent store for user-added relay/signaling servers.
///
/// Ships **EMPTY** by default — NO hardcoded default server is ever pre-populated.
pub struct ServerProfileStore {
    json_path: Option<PathBuf>,
    data: ServerStoreData,
}

impl ServerProfileStore {
    /// Load from disk (or initialize an empty store if missing).
    pub fn load(json_path: impl AsRef<Path>) -> Result<Self, CoreError> {
        let path = json_path.as_ref().to_path_buf();
        if !path.exists() {
            return Ok(Self {
                json_path: Some(path),
                data: ServerStoreData::default(),
            });
        }
        let bytes = fs::read(&path)?;
        let data: ServerStoreData = serde_json::from_slice(&bytes)?;
        Ok(Self {
            json_path: Some(path),
            data,
        })
    }

    /// Create an empty in-memory store (for tests or mobile callers managing persistence externally).
    #[must_use]
    pub fn in_memory() -> Self {
        Self {
            json_path: None,
            data: ServerStoreData::default(),
        }
    }

    fn persist(&self) -> Result<(), CoreError> {
        if let Some(path) = &self.json_path {
            atomic_write_json(path, &self.data)?;
        }
        Ok(())
    }

    fn token_key(id: &str) -> String {
        format!("srv_tok_{id}")
    }

    #[must_use]
    pub fn list(&self) -> &[ServerProfile] {
        &self.data.servers
    }

    #[must_use]
    pub fn active_id(&self) -> Option<&str> {
        self.data.active_server_id.as_deref()
    }

    #[must_use]
    pub fn active(&self) -> Option<&ServerProfile> {
        let id = self.data.active_server_id.as_deref()?;
        self.data.servers.iter().find(|s| s.id == id)
    }

    #[must_use]
    pub fn get(&self, id: &str) -> Option<&ServerProfile> {
        self.data.servers.iter().find(|s| s.id == id)
    }

    /// Add or update a server from a validated `kconnect://` invite URI.
    pub fn add_from_invite_uri(
        &mut self,
        raw_uri: &str,
        keystore: &dyn KeyStore,
    ) -> Result<ServerProfile, CoreError> {
        let parsed = InviteUri::parse(raw_uri)?;
        let label = parsed
            .name
            .unwrap_or_else(|| format!("{}:{}", parsed.host, parsed.port));
        self.add_manual(
            label,
            parsed.host,
            parsed.port,
            parsed.spk,
            parsed.mode,
            parsed.token.as_deref(),
            keystore,
        )
    }

    /// Add or update a server profile manually.
    #[allow(clippy::too_many_arguments)]
    pub fn add_manual(
        &mut self,
        name: String,
        host: String,
        port: u16,
        spk: [u8; 32],
        mode: ServerMode,
        token: Option<&str>,
        keystore: &dyn KeyStore,
    ) -> Result<ServerProfile, CoreError> {
        let trimmed_host = host.trim().to_string();
        if trimmed_host.is_empty() || port == 0 {
            return Err(CoreError::Store("invalid host or port".into()));
        }
        let spk_b64u = URL_SAFE_NO_PAD.encode(spk);
        let mut hasher = blake3::Hasher::new();
        hasher.update(trimmed_host.as_bytes());
        hasher.update(&port.to_be_bytes());
        hasher.update(&spk);
        let id = URL_SAFE_NO_PAD.encode(&hasher.finalize().as_bytes()[..12]);

        let clean_token = token.map(str::trim).filter(|t| !t.is_empty());
        if let Some(tok) = clean_token {
            keystore.store(&Self::token_key(&id), tok.as_bytes())?;
        } else {
            keystore.delete(&Self::token_key(&id))?;
        }

        let profile = ServerProfile {
            id: id.clone(),
            name: if name.trim().is_empty() {
                format!("{trimmed_host}:{port}")
            } else {
                name.trim().to_string()
            },
            host: trimmed_host,
            port,
            spk_b64u,
            mode,
            has_token: clean_token.is_some(),
            created_unix_ms: now_unix_ms(),
            last_rtt_ms: None,
        };

        if let Some(existing) = self.data.servers.iter_mut().find(|s| s.id == id) {
            *existing = profile.clone();
        } else {
            self.data.servers.push(profile.clone());
        }
        if self.data.active_server_id.is_none() {
            self.data.active_server_id = Some(id);
        }
        self.persist()?;
        Ok(profile)
    }

    pub fn load_token(
        &self,
        id: &str,
        keystore: &dyn KeyStore,
    ) -> Result<Option<Zeroizing<String>>, CoreError> {
        let Some(secret) = keystore.load(&Self::token_key(id))? else {
            return Ok(None);
        };
        let s = String::from_utf8(secret.to_vec())
            .map_err(|_| CoreError::Store("corrupt utf-8 token in keystore".into()))?;
        Ok(Some(Zeroizing::new(s)))
    }

    pub fn set_active(&mut self, id: &str) -> Result<(), CoreError> {
        if !self.data.servers.iter().any(|s| s.id == id) {
            return Err(CoreError::Store("unknown server id".into()));
        }
        self.data.active_server_id = Some(id.to_string());
        self.persist()
    }

    pub fn update_rtt(&mut self, id: &str, rtt_ms: u32) -> Result<(), CoreError> {
        let Some(srv) = self.data.servers.iter_mut().find(|s| s.id == id) else {
            return Err(CoreError::Store("unknown server id".into()));
        };
        srv.last_rtt_ms = Some(rtt_ms);
        self.persist()
    }

    pub fn remove(&mut self, id: &str, keystore: &dyn KeyStore) -> Result<bool, CoreError> {
        let before = self.data.servers.len();
        self.data.servers.retain(|s| s.id != id);
        let removed = self.data.servers.len() != before;
        if removed {
            let _ = keystore.delete(&Self::token_key(id));
            if self.data.active_server_id.as_deref() == Some(id) {
                self.data.active_server_id = self.data.servers.first().map(|s| s.id.clone());
            }
            self.persist()?;
        }
        Ok(removed)
    }
}

/// Saved peer contact with TOFU identity pin, tags, favorites, and optional Wake-on-LAN MAC.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AddressBookEntry {
    pub device_id: DeviceId,
    /// Full 32-byte `identity_fp` pinned via TOFU / explicit trust verification.
    pub identity_fp: Option<[u8; 32]>,
    pub label: String,
    pub tags: Vec<String>,
    pub favorite: bool,
    pub mac_address: Option<[u8; 6]>,
    pub notes: Option<String>,
    pub last_connected_unix_ms: Option<u64>,
}

/// Persistent Address Book, Favorites, Tags, and TOFU fingerprint store.
pub struct AddressBookStore {
    json_path: Option<PathBuf>,
    entries: BTreeMap<u32, AddressBookEntry>,
}

impl AddressBookStore {
    pub fn load(json_path: impl AsRef<Path>) -> Result<Self, CoreError> {
        let path = json_path.as_ref().to_path_buf();
        if !path.exists() {
            return Ok(Self {
                json_path: Some(path),
                entries: BTreeMap::new(),
            });
        }
        let bytes = fs::read(&path)?;
        let list: Vec<AddressBookEntry> = serde_json::from_slice(&bytes)?;
        let mut entries = BTreeMap::new();
        for item in list {
            entries.insert(item.device_id.raw(), item);
        }
        Ok(Self {
            json_path: Some(path),
            entries,
        })
    }

    #[must_use]
    pub fn in_memory() -> Self {
        Self {
            json_path: None,
            entries: BTreeMap::new(),
        }
    }

    fn persist(&self) -> Result<(), CoreError> {
        if let Some(path) = &self.json_path {
            let list: Vec<&AddressBookEntry> = self.entries.values().collect();
            atomic_write_json(path, &list)?;
        }
        Ok(())
    }

    #[must_use]
    pub fn list(&self) -> Vec<AddressBookEntry> {
        self.entries.values().cloned().collect()
    }

    #[must_use]
    pub fn get(&self, device_id: DeviceId) -> Option<&AddressBookEntry> {
        self.entries.get(&device_id.raw())
    }

    #[must_use]
    pub fn expected_fp(&self, device_id: DeviceId) -> Option<[u8; 32]> {
        self.entries.get(&device_id.raw()).and_then(|e| e.identity_fp)
    }

    pub fn upsert(&mut self, mut entry: AddressBookEntry) -> Result<(), CoreError> {
        entry.tags.sort();
        entry.tags.dedup();
        self.entries.insert(entry.device_id.raw(), entry);
        self.persist()
    }

    pub fn pin_identity_fp(
        &mut self,
        device_id: DeviceId,
        identity_fp: [u8; 32],
        default_label: Option<&str>,
    ) -> Result<(), CoreError> {
        if let Some(existing) = self.entries.get_mut(&device_id.raw()) {
            existing.identity_fp = Some(identity_fp);
            existing.last_connected_unix_ms = Some(now_unix_ms());
        } else {
            self.entries.insert(
                device_id.raw(),
                AddressBookEntry {
                    device_id,
                    identity_fp: Some(identity_fp),
                    label: default_label
                        .map(str::to_string)
                        .unwrap_or_else(|| device_id.formatted()),
                    tags: Vec::new(),
                    favorite: false,
                    mac_address: None,
                    notes: None,
                    last_connected_unix_ms: Some(now_unix_ms()),
                },
            );
        }
        self.persist()
    }

    pub fn delete(&mut self, device_id: DeviceId) -> Result<bool, CoreError> {
        let removed = self.entries.remove(&device_id.raw()).is_some();
        if removed {
            self.persist()?;
        }
        Ok(removed)
    }

    #[must_use]
    pub fn filter_by_tag(&self, tag: &str) -> Vec<AddressBookEntry> {
        self.entries
            .values()
            .filter(|e| e.tags.iter().any(|t| t.eq_ignore_ascii_case(tag)))
            .cloned()
            .collect()
    }

    #[must_use]
    pub fn favorites(&self) -> Vec<AddressBookEntry> {
        self.entries.values().filter(|e| e.favorite).cloned().collect()
    }
}

/// Current schema version for `AppSettings` (`settings.json`).
pub const SETTINGS_SCHEMA_VERSION: u32 = 2;

/// Selectable desktop UI layout template.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum UiTemplate {
    #[default]
    FloatingIsland,
    PorcelainStudio,
}

/// Selectable UI color theme.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum UiTheme {
    #[default]
    Dark,
    Light,
}

/// Selectable UI language & text direction.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum UiLanguage {
    #[default]
    Fa,
    En,
}

/// Application preferences persisted via JSON.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AppSettings {
    #[serde(default)]
    pub schema_version: u32,
    pub display_name: String,
    pub share_root_dir: Option<PathBuf>,
    pub recording_dir: Option<PathBuf>,
    pub allow_private_tunnel_targets: bool,
    pub target_fps: u8,
    pub max_bitrate_kbps: u32,
    pub unattended_enabled: bool,
    pub privacy_on_unattended: bool,
    pub lan_discovery_enabled: bool,
    #[serde(default)]
    pub default_full_drive_access: bool,
    pub preferred_ciphers: Vec<CipherSuite>,
    #[serde(default)]
    pub ui_template: UiTemplate,
    #[serde(default)]
    pub theme: UiTheme,
    #[serde(default)]
    pub language: UiLanguage,
}

impl Default for AppSettings {
    fn default() -> Self {
        Self {
            schema_version: SETTINGS_SCHEMA_VERSION,
            display_name: "K-Connect Desk".to_string(),
            share_root_dir: None,
            recording_dir: None,
            allow_private_tunnel_targets: false,
            target_fps: 60,
            max_bitrate_kbps: 16_000,
            unattended_enabled: false,
            privacy_on_unattended: false,
            lan_discovery_enabled: true,
            default_full_drive_access: false,
            preferred_ciphers: vec![CipherSuite::ChaCha20Poly1305, CipherSuite::Aes256Gcm],
            ui_template: UiTemplate::default(),
            theme: UiTheme::default(),
            language: UiLanguage::default(),
        }
    }
}

/// Persistent settings store.
pub struct SettingsStore {
    json_path: Option<PathBuf>,
    settings: AppSettings,
}

impl SettingsStore {
    pub fn load(json_path: impl AsRef<Path>) -> Result<Self, CoreError> {
        let path = json_path.as_ref().to_path_buf();
        if !path.exists() {
            return Ok(Self {
                json_path: Some(path),
                settings: AppSettings::default(),
            });
        }
        let bytes = fs::read(&path)?;
        let mut settings: AppSettings = serde_json::from_slice(&bytes)?;
        if settings.schema_version < SETTINGS_SCHEMA_VERSION {
            if settings.target_fps <= 30 {
                settings.target_fps = 60;
            }
            if settings.max_bitrate_kbps <= 6_000 {
                settings.max_bitrate_kbps = 16_000;
            }
            settings.schema_version = SETTINGS_SCHEMA_VERSION;
            atomic_write_json(&path, &settings)?;
        }
        Ok(Self {
            json_path: Some(path),
            settings,
        })
    }

    #[must_use]
    pub fn in_memory() -> Self {
        Self {
            json_path: None,
            settings: AppSettings::default(),
        }
    }

    #[must_use]
    pub fn get(&self) -> &AppSettings {
        &self.settings
    }

    pub fn update(&mut self, mut settings: AppSettings) -> Result<(), CoreError> {
        if settings.schema_version < SETTINGS_SCHEMA_VERSION {
            settings.schema_version = SETTINGS_SCHEMA_VERSION;
        }
        self.settings = settings;
        if let Some(path) = &self.json_path {
            atomic_write_json(path, &self.settings)?;
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn settings_v1_migrates_to_v2_once_and_preserves_explicit_v2_choices() {
        let base = std::env::temp_dir().join(format!("kconnect_settings_v2_test_{}", std::process::id()));
        let _ = fs::remove_dir_all(&base);
        fs::create_dir_all(&base).unwrap();
        let settings_path = base.join("settings.json");

        // 1. Legacy v1 settings (missing schema_version, stale 30 FPS / 6000 kbps)
        let legacy_v1 = r#"{
  "display_name": "Desk-Test",
  "share_root_dir": null,
  "recording_dir": null,
  "allow_private_tunnel_targets": false,
  "target_fps": 30,
  "max_bitrate_kbps": 6000,
  "unattended_enabled": false,
  "privacy_on_unattended": false,
  "lan_discovery_enabled": true,
  "preferred_ciphers": ["ChaCha20Poly1305", "Aes256Gcm"]
}"#;
        fs::write(&settings_path, legacy_v1).unwrap();

        let store = SettingsStore::load(&settings_path).expect("load v1");
        assert_eq!(store.get().schema_version, SETTINGS_SCHEMA_VERSION);
        assert_eq!(store.get().target_fps, 60);
        assert_eq!(store.get().max_bitrate_kbps, 16_000);
        assert!(!store.get().default_full_drive_access);
        assert_eq!(store.get().ui_template, UiTemplate::FloatingIsland);
        assert_eq!(store.get().theme, UiTheme::Dark);
        assert_eq!(store.get().language, UiLanguage::Fa);
        assert_eq!(store.get().display_name, "Desk-Test");

        // Persisted to disk with schema_version = 2
        let persisted_raw = fs::read_to_string(&settings_path).unwrap();
        let reparsed: AppSettings = serde_json::from_str(&persisted_raw).unwrap();
        assert_eq!(reparsed.schema_version, 2);
        assert_eq!(reparsed.target_fps, 60);
        assert_eq!(reparsed.max_bitrate_kbps, 16_000);

        // 2. Explicit user choices under schema_version >= 2 are preserved across reloads
        let mut store_mut = SettingsStore::load(&settings_path).unwrap();
        let mut custom = store_mut.get().clone();
        custom.target_fps = 30;
        custom.max_bitrate_kbps = 4_500;
        custom.default_full_drive_access = true;
        custom.ui_template = UiTemplate::PorcelainStudio;
        custom.theme = UiTheme::Light;
        custom.language = UiLanguage::En;
        store_mut.update(custom).unwrap();

        let reloaded = SettingsStore::load(&settings_path).unwrap();
        assert_eq!(reloaded.get().schema_version, 2);
        assert_eq!(reloaded.get().target_fps, 30);
        assert_eq!(reloaded.get().max_bitrate_kbps, 4_500);
        assert!(reloaded.get().default_full_drive_access);
        assert_eq!(reloaded.get().ui_template, UiTemplate::PorcelainStudio);
        assert_eq!(reloaded.get().theme, UiTheme::Light);
        assert_eq!(reloaded.get().language, UiLanguage::En);

        let serialized = serde_json::to_string(reloaded.get()).unwrap();
        assert!(serialized.contains("\"floating-island\"") || serialized.contains("\"porcelain-studio\""));
        assert!(serialized.contains("\"porcelain-studio\""));
        assert!(serialized.contains("\"light\""));
        assert!(serialized.contains("\"en\""));

        let _ = fs::remove_dir_all(&base);
    }
}
