use std::env;
use std::fs;
use std::path::{Path, PathBuf};
use std::str::FromStr;
use std::time::Duration;

use kconnect_proto::ServerMode;
use serde::{Deserialize, Serialize};

use crate::error::ServerError;

/// Server access policy.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum AccessMode {
    #[default]
    Private,
    Open,
}

impl AccessMode {
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Private => "private",
            Self::Open => "open",
        }
    }

    #[must_use]
    pub const fn to_proto_mode(self) -> ServerMode {
        match self {
            Self::Private => ServerMode::Private,
            Self::Open => ServerMode::Open,
        }
    }
}

impl FromStr for AccessMode {
    type Err = ServerError;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        match s.trim().to_ascii_lowercase().as_str() {
            "private" => Ok(Self::Private),
            "open" => Ok(Self::Open),
            other => Err(ServerError::Config(format!(
                "invalid access_mode '{other}', expected 'private' or 'open'"
            ))),
        }
    }
}

/// Default data directory path.
#[must_use]
pub fn default_data_dir() -> PathBuf {
    #[cfg(unix)]
    {
        PathBuf::from("/var/lib/kconnect")
    }
    #[cfg(not(unix))]
    {
        PathBuf::from("kconnect-data")
    }
}

/// Default config file path checked when `--config` is not passed.
#[must_use]
pub fn default_config_path() -> PathBuf {
    #[cfg(unix)]
    {
        PathBuf::from("/etc/kconnect/server.toml")
    }
    #[cfg(not(unix))]
    {
        PathBuf::from("server.toml")
    }
}

/// Runtime configuration for `kconnect-server`.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(default)]
pub struct ServerConfig {
    pub listen_addr: String,
    pub udp_stun_addr: String,
    pub health_addr: Option<String>,
    pub data_dir: PathBuf,
    pub access_mode: AccessMode,
    pub server_name: Option<String>,
    pub public_host: Option<String>,
    pub tls_san_hosts: Vec<String>,
    pub max_conns_per_ip: usize,
    pub rate_limit_burst: u32,
    pub rate_limit_per_sec: f64,
    pub stun_rate_burst: u32,
    pub stun_rate_per_sec: f64,
    pub auth_fail_threshold: u32,
    pub auth_lockout_base_secs: u64,
    pub auth_lockout_max_secs: u64,
    pub pre_auth_timeout_secs: u64,
    pub idle_timeout_secs: u64,
    pub pending_connect_ttl_secs: u64,
    pub relay_queue_cap_bytes: usize,
    pub register_clock_skew_ms: u64,
}

impl Default for ServerConfig {
    fn default() -> Self {
        Self {
            listen_addr: "0.0.0.0:7443".to_string(),
            udp_stun_addr: "0.0.0.0:3478".to_string(),
            health_addr: Some("127.0.0.1:7445".to_string()),
            data_dir: default_data_dir(),
            access_mode: AccessMode::Private,
            server_name: None,
            public_host: None,
            tls_san_hosts: Vec::new(),
            max_conns_per_ip: 8,
            rate_limit_burst: 24,
            rate_limit_per_sec: 6.0,
            stun_rate_burst: 30,
            stun_rate_per_sec: 10.0,
            auth_fail_threshold: 3,
            auth_lockout_base_secs: 15,
            auth_lockout_max_secs: 900,
            pre_auth_timeout_secs: 10,
            idle_timeout_secs: 90,
            pending_connect_ttl_secs: 60,
            relay_queue_cap_bytes: 16 * 1024 * 1024,
            register_clock_skew_ms: 300_000,
        }
    }
}

impl ServerConfig {
    /// Load configuration from an optional TOML file (or the default config path if present),
    /// then apply `KCONNECT_*` environment variable overrides.
    pub fn load(config_path: Option<&Path>) -> Result<Self, ServerError> {
        let mut cfg = match config_path {
            Some(path) => {
                let raw = fs::read_to_string(path).map_err(|e| {
                    ServerError::Config(format!("failed to read config '{}': {e}", path.display()))
                })?;
                toml::from_str::<Self>(&raw).map_err(|e| {
                    ServerError::Config(format!("invalid TOML in '{}': {e}", path.display()))
                })?
            }
            None => {
                let default_path = default_config_path();
                if default_path.exists() {
                    let raw = fs::read_to_string(&default_path).map_err(|e| {
                        ServerError::Config(format!(
                            "failed to read config '{}': {e}",
                            default_path.display()
                        ))
                    })?;
                    toml::from_str::<Self>(&raw).map_err(|e| {
                        ServerError::Config(format!(
                            "invalid TOML in '{}': {e}",
                            default_path.display()
                        ))
                    })?
                } else {
                    Self::default()
                }
            }
        };

        cfg.apply_env_overrides()?;
        cfg.validate()?;
        Ok(cfg)
    }

    pub fn apply_env_overrides(&mut self) -> Result<(), ServerError> {
        if let Ok(v) = env::var("KCONNECT_LISTEN_ADDR")
            && !v.trim().is_empty()
        {
            self.listen_addr = v.trim().to_string();
        }
        if let Ok(v) = env::var("KCONNECT_UDP_STUN_ADDR")
            && !v.trim().is_empty()
        {
            self.udp_stun_addr = v.trim().to_string();
        }
        if let Ok(v) = env::var("KCONNECT_HEALTH_ADDR") {
            let t = v.trim();
            if t.is_empty() || t.eq_ignore_ascii_case("none") || t.eq_ignore_ascii_case("off") {
                self.health_addr = None;
            } else {
                self.health_addr = Some(t.to_string());
            }
        }
        if let Ok(v) = env::var("KCONNECT_DATA_DIR")
            && !v.trim().is_empty()
        {
            self.data_dir = PathBuf::from(v.trim());
        }
        if let Ok(v) = env::var("KCONNECT_ACCESS_MODE")
            && !v.trim().is_empty()
        {
            self.access_mode = AccessMode::from_str(&v)?;
        }
        if let Ok(v) = env::var("KCONNECT_SERVER_NAME") {
            let t = v.trim();
            self.server_name = if t.is_empty() {
                None
            } else {
                Some(t.to_string())
            };
        }
        if let Ok(v) = env::var("KCONNECT_PUBLIC_HOST") {
            let t = v.trim();
            self.public_host = if t.is_empty() {
                None
            } else {
                Some(t.to_string())
            };
        }
        if let Ok(v) = env::var("KCONNECT_TLS_SAN_HOSTS") {
            let hosts: Vec<String> = v
                .split(',')
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .map(str::to_string)
                .collect();
            if !hosts.is_empty() {
                self.tls_san_hosts = hosts;
            }
        }
        if let Ok(v) = env::var("KCONNECT_MAX_CONNS_PER_IP")
            && !v.trim().is_empty()
        {
            self.max_conns_per_ip = v
                .trim()
                .parse()
                .map_err(|_| ServerError::Config("invalid KCONNECT_MAX_CONNS_PER_IP".into()))?;
        }
        if let Ok(v) = env::var("KCONNECT_PRE_AUTH_TIMEOUT_SECS")
            && !v.trim().is_empty()
        {
            self.pre_auth_timeout_secs = v.trim().parse().map_err(|_| {
                ServerError::Config("invalid KCONNECT_PRE_AUTH_TIMEOUT_SECS".into())
            })?;
        }
        if let Ok(v) = env::var("KCONNECT_IDLE_TIMEOUT_SECS")
            && !v.trim().is_empty()
        {
            self.idle_timeout_secs = v
                .trim()
                .parse()
                .map_err(|_| ServerError::Config("invalid KCONNECT_IDLE_TIMEOUT_SECS".into()))?;
        }
        Ok(())
    }

    pub fn validate(&self) -> Result<(), ServerError> {
        if self.max_conns_per_ip == 0 {
            return Err(ServerError::Config("max_conns_per_ip must be >= 1".into()));
        }
        if self.rate_limit_burst == 0 || self.rate_limit_per_sec <= 0.0 {
            return Err(ServerError::Config(
                "rate_limit_burst and rate_limit_per_sec must be > 0".into(),
            ));
        }
        if self.stun_rate_burst == 0 || self.stun_rate_per_sec <= 0.0 {
            return Err(ServerError::Config(
                "stun_rate_burst and stun_rate_per_sec must be > 0".into(),
            ));
        }
        if self.pre_auth_timeout_secs == 0 || self.idle_timeout_secs == 0 {
            return Err(ServerError::Config(
                "pre_auth_timeout_secs and idle_timeout_secs must be >= 1".into(),
            ));
        }
        if self.pending_connect_ttl_secs == 0 {
            return Err(ServerError::Config(
                "pending_connect_ttl_secs must be >= 1".into(),
            ));
        }
        if self.relay_queue_cap_bytes < 64 * 1024 {
            return Err(ServerError::Config(
                "relay_queue_cap_bytes must be >= 65536".into(),
            ));
        }
        Ok(())
    }

    #[must_use]
    pub const fn pre_auth_timeout(&self) -> Duration {
        Duration::from_secs(self.pre_auth_timeout_secs)
    }

    #[must_use]
    pub const fn idle_timeout(&self) -> Duration {
        Duration::from_secs(self.idle_timeout_secs)
    }

    #[must_use]
    pub const fn pending_connect_ttl(&self) -> Duration {
        Duration::from_secs(self.pending_connect_ttl_secs)
    }
}
