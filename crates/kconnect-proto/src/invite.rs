use base64::{Engine as _, engine::general_purpose::URL_SAFE_NO_PAD};
use serde::{Deserialize, Serialize};
use url::Url;

use crate::error::ProtoError;

/// Default PQ-TLS signaling & relay port.
pub const DEFAULT_SERVER_PORT: u16 = 7443;

/// Hard maximum invite URI length in bytes.
pub const MAX_INVITE_URI_LEN: usize = 2048;

/// Server access policy encoded in an invite URI.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum ServerMode {
    Private,
    Open,
}

/// Parsed and validated `kconnect://` server invite URI & QR payload.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct InviteUri {
    pub host: String,
    pub port: u16,
    pub spk: [u8; 32],
    pub token: Option<String>,
    pub mode: ServerMode,
    pub name: Option<String>,
}

impl InviteUri {
    /// Parse and strictly validate a `kconnect://` invite URI.
    pub fn parse(raw: &str) -> Result<Self, ProtoError> {
        if raw.is_empty() || raw.len() > MAX_INVITE_URI_LEN {
            return Err(ProtoError::InvalidInviteUri("uri length out of bounds"));
        }
        let parsed = Url::parse(raw).map_err(|_| ProtoError::InvalidInviteUri("invalid url syntax"))?;
        if parsed.scheme() != "kconnect" {
            return Err(ProtoError::InvalidInviteUri("scheme must be kconnect"));
        }
        if !parsed.username().is_empty() || parsed.password().is_some() {
            return Err(ProtoError::InvalidInviteUri("userinfo not permitted"));
        }
        if parsed.fragment().is_some() {
            return Err(ProtoError::InvalidInviteUri("fragment not permitted"));
        }
        if parsed.path() != "" && parsed.path() != "/" {
            return Err(ProtoError::InvalidInviteUri("path not permitted"));
        }

        let host_raw = parsed
            .host_str()
            .ok_or(ProtoError::InvalidInviteUri("missing host"))?;
        if host_raw.is_empty() {
            return Err(ProtoError::InvalidInviteUri("empty host"));
        }
        let host = host_raw
            .strip_prefix('[')
            .and_then(|s| s.strip_suffix(']'))
            .unwrap_or(host_raw)
            .to_string();
        if host.is_empty() {
            return Err(ProtoError::InvalidInviteUri("empty host"));
        }

        let port = match parsed.port() {
            Some(0) => return Err(ProtoError::InvalidInviteUri("port 0 is forbidden")),
            Some(p) => p,
            None => DEFAULT_SERVER_PORT,
        };

        let mut spk_opt: Option<[u8; 32]> = None;
        let mut token_opt: Option<String> = None;
        let mut mode_opt: Option<ServerMode> = None;
        let mut name_opt: Option<String> = None;

        for (k, v) in parsed.query_pairs() {
            match k.as_ref() {
                "spk" => {
                    if spk_opt.is_some() {
                        return Err(ProtoError::InvalidInviteUri("duplicate spk parameter"));
                    }
                    let decoded = URL_SAFE_NO_PAD
                        .decode(v.as_bytes())
                        .map_err(|_| ProtoError::InvalidInviteUri("invalid base64url spk"))?;
                    let arr: [u8; 32] = decoded
                        .try_into()
                        .map_err(|_| ProtoError::InvalidInviteUri("spk must decode to 32 bytes"))?;
                    spk_opt = Some(arr);
                }
                "token" => {
                    let trimmed = v.trim();
                    if !trimmed.is_empty() {
                        if trimmed.len() > 256 {
                            return Err(ProtoError::InvalidInviteUri("token too long"));
                        }
                        token_opt = Some(trimmed.to_string());
                    }
                }
                "mode" => {
                    mode_opt = Some(match v.as_ref() {
                        "private" => ServerMode::Private,
                        "open" => ServerMode::Open,
                        _ => return Err(ProtoError::InvalidInviteUri("unknown mode")),
                    });
                }
                "name" => {
                    let trimmed = v.trim();
                    if !trimmed.is_empty() {
                        if trimmed.len() > 128 {
                            return Err(ProtoError::InvalidInviteUri("name too long"));
                        }
                        name_opt = Some(trimmed.to_string());
                    }
                }
                _ => {}
            }
        }

        let spk = spk_opt.ok_or(ProtoError::InvalidInviteUri("missing required spk"))?;
        let mode = match mode_opt {
            Some(m) => m,
            None => {
                if token_opt.is_some() {
                    ServerMode::Private
                } else {
                    ServerMode::Open
                }
            }
        };

        Ok(Self {
            host,
            port,
            spk,
            token: token_opt,
            mode,
            name: name_opt,
        })
    }

    /// Format as a canonical `kconnect://` invite URI, enforcing length <= 2048 bytes.
    pub fn to_uri_string(&self) -> Result<String, ProtoError> {
        if self.host.is_empty() {
            return Err(ProtoError::InvalidInviteUri("empty host"));
        }
        if self.port == 0 {
            return Err(ProtoError::InvalidInviteUri("port 0 is forbidden"));
        }
        let host_formatted = if self.host.contains(':') && !self.host.starts_with('[') {
            format!("[{}]", self.host)
        } else {
            self.host.clone()
        };
        let spk_b64 = URL_SAFE_NO_PAD.encode(self.spk);
        let mut url = Url::parse(&format!(
            "kconnect://{host_formatted}:{}",
            self.port
        ))
        .map_err(|_| ProtoError::InvalidInviteUri("invalid host for url"))?;

        {
            let mut pairs = url.query_pairs_mut();
            pairs.append_pair("spk", &spk_b64);
            if let Some(token) = &self.token
                && !token.is_empty()
            {
                pairs.append_pair("token", token);
            }
            pairs.append_pair(
                "mode",
                match self.mode {
                    ServerMode::Private => "private",
                    ServerMode::Open => "open",
                },
            );
            if let Some(name) = &self.name
                && !name.is_empty()
            {
                pairs.append_pair("name", name);
            }
        }

        let s = url.into();
        if String::len(&s) > MAX_INVITE_URI_LEN {
            return Err(ProtoError::InvalidInviteUri("formatted uri exceeds 2048 bytes"));
        }
        Ok(s)
    }
}
