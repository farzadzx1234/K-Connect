use core::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use serde::{Deserialize, Deserializer, Serialize, Serializer};

use crate::codec::{BinReader, BinWriter, MAX_PROTOCOL_STRING_BYTES};
use crate::error::ProtoError;
use crate::types::DeviceId;

mod serde_u8_64 {
    use super::*;

    pub fn serialize<S: Serializer>(val: &[u8; 64], s: S) -> Result<S::Ok, S::Error> {
        val.as_slice().serialize(s)
    }

    pub fn deserialize<'de, D: Deserializer<'de>>(d: D) -> Result<[u8; 64], D::Error> {
        let vec = Vec::<u8>::deserialize(d)?;
        vec.try_into()
            .map_err(|_| serde::de::Error::custom("expected 64-byte signature"))
    }
}

/// Maximum ML-DSA-65 public key size (1952 bytes).
pub const MAX_MLDSA65_PK_BYTES: usize = 2048;

/// Maximum ML-DSA-65 signature size (3309 bytes).
pub const MAX_MLDSA65_SIG_BYTES: usize = 4096;

/// Maximum reflexive ICE/STUN candidate strings per message.
pub const MAX_REFLEXIVE_CANDIDATES: usize = 32;

/// Capability flag advertising support for signed Ed25519 connection takeover (`TakeoverChallenge`/`TakeoverResponse`).
pub const CAP_AUTH_TAKEOVER: u32 = 1 << 7;

/// Layer-1 signaling messages exchanged between `kconnect-core` and `kconnect-server`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum ServerSignalingMsg {
    Register {
        protocol_version: u16,
        access_token: String,
        device_id: DeviceId,
        ed25519_pk: [u8; 32],
        mldsa65_pk: Vec<u8>,
        timestamp_ms: u64,
        #[serde(with = "serde_u8_64")]
        reg_sig_ed25519: [u8; 64],
        reg_sig_mldsa65: Vec<u8>,
        capability_flags: u32,
    },
    RegisterAck {
        accepted: bool,
        reason: Option<String>,
        server_time_unix_ms: u64,
        observed_tcp_addr: String,
        udp_stun_port: u16,
    },
    Ping {
        timestamp_ms: u64,
    },
    Pong {
        timestamp_ms: u64,
        server_time_unix_ms: u64,
    },
    ConnectRequest {
        target_device_id: DeviceId,
        session_id: [u8; 16],
        reflexive_candidates: Vec<String>,
    },
    IncomingConnect {
        from_device_id: DeviceId,
        session_id: [u8; 16],
        reflexive_candidates: Vec<String>,
        force_relay: bool,
    },
    ConnectAccept {
        session_id: [u8; 16],
        reflexive_candidates: Vec<String>,
        relay_ready: bool,
    },
    ConnectReject {
        session_id: [u8; 16],
        reason: String,
    },
    PeerOffline {
        target_device_id: DeviceId,
    },
    TakeoverChallenge {
        nonce: [u8; 32],
        server_time_unix_ms: u64,
    },
    TakeoverResponse {
        nonce: [u8; 32],
        #[serde(with = "serde_u8_64")]
        sig_ed25519: [u8; 64],
    },
}

impl ServerSignalingMsg {
    pub fn encode(&self) -> Result<Vec<u8>, ProtoError> {
        let mut w = BinWriter::with_capacity(128);
        match self {
            Self::Register {
                protocol_version,
                access_token,
                device_id,
                ed25519_pk,
                mldsa65_pk,
                timestamp_ms,
                reg_sig_ed25519,
                reg_sig_mldsa65,
                capability_flags,
            } => {
                w.write_u8(1);
                w.write_u16(*protocol_version);
                w.write_str(access_token)?;
                w.write_u32(device_id.raw());
                w.write_fixed(ed25519_pk);
                w.write_bytes(mldsa65_pk)?;
                w.write_u64(*timestamp_ms);
                w.write_fixed(reg_sig_ed25519);
                w.write_bytes(reg_sig_mldsa65)?;
                w.write_u32(*capability_flags);
            }
            Self::RegisterAck {
                accepted,
                reason,
                server_time_unix_ms,
                observed_tcp_addr,
                udp_stun_port,
            } => {
                w.write_u8(2);
                w.write_bool(*accepted);
                w.write_opt_str(reason.as_deref())?;
                w.write_u64(*server_time_unix_ms);
                w.write_str(observed_tcp_addr)?;
                w.write_u16(*udp_stun_port);
            }
            Self::Ping { timestamp_ms } => {
                w.write_u8(3);
                w.write_u64(*timestamp_ms);
            }
            Self::Pong {
                timestamp_ms,
                server_time_unix_ms,
            } => {
                w.write_u8(4);
                w.write_u64(*timestamp_ms);
                w.write_u64(*server_time_unix_ms);
            }
            Self::ConnectRequest {
                target_device_id,
                session_id,
                reflexive_candidates,
            } => {
                w.write_u8(5);
                w.write_u32(target_device_id.raw());
                w.write_fixed(session_id);
                write_candidates(&mut w, reflexive_candidates)?;
            }
            Self::IncomingConnect {
                from_device_id,
                session_id,
                reflexive_candidates,
                force_relay,
            } => {
                w.write_u8(6);
                w.write_u32(from_device_id.raw());
                w.write_fixed(session_id);
                write_candidates(&mut w, reflexive_candidates)?;
                w.write_bool(*force_relay);
            }
            Self::ConnectAccept {
                session_id,
                reflexive_candidates,
                relay_ready,
            } => {
                w.write_u8(7);
                w.write_fixed(session_id);
                write_candidates(&mut w, reflexive_candidates)?;
                w.write_bool(*relay_ready);
            }
            Self::ConnectReject { session_id, reason } => {
                w.write_u8(8);
                w.write_fixed(session_id);
                w.write_str(reason)?;
            }
            Self::PeerOffline { target_device_id } => {
                w.write_u8(9);
                w.write_u32(target_device_id.raw());
            }
            Self::TakeoverChallenge {
                nonce,
                server_time_unix_ms,
            } => {
                w.write_u8(10);
                w.write_fixed(nonce);
                w.write_u64(*server_time_unix_ms);
            }
            Self::TakeoverResponse { nonce, sig_ed25519 } => {
                w.write_u8(11);
                w.write_fixed(nonce);
                w.write_fixed(sig_ed25519);
            }
        }
        Ok(w.into_vec())
    }

    pub fn decode(bytes: &[u8]) -> Result<Self, ProtoError> {
        let mut r = BinReader::new(bytes);
        let tag = r.read_u8()?;
        let msg = match tag {
            1 => {
                let protocol_version = r.read_u16()?;
                let access_token = r.read_str(1024)?;
                let device_id = DeviceId::new(r.read_u32()?)?;
                let ed25519_pk = r.read_array::<32>()?;
                let mldsa65_pk = r.read_bytes(MAX_MLDSA65_PK_BYTES)?;
                let timestamp_ms = r.read_u64()?;
                let reg_sig_ed25519 = r.read_array::<64>()?;
                let reg_sig_mldsa65 = r.read_bytes(MAX_MLDSA65_SIG_BYTES)?;
                let capability_flags = r.read_u32()?;
                Self::Register {
                    protocol_version,
                    access_token,
                    device_id,
                    ed25519_pk,
                    mldsa65_pk,
                    timestamp_ms,
                    reg_sig_ed25519,
                    reg_sig_mldsa65,
                    capability_flags,
                }
            }
            2 => {
                let accepted = r.read_bool()?;
                let reason = r.read_opt_str(MAX_PROTOCOL_STRING_BYTES)?;
                let server_time_unix_ms = r.read_u64()?;
                let observed_tcp_addr = r.read_str(256)?;
                let udp_stun_port = r.read_u16()?;
                Self::RegisterAck {
                    accepted,
                    reason,
                    server_time_unix_ms,
                    observed_tcp_addr,
                    udp_stun_port,
                }
            }
            3 => Self::Ping {
                timestamp_ms: r.read_u64()?,
            },
            4 => Self::Pong {
                timestamp_ms: r.read_u64()?,
                server_time_unix_ms: r.read_u64()?,
            },
            5 => {
                let target_device_id = DeviceId::new(r.read_u32()?)?;
                let session_id = r.read_array::<16>()?;
                let reflexive_candidates = read_candidates(&mut r)?;
                Self::ConnectRequest {
                    target_device_id,
                    session_id,
                    reflexive_candidates,
                }
            }
            6 => {
                let from_device_id = DeviceId::new(r.read_u32()?)?;
                let session_id = r.read_array::<16>()?;
                let reflexive_candidates = read_candidates(&mut r)?;
                let force_relay = r.read_bool()?;
                Self::IncomingConnect {
                    from_device_id,
                    session_id,
                    reflexive_candidates,
                    force_relay,
                }
            }
            7 => {
                let session_id = r.read_array::<16>()?;
                let reflexive_candidates = read_candidates(&mut r)?;
                let relay_ready = r.read_bool()?;
                Self::ConnectAccept {
                    session_id,
                    reflexive_candidates,
                    relay_ready,
                }
            }
            8 => {
                let session_id = r.read_array::<16>()?;
                let reason = r.read_str(MAX_PROTOCOL_STRING_BYTES)?;
                Self::ConnectReject { session_id, reason }
            }
            9 => {
                let target_device_id = DeviceId::new(r.read_u32()?)?;
                Self::PeerOffline { target_device_id }
            }
            10 => {
                let nonce = r.read_array::<32>()?;
                let server_time_unix_ms = r.read_u64()?;
                Self::TakeoverChallenge {
                    nonce,
                    server_time_unix_ms,
                }
            }
            11 => {
                let nonce = r.read_array::<32>()?;
                let sig_ed25519 = r.read_array::<64>()?;
                Self::TakeoverResponse { nonce, sig_ed25519 }
            }
            _ => return Err(ProtoError::MalformedPayload("unknown signaling tag")),
        };
        r.finish()?;
        Ok(msg)
    }
}

fn write_candidates(w: &mut BinWriter, candidates: &[String]) -> Result<(), ProtoError> {
    if candidates.len() > MAX_REFLEXIVE_CANDIDATES {
        return Err(ProtoError::MalformedPayload("too many candidates"));
    }
    w.write_u32(candidates.len() as u32);
    for c in candidates {
        w.write_str(c)?;
    }
    Ok(())
}

fn read_candidates(r: &mut BinReader<'_>) -> Result<Vec<String>, ProtoError> {
    let count = r.read_count(MAX_REFLEXIVE_CANDIDATES)?;
    let mut out = Vec::with_capacity(count);
    for _ in 0..count {
        out.push(r.read_str(256)?);
    }
    Ok(out)
}

/// Canonical signing payload for `Register` proof-of-possession.
#[must_use]
pub fn register_signing_payload(
    server_spk: &[u8; 32],
    device_id: DeviceId,
    timestamp_ms: u64,
) -> Vec<u8> {
    let mut out = Vec::with_capacity(15 + 32 + 4 + 8);
    out.extend_from_slice(b"kconnect-reg-v1");
    out.extend_from_slice(server_spk);
    out.extend_from_slice(&device_id.raw().to_be_bytes());
    out.extend_from_slice(&timestamp_ms.to_be_bytes());
    out
}

/// Canonical signing payload for `TakeoverResponse` proof-of-possession.
#[must_use]
pub fn takeover_signing_payload(
    server_spk: &[u8; 32],
    device_id: DeviceId,
    nonce: &[u8; 32],
) -> Vec<u8> {
    let mut out = Vec::with_capacity(20 + 32 + 4 + 32);
    out.extend_from_slice(b"kconnect-takeover-v1");
    out.extend_from_slice(server_spk);
    out.extend_from_slice(&device_id.raw().to_be_bytes());
    out.extend_from_slice(nonce);
    out
}

/// Stateless UDP STUN-lite probe request (`b"KCP1"`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct UdpProbeReq {
    pub magic: [u8; 4],
    pub nonce: [u8; 16],
    pub client_device_id: [u8; 16],
}

impl UdpProbeReq {
    pub const MAGIC: [u8; 4] = *b"KCP1";
    pub const WIRE_LEN: usize = 36;

    #[must_use]
    pub fn new(nonce: [u8; 16], client_device_id: [u8; 16]) -> Self {
        Self {
            magic: Self::MAGIC,
            nonce,
            client_device_id,
        }
    }

    #[must_use]
    pub fn encode(&self) -> [u8; Self::WIRE_LEN] {
        let mut out = [0u8; Self::WIRE_LEN];
        out[0..4].copy_from_slice(&self.magic);
        out[4..20].copy_from_slice(&self.nonce);
        out[20..36].copy_from_slice(&self.client_device_id);
        out
    }

    pub fn decode(bytes: &[u8]) -> Result<Self, ProtoError> {
        if bytes.len() != Self::WIRE_LEN {
            return Err(ProtoError::MalformedPayload("invalid UdpProbeReq length"));
        }
        if bytes[0..4] != Self::MAGIC {
            return Err(ProtoError::InvalidMagic);
        }
        let mut nonce = [0u8; 16];
        nonce.copy_from_slice(&bytes[4..20]);
        let mut client_device_id = [0u8; 16];
        client_device_id.copy_from_slice(&bytes[20..36]);
        Ok(Self {
            magic: Self::MAGIC,
            nonce,
            client_device_id,
        })
    }
}

/// Stateless UDP STUN-lite probe response (`b"KCR1"`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct UdpProbeResp {
    pub magic: [u8; 4],
    pub nonce: [u8; 16],
    pub reflexive_addr: SocketAddr,
}

impl UdpProbeResp {
    pub const MAGIC: [u8; 4] = *b"KCR1";

    #[must_use]
    pub fn new(nonce: [u8; 16], reflexive_addr: SocketAddr) -> Self {
        Self {
            magic: Self::MAGIC,
            nonce,
            reflexive_addr,
        }
    }

    #[must_use]
    pub fn encode(&self) -> Vec<u8> {
        let mut w = BinWriter::with_capacity(39);
        w.write_fixed(&self.magic);
        w.write_fixed(&self.nonce);
        match self.reflexive_addr {
            SocketAddr::V4(v4) => {
                w.write_u8(4);
                w.write_fixed(&v4.ip().octets());
                w.write_u16(v4.port());
            }
            SocketAddr::V6(v6) => {
                w.write_u8(6);
                w.write_fixed(&v6.ip().octets());
                w.write_u16(v6.port());
            }
        }
        w.into_vec()
    }

    pub fn decode(bytes: &[u8]) -> Result<Self, ProtoError> {
        let mut r = BinReader::new(bytes);
        let magic = r.read_array::<4>()?;
        if magic != Self::MAGIC {
            return Err(ProtoError::InvalidMagic);
        }
        let nonce = r.read_array::<16>()?;
        let family = r.read_u8()?;
        let ip = match family {
            4 => IpAddr::V4(Ipv4Addr::from(r.read_array::<4>()?)),
            6 => IpAddr::V6(Ipv6Addr::from(r.read_array::<16>()?)),
            _ => return Err(ProtoError::MalformedPayload("invalid IP family tag")),
        };
        let port = r.read_u16()?;
        r.finish()?;
        Ok(Self {
            magic,
            nonce,
            reflexive_addr: SocketAddr::new(ip, port),
        })
    }
}

/// Signed UDP LAN discovery beacon (default port 7444).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct LanDiscoveryBeacon {
    pub protocol_version: u16,
    pub device_id: DeviceId,
    pub display_name: String,
    pub listen_port: u16,
    pub capability_flags: u32,
    pub timestamp_ms: u64,
    pub ed25519_pk: [u8; 32],
    pub mldsa65_pk: Vec<u8>,
    #[serde(with = "serde_u8_64")]
    pub sig_ed25519: [u8; 64],
    pub sig_mldsa65: Vec<u8>,
}

impl LanDiscoveryBeacon {
    /// Canonical unsigned body bytes prefixed with `"kconnect-lan-v1"` for dual signing/verification.
    pub fn signing_payload(&self) -> Result<Vec<u8>, ProtoError> {
        let mut w = BinWriter::with_capacity(128 + self.mldsa65_pk.len());
        w.write_fixed(b"kconnect-lan-v1");
        w.write_u16(self.protocol_version);
        w.write_u32(self.device_id.raw());
        w.write_str(&self.display_name)?;
        w.write_u16(self.listen_port);
        w.write_u32(self.capability_flags);
        w.write_u64(self.timestamp_ms);
        w.write_fixed(&self.ed25519_pk);
        w.write_bytes(&self.mldsa65_pk)?;
        Ok(w.into_vec())
    }

    pub fn encode(&self) -> Result<Vec<u8>, ProtoError> {
        let mut w = BinWriter::with_capacity(256 + self.mldsa65_pk.len() + self.sig_mldsa65.len());
        w.write_u16(self.protocol_version);
        w.write_u32(self.device_id.raw());
        w.write_str(&self.display_name)?;
        w.write_u16(self.listen_port);
        w.write_u32(self.capability_flags);
        w.write_u64(self.timestamp_ms);
        w.write_fixed(&self.ed25519_pk);
        w.write_bytes(&self.mldsa65_pk)?;
        w.write_fixed(&self.sig_ed25519);
        w.write_bytes(&self.sig_mldsa65)?;
        Ok(w.into_vec())
    }

    pub fn decode(bytes: &[u8]) -> Result<Self, ProtoError> {
        let mut r = BinReader::new(bytes);
        let protocol_version = r.read_u16()?;
        let device_id = DeviceId::new(r.read_u32()?)?;
        let display_name = r.read_str(256)?;
        let listen_port = r.read_u16()?;
        let capability_flags = r.read_u32()?;
        let timestamp_ms = r.read_u64()?;
        let ed25519_pk = r.read_array::<32>()?;
        let mldsa65_pk = r.read_bytes(MAX_MLDSA65_PK_BYTES)?;
        let sig_ed25519 = r.read_array::<64>()?;
        let sig_mldsa65 = r.read_bytes(MAX_MLDSA65_SIG_BYTES)?;
        r.finish()?;
        Ok(Self {
            protocol_version,
            device_id,
            display_name,
            listen_port,
            capability_flags,
            timestamp_ms,
            ed25519_pk,
            mldsa65_pk,
            sig_ed25519,
            sig_mldsa65,
        })
    }
}
