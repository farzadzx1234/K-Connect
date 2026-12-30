use std::net::{IpAddr, Ipv4Addr, SocketAddr, UdpSocket};

use kconnect_proto::SessionMessage;

use crate::error::CoreError;

/// Exact 102-byte Wake-on-LAN magic packet length (`6x 0xFF` + `16x MAC`).
pub const WOL_MAGIC_PACKET_LEN: usize = 102;

/// Build a standard 102-byte Wake-on-LAN magic packet (`6x 0xFF` followed by 16 repetitions of `mac`).
#[must_use]
pub fn build_magic_packet(mac: [u8; 6]) -> [u8; WOL_MAGIC_PACKET_LEN] {
    let mut pkt = [0u8; WOL_MAGIC_PACKET_LEN];
    pkt[..6].fill(0xFF);
    for chunk in pkt[6..].as_chunks_mut::<6>().0 {
        chunk.copy_from_slice(&mac);
    }
    pkt
}

/// Send a Wake-on-LAN magic packet directly on the local LAN via UDP broadcast.
pub fn send_direct_wol(
    mac: [u8; 6],
    broadcast_addr: Option<&str>,
    port: u16,
) -> Result<(), CoreError> {
    let target_port = if port == 0 { 9 } else { port };
    let ip: IpAddr = match broadcast_addr {
        Some(raw) if !raw.trim().is_empty() => raw
            .trim()
            .parse()
            .map_err(|_| CoreError::Provider("invalid WoL broadcast IP".into()))?,
        _ => IpAddr::V4(Ipv4Addr::BROADCAST),
    };
    let sock = UdpSocket::bind(SocketAddr::new(IpAddr::V4(Ipv4Addr::UNSPECIFIED), 0))?;
    sock.set_broadcast(true)?;
    let pkt = build_magic_packet(mac);
    sock.send_to(&pkt, SocketAddr::new(ip, target_port))?;
    Ok(())
}

/// Execute a relayed Channel 9 `WolRelayReq` on an online LAN peer and return `WolRelayResp`.
pub fn handle_relayed_wol(
    mac: [u8; 6],
    broadcast_addr: Option<&str>,
    port: u16,
) -> SessionMessage {
    match send_direct_wol(mac, broadcast_addr, port) {
        Ok(()) => SessionMessage::WolRelayResp {
            sent: true,
            error: None,
        },
        Err(e) => SessionMessage::WolRelayResp {
            sent: false,
            error: Some(e.to_string()),
        },
    }
}
