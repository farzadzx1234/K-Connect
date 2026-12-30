use core::net::{IpAddr, Ipv4Addr, Ipv6Addr};

use crate::error::ProtoError;

/// Virtual root path identifier used on Channel 5 to enumerate host/local logical drives.
pub const DRIVES_ROOT_PATH: &str = "__drives__";

const WINDOWS_RESERVED_DEVICES: &[&str] = &[
    "CON", "PRN", "AUX", "NUL", "COM1", "COM2", "COM3", "COM4", "COM5", "COM6", "COM7", "COM8",
    "COM9", "LPT1", "LPT2", "LPT3", "LPT4", "LPT5", "LPT6", "LPT7", "LPT8", "LPT9",
];

fn validate_segment(seg: &str) -> Result<(), ProtoError> {
    if seg.is_empty() || seg == "." || seg == ".." {
        return Err(ProtoError::InvalidPath("invalid or traversal segment"));
    }
    if seg.ends_with(' ') || seg.ends_with('.') {
        return Err(ProtoError::InvalidPath("trailing space or dot in segment"));
    }
    let stem = seg.split('.').next().unwrap_or(seg);
    if WINDOWS_RESERVED_DEVICES
        .iter()
        .any(|dev| stem.eq_ignore_ascii_case(dev))
    {
        return Err(ProtoError::InvalidPath("reserved Windows device name"));
    }
    Ok(())
}

/// Returns `true` if `raw` targets the virtual drives root (`"__drives__"`),
/// a Windows drive path (`X:...`), or an absolute/UNC/namespace path.
#[must_use]
pub fn is_drive_or_absolute_path(raw: &str) -> bool {
    if raw == DRIVES_ROOT_PATH || raw.starts_with('/') || raw.starts_with('\\') {
        return true;
    }
    let bytes = raw.as_bytes();
    bytes.len() >= 2 && bytes[0].is_ascii_alphabetic() && bytes[1] == b':'
}

/// Validate a full-drive Windows path (`X:\...`) for Channel 5 (`FileTransfer`) when
/// `full_drive_access` is enabled.
///
/// Rejects empty paths, lengths `> 4096`, null bytes, ASCII control chars `< 0x20`,
/// Win32 device/namespace/UNC prefixes (`\\.\`, `\\?\`, `\??\`, `\\`, `//`),
/// drive-relative paths (`C:foo`), NTFS ADS colons after index `1`, `.` / `..` segments,
/// trailing spaces/dots, and Windows reserved device names (`CON..LPT9`).
///
/// Returns a normalized Windows path string (`"X:\\"` or `"X:\\seg1\\seg2"`).
pub fn validate_full_drive_path(raw: &str) -> Result<String, ProtoError> {
    if raw.is_empty() {
        return Err(ProtoError::InvalidPath("empty path"));
    }
    if raw.len() > 4096 {
        return Err(ProtoError::InvalidPath("path too long"));
    }
    if raw.contains('\0') {
        return Err(ProtoError::InvalidPath("null byte in path"));
    }
    if raw.bytes().any(|b| b < 0x20) {
        return Err(ProtoError::InvalidPath("control character in path"));
    }
    if raw.starts_with(r"\\.\")
        || raw.starts_with(r"\\?\")
        || raw.starts_with(r"\??\")
        || raw.starts_with(r"\\")
        || raw.starts_with("//")
    {
        return Err(ProtoError::InvalidPath(
            "UNC or device namespace path not permitted",
        ));
    }
    if raw.starts_with('/') || raw.starts_with('\\') {
        return Err(ProtoError::InvalidPath(
            "absolute path without drive letter not permitted",
        ));
    }

    let bytes = raw.as_bytes();
    if bytes.len() < 3
        || !bytes[0].is_ascii_alphabetic()
        || bytes[1] != b':'
        || (bytes[2] != b'\\' && bytes[2] != b'/')
    {
        return Err(ProtoError::InvalidPath("invalid Windows drive path"));
    }
    if raw[2..].contains(':') {
        return Err(ProtoError::InvalidPath("colon/ADS not permitted"));
    }

    let drive = (bytes[0] as char).to_ascii_uppercase();
    let remainder = &raw[3..];
    if remainder.is_empty() {
        return Ok(format!("{drive}:\\"));
    }

    let mut segments = Vec::new();
    for seg in remainder.split(['/', '\\']) {
        validate_segment(seg)?;
        segments.push(seg);
    }

    Ok(format!("{drive}:\\{}", segments.join("\\")))
}

/// Returns `true` if a canonicalized Windows drive path (`X:\...`) targets a protected
/// OS system directory or critical root boot/paging file on any drive letter.
#[must_use]
pub fn is_protected_system_write_path(canonical_drive_path: &str) -> bool {
    let bytes = canonical_drive_path.as_bytes();
    if bytes.len() < 3
        || !bytes[0].is_ascii_alphabetic()
        || bytes[1] != b':'
        || (bytes[2] != b'\\' && bytes[2] != b'/')
    {
        return true;
    }

    let rest = canonical_drive_path[3..].trim_end_matches(['\\', '/']);
    if rest.is_empty() {
        return false;
    }

    let mut parts = rest.split(['\\', '/']);
    let Some(first) = parts.next() else {
        return false;
    };
    let second = parts.next();

    if first.eq_ignore_ascii_case("Windows")
        || first.eq_ignore_ascii_case("Program Files")
        || first.eq_ignore_ascii_case("Program Files (x86)")
        || first.eq_ignore_ascii_case("Recovery")
        || first.eq_ignore_ascii_case("$Recycle.Bin")
        || first.eq_ignore_ascii_case("System Volume Information")
    {
        return true;
    }

    if first.eq_ignore_ascii_case("ProgramData")
        && second.is_some_and(|s| s.eq_ignore_ascii_case("Microsoft"))
    {
        return true;
    }

    if first.eq_ignore_ascii_case("bootmgr")
        || first.eq_ignore_ascii_case("pagefile.sys")
        || first.eq_ignore_ascii_case("hiberfil.sys")
        || first.eq_ignore_ascii_case("swapfile.sys")
    {
        return true;
    }

    false
}

/// Validate a relative path for Channel 5 (`FileTransfer`) against path traversal,
/// null bytes, Windows ADS colons, absolute prefixes, control characters, and Windows
/// reserved device names (`CON`, `PRN`, `AUX`, `NUL`, `COM1..9`, `LPT1..9`).
///
/// Returns sanitized relative path segments on success.
pub fn validate_confined_relative_path(raw: &str) -> Result<Vec<String>, ProtoError> {
    if raw.is_empty() {
        return Err(ProtoError::InvalidPath("empty path"));
    }
    if raw.len() > 4096 {
        return Err(ProtoError::InvalidPath("path too long"));
    }
    if raw.starts_with('/') || raw.starts_with('\\') {
        return Err(ProtoError::InvalidPath("absolute path not permitted"));
    }
    if raw.contains('\0') {
        return Err(ProtoError::InvalidPath("null byte in path"));
    }
    if raw.contains(':') {
        return Err(ProtoError::InvalidPath("colon/drive/ADS not permitted"));
    }
    if raw.bytes().any(|b| b < 0x20) {
        return Err(ProtoError::InvalidPath("control character in path"));
    }

    let mut segments = Vec::new();
    for seg in raw.split(['/', '\\']) {
        validate_segment(seg)?;
        segments.push(seg.to_string());
    }
    Ok(segments)
}

/// Validate a Channel 5 directory listing path (allows empty `""` or `"/"`-normalized root,
/// otherwise applies full `validate_confined_relative_path`).
pub fn validate_confined_dir_path(raw: &str) -> Result<Vec<String>, ProtoError> {
    if raw.is_empty() {
        return Ok(Vec::new());
    }
    validate_confined_relative_path(raw)
}

/// Check whether a Channel 8 (`TcpTunnel`) target host or IP should be blocked by SSRF policy.
///
/// Always blocks loopback (`127.0.0.0/8`, `::1`, `localhost`), link-local (`169.254.0.0/16`,
/// `fe80::/10`), unspecified (`0.0.0.0/8`, `::`), broadcast/multicast/documentation/benchmark/reserved
/// ranges, cloud metadata endpoints (`169.254.169.254`, `fd00:ec2::254`, `metadata.google.internal`),
/// and IPv4-mapped IPv6 equivalents (`::ffff:127.0.0.1`, `::ffff:169.254.169.254`) regardless of
/// `allow_private_targets`.
///
/// When `allow_private_targets` is `false`, additionally blocks private LAN ranges (RFC1918,
/// CGNAT `100.64.0.0/10`, IPv6 ULA `fc00::/7`, and `.internal` hostnames).
#[must_use]
pub fn is_blocked_tunnel_target(host: &str, allow_private_targets: bool) -> bool {
    let trimmed = host.trim();
    if trimmed.is_empty() {
        return true;
    }
    let unbracketed = trimmed
        .strip_prefix('[')
        .and_then(|s| s.strip_suffix(']'))
        .unwrap_or(trimmed);

    let lower = unbracketed.to_ascii_lowercase();
    if lower == "localhost"
        || lower.ends_with(".localhost")
        || lower == "metadata"
        || lower == "metadata.google.internal"
        || lower == "instance-data"
        || (lower.ends_with(".internal") && !allow_private_targets)
    {
        return true;
    }

    if let Ok(ip) = unbracketed.parse::<IpAddr>() {
        return is_blocked_ip(ip, allow_private_targets);
    }

    false
}

fn is_blocked_ip(ip: IpAddr, allow_private_targets: bool) -> bool {
    match ip {
        IpAddr::V4(v4) => is_blocked_ipv4(v4, allow_private_targets),
        IpAddr::V6(v6) => {
            if let Some(mapped_v4) = v6.to_ipv4_mapped() {
                return is_blocked_ipv4(mapped_v4, allow_private_targets);
            }
            if is_ec2_ipv6_metadata(v6)
                || v6.is_loopback()
                || v6.is_unspecified()
                || v6.is_multicast()
                || v6.is_unicast_link_local()
                || is_ipv6_documentation(v6)
            {
                return true;
            }
            if !allow_private_targets && is_unique_local_ipv6(v6) {
                return true;
            }
            false
        }
    }
}

fn is_blocked_ipv4(v4: Ipv4Addr, allow_private_targets: bool) -> bool {
    let octets = v4.octets();
    let is_this_network = octets[0] == 0;
    let is_ietf_protocol = octets[0] == 192 && octets[1] == 0 && octets[2] == 0;
    let is_benchmark = octets[0] == 198 && (octets[1] == 18 || octets[1] == 19);
    let is_reserved_high = octets[0] >= 240;

    // Non-routable, loopback, link-local (incl. 169.254.169.254), and special ranges are ALWAYS blocked.
    if is_this_network
        || v4.is_loopback()
        || v4.is_link_local()
        || v4.is_unspecified()
        || v4.is_broadcast()
        || v4.is_multicast()
        || v4.is_documentation()
        || is_ietf_protocol
        || is_benchmark
        || is_reserved_high
    {
        return true;
    }

    // Only private LAN / CGNAT ranges are gated on `!allow_private_targets`.
    let is_cgnat = octets[0] == 100 && (64..=127).contains(&octets[1]);
    !allow_private_targets && (v4.is_private() || is_cgnat)
}

fn is_unique_local_ipv6(v6: Ipv6Addr) -> bool {
    (v6.segments()[0] & 0xfe00) == 0xfc00
}

fn is_ipv6_documentation(v6: Ipv6Addr) -> bool {
    let s = v6.segments();
    s[0] == 0x2001 && s[1] == 0x0db8
}

fn is_ec2_ipv6_metadata(v6: Ipv6Addr) -> bool {
    // AWS EC2 IMDSv2 IPv6 address: fd00:ec2::254
    v6.segments() == [0xfd00, 0x0ec2, 0, 0, 0, 0, 0, 0x0254]
}
