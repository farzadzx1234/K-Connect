use std::net::SocketAddr;
use std::sync::Arc;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use kconnect_crypto::DeviceIdentity;
use kconnect_proto::{
    CAP_AUTH_TAKEOVER, FrameKind, MAX_SIGNALING_FRAME_BYTES, ServerSignalingMsg, WireFrame,
    encode_frame, parse_header,
};
use rustls::client::danger::{HandshakeSignatureValid, ServerCertVerified, ServerCertVerifier};
use rustls::crypto::{
    WebPkiSupportedAlgorithms, aws_lc_rs, verify_tls12_signature, verify_tls13_signature,
};
use rustls::pki_types::{CertificateDer, ServerName, UnixTime};
use rustls::{CertificateError, DigitallySignedStruct, Error as TlsError, SignatureScheme};
use subtle::ConstantTimeEq as _;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpStream;
use tokio_rustls::TlsConnector;

use crate::error::CoreError;

struct DerTlv<'a> {
    tag: u8,
    total: &'a [u8],
    rest: &'a [u8],
}

/// Read a single ASN.1 DER TLV element.
fn read_der_tlv(input: &[u8]) -> Result<DerTlv<'_>, CoreError> {
    if input.len() < 2 {
        return Err(CoreError::InvalidCertificate("truncated DER TLV"));
    }
    let tag = input[0];
    // High-tag-number form not expected in standard X.509 certificate structure
    if (tag & 0x1f) == 0x1f {
        return Err(CoreError::InvalidCertificate("unsupported high-tag DER"));
    }
    let len_byte = input[1];
    let (header_len, value_len) = if (len_byte & 0x80) == 0 {
        (2usize, usize::from(len_byte))
    } else {
        let num_octets = usize::from(len_byte & 0x7f);
        if num_octets == 0 || num_octets > 4 || input.len() < 2 + num_octets {
            return Err(CoreError::InvalidCertificate("invalid DER length encoding"));
        }
        let mut len: usize = 0;
        for &b in &input[2..2 + num_octets] {
            len = (len << 8) | usize::from(b);
        }
        // Reject non-minimal DER lengths
        if len < 128 || input[2] == 0 {
            return Err(CoreError::InvalidCertificate("non-canonical DER length"));
        }
        (2 + num_octets, len)
    };
    let total_len = header_len
        .checked_add(value_len)
        .ok_or(CoreError::InvalidCertificate("DER length overflow"))?;
    if input.len() < total_len {
        return Err(CoreError::InvalidCertificate("truncated DER value"));
    }
    Ok(DerTlv {
        tag,
        total: &input[..total_len],
        rest: &input[total_len..],
    })
}

/// Extract the exact `SubjectPublicKeyInfo` DER TLV bytes from an X.509 DER certificate.
///
/// Used to compute `spk = BLAKE3(SPKI_DER)` for Layer-1 server pinning.
pub fn extract_spki_der(cert_der: &[u8]) -> Result<&[u8], CoreError> {
    // Certificate ::= SEQUENCE { tbsCertificate, signatureAlgorithm, signatureValue }
    let cert = read_der_tlv(cert_der)?;
    if cert.tag != 0x30 || !cert.rest.is_empty() {
        return Err(CoreError::InvalidCertificate("expected outer Certificate SEQUENCE"));
    }
    let cert_val = read_der_val(cert.total)?;

    // TBSCertificate ::= SEQUENCE { [0] version OPTIONAL, serialNumber, signature, issuer, validity, subject, subjectPublicKeyInfo, ... }
    let tbs = read_der_tlv(cert_val)?;
    if tbs.tag != 0x30 {
        return Err(CoreError::InvalidCertificate("expected TBSCertificate SEQUENCE"));
    }

    let mut cur = read_der_val(tbs.total)?;
    // Optional explicit [0] version (tag 0xA0)
    if let Some(&0xA0) = cur.first() {
        cur = read_der_tlv(cur)?.rest;
    }

    // serialNumber (INTEGER 0x02)
    let serial = read_der_tlv(cur)?;
    if serial.tag != 0x02 {
        return Err(CoreError::InvalidCertificate("expected serialNumber INTEGER"));
    }
    cur = serial.rest;

    // signature (SEQUENCE 0x30), issuer (SEQUENCE 0x30), validity (SEQUENCE 0x30), subject (SEQUENCE 0x30)
    for _ in 0..4 {
        let field = read_der_tlv(cur)?;
        if field.tag != 0x30 {
            return Err(CoreError::InvalidCertificate("expected TBSCertificate SEQUENCE field"));
        }
        cur = field.rest;
    }

    // subjectPublicKeyInfo (SEQUENCE 0x30)
    let spki = read_der_tlv(cur)?;
    if spki.tag != 0x30 {
        return Err(CoreError::InvalidCertificate("expected SubjectPublicKeyInfo SEQUENCE"));
    }
    Ok(spki.total)
}

fn read_der_val(tlv: &[u8]) -> Result<&[u8], CoreError> {
    let header_len = if (tlv[1] & 0x80) == 0 {
        2usize
    } else {
        2 + usize::from(tlv[1] & 0x7f)
    };
    Ok(&tlv[header_len..])
}

/// Strict `rustls` certificate verifier enforcing BOTH:
/// 1. Constant-time `BLAKE3(SPKI_DER) == spk`
/// 2. Cryptographic TLS 1.2 / 1.3 handshake signature verification via `aws-lc-rs`.
#[derive(Debug)]
pub struct PinnedServerCertVerifier {
    pinned_spk: [u8; 32],
    algs: WebPkiSupportedAlgorithms,
}

impl PinnedServerCertVerifier {
    #[must_use]
    pub fn new(pinned_spk: [u8; 32]) -> Self {
        Self {
            pinned_spk,
            algs: aws_lc_rs::default_provider().signature_verification_algorithms,
        }
    }

    #[must_use]
    pub const fn pinned_spk(&self) -> &[u8; 32] {
        &self.pinned_spk
    }
}

impl ServerCertVerifier for PinnedServerCertVerifier {
    fn verify_server_cert(
        &self,
        end_entity: &CertificateDer<'_>,
        _intermediates: &[CertificateDer<'_>],
        _server_name: &ServerName<'_>,
        _ocsp_response: &[u8],
        _now: UnixTime,
    ) -> Result<ServerCertVerified, TlsError> {
        let spki_der = extract_spki_der(end_entity.as_ref())
            .map_err(|_| TlsError::InvalidCertificate(CertificateError::BadEncoding))?;
        let computed = blake3::hash(spki_der);
        if bool::from(computed.as_bytes().ct_eq(&self.pinned_spk)) {
            Ok(ServerCertVerified::assertion())
        } else {
            Err(TlsError::InvalidCertificate(
                CertificateError::ApplicationVerificationFailure,
            ))
        }
    }

    fn verify_tls12_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, TlsError> {
        verify_tls12_signature(message, cert, dss, &self.algs)
    }

    fn verify_tls13_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, TlsError> {
        verify_tls13_signature(message, cert, dss, &self.algs)
    }

    fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
        self.algs.supported_schemes()
    }
}

/// Build a PQ-TLS (`X25519MLKEM768` + `aws-lc-rs`) `rustls::ClientConfig` pinned to `spk`.
pub fn build_pq_tls_client_config(spk: [u8; 32]) -> Result<Arc<rustls::ClientConfig>, CoreError> {
    let provider = Arc::new(aws_lc_rs::default_provider());
    let verifier = Arc::new(PinnedServerCertVerifier::new(spk));
    let config = rustls::ClientConfig::builder_with_provider(provider)
        .with_safe_default_protocol_versions()
        .map_err(|e| CoreError::Tls(e.to_string()))?
        .dangerous()
        .with_custom_certificate_verifier(verifier)
        .with_no_client_auth();
    Ok(Arc::new(config))
}

/// Build a `ServerName` suitable for SNI even when connecting by raw IP address.
pub fn server_name_for_host(host: &str) -> Result<ServerName<'static>, CoreError> {
    let clean = host
        .trim()
        .strip_prefix('[')
        .and_then(|s| s.strip_suffix(']'))
        .unwrap_or(host.trim());
    ServerName::try_from(clean.to_string())
        .map_err(|e| CoreError::Tls(format!("invalid server name '{clean}': {e}")))
}

/// Result of testing connectivity, SPK pin, auth token, and RTT to a signaling server.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ServerTestResult {
    pub rtt_ms: u32,
    pub accepted: bool,
    pub reason: Option<String>,
    pub observed_tcp_addr: String,
    pub udp_stun_port: u16,
}

/// Read one framed `ServerSignalingMsg` from an async stream.
pub async fn read_signaling_frame<R: AsyncReadExt + Unpin>(
    reader: &mut R,
) -> Result<ServerSignalingMsg, CoreError> {
    let mut header = [0u8; kconnect_proto::FRAME_HEADER_LEN];
    reader.read_exact(&mut header).await?;
    let (kind, len) = parse_header(&header)?;
    if kind != FrameKind::ServerSignaling || len > MAX_SIGNALING_FRAME_BYTES {
        return Err(CoreError::Tls("unexpected frame kind or size on signaling stream".into()));
    }
    let mut payload = vec![0u8; len];
    reader.read_exact(&mut payload).await?;
    Ok(ServerSignalingMsg::decode(&payload)?)
}

/// Write one framed `ServerSignalingMsg` to an async stream.
pub async fn write_signaling_frame<W: AsyncWriteExt + Unpin>(
    writer: &mut W,
    msg: &ServerSignalingMsg,
) -> Result<(), CoreError> {
    let payload = msg.encode()?;
    let framed = encode_frame(FrameKind::ServerSignaling, &payload)?;
    writer.write_all(&framed).await?;
    writer.flush().await?;
    Ok(())
}

/// Read any Layer-1 `WireFrame` (`ServerSignaling` or `RelayEnvelope`).
pub async fn read_wire_frame<R: AsyncReadExt + Unpin>(reader: &mut R) -> Result<WireFrame, CoreError> {
    let mut header = [0u8; kconnect_proto::FRAME_HEADER_LEN];
    reader.read_exact(&mut header).await?;
    let (kind, len) = parse_header(&header)?;
    let mut payload = vec![0u8; len];
    reader.read_exact(&mut payload).await?;
    Ok(WireFrame { kind, payload })
}

/// Connect to a `kconnect-server` over PQ-TLS with strict SPK pinning, register, and measure RTT via `Ping`/`Pong`.
pub async fn test_server_connection(
    host: &str,
    port: u16,
    spk: [u8; 32],
    access_token: Option<&str>,
    identity: &DeviceIdentity,
    timeout: Duration,
) -> Result<ServerTestResult, CoreError> {
    let tls_cfg = build_pq_tls_client_config(spk)?;
    let connector = TlsConnector::from(tls_cfg);
    let server_name = server_name_for_host(host)?;

    let fut = async {
        let addr_str = format!("{host}:{port}");
        let tcp_timeout = timeout.min(Duration::from_secs(4));
        let tls_timeout = timeout.min(Duration::from_secs(5));
        let tcp = tokio::time::timeout(tcp_timeout, async {
            match addr_str.parse::<SocketAddr>() {
                Ok(sa) => TcpStream::connect(sa).await,
                Err(_) => TcpStream::connect(&addr_str).await,
            }
        })
        .await
        .map_err(|_| CoreError::Timeout("TCP connect timed out"))??;
        let _ = tcp.set_nodelay(true);
        let mut tls = tokio::time::timeout(tls_timeout, connector.connect(server_name, tcp))
            .await
            .map_err(|_| CoreError::Timeout("PQ-TLS handshake timed out"))?
            .map_err(|e| CoreError::Tls(e.to_string()))?;

        let ts_ms = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|d| d.as_millis() as u64)
            .unwrap_or(0);
        let (sig_ed, sig_ml) = identity.sign_register(&spk, ts_ms);
        let pub_id = identity.public_identity();
        let reg = ServerSignalingMsg::Register {
            protocol_version: 1,
            access_token: access_token.unwrap_or("").to_string(),
            device_id: identity.device_id(),
            ed25519_pk: pub_id.ed25519_pk,
            mldsa65_pk: pub_id.mldsa65_pk.clone(),
            timestamp_ms: ts_ms,
            reg_sig_ed25519: sig_ed,
            reg_sig_mldsa65: sig_ml,
            capability_flags: 0x0F | CAP_AUTH_TAKEOVER,
        };
        write_signaling_frame(&mut tls, &reg).await?;

        let first_resp = read_signaling_frame(&mut tls).await?;
        let ack = match first_resp {
            ServerSignalingMsg::TakeoverChallenge { nonce, .. } => {
                let sig_ed25519 = identity.sign_takeover(&spk, &nonce);
                write_signaling_frame(
                    &mut tls,
                    &ServerSignalingMsg::TakeoverResponse { nonce, sig_ed25519 },
                )
                .await?;
                read_signaling_frame(&mut tls).await?
            }
            other => other,
        };
        match ack {
            ServerSignalingMsg::RegisterAck {
                accepted,
                reason,
                observed_tcp_addr,
                udp_stun_port,
                ..
            } => {
                if !accepted {
                    return Ok(ServerTestResult {
                        rtt_ms: 0,
                        accepted: false,
                        reason,
                        observed_tcp_addr,
                        udp_stun_port,
                    });
                }
                let ping_start = Instant::now();
                let ping_ts = SystemTime::now()
                    .duration_since(UNIX_EPOCH)
                    .map(|d| d.as_millis() as u64)
                    .unwrap_or(0);
                write_signaling_frame(&mut tls, &ServerSignalingMsg::Ping { timestamp_ms: ping_ts })
                    .await?;
                match read_signaling_frame(&mut tls).await? {
                    ServerSignalingMsg::Pong { .. } => {
                        let rtt_ms = ping_start.elapsed().as_millis().min(u32::MAX as u128) as u32;
                        Ok(ServerTestResult {
                            rtt_ms,
                            accepted: true,
                            reason: None,
                            observed_tcp_addr,
                            udp_stun_port,
                        })
                    }
                    other => Err(CoreError::Tls(format!(
                        "expected Pong after Ping, got {other:?}"
                    ))),
                }
            }
            other => Err(CoreError::Tls(format!(
                "expected RegisterAck after Register, got {other:?}"
            ))),
        }
    };

    tokio::time::timeout(timeout, fut)
        .await
        .map_err(|_| CoreError::Timeout("server connection test timed out"))?
}
