use std::sync::Arc;

use rustls::client::danger::{HandshakeSignatureValid, ServerCertVerified, ServerCertVerifier};
use rustls::crypto::aws_lc_rs as aws_provider;
use rustls::crypto::{CryptoProvider, WebPkiSupportedAlgorithms, verify_tls12_signature, verify_tls13_signature};
use rustls::pki_types::{CertificateDer, PrivateKeyDer, ServerName, UnixTime};
use rustls::{DigitallySignedStruct, Error as RustlsError, NamedGroup, SignatureScheme};
use subtle::ConstantTimeEq;

use crate::error::ServerError;
use crate::storage::compute_spk_pin;

/// Build the `aws-lc-rs` `CryptoProvider` with `X25519MLKEM768` prioritized for PQ-TLS 1.3.
#[must_use]
pub fn pq_crypto_provider() -> Arc<CryptoProvider> {
    let mut provider = aws_provider::default_provider();
    let mut kx_groups = Vec::with_capacity(provider.kx_groups.len() + 1);
    kx_groups.push(aws_provider::kx_group::X25519MLKEM768);
    for g in provider.kx_groups {
        if g.name() != NamedGroup::X25519MLKEM768 {
            kx_groups.push(g);
        }
    }
    provider.kx_groups = kx_groups;
    Arc::new(provider)
}

/// Build the `rustls::ServerConfig` using TLS 1.3 + `X25519MLKEM768` and the persisted cert/key.
pub fn build_tls_server_config(
    cert_der: CertificateDer<'static>,
    key_der: PrivateKeyDer<'static>,
) -> Result<Arc<rustls::ServerConfig>, ServerError> {
    let provider = pq_crypto_provider();
    let config = rustls::ServerConfig::builder_with_provider(provider)
        .with_protocol_versions(&[&rustls::version::TLS13])?
        .with_no_client_auth()
        .with_single_cert(vec![cert_der], key_der)?;
    Ok(Arc::new(config))
}

/// Build a `rustls::ClientConfig` pinned to a specific 32-byte `spk = BLAKE3(SPKI_DER)`.
pub fn build_pinned_tls_client_config(expected_spk: [u8; 32]) -> Result<Arc<rustls::ClientConfig>, ServerError> {
    let provider = pq_crypto_provider();
    let verifier = Arc::new(PinnedSpkVerifier::new(
        expected_spk,
        provider.signature_verification_algorithms,
    ));
    let config = rustls::ClientConfig::builder_with_provider(provider)
        .with_protocol_versions(&[&rustls::version::TLS13])?
        .dangerous()
        .with_custom_certificate_verifier(verifier)
        .with_no_client_auth();
    Ok(Arc::new(config))
}

/// Layer-1 `ServerCertVerifier` checking `BLAKE3(SPKI_DER) == expected_spk` and TLS signatures.
#[derive(Debug)]
pub struct PinnedSpkVerifier {
    expected_spk: [u8; 32],
    supported_algs: WebPkiSupportedAlgorithms,
}

impl PinnedSpkVerifier {
    #[must_use]
    pub const fn new(expected_spk: [u8; 32], supported_algs: WebPkiSupportedAlgorithms) -> Self {
        Self {
            expected_spk,
            supported_algs,
        }
    }
}

impl ServerCertVerifier for PinnedSpkVerifier {
    fn verify_server_cert(
        &self,
        end_entity: &CertificateDer<'_>,
        _intermediates: &[CertificateDer<'_>],
        _server_name: &ServerName<'_>,
        _ocsp_response: &[u8],
        _now: UnixTime,
    ) -> Result<ServerCertVerified, RustlsError> {
        let actual_spk = compute_spk_pin(end_entity.as_ref())
            .map_err(|_| RustlsError::InvalidCertificate(rustls::CertificateError::BadEncoding))?;
        if bool::from(actual_spk.ct_eq(&self.expected_spk)) {
            Ok(ServerCertVerified::assertion())
        } else {
            Err(RustlsError::InvalidCertificate(
                rustls::CertificateError::UnknownIssuer,
            ))
        }
    }

    fn verify_tls12_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, RustlsError> {
        verify_tls12_signature(message, cert, dss, &self.supported_algs)
    }

    fn verify_tls13_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, RustlsError> {
        verify_tls13_signature(message, cert, dss, &self.supported_algs)
    }

    fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
        self.supported_algs.supported_schemes()
    }
}
