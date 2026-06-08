use std::sync::Arc;

use rustls::client::danger::HandshakeSignatureValid;
use rustls::crypto::{verify_tls12_signature, verify_tls13_signature, CryptoProvider};
use rustls::pki_types::{CertificateDer, UnixTime};
use rustls::server::danger::{ClientCertVerified, ClientCertVerifier};
use rustls::{DigitallySignedStruct, DistinguishedName, Error, SignatureScheme};

/// A [`ClientCertVerifier`] that performs the standard TLS handshake
/// validation but does **not** anchor the client certificate to any trusted
/// certificate authority.
///
/// This mirrors the way a browser accepts a self-signed server certificate:
/// the cryptographic handshake is still fully verified — the peer must prove,
/// via the TLS `CertificateVerify` message, that it holds the private key
/// matching the presented certificate — but the certificate is **not** required
/// to chain to a configured root CA. As a result, self-signed client
/// certificates are accepted.
///
/// # Security
///
/// Because no CA anchoring is performed, the identity asserted by the
/// certificate (subject, SANs, serial, etc.) is *self-asserted* and carries no
/// authority on its own: any client can present any certificate it holds the
/// key for. The connection is still genuinely encrypted and the peer still
/// proves possession of the certificate's private key, but if you use the
/// certificate for authentication you should pin/whitelist it at the
/// application layer (e.g. by public-key or certificate fingerprint).
#[derive(Debug)]
pub(crate) struct NoCaClientCertVerifier {
    provider: Arc<CryptoProvider>,
    mandatory: bool,
}

impl NoCaClientCertVerifier {
    /// Creates a new verifier using `provider` for handshake signature
    /// verification. If `mandatory` is `true`, clients are required to present
    /// a certificate; otherwise presenting one is optional.
    pub(crate) fn new(provider: Arc<CryptoProvider>, mandatory: bool) -> Self {
        NoCaClientCertVerifier { provider, mandatory }
    }
}

impl ClientCertVerifier for NoCaClientCertVerifier {
    /// Always request a client certificate during the handshake.
    fn offer_client_auth(&self) -> bool {
        true
    }

    /// Whether a client certificate is required. Mirrors `mtls.mandatory`.
    fn client_auth_mandatory(&self) -> bool {
        self.mandatory
    }

    /// Advertise no acceptable CA names: clients may present any certificate,
    /// including self-signed ones.
    fn root_hint_subjects(&self) -> &[DistinguishedName] {
        &[]
    }

    /// Accept any presented client certificate without anchoring it to a
    /// trusted CA. Proof-of-possession of the certificate's private key is
    /// still enforced separately via the `verify_tls1*_signature` methods.
    fn verify_client_cert(
        &self,
        _end_entity: &CertificateDer<'_>,
        _intermediates: &[CertificateDer<'_>],
        _now: UnixTime,
    ) -> Result<ClientCertVerified, Error> {
        Ok(ClientCertVerified::assertion())
    }

    /// Verify the TLS 1.2 `CertificateVerify` signature using the configured
    /// crypto provider. This proves the peer holds the certificate's key.
    fn verify_tls12_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, Error> {
        verify_tls12_signature(
            message,
            cert,
            dss,
            &self.provider.signature_verification_algorithms,
        )
    }

    /// Verify the TLS 1.3 `CertificateVerify` signature using the configured
    /// crypto provider. This proves the peer holds the certificate's key.
    fn verify_tls13_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, Error> {
        verify_tls13_signature(
            message,
            cert,
            dss,
            &self.provider.signature_verification_algorithms,
        )
    }

    fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
        self.provider
            .signature_verification_algorithms
            .supported_schemes()
    }
}
