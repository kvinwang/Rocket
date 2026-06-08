use std::io;
use std::sync::Arc;

use figment::value::magic::{RelativePathBuf, Either};
use serde::{Serialize, Deserialize};
use rustls::crypto::CryptoProvider;
use rustls::server::WebPkiClientVerifier;
use rustls::server::danger::ClientCertVerifier;

use crate::tls::{Result, Error};

/// Mutual TLS configuration.
///
/// Configuration works in concert with the [`mtls`](crate::mtls) module, which
/// provides a request guard to validate, verify, and retrieve client
/// certificates in routes.
///
/// By default, mutual TLS is disabled and client certificates are not required,
/// validated or verified. To enable mutual TLS, the `mtls` feature must be
/// enabled and support configured via two `tls.mutual` parameters:
///
///   * `ca_certs`
///
///     A path to a PEM file or raw bytes to a DER-encoded X.509 TLS
///     certificate chain for the certificate authority to verify client
///     certificates against. When a path is configured in a file, such as
///     `Rocket.toml`, relative paths are interpreted as relative to the source
///     file's directory.
///
///     This parameter is required unless `skip_ca_verification` is set to
///     `true`.
///
///   * `mandatory`
///
///     An optional boolean that control whether client authentication is
///     required.
///
///     When `true`, client authentication is required. TLS connections where
///     the client does not present a certificate are immediately terminated.
///     When `false`, the client is not required to present a certificate. In
///     either case, if a certificate _is_ presented, it must be valid or the
///     connection is terminated.
///
///   * `skip_ca_verification`
///
///     An optional boolean (defaults to `false`) that controls whether
///     client certificates are anchored to the configured `ca_certs`.
///
///     When `false` (the default), client certificates must chain to the
///     configured `ca_certs` or the connection is terminated.
///
///     When `true`, client certificates are **not** anchored to any
///     certificate authority and `ca_certs` is not required: any certificate,
///     including a self-signed one, is accepted. The TLS handshake is still
///     fully verified — the client must prove possession of the certificate's
///     private key — much like a browser accepting a self-signed certificate.
///     Since the certificate identity is then self-asserted, you should
///     pin/whitelist certificates at the application layer if you rely on them
///     for authentication. The `mandatory` parameter continues to control
///     whether presenting a certificate is required.
///
/// In a `Rocket.toml`, configuration might look like:
///
/// ```toml
/// [default.tls.mutual]
/// ca_certs = "/ssl/ca_cert.pem"
/// mandatory = true                # when absent, defaults to false
/// ```
///
/// Programmatically, configuration might look like:
///
/// ```rust
/// # #[macro_use] extern crate rocket;
/// use rocket::mtls::MtlsConfig;
/// use rocket::figment::providers::Serialized;
///
/// #[launch]
/// fn rocket() -> _ {
///     let mtls = MtlsConfig::from_path("/ssl/ca_cert.pem");
///     rocket::custom(rocket::Config::figment().merge(("tls.mutual", mtls)))
/// }
/// ```
///
/// Once mTLS is configured, the [`mtls::Certificate`](crate::mtls::Certificate)
/// request guard can be used to retrieve client certificates in routes.
#[derive(PartialEq, Debug, Clone, Deserialize, Serialize)]
pub struct MtlsConfig {
    /// Path to a PEM file with, or raw bytes for, DER-encoded Certificate
    /// Authority certificates which will be used to verify client-presented
    /// certificates.
    ///
    /// Required unless [`skip_ca_verification`](Self::skip_ca_verification) is
    /// `true`, in which case it is ignored if present.
    // TODO: Support more than one CA root.
    #[serde(default)]
    pub(crate) ca_certs: Option<Either<RelativePathBuf, Vec<u8>>>,
    /// Whether the client is required to present a certificate.
    ///
    /// When `true`, the client is required to present a valid certificate to
    /// proceed with TLS. When `false`, the client is not required to present a
    /// certificate. In either case, if a certificate _is_ presented, it must be
    /// valid or the connection is terminated.
    #[serde(default)]
    #[serde(deserialize_with = "figment::util::bool_from_str_or_int")]
    pub mandatory: bool,
    /// Whether to skip anchoring client certificates to `ca_certs`.
    ///
    /// When `false` (the default), client certificates must chain to the
    /// configured `ca_certs`. When `true`, client certificates are accepted
    /// without CA anchoring (self-signed certificates are allowed); the TLS
    /// handshake, including proof-of-possession of the certificate's private
    /// key, is still fully verified.
    #[serde(default)]
    #[serde(deserialize_with = "figment::util::bool_from_str_or_int")]
    pub skip_ca_verification: bool,
}

impl MtlsConfig {
    /// Constructs a `MtlsConfig` from a path to a PEM file with a certificate
    /// authority `ca_certs` DER-encoded X.509 TLS certificate chain. This
    /// method does no validation; it simply creates an [`MtlsConfig`] for later
    /// use.
    ///
    /// These certificates will be used to verify client-presented certificates
    /// in TLS connections.
    ///
    /// # Example
    ///
    /// ```rust
    /// use rocket::mtls::MtlsConfig;
    ///
    /// let tls_config = MtlsConfig::from_path("/ssl/ca_certs.pem");
    /// ```
    pub fn from_path<C: AsRef<std::path::Path>>(ca_certs: C) -> Self {
        MtlsConfig {
            ca_certs: Some(Either::Left(ca_certs.as_ref().to_path_buf().into())),
            mandatory: Default::default(),
            skip_ca_verification: false,
        }
    }

    /// Constructs a `MtlsConfig` from a byte buffer to a certificate authority
    /// `ca_certs` DER-encoded X.509 TLS certificate chain. This method does no
    /// validation; it simply creates an [`MtlsConfig`] for later use.
    ///
    /// These certificates will be used to verify client-presented certificates
    /// in TLS connections.
    ///
    /// # Example
    ///
    /// ```rust
    /// use rocket::mtls::MtlsConfig;
    ///
    /// # let ca_certs_buf = &[];
    /// let mtls_config = MtlsConfig::from_bytes(ca_certs_buf);
    /// ```
    pub fn from_bytes(ca_certs: &[u8]) -> Self {
        MtlsConfig {
            ca_certs: Some(Either::Right(ca_certs.to_vec())),
            mandatory: Default::default(),
            skip_ca_verification: false,
        }
    }

    /// Constructs an `MtlsConfig` that requests and cryptographically verifies
    /// client certificates but does **not** anchor them to any certificate
    /// authority. Self-signed client certificates are accepted, much like a
    /// browser accepting a self-signed certificate. No `ca_certs` is required.
    ///
    /// The client still proves possession of the certificate's private key
    /// during the TLS handshake. Since the certificate identity is then
    /// self-asserted, pin/whitelist certificates at the application layer if
    /// you rely on them for authentication. By default presenting a
    /// certificate is optional; chain with [`mandatory`](Self::mandatory) to
    /// require one.
    ///
    /// # Example
    ///
    /// ```rust
    /// use rocket::mtls::MtlsConfig;
    ///
    /// let mtls_config = MtlsConfig::without_ca_verification().mandatory(true);
    /// assert!(mtls_config.skip_ca_verification);
    /// assert!(mtls_config.ca_certs().is_none());
    /// ```
    pub fn without_ca_verification() -> Self {
        MtlsConfig {
            ca_certs: None,
            mandatory: false,
            skip_ca_verification: true,
        }
    }

    /// Sets whether client authentication is required. Disabled by default.
    ///
    /// When `true`, client authentication will be required. TLS connections
    /// where the client does not present a certificate will be immediately
    /// terminated. When `false`, the client is not required to present a
    /// certificate. In either case, if a certificate _is_ presented, it must be
    /// valid or the connection is terminated.
    ///
    /// # Example
    ///
    /// ```rust
    /// use rocket::mtls::MtlsConfig;
    ///
    /// # let ca_certs_buf = &[];
    /// let mtls_config = MtlsConfig::from_bytes(ca_certs_buf).mandatory(true);
    /// ```
    pub fn mandatory(mut self, mandatory: bool) -> Self {
        self.mandatory = mandatory;
        self
    }

    /// Sets whether to skip anchoring client certificates to `ca_certs`.
    /// Disabled by default.
    ///
    /// When `true`, client certificates are accepted without being anchored to
    /// a certificate authority (self-signed certificates are allowed) and
    /// `ca_certs` is not required. The TLS handshake, including
    /// proof-of-possession of the certificate's private key, is still fully
    /// verified. When `false` (the default), client certificates must chain to
    /// the configured `ca_certs`.
    ///
    /// # Example
    ///
    /// ```rust
    /// use rocket::mtls::MtlsConfig;
    ///
    /// let mtls_config = MtlsConfig::from_path("/ssl/ca.pem").skip_ca_verification(true);
    /// assert!(mtls_config.skip_ca_verification);
    /// ```
    pub fn skip_ca_verification(mut self, skip_ca_verification: bool) -> Self {
        self.skip_ca_verification = skip_ca_verification;
        self
    }

    /// Returns the value of the `ca_certs` parameter.
    ///
    /// # Example
    ///
    /// ```rust
    /// use rocket::mtls::MtlsConfig;
    ///
    /// # let ca_certs_buf = &[];
    /// let mtls_config = MtlsConfig::from_bytes(ca_certs_buf).mandatory(true);
    /// assert_eq!(mtls_config.ca_certs().unwrap().unwrap_right(), ca_certs_buf);
    /// ```
    pub fn ca_certs(&self) -> Option<either::Either<std::path::PathBuf, &[u8]>> {
        self.ca_certs.as_ref().map(|ca_certs| match ca_certs {
            Either::Left(path) => either::Either::Left(path.relative()),
            Either::Right(bytes) => either::Either::Right(&bytes[..]),
        })
    }

    #[inline(always)]
    pub fn ca_certs_reader(&self) -> io::Result<Option<Box<dyn io::BufRead + Sync + Send>>> {
        match &self.ca_certs {
            Some(ca_certs) => crate::tls::config::to_reader(ca_certs).map(Some),
            None => Ok(None),
        }
    }

    /// Load and decode CA certificates from `reader`. Returns `Ok(None)` if no
    /// `ca_certs` is configured.
    pub(crate) fn load_ca_certs(&self) -> Result<Option<rustls::RootCertStore>> {
        let mut reader = match self.ca_certs_reader()? {
            Some(reader) => reader,
            None => return Ok(None),
        };

        let mut roots = rustls::RootCertStore::empty();
        for cert in rustls_pemfile::certs(&mut reader) {
            roots.add(cert?).map_err(Error::CertAuth)?;
        }

        Ok(Some(roots))
    }

    /// Builds the rustls [`ClientCertVerifier`] described by this configuration.
    ///
    /// If `skip_ca_verification` is set, returns a verifier that accepts any
    /// client certificate (including self-signed) while still verifying the
    /// TLS handshake. Otherwise, returns a [`WebPkiClientVerifier`] that
    /// anchors client certificates to `ca_certs`, which must be present.
    pub(crate) fn client_cert_verifier(
        &self,
        provider: Arc<CryptoProvider>,
    ) -> Result<Arc<dyn ClientCertVerifier>> {
        if self.skip_ca_verification {
            let verifier = super::verifier::NoCaClientCertVerifier::new(provider, self.mandatory);
            return Ok(Arc::new(verifier));
        }

        let roots = self.load_ca_certs()?.ok_or(Error::NoCaCerts)?;
        let builder = WebPkiClientVerifier::builder_with_provider(Arc::new(roots), provider);
        let verifier = match self.mandatory {
            true => builder.build()?,
            false => builder.allow_unauthenticated().build()?,
        };

        Ok(verifier)
    }
}

#[cfg(test)]
mod tests {
    use std::path::Path;
    use figment::{Figment, providers::{Toml, Format}};

    use crate::mtls::MtlsConfig;

    #[test]
    fn test_mtls_config() {
        figment::Jail::expect_with(|jail| {
            jail.create_file("MTLS.toml", r#"
                certs = "/ssl/cert.pem"
                key = "/ssl/key.pem"
            "#)?;

            let figment = || Figment::from(Toml::file("MTLS.toml"));

            // Without `ca_certs` (and without `skip_ca_verification`), the
            // config still parses; the CA requirement is enforced when the
            // TLS `ServerConfig` is built.
            let mtls: MtlsConfig = figment().extract()?;
            assert!(mtls.ca_certs().is_none());
            assert!(!mtls.mandatory);
            assert!(!mtls.skip_ca_verification);

            jail.create_file("MTLS.toml", r#"
                ca_certs = "/ssl/ca.pem"
            "#)?;

            let mtls: MtlsConfig = figment().extract()?;
            assert_eq!(mtls.ca_certs().unwrap().unwrap_left(), Path::new("/ssl/ca.pem"));
            assert!(!mtls.mandatory);
            assert!(!mtls.skip_ca_verification);

            jail.create_file("MTLS.toml", r#"
                ca_certs = "/ssl/ca.pem"
                mandatory = true
            "#)?;

            let mtls: MtlsConfig = figment().extract()?;
            assert_eq!(mtls.ca_certs().unwrap().unwrap_left(), Path::new("/ssl/ca.pem"));
            assert!(mtls.mandatory);

            jail.create_file("MTLS.toml", r#"
                ca_certs = "relative/ca.pem"
            "#)?;

            let mtls: MtlsConfig = figment().extract()?;
            assert_eq!(mtls.ca_certs().unwrap().unwrap_left(),
                jail.directory().join("relative/ca.pem"));

            // `skip_ca_verification` parses and does not require `ca_certs`.
            jail.create_file("MTLS.toml", r#"
                skip_ca_verification = true
                mandatory = true
            "#)?;

            let mtls: MtlsConfig = figment().extract()?;
            assert!(mtls.ca_certs().is_none());
            assert!(mtls.skip_ca_verification);
            assert!(mtls.mandatory);

            Ok(())
        });
    }
}
