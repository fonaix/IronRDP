#![cfg_attr(doc, doc = include_str!("../README.md"))]
#![doc(html_logo_url = "https://cdnweb.devolutions.net/images/projects/devolutions/logos/devolutions-icon-shadow.svg")]

use std::sync::Arc;

#[cfg(test)]
use base64 as _;
#[cfg(feature = "rustls-verifier")]
use tokio as _;
#[cfg(any(feature = "native-tls", test))]
use tokio_native_tls as _;

#[cfg(all(feature = "rustls-no-provider", not(feature = "dual-tls")))]
#[path = "rustls.rs"]
mod impl_;

#[cfg(all(feature = "native-tls", not(feature = "dual-tls")))]
#[path = "native_tls.rs"]
mod impl_;

#[cfg(feature = "dual-tls")]
#[path = "rustls.rs"]
mod rustls_impl;

#[cfg(feature = "dual-tls")]
#[path = "native_tls.rs"]
mod native_tls_impl;

#[cfg(feature = "stub")]
#[path = "stub.rs"]
mod impl_;

#[cfg(feature = "rustls-verifier")]
mod rustls_verifier;

#[cfg(all(
    not(feature = "dual-tls"),
    any(
        not(any(
            feature = "stub",
            feature = "native-tls",
            feature = "rustls-no-provider",
            feature = "rustls-verifier"
        )),
        all(feature = "stub", feature = "native-tls"),
        all(feature = "stub", feature = "rustls-no-provider"),
        all(feature = "rustls-no-provider", feature = "native-tls"),
    )
))]
compile_error!(
    "a TLS backend must be selected by enabling a single feature out of: `rustls`, `native-tls`, `stub` (the rustls crypto provider is chosen via `rustls`/`rustls-aws-lc-rs`/`rustls-ring`/`rustls-no-provider`)"
);

#[cfg(all(
    not(feature = "dual-tls"),
    any(feature = "stub", feature = "native-tls", feature = "rustls-no-provider")
))]
pub use impl_::{
    TlsStream, negotiated, peer_certificate_der, upgrade, upgrade_with_certificate_validation,
    upgrade_with_certificate_validation_callback, upgrade_with_certificate_validation_callback_for_endpoint,
};

#[cfg(feature = "dual-tls")]
pub use dual::{
    TlsBackend, TlsStream, negotiated, peer_certificate_der, upgrade, upgrade_with_backend,
    upgrade_with_backend_callback, upgrade_with_certificate_validation, upgrade_with_certificate_validation_callback,
    upgrade_with_certificate_validation_callback_for_endpoint,
};

#[cfg(feature = "dual-tls")]
mod dual {
    use std::pin::Pin;
    use std::task::{Context, Poll};

    use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};

    use super::{CertificateValidation, CertificateValidationCallback, NegotiatedTls};

    pub enum TlsBackend {
        Rustls,
        Native,
    }

    pub enum TlsStream<S> {
        Rustls(super::rustls_impl::TlsStream<S>),
        Native(super::native_tls_impl::TlsStream<S>),
    }

    impl<S: Unpin + AsyncRead + AsyncWrite> AsyncRead for TlsStream<S> {
        fn poll_read(self: Pin<&mut Self>, cx: &mut Context<'_>, buf: &mut ReadBuf<'_>) -> Poll<std::io::Result<()>> {
            match self.get_mut() {
                Self::Rustls(stream) => Pin::new(stream).poll_read(cx, buf),
                Self::Native(stream) => Pin::new(stream).poll_read(cx, buf),
            }
        }
    }

    impl<S: Unpin + AsyncRead + AsyncWrite> AsyncWrite for TlsStream<S> {
        fn poll_write(self: Pin<&mut Self>, cx: &mut Context<'_>, data: &[u8]) -> Poll<std::io::Result<usize>> {
            match self.get_mut() {
                Self::Rustls(stream) => Pin::new(stream).poll_write(cx, data),
                Self::Native(stream) => Pin::new(stream).poll_write(cx, data),
            }
        }

        fn poll_flush(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<std::io::Result<()>> {
            match self.get_mut() {
                Self::Rustls(stream) => Pin::new(stream).poll_flush(cx),
                Self::Native(stream) => Pin::new(stream).poll_flush(cx),
            }
        }

        fn poll_shutdown(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<std::io::Result<()>> {
            match self.get_mut() {
                Self::Rustls(stream) => Pin::new(stream).poll_shutdown(cx),
                Self::Native(stream) => Pin::new(stream).poll_shutdown(cx),
            }
        }
    }

    pub async fn upgrade<S>(stream: S, server_name: &str) -> std::io::Result<(TlsStream<S>, x509_cert::Certificate)>
    where
        S: Unpin + AsyncRead + AsyncWrite,
    {
        upgrade_with_backend(
            stream,
            server_name,
            CertificateValidation::default(),
            TlsBackend::Rustls,
        )
        .await
    }

    pub async fn upgrade_with_certificate_validation<S>(
        stream: S,
        server_name: &str,
        validation: CertificateValidation,
    ) -> std::io::Result<(TlsStream<S>, x509_cert::Certificate)>
    where
        S: Unpin + AsyncRead + AsyncWrite,
    {
        upgrade_with_backend(stream, server_name, validation, TlsBackend::Rustls).await
    }

    pub async fn upgrade_with_certificate_validation_callback<S>(
        stream: S,
        server_name: &str,
        callback: CertificateValidationCallback,
    ) -> std::io::Result<(TlsStream<S>, x509_cert::Certificate)>
    where
        S: Unpin + AsyncRead + AsyncWrite,
    {
        upgrade_with_backend_callback(stream, server_name, server_name, callback, TlsBackend::Rustls).await
    }

    pub async fn upgrade_with_certificate_validation_callback_for_endpoint<S>(
        stream: S,
        server_name: &str,
        endpoint: &str,
        callback: CertificateValidationCallback,
    ) -> std::io::Result<(TlsStream<S>, x509_cert::Certificate)>
    where
        S: Unpin + AsyncRead + AsyncWrite,
    {
        upgrade_with_backend_callback(stream, server_name, endpoint, callback, TlsBackend::Rustls).await
    }

    pub async fn upgrade_with_backend<S>(
        stream: S,
        server_name: &str,
        validation: CertificateValidation,
        backend: TlsBackend,
    ) -> std::io::Result<(TlsStream<S>, x509_cert::Certificate)>
    where
        S: Unpin + AsyncRead + AsyncWrite,
    {
        match backend {
            TlsBackend::Rustls => {
                super::rustls_impl::upgrade_with_certificate_validation(stream, server_name, validation)
                    .await
                    .map(|(stream, cert)| (TlsStream::Rustls(stream), cert))
            }
            TlsBackend::Native => {
                super::native_tls_impl::upgrade_with_certificate_validation(stream, server_name, validation)
                    .await
                    .map(|(stream, cert)| (TlsStream::Native(stream), cert))
            }
        }
    }

    pub async fn upgrade_with_backend_callback<S>(
        stream: S,
        server_name: &str,
        endpoint: &str,
        callback: CertificateValidationCallback,
        backend: TlsBackend,
    ) -> std::io::Result<(TlsStream<S>, x509_cert::Certificate)>
    where
        S: Unpin + AsyncRead + AsyncWrite,
    {
        match backend {
            TlsBackend::Rustls => super::rustls_impl::upgrade_with_certificate_validation_callback_for_endpoint(
                stream,
                server_name,
                endpoint,
                callback,
            )
            .await
            .map(|(stream, cert)| (TlsStream::Rustls(stream), cert)),
            TlsBackend::Native => super::native_tls_impl::upgrade_with_certificate_validation_callback_for_endpoint(
                stream,
                server_name,
                endpoint,
                callback,
            )
            .await
            .map(|(stream, cert)| (TlsStream::Native(stream), cert)),
        }
    }

    pub fn peer_certificate_der<S>(stream: &TlsStream<S>) -> std::io::Result<Vec<u8>>
    where
        S: Unpin + AsyncRead + AsyncWrite,
    {
        match stream {
            TlsStream::Rustls(stream) => super::rustls_impl::peer_certificate_der(stream),
            TlsStream::Native(stream) => super::native_tls_impl::peer_certificate_der(stream),
        }
    }

    pub fn negotiated<S>(stream: &TlsStream<S>) -> NegotiatedTls
    where
        S: Unpin + AsyncRead + AsyncWrite,
    {
        match stream {
            TlsStream::Rustls(stream) => super::rustls_impl::negotiated(stream),
            TlsStream::Native(stream) => super::native_tls_impl::negotiated(stream),
        }
    }
}
#[cfg(feature = "rustls-verifier")]
pub use rustls_verifier::rustls_client_config;

/// Called when the Rustls backend cannot validate a server certificate.
///
/// The callback receives the leaf certificate's DER encoding, the configured endpoint,
/// and a validation-error description. Returning `true` accepts that certificate for the
/// current handshake.
/// Callers must make this decision explicitly and should retain the certificate
/// fingerprint rather than accepting a host blindly.
///
/// The `native-tls` and stub backends cannot safely support this operation and return
/// an error if it is requested.
pub type CertificateValidationCallback = Arc<dyn Fn(&[u8], &str, &str) -> bool + Send + Sync>;

/// Certificate-validation policy applied during a TLS handshake.
///
/// [`CertificateValidation::DangerouslyAcceptInvalidCertificate`] is the default to
/// preserve the historic client behavior. Select [`CertificateValidation::Strict`] to
/// validate the peer certificate chain and server name against the platform trust store.
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub enum CertificateValidation {
    /// Validate the peer certificate chain and server name.
    Strict,
    /// Accept any peer certificate and server name, preserving historic behavior.
    ///
    /// This disables TLS authentication and is vulnerable to on-path attacks.
    #[default]
    DangerouslyAcceptInvalidCertificate,
}

/// TLS parameters negotiated during the handshake, to the extent the active
/// backend exposes them.
///
/// The `rustls` backend reports both fields. The `native-tls` and `stub`
/// backends cannot introspect the negotiated parameters, so both are `None`
/// there.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct NegotiatedTls {
    /// Negotiated protocol version, e.g. `"TLSv1_3"`.
    pub version: Option<String>,
    /// Negotiated cipher suite, e.g. `"TLS13_AES_256_GCM_SHA384"`.
    pub cipher_suite: Option<String>,
}

#[cfg(any(feature = "native-tls", feature = "rustls-no-provider"))]
pub fn extract_tls_server_public_key(cert: &x509_cert::Certificate) -> Option<&[u8]> {
    cert.tbs_certificate()
        .subject_public_key_info()
        .subject_public_key
        .as_bytes()
}
