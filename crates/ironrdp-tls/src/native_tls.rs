use std::io;

use tokio::io::{AsyncRead, AsyncWrite, AsyncWriteExt as _};

use crate::{CertificateValidation, CertificateValidationCallback};

pub type TlsStream<S> = tokio_native_tls::TlsStream<S>;

pub async fn upgrade<S>(stream: S, server_name: &str) -> io::Result<(TlsStream<S>, x509_cert::Certificate)>
where
    S: Unpin + AsyncRead + AsyncWrite,
{
    upgrade_with_certificate_validation(stream, server_name, CertificateValidation::default()).await
}

/// Upgrades `stream` to TLS using the explicitly selected certificate-validation policy.
///
/// The dangerous policy is intended only for controlled development and test environments.
pub async fn upgrade_with_certificate_validation<S>(
    stream: S,
    server_name: &str,
    certificate_validation: CertificateValidation,
) -> io::Result<(TlsStream<S>, x509_cert::Certificate)>
where
    S: Unpin + AsyncRead + AsyncWrite,
{
    let mut tls_stream = {
        let mut builder = tokio_native_tls::native_tls::TlsConnector::builder();
        // The native provider is used for the compatibility profile. Schannel on
        // Windows 7 and the corresponding platform providers on Unix still need
        // to be allowed to negotiate the protocol and cipher suites that modern
        // rustls deliberately omits.
        builder.min_protocol_version(Some(tokio_native_tls::native_tls::Protocol::Tlsv10));
        builder.max_protocol_version(Some(tokio_native_tls::native_tls::Protocol::Tlsv12));
        if certificate_validation == CertificateValidation::DangerouslyAcceptInvalidCertificate {
            builder.danger_accept_invalid_certs(true);
            builder.danger_accept_invalid_hostnames(true);
            builder.use_sni(false);
        }
        let connector = builder
            .build()
            .map(tokio_native_tls::TlsConnector::from)
            .map_err(io::Error::other)?;

        connector.connect(server_name, stream).await.map_err(io::Error::other)?
    };

    tls_stream.flush().await?;

    let tls_cert = {
        use x509_cert::der::Decode as _;

        x509_cert::Certificate::from_der(&peer_certificate_der(&tls_stream)?).map_err(io::Error::other)?
    };

    Ok((tls_stream, tls_cert))
}

pub async fn upgrade_with_certificate_validation_callback<S>(
    stream: S,
    server_name: &str,
    callback: CertificateValidationCallback,
) -> io::Result<(TlsStream<S>, x509_cert::Certificate)>
where
    S: Unpin + AsyncRead + AsyncWrite,
{
    upgrade_with_certificate_validation_callback_for_endpoint(stream, server_name, server_name, callback).await
}

pub async fn upgrade_with_certificate_validation_callback_for_endpoint<S>(
    stream: S,
    server_name: &str,
    endpoint: &str,
    callback: CertificateValidationCallback,
) -> io::Result<(TlsStream<S>, x509_cert::Certificate)>
where
    S: Unpin + AsyncRead + AsyncWrite,
{
    let mut builder = tokio_native_tls::native_tls::TlsConnector::builder();
    builder.min_protocol_version(Some(tokio_native_tls::native_tls::Protocol::Tlsv10));
    builder.max_protocol_version(Some(tokio_native_tls::native_tls::Protocol::Tlsv12));
    // Native TLS does not expose a certificate callback during the handshake.
    // Establish the encrypted channel first, then ask the caller to authorize
    // the exact leaf certificate before IronRDP sends any RDP credentials.
    builder.danger_accept_invalid_certs(true);
    builder.danger_accept_invalid_hostnames(true);
    let connector = builder
        .build()
        .map(tokio_native_tls::TlsConnector::from)
        .map_err(io::Error::other)?;
    let mut tls_stream = connector.connect(server_name, stream).await.map_err(io::Error::other)?;
    tls_stream.flush().await?;
    let der = peer_certificate_der(&tls_stream)?;
    if !(callback)(&der, endpoint, "legacy TLS certificate validation") {
        return Err(io::Error::new(
            io::ErrorKind::PermissionDenied,
            "certificate rejected by callback",
        ));
    }
    let certificate = {
        use x509_cert::der::Decode as _;
        x509_cert::Certificate::from_der(&der).map_err(io::Error::other)?
    };
    Ok((tls_stream, certificate))
}

/// The peer's leaf certificate as the platform TLS library returns it.
///
/// Its signed part has the bytes received in the handshake, which encoding the parsed certificate again can change.
/// OpenSSL encodes the wrapper around the signed part again, so a wrapper that is not DER gives other bytes.
pub fn peer_certificate_der<S>(stream: &TlsStream<S>) -> io::Result<Vec<u8>>
where
    S: Unpin + AsyncRead + AsyncWrite,
{
    stream
        .get_ref()
        .peer_certificate()
        .map_err(io::Error::other)?
        .ok_or_else(|| io::Error::other("peer certificate is missing"))?
        .to_der()
        .map_err(io::Error::other)
}

/// The `native-tls` backend does not expose the negotiated version or cipher.
pub fn negotiated<S>(_stream: &TlsStream<S>) -> crate::NegotiatedTls {
    crate::NegotiatedTls::default()
}
