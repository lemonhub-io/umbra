use anyhow::{Context, Result};
use rustls::client::danger::{HandshakeSignatureValid, ServerCertVerified, ServerCertVerifier};
use rustls::client::Resumption;
use rustls::crypto::{verify_tls12_signature, verify_tls13_signature, WebPkiSupportedAlgorithms};
use rustls::pki_types::{CertificateDer, ServerName, UnixTime};
use rustls::{ClientConfig, DigitallySignedStruct, SignatureScheme};
use sha2::{Digest, Sha256};
use std::sync::Arc;
use subtle::ConstantTimeEq;
use umbra_core::proto::EXPORTER_LEN;
use umbra_core::tls::Exportable;

impl<S> Exportable for crate::mtls::MiniTls<S> {
    fn keying_material(
        &self,
        label: &[u8],
        context: Option<&[u8]>,
    ) -> Result<[u8; EXPORTER_LEN]> {
        let v = self.export(label, context, EXPORTER_LEN)?;
        let mut out = [0u8; EXPORTER_LEN];
        out.copy_from_slice(&v);
        Ok(out)
    }
}

/// Map client config -> verification mode shared by both TLS stacks.
pub fn client_verify(cfg: &crate::config::ClientConfig) -> Result<crate::mtls::Verify> {
    if cfg.insecure.unwrap_or(false) {
        return Ok(crate::mtls::Verify::Insecure);
    }
    if let Some(pin_hex) = &cfg.pinned_cert_sha256 {
        let bytes = hex::decode(pin_hex.trim()).context("pinned_cert_sha256 is not hex")?;
        anyhow::ensure!(bytes.len() == 32, "pinned_cert_sha256 must be 32 bytes");
        let mut pin = [0u8; 32];
        pin.copy_from_slice(&bytes);
        return Ok(crate::mtls::Verify::Pinned(pin));
    }
    Ok(crate::mtls::Verify::WebPki)
}

/// Accept a cert only if the leaf's SHA-256 matches the pin, while still
/// verifying the handshake signature chain (so the pin can't be stripped by
/// a MiTM swapping in a different valid cert for a different keypair —
/// TLS 1.3 signs the transcript with the cert's key).
#[derive(Debug)]
pub(crate) struct PinnedVerifier {
    pin: [u8; 32],
    algs: WebPkiSupportedAlgorithms,
}

impl PinnedVerifier {
    pub(crate) fn new(pin: [u8; 32]) -> Self {
        PinnedVerifier {
            pin,
            algs: rustls::crypto::ring::default_provider().signature_verification_algorithms,
        }
    }
}

impl ServerCertVerifier for PinnedVerifier {
    fn verify_server_cert(
        &self,
        end_entity: &CertificateDer<'_>,
        _intermediates: &[CertificateDer<'_>],
        _server_name: &ServerName<'_>,
        _ocsp_response: &[u8],
        _now: UnixTime,
    ) -> Result<ServerCertVerified, rustls::Error> {
        let fp: [u8; 32] = Sha256::digest(end_entity.as_ref()).into();
        if bool::from(fp.ct_eq(&self.pin)) {
            Ok(ServerCertVerified::assertion())
        } else {
            Err(rustls::Error::General("certificate pin mismatch".into()))
        }
    }

    fn verify_tls12_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, rustls::Error> {
        verify_tls12_signature(message, cert, dss, &self.algs)
    }

    fn verify_tls13_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, rustls::Error> {
        verify_tls13_signature(message, cert, dss, &self.algs)
    }

    fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
        self.algs.supported_schemes()
    }
}

#[derive(Debug)]
pub(crate) struct InsecureVerifier {
    algs: WebPkiSupportedAlgorithms,
}

impl InsecureVerifier {
    pub(crate) fn new() -> Self {
        InsecureVerifier {
            algs: rustls::crypto::ring::default_provider().signature_verification_algorithms,
        }
    }
}

impl ServerCertVerifier for InsecureVerifier {
    fn verify_server_cert(
        &self,
        _end_entity: &CertificateDer<'_>,
        _intermediates: &[CertificateDer<'_>],
        _server_name: &ServerName<'_>,
        _ocsp_response: &[u8],
        _now: UnixTime,
    ) -> Result<ServerCertVerified, rustls::Error> {
        Ok(ServerCertVerified::assertion())
    }

    fn verify_tls12_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, rustls::Error> {
        verify_tls12_signature(message, cert, dss, &self.algs)
    }

    fn verify_tls13_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, rustls::Error> {
        verify_tls13_signature(message, cert, dss, &self.algs)
    }

    fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
        self.algs.supported_schemes()
    }
}

/// Client-side TLS. Modes: pinned leaf hash, standard WebPKI (default),
/// or insecure (testing only). Session resumption is enabled for both versions.
pub fn client_config(cfg: &crate::config::ClientConfig) -> Result<Arc<ClientConfig>> {
    let algs = rustls::crypto::ring::default_provider().signature_verification_algorithms;

    let builder = ClientConfig::builder_with_provider(
        rustls::crypto::ring::default_provider().into(),
    )
        .with_protocol_versions(cfg.tls_version.unwrap_or_default().supported())
        .context("build tls client config")?;

    let mut cfg = if cfg.insecure.unwrap_or(false) {
        builder
            .dangerous()
            .with_custom_certificate_verifier(Arc::new(InsecureVerifier { algs }))
            .with_no_client_auth()
    } else if let Some(pin_hex) = &cfg.pinned_cert_sha256 {
        let bytes = hex::decode(pin_hex.trim()).context("pinned_cert_sha256 is not hex")?;
        anyhow::ensure!(bytes.len() == 32, "pinned_cert_sha256 must be 32 bytes");
        let mut pin = [0u8; 32];
        pin.copy_from_slice(&bytes);
        builder
            .dangerous()
            .with_custom_certificate_verifier(Arc::new(PinnedVerifier { pin, algs }))
            .with_no_client_auth()
    } else {
        let mut roots = rustls::RootCertStore::empty();
        roots.extend(webpki_roots::TLS_SERVER_ROOTS.iter().cloned());
        builder.with_root_certificates(roots).with_no_client_auth()
    };

    cfg.alpn_protocols = vec![b"http/1.1".to_vec()];
    // Umbra authenticates with TLS exporter material (RFC 7627, §5.4).
    cfg.require_ems = true;
    cfg.resumption = Resumption::in_memory_sessions(256);
    Ok(Arc::new(cfg))
}
