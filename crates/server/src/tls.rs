use anyhow::{anyhow, Context, Result};
use rustls::pki_types::{CertificateDer, PrivateKeyDer};
use rustls::ServerConfig;
use sha2::{Digest, Sha256};
use std::fs::File;
use std::io::BufReader;
use std::path::Path;
use std::sync::Arc;
use umbra_core::tls::VersionPolicy;

fn load_certs(path: &Path) -> Result<Vec<CertificateDer<'static>>> {
    let f = File::open(path).with_context(|| format!("open cert {}", path.display()))?;
    let certs: Vec<CertificateDer<'static>> = rustls_pemfile::certs(&mut BufReader::new(f))
        .collect::<Result<_, _>>()
        .with_context(|| format!("parse certs in {}", path.display()))?;
    anyhow::ensure!(!certs.is_empty(), "no certificates in {}", path.display());
    Ok(certs)
}

fn load_key(path: &Path) -> Result<PrivateKeyDer<'static>> {
    let f = File::open(path).with_context(|| format!("open key {}", path.display()))?;
    rustls_pemfile::private_key(&mut BufReader::new(f))
        .with_context(|| format!("parse key in {}", path.display()))?
        .ok_or_else(|| anyhow!("no private key in {}", path.display()))
}

/// Server-side TLS: real certificate, ALPN http/1.1 (the cover site speaks
/// plain HTTP behind us), session tickets enabled for fast reconnects.
pub fn server_config(cert_path: &Path, key_path: &Path) -> Result<Arc<ServerConfig>> {
    server_config_with_versions(cert_path, key_path, VersionPolicy::Auto)
}

pub(crate) fn server_config_with_versions(
    cert_path: &Path,
    key_path: &Path,
    versions: VersionPolicy,
) -> Result<Arc<ServerConfig>> {
    let certs = load_certs(cert_path)?;
    let key = load_key(key_path)?;
    let mut cfg = ServerConfig::builder_with_protocol_versions(versions.supported())
        .with_no_client_auth()
        .with_single_cert(certs, key)
        .context("invalid cert/key pair")?;
    cfg.alpn_protocols = vec![b"http/1.1".to_vec()];
    cfg.require_ems = true;
    Ok(Arc::new(cfg))
}

/// Create a self-signed cert pair and write them to disk (test/bootstrap use).
pub fn generate_self_signed(cn: &str, cert_path: &Path, key_path: &Path) -> Result<[u8; 32]> {
    let rcgen::CertifiedKey { cert, key_pair } =
        rcgen::generate_simple_self_signed(vec![cn.to_string()]).context("rcgen")?;
    let pem = cert.pem();
    std::fs::write(cert_path, &pem).with_context(|| format!("write {}", cert_path.display()))?;
    std::fs::write(key_path, key_pair.serialize_pem())
        .with_context(|| format!("write {}", key_path.display()))?;
    Ok(Sha256::digest(cert.der().as_ref()).into())
}
