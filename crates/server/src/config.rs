use anyhow::{Context, Result};
use serde::Deserialize;
use std::path::Path;
use umbra_core::tls::VersionPolicy;

#[derive(Debug, Deserialize)]
pub struct ServerConfig {
    /// TCP address to listen on, e.g. "0.0.0.0:443".
    pub listen: String,
    /// "tls" (default): Umbra terminates TLS itself.
    /// "plain": run behind a real TLS terminator (nginx stream proxy_pass);
    /// gives the deployment the terminator's genuine TLS fingerprint.
    pub transport: Option<String>,
    /// TLS version policy when Umbra terminates TLS.
    pub tls_version: Option<VersionPolicy>,
    /// PEM certificate chain file (required in tls mode).
    pub cert: Option<String>,
    /// PEM private key file (required in tls mode).
    pub key: Option<String>,
    /// Cover origin that receives every non-Umbra connection (plaintext HTTP),
    /// e.g. "127.0.0.1:8080" served by nginx.
    pub fallback: String,
    /// Per-user passphrases. Arbitrary strings; keys are derived via SHA-256.
    pub users: Vec<UserEntry>,
    /// Seconds a UDP session stays alive without traffic (default 300).
    pub udp_timeout_secs: Option<u64>,
}

#[derive(Debug, Deserialize)]
pub struct UserEntry {
    pub name: String,
    pub password: String,
}

impl ServerConfig {
    pub fn load(path: &Path) -> Result<Self> {
        let text = std::fs::read_to_string(path)
            .with_context(|| format!("reading {}", path.display()))?;
        let cfg: ServerConfig = toml::from_str(&text).context("parsing server config")?;
        anyhow::ensure!(!cfg.users.is_empty(), "config must define at least one user");
        let transport = cfg.transport.as_deref().unwrap_or("tls");
        anyhow::ensure!(
            transport == "tls" || transport == "plain",
            "transport must be \"tls\" or \"plain\""
        );
        if transport == "tls" {
            anyhow::ensure!(cfg.cert.is_some() && cfg.key.is_some(),
                "tls transport requires cert and key");
        }
        Ok(cfg)
    }
}

