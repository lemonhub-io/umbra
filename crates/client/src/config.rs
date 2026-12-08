use anyhow::{Context, Result};
use serde::Deserialize;
use std::path::Path;
use umbra_core::tls::VersionPolicy;

#[derive(Debug, Deserialize)]
pub struct ClientConfig {
    /// Local mixed SOCKS5/HTTP-CONNECT listen address, e.g. "127.0.0.1:1080".
    pub listen: String,
    /// Umbra server address, e.g. "example.com:443".
    pub server: String,
    /// Passphrase (must match a server user).
    pub password: String,
    /// SNI / verify name override. Defaults to the host part of `server`.
    pub sni: Option<String>,
    /// Hex-encoded SHA-256 pin of the server leaf certificate.
    /// Enables bootstrap without a CA bundle (works with self-signed certs).
    pub pinned_cert_sha256: Option<String>,
    /// Disable server certificate verification entirely (insecure; testing).
    pub insecure: Option<bool>,
    /// ClientHello fingerprint: "chrome" (default, byte-mimicked handshake)
    /// or "rustls" (generic library fingerprint).
    pub fingerprint: Option<String>,
    /// TLS version policy for the Umbra uplink.
    pub tls_version: Option<VersionPolicy>,
    /// Send buffered HTTP bytes with CONNECT when the server supports it.
    pub first_flight: Option<bool>,
    /// Share an authenticated uplink across TCP tunnels.
    pub multiplex: Option<bool>,
    /// Limit on authenticated uplinks when multiplexing is enabled.
    pub multiplex_uplinks: Option<usize>,
    /// Set when the server runs `transport = "plain"` behind a TLS
    /// terminator. The client's TLS session ends at the terminator, so no
    /// shared TLS exporter exists — auth binds to a zero exporter and
    /// anti-replay rests on the nonce + timestamp window alone.
    pub server_plain: Option<bool>,
    /// Seconds a SOCKS UDP association stays alive (default 120).
    pub udp_timeout_secs: Option<u64>,
}

impl ClientConfig {
    pub fn load(path: &Path) -> Result<Self> {
        let text = std::fs::read_to_string(path)
            .with_context(|| format!("reading {}", path.display()))?;
        let cfg: ClientConfig = toml::from_str(&text).context("parsing client config")?;
        anyhow::ensure!(!cfg.password.is_empty(), "password must not be empty");
        Ok(cfg)
    }

    /// The name used for SNI and certificate verification.
    pub fn server_name(&self) -> Result<String> {
        if let Some(s) = &self.sni {
            return Ok(s.clone());
        }
        let host = self
            .server
            .rsplit_once(':')
            .map(|(h, _)| h)
            .unwrap_or(&self.server)
            .trim_start_matches('[')
            .trim_end_matches(']');
        Ok(host.to_string())
    }
}
