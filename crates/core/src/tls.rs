use anyhow::{anyhow, Result};
use rustls::{version, SupportedProtocolVersion};
use serde::Deserialize;

static BOTH_VERSIONS: &[&SupportedProtocolVersion] = &[&version::TLS13, &version::TLS12];
static TLS12_ONLY: &[&SupportedProtocolVersion] = &[&version::TLS12];
static TLS13_ONLY: &[&SupportedProtocolVersion] = &[&version::TLS13];

#[derive(Clone, Copy, Debug, Default, Deserialize, Eq, PartialEq)]
pub enum VersionPolicy {
    #[default]
    #[serde(rename = "auto")]
    Auto,
    #[serde(rename = "1.2")]
    Tls12,
    #[serde(rename = "1.3")]
    Tls13,
}

impl VersionPolicy {
    pub fn supported(self) -> &'static [&'static SupportedProtocolVersion] {
        match self {
            Self::Auto => BOTH_VERSIONS,
            Self::Tls12 => TLS12_ONLY,
            Self::Tls13 => TLS13_ONLY,
        }
    }
}

/// Install the ring crypto provider (idempotent).
pub fn install_provider() {
    let _ = rustls::crypto::ring::default_provider().install_default();
}

/// The TLS exporter (RFC 5705 / RFC 8446 §7.5) binds our auth header to the
/// exact TLS session it rides in — this is what makes replayed headers useless.
pub fn exporter(conn: &impl Exportable) -> Result<[u8; crate::proto::EXPORTER_LEN]> {
    conn.keying_material(crate::proto::EXPORTER_LABEL.as_bytes(), None)
}

pub trait Exportable {
    fn keying_material(
        &self,
        label: &[u8],
        context: Option<&[u8]>,
    ) -> Result<[u8; crate::proto::EXPORTER_LEN]>;
}

impl Exportable for rustls::ServerConnection {
    fn keying_material(
        &self,
        label: &[u8],
        context: Option<&[u8]>,
    ) -> Result<[u8; crate::proto::EXPORTER_LEN]> {
        let mut out = [0u8; crate::proto::EXPORTER_LEN];
        self.export_keying_material(&mut out, label, context)
            .map_err(|e| anyhow!("tls exporter: {e}"))?;
        Ok(out)
    }
}

impl Exportable for rustls::ClientConnection {
    fn keying_material(
        &self,
        label: &[u8],
        context: Option<&[u8]>,
    ) -> Result<[u8; crate::proto::EXPORTER_LEN]> {
        let mut out = [0u8; crate::proto::EXPORTER_LEN];
        self.export_keying_material(&mut out, label, context)
            .map_err(|e| anyhow!("tls exporter: {e}"))?;
        Ok(out)
    }
}
