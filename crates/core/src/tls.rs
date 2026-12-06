use anyhow::{anyhow, Result};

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
