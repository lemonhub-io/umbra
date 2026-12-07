//! Local SOCKS5 and HTTP listener.

use anyhow::{bail, Context, Result};
use std::time::Duration;
use tokio::net::{TcpListener, TcpStream};
use tokio::time::timeout;

use crate::config::ClientConfig;
use crate::connector::Connector;

pub async fn run(cfg: ClientConfig) -> Result<()> {
    let connector = Connector::new(&cfg)?;
    let listener = TcpListener::bind(&cfg.listen)
        .await
        .with_context(|| format!("bind {}", cfg.listen))?;
    tracing::info!("umbra client on {} (SOCKS5 + HTTP CONNECT)", cfg.listen);
    tracing::info!("uplink {}", cfg.server);

    loop {
        let (mut stream, peer) = match listener.accept().await {
            Ok(v) => v,
            Err(e) => {
                tracing::warn!("accept: {e}");
                continue;
            }
        };
        let connector = connector.clone();
        tokio::spawn(async move {
            if let Err(e) = dispatch(&mut stream, connector).await {
                tracing::debug!("{peer}: {e:#}");
            }
        });
    }
}

/// Auto-detect inbound protocol on the first byte: 0x05 = SOCKS5, else HTTP.
async fn dispatch(stream: &mut TcpStream, connector: Connector) -> Result<()> {
    let mut b = [0u8; 1];
    match timeout(Duration::from_secs(15), stream.peek(&mut b)).await {
        Ok(Ok(1)) => {}
        _ => bail!("inbound peek failed"),
    }
    if b[0] == 0x05 {
        crate::socks::handle(stream, connector).await
    } else {
        crate::http::handle(stream, connector).await
    }
}
