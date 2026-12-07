//! TLS uplink establishment and authenticated tunnel commands.

use anyhow::{bail, Context, Result};
use rand::RngCore;
use rustls::pki_types::ServerName;
use std::sync::Arc;
use std::time::Duration;
use subtle::ConstantTimeEq;
use tokio::io::{copy_bidirectional, AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use tokio::net::TcpStream;
use tokio::time::timeout;
use tokio_rustls::TlsConnector;
use umbra_core::mux;
use umbra_core::proto::{self, Address};
use umbra_core::tcp;
use umbra_core::tls::exporter;

use crate::config::ClientConfig;
use crate::mtls::MiniConnector;
use crate::pool::Pool;
use crate::tls;

const TCP_CONNECT_TIMEOUT: Duration = Duration::from_secs(10);
const TLS_TIMEOUT: Duration = Duration::from_secs(15);
const STATUS_TIMEOUT: Duration = Duration::from_secs(15);
const DEFAULT_UDP_TIMEOUT: Duration = Duration::from_secs(120);

/// Type-erased async stream (rustls TLS or our mimicked mini-TLS).
pub trait AsyncIo: AsyncRead + AsyncWrite + Unpin + Send {}
impl<T: AsyncRead + AsyncWrite + Unpin + Send> AsyncIo for T {}
pub type DynStream = Box<dyn AsyncIo>;

pub(super) struct Tunnel {
    stream: DynStream,
    uplink: Option<mux::Client>,
}

impl Tunnel {
    pub(super) async fn relay(self, downstream: &mut TcpStream) {
        let Self { mut stream, uplink } = self;
        if let Some(uplink) = uplink {
            tokio::select! {
                () = uplink.closed() => {}
                _ = copy_bidirectional(downstream, &mut stream) => {}
            }
        } else {
            let _ = copy_bidirectional(downstream, &mut stream).await;
        }
    }
}

#[derive(Clone)]
pub struct Connector {
    inner: Arc<Inner>,
}

struct Inner {
    tls: TlsClient,
    server: String,
    server_name: ServerName<'static>,
    key: [u8; 32],
    first_flight: bool,
    pool: Option<Pool>,
    /// Server is a `transport = "plain"` backend behind a TLS terminator:
    /// no shared session exporter exists, so auth uses the zero exporter.
    server_plain: bool,
    udp_timeout: Duration,
}

enum TlsClient {
    Mini(MiniConnector),
    Rustls(TlsConnector),
}

impl Connector {
    pub fn new(cfg: &ClientConfig) -> Result<Self> {
        let server_name = ServerName::try_from(cfg.server_name()?)
            .map_err(|e| anyhow::anyhow!("invalid server name: {e}"))?
            .to_owned();
        let fingerprint = cfg.fingerprint.as_deref().unwrap_or("chrome");
        let tls = match fingerprint {
            "chrome" => TlsClient::Mini(MiniConnector::new(tls::client_verify(cfg)?)),
            "rustls" => TlsClient::Rustls(TlsConnector::from(tls::client_config(cfg)?)),
            other => bail!("unknown fingerprint {other:?} (chrome|rustls)"),
        };
        let pool = cfg
            .multiplex
            .unwrap_or(false)
            .then(|| Pool::new(cfg.multiplex_uplinks.unwrap_or(1)))
            .transpose()?;
        Ok(Connector {
            inner: Arc::new(Inner {
                tls,
                server: cfg.server.clone(),
                server_name,
                key: proto::derive_key(&cfg.password),
                first_flight: cfg.first_flight.unwrap_or(false),
                pool,
                server_plain: cfg.server_plain.unwrap_or(false),
                udp_timeout: cfg
                    .udp_timeout_secs
                    .map(Duration::from_secs)
                    .unwrap_or(DEFAULT_UDP_TIMEOUT),
            }),
        })
    }

    pub fn udp_timeout(&self) -> Duration {
        self.inner.udp_timeout
    }

    /// Establish an authenticated Umbra session. Sends the auth header
    /// immediately after the (usually resumed, 1-RTT) handshake.
    async fn session(&self, cmd: u8, addr: &Address, initial_data: &[u8]) -> Result<DynStream> {
        let tcp = tcp::connect(self.inner.server.as_str(), TCP_CONNECT_TIMEOUT)
            .await
            .with_context(|| format!("connect to {}", self.inner.server))?;
        let _ = tcp.set_nodelay(true);

        let (mut stream, exporter) = match &self.inner.tls {
            TlsClient::Mini(mini) => {
                let stream = timeout(TLS_TIMEOUT, mini.connect(tcp, &self.inner.server_name))
                    .await
                    .context("tls handshake timed out")?
                    .context("tls handshake")?;
                tracing::debug!("uplink established (resumed={})", stream.resumed());
                let exporter = exporter(&stream)?;
                (Box::new(stream) as DynStream, exporter)
            }
            TlsClient::Rustls(tls) => {
                let stream = timeout(
                    TLS_TIMEOUT,
                    tls.connect(self.inner.server_name.clone(), tcp),
                )
                .await
                .context("tls handshake timed out")?
                .context("tls handshake")?;
                let exporter = exporter(stream.get_ref().1)?;
                (Box::new(stream) as DynStream, exporter)
            }
        };

        // Behind a TLS terminator the server's auth uses the zero exporter.
        let exporter = if self.inner.server_plain {
            [0u8; proto::EXPORTER_LEN]
        } else {
            exporter
        };

        let mut nonce = [0u8; proto::NONCE_LEN];
        rand::thread_rng().fill_bytes(&mut nonce);
        let first_flight_len = if self.inner.first_flight {
            initial_data.len().min(proto::MAX_CONNECT_DATA)
        } else {
            0
        };
        let req = if first_flight_len > 0 {
            proto::build_connect_data(
                &self.inner.key,
                &exporter,
                &nonce,
                addr,
                &initial_data[..first_flight_len],
            )?
        } else {
            proto::build_request(&self.inner.key, &exporter, &nonce, cmd, addr)
        };
        stream.write_all(&req).await?;
        stream.flush().await?;
        let status = timeout(STATUS_TIMEOUT, async {
            let status = stream.read_u8().await.context("read status")?;
            if first_flight_len > 0 || cmd == proto::CMD_MULTIPLEX {
                let mut tag = [0; proto::TAG_LEN];
                stream.read_exact(&mut tag).await.context("read CONNECT status tag")?;
                let expected = proto::connect_status_tag(&self.inner.key, &exporter, &nonce, status);
                anyhow::ensure!(bool::from(tag.ct_eq(&expected)), "invalid CONNECT status tag");
            }
            Ok::<_, anyhow::Error>(status)
        })
        .await
        .context("status read timed out")??;
        check_status(status)?;
        if first_flight_len < initial_data.len() {
            stream.write_all(&initial_data[first_flight_len..]).await?;
            stream.flush().await?;
        }
        Ok(stream)
    }

    /// CONNECT a TCP tunnel to `addr` through the server.
    pub(super) async fn connect_tcp(&self, addr: &Address) -> Result<Tunnel> {
        self.connect_tcp_with_data(addr, &[]).await
    }

    /// Forward buffered data, using the CONNECT extension when configured.
    pub(super) async fn connect_tcp_with_data(&self, addr: &Address, data: &[u8]) -> Result<Tunnel> {
        match &self.inner.pool {
            Some(pool) => self.multiplexed_tcp(pool, addr, data).await,
            None => Ok(Tunnel {
                stream: self.session(proto::CMD_CONNECT, addr, data).await?,
                uplink: None,
            }),
        }
    }

    async fn multiplexed_tcp(&self, pool: &Pool, addr: &Address, data: &[u8]) -> Result<Tunnel> {
        let dummy = Address::V4([0; 4], 0);
        let mut stream = pool
            .open(
                STATUS_TIMEOUT,
                TCP_CONNECT_TIMEOUT + TLS_TIMEOUT + STATUS_TIMEOUT,
                || self.session(proto::CMD_MULTIPLEX, &dummy, &[]),
            )
            .await?;
        let first_flight_len = if self.inner.first_flight {
            data.len().min(proto::MAX_CONNECT_DATA)
        } else {
            0
        };
        let mut request = Vec::with_capacity(addr.encoded_len() + first_flight_len);
        addr.encode(&mut request);
        request.extend_from_slice(&data[..first_flight_len]);
        timeout(STATUS_TIMEOUT, async {
            stream.write_all(&request).await?;
            stream.flush().await?;
            check_status(stream.read_u8().await?)
        })
        .await
        .context("multiplexed CONNECT timed out")??;
        if first_flight_len < data.len() {
            stream.write_all(&data[first_flight_len..]).await?;
            stream.flush().await?;
        }
        Ok(Tunnel {
            uplink: Some(stream.uplink.clone()),
            stream: Box::new(stream),
        })
    }

    /// Open a UDP-associate channel (framed datagrams follow the status byte).
    pub async fn connect_udp(&self) -> Result<DynStream> {
        // Address field is unused for associations.
        self.session(proto::CMD_UDP_ASSOCIATE, &Address::V4([0, 0, 0, 0], 0), &[])
            .await
    }
}

fn check_status(status: u8) -> Result<()> {
    match status {
        proto::STATUS_OK => Ok(()),
        proto::STATUS_UNREACHABLE => bail!("server: target unreachable"),
        s => bail!("server: unexpected status {s:#x}"),
    }
}
