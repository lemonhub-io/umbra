//! Umbra client: local mixed SOCKS5/HTTP inbound -> authenticated TLS uplink.

use anyhow::{bail, Context, Result};
use rand::RngCore;
use rustls::pki_types::ServerName;
use std::io;
use std::pin::Pin;
use std::sync::Arc;
use std::task::{Context as TaskContext, Poll};
use std::time::Duration;
use subtle::ConstantTimeEq;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, ReadBuf};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::{Mutex, OwnedSemaphorePermit, Semaphore};
use tokio::time::timeout;
use tokio_rustls::TlsConnector;
use umbra_core::mux;
use umbra_core::proto::{self, Address};
use umbra_core::tcp;
use umbra_core::tls::exporter;

use crate::config::ClientConfig;
use crate::mtls::MiniConnector;
use crate::tls;

const TCP_CONNECT_TIMEOUT: Duration = Duration::from_secs(10);
const TLS_TIMEOUT: Duration = Duration::from_secs(15);
const STATUS_TIMEOUT: Duration = Duration::from_secs(15);
const DEFAULT_UDP_TIMEOUT: Duration = Duration::from_secs(120);

/// Type-erased async stream (rustls TLS or our mimicked mini-TLS).
pub trait AsyncIo: AsyncRead + AsyncWrite + Unpin + Send {}
impl<T: AsyncRead + AsyncWrite + Unpin + Send> AsyncIo for T {}
pub type DynStream = Box<dyn AsyncIo>;

#[derive(Clone)]
pub struct Connector {
    inner: Arc<Inner>,
}

struct Inner {
    rustls: Option<TlsConnector>,
    mini: Option<MiniConnector>,
    server: String,
    server_name: ServerName<'static>,
    key: [u8; 32],
    first_flight: bool,
    mux: Option<MuxState>,
    /// Server is a `transport = "plain"` backend behind a TLS terminator:
    /// no shared session exporter exists, so auth uses the zero exporter.
    server_plain: bool,
    udp_timeout: Duration,
}

struct MuxState {
    link: Mutex<Option<mux::Client>>,
    slots: Arc<Semaphore>,
}

struct MuxStream {
    inner: mux::Stream,
    _slot: OwnedSemaphorePermit,
}

impl AsyncRead for MuxStream {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut TaskContext<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        Pin::new(&mut self.inner).poll_read(cx, buf)
    }
}

impl AsyncWrite for MuxStream {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut TaskContext<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        Pin::new(&mut self.inner).poll_write(cx, buf)
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut TaskContext<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.inner).poll_flush(cx)
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut TaskContext<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.inner).poll_shutdown(cx)
    }
}

impl Connector {
    pub fn new(cfg: &ClientConfig) -> Result<Self> {
        let server_name = ServerName::try_from(cfg.server_name()?)
            .map_err(|e| anyhow::anyhow!("invalid server name: {e}"))?
            .to_owned();
        let fingerprint = cfg.fingerprint.as_deref().unwrap_or("chrome");
        let (rustls, mini) = match fingerprint {
            "chrome" => (
                None,
                Some(MiniConnector::new(tls::client_verify(cfg)?)),
            ),
            "rustls" => (
                Some(TlsConnector::from(tls::client_config(cfg)?)),
                None,
            ),
            other => bail!("unknown fingerprint {other:?} (chrome|rustls)"),
        };
        Ok(Connector {
            inner: Arc::new(Inner {
                rustls,
                mini,
                server: cfg.server.clone(),
                server_name,
                key: proto::derive_key(&cfg.password),
                first_flight: cfg.first_flight.unwrap_or(false),
                mux: cfg.multiplex.unwrap_or(false).then(|| MuxState {
                    link: Mutex::new(None),
                    slots: Arc::new(Semaphore::new(mux::ACTIVE_STREAMS)),
                }),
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

        let (mut stream, exporter) = if let Some(mini) = &self.inner.mini {
            let t = match timeout(
                TLS_TIMEOUT,
                mini.connect(tcp, &self.inner.server_name),
            )
            .await
            {
                Ok(Ok(s)) => s,
                Ok(Err(e)) => return Err(e).context("tls handshake"),
                Err(_) => bail!("tls handshake timed out"),
            };
            tracing::debug!("uplink established (resumed={})", t.resumed());
            let e = exporter(&t)?;
            (Box::new(t) as DynStream, e)
        } else {
            let t = match timeout(
                TLS_TIMEOUT,
                self.inner
                    .rustls
                    .as_ref()
                    .unwrap()
                    .connect(self.inner.server_name.clone(), tcp),
            )
            .await
            {
                Ok(Ok(s)) => s,
                Ok(Err(e)) => return Err(e).context("tls handshake"),
                Err(_) => bail!("tls handshake timed out"),
            };
            let e = exporter(t.get_ref().1)?;
            (Box::new(t) as DynStream, e)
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
    pub async fn connect_tcp(&self, addr: &Address) -> Result<DynStream> {
        self.connect_tcp_with_data(addr, &[]).await
    }

    /// Forward buffered data, using the CONNECT extension when configured.
    pub async fn connect_tcp_with_data(&self, addr: &Address, data: &[u8]) -> Result<DynStream> {
        match &self.inner.mux {
            Some(state) => self.multiplexed_tcp(state, addr, data).await,
            None => self.session(proto::CMD_CONNECT, addr, data).await,
        }
    }

    async fn open_substream(&self, state: &MuxState) -> Result<MuxStream> {
        let slot = timeout(STATUS_TIMEOUT, state.slots.clone().acquire_owned())
            .await
            .context("multiplexed uplink is busy")??;

        timeout(TCP_CONNECT_TIMEOUT + TLS_TIMEOUT + STATUS_TIMEOUT, async {
            // Reopen a dead uplink only while no destination or payload has
            // been sent on the logical stream.
            for _ in 0..2 {
                let link = {
                    let mut current = state.link.lock().await;
                    if let Some(link) = current.as_ref().filter(|link| !link.is_closed()) {
                        link.clone()
                    } else {
                        let dummy = Address::V4([0; 4], 0);
                        let io = self.session(proto::CMD_MULTIPLEX, &dummy, &[]).await?;
                        let link = mux::Client::start(io);
                        *current = Some(link.clone());
                        link
                    }
                };
                if let Some(stream) = link.open().await {
                    return Ok(MuxStream { inner: stream, _slot: slot });
                }
            }
            bail!("multiplexed uplink closed before opening a stream");
        })
        .await
        .context("opening multiplexed stream timed out")?
    }

    async fn multiplexed_tcp(
        &self,
        state: &MuxState,
        addr: &Address,
        data: &[u8],
    ) -> Result<DynStream> {
        let mut stream = self.open_substream(state).await?;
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
        Ok(Box::new(stream))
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
