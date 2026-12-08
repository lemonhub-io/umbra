//! Umbra server: TLS front (or plain behind a terminator), auth verdict,
//! cover-site splice, proxy dispatch.

use anyhow::{bail, Context, Result};
use std::collections::{hash_map::Entry, HashMap};
use std::io::Cursor;
use std::net::SocketAddr;
use std::path::Path;
use std::sync::Arc;
use std::time::{Duration, Instant};
use tokio::io::{copy_bidirectional, join, split, AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream, UdpSocket};
use tokio::sync::{mpsc, Mutex};
use tokio::task::JoinHandle;
use tokio::time::timeout;
use tokio_rustls::TlsAcceptor;
use umbra_core::mux;
use umbra_core::proto::{self, Address, HeaderVerdict, ReplayCache, Request, UdpPacket};
use umbra_core::tcp;
use umbra_core::tls::exporter;

use crate::config::ServerConfig;
use crate::tls;

const HANDSHAKE_TIMEOUT: Duration = Duration::from_secs(15);
const FALLBACK_CONNECT_TIMEOUT: Duration = Duration::from_secs(10);
// Leave time for the result to reach the client before its 15 s status deadline.
const CONNECT_TIMEOUT: Duration = Duration::from_secs(12);
/// Every UDP endpoint session is reaped after this much silence.
const DEFAULT_UDP_TIMEOUT: Duration = Duration::from_secs(300);

struct Shared {
    keys: Vec<[u8; 32]>,
    user_names: Vec<String>,
    fallback: String,
    replay: Mutex<ReplayCache>,
    udp_timeout: Duration,
}

pub async fn run(cfg: ServerConfig) -> Result<()> {
    let transport = cfg.transport.as_deref().unwrap_or("tls");
    let shared = Arc::new(Shared {
        keys: cfg
            .users
            .iter()
            .map(|u| proto::derive_key(&u.password))
            .collect(),
        user_names: cfg.users.iter().map(|u| u.name.clone()).collect(),
        fallback: cfg.fallback.clone(),
        replay: Mutex::new(ReplayCache::new()),
        udp_timeout: cfg
            .udp_timeout_secs
            .map(Duration::from_secs)
            .unwrap_or(DEFAULT_UDP_TIMEOUT),
    });

    let listener = TcpListener::bind(&cfg.listen)
        .await
        .with_context(|| format!("bind {}", cfg.listen))?;
    tracing::info!("umbra server listening on {} ({transport})", cfg.listen);
    tracing::info!("cover origin: {}", shared.fallback);

    match transport {
        // Plain mode: a real TLS terminator (nginx `stream { proxy_pass }`,
        // stunnel, haproxy) sits in front and provides the public fingerprint.
        // Auth binds to an all-zero exporter; the session binding is provided
        // by the terminator's TLS session instead.
        "plain" => loop {
            let (stream, peer) = match listener.accept().await {
                Ok(v) => v,
                Err(e) => {
                    tracing::warn!("accept: {e}");
                    continue;
                }
            };
            let shared = shared.clone();
            tokio::spawn(async move {
                if let Err(e) = handle_stream(stream, shared, [0u8; proto::EXPORTER_LEN]).await {
                    tracing::debug!("{peer}: {e:#}");
                }
            });
        },
        _ => {
            let acceptor = TlsAcceptor::from(tls::server_config_with_versions(
                Path::new(cfg.cert.as_deref().context("cert required")?),
                Path::new(cfg.key.as_deref().context("key required")?),
                cfg.tls_version.unwrap_or_default(),
            )?);
            loop {
                let (stream, peer) = match listener.accept().await {
                    Ok(v) => v,
                    Err(e) => {
                        tracing::warn!("accept: {e}");
                        continue;
                    }
                };
                let acceptor = acceptor.clone();
                let shared = shared.clone();
                tokio::spawn(async move {
                    if let Err(e) = handle_tls(stream, acceptor, shared).await {
                        tracing::debug!("{peer}: {e:#}");
                    }
                });
            }
        }
    }
}

async fn handle_tls(stream: TcpStream, acceptor: TlsAcceptor, shared: Arc<Shared>) -> Result<()> {
    let _ = stream.set_nodelay(true);
    let tls = match timeout(HANDSHAKE_TIMEOUT, acceptor.accept(stream)).await {
        Ok(Ok(s)) => s,
        Ok(Err(e)) => return Err(e).context("tls handshake"),
        Err(_) => bail!("tls handshake timed out"),
    };
    let session_exporter = exporter(tls.get_ref().1)?;
    handle_stream(tls, shared, session_exporter).await
}

/// The core verdict/dispatch — generic over the transport stream `S`.
async fn handle_stream<S>(mut io: S, shared: Arc<Shared>, exporter: [u8; 32]) -> Result<()>
where
    S: AsyncRead + AsyncWrite + Unpin + Send + 'static,
{
    let (verdict, consumed) =
        proto::read_auth_header(&mut io, &shared.keys, &exporter, &shared.replay).await?;

    match verdict {
        HeaderVerdict::Fallback => splice_fallback(io, &shared.fallback, consumed).await,
        HeaderVerdict::Valid { user, nonce } => {
            let read = proto::read_request_body(&mut io, &shared.keys[user], &exporter, &nonce);
            let request = match timeout(HANDSHAKE_TIMEOUT, read).await {
                Ok(Ok(request)) => request,
                _ => {
                    // Authed but malformed — splice anyway, never reveal.
                    return splice_fallback(io, &shared.fallback, Vec::new()).await;
                }
            };
            let uname = shared.user_names.get(user).map(String::as_str).unwrap_or("?");
            let auth = StatusAuth {
                key: &shared.keys[user],
                exporter: &exporter,
                nonce: &nonce,
            };
            match request {
                Request::Connect { addr, initial_data } => {
                    tracing::info!("user={uname} target={addr}");
                    let status_auth = initial_data.as_ref().map(|_| auth);
                    serve_connect(io, addr, initial_data.unwrap_or_default(), status_auth).await
                }
                Request::UdpAssociate => {
                    tracing::info!("user={uname} UDP associate");
                    serve_udp(io, shared.udp_timeout).await
                }
                Request::Multiplex => {
                    tracing::info!("user={uname} multiplexed uplink");
                    write_status(&mut io, proto::STATUS_OK, Some(auth)).await?;
                    serve_multiplexed(io, uname.to_owned()).await
                }
            }
        }
    }
}

#[derive(Clone, Copy)]
struct StatusAuth<'a> {
    key: &'a [u8; 32],
    exporter: &'a [u8; proto::EXPORTER_LEN],
    nonce: &'a [u8; proto::NONCE_LEN],
}

async fn write_status(
    io: &mut (impl AsyncWrite + Unpin),
    status: u8,
    auth: Option<StatusAuth<'_>>,
) -> Result<()> {
    let mut response = [status; 1 + proto::TAG_LEN];
    let len = if let Some(auth) = auth {
        let tag = proto::connect_status_tag(auth.key, auth.exporter, auth.nonce, status);
        response[1..].copy_from_slice(&tag);
        response.len()
    } else {
        1
    };
    io.write_all(&response[..len]).await?;
    io.flush().await?;
    Ok(())
}

async fn serve_multiplexed<S>(io: S, user: String) -> Result<()>
where
    S: AsyncRead + AsyncWrite + Unpin,
{
    mux::serve(io, move |mut stream| {
        let user = user.clone();
        async move {
            let result = async {
                let addr = timeout(HANDSHAKE_TIMEOUT, Address::decode(&mut stream))
                    .await
                    .context("multiplexed destination timed out")??;
                tracing::info!("user={user} target={addr}");
                serve_connect(stream, addr, Vec::new(), None).await
            }
            .await;
            if let Err(error) = result {
                tracing::debug!("multiplexed stream closed: {error:#}");
            }
        }
    })
    .await
}

/// Forward an unauthenticated (or malformed) connection to the cover origin.
/// `consumed` bytes already pulled from the stream are replayed first so the
/// origin sees the probe's request byte-for-byte.
async fn splice_fallback<S>(mut io: S, fallback: &str, consumed: Vec<u8>) -> Result<()>
where
    S: AsyncRead + AsyncWrite + Unpin + Send,
{
    let mut cover = match timeout(FALLBACK_CONNECT_TIMEOUT, TcpStream::connect(fallback)).await {
        Ok(Ok(s)) => s,
        _ => bail!("cover origin unreachable"),
    };
    if !consumed.is_empty() {
        cover.write_all(&consumed).await?;
    }
    let _ = copy_bidirectional(&mut io, &mut cover).await;
    Ok(())
}

async fn serve_connect<S>(
    mut io: S,
    addr: Address,
    initial_data: Vec<u8>,
    status_auth: Option<StatusAuth<'_>>,
) -> Result<()>
where
    S: AsyncRead + AsyncWrite + Unpin + Send,
{
    let target = addr.connect_tcp(CONNECT_TIMEOUT).await;
    let status = if target.is_ok() {
        proto::STATUS_OK
    } else {
        proto::STATUS_UNREACHABLE
    };
    write_status(&mut io, status, status_auth).await?;
    let Ok(mut target) = target else {
        return Ok(());
    };
    let _ = target.set_nodelay(true);
    let (rd, wr) = split(io);
    let mut relay = join(Cursor::new(initial_data).chain(rd), wr);
    let _ = tcp::relay(&mut relay, &mut target).await;
    Ok(())
}

/// UDP associate: relay framed datagrams through one socket per destination.
async fn serve_udp<S>(mut io: S, idle_timeout: Duration) -> Result<()>
where
    S: AsyncRead + AsyncWrite + Unpin,
{
    io.write_all(&[proto::STATUS_OK]).await?;
    io.flush().await?;
    let (rd, mut wr) = split(io);
    // Keep frame writes owned by the association so expiring a socket cannot
    // interrupt a reply halfway through the stream.
    let (replies, mut incoming) = mpsc::channel(64);
    tokio::select! {
        () = relay_udp_requests(rd, replies, idle_timeout) => Ok(()),
        result = async {
            while let Some(pkt) = incoming.recv().await {
                proto::write_udp_packet(&mut wr, &pkt).await?;
            }
            Ok(())
        } => result,
    }
}

struct UdpSession {
    sock: Arc<UdpSocket>,
    reader: JoinHandle<()>,
    last: Instant,
}

impl Drop for UdpSession {
    fn drop(&mut self) {
        self.reader.abort();
    }
}

async fn relay_udp_requests<R>(mut rd: R, replies: mpsc::Sender<UdpPacket>, idle_timeout: Duration)
where
    R: AsyncRead + Unpin,
{
    let mut sessions: HashMap<Address, UdpSession> = HashMap::new();
    let sweep_interval = idle_timeout.clamp(Duration::from_secs(1), Duration::from_secs(30));
    let mut gc = tokio::time::interval(sweep_interval);
    loop {
        let pkt = {
            // A sweep must not discard bytes already read from a partial frame.
            let read = proto::read_udp_packet(&mut rd);
            tokio::pin!(read);
            loop {
                tokio::select! {
                    pkt = &mut read => break pkt,
                    _ = gc.tick() => sessions.retain(|_, s| s.last.elapsed() < idle_timeout),
                }
            }
        };
        let Ok(pkt) = pkt else {
            break;
        };
        let session = match sessions.entry(pkt.addr) {
            Entry::Occupied(entry) => entry.into_mut(),
            Entry::Vacant(entry) => {
                let Ok(session) = open_udp_session(entry.key(), replies.clone()).await else {
                    continue;
                };
                entry.insert(session)
            }
        };
        session.last = Instant::now();
        let _ = session.sock.send(&pkt.payload).await;
    }
}

async fn open_udp_session(addr: &Address, replies: mpsc::Sender<UdpPacket>) -> Result<UdpSession> {
    let target = addr.resolve().await?;
    let bind = if target.is_ipv6() {
        "[::]:0"
    } else {
        "0.0.0.0:0"
    };
    let sock = Arc::new(UdpSocket::bind(bind).await?);
    sock.connect(target).await?;
    let addr = match target {
        SocketAddr::V4(a) => Address::V4(a.ip().octets(), a.port()),
        SocketAddr::V6(a) => Address::V6(a.ip().octets(), a.port()),
    };
    let recv = sock.clone();
    let reader = tokio::spawn(async move {
        let mut buf = vec![0u8; proto::MAX_UDP_PAYLOAD + 8];
        while let Ok(n) = recv.recv(&mut buf).await {
            if n == 0 {
                continue;
            }
            let pkt = UdpPacket {
                addr: addr.clone(),
                payload: buf[..n].to_vec(),
            };
            if replies.send(pkt).await.is_err() {
                break;
            }
        }
    });
    Ok(UdpSession {
        sock,
        reader,
        last: Instant::now(),
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use tokio::io::{duplex, AsyncReadExt};

    #[tokio::test]
    async fn udp_association_cleans_up_while_another_connection_is_idle() {
        let key = proto::derive_key("test");
        let exporter = [0; proto::EXPORTER_LEN];
        let idle_timeout = Duration::from_secs(1);
        let shared = Arc::new(Shared {
            keys: vec![key],
            user_names: vec!["test".into()],
            fallback: "127.0.0.1:0".into(),
            replay: Mutex::new(ReplayCache::new()),
            udp_timeout: idle_timeout,
        });
        let (_idle_client, idle_server) = duplex(256);
        let idle = handle_stream(idle_server, shared.clone(), exporter);
        tokio::pin!(idle);
        tokio::select! {
            biased;
            _ = &mut idle => panic!("idle connection closed"),
            () = std::future::ready(()) => {}
        }
        assert!(shared.replay.try_lock().is_ok());

        timeout(Duration::from_secs(5), async {
            let target = UdpSocket::bind("127.0.0.1:0").await.unwrap();
            let addr = Address::V4([127, 0, 0, 1], target.local_addr().unwrap().port());
            let (mut client, server) = duplex(256);
            let task = tokio::spawn(handle_stream(server, shared, exporter));
            let request = proto::build_request(
                &key,
                &exporter,
                &[1; proto::NONCE_LEN],
                proto::CMD_UDP_ASSOCIATE,
                &addr,
            );
            client.write_all(&request).await.unwrap();
            assert_eq!(client.read_u8().await.unwrap(), proto::STATUS_OK);
            let pkt = UdpPacket {
                addr,
                payload: b"hello".to_vec(),
            };
            proto::write_udp_packet(&mut client, &pkt).await.unwrap();
            let mut buf = [0; 16];
            let (len, source) = target.recv_from(&mut buf).await.unwrap();
            target.send_to(&buf[..len], source).await.unwrap();
            assert_eq!(
                proto::read_udp_packet(&mut client).await.unwrap().payload,
                pkt.payload
            );

            // Split the next frame across the sweep that releases the first socket.
            let mut frame = Vec::new();
            proto::write_udp_packet(&mut frame, &pkt).await.unwrap();
            client.write_all(&frame[..1]).await.unwrap();
            tokio::time::sleep(2 * idle_timeout).await;
            let bind = SocketAddr::from(([0, 0, 0, 0], source.port()));
            let _released_port = UdpSocket::bind(bind)
                .await
                .expect("expired UDP socket still holds its port");

            client.write_all(&frame[1..]).await.unwrap();
            let (len, reopened) = target.recv_from(&mut buf).await.unwrap();
            assert_ne!(reopened, source);
            assert_eq!(&buf[..len], pkt.payload);
            drop(client);
            task.await.unwrap().unwrap();
        })
        .await
        .expect("UDP association did not release and reopen its destination socket");
    }
}
