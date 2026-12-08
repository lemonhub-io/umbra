//! End-to-end tests: real TLS, real sockets, real SOCKS5/HTTP flows.
//!
//!   - proxied TCP via SOCKS5 through an authenticated session
//!   - proxied UDP datagrams via SOCKS5 UDP ASSOCIATE
//!   - cover-site splice: garbage-in-TLS and replayed auth headers must get
//!     a real HTTP response (the anti-probing property)

use std::net::SocketAddr;
use std::path::{Path, PathBuf};
use std::time::Duration;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream, UdpSocket};

use umbra_client::{self as client, ClientConfig};
use umbra_core::proto::{self, Address};
use umbra_core::tls;
use umbra_server::{self as server, ServerConfig, UserEntry};

const PASSWORD: &str = "test-secret";

fn tmpdir() -> PathBuf {
    static N: std::sync::atomic::AtomicUsize = std::sync::atomic::AtomicUsize::new(0);
    let n = N.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
    let d = std::env::temp_dir().join(format!("umbra-itest-{}-{n}", std::process::id()));
    std::fs::create_dir_all(&d).unwrap();
    d
}

/// Grab a free TCP port (TOCTOU-safe enough for tests).
async fn free_port() -> u16 {
    TcpListener::bind("127.0.0.1:0")
        .await
        .unwrap()
        .local_addr()
        .unwrap()
        .port()
}

/// Wait until a TCP port accepts connections.
async fn wait_port(port: u16) {
    for _ in 0..100 {
        if TcpStream::connect(("127.0.0.1", port)).await.is_ok() {
            return;
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    panic!("port {port} never came up");
}

/// Echo server (TCP): returns everything it receives.
fn spawn_tcp_echo() -> tokio::task::JoinHandle<u16> {
    tokio::spawn(async {
        let l = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = l.local_addr().unwrap().port();
        tokio::spawn(async move {
            loop {
                let (mut s, _) = l.accept().await.unwrap();
                tokio::spawn(async move {
                    let mut b = [0u8; 8192];
                    while let Ok(n) = s.read(&mut b).await {
                        if n == 0 || s.write_all(&b[..n]).await.is_err() {
                            break;
                        }
                    }
                });
            }
        });
        port
    })
}

/// Echo server (UDP): returns every datagram.
fn spawn_udp_echo() -> tokio::task::JoinHandle<u16> {
    tokio::spawn(async {
        let s = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let port = s.local_addr().unwrap().port();
        tokio::spawn(async move {
            let mut b = [0u8; 65536];
            loop {
                let (n, from) = s.recv_from(&mut b).await.unwrap();
                let _ = s.send_to(&b[..n], from).await;
            }
        });
        port
    })
}

/// Cover origin: replies HTTP 200 to any request, then keeps the conn open.
fn spawn_cover() -> tokio::task::JoinHandle<u16> {
    tokio::spawn(async {
        let l = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = l.local_addr().unwrap().port();
        tokio::spawn(async move {
            loop {
                let (mut s, _) = l.accept().await.unwrap();
                tokio::spawn(async move {
                    let mut b = [0u8; 8192];
                    while let Ok(n) = s.read(&mut b).await {
                        if n == 0 {
                            break;
                        }
                        let resp = b"HTTP/1.1 200 OK\r\nContent-Length: 7\r\nContent-Type: text/html\r\n\r\nwelcome";
                        if s.write_all(resp).await.is_err() {
                            break;
                        }
                    }
                });
            }
        });
        port
    })
}

struct Fixture {
    server_port: u16,
    socks_port: u16,
    cert_pin_hex: String,
}

async fn fixture() -> Fixture {
    fixture_fp(None).await
}

async fn fixture_fp(fingerprint: Option<&str>) -> Fixture {
    let dir = tmpdir();
    let cert = dir.join("cert.pem");
    let key = dir.join("key.pem");
    let pin = server::tls::generate_self_signed("localhost", &cert, &key).unwrap();

    let server_port = free_port().await;
    let socks_port = free_port().await;
    let cover_port = spawn_cover().await.unwrap();

    let scfg = ServerConfig {
        listen: format!("127.0.0.1:{server_port}"),
        transport: None,
        tls_version: None,
        cert: Some(cert.to_string_lossy().into()),
        key: Some(key.to_string_lossy().into()),
        fallback: format!("127.0.0.1:{cover_port}"),
        users: vec![UserEntry {
            name: "u1".into(),
            password: PASSWORD.into(),
        }],
        udp_timeout_secs: Some(60),
    };
    tokio::spawn(server::run(scfg));

    let ccfg = ClientConfig {
        listen: format!("127.0.0.1:{socks_port}"),
        server: format!("127.0.0.1:{server_port}"),
        password: PASSWORD.into(),
        sni: Some("localhost".into()),
        pinned_cert_sha256: Some(hex::encode(pin)),
        insecure: None,
        fingerprint: fingerprint.map(String::from),
        tls_version: None,
        first_flight: None,
        multiplex: None,
        multiplex_uplinks: None,
        server_plain: None,
        udp_timeout_secs: Some(60),
    };
    tokio::spawn(client::run(ccfg));

    wait_port(server_port).await;
    wait_port(socks_port).await;
    Fixture {
        server_port,
        socks_port,
        cert_pin_hex: hex::encode(pin),
    }
}

/// Perform the SOCKS5 greeting + CONNECT to `addr`, return the open stream.
async fn socks_connect(socks_port: u16, addr: &[u8]) -> TcpStream {
    let mut s = TcpStream::connect(("127.0.0.1", socks_port)).await.unwrap();
    s.write_all(&[0x05, 0x01, 0x00]).await.unwrap();
    let mut r = [0u8; 2];
    s.read_exact(&mut r).await.unwrap();
    assert_eq!(r, [0x05, 0x00]);
    let mut req = vec![0x05, 0x01, 0x00];
    req.extend_from_slice(addr);
    s.write_all(&req).await.unwrap();
    // reply: ver rep rsv atyp bnd(4) port(2)
    let mut hdr = [0u8; 4];
    s.read_exact(&mut hdr).await.unwrap();
    assert_eq!(hdr[0], 0x05);
    assert_eq!(hdr[1], 0x00, "socks connect failed, rep={:#x}", hdr[1]);
    let rest = match hdr[3] {
        0x01 => 6,
        0x04 => 18,
        _ => panic!("bad atyp"),
    };
    let mut b = vec![0u8; rest];
    s.read_exact(&mut b).await.unwrap();
    s
}

fn v4_addr(ip: [u8; 4], port: u16) -> Vec<u8> {
    let mut v = vec![0x01];
    v.extend_from_slice(&ip);
    v.extend_from_slice(&port.to_be_bytes());
    v
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn test_tcp_via_socks() {
    tls::install_provider();
    let echo_port = spawn_tcp_echo().await.unwrap();
    let f = fixture().await;

    let mut s = socks_connect(f.socks_port, &v4_addr([127, 0, 0, 1], echo_port)).await;
    s.write_all(b"hello umbra").await.unwrap();
    let mut buf = [0u8; 64];
    let n = s.read(&mut buf).await.unwrap();
    assert_eq!(&buf[..n], b"hello umbra");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn test_tcp_via_domain() {
    tls::install_provider();
    let echo_port = spawn_tcp_echo().await.unwrap();
    let f = fixture().await;

    // CONNECT via domain name "localhost" exercises the domain path.
    let mut req = vec![0x03, 9];
    req.extend_from_slice(b"localhost");
    req.extend_from_slice(&echo_port.to_be_bytes());
    let mut s = socks_connect(f.socks_port, &req).await;
    s.write_all(b"domain path ok").await.unwrap();
    let mut buf = [0u8; 64];
    let n = s.read(&mut buf).await.unwrap();
    assert_eq!(&buf[..n], b"domain path ok");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn test_udp_via_socks() {
    tls::install_provider();
    let echo_port = spawn_udp_echo().await.unwrap();
    let f = fixture().await;

    // UDP ASSOCIATE
    let mut ctl = TcpStream::connect(("127.0.0.1", f.socks_port)).await.unwrap();
    ctl.write_all(&[0x05, 0x01, 0x00]).await.unwrap();
    let mut r = [0u8; 2];
    ctl.read_exact(&mut r).await.unwrap();
    let mut req = vec![0x05, 0x03, 0x00];
    req.extend_from_slice(&v4_addr([0, 0, 0, 0], 0));
    ctl.write_all(&req).await.unwrap();
    let mut hdr = [0u8; 10];
    ctl.read_exact(&mut hdr).await.unwrap();
    assert_eq!(hdr[1], 0x00);
    let relay = SocketAddr::from(([127, 0, 0, 1], u16::from_be_bytes([hdr[8], hdr[9]])));

    // SOCKS UDP request to the echo server
    let udp = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let mut dgram = vec![0x00, 0x00, 0x00];
    dgram.extend_from_slice(&v4_addr([127, 0, 0, 1], echo_port));
    dgram.extend_from_slice(b"udp-works");
    udp.send_to(&dgram, relay).await.unwrap();

    let mut buf = [0u8; 128];
    let (n, _) = tokio::time::timeout(Duration::from_secs(10), udp.recv_from(&mut buf))
        .await
        .unwrap()
        .unwrap();
    // reply: RSV(2) FRAG ATYP+ADDR+PORT payload
    assert_eq!(&buf[n - 9..n], b"udp-works");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn test_http_connect() {
    tls::install_provider();
    let echo_port = spawn_tcp_echo().await.unwrap();
    let f = fixture().await;

    let mut s = TcpStream::connect(("127.0.0.1", f.socks_port)).await.unwrap();
    let req = format!(
        "CONNECT 127.0.0.1:{echo_port} HTTP/1.1\r\nHost: 127.0.0.1:{echo_port}\r\n\r\n"
    );
    s.write_all(req.as_bytes()).await.unwrap();
    let mut buf = vec![0u8; 512];
    let n = s.read(&mut buf).await.unwrap();
    assert!(buf[..n].starts_with(b"HTTP/1.1 200"));
    s.write_all(b"via-http").await.unwrap();
    let n = s.read(&mut buf).await.unwrap();
    assert_eq!(&buf[..n], b"via-http");
}

#[tokio::test]
async fn test_http_forward_sends_before_status() {
    tls::install_provider();
    let dir = tmpdir();
    let cert = dir.join("cert.pem");
    let key = dir.join("key.pem");
    let pin = server::tls::generate_self_signed("localhost", &cert, &key).unwrap();
    let acceptor = tokio_rustls::TlsAcceptor::from(server::tls::server_config(&cert, &key).unwrap());
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let server_addr = listener.local_addr().unwrap();
    let local_port = free_port().await;
    let proxy = tokio::spawn(client::run(ClientConfig {
        listen: format!("127.0.0.1:{local_port}"),
        server: server_addr.to_string(),
        password: PASSWORD.into(),
        sni: Some("localhost".into()),
        pinned_cert_sha256: Some(hex::encode(pin)),
        insecure: None,
        fingerprint: None,
        tls_version: None,
        first_flight: Some(true),
        multiplex: None,
        multiplex_uplinks: None,
        server_plain: None,
        udp_timeout_secs: None,
    }));

    let headers = format!(
        "HTTP/1.1\r\nHost: example.test\r\nX-Pad: {}\r\n\r\n",
        "x".repeat(16_280),
    );
    let request = format!("GET http://example.test/path {headers}");
    let expected_head = format!("GET /path {headers}");
    let expected_addr = Address::Domain("example.test".into(), 80);
    assert!(request.len() <= 16 * 1024);
    assert!(proto::AUTH_HEADER_LEN + 1 + expected_addr.encoded_len() + expected_head.len() > 16 * 1024);
    let body: Vec<u8> = (0..32 * 1024).map(|n| n as u8).collect();
    let mut response = format!(
        "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
        body.len(),
    )
    .into_bytes();
    response.extend_from_slice(&body);
    let expected_response = response.clone();

    tokio::time::timeout(Duration::from_secs(5), async {
        wait_port(local_port).await;
        let mut local = TcpStream::connect(("127.0.0.1", local_port)).await.unwrap();
        local.write_all(request.as_bytes()).await.unwrap();

        let (socket, _) = listener.accept().await.unwrap();
        let mut upstream = acceptor.accept(socket).await.unwrap();
        let exporter = tls::exporter(upstream.get_ref().1).unwrap();
        let replay = tokio::sync::Mutex::new(proto::ReplayCache::new());
        let key = proto::derive_key(PASSWORD);
        let (verdict, _) = proto::read_auth_header(&mut upstream, &[key], &exporter, &replay)
            .await
            .unwrap();
        let proto::HeaderVerdict::Valid { user: 0, nonce } = verdict else {
            panic!("CONNECT authentication failed");
        };
        // The client must send the protected request before receiving the status.
        let request = proto::read_request_body(&mut upstream, &key, &exporter, &nonce)
            .await
            .unwrap();
        let proto::Request::Connect { addr, initial_data: Some(data) } = request else {
            panic!("client did not send protected CONNECT data");
        };
        assert_eq!(addr, expected_addr);
        assert_eq!(data, expected_head.as_bytes());
        upstream.write_u8(proto::STATUS_OK).await.unwrap();
        let tag = proto::connect_status_tag(&key, &exporter, &nonce, proto::STATUS_OK);
        upstream.write_all(&tag).await.unwrap();
        upstream.write_all(&response).await.unwrap();
        upstream.shutdown().await.unwrap();

        let mut received_response = vec![0; expected_response.len()];
        local.read_exact(&mut received_response).await.unwrap();
        assert_eq!(received_response, expected_response);
    })
    .await
    .expect("HTTP request did not arrive before connection status");
    proxy.abort();
}

#[tokio::test]
async fn test_tls_version_transition_reuses_uplink() {
    use std::sync::atomic::{AtomicU16, Ordering};
    use std::sync::Arc;
    use tokio::time::timeout;
    use umbra_core::tls::VersionPolicy;

    tls::install_provider();
    let dir = tmpdir();
    let cert = dir.join("cert.pem");
    let key = dir.join("key.pem");
    let pin = server::tls::generate_self_signed("localhost", &cert, &key).unwrap();
    let cover_port = spawn_cover().await.unwrap();
    let echo_port = spawn_tcp_echo().await.unwrap();

    let mut ports = Vec::new();
    for version in [VersionPolicy::Tls13, VersionPolicy::Tls12] {
        let port = free_port().await;
        tokio::spawn(server::run(ServerConfig {
            listen: format!("127.0.0.1:{port}"),
            transport: None,
            tls_version: Some(version),
            cert: Some(cert.to_string_lossy().into()),
            key: Some(key.to_string_lossy().into()),
            fallback: format!("127.0.0.1:{cover_port}"),
            users: vec![UserEntry { name: "u1".into(), password: PASSWORD.into() }],
            udp_timeout_secs: None,
        }));
        wait_port(port).await;
        ports.push(port);
    }

    let front = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let server_addr = front.local_addr().unwrap();
    let route = Arc::new(AtomicU16::new(ports[0]));
    let backend = route.clone();
    let (accept, mut uplinks) = tokio::sync::mpsc::channel(8);
    tokio::spawn(async move {
        while let Ok((mut incoming, _)) = front.accept().await {
            let port = backend.load(Ordering::Relaxed);
            let mut outgoing = TcpStream::connect(("127.0.0.1", port)).await.unwrap();
            let relay = tokio::spawn(async move {
                let _ = tokio::io::copy_bidirectional(&mut incoming, &mut outgoing).await;
            });
            accept.send(relay.abort_handle()).await.unwrap();
        }
    });

    let socks_port = free_port().await;
    tokio::spawn(client::run(ClientConfig {
        listen: format!("127.0.0.1:{socks_port}"),
        server: server_addr.to_string(),
        password: PASSWORD.into(),
        sni: Some("localhost".into()),
        pinned_cert_sha256: Some(hex::encode(pin)),
        insecure: None,
        fingerprint: None,
        tls_version: None,
        first_flight: None,
        multiplex: Some(true),
        multiplex_uplinks: None,
        server_plain: None,
        udp_timeout_secs: None,
    }));
    let target = v4_addr([127, 0, 0, 1], echo_port);
    let payload: Vec<u8> = (0..64 * 1024).map(|byte| byte as u8).collect();
    async fn echo(stream: &mut TcpStream, payload: &[u8]) {
        stream.write_all(payload).await.unwrap();
        let mut returned = vec![0; payload.len()];
        stream.read_exact(&mut returned).await.unwrap();
        assert_eq!(returned, payload);
    }

    timeout(Duration::from_secs(8), async {
        wait_port(socks_port).await;
        let mut tls13 = socks_connect(socks_port, &target).await;
        let first_uplink = uplinks.recv().await.unwrap();
        echo(&mut tls13, &payload).await;

        route.store(ports[1], Ordering::Relaxed);
        first_uplink.abort();
        assert!(tls13.read_u8().await.is_err());

        let mut tls12 = socks_connect(socks_port, &target).await;
        let _version_probe = uplinks.recv().await.unwrap();
        let resumed_uplink = uplinks.recv().await.unwrap();
        echo(&mut tls12, &payload).await;
        let mut shared = socks_connect(socks_port, &target).await;
        echo(&mut shared, &payload).await;
        assert!(uplinks.try_recv().is_err(), "the TLS 1.2 uplink should be shared");

        resumed_uplink.abort();
        assert!(shared.read_u8().await.is_err());
        let mut reconnected = socks_connect(socks_port, &target).await;
        let _standard_uplink = uplinks.recv().await.unwrap();
        echo(&mut reconnected, &payload).await;
        assert!(uplinks.try_recv().is_err(), "a known TLS 1.2 peer should dial only once");
    })
    .await
    .expect("the client must authenticate and transfer data across both TLS versions");
}

#[tokio::test]
async fn test_multiplex_uplink_failure_isolation() {
    use tokio::time::timeout;

    tls::install_provider();
    let f = fixture().await;
    let backend_port = f.server_port;
    let socks_port = free_port().await;
    let uplink_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let uplink_addr = uplink_listener.local_addr().unwrap();
    let (accepted, mut uplinks) = tokio::sync::mpsc::channel(3);
    tokio::spawn(async move {
        while let Ok((mut downstream, _)) = uplink_listener.accept().await {
            let mut upstream = TcpStream::connect(("127.0.0.1", backend_port)).await.unwrap();
            let relay = tokio::spawn(async move {
                let _ = tokio::io::copy_bidirectional(&mut downstream, &mut upstream).await;
            });
            accepted.send(relay.abort_handle()).await.unwrap();
        }
    });
    tokio::spawn(client::run(ClientConfig {
        listen: format!("127.0.0.1:{socks_port}"),
        server: uplink_addr.to_string(),
        password: PASSWORD.into(),
        sni: Some("localhost".into()),
        pinned_cert_sha256: Some(f.cert_pin_hex),
        insecure: None,
        fingerprint: None,
        tls_version: None,
        first_flight: None,
        multiplex: Some(true),
        multiplex_uplinks: Some(2),
        server_plain: None,
        udp_timeout_secs: None,
    }));

    let origin = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = v4_addr([127, 0, 0, 1], origin.local_addr().unwrap().port());
    let (origin_closed, mut closures) = tokio::sync::mpsc::unbounded_channel();
    tokio::spawn(async move {
        while let Ok((mut stream, _)) = origin.accept().await {
            let origin_closed = origin_closed.clone();
            tokio::spawn(async move {
                let (mut read, mut write) = stream.split();
                let _ = tokio::io::copy(&mut read, &mut write).await;
                let _ = origin_closed.send(());
            });
        }
    });

    let step = Duration::from_secs(2);
    timeout(Duration::from_secs(8), async {
        wait_port(socks_port).await;
        let mut first = socks_connect(socks_port, &addr).await;
        let failed_uplink = uplinks.recv().await.unwrap();
        let mut surviving = socks_connect(socks_port, &addr).await;
        let _surviving_uplink = timeout(step, uplinks.recv())
            .await
            .expect("parallel tunnels must use independent uplinks")
            .unwrap();

        failed_uplink.abort();
        assert!(timeout(step, first.read_u8())
            .await
            .expect("failed uplink must close the local TCP tunnel")
            .is_err());
        timeout(step, closures.recv())
            .await
            .expect("failed uplink must close its target socket")
            .unwrap();

        surviving.write_u8(2).await.unwrap();
        assert_eq!(surviving.read_u8().await.unwrap(), 2);

        let mut replacement = socks_connect(socks_port, &addr).await;
        let _replacement_uplink = timeout(step, uplinks.recv())
            .await
            .expect("failed uplink must release its reservation for replacement")
            .unwrap();
        replacement.write_u8(3).await.unwrap();
        assert_eq!(replacement.read_u8().await.unwrap(), 3);
    })
    .await
    .expect("uplink failure must preserve the other stream and allow a new one");
}

/// A raw TLS client (no Umbra auth) must receive the cover site's response —
/// this is the core anti-probing guarantee.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn test_probe_gets_cover() {
    tls::install_provider();
    let f = fixture().await;

    let cfg = ClientConfig {
        listen: "127.0.0.1:0".into(),
        server: format!("127.0.0.1:{}", f.server_port),
        password: "wrong-or-unused".into(),
        sni: Some("localhost".into()),
        pinned_cert_sha256: Some(f.cert_pin_hex.clone()),
        insecure: None,
        fingerprint: None,
        tls_version: None,
        first_flight: None,
        multiplex: None,
        multiplex_uplinks: None,
        server_plain: None,
        udp_timeout_secs: None,
    };
    let connector =
        tokio_rustls::TlsConnector::from(client::tls::client_config(&cfg).unwrap());
    let tcp = TcpStream::connect(("127.0.0.1", f.server_port)).await.unwrap();
    let name = rustls::pki_types::ServerName::try_from("localhost").unwrap().to_owned();
    let mut t = connector.connect(name, tcp).await.unwrap();
    t.write_all(b"GET / HTTP/1.1\r\nHost: localhost\r\n\r\n")
        .await
        .unwrap();
    let mut buf = vec![0u8; 512];
    let n = t.read(&mut buf).await.unwrap();
    assert!(
        buf[..n].starts_with(b"HTTP/1.1 200"),
        "probe should get cover response, got: {:?}",
        String::from_utf8_lossy(&buf[..n])
    );
}

/// Replaying a captured auth header on a fresh TLS session must NOT proxy —
/// the exporter binding makes the tag invalid, so we fall back to cover.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn test_replay_gets_cover() {
    tls::install_provider();
    let echo_port = spawn_tcp_echo().await.unwrap();
    let f = fixture().await;

    // Capture a valid request header from a real session.
    let good = {
        let mut s = socks_connect(f.socks_port, &v4_addr([127, 0, 0, 1], echo_port)).await;
        s.write_all(b"x").await.unwrap();
        s
    };
    drop(good);

    // Manually replay the *same request bytes* on a new TLS session:
    // rebuild what a "captured" header looks like by making one ourselves.
    let cfg = ClientConfig {
        listen: "127.0.0.1:0".into(),
        server: format!("127.0.0.1:{}", f.server_port),
        password: PASSWORD.into(),
        sni: Some("localhost".into()),
        pinned_cert_sha256: Some(f.cert_pin_hex.clone()),
        insecure: None,
        fingerprint: None,
        tls_version: None,
        first_flight: None,
        multiplex: None,
        multiplex_uplinks: None,
        server_plain: None,
        udp_timeout_secs: None,
    };
    let connector =
        tokio_rustls::TlsConnector::from(client::tls::client_config(&cfg).unwrap());

    // Session A: produce a real request, learn its header bytes.
    let (hdr_bytes, http_probe_port) = {
        let tcp = TcpStream::connect(("127.0.0.1", f.server_port)).await.unwrap();
        let name = rustls::pki_types::ServerName::try_from("localhost").unwrap().to_owned();
        let mut t = connector.connect(name, tcp).await.unwrap();
        let exporter = tls::exporter(t.get_ref().1).unwrap();
        let nonce = [7u8; proto::NONCE_LEN];
        let req = proto::build_request(
            &proto::derive_key(PASSWORD),
            &exporter,
            &nonce,
            proto::CMD_CONNECT,
            &Address::V4([127, 0, 0, 1], echo_port),
        );
        t.write_all(&req).await.unwrap();
        let mut st = [0u8; 1];
        t.read_exact(&mut st).await.unwrap();
        assert_eq!(st[0], proto::STATUS_OK);
        (req, 0u16)
    };
    let _ = http_probe_port;

    // Session B: replay hdr_bytes verbatim. Different exporter -> invalid tag.
    let tcp = TcpStream::connect(("127.0.0.1", f.server_port)).await.unwrap();
    let name = rustls::pki_types::ServerName::try_from("localhost").unwrap().to_owned();
    let mut t = connector.connect(name, tcp).await.unwrap();
    t.write_all(&hdr_bytes).await.unwrap();
    // Server should splice to cover: cover responds to garbage with 200.
    let mut buf = vec![0u8; 512];
    let n = tokio::time::timeout(Duration::from_secs(10), t.read(&mut buf))
        .await
        .unwrap()
        .unwrap();
    assert!(
        buf[..n].starts_with(b"HTTP/1.1 200"),
        "replayed header must hit cover, got {:?}",
        String::from_utf8_lossy(&buf[..n])
    );
}

/// Wrong password = unauthenticated = cover site.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn test_wrong_password_gets_cover() {
    tls::install_provider();
    let echo_port = spawn_tcp_echo().await.unwrap();
    let f = fixture().await;

    let cfg = ClientConfig {
        listen: "127.0.0.1:0".into(),
        server: format!("127.0.0.1:{}", f.server_port),
        password: "definitely-wrong".into(),
        sni: Some("localhost".into()),
        pinned_cert_sha256: Some(f.cert_pin_hex.clone()),
        insecure: None,
        fingerprint: None,
        tls_version: None,
        first_flight: None,
        multiplex: None,
        multiplex_uplinks: None,
        server_plain: None,
        udp_timeout_secs: None,
    };
    let connector =
        tokio_rustls::TlsConnector::from(client::tls::client_config(&cfg).unwrap());
    let tcp = TcpStream::connect(("127.0.0.1", f.server_port)).await.unwrap();
    let name = rustls::pki_types::ServerName::try_from("localhost").unwrap().to_owned();
    let mut t = connector.connect(name, tcp).await.unwrap();
    let exporter = tls::exporter(t.get_ref().1).unwrap();
    let nonce = [9u8; proto::NONCE_LEN];
    let req = proto::build_request(
        &proto::derive_key("definitely-wrong"),
        &exporter,
        &nonce,
        proto::CMD_CONNECT,
        &Address::V4([127, 0, 0, 1], echo_port),
    );
    t.write_all(&req).await.unwrap();
    let mut buf = vec![0u8; 512];
    let n = tokio::time::timeout(Duration::from_secs(10), t.read(&mut buf))
        .await
        .unwrap()
        .unwrap();
    assert!(buf[..n].starts_with(b"HTTP/1.1 200"));
}

#[tokio::test]
async fn test_addr_roundtrip() {
    let cases = [
        Address::V4([1, 2, 3, 4], 443),
        Address::V6([0xab; 16], 8080),
        Address::Domain("example.com".into(), 53),
    ];
    for a in &cases {
        let mut buf = Vec::new();
        a.encode(&mut buf);
        let mut cur: &[u8] = &buf;
        let back = Address::decode_slice(&mut cur).unwrap();
        assert_eq!(&back, a);
        assert!(cur.is_empty());
    }
}

#[tokio::test]
async fn test_replay_cache() {
    let mut rc = proto::ReplayCache::new();
    let nonce = [1u8; 32];
    let ts = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_secs();
    assert!(rc.check(&nonce, ts).is_ok());
    assert!(rc.check(&nonce, ts).is_err(), "nonce reuse must fail");
    assert!(rc.check(&[2u8; 32], ts - 10_000).is_err(), "stale ts must fail");
    assert!(rc.check(&[3u8; 32], ts + 10_000).is_err(), "future ts must fail");
}

/// The rustls fingerprint path must still proxy correctly end-to-end.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn test_rustls_fingerprint_mode() {
    tls::install_provider();
    let echo_port = spawn_tcp_echo().await.unwrap();
    let f = fixture_fp(Some("rustls")).await;

    let mut s = socks_connect(f.socks_port, &v4_addr([127, 0, 0, 1], echo_port)).await;
    s.write_all(b"rustls path").await.unwrap();
    let mut buf = [0u8; 64];
    let n = s.read(&mut buf).await.unwrap();
    assert_eq!(&buf[..n], b"rustls path");
}

/// A minimal TLS terminator: accepts TLS and pipes plaintext to a backend —
/// the shape of an nginx `stream { proxy_pass }` deployment in front of a
/// `transport = "plain"` Umbra server.
fn spawn_terminator(
    cert: &Path,
    key: &Path,
    backend_port: u16,
) -> tokio::task::JoinHandle<u16> {
    let acceptor = tokio_rustls::TlsAcceptor::from(server::tls::server_config(cert, key).unwrap());
    tokio::spawn(async move {
        let l = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = l.local_addr().unwrap().port();
        tokio::spawn(async move {
            loop {
                let (s, _) = l.accept().await.unwrap();
                let acceptor = acceptor.clone();
                tokio::spawn(async move {
                    if let Ok(mut t) = acceptor.accept(s).await {
                        if let Ok(mut be) =
                            TcpStream::connect(("127.0.0.1", backend_port)).await
                        {
                            let _ = tokio::io::copy_bidirectional(&mut t, &mut be).await;
                        }
                    }
                });
            }
        });
        port
    })
}

/// `transport = "plain"`: auth binds to a zero exporter. Verified twice:
/// raw TCP straight to the backend, and the full deployment shape —
/// client -> TLS terminator -> plain umbra -> target.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn test_plain_transport() {
    tls::install_provider();
    let echo_port = spawn_tcp_echo().await.unwrap();
    let server_port = free_port().await;
    let cover_port = spawn_cover().await.unwrap();

    let scfg = ServerConfig {
        listen: format!("127.0.0.1:{server_port}"),
        transport: Some("plain".into()),
        tls_version: None,
        cert: None,
        key: None,
        fallback: format!("127.0.0.1:{cover_port}"),
        users: vec![UserEntry {
            name: "u1".into(),
            password: PASSWORD.into(),
        }],
        udp_timeout_secs: Some(60),
    };
    tokio::spawn(server::run(scfg));
    wait_port(server_port).await;

    // Raw TCP + auth built against the zero exporter.
    let mut s = TcpStream::connect(("127.0.0.1", server_port)).await.unwrap();
    let nonce = [5u8; proto::NONCE_LEN];
    let req = proto::build_request(
        &proto::derive_key(PASSWORD),
        &[0u8; proto::EXPORTER_LEN],
        &nonce,
        proto::CMD_CONNECT,
        &Address::V4([127, 0, 0, 1], echo_port),
    );
    s.write_all(&req).await.unwrap();
    let mut st = [0u8; 1];
    s.read_exact(&mut st).await.unwrap();
    assert_eq!(st[0], proto::STATUS_OK);
    s.write_all(b"plain-mode").await.unwrap();
    let mut buf = [0u8; 64];
    let n = s.read(&mut buf).await.unwrap();
    assert_eq!(&buf[..n], b"plain-mode");
    drop(s);

    // Full path: real client through a TLS terminator (nginx-style) into the
    // plain backend. The public fingerprint is the terminator's rustls stack.
    let dir = tmpdir();
    let tcert = dir.join("tcert.pem");
    let tkey = dir.join("tkey.pem");
    let tpin = server::tls::generate_self_signed("localhost", &tcert, &tkey).unwrap();
    let term_port = spawn_terminator(&tcert, &tkey, server_port).await.unwrap();
    let socks_port = free_port().await;
    let ccfg = ClientConfig {
        listen: format!("127.0.0.1:{socks_port}"),
        server: format!("127.0.0.1:{term_port}"),
        password: PASSWORD.into(),
        sni: Some("localhost".into()),
        pinned_cert_sha256: Some(hex::encode(tpin)),
        insecure: None,
        fingerprint: Some("chrome".into()),
        tls_version: None,
        first_flight: None,
        multiplex: None,
        multiplex_uplinks: None,
        server_plain: Some(true),
        udp_timeout_secs: Some(60),
    };
    tokio::spawn(client::run(ccfg));
    wait_port(socks_port).await;

    let mut s = socks_connect(socks_port, &v4_addr([127, 0, 0, 1], echo_port)).await;
    s.write_all(b"via terminator").await.unwrap();
    let n = s.read(&mut buf).await.unwrap();
    assert_eq!(&buf[..n], b"via terminator");
}

/// The mini-TLS client must handshake, verify the pinned cert, and export
/// keying material that differs per session — directly against a server.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn test_mini_tls_direct() {
    tls::install_provider();
    let echo_port = spawn_tcp_echo().await.unwrap();
    let f = fixture().await;

    let pin = hex::decode(&f.cert_pin_hex).unwrap();
    let mut pin32 = [0u8; 32];
    pin32.copy_from_slice(&pin);
    let conn = client::mtls::MiniConnector::new(client::mtls::Verify::Pinned(pin32));
    let name = rustls::pki_types::ServerName::try_from("localhost")
        .unwrap()
        .to_owned();

    let mut e1 = [0u8; 32];
    let mut e2 = [0u8; 32];
    for (i, out) in [&mut e1, &mut e2].into_iter().enumerate() {
        let tcp = TcpStream::connect(("127.0.0.1", f.server_port)).await.unwrap();
        let mut t = conn.connect(tcp, &name).await.unwrap();
        if i == 1 {
            assert!(t.resumed(), "second connect should resume via NST");
        }
        out.copy_from_slice(
            &t.export(proto::EXPORTER_LABEL.as_bytes(), None, 32)
                .unwrap(),
        );
        // Full Umbra auth + CONNECT over the mimicked session.
        let nonce = [3u8 + i as u8; proto::NONCE_LEN];
        let req = proto::build_request(
            &proto::derive_key(PASSWORD),
            out,
            &nonce,
            proto::CMD_CONNECT,
            &Address::V4([127, 0, 0, 1], echo_port),
        );
        t.write_all(&req).await.unwrap();
        let mut st = [0u8; 1];
        t.read_exact(&mut st).await.unwrap();
        assert_eq!(st[0], proto::STATUS_OK);
        t.write_all(b"mini").await.unwrap();
        let mut buf = [0u8; 8];
        let n = t.read(&mut buf).await.unwrap();
        assert_eq!(&buf[..n], b"mini");
    }
    assert_ne!(e1, e2, "exporters must differ across sessions");
}

/// Interop: the mimicked-ClientHello client must handshake against OpenSSL,
/// not just rustls. Skipped silently when `openssl` is not installed.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn test_openssl_interop() {
    tls::install_provider();
    if std::process::Command::new("openssl")
        .arg("version")
        .output()
        .is_err()
    {
        eprintln!("openssl not installed; skipping");
        return;
    }
    let dir = tmpdir();
    let cert = dir.join("o.pem");
    let key = dir.join("ok.pem");
    let st = std::process::Command::new("openssl")
        .args([
            "req", "-x509", "-newkey", "rsa:2048", "-nodes",
            "-keyout", key.to_str().unwrap(), "-out", cert.to_str().unwrap(),
            "-subj", "/CN=localhost", "-days", "1",
        ])
        .output()
        .unwrap()
        .status;
    assert!(st.success());
    let port = free_port().await;
    let mut srv = std::process::Command::new("openssl")
        .args([
            // wait_port's readiness probe consumes one accept; keep margin.
            "s_server",
            "-accept", &port.to_string(),
            "-cert", cert.to_str().unwrap(),
            "-key", key.to_str().unwrap(),
            "-tls1_3", "-www", "-naccept", "4", "-num_tickets", "2",
        ])
        .spawn()
        .unwrap();
    wait_port(port).await;

    let conn = client::mtls::MiniConnector::new(client::mtls::Verify::Insecure);
    let name = rustls::pki_types::ServerName::try_from("localhost")
        .unwrap()
        .to_owned();
    for i in 0..2 {
        let tcp = TcpStream::connect(("127.0.0.1", port)).await.unwrap();
        let mut t = conn.connect(tcp, &name).await.unwrap();
        if i == 1 {
            assert!(t.resumed(), "second openssl conn should resume via NST");
        }
        t.write_all(b"GET / HTTP/1.0\r\n\r\n").await.unwrap();
        let mut buf = vec![0u8; 512];
        let n = t.read(&mut buf).await.unwrap();
        assert!(
            buf[..n].starts_with(b"HTTP/"),
            "expected openssl -www response, got {:?}",
            String::from_utf8_lossy(&buf[..n])
        );
        // Let the post-handshake NewSessionTicket land so the resumption
        // cache is populated before the next connect.
        let mut scratch = [0u8; 64];
        let _ = tokio::time::timeout(Duration::from_millis(300), t.read(&mut scratch)).await;
    }
    let _ = srv.kill();
}
