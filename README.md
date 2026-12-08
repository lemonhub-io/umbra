# Umbra

A TLS proxy protocol with session-bound authentication and separate Rust
client and server executables.

Umbra tunnels TCP and UDP traffic over TLS 1.3 or TLS 1.2, preferring 1.3.
After TLS termination, the server forwards streams with rejected authentication
headers to a configured HTTP origin, including bytes consumed while reading
the header.

## Why Umbra — what it fixes in existing protocols

| | Shadowsocks | Trojan / VLESS | Hysteria / TUIC | Umbra |
|---|---|---|---|---|
| Active-probe resistance | none (any bytes get a response) | fallback to cover site | N/A (QUIC) | **HTTP fallback for rejected authentication headers** |
| Replayable credentials | yes | yes — a captured `SHA224(password)` confirms a proxy forever | yes | **session binding in direct TLS mode, with nonce and timestamp checks** |
| UDP relay | yes | partial/absent | yes (native) | **yes — connected UDP sockets per destination** |
| Transport | own TCP/UDP | TLS/TCP | QUIC/UDP | TLS 1.3 or 1.2 over TCP |
| Reconnect latency | 0-RTT cipher | 2-RTT TLS | 0/1-RTT QUIC | **1-RTT TLS 1.3 handshake after TCP setup, or reuse an authenticated uplink** |
| Deployment | simple | needs real cert | simple | **one binary and one TOML file per host, cert-pinning bootstrap** |

### The replay problem

Trojan-style protocols authenticate with a static string
(`SHA224(password)` in Trojan). A censor that suspects a server can replay a
captured header: if the response differs from an ordinary web server, the
server can be identified and blocked when the credential is reused across
connections.

Umbra's auth tag is:

```
tag = HMAC-SHA256(user_key, "umbra/1/auth" || exporter || nonce || timestamp)
```

`exporter` is the RFC 5705 keying-material exporter of the *current* TLS
session — a value that is different for every handshake and unknowable to
anyone replaying a recorded header. The server also checks a nonce replay cache
and accepts timestamps within ±120 s. Rejected headers are routed to the
fallback origin.

### The fingerprint problem

Most TLS-mimic proxies betray themselves at the first packet: the client's
ClientHello carries the TLS library's fingerprint (rustls/Go/OpenSSL all
look different from a browser), and censors fingerprint servers the same
way. Umbra solves both sides:

- **Client**: Umbra ships its own minimal TLS 1.3 client (`crates/client/src/mtls/`) that
  builds a Chrome-style ClientHello with GREASE values in
  position Chrome greases (including the same GREASE group shared between
  `supported_groups` and `key_share`, the detail strict stacks like OpenSSL
  enforce), Chrome's extension set and cipher list, ALPS, ECH GREASE, and a
  randomly permuted extension order like Chrome ≥ 110. Session resumption,
  cert pinning, WebPKI, and exporter binding are all preserved.
- **Server**: with `transport = "plain"`, nginx `stream`, HAProxy, or stunnel
  can terminate TLS and provide the public handshake.

## Wire protocol (inside TLS)

```
client -> server:
  u8    version = 0x01
  [32]  nonce                    random
  u64be timestamp                unix seconds
  [32]  auth_tag                 HMAC-SHA256(key, "umbra/1/auth" || exporter || nonce || ts)
  u8    cmd                      0x01 CONNECT | 0x02 UDP_ASSOCIATE | 0x03 CONNECT_DATA | 0x04 MULTIPLEX
  addr  atyp + address + u16be port   CONNECT, UDP_ASSOCIATE and MULTIPLEX
  u16be len + data               CONNECT_DATA only

server -> client:
  u8    status                   0x00 ok | 0x01 unreachable
  [32]  status_tag               CONNECT_DATA and MULTIPLEX

then: CONNECT / CONNECT_DATA -> raw bidirectional stream
      UDP_ASSOCIATE          -> framed datagrams [addr][u16be len][payload]
      MULTIPLEX              -> Yamux session
```

CONNECT_DATA carries the destination and up to 20 KiB of buffered HTTP data
in a single ChaCha20-Poly1305 ciphertext after the TLS handshake. Its key is
HMAC-SHA256 over `"umbra/1/connect-data" || exporter || nonce` with the user key.
The command byte is associated data. The record uses an all-zero AEAD nonce
with the per-request key. The server authenticates the request before opening
the ciphertext. The client verifies the status tag before sending more bytes.
The tag is HMAC-SHA256 over `"umbra/1/connect-status" || exporter || nonce || status`
with the same user key.

MULTIPLEX ignores the address in its initial request. After verifying the
authenticated status, the client can open Yamux substreams. Each starts
with a destination address, then carries one status byte back and a raw TCP
stream in both directions. Buffered data may follow the destination in the
authenticated substream.

Address types are `0x01` for IPv4, `0x03` for a length-prefixed domain, and
`0x04` for IPv6.

Key derivation: `key = SHA256("umbra/1/key" || password)`.
Config stores passphrases. The derived authentication keys are held in memory.

## Quick start

```bash
cargo build --release --locked -p umbra-server
cargo build --release --locked -p umbra-client
```

Each command builds the matching executable in `target/release/`. Copy that
executable and its TOML configuration to the machine running that role.
If you use the combined `umbra` command, build it with
`cargo build --release -p umbra`.

The [Linux build workflow](.github/workflows/build-linux.yml) also packages
both executables in the `umbra-linux-x86_64` GitHub Actions artifact. It
builds against Debian 12 userspace.

### Server

```bash
# testing: self-signed cert
./target/release/umbra-server gencert --cn example.com --cert cert.pem --key key.pem
# -> prints pinned_cert_sha256 for the client config

# production: use a real cert (Let's Encrypt) and run nginx on the fallback port
./target/release/umbra-server -c server.toml
```

Run `umbra-server genkey` to generate a passphrase for both configurations.

Example [server.toml](examples/server.toml):

```toml
listen   = "0.0.0.0:443"
cert     = "cert.pem"
key      = "key.pem"
fallback = "127.0.0.1:8080"        # nginx serving a real site
# tls_version = "auto"

[[users]]
name     = "alice"
password = "…"
```

To run Umbra behind a TLS terminator, use `transport = "plain"` on the
server and `server_plain = true` on the client. Reuse the `[[users]]` entries
from the server configuration above.

```toml
listen    = "127.0.0.1:8443"
transport = "plain"
fallback  = "127.0.0.1:8080"
# nginx: stream { server { listen 443 ssl; proxy_pass 127.0.0.1:8443; ... } }
```

### Client

Example [client.toml](examples/client.toml):

```toml
listen   = "127.0.0.1:1080"
server   = "example.com:443"
password = "…"
# with a self-signed server cert, bootstrap by pinning instead of a CA:
pinned_cert_sha256 = "<hex printed by gencert>"
# tls_version = "auto"
# fingerprint = "chrome"   # default; "rustls" = generic library hello
# server_plain = true      # server is transport="plain" behind a terminator
```

```bash
./target/release/umbra-client -c client.toml
# then point anything at 127.0.0.1:1080
curl --socks5-hostname 127.0.0.1:1080 https://example.org
curl -x http://127.0.0.1:1080 http://example.org
```

The inbound port auto-detects SOCKS5 (incl. UDP ASSOCIATE) and HTTP CONNECT
/ absolute-URI proxying — one port for everything.

### TLS versions

Set `tls_version` in either TOML file. Use `"auto"` (the default) to prefer
TLS 1.3 and accept TLS 1.2. Use `"1.2"` or `"1.3"` to allow only that version.
When `transport = "plain"`, the external terminator sets the server-side TLS
policy.

With the default Chrome-style ClientHello, `auto` starts with the built-in
TLS 1.3 client. A TLS 1.2 ServerHello or a version alert triggers a fresh
Rustls handshake. After a verified TLS 1.2 handshake, later connections start
with Rustls and can still negotiate TLS 1.3. Setting `tls_version = "1.2"` or
`fingerprint = "rustls"` uses Rustls from the first connection.

TLS 1.2 uses the same certificate verification and session-bound Umbra
authentication as TLS 1.3. It requires Extended Master Secret for application
authentication with the TLS exporter. [RFC 7627 §5.4](https://www.rfc-editor.org/rfc/rfc7627.html#section-5.4)

### Enable HTTP first flight

Upgrade the server to a build that supports `CONNECT_DATA`, then set
`first_flight = true` in `client.toml` and restart the client. The setting
defaults to `false` for compatibility with older servers.

With buffered HTTP data, the client sends the request after the TLS handshake
without a round trip for CONNECT status. This applies to absolute-URI HTTP
requests and to HTTP CONNECT when the client application already supplied
tunnel bytes alongside its headers. A normal SOCKS5 CONNECT still waits for
the connection result before relaying application data.

### Multiplex TCP tunnels

Update both executables, then set `multiplex = true` in `client.toml` and
restart the client. The default is one authenticated TLS uplink. Set
`multiplex_uplinks = 2` to spread concurrent TCP tunnels across two uplinks.
The pool opens uplinks on demand, favoring the least busy one, with up to
256 active tunnels in total. The supported uplink count is 1–4. A warm uplink
lets short TCP requests skip the TCP and TLS handshakes between Umbra peers.

Each uplink has independent flow control and task lifetime. A disconnected
uplink closes its own TCP tunnels and releases their target sockets. Other
uplinks continue serving their tunnels. A later request can establish a
replacement uplink. Retries are limited to opening substreams before the
client sends their target addresses or payloads.

## Design notes

- **TCP address fallback.** If the preferred address is still pending after
  250 ms, the dialer starts the next candidate, favoring the other address
  family. It cancels remaining attempts when one succeeds. DNS and dialing
  share a 10 s budget for the client uplink and a 12 s budget for the server's
  target connection.
- **HTTP fallback.** After TLS termination, the server forwards a rejected
  authentication header and the remaining stream to the configured origin.
  Valid authentication is required before opening a connection to a target.
- **TLS resumption.** Clients cache TLS session state to resume sessions with
  fewer handshake bytes. Authentication is sent after the TLS handshake.
- **TLS record buffering.** The built-in TLS client receives ciphertext into
  its record buffer, decrypts it in place, and reuses its write buffer. TCP
  relays use 16 KiB buffers to carry up to one full record of plaintext.
- **UDP relay.** UDP ASSOCIATE opens a connected UDP socket per destination
  on the server. A socket and its reader are reclaimed after the endpoint
  expires.
- **Multi-user.** `[[users]]` entries each derive their own key; auth reports
  the user name in logs. Clock skew tolerance ±120 s; a 10-minute nonce cache
  kills replays.

## Limitations

- `transport = "plain"` mode has no shared TLS exporter between client and
  server (the terminator owns the session), so auth binds to a zero exporter
  and replay protection rests on the nonce cache + ±120 s window — still
  single-use headers, just not session-bound. Set `server_plain = true` on
  the client to match.
- Loss on the TLS/TCP uplink can stall forwarding. SOCKS5 UDP datagrams also
  cross that uplink.
- `insecure = true` exists for testing. Never ship it — pinning is the secure
  bootstrap.

## Security properties

- TLS protects the stream. `CONNECT_DATA` also protects the destination and
  buffered request with ChaCha20-Poly1305, so a fallback origin receives
  ciphertext instead of the HTTP payload.
- HMAC-SHA256 binds authentication to the session exporter in direct TLS
  mode. The server checks the timestamp and rejects reused nonces in both
  transport modes.
- The HTTP fallback controls the response to rejected authentication headers.
  Timing, traffic shape, and TLS fingerprint differences remain observable.

## Measured deployment

Both Umbra runs relayed a single 8 MiB download from the VPS's loopback origin
through SOCKS5 on the same network path. The uplink and target used IP literals.

| Metric | Build `8fe4763` | Build `306a7b8` |
|---|---:|---:|
| First byte | 608 ms | 608 ms |
| Overall throughput | 8.38 Mbps | 8.44 Mbps |
| Throughput after first byte | 9.07 Mbps | 9.13 Mbps |
| Client CPU time | 299 ms | 262 ms |
| Server CPU time | 18 ms | 18 ms |
| Idle client memory (systemd) | 0.76 MiB | 0.62 MiB |
| Idle server memory (systemd) | 0.60 MiB | 0.54 MiB |
| Idle fallback memory (systemd) | 9.60 MiB | 9.60 MiB |

An earlier uncompressed SSH transfer between the same machines reached
8.87 Mbps after the first byte. HTTP first flight and multi-address dial
fallback are covered by targeted tests.

## Layout

```
crates/client/  SOCKS5 and HTTP inbound, TLS uplink, certificate verification
crates/server/  TLS listener, authentication, fallback, TCP/UDP relay
crates/core/    wire format, authentication, TCP dialing, TLS exporter
src/            combined CLI and end-to-end tests
examples/       annotated server and client configs
```

Run `cargo test --workspace` for protocol, relay, and TLS interoperability tests.
