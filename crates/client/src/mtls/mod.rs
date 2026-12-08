//! Mini TLS 1.3 client: a self-contained handshake + record layer built for
//! byte-exact ClientHello mimicry (Chrome fingerprint), session resumption
//! (1-RTT reconnects), and RFC 5705 keying-material export.
//!
//! Only a client; only TLS 1.3. Crypto primitives come from `ring`.

mod certvfy;
mod hello;
mod hs;
mod keys;
mod record;

use anyhow::{bail, Context, Result};
use bytes::{Buf, BufMut, Bytes, BytesMut};
use rustls::pki_types::{CertificateDer, ServerName};
use sha2::Digest;
use std::collections::{HashMap, VecDeque};
use std::io;
use std::pin::Pin;
use std::sync::{Arc, Mutex};
use std::task::{Context as TaskContext, Poll};
use std::time::Instant;
use tokio::io::{AsyncRead, AsyncWrite, AsyncWriteExt, ReadBuf};
use tokio_util::io::poll_read_buf;

pub use certvfy::Verify;
use keys::Cipher;
use record::{
    CipherState, CT_ALERT, CT_APPLICATION_DATA, CT_CHANGE_CIPHER_SPEC, CT_HANDSHAKE, HEADER_LEN,
    MAX_CIPHERTEXT, MAX_PLAINTEXT,
};

const GROUP_X25519: u16 = 0x001d;
const GROUP_P256: u16 = 0x0017;
const GROUP_P384: u16 = 0x0018;
const MAX_TICKETS_PER_SERVER: usize = 8;
const TLS12: u16 = 0x0303;
const TLS13: u16 = 0x0304;

#[derive(Debug)]
pub(crate) struct NeedsTls12;

impl std::fmt::Display for NeedsTls12 {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter.write_str("TLS 1.3 unavailable; reconnect with the standard TLS stack")
    }
}

impl std::error::Error for NeedsTls12 {}

/// (group, private key, public key bytes)
type KeyShare = (u16, ring::agreement::EphemeralPrivateKey, Vec<u8>);
/// (signature scheme, signature) + transcript hash through Certificate.
type CertVerify = ((u16, Vec<u8>), Vec<u8>);

/// One stored resumption PSK derived from a NewSessionTicket.
struct StoredPsk {
    psk: Vec<u8>,
    ticket: Vec<u8>,
    age_add: u32,
    lifetime_ms: u64,
    obtained: Instant,
    cipher: Cipher,
}

#[derive(Default)]
struct ResumptionCache {
    by_name: HashMap<String, VecDeque<StoredPsk>>,
}

impl ResumptionCache {
    fn push(&mut self, name: &str, ticket: StoredPsk) {
        let tickets = self.by_name.entry(name.to_owned()).or_default();
        if tickets.len() == MAX_TICKETS_PER_SERVER {
            tickets.pop_front();
        }
        tickets.push_back(ticket);
    }

    fn take(&mut self, name: &str) -> Option<(StoredPsk, u32)> {
        let tickets = self.by_name.get_mut(name)?;
        let selected = std::iter::from_fn(|| tickets.pop_back()).find_map(|ticket| {
            let age = ticket.obtained.elapsed().as_millis() as u64;
            (age < ticket.lifetime_ms).then_some((ticket, age as u32))
        });
        if tickets.is_empty() {
            self.by_name.remove(name);
        }
        selected
    }
}

/// Connector: builds Chrome-fingerprinted TLS sessions. Clone-cheap.
#[derive(Clone)]
pub struct MiniConnector {
    cfg: Arc<Cfg>,
}

struct Cfg {
    verify: Verify,
    /// ALPN protocols to offer (mimic order: h2, http/1.1).
    alpn: Vec<Vec<u8>>,
    offer_tls12: bool,
    resumption: Mutex<ResumptionCache>,
}

impl MiniConnector {
    pub fn new(verify: Verify) -> Self {
        Self::with_tls12_offer(verify, true)
    }

    pub(crate) fn with_tls12_offer(verify: Verify, offer_tls12: bool) -> Self {
        MiniConnector {
            cfg: Arc::new(Cfg {
                verify,
                alpn: vec![b"h2".to_vec(), b"http/1.1".to_vec()],
                offer_tls12,
                resumption: Mutex::new(ResumptionCache::default()),
            }),
        }
    }

    /// Full TLS 1.3 handshake over `io`; returns the encrypted stream.
    pub async fn connect<S>(&self, mut io: S, server_name: &ServerName<'_>) -> Result<MiniTls<S>>
    where
        S: AsyncRead + AsyncWrite + Unpin + Send + 'static,
    {
        let name = match server_name {
            ServerName::DnsName(d) => d.as_ref().to_string(),
            ServerName::IpAddress(ip) => std::net::IpAddr::from(*ip).to_string(),
            _ => bail!("unsupported server name type"),
        };

        let rng = ring::rand::SystemRandom::new();
        let mut random = [0u8; 32];
        let mut session_id = [0u8; 32];
        use ring::rand::SecureRandom;
        rng.fill(&mut random).map_err(|_| anyhow::anyhow!("rng"))?;
        rng.fill(&mut session_id).map_err(|_| anyhow::anyhow!("rng"))?;

        // Key shares offered in CH: x25519 only, like current Chrome.
        let mut shares: Vec<KeyShare> = Vec::new();
        shares.push(gen_share(GROUP_X25519, &rng)?);

        // Claim the ticket under the lock so concurrent handshakes use distinct PSKs.
        let stored = self.cfg.resumption.lock().unwrap().take(&name);
        let early = stored
            .as_ref()
            .map(|(ticket, _)| (keys::early_secret(ticket.cipher, &ticket.psk), ticket.cipher));

        let mut params = hello::HelloParams {
            server_name: &name,
            random,
            session_id,
            shares: shares.iter().map(|(g, _, p)| (*g, p.clone())).collect(),
            alpn: self.cfg.alpn.clone(),
            offer_tls12: self.cfg.offer_tls12,
            psk: None,
            cookie: None,
        };
        if let Some((ticket, age)) = stored {
            params.psk = Some(hello::PskOffer {
                identity: ticket.ticket,
                obfuscated_age: age.wrapping_add(ticket.age_add),
                binder_len: ticket.cipher.hash_len(),
            });
        }
        let mut built = hello::build(&params);

        // Fill in the PSK binder if offering resumption.
        if let (Some(off), Some((early_secret, cipher))) = (built.binder_offset, early.as_ref()) {
            let truncated = &built.message[..off];
            let th = if cipher.is_sha384() {
                sha2::Sha384::digest(truncated).to_vec()
            } else {
                sha2::Sha256::digest(truncated).to_vec()
            };
            let binder = keys::binder_verify(*cipher, early_secret, &th)?;
            // binder field: [u16 list_len][u8 len][binder]
            let b = &mut built.message;
            b[off] = 0; // list_len high byte (len < 256)
            b[off + 1] = (1 + binder.len()) as u8;
            b[off + 2] = binder.len() as u8;
            b[off + 3..off + 3 + binder.len()].copy_from_slice(&binder);
        }

        // Wire: ClientHello record + middlebox-compat CCS (record version 0x0303).
        io.write_all(&record::frame_v(CT_HANDSHAKE, [0x03, 0x01], &built.message))
            .await?;
        io.write_all(&record::frame_v(CT_CHANGE_CIPHER_SPEC, [0x03, 0x03], &[0x01]))
            .await?;
        io.flush().await?;

        // ---- transcript bookkeeping ----
        // `msgs` accumulates handshake message bytes that hash into the
        // transcript. On HRR the prefix is replaced by message_hash(CH1).
        let mut msgs: Vec<u8> = built.message.clone();
        let ch1 = built.message.clone();
        let mut hrr_prefix_ch1: Option<Vec<u8>> = None;

        // ---- read ServerHello ----
        let mut hsbuf: Vec<u8> = Vec::new();
        let mut sh_body: Option<Vec<u8>> = None;
        while sh_body.is_none() {
            let (ty, rec) = record::read_record(&mut io).await?;
            match ty {
                CT_CHANGE_CIPHER_SPEC => continue,
                CT_ALERT => {
                    // A pre-ServerHello protocol_version alert is only a
                    // hint to retry with normal version negotiation.
                    if self.cfg.offer_tls12 && matches!(rec.get(HEADER_LEN..), Some([2, 70])) {
                        return Err(NeedsTls12.into());
                    }
                    bail!("{}", alert_err(&rec))
                }
                CT_HANDSHAKE => hsbuf.extend_from_slice(&rec[5..]),
                ty => {
                    bail!("unexpected record type {ty} before ServerHello")
                }
            }
            let mut cur: &[u8] = &hsbuf;
            if let Some((msg, ty2, body)) = hs::next_hs_msg(&mut cur)? {
                if ty2 != hs::HS_SERVER_HELLO {
                    bail!("expected server_hello, got {ty2}");
                }
                sh_body = Some(body.to_vec());
                msgs.extend_from_slice(msg);
                let used = hsbuf.len() - cur.len();
                hsbuf.drain(..used);
            }
        }

        let mut sh = hs::parse_server_hello(&sh_body.unwrap())?;
        if sh.version == TLS12 && !sh.is_hrr && self.cfg.offer_tls12 {
            return Err(NeedsTls12.into());
        }
        anyhow::ensure!(sh.version == TLS13, "server selected a version other than TLS 1.3");

        // ---- HelloRetryRequest ----
        if sh.is_hrr {
            let want = sh.hrr_group.unwrap_or(GROUP_X25519);
            if !shares.iter().any(|(g, _, _)| *g == want) {
                shares.clear();
                shares.push(gen_share(want, &rng)?);
            } else {
                shares.retain(|(g, _, _)| *g == want);
            }
            params.shares = shares.iter().map(|(g, _, p)| (*g, p.clone())).collect();
            params.cookie = if sh.hrr_cookie.is_empty() {
                None
            } else {
                Some(sh.hrr_cookie.clone())
            };
            let built2 = hello::build(&params);
            io.write_all(&record::frame_v(CT_HANDSHAKE, [0x03, 0x01], &built2.message))
                .await?;
            io.flush().await?;

            hrr_prefix_ch1 = Some(ch1);
            msgs = built2.message.clone();

            // read SH again
            let mut sh2: Option<Vec<u8>> = None;
            while sh2.is_none() {
                let (ty, rec) = record::read_record(&mut io).await?;
                match ty {
                    CT_CHANGE_CIPHER_SPEC => continue,
                    CT_ALERT => bail!("{}", alert_err(&rec)),
                    CT_HANDSHAKE => hsbuf.extend_from_slice(&rec[5..]),
                    _ => bail!("unexpected record {ty}"),
                }
                let mut cur: &[u8] = &hsbuf;
                if let Some((msg, ty2, body)) = hs::next_hs_msg(&mut cur)? {
                    if ty2 != hs::HS_SERVER_HELLO {
                        bail!("expected server_hello after hrr, got {ty2}");
                    }
                    sh2 = Some(body.to_vec());
                    msgs.extend_from_slice(msg);
                    let used = hsbuf.len() - cur.len();
                    hsbuf.drain(..used);
                }
            }
            sh = hs::parse_server_hello(&sh2.unwrap())?;
            anyhow::ensure!(sh.version == TLS13 && !sh.is_hrr, "invalid ServerHello after retry");
        }

        let cipher = Cipher::from_suite(sh.cipher)
            .ok_or_else(|| anyhow::anyhow!("unsupported suite {:#x}", sh.cipher))?;

        let transcript_hash = |msgs_tail: &[u8]| -> Vec<u8> {
            let mut all: Vec<u8> = match &hrr_prefix_ch1 {
                Some(ch1b) => {
                    let d = if cipher.is_sha384() {
                        sha2::Sha384::digest(ch1b).to_vec()
                    } else {
                        sha2::Sha256::digest(ch1b).to_vec()
                    };
                    let mut v = hs::hs_msg(254, &d);
                    v.extend_from_slice(msgs_tail);
                    v
                }
                None => msgs_tail.to_vec(),
            };
            let h = if cipher.is_sha384() {
                sha2::Sha384::digest(&all).to_vec()
            } else {
                sha2::Sha256::digest(&all).to_vec()
            };
            all.clear();
            h
        };

        // ---- ECDHE ----
        let group = sh.key_share_group.context("server gave no key_share")?;
        let idx = shares
            .iter()
            .position(|(g, _, _)| *g == group)
            .context("server picked unoffered group")?;
        let (_, eph, _) = shares.swap_remove(idx);
        let shared = agree(eph, group, &sh.server_key_share)?;

        // ---- handshake secrets ----
        let resumed = sh.selected_psk.is_some();
        let early_secret = match sh.selected_psk {
            Some(0) => {
                let (secret, offered_cipher) =
                    early.context("server selected a PSK without a client offer")?;
                anyhow::ensure!(
                    offered_cipher.hash_len() == cipher.hash_len(),
                    "server selected a cipher with a different PSK hash",
                );
                secret
            }
            Some(index) => bail!("server selected unoffered PSK index {index}"),
            None => keys::early_secret(cipher, &vec![0u8; cipher.hash_len()]),
        };
        let th_sh = transcript_hash(&msgs);
        let (handshake_secret, c_hs, s_hs) =
            keys::handshake_secrets(cipher, &shared, &early_secret, &th_sh)?;
        let mut recv_cipher = CipherState::new(cipher, &s_hs)?;
        let mut send_cipher_hs = CipherState::new(cipher, &c_hs)?;

        // ---- read encrypted server flight ----
        let mut cert_chain: Option<(Vec<u8>, Vec<Vec<u8>>)> = None;
        // (scheme, signature) + transcript-hash-through-Certificate
        let mut cert_verify: Option<CertVerify> = None;
        let mut server_fin: Option<Vec<u8>> = None;
        let mut fin_msg_raw: Option<Vec<u8>> = None;

        while server_fin.is_none() {
            let (ty, mut rec) = record::read_record(&mut io).await?;
            match ty {
                CT_CHANGE_CIPHER_SPEC => continue,
                CT_ALERT => bail!("{}", alert_err(&rec)),
                CT_APPLICATION_DATA => {}
                _ => bail!("unexpected record {ty} during handshake"),
            }
            let (inner, data) = recv_cipher.decrypt(&mut rec)?;
            match inner {
                CT_HANDSHAKE => hsbuf.extend_from_slice(data),
                CT_ALERT => bail!("flight {}", alert_err_plain(data)),
                _ => continue,
            }
            loop {
                let mut cur: &[u8] = &hsbuf;
                match hs::next_hs_msg(&mut cur)? {
                    None => break,
                    Some((msg, ty2, body)) => {
                        let consumed = hsbuf.len() - cur.len();
                        match ty2 {
                            hs::HS_ENCRYPTED_EXTENSIONS => {
                                let _ = hs::parse_ee_alpn(body);
                                msgs.extend_from_slice(msg);
                            }
                            hs::HS_CERTIFICATE => {
                                cert_chain = Some(hs::parse_certificate(body)?);
                                msgs.extend_from_slice(msg);
                            }
                            hs::HS_CERTIFICATE_VERIFY => {
                                // The signed transcript covers CH..Certificate
                                // (i.e. excludes this CV message itself).
                                let th = transcript_hash(&msgs);
                                cert_verify = Some((hs::parse_cert_verify(body)?, th));
                                msgs.extend_from_slice(msg);
                            }
                            hs::HS_FINISHED => {
                                server_fin = Some(body.to_vec());
                                fin_msg_raw = Some(msg.to_vec());
                                // msgs gets it after verify (verify hash excludes Fin)
                            }
                            _ => {
                                msgs.extend_from_slice(msg);
                            }
                        }
                        hsbuf.drain(..consumed);
                    }
                }
                if server_fin.is_some() {
                    break;
                }
            }
        }

        // ---- verify CertificateVerify + Finished ----
        if !resumed {
            let (ee, inters) = cert_chain.context("server sent no certificate")?;
            let ee_der = CertificateDer::from(ee.clone());
            let inter_ders: Vec<CertificateDer> =
                inters.iter().map(|c| CertificateDer::from(c.clone())).collect();
            certvfy::verify_chain(&self.cfg.verify, &ee_der, &inter_ders, server_name)?;
            let ((scheme, sig), cv_th) = cert_verify.context("no certificate_verify")?;
            certvfy::verify_cert_verify(&self.cfg.verify, scheme, &sig, &ee_der, &cv_th)?;
        }

        let fin_key = s_hs.finished_key()?;
        let expect = keys::hmac(cipher.is_sha384(), &fin_key, &transcript_hash(&msgs));
        if expect != server_fin.unwrap() {
            bail!("server Finished verify_data mismatch");
        }
        msgs.extend_from_slice(&fin_msg_raw.unwrap());
        let th_server_fin = transcript_hash(&msgs);

        // ---- client Finished ----
        let fin_key_c = c_hs.finished_key()?;
        let cfin_body = keys::hmac(cipher.is_sha384(), &fin_key_c, &th_server_fin);
        let cfin_msg = hs::hs_msg(hs::HS_FINISHED, &cfin_body);
        let mut fin_rec = Vec::new();
        send_cipher_hs.encrypt(CT_HANDSHAKE, &cfin_msg, &mut fin_rec)?;
        io.write_all(&fin_rec).await?;
        io.flush().await?;
        msgs.extend_from_slice(&cfin_msg);
        let th_client_fin = transcript_hash(&msgs);

        // ---- application secrets ----
        let ks = keys::finish_schedule(cipher, &handshake_secret, &th_server_fin, &th_client_fin)?;
        let send = CipherState::new(cipher, &ks.client_ap)?;
        let recv = CipherState::new(cipher, &ks.server_ap)?;

        Ok(MiniTls {
            io,
            recv,
            send,
            raw_in: BytesMut::new(),
            plain_out: Bytes::new(),
            write_pending: Vec::new(),
            write_offset: 0,
            // Handshake bytes that coalesced with Finished (e.g. first NST).
            hs_post: hsbuf,
            res_master: ks.resumption_master,
            exp_master: ks.exporter_master,
            cipher,
            resumed,
            ticket_sink: Some(TicketSink {
                cfg: self.cfg.clone(),
                name,
            }),
            inbound_closed: false,
            want_close_sent: false,
        })
    }
}

fn gen_share(
    group: u16,
    rng: &ring::rand::SystemRandom,
) -> Result<(u16, ring::agreement::EphemeralPrivateKey, Vec<u8>)> {
    use ring::agreement;
    let alg = match group {
        GROUP_X25519 => &agreement::X25519,
        GROUP_P256 => &agreement::ECDH_P256,
        GROUP_P384 => &agreement::ECDH_P384,
        _ => bail!("unsupported group {group:#x}"),
    };
    let eph = agreement::EphemeralPrivateKey::generate(alg, rng)
        .map_err(|_| anyhow::anyhow!("keygen"))?;
    let pubkey = eph
        .compute_public_key()
        .map_err(|_| anyhow::anyhow!("pubkey"))?;
    Ok((group, eph, pubkey.as_ref().to_vec()))
}

fn agree(
    eph: ring::agreement::EphemeralPrivateKey,
    group: u16,
    peer: &[u8],
) -> Result<Vec<u8>> {
    use ring::agreement;
    let alg = match group {
        GROUP_X25519 => &agreement::X25519,
        GROUP_P256 => &agreement::ECDH_P256,
        GROUP_P384 => &agreement::ECDH_P384,
        _ => bail!("unsupported group {group:#x}"),
    };
    let peer = agreement::UnparsedPublicKey::new(alg, peer);
    agreement::agree_ephemeral(eph, &peer, |s| s.to_vec())
        .map_err(|_| anyhow::anyhow!("ecdhe failed"))
}

fn alert_err(rec: &[u8]) -> String {
    if rec.len() >= 7 {
        format!("tls alert: {}", hs::alert_name(rec[6]))
    } else {
        "tls alert".into()
    }
}
fn alert_err_plain(data: &[u8]) -> String {
    if data.len() >= 2 {
        format!("tls alert: {}", hs::alert_name(data[1]))
    } else {
        "tls alert".into()
    }
}

struct TicketSink {
    cfg: Arc<Cfg>,
    name: String,
}

/// An established TLS 1.3 session: AsyncRead + AsyncWrite over the record layer.
pub struct MiniTls<S> {
    io: S,
    recv: CipherState,
    send: CipherState,
    /// Raw received bytes not yet framed into a complete record.
    raw_in: BytesMut,
    /// Decrypted application data awaiting the caller.
    plain_out: Bytes,
    /// Encrypted records not yet fully written.
    write_pending: Vec<u8>,
    write_offset: usize,
    /// Post-handshake handshake bytes being reassembled (NewSessionTicket).
    hs_post: Vec<u8>,
    res_master: Vec<u8>,
    exp_master: Vec<u8>,
    cipher: Cipher,
    /// True when the server accepted the offered resumption PSK.
    resumed: bool,
    ticket_sink: Option<TicketSink>,
    inbound_closed: bool,
    want_close_sent: bool,
}

impl<S> MiniTls<S> {
    /// RFC 5705 keying material export — used by the Umbra auth layer.
    pub fn export(&self, label: &[u8], context: Option<&[u8]>, out_len: usize) -> Result<Vec<u8>> {
        keys::export(self.cipher, &self.exp_master, label, context, out_len)
    }

    /// Whether this session was resumed via a stored PSK (1-RTT reconnect).
    pub fn resumed(&self) -> bool {
        self.resumed
    }

    fn process_post_hs(&mut self) {
        let buf = std::mem::take(&mut self.hs_post);
        let mut cur: &[u8] = &buf;
        while let Ok(Some((_, ty, body))) = hs::next_hs_msg(&mut cur) {
            if ty != hs::HS_NEW_SESSION_TICKET {
                continue; // key_update etc. are ignored
            }
            if let (Ok(t), Some(sink)) =
                (hs::parse_new_session_ticket(body), &self.ticket_sink)
            {
                if let Ok(psk) = keys::resumption_psk(self.cipher, &self.res_master, &t.nonce) {
                    sink.cfg.resumption.lock().unwrap().push(
                        &sink.name,
                        StoredPsk {
                            psk,
                            ticket: t.ticket,
                            age_add: t.age_add,
                            // RFC 8446 ticket lifetime is seconds; keep a
                            // 60 s safety margin before expiry.
                            lifetime_ms: (t.lifetime_secs as u64)
                                .saturating_mul(1000)
                                .saturating_sub(60_000),
                            obtained: Instant::now(),
                            cipher: self.cipher,
                        },
                    );
                }
            }
        }
        self.hs_post = cur.to_vec();
    }
}

impl<S: AsyncRead + AsyncWrite + Unpin> AsyncRead for MiniTls<S> {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut TaskContext<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        if buf.remaining() == 0 {
            return Poll::Ready(Ok(()));
        }
        let this = &mut *self;
        loop {
            if !this.plain_out.is_empty() {
                let n = buf.remaining().min(this.plain_out.len());
                buf.put_slice(&this.plain_out[..n]);
                if n == this.plain_out.len() {
                    this.plain_out = Bytes::new();
                } else {
                    this.plain_out.advance(n);
                }
                return Poll::Ready(Ok(()));
            }
            if this.inbound_closed {
                return Poll::Ready(Ok(()));
            }
            if this.raw_in.len() >= HEADER_LEN {
                let len = u16::from_be_bytes([this.raw_in[3], this.raw_in[4]]) as usize;
                if len > MAX_CIPHERTEXT {
                    return Poll::Ready(Err(io::Error::new(
                        io::ErrorKind::InvalidData,
                        "oversized TLS record",
                    )));
                }
                if this.raw_in.len() >= HEADER_LEN + len {
                    let mut record = this.raw_in.split_to(HEADER_LEN + len);
                    match record[0] {
                        CT_APPLICATION_DATA => {
                            let (inner, data) = this
                                .recv
                                .decrypt(&mut record)
                                .map_err(|e| io::Error::new(io::ErrorKind::InvalidData, e))?;
                            match inner {
                                CT_APPLICATION_DATA => {
                                    let end = HEADER_LEN + data.len();
                                    this.plain_out = record.freeze().slice(HEADER_LEN..end);
                                }
                                CT_HANDSHAKE => {
                                    this.hs_post.extend_from_slice(data);
                                    this.process_post_hs();
                                }
                                CT_ALERT => this.inbound_closed = true,
                                _ => {}
                            }
                        }
                        CT_ALERT => this.inbound_closed = true,
                        _ => {}
                    }
                    continue;
                }
            }

            let room = HEADER_LEN + MAX_CIPHERTEXT - this.raw_in.len();
            this.raw_in.reserve(room);
            let mut incoming = (&mut this.raw_in).limit(room);
            if std::task::ready!(poll_read_buf(Pin::new(&mut this.io), cx, &mut incoming))? == 0 {
                this.inbound_closed = true;
            }
        }
    }
}

impl<S: AsyncRead + AsyncWrite + Unpin> AsyncWrite for MiniTls<S> {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut TaskContext<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        if buf.is_empty() {
            return Poll::Ready(Ok(0));
        }
        let this = &mut *self;
        if this.want_close_sent {
            return Poll::Ready(Err(io::ErrorKind::BrokenPipe.into()));
        }

        std::task::ready!(drain_pending(this, cx))?;
        let n = buf.len().min(MAX_PLAINTEXT);
        this.send
            .encrypt(CT_APPLICATION_DATA, &buf[..n], &mut this.write_pending)
            .map_err(io::Error::other)?;
        // If the socket blocks, the remainder stays queued until the next poll.
        if let Poll::Ready(Err(e)) = drain_pending(this, cx) {
            return Poll::Ready(Err(e));
        }
        Poll::Ready(Ok(n))
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut TaskContext<'_>) -> Poll<io::Result<()>> {
        let this = &mut *self;
        std::task::ready!(drain_pending(this, cx))?;
        Pin::new(&mut this.io).poll_flush(cx)
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut TaskContext<'_>) -> Poll<io::Result<()>> {
        let this = &mut *self;
        std::task::ready!(drain_pending(this, cx))?;
        if !this.want_close_sent {
            this.send
                .encrypt(CT_ALERT, &[0x01, 0x00], &mut this.write_pending)
                .map_err(io::Error::other)?;
            this.want_close_sent = true;
            std::task::ready!(drain_pending(this, cx))?;
        }
        Pin::new(&mut this.io).poll_shutdown(cx)
    }
}

/// Push as much buffered ciphertext as the socket takes right now.
fn drain_pending<S: AsyncWrite + Unpin>(
    this: &mut MiniTls<S>,
    cx: &mut TaskContext<'_>,
) -> Poll<io::Result<()>> {
    while this.write_offset < this.write_pending.len() {
        let pending = &this.write_pending[this.write_offset..];
        let n = std::task::ready!(Pin::new(&mut this.io).poll_write(cx, pending))?;
        if n == 0 {
            return Poll::Ready(Err(io::Error::new(io::ErrorKind::WriteZero, "tls write")));
        }
        this.write_offset += n;
    }
    this.write_pending.clear();
    this.write_offset = 0;
    Poll::Ready(Ok(()))
}
