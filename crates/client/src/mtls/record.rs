//! TLS 1.3 record layer: framing + AEAD protection (AES-GCM / ChaCha20).

use anyhow::{bail, Context, Result};
use ring::aead::{Aad, LessSafeKey, Nonce, UnboundKey};
use tokio::io::{AsyncRead, AsyncReadExt};

use super::keys::{Cipher, TrafficSecret};

pub const CT_CHANGE_CIPHER_SPEC: u8 = 20;
pub const CT_ALERT: u8 = 21;
pub const CT_HANDSHAKE: u8 = 22;
pub const CT_APPLICATION_DATA: u8 = 23;

pub const HEADER_LEN: usize = 5;
pub const MAX_PLAINTEXT: usize = 1 << 14;
pub const MAX_CIPHERTEXT: usize = MAX_PLAINTEXT + 256;
const TAG_LEN: usize = 16;

/// One direction's AEAD state: key, fixed IV, sequence counter.
pub struct CipherState {
    key: LessSafeKey,
    iv: [u8; 12],
    seq: u64,
}

impl CipherState {
    pub fn new(cipher: Cipher, secret: &TrafficSecret) -> Result<Self> {
        let (key, iv) = secret.key_iv()?;
        let alg = match cipher {
            Cipher::Aes128GcmSha256 => &ring::aead::AES_128_GCM,
            Cipher::Aes256GcmSha384 => &ring::aead::AES_256_GCM,
            Cipher::Chacha20Poly1305Sha256 => &ring::aead::CHACHA20_POLY1305,
        };
        let key = LessSafeKey::new(
            UnboundKey::new(alg, &key).map_err(|_| anyhow::anyhow!("aead key"))?,
        );
        Ok(CipherState { key, iv, seq: 0 })
    }

    fn nonce(&self) -> Result<Nonce> {
        let mut n = self.iv;
        let s = self.seq.to_be_bytes();
        for i in 0..8 {
            n[4 + i] ^= s[i];
        }
        Ok(Nonce::assume_unique_for_key(n))
    }

    /// Encrypt a TLS 1.3 record into the caller's reusable buffer.
    pub fn encrypt(
        &mut self,
        inner_type: u8,
        plaintext: &[u8],
        record: &mut Vec<u8>,
    ) -> Result<()> {
        anyhow::ensure!(plaintext.len() <= MAX_PLAINTEXT, "oversized TLS plaintext");
        let len = plaintext.len() + 1 + TAG_LEN;
        let [hi, lo] = (len as u16).to_be_bytes();
        let header = [CT_APPLICATION_DATA, 0x03, 0x03, hi, lo];
        record.clear();
        record.reserve(HEADER_LEN + len);
        record.extend_from_slice(&header);
        record.extend_from_slice(plaintext);
        record.push(inner_type);
        let nonce = self.nonce()?;
        let tag = self
            .key
            .seal_in_place_separate_tag(nonce, Aad::from(header), &mut record[HEADER_LEN..])
            .map_err(|_| anyhow::anyhow!("aead seal"))?;
        self.seq += 1;
        record.extend_from_slice(tag.as_ref());
        Ok(())
    }

    /// Decrypt a TLSCiphertext record in place and borrow its plaintext.
    pub fn decrypt<'a>(&mut self, record: &'a mut [u8]) -> Result<(u8, &'a [u8])> {
        if record.len() < HEADER_LEN + TAG_LEN + 1 {
            bail!("short record");
        }
        let (header, body) = record.split_at_mut(HEADER_LEN);
        let nonce = self.nonce()?;
        let plaintext = self
            .key
            .open_in_place(nonce, Aad::from(&*header), body)
            .map_err(|_| anyhow::anyhow!("aead open failed (bad record)"))?;
        self.seq += 1;
        anyhow::ensure!(
            plaintext.len() <= MAX_PLAINTEXT + 1,
            "oversized TLS inner plaintext"
        );
        let type_pos = plaintext
            .iter()
            .rposition(|&byte| byte != 0)
            .context("no inner content type")?;
        Ok((plaintext[type_pos], &plaintext[..type_pos]))
    }
}

/// Read one raw TLS record header+body from the stream.
pub async fn read_record<R: AsyncRead + Unpin>(r: &mut R) -> Result<(u8, Vec<u8>)> {
    let mut hdr = [0u8; HEADER_LEN];
    r.read_exact(&mut hdr).await?;
    let len = u16::from_be_bytes([hdr[3], hdr[4]]) as usize;
    if len > MAX_CIPHERTEXT {
        bail!("oversized record {len}");
    }
    let mut rec = Vec::with_capacity(HEADER_LEN + len);
    rec.extend_from_slice(&hdr);
    rec.resize(HEADER_LEN + len, 0);
    r.read_exact(&mut rec[HEADER_LEN..]).await?;
    Ok((hdr[0], rec))
}

/// Frame with an explicit legacy record version.
pub fn frame_v(content_type: u8, version: [u8; 2], payload: &[u8]) -> Vec<u8> {
    let mut rec = Vec::with_capacity(5 + payload.len());
    rec.push(content_type);
    rec.extend_from_slice(&version);
    rec.extend_from_slice(&(payload.len() as u16).to_be_bytes());
    rec.extend_from_slice(payload);
    rec
}
