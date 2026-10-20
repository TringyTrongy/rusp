//! Key exchange and the encrypted, framed channel.
//!
//! 1. Both sides run symmetric SPAKE2 (Ed25519) with the code phrase as the
//!    password. A wrong guess yields an unrelated key, and each attempt costs
//!    the attacker a live connection.
//! 2. HKDF-SHA256 derives one key per direction plus a confirmation key. Both
//!    sides exchange an HMAC over their role so a wrong code fails immediately
//!    with [`Error::BadCode`] instead of as a garbled stream.
//! 3. Every frame is `u32 length || ChaCha20-Poly1305(plaintext)` with the frame
//!    counter as nonce. Reordered, replayed or dropped frames fail to decrypt.

use chacha20poly1305::{
    ChaCha20Poly1305, Nonce,
    aead::{AeadInPlace, KeyInit},
};
use hkdf::Hkdf;
use hmac::{Hmac, Mac};
use sha2::Sha256;
use spake2::{Ed25519Group, Identity, Password, Spake2};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, BufStream};

use crate::code::Code;
use crate::error::{Error, Result};
use crate::protocol::{KIND_MSG, Msg};

/// Largest plaintext accepted in one frame. Data frames are much smaller;
/// this bounds control messages such as an offer listing many files.
pub const MAX_FRAME: usize = 64 << 20;
const TAG_LEN: usize = 16;
const IO_BUFFER: usize = 256 << 10;

type HmacSha256 = Hmac<Sha256>;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Role {
    Sender,
    Receiver,
}

pub struct SecureChannel<S> {
    io: BufStream<S>,
    tx: ChaCha20Poly1305,
    tx_counter: u64,
    rx: ChaCha20Poly1305,
    rx_counter: u64,
    wbuf: Vec<u8>,
    rbuf: Vec<u8>,
}

fn nonce(counter: u64) -> Nonce {
    let mut n = [0u8; 12];
    n[4..].copy_from_slice(&counter.to_be_bytes());
    Nonce::from(n)
}

fn confirm_tag(key: &[u8], label: &[u8]) -> HmacSha256 {
    let mut mac = <HmacSha256 as Mac>::new_from_slice(key).expect("hmac accepts any key length");
    mac.update(label);
    mac
}

impl<S: AsyncRead + AsyncWrite + Unpin> SecureChannel<S> {
    /// Run the key exchange over `stream` and return the encrypted channel.
    pub async fn handshake(stream: S, code: &Code, role: Role) -> Result<Self> {
        let mut io = BufStream::with_capacity(IO_BUFFER, IO_BUFFER, stream);

        let (spake, outbound) = Spake2::<Ed25519Group>::start_symmetric(
            &Password::new(code.password()),
            &Identity::new(b"rusp/v1"),
        );
        io.write_u8(outbound.len() as u8).await?;
        io.write_all(&outbound).await?;
        io.flush().await?;

        let len = io.read_u8().await? as usize;
        if len == 0 || len > 64 {
            return Err(Error::protocol("malformed key exchange message"));
        }
        let mut inbound = vec![0u8; len];
        io.read_exact(&mut inbound).await?;
        let shared = spake.finish(&inbound).map_err(|_| Error::BadCode)?;

        let hk = Hkdf::<Sha256>::new(Some(b"rusp/v1"), &shared);
        let mut sender_key = [0u8; 32];
        let mut receiver_key = [0u8; 32];
        let mut confirm_key = [0u8; 32];
        hk.expand(b"key sender->receiver", &mut sender_key)
            .expect("valid length");
        hk.expand(b"key receiver->sender", &mut receiver_key)
            .expect("valid length");
        hk.expand(b"key confirmation", &mut confirm_key)
            .expect("valid length");

        let (mine, theirs): (&[u8], &[u8]) = match role {
            Role::Sender => (b"confirm sender", b"confirm receiver"),
            Role::Receiver => (b"confirm receiver", b"confirm sender"),
        };
        io.write_all(&confirm_tag(&confirm_key, mine).finalize().into_bytes())
            .await?;
        io.flush().await?;
        let mut peer_tag = [0u8; 32];
        io.read_exact(&mut peer_tag).await?;
        confirm_tag(&confirm_key, theirs)
            .verify_slice(&peer_tag)
            .map_err(|_| Error::BadCode)?;

        let (tx_key, rx_key) = match role {
            Role::Sender => (sender_key, receiver_key),
            Role::Receiver => (receiver_key, sender_key),
        };
        Ok(Self {
            io,
            tx: ChaCha20Poly1305::new(&tx_key.into()),
            tx_counter: 0,
            rx: ChaCha20Poly1305::new(&rx_key.into()),
            rx_counter: 0,
            wbuf: Vec::with_capacity(IO_BUFFER),
            rbuf: Vec::with_capacity(IO_BUFFER),
        })
    }

    /// Encrypt and queue one frame. Call [`flush`](Self::flush) before waiting for a reply.
    pub async fn send_frame(&mut self, kind: u8, payload: &[u8]) -> Result<()> {
        if payload.len() >= MAX_FRAME {
            return Err(Error::protocol("frame too large"));
        }
        self.wbuf.clear();
        self.wbuf.push(kind);
        self.wbuf.extend_from_slice(payload);
        let n = nonce(self.tx_counter);
        self.tx_counter += 1;
        self.tx
            .encrypt_in_place(&n, b"", &mut self.wbuf)
            .map_err(|_| Error::protocol("encryption failed"))?;
        self.io.write_u32(self.wbuf.len() as u32).await?;
        self.io.write_all(&self.wbuf).await?;
        Ok(())
    }

    /// Read and decrypt one frame. Returns its kind and plaintext payload.
    pub async fn recv_frame(&mut self) -> Result<(u8, &[u8])> {
        let len = self.io.read_u32().await? as usize;
        if !(1 + TAG_LEN..=MAX_FRAME + TAG_LEN).contains(&len) {
            return Err(Error::protocol("bad frame length"));
        }
        self.rbuf.resize(len, 0);
        self.io.read_exact(&mut self.rbuf).await?;
        let n = nonce(self.rx_counter);
        self.rx_counter += 1;
        self.rx
            .decrypt_in_place(&n, b"", &mut self.rbuf)
            .map_err(|_| {
                Error::protocol("decryption failed: the stream was corrupted or tampered with")
            })?;
        Ok((self.rbuf[0], &self.rbuf[1..]))
    }

    pub async fn send_msg(&mut self, msg: &Msg) -> Result<()> {
        let json = serde_json::to_vec(msg).map_err(|e| Error::protocol(e.to_string()))?;
        self.send_frame(KIND_MSG, &json).await
    }

    pub async fn recv_msg(&mut self) -> Result<Msg> {
        let (kind, payload) = self.recv_frame().await?;
        if kind != KIND_MSG {
            return Err(Error::protocol("expected a control message"));
        }
        Msg::decode(payload)
    }

    pub async fn flush(&mut self) -> Result<()> {
        self.io.flush().await?;
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::protocol::KIND_DATA;

    #[tokio::test]
    async fn round_trip_and_wrong_code() {
        let code = Code::parse("1234-alpha-bravo-charlie").unwrap();
        let (a, b) = tokio::io::duplex(1 << 16);
        let c2 = code.clone();
        let t = tokio::spawn(async move {
            let mut ch = SecureChannel::handshake(b, &c2, Role::Receiver)
                .await
                .unwrap();
            let (k, p) = ch.recv_frame().await.unwrap();
            assert_eq!((k, p), (KIND_DATA, &b"hello"[..]));
            ch.send_frame(KIND_DATA, b"world").await.unwrap();
            ch.flush().await.unwrap();
        });
        let mut ch = SecureChannel::handshake(a, &code, Role::Sender)
            .await
            .unwrap();
        ch.send_frame(KIND_DATA, b"hello").await.unwrap();
        ch.flush().await.unwrap();
        let (k, p) = ch.recv_frame().await.unwrap();
        assert_eq!((k, p), (KIND_DATA, &b"world"[..]));
        t.await.unwrap();

        let wrong = Code::parse("1234-alpha-bravo-delta").unwrap();
        let (a, b) = tokio::io::duplex(1 << 16);
        let t = tokio::spawn(async move {
            SecureChannel::handshake(b, &wrong, Role::Receiver)
                .await
                .err()
        });
        let err = SecureChannel::handshake(a, &code, Role::Sender).await.err();
        assert!(matches!(err, Some(Error::BadCode)));
        assert!(matches!(t.await.unwrap(), Some(Error::BadCode)));
    }
}
