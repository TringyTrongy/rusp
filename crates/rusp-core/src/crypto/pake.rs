//! Key agreement from a password: symmetric SPAKE2 over Ed25519.
//!
//! A wrong guess yields an unrelated key, and each attempt costs the attacker
//! a live connection. The shared secret goes to `from_shared`, whose
//! confirmation step turns a wrong password into [`Error::BadCode`].

use spake2::{Ed25519Group, Identity, Password, Spake2};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, BufReader, BufWriter};
use zeroize::Zeroizing;

use super::{IO_BUFFER, Role, SecureChannel, from_shared};
use crate::error::{Error, Result};

/// What a password-authenticated handshake runs on. Both sides must use the
/// same identity and salt.
#[derive(Clone, Copy)]
pub struct PakeParams<'a> {
    pub password: &'a [u8],
    /// The SPAKE2 identity.
    pub identity: &'static [u8],
    /// The HKDF salt for the keys derived from the shared secret.
    pub salt: &'static [u8],
}

/// Run SPAKE2 over a stream's two halves and return the encrypted channel.
pub async fn handshake_pake<R, W>(
    r: R,
    w: W,
    p: PakeParams<'_>,
    role: Role,
) -> Result<SecureChannel<R, W>>
where
    R: AsyncRead + Unpin,
    W: AsyncWrite + Unpin,
{
    let mut r = BufReader::with_capacity(IO_BUFFER, r);
    let mut w = BufWriter::with_capacity(IO_BUFFER, w);

    let (spake, outbound) = Spake2::<Ed25519Group>::start_symmetric(
        &Password::new(p.password),
        &Identity::new(p.identity),
    );
    w.write_u8(outbound.len() as u8).await?;
    w.write_all(&outbound).await?;
    w.flush().await?;

    let len = r.read_u8().await? as usize;
    if len == 0 || len > 64 {
        return Err(Error::protocol("malformed key exchange message"));
    }
    let mut inbound = vec![0u8; len];
    r.read_exact(&mut inbound).await?;
    let shared = Zeroizing::new(spake.finish(&inbound).map_err(|_| Error::BadCode)?);
    from_shared(r, w, &shared, p.salt, role).await
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::code::Code;
    use crate::protocol::KIND_DATA;

    /// The channel and handshake exactly as v0.1.0 shipped them (only the
    /// password now comes in as bytes), to prove word codes still interoperate.
    mod v1 {
        use chacha20poly1305::{
            ChaCha20Poly1305, Nonce,
            aead::{AeadInPlace, KeyInit},
        };
        use hkdf::Hkdf;
        use hmac::{Hmac, Mac};
        use sha2::Sha256;
        use spake2::{Ed25519Group, Identity, Password, Spake2};
        use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, BufStream};

        use crate::crypto::Role;
        use crate::error::{Error, Result};

        pub const MAX_FRAME: usize = 64 << 20;
        const TAG_LEN: usize = 16;
        const IO_BUFFER: usize = 256 << 10;

        type HmacSha256 = Hmac<Sha256>;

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
            let mut mac =
                <HmacSha256 as Mac>::new_from_slice(key).expect("hmac accepts any key length");
            mac.update(label);
            mac
        }

        impl<S: AsyncRead + AsyncWrite + Unpin> SecureChannel<S> {
            pub async fn handshake(stream: S, password: &[u8], role: Role) -> Result<Self> {
                let mut io = BufStream::with_capacity(IO_BUFFER, IO_BUFFER, stream);

                let (spake, outbound) = Spake2::<Ed25519Group>::start_symmetric(
                    &Password::new(password),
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
                        Error::protocol(
                            "decryption failed: the stream was corrupted or tampered with",
                        )
                    })?;
                Ok((self.rbuf[0], &self.rbuf[1..]))
            }

            pub async fn flush(&mut self) -> Result<()> {
                self.io.flush().await?;
                Ok(())
            }
        }
    }

    #[tokio::test]
    async fn compat_v1_word_code() {
        let code = Code::parse("1234-alpha-bravo-charlie").unwrap();
        for old_role in [Role::Sender, Role::Receiver] {
            let new_role = match old_role {
                Role::Sender => Role::Receiver,
                Role::Receiver => Role::Sender,
            };
            let (a, b) = tokio::io::duplex(1 << 16);
            let password = code.as_str().as_bytes().to_vec();
            let old = tokio::spawn(async move {
                let mut ch = v1::SecureChannel::handshake(a, &password, old_role)
                    .await
                    .unwrap();
                ch.send_frame(KIND_DATA, b"from v0.1").await.unwrap();
                ch.flush().await.unwrap();
                let (k, p) = ch.recv_frame().await.unwrap();
                assert_eq!((k, p), (KIND_DATA, &b"from v0.2"[..]));
            });
            let (r, w) = tokio::io::split(b);
            let mut new = handshake_pake(r, w, code.pake_params(), new_role)
                .await
                .unwrap();
            let (k, p) = new.recv_frame().await.unwrap();
            assert_eq!((k, p), (KIND_DATA, &b"from v0.1"[..]));
            new.send_frame(KIND_DATA, b"from v0.2").await.unwrap();
            new.flush().await.unwrap();
            old.await.unwrap();
        }
    }

    #[tokio::test]
    async fn compat_v1_rejects_a_wrong_word_code() {
        let code = Code::parse("1234-alpha-bravo-charlie").unwrap();
        let (a, b) = tokio::io::duplex(1 << 16);
        let old = tokio::spawn(async move {
            v1::SecureChannel::handshake(a, b"1234-alpha-bravo-delta", Role::Sender)
                .await
                .err()
        });
        let (r, w) = tokio::io::split(b);
        let new = handshake_pake(r, w, code.pake_params(), Role::Receiver).await;
        assert!(matches!(new, Err(Error::BadCode)));
        assert!(matches!(old.await.unwrap(), Some(Error::BadCode)));
    }
}
