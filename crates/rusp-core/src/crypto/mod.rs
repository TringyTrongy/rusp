//! Key schedule and the encrypted, framed channel.
//!
//! 1. A key agreement ([`handshake_pake`] for codes) gives both sides a
//!    shared secret.
//! 2. `from_shared` derives one key per direction, a confirmation key and an
//!    exporter secret from it with HKDF-SHA256. Both sides exchange an HMAC
//!    over their role so a wrong code fails immediately with
//!    [`Error::BadCode`] instead of as a garbled stream.
//! 3. Every frame is `u32 length || ChaCha20-Poly1305(plaintext)` with the frame
//!    counter as nonce. Reordered, replayed or dropped frames fail to decrypt.
//!
//! A channel splits into a [`SecureReader`] and a [`SecureWriter`], each
//! buffered on its own half of the stream. [`SecureReader::recv_frame`] is not
//! cancel-safe, so a link's reader runs in its own task ([`spawn_reader`]) and
//! hands decrypted frames over a bounded channel that is.

pub(crate) mod noise;
mod pake;

use std::io;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};

use chacha20poly1305::{
    ChaCha20Poly1305, Key, Nonce,
    aead::{AeadInPlace, KeyInit},
};
use hkdf::Hkdf;
use hmac::{Hmac, Mac};
use sha2::Sha256;
use tokio::io::{
    AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, BufReader, BufWriter, ReadHalf, WriteHalf,
};
use tokio::sync::{OwnedSemaphorePermit, Semaphore, mpsc};
use tokio::task::AbortHandle;
use zeroize::{Zeroize, Zeroizing};

use crate::code::Code;
use crate::error::{Error, Result};
use crate::protocol::{KIND_MSG, Msg};

pub use pake::{PakeParams, handshake_pake};

/// Largest plaintext accepted in one frame. Data frames are much smaller;
/// this bounds control messages such as an offer listing many files.
pub const MAX_FRAME: usize = 64 << 20;
const TAG_LEN: usize = 16;
const IO_BUFFER: usize = 256 << 10;
/// Frames a reader task decrypts ahead of whoever consumes them, and the
/// bytes those may add up to. A frame larger than that waits until every
/// frame before it has been consumed.
const READ_AHEAD: usize = 32;
const READ_AHEAD_BYTES: usize = 8 << 20;
/// Frame buffers larger than this are freed rather than reused.
const POOLED_MAX: usize = 1 << 20;

type HmacSha256 = Hmac<Sha256>;

/// The write half of a link, whatever stream it runs over.
pub type BoxWrite = Box<dyn AsyncWrite + Send + Unpin>;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Role {
    Sender,
    Receiver,
}

pub struct SecureChannel<R, W> {
    r: SecureReader<R>,
    w: SecureWriter<W>,
    exporter: Zeroizing<[u8; 32]>,
}

/// The decrypting half of a [`SecureChannel`].
pub struct SecureReader<R> {
    io: BufReader<R>,
    rx: ChaCha20Poly1305,
    rx_counter: u64,
    rbuf: Vec<u8>,
    max_frame: FrameLimit,
}

/// A reader's limit on frame size. It can still change once the reader runs
/// in its own task, so a limit set until an offer is accepted can be lifted.
#[derive(Clone)]
pub(crate) struct FrameLimit(Arc<AtomicUsize>);

impl FrameLimit {
    fn new() -> FrameLimit {
        FrameLimit(Arc::new(AtomicUsize::new(MAX_FRAME)))
    }

    pub(crate) fn set(&self, max: usize) {
        self.0.store(max.min(MAX_FRAME), Ordering::Relaxed);
    }

    fn get(&self) -> usize {
        self.0.load(Ordering::Relaxed)
    }
}

/// The encrypting half of a [`SecureChannel`].
pub struct SecureWriter<W> {
    io: BufWriter<W>,
    tx: ChaCha20Poly1305,
    tx_counter: u64,
    wbuf: Vec<u8>,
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

/// Derive the channel keys from a secret both sides agreed on, and check that
/// they did agree.
pub(crate) async fn from_shared<R, W>(
    mut r: BufReader<R>,
    mut w: BufWriter<W>,
    ikm: &[u8],
    salt: &[u8],
    role: Role,
) -> Result<SecureChannel<R, W>>
where
    R: AsyncRead + Unpin,
    W: AsyncWrite + Unpin,
{
    let hk = Hkdf::<Sha256>::new(Some(salt), ikm);
    let mut sender_key = Zeroizing::new([0u8; 32]);
    let mut receiver_key = Zeroizing::new([0u8; 32]);
    let mut confirm_key = Zeroizing::new([0u8; 32]);
    let mut exporter = Zeroizing::new([0u8; 32]);
    hk.expand(b"key sender->receiver", sender_key.as_mut())
        .expect("valid length");
    hk.expand(b"key receiver->sender", receiver_key.as_mut())
        .expect("valid length");
    hk.expand(b"key confirmation", confirm_key.as_mut())
        .expect("valid length");
    hk.expand(b"exporter", exporter.as_mut())
        .expect("valid length");

    let (mine, theirs): (&[u8], &[u8]) = match role {
        Role::Sender => (b"confirm sender", b"confirm receiver"),
        Role::Receiver => (b"confirm receiver", b"confirm sender"),
    };
    w.write_all(
        &confirm_tag(confirm_key.as_ref(), mine)
            .finalize()
            .into_bytes(),
    )
    .await?;
    w.flush().await?;
    let mut peer_tag = [0u8; 32];
    r.read_exact(&mut peer_tag).await?;
    confirm_tag(confirm_key.as_ref(), theirs)
        .verify_slice(&peer_tag)
        .map_err(|_| Error::BadCode)?;

    let (tx_key, rx_key) = match role {
        Role::Sender => (&sender_key, &receiver_key),
        Role::Receiver => (&receiver_key, &sender_key),
    };
    Ok(SecureChannel {
        r: SecureReader {
            io: r,
            rx: ChaCha20Poly1305::new(Key::from_slice(rx_key.as_ref())),
            rx_counter: 0,
            rbuf: Vec::new(),
            max_frame: FrameLimit::new(),
        },
        w: SecureWriter {
            io: w,
            tx: ChaCha20Poly1305::new(Key::from_slice(tx_key.as_ref())),
            tx_counter: 0,
            wbuf: Vec::with_capacity(IO_BUFFER),
        },
        exporter,
    })
}

/// HKDF-Expand of an exporter secret, for keys bound to one channel.
pub(crate) fn export(exporter: &[u8; 32], label: &[u8]) -> Zeroizing<[u8; 32]> {
    let hk = Hkdf::<Sha256>::from_prk(exporter).expect("32 bytes is a valid PRK");
    let mut out = Zeroizing::new([0u8; 32]);
    hk.expand(label, out.as_mut()).expect("valid length");
    out
}

impl<S: AsyncRead + AsyncWrite> SecureChannel<ReadHalf<S>, WriteHalf<S>> {
    /// Run the key exchange for `code` over a single stream and return the
    /// encrypted channel.
    pub async fn handshake(stream: S, code: &Code, role: Role) -> Result<Self> {
        let (r, w) = tokio::io::split(stream);
        handshake_pake(r, w, code.pake_params(), role).await
    }
}

impl<R, W> SecureChannel<R, W> {
    /// A secret only the two ends of this channel know, expanded for `label`.
    pub fn export(&self, label: &[u8]) -> Zeroizing<[u8; 32]> {
        export(&self.exporter, label)
    }

    /// Separate the two directions, plus the exporter secret.
    pub fn into_split(self) -> (SecureReader<R>, SecureWriter<W>, Zeroizing<[u8; 32]>) {
        (self.r, self.w, self.exporter)
    }

    /// The reader's frame size limit, which stays adjustable after the
    /// channel became a link.
    pub(crate) fn frame_limit(&self) -> FrameLimit {
        self.r.max_frame.clone()
    }
}

impl<R: AsyncRead + Unpin, W: AsyncWrite + Unpin> SecureChannel<R, W> {
    /// Encrypt and queue one frame. Call [`flush`](Self::flush) before waiting for a reply.
    pub async fn send_frame(&mut self, kind: u8, payload: &[u8]) -> Result<()> {
        self.w.send_frame(kind, payload).await
    }

    /// Read and decrypt one frame. Returns its kind and plaintext payload.
    pub async fn recv_frame(&mut self) -> Result<(u8, &[u8])> {
        self.r.recv_frame().await
    }

    pub async fn send_msg(&mut self, msg: &Msg) -> Result<()> {
        self.w.send_msg(msg).await
    }

    pub async fn recv_msg(&mut self) -> Result<Msg> {
        self.r.recv_msg().await
    }

    pub async fn flush(&mut self) -> Result<()> {
        self.w.flush().await
    }
}

impl<R: AsyncRead + Unpin> SecureReader<R> {
    /// Refuse frames with more than `max` bytes of plaintext.
    pub fn set_max_frame(&mut self, max: usize) {
        self.max_frame.set(max);
    }

    /// Read and decrypt one frame. Returns its kind and plaintext payload.
    /// Not cancel-safe: dropping it midway loses the frame.
    pub async fn recv_frame(&mut self) -> Result<(u8, &[u8])> {
        let mut buf = std::mem::take(&mut self.rbuf);
        let r = self.read_into(&mut buf).await;
        self.rbuf = buf;
        r?;
        Ok((self.rbuf[0], &self.rbuf[1..]))
    }

    pub async fn recv_msg(&mut self) -> Result<Msg> {
        let (kind, payload) = self.recv_frame().await?;
        if kind != KIND_MSG {
            return Err(Error::protocol("expected a control message"));
        }
        Msg::decode(payload)
    }

    /// Read one frame into `buf`, leaving `kind || payload` there.
    async fn read_into(&mut self, buf: &mut Vec<u8>) -> Result<()> {
        let len = self.read_len().await?;
        self.read_body(len, buf).await
    }

    /// The length on the wire of the next frame.
    async fn read_len(&mut self) -> Result<usize> {
        let len = self.io.read_u32().await? as usize;
        if !(1 + TAG_LEN..=self.max_frame.get() + TAG_LEN).contains(&len) {
            return Err(Error::protocol("bad frame length"));
        }
        Ok(len)
    }

    async fn read_body(&mut self, len: usize, buf: &mut Vec<u8>) -> Result<()> {
        // Reused buffers are already initialised, so this only fills the growth.
        buf.resize(len, 0);
        self.io.read_exact(buf).await?;
        let n = nonce(self.rx_counter);
        self.rx_counter += 1;
        self.rx.decrypt_in_place(&n, b"", buf).map_err(|_| {
            Error::protocol("decryption failed: the stream was corrupted or tampered with")
        })
    }
}

impl<W: AsyncWrite + Unpin> SecureWriter<W> {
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

    pub async fn send_msg(&mut self, msg: &Msg) -> Result<()> {
        let json = serde_json::to_vec(msg).map_err(|e| Error::protocol(e.to_string()))?;
        self.send_frame(KIND_MSG, &json).await
    }

    pub async fn flush(&mut self) -> Result<()> {
        self.io.flush().await?;
        Ok(())
    }
}

impl<W: AsyncWrite + Send + Unpin + 'static> SecureWriter<W> {
    /// The same writer over a type-erased stream, so links over different
    /// transports look alike. Must not hold unflushed frames, which is the
    /// case right after a handshake.
    pub(crate) fn boxed(self) -> SecureWriter<BoxWrite> {
        debug_assert!(
            self.io.buffer().is_empty(),
            "boxing a writer with unflushed frames"
        );
        SecureWriter {
            io: BufWriter::with_capacity(IO_BUFFER, Box::new(self.io.into_inner())),
            tx: self.tx,
            tx_counter: self.tx_counter,
            wbuf: self.wbuf,
        }
    }
}

/// Spare frame buffers, so a busy link doesn't allocate for every frame.
#[derive(Clone, Default)]
pub(crate) struct Pool(Arc<Mutex<Vec<Vec<u8>>>>);

impl Pool {
    pub(crate) fn take(&self) -> Vec<u8> {
        self.0.lock().unwrap().pop().unwrap_or_default()
    }

    pub(crate) fn give(&self, buf: Vec<u8>) {
        if buf.capacity() > POOLED_MAX {
            return;
        }
        let mut spare = self.0.lock().unwrap();
        if spare.len() < READ_AHEAD + 2 {
            spare.push(buf);
        }
    }
}

/// One decrypted frame.
pub struct Frame {
    /// `kind || payload`
    buf: Vec<u8>,
    pool: Pool,
    _budget: OwnedSemaphorePermit,
}

impl Frame {
    pub fn kind(&self) -> u8 {
        self.buf[0]
    }

    pub fn payload(&self) -> &[u8] {
        &self.buf[1..]
    }
}

impl Drop for Frame {
    fn drop(&mut self) {
        // A message may carry credentials; don't leave it for the next frame.
        if self.buf.first() == Some(&KIND_MSG) {
            self.buf.zeroize();
        }
        self.pool.give(std::mem::take(&mut self.buf));
    }
}

/// The frames of one link, decrypted ahead by a background task. Ends with
/// the error that stopped the reader; dropping it stops the task.
///
/// A [`Frame`] holds part of the read-ahead budget until it is dropped, so
/// drop each one before waiting for the next.
pub struct Frames {
    rx: mpsc::Receiver<Result<Frame>>,
    task: AbortHandle,
}

impl Frames {
    /// The next frame. Cancel-safe, so it can wait inside a `select!`.
    pub async fn recv(&mut self) -> Result<Frame> {
        match self.rx.recv().await {
            Some(frame) => frame,
            None => Err(io::Error::from(io::ErrorKind::UnexpectedEof).into()),
        }
    }
}

impl Drop for Frames {
    fn drop(&mut self) {
        self.task.abort();
    }
}

/// Move `reader` into a task that decrypts its frames into a bounded channel.
pub fn spawn_reader<R>(reader: SecureReader<R>) -> Frames
where
    R: AsyncRead + Send + Unpin + 'static,
{
    read_ahead(reader, READ_AHEAD_BYTES)
}

fn read_ahead<R>(mut reader: SecureReader<R>, budget_bytes: usize) -> Frames
where
    R: AsyncRead + Send + Unpin + 'static,
{
    let (tx, rx) = mpsc::channel(READ_AHEAD);
    let pool = Pool::default();
    let budget = Arc::new(Semaphore::new(budget_bytes));
    let task = tokio::spawn(async move {
        loop {
            let frame = async {
                let len = reader.read_len().await?;
                let permit = Arc::clone(&budget)
                    .acquire_many_owned(len.min(budget_bytes) as u32)
                    .await
                    .expect("the budget is never closed");
                let mut buf = pool.take();
                reader.read_body(len, &mut buf).await?;
                Ok(Frame {
                    buf,
                    pool: pool.clone(),
                    _budget: permit,
                })
            }
            .await;
            let failed = frame.is_err();
            if tx.send(frame).await.is_err() || failed {
                return;
            }
        }
    });
    Frames {
        rx,
        task: task.abort_handle(),
    }
}

#[cfg(test)]
mod tests {
    use std::time::Duration;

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

    type Duplex = tokio::io::DuplexStream;
    type Pair = (
        SecureChannel<ReadHalf<Duplex>, WriteHalf<Duplex>>,
        SecureChannel<ReadHalf<Duplex>, WriteHalf<Duplex>>,
    );

    async fn pair() -> Pair {
        let code = Code::parse("1234-alpha-bravo-charlie").unwrap();
        let (a, b) = tokio::io::duplex(1 << 16);
        let c2 = code.clone();
        let r = tokio::spawn(async move { SecureChannel::handshake(b, &c2, Role::Receiver).await });
        let s = SecureChannel::handshake(a, &code, Role::Sender)
            .await
            .unwrap();
        (s, r.await.unwrap().unwrap())
    }

    #[tokio::test]
    async fn exporter_is_shared_and_fresh_per_session() {
        let (s, r) = pair().await;
        assert_eq!(*s.export(b"label"), *r.export(b"label"));
        assert_ne!(*s.export(b"label"), *s.export(b"other label"));

        let (s2, r2) = pair().await;
        assert_eq!(*s2.export(b"label"), *r2.export(b"label"));
        assert_ne!(*s.export(b"label"), *s2.export(b"label"));

        let (_, _, exporter) = s.into_split();
        assert_eq!(*export(&exporter, b"label"), *r.export(b"label"));
    }

    #[tokio::test]
    async fn split_halves_carry_both_directions() {
        let (s, r) = pair().await;
        let (mut s_read, mut s_write, _) = s.into_split();
        let (r_read, mut r_write, _) = r.into_split();
        let mut r_frames = spawn_reader(r_read);

        let big = vec![7u8; 200_000];
        let sending = async {
            for i in 0..50u8 {
                s_write.send_frame(KIND_DATA, &[i; 1000]).await.unwrap();
            }
            s_write.send_frame(KIND_DATA, &big).await.unwrap();
            s_write.send_msg(&Msg::Done).await.unwrap();
            s_write.flush().await.unwrap();
        };
        let receiving = async {
            for i in 0..50u8 {
                let f = r_frames.recv().await.unwrap();
                assert_eq!((f.kind(), f.payload()), (KIND_DATA, &[i; 1000][..]));
            }
            let f = r_frames.recv().await.unwrap();
            assert_eq!(f.payload(), &big[..]);
            let f = r_frames.recv().await.unwrap();
            assert_eq!(f.kind(), KIND_MSG);
            assert!(matches!(Msg::decode(f.payload()).unwrap(), Msg::Done));
            r_write.send_msg(&Msg::Finished).await.unwrap();
            r_write.flush().await.unwrap();
        };
        tokio::join!(sending, receiving);
        assert!(matches!(s_read.recv_msg().await.unwrap(), Msg::Finished));

        // The sender going away ends the reader with an error, then EOF.
        drop((s_read, s_write));
        assert!(r_frames.recv().await.is_err());
        assert!(r_frames.recv().await.is_err());
    }

    #[tokio::test]
    async fn read_ahead_stays_within_its_budget() {
        let (mut s, r) = pair().await;
        let (r_read, _r_write, _) = r.into_split();
        let budget = 64 << 10;
        let mut frames = read_ahead(r_read, budget);
        let sizes = [40 << 10, 20 << 10, 30 << 10, budget + 1000, 50 << 10, 10];
        let sending = async {
            for (i, &n) in sizes.iter().enumerate() {
                s.send_frame(KIND_DATA, &vec![i as u8; n]).await.unwrap();
            }
            s.flush().await.unwrap();
        };
        let receiving = async {
            // Nothing consumed yet: only the first two fit.
            tokio::time::sleep(Duration::from_millis(100)).await;
            assert_eq!(frames.rx.len(), 2);
            // A frame over the whole budget waits for everything before it.
            for (i, &n) in sizes.iter().enumerate() {
                let f = frames.recv().await.unwrap();
                assert_eq!(f.payload().len(), n);
                assert!(f.payload().iter().all(|&b| b == i as u8));
            }
        };
        tokio::join!(sending, receiving);
    }

    #[tokio::test]
    async fn reader_refuses_frames_over_its_limit() {
        let (mut s, r) = pair().await;
        let (mut r_read, _r_write, _) = r.into_split();
        r_read.set_max_frame(1000);
        s.send_frame(KIND_DATA, &[0; 999]).await.unwrap();
        s.send_frame(KIND_DATA, &[0; 1000]).await.unwrap();
        s.flush().await.unwrap();
        assert_eq!(r_read.recv_frame().await.unwrap().1.len(), 999);
        assert!(matches!(
            r_read.recv_frame().await,
            Err(Error::Protocol(m)) if m.contains("frame length")
        ));
    }
}
