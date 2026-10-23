//! Key agreement between two devices' long-term keys: Noise XX, then the
//! check number both screens show.
//!
//! The handshake proves each side holds the static X25519 key it presents.
//! Its two split keys and its handshake hash are the secret `from_shared`
//! derives the channel from, so a Nearby link is the same channel as a code
//! link, keyed differently.
//!
//! Inside the channel the listener commits to a random nonce, the dialer
//! sends a nonce of its own, and the listener reveals the first. Both derive a
//! six-digit number from the two nonces and the channel's exporter. A man in
//! the middle runs two channels with different exporters, and has to commit
//! in one before it learns the dialer's nonce in the other, so whatever keys
//! it tries, each attempt shows matching numbers one time in a million.
//!
//! Each side also says, with its nonce, whether it remembers the other. A
//! device that remembers the other still shows the number while the other
//! doesn't remember it back, so the other has something to compare with.
//! The flag isn't part of the number. A device that claims to remember the
//! other when it doesn't only hides the number its own user needs.

use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use snow::params::{CipherChoice, DHChoice, HashChoice, NoiseParams};
use snow::resolvers::{CryptoResolver, DefaultResolver};
use snow::types::{Cipher, Dh, Hash, Random};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, BufReader, BufWriter};
use zeroize::Zeroizing;

use super::{IO_BUFFER, Role, SecureChannel, from_shared};
use crate::error::{Error, Result};
use crate::protocol::{Msg, Platform};
use crate::util::{from_hex, to_hex};

const PATTERN: &str = "Noise_XX_25519_ChaChaPoly_SHA256";
/// Every handshake message, payload included, fits in this.
const MAX_MESSAGE: usize = 1024;
/// Frames before the offer are check number messages or a refusal, all much
/// smaller. Anyone on the network can get this far, so a larger frame is
/// refused before a buffer for it is made.
const CHECK_FRAME_MAX: usize = 4 << 10;
/// The HKDF salt of the channel, and the start of the handshake's prologue.
pub(crate) const SALT: &[u8] = b"rusp/v2 nearby";
const COMMIT: &[u8] = b"rusp sas commit";
const CHECK: &[u8] = b"rusp/v2 sas";

/// How a device describes itself inside the handshake, where its name is
/// bound to its key.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct DeviceInfo {
    pub name: String,
    pub platform: Platform,
    pub proto: u32,
}

/// snow's own primitives, except that a key agreement with a low-order
/// point, which comes out as zeroes whatever the secret key is, fails
/// instead of handing an attacker a key it can predict.
struct Resolver;

impl CryptoResolver for Resolver {
    fn resolve_rng(&self) -> Option<Box<dyn Random>> {
        DefaultResolver.resolve_rng()
    }

    fn resolve_dh(&self, choice: &DHChoice) -> Option<Box<dyn Dh>> {
        DefaultResolver
            .resolve_dh(choice)
            .map(|dh| Box::new(Contributory(dh)) as Box<dyn Dh>)
    }

    fn resolve_hash(&self, choice: &HashChoice) -> Option<Box<dyn Hash>> {
        DefaultResolver.resolve_hash(choice)
    }

    fn resolve_cipher(&self, choice: &CipherChoice) -> Option<Box<dyn Cipher>> {
        DefaultResolver.resolve_cipher(choice)
    }
}

struct Contributory(Box<dyn Dh>);

impl Drop for Contributory {
    /// snow leaves the secret key behind in memory it frees: overwrite it.
    fn drop(&mut self) {
        self.0.set(&[0; 32]);
    }
}

impl Dh for Contributory {
    fn name(&self) -> &'static str {
        self.0.name()
    }

    fn pub_len(&self) -> usize {
        self.0.pub_len()
    }

    fn priv_len(&self) -> usize {
        self.0.priv_len()
    }

    fn set(&mut self, privkey: &[u8]) {
        self.0.set(privkey);
    }

    fn generate(&mut self, rng: &mut dyn Random) -> std::result::Result<(), snow::Error> {
        self.0.generate(rng)
    }

    fn pubkey(&self) -> &[u8] {
        self.0.pubkey()
    }

    fn privkey(&self) -> &[u8] {
        self.0.privkey()
    }

    fn dh(&self, pubkey: &[u8], out: &mut [u8]) -> std::result::Result<(), snow::Error> {
        self.0.dh(pubkey, out)?;
        // Not constant time, and needn't be: an all-zero result is public anyway.
        if out[..self.0.dh_len()].iter().all(|&b| b == 0) {
            return Err(snow::Error::Dh);
        }
        Ok(())
    }

    fn dh_len(&self) -> usize {
        self.0.dh_len()
    }
}

fn builder() -> snow::Builder<'static> {
    let params: NoiseParams = PATTERN.parse().expect("a valid Noise pattern");
    snow::Builder::with_resolver(params, Box::new(Resolver))
}

fn failed(e: snow::Error) -> Error {
    Error::protocol(format!("device handshake failed: {e}"))
}

/// A new static key: the secret and its public key.
pub(crate) fn generate_keypair() -> (Zeroizing<[u8; 32]>, [u8; 32]) {
    let snow::Keypair { private, public } = builder()
        .generate_keypair()
        .expect("the system random number generator works");
    let private = Zeroizing::new(private);
    let mut secret = Zeroizing::new([0u8; 32]);
    secret.copy_from_slice(&private);
    let public = public.as_slice().try_into().expect("32 bytes");
    (secret, public)
}

/// The public key of a static secret.
pub(crate) fn public_key(secret: &[u8; 32]) -> [u8; 32] {
    let mut dh = Resolver
        .resolve_dh(&DHChoice::Curve25519)
        .expect("X25519 is built in");
    dh.set(secret);
    dh.pubkey().try_into().expect("32 bytes")
}

/// A finished handshake: the channel, and who is on the other end.
pub(crate) struct Authenticated<R, W> {
    pub channel: SecureChannel<R, W>,
    /// The other side's static key, proven by the handshake.
    pub remote: [u8; 32],
    pub info: DeviceInfo,
}

/// Run Noise XX over a stream's two halves with the static key `secret`. The
/// dialer is the [`Role::Sender`]. `check_remote` sees the other side's
/// static key as soon as it is known; the dialer learns it before it reveals
/// its own, and stops there if the key isn't the one it expected. The channel
/// takes only small frames, enough for the check number, until the caller
/// raises its limit.
pub(crate) async fn handshake<R, W>(
    r: R,
    w: W,
    secret: &[u8; 32],
    prologue: &[u8],
    mine: &DeviceInfo,
    role: Role,
    check_remote: impl FnOnce(&[u8; 32]) -> Result<()>,
) -> Result<Authenticated<R, W>>
where
    R: AsyncRead + Unpin,
    W: AsyncWrite + Unpin,
{
    let mut r = BufReader::with_capacity(IO_BUFFER, r);
    let mut w = BufWriter::with_capacity(IO_BUFFER, w);
    let b = builder()
        .local_private_key(secret)
        .and_then(|b| b.prologue(prologue))
        .map_err(failed)?;
    let mut hs = match role {
        Role::Sender => b.build_initiator(),
        Role::Receiver => b.build_responder(),
    }
    .map_err(failed)?;
    let payload = serde_json::to_vec(mine).map_err(|e| Error::protocol(e.to_string()))?;
    let mut msg = vec![0u8; MAX_MESSAGE];
    let mut plain = vec![0u8; MAX_MESSAGE];

    let theirs = match role {
        Role::Sender => {
            // -> e
            let n = hs.write_message(&[], &mut msg).map_err(failed)?;
            send(&mut w, &msg[..n]).await?;
            // <- e, ee, s, es
            let n = recv(&mut r, &mut msg).await?;
            let p = hs.read_message(&msg[..n], &mut plain).map_err(failed)?;
            let theirs = &plain[..p];
            check_remote(&remote_static(&hs)?)?;
            let info = device_info(theirs)?;
            // -> s, se
            let n = hs.write_message(&payload, &mut msg).map_err(failed)?;
            send(&mut w, &msg[..n]).await?;
            info
        }
        Role::Receiver => {
            let n = recv(&mut r, &mut msg).await?;
            hs.read_message(&msg[..n], &mut plain).map_err(failed)?;
            let n = hs.write_message(&payload, &mut msg).map_err(failed)?;
            send(&mut w, &msg[..n]).await?;
            let n = recv(&mut r, &mut msg).await?;
            let p = hs.read_message(&msg[..n], &mut plain).map_err(failed)?;
            check_remote(&remote_static(&hs)?)?;
            device_info(&plain[..p])?
        }
    };

    let remote = remote_static(&hs)?;
    let mut ikm = Zeroizing::new(Vec::with_capacity(96));
    let hash = hs.get_handshake_hash().to_vec();
    let (k1, k2) = hs.dangerously_get_raw_split();
    let (k1, k2) = (Zeroizing::new(k1), Zeroizing::new(k2));
    ikm.extend_from_slice(k1.as_ref());
    ikm.extend_from_slice(k2.as_ref());
    ikm.extend_from_slice(&hash);
    let channel = from_shared(r, w, &ikm, SALT, role).await?;
    channel.frame_limit().set(CHECK_FRAME_MAX);
    Ok(Authenticated {
        channel,
        remote,
        info: theirs,
    })
}

fn remote_static(hs: &snow::HandshakeState) -> Result<[u8; 32]> {
    hs.get_remote_static()
        .and_then(|k| k.try_into().ok())
        .ok_or_else(|| Error::protocol("device handshake failed: no static key"))
}

fn device_info(payload: &[u8]) -> Result<DeviceInfo> {
    serde_json::from_slice(payload)
        .map_err(|e| Error::protocol(format!("bad device description: {e}")))
}

async fn send<W: AsyncWrite + Unpin>(w: &mut W, msg: &[u8]) -> Result<()> {
    w.write_u16(msg.len() as u16).await?;
    w.write_all(msg).await?;
    w.flush().await?;
    Ok(())
}

async fn recv<R: AsyncRead + Unpin>(r: &mut R, buf: &mut [u8]) -> Result<usize> {
    let n = r.read_u16().await? as usize;
    if n == 0 || n > buf.len() {
        return Err(Error::protocol("bad handshake message length"));
    }
    r.read_exact(&mut buf[..n]).await?;
    Ok(n)
}

/// What comparing check numbers gave.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct Check {
    /// `418 207`.
    pub number: String,
    /// The other device says it remembers this one.
    pub knows_you: bool,
}

/// The listener's half of the check number: commit, read the dialer's
/// nonce, reveal. `knows_them` tells the dialer whether this device
/// remembers it.
pub(crate) async fn check_number_listening<R, W>(
    ch: &mut SecureChannel<R, W>,
    knows_them: bool,
) -> Result<Check>
where
    R: AsyncRead + Unpin,
    W: AsyncWrite + Unpin,
{
    let mine: [u8; 32] = rand::random();
    ch.send_msg(&Msg::SasCommit {
        c: to_hex(&commitment(&mine)),
    })
    .await?;
    ch.flush().await?;
    let (theirs, knows_you) = match ch.recv_msg().await? {
        Msg::SasNonce { n, knows_you } => (nonce(&n)?, knows_you),
        other => return Err(other.unexpected()),
    };
    ch.send_msg(&Msg::SasReveal {
        n: to_hex(&mine),
        knows_you: knows_them,
    })
    .await?;
    ch.flush().await?;
    Ok(Check {
        number: check_number(ch, &theirs, &mine),
        knows_you,
    })
}

/// The dialer's half: read the commitment, send a nonce, and check the
/// revealed one against the commitment. A listener that turns the dialer
/// away says so here, in place of its commitment.
pub(crate) async fn check_number_dialing<R, W>(
    ch: &mut SecureChannel<R, W>,
    knows_them: bool,
) -> Result<Check>
where
    R: AsyncRead + Unpin,
    W: AsyncWrite + Unpin,
{
    let committed = match ch.recv_msg().await? {
        Msg::SasCommit { c } => nonce(&c)?,
        Msg::Decline { busy: true, .. } => return Err(Error::Busy),
        Msg::Decline { reason, .. } => return Err(Error::Declined(reason)),
        other => return Err(other.unexpected()),
    };
    let mine: [u8; 32] = rand::random();
    ch.send_msg(&Msg::SasNonce {
        n: to_hex(&mine),
        knows_you: knows_them,
    })
    .await?;
    ch.flush().await?;
    let (theirs, knows_you) = match ch.recv_msg().await? {
        Msg::SasReveal { n, knows_you } => (nonce(&n)?, knows_you),
        other => return Err(other.unexpected()),
    };
    if commitment(&theirs) != committed {
        return Err(Error::BadCode);
    }
    Ok(Check {
        number: check_number(ch, &mine, &theirs),
        knows_you,
    })
}

fn nonce(hex: &str) -> Result<[u8; 32]> {
    from_hex(hex).ok_or_else(|| Error::protocol("bad check number message"))
}

fn commitment(nonce: &[u8; 32]) -> [u8; 32] {
    Sha256::new()
        .chain_update(COMMIT)
        .chain_update(nonce)
        .finalize()
        .into()
}

/// `418 207`, from the dialer's nonce, the listener's, and the channel.
fn check_number<R, W>(ch: &SecureChannel<R, W>, dialer: &[u8; 32], listener: &[u8; 32]) -> String {
    let mut label = Vec::with_capacity(CHECK.len() + 64);
    label.extend_from_slice(CHECK);
    label.extend_from_slice(dialer);
    label.extend_from_slice(listener);
    let out = ch.export(&label);
    let n = u32::from_be_bytes(out[..4].try_into().expect("4 bytes")) % 1_000_000;
    format!("{:03} {:03}", n / 1000, n % 1000)
}

#[cfg(test)]
mod tests {
    use std::sync::{Arc, Mutex};

    use tokio::io::{DuplexStream, ReadHalf, WriteHalf};

    use super::*;
    use crate::protocol::KIND_MSG;

    type Channel = SecureChannel<ReadHalf<DuplexStream>, WriteHalf<DuplexStream>>;

    fn info(name: &str) -> DeviceInfo {
        DeviceInfo {
            name: name.into(),
            platform: Platform::Linux,
            proto: 2,
        }
    }

    async fn run(
        stream: DuplexStream,
        secret: &[u8; 32],
        name: &str,
        role: Role,
    ) -> Result<Authenticated<ReadHalf<DuplexStream>, WriteHalf<DuplexStream>>> {
        let (r, w) = tokio::io::split(stream);
        handshake(
            r,
            w,
            secret,
            b"test prologue",
            &info(name),
            role,
            |_| Ok(()),
        )
        .await
    }

    /// A dialer's and a listener's channel over one in-memory stream.
    async fn pair(
        dialer: &[u8; 32],
        listener: &[u8; 32],
    ) -> (
        Authenticated<ReadHalf<DuplexStream>, WriteHalf<DuplexStream>>,
        Authenticated<ReadHalf<DuplexStream>, WriteHalf<DuplexStream>>,
    ) {
        let (a, b) = tokio::io::duplex(1 << 16);
        let listener = *listener;
        let l = tokio::spawn(async move { run(b, &listener, "listener", Role::Receiver).await });
        let d = run(a, dialer, "dialer", Role::Sender).await.unwrap();
        (d, l.await.unwrap().unwrap())
    }

    #[tokio::test]
    async fn both_sides_agree_on_keys_and_check_number() {
        let (ds, dp) = generate_keypair();
        let (ls, lp) = generate_keypair();
        assert_eq!(public_key(&ds), dp);
        let (mut d, mut l) = pair(&ds, &ls).await;
        assert_eq!((d.remote, l.remote), (lp, dp));
        assert_eq!(
            (d.info.name.as_str(), l.info.name.as_str()),
            ("listener", "dialer")
        );
        assert_eq!(*d.channel.export(b"x"), *l.channel.export(b"x"));

        // The dialer remembers the listener, which doesn't remember it back.
        let (dc, lc) = tokio::join!(
            check_number_dialing(&mut d.channel, true),
            check_number_listening(&mut l.channel, false)
        );
        let (dc, lc) = (dc.unwrap(), lc.unwrap());
        assert!(!dc.knows_you && lc.knows_you);
        let dn = dc.number;
        assert_eq!(dn, lc.number);
        assert!(
            dn.len() == 7 && dn.as_bytes()[3] == b' ' && dn.replace(' ', "").parse::<u32>().is_ok(),
            "{dn}"
        );
    }

    #[tokio::test]
    async fn the_dialer_can_refuse_a_key_before_showing_its_own() {
        let (ds, _) = generate_keypair();
        let (ls, _) = generate_keypair();
        let (a, b) = tokio::io::duplex(1 << 16);
        let dialer = tokio::spawn(async move {
            let (r, w) = tokio::io::split(a);
            handshake(
                r,
                w,
                &ds,
                b"test prologue",
                &info("d"),
                Role::Sender,
                |_| Err(Error::IdentityChanged),
            )
            .await
            .err()
        });
        // The listener's side by hand, to see everything the dialer sends.
        let (mut r, mut w) = tokio::io::split(b);
        let mut hs = builder()
            .local_private_key(ls.as_ref())
            .and_then(|b| b.prologue(b"test prologue"))
            .and_then(|b| b.build_responder())
            .unwrap();
        let (mut msg, mut plain) = ([0u8; MAX_MESSAGE], [0u8; MAX_MESSAGE]);
        let n = recv(&mut r, &mut msg).await.unwrap();
        hs.read_message(&msg[..n], &mut plain).unwrap();
        let payload = serde_json::to_vec(&info("l")).unwrap();
        let n = hs.write_message(&payload, &mut msg).unwrap();
        send(&mut w, &msg[..n]).await.unwrap();
        assert!(matches!(
            dialer.await.unwrap(),
            Some(Error::IdentityChanged)
        ));
        // The dialer hung up without a third message: its key never left it.
        let mut rest = Vec::new();
        r.read_to_end(&mut rest).await.unwrap();
        assert!(rest.is_empty(), "{} more bytes", rest.len());
        assert!(hs.get_remote_static().is_none());
    }

    #[tokio::test]
    async fn different_prologues_fail() {
        let (ds, _) = generate_keypair();
        let (ls, _) = generate_keypair();
        let (a, b) = tokio::io::duplex(1 << 16);
        let l = tokio::spawn(async move {
            let (r, w) = tokio::io::split(b);
            handshake(r, w, &ls, b"one", &info("l"), Role::Receiver, |_| Ok(()))
                .await
                .err()
        });
        let (r, w) = tokio::io::split(a);
        let d = handshake(r, w, &ds, b"two", &info("d"), Role::Sender, |_| Ok(())).await;
        assert!(d.is_err());
        assert!(l.await.unwrap().is_some());
    }

    /// Relays the check number messages between two channels, letting
    /// `tamper` change the reveal on its way to the dialer.
    async fn relay_check_number(to_dialer: &mut Channel, to_listener: &mut Channel, tamper: bool) {
        let commit = to_listener.recv_msg().await.unwrap();
        to_dialer.send_msg(&commit).await.unwrap();
        to_dialer.flush().await.unwrap();
        let nonce = to_dialer.recv_msg().await.unwrap();
        to_listener.send_msg(&nonce).await.unwrap();
        to_listener.flush().await.unwrap();
        let reveal = match to_listener.recv_msg().await.unwrap() {
            Msg::SasReveal { knows_you, .. } if tamper => Msg::SasReveal {
                n: to_hex(&[7u8; 32]),
                knows_you,
            },
            other => other,
        };
        to_dialer.send_msg(&reveal).await.unwrap();
        to_dialer.flush().await.unwrap();
    }

    #[tokio::test]
    async fn a_man_in_the_middle_gets_different_check_numbers() {
        for tamper in [false, true] {
            let (ds, _) = generate_keypair();
            let (ls, _) = generate_keypair();
            let (ms, _) = generate_keypair();
            // The dialer reaches the attacker, which dials the listener.
            let (mut d, mut m_as_listener) = pair(&ds, &ms).await;
            let (mut m_as_dialer, mut l) = pair(&ms, &ls).await;
            assert_ne!(*d.channel.export(b"x"), *l.channel.export(b"x"));

            let (dn, ln, ()) = tokio::join!(
                check_number_dialing(&mut d.channel, false),
                check_number_listening(&mut l.channel, false),
                relay_check_number(&mut m_as_listener.channel, &mut m_as_dialer.channel, tamper),
            );
            if tamper {
                assert!(matches!(dn, Err(Error::BadCode)), "{dn:?}");
            } else {
                let (dn, ln) = (dn.unwrap(), ln.unwrap());
                assert_ne!(dn.number, ln.number, "two channels gave the same number");
            }
        }
    }

    #[tokio::test]
    async fn only_small_frames_are_read_before_the_check_number_is_done() {
        let (ds, _) = generate_keypair();
        let (ls, _) = generate_keypair();
        let (mut d, mut l) = pair(&ds, &ls).await;
        // A dialer that sends something huge where its nonce goes.
        let (listening, ()) = tokio::join!(check_number_listening(&mut l.channel, false), async {
            d.channel.recv_msg().await.unwrap();
            let big = vec![b' '; CHECK_FRAME_MAX + 1];
            d.channel.send_frame(KIND_MSG, &big).await.unwrap();
            d.channel.flush().await.unwrap();
        });
        assert!(
            matches!(&listening, Err(Error::Protocol(m)) if m.contains("frame length")),
            "{listening:?}"
        );
    }

    #[tokio::test]
    async fn a_refusal_comes_instead_of_the_commitment() {
        let (ds, _) = generate_keypair();
        let (ls, _) = generate_keypair();
        for (decline, busy) in [("", true), ("not accepting from unknown devices", false)] {
            let (mut d, mut l) = pair(&ds, &ls).await;
            l.channel
                .send_msg(&Msg::Decline {
                    reason: decline.into(),
                    busy,
                })
                .await
                .unwrap();
            l.channel.flush().await.unwrap();
            let r = check_number_dialing(&mut d.channel, false).await;
            match r {
                Err(Error::Busy) => assert!(busy),
                Err(Error::Declined(reason)) => assert_eq!(reason, decline),
                other => panic!("{other:?}"),
            }
        }
    }

    /// The X25519 points of small order, which turn any secret into zeroes.
    const LOW_ORDER: [[u8; 32]; 4] = [
        [0; 32],
        {
            let mut one = [0; 32];
            one[0] = 1;
            one
        },
        [
            0xe0, 0xeb, 0x7a, 0x7c, 0x3b, 0x41, 0xb8, 0xae, 0x16, 0x56, 0xe3, 0xfa, 0xf1, 0x9f,
            0xc4, 0x6a, 0xda, 0x09, 0x8d, 0xeb, 0x9c, 0x32, 0xb1, 0xfd, 0x86, 0x62, 0x05, 0x16,
            0x5f, 0x49, 0xb8, 0x00,
        ],
        [
            0x5f, 0x9c, 0x95, 0xbc, 0xa3, 0x50, 0x8c, 0x24, 0xb1, 0xd0, 0xb1, 0x55, 0x9c, 0x83,
            0xef, 0x5b, 0x04, 0x44, 0x5c, 0xc4, 0x58, 0x1c, 0x8e, 0x86, 0xd8, 0x22, 0x4e, 0xdd,
            0xd0, 0x9f, 0x11, 0x57,
        ],
    ];

    /// A key agreement that keeps its secret key where a test can see it.
    struct Spy(Arc<Mutex<[u8; 32]>>);

    impl Dh for Spy {
        fn name(&self) -> &'static str {
            "25519"
        }

        fn pub_len(&self) -> usize {
            32
        }

        fn priv_len(&self) -> usize {
            32
        }

        fn set(&mut self, privkey: &[u8]) {
            self.0.lock().unwrap().copy_from_slice(privkey);
        }

        fn generate(&mut self, _: &mut dyn Random) -> std::result::Result<(), snow::Error> {
            Ok(())
        }

        fn pubkey(&self) -> &[u8] {
            &[1; 32]
        }

        fn privkey(&self) -> &[u8] {
            &[1; 32]
        }

        fn dh(&self, _: &[u8], out: &mut [u8]) -> std::result::Result<(), snow::Error> {
            out.fill(1);
            Ok(())
        }
    }

    #[test]
    fn secret_keys_are_wiped_once_done_with() {
        let held = Arc::new(Mutex::new([0u8; 32]));
        let mut dh = Contributory(Box::new(Spy(Arc::clone(&held))));
        dh.set(&[7; 32]);
        assert_eq!(*held.lock().unwrap(), [7; 32]);
        drop(dh);
        assert_eq!(*held.lock().unwrap(), [0; 32]);
    }

    #[test]
    fn low_order_points_are_rejected() {
        let (secret, _) = generate_keypair();
        for point in LOW_ORDER {
            let mut dh = Resolver.resolve_dh(&DHChoice::Curve25519).unwrap();
            dh.set(secret.as_ref());
            let mut out = [0u8; 32];
            assert!(matches!(dh.dh(&point, &mut out), Err(snow::Error::Dh)));
        }
        // An ordinary key still works.
        let (_, public) = generate_keypair();
        let mut dh = Resolver.resolve_dh(&DHChoice::Curve25519).unwrap();
        dh.set(secret.as_ref());
        assert!(dh.dh(&public, &mut [0u8; 32]).is_ok());
    }

    #[tokio::test]
    async fn a_low_order_ephemeral_key_ends_the_handshake() {
        for point in LOW_ORDER {
            let (ls, _) = generate_keypair();
            let (a, b) = tokio::io::duplex(1 << 16);
            let listener = tokio::spawn(async move { run(b, &ls, "l", Role::Receiver).await });
            // A first message whose ephemeral key is a low-order point.
            let (mut r, mut w) = tokio::io::split(a);
            send(&mut w, &point).await.unwrap();
            let result = listener.await.unwrap();
            assert!(matches!(&result, Err(Error::Protocol(m)) if m.contains("handshake")));
            // Nothing beyond the first message was answered.
            let mut rest = Vec::new();
            drop(w);
            r.read_to_end(&mut rest).await.unwrap();
            assert!(rest.is_empty());
        }
    }
}
