//! Links, and the two directions of a session over them.
//!
//! A link is an authenticated channel to the peer whose reader runs in its own
//! task, with its own frame channel. A session reads from the active link
//! through a [`FrameSource`] and writes to it through a [`FrameSink`], so the
//! file loops above them never hold a link themselves. A transfer starts on
//! link 0, the one its handshake ran on.

use std::time::Duration;

use tokio::io::{AsyncRead, AsyncWrite};
use zeroize::Zeroizing;

use crate::crypto::{self, BoxWrite, Frame, Frames, SecureChannel, SecureWriter};
use crate::error::{Error, Result};
use crate::events::{PeerView, Via};
use crate::protocol::{Features, KIND_DATA, KIND_MSG, Msg};

/// An authenticated channel to the peer.
pub struct Link {
    frames: Frames,
    writer: SecureWriter<BoxWrite>,
    exporter: Zeroizing<[u8; 32]>,
    via: Via,
    /// The device on the other end, when the link authenticated a device.
    peer: Option<PeerView>,
    /// What both ends are known to support before any offer.
    features: Features,
    /// How long a sender waits for the answer to its offer.
    answer_within: Option<Duration>,
}

impl Link {
    /// Start decrypting `ch` in the background. `ch` must not hold unflushed
    /// frames, which is the case right after its handshake.
    pub fn new<R, W>(ch: SecureChannel<R, W>, via: Via) -> Link
    where
        R: AsyncRead + Send + Unpin + 'static,
        W: AsyncWrite + Send + Unpin + 'static,
    {
        let (reader, writer, exporter) = ch.into_split();
        Link {
            frames: crypto::spawn_reader(reader),
            writer: writer.boxed(),
            exporter,
            via,
            peer: None,
            features: Features::default(),
            answer_within: None,
        }
    }

    pub fn via(&self) -> &Via {
        &self.via
    }

    /// The device on the other end, for links that authenticated a device
    /// rather than a code.
    pub fn peer(&self) -> Option<&PeerView> {
        self.peer.as_ref()
    }

    pub(crate) fn with_peer(mut self, peer: PeerView) -> Link {
        self.peer = Some(peer);
        self
    }

    /// Let messages of `features` through from the start, for links whose
    /// handshake already showed both ends are v2.
    pub(crate) fn with_features(mut self, features: Features) -> Link {
        self.features = features;
        self
    }

    /// Give up on an offer nobody answers within `wait`.
    pub(crate) fn with_answer_within(mut self, wait: Duration) -> Link {
        self.answer_within = Some(wait);
        self
    }

    pub(crate) fn answer_within(&self) -> Option<Duration> {
        self.answer_within
    }

    /// A secret only the two ends of this link know, expanded for `label`.
    pub fn export(&self, label: &[u8]) -> Zeroizing<[u8; 32]> {
        crypto::export(&self.exporter, label)
    }

    /// The two directions of a session that starts on this link.
    pub(crate) fn into_session(self) -> (FrameSource, FrameSink) {
        let source = FrameSource {
            links: vec![self.frames],
            active: 0,
        };
        let sink = FrameSink {
            links: vec![self.writer],
            active: 0,
            agreed: self.features,
        };
        (source, sink)
    }
}

/// Something that arrived from the peer.
pub(crate) enum Inbound {
    Data(Frame),
    Msg(Msg),
}

/// What the peer sends, read from the active link only.
pub(crate) struct FrameSource {
    links: Vec<Frames>,
    active: usize,
}

impl FrameSource {
    /// The next data frame or message, skipping pings. Cancel-safe.
    pub(crate) async fn next(&mut self) -> Result<Inbound> {
        loop {
            let frame = self.links[self.active].recv().await?;
            match frame.kind() {
                KIND_DATA => return Ok(Inbound::Data(frame)),
                KIND_MSG => match Msg::decode(frame.payload())? {
                    Msg::Ping => {}
                    msg => return Ok(Inbound::Msg(msg)),
                },
                _ => return Err(Error::protocol("unknown frame kind")),
            }
        }
    }

    pub(crate) async fn next_msg(&mut self) -> Result<Msg> {
        match self.next().await? {
            Inbound::Msg(msg) => Ok(msg),
            Inbound::Data(_) => Err(Error::protocol("expected a control message")),
        }
    }

    /// The next message, pings included, for waiting on a peer that pings
    /// to say it is still there. Cancel-safe.
    pub(crate) async fn next_msg_or_ping(&mut self) -> Result<Msg> {
        let frame = self.links[self.active].recv().await?;
        if frame.kind() != KIND_MSG {
            return Err(Error::protocol("expected a control message"));
        }
        Msg::decode(frame.payload())
    }
}

/// What goes to the peer, written to the active link only.
pub(crate) struct FrameSink {
    links: Vec<SecureWriter<BoxWrite>>,
    active: usize,
    agreed: Features,
}

impl FrameSink {
    /// Let the messages of `features` through from now on. Until then only
    /// messages a v0.1 peer knows are sent.
    pub(crate) fn agree(&mut self, features: Features) {
        self.agreed = features;
    }

    pub(crate) fn agreed(&self) -> Features {
        self.agreed
    }

    pub(crate) async fn send_msg(&mut self, msg: &Msg) -> Result<()> {
        if let Some(f) = msg.feature()
            && !self.agreed.contains(f)
        {
            return Err(Error::protocol(format!(
                "the other side doesn't support {} messages",
                msg.name()
            )));
        }
        self.links[self.active].send_msg(msg).await
    }

    pub(crate) async fn send_data(&mut self, data: &[u8]) -> Result<()> {
        self.links[self.active].send_frame(KIND_DATA, data).await
    }

    pub(crate) async fn flush(&mut self) -> Result<()> {
        self.links[self.active].flush().await
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::code::Code;
    use crate::crypto::Role;

    async fn links() -> (Link, Link) {
        let code = Code::parse("1234-alpha-bravo-charlie").unwrap();
        let (a, b) = tokio::io::duplex(1 << 16);
        let c2 = code.clone();
        let r = tokio::spawn(async move { SecureChannel::handshake(b, &c2, Role::Receiver).await });
        let s = SecureChannel::handshake(a, &code, Role::Sender)
            .await
            .unwrap();
        let r = r.await.unwrap().unwrap();
        let via = Via::Lan("test".into());
        (Link::new(s, via.clone()), Link::new(r, via))
    }

    #[tokio::test]
    async fn links_share_an_exporter() {
        let (s, r) = links().await;
        assert_eq!(*s.export(b"rusp/v2 link pw"), *r.export(b"rusp/v2 link pw"));
    }

    #[tokio::test]
    async fn feature_messages_wait_for_agreement() {
        let (s, r) = links().await;
        let (_, mut tx) = s.into_session();
        let (mut rx, _) = r.into_session();
        let ping = tx.send_msg(&Msg::Ping).await;
        assert!(matches!(ping, Err(Error::Protocol(m)) if m.contains("ping")));
        let cancel = Msg::Cancel {
            reason: String::new(),
        };
        assert!(tx.send_msg(&cancel).await.is_err());
        assert!(tx.send_msg(&Msg::Migrate { to: 1 }).await.is_err());

        tx.agree(Features::CANCEL);
        tx.send_msg(&Msg::Ping).await.unwrap();
        tx.send_data(b"bytes").await.unwrap();
        tx.send_msg(&Msg::Done).await.unwrap();
        assert!(tx.send_msg(&Msg::Migrate { to: 1 }).await.is_err());
        tx.flush().await.unwrap();

        // The ping is skipped; data and messages come through in order.
        let Inbound::Data(f) = rx.next().await.unwrap() else {
            panic!("expected data")
        };
        assert_eq!(f.payload(), b"bytes");
        assert!(matches!(rx.next_msg().await.unwrap(), Msg::Done));
    }
}
