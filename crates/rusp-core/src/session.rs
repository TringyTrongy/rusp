//! Links, and the two directions of a session over them.
//!
//! A link is an authenticated channel to the peer. Its reader and its writer
//! each run in their own task, handing frames over bounded channels, so a
//! link that stops answering only ever blocks a send to it. A transfer starts
//! on link 0, the one its handshake ran on, and may move to a direct link and
//! back:
//!
//! - The sender writes through a [`FrameSink`]. At a chunk boundary it sends
//!   `Migrate{to}` as the last data-path frame on the old link and
//!   `Continue{index, offset}` as the first on the new one.
//! - The receiver reads through a [`FrameSource`], from the active link only.
//!   It leaves a new link's frames alone until `Migrate` arrives on the old
//!   one, and checks that `Continue` picks up exactly where it is.
//! - The old link stays open as a standby, pinged both ways. When the direct
//!   link stalls or breaks, the receiver sends `ResumeAt` on the standby and
//!   the sender goes back to that point there.
//! - When the original link breaks first, as it does when a device leaves
//!   its Wi-Fi network for the direct one, the transfer carries on over the
//!   direct link once that is ready: the sender says `LinkLost{0}` there if
//!   it noticed first, and the receiver answers `ResumeAt{0}` with where to
//!   carry on. The device that left doesn't wait to notice: the control
//!   side tells its file loop the original is gone as the link is ready.
//!
//! Setting links up and watching the standby is the job of a control side
//! that runs next to the file loops (see `direct::upgrade`); the two talk
//! through [`Ctl`] and [`Report`].

use std::collections::VecDeque;
use std::io;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex, OnceLock};
use std::time::Duration;

use tokio::io::{AsyncRead, AsyncWrite};
use tokio::sync::{mpsc, oneshot};
use tokio::task::AbortHandle;
use tokio::time::{Instant, sleep_until, timeout, timeout_at};
use zeroize::Zeroizing;

use crate::crypto::{self, BoxWrite, Frame, Frames, Pool, SecureChannel, SecureWriter};
use crate::direct::{PeerTrust, Timeouts};
use crate::error::{Error, Result};
use crate::events::{PeerView, Trust, Via};
use crate::protocol::{Features, KIND_DATA, KIND_MSG, Msg};

/// Frames queued for a link's writer. Enough to keep it busy, few enough
/// that what is queued says little about the link's speed.
const OUT_QUEUE: usize = 4;
/// A direct link must be this much slower than the original before the
/// transfer goes back to the original.
const SLOWER: f64 = 0.7;
/// How often the sender notes how fast the original link goes.
const SAMPLE_EVERY: Duration = Duration::from_millis(100);
/// Room for any message that carries credentials, so serialising one never
/// moves it and leaves an unwiped copy behind.
const MSG_BUF: usize = 1 << 10;
/// How long a side that cancels gives `Cancel` to reach the other.
const CANCEL_WITHIN: Duration = Duration::from_secs(1);

/// An authenticated channel to the peer.
pub struct Link {
    frames: Frames,
    out: Outgoing,
    exporter: Zeroizing<[u8; 32]>,
    via: Via,
    trust: PeerTrust,
    /// The device on the other end, when the link authenticated a device.
    peer: Option<PeerView>,
    /// What both ends are known to support before any offer.
    features: Features,
    /// How long a sender waits for the answer to its offer.
    answer_within: Option<Duration>,
}

impl Link {
    /// Start decrypting and encrypting `ch` in the background. `ch` must not
    /// hold unflushed frames, which is the case right after its handshake.
    /// The peer counts as unknown until [`with_trust`](Self::with_trust) says
    /// how it was authenticated, or `with_peer` names the device it proved
    /// to be.
    pub fn new<R, W>(ch: SecureChannel<R, W>, via: Via) -> Link
    where
        R: AsyncRead + Send + Unpin + 'static,
        W: AsyncWrite + Send + Unpin + 'static,
    {
        let (reader, writer, exporter) = ch.into_split();
        Link {
            frames: crypto::spawn_reader(reader),
            out: Outgoing::spawn(writer.boxed()),
            exporter,
            via,
            trust: PeerTrust::Unknown,
            peer: None,
            features: Features::default(),
            answer_within: None,
        }
    }

    /// The same link, for a peer authenticated as `trust` says.
    pub fn with_trust(mut self, trust: PeerTrust) -> Link {
        self.trust = trust;
        self
    }

    pub fn via(&self) -> &Via {
        &self.via
    }

    pub fn trust(&self) -> PeerTrust {
        self.trust
    }

    /// The device on the other end, for links that authenticated a device
    /// rather than a code.
    pub fn peer(&self) -> Option<&PeerView> {
        self.peer.as_ref()
    }

    /// The same link, for `peer`, trusted as far as this device remembers it.
    pub(crate) fn with_peer(mut self, peer: PeerView) -> Link {
        self.trust = match peer.trust {
            Trust::Remembered => PeerTrust::Remembered,
            Trust::New | Trust::Mismatch => PeerTrust::Unknown,
        };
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

    /// The two directions of a session that starts on this link, and the
    /// link's exporter secret, from which further links are keyed.
    pub(crate) fn into_session(self) -> (FrameSource, FrameSink, Zeroizing<[u8; 32]>) {
        self.out.agree(self.features);
        let source = FrameSource {
            active: Live {
                generation: 0,
                frames: self.frames,
                out: self.out.clone(),
            },
            standby: None,
            standby_seen: Instant::now(),
            stall_by: None,
            watch: None,
            expect: None,
            pending: None,
            upcoming: None,
            upcoming_broken: false,
        };
        let sink = FrameSink {
            active: Active {
                generation: 0,
                out: self.out,
            },
            original: None,
            agreed: self.features,
            steer: None,
        };
        (source, sink, self.exporter)
    }

    pub(crate) fn into_parts(self) -> (Frames, Outgoing) {
        (self.frames, self.out)
    }

    pub(crate) fn outgoing(&self) -> &Outgoing {
        &self.out
    }
}

/// Something queued for a link's writer.
pub(crate) enum Out {
    Data(Vec<u8>),
    /// A message, which may carry credentials, so it is wiped once dropped.
    Msg(Zeroizing<Vec<u8>>),
    /// Answered once everything queued before it is written.
    Flush(oneshot::Sender<()>),
}

/// What a link's writer shares with those who queue frames for it.
#[derive(Default)]
struct Shared {
    /// Set again once the offer is answered, on links that let some
    /// features through from the start.
    agreed: Mutex<Features>,
    /// Payload bytes handed to the stream so far.
    written: AtomicU64,
    /// Why the writer stopped, if it failed.
    failure: OnceLock<(io::ErrorKind, String)>,
    pool: Pool,
}

/// Stops the writer once nobody can queue for it any more. Whatever must
/// reach the peer is flushed before that.
struct WriterTask(AbortHandle);

impl Drop for WriterTask {
    fn drop(&mut self) {
        self.0.abort();
    }
}

/// The writing half of a link. Clones queue for the same writer, which
/// encrypts frames in the order they were queued.
#[derive(Clone)]
pub(crate) struct Outgoing {
    tx: mpsc::Sender<Out>,
    shared: Arc<Shared>,
    _task: Arc<WriterTask>,
}

impl Outgoing {
    fn spawn(writer: SecureWriter<BoxWrite>) -> Outgoing {
        let (tx, rx) = mpsc::channel(OUT_QUEUE);
        let shared = Arc::new(Shared::default());
        let task = tokio::spawn(write_frames(writer, rx, Arc::clone(&shared)));
        Outgoing {
            tx,
            shared,
            _task: Arc::new(WriterTask(task.abort_handle())),
        }
    }

    /// Let the messages of `features` through from now on.
    pub(crate) fn agree(&self, features: Features) {
        *self.shared.agreed.lock().unwrap() = features;
    }

    /// `msg` as a frame, if both sides agreed on it.
    pub(crate) fn message(&self, msg: &Msg) -> Result<Out> {
        if let Some(f) = msg.feature() {
            let agreed = *self.shared.agreed.lock().unwrap();
            if !agreed.contains(f) {
                return Err(Error::protocol(format!(
                    "the other side doesn't support {} messages",
                    msg.name()
                )));
            }
        }
        let mut json = Zeroizing::new(Vec::with_capacity(MSG_BUF));
        serde_json::to_writer(&mut *json, msg).map_err(|e| Error::protocol(e.to_string()))?;
        Ok(Out::Msg(json))
    }

    pub(crate) async fn send(&self, out: Out) -> Result<()> {
        self.tx.send(out).await.map_err(|_| self.broken())
    }

    pub(crate) async fn send_msg(&self, msg: &Msg) -> Result<()> {
        self.send(self.message(msg)?).await
    }

    /// Queue `msg` only if the writer has room for it now, for a message
    /// such as a ping that is no use once it would have to wait: a link
    /// that stopped taking writes must not hold up whoever pings it.
    /// Whether it was queued.
    pub(crate) fn try_send_msg(&self, msg: &Msg) -> bool {
        self.message(msg)
            .is_ok_and(|out| self.tx.try_send(out).is_ok())
    }

    /// Wait until everything queued so far is written.
    pub(crate) async fn flush(&self) -> Result<()> {
        let (done, flushed) = oneshot::channel();
        self.send(Out::Flush(done)).await?;
        flushed.await.map_err(|_| self.broken())
    }

    /// A buffer for a frame's payload, reused from frames already written.
    pub(crate) fn buffer(&self) -> Vec<u8> {
        self.shared.pool.take()
    }

    pub(crate) fn written(&self) -> u64 {
        self.shared.written.load(Ordering::Relaxed)
    }

    fn broken(&self) -> Error {
        match self.shared.failure.get() {
            Some((kind, msg)) => io::Error::new(*kind, msg.clone()).into(),
            None => io::Error::from(io::ErrorKind::BrokenPipe).into(),
        }
    }

    /// Whether `other` writes to the same link.
    fn same(&self, other: &Outgoing) -> bool {
        Arc::ptr_eq(&self.shared, &other.shared)
    }
}

/// Send `Cancel` on each of `links` at once, where both sides agreed on it,
/// and give it [`CANCEL_WITHIN`] to get out. Best effort: a link that is
/// gone or stuck is left be.
pub(crate) async fn cancel_on(links: Vec<Outgoing>) {
    let cancel = Msg::Cancel {
        reason: String::new(),
    };
    let mut sends = tokio::task::JoinSet::new();
    let mut distinct: Vec<Outgoing> = Vec::new();
    for out in links {
        if distinct.iter().any(|d| d.same(&out)) {
            continue;
        }
        distinct.push(out.clone());
        let cancel = cancel.clone();
        sends.spawn(async move {
            out.send_msg(&cancel).await?;
            out.flush().await
        });
    }
    let all = sends.len();
    let mut told = 0;
    let _ = timeout(CANCEL_WITHIN, async {
        while let Some(sent) = sends.join_next().await {
            told += usize::from(matches!(sent, Ok(Ok(()))));
        }
    })
    .await;
    tracing::info!(links = all, told, "sent Cancel");
}

async fn write_frames(
    mut w: SecureWriter<BoxWrite>,
    mut rx: mpsc::Receiver<Out>,
    shared: Arc<Shared>,
) {
    let result: Result<()> = async {
        loop {
            let out = match rx.try_recv() {
                Ok(out) => out,
                // Nothing more to come right now: let what is buffered go.
                Err(mpsc::error::TryRecvError::Empty) => {
                    w.flush().await?;
                    match rx.recv().await {
                        Some(out) => out,
                        None => return Ok(()),
                    }
                }
                Err(mpsc::error::TryRecvError::Disconnected) => return w.flush().await,
            };
            match out {
                Out::Data(buf) => {
                    w.send_frame(KIND_DATA, &buf).await?;
                    shared
                        .written
                        .fetch_add(buf.len() as u64, Ordering::Relaxed);
                    shared.pool.give(buf);
                }
                Out::Msg(json) => {
                    w.send_frame(KIND_MSG, &json).await?;
                    shared
                        .written
                        .fetch_add(json.len() as u64, Ordering::Relaxed);
                }
                Out::Flush(done) => {
                    w.flush().await?;
                    let _ = done.send(());
                }
            }
        }
    }
    .await;
    if let Err(e) = result {
        let kind = match &e {
            Error::Io(e) => e.kind(),
            _ => io::ErrorKind::Other,
        };
        let _ = shared.failure.set((kind, e.to_string()));
    }
}

/// Something that arrived from the peer.
pub(crate) enum Inbound {
    Data(Frame),
    Msg(Msg),
}

/// A point in the transfer: a file and an offset in it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct Position {
    pub index: u32,
    pub offset: u64,
}

/// Where the receiver is in the transfer.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Place {
    /// Inside file `index`, with `got` bytes of it.
    File { index: u32, got: u64 },
    /// Done with the files before `next`, waiting for the next one or the end.
    Between { next: u32 },
}

impl Place {
    /// Where to carry on from. Between files that is the start of the next
    /// one, which the sender sends from scratch.
    fn position(self) -> Position {
        match self {
            Place::File { index, got } => Position { index, offset: got },
            Place::Between { next } => Position {
                index: next,
                offset: 0,
            },
        }
    }
}

/// What the file loops tell the control side.
pub(crate) enum Report {
    /// A direct-link message that came in with the data.
    Msg(Box<Msg>),
    /// The transfer moved onto a direct link.
    Switched,
    /// The sender moved the transfer back off direct link `generation`, which was
    /// slower. The sender hands over that link's writer, so what is queued
    /// on it still goes out before the link is closed.
    SwitchedBack {
        generation: u32,
        out: Option<Outgoing>,
    },
    /// Direct link `generation` stopped working and the transfer went back to the
    /// original link.
    FellBack(u32),
    /// The original link stopped answering and was closed.
    StandbyLost,
    /// The original link broke while the transfer was still on it.
    OriginalLost,
    /// The original link broke and the transfer carried on over the direct
    /// link, with no standby behind it.
    MovedOn,
}

/// What the sender's control side tells its file loop.
pub(crate) enum Ctl {
    /// Direct link `generation` is ready; move the transfer onto it.
    Ready {
        generation: u32,
        out: Outgoing,
    },
    /// The receiver gave up on direct link `generation` and carries on from `at`.
    ResumeAt {
        generation: u32,
        at: Position,
    },
    /// The reader of link `generation` stopped.
    Lost {
        generation: u32,
        error: Error,
    },
    /// The original link stopped answering and was closed.
    StandbyLost,
    Finished,
    Failed(Error),
}

impl Ctl {
    /// Whether this means link `generation` can't take more data.
    fn ends(&self, generation: u32) -> bool {
        match self {
            Ctl::ResumeAt { generation: g, .. } | Ctl::Lost { generation: g, .. } => {
                *g == generation
            }
            Ctl::Failed(_) => true,
            _ => false,
        }
    }

    /// Whether this says the original link is gone, while the transfer is
    /// on a direct one: it broke or went quiet here, or the receiver lost it.
    fn original_gone(&self) -> bool {
        matches!(
            self,
            Ctl::StandbyLost
                | Ctl::Lost { generation: 0, .. }
                | Ctl::ResumeAt { generation: 0, .. }
        )
    }
}

/// Why the sender's file loop stops.
pub(crate) enum Stop {
    /// Go back to this point of the transfer and carry on from there.
    Rewind(Position),
    Fail(Error),
}

impl From<Error> for Stop {
    fn from(e: Error) -> Stop {
        Stop::Fail(e)
    }
}

/// A link the receiver reads from.
struct Live {
    generation: u32,
    frames: Frames,
    out: Outgoing,
}

/// Why the original link counts as gone once a device left its network.
pub(crate) const LEFT: &str = "this device left the network the transfer started on";

/// A direct link the receiver's control side set up, for its file loop.
pub(crate) struct Handover {
    pub generation: u32,
    pub link: Link,
    /// This device left the network the original link ran on to join this
    /// one, so the transfer carries on over it at once.
    pub moved: bool,
}

/// What the receiver needs once direct links can come along.
struct Watch {
    /// Links the control side set up, not used until `Migrate` names them.
    /// `None` once the control side said no more will come.
    ready: Option<mpsc::UnboundedReceiver<Handover>>,
    report: mpsc::UnboundedSender<Report>,
    timeouts: Timeouts,
}

/// What the next data-path frame on the active link must be.
#[derive(Clone, Copy)]
enum Expect {
    /// Right after `Migrate`: exactly where the receiver is.
    Exact,
    /// After `ResumeAt`: frames the sender queued before it saw that are
    /// dropped until one picks up where the receiver is.
    Resume { by: Instant },
}

/// What the peer sends, read from the active link only.
pub(crate) struct FrameSource {
    active: Live,
    /// The original link while a direct one is active.
    standby: Option<Live>,
    standby_seen: Instant,
    /// When the wait on the active direct link gives up on it. Set as the
    /// wait starts and cleared once a frame arrives there, so neither time
    /// spent between frames nor traffic on the standby moves it.
    stall_by: Option<Instant>,
    watch: Option<Watch>,
    expect: Option<Expect>,
    /// A pickup (`Continue`/`FileStart`/`Done`) that reached another link
    /// before the `Migrate` that moves the transfer onto it, and that link's
    /// generation. Held until the switch, with that link left unread so its
    /// following data stays buffered.
    pending: Option<(u32, Msg)>,
    /// A direct link the control side handed over while the transfer is on
    /// the original one. Its first frame is read early, so a sender whose
    /// original link broke can say so there.
    upcoming: Option<Live>,
    /// The upcoming link broke before the transfer moved to it.
    upcoming_broken: bool,
}

impl FrameSource {
    /// Let the transfer move to the links the control side sends on `ready`.
    pub(crate) fn watch(
        &mut self,
        ready: mpsc::UnboundedReceiver<Handover>,
        report: mpsc::UnboundedSender<Report>,
        timeouts: Timeouts,
    ) {
        self.watch = Some(Watch {
            ready: Some(ready),
            report,
            timeouts,
        });
    }

    /// The original link's frames, for a control side that reads them itself.
    pub(crate) fn into_frames(self) -> Frames {
        self.active.frames
    }

    /// Every link to the sender still held: the active one, the standby,
    /// and a direct one handed over.
    pub(crate) fn links(&self) -> Vec<Outgoing> {
        [
            Some(&self.active),
            self.standby.as_ref(),
            self.upcoming.as_ref(),
        ]
        .into_iter()
        .flatten()
        .map(|l| l.out.clone())
        .collect()
    }

    pub(crate) async fn next_msg(&mut self) -> Result<Msg> {
        match self.next(Place::Between { next: 0 }).await? {
            Inbound::Msg(msg) => Ok(msg),
            Inbound::Data(_) => Err(Error::protocol("expected a control message")),
        }
    }

    /// The next message, pings included, for waiting on a peer that pings
    /// to say it is still there. Only before the offer is answered, while
    /// no direct link can be in use. Cancel-safe.
    pub(crate) async fn next_msg_or_ping(&mut self) -> Result<Msg> {
        let frame = self.active.frames.recv().await?;
        if frame.kind() != KIND_MSG {
            return Err(Error::protocol("expected a control message"));
        }
        Msg::decode(frame.payload())
    }

    /// The next data frame or message, skipping pings and handing direct-link
    /// messages to the control side. Cancel-safe until a direct link is in
    /// use.
    pub(crate) async fn next(&mut self, place: Place) -> Result<Inbound> {
        loop {
            // A pickup stashed off another link, now that it has become active.
            if self
                .pending
                .as_ref()
                .is_some_and(|(g, _)| *g == self.active.generation)
                && let Some((_, msg)) = self.pending.take()
                && let Some(got) = self.dispatch(place, msg)?
            {
                return Ok(got);
            }
            let Some(frame) = self.recv(place).await? else {
                continue;
            };
            if frame.kind() == KIND_DATA {
                match self.expect {
                    None => return Ok(Inbound::Data(frame)),
                    Some(Expect::Resume { .. }) => continue,
                    Some(Expect::Exact) => {
                        return Err(Error::protocol(
                            "data arrived on a new link before the transfer was picked up there",
                        ));
                    }
                }
            }
            if frame.kind() != KIND_MSG {
                return Err(Error::protocol("unknown frame kind"));
            }
            let msg = Msg::decode(frame.payload())?;
            drop(frame);
            match msg {
                Msg::Ping | Msg::LinkLost { .. } => {}
                Msg::DirectAsk
                | Msg::DirectPlan(_)
                | Msg::DirectHostUp { .. }
                | Msg::DirectJoined { .. }
                | Msg::DirectFailed { .. }
                | Msg::DirectAgreed { .. }
                | Msg::DirectPerm { .. } => self.report(Report::Msg(Box::new(msg))),
                msg => {
                    if let Some(got) = self.dispatch(place, msg)? {
                        return Ok(got);
                    }
                }
            }
        }
    }

    /// Act on a control message from the active link: pick the transfer up
    /// after a link change, switch links, or hand a plain message up. `Some`
    /// is a message for the caller; `None` means carry on reading.
    fn dispatch(&mut self, place: Place, msg: Msg) -> Result<Option<Inbound>> {
        if let Some(expect) = self.expect {
            match picks_up(place, &msg, matches!(expect, Expect::Exact)) {
                Some(next) => {
                    self.expect = None;
                    return Ok(next.map(Inbound::Msg));
                }
                None if matches!(expect, Expect::Exact) => {
                    return Err(Error::protocol(format!(
                        "the transfer didn't pick up where it was on the new link ({})",
                        msg.name()
                    )));
                }
                None => return Ok(None),
            }
        }
        match msg {
            Msg::Migrate { to } => {
                self.switch(to)?;
                Ok(None)
            }
            Msg::Continue { .. } => Err(msg.unexpected()),
            msg => Ok(Some(Inbound::Msg(msg))),
        }
    }

    /// Wait for the active link's next frame, also looking after the
    /// standby and any direct link handed over. `None` when something else
    /// happened first.
    async fn recv(&mut self, place: Place) -> Result<Option<Frame>> {
        // While a pickup waits for its `Migrate` to arrive on the active link,
        // the link it came on is left unread so the data behind the pickup
        // stays buffered until the switch. The active link still carries the
        // stall deadline, so a `Migrate` that never comes falls back and the
        // pickup then satisfies the resume.
        let held = |l: &Option<Live>| matches!((l, &self.pending), (Some(l), Some((g, _))) if l.generation == *g);
        let stall = self.watch.as_ref().map(|w| w.timeouts.stall);
        let deadline = match (self.expect, stall) {
            (Some(Expect::Resume { by }), _) => Some(by),
            (_, Some(stall)) if self.active.generation != 0 => {
                Some(*self.stall_by.get_or_insert_with(|| Instant::now() + stall))
            }
            _ => None,
        };
        let on_original = self.active.generation == 0;
        let take_ready = on_original
            && self.upcoming.is_none()
            && self.watch.as_ref().is_some_and(|w| w.ready.is_some());
        let read_upcoming = on_original
            && self.upcoming.is_some()
            && !self.upcoming_broken
            && !held(&self.upcoming);
        let read_standby = self.standby.is_some() && !held(&self.standby);
        if !read_standby && !read_upcoming && !take_ready && deadline.is_none() {
            return match self.active.frames.recv().await {
                Err(e) if on_original && self.watch.is_some() => {
                    self.fall_forward(place, e).await.map(|()| None)
                }
                f => f.map(Some),
            };
        }
        let watch_quiet = read_standby;
        let quiet = match &self.watch {
            Some(w) if read_standby => self.standby_seen + w.timeouts.standby,
            _ => Instant::now(),
        };
        tokio::select! {
            biased;
            f = recv_from(&mut self.standby), if read_standby => {
                self.on_standby(f, place).await?;
                Ok(None)
            }
            () = sleep_until(quiet), if watch_quiet => {
                self.lose_standby();
                Ok(None)
            }
            l = recv_ready(&mut self.watch), if take_ready => {
                match l {
                    Some(Handover { generation, link, moved }) => {
                        let (frames, out) = link.into_parts();
                        self.upcoming = Some(Live { generation, frames, out });
                        self.upcoming_broken = false;
                        // The original went with the network this device left,
                        // even if its reader hasn't noticed.
                        if moved {
                            self.fall_forward(place, Error::protocol(LEFT)).await?;
                        }
                    }
                    None => {
                        if let Some(w) = &mut self.watch {
                            w.ready = None;
                        }
                    }
                }
                Ok(None)
            }
            f = recv_from(&mut self.upcoming), if read_upcoming => {
                self.on_upcoming(f, place).await?;
                Ok(None)
            }
            f = recv_by(&mut self.active.frames, deadline) => match f {
                Some(Ok(frame)) => {
                    self.stall_by = None;
                    Ok(Some(frame))
                }
                // The direct link stalled or broke: back to the standby.
                Some(Err(e)) if !on_original => {
                    self.fall_back(place, e).await?;
                    Ok(None)
                }
                None if !on_original => {
                    self.fall_back(place, Error::protocol("the direct link stalled")).await?;
                    Ok(None)
                }
                // The original broke: on to a direct link, if one comes.
                Some(Err(e)) if self.watch.is_some() => {
                    self.fall_forward(place, e).await?;
                    Ok(None)
                }
                Some(Err(e)) => Err(e),
                None => Err(Error::protocol(
                    "the other side didn't carry on after the direct link failed",
                )),
            },
        }
    }

    /// The first frame of the direct link handed over: the pickup that
    /// follows a `Migrate` still on its way, or the sender saying the
    /// original link broke under it.
    async fn on_upcoming(&mut self, frame: Result<Frame>, place: Place) -> Result<()> {
        let Some(generation) = self.upcoming.as_ref().map(|l| l.generation) else {
            return Ok(());
        };
        let frame = match frame {
            Ok(frame) => frame,
            // Left as it is: moving to it later fails over at once.
            Err(_) => {
                self.upcoming_broken = true;
                return Ok(());
            }
        };
        if frame.kind() != KIND_MSG {
            return Err(Error::protocol(
                "data arrived on a new link before the transfer moved there",
            ));
        }
        let msg = Msg::decode(frame.payload())?;
        drop(frame);
        match msg {
            Msg::Ping => Ok(()),
            Msg::Cancel { reason } => Err(Error::peer_cancelled(&reason)),
            Msg::LinkLost { generation: 0 } => {
                self.fall_forward(place, Error::protocol("the original link broke"))
                    .await
            }
            msg => {
                self.pending = Some((generation, msg));
                Ok(())
            }
        }
    }

    async fn on_standby(&mut self, frame: Result<Frame>, place: Place) -> Result<()> {
        let frame = match frame {
            Ok(frame) => frame,
            Err(_) => {
                self.lose_standby();
                return Ok(());
            }
        };
        self.standby_seen = Instant::now();
        if frame.kind() != KIND_MSG {
            return Err(Error::protocol("data arrived on the standby link"));
        }
        let msg = Msg::decode(frame.payload())?;
        drop(frame);
        match msg {
            Msg::Ping => Ok(()),
            Msg::Cancel { reason } => Err(Error::peer_cancelled(&reason)),
            Msg::LinkLost { generation } if generation == self.active.generation => {
                self.fall_back(place, Error::protocol("the direct link broke"))
                    .await
            }
            Msg::LinkLost { .. } => Ok(()),
            Msg::DirectAsk
            | Msg::DirectPlan(_)
            | Msg::DirectHostUp { .. }
            | Msg::DirectJoined { .. }
            | Msg::DirectFailed { .. }
            | Msg::DirectAgreed { .. }
            | Msg::DirectPerm { .. } => {
                self.report(Report::Msg(Box::new(msg)));
                Ok(())
            }
            // The sender migrating back sends the pickup on this link before its
            // `Migrate{0}` is drained from the direct link. Hold it until the
            // switch; [`recv`] then stops reading here so the data behind it
            // stays buffered.
            msg => {
                let generation = self.standby.as_ref().map_or(0, |l| l.generation);
                self.pending = Some((generation, msg));
                Ok(())
            }
        }
    }

    fn lose_standby(&mut self) {
        tracing::info!("the original link stopped answering on standby");
        self.standby = None;
        self.report(Report::StandbyLost);
    }

    /// Leave the direct link for the standby, and tell the sender where to
    /// carry on there.
    async fn fall_back(&mut self, place: Place, cause: Error) -> Result<()> {
        let Some(original) = self.standby.take() else {
            return Err(cause);
        };
        // Its reader goes first, so nothing it read ahead is used.
        let dead = std::mem::replace(&mut self.active, original);
        let generation = dead.generation;
        drop(dead);
        self.stall_by = None;
        let at = place.position();
        tracing::info!(
            generation,
            index = at.index,
            offset = at.offset,
            "the direct link failed ({cause}); carrying on over the original link"
        );
        self.active
            .out
            .send_msg(&Msg::ResumeAt {
                generation,
                index: at.index,
                offset: at.offset,
            })
            .await?;
        let by = Instant::now()
            + self
                .watch
                .as_ref()
                .map_or(Duration::ZERO, |w| w.timeouts.resume);
        self.expect = Some(Expect::Resume { by });
        self.report(Report::FellBack(generation));
        Ok(())
    }

    /// The original link broke while the transfer was on it. Carry on over
    /// the direct link that is ready, or that the attempt under way brings
    /// up, and tell the sender where; without one, fail as before.
    async fn fall_forward(&mut self, place: Place, cause: Error) -> Result<()> {
        tracing::info!("the original link broke ({cause}); looking for a direct link to carry on");
        self.report(Report::OriginalLost);
        let next = match self.upcoming.take() {
            Some(next) => next,
            None => match recv_ready(&mut self.watch).await {
                Some(Handover {
                    generation, link, ..
                }) => {
                    let (frames, out) = link.into_parts();
                    Live {
                        generation,
                        frames,
                        out,
                    }
                }
                None => {
                    tracing::info!("no direct link to carry on over");
                    return Err(cause);
                }
            },
        };
        let generation = next.generation;
        // A pickup for a `Migrate` lost with the original is no use now.
        if self.pending.as_ref().is_some_and(|(g, _)| *g == generation) {
            self.pending = None;
        }
        self.upcoming_broken = false;
        self.active = next;
        self.standby = None;
        self.stall_by = None;
        let at = place.position();
        tracing::info!(
            generation,
            index = at.index,
            offset = at.offset,
            "carrying on over the direct link"
        );
        self.active
            .out
            .send_msg(&Msg::ResumeAt {
                generation: 0,
                index: at.index,
                offset: at.offset,
            })
            .await?;
        let by = Instant::now()
            + self
                .watch
                .as_ref()
                .map_or(Duration::ZERO, |w| w.timeouts.resume);
        self.expect = Some(Expect::Resume { by });
        self.report(Report::MovedOn);
        Ok(())
    }

    /// Act on `Migrate{to}` read from the active link.
    fn switch(&mut self, to: u32) -> Result<()> {
        if self.watch.is_none() {
            return Err(Msg::Migrate { to }.unexpected());
        }
        tracing::debug!(
            from = self.active.generation,
            to,
            "the sender moves the transfer"
        );
        if to == 0 {
            if self.active.generation == 0 {
                return Err(Error::protocol(
                    "the transfer is already on the original link",
                ));
            }
            let Some(original) = self.standby.take() else {
                return Err(Error::protocol("the original link is gone"));
            };
            let generation = std::mem::replace(&mut self.active, original).generation;
            self.report(Report::SwitchedBack {
                generation,
                out: None,
            });
        } else {
            if self.active.generation != 0 {
                return Err(Error::protocol("the transfer is already on a direct link"));
            }
            let next = match self.upcoming.take() {
                Some(l) if l.generation == to => l,
                other => {
                    self.upcoming = other;
                    let ready = self.watch.as_mut().and_then(|w| w.ready.as_mut());
                    let not_ready = || Error::protocol("moved to a link that isn't ready");
                    let ready = ready.ok_or_else(not_ready)?;
                    let link = loop {
                        match ready.try_recv() {
                            Ok(h) if h.generation == to => break h.link,
                            Ok(_) => {}
                            Err(_) => return Err(not_ready()),
                        }
                    };
                    let (frames, out) = link.into_parts();
                    Live {
                        generation: to,
                        frames,
                        out,
                    }
                }
            };
            self.upcoming_broken = false;
            let original = std::mem::replace(&mut self.active, next);
            self.standby = Some(original);
            self.standby_seen = Instant::now();
            self.report(Report::Switched);
        }
        self.stall_by = None;
        self.expect = Some(Expect::Exact);
        Ok(())
    }

    fn report(&self, r: Report) {
        if let Some(w) = &self.watch {
            let _ = w.report.send(r);
        }
    }

    /// Tell the sender everything arrived, on every link still open.
    pub(crate) async fn finish(&mut self) -> Result<()> {
        if let Some(s) = &self.standby {
            let _ = s.out.send_msg(&Msg::Finished).await;
        }
        self.active.out.send_msg(&Msg::Finished).await?;
        self.active.out.flush().await?;
        if let (Some(s), Some(w)) = (&self.standby, &self.watch) {
            let _ = timeout(w.timeouts.resume, s.out.flush()).await;
        }
        Ok(())
    }
}

/// Whether `msg` picks the transfer up at `place` after a link change:
/// `Some` with what to hand on, if anything, or `None` if it doesn't.
fn picks_up(place: Place, msg: &Msg, exact: bool) -> Option<Option<Msg>> {
    match (place, msg) {
        (_, Msg::Error { .. } | Msg::Cancel { .. }) => Some(Some(msg.clone())),
        (Place::File { index, got }, Msg::Continue { index: i, offset }) => {
            (*i == index && *offset == got).then_some(None)
        }
        (Place::Between { .. }, Msg::FileStart { .. }) if exact => Some(Some(msg.clone())),
        (Place::Between { next }, Msg::Continue { index, offset: 0 })
            if !exact && *index == next =>
        {
            Some(Some(Msg::FileStart {
                index: next,
                offset: 0,
            }))
        }
        (Place::Between { .. }, Msg::Done) => Some(Some(Msg::Done)),
        _ => None,
    }
}

async fn recv_from(link: &mut Option<Live>) -> Result<Frame> {
    match link {
        Some(l) => l.frames.recv().await,
        None => std::future::pending().await,
    }
}

/// The next link the control side hands over; `None` once it hands over
/// no more.
async fn recv_ready(watch: &mut Option<Watch>) -> Option<Handover> {
    match watch.as_mut().and_then(|w| w.ready.as_mut()) {
        Some(ready) => ready.recv().await,
        None => None,
    }
}

/// The next frame, or `None` if `deadline` passes first.
async fn recv_by(frames: &mut Frames, deadline: Option<Instant>) -> Option<Result<Frame>> {
    match deadline {
        Some(by) => timeout_at(by, frames.recv()).await.ok(),
        None => Some(frames.recv().await),
    }
}

/// The link the sender writes to.
struct Active {
    generation: u32,
    out: Outgoing,
}

/// What the sender's file loop needs once direct links can come along.
struct Steer {
    ctl: mpsc::UnboundedReceiver<Ctl>,
    report: mpsc::UnboundedSender<Report>,
    timeouts: Timeouts,
    /// Events that arrived while a write waited, handled before newer ones.
    stash: VecDeque<Ctl>,
    /// A direct link to move to at the next chunk.
    ready: Option<(u32, Outgoing)>,
    /// The link a `Migrate` still waiting to go out moves to. Should the
    /// original turn out to be gone meanwhile, the transfer carries on there.
    moving: Option<(u32, Outgoing)>,
    /// Links the transfer already went back from on the receiver's word.
    resumed: Vec<u32>,
    /// A link that broke under the sender, waiting for the receiver's word.
    lost: Option<u32>,
    /// The link the speed check left, and where the transfer went on.
    back: Option<(u32, Position)>,
    done_sent: bool,
    finished: bool,
    speed: Speed,
}

/// What goes to the peer, written to the active link only.
pub(crate) struct FrameSink {
    active: Active,
    /// The original link while a direct one is active.
    original: Option<Outgoing>,
    agreed: Features,
    steer: Option<Steer>,
}

impl FrameSink {
    /// Let the messages of `features` through from now on. Until then only
    /// messages a v0.1 peer knows are sent.
    pub(crate) fn agree(&mut self, features: Features) {
        self.agreed = features;
        self.active.out.agree(features);
    }

    /// The original link's writer, for the control side.
    pub(crate) fn outgoing(&self) -> Outgoing {
        self.active.out.clone()
    }

    /// Every link to the receiver still held: the active one, and the
    /// original while a direct one is active.
    pub(crate) fn links(&self) -> Vec<Outgoing> {
        let mut links = vec![self.active.out.clone()];
        links.extend(self.original.clone());
        links
    }

    /// Start taking direct links from the control side.
    pub(crate) fn steer(
        &mut self,
        ctl: mpsc::UnboundedReceiver<Ctl>,
        report: mpsc::UnboundedSender<Report>,
        timeouts: Timeouts,
    ) {
        self.steer = Some(Steer {
            ctl,
            report,
            speed: Speed::new(timeouts.speed_check),
            timeouts,
            stash: VecDeque::new(),
            ready: None,
            moving: None,
            resumed: Vec::new(),
            lost: None,
            back: None,
            done_sent: false,
            finished: false,
        });
    }

    pub(crate) fn agreed(&self) -> Features {
        self.agreed
    }

    pub(crate) async fn send_msg(&mut self, msg: &Msg) -> Result<()> {
        self.active.out.send_msg(msg).await
    }

    pub(crate) async fn flush(&mut self) -> Result<()> {
        self.active.out.flush().await
    }

    /// A buffer for the next chunk of file data.
    pub(crate) fn buffer(&self) -> Vec<u8> {
        self.active.out.buffer()
    }

    /// Send a message of the data path: file starts and ends, `Done`.
    pub(crate) async fn send(&mut self, msg: &Msg) -> std::result::Result<(), Stop> {
        self.pump().await?;
        if let (Msg::Done, Some(s)) = (msg, &mut self.steer) {
            s.done_sent = true;
        }
        let out = self.active.out.message(msg)?;
        self.write(out).await
    }

    /// Send a chunk of file data that starts at `at`. Moving to another link
    /// happens here, between chunks.
    pub(crate) async fn send_data(
        &mut self,
        at: Position,
        buf: Vec<u8>,
    ) -> std::result::Result<(), Stop> {
        self.pump().await?;
        if self.steer.is_some() {
            self.maybe_switch(at).await?;
        }
        self.write(Out::Data(buf)).await
    }

    /// Wait for the receiver to confirm everything arrived.
    pub(crate) async fn finished(&mut self) -> std::result::Result<(), Stop> {
        loop {
            self.pump().await?;
            let Some(s) = &mut self.steer else {
                return Err(Error::protocol("not sending").into());
            };
            if s.finished {
                return Ok(());
            }
            let Some(ev) = s.ctl.recv().await else {
                return Err(Error::protocol("lost track of the links").into());
            };
            self.on_ctl(ev).await?;
        }
    }

    /// Handle whatever the control side reported since the last call.
    async fn pump(&mut self) -> std::result::Result<(), Stop> {
        loop {
            let Some(s) = &mut self.steer else {
                return Ok(());
            };
            // Once the receiver has everything, a trailing event such as the
            // original link closing is just the transfer ending cleanly.
            if s.finished {
                return Ok(());
            }
            let ev = match s.stash.pop_front() {
                Some(ev) => ev,
                None => match s.ctl.try_recv() {
                    Ok(ev) => ev,
                    Err(_) => return Ok(()),
                },
            };
            self.on_ctl(ev).await?;
        }
    }

    async fn on_ctl(&mut self, ev: Ctl) -> std::result::Result<(), Stop> {
        let s = self.steer.as_mut().expect("only steered sinks get events");
        match ev {
            Ctl::Ready { generation, out } => {
                out.agree(self.agreed);
                s.ready = Some((generation, out));
            }
            Ctl::ResumeAt { generation, at } => self.resume_at(generation, at)?,
            Ctl::Lost {
                generation: 0,
                error,
            } => {
                if self.active.generation == 0 {
                    return self.lose_original(error).await;
                }
                self.original = None;
            }
            Ctl::Lost { generation, error } if generation == self.active.generation => {
                self.link_lost(error).await?
            }
            Ctl::Lost { generation, .. } => {
                if s.ready.as_ref().is_some_and(|(g, _)| *g == generation) {
                    s.ready = None;
                }
            }
            Ctl::StandbyLost => self.original = None,
            Ctl::Finished if s.done_sent => s.finished = true,
            Ctl::Finished => {
                return Err(
                    Error::protocol("the receiver finished before everything was sent").into(),
                );
            }
            Ctl::Failed(e) => return Err(e.into()),
        }
        Ok(())
    }

    /// The receiver gave up on link `generation` and carries on from `at`: on
    /// the original link, or on the direct one when the original is the link
    /// it gave up on.
    fn resume_at(&mut self, generation: u32, at: Position) -> std::result::Result<(), Stop> {
        let agreed = self.agreed;
        let s = self.steer.as_mut().expect("only steered sinks resume");
        if s.resumed.contains(&generation) {
            return Ok(());
        }
        tracing::debug!(
            generation,
            index = at.index,
            offset = at.offset,
            "the receiver carries on from here"
        );
        if generation == 0 {
            if self.active.generation == 0 {
                let Some((generation, out)) = take_ready(s, agreed) else {
                    return Err(Error::protocol(
                        "the original link broke with no other to carry on",
                    )
                    .into());
                };
                self.active = Active { generation, out };
                let _ = s.report.send(Report::MovedOn);
            }
            self.original = None;
        } else if self.active.generation == generation {
            let Some(original) = self.original.take() else {
                return Err(Error::protocol("the original link is gone").into());
            };
            self.active = Active {
                generation: 0,
                out: original,
            };
            let _ = s.report.send(Report::FellBack(generation));
        } else if let Some((g, p)) = s.back
            && g == generation
        {
            // The receiver gave up on the link before it read our `Migrate`.
            // It still takes the `Continue` sent after that, if it matches.
            if p == at {
                s.resumed.push(generation);
                return Ok(());
            }
        } else if s.lost != Some(generation) {
            return Ok(());
        }
        s.resumed.push(generation);
        s.lost = None;
        Err(Stop::Rewind(at))
    }

    /// Writing to the active direct link failed. Tell the receiver on the
    /// original link, and wait for where to carry on. With the original gone
    /// too, before or while waiting, the connection is lost, with the direct
    /// link's error.
    async fn link_lost(&mut self, error: Error) -> std::result::Result<(), Stop> {
        let generation = self.active.generation;
        tracing::info!(generation, "writing to the direct link failed: {error}");
        let Some(original) = self.original.take() else {
            return Err(error.into());
        };
        self.active = Active {
            generation: 0,
            out: original,
        };
        let s = self.steer.as_mut().expect("only steered sinks lose links");
        s.lost = Some(generation);
        let _ = s.report.send(Report::FellBack(generation));
        self.active
            .out
            .send_msg(&Msg::LinkLost { generation })
            .await?;
        let by = Instant::now() + s.timeouts.resume;
        loop {
            let s = self.steer.as_mut().expect("still steered");
            let ev = match s.stash.pop_front() {
                Some(ev) => Some(ev),
                None => tokio::select! {
                    ev = s.ctl.recv() => ev,
                    () = sleep_until(by) => None,
                },
            };
            match ev {
                // The original went too before the receiver could say where
                // to carry on: with both links gone, so is the connection.
                Some(
                    Ctl::StandbyLost
                    | Ctl::Lost { generation: 0, .. }
                    | Ctl::ResumeAt { generation: 0, .. },
                ) => {
                    tracing::info!("the original link is gone too");
                    return Err(error.into());
                }
                Some(Ctl::ResumeAt { generation, at }) => self.resume_at(generation, at)?,
                Some(Ctl::Finished) if s.done_sent => {
                    s.finished = true;
                    return Ok(());
                }
                Some(Ctl::Ready { .. } | Ctl::Lost { .. }) => {}
                Some(Ctl::Finished) | None => {
                    return Err(Error::protocol(
                        "the receiver didn't carry on after the direct link broke",
                    )
                    .into());
                }
                Some(Ctl::Failed(e)) => return Err(e.into()),
            }
        }
    }

    /// The original link broke while the transfer was still on it. A direct
    /// link that is ready, or that the attempt under way brings up, takes the
    /// transfer over, and the receiver says where to carry on there. Without
    /// one the transfer fails as it would have.
    async fn lose_original(&mut self, error: Error) -> std::result::Result<(), Stop> {
        tracing::info!("the original link broke ({error}); waiting for a direct link to carry on");
        let agreed = self.agreed;
        let s = self.steer.as_mut().expect("only steered sinks lose links");
        let by = Instant::now() + s.timeouts.upgrade + s.timeouts.consent;
        let (generation, out) = loop {
            if let Some(ready) = take_ready(s, agreed) {
                break ready;
            }
            let ev = tokio::select! {
                ev = s.ctl.recv() => ev,
                () = sleep_until(by) => None,
            };
            match ev {
                Some(Ctl::Ready { generation, out }) => {
                    out.agree(agreed);
                    s.ready = Some((generation, out));
                }
                Some(ev @ Ctl::ResumeAt { .. }) => s.stash.push_back(ev),
                Some(Ctl::Finished) if s.done_sent => {
                    s.finished = true;
                    return Ok(());
                }
                Some(Ctl::Lost { .. } | Ctl::StandbyLost) => {}
                Some(Ctl::Failed(e)) => return Err(e.into()),
                Some(Ctl::Finished) | None => return Err(error.into()),
            }
        };
        tracing::info!(generation, "carrying on over the direct link");
        self.active = Active { generation, out };
        self.original = None;
        s.lost = Some(0);
        let _ = s.report.send(Report::MovedOn);
        self.active
            .out
            .send_msg(&Msg::LinkLost { generation: 0 })
            .await?;
        let by = Instant::now() + s.timeouts.resume;
        loop {
            let s = self.steer.as_mut().expect("still steered");
            let ev = match s.stash.pop_front() {
                Some(ev) => Some(ev),
                None => tokio::select! {
                    ev = s.ctl.recv() => ev,
                    () = sleep_until(by) => None,
                },
            };
            match ev {
                Some(Ctl::ResumeAt { generation, at }) => self.resume_at(generation, at)?,
                Some(Ctl::Finished) if s.done_sent => {
                    s.finished = true;
                    return Ok(());
                }
                Some(Ctl::Lost { generation, error }) if generation == self.active.generation => {
                    return Err(error.into());
                }
                Some(Ctl::Ready { .. } | Ctl::Lost { .. } | Ctl::StandbyLost) => {}
                Some(Ctl::Failed(e)) => return Err(e.into()),
                Some(Ctl::Finished) | None => {
                    return Err(Error::protocol(
                        "the receiver didn't carry on after the original link broke",
                    )
                    .into());
                }
            }
        }
    }

    async fn maybe_switch(&mut self, at: Position) -> std::result::Result<(), Stop> {
        let now = Instant::now();
        let written = self.active.out.written();
        let s = self.steer.as_mut().expect("checked by the caller");
        if self.active.generation == 0 {
            s.speed.sample(now, written);
            if let Some((generation, out)) = s.ready.take() {
                self.migrate(generation, out, at).await?;
            }
        } else if self.original.is_some() && s.speed.due(now) && s.speed.slower(now, written) {
            self.migrate_back(at).await?;
        }
        Ok(())
    }

    async fn migrate(
        &mut self,
        generation: u32,
        out: Outgoing,
        at: Position,
    ) -> std::result::Result<(), Stop> {
        tracing::info!(
            generation,
            index = at.index,
            offset = at.offset,
            "moving the transfer onto the direct link"
        );
        let migrate = self.active.out.message(&Msg::Migrate { to: generation })?;
        let s = self.steer.as_mut().expect("checked by the caller");
        s.moving = Some((generation, out.clone()));
        let wrote = self.write(migrate).await;
        if let Some(s) = &mut self.steer {
            s.moving = None;
        }
        wrote?;
        if self.active.generation == generation {
            // Already carried on over it, with the original gone.
            return Ok(());
        }
        let original = std::mem::replace(&mut self.active, Active { generation, out });
        self.original = Some(original.out);
        let s = self.steer.as_mut().expect("checked by the caller");
        s.speed.switched(Instant::now(), self.active.out.written());
        let _ = s.report.send(Report::Switched);
        let resume = self.active.out.message(&Msg::Continue {
            index: at.index,
            offset: at.offset,
        })?;
        self.write(resume).await
    }

    /// The direct link turned out slower than the original: go back to it.
    async fn migrate_back(&mut self, at: Position) -> std::result::Result<(), Stop> {
        let generation = self.active.generation;
        tracing::info!(
            generation,
            index = at.index,
            offset = at.offset,
            "moving the transfer back onto the original link"
        );
        let migrate = self.active.out.message(&Msg::Migrate { to: 0 })?;
        self.write(migrate).await?;
        let Some(original) = self.original.take() else {
            return Ok(());
        };
        let direct = std::mem::replace(
            &mut self.active,
            Active {
                generation: 0,
                out: original,
            },
        );
        let s = self.steer.as_mut().expect("checked by the caller");
        s.back = Some((generation, at));
        let _ = s.report.send(Report::SwitchedBack {
            generation,
            out: Some(direct.out),
        });
        let resume = self.active.out.message(&Msg::Continue {
            index: at.index,
            offset: at.offset,
        })?;
        self.write(resume).await
    }

    /// Queue a frame on the active link. A link that stops taking data
    /// doesn't hold the transfer up: the write is dropped together with the
    /// link as soon as the control side says the link is gone.
    async fn write(&mut self, out: Out) -> std::result::Result<(), Stop> {
        let generation = self.active.generation;
        let Some(steer) = self.steer.as_mut() else {
            return Ok(self.active.out.send(out).await?);
        };
        let ev = {
            let send = self.active.out.send(out);
            tokio::pin!(send);
            loop {
                tokio::select! {
                    biased;
                    r = &mut send => match r {
                        Ok(()) => return Ok(()),
                        Err(error) => break Ctl::Lost { generation, error },
                    },
                    ev = steer.ctl.recv() => match ev {
                        Some(ev) if ev.ends(generation) => break ev,
                        Some(ev) => {
                            // Word that the original is gone counts at once,
                            // so a direct link that fails next isn't taken
                            // to have it to fall back on.
                            if ev.original_gone() {
                                self.original = None;
                            }
                            steer.stash.push_back(ev);
                        }
                        None => break Ctl::Failed(Error::protocol("lost track of the links")),
                    },
                }
            }
        };
        self.on_ctl(ev).await
    }
}

/// The direct link the control side made ready, whether it waits to be
/// moved to, is the one a `Migrate` on its way moves to, or is still among
/// the events held back during a write.
fn take_ready(s: &mut Steer, agreed: Features) -> Option<(u32, Outgoing)> {
    if let Some(ready) = s.ready.take().or_else(|| s.moving.take()) {
        return Some(ready);
    }
    let i = s
        .stash
        .iter()
        .position(|ev| matches!(ev, Ctl::Ready { .. }))?;
    match s.stash.remove(i)? {
        Ctl::Ready { generation, out } => {
            out.agree(agreed);
            Some((generation, out))
        }
        _ => None,
    }
}

/// The sender's comparison of the direct link with the original one.
struct Speed {
    window: Duration,
    /// Bytes written on the original link, recently.
    samples: VecDeque<(Instant, u64)>,
    /// When the transfer switched, how much the direct link had written
    /// then, and how fast the original link was going before.
    switched: Option<(Instant, u64, f64)>,
}

impl Speed {
    fn new(window: Duration) -> Speed {
        Speed {
            window,
            samples: VecDeque::new(),
            switched: None,
        }
    }

    fn sample(&mut self, now: Instant, written: u64) {
        if self
            .samples
            .back()
            .is_some_and(|(t, _)| now.duration_since(*t) < SAMPLE_EVERY)
        {
            return;
        }
        self.samples.push_back((now, written));
        while self
            .samples
            .get(1)
            .is_some_and(|(t, _)| now.duration_since(*t) >= self.window)
        {
            self.samples.pop_front();
        }
    }

    /// Start timing the direct link. Without enough of a history to compare
    /// against, there is no check.
    fn switched(&mut self, now: Instant, written: u64) {
        let rate = match (self.samples.front(), self.samples.back()) {
            (Some((t0, b0)), Some((t1, b1))) if t1.duration_since(*t0) >= self.window / 2 => {
                (b1 - b0) as f64 / t1.duration_since(*t0).as_secs_f64()
            }
            _ => {
                tracing::debug!("too little history for a speed check");
                return;
            }
        };
        self.switched = Some((now, written, rate));
        self.samples.clear();
    }

    /// Whether the direct link went markedly slower than the original did.
    /// Only ever answered once.
    fn slower(&mut self, now: Instant, written: u64) -> bool {
        let Some((t, w, before)) = self.switched.take() else {
            return false;
        };
        let direct = (written - w) as f64 / now.duration_since(t).as_secs_f64();
        tracing::info!(
            direct_bps = direct as u64,
            original_bps = before as u64,
            "speed check"
        );
        direct < before * SLOWER
    }

    fn due(&self, now: Instant) -> bool {
        self.switched
            .is_some_and(|(t, _, _)| now.duration_since(t) >= self.window)
    }
}

#[cfg(test)]
mod tests {
    use tokio::time::sleep;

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
    async fn a_link_trusts_its_peer_only_when_told() {
        let (s, _r) = links().await;
        assert_eq!(s.trust(), PeerTrust::Unknown);
        assert_eq!(s.with_trust(PeerTrust::Code).trust(), PeerTrust::Code);
    }

    #[tokio::test]
    async fn a_nearby_link_trusts_only_a_device_remembered_here() {
        let peer = |trust| PeerView {
            name: "Phone".into(),
            platform: crate::protocol::Platform::Android,
            trust,
            check: None,
            knows_you: false,
            calls_itself: None,
        };
        let (s, _r) = links().await;
        let s = s.with_peer(peer(Trust::Remembered));
        assert_eq!(s.trust(), PeerTrust::Remembered);
        assert_eq!(s.peer().map(|p| p.trust), Some(Trust::Remembered));
        for trust in [Trust::New, Trust::Mismatch] {
            let (s, _r) = links().await;
            assert_eq!(s.with_peer(peer(trust)).trust(), PeerTrust::Unknown);
        }
    }

    /// A receiver moved onto direct link 1 inside file 0, and the sender's
    /// ends of the original link and of the direct one.
    struct OnDirect {
        rx: FrameSource,
        reports: mpsc::UnboundedReceiver<Report>,
        original: (Frames, Outgoing),
        direct: (Frames, Outgoing),
    }

    async fn on_direct(timeouts: Timeouts) -> OnDirect {
        let (s0, r0) = links().await;
        let (s1, r1) = links().await;
        let (mut rx, mut tx, _) = r0.into_session();
        tx.agree(Features::SUPPORTED);
        let (ready, ready_rx) = mpsc::unbounded_channel();
        let (report, reports) = mpsc::unbounded_channel();
        rx.watch(ready_rx, report, timeouts);
        let handover = Handover {
            generation: 1,
            link: r1,
            moved: false,
        };
        assert!(ready.send(handover).is_ok());
        let (original, direct) = (s0.into_parts(), s1.into_parts());
        original.1.agree(Features::SUPPORTED);
        direct.1.agree(Features::SUPPORTED);
        original.1.send_msg(&Msg::Migrate { to: 1 }).await.unwrap();
        original.1.flush().await.unwrap();
        let resume = Msg::Continue {
            index: 0,
            offset: 0,
        };
        direct.1.send_msg(&resume).await.unwrap();
        direct.1.flush().await.unwrap();
        OnDirect {
            rx,
            reports,
            original,
            direct,
        }
    }

    fn fell_back(reports: &mut mpsc::UnboundedReceiver<Report>) -> bool {
        let mut fell = false;
        while let Ok(r) = reports.try_recv() {
            fell |= matches!(r, Report::FellBack(1));
        }
        fell
    }

    #[tokio::test]
    async fn time_away_from_the_link_is_not_a_stall() {
        // Each frame comes a little after the stall window, but the receiver
        // spends most of that gap elsewhere, as it would on a slow disk. Only
        // the time it waits on the link counts.
        let stall = Duration::from_millis(800);
        let gap = stall * 3 / 2;
        let OnDirect {
            mut rx,
            mut reports,
            original: _original,
            direct: (_frames, out),
        } = on_direct(Timeouts {
            stall,
            ..Timeouts::default()
        })
        .await;
        let start = Instant::now();
        let sending = tokio::spawn(async move {
            for i in 0..4 {
                sleep_until(start + gap * i).await;
                out.send(Out::Data(vec![7; 1000])).await.unwrap();
                out.flush().await.unwrap();
            }
        });
        let mut got = 0;
        for _ in 0..4 {
            let Inbound::Data(f) = rx.next(Place::File { index: 0, got }).await.unwrap() else {
                panic!("expected data")
            };
            got += f.payload().len() as u64;
            drop(f);
            sleep(stall).await;
        }
        sending.await.unwrap();
        assert_eq!(got, 4000);
        assert!(
            !fell_back(&mut reports),
            "time between frames counted as a stall"
        );
    }

    #[tokio::test]
    async fn pings_on_the_standby_do_not_hold_off_a_stall() {
        let stall = Duration::from_millis(500);
        let OnDirect {
            mut rx,
            mut reports,
            original: (mut frames, out),
            direct: _direct,
        } = on_direct(Timeouts {
            stall,
            ..Timeouts::default()
        })
        .await;
        // The direct link goes quiet while the original is pinged far more
        // often than the stall window.
        let ping = out.clone();
        let pinging = tokio::spawn(async move {
            loop {
                sleep(stall / 5).await;
                if ping.send_msg(&Msg::Ping).await.is_err() || ping.flush().await.is_err() {
                    break;
                }
            }
        });
        let start = Instant::now();
        let resuming = tokio::spawn(async move {
            loop {
                let f = frames.recv().await.unwrap();
                if let Ok(Msg::ResumeAt { index, offset, .. }) = Msg::decode(f.payload()) {
                    let waited = start.elapsed();
                    out.send_msg(&Msg::Continue { index, offset })
                        .await
                        .unwrap();
                    out.send(Out::Data(vec![1; 10])).await.unwrap();
                    out.flush().await.unwrap();
                    return waited;
                }
            }
        });
        let next = timeout(stall * 6, rx.next(Place::File { index: 0, got: 0 })).await;
        let Ok(Ok(Inbound::Data(f))) = next else {
            panic!("the stalled direct link was never left")
        };
        assert_eq!(f.payload(), [1; 10]);
        let waited = resuming.await.unwrap();
        assert!(waited < stall * 3, "fell back only after {waited:?}");
        pinging.abort();
        assert!(fell_back(&mut reports));
    }

    const START: Position = Position {
        index: 0,
        offset: 0,
    };

    fn reset() -> Error {
        io::Error::from(io::ErrorKind::ConnectionReset).into()
    }

    /// The kind of I/O error a sender's file loop stopped with, if it did.
    fn stopped_with(sent: std::result::Result<(), Stop>) -> Option<io::ErrorKind> {
        match sent {
            Err(Stop::Fail(Error::Io(e))) => Some(e.kind()),
            _ => None,
        }
    }

    /// A sender moved onto direct link 1 with the original standing by, the
    /// control side's ends of its events and reports, and the receiver's
    /// ends of both links, which nothing reads.
    struct SenderOnDirect {
        tx: FrameSink,
        ctl: mpsc::UnboundedSender<Ctl>,
        reports: mpsc::UnboundedReceiver<Report>,
        _receiver: (Link, Link),
    }

    async fn sender_on_direct() -> SenderOnDirect {
        let (s0, r0) = links().await;
        let (s1, r1) = links().await;
        let (_, mut tx, _) = s0.into_session();
        tx.agree(Features::SUPPORTED);
        let (ctl, ctl_rx) = mpsc::unbounded_channel();
        let (report, reports) = mpsc::unbounded_channel();
        tx.steer(ctl_rx, report, Timeouts::default());
        let (_, out) = s1.into_parts();
        assert!(ctl.send(Ctl::Ready { generation: 1, out }).is_ok());
        assert!(tx.send_data(START, vec![1; 10]).await.is_ok());
        assert_eq!(tx.active.generation, 1);
        assert!(tx.original.is_some());
        SenderOnDirect {
            tx,
            ctl,
            reports,
            _receiver: (r0, r1),
        }
    }

    #[tokio::test]
    async fn the_original_going_while_a_write_waits_leaves_nothing_to_fall_back_on() {
        let SenderOnDirect {
            mut tx,
            ctl,
            mut reports,
            _receiver,
        } = sender_on_direct().await;
        // Fill the direct link until a write has to wait.
        while let Ok(sent) = timeout(
            Duration::from_millis(200),
            tx.send_data(START, vec![0; 1 << 10]),
        )
        .await
        {
            assert!(sent.is_ok());
        }
        // The original breaks, then the direct link, while a write waits.
        let breaking = async {
            tokio::task::yield_now().await;
            assert!(ctl.send(Ctl::StandbyLost).is_ok());
            let lost = Ctl::Lost {
                generation: 1,
                error: reset(),
            };
            assert!(ctl.send(lost).is_ok());
        };
        let writing = tx.send_data(START, vec![0; 1 << 10]);
        let (sent, ()) = timeout(Duration::from_secs(1), async {
            tokio::join!(writing, breaking)
        })
        .await
        .expect("waited on a link that was known to be gone");
        assert_eq!(stopped_with(sent), Some(io::ErrorKind::ConnectionReset));
        assert!(
            !fell_back(&mut reports),
            "fell back onto a link that was gone"
        );
    }

    #[tokio::test]
    async fn the_original_going_while_waiting_to_resume_is_a_lost_connection() {
        let gone: [fn() -> Ctl; 3] = [
            || Ctl::StandbyLost,
            || Ctl::Lost {
                generation: 0,
                error: io::Error::from(io::ErrorKind::UnexpectedEof).into(),
            },
            // The receiver lost it, and said so on the direct link.
            || Ctl::ResumeAt {
                generation: 0,
                at: START,
            },
        ];
        for gone in gone {
            let SenderOnDirect {
                mut tx,
                ctl,
                _receiver,
                ..
            } = sender_on_direct().await;
            // The direct link breaks, and the original goes too before the
            // receiver says where to carry on.
            let lost = Ctl::Lost {
                generation: 1,
                error: reset(),
            };
            assert!(ctl.send(lost).is_ok());
            assert!(ctl.send(gone()).is_ok());
            let sent = timeout(Duration::from_secs(1), tx.send_data(START, vec![0; 10]))
                .await
                .expect("waited for a receiver with no link left to answer on");
            assert_eq!(stopped_with(sent), Some(io::ErrorKind::ConnectionReset));
        }
    }

    #[tokio::test]
    async fn pinging_a_link_that_takes_no_writes_never_waits() {
        let code = Code::parse("1234-alpha-bravo-charlie").unwrap();
        let (a, b) = tokio::io::duplex(1 << 16);
        let c2 = code.clone();
        let r = tokio::spawn(async move { SecureChannel::handshake(b, &c2, Role::Receiver).await });
        let s = SecureChannel::handshake(a, &code, Role::Sender)
            .await
            .unwrap();
        // The other end is never read, so the writer is stuck on this frame
        // and its queue soon fills.
        let _r = r.await.unwrap().unwrap();
        let (_, out) = Link::new(s, Via::Lan("test".into())).into_parts();
        out.agree(Features::CANCEL);
        out.send(Out::Data(vec![0; 1 << 20])).await.unwrap();
        sleep(Duration::from_millis(100)).await;
        let queued = timeout(Duration::from_secs(5), async {
            (0..2 * OUT_QUEUE + 2)
                .filter(|_| out.try_send_msg(&Msg::Ping))
                .count()
        })
        .await
        .expect("a ping waited for the stuck writer");
        assert_eq!(queued, OUT_QUEUE, "only as many as the queue holds");
        // An ordinary send would have waited.
        let waited = timeout(Duration::from_millis(200), out.send_msg(&Msg::Ping)).await;
        assert!(waited.is_err());
    }

    #[tokio::test]
    async fn feature_messages_wait_for_agreement() {
        let (s, r) = links().await;
        let (_, mut tx, _) = s.into_session();
        let (mut rx, _, _) = r.into_session();
        let ping = tx.send_msg(&Msg::Ping).await;
        assert!(matches!(ping, Err(Error::Protocol(m)) if m.contains("ping")));
        let cancel = Msg::Cancel {
            reason: String::new(),
        };
        assert!(tx.send_msg(&cancel).await.is_err());
        assert!(tx.send_msg(&Msg::Migrate { to: 1 }).await.is_err());

        tx.agree(Features::CANCEL);
        tx.send_msg(&Msg::Ping).await.unwrap();
        let mut chunk = tx.buffer();
        chunk.extend_from_slice(b"bytes");
        let at = Position {
            index: 0,
            offset: 0,
        };
        assert!(tx.send_data(at, chunk).await.is_ok());
        tx.send_msg(&Msg::Done).await.unwrap();
        assert!(tx.send_msg(&Msg::Migrate { to: 1 }).await.is_err());
        tx.flush().await.unwrap();

        // The ping is skipped; data and messages come through in order.
        let Inbound::Data(f) = rx.next(Place::Between { next: 0 }).await.unwrap() else {
            panic!("expected data")
        };
        assert_eq!(f.payload(), b"bytes");
        drop(f);
        assert!(matches!(rx.next_msg().await.unwrap(), Msg::Done));
    }

    #[tokio::test]
    async fn a_failed_writer_reports_why() {
        let (s, r) = links().await;
        let (_, mut tx, _) = s.into_session();
        drop(r);
        let mut sent = Ok(());
        for _ in 0..64 {
            sent = tx
                .send_data(
                    Position {
                        index: 0,
                        offset: 0,
                    },
                    vec![0; 1 << 16],
                )
                .await
                .map_err(|_| ());
            if sent.is_err() {
                break;
            }
        }
        let flushed = tx.active.out.flush().await;
        assert!(sent.is_err() || flushed.is_err());
        assert!(matches!(flushed, Err(Error::Io(_))), "{flushed:?}");
    }

    #[test]
    fn speed_check_compares_like_with_like() {
        let t0 = Instant::now();
        let s = Duration::from_secs(1);
        let mut speed = Speed::new(6 * s);
        // Not enough history: no check at all.
        speed.sample(t0, 0);
        speed.switched(t0 + s, 1_000_000);
        assert!(!speed.due(t0 + 60 * s));

        let mut speed = Speed::new(6 * s);
        for i in 0..=8u32 {
            speed.sample(t0 + i * s, u64::from(i) * 10_000_000);
        }
        // 10 MB/s before; 6.5 MB/s after is too slow, once.
        let at = t0 + 8 * s;
        speed.switched(at, 0);
        assert!(!speed.due(at + 5 * s));
        assert!(speed.due(at + 6 * s));
        assert!(speed.slower(at + 6 * s, 39_000_000));
        assert!(!speed.due(at + 7 * s));

        let mut speed = Speed::new(6 * s);
        for i in 0..=8u32 {
            speed.sample(t0 + i * s, u64::from(i) * 10_000_000);
        }
        speed.switched(at, 0);
        assert!(!speed.slower(at + 6 * s, 45_000_000));
    }

    #[test]
    fn picking_up_after_a_link_change() {
        let file = Place::File { index: 2, got: 10 };
        let between = Place::Between { next: 3 };
        let cont = |index, offset| Msg::Continue { index, offset };
        assert!(matches!(picks_up(file, &cont(2, 10), true), Some(None)));
        assert!(picks_up(file, &cont(2, 11), true).is_none());
        assert!(picks_up(file, &cont(1, 10), false).is_none());
        assert!(matches!(
            picks_up(
                between,
                &Msg::FileStart {
                    index: 3,
                    offset: 5
                },
                true
            ),
            Some(Some(Msg::FileStart {
                index: 3,
                offset: 5
            }))
        ));
        assert!(
            picks_up(
                between,
                &Msg::FileStart {
                    index: 3,
                    offset: 5
                },
                false
            )
            .is_none()
        );
        assert!(matches!(
            picks_up(between, &cont(3, 0), false),
            Some(Some(Msg::FileStart {
                index: 3,
                offset: 0
            }))
        ));
        assert!(picks_up(between, &cont(3, 0), true).is_none());
        assert!(matches!(
            picks_up(between, &Msg::Done, false),
            Some(Some(Msg::Done))
        ));
        let cancel = Msg::Cancel {
            reason: String::new(),
        };
        assert!(matches!(
            picks_up(file, &cancel, true),
            Some(Some(Msg::Cancel { .. }))
        ));
        assert!(matches!(
            picks_up(
                file,
                &Msg::Error {
                    message: "x".into()
                },
                true
            ),
            Some(Some(Msg::Error { .. }))
        ));
    }
}
