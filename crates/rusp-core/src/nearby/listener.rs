//! The visible side: taking connections from devices that want to send.
//!
//! A connection is let in a step at a time, each before anything costs
//! more: a private or link-local source; limits on connections and
//! handshakes per address and overall; a hello naming this service; the
//! frontend's one transfer slot, taken atomically; Noise and the check number,
//! in small frames only, within the handshake deadline; and the policy on the
//! key it proved. Only then does the frontend hear of it, as a [`Request`],
//! whose offer is read under a size cap for devices not remembered and
//! checked before anyone is asked. The offer has to arrive in time, though
//! a large one that keeps arriving earns more.

use std::collections::{HashMap, VecDeque};
use std::future::Future;
use std::io;
use std::net::{IpAddr, SocketAddr};
use std::pin::Pin;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::task::{Context, Poll};
use std::time::{Duration, Instant};

use tokio::io::{AsyncRead, AsyncReadExt, AsyncWriteExt, ReadBuf};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::mpsc;
use tokio::time::timeout;

use super::{Limits, NearbyMode, Shared, SlotGuard};
use crate::crypto::noise::{self, DeviceInfo};
use crate::crypto::{FrameLimit, MAX_FRAME, Role};
use crate::error::{Error, Result};
use crate::events::{Event, EventSink, PeerView, Trust, Via};
use crate::identity::{KnownDevices, PublicKey, sanitize_name};
use crate::protocol::{Features, Msg, PROTOCOL_VERSION};
use crate::session::Link;
use crate::transfer::{Decision, Incoming, ReceiveOptions, ReceiveSummary, receive_session};
use crate::transport::Options;

pub(crate) const HELLO: &[u8; 8] = b"RUSPNB1T";
pub(crate) const HELLO_VERSION: u8 = 1;
/// `HELLO ‖ version ‖ instance`
pub(crate) const HELLO_LEN: usize = 25;
const HELLO_WITHIN: Duration = Duration::from_secs(3);

/// The listener's answer to a hello.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Status {
    Ok = 1,
    Busy = 2,
    WrongInstance = 3,
    NotAccepting = 4,
    RateLimited = 5,
}

/// Until it is accepted, an offer from a device that isn't remembered may
/// be at most this large.
const UNKNOWN_OFFER_MAX: usize = 4 << 20;
/// Handshakes running at once, in all and per address.
const HANDSHAKES: usize = 2;
const HANDSHAKES_PER_ADDR: usize = 1;
/// Connections an address may open a minute.
const CONNECTIONS_PER_MINUTE: usize = 10;
/// Declines within [`DECLINE_WINDOW`] that mute a device for longer.
const DECLINES_TO_MUTE: usize = 3;
const DECLINE_WINDOW: Duration = Duration::from_secs(600);

/// What the Noise handshake is bound to: what the two sides said before it.
pub(crate) fn prologue(hello: &[u8], status: Status) -> Vec<u8> {
    let mut p = Vec::with_capacity(noise::SALT.len() + HELLO_LEN + 1);
    p.extend_from_slice(noise::SALT);
    p.extend_from_slice(hello);
    p.push(status as u8);
    p
}

pub(crate) fn device_info(shared: &Shared) -> DeviceInfo {
    DeviceInfo {
        name: shared.name(),
        platform: shared.platform,
        proto: PROTOCOL_VERSION,
    }
}

/// Connections and handshakes per address.
#[derive(Default)]
pub(crate) struct Admission {
    running: HashMap<IpAddr, usize>,
    recent: HashMap<IpAddr, VecDeque<Instant>>,
}

enum Entry {
    /// Too many connections from this address lately: hang up.
    Drop,
    /// Too many handshakes running: say so.
    Full,
    Go(Ticket),
}

/// One running handshake, counted until dropped.
struct Ticket {
    admission: Arc<Mutex<Admission>>,
    ip: IpAddr,
}

impl Drop for Ticket {
    fn drop(&mut self) {
        let mut a = self.admission.lock().unwrap();
        if let Some(n) = a.running.get_mut(&self.ip) {
            *n -= 1;
            if *n == 0 {
                a.running.remove(&self.ip);
            }
        }
    }
}

fn enter(admission: &Arc<Mutex<Admission>>, ip: IpAddr, now: Instant) -> Entry {
    let mut a = admission.lock().unwrap();
    a.recent.retain(|_, times| {
        times.retain(|t| now.duration_since(*t) < Duration::from_secs(60));
        !times.is_empty()
    });
    let times = a.recent.entry(ip).or_default();
    if times.len() >= CONNECTIONS_PER_MINUTE {
        return Entry::Drop;
    }
    times.push_back(now);
    let total: usize = a.running.values().sum();
    let mine = a.running.get(&ip).copied().unwrap_or(0);
    if total >= HANDSHAKES || mine >= HANDSHAKES_PER_ADDR {
        return Entry::Full;
    }
    *a.running.entry(ip).or_default() += 1;
    Entry::Go(Ticket {
        admission: Arc::clone(admission),
        ip,
    })
}

/// Devices and addresses ignored for a while after being declined.
#[derive(Default)]
pub(crate) struct Cooldowns(HashMap<Who, Record>);

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub(crate) enum Who {
    Key(PublicKey),
    Addr(IpAddr),
}

struct Record {
    declines: VecDeque<Instant>,
    until: Instant,
}

impl Cooldowns {
    /// A request from `key` at `ip` was declined at `now`.
    pub(crate) fn declined(
        &mut self,
        key: PublicKey,
        ip: IpAddr,
        now: Instant,
        cooldown: Duration,
        mute: Duration,
    ) {
        for who in [Who::Key(key), Who::Addr(ip)] {
            let r = self.0.entry(who).or_insert_with(|| Record {
                declines: VecDeque::new(),
                until: now,
            });
            r.declines
                .retain(|t| now.duration_since(*t) < DECLINE_WINDOW);
            r.declines.push_back(now);
            let wait = if r.declines.len() >= DECLINES_TO_MUTE {
                mute
            } else {
                cooldown
            };
            r.until = r.until.max(now + wait);
        }
    }

    pub(crate) fn cooling(&mut self, who: Who, now: Instant) -> bool {
        self.0.retain(|_, r| {
            r.until > now
                || r.declines
                    .back()
                    .is_some_and(|t| now.duration_since(*t) < DECLINE_WINDOW)
        });
        self.0.get(&who).is_some_and(|r| r.until > now)
    }
}

/// What to do with a device once its key is proven.
#[derive(Debug, PartialEq, Eq)]
pub(crate) enum Verdict {
    Ask(Trust),
    /// Turn it away. A busy refusal looks like any other busy device.
    Refuse {
        reason: &'static str,
        busy: bool,
    },
}

pub(crate) fn verdict(
    known: &KnownDevices,
    mode: NearbyMode,
    key: &PublicKey,
    name: &str,
    cooling: bool,
) -> Verdict {
    let busy = Verdict::Refuse {
        reason: "busy",
        busy: true,
    };
    if known.is_blocked(key) || cooling {
        return busy;
    }
    if known.is_remembered(key) {
        return Verdict::Ask(Trust::Remembered);
    }
    match mode {
        NearbyMode::Off => Verdict::Refuse {
            reason: "not accepting transfers",
            busy: false,
        },
        NearbyMode::Known => Verdict::Refuse {
            reason: "not accepting from unknown devices",
            busy: false,
        },
        NearbyMode::Everyone if known.name_clash(key, name).is_some() => {
            Verdict::Ask(Trust::Mismatch)
        }
        NearbyMode::Everyone => Verdict::Ask(Trust::New),
    }
}

/// A connection's read half, counting the bytes that arrive on it.
struct Counted<R> {
    inner: R,
    read: Arc<AtomicU64>,
}

impl<R: AsyncRead + Unpin> AsyncRead for Counted<R> {
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        let this = self.get_mut();
        let before = buf.filled().len();
        let r = Pin::new(&mut this.inner).poll_read(cx, buf);
        let n = buf.filled().len() - before;
        this.read.fetch_add(n as u64, Ordering::Relaxed);
        r
    }
}

/// When an offer nobody has been asked about is late: [`Limits::offer`]
/// after the connection arrived, plus the time the `read` bytes so far earn
/// at [`Limits::offer_rate`], counting no more than the largest offer `max`
/// allows. So a device that sends nothing, stalls or trickles is cut off,
/// one that keeps sending a large offer is not, and none holds the slot
/// longer than the largest offer earns. Pings before the offer count too,
/// which is why the count stops there.
fn offer_due(arrived: Instant, limits: &Limits, read: u64, max: usize) -> Instant {
    let counted = read.min(max as u64) as f64;
    let earned = Duration::from_secs_f64(counted / limits.offer_rate.max(1) as f64);
    arrived + limits.offer + earned
}

/// Ends once the offer is late, by [`offer_due`].
async fn offer_late(arrived: Instant, limits: &Limits, read: &AtomicU64, max: usize) {
    loop {
        let due = offer_due(arrived, limits, read.load(Ordering::Relaxed), max);
        if Instant::now() >= due {
            return;
        }
        tokio::time::sleep_until(due.into()).await;
    }
}

/// Take connections until aborted.
pub(crate) async fn listen(shared: Arc<Shared>, listener: TcpListener) {
    loop {
        let (stream, from) = match listener.accept().await {
            Ok(c) => c,
            Err(e) => {
                tracing::debug!("nearby accept failed: {e}");
                tokio::time::sleep(Duration::from_millis(50)).await;
                continue;
            }
        };
        if !shared.admits(from.ip()) {
            tracing::debug!(%from, "dropping a connection from outside the local network");
            continue;
        }
        let entry = enter(&shared.admission, from.ip(), Instant::now());
        if matches!(entry, Entry::Drop) {
            continue;
        }
        let shared = Arc::clone(&shared);
        tokio::spawn(async move {
            let arrived = Instant::now();
            let deadline = shared.limits.handshake;
            match timeout(deadline, admit(&shared, stream, from, entry, arrived)).await {
                Ok(Ok(())) => {}
                Ok(Err(e)) => tracing::debug!(%from, "nearby request ended: {e}"),
                Err(_) => tracing::debug!(%from, "nearby handshake took too long"),
            }
        });
    }
}

async fn admit(
    shared: &Arc<Shared>,
    mut stream: TcpStream,
    from: SocketAddr,
    entry: Entry,
    arrived: Instant,
) -> Result<()> {
    let mut hello = [0u8; HELLO_LEN];
    timeout(HELLO_WITHIN, stream.read_exact(&mut hello))
        .await
        .map_err(|_| Error::protocol("no hello"))??;
    if &hello[..8] != HELLO || hello[8] != HELLO_VERSION {
        return Err(Error::protocol("not a nearby hello"));
    }
    let ticket = match entry {
        Entry::Go(ticket) => Some(ticket),
        Entry::Full | Entry::Drop => None,
    };
    let cooling = shared
        .cooldowns
        .lock()
        .unwrap()
        .cooling(Who::Addr(from.ip()), Instant::now());
    let mut slot = None;
    let status = if hello[9..] != shared.instance {
        Status::WrongInstance
    } else if shared.mode() == NearbyMode::Off {
        Status::NotAccepting
    } else if ticket.is_none() {
        Status::RateLimited
    } else if cooling {
        Status::Busy
    } else {
        slot = SlotGuard::take(&shared.slot);
        if slot.is_some() {
            shared.taken.lock().unwrap().add(from.ip());
        }
        if slot.is_some() {
            Status::Ok
        } else {
            Status::Busy
        }
    };
    stream.write_all(&[status as u8]).await?;
    let Some(slot) = slot else {
        return Ok(());
    };
    stream.set_nodelay(true)?;

    // This goes out before the dialer's key is known, so a device that only
    // takes transfers from remembered devices keeps its name to itself here
    // too. Those devices show the name they remembered it under.
    let mut mine = device_info(shared);
    if shared.mode() == NearbyMode::Known {
        mine.name.clear();
    }
    let (r, w) = stream.into_split();
    let read = Arc::new(AtomicU64::new(0));
    let r = Counted {
        inner: r,
        read: Arc::clone(&read),
    };
    let mut auth = noise::handshake(
        r,
        w,
        shared.identity.secret(),
        &prologue(&hello, Status::Ok),
        &mine,
        Role::Receiver,
        |_| Ok(()),
    )
    .await?;
    let key = auth.remote;
    let declared = sanitize_name(&auth.info.name);
    let platform = auth.info.platform;
    let cooling = shared
        .cooldowns
        .lock()
        .unwrap()
        .cooling(Who::Key(key), Instant::now());
    let found = verdict(&shared.known(), shared.mode(), &key, &declared, cooling);
    let trust = match found {
        Verdict::Ask(trust) => trust,
        Verdict::Refuse { reason, busy } => {
            auth.channel
                .send_msg(&Msg::Decline {
                    reason: reason.into(),
                    busy,
                })
                .await?;
            auth.channel.flush().await?;
            return Ok(());
        }
    };
    let check =
        noise::check_number_listening(&mut auth.channel, trust == Trust::Remembered).await?;

    let limit = auth.channel.frame_limit();
    let offer_max = if trust == Trust::Remembered {
        MAX_FRAME
    } else {
        UNKNOWN_OFFER_MAX
    };
    limit.set(offer_max);
    let peer = shared.peer_view(&key, &declared, platform, trust, check);
    // A device that doesn't remember this one asks its user to compare the
    // number with this screen, so the user here is asked and sees it too.
    let auto_accept = trust == Trust::Remembered
        && peer.knows_you
        && shared.known().get(&key).is_some_and(|d| d.auto_accept);
    let link = Link::new(auth.channel, Via::Lan(from.to_string()))
        .with_peer(peer.clone())
        .with_features(Features::CANCEL);
    drop(ticket);
    let request = Request {
        link,
        peer,
        key,
        declared,
        addr: from,
        auto_accept,
        limit,
        offer_max,
        arrived,
        read,
        shared: Arc::clone(shared),
        _slot: slot,
    };
    if shared.requests.try_send(request).is_err() {
        tracing::debug!("nobody is taking nearby requests");
    }
    Ok(())
}

/// Requests from nearby devices, as they arrive.
pub struct Requests(pub(crate) mpsc::Receiver<Request>);

impl Requests {
    /// The next request; `None` once the service is gone.
    pub async fn next(&mut self) -> Option<Request> {
        self.0.recv().await
    }
}

/// A device nearby wants to send something. It holds the device's one
/// transfer slot until it is received or dropped.
pub struct Request {
    link: Link,
    peer: PeerView,
    key: PublicKey,
    declared: String,
    addr: SocketAddr,
    auto_accept: bool,
    limit: FrameLimit,
    /// The largest offer this device may send before it is accepted.
    offer_max: usize,
    arrived: Instant,
    /// Bytes that arrived on the connection so far.
    read: Arc<AtomicU64>,
    shared: Arc<Shared>,
    _slot: SlotGuard,
}

/// What became of the question.
#[derive(Default)]
struct Answer {
    decision: Decision,
    timed_out: bool,
}

impl Request {
    pub fn peer(&self) -> &PeerView {
        &self.peer
    }

    /// Whether this one is accepted without asking: a remembered device the
    /// user set to accept automatically, once it remembers this one too.
    pub fn auto_accept(&self) -> bool {
        self.auto_accept
    }

    /// Read the offer, ask `decide` about it with the device filled in, and
    /// save the files, like [`receive_session`]. Nobody is asked about an
    /// offer that doesn't arrive in time (more time for a large offer that
    /// keeps arriving), is too large from a device that isn't remembered,
    /// or names unsafe paths. An unanswered question is declined after a
    /// while. A device is remembered only once the transfer finished, and
    /// only if the user said so. Only the direct-link part of `opts` and its
    /// [`cancel`](Options::cancel) apply.
    pub async fn receive<F, Fut>(
        self,
        ropts: &ReceiveOptions,
        opts: &Options,
        events: &dyn EventSink,
        decide: F,
    ) -> Result<ReceiveSummary>
    where
        F: FnOnce(Incoming) -> Fut,
        Fut: Future,
        Fut::Output: Into<Decision>,
    {
        let Request {
            link,
            peer,
            key,
            declared,
            addr,
            auto_accept,
            limit,
            offer_max,
            arrived,
            read,
            shared,
            _slot,
        } = self;
        events.emit(Event::Connected {
            via: link.via().clone(),
        });
        let asked = AtomicBool::new(false);
        let answer = Mutex::new(Answer::default());
        let (asked_ref, answer_ref, limit_ref) = (&asked, &answer, &limit);
        let prompt = shared.limits.prompt;
        let ask = move |incoming: Incoming| async move {
            asked_ref.store(true, Ordering::Relaxed);
            let mut timed_out = false;
            let decision = if auto_accept {
                Decision::from(true)
            } else {
                match timeout(prompt, decide(incoming)).await {
                    Ok(d) => d.into(),
                    Err(_) => {
                        timed_out = true;
                        Decision::default()
                    }
                }
            };
            if decision.accept && !decision.block {
                limit_ref.set(MAX_FRAME);
            }
            *answer_ref.lock().unwrap() = Answer {
                decision,
                timed_out,
            };
            decision
        };

        let session = receive_session(link, ropts, opts, events, ask);
        tokio::pin!(session);
        // The session goes first: an offer that is already there counts.
        let result = tokio::select! {
            biased;
            r = &mut session => r,
            () = offer_late(arrived, &shared.limits, &read, offer_max) => {
                if asked.load(Ordering::Relaxed) {
                    session.await
                } else {
                    Err(Error::protocol("the other device didn't send its offer in time"))
                }
            }
        };

        let Answer {
            decision,
            timed_out,
        } = std::mem::take(&mut *answer.lock().unwrap());
        let now = Instant::now();
        let saved = match &result {
            Ok(_) => shared.update_known(|k| {
                if decision.remember && peer.trust == Trust::New {
                    k.remember(&key, &declared, peer.platform, Some(addr.ip()));
                } else {
                    k.seen(&key, peer.platform, addr.ip());
                }
            }),
            Err(Error::Declined(_)) if decision.block => {
                shared.update_known(|k| k.block(&key, &declared, peer.platform))
            }
            Err(Error::Declined(_)) => {
                let limits = &shared.limits;
                shared.cooldowns.lock().unwrap().declined(
                    key,
                    addr.ip(),
                    now,
                    limits.cooldown,
                    limits.mute,
                );
                Ok(())
            }
            Err(_) => Ok(()),
        };
        if let Err(e) = saved {
            tracing::warn!("could not save the known devices: {e}");
        }
        match result {
            Err(Error::Declined(_)) if timed_out => {
                Err(Error::Declined("nobody answered in time".into()))
            }
            r => r,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::protocol::Platform;

    #[test]
    fn admission_limits_connections_and_handshakes() {
        let admission = Arc::new(Mutex::new(Admission::default()));
        let now = Instant::now();
        let a: IpAddr = "192.168.1.2".parse().unwrap();
        let b: IpAddr = "192.168.1.3".parse().unwrap();
        let c: IpAddr = "192.168.1.4".parse().unwrap();

        let first = enter(&admission, a, now);
        assert!(matches!(first, Entry::Go(_)));
        // One handshake per address.
        assert!(matches!(enter(&admission, a, now), Entry::Full));
        let second = enter(&admission, b, now);
        assert!(matches!(second, Entry::Go(_)));
        // Two in all.
        assert!(matches!(enter(&admission, c, now), Entry::Full));
        drop(first);
        assert!(matches!(enter(&admission, c, now), Entry::Go(_)));
        drop(second);

        // Ten connections a minute per address, counting refused ones.
        let d: IpAddr = "10.0.0.9".parse().unwrap();
        for _ in 0..CONNECTIONS_PER_MINUTE {
            assert!(!matches!(enter(&admission, d, now), Entry::Drop));
        }
        assert!(matches!(enter(&admission, d, now), Entry::Drop));
        let later = now + Duration::from_secs(61);
        assert!(matches!(enter(&admission, d, later), Entry::Go(_)));
    }

    #[test]
    fn declines_cool_down_then_mute() {
        let mut c = Cooldowns::default();
        let now = Instant::now();
        let key = [5u8; 32];
        let ip: IpAddr = "192.168.1.7".parse().unwrap();
        let (cool, mute) = (Duration::from_secs(30), Duration::from_secs(600));
        assert!(!c.cooling(Who::Key(key), now));
        c.declined(key, ip, now, cool, mute);
        assert!(c.cooling(Who::Key(key), now + Duration::from_secs(29)));
        assert!(c.cooling(Who::Addr(ip), now + Duration::from_secs(29)));
        assert!(!c.cooling(Who::Key(key), now + Duration::from_secs(31)));

        // A third decline within ten minutes mutes for ten minutes.
        c.declined(key, ip, now + Duration::from_secs(60), cool, mute);
        c.declined(key, ip, now + Duration::from_secs(120), cool, mute);
        assert!(c.cooling(Who::Key(key), now + Duration::from_secs(500)));
        assert!(!c.cooling(Who::Key(key), now + Duration::from_secs(721)));
        assert!(!c.cooling(Who::Key([6; 32]), now + Duration::from_secs(10)));
    }

    #[test]
    fn an_offer_earns_time_as_it_arrives_up_to_its_largest_size() {
        let limits = Limits::default();
        let at = Instant::now();
        let due = |read: u64, max: usize| offer_due(at, &limits, read, max) - at;
        assert_eq!(due(0, MAX_FRAME), Duration::from_secs(15));
        assert_eq!(due(1 << 20, MAX_FRAME), Duration::from_secs(19));
        // Bytes past the largest offer earn nothing: a device not remembered
        // has 31 s at most, any device under five minutes.
        assert_eq!(due(1 << 30, UNKNOWN_OFFER_MAX), Duration::from_secs(31));
        assert_eq!(due(1 << 30, MAX_FRAME), Duration::from_secs(271));
    }

    #[test]
    fn the_policy_table() {
        use NearbyMode::{Everyone, Known};
        use Verdict::{Ask, Refuse};
        const BUSY: Verdict = Refuse {
            reason: "busy",
            busy: true,
        };
        const UNKNOWN: Verdict = Refuse {
            reason: "not accepting from unknown devices",
            busy: false,
        };
        let mut known = KnownDevices::in_memory();
        let (pinned, stranger, clash, blocked) = ([1u8; 32], [2u8; 32], [3u8; 32], [4u8; 32]);
        known.remember(&pinned, "TringyTrongy's Phone", Platform::Android, None);
        known.block(&blocked, "Spam", Platform::Linux);
        for (mode, key, name, cooling, want) in [
            (
                Everyone,
                pinned,
                "TringyTrongy's Phone",
                false,
                Ask(Trust::Remembered),
            ),
            (
                Everyone,
                pinned,
                "A new name",
                false,
                Ask(Trust::Remembered),
            ),
            (
                Known,
                pinned,
                "TringyTrongy's Phone",
                false,
                Ask(Trust::Remembered),
            ),
            (Everyone, stranger, "Someone's PC", false, Ask(Trust::New)),
            (Known, stranger, "Someone's PC", false, UNKNOWN),
            (
                Everyone,
                clash,
                "tringytrongy's phone",
                false,
                Ask(Trust::Mismatch),
            ),
            (Known, clash, "TringyTrongy's Phone", false, UNKNOWN),
            (Everyone, blocked, "Spam", false, BUSY),
            (Known, blocked, "Spam", false, BUSY),
            (Everyone, stranger, "Someone's PC", true, BUSY),
        ] {
            assert_eq!(
                verdict(&known, mode, &key, name, cooling),
                want,
                "{mode:?} {name}"
            );
        }
        // A remembered device that gets blocked is refused, not asked.
        known.block(&pinned, "", Platform::Android);
        assert_eq!(
            verdict(&known, Everyone, &pinned, "TringyTrongy's Phone", false),
            BUSY
        );
    }
}
