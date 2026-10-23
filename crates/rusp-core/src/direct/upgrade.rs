//! Moving a running transfer onto a direct link.
//!
//! ```text
//! receiver (coordinates)                        sender
//! select_plan ── DirectPlan{generation} ────────────▶  checks it against its own rules
//! host brings the network up ── DirectHostUp{creds} ──▶ joiner joins it
//!                       ◀── DirectJoined{addrs, port} ──
//! both listen on the direct network and dial each other (link.rs)
//! first link to authenticate ── LinkChosen{generation}, on it ──▶ moves over at the next chunk
//! ```
//!
//! Data keeps flowing on the original link meanwhile. Every step has a time
//! limit. A failure on either side is reported with `DirectFailed`, the
//! network is torn down and the transfer stays where it is. The receiver
//! tries at most the primary plan and, if hosting failed, the one with the
//! roles swapped.
//!
//! Each side runs a control loop next to its file loop. It sets links up,
//! pings the original link while it stands by, reports progress as `Direct`
//! and `LinkChanged` events, and tears the network down once the direct link
//! is no longer used. The [`DirectSession`] holding the network makes sure
//! that happens exactly once, however the transfer ends.

use std::collections::VecDeque;
use std::convert::Infallible;
use std::future::Future;
use std::net::{IpAddr, SocketAddr};
use std::pin::Pin;
use std::time::Duration;

use tokio::sync::{Mutex, mpsc};
use tokio::time::{Instant, sleep, sleep_until, timeout, timeout_at};
use zeroize::Zeroizing;

use super::caps::{PlanContext, check_plan, select_plan, wanted, why_not};
use super::link::{self, Channel, LinkKeys, Listeners};
use super::provider::{BoxFut, DirectHandle, HostedLink, JoinedLink, LinkInfo, Timeouts};
use super::{DirectCaps, DirectPlan, LinkCredentials, PeerTrust, Perm, Side, Stage};
use crate::crypto::{Frame, Frames, Role};
use crate::error::{Error, Result};
use crate::events::{DirectStage, Event, EventSink, Via};
use crate::protocol::{Features, KIND_MSG, Msg};
use crate::session::{Ctl, Link, Outgoing, Position, Report};

/// How long a network may take to come down.
const CLOSE_LIMIT: Duration = Duration::from_secs(5);
/// Reasons from the other side are shown to people; keep them short.
const REASON_MAX: usize = 200;
/// Messages from the other side an attempt holds at most. A step waits for
/// one at a time, so anything past this is a peer misbehaving.
const INBOX: usize = 4;

enum Net {
    Hosted(Box<dyn HostedLink>),
    Joined(Box<dyn JoinedLink>),
}

/// The network of the direct link in use or being set up. It is torn down
/// exactly once: by [`close`](Self::close) on the normal path, or by the
/// provider's own `Drop` when the transfer is cancelled or panics.
#[derive(Default)]
pub(crate) struct DirectSession(Mutex<Option<(u32, Net)>>);

impl DirectSession {
    async fn hold(&self, generation: u32, net: Net) {
        let old = self.0.lock().await.replace((generation, net));
        if let Some((_, old)) = old {
            close_net(old).await;
        }
    }

    async fn peer_ips(&self) -> Vec<IpAddr> {
        match &mut *self.0.lock().await {
            Some((_, Net::Hosted(h))) => h.peer_ips().await,
            _ => Vec::new(),
        }
    }

    /// Tear down the network of attempt `generation`, or whichever is up.
    pub(crate) async fn close(&self, generation: Option<u32>) {
        let net = {
            let mut held = self.0.lock().await;
            match &*held {
                Some((g, _)) if generation.is_none_or(|generation| generation == *g) => held.take(),
                _ => None,
            }
        };
        if let Some((_, net)) = net {
            close_net(net).await;
        }
    }
}

async fn close_net(net: Net) {
    let closing = match net {
        Net::Hosted(h) => h.close(),
        Net::Joined(j) => j.close(),
    };
    if timeout(CLOSE_LIMIT, closing).await.is_err() {
        tracing::debug!("the direct network took too long to come down");
    }
}

/// Why an attempt failed.
struct Failure {
    stage: Stage,
    reason: String,
    /// The other side reported it, so it needn't hear about it.
    theirs: bool,
}

impl Failure {
    fn ours(stage: Stage, reason: impl Into<String>) -> Failure {
        Failure {
            stage,
            reason: reason.into(),
            theirs: false,
        }
    }
}

/// Messages of one attempt from the other side, kept until a step wants them.
struct Inbox {
    rx: mpsc::Receiver<Msg>,
    early: VecDeque<Msg>,
}

impl Inbox {
    fn keep(&mut self, m: Msg) {
        if self.early.len() < INBOX {
            self.early.push_back(m);
        }
    }
}

/// Where a control loop puts the other side's messages about the attempt
/// under way.
struct Mailbox {
    generation: u32,
    tx: mpsc::Sender<Msg>,
}

impl Mailbox {
    /// A mailbox for attempt `generation`, and the inbox it fills.
    fn new(generation: u32) -> (Mailbox, Inbox) {
        let (tx, rx) = mpsc::channel(INBOX);
        let inbox = Inbox {
            rx,
            early: VecDeque::new(),
        };
        (Mailbox { generation, tx }, inbox)
    }

    /// Hand `m` on, cut down to what an attempt uses, if it is about this
    /// attempt and there is room for it.
    fn post(&self, mut m: Msg) {
        match &mut m {
            Msg::DirectHostUp { generation, creds } if *generation == self.generation => {
                creds.addrs.truncate(link::CANDIDATES);
            }
            Msg::DirectJoined {
                generation, addrs, ..
            } if *generation == self.generation => addrs.truncate(link::CANDIDATES),
            Msg::DirectFailed {
                generation, reason, ..
            } if *generation == self.generation => *reason = short(reason),
            _ => return,
        }
        let _ = self.tx.try_send(m);
    }
}

/// Everything a side needs to set direct links up within one transfer.
pub(crate) struct Upgrade<'a> {
    pub side: Side,
    pub provider: DirectHandle,
    pub timeouts: Timeouts,
    pub exporter: Zeroizing<[u8; 32]>,
    pub agreed: Features,
    pub own: DirectCaps,
    pub peer: DirectCaps,
    pub trust: PeerTrust,
    pub original_via: Via,
    pub events: &'a dyn EventSink,
    pub network: &'a DirectSession,
}

type Attempt<'u> =
    Pin<Box<dyn Future<Output = (u32, std::result::Result<Established, Stage>)> + Send + 'u>>;

/// A link that authenticated, on the network it runs over.
struct Established {
    ch: Channel,
    info: LinkInfo,
}

impl Upgrade<'_> {
    fn emit(&self, stage: DirectStage, detail: impl Into<String>) {
        self.events.emit(Event::Direct {
            stage,
            detail: detail.into(),
        });
    }

    /// Tell people there will be no direct link, and that the transfer goes on.
    fn unavailable(&self, reason: &str) {
        self.emit(
            DirectStage::Failed,
            format!(
                "Direct link unavailable: {reason}. Continuing through {}.",
                route(&self.original_via)
            ),
        );
    }

    /// Run attempt `plan` up to an authenticated link, reporting a failure
    /// to the other side and tearing its network down.
    async fn run(
        &self,
        plan: DirectPlan,
        original: Outgoing,
        mut inbox: Inbox,
        deadline: Instant,
    ) -> (u32, std::result::Result<Established, Stage>) {
        let generation = plan.generation;
        let failure = match self.attempt(&plan, &original, &mut inbox, deadline).await {
            Ok(est) => return (generation, Ok(est)),
            Err(f) => f,
        };
        self.network.close(Some(generation)).await;
        if !failure.theirs {
            let _ = original
                .send_msg(&Msg::DirectFailed {
                    generation,
                    stage: failure.stage,
                    reason: failure.reason.clone(),
                })
                .await;
        }
        tracing::debug!(generation, stage = ?failure.stage, "no direct link: {}", failure.reason);
        self.unavailable(&failure.reason);
        (generation, Err(failure.stage))
    }

    async fn attempt(
        &self,
        plan: &DirectPlan,
        original: &Outgoing,
        inbox: &mut Inbox,
        deadline: Instant,
    ) -> std::result::Result<Established, Failure> {
        let generation = plan.generation;
        if self.own.perm == Perm::Askable {
            self.emit(
                DirectStage::Permission,
                "Asking for permission to use Wi-Fi Direct",
            );
            let ask = self.provider.0.request_permission();
            let perm = self
                .step(Stage::Permission, None, generation, inbox, deadline, ask)
                .await?;
            if !matches!(perm, Perm::Granted | Perm::NotNeeded) {
                return Err(Failure::ours(
                    Stage::Permission,
                    "Allow Nearby devices for Rusp to use direct links",
                ));
            }
        }
        let (local, info, listeners, peers) = if plan.host == self.side {
            self.emit(DirectStage::Hosting, "Starting a Wi-Fi Direct network");
            let creds = LinkCredentials::generate(plan);
            let host = self.provider.0.host(plan, creds.clone());
            let hosted = self
                .step(
                    Stage::Host,
                    Some(self.timeouts.host),
                    generation,
                    inbox,
                    deadline,
                    host,
                )
                .await?
                .map_err(|e| Failure::ours(Stage::Host, e.to_string()))?;
            let (local, info) = (hosted.local_ips(), hosted.info());
            self.network.hold(generation, Net::Hosted(hosted)).await;
            let listeners = listen(&local).await?;
            let up = Msg::DirectHostUp {
                generation,
                creds: LinkCredentials {
                    addrs: local.clone(),
                    port: listeners.port(),
                    ..creds
                },
            };
            original.send_msg(&up).await.map_err(link_failure)?;
            let (mut addrs, port) = self
                .wait(
                    Stage::Join,
                    self.timeouts.join,
                    generation,
                    inbox,
                    deadline,
                    |m| match m {
                        Msg::DirectJoined {
                            generation: g,
                            addrs,
                            port,
                        } if *g == generation => Some((addrs.clone(), *port)),
                        _ => None,
                    },
                )
                .await?;
            for ip in self.network.peer_ips().await {
                if !addrs.contains(&ip) {
                    addrs.push(ip);
                }
            }
            let peers = addrs.into_iter().map(|ip| SocketAddr::new(ip, port));
            (local, info, listeners, peers.collect::<Vec<_>>())
        } else {
            let creds = self
                .wait(
                    Stage::Host,
                    self.timeouts.host,
                    generation,
                    inbox,
                    deadline,
                    |m| match m {
                        Msg::DirectHostUp {
                            generation: g,
                            creds,
                        } if *g == generation => Some(creds.clone()),
                        _ => None,
                    },
                )
                .await?;
            self.emit(
                DirectStage::Joining,
                "Joining the other device's Wi-Fi Direct network",
            );
            let join = self.provider.0.join(plan, &creds);
            let joined = self
                .step(
                    Stage::Join,
                    Some(self.timeouts.join),
                    generation,
                    inbox,
                    deadline,
                    join,
                )
                .await?
                .map_err(|e| Failure::ours(Stage::Join, e.to_string()))?;
            let (local, info) = (joined.local_ips(), joined.info());
            self.network.hold(generation, Net::Joined(joined)).await;
            let listeners = listen(&local).await?;
            let joined = Msg::DirectJoined {
                generation,
                addrs: local.clone(),
                port: listeners.port(),
            };
            original.send_msg(&joined).await.map_err(link_failure)?;
            let peers = creds
                .addrs
                .iter()
                .map(|ip| SocketAddr::new(*ip, creds.port));
            (local, info, listeners, peers.collect())
        };

        self.emit(DirectStage::Connecting, "Connecting over the direct link");
        let role = match self.side {
            Side::Sender => Role::Sender,
            Side::Receiver => Role::Receiver,
        };
        let keys = LinkKeys::new(&self.exporter, generation);
        let connect = link::connect(
            listeners,
            peers,
            &local,
            keys,
            role,
            &self.provider,
            &self.timeouts,
        );
        let ch = self
            .step(
                Stage::Link,
                Some(self.timeouts.link),
                generation,
                inbox,
                deadline,
                connect,
            )
            .await?
            .map_err(link_failure)?;
        Ok(Established { ch, info })
    }

    /// Run `fut` within its time limit, unless the other side gives up on
    /// the attempt first.
    async fn step<T>(
        &self,
        stage: Stage,
        budget: Option<Duration>,
        generation: u32,
        inbox: &mut Inbox,
        deadline: Instant,
        fut: impl Future<Output = T>,
    ) -> std::result::Result<T, Failure> {
        let by = budget.map_or(deadline, |b| deadline.min(Instant::now() + b));
        tokio::pin!(fut);
        loop {
            tokio::select! {
                r = timeout_at(by, &mut fut) => {
                    return r.map_err(|_| Failure::ours(stage, timed_out(stage)));
                }
                m = inbox.rx.recv() => match m {
                    Some(m) => {
                        if let Some(f) = gave_up(&m, generation) {
                            return Err(f);
                        }
                        inbox.keep(m);
                    }
                    None => return Err(Failure::ours(stage, "the transfer ended")),
                },
            }
        }
    }

    /// Wait for the other side's message `want` picks out.
    async fn wait<T>(
        &self,
        stage: Stage,
        budget: Duration,
        generation: u32,
        inbox: &mut Inbox,
        deadline: Instant,
        want: impl Fn(&Msg) -> Option<T>,
    ) -> std::result::Result<T, Failure> {
        if let Some(i) = inbox.early.iter().position(|m| want(m).is_some()) {
            let m = inbox.early.remove(i).expect("found above");
            return Ok(want(&m).expect("matched above"));
        }
        let by = deadline.min(Instant::now() + budget);
        loop {
            let m = match timeout_at(by, inbox.rx.recv()).await {
                Ok(Some(m)) => m,
                Ok(None) => return Err(Failure::ours(stage, "the transfer ended")),
                Err(_) => return Err(Failure::ours(stage, timed_out(stage))),
            };
            if let Some(f) = gave_up(&m, generation) {
                return Err(f);
            }
            match want(&m) {
                Some(t) => return Ok(t),
                None => inbox.keep(m),
            }
        }
    }
}

/// Listen on this side's addresses on the direct network, unless another
/// network here overlaps it and connections could leave the wrong way.
async fn listen(ips: &[IpAddr]) -> std::result::Result<Listeners, Failure> {
    if link::address_conflict(ips) {
        return Err(Failure::ours(Stage::Link, "address conflict"));
    }
    Listeners::bind(ips).await.map_err(link_failure)
}

fn link_failure(e: Error) -> Failure {
    Failure::ours(Stage::Link, e.to_string())
}

/// The other side's `DirectFailed` for attempt `generation`, if that is what `m` is.
fn gave_up(m: &Msg, generation: u32) -> Option<Failure> {
    match m {
        Msg::DirectFailed {
            generation: g,
            stage,
            reason,
        } if *g == generation => Some(Failure {
            stage: *stage,
            reason: format!("the other device: {reason}"),
            theirs: true,
        }),
        _ => None,
    }
}

fn short(s: &str) -> String {
    match s.char_indices().nth(REASON_MAX) {
        Some((i, _)) => format!("{}…", &s[..i]),
        None => s.to_string(),
    }
}

fn timed_out(stage: Stage) -> &'static str {
    match stage {
        Stage::Host => "the direct network didn't come up in time",
        Stage::Join => "joining the direct network took too long",
        Stage::Link => "connecting over the direct network took too long",
        _ => "setting up the direct link took too long",
    }
}

fn ping_due(on_direct: bool, alive: bool, at: Instant) -> Option<Instant> {
    (on_direct && alive).then_some(at)
}

async fn until(at: Option<Instant>) {
    match at {
        Some(at) => sleep_until(at).await,
        None => std::future::pending().await,
    }
}

async fn poll_attempt<'u>(
    a: &mut Option<Attempt<'u>>,
) -> (u32, std::result::Result<Established, Stage>) {
    match a {
        Some(f) => f.await,
        None => std::future::pending().await,
    }
}

async fn recv_frames(frames: &mut Option<Frames>) -> Result<Frame> {
    match frames {
        Some(f) => f.recv().await,
        None => std::future::pending().await,
    }
}

fn switched_events(events: &dyn EventSink, via: Via) {
    events.emit(Event::LinkChanged { via: via.clone() });
    events.emit(Event::Direct {
        stage: DirectStage::Switched,
        detail: format!("Switched to the {via}"),
    });
}

/// What the transfer runs through when it isn't on a direct link, for people.
fn route(original: &Via) -> &'static str {
    match original {
        Via::Lan(_) => "your router",
        Via::Relay(_) => "the relay",
        Via::Direct(_) => "the original connection",
    }
}

fn back_events(events: &dyn EventSink, original: &Via, slower: bool) {
    events.emit(Event::LinkChanged {
        via: original.clone(),
    });
    let route = route(original);
    events.emit(Event::Direct {
        stage: DirectStage::SwitchedBack,
        detail: if slower {
            format!("The direct link was slower than {route} here, so Rusp switched back.")
        } else {
            format!("The direct link stopped working, so Rusp switched back to {route}.")
        },
    });
}

fn standby_lost_event(events: &dyn EventSink) {
    events.emit(Event::Warning {
        message: "Fallback route lost".into(),
    });
}

/// The sender's control loop: reads everything the receiver sends, follows
/// its plans and hands the file loop new links. Runs until dropped.
#[allow(clippy::too_many_arguments)]
pub(crate) async fn run_sender(
    up: Option<&Upgrade<'_>>,
    original: Frames,
    original_out: Outgoing,
    ctl: mpsc::UnboundedSender<Ctl>,
    mut reports: mpsc::UnboundedReceiver<Report>,
    agreed: Features,
    events: &dyn EventSink,
    timeouts: &Timeouts,
) -> Infallible {
    let mut original = Some(original);
    let mut original_out = Some(original_out);
    let mut direct: Option<(u32, Frames)> = None;
    let mut direct_via: Option<Via> = None;
    let mut attempt: Option<Attempt<'_>> = None;
    let mut mailbox: Option<Mailbox> = None;
    let mut attempts = 0u32;
    let mut deadline = None;
    let mut on_direct = false;
    let mut standby_seen = Instant::now();
    let mut next_ping = Instant::now();
    let mut finished = false;
    // The link the speed check left: flushed, then its network torn down.
    let mut leaving: Option<(u32, BoxFut<'static, ()>)> = None;

    loop {
        let alive = original.is_some();
        let ping_at = ping_due(on_direct, alive, next_ping);
        let quiet_at = ping_due(on_direct, alive, standby_seen + timeouts.standby);
        tokio::select! {
            biased;
            r = reports.recv() => match r {
                Some(Report::Switched) => {
                    on_direct = true;
                    standby_seen = Instant::now();
                    next_ping = standby_seen + timeouts.ping;
                    if let Some(via) = &direct_via {
                        switched_events(events, via.clone());
                    }
                }
                Some(Report::SwitchedBack { generation, out }) => {
                    on_direct = false;
                    if let Some(up) = up {
                        back_events(events, &up.original_via, true);
                    }
                    let limit = timeouts.link;
                    leaving = Some((generation, Box::pin(async move {
                        if let Some(out) = out {
                            let _ = timeout(limit, out.flush()).await;
                        }
                        sleep(limit).await;
                    })));
                }
                Some(Report::FellBack(generation)) => {
                    on_direct = false;
                    direct = None;
                    if let Some(up) = up {
                        up.network.close(Some(generation)).await;
                        back_events(events, &up.original_via, false);
                    }
                }
                Some(Report::StandbyLost | Report::Msg(_)) => {}
                None => std::future::pending().await,
            },
            f = recv_frames(&mut original) => match f {
                Ok(frame) => {
                    standby_seen = Instant::now();
                    match decode(frame, agreed) {
                        Ok(Msg::Ping) => {}
                        Ok(Msg::Finished) if !finished => {
                            finished = true;
                            let _ = ctl.send(Ctl::Finished);
                        }
                        Ok(Msg::Finished) => {}
                        Ok(Msg::ResumeAt { generation, index, offset }) => {
                            let at = Position { index, offset };
                            let _ = ctl.send(Ctl::ResumeAt { generation, at });
                        }
                        Ok(Msg::DirectPlan(plan)) => {
                            let Some(up) = up else { continue };
                            let generation = plan.generation;
                            let refusal = if attempts >= 2 {
                                Some("too many attempts".to_string())
                            } else {
                                check_plan(&plan, Side::Sender, &up.own, false, up.trust).err()
                            };
                            if let Some(reason) = refusal {
                                if let Some(o) = &original_out {
                                    let _ = o.send_msg(&Msg::DirectFailed {
                                        generation,
                                        stage: Stage::Policy,
                                        reason: reason.clone(),
                                    }).await;
                                }
                                up.unavailable(&reason);
                                continue;
                            }
                            // A new plan replaces one still being set up.
                            attempt = None;
                            up.network.close(None).await;
                            attempts += 1;
                            if attempts == 1 {
                                up.emit(DirectStage::Planning, "Setting up a direct link");
                            }
                            let by = *deadline.get_or_insert_with(|| Instant::now() + timeouts.upgrade);
                            let (posts, inbox) = Mailbox::new(generation);
                            mailbox = Some(posts);
                            let Some(out) = original_out.clone() else { continue };
                            attempt = Some(Box::pin(up.run(plan, out, inbox, by)));
                        }
                        Ok(m @ (Msg::DirectHostUp { .. } | Msg::DirectJoined { .. } | Msg::DirectFailed { .. })) => {
                            if let Some(mailbox) = &mailbox {
                                mailbox.post(m);
                            }
                        }
                        Ok(Msg::Error { message }) => {
                            let _ = ctl.send(Ctl::Failed(Error::Remote(message)));
                        }
                        Ok(Msg::Cancel { reason }) => {
                            let _ = ctl.send(Ctl::Failed(Error::Cancelled(reason)));
                        }
                        Ok(other) => {
                            let _ = ctl.send(Ctl::Failed(other.unexpected()));
                        }
                        Err(e) => {
                            let _ = ctl.send(Ctl::Failed(e));
                        }
                    }
                }
                Err(error) => {
                    original = None;
                    if on_direct {
                        original_out = None;
                        let _ = ctl.send(Ctl::StandbyLost);
                        standby_lost_event(events);
                    } else {
                        let _ = ctl.send(Ctl::Lost { generation: 0, error });
                    }
                }
            },
            f = recv_frames_of(&mut direct) => {
                let generation = direct.as_ref().map_or(0, |(g, _)| *g);
                match f {
                    Ok(frame) => match decode(frame, agreed) {
                        Ok(Msg::Finished) if !finished => {
                            finished = true;
                            let _ = ctl.send(Ctl::Finished);
                        }
                        Ok(Msg::Finished | Msg::Ping) => {}
                        Ok(Msg::Error { message }) => {
                            let _ = ctl.send(Ctl::Failed(Error::Remote(message)));
                        }
                        Ok(other) => {
                            let _ = ctl.send(Ctl::Failed(other.unexpected()));
                        }
                        Err(e) => {
                            let _ = ctl.send(Ctl::Failed(e));
                        }
                    },
                    Err(error) => {
                        direct = None;
                        if leaving.as_ref().is_some_and(|(g, _)| *g == generation) {
                            // The receiver closed the link it moved away from.
                            leaving = None;
                            if let Some(up) = up {
                                up.network.close(Some(generation)).await;
                            }
                        } else {
                            let _ = ctl.send(Ctl::Lost { generation, error });
                        }
                    }
                }
            }
            r = poll_attempt(&mut attempt) => {
                attempt = None;
                mailbox = None;
                if let (generation, Ok(est)) = r {
                    let via = Via::Direct(est.info.to_string());
                    let link = Link::new(est.ch, via.clone());
                    let (frames, out) = link.into_parts();
                    out.agree(agreed);
                    direct = Some((generation, frames));
                    direct_via = Some(via);
                    let _ = ctl.send(Ctl::Ready { generation, out });
                }
            }
            () = until(ping_at) => {
                next_ping = Instant::now() + timeouts.ping;
                if let Some(o) = &original_out {
                    let _ = o.send_msg(&Msg::Ping).await;
                }
            }
            () = until(quiet_at) => {
                original = None;
                original_out = None;
                let _ = ctl.send(Ctl::StandbyLost);
                standby_lost_event(events);
            }
            () = poll_leaving(&mut leaving) => {
                if let (Some((generation, _)), Some(up)) = (leaving.take(), up) {
                    up.network.close(Some(generation)).await;
                }
            }
        }
    }
}

async fn recv_frames_of(frames: &mut Option<(u32, Frames)>) -> Result<Frame> {
    match frames {
        Some((_, f)) => f.recv().await,
        None => std::future::pending().await,
    }
}

async fn poll_leaving(leaving: &mut Option<(u32, BoxFut<'static, ()>)>) {
    match leaving {
        Some((_, f)) => f.await,
        None => std::future::pending().await,
    }
}

/// A message from the receiver, if it is one this session may get.
fn decode(frame: Frame, agreed: Features) -> Result<Msg> {
    if frame.kind() != KIND_MSG {
        return Err(Error::protocol("the receiver sent data"));
    }
    let msg = Msg::decode(frame.payload())?;
    match msg.feature() {
        Some(f) if !agreed.contains(f) => Err(msg.unexpected()),
        _ => Ok(msg),
    }
}

/// What the receiver's control loop starts from.
pub(crate) struct Start {
    pub remaining: u64,
    pub original_out: Outgoing,
    pub ready: mpsc::UnboundedSender<(u32, Link)>,
    pub reports: mpsc::UnboundedReceiver<Report>,
}

/// The receiver's control loop: picks plans, sets links up and hands them
/// to the file loop, which switches when the sender says so. Runs until
/// dropped.
pub(crate) async fn run_receiver(up: &Upgrade<'_>, start: Start) -> Infallible {
    let Start {
        remaining,
        original_out,
        ready,
        mut reports,
    } = start;
    let mut original_out = Some(original_out);
    let mut ctx = PlanContext {
        trust: up.trust,
        remaining,
        sender_asked: false,
        receiver_asked: false,
    };
    let mut plans: VecDeque<DirectPlan> = VecDeque::new();
    let mut planned = false;
    let mut deadline = Instant::now();
    let mut attempt: Option<Attempt<'_>> = None;
    let mut mailbox: Option<Mailbox> = None;
    let mut direct_via: Option<Via> = None;
    let mut on_direct = false;
    let mut next_ping = Instant::now();

    let plan_now = |ctx: &PlanContext, plans: &mut VecDeque<DirectPlan>| -> bool {
        if !wanted(&up.peer, &up.own, ctx) {
            return false;
        }
        plans.extend(select_plan(&up.peer, &up.own, ctx));
        if plans.is_empty() {
            up.unavailable(&why_not(&up.peer, &up.own));
        } else {
            up.emit(DirectStage::Planning, "Setting up a direct link");
        }
        true
    };
    if plan_now(&ctx, &mut plans) {
        planned = true;
        deadline = Instant::now() + up.timeouts.upgrade;
    }

    loop {
        if attempt.is_none()
            && let (Some(plan), Some(out)) = (plans.pop_front(), &original_out)
        {
            let (posts, inbox) = Mailbox::new(plan.generation);
            mailbox = Some(posts);
            let out = out.clone();
            let _ = out.send_msg(&Msg::DirectPlan(plan.clone())).await;
            attempt = Some(Box::pin(up.run(plan, out, inbox, deadline)));
        }
        let ping_at = ping_due(on_direct, original_out.is_some(), next_ping);
        tokio::select! {
            biased;
            r = reports.recv() => match r {
                Some(Report::Msg(Msg::DirectAsk)) if !planned => {
                    ctx.sender_asked = true;
                    if plan_now(&ctx, &mut plans) {
                        planned = true;
                        deadline = Instant::now() + up.timeouts.upgrade;
                    }
                }
                Some(Report::Msg(m @ (Msg::DirectHostUp { .. } | Msg::DirectJoined { .. } | Msg::DirectFailed { .. }))) => {
                    if let Some(mailbox) = &mailbox {
                        mailbox.post(m);
                    }
                }
                Some(Report::Msg(_)) => {}
                Some(Report::Switched) => {
                    on_direct = true;
                    next_ping = Instant::now() + up.timeouts.ping;
                    if let Some(via) = &direct_via {
                        switched_events(up.events, via.clone());
                    }
                }
                Some(Report::SwitchedBack { generation, .. }) => {
                    on_direct = false;
                    up.network.close(Some(generation)).await;
                    back_events(up.events, &up.original_via, true);
                }
                Some(Report::FellBack(generation)) => {
                    on_direct = false;
                    up.network.close(Some(generation)).await;
                    back_events(up.events, &up.original_via, false);
                }
                Some(Report::StandbyLost) => {
                    original_out = None;
                    standby_lost_event(up.events);
                }
                None => std::future::pending().await,
            },
            r = poll_attempt(&mut attempt) => {
                attempt = None;
                mailbox = None;
                match r {
                    (generation, Ok(est)) => {
                        plans.clear();
                        let via = Via::Direct(est.info.to_string());
                        let link = Link::new(est.ch, via.clone());
                        let out = link.outgoing().clone();
                        out.agree(up.agreed);
                        direct_via = Some(via);
                        // The file loop has the link before the sender can move to it.
                        let _ = ready.send((generation, link));
                        let _ = out.send_msg(&Msg::LinkChosen { generation }).await;
                    }
                    // Only a host that failed is worth swapping roles for.
                    (_, Err(Stage::Host)) if Instant::now() < deadline => {}
                    (_, Err(_)) => plans.clear(),
                }
            }
            () = until(ping_at) => {
                next_ping = Instant::now() + up.timeouts.ping;
                if let Some(o) = &original_out {
                    let _ = o.send_msg(&Msg::Ping).await;
                }
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn an_attempt_holds_a_few_short_messages_about_itself() {
        let failed = |generation, reason: String| Msg::DirectFailed {
            generation,
            stage: Stage::Link,
            reason,
        };
        let (posts, mut inbox) = Mailbox::new(2);
        posts.post(failed(1, "an earlier attempt".into()));
        posts.post(Msg::Ping);
        for _ in 0..100 {
            posts.post(Msg::DirectJoined {
                generation: 2,
                addrs: vec![IpAddr::from([10, 0, 0, 1]); 1000],
                port: 1,
            });
        }
        let mut held = Vec::new();
        while let Ok(m) = inbox.rx.try_recv() {
            held.push(m);
        }
        assert_eq!(held.len(), INBOX);
        for m in held {
            let Msg::DirectJoined {
                generation: 2,
                addrs,
                ..
            } = &m
            else {
                panic!("kept {m:?}")
            };
            assert_eq!(addrs.len(), link::CANDIDATES);
            inbox.keep(m.clone());
            inbox.keep(m);
        }
        assert_eq!(inbox.early.len(), INBOX);

        let (posts, mut inbox) = Mailbox::new(1);
        posts.post(failed(1, "x".repeat(1 << 20)));
        let Ok(Msg::DirectFailed { reason, .. }) = inbox.rx.try_recv() else {
            panic!("the failure was dropped")
        };
        assert!(reason.chars().count() <= REASON_MAX + 1);
    }
}
