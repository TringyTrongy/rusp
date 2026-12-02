//! Moving a running transfer onto a direct link.
//!
//! ```text
//! receiver (coordinates)                        sender
//! select_plan ── DirectPlan{generation} ────────────▶  checks it against its own rules
//! (a plan that asks: the joiner's user agrees ── DirectAgreed ──)
//! host brings the network up ── DirectHostUp{creds} ──▶ joiner joins it
//!                 ◀── DirectJoined{addrs, port, band} ──
//! both listen on the direct network and dial each other (link.rs)
//! first link to authenticate ── LinkChosen{generation}, on it ──▶ moves over at the next chunk
//! ```
//!
//! Data keeps flowing on the original link meanwhile. Every step has a time
//! limit. A failure on either side is reported with `DirectFailed`, the
//! network is torn down and the transfer stays where it is. The receiver
//! tries at most two plans per transfer: the best one, then, if that fails,
//! the best of the rest that still suits what is left to send.
//!
//! A plan that takes the joiner off its Wi-Fi network asks the joiner's user
//! first, at most once per transfer, and the host waits for the answer
//! before it brings its network up. Such a joiner may lose the original link
//! as it joins, so it dials the host rather than telling it its address,
//! and the transfer carries on over the direct link without a standby (see
//! the session module).
//!
//! Each side runs a control loop next to its file loop. It sets links up,
//! pings the original link while it stands by, reports progress as `Direct`
//! and `LinkChanged` events, and tears the network down once the direct link
//! is no longer used. The [`DirectSession`] holding the network makes sure
//! that happens exactly once, however the transfer ends.

use std::collections::VecDeque;
use std::convert::Infallible;
use std::future::Future;
use std::io;
use std::net::{IpAddr, SocketAddr};
use std::pin::Pin;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::Duration;

use tokio::sync::{Mutex, mpsc};
use tokio::time::{Instant, sleep, sleep_until, timeout, timeout_at};
use zeroize::Zeroizing;

use super::caps::{
    MAX_ATTEMPTS, PlanContext, check_plan, minutes_off_wifi, next_plan, wanted, why_not,
};
use super::link::{self, Channel, LinkKeys, Listeners};
use super::provider::{BoxFut, DirectHandle, HostedLink, JoinedLink, LinkInfo, Timeouts};
use super::{
    Band, DirectCaps, DirectPlan, JoinKind, LinkCredentials, PeerTrust, Perm, Side, Stage,
};
use crate::crypto::{Frame, Frames, Role};
use crate::error::{Error, Result};
use crate::events::{DirectStage, Event, EventSink, Reply, Via};
use crate::protocol::{Features, KIND_MSG, Msg, Platform};
use crate::session::{Ctl, Handover, LEFT, Link, Outgoing, Position, Report};
use crate::util::peer_reason;

/// How long a network may take to come down.
const CLOSE_LIMIT: Duration = Duration::from_secs(5);
/// A Wi-Fi Direct device name is at most 32 bytes; anything much longer
/// isn't one.
const NAME_MAX: usize = 64;
/// Messages from the other side an attempt holds at most. A step waits for
/// one at a time, so anything past this is a peer misbehaving.
const INBOX: usize = 4;
/// What a joiner tells the host when its user chose Not now about leaving
/// its Wi-Fi. Builds from before [`UNANSWERED`] also say it when nobody
/// answered.
const DECLINED: &str = "declined";
/// What a joiner tells the host when nobody answered in time.
const UNANSWERED: &str = "unanswered";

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
        if let Some((generation, old)) = old {
            close_net(generation, old).await;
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
        if let Some((generation, net)) = net {
            close_net(generation, net).await;
        }
    }
}

async fn close_net(generation: u32, net: Net) {
    let started = Instant::now();
    let (closing, kind) = match net {
        Net::Hosted(h) => (h.close(), "hosted"),
        Net::Joined(j) => (j.close(), "joined"),
    };
    match timeout(CLOSE_LIMIT, closing).await {
        Ok(()) => tracing::debug!(
            generation,
            kind,
            ms = ms(started),
            "the direct network came down"
        ),
        Err(_) => tracing::info!(
            generation,
            kind,
            "the direct network took too long to come down"
        ),
    }
}

/// Milliseconds since `start`, for the log.
fn ms(start: Instant) -> u64 {
    start.elapsed().as_millis() as u64
}

/// Why an attempt failed.
struct Failure {
    stage: Stage,
    /// Shown here.
    reason: String,
    /// What the other side is told instead, when that differs.
    told: Option<&'static str>,
    /// The other side reported it, so it needn't hear about it.
    theirs: bool,
}

impl Failure {
    fn ours(stage: Stage, reason: impl Into<String>) -> Failure {
        Failure {
            stage,
            reason: reason.into(),
            told: None,
            theirs: false,
        }
    }

    /// This device's user didn't agree to leave its Wi-Fi: `said` no, or
    /// nobody answered.
    fn declined(said: Option<bool>) -> Failure {
        let (reason, told) = match said {
            Some(_) => ("you chose Not now", DECLINED),
            None => ("nobody answered in time", UNANSWERED),
        };
        Failure {
            told: Some(told),
            ..Failure::ours(Stage::Policy, reason)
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
    /// The other side's `DirectFailed` for this attempt, once posted.
    failed: Option<Msg>,
}

impl Mailbox {
    /// A mailbox for attempt `generation`, and the inbox it fills.
    fn new(generation: u32) -> (Mailbox, Inbox) {
        let (tx, rx) = mpsc::channel(INBOX);
        let inbox = Inbox {
            rx,
            early: VecDeque::new(),
        };
        let mailbox = Mailbox {
            generation,
            tx,
            failed: None,
        };
        (mailbox, inbox)
    }

    /// Why the other side gave up on this attempt, if it said so: for a new
    /// plan that replaces the attempt before it has read that. `peer` names
    /// the other device.
    fn given_up(&self, peer: &str) -> Option<Failure> {
        self.failed
            .as_ref()
            .and_then(|m| gave_up(m, self.generation, peer))
    }

    /// Hand `m` on, cut down to what an attempt uses, if it is about this
    /// attempt and there is room for it.
    fn post(&mut self, mut m: Msg) {
        match &mut m {
            Msg::DirectHostUp { generation, creds } if *generation == self.generation => {
                creds.addrs.truncate(link::CANDIDATES);
                if creds
                    .owner_name
                    .as_ref()
                    .is_some_and(|n| n.len() > NAME_MAX)
                {
                    creds.owner_name = None;
                }
                if creds
                    .owner_addr
                    .as_ref()
                    .is_some_and(|a| a.len() > NAME_MAX)
                {
                    creds.owner_addr = None;
                }
            }
            Msg::DirectJoined {
                generation, addrs, ..
            } if *generation == self.generation => addrs.truncate(link::CANDIDATES),
            Msg::DirectFailed {
                generation, reason, ..
            } if *generation == self.generation => *reason = peer_reason(reason),
            Msg::DirectAgreed { generation } if *generation == self.generation => {}
            _ => return,
        }
        if matches!(m, Msg::DirectFailed { .. }) {
            self.failed = Some(m.clone());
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
    /// The other device's name, when the link authenticated a device.
    pub peer_name: Option<String>,
    pub original_via: Via,
    /// Bytes still to send, kept up to date by the file loop.
    pub left: &'a AtomicU64,
    pub events: &'a dyn EventSink,
    pub network: &'a DirectSession,
    /// What this device's user said to leaving its Wi-Fi, once asked:
    /// `Some(None)` when nobody answered.
    pub answered: std::sync::Mutex<Option<Option<bool>>>,
    /// What came of asking for the permission direct links need, which
    /// stands over the state `own` and `peer` were sent with.
    pub perms: std::sync::Mutex<Perms>,
}

/// The permission direct links need, by side, once asked for.
#[derive(Debug, Default)]
pub(crate) struct Perms {
    own: Option<Perm>,
    peer: Option<Perm>,
}

type Attempt<'u> =
    Pin<Box<dyn Future<Output = (u32, std::result::Result<Established, Stage>)> + Send + 'u>>;

/// A link that authenticated, on the network it runs over.
struct Established {
    ch: Channel,
    info: LinkInfo,
    /// The other side's address on the direct network.
    peer: IpAddr,
    /// This device left the network the original link ran on to join it.
    left: bool,
}

impl Established {
    fn via(&self) -> Via {
        Via::Direct {
            band: self.info.to_string(),
            addr: self.peer.to_string(),
        }
    }
}

impl Upgrade<'_> {
    /// This device's abilities, with the permission as it stands now.
    fn own(&self) -> DirectCaps {
        let mut caps = self.own.clone();
        if let Some(perm) = self.perms.lock().unwrap().own {
            caps.perm = perm;
        }
        caps
    }

    /// The other device's abilities, with the permission as it stands now.
    fn peer(&self) -> DirectCaps {
        let mut caps = self.peer.clone();
        if let Some(perm) = self.perms.lock().unwrap().peer {
            caps.perm = perm;
        }
        caps
    }

    fn set_perm(&self, own: bool, perm: Perm) {
        let mut perms = self.perms.lock().unwrap();
        if own {
            perms.own = Some(perm);
        } else {
            perms.peer = Some(perm);
        }
    }

    /// Whether a direct link would be planned now, were the permissions
    /// still to be asked for granted: whether they are worth asking for.
    fn worth_asking(&self) -> bool {
        let granted = |mut caps: DirectCaps| {
            if caps.perm == Perm::Askable {
                caps.perm = Perm::Granted;
            }
            caps
        };
        let (own, peer) = (granted(self.own()), granted(self.peer()));
        let (s, r) = match self.side {
            Side::Sender => (own, peer),
            Side::Receiver => (peer, own),
        };
        let ctx = PlanContext {
            trust: self.trust,
            remaining: self.left.load(Ordering::Relaxed),
            sender_asked: false,
            receiver_asked: false,
        };
        next_plan(&s, &r, &ctx, &[]).is_some()
    }

    /// Ask for the permission up front, when it is askable and a link would
    /// be worth it, so that no plan waits on a prompt while the other side
    /// holds a network open for it.
    fn ask_first(&self) -> Option<BoxFut<'_, Perm>> {
        (self.own().perm == Perm::Askable && self.worth_asking()).then(|| {
            tracing::info!("asking for the Wi-Fi Direct permission before any plan");
            self.provider.0.request_permission()
        })
    }

    fn emit(&self, stage: DirectStage, detail: impl Into<String>) {
        self.events.emit(Event::Direct {
            stage,
            detail: detail.into(),
            reason: None,
        });
    }

    /// Tell people there will be no direct link, and that the transfer goes on.
    fn unavailable(&self, reason: &str) {
        self.events.emit(Event::Direct {
            stage: DirectStage::Failed,
            detail: format!(
                "Direct link unavailable: {reason}. Continuing through {}.",
                route(&self.original_via)
            ),
            reason: Some(reason.into()),
        });
    }

    /// The other device, as questions to the user name it.
    fn peer_label(&self) -> String {
        match (&self.peer_name, self.peer.platform) {
            (Some(name), _) => name.clone(),
            (None, Platform::Android) => "the phone".into(),
            (None, Platform::Windows | Platform::Linux | Platform::MacOs) => {
                "the other computer".into()
            }
            (None, _) => "the other device".into(),
        }
    }

    /// How long attempt `plan` may take, from the plan to a chosen link.
    fn budget(&self, plan: &DirectPlan) -> Duration {
        let asking = if plan.leaves {
            self.timeouts.consent
        } else {
            Duration::ZERO
        };
        self.timeouts.upgrade + asking
    }

    /// The coordinator's next plan worth trying, if any: the best one not
    /// tried yet, while the transfer has attempts left. Says why there is
    /// none when the transfer wants a link and never had one.
    fn next_plan(&self, tried: &[DirectPlan], sender_asked: bool) -> Option<DirectPlan> {
        let ctx = PlanContext {
            trust: self.trust,
            remaining: self.left.load(Ordering::Relaxed),
            sender_asked,
            receiver_asked: false,
        };
        let (peer, own) = (self.peer(), self.own());
        let next = next_plan(&peer, &own, &ctx, tried);
        match &next {
            Some(plan) => tracing::info!(
                generation = plan.generation,
                host = ?plan.host,
                host_kind = ?plan.host_kind,
                join_kind = ?plan.join_kind,
                band = ?plan.band,
                freq_mhz = ?plan.freq_mhz,
                leaves = plan.leaves,
                remaining = ctx.remaining,
                sender_asked,
                tried = tried.len(),
                "direct plan chosen"
            ),
            None if tried.is_empty() && wanted(&peer, &own, &ctx) => {
                let why = why_not(&peer, &own);
                tracing::info!("no direct plan: {why}");
                self.unavailable(&why);
            }
            None => tracing::debug!(
                tried = tried.len(),
                remaining = ctx.remaining,
                "no other direct plan"
            ),
        }
        next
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
            let told = Msg::DirectFailed {
                generation,
                stage: failure.stage,
                reason: failure.told.unwrap_or(&failure.reason).to_string(),
            };
            // The original link may have gone with a network this device left.
            let _ = timeout(self.timeouts.link, original.send_msg(&told)).await;
        }
        tracing::info!(
            generation,
            stage = ?failure.stage,
            theirs = failure.theirs,
            "no direct link: {}",
            failure.reason
        );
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
        let hosting = plan.host == self.side;
        tracing::info!(
            generation,
            hosting,
            host_kind = ?plan.host_kind,
            join_kind = ?plan.join_kind,
            leaves = plan.leaves,
            "setting up a direct link"
        );
        if self.own().perm == Perm::Askable {
            self.emit(
                DirectStage::Permission,
                "Asking for permission to use Wi-Fi Direct",
            );
            let ask = self.provider.0.request_permission();
            let perm = self
                .step(Stage::Permission, None, generation, inbox, deadline, ask)
                .await?;
            tracing::info!(generation, ?perm, "asked for the Wi-Fi Direct permission");
            if !matches!(perm, Perm::Granted | Perm::NotNeeded) {
                return Err(Failure::ours(
                    Stage::Permission,
                    "Allow Nearby devices for Rusp to use direct links",
                ));
            }
        }
        if plan.leaves {
            if hosting {
                self.emit(
                    DirectStage::Asking,
                    format!("Waiting for {} to agree", self.peer_label()),
                );
                let agreed = |m: &Msg| {
                    matches!(m, Msg::DirectAgreed { generation: g } if *g == generation)
                        .then_some(())
                };
                let wait = self.timeouts.consent + self.timeouts.link;
                self.wait(Stage::Policy, wait, generation, inbox, deadline, agreed)
                    .await
                    .map_err(|f| {
                        // Not even the joiner saying nobody answered got here.
                        if !f.theirs && f.reason == timed_out(Stage::Policy) {
                            Failure::ours(
                                Stage::Policy,
                                format!("no answer on {}", self.peer_label()),
                            )
                        } else {
                            f
                        }
                    })?;
                tracing::info!(
                    generation,
                    "the other device's user agreed to leave its Wi-Fi"
                );
            } else {
                self.agree(generation, inbox, deadline).await?;
                original
                    .send_msg(&Msg::DirectAgreed { generation })
                    .await
                    .map_err(link_failure)?;
            }
        }
        // A plain Wi-Fi client dials the host instead of saying where it
        // listens: it may lose the original link as it joins, and a PC dialing
        // out needs no listener its firewall would ask about.
        let joiner_dials = plan.join_kind == JoinKind::Station;
        let (local, info, listeners, peers, connect_within) = if hosting {
            self.emit(DirectStage::Hosting, "Starting a Wi-Fi Direct network");
            let creds = LinkCredentials::generate(plan);
            let started = Instant::now();
            tracing::info!(generation, kind = ?plan.host_kind, "starting the direct network");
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
            let (local, mut info, owner) = (hosted.local_ips(), hosted.info(), hosted.owner());
            self.network.hold(generation, Net::Hosted(hosted)).await;
            // The joiner's user was told 5 GHz, and a 2.4 GHz link is no
            // faster than the network they would leave.
            if plan.leaves && info.band == Band::TwoGhz {
                return Err(Failure::ours(
                    Stage::Host,
                    "the direct network could only start on 2.4 GHz",
                ));
            }
            let listeners = listen(&local).await?;
            tracing::info!(
                generation,
                ips = ?local,
                band = ?info.band,
                freq_mhz = ?info.freq_mhz,
                owner = ?owner,
                port = listeners.port(),
                ms = ms(started),
                "the direct network is up"
            );
            let (owner_name, owner_addr) = owner.map_or((None, None), |o| (Some(o.name), o.addr));
            // Where the network came up, when the platform says, rather than
            // where the plan asked for it: the joiner looks there first.
            let (band, freq_mhz) = match (info.band, info.freq_mhz) {
                (Band::Auto, None) => (creds.band, creds.freq_mhz),
                known => known,
            };
            let up = Msg::DirectHostUp {
                generation,
                creds: LinkCredentials {
                    band,
                    freq_mhz,
                    addrs: local.clone(),
                    port: listeners.port(),
                    owner_name,
                    owner_addr,
                    ..creds
                },
            };
            original.send_msg(&up).await.map_err(link_failure)?;
            if joiner_dials {
                let within = self.timeouts.join + self.timeouts.link;
                (local, info, listeners, Vec::new(), within)
            } else {
                let (mut addrs, port, band, freq_mhz) = self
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
                                band,
                                freq_mhz,
                            } if *g == generation => Some((addrs.clone(), *port, *band, *freq_mhz)),
                            _ => None,
                        },
                    )
                    .await?;
                tracing::debug!(
                    generation,
                    ips = ?addrs,
                    port,
                    ?band,
                    freq_mhz,
                    "the joiner is on the network"
                );
                learn_band(&mut info, band.unwrap_or_default(), freq_mhz);
                for ip in self.network.peer_ips().await {
                    if !addrs.contains(&ip) {
                        addrs.push(ip);
                    }
                }
                let peers = addrs.into_iter().map(|ip| SocketAddr::new(ip, port));
                (local, info, listeners, peers.collect(), self.timeouts.link)
            }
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
                match plan.join_kind {
                    JoinKind::P2pPair => "Pairing with the other device over Wi-Fi Direct",
                    JoinKind::Station => "Joining the other device's Wi-Fi network",
                    _ => "Joining the other device's Wi-Fi Direct network",
                },
            );
            let started = Instant::now();
            tracing::info!(
                generation,
                kind = ?plan.join_kind,
                ssid = %creds.ssid,
                band = ?creds.band,
                freq_mhz = ?creds.freq_mhz,
                owner_name = ?creds.owner_name,
                owner_addr = ?creds.owner_addr,
                "joining the direct network"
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
            let (local, mut info) = (joined.local_ips(), joined.info());
            learn_band(&mut info, creds.band, creds.freq_mhz);
            tracing::info!(
                generation,
                ips = ?local,
                band = ?info.band,
                freq_mhz = ?info.freq_mhz,
                ms = ms(started),
                "joined the direct network"
            );
            self.network.hold(generation, Net::Joined(joined)).await;
            let listeners = listen(&local).await?;
            if !joiner_dials {
                let joined = Msg::DirectJoined {
                    generation,
                    addrs: local.clone(),
                    port: listeners.port(),
                    band: (info.band != Band::Auto).then_some(info.band),
                    freq_mhz: info.freq_mhz,
                };
                original.send_msg(&joined).await.map_err(link_failure)?;
            }
            let peers = creds
                .addrs
                .iter()
                .map(|ip| SocketAddr::new(*ip, creds.port));
            (local, info, listeners, peers.collect(), self.timeouts.link)
        };

        self.emit(DirectStage::Connecting, "Connecting over the direct link");
        let started = Instant::now();
        tracing::debug!(generation, peers = ?peers, "connecting over the direct network");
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
        let (ch, peer) = self
            .step(
                Stage::Link,
                Some(connect_within),
                generation,
                inbox,
                deadline,
                connect,
            )
            .await?
            .map_err(link_failure)?;
        tracing::info!(
            generation,
            %peer,
            ms = ms(started),
            "the direct link authenticated"
        );
        Ok(Established {
            ch,
            info,
            peer,
            left: plan.leaves && !hosting,
        })
    }

    /// Ask this device's user, at most once per transfer, whether it may
    /// leave its Wi-Fi network for the link. A device whose Wi-Fi is idle
    /// loses nothing and isn't asked.
    async fn agree(
        &self,
        generation: u32,
        inbox: &mut Inbox,
        deadline: Instant,
    ) -> std::result::Result<(), Failure> {
        if self.own.wired {
            tracing::debug!(generation, "not asking: this device's Wi-Fi is idle");
            return Ok(());
        }
        let earlier = *self.answered.lock().unwrap();
        if let Some(said) = earlier {
            tracing::debug!(generation, ?said, "leaving the Wi-Fi was asked earlier");
        }
        let said = match earlier {
            Some(said) => said,
            None => {
                let (reply, answer) = Reply::pair();
                let wait = self.timeouts.consent;
                let minutes = minutes_off_wifi(self.left.load(Ordering::Relaxed));
                tracing::info!(
                    generation,
                    minutes,
                    wait_secs = wait.as_secs(),
                    "asking to leave the Wi-Fi"
                );
                self.emit(
                    DirectStage::Asking,
                    "Asking whether this device may leave its Wi-Fi for a faster link",
                );
                self.events.emit(Event::DirectConsent {
                    peer_name: self.peer_label(),
                    minutes,
                    wait_secs: wait.as_secs_f64().ceil() as u32,
                    reply,
                });
                let said = match self
                    .step(
                        Stage::Policy,
                        Some(wait),
                        generation,
                        inbox,
                        deadline,
                        answer,
                    )
                    .await
                {
                    Ok(Ok(yes)) => Some(yes),
                    // Nobody to ask, or nobody answered in time.
                    Ok(Err(_)) => None,
                    Err(f) if !f.theirs => None,
                    Err(f) => {
                        tracing::info!(generation, "gave up asking: {}", f.reason);
                        *self.answered.lock().unwrap() = Some(None);
                        return Err(f);
                    }
                };
                match said {
                    Some(yes) => tracing::info!(generation, yes, "asked to leave the Wi-Fi"),
                    None => {
                        tracing::info!(generation, "asked to leave the Wi-Fi: no answer in time")
                    }
                }
                *self.answered.lock().unwrap() = Some(said);
                said
            }
        };
        match said {
            Some(true) => {
                self.emit(
                    DirectStage::Joining,
                    format!("Switching to the Wi-Fi network of {}", self.peer_label()),
                );
                Ok(())
            }
            said => Err(Failure::declined(said)),
        }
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
                        if let Some(f) = gave_up(&m, generation, &self.peer_label()) {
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
            if let Some(f) = gave_up(&m, generation, &self.peer_label()) {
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

/// Take the band and channel the other side found the network on, when
/// this side can't tell: a Windows host doesn't know its group's channel,
/// while the phone that joined it does.
fn learn_band(info: &mut LinkInfo, band: Band, freq_mhz: Option<u32>) {
    if info.band == Band::Auto && band != Band::Auto {
        tracing::debug!(
            ?band,
            freq_mhz,
            "the other side says where the direct network runs"
        );
        info.band = band;
        info.freq_mhz = freq_mhz;
    }
}

fn link_failure(e: Error) -> Failure {
    Failure::ours(Stage::Link, e.to_string())
}

/// The other side's `DirectFailed` for attempt `generation`, if that is
/// what `m` is. `peer` names the other device.
fn gave_up(m: &Msg, generation: u32, peer: &str) -> Option<Failure> {
    match m {
        Msg::DirectFailed {
            generation: g,
            stage,
            reason,
        } if *g == generation => Some(Failure {
            stage: *stage,
            reason: match (*stage, reason.as_str()) {
                (Stage::Policy, DECLINED) => format!("{peer} chose Not now"),
                (Stage::Policy, UNANSWERED) => format!("no answer on {peer}"),
                _ => format!("the other device: {reason}"),
            },
            told: None,
            theirs: true,
        }),
        _ => None,
    }
}

fn timed_out(stage: Stage) -> &'static str {
    match stage {
        Stage::Host => "the direct network didn't come up in time",
        Stage::Join => "joining the direct network took too long",
        Stage::Link => "connecting over the direct network took too long",
        Stage::Policy => "nobody answered in time",
        _ => "setting up the direct link took too long",
    }
}

/// An error like `e`, to report once more.
fn again(e: &Error) -> Error {
    match e {
        Error::Io(io) => Error::Io(io::Error::new(io.kind(), io.to_string())),
        e => Error::protocol(e.to_string()),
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
        reason: None,
    });
}

/// What the transfer runs through when it isn't on a direct link, for people.
fn route(original: &Via) -> &'static str {
    match original {
        Via::Lan(_) => "your router",
        Via::Relay(_) => "the relay",
        Via::Direct { .. } => "the original connection",
    }
}

fn back_events(events: &dyn EventSink, original: &Via, slower: bool) {
    events.emit(Event::LinkChanged {
        via: original.clone(),
    });
    let route = route(original);
    let (detail, reason) = if slower {
        (
            format!("The direct link was slower than {route} here, so Rusp switched back."),
            format!("slower than {route}"),
        )
    } else {
        (
            format!("The direct link stopped working, so Rusp switched back to {route}."),
            "it stopped working".to_string(),
        )
    };
    events.emit(Event::Direct {
        stage: DirectStage::SwitchedBack,
        detail,
        reason: Some(reason),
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
    // The attempt under way takes a device off its network, and the
    // original link with it.
    let mut attempt_leaves = false;
    let mut mailbox: Option<Mailbox> = None;
    let mut attempts = 0usize;
    let mut on_direct = false;
    let mut standby_seen = Instant::now();
    let mut next_ping = Instant::now();
    let mut finished = false;
    // The original link broke while an attempt was under way: why, for when
    // that attempt fails too.
    let mut stranded: Option<Error> = None;
    // The link the speed check left: flushed, then its network torn down.
    let mut leaving: Option<(u32, BoxFut<'static, ()>)> = None;
    // The permission, asked for before the receiver plans anything.
    let mut asking = None;
    if let Some(up) = up {
        tracing::debug!(own = ?up.own, peer = ?up.peer, "direct-link capabilities");
        if up.own.perm == Perm::Askable {
            asking = up.ask_first();
            if asking.is_none()
                && let Some(o) = &original_out
            {
                // Not worth asking: the receiver needn't wait for an answer.
                let _ = o
                    .send_msg(&Msg::DirectPerm {
                        perm: Perm::Askable,
                    })
                    .await;
            }
        }
    }

    loop {
        let alive = original.is_some();
        let ping_at = ping_due(on_direct, alive, next_ping);
        let quiet_at = ping_due(on_direct, alive, standby_seen + timeouts.standby);
        tokio::select! {
            biased;
            r = reports.recv() => match r {
                Some(Report::Switched) => {
                    tracing::info!("the transfer moved onto the direct link");
                    on_direct = true;
                    standby_seen = Instant::now();
                    next_ping = standby_seen + timeouts.ping;
                    if let Some(via) = &direct_via {
                        switched_events(events, via.clone());
                    }
                }
                Some(Report::MovedOn) => {
                    tracing::info!("the transfer carries on over the direct link alone");
                    on_direct = true;
                    original = None;
                    original_out = None;
                    if let Some(via) = &direct_via {
                        switched_events(events, via.clone());
                    }
                }
                Some(Report::SwitchedBack { generation, out }) => {
                    tracing::info!(
                        generation,
                        "back on the original link: the direct link was slower"
                    );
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
                    tracing::info!(
                        generation,
                        "back on the original link: the direct link stopped working"
                    );
                    on_direct = false;
                    direct = None;
                    if let Some(up) = up {
                        up.network.close(Some(generation)).await;
                        back_events(events, &up.original_via, false);
                    }
                }
                Some(Report::StandbyLost | Report::OriginalLost | Report::Msg(_)) => {}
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
                            let refusal = if attempts >= MAX_ATTEMPTS {
                                Some("too many attempts".to_string())
                            } else {
                                let left = up.left.load(Ordering::Relaxed);
                                check_plan(&plan, Side::Sender, &up.own(), false, up.trust, left)
                                    .err()
                            };
                            if let Some(reason) = refusal {
                                tracing::info!(
                                    generation,
                                    "refused the receiver's direct plan: {reason}"
                                );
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
                            tracing::info!(
                                generation,
                                host = ?plan.host,
                                host_kind = ?plan.host_kind,
                                join_kind = ?plan.join_kind,
                                band = ?plan.band,
                                freq_mhz = ?plan.freq_mhz,
                                leaves = plan.leaves,
                                "following the receiver's direct plan"
                            );
                            // A new plan replaces one still being set up.
                            let replaced = attempt.take().is_some();
                            up.network.close(None).await;
                            // The receiver's word on why it gave up on that one
                            // can come in just before the new plan, too late for
                            // the attempt to read it: say why here instead.
                            if replaced
                                && let Some(old) = &mailbox
                                && let Some(f) = old.given_up(&up.peer_label())
                            {
                                tracing::info!(
                                    generation = old.generation,
                                    stage = ?f.stage,
                                    theirs = true,
                                    "no direct link: {}",
                                    f.reason
                                );
                                up.unavailable(&f.reason);
                            }
                            attempts += 1;
                            if attempts == 1 {
                                up.emit(DirectStage::Planning, "Setting up a direct link");
                            }
                            let by = Instant::now() + up.budget(&plan);
                            let (posts, inbox) = Mailbox::new(generation);
                            mailbox = Some(posts);
                            let Some(out) = original_out.clone() else { continue };
                            attempt_leaves = plan.leaves;
                            attempt = Some(Box::pin(up.run(plan, out, inbox, by)));
                        }
                        Ok(m @ (Msg::DirectHostUp { .. }
                        | Msg::DirectJoined { .. }
                        | Msg::DirectFailed { .. }
                        | Msg::DirectAgreed { .. })) => {
                            if let Some(mailbox) = &mut mailbox {
                                mailbox.post(m);
                            }
                        }
                        Ok(Msg::Error { message }) => {
                            let _ = ctl.send(Ctl::Failed(Error::Remote(message)));
                        }
                        Ok(Msg::Cancel { reason }) => {
                            let _ = ctl.send(Ctl::Failed(Error::peer_cancelled(&reason)));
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
                    tracing::info!(
                        on_direct,
                        setting_up = attempt.is_some(),
                        "the original link broke: {error}"
                    );
                    original = None;
                    if on_direct {
                        original_out = None;
                        let _ = ctl.send(Ctl::StandbyLost);
                        standby_lost_event(events);
                    } else if direct.is_some() || (attempt.is_some() && attempt_leaves) {
                        // A direct link on its way may carry the transfer on.
                        original_out = None;
                        stranded = Some(again(&error));
                        let _ = ctl.send(Ctl::Lost { generation: 0, error });
                    } else {
                        // Nobody left their network for an attempt under
                        // way, so the receiver is gone, and so is the attempt.
                        attempt = None;
                        mailbox = None;
                        let _ = ctl.send(Ctl::Failed(error));
                        // Its network comes down now, not after the file loop
                        // has tried to tell a receiver that can't hear.
                        if let Some(up) = up {
                            up.network.close(None).await;
                        }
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
                        // The receiver lost the original link and carries on here.
                        Ok(Msg::ResumeAt { generation, index, offset }) => {
                            let at = Position { index, offset };
                            let _ = ctl.send(Ctl::ResumeAt { generation, at });
                        }
                        Ok(Msg::Error { message }) => {
                            let _ = ctl.send(Ctl::Failed(Error::Remote(message)));
                        }
                        Ok(Msg::Cancel { reason }) => {
                            let _ = ctl.send(Ctl::Failed(Error::peer_cancelled(&reason)));
                        }
                        Ok(other) => {
                            let _ = ctl.send(Ctl::Failed(other.unexpected()));
                        }
                        Err(e) => {
                            let _ = ctl.send(Ctl::Failed(e));
                        }
                    },
                    Err(error) => {
                        tracing::info!(generation, "the direct link closed: {error}");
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
            perm = poll_ask(&mut asking) => {
                asking = None;
                tracing::info!(?perm, "asked for the Wi-Fi Direct permission");
                if let Some(up) = up {
                    up.set_perm(true, perm);
                }
                if let Some(o) = &original_out {
                    let _ = o.send_msg(&Msg::DirectPerm { perm }).await;
                }
            }
            r = poll_attempt(&mut attempt) => {
                attempt = None;
                mailbox = None;
                match r {
                    (generation, Ok(est)) => {
                        // The original link went with the network this device
                        // left, whether or not anything has noticed yet. Said
                        // before the link is ready, so the file loop carries on
                        // over it rather than moving to it the usual way.
                        if est.left && original.is_some() {
                            original = None;
                            original_out = None;
                            let error = Error::protocol(LEFT);
                            let _ = ctl.send(Ctl::Lost { generation: 0, error });
                        }
                        let via = est.via();
                        tracing::info!(
                            generation,
                            left = est.left,
                            "the direct link is ready: {via}"
                        );
                        let link = Link::new(est.ch, via.clone());
                        let (frames, out) = link.into_parts();
                        out.agree(agreed);
                        direct = Some((generation, frames));
                        direct_via = Some(via);
                        let _ = ctl.send(Ctl::Ready { generation, out });
                    }
                    (_, Err(_)) => {
                        if let Some(error) = stranded.take() {
                            let _ = ctl.send(Ctl::Failed(error));
                        }
                    }
                }
            }
            () = until(ping_at) => {
                next_ping = Instant::now() + timeouts.ping;
                if let Some(o) = &original_out {
                    let _ = o.send_msg(&Msg::Ping).await;
                }
            }
            () = until(quiet_at) => {
                tracing::info!("the original link stopped answering");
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

async fn poll_ask(asking: &mut Option<BoxFut<'_, Perm>>) -> Perm {
    match asking {
        Some(ask) => ask.as_mut().await,
        None => std::future::pending().await,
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
    pub original_out: Outgoing,
    pub ready: mpsc::UnboundedSender<Handover>,
    pub reports: mpsc::UnboundedReceiver<Report>,
}

/// The receiver's control loop: picks plans, sets links up and hands them
/// to the file loop, which switches when the sender says so. Runs until
/// dropped.
pub(crate) async fn run_receiver(up: &Upgrade<'_>, start: Start) -> Infallible {
    let Start {
        original_out,
        ready,
        mut reports,
    } = start;
    let mut original_out = Some(original_out);
    // Dropped once no direct link can come, so a file loop waiting for one
    // after losing the original link gives up.
    let mut ready = Some(ready);
    let mut sender_asked = false;
    // Look for a plan: at the start, when the sender asks, and after an
    // attempt failed.
    let mut look = true;
    let mut tried: Vec<DirectPlan> = Vec::new();
    let mut attempt: Option<Attempt<'_>> = None;
    // The attempt under way takes a device off its network, and the
    // original link with it.
    let mut attempt_leaves = false;
    let mut mailbox: Option<Mailbox> = None;
    let mut direct_via: Option<Via> = None;
    let mut on_direct = false;
    let mut next_ping = Instant::now();
    tracing::debug!(own = ?up.own, peer = ?up.peer, "direct-link capabilities");
    // No plan before the permissions are settled: a prompt that is still
    // up would leave the other side holding a network nobody joins.
    let mut asking = up.ask_first();
    // The sender asks for its own and says what came of it.
    let mut sender_asking = up.peer.perm == Perm::Askable;

    loop {
        if look
            && attempt.is_none()
            && asking.is_none()
            && !sender_asking
            && let Some(out) = &original_out
        {
            look = false;
            if let Some(plan) = up.next_plan(&tried, sender_asked) {
                if tried.is_empty() {
                    up.emit(DirectStage::Planning, "Setting up a direct link");
                }
                tried.push(plan.clone());
                let (posts, inbox) = Mailbox::new(plan.generation);
                mailbox = Some(posts);
                let out = out.clone();
                let _ = out.send_msg(&Msg::DirectPlan(plan.clone())).await;
                let deadline = Instant::now() + up.budget(&plan);
                attempt_leaves = plan.leaves;
                attempt = Some(Box::pin(up.run(plan, out, inbox, deadline)));
            }
        }
        let ping_at = ping_due(on_direct, original_out.is_some(), next_ping);
        tokio::select! {
            biased;
            r = reports.recv() => match r {
                Some(Report::Msg(m)) => match *m {
                    Msg::DirectAsk if tried.is_empty() && !sender_asked => {
                        tracing::info!("the sender asked to speed the transfer up");
                        sender_asked = true;
                        look = true;
                    }
                    Msg::DirectPerm { perm } if sender_asking => {
                        tracing::info!(?perm, "the sender asked for the Wi-Fi Direct permission");
                        sender_asking = false;
                        up.set_perm(false, perm);
                        look = true;
                    }
                    m @ (Msg::DirectHostUp { .. }
                    | Msg::DirectJoined { .. }
                    | Msg::DirectFailed { .. }
                    | Msg::DirectAgreed { .. }) => {
                        if let Some(mailbox) = &mut mailbox {
                            mailbox.post(m);
                        }
                    }
                    _ => {}
                },
                Some(r @ (Report::Switched | Report::MovedOn)) => {
                    if matches!(r, Report::MovedOn) {
                        tracing::info!("the transfer carries on over the direct link alone");
                    } else {
                        tracing::info!("the transfer moved onto the direct link");
                    }
                    on_direct = true;
                    next_ping = Instant::now() + up.timeouts.ping;
                    if let Some(via) = &direct_via {
                        switched_events(up.events, via.clone());
                    }
                }
                Some(Report::SwitchedBack { generation, .. }) => {
                    tracing::info!(
                        generation,
                        "back on the original link: the direct link was slower"
                    );
                    on_direct = false;
                    up.network.close(Some(generation)).await;
                    back_events(up.events, &up.original_via, true);
                }
                Some(Report::FellBack(generation)) => {
                    tracing::info!(
                        generation,
                        "back on the original link: the direct link stopped working"
                    );
                    on_direct = false;
                    up.network.close(Some(generation)).await;
                    back_events(up.events, &up.original_via, false);
                }
                Some(Report::StandbyLost) => {
                    tracing::info!("the original link stopped answering");
                    original_out = None;
                    standby_lost_event(up.events);
                }
                Some(Report::OriginalLost) => {
                    tracing::info!(setting_up = attempt.is_some(), "the original link broke");
                    original_out = None;
                    // Unless someone left their network for the attempt
                    // under way, the sender is gone, and so is the attempt.
                    if !attempt_leaves && attempt.take().is_some() {
                        mailbox = None;
                        // Its network comes down now, not when the transfer
                        // has finished failing.
                        up.network.close(None).await;
                    }
                    if attempt.is_none() {
                        ready = None;
                    }
                }
                None => std::future::pending().await,
            },
            perm = poll_ask(&mut asking) => {
                asking = None;
                tracing::info!(?perm, "asked for the Wi-Fi Direct permission");
                up.set_perm(true, perm);
                look = true;
            }
            r = poll_attempt(&mut attempt) => {
                attempt = None;
                mailbox = None;
                match r {
                    (generation, Ok(est)) => {
                        let via = est.via();
                        tracing::info!(
                            generation,
                            left = est.left,
                            "the direct link is ready: {via}"
                        );
                        let link = Link::new(est.ch, via.clone());
                        let out = link.outgoing().clone();
                        out.agree(up.agreed);
                        direct_via = Some(via);
                        // Chosen before anything else goes out on it; the file
                        // loop still has the link long before the sender can
                        // move to it.
                        let _ = out.send_msg(&Msg::LinkChosen { generation }).await;
                        if let Some(ready) = &ready {
                            let _ = ready.send(Handover {
                                generation,
                                link,
                                moved: est.left,
                            });
                        }
                    }
                    (_, Err(_)) if original_out.is_some() => look = true,
                    (_, Err(_)) => ready = None,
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
    use crate::util::REASON_MAX;

    #[test]
    fn an_attempt_holds_a_few_short_messages_about_itself() {
        let failed = |generation, reason: String| Msg::DirectFailed {
            generation,
            stage: Stage::Link,
            reason,
        };
        let (mut posts, mut inbox) = Mailbox::new(2);
        posts.post(failed(1, "an earlier attempt".into()));
        posts.post(Msg::Ping);
        for _ in 0..100 {
            posts.post(Msg::DirectJoined {
                generation: 2,
                addrs: vec![IpAddr::from([10, 0, 0, 1]); 1000],
                port: 1,
                band: None,
                freq_mhz: None,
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
        assert!(
            posts.given_up("ZEPHDOWS").is_none(),
            "not about this attempt"
        );

        let (mut posts, mut inbox) = Mailbox::new(1);
        posts.post(failed(1, "x".repeat(1 << 20)));
        let Ok(Msg::DirectFailed { reason, .. }) = inbox.rx.try_recv() else {
            panic!("the failure was dropped")
        };
        assert!(reason.chars().count() <= REASON_MAX + 1);
        // Kept, cut down, for a plan that replaces the attempt.
        let kept = posts.given_up("ZEPHDOWS").expect("the failure is kept");
        assert!(kept.theirs);
        assert!(kept.reason.chars().count() <= "the other device: ".len() + REASON_MAX + 1);
    }

    #[test]
    fn not_now_and_no_answer_read_apart() {
        let failed = |stage, reason: &str| Msg::DirectFailed {
            generation: 3,
            stage,
            reason: reason.into(),
        };
        let reason = |m: Msg| gave_up(&m, 3, "ZEPHDOWS").map(|f| f.reason);
        assert_eq!(
            reason(failed(Stage::Policy, DECLINED)).as_deref(),
            Some("ZEPHDOWS chose Not now")
        );
        assert_eq!(
            reason(failed(Stage::Policy, UNANSWERED)).as_deref(),
            Some("no answer on ZEPHDOWS")
        );
        assert_eq!(
            reason(failed(Stage::Join, UNANSWERED)).as_deref(),
            Some("the other device: unanswered")
        );
        assert_eq!(reason(Msg::DirectAgreed { generation: 3 }), None);
        let other = Msg::DirectFailed {
            generation: 2,
            stage: Stage::Policy,
            reason: DECLINED.into(),
        };
        assert_eq!(reason(other), None);

        // What this side shows, and what it tells the other.
        let no = Failure::declined(Some(false));
        assert_eq!(
            (no.reason.as_str(), no.told),
            ("you chose Not now", Some(DECLINED))
        );
        let none = Failure::declined(None);
        assert_eq!(
            (none.reason.as_str(), none.told),
            ("nobody answered in time", Some(UNANSWERED))
        );
    }

    #[test]
    fn a_host_name_that_cant_be_one_is_dropped() {
        let (mut posts, mut inbox) = Mailbox::new(1);
        let creds = LinkCredentials {
            ssid: "DIRECT-ab12345678".into(),
            passphrase: super::super::Secret::new("p".repeat(24)),
            band: super::super::Band::Auto,
            freq_mhz: None,
            addrs: Vec::new(),
            port: 1,
            owner_name: Some("x".repeat(10_000)),
            owner_addr: Some("16:ac:60:57:35:87".into()),
        };
        posts.post(Msg::DirectHostUp {
            generation: 1,
            creds,
        });
        posts.post(Msg::DirectAgreed { generation: 1 });
        posts.post(Msg::DirectAgreed { generation: 2 });
        let Ok(Msg::DirectHostUp { creds, .. }) = inbox.rx.try_recv() else {
            panic!()
        };
        assert_eq!(creds.owner_name, None);
        assert_eq!(creds.owner_addr.as_deref(), Some("16:ac:60:57:35:87"));
        assert!(matches!(
            inbox.rx.try_recv(),
            Ok(Msg::DirectAgreed { generation: 1 })
        ));
        assert!(inbox.rx.try_recv().is_err());
    }
}
