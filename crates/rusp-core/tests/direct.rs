//! The direct-link upgrade engine, driven over loopback with faulty streams.
//!
//! The only trigger wired up in this stage is "Force direct connection", which
//! fires once at least 32 MiB remain, so every end-to-end test sends a file a
//! little over that. The original link is throttled so the much faster direct
//! link (loopback TCP) wins the race and migration lands well inside the file.
//! Nothing here needs Wi-Fi.

use std::fmt;
use std::path::PathBuf;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex, OnceLock};
use std::time::Duration;

use rusp_core::crypto::{Role, SecureChannel};
use rusp_core::direct::loopback::{
    Fault, FaultyStream, LoopbackConfig, LoopbackProvider, loopback_caps,
};
use rusp_core::direct::{
    Band, DirectCaps, DirectHandle, DirectPlan, HostKind, JoinKind, PeerTrust, Perm, PlanContext,
    Secret, Side, Stage, Timeouts, check_plan, consents, select_plan, wanted,
};
use rusp_core::events::{DirectStage, Event, EventSink, NoEvents};
use rusp_core::protocol::{KIND_DATA, KIND_MSG, Msg, Platform};
use rusp_core::{
    Code, Link, Options, ReceiveOptions, ReceiveSummary, SendRequest, Via, receive_session,
    send_session,
};
use tokio::io::{DuplexStream, ReadHalf, WriteHalf};
use tokio::time::sleep;

const MB: u64 = 1 << 20;
/// Just over the 32 MiB that "Force direct connection" needs.
const BIG: usize = 33 * MB as usize;
/// Throttle that lets migration land early but keeps the whole transfer quick.
const L0: u64 = 16 * MB;

type Channel<S> = SecureChannel<ReadHalf<S>, WriteHalf<S>>;

// ---------------------------------------------------------------------------
// Harness
// ---------------------------------------------------------------------------

fn fast_timeouts() -> Timeouts {
    Timeouts {
        host: Duration::from_secs(2),
        join: Duration::from_secs(2),
        link: Duration::from_secs(2),
        upgrade: Duration::from_secs(10),
        preamble: Duration::from_secs(1),
        stall: Duration::from_millis(700),
        resume: Duration::from_secs(2),
        // Well inside the stall window, so the standby is always busier
        // than a stalled direct link.
        ping: Duration::from_millis(250),
        standby: Duration::from_secs(5),
        speed_check: Duration::from_millis(500),
    }
}

/// Short per-step budgets so a doomed upgrade fails well before the transfer.
fn failure_timeouts() -> Timeouts {
    Timeouts {
        host: Duration::from_millis(400),
        join: Duration::from_millis(400),
        link: Duration::from_millis(400),
        upgrade: Duration::from_secs(5),
        ..fast_timeouts()
    }
}

/// A provider plus a handle on what it brought up, tore down and was told.
struct Provider {
    handle: DirectHandle,
    networks: Arc<AtomicUsize>,
    teardowns: Arc<AtomicUsize>,
    passphrases: Arc<Mutex<Vec<Secret>>>,
}

impl Provider {
    fn networks(&self) -> usize {
        self.networks.load(Ordering::SeqCst)
    }

    fn teardowns(&self) -> usize {
        self.teardowns.load(Ordering::SeqCst)
    }

    fn passphrases(&self) -> Vec<Secret> {
        self.passphrases.lock().unwrap().clone()
    }
}

fn provider(config: LoopbackConfig) -> Provider {
    let networks = Arc::clone(&config.networks);
    let teardowns = Arc::clone(&config.teardowns);
    let passphrases = Arc::clone(&config.passphrases);
    Provider {
        handle: DirectHandle::new(LoopbackProvider::new(config)),
        networks,
        teardowns,
        passphrases,
    }
}

/// A plain provider: either side can host and join, fast, with no faults.
fn config() -> LoopbackConfig {
    LoopbackConfig {
        host_delay: Duration::from_millis(10),
        join_delay: Duration::from_millis(10),
        ..LoopbackConfig::default()
    }
}

fn opts(provider: &Provider, timeouts: Timeouts) -> Options {
    Options {
        relay: None,
        lan: false,
        direct: Some(provider.handle.clone()),
        timeouts,
        ..Options::default()
    }
}

/// Deterministic pseudo-random bytes.
fn data(len: usize, seed: u8) -> Vec<u8> {
    let mut x = seed as u32 | 1;
    (0..len)
        .map(|_| {
            x ^= x << 13;
            x ^= x >> 17;
            x ^= x << 5;
            x as u8
        })
        .collect()
}

/// A sender's and a receiver's channel over an in-memory pipe, with the
/// sender's writes throttled to `l0_bps` bytes per second if given.
async fn channels(
    l0_bps: Option<u64>,
) -> (Channel<FaultyStream<DuplexStream>>, Channel<DuplexStream>) {
    let code = Code::parse("1234-alpha-bravo-charlie").unwrap();
    let (a, b) = tokio::io::duplex(1 << 20);
    let a = FaultyStream::new(
        a,
        Fault {
            throttle_bps: l0_bps,
            ..Fault::default()
        },
    );
    let c2 = code.clone();
    let r = tokio::spawn(async move { SecureChannel::handshake(b, &c2, Role::Receiver).await });
    let s = SecureChannel::handshake(a, &code, Role::Sender)
        .await
        .unwrap();
    (s, r.await.unwrap().unwrap())
}

/// An original link as [`channels`] makes it, between peers authenticated as
/// `trust` says.
async fn links(l0_bps: Option<u64>, trust: PeerTrust) -> (Link, Link) {
    let (s, r) = channels(l0_bps).await;
    (
        Link::new(s, Via::Lan("sender".into())).with_trust(trust),
        Link::new(r, Via::Lan("receiver".into())).with_trust(trust),
    )
}

#[derive(Default, Clone)]
struct Rec(Arc<Mutex<Vec<Event>>>);

impl EventSink for Rec {
    fn emit(&self, event: Event) {
        self.0.lock().unwrap().push(event);
    }
}

impl Rec {
    fn events(&self) -> Vec<Event> {
        self.0.lock().unwrap().clone()
    }

    fn saw(&self, stage: DirectStage) -> bool {
        self.events()
            .iter()
            .any(|e| matches!(e, Event::Direct { stage: s, .. } if *s == stage))
    }

    fn switched(&self) -> bool {
        self.saw(DirectStage::Switched)
    }

    fn switched_back(&self) -> bool {
        self.saw(DirectStage::SwitchedBack)
    }

    fn failed(&self) -> bool {
        self.saw(DirectStage::Failed)
    }

    fn progress(&self) -> Vec<u64> {
        self.events()
            .iter()
            .filter_map(|e| match e {
                Event::Progress { done, .. } => Some(*done),
                _ => None,
            })
            .collect()
    }
}

struct Outcome {
    sent: rusp_core::Result<()>,
    received: rusp_core::Result<ReceiveSummary>,
    dst: PathBuf,
    _dirs: (tempfile::TempDir, tempfile::TempDir),
}

impl Outcome {
    fn arrived_matches(&self, original: &[u8]) {
        assert!(self.sent.is_ok(), "send: {:?}", self.sent);
        assert!(self.received.is_ok(), "receive: {:?}", self.received);
        let got = std::fs::read(self.dst.join("blob.bin")).unwrap();
        assert_eq!(got.len(), original.len(), "length");
        assert!(got == original, "contents differ");
    }
}

/// A file to send, and where to receive it.
struct Files {
    req: SendRequest,
    ropts: ReceiveOptions,
    src: tempfile::TempDir,
    dst: tempfile::TempDir,
}

fn files(bytes: &[u8]) -> Files {
    let src = tempfile::tempdir().unwrap();
    let dst = tempfile::tempdir().unwrap();
    std::fs::write(src.path().join("blob.bin"), bytes).unwrap();
    let mut req = SendRequest::default();
    req.add_path(&src.path().join("blob.bin")).unwrap();
    let ropts = ReceiveOptions {
        out_dir: dst.path().into(),
        overwrite: false,
    };
    Files {
        req,
        ropts,
        src,
        dst,
    }
}

/// Send `bytes` from a throttled original link between peers authenticated
/// as `trust` says, with the given providers and timeouts on each side.
async fn run(
    l0_bps: Option<u64>,
    trust: PeerTrust,
    bytes: &[u8],
    send_opts: &Options,
    recv_opts: &Options,
    send_events: &dyn EventSink,
    recv_events: &dyn EventSink,
) -> Outcome {
    let Files {
        req,
        ropts,
        src,
        dst,
    } = files(bytes);
    let (ls, lr) = links(l0_bps, trust).await;
    let sending = send_session(ls, req, send_opts, send_events);
    let receiving = receive_session(lr, &ropts, recv_opts, recv_events, |_| async { true });
    let (sent, received) = tokio::join!(sending, receiving);
    Outcome {
        sent,
        received,
        dst: dst.path().to_path_buf(),
        _dirs: (src, dst),
    }
}

/// [`run`] for a session authenticated with a code.
async fn transfer(
    l0_bps: Option<u64>,
    bytes: &[u8],
    send_opts: &Options,
    recv_opts: &Options,
    send_events: &dyn EventSink,
    recv_events: &dyn EventSink,
) -> Outcome {
    run(
        l0_bps,
        PeerTrust::Code,
        bytes,
        send_opts,
        recv_opts,
        send_events,
        recv_events,
    )
    .await
}

// ---------------------------------------------------------------------------
// 1. Migrate mid-file
// ---------------------------------------------------------------------------

#[tokio::test(flavor = "multi_thread")]
async fn migrates_mid_file_and_keeps_the_bytes() {
    let bytes = data(BIG, 1);
    let s = provider(config());
    let r = provider(config());
    let send_events = Rec::default();
    let out = transfer(
        Some(L0),
        &bytes,
        &opts(&s, fast_timeouts()),
        &opts(&r, fast_timeouts()),
        &send_events,
        &NoEvents,
    )
    .await;
    out.arrived_matches(&bytes);
    assert!(
        send_events.switched(),
        "the transfer never moved to the direct link"
    );
    // Without a fallback, progress only ever goes forwards and reaches the end.
    let progress = send_events.progress();
    assert!(
        progress.windows(2).all(|w| w[1] >= w[0]),
        "progress went backwards: {progress:?}"
    );
    assert_eq!(progress.last().copied(), Some(bytes.len() as u64));
    // Both the host's and the joiner's networks came down once.
    assert_eq!(r.teardowns(), 1, "host teardown");
    assert_eq!(s.teardowns(), 1, "joiner teardown");
}

// ---------------------------------------------------------------------------
// 2. Kill the direct link after migrating
// ---------------------------------------------------------------------------

#[tokio::test(flavor = "multi_thread")]
async fn a_killed_direct_link_resumes_on_the_original() {
    let bytes = data(BIG, 2);
    // The receiver's direct link dies after half a megabyte, past the switch.
    let mut rc = config();
    rc.fault = Fault {
        kill_after: Some(512 * 1024),
        kill_error: true,
        ..Fault::default()
    };
    let s = provider(config());
    let r = provider(rc);
    let recv_events = Rec::default();
    let out = transfer(
        Some(L0),
        &bytes,
        &opts(&s, fast_timeouts()),
        &opts(&r, fast_timeouts()),
        &NoEvents,
        &recv_events,
    )
    .await;
    out.arrived_matches(&bytes);
    assert!(
        recv_events.switched_back(),
        "the transfer never fell back after the link died"
    );
}

// ---------------------------------------------------------------------------
// 3. Stall vs a slow receiver
// ---------------------------------------------------------------------------

#[tokio::test(flavor = "multi_thread")]
async fn a_stalled_direct_link_falls_back() {
    // The receiver's direct link goes quiet without ever closing, while the
    // original keeps carrying pings far more often than the stall window.
    let bytes = data(BIG, 3);
    let mut rc = config();
    rc.fault = Fault {
        stall_after: Some(512 * 1024),
        ..Fault::default()
    };
    let s = provider(config());
    let r = provider(rc);
    let recv_events = Rec::default();
    let out = tokio::time::timeout(
        Duration::from_secs(60),
        transfer(
            Some(L0),
            &bytes,
            &opts(&s, fast_timeouts()),
            &opts(&r, fast_timeouts()),
            &NoEvents,
            &recv_events,
        ),
    )
    .await
    .expect("the transfer hung on the stalled link");
    out.arrived_matches(&bytes);
    assert!(recv_events.switched_back(), "a stall should fall back");
}

#[tokio::test(flavor = "multi_thread")]
async fn a_steady_slow_direct_link_does_not_fall_back() {
    // Slow but steady: a frame every ~16 ms, far inside the 700 ms stall
    // window, so it never counts as stalled. (Time the receiver spends
    // between frames, such as on a slow disk, is covered in session.rs.) The
    // speed check is off so only the stall behaviour is under test.
    let bytes = data(BIG, 4);
    let timeouts = Timeouts {
        speed_check: Duration::from_secs(120),
        ..fast_timeouts()
    };
    let mut sc = config();
    sc.fault = Fault {
        throttle_bps: Some(8 * MB),
        ..Fault::default()
    };
    let s = provider(sc);
    let r = provider(config());
    let send_events = Rec::default();
    let recv_events = Rec::default();
    let out = transfer(
        Some(L0),
        &bytes,
        &opts(&s, timeouts.clone()),
        &opts(&r, timeouts),
        &send_events,
        &recv_events,
    )
    .await;
    out.arrived_matches(&bytes);
    assert!(
        send_events.switched(),
        "it should have moved to the direct link"
    );
    assert!(
        !recv_events.switched_back() && !send_events.switched_back(),
        "a steady slow link must not fall back"
    );
}

// ---------------------------------------------------------------------------
// 4. Failures at each stage keep the transfer on the original link
// ---------------------------------------------------------------------------

async fn fails_but_completes(make: impl Fn() -> LoopbackConfig) {
    let bytes = data(BIG, 5);
    let s = provider(make());
    let r = provider(make());
    let send_events = Rec::default();
    let out = transfer(
        Some(L0),
        &bytes,
        &opts(&s, failure_timeouts()),
        &opts(&r, failure_timeouts()),
        &send_events,
        &NoEvents,
    )
    .await;
    out.arrived_matches(&bytes);
    assert!(send_events.failed(), "a failure should be reported");
    assert!(!send_events.switched(), "it should never have moved off L0");
}

#[tokio::test(flavor = "multi_thread")]
async fn host_timeout_keeps_the_transfer_on_l0() {
    fails_but_completes(|| {
        let mut c = config();
        c.host_delay = Duration::from_secs(30); // past the host budget
        c
    })
    .await;
}

#[tokio::test(flavor = "multi_thread")]
async fn a_join_failure_keeps_the_transfer_on_l0() {
    fails_but_completes(|| {
        let mut c = config();
        c.join_fail = Some("no network to join".into());
        c
    })
    .await;
}

#[tokio::test(flavor = "multi_thread")]
async fn a_link_handshake_failure_keeps_the_transfer_on_l0() {
    // Every direct connection is cut the instant it opens, so the link
    // handshake never completes and the attempt times out.
    fails_but_completes(|| {
        let mut c = config();
        c.fault = Fault {
            kill_after: Some(0),
            kill_error: false,
            ..Fault::default()
        };
        c
    })
    .await;
}

// ---------------------------------------------------------------------------
// 6. A direct link slower than the original is dropped by the speed check
// ---------------------------------------------------------------------------

#[tokio::test(flavor = "multi_thread")]
async fn a_slower_direct_link_migrates_back() {
    let bytes = data(BIG, 6);
    // The direct link is throttled far below the original, a margin wide enough
    // that the speed check fires even on a heavily loaded CI where measured
    // rates sag. The long upgrade delays build well over the half-window of
    // history the check needs. The stall window sits above the slow link's
    // frame gap, so the check (at 600 ms) reacts first; were it ever to stall
    // instead, the fallback also lands the transfer back on the original link.
    let timeouts = Timeouts {
        speed_check: Duration::from_millis(600),
        stall: Duration::from_secs(4),
        ping: Duration::from_secs(5),
        standby: Duration::from_secs(8),
        // The move-back `Migrate{0}` travels on the slow link, so give the
        // link's flush-and-close window room to drain it before teardown.
        link: Duration::from_secs(6),
        ..fast_timeouts()
    };
    let mut sc = config();
    sc.host_delay = Duration::from_millis(400);
    sc.join_delay = Duration::from_millis(400);
    sc.fault = Fault {
        throttle_bps: Some(256 * 1024),
        ..Fault::default()
    };
    let mut rc = config();
    rc.host_delay = Duration::from_millis(400);
    rc.join_delay = Duration::from_millis(400);
    let s = provider(sc);
    let r = provider(rc);
    let send_events = Rec::default();
    let out = transfer(
        Some(8 * MB),
        &bytes,
        &opts(&s, timeouts.clone()),
        &opts(&r, timeouts),
        &send_events,
        &NoEvents,
    )
    .await;
    out.arrived_matches(&bytes);
    assert!(
        send_events.switched(),
        "it should have moved to the direct link"
    );
    assert!(
        send_events.switched_back(),
        "the slow direct link should have been left for the original"
    );
}

// ---------------------------------------------------------------------------
// 7. The transfer finishes before the link is ready
// ---------------------------------------------------------------------------

#[tokio::test(flavor = "multi_thread")]
async fn a_quick_transfer_tears_a_half_built_link_down() {
    // The host network comes up at once, but the joiner never does; the
    // un-throttled transfer finishes on L0 first, and the half-built network
    // is torn down.
    let bytes = data(BIG, 7);
    let mut rc = config();
    rc.host_delay = Duration::from_millis(20);
    let mut sc = config();
    sc.join_delay = Duration::from_secs(30);
    let s = provider(sc);
    let r = provider(rc);
    let send_events = Rec::default();
    let out = transfer(
        None,
        &bytes,
        &opts(&s, fast_timeouts()),
        &opts(&r, fast_timeouts()),
        &send_events,
        &NoEvents,
    )
    .await;
    out.arrived_matches(&bytes);
    assert!(!send_events.switched(), "it should not have switched");
    assert_eq!(
        r.teardowns(),
        1,
        "the half-built network must be torn down once"
    );
}

// ---------------------------------------------------------------------------
// 8. Teardown runs exactly once
// ---------------------------------------------------------------------------

#[tokio::test(flavor = "multi_thread")]
async fn success_tears_down_exactly_once() {
    let bytes = data(BIG, 8);
    let s = provider(config());
    let r = provider(config());
    let out = transfer(
        Some(L0),
        &bytes,
        &opts(&s, fast_timeouts()),
        &opts(&r, fast_timeouts()),
        &NoEvents,
        &NoEvents,
    )
    .await;
    out.arrived_matches(&bytes);
    assert_eq!(r.teardowns(), 1);
    assert_eq!(s.teardowns(), 1);
}

/// Run a transfer and drop both sides as soon as `point` holds for their
/// events, then check that every network brought up came down exactly once.
/// Returns how many networks the sender and the receiver brought up.
async fn cancel_at(
    sc: LoopbackConfig,
    rc: LoopbackConfig,
    timeouts: Timeouts,
    point: impl Fn(&Rec, &Rec) -> bool,
) -> (usize, usize) {
    let s = provider(sc);
    let r = provider(rc);
    let Files {
        req,
        ropts,
        src: _src,
        dst: _dst,
    } = files(&data(BIG, 9));
    let (ls, lr) = links(Some(L0), PeerTrust::Code).await;
    let (send_opts, recv_opts) = (opts(&s, timeouts.clone()), opts(&r, timeouts));
    let (se, re) = (Rec::default(), Rec::default());
    let both = async {
        let sending = send_session(ls, req, &send_opts, &se);
        let receiving = receive_session(lr, &ropts, &recv_opts, &re, |_| async { true });
        tokio::join!(sending, receiving)
    };
    let reached = async {
        while !point(&se, &re) {
            sleep(Duration::from_millis(5)).await;
        }
    };
    tokio::select! {
        _ = both => panic!("the transfer ended before the point to cancel at"),
        () = reached => {}
    }
    // Give the guards a moment to run after the futures are dropped.
    sleep(Duration::from_millis(100)).await;
    assert_eq!(s.teardowns(), s.networks(), "sender teardowns");
    assert_eq!(r.teardowns(), r.networks(), "receiver teardowns");
    (s.networks(), r.networks())
}

#[tokio::test(flavor = "multi_thread")]
async fn cancel_while_hosting() {
    let mut rc = config();
    rc.host_delay = Duration::from_secs(30);
    let up = cancel_at(config(), rc, fast_timeouts(), |_, r| {
        r.saw(DirectStage::Hosting)
    })
    .await;
    assert_eq!(up, (0, 0));
}

#[tokio::test(flavor = "multi_thread")]
async fn cancel_while_joining() {
    let mut sc = config();
    sc.join_delay = Duration::from_secs(30);
    let up = cancel_at(sc, config(), fast_timeouts(), |s, _| {
        s.saw(DirectStage::Joining)
    })
    .await;
    assert_eq!(up, (0, 1));
}

#[tokio::test(flavor = "multi_thread")]
async fn cancel_while_the_sender_hosts() {
    // A receiver that can't host leaves the network to the sender.
    let mut rc = config();
    rc.caps.host.clear();
    rc.join_delay = Duration::from_secs(30);
    let up = cancel_at(config(), rc, fast_timeouts(), |_, r| {
        r.saw(DirectStage::Joining)
    })
    .await;
    assert_eq!(up, (1, 0));
}

#[tokio::test(flavor = "multi_thread")]
async fn cancel_while_connecting() {
    // Both networks come up, but no connection over them ever answers.
    let quiet = || {
        let mut c = config();
        c.fault = Fault {
            stall_after: Some(0),
            ..Fault::default()
        };
        c
    };
    let timeouts = Timeouts {
        link: Duration::from_secs(30),
        upgrade: Duration::from_secs(60),
        ..fast_timeouts()
    };
    let up = cancel_at(quiet(), quiet(), timeouts, |s, r| {
        s.saw(DirectStage::Connecting) && r.saw(DirectStage::Connecting)
    })
    .await;
    assert_eq!(up, (1, 1));
}

#[tokio::test(flavor = "multi_thread")]
async fn cancel_on_the_direct_link() {
    // The direct link is slow enough that the transfer is still on it.
    let mut sc = config();
    sc.fault = Fault {
        throttle_bps: Some(4 * MB),
        ..Fault::default()
    };
    let timeouts = Timeouts {
        speed_check: Duration::from_secs(120),
        ..fast_timeouts()
    };
    let up = cancel_at(sc, config(), timeouts, |s, r| s.switched() && r.switched()).await;
    assert_eq!(up, (1, 1));
}

#[tokio::test(flavor = "multi_thread")]
async fn cancel_after_falling_back() {
    let mut rc = config();
    rc.fault = Fault {
        kill_after: Some(512 * 1024),
        kill_error: true,
        ..Fault::default()
    };
    let up = cancel_at(config(), rc, fast_timeouts(), |s, r| {
        s.switched_back() && r.switched_back()
    })
    .await;
    assert_eq!(up, (1, 1));
}

// ---------------------------------------------------------------------------
// 9. Plans over platform pairs, settings and trust
// ---------------------------------------------------------------------------

fn caps(platform: Platform, host: &[HostKind], join: &[JoinKind]) -> DirectCaps {
    DirectCaps {
        v: 1,
        force: false,
        allow_peer: true,
        host: host.to_vec(),
        join: join.to_vec(),
        sta_freq_mhz: None,
        perm: Perm::Granted,
        blocked: None,
        platform,
    }
}

fn ctx(trust: PeerTrust) -> PlanContext {
    PlanContext {
        trust,
        remaining: 64 * MB,
        sender_asked: false,
        receiver_asked: false,
    }
}

#[test]
fn select_plan_table() {
    let android = || {
        caps(
            Platform::Android,
            &[HostKind::WfdGroup],
            &[JoinKind::P2pJoin],
        )
    };
    let windows = || caps(Platform::Windows, &[HostKind::LegacyAp], &[]);
    let linux_none = || caps(Platform::Linux, &[], &[]);
    let forced = |mut c: DirectCaps| {
        c.force = true;
        c
    };

    // Android (sender) <-> Windows (receiver): only Windows can host and only
    // Android can join, so the single plan has Windows (the receiver) host.
    let plans = select_plan(&forced(android()), &windows(), &ctx(PeerTrust::Code));
    assert_eq!(plans.len(), 1);
    assert_eq!(plans[0].host, Side::Receiver);
    assert_eq!(plans[0].host_kind, HostKind::LegacyAp);

    // Windows (sender) <-> Android (receiver): the PC hosts again, so here
    // the sender does.
    let plans = select_plan(&forced(windows()), &android(), &ctx(PeerTrust::Code));
    assert_eq!(plans.len(), 1);
    assert_eq!(plans[0].host, Side::Sender);
    assert_eq!(plans[0].host_kind, HostKind::LegacyAp);

    // Two devices that can both host and join: primary plus the role swap.
    let plans = select_plan(&forced(android()), &android(), &ctx(PeerTrust::Code));
    assert_eq!(plans.len(), 2);
    assert_eq!(plans[0].host, Side::Receiver);
    assert_eq!(plans[1].host, Side::Sender);

    // Two PCs: neither joins without leaving its network, which this stage
    // never plans.
    assert!(select_plan(&forced(windows()), &windows(), &ctx(PeerTrust::Code)).is_empty());

    // No host on either side -> no plan.
    assert!(select_plan(&forced(linux_none()), &linux_none(), &ctx(PeerTrust::Code)).is_empty());

    // The sender forces (a trigger); the receiver only "lets the other device".
    // An unknown peer -> the receiver won't consent -> no plan.
    let forcing = forced(android());
    let allowing = android(); // force off, allow_peer on
    assert!(
        select_plan(&forcing, &allowing, &ctx(PeerTrust::Unknown)).is_empty(),
        "an unknown peer may not get a link through allow_peer alone"
    );
    // A code or remembered peer -> the receiver consents -> a plan.
    assert!(!select_plan(&forcing, &allowing, &ctx(PeerTrust::Code)).is_empty());
    assert!(!select_plan(&forcing, &allowing, &ctx(PeerTrust::Remembered)).is_empty());
    // With its own Force on, the receiver takes part even with an unknown peer.
    assert!(!select_plan(&forcing, &forced(android()), &ctx(PeerTrust::Unknown)).is_empty());
    // "Let the other device" turned off: no plan, whoever the peer is.
    let mut closed = android();
    closed.allow_peer = false;
    assert!(select_plan(&forcing, &closed, &ctx(PeerTrust::Remembered)).is_empty());

    // A device that is blocked or was refused the permission takes no part;
    // one that can still be asked does.
    let mut blocked = android();
    blocked.blocked = Some("Wi-Fi is off".into());
    assert!(select_plan(&forcing, &blocked, &ctx(PeerTrust::Code)).is_empty());
    let mut denied = android();
    denied.perm = Perm::Denied;
    assert!(select_plan(&forcing, &denied, &ctx(PeerTrust::Code)).is_empty());
    let mut askable = android();
    askable.perm = Perm::Askable;
    assert!(!select_plan(&forcing, &askable, &ctx(PeerTrust::Code)).is_empty());

    // Force with less than 32 MiB left and nobody asking -> no plan.
    let mut small = ctx(PeerTrust::Code);
    small.remaining = MB;
    assert!(select_plan(&forcing, &android(), &small).is_empty());
    // A Speed up tap gets one even with little left.
    let mut asked = small;
    asked.sender_asked = true;
    assert!(!select_plan(&forcing, &android(), &asked).is_empty());
}

#[test]
fn consent_and_plan_checks() {
    let base = caps(
        Platform::Android,
        &[HostKind::WfdGroup],
        &[JoinKind::P2pJoin],
    );

    // allow_peer only counts for a trusted peer.
    assert!(consents(&base, false, PeerTrust::Code));
    assert!(consents(&base, false, PeerTrust::Remembered));
    assert!(!consents(&base, false, PeerTrust::Unknown));
    // A Speed up tap or Force is enough even for an unknown peer.
    assert!(consents(&base, true, PeerTrust::Unknown));
    let mut forced = base.clone();
    forced.force = true;
    assert!(consents(&forced, false, PeerTrust::Unknown));

    // A plan this device can carry out and consents to passes.
    let plan = DirectPlan {
        generation: 1,
        host: Side::Receiver,
        host_kind: HostKind::WfdGroup,
        join_kind: JoinKind::P2pJoin,
        band: Band::Auto,
        freq_mhz: None,
    };
    assert!(check_plan(&plan, Side::Receiver, &base, false, PeerTrust::Code).is_ok());
    // The same plan from an untrusted peer with only allow_peer -> policy error.
    assert!(check_plan(&plan, Side::Receiver, &base, false, PeerTrust::Unknown).is_err());
    // A plan that asks this device to host a kind it can't -> error.
    let mut cant = plan.clone();
    cant.host_kind = HostKind::LegacyAp;
    assert!(check_plan(&cant, Side::Receiver, &base, false, PeerTrust::Code).is_err());

    // wanted() needs a trigger: neither side forces, nobody asked.
    assert!(!wanted(&base, &base, &ctx(PeerTrust::Code)));
    let mut forced = base.clone();
    forced.force = true;
    assert!(wanted(&forced, &base, &ctx(PeerTrust::Code)));
}

#[tokio::test(flavor = "multi_thread")]
async fn an_unknown_peer_needs_my_own_force() {
    // The sender forces a direct link, but the receiver only lets trusted
    // devices set one up, and this peer was never remembered.
    let bytes = data(BIG, 12);
    let s = provider(config());
    let mut rc = config();
    rc.caps.force = false;
    let r = provider(rc);
    let (send_events, recv_events) = (Rec::default(), Rec::default());
    let out = run(
        None,
        PeerTrust::Unknown,
        &bytes,
        &opts(&s, fast_timeouts()),
        &opts(&r, fast_timeouts()),
        &send_events,
        &recv_events,
    )
    .await;
    out.arrived_matches(&bytes);
    assert!(
        send_events
            .events()
            .iter()
            .all(|e| !matches!(e, Event::Direct { .. }))
    );
    assert!(
        recv_events
            .events()
            .iter()
            .all(|e| !matches!(e, Event::Direct { .. }))
    );
    assert_eq!((s.networks(), r.networks()), (0, 0));
}

#[tokio::test(flavor = "multi_thread")]
async fn a_plan_against_my_settings_is_refused_and_the_transfer_goes_on() {
    // The sender only lets trusted devices set a link up, and this peer is
    // unknown; its receiver sends a plan anyway.
    let bytes = data(MB as usize, 13);
    let mut sc = config();
    sc.caps.force = false;
    let s = provider(sc);
    let send_opts = opts(&s, fast_timeouts());
    let send_events = Rec::default();
    let Files { req, src: _src, .. } = files(&bytes);
    let (sender, mut raw) = channels(None).await;

    let sending = send_session(
        Link::new(sender, Via::Lan("sender".into())),
        req,
        &send_opts,
        &send_events,
    );
    let coordinator = async {
        let mut refused = None;
        let mut seen = 0;
        loop {
            let (kind, payload) = raw.recv_frame().await.unwrap();
            if kind == KIND_DATA {
                seen += payload.len();
                continue;
            }
            match Msg::decode(payload).unwrap() {
                Msg::Offer(offer) => {
                    assert!(offer.features.iter().any(|f| f == "direct"));
                    let accept = Msg::Accept {
                        resume: vec![None],
                        features: offer.features,
                        direct: Some(loopback_caps()),
                    };
                    let plan = Msg::DirectPlan(DirectPlan {
                        generation: 1,
                        host: Side::Receiver,
                        host_kind: HostKind::LegacyAp,
                        join_kind: JoinKind::P2pJoin,
                        band: Band::Auto,
                        freq_mhz: None,
                    });
                    raw.send_msg(&accept).await.unwrap();
                    raw.send_msg(&plan).await.unwrap();
                    raw.flush().await.unwrap();
                }
                Msg::DirectFailed {
                    generation, stage, ..
                } => refused = Some((generation, stage)),
                Msg::Done => {
                    raw.send_msg(&Msg::Finished).await.unwrap();
                    raw.flush().await.unwrap();
                    break;
                }
                _ => {}
            }
        }
        (refused, seen)
    };
    let (sent, (refused, seen)) = tokio::join!(sending, coordinator);
    sent.unwrap();
    assert_eq!(refused, Some((1, Stage::Policy)));
    assert_eq!(seen, bytes.len());
    assert!(send_events.failed(), "the refusal should be reported");
    assert_eq!(s.networks(), 0);
}

// ---------------------------------------------------------------------------
// 10. The passphrase never shows up
// ---------------------------------------------------------------------------

/// Everything logged, as text.
#[derive(Default, Clone)]
struct Log(Arc<Mutex<String>>);

impl Log {
    /// The log of every test here from the first call on.
    fn get() -> &'static Log {
        static LOG: OnceLock<Log> = OnceLock::new();
        LOG.get_or_init(|| {
            let log = Log::default();
            tracing::subscriber::set_global_default(log.clone()).unwrap();
            log
        })
    }

    fn text(&self) -> String {
        self.0.lock().unwrap().clone()
    }
}

struct Fields<'a>(&'a mut String);

impl tracing::field::Visit for Fields<'_> {
    fn record_debug(&mut self, field: &tracing::field::Field, value: &dyn fmt::Debug) {
        use std::fmt::Write;
        let _ = writeln!(self.0, "{field}={value:?}");
    }
}

impl tracing::Subscriber for Log {
    fn enabled(&self, _: &tracing::Metadata<'_>) -> bool {
        true
    }

    fn new_span(&self, span: &tracing::span::Attributes<'_>) -> tracing::span::Id {
        span.record(&mut Fields(&mut self.0.lock().unwrap()));
        tracing::span::Id::from_u64(1)
    }

    fn record(&self, _: &tracing::span::Id, values: &tracing::span::Record<'_>) {
        values.record(&mut Fields(&mut self.0.lock().unwrap()));
    }

    fn record_follows_from(&self, _: &tracing::span::Id, _: &tracing::span::Id) {}

    fn event(&self, event: &tracing::Event<'_>) {
        event.record(&mut Fields(&mut self.0.lock().unwrap()));
    }

    fn enter(&self, _: &tracing::span::Id) {}

    fn exit(&self, _: &tracing::span::Id) {}
}

#[tokio::test(flavor = "multi_thread")]
async fn no_output_leaks_the_passphrase() {
    let log = Log::get();
    let bytes = data(BIG, 10);
    let mut shown = Vec::new();
    let mut passphrases = Vec::new();
    // A full upgrade, then one whose joiner fails after it got the credentials.
    for join_fail in [None, Some("no network to join".to_string())] {
        let joins = join_fail.is_none();
        let s = provider(LoopbackConfig {
            join_fail,
            ..config()
        });
        let r = provider(config());
        let (send_events, recv_events) = (Rec::default(), Rec::default());
        let out = transfer(
            Some(L0),
            &bytes,
            &opts(&s, fast_timeouts()),
            &opts(&r, fast_timeouts()),
            &send_events,
            &recv_events,
        )
        .await;
        out.arrived_matches(&bytes);
        assert_eq!(send_events.switched(), joins);
        for event in send_events.events().iter().chain(&recv_events.events()) {
            shown.push(format!("{event:?}"));
        }
        shown.push(format!("{:?} {:?}", out.sent, out.received));
        passphrases.extend(s.passphrases());
        passphrases.extend(r.passphrases());
    }
    let logged = log.text();
    assert!(logged.contains("no network to join"), "nothing was logged");
    shown.push(logged);
    // Both runs handed a passphrase to the host and to the joiner.
    assert_eq!(passphrases.len(), 4);
    for pass in &passphrases {
        assert_eq!(pass.expose().len(), 24);
        for text in &shown {
            assert!(
                !text.contains(pass.expose()),
                "a passphrase shows up in: {text}"
            );
        }
    }

    // A set of credentials never prints its passphrase, in any message.
    let creds = rusp_core::direct::LinkCredentials {
        ssid: "DIRECT-ab12345678".into(),
        passphrase: Secret::new("TopSecretPass0123456789x".into()),
        band: Band::FiveGhz,
        freq_mhz: Some(5180),
        addrs: vec!["127.0.0.1".parse().unwrap()],
        port: 40_000,
    };
    let msg = Msg::DirectHostUp {
        generation: 1,
        creds,
    };
    let shown = format!("{msg:?} {msg:#?}");
    assert!(!shown.contains("TopSecretPass0123456789x"), "{shown}");
    assert!(shown.contains("<redacted>"));
}

// ---------------------------------------------------------------------------
// 11. A v1 peer never sees a direct or migrate message
// ---------------------------------------------------------------------------

#[tokio::test(flavor = "multi_thread")]
async fn a_v1_peer_gets_no_direct_or_migrate_messages() {
    const V1_TYPES: [&str; 8] = [
        "offer",
        "accept",
        "decline",
        "file_start",
        "file_end",
        "done",
        "finished",
        "error",
    ];

    let bytes = data(BIG, 11);
    let Files { req, src: _src, .. } = files(&bytes);

    // The sender has a provider and would use a direct link, but the peer
    // speaks v0.1: it advertises no features.
    let s = provider(config());
    let send_opts = opts(&s, fast_timeouts());
    let (sender_ch, mut raw) = channels(None).await;

    let sending = send_session(
        Link::new(sender_ch, Via::Lan("sender".into())).with_trust(PeerTrust::Code),
        req,
        &send_opts,
        &NoEvents,
    );
    let old_receiver = async {
        let mut types = Vec::new();
        let mut bytes_seen = 0usize;
        loop {
            let (kind, payload) = raw.recv_frame().await.unwrap();
            if kind == KIND_DATA {
                bytes_seen += payload.len();
                continue;
            }
            assert_eq!(kind, KIND_MSG);
            let value: serde_json::Value = serde_json::from_slice(payload).unwrap();
            let ty = value["type"].as_str().unwrap().to_string();
            assert!(V1_TYPES.contains(&ty.as_str()), "v0.1 can't read {value}");
            match ty.as_str() {
                "offer" => {
                    raw.send_frame(KIND_MSG, br#"{"type":"accept","resume":[null]}"#)
                        .await
                        .unwrap();
                    raw.flush().await.unwrap();
                }
                "done" => {
                    raw.send_frame(KIND_MSG, br#"{"type":"finished"}"#)
                        .await
                        .unwrap();
                    raw.flush().await.unwrap();
                    types.push(ty);
                    break;
                }
                _ => {}
            }
            types.push(ty);
        }
        (types, bytes_seen)
    };
    let (sent, (types, bytes_seen)) = tokio::join!(sending, old_receiver);
    sent.unwrap();
    assert_eq!(bytes_seen, bytes.len());
    assert_eq!(types, ["offer", "file_start", "file_end", "done"]);
    // A v1 peer never joins, so the sender brought up no direct network.
    assert_eq!(s.networks(), 0);
}

#[tokio::test(flavor = "multi_thread")]
async fn a_v1_sender_gets_a_v1_accept_from_a_capable_receiver() {
    // The receiver could set up a direct link, but tells an old sender
    // nothing about it.
    let r = provider(config());
    let recv_opts = opts(&r, fast_timeouts());
    let dst = tempfile::tempdir().unwrap();
    let ropts = ReceiveOptions {
        out_dir: dst.path().into(),
        overwrite: false,
    };
    let data = b"from the old days".to_vec();
    let (mut raw, receiver_ch) = channels(None).await;
    let receiving = receive_session(
        Link::new(receiver_ch, Via::Lan("receiver".into())).with_trust(PeerTrust::Code),
        &ropts,
        &recv_opts,
        &NoEvents,
        |_| async { true },
    );
    let old_sender = async {
        let offer = format!(
            r#"{{"type":"offer","version":1,"files":[{{"path":"old.txt","size":{}}}],"dirs":[],"text":null}}"#,
            data.len()
        );
        raw.send_frame(KIND_MSG, offer.as_bytes()).await.unwrap();
        raw.flush().await.unwrap();
        let (kind, accept) = raw.recv_frame().await.unwrap();
        assert_eq!(kind, KIND_MSG);
        assert_eq!(accept, br#"{"type":"accept","resume":[null]}"#);
        raw.send_frame(KIND_MSG, br#"{"type":"file_start","index":0,"offset":0}"#)
            .await
            .unwrap();
        raw.send_frame(KIND_DATA, &data).await.unwrap();
        let end = format!(
            r#"{{"type":"file_end","index":0,"hash":"{}"}}"#,
            blake3::hash(&data).to_hex()
        );
        raw.send_frame(KIND_MSG, end.as_bytes()).await.unwrap();
        raw.send_frame(KIND_MSG, br#"{"type":"done"}"#)
            .await
            .unwrap();
        raw.flush().await.unwrap();
        let (_, finished) = raw.recv_frame().await.unwrap();
        assert_eq!(finished, br#"{"type":"finished"}"#);
    };
    let (received, ()) = tokio::join!(receiving, old_sender);
    received.unwrap();
    assert_eq!(std::fs::read(dst.path().join("old.txt")).unwrap(), data);
    assert_eq!(r.networks(), 0);
}
