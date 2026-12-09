//! The direct-link upgrade engine, driven over loopback with faulty streams.
//!
//! "Direct connection" sets a link up once at least 32 MiB remain, so every
//! end-to-end test sends a file a little over that. The original link is
//! throttled so the much faster direct link (loopback TCP) wins the race and
//! migration lands well inside the file. Where the plans themselves are
//! under test, the file itself trickles in and stops short until a link is
//! being connected, so however slow the machine, a second plan finds the
//! same bytes to go and the plans' messages find no file data queued ahead
//! of them. Nothing here needs Wi-Fi.

use std::fmt;
use std::io::{PipeReader, PipeWriter, Write};
use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::{Arc, Condvar, Mutex, OnceLock};
use std::time::{Duration, Instant};

use rusp_core::crypto::{Role, SecureChannel};
use rusp_core::direct::loopback::{
    Fault, FaultyStream, LoopbackConfig, LoopbackProvider, loopback_caps,
};
use rusp_core::direct::{
    Band, DirectCaps, DirectHandle, DirectPlan, FORCE_MIN_REMAINING, HostKind, JoinKind,
    LEAVE_MIN_REMAINING, LinkCredentials, MAX_ATTEMPTS, PeerTrust, Perm, PlanContext, Secret, Side,
    Stage, Timeouts, check_plan, consents, next_plan, select_plan, wanted,
};
use rusp_core::events::{DirectStage, Event, EventSink, NoEvents};
use rusp_core::protocol::{KIND_DATA, KIND_MSG, Msg, Platform};
use rusp_core::{
    Code, Error, Link, Options, ReceiveOptions, ReceiveSummary, Route, RouteKind, SendRequest,
    Source, Via, receive_session, send_session,
};
use tokio::io::{DuplexStream, ReadHalf, WriteHalf};
use tokio::time::sleep;

const MB: u64 = 1 << 20;
/// Just over the 32 MiB that "Force direct connection" needs.
const BIG: usize = 33 * MB as usize;
/// What a held file lets through before a direct link is being connected:
/// little enough that a second plan still finds 32 MiB of [`BIG`] to go.
const HELD_AFTER: usize = 512 << 10;
/// How fast a held file trickles until the transfer is on a direct link:
/// so slowly that the speed check never finds the direct link slower.
const TRICKLE: usize = 8 << 10;
const TRICKLE_EVERY: Duration = Duration::from_millis(50);
/// How long a held file waits to be let through before it ends early, so
/// an upgrade that never gets there fails its test rather than hanging it.
const HOLD_LIMIT: Duration = Duration::from_secs(60);
/// Throttle that lets migration land early but keeps the whole transfer quick.
const L0: u64 = 16 * MB;

type Channel<S> = SecureChannel<ReadHalf<S>, WriteHalf<S>>;

// ---------------------------------------------------------------------------
// Harness
// ---------------------------------------------------------------------------

/// A place among the end-to-end transfers running at once. Their timing
/// assumes an unoptimised cipher with a few cores to itself; more at once
/// starve each other and throw it off.
async fn turn() -> tokio::sync::SemaphorePermit<'static> {
    static TURNS: OnceLock<tokio::sync::Semaphore> = OnceLock::new();
    let turns = TURNS.get_or_init(|| tokio::sync::Semaphore::new(4));
    turns.acquire().await.expect("never closed")
}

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
        consent: Duration::from_secs(5),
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
    plans: Arc<Mutex<Vec<DirectPlan>>>,
    joins: Arc<Mutex<Vec<LinkCredentials>>>,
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

    /// The kinds of network this side was asked to host or join, in order.
    fn ways(&self) -> Vec<(HostKind, JoinKind)> {
        let plans = self.plans.lock().unwrap();
        plans.iter().map(|p| (p.host_kind, p.join_kind)).collect()
    }

    /// Where this side was told to look for each network it joined.
    fn hints(&self) -> Vec<(Band, Option<u32>)> {
        let joins = self.joins.lock().unwrap();
        joins.iter().map(|c| (c.band, c.freq_mhz)).collect()
    }
}

fn provider(config: LoopbackConfig) -> Provider {
    let networks = Arc::clone(&config.networks);
    let teardowns = Arc::clone(&config.teardowns);
    let passphrases = Arc::clone(&config.passphrases);
    let plans = Arc::clone(&config.plans);
    let joins = Arc::clone(&config.joins);
    Provider {
        handle: DirectHandle::new(LoopbackProvider::new(config)),
        networks,
        teardowns,
        passphrases,
        plans,
        joins,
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

    /// Why setting a direct link up failed, each time it did.
    fn reasons(&self) -> Vec<String> {
        self.events()
            .iter()
            .filter_map(|e| match e {
                Event::Direct {
                    stage: DirectStage::Failed,
                    reason,
                    ..
                } => reason.clone(),
                _ => None,
            })
            .collect()
    }

    /// How many times this side's user was asked about leaving the Wi-Fi.
    fn asked(&self) -> usize {
        self.events()
            .iter()
            .filter(|e| matches!(e, Event::DirectConsent { .. }))
            .count()
    }

    /// The band of each direct link the transfer moved to.
    fn bands(&self) -> Vec<String> {
        self.events()
            .iter()
            .filter_map(|e| match e {
                Event::LinkChanged {
                    via: Via::Direct { band, .. },
                } => Some(band.clone()),
                _ => None,
            })
            .collect()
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

/// How a held file lets its bytes through.
#[derive(Debug, Default, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
enum Flow {
    /// [`TRICKLE`] bytes every [`TRICKLE_EVERY`], up to [`HELD_AFTER`].
    #[default]
    Held,
    /// The same trickle, with no stop.
    Trickle,
    /// The rest at once.
    Open,
}

/// Lets a held file's bytes through as the upgrade goes, rather than as
/// fast as the machine goes.
#[derive(Default)]
struct Valve {
    flow: Mutex<Flow>,
    turned: Condvar,
}

impl Valve {
    /// Let more through. The flow never goes back.
    fn turn(&self, to: Flow) {
        let mut flow = self.flow.lock().unwrap();
        if to > *flow {
            *flow = to;
            self.turned.notify_all();
        }
    }

    /// The flow once it is past `from`, or once `wait` is over.
    fn past(&self, from: Flow, wait: Duration) -> Flow {
        let flow = self.flow.lock().unwrap();
        *self
            .turned
            .wait_timeout_while(flow, wait, |f| *f <= from)
            .unwrap()
            .0
    }
}

/// Write `bytes` into `pipe` as `valve` lets them through, or stop early
/// once [`HOLD_LIMIT`] is over.
fn feed(mut pipe: PipeWriter, bytes: &[u8], valve: &Valve) {
    let give_up = Instant::now() + HOLD_LIMIT;
    let (mut sent, mut flow) = (0, Flow::Held);
    while sent < bytes.len() && Instant::now() < give_up {
        let n = match flow {
            Flow::Held => TRICKLE.min(HELD_AFTER.saturating_sub(sent)),
            Flow::Trickle => TRICKLE,
            Flow::Open => bytes.len(),
        };
        let end = (sent + n).min(bytes.len());
        if pipe.write_all(&bytes[sent..end]).is_err() {
            return; // The sender closed the file.
        }
        sent = end;
        let wait = if flow == Flow::Held && sent >= HELD_AFTER {
            give_up.saturating_duration_since(Instant::now())
        } else {
            TRICKLE_EVERY
        };
        flow = valve.past(flow, wait);
    }
}

/// The reading end of a pipe as a file, as some Android providers hand out.
#[cfg(unix)]
fn pipe_file(pipe: PipeReader) -> std::fs::File {
    std::os::fd::OwnedFd::from(pipe).into()
}

#[cfg(windows)]
fn pipe_file(pipe: PipeReader) -> std::fs::File {
    std::os::windows::io::OwnedHandle::from(pipe).into()
}

/// [`files`], but the sender reads the file from a pipe that lets the bytes
/// through as `valve` says. Opened again, to go back to an earlier point,
/// it is the plain file: by then the transfer was on a direct link, which
/// opened the valve.
fn held_files(bytes: &[u8], valve: &Arc<Valve>) -> Files {
    let mut files = files(bytes);
    let path = files.src.path().join("blob.bin");
    let size = bytes.len() as u64;
    let bytes = Arc::new(bytes.to_vec());
    let valve = Arc::clone(valve);
    let piped = AtomicBool::new(false);
    let source = Source::opener(move || {
        if piped.swap(true, Ordering::SeqCst) {
            return std::fs::File::open(&path);
        }
        let (reader, writer) = std::io::pipe()?;
        let (bytes, valve) = (Arc::clone(&bytes), Arc::clone(&valve));
        std::thread::spawn(move || feed(writer, &bytes, &valve));
        Ok(pipe_file(reader))
    });
    files.req = SendRequest::default();
    files.req.add_file("blob.bin", size, source).unwrap();
    files
}

/// Passes events on, and turns a held file's valve as the upgrade goes: the
/// trickle goes on past its stop once a direct link is being connected, so
/// the sender can move the transfer onto it, and the rest flows once it
/// did, or once the coordinator's `attempts` attempts all failed.
struct Steer<'a> {
    events: &'a dyn EventSink,
    valve: Arc<Valve>,
    /// `None` for the side that doesn't coordinate.
    attempts: Option<usize>,
    failed: AtomicUsize,
}

impl Steer<'_> {
    fn new<'a>(
        events: &'a dyn EventSink,
        valve: &Arc<Valve>,
        attempts: Option<usize>,
    ) -> Steer<'a> {
        Steer {
            events,
            valve: Arc::clone(valve),
            attempts,
            failed: AtomicUsize::new(0),
        }
    }
}

impl EventSink for Steer<'_> {
    fn emit(&self, event: Event) {
        if let Event::Direct { stage, .. } = &event {
            match stage {
                DirectStage::Connecting => self.valve.turn(Flow::Trickle),
                DirectStage::Switched => self.valve.turn(Flow::Open),
                DirectStage::Failed => {
                    let failed = self.failed.fetch_add(1, Ordering::SeqCst) + 1;
                    if self.attempts.is_some_and(|a| failed >= a) {
                        self.valve.turn(Flow::Open);
                    }
                }
                _ => {}
            }
        }
        self.events.emit(event);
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
    let (ls, lr) = links(l0_bps, trust).await;
    run_over(
        (ls, lr),
        files(bytes),
        send_opts,
        recv_opts,
        send_events,
        recv_events,
    )
    .await
}

/// Send `files` over the original links given.
async fn run_over(
    (ls, lr): (Link, Link),
    files: Files,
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
    } = files;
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
    let _turn = turn().await;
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
    let _turn = turn().await;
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
    let _turn = turn().await;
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
    let _turn = turn().await;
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
    let _turn = turn().await;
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
    let _turn = turn().await;
    let bytes = data(BIG, 6);
    // The speed check compares what the sender handed each link, so the
    // direct link looks faster than its throttle by its first second's
    // allowance and by what the socket buffers take in. Over a 2 s check at
    // 64 KiB/s that comes to well under 200 KB/s, while the original link
    // runs at 4 MB/s or, on a machine too slow for that, still above 1 MB/s:
    // markedly slower whatever the machine. At 4 MB/s the file takes over
    // 8 s on the original link, so the upgrade has that long to get there.
    // The upgrade delays give the 1 s of history the check needs first.
    let timeouts = Timeouts {
        speed_check: Duration::from_secs(2),
        // A 128 KiB frame takes 2 s on the slow link: no stall, so the
        // speed check is what moves the transfer back.
        stall: Duration::from_secs(8),
        ping: Duration::from_secs(5),
        standby: Duration::from_secs(10),
        // The move-back `Migrate{0}` queues behind what the slow link still
        // holds, so give the link's flush-and-close window room to drain it
        // before teardown.
        link: Duration::from_secs(10),
        ..fast_timeouts()
    };
    let mut sc = config();
    sc.host_delay = Duration::from_millis(600);
    sc.join_delay = Duration::from_millis(600);
    sc.fault = Fault {
        throttle_bps: Some(64 * 1024),
        ..Fault::default()
    };
    let mut rc = config();
    rc.host_delay = Duration::from_millis(600);
    rc.join_delay = Duration::from_millis(600);
    let s = provider(sc);
    let r = provider(rc);
    let send_events = Rec::default();
    let out = transfer(
        Some(4 * MB),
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
    let _turn = turn().await;
    // The host network comes up at once, but the joiner never does; the
    // un-throttled transfer finishes on L0 first, and the half-built network
    // is torn down.
    let bytes = data(BIG, 7);
    // Nothing gives up on the attempt before the transfer ends, however slow
    // the machine. Were the join to time out while 32 MiB were still to go,
    // the next plan, with the roles swapped, could rightly move the transfer.
    let never = Duration::from_secs(300);
    let timeouts = Timeouts {
        host: never,
        join: never,
        upgrade: never,
        ..fast_timeouts()
    };
    let mut rc = config();
    rc.host_delay = Duration::from_millis(20);
    let mut sc = config();
    sc.join_delay = never;
    let s = provider(sc);
    let r = provider(rc);
    let send_events = Rec::default();
    let out = transfer(
        None,
        &bytes,
        &opts(&s, timeouts.clone()),
        &opts(&r, timeouts),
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
    let _turn = turn().await;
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
    let _turn = turn().await;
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
        force: false,
        host: host.to_vec(),
        join: join.to_vec(),
        perm: Perm::Granted,
        ..DirectCaps::new(platform)
    }
}

/// A phone with "Direct connection" on: it hosts groups, fast-joins other
/// phones' and pairs with PCs.
fn phone() -> DirectCaps {
    DirectCaps {
        force: true,
        ..caps(
            Platform::Android,
            &[HostKind::WfdGroup],
            &[JoinKind::P2pJoin, JoinKind::P2pPair],
        )
    }
}

/// A PC with "Direct connection" on, on Wi-Fi in `band` or wired: it hosts a
/// group phones pair with, and can leave its Wi-Fi to join a phone's group.
fn pc(band: Option<Band>, wired: bool) -> DirectCaps {
    DirectCaps {
        force: true,
        sta_band: band,
        wired,
        can_leave: true,
        ..caps(
            Platform::Windows,
            &[HostKind::WinGroup],
            &[JoinKind::Station],
        )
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
    let android = || DirectCaps {
        force: false,
        ..phone()
    };
    let windows = || DirectCaps {
        force: false,
        ..pc(Some(Band::FiveGhz), false)
    };
    let linux_none = || caps(Platform::Linux, &[], &[]);
    let forced = |mut c: DirectCaps| {
        c.force = true;
        c
    };

    // Android (sender) <-> Windows (receiver), well under what the PC leaves
    // its Wi-Fi for: the PC (the receiver) hosts and the phone pairs.
    let plans = select_plan(&forced(android()), &windows(), &ctx(PeerTrust::Code));
    assert_eq!(plans.len(), 1);
    assert_eq!(plans[0].host, Side::Receiver);
    assert_eq!(
        (plans[0].host_kind, plans[0].join_kind),
        (HostKind::WinGroup, JoinKind::P2pPair)
    );
    assert!(!plans[0].leaves);

    // Windows (sender) <-> Android (receiver): the PC hosts again, so here
    // the sender does.
    let plans = select_plan(&forced(windows()), &android(), &ctx(PeerTrust::Code));
    assert_eq!(plans.len(), 1);
    assert_eq!(plans[0].host, Side::Sender);
    assert_eq!(plans[0].host_kind, HostKind::WinGroup);

    // Two phones: the receiver hosts, then the role swap, both fast joins.
    let plans = select_plan(&forced(android()), &android(), &ctx(PeerTrust::Code));
    assert_eq!(plans.len(), 2);
    assert_eq!(plans[0].host, Side::Receiver);
    assert_eq!(plans[1].host, Side::Sender);
    assert!(
        plans
            .iter()
            .all(|p| (p.host_kind, p.join_kind) == (HostKind::WfdGroup, JoinKind::P2pJoin))
    );
    // An Android host stays on its router's channel when it is a 5 GHz one
    // a group can start on, and asks for 5 GHz otherwise.
    let mut on_44 = android();
    on_44.sta_freq_mhz = Some(5220);
    let plans = select_plan(&forced(android()), &on_44, &ctx(PeerTrust::Code));
    assert_eq!(
        (plans[0].band, plans[0].freq_mhz),
        (Band::FiveGhz, Some(5220))
    );
    on_44.sta_freq_mhz = Some(5500);
    let plans = select_plan(&forced(android()), &on_44, &ctx(PeerTrust::Code));
    assert_eq!((plans[0].band, plans[0].freq_mhz), (Band::FiveGhz, None));

    // Two PCs: neither can join the other's kind of network.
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
    let big = LEAVE_MIN_REMAINING;
    let plan = DirectPlan {
        generation: 1,
        host: Side::Receiver,
        host_kind: HostKind::WfdGroup,
        join_kind: JoinKind::P2pJoin,
        band: Band::Auto,
        freq_mhz: None,
        leaves: false,
    };
    assert!(check_plan(&plan, Side::Receiver, &base, false, PeerTrust::Code, big).is_ok());
    // The same plan from an untrusted peer with only allow_peer -> policy error.
    assert!(check_plan(&plan, Side::Receiver, &base, false, PeerTrust::Unknown, big).is_err());
    // A plan that asks this device to host a kind it can't -> error.
    let mut cant = plan.clone();
    cant.host_kind = HostKind::WinGroup;
    assert!(check_plan(&cant, Side::Receiver, &base, false, PeerTrust::Code, big).is_err());
    // Kinds that don't go together -> error, whoever could do each half.
    let mut mixed = plan.clone();
    mixed.join_kind = JoinKind::P2pPair;
    assert!(check_plan(&mixed, Side::Sender, &phone(), false, PeerTrust::Code, big).is_err());

    // A PC on Wi-Fi joins a phone's group only when the plan says it
    // leaves, so its user is asked; one that can't leave never does. A
    // wired PC loses nothing and needs no such plan.
    let station = DirectPlan {
        host: Side::Sender,
        join_kind: JoinKind::Station,
        ..plan.clone()
    };
    let leaving = DirectPlan {
        leaves: true,
        ..station.clone()
    };
    let on_wifi = pc(Some(Band::TwoGhz), false);
    assert!(
        check_plan(
            &station,
            Side::Receiver,
            &on_wifi,
            false,
            PeerTrust::Code,
            big
        )
        .is_err()
    );
    assert!(
        check_plan(
            &leaving,
            Side::Receiver,
            &on_wifi,
            false,
            PeerTrust::Code,
            big
        )
        .is_ok()
    );
    let stays = DirectCaps {
        can_leave: false,
        ..on_wifi.clone()
    };
    assert!(
        check_plan(
            &leaving,
            Side::Receiver,
            &stays,
            false,
            PeerTrust::Code,
            big
        )
        .is_err()
    );
    let wired = pc(None, true);
    assert!(
        check_plan(
            &station,
            Side::Receiver,
            &wired,
            false,
            PeerTrust::Code,
            big
        )
        .is_ok()
    );
    // A PC never leaves for less than it said it would, whatever the
    // coordinator decided; a wired PC joins for anything.
    let small = on_wifi.leave_min - 1;
    let refused = check_plan(
        &leaving,
        Side::Receiver,
        &on_wifi,
        false,
        PeerTrust::Code,
        small,
    );
    assert_eq!(
        refused.unwrap_err(),
        "this device only leaves its Wi-Fi with at least 250 MB left to send"
    );
    assert!(check_plan(&station, Side::Receiver, &wired, false, PeerTrust::Code, 0).is_ok());

    // wanted() needs a trigger: neither side forces, nobody asked.
    assert!(!wanted(&base, &base, &ctx(PeerTrust::Code)));
    let mut forced = base.clone();
    forced.force = true;
    assert!(wanted(&forced, &base, &ctx(PeerTrust::Code)));
}

/// One attempt at a direct link, as the table tests compare them: which side
/// hosts, the two kinds, and whether the joiner leaves its Wi-Fi.
type Way = (Side, HostKind, JoinKind, bool);

/// The attempts the coordinator makes for a transfer with `remaining` to go,
/// and the one that carries the transfer, if any. The joiner's user answers
/// `agrees` when asked to leave its Wi-Fi; kinds in `fails` fail.
fn attempts(
    s: &DirectCaps,
    r: &DirectCaps,
    remaining: u64,
    agrees: bool,
    fails: &[JoinKind],
) -> (Vec<Way>, Option<Way>) {
    let ctx = PlanContext {
        remaining,
        ..ctx(PeerTrust::Code)
    };
    let mut tried: Vec<DirectPlan> = Vec::new();
    while let Some(plan) = next_plan(s, r, &ctx, &tried) {
        assert_eq!(plan.generation as usize, tried.len() + 1);
        tried.push(plan.clone());
        let declined = plan.leaves && !agrees;
        if !declined && !fails.contains(&plan.join_kind) {
            let ways = tried.iter().map(way).collect();
            return (ways, Some(way(&plan)));
        }
    }
    (tried.iter().map(way).collect(), None)
}

fn way(p: &DirectPlan) -> Way {
    (p.host, p.host_kind, p.join_kind, p.leaves)
}

/// The user's rules for a phone and a PC, written out as they were decided:
/// pairing with the PC first, which keeps both devices online; the PC
/// leaving its Wi-Fi for the phone's 5 GHz group only with 250 MB to go and
/// its user's yes, first when its own Wi-Fi is on 2.4 GHz and otherwise
/// once pairing failed; and a wired PC joining first, unasked.
fn decided(
    phone_side: Side,
    band: Option<Band>,
    wired: bool,
    remaining: u64,
    agrees: bool,
    fails: &[JoinKind],
) -> (Vec<Way>, Option<Way>) {
    let pc_side = match phone_side {
        Side::Sender => Side::Receiver,
        Side::Receiver => Side::Sender,
    };
    let pair = (pc_side, HostKind::WinGroup, JoinKind::P2pPair, false);
    let join = (phone_side, HostKind::WfdGroup, JoinKind::Station, !wired);
    if remaining < FORCE_MIN_REMAINING {
        return (Vec::new(), None);
    }
    let may_leave = remaining >= LEAVE_MIN_REMAINING;
    let order = if wired {
        vec![join, pair]
    } else if !may_leave {
        vec![pair]
    } else if band == Some(Band::TwoGhz) {
        vec![join, pair]
    } else {
        vec![pair, join]
    };
    let mut tried = Vec::new();
    for w in order.into_iter().take(MAX_ATTEMPTS) {
        tried.push(w);
        let declined = w.3 && !agrees;
        if !declined && !fails.contains(&w.2) {
            return (tried, Some(w));
        }
    }
    (tried, None)
}

#[test]
fn plans_for_a_phone_and_a_pc_follow_its_network() {
    const MB_: u64 = 1_000_000;
    let bands = [
        None,
        Some(Band::TwoGhz),
        Some(Band::FiveGhz),
        Some(Band::SixGhz),
    ];
    let failures: [&[JoinKind]; 4] = [
        &[],
        &[JoinKind::P2pPair],
        &[JoinKind::Station],
        &[JoinKind::P2pPair, JoinKind::Station],
    ];
    let mut rows = 0;
    for phone_side in [Side::Sender, Side::Receiver] {
        for band in bands {
            for wired in [false, true] {
                for remaining in [MB_, 100 * MB_, 249 * MB_, 250 * MB_, 4_000 * MB_] {
                    for agrees in [true, false] {
                        for fails in failures {
                            let pc = pc(if wired { None } else { band }, wired);
                            let (s, r) = match phone_side {
                                Side::Sender => (phone(), pc),
                                Side::Receiver => (pc, phone()),
                            };
                            let got = attempts(&s, &r, remaining, agrees, fails);
                            let want = decided(phone_side, band, wired, remaining, agrees, fails);
                            assert_eq!(
                                got, want,
                                "phone {phone_side:?}, PC on {band:?} wired {wired}, \
                                 {remaining} B left, agrees {agrees}, {fails:?} fail"
                            );
                            rows += 1;
                        }
                    }
                }
            }
        }
    }
    assert_eq!(rows, 2 * 4 * 2 * 5 * 2 * 4);

    // A few rows spelled out. A PC on 2.4 GHz with a big transfer is asked
    // first; its user says no, so it hosts instead.
    let (tried, used) = attempts(
        &phone(),
        &pc(Some(Band::TwoGhz), false),
        LEAVE_MIN_REMAINING,
        false,
        &[],
    );
    assert_eq!(
        tried,
        [
            (Side::Sender, HostKind::WfdGroup, JoinKind::Station, true),
            (Side::Receiver, HostKind::WinGroup, JoinKind::P2pPair, false),
        ]
    );
    assert_eq!(used, Some(tried[1]));
    // A wired PC joins the phone's group without asking, from 32 MiB.
    let (tried, _) = attempts(&pc(None, true), &phone(), 40 << 20, false, &[]);
    assert_eq!(
        tried,
        [(Side::Receiver, HostKind::WfdGroup, JoinKind::Station, false)]
    );
    // A PC on 5 GHz pairs; leaving comes only after pairing failed.
    let (tried, used) = attempts(
        &phone(),
        &pc(Some(Band::FiveGhz), false),
        LEAVE_MIN_REMAINING,
        true,
        &[JoinKind::P2pPair],
    );
    assert_eq!(tried.len(), 2);
    assert_eq!(
        used,
        Some((Side::Sender, HostKind::WfdGroup, JoinKind::Station, true))
    );
}

#[test]
fn plans_for_other_pairs() {
    let big = 4_000_000_000;
    let linux = || caps(Platform::Linux, &[], &[]);
    let mac = || DirectCaps::default();
    // Two phones: the receiver hosts; if that fails, the sender does. Never
    // a third try.
    let (tried, used) = attempts(&phone(), &phone(), big, true, &[]);
    assert_eq!(
        used,
        Some((Side::Receiver, HostKind::WfdGroup, JoinKind::P2pJoin, false))
    );
    assert_eq!(tried.len(), 1);
    let (tried, used) = attempts(&phone(), &phone(), big, true, &[JoinKind::P2pJoin]);
    assert_eq!(
        tried,
        [
            (Side::Receiver, HostKind::WfdGroup, JoinKind::P2pJoin, false),
            (Side::Sender, HostKind::WfdGroup, JoinKind::P2pJoin, false),
        ]
    );
    assert_eq!(used, None);
    // Anything else gets nothing.
    for band in [None, Some(Band::TwoGhz), Some(Band::FiveGhz)] {
        for wired in [false, true] {
            let pc = || pc(band, wired);
            for (s, r) in [
                (pc(), pc()),
                (pc(), linux()),
                (phone(), linux()),
                (linux(), phone()),
                (mac(), pc()),
                (linux(), linux()),
            ] {
                assert_eq!(attempts(&s, &r, big, true, &[]), (Vec::new(), None));
            }
        }
    }
    // A PC that can't leave its Wi-Fi only ever pairs, whatever its band.
    let stays = DirectCaps {
        can_leave: false,
        ..pc(Some(Band::TwoGhz), false)
    };
    let (tried, _) = attempts(&phone(), &stays, big, true, &[JoinKind::P2pPair]);
    assert_eq!(
        tried,
        [(Side::Receiver, HostKind::WinGroup, JoinKind::P2pPair, false)]
    );
    // A PC that can't host leaves or nothing.
    let no_host = DirectCaps {
        host: Vec::new(),
        ..pc(Some(Band::FiveGhz), false)
    };
    assert_eq!(attempts(&phone(), &no_host, 100_000_000, true, &[]).0, []);
    let (tried, _) = attempts(&phone(), &no_host, big, false, &[]);
    assert_eq!(
        tried,
        [(Side::Sender, HostKind::WfdGroup, JoinKind::Station, true)]
    );
    // A device that says it leaves for less is taken at its word.
    let eager = DirectCaps {
        leave_min: 1 << 20,
        ..pc(Some(Band::TwoGhz), false)
    };
    let (tried, _) = attempts(&eager, &phone(), 40 << 20, true, &[]);
    assert_eq!(
        tried,
        [(Side::Receiver, HostKind::WfdGroup, JoinKind::Station, true)]
    );
}

// ---------------------------------------------------------------------------
// 9b. A PC leaving its Wi-Fi for the phone's network
// ---------------------------------------------------------------------------

/// Records events, and answers when asked about leaving the Wi-Fi: `None`
/// leaves the question unanswered.
#[derive(Clone)]
struct Answers {
    rec: Rec,
    answer: Option<bool>,
}

impl Answers {
    fn new(answer: Option<bool>) -> Answers {
        Answers {
            rec: Rec::default(),
            answer,
        }
    }
}

impl EventSink for Answers {
    fn emit(&self, event: Event) {
        if let (Event::DirectConsent { reply, .. }, Some(yes)) = (&event, self.answer) {
            reply.answer(yes);
        }
        self.rec.emit(event);
    }
}

/// How the PC in an end-to-end test is set up.
struct Pc {
    band: Band,
    wired: bool,
    /// Its user's answer when asked to leave the Wi-Fi.
    answer: Option<bool>,
    /// Hosting fails, so pairing does.
    host_fails: bool,
    /// It can't host at all.
    no_host: bool,
    /// Its side of the original link goes quiet when it leaves, instead of
    /// failing, so only the engine's own word moves the transfer.
    quiet: bool,
    /// The phone's group comes up on 2.4 GHz, whatever the plan asked for.
    phone_on_24: bool,
    /// The attempts the coordinator makes. Once they all failed the file
    /// flows on the original link.
    attempts: usize,
}

impl Pc {
    fn on(band: Band, answer: Option<bool>) -> Pc {
        Pc {
            band,
            wired: false,
            answer,
            host_fails: false,
            no_host: false,
            quiet: false,
            phone_on_24: false,
            attempts: MAX_ATTEMPTS,
        }
    }
}

/// What a phone-and-PC transfer did.
struct Moved {
    out: Outcome,
    pc: Provider,
    phone: Provider,
    pc_events: Rec,
    phone_events: Rec,
    /// The PC left the network of the original link.
    cut: bool,
}

/// Send a held file between a phone and a PC, one way or the other, over
/// an original link that breaks when the PC leaves its Wi-Fi: on the PC's
/// side with an error (or quietly), on the phone's by going quiet.
async fn phone_and_pc(pc_sends: bool, setup: Pc, timeouts: Timeouts) -> Moved {
    let _turn = turn().await;
    let bytes = data(BIG, 20);
    let cut = Arc::new(AtomicBool::new(false));
    let mut pc_config = config();
    pc_config.caps = DirectCaps {
        host: if setup.no_host {
            Vec::new()
        } else {
            vec![HostKind::WinGroup]
        },
        join: vec![JoinKind::Station],
        sta_band: (!setup.wired).then_some(setup.band),
        wired: setup.wired,
        can_leave: true,
        // Small enough for a test-sized transfer.
        leave_min: 16 * MB,
        perm: Perm::Granted,
        ..DirectCaps::new(Platform::Windows)
    };
    if setup.host_fails {
        pc_config.host_fail = Some("Wi-Fi Direct is busy".into());
    }
    // Like Windows, it can't tell where its own group runs.
    pc_config.kind = "Wi-Fi Direct".into();
    pc_config.band = Band::Auto;
    pc_config.freq_mhz = None;
    pc_config.leaving_cuts = Some(Arc::clone(&cut));
    let pc = provider(pc_config);
    let mut phone_config = config();
    if setup.phone_on_24 {
        phone_config.band = Band::TwoGhz;
        phone_config.freq_mhz = Some(2437);
    }
    let phone = provider(phone_config);

    // The sender's side of the original link is throttled as usual.
    let (a, b) = tokio::io::duplex(1 << 20);
    let side = |pc_side: bool, throttle_bps| Fault {
        throttle_bps,
        cut: Arc::clone(&cut),
        cut_stalls: !pc_side || setup.quiet,
        ..Fault::default()
    };
    let a = FaultyStream::new(a, side(pc_sends, Some(L0)));
    let b = FaultyStream::new(b, side(!pc_sends, None));
    let code = Code::parse("1234-alpha-bravo-charlie").unwrap();
    let c2 = code.clone();
    let r = tokio::spawn(async move { SecureChannel::handshake(b, &c2, Role::Receiver).await });
    let s = SecureChannel::handshake(a, &code, Role::Sender)
        .await
        .unwrap();
    let r = r.await.unwrap().unwrap();
    let links = (
        Link::new(s, Via::Lan("sender".into())).with_trust(PeerTrust::Code),
        Link::new(r, Via::Lan("receiver".into())).with_trust(PeerTrust::Code),
    );

    let pc_events = Answers::new(setup.answer);
    let phone_events = Answers::new(Some(true));
    // Once the PC leaves its Wi-Fi the direct link is the only one left, so a
    // stall on it ends the transfer rather than falling back. Nothing here is
    // about stalls: a busy machine's pause between two frames mustn't count.
    let timeouts = Timeouts {
        stall: Duration::from_secs(10),
        ..timeouts
    };
    let (pc_opts, phone_opts) = (opts(&pc, timeouts.clone()), opts(&phone, timeouts));
    let valve = Arc::new(Valve::default());
    let files = held_files(&bytes, &valve);
    let attempts = Some(setup.attempts);
    let out = tokio::time::timeout(Duration::from_secs(60), async {
        if pc_sends {
            run_over(
                links,
                files,
                &pc_opts,
                &phone_opts,
                &Steer::new(&pc_events, &valve, None),
                &Steer::new(&phone_events, &valve, attempts),
            )
            .await
        } else {
            run_over(
                links,
                files,
                &phone_opts,
                &pc_opts,
                &Steer::new(&phone_events, &valve, None),
                &Steer::new(&pc_events, &valve, attempts),
            )
            .await
        }
    })
    .await
    .expect("the transfer hung");
    out.arrived_matches(&bytes);
    // Give the guards a moment once the sessions are done.
    sleep(Duration::from_millis(100)).await;
    assert_eq!(pc.teardowns(), pc.networks(), "PC teardowns");
    assert_eq!(phone.teardowns(), phone.networks(), "phone teardowns");
    Moved {
        out,
        pc,
        phone,
        pc_events: pc_events.rec,
        phone_events: phone_events.rec,
        cut: cut.load(Ordering::SeqCst),
    }
}

const STATION: (HostKind, JoinKind) = (HostKind::WfdGroup, JoinKind::Station);
const PAIR: (HostKind, JoinKind) = (HostKind::WinGroup, JoinKind::P2pPair);

#[tokio::test(flavor = "multi_thread")]
async fn a_pc_whose_user_agrees_leaves_its_wifi_and_the_transfer_follows() {
    // On 2.4 GHz Wi-Fi the PC is asked first. Both ways round, so the PC is
    // the coordinator once and the joiner the coordinator asks once.
    for pc_sends in [false, true] {
        let m = phone_and_pc(pc_sends, Pc::on(Band::TwoGhz, Some(true)), fast_timeouts()).await;
        assert!(m.cut, "the PC never left its network");
        assert_eq!(m.pc_events.asked(), 1, "asked once");
        assert_eq!(m.phone_events.asked(), 0);
        assert_eq!(m.pc.ways(), [STATION]);
        assert_eq!(m.phone.ways(), [STATION]);
        for events in [&m.pc_events, &m.phone_events] {
            assert!(events.switched(), "pc sends {pc_sends}: never moved");
            assert!(!events.switched_back() && !events.failed());
            // The PC goes by what the phone said its group runs on.
            assert_eq!(events.bands(), ["5 GHz"]);
        }
        drop(m.out);
    }
}

#[tokio::test(flavor = "multi_thread")]
async fn a_pc_that_leaves_quietly_still_takes_the_transfer_along() {
    // Neither side's original link reports anything when the PC leaves; the
    // PC's own knowledge that it left moves the transfer.
    for pc_sends in [false, true] {
        let setup = Pc {
            quiet: true,
            ..Pc::on(Band::TwoGhz, Some(true))
        };
        let m = phone_and_pc(pc_sends, setup, fast_timeouts()).await;
        assert!(m.cut);
        assert!(m.pc_events.switched() && m.phone_events.switched());
    }
}

#[tokio::test(flavor = "multi_thread")]
async fn not_now_pairs_instead() {
    for pc_sends in [false, true] {
        let m = phone_and_pc(pc_sends, Pc::on(Band::TwoGhz, Some(false)), fast_timeouts()).await;
        assert!(!m.cut, "the PC left after its user said no");
        assert_eq!(m.pc_events.asked(), 1);
        // Asked to leave and said no, then hosted for the phone to pair.
        assert_eq!(m.pc.ways(), [PAIR]);
        assert_eq!(m.phone.ways(), [PAIR]);
        assert!(m.pc_events.switched() && m.phone_events.switched());
        assert_eq!(m.pc_events.reasons(), ["you chose Not now"]);
        assert_eq!(
            m.phone_events.reasons(),
            ["the other computer chose Not now"]
        );
    }
}

#[tokio::test(flavor = "multi_thread")]
async fn nobody_answering_counts_as_not_now() {
    let timeouts = Timeouts {
        consent: Duration::from_millis(300),
        ..fast_timeouts()
    };
    let m = phone_and_pc(false, Pc::on(Band::TwoGhz, None), timeouts).await;
    assert!(!m.cut);
    assert_eq!(m.pc_events.asked(), 1);
    assert_eq!(m.pc.ways(), [PAIR]);
    assert!(m.pc_events.switched());
    assert_eq!(m.pc_events.reasons(), ["nobody answered in time"]);
    assert_eq!(
        m.phone_events.reasons(),
        ["no answer on the other computer"]
    );
}

#[tokio::test(flavor = "multi_thread")]
async fn not_now_with_nothing_else_stays_on_the_original_link() {
    let setup = Pc {
        no_host: true,
        attempts: 1,
        ..Pc::on(Band::FiveGhz, Some(false))
    };
    let m = phone_and_pc(true, setup, fast_timeouts()).await;
    assert!(!m.cut);
    assert_eq!(m.pc_events.asked(), 1);
    assert_eq!((m.pc.networks(), m.phone.networks()), (0, 0));
    assert!(!m.pc_events.switched() && !m.phone_events.switched());
    assert!(m.phone_events.failed());
}

#[tokio::test(flavor = "multi_thread")]
async fn leaving_comes_after_pairing_failed() {
    // On 5 GHz Wi-Fi the PC pairs first. It can't host, so the next try has
    // it leave its Wi-Fi, which its user agrees to.
    for pc_sends in [false, true] {
        let setup = Pc {
            host_fails: true,
            ..Pc::on(Band::FiveGhz, Some(true))
        };
        let m = phone_and_pc(pc_sends, setup, fast_timeouts()).await;
        assert!(m.cut);
        assert_eq!(m.pc_events.asked(), 1);
        assert_eq!(m.pc.ways(), [PAIR, STATION]);
        assert_eq!(m.phone.ways(), [STATION]);
        assert_eq!(m.pc.networks(), 1, "only the join came up");
        assert!(m.pc_events.switched() && m.phone_events.switched());
        assert!(m.pc_events.failed(), "the pairing failure is reported");
    }
}

#[tokio::test(flavor = "multi_thread")]
async fn a_pc_never_leaves_its_wifi_for_a_24_ghz_group() {
    // The phone's group could only start on 2.4 GHz, no faster than the
    // PC's own Wi-Fi: the PC stays, after its user agreed, and hosts for the
    // phone to pair instead.
    for pc_sends in [false, true] {
        let setup = Pc {
            phone_on_24: true,
            ..Pc::on(Band::TwoGhz, Some(true))
        };
        let m = phone_and_pc(pc_sends, setup, fast_timeouts()).await;
        assert!(!m.cut, "the PC left for a 2.4 GHz group");
        assert_eq!(m.pc_events.asked(), 1);
        assert_eq!(m.phone.ways(), [STATION, PAIR]);
        assert_eq!(m.pc.ways(), [PAIR], "the PC was told to join");
        assert!(m.pc_events.switched() && m.phone_events.switched());
        assert_eq!(
            m.phone_events.reasons(),
            ["the direct network could only start on 2.4 GHz"]
        );
    }
}

#[tokio::test(flavor = "multi_thread")]
async fn a_pc_host_names_the_band_the_phone_found_its_group_on() {
    for pc_sends in [false, true] {
        let m = phone_and_pc(pc_sends, Pc::on(Band::FiveGhz, None), fast_timeouts()).await;
        assert_eq!(m.pc.ways(), [PAIR]);
        assert!(m.pc_events.switched() && m.phone_events.switched());
        assert_eq!(m.pc_events.bands(), ["5 GHz"], "pc sends {pc_sends}");
        assert_eq!(m.phone_events.bands(), ["5 GHz"], "pc sends {pc_sends}");
    }
}

#[tokio::test(flavor = "multi_thread")]
async fn a_joiner_looks_where_the_group_came_up() {
    // The plan asked for 5 GHz and the group came up on 2.4 GHz, which a
    // wired PC loses nothing by joining. It is told where the group is.
    let setup = Pc {
        wired: true,
        phone_on_24: true,
        ..Pc::on(Band::FiveGhz, None)
    };
    let m = phone_and_pc(false, setup, fast_timeouts()).await;
    assert_eq!(m.pc.ways(), [STATION]);
    assert_eq!(m.pc.hints(), [(Band::TwoGhz, Some(2437))]);
    assert!(m.pc_events.switched());
}

#[tokio::test(flavor = "multi_thread")]
async fn a_wired_pc_joins_without_asking_and_keeps_the_original_link() {
    for pc_sends in [false, true] {
        let setup = Pc {
            wired: true,
            ..Pc::on(Band::FiveGhz, None)
        };
        let m = phone_and_pc(pc_sends, setup, fast_timeouts()).await;
        assert!(!m.cut, "a wired PC has no Wi-Fi network to leave");
        assert_eq!(m.pc_events.asked(), 0);
        assert_eq!(m.pc.ways(), [STATION]);
        assert!(m.pc_events.switched() && m.phone_events.switched());
        assert!(!m.pc_events.saw(DirectStage::Asking));
    }
}

#[tokio::test(flavor = "multi_thread")]
async fn an_unknown_peer_needs_my_own_force() {
    let _turn = turn().await;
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
                        host_kind: HostKind::WfdGroup,
                        join_kind: JoinKind::P2pJoin,
                        band: Band::Auto,
                        freq_mhz: None,
                        leaves: false,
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
    let _turn = turn().await;
    let log = Log::get();
    let bytes = data(BIG, 10);
    let mut shown = Vec::new();
    let mut passphrases = Vec::new();
    // A full upgrade, then one whose joiners fail after they got the
    // credentials, in both roles.
    for join_fail in [None, Some("no network to join".to_string())] {
        let joins = join_fail.is_none();
        let s = provider(LoopbackConfig {
            join_fail: join_fail.clone(),
            ..config()
        });
        let r = provider(LoopbackConfig {
            join_fail,
            ..config()
        });
        let (send_events, recv_events) = (Rec::default(), Rec::default());
        let valve = Arc::new(Valve::default());
        let out = run_over(
            links(Some(L0), PeerTrust::Code).await,
            held_files(&bytes, &valve),
            &opts(&s, fast_timeouts()),
            &opts(&r, fast_timeouts()),
            &Steer::new(&send_events, &valve, None),
            &Steer::new(&recv_events, &valve, Some(MAX_ATTEMPTS)),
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
    // Each attempt handed a passphrase to the host and to the joiner: one
    // in the first run, the plan and its role swap in the second.
    assert_eq!(passphrases.len(), 6);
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
    let creds = LinkCredentials {
        ssid: "DIRECT-ab12345678".into(),
        passphrase: Secret::new("TopSecretPass0123456789x".into()),
        band: Band::FiveGhz,
        freq_mhz: Some(5180),
        addrs: vec!["127.0.0.1".parse().unwrap()],
        port: 40_000,
        owner_name: Some("ZEPHDOWS".into()),
        owner_addr: None,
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

    let _turn = turn().await;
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

// ---------------------------------------------------------------------------
// 11. Stopping: cancelled by either side, or a side that just vanishes
// ---------------------------------------------------------------------------

/// How soon the other side must notice that a transfer stopped.
const NOTICED_WITHIN: Duration = Duration::from_secs(2);

/// Neither side can set up a direct link, so the transfer stays on the
/// original one.
fn no_direct() -> LoopbackConfig {
    let mut c = config();
    c.caps.host.clear();
    c.caps.join.clear();
    c
}

/// A PC on 2.4 GHz Wi-Fi that may leave it, so a phone's plan asks it.
fn pc_on_24() -> LoopbackConfig {
    let mut c = config();
    c.caps = DirectCaps {
        host: vec![HostKind::WinGroup],
        join: vec![JoinKind::Station],
        sta_band: Some(Band::TwoGhz),
        can_leave: true,
        leave_min: 16 * MB,
        perm: Perm::Granted,
        ..DirectCaps::new(Platform::Windows)
    };
    c
}

/// Run a transfer and, as soon as `point` holds for the sender's and the
/// receiver's events and whether the receiver was asked about the offer,
/// cancel it on side `by`. The receiver accepts only with `accept`. The
/// side that cancelled must end with `Cancelled`, the other with
/// `PeerCancelled` within [`NOTICED_WITHIN`], and every network brought up
/// must have come down exactly once. Returns both sides' events.
async fn stop_at(
    sc: LoopbackConfig,
    rc: LoopbackConfig,
    timeouts: Timeouts,
    by: Side,
    accept: bool,
    point: impl Fn(&Rec, &Rec, bool) -> bool,
) -> (Rec, Rec) {
    let _turn = turn().await;
    let s = provider(sc);
    let r = provider(rc);
    let Files {
        req,
        ropts,
        src: _src,
        dst: _dst,
    } = files(&data(BIG, 30));
    let (ls, lr) = links(Some(L0), PeerTrust::Code).await;
    let (send_opts, recv_opts) = (opts(&s, timeouts.clone()), opts(&r, timeouts));
    let (se, re) = (Rec::default(), Rec::default());
    let asked = AtomicBool::new(false);
    let ended = AtomicUsize::new(0);
    let sending = async {
        let sent = send_session(ls, req, &send_opts, &se).await;
        ended.fetch_add(1, Ordering::SeqCst);
        (sent, Instant::now())
    };
    let receiving = async {
        let asked = &asked;
        let decide = move |_| async move {
            asked.store(true, Ordering::SeqCst);
            if !accept {
                std::future::pending::<()>().await;
            }
            true
        };
        let received = receive_session(lr, &ropts, &recv_opts, &re, decide).await;
        ended.fetch_add(1, Ordering::SeqCst);
        (received.map(|_| ()), Instant::now())
    };
    let cancel = async {
        while !point(&se, &re, asked.load(Ordering::SeqCst)) {
            if ended.load(Ordering::SeqCst) > 0 {
                return None;
            }
            sleep(Duration::from_millis(5)).await;
        }
        let at = Instant::now();
        match by {
            Side::Sender => send_opts.cancel.cancel(),
            Side::Receiver => recv_opts.cancel.cancel(),
        }
        Some(at)
    };
    let ((sent, sent_at), (received, received_at), at) =
        tokio::time::timeout(Duration::from_secs(60), async {
            tokio::join!(sending, receiving, cancel)
        })
        .await
        .expect("the transfer hung");
    let at = at.expect("the transfer ended before the point to cancel at");
    let (mine, theirs, theirs_at) = match by {
        Side::Sender => (sent, received, received_at),
        Side::Receiver => (received, sent, sent_at),
    };
    assert!(
        matches!(mine, Err(Error::Cancelled)),
        "{by:?} cancelled: {mine:?}"
    );
    assert!(
        matches!(theirs, Err(Error::PeerCancelled(_))),
        "{by:?} cancelled, and the other side got {theirs:?}"
    );
    let took = theirs_at.duration_since(at);
    assert!(
        took < NOTICED_WITHIN,
        "{by:?} cancelled, noticed after {took:?}"
    );
    // Give the guards a moment once the sessions are done.
    sleep(Duration::from_millis(100)).await;
    assert_eq!(s.teardowns(), s.networks(), "sender teardowns");
    assert_eq!(r.teardowns(), r.networks(), "receiver teardowns");
    (se, re)
}

#[tokio::test(flavor = "multi_thread")]
async fn cancelled_while_the_receiver_decides() {
    for by in [Side::Sender, Side::Receiver] {
        let (_, re) = stop_at(
            config(),
            config(),
            fast_timeouts(),
            by,
            false,
            |_, _, asked| asked,
        )
        .await;
        // The question is withdrawn when the sender is the one that cancelled.
        let withdrawn = re.events().iter().any(|e| matches!(e, Event::Cancelled));
        assert_eq!(withdrawn, by == Side::Sender);
    }
}

#[tokio::test(flavor = "multi_thread")]
async fn cancelled_on_the_original_link() {
    for by in [Side::Sender, Side::Receiver] {
        stop_at(
            no_direct(),
            no_direct(),
            fast_timeouts(),
            by,
            true,
            |_, r, _| r.progress().last().is_some_and(|done| *done > MB),
        )
        .await;
    }
}

#[tokio::test(flavor = "multi_thread")]
async fn cancelled_while_the_host_starts() {
    for by in [Side::Sender, Side::Receiver] {
        let mut rc = config();
        rc.host_delay = Duration::from_secs(30);
        stop_at(config(), rc, fast_timeouts(), by, true, |_, r, _| {
            r.saw(DirectStage::Hosting)
        })
        .await;
    }
}

#[tokio::test(flavor = "multi_thread")]
async fn cancelled_while_the_host_waits_for_the_joiner() {
    for by in [Side::Sender, Side::Receiver] {
        let mut sc = config();
        sc.join_delay = Duration::from_secs(30);
        stop_at(sc, config(), fast_timeouts(), by, true, |s, _, _| {
            s.saw(DirectStage::Joining)
        })
        .await;
    }
}

#[tokio::test(flavor = "multi_thread")]
async fn cancelled_while_the_sender_hosts() {
    // A receiver that can't host leaves the network to the sender, which
    // waits for it to pair, as a PC does for a phone.
    for by in [Side::Sender, Side::Receiver] {
        let mut rc = config();
        rc.caps.host.clear();
        rc.join_delay = Duration::from_secs(30);
        stop_at(config(), rc, fast_timeouts(), by, true, |_, r, _| {
            r.saw(DirectStage::Joining)
        })
        .await;
    }
}

#[tokio::test(flavor = "multi_thread")]
async fn cancelled_while_asking_to_leave_the_wifi() {
    // The sending PC is asked, and nobody answers.
    for by in [Side::Sender, Side::Receiver] {
        let (se, _) = stop_at(
            pc_on_24(),
            config(),
            fast_timeouts(),
            by,
            true,
            |s, _, _| s.asked() > 0,
        )
        .await;
        // The question is closed with the transfer.
        let open = se
            .events()
            .iter()
            .any(|e| matches!(e, Event::DirectConsent { reply, .. } if reply.is_open()));
        assert!(!open, "{by:?} cancelled, and the question stayed open");
    }
}

#[tokio::test(flavor = "multi_thread")]
async fn cancelled_on_the_direct_link() {
    // Slow enough that the transfer is still on it.
    let timeouts = Timeouts {
        speed_check: Duration::from_secs(120),
        ..fast_timeouts()
    };
    for by in [Side::Sender, Side::Receiver] {
        let mut sc = config();
        sc.fault = Fault {
            throttle_bps: Some(4 * MB),
            ..Fault::default()
        };
        let (se, re) = stop_at(sc, config(), timeouts.clone(), by, true, |s, r, _| {
            s.switched() && r.switched()
        })
        .await;
        // The link closed with the transfer, which didn't fall back.
        for events in [&se, &re] {
            let mut route = Route::default();
            for e in &events.events() {
                route.on_event(e);
            }
            route.stopped();
            assert_eq!(route.kind(), Some(RouteKind::Direct), "{by:?} cancelled");
        }
    }
}

#[tokio::test(flavor = "multi_thread")]
async fn cancelled_while_moving_onto_the_direct_link() {
    // As soon as the sender moved, whether or not the receiver followed.
    let timeouts = Timeouts {
        speed_check: Duration::from_secs(120),
        ..fast_timeouts()
    };
    for by in [Side::Sender, Side::Receiver] {
        let mut sc = config();
        sc.fault = Fault {
            throttle_bps: Some(4 * MB),
            ..Fault::default()
        };
        stop_at(sc, config(), timeouts.clone(), by, true, |s, _, _| {
            s.switched()
        })
        .await;
    }
}

/// Run a transfer and, as soon as `point` holds for the sender's and the
/// receiver's events, drop side `gone`, the way a crash or an older build
/// leaves: without a word. The other side must end within
/// [`NOTICED_WITHIN`] with `ConnectionLost`, and every network must come
/// down once. Returns the other side's events.
async fn vanish_at(
    sc: LoopbackConfig,
    rc: LoopbackConfig,
    timeouts: Timeouts,
    gone: Side,
    point: impl Fn(&Rec, &Rec) -> bool,
) -> Rec {
    let _turn = turn().await;
    let s = provider(sc);
    let r = provider(rc);
    let Files {
        req,
        ropts,
        src: _src,
        dst: _dst,
    } = files(&data(BIG, 31));
    let (ls, lr) = links(Some(L0), PeerTrust::Code).await;
    let (send_opts, recv_opts) = (opts(&s, timeouts.clone()), opts(&r, timeouts));
    let (se, re) = (Rec::default(), Rec::default());
    type Running<'a> = std::pin::Pin<Box<dyn Future<Output = rusp_core::Result<()>> + 'a>>;
    let mut sending: Running = Box::pin(send_session(ls, req, &send_opts, &se));
    let mut receiving: Running = Box::pin(async {
        receive_session(lr, &ropts, &recv_opts, &re, |_| async { true })
            .await
            .map(|_| ())
    });
    while !point(&se, &re) {
        tokio::select! {
            r = &mut sending => panic!("the transfer ended first: {r:?}"),
            r = &mut receiving => panic!("the transfer ended first: {r:?}"),
            () = sleep(Duration::from_millis(5)) => {}
        }
    }
    let left = match gone {
        Side::Sender => {
            drop(sending);
            receiving
        }
        Side::Receiver => {
            drop(receiving);
            sending
        }
    };
    let result = tokio::time::timeout(NOTICED_WITHIN, left)
        .await
        .unwrap_or_else(|_| panic!("{gone:?} vanished, and the other side didn't notice"));
    assert!(
        matches!(result, Err(Error::ConnectionLost(_))),
        "{gone:?} vanished: {result:?}"
    );
    sleep(Duration::from_millis(100)).await;
    assert_eq!(s.teardowns(), s.networks(), "sender teardowns");
    assert_eq!(r.teardowns(), r.networks(), "receiver teardowns");
    match gone {
        Side::Sender => re,
        Side::Receiver => se,
    }
}

#[tokio::test(flavor = "multi_thread")]
async fn a_side_that_vanishes_mid_transfer_is_a_lost_connection() {
    for gone in [Side::Sender, Side::Receiver] {
        vanish_at(no_direct(), no_direct(), fast_timeouts(), gone, |_, r| {
            r.progress().last().is_some_and(|done| *done > MB)
        })
        .await;
    }
}

#[tokio::test(flavor = "multi_thread")]
async fn a_side_that_vanishes_during_setup_is_noticed_at_once() {
    // The side waiting for the other to join, or to pair, doesn't wait for
    // the attempt to time out.
    for gone in [Side::Sender, Side::Receiver] {
        let mut sc = config();
        sc.join_delay = Duration::from_secs(30);
        vanish_at(sc, config(), fast_timeouts(), gone, |s, _| {
            s.saw(DirectStage::Joining)
        })
        .await;
        let mut rc = config();
        rc.caps.host.clear();
        rc.join_delay = Duration::from_secs(30);
        vanish_at(config(), rc, fast_timeouts(), gone, |_, r| {
            r.saw(DirectStage::Joining)
        })
        .await;
    }
}

#[tokio::test(flavor = "multi_thread")]
async fn a_side_that_vanishes_on_the_direct_link_leaves_the_route_on_it() {
    // Slow enough that the transfer is still on it.
    let timeouts = Timeouts {
        speed_check: Duration::from_secs(120),
        ..fast_timeouts()
    };
    for gone in [Side::Sender, Side::Receiver] {
        let mut sc = config();
        sc.fault = Fault {
            throttle_bps: Some(4 * MB),
            ..Fault::default()
        };
        let events = vanish_at(sc, config(), timeouts.clone(), gone, |s, r| {
            s.switched() && r.switched()
        })
        .await;
        // The direct link closed with the transfer: no fallback to show.
        let mut route = Route::default();
        for e in &events.events() {
            route.on_event(e);
        }
        route.stopped();
        assert_eq!(route.kind(), Some(RouteKind::Direct), "{gone:?} vanished");
        assert_eq!(route.reason(), None);
    }
}

// ---------------------------------------------------------------------------
// 12. Asking for the permission before any plan
// ---------------------------------------------------------------------------

/// What a transfer did when one side had to ask for the permission first.
struct Asked {
    out: Outcome,
    asking: Provider,
    other: Provider,
    asks: usize,
    recv_events: Rec,
}

/// Send 64 MiB at 4 MB/s, with the receiver (or the sender) asking for the
/// permission, answered with `perm` after `after`.
async fn asking(receiver_asks: bool, after: Duration, perm: Perm) -> Asked {
    let _turn = turn().await;
    let bytes = data(64 * MB as usize, 30);
    let mut asking = config();
    asking.caps.perm = Perm::Askable;
    asking.permission = Some((after, perm));
    let asks = Arc::clone(&asking.asks);
    let (asking, other) = (provider(asking), provider(config()));
    let (s, r) = if receiver_asks {
        (&other, &asking)
    } else {
        (&asking, &other)
    };
    let recv_events = Rec::default();
    let out = transfer(
        Some(4 * MB),
        &bytes,
        &opts(s, fast_timeouts()),
        &opts(r, fast_timeouts()),
        &NoEvents,
        &recv_events,
    )
    .await;
    out.arrived_matches(&bytes);
    Asked {
        out,
        asking,
        other,
        asks: asks.load(Ordering::SeqCst),
        recv_events,
    }
}

#[tokio::test(flavor = "multi_thread")]
async fn no_plan_goes_out_while_the_permission_prompt_is_up() {
    // The user takes longer to answer than a host waits for its joiner:
    // the plan has to wait for the answer, not the host for the joiner.
    for receiver_asks in [true, false] {
        let a = asking(receiver_asks, Duration::from_millis(2500), Perm::Granted).await;
        assert!(
            a.recv_events.switched(),
            "never moved (receiver asks: {receiver_asks})"
        );
        assert_eq!(a.asks, 1, "asked once (receiver asks: {receiver_asks})");
        assert_eq!(
            a.other.networks(),
            1,
            "one attempt (receiver asks: {receiver_asks})"
        );
        assert_eq!(
            a.asking.networks(),
            1,
            "one attempt (receiver asks: {receiver_asks})"
        );
        assert!(a.out.sent.is_ok());
    }
}

#[tokio::test(flavor = "multi_thread")]
async fn a_refused_permission_leaves_the_transfer_where_it_is() {
    for receiver_asks in [true, false] {
        let a = asking(receiver_asks, Duration::from_millis(200), Perm::Denied).await;
        assert!(!a.recv_events.switched());
        assert_eq!(a.asks, 1, "asked once (receiver asks: {receiver_asks})");
        assert_eq!(a.other.networks() + a.asking.networks(), 0);
        let reasons = a.recv_events.reasons();
        assert!(
            reasons.iter().any(|r| r.contains("isn't allowed")),
            "{reasons:?}"
        );
    }
}

// ---------------------------------------------------------------------------
// A direct link offered through the QR code
// ---------------------------------------------------------------------------

/// Each QR test gets its own discovery port so tests can run in parallel.
fn qr_opts(provider: &Provider) -> Options {
    static NEXT: std::sync::atomic::AtomicU16 = std::sync::atomic::AtomicU16::new(39_400);
    Options {
        relay: None,
        lan: true,
        discovery_port: NEXT.fetch_add(1, Ordering::Relaxed),
        lan_search: Duration::from_secs(3),
        direct: Some(provider.handle.clone()),
        timeouts: fast_timeouts(),
        invite: true,
        ..Options::default()
    }
}

/// The sender's QR text, once its network is up and its code shown.
async fn qr_of(events: &Rec) -> String {
    for _ in 0..200 {
        let seen = events.events();
        let code = seen.iter().rev().find_map(|e| match e {
            Event::Code { code, .. } => Some(code.clone()),
            _ => None,
        });
        let invite = seen.iter().rev().find_map(|e| match e {
            Event::Invite { invite } => Some(invite.clone()),
            _ => None,
        });
        if let (Some(code), Some(invite)) = (code, invite) {
            return rusp_core::direct::qr_text(&code, Some(invite.expose()));
        }
        sleep(Duration::from_millis(25)).await;
    }
    panic!("no code and invite: {:?}", events.events());
}

#[tokio::test(flavor = "multi_thread")]
async fn a_scanned_qr_code_joins_the_senders_network_and_leaves_it_after() {
    let _turn = turn().await;
    let (sp, rp) = (provider(config()), provider(config()));
    let dir = tempfile::tempdir().unwrap();
    let src = dir.path().join("photo.bin");
    std::fs::write(&src, data(256 * 1024, 3)).unwrap();
    let dst = tempfile::tempdir().unwrap();
    let mut req = SendRequest::default();
    req.add_path(&src).unwrap();

    let s_opts = qr_opts(&sp);
    let r_opts = Options {
        direct: Some(rp.handle.clone()),
        ..s_opts.clone()
    };
    let s_events = Rec::default();
    let sending = {
        let (o, e) = (s_opts.clone(), s_events.clone());
        tokio::spawn(async move {
            rusp_core::send_with_new_code(&o, rusp_core::CodeStyle::default(), req, &e).await
        })
    };
    let text = qr_of(&s_events).await;
    assert!(text.starts_with("RUSP1:"), "{text}");
    let (code, invite) = rusp_core::direct::read_qr(&text);
    let invite = invite.expect("an invite");
    let code = Code::parse(&code).unwrap();
    // The receiver is handed the network the sender brought up.
    assert_eq!(sp.passphrases()[0], invite.passphrase);

    let r_events = Rec::default();
    let ropts = ReceiveOptions {
        out_dir: dst.path().to_path_buf(),
        overwrite: false,
    };
    rusp_core::receive_invited(&r_opts, &code, &invite, &ropts, &r_events, |_| async {
        true
    })
    .await
    .unwrap();
    sending.await.unwrap().unwrap();
    assert_eq!(
        std::fs::read(dst.path().join("photo.bin")).unwrap(),
        std::fs::read(&src).unwrap()
    );
    assert_eq!(rp.ways(), vec![(HostKind::WfdGroup, JoinKind::P2pJoin)]);
    assert!(r_events.saw(DirectStage::Joining));
    assert!(!r_events.failed(), "{:?}", r_events.reasons());
    // Both networks are gone once the transfer is over, whichever way the
    // two found each other on this machine.
    assert_eq!((sp.networks(), sp.teardowns()), (1, 1));
    assert_eq!((rp.networks(), rp.teardowns()), (1, 1));
}

#[tokio::test(flavor = "multi_thread")]
async fn a_sender_without_a_qr_code_brings_up_no_network() {
    let _turn = turn().await;
    let sp = provider(config());
    let dir = tempfile::tempdir().unwrap();
    let src = dir.path().join("note.txt");
    std::fs::write(&src, b"hello").unwrap();
    let dst = tempfile::tempdir().unwrap();
    let mut req = SendRequest::default();
    req.add_path(&src).unwrap();
    let s_opts = Options {
        invite: false,
        ..qr_opts(&sp)
    };
    let r_opts = Options {
        direct: None,
        ..s_opts.clone()
    };
    let s_events = Rec::default();
    let sending = {
        let (o, e) = (s_opts.clone(), s_events.clone());
        tokio::spawn(async move {
            rusp_core::send_with_new_code(&o, rusp_core::CodeStyle::default(), req, &e).await
        })
    };
    let code = loop {
        let code = s_events.events().iter().find_map(|e| match e {
            Event::Code { code, .. } => Some(code.clone()),
            _ => None,
        });
        if let Some(c) = code {
            break Code::parse(&c).unwrap();
        }
        sleep(Duration::from_millis(25)).await;
    };
    let ropts = ReceiveOptions {
        out_dir: dst.path().to_path_buf(),
        overwrite: false,
    };
    rusp_core::receive(&r_opts, &code, &ropts, &NoEvents, |_| async { true })
        .await
        .unwrap();
    sending.await.unwrap().unwrap();
    assert_eq!(sp.networks(), 0);
    assert!(
        !s_events
            .events()
            .iter()
            .any(|e| matches!(e, Event::Invite { .. }))
    );
}

#[tokio::test(flavor = "multi_thread")]
async fn a_qr_code_whose_network_cant_be_joined_still_works_as_a_code() {
    let _turn = turn().await;
    let sp = provider(config());
    let rp = provider(LoopbackConfig {
        join_fail: Some("Wi-Fi Direct is busy".into()),
        ..config()
    });
    let dir = tempfile::tempdir().unwrap();
    let src = dir.path().join("note.txt");
    std::fs::write(&src, b"hello").unwrap();
    let dst = tempfile::tempdir().unwrap();
    let mut req = SendRequest::default();
    req.add_path(&src).unwrap();

    let s_opts = qr_opts(&sp);
    let r_opts = Options {
        direct: Some(rp.handle.clone()),
        ..s_opts.clone()
    };
    let s_events = Rec::default();
    let sending = {
        let (o, e) = (s_opts.clone(), s_events.clone());
        tokio::spawn(async move {
            rusp_core::send_with_new_code(&o, rusp_core::CodeStyle::default(), req, &e).await
        })
    };
    let (code, invite) = rusp_core::direct::read_qr(&qr_of(&s_events).await);
    let code = Code::parse(&code).unwrap();
    let r_events = Rec::default();
    let ropts = ReceiveOptions {
        out_dir: dst.path().to_path_buf(),
        overwrite: false,
    };
    rusp_core::receive_invited(
        &r_opts,
        &code,
        &invite.unwrap(),
        &ropts,
        &r_events,
        |_| async { true },
    )
    .await
    .unwrap();
    sending.await.unwrap().unwrap();
    assert_eq!(
        std::fs::read(dst.path().join("note.txt")).unwrap(),
        b"hello"
    );
    assert_eq!(r_events.reasons(), vec!["Wi-Fi Direct is busy".to_string()]);
    // The sender's network went down when the receiver came another way.
    assert_eq!((sp.networks(), sp.teardowns()), (1, 1));
    assert_eq!(rp.networks(), 0);
}

// ---------------------------------------------------------------------------
// A network offered with a receiving device's QR code
// ---------------------------------------------------------------------------

struct Shown {
    svc: rusp_core::nearby::NearbyService,
    requests: rusp_core::nearby::Requests,
    _dir: tempfile::TempDir,
}

/// A device on presence port `port` with `provider`, visible when `visible`.
fn shown(name: &str, port: u16, provider: &Provider, visible: bool, offer_for: Duration) -> Shown {
    use rusp_core::nearby::{Limits, NearbyConfig, NearbyService, SimpleSlot};
    let dir = tempfile::tempdir().unwrap();
    let mut cfg = NearbyConfig::new(dir.path(), name, Platform::Linux);
    cfg.presence_port = port;
    cfg.loopback = true;
    cfg.direct = Some(provider.handle.clone());
    cfg.limits = Limits {
        cooldown: Duration::ZERO,
        mute: Duration::ZERO,
        offer_for,
        // Never found on the local network, so only the offered network is left.
        find_scanned: Duration::from_millis(1),
        ..Limits::default()
    };
    let (svc, requests) = NearbyService::start(cfg, Arc::new(SimpleSlot::default())).unwrap();
    svc.set_visible(visible).unwrap();
    Shown {
        svc,
        requests,
        _dir: dir,
    }
}

fn offer_port() -> u16 {
    static NEXT: std::sync::atomic::AtomicU16 = std::sync::atomic::AtomicU16::new(39_650);
    NEXT.fetch_add(1, Ordering::Relaxed)
}

fn scanned(s: &Shown) -> rusp_core::nearby::Target {
    let text = s.svc.receive_qr().expect("a QR code");
    rusp_core::nearby::Target::decode(&text).expect("reads back")
}

async fn closed_within(offer: rusp_core::nearby::NetworkOffer, within: Duration) {
    tokio::time::timeout(within, offer.closed())
        .await
        .expect("the network went");
}

#[tokio::test(flavor = "multi_thread")]
async fn a_network_offered_with_the_qr_code_is_in_it_until_stopped() {
    let rp = provider(config());
    let pc = shown("PC", offer_port(), &rp, false, Duration::from_secs(300));
    let ropts = opts(&rp, fast_timeouts());
    let refused = pc.svc.offer_network(&ropts).await;
    assert!(
        matches!(&refused, Err(Error::Input(m)) if m == "Show the QR code first"),
        "{:?}",
        refused.err()
    );
    pc.svc.set_visible(true).unwrap();
    assert!(pc.svc.can_offer_network());
    assert!(!scanned(&pc).has_invite());

    let offer = pc.svc.offer_network(&ropts).await.unwrap();
    assert!(scanned(&pc).has_invite());
    assert!(pc.svc.offering().is_some());
    assert_eq!(rp.networks(), 1);
    // Asking again keeps the one network.
    let again = pc.svc.offer_network(&ropts).await.unwrap();
    assert_eq!(rp.networks(), 1);

    pc.svc.stop_offering();
    closed_within(offer, Duration::from_secs(5)).await;
    closed_within(again, Duration::from_secs(1)).await;
    assert_eq!(rp.teardowns(), 1);
    assert!(pc.svc.offering().is_none());
    assert!(!scanned(&pc).has_invite());
}

#[tokio::test(flavor = "multi_thread")]
async fn an_offered_network_nobody_joins_goes_after_a_while() {
    let rp = provider(config());
    let pc = shown("PC", offer_port(), &rp, true, Duration::from_millis(300));
    let offer = pc
        .svc
        .offer_network(&opts(&rp, fast_timeouts()))
        .await
        .unwrap();
    closed_within(offer, Duration::from_secs(5)).await;
    assert_eq!((rp.networks(), rp.teardowns()), (1, 1));
    assert!(!scanned(&pc).has_invite());
}

#[tokio::test(flavor = "multi_thread")]
async fn stopping_while_the_network_comes_up_keeps_it_from_staying() {
    let mut c = config();
    c.host_delay = Duration::from_millis(500);
    let rp = provider(c);
    let pc = shown("PC", offer_port(), &rp, true, Duration::from_secs(300));
    let ropts = opts(&rp, fast_timeouts());
    let offering = pc.svc.offer_network(&ropts);
    let stopping = async {
        tokio::time::sleep(Duration::from_millis(100)).await;
        pc.svc.stop_offering();
    };
    let (offered, ()) = tokio::join!(offering, stopping);
    assert!(offered.is_err());
    assert_eq!((rp.networks(), rp.teardowns()), (1, 1));
    assert!(pc.svc.offering().is_none());
    assert!(!scanned(&pc).has_invite());
}

#[tokio::test(flavor = "multi_thread")]
async fn hiding_while_the_network_comes_up_keeps_it_from_staying() {
    let mut c = config();
    c.host_delay = Duration::from_millis(500);
    let rp = provider(c);
    let pc = shown("PC", offer_port(), &rp, true, Duration::from_secs(300));
    let ropts = opts(&rp, fast_timeouts());
    let offering = pc.svc.offer_network(&ropts);
    let hiding = async {
        tokio::time::sleep(Duration::from_millis(100)).await;
        pc.svc.set_visible(false).unwrap();
    };
    let (offered, ()) = tokio::join!(offering, hiding);
    assert!(offered.is_err());
    assert_eq!((rp.networks(), rp.teardowns()), (1, 1));
    assert!(pc.svc.offering().is_none());
}

#[tokio::test(flavor = "multi_thread")]
async fn hiding_takes_the_offered_network_down() {
    let rp = provider(config());
    let pc = shown("PC", offer_port(), &rp, true, Duration::from_secs(300));
    let offer = pc
        .svc
        .offer_network(&opts(&rp, fast_timeouts()))
        .await
        .unwrap();
    pc.svc.set_visible(false).unwrap();
    closed_within(offer, Duration::from_secs(5)).await;
    assert_eq!(rp.teardowns(), 1);
}

#[tokio::test(flavor = "multi_thread")]
async fn a_phone_sends_over_the_network_the_qr_code_offers() {
    let (pp, rp) = (provider(config()), provider(config()));
    let port = offer_port();
    let mut pc = shown("PC", port, &rp, true, Duration::from_secs(300));
    let phone = shown("Phone", port, &pp, false, Duration::from_secs(300));
    let ropts = opts(&rp, fast_timeouts());
    let offer = pc.svc.offer_network(&ropts).await.unwrap();
    let t = scanned(&pc);
    assert!(t.has_invite());

    let dst = tempfile::tempdir().unwrap();
    let events = Rec::default();
    let req = SendRequest {
        text: Some("over the offered network".into()),
        ..SendRequest::default()
    };
    let popts = opts(&pp, fast_timeouts());
    let sending = phone.svc.send_to_target(&t, req, &popts, &events);
    let receiving = async {
        let r = pc.requests.next().await.unwrap();
        // Leaving the Receive screen now leaves the transfer alone.
        pc.svc.stop_offering();
        let out = ReceiveOptions {
            out_dir: dst.path().to_path_buf(),
            overwrite: false,
        };
        r.receive(&out, &ropts, &NoEvents, |_| async { true }).await
    };
    let (met, got) = tokio::time::timeout(Duration::from_secs(30), async {
        tokio::join!(sending, receiving)
    })
    .await
    .expect("done in time");
    assert_eq!(met.unwrap().peer.name, "PC");
    assert_eq!(
        got.unwrap().text.as_deref(),
        Some("over the offered network")
    );
    assert!(
        events.events().iter().any(|e| matches!(
            e,
            Event::Connected {
                via: Via::Direct { .. }
            }
        )),
        "{:?}",
        events.events()
    );
    assert!(events.saw(DirectStage::Joining));
    assert_eq!(pp.ways(), vec![(HostKind::WfdGroup, JoinKind::P2pJoin)]);
    // Both sides take the network down once the transfer is over.
    closed_within(offer, Duration::from_secs(5)).await;
    assert_eq!((rp.networks(), rp.teardowns()), (1, 1));
    assert_eq!((pp.networks(), pp.teardowns()), (1, 1));
}
