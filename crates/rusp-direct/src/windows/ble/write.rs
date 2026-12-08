//! Windows: handing Nearby's advert to the phones heard, for a PC whose
//! Bluetooth scans but can't advertise (Windows aborts every advert on a
//! MediaTek MT7922).
//!
//! Once the publisher failed, the advert is written to the [`GATT_ADVERT`]
//! characteristic of each phone whose connectable Rusp advert was heard
//! lately: at once when the advert changes or a phone is first heard, and
//! again every [`EVERY`]. Phones running Rusp take a write as an advert
//! heard. A phone is written to while it is heard or the writes reach it,
//! and forgotten once neither happened for [`HEARD_FOR`]. The publisher is
//! tried again now and then ([`Writes::retry`]); the writes go on while
//! there is an advert until one has advertised for a while with no failure,
//! as Windows may well abort that one too.
//!
//! The writes run on a thread of their own, one phone at a time, so
//! advertising never waits on them. The connection is held open in a GATT
//! session, which Windows connects again by itself when it drops; the
//! service is looked up once per connection, in the system's cache first,
//! and over the air when Windows closed it or the phone's services changed.
//! While this PC sends or receives the connections aren't held: each write
//! connects, so the link doesn't take airtime from Wi-Fi in between.
//! The connection and characteristic are kept while the phone is written
//! to; they are closed once it is forgotten, writes fail twice in a row, or
//! the writes stop. A phone the writes reached is tried again [`SOON`]
//! after a failure. A device without the service is left alone for
//! [`NO_SERVICE_FIRST`], doubling up to [`NO_SERVICE_FOR`]; one that fails
//! is tried again later each time, up to [`MOST_BACKOFF`].

use std::collections::HashMap;
use std::collections::hash_map::Entry;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Condvar, Mutex, Weak};
use std::thread;
use std::time::{Duration, Instant};

use rusp_core::nearby::advert::{GATT_ADVERT, GATT_SERVICE};
use windows::Devices::Bluetooth::GenericAttributeProfile::{
    GattCharacteristic, GattCommunicationStatus, GattDeviceService, GattSession, GattWriteOption,
};
use windows::Devices::Bluetooth::{
    BluetoothAddressType, BluetoothCacheMode, BluetoothConnectionStatus, BluetoothLEDevice,
};
use windows::Foundation::TypedEventHandler;
use windows::Storage::Streams::DataWriter;
use windows::Win32::Foundation::RO_E_CLOSED;
use windows::core::{GUID, IInspectable, Ref, RuntimeType};
use windows_future::{AsyncOperationCompletedHandler, IAsyncOperation};

/// How long a phone is written to after it was last heard or reached.
const HEARD_FOR: Duration = Duration::from_secs(10);
/// How often the advert is written again to each phone.
const EVERY: Duration = Duration::from_secs(3);
/// How soon a phone the writes reached is tried again after a failure, or
/// looked at again while Windows connects to it.
const SOON: Duration = Duration::from_secs(1);
/// How long a held connection that dropped is left to Windows to connect
/// again, before writing anyway.
const RECONNECT_FOR: Duration = Duration::from_secs(5);
/// How long a device without the service is first left alone: the phone
/// may have started advertising just before its service.
const NO_SERVICE_FIRST: Duration = Duration::from_secs(5);
/// The longest a device without the service is left alone.
const NO_SERVICE_FOR: Duration = Duration::from_secs(60);
/// The longest wait after failures in a row.
const MOST_BACKOFF: Duration = Duration::from_secs(30);
/// The longest wait before trying a publisher that keeps failing again.
const MOST_PUBLISHER_WAIT: Duration = Duration::from_secs(600);
/// The most phones kept track of.
const MAX_PEERS: usize = 16;
/// How long each step of connecting or writing may take.
const STEP: Duration = Duration::from_secs(8);

/// Hands the advert to the phones heard, once the publisher failed.
pub(super) struct Writes {
    state: Mutex<State>,
    /// Wakes the thread when there is something to do.
    wake: Condvar,
    /// What the thread runs: [`run`], but for tests.
    run: fn(&Arc<Writes>),
}

#[derive(Default)]
struct State {
    /// The advert to hand out; `None` while nothing is advertised.
    data: Option<Vec<u8>>,
    /// Counts the changes to `data`.
    version: u64,
    /// The number of the latest publisher: what older ones report is
    /// ignored.
    publisher: u64,
    /// Why the publisher can't advertise, and when it last failed; `None`
    /// until it first failed.
    failed: Option<(String, Instant)>,
    /// How many publishers Windows aborted since one last advertised for a
    /// while: each is tried again later than the one before.
    aborts: u32,
    /// The latest publisher says it advertises.
    advertising: bool,
    /// When a publisher first said it advertises, with no failure since.
    steady_since: Option<Instant>,
    /// The thread writing was started.
    running: bool,
    /// Why Windows stopped the advert, when it is to be advertised again
    /// rather than written, until asked.
    stopped: Option<String>,
    peers: Peers,
    /// Something changed that the thread must see.
    changed: bool,
    /// A write reached a phone, once logged.
    reached: bool,
    quit: bool,
}

impl State {
    /// The writes carry the advert.
    fn writing(&self) -> bool {
        self.running && self.failed.is_some() && self.data.is_some()
    }

    /// How long to wait before trying the publisher again, asked to wait
    /// `every`: doubling with each abort in a row, up to
    /// [`MOST_PUBLISHER_WAIT`]. Starting a publisher that Windows aborts
    /// again only stirs the adapter up, writes and all.
    fn publisher_wait(&self, every: Duration) -> Duration {
        let doublings = self.aborts.saturating_sub(1).min(8);
        every
            .saturating_mul(1 << doublings)
            .min(MOST_PUBLISHER_WAIT.max(every))
    }
}

/// What the thread is to do next.
struct Job {
    /// The advert, while the writes carry it.
    data: Option<Vec<u8>>,
    version: u64,
    /// The phones due it now.
    targets: Vec<Target>,
    /// Every phone tracked: connections to any other close.
    tracked: Vec<u64>,
    /// Whether to hold the connections open: not while this PC sends or
    /// receives.
    hold: bool,
}

impl Writes {
    pub(super) fn new() -> Arc<Writes> {
        Writes::running(run)
    }

    fn running(run: fn(&Arc<Writes>)) -> Arc<Writes> {
        Arc::new(Writes {
            state: Mutex::default(),
            wake: Condvar::new(),
            run,
        })
    }

    /// Hand out `data` from now on, in place of what was before; `None`
    /// stops the writes. Nothing is written before the publisher failed.
    pub(super) fn set(&self, data: Option<Vec<u8>>) {
        let mut st = self.state.lock().unwrap();
        if st.data != data {
            st.data = data;
            st.version += 1;
            self.changed(&mut st);
        }
    }

    /// A publisher is about to start, in place of any before: its number,
    /// for what it reports.
    pub(super) fn publisher(&self) -> u64 {
        let mut st = self.state.lock().unwrap();
        st.publisher += 1;
        st.advertising = false;
        st.stopped = None;
        st.publisher
    }

    /// Publisher `n` advertises: every device nearby hears the advert, so
    /// it no longer reaches only the phones written to. The writes go on.
    pub(super) fn advertising(&self, n: u64) {
        let mut st = self.state.lock().unwrap();
        if st.publisher != n || st.advertising {
            return;
        }
        if st.failed.is_some() {
            tracing::info!("advertising over Bluetooth again");
        }
        st.advertising = true;
        st.steady_since.get_or_insert_with(Instant::now);
    }

    /// Windows stopped publisher `n` because Bluetooth or advertising is
    /// turned off, for `why`. Writing wouldn't help: the advert is
    /// advertised again on the next refresh, once it can be.
    pub(super) fn turned_off(&self, n: u64, why: String) {
        let mut st = self.state.lock().unwrap();
        if st.publisher != n {
            return;
        }
        st.advertising = false;
        st.steady_since = None;
        st.stopped = Some(why);
    }

    /// The publisher can't advertise, for `why`: write the advert to the
    /// phones heard from now on. `n` is the publisher's number when Windows
    /// stopped one, which counts only if it is the latest. False when the
    /// writes can't run.
    pub(super) fn fall_back(self: &Arc<Self>, n: Option<u64>, why: String) -> bool {
        let mut st = self.state.lock().unwrap();
        if n.is_some_and(|n| n != st.publisher) {
            return true;
        }
        if !st.running {
            let (writes, run) = (Arc::clone(self), self.run);
            let spawned = thread::Builder::new()
                .name("rusp-ble-writes".into())
                .spawn(move || run(&writes));
            if let Err(e) = spawned {
                tracing::warn!("can't hand the Bluetooth advert to phones: {e}");
                if n.is_some() {
                    st.stopped = Some(why);
                }
                return false;
            }
            st.running = true;
        }
        if st.failed.is_none() {
            tracing::info!(
                "can't advertise over Bluetooth: {why}; writing the advert to the phones running Rusp heard instead"
            );
        }
        if n.is_some() {
            st.aborts = st.aborts.saturating_add(1);
        }
        st.failed = Some((why, Instant::now()));
        st.advertising = false;
        st.steady_since = None;
        self.changed(&mut st);
        true
    }

    /// Whether the publisher failed within `within`, longer after aborts in
    /// a row, and none advertises now, so trying it again would most likely
    /// fail too. The writes carry the advert meanwhile.
    pub(super) fn failed_within(&self, within: Duration) -> bool {
        let st = self.state.lock().unwrap();
        let within = st.publisher_wait(within);
        !st.advertising
            && st
                .failed
                .as_ref()
                .is_some_and(|(_, t)| t.elapsed() < within)
    }

    /// Asked on each refresh, at `now`. Once a publisher has advertised for
    /// `every` with no failure, advertising works again and the writes
    /// stop. Until then, gives the advert when the publisher is due another
    /// try: none advertises, and it last failed or was tried `every` ago,
    /// longer after aborts in a row. The try counts from `now`.
    pub(super) fn retry(&self, every: Duration, now: Instant) -> Option<Vec<u8>> {
        let mut st = self.state.lock().unwrap();
        if st.advertising {
            let steady = st
                .steady_since
                .is_some_and(|t| now.saturating_duration_since(t) >= every);
            if steady && st.failed.take().is_some() {
                tracing::info!(
                    "advertising over Bluetooth works again; no longer writing the advert to phones"
                );
                st.aborts = 0;
                self.changed(&mut st);
            }
            return None;
        }
        let wait = st.publisher_wait(every);
        let data = st.data.clone()?;
        let (_, at) = st.failed.as_mut()?;
        if now.saturating_duration_since(*at) < wait {
            return None;
        }
        *at = now;
        Some(data)
    }

    /// The writes carry the advert to a phone, which is forgotten unless it
    /// is heard or reached: worth hearing at full pace.
    pub(super) fn reaching(&self) -> bool {
        let st = self.state.lock().unwrap();
        st.writing() && !st.advertising && !st.peers.is_empty()
    }

    /// Why the advert reaches only the phones written to, while it does.
    pub(super) fn limited(&self) -> Option<String> {
        let st = self.state.lock().unwrap();
        st.failed
            .as_ref()
            .filter(|_| st.writing() && !st.advertising)
            .map(|(why, _)| why.clone())
    }

    /// Why Windows stopped the advert, when it is to be advertised again
    /// rather than written, once.
    pub(super) fn stopped(&self) -> Option<String> {
        self.state.lock().unwrap().stopped.take()
    }

    /// A connectable Rusp advert was heard from `addr`. `random` tells the
    /// kind of address, if Windows said.
    pub(super) fn heard(&self, addr: u64, random: Option<bool>) {
        let mut st = self.state.lock().unwrap();
        if st.writing() && st.peers.heard(addr, random, Instant::now()) {
            tracing::debug!(addr = %format_addr(addr), "heard a phone running Rusp");
            self.wake.notify_one();
        }
    }

    /// A Rusp advert other than a presence advert was heard from `addr`,
    /// which keeps it tracked if it is.
    pub(super) fn still_heard(&self, addr: u64) {
        self.state
            .lock()
            .unwrap()
            .peers
            .still_heard(addr, Instant::now());
    }

    /// Windows connected to `addr` again, holding the connection: what
    /// waits on it goes out now.
    fn reconnected(&self, addr: u64) {
        let mut st = self.state.lock().unwrap();
        if st.writing() && st.peers.reconnected(addr) {
            self.wake.notify_one();
        }
    }

    /// Stop the thread, as the radio goes.
    pub(super) fn quit(&self) {
        self.state.lock().unwrap().quit = true;
        self.wake.notify_one();
    }

    /// Let the thread see a change; the phones are forgotten once the
    /// writes stop.
    fn changed(&self, st: &mut State) {
        if !st.writing() {
            st.peers.clear();
        }
        st.changed = true;
        self.wake.notify_one();
    }

    /// Whether `version` is still the advert to hand out.
    fn current(&self, version: u64) -> bool {
        self.state.lock().unwrap().version == version
    }

    /// Wait for something to do: a change, phones due the advert, or
    /// phones forgotten. `None` once the radio is gone.
    fn next(&self) -> Option<Job> {
        let mut st = self.state.lock().unwrap();
        loop {
            if st.quit {
                return None;
            }
            let now = Instant::now();
            let forgot = st.peers.forget(now);
            let writing = st.writing();
            let targets = if writing {
                st.peers.due(st.version, now)
            } else {
                Vec::new()
            };
            if st.changed || forgot || !targets.is_empty() {
                st.changed = false;
                return Some(Job {
                    data: if writing { st.data.clone() } else { None },
                    version: st.version,
                    targets,
                    tracked: st.peers.addrs(),
                    hold: !super::busy(st.data.as_deref()),
                });
            }
            st = if st.peers.is_empty() {
                self.wake.wait(st).unwrap()
            } else {
                let until = st.peers.next_due(st.version);
                let wait = until.map_or(EVERY, |t| t.saturating_duration_since(now).min(EVERY));
                self.wake.wait_timeout(st, wait).unwrap().0
            };
        }
    }

    /// How writing `version` to `addr` went. True to keep the connection
    /// for the next try.
    fn done(&self, addr: u64, version: u64, written: Result<(), Failure>) -> bool {
        let mut st = self.state.lock().unwrap();
        let now = Instant::now();
        match written {
            Ok(()) => {
                if !st.reached {
                    tracing::info!("the Bluetooth advert reached a phone by writing");
                    st.reached = true;
                }
                st.peers.wrote(addr, version, now);
                true
            }
            // Nothing was tried: Windows is connecting again.
            Err(Failure::Down) => {
                st.peers.down(addr, now);
                true
            }
            Err(failure) => {
                let addr_text = format_addr(addr);
                let reached = st.peers.reached(addr);
                let failures = st.peers.failed(addr, &failure, now);
                // Said once per phone, until a write reaches it again. A
                // device without the service, such as a phone running an
                // older Rusp, is no news.
                if failures == Some(1) && !matches!(failure, Failure::NoService) {
                    tracing::info!(addr = %addr_text, "writing the Bluetooth advert failed: {failure}");
                } else {
                    tracing::debug!(addr = %addr_text, "writing the Bluetooth advert failed: {failure}");
                }
                // A connection that worked a moment ago is kept for one more
                // try: Windows connects it again by itself.
                reached
                    && failures == Some(1)
                    && matches!(failure, Failure::Unreachable(_) | Failure::Failed(_))
            }
        }
    }
}

/// Write the advert to the phones due it, until the radio goes.
fn run(writes: &Arc<Writes>) {
    let mut links: HashMap<u64, Link> = HashMap::new();
    while let Some(job) = writes.next() {
        links.retain(|addr, link| {
            let keep = job.data.is_some() && job.tracked.contains(addr);
            if !keep {
                link.close();
            }
            keep
        });
        for link in links.values_mut() {
            link.hold(job.hold);
        }
        let Some(data) = job.data else {
            continue;
        };
        for target in job.targets {
            // A newer advert goes out at once instead.
            if !writes.current(job.version) {
                break;
            }
            let written = write_to(writes, &mut links, target, &data, job.hold);
            let failed = written.is_err();
            if !writes.done(target.addr, job.version, written)
                && failed
                && let Some(link) = links.remove(&target.addr)
            {
                link.close();
            }
        }
    }
    for link in links.values() {
        link.close();
    }
}

/// Write `data` to `target`, connecting to it first if need be, and
/// holding the connection if `hold`. A service Windows closed meanwhile is
/// looked up again, and the write tried once more.
fn write_to(
    writes: &Arc<Writes>,
    links: &mut HashMap<u64, Link>,
    target: Target,
    data: &[u8],
    hold: bool,
) -> Result<(), Failure> {
    let link = match links.entry(target.addr) {
        Entry::Occupied(e) => e.into_mut(),
        Entry::Vacant(e) => e.insert(Link::open(target, writes, hold)?),
    };
    match link.write(data) {
        Err(Failure::Stale(why)) => {
            tracing::debug!(addr = %format_addr(target.addr), "looking the phone's service up again: {why}");
            link.refind()?;
            link.write(data)
        }
        written => written,
    }
}

// ---------------------------------------------------------------------------
// The phones heard
// ---------------------------------------------------------------------------

/// A phone to write to.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct Target {
    addr: u64,
    /// Whether its address is a random one, if Windows said.
    random: Option<bool>,
    /// Writes to it failed lately, so the system's cache of its services
    /// isn't trusted: they are looked up over the air.
    fresh: bool,
}

/// Why a write didn't reach a phone.
#[derive(Debug)]
enum Failure {
    /// The device has no rusp service: not a phone running Rusp.
    NoService,
    /// The device couldn't be reached, or didn't answer in time.
    Unreachable(&'static str),
    /// Windows closed the service it handed out, as the connection dropped
    /// or the phone's services changed.
    Stale(String),
    /// The connection held dropped and Windows is connecting it again:
    /// nothing was written, and nothing failed.
    Down,
    Failed(String),
}

impl std::fmt::Display for Failure {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Failure::NoService => f.write_str("it has no rusp service"),
            Failure::Unreachable(why) => f.write_str(why),
            Failure::Stale(why) | Failure::Failed(why) => f.write_str(why),
            Failure::Down => f.write_str("the connection dropped"),
        }
    }
}

impl From<windows::core::Error> for Failure {
    fn from(e: windows::core::Error) -> Failure {
        if e.code() == RO_E_CLOSED {
            Failure::Stale(e.to_string())
        } else {
            Failure::Failed(e.to_string())
        }
    }
}

struct Peer {
    random: Option<bool>,
    /// When it was first heard, for the log.
    heard_at: Instant,
    /// When it was last heard, or a write last reached it.
    seen: Instant,
    /// The version of the advert last written to it, and when.
    written: Option<(u64, Instant)>,
    /// Left alone until then, after a failure.
    wait_until: Option<Instant>,
    failures: u32,
    /// A write reached it, and none failed since: it is connected.
    found: bool,
}

impl Peer {
    /// When it is next due the advert of `version`: `None` for at once.
    fn due_at(&self, version: u64) -> Option<Instant> {
        let again = match self.written {
            Some((v, at)) if v == version => Some(at + EVERY),
            _ => None,
        };
        again.max(self.wait_until)
    }
}

/// The phones whose Rusp adverts were heard lately, by Bluetooth address,
/// and how writing to each went.
#[derive(Default)]
struct Peers(HashMap<u64, Peer>);

impl Peers {
    /// A Rusp advert was heard from `addr` at `now`. True for a phone not
    /// tracked before. When full, the phone heard longest ago makes room,
    /// one a write reaches last: many adverts at once can't keep a phone
    /// out.
    fn heard(&mut self, addr: u64, random: Option<bool>, now: Instant) -> bool {
        if let Some(p) = self.0.get_mut(&addr) {
            p.seen = p.seen.max(now);
            if random.is_some() {
                p.random = random;
            }
            return false;
        }
        if self.0.len() >= MAX_PEERS {
            self.forget(now);
        }
        if self.0.len() >= MAX_PEERS
            && let Some(stalest) = self
                .0
                .iter()
                .min_by_key(|(_, p)| (p.found, p.seen))
                .map(|(&a, _)| a)
        {
            self.0.remove(&stalest);
        }
        self.0.insert(
            addr,
            Peer {
                random,
                heard_at: now,
                seen: now,
                written: None,
                wait_until: None,
                failures: 0,
                found: false,
            },
        );
        true
    }

    /// `addr` was heard again at `now`, if it is tracked.
    fn still_heard(&mut self, addr: u64, now: Instant) {
        if let Some(p) = self.0.get_mut(&addr) {
            p.seen = p.seen.max(now);
        }
    }

    /// Forget the phones neither heard nor reached for [`HEARD_FOR`]. True
    /// if any were.
    fn forget(&mut self, now: Instant) -> bool {
        let before = self.0.len();
        self.0
            .retain(|_, p| now.saturating_duration_since(p.seen) < HEARD_FOR);
        self.0.len() != before
    }

    fn clear(&mut self) {
        self.0.clear();
    }

    fn is_empty(&self) -> bool {
        self.0.is_empty()
    }

    fn addrs(&self) -> Vec<u64> {
        self.0.keys().copied().collect()
    }

    /// The phones due a write of the advert's `version` at `now`, those
    /// connected first.
    fn due(&self, version: u64, now: Instant) -> Vec<Target> {
        let mut due: Vec<(&u64, &Peer)> = self
            .0
            .iter()
            .filter(|(_, p)| p.due_at(version).is_none_or(|t| t <= now))
            .collect();
        due.sort_by_key(|(addr, p)| (!p.found, **addr));
        due.into_iter()
            .map(|(&addr, p)| Target {
                addr,
                random: p.random,
                fresh: p.failures > 0,
            })
            .collect()
    }

    /// When the next phone not due yet falls due.
    fn next_due(&self, version: u64) -> Option<Instant> {
        self.0.values().filter_map(|p| p.due_at(version)).min()
    }

    /// The advert's `version` reached `addr` at `now`.
    fn wrote(&mut self, addr: u64, version: u64, now: Instant) {
        if let Some(p) = self.0.get_mut(&addr) {
            if !p.found {
                tracing::debug!(
                    addr = %format_addr(addr),
                    first = p.written.is_none(),
                    since_heard_ms = now.saturating_duration_since(p.heard_at).as_millis() as u64,
                    "writing the Bluetooth advert to a phone"
                );
            }
            p.seen = p.seen.max(now);
            p.written = Some((version, now));
            p.wait_until = None;
            p.failures = 0;
            p.found = true;
        }
    }

    /// Whether a write ever reached `addr`.
    fn reached(&self, addr: u64) -> bool {
        self.0.get(&addr).is_some_and(|p| p.written.is_some())
    }

    /// The connection to `addr` is down at `now` while Windows connects it
    /// again: looked at again [`SOON`], with no failure counted.
    fn down(&mut self, addr: u64, now: Instant) {
        if let Some(p) = self.0.get_mut(&addr) {
            p.wait_until = Some(now + SOON);
        }
    }

    /// Windows connected to `addr` again: due at once if it waited. True if
    /// it did.
    fn reconnected(&mut self, addr: u64) -> bool {
        self.0
            .get_mut(&addr)
            .is_some_and(|p| p.wait_until.take().is_some())
    }

    /// Writing to `addr` failed at `now`. Returns how many writes to it
    /// failed in a row, if it is tracked.
    fn failed(&mut self, addr: u64, how: &Failure, now: Instant) -> Option<u32> {
        let p = self.0.get_mut(&addr)?;
        p.failures = p.failures.saturating_add(1);
        let wait = match how {
            Failure::NoService => no_service_wait(p.failures),
            _ => retry_wait(p.failures, p.written.is_some()),
        };
        p.wait_until = Some(now + wait);
        p.found = false;
        Some(p.failures)
    }
}

/// How long to wait after `failures` in a row: [`EVERY`], doubling each
/// time, up to [`MOST_BACKOFF`].
fn backoff(failures: u32) -> Duration {
    let doublings = failures.saturating_sub(1).min(8);
    EVERY.saturating_mul(1 << doublings).min(MOST_BACKOFF)
}

/// How long to wait after `failures` in a row, for a phone the writes
/// `reached` before or not. A connection that worked a moment ago most
/// likely comes back at once: the first failure after one waits only
/// [`SOON`], and the backoff starts from the second.
fn retry_wait(failures: u32, reached: bool) -> Duration {
    match failures.saturating_sub(u32::from(reached)) {
        0 => SOON,
        n => backoff(n),
    }
}

/// How long to leave a device without the service alone after `failures`
/// in a row: [`NO_SERVICE_FIRST`], doubling each time, up to
/// [`NO_SERVICE_FOR`]. Only a phone running Rusp advertises connectably,
/// so its service is most likely on its way.
fn no_service_wait(failures: u32) -> Duration {
    let doublings = failures.saturating_sub(1).min(8);
    NO_SERVICE_FIRST
        .saturating_mul(1 << doublings)
        .min(NO_SERVICE_FOR)
}

fn format_addr(addr: u64) -> String {
    let b = addr.to_be_bytes();
    format!(
        "{:02x}:{:02x}:{:02x}:{:02x}:{:02x}:{:02x}",
        b[2], b[3], b[4], b[5], b[6], b[7]
    )
}

// ---------------------------------------------------------------------------
// GATT
// ---------------------------------------------------------------------------

/// A connection to a phone's advert characteristic.
struct Link {
    device: BluetoothLEDevice,
    /// Holds the connection open, and has Windows connect it again when it
    /// drops; `None` if Windows can't.
    session: Option<GattSession>,
    /// The session holds the connection now.
    held: bool,
    service: GattDeviceService,
    characteristic: GattCharacteristic,
    /// Windows said the phone's services changed: they are looked up again
    /// before the next write.
    stale: Arc<AtomicBool>,
    /// Since when the connection held is down, as last looked at.
    down_since: Option<Instant>,
    /// A write went through: the connection held was up once. Before
    /// then, a link found in the system's cache may not be connected yet,
    /// and the first write connects it.
    wrote: bool,
    /// The handlers on `device`, to remove.
    on_connection: Option<i64>,
    on_services: Option<i64>,
}

impl Link {
    /// Connect to `target` and find its advert characteristic, holding the
    /// connection if `held`. Windows' word that it connected again wakes
    /// `writes`.
    fn open(target: Target, writes: &Arc<Writes>, held: bool) -> Result<Link, Failure> {
        let start = Instant::now();
        let device = Link::device(target).inspect_err(|e| {
            tracing::debug!(addr = %format_addr(target.addr), random = ?target.random, "opening the phone failed: {e}");
        })?;
        let got_device = start.elapsed();
        // Held before the lookup, so the lookup and every write after it
        // share one connection.
        let session = session(&device, held);
        let lookup = if target.fresh {
            Lookup::Fresh
        } else {
            Lookup::CachedFirst
        };
        let (service, characteristic) = match find(&device, lookup) {
            Ok(found) => found,
            Err(e) => {
                tracing::debug!(
                    addr = %format_addr(target.addr),
                    ?lookup,
                    "looking up the rusp service failed: {e}"
                );
                if let Some(s) = &session {
                    let _ = s.Close();
                }
                let _ = device.Close();
                return Err(e);
            }
        };
        let addr = target.addr;
        let weak = Arc::downgrade(writes);
        let on_connection = device
            .ConnectionStatusChanged(&TypedEventHandler::new(
                move |device: Ref<BluetoothLEDevice>, _: Ref<IInspectable>| {
                    connection_changed(device.ok()?, addr, &weak)
                },
            ))
            .ok();
        let flag = Arc::new(AtomicBool::new(false));
        let stale = Arc::clone(&flag);
        let on_services = device
            .GattServicesChanged(&TypedEventHandler::new(
                move |_: Ref<BluetoothLEDevice>, _: Ref<IInspectable>| {
                    stale.store(true, Ordering::Relaxed);
                    Ok(())
                },
            ))
            .ok();
        tracing::debug!(
            addr = %format_addr(addr),
            device_ms = got_device.as_millis() as u64,
            lookup_ms = (start.elapsed() - got_device).as_millis() as u64,
            held = held && session.is_some(),
            connected = device.ConnectionStatus().ok() == Some(BluetoothConnectionStatus::Connected),
            max_pdu = session.as_ref().and_then(|s| s.MaxPduSize().ok()),
            "found the rusp service on a phone"
        );
        Ok(Link {
            device,
            held: held && session.is_some(),
            session,
            service,
            characteristic,
            stale: flag,
            down_since: None,
            wrote: false,
            on_connection,
            on_services,
        })
    }

    fn device(target: Target) -> Result<BluetoothLEDevice, Failure> {
        Ok(match target.random {
            Some(random) => {
                let kind = if random {
                    BluetoothAddressType::Random
                } else {
                    BluetoothAddressType::Public
                };
                wait(
                    BluetoothLEDevice::FromBluetoothAddressWithBluetoothAddressTypeAsync(
                        target.addr,
                        kind,
                    )?,
                )?
            }
            None => wait(BluetoothLEDevice::FromBluetoothAddressAsync(target.addr)?)?,
        })
    }

    /// Hold the connection open, or let it go between writes.
    fn hold(&mut self, on: bool) {
        let Some(s) = &self.session else {
            return;
        };
        if self.held != on && s.SetMaintainConnection(on).is_ok() {
            self.held = on;
            self.down_since = None;
        }
    }

    /// Write `data`. While the connection held is down after a write went
    /// through, Windows connects it again: nothing is written for up to
    /// [`RECONNECT_FOR`].
    fn write(&mut self, data: &[u8]) -> Result<(), Failure> {
        if self.wrote
            && self.held
            && self.device.ConnectionStatus()? == BluetoothConnectionStatus::Disconnected
        {
            let since = *self.down_since.get_or_insert_with(Instant::now);
            if since.elapsed() < RECONNECT_FOR {
                return Err(Failure::Down);
            }
        } else {
            self.down_since = None;
        }
        if self.stale.swap(false, Ordering::Relaxed) {
            self.refind()?;
        }
        let w = DataWriter::new()?;
        w.WriteBytes(data)?;
        let buffer = w.DetachBuffer()?;
        let result = wait(
            self.characteristic
                .WriteValueWithResultAndOptionAsync(&buffer, GattWriteOption::WriteWithResponse)?,
        )?;
        through(result.Status()?)?;
        self.wrote = true;
        Ok(())
    }

    /// Look the service and characteristic up again, as Windows closed
    /// them or the phone's services changed. Over the air: the system's
    /// cache is what may be out of date then.
    fn refind(&mut self) -> Result<(), Failure> {
        let (service, characteristic) = find(&self.device, Lookup::Fresh)?;
        let _ = self.service.Close();
        self.service = service;
        self.characteristic = characteristic;
        Ok(())
    }

    fn close(&self) {
        if let Some(token) = self.on_connection {
            let _ = self.device.RemoveConnectionStatusChanged(token);
        }
        if let Some(token) = self.on_services {
            let _ = self.device.RemoveGattServicesChanged(token);
        }
        if let Some(s) = &self.session {
            let _ = s.Close();
        }
        let _ = self.service.Close();
        let _ = self.device.Close();
    }
}

/// A session on `device` that keeps the connection up if `held`, and has
/// Windows connect it again when it drops. Without that, Windows connects
/// to a device that isn't paired only while a GATT exchange runs, and lets
/// the connection go between writes. `None` if Windows can't hold it.
fn session(device: &BluetoothLEDevice, held: bool) -> Option<GattSession> {
    let held = (|| -> Result<GattSession, Failure> {
        let session = wait(GattSession::FromDeviceIdAsync(
            &device.BluetoothDeviceId()?,
        )?)?;
        if !session.CanMaintainConnection()? {
            let _ = session.Close();
            return Err(Failure::Failed("not supported".into()));
        }
        session.SetMaintainConnection(held)?;
        Ok(session)
    })();
    match held {
        Ok(session) => Some(session),
        Err(e) => {
            tracing::debug!("can't hold the connection to a phone: {e}");
            None
        }
    }
}

/// Windows connected to `device` at `addr`, or lost it.
fn connection_changed(
    device: &BluetoothLEDevice,
    addr: u64,
    writes: &Weak<Writes>,
) -> windows::core::Result<()> {
    let connected = device.ConnectionStatus()? == BluetoothConnectionStatus::Connected;
    tracing::debug!(addr = %format_addr(addr), connected, "a phone's connection changed");
    if connected && let Some(writes) = writes.upgrade() {
        writes.reconnected(addr);
    }
    Ok(())
}

/// How to look the rusp service up.
#[derive(Debug, Clone, Copy)]
enum Lookup {
    /// In the system's cache when it has the service, which saves going
    /// over the air; over the air when it doesn't.
    CachedFirst,
    /// Over the air only: after a failure, the cache may be out of date.
    Fresh,
}

/// The rusp service on `device` and its advert characteristic.
fn find(
    device: &BluetoothLEDevice,
    lookup: Lookup,
) -> Result<(GattDeviceService, GattCharacteristic), Failure> {
    if let Lookup::CachedFirst = lookup {
        match find_in(device, BluetoothCacheMode::Cached) {
            // The phone's service may have come since the cache was filled.
            Err(e @ (Failure::NoService | Failure::Failed(_))) => {
                tracing::debug!("cached lookup failed, going over the air: {e}");
            }
            found => return found,
        }
    }
    find_in(device, BluetoothCacheMode::Uncached)
}

/// The rusp service on `device` and its advert characteristic, both looked
/// up in `mode`.
fn find_in(
    device: &BluetoothLEDevice,
    mode: BluetoothCacheMode,
) -> Result<(GattDeviceService, GattCharacteristic), Failure> {
    let services = wait(
        device.GetGattServicesForUuidWithCacheModeAsync(GUID::from_u128(GATT_SERVICE), mode)?,
    )?;
    through(services.Status()?)?;
    let mut all = services.Services()?.into_iter();
    let service = all.next().ok_or(Failure::NoService)?;
    for other in all {
        let _ = other.Close();
    }
    let characteristic = (|| {
        let found = wait(
            service
                .GetCharacteristicsForUuidWithCacheModeAsync(GUID::from_u128(GATT_ADVERT), mode)?,
        )?;
        through(found.Status()?)?;
        found
            .Characteristics()?
            .into_iter()
            .next()
            .ok_or(Failure::NoService)
    })();
    match characteristic {
        Ok(c) => Ok((service, c)),
        Err(e) => {
            let _ = service.Close();
            Err(e)
        }
    }
}

/// `Ok` for a GATT exchange that went through.
fn through(status: GattCommunicationStatus) -> Result<(), Failure> {
    let why = match status {
        GattCommunicationStatus::Success => return Ok(()),
        GattCommunicationStatus::Unreachable => return Err(Failure::Unreachable("unreachable")),
        GattCommunicationStatus::ProtocolError => "protocol error",
        GattCommunicationStatus::AccessDenied => "access denied",
        _ => "failed",
    };
    Err(Failure::Failed(why.into()))
}

/// The result of `op`, waiting up to [`STEP`] for it; it is called off
/// after that.
fn wait<T: RuntimeType + 'static>(op: IAsyncOperation<T>) -> Result<T, Failure> {
    let (tx, rx) = std::sync::mpsc::channel();
    op.SetCompleted(&AsyncOperationCompletedHandler::new(move |_, _| {
        let _ = tx.send(());
        Ok(())
    }))?;
    if rx.recv_timeout(STEP).is_err() {
        let _ = op.Cancel();
        return Err(Failure::Unreachable("timed out"));
    }
    Ok(op.GetResults()?)
}

#[cfg(test)]
mod tests {
    use super::*;

    const PHONE: u64 = 0x5a_11_22_33_44_55;
    const OTHER: u64 = 0x6b_11_22_33_44_55;

    fn due(peers: &Peers, version: u64, now: Instant) -> Vec<u64> {
        peers.due(version, now).iter().map(|t| t.addr).collect()
    }

    #[test]
    fn a_phone_gets_the_advert_at_once_then_every_few_seconds() {
        let t0 = Instant::now();
        let mut peers = Peers::default();
        assert!(peers.heard(PHONE, Some(true), t0), "new");
        assert!(!peers.heard(PHONE, None, t0), "known");
        assert_eq!(peers.due(1, t0)[0].random, Some(true), "kept");
        assert_eq!(due(&peers, 1, t0), [PHONE]);
        peers.wrote(PHONE, 1, t0);
        assert!(due(&peers, 1, t0).is_empty(), "written already");
        assert_eq!(peers.next_due(1), Some(t0 + EVERY));
        assert_eq!(due(&peers, 1, t0 + EVERY), [PHONE], "again");
        assert_eq!(due(&peers, 2, t0), [PHONE], "at once when it changes");
    }

    #[test]
    fn phones_neither_heard_nor_reached_lately_are_forgotten() {
        let t0 = Instant::now();
        let mut peers = Peers::default();
        peers.heard(PHONE, Some(true), t0);
        peers.heard(OTHER, Some(false), t0 + Duration::from_secs(5));
        assert!(!peers.forget(t0 + HEARD_FOR - Duration::from_secs(1)));
        assert!(peers.forget(t0 + HEARD_FOR));
        assert_eq!(peers.addrs(), [OTHER]);
        // Heard again: tracked afresh.
        assert!(peers.heard(PHONE, Some(true), t0 + HEARD_FOR));
    }

    #[test]
    fn a_phone_the_writes_reach_stays_without_being_heard() {
        let t0 = Instant::now();
        let mut peers = Peers::default();
        peers.heard(PHONE, None, t0);
        peers.wrote(PHONE, 1, t0 + Duration::from_secs(8));
        assert!(!peers.forget(t0 + HEARD_FOR), "reached lately");
        // A failed write doesn't count.
        peers.failed(
            PHONE,
            &Failure::Failed("unreachable".into()),
            t0 + HEARD_FOR,
        );
        assert!(peers.forget(t0 + Duration::from_secs(18)));
        assert!(peers.is_empty());
    }

    #[test]
    fn connected_phones_go_first() {
        let t0 = Instant::now();
        let mut peers = Peers::default();
        peers.heard(PHONE, None, t0);
        peers.heard(OTHER, None, t0);
        assert_eq!(due(&peers, 1, t0), [PHONE, OTHER]);
        peers.wrote(OTHER, 1, t0);
        assert_eq!(due(&peers, 2, t0), [OTHER, PHONE]);
    }

    #[test]
    fn a_device_without_the_service_is_left_alone_for_a_while() {
        assert_eq!(no_service_wait(1), NO_SERVICE_FIRST);
        assert_eq!(no_service_wait(2), NO_SERVICE_FIRST * 2);
        assert_eq!(no_service_wait(10), NO_SERVICE_FOR);
        assert_eq!(no_service_wait(u32::MAX), NO_SERVICE_FOR);
        let t0 = Instant::now();
        let mut peers = Peers::default();
        peers.heard(PHONE, Some(false), t0);
        peers.failed(PHONE, &Failure::NoService, t0);
        let later = t0 + NO_SERVICE_FIRST - Duration::from_secs(1);
        peers.heard(PHONE, Some(false), later);
        assert!(due(&peers, 1, later).is_empty());
        assert!(due(&peers, 2, later).is_empty(), "even with a new advert");
        let again = t0 + NO_SERVICE_FIRST;
        assert_eq!(due(&peers, 1, again), [PHONE]);
        assert!(peers.due(1, again)[0].fresh, "looked up over the air");
        peers.failed(PHONE, &Failure::NoService, again);
        assert_eq!(peers.next_due(1), Some(again + NO_SERVICE_FIRST * 2));
    }

    #[test]
    fn failures_back_off_and_a_write_that_works_resets() {
        assert_eq!(backoff(1), EVERY);
        assert_eq!(backoff(2), EVERY * 2);
        assert_eq!(backoff(3), EVERY * 4);
        assert_eq!(backoff(10), MOST_BACKOFF);
        assert_eq!(backoff(u32::MAX), MOST_BACKOFF);
        let t0 = Instant::now();
        let mut peers = Peers::default();
        peers.heard(PHONE, Some(true), t0);
        assert!(!peers.due(1, t0)[0].fresh, "the cache is tried first");
        let failed = Failure::Unreachable("unreachable");
        assert_eq!(peers.failed(PHONE, &failed, t0), Some(1));
        assert_eq!(peers.failed(PHONE, &failed, t0), Some(2));
        assert_eq!(peers.failed(OTHER, &failed, t0), None, "not tracked");
        assert!(due(&peers, 2, t0 + EVERY).is_empty(), "waits twice as long");
        assert_eq!(due(&peers, 2, t0 + EVERY * 2), [PHONE]);
        peers.wrote(PHONE, 2, t0 + EVERY * 2);
        assert!(!peers.due(3, t0 + EVERY * 2)[0].fresh, "counted anew");
    }

    #[test]
    fn a_phone_the_writes_reached_is_tried_again_soon_after_a_failure() {
        assert_eq!(retry_wait(1, false), EVERY);
        assert_eq!(retry_wait(1, true), SOON);
        assert_eq!(retry_wait(2, true), EVERY);
        assert_eq!(retry_wait(3, true), EVERY * 2);
        let t0 = Instant::now();
        let mut peers = Peers::default();
        peers.heard(PHONE, Some(false), t0);
        assert!(!peers.reached(PHONE));
        peers.wrote(PHONE, 1, t0);
        assert!(peers.reached(PHONE));
        let t1 = t0 + EVERY;
        let failed = Failure::Unreachable("unreachable");
        assert_eq!(peers.failed(PHONE, &failed, t1), Some(1));
        assert_eq!(peers.next_due(1), Some(t1 + SOON), "not after EVERY");
        assert_eq!(peers.failed(PHONE, &failed, t1 + SOON), Some(2));
        assert_eq!(peers.next_due(1), Some(t1 + SOON + EVERY), "backs off");
    }

    #[test]
    fn a_dropped_connection_is_waited_on_without_failing() {
        let t0 = Instant::now();
        let mut peers = Peers::default();
        peers.heard(PHONE, Some(false), t0);
        peers.wrote(PHONE, 1, t0);
        let t1 = t0 + EVERY;
        peers.down(PHONE, t1);
        assert!(due(&peers, 1, t1).is_empty(), "Windows connects it again");
        assert_eq!(peers.next_due(1), Some(t1 + SOON));
        assert!(!peers.due(1, t1 + SOON)[0].fresh, "nothing failed");
        // It connected again before then: due at once.
        assert!(peers.reconnected(PHONE));
        assert_eq!(due(&peers, 1, t1), [PHONE]);
        assert!(!peers.reconnected(PHONE), "nothing waits on it");
        assert!(!peers.reconnected(OTHER), "not tracked");
        // Down, it isn't reached: forgotten once it isn't heard either.
        peers.down(PHONE, t1);
        assert!(peers.forget(t0 + HEARD_FOR));
    }

    #[test]
    fn a_connection_that_worked_is_kept_for_one_more_try() {
        let writes = Writes::running(|_| {});
        writes.set(Some(b"RB\x10".to_vec()));
        assert!(writes.fall_back(None, "can't advertise".into()));
        writes.heard(PHONE, Some(false));
        let unreachable = || Err(Failure::Unreachable("unreachable"));
        assert!(!writes.done(PHONE, 1, unreachable()), "never reached");
        assert!(writes.done(PHONE, 1, Ok(())));
        assert!(writes.done(PHONE, 1, Err(Failure::Down)), "not a failure");
        assert!(writes.done(PHONE, 1, unreachable()), "kept once");
        assert!(!writes.done(PHONE, 1, unreachable()), "twice in a row");
        assert!(writes.done(PHONE, 1, Ok(())));
        let closed = Err(Failure::Stale("closed".into()));
        assert!(!writes.done(PHONE, 1, closed), "looked up again already");
        assert!(writes.done(PHONE, 1, Ok(())));
        assert!(!writes.done(PHONE, 1, Err(Failure::NoService)));
        writes.quit();
    }

    #[test]
    fn a_closed_object_is_told_apart() {
        let closed = windows::core::Error::from_hresult(RO_E_CLOSED);
        assert!(matches!(Failure::from(closed), Failure::Stale(_)));
        let other =
            windows::core::Error::from_hresult(windows::core::HRESULT(0x8000_4005_u32 as i32));
        assert!(matches!(Failure::from(other), Failure::Failed(_)));
    }

    #[test]
    fn a_publisher_windows_keeps_aborting_is_tried_less_often() {
        let every = Duration::from_secs(60);
        let writes = Writes::running(|_| {});
        writes.set(Some(b"RB\x10".to_vec()));
        let wait = || writes.state.lock().unwrap().publisher_wait(every);
        assert_eq!(wait(), every, "never aborted");
        let first = writes.publisher();
        assert!(writes.fall_back(Some(first), "aborted".into()));
        assert_eq!(wait(), every);
        let second = writes.publisher();
        assert!(writes.fall_back(Some(second), "aborted".into()));
        assert_eq!(wait(), every * 2);
        assert!(writes.failed_within(every + Duration::from_secs(1)));
        let t0 = Instant::now();
        assert_eq!(writes.retry(every, t0 + every), None, "not due yet");
        assert!(writes.retry(every, t0 + every * 2).is_some());
        // Superseded, or failing before it started: not an abort.
        assert!(writes.fall_back(Some(first), "late".into()));
        assert!(writes.fall_back(None, "can't start".into()));
        assert_eq!(wait(), every * 2);
        for _ in 0..20 {
            let n = writes.publisher();
            writes.fall_back(Some(n), "aborted".into());
        }
        assert_eq!(wait(), MOST_PUBLISHER_WAIT);
        // Trusted once one advertises for a while: tried at once again.
        let n = writes.publisher();
        writes.advertising(n);
        assert_eq!(writes.retry(every, Instant::now() + every), None);
        assert_eq!(wait(), every);
        writes.quit();
    }

    #[test]
    fn only_so_many_phones_are_tracked() {
        let t0 = Instant::now();
        let mut peers = Peers::default();
        for addr in 0..MAX_PEERS as u64 {
            assert!(peers.heard(addr, None, t0 + Duration::from_millis(addr)));
        }
        // Full: the one heard longest ago makes room, unless a write
        // reaches it.
        peers.wrote(0, 1, t0);
        assert!(peers.heard(PHONE, None, t0 + EVERY));
        assert_eq!(peers.0.len(), MAX_PEERS);
        assert!(peers.0.contains_key(&0), "reached, so kept");
        assert!(!peers.0.contains_key(&1), "heard longest ago");
        // Heard asking for a link, it stays.
        peers.still_heard(PHONE, t0 + HEARD_FOR);
        peers.still_heard(OTHER, t0 + HEARD_FOR);
        assert!(!peers.0.contains_key(&OTHER), "only one tracked stays");
        // Room is made from those no longer heard.
        assert!(peers.heard(OTHER, None, t0 + EVERY + HEARD_FOR));
        assert_eq!(peers.addrs().len(), 2);
        assert!(peers.0.contains_key(&PHONE));
    }

    #[test]
    fn the_writes_carry_the_advert_once_the_publisher_failed() {
        // No thread writing: nothing goes over the air.
        let writes = Writes::running(|_| {});
        writes.set(Some(b"RB\x10".to_vec()));
        let first = writes.publisher();
        writes.advertising(first);
        writes.heard(PHONE, None);
        assert_eq!(writes.limited(), None, "the publisher hasn't failed");
        assert!(writes.state.lock().unwrap().peers.is_empty(), "not tracked");

        assert!(writes.fall_back(Some(first), "aborted".into()));
        assert_eq!(writes.limited().as_deref(), Some("aborted"));
        assert!(writes.failed_within(Duration::from_secs(60)));
        writes.heard(PHONE, Some(true));
        assert_eq!(writes.state.lock().unwrap().peers.addrs(), [PHONE]);

        // Only the latest publisher counts.
        let second = writes.publisher();
        writes.advertising(first);
        assert!(writes.limited().is_some(), "an older publisher");
        writes.advertising(second);
        assert_eq!(writes.limited(), None, "every device hears it again");
        assert_eq!(
            writes.state.lock().unwrap().peers.addrs(),
            [PHONE],
            "still written to"
        );
        assert!(writes.fall_back(Some(first), "late".into()));
        assert_eq!(writes.limited(), None, "an older publisher");
        assert!(writes.fall_back(Some(second), "aborted again".into()));
        assert_eq!(writes.limited().as_deref(), Some("aborted again"));

        // Nothing to hand out: nothing limited, and no phones tracked.
        assert!(writes.fall_back(None, "can't advertise".into()));
        writes.set(None);
        assert_eq!(writes.limited(), None);
        writes.heard(PHONE, None);
        assert!(writes.state.lock().unwrap().peers.is_empty());
        writes.set(Some(b"RB\x11".to_vec()));
        assert_eq!(writes.limited().as_deref(), Some("can't advertise"));
        assert_eq!(writes.stopped(), None, "the writes carry it");
        writes.quit();
    }

    #[test]
    fn connections_are_held_only_while_this_pc_neither_sends_nor_receives() {
        use rusp_core::Platform;
        use rusp_core::nearby::advert::{Advert, Caps};
        let presence = |busy| {
            Advert::Presence {
                tag: [0; 4],
                platform: Platform::Windows,
                caps: Caps {
                    busy,
                    ..Caps::default()
                },
                name: "PC".into(),
            }
            .encode()
        };
        let writes = Writes::running(|_| {});
        assert!(writes.fall_back(None, "can't advertise".into()));
        writes.set(Some(presence(false)));
        assert!(!writes.reaching(), "no phone to reach yet");
        writes.heard(PHONE, Some(true));
        assert!(writes.reaching());
        assert!(writes.next().unwrap().hold);
        writes.set(Some(presence(true)));
        assert!(!writes.next().unwrap().hold, "sending or receiving");
        writes.quit();
    }

    #[test]
    fn an_advert_stopped_as_bluetooth_turns_off_is_advertised_again_not_written() {
        let writes = Writes::running(|_| {});
        writes.set(Some(b"RB\x10".to_vec()));
        let first = writes.publisher();
        writes.advertising(first);
        writes.turned_off(first, "Bluetooth is off".into());
        assert_eq!(writes.stopped().as_deref(), Some("Bluetooth is off"));
        assert_eq!(writes.stopped(), None, "said once");
        assert_eq!(writes.limited(), None);
        assert!(
            !writes.failed_within(Duration::from_secs(60)),
            "tried at once"
        );
        assert!(!writes.state.lock().unwrap().running, "nothing written");
        writes.heard(PHONE, Some(true));
        assert!(writes.state.lock().unwrap().peers.is_empty());

        // Only the latest publisher counts.
        let second = writes.publisher();
        writes.turned_off(first, "late".into());
        assert_eq!(writes.stopped(), None);
        writes.turned_off(second, "Bluetooth is off".into());
        assert!(writes.stopped().is_some());
        writes.quit();
    }

    #[test]
    fn a_publisher_that_failed_is_tried_again_and_trusted_once_it_advertises() {
        let every = Duration::from_secs(60);
        let t0 = Instant::now();
        let writes = Writes::running(|_| {});
        writes.set(Some(b"RB\x10".to_vec()));
        let first = writes.publisher();
        assert_eq!(writes.retry(every, t0 + every), None, "never failed");
        assert!(writes.fall_back(Some(first), "aborted".into()));
        assert!(writes.failed_within(every));
        assert_eq!(writes.retry(every, t0), None, "not due yet");

        // Due even though the advert never changed, then not again at once.
        let due = t0 + every * 2;
        assert_eq!(writes.retry(every, due).as_deref(), Some(&b"RB\x10"[..]));
        assert_eq!(writes.retry(every, due), None, "just tried");
        assert_eq!(
            writes.retry(every, due + every).as_deref(),
            Some(&b"RB\x10"[..])
        );

        // It advertises: the writes go on for a while, then stop.
        let second = writes.publisher();
        writes.advertising(second);
        assert!(!writes.failed_within(every), "a publisher advertises");
        writes.heard(PHONE, Some(true));
        assert_eq!(writes.state.lock().unwrap().peers.addrs(), [PHONE]);
        assert_eq!(writes.retry(every, Instant::now()), None);
        assert!(
            writes.state.lock().unwrap().failed.is_some(),
            "not trusted yet"
        );
        assert_eq!(writes.retry(every, Instant::now() + every), None);
        assert!(writes.state.lock().unwrap().failed.is_none(), "trusted");
        assert!(writes.state.lock().unwrap().peers.is_empty(), "no writes");
        assert_eq!(writes.limited(), None);

        // Windows aborts it later after all: written again.
        assert!(writes.fall_back(Some(second), "aborted again".into()));
        assert_eq!(writes.limited().as_deref(), Some("aborted again"));
        // Nothing to hand out: nothing to try.
        writes.set(None);
        assert_eq!(writes.retry(every, Instant::now() + every * 2), None);
        writes.quit();
    }

    #[test]
    fn addresses_print_like_the_system_shows_them() {
        assert_eq!(format_addr(0x5a_11_22_33_44_55), "5a:11:22:33:44:55");
    }
}
