//! Nearby devices over Bluetooth LE, for devices that share no network.
//!
//! While the device is visible it advertises a [`Presence`](Advert::Presence)
//! advert, and while it is visible or scanning it listens for adverts. Devices
//! heard only over Bluetooth join the list without an address. Tapping one
//! brings up a Wi-Fi Direct network between the two ([`reach`]): the tapping
//! device hosts and advertises a [`Join`](Advert::Join) for the other, or, when
//! only the other can host what this one joins, asks it to with a
//! [`Host`](Advert::Host) and joins the network it answers with. On that
//! network the device is found by presence and dialed like any other, and the
//! handshake and check number run unchanged.
//!
//! A visible device that hears a request for itself joins or hosts as asked,
//! one at a time, and keeps that network until the transfer over it ends, or
//! for [`UNUSED`] if none starts. Anyone nearby can ask, so each network that
//! goes unused makes it wait longer before it answers again ([`quiet`]). A
//! device that only takes transfers from known devices isn't listed by others
//! over Bluetooth, so it doesn't advertise or answer there at all.

use std::collections::HashMap;
use std::net::IpAddr;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use tokio::sync::{broadcast, mpsc, watch};
use tokio::task::AbortHandle;
use tokio::time::{Instant, interval_at, sleep, timeout};

use super::advert::{self, Advert, Caps, Network, Tag, Who};
use super::radio::{RadioHandle, RadioState};
use super::{Device, NearbyMode, Shared, presence};
use crate::direct::{
    Band, DirectHandle, DirectPlan, HostKind, HostedLink, JoinKind, JoinedLink, LinkCredentials,
    LinkInfo, Perm, Side,
};
use crate::error::{Error, Result};
use crate::events::{DirectStage, Event, EventSink};
use crate::protocol::Platform;

/// How long a device heard over Bluetooth stays listed without being heard again.
const HEARD_FOR: Duration = Duration::from_secs(10);
/// How often the presence advert is brought up to date.
const REFRESH: Duration = Duration::from_secs(3);
/// How long a network brought up for an incoming request waits for the
/// transfer over it to start.
pub(crate) const UNUSED: Duration = Duration::from_secs(40);
/// After an incoming request's network went, requests are ignored at least
/// this long.
const QUIET: Duration = Duration::from_secs(5);
/// The longest requests are ignored, after many networks in a row went
/// unused.
const MOST_QUIET: Duration = Duration::from_secs(600);
/// How long the tapping device waits for the other to answer a `HOST`.
const ANSWER_WITHIN: Duration = Duration::from_secs(20);
/// How long the tapping device looks for the other on the new network.
const FIND_WITHIN: Duration = Duration::from_secs(20);

/// A device heard over Bluetooth.
#[derive(Debug, Clone)]
struct Heard {
    platform: Platform,
    caps: Caps,
    name: String,
    at: Instant,
}

/// What a device heard only over Bluetooth needs to be reached.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct BleHint {
    pub(crate) tag: Tag,
    pub(crate) caps: Caps,
}

#[derive(Default)]
struct State {
    /// Scans running, and sends waiting on an answer.
    listeners: usize,
    /// Reads what the radio hears.
    task: Option<AbortHandle>,
    /// Brings the radio up to date now and then, while findable or
    /// listening.
    ticker: Option<AbortHandle>,
    /// What is advertised in place of the presence advert while a link is
    /// being set up.
    request: Option<Vec<u8>>,
    /// What the radio advertises now.
    advertised: Option<Vec<u8>>,
    /// A network brought up for an incoming request.
    incoming: Option<AbortHandle>,
    quiet_until: Option<Instant>,
    /// Networks for incoming requests that went unused, in a row.
    unused: u32,
    /// Why Bluetooth isn't working, once said.
    warned: bool,
    /// When the advert last started.
    advertised_at: Option<Instant>,
    /// Why this device can't be found over Bluetooth now, for the user.
    problem: Option<String>,
    /// The problem is the radio not being ready.
    unready: bool,
}

pub(crate) struct Bluetooth {
    radio: RadioHandle,
    heard: Mutex<HashMap<Tag, Heard>>,
    state: Mutex<State>,
    /// `JOIN`s addressed to this device, for a send that asked for one.
    joins: broadcast::Sender<Network>,
}

impl Bluetooth {
    pub(crate) fn new(radio: RadioHandle) -> Bluetooth {
        Bluetooth {
            radio,
            heard: Mutex::default(),
            state: Mutex::default(),
            joins: broadcast::channel(4).0,
        }
    }

    /// Why this device can't be found over Bluetooth now, if it can't.
    pub(crate) fn problem(&self) -> Option<String> {
        self.state.lock().unwrap().problem.clone()
    }

    /// Why only some devices can find this one over Bluetooth now, if so.
    pub(crate) fn limited(&self) -> Option<String> {
        let advertising = self.state.lock().unwrap().advertised.is_some();
        advertising.then(|| self.radio.0.advert_limited()).flatten()
    }

    pub(crate) fn radio_state(&self) -> RadioState {
        self.radio.0.state()
    }

    pub(crate) async fn request_permission(&self) -> Perm {
        self.radio.0.request_permission().await
    }
}

/// What this device can do towards a link set up over Bluetooth.
pub(super) fn own_caps(shared: &Shared, direct: Option<&DirectHandle>) -> Caps {
    Caps {
        busy: shared.slot.busy(),
        known_only: shared.mode() == NearbyMode::Known,
        ..link_caps(direct)
    }
}

/// The links `direct` can host and join, and nothing else.
pub(super) fn link_caps(direct: Option<&DirectHandle>) -> Caps {
    let mut caps = Caps::default();
    if let Some(d) = direct {
        let dc = d.0.caps();
        if dc.blocked.is_none() && !matches!(dc.perm, Perm::Denied) {
            caps.host_group = dc.host.contains(&HostKind::WfdGroup);
            caps.host_paired = dc.host.contains(&HostKind::WinGroup);
            caps.join_group = dc.join.contains(&JoinKind::P2pJoin);
            caps.join_paired = dc.join.contains(&JoinKind::P2pPair);
        }
    }
    caps
}

/// What the device tagged `tag` said it can do, if it was heard lately.
pub(super) fn heard_caps(shared: &Shared, tag: Tag) -> Option<Caps> {
    let bt = shared.bluetooth.as_ref()?;
    bt.heard.lock().unwrap().get(&tag).map(|h| h.caps)
}

/// Whether a network for a request over Bluetooth is up or being set up.
pub(super) fn linking(shared: &Shared) -> bool {
    shared.bluetooth.as_ref().is_some_and(|bt| {
        let st = bt.state.lock().unwrap();
        st.incoming.as_ref().is_some_and(|t| !t.is_finished())
    })
}

fn own_tag(shared: &Shared) -> Tag {
    advert::tag_of(&shared.instance)
}

/// Bring the radio in line with what is wanted: listen while findable or
/// while something waits on it, and advertise a pending request, else the
/// presence advert while findable. Findable is visible to everyone: others
/// don't list a known-only device heard over Bluetooth.
pub(crate) fn refresh(shared: &Arc<Shared>) {
    let Some(bt) = &shared.bluetooth else {
        return;
    };
    let visible = shared.visible.lock().unwrap().is_some();
    let findable = visible && shared.mode() != NearbyMode::Known;
    let radio = bt.radio.0.state();
    let ready = radio == RadioState::Ready;
    let direct = shared.direct();
    let mut st = bt.state.lock().unwrap();
    if ready && std::mem::take(&mut st.unready) {
        // Back on: a failure from now on says so anew.
        st.problem = None;
    }
    let presence = || {
        let caps = own_caps(shared, direct.as_ref());
        let name = if caps.known_only {
            String::new()
        } else {
            shared.name()
        };
        Advert::Presence {
            tag: own_tag(shared),
            platform: shared.platform,
            caps,
            name,
        }
        .encode()
    };
    let want_ad = if ready {
        st.request.clone().or_else(|| findable.then(presence))
    } else {
        None
    };
    if st.advertised.is_some() {
        match bt.radio.0.advert_stopped() {
            Some(why) => {
                if !st.warned {
                    tracing::info!("can't advertise over Bluetooth: {why}");
                    st.warned = true;
                }
                st.problem = Some(why);
                st.advertised = None;
            }
            // Up for a while: whatever stopped it before is gone.
            None if st.advertised_at.is_some_and(|t| t.elapsed() >= REFRESH) => {
                st.problem = None;
            }
            None => {}
        }
    }
    if want_ad != st.advertised {
        match bt.radio.0.advertise(want_ad.clone()) {
            Ok(()) => {
                st.advertised = want_ad;
                st.advertised_at = Some(Instant::now());
            }
            Err(e) => {
                if !st.warned {
                    tracing::info!("can't advertise over Bluetooth: {e}");
                    st.warned = true;
                }
                st.problem = Some(e.to_string());
                st.advertised = None;
            }
        }
    }
    if !findable {
        // A new showing starts with a clean note.
        st.problem = None;
        st.unready = false;
        st.warned = false;
    } else if !ready {
        st.problem = Some(not_ready(&radio));
        st.unready = true;
    }
    let wanted = findable || st.listeners > 0;
    let listen = ready && wanted;
    bt.radio.0.listening(ready && st.listeners > 0);
    // A scan the radio ended counts as none.
    let scanning = st.task.as_ref().filter(|t| !t.is_finished());
    match (scanning, listen) {
        (None, true) => {
            let (tx, rx) = mpsc::unbounded_channel();
            match bt.radio.0.scan(tx) {
                Ok(()) => {
                    let _rt = shared.rt.enter();
                    st.task = Some(shared.rt.spawn(hear(Arc::clone(shared), rx)).abort_handle());
                }
                Err(e) => {
                    if !st.warned {
                        tracing::info!("can't scan over Bluetooth: {e}");
                        st.warned = true;
                    }
                }
            }
        }
        (Some(_), false) => {
            bt.radio.0.stop_scan();
            if let Some(t) = st.task.take() {
                t.abort();
            }
            bt.heard.lock().unwrap().clear();
        }
        _ => {}
    }
    // Kept up whether the radio is ready or not: nothing says when
    // Bluetooth comes back on.
    match (&st.ticker, wanted) {
        (None, true) => {
            let _rt = shared.rt.enter();
            st.ticker = Some(shared.rt.spawn(tick(Arc::clone(shared))).abort_handle());
        }
        (Some(_), false) => {
            if let Some(t) = st.ticker.take() {
                t.abort();
            }
        }
        _ => {}
    }
}

/// Why a radio that isn't ready can't be used, for the user.
fn not_ready(state: &RadioState) -> String {
    match state {
        RadioState::Unavailable(why) => why.clone(),
        RadioState::Permission(_) => "Rusp isn't allowed to use Bluetooth".into(),
        RadioState::Ready => String::new(),
    }
}

/// Stop everything, as the service goes.
pub(crate) fn shut(shared: &Shared) {
    let Some(bt) = &shared.bluetooth else {
        return;
    };
    let mut st = bt.state.lock().unwrap();
    if st.advertised.take().is_some() {
        let _ = bt.radio.0.advertise(None);
    }
    if let Some(t) = st.task.take() {
        bt.radio.0.stop_scan();
        t.abort();
    }
    if let Some(t) = st.ticker.take() {
        t.abort();
    }
    if let Some(t) = st.incoming.take() {
        t.abort();
    }
}

/// Keeps the radio listening while held: a scan, or a send waiting on an
/// answer.
pub(crate) struct Listening(Arc<Shared>);

impl Listening {
    pub(crate) fn start(shared: &Arc<Shared>) -> Option<Listening> {
        let bt = shared.bluetooth.as_ref()?;
        bt.state.lock().unwrap().listeners += 1;
        refresh(shared);
        Some(Listening(Arc::clone(shared)))
    }
}

impl Drop for Listening {
    fn drop(&mut self) {
        if let Some(bt) = &self.0.bluetooth {
            let mut st = bt.state.lock().unwrap();
            st.listeners = st.listeners.saturating_sub(1);
        }
        refresh(&self.0);
    }
}

/// Advertises a request in place of the presence advert while held.
struct Requesting(Arc<Shared>);

impl Requesting {
    fn start(shared: &Arc<Shared>, advert: &Advert) -> Requesting {
        if let Some(bt) = &shared.bluetooth {
            bt.state.lock().unwrap().request = Some(advert.encode());
        }
        refresh(shared);
        Requesting(Arc::clone(shared))
    }
}

impl Drop for Requesting {
    fn drop(&mut self) {
        if let Some(bt) = &self.0.bluetooth {
            bt.state.lock().unwrap().request = None;
        }
        refresh(&self.0);
    }
}

/// Read what the radio hears.
async fn hear(shared: Arc<Shared>, mut rx: mpsc::UnboundedReceiver<Vec<u8>>) {
    let Some(bt) = &shared.bluetooth else {
        return;
    };
    let own = own_tag(&shared);
    while let Some(data) = rx.recv().await {
        match Advert::decode(&data) {
            Some(Advert::Presence {
                tag,
                platform,
                caps,
                name,
            }) if tag != own => {
                let at = Instant::now();
                let h = Heard {
                    platform,
                    caps,
                    name,
                    at,
                };
                note_heard(&mut bt.heard.lock().unwrap(), tag, h);
            }
            Some(Advert::Join { target, network }) if target == own => {
                // A send of this device's own that asked for it, or else a
                // request to join.
                if bt.joins.send(network.clone()).is_err() {
                    incoming(&shared, Incoming::Join(network));
                }
            }
            Some(Advert::Host { target, from, caps }) if target == own => {
                incoming(&shared, Incoming::Host { from, caps });
            }
            _ => {}
        }
    }
}

/// Keep `h`, heard from `tag`. When full, the one heard longest ago makes
/// room, so many adverts at once can't keep a device out for good.
fn note_heard(heard: &mut HashMap<Tag, Heard>, tag: Tag, h: Heard) {
    if heard.len() >= presence::MAX_SEEN && !heard.contains_key(&tag) {
        let oldest = heard.iter().min_by_key(|(_, h)| h.at).map(|(t, _)| *t);
        if let Some(t) = oldest {
            heard.remove(&t);
        }
    }
    heard.insert(tag, h);
}

/// Keep the radio and the devices heard up to date: an advert can stop,
/// and Bluetooth come back on, without a word.
async fn tick(shared: Arc<Shared>) {
    let Some(bt) = &shared.bluetooth else {
        return;
    };
    let mut tick = interval_at(Instant::now() + REFRESH, REFRESH);
    loop {
        tick.tick().await;
        bt.heard
            .lock()
            .unwrap()
            .retain(|_, h| h.at.elapsed() < HEARD_FOR);
        refresh(&shared);
    }
}

/// Devices heard over Bluetooth and not in `lan`, the ones presence found,
/// for the list.
pub(crate) fn devices(shared: &Shared, lan: &[Device]) -> Vec<Device> {
    let Some(bt) = &shared.bluetooth else {
        return Vec::new();
    };
    let heard = bt.heard.lock().unwrap();
    heard
        .iter()
        .filter(|(tag, _)| !lan.iter().any(|d| advert::tag_of(&d.instance) == **tag))
        // Its name is its own to tell: a known-only device stays out.
        .filter(|(_, h)| !h.caps.known_only)
        .map(|(tag, h)| {
            let mut instance = [0u8; 16];
            instance[..4].copy_from_slice(tag);
            let name = crate::identity::sanitize_name(&h.name);
            Device {
                id: format!("bt-{}", crate::util::to_hex(tag)),
                name: if name.is_empty() {
                    "Unnamed device".into()
                } else {
                    name
                },
                platform: h.platform,
                key_id: [0; 8],
                remembered: false,
                busy: h.caps.busy,
                bluetooth: true,
                instance,
                addrs: Vec::new(),
                ble: Some(BleHint {
                    tag: *tag,
                    caps: h.caps,
                }),
            }
        })
        .collect()
}

// ---------------------------------------------------------------------------
// Networks
// ---------------------------------------------------------------------------

/// A network brought up or joined for a link over Bluetooth.
pub(crate) enum Held {
    Hosted(Box<dyn HostedLink>),
    Joined(Box<dyn JoinedLink>),
}

impl Held {
    pub(crate) fn local_ips(&self) -> Vec<IpAddr> {
        match self {
            Held::Hosted(l) => l.local_ips(),
            Held::Joined(l) => l.local_ips(),
        }
    }

    pub(crate) fn info(&self) -> LinkInfo {
        match self {
            Held::Hosted(l) => l.info(),
            Held::Joined(l) => l.info(),
        }
    }

    pub(crate) async fn close(self) {
        let closing = match self {
            Held::Hosted(l) => l.close(),
            Held::Joined(l) => l.close(),
        };
        let _ = timeout(crate::direct::invite::CLOSE_WITHIN, closing).await;
    }
}

fn plan(host_kind: HostKind) -> DirectPlan {
    DirectPlan {
        generation: 0,
        host: Side::Sender,
        host_kind,
        join_kind: match host_kind {
            HostKind::WinGroup => JoinKind::P2pPair,
            _ => JoinKind::P2pJoin,
        },
        band: Band::FiveGhz,
        freq_mhz: None,
        leaves: false,
    }
}

/// Bring up a network of `kind`, and say how to join it.
async fn host(direct: &DirectHandle, kind: HostKind) -> Result<(Held, Network)> {
    let plan = plan(kind);
    let limit = direct_timeouts().host;
    match kind {
        HostKind::WfdGroup => {
            let seed: [u8; 12] = rand::random();
            let creds = LinkCredentials {
                band: plan.band,
                ..advert::seed_credentials(&seed, None)
            };
            let link = timeout(limit, direct.0.host(&plan, creds))
                .await
                .map_err(|_| Error::Input("bringing up the network took too long".into()))??;
            let freq_mhz = link.info().freq_mhz;
            Ok((Held::Hosted(link), Network::Group { freq_mhz, seed }))
        }
        _ => {
            let creds = LinkCredentials::generate(&plan);
            let link = timeout(limit, direct.0.host(&plan, creds))
                .await
                .map_err(|_| Error::Input("bringing up the network took too long".into()))??;
            let owner = link.owner().unwrap_or_default();
            let network = match owner.addr.as_deref().and_then(parse_mac) {
                Some(mac) => Network::PairedByAddr(mac),
                None if !owner.name.is_empty() => Network::PairedByName(owner.name),
                None => return Err(Error::Input("the network has no name to find it by".into())),
            };
            Ok((Held::Hosted(link), network))
        }
    }
}

/// Join the network `network` describes.
async fn join(direct: &DirectHandle, network: &Network) -> Result<Held> {
    let (kind, creds) = match network {
        Network::Group { freq_mhz, seed } => (
            HostKind::WfdGroup,
            advert::seed_credentials(seed, *freq_mhz),
        ),
        Network::PairedByName(name) => (
            HostKind::WinGroup,
            LinkCredentials {
                owner_name: Some(name.clone()),
                ..paired_credentials()
            },
        ),
        Network::PairedByAddr(mac) => (
            HostKind::WinGroup,
            LinkCredentials {
                owner_addr: Some(format_mac(mac)),
                ..paired_credentials()
            },
        ),
    };
    let plan = DirectPlan {
        band: creds.band,
        freq_mhz: creds.freq_mhz,
        ..plan(kind)
    };
    if !direct.0.caps().join.contains(&plan.join_kind) {
        return Err(Error::Input("this device can't join that network".into()));
    }
    let link = timeout(direct_timeouts().join, direct.0.join(&plan, &creds))
        .await
        .map_err(|_| Error::Input("joining the network took too long".into()))??;
    Ok(Held::Joined(link))
}

fn paired_credentials() -> LinkCredentials {
    LinkCredentials {
        ssid: String::new(),
        passphrase: crate::direct::Secret::new(String::new()),
        band: Band::Auto,
        freq_mhz: None,
        addrs: Vec::new(),
        port: 0,
        owner_name: None,
        owner_addr: None,
    }
}

fn direct_timeouts() -> crate::direct::Timeouts {
    crate::direct::Timeouts::default()
}

fn parse_mac(s: &str) -> Option<[u8; 6]> {
    let mut mac = [0u8; 6];
    let mut parts = s.split([':', '-']);
    for byte in &mut mac {
        *byte = u8::from_str_radix(parts.next()?, 16).ok()?;
    }
    parts.next().is_none().then_some(mac)
}

fn format_mac(mac: &[u8; 6]) -> String {
    mac.iter()
        .map(|b| format!("{b:02x}"))
        .collect::<Vec<_>>()
        .join(":")
}

// ---------------------------------------------------------------------------
// Being asked
// ---------------------------------------------------------------------------

enum Incoming {
    Join(Network),
    Host { from: Tag, caps: Caps },
}

/// Act on a request for this device, unless one is being acted on, the
/// device is busy, hidden, known-only or offering a network of its own,
/// or a request ended lately.
fn incoming(shared: &Arc<Shared>, req: Incoming) {
    let Some(bt) = &shared.bluetooth else {
        return;
    };
    // Read on its own, so the lock is let go before the slot is asked: the
    // slot may take the frontend's lock, which is held while it asks
    // whether this device is visible.
    let visible = shared.visible.lock().unwrap().is_some();
    // Nobody lists a known-only device over Bluetooth, so a request for
    // one comes from a stranger.
    if !visible || shared.mode() == NearbyMode::Known || shared.offers() || shared.slot.busy() {
        return;
    }
    let Some(direct) = shared.direct() else {
        return;
    };
    let mut st = bt.state.lock().unwrap();
    let running = st.incoming.as_ref().is_some_and(|t| !t.is_finished());
    let resting = st.quiet_until.is_some_and(|t| Instant::now() < t);
    if running || resting {
        return;
    }
    let task = {
        let shared = Arc::clone(shared);
        async move {
            let since = taken(&shared);
            let held = match req {
                Incoming::Join(network) => join(&direct, &network).await,
                Incoming::Host { from, caps } => {
                    answer_host(&shared, &direct, from, caps, since).await
                }
            };
            let used = match held {
                Ok(held) => hold(&shared, held, since).await,
                Err(e) => {
                    tracing::info!("no link for a request over Bluetooth: {e}");
                    false
                }
            };
            if let Some(bt) = &shared.bluetooth {
                let mut st = bt.state.lock().unwrap();
                st.unused = if used { 0 } else { st.unused.saturating_add(1) };
                st.quiet_until = Some(Instant::now() + quiet(st.unused));
            }
        }
    };
    let _rt = shared.rt.enter();
    st.incoming = Some(shared.rt.spawn(task).abort_handle());
}

/// How long requests are ignored after a network, with `unused` networks in
/// a row gone unused: a little after one, and longer the more there are, so
/// a device nearby that keeps asking can't keep one up.
fn quiet(unused: u32) -> Duration {
    match unused {
        0 | 1 => QUIET,
        2 => QUIET * 6,
        3 => QUIET * 24,
        _ => MOST_QUIET,
    }
}

/// Host a network the asking device can join, and tell it with a `JOIN`
/// until it shows up.
async fn answer_host(
    shared: &Arc<Shared>,
    direct: &DirectHandle,
    from: Tag,
    theirs: Caps,
    since: u64,
) -> Result<Held> {
    let own = own_caps(shared, Some(direct));
    let kind = match theirs.plan(own) {
        Some((Who::Them, kind)) => kind,
        _ => return Err(Error::Input("no network both devices can use".into())),
    };
    let (held, network) = host(direct, kind).await?;
    let _requesting = Requesting::start(
        shared,
        &Advert::Join {
            target: from,
            network,
        },
    );
    // The advert goes when the transfer starts, or with the network.
    if !started(shared, since, &held.local_ips(), UNUSED).await {
        held.close().await;
        return Err(Error::Input("the other device didn't come".into()));
    }
    Ok(held)
}

/// Requests that took the slot: how many so far, and where the latest came
/// from, so a request held for can tell its own transfer from another's.
#[derive(Default)]
pub(crate) struct Taken {
    count: u64,
    recent: std::collections::VecDeque<(u64, IpAddr)>,
}

impl Taken {
    const KEEP: usize = 8;

    pub(crate) fn add(&mut self, from: IpAddr) {
        self.count += 1;
        if self.recent.len() == Self::KEEP {
            self.recent.pop_front();
        }
        self.recent.push_back((self.count, from));
    }

    /// Whether one after `since` came from a network `local` is on (from
    /// anywhere, when `local` is unknown).
    fn since_on(&self, since: u64, local: &[IpAddr]) -> bool {
        if local.is_empty() {
            return self.count > since;
        }
        self.recent
            .iter()
            .any(|&(n, ip)| n > since && on_net(local, ip))
    }
}

/// Whether `ip` is on the /24 of one of `local`.
fn on_net(local: &[IpAddr], ip: IpAddr) -> bool {
    local.iter().any(|l| match (l, ip) {
        (IpAddr::V4(a), IpAddr::V4(b)) => a.octets()[..3] == b.octets()[..3],
        _ => false,
    })
}

/// How many requests have taken the slot so far, to tell later whether a
/// transfer started since.
pub(super) fn taken(shared: &Shared) -> u64 {
    shared.taken.lock().unwrap().count
}

/// Whether a transfer over the network on `local` took the slot after
/// `since`.
pub(super) fn took(shared: &Shared, since: u64, local: &[IpAddr]) -> bool {
    shared.taken.lock().unwrap().since_on(since, local)
}

/// Whether a transfer over the network on `local` took the slot after
/// `since`, waiting up to `within`.
pub(super) async fn started(
    shared: &Shared,
    since: u64,
    local: &[IpAddr],
    within: Duration,
) -> bool {
    let until = Instant::now() + within;
    while Instant::now() < until {
        if took(shared, since, local) {
            return true;
        }
        sleep(Duration::from_millis(250)).await;
    }
    false
}

/// Keep `held` while a transfer over it may start or runs, then take it
/// down. Whether a transfer used it.
async fn hold(shared: &Shared, held: Held, since: u64) -> bool {
    let used = started(shared, since, &held.local_ips(), UNUSED).await;
    if used {
        finished(shared).await;
    }
    held.close().await;
    used
}

/// Wait until the transfer that holds the slot ends.
pub(super) async fn finished(shared: &Shared) {
    while shared.slot.busy() {
        sleep(Duration::from_millis(500)).await;
    }
}

// ---------------------------------------------------------------------------
// Asking
// ---------------------------------------------------------------------------

/// Set up a network with `name`, a device heard over Bluetooth or named by
/// its QR code, and find it there. Returns it as presence lists it on that
/// network, with the network.
pub(crate) async fn reach(
    shared: &Arc<Shared>,
    name: &str,
    hint: BleHint,
    events: &dyn EventSink,
) -> Result<(Device, Held)> {
    let unreachable = || Error::Input(format!("{name} can't be reached from here"));
    let Some(bt) = &shared.bluetooth else {
        return Err(unreachable());
    };
    let Some(direct) = shared.direct() else {
        return Err(Error::Input(format!(
            "Turn on Direct connection to send to {name} over Bluetooth"
        )));
    };
    let own = own_caps(shared, Some(&direct));
    let (who, kind) = own.plan(hint.caps).ok_or_else(unreachable)?;
    let stage = |stage, detail: &str| {
        events.emit(Event::Direct {
            stage,
            detail: detail.into(),
            reason: None,
        })
    };
    let _listening = Listening::start(shared);
    let held = match who {
        Who::Me => {
            stage(DirectStage::Hosting, "Starting the network");
            let (held, network) = host(&direct, kind).await?;
            let requesting = Requesting::start(
                shared,
                &Advert::Join {
                    target: hint.tag,
                    network,
                },
            );
            (held, Some(requesting))
        }
        Who::Them => {
            stage(DirectStage::Asking, "Asking the device to start a network");
            let mut joins = bt.joins.subscribe();
            let requesting = Requesting::start(
                shared,
                &Advert::Host {
                    target: hint.tag,
                    from: own_tag(shared),
                    caps: own,
                },
            );
            let network = timeout(ANSWER_WITHIN, async {
                loop {
                    match joins.recv().await {
                        Ok(n) => return Some(n),
                        Err(broadcast::error::RecvError::Lagged(_)) => continue,
                        Err(broadcast::error::RecvError::Closed) => return None,
                    }
                }
            })
            .await
            .ok()
            .flatten()
            .ok_or_else(|| Error::Input(format!("{name} didn't answer")))?;
            drop(requesting);
            stage(DirectStage::Joining, "Joining the network");
            (join(&direct, &network).await?, None)
        }
    };
    let (held, requesting) = held;
    stage(DirectStage::Connecting, "Connecting");
    let found = find_on(shared, hint.tag, &held.local_ips()).await;
    drop(requesting);
    match found {
        Some(d) => Ok((d, held)),
        None => {
            held.close().await;
            Err(Error::Input(format!(
                "{name} didn't show up on the network"
            )))
        }
    }
}

/// Look for the device tagged `tag` at an address on the network `local`
/// are this device's addresses on.
pub(super) async fn find_on(shared: &Arc<Shared>, tag: Tag, local: &[IpAddr]) -> Option<Device> {
    let (tx, mut rx) = watch::channel(Vec::new());
    let (_probes, probe_rx) = mpsc::unbounded_channel();
    let task = shared
        .rt
        .spawn(presence::scan(Arc::clone(shared), tx, probe_rx))
        .abort_handle();
    let found = timeout(FIND_WITHIN, async {
        loop {
            let hit = rx.borrow_and_update().iter().find_map(|d| {
                let addrs: Vec<_> = d
                    .addrs
                    .iter()
                    .copied()
                    .filter(|a| on_net(local, a.ip()))
                    .collect();
                (advert::tag_of(&d.instance) == tag && !addrs.is_empty())
                    .then(|| Device { addrs, ..d.clone() })
            });
            if hit.is_some() {
                return hit;
            }
            if rx.changed().await.is_err() {
                return None;
            }
        }
    })
    .await
    .ok()
    .flatten();
    task.abort();
    found
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn only_a_transfer_over_the_link_counts() {
        let link: IpAddr = "192.168.49.1".parse().unwrap();
        let mut t = Taken::default();
        let since = t.count;
        t.add("10.0.0.5".parse().unwrap());
        assert!(!t.since_on(since, &[link]), "a transfer over the LAN");
        assert!(
            t.since_on(since, &[]),
            "anything, the link's address unknown"
        );
        t.add("192.168.49.20".parse().unwrap());
        assert!(t.since_on(since, &[link]));
        assert!(!t.since_on(t.count, &[link]), "nothing after the latest");
    }

    #[test]
    fn requests_wait_longer_the_more_networks_go_unused() {
        assert_eq!(quiet(0), QUIET, "after one that was used");
        assert_eq!(quiet(1), QUIET, "one unused is nothing yet");
        assert!(quiet(2) > quiet(1));
        assert!(quiet(3) > quiet(2));
        assert_eq!(quiet(4), MOST_QUIET);
        assert_eq!(quiet(u32::MAX), MOST_QUIET);
    }

    #[test]
    fn a_full_list_makes_room_for_a_device_new_to_it() {
        let t0 = Instant::now();
        let heard_at = |at| Heard {
            platform: Platform::Android,
            caps: Caps::default(),
            name: String::new(),
            at,
        };
        let mut heard = HashMap::new();
        for i in 0..presence::MAX_SEEN as u32 {
            note_heard(
                &mut heard,
                i.to_be_bytes(),
                heard_at(t0 + Duration::from_millis(u64::from(i))),
            );
        }
        let new = u32::MAX.to_be_bytes();
        note_heard(&mut heard, new, heard_at(t0 + Duration::from_secs(1)));
        assert_eq!(heard.len(), presence::MAX_SEEN);
        assert!(heard.contains_key(&new));
        assert!(
            !heard.contains_key(&0u32.to_be_bytes()),
            "heard longest ago"
        );
    }

    #[test]
    fn device_addresses_round_trip() {
        let mac = [0x16, 0xac, 0x60, 0x57, 0x35, 0x87];
        assert_eq!(parse_mac(&format_mac(&mac)), Some(mac));
        assert_eq!(parse_mac("16-AC-60-57-35-87"), Some(mac));
        assert_eq!(parse_mac("16:ac:60"), None);
    }

    // -----------------------------------------------------------------------
    // Two services that only hear each other over a pretend radio
    // -----------------------------------------------------------------------

    use std::sync::atomic::{AtomicU16, AtomicUsize, Ordering};

    use crate::direct::loopback::{LoopbackConfig, LoopbackProvider, loopback_caps};
    use crate::events::NoEvents;
    use crate::nearby::radio::Radio;
    use crate::nearby::{BluetoothNote, NearbyConfig, NearbyService, Requests, SimpleSlot};
    use crate::transfer::{ReceiveOptions, SendRequest};
    use crate::transport::Options;

    /// The air between pretend radios: every advert reaches every other radio.
    #[derive(Default)]
    struct Air(Mutex<Vec<Arc<Pretend>>>);

    #[derive(Default)]
    struct Pretend {
        advert: Mutex<Option<Vec<u8>>>,
        heard: Mutex<Option<mpsc::UnboundedSender<Vec<u8>>>>,
        /// Why only some devices hear the advert, like a PC that writes it
        /// to the phones it hears.
        limited: Mutex<Option<String>>,
        /// Why an advert is refused, like a phone whose Bluetooth can't
        /// advertise.
        refused: Mutex<Option<String>>,
        /// Why the radio can't be used, like Bluetooth turned off.
        off: Mutex<Option<String>>,
    }

    struct PretendRadio(Arc<Pretend>);

    impl Radio for PretendRadio {
        fn state(&self) -> RadioState {
            match self.0.off.lock().unwrap().clone() {
                Some(why) => RadioState::Unavailable(why),
                None => RadioState::Ready,
            }
        }
        fn advertise(&self, data: Option<Vec<u8>>) -> Result<()> {
            if let (Some(_), Some(why)) = (&data, self.0.refused.lock().unwrap().clone()) {
                return Err(Error::Input(why));
            }
            *self.0.advert.lock().unwrap() = data;
            Ok(())
        }
        fn advert_limited(&self) -> Option<String> {
            self.0.limited.lock().unwrap().clone()
        }
        fn scan(&self, heard: mpsc::UnboundedSender<Vec<u8>>) -> Result<()> {
            *self.0.heard.lock().unwrap() = Some(heard);
            Ok(())
        }
        fn stop_scan(&self) {
            *self.0.heard.lock().unwrap() = None;
        }
    }

    impl Air {
        fn radio(&self) -> RadioHandle {
            let r = Arc::new(Pretend::default());
            self.0.lock().unwrap().push(Arc::clone(&r));
            RadioHandle(Arc::new(PretendRadio(r)))
        }

        /// Carry every advert to the other radios, as often as a phone
        /// advertises.
        fn run(self: Arc<Self>) -> AbortHandle {
            tokio::spawn(async move {
                loop {
                    {
                        let radios = self.0.lock().unwrap();
                        for (i, from) in radios.iter().enumerate() {
                            let Some(ad) = from.advert.lock().unwrap().clone() else {
                                continue;
                            };
                            for (j, to) in radios.iter().enumerate() {
                                if let (true, Some(tx)) = (i != j, &*to.heard.lock().unwrap()) {
                                    let _ = tx.send(ad.clone());
                                }
                            }
                        }
                    }
                    sleep(Duration::from_millis(40)).await;
                }
            })
            .abort_handle()
        }
    }

    struct Node {
        svc: NearbyService,
        requests: Requests,
        networks: Arc<AtomicUsize>,
        teardowns: Arc<AtomicUsize>,
        _dir: tempfile::TempDir,
    }

    fn node(air: &Air, port: u16, name: &str, direct: LoopbackConfig) -> Node {
        let dir = tempfile::tempdir().unwrap();
        let (networks, teardowns) = (Arc::clone(&direct.networks), Arc::clone(&direct.teardowns));
        let mut cfg = NearbyConfig::new(dir.path(), name, Platform::Android);
        cfg.presence_port = port;
        cfg.loopback = true;
        cfg.radio = Some(air.radio());
        cfg.direct = Some(DirectHandle::new(LoopbackProvider::new(direct)));
        let (svc, requests) = NearbyService::start(cfg, Arc::new(SimpleSlot::default())).unwrap();
        Node {
            svc,
            requests,
            networks,
            teardowns,
            _dir: dir,
        }
    }

    fn fast() -> LoopbackConfig {
        LoopbackConfig {
            host_delay: Duration::from_millis(10),
            join_delay: Duration::from_millis(10),
            ..LoopbackConfig::default()
        }
    }

    fn port() -> u16 {
        static NEXT: AtomicU16 = AtomicU16::new(39_900);
        NEXT.fetch_add(1, Ordering::Relaxed)
    }

    /// `to` as `from` hears it over the radio.
    async fn heard(from: &Node, to: &Node) -> Device {
        let tag = own_tag(to.svc.shared());
        let bt = from.svc.shared().bluetooth.as_ref().unwrap();
        timeout(Duration::from_secs(5), async {
            loop {
                let caps = bt.heard.lock().unwrap().get(&tag).map(|h| h.caps);
                if let Some(caps) = caps {
                    let mut instance = [0; 16];
                    instance[..4].copy_from_slice(&tag);
                    return Device {
                        id: "bt".into(),
                        name: to.svc.name(),
                        platform: Platform::Android,
                        key_id: [0; 8],
                        remembered: false,
                        busy: false,
                        bluetooth: true,
                        instance,
                        addrs: Vec::new(),
                        ble: Some(BleHint { tag, caps }),
                    };
                }
                sleep(Duration::from_millis(50)).await;
            }
        })
        .await
        .expect("heard over the radio")
    }

    /// Whether a broadcast sent on this machine comes back to it, as the
    /// two services of a test need to find each other on the network
    /// after Bluetooth brings them together. Some CI runners drop it.
    fn broadcast_loops_back() -> bool {
        use std::net::{Ipv4Addr, UdpSocket};
        let Ok(rx) = UdpSocket::bind((Ipv4Addr::UNSPECIFIED, 0)) else {
            return false;
        };
        let Ok(tx) = UdpSocket::bind((Ipv4Addr::UNSPECIFIED, 0)) else {
            return false;
        };
        let port = rx.local_addr().unwrap().port();
        let _ = tx.set_broadcast(true);
        let _ = rx.set_read_timeout(Some(Duration::from_millis(500)));
        let mut to = vec![Ipv4Addr::BROADCAST];
        to.extend(presence::interfaces(false).iter().map(|i| i.broadcast()));
        for ip in to {
            let _ = tx.send_to(b"rusp", (ip, port));
        }
        rx.recv(&mut [0; 8]).is_ok()
    }

    async fn send_over_bluetooth(a: Node, mut b: Node) -> (Node, Node) {
        let _scan = a.svc.scan();
        let bob = heard(&a, &b).await;
        let dst = tempfile::tempdir().unwrap();
        let req = SendRequest {
            text: Some("over the air".into()),
            ..SendRequest::default()
        };
        let opts = Options::default();
        let sending = a.svc.send_to(&bob, req, &opts, &NoEvents);
        let receiving = async {
            let r = b.requests.next().await.unwrap();
            let ropts = ReceiveOptions {
                out_dir: dst.path().into(),
                overwrite: false,
            };
            r.receive(&ropts, &opts, &NoEvents, |_| async { true })
                .await
        };
        let (sent, got) = timeout(Duration::from_secs(30), async {
            tokio::join!(sending, receiving)
        })
        .await
        .expect("done in time");
        sent.unwrap();
        assert_eq!(got.unwrap().text.as_deref(), Some("over the air"));
        (a, b)
    }

    async fn all_down(n: &Node) {
        timeout(Duration::from_secs(5), async {
            while n.teardowns.load(Ordering::SeqCst) < n.networks.load(Ordering::SeqCst) {
                sleep(Duration::from_millis(50)).await;
            }
        })
        .await
        .expect("every network taken down");
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn the_tapping_device_hosts_and_the_other_joins() {
        if !broadcast_loops_back() {
            eprintln!("skipped: broadcasts don't come back to this machine");
            return;
        }
        let air = Arc::new(Air::default());
        let _air = Arc::clone(&air).run();
        let port = port();
        let a = node(&air, port, "Alice", fast());
        let b = node(&air, port, "Bob", fast());
        b.svc.set_visible(true).unwrap();
        let (a, b) = send_over_bluetooth(a, b).await;
        assert_eq!(a.networks.load(Ordering::SeqCst), 1, "Alice hosted");
        assert_eq!(b.networks.load(Ordering::SeqCst), 1, "Bob joined");
        all_down(&a).await;
        all_down(&b).await;
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn a_device_that_cant_host_asks_the_other_to() {
        if !broadcast_loops_back() {
            eprintln!("skipped: broadcasts don't come back to this machine");
            return;
        }
        let air = Arc::new(Air::default());
        let _air = Arc::clone(&air).run();
        let port = port();
        let joiner = LoopbackConfig {
            caps: crate::direct::DirectCaps {
                host: Vec::new(),
                ..loopback_caps()
            },
            ..fast()
        };
        let a = node(&air, port, "Alice", joiner);
        let b = node(&air, port, "Bob", fast());
        b.svc.set_visible(true).unwrap();
        let (a, b) = send_over_bluetooth(a, b).await;
        assert_eq!(a.networks.load(Ordering::SeqCst), 1, "Alice joined");
        assert_eq!(b.networks.load(Ordering::SeqCst), 1, "Bob hosted");
        all_down(&a).await;
        all_down(&b).await;
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn devices_heard_only_over_bluetooth_are_listed_without_an_address() {
        let air = Arc::new(Air::default());
        let _air = Arc::clone(&air).run();
        // Different presence ports: they never meet on the network.
        let a = node(&air, port(), "Alice", fast());
        let b = node(&air, port(), "Bob", fast());
        b.svc.set_visible(true).unwrap();
        let mut scan = a.svc.scan();
        let bob = timeout(Duration::from_secs(5), async {
            loop {
                if let Some(d) = scan.devices().into_iter().find(|d| d.name == "Bob") {
                    return d;
                }
                scan.changed().await;
            }
        })
        .await
        .expect("Bob is listed");
        assert!(bob.bluetooth);
        assert!(bob.addrs.is_empty());
        // Hidden again: its advert goes, and so does it, once not heard for a while.
        b.svc.set_visible(false).unwrap();
        assert!(air.0.lock().unwrap()[1].advert.lock().unwrap().is_none());
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn an_advert_only_some_devices_hear_is_no_problem_but_said() {
        let air = Arc::new(Air::default());
        let a = node(&air, port(), "Alice", fast());
        *air.0.lock().unwrap()[0].limited.lock().unwrap() = Some("can't advertise".into());
        assert_eq!(a.svc.bluetooth_limited(), None, "nothing advertised");
        a.svc.set_visible(true).unwrap();
        assert_eq!(
            a.svc.bluetooth_limited().as_deref(),
            Some("can't advertise")
        );
        assert_eq!(a.svc.bluetooth_problem(), None);
        a.svc.set_visible(false).unwrap();
        assert_eq!(a.svc.bluetooth_limited(), None, "hidden");
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn the_note_says_who_can_find_a_visible_device() {
        let air = Arc::new(Air::default());
        let a = node(&air, port(), "Alice", fast());
        let radio = Arc::clone(&air.0.lock().unwrap()[0]);
        assert_eq!(a.svc.bluetooth_note(), None, "hidden");
        a.svc.set_visible(true).unwrap();
        assert_eq!(a.svc.bluetooth_note(), None, "found by everyone");
        a.svc.set_visible(false).unwrap();

        *radio.limited.lock().unwrap() = Some("can't advertise".into());
        a.svc.set_visible(true).unwrap();
        assert_eq!(
            a.svc.bluetooth_note(),
            Some(BluetoothNote::PhonesOnly("can't advertise".into()))
        );
        a.svc.set_visible(false).unwrap();
        assert_eq!(a.svc.bluetooth_note(), None, "hidden again");

        *radio.refused.lock().unwrap() = Some("Bluetooth advertising failed".into());
        a.svc.set_visible(true).unwrap();
        assert_eq!(
            a.svc.bluetooth_note(),
            Some(BluetoothNote::Unseen("Bluetooth advertising failed".into())),
            "found by no one outweighs some"
        );
        a.svc.set_visible(false).unwrap();
        assert_eq!(
            a.svc.bluetooth_note(),
            None,
            "a problem isn't said while hidden"
        );

        // Gone by the next showing: it starts with a clean note.
        *radio.refused.lock().unwrap() = None;
        *radio.limited.lock().unwrap() = None;
        a.svc.set_visible(true).unwrap();
        assert_eq!(a.svc.bluetooth_note(), None, "the old problem is gone");
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn bluetooth_turned_off_is_said_and_noticed_coming_back() {
        let air = Arc::new(Air::default());
        let a = node(&air, port(), "Alice", fast());
        let radio = Arc::clone(&air.0.lock().unwrap()[0]);
        *radio.off.lock().unwrap() = Some("Bluetooth is off".into());
        a.svc.set_visible(true).unwrap();
        assert_eq!(
            a.svc.bluetooth_note(),
            Some(BluetoothNote::Unseen("Bluetooth is off".into()))
        );
        assert!(radio.advert.lock().unwrap().is_none());

        // Nothing says Bluetooth is back on: the next look finds it.
        *radio.off.lock().unwrap() = None;
        timeout(REFRESH * 2, async {
            while radio.advert.lock().unwrap().is_none() {
                sleep(Duration::from_millis(50)).await;
            }
        })
        .await
        .expect("advertising again");
        assert_eq!(a.svc.bluetooth_note(), None);
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn a_known_only_device_neither_advertises_nor_answers() {
        let air = Arc::new(Air::default());
        let a = node(&air, port(), "Alice", fast());
        a.svc.set_mode(NearbyMode::Known).unwrap();
        a.svc.set_visible(true).unwrap();
        let radio = Arc::clone(&air.0.lock().unwrap()[0]);
        assert!(radio.advert.lock().unwrap().is_none(), "no advert");
        // A request heard anyway is let go.
        incoming(
            a.svc.shared(),
            Incoming::Join(Network::PairedByName("Desk".into())),
        );
        let bt = a.svc.shared().bluetooth.as_ref().unwrap();
        assert!(bt.state.lock().unwrap().incoming.is_none());
        // Open to everyone, it advertises again.
        a.svc.set_mode(NearbyMode::Everyone).unwrap();
        assert!(radio.advert.lock().unwrap().is_some());
    }

    #[test]
    fn the_note_reads_as_a_sentence() {
        assert_eq!(
            BluetoothNote::Unseen("Bluetooth is off".into()).to_string(),
            "Devices that share no network with this one can't find it over Bluetooth: Bluetooth is off."
        );
        assert_eq!(
            BluetoothNote::PhonesOnly("no advert".into()).to_string(),
            "Of the devices that share no network with this one, only phones running Rusp can find it over Bluetooth: no advert."
        );
    }
}
