//! Tauri backend: owns the transfer, exposes commands to the Leptos UI and
//! pushes a full [`Snapshot`] to it (event `state`) whenever anything changes.

#[cfg(target_os = "android")]
mod android;
#[cfg(target_os = "android")]
mod ble_android;
#[cfg(target_os = "android")]
mod direct_android;
mod logging;
mod nearby;

use std::collections::VecDeque;
use std::path::PathBuf;
use std::sync::Mutex;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use rusp_core::direct::{DirectHandle, Invite};
use rusp_core::events::DirectStage;
use rusp_core::nearby::{Device, NearbyMode, NearbyService, Prober, Target};
use rusp_core::qr::Scanned;
use rusp_core::route::Attempt;
use rusp_core::transfer::Decision;
use rusp_core::{
    Cancel, Code, CodeStyle, Event, Incoming, Offer, Options, Platform, ReceiveOptions,
    ReceiveSummary, Reply, Route, RouteKind, SendRequest, Settings, Source, Trust,
};
use serde::{Deserialize, Serialize};
use tauri::{AppHandle, Emitter, Manager, State};
use tauri_plugin_dialog::{DialogExt, FilePath};
use tauri_plugin_fs::FsExt;
use tokio::sync::oneshot;

const MOBILE: bool = cfg!(any(target_os = "android", target_os = "ios"));

// ---------------------------------------------------------------------------
// What the UI sees
// ---------------------------------------------------------------------------

#[derive(Serialize, Clone, Copy, Default, PartialEq, Eq)]
#[serde(rename_all = "lowercase")]
enum Phase {
    #[default]
    Idle,
    Waiting,
    Offer,
    Transferring,
    Done,
    /// Cancelled on the other device: not a failure.
    Stopped,
    Failed,
}

#[derive(Serialize, Clone)]
struct FileView {
    path: String,
    size: u64,
}

#[derive(Serialize, Clone)]
#[serde(rename_all = "camelCase")]
struct OfferView {
    count: usize,
    total: u64,
    files: Vec<FileView>,
    more: usize,
    text: Option<String>,
}

impl From<&Offer> for OfferView {
    fn from(o: &Offer) -> Self {
        const SHOWN: usize = 50;
        OfferView {
            count: o.files.len(),
            total: o.total_size(),
            files: o
                .files
                .iter()
                .take(SHOWN)
                .map(|f| FileView {
                    path: f.path.clone(),
                    size: f.size,
                })
                .collect(),
            more: o.files.len().saturating_sub(SHOWN),
            text: o.text.clone(),
        }
    }
}

/// The device on the other end of a Nearby transfer.
#[derive(Serialize, Clone, PartialEq)]
#[serde(rename_all = "camelCase")]
struct PeerView {
    name: String,
    platform: Platform,
    trust: Trust,
    /// Shown on both screens until the two devices remember each other.
    check: Option<String>,
    /// The other device remembers this one.
    knows_you: bool,
    /// What a remembered device calls itself now, if that changed.
    calls_itself: Option<String>,
}

impl From<&rusp_core::PeerView> for PeerView {
    fn from(p: &rusp_core::PeerView) -> Self {
        PeerView {
            name: p.name.clone(),
            platform: p.platform,
            trust: p.trust,
            check: p.check.clone(),
            knows_you: p.knows_you,
            calls_itself: p.calls_itself.clone(),
        }
    }
}

/// Which way the data goes right now, for the chip on the transfer screen.
#[derive(Serialize, Clone, PartialEq)]
#[serde(rename_all = "camelCase")]
struct RouteView {
    kind: RouteKind,
    /// "Direct link · 5 GHz · 80 MB/s".
    text: String,
    /// Why the data is back on the original route, when it is.
    reason: Option<String>,
    /// Every attempt at a direct link, for the details sheet.
    attempts: Vec<Attempt>,
}

impl RouteView {
    fn of(route: &Route) -> Option<RouteView> {
        Some(RouteView {
            kind: route.kind()?,
            text: route.label()?,
            reason: route.reason().map(Into::into),
            attempts: route.attempts().to_vec(),
        })
    }
}

/// The question whether this device may leave its Wi-Fi for a faster link.
#[derive(Serialize, Clone, PartialEq)]
#[serde(rename_all = "camelCase")]
struct ConsentView {
    /// The other device.
    peer: String,
    /// About how long this device would be off its Wi-Fi.
    minutes: u32,
    /// When no answer counts as no, in milliseconds since the Unix epoch.
    ends_at: f64,
}

#[derive(Serialize, Clone, Default)]
#[serde(rename_all = "camelCase")]
struct Status {
    phase: Phase,
    sending: bool,
    code: Option<String>,
    /// Sending: what the QR code holds, the code and, while there is one,
    /// the network a receiver with no shared network can join.
    qr: Option<String>,
    #[serde(skip)]
    invite: Option<rusp_core::direct::Secret>,
    /// Who is on the other end, for a Nearby transfer.
    peer: Option<PeerView>,
    /// Sending to a nearby device: its id in the list.
    to: Option<String>,
    /// Sending: remember the device once the transfer finishes.
    remember: bool,
    /// Sending to the device a scanned QR code names: send again goes there.
    scanned: bool,
    message: String,
    /// Where the data goes, by address, once the two sides are connected:
    /// "Local network · 192.168.0.14:52696" or "Direct link · 192.168.137.1".
    via: Option<String>,
    /// The route the data takes, live, once the two sides are connected.
    route: Option<RouteView>,
    /// Asking whether this device may leave its Wi-Fi network.
    consent: Option<ConsentView>,
    offer: Option<OfferView>,
    files: usize,
    total: u64,
    done: u64,
    files_done: usize,
    current: Option<String>,
    speed: f64,
    text: Option<String>,
    saved_to: Option<String>,
    saved_files: usize,
    error: Option<String>,
    warnings: Vec<String>,
}

#[derive(Serialize, Clone)]
#[serde(rename_all = "camelCase")]
struct PickedView {
    name: String,
    size: u64,
    is_dir: bool,
    count: usize,
}

#[derive(Serialize, Deserialize, Clone)]
#[serde(rename_all = "camelCase")]
struct SettingsView {
    relay: String,
    relay_password: String,
    lan: bool,
    download_dir: String,
    code_style: CodeStyle,
    /// Empty: the default name.
    #[serde(default)]
    device_name: String,
    #[serde(default)]
    nearby: NearbyMode,
    /// "Direct connection".
    #[serde(default = "on")]
    direct: bool,
    /// Show the QR code that phones scan to send here on Receive.
    #[serde(default)]
    receive_qr: bool,
}

fn on() -> bool {
    true
}

/// A device in the Nearby list.
#[derive(Serialize, Clone)]
#[serde(rename_all = "camelCase")]
struct DeviceView {
    id: String,
    name: String,
    platform: Platform,
    remembered: bool,
    busy: bool,
    /// Heard only over Bluetooth.
    bluetooth: bool,
}

impl From<&Device> for DeviceView {
    fn from(d: &Device) -> Self {
        DeviceView {
            id: d.id.clone(),
            name: d.name.clone(),
            platform: d.platform,
            remembered: d.remembered,
            busy: d.busy,
            bluetooth: d.bluetooth,
        }
    }
}

/// This device, as others nearby see it.
#[derive(Serialize, Clone, Default)]
#[serde(rename_all = "camelCase")]
struct MeView {
    name: String,
    fingerprint: String,
    visible: bool,
    /// Windows: the network is Public, so others can't send to this PC.
    public_network: bool,
    /// Why devices that share no network can't all find this one over
    /// Bluetooth, if so.
    bluetooth: Option<String>,
    /// Why Nearby devices don't work at all, if they don't.
    unavailable: Option<String>,
    /// The QR code that phones scan to send here, while everyone may send.
    qr: Option<String>,
    /// This device can bring up a network for a phone that shares none.
    can_offer_network: bool,
    /// When the network offered with the QR code goes, in milliseconds
    /// since the Unix epoch.
    offer_ends_at: Option<f64>,
}

/// A remembered or blocked device, in Settings.
#[derive(Serialize, Clone)]
#[serde(rename_all = "camelCase")]
struct RememberedView {
    /// Its key, hex.
    id: String,
    /// The user's name for it, or its own.
    name: String,
    /// What it calls itself.
    own_name: String,
    platform: Platform,
    fingerprint: String,
    remembered: bool,
    blocked: bool,
    auto_accept: bool,
}

#[derive(Serialize, Clone)]
#[serde(rename_all = "camelCase")]
struct Snapshot {
    status: Status,
    picked: Vec<PickedView>,
    settings: SettingsView,
    mobile: bool,
    devices: Vec<DeviceView>,
    me: MeView,
    remembered: Vec<RememberedView>,
}

// ---------------------------------------------------------------------------
// State
// ---------------------------------------------------------------------------

#[derive(Clone)]
enum PickedSource {
    Path(PathBuf),
    /// A `content://` URI on Android.
    Uri(FilePath),
}

struct Picked {
    view: PickedView,
    source: PickedSource,
}

#[derive(Default)]
struct Inner {
    picked: Vec<Picked>,
    status: Status,
    task: Option<tauri::async_runtime::JoinHandle<()>>,
    /// Cancels the transfer `task` runs.
    stop: Option<Cancel>,
    decision: Option<oneshot::Sender<Decision>>,
    /// The answer to a question about leaving the Wi-Fi network.
    consent: Option<Reply>,
    /// Bumped on every new transfer and on cancel, so stale events are ignored.
    generation: u64,
    samples: VecDeque<(Instant, u64)>,
    route: Route,
    /// This device's direct-link provider, if the platform has one.
    direct: Option<DirectHandle>,
    settings: Settings,
    settings_path: Option<PathBuf>,
    download_dir: PathBuf,
    /// Shared into the app and not yet picked up by the UI.
    shared: SharedView,
    /// Nearby devices, which outlive any one transfer.
    nearby: Option<NearbyService>,
    nearby_error: Option<String>,
    /// Updates `devices` while the Send screen is open.
    scan: Option<tauri::async_runtime::JoinHandle<()>>,
    prober: Option<Prober>,
    /// Whether the Send screen wants the scan running.
    scan_wanted: bool,
    devices: Vec<Device>,
    /// The device the last nearby send went to, to send to again.
    target: Option<Device>,
    /// The device the last send to a scanned QR code went to.
    scanned: Option<Target>,
    /// A nearby device holds the transfer slot while it connects.
    reserved: bool,
    public_network: bool,
    /// What the Nearby service last said about being found over Bluetooth.
    /// Kept here, as asking the service takes locks it may hold while it
    /// asks the slot, which takes this one.
    bluetooth_note: Option<String>,
    /// Android: held while this device is visible.
    #[cfg(target_os = "android")]
    visible_lock: Option<android::MulticastLock>,
}

struct AppState(Mutex<Inner>);

impl Inner {
    /// The options for a transfer starting now, with the direct-link
    /// provider while "Direct connection" is on. Its cancel is kept for the
    /// Cancel button.
    fn options(&mut self) -> Options {
        let opts = Options {
            // The send screen shows the QR code.
            invite: true,
            ..self
                .settings
                .with_direct(self.settings.options(), self.direct.as_ref())
        };
        self.stop = Some(opts.cancel.clone());
        opts
    }

    /// Start tracking a new transfer: what happens to the old one no longer
    /// shows. Returns its generation.
    fn begin(&mut self) -> u64 {
        self.generation += 1;
        self.samples.clear();
        self.route = Route::default();
        self.consent = None;
        self.generation
    }
}

/// This device's direct-link provider: Android's own, or the desktop one
/// from `rusp-direct`. `None` where the platform has none.
fn direct_provider() -> Option<DirectHandle> {
    #[cfg(target_os = "android")]
    return direct_android::provider();
    #[cfg(not(target_os = "android"))]
    rusp_direct::provider()
}

/// This device's Bluetooth LE radio, for finding devices that share no
/// network with it. `None` where it has none.
fn ble_radio() -> Option<rusp_core::nearby::RadioHandle> {
    #[cfg(target_os = "android")]
    return ble_android::radio();
    #[cfg(not(target_os = "android"))]
    rusp_direct::radio()
}

/// Put back what a direct link left behind when the app last ended.
fn direct_recover() {
    #[cfg(target_os = "android")]
    direct_android::recover();
    #[cfg(not(target_os = "android"))]
    rusp_direct::recover();
}

fn now_ms() -> f64 {
    epoch_ms(SystemTime::now())
}

fn epoch_ms(t: SystemTime) -> f64 {
    t.duration_since(UNIX_EPOCH)
        .map_or(0.0, |d| d.as_millis() as f64)
}

/// The QR code that phones scan to send here, and the network offered with
/// it. Worked out outside the state lock, since it asks the system.
#[derive(Default)]
struct ReceiveQr {
    qr: Option<String>,
    can_offer_network: bool,
    offer_ends_at: Option<f64>,
}

impl ReceiveQr {
    fn of(service: Option<&NearbyService>) -> ReceiveQr {
        let Some(s) = service else {
            return ReceiveQr::default();
        };
        ReceiveQr {
            qr: s.receive_qr(),
            can_offer_network: s.can_offer_network(),
            offer_ends_at: s.offering().map(epoch_ms),
        }
    }

    /// For the state `app` is in now.
    fn now(app: &AppHandle) -> ReceiveQr {
        let service = app.state::<AppState>().0.lock().unwrap().nearby.clone();
        ReceiveQr::of(service.as_ref())
    }
}

fn snapshot(inner: &Inner, qr: ReceiveQr) -> Snapshot {
    let s = &inner.settings;
    let me = match &inner.nearby {
        Some(n) => MeView {
            name: n.name(),
            fingerprint: n.fingerprint(),
            visible: n.is_visible(),
            public_network: inner.public_network,
            bluetooth: inner.bluetooth_note.clone(),
            unavailable: None,
            qr: qr.qr,
            can_offer_network: qr.can_offer_network,
            offer_ends_at: qr.offer_ends_at,
        },
        None => MeView {
            unavailable: inner.nearby_error.clone(),
            ..MeView::default()
        },
    };
    let remembered = inner
        .nearby
        .as_ref()
        .map(|n| n.known())
        .unwrap_or_default()
        .iter()
        .map(|d| RememberedView {
            id: d.key.clone(),
            name: d.display_name().to_string(),
            own_name: d.name.clone(),
            platform: d.platform,
            fingerprint: d.fingerprint(),
            remembered: d.remembered,
            blocked: d.blocked,
            auto_accept: d.auto_accept,
        })
        .collect();
    Snapshot {
        status: inner.status.clone(),
        picked: inner.picked.iter().map(|p| p.view.clone()).collect(),
        settings: SettingsView {
            relay: s.relay.clone().unwrap_or_default(),
            relay_password: s.relay_password.clone().unwrap_or_default(),
            lan: s.lan,
            download_dir: inner.download_dir.display().to_string(),
            code_style: s.code_style,
            device_name: s.device_name.clone().unwrap_or_default(),
            nearby: s.nearby,
            direct: s.direct,
            receive_qr: s.receive_qr,
        },
        mobile: MOBILE,
        devices: inner.devices.iter().map(DeviceView::from).collect(),
        me,
        remembered,
    }
}

fn publish(app: &AppHandle) {
    let qr = ReceiveQr::now(app);
    let state = app.state::<AppState>();
    let inner = state.0.lock().unwrap();
    // Under the lock, so the service sees changes in the order they happened.
    #[cfg(target_os = "android")]
    android::transfer_changed(app, inner.task.is_some().then_some(&inner.status));
    let snap = snapshot(&inner, qr);
    drop(inner);
    let _ = app.emit("state", snap);
}

/// What the ongoing notification says while a transfer runs on Android.
#[cfg(any(target_os = "android", test))]
#[derive(Clone, Debug, PartialEq)]
struct Notice {
    title: String,
    text: String,
    /// `None` shows an indeterminate progress bar.
    percent: Option<u8>,
}

#[cfg(any(target_os = "android", test))]
fn notice(st: &Status) -> Notice {
    use rusp_core::format_bytes;
    let file_name = |path: &str| path.rsplit(['/', '\\']).next().unwrap_or(path).to_string();
    let verb = if st.sending { "Sending" } else { "Receiving" };
    match st.phase {
        Phase::Offer => {
            let what = match &st.offer {
                Some(o) if o.count == 1 => file_name(&o.files[0].path),
                Some(o) if o.count > 1 => format!("{} files, {}", o.count, format_bytes(o.total)),
                _ => "A message".into(),
            };
            Notice {
                title: match &st.peer {
                    Some(p) => format!("From {}", p.name),
                    None => "Incoming transfer".into(),
                },
                text: format!("{what} — open Rusp to accept"),
                percent: None,
            }
        }
        Phase::Transferring if st.total > 0 => {
            let percent = (st.done.min(st.total) * 100 / st.total) as u8;
            let title = match &st.current {
                Some(path) => format!("{verb} {} — {percent}%", file_name(path)),
                None => format!("{verb} — {percent}%"),
            };
            let mut text = format!("{} of {}", format_bytes(st.done), format_bytes(st.total));
            if st.speed > 0.0 {
                text += &format!(" · {}/s", format_bytes(st.speed as u64));
            }
            if st.files > 1 {
                let n = (st.files_done + 1).min(st.files);
                text += &format!(" · file {n} of {}", st.files);
            }
            Notice {
                title,
                text,
                percent: Some(percent),
            }
        }
        _ => Notice {
            title: match (&st.code, &st.peer) {
                (Some(code), _) if st.sending && st.phase == Phase::Waiting => {
                    format!("Sending · code {code}")
                }
                (_, Some(p)) if st.sending => format!("Sending to {}", p.name),
                (_, Some(p)) => format!("Receiving from {}", p.name),
                _ => verb.into(),
            },
            text: st.message.clone(),
            percent: None,
        },
    }
}

/// Run `f` on the state if `generation` is still current, then publish.
fn update(app: &AppHandle, generation: u64, f: impl FnOnce(&mut Inner)) {
    {
        let state = app.state::<AppState>();
        let mut inner = state.0.lock().unwrap();
        if inner.generation != generation {
            return;
        }
        f(&mut inner);
    }
    publish(app);
}

fn apply_event(inner: &mut Inner, ev: Event) {
    inner.route.on_event(&ev);
    show_route(inner);
    let st = &mut inner.status;
    match ev {
        Event::Code { code, changed, .. } => {
            let invite = st.invite.as_ref().map(|i| i.expose());
            st.qr = Some(rusp_core::direct::qr_text(&code, invite));
            st.code = Some(code);
            if changed {
                st.warnings
                    .push("Code changed (the previous one was in use)".into());
            }
        }
        Event::Waiting { relay, lan_port } => {
            st.message = match (relay, lan_port) {
                (Some(_), Some(_)) => {
                    "Waiting for the receiver on the local network and the relay…".into()
                }
                (Some(_), None) => "Waiting for the receiver on the relay…".into(),
                (None, _) => "Waiting for the receiver on the local network…".into(),
            }
        }
        Event::Invite { invite } => {
            if let Some(code) = &st.code {
                st.qr = Some(rusp_core::direct::qr_text(code, Some(invite.expose())));
            }
            st.invite = Some(invite);
        }
        Event::Searching => st.message = "Looking for the sender…".into(),
        Event::Warning { message } => st.warnings.push(message),
        Event::Connected { via } => st.message = format!("Connected via {via}"),
        Event::Cancelled => {
            inner.decision = None;
            st.phase = Phase::Waiting;
            st.offer = None;
            st.message = format!("{} cancelled", other_side(st, true));
        }
        Event::Peer(p) => {
            if st.sending && st.phase == Phase::Waiting {
                st.message = format!("Waiting for {} to accept…", p.name);
            }
            st.peer = Some(PeerView::from(&p));
        }
        Event::Started { files, total } => {
            st.phase = Phase::Transferring;
            st.files = files;
            st.total = total;
            st.message = "Transferring…".into();
        }
        Event::FileStarted { path, .. } => st.current = Some(path),
        Event::Progress { done, .. } => {
            st.done = done;
            let now = Instant::now();
            inner.samples.push_back((now, done));
            while inner
                .samples
                .front()
                .is_some_and(|(t, _)| now.duration_since(*t) > Duration::from_secs(3))
            {
                inner.samples.pop_front();
            }
            if let (Some((t0, b0)), Some((t1, b1))) = (inner.samples.front(), inner.samples.back())
            {
                let dt = t1.duration_since(*t0).as_secs_f64();
                if dt > 0.3 {
                    st.speed = (b1 - b0) as f64 / dt;
                }
            }
        }
        Event::FileDone { .. } => st.files_done += 1,
        Event::Finished => {}
        Event::DirectConsent {
            peer_name,
            minutes,
            wait_secs,
            reply,
        } => {
            inner.consent = Some(reply);
            st.consent = Some(ConsentView {
                peer: peer_name,
                minutes,
                ends_at: now_ms() + f64::from(wait_secs) * 1000.0,
            });
        }
        // Whatever comes after the question ends it.
        Event::Direct { stage, .. } if stage != DirectStage::Asking => {
            inner.consent = None;
            st.consent = None;
        }
        Event::Direct { .. } | Event::LinkChanged { .. } => {}
    }
}

/// The route chip and the address under it, as the route now stands.
fn show_route(inner: &mut Inner) {
    inner.status.route = RouteView::of(&inner.route);
    inner.status.via = inner.route.address();
}

fn finish(app: &AppHandle, generation: u64, result: rusp_core::Result<Option<ReceiveSummary>>) {
    #[cfg(target_os = "android")]
    if let Ok(Some(summary)) = &result {
        android::scan_media(
            app,
            summary
                .files
                .iter()
                .map(|p| p.display().to_string())
                .collect(),
        );
    }
    update(app, generation, |inner| {
        inner.task = None;
        inner.stop = None;
        inner.decision = None;
        inner.consent = None;
        if result.is_ok() {
            inner.route.on_event(&Event::Finished);
        } else {
            inner.route.stopped();
        }
        show_route(inner);
        ended(&mut inner.status, result);
    });
}

/// Show how a transfer ended.
fn ended(st: &mut Status, result: rusp_core::Result<Option<ReceiveSummary>>) {
    st.current = None;
    st.consent = None;
    match result {
        Ok(None) => {
            st.phase = Phase::Done;
            st.message = "Sent".into();
        }
        Ok(Some(summary)) => {
            st.phase = Phase::Done;
            st.saved_files = summary.files.len();
            st.text = summary.text;
            st.message = "Received".into();
        }
        // Declining or cancelling is the user's own choice, not a
        // failure: just go back.
        Err(rusp_core::Error::Declined(_)) if !st.sending => *st = Status::default(),
        Err(rusp_core::Error::Cancelled) => *st = Status::default(),
        Err(rusp_core::Error::PeerCancelled(_)) => {
            st.phase = Phase::Stopped;
            st.message = format!("{} cancelled", other_side(st, true));
        }
        Err(rusp_core::Error::ConnectionLost(_)) => {
            st.phase = Phase::Failed;
            st.error = Some(format!(
                "The connection to {} was lost",
                other_side(st, false)
            ));
        }
        Err(e) => {
            st.phase = Phase::Failed;
            st.error = Some(e.to_string());
        }
    }
}

/// The other device, by name when known, else as "the sender" or "the
/// receiver", capitalised to start a sentence.
fn other_side(st: &Status, capital: bool) -> String {
    match (&st.peer, st.sending, capital) {
        (Some(p), ..) => p.name.clone(),
        (None, true, true) => "The receiver".into(),
        (None, true, false) => "the receiver".into(),
        (None, false, true) => "The sender".into(),
        (None, false, false) => "the sender".into(),
    }
}

// ---------------------------------------------------------------------------
// Platform bits
// ---------------------------------------------------------------------------

/// Show the offer and wait for the user's answer.
async fn ask(app: AppHandle, generation: u64, incoming: Incoming) -> Decision {
    let (tx, rx) = oneshot::channel();
    let from_device = incoming.peer.is_some();
    update(&app, generation, |inner| {
        inner.decision = Some(tx);
        inner.status.phase = Phase::Offer;
        inner.status.offer = Some(OfferView::from(&incoming.offer));
        if let Some(p) = &incoming.peer {
            inner.status.peer = Some(PeerView::from(p));
        }
        inner.status.message = "Incoming transfer".into();
    });
    if from_device {
        nearby::attention(&app);
    }
    rx.await.unwrap_or_default()
}

fn settings_path(app: &AppHandle) -> Option<PathBuf> {
    if MOBILE {
        app.path()
            .app_config_dir()
            .ok()
            .map(|d| d.join("config.json"))
    } else {
        // Shared with the `rusp` CLI and TUI.
        Settings::default_path()
    }
}

fn resolve_download_dir(app: &AppHandle, settings: &Settings) -> PathBuf {
    if let Some(dir) = &settings.download_dir {
        return dir.clone();
    }
    if cfg!(target_os = "android") {
        let public = PathBuf::from("/storage/emulated/0/Download/Rusp");
        if writable(&public) {
            return public;
        }
        if let Ok(dir) = app.path().app_data_dir() {
            return dir.join("received");
        }
    }
    settings.download_dir()
}

fn writable(dir: &std::path::Path) -> bool {
    let probe = dir.join(".rusp-probe");
    let ok = std::fs::create_dir_all(dir).is_ok() && std::fs::write(&probe, b"").is_ok();
    let _ = std::fs::remove_file(&probe);
    ok
}

fn read_options() -> tauri_plugin_fs::OpenOptions {
    let mut o = tauri_plugin_fs::OpenOptions::new();
    o.read(true);
    o
}

fn describe_path(path: PathBuf) -> Result<Picked, String> {
    let meta = std::fs::metadata(&path).map_err(|e| format!("{}: {e}", path.display()))?;
    let name = path
        .file_name()
        .map(|n| n.to_string_lossy().into_owned())
        .unwrap_or_else(|| path.display().to_string());
    let (size, count) = if meta.is_dir() {
        let mut probe = SendRequest::default();
        probe.add_path(&path).map_err(|e| e.to_string())?;
        (probe.total_size(), probe.files.len())
    } else {
        (meta.len(), 1)
    };
    Ok(Picked {
        view: PickedView {
            name,
            size,
            is_dir: meta.is_dir(),
            count,
        },
        source: PickedSource::Path(path),
    })
}

/// Display name and size of a `content://` URI.
fn content_info(app: &AppHandle, uri: &str) -> Option<(String, Option<u64>)> {
    #[cfg(target_os = "android")]
    return android::query_name_size(app, uri);
    #[cfg(not(target_os = "android"))]
    {
        let _ = (app, uri);
        None
    }
}

fn describe(app: &AppHandle, fp: FilePath) -> Result<Picked, String> {
    match fp {
        FilePath::Path(p) => describe_path(p),
        FilePath::Url(u) if u.scheme() == "file" => {
            describe_path(u.to_file_path().map_err(|_| format!("bad file URL {u}"))?)
        }
        FilePath::Url(u) => {
            let (name, size) = content_info(app, u.as_str()).unwrap_or_else(|| {
                let last = u
                    .path_segments()
                    .and_then(|mut s| s.next_back())
                    .unwrap_or("file");
                (
                    last.rsplit(['/', ':', '%'])
                        .next()
                        .unwrap_or("file")
                        .to_string(),
                    None,
                )
            });
            let fp = FilePath::Url(u);
            let size = match size {
                Some(s) => s,
                None => app
                    .fs()
                    .open(fp.clone(), read_options())
                    .and_then(|f| f.metadata())
                    .map(|m| m.len())
                    .map_err(|e| format!("cannot read {name}: {e}"))?,
            };
            Ok(Picked {
                view: PickedView {
                    name,
                    size,
                    is_dir: false,
                    count: 1,
                },
                source: PickedSource::Uri(fp),
            })
        }
    }
}

fn add_picked(app: &AppHandle, items: Vec<Picked>) {
    {
        let state = app.state::<AppState>();
        let mut inner = state.0.lock().unwrap();
        for item in items {
            let dup = inner
                .picked
                .iter()
                .any(|p| match (&p.source, &item.source) {
                    (PickedSource::Path(a), PickedSource::Path(b)) => a == b,
                    (PickedSource::Uri(a), PickedSource::Uri(b)) => a.to_string() == b.to_string(),
                    _ => false,
                });
            if !dup {
                inner.picked.push(item);
            }
        }
    }
    publish(app);
}

// ---------------------------------------------------------------------------
// Commands
// ---------------------------------------------------------------------------

#[tauri::command]
fn get_snapshot(app: AppHandle, state: State<AppState>) -> Snapshot {
    let qr = ReceiveQr::now(&app);
    snapshot(&state.0.lock().unwrap(), qr)
}

#[tauri::command]
async fn pick_files(app: AppHandle) -> Result<(), String> {
    let (tx, rx) = oneshot::channel();
    app.dialog().file().pick_files(move |files| {
        let _ = tx.send(files);
    });
    let Some(files) = rx.await.map_err(|e| e.to_string())? else {
        return Ok(());
    };
    let app2 = app.clone();
    let items = tauri::async_runtime::spawn_blocking(move || {
        files
            .into_iter()
            .map(|f| describe(&app2, f))
            .collect::<Result<Vec<_>, _>>()
    })
    .await
    .map_err(|e| e.to_string())??;
    add_picked(&app, items);
    Ok(())
}

/// Ask for a folder (desktop only: mobile dialogs can't pick folders).
async fn ask_folder(app: &AppHandle) -> Result<Option<FilePath>, String> {
    #[cfg(desktop)]
    {
        let (tx, rx) = oneshot::channel();
        app.dialog().file().pick_folder(move |dir| {
            let _ = tx.send(dir);
        });
        rx.await.map_err(|e| e.to_string())
    }
    #[cfg(mobile)]
    {
        let _ = app;
        Err("Folders can't be picked on this platform yet; pick files instead.".into())
    }
}

#[tauri::command]
async fn pick_folder(app: AppHandle) -> Result<(), String> {
    let Some(dir) = ask_folder(&app).await? else {
        return Ok(());
    };
    let app2 = app.clone();
    let item = tauri::async_runtime::spawn_blocking(move || describe(&app2, dir))
        .await
        .map_err(|e| e.to_string())??;
    add_picked(&app, vec![item]);
    Ok(())
}

/// Files and folders dropped onto the window (desktop).
#[tauri::command]
async fn add_paths(app: AppHandle, paths: Vec<String>) -> Result<(), String> {
    let items = tauri::async_runtime::spawn_blocking(move || {
        paths
            .into_iter()
            .map(|p| describe_path(PathBuf::from(p)))
            .collect::<Result<Vec<_>, _>>()
    })
    .await
    .map_err(|e| e.to_string())??;
    add_picked(&app, items);
    Ok(())
}

/// Files and text shared into the app from another app's share sheet
/// (Android), which the runtime hands over as URLs: `content://` URIs for
/// files, and text as a link or a `data:text/plain` URL. The files join the
/// picked list; the UI picks up the count and the text for the message.
#[cfg(target_os = "android")]
fn receive_shared(app: &AppHandle, urls: Vec<tauri::Url>) {
    let mut files = Vec::new();
    let mut texts = Vec::new();
    for url in urls {
        match url.scheme() {
            "content" | "file" => files.push(url),
            "data" => texts.extend(data_url_text(&url)),
            _ => texts.push(link_text(&url)),
        }
    }
    let app = app.clone();
    tauri::async_runtime::spawn(async move {
        let app2 = app.clone();
        let items = tauri::async_runtime::spawn_blocking(move || {
            files
                .into_iter()
                .filter_map(|u| match describe(&app2, FilePath::Url(u)) {
                    Ok(item) => Some(item),
                    Err(e) => {
                        tracing::warn!("skipping a shared file: {e}");
                        None
                    }
                })
                .collect::<Vec<_>>()
        })
        .await
        .unwrap_or_default();
        {
            let state = app.state::<AppState>();
            let mut inner = state.0.lock().unwrap();
            inner.shared.files += items.len();
            for text in texts {
                match &mut inner.shared.text {
                    Some(t) => {
                        t.push('\n');
                        t.push_str(&text);
                    }
                    None => inner.shared.text = Some(text),
                }
            }
        }
        add_picked(&app, items);
        let _ = app.emit("shared", ());
    });
}

/// The text of a `data:text/plain,…` URL.
#[cfg(any(target_os = "android", test))]
fn data_url_text(url: &tauri::Url) -> Option<String> {
    let (kind, data) = url.path().split_once(',')?;
    if !kind.starts_with("text/plain") {
        return None;
    }
    let text = percent_encoding::percent_decode_str(data).decode_utf8_lossy();
    Some(text.into_owned()).filter(|t| !t.trim().is_empty())
}

/// Shared text that starts with a link arrives parsed as a URL, so
/// "https://example.com see this" comes in as ".../see%20this". Undo the
/// escapes URL parsing adds for characters it doesn't allow.
#[cfg(any(target_os = "android", test))]
fn link_text(url: &tauri::Url) -> String {
    const ADDED: [(&str, &str); 8] = [
        ("%20", " "),
        ("%22", "\""),
        ("%27", "'"),
        ("%3C", "<"),
        ("%3E", ">"),
        ("%60", "`"),
        ("%7B", "{"),
        ("%7D", "}"),
    ];
    ADDED
        .iter()
        .fold(url.to_string(), |s, (escaped, c)| s.replace(escaped, c))
}

/// What arrived from other apps' share sheets since the UI last asked.
#[derive(Serialize, Default)]
#[serde(rename_all = "camelCase")]
struct SharedView {
    files: usize,
    text: Option<String>,
}

#[tauri::command]
fn take_shared(state: State<AppState>) -> Option<SharedView> {
    let shared = std::mem::take(&mut state.0.lock().unwrap().shared);
    (shared.files > 0 || shared.text.is_some()).then_some(shared)
}

#[tauri::command]
fn remove_picked(app: AppHandle, state: State<AppState>, index: usize) {
    {
        let mut inner = state.0.lock().unwrap();
        if index < inner.picked.len() {
            inner.picked.remove(index);
        }
    }
    publish(&app);
}

const RUNNING: &str = "A transfer is already running.";

/// The picked files and `text` as a request. Walking picked folders can take
/// a while, so it happens off the main thread.
async fn build_request(app: &AppHandle, text: Option<String>) -> Result<SendRequest, String> {
    if nearby::busy(&app.state::<AppState>().0.lock().unwrap()) {
        return Err(RUNNING.into());
    }
    picked_request(app, text).await
}

/// The picked files and `text`, as a request.
async fn picked_request(app: &AppHandle, text: Option<String>) -> Result<SendRequest, String> {
    let picked: Vec<(PickedView, PickedSource)> = {
        let state = app.state::<AppState>();
        let inner = state.0.lock().unwrap();
        inner
            .picked
            .iter()
            .map(|p| (p.view.clone(), p.source.clone()))
            .collect()
    };
    let app2 = app.clone();
    let req = tauri::async_runtime::spawn_blocking(move || {
        let mut req = SendRequest {
            text: text.filter(|t| !t.trim().is_empty()),
            ..Default::default()
        };
        for (view, source) in picked {
            match source {
                PickedSource::Path(path) => req.add_path(&path).map_err(|e| e.to_string())?,
                PickedSource::Uri(fp) => {
                    let app = app2.clone();
                    let source = Source::opener(move || app.fs().open(fp.clone(), read_options()));
                    req.add_file(view.name, view.size, source)
                        .map_err(|e| e.to_string())?;
                }
            }
        }
        Ok::<_, String>(req)
    })
    .await
    .map_err(|e| e.to_string())??;
    if req.is_empty() {
        return Err("Add some files or type a message first.".into());
    }
    Ok(req)
}

#[tauri::command]
async fn start_send(app: AppHandle, text: Option<String>) -> Result<(), String> {
    let req = build_request(&app, text).await?;
    let state = app.state::<AppState>();
    let mut inner = state.0.lock().unwrap();
    if nearby::busy(&inner) {
        return Err(RUNNING.into());
    }
    #[cfg(target_os = "android")]
    let lock = android::MulticastLock::acquire();
    let opts = inner.options();
    let style = inner.settings.code_style;
    let generation = inner.begin();
    // The code comes with Event::Code, once its room is reserved.
    inner.status = Status {
        phase: Phase::Waiting,
        sending: true,
        message: "Getting a code…".into(),
        ..Default::default()
    };
    let app2 = app.clone();
    inner.task = Some(tauri::async_runtime::spawn(async move {
        // Broadcast discovery needs it until the receiver has connected.
        #[cfg(target_os = "android")]
        let _lock = lock;
        let sink_app = app2.clone();
        let sink = move |e: Event| update(&sink_app, generation, |inner| apply_event(inner, e));
        let r = rusp_core::send_with_new_code(&opts, style, req, &sink).await;
        finish(&app2, generation, r.map(|()| None));
    }));
    drop(inner);
    publish(&app);
    Ok(())
}

/// Send the picked files and `text` to a device in the Nearby list.
#[tauri::command]
async fn start_send_to(
    app: AppHandle,
    instance: String,
    text: Option<String>,
) -> Result<(), String> {
    let (device, service) = {
        let state = app.state::<AppState>();
        let inner = state.0.lock().unwrap();
        let device = live_device(&inner.devices, inner.target.as_ref(), &instance)
            .ok_or("That device isn't nearby any more.")?;
        let service = inner
            .nearby
            .clone()
            .ok_or("Nearby devices are unavailable.")?;
        (device, service)
    };
    let req = build_request(&app, text.clone()).await?;
    let state = app.state::<AppState>();
    let mut inner = state.0.lock().unwrap();
    if nearby::busy(&inner) {
        return Err(RUNNING.into());
    }
    let generation = inner.begin();
    let opts = inner.options();
    inner.target = Some(device.clone());
    inner.status = Status {
        phase: Phase::Waiting,
        sending: true,
        to: Some(device.id.clone()),
        message: format!("Connecting to {}…", device.name),
        peer: Some(PeerView {
            name: device.name.clone(),
            platform: device.platform,
            trust: if device.remembered {
                Trust::Remembered
            } else {
                Trust::New
            },
            check: None,
            knows_you: false,
            calls_itself: None,
        }),
        ..Default::default()
    };
    let app2 = app.clone();
    inner.task = Some(tauri::async_runtime::spawn(async move {
        let sink_app = app2.clone();
        let sink = move |e: Event| update(&sink_app, generation, |inner| apply_event(inner, e));
        let mut r = service.send_to(&device, req, &opts, &sink).await;
        // Its Nearby service may have restarted on a new port since the
        // list was read: try once more at where it is now.
        if matches!(
            r,
            Err(rusp_core::Error::Unreachable(..) | rusp_core::Error::DeviceGone(_))
        ) && let Some(moved) = moved(&service, &device, &opts.cancel).await
        {
            tracing::info!("{} moved; trying again", moved.name);
            update(&app2, generation, |inner| {
                inner.target = Some(moved.clone());
                // Send again goes by this.
                inner.status.to = Some(moved.id.clone());
            });
            r = match picked_request(&app2, text).await {
                Ok(req) => service.send_to(&moved, req, &opts, &sink).await,
                Err(e) => Err(rusp_core::Error::Input(e)),
            };
        }
        if let Ok(met) = &r {
            let remember = app2.state::<AppState>().0.lock().unwrap().status.remember;
            if remember && let Err(e) = service.remember(met) {
                tracing::warn!("could not remember {}: {e}", met.peer.name);
            }
        }
        finish(&app2, generation, r.map(|_| None));
    }));
    drop(inner);
    publish(&app);
    Ok(())
}

/// Who a scanned QR code names, for the question before sending.
#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct TargetView {
    name: String,
    platform: Platform,
    trust: Trust,
}

/// The device a scanned QR code names, or why it can't be sent to.
fn target_of(qr: &str) -> Result<Target, &'static str> {
    match rusp_core::qr::read(qr) {
        Scanned::SendTo(t) => Ok(*t),
        Scanned::Code { .. } => {
            Err("That QR code is for receiving files. Open Receive and scan it there.")
        }
        Scanned::Newer => Err("That QR code needs a newer version of Rusp."),
        Scanned::NotRusp => Err("That isn't a Rusp QR code."),
    }
}

const OWN_QR: &str = "That's this device's own QR code.";

/// The device a scanned QR code names, as this device knows it.
#[tauri::command]
fn read_target(state: State<AppState>, qr: String) -> Result<TargetView, String> {
    let target = target_of(&qr)?;
    let service = state.0.lock().unwrap().nearby.clone();
    let info = service
        .ok_or("Nearby devices are unavailable.")?
        .describe(&target);
    if info.own {
        return Err(OWN_QR.into());
    }
    Ok(TargetView {
        name: info.name,
        platform: info.platform,
        trust: info.trust,
    })
}

/// Send the picked files and `text` to the device a scanned QR code names,
/// or without `qr`, to the one the last such send went to.
#[tauri::command]
async fn start_send_scanned(
    app: AppHandle,
    qr: Option<String>,
    text: Option<String>,
) -> Result<(), String> {
    let scanned = match &qr {
        Some(qr) => Some(target_of(qr)?),
        None => None,
    };
    let (target, service) = {
        let state = app.state::<AppState>();
        let inner = state.0.lock().unwrap();
        let target = scanned
            .or_else(|| inner.scanned.clone())
            .ok_or("Scan the QR code again.")?;
        let service = inner
            .nearby
            .clone()
            .ok_or("Nearby devices are unavailable.")?;
        (target, service)
    };
    let info = service.describe(&target);
    if info.own {
        return Err(OWN_QR.into());
    }
    let req = build_request(&app, text).await?;
    let state = app.state::<AppState>();
    let mut inner = state.0.lock().unwrap();
    if nearby::busy(&inner) {
        return Err(RUNNING.into());
    }
    let generation = inner.begin();
    let opts = inner.options();
    inner.scanned = Some(target.clone().without_invite());
    inner.status = Status {
        phase: Phase::Waiting,
        sending: true,
        scanned: true,
        message: format!("Looking for {}…", info.name),
        peer: Some(PeerView {
            name: info.name,
            platform: info.platform,
            trust: info.trust,
            check: None,
            knows_you: false,
            calls_itself: None,
        }),
        ..Default::default()
    };
    let app2 = app.clone();
    inner.task = Some(tauri::async_runtime::spawn(async move {
        // Looking on the local network needs it.
        #[cfg(target_os = "android")]
        let _lock = android::MulticastLock::acquire();
        let sink_app = app2.clone();
        let sink = move |e: Event| update(&sink_app, generation, |inner| apply_event(inner, e));
        let r = service.send_to_target(&target, req, &opts, &sink).await;
        if let Ok(met) = &r {
            let remember = app2.state::<AppState>().0.lock().unwrap().status.remember;
            if remember && let Err(e) = service.remember(met) {
                tracing::warn!("could not remember {}: {e}", met.peer.name);
            }
        }
        finish(&app2, generation, r.map(|_| None));
    }));
    drop(inner);
    publish(&app);
    Ok(())
}

/// Bring up a network for a phone that shares none with this device, and
/// add how to join it to the QR code.
#[tauri::command]
async fn offer_network(app: AppHandle) -> Result<(), String> {
    let (service, opts) = {
        let state = app.state::<AppState>();
        let inner = state.0.lock().unwrap();
        let service = inner
            .nearby
            .clone()
            .ok_or("Nearby devices are unavailable.")?;
        // Not inner.options(): that would take over a running transfer's
        // Cancel button.
        let opts = inner
            .settings
            .with_direct(inner.settings.options(), inner.direct.as_ref());
        (service, opts)
    };
    let offer = service
        .offer_network(&opts)
        .await
        .map_err(|e| e.to_string())?;
    publish(&app);
    tauri::async_runtime::spawn(async move {
        offer.closed().await;
        publish(&app);
    });
    Ok(())
}

/// Take down the network offered with the QR code.
#[tauri::command]
fn stop_offering(app: AppHandle) {
    let service = app.state::<AppState>().0.lock().unwrap().nearby.clone();
    if let Some(service) = service {
        service.stop_offering();
    }
    publish(&app);
}

/// The freshest entry for the device with id `instance`: by id, else (its
/// Nearby service got a new id when it restarted) by key, else the one the
/// last transfer went to.
fn live_device(devices: &[Device], target: Option<&Device>, instance: &str) -> Option<Device> {
    let by_id = devices.iter().chain(target).find(|d| d.id == instance)?;
    devices
        .iter()
        .find(|d| d.id == instance)
        .or_else(|| devices.iter().find(|d| d.key_id == by_id.key_id))
        .or(Some(by_id))
        .cloned()
}

/// How long to wait for a device that didn't answer to show up again.
const MOVED_WITHIN: Duration = Duration::from_secs(4);

/// The same device (by key) listed again under a new id, if it shows up
/// soon. Looks for itself: the Nearby list only scans while it is on screen.
async fn moved(service: &NearbyService, device: &Device, cancel: &Cancel) -> Option<Device> {
    #[cfg(target_os = "android")]
    let _lock = android::MulticastLock::acquire();
    let mut scan = service.scan();
    let again = |devices: &[Device]| {
        devices
            .iter()
            .find(|d| d.key_id == device.key_id && d.id != device.id)
            .cloned()
    };
    let look = async {
        loop {
            if let Some(found) = again(&scan.devices()) {
                return Some(found);
            }
            scan.changed().await?;
        }
    };
    tokio::select! {
        found = tokio::time::timeout(MOVED_WITHIN, look) => found.ok().flatten(),
        () = cancel.cancelled() => None,
    }
}

#[tauri::command]
fn start_receive(
    app: AppHandle,
    state: State<AppState>,
    code: String,
    invite: Option<String>,
) -> Result<(), String> {
    let code = Code::parse(&code).map_err(|e| e.to_string())?;
    // From a scanned QR code: the sender's own network, to join first.
    let invite = invite.as_deref().and_then(Invite::decode);
    let mut inner = state.0.lock().unwrap();
    if nearby::busy(&inner) {
        return Err(RUNNING.into());
    }
    let out_dir = inner.download_dir.clone();
    std::fs::create_dir_all(&out_dir)
        .map_err(|e| format!("cannot create {}: {e}", out_dir.display()))?;
    let opts = inner.options();
    let generation = inner.begin();
    inner.status = Status {
        phase: Phase::Waiting,
        sending: false,
        code: Some(code.to_string()),
        message: "Looking for the sender…".into(),
        saved_to: Some(out_dir.display().to_string()),
        ..Default::default()
    };
    let app2 = app.clone();
    inner.task = Some(tauri::async_runtime::spawn(async move {
        let sink_app = app2.clone();
        let sink = move |e: Event| update(&sink_app, generation, |inner| apply_event(inner, e));
        let ask_app = app2.clone();
        let decide = move |incoming| ask(ask_app, generation, incoming);
        let ropts = ReceiveOptions {
            out_dir,
            overwrite: false,
        };
        let r = match &invite {
            Some(invite) => {
                rusp_core::receive_invited(&opts, &code, invite, &ropts, &sink, decide).await
            }
            None => rusp_core::receive(&opts, &code, &ropts, &sink, decide).await,
        };
        finish(&app2, generation, r.map(Some));
    }));
    drop(inner);
    publish(&app);
    Ok(())
}

/// Answer the offer. `remember` and `block` only mean something for a
/// device nearby.
#[tauri::command]
fn respond(app: AppHandle, state: State<AppState>, accept: bool, remember: bool, block: bool) {
    {
        let mut inner = state.0.lock().unwrap();
        if let Some(tx) = inner.decision.take() {
            let _ = tx.send(Decision {
                accept,
                remember,
                block,
            });
            if accept && !block {
                inner.status.phase = Phase::Transferring;
                inner.status.message = "Starting…".into();
            }
        }
    }
    publish(&app);
}

/// Answer the question whether this device may leave its Wi-Fi network for
/// a faster link: "Speed up" or "Not now".
#[tauri::command]
fn answer_direct(app: AppHandle, state: State<AppState>, yes: bool) {
    {
        let mut inner = state.0.lock().unwrap();
        if let Some(reply) = inner.consent.take() {
            reply.answer(yes);
        }
        inner.status.consent = None;
    }
    publish(&app);
}

#[tauri::command]
fn cancel(app: AppHandle, state: State<AppState>) {
    {
        let mut inner = state.0.lock().unwrap();
        inner.begin();
        if let Some(stop) = inner.stop.take() {
            stop.cancel();
        }
        if let Some(mut task) = inner.task.take() {
            // The transfer tells the other device and takes any direct link
            // down by itself; only one that hangs at that is cut off.
            tauri::async_runtime::spawn(async move {
                if tokio::time::timeout(Cancel::GRACE, &mut task)
                    .await
                    .is_err()
                {
                    tracing::info!("the cancelled transfer didn't end in time; aborting it");
                    task.abort();
                }
            });
        }
        inner.decision = None;
        inner.status = Status::default();
    }
    publish(&app);
}

/// Leave the finished/failed screen. Keeps the picked files after a failed send.
#[tauri::command]
fn dismiss(app: AppHandle, state: State<AppState>) {
    {
        let mut inner = state.0.lock().unwrap();
        if inner.task.is_none() {
            if inner.status.sending && inner.status.phase == Phase::Done {
                inner.picked.clear();
            }
            inner.status = Status::default();
        }
    }
    publish(&app);
}

#[tauri::command]
fn save_settings(
    app: AppHandle,
    state: State<AppState>,
    settings: SettingsView,
) -> Result<(), String> {
    let (saved, service, name, mode, direct) = {
        let mut inner = state.0.lock().unwrap();
        let opt = |s: &str| Some(s.trim().to_string()).filter(|s| !s.is_empty());
        let mut new = Settings {
            relay: opt(&settings.relay),
            relay_password: opt(&settings.relay_password),
            lan: settings.lan,
            download_dir: inner.settings.download_dir.clone(),
            code_style: match settings.code_style {
                CodeStyle::Words(n) => CodeStyle::Words(n.clamp(2, 8)),
                digits => digits,
            },
            device_name: Some(rusp_core::identity::sanitize_name(&settings.device_name))
                .filter(|n| !n.is_empty()),
            nearby: settings.nearby,
            direct: settings.direct,
            receive_qr: settings.receive_qr,
        };
        if !MOBILE {
            new.download_dir = opt(&settings.download_dir).map(PathBuf::from);
        }
        inner.download_dir = resolve_download_dir(&app, &new);
        let name = nearby::device_name(&new);
        let mode = new.nearby;
        inner.settings = new;
        let saved = match &inner.settings_path {
            Some(p) => inner
                .settings
                .save(p)
                .map_err(|e| format!("Could not save settings: {e}")),
            None => Ok(()),
        };
        (
            saved,
            inner.nearby.clone(),
            name,
            mode,
            nearby::direct_for(&inner),
        )
    };
    // Outside the lock: hiding says bye, showing announces the new name, and
    // both ask the slot whether the app is busy, which takes the lock.
    if let Some(service) = service {
        service.set_direct(direct);
        service.set_name(&name);
        if let Err(e) = service.set_mode(mode) {
            tracing::warn!("can't be visible to nearby devices: {e}");
        }
        // Settings are saved on screen; on Android this keeps the
        // multicast lock in step with whether the phone is visible.
        nearby::foreground(&app, true);
    }
    publish(&app);
    saved
}

/// Look for nearby devices while the Send screen is open.
#[tauri::command]
fn scan_nearby(app: AppHandle, on: bool) {
    nearby::scan(&app, on);
}

/// Whether the app is on screen. Android is visible to devices nearby
/// meanwhile and for a short while after, so a trip to the file picker
/// doesn't drop it; the Send screen stops looking as soon as it is hidden.
#[tauri::command]
fn nearby_active(app: AppHandle, on: bool) {
    nearby::foreground(&app, on);
}

/// "Add by address": ask one address directly, for networks that drop
/// broadcasts.
#[tauri::command]
fn probe_nearby(state: State<AppState>, address: String) -> Result<(), String> {
    let inner = state.0.lock().unwrap();
    let (Some(service), Some(prober)) = (&inner.nearby, &inner.prober) else {
        return Err("Open the Send screen to look for devices.".into());
    };
    let addr = rusp_core::nearby::parse_address(&address, service.presence_port())
        .ok_or("Type an address like 192.168.1.20.")?;
    prober.probe(addr);
    Ok(())
}

/// Sending: remember the device once the transfer finishes.
#[tauri::command]
fn set_remember(app: AppHandle, state: State<AppState>, on: bool) {
    state.0.lock().unwrap().status.remember = on;
    publish(&app);
}

/// Change a remembered or blocked device, by its key.
fn change_device(
    app: &AppHandle,
    id: &str,
    f: impl FnOnce(&mut rusp_core::identity::KnownDevices, &[u8; 32]),
) -> Result<(), String> {
    let service = app.state::<AppState>().0.lock().unwrap().nearby.clone();
    let service = service.ok_or("Nearby devices are unavailable.")?;
    service
        .update_known(|k| {
            let key = k
                .list()
                .iter()
                .find(|d| d.key == id)
                .and_then(|d| d.public_key());
            if let Some(key) = key {
                f(k, &key);
            }
        })
        .map_err(|e| format!("Could not save: {e}"))?;
    publish(app);
    Ok(())
}

#[tauri::command]
fn rename_device(app: AppHandle, id: String, name: String) -> Result<(), String> {
    change_device(&app, &id, |k, key| {
        k.rename(key, &name);
    })
}

#[tauri::command]
fn forget_device(app: AppHandle, id: String) -> Result<(), String> {
    change_device(&app, &id, |k, key| {
        k.forget(key);
    })
}

#[tauri::command]
fn block_device(app: AppHandle, id: String, on: bool) -> Result<(), String> {
    change_device(&app, &id, |k, key| {
        if on {
            k.block(key, "", Platform::Unknown);
        } else {
            k.unblock(key);
        }
    })
}

#[tauri::command]
fn auto_accept_device(app: AppHandle, id: String, on: bool) -> Result<(), String> {
    change_device(&app, &id, |k, key| {
        k.set_auto_accept(key, on);
    })
}

/// Windows: the page where a network's Public or Private profile is set.
#[tauri::command]
fn open_network_settings(app: AppHandle) -> Result<(), String> {
    use tauri_plugin_opener::OpenerExt;
    app.opener()
        .open_url("ms-settings:network-status", None::<&str>)
        .map_err(|e| e.to_string())
}

#[tauri::command]
async fn pick_download_dir(app: AppHandle) -> Result<Option<String>, String> {
    Ok(ask_folder(&app)
        .await?
        .and_then(|d| d.into_path().ok())
        .map(|p| p.display().to_string()))
}

#[tauri::command]
fn open_downloads(app: AppHandle, state: State<AppState>) -> Result<(), String> {
    use tauri_plugin_opener::OpenerExt;
    let dir = state.0.lock().unwrap().download_dir.clone();
    app.opener()
        .open_path(dir.display().to_string(), None::<&str>)
        .map_err(|e| e.to_string())
}

#[cfg_attr(mobile, tauri::mobile_entry_point)]
pub fn run() {
    logging::init();
    tracing::info!(version = env!("CARGO_PKG_VERSION"), "Rusp started");
    tauri::Builder::default()
        .plugin(tauri_plugin_dialog::init())
        .plugin(tauri_plugin_fs::init())
        .plugin(tauri_plugin_opener::init())
        .setup(|app| {
            let handle = app.handle();
            let settings_path = settings_path(handle);
            let settings = settings_path
                .as_deref()
                .and_then(|p| Settings::load(p).ok())
                .unwrap_or_default();
            let download_dir = resolve_download_dir(handle, &settings);
            // The device's key and remembered devices sit beside the settings.
            let dir = settings_path
                .as_deref()
                .and_then(|p| p.parent())
                .map(PathBuf::from);
            #[cfg(target_os = "android")]
            direct_android::attach(handle);
            direct_recover();
            app.manage(AppState(Mutex::new(Inner {
                settings,
                settings_path,
                download_dir,
                direct: direct_provider(),
                ..Default::default()
            })));
            match dir {
                Some(dir) => nearby::start(handle, dir),
                None => {
                    app.state::<AppState>().0.lock().unwrap().nearby_error =
                        Some("no place to keep this device's key".into());
                }
            }
            Ok(())
        })
        .invoke_handler(tauri::generate_handler![
            get_snapshot,
            pick_files,
            pick_folder,
            add_paths,
            take_shared,
            remove_picked,
            start_send,
            start_send_to,
            start_send_scanned,
            read_target,
            offer_network,
            stop_offering,
            start_receive,
            respond,
            answer_direct,
            cancel,
            dismiss,
            save_settings,
            pick_download_dir,
            open_downloads,
            scan_nearby,
            nearby_active,
            probe_nearby,
            set_remember,
            rename_device,
            forget_device,
            block_device,
            auto_accept_device,
            open_network_settings,
        ])
        .build(tauri::generate_context!())
        .expect("error while building the Rusp app")
        .run(|_app, _event| {
            #[cfg(target_os = "android")]
            if let tauri::RunEvent::Opened { urls } = _event {
                receive_shared(_app, urls);
            }
        });
}

#[cfg(test)]
mod tests {
    use super::*;
    use rusp_core::Via;

    #[test]
    fn shared_text_comes_out_of_data_urls() {
        let url = tauri::Url::parse(
            "data:text/plain,see%20you%20at%208%20%E2%80%94%20bring%20the%20cable",
        )
        .unwrap();
        assert_eq!(
            data_url_text(&url).as_deref(),
            Some("see you at 8 \u{2014} bring the cable")
        );
        let blank = tauri::Url::parse("data:text/plain,%20").unwrap();
        assert_eq!(data_url_text(&blank), None);
        let image = tauri::Url::parse("data:image/png,abc").unwrap();
        assert_eq!(data_url_text(&image), None);
    }

    #[test]
    fn shared_links_keep_their_words() {
        let text = "https://github.com/schollz/croc shared from the browser";
        let url = tauri::Url::parse(text).unwrap();
        assert_eq!(link_text(&url), text);
    }

    #[test]
    fn notice_shows_file_and_progress() {
        let st = Status {
            phase: Phase::Transferring,
            current: Some("photos/big.bin".into()),
            files: 3,
            files_done: 1,
            total: 1000,
            done: 420,
            ..Default::default()
        };
        let n = notice(&st);
        assert_eq!(n.title, "Receiving big.bin — 42%");
        assert_eq!(n.text, "420 B of 1000 B · file 2 of 3");
        assert_eq!(n.percent, Some(42));
    }

    #[test]
    fn notice_while_waiting_and_on_offer() {
        let mut st = Status {
            phase: Phase::Waiting,
            sending: true,
            code: Some("1234-red-fox".into()),
            message: "Waiting for the receiver…".into(),
            ..Default::default()
        };
        let n = notice(&st);
        assert_eq!(n.title, "Sending · code 1234-red-fox");
        assert_eq!(n.text, "Waiting for the receiver…");
        assert_eq!(n.percent, None);

        st.sending = false;
        st.phase = Phase::Offer;
        st.offer = Some(OfferView {
            count: 2,
            total: 2048,
            files: vec![],
            more: 0,
            text: None,
        });
        assert_eq!(notice(&st).text, "2 files, 2.0 KiB — open Rusp to accept");
        assert_eq!(notice(&st).title, "Incoming transfer");

        // A device nearby is named.
        st.peer = Some(PeerView {
            name: "TringyTrongy's PC".into(),
            platform: Platform::Windows,
            trust: Trust::New,
            check: Some("418 207".into()),
            knows_you: false,
            calls_itself: None,
        });
        assert_eq!(notice(&st).title, "From TringyTrongy's PC");
        st.phase = Phase::Waiting;
        st.sending = true;
        st.code = None;
        assert_eq!(notice(&st).title, "Sending to TringyTrongy's PC");
    }

    #[test]
    fn the_peer_event_names_who_is_waited_for() {
        let mut inner = Inner::default();
        inner.status.phase = Phase::Waiting;
        inner.status.sending = true;
        apply_event(
            &mut inner,
            Event::Peer(rusp_core::PeerView {
                name: "Bob's Phone".into(),
                platform: Platform::Android,
                trust: Trust::New,
                check: Some("418 207".into()),
                knows_you: true,
                calls_itself: None,
            }),
        );
        assert_eq!(inner.status.message, "Waiting for Bob's Phone to accept…");
        let peer = inner.status.peer.as_ref().unwrap();
        assert_eq!(peer.check.as_deref(), Some("418 207"));
        let json = serde_json::to_value(snapshot(&inner, ReceiveQr::default())).unwrap();
        assert_eq!(json["status"]["peer"]["trust"], "new");
        assert_eq!(json["status"]["peer"]["platform"], "android");
        assert_eq!(json["status"]["peer"]["check"], "418 207");
        assert_eq!(json["status"]["peer"]["knowsYou"], true);
        assert_eq!(json["settings"]["nearby"], "everyone");
        assert!(json["devices"].as_array().unwrap().is_empty());
    }

    #[test]
    fn only_a_qr_code_for_sending_names_a_device() {
        assert_eq!(
            target_of("RUSP1:1234-red-fox").err(),
            Some("That QR code is for receiving files. Open Receive and scan it there.")
        );
        assert_eq!(
            target_of("1234-red-fox").err(),
            Some("That QR code is for receiving files. Open Receive and scan it there.")
        );
        assert_eq!(
            target_of("RUSPR9:ABC").err(),
            Some("That QR code needs a newer version of Rusp.")
        );
        for other in ["https://example.com", "RUSPR1:", "RUSPR1:NOTATARGET"] {
            assert_eq!(
                target_of(other).err(),
                Some("That isn't a Rusp QR code."),
                "{other}"
            );
        }
    }

    #[test]
    fn the_receive_qr_setting_reaches_the_page() {
        let mut inner = Inner::default();
        inner.settings.receive_qr = true;
        let json = serde_json::to_value(snapshot(&inner, ReceiveQr::default())).unwrap();
        assert_eq!(json["settings"]["receiveQr"], true);
        assert_eq!(json["status"]["scanned"], false);
        // Settings from a page that doesn't know it yet.
        let old =
            r#"{"relay":"","relayPassword":"","lan":true,"downloadDir":"","codeStyle":"digits"}"#;
        let view: SettingsView = serde_json::from_str(old).unwrap();
        assert!(!view.receive_qr);
    }

    #[test]
    fn only_a_direct_link_is_called_direct() {
        for (via, label) in [
            (
                Via::Lan("10.81.66.51:63148".into()),
                "Local network · 10.81.66.51:63148",
            ),
            (
                Via::Relay("relay.example.com:9009".into()),
                "Relay · relay.example.com:9009",
            ),
        ] {
            let mut inner = Inner::default();
            apply_event(&mut inner, Event::Connected { via });
            assert_eq!(inner.status.via.as_deref(), Some(label));
        }
    }

    #[test]
    fn the_address_follows_the_transfer_onto_the_direct_link_and_back() {
        let mut inner = Inner::default();
        let lan = Via::Lan("192.168.0.14:52696".into());
        apply_event(&mut inner, Event::Connected { via: lan.clone() });
        let direct = Via::Direct {
            band: "5 GHz".into(),
            addr: "192.168.137.1".into(),
        };
        apply_event(&mut inner, Event::LinkChanged { via: direct });
        assert_eq!(
            inner.status.via.as_deref(),
            Some("Direct link · 192.168.137.1")
        );
        apply_event(&mut inner, Event::LinkChanged { via: lan });
        assert_eq!(
            inner.status.via.as_deref(),
            Some("Local network · 192.168.0.14:52696")
        );
    }

    #[test]
    fn the_route_and_the_question_about_leaving_the_wifi_reach_the_ui() {
        let mut inner = Inner::default();
        apply_event(
            &mut inner,
            Event::Connected {
                via: Via::Lan("10.0.0.2:9009".into()),
            },
        );
        let route = inner.status.route.clone().unwrap();
        assert_eq!(route.kind, RouteKind::Lan);
        assert_eq!(route.text, "Local network");

        let (reply, mut answer) = Reply::pair();
        apply_event(
            &mut inner,
            Event::DirectConsent {
                peer_name: "Bob's Phone".into(),
                minutes: 2,
                wait_secs: 30,
                reply,
            },
        );
        let json = serde_json::to_value(snapshot(&inner, ReceiveQr::default())).unwrap();
        assert_eq!(json["status"]["consent"]["peer"], "Bob's Phone");
        assert_eq!(json["status"]["consent"]["minutes"], 2);
        assert_eq!(json["status"]["route"]["kind"], "setting_up");
        assert_eq!(json["status"]["route"]["text"], "Setting up direct link…");
        assert!(json["status"]["consent"]["endsAt"].as_f64().unwrap() > now_ms());

        inner.consent.take().unwrap().answer(true);
        assert_eq!(answer.try_recv(), Ok(true));

        // A later step of the attempt takes the question off the screen.
        inner.status.consent = Some(ConsentView {
            peer: "x".into(),
            minutes: 1,
            ends_at: 0.0,
        });
        apply_event(
            &mut inner,
            Event::Direct {
                stage: DirectStage::Failed,
                detail: String::new(),
                reason: Some("you chose Not now".into()),
            },
        );
        assert!(inner.status.consent.is_none());
        let route = inner.status.route.clone().unwrap();
        assert_eq!(route.kind, RouteKind::Back);
        assert_eq!(route.reason.as_deref(), Some("you chose Not now"));
        assert_eq!(route.attempts.len(), 1);
        let json = serde_json::to_value(&route).unwrap();
        assert_eq!(json["attempts"][0]["step"], "Waiting for an answer");
    }

    #[test]
    fn code_events_show_and_replace_the_code() {
        let mut inner = Inner::default();
        apply_event(
            &mut inner,
            Event::Code {
                code: "482-913".into(),
                display: "482 913".into(),
                changed: false,
            },
        );
        assert_eq!(inner.status.code.as_deref(), Some("482-913"));
        assert!(inner.status.warnings.is_empty());
        apply_event(
            &mut inner,
            Event::Code {
                code: "170-266".into(),
                display: "170 266".into(),
                changed: true,
            },
        );
        assert_eq!(inner.status.code.as_deref(), Some("170-266"));
        assert_eq!(inner.status.warnings.len(), 1);
    }

    #[test]
    fn the_other_side_cancelling_is_a_stop_not_a_failure() {
        let bob = PeerView {
            name: "Bob's Phone".into(),
            platform: Platform::Android,
            trust: Trust::Remembered,
            check: None,
            knows_you: true,
            calls_itself: None,
        };
        let mut st = Status {
            phase: Phase::Transferring,
            sending: true,
            peer: Some(bob),
            ..Default::default()
        };
        ended(&mut st, Err(rusp_core::Error::PeerCancelled(String::new())));
        assert!(st.phase == Phase::Stopped && st.error.is_none());
        assert_eq!(st.message, "Bob's Phone cancelled");
        assert_eq!(serde_json::to_value(&st).unwrap()["phase"], "stopped");

        // Without a name, by the part it plays.
        let mut st = Status {
            phase: Phase::Transferring,
            ..Default::default()
        };
        ended(&mut st, Err(rusp_core::Error::PeerCancelled("x".into())));
        assert_eq!(st.message, "The sender cancelled");

        // Gone without a word: the raw error stays out of sight.
        let mut st = Status {
            phase: Phase::Transferring,
            sending: true,
            ..Default::default()
        };
        let reset = std::io::Error::from(std::io::ErrorKind::ConnectionAborted);
        ended(&mut st, Err(rusp_core::Error::ConnectionLost(reset)));
        assert!(st.phase == Phase::Failed);
        assert_eq!(
            st.error.as_deref(),
            Some("The connection to the receiver was lost")
        );

        // Cancelled here: straight back.
        let mut st = Status {
            phase: Phase::Transferring,
            sending: true,
            ..Default::default()
        };
        ended(&mut st, Err(rusp_core::Error::Cancelled));
        assert!(st.phase == Phase::Idle && st.error.is_none());
    }

    #[test]
    fn cancelled_offer_clears_the_prompt() {
        let mut inner = Inner {
            decision: Some(oneshot::channel().0),
            ..Default::default()
        };
        inner.status.phase = Phase::Offer;
        inner.status.offer = Some(OfferView {
            count: 0,
            total: 0,
            files: vec![],
            more: 0,
            text: Some("hi".into()),
        });
        apply_event(&mut inner, Event::Cancelled);
        assert!(inner.decision.is_none());
        assert!(inner.status.phase != Phase::Offer && inner.status.offer.is_none());
    }
}
