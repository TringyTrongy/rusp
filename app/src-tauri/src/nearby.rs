//! Nearby devices in the app: the service that makes this device visible and
//! lists others, wired to the transfer state.
//!
//! The service, the scan and the device list live beside the transfer task,
//! not in it, so cancelling or dismissing a transfer leaves them alone, and
//! on Android being visible doesn't keep the foreground service running.
//! Requests take the app's one transfer slot under the same lock as
//! everything else that starts a transfer, so two at once get one question.

use std::path::PathBuf;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use rusp_core::nearby::{NearbyConfig, NearbyService, Request, Requests, Slot};
use rusp_core::{Event, Platform, ReceiveOptions, Settings};
use tauri::{AppHandle, Manager};

use super::{AppState, Inner, MOBILE, PeerView, Phase, Status, finish, publish, update};

/// The app's transfer slot: free while nothing runs, waits for an answer or
/// is being set up.
struct AppSlot(AppHandle);

impl Slot for AppSlot {
    fn try_take(&self) -> bool {
        let state = self.0.state::<AppState>();
        let mut inner = state.0.lock().unwrap();
        if busy(&inner) {
            return false;
        }
        inner.reserved = true;
        true
    }

    fn free(&self) {
        self.0.state::<AppState>().0.lock().unwrap().reserved = false;
    }

    fn busy(&self) -> bool {
        busy(&self.0.state::<AppState>().0.lock().unwrap())
    }
}

pub(crate) fn busy(inner: &Inner) -> bool {
    inner.task.is_some() || inner.decision.is_some() || inner.reserved
}

/// What this device is called when the user hasn't named it: the name the
/// phone was given in its settings, or the computer's host name.
pub(crate) fn device_name(settings: &Settings) -> String {
    #[cfg(target_os = "android")]
    if settings
        .device_name
        .as_deref()
        .is_none_or(|n| n.trim().is_empty())
        && let Some(name) = super::android::device_name()
    {
        let name = rusp_core::identity::sanitize_name(&name);
        if !name.is_empty() {
            return name;
        }
    }
    settings.device_name()
}

/// Start the service, visible at once on desktop, and take its requests.
pub(crate) fn start(app: &AppHandle, dir: PathBuf) {
    let (name, mode, direct) = {
        let state = app.state::<AppState>();
        let inner = state.0.lock().unwrap();
        (
            device_name(&inner.settings),
            inner.settings.nearby,
            direct_for(&inner),
        )
    };
    let mut cfg = NearbyConfig::new(dir, &name, Platform::native());
    cfg.mode = mode;
    cfg.radio = super::ble_radio();
    cfg.direct = direct;
    let started = {
        let _rt = tauri::async_runtime::handle().inner().enter();
        NearbyService::start(cfg, Arc::new(AppSlot(app.clone())))
    };
    let (service, requests) = match started {
        Ok(s) => s,
        Err(e) => {
            tracing::warn!("nearby devices are unavailable: {e}");
            let state = app.state::<AppState>();
            state.0.lock().unwrap().nearby_error = Some(e.to_string());
            return;
        }
    };
    // On Android the page says when it is in the foreground.
    if !MOBILE && let Err(e) = service.set_visible(true) {
        tracing::warn!("can't be visible to nearby devices: {e}");
    }
    if service.bluetooth().is_some() {
        watch_bluetooth(app.clone(), service.clone());
    }
    app.state::<AppState>().0.lock().unwrap().nearby = Some(service);
    tauri::async_runtime::spawn(serve(app.clone(), requests));
    #[cfg(windows)]
    watch_network_category(app.clone());
}

async fn serve(app: AppHandle, mut requests: Requests) {
    while let Some(request) = requests.next().await {
        take(&app, request);
    }
}

/// A device nearby asks to send: show who, then receive as with a code.
fn take(app: &AppHandle, request: Request) {
    let peer = PeerView::from(request.peer());
    let auto = request.auto_accept();
    {
        let state = app.state::<AppState>();
        let mut inner = state.0.lock().unwrap();
        let out_dir = inner.download_dir.clone();
        if let Err(e) = std::fs::create_dir_all(&out_dir) {
            tracing::warn!("cannot create {}: {e}", out_dir.display());
            // Dropped after the lock: dropping frees the slot, which locks.
            drop(inner);
            drop(request);
            return;
        }
        let generation = inner.begin();
        inner.status = Status {
            phase: Phase::Waiting,
            sending: false,
            message: if auto {
                format!("Receiving from {}…", peer.name)
            } else {
                format!("{} wants to send you something…", peer.name)
            },
            peer: Some(peer),
            saved_to: Some(out_dir.display().to_string()),
            ..Default::default()
        };
        let ropts = ReceiveOptions {
            out_dir,
            overwrite: false,
        };
        let opts = inner.options();
        let app2 = app.clone();
        inner.task = Some(tauri::async_runtime::spawn(async move {
            let sink_app = app2.clone();
            let sink =
                move |e: Event| update(&sink_app, generation, |inner| super::apply_event(inner, e));
            let ask_app = app2.clone();
            let decide = move |incoming| super::ask(ask_app, generation, incoming);
            let r = request.receive(&ropts, &opts, &sink, decide).await;
            finish(&app2, generation, r.map(Some));
        }));
    }
    attention(app);
    publish(app);
}

/// Flash the taskbar, so a request isn't missed behind other windows.
pub(crate) fn attention(app: &AppHandle) {
    #[cfg(desktop)]
    if let Some(window) = app.get_webview_window("main") {
        let _ = window.request_user_attention(Some(tauri::UserAttentionType::Critical));
    }
    #[cfg(mobile)]
    let _ = app;
}

/// The direct-link provider that reaches devices found over Bluetooth, while
/// "Direct connection" is on.
pub(crate) fn direct_for(inner: &super::Inner) -> Option<rusp_core::direct::DirectHandle> {
    inner.direct.clone().filter(|_| inner.settings.direct)
}

/// Ask once per run for what Bluetooth needs, when it is the only thing
/// missing and "Direct connection" is on: without it, devices that share no
/// network don't show up. On Android, Bluetooth that works may still lack
/// the connect permission, which PCs that can't advertise need: that is
/// asked for the same way.
fn ask_for_bluetooth(service: &NearbyService, direct_on: bool) {
    use rusp_core::direct::Perm;
    use rusp_core::nearby::RadioState;
    use std::sync::atomic::{AtomicBool, Ordering};
    static ASKED: AtomicBool = AtomicBool::new(false);
    if !direct_on {
        return;
    }
    let missing = match service.bluetooth() {
        Some(RadioState::Permission(Perm::Askable)) => true,
        #[cfg(target_os = "android")]
        Some(RadioState::Ready) => {
            use crate::direct_android::{Need, extras_missing};
            extras_missing(Need::Bluetooth)
        }
        _ => false,
    };
    if !missing {
        return;
    }
    if ASKED.swap(true, Ordering::Relaxed) {
        return;
    }
    let service = service.clone();
    tauri::async_runtime::spawn(async move {
        service.request_bluetooth_permission().await;
    });
}

/// Look for devices while the Send screen is open, or stop.
pub(crate) fn scan(app: &AppHandle, on: bool) {
    let state = app.state::<AppState>();
    let start = {
        let mut inner = state.0.lock().unwrap();
        inner.scan_wanted = on;
        if on == inner.scan.is_some() {
            return;
        }
        if let Some(task) = inner.scan.take() {
            task.abort();
            inner.devices.clear();
            inner.prober = None;
        }
        if on {
            inner.nearby.clone().map(|s| (s, inner.settings.direct))
        } else {
            None
        }
    };
    // Outside the lock: starting a scan asks the slot whether the app is
    // busy, and that takes the lock.
    if let Some((service, direct_on)) = start {
        ask_for_bluetooth(&service, direct_on);
        let mut scan = service.scan();
        let mut inner = state.0.lock().unwrap();
        // Turned off, or started again, meanwhile.
        if inner.scan_wanted && inner.scan.is_none() {
            inner.prober = Some(scan.prober());
            #[cfg(target_os = "android")]
            let lock = super::android::MulticastLock::acquire();
            let app2 = app.clone();
            inner.scan = Some(tauri::async_runtime::spawn(async move {
                #[cfg(target_os = "android")]
                let _lock = lock;
                while let Some(devices) = scan.changed().await {
                    app2.state::<AppState>().0.lock().unwrap().devices = devices;
                    publish(&app2);
                }
            }));
        }
    }
    publish(app);
}

/// How long Android stays visible after Rusp leaves the screen. Picking a
/// file or answering a permission prompt takes Rusp off screen for a
/// moment; hiding at once would end the Bluetooth advert, scan and GATT
/// server, drop a PC writing its advert to the phone, and forget the
/// devices heard.
const HIDE_AFTER: Duration = Duration::from_secs(30);

/// The hide waiting out [`HIDE_AFTER`], called off if Rusp comes back.
static HIDING: Mutex<Grace> = Mutex::new(Grace::new());

/// Something done after a while, unless called off meanwhile.
#[derive(Debug, Default)]
struct Grace {
    /// Bumped whenever a wait ends, so an older one can't go ahead.
    generation: u64,
    waiting: bool,
}

impl Grace {
    const fn new() -> Grace {
        Grace {
            generation: 0,
            waiting: false,
        }
    }

    /// Start waiting: what to hand [`fire`](Self::fire) when the time is
    /// up, or `None` if a wait already runs.
    fn start(&mut self) -> Option<u64> {
        if self.waiting {
            return None;
        }
        self.waiting = true;
        Some(self.generation)
    }

    fn cancel(&mut self) {
        if self.waiting {
            self.waiting = false;
            self.generation = self.generation.wrapping_add(1);
        }
    }

    /// The time is up for the wait `due`: whether to go ahead, which is
    /// once, and only if it wasn't called off.
    fn fire(&mut self, due: u64) -> bool {
        let go = self.waiting && self.generation == due;
        if go {
            self.waiting = false;
            self.generation = self.generation.wrapping_add(1);
        }
        go
    }
}

/// Android: visible while Rusp is on screen, and [`HIDE_AFTER`] longer.
/// Desktop apps stay visible while they run.
pub(crate) fn foreground(app: &AppHandle, on: bool) {
    if !on {
        scan(app, false);
    }
    if !MOBILE {
        return;
    }
    if on {
        // Held while showing, so a hide that is due can't come after.
        let mut hiding = HIDING.lock().unwrap();
        hiding.cancel();
        show(app, true);
        return;
    }
    let Some(due) = HIDING.lock().unwrap().start() else {
        return;
    };
    let app = app.clone();
    tauri::async_runtime::spawn(async move {
        tokio::time::sleep(HIDE_AFTER).await;
        let _ = tauri::async_runtime::spawn_blocking(move || {
            let mut hiding = HIDING.lock().unwrap();
            if hiding.fire(due) {
                show(&app, false);
            }
        })
        .await;
    });
}

/// Be visible to devices nearby, or not.
fn show(app: &AppHandle, on: bool) {
    let service = app.state::<AppState>().0.lock().unwrap().nearby.clone();
    let Some(service) = service else {
        return;
    };
    if let Err(e) = service.set_visible(on) {
        tracing::warn!("can't be visible to nearby devices: {e}");
    }
    #[cfg(target_os = "android")]
    {
        let held = (on && service.is_visible()).then(super::android::MulticastLock::acquire);
        app.state::<AppState>().0.lock().unwrap().visible_lock = held;
    }
    note_bluetooth(app, &service);
    publish(app);
}

/// How often the Bluetooth note is brought up to date.
const BLUETOOTH_CHECK: Duration = Duration::from_secs(2);

/// Keep the note on being found over Bluetooth up to date: the advert can
/// fail or come back at any time, and nothing announces it.
fn watch_bluetooth(app: AppHandle, service: NearbyService) {
    std::thread::spawn(move || {
        loop {
            if note_bluetooth(&app, &service) {
                publish(&app);
            }
            std::thread::sleep(BLUETOOTH_CHECK);
        }
    });
}

/// Take what the service says about being found over Bluetooth into the
/// app's state; whether that changed it. Asks the service before taking
/// the app's lock: the service may hold its own while it asks the slot,
/// which takes the app's.
fn note_bluetooth(app: &AppHandle, service: &NearbyService) -> bool {
    let note = service.bluetooth_note().map(|n| n.to_string());
    let state = app.state::<AppState>();
    let mut inner = state.0.lock().unwrap();
    std::mem::replace(&mut inner.bluetooth_note, note.clone()) != note
}

/// Whether Windows treats a network this device is on as Public, which its
/// firewall closes to devices nearby. Checked now and then, since the user
/// can change it while Rusp runs.
#[cfg(windows)]
fn watch_network_category(app: AppHandle) {
    std::thread::spawn(move || {
        loop {
            let public = netlist::public_network().unwrap_or(false);
            let changed = {
                let state = app.state::<AppState>();
                let mut inner = state.0.lock().unwrap();
                std::mem::replace(&mut inner.public_network, public) != public
            };
            if changed {
                publish(&app);
            }
            std::thread::sleep(std::time::Duration::from_secs(10));
        }
    });
}

#[cfg(windows)]
mod netlist {
    use windows::Win32::Networking::NetworkListManager::{
        INetworkListManager, NLM_ENUM_NETWORK_CONNECTED, NLM_NETWORK_CATEGORY_PUBLIC,
        NetworkListManager,
    };
    use windows::Win32::System::Com::{
        CLSCTX_ALL, COINIT_MULTITHREADED, CoCreateInstance, CoInitializeEx,
    };

    /// Whether a connected network that carries a local-network address is
    /// in the Public category. Other networks, like a VPN's, don't matter.
    pub fn public_network() -> windows::core::Result<bool> {
        let adapters: Vec<String> = if_addrs::get_if_addrs()
            .unwrap_or_default()
            .into_iter()
            .filter(|i| rusp_core::nearby::is_local(i.ip()))
            .map(|i| i.adapter_name.trim_matches(['{', '}']).to_ascii_uppercase())
            .collect();
        // SAFETY: plain COM calls on this thread, which joins the
        // multithreaded apartment first; every interface is released on drop.
        unsafe {
            let _ = CoInitializeEx(None, COINIT_MULTITHREADED);
            let list: INetworkListManager =
                CoCreateInstance(&NetworkListManager, None, CLSCTX_ALL)?;
            let networks = list.GetNetworks(NLM_ENUM_NETWORK_CONNECTED)?;
            loop {
                let mut next = [None];
                networks.Next(&mut next, None)?;
                let Some(network) = next[0].take() else {
                    return Ok(false);
                };
                if network.GetCategory()? != NLM_NETWORK_CATEGORY_PUBLIC {
                    continue;
                }
                let connections = network.GetNetworkConnections()?;
                loop {
                    let mut next = [None];
                    connections.Next(&mut next, None)?;
                    let Some(connection) = next[0].take() else {
                        break;
                    };
                    let adapter = format!("{:?}", connection.GetAdapterId()?).to_ascii_uppercase();
                    if adapters.contains(&adapter) {
                        return Ok(true);
                    }
                }
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::Grace;

    #[test]
    fn a_hide_goes_ahead_once_when_not_called_off() {
        let mut g = Grace::new();
        let due = g.start().unwrap();
        assert!(g.fire(due));
        assert!(!g.fire(due));
    }

    #[test]
    fn coming_back_calls_the_hide_off() {
        let mut g = Grace::new();
        let due = g.start().unwrap();
        g.cancel();
        assert!(!g.fire(due));
    }

    #[test]
    fn an_old_hide_does_not_cut_a_new_wait_short() {
        let mut g = Grace::new();
        let old = g.start().unwrap();
        g.cancel();
        let new = g.start().unwrap();
        assert!(!g.fire(old));
        assert!(g.fire(new));
    }

    #[test]
    fn leaving_twice_keeps_the_first_wait() {
        let mut g = Grace::new();
        let due = g.start().unwrap();
        assert_eq!(g.start(), None);
        assert!(g.fire(due));
    }

    #[test]
    fn calling_off_with_nothing_waiting_changes_nothing() {
        let mut g = Grace::new();
        g.cancel();
        let due = g.start().unwrap();
        g.cancel();
        g.cancel();
        let again = g.start().unwrap();
        assert!(!g.fire(due));
        assert!(g.fire(again));
    }
}
