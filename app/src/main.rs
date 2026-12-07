//! Rusp app UI (Leptos, compiled to WASM). All state lives in the Tauri
//! backend; this renders the latest snapshot and calls commands.

mod icons;
mod qr;
mod tauri;

use std::time::Duration;

use leptos::prelude::*;
use leptos::task::spawn_local;
use serde::de::IgnoredAny;
use serde::{Deserialize, Serialize};

use crate::icons::{Ico, Icon};
use crate::qr::{CodeQr, Scan, Scanner, Want};
use crate::tauri::{NoArgs, call, run};

// ---------------------------------------------------------------------------
// Mirrors of the backend's types
// ---------------------------------------------------------------------------

#[derive(Deserialize, Clone, Default, PartialEq)]
#[serde(rename_all = "camelCase", default)]
struct FileView {
    path: String,
    size: u64,
}

#[derive(Deserialize, Clone, Default, PartialEq)]
#[serde(rename_all = "camelCase", default)]
struct OfferView {
    count: usize,
    total: u64,
    files: Vec<FileView>,
    more: usize,
    text: Option<String>,
}

/// The device on the other end of a Nearby transfer.
#[derive(Deserialize, Clone, Default, PartialEq)]
#[serde(rename_all = "camelCase", default)]
struct PeerView {
    name: String,
    platform: String,
    /// `"remembered"`, `"new"` or `"mismatch"`.
    trust: String,
    /// Until the two devices remember each other.
    check: Option<String>,
    /// It remembers this device.
    knows_you: bool,
    calls_itself: Option<String>,
}

/// One attempt at a direct link, for the details sheet.
#[derive(Deserialize, Clone, Default, PartialEq)]
#[serde(rename_all = "camelCase", default)]
struct AttemptView {
    /// How far it got, or "Used".
    step: String,
    reason: Option<String>,
    band: Option<String>,
    /// Bytes per second while the transfer used it.
    rate: Option<f64>,
}

/// Which way the data goes right now.
#[derive(Deserialize, Clone, Default, PartialEq)]
#[serde(rename_all = "camelCase", default)]
struct RouteView {
    /// `"lan"`, `"relay"`, `"setting_up"`, `"direct"` or `"back"`.
    kind: String,
    text: String,
    reason: Option<String>,
    attempts: Vec<AttemptView>,
}

/// Asking whether this device may leave its Wi-Fi for a faster link.
#[derive(Deserialize, Clone, Default, PartialEq)]
#[serde(rename_all = "camelCase", default)]
struct ConsentView {
    peer: String,
    minutes: u32,
    /// When no answer counts as no, in milliseconds since the Unix epoch.
    ends_at: f64,
}

#[derive(Deserialize, Clone, Default, PartialEq)]
#[serde(rename_all = "camelCase", default)]
struct Status {
    phase: String,
    sending: bool,
    code: Option<String>,
    qr: Option<String>,
    peer: Option<PeerView>,
    remember: bool,
    to: Option<String>,
    /// Sent to a scanned QR code: send again goes there.
    scanned: bool,
    message: String,
    via: Option<String>,
    route: Option<RouteView>,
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

#[derive(Deserialize, Clone, Default, PartialEq)]
#[serde(rename_all = "camelCase", default)]
struct PickedView {
    name: String,
    size: u64,
    is_dir: bool,
    count: usize,
}

/// The kind of code a send gets: `"digits"` or `{"words": n}`.
#[derive(Serialize, Deserialize, Clone, Copy, Default, PartialEq)]
#[serde(rename_all = "snake_case")]
enum CodeStyle {
    #[default]
    Digits,
    Words(u8),
}

/// Who can send to this device without a code.
#[derive(Serialize, Deserialize, Clone, Copy, Default, PartialEq)]
#[serde(rename_all = "snake_case")]
enum NearbyMode {
    #[default]
    Everyone,
    Known,
    Off,
}

#[derive(Serialize, Deserialize, Clone, Default, PartialEq)]
#[serde(rename_all = "camelCase", default)]
struct SettingsView {
    relay: String,
    relay_password: String,
    lan: bool,
    download_dir: String,
    code_style: CodeStyle,
    device_name: String,
    nearby: NearbyMode,
    /// "Direct connection".
    direct: bool,
    /// Show the QR code that phones scan to send here on Receive.
    receive_qr: bool,
}

/// A device in the Nearby list.
#[derive(Deserialize, Clone, Default, PartialEq)]
#[serde(rename_all = "camelCase", default)]
struct DeviceView {
    id: String,
    name: String,
    platform: String,
    remembered: bool,
    busy: bool,
    bluetooth: bool,
}

/// This device, as others nearby see it.
#[derive(Deserialize, Clone, Default, PartialEq)]
#[serde(rename_all = "camelCase", default)]
struct MeView {
    name: String,
    fingerprint: String,
    visible: bool,
    public_network: bool,
    /// Why devices that share no network can't all find this one over
    /// Bluetooth, if so.
    bluetooth: Option<String>,
    unavailable: Option<String>,
    /// The QR code that phones scan to send here, while everyone may send.
    qr: Option<String>,
    can_offer_network: bool,
    /// When the network offered with the QR code goes, in milliseconds
    /// since the Unix epoch.
    offer_ends_at: Option<f64>,
}

/// Who a scanned QR code names.
#[derive(Deserialize, Clone, Default, PartialEq)]
#[serde(rename_all = "camelCase", default)]
struct TargetView {
    name: String,
    platform: String,
    /// `"remembered"`, `"new"` or `"mismatch"`.
    trust: String,
}

/// A remembered or blocked device.
#[derive(Deserialize, Clone, Default, PartialEq)]
#[serde(rename_all = "camelCase", default)]
struct RememberedView {
    id: String,
    name: String,
    own_name: String,
    platform: String,
    fingerprint: String,
    remembered: bool,
    blocked: bool,
    auto_accept: bool,
}

#[derive(Deserialize, Clone, Default, PartialEq)]
#[serde(rename_all = "camelCase", default)]
struct Snapshot {
    status: Status,
    picked: Vec<PickedView>,
    settings: SettingsView,
    mobile: bool,
    devices: Vec<DeviceView>,
    me: MeView,
    remembered: Vec<RememberedView>,
}

impl Snapshot {
    fn busy(&self) -> bool {
        !self.status.phase.is_empty() && self.status.phase != "idle"
    }
}

#[derive(Deserialize)]
struct DropPayload {
    #[serde(default)]
    paths: Vec<String>,
}

/// Files and text shared into the app from another app (Android).
#[derive(Deserialize, Default)]
#[serde(rename_all = "camelCase", default)]
struct SharedView {
    files: usize,
    text: Option<String>,
}

// ---------------------------------------------------------------------------
// Shared state and helpers
// ---------------------------------------------------------------------------

#[derive(Clone, Copy, PartialEq)]
enum Tab {
    Send,
    Receive,
    Settings,
}

#[derive(Clone, Copy)]
struct Ctx {
    snap: RwSignal<Snapshot>,
    toast: RwSignal<Option<String>>,
    tab: RwSignal<Tab>,
    dragging: RwSignal<bool>,
    /// The message being written on the Send tab.
    draft: RwSignal<String>,
    /// The app is on screen.
    shown: RwSignal<bool>,
}

/// Arguments of the commands that turn something on or off.
#[derive(Serialize)]
struct Switch {
    on: bool,
}

/// The receiver's answer to an offer.
#[derive(Serialize)]
struct Answer {
    accept: bool,
    remember: bool,
    block: bool,
}

impl Ctx {
    fn notify(self, msg: impl Into<String>) {
        let msg = msg.into();
        self.toast.set(Some(msg.clone()));
        let toast = self.toast;
        set_timeout(
            move || {
                if toast.get_untracked().as_deref() == Some(msg.as_str()) {
                    toast.set(None);
                }
            },
            Duration::from_secs(4),
        );
    }

    /// Run a command in the background and show its error, if any.
    fn act<A: Serialize + 'static>(self, cmd: &'static str, args: A) {
        spawn_local(async move {
            if let Err(e) = run(cmd, &args).await {
                self.notify(e);
            }
        });
    }

    fn drop_paths(self, paths: Vec<String>) {
        if paths.is_empty() {
            return;
        }
        if self.snap.with_untracked(Snapshot::busy) {
            self.notify("Finish the current transfer before adding files.");
            return;
        }
        #[derive(Serialize)]
        struct Args {
            paths: Vec<String>,
        }
        self.tab.set(Tab::Send);
        self.act("add_paths", Args { paths });
    }

    /// Picks up anything shared into the app from another app's share sheet:
    /// the backend adds the files, and shared text goes into the message.
    fn take_shared(self) {
        spawn_local(async move {
            let shared = match call::<Option<SharedView>>("take_shared", &NoArgs {}).await {
                Ok(Some(s)) if s.files > 0 || s.text.is_some() => s,
                Ok(_) => return,
                Err(e) => return self.notify(e),
            };
            self.tab.set(Tab::Send);
            if let Some(text) = shared.text {
                self.draft.update(|d| {
                    if !d.trim().is_empty() {
                        d.push('\n');
                    }
                    d.push_str(&text);
                });
            }
            if shared.files > 0 {
                self.notify(format!("Added {}", plural(shared.files, "shared file")));
            }
        });
    }
}

fn ctx() -> Ctx {
    expect_context::<Ctx>()
}

fn fmt_bytes(n: u64) -> String {
    const UNITS: [&str; 6] = ["B", "KB", "MB", "GB", "TB", "PB"];
    if n < 1024 {
        return format!("{n} B");
    }
    let mut v = n as f64;
    let mut unit = 0;
    while v >= 1024.0 && unit < UNITS.len() - 1 {
        v /= 1024.0;
        unit += 1;
    }
    format!("{v:.1} {}", UNITS[unit])
}

/// A rate like the route chip shows it: "80 MB/s", "4.4 MB/s", "350 kB/s".
fn fmt_rate(bytes_per_sec: f64) -> String {
    match bytes_per_sec {
        r if r >= 9.95e6 => format!("{:.0} MB/s", r / 1e6),
        r if r >= 1e6 => {
            let mb = format!("{:.1}", r / 1e6);
            format!("{} MB/s", mb.strip_suffix(".0").unwrap_or(&mb))
        }
        r => format!("{:.0} kB/s", r / 1e3),
    }
}

fn plural(n: usize, word: &str) -> String {
    if n == 1 {
        format!("1 {word}")
    } else {
        format!("{n} {word}s")
    }
}

fn badge(name: &str, is_dir: bool) -> String {
    if is_dir {
        return "DIR".into();
    }
    let base = name.rsplit('/').next().unwrap_or(name);
    match base.rsplit_once('.') {
        Some((stem, ext)) if !stem.is_empty() && !ext.is_empty() && ext.len() <= 4 => {
            ext.to_uppercase()
        }
        _ => "FILE".into(),
    }
}

/// Typed digits grouped as "482 913". `None` when the input isn't digits (a
/// word code), so it's left as typed.
fn format_digits(typed: &str) -> Option<String> {
    if !typed
        .chars()
        .all(|c| c.is_ascii_digit() || c == ' ' || c == '-')
    {
        return None;
    }
    let digits: String = typed.chars().filter(char::is_ascii_digit).take(6).collect();
    Some(if digits.len() > 3 {
        format!("{} {}", &digits[..3], &digits[3..])
    } else {
        digits
    })
}

/// A code as one word on a command line: `482913` for a six-digit code.
fn compact_code(code: &str) -> String {
    if code.chars().all(|c| c.is_ascii_digit() || c == '-') {
        code.replace('-', "")
    } else {
        code.to_string()
    }
}

/// Errors from the core are lowercase fragments ("relay refused the
/// connection: …"); shown on their own, they read better as sentences.
fn sentence(s: &str) -> String {
    let mut chars = s.chars();
    let mut out: String = chars
        .next()
        .map(|c| c.to_uppercase().chain(chars).collect())
        .unwrap_or_default();
    if !out.is_empty() && !out.ends_with(['.', '!', '?', '…']) {
        out.push('.');
    }
    out
}

fn platform_icon(platform: &str) -> Icon {
    match platform {
        "android" => Icon::Phone,
        "cli" => Icon::Terminal,
        _ => Icon::Computer,
    }
}

fn platform_label(platform: &str) -> &'static str {
    match platform {
        "android" => "Android",
        "windows" => "Windows",
        "linux" => "Linux",
        "macos" => "macOS",
        "cli" => "Terminal",
        _ => "Device",
    }
}

/// What the Send screen holds, for "Send 3 files (1.2 GB) to …?".
fn send_summary(picked: &[PickedView], text: &str) -> String {
    offer_summary(&OfferView {
        count: picked.iter().map(|p| p.count).sum(),
        total: picked.iter().map(|p| p.size).sum(),
        text: (!text.trim().is_empty()).then(String::new),
        ..OfferView::default()
    })
}

/// What an offer holds, for "… wants to send you 3 files (1.2 GB)".
fn offer_summary(o: &OfferView) -> String {
    let files =
        (o.count > 0).then(|| format!("{} ({})", plural(o.count, "file"), fmt_bytes(o.total)));
    match (files, o.text.is_some()) {
        (Some(files), true) => format!("{files} and a message"),
        (Some(files), false) => files,
        (None, _) => "a message".into(),
    }
}

/// Windows closes Public networks to devices nearby; say so, and where to change it.
#[component]
fn PublicNetwork() -> impl IntoView {
    let ctx = ctx();
    view! {
        <Show when=move || ctx.snap.with(|s| s.me.public_network)>
            <div class="notice" role="note">
                <Ico icon=Icon::Alert />
                <p>
                    "Windows treats this network as Public, so other devices can't send to this PC. You can still send to them."
                </p>
                <button class="btn ghost" on:click=move |_| ctx.act("open_network_settings", NoArgs {})>
                    "Network settings"
                </button>
            </div>
        </Show>
    }
}

/// What to say about being found over Bluetooth: only while visible, as
/// the note is about who finds this device.
fn bluetooth_note(me: &MeView) -> Option<String> {
    me.bluetooth.clone().filter(|_| me.visible)
}

/// Says when devices that share no network can't all find this one over
/// Bluetooth, and goes once they can.
#[component]
fn BluetoothNote() -> impl IntoView {
    let ctx = ctx();
    let note = Memo::new(move |_| ctx.snap.with(|s| bluetooth_note(&s.me)));
    move || {
        note.get().map(|n| {
            view! { <p class="hint" role="note">{n}</p> }
        })
    }
}

fn route_label(s: &SettingsView) -> String {
    let relay = s.relay.trim();
    match (s.lan, relay.is_empty()) {
        (true, false) => format!("Local network · {relay}"),
        (true, true) => "Local network only".into(),
        (false, false) => format!("Relay {relay}"),
        (false, true) => "No route set".into(),
    }
}

fn prefers_reduced_motion() -> bool {
    use wasm_bindgen::JsCast;
    let win = js_sys::global();
    let Ok(f) = js_sys::Reflect::get(&win, &"matchMedia".into()) else {
        return false;
    };
    let Ok(f) = f.dyn_into::<js_sys::Function>() else {
        return false;
    };
    f.call1(&win, &"(prefers-reduced-motion: reduce)".into())
        .ok()
        .and_then(|mql| js_sys::Reflect::get(&mql, &"matches".into()).ok())
        .and_then(|m| m.as_bool())
        .unwrap_or(false)
}

fn main() {
    console_error_panic_hook::set_once();
    leptos::mount::mount_to_body(App);
}

// ---------------------------------------------------------------------------
// Shell
// ---------------------------------------------------------------------------

#[component]
fn App() -> impl IntoView {
    let snap = RwSignal::new(Snapshot::default());
    let toast = RwSignal::new(None::<String>);
    let tab = RwSignal::new(Tab::Send);
    let dragging = RwSignal::new(false);
    let draft = RwSignal::new(String::new());
    let shown = RwSignal::new(!document().hidden());
    let ctx = Ctx {
        snap,
        toast,
        tab,
        dragging,
        draft,
        shown,
    };
    provide_context(ctx);

    // Android is visible to devices nearby only while Rusp is on screen,
    // and no app looks for devices while it is hidden.
    let report_shown = move || {
        let on = !document().hidden();
        shown.set(on);
        ctx.act("nearby_active", Switch { on });
    };
    report_shown();
    window_event_listener_untyped("visibilitychange", move |_| report_shown());

    spawn_local(async move {
        tauri::listen("state", move |s: Snapshot| snap.set(s)).await;
        match call::<Snapshot>("get_snapshot", &NoArgs {}).await {
            Ok(s) => snap.set(s),
            Err(e) => ctx.notify(e),
        }
        // Shared from another app: at launch (possibly before this page
        // loaded), or later while the app was running.
        tauri::listen("shared", move |_: IgnoredAny| ctx.take_shared()).await;
        ctx.take_shared();
        // Desktop drag and drop onto the window.
        tauri::listen("tauri://drag-enter", move |_: IgnoredAny| {
            dragging.set(true)
        })
        .await;
        tauri::listen("tauri://drag-leave", move |_: IgnoredAny| {
            dragging.set(false)
        })
        .await;
        tauri::listen("tauri://drag-drop", move |p: DropPayload| {
            dragging.set(false);
            ctx.drop_paths(p.paths);
        })
        .await;
    });

    let busy = Memo::new(move |_| snap.with(Snapshot::busy));

    view! {
        <div class="shell" class:busy=move || busy.get()>
            <Band busy />
            <main class="main">
                {move || {
                    if busy.get() {
                        view! { <TransferView /> }.into_any()
                    } else {
                        match tab.get() {
                            Tab::Send => view! { <SendView /> }.into_any(),
                            Tab::Receive => view! { <ReceiveView /> }.into_any(),
                            Tab::Settings => view! { <SettingsPanel /> }.into_any(),
                        }
                    }
                }}
            </main>
            <Show when=move || toast.get().is_some()>
                <div class="toast" role="status" on:click=move |_| toast.set(None)>
                    {move || toast.get().unwrap_or_default()}
                </div>
            </Show>
        </div>
    }
}

/// The blue band: wordmark, route and tabs; during a transfer it becomes the
/// board that carries the code.
#[component]
fn Band(busy: Memo<bool>) -> impl IntoView {
    let ctx = ctx();
    let route = Memo::new(move |_| ctx.snap.with(|s| route_label(&s.settings)));
    let status = Memo::new(move |_| ctx.snap.with(|s| s.status.clone()));
    let code = Memo::new(move |_| status.with(|s| s.code.clone().unwrap_or_default()));
    let sending = Memo::new(move |_| status.with(|s| s.sending));
    let waiting = Memo::new(move |_| status.with(|s| s.phase == "waiting"));
    let peer = Memo::new(move |_| status.with(|s| s.peer.clone()));
    let tab_button = move |t: Tab, label: &'static str| {
        view! {
            <button
                class="tab"
                role="tab"
                aria-selected=move || (ctx.tab.get() == t).to_string()
                class:active=move || ctx.tab.get() == t
                on:click=move |_| ctx.tab.set(t)
            >
                {label}
            </button>
        }
    };
    let copy_code = move |_| {
        let c = compact_code(&code.get_untracked());
        spawn_local(async move {
            match tauri::copy(&c).await {
                Ok(()) => ctx.notify("Code copied"),
                Err(e) => ctx.notify(format!("Couldn't copy: {e}")),
            }
        });
    };

    view! {
        <header class="band">
            <div class="column">
                <div class="band-top">
                    <span class="wordmark" role="img" aria-label="rusp">
                        {"rusp"
                            .chars()
                            .map(|c| view! { <span class="mark-tile" aria-hidden="true">{c.to_string()}</span> })
                            .collect_view()}
                    </span>
                    <span class="route">{move || route.get()}</span>
                </div>
                <Show
                    when=move || busy.get()
                    fallback=move || {
                        view! {
                            <nav class="tabs" role="tablist" aria-label="Sections">
                                {tab_button(Tab::Send, "Send")}
                                {tab_button(Tab::Receive, "Receive")}
                                {tab_button(Tab::Settings, "Settings")}
                            </nav>
                        }
                    }
                >
                    <div class="board-head">
                        <h1>
                            {move || match (status.with(|s| s.phase.clone()).as_str(), sending.get()) {
                                ("done", true) => "Sent",
                                ("done", false) => "Received",
                                ("failed" | "stopped", _) => "Stopped",
                                (_, true) => "Sending",
                                (_, false) => "Receiving",
                            }}
                        </h1>
                        <RouteChip />
                    </div>
                    {move || {
                        let c = code.get();
                        let compact = Signal::derive(move || !waiting.get());
                        (!c.is_empty()).then(|| view! { <FlapBoard code=c compact /> })
                    }}
                    // A nearby device instead of a code: where the transfer goes, or comes from.
                    {move || {
                        peer.get()
                            .filter(|_| code.with(String::is_empty))
                            .map(|p| {
                                view! {
                                    <div class="peer-plate">
                                        <span class="plate-tile" aria-hidden="true">
                                            <Ico icon=platform_icon(&p.platform) />
                                        </span>
                                        <span class="plate-text">
                                            <span class="plate-label">
                                                {move || if sending.get() { "To" } else { "From" }}
                                            </span>
                                            <span class="plate-name">{p.name.clone()}</span>
                                        </span>
                                    </div>
                                }
                            })
                    }}
                    // Until the code arrives, the transfer screen says it is getting one.
                    <Show when=move || sending.get() && waiting.get() && !code.with(String::is_empty)>
                        <div class="board-foot">
                            <div class="board-foot-main">
                                <p>
                                    "On the other device, choose Receive and scan or type this code, or run "
                                    <code>{move || format!("rusp {}", compact_code(&code.get()))}</code>
                                </p>
                                <button class="btn on-band" on:click=copy_code>
                                    <Ico icon=Icon::Copy />
                                    "Copy code"
                                </button>
                            </div>
                            {move || {
                                let c = code.get();
                                let text = status.with(|s| s.qr.clone()).unwrap_or(c);
                                (!text.is_empty())
                                    .then(|| view! { <figure class="qr-card"><CodeQr text /></figure> })
                            }}
                        </div>
                    </Show>
                </Show>
            </div>
        </header>
    }
}

/// The code on split-flap tiles. A six-digit code is one row of large digit
/// flaps ("482 913"); a word code has the nameplate digits on the first row
/// and each word on its own row. Tiles riffle and settle left to right.
#[component]
fn FlapBoard(code: String, compact: Signal<bool>) -> impl IntoView {
    const TICK_MS: f64 = 46.0;
    let numeric = code.chars().all(|c| c.is_ascii_digit() || c == '-');
    // A digit-only board has digit drums, like the platform numbers on a real one.
    let alphabet: &'static [u8] = if numeric {
        b"0123456789"
    } else {
        b"ABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789"
    };
    let rows: Vec<Vec<char>> = code
        .split('-')
        .map(|w| w.to_uppercase().chars().collect())
        .collect();
    let mut finals = Vec::new();
    let mut settle_at = Vec::new();
    for (r, row) in rows.iter().enumerate() {
        for (c, ch) in row.iter().enumerate() {
            finals.push(*ch);
            // One row when numeric: settle across both groups in turn.
            let step = if numeric {
                finals.len() as u32 * 2
            } else {
                c as u32 * 2 + r as u32 * 3
            };
            settle_at.push(4 + step);
        }
    }
    let reduce = prefers_reduced_motion();
    // (glyph, flip parity): changing the parity restarts the flap animation.
    let tiles = RwSignal::new(
        finals
            .iter()
            .map(|&c| if reduce { (c, false) } else { (' ', false) })
            .collect::<Vec<_>>(),
    );
    if !reduce {
        // Timed from the clock, not by counting ticks: a throttled background
        // tab still lands on the real code as soon as it runs again.
        let started = js_sys::Date::now();
        let handle = StoredValue::new(None::<IntervalHandle>);
        let h = set_interval_with_handle(
            move || {
                let elapsed = js_sys::Date::now() - started;
                let mut settled = true;
                tiles.update(|v| {
                    for (i, tile) in v.iter_mut().enumerate() {
                        if elapsed < f64::from(settle_at[i]) * TICK_MS {
                            let pick = (js_sys::Math::random() * alphabet.len() as f64) as usize;
                            *tile = (alphabet[pick.min(alphabet.len() - 1)] as char, !tile.1);
                            settled = false;
                        } else if tile.0 != finals[i] {
                            *tile = (finals[i], !tile.1);
                        }
                    }
                });
                if settled && let Some(h) = handle.get_value() {
                    h.clear();
                }
            },
            Duration::from_millis(TICK_MS as u64),
        )
        .ok();
        handle.set_value(h);
        on_cleanup(move || {
            if let Some(h) = handle.try_get_value().flatten() {
                h.clear();
            }
        });
    }

    let label = format!("Code {}", code.replace('-', " "));
    // Every row is the same width, padded with blank flaps like a real board.
    let width = rows.iter().map(Vec::len).max().unwrap_or(0).max(8);
    // Compact, the rows pair up in two columns ("1303 OPEN" over "VOID LIFE"),
    // each padded to its column's width; the stylesheet sizes the tiles so the
    // widest pairing fits on the line.
    let column_width: Vec<usize> = (0..2)
        .map(|col| {
            rows.iter()
                .skip(col)
                .step_by(2)
                .map(Vec::len)
                .max()
                .unwrap_or(0)
        })
        .collect();
    let pair_cells: usize = column_width.iter().sum();
    let mut index = 0;
    let mut cell = move |digit: bool| {
        let i = index;
        index += 1;
        view! {
            <span
                class="flap"
                class:digit=digit
                class:a=move || tiles.with(|v| v[i].1)
                class:b=move || tiles.with(|v| !v[i].1)
            >
                <span class="glyph">{move || tiles.with(|v| v[i].0.to_string())}</span>
            </span>
        }
    };
    if numeric {
        let groups = rows
            .iter()
            .enumerate()
            .map(|(g, row)| {
                let gap = (g > 0).then(|| view! { <span class="flap gap"></span> });
                let digits = row.iter().map(|_| cell(true)).collect_view();
                view! { {gap}{digits} }
            })
            .collect_view();
        return view! {
            <div class="board numeric" class:compact=move || compact.get() role="img" aria-label=label>
                <div class="board-rows" aria-hidden="true">
                    <div class="board-row">{groups}</div>
                </div>
            </div>
        }
        .into_any();
    }
    let row_views = rows
        .iter()
        .enumerate()
        .map(|(r, row)| {
            let cells = row
                .iter()
                .map(|ch| cell(ch.is_ascii_digit() && r == 0))
                .collect_view();
            let pad = (row.len()..width)
                .map(|p| {
                    let spare = p >= column_width[r % 2];
                    view! { <span class="flap pad" class:spare=spare></span> }
                })
                .collect_view();
            view! { <div class="board-row">{cells}{pad}</div> }
        })
        .collect_view();

    view! {
        <div
            class="board"
            class:compact=move || compact.get()
            style=format!("--pair-cells: {}", pair_cells.max(1))
            role="img"
            aria-label=label
        >
            <div class="board-rows" aria-hidden="true">{row_views}</div>
        </div>
    }
    .into_any()
}

// ---------------------------------------------------------------------------
// Send
// ---------------------------------------------------------------------------

#[component]
fn SendView() -> impl IntoView {
    let ctx = ctx();
    let text = ctx.draft;
    let picked = Memo::new(move |_| ctx.snap.with(|s| s.picked.clone()));
    let mobile = Memo::new(move |_| ctx.snap.with(|s| s.mobile));
    // Scanning the QR code of a device to send to, then who that is.
    let can_scan = Memo::new(move |_| ctx.snap.with(|s| s.mobile && s.me.unavailable.is_none()));
    let scanning = RwSignal::new(false);
    let scanned = RwSignal::new(None::<(String, TargetView)>);

    let send = move |_| {
        let t = text.get_untracked();
        spawn_local(async move {
            #[derive(Serialize)]
            struct Args {
                text: Option<String>,
            }
            // The message stays until the send succeeds (see the Done button),
            // like the picked files, so a failed send can be retried as it was.
            if let Err(e) = run("start_send", &Args { text: Some(t) }).await {
                ctx.notify(e);
            }
        });
    };
    let send_to = Callback::new(move |instance: String| {
        let t = text.get_untracked();
        if picked.with_untracked(Vec::is_empty) && t.trim().is_empty() {
            ctx.notify("Add some files or type a message first.");
            return;
        }
        ctx.act(
            "start_send_to",
            SendTo {
                instance,
                text: Some(t),
            },
        );
    });
    let scan = move |_| {
        if picked.with_untracked(Vec::is_empty) && text.with_untracked(|t| t.trim().is_empty()) {
            ctx.notify("Add some files or type a message first.");
            return;
        }
        scanning.set(true);
    };
    let on_scan = Callback::new(move |scan: Scan| {
        scanning.set(false);
        let Scan::SendTo(qr) = scan else {
            return;
        };
        spawn_local(async move {
            #[derive(Serialize)]
            struct Args {
                qr: String,
            }
            match call::<TargetView>("read_target", &Args { qr: qr.clone() }).await {
                Ok(target) => scanned.set(Some((qr, target))),
                Err(e) => ctx.notify(e),
            }
        });
    });
    let send_scanned = Callback::new(move |()| {
        let Some((qr, _)) = scanned.get_untracked() else {
            return;
        };
        scanned.set(None);
        ctx.act(
            "start_send_scanned",
            SendScanned {
                qr: Some(qr),
                text: Some(text.get_untracked()),
            },
        );
    });

    view! {
        <section class="section files" class:dropping=move || ctx.dragging.get()>
            <div class="section-head">
                <h2>"Files"</h2>
                <span class="meta num">
                    {move || {
                        picked
                            .with(|p| {
                                if p.is_empty() {
                                    String::new()
                                } else {
                                    let files: usize = p.iter().map(|x| x.count).sum();
                                    let size: u64 = p.iter().map(|x| x.size).sum();
                                    format!("{} · {}", plural(files, "file"), fmt_bytes(size))
                                }
                            })
                    }}
                </span>
            </div>
            <Show
                when=move || !picked.with(Vec::is_empty)
                fallback=move || {
                    view! {
                        <p class="empty">
                            {move || {
                                if ctx.dragging.get() {
                                    "Drop to add these files."
                                } else if mobile.get() {
                                    "Add files, or just send a message."
                                } else {
                                    "Drop files here or add them below. A message on its own works too."
                                }
                            }}
                        </p>
                    }
                }
            >
                <ul class="manifest" aria-label="Files to send">
                    {move || {
                        picked
                            .get()
                            .into_iter()
                            .enumerate()
                            .map(|(index, p)| {
                                #[derive(Serialize)]
                                struct Args {
                                    index: usize,
                                }
                                let remove_label = format!("Remove {}", p.name);
                                view! {
                                    <li class="line">
                                        <span class="badge" class:dir=p.is_dir>{badge(&p.name, p.is_dir)}</span>
                                        <span class="line-main">
                                            <span class="line-name">{p.name.clone()}</span>
                                            {p.is_dir.then(|| view! { <span class="line-sub">{plural(p.count, "file")}</span> })}
                                        </span>
                                        <span class="line-end num">{fmt_bytes(p.size)}</span>
                                        <button
                                            class="icon-btn"
                                            aria-label=remove_label
                                            title="Remove"
                                            on:click=move |_| ctx.act("remove_picked", Args { index })
                                        >
                                            <Ico icon=Icon::Close />
                                        </button>
                                    </li>
                                }
                            })
                            .collect_view()
                    }}
                </ul>
            </Show>
            <div class="actions">
                <button class="btn secondary" on:click=move |_| ctx.act("pick_files", NoArgs {})>
                    <Ico icon=Icon::Plus />
                    "Add files"
                </button>
                <Show when=move || !mobile.get()>
                    <button class="btn secondary" on:click=move |_| ctx.act("pick_folder", NoArgs {})>
                        <Ico icon=Icon::FolderPlus />
                        "Add folder"
                    </button>
                </Show>
            </div>
        </section>
        <section class="section">
            <div class="section-head">
                <label class="h2" for="message">
                    "Message"
                </label>
                <span class="meta">"Optional"</span>
            </div>
            <textarea
                id="message"
                rows="3"
                placeholder="A note, a link, a password…"
                prop:value=move || text.get()
                on:input=move |ev| text.set(event_target_value(&ev))
            ></textarea>
        </section>
        <Nearby send_to />
        <div class="dock">
            <Show when=move || can_scan.get()>
                <button class="btn secondary" on:click=scan>
                    <Ico icon=Icon::Scan />
                    "Scan to send"
                </button>
            </Show>
            <button class="btn primary" on:click=send>
                "Send with code"
            </button>
        </div>
        <Show when=move || scanning.get()>
            <Scanner
                want=Want::SendTo
                on_scan
                on_close=Callback::new(move |()| scanning.set(false))
            />
        </Show>
        {move || {
            scanned
                .get()
                .map(|(_, target)| {
                    // Follows files added while the sheet is open, as those go too.
                    let summary = Signal::derive(move || picked.with(|p| text.with(|t| send_summary(p, t))));
                    view! {
                        <SendToSheet
                            target
                            summary
                            send=send_scanned
                            close=Callback::new(move |()| scanned.set(None))
                        />
                    }
                })
        }}
    }
}

#[derive(Serialize)]
struct SendTo {
    instance: String,
    text: Option<String>,
}

/// Send to the device a scanned QR code names, or without `qr`, to the one
/// the last such send went to.
#[derive(Serialize)]
struct SendScanned {
    qr: Option<String>,
    text: Option<String>,
}

/// "Send 3 files (1.2 GB) to Den PC?", asked after scanning a device's QR
/// code, with how far to trust it.
#[component]
fn SendToSheet(
    target: TargetView,
    summary: Signal<String>,
    send: Callback<()>,
    close: Callback<()>,
) -> impl IntoView {
    let mismatch = target.trust == "mismatch";
    let trust = match target.trust.as_str() {
        "remembered" => {
            view! {
                <p class="trust ok">
                    <Ico icon=Icon::Check />
                    <span>"A device you remembered."</span>
                </p>
            }
                .into_any()
        }
        "mismatch" => {
            view! {
                <p class="trust bad">
                    <Ico icon=Icon::Alert />
                    <span>
                        {format!(
                            "This isn't the {} you remembered. Send only if you know why it changed.",
                            target.name,
                        )}
                    </span>
                </p>
            }
                .into_any()
        }
        _ => {
            view! { <p class="trust">"A new device. Check that both screens show the same number."</p> }
                .into_any()
        }
    };
    view! {
        <div class="scrim" on:click=move |_| close.run(())>
            <section
                class="sheet ask"
                role="dialog"
                aria-modal="true"
                aria-labelledby="send-to-title"
                on:click=|ev| ev.stop_propagation()
            >
                <h2 id="send-to-title">
                    {
                        let name = target.name.clone();
                        move || format!("Send {} to {name}?", summary.get())
                    }
                </h2>
                <p class="sheet-lead">{platform_label(&target.platform)}</p>
                {trust}
                <div class="sheet-actions">
                    <button class="btn secondary" on:click=move |_| close.run(())>
                        "Cancel"
                    </button>
                    <button class="btn primary" on:click=move |_| send.run(())>
                        {if mismatch { "Send anyway" } else { "Send" }}
                    </button>
                </div>
            </section>
        </div>
    }
}

/// Devices nearby with Rusp open; tapping one sends to it. Looks while it is
/// on screen.
#[component]
fn Nearby(send_to: Callback<String>) -> impl IntoView {
    let ctx = ctx();
    let devices = Memo::new(move |_| ctx.snap.with(|s| s.devices.clone()));
    let unavailable = Memo::new(move |_| ctx.snap.with(|s| s.me.unavailable.clone()));
    let adding = RwSignal::new(false);
    let address = RwSignal::new(String::new());
    Effect::new(move |_| {
        let on = ctx.shown.get();
        ctx.act("scan_nearby", Switch { on });
    });
    on_cleanup(move || ctx.act("scan_nearby", Switch { on: false }));

    let probe = move || {
        #[derive(Serialize)]
        struct Args {
            address: String,
        }
        let address = address.get_untracked();
        if address.trim().is_empty() {
            return;
        }
        spawn_local(async move {
            match run("probe_nearby", &Args { address }).await {
                Ok(()) => ctx.notify(
                    "Asked that address. A device with Rusp open there shows up in a moment.",
                ),
                Err(e) => ctx.notify(e),
            }
        });
    };

    view! {
        <section class="section">
            <div class="section-head">
                <h2>"Nearby"</h2>
                <span class="meta num">
                    {move || {
                        let n = devices.with(Vec::len);
                        if n == 0 && unavailable.with(Option::is_none) {
                            view! {
                                <span class="looking">
                                    <span class="lamp live" aria-hidden="true"></span>
                                    "Looking"
                                </span>
                            }
                                .into_any()
                        } else {
                            plural(n, "device").into_any()
                        }
                    }}
                </span>
            </div>
            {move || match unavailable.get() {
                Some(e) => view! { <p class="empty">{format!("Nearby devices are unavailable: {e}")}</p> }.into_any(),
                None if devices.with(Vec::is_empty) => {
                    view! {
                        <p class="empty">
                            "Phones and computers on this network with Rusp open show up here."
                        </p>
                    }
                        .into_any()
                }
                None => {
                    view! {
                        <ul class="devices" aria-label="Nearby devices">
                            {move || {
                                devices
                                    .get()
                                    .into_iter()
                                    .map(|d| {
                                        let label = format!("Send to {}", d.name);
                                        let mut sub = platform_label(&d.platform).to_string();
                                        if d.bluetooth {
                                            sub.push_str(" · via Bluetooth");
                                        }
                                        if d.busy {
                                            sub.push_str(" · busy");
                                        }
                                        let id = d.id.clone();
                                        view! {
                                            <li>
                                                <button
                                                    class="device"
                                                    class:busy=d.busy
                                                    aria-label=label
                                                    on:click=move |_| send_to.run(id.clone())
                                                >
                                                    <span class="badge">
                                                        <Ico icon=platform_icon(&d.platform) />
                                                    </span>
                                                    <span class="line-main">
                                                        <span class="line-name">
                                                            {d.name.clone()}
                                                            {d
                                                                .remembered
                                                                .then(|| {
                                                                    view! {
                                                                        <span class="known" title="Remembered">
                                                                            <Ico icon=Icon::Check />
                                                                        </span>
                                                                    }
                                                                })}
                                                        </span>
                                                        <span class="line-sub">{sub}</span>
                                                    </span>
                                                    <span class="line-end">
                                                        <Ico icon=Icon::Arrow />
                                                    </span>
                                                </button>
                                            </li>
                                        }
                                    })
                                    .collect_view()
                            }}
                        </ul>
                    }
                        .into_any()
                }
            }}
            <BluetoothNote />
            <PublicNetwork />
            <Show
                when=move || adding.get()
                fallback=move || {
                    view! {
                        <div class="actions">
                            <button class="btn ghost" on:click=move |_| adding.set(true)>
                                "Add by address…"
                            </button>
                        </div>
                    }
                }
            >
                <div class="field">
                    <label for="address">"Address"</label>
                    <div class="field-row">
                        <input
                            id="address"
                            placeholder="192.168.1.20"
                            inputmode="decimal"
                            autocomplete="off"
                            spellcheck="false"
                            enterkeyhint="search"
                            prop:value=move || address.get()
                            on:input=move |ev| address.set(event_target_value(&ev))
                            on:keydown=move |ev| {
                                if ev.key() == "Enter" {
                                    probe();
                                }
                            }
                        />
                        <button class="btn secondary" on:click=move |_| probe()>
                            "Look"
                        </button>
                    </div>
                    <p class="hint">
                        "For networks that keep devices from seeing each other. The other device needs Rusp open."
                    </p>
                </div>
            </Show>
        </section>
    }
}

// ---------------------------------------------------------------------------
// Receive
// ---------------------------------------------------------------------------

#[component]
fn ReceiveView() -> impl IntoView {
    let ctx = ctx();
    let code = RwSignal::new(String::new());
    let scanning = RwSignal::new(false);
    let mobile = Memo::new(move |_| ctx.snap.with(|s| s.mobile));
    let dir = Memo::new(move |_| ctx.snap.with(|s| s.settings.download_dir.clone()));
    let me = Memo::new(move |_| ctx.snap.with(|s| s.me.clone()));
    // A scanned QR code can also offer the sender's own network.
    let receive = move |invite: Option<String>| {
        #[derive(Serialize)]
        struct Args {
            code: String,
            invite: Option<String>,
        }
        let c = code.get_untracked();
        if c.trim().is_empty() {
            ctx.notify("Enter the code shown on the sending device.");
            return;
        }
        ctx.act("start_receive", Args { code: c, invite });
    };

    view! {
        <section class="section">
            <div class="section-head">
                <label class="h2" for="code">
                    "Code"
                </label>
            </div>
            <input
                id="code"
                class="code-field"
                placeholder="482 913"
                inputmode="numeric"
                autocomplete="off"
                autocapitalize="off"
                spellcheck="false"
                enterkeyhint="go"
                prop:value=move || code.get()
                on:input=move |ev| {
                    // Grouped as typed, but only Enter or the button starts:
                    // a typo would spend the sender's code. A word code (from
                    // `rusp send --words`) is left as typed.
                    let typed = event_target_value(&ev);
                    code.set(format_digits(&typed).unwrap_or(typed));
                }
                on:keydown=move |ev| {
                    if ev.key() == "Enter" {
                        receive(None);
                    }
                }
            />
            <p class="hint">
                {move || {
                    if mobile.get() {
                        "Scan the QR code on the sending device, or type its 6 digits."
                    } else {
                        "Type the 6 digits shown on the sending device."
                    }
                }}
            </p>
            <Show when=move || mobile.get()>
                <div class="actions">
                    <button class="btn secondary" on:click=move |_| scanning.set(true)>
                        <Ico icon=Icon::Scan />
                        "Scan code"
                    </button>
                </div>
            </Show>
        </section>
        <Show when=move || scanning.get()>
            <Scanner
                want=Want::Code
                on_scan=Callback::new(move |scan: Scan| {
                    scanning.set(false);
                    if let Scan::Code(c, invite) = scan {
                        code.set(c);
                        receive(invite);
                    }
                })
                on_close=Callback::new(move |()| scanning.set(false))
            />
        </Show>
        <SendHereQr />
        <section class="section quiet">
            <div class="kvs">
                <div class="kv">
                    <span class="kv-key">"Saving to"</span>
                    <span class="kv-value path">{move || dir.get()}</span>
                </div>
                {move || {
                    me.with(|m| {
                        if m.visible {
                            view! {
                                <div class="kv">
                                    <span class="kv-key">"Visible nearby as"</span>
                                    <span class="kv-value path">{m.name.clone()}</span>
                                    <BluetoothNote />
                                </div>
                            }
                                .into_any()
                        } else {
                            view! {
                                <div class="kv">
                                    <span class="kv-key">"Nearby devices"</span>
                                    <span class="kv-value">
                                        "This one is hidden from them. Settings has who can send to you."
                                    </span>
                                </div>
                            }
                                .into_any()
                        }
                    })
                }}
            </div>
        </section>
        <div class="dock">
            <button class="btn primary" on:click=move |_| receive(None)>
                "Receive"
            </button>
        </div>
    }
}

/// The QR code that phones scan to send to this device: shown when Settings
/// says so, or when asked for here. It needs everyone to be able to send.
#[component]
fn SendHereQr() -> impl IntoView {
    let ctx = ctx();
    let shown = RwSignal::new(ctx.snap.with_untracked(|s| s.settings.receive_qr));
    let qr = Memo::new(move |_| ctx.snap.with(|s| s.me.qr.clone()));
    let can_offer = Memo::new(move |_| ctx.snap.with(|s| s.me.can_offer_network));
    let ends_at = Memo::new(move |_| ctx.snap.with(|s| s.me.offer_ends_at));
    let starting = RwSignal::new(false);
    let now = RwSignal::new(js_sys::Date::now());
    let ticker =
        set_interval_with_handle(move || now.set(js_sys::Date::now()), Duration::from_secs(1)).ok();
    on_cleanup(move || {
        if let Some(h) = ticker {
            h.clear();
        }
        // An offered network goes with the screen, as does one still coming
        // up; one a transfer runs over stays until the transfer ends.
        let offered = ctx.snap.with_untracked(|s| s.me.offer_ends_at.is_some());
        if offered || starting.get_untracked() {
            ctx.act("stop_offering", NoArgs {});
        }
    });
    let why_not = move || {
        ctx.snap.with(|s| match &s.me.unavailable {
            Some(e) => format!("Nearby devices are unavailable: {e}"),
            None if s.settings.nearby != NearbyMode::Everyone => {
                "To show a QR code, choose Everyone under Who can send to you in Settings.".into()
            }
            None => "The QR code shows once this device is visible nearby.".into(),
        })
    };
    let offer = move |_| {
        starting.set(true);
        spawn_local(async move {
            let res = run("offer_network", &NoArgs {}).await;
            // Gone with the screen: leaving it stopped the network.
            if starting.try_set(false).is_some() {
                return;
            }
            if let Err(e) = res {
                ctx.notify(e);
            }
        });
    };
    let minutes_left = move || {
        ends_at
            .get()
            .map(|t| ((t - now.get()) / 60_000.0).ceil().max(1.0) as usize)
    };

    view! {
        <section class="section">
            <div class="section-head">
                <h2>"Scan to send here"</h2>
            </div>
            {move || {
                if !shown.get() {
                    return view! {
                        <p class="empty">"A phone with Rusp can scan a QR code to send to this device."</p>
                        <div class="actions">
                            <button class="btn secondary" on:click=move |_| shown.set(true)>
                                "Show QR code"
                            </button>
                        </div>
                    }
                        .into_any();
                }
                match qr.get() {
                    Some(text) => {
                        view! {
                            <figure class="qr-card large">
                                <CodeQr text label="QR code to send to this device" />
                            </figure>
                            <p class="hint">"On the phone, open Rusp, choose Send, then Scan to send."</p>
                            <PublicNetwork />
                        }
                            .into_any()
                    }
                    None => view! { <p class="empty">{why_not}</p> }.into_any(),
                }
            }}
            <Show when=move || shown.get() && qr.with(Option::is_some)>
                {move || {
                    if ends_at.with(Option::is_some) {
                        view! {
                            <p class="hint num">
                                {move || {
                                    minutes_left()
                                        .map(|m| {
                                            format!(
                                                "Phones can also join a direct network from this device for {}.",
                                                plural(m, "more minute"),
                                            )
                                        })
                                        .unwrap_or_default()
                                }}
                            </p>
                            <div class="actions">
                                <button class="btn ghost" on:click=move |_| ctx.act("stop_offering", NoArgs {})>
                                    "Stop"
                                </button>
                            </div>
                        }
                            .into_any()
                    } else if can_offer.get() {
                        view! {
                            <p class="hint">
                                "No shared Wi-Fi? This device can bring up its own network for the phone."
                            </p>
                            <div class="actions">
                                <button class="btn ghost" prop:disabled=move || starting.get() on:click=offer>
                                    {move || if starting.get() { "Bringing up a network…" } else { "Bring up a network" }}
                                </button>
                            </div>
                        }
                            .into_any()
                    } else {
                        ().into_any()
                    }
                }}
            </Show>
        </section>
    }
}

// ---------------------------------------------------------------------------
// Settings
// ---------------------------------------------------------------------------

#[component]
fn SettingsPanel() -> impl IntoView {
    let ctx = ctx();
    let saved = Memo::new(move |_| ctx.snap.with(|s| s.settings.clone()));
    let mobile = Memo::new(move |_| ctx.snap.with(|s| s.mobile));
    let relay = RwSignal::new(String::new());
    let password = RwSignal::new(String::new());
    let lan = RwSignal::new(true);
    let dir = RwSignal::new(String::new());
    let words = RwSignal::new(false);
    let word_count = RwSignal::new(3u8);
    let device_name = RwSignal::new(String::new());
    let nearby = RwSignal::new(NearbyMode::Everyone);
    let direct = RwSignal::new(true);
    let receive_qr = RwSignal::new(false);
    let me = Memo::new(move |_| ctx.snap.with(|s| s.me.clone()));
    // Load (and reload after saving) from the backend.
    Effect::new(move |_| {
        let s = saved.get();
        relay.set(s.relay);
        password.set(s.relay_password);
        lan.set(s.lan);
        dir.set(s.download_dir);
        device_name.set(s.device_name);
        nearby.set(s.nearby);
        direct.set(s.direct);
        receive_qr.set(s.receive_qr);
        match s.code_style {
            CodeStyle::Digits => words.set(false),
            CodeStyle::Words(n) => {
                words.set(true);
                word_count.set(n);
            }
        }
    });

    let save = move |_| {
        #[derive(Serialize)]
        struct Args {
            settings: SettingsView,
        }
        let settings = SettingsView {
            relay: relay.get_untracked(),
            relay_password: password.get_untracked(),
            lan: lan.get_untracked(),
            download_dir: dir.get_untracked(),
            code_style: if words.get_untracked() {
                CodeStyle::Words(word_count.get_untracked())
            } else {
                CodeStyle::Digits
            },
            device_name: device_name.get_untracked(),
            nearby: nearby.get_untracked(),
            direct: direct.get_untracked(),
            receive_qr: receive_qr.get_untracked(),
        };
        spawn_local(async move {
            match run("save_settings", &Args { settings }).await {
                Ok(()) => ctx.notify("Settings saved"),
                Err(e) => ctx.notify(e),
            }
        });
    };
    let choose_dir = move |_| {
        spawn_local(async move {
            match call::<Option<String>>("pick_download_dir", &NoArgs {}).await {
                Ok(Some(d)) => dir.set(d),
                Ok(None) => {}
                Err(e) => ctx.notify(e),
            }
        });
    };

    let choice = move |mode: NearbyMode, title: &'static str, sub: &'static str| {
        view! {
            <label class="choice">
                <input
                    type="radio"
                    name="nearby"
                    prop:checked=move || nearby.get() == mode
                    on:change=move |_| nearby.set(mode)
                />
                <span class="choice-dot" aria-hidden="true"></span>
                <span class="switch-text">
                    <span class="switch-title">{title}</span>
                    <span class="switch-sub">{sub}</span>
                </span>
            </label>
        }
    };

    view! {
        <section class="section">
            <div class="section-head">
                <h2>"This device"</h2>
            </div>
            <div class="field">
                <label for="device-name">"Name"</label>
                <input
                    id="device-name"
                    maxlength="32"
                    autocomplete="off"
                    prop:placeholder=move || me.with(|m| m.name.clone())
                    prop:value=move || device_name.get()
                    on:input=move |ev| device_name.set(event_target_value(&ev))
                />
                <p class="hint">"What devices nearby see in their list."</p>
            </div>
            <Show when=move || me.with(|m| !m.fingerprint.is_empty())>
                <div class="field kv">
                    <span class="kv-key">"Fingerprint"</span>
                    <span class="kv-value fingerprint">{move || me.with(|m| m.fingerprint.clone())}</span>
                </div>
            </Show>
        </section>
        <section class="section">
            <div class="section-head">
                <h2>"Who can send to you"</h2>
            </div>
            <div class="choices" role="radiogroup" aria-label="Who can send to you">
                {choice(NearbyMode::Everyone, "Everyone", "Any device nearby can ask. You accept or decline every time.")}
                {choice(
                    NearbyMode::Known,
                    "Only devices I've remembered",
                    "Others nearby don't see this device.",
                )}
                {choice(NearbyMode::Off, "No one", "Hidden from devices nearby. You can still send to them, and use codes.")}
            </div>
            <label class="switch qr-switch">
                <input
                    type="checkbox"
                    prop:checked=move || receive_qr.get()
                    on:change=move |ev| receive_qr.set(event_target_checked(&ev))
                />
                <span class="switch-track" aria-hidden="true"></span>
                <span class="switch-text">
                    <span class="switch-title">"Show a QR code on Receive"</span>
                    <span class="switch-sub">"Phones scan it to send here. Needs Everyone above."</span>
                </span>
            </label>
            <p class="hint">
                {move || {
                    if mobile.get() {
                        "Devices nearby see this one only while Rusp is on screen."
                    } else {
                        "Devices nearby see this one while Rusp is running."
                    }
                }}
            </p>
            <PublicNetwork />
        </section>
        <RememberedDevices />
        <section class="section">
            <div class="section-head">
                <h2>"Route"</h2>
            </div>
            <label class="switch">
                <input
                    type="checkbox"
                    prop:checked=move || lan.get()
                    on:change=move |ev| lan.set(event_target_checked(&ev))
                />
                <span class="switch-track" aria-hidden="true"></span>
                <span class="switch-text">
                    <span class="switch-title">"Local network"</span>
                    <span class="switch-sub">"Look for the other device on the same network first."</span>
                </span>
            </label>
            <label class="switch direct-switch">
                <input
                    type="checkbox"
                    prop:checked=move || direct.get()
                    on:change=move |ev| direct.set(event_target_checked(&ev))
                />
                <span class="switch-track" aria-hidden="true"></span>
                <span class="switch-text">
                    <span class="switch-title">"Direct connection"</span>
                    <span class="switch-sub">
                        "Big transfers move to a direct Wi-Fi link between the two devices when that is faster. Both stay online, except a PC on 2.4 GHz Wi-Fi: for 250 MB or more it asks first, then briefly leaves its Wi-Fi."
                    </span>
                </span>
            </label>
            <div class="field">
                <label for="relay">"Relay server"</label>
                <input
                    id="relay"
                    placeholder="relay.example.com:9009"
                    autocomplete="off"
                    autocapitalize="off"
                    spellcheck="false"
                    prop:value=move || relay.get()
                    on:input=move |ev| relay.set(event_target_value(&ev))
                />
                <p class="hint">
                    "For devices on different networks. Host one with " <code>"rusp relay"</code>
                    "; it only ever sees encrypted data."
                </p>
            </div>
            <div class="field">
                <label for="password">"Relay password"</label>
                <input
                    id="password"
                    type="password"
                    placeholder="Only if your relay asks for one"
                    prop:value=move || password.get()
                    on:input=move |ev| password.set(event_target_value(&ev))
                />
            </div>
        </section>
        <section class="section">
            <div class="section-head">
                <h2>"Codes"</h2>
            </div>
            <label class="switch">
                <input
                    type="checkbox"
                    prop:checked=move || words.get()
                    on:change=move |ev| words.set(event_target_checked(&ev))
                />
                <span class="switch-track" aria-hidden="true"></span>
                <span class="switch-text">
                    <span class="switch-title">"Word codes"</span>
                    <span class="switch-sub">
                        "Send with a code like 4821-orbit-velvet-candle instead of 6 digits: longer to type, much harder to guess."
                    </span>
                </span>
            </label>
            <Show when=move || words.get()>
                <div class="field">
                    <label for="words">"Words per code"</label>
                    <input
                        id="words"
                        type="number"
                        min="2"
                        max="8"
                        inputmode="numeric"
                        prop:value=move || word_count.get().to_string()
                        on:change=move |ev| {
                            // Anything but a number puts the last one back.
                            let n = event_target_value(&ev)
                                .trim()
                                .parse::<u8>()
                                .map_or(word_count.get_untracked(), |n| n.clamp(2, 8));
                            word_count.set(n);
                        }
                    />
                </div>
            </Show>
        </section>
        <section class="section">
            <div class="section-head">
                <h2>"Received files"</h2>
            </div>
            <div class="field">
                <label for="dir">"Save to"</label>
                <div class="field-row">
                    <input
                        id="dir"
                        prop:value=move || dir.get()
                        prop:readonly=move || mobile.get()
                        on:input=move |ev| dir.set(event_target_value(&ev))
                    />
                    <Show when=move || !mobile.get()>
                        <button class="btn secondary" on:click=choose_dir>
                            <Ico icon=Icon::Folder />
                            "Choose"
                        </button>
                    </Show>
                </div>
                <p class="hint">"Existing files are never replaced; a new copy gets a number."</p>
            </div>
        </section>
        <div class="dock">
            <button class="btn primary" on:click=save>
                "Save settings"
            </button>
        </div>
    }
}

/// What can be done to a remembered or blocked device.
#[derive(Clone, Copy)]
enum DeviceAction {
    Rename,
    AutoAccept(bool),
    Block(bool),
    Forget,
}

/// The menu of a device: label, whether it is destructive, and what it does.
fn device_actions(d: &RememberedView) -> Vec<(&'static str, bool, DeviceAction)> {
    if !d.remembered {
        return vec![("Unblock", false, DeviceAction::Block(false))];
    }
    let mut actions = vec![("Rename", false, DeviceAction::Rename)];
    if !d.blocked {
        actions.push(if d.auto_accept {
            ("Ask every time", false, DeviceAction::AutoAccept(false))
        } else {
            (
                "Accept automatically",
                false,
                DeviceAction::AutoAccept(true),
            )
        });
    }
    actions.push(if d.blocked {
        ("Unblock", false, DeviceAction::Block(false))
    } else {
        ("Block", false, DeviceAction::Block(true))
    });
    actions.push(("Forget", true, DeviceAction::Forget));
    actions
}

/// Devices the user remembered or blocked, each with a menu to rename,
/// accept automatically, block or forget it.
#[component]
fn RememberedDevices() -> impl IntoView {
    let ctx = ctx();
    let list = Memo::new(move |_| ctx.snap.with(|s| s.remembered.clone()));
    let open = RwSignal::new(None::<String>);
    let renaming = RwSignal::new(None::<(String, String)>);
    let new_name = RwSignal::new(String::new());

    #[derive(Serialize)]
    struct Id {
        id: String,
    }
    #[derive(Serialize)]
    struct Toggle {
        id: String,
        on: bool,
    }
    #[derive(Serialize)]
    struct Rename {
        id: String,
        name: String,
    }
    let perform = move |action: DeviceAction, id: String, name: String| {
        open.set(None);
        match action {
            DeviceAction::Rename => {
                new_name.set(name.clone());
                renaming.set(Some((id, name)));
            }
            DeviceAction::AutoAccept(on) => ctx.act("auto_accept_device", Toggle { id, on }),
            DeviceAction::Block(on) => ctx.act("block_device", Toggle { id, on }),
            DeviceAction::Forget => ctx.act("forget_device", Id { id }),
        }
    };
    let rename = move || {
        if let Some((id, _)) = renaming.get_untracked() {
            ctx.act(
                "rename_device",
                Rename {
                    id,
                    name: new_name.get_untracked(),
                },
            );
        }
        renaming.set(None);
    };

    view! {
        <section class="section">
            <div class="section-head">
                <h2>"Remembered devices"</h2>
                <span class="meta num">
                    {move || {
                        list.with(|l| if l.is_empty() { String::new() } else { plural(l.len(), "device") })
                    }}
                </span>
            </div>
            <Show
                when=move || !list.with(Vec::is_empty)
                fallback=|| {
                    view! {
                        <p class="empty">
                            "Tick Remember when you send or receive, and the device shows up here, with a ✓ in the list next time."
                        </p>
                    }
                }
            >
                <ul class="manifest known" aria-label="Remembered devices">
                    {move || {
                        list.get()
                            .into_iter()
                            .map(|d| {
                                let sub = if d.blocked {
                                    view! { "Blocked" }.into_any()
                                } else {
                                    let fingerprint = d.fingerprint.clone();
                                    view! {
                                        {d.auto_accept.then_some("Accepts automatically · ")}
                                        <span class="fingerprint">{fingerprint}</span>
                                    }
                                        .into_any()
                                };
                                let more = format!("Options for {}", d.name);
                                let actions = device_actions(&d);
                                let (id, name) = (d.id.clone(), d.name.clone());
                                let is_open = {
                                    let id = id.clone();
                                    move || open.get().as_deref() == Some(id.as_str())
                                };
                                let toggle = {
                                    let id = id.clone();
                                    move |_| open.update(|o| *o = if o.as_deref() == Some(id.as_str()) { None } else { Some(id.clone()) })
                                };
                                view! {
                                    <li class="line">
                                        <span class="badge" class:blocked=d.blocked>
                                            <Ico icon=platform_icon(&d.platform) />
                                        </span>
                                        <span class="line-main">
                                            <span class="line-name">{d.name.clone()}</span>
                                            <span class="line-sub">{sub}</span>
                                        </span>
                                        <span class="menu-anchor">
                                            <button
                                                class="icon-btn"
                                                aria-label=more
                                                aria-haspopup="menu"
                                                aria-expanded={
                                                    let is_open = is_open.clone();
                                                    move || is_open().to_string()
                                                }
                                                on:click=toggle
                                            >
                                                <Ico icon=Icon::More />
                                            </button>
                                            {move || {
                                                is_open()
                                                    .then(|| {
                                                        let items = actions
                                                            .iter()
                                                            .map(|&(label, danger, action)| {
                                                                let (id, name) = (id.clone(), name.clone());
                                                                view! {
                                                                    <button
                                                                        role="menuitem"
                                                                        class:danger=danger
                                                                        on:click=move |_| perform(action, id.clone(), name.clone())
                                                                    >
                                                                        {label}
                                                                    </button>
                                                                }
                                                            })
                                                            .collect_view();
                                                        view! {
                                                            <div class="menu" role="menu">
                                                                {items}
                                                            </div>
                                                        }
                                                    })
                                            }}
                                        </span>
                                    </li>
                                }
                            })
                            .collect_view()
                    }}
                </ul>
                <Show when=move || renaming.with(Option::is_some)>
                    <div class="field">
                        <label for="rename">
                            {move || {
                                renaming
                                    .with(|r| r.as_ref().map(|(_, n)| format!("New name for {n}")).unwrap_or_default())
                            }}
                        </label>
                        <div class="field-row">
                            <input
                                id="rename"
                                maxlength="32"
                                autocomplete="off"
                                prop:value=move || new_name.get()
                                on:input=move |ev| new_name.set(event_target_value(&ev))
                                on:keydown=move |ev| {
                                    if ev.key() == "Enter" {
                                        rename();
                                    }
                                }
                            />
                            <button class="btn secondary" on:click=move |_| rename()>
                                "Rename"
                            </button>
                        </div>
                        <p class="hint">"Empty goes back to the name the device gives itself."</p>
                    </div>
                </Show>
            </Show>
        </section>
    }
}

// ---------------------------------------------------------------------------
// Transfer
// ---------------------------------------------------------------------------

/// The line under the check number. A device remembered here only has one
/// because it doesn't remember this one back.
fn compare_hint(p: &PeerView) -> String {
    if p.trust == "remembered" {
        format!(
            "{} doesn't know this device yet. Check that it shows the same number.",
            p.name
        )
    } else {
        format!("Make sure {} shows the same number.", p.name)
    }
}

/// Who is on the other end of a Nearby transfer: how far to trust it, the
/// check number both screens show, and whether to remember it.
#[component]
fn PeerPanel(remember: RwSignal<bool>) -> impl IntoView {
    let ctx = ctx();
    let status = Memo::new(move |_| ctx.snap.with(|s| s.status.clone()));
    let peer = Memo::new(move |_| status.with(|s| s.peer.clone().unwrap_or_default()));
    let sending = Memo::new(move |_| status.with(|s| s.sending));
    let offer = Memo::new(move |_| status.with(|s| s.phase == "offer"));
    let menu = RwSignal::new(false);
    let remembering = move || {
        if sending.get() {
            status.with(|s| s.remember)
        } else {
            remember.get()
        }
    };
    let set_remember = move |on: bool| {
        if sending.get_untracked() {
            ctx.act("set_remember", Switch { on });
        } else {
            remember.set(on);
        }
    };

    view! {
        <section class="section peer">
            <div class="section-head">
                <h2>{move || if peer.with(|p| p.check.is_some()) { "Check number" } else { "Device" }}</h2>
                <Show when=move || offer.get()>
                    <span class="menu-anchor">
                        <button
                            class="icon-btn"
                            aria-label="More"
                            aria-haspopup="menu"
                            aria-expanded=move || menu.get().to_string()
                            on:click=move |_| menu.update(|m| *m = !*m)
                        >
                            <Ico icon=Icon::More />
                        </button>
                        <Show when=move || menu.get()>
                            <div class="menu" role="menu">
                                <button
                                    role="menuitem"
                                    class="danger"
                                    on:click=move |_| {
                                        menu.set(false);
                                        ctx.act(
                                            "respond",
                                            Answer {
                                                accept: false,
                                                remember: false,
                                                block: true,
                                            },
                                        );
                                    }
                                >
                                    {move || format!("Block {}", peer.with(|p| p.name.clone()))}
                                </button>
                            </div>
                        </Show>
                    </span>
                </Show>
            </div>
            {move || {
                peer.with(|p| p.check.clone())
                    .map(|check| {
                        view! {
                            <p class="check-number num" aria-label=format!("Check number {check}")>
                                {check.clone()}
                            </p>
                            <p class="hint">{move || peer.with(compare_hint)}</p>
                        }
                    })
            }}
            {move || {
                let p = peer.get();
                match p.trust.as_str() {
                    "remembered" => {
                        let renamed = p.calls_itself.map(|n| format!(" · now calls itself {n}")).unwrap_or_default();
                        view! {
                            <p class="trust ok">
                                <Ico icon=Icon::Check />
                                <span>{format!("Remembered{renamed}")}</span>
                            </p>
                        }
                            .into_any()
                    }
                    "mismatch" => {
                        view! {
                            <p class="trust bad">
                                <Ico icon=Icon::Alert />
                                <span>
                                    {format!("This isn't the {} you remembered. Its identity is different.", p.name)}
                                </span>
                            </p>
                            <p class="hint">"To remember this one instead, forget the other in Settings first."</p>
                        }
                            .into_any()
                    }
                    _ => {
                        view! {
                            <p class="trust">"New device"</p>
                            <label class="switch remember">
                                <input
                                    type="checkbox"
                                    prop:checked=remembering
                                    on:change=move |ev| set_remember(event_target_checked(&ev))
                                />
                                <span class="switch-track" aria-hidden="true"></span>
                                <span class="switch-text">
                                    <span class="switch-title">{format!("Remember {}", p.name)}</span>
                                    <span class="switch-sub">
                                        {if p.knows_you {
                                            "Only if the numbers match. Next time it has a ✓ and no number."
                                        } else {
                                            "Only if the numbers match. Next time it has a ✓."
                                        }}
                                    </span>
                                </span>
                            </label>
                        }
                            .into_any()
                    }
                }
            }}
        </section>
    }
}

/// Which way the data goes, always in view during a transfer: the local
/// network, the relay, a direct link being set up, the direct link itself
/// (in platform yellow) or back on the original route. A tap shows every
/// attempt at a direct link.
#[component]
fn RouteChip() -> impl IntoView {
    let ctx = ctx();
    let route = Memo::new(move |_| ctx.snap.with(|s| s.status.route.clone()));
    // Rebuilt, with its little entrance, only when the route itself changes.
    let shape = Memo::new(move |_| {
        route.with(|r| r.as_ref().map(|r| (r.kind.clone(), !r.attempts.is_empty())))
    });
    let text = move || route.with(|r| r.as_ref().map(|r| r.text.clone()).unwrap_or_default());
    let open = RwSignal::new(false);
    view! {
        {move || {
            shape
                .get()
                .map(|(kind, details)| {
                    let class = format!("route-chip {kind}");
                    if details {
                        view! {
                            <button
                                class=class
                                aria-haspopup="dialog"
                                aria-label=move || format!("{}. Route details", text())
                                on:click=move |_| open.set(true)
                            >
                                <span class="chip-lamp" aria-hidden="true"></span>
                                <span class="chip-text">{text}</span>
                                <Ico icon=Icon::More />
                            </button>
                        }
                            .into_any()
                    } else {
                        view! {
                            <span class=class>
                                <span class="chip-lamp" aria-hidden="true"></span>
                                <span class="chip-text">{text}</span>
                            </span>
                        }
                            .into_any()
                    }
                })
        }}
        <Show when=move || open.get()>
            <RouteSheet close=Callback::new(move |()| open.set(false)) />
        </Show>
    }
}

/// Every attempt at a direct link in this transfer: how far it got, why it
/// ended, its band and how fast it went. Never any credentials.
#[component]
fn RouteSheet(close: Callback<()>) -> impl IntoView {
    let ctx = ctx();
    let route = Memo::new(move |_| {
        ctx.snap
            .with(|s| s.status.route.clone().unwrap_or_default())
    });
    view! {
        <div class="scrim" on:click=move |_| close.run(())>
            <section
                class="sheet"
                role="dialog"
                aria-modal="true"
                aria-labelledby="route-sheet-title"
                on:click=|ev| ev.stop_propagation()
            >
                <div class="section-head">
                    <h2 id="route-sheet-title">"Route"</h2>
                    <button class="icon-btn" aria-label="Close" on:click=move |_| close.run(())>
                        <Ico icon=Icon::Close />
                    </button>
                </div>
                <p class="sheet-lead">{move || route.with(|r| r.text.clone())}</p>
                <ul class="attempts">
                    {move || {
                        route
                            .with(|r| {
                                r.attempts
                                    .iter()
                                    .enumerate()
                                    .map(|(i, a)| {
                                        let facts = [a.band.clone(), a.rate.map(fmt_rate)]
                                            .into_iter()
                                            .flatten()
                                            .collect::<Vec<_>>()
                                            .join(" · ");
                                        view! {
                                            <li class="attempt">
                                                <span class="attempt-head">
                                                    <span>{format!("Direct link, try {}", i + 1)}</span>
                                                    <span class="attempt-facts num">{facts}</span>
                                                </span>
                                                <span class="attempt-step">{a.step.clone()}</span>
                                                {a.reason.clone().map(|r| view! { <span class="attempt-reason">{sentence(&r)}</span> })}
                                            </li>
                                        }
                                    })
                                    .collect_view()
                            })
                    }}
                </ul>
            </section>
        </div>
    }
}

/// "Speed up this transfer?": this device would leave its Wi-Fi for the
/// other device's faster network. No answer before the countdown ends is
/// Not now.
#[component]
fn ConsentCard() -> impl IntoView {
    let ctx = ctx();
    let consent = Memo::new(move |_| ctx.snap.with(|s| s.status.consent.clone()));
    let mobile = Memo::new(move |_| ctx.snap.with(|s| s.mobile));
    let now = RwSignal::new(js_sys::Date::now());
    let ticker = set_interval_with_handle(
        move || now.set(js_sys::Date::now()),
        Duration::from_millis(250),
    )
    .ok();
    on_cleanup(move || {
        if let Some(h) = ticker {
            h.clear();
        }
    });
    let left = move || {
        consent.with(|c| {
            c.as_ref()
                .map(|c| ((c.ends_at - now.get()) / 1000.0).ceil().max(0.0) as u32)
        })
    };
    let answer = move |yes: bool| {
        #[derive(Serialize)]
        struct Args {
            yes: bool,
        }
        ctx.act("answer_direct", Args { yes });
    };
    view! {
        <Show when=move || left().is_some_and(|s| s > 0)>
            <div class="scrim">
                <section class="sheet ask" role="alertdialog" aria-modal="true" aria-labelledby="ask-title" aria-describedby="ask-text">
                    <h2 id="ask-title">"Speed up this transfer?"</h2>
                    <p id="ask-text">
                        {move || {
                            consent
                                .with(|c| {
                                    c.as_ref()
                                        .map(|c| {
                                            let device = if mobile.get() { "this device" } else { "this PC" };
                                            let minutes = if c.minutes == 1 {
                                                "a minute".to_string()
                                            } else {
                                                format!("{} minutes", c.minutes)
                                            };
                                            format!(
                                                "Internet on {device} will pause for about {minutes} while it connects directly to {} over 5 GHz.",
                                                c.peer
                                            )
                                        })
                                        .unwrap_or_default()
                                })
                        }}
                    </p>
                    <p class="hint num">
                        {move || format!("Not now in {} s", left().unwrap_or(0))}
                    </p>
                    <div class="sheet-actions">
                        <button class="btn secondary" on:click=move |_| answer(false)>
                            "Not now"
                        </button>
                        <button class="btn primary" on:click=move |_| answer(true)>
                            "Speed up"
                        </button>
                    </div>
                </section>
            </div>
        </Show>
    }
}

#[derive(Clone, PartialEq)]
struct Line {
    name: String,
    sub: Option<String>,
    size: u64,
    badge: String,
    dir: bool,
}

/// What is being moved, in send order: picked items when sending, the offer when receiving.
fn transfer_lines(s: &Snapshot) -> Vec<Line> {
    if s.status.sending {
        return s
            .picked
            .iter()
            .map(|p| Line {
                name: p.name.clone(),
                sub: p.is_dir.then(|| plural(p.count, "file")),
                size: p.size,
                badge: badge(&p.name, p.is_dir),
                dir: p.is_dir,
            })
            .collect();
    }
    let Some(o) = &s.status.offer else {
        return Vec::new();
    };
    let mut lines: Vec<Line> = o
        .files
        .iter()
        .map(|f| Line {
            name: f.path.clone(),
            sub: None,
            size: f.size,
            badge: badge(&f.path, false),
            dir: false,
        })
        .collect();
    if o.more > 0 {
        let shown: u64 = lines.iter().map(|l| l.size).sum();
        lines.push(Line {
            name: format!("{} more", plural(o.more, "file")),
            sub: None,
            size: o.total.saturating_sub(shown),
            badge: "MORE".into(),
            dir: false,
        });
    }
    lines
}

#[derive(Clone, Copy, PartialEq)]
enum LineState {
    Listed,
    Waiting,
    Moving(f64),
    Arrived,
}

fn line_states(lines: &[Line], phase: &str, done: u64) -> Vec<LineState> {
    let mut start = 0u64;
    lines
        .iter()
        .map(|l| {
            let end = start + l.size;
            let state = match phase {
                "done" => LineState::Arrived,
                "transferring" if done >= end && (l.size > 0 || done > start) => LineState::Arrived,
                "transferring" if done >= start && done < end => {
                    LineState::Moving((done - start) as f64 / l.size.max(1) as f64)
                }
                "transferring" => LineState::Waiting,
                _ => LineState::Listed,
            };
            start = end;
            state
        })
        .collect()
}

#[component]
fn TransferView() -> impl IntoView {
    let ctx = ctx();
    let status = Memo::new(move |_| ctx.snap.with(|s| s.status.clone()));
    let mobile = Memo::new(move |_| ctx.snap.with(|s| s.mobile));
    let phase = Memo::new(move |_| status.with(|s| s.phase.clone()));
    let lines = Memo::new(move |_| ctx.snap.with(transfer_lines));
    let states = Memo::new(move |_| {
        let (phase, done) = status.with(|s| (s.phase.clone(), s.done));
        lines.with(|l| line_states(l, &phase, done))
    });
    let running = move || !matches!(phase.get().as_str(), "done" | "failed" | "stopped");
    // Known before the transfer starts: the picked sizes when sending, the offer when receiving.
    let total = Memo::new(move |_| {
        ctx.snap.with(|s| match (s.status.total, s.status.sending) {
            (t, _) if t > 0 => t,
            (_, true) => s.picked.iter().map(|p| p.size).sum(),
            (_, false) => s.status.offer.as_ref().map_or(0, |o| o.total),
        })
    });

    let show_progress =
        move || total.get() > 0 && matches!(phase.get().as_str(), "transferring" | "done");

    let copy_text = move |_| {
        let t = status.with_untracked(|s| {
            s.text
                .clone()
                .or_else(|| s.offer.as_ref().and_then(|o| o.text.clone()))
        });
        spawn_local(async move {
            match tauri::copy(&t.unwrap_or_default()).await {
                Ok(()) => ctx.notify("Message copied"),
                Err(e) => ctx.notify(format!("Couldn't copy: {e}")),
            }
        });
    };

    // Ticked on the offer screen, sent with Accept. This view stays up from
    // one transfer's end to the next request, so every offer starts unticked.
    let remember = RwSignal::new(false);
    Effect::new(move |_| {
        if phase.get() != "offer" && remember.get_untracked() {
            remember.set(false);
        }
    });
    let show_peer = move || {
        status.with(|s| {
            s.peer.is_some()
                && match s.phase.as_str() {
                    "waiting" | "offer" => true,
                    "transferring" => s.sending,
                    _ => false,
                }
        })
    };
    // The picked files and the message are still there after a send that
    // failed or that the receiver cancelled.
    let failed_send =
        move || status.with(|s| s.sending && matches!(s.phase.as_str(), "failed" | "stopped"));
    let send_again = move |_| {
        #[derive(Serialize)]
        struct Args {
            text: Option<String>,
        }
        let text = Some(ctx.draft.get_untracked());
        let (to, scanned) = status.with_untracked(|s| (s.to.clone(), s.scanned));
        match to {
            _ if scanned => ctx.act("start_send_scanned", SendScanned { qr: None, text }),
            Some(instance) => ctx.act("start_send_to", SendTo { instance, text }),
            None => ctx.act("start_send", Args { text }),
        }
    };

    let lamp = move || match phase.get().as_str() {
        "done" => "lamp ok",
        "failed" => "lamp bad",
        // Cancelled on the other device: neither done nor a failure.
        "stopped" => "lamp",
        "waiting" => "lamp live",
        _ => "lamp on",
    };
    let headline = move || {
        status.with(|s| match s.phase.as_str() {
            "done" if s.sending && s.files > 0 => {
                format!("Sent {} · {}", plural(s.files, "file"), fmt_bytes(s.total))
            }
            "done" if s.sending => "Message sent".into(),
            "done" if s.saved_files == 0 => "Message received".into(),
            "done" => format!(
                "Received {} · {}",
                plural(s.saved_files, "file"),
                fmt_bytes(s.total)
            ),
            "failed" => "Transfer stopped".into(),
            "offer" => match (&s.peer, &s.offer) {
                (Some(p), Some(o)) => format!("{} wants to send you {}", p.name, offer_summary(o)),
                _ => "Incoming transfer".into(),
            },
            _ => s.message.clone(),
        })
    };
    let detail = move || {
        status.with(|s| match s.phase.as_str() {
            "failed" => s.error.as_deref().map(sentence),
            "stopped" if !s.sending && s.done > 0 => {
                Some("What arrived is kept, so sending again picks up from there.".into())
            }
            "stopped" => None,
            "done" if !s.sending && s.saved_files > 0 => {
                s.saved_to.clone().map(|p| format!("Saved to {p}"))
            }
            "done" if s.files > 0 || s.saved_files > 0 => {
                Some("Every file was checked against its hash on arrival.".into())
            }
            "offer" => Some("Nothing is saved until you accept.".into()),
            _ => s.via.clone(),
        })
    };

    view! {
        <section class="section status" aria-live="polite">
            <span class=lamp aria-hidden="true"></span>
            <div class="status-text">
                <p class="status-head">{headline}</p>
                {move || detail().map(|d| view! { <p class="status-detail">{d}</p> })}
            </div>
        </section>

        <Show when=show_peer>
            <PeerPanel remember />
        </Show>

        <Show when=show_progress>
            <section class="section progress" class:done=move || phase.get() == "done">
                <div class="rail" aria-hidden="true">
                    {move || {
                        let t = total.get().max(1) as f64;
                        lines
                            .with(|ls| {
                                states
                                    .with(|st| {
                                        ls.iter()
                                            .zip(st.iter())
                                            .map(|(l, s)| {
                                                let width = l.size as f64 / t * 100.0;
                                                let fill = match s {
                                                    LineState::Arrived => 100.0,
                                                    LineState::Moving(f) => f * 100.0,
                                                    _ => 0.0,
                                                };
                                                view! {
                                                    <span class="seg" style:flex-grow=format!("{width:.4}")>
                                                        <span class="seg-fill" style:width=format!("{fill:.1}%")></span>
                                                    </span>
                                                }
                                            })
                                            .collect_view()
                                    })
                            })
                    }}
                </div>
                <div class="progress-meta num">
                    <span class="pct">
                        {move || {
                            status
                                .with(|s| {
                                    let pct = if s.total == 0 {
                                        0.0
                                    } else {
                                        (s.done as f64 / s.total as f64 * 100.0).min(100.0)
                                    };
                                    format!("{pct:.0}%")
                                })
                        }}
                    </span>
                    <span>
                        {move || {
                            status
                                .with(|s| {
                                    let mut parts = vec![
                                        format!("{} of {}", fmt_bytes(s.done), fmt_bytes(s.total)),
                                        format!("{} of {}", s.files_done, plural(s.files, "file")),
                                    ];
                                    if s.phase == "transferring" && s.speed > 0.0 {
                                        parts.push(format!("{}/s", fmt_bytes(s.speed as u64)));
                                    }
                                    parts.join(" · ")
                                })
                        }}
                    </span>
                </div>
            </section>
        </Show>

        <Show when=move || !lines.with(Vec::is_empty)>
            <section class="section">
                <div class="section-head">
                    <h2>"Files"</h2>
                    <span class="meta num">
                        {move || {
                            ctx.snap
                                .with(|s| {
                                    let count = if s.status.sending {
                                        s.picked.iter().map(|p| p.count).sum()
                                    } else {
                                        s.status.offer.as_ref().map_or(0, |o| o.count)
                                    };
                                    format!("{} · {}", plural(count, "file"), fmt_bytes(total.get()))
                                })
                        }}
                    </span>
                </div>
                <ul class="manifest" class:moving=move || phase.get() == "transferring" aria-label="Files">
                    {move || {
                        lines
                            .get()
                            .into_iter()
                            .enumerate()
                            .map(|(i, l)| {
                                let state = move || states.with(|s| s.get(i).copied().unwrap_or(LineState::Listed));
                                let size = l.size;
                                view! {
                                    <li
                                        class="line"
                                        class:active=move || matches!(state(), LineState::Moving(_))
                                        class:arrived=move || state() == LineState::Arrived
                                    >
                                        <span class="badge" class:dir=l.dir>{l.badge.clone()}</span>
                                        <span class="line-main">
                                            <span class="line-name">{l.name.clone()}</span>
                                            {l.sub.clone().map(|s| view! { <span class="line-sub">{s}</span> })}
                                        </span>
                                        <span class="line-end num">
                                            {move || match state() {
                                                LineState::Arrived => {
                                                    view! {
                                                        <span class="verified">
                                                            <Ico icon=Icon::Check />
                                                            "verified"
                                                        </span>
                                                    }
                                                        .into_any()
                                                }
                                                LineState::Moving(f) => {
                                                    view! { <span>{format!("{:.0}%", f * 100.0)}</span> }.into_any()
                                                }
                                                _ => view! { <span>{fmt_bytes(size)}</span> }.into_any(),
                                            }}
                                        </span>
                                    </li>
                                }
                            })
                            .collect_view()
                    }}
                </ul>
            </section>
        </Show>

        {move || {
            let show = matches!(phase.get().as_str(), "offer" | "done");
            // A device nearby could be anyone: before Accept, only the start of its message.
            let preview = status.with(|s| s.phase == "offer" && s.peer.is_some());
            status
                .with(|s| s.text.clone().or_else(|| s.offer.as_ref().and_then(|o| o.text.clone())))
                .filter(|_| show)
                .map(|t| {
                    if preview && t.chars().count() > 200 {
                        format!("{}…", t.chars().take(200).collect::<String>())
                    } else {
                        t
                    }
                })
                .map(|t| {
                    view! {
                        <section class="section">
                            <div class="section-head">
                                <h2>"Message"</h2>
                                <button class="btn ghost" on:click=copy_text>
                                    <Ico icon=Icon::Copy />
                                    "Copy"
                                </button>
                            </div>
                            <pre class="message">{t}</pre>
                        </section>
                    }
                })
        }}

        <Show when=move || status.with(|s| !s.warnings.is_empty())>
            <section class="section">
                <ul class="warnings">
                    {move || {
                        status
                            .with(|s| {
                                s.warnings
                                    .iter()
                                    .map(|w| {
                                        view! {
                                            <li>
                                                <Ico icon=Icon::Alert />
                                                <span>{w.clone()}</span>
                                            </li>
                                        }
                                    })
                                    .collect_view()
                            })
                    }}
                </ul>
            </section>
        </Show>

        <ConsentCard />

        <div class="dock">
            <Show
                when=running
                fallback=move || {
                    view! {
                        <Show when=move || {
                            !mobile.get() && status.with(|s| !s.sending && s.saved_files > 0)
                        }>
                            <button class="btn secondary" on:click=move |_| ctx.act("open_downloads", NoArgs {})>
                                <Ico icon=Icon::Folder />
                                "Open folder"
                            </button>
                        </Show>
                        <button
                            class="btn"
                            class:primary=move || !failed_send()
                            class:secondary=failed_send
                            on:click=move |_| {
                                if status.with_untracked(|s| s.sending && s.phase == "done") {
                                    ctx.draft.set(String::new());
                                }
                                ctx.act("dismiss", NoArgs {});
                            }
                        >
                            "Done"
                        </button>
                        <Show when=failed_send>
                            <button class="btn primary" on:click=send_again>
                                "Send again"
                            </button>
                        </Show>
                    }
                }
            >
                <Show
                    when=move || phase.get() == "offer"
                    fallback=move || {
                        view! {
                            <button class="btn secondary" on:click=move |_| ctx.act("cancel", NoArgs {})>
                                "Cancel"
                            </button>
                        }
                    }
                >
                    <button
                        class="btn secondary"
                        on:click=move |_| {
                            ctx.act(
                                "respond",
                                Answer {
                                    accept: false,
                                    remember: false,
                                    block: false,
                                },
                            )
                        }
                    >
                        "Decline"
                    </button>
                    <button
                        class="btn primary"
                        on:click=move |_| {
                            ctx.act(
                                "respond",
                                Answer {
                                    accept: true,
                                    remember: remember.get_untracked(),
                                    block: false,
                                },
                            )
                        }
                    >
                        "Accept"
                    </button>
                </Show>
            </Show>
        </div>
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_bluetooth_note_shows_only_while_visible() {
        let mut me = MeView {
            visible: true,
            ..MeView::default()
        };
        assert_eq!(bluetooth_note(&me), None, "nothing to say");
        me.bluetooth = Some("Only phones running Rusp can find it.".into());
        assert_eq!(
            bluetooth_note(&me).as_deref(),
            Some("Only phones running Rusp can find it.")
        );
        me.visible = false;
        assert_eq!(bluetooth_note(&me), None, "hidden");
    }

    #[test]
    fn a_send_is_summed_up_for_the_question_before_it() {
        let picked = |count, size| PickedView {
            name: "a".into(),
            size,
            is_dir: count > 1,
            count,
        };
        assert_eq!(send_summary(&[picked(1, 2048)], ""), "1 file (2.0 KB)");
        assert_eq!(
            send_summary(&[picked(1, 10), picked(3, 20)], " hi "),
            "4 files (30 B) and a message"
        );
        assert_eq!(send_summary(&[], "hi"), "a message");
    }
}
