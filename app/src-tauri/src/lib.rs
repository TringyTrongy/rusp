//! Tauri backend: owns the transfer, exposes commands to the Leptos UI and
//! pushes a full [`Snapshot`] to it (event `state`) whenever anything changes.

#[cfg(target_os = "android")]
mod android;

use std::collections::VecDeque;
use std::path::PathBuf;
use std::sync::Mutex;
use std::time::{Duration, Instant};

use rusp_core::{
    Code, CodeStyle, Event, Incoming, Offer, ReceiveOptions, ReceiveSummary, SendRequest, Settings,
    Source, Via,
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

#[derive(Serialize, Clone, Default)]
#[serde(rename_all = "camelCase")]
struct Status {
    phase: Phase,
    sending: bool,
    code: Option<String>,
    message: String,
    /// How the two sides are connected, once they are.
    via: Option<String>,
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
}

#[derive(Serialize, Clone)]
#[serde(rename_all = "camelCase")]
struct Snapshot {
    status: Status,
    picked: Vec<PickedView>,
    settings: SettingsView,
    mobile: bool,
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
    decision: Option<oneshot::Sender<bool>>,
    /// Bumped on every new transfer and on cancel, so stale events are ignored.
    generation: u64,
    samples: VecDeque<(Instant, u64)>,
    settings: Settings,
    settings_path: Option<PathBuf>,
    download_dir: PathBuf,
    /// Shared into the app and not yet picked up by the UI.
    shared: SharedView,
}

struct AppState(Mutex<Inner>);

fn snapshot(inner: &Inner) -> Snapshot {
    let s = &inner.settings;
    Snapshot {
        status: inner.status.clone(),
        picked: inner.picked.iter().map(|p| p.view.clone()).collect(),
        settings: SettingsView {
            relay: s.relay.clone().unwrap_or_default(),
            relay_password: s.relay_password.clone().unwrap_or_default(),
            lan: s.lan,
            download_dir: inner.download_dir.display().to_string(),
            code_style: s.code_style,
        },
        mobile: MOBILE,
    }
}

fn publish(app: &AppHandle) {
    let state = app.state::<AppState>();
    let inner = state.0.lock().unwrap();
    // Under the lock, so the service sees changes in the order they happened.
    #[cfg(target_os = "android")]
    android::transfer_changed(app, inner.task.is_some().then_some(&inner.status));
    let snap = snapshot(&inner);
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
                title: "Incoming transfer".into(),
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
            title: match &st.code {
                Some(code) if st.sending && st.phase == Phase::Waiting => {
                    format!("Sending · code {code}")
                }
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
    let st = &mut inner.status;
    match ev {
        Event::Code { code, changed, .. } => {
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
        Event::Searching => st.message = "Looking for the sender…".into(),
        Event::Warning { message } => st.warnings.push(message),
        Event::Connected { via } => {
            st.message = format!("Connected via {via}");
            st.via = Some(match via {
                Via::Lan(addr) => format!("Direct over the local network · {addr}"),
                Via::Relay(relay) => format!("Through relay {relay}"),
                Via::Direct(link) => format!("Direct Wi-Fi link · {link}"),
            });
        }
        Event::Cancelled => {
            inner.decision = None;
            st.phase = Phase::Waiting;
            st.offer = None;
            st.message = "The sender cancelled".into();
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
        Event::Peer(_) | Event::Direct { .. } | Event::LinkChanged { .. } => {}
    }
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
        inner.decision = None;
        let st = &mut inner.status;
        st.current = None;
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
            // Declining is the user's own choice, not a failure: just go back.
            Err(rusp_core::Error::Declined(_)) if !st.sending => *st = Status::default(),
            Err(e) => {
                st.phase = Phase::Failed;
                st.error = Some(e.to_string());
            }
        }
    });
}

// ---------------------------------------------------------------------------
// Platform bits
// ---------------------------------------------------------------------------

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
fn get_snapshot(state: State<AppState>) -> Snapshot {
    snapshot(&state.0.lock().unwrap())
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

#[tauri::command]
async fn start_send(app: AppHandle, text: Option<String>) -> Result<(), String> {
    // Walking picked folders can take a while: do it off the main thread.
    let picked: Vec<(PickedView, PickedSource)> = {
        let state = app.state::<AppState>();
        let inner = state.0.lock().unwrap();
        if inner.task.is_some() {
            return Err("A transfer is already running.".into());
        }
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

    let state = app.state::<AppState>();
    let mut inner = state.0.lock().unwrap();
    if inner.task.is_some() {
        return Err("A transfer is already running.".into());
    }
    #[cfg(target_os = "android")]
    android::acquire_multicast_lock(&app);
    let opts = inner.settings.options();
    let style = inner.settings.code_style;
    inner.generation += 1;
    let generation = inner.generation;
    inner.samples.clear();
    // The code comes with Event::Code, once its room is reserved.
    inner.status = Status {
        phase: Phase::Waiting,
        sending: true,
        message: "Getting a code…".into(),
        ..Default::default()
    };
    let app2 = app.clone();
    inner.task = Some(tauri::async_runtime::spawn(async move {
        let sink_app = app2.clone();
        let sink = move |e: Event| update(&sink_app, generation, |inner| apply_event(inner, e));
        let r = rusp_core::send_with_new_code(&opts, style, req, &sink).await;
        finish(&app2, generation, r.map(|()| None));
    }));
    drop(inner);
    publish(&app);
    Ok(())
}

#[tauri::command]
fn start_receive(app: AppHandle, state: State<AppState>, code: String) -> Result<(), String> {
    let code = Code::parse(&code).map_err(|e| e.to_string())?;
    let mut inner = state.0.lock().unwrap();
    if inner.task.is_some() {
        return Err("A transfer is already running.".into());
    }
    let out_dir = inner.download_dir.clone();
    std::fs::create_dir_all(&out_dir)
        .map_err(|e| format!("cannot create {}: {e}", out_dir.display()))?;
    let opts = inner.settings.options();
    inner.generation += 1;
    let generation = inner.generation;
    inner.samples.clear();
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
        let offer_app = app2.clone();
        let decide = move |incoming: Incoming| async move {
            let (tx, rx) = oneshot::channel();
            update(&offer_app, generation, |inner| {
                inner.decision = Some(tx);
                inner.status.phase = Phase::Offer;
                inner.status.offer = Some(OfferView::from(&incoming.offer));
                inner.status.message = "Incoming transfer".into();
            });
            rx.await.unwrap_or(false)
        };
        let ropts = ReceiveOptions {
            out_dir,
            overwrite: false,
        };
        let r = rusp_core::receive(&opts, &code, &ropts, &sink, decide).await;
        finish(&app2, generation, r.map(Some));
    }));
    drop(inner);
    publish(&app);
    Ok(())
}

#[tauri::command]
fn respond(app: AppHandle, state: State<AppState>, accept: bool) {
    {
        let mut inner = state.0.lock().unwrap();
        if let Some(tx) = inner.decision.take() {
            let _ = tx.send(accept);
            if accept {
                inner.status.phase = Phase::Transferring;
                inner.status.message = "Starting…".into();
            }
        }
    }
    publish(&app);
}

#[tauri::command]
fn cancel(app: AppHandle, state: State<AppState>) {
    {
        let mut inner = state.0.lock().unwrap();
        inner.generation += 1;
        if let Some(task) = inner.task.take() {
            task.abort();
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
    let saved = {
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
        };
        if !MOBILE {
            new.download_dir = opt(&settings.download_dir).map(PathBuf::from);
        }
        inner.download_dir = resolve_download_dir(&app, &new);
        inner.settings = new;
        match &inner.settings_path {
            Some(p) => inner
                .settings
                .save(p)
                .map_err(|e| format!("Could not save settings: {e}")),
            None => Ok(()),
        }
    };
    publish(&app);
    saved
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
            app.manage(AppState(Mutex::new(Inner {
                settings,
                settings_path,
                download_dir,
                ..Default::default()
            })));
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
            start_receive,
            respond,
            cancel,
            dismiss,
            save_settings,
            pick_download_dir,
            open_downloads,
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
