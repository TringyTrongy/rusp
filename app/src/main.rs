//! Rusp app UI (Leptos, compiled to WASM). All state lives in the Tauri
//! backend; this renders the latest snapshot and calls commands.

mod tauri;

use std::time::Duration;

use leptos::prelude::*;
use leptos::task::spawn_local;
use serde::{Deserialize, Serialize};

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

#[derive(Deserialize, Clone, Default, PartialEq)]
#[serde(rename_all = "camelCase", default)]
struct Status {
    phase: String,
    sending: bool,
    code: Option<String>,
    message: String,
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

#[derive(Serialize, Deserialize, Clone, Default, PartialEq)]
#[serde(rename_all = "camelCase", default)]
struct SettingsView {
    relay: String,
    relay_password: String,
    lan: bool,
    download_dir: String,
}

#[derive(Deserialize, Clone, Default, PartialEq)]
#[serde(rename_all = "camelCase", default)]
struct Snapshot {
    status: Status,
    picked: Vec<PickedView>,
    settings: SettingsView,
    mobile: bool,
}

impl Snapshot {
    fn busy(&self) -> bool {
        !self.status.phase.is_empty() && self.status.phase != "idle"
    }
}

// ---------------------------------------------------------------------------

#[derive(Clone, Copy)]
struct Ctx {
    snap: RwSignal<Snapshot>,
    toast: RwSignal<Option<String>>,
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

fn plural(n: usize, word: &str) -> String {
    if n == 1 {
        format!("1 {word}")
    } else {
        format!("{n} {word}s")
    }
}

fn extension_badge(name: &str, is_dir: bool) -> String {
    if is_dir {
        return "DIR".into();
    }
    match name.rsplit_once('.') {
        Some((_, ext)) if !ext.is_empty() && ext.len() <= 4 => ext.to_uppercase(),
        _ => "FILE".into(),
    }
}

fn main() {
    console_error_panic_hook::set_once();
    leptos::mount::mount_to_body(App);
}

#[derive(Clone, Copy, PartialEq)]
enum Tab {
    Send,
    Receive,
    Settings,
}

#[component]
fn App() -> impl IntoView {
    let snap = RwSignal::new(Snapshot::default());
    let toast = RwSignal::new(None::<String>);
    let tab = RwSignal::new(Tab::Send);
    provide_context(Ctx { snap, toast });

    spawn_local(async move {
        tauri::listen("state", move |s: Snapshot| snap.set(s)).await;
        match call::<Snapshot>("get_snapshot", &NoArgs {}).await {
            Ok(s) => snap.set(s),
            Err(e) => ctx().notify(e),
        }
    });

    let busy = Memo::new(move |_| snap.with(Snapshot::busy));
    let tab_button = move |t: Tab, label: &'static str| {
        view! {
            <button class="tab" class:active=move || tab.get() == t on:click=move |_| tab.set(t)>
                {label}
            </button>
        }
    };

    view! {
        <div class="app">
            <header class="top">
                <div class="brand">
                    <span class="brand-mark"></span>
                    <span class="brand-name">"rusp"</span>
                </div>
                <Show when=move || !busy.get()>
                    <nav class="tabs">
                        {tab_button(Tab::Send, "Send")}
                        {tab_button(Tab::Receive, "Receive")}
                        {tab_button(Tab::Settings, "Settings")}
                    </nav>
                </Show>
            </header>
            <main class="content">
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

#[component]
fn SendView() -> impl IntoView {
    let ctx = ctx();
    let text = RwSignal::new(String::new());
    let picked = Memo::new(move |_| ctx.snap.with(|s| s.picked.clone()));
    let mobile = Memo::new(move |_| ctx.snap.with(|s| s.mobile));

    let send = move |_| {
        let t = text.get_untracked();
        spawn_local(async move {
            #[derive(Serialize)]
            struct Args {
                text: Option<String>,
            }
            match call::<String>("start_send", &Args { text: Some(t) }).await {
                // This view is usually gone by now (the transfer screen replaced it).
                Ok(_) => {
                    let _ = text.try_set(String::new());
                }
                Err(e) => ctx.notify(e),
            }
        });
    };

    view! {
        <section class="card">
            <div class="card-head">
                <h2>"Files"</h2>
                <span class="muted">
                    {move || {
                        let p = picked.get();
                        if p.is_empty() {
                            String::new()
                        } else {
                            let files: usize = p.iter().map(|x| x.count).sum();
                            let size: u64 = p.iter().map(|x| x.size).sum();
                            format!("{} · {}", plural(files, "file"), fmt_bytes(size))
                        }
                    }}
                </span>
            </div>
            <Show
                when=move || !picked.with(Vec::is_empty)
                fallback=|| view! { <p class="empty">"Nothing added yet. Pick files, or just send a message."</p> }
            >
                <ul class="files">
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
                                let meta = if p.is_dir {
                                    format!("{} · {}", plural(p.count, "file"), fmt_bytes(p.size))
                                } else {
                                    fmt_bytes(p.size)
                                };
                                view! {
                                    <li class="file">
                                        <span class="badge" class:dir=p.is_dir>{extension_badge(&p.name, p.is_dir)}</span>
                                        <span class="file-text">
                                            <span class="file-name">{p.name.clone()}</span>
                                            <span class="file-meta">{meta}</span>
                                        </span>
                                        <button
                                            class="icon-btn"
                                            title="Remove"
                                            aria-label="Remove"
                                            on:click=move |_| ctx.act("remove_picked", Args { index })
                                        >
                                            "✕"
                                        </button>
                                    </li>
                                }
                            })
                            .collect_view()
                    }}
                </ul>
            </Show>
            <div class="row">
                <button class="btn secondary" on:click=move |_| ctx.act("pick_files", NoArgs {})>
                    "+ Add files"
                </button>
                <Show when=move || !mobile.get()>
                    <button class="btn secondary" on:click=move |_| ctx.act("pick_folder", NoArgs {})>
                        "+ Add folder"
                    </button>
                </Show>
            </div>
        </section>
        <section class="card">
            <label class="card-head" for="message">
                <h2>"Message"</h2>
                <span class="muted">"optional"</span>
            </label>
            <textarea
                id="message"
                rows="3"
                placeholder="A note, a link, a password…"
                prop:value=move || text.get()
                on:input=move |ev| text.set(event_target_value(&ev))
            ></textarea>
        </section>
        <button class="btn primary big" on:click=send>
            "Send"
        </button>
    }
}

#[component]
fn ReceiveView() -> impl IntoView {
    let ctx = ctx();
    let code = RwSignal::new(String::new());
    let dir = Memo::new(move |_| ctx.snap.with(|s| s.settings.download_dir.clone()));
    let receive = move || {
        #[derive(Serialize)]
        struct Args {
            code: String,
        }
        let c = code.get_untracked();
        if c.trim().is_empty() {
            ctx.notify("Enter the code shown on the sending device.");
            return;
        }
        ctx.act("start_receive", Args { code: c });
    };

    view! {
        <section class="card">
            <label class="card-head" for="code">
                <h2>"Code"</h2>
            </label>
            <input
                id="code"
                class="code-input"
                placeholder="1234-word-word-word"
                autocomplete="off"
                autocapitalize="off"
                spellcheck="false"
                enterkeyhint="go"
                prop:value=move || code.get()
                on:input=move |ev| code.set(event_target_value(&ev))
                on:keydown=move |ev| {
                    if ev.key() == "Enter" {
                        receive();
                    }
                }
            />
            <p class="hint">"Saving to " <span class="path">{move || dir.get()}</span></p>
        </section>
        <button class="btn primary big" on:click=move |_| receive()>
            "Receive"
        </button>
    }
}

#[component]
fn SettingsPanel() -> impl IntoView {
    let ctx = ctx();
    let saved = Memo::new(move |_| ctx.snap.with(|s| s.settings.clone()));
    let mobile = Memo::new(move |_| ctx.snap.with(|s| s.mobile));
    let relay = RwSignal::new(String::new());
    let password = RwSignal::new(String::new());
    let lan = RwSignal::new(true);
    let dir = RwSignal::new(String::new());
    // Load (and reload after saving) from the backend.
    Effect::new(move |_| {
        let s = saved.get();
        relay.set(s.relay);
        password.set(s.relay_password);
        lan.set(s.lan);
        dir.set(s.download_dir);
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

    view! {
        <section class="card form">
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
                    "Used when the devices aren't on the same network. Host your own with "
                    <code>"rusp relay"</code> ". Leave empty for local network only."
                </p>
            </div>
            <div class="field">
                <label for="password">"Relay password"</label>
                <input
                    id="password"
                    type="password"
                    placeholder="only if your relay needs one"
                    prop:value=move || password.get()
                    on:input=move |ev| password.set(event_target_value(&ev))
                />
            </div>
            <label class="switch">
                <input
                    type="checkbox"
                    prop:checked=move || lan.get()
                    on:change=move |ev| lan.set(event_target_checked(&ev))
                />
                <span class="switch-track"></span>
                <span>"Look for the other device on the local network first"</span>
            </label>
            <div class="field">
                <label for="dir">"Save received files to"</label>
                <div class="row tight">
                    <input
                        id="dir"
                        prop:value=move || dir.get()
                        prop:readonly=move || mobile.get()
                        on:input=move |ev| dir.set(event_target_value(&ev))
                    />
                    <Show when=move || !mobile.get()>
                        <button class="btn secondary" on:click=choose_dir>
                            "Choose…"
                        </button>
                    </Show>
                </div>
            </div>
        </section>
        <button class="btn primary big" on:click=save>
            "Save"
        </button>
        <p class="about">"Every transfer is end-to-end encrypted with a key derived from the code (SPAKE2 + ChaCha20-Poly1305). Relays only ever see ciphertext."</p>
    }
}

#[component]
fn TransferView() -> impl IntoView {
    let ctx = ctx();
    let status = Memo::new(move |_| ctx.snap.with(|s| s.status.clone()));
    let mobile = Memo::new(move |_| ctx.snap.with(|s| s.mobile));
    let phase = Memo::new(move |_| status.with(|s| s.phase.clone()));
    let sending = Memo::new(move |_| status.with(|s| s.sending));
    let code = Memo::new(move |_| status.with(|s| s.code.clone().unwrap_or_default()));
    let running = move || !matches!(phase.get().as_str(), "done" | "failed");
    let pct = move || {
        status.with(|s| {
            if s.total == 0 {
                0.0
            } else {
                (s.done as f64 / s.total as f64 * 100.0).min(100.0)
            }
        })
    };

    let copy_code = move |_| {
        let c = code.get_untracked();
        spawn_local(async move {
            match tauri::copy(&c).await {
                Ok(()) => ctx.notify("Code copied"),
                Err(e) => ctx.notify(format!("Could not copy: {e}")),
            }
        });
    };
    let copy_text = move |_| {
        let t = status.with_untracked(|s| s.text.clone().unwrap_or_default());
        spawn_local(async move {
            match tauri::copy(&t).await {
                Ok(()) => ctx.notify("Message copied"),
                Err(e) => ctx.notify(format!("Could not copy: {e}")),
            }
        });
    };

    #[derive(Serialize)]
    struct Accept {
        accept: bool,
    }

    view! {
        <section class="card transfer">
            <div class="card-head">
                <h2>{move || if sending.get() { "Sending" } else { "Receiving" }}</h2>
                <Show when=move || !sending.get()>
                    <span class="muted mono">{move || code.get()}</span>
                </Show>
            </div>

            <Show when=move || sending.get() && phase.get() == "waiting">
                <div class="code-box">
                    <div class="code mono">{move || code.get()}</div>
                    <button class="btn secondary small" on:click=copy_code>
                        "Copy"
                    </button>
                </div>
                <p class="hint">
                    "On the other device, open Rusp → Receive and enter this code, or run "
                    <code>{move || format!("rusp {}", code.get())}</code>
                </p>
            </Show>

            <Show when=running>
                <div class="status-line">
                    <span class="spinner" aria-hidden="true"></span>
                    <span>{move || status.with(|s| s.message.clone())}</span>
                </div>
            </Show>

            <Show when=move || phase.get() == "offer">
                {move || {
                    status
                        .get()
                        .offer
                        .map(|o| {
                            let summary = if o.count == 0 {
                                "A text message".to_string()
                            } else {
                                format!("{} · {}", plural(o.count, "file"), fmt_bytes(o.total))
                            };
                            view! {
                                <div class="offer">
                                    <p class="offer-summary">{summary}</p>
                                    <ul class="files compact">
                                        {o
                                            .files
                                            .into_iter()
                                            .map(|f| {
                                                view! {
                                                    <li class="file">
                                                        <span class="badge">{extension_badge(&f.path, false)}</span>
                                                        <span class="file-text">
                                                            <span class="file-name">{f.path}</span>
                                                            <span class="file-meta">{fmt_bytes(f.size)}</span>
                                                        </span>
                                                    </li>
                                                }
                                            })
                                            .collect_view()}
                                    </ul>
                                    {(o.more > 0).then(|| view! { <p class="muted">{format!("…and {} more", o.more)}</p> })}
                                    {o.text.map(|t| view! { <pre class="message">{t}</pre> })}
                                </div>
                            }
                        })
                }}
                <div class="row">
                    <button class="btn secondary" on:click=move |_| ctx.act("respond", Accept { accept: false })>
                        "Decline"
                    </button>
                    <button class="btn primary" on:click=move |_| ctx.act("respond", Accept { accept: true })>
                        "Accept"
                    </button>
                </div>
            </Show>

            <Show when=move || status.with(|s| s.total > 0 && matches!(s.phase.as_str(), "transferring" | "done"))>
                <div class="progress">
                    <div class="bar">
                        <div class="fill" style:width=move || format!("{:.1}%", pct())></div>
                    </div>
                    <div class="progress-meta">
                        <span>{move || format!("{:.0}%", pct())}</span>
                        <span class="muted">
                            {move || {
                                status
                                    .with(|s| {
                                        let mut parts = vec![
                                            format!("{} / {}", fmt_bytes(s.done), fmt_bytes(s.total)),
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
                    <Show when=move || phase.get() == "transferring">
                        <p class="current">{move || status.with(|s| s.current.clone().unwrap_or_default())}</p>
                    </Show>
                </div>
            </Show>

            <Show when=move || phase.get() == "done">
                <div class="result ok">
                    <span class="result-icon">"✓"</span>
                    <div>
                        <p class="result-title">
                            {move || {
                                status
                                    .with(|s| {
                                        if s.sending && s.files > 0 {
                                            format!("Sent {} · {}", plural(s.files, "file"), fmt_bytes(s.total))
                                        } else if s.sending {
                                            "Message sent".to_string()
                                        } else if s.saved_files == 0 {
                                            "Message received".to_string()
                                        } else {
                                            format!("Received {}", plural(s.saved_files, "file"))
                                        }
                                    })
                            }}
                        </p>
                        <Show when=move || status.with(|s| !s.sending && s.saved_files > 0)>
                            <p class="muted path">{move || status.with(|s| s.saved_to.clone().unwrap_or_default())}</p>
                        </Show>
                    </div>
                </div>
                <Show when=move || status.with(|s| s.text.is_some())>
                    <pre class="message">{move || status.with(|s| s.text.clone().unwrap_or_default())}</pre>
                    <button class="btn secondary small" on:click=copy_text>
                        "Copy message"
                    </button>
                </Show>
            </Show>

            <Show when=move || phase.get() == "failed">
                <div class="result bad">
                    <span class="result-icon">"!"</span>
                    <p>{move || status.with(|s| s.error.clone().unwrap_or_default())}</p>
                </div>
            </Show>

            <ul class="warnings">
                {move || {
                    status.with(|s| s.warnings.iter().map(|w| view! { <li>{w.clone()}</li> }).collect_view())
                }}
            </ul>
        </section>

        <div class="row">
            <Show
                when=running
                fallback=move || {
                    view! {
                        <Show when=move || {
                            !mobile.get() && status.with(|s| !s.sending && s.saved_files > 0)
                        }>
                            <button class="btn secondary" on:click=move |_| ctx.act("open_downloads", NoArgs {})>
                                "Open folder"
                            </button>
                        </Show>
                        <button class="btn primary" on:click=move |_| ctx.act("dismiss", NoArgs {})>
                            "Done"
                        </button>
                    }
                }
            >
                // While an offer is pending, Decline already covers this.
                <Show when=move || phase.get() != "offer">
                    <button class="btn secondary" on:click=move |_| ctx.act("cancel", NoArgs {})>
                        "Cancel"
                    </button>
                </Show>
            </Show>
        </div>
    }
}
