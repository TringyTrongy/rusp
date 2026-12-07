use std::io::{BufRead, IsTerminal, Read, Write};
use std::path::PathBuf;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use anyhow::{Context, bail};
use clap::{Args, Parser, Subcommand};
use indicatif::{ProgressBar, ProgressDrawTarget, ProgressStyle};
use rusp_core::code::DEFAULT_WORDS;
use rusp_core::direct::DirectHandle;
use rusp_core::events::DirectStage;
use rusp_core::identity::{KeyId, KnownDevice, KnownDevices};
use rusp_core::nearby::{Device, NearbyConfig, Requests, SimpleSlot, Target};
use rusp_core::qr::Scanned;
use rusp_core::relay::{Relay, RelayConfig};
use rusp_core::transfer::Decision;
use rusp_core::{
    Cancel, Code, CodeStyle, Event, EventSink, Incoming, NearbyMode, NearbyService, Offer,
    Overrides, PeerView, Platform, ReceiveOptions, Reply, Route, RouteKind, SendRequest, Settings,
    Trust, format_bytes,
};

/// Send files, folders and text between computers, end-to-end encrypted.
///
/// Run without arguments for the interactive terminal UI.
#[derive(Parser)]
#[command(name = "rusp", version, max_term_width = 100)]
struct Cli {
    #[command(subcommand)]
    command: Option<Command>,

    #[command(flatten)]
    net: NetArgs,
}

#[derive(Args, Clone, Default)]
struct NetArgs {
    /// Relay to use, host[:port]. Overrides the config file and $RUSP_RELAY.
    #[arg(long, global = true, value_name = "ADDR")]
    relay: Option<String>,

    /// Password of the relay. Overrides the config file and $RUSP_RELAY_PASS.
    #[arg(long, global = true, value_name = "PASS")]
    relay_pass: Option<String>,

    /// Don't use a relay (local network only).
    #[arg(long, global = true)]
    no_relay: bool,

    /// Don't look for the other side on the local network.
    #[arg(long, global = true)]
    no_lan: bool,
}

#[derive(Subcommand)]
enum Command {
    /// Send files, folders or text.
    #[command(visible_alias = "s")]
    Send {
        /// Files and folders to send.
        paths: Vec<PathBuf>,
        /// Send a text message ("-" reads it from stdin).
        #[arg(short, long)]
        text: Option<String>,
        /// Use this code instead of a random one.
        #[arg(long)]
        code: Option<String>,
        /// Use a stronger word code with this many words (like 4821-orbit-velvet-candle)
        /// instead of six digits. `rusp config --code words` makes that the default.
        #[arg(long, value_name = "N", value_parser = clap::value_parser!(u8).range(2..=8))]
        words: Option<u8>,
        /// Also show the code as a QR code, to scan with the Rusp app.
        #[arg(long)]
        qr: bool,
        /// Send to a device nearby instead, without a code: its name, the
        /// start of a remembered device's fingerprint (see `rusp nearby`), or
        /// the text of the QR code it shows to receive.
        #[arg(long, value_name = "DEVICE", conflicts_with_all = ["code", "words", "qr"])]
        to: Option<String>,
    },
    /// Receive with a code (also: `rusp <code>`, or `rusp 482 913`).
    #[command(visible_alias = "r")]
    Receive {
        /// The code from the sender. Prompted for (or read from $RUSP_CODE) if omitted.
        code: Option<String>,
        /// Be visible to devices nearby and take one transfer from them,
        /// without a code (also: `rusp listen`).
        #[arg(long, conflicts_with = "code")]
        nearby: bool,
        /// Show a QR code that a phone scans to send here (implies --nearby).
        #[arg(long, conflicts_with = "code")]
        qr: bool,
        /// Also bring up a Wi-Fi Direct network for a phone that shares no
        /// network with this device, for up to 5 minutes.
        #[arg(long, requires = "qr")]
        offer_network: bool,
        /// Folder to save into (default: from config, else your Downloads folder).
        #[arg(short, long, value_name = "DIR")]
        out: Option<PathBuf>,
        /// Accept without asking. With --nearby or --qr, only from remembered devices.
        #[arg(short, long)]
        yes: bool,
        /// Replace existing files instead of saving as "name (1).ext".
        #[arg(long)]
        overwrite: bool,
    },
    /// Run a relay server.
    Relay {
        /// Address to listen on. Repeat for several (e.g. IPv4 and IPv6).
        #[arg(short, long, default_value = "0.0.0.0:9009")]
        listen: Vec<String>,
        /// Require clients to know this password. Set one on any relay that
        /// others can reach, so strangers can't hold its rooms.
        #[arg(long, env = "RUSP_RELAY_PASS")]
        password: Option<String>,
        /// Connections one address may have waiting for a peer (0 = no limit).
        #[arg(long, value_name = "N", default_value_t = RelayConfig::default().max_waiting_per_ip)]
        max_waiting_per_ip: usize,
        /// Rooms one address may join per minute (0 = no limit).
        #[arg(long, value_name = "N", default_value_t = RelayConfig::default().joins_per_minute)]
        joins_per_minute: usize,
    },
    /// List the devices nearby that have Rusp open.
    Nearby {
        /// How long to look, in seconds.
        #[arg(long, value_name = "SECONDS", default_value_t = 3)]
        wait: u64,
    },
    /// List, forget or block the devices you remembered.
    Devices {
        #[command(subcommand)]
        action: Option<DevicesAction>,
    },
    /// Show or change saved settings.
    ///
    /// `rusp config --relay host:port` saves a relay; `--relay ""` removes it.
    Config {
        /// Look for the other side on the local network first.
        #[arg(long, value_name = "on|off", value_parser = parse_on_off)]
        lan: Option<bool>,
        /// The kind of code `rusp send` makes: six digits, or words
        /// (`words:5` for five; three by default).
        #[arg(long, value_name = "digits|words[:N]", value_parser = parse_code_style)]
        code: Option<CodeStyle>,
        /// Default folder for received files.
        #[arg(long, value_name = "DIR")]
        download_dir: Option<PathBuf>,
        /// What devices nearby see this one as (`""` for the host name).
        #[arg(long, value_name = "NAME")]
        name: Option<String>,
        /// Who can send to this device without a code.
        #[arg(long, value_name = "everyone|known|off", value_parser = parse_nearby)]
        nearby: Option<NearbyMode>,
        /// Direct connection: move big transfers onto a direct Wi-Fi link
        /// between the two devices when that is faster. A PC on 2.4 GHz
        /// Wi-Fi asks before it briefly leaves its Wi-Fi, for transfers of
        /// 250 MB or more. Off keeps transfers on the local network or relay.
        #[arg(long, value_name = "on|off", value_parser = parse_on_off)]
        direct: Option<bool>,
        /// Show a QR code that phones scan to send here while this device
        /// waits for devices nearby: `rusp listen`, `rusp receive --nearby`
        /// and the terminal UI's Receive screen (needs --nearby everyone).
        #[arg(long, value_name = "on|off", value_parser = parse_on_off)]
        receive_qr: Option<bool>,
    },
    /// Open the interactive terminal UI.
    Tui,
}

#[derive(Subcommand)]
enum DevicesAction {
    /// List remembered and blocked devices (the default).
    List,
    /// Forget a device: it is a new device again next time.
    Forget {
        /// Its name, or the start of its fingerprint.
        device: String,
    },
    /// Never be asked about this device again.
    Block { device: String },
    /// Let a blocked device ask again.
    Unblock { device: String },
}

fn parse_nearby(s: &str) -> Result<NearbyMode, String> {
    match s.to_ascii_lowercase().as_str() {
        "everyone" | "on" => Ok(NearbyMode::Everyone),
        "known" | "remembered" => Ok(NearbyMode::Known),
        "off" | "none" => Ok(NearbyMode::Off),
        _ => Err("expected everyone, known or off".into()),
    }
}

fn parse_on_off(s: &str) -> Result<bool, String> {
    match s.to_ascii_lowercase().as_str() {
        "on" | "true" | "yes" | "1" => Ok(true),
        "off" | "false" | "no" | "0" => Ok(false),
        _ => Err("expected on or off".into()),
    }
}

fn parse_code_style(s: &str) -> Result<CodeStyle, String> {
    let s = s.trim().to_ascii_lowercase();
    let (kind, count) = match s.split_once(':') {
        Some((kind, count)) => (kind, Some(count)),
        None => (s.as_str(), None),
    };
    match (kind, count) {
        ("digits", None) => Ok(CodeStyle::Digits),
        ("words", None) => Ok(CodeStyle::Words(DEFAULT_WORDS as u8)),
        ("words", Some(n)) => match n.parse() {
            Ok(n @ 2..=8) => Ok(CodeStyle::Words(n)),
            _ => Err("a word code has 2 to 8 words".into()),
        },
        _ => Err("expected digits, words, or words:N".into()),
    }
}

const SUBCOMMANDS: &[&str] = &[
    "send", "s", "receive", "r", "listen", "nearby", "devices", "relay", "config", "tui", "help",
];

/// `rusp 482-913` (or a word code) is shorthand for `rusp receive …`, and a
/// six-digit code may be typed as two groups: `rusp 482 913`. `rusp listen`
/// is `rusp receive --nearby`.
fn rewrite_args(mut args: Vec<String>) -> Vec<String> {
    if args.get(1).map(String::as_str) == Some("listen") {
        args.splice(1..2, ["receive".to_string(), "--nearby".to_string()]);
        return args;
    }
    let half = |s: &str| s.len() == 3 && s.bytes().all(|b| b.is_ascii_digit());
    let at = match args.get(1).map(String::as_str) {
        Some("receive" | "r") => 2,
        _ => 1,
    };
    if args.len() > at + 1 && half(&args[at]) && half(&args[at + 1]) {
        let code = args[at..at + 2].concat();
        args.splice(at..at + 2, [code]);
    }
    if let Some(first) = args.get(1)
        && !first.starts_with('-')
        && !SUBCOMMANDS.contains(&first.as_str())
        && Code::parse(first).is_ok()
    {
        args.insert(1, "receive".into());
    }
    args
}

#[tokio::main]
async fn main() {
    let cli = Cli::parse_from(rewrite_args(std::env::args().collect()));
    // RUST_LOG shows what a command does, on stderr; the relay logs anyway.
    if std::env::var_os("RUST_LOG").is_some() {
        let _ = tracing_subscriber::fmt()
            .with_env_filter(tracing_subscriber::EnvFilter::from_default_env())
            .with_writer(std::io::stderr)
            .try_init();
    }
    if let Err(e) = run(cli).await {
        eprintln!("error: {e:#}");
        std::process::exit(1);
    }
}

async fn run(cli: Cli) -> anyhow::Result<()> {
    let settings_path = Settings::default_path();
    let settings = match &settings_path {
        Some(p) => Settings::load(p).with_context(|| format!("reading {}", p.display()))?,
        None => Settings::default(),
    };
    let overrides = Overrides {
        relay: cli
            .net
            .relay
            .clone()
            .or_else(|| std::env::var("RUSP_RELAY").ok()),
        relay_password: cli
            .net
            .relay_pass
            .clone()
            .or_else(|| std::env::var("RUSP_RELAY_PASS").ok()),
        no_relay: cli.net.no_relay,
        no_lan: cli.net.no_lan,
    };
    // A direct link this device left its Wi-Fi for comes down with the
    // process; put back what one cut short last time.
    rusp_direct::recover();
    let net = Net {
        settings: &settings,
        overrides: &overrides,
        direct: rusp_direct::provider(),
    };

    match cli.command {
        None | Some(Command::Tui) => {
            if !std::io::stdout().is_terminal() {
                bail!("the interactive UI needs a terminal; see `rusp --help`");
            }
            let direct = net.direct.clone();
            rusp_tui::run(settings, settings_path, overrides, direct).await
        }
        Some(Command::Send {
            to: Some(to),
            paths,
            text,
            ..
        }) => send_to(&net, &to, paths, text).await,
        Some(Command::Send {
            paths,
            text,
            code,
            words,
            qr,
            to: None,
        }) => send(&net, paths, text, code, words, qr).await,
        Some(Command::Receive {
            nearby,
            qr,
            offer_network,
            out,
            yes,
            overwrite,
            ..
        }) if nearby || qr => {
            let wish = QrWish {
                show: qr || settings.receive_qr,
                asked: qr,
                offer: offer_network,
            };
            receive_nearby(&net, out, yes, overwrite, wish).await
        }
        Some(Command::Receive {
            code,
            out,
            yes,
            overwrite,
            ..
        }) => receive(&net, code, out, yes, overwrite).await,
        Some(Command::Nearby { wait }) => list_nearby(&settings, wait).await,
        Some(Command::Devices { action }) => devices(&settings, action),
        Some(Command::Relay {
            listen,
            password,
            max_waiting_per_ip,
            joins_per_minute,
        }) => {
            let cfg = RelayConfig {
                password: password.filter(|p| !p.is_empty()),
                max_waiting_per_ip,
                joins_per_minute,
                ..Default::default()
            };
            relay(listen, cfg).await
        }
        Some(Command::Config {
            lan,
            code,
            download_dir,
            name,
            nearby,
            direct,
            receive_qr,
        }) => config(
            settings,
            settings_path,
            cli.net,
            ConfigChanges {
                lan,
                code,
                download_dir,
                name,
                nearby,
                direct,
                receive_qr,
            },
        ),
    }
}

/// What every transfer starts from: the settings, the command line's
/// changes to them, and this device's direct-link provider, if it has one.
struct Net<'a> {
    settings: &'a Settings,
    overrides: &'a Overrides,
    direct: Option<DirectHandle>,
}

impl Net<'_> {
    /// The options for a transfer, with the command line's changes when
    /// `overridden`.
    fn options(&self, overridden: bool) -> rusp_core::Options {
        let opts = if overridden {
            self.settings.options_with(self.overrides)
        } else {
            self.settings.options()
        };
        self.settings.with_direct(opts, self.direct.as_ref())
    }
}

// ---------------------------------------------------------------------------

struct CliEvents {
    bar: ProgressBar,
    files: std::sync::atomic::AtomicUsize,
    /// Also draw the code as a QR code.
    qr: bool,
    /// The code last shown and the invite, whichever came first, for the
    /// QR code that offers this device's own network.
    code: Mutex<String>,
    invite: Mutex<Option<rusp_core::direct::Secret>>,
    /// The way the data goes, which leads the progress line.
    route: Mutex<Route>,
}

impl CliEvents {
    fn new(qr: bool) -> Self {
        let bar = ProgressBar::new_spinner();
        bar.set_style(ProgressStyle::with_template("{spinner:.cyan} {msg}").unwrap());
        bar.enable_steady_tick(Duration::from_millis(100));
        CliEvents {
            bar,
            files: Default::default(),
            qr,
            code: Mutex::default(),
            invite: Mutex::default(),
            route: Mutex::default(),
        }
    }

    /// Ask on the terminal whether this PC may leave its Wi-Fi for a faster
    /// link, without holding the transfer up. No answer within `wait`
    /// seconds is no, and with nobody at a terminal the answer is no.
    fn ask_to_leave(&self, peer: String, minutes: u32, wait: u32, reply: Reply) {
        if !std::io::stdin().is_terminal() {
            reply.answer(false);
            return;
        }
        let bar = self.bar.clone();
        std::thread::spawn(move || {
            // Taken down rather than suspended, as for the offer: progress
            // keeps coming while the question waits.
            let shown = !bar.is_hidden();
            bar.set_draw_target(ProgressDrawTarget::hidden());
            if shown {
                let _ = console::Term::stderr().clear_line();
            }
            let about = if minutes == 1 {
                "a minute".to_string()
            } else {
                format!("{minutes} minutes")
            };
            eprintln!(
                "Speed up this transfer? Internet on this PC will pause for about {about} while it connects directly to {peer} over 5 GHz."
            );
            let yes = matches!(
                prompt_within(&format!("Speed up? [y/N] ({wait} s) "), wait)
                    .map(|a| a.to_lowercase())
                    .as_deref(),
                Some("y" | "yes")
            );
            reply.answer(yes);
            if shown {
                bar.set_draw_target(ProgressDrawTarget::stderr());
            }
        });
    }

    /// Leave the progress line where a cancelled transfer stopped, on the
    /// route it was on rather than the one it showed as the link closed.
    fn abandon(&self) {
        let mut route = self.route.lock().unwrap();
        route.stopped();
        if let Some(label) = route.label() {
            self.bar.set_prefix(route_text(route.kind(), &label));
        }
        self.bar.abandon();
    }

    /// The QR code again, now also offering this device's own network to
    /// a phone that shares none with it.
    fn show_invite(&self) {
        let code = self.code.lock().unwrap().clone();
        let invite = self.invite.lock().unwrap().clone();
        let Some(invite) = invite.filter(|_| self.qr && !code.is_empty()) else {
            return;
        };
        let mut lines = vec![
            "Or scan this one, which also works when the devices share no network:".to_string(),
            String::new(),
        ];
        lines.extend(qr_lines(&rusp_core::direct::qr_text(
            &code,
            Some(invite.expose()),
        )));
        lines.push(String::new());
        self.bar.suspend(|| {
            for line in lines {
                eprintln!("{line}");
            }
        });
    }

    fn show_code(&self, code: &str, display: &str, changed: bool) {
        *self.code.lock().unwrap() = code.to_string();
        let typed = Code::parse(code).map_or_else(|_| code.to_string(), |c| c.compact().into());
        let mut lines = Vec::new();
        if changed {
            lines.push("Code changed (the previous one was in use)".to_string());
        }
        lines.push(format!("Code: {display}"));
        lines.push(format!("On the other device: rusp {typed}"));
        lines.push(String::new());
        if self.qr {
            lines.push("Or scan this in the Rusp app (Receive, then Scan code):".into());
            lines.push(String::new());
            // With the invite already in, if it came first.
            let invite = self.invite.lock().unwrap().clone();
            let text = rusp_core::direct::qr_text(code, invite.as_ref().map(|i| i.expose()));
            lines.extend(qr_lines(&text));
            lines.push(String::new());
        }
        self.bar.suspend(|| {
            for line in lines {
                eprintln!("{line}");
            }
        });
    }
}

/// `text` as a QR code, indented, dark on light whatever the terminal's colours.
fn qr_lines(text: &str) -> Vec<String> {
    rusp_tui::qr::rows(text)
        .into_iter()
        .map(|row| format!("    {}", console::style(row).black().on_white()))
        .collect()
}

/// Print a line above the progress bar. Unlike `ProgressBar::println`, this
/// still prints when the bar is hidden (stderr is not a terminal).
fn say(bar: &ProgressBar, line: String) {
    bar.suspend(|| eprintln!("{line}"));
}

impl EventSink for CliEvents {
    fn emit(&self, event: Event) {
        use std::sync::atomic::Ordering::Relaxed;
        let bar = &self.bar;
        {
            let mut route = self.route.lock().unwrap();
            route.on_event(&event);
            if let Some(label) = route.label() {
                bar.set_prefix(route_text(route.kind(), &label));
            }
        }
        match event {
            Event::Waiting { relay, lan_port } => bar.set_message(match (relay, lan_port) {
                (Some(r), Some(_)) => {
                    format!("Waiting for the receiver on the local network and relay {r}…")
                }
                (Some(r), None) => format!("Waiting for the receiver on relay {r}…"),
                (None, _) => "Waiting for the receiver on the local network…".into(),
            }),
            Event::Searching => bar.set_message("Looking for the sender…"),
            // Ends the line of the unanswered Accept? prompt; the error that
            // follows says the sender cancelled.
            Event::Cancelled => say(bar, String::new()),
            Event::Warning { message } => say(bar, format!("warning: {message}")),
            Event::Connected { via } => {
                say(bar, format!("Connected via {via}"));
                bar.set_message("Securing the connection…");
            }
            Event::Started { files, total } => {
                self.files.store(files, Relaxed);
                bar.set_length(total);
                bar.set_position(0);
                bar.set_style(
                    ProgressStyle::with_template(
                        "{prefix} {msg:24!} {bar:24.cyan/blue} {bytes:>10}/{total_bytes:<10} {eta:>4}",
                    )
                    .unwrap()
                    .progress_chars("━╸─"),
                );
                bar.reset_eta();
            }
            Event::FileStarted {
                index,
                path,
                offset,
                ..
            } => {
                let n = self.files.load(Relaxed);
                if offset > 0 {
                    say(
                        bar,
                        format!("Resuming {path} from {}", format_bytes(offset)),
                    );
                }
                bar.set_message(if n > 1 {
                    format!("[{}/{n}] {path}", index + 1)
                } else {
                    path
                });
            }
            Event::Progress { done, .. } => bar.set_position(done),
            Event::FileDone { .. } => {}
            Event::Finished => bar.finish_and_clear(),
            Event::Code {
                code,
                display,
                changed,
            } => self.show_code(&code, &display, changed),
            Event::Invite { invite } => {
                *self.invite.lock().unwrap() = Some(invite);
                self.show_invite();
            }
            Event::Peer(p) => {
                for line in describe_peer(&p) {
                    say(bar, line);
                }
            }
            Event::Direct { stage, detail, .. } => {
                if matches!(
                    stage,
                    DirectStage::Switched | DirectStage::SwitchedBack | DirectStage::Failed
                ) {
                    say(bar, detail);
                }
            }
            Event::DirectConsent {
                peer_name,
                minutes,
                wait_secs,
                reply,
            } => self.ask_to_leave(peer_name, minutes, wait_secs, reply),
            Event::LinkChanged { .. } => {}
        }
    }
}

/// Run `transfer` to its end. Ctrl+C cancels it: it tells the other side
/// and takes any direct link down, for up to [`Cancel::GRACE`]. A second
/// Ctrl+C, or a transfer that doesn't end by then, is cut off there; what it
/// left is put right as it is dropped.
async fn until_done<T>(
    transfer: impl Future<Output = rusp_core::Result<T>>,
    cancel: &Cancel,
    bar: &ProgressBar,
) -> rusp_core::Result<T> {
    tokio::pin!(transfer);
    tokio::select! {
        r = &mut transfer => return r,
        _ = tokio::signal::ctrl_c() => {}
    }
    cancel.cancel();
    bar.set_message("Cancelling…");
    tokio::select! {
        r = tokio::time::timeout(Cancel::GRACE, &mut transfer) => {
            r.unwrap_or(Err(rusp_core::Error::Cancelled))
        }
        _ = tokio::signal::ctrl_c() => Err(rusp_core::Error::Cancelled),
    }
}

/// The route as the progress line starts with it, padded so the bar holds
/// still as the rate changes; yellow on the direct link.
fn route_text(kind: Option<RouteKind>, label: &str) -> String {
    let padded = format!("{label:<30}");
    match kind {
        Some(RouteKind::Direct) => console::style(padded).yellow().bold().to_string(),
        Some(RouteKind::SettingUp | RouteKind::Back) => console::style(padded).yellow().to_string(),
        _ => padded,
    }
}

async fn send(
    net: &Net<'_>,
    paths: Vec<PathBuf>,
    text: Option<String>,
    code: Option<String>,
    words: Option<u8>,
    qr: bool,
) -> anyhow::Result<()> {
    let settings = net.settings;
    let opts = rusp_core::Options {
        invite: qr,
        ..net.options(true)
    };
    let mut req = SendRequest::default();
    for p in &paths {
        req.add_path(p)?;
    }
    req.text = read_text(text)?;
    if req.is_empty() {
        bail!("nothing to send: give some files or folders, or --text");
    }
    // Your own code is used as it is; otherwise one is drawn while
    // connecting, and replaced if its room is taken.
    let fixed = code.map(|c| Code::parse(&c)).transpose()?;
    let style = words.map_or(settings.code_style, CodeStyle::Words);

    let mut what = Vec::new();
    if !req.files.is_empty() {
        what.push(format!(
            "{} file{} ({})",
            req.files.len(),
            if req.files.len() == 1 { "" } else { "s" },
            format_bytes(req.total_size())
        ));
    }
    if req.text.is_some() {
        what.push("a text message".into());
    }
    eprintln!("Sending {}", what.join(" and "));
    if opts.relay.is_none() {
        eprintln!("(No relay configured: the receiver must be on the same network.");
        eprintln!(
            " Run your own with `rusp relay` and save it with `rusp config --relay host:port`.)"
        );
        eprintln!();
    }
    let events = CliEvents::new(qr);
    events.bar.set_message(if fixed.is_some() {
        "Checking the code…"
    } else {
        "Getting a code…"
    });
    let sending = async {
        match &fixed {
            Some(code) => rusp_core::send(&opts, code, req, &events).await,
            None => rusp_core::send_with_new_code(&opts, style, req, &events).await,
        }
    };
    let result = until_done(sending, &opts.cancel, &events.bar).await;
    if let Err(rusp_core::Error::Cancelled) = result {
        events.abandon();
        bail!("cancelled");
    }
    events.bar.finish_and_clear();
    result?;
    eprintln!("Done.");
    Ok(())
}

async fn receive(
    net: &Net<'_>,
    code: Option<String>,
    out: Option<PathBuf>,
    yes: bool,
    overwrite: bool,
) -> anyhow::Result<()> {
    let settings = net.settings;
    let opts = net.options(true);
    let code = match code.or_else(|| std::env::var("RUSP_CODE").ok()) {
        Some(c) => c,
        None => {
            if settings.receive_qr && settings.nearby == NearbyMode::Everyone {
                eprintln!("To show the QR code phones scan to send here, run `rusp listen`.");
            }
            prompt("Enter the code: ")?
        }
    };
    let code = match rusp_core::qr::read(&code) {
        Scanned::SendTo(_) => bail!(
            "That's a QR code for sending to that device: rusp send <files> --to {}",
            code.trim()
        ),
        Scanned::Newer => bail!("That QR code needs a newer version of Rusp."),
        Scanned::Code { code, .. } => Code::parse(&code)?,
        Scanned::NotRusp => Code::parse(&code)?,
    };
    let out_dir = out.unwrap_or_else(|| settings.download_dir());
    let ropts = ReceiveOptions {
        out_dir: out_dir.clone(),
        overwrite,
    };

    let events = CliEvents::new(false);
    let bar = events.bar.clone();
    let decide = move |incoming: Incoming| async move {
        let offer = incoming.offer;
        if yes {
            describe_offer(&offer);
            return true;
        }
        // Take the spinner down while asking rather than suspending it: a
        // suspended bar stays locked until the answer, and a sender who
        // cancels meanwhile still has to be reported.
        let shown = !bar.is_hidden();
        bar.set_draw_target(ProgressDrawTarget::hidden());
        if shown {
            let _ = console::Term::stderr().clear_line();
        }
        let accepted = tokio::task::spawn_blocking(move || {
            describe_offer(&offer);
            matches!(
                prompt("Accept? [Y/n] ")
                    .map(|a| a.trim().to_lowercase())
                    .as_deref(),
                Ok("" | "y" | "yes")
            )
        })
        .await
        .unwrap_or(false);
        if shown {
            bar.set_draw_target(ProgressDrawTarget::stderr());
        }
        accepted
    };

    let receiving = rusp_core::receive(&opts, &code, &ropts, &events, decide);
    let result = until_done(receiving, &opts.cancel, &events.bar).await;
    if let Err(rusp_core::Error::Cancelled) = result {
        events.abandon();
        bail!("cancelled (partial files are kept and will resume next time)");
    }
    events.bar.finish_and_clear();
    let summary = match result {
        Err(rusp_core::Error::Declined(_)) => {
            eprintln!("Declined.");
            return Ok(());
        }
        r => r?,
    };
    if !summary.files.is_empty() {
        eprintln!(
            "Received {} file{} ({}) into {}",
            summary.files.len(),
            if summary.files.len() == 1 { "" } else { "s" },
            format_bytes(summary.bytes),
            out_dir.display()
        );
    }
    if let Some(text) = summary.text {
        // Text goes to stdout so it can be piped.
        println!("{text}");
    }
    Ok(())
}

fn platform_name(p: Platform) -> &'static str {
    match p {
        Platform::Android => "Android",
        Platform::Windows => "Windows",
        Platform::Linux => "Linux",
        Platform::MacOs => "macOS",
        Platform::Cli => "terminal",
        Platform::Unknown => "device",
    }
}

/// Who is on the other end, and the check number to compare.
fn describe_peer(p: &PeerView) -> Vec<String> {
    let platform = platform_name(p.platform);
    let mut lines = vec![match p.trust {
        Trust::Remembered => match &p.calls_itself {
            Some(now) => format!(
                "✓ {} ({platform}, remembered; now calls itself {now})",
                p.name
            ),
            None => format!("✓ {} ({platform}, remembered)", p.name),
        },
        Trust::New => format!("{} ({platform}, a new device)", p.name),
        Trust::Mismatch => format!(
            "warning: this isn't the {} you remembered. Its identity is different.",
            p.name
        ),
    }];
    if let Some(check) = &p.check {
        lines.push(if p.trust == Trust::Remembered {
            format!(
                "Check number: {check} ({} doesn't know this device yet; make sure it shows the same)",
                p.name
            )
        } else {
            format!("Check number: {check} (make sure {} shows the same)", p.name)
        });
    }
    lines
}

/// This device's Nearby service, hidden until asked to be visible.
fn nearby_service(settings: &Settings) -> anyhow::Result<(NearbyService, Requests)> {
    let dir = Settings::default_dir().context("no config directory on this platform")?;
    let mut cfg = NearbyConfig::new(dir, &settings.device_name(), Platform::Cli);
    cfg.mode = settings.nearby;
    // Devices that share no network are found over Bluetooth, and reached
    // over a direct link while "Direct connection" is on.
    cfg.radio = rusp_direct::radio();
    cfg.direct = settings
        .with_direct(
            rusp_core::Options::default(),
            rusp_direct::provider().as_ref(),
        )
        .direct;
    NearbyService::start(cfg, Arc::new(SimpleSlot::default())).context("starting Nearby devices")
}

/// Look for devices nearby for `wait`.
async fn look(service: &NearbyService, wait: Duration) -> Vec<Device> {
    let scan = service.scan();
    tokio::time::sleep(wait).await;
    scan.devices()
}

async fn list_nearby(settings: &Settings, wait: u64) -> anyhow::Result<()> {
    let (service, _) = nearby_service(settings)?;
    eprintln!("Looking for devices nearby…");
    let devices = look(&service, Duration::from_secs(wait)).await;
    if devices.is_empty() {
        eprintln!(
            "Nobody nearby has Rusp open. Devices on this network show up while Rusp is open on them."
        );
        return Ok(());
    }
    for d in devices {
        println!(
            "{} {:<32} {}{}",
            if d.remembered { "✓" } else { " " },
            d.name,
            platform_name(d.platform),
            if d.busy { " · busy" } else { "" }
        );
    }
    Ok(())
}

/// Which of the devices nearby, by name and key id, `query` names: its
/// name, the start of its name, or the start of a remembered device's
/// fingerprint. Exactly one, or an error that says why not.
///
/// A remembered device is only ever found by its key id. Any device can
/// call itself by a remembered device's name, so naming one finds that
/// device or nothing, and a device that isn't remembered but uses a
/// remembered name isn't picked.
fn pick_device(
    known: &[KnownDevice],
    devices: &[(&str, KeyId)],
    query: &str,
) -> anyhow::Result<usize> {
    let q = query.trim().to_lowercase();
    let names = |found: &[usize]| {
        found
            .iter()
            .map(|&i| devices[i].0)
            .collect::<Vec<_>>()
            .join(", ")
    };
    let remembered: Vec<&KnownDevice> = known.iter().filter(|k| k.remembered).collect();
    let ids: Vec<KeyId> = remembered.iter().filter_map(|k| k.key_id()).collect();
    let named: Vec<KeyId> = remembered
        .iter()
        .filter(|k| {
            k.goes_by(query) || rusp_core::identity::fingerprint_matches(&k.fingerprint(), query)
        })
        .filter_map(|k| k.key_id())
        .collect();
    let impostor = |i: usize| {
        !ids.contains(&devices[i].1) && remembered.iter().any(|k| k.goes_by(devices[i].0))
    };
    let found: Vec<usize> = if named.is_empty() {
        let candidates = || (0..devices.len()).filter(|&i| !impostor(i));
        let exact: Vec<usize> = candidates()
            .filter(|&i| devices[i].0.to_lowercase() == q)
            .collect();
        if exact.is_empty() {
            candidates()
                .filter(|&i| devices[i].0.to_lowercase().starts_with(&q))
                .collect()
        } else {
            exact
        }
    } else {
        (0..devices.len())
            .filter(|&i| named.contains(&devices[i].1))
            .collect()
    };
    if found.is_empty()
        && named.is_empty()
        && let Some(i) =
            (0..devices.len()).find(|&i| impostor(i) && devices[i].0.to_lowercase().starts_with(&q))
    {
        bail!(
            "the {} nearby isn't the one you remembered: its identity is different",
            devices[i].0
        );
    }
    match found.as_slice() {
        [one] => Ok(*one),
        [] if !named.is_empty() => bail!("{query:?} isn't nearby; is Rusp open on it?"),
        [] if devices.is_empty() => bail!("nobody nearby has Rusp open"),
        [] => bail!(
            "no device nearby is called {query:?}; nearby: {}",
            names(&(0..devices.len()).collect::<Vec<_>>())
        ),
        many => bail!(
            "{query:?} could be any of {}; be more specific",
            names(many)
        ),
    }
}

fn read_text(text: Option<String>) -> anyhow::Result<Option<String>> {
    Ok(match text.as_deref() {
        Some("-") => {
            let mut s = String::new();
            std::io::stdin().read_to_string(&mut s)?;
            Some(s)
        }
        other => other.map(Into::into),
    })
}

/// Ask a yes/no question; the answer is no unless the user says yes.
fn confirm(question: &str) -> bool {
    matches!(
        prompt(question).map(|a| a.trim().to_lowercase()).as_deref(),
        Ok("y" | "yes")
    )
}

async fn send_to(
    net: &Net<'_>,
    to: &str,
    paths: Vec<PathBuf>,
    text: Option<String>,
) -> anyhow::Result<()> {
    let settings = net.settings;
    let mut req = SendRequest::default();
    for p in &paths {
        req.add_path(p)?;
    }
    req.text = read_text(text)?;
    if req.is_empty() {
        bail!("nothing to send: give some files or folders, or --text");
    }
    match rusp_core::qr::read(to) {
        Scanned::SendTo(t) => return send_scanned(net, &t, req).await,
        Scanned::Newer => bail!("That QR code needs a newer version of Rusp."),
        Scanned::Code { .. } | Scanned::NotRusp => {}
    }
    let (service, _) = nearby_service(settings)?;
    eprintln!("Looking for {to}…");
    let devices = look(&service, Duration::from_millis(2500)).await;
    let named: Vec<(&str, KeyId)> = devices
        .iter()
        .map(|d| (d.name.as_str(), d.key_id))
        .collect();
    let device = &devices[pick_device(&service.known(), &named, to)?];
    if device.busy {
        eprintln!("{} looks busy; asking anyway.", device.name);
    }
    let opts = net.options(false);
    let events = CliEvents::new(false);
    events
        .bar
        .set_message(format!("Waiting for {} to accept…", device.name));
    let sending = service.send_to(device, req, &opts, &events);
    let result = until_done(sending, &opts.cancel, &events.bar).await;
    if let Err(rusp_core::Error::Cancelled) = result {
        events.abandon();
        bail!("cancelled");
    }
    events.bar.finish_and_clear();
    let met = result?;
    eprintln!("Done.");
    offer_to_remember(&service, &met)
}

/// After a transfer to a new device, ask whether to remember it.
fn offer_to_remember(service: &NearbyService, met: &rusp_core::nearby::Met) -> anyhow::Result<()> {
    if met.peer.trust == Trust::New
        && std::io::stdin().is_terminal()
        && confirm(&format!(
            "Remember {}? Only if the check numbers matched. [y/N] ",
            met.peer.name
        ))
    {
        if service.remember(met)? {
            eprintln!("Remembered {}.", met.peer.name);
        } else {
            eprintln!("Another remembered device has that name; forget it first (`rusp devices`).");
        }
    }
    Ok(())
}

/// How far a scanned device is trusted, in a line.
fn trust_line(name: &str, trust: Trust) -> String {
    match trust {
        Trust::Remembered => "A device you remembered.".into(),
        Trust::New => "A new device. Check that both screens show the same number.".into(),
        Trust::Mismatch => {
            format!("This isn't the {name} you remembered. Send only if you know why it changed.")
        }
    }
}

/// Send to the device whose QR code's text was given.
async fn send_scanned(net: &Net<'_>, t: &Target, req: SendRequest) -> anyhow::Result<()> {
    let (service, _) = nearby_service(net.settings)?;
    let info = service.describe(t);
    if info.own {
        bail!("That's this device's own QR code.");
    }
    eprintln!(
        "Sending to {} ({}). {}",
        info.name,
        platform_name(info.platform),
        trust_line(&info.name, info.trust)
    );
    if info.trust == Trust::Mismatch {
        if !std::io::stdin().is_terminal() {
            bail!("not sent: run this in a terminal to confirm");
        }
        if !confirm("Send anyway? [y/N] ") {
            bail!("not sent");
        }
    }
    let opts = net.options(false);
    let events = CliEvents::new(false);
    events
        .bar
        .set_message(format!("Looking for {}…", info.name));
    let sending = service.send_to_target(t, req, &opts, &events);
    let result = until_done(sending, &opts.cancel, &events.bar).await;
    if let Err(rusp_core::Error::Cancelled) = result {
        events.abandon();
        bail!("cancelled");
    }
    events.bar.finish_and_clear();
    let met = result?;
    eprintln!("Done.");
    offer_to_remember(&service, &met)
}

/// Whether `rusp receive` shows a QR code to send here, and offers a
/// network with it.
struct QrWish {
    show: bool,
    /// Asked for on the command line, not only in the settings.
    asked: bool,
    offer: bool,
}

async fn receive_nearby(
    net: &Net<'_>,
    out: Option<PathBuf>,
    yes: bool,
    overwrite: bool,
    wish: QrWish,
) -> anyhow::Result<()> {
    let settings = net.settings;
    if settings.nearby == NearbyMode::Off {
        bail!(
            "receiving from devices nearby is off; turn it on with `rusp config --nearby everyone`"
        );
    }
    if wish.asked && settings.nearby == NearbyMode::Known {
        bail!(
            "A QR code to receive needs `rusp config --nearby everyone`. Now only remembered devices can send."
        );
    }
    let out_dir = out.unwrap_or_else(|| settings.download_dir());
    let ropts = ReceiveOptions {
        out_dir: out_dir.clone(),
        overwrite,
    };
    let (service, mut requests) = nearby_service(settings)?;
    service
        .set_visible(true)
        .context("becoming visible nearby")?;
    eprintln!(
        "Visible to devices nearby as {} ({}). Waiting for one to send (Ctrl+C to stop)…",
        service.name(),
        service.fingerprint()
    );
    {
        // Said once the advert had time to fail.
        let service = service.clone();
        tokio::spawn(async move {
            tokio::time::sleep(std::time::Duration::from_secs(4)).await;
            if let Some(why) = service.bluetooth_problem() {
                eprintln!(
                    "Devices that share no network with this one can't find it over Bluetooth: {why}."
                );
            } else if let Some(why) = service.bluetooth_limited() {
                eprintln!(
                    "Of the devices that share no network with this one, only phones running Rusp can find it over Bluetooth: {why}."
                );
            }
        });
    }
    if settings.nearby == NearbyMode::Known {
        eprintln!(
            "Only devices you remembered can send (`rusp config --nearby everyone` lets anyone ask)."
        );
    }
    // Phones that share no network with this one can still reach it.
    let over_bluetooth = || service.bluetooth().is_some() && service.bluetooth_problem().is_none();
    let mut offer = None;
    if wish.offer {
        eprintln!("Bringing up a network for phones…");
        match service.offer_network(&net.options(false)).await {
            Ok(o) => offer = Some(Box::pin(o.closed())),
            Err(e) => {
                eprintln!("No network for phones: {e}");
                if over_bluetooth() {
                    eprintln!("Phones reach it over Bluetooth instead.");
                }
            }
        }
    }
    if wish.show
        && let Some(text) = service.receive_qr()
    {
        let mut lines = vec![String::new()];
        lines.extend(qr_lines(&text));
        lines.push(String::new());
        lines.push("Scan with Rusp on a phone (Send, then Scan to send) to send here.".into());
        if offer.is_some() {
            lines.push(
                "This one also lets a phone join a direct network from this PC for 5 minutes."
                    .into(),
            );
        }
        for line in lines {
            eprintln!("{line}");
        }
    }
    loop {
        let request = tokio::select! {
            r = requests.next() => r.context("Nearby devices stopped")?,
            () = async { offer.as_mut().expect("offered").await }, if offer.is_some() => {
                offer = None;
                // The QR code above still offers the network that went.
                let how = if over_bluetooth() {
                    "on this network and over Bluetooth"
                } else {
                    "on this network"
                };
                match service.receive_qr() {
                    Some(text) if wish.show => {
                        eprintln!();
                        for line in qr_lines(&text) {
                            eprintln!("{line}");
                        }
                        eprintln!();
                        eprintln!("The direct network is closed. Phones scan this QR code instead, {how}.");
                    }
                    _ => eprintln!("The direct network is closed. Phones reach this device {how}."),
                }
                continue;
            }
            _ = tokio::signal::ctrl_c() => bail!("stopped"),
        };
        let events = CliEvents::new(false);
        let bar = events.bar.clone();
        // Set once the question was answered here, rather than given up on.
        let answered = Arc::new(std::sync::atomic::AtomicBool::new(false));
        let answered2 = Arc::clone(&answered);
        let decide = move |incoming: Incoming| async move {
            let trust = incoming.peer.as_ref().map(|p| p.trust);
            let name = incoming.peer.map(|p| p.name).unwrap_or_default();
            if yes && trust == Some(Trust::Remembered) {
                describe_offer(&incoming.offer);
                return Decision::from(true);
            }
            let shown = !bar.is_hidden();
            bar.set_draw_target(ProgressDrawTarget::hidden());
            if shown {
                let _ = console::Term::stderr().clear_line();
            }
            let offer = incoming.offer;
            let decision = tokio::task::spawn_blocking(move || {
                describe_offer(&offer);
                let accept = confirm("Accept? [y/N] ");
                answered2.store(true, std::sync::atomic::Ordering::Relaxed);
                if !accept {
                    return Decision::default();
                }
                let remember = trust == Some(Trust::New)
                    && confirm(&format!(
                        "Remember {name} once it's done? Only if the check numbers match. [y/N] "
                    ));
                Decision {
                    accept: true,
                    remember,
                    block: false,
                }
            })
            .await
            .unwrap_or_default();
            if shown {
                bar.set_draw_target(ProgressDrawTarget::stderr());
            }
            decision
        };
        // Each request gets its own way to cancel.
        let opts = net.options(false);
        let receiving = request.receive(&ropts, &opts, &events, decide);
        let result = until_done(receiving, &opts.cancel, &events.bar).await;
        if let Err(rusp_core::Error::Cancelled) = result {
            events.abandon();
            bail!("cancelled (partial files are kept and will resume next time)");
        }
        events.bar.finish_and_clear();
        let summary = match result {
            // A clear no: keep waiting for someone else. A question left
            // unanswered still waits for a line on stdin, so that ends here.
            Err(rusp_core::Error::Declined(_))
                if answered.load(std::sync::atomic::Ordering::Relaxed) =>
            {
                eprintln!("Declined. Still waiting…");
                continue;
            }
            r => r?,
        };
        if !summary.files.is_empty() {
            eprintln!(
                "Received {} file{} ({}) into {}",
                summary.files.len(),
                if summary.files.len() == 1 { "" } else { "s" },
                format_bytes(summary.bytes),
                out_dir.display()
            );
        }
        if let Some(text) = summary.text {
            println!("{text}");
        }
        return Ok(());
    }
}

/// Remembered devices whose name or fingerprint `query` gives, exactly one.
fn pick_known<'a>(known: &'a KnownDevices, query: &str) -> anyhow::Result<&'a KnownDevice> {
    match known.search(query).as_slice() {
        [one] => Ok(one),
        [] => bail!("no remembered device is called {query:?} (see `rusp devices`)"),
        many => bail!(
            "{query:?} could be any of {}; give more of the fingerprint",
            many.iter()
                .map(|d| d.display_name())
                .collect::<Vec<_>>()
                .join(", ")
        ),
    }
}

fn devices(settings: &Settings, action: Option<DevicesAction>) -> anyhow::Result<()> {
    let dir = Settings::default_dir().context("no config directory on this platform")?;
    let mut known = KnownDevices::load(&dir).context("reading the remembered devices")?;
    let change =
        |known: &mut KnownDevices, query: &str, f: &dyn Fn(&mut KnownDevices, &[u8; 32])| {
            let d = pick_known(known, query)?;
            let (key, name) = (
                d.public_key().context("a damaged entry")?,
                d.display_name().to_string(),
            );
            f(known, &key);
            known.save()?;
            anyhow::Ok(name)
        };
    match action.unwrap_or(DevicesAction::List) {
        DevicesAction::List => {
            let me = rusp_core::identity::Identity::load_or_create(&dir)?;
            println!(
                "This device: {} ({})",
                settings.device_name(),
                me.fingerprint()
            );
            if known.list().is_empty() {
                println!("No remembered devices yet. Say yes to \"Remember?\" after a transfer.");
            }
            for d in known.list() {
                let mut notes = Vec::new();
                if d.blocked {
                    notes.push("blocked".to_string());
                }
                if d.auto_accept {
                    notes.push("accepts automatically".into());
                }
                if d.display_name() != d.name {
                    notes.push(format!("calls itself {}", d.name));
                }
                println!(
                    "{} {:<32} {}{}",
                    if d.remembered && !d.blocked {
                        "✓"
                    } else {
                        " "
                    },
                    d.display_name(),
                    d.fingerprint(),
                    if notes.is_empty() {
                        String::new()
                    } else {
                        format!("  ({})", notes.join(", "))
                    }
                );
            }
        }
        DevicesAction::Forget { device } => {
            let name = change(&mut known, &device, &|k, key| {
                k.forget(key);
            })?;
            eprintln!("Forgot {name}.");
        }
        DevicesAction::Block { device } => {
            let name = change(&mut known, &device, &|k, key| {
                k.block(key, "", Platform::Unknown)
            })?;
            eprintln!("Blocked {name}: it is told this device is busy.");
        }
        DevicesAction::Unblock { device } => {
            let name = change(&mut known, &device, &|k, key| {
                k.unblock(key);
            })?;
            eprintln!("Unblocked {name}.");
        }
    }
    Ok(())
}

fn describe_offer(offer: &Offer) {
    if !offer.files.is_empty() {
        eprintln!(
            "Incoming: {} file{} ({})",
            offer.files.len(),
            if offer.files.len() == 1 { "" } else { "s" },
            format_bytes(offer.total_size())
        );
        for f in offer.files.iter().take(10) {
            eprintln!("  {}  ({})", f.path, format_bytes(f.size));
        }
        if offer.files.len() > 10 {
            eprintln!("  … and {} more", offer.files.len() - 10);
        }
    }
    if let Some(text) = &offer.text {
        let preview: String = text.chars().take(200).collect();
        eprintln!(
            "Incoming text: {preview}{}",
            if text.chars().count() > 200 {
                "…"
            } else {
                ""
            }
        );
    }
}

fn prompt(question: &str) -> anyhow::Result<String> {
    eprint!("{question}");
    std::io::stderr().flush()?;
    let mut line = String::new();
    std::io::stdin().lock().read_line(&mut line)?;
    Ok(line.trim().to_string())
}

/// [`prompt`], giving up after `secs` seconds. A line typed after that is
/// still read, and dropped.
fn prompt_within(question: &str, secs: u32) -> Option<String> {
    let (tx, rx) = std::sync::mpsc::channel();
    let question = question.to_string();
    std::thread::spawn(move || {
        let _ = tx.send(prompt(&question));
    });
    match rx.recv_timeout(Duration::from_secs(secs.into())) {
        Ok(answer) => answer.ok(),
        Err(_) => {
            eprintln!();
            eprintln!("No answer: not now.");
            None
        }
    }
}

async fn relay(listen: Vec<String>, cfg: RelayConfig) -> anyhow::Result<()> {
    let _ = tracing_subscriber::fmt()
        .with_env_filter(
            tracing_subscriber::EnvFilter::try_from_default_env().unwrap_or_else(|_| "info".into()),
        )
        .try_init();
    let protected = cfg.password.is_some();
    let relay = Relay::bind(&listen, cfg)
        .await
        .context("binding the relay")?;
    for addr in relay.local_addrs() {
        tracing::info!(
            "relay listening on {addr}{}",
            if protected {
                " (password required)"
            } else {
                ""
            }
        );
    }
    tokio::select! {
        r = relay.run() => r?,
        _ = tokio::signal::ctrl_c() => tracing::info!("shutting down"),
    }
    Ok(())
}

/// What `rusp config` was asked to change.
struct ConfigChanges {
    lan: Option<bool>,
    code: Option<CodeStyle>,
    download_dir: Option<PathBuf>,
    name: Option<String>,
    nearby: Option<NearbyMode>,
    direct: Option<bool>,
    receive_qr: Option<bool>,
}

fn config(
    mut settings: Settings,
    path: Option<PathBuf>,
    net: NetArgs,
    c: ConfigChanges,
) -> anyhow::Result<()> {
    let ConfigChanges {
        lan,
        code,
        download_dir,
        name,
        nearby,
        direct,
        receive_qr,
    } = c;
    let path = path.context("no config directory on this platform")?;
    let changed = net.relay.is_some()
        || net.relay_pass.is_some()
        || lan.is_some()
        || code.is_some()
        || download_dir.is_some()
        || name.is_some()
        || nearby.is_some()
        || direct.is_some()
        || receive_qr.is_some();
    if let Some(r) = net.relay {
        settings.relay = Some(r).filter(|r| !r.trim().is_empty());
    }
    if let Some(p) = net.relay_pass {
        settings.relay_password = Some(p).filter(|p| !p.is_empty());
    }
    if let Some(l) = lan {
        settings.lan = l;
    }
    if let Some(c) = code {
        settings.code_style = c;
    }
    if let Some(d) = download_dir {
        settings.download_dir = Some(std::path::absolute(&d).unwrap_or(d));
    }
    if let Some(n) = name {
        settings.device_name =
            Some(rusp_core::identity::sanitize_name(&n)).filter(|n| !n.is_empty());
    }
    if let Some(n) = nearby {
        settings.nearby = n;
    }
    if let Some(d) = direct {
        settings.direct = d;
    }
    if let Some(q) = receive_qr {
        settings.receive_qr = q;
    }
    if changed {
        settings.save(&path)?;
        eprintln!("Saved {}", path.display());
    }
    println!(
        "relay          {}",
        settings
            .relay
            .as_deref()
            .unwrap_or("(none, local network only)")
    );
    println!(
        "relay password {}",
        if settings.relay_password.is_some() {
            "(set)"
        } else {
            "(none)"
        }
    );
    println!("lan discovery  {}", if settings.lan { "on" } else { "off" });
    println!("codes          {}", settings.code_style);
    println!("download dir   {}", settings.download_dir().display());
    println!("device name    {}", settings.device_name());
    println!(
        "nearby         {}",
        match settings.nearby {
            NearbyMode::Everyone => "everyone (asks every time)",
            NearbyMode::Known => "known (only remembered devices)",
            NearbyMode::Off => "off",
        }
    );
    println!(
        "direct links   {}",
        if settings.direct {
            "on (big transfers use a direct Wi-Fi link when faster)"
        } else {
            "off (local network or relay only)"
        }
    );
    println!(
        "receive qr     {}",
        match (settings.receive_qr, settings.nearby) {
            (false, _) => "off",
            (true, NearbyMode::Everyone) => "on (phones scan it to send here)",
            (true, _) => "on, but shown only with --nearby everyone",
        }
    );
    println!("config file    {}", path.display());
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn args(line: &str) -> Vec<String> {
        line.split(' ').map(String::from).collect()
    }

    #[test]
    fn a_code_alone_receives() {
        assert_eq!(
            rewrite_args(args("rusp 482-913")),
            args("rusp receive 482-913")
        );
        assert_eq!(
            rewrite_args(args("rusp 482913")),
            args("rusp receive 482913")
        );
        assert_eq!(
            rewrite_args(args("rusp 482 913")),
            args("rusp receive 482913")
        );
        assert_eq!(
            rewrite_args(args("rusp 482 913 -o inbox")),
            args("rusp receive 482913 -o inbox")
        );
        assert_eq!(
            rewrite_args(args("rusp receive 482 913")),
            args("rusp receive 482913")
        );
        assert_eq!(
            rewrite_args(args("rusp 4821-orbit-velvet-candle")),
            args("rusp receive 4821-orbit-velvet-candle")
        );
    }

    #[test]
    fn other_arguments_are_left_alone() {
        for line in [
            "rusp send 482 913",
            "rusp 48 913",
            "rusp 4821 913",
            "rusp config --lan off",
            "rusp tui",
            "rusp nearby",
            "rusp devices forget phone",
        ] {
            assert_eq!(rewrite_args(args(line)), args(line), "{line}");
        }
    }

    #[test]
    fn listen_is_receive_nearby() {
        assert_eq!(
            rewrite_args(args("rusp listen -y")),
            args("rusp receive --nearby -y")
        );
        let cli = Cli::try_parse_from(rewrite_args(args("rusp listen"))).unwrap();
        assert!(matches!(
            cli.command,
            Some(Command::Receive { nearby: true, .. })
        ));
        assert!(Cli::try_parse_from(args("rusp receive --nearby 482913")).is_err());
        assert!(Cli::try_parse_from(args("rusp send --to phone --words 3 a")).is_err());
    }

    #[test]
    fn devices_are_picked_by_name_or_fingerprint() {
        let mut known = KnownDevices::in_memory();
        known.remember(&[7; 32], "Phone", Platform::Android, None);
        let fingerprint = known.list()[0].fingerprint();
        let phone_id = known.list()[0].key_id().unwrap();
        let devices = [
            ("Viswe's Phone", phone_id),
            ("Viswe's PC", [2; 8]),
            ("thinkpad", [3; 8]),
        ];
        let pick = |q: &str| pick_device(known.list(), &devices, q).map(|i| devices[i].0);
        assert_eq!(pick("thinkpad").unwrap(), "thinkpad");
        assert_eq!(pick("THINK").unwrap(), "thinkpad");
        // An exact name wins over names it starts.
        assert_eq!(pick("viswe's pc").unwrap(), "Viswe's PC");
        assert_eq!(pick(&fingerprint[..7]).unwrap(), "Viswe's Phone");
        let err = pick("viswe").unwrap_err().to_string();
        assert!(
            err.contains("Viswe's Phone") && err.contains("Viswe's PC"),
            "{err}"
        );
        assert!(pick("laptop").unwrap_err().to_string().contains("thinkpad"));
        assert!(pick_device(&[], &[], "x").is_err());
    }

    #[test]
    fn a_remembered_name_finds_only_the_remembered_device() {
        let mut known = KnownDevices::in_memory();
        known.remember(&[8; 32], "Bob's Phone", Platform::Android, None);
        let bob = known.list()[0].key_id().unwrap();
        // Bob's phone is away, and another device has taken its name.
        let impostor = [("Bob's Phone", [9; 8]), ("thinkpad", [3; 8])];
        let err = pick_device(known.list(), &impostor, "bob's phone").unwrap_err();
        assert!(err.to_string().contains("isn't nearby"), "{err}");
        let err = pick_device(known.list(), &impostor, "bob").unwrap_err();
        assert!(err.to_string().contains("identity is different"), "{err}");
        // With the real one back, it is the one picked.
        let both = [("Bob's Phone", [9; 8]), ("Bob's Phone", bob)];
        assert_eq!(pick_device(known.list(), &both, "Bob's Phone").unwrap(), 1);
        assert_eq!(pick_device(known.list(), &both, "bob").unwrap(), 1);
    }

    #[test]
    fn direct_connection_is_switched_from_config() {
        let cli = Cli::try_parse_from(args("rusp config --direct off")).unwrap();
        assert!(matches!(
            cli.command,
            Some(Command::Config {
                direct: Some(false),
                ..
            })
        ));
        assert!(Cli::try_parse_from(args("rusp config --direct maybe")).is_err());
    }

    #[test]
    fn the_route_leads_the_progress_line() {
        let text = route_text(Some(RouteKind::Lan), "Local network · 6 MB/s");
        assert_eq!(text.trim_end(), "Local network · 6 MB/s");
        assert_eq!(text.chars().count(), 30);
        let direct = route_text(Some(RouteKind::Direct), "Direct link · 5 GHz · 80 MB/s");
        assert_eq!(
            console::strip_ansi_codes(&direct).trim_end(),
            "Direct link · 5 GHz · 80 MB/s"
        );
    }

    #[test]
    fn nearby_modes_parse() {
        assert_eq!(parse_nearby("Everyone"), Ok(NearbyMode::Everyone));
        assert_eq!(parse_nearby("known"), Ok(NearbyMode::Known));
        assert_eq!(parse_nearby("off"), Ok(NearbyMode::Off));
        assert!(parse_nearby("friends").is_err());
    }

    #[test]
    fn peers_are_described_with_their_check_number() {
        let mut p = PeerView {
            name: "Bob's Phone".into(),
            platform: Platform::Android,
            trust: Trust::New,
            check: Some("418 207".into()),
            knows_you: false,
            calls_itself: None,
        };
        assert_eq!(
            describe_peer(&p),
            [
                "Bob's Phone (Android, a new device)",
                "Check number: 418 207 (make sure Bob's Phone shows the same)"
            ]
        );
        p.trust = Trust::Mismatch;
        assert!(describe_peer(&p)[0].starts_with("warning: this isn't the Bob's Phone"));
        // Remembered here, but not there: the number stays, with why.
        p.trust = Trust::Remembered;
        assert_eq!(
            describe_peer(&p),
            [
                "✓ Bob's Phone (Android, remembered)",
                "Check number: 418 207 (Bob's Phone doesn't know this device yet; make sure it shows the same)"
            ]
        );
        p.check = None;
        p.knows_you = true;
        assert_eq!(describe_peer(&p), ["✓ Bob's Phone (Android, remembered)"]);
    }

    #[test]
    fn a_qr_code_to_receive_is_asked_for_on_receive() {
        let cli = Cli::try_parse_from(args("rusp receive --qr --offer-network -y")).unwrap();
        assert!(matches!(
            cli.command,
            Some(Command::Receive {
                qr: true,
                offer_network: true,
                nearby: false,
                yes: true,
                ..
            })
        ));
        let cli = Cli::try_parse_from(rewrite_args(args("rusp listen --qr"))).unwrap();
        assert!(matches!(
            cli.command,
            Some(Command::Receive {
                qr: true,
                nearby: true,
                ..
            })
        ));
        assert!(Cli::try_parse_from(args("rusp receive --qr 482913")).is_err());
        assert!(Cli::try_parse_from(args("rusp receive --offer-network")).is_err());
        let cli = Cli::try_parse_from(args("rusp config --receive-qr on")).unwrap();
        assert!(matches!(
            cli.command,
            Some(Command::Config {
                receive_qr: Some(true),
                ..
            })
        ));
        assert!(Cli::try_parse_from(args("rusp config --receive-qr sometimes")).is_err());
    }

    #[test]
    fn a_scanned_device_is_trusted_as_far_as_it_was_remembered() {
        assert_eq!(
            trust_line("Bob's PC", Trust::Mismatch),
            "This isn't the Bob's PC you remembered. Send only if you know why it changed."
        );
        assert_eq!(
            trust_line("Bob's PC", Trust::Remembered),
            "A device you remembered."
        );
        assert!(trust_line("Bob's PC", Trust::New).contains("same number"));
    }

    #[test]
    fn code_styles_parse() {
        assert_eq!(parse_code_style("digits"), Ok(CodeStyle::Digits));
        assert_eq!(parse_code_style("Words"), Ok(CodeStyle::Words(3)));
        assert_eq!(parse_code_style("words:5"), Ok(CodeStyle::Words(5)));
        assert!(parse_code_style("words:9").is_err());
        assert!(parse_code_style("words:1").is_err());
        assert!(parse_code_style("digits:6").is_err());
        assert!(parse_code_style("emoji").is_err());
    }
}
