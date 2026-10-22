use std::io::{BufRead, IsTerminal, Read, Write};
use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, Ordering as AtomicOrdering};
use std::time::Duration;

use anyhow::{Context, bail};
use clap::{Args, Parser, Subcommand};
use indicatif::{ProgressBar, ProgressDrawTarget, ProgressStyle};
use rusp_core::relay::{Relay, RelayConfig};
use rusp_core::{
    Code, Event, EventSink, Incoming, Offer, Overrides, ReceiveOptions, SendRequest, Settings,
    format_bytes,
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
        /// instead of six digits.
        #[arg(long, value_name = "N", value_parser = clap::value_parser!(u8).range(2..=8))]
        words: Option<u8>,
        /// Also show the code as a QR code, to scan with the Rusp app.
        #[arg(long)]
        qr: bool,
    },
    /// Receive with a code (also: `rusp <code>`).
    #[command(visible_alias = "r")]
    Receive {
        /// The code from the sender. Prompted for (or read from $RUSP_CODE) if omitted.
        code: Option<String>,
        /// Folder to save into (default: from config, else your Downloads folder).
        #[arg(short, long, value_name = "DIR")]
        out: Option<PathBuf>,
        /// Accept without asking.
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
        /// Require clients to know this password.
        #[arg(long, env = "RUSP_RELAY_PASS")]
        password: Option<String>,
    },
    /// Show or change saved settings.
    ///
    /// `rusp config --relay host:port` saves a relay; `--relay ""` removes it.
    Config {
        /// Look for the other side on the local network first.
        #[arg(long, value_name = "on|off", value_parser = parse_on_off)]
        lan: Option<bool>,
        /// Default folder for received files.
        #[arg(long, value_name = "DIR")]
        download_dir: Option<PathBuf>,
    },
    /// Open the interactive terminal UI.
    Tui,
}

fn parse_on_off(s: &str) -> Result<bool, String> {
    match s.to_ascii_lowercase().as_str() {
        "on" | "true" | "yes" | "1" => Ok(true),
        "off" | "false" | "no" | "0" => Ok(false),
        _ => Err("expected on or off".into()),
    }
}

const SUBCOMMANDS: &[&str] = &[
    "send", "s", "receive", "r", "relay", "config", "tui", "help",
];

/// `rusp 482-913` (or a word code) is shorthand for `rusp receive …`.
fn rewrite_args() -> Vec<String> {
    let mut args: Vec<String> = std::env::args().collect();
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
    let cli = Cli::parse_from(rewrite_args());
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

    match cli.command {
        None | Some(Command::Tui) => {
            if !std::io::stdout().is_terminal() {
                bail!("the interactive UI needs a terminal; see `rusp --help`");
            }
            rusp_tui::run(settings, settings_path, overrides).await
        }
        Some(Command::Send {
            paths,
            text,
            code,
            words,
            qr,
        }) => {
            send(
                &settings,
                &overrides,
                paths,
                text,
                code,
                words.map(usize::from),
                qr,
            )
            .await
        }
        Some(Command::Receive {
            code,
            out,
            yes,
            overwrite,
        }) => receive(&settings, &overrides, code, out, yes, overwrite).await,
        Some(Command::Relay { listen, password }) => relay(listen, password).await,
        Some(Command::Config { lan, download_dir }) => {
            config(settings, settings_path, cli.net, lan, download_dir)
        }
    }
}

// ---------------------------------------------------------------------------

struct CliEvents {
    bar: ProgressBar,
    files: std::sync::atomic::AtomicUsize,
}

impl CliEvents {
    fn new() -> Self {
        let bar = ProgressBar::new_spinner();
        bar.set_style(ProgressStyle::with_template("{spinner:.cyan} {msg}").unwrap());
        bar.enable_steady_tick(Duration::from_millis(100));
        CliEvents {
            bar,
            files: Default::default(),
        }
    }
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
                        "{msg:30!} {bar:30.cyan/blue} {bytes:>10}/{total_bytes:<10} {binary_bytes_per_sec:>12} {eta:>4}",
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
            Event::Code { .. }
            | Event::Peer(_)
            | Event::Direct { .. }
            | Event::LinkChanged { .. } => {}
        }
    }
}

async fn send(
    settings: &Settings,
    overrides: &Overrides,
    paths: Vec<PathBuf>,
    text: Option<String>,
    code: Option<String>,
    words: Option<usize>,
    qr: bool,
) -> anyhow::Result<()> {
    let opts = settings.options_with(overrides);
    let mut req = SendRequest::default();
    for p in &paths {
        req.add_path(p)?;
    }
    req.text = match text.as_deref() {
        Some("-") => {
            let mut s = String::new();
            std::io::stdin().read_to_string(&mut s)?;
            Some(s)
        }
        other => other.map(Into::into),
    };
    if req.is_empty() {
        bail!("nothing to send: give some files or folders, or --text");
    }
    // A code chosen up front (yours, or a word code); otherwise a six-digit
    // code is picked while connecting, and replaced if its room is taken.
    let fixed = match (code, words) {
        (Some(c), _) => Some(Code::parse(&c)?),
        (None, Some(n)) => Some(Code::generate_words(n)),
        (None, None) => None,
    };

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
    let shown = AtomicBool::new(false);
    let show_code = |code: &Code| {
        if shown.swap(true, AtomicOrdering::Relaxed) {
            eprintln!(
                "Another transfer was using that code's room on the relay; use this code instead."
            );
        }
        eprintln!("Code is: {code}");
        eprintln!();
        eprintln!("On the other device run:");
        eprintln!("    rusp {code}");
        eprintln!();
        if qr {
            eprintln!("Or scan this in the Rusp app (Receive, then Scan code):");
            eprintln!();
            for row in rusp_tui::qr::rows(code.as_str()) {
                eprintln!("    {}", console::style(row).black().on_white());
            }
            eprintln!();
        }
    };
    if let Some(code) = &fixed {
        show_code(code);
    }

    let events = CliEvents::new();
    let sending = async {
        match &fixed {
            Some(code) => rusp_core::send(&opts, code, req, &events).await,
            None => rusp_core::send_with_new_code(&opts, req, &events, &show_code).await,
        }
    };
    let result = tokio::select! {
        r = sending => r,
        _ = tokio::signal::ctrl_c() => {
            events.bar.abandon();
            bail!("cancelled");
        }
    };
    events.bar.finish_and_clear();
    result?;
    eprintln!("Done.");
    Ok(())
}

async fn receive(
    settings: &Settings,
    overrides: &Overrides,
    code: Option<String>,
    out: Option<PathBuf>,
    yes: bool,
    overwrite: bool,
) -> anyhow::Result<()> {
    let opts = settings.options_with(overrides);
    let code = match code.or_else(|| std::env::var("RUSP_CODE").ok()) {
        Some(c) => c,
        None => prompt("Enter the code: ")?,
    };
    let code = Code::parse(&code)?;
    let out_dir = out.unwrap_or_else(|| settings.download_dir());
    let ropts = ReceiveOptions {
        out_dir: out_dir.clone(),
        overwrite,
    };

    let events = CliEvents::new();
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

    let result = tokio::select! {
        r = rusp_core::receive(&opts, &code, &ropts, &events, decide) => r,
        _ = tokio::signal::ctrl_c() => {
            events.bar.abandon();
            bail!("cancelled (partial files are kept and will resume next time)");
        }
    };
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

async fn relay(listen: Vec<String>, password: Option<String>) -> anyhow::Result<()> {
    tracing_subscriber::fmt()
        .with_env_filter(
            tracing_subscriber::EnvFilter::try_from_default_env().unwrap_or_else(|_| "info".into()),
        )
        .init();
    let cfg = RelayConfig {
        password: password.filter(|p| !p.is_empty()),
        ..Default::default()
    };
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

fn config(
    mut settings: Settings,
    path: Option<PathBuf>,
    net: NetArgs,
    lan: Option<bool>,
    download_dir: Option<PathBuf>,
) -> anyhow::Result<()> {
    let path = path.context("no config directory on this platform")?;
    let changed =
        net.relay.is_some() || net.relay_pass.is_some() || lan.is_some() || download_dir.is_some();
    if let Some(r) = net.relay {
        settings.relay = Some(r).filter(|r| !r.trim().is_empty());
    }
    if let Some(p) = net.relay_pass {
        settings.relay_password = Some(p).filter(|p| !p.is_empty());
    }
    if let Some(l) = lan {
        settings.lan = l;
    }
    if let Some(d) = download_dir {
        settings.download_dir = Some(std::path::absolute(&d).unwrap_or(d));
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
    println!("download dir   {}", settings.download_dir().display());
    println!("config file    {}", path.display());
    Ok(())
}
