//! Terminal UI for rusp, built on ratatui + crossterm (Windows, Linux, macOS).

mod browser;
mod input;
pub mod qr;
mod ui;

use std::collections::VecDeque;
use std::path::PathBuf;
use std::sync::Arc;
use std::time::{Duration, Instant};

use ratatui::DefaultTerminal;
use ratatui::crossterm::event::{
    self, DisableBracketedPaste, EnableBracketedPaste, Event as TermEvent, KeyCode, KeyEvent,
    KeyEventKind, KeyModifiers,
};
use ratatui::crossterm::execute;
use rusp_core::direct::DirectHandle;
use rusp_core::events::DirectStage;
use rusp_core::nearby::{BluetoothNote, NearbyConfig, RadioHandle, Request, SimpleSlot};
use rusp_core::transfer::Decision;
use rusp_core::{
    Cancel, Code, CodeStyle, Event, Incoming, NearbyMode, NearbyService, Offer, Overrides,
    PeerView, Platform, ReceiveOptions, ReceiveSummary, Reply, Route, SendRequest, Settings, Trust,
};
use tokio::sync::{mpsc, oneshot};
use tokio::task::JoinHandle;

use browser::Browser;
use input::TextField;

pub use rusp_core;

/// Start the TUI. Blocks until the user quits. `direct` is this device's
/// direct-link provider, used while "Direct connection" is on; `radio` its
/// Bluetooth LE radio, which makes the Receive screen visible to devices
/// that share no network with this one.
pub async fn run(
    settings: Settings,
    settings_path: Option<PathBuf>,
    overrides: Overrides,
    direct: Option<DirectHandle>,
    radio: Option<RadioHandle>,
) -> anyhow::Result<()> {
    let (tx, rx) = mpsc::unbounded_channel();
    spawn_input_thread(tx.clone());

    let mut terminal = ratatui::init();
    let _ = execute!(std::io::stdout(), EnableBracketedPaste);
    let mut app = App::new(settings, settings_path, overrides, tx);
    app.direct = direct;
    app.radio = radio;
    let result = app.run(&mut terminal, rx).await;
    let _ = execute!(std::io::stdout(), DisableBracketedPaste);
    ratatui::restore();
    result
}

fn spawn_input_thread(tx: mpsc::UnboundedSender<Msg>) {
    std::thread::spawn(move || {
        loop {
            match event::poll(Duration::from_millis(200)) {
                Ok(true) => match event::read() {
                    Ok(ev) => {
                        if tx.send(Msg::Term(ev)).is_err() {
                            return;
                        }
                    }
                    Err(_) => return,
                },
                Ok(false) if tx.is_closed() => return,
                Ok(false) => {}
                Err(_) => return,
            }
        }
    });
}

pub(crate) enum Msg {
    Term(TermEvent),
    Core(Event),
    Offer(Box<Incoming>, oneshot::Sender<Decision>),
    /// A device nearby asks to send, while the Receive screen is open.
    Nearby(Box<Request>),
    Finished(rusp_core::Result<Outcome>),
}

pub(crate) enum Outcome {
    Sent,
    Received(ReceiveSummary),
}

/// How a transfer ended, as shown.
pub(crate) enum Ended {
    Done(String),
    /// Cancelled, here or on the other side: not a failure.
    Stopped(String),
    Failed(String),
}

pub(crate) const HOME_ITEMS: [&str; 5] = ["Send files", "Send text", "Receive", "Settings", "Quit"];

pub(crate) enum Screen {
    Home {
        sel: usize,
    },
    Browse(Browser),
    Text(TextField),
    Code {
        field: TextField,
        error: Option<String>,
    },
    Settings(SettingsForm),
    Transfer(Box<Transfer>),
}

pub(crate) struct SettingsForm {
    pub relay: TextField,
    pub password: TextField,
    pub lan: bool,
    pub download: TextField,
    pub codes: CodeStyle,
    pub name: TextField,
    pub nearby: NearbyMode,
    pub direct: bool,
    pub receive_qr: bool,
    pub sel: usize,
    pub editing: bool,
    pub message: Option<String>,
}

/// The choices of the Codes row, in order.
const CODE_STYLES: [CodeStyle; 8] = [
    CodeStyle::Digits,
    CodeStyle::Words(2),
    CodeStyle::Words(3),
    CodeStyle::Words(4),
    CodeStyle::Words(5),
    CodeStyle::Words(6),
    CodeStyle::Words(7),
    CodeStyle::Words(8),
];

/// The choices of the Nearby row, in order.
const NEARBY_MODES: [NearbyMode; 3] = [NearbyMode::Everyone, NearbyMode::Known, NearbyMode::Off];

impl SettingsForm {
    pub const ROWS: usize = 9;
    pub const LAN_ROW: usize = 2;
    pub const CODES_ROW: usize = 4;
    pub const NEARBY_ROW: usize = 6;
    pub const DIRECT_ROW: usize = 7;
    pub const RECEIVE_QR_ROW: usize = 8;

    fn new(s: &Settings) -> Self {
        Self {
            relay: TextField::new(s.relay.clone().unwrap_or_default()),
            password: TextField::new(s.relay_password.clone().unwrap_or_default()),
            lan: s.lan,
            download: TextField::new(s.download_dir().display().to_string()),
            codes: s.code_style,
            name: TextField::new(s.device_name.clone().unwrap_or_default()),
            nearby: s.nearby,
            direct: s.direct,
            receive_qr: s.receive_qr,
            sel: 0,
            editing: false,
            message: None,
        }
    }

    /// Step the Codes row forward or back, wrapping around.
    fn step_codes(&mut self, forward: bool) {
        let n = CODE_STYLES.len();
        let at = CODE_STYLES
            .iter()
            .position(|c| *c == self.codes)
            .unwrap_or(0);
        self.codes = CODE_STYLES[if forward { at + 1 } else { at + n - 1 } % n];
    }

    /// Step the Nearby row forward or back, wrapping around.
    fn step_nearby(&mut self, forward: bool) {
        let n = NEARBY_MODES.len();
        let at = NEARBY_MODES
            .iter()
            .position(|m| *m == self.nearby)
            .unwrap_or(0);
        self.nearby = NEARBY_MODES[if forward { at + 1 } else { at + n - 1 } % n];
    }

    fn field_mut(&mut self) -> Option<&mut TextField> {
        match self.sel {
            0 => Some(&mut self.relay),
            1 => Some(&mut self.password),
            3 => Some(&mut self.download),
            5 => Some(&mut self.name),
            _ => None,
        }
    }

    fn to_settings(&self) -> Settings {
        let opt = |f: &TextField| Some(f.value.trim().to_string()).filter(|v| !v.is_empty());
        Settings {
            relay: opt(&self.relay),
            relay_password: opt(&self.password),
            lan: self.lan,
            download_dir: opt(&self.download).map(PathBuf::from),
            code_style: self.codes,
            device_name: Some(rusp_core::identity::sanitize_name(&self.name.value))
                .filter(|n| !n.is_empty()),
            nearby: self.nearby,
            direct: self.direct,
            receive_qr: self.receive_qr,
        }
    }
}

/// The question whether this device may leave its Wi-Fi network for a
/// faster direct link.
pub(crate) struct Consent {
    /// The other device.
    pub peer: String,
    /// About how long this device would be off its Wi-Fi.
    pub minutes: u32,
    /// No answer by then counts as no.
    pub until: Instant,
    reply: Reply,
}

pub(crate) struct Transfer {
    pub sending: bool,
    pub code: String,
    /// Sending: this device's own network, offered in the QR code.
    pub invite: Option<rusp_core::direct::Secret>,
    pub status: String,
    pub offer: Option<Offer>,
    pub decision: Option<oneshot::Sender<Decision>>,
    /// The device on the other end of a Nearby transfer.
    pub peer: Option<PeerView>,
    /// Remember the device once the transfer finishes.
    pub remember: bool,
    pub files: usize,
    pub total: u64,
    pub done: u64,
    pub current: Option<(String, u64, u64)>,
    pub files_done: usize,
    pub log: Vec<(bool, String)>,
    pub outcome: Option<Ended>,
    pub received_text: Option<String>,
    pub out_dir: PathBuf,
    pub started: Option<Instant>,
    pub elapsed: Option<Duration>,
    /// The way the data goes, for the progress line.
    pub route: Route,
    pub consent: Option<Consent>,
    samples: VecDeque<(Instant, u64)>,
    task: Option<JoinHandle<()>>,
    /// Cancels the transfer `task` runs.
    stop: Cancel,
    /// When it was cancelled here, while it still ends.
    stopping: Option<Instant>,
    /// The Nearby service a request came in on, hidden. Kept while this
    /// screen is up: a direct link set up over Bluetooth for the transfer
    /// goes with it.
    nearby: Option<NearbyService>,
}

impl Transfer {
    fn new(sending: bool, code: String, out_dir: PathBuf) -> Self {
        Transfer {
            sending,
            code,
            invite: None,
            status: String::new(),
            offer: None,
            decision: None,
            peer: None,
            remember: false,
            files: 0,
            total: 0,
            done: 0,
            current: None,
            files_done: 0,
            log: Vec::new(),
            outcome: None,
            received_text: None,
            out_dir,
            started: None,
            elapsed: None,
            route: Route::default(),
            consent: None,
            samples: VecDeque::new(),
            task: None,
            stop: Cancel::new(),
            stopping: None,
            nearby: None,
        }
    }

    /// The question about leaving the Wi-Fi, while it is still open.
    pub fn asking(&self) -> Option<&Consent> {
        self.consent.as_ref().filter(|c| c.until > Instant::now())
    }

    /// Answer the question about leaving the Wi-Fi: Speed up or Not now.
    fn answer_consent(&mut self, yes: bool) {
        if let Some(c) = self.consent.take() {
            c.reply.answer(yes);
        }
    }

    pub fn running(&self) -> bool {
        self.outcome.is_none()
    }

    /// Cancel the transfer: it tells the other side and ends by itself, or
    /// is cut off after [`Cancel::GRACE`] (see [`tick`](Self::tick)).
    fn cancel(&mut self) {
        if self.stopping.is_none() {
            self.stop.cancel();
            self.stopping = Some(Instant::now());
            self.status = "Cancelling…".into();
        }
    }

    /// Cut off a cancelled transfer that didn't end in time.
    fn tick(&mut self) {
        if self
            .stopping
            .is_some_and(|at| at.elapsed() >= Cancel::GRACE)
            && let Some(task) = self.task.take()
        {
            task.abort();
            self.finish(Err(rusp_core::Error::Cancelled));
        }
    }

    /// The other device, by name when known, else as "the sender" or "the
    /// receiver", capitalised to start a sentence.
    fn other_side(&self, capital: bool) -> String {
        match (&self.peer, self.sending, capital) {
            (Some(p), ..) => p.name.clone(),
            (None, true, true) => "The receiver".into(),
            (None, true, false) => "the receiver".into(),
            (None, false, true) => "The sender".into(),
            (None, false, false) => "the sender".into(),
        }
    }

    fn finish(&mut self, result: rusp_core::Result<Outcome>) {
        // A question still on screen was given up on: a Nearby request is
        // declined when nobody answers in time.
        self.offer = None;
        self.decision = None;
        self.task = None;
        self.elapsed = self.started.map(|s| s.elapsed());
        if result.is_err() {
            self.route.stopped();
        }
        self.outcome = Some(match result {
            Ok(Outcome::Sent) => Ended::Done(format!(
                "Sent {} ({})",
                plural(self.files, "file"),
                rusp_core::format_bytes(self.total)
            )),
            Ok(Outcome::Received(s)) => {
                self.received_text = s.text;
                if s.files.is_empty() {
                    Ended::Done("Received a text message".into())
                } else {
                    Ended::Done(format!(
                        "Received {} ({}) into {}",
                        plural(s.files.len(), "file"),
                        rusp_core::format_bytes(s.bytes),
                        self.out_dir.display()
                    ))
                }
            }
            Err(rusp_core::Error::Cancelled) => Ended::Stopped("Cancelled".into()),
            Err(rusp_core::Error::PeerCancelled(_)) => {
                Ended::Stopped(format!("{} cancelled", self.other_side(true)))
            }
            Err(rusp_core::Error::ConnectionLost(_)) => Ended::Failed(format!(
                "The connection to {} was lost",
                self.other_side(false)
            )),
            Err(e) => Ended::Failed(e.to_string()),
        });
    }

    /// Bytes per second over the last few seconds.
    pub fn speed(&self) -> Option<f64> {
        let (t0, b0) = self.samples.front()?;
        let (t1, b1) = self.samples.back()?;
        let dt = t1.duration_since(*t0).as_secs_f64();
        (dt > 0.3).then(|| (b1 - b0) as f64 / dt)
    }

    fn on_event(&mut self, ev: Event) {
        self.route.on_event(&ev);
        match ev {
            Event::Code { code, changed, .. } => {
                self.code = code;
                if changed {
                    self.log
                        .push((true, "Code changed (the previous one was in use)".into()));
                }
            }
            Event::Invite { invite } => self.invite = Some(invite),
            Event::Waiting { relay, lan_port } => {
                self.status = match (relay, lan_port) {
                    (Some(r), Some(_)) => {
                        format!("Waiting for the receiver (local network + relay {r})")
                    }
                    (Some(r), None) => format!("Waiting for the receiver (relay {r})"),
                    (None, _) => "Waiting for the receiver (local network only)".into(),
                };
            }
            Event::Searching => self.status = "Looking for the sender…".into(),
            Event::Warning { message } => self.log.push((true, message)),
            Event::Connected { via } => {
                self.status = format!("Connected via {via}");
                self.log.push((false, format!("Connected via {via}")));
            }
            Event::Cancelled => {
                self.offer = None;
                self.decision = None;
                let who = self.other_side(true);
                self.status = format!("{who} cancelled");
                self.log
                    .push((true, format!("{who} cancelled before you answered")));
            }
            Event::Started { files, total } => {
                self.files = files;
                self.total = total;
                self.started = Some(Instant::now());
                self.status = "Transferring".into();
            }
            Event::FileStarted {
                path, size, offset, ..
            } => {
                if offset > 0 {
                    self.log.push((
                        false,
                        format!("Resuming {path} at {}", rusp_core::format_bytes(offset)),
                    ));
                }
                self.current = Some((path, offset, size));
            }
            Event::Progress {
                file_done,
                file_size,
                done,
                ..
            } => {
                self.done = done;
                if let Some(c) = &mut self.current {
                    c.1 = file_done;
                    c.2 = file_size;
                }
                let now = Instant::now();
                self.samples.push_back((now, done));
                while self
                    .samples
                    .front()
                    .is_some_and(|(t, _)| now.duration_since(*t) > Duration::from_secs(3))
                {
                    self.samples.pop_front();
                }
            }
            Event::FileDone { .. } => self.files_done += 1,
            Event::Finished => {}
            Event::Peer(p) => self.peer = Some(p),
            Event::DirectConsent {
                peer_name,
                minutes,
                wait_secs,
                reply,
            } => {
                self.consent = Some(Consent {
                    peer: peer_name,
                    minutes,
                    until: Instant::now() + Duration::from_secs(wait_secs.into()),
                    reply,
                });
            }
            Event::Direct { stage, detail, .. } => {
                // Whatever comes after the question ends it.
                if stage != DirectStage::Asking {
                    self.consent = None;
                }
                match stage {
                    DirectStage::Failed | DirectStage::SwitchedBack => {
                        self.log.push((true, detail))
                    }
                    DirectStage::Switched => self.log.push((false, detail)),
                    _ => {}
                }
            }
            Event::LinkChanged { .. } => {}
        }
    }

    /// Answer the offer on screen.
    fn answer(&mut self, accept: bool, block: bool) {
        if let Some(decision) = self.decision.take() {
            let _ = decision.send(Decision {
                accept,
                remember: accept && self.remember,
                block,
            });
            if accept {
                self.status = "Accepted".into();
            }
        }
    }
}

pub(crate) struct App {
    pub screen: Screen,
    pub settings: Settings,
    settings_path: Option<PathBuf>,
    overrides: Overrides,
    tx: mpsc::UnboundedSender<Msg>,
    pub tick: usize,
    pub flash: Option<String>,
    /// Visible to devices nearby, while the Receive screen is open.
    pub nearby: Option<(NearbyService, JoinHandle<()>)>,
    /// The Receive screen shows the QR code that phones scan to send here.
    pub qr_shown: bool,
    /// This device's direct-link provider, if it has one.
    direct: Option<DirectHandle>,
    /// This device's Bluetooth LE radio, if it has one.
    radio: Option<RadioHandle>,
    quit: bool,
}

impl App {
    fn new(
        settings: Settings,
        settings_path: Option<PathBuf>,
        overrides: Overrides,
        tx: mpsc::UnboundedSender<Msg>,
    ) -> Self {
        App {
            screen: Screen::Home { sel: 0 },
            settings,
            settings_path,
            overrides,
            tx,
            tick: 0,
            flash: None,
            nearby: None,
            qr_shown: false,
            direct: None,
            radio: None,
            quit: false,
        }
    }

    /// The QR code that phones scan to send here, while visible to everyone.
    pub fn receive_qr(&self) -> Option<String> {
        self.nearby.as_ref()?.0.receive_qr()
    }

    /// Why there is no QR code to send here.
    pub fn why_no_qr(&self) -> &'static str {
        if self.settings.nearby != NearbyMode::Everyone {
            "A QR code needs Nearby: everyone in Settings."
        } else if self.nearby.is_none() {
            "Devices nearby can't see this one, so there is no QR code."
        } else {
            "The QR code shows once this device is visible nearby."
        }
    }

    /// Be visible to devices nearby, passing their requests on.
    fn show_nearby(&mut self) {
        if self.nearby.is_some() || self.settings.nearby == NearbyMode::Off {
            return;
        }
        let Some(dir) = Settings::default_dir() else {
            return;
        };
        let mut cfg = NearbyConfig::new(dir, &self.settings.device_name(), Platform::Cli);
        cfg.mode = self.settings.nearby;
        // Devices that share no network find this one over Bluetooth, and
        // reach it over a direct link while "Direct connection" is on.
        cfg.radio = self.radio.clone();
        cfg.direct = self
            .settings
            .with_direct(rusp_core::Options::default(), self.direct.as_ref())
            .direct;
        let started = NearbyService::start(cfg, Arc::new(SimpleSlot::default())).and_then(
            |(service, requests)| service.set_visible(true).map(|()| (service, requests)),
        );
        match started {
            Ok((service, mut requests)) => {
                let tx = self.tx.clone();
                let forward = tokio::spawn(async move {
                    while let Some(r) = requests.next().await {
                        if tx.send(Msg::Nearby(Box::new(r))).is_err() {
                            return;
                        }
                    }
                });
                self.nearby = Some((service, forward));
            }
            Err(e) => self.flash = Some(format!("Not visible to devices nearby: {e}")),
        }
    }

    fn hide_nearby(&mut self) {
        if let Some((_, forward)) = self.nearby.take() {
            forward.abort();
        }
    }

    /// What the Receive screen says about devices nearby.
    pub fn nearby_note(&self) -> Option<String> {
        let (service, _) = self.nearby.as_ref()?;
        Some(receive_note(
            &service.name(),
            &service.fingerprint(),
            service.bluetooth_note(),
        ))
    }

    pub fn options(&self) -> rusp_core::Options {
        let opts = self.settings.options_with(&self.overrides);
        rusp_core::Options {
            // The send screen shows the QR code where it fits.
            invite: true,
            ..self.settings.with_direct(opts, self.direct.as_ref())
        }
    }

    async fn run(
        &mut self,
        terminal: &mut DefaultTerminal,
        mut rx: mpsc::UnboundedReceiver<Msg>,
    ) -> anyhow::Result<()> {
        let mut ticker = tokio::time::interval(Duration::from_millis(120));
        while !self.quit {
            terminal.draw(|f| ui::draw(f, self))?;
            tokio::select! {
                Some(msg) = rx.recv() => self.handle(msg),
                _ = ticker.tick() => {
                    self.tick = self.tick.wrapping_add(1);
                    if let Screen::Transfer(t) = &mut self.screen {
                        t.tick();
                    }
                }
            }
            // Drain whatever else is queued before redrawing.
            while let Ok(msg) = rx.try_recv() {
                self.handle(msg);
            }
        }
        if let Screen::Transfer(t) = &mut self.screen
            && let Some(mut task) = t.task.take()
        {
            // Leaving mid-transfer cancels it, and gives it a moment to tell
            // the other side.
            t.stop.cancel();
            if tokio::time::timeout(Cancel::GRACE, &mut task)
                .await
                .is_err()
            {
                task.abort();
            }
        }
        self.hide_nearby();
        Ok(())
    }

    fn handle(&mut self, msg: Msg) {
        match msg {
            Msg::Term(TermEvent::Key(k)) if k.kind == KeyEventKind::Press => self.on_key(k),
            Msg::Term(TermEvent::Paste(s)) => self.on_paste(&s),
            Msg::Term(_) => {}
            Msg::Core(ev) => {
                if let Screen::Transfer(t) = &mut self.screen {
                    t.on_event(ev);
                }
            }
            Msg::Offer(incoming, decision) => {
                if let Screen::Transfer(t) = &mut self.screen {
                    t.status = "Incoming transfer: accept it?".into();
                    let Incoming { offer, peer } = *incoming;
                    t.offer = Some(offer);
                    if peer.is_some() {
                        t.peer = peer;
                    }
                    t.decision = Some(decision);
                }
            }
            // Only taken while the Receive screen waits; anything else
            // drops it, which tells the device this one is busy.
            Msg::Nearby(request) => {
                if matches!(self.screen, Screen::Code { .. }) {
                    self.screen = self.start_nearby_receive(*request);
                }
            }
            Msg::Finished(result) => {
                if let Screen::Transfer(t) = &mut self.screen
                    && t.running()
                {
                    t.finish(result);
                }
            }
        }
    }

    fn on_paste(&mut self, s: &str) {
        let s = s.trim();
        match &mut self.screen {
            Screen::Text(f) | Screen::Code { field: f, .. } => f.insert_str(s),
            Screen::Settings(form) if form.editing => {
                if let Some(f) = form.field_mut() {
                    f.insert_str(s);
                }
            }
            Screen::Browse(b) => {
                if let Some(f) = &mut b.goto {
                    f.insert_str(s);
                }
            }
            _ => {}
        }
    }

    fn on_key(&mut self, k: KeyEvent) {
        if k.code == KeyCode::Char('c') && k.modifiers.contains(KeyModifiers::CONTROL) {
            self.quit = true;
            return;
        }
        self.flash = None;
        let mut next: Option<Screen> = None;
        match &mut self.screen {
            Screen::Home { sel } => match k.code {
                KeyCode::Up | KeyCode::Char('k') => {
                    *sel = sel.checked_sub(1).unwrap_or(HOME_ITEMS.len() - 1)
                }
                KeyCode::Down | KeyCode::Char('j') | KeyCode::Tab => {
                    *sel = (*sel + 1) % HOME_ITEMS.len()
                }
                KeyCode::Char('q') | KeyCode::Esc => self.quit = true,
                KeyCode::Char('s') => next = Some(self.browse_screen()),
                KeyCode::Char('t') => next = Some(Screen::Text(TextField::default())),
                KeyCode::Char('r') => {
                    next = Some(Screen::Code {
                        field: TextField::default(),
                        error: None,
                    })
                }
                KeyCode::Enter => match *sel {
                    0 => next = Some(self.browse_screen()),
                    1 => next = Some(Screen::Text(TextField::default())),
                    2 => {
                        next = Some(Screen::Code {
                            field: TextField::default(),
                            error: None,
                        })
                    }
                    3 => next = Some(Screen::Settings(SettingsForm::new(&self.settings))),
                    _ => self.quit = true,
                },
                _ => {}
            },

            Screen::Browse(b) => {
                if let Some(field) = &mut b.goto {
                    match k.code {
                        KeyCode::Esc => b.goto = None,
                        KeyCode::Enter => {
                            let path = PathBuf::from(field.value.trim());
                            b.goto = None;
                            b.go(path);
                        }
                        _ => {
                            field.handle(k);
                        }
                    }
                } else {
                    match k.code {
                        KeyCode::Esc | KeyCode::Char('q') => next = Some(Screen::Home { sel: 0 }),
                        KeyCode::Up | KeyCode::Char('k') => b.move_by(-1),
                        KeyCode::Down | KeyCode::Char('j') => b.move_by(1),
                        KeyCode::PageUp => b.move_by(-15),
                        KeyCode::PageDown => b.move_by(15),
                        KeyCode::Home => b.move_by(isize::MIN / 2),
                        KeyCode::End => b.move_by(isize::MAX / 2),
                        KeyCode::Enter | KeyCode::Right | KeyCode::Char('l') => b.open(),
                        KeyCode::Left | KeyCode::Backspace | KeyCode::Char('h') => b.up(),
                        KeyCode::Char(' ') => b.toggle(),
                        KeyCode::Char('a') => b.toggle_all(),
                        KeyCode::Char('.') => b.toggle_hidden(),
                        KeyCode::Char('g') => {
                            let cur = b
                                .dir
                                .as_ref()
                                .map(|d| d.display().to_string())
                                .unwrap_or_default();
                            b.goto = Some(TextField::new(cur));
                        }
                        KeyCode::Char('~') => {
                            if let Some(home) = std::env::home_dir() {
                                b.go(home);
                            }
                        }
                        KeyCode::Char('s') => {
                            let paths = b.to_send();
                            if paths.is_empty() {
                                self.flash = Some("Select something to send first (Space).".into());
                            } else {
                                let mut req = SendRequest::default();
                                match paths.iter().try_for_each(|p| req.add_path(p)) {
                                    Ok(()) => next = Some(self.start_send(req)),
                                    Err(e) => self.flash = Some(e.to_string()),
                                }
                            }
                        }
                        _ => {}
                    }
                }
            }

            Screen::Text(field) => match k.code {
                KeyCode::Esc => next = Some(Screen::Home { sel: 1 }),
                KeyCode::Enter => {
                    let text = field.value.trim().to_string();
                    if text.is_empty() {
                        self.flash = Some("Type a message first.".into());
                    } else {
                        next = Some(self.start_send(SendRequest {
                            text: Some(text),
                            ..Default::default()
                        }));
                    }
                }
                _ => {
                    field.handle(k);
                }
            },

            Screen::Code { field, error } => match k.code {
                KeyCode::Esc => next = Some(Screen::Home { sel: 2 }),
                KeyCode::Enter => match Code::parse(&field.value) {
                    Ok(code) => {
                        self.hide_nearby();
                        next = Some(self.start_receive(code));
                    }
                    Err(e) => *error = Some(e.to_string()),
                },
                KeyCode::Char('r') if k.modifiers.contains(KeyModifiers::CONTROL) => {
                    self.qr_shown = !self.qr_shown
                }
                _ => {
                    field.handle(k);
                    *error = None;
                }
            },

            Screen::Settings(form) => {
                if form.editing {
                    match k.code {
                        KeyCode::Enter | KeyCode::Esc | KeyCode::Tab => form.editing = false,
                        _ => {
                            if let Some(f) = form.field_mut() {
                                f.handle(k);
                            }
                        }
                    }
                } else {
                    match k.code {
                        KeyCode::Esc | KeyCode::Char('q') => next = Some(Screen::Home { sel: 3 }),
                        KeyCode::Up | KeyCode::Char('k') => {
                            form.sel = form.sel.checked_sub(1).unwrap_or(SettingsForm::ROWS - 1)
                        }
                        KeyCode::Down | KeyCode::Char('j') | KeyCode::Tab => {
                            form.sel = (form.sel + 1) % SettingsForm::ROWS
                        }
                        KeyCode::Enter | KeyCode::Char(' ')
                            if form.sel == SettingsForm::LAN_ROW =>
                        {
                            form.lan = !form.lan
                        }
                        KeyCode::Enter | KeyCode::Char(' ')
                            if form.sel == SettingsForm::DIRECT_ROW =>
                        {
                            form.direct = !form.direct
                        }
                        KeyCode::Enter | KeyCode::Char(' ')
                            if form.sel == SettingsForm::RECEIVE_QR_ROW =>
                        {
                            form.receive_qr = !form.receive_qr
                        }
                        KeyCode::Enter | KeyCode::Char(' ') | KeyCode::Right
                            if form.sel == SettingsForm::CODES_ROW =>
                        {
                            form.step_codes(true)
                        }
                        KeyCode::Left if form.sel == SettingsForm::CODES_ROW => {
                            form.step_codes(false)
                        }
                        KeyCode::Enter | KeyCode::Char(' ') | KeyCode::Right
                            if form.sel == SettingsForm::NEARBY_ROW =>
                        {
                            form.step_nearby(true)
                        }
                        KeyCode::Left if form.sel == SettingsForm::NEARBY_ROW => {
                            form.step_nearby(false)
                        }
                        KeyCode::Enter => form.editing = true,
                        KeyCode::Char('s') => {
                            let new = form.to_settings();
                            let saved = match &self.settings_path {
                                Some(p) => new.save(p).map(|_| format!("Saved to {}", p.display())),
                                None => Err(std::io::Error::other("no config directory")),
                            };
                            form.message = Some(match saved {
                                Ok(m) => m,
                                Err(e) => format!("Could not save: {e} (applied for this session)"),
                            });
                            self.settings = new;
                        }
                        _ => {}
                    }
                }
            }

            Screen::Transfer(t) => {
                if t.asking().is_some() {
                    match k.code {
                        KeyCode::Char('y') | KeyCode::Char('Y') | KeyCode::Enter => {
                            t.answer_consent(true)
                        }
                        KeyCode::Char('n') | KeyCode::Char('N') | KeyCode::Esc => {
                            t.answer_consent(false)
                        }
                        _ => {}
                    }
                } else if t.decision.is_some() {
                    let nearby = t.peer.is_some();
                    match k.code {
                        KeyCode::Char('y') | KeyCode::Char('Y') | KeyCode::Enter => {
                            t.answer(true, false)
                        }
                        KeyCode::Char('n') | KeyCode::Char('N') | KeyCode::Esc => {
                            t.answer(false, false)
                        }
                        KeyCode::Char('r') | KeyCode::Char('R')
                            if t.peer.as_ref().is_some_and(|p| p.trust == Trust::New) =>
                        {
                            t.remember = !t.remember
                        }
                        KeyCode::Char('b') | KeyCode::Char('B') if nearby => t.answer(false, true),
                        _ => {}
                    }
                } else if t.running() {
                    if matches!(k.code, KeyCode::Esc | KeyCode::Char('c')) {
                        t.cancel();
                    }
                } else if matches!(k.code, KeyCode::Esc | KeyCode::Enter | KeyCode::Char('q')) {
                    next = Some(Screen::Home { sel: 0 });
                }
            }
        }
        if let Some(s) = next {
            match s {
                Screen::Code { .. } => {
                    self.show_nearby();
                    self.qr_shown = self.settings.receive_qr;
                }
                _ => {
                    self.hide_nearby();
                    self.qr_shown = false;
                }
            }
            self.screen = s;
        }
    }

    fn browse_screen(&self) -> Screen {
        let start = std::env::current_dir()
            .or_else(|_| std::env::home_dir().ok_or(()))
            .unwrap_or_else(|_| PathBuf::from("."));
        Screen::Browse(Browser::new(start))
    }

    fn start_send(&mut self, req: SendRequest) -> Screen {
        // The code arrives with Event::Code once its room is reserved.
        let mut t = Transfer::new(true, String::new(), PathBuf::new());
        t.status = "Getting a code…".into();
        let opts = self.options();
        t.stop = opts.cancel.clone();
        let style = self.settings.code_style;
        let tx = self.tx.clone();
        t.task = Some(tokio::spawn(async move {
            let sink_tx = tx.clone();
            let sink = move |e: Event| {
                let _ = sink_tx.send(Msg::Core(e));
            };
            let r = rusp_core::send_with_new_code(&opts, style, req, &sink).await;
            let _ = tx.send(Msg::Finished(r.map(|()| Outcome::Sent)));
        }));
        Screen::Transfer(Box::new(t))
    }

    fn start_receive(&mut self, code: Code) -> Screen {
        let out_dir = self.settings.download_dir();
        let mut t = Transfer::new(false, code.to_string(), out_dir.clone());
        t.status = "Starting…".into();
        let opts = self.options();
        t.stop = opts.cancel.clone();
        let tx = self.tx.clone();
        t.task = Some(tokio::spawn(async move {
            let sink_tx = tx.clone();
            let sink = move |e: Event| {
                let _ = sink_tx.send(Msg::Core(e));
            };
            let decide = ask(tx.clone());
            let ropts = ReceiveOptions {
                out_dir,
                overwrite: false,
            };
            let r = rusp_core::receive(&opts, &code, &ropts, &sink, decide).await;
            let _ = tx.send(Msg::Finished(r.map(Outcome::Received)));
        }));
        Screen::Transfer(Box::new(t))
    }

    fn start_nearby_receive(&mut self, request: Request) -> Screen {
        let out_dir = self.settings.download_dir();
        let mut t = Transfer::new(false, String::new(), out_dir.clone());
        // Hidden, but kept: dropping the service would take down a direct
        // link the request came over.
        if let Some((service, forward)) = self.nearby.take() {
            forward.abort();
            // Hiding can't fail.
            let _ = service.set_visible(false);
            t.nearby = Some(service);
        }
        let peer = request.peer().clone();
        t.status = format!("{} wants to send you something…", peer.name);
        t.peer = Some(peer);
        let opts = self.options();
        t.stop = opts.cancel.clone();
        let tx = self.tx.clone();
        t.task = Some(tokio::spawn(async move {
            let sink_tx = tx.clone();
            let sink = move |e: Event| {
                let _ = sink_tx.send(Msg::Core(e));
            };
            let ropts = ReceiveOptions {
                out_dir,
                overwrite: false,
            };
            let r = request.receive(&ropts, &opts, &sink, ask(tx.clone())).await;
            let _ = tx.send(Msg::Finished(r.map(Outcome::Received)));
        }));
        Screen::Transfer(Box::new(t))
    }
}

/// Put an offer on screen and wait for the answer.
fn ask(
    tx: mpsc::UnboundedSender<Msg>,
) -> impl FnOnce(Incoming) -> std::pin::Pin<Box<dyn Future<Output = Decision> + Send>> {
    move |incoming| {
        Box::pin(async move {
            let (otx, orx) = oneshot::channel();
            let _ = tx.send(Msg::Offer(Box::new(incoming), otx));
            orx.await.unwrap_or_default()
        })
    }
}

/// What the Receive screen says while visible: how devices nearby see this
/// one, and on its own line, who can't find it over Bluetooth.
fn receive_note(name: &str, fingerprint: &str, bluetooth: Option<BluetoothNote>) -> String {
    let mut note = format!(
        "Devices nearby see this one as {name} ({fingerprint}) and can send to it without a code."
    );
    if let Some(bt) = bluetooth {
        note.push('\n');
        note.push_str(&bt.to_string());
    }
    note
}

pub(crate) fn plural(n: usize, word: &str) -> String {
    if n == 1 {
        format!("1 {word}")
    } else {
        format!("{n} {word}s")
    }
}

#[cfg(test)]
mod snapshots {
    //! Render each screen into an off-screen buffer; run with `--nocapture` to look at them.
    use super::*;
    use ratatui::{Terminal, backend::TestBackend};
    use rusp_core::{FileMeta, Via};

    fn render(app: &mut App) -> String {
        let mut term = Terminal::new(TestBackend::new(100, 28)).unwrap();
        term.draw(|f| ui::draw(f, app)).unwrap();
        let buf = term.backend().buffer().clone();
        let mut out = String::new();
        for y in 0..buf.area.height {
            for x in 0..buf.area.width {
                out.push_str(buf[(x, y)].symbol());
            }
            out.push('\n');
        }
        out
    }

    #[test]
    fn the_receive_note_says_who_cant_find_this_device_over_bluetooth() {
        let plain = receive_note("Desk", "K7QF", None);
        assert_eq!(
            plain,
            "Devices nearby see this one as Desk (K7QF) and can send to it without a code."
        );
        let note = receive_note(
            "Desk",
            "K7QF",
            Some(BluetoothNote::Unseen("Bluetooth advertising failed".into())),
        );
        assert_eq!(
            note,
            format!(
                "{plain}\nDevices that share no network with this one can't find it over Bluetooth: Bluetooth advertising failed."
            )
        );
    }

    fn app() -> App {
        let (tx, _rx) = mpsc::unbounded_channel();
        let settings = Settings {
            relay: Some("relay.example.com:9009".into()),
            ..Settings::default()
        };
        App::new(settings, None, Overrides::default(), tx)
    }

    #[test]
    fn cancelling_lets_the_transfer_end_by_itself() {
        let mut a = app();
        let t = Transfer::new(true, String::new(), PathBuf::new());
        let stop = t.stop.clone();
        a.screen = Screen::Transfer(Box::new(t));
        a.on_key(KeyEvent::new(KeyCode::Esc, KeyModifiers::NONE));
        assert!(stop.is_cancelled());
        let Screen::Transfer(t) = &a.screen else {
            panic!("left the transfer screen")
        };
        assert!(t.running() && t.status == "Cancelling…");
        a.handle(Msg::Finished(Err(rusp_core::Error::Cancelled)));
        let shown = render(&mut a);
        assert!(shown.contains("■ Cancelled"), "{shown}");
    }

    #[test]
    fn the_other_side_cancelling_is_a_stop_not_a_failure() {
        let mut a = app();
        a.screen = Screen::Transfer(Box::new(Transfer::new(
            false,
            "482-913".into(),
            PathBuf::from("/home/me/Downloads"),
        )));
        a.handle(Msg::Finished(Err(rusp_core::Error::PeerCancelled(
            String::new(),
        ))));
        let shown = render(&mut a);
        assert!(shown.contains("■ The sender cancelled"), "{shown}");
        assert!(!shown.contains('✗'), "{shown}");

        let mut t = Transfer::new(true, String::new(), PathBuf::new());
        t.peer = Some(PeerView {
            name: "Bob's Phone".into(),
            platform: Platform::Android,
            trust: Trust::Remembered,
            check: None,
            knows_you: true,
            calls_itself: None,
        });
        a.screen = Screen::Transfer(Box::new(t));
        let reset = std::io::Error::from(std::io::ErrorKind::ConnectionReset);
        a.handle(Msg::Finished(Err(rusp_core::Error::ConnectionLost(reset))));
        let shown = render(&mut a);
        assert!(
            shown.contains("✗ The connection to Bob's Phone was lost"),
            "{shown}"
        );
    }

    #[test]
    fn screens_render() {
        let mut a = app();
        let home = render(&mut a);
        assert!(home.contains("Send files"));

        a.screen = Screen::Browse(Browser::new(PathBuf::from(env!("CARGO_MANIFEST_DIR"))));
        if let Screen::Browse(b) = &mut a.screen {
            b.toggle();
        }
        let browse = render(&mut a);
        assert!(browse.contains("Selected"));

        a.screen = Screen::Code {
            field: TextField::new("1234-orbit"),
            error: Some("invalid code".into()),
        };
        let code = render(&mut a);

        a.screen = Screen::Settings(SettingsForm::new(&a.settings));
        let settings = render(&mut a);
        assert!(settings.contains("relay.example.com"));

        let mut t = Transfer::new(true, String::new(), PathBuf::new());
        t.on_event(Event::Code {
            code: "4821-orbit-velvet-candle".into(),
            display: "4821-orbit-velvet-candle".into(),
            changed: false,
        });
        t.on_event(Event::Connected {
            via: Via::Lan("192.168.1.20:51234".into()),
        });
        t.on_event(Event::Started {
            files: 3,
            total: 300 << 20,
        });
        t.on_event(Event::FileStarted {
            index: 1,
            path: "photos/beach.jpg".into(),
            size: 100 << 20,
            offset: 0,
        });
        t.on_event(Event::Progress {
            index: 1,
            file_done: 40 << 20,
            file_size: 100 << 20,
            done: 140 << 20,
            total: 300 << 20,
        });
        t.files_done = 1;
        a.screen = Screen::Transfer(Box::new(t));
        let sending = render(&mut a);
        assert!(sending.contains("4821-orbit-velvet-candle"));

        let mut t = Transfer::new(
            false,
            "4821-orbit-velvet-candle".into(),
            PathBuf::from("/home/me/Downloads"),
        );
        t.offer = Some(Offer {
            version: 1,
            files: vec![
                FileMeta {
                    path: "report.pdf".into(),
                    size: 1_234_567,
                },
                FileMeta {
                    path: "photos/beach.jpg".into(),
                    size: 4_500_000,
                },
            ],
            dirs: vec![],
            text: Some("Here are the files from yesterday".into()),
            ..Offer::default()
        });
        t.decision = Some(oneshot::channel().0);
        a.screen = Screen::Transfer(Box::new(t));
        let offer = render(&mut a);
        assert!(offer.contains("accept"));

        let mut t = Transfer::new(true, String::new(), PathBuf::new());
        t.on_event(Event::Code {
            code: "482-913".into(),
            display: "482 913".into(),
            changed: false,
        });
        a.screen = Screen::Transfer(Box::new(t));
        let digits = render(&mut a);
        assert!(digits.contains("rusp 482913"));

        for s in [home, browse, code, settings, sending, offer, digits] {
            println!("{s}");
        }
    }

    #[test]
    fn a_changed_code_replaces_the_shown_one() {
        let mut t = Transfer::new(true, String::new(), PathBuf::new());
        for (code, changed) in [("482-913", false), ("170-266", true)] {
            t.on_event(Event::Code {
                code: code.into(),
                display: code.replace('-', " "),
                changed,
            });
        }
        assert_eq!(t.code, "170-266");
        assert_eq!(t.log.len(), 1);
        assert!(t.log[0].1.starts_with("Code changed"));
    }

    #[test]
    fn codes_row_steps_through_the_styles() {
        let mut form = SettingsForm::new(&Settings::default());
        assert_eq!(form.codes, CodeStyle::Digits);
        form.step_codes(false);
        assert_eq!(form.codes, CodeStyle::Words(8));
        form.step_codes(true);
        form.step_codes(true);
        assert_eq!(form.codes, CodeStyle::Words(2));
        assert_eq!(form.to_settings().code_style, CodeStyle::Words(2));
    }

    #[test]
    fn nearby_row_steps_and_saves() {
        let mut form = SettingsForm::new(&Settings::default());
        assert_eq!(form.nearby, NearbyMode::Everyone);
        form.step_nearby(false);
        assert_eq!(form.nearby, NearbyMode::Off);
        form.step_nearby(true);
        form.step_nearby(true);
        assert_eq!(form.nearby, NearbyMode::Known);
        form.name = TextField::new("  Den PC ");
        let s = form.to_settings();
        assert_eq!(s.nearby, NearbyMode::Known);
        assert_eq!(s.device_name.as_deref(), Some("Den PC"));
        form.name = TextField::new("");
        assert_eq!(form.to_settings().device_name, None);
    }

    #[test]
    fn a_nearby_offer_shows_the_device_and_check_number() {
        let mut a = app();
        let mut t = Transfer::new(false, String::new(), PathBuf::from("/home/me/Downloads"));
        t.on_event(Event::Peer(PeerView {
            name: "TringyTrongy's Phone".into(),
            platform: Platform::Android,
            trust: Trust::New,
            check: Some("418 207".into()),
            knows_you: true,
            calls_itself: None,
        }));
        t.offer = Some(Offer {
            files: vec![FileMeta {
                path: "photo.jpg".into(),
                size: 2_000_000,
            }],
            ..Offer::default()
        });
        let (tx, mut rx) = oneshot::channel();
        t.decision = Some(tx);
        a.screen = Screen::Transfer(Box::new(t));
        let shown = render(&mut a);
        assert!(shown.contains("TringyTrongy's Phone"), "{shown}");
        assert!(shown.contains("418 207"), "{shown}");
        println!("{shown}");

        // r ticks Remember, which goes with the answer.
        let key = |c| KeyEvent::new(KeyCode::Char(c), KeyModifiers::NONE);
        a.on_key(key('r'));
        a.on_key(key('y'));
        let d = rx.try_recv().unwrap();
        assert!(d.accept && d.remember && !d.block);
    }

    #[test]
    fn a_remembered_device_that_doesnt_know_this_one_gets_the_number_too() {
        let mut a = app();
        let mut t = Transfer::new(false, String::new(), PathBuf::from("/home/me/Downloads"));
        t.on_event(Event::Peer(PeerView {
            name: "Den PC".into(),
            platform: Platform::Windows,
            trust: Trust::Remembered,
            check: Some("418 207".into()),
            knows_you: false,
            calls_itself: None,
        }));
        t.offer = Some(Offer::default());
        let (tx, mut rx) = oneshot::channel();
        t.decision = Some(tx);
        a.screen = Screen::Transfer(Box::new(t));
        let shown = render(&mut a);
        assert!(shown.contains("Den PC (remembered)"), "{shown}");
        assert!(
            shown.contains("Den PC doesn't know this device yet."),
            "{shown}"
        );
        assert!(shown.contains("418 207"), "{shown}");
        // It is remembered here already: nothing to tick.
        assert!(!shown.contains("remember Den PC"), "{shown}");
        let key = |c| KeyEvent::new(KeyCode::Char(c), KeyModifiers::NONE);
        a.on_key(key('r'));
        a.on_key(key('y'));
        let d = rx.try_recv().unwrap();
        assert!(d.accept && !d.remember);
    }

    #[test]
    fn an_offer_nobody_answered_leaves_the_screen_when_declined() {
        let mut a = app();
        let mut t = Transfer::new(false, String::new(), PathBuf::from("/home/me/Downloads"));
        t.offer = Some(Offer::default());
        let (tx, _rx) = oneshot::channel();
        t.decision = Some(tx);
        a.screen = Screen::Transfer(Box::new(t));
        a.handle(Msg::Finished(Err(rusp_core::Error::Declined(
            "nobody answered in time".into(),
        ))));
        let shown = render(&mut a);
        assert!(!shown.contains("y accept"), "{shown}");
        assert!(shown.contains("Enter back to menu"), "{shown}");
        let Screen::Transfer(t) = &a.screen else {
            panic!("still on the transfer screen")
        };
        assert!(t.offer.is_none() && t.decision.is_none());
        // The next key is the finished screen's, not a late answer.
        a.on_key(KeyEvent::new(KeyCode::Enter, KeyModifiers::NONE));
        assert!(matches!(a.screen, Screen::Home { .. }));
    }

    #[test]
    fn the_route_shows_and_leaving_the_wifi_is_asked_first() {
        let mut a = app();
        let mut t = Transfer::new(false, "482-913".into(), PathBuf::from("/home/me/Downloads"));
        t.on_event(Event::Connected {
            via: Via::Lan("192.168.1.20:51234".into()),
        });
        t.on_event(Event::Started {
            files: 1,
            total: 900 << 20,
        });
        t.on_event(Event::FileStarted {
            index: 0,
            path: "film.mkv".into(),
            size: 900 << 20,
            offset: 0,
        });
        let (reply, mut answer) = Reply::pair();
        t.on_event(Event::Direct {
            stage: DirectStage::Asking,
            detail: String::new(),
            reason: None,
        });
        assert_eq!(t.route.label().as_deref(), Some("Setting up direct link…"));
        t.on_event(Event::DirectConsent {
            peer_name: "TringyTrongy's Phone".into(),
            minutes: 1,
            wait_secs: 30,
            reply,
        });
        a.screen = Screen::Transfer(Box::new(t));
        let shown = render(&mut a);
        assert!(shown.contains("Speed up this transfer?"), "{shown}");
        assert!(shown.contains("TringyTrongy's Phone"), "{shown}");
        println!("{shown}");

        a.on_key(KeyEvent::new(KeyCode::Char('y'), KeyModifiers::NONE));
        assert_eq!(answer.try_recv(), Ok(true));
        let Screen::Transfer(t) = &mut a.screen else {
            panic!("left the transfer screen")
        };
        assert!(t.asking().is_none());
        t.on_event(Event::LinkChanged {
            via: Via::Direct {
                band: "5 GHz".into(),
                addr: "192.168.137.1".into(),
            },
        });
        t.on_event(Event::Direct {
            stage: DirectStage::Switched,
            detail: "Switched to the direct link (5 GHz, 192.168.137.1)".into(),
            reason: None,
        });
        let shown = render(&mut a);
        assert!(shown.contains("Direct link · 5 GHz"), "{shown}");
        println!("{shown}");
    }

    #[test]
    fn direct_row_toggles_and_saves() {
        let mut form = SettingsForm::new(&Settings::default());
        assert!(form.direct, "on unless turned off");
        let mut a = app();
        form.sel = SettingsForm::DIRECT_ROW;
        a.screen = Screen::Settings(form);
        a.on_key(KeyEvent::new(KeyCode::Enter, KeyModifiers::NONE));
        let Screen::Settings(form) = &a.screen else {
            panic!("left the settings")
        };
        assert!(!form.to_settings().direct);
        let shown = render(&mut a);
        assert!(shown.contains("Direct connection"), "{shown}");
    }

    #[test]
    fn receive_qr_row_toggles_and_saves() {
        let mut form = SettingsForm::new(&Settings::default());
        assert!(!form.receive_qr, "off unless turned on");
        let mut a = app();
        form.sel = SettingsForm::RECEIVE_QR_ROW;
        a.screen = Screen::Settings(form);
        a.on_key(KeyEvent::new(KeyCode::Char(' '), KeyModifiers::NONE));
        let Screen::Settings(form) = &a.screen else {
            panic!("left the settings")
        };
        assert!(form.to_settings().receive_qr);
        let shown = render(&mut a);
        assert!(shown.contains("Receive QR"), "{shown}");
    }

    fn render_at(app: &mut App, width: u16, height: u16) -> String {
        let mut term = Terminal::new(TestBackend::new(width, height)).unwrap();
        term.draw(|f| ui::draw(f, app)).unwrap();
        let buf = term.backend().buffer().clone();
        (0..buf.area.height)
            .map(|y| {
                let row: String = (0..buf.area.width).map(|x| buf[(x, y)].symbol()).collect();
                row + "\n"
            })
            .collect()
    }

    /// The Receive screen, visible to devices nearby as a service kept in `dir`.
    fn receiving(dir: &std::path::Path, mode: NearbyMode) -> App {
        let mut a = app();
        a.settings.nearby = mode;
        let mut cfg = NearbyConfig::new(dir, "Den PC", Platform::Cli);
        cfg.mode = mode;
        cfg.presence_port = 0;
        let (service, _) = NearbyService::start(cfg, Arc::new(SimpleSlot::default())).unwrap();
        service.set_visible(true).unwrap();
        a.nearby = Some((service, tokio::spawn(async {})));
        a.screen = Screen::Code {
            field: TextField::default(),
            error: None,
        };
        a
    }

    #[tokio::test]
    async fn the_receive_screen_shows_the_qr_code_when_asked() {
        let dir = tempfile::tempdir().unwrap();
        let mut a = receiving(dir.path(), NearbyMode::Everyone);
        let plain = render(&mut a);
        assert!(!plain.contains('▀'), "{plain}");
        assert!(plain.contains("Ctrl+R QR code"), "{plain}");

        let ctrl_r = KeyEvent::new(KeyCode::Char('r'), KeyModifiers::CONTROL);
        a.on_key(ctrl_r);
        assert!(a.qr_shown);
        let shown = render_at(&mut a, 100, 40);
        assert!(shown.contains('▀') || shown.contains('▄'), "{shown}");
        assert!(shown.contains("Scan to send"), "{shown}");
        assert!(
            shown.contains("to send here."),
            "the whole note shows: {shown}"
        );
        println!("{shown}");

        let narrow = render_at(&mut a, 60, 20);
        assert!(
            narrow.contains("Make the window bigger to show the QR code."),
            "{narrow}"
        );
        a.on_key(ctrl_r);
        assert!(!render_at(&mut a, 100, 40).contains('▀'));
    }

    #[tokio::test]
    async fn the_qr_code_needs_everyone_to_be_able_to_send() {
        let dir = tempfile::tempdir().unwrap();
        let mut a = receiving(dir.path(), NearbyMode::Known);
        a.qr_shown = true;
        let shown = render_at(&mut a, 100, 40);
        assert!(
            shown.contains("A QR code needs Nearby: everyone in Settings."),
            "{shown}"
        );
    }

    #[test]
    fn without_the_nearby_service_the_qr_code_says_so_rather_than_the_setting() {
        let mut a = app();
        a.settings.nearby = NearbyMode::Everyone;
        a.qr_shown = true;
        a.screen = Screen::Code {
            field: TextField::default(),
            error: None,
        };
        let shown = render_at(&mut a, 100, 40);
        assert!(!shown.contains("everyone in Settings"), "{shown}");
        assert!(shown.contains("can't see this one"), "{shown}");
    }

    #[test]
    fn the_qr_code_shows_on_receive_when_the_setting_says() {
        let mut a = app();
        a.settings.receive_qr = true;
        a.settings.nearby = NearbyMode::Off;
        a.on_key(KeyEvent::new(KeyCode::Char('r'), KeyModifiers::NONE));
        assert!(matches!(a.screen, Screen::Code { .. }));
        assert!(a.qr_shown);
        a.on_key(KeyEvent::new(KeyCode::Esc, KeyModifiers::NONE));
        assert!(!a.qr_shown);
    }

    #[test]
    fn cancelled_offer_clears_the_prompt() {
        let mut t = Transfer::new(false, "482-913".into(), PathBuf::new());
        t.offer = Some(Offer::default());
        t.decision = Some(oneshot::channel().0);
        t.on_event(Event::Cancelled);
        assert!(t.offer.is_none() && t.decision.is_none());
        assert_eq!(t.status, "The sender cancelled");
    }
}
