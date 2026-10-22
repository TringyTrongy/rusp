//! Terminal UI for rusp, built on ratatui + crossterm (Windows, Linux, macOS).

mod browser;
mod input;
pub mod qr;
mod ui;

use std::collections::VecDeque;
use std::path::PathBuf;
use std::time::{Duration, Instant};

use ratatui::DefaultTerminal;
use ratatui::crossterm::event::{
    self, DisableBracketedPaste, EnableBracketedPaste, Event as TermEvent, KeyCode, KeyEvent,
    KeyEventKind, KeyModifiers,
};
use ratatui::crossterm::execute;
use rusp_core::{
    Code, CodeStyle, Event, Incoming, Offer, Overrides, ReceiveOptions, ReceiveSummary,
    SendRequest, Settings,
};
use tokio::sync::{mpsc, oneshot};
use tokio::task::JoinHandle;

use browser::Browser;
use input::TextField;

pub use rusp_core;

/// Start the TUI. Blocks until the user quits.
pub async fn run(
    settings: Settings,
    settings_path: Option<PathBuf>,
    overrides: Overrides,
) -> anyhow::Result<()> {
    let (tx, rx) = mpsc::unbounded_channel();
    spawn_input_thread(tx.clone());

    let mut terminal = ratatui::init();
    let _ = execute!(std::io::stdout(), EnableBracketedPaste);
    let mut app = App::new(settings, settings_path, overrides, tx);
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
    Offer(Offer, oneshot::Sender<bool>),
    Finished(Result<Outcome, String>),
}

pub(crate) enum Outcome {
    Sent,
    Received(ReceiveSummary),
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

impl SettingsForm {
    pub const ROWS: usize = 5;
    pub const LAN_ROW: usize = 2;
    pub const CODES_ROW: usize = 4;

    fn new(s: &Settings) -> Self {
        Self {
            relay: TextField::new(s.relay.clone().unwrap_or_default()),
            password: TextField::new(s.relay_password.clone().unwrap_or_default()),
            lan: s.lan,
            download: TextField::new(s.download_dir().display().to_string()),
            codes: s.code_style,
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

    fn field_mut(&mut self) -> Option<&mut TextField> {
        match self.sel {
            0 => Some(&mut self.relay),
            1 => Some(&mut self.password),
            3 => Some(&mut self.download),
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
        }
    }
}

pub(crate) struct Transfer {
    pub sending: bool,
    pub code: String,
    pub status: String,
    pub offer: Option<Offer>,
    pub decision: Option<oneshot::Sender<bool>>,
    pub files: usize,
    pub total: u64,
    pub done: u64,
    pub current: Option<(String, u64, u64)>,
    pub files_done: usize,
    pub log: Vec<(bool, String)>,
    pub outcome: Option<Result<String, String>>,
    pub received_text: Option<String>,
    pub out_dir: PathBuf,
    pub started: Option<Instant>,
    pub elapsed: Option<Duration>,
    samples: VecDeque<(Instant, u64)>,
    task: Option<JoinHandle<()>>,
}

impl Transfer {
    fn new(sending: bool, code: String, out_dir: PathBuf) -> Self {
        Transfer {
            sending,
            code,
            status: String::new(),
            offer: None,
            decision: None,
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
            samples: VecDeque::new(),
            task: None,
        }
    }

    pub fn running(&self) -> bool {
        self.outcome.is_none()
    }

    /// Bytes per second over the last few seconds.
    pub fn speed(&self) -> Option<f64> {
        let (t0, b0) = self.samples.front()?;
        let (t1, b1) = self.samples.back()?;
        let dt = t1.duration_since(*t0).as_secs_f64();
        (dt > 0.3).then(|| (b1 - b0) as f64 / dt)
    }

    fn on_event(&mut self, ev: Event) {
        match ev {
            Event::Code { code, changed, .. } => {
                self.code = code;
                if changed {
                    self.log
                        .push((true, "Code changed (the previous one was in use)".into()));
                }
            }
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
                self.status = "The sender cancelled".into();
                self.log
                    .push((true, "The sender cancelled before you answered".into()));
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
            Event::Peer(_) | Event::Direct { .. } | Event::LinkChanged { .. } => {}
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
            quit: false,
        }
    }

    pub fn options(&self) -> rusp_core::Options {
        self.settings.options_with(&self.overrides)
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
                _ = ticker.tick() => self.tick = self.tick.wrapping_add(1),
            }
            // Drain whatever else is queued before redrawing.
            while let Ok(msg) = rx.try_recv() {
                self.handle(msg);
            }
        }
        if let Screen::Transfer(t) = &mut self.screen
            && let Some(task) = t.task.take()
        {
            task.abort();
        }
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
            Msg::Offer(offer, decision) => {
                if let Screen::Transfer(t) = &mut self.screen {
                    t.status = "Incoming transfer: accept it?".into();
                    t.offer = Some(offer);
                    t.decision = Some(decision);
                }
            }
            Msg::Finished(result) => {
                if let Screen::Transfer(t) = &mut self.screen {
                    t.task = None;
                    t.elapsed = t.started.map(|s| s.elapsed());
                    t.outcome = Some(match result {
                        Ok(Outcome::Sent) => Ok(format!(
                            "Sent {} ({})",
                            plural(t.files, "file"),
                            rusp_core::format_bytes(t.total)
                        )),
                        Ok(Outcome::Received(s)) => {
                            t.received_text = s.text;
                            if s.files.is_empty() {
                                Ok("Received a text message".into())
                            } else {
                                Ok(format!(
                                    "Received {} ({}) into {}",
                                    plural(s.files.len(), "file"),
                                    rusp_core::format_bytes(s.bytes),
                                    t.out_dir.display()
                                ))
                            }
                        }
                        Err(e) => Err(e),
                    });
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
                    Ok(code) => next = Some(self.start_receive(code)),
                    Err(e) => *error = Some(e.to_string()),
                },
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
                        KeyCode::Enter | KeyCode::Char(' ') | KeyCode::Right
                            if form.sel == SettingsForm::CODES_ROW =>
                        {
                            form.step_codes(true)
                        }
                        KeyCode::Left if form.sel == SettingsForm::CODES_ROW => {
                            form.step_codes(false)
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
                if let Some(decision) = t.decision.take() {
                    match k.code {
                        KeyCode::Char('y') | KeyCode::Char('Y') | KeyCode::Enter => {
                            let _ = decision.send(true);
                            t.status = "Accepted".into();
                        }
                        KeyCode::Char('n') | KeyCode::Char('N') | KeyCode::Esc => {
                            let _ = decision.send(false);
                        }
                        _ => t.decision = Some(decision),
                    }
                } else if t.running() {
                    if matches!(k.code, KeyCode::Esc | KeyCode::Char('c')) {
                        if let Some(task) = t.task.take() {
                            task.abort();
                        }
                        t.elapsed = t.started.map(|s| s.elapsed());
                        t.outcome = Some(Err("Cancelled".into()));
                    }
                } else if matches!(k.code, KeyCode::Esc | KeyCode::Enter | KeyCode::Char('q')) {
                    next = Some(Screen::Home { sel: 0 });
                }
            }
        }
        if let Some(s) = next {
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
        let style = self.settings.code_style;
        let tx = self.tx.clone();
        t.task = Some(tokio::spawn(async move {
            let sink_tx = tx.clone();
            let sink = move |e: Event| {
                let _ = sink_tx.send(Msg::Core(e));
            };
            let r = rusp_core::send_with_new_code(&opts, style, req, &sink).await;
            let _ = tx.send(Msg::Finished(
                r.map(|_| Outcome::Sent).map_err(|e| e.to_string()),
            ));
        }));
        Screen::Transfer(Box::new(t))
    }

    fn start_receive(&mut self, code: Code) -> Screen {
        let out_dir = self.settings.download_dir();
        let mut t = Transfer::new(false, code.to_string(), out_dir.clone());
        t.status = "Starting…".into();
        let opts = self.options();
        let tx = self.tx.clone();
        t.task = Some(tokio::spawn(async move {
            let sink_tx = tx.clone();
            let sink = move |e: Event| {
                let _ = sink_tx.send(Msg::Core(e));
            };
            let offer_tx = tx.clone();
            let decide = move |incoming: Incoming| async move {
                let (otx, orx) = oneshot::channel();
                let _ = offer_tx.send(Msg::Offer(incoming.offer, otx));
                orx.await.unwrap_or(false)
            };
            let ropts = ReceiveOptions {
                out_dir,
                overwrite: false,
            };
            let r = rusp_core::receive(&opts, &code, &ropts, &sink, decide).await;
            let _ = tx.send(Msg::Finished(
                r.map(Outcome::Received).map_err(|e| e.to_string()),
            ));
        }));
        Screen::Transfer(Box::new(t))
    }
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

    fn app() -> App {
        let (tx, _rx) = mpsc::unbounded_channel();
        let settings = Settings {
            relay: Some("relay.example.com:9009".into()),
            ..Settings::default()
        };
        App::new(settings, None, Overrides::default(), tx)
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
    fn cancelled_offer_clears_the_prompt() {
        let mut t = Transfer::new(false, "482-913".into(), PathBuf::new());
        t.offer = Some(Offer::default());
        t.decision = Some(oneshot::channel().0);
        t.on_event(Event::Cancelled);
        assert!(t.offer.is_none() && t.decision.is_none());
        assert_eq!(t.status, "The sender cancelled");
    }
}
