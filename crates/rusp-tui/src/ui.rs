use std::time::Duration;

use ratatui::prelude::*;
use ratatui::widgets::{Block, BorderType, Clear, LineGauge, List, ListItem, Paragraph, Wrap};
use rusp_core::{Code, NearbyMode, PeerView, RouteKind, Trust, format_bytes};

use crate::input::TextField;
use crate::{App, Consent, Ended, HOME_ITEMS, Screen, SettingsForm, Transfer, plural};

// The departure-board palette shared with the app: board blue, flap charcoal,
// platform yellow for whatever is live.
const BOARD: Color = Color::Rgb(20, 32, 74);
const FLAP: Color = Color::Rgb(34, 37, 46);
const GLYPH: Color = Color::Rgb(243, 244, 246);
const ACCENT: Color = Color::Rgb(245, 197, 24);
const MUTED: Color = Color::DarkGray;
const OK: Color = Color::Rgb(76, 197, 132);
const BAD: Color = Color::Rgb(242, 107, 96);
const WARN: Color = Color::Rgb(232, 181, 75);
const SPINNER: [&str; 10] = ["⠋", "⠙", "⠹", "⠸", "⠼", "⠴", "⠦", "⠧", "⠇", "⠏"];
const LOGO: [&str; 3] = ["┬─┐┬ ┬┌─┐┌─┐", "├┬┘│ │└─┐├─┘", "┴└─└─┘└─┘┴  "];

pub fn draw(f: &mut Frame, app: &mut App) {
    let [header, body, footer] = Layout::vertical([
        Constraint::Length(1),
        Constraint::Min(0),
        Constraint::Length(1),
    ])
    .areas(f.area());
    draw_header(f, header, app);
    let note = app.nearby_note();
    // Shown, or asked for but not available.
    let qr = app
        .qr_shown
        .then(|| app.receive_qr().ok_or_else(|| app.why_no_qr()));
    let hints = match &mut app.screen {
        Screen::Home { sel } => {
            draw_home(f, body, *sel);
            "↑↓ move · Enter select · s send · r receive · q quit"
        }
        Screen::Browse(b) => {
            draw_browser(f, body, b);
            if b.goto.is_some() {
                "Enter go · Esc cancel"
            } else {
                "↑↓ move · → open · ← up · Space select · a all · . hidden · g go to · s send · Esc back"
            }
        }
        Screen::Text(field) => {
            draw_prompt(
                f,
                body,
                " Send text ",
                "Message to send:",
                field,
                None,
                None,
            );
            "Enter send · Esc back"
        }
        Screen::Code { field, error } => {
            draw_receive(f, body, field, error.as_deref(), note, qr);
            "Enter receive · Ctrl+R QR code · Esc back · Ctrl+U clear"
        }
        Screen::Settings(form) => {
            draw_settings(f, body, form);
            if form.editing {
                "Enter done · Esc done"
            } else if form.sel == SettingsForm::CODES_ROW || form.sel == SettingsForm::NEARBY_ROW {
                "↑↓ move · ←→ change · s save · Esc back"
            } else {
                "↑↓ move · Enter edit/toggle · s save · Esc back"
            }
        }
        Screen::Transfer(t) => {
            draw_transfer(f, body, t, app.tick);
            if t.asking().is_some() {
                "y speed up · n not now"
            } else if t.decision.is_some() && t.peer.is_some() {
                "y accept · n decline · r remember · b block"
            } else if t.decision.is_some() {
                "y accept · n decline"
            } else if t.running() {
                "Esc cancel"
            } else {
                "Enter back to menu"
            }
        }
    };
    let footer_line = match &app.flash {
        Some(msg) => Line::from(format!(" {msg}")).fg(WARN),
        None => Line::from(format!(" {hints}")).fg(MUTED),
    };
    f.render_widget(footer_line, footer);
}

fn draw_header(f: &mut Frame, area: Rect, app: &App) {
    let opts = app.options();
    let mut route = Vec::new();
    if opts.lan {
        route.push("LAN".to_string());
    }
    if let Some(r) = &opts.relay {
        route.push(format!("relay {r}"));
    }
    if opts.direct.is_some() {
        route.push("direct links".into());
    }
    let route = if route.is_empty() {
        "no route configured".into()
    } else {
        route.join(" + ")
    };
    let left = Line::from(vec![
        " rusp ".bold().fg(GLYPH).bg(BOARD),
        "  end-to-end encrypted file transfer".fg(MUTED),
    ]);
    f.render_widget(left, area);
    f.render_widget(
        Line::from(format!("{route} ")).fg(MUTED).right_aligned(),
        area,
    );
}

fn panel(title: &str) -> Block<'_> {
    Block::bordered()
        .border_type(BorderType::Rounded)
        .border_style(Style::new().fg(MUTED))
        .title(Line::from(title).bold().fg(ACCENT))
}

fn centered(area: Rect, width: u16, height: u16) -> Rect {
    let w = width.min(area.width);
    let h = height.min(area.height);
    Rect {
        x: area.x + (area.width - w) / 2,
        y: area.y + (area.height - h) / 2,
        width: w,
        height: h,
    }
}

fn fit(s: &str, width: usize) -> String {
    let n = s.chars().count();
    if n <= width {
        format!("{s:<width$}")
    } else if width > 1 {
        let mut t: String = s.chars().take(width - 1).collect();
        t.push('…');
        t
    } else {
        String::new()
    }
}

fn fmt_duration(d: Duration) -> String {
    let s = d.as_secs();
    match s {
        0..60 => format!("{s}s"),
        60..3600 => format!("{}m {}s", s / 60, s % 60),
        _ => format!("{}h {}m", s / 3600, s % 3600 / 60),
    }
}

fn draw_home(f: &mut Frame, area: Rect, sel: usize) {
    let box_area = centered(area, 44, 14);
    f.render_widget(panel(""), box_area);
    let inner = box_area.inner(Margin::new(2, 1));
    let [logo, tagline, _, menu] = Layout::vertical([
        Constraint::Length(3),
        Constraint::Length(1),
        Constraint::Length(1),
        Constraint::Min(0),
    ])
    .areas(inner);
    let logo_lines: Vec<Line> = LOGO
        .iter()
        .map(|l| Line::from(*l).bold().fg(ACCENT))
        .collect();
    f.render_widget(Paragraph::new(logo_lines).centered(), logo);
    f.render_widget(
        Line::from("send anything, anywhere").fg(MUTED).centered(),
        tagline,
    );

    let keys = ["s", "t", "r", "", "q"];
    let items: Vec<ListItem> = HOME_ITEMS
        .iter()
        .zip(keys)
        .enumerate()
        .map(|(i, (label, key))| {
            let selected = i == sel;
            let marker = if selected { "› " } else { "  " };
            let style = if selected {
                Style::new().bold().fg(ACCENT)
            } else {
                Style::new()
            };
            ListItem::new(Line::from(vec![
                Span::styled(format!("{marker}{label:<22}"), style),
                Span::styled(key.to_string(), Style::new().fg(MUTED)),
            ]))
        })
        .collect();
    f.render_widget(List::new(items), menu.inner(Margin::new(6, 0)));
}

fn draw_browser(f: &mut Frame, area: Rect, b: &mut crate::browser::Browser) {
    let [list_area, side] =
        Layout::horizontal([Constraint::Percentage(65), Constraint::Percentage(35)]).areas(area);

    let title = match &b.dir {
        Some(d) => format!(" {} ", d.display()),
        None => " Drives ".into(),
    };
    let block = panel(&title);
    let inner = block.inner(list_area);
    f.render_widget(block, list_area);

    let [list_rect, status_rect] = Layout::vertical([
        Constraint::Min(0),
        Constraint::Length(if b.goto.is_some() || b.error.is_some() {
            1
        } else {
            0
        }),
    ])
    .areas(inner);

    let width = list_rect.width as usize;
    let name_w = width.saturating_sub(4 + 11);
    let items: Vec<ListItem> = b
        .entries
        .iter()
        .map(|e| {
            let marked = b.marked.contains(&e.path);
            let mark = if marked {
                Span::styled("● ", Style::new().fg(OK))
            } else {
                Span::raw("  ")
            };
            let (name, size, style) = if e.is_dir {
                (
                    format!("{}/", e.name),
                    String::new(),
                    Style::new().fg(ACCENT),
                )
            } else {
                (e.name.clone(), format_bytes(e.size), Style::new())
            };
            ListItem::new(Line::from(vec![
                mark,
                Span::styled(fit(&name, name_w), style),
                Span::styled(format!(" {size:>10}"), Style::new().fg(MUTED)),
            ]))
        })
        .collect();
    let list = List::new(items).highlight_style(Style::new().bg(BOARD).fg(GLYPH).bold());
    f.render_stateful_widget(list, list_rect, &mut b.state);
    if b.entries.is_empty() && b.error.is_none() {
        f.render_widget(Line::from("  (empty)").fg(MUTED), list_rect);
    }

    if let Some(field) = &b.goto {
        let label = "Go to: ";
        let (text, cursor) = field.view(
            (status_rect.width as usize).saturating_sub(label.len()),
            false,
        );
        f.render_widget(Line::from(vec![label.fg(ACCENT), text.into()]), status_rect);
        f.set_cursor_position((status_rect.x + (label.len() + cursor) as u16, status_rect.y));
    } else if let Some(err) = &b.error {
        f.render_widget(Line::from(err.as_str()).fg(BAD), status_rect);
    }

    // Selection summary.
    let block = panel(" Selected ");
    let inner = block.inner(side);
    f.render_widget(block, side);
    let files: u64 = b
        .marked
        .iter()
        .filter_map(|p| std::fs::metadata(p).ok())
        .filter(|m| m.is_file())
        .map(|m| m.len())
        .sum();
    let dirs = b.marked.iter().filter(|p| p.is_dir()).count();
    let mut lines = Vec::new();
    if b.marked.is_empty() {
        lines.push(Line::from("Nothing selected.").fg(MUTED));
        lines.push(Line::from(""));
        lines.push(Line::from("Space marks files and folders."));
        lines.push(Line::from("s sends the marked items, or the"));
        lines.push(Line::from("highlighted one if none are marked."));
    } else {
        let mut summary = plural(b.marked.len() - dirs, "file");
        if dirs > 0 {
            summary.push_str(&format!(", {}", plural(dirs, "folder")));
        }
        lines.push(Line::from(summary).bold());
        lines.push(Line::from(format!("{} in files", format_bytes(files))).fg(MUTED));
        lines.push(Line::from(""));
        let w = inner.width as usize;
        for p in b
            .marked
            .iter()
            .take(inner.height.saturating_sub(3) as usize)
        {
            let name = p
                .file_name()
                .map(|n| n.to_string_lossy().into_owned())
                .unwrap_or_else(|| p.display().to_string());
            let name = if p.is_dir() { format!("{name}/") } else { name };
            lines.push(Line::from(fit(&format!("• {name}"), w)));
        }
    }
    f.render_widget(Paragraph::new(lines), inner);
}

fn draw_prompt(
    f: &mut Frame,
    area: Rect,
    title: &str,
    label: &str,
    field: &TextField,
    error: Option<&str>,
    note: Option<&str>,
) {
    // The note's lines, wrapped inside the border and margin.
    let note_h = note.map_or(0, |n| {
        wrapped_lines(n, usize::from(area.width.min(70)).saturating_sub(4))
    });
    let box_area = centered(area, 70, note_h.saturating_add(8));
    f.render_widget(Clear, box_area);
    let block = panel(title);
    let inner = block.inner(box_area).inner(Margin::new(1, 1));
    f.render_widget(block, box_area);
    let [l, input, _, err, note_area] = Layout::vertical([
        Constraint::Length(1),
        Constraint::Length(1),
        Constraint::Length(1),
        Constraint::Length(1),
        Constraint::Min(0),
    ])
    .areas(inner);
    f.render_widget(Line::from(label), l);
    let (text, cursor) = field.view(input.width.saturating_sub(2) as usize, false);
    f.render_widget(Line::from(vec!["› ".fg(ACCENT), text.bold()]), input);
    f.set_cursor_position((input.x + 2 + cursor as u16, input.y));
    if let Some(e) = error {
        f.render_widget(Line::from(e).fg(BAD), err);
    }
    if let Some(n) = note {
        f.render_widget(
            Paragraph::new(n).fg(MUTED).wrap(Wrap { trim: true }),
            note_area,
        );
    }
}

/// How many lines `text` takes when wrapped at spaces to `width`, as a
/// trimmed [`Wrap`] lays it out. A word longer than a line takes several.
fn wrapped_lines(text: &str, width: usize) -> u16 {
    let width = width.max(1);
    let lines: usize = text
        .lines()
        .map(|line| {
            let mut lines = 1;
            let mut used = 0;
            for word in line.split_whitespace() {
                let w = word.chars().count();
                if used > 0 && used + 1 + w > width {
                    lines += 1;
                    used = w;
                } else if used > 0 {
                    used += 1 + w;
                } else {
                    used = w;
                }
                while used > width {
                    lines += 1;
                    used -= width;
                }
            }
            lines
        })
        .sum();
    u16::try_from(lines).unwrap_or(u16::MAX)
}

/// The Receive screen: the code prompt, and the QR code that phones scan to
/// send here beside it (or above it) when it is shown and fits. `qr` is
/// `None` when not shown, and why not when asked for but unavailable.
fn draw_receive(
    f: &mut Frame,
    area: Rect,
    field: &TextField,
    error: Option<&str>,
    note: Option<String>,
    qr: Option<Result<String, &str>>,
) {
    let mut notes: Vec<String> = note.into_iter().collect();
    let mut rest = area;
    match qr {
        Some(Ok(text)) => {
            let rows = crate::qr::rows(&text);
            let size = qr_size(&rows);
            // The prompt still needs room for its label, or a few rows below.
            match place_qr(area, size, 36, 9) {
                Some((qr_area, prompt_area)) => {
                    let at = centered(qr_area, size.0, size.1 + 1);
                    draw_qr(f, at, rows);
                    if at.height > size.1 {
                        let caption = Rect {
                            y: at.y + size.1,
                            height: 1,
                            ..at
                        };
                        f.render_widget(Line::from("Scan to send").fg(MUTED).centered(), caption);
                    }
                    notes.push(
                        "Scan with Rusp on a phone (Send, then Scan to send) to send here.".into(),
                    );
                    rest = prompt_area;
                }
                None => notes.push("Make the window bigger to show the QR code.".into()),
            }
        }
        Some(Err(why)) => notes.push(why.into()),
        None => {}
    }
    let note = (!notes.is_empty()).then(|| notes.join("\n"));
    draw_prompt(
        f,
        rest,
        " Receive ",
        "Enter the code from the sender:",
        field,
        error,
        note.as_deref(),
    );
}

/// A QR code's width and height in cells.
fn qr_size(rows: &[String]) -> (u16, u16) {
    (
        rows.first().map_or(0, |r| r.chars().count()) as u16,
        rows.len() as u16,
    )
}

/// Where a QR code of `size` cells goes in `area`: beside the rest, which
/// needs `beside` columns, else above it, which needs `below` rows. The QR
/// code's area and the rest's, or `None` when it doesn't fit.
fn place_qr(area: Rect, (w, h): (u16, u16), beside: u16, below: u16) -> Option<(Rect, Rect)> {
    let [qr, rest] = if area.width >= w + 3 + beside && area.height >= h {
        Layout::horizontal([Constraint::Length(w + 3), Constraint::Min(0)]).areas(area)
    } else if area.width >= w && area.height >= h + 1 + below {
        Layout::vertical([Constraint::Length(h + 1), Constraint::Min(0)]).areas(area)
    } else {
        return None;
    };
    Some((qr, rest))
}

/// QR rows, dark on light whatever the terminal's colours.
fn draw_qr(f: &mut Frame, area: Rect, rows: Vec<String>) {
    let style = Style::new().fg(Color::Black).bg(Color::White);
    let lines: Vec<Line> = rows
        .into_iter()
        .map(|r| Line::from(Span::styled(r, style)))
        .collect();
    f.render_widget(Paragraph::new(lines), area);
}

fn draw_settings(f: &mut Frame, area: Rect, form: &SettingsForm) {
    let box_area = centered(area, 78, (SettingsForm::ROWS as u16 + 1) * 2 + 4);
    let block = panel(" Settings ");
    let inner = block.inner(box_area).inner(Margin::new(1, 1));
    f.render_widget(block, box_area);
    // Each row with its help below it, or alone in a short terminal.
    let tall = usize::from(inner.height) >= (SettingsForm::ROWS + 1) * 2;
    let row_h = if tall { 2 } else { 1 };
    let rows = Layout::vertical([Constraint::Length(row_h); SettingsForm::ROWS + 1]).split(inner);
    let label_w = 18usize;
    let value_w = (inner.width as usize).saturating_sub(label_w + 2);

    // (label, text field and whether to mask it, help)
    type Row<'a> = (&'a str, Option<(&'a TextField, bool)>, &'a str);
    let entries: [Row; SettingsForm::ROWS] = [
        (
            "Relay",
            Some((&form.relay, false)),
            "host:port; empty = local network only",
        ),
        (
            "Relay password",
            Some((&form.password, true)),
            "only if the relay requires one",
        ),
        ("LAN discovery", None, "try the local network first"),
        (
            "Download folder",
            Some((&form.download, false)),
            "where received files are saved",
        ),
        (
            "Codes",
            None,
            "what a send shows; words are longer and stronger",
        ),
        (
            "Device name",
            Some((&form.name, false)),
            "what devices nearby see; empty = the host name",
        ),
        ("Nearby", None, "who can send to this device without a code"),
        (
            "Direct connection",
            None,
            "a PC on 2.4 GHz Wi-Fi asks before leaving it, for 250 MB+",
        ),
        (
            "Receive QR",
            None,
            "phones scan it to send here; needs Nearby: everyone",
        ),
    ];
    for (i, (label, field, help)) in entries.iter().enumerate() {
        let selected = form.sel == i;
        let style = if selected {
            Style::new().bold().fg(ACCENT)
        } else {
            Style::new()
        };
        let marker = if selected { "› " } else { "  " };
        let row = rows[i];
        let (value, cursor) = match field {
            Some((f, mask)) => {
                let (v, c) = f.view(value_w, *mask);
                (
                    if v.is_empty() && !(selected && form.editing) {
                        "—".to_string()
                    } else {
                        v
                    },
                    Some(c),
                )
            }
            None if i == SettingsForm::LAN_ROW => {
                ((if form.lan { "on" } else { "off" }).to_string(), None)
            }
            None if i == SettingsForm::DIRECT_ROW => (
                (if form.direct {
                    "on (big transfers use a direct Wi-Fi link when faster)"
                } else {
                    "off (local network or relay only)"
                })
                .to_string(),
                None,
            ),
            None if i == SettingsForm::NEARBY_ROW => (
                match form.nearby {
                    NearbyMode::Everyone => "everyone (asks every time)",
                    NearbyMode::Known => "only devices I remembered",
                    NearbyMode::Off => "no one",
                }
                .to_string(),
                None,
            ),
            None if i == SettingsForm::RECEIVE_QR_ROW => (
                (if form.receive_qr {
                    "on (shown on Receive)"
                } else {
                    "off (Ctrl+R shows it on Receive)"
                })
                .to_string(),
                None,
            ),
            None => (form.codes.to_string(), None),
        };
        f.render_widget(
            Line::from(vec![
                Span::styled(format!("{marker}{:<w$}", label, w = label_w - 2), style),
                Span::raw(value),
            ]),
            row,
        );
        if tall {
            f.render_widget(
                Line::from(format!("{:w$}{help}", "", w = label_w)).fg(MUTED),
                Rect {
                    y: row.y + 1,
                    height: 1,
                    ..row
                },
            );
        }
        if selected
            && form.editing
            && let Some(c) = cursor
        {
            f.set_cursor_position((row.x + label_w as u16 + c as u16, row.y));
        }
    }
    if let Some(msg) = &form.message {
        f.render_widget(Line::from(msg.as_str()).fg(OK), rows[SettingsForm::ROWS]);
    }
}

/// The code as a row of split-flap cells: digits in yellow, words in white.
/// A six-digit code shows as two groups of three. Cells narrow when the
/// full-size row would not fit in `width` columns.
fn flap_line(code: &str, width: u16) -> Line<'static> {
    let numeric = code.chars().all(|c| c.is_ascii_digit() || c == '-');
    let digits: String = code.chars().filter(char::is_ascii_digit).collect();
    let words: Vec<&str> = if numeric && digits.len() == 6 {
        vec![&digits[..3], &digits[3..]]
    } else {
        code.split('-').collect()
    };
    let chars: usize = words.iter().map(|w| w.chars().count()).sum();
    let wide = chars * 4 + words.len().saturating_sub(1) * 2 <= width as usize;
    let mut spans = Vec::new();
    for (i, word) in words.iter().enumerate() {
        if i > 0 {
            spans.push(Span::raw(if wide { "  " } else { " " }));
        }
        for ch in word.chars() {
            // Nameplate digits, or every digit of a six-digit code, in yellow.
            let fg = if ch.is_ascii_digit() && (i == 0 || numeric) {
                ACCENT
            } else {
                GLYPH
            };
            let cell = if wide {
                format!(" {} ", ch.to_ascii_uppercase())
            } else {
                ch.to_ascii_uppercase().to_string()
            };
            spans.push(Span::styled(cell, Style::new().bold().fg(fg).bg(FLAP)));
            if wide {
                spans.push(Span::raw(" "));
            }
        }
    }
    Line::from(spans)
}

fn draw_transfer(f: &mut Frame, area: Rect, t: &Transfer, tick: usize) {
    let title = if t.sending {
        " Sending "
    } else {
        " Receiving "
    };
    let block = panel(title);
    let inner = block.inner(area).inner(Margin::new(2, 1));
    f.render_widget(block, area);

    let code_h = if t.sending { 4 } else { 2 };
    let [code_area, status_area, _, progress_area, _, rest] = Layout::vertical([
        Constraint::Length(code_h),
        Constraint::Length(1),
        Constraint::Length(1),
        Constraint::Length(3),
        Constraint::Length(1),
        Constraint::Min(0),
    ])
    .areas(inner);

    // Code, or the device on the other end
    let mut code_lines = match (&t.peer, t.code.is_empty()) {
        (Some(p), true) => vec![Line::from(vec![
            if t.sending { "To " } else { "From " }.fg(MUTED),
            p.name.clone().bold().fg(ACCENT),
        ])],
        _ => vec![flap_line(&t.code, code_area.width)],
    };
    if t.sending && !t.code.is_empty() {
        let typed = Code::parse(&t.code).map_or_else(|_| t.code.clone(), |c| c.compact().into());
        code_lines.push(Line::from(""));
        code_lines.push(Line::from(vec![
            "On the other device run ".fg(MUTED),
            format!("rusp {typed}").bold(),
            " or choose Receive and scan or type the code.".fg(MUTED),
        ]));
    }
    f.render_widget(Paragraph::new(code_lines), code_area);

    // Status
    let status = match &t.outcome {
        None => Line::from(vec![
            Span::styled(
                format!("{} ", SPINNER[tick % SPINNER.len()]),
                Style::new().fg(ACCENT),
            ),
            Span::raw(t.status.clone()),
        ]),
        Some(Ended::Done(msg)) => {
            let took = t
                .elapsed
                .map(|d| format!(" in {}", fmt_duration(d)))
                .unwrap_or_default();
            Line::from(vec!["✓ ".bold().fg(OK), format!("{msg}{took}").bold()])
        }
        Some(Ended::Stopped(msg)) => Line::from(vec!["■ ".fg(MUTED), msg.clone().bold()]),
        Some(Ended::Failed(e)) => Line::from(vec!["✗ ".bold().fg(BAD), e.clone().fg(BAD)]),
    };
    f.render_widget(
        Paragraph::new(status).wrap(Wrap { trim: true }),
        status_area,
    );

    // Progress
    if t.started.is_some() && t.total > 0 {
        let [total_row, file_row, stats_row] =
            Layout::vertical([Constraint::Length(1); 3]).areas(progress_area);
        let ratio = (t.done as f64 / t.total as f64).clamp(0.0, 1.0);
        f.render_widget(
            LineGauge::default()
                .filled_style(Style::new().fg(ACCENT))
                .unfilled_style(Style::new().fg(MUTED))
                .label(format!("Total {:>3.0}% ", ratio * 100.0))
                .ratio(ratio),
            total_row,
        );
        if let Some((name, done, size)) = &t.current {
            let r = if *size == 0 {
                1.0
            } else {
                (*done as f64 / *size as f64).clamp(0.0, 1.0)
            };
            f.render_widget(
                LineGauge::default()
                    .filled_style(Style::new().fg(OK))
                    .unfilled_style(Style::new().fg(MUTED))
                    .label(format!("File  {:>3.0}% ", r * 100.0))
                    .ratio(r),
                file_row,
            );
            let _ = name;
        }
        let mut stats = format!(
            " · {} / {} · {} of {}",
            format_bytes(t.done),
            format_bytes(t.total),
            t.files_done,
            plural(t.files, "file")
        );
        if t.running() {
            if let Some(speed) = t.speed().filter(|s| *s > 0.0) {
                let eta = Duration::from_secs_f64(t.total.saturating_sub(t.done) as f64 / speed);
                stats.push_str(&format!(" · {} left", fmt_duration(eta)));
            }
            if let Some((name, _, _)) = &t.current {
                stats.push_str(&format!(" · {name}"));
            }
        }
        // The route leads, with its live rate: platform yellow on the direct link.
        let route = match t.route.label() {
            Some(route) => route,
            None => {
                stats.drain(.." · ".len());
                String::new()
            }
        };
        let route_style = match t.route.kind() {
            Some(RouteKind::Direct) => Style::new().bold().fg(ACCENT),
            Some(RouteKind::SettingUp) => Style::new().fg(ACCENT),
            Some(RouteKind::Back) => Style::new().fg(WARN),
            _ => Style::new(),
        };
        let width = stats_row.width as usize;
        let route_w = route.chars().count().min(width);
        f.render_widget(
            Line::from(vec![
                Span::styled(fit(&route, route_w), route_style),
                Span::styled(fit(&stats, width - route_w), Style::new().fg(MUTED)),
            ]),
            stats_row,
        );
    }

    // While the sender waits, the code as a QR code for the app's scanner,
    // beside the log (or above it in a narrow terminal), when it fits.
    let mut rest = rest;
    if t.sending && !t.code.is_empty() && t.started.is_none() && t.outcome.is_none() {
        let invite = t.invite.as_ref().map(|i| i.expose());
        let qr = crate::qr::rows(&rusp_core::direct::qr_text(&t.code, invite));
        if let Some((qr_area, log_area)) = place_qr(rest, qr_size(&qr), 24, 1) {
            draw_qr(f, qr_area, qr);
            rest = log_area;
        }
    }

    // Received text, then log
    let mut lines: Vec<Line> = Vec::new();
    if let Some(text) = &t.received_text {
        lines.push(Line::from("Message").bold().fg(ACCENT));
        lines.extend(text.lines().map(|l| Line::from(l.to_string())));
        lines.push(Line::from(""));
    }
    for (warn, msg) in t.log.iter().rev().take(rest.height as usize).rev() {
        let color = if *warn { WARN } else { MUTED };
        lines.push(Line::from(msg.clone()).fg(color));
    }
    f.render_widget(Paragraph::new(lines).wrap(Wrap { trim: false }), rest);

    if let (Some(offer), true) = (&t.offer, t.decision.is_some()) {
        draw_offer(f, area, offer, t.peer.as_ref(), t.remember);
    }
    if let Some(c) = t.asking() {
        draw_consent(f, area, c);
    }
}

/// "Speed up this transfer?": this device would leave its Wi-Fi network for
/// the other device's.
fn draw_consent(f: &mut Frame, area: Rect, c: &Consent) {
    let width = 64.min(area.width);
    let minutes = if c.minutes == 1 {
        "a minute".to_string()
    } else {
        format!("{} minutes", c.minutes)
    };
    let left = c
        .until
        .saturating_duration_since(std::time::Instant::now())
        .as_secs()
        + 1;
    let text = format!(
        "Internet on this PC will pause for about {minutes} while it connects directly to {} over 5 GHz.",
        c.peer
    );
    let lines = vec![
        Line::from("Speed up this transfer?").bold(),
        Line::from(""),
        Line::from(text),
        Line::from(""),
        Line::from(vec![
            " y ".bold().fg(Color::Black).bg(ACCENT),
            " speed up   ".into(),
            " n ".bold().fg(Color::Black).bg(MUTED),
            format!(" not now ({left} s)").into(),
        ]),
    ];
    let popup = centered(area, width, 10);
    f.render_widget(Clear, popup);
    let block = panel(" Direct link ");
    let inner = block.inner(popup).inner(Margin::new(1, 1));
    f.render_widget(block, popup);
    f.render_widget(Paragraph::new(lines).wrap(Wrap { trim: true }), inner);
}

/// Who a Nearby offer is from, how far to trust it, and the check number.
fn peer_lines(p: &PeerView, remember: bool) -> Vec<Line<'static>> {
    let mut lines = vec![match p.trust {
        Trust::Remembered => Line::from(vec![
            "✓ ".bold().fg(OK),
            p.name.clone().bold(),
            match &p.calls_itself {
                Some(now) => format!(" (remembered; now calls itself {now})"),
                None => " (remembered)".into(),
            }
            .fg(MUTED),
        ]),
        Trust::New => Line::from(vec![p.name.clone().bold(), " (a new device)".fg(MUTED)]),
        Trust::Mismatch => Line::from(format!(
            "This isn't the {} you remembered. Its identity is different.",
            p.name
        ))
        .bold()
        .fg(BAD),
    }];
    if let Some(check) = &p.check {
        if p.trust == Trust::Remembered {
            lines.push(Line::from(format!("{} doesn't know this device yet.", p.name)).fg(MUTED));
        }
        lines.push(Line::from(vec![
            "Check number ".fg(MUTED),
            check.clone().bold(),
            format!(": make sure {} shows the same", p.name).fg(MUTED),
        ]));
    }
    if p.trust == Trust::New {
        lines.push(Line::from(vec![
            " r "
                .bold()
                .fg(Color::Black)
                .bg(if remember { OK } else { MUTED }),
            format!(
                " remember {}: {}",
                p.name,
                if remember { "yes" } else { "no" }
            )
            .into(),
        ]));
    }
    lines.push(Line::from(""));
    lines
}

fn draw_offer(
    f: &mut Frame,
    area: Rect,
    offer: &rusp_core::Offer,
    peer: Option<&PeerView>,
    remember: bool,
) {
    let shown = offer.files.len().min(12);
    let width = 72.min(area.width);
    // Border plus one column of padding on each side.
    let w = width.saturating_sub(4) as usize;
    let mut lines = peer.map(|p| peer_lines(p, remember)).unwrap_or_default();
    if offer.files.is_empty() {
        lines.push(Line::from("The sender wants to share a text message.").bold());
    } else {
        lines.push(
            Line::from(format!(
                "{} · {}",
                plural(offer.files.len(), "file"),
                format_bytes(offer.total_size())
            ))
            .bold(),
        );
    }
    lines.push(Line::from(""));
    for file in offer.files.iter().take(shown) {
        let size = format_bytes(file.size);
        let name_w = w.saturating_sub(size.len() + 3);
        lines.push(Line::from(vec![
            Span::raw(format!("• {} ", fit(&file.path, name_w))),
            Span::styled(size, Style::new().fg(MUTED)),
        ]));
    }
    if offer.files.len() > shown {
        lines.push(Line::from(format!("  … and {} more", offer.files.len() - shown)).fg(MUTED));
    }
    if let Some(text) = &offer.text {
        lines.push(Line::from(""));
        lines.push(Line::from("Message:").fg(MUTED));
        lines.extend(text.lines().take(6).map(|l| Line::from(fit(l, w))));
    }
    lines.push(Line::from(""));
    let mut keys = vec![
        " y ".bold().fg(Color::Black).bg(OK),
        " accept   ".into(),
        " n ".bold().fg(Color::Black).bg(BAD),
        " decline".into(),
    ];
    if peer.is_some() {
        keys.push("   ".into());
        keys.push(" b ".bold().fg(Color::Black).bg(MUTED));
        keys.push(" block".into());
    }
    lines.push(Line::from(keys));

    let popup = centered(area, width, lines.len() as u16 + 4);
    f.render_widget(Clear, popup);
    let block = panel(" Incoming ");
    let inner = block.inner(popup).inner(Margin::new(1, 1));
    f.render_widget(block, popup);
    f.render_widget(Paragraph::new(lines), inner);
}

#[cfg(test)]
mod tests {
    use super::*;
    use ratatui::{Terminal, backend::TestBackend};

    #[test]
    fn wrapping_counts_lines_like_the_paragraph_does() {
        assert_eq!(wrapped_lines("", 10), 0);
        assert_eq!(wrapped_lines("one two", 7), 1);
        assert_eq!(wrapped_lines("one two", 6), 2);
        assert_eq!(wrapped_lines("one\ntwo", 20), 2, "each line of its own");
        assert_eq!(wrapped_lines("abcdefghij", 4), 3, "a long word breaks");
    }

    #[test]
    fn a_long_note_shows_whole() {
        let note = "Devices nearby see this one as Desk (K7QF-2MXD-9PJA-R4TE) and can send to it without a code.\nDevices that share no network with this one can't find it over Bluetooth: Bluetooth advertising failed.";
        let mut term = Terminal::new(TestBackend::new(100, 28)).unwrap();
        let field = TextField::new("");
        term.draw(|f| {
            draw_prompt(f, f.area(), " Receive ", "Code:", &field, None, Some(note));
        })
        .unwrap();
        let buf = term.backend().buffer().clone();
        let mut out = String::new();
        for y in 0..buf.area.height {
            for x in 0..buf.area.width {
                out.push_str(buf[(x, y)].symbol());
            }
            out.push(' ');
        }
        // The last word of each line of the note.
        assert!(out.contains("code."), "{out}");
        assert!(out.contains("failed."), "{out}");
    }
}
