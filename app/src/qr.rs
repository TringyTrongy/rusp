//! QR codes, both ways: the sender's code, or the device to send to, drawn as
//! one so a phone can scan it, and a camera scanner that reads one. Encoding
//! and decoding both run here in WASM (qrcode and rqrr); the camera is the
//! WebView's.

use std::fmt::Write as _;
use std::time::Duration;

use leptos::prelude::*;
use leptos::task::spawn_local;
use qrcode::{Color, EcLevel, QrCode};
use wasm_bindgen::JsCast;
use wasm_bindgen::prelude::*;
use web_sys::{CanvasRenderingContext2d, HtmlCanvasElement, MediaStream, MediaStreamTrack};

/// Codes ignore case, and in capitals they fit QR's compact alphanumeric
/// mode: even the longest code is a 25×25 grid, easy to scan from a screen.
fn payload(code: &str) -> String {
    code.to_uppercase()
}

/// Whether scanned text is shaped like a code: six digits (`482913`, `482-913`
/// or `482 913`), or a word code (digits, then at least two words).
pub fn looks_like_code(text: &str) -> bool {
    let three = |s: &[u8]| s.len() == 3 && s.iter().all(u8::is_ascii_digit);
    let b = text.as_bytes();
    match b.len() {
        6 if three(&b[..3]) && three(&b[3..]) => return true,
        7 if three(&b[..3]) && matches!(b[3], b'-' | b' ') && three(&b[4..]) => return true,
        _ => {}
    }
    let parts: Vec<&str> = text
        .split(|c: char| c == '-' || c.is_whitespace())
        .filter(|p| !p.is_empty())
        .collect();
    parts.len() >= 3
        && parts[0].chars().all(|c| c.is_ascii_digit())
        && parts[1..]
            .iter()
            .all(|w| w.chars().all(|c| c.is_ascii_alphabetic()))
}

/// What QR text starts with when it also offers the sender's own network.
const INVITE: &str = "RUSP1:";

/// What QR text starts with when it names a device to send to.
const SEND_TO: &str = "RUSPR1:";

/// What a scanned QR code asks for.
#[derive(Clone, Debug, PartialEq)]
pub enum Scan {
    /// A code to receive with, and the sender's network to join first if
    /// the QR code offers one.
    Code(String, Option<String>),
    /// A device to send to, as scanned: the backend reads it.
    SendTo(String),
    /// A Rusp QR code from a later version.
    Newer,
}

/// What the screen that opened the scanner can use.
#[derive(Clone, Copy, Debug, PartialEq)]
pub enum Want {
    /// Receive: a sender's code.
    Code,
    /// Send: a device to send to.
    SendTo,
}

impl Scan {
    fn wanted(&self, want: Want) -> bool {
        matches!(
            (self, want),
            (Scan::Code(..), Want::Code) | (Scan::SendTo(_), Want::SendTo)
        )
    }
}

fn starts_with(text: &str, prefix: &str) -> bool {
    text.get(..prefix.len())
        .is_some_and(|p| p.eq_ignore_ascii_case(prefix))
}

/// Text a later version of Rusp wrote: `RUSP2:…` or `RUSPR2:…`.
fn newer(text: &str) -> bool {
    let Some((head, _)) = text.split_once(':') else {
        return false;
    };
    let head = head.to_ascii_uppercase();
    let n = head
        .strip_prefix("RUSPR")
        .or_else(|| head.strip_prefix("RUSP"));
    n.is_some_and(|n| !n.is_empty() && n.bytes().all(|b| b.is_ascii_digit()) && n != "1")
}

/// Scanned text as what it asks for: a code to receive with, and the
/// sender's network to join first if the QR code offers one
/// (`RUSP1:<code>:<invite>`), or a device to send to (`RUSPR1:…`). The
/// backend checks the rest. `None` if it isn't a Rusp code.
pub fn read_scan(text: &str) -> Option<Scan> {
    let text = text.trim();
    if starts_with(text, SEND_TO) {
        return Some(Scan::SendTo(text.to_string()));
    }
    if newer(text) {
        return Some(Scan::Newer);
    }
    let invited = Some(text)
        .filter(|t| starts_with(t, INVITE))
        .and_then(|_| text[INVITE.len()..].rsplit_once(':'));
    let (code, invite) = match invited {
        Some((code, invite)) => (code, Some(invite.to_string())),
        None => (text, None),
    };
    looks_like_code(code).then(|| Scan::Code(code.to_lowercase(), invite))
}

/// QR text as a QR code: an SVG, dark on the white card it sits on. A bare
/// code works too. `label` says what it is to screen readers.
#[component]
pub fn CodeQr(text: String, #[prop(optional, into)] label: Option<String>) -> impl IntoView {
    // Two modules of margin; the card's padding makes up the rest of the quiet zone.
    const MARGIN: usize = 2;
    let label = label.unwrap_or_else(|| "QR code of the code".into());
    let qr = QrCode::with_error_correction_level(payload(&text), EcLevel::M).ok();
    qr.map(|qr| qr_svg(&qr, MARGIN, label))
}

fn qr_svg(qr: &QrCode, margin: usize, label: String) -> impl IntoView + use<> {
    let width = qr.width();
    let colors = qr.to_colors();
    // One path, with each horizontal run of dark modules as a single rectangle.
    let mut d = String::new();
    for y in 0..width {
        let mut x = 0;
        while x < width {
            if colors[y * width + x] != Color::Dark {
                x += 1;
                continue;
            }
            let start = x;
            while x < width && colors[y * width + x] == Color::Dark {
                x += 1;
            }
            let _ = write!(
                d,
                "M{} {}h{}v1h-{}z",
                start + margin,
                y + margin,
                x - start,
                x - start
            );
        }
    }
    let size = width + 2 * margin;
    view! {
        <svg
            class="qr"
            viewBox=format!("0 0 {size} {size}")
            shape-rendering="crispEdges"
            role="img"
            aria-label=label
        >
            <path d=d />
        </svg>
    }
}

/// Full-screen camera view that reads a QR code. Only what `want` asks for
/// ends the scan; any other QR code says where it belongs.
#[component]
pub fn Scanner(want: Want, on_scan: Callback<Scan>, on_close: Callback<()>) -> impl IntoView {
    let video = NodeRef::<leptos::html::Video>::new();
    let status = RwSignal::new("Point the camera at the QR code on the other device.".to_string());
    let failed = RwSignal::new(false);
    let stream = StoredValue::new_local(None::<MediaStream>);
    let timer = StoredValue::new(None::<IntervalHandle>);

    let stop = move || {
        if let Some(h) = timer.try_get_value().flatten() {
            h.clear();
        }
        if let Some(Some(s)) = stream.try_get_value() {
            for track in s.get_tracks() {
                track.unchecked_into::<MediaStreamTrack>().stop();
            }
        }
    };
    on_cleanup(stop);

    let started = StoredValue::new(false);
    Effect::new(move |_| {
        let Some(el) = video.get() else {
            return;
        };
        if started.get_value() {
            return;
        }
        started.set_value(true);
        spawn_local(async move {
            let s = match open_camera().await {
                Ok(s) => s,
                Err(e) => {
                    failed.set(true);
                    status.set(e);
                    return;
                }
            };
            el.set_src_object(Some(&s));
            let _ = el.play();
            // The scanner may have been closed while the camera was starting.
            if stream.try_set_value(Some(s.clone())).is_some() {
                for track in s.get_tracks() {
                    track.unchecked_into::<MediaStreamTrack>().stop();
                }
                return;
            }
            let Some((canvas, ctx2d)) = frame_canvas() else {
                failed.set(true);
                status.set("This device can't read camera frames.".into());
                return;
            };
            let handle = set_interval_with_handle(
                move || {
                    let Some(text) = scan_frame(&el, &canvas, &ctx2d) else {
                        return;
                    };
                    match read_scan(&text) {
                        Some(scan) if scan.wanted(want) => {
                            stop();
                            on_scan.run(scan);
                        }
                        other => {
                            let why = elsewhere(other.as_ref(), want);
                            if status.with_untracked(|s| s != why) {
                                status.set(why.into());
                            }
                        }
                    }
                },
                Duration::from_millis(200),
            )
            .ok();
            timer.set_value(handle);
        });
    });

    let title = match want {
        Want::Code => "Scan the code",
        Want::SendTo => "Scan to send",
    };
    view! {
        <div class="scanner" role="dialog" aria-modal="true" aria-label=title>
            <video node_ref=video class="scanner-video" autoplay playsinline prop:muted=true></video>
            <div class="scanner-frame" class:off=move || failed.get() aria-hidden="true">
                <span class="corner tl"></span>
                <span class="corner tr"></span>
                <span class="corner bl"></span>
                <span class="corner br"></span>
            </div>
            <p class="scanner-status" role="status">{move || status.get()}</p>
            <div class="scanner-dock">
                <button class="btn on-band" on:click=move |_| on_close.run(())>
                    "Cancel"
                </button>
            </div>
        </div>
    }
}

/// Why a QR code the scanner saw doesn't do here, and where it does.
fn elsewhere(scan: Option<&Scan>, want: Want) -> &'static str {
    match (scan, want) {
        (Some(Scan::Newer), _) => "That QR code needs a newer version of Rusp.",
        (Some(Scan::SendTo(_)), Want::Code) => {
            "That QR code is for sending to the device showing it. Open Send, pick what to send, then scan it."
        }
        (Some(Scan::Code(..)), Want::SendTo) => {
            "That QR code is for receiving files. Open Receive and scan it there."
        }
        _ => "That QR code isn't a Rusp code. Point at the one shown in Rusp.",
    }
}

async fn open_camera() -> Result<MediaStream, String> {
    let devices = web_sys::window()
        .and_then(|w| w.navigator().media_devices().ok())
        .ok_or("This device doesn't give Rusp a camera.")?;
    let video = js_sys::Object::new();
    let _ = js_sys::Reflect::set(&video, &"facingMode".into(), &"environment".into());
    let constraints = web_sys::MediaStreamConstraints::new();
    constraints.set_video(&video);
    constraints.set_audio(&JsValue::FALSE);
    let promise = devices
        .get_user_media_with_constraints(&constraints)
        .map_err(camera_error)?;
    let stream = wasm_bindgen_futures::JsFuture::from(promise)
        .await
        .map_err(camera_error)?;
    Ok(stream.unchecked_into())
}

fn camera_error(e: JsValue) -> String {
    let name = js_sys::Reflect::get(&e, &"name".into())
        .ok()
        .and_then(|n| n.as_string())
        .unwrap_or_default();
    match name.as_str() {
        "NotAllowedError" | "SecurityError" => {
            "Rusp isn't allowed to use the camera. Allow it in the phone's settings, or type the code.".into()
        }
        "NotFoundError" | "OverconstrainedError" => "No camera found. Type the code instead.".into(),
        "NotReadableError" => "The camera is busy in another app.".into(),
        _ => format!("The camera didn't start: {}", e.as_string().unwrap_or(name)),
    }
}

/// An offscreen canvas to read frames from.
fn frame_canvas() -> Option<(HtmlCanvasElement, CanvasRenderingContext2d)> {
    let canvas: HtmlCanvasElement = document().create_element("canvas").ok()?.unchecked_into();
    let options = js_sys::Object::new();
    let _ = js_sys::Reflect::set(&options, &"willReadFrequently".into(), &JsValue::TRUE);
    let ctx2d = canvas
        .get_context_with_context_options("2d", &options)
        .ok()??
        .unchecked_into();
    Some((canvas, ctx2d))
}

/// Looks for a QR code in the middle square of the current frame.
fn scan_frame(
    video: &web_sys::HtmlVideoElement,
    canvas: &HtmlCanvasElement,
    ctx2d: &CanvasRenderingContext2d,
) -> Option<String> {
    const HAVE_CURRENT_DATA: u16 = 2;
    const MAX_SIDE: u32 = 720;
    if video.ready_state() < HAVE_CURRENT_DATA {
        return None;
    }
    let (vw, vh) = (video.video_width(), video.video_height());
    let side = vw.min(vh);
    if side == 0 {
        return None;
    }
    let out = side.min(MAX_SIDE);
    if canvas.width() != out {
        canvas.set_width(out);
        canvas.set_height(out);
    }
    ctx2d
        .draw_image_with_html_video_element_and_sw_and_sh_and_dx_and_dy_and_dw_and_dh(
            video,
            f64::from((vw - side) / 2),
            f64::from((vh - side) / 2),
            f64::from(side),
            f64::from(side),
            0.0,
            0.0,
            f64::from(out),
            f64::from(out),
        )
        .ok()?;
    let rgba = ctx2d
        .get_image_data(0.0, 0.0, f64::from(out), f64::from(out))
        .ok()?
        .data();
    let w = out as usize;
    let mut img = rqrr::PreparedImage::prepare_from_greyscale(w, w, |x, y| {
        let i = (y * w + x) * 4;
        let (r, g, b) = (
            u32::from(rgba[i]),
            u32::from(rgba[i + 1]),
            u32::from(rgba[i + 2]),
        );
        ((r * 77 + g * 150 + b * 29) >> 8) as u8
    });
    img.detect_grids()
        .into_iter()
        .find_map(|grid| grid.decode().ok().map(|(_, text)| text))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn recognises_codes() {
        assert!(looks_like_code("482-913"));
        assert!(looks_like_code("482913"));
        assert!(looks_like_code("482 913"));
        assert!(!looks_like_code("4821"));
        assert!(!looks_like_code("48 29 13"));
        assert!(!looks_like_code("482--913"));
        assert!(!looks_like_code("482_913"));
        assert!(!looks_like_code("4829135"));
        assert!(!looks_like_code("482-9135"));
        assert!(looks_like_code("1303-OPEN-VOID-LIFE"));
        assert!(looks_like_code("7745 ball umbrella cat"));
        assert!(!looks_like_code("https://example.com/a-b-c"));
        assert!(!looks_like_code("open-void-life"));
        assert!(!looks_like_code("1303-open"));
    }

    #[test]
    fn reads_codes_and_invites() {
        assert_eq!(
            read_scan(" 482913 "),
            Some(Scan::Code("482913".into(), None))
        );
        assert_eq!(
            read_scan("RUSP1:1303-OPEN-VOID-LIFE:AEAQCAI"),
            Some(Scan::Code(
                "1303-open-void-life".into(),
                Some("AEAQCAI".into())
            ))
        );
        assert_eq!(
            read_scan("rusp1:482 913:AEAQCAI"),
            Some(Scan::Code("482 913".into(), Some("AEAQCAI".into())))
        );
        assert_eq!(read_scan("RUSP1:not-a-code:AEAQCAI"), None);
        assert_eq!(read_scan("https://example.com/a-b-c"), None);
    }

    #[test]
    fn tells_what_a_qr_code_is_for() {
        assert_eq!(
            read_scan(" RUSPR1:AEAQCAI "),
            Some(Scan::SendTo("RUSPR1:AEAQCAI".into()))
        );
        assert_eq!(
            read_scan("ruspr1:aeaqcai"),
            Some(Scan::SendTo("ruspr1:aeaqcai".into()))
        );
        assert_eq!(read_scan("RUSPR2:AEAQCAI"), Some(Scan::Newer));
        assert_eq!(read_scan("rusp12:482913"), Some(Scan::Newer));
        assert_eq!(read_scan("RUSPX:482913"), None);

        let code = read_scan("482913").unwrap();
        let device = read_scan("RUSPR1:AEAQCAI").unwrap();
        assert!(code.wanted(Want::Code) && !code.wanted(Want::SendTo));
        assert!(device.wanted(Want::SendTo) && !device.wanted(Want::Code));
        assert!(!Scan::Newer.wanted(Want::Code));
        assert_eq!(
            elsewhere(Some(&device), Want::Code),
            "That QR code is for sending to the device showing it. Open Send, pick what to send, then scan it."
        );
        assert_eq!(
            elsewhere(Some(&code), Want::SendTo),
            "That QR code is for receiving files. Open Receive and scan it there."
        );
        assert_eq!(
            elsewhere(None, Want::SendTo),
            "That QR code isn't a Rusp code. Point at the one shown in Rusp."
        );
    }

    #[test]
    fn qr_round_trips_through_the_scanner_decoder() {
        for code in ["482-913", "4821-abstract-zucchini-category"] {
            let text = round_trip(code);
            assert!(looks_like_code(&text));
            assert_eq!(text.to_lowercase(), code);
        }
        // The longest invite: a Windows host's name and device address.
        let invite = "A".repeat(150);
        let text = round_trip(&format!("RUSP1:4821-ABSTRACT-ZUCCHINI-CATEGORY:{invite}"));
        assert_eq!(
            read_scan(&text),
            Some(Scan::Code(
                "4821-abstract-zucchini-category".into(),
                Some(invite.clone())
            ))
        );
        // The longest QR code to send to: a device with a long name and
        // four addresses, offering its network too.
        let device = format!("RUSPR1:{}:{invite}", "A".repeat(167));
        let text = round_trip(&device);
        assert_eq!(read_scan(&text), Some(Scan::SendTo(device)));
    }

    fn round_trip(code: &str) -> String {
        let qr = QrCode::with_error_correction_level(payload(code), EcLevel::M).unwrap();
        if looks_like_code(code) {
            assert!(qr.width() <= 25, "longest code should stay at version 2");
        }
        // Render at 6px per module with a 4-module quiet zone, then decode.
        let (scale, quiet) = (6, 4);
        let side = (qr.width() + 2 * quiet) * scale;
        let colors = qr.to_colors();
        let mut img = rqrr::PreparedImage::prepare_from_greyscale(side, side, |x, y| {
            let (mx, my) = (x / scale, y / scale);
            let inside = (quiet..quiet + qr.width()).contains(&mx)
                && (quiet..quiet + qr.width()).contains(&my);
            if inside && colors[(my - quiet) * qr.width() + (mx - quiet)] == Color::Dark {
                0
            } else {
                255
            }
        });
        let grids = img.detect_grids();
        let (_, text) = grids[0].decode().unwrap();
        text
    }
}
