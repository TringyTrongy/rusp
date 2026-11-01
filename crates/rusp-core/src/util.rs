use std::fmt;
use std::path::{Path, PathBuf};

use crate::error::{Error, Result};

/// A password as `Debug` shows it: whether there is one, never what it is.
pub(crate) struct Redacted<'a>(pub &'a Option<String>);

impl fmt::Debug for Redacted<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self.0 {
            Some(_) => "Some(<redacted>)",
            None => "None",
        })
    }
}

const RESERVED: &[&str] = &[
    "CON", "PRN", "AUX", "NUL", "COM1", "COM2", "COM3", "COM4", "COM5", "COM6", "COM7", "COM8",
    "COM9", "LPT1", "LPT2", "LPT3", "LPT4", "LPT5", "LPT6", "LPT7", "LPT8", "LPT9",
];

/// Turn a `/`-separated path from the network into a relative path that is
/// safe on this OS: no absolute paths, no `..`, no drive letters, and no
/// characters or names Windows would choke on.
pub fn sanitize_rel_path(p: &str) -> Result<PathBuf> {
    if p.is_empty() || p.len() > 4096 {
        return Err(Error::UnsafePath(p.into()));
    }
    let mut out = PathBuf::new();
    for comp in p.split('/') {
        if comp.is_empty() || comp == "." || comp == ".." {
            return Err(Error::UnsafePath(p.into()));
        }
        out.push(sanitize_component(comp));
    }
    Ok(out)
}

fn sanitize_component(c: &str) -> String {
    let mut s: String = c
        .chars()
        .map(|ch| {
            if ch.is_control() || r#"<>:"\|?*"#.contains(ch) {
                '_'
            } else {
                ch
            }
        })
        .collect();
    // Windows silently strips trailing dots and spaces.
    if s.ends_with(['.', ' ']) {
        s.push('_');
    }
    let stem = s
        .split('.')
        .next()
        .unwrap_or_default()
        .trim_end()
        .to_ascii_uppercase();
    if RESERVED.contains(&stem.as_str()) {
        s.insert(0, '_');
    }
    s
}

/// `report.pdf` → `report (1).pdf`, `report (2).pdf`, … until the name is free.
pub(crate) fn unique_path(path: &Path) -> PathBuf {
    let parent = path.parent().unwrap_or_else(|| Path::new(""));
    let stem = path
        .file_stem()
        .map(|s| s.to_string_lossy().into_owned())
        .unwrap_or_default();
    let ext = path
        .extension()
        .map(|e| format!(".{}", e.to_string_lossy()))
        .unwrap_or_default();
    (1..)
        .map(|i| parent.join(format!("{stem} ({i}){ext}")))
        .find(|p| !p.exists() && !part_path(p).exists())
        .expect("infinite iterator")
}

/// Where a file is written while it is in flight.
pub(crate) fn part_path(path: &Path) -> PathBuf {
    let mut name = path.file_name().unwrap_or_default().to_os_string();
    name.push(".rusp-part");
    path.with_file_name(name)
}

pub fn format_bytes(n: u64) -> String {
    const UNITS: [&str; 6] = ["B", "KiB", "MiB", "GiB", "TiB", "PiB"];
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

/// Reasons from the other side are shown to people and logged; keep them
/// short.
pub(crate) const REASON_MAX: usize = 200;

/// A reason the other side gave, fit to show and log: without control
/// characters, so on one line, and at most [`REASON_MAX`] characters.
pub(crate) fn peer_reason(s: &str) -> String {
    let mut chars = s.chars().filter(|c| !c.is_control());
    let mut out: String = chars.by_ref().take(REASON_MAX).collect();
    if chars.next().is_some() {
        out.push('…');
    }
    out
}

pub(crate) fn to_hex(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

/// Exactly `N` bytes from hex, in either case.
pub(crate) fn from_hex<const N: usize>(s: &str) -> Option<[u8; N]> {
    let s = s.as_bytes();
    if s.len() != N * 2 {
        return None;
    }
    let digit = |c: u8| (c as char).to_digit(16).map(|d| d as u8);
    let mut out = [0u8; N];
    for (i, pair) in s.chunks(2).enumerate() {
        out[i] = digit(pair[0])? << 4 | digit(pair[1])?;
    }
    Some(out)
}

/// Add the default port to a relay address that lacks one.
pub(crate) fn normalize_relay(addr: &str) -> String {
    let addr = addr.trim();
    let port = crate::DEFAULT_PORT;
    if addr.starts_with('[') {
        return if addr.contains("]:") {
            addr.into()
        } else {
            format!("{addr}:{port}")
        };
    }
    match addr.matches(':').count() {
        0 => format!("{addr}:{port}"),
        1 => addr.into(),
        _ => format!("[{addr}]:{port}"),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn rejects_traversal() {
        for bad in ["", "/etc/passwd", "../x", "a/../../x", "a//b", "./a", "a/."] {
            assert!(
                sanitize_rel_path(bad).is_err(),
                "{bad:?} should be rejected"
            );
        }
    }

    #[test]
    fn neutralises_windows_specials() {
        let p = sanitize_rel_path(r"C:\Windows/con.txt/a?b.").unwrap();
        let parts: Vec<_> = p.iter().map(|s| s.to_string_lossy().into_owned()).collect();
        assert_eq!(parts, ["C__Windows", "_con.txt", "a_b._"]);
    }

    #[test]
    fn normalizes_relay() {
        assert_eq!(normalize_relay("example.com"), "example.com:9009");
        assert_eq!(normalize_relay("example.com:1234"), "example.com:1234");
        assert_eq!(normalize_relay("::1"), "[::1]:9009");
        assert_eq!(normalize_relay("[::1]"), "[::1]:9009");
        assert_eq!(normalize_relay("[::1]:80"), "[::1]:80");
    }

    #[test]
    fn hex_round_trips() {
        let bytes = [0x00, 0x7f, 0xa5, 0xff];
        assert_eq!(to_hex(&bytes), "007fa5ff");
        assert_eq!(from_hex::<4>("007FA5ff"), Some(bytes));
        assert_eq!(from_hex::<4>("007fa5f"), None);
        assert_eq!(from_hex::<2>("0g12"), None);
        assert_eq!(from_hex::<1>("+f"), None);
    }

    #[test]
    fn tidies_reasons_from_the_other_side() {
        assert_eq!(peer_reason("changed my mind"), "changed my mind");
        assert_eq!(
            peer_reason("fine\n2026-11-01 INFO forged\r\x1b[2K"),
            "fine2026-11-01 INFO forged[2K"
        );
        let long = peer_reason(&"é\n".repeat(1 << 20));
        assert_eq!(long, format!("{}…", "é".repeat(REASON_MAX)));
    }

    #[test]
    fn formats_bytes() {
        assert_eq!(format_bytes(12), "12 B");
        assert_eq!(format_bytes(1536), "1.5 KiB");
        assert_eq!(format_bytes(5 << 30), "5.0 GiB");
    }
}
