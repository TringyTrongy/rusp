//! Where the app's log goes: on desktop, `logs/rusp-app.log` beside the
//! settings (`%APPDATA%\rusp`, `~/.config/rusp`), and stderr too in debug
//! builds; on Android, logcat under the tag `rusp`.
//!
//! `RUST_LOG` picks what is logged on desktop. Otherwise it is `info`, and
//! `debug` for every step of a direct link. Nothing logged carries a
//! secret: passphrases and codes only ever show as `<redacted>`.

use tracing_subscriber::EnvFilter;
use tracing_subscriber::fmt;
use tracing_subscriber::prelude::*;

/// Info, and every step of setting up, using and taking down direct links.
const DEFAULT: &str = "info,rusp_core::direct=debug,rusp_core::session=debug,\
                       rusp_direct=debug,rusp_app_lib::direct_android=debug";

/// Send the log where it can be read. Called once, as the app starts.
#[cfg(not(target_os = "android"))]
pub(crate) fn init() {
    let filter = EnvFilter::try_from_default_env().unwrap_or_else(|_| EnvFilter::new(DEFAULT));
    let file = rusp_core::Settings::default_dir().and_then(|dir| {
        let dir = dir.join("logs");
        file::open(&dir)
            .inspect_err(|e| eprintln!("can't log to {}: {e}", dir.display()))
            .ok()
    });
    let to_file = file.map(|f| {
        fmt::layer()
            .with_ansi(false)
            .with_writer(std::sync::Mutex::new(f))
    });
    let to_stderr = cfg!(debug_assertions).then(|| fmt::layer().with_writer(std::io::stderr));
    let _ = tracing_subscriber::registry()
        .with(filter)
        .with(to_file)
        .with(to_stderr)
        .try_init();
}

/// Send the log to logcat. Called once, as the app starts.
#[cfg(target_os = "android")]
pub(crate) fn init() {
    let to_logcat = fmt::layer()
        .with_ansi(false)
        .without_time()
        .with_level(false)
        .with_writer(logcat::Logcat);
    let _ = tracing_subscriber::registry()
        .with(EnvFilter::new(DEFAULT))
        .with(to_logcat)
        .try_init();
}

#[cfg(not(target_os = "android"))]
mod file {
    use std::fs::{File, OpenOptions};
    use std::io;
    use std::path::Path;

    pub(super) const NAME: &str = "rusp-app.log";
    /// A log past this size is moved aside to `rusp-app.log.1` at start,
    /// replacing the one before.
    pub(super) const ROTATE_AT: u64 = 2 << 20;

    /// The log in `dir`, to append to.
    pub(super) fn open(dir: &Path) -> io::Result<File> {
        std::fs::create_dir_all(dir)?;
        let path = dir.join(NAME);
        if std::fs::metadata(&path).is_ok_and(|m| m.len() > ROTATE_AT) {
            std::fs::rename(&path, dir.join(format!("{NAME}.1")))?;
        }
        OpenOptions::new().create(true).append(true).open(path)
    }
}

#[cfg(target_os = "android")]
mod logcat {
    use std::ffi::{CString, c_char, c_int};
    use std::io;

    use tracing::{Level, Metadata};
    use tracing_subscriber::fmt::MakeWriter;

    #[link(name = "log")]
    unsafe extern "C" {
        fn __android_log_write(prio: c_int, tag: *const c_char, text: *const c_char) -> c_int;
    }

    // android/log.h
    const DEBUG: c_int = 3;
    const INFO: c_int = 4;
    const WARN: c_int = 5;
    const ERROR: c_int = 6;

    pub(super) struct Logcat;

    /// One event, written to logcat as one entry once it is complete.
    pub(super) struct Entry {
        prio: c_int,
        text: Vec<u8>,
    }

    impl<'a> MakeWriter<'a> for Logcat {
        type Writer = Entry;

        fn make_writer(&'a self) -> Entry {
            Entry {
                prio: INFO,
                text: Vec::new(),
            }
        }

        fn make_writer_for(&'a self, meta: &Metadata<'_>) -> Entry {
            let prio = match *meta.level() {
                Level::ERROR => ERROR,
                Level::WARN => WARN,
                Level::INFO => INFO,
                Level::DEBUG | Level::TRACE => DEBUG,
            };
            Entry {
                prio,
                text: Vec::new(),
            }
        }
    }

    impl io::Write for Entry {
        fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
            self.text.extend_from_slice(buf);
            Ok(buf.len())
        }

        fn flush(&mut self) -> io::Result<()> {
            Ok(())
        }
    }

    impl Drop for Entry {
        fn drop(&mut self) {
            let mut text = std::mem::take(&mut self.text);
            while text.last() == Some(&b'\n') {
                text.pop();
            }
            text.retain(|&b| b != 0);
            if let Ok(text) = CString::new(text) {
                // SAFETY: both are NUL-terminated and outlive the call.
                unsafe { __android_log_write(self.prio, c"rusp".as_ptr(), text.as_ptr()) };
            }
        }
    }
}

#[cfg(all(test, not(target_os = "android")))]
mod tests {
    use std::io::Write;

    use super::file::{NAME, ROTATE_AT, open};

    #[test]
    fn the_default_filter_parses() {
        let filter = super::EnvFilter::try_new(super::DEFAULT).unwrap();
        let shown = filter.to_string();
        for target in [
            "rusp_core::direct",
            "rusp_direct",
            "rusp_app_lib::direct_android",
        ] {
            assert!(shown.contains(&format!("{target}=debug")), "{shown}");
        }
    }

    #[test]
    fn a_large_log_is_moved_aside_at_start() {
        let dir = std::env::temp_dir().join(format!("rusp-log-test-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        let mut log = open(&dir).unwrap();
        log.write_all(b"first run\n").unwrap();
        drop(log);
        // Small: kept and appended to.
        let mut log = open(&dir).unwrap();
        log.write_all(&vec![b'x'; ROTATE_AT as usize]).unwrap();
        drop(log);
        assert!(!dir.join(format!("{NAME}.1")).exists());
        // Over the limit: moved aside, and a fresh log started.
        let mut log = open(&dir).unwrap();
        log.write_all(b"third run\n").unwrap();
        drop(log);
        let old = std::fs::read(dir.join(format!("{NAME}.1"))).unwrap();
        assert!(old.starts_with(b"first run\n") && old.len() > ROTATE_AT as usize);
        assert_eq!(std::fs::read(dir.join(NAME)).unwrap(), b"third run\n");
        let _ = std::fs::remove_dir_all(&dir);
    }
}
