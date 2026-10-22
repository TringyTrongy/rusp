//! Settings shared by the CLI, TUI and app.

use std::io;
use std::path::{Path, PathBuf};

use serde::{Deserialize, Serialize};

use crate::code::CodeStyle;
use crate::transport::Options;

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct Settings {
    /// `host:port` of the relay. Empty or `None` = local network only.
    pub relay: Option<String>,
    pub relay_password: Option<String>,
    /// Look for the other side on the local network first.
    pub lan: bool,
    /// Where received files go.
    pub download_dir: Option<PathBuf>,
    /// The kind of code a send gets.
    pub code_style: CodeStyle,
}

/// One-off overrides from flags or environment variables; never saved.
#[derive(Debug, Clone, Default)]
pub struct Overrides {
    pub relay: Option<String>,
    pub relay_password: Option<String>,
    pub no_relay: bool,
    pub no_lan: bool,
}

impl Default for Settings {
    fn default() -> Self {
        Self {
            relay: crate::BUILTIN_RELAY.map(Into::into),
            relay_password: None,
            lan: true,
            download_dir: None,
            code_style: CodeStyle::Digits,
        }
    }
}

impl Settings {
    /// `<config dir>/rusp/config.json`, e.g. `%APPDATA%\rusp\config.json` or `~/.config/rusp/config.json`.
    pub fn default_path() -> Option<PathBuf> {
        dirs::config_dir().map(|d| d.join("rusp").join("config.json"))
    }

    pub fn load(path: &Path) -> io::Result<Settings> {
        match std::fs::read_to_string(path) {
            Ok(s) => serde_json::from_str(&s).map_err(io::Error::other),
            Err(e) if e.kind() == io::ErrorKind::NotFound => Ok(Settings::default()),
            Err(e) => Err(e),
        }
    }

    /// Load from the default path, falling back to defaults on any problem.
    pub fn load_default() -> Settings {
        Self::default_path()
            .and_then(|p| Self::load(&p).ok())
            .unwrap_or_default()
    }

    pub fn save(&self, path: &Path) -> io::Result<()> {
        if let Some(dir) = path.parent() {
            std::fs::create_dir_all(dir)?;
        }
        let json = serde_json::to_string_pretty(self).map_err(io::Error::other)?;
        std::fs::write(path, json)
    }

    pub fn save_default(&self) -> io::Result<PathBuf> {
        let path = Self::default_path()
            .ok_or_else(|| io::Error::other("no config directory on this platform"))?;
        self.save(&path)?;
        Ok(path)
    }

    pub fn options(&self) -> Options {
        Options {
            relay: self.relay.clone().filter(|r| !r.trim().is_empty()),
            relay_password: self.relay_password.clone().filter(|p| !p.is_empty()),
            lan: self.lan,
            ..Options::default()
        }
    }

    /// [`options`](Self::options) with command-line overrides applied.
    pub fn options_with(&self, o: &Overrides) -> Options {
        let mut opts = self.options();
        if let Some(r) = &o.relay {
            opts.relay = Some(r.clone()).filter(|r| !r.trim().is_empty());
        }
        if let Some(p) = &o.relay_password {
            opts.relay_password = Some(p.clone()).filter(|p| !p.is_empty());
        }
        if o.no_relay {
            opts.relay = None;
        }
        if o.no_lan {
            opts.lan = false;
        }
        opts
    }

    pub fn download_dir(&self) -> PathBuf {
        self.download_dir
            .clone()
            .or_else(dirs::download_dir)
            .unwrap_or_else(|| PathBuf::from("."))
    }
}
