//! Settings shared by the CLI, TUI and app.

use std::fmt;
use std::io;
use std::path::{Path, PathBuf};

use serde::{Deserialize, Serialize};

use crate::code::CodeStyle;
use crate::direct::DirectHandle;
use crate::nearby::NearbyMode;
use crate::transport::Options;
use crate::util::Redacted;

#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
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
    /// What nearby devices see this one as. Empty or `None` = the host name.
    pub device_name: Option<String>,
    /// Who can send to this device without a code.
    pub nearby: NearbyMode,
    /// "Direct connection": move big transfers onto a direct Wi-Fi link
    /// between the two devices where they can. Off keeps every transfer on
    /// the local network or the relay.
    pub direct: bool,
    /// Show a QR code that phones scan to send here while this device
    /// waits for devices nearby.
    pub receive_qr: bool,
}

/// One-off overrides from flags or environment variables; never saved.
#[derive(Clone, Default)]
pub struct Overrides {
    pub relay: Option<String>,
    pub relay_password: Option<String>,
    pub no_relay: bool,
    pub no_lan: bool,
}

impl fmt::Debug for Settings {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Settings")
            .field("relay", &self.relay)
            .field("relay_password", &Redacted(&self.relay_password))
            .field("lan", &self.lan)
            .field("download_dir", &self.download_dir)
            .field("code_style", &self.code_style)
            .field("device_name", &self.device_name)
            .field("nearby", &self.nearby)
            .field("direct", &self.direct)
            .field("receive_qr", &self.receive_qr)
            .finish()
    }
}

impl fmt::Debug for Overrides {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Overrides")
            .field("relay", &self.relay)
            .field("relay_password", &Redacted(&self.relay_password))
            .field("no_relay", &self.no_relay)
            .field("no_lan", &self.no_lan)
            .finish()
    }
}

impl Default for Settings {
    fn default() -> Self {
        Self {
            relay: crate::BUILTIN_RELAY.map(Into::into),
            relay_password: None,
            lan: true,
            download_dir: None,
            code_style: CodeStyle::Digits,
            device_name: None,
            nearby: NearbyMode::Everyone,
            direct: true,
            receive_qr: false,
        }
    }
}

impl Settings {
    /// `<config dir>/rusp`, e.g. `%APPDATA%\rusp` or `~/.config/rusp`, where
    /// the settings, this device's key and the remembered devices are kept.
    pub fn default_dir() -> Option<PathBuf> {
        dirs::config_dir().map(|d| d.join("rusp"))
    }

    /// `<config dir>/rusp/config.json`, e.g. `%APPDATA%\rusp\config.json` or `~/.config/rusp/config.json`.
    pub fn default_path() -> Option<PathBuf> {
        Self::default_dir().map(|d| d.join("config.json"))
    }

    /// The name nearby devices see: the one set, or else the host name.
    pub fn device_name(&self) -> String {
        let set = self
            .device_name
            .as_deref()
            .map(crate::identity::sanitize_name)
            .unwrap_or_default();
        if set.is_empty() {
            crate::identity::default_name()
        } else {
            set
        }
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

    /// The options for a transfer, without a direct-link provider; see
    /// [`with_direct`](Self::with_direct).
    pub fn options(&self) -> Options {
        Options {
            relay: self.relay.clone().filter(|r| !r.trim().is_empty()),
            relay_password: self.relay_password.clone().filter(|p| !p.is_empty()),
            lan: self.lan,
            ..Options::default()
        }
    }

    /// `opts` with this device's direct-link `provider`, if "Direct
    /// connection" is on.
    pub fn with_direct(&self, opts: Options, provider: Option<&DirectHandle>) -> Options {
        Options {
            direct: provider.filter(|_| self.direct).cloned(),
            ..opts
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

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn debug_output_never_shows_a_relay_password() {
        let pass = "hunter2-relay-password";
        let settings = Settings {
            relay: Some("relay.example.com:9009".into()),
            relay_password: Some(pass.into()),
            ..Settings::default()
        };
        let overrides = Overrides {
            relay_password: Some(pass.into()),
            ..Overrides::default()
        };
        let relay = crate::relay::RelayConfig {
            password: Some(pass.into()),
            ..Default::default()
        };
        for shown in [
            format!("{settings:?}"),
            format!("{settings:#?}"),
            format!("{overrides:?}"),
            format!("{:?}", settings.options()),
            format!("{:?}", settings.options_with(&overrides)),
            format!("{relay:?}"),
        ] {
            assert!(!shown.contains(pass), "{shown}");
            assert!(shown.contains("<redacted>"), "{shown}");
        }
        assert!(format!("{settings:?}").contains("relay.example.com:9009"));
        assert!(format!("{:?}", Settings::default()).contains("relay_password: None"));
        assert!(format!("{:?}", Settings::default()).contains("receive_qr: false"));
    }

    #[test]
    fn settings_from_before_nearby_load() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("config.json");
        std::fs::write(
            &path,
            br#"{"relay":"r.example:9009","relay_password":null,"lan":false,"download_dir":null,"code_style":"digits"}"#,
        )
        .unwrap();
        let s = Settings::load(&path).unwrap();
        assert_eq!(s.relay.as_deref(), Some("r.example:9009"));
        assert!(!s.lan);
        assert_eq!(s.nearby, NearbyMode::Everyone);
        assert!(s.direct, "direct connection is on unless turned off");
        assert!(!s.receive_qr, "no QR code to receive unless turned on");
        assert_eq!(s.device_name, None);
        assert!(!s.device_name().is_empty());

        let s = Settings {
            device_name: Some("  Den PC\u{202e} ".into()),
            nearby: NearbyMode::Known,
            direct: false,
            receive_qr: true,
            ..s
        };
        s.save(&path).unwrap();
        let back = Settings::load(&path).unwrap();
        assert_eq!(back, s);
        assert_eq!(back.device_name(), "Den PC");
        assert!(
            std::fs::read_to_string(&path)
                .unwrap()
                .contains(r#""nearby": "known""#)
        );
    }

    #[test]
    fn direct_links_go_only_where_turned_on() {
        use crate::direct::loopback::{LoopbackConfig, LoopbackProvider};
        let provider = DirectHandle::new(LoopbackProvider::new(LoopbackConfig::default()));
        let on = Settings::default();
        assert!(
            on.with_direct(on.options(), Some(&provider))
                .direct
                .is_some()
        );
        assert!(on.with_direct(on.options(), None).direct.is_none());
        let off = Settings {
            direct: false,
            ..on
        };
        assert!(
            off.with_direct(off.options(), Some(&provider))
                .direct
                .is_none()
        );
    }
}
