//! Joining a phone's [`HostKind::WfdGroup`] as a plain Wi-Fi client
//! ([`JoinKind::Station`]), which takes the PC off its own Wi-Fi network
//! until the link comes down.
//!
//! The connect uses a temporary profile, which Windows never saves, so
//! there is no profile to delete afterwards. Before it, a marker in the
//! settings directory names the saved profile the PC was connected with, so
//! that closing or dropping the link, or [`recover`] after a crash, puts the
//! PC back on that network. The marker also names the process that wrote
//! it, so another Rusp starting meanwhile leaves a live link alone.
//!
//! [`HostKind::WfdGroup`]: rusp_core::direct::HostKind::WfdGroup
//! [`JoinKind::Station`]: rusp_core::direct::JoinKind::Station

use std::io;
use std::net::{IpAddr, Ipv4Addr};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::Duration;

use rusp_core::direct::{BoxFut, JoinedLink, LinkCredentials, LinkInfo};
use rusp_core::{Error, Result, Settings};
use serde::{Deserialize, Serialize};
use tokio::time::{Instant, sleep};
use windows::Win32::Foundation::{CloseHandle, FILETIME, HANDLE, STILL_ACTIVE};
use windows::Win32::NetworkManagement::WiFi::wlan_interface_state_disconnected;
use windows::Win32::System::Threading::{
    GetCurrentProcess, GetCurrentProcessId, GetExitCodeProcess, GetProcessTimes, OpenProcess,
    PROCESS_QUERY_LIMITED_INFORMATION,
};
use windows::core::GUID;
use zeroize::Zeroizing;

use super::adapters::{self, guid_str};
use super::wlan::{self, Wlan};
use super::{KIND, NO_WIFI};

/// How long joining has to get an address, a little under the engine's
/// limit so the reason is this one. DHCP alone took about 5 s on hardware.
const JOIN_LIMIT: Duration = Duration::from_secs(22);
/// An attempt that left the adapter idle, or on another network, is made
/// again after this long.
const RETRY_AFTER: Duration = Duration::from_secs(5);
const POLL: Duration = Duration::from_millis(250);
const MARKER: &str = "direct-marker.json";

pub(super) fn join(creds: LinkCredentials) -> BoxFut<'static, Result<Box<dyn JoinedLink>>> {
    Box::pin(async move {
        check(&creds)?;
        let wlan = Wlan::open().map_err(|_| Error::Input(NO_WIFI.into()))?;
        let iface = wlan
            .interfaces()
            .into_iter()
            .next()
            .ok_or_else(|| Error::Input(NO_WIFI.into()))?;
        let guid = iface.guid;
        // One join at a time in this process: two would share the marker.
        let joining = Joining::take().ok_or_else(|| {
            Error::Input("This PC is already on another device's Wi-Fi network".into())
        })?;
        let path = marker_path()
            .ok_or_else(|| Error::Input("No place to note this PC's Wi-Fi network".into()))?;

        // A Rusp that ended while joined left its marker: the network to go
        // back to is still the one it names.
        let mut inherited = None;
        if let Some(old) = Marker::read(&path) {
            if old.owner_alive() {
                return Err(Error::Input(
                    "This PC is already on another device's Wi-Fi network".into(),
                ));
            }
            inherited = old.previous;
        }
        let previous = wlan.connection(&guid).and_then(|c| c.profile).or(inherited);
        let marker = Marker::new(&guid, &creds, previous);
        marker
            .write(&path)
            .map_err(|_| Error::Input("Couldn't note this PC's Wi-Fi network".into()))?;
        let mut leave = Leave {
            guid,
            marker,
            path,
            switched: false,
            done: false,
            _joining: joining,
        };

        let station = guid_str(&guid);
        let before: Vec<Ipv4Addr> = adapters::adapters()
            .into_iter()
            .filter(|a| a.guid == station)
            .flat_map(|a| a.ipv4.into_iter().map(|(ip, _)| ip))
            .collect();
        let profile = profile_xml(&creds.ssid, creds.passphrase.expose());
        let profile: Zeroizing<Vec<u16>> =
            Zeroizing::new(profile.encode_utf16().chain([0]).collect());
        let start = Instant::now();
        let mut last: Option<Instant> = None;
        tracing::info!(
            ssid = %creds.ssid,
            freq_mhz = ?creds.freq_mhz,
            "joining the other device's Wi-Fi network"
        );
        let local = loop {
            if last.is_none_or(|t| t.elapsed() >= RETRY_AFTER && stuck(&wlan, &guid, &creds.ssid)) {
                tracing::debug!(
                    retry = last.is_some(),
                    "connecting to the other device's Wi-Fi network"
                );
                wlan.scan(&guid, &creds.ssid);
                wlan.connect_temporary(&guid, &profile, &creds.ssid)
                    .map_err(|e| {
                        tracing::debug!("WlanConnect: {e}");
                        Error::Input("Couldn't join the other device's Wi-Fi network".into())
                    })?;
                leave.switched = true;
                last = Some(Instant::now());
            }
            if let Some(ip) = joined(&wlan, &guid, &creds, &before) {
                break ip;
            }
            if start.elapsed() >= JOIN_LIMIT {
                return Err(Error::Input(
                    "Couldn't join the other device's Wi-Fi network in time".into(),
                ));
            }
            sleep(POLL).await;
        };

        let freq_mhz = wlan.frequency(&guid).or(creds.freq_mhz);
        let info = LinkInfo {
            kind: KIND.into(),
            band: freq_mhz.map_or(creds.band, wlan::band),
            freq_mhz,
        };
        tracing::info!(
            %local,
            ?info,
            ms = start.elapsed().as_millis() as u64,
            "joined the other device's Wi-Fi network"
        );
        Ok(Box::new(Station { leave, local, info }) as Box<dyn JoinedLink>)
    })
}

/// Put back the network a `Station` join took the PC off, when the process
/// that joined ended without doing so.
pub(super) fn recover() {
    let Some(path) = marker_path() else {
        return;
    };
    let Some(marker) = Marker::read(&path) else {
        return;
    };
    if marker.owner_alive() {
        return;
    }
    // Without Wi-Fi now, the marker waits for a start that has it.
    let Ok(wlan) = Wlan::open() else {
        return;
    };
    tracing::debug!(ssid = %marker.ssid, "putting back the Wi-Fi network a direct link left");
    go_back(&wlan, &marker, false);
    Marker::remove(&path);
}

/// The credentials name a group the way a phone's always is, and could
/// make a profile.
fn check(creds: &LinkCredentials) -> Result<()> {
    let printable = |s: &str| s.chars().all(|c| (' '..='~').contains(&c));
    let pass = creds.passphrase.expose();
    let ok = creds.ssid.starts_with("DIRECT-")
        && creds.ssid.len() <= 32
        && printable(&creds.ssid)
        && (8..=63).contains(&pass.len())
        && printable(pass)
        && creds.addrs.iter().any(IpAddr::is_ipv4);
    if ok {
        Ok(())
    } else {
        Err(Error::Input(
            "The other device's Wi-Fi network details aren't valid".into(),
        ))
    }
}

/// A WPA2-Personal profile for the group, used once and never saved.
fn profile_xml(ssid: &str, passphrase: &str) -> Zeroizing<String> {
    // Reserved up front, so the passphrase is never left behind in a
    // buffer that grew.
    let mut xml = Zeroizing::new(String::with_capacity(1024));
    let hex: String = ssid.bytes().map(|b| format!("{b:02X}")).collect();
    xml.push_str(concat!(
        r#"<?xml version="1.0"?>"#,
        "\n",
        r#"<WLANProfile xmlns="http://www.microsoft.com/networking/WLAN/profile/v1">"#,
        "\n<name>",
    ));
    escape_into(&mut xml, ssid);
    xml.push_str("</name>\n<SSIDConfig><SSID><hex>");
    xml.push_str(&hex);
    xml.push_str("</hex><name>");
    escape_into(&mut xml, ssid);
    xml.push_str(concat!(
        "</name></SSID></SSIDConfig>\n",
        "<connectionType>ESS</connectionType>\n",
        "<connectionMode>manual</connectionMode>\n",
        "<MSM><security>\n",
        "<authEncryption><authentication>WPA2PSK</authentication>",
        "<encryption>AES</encryption><useOneX>false</useOneX></authEncryption>\n",
        "<sharedKey><keyType>passPhrase</keyType><protected>false</protected><keyMaterial>",
    ));
    escape_into(&mut xml, passphrase);
    xml.push_str("</keyMaterial></sharedKey>\n</security></MSM>\n</WLANProfile>\n");
    xml
}

fn escape_into(out: &mut String, s: &str) {
    for c in s.chars() {
        match c {
            '&' => out.push_str("&amp;"),
            '<' => out.push_str("&lt;"),
            '>' => out.push_str("&gt;"),
            '"' => out.push_str("&quot;"),
            '\'' => out.push_str("&apos;"),
            c => out.push(c),
        }
    }
}

/// Whether an attempt is over without the PC on the group: the adapter is
/// idle, or Windows says it is on another network.
fn stuck(wlan: &Wlan, guid: &GUID, ssid: &str) -> bool {
    match wlan.interface(guid) {
        Some(i) if i.state == wlan_interface_state_disconnected => true,
        Some(i) if i.connected() => wlan
            .connection(guid)
            .is_some_and(|c| c.ssid != ssid.as_bytes()),
        _ => false,
    }
}

/// The PC's address on the group, once it has one: an address facing the
/// host's, on the group's network if Windows says which, or else one it
/// didn't have `before`.
fn joined(
    wlan: &Wlan,
    guid: &GUID,
    creds: &LinkCredentials,
    before: &[Ipv4Addr],
) -> Option<Ipv4Addr> {
    if !wlan.interface(guid)?.connected() {
        return None;
    }
    let ours = wlan
        .connection(guid)
        .map(|c| c.ssid == creds.ssid.as_bytes());
    if ours == Some(false) {
        return None;
    }
    let ip = adapters::address_towards(&adapters::adapters(), &guid_str(guid), &creds.addrs)?;
    (ours == Some(true) || !before.contains(&ip)).then_some(ip)
}

/// Back to the network in the marker. `leaving` is this process's own
/// teardown, whose connect may still be under way; after a crash, only a
/// group the PC is still on, or an adapter left idle, is put back.
fn go_back(wlan: &Wlan, marker: &Marker, leaving: bool) {
    let Ok(guid) = GUID::try_from(marker.interface.as_str()) else {
        return;
    };
    let Some(iface) = wlan.interface(&guid) else {
        return;
    };
    let on_group = match wlan.connection(&guid) {
        Some(c) => c.ssid == marker.ssid.as_bytes(),
        None => {
            iface.connected()
                && adapters::address_towards(
                    &adapters::adapters(),
                    &marker.interface,
                    &marker.hosts,
                )
                .is_some()
        }
    };
    let idle = if leaving {
        !iface.connected()
    } else {
        iface.state == wlan_interface_state_disconnected && marker.previous.is_some()
    };
    if !on_group && !idle {
        return;
    }
    let reconnected = marker
        .previous
        .as_deref()
        .is_some_and(|p| wlan.connect_profile(&guid, p).is_ok());
    if !reconnected && let Err(e) = wlan.disconnect(&guid) {
        tracing::debug!("leaving the direct Wi-Fi network: {e}");
    }
}

/// The group this PC joined. Dropping it puts the PC back on its network.
struct Station {
    leave: Leave,
    local: Ipv4Addr,
    info: LinkInfo,
}

impl JoinedLink for Station {
    fn local_ips(&self) -> Vec<IpAddr> {
        vec![self.local.into()]
    }

    fn info(&self) -> LinkInfo {
        self.info.clone()
    }

    fn close(mut self: Box<Self>) -> BoxFut<'static, ()> {
        Box::pin(async move {
            let _ = tokio::task::spawn_blocking(move || self.leave.run()).await;
        })
    }
}

/// Puts the PC back on its network once, on close, on drop, or when a join
/// fails or is dropped part way.
struct Leave {
    guid: GUID,
    marker: Marker,
    path: PathBuf,
    /// A connect to the group was made.
    switched: bool,
    done: bool,
    /// Let go of after `run`, once the marker is settled.
    _joining: Joining,
}

/// Held by the one `Station` join this process may have going.
static JOINING: AtomicBool = AtomicBool::new(false);

struct Joining(());

impl Joining {
    fn take() -> Option<Joining> {
        JOINING
            .compare_exchange(false, true, Ordering::AcqRel, Ordering::Acquire)
            .ok()
            .map(|_| Joining(()))
    }
}

impl Drop for Joining {
    fn drop(&mut self) {
        JOINING.store(false, Ordering::Release);
    }
}

impl Leave {
    fn run(&mut self) {
        if std::mem::replace(&mut self.done, true) {
            return;
        }
        if self.switched {
            let started = std::time::Instant::now();
            match Wlan::open() {
                Ok(wlan) => {
                    go_back(&wlan, &self.marker, true);
                    tracing::info!(
                        previous = ?self.marker.previous,
                        ms = started.elapsed().as_millis() as u64,
                        "left the other device's Wi-Fi network"
                    );
                }
                Err(e) => {
                    // The marker stays for the next start.
                    tracing::debug!(guid = ?self.guid, "can't put the Wi-Fi network back: {e}");
                    return;
                }
            }
        }
        Marker::remove(&self.path);
    }
}

impl Drop for Leave {
    fn drop(&mut self) {
        self.run();
    }
}

fn marker_path() -> Option<PathBuf> {
    Settings::default_dir().map(|d| d.join(MARKER))
}

/// What a `Station` join changed, written before it changes it.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
struct Marker {
    /// The process that joined, and when it started, which tells it apart
    /// from a later one that got the same id.
    pid: u32,
    started: u64,
    /// The Wi-Fi adapter's GUID.
    interface: String,
    /// The group joined, and the host's addresses on it.
    ssid: String,
    hosts: Vec<IpAddr>,
    /// The saved profile the adapter was connected with before, if any.
    previous: Option<String>,
}

impl Marker {
    fn new(guid: &GUID, creds: &LinkCredentials, previous: Option<String>) -> Marker {
        // SAFETY: the pseudo handle for this process needs no closing.
        let (pid, started) = unsafe { (GetCurrentProcessId(), started(GetCurrentProcess())) };
        Marker {
            pid,
            started: started.unwrap_or_default(),
            interface: guid_str(guid),
            ssid: creds.ssid.clone(),
            hosts: creds.addrs.clone(),
            previous,
        }
    }

    fn read(path: &Path) -> Option<Marker> {
        let text = std::fs::read_to_string(path).ok()?;
        match serde_json::from_str(&text) {
            Ok(marker) => Some(marker),
            Err(e) => {
                tracing::debug!("dropping an unreadable direct-link marker: {e}");
                Marker::remove(path);
                None
            }
        }
    }

    fn write(&self, path: &Path) -> io::Result<()> {
        if let Some(dir) = path.parent() {
            std::fs::create_dir_all(dir)?;
        }
        let tmp = path.with_extension("json.tmp");
        std::fs::write(&tmp, serde_json::to_vec(self).map_err(io::Error::other)?)?;
        std::fs::rename(&tmp, path)
    }

    fn remove(path: &Path) {
        if let Err(e) = std::fs::remove_file(path)
            && e.kind() != io::ErrorKind::NotFound
        {
            tracing::debug!("removing the direct-link marker: {e}");
        }
    }

    /// Whether the process that wrote it is still running.
    fn owner_alive(&self) -> bool {
        // SAFETY: the handle is checked, used for two queries and closed.
        unsafe {
            let Ok(process) = OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, false, self.pid)
            else {
                return false;
            };
            let mut code = 0u32;
            let running =
                GetExitCodeProcess(process, &mut code).is_ok() && code == STILL_ACTIVE.0 as u32;
            let same = started(process) == Some(self.started);
            let _ = CloseHandle(process);
            running && same
        }
    }
}

/// When a process started, in Windows file time.
///
/// # Safety
/// `process` is a valid process handle with query access.
unsafe fn started(process: HANDLE) -> Option<u64> {
    let mut created = FILETIME::default();
    let (mut exited, mut kernel, mut user) = (created, created, created);
    // SAFETY: four out-pointers to locals.
    unsafe { GetProcessTimes(process, &mut created, &mut exited, &mut kernel, &mut user) }.ok()?;
    let FILETIME {
        dwLowDateTime: low,
        dwHighDateTime: high,
    } = created;
    Some(u64::from(high) << 32 | u64::from(low))
}

#[cfg(test)]
mod tests {
    use super::*;
    use rusp_core::direct::{Band, Secret};

    fn creds(ssid: &str, pass: &str) -> LinkCredentials {
        LinkCredentials {
            ssid: ssid.into(),
            passphrase: Secret::new(pass.into()),
            band: Band::FiveGhz,
            freq_mhz: Some(5220),
            addrs: vec!["192.168.49.1".parse().unwrap()],
            port: 41_000,
            owner_name: None,
            owner_addr: None,
        }
    }

    #[test]
    fn only_groups_with_usable_credentials_are_joined() {
        assert!(check(&creds("DIRECT-ab12345678", "Zq81pLmN0aBcDeFgHiJkLmNo")).is_ok());
        for (ssid, pass) in [
            ("HomeWifi", "Zq81pLmN0aBcDeFgHiJkLmNo"),
            ("DIRECT-ab12345678", "short"),
            ("DIRECT-ab12345678", &"x".repeat(64)),
            ("DIRECT-ab12345678", "tab\there!"),
            (
                &format!("DIRECT-{}", "x".repeat(30)),
                "Zq81pLmN0aBcDeFgHiJkLmNo",
            ),
            ("DIRECT-ab\u{e9}", "Zq81pLmN0aBcDeFgHiJkLmNo"),
        ] {
            let err = check(&creds(ssid, pass)).unwrap_err().to_string();
            assert!(!err.contains(pass), "{err}");
        }
        let mut no_address = creds("DIRECT-ab12345678", "Zq81pLmN0aBcDeFgHiJkLmNo");
        no_address.addrs = vec!["fe80::1".parse().unwrap()];
        assert!(check(&no_address).is_err());
    }

    #[test]
    fn the_profile_is_wpa2_personal_and_escaped() {
        let xml = profile_xml("DIRECT-a&<b>", "pa\"ss'word<&>");
        assert!(
            xml.contains("<name>DIRECT-a&amp;&lt;b&gt;</name>"),
            "{}",
            *xml
        );
        assert!(
            xml.contains("<hex>4449524543542D61263C623E</hex>"),
            "{}",
            *xml
        );
        assert!(xml.contains("<keyMaterial>pa&quot;ss&apos;word&lt;&amp;&gt;</keyMaterial>"));
        assert!(xml.contains("<authentication>WPA2PSK</authentication>"));
        assert!(xml.contains("<encryption>AES</encryption>"));
        assert!(xml.contains("<connectionMode>manual</connectionMode>"));
        assert!(xml.starts_with("<?xml version=\"1.0\"?>\n<WLANProfile"));
        assert!(xml.ends_with("</WLANProfile>\n"));
        // Every tag that opens closes.
        for tag in [
            "WLANProfile",
            "SSIDConfig",
            "SSID",
            "MSM",
            "security",
            "authEncryption",
            "sharedKey",
        ] {
            assert_eq!(
                xml.matches(&format!("<{tag}>")).count() + xml.matches(&format!("<{tag} ")).count(),
                xml.matches(&format!("</{tag}>")).count(),
                "{tag}"
            );
        }
    }

    #[test]
    fn markers_round_trip_and_name_their_process() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("sub").join(MARKER);
        assert_eq!(Marker::read(&path), None);
        let guid = GUID::try_from("D60D6A9A-5325-414D-A2B9-B0AF9298AF43").unwrap();
        let marker = Marker::new(
            &guid,
            &creds("DIRECT-ab12345678", "Zq81pLmN0aBcDeFgHiJkLmNo"),
            Some("Home".into()),
        );
        marker.write(&path).unwrap();
        let back = Marker::read(&path).unwrap();
        assert_eq!(back, marker);
        assert_eq!(back.interface, "D60D6A9A-5325-414D-A2B9-B0AF9298AF43");
        assert_eq!(back.hosts, vec!["192.168.49.1".parse::<IpAddr>().unwrap()]);
        let text = std::fs::read_to_string(&path).unwrap();
        assert!(!text.contains("Zq81pLmN0aBcDeFgHiJkLmNo"), "{text}");

        assert!(back.owner_alive(), "this process is running");
        let reused = Marker {
            started: back.started + 1,
            ..back.clone()
        };
        assert!(!reused.owner_alive(), "a later process with the same id");
        let gone = Marker {
            pid: u32::MAX - 3,
            ..back
        };
        assert!(!gone.owner_alive());

        Marker::remove(&path);
        assert!(!path.exists());
        Marker::remove(&path);
    }

    #[test]
    fn unreadable_markers_are_dropped() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join(MARKER);
        std::fs::write(&path, "{not json").unwrap();
        assert_eq!(Marker::read(&path), None);
        assert!(!path.exists());
    }
}
