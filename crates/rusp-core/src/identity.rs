//! Who this device is to the devices around it: a long-term key, the id and
//! fingerprint derived from it, a name people recognise, and the devices the
//! user chose to remember.
//!
//! The secret key never leaves `identity.key`. Presence packets carry only an
//! 8-byte key id, and the full key is proven inside the Noise handshake. A
//! device is trusted once the user remembered it next to a check number both
//! screens showed, and a remembered key is never replaced behind the user's
//! back: a device that comes back with another key is another device until
//! the old entry is forgotten.

use std::fmt;
use std::io::{self, Write};
use std::net::IpAddr;
use std::path::{Path, PathBuf};
use std::time::{SystemTime, UNIX_EPOCH};

use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use zeroize::Zeroizing;

use crate::crypto::noise;
use crate::protocol::Platform;
use crate::util::{from_hex, to_hex};

/// This device's secret key, next to the settings.
pub const KEY_FILE: &str = "identity.key";
/// The devices the user remembered or blocked.
pub const KNOWN_FILE: &str = "known_devices.json";
/// Longest device name, in characters and in bytes.
pub const NAME_CHARS: usize = 32;
pub const NAME_BYTES: usize = 48;
/// Addresses kept per remembered device, to look for it where broadcasts don't reach.
const LAST_ADDRS: usize = 3;
const CROCKFORD: &[u8; 32] = b"0123456789ABCDEFGHJKMNPQRSTVWXYZ";

pub type PublicKey = [u8; 32];
/// What presence packets carry in place of the key.
pub type KeyId = [u8; 8];

/// This device's static X25519 key pair.
pub struct Identity {
    secret: Zeroizing<[u8; 32]>,
    public: PublicKey,
}

impl Identity {
    pub fn generate() -> Identity {
        let (secret, public) = noise::generate_keypair();
        Identity { secret, public }
    }

    /// The key in `dir`, made on first use. Only the owner can read the
    /// file on Unix.
    pub fn load_or_create(dir: &Path) -> io::Result<Identity> {
        let path = dir.join(KEY_FILE);
        match std::fs::read(&path).map(Zeroizing::new) {
            Ok(bytes) if bytes.len() == 32 => {
                let mut secret = Zeroizing::new([0u8; 32]);
                secret.copy_from_slice(&bytes);
                let public = noise::public_key(&secret);
                Ok(Identity { secret, public })
            }
            Ok(_) => Err(io::Error::new(
                io::ErrorKind::InvalidData,
                format!("{} is not a key", path.display()),
            )),
            Err(e) if e.kind() == io::ErrorKind::NotFound => {
                let id = Identity::generate();
                write_atomic(&path, id.secret.as_ref(), true)?;
                Ok(id)
            }
            Err(e) => Err(e),
        }
    }

    pub fn public(&self) -> &PublicKey {
        &self.public
    }

    pub fn key_id(&self) -> KeyId {
        key_id(&self.public)
    }

    pub fn fingerprint(&self) -> String {
        fingerprint(&self.public)
    }

    pub(crate) fn secret(&self) -> &[u8; 32] {
        &self.secret
    }
}

impl fmt::Debug for Identity {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Identity")
            .field("fingerprint", &self.fingerprint())
            .finish_non_exhaustive()
    }
}

/// `SHA-256("rusp/v2 key id" ‖ key)`, first 8 bytes.
pub fn key_id(public: &PublicKey) -> KeyId {
    let digest = Sha256::new()
        .chain_update(b"rusp/v2 key id")
        .chain_update(public)
        .finalize();
    digest[..8].try_into().expect("8 bytes")
}

/// What people compare: `K7QF-2MXD-9PJA-R4TE`, 80 bits of
/// `SHA-256("rusp/v2 device" ‖ key)` in Crockford base32.
pub fn fingerprint(public: &PublicKey) -> String {
    let digest = Sha256::new()
        .chain_update(b"rusp/v2 device")
        .chain_update(public)
        .finalize();
    let bits = digest[..10]
        .iter()
        .fold(0u128, |acc, &b| (acc << 8) | u128::from(b));
    let chars: Vec<u8> = (0..16)
        .rev()
        .map(|i| CROCKFORD[((bits >> (i * 5)) & 31) as usize])
        .collect();
    chars
        .chunks(4)
        .map(|c| std::str::from_utf8(c).expect("ASCII"))
        .collect::<Vec<_>>()
        .join("-")
}

/// Whether `query` is the start of `fingerprint`, ignoring case, dashes and
/// spaces, and reading the letters base32 leaves out as the digits they look
/// like. At least four characters, so a stray letter doesn't match.
pub fn fingerprint_matches(fingerprint: &str, query: &str) -> bool {
    let norm = |s: &str| -> String {
        s.chars()
            .filter(|c| !matches!(c, '-' | ' '))
            .map(|c| match c.to_ascii_uppercase() {
                'O' => '0',
                'I' | 'L' => '1',
                c => c,
            })
            .collect()
    };
    let query = norm(query);
    query.len() >= 4 && norm(fingerprint).starts_with(&query)
}

/// A device name fit to show: trimmed, without control characters or the
/// invisible marks that reorder text, and at most [`NAME_CHARS`] characters
/// and [`NAME_BYTES`] bytes.
pub fn sanitize_name(raw: &str) -> String {
    let bidi = |c: char| matches!(c, '\u{061C}' | '\u{200E}' | '\u{200F}' | '\u{202A}'..='\u{202E}' | '\u{2066}'..='\u{2069}');
    let clean: String = raw
        .chars()
        .filter(|&c| !c.is_control() && !bidi(c))
        .collect();
    let mut out = String::new();
    for c in clean.trim().chars().take(NAME_CHARS) {
        if out.len() + c.len_utf8() > NAME_BYTES {
            break;
        }
        out.push(c);
    }
    out.trim_end().to_string()
}

/// The name a desktop device goes by until the user picks one: its host name.
pub fn default_name() -> String {
    let name = hostname()
        .map(|h| h.split('.').next().unwrap_or_default().to_string())
        .map(|h| sanitize_name(&h))
        .unwrap_or_default();
    if name.is_empty() {
        "Rusp device".into()
    } else {
        name
    }
}

fn hostname() -> Option<String> {
    if cfg!(windows) {
        return std::env::var("COMPUTERNAME").ok();
    }
    ["/proc/sys/kernel/hostname", "/etc/hostname"]
        .iter()
        .find_map(|p| std::fs::read_to_string(p).ok())
        .or_else(|| {
            std::process::Command::new("hostname")
                .output()
                .ok()
                .and_then(|o| String::from_utf8(o.stdout).ok())
        })
        .map(|h| h.trim().to_string())
        .filter(|h| !h.is_empty())
}

fn now() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |d| d.as_secs())
}

/// Write through a temporary file and a rename, so a crash never leaves half
/// a file behind.
fn write_atomic(path: &Path, bytes: &[u8], private: bool) -> io::Result<()> {
    if let Some(dir) = path.parent() {
        std::fs::create_dir_all(dir)?;
    }
    let mut name = path.file_name().unwrap_or_default().to_os_string();
    name.push(format!(".{}.tmp", std::process::id()));
    let tmp = path.with_file_name(name);
    let mut options = std::fs::OpenOptions::new();
    options.write(true).create(true).truncate(true);
    #[cfg(unix)]
    if private {
        use std::os::unix::fs::OpenOptionsExt;
        options.mode(0o600);
    }
    #[cfg(not(unix))]
    let _ = private;
    let written = options.open(&tmp).and_then(|mut f| {
        f.write_all(bytes)?;
        f.sync_all()
    });
    match written.and_then(|()| std::fs::rename(&tmp, path)) {
        Ok(()) => Ok(()),
        Err(e) => {
            let _ = std::fs::remove_file(&tmp);
            Err(e)
        }
    }
}

/// A device the user remembered or blocked.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct KnownDevice {
    /// Its public key, hex.
    pub key: String,
    /// What it called itself when it was remembered or blocked. A name it
    /// gives itself later is only ever shown next to this one.
    pub name: String,
    /// The user's own name for it.
    pub nickname: Option<String>,
    pub platform: Platform,
    /// Unix seconds.
    pub added: u64,
    pub last_seen: u64,
    /// Where it was last reached, latest first.
    pub last_addrs: Vec<IpAddr>,
    /// Trusted: the user remembered it next to a check number. A device
    /// that is only blocked isn't.
    pub remembered: bool,
    pub auto_accept: bool,
    pub blocked: bool,
}

impl KnownDevice {
    pub fn public_key(&self) -> Option<PublicKey> {
        from_hex(&self.key)
    }

    pub fn key_id(&self) -> Option<KeyId> {
        self.public_key().map(|k| key_id(&k))
    }

    pub fn fingerprint(&self) -> String {
        self.public_key()
            .map(|k| fingerprint(&k))
            .unwrap_or_default()
    }

    /// The user's name for it, or else its own.
    pub fn display_name(&self) -> &str {
        self.nickname
            .as_deref()
            .filter(|n| !n.is_empty())
            .unwrap_or(&self.name)
    }

    /// Whether `name` is its own name or the user's name for it, ignoring case.
    pub fn goes_by(&self, name: &str) -> bool {
        let name = name.trim();
        !name.is_empty()
            && (self.name.trim().eq_ignore_ascii_case(name)
                || self
                    .nickname
                    .as_deref()
                    .is_some_and(|n| n.trim().eq_ignore_ascii_case(name)))
    }
}

#[derive(Default, Serialize, Deserialize)]
#[serde(default)]
struct KnownFile {
    devices: Vec<KnownDevice>,
}

/// `known_devices.json`, kept in memory and written back on every change
/// the caller saves. The app, the CLI and the terminal UI share the file, so
/// one that keeps the list for long reads it again with
/// [`refresh`](Self::refresh) before going by it or changing it.
#[derive(Debug, Default)]
pub struct KnownDevices {
    path: Option<PathBuf>,
    devices: Vec<KnownDevice>,
    /// The file as last read or written here; `None` while there is none.
    file: Option<Vec<u8>>,
}

impl KnownDevices {
    /// A list that is never saved, for tests and one-off tools.
    pub fn in_memory() -> KnownDevices {
        KnownDevices::default()
    }

    /// The list in `dir`; empty if there is none yet.
    pub fn load(dir: &Path) -> io::Result<KnownDevices> {
        let mut known = KnownDevices {
            path: Some(dir.join(KNOWN_FILE)),
            ..KnownDevices::default()
        };
        known.refresh()?;
        Ok(known)
    }

    /// Read the file again if it changed since it was last read or written
    /// here. A file that can't be read leaves the list as it was.
    pub fn refresh(&mut self) -> io::Result<()> {
        let Some(path) = &self.path else {
            return Ok(());
        };
        let bytes = match std::fs::read(path) {
            Ok(bytes) => Some(bytes),
            Err(e) if e.kind() == io::ErrorKind::NotFound => None,
            Err(e) => return Err(e),
        };
        if bytes == self.file {
            return Ok(());
        }
        self.devices = match &bytes {
            Some(b) => {
                serde_json::from_slice::<KnownFile>(b)
                    .map_err(|e| io::Error::new(io::ErrorKind::InvalidData, e))?
                    .devices
            }
            None => Vec::new(),
        };
        self.file = bytes;
        Ok(())
    }

    pub fn save(&mut self) -> io::Result<()> {
        let Some(path) = &self.path else {
            return Ok(());
        };
        let json = serde_json::to_vec_pretty(&KnownFile {
            devices: self.devices.clone(),
        })
        .map_err(io::Error::other)?;
        write_atomic(path, &json, false)?;
        self.file = Some(json);
        Ok(())
    }

    pub fn list(&self) -> &[KnownDevice] {
        &self.devices
    }

    pub fn get(&self, key: &PublicKey) -> Option<&KnownDevice> {
        let hex = to_hex(key);
        self.devices.iter().find(|d| d.key == hex)
    }

    fn get_mut(&mut self, key: &PublicKey) -> Option<&mut KnownDevice> {
        let hex = to_hex(key);
        self.devices.iter_mut().find(|d| d.key == hex)
    }

    /// Whether the user remembered this key.
    pub fn is_remembered(&self, key: &PublicKey) -> bool {
        self.get(key).is_some_and(|d| d.remembered)
    }

    pub fn is_blocked(&self, key: &PublicKey) -> bool {
        self.get(key).is_some_and(|d| d.blocked)
    }

    /// The remembered device a presence packet's key id points at.
    pub fn by_key_id(&self, id: &KeyId) -> Option<&KnownDevice> {
        self.devices
            .iter()
            .find(|d| d.remembered && d.key_id().as_ref() == Some(id))
    }

    /// A remembered device, other than `key`, that goes by `name`: a new
    /// key under a familiar name is a warning sign.
    pub fn name_clash(&self, key: &PublicKey, name: &str) -> Option<&KnownDevice> {
        let hex = to_hex(key);
        self.devices
            .iter()
            .find(|d| d.remembered && d.key != hex && d.goes_by(name))
    }

    /// Remembered devices whose name or nickname is `query`, or whose
    /// fingerprint starts with it.
    pub fn search(&self, query: &str) -> Vec<&KnownDevice> {
        self.devices
            .iter()
            .filter(|d| d.goes_by(query) || fingerprint_matches(&d.fingerprint(), query))
            .collect()
    }

    /// Trust `key` from now on. Refused (false) while another remembered
    /// device goes by the same name, which the user forgets first.
    pub fn remember(
        &mut self,
        key: &PublicKey,
        name: &str,
        platform: Platform,
        addr: Option<IpAddr>,
    ) -> bool {
        if self.name_clash(key, name).is_some() {
            return false;
        }
        let now = now();
        if self.get(key).is_none() {
            self.devices.push(KnownDevice {
                key: to_hex(key),
                added: now,
                ..KnownDevice::default()
            });
        }
        let d = self.get_mut(key).expect("just added");
        d.remembered = true;
        d.blocked = false;
        d.name = name.to_string();
        d.platform = platform;
        d.last_seen = now;
        if let Some(ip) = addr {
            add_addr(&mut d.last_addrs, ip);
        }
        true
    }

    /// Note that a remembered device was just reached at `addr`. It keeps
    /// the name it was remembered under whatever it calls itself now, so it
    /// can't take on another remembered device's name.
    pub fn seen(&mut self, key: &PublicKey, platform: Platform, addr: IpAddr) {
        if let Some(d) = self.get_mut(key).filter(|d| d.remembered) {
            d.platform = platform;
            d.last_seen = now();
            add_addr(&mut d.last_addrs, addr);
        }
    }

    /// Give a device the user's own name; an empty one goes back to its own.
    pub fn rename(&mut self, key: &PublicKey, nickname: &str) -> bool {
        let nickname = sanitize_name(nickname);
        match self.get_mut(key) {
            Some(d) => {
                d.nickname = Some(nickname).filter(|n| !n.is_empty());
                true
            }
            None => false,
        }
    }

    pub fn forget(&mut self, key: &PublicKey) -> bool {
        let before = self.devices.len();
        let hex = to_hex(key);
        self.devices.retain(|d| d.key != hex);
        self.devices.len() != before
    }

    /// Never ask about this device again. It needn't be remembered.
    pub fn block(&mut self, key: &PublicKey, name: &str, platform: Platform) {
        if self.get(key).is_none() {
            self.devices.push(KnownDevice {
                key: to_hex(key),
                name: name.to_string(),
                platform,
                added: now(),
                ..KnownDevice::default()
            });
        }
        let d = self.get_mut(key).expect("just added");
        d.blocked = true;
        d.auto_accept = false;
    }

    /// Lift a block. A device that was only blocked is gone from the list
    /// afterwards, not trusted.
    pub fn unblock(&mut self, key: &PublicKey) -> bool {
        let Some(d) = self.get_mut(key) else {
            return false;
        };
        d.blocked = false;
        if !d.remembered {
            self.forget(key);
        }
        true
    }

    /// Accept from a remembered device without asking.
    pub fn set_auto_accept(&mut self, key: &PublicKey, on: bool) -> bool {
        match self.get_mut(key).filter(|d| d.remembered && !d.blocked) {
            Some(d) => {
                d.auto_accept = on;
                true
            }
            None => false,
        }
    }
}

fn add_addr(addrs: &mut Vec<IpAddr>, ip: IpAddr) {
    addrs.retain(|a| *a != ip);
    addrs.insert(0, ip);
    addrs.truncate(LAST_ADDRS);
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn identity_is_made_once_and_kept() {
        let dir = tempfile::tempdir().unwrap();
        let a = Identity::load_or_create(dir.path()).unwrap();
        let b = Identity::load_or_create(dir.path()).unwrap();
        assert_eq!(a.public(), b.public());
        assert_eq!(a.fingerprint(), b.fingerprint());
        assert_eq!(std::fs::read(dir.path().join(KEY_FILE)).unwrap().len(), 32);
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let mode = std::fs::metadata(dir.path().join(KEY_FILE))
                .unwrap()
                .permissions()
                .mode();
            assert_eq!(mode & 0o777, 0o600);
        }
        assert_ne!(Identity::generate().public(), a.public());
        // No stray temporary files.
        assert_eq!(std::fs::read_dir(dir.path()).unwrap().count(), 1);

        std::fs::write(dir.path().join(KEY_FILE), b"short").unwrap();
        assert!(Identity::load_or_create(dir.path()).is_err());
        assert!(!format!("{a:?}").contains(&to_hex(a.secret().as_ref())));
    }

    #[test]
    fn fingerprints_look_right_and_match_prefixes() {
        let id = Identity::generate();
        let fp = id.fingerprint();
        assert_eq!(fp.len(), 19, "{fp}");
        assert_eq!(fp.matches('-').count(), 3);
        assert!(
            fp.chars()
                .all(|c| c == '-' || CROCKFORD.contains(&(c as u8)))
        );
        assert_eq!(fingerprint(&[0; 32]), fingerprint(&[0; 32]));
        assert_ne!(fingerprint(&[0; 32]), fingerprint(&[1; 32]));

        assert!(fingerprint_matches("K7QF-2MXD-9PJA-R4TE", "k7qf"));
        assert!(fingerprint_matches("K7QF-2MXD-9PJA-R4TE", "K7QF-2M"));
        assert!(fingerprint_matches("K7QF-1MXD-0PJA-R4TE", "k7qfLmxdo"));
        assert!(!fingerprint_matches("K7QF-2MXD-9PJA-R4TE", "K7Q"));
        assert!(!fingerprint_matches("K7QF-2MXD-9PJA-R4TE", "K7QX"));
        assert_ne!(key_id(&[0; 32]), key_id(&[1; 32]));
    }

    #[test]
    fn names_are_cleaned_up() {
        assert_eq!(sanitize_name("  TringyTrongy's PC \n"), "TringyTrongy's PC");
        assert_eq!(sanitize_name("evil\u{202E}gnp.exe"), "evilgnp.exe");
        assert_eq!(sanitize_name("a\u{2066}b\u{200F}c\u{0007}"), "abc");
        assert_eq!(sanitize_name(&"x".repeat(40)).len(), NAME_CHARS);
        // 16 three-byte characters fill the byte budget before the character one.
        let wide = sanitize_name(&"\u{4e2d}".repeat(30));
        assert_eq!(wide.chars().count(), 16);
        assert!(wide.len() <= NAME_BYTES);
        assert_eq!(sanitize_name("\u{202E}\u{2066}  "), "");
        assert!(!default_name().is_empty());
    }

    #[test]
    fn remembering_blocking_and_forgetting() {
        let dir = tempfile::tempdir().unwrap();
        let mut known = KnownDevices::load(dir.path()).unwrap();
        let (a, b, c) = ([1u8; 32], [2u8; 32], [3u8; 32]);
        let ip: IpAddr = "192.168.1.9".parse().unwrap();
        assert!(known.remember(&a, "TringyTrongy's Phone", Platform::Android, Some(ip)));
        assert!(known.is_remembered(&a));
        assert_eq!(
            known.by_key_id(&key_id(&a)).unwrap().name,
            "TringyTrongy's Phone"
        );

        // Another key under the same name is a clash, and can't be remembered.
        assert!(known.name_clash(&b, "tringytrongy's phone ").is_some());
        assert!(known.name_clash(&a, "TringyTrongy's Phone").is_none());
        assert!(!known.remember(&b, "TringyTrongy's Phone", Platform::Android, None));
        assert!(!known.is_remembered(&b));

        assert!(known.rename(&a, "Phone"));
        assert_eq!(known.get(&a).unwrap().display_name(), "Phone");
        assert!(known.name_clash(&b, "phone").is_some());
        assert_eq!(known.search("phone").len(), 1);
        let fp = fingerprint(&a);
        assert_eq!(known.search(&fp[..6]).len(), 1);

        for n in 0..5u8 {
            known.seen(&a, Platform::Android, IpAddr::from([10, 0, 0, n]));
        }
        assert_eq!(known.get(&a).unwrap().last_addrs.len(), LAST_ADDRS);
        assert_eq!(
            known.get(&a).unwrap().last_addrs[0],
            IpAddr::from([10, 0, 0, 4])
        );
        // Devices that aren't remembered aren't tracked.
        known.seen(&c, Platform::Linux, ip);
        assert!(known.get(&c).is_none());

        assert!(known.set_auto_accept(&a, true));
        assert!(!known.set_auto_accept(&c, true));

        // Blocking a stranger records it without trusting it; unblocking drops it.
        known.block(&c, "Spammer", Platform::Windows);
        assert!(known.is_blocked(&c) && !known.is_remembered(&c));
        assert!(known.unblock(&c));
        assert!(known.get(&c).is_none());
        // Blocking a remembered device keeps it remembered, and off auto-accept.
        known.block(&a, "", Platform::Android);
        assert!(known.is_blocked(&a) && known.is_remembered(&a));
        assert!(!known.get(&a).unwrap().auto_accept);
        assert!(known.by_key_id(&key_id(&a)).is_some());
        known.unblock(&a);
        assert!(known.is_remembered(&a) && !known.is_blocked(&a));

        known.save().unwrap();
        let back = KnownDevices::load(dir.path()).unwrap();
        assert_eq!(back.list(), known.list());
        assert!(known.forget(&a));
        assert!(!known.forget(&a));
        known.save().unwrap();
        assert!(KnownDevices::load(dir.path()).unwrap().list().is_empty());
        let files: Vec<_> = std::fs::read_dir(dir.path()).unwrap().collect();
        assert_eq!(files.len(), 1);
    }

    #[test]
    fn another_process_changing_the_file_is_noticed() {
        let dir = tempfile::tempdir().unwrap();
        let mut app = KnownDevices::load(dir.path()).unwrap();
        app.remember(&[1; 32], "Phone", Platform::Android, None);
        app.save().unwrap();

        // `rusp devices` in a terminal while the app runs.
        let mut cli = KnownDevices::load(dir.path()).unwrap();
        cli.block(&[2; 32], "Spam", Platform::Linux);
        assert!(cli.forget(&[1; 32]));
        cli.save().unwrap();

        assert!(app.is_remembered(&[1; 32]));
        app.refresh().unwrap();
        assert!(!app.is_remembered(&[1; 32]) && app.is_blocked(&[2; 32]));
        app.refresh().unwrap();
        assert_eq!(app.list(), cli.list());

        // A file that can't be read leaves the list alone.
        std::fs::write(dir.path().join(KNOWN_FILE), b"not json").unwrap();
        assert!(app.refresh().is_err());
        assert!(app.is_blocked(&[2; 32]));
        std::fs::remove_file(dir.path().join(KNOWN_FILE)).unwrap();
        app.refresh().unwrap();
        assert!(app.list().is_empty());
    }

    #[test]
    fn a_remembered_device_keeps_its_name() {
        let mut known = KnownDevices::in_memory();
        let (alice, bob) = ([1u8; 32], [2u8; 32]);
        let ip: IpAddr = "192.168.1.9".parse().unwrap();
        known.remember(&alice, "Alice-PC", Platform::Windows, None);
        known.remember(&bob, "Bob's Phone", Platform::Android, None);
        // Bob's phone renames itself after Alice's PC, and sends again.
        known.seen(&bob, Platform::Android, ip);
        assert_eq!(known.get(&bob).unwrap().display_name(), "Bob's Phone");
        assert!(known.name_clash(&bob, "Alice-PC").is_some());
    }

    #[test]
    fn old_and_partial_files_load() {
        let dir = tempfile::tempdir().unwrap();
        std::fs::write(
            dir.path().join(KNOWN_FILE),
            br#"{"devices":[{"key":"0101010101010101010101010101010101010101010101010101010101010101","name":"PC","remembered":true,"future_field":1}]}"#,
        )
        .unwrap();
        let known = KnownDevices::load(dir.path()).unwrap();
        assert!(known.is_remembered(&[1; 32]));
        assert_eq!(known.list()[0].platform, Platform::Unknown);
        std::fs::write(dir.path().join(KNOWN_FILE), b"not json").unwrap();
        assert!(KnownDevices::load(dir.path()).is_err());
    }
}
