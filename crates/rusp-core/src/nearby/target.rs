//! The QR code a receiving device shows, which a phone scans to send to it.
//!
//! ```text
//! RUSPR1:<TARGET>[:<INVITE>]
//! TARGET  flags:u8  platform:u8  key[32]  tag[4]  caps:u8  n:u8  ipv4[4]×n  name (≤ 48 B)
//! ```
//!
//! all of it base32 in capitals, so the QR code stays in its compact
//! alphanumeric mode, and read in any case. The key names the device: the
//! sender looks for it by key on the addresses listed and over Bluetooth by
//! its tag, and the handshake must then prove that key. The invite, when
//! there is one, is a network the device brought up for a phone that shares
//! none with it ([`Invite`]).
//!
//! The rest is only a hint and never trusted. A stale tag or address just
//! finds nothing, and the user scans again.

use std::net::Ipv4Addr;

use super::Shared;
use super::advert::{Caps, Tag};
use super::presence::{self, interfaces};
use crate::direct::Invite;
use crate::direct::invite::{Reader, base32, unbase32};
use crate::identity::{NAME_BYTES, PublicKey, sanitize_name};
use crate::protocol::Platform;

/// What a receiving device's QR code starts with.
pub const PREFIX: &str = "RUSPR1:";
/// Addresses a QR code lists at most.
const MAX_ADDRS: usize = 4;
/// Bytes before the addresses.
const HEAD: usize = 40;

/// A device to send to, as its QR code describes it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Target {
    pub(crate) key: PublicKey,
    pub(crate) platform: Platform,
    pub(crate) tag: Tag,
    pub(crate) caps: Caps,
    pub(crate) addrs: Vec<Ipv4Addr>,
    pub(crate) name: String,
    pub(crate) invite: Option<Invite>,
}

impl Target {
    /// What the device calls itself.
    pub fn name(&self) -> &str {
        &self.name
    }

    pub fn platform(&self) -> Platform {
        self.platform
    }

    /// The device offers a network of its own to join.
    pub fn has_invite(&self) -> bool {
        self.invite.is_some()
    }

    /// The same device without the network it offered, which goes once a
    /// transfer over it ends, for sending to it again.
    pub fn without_invite(mut self) -> Self {
        self.invite = None;
        self
    }

    /// The QR code's text.
    pub fn encode(&self) -> String {
        let name = sanitize_name(&self.name);
        let addrs = &self.addrs[..self.addrs.len().min(MAX_ADDRS)];
        let mut b = Vec::with_capacity(HEAD + 4 * addrs.len() + name.len());
        b.push(0);
        b.push(presence::platform_byte(self.platform));
        b.extend_from_slice(&self.key);
        b.extend_from_slice(&self.tag);
        let caps = Caps {
            busy: false,
            known_only: false,
            ..self.caps
        };
        b.push(caps.to_byte());
        b.push(addrs.len() as u8);
        for a in addrs {
            b.extend_from_slice(&a.octets());
        }
        b.extend_from_slice(name.as_bytes());
        let mut text = format!("{PREFIX}{}", base32(&b));
        if let Some(invite) = &self.invite {
            text.push(':');
            text.push_str(invite.encode().expose());
        }
        text
    }

    /// Read a receiving device's QR code. `None` if it isn't one, or is
    /// damaged.
    pub fn decode(text: &str) -> Option<Target> {
        let text = text.trim();
        let rest = text
            .get(..PREFIX.len())
            .filter(|p| p.eq_ignore_ascii_case(PREFIX))
            .map(|_| &text[PREFIX.len()..])?;
        let (target, invite) = match rest.split_once(':') {
            Some((t, i)) => (t, Some(Invite::decode(i)?)),
            None => (rest, None),
        };
        let mut bytes = unbase32(target)?;
        let mut r = Reader(&mut bytes[..]);
        let _flags = r.u8()?;
        let platform = presence::platform_of(r.u8()?);
        let key: PublicKey = r.take(32)?.try_into().ok()?;
        if key == [0; 32] {
            return None;
        }
        let tag: Tag = r.take(4)?.try_into().ok()?;
        let caps = Caps {
            busy: false,
            known_only: false,
            ..Caps::from_byte(r.u8()?)
        };
        let n = usize::from(r.u8()?);
        if n > MAX_ADDRS {
            return None;
        }
        let addrs = r
            .take(4 * n)?
            .as_chunks::<4>()
            .0
            .iter()
            .map(|&a| Ipv4Addr::from(a))
            .collect();
        if r.0.len() > NAME_BYTES {
            return None;
        }
        let name = sanitize_name(std::str::from_utf8(r.0).ok()?);
        Some(Target {
            key,
            platform,
            tag,
            caps,
            addrs,
            name,
            invite,
        })
    }
}

/// The addresses a QR code lists: the private networks this device is on,
/// home networks first.
pub(crate) fn qr_addrs(shared: &Shared) -> Vec<Ipv4Addr> {
    rank(interfaces(shared.loopback).iter().map(|i| i.ip()).collect())
}

/// Loopback (only there for tests), then 192.168/16, 10/8, 172.16/12 and
/// link-local, at most [`MAX_ADDRS`] of them.
fn rank(mut ips: Vec<Ipv4Addr>) -> Vec<Ipv4Addr> {
    let order = |ip: &Ipv4Addr| match ip.octets() {
        [127, ..] => 0,
        [192, 168, ..] => 1,
        [10, ..] => 2,
        [172, b, ..] if (16..32).contains(&b) => 3,
        [169, 254, ..] => 4,
        _ => 5,
    };
    ips.retain(|ip| order(ip) < 5);
    ips.sort_by_key(|ip| (order(ip), *ip));
    ips.dedup();
    ips.truncate(MAX_ADDRS);
    ips
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::direct::{HostKind, Secret};

    fn target() -> Target {
        Target {
            key: [7; 32],
            platform: Platform::Windows,
            tag: [1, 2, 3, 4],
            caps: Caps {
                host_paired: true,
                join_group: true,
                ..Caps::default()
            },
            addrs: vec![Ipv4Addr::new(192, 168, 1, 20), Ipv4Addr::new(10, 0, 0, 5)],
            name: "Zeph's PC".into(),
            invite: None,
        }
    }

    fn invite() -> Invite {
        Invite {
            host_kind: HostKind::WinGroup,
            ssid: "DIRECT-ab87654321".into(),
            passphrase: Secret::new("aaaaBBBBccccDDDDeeeeFFFF".into()),
            freq_mhz: None,
            owner_name: Some("zephdows".into()),
            owner_addr: None,
        }
    }

    fn alphanumeric(text: &str) -> bool {
        text.bytes()
            .all(|c| c.is_ascii_digit() || c.is_ascii_uppercase() || b" $%*+-./:".contains(&c))
    }

    #[test]
    fn targets_round_trip_in_any_case() {
        let t = target();
        let text = t.encode();
        assert!(text.starts_with(PREFIX), "{text}");
        assert_eq!(Target::decode(&text).unwrap(), t);
        assert_eq!(Target::decode(&text.to_lowercase()).unwrap(), t);
        assert_eq!(Target::decode(&format!(" {text}\n")).unwrap(), t);

        let mut with = target();
        with.invite = Some(invite());
        let text = with.encode();
        assert!(alphanumeric(&text), "{text}");
        let back = Target::decode(&text).unwrap();
        assert!(back.has_invite());
        assert_eq!(back, with);

        let mut bare = target();
        bare.addrs.clear();
        bare.name = String::new();
        bare.platform = Platform::Unknown;
        assert_eq!(Target::decode(&bare.encode()).unwrap(), bare);
    }

    #[test]
    fn the_longest_target_still_fits_a_small_qr_code() {
        let mut t = target();
        t.addrs = vec![Ipv4Addr::new(192, 168, 100, 200); 6];
        t.name = "ж".repeat(40);
        let text = t.encode();
        assert!(alphanumeric(&text), "{text}");
        assert!(text.len() <= 174, "{} characters", text.len());
        let back = Target::decode(&text).unwrap();
        assert_eq!(back.addrs.len(), 4);
        assert_eq!(back.name.len(), 48);
    }

    #[test]
    fn busy_and_known_only_never_travel() {
        let mut t = target();
        t.caps.busy = true;
        t.caps.known_only = true;
        let back = Target::decode(&t.encode()).unwrap();
        assert!(!back.caps.busy && !back.caps.known_only);
        assert!(back.caps.host_paired && back.caps.join_group);
    }

    #[test]
    fn names_are_cleaned_up_both_ways() {
        let mut t = target();
        t.name = "  Phone\u{202e}\n ".into();
        assert_eq!(Target::decode(&t.encode()).unwrap().name, "Phone");
    }

    #[test]
    fn damaged_targets_are_refused() {
        let good = target().encode();
        let bytes = |text: &str| unbase32(&text[PREFIX.len()..]).unwrap();
        let wrap = |b: &[u8]| format!("{PREFIX}{}", base32(b));
        let b = bytes(&good);
        assert!(Target::decode(&wrap(&b)).is_some());

        // Cut before the addresses end, or before the head ends.
        assert!(Target::decode(&wrap(&b[..HEAD + 3])).is_none());
        assert!(Target::decode(&wrap(&b[..HEAD - 1])).is_none());
        // Too many addresses.
        let mut many = b.clone();
        many[39] = 5;
        many.extend_from_slice(&[0; 20]);
        assert!(Target::decode(&wrap(&many)).is_none());
        // No key.
        let mut keyless = b.clone();
        keyless[2..34].fill(0);
        assert!(Target::decode(&wrap(&keyless)).is_none());
        // A name too long, or not UTF-8.
        let mut long = b[..HEAD + 8].to_vec();
        long.extend_from_slice(&[b'a'; 49]);
        assert!(Target::decode(&wrap(&long)).is_none());
        let mut broken = b[..HEAD + 8].to_vec();
        broken.extend_from_slice(&[0xff, 0xfe]);
        assert!(Target::decode(&wrap(&broken)).is_none());
        // Not base32, a broken invite, and other codes.
        assert!(Target::decode(&format!("{good}1")).is_none());
        assert!(Target::decode(&format!("{good}:NOTANINVITE1")).is_none());
        assert!(Target::decode(&format!("{good}:")).is_none());
        assert!(Target::decode("RUSPR1:").is_none());
        assert!(Target::decode("RUSP1:482913").is_none());
        assert!(Target::decode("7-apple-tree").is_none());
        assert!(Target::decode(&good.replace("RUSPR1:", "RUSPR2:")).is_none());
    }

    #[test]
    fn unknown_flags_are_ignored() {
        let good = target().encode();
        let mut b = unbase32(&good[PREFIX.len()..]).unwrap();
        b[0] = 0xff;
        let back = Target::decode(&format!("{PREFIX}{}", base32(&b))).unwrap();
        assert_eq!(back, target());
    }

    #[test]
    fn home_networks_come_first() {
        let ips = |s: &[&str]| -> Vec<Ipv4Addr> { s.iter().map(|s| s.parse().unwrap()).collect() };
        assert_eq!(
            rank(ips(&[
                "169.254.3.4",
                "172.20.0.1",
                "10.1.2.3",
                "192.168.1.20",
                "8.8.8.8",
                "172.40.0.1",
                "127.0.0.1",
            ])),
            ips(&["127.0.0.1", "192.168.1.20", "10.1.2.3", "172.20.0.1"])
        );
        assert_eq!(
            rank(ips(&["10.0.0.2", "192.168.49.1", "10.0.0.2"])),
            ips(&["192.168.49.1", "10.0.0.2"])
        );
        assert!(rank(Vec::new()).is_empty());
    }
}
