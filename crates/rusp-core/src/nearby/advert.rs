//! Nearby over Bluetooth LE, for devices that share no network.
//!
//! A visible device also advertises itself over Bluetooth LE, and a scan
//! also listens there, so a device on another network, or none, still shows
//! up in the list. Bluetooth only finds the device: tapping it brings up a
//! Wi-Fi Direct network between the two, and on that network the usual
//! presence, handshake and transfer run unchanged.
//!
//! Adverts are manufacturer data under company id `0xFFFF`, the id set aside
//! for testing, at most [`MAX_ADVERT`] bytes so they fit a legacy advert
//! next to its flags:
//!
//! ```text
//! PRESENCE  "RB" ver<<4|0  tag[4]  platform:u8  caps:u8  name (≤ 15 B, UTF-8)
//! JOIN      "RB" ver<<4|1  target[4]  network…
//!             WfdGroup: 0  freq:u16  seed[12]
//!             WinGroup: 1  owner name (≤ 15 B)   or  2  owner address[6]
//! HOST      "RB" ver<<4|2  target[4]  from[4]  caps:u8
//! ```
//!
//! The tag is the first four bytes of the device's presence instance, which
//! is random per start, so an advert says nothing that outlives the app
//! being open. `JOIN` asks the target to join the sender's network; `HOST`
//! asks it to bring one up and answer with a `JOIN` to `from`. The network's
//! name and passphrase come from the seed ([`seed_credentials`]).
//!
//! Some PCs' Bluetooth can scan but not advertise. Such a PC hands its
//! advert to the devices it hears instead: it writes the same bytes to the
//! [`GATT_ADVERT`] characteristic of their [`GATT_SERVICE`], which phones
//! run while they use the radio, and a write counts as an advert heard
//! ([`accept_write`]).
//!
//! Like presence packets, adverts are never trusted: anyone nearby can send
//! them. They only lead to a network on which the device still proves its
//! key in the handshake, and the user still sees the check number.

use sha2::{Digest, Sha256};

use super::presence::Instance;
use crate::direct::{Band, HostKind, LinkCredentials, Secret};
use crate::protocol::Platform;

/// The company id adverts are filed under: the one reserved for testing.
pub const COMPANY_ID: u16 = 0xFFFF;
/// What every advert's data starts with, for scan filters.
pub const MAGIC: [u8; 2] = *b"RB";
const VERSION: u8 = 1;
/// The most data an advert carries, after the company id.
pub const MAX_ADVERT: usize = 24;
/// The most of a name an advert carries.
const NAME_BYTES: usize = 15;
/// The GATT service that takes adverts written to it, for a device nearby
/// that can't advertise: `ed53af90-7bad-4ec6-bd1d-68bf0169eb48`.
pub const GATT_SERVICE: u128 = 0xed53af90_7bad_4ec6_bd1d_68bf0169eb48;
/// The service's one characteristic, `03877541-12c5-45e9-b0e4-be9e5b95269d`:
/// each write to it is an advert.
pub const GATT_ADVERT: u128 = 0x03877541_12c5_45e9_b0e4_be9e5b95269d;
/// The most a write may hold to be taken: an advert, with room to spare
/// for a later version's.
const MAX_WRITTEN: usize = MAX_ADVERT + 8;

/// Whether bytes written to [`GATT_ADVERT`] are taken as an advert heard:
/// not much longer than one, and starting with [`MAGIC`]. Anything else is
/// dropped; what is taken is still decoded strictly, like any advert.
pub fn accept_write(b: &[u8]) -> bool {
    b.len() <= MAX_WRITTEN && b.starts_with(&MAGIC)
}

/// A device's short id over Bluetooth: the start of its presence instance.
pub type Tag = [u8; 4];

pub fn tag_of(instance: &Instance) -> Tag {
    [instance[0], instance[1], instance[2], instance[3]]
}

/// What a device can do towards a link set up over Bluetooth.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct Caps {
    pub busy: bool,
    pub known_only: bool,
    /// Can bring up an Android Wi-Fi Direct group.
    pub host_group: bool,
    /// Can bring up a Windows Wi-Fi Direct network that devices pair with.
    pub host_paired: bool,
    /// Can join an Android group by name.
    pub join_group: bool,
    /// Can pair with a Windows network.
    pub join_paired: bool,
}

impl Caps {
    pub(crate) fn to_byte(self) -> u8 {
        u8::from(self.busy)
            | u8::from(self.known_only) << 1
            | u8::from(self.host_group) << 2
            | u8::from(self.host_paired) << 3
            | u8::from(self.join_group) << 4
            | u8::from(self.join_paired) << 5
    }

    pub(crate) fn from_byte(b: u8) -> Caps {
        Caps {
            busy: b & 1 != 0,
            known_only: b & 2 != 0,
            host_group: b & 4 != 0,
            host_paired: b & 8 != 0,
            join_group: b & 16 != 0,
            join_paired: b & 32 != 0,
        }
    }

    /// Who brings the network up when `self` taps `other`, and how: the
    /// tapping side hosts if the other can join that, else the other hosts
    /// if the tapping side can join that. `None` if neither works.
    pub fn plan(self, other: Caps) -> Option<(Who, HostKind)> {
        if self.host_group && other.join_group {
            Some((Who::Me, HostKind::WfdGroup))
        } else if self.host_paired && other.join_paired {
            Some((Who::Me, HostKind::WinGroup))
        } else if other.host_group && self.join_group {
            Some((Who::Them, HostKind::WfdGroup))
        } else if other.host_paired && self.join_paired {
            Some((Who::Them, HostKind::WinGroup))
        } else {
            None
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Who {
    Me,
    Them,
}

/// How to join a network brought up for a link over Bluetooth.
#[derive(Clone, PartialEq, Eq)]
pub enum Network {
    /// An Android group, named and secured from the seed.
    Group {
        freq_mhz: Option<u32>,
        seed: [u8; 12],
    },
    /// A Windows network, found by its device name.
    PairedByName(String),
    /// A Windows network, found by its device address.
    PairedByAddr([u8; 6]),
}

impl std::fmt::Debug for Network {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Network::Group { freq_mhz, .. } => f
                .debug_struct("Group")
                .field("freq_mhz", freq_mhz)
                .field("seed", &format_args!("<redacted>"))
                .finish(),
            Network::PairedByName(n) => f.debug_tuple("PairedByName").field(n).finish(),
            Network::PairedByAddr(a) => f.debug_tuple("PairedByAddr").field(a).finish(),
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Advert {
    Presence {
        tag: Tag,
        platform: Platform,
        caps: Caps,
        name: String,
    },
    Join {
        target: Tag,
        network: Network,
    },
    Host {
        target: Tag,
        from: Tag,
        /// What the asking device can join.
        caps: Caps,
    },
}

impl Advert {
    pub fn encode(&self) -> Vec<u8> {
        let mut b = Vec::with_capacity(MAX_ADVERT);
        b.extend_from_slice(&MAGIC);
        match self {
            Advert::Presence {
                tag,
                platform,
                caps,
                name,
            } => {
                b.push(VERSION << 4);
                b.extend_from_slice(tag);
                b.push(super::presence::platform_byte(*platform));
                b.push(caps.to_byte());
                b.extend_from_slice(truncate(name, NAME_BYTES).as_bytes());
            }
            Advert::Join { target, network } => {
                b.push(VERSION << 4 | 1);
                b.extend_from_slice(target);
                match network {
                    Network::Group { freq_mhz, seed } => {
                        b.push(0);
                        let freq = freq_mhz.and_then(|f| u16::try_from(f).ok()).unwrap_or(0);
                        b.extend_from_slice(&freq.to_be_bytes());
                        b.extend_from_slice(seed);
                    }
                    Network::PairedByName(name) => {
                        b.push(1);
                        b.extend_from_slice(truncate(name, NAME_BYTES).as_bytes());
                    }
                    Network::PairedByAddr(addr) => {
                        b.push(2);
                        b.extend_from_slice(addr);
                    }
                }
            }
            Advert::Host { target, from, caps } => {
                b.push(VERSION << 4 | 2);
                b.extend_from_slice(target);
                b.extend_from_slice(from);
                b.push(caps.to_byte());
            }
        }
        debug_assert!(b.len() <= MAX_ADVERT);
        b
    }

    /// Strict, like presence: anything off is no advert at all.
    pub fn decode(b: &[u8]) -> Option<Advert> {
        if b.len() > MAX_ADVERT || b.get(..2)? != MAGIC {
            return None;
        }
        let head = *b.get(2)?;
        if head >> 4 != VERSION {
            return None;
        }
        let tag = |at: usize| -> Option<Tag> { b.get(at..at + 4)?.try_into().ok() };
        match head & 15 {
            0 => {
                let name = std::str::from_utf8(b.get(9..)?).ok()?;
                Some(Advert::Presence {
                    tag: tag(3)?,
                    platform: super::presence::platform_of(*b.get(7)?),
                    caps: Caps::from_byte(*b.get(8)?),
                    name: name.to_string(),
                })
            }
            1 => {
                let target = tag(3)?;
                let rest = b.get(8..)?;
                let network = match *b.get(7)? {
                    0 if rest.len() == 14 => {
                        let freq = u16::from_be_bytes([rest[0], rest[1]]);
                        Network::Group {
                            freq_mhz: (freq != 0).then_some(u32::from(freq)),
                            seed: rest[2..].try_into().ok()?,
                        }
                    }
                    1 if !rest.is_empty() => {
                        Network::PairedByName(std::str::from_utf8(rest).ok()?.to_string())
                    }
                    2 if rest.len() == 6 => Network::PairedByAddr(rest.try_into().ok()?),
                    _ => return None,
                };
                Some(Advert::Join { target, network })
            }
            2 if b.len() == 12 => Some(Advert::Host {
                target: tag(3)?,
                from: tag(7)?,
                caps: Caps::from_byte(b[11]),
            }),
            _ => None,
        }
    }
}

/// The name and passphrase of the group a seed stands for. Both devices
/// work them out the same way; the seed is random per link.
pub fn seed_credentials(seed: &[u8; 12], freq_mhz: Option<u32>) -> LinkCredentials {
    const ALNUM: &[u8] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789";
    let derive = |label: &[u8], n: usize| -> String {
        let mut out = String::with_capacity(n);
        let mut counter = 0u8;
        while out.len() < n {
            let block = Sha256::new()
                .chain_update(b"rusp ble link")
                .chain_update(label)
                .chain_update([counter])
                .chain_update(seed)
                .finalize();
            for byte in block {
                // Rejection sampling keeps every character equally likely.
                if usize::from(byte) < 248 && out.len() < n {
                    out.push(ALNUM[usize::from(byte) % ALNUM.len()] as char);
                }
            }
            counter += 1;
        }
        out
    };
    let band = match freq_mhz {
        Some(2400..=2500) => Band::TwoGhz,
        Some(4900..=5925) => Band::FiveGhz,
        Some(5926..=7125) => Band::SixGhz,
        _ => Band::Auto,
    };
    LinkCredentials {
        ssid: format!("DIRECT-{}", derive(b"ssid", 10)),
        passphrase: Secret::new(derive(b"pass", 24)),
        band,
        freq_mhz: (band != Band::Auto).then_some(freq_mhz).flatten(),
        addrs: Vec::new(),
        port: 0,
        owner_name: None,
        owner_addr: None,
    }
}

/// The longest start of `s` that fits `max` bytes, on a character boundary.
fn truncate(s: &str, max: usize) -> &str {
    let mut end = s.len().min(max);
    while !s.is_char_boundary(end) {
        end -= 1;
    }
    &s[..end]
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn adverts_round_trip_within_the_size_limit() {
        let all = [
            Advert::Presence {
                tag: [1, 2, 3, 4],
                platform: Platform::Android,
                caps: Caps {
                    host_group: true,
                    join_group: true,
                    join_paired: true,
                    ..Caps::default()
                },
                name: "Pixel of Viswe".into(),
            },
            Advert::Join {
                target: [9, 9, 9, 9],
                network: Network::Group {
                    freq_mhz: Some(5745),
                    seed: [7; 12],
                },
            },
            Advert::Join {
                target: [9, 9, 9, 9],
                network: Network::PairedByName("DESKTOP-ABCDEFG".into()),
            },
            Advert::Join {
                target: [9, 9, 9, 9],
                network: Network::PairedByAddr([0x16, 0xac, 0x60, 0x57, 0x35, 0x87]),
            },
            Advert::Host {
                target: [1, 1, 1, 1],
                from: [2, 2, 2, 2],
                caps: Caps {
                    join_group: true,
                    ..Caps::default()
                },
            },
        ];
        for a in all {
            let b = a.encode();
            assert!(b.len() <= MAX_ADVERT, "{a:?} is {} bytes", b.len());
            assert_eq!(Advert::decode(&b), Some(a));
        }
    }

    #[test]
    fn long_names_are_cut_on_a_character_boundary() {
        let a = Advert::Presence {
            tag: [0; 4],
            platform: Platform::Windows,
            caps: Caps::default(),
            name: "Wohnzimmer-Rechnerü".into(),
        };
        let Some(Advert::Presence { name, .. }) = Advert::decode(&a.encode()) else {
            panic!()
        };
        assert_eq!(name, "Wohnzimmer-Rech");
        assert_eq!(truncate("aaaaaaaaaaaaaaé", 15), "aaaaaaaaaaaaaa");
    }

    #[test]
    fn anything_off_is_no_advert() {
        let good = Advert::Host {
            target: [1; 4],
            from: [2; 4],
            caps: Caps::default(),
        }
        .encode();
        assert!(Advert::decode(&good[..11]).is_none());
        let mut wrong_magic = good.clone();
        wrong_magic[0] = b'X';
        assert!(Advert::decode(&wrong_magic).is_none());
        let mut future = good.clone();
        future[2] = 2 << 4 | 2;
        assert!(Advert::decode(&future).is_none());
        let mut unknown_kind = good;
        unknown_kind[2] = VERSION << 4 | 9;
        assert!(Advert::decode(&unknown_kind).is_none());
        assert!(Advert::decode(&[0xff; 30]).is_none());
        assert!(Advert::decode(b"RB\x10\x01\x02\x03\x04\x01\x00\xff").is_none());
    }

    #[test]
    fn only_writes_that_may_be_adverts_are_taken() {
        let presence = Advert::Presence {
            tag: [1, 2, 3, 4],
            platform: Platform::Windows,
            caps: Caps::default(),
            name: "DESKTOP-ABCDEFG".into(),
        }
        .encode();
        assert!(accept_write(&presence));
        assert!(accept_write(b"RB"), "short, but decoding drops it");
        assert!(accept_write(&[b'R', b'B', 0x20, 0, 0]), "a later version");
        let mut longest = b"RB".to_vec();
        longest.resize(MAX_WRITTEN, 0);
        assert!(accept_write(&longest));
        longest.push(0);
        assert!(!accept_write(&longest), "too long");
        assert!(!accept_write(b""));
        assert!(!accept_write(b"R"));
        assert!(!accept_write(b"XB\x10\x01\x02\x03\x04"), "wrong magic");
        assert_ne!(GATT_SERVICE, GATT_ADVERT);
    }

    #[test]
    fn both_sides_work_out_the_same_valid_credentials() {
        let a = seed_credentials(&[3; 12], Some(5180));
        let b = seed_credentials(&[3; 12], Some(5180));
        assert_eq!(a, b);
        assert!(a.ssid.starts_with("DIRECT-") && a.ssid.len() == 17);
        assert_eq!(a.passphrase.expose().len(), 24);
        assert_eq!(a.band, Band::FiveGhz);
        let other = seed_credentials(&[4; 12], None);
        assert_ne!(a.ssid, other.ssid);
        assert_ne!(a.passphrase, other.passphrase);
        assert_eq!((other.band, other.freq_mhz), (Band::Auto, None));
    }

    #[test]
    fn the_side_that_can_host_what_the_other_joins_hosts() {
        let android = Caps {
            host_group: true,
            join_group: true,
            join_paired: true,
            ..Caps::default()
        };
        let windows = Caps {
            host_paired: true,
            ..Caps::default()
        };
        assert_eq!(android.plan(android), Some((Who::Me, HostKind::WfdGroup)));
        assert_eq!(windows.plan(android), Some((Who::Me, HostKind::WinGroup)));
        assert_eq!(android.plan(windows), Some((Who::Them, HostKind::WinGroup)));
        assert_eq!(windows.plan(windows), None);
    }
}
