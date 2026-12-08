//! Messages exchanged inside the encrypted channel.
//!
//! Frame kinds: [`KIND_MSG`] carries a JSON [`Msg`]; [`KIND_DATA`] carries raw
//! file bytes for the file most recently announced with [`Msg::FileStart`].
//!
//! ```text
//! sender                          receiver
//!   Offer{features} ─────────────────▶
//!   ◀────── Accept{resume, features} | Decline
//!   FileStart, data…, FileEnd{hash} ─▶   (per file)
//!   Done ────────────────────────────▶
//!   ◀──────────────────────── Finished
//! ```
//!
//! Everything added since v0.1 is optional on the wire. The sender lists the
//! [`Features`] it implements in its offer, the receiver echoes the ones it
//! will use, and messages that belong to a feature are only ever sent once
//! both sides agreed on it. A v0.1 peer advertises nothing, so it never sees
//! a message it doesn't know.

use std::fmt;
use std::net::IpAddr;
use std::ops::BitAnd;

use serde::{Deserialize, Serialize};

use crate::direct::{Band, DirectCaps, DirectPlan, LinkCredentials, Perm, Stage};
use crate::error::{Error, Result};

/// Informational only: behaviour depends on the agreed [`Features`].
pub const PROTOCOL_VERSION: u32 = 2;
pub const KIND_MSG: u8 = 0;
pub const KIND_DATA: u8 = 1;

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct FileMeta {
    /// Relative path with `/` separators, e.g. `photos/2024/beach.jpg`.
    pub path: String,
    pub size: u64,
}

/// What kind of device a peer is.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Platform {
    Android,
    Windows,
    Linux,
    MacOs,
    /// The command line or terminal UI.
    Cli,
    #[default]
    #[serde(other)]
    Unknown,
}

impl Platform {
    /// The platform this build runs on, as an app describes itself.
    pub fn native() -> Platform {
        if cfg!(target_os = "android") {
            Platform::Android
        } else if cfg!(windows) {
            Platform::Windows
        } else if cfg!(target_os = "macos") {
            Platform::MacOs
        } else if cfg!(target_os = "linux") {
            Platform::Linux
        } else {
            Platform::Unknown
        }
    }
}

/// How a device describes itself. Self-declared, so only good as a label.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct PeerInfo {
    pub name: String,
    pub platform: Platform,
}

#[derive(Debug, Clone, Serialize, Deserialize, Default, PartialEq, Eq)]
pub struct Offer {
    #[serde(default)]
    pub version: u32,
    #[serde(default)]
    pub files: Vec<FileMeta>,
    /// Empty directories, so folder structure survives the trip.
    #[serde(default)]
    pub dirs: Vec<String>,
    #[serde(default)]
    pub text: Option<String>,
    /// The [`Features`] the sender implements, by name.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub features: Vec<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub from: Option<PeerInfo>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub direct: Option<DirectCaps>,
}

impl Offer {
    pub fn total_size(&self) -> u64 {
        self.files.iter().map(|f| f.size).sum()
    }
}

/// What the receiver already has of a file from an interrupted transfer.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct Resume {
    pub offset: u64,
    /// BLAKE3 of the first `offset` bytes, hex.
    pub hash: String,
}

/// Optional parts of the protocol, a set of names on the wire.
#[derive(Clone, Copy, Default, PartialEq, Eq)]
pub struct Features(u8);

impl Features {
    /// [`Msg::Cancel`] and [`Msg::Ping`].
    pub const CANCEL: Features = Features(1);
    /// Moving a running transfer to another link.
    pub const MIGRATE: Features = Features(1 << 1);
    /// Setting up a direct Wi-Fi link.
    pub const DIRECT: Features = Features(1 << 2);
    /// Everything this build implements that doesn't depend on a provider.
    /// [`DIRECT`](Self::DIRECT) is advertised separately, only when a direct
    /// link provider is configured.
    pub const SUPPORTED: Features = Features(Features::CANCEL.0 | Features::MIGRATE.0);

    const NAMES: [(Features, &'static str); 3] = [
        (Features::CANCEL, "cancel"),
        (Features::MIGRATE, "migrate"),
        (Features::DIRECT, "direct"),
    ];

    /// Names this build doesn't know are ignored.
    pub fn from_names(names: &[String]) -> Features {
        Features::NAMES
            .iter()
            .filter(|(_, n)| names.iter().any(|m| m == n))
            .fold(Features::default(), |acc, (f, _)| Features(acc.0 | f.0))
    }

    pub fn names(self) -> Vec<String> {
        Features::NAMES
            .iter()
            .filter(|(f, _)| self.contains(*f))
            .map(|(_, n)| n.to_string())
            .collect()
    }

    pub fn contains(self, other: Features) -> bool {
        self.0 & other.0 == other.0
    }
}

impl BitAnd for Features {
    type Output = Features;

    fn bitand(self, rhs: Features) -> Features {
        Features(self.0 & rhs.0)
    }
}

impl std::ops::BitOr for Features {
    type Output = Features;

    fn bitor(self, rhs: Features) -> Features {
        Features(self.0 | rhs.0)
    }
}

impl fmt::Debug for Features {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_set().entries(self.names()).finish()
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(tag = "type", rename_all = "snake_case")]
pub enum Msg {
    Offer(Offer),
    Accept {
        resume: Vec<Option<Resume>>,
        /// The offered features the receiver will use.
        #[serde(default, skip_serializing_if = "Vec::is_empty")]
        features: Vec<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        direct: Option<DirectCaps>,
    },
    Decline {
        reason: String,
        /// Declined because the receiver is in another transfer, not by a person.
        #[serde(default, skip_serializing_if = "std::ops::Not::not")]
        busy: bool,
    },
    FileStart {
        index: u32,
        offset: u64,
    },
    /// `hash` is the BLAKE3 of the whole file, hex.
    FileEnd {
        index: u32,
        hash: String,
    },
    Done,
    Finished,
    Error {
        message: String,
    },

    // Comparing check numbers between devices, before the offer. Hex strings.
    SasCommit {
        c: String,
    },
    SasNonce {
        n: String,
        /// The dialer remembers the listener. Not part of the number.
        #[serde(default, skip_serializing_if = "std::ops::Not::not")]
        knows_you: bool,
    },
    SasReveal {
        n: String,
        /// The listener remembers the dialer. Not part of the number.
        #[serde(default, skip_serializing_if = "std::ops::Not::not")]
        knows_you: bool,
    },

    // Feature "cancel".
    /// The sender gives up while the receiver decides, or either side gives
    /// up while a link is being set up.
    Cancel {
        reason: String,
    },
    /// Keeps a link known to be alive; ignored wherever it may be sent. A
    /// receiver that accepted sends one before it gets ready to receive,
    /// which a sender waiting a limited time for the answer takes as one.
    Ping,

    // Feature "direct".
    /// The sender's user asked to speed the transfer up.
    DirectAsk,
    /// The receiver's choice of who hosts a direct link and how.
    DirectPlan(DirectPlan),
    /// From the host: its network is up and this is how to join it.
    DirectHostUp {
        #[serde(rename = "gen")]
        generation: u32,
        creds: LinkCredentials,
    },
    /// From the joiner: it is on the network, listening on `port`. With
    /// the band and channel it found the network on, when it can tell, for
    /// a host that can't.
    DirectJoined {
        #[serde(rename = "gen")]
        generation: u32,
        addrs: Vec<IpAddr>,
        port: u16,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        band: Option<Band>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        freq_mhz: Option<u32>,
    },
    DirectFailed {
        #[serde(rename = "gen")]
        generation: u32,
        stage: Stage,
        reason: String,
    },
    /// From the joiner of a plan that takes it off its Wi-Fi: its user
    /// agreed, so the host may bring its network up.
    DirectAgreed {
        #[serde(rename = "gen")]
        generation: u32,
    },
    /// From a sender whose permission for direct links was askable: what
    /// came of asking for it, which the receiver waits for before planning.
    /// `Askable` when no link was worth asking for.
    DirectPerm {
        perm: Perm,
    },
    /// From the receiver, as the first frame on the new link it picked.
    LinkChosen {
        #[serde(rename = "gen")]
        generation: u32,
    },

    // Feature "migrate".
    /// From the sender, as the last data-path frame on the current link.
    /// Link 0 is the one the transfer started on.
    Migrate {
        to: u32,
    },
    /// From the sender, as the first data-path frame on the link now active.
    Continue {
        index: u32,
        offset: u64,
    },
    /// From the sender, on the standby link: the active link broke.
    LinkLost {
        #[serde(rename = "gen")]
        generation: u32,
    },
    /// From the receiver, on the standby link: carry on from here on it.
    ResumeAt {
        #[serde(rename = "gen")]
        generation: u32,
        index: u32,
        offset: u64,
    },
    Pause,
    Paused {
        index: u32,
        offset: u64,
    },
}

impl Msg {
    pub fn decode(bytes: &[u8]) -> Result<Msg> {
        serde_json::from_slice(bytes).map_err(|e| Error::protocol(format!("bad message: {e}")))
    }

    pub(crate) fn name(&self) -> &'static str {
        match self {
            Msg::Offer(_) => "offer",
            Msg::Accept { .. } => "accept",
            Msg::Decline { .. } => "decline",
            Msg::FileStart { .. } => "file_start",
            Msg::FileEnd { .. } => "file_end",
            Msg::Done => "done",
            Msg::Finished => "finished",
            Msg::Error { .. } => "error",
            Msg::SasCommit { .. } => "sas_commit",
            Msg::SasNonce { .. } => "sas_nonce",
            Msg::SasReveal { .. } => "sas_reveal",
            Msg::Cancel { .. } => "cancel",
            Msg::Ping => "ping",
            Msg::DirectAsk => "direct_ask",
            Msg::DirectPlan(_) => "direct_plan",
            Msg::DirectHostUp { .. } => "direct_host_up",
            Msg::DirectJoined { .. } => "direct_joined",
            Msg::DirectFailed { .. } => "direct_failed",
            Msg::DirectAgreed { .. } => "direct_agreed",
            Msg::DirectPerm { .. } => "direct_perm",
            Msg::LinkChosen { .. } => "link_chosen",
            Msg::Migrate { .. } => "migrate",
            Msg::Continue { .. } => "continue",
            Msg::LinkLost { .. } => "link_lost",
            Msg::ResumeAt { .. } => "resume_at",
            Msg::Pause => "pause",
            Msg::Paused { .. } => "paused",
        }
    }

    pub(crate) fn unexpected(&self) -> Error {
        Error::protocol(format!("unexpected message: {}", self.name()))
    }

    /// The feature both sides must have agreed on before this may be sent.
    /// The check-number messages need none: they only run between devices
    /// that found each other with the v2 device protocol.
    pub(crate) fn feature(&self) -> Option<Features> {
        match self {
            Msg::Offer(_)
            | Msg::Accept { .. }
            | Msg::Decline { .. }
            | Msg::FileStart { .. }
            | Msg::FileEnd { .. }
            | Msg::Done
            | Msg::Finished
            | Msg::Error { .. }
            | Msg::SasCommit { .. }
            | Msg::SasNonce { .. }
            | Msg::SasReveal { .. } => None,
            Msg::Cancel { .. } | Msg::Ping => Some(Features::CANCEL),
            Msg::DirectAsk
            | Msg::DirectPlan(_)
            | Msg::DirectHostUp { .. }
            | Msg::DirectJoined { .. }
            | Msg::DirectFailed { .. }
            | Msg::DirectAgreed { .. }
            | Msg::DirectPerm { .. }
            | Msg::LinkChosen { .. } => Some(Features::DIRECT),
            Msg::Migrate { .. }
            | Msg::Continue { .. }
            | Msg::LinkLost { .. }
            | Msg::ResumeAt { .. }
            | Msg::Pause
            | Msg::Paused { .. } => Some(Features::MIGRATE),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::direct::{Band, HostKind, JoinKind, Secret, Side};

    #[test]
    fn v1_messages_still_decode() {
        let offer = Msg::decode(
            br#"{"type":"offer","version":1,"files":[{"path":"a.txt","size":3}],"dirs":[],"text":null}"#,
        )
        .unwrap();
        let Msg::Offer(o) = offer else {
            panic!("{offer:?}")
        };
        assert_eq!(o.files.len(), 1);
        assert!(o.features.is_empty() && o.from.is_none() && o.direct.is_none());

        let accept =
            Msg::decode(br#"{"type":"accept","resume":[null,{"offset":5,"hash":"ab"}]}"#).unwrap();
        let Msg::Accept {
            resume,
            features,
            direct,
        } = accept
        else {
            panic!("{accept:?}")
        };
        assert_eq!(resume.len(), 2);
        assert!(features.is_empty() && direct.is_none());

        let decline = Msg::decode(br#"{"type":"decline","reason":"no"}"#).unwrap();
        assert!(matches!(decline, Msg::Decline { reason, busy: false } if reason == "no"));
    }

    #[test]
    fn new_fields_stay_off_the_wire_when_unused() {
        let accept = Msg::Accept {
            resume: vec![None],
            features: vec![],
            direct: None,
        };
        assert_eq!(
            serde_json::to_string(&accept).unwrap(),
            r#"{"type":"accept","resume":[null]}"#
        );
        let decline = Msg::Decline {
            reason: String::new(),
            busy: false,
        };
        assert_eq!(
            serde_json::to_string(&decline).unwrap(),
            r#"{"type":"decline","reason":""}"#
        );
        let json = serde_json::to_string(&Msg::Offer(Offer::default())).unwrap();
        assert!(
            !json.contains("features") && !json.contains("direct"),
            "{json}"
        );
    }

    #[test]
    fn every_message_round_trips() {
        let creds = LinkCredentials {
            ssid: "DIRECT-ab12345678".into(),
            passphrase: Secret::new("hunter2hunter2hunter2xyz".into()),
            band: Band::FiveGhz,
            freq_mhz: Some(5180),
            addrs: vec!["192.168.49.1".parse().unwrap()],
            port: 40_000,
            owner_name: Some("ZEPHDOWS".into()),
            owner_addr: Some("16:ac:60:57:35:87".into()),
        };
        let msgs = [
            Msg::Offer(Offer {
                features: Features::SUPPORTED.names(),
                from: Some(PeerInfo {
                    name: "TringyTrongy's PC".into(),
                    platform: Platform::Windows,
                }),
                direct: Some(DirectCaps::default()),
                ..Offer::default()
            }),
            Msg::SasCommit { c: "00".into() },
            Msg::SasReveal {
                n: "00".into(),
                knows_you: true,
            },
            Msg::Cancel {
                reason: "gave up".into(),
            },
            Msg::Ping,
            Msg::DirectAsk,
            Msg::DirectPlan(DirectPlan {
                generation: 1,
                host: Side::Receiver,
                host_kind: HostKind::WinGroup,
                join_kind: JoinKind::P2pPair,
                band: Band::Auto,
                freq_mhz: None,
                leaves: false,
            }),
            Msg::DirectPlan(DirectPlan {
                generation: 2,
                host: Side::Sender,
                host_kind: HostKind::WfdGroup,
                join_kind: JoinKind::Station,
                band: Band::FiveGhz,
                freq_mhz: Some(5220),
                leaves: true,
            }),
            Msg::DirectHostUp {
                generation: 1,
                creds,
            },
            Msg::DirectJoined {
                generation: 1,
                addrs: vec!["192.168.137.247".parse().unwrap()],
                port: 40_001,
                band: Some(Band::FiveGhz),
                freq_mhz: Some(5745),
            },
            Msg::DirectFailed {
                generation: 1,
                stage: Stage::Join,
                reason: "timed out".into(),
            },
            Msg::DirectAgreed { generation: 2 },
            Msg::DirectPerm {
                perm: Perm::Granted,
            },
            Msg::Migrate { to: 1 },
            Msg::ResumeAt {
                generation: 1,
                index: 0,
                offset: 1 << 24,
            },
            Msg::Paused {
                index: 2,
                offset: 9,
            },
        ];
        for m in msgs {
            let json = serde_json::to_vec(&m).unwrap();
            let back = Msg::decode(&json).unwrap();
            assert_eq!(back.name(), m.name());
            assert_eq!(serde_json::to_vec(&back).unwrap(), json);
        }
        let chosen = serde_json::to_string(&Msg::LinkChosen { generation: 3 }).unwrap();
        assert_eq!(chosen, r#"{"type":"link_chosen","gen":3}"#);
        // A plan from before plans could ask, or from a newer build with
        // kinds this one doesn't know.
        let plan = br#"{"type":"direct_plan","gen":1,"host":"receiver","host_kind":"legacy_ap","join_kind":"p2p_join"}"#;
        let Msg::DirectPlan(plan) = Msg::decode(plan).unwrap() else {
            panic!()
        };
        assert_eq!(plan.host_kind, HostKind::Unknown);
        assert!(!plan.leaves && plan.band == Band::Auto);

        // A joiner from before it said where the network runs, and one that
        // names a band this build doesn't know.
        let joined = br#"{"type":"direct_joined","gen":1,"addrs":["192.168.137.247"],"port":1}"#;
        let Msg::DirectJoined { band, freq_mhz, .. } = Msg::decode(joined).unwrap() else {
            panic!()
        };
        assert_eq!((band, freq_mhz), (None, None));
        let joined = br#"{"type":"direct_joined","gen":1,"addrs":[],"port":1,"band":"60ghz","freq_mhz":58320,"beam":3}"#;
        let Msg::DirectJoined { band, freq_mhz, .. } = Msg::decode(joined).unwrap() else {
            panic!()
        };
        assert_eq!((band, freq_mhz), (Some(Band::Auto), Some(58320)));
    }

    #[test]
    fn unknown_values_from_newer_peers_decode() {
        let offer = br#"{"type":"offer","files":[],"features":["cancel","teleport"],
            "from":{"name":"x","platform":"toaster"},
            "direct":{"v":9,"host":["wfd_group","laser"],"join":["p2p_join","teleport"],
            "sta_band":"60ghz","perm":"maybe"}}"#;
        let Msg::Offer(o) = Msg::decode(offer).unwrap() else {
            panic!()
        };
        assert_eq!(Features::from_names(&o.features), Features::CANCEL);
        assert_eq!(o.from.unwrap().platform, Platform::Unknown);
        let caps = o.direct.unwrap();
        assert_eq!(caps.host, [HostKind::WfdGroup, HostKind::Unknown]);
        assert_eq!(caps.join, [JoinKind::P2pJoin, JoinKind::Unknown]);
        assert_eq!(caps.sta_band, Some(Band::Auto));
        assert!(!caps.wired && !caps.can_leave);
    }

    #[test]
    fn features_by_name() {
        let all = Features::from_names(&["direct".into(), "cancel".into(), "migrate".into()]);
        assert!(all.contains(Features::CANCEL) && all.contains(Features::DIRECT));
        assert_eq!(all.names(), ["cancel", "migrate", "direct"]);
        assert_eq!((all & Features::SUPPORTED).names(), ["cancel", "migrate"]);
        assert_eq!(Features::from_names(&[]).names(), Vec::<String>::new());
        assert!(Features::default().contains(Features::default()));
        assert!(!Features::default().contains(Features::CANCEL));
    }

    #[test]
    fn only_post_v1_messages_need_a_feature() {
        assert_eq!(Msg::Done.feature(), None);
        assert_eq!(Msg::Ping.feature(), Some(Features::CANCEL));
        assert_eq!(Msg::Migrate { to: 0 }.feature(), Some(Features::MIGRATE));
        assert_eq!(Msg::DirectAsk.feature(), Some(Features::DIRECT));
    }
}
