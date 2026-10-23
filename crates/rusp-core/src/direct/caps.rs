//! What a device can do towards a direct link, as it tells the other side,
//! and the plan the receiver picks from both sides' abilities.
//!
//! A device takes part in a plan only when it consents: its own "Force
//! direct connection" is on, its user asked to speed this transfer up, or it
//! lets the other device set links up and that device is trusted (the
//! session was authenticated with a code, or the device was remembered). An
//! unknown nearby device therefore never gets a link through the other
//! side's settings alone. Every side checks a plan it receives against its
//! own rules, so a coordinator can't push it past them.

use serde::{Deserialize, Serialize};

use super::{Band, DirectPlan, Side};
use crate::protocol::Platform;

/// A transfer gets a direct link through "Force direct connection" only
/// when at least this much is left to send.
pub const FORCE_MIN_REMAINING: u64 = 32 << 20;

/// A way to host a direct link's network.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum HostKind {
    /// An Android Wi-Fi Direct group.
    WfdGroup,
    /// A Wi-Fi Direct group owner that plain Wi-Fi clients can join too.
    LegacyAp,
    #[serde(other)]
    Unknown,
}

/// A way to join a direct link's network.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum JoinKind {
    /// A Wi-Fi Direct client join that keeps the device on its router.
    P2pJoin,
    /// An ordinary Wi-Fi connection, which leaves the current network.
    Station,
    #[serde(other)]
    Unknown,
}

/// Whether the permission a direct link needs is available.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Perm {
    Granted,
    /// Not granted yet, but the user can be asked.
    Askable,
    #[default]
    NotNeeded,
    /// Also stands in for answers this build doesn't know.
    #[serde(other)]
    Denied,
}

/// A device's direct-link abilities and settings, sent with the offer and
/// the accept.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct DirectCaps {
    pub v: u8,
    /// "Force direct connection" is on.
    pub force: bool,
    /// "Let the other device set up a direct link" is on.
    pub allow_peer: bool,
    pub host: Vec<HostKind>,
    /// [`JoinKind::Station`] only appears when the user lets this device
    /// leave its network.
    pub join: Vec<JoinKind>,
    /// The channel of the router the device is on, when known.
    pub sta_freq_mhz: Option<u32>,
    pub perm: Perm,
    /// Why the device can't take part right now, e.g. "Wi-Fi is off".
    pub blocked: Option<String>,
    pub platform: Platform,
}

impl DirectCaps {
    fn usable(&self) -> bool {
        self.blocked.is_none() && self.perm != Perm::Denied
    }

    fn host_kind(&self) -> Option<HostKind> {
        self.host.iter().copied().find(|k| *k != HostKind::Unknown)
    }

    fn p2p_join(&self) -> bool {
        self.join.contains(&JoinKind::P2pJoin)
    }
}

/// How the session authenticated the other device.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PeerTrust {
    /// Both sides proved they know the same code.
    Code,
    /// A nearby device the user remembered.
    Remembered,
    /// A nearby device never remembered.
    Unknown,
}

impl PeerTrust {
    fn trusted(self) -> bool {
        self != PeerTrust::Unknown
    }
}

/// What a plan depends on besides the two sides' abilities.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct PlanContext {
    pub trust: PeerTrust,
    /// Bytes still to send.
    pub remaining: u64,
    /// The sender's user asked to speed this transfer up.
    pub sender_asked: bool,
    /// The receiver's user asked to speed this transfer up.
    pub receiver_asked: bool,
}

/// Whether a device with `own` settings takes part in a direct link at all.
pub fn consents(own: &DirectCaps, asked: bool, trust: PeerTrust) -> bool {
    own.force || asked || (own.allow_peer && trust.trusted())
}

/// Whether the transfer should get a direct link, before asking whether one
/// is possible.
pub fn wanted(s: &DirectCaps, r: &DirectCaps, ctx: &PlanContext) -> bool {
    let asked = ctx.sender_asked || ctx.receiver_asked;
    let forced = (s.force || r.force) && ctx.remaining >= FORCE_MIN_REMAINING;
    (asked || forced)
        && consents(s, ctx.sender_asked, ctx.trust)
        && consents(r, ctx.receiver_asked, ctx.trust)
}

/// The receiver's choice of direct links to try, best first: at most the
/// primary plan and the one with the roles swapped. Empty when the transfer
/// shouldn't get one, or when the two devices have none in common.
pub fn select_plan(s: &DirectCaps, r: &DirectCaps, ctx: &PlanContext) -> Vec<DirectPlan> {
    if !wanted(s, r, ctx) || !s.usable() || !r.usable() {
        return Vec::new();
    }
    // Only plans that keep both devices on their own network.
    let mut options: Vec<(Side, &DirectCaps, &DirectCaps)> =
        [(Side::Receiver, r, s), (Side::Sender, s, r)]
            .into_iter()
            .filter(|(_, host, joiner)| host.host_kind().is_some() && joiner.p2p_join())
            .collect();
    // A host that can't join the other's network goes first; otherwise the
    // receiver hosts.
    options.sort_by_key(|(side, host, _)| (host.p2p_join(), *side == Side::Sender));
    options
        .into_iter()
        .zip(1..)
        .map(|((side, host, _), generation)| {
            let host_kind = host.host_kind().expect("filtered above");
            let (band, freq_mhz) = frequency(host_kind, host);
            DirectPlan {
                generation,
                host: side,
                host_kind,
                join_kind: JoinKind::P2pJoin,
                band,
                freq_mhz,
            }
        })
        .collect()
}

/// An Android host can pick its channel. Staying on the channel of its own
/// router spares its radio from switching back and forth, and when the
/// joiner shares that router, the joiner's radio too. DFS channels are
/// avoided because a group can't start on them.
fn frequency(kind: HostKind, host: &DirectCaps) -> (Band, Option<u32>) {
    if kind != HostKind::WfdGroup {
        return (Band::Auto, None);
    }
    let non_dfs_5ghz = |f: u32| (5180..=5240).contains(&f) || (5745..=5825).contains(&f);
    match host.sta_freq_mhz {
        Some(f) if non_dfs_5ghz(f) => (Band::FiveGhz, Some(f)),
        _ => (Band::FiveGhz, None),
    }
}

/// Check a plan the coordinator sent against this device's own rules.
/// `Err` says why it goes against them.
pub fn check_plan(
    plan: &DirectPlan,
    me: Side,
    own: &DirectCaps,
    asked: bool,
    trust: PeerTrust,
) -> Result<(), String> {
    if !consents(own, asked, trust) {
        return Err(if trust.trusted() {
            "direct links from the other device are turned off here".into()
        } else {
            "direct links with devices you haven't remembered need Force direct connection".into()
        });
    }
    if plan.host == me {
        if plan.host_kind == HostKind::Unknown || !own.host.contains(&plan.host_kind) {
            return Err("this device can't host that kind of direct link".into());
        }
    } else {
        if plan.join_kind == JoinKind::Unknown || !own.join.contains(&plan.join_kind) {
            return Err("this device can't join that kind of direct link".into());
        }
        if plan.join_kind == JoinKind::Station && !trust.trusted() {
            return Err("this device only leaves its network for trusted devices".into());
        }
    }
    Ok(())
}

/// Why a wanted direct link can't happen between these two devices.
pub(crate) fn why_not(s: &DirectCaps, r: &DirectCaps) -> String {
    for (who, c) in [("this device", r), ("the other device", s)] {
        if let Some(b) = &c.blocked {
            return format!("{b} on {who}");
        }
        if c.perm == Perm::Denied {
            return format!("{who} isn't allowed to use direct links");
        }
    }
    "the two devices have no direct link in common".into()
}
