//! What a device can do towards a direct link, as it tells the other side,
//! and the plan the receiver picks from both sides' abilities.
//!
//! A device takes part in a plan only when it consents: "Direct connection"
//! is on (it only has a provider then), its user asked to speed this
//! transfer up, or it lets the other device set links up and that device is
//! trusted (the session was authenticated with a code, or the device was
//! remembered). Every side checks a plan it receives against its own rules,
//! so a coordinator can't push it past them.
//!
//! The plans, best first, at most [`MAX_ATTEMPTS`] per transfer:
//!
//! - Android and Android: the receiver hosts a Wi-Fi Direct group and the
//!   sender fast-joins it; if that fails, the same with the roles swapped.
//! - Android and Windows: the PC hosts and the phone pairs with it, and both
//!   stay on their own networks. If that can't be set up or fails, the PC
//!   leaves its Wi-Fi to join the phone's 5 GHz group as a plain Wi-Fi
//!   client, far faster, but only with at least [`LEAVE_MIN_REMAINING`] to
//!   go and once its user agrees. A PC on 2.4 GHz Wi-Fi would host on
//!   2.4 GHz too, so it is asked first, and hosts if its user says no. A PC
//!   whose Wi-Fi is idle because it is wired loses nothing by joining, so it
//!   joins first, without asking, from the usual 32 MiB.
//! - Anything else gets no plan.

use serde::{Deserialize, Serialize};

use super::{Band, DirectPlan, Side};
use crate::protocol::Platform;

/// A transfer gets a direct link through "Direct connection" only when at
/// least this much is left to send.
pub const FORCE_MIN_REMAINING: u64 = 32 << 20;

/// A device leaves its Wi-Fi network for a direct link only when at least
/// this much is left to send, unless it says otherwise in
/// [`DirectCaps::leave_min`].
pub const LEAVE_MIN_REMAINING: u64 = 250_000_000;

/// Attempts at a direct link within one transfer: the plan picked first and
/// one alternative. More would only flap between links.
pub const MAX_ATTEMPTS: usize = 2;

/// How fast a device that left its Wi-Fi for a direct link moves data, and
/// how long the switch to that network and back takes, for telling its user
/// how long they would be off their network.
const LEAVE_RATE: f64 = 80e6;
const LEAVE_SWITCH_SECS: f64 = 10.0;

/// A way to host a direct link's network.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum HostKind {
    /// Android: `WifiP2pManager.createGroup` with a `WifiP2pConfig.Builder`
    /// network name and passphrase from the credentials, on the plan's
    /// frequency or band (5 GHz, then any band if that fails, unless the
    /// joiner leaves its Wi-Fi for it), with persistent mode off. Other
    /// Android devices fast-join it with [`JoinKind::P2pJoin`], and plain
    /// Wi-Fi clients such as a PC join it like an access point with
    /// [`JoinKind::Station`].
    WfdGroup,
    /// Windows: a `WiFiDirectAdvertisementPublisher` as autonomous group
    /// owner, with a `WiFiDirectConnectionListener` that pairs devices
    /// in-app (custom pairing, confirm only, accepted) while the network is
    /// up, and keeps every `WiFiDirectDevice` it connected. Joined with
    /// [`JoinKind::P2pPair`], without dialogs on either side.
    WinGroup,
    #[serde(other)]
    Unknown,
}

/// A way to join a direct link's network.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum JoinKind {
    /// Android: `WifiP2pManager.connect` with a `WifiP2pConfig.Builder`
    /// network name and passphrase, a fast join into another Android
    /// device's [`HostKind::WfdGroup`] without negotiation or dialogs. Keeps
    /// the device on its own network.
    P2pJoin,
    /// Android: peer discovery until the host shows up, found by its device
    /// address or name from the credentials, then `connect` to its device
    /// address with push-button WPS and group owner intent 0, not persistent
    /// where the platform allows. Joins a [`HostKind::WinGroup`] without
    /// dialogs and keeps the device on its own network.
    P2pPair,
    /// Windows: an ordinary Wi-Fi client of a [`HostKind::WfdGroup`], with a
    /// temporary profile from the credentials; the network the device was on
    /// is put back afterwards. Takes the device off its own Wi-Fi network,
    /// unless its Wi-Fi was idle ([`DirectCaps::wired`]).
    Station,
    #[serde(other)]
    Unknown,
}

/// The ways to host and to join that go together.
const KINDS: [(HostKind, JoinKind); 3] = [
    (HostKind::WfdGroup, JoinKind::P2pJoin),
    (HostKind::WfdGroup, JoinKind::Station),
    (HostKind::WinGroup, JoinKind::P2pPair),
];

/// Whether a network hosted as `host` can be joined as `join`.
pub fn joins(host: HostKind, join: JoinKind) -> bool {
    KINDS.contains(&(host, join))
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
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct DirectCaps {
    pub v: u8,
    /// Wants a direct link for big transfers ("Direct connection" is on).
    pub force: bool,
    /// Takes part when a trusted device asks for a direct link.
    pub allow_peer: bool,
    pub host: Vec<HostKind>,
    pub join: Vec<JoinKind>,
    /// The channel of the Wi-Fi network the device is on, when known.
    pub sta_freq_mhz: Option<u32>,
    /// The band of the Wi-Fi network the device is on. `None` when it is on
    /// none or can't tell.
    pub sta_band: Option<Band>,
    /// The device's Wi-Fi is idle: it reaches its network over a cable, or
    /// not at all. Joining a network as a [`JoinKind::Station`] then costs
    /// it nothing.
    pub wired: bool,
    /// The device can leave its Wi-Fi network for a [`JoinKind::Station`]
    /// join, once its user agrees, and put it back afterwards.
    pub can_leave: bool,
    /// The device leaves its Wi-Fi network only for a transfer with at
    /// least this many bytes still to go.
    pub leave_min: u64,
    pub perm: Perm,
    /// Why the device can't take part right now, e.g. "Wi-Fi is off".
    pub blocked: Option<String>,
    pub platform: Platform,
}

/// No abilities at all; what a peer that sent none is taken to have.
impl Default for DirectCaps {
    fn default() -> DirectCaps {
        DirectCaps {
            v: 0,
            force: false,
            allow_peer: false,
            host: Vec::new(),
            join: Vec::new(),
            sta_freq_mhz: None,
            sta_band: None,
            wired: false,
            can_leave: false,
            leave_min: LEAVE_MIN_REMAINING,
            perm: Perm::default(),
            blocked: None,
            platform: Platform::default(),
        }
    }
}

impl DirectCaps {
    /// Capabilities for a provider to fill in: version 1, and wanting
    /// direct links, since a device only has a provider while "Direct
    /// connection" is on.
    pub fn new(platform: Platform) -> DirectCaps {
        DirectCaps {
            v: 1,
            force: true,
            allow_peer: true,
            platform,
            ..DirectCaps::default()
        }
    }

    fn usable(&self) -> bool {
        self.blocked.is_none() && self.perm != Perm::Denied
    }

    /// Whether joining a network as `join` takes this device off its own.
    pub fn leaves_with(&self, join: JoinKind) -> bool {
        join == JoinKind::Station && !self.wired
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

/// A way the two devices could set a link up.
struct Way<'a> {
    side: Side,
    host_kind: HostKind,
    join_kind: JoinKind,
    host: &'a DirectCaps,
    joiner: &'a DirectCaps,
}

impl Way<'_> {
    fn leaves(&self) -> bool {
        self.joiner.leaves_with(self.join_kind)
    }

    /// Lower goes first. A wired PC joining the phone's 5 GHz group is the
    /// fastest link measured, and costs nothing. Next, a PC on 2.4 GHz
    /// Wi-Fi would only host on 2.4 GHz, so leaving its network for the
    /// phone's group is its one fast option. Then the links that keep both
    /// devices on their networks, and last leaving the network after those
    /// failed. Between the same kinds the receiver hosts.
    fn rank(&self) -> (u8, bool) {
        let group = match (self.host_kind, self.join_kind) {
            (HostKind::WfdGroup, JoinKind::Station) if !self.leaves() => 0,
            (HostKind::WfdGroup, JoinKind::Station)
                if self.joiner.sta_band == Some(Band::TwoGhz) =>
            {
                1
            }
            (HostKind::WfdGroup, JoinKind::P2pJoin) => 2,
            (HostKind::WinGroup, JoinKind::P2pPair) => 3,
            _ => 4,
        };
        (group, self.side == Side::Sender)
    }
}

/// Every direct link the two devices could try for this transfer, best
/// first. Empty when the transfer shouldn't get one, or when the two
/// devices have none in common. A plan that takes a device off its Wi-Fi is
/// only listed when that device can leave and at least its
/// [`leave_min`](DirectCaps::leave_min) is left, and has
/// [`DirectPlan::leaves`] set. Generations count from 1 in this order.
pub fn select_plan(s: &DirectCaps, r: &DirectCaps, ctx: &PlanContext) -> Vec<DirectPlan> {
    if !wanted(s, r, ctx) || !s.usable() || !r.usable() {
        return Vec::new();
    }
    let mut ways: Vec<Way> = [(Side::Receiver, r, s), (Side::Sender, s, r)]
        .into_iter()
        .flat_map(|(side, host, joiner)| {
            KINDS
                .into_iter()
                .filter(|(h, j)| host.host.contains(h) && joiner.join.contains(j))
                .map(move |(host_kind, join_kind)| Way {
                    side,
                    host_kind,
                    join_kind,
                    host,
                    joiner,
                })
        })
        .filter(|w| !w.leaves() || (w.joiner.can_leave && ctx.remaining >= w.joiner.leave_min))
        .collect();
    ways.sort_by_key(Way::rank);
    ways.into_iter()
        .zip(1..)
        .map(|(w, generation)| {
            let (band, freq_mhz) = frequency(w.host_kind, w.host);
            DirectPlan {
                generation,
                host: w.side,
                host_kind: w.host_kind,
                join_kind: w.join_kind,
                band,
                freq_mhz,
                leaves: w.leaves(),
            }
        })
        .collect()
}

/// The coordinator's next attempt after the ones in `tried`, which all
/// failed or were turned down: the best plan not tried yet, numbered after
/// them, while the transfer has attempts left. Called again after each
/// failure, so a plan that only suits a bigger transfer drops out as the
/// transfer goes on.
pub fn next_plan(
    s: &DirectCaps,
    r: &DirectCaps,
    ctx: &PlanContext,
    tried: &[DirectPlan],
) -> Option<DirectPlan> {
    if tried.len() >= MAX_ATTEMPTS {
        return None;
    }
    let plan = select_plan(s, r, ctx)
        .into_iter()
        .find(|p| !tried.iter().any(|t| t.same_way(p)))?;
    Some(DirectPlan {
        generation: tried.len() as u32 + 1,
        ..plan
    })
}

/// An Android host can pick its channel. Staying on the channel of its own
/// router spares its radio from switching back and forth, and when the
/// joiner shares that router, the joiner's radio too. DFS channels are
/// avoided because a group can't start on them. Windows picks its own.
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

/// Check a plan the coordinator sent against this device's own rules, with
/// `remaining` bytes still to send. `Err` says why it goes against them.
pub fn check_plan(
    plan: &DirectPlan,
    me: Side,
    own: &DirectCaps,
    asked: bool,
    trust: PeerTrust,
    remaining: u64,
) -> Result<(), String> {
    if !consents(own, asked, trust) {
        return Err(if trust.trusted() {
            "direct links from the other device are turned off here".into()
        } else {
            "direct links with devices you haven't remembered are turned off here".into()
        });
    }
    if !joins(plan.host_kind, plan.join_kind) {
        return Err("that kind of direct link can't be joined that way".into());
    }
    if plan.host == me {
        if !own.host.contains(&plan.host_kind) {
            return Err("this device can't host that kind of direct link".into());
        }
    } else {
        if !own.join.contains(&plan.join_kind) {
            return Err("this device can't join that kind of direct link".into());
        }
        if own.leaves_with(plan.join_kind) {
            if !own.can_leave {
                return Err("this device doesn't leave its Wi-Fi for direct links".into());
            }
            if !plan.leaves {
                return Err("this device only leaves its Wi-Fi when its user agrees".into());
            }
            if remaining < own.leave_min {
                return Err(format!(
                    "this device only leaves its Wi-Fi with at least {} MB left to send",
                    own.leave_min.div_ceil(1_000_000)
                ));
            }
        }
    }
    Ok(())
}

/// About how many minutes a device that leaves its Wi-Fi for a direct link
/// stays off it, with `remaining` bytes to go.
pub fn minutes_off_wifi(remaining: u64) -> u32 {
    let secs = remaining as f64 / LEAVE_RATE + LEAVE_SWITCH_SECS;
    (secs / 60.0).ceil().max(1.0) as u32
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

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn minutes_off_wifi_round_up_and_count_the_switch() {
        assert_eq!(minutes_off_wifi(0), 1);
        assert_eq!(minutes_off_wifi(250_000_000), 1);
        // 4 GB: 50 s at 80 MB/s plus 10 s of switching.
        assert_eq!(minutes_off_wifi(4_000_000_000), 1);
        assert_eq!(minutes_off_wifi(4_800_000_000), 2);
        assert_eq!(minutes_off_wifi(40_000_000_000), 9);
    }

    #[test]
    fn caps_from_an_older_peer_never_leave_for_small_transfers() {
        let caps: DirectCaps = serde_json::from_str(r#"{"v":1,"can_leave":true}"#).unwrap();
        assert_eq!(caps.leave_min, LEAVE_MIN_REMAINING);
        assert!(!caps.wired && caps.sta_band.is_none());
    }
}
