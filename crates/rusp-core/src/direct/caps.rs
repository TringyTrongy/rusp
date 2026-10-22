//! What a device can do towards a direct link, as it tells the other side.

use serde::{Deserialize, Serialize};

use crate::protocol::Platform;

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
    pub join: Vec<JoinKind>,
    /// The channel of the router the device is on, when known.
    pub sta_freq_mhz: Option<u32>,
    pub perm: Perm,
    /// Why the device can't take part right now, e.g. "Wi-Fi is off".
    pub blocked: Option<String>,
    pub platform: Platform,
}
