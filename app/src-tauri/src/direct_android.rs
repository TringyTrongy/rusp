//! Direct Wi-Fi links on Android, over `WifiP2pManager` through JNI. The
//! phone hosts a [`HostKind::WfdGroup`] that other phones fast-join and PCs
//! join as plain Wi-Fi clients, fast-joins another phone's group
//! ([`JoinKind::P2pJoin`]), and pairs with a PC's [`HostKind::WinGroup`]
//! ([`JoinKind::P2pPair`]).
//!
//! - Capabilities: `host` holds `WfdGroup`, and `join` holds `P2pJoin` and
//!   `P2pPair`, on API 29 and up with `FEATURE_WIFI_DIRECT` and Wi-Fi on.
//!   `sta_freq_mhz` and `sta_band` come from the network the phone is on.
//!   `perm` follows `NEARBY_WIFI_DEVICES` (API 33 and up) or fine location
//!   (below): `Granted`, `Askable` or `Denied`. Wi-Fi off goes in `blocked`.
//!   A phone never leaves its Wi-Fi, so `can_leave` and `wired` stay off.
//! - Hosting: `createGroup` with a `WifiP2pConfig.Builder` network name and
//!   passphrase from the credentials, on the plan's frequency or else 5 GHz,
//!   then any band if that won't start, persistent mode off. It resolves
//!   once the group is formed with this phone as owner, with the owner
//!   address as its local address and the group's frequency in its info. A
//!   marker naming the group is written before `createGroup`, for
//!   [`recover`].
//! - Joining: `P2pJoin` connects with the same kind of config; `P2pPair`
//!   discovers peers until the credentials' owner shows up, by device
//!   address or else name, then connects to its device address with
//!   push-button WPS and group owner intent 0. Both resolve once the phone
//!   has an IPv4 address on the group interface.
//! - Teardown removes only a group this app made. `BUSY` answers to
//!   `createGroup` and `connect` are retried a few times, a second apart,
//!   before failing as "Wi-Fi Direct is busy (Quick Share or another app may
//!   be using it)".
//!
//! [`HostKind::WfdGroup`]: rusp_core::direct::HostKind::WfdGroup
//! [`HostKind::WinGroup`]: rusp_core::direct::HostKind::WinGroup
//! [`JoinKind::P2pJoin`]: rusp_core::direct::JoinKind::P2pJoin
//! [`JoinKind::P2pPair`]: rusp_core::direct::JoinKind::P2pPair

use rusp_core::direct::DirectHandle;

/// The phone's provider, or `None` when it can't do Wi-Fi Direct (API
/// below 29, or no `FEATURE_WIFI_DIRECT`). Not offered yet in this build.
pub(crate) fn provider() -> Option<DirectHandle> {
    None
}

/// Remove the Wi-Fi Direct group named in the marker a host left behind,
/// if that group is still up, then the marker. Never touches a group this
/// app didn't make.
pub(crate) fn recover() {}
