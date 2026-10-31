//! Windows: a PC hosts a [`HostKind::WinGroup`] that phones pair with, and
//! joins a phone's [`HostKind::WfdGroup`] as a plain Wi-Fi client
//! ([`JoinKind::Station`]).
//!
//! - Capabilities: `host` holds `WinGroup` while a
//!   `WiFiDirectAdvertisementPublisher` can be made and Wi-Fi is on, and
//!   `join` holds `Station` while the WLAN API has a Wi-Fi interface, which
//!   also sets `can_leave`. `wired` is set when that interface is connected
//!   to no network, and `sta_band` gives the band of the one it is connected
//!   to, when Windows says. Mobile Hotspot on, or Wi-Fi off, goes in
//!   `blocked`. No permission is needed.
//! - Hosting: the publisher runs as autonomous group owner, and a
//!   `WiFiDirectConnectionListener` accepts every pairing request in-app
//!   (custom pairing, confirm only, accepted) while the group is up, keeping
//!   each `WiFiDirectDevice` it connected. The link names the PC by its Wi-Fi
//!   Direct device name, which is its computer name, in `owner()`, and its
//!   address is the group adapter's IPv4 address.
//! - Joining: a temporary WLAN profile from the credentials, then a connect
//!   that waits for an IPv4 address on the phone's network. The network the
//!   PC was on is written to a marker first, and put back when the link is
//!   closed or dropped, or by [`recover`] after a crash.
//!
//! [`HostKind::WinGroup`]: rusp_core::direct::HostKind::WinGroup
//! [`HostKind::WfdGroup`]: rusp_core::direct::HostKind::WfdGroup
//! [`JoinKind::Station`]: rusp_core::direct::JoinKind::Station

use rusp_core::direct::DirectHandle;

/// The PC's provider, or `None` when it has no Wi-Fi adapter that can do
/// Wi-Fi Direct. Not offered yet in this build.
pub(crate) fn provider() -> Option<DirectHandle> {
    None
}

/// Reconnect to the network named in the marker a `Station` join left
/// behind, delete its temporary profile and then the marker. Does nothing
/// without a marker.
pub(crate) fn recover() {}
