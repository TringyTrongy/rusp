//! Direct Wi-Fi links on desktop platforms, shared by the app, the CLI and
//! the terminal UI. Only Windows has them; elsewhere this crate is empty and
//! [`provider`] gives `None`, so transfers stay on the local network or the
//! relay.
//!
//! The Windows provider hosts a [`HostKind::WinGroup`] that phones pair
//! with, and joins a phone's [`HostKind::WfdGroup`] as a
//! [`JoinKind::Station`]. Everything above the Wi-Fi network is
//! `rusp-core`'s.
//!
//! [`HostKind::WinGroup`]: rusp_core::direct::HostKind::WinGroup
//! [`HostKind::WfdGroup`]: rusp_core::direct::HostKind::WfdGroup
//! [`JoinKind::Station`]: rusp_core::direct::JoinKind::Station

use rusp_core::direct::DirectHandle;

#[cfg(windows)]
mod windows;
// `self::`, since the `windows` crate goes by the same name.
#[cfg(windows)]
use self::windows as platform;

#[cfg(not(windows))]
mod platform {
    use rusp_core::direct::DirectHandle;

    pub(crate) fn provider() -> Option<DirectHandle> {
        None
    }

    pub(crate) fn recover() {}

    pub(crate) fn radio() -> Option<rusp_core::nearby::RadioHandle> {
        None
    }
}

/// This device's direct-link provider, or `None` where it has none: on a
/// platform other than Windows, or a PC without Wi-Fi. Made once at start
/// and shared by every transfer; a frontend hands it to a transfer through
/// [`Settings::with_direct`](rusp_core::Settings::with_direct), which leaves
/// it out while "Direct connection" is off.
pub fn provider() -> Option<DirectHandle> {
    platform::provider()
}

/// This device's Bluetooth LE radio, for finding Nearby devices that share
/// no network with it, or `None` where it has none.
pub fn radio() -> Option<rusp_core::nearby::RadioHandle> {
    platform::radio()
}

/// Put back the Wi-Fi network a direct link took this device off, if the
/// process that joined it ended before it could. Call once at start, before
/// any transfer, whether or not "Direct connection" is on.
pub fn recover() {
    platform::recover();
}
