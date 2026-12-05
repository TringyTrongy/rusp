//! Windows: a PC hosts a [`HostKind::WinGroup`] that phones pair with, and
//! joins a phone's [`HostKind::WfdGroup`] as a plain Wi-Fi client
//! ([`JoinKind::Station`]).
//!
//! - Capabilities: `join` holds `Station` while the WLAN API has a Wi-Fi
//!   adapter, which also sets `can_leave`, and `host` holds `WinGroup` when
//!   a `WiFiDirectAdvertisementPublisher` can be made and the adapter has
//!   Wi-Fi Direct virtual adapters. `wired` is set when the adapter is
//!   connected to no network, and `sta_band` gives the band of the one it is
//!   connected to, when Windows says. Mobile Hotspot on, or Wi-Fi off, goes
//!   in `blocked`. No permission is needed.
//! - Hosting: the publisher runs as autonomous group owner, and a
//!   `WiFiDirectConnectionListener` accepts every pairing request in-app
//!   (custom pairing, confirm only, accepted) while the group is up, keeping
//!   each `WiFiDirectDevice` it connected. The link names the PC by its Wi-Fi
//!   Direct device name, which is its computer name, and device address in
//!   `owner()`, and its address is the group adapter's IPv4 address.
//! - Joining: a temporary WLAN profile from the credentials, then a connect
//!   that waits for an IPv4 address on the phone's network. The network the
//!   PC was on is written to a marker first, and put back when the link is
//!   closed or dropped, or by [`recover`] after a crash.
//!
//! [`HostKind::WinGroup`]: rusp_core::direct::HostKind::WinGroup
//! [`HostKind::WfdGroup`]: rusp_core::direct::HostKind::WfdGroup
//! [`JoinKind::Station`]: rusp_core::direct::JoinKind::Station

mod adapters;
mod ble;
mod host;
mod join;
mod wlan;

use rusp_core::direct::{
    Band, BoxFut, DirectCaps, DirectHandle, DirectPlan, HostKind, HostedLink, JoinKind, JoinedLink,
    LinkCredentials, LinkProvider,
};
use rusp_core::{Error, Platform, Result};
use windows::Devices::WiFiDirect::WiFiDirectAdvertisementPublisher;
use windows::Networking::Connectivity::NetworkInformation;
use windows::Networking::NetworkOperators::{
    NetworkOperatorTetheringManager, TetheringOperationalState,
};
use windows::Win32::NetworkManagement::WiFi::wlan_interface_state_disconnected;

use self::adapters::guid_str;
use self::wlan::Wlan;

/// What a direct link is, shown when its band isn't known.
const KIND: &str = "Wi-Fi Direct";
const WIFI_OFF: &str = "Wi-Fi is off";
const NO_WIFI: &str = "This PC has no Wi-Fi";

/// The PC's Bluetooth LE radio for Nearby, or `None` without one.
pub(crate) fn radio() -> Option<rusp_core::nearby::RadioHandle> {
    ble::radio().map(|r| rusp_core::nearby::RadioHandle(std::sync::Arc::new(r)))
}

/// The PC's provider, or `None` when it has no Wi-Fi adapter.
pub(crate) fn provider() -> Option<DirectHandle> {
    let wlan = Wlan::open().ok()?;
    if wlan.interfaces().is_empty() {
        return None;
    }
    Some(DirectHandle::new(Provider {
        publisher: WiFiDirectAdvertisementPublisher::new().is_ok(),
    }))
}

/// Reconnect to the network named in the marker a `Station` join left
/// behind, then delete the marker. Does nothing without a marker, or while
/// the Rusp that wrote it still runs.
pub(crate) fn recover() {
    join::recover();
}

struct Provider {
    /// Windows can make a Wi-Fi Direct publisher at all.
    publisher: bool,
}

impl LinkProvider for Provider {
    fn caps(&self) -> DirectCaps {
        let mut caps = DirectCaps::new(Platform::Windows);
        let Ok(wlan) = Wlan::open() else {
            caps.blocked = Some(WIFI_OFF.into());
            return caps;
        };
        let interfaces = wlan.interfaces();
        let Some(iface) = interfaces.first() else {
            caps.blocked = Some(WIFI_OFF.into());
            return caps;
        };
        caps.join = vec![JoinKind::Station];
        caps.can_leave = true;
        if !wlan.radio_on(&iface.guid) {
            caps.blocked = Some(WIFI_OFF.into());
            return caps;
        }
        let stations: Vec<String> = interfaces.iter().map(|i| guid_str(&i.guid)).collect();
        if self.publisher
            && adapters::wfd(&adapters::adapters(), &stations)
                .next()
                .is_some()
        {
            caps.host = vec![HostKind::WinGroup];
        }
        if iface.connected() {
            caps.sta_freq_mhz = wlan.frequency(&iface.guid);
            caps.sta_band = caps
                .sta_freq_mhz
                .map(wlan::band)
                .filter(|b| *b != Band::Auto);
        } else {
            caps.wired = iface.state == wlan_interface_state_disconnected;
        }
        if hotspot_on() {
            caps.blocked = Some("Mobile hotspot is on".into());
        }
        caps
    }

    fn host(
        &self,
        plan: &DirectPlan,
        creds: LinkCredentials,
    ) -> BoxFut<'_, Result<Box<dyn HostedLink>>> {
        if plan.host_kind != HostKind::WinGroup {
            return unsupported("This PC can't host that kind of direct link");
        }
        host::host(creds)
    }

    fn join(
        &self,
        plan: &DirectPlan,
        creds: &LinkCredentials,
    ) -> BoxFut<'_, Result<Box<dyn JoinedLink>>> {
        if plan.join_kind != JoinKind::Station {
            return unsupported("This PC can't join that kind of direct link");
        }
        join::join(creds.clone())
    }
}

fn unsupported<T: Send + 'static>(why: &'static str) -> BoxFut<'static, Result<T>> {
    Box::pin(async move { Err(Error::Input(why.into())) })
}

/// The GUIDs of the PC's Wi-Fi adapters, which the Wi-Fi Direct virtual
/// adapters are told apart from.
fn station_guids() -> Vec<String> {
    Wlan::open()
        .map(|wlan| {
            wlan.interfaces()
                .iter()
                .map(|i| guid_str(&i.guid))
                .collect()
        })
        .unwrap_or_default()
}

/// Whether the PC is sharing its connection over Mobile Hotspot, which
/// holds the Wi-Fi Direct role a group needs and goes when the Wi-Fi
/// adapter joins another network.
fn hotspot_on() -> bool {
    let state = || -> windows::core::Result<TetheringOperationalState> {
        let profile = NetworkInformation::GetInternetConnectionProfile()?;
        NetworkOperatorTetheringManager::CreateFromConnectionProfile(&profile)?
            .TetheringOperationalState()
    };
    state().is_ok_and(|s| s == TetheringOperationalState::On)
}
