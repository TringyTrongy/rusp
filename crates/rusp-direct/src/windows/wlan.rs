//! The few Native Wifi calls the provider makes: what the Wi-Fi adapter is
//! connected to and on which channel, and connecting it to another network
//! and back.
//!
//! The connection's profile and SSID come from a query that Windows 11 24H2
//! puts behind location access; when it is refused, they are simply unknown.
//! The channel comes from queries that carry no network names.

use std::io;
use std::mem::size_of;
use std::ptr::null_mut;

use rusp_core::direct::Band;
use windows::Win32::Foundation::HANDLE;
use windows::Win32::NetworkManagement::WiFi::*;
use windows::core::{GUID, HSTRING, PCWSTR};

/// `wlan_intf_opcode_realtime_connection_quality`, Windows 11 24H2 and
/// later; older versions refuse it and the channel number stands in.
const REALTIME_QUALITY: WLAN_INTF_OPCODE = WLAN_INTF_OPCODE(19);

/// The start of `WLAN_REALTIME_CONNECTION_QUALITY`, up to the first link's
/// centre frequency.
#[repr(C)]
#[derive(Clone, Copy)]
struct RealtimeQuality {
    /// The PHY type, link quality, receive and transmit rates, and whether
    /// it is a multi-link connection.
    _head: [u32; 5],
    links: u32,
    _link_id: u8,
    freq_mhz: u32,
}

/// A Wi-Fi adapter as the Native Wifi API knows it.
#[derive(Debug, Clone, Copy)]
pub(super) struct Interface {
    pub guid: GUID,
    pub state: WLAN_INTERFACE_STATE,
}

impl Interface {
    pub fn connected(&self) -> bool {
        self.state == wlan_interface_state_connected
    }
}

/// The network a Wi-Fi adapter is connected to.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(super) struct Connection {
    /// The saved profile it connected with; empty for a temporary one.
    pub profile: Option<String>,
    pub ssid: Vec<u8>,
}

/// A handle on the Native Wifi service, closed on drop.
pub(super) struct Wlan(HANDLE);

// SAFETY: a client handle is an RPC context handle that any thread may use;
// it isn't tied to the thread that opened it.
unsafe impl Send for Wlan {}

impl Wlan {
    pub fn open() -> io::Result<Wlan> {
        let mut version = 0;
        let mut handle = HANDLE::default();
        // SAFETY: both out-pointers point at locals.
        check(unsafe { WlanOpenHandle(2, None, &mut version, &mut handle) })?;
        Ok(Wlan(handle))
    }

    /// The Wi-Fi adapters, the connected ones first.
    pub fn interfaces(&self) -> Vec<Interface> {
        let mut list: *mut WLAN_INTERFACE_INFO_LIST = null_mut();
        // SAFETY: the list Windows allocates holds `dwNumberOfItems` entries
        // and is freed once they are copied out.
        let mut found = unsafe {
            if WlanEnumInterfaces(self.0, None, &mut list) != 0 || list.is_null() {
                return Vec::new();
            }
            let n = (*list).dwNumberOfItems as usize;
            let items = std::slice::from_raw_parts((*list).InterfaceInfo.as_ptr(), n);
            let found: Vec<Interface> = items
                .iter()
                .map(|i| Interface {
                    guid: i.InterfaceGuid,
                    state: i.isState,
                })
                .collect();
            WlanFreeMemory(list as _);
            found
        };
        found.sort_by_key(|i| !i.connected());
        found
    }

    /// The adapter with this GUID, as it is now.
    pub fn interface(&self, guid: &GUID) -> Option<Interface> {
        self.interfaces().into_iter().find(|i| i.guid == *guid)
    }

    /// Whether the adapter's radio is on, in software and in hardware.
    pub fn radio_on(&self, guid: &GUID) -> bool {
        self.query::<WLAN_RADIO_STATE>(guid, wlan_intf_opcode_radio_state)
            .is_some_and(|r| {
                let n = (r.dwNumberOfPhys as usize).min(r.PhyRadioState.len());
                r.PhyRadioState[..n].iter().any(|p| {
                    p.dot11SoftwareRadioState == dot11_radio_state_on
                        && p.dot11HardwareRadioState == dot11_radio_state_on
                })
            })
    }

    /// The network the adapter is connected to, if it is and Windows tells.
    pub fn connection(&self, guid: &GUID) -> Option<Connection> {
        let c =
            self.query::<WLAN_CONNECTION_ATTRIBUTES>(guid, wlan_intf_opcode_current_connection)?;
        if c.isState != wlan_interface_state_connected {
            return None;
        }
        let ssid = &c.wlanAssociationAttributes.dot11Ssid;
        let len = (ssid.uSSIDLength as usize).min(ssid.ucSSID.len());
        let profile = (c.wlanConnectionMode == wlan_connection_mode_profile
            || c.wlanConnectionMode == wlan_connection_mode_auto)
            .then(|| wide_str(&c.strProfileName))
            .filter(|p| !p.is_empty());
        Some(Connection {
            profile,
            ssid: ssid.ucSSID[..len].to_vec(),
        })
    }

    /// The centre frequency of the channel the adapter is connected on, in
    /// MHz.
    pub fn frequency(&self, guid: &GUID) -> Option<u32> {
        if let Some(q) = self.query::<RealtimeQuality>(guid, REALTIME_QUALITY)
            && q.links > 0
            && q.freq_mhz > 0
        {
            return Some(q.freq_mhz);
        }
        self.query::<u32>(guid, wlan_intf_opcode_channel_number)
            .and_then(channel_freq)
    }

    /// Ask the adapter to look for `ssid` now, so a connect finds it sooner.
    pub fn scan(&self, guid: &GUID, ssid: &str) {
        let ssid = dot11_ssid(ssid);
        // SAFETY: the SSID lives across the call.
        unsafe {
            WlanScan(self.0, guid, Some(&ssid), None, None);
        }
    }

    /// Connect to `ssid` with a profile that is used once and never saved.
    pub fn connect_temporary(
        &self,
        guid: &GUID,
        profile_xml: &[u16],
        ssid: &str,
    ) -> io::Result<()> {
        debug_assert_eq!(profile_xml.last(), Some(&0));
        let mut ssid = dot11_ssid(ssid);
        let params = WLAN_CONNECTION_PARAMETERS {
            wlanConnectionMode: wlan_connection_mode_temporary_profile,
            strProfile: PCWSTR(profile_xml.as_ptr()),
            pDot11Ssid: &mut ssid,
            pDesiredBssidList: null_mut(),
            dot11BssType: dot11_BSS_type_infrastructure,
            dwFlags: 0,
        };
        // SAFETY: the profile is NUL-terminated, and it and the SSID live
        // across the call, which copies them.
        check(unsafe { WlanConnect(self.0, guid, &params, None) })
    }

    /// Connect with the saved profile `name`.
    pub fn connect_profile(&self, guid: &GUID, name: &str) -> io::Result<()> {
        let name = HSTRING::from(name);
        let params = WLAN_CONNECTION_PARAMETERS {
            wlanConnectionMode: wlan_connection_mode_profile,
            strProfile: PCWSTR(name.as_ptr()),
            pDot11Ssid: null_mut(),
            pDesiredBssidList: null_mut(),
            dot11BssType: dot11_BSS_type_infrastructure,
            dwFlags: 0,
        };
        // SAFETY: the name is NUL-terminated and lives across the call.
        check(unsafe { WlanConnect(self.0, guid, &params, None) })
    }

    pub fn disconnect(&self, guid: &GUID) -> io::Result<()> {
        // SAFETY: plain call on an open handle.
        check(unsafe { WlanDisconnect(self.0, guid, None) })
    }

    /// A fixed-size answer to `opcode`, if Windows gives one.
    fn query<T: Copy>(&self, guid: &GUID, opcode: WLAN_INTF_OPCODE) -> Option<T> {
        let mut size = 0u32;
        let mut data = null_mut();
        // SAFETY: Windows allocates `size` bytes at `data`; a value is read
        // only when that is enough for `T`, unaligned, and the block is freed.
        unsafe {
            if WlanQueryInterface(self.0, guid, opcode, None, &mut size, &mut data, None) != 0
                || data.is_null()
            {
                return None;
            }
            let value =
                (size as usize >= size_of::<T>()).then(|| (data as *const T).read_unaligned());
            WlanFreeMemory(data);
            value
        }
    }
}

impl Drop for Wlan {
    fn drop(&mut self) {
        // SAFETY: the handle was opened by `open` and is closed once.
        unsafe {
            WlanCloseHandle(self.0, None);
        }
    }
}

fn check(code: u32) -> io::Result<()> {
    match code {
        0 => Ok(()),
        code => Err(io::Error::from_raw_os_error(code as i32)),
    }
}

fn dot11_ssid(ssid: &str) -> DOT11_SSID {
    let mut out = DOT11_SSID::default();
    let bytes = &ssid.as_bytes()[..ssid.len().min(out.ucSSID.len())];
    out.ucSSID[..bytes.len()].copy_from_slice(bytes);
    out.uSSIDLength = bytes.len() as u32;
    out
}

/// A NUL-terminated UTF-16 buffer as a string.
fn wide_str(wide: &[u16]) -> String {
    let end = wide.iter().position(|&c| c == 0).unwrap_or(wide.len());
    String::from_utf16_lossy(&wide[..end])
}

/// The centre frequency of a 2.4 or 5 GHz channel. A 6 GHz channel can't
/// be told from one of these by its number alone.
pub(super) fn channel_freq(channel: u32) -> Option<u32> {
    match channel {
        1..=13 => Some(2407 + 5 * channel),
        14 => Some(2484),
        32..=177 => Some(5000 + 5 * channel),
        _ => None,
    }
}

pub(super) fn band(freq_mhz: u32) -> Band {
    match freq_mhz {
        2400..=2500 => Band::TwoGhz,
        4900..=5900 => Band::FiveGhz,
        5925..=7125 => Band::SixGhz,
        _ => Band::Auto,
    }
}

// The first link's frequency sits after six 32-bit fields and its one-byte
// id.
const _: () = assert!(std::mem::offset_of!(RealtimeQuality, freq_mhz) == 28);

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn channels_map_to_their_band() {
        assert_eq!(channel_freq(1), Some(2412));
        assert_eq!(channel_freq(6), Some(2437));
        assert_eq!(channel_freq(14), Some(2484));
        assert_eq!(channel_freq(36), Some(5180));
        assert_eq!(channel_freq(149), Some(5745));
        assert_eq!(channel_freq(0), None);
        assert_eq!(channel_freq(200), None);
        assert_eq!(band(2437), Band::TwoGhz);
        assert_eq!(band(5745), Band::FiveGhz);
        assert_eq!(band(5955), Band::SixGhz);
        assert_eq!(band(60_000), Band::Auto);
    }

    #[test]
    fn ssids_are_cut_to_32_bytes() {
        let s = dot11_ssid("DIRECT-ab12345678");
        assert_eq!(&s.ucSSID[..s.uSSIDLength as usize], b"DIRECT-ab12345678");
        let long = "x".repeat(40);
        assert_eq!(dot11_ssid(&long).uSSIDLength, 32);
    }

    #[test]
    fn wide_strings_stop_at_nul() {
        let mut w = [0u16; 8];
        for (i, c) in "Home".encode_utf16().enumerate() {
            w[i] = c;
        }
        assert_eq!(wide_str(&w), "Home");
    }
}
