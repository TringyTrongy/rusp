//! The PC's network adapters, for the addresses of a direct link.
//!
//! A Wi-Fi Direct capable adapter brings Wi-Fi Direct virtual adapters
//! along: 802.11 adapters that the Native Wifi API doesn't list. One is the
//! PC's Wi-Fi Direct device, whose hardware address is the one phones see
//! in peer discovery; another carries the group the PC hosts, and gets an
//! address from Internet Connection Sharing (192.168.137.1) once it is up.

use std::net::{IpAddr, Ipv4Addr};

use windows::Win32::Foundation::ERROR_BUFFER_OVERFLOW;
use windows::Win32::NetworkManagement::IpHelper::*;
use windows::Win32::NetworkManagement::Ndis::IfOperStatusUp;
use windows::Win32::Networking::WinSock::{AF_INET, AF_UNSPEC, SOCKADDR_IN};
use windows::core::GUID;

#[derive(Debug, Clone, PartialEq, Eq)]
pub(super) struct Adapter {
    /// Its GUID, like `D60D6A9A-5325-414D-A2B9-B0AF9298AF43`.
    pub guid: String,
    /// An 802.11 adapter, real or virtual.
    pub wifi: bool,
    pub mac: Vec<u8>,
    pub up: bool,
    /// IPv4 addresses with their prefix length.
    pub ipv4: Vec<(Ipv4Addr, u8)>,
}

impl Adapter {
    /// An address other devices can reach it at: not link-local.
    fn routable(&self) -> impl Iterator<Item = Ipv4Addr> + '_ {
        self.ipv4
            .iter()
            .map(|(ip, _)| *ip)
            .filter(|ip| !ip.is_link_local() && !ip.is_unspecified())
    }
}

/// A GUID the way [`Adapter::guid`] spells it.
pub(super) fn guid_str(guid: &GUID) -> String {
    format!("{guid:?}")
}

/// Every adapter, with its addresses. Empty if Windows won't say.
pub(super) fn adapters() -> Vec<Adapter> {
    let flags = GAA_FLAG_SKIP_ANYCAST | GAA_FLAG_SKIP_MULTICAST | GAA_FLAG_SKIP_DNS_SERVER;
    let mut size = 16 * 1024u32;
    for _ in 0..3 {
        // `u64`s keep the list as aligned as its 64-bit fields need.
        let mut buf = vec![0u64; (size as usize).div_ceil(8)];
        let list = buf.as_mut_ptr() as *mut IP_ADAPTER_ADDRESSES_LH;
        // SAFETY: the buffer holds `size` bytes, which Windows fills with a
        // linked list of entries that all point inside it.
        let rc = unsafe {
            GetAdaptersAddresses(u32::from(AF_UNSPEC.0), flags, None, Some(list), &mut size)
        };
        if rc == ERROR_BUFFER_OVERFLOW.0 {
            continue;
        }
        if rc != 0 {
            return Vec::new();
        }
        // SAFETY: as above; the list is only read while `buf` lives.
        return unsafe { read(list) };
    }
    Vec::new()
}

/// # Safety
/// `list` is the start of a list `GetAdaptersAddresses` filled in.
unsafe fn read(mut list: *const IP_ADAPTER_ADDRESSES_LH) -> Vec<Adapter> {
    let mut out = Vec::new();
    while let Some(a) = unsafe { list.as_ref() } {
        let mut ipv4 = Vec::new();
        let mut u = a.FirstUnicastAddress;
        while let Some(addr) = unsafe { u.as_ref() } {
            let sa = addr.Address.lpSockaddr;
            if !sa.is_null() && unsafe { (*sa).sa_family } == AF_INET {
                let sin = unsafe { &*(sa as *const SOCKADDR_IN) };
                // SAFETY: an AF_INET address holds its IPv4 address.
                let raw = unsafe { sin.sin_addr.S_un.S_addr };
                ipv4.push((Ipv4Addr::from(u32::from_be(raw)), addr.OnLinkPrefixLength));
            }
            u = addr.Next;
        }
        let name = unsafe { a.AdapterName.to_string() }.unwrap_or_default();
        let mac_len = (a.PhysicalAddressLength as usize).min(a.PhysicalAddress.len());
        out.push(Adapter {
            guid: name.trim_matches(['{', '}']).to_ascii_uppercase(),
            wifi: a.IfType == IF_TYPE_IEEE80211,
            mac: a.PhysicalAddress[..mac_len].to_vec(),
            up: a.OperStatus == IfOperStatusUp,
            ipv4,
        });
        list = a.Next;
    }
    out
}

/// The Wi-Fi Direct virtual adapters: 802.11 adapters other than the Wi-Fi
/// adapters themselves (`stations`).
pub(super) fn wfd<'a>(
    all: &'a [Adapter],
    stations: &[String],
) -> impl Iterator<Item = &'a Adapter> {
    all.iter()
        .filter(move |a| a.wifi && a.mac.len() == 6 && !stations.contains(&a.guid))
}

/// The adapter carrying a group the PC brought up, and its address: a Wi-Fi
/// Direct virtual adapter that is up with a routable address, preferring one
/// that had no such address `before` the group started.
pub(super) fn group(
    all: &[Adapter],
    stations: &[String],
    before: &[Adapter],
) -> Option<(String, Ipv4Addr)> {
    let had = |guid: &str, ip: Ipv4Addr| {
        before
            .iter()
            .any(|b| b.guid == guid && b.up && b.routable().any(|i| i == ip))
    };
    let up: Vec<(String, Ipv4Addr)> = wfd(all, stations)
        .filter(|a| a.up)
        .flat_map(|a| a.routable().map(|ip| (a.guid.clone(), ip)))
        .collect();
    up.iter()
        .find(|(guid, ip)| !had(guid, *ip))
        .or_else(|| (up.len() == 1).then(|| &up[0]))
        .cloned()
}

/// The PC's Wi-Fi Direct device address, like `16:ac:60:57:35:87`: the
/// hardware address of the one Wi-Fi Direct virtual adapter that isn't
/// carrying the group. `None` when that isn't clear.
pub(super) fn device_address(all: &[Adapter], stations: &[String], group: &str) -> Option<String> {
    let mut rest = wfd(all, stations).filter(|a| a.guid != group);
    match (rest.next(), rest.next()) {
        (Some(a), None) => Some(mac_str(&a.mac)),
        _ => None,
    }
}

pub(super) fn mac_str(mac: &[u8]) -> String {
    mac.iter()
        .map(|b| format!("{b:02x}"))
        .collect::<Vec<_>>()
        .join(":")
}

/// The address adapter `guid` has on the network of `hosts`: one in the
/// same subnet as any of them.
pub(super) fn address_towards(all: &[Adapter], guid: &str, hosts: &[IpAddr]) -> Option<Ipv4Addr> {
    let adapter = all.iter().find(|a| a.guid == guid && a.up)?;
    adapter
        .ipv4
        .iter()
        .filter(|(ip, _)| !ip.is_link_local())
        .find(|(ip, len)| {
            hosts.iter().any(|h| match h {
                IpAddr::V4(h) => h != ip && same_subnet(*ip, *h, *len),
                IpAddr::V6(_) => false,
            })
        })
        .map(|(ip, _)| *ip)
}

fn same_subnet(a: Ipv4Addr, b: Ipv4Addr, prefix: u8) -> bool {
    if prefix == 0 || prefix > 32 {
        return false;
    }
    let mask = u32::MAX << (32 - u32::from(prefix));
    u32::from(a) & mask == u32::from(b) & mask
}

#[cfg(test)]
mod tests {
    use super::*;

    const STA: &str = "D60D6A9A-5325-414D-A2B9-B0AF9298AF43";
    const WFD_DEVICE: &str = "ACB6BEDB-7FFB-46FA-873C-15B8C8D85258";
    const WFD_ROLE: &str = "A1BA2F4B-D012-4C99-BC80-19EEB1BECEF3";

    fn adapter(guid: &str, wifi: bool, mac: [u8; 6], up: bool, ipv4: &[(&str, u8)]) -> Adapter {
        Adapter {
            guid: guid.into(),
            wifi,
            mac: mac.to_vec(),
            up,
            ipv4: ipv4
                .iter()
                .map(|(ip, len)| (ip.parse().unwrap(), *len))
                .collect(),
        }
    }

    /// The adapters of the MT7922 PC this was built on, while its group was
    /// up (as `ipconfig` showed them, without the filter drivers).
    fn hosting() -> Vec<Adapter> {
        vec![
            adapter(
                WFD_DEVICE,
                true,
                [0x16, 0xac, 0x60, 0x57, 0x35, 0x87],
                false,
                &[("169.254.179.206", 16)],
            ),
            adapter(
                WFD_ROLE,
                true,
                [0x16, 0xac, 0x60, 0x57, 0x25, 0x97],
                true,
                &[("192.168.137.1", 24)],
            ),
            adapter(
                "7FC57CC3-0C9E-4B85-B602-0784F835E354",
                false,
                [0, 0x50, 0x56, 0xc0, 0, 1],
                true,
                &[("192.168.117.1", 24)],
            ),
            adapter(
                STA,
                true,
                [0x14, 0xac, 0x60, 0x57, 0x15, 0xa7],
                true,
                &[("192.168.0.14", 24)],
            ),
        ]
    }

    fn idle() -> Vec<Adapter> {
        let mut all = hosting();
        all[1].up = false;
        all[1].ipv4 = vec![("169.254.114.241".parse().unwrap(), 16)];
        all
    }

    #[test]
    fn finds_the_group_and_the_device_address() {
        let stations = vec![STA.to_string()];
        let (guid, ip) = group(&hosting(), &stations, &idle()).unwrap();
        assert_eq!(guid, WFD_ROLE);
        assert_eq!(ip, Ipv4Addr::new(192, 168, 137, 1));
        assert_eq!(
            device_address(&hosting(), &stations, &guid).as_deref(),
            Some("16:ac:60:57:35:87")
        );
        assert!(group(&idle(), &stations, &idle()).is_none());
    }

    #[test]
    fn a_group_already_up_counts_only_when_alone() {
        let stations = vec![STA.to_string()];
        // Up before and after: still taken when it is the only one.
        assert_eq!(
            group(&hosting(), &stations, &hosting()).unwrap().0,
            WFD_ROLE
        );
        // With a second one up from before, the new one wins.
        let mut before = hosting();
        before[0].up = true;
        before[0].ipv4 = vec![("192.168.173.1".parse().unwrap(), 24)];
        let mut now = before.clone();
        now[1].ipv4 = vec![("192.168.137.1".parse().unwrap(), 24)];
        before[1].up = false;
        assert_eq!(group(&now, &stations, &before).unwrap().0, WFD_ROLE);
    }

    #[test]
    fn no_device_address_when_it_is_ambiguous() {
        let stations = vec![STA.to_string()];
        let mut all = hosting();
        all.push(adapter(
            "0D56F9E9-7D4D-45D9-A349-2A87C025E3A4",
            true,
            [0x16, 0xac, 0x60, 0x57, 0x45, 0xa7],
            false,
            &[],
        ));
        assert_eq!(device_address(&all, &stations, WFD_ROLE), None);
    }

    #[test]
    fn the_station_address_must_face_the_host() {
        let mut all = hosting();
        let hosts: Vec<IpAddr> = vec!["192.168.49.1".parse().unwrap()];
        assert_eq!(address_towards(&all, STA, &hosts), None);
        all[3].ipv4 = vec![("192.168.49.51".parse().unwrap(), 24)];
        assert_eq!(
            address_towards(&all, STA, &hosts),
            Some(Ipv4Addr::new(192, 168, 49, 51))
        );
        // Never the host's own address, nor a link-local one.
        all[3].ipv4 = vec![("192.168.49.1".parse().unwrap(), 24)];
        assert_eq!(address_towards(&all, STA, &hosts), None);
        all[3].up = false;
        assert_eq!(address_towards(&all, STA, &hosts), None);
    }

    #[test]
    fn subnets_and_addresses_format() {
        let a = Ipv4Addr::new(192, 168, 49, 51);
        assert!(same_subnet(a, Ipv4Addr::new(192, 168, 49, 1), 24));
        assert!(!same_subnet(a, Ipv4Addr::new(192, 168, 50, 1), 24));
        assert!(same_subnet(a, Ipv4Addr::new(192, 168, 50, 1), 16));
        assert!(!same_subnet(a, a, 0));
        assert_eq!(
            mac_str(&[0x16, 0xac, 0x60, 0x57, 0x35, 0x87]),
            "16:ac:60:57:35:87"
        );
        let guid = GUID::try_from(STA).unwrap();
        assert_eq!(guid_str(&guid), STA);
    }
}
