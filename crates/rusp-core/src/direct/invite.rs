//! A direct link offered through the sender's QR code, for two devices that
//! share no network.
//!
//! While it waits, a sender that can host brings up a Wi-Fi Direct network
//! and announces how to join it with [`Event::Invite`](crate::Event::Invite).
//! Frontends put that next to the code in the QR code
//! ([`qr_text`]): `RUSP1:<CODE>:<INVITE>`, all of it in QR's compact
//! alphanumeric mode. A receiver that scans it ([`read_qr`]) joins the
//! network first and then looks for the sender on it like on any local
//! network, so the transfer runs over the direct link from the start.
//!
//! The QR code holds the network's passphrase. Whoever can scan it can
//! already receive the files, which the code alone allows; the network is
//! the sender's own, only up while the code is shown, and carries nothing
//! but the authenticated transfer.
//!
//! A Windows sender's network takes any device that pairs with it, with no
//! passphrase, while the code is shown. That is no more than sharing a
//! local network with it: a device that pairs reaches the same code-locked
//! transfer, behind the firewall's rules for public networks.

use std::fmt;
use std::net::{IpAddr, SocketAddr};
use std::time::Duration;

use tokio::time::timeout;

use super::{
    Band, DirectCaps, DirectPlan, HostKind, HostedLink, JoinKind, JoinedLink, LinkCredentials,
    LinkInfo, Perm, Secret, Side,
};
use crate::events::{DirectStage, Event, EventSink, Via};
use crate::transport::Options;

/// What QR text starts with when it carries an invite.
const PREFIX: &str = "RUSP1:";

/// How to join the network a sender brought up for its QR code.
#[derive(Clone, PartialEq, Eq)]
pub struct Invite {
    pub host_kind: HostKind,
    pub ssid: String,
    pub passphrase: Secret,
    pub freq_mhz: Option<u32>,
    /// A pairing joiner's way to find the host, as in [`LinkCredentials`].
    pub owner_name: Option<String>,
    pub owner_addr: Option<String>,
}

impl fmt::Debug for Invite {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Invite")
            .field("host_kind", &self.host_kind)
            .field("ssid", &self.ssid)
            .field("passphrase", &format_args!("<redacted>"))
            .field("freq_mhz", &self.freq_mhz)
            .field("owner_name", &self.owner_name)
            .field("owner_addr", &self.owner_addr)
            .finish()
    }
}

impl Invite {
    /// The invite as base32 text (`A`–`Z`, `2`–`7`).
    pub fn encode(&self) -> Secret {
        let mut b = Vec::with_capacity(96);
        b.push(match self.host_kind {
            HostKind::WfdGroup => 0,
            HostKind::WinGroup => 1,
            // Never hosted for a QR code; refused when read back.
            HostKind::Unknown => u8::MAX,
        });
        let freq = self
            .freq_mhz
            .and_then(|f| u16::try_from(f).ok())
            .unwrap_or(0);
        b.extend_from_slice(&freq.to_be_bytes());
        put_str(&mut b, &self.ssid);
        put_str(&mut b, self.passphrase.expose());
        put_str(&mut b, self.owner_name.as_deref().unwrap_or(""));
        if let Some(mac) = self.owner_addr.as_deref().and_then(parse_mac) {
            b.extend_from_slice(&mac);
        }
        let text = base32(&b);
        zeroize::Zeroize::zeroize(&mut b);
        Secret::new(text)
    }

    /// Read an invite written by [`encode`](Self::encode). `None` if it
    /// isn't one.
    pub fn decode(text: &str) -> Option<Invite> {
        let mut bytes = zeroize::Zeroizing::new(unbase32(text)?);
        let mut r = Reader(&mut bytes[..]);
        let host_kind = match r.u8()? {
            0 => HostKind::WfdGroup,
            1 => HostKind::WinGroup,
            _ => return None,
        };
        let freq = u16::from_be_bytes([r.u8()?, r.u8()?]);
        let ssid = r.str()?;
        let passphrase = Secret::new(r.str()?);
        let owner_name = Some(r.str()?).filter(|n| !n.is_empty());
        let owner_addr = match r.0.len() {
            0 => None,
            6 => Some(
                r.0.iter()
                    .map(|b| format!("{b:02x}"))
                    .collect::<Vec<_>>()
                    .join(":"),
            ),
            _ => return None,
        };
        // A network name that Wi-Fi allows, and a WPA2 passphrase.
        if ssid.is_empty() || ssid.len() > 32 || !(8..=63).contains(&passphrase.expose().len()) {
            return None;
        }
        if host_kind == HostKind::WinGroup && owner_name.is_none() && owner_addr.is_none() {
            return None;
        }
        Some(Invite {
            host_kind,
            ssid,
            passphrase,
            freq_mhz: (freq != 0).then_some(u32::from(freq)),
            owner_name,
            owner_addr,
        })
    }

    /// How the receiver joins: straight into an Android group, or by pairing
    /// with a Windows one.
    pub fn join_kind(&self) -> JoinKind {
        match self.host_kind {
            HostKind::WinGroup => JoinKind::P2pPair,
            HostKind::WfdGroup | HostKind::Unknown => JoinKind::P2pJoin,
        }
    }

    /// The link this invite sets up, with `host` the side that brought the
    /// network up.
    pub(crate) fn plan(&self, host: Side) -> DirectPlan {
        let (band, freq_mhz) = band_of(self.freq_mhz);
        DirectPlan {
            generation: 0,
            host,
            host_kind: self.host_kind,
            join_kind: self.join_kind(),
            band,
            freq_mhz,
            leaves: false,
        }
    }

    pub(crate) fn credentials(&self) -> LinkCredentials {
        let (band, freq_mhz) = band_of(self.freq_mhz);
        LinkCredentials {
            ssid: self.ssid.clone(),
            passphrase: self.passphrase.clone(),
            band,
            freq_mhz,
            addrs: Vec::new(),
            port: 0,
            owner_name: self.owner_name.clone(),
            owner_addr: self.owner_addr.clone(),
        }
    }
}

/// The text of the sender's QR code: the code in capitals, and the invite
/// after it when there is one.
pub fn qr_text(code: &str, invite: Option<&str>) -> String {
    match invite {
        Some(i) => format!("{PREFIX}{}:{i}", code.to_uppercase()),
        None => code.to_uppercase(),
    }
}

/// Split scanned QR text into the code and the invite, if it carries one.
/// Text without the prefix is all code; the code comes back as scanned, for
/// the caller to check.
pub fn read_qr(text: &str) -> (String, Option<Invite>) {
    let text = text.trim();
    let Some(rest) = text
        .get(..PREFIX.len())
        .filter(|p| p.eq_ignore_ascii_case(PREFIX))
        .map(|_| &text[PREFIX.len()..])
    else {
        return (text.to_string(), None);
    };
    match rest.rsplit_once(':') {
        Some((code, invite)) => (code.to_string(), Invite::decode(invite)),
        None => (rest.to_string(), None),
    }
}

/// Sender: bring up a network for the QR code and announce it with
/// [`Event::Invite`]. `None` when this device can't host one right now; the
/// code works as always then.
pub(crate) async fn host(opts: &Options, events: &dyn EventSink) -> Option<Box<dyn HostedLink>> {
    if !opts.invite {
        return None;
    }
    let (link, invite) = host_network(opts, Side::Sender).await?;
    events.emit(Event::Invite {
        invite: invite.encode(),
    });
    Some(link)
}

fn host_kind(caps: &DirectCaps) -> Option<HostKind> {
    [HostKind::WfdGroup, HostKind::WinGroup]
        .into_iter()
        .find(|k| caps.host.contains(k))
}

/// Bring up a network that a QR code invites the other device onto, with
/// `host` the side this device is. `None` when it can't right now.
pub(crate) async fn host_network(
    opts: &Options,
    host: Side,
) -> Option<(Box<dyn HostedLink>, Invite)> {
    let provider = &opts.direct.as_ref()?.0;
    let caps = provider.caps();
    if caps.blocked.is_some() {
        return None;
    }
    let host_kind = host_kind(&caps)?;
    let perm = match caps.perm {
        Perm::Askable => provider.request_permission().await,
        p => p,
    };
    if !matches!(perm, Perm::Granted | Perm::NotNeeded) {
        return None;
    }
    let mut invite = Invite {
        host_kind,
        ssid: String::new(),
        passphrase: Secret::new(String::new()),
        freq_mhz: None,
        owner_name: None,
        owner_addr: None,
    };
    let plan = DirectPlan {
        band: Band::FiveGhz,
        ..invite.plan(host)
    };
    let creds = LinkCredentials::generate(&plan);
    invite.ssid = creds.ssid.clone();
    invite.passphrase = creds.passphrase.clone();
    let link = match timeout(opts.timeouts.host, provider.host(&plan, creds)).await {
        Ok(Ok(link)) => link,
        Ok(Err(e)) => {
            tracing::debug!("no network for the QR code: {e}");
            return None;
        }
        Err(_) => {
            tracing::debug!("no network for the QR code: took too long");
            return None;
        }
    };
    invite.freq_mhz = link.info().freq_mhz;
    if let Some(owner) = link.owner() {
        invite.owner_name = Some(owner.name).filter(|n| !n.is_empty());
        invite.owner_addr = owner.addr;
    }
    Some((link, invite))
}

/// Join the network a scanned QR code offers, which `host` brought up.
/// `None` when this device can't join it, or joining failed, which is
/// reported; the other ways are tried as always then.
pub(crate) async fn join(
    opts: &Options,
    invite: &Invite,
    host: Side,
    events: &dyn EventSink,
) -> Option<Box<dyn JoinedLink>> {
    let provider = &opts.direct.as_ref()?.0;
    let caps = provider.caps();
    let failed = |reason: String| {
        events.emit(Event::Direct {
            stage: DirectStage::Failed,
            detail: "No direct link".into(),
            reason: Some(reason),
        });
    };
    if let Some(blocked) = caps.blocked {
        failed(blocked);
        return None;
    }
    let plan = invite.plan(host);
    if !caps.join.contains(&plan.join_kind) {
        failed("this device can't join that network".into());
        return None;
    }
    let perm = match caps.perm {
        Perm::Askable => {
            events.emit(Event::Direct {
                stage: DirectStage::Permission,
                detail: "Asking for permission".into(),
                reason: None,
            });
            provider.request_permission().await
        }
        p => p,
    };
    if !matches!(perm, Perm::Granted | Perm::NotNeeded) {
        failed("permission refused".into());
        return None;
    }
    events.emit(Event::Direct {
        stage: DirectStage::Joining,
        detail: "Joining the other device's network".into(),
        reason: None,
    });
    let creds = invite.credentials();
    match timeout(opts.timeouts.join, provider.join(&plan, &creds)).await {
        Ok(Ok(link)) => Some(link),
        Ok(Err(e)) => {
            failed(e.to_string());
            None
        }
        Err(_) => {
            failed("joining took too long".into());
            None
        }
    }
}

/// `via` as a direct link when the other device's address is on the network
/// `local` are this device's addresses on.
pub(crate) fn on_link(via: Via, local: &[IpAddr], info: &LinkInfo) -> Via {
    let Via::Lan(addr) = &via else {
        return via;
    };
    let Some(peer) = addr
        .parse::<SocketAddr>()
        .map(|a| a.ip())
        .ok()
        .or_else(|| addr.parse().ok())
    else {
        return via;
    };
    let same_net = |ip: &IpAddr| match (ip, peer) {
        (IpAddr::V4(a), IpAddr::V4(b)) => a.octets()[..3] == b.octets()[..3],
        _ => false,
    };
    if local.iter().any(same_net) {
        Via::Direct {
            band: info.to_string(),
            addr: peer.to_string(),
        }
    } else {
        via
    }
}

/// How long a link gets to go down before it's dropped instead.
pub(crate) const CLOSE_WITHIN: Duration = Duration::from_secs(5);

fn band_of(freq: Option<u32>) -> (Band, Option<u32>) {
    match freq {
        Some(f @ 2400..=2500) => (Band::TwoGhz, Some(f)),
        Some(f @ 4900..=5925) => (Band::FiveGhz, Some(f)),
        Some(f @ 5926..=7125) => (Band::SixGhz, Some(f)),
        _ => (Band::Auto, None),
    }
}

pub(crate) fn put_str(b: &mut Vec<u8>, s: &str) {
    let s = &s.as_bytes()[..s.len().min(255)];
    b.push(s.len() as u8);
    b.extend_from_slice(s);
}

fn parse_mac(s: &str) -> Option<[u8; 6]> {
    let mut mac = [0u8; 6];
    let mut parts = s.split([':', '-']);
    for byte in &mut mac {
        *byte = u8::from_str_radix(parts.next()?, 16).ok()?;
    }
    parts.next().is_none().then_some(mac)
}

pub(crate) struct Reader<'a>(pub(crate) &'a mut [u8]);

impl Reader<'_> {
    pub(crate) fn u8(&mut self) -> Option<u8> {
        let (first, rest) = std::mem::take(&mut self.0).split_first_mut()?;
        self.0 = rest;
        Some(*first)
    }

    /// The next `n` bytes.
    pub(crate) fn take(&mut self, n: usize) -> Option<&[u8]> {
        if self.0.len() < n {
            return None;
        }
        let (s, rest) = std::mem::take(&mut self.0).split_at_mut(n);
        self.0 = rest;
        Some(s)
    }

    pub(crate) fn str(&mut self) -> Option<String> {
        let n = usize::from(self.u8()?);
        String::from_utf8(self.take(n)?.to_vec()).ok()
    }
}

const ALPHABET: &[u8; 32] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZ234567";

/// RFC 4648 base32 without padding.
pub(crate) fn base32(data: &[u8]) -> String {
    let mut out = String::with_capacity(data.len().div_ceil(5) * 8);
    let (mut acc, mut bits) = (0u32, 0u32);
    for &b in data {
        acc = (acc << 8) | u32::from(b);
        bits += 8;
        while bits >= 5 {
            bits -= 5;
            out.push(ALPHABET[((acc >> bits) & 31) as usize] as char);
        }
    }
    if bits > 0 {
        out.push(ALPHABET[((acc << (5 - bits)) & 31) as usize] as char);
    }
    out
}

pub(crate) fn unbase32(text: &str) -> Option<Vec<u8>> {
    let mut out = Vec::with_capacity(text.len() * 5 / 8);
    let (mut acc, mut bits) = (0u32, 0u32);
    for c in text.bytes() {
        let v = ALPHABET.iter().position(|&a| a == c.to_ascii_uppercase())? as u32;
        acc = (acc << 5) | v;
        bits += 5;
        if bits >= 8 {
            bits -= 8;
            out.push((acc >> bits) as u8);
        }
    }
    // Leftover bits are padding, and zero.
    (bits < 5 && acc & ((1 << bits) - 1) == 0).then_some(out)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn android() -> Invite {
        Invite {
            host_kind: HostKind::WfdGroup,
            ssid: "DIRECT-xy12345678".into(),
            passphrase: Secret::new("Zq81pLmN0aBcDeFgHiJkLmNo".into()),
            freq_mhz: Some(5745),
            owner_name: None,
            owner_addr: None,
        }
    }

    fn windows() -> Invite {
        Invite {
            host_kind: HostKind::WinGroup,
            ssid: "DIRECT-ab87654321".into(),
            passphrase: Secret::new("aaaaBBBBccccDDDDeeeeFFFF".into()),
            freq_mhz: None,
            owner_name: Some("zephdows".into()),
            owner_addr: Some("16:ac:60:57:35:87".into()),
        }
    }

    #[test]
    fn base32_round_trips_every_length() {
        let data: Vec<u8> = (0..=255).collect();
        for n in 0..40 {
            let text = base32(&data[..n]);
            assert!(text.bytes().all(|c| ALPHABET.contains(&c)), "{text}");
            assert_eq!(unbase32(&text).unwrap(), &data[..n]);
            assert_eq!(unbase32(&text.to_lowercase()).unwrap(), &data[..n]);
        }
        assert_eq!(base32(b"foobar"), "MZXW6YTBOI");
        assert!(unbase32("MZXW6YTBO1").is_none());
    }

    #[test]
    fn invites_round_trip() {
        for invite in [android(), windows()] {
            let text = invite.encode();
            assert_eq!(Invite::decode(text.expose()).unwrap(), invite);
        }
    }

    #[test]
    fn the_joiner_gets_the_hosts_network_and_way_in() {
        let a = android();
        assert_eq!(a.plan(Side::Sender).join_kind, JoinKind::P2pJoin);
        let creds = a.credentials();
        assert_eq!(creds.band, Band::FiveGhz);
        assert_eq!(creds.freq_mhz, Some(5745));
        assert_eq!(creds.passphrase, a.passphrase);

        let w = windows();
        assert_eq!(w.plan(Side::Sender).join_kind, JoinKind::P2pPair);
        assert_eq!(w.plan(Side::Sender).band, Band::Auto);
        let creds = w.credentials();
        assert_eq!(creds.owner_addr.as_deref(), Some("16:ac:60:57:35:87"));
        assert_eq!(creds.owner_name.as_deref(), Some("zephdows"));
    }

    #[test]
    fn a_receivers_network_is_hosted_by_the_receiver() {
        let plan = android().plan(Side::Receiver);
        assert_eq!(plan.host, Side::Receiver);
        assert_eq!(plan.join_kind, JoinKind::P2pJoin);
        assert_eq!(plan.freq_mhz, Some(5745));
        assert_eq!(android().plan(Side::Sender).host, Side::Sender);
    }

    #[test]
    fn qr_text_stays_alphanumeric_and_reads_back() {
        let invite = android().encode();
        let text = qr_text("482913", Some(invite.expose()));
        // QR's alphanumeric mode: digits, capitals, space and $%*+-./:
        assert!(
            text.bytes()
                .all(|c| c.is_ascii_digit() || c.is_ascii_uppercase() || b" $%*+-./:".contains(&c)),
            "{text}"
        );
        let (code, back) = read_qr(&text);
        assert_eq!(code, "482913");
        assert_eq!(back.unwrap(), android());

        let words = qr_text("7-apple-tree", Some(invite.expose()));
        assert_eq!(read_qr(&words).0, "7-APPLE-TREE");
    }

    #[test]
    fn plain_codes_and_broken_invites_still_give_the_code() {
        assert_eq!(read_qr(" 482913 "), ("482913".to_string(), None));
        assert_eq!(qr_text("7-apple-tree", None), "7-APPLE-TREE");
        let (code, invite) = read_qr("RUSP1:482913:NOTANINVITE1");
        assert_eq!(code, "482913");
        assert!(invite.is_none());
        let (code, invite) = read_qr("rusp1:482913");
        assert_eq!(code, "482913");
        assert!(invite.is_none());
    }

    #[test]
    fn malformed_invites_are_refused() {
        let mut short = android();
        short.passphrase = Secret::new("short".into());
        assert!(Invite::decode(short.encode().expose()).is_none());

        let mut nameless = windows();
        nameless.owner_name = None;
        nameless.owner_addr = None;
        assert!(Invite::decode(nameless.encode().expose()).is_none());

        let full = android().encode();
        let cut = &full.expose()[..full.expose().len() - 8];
        assert!(Invite::decode(cut).is_none());
        assert!(Invite::decode("").is_none());
    }

    #[test]
    fn only_a_peer_on_the_direct_network_counts_as_a_direct_link() {
        let info = LinkInfo {
            kind: "Wi-Fi Direct".into(),
            band: Band::FiveGhz,
            freq_mhz: Some(5745),
        };
        let local = ["192.168.49.1".parse().unwrap()];
        let direct = on_link(Via::Lan("192.168.49.37:41000".into()), &local, &info);
        assert_eq!(
            direct,
            Via::Direct {
                band: "5 GHz".into(),
                addr: "192.168.49.37".into()
            }
        );
        let home = Via::Lan("192.168.1.20:41000".into());
        assert_eq!(on_link(home.clone(), &local, &info), home);
        let relay = Via::Relay("relay.example:9009".into());
        assert_eq!(on_link(relay.clone(), &local, &info), relay);
    }

    #[test]
    fn invites_never_print_the_passphrase() {
        let shown = format!("{:?}", android());
        assert!(!shown.contains("Zq81pLmN0aBcDeFgHiJkLmNo"), "{shown}");
        assert!(shown.contains("<redacted>"));
    }
}
