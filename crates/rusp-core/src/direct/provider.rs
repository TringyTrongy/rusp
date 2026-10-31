//! What a platform does for a direct link, and how long each step may take.
//!
//! A provider only brings a Wi-Fi network up or joins one. Everything above
//! the network, from who dials whom to moving the transfer over, is the
//! same on every platform and lives in the rest of this module.
//!
//! The engine relies on this from every provider:
//!
//! - [`caps`](LinkProvider::caps) answers at once from what the platform
//!   already knows. It is read when the offer or the accept is written, so
//!   it never prompts, scans or waits.
//! - At most one of [`host`](LinkProvider::host) and
//!   [`join`](LinkProvider::join) runs at a time per transfer, each within
//!   its limit in [`Timeouts`]: `host` 15 s, `join` 25 s. The provider needs
//!   no timer of its own: the engine drops the future when the limit
//!   passes, the other device gives up or the transfer ends, and a future
//!   dropped before it resolved, or one that fails, undoes whatever it
//!   started, a network it left included.
//! - What they return is torn down exactly once: by `close`, which the
//!   engine gives five seconds, or else by its `Drop`, which does it there
//!   and then (the transfer was cancelled, or panicked). Something that
//!   outlives even that, such as a crash in the middle of a link, is put
//!   right on the next start, by the platform's own recovery.
//! - The engine listens and dials on the addresses a link reports, so they
//!   are IPv4 addresses on the direct network only, never `0.0.0.0`.
//! - Errors are shown to people as the reason there is no direct link, so
//!   they are short and plain ("Wi-Fi Direct is busy (Quick Share or
//!   another app may be using it)") and never contain credentials. Return
//!   them as [`Error::Input`](crate::Error::Input).
//!
//! Where a failure shows up, as the stage of the `DirectFailed` message
//! both sides report it with:
//!
//! | What went wrong | Stage |
//! |---|---|
//! | The plan goes against this device's rules, or its user said no to leaving its Wi-Fi or didn't answer | `Policy` |
//! | [`request_permission`](LinkProvider::request_permission) didn't end with the permission granted | `Permission` |
//! | [`host`](LinkProvider::host) failed, took longer than [`Timeouts::host`], or came up on 2.4 GHz for a joiner that leaves its Wi-Fi | `Host` |
//! | [`join`](LinkProvider::join) failed, or took longer than [`Timeouts::join`] | `Join` |
//! | The addresses overlap another network on the device, listening failed, or no connection authenticated within [`Timeouts::link`] | `Link` |

use std::fmt;
use std::future::Future;
use std::net::IpAddr;
use std::pin::Pin;
use std::sync::Arc;
use std::time::Duration;

use tokio::io::{AsyncRead, AsyncWrite};
use tokio::net::TcpStream;

use super::{Band, DirectCaps, DirectPlan, LinkCredentials, Perm};
use crate::error::Result;

pub type BoxFut<'a, T> = Pin<Box<dyn Future<Output = T> + Send + 'a>>;

/// A byte stream over a direct network.
pub trait Stream: AsyncRead + AsyncWrite + Send + Unpin {}

impl<T: AsyncRead + AsyncWrite + Send + Unpin> Stream for T {}

/// The platform's part of a direct link. A device only has one while
/// "Direct connection" is on.
pub trait LinkProvider: Send + Sync {
    /// What this device can do right now: start from [`DirectCaps::new`]
    /// and fill in the kinds it can host and join at this moment, the band
    /// and channel of the Wi-Fi network it is on, whether its Wi-Fi is idle
    /// ([`wired`](DirectCaps::wired)), whether it may leave its network
    /// ([`can_leave`](DirectCaps::can_leave)), the state of the permission,
    /// and whatever blocks it ("Wi-Fi is off", "Mobile hotspot is on").
    fn caps(&self) -> DirectCaps;

    /// Bring up a network of `plan.host_kind` that the peer can join with
    /// `creds`, and resolve once it is up and this device has an IPv4
    /// address on it:
    ///
    /// - [`HostKind::WfdGroup`]: a group named `creds.ssid` and secured with
    ///   `creds.passphrase`, on `plan.freq_mhz` if given, else on
    ///   `plan.band`, else on any band, and never persistent. Not on any
    ///   band when the plan names one and the joiner
    ///   [leaves](DirectPlan::leaves) its network for the link: the engine
    ///   won't use such a link on 2.4 GHz. Its local address is the group
    ///   owner's.
    /// - [`HostKind::WinGroup`]: an autonomous group owner that accepts
    ///   every device that pairs with it until it is closed, without asking
    ///   anyone. [`HostedLink::owner`] names it the way peer discovery shows
    ///   it, and [`HostedLink::peer_ips`] gives the addresses of devices that
    ///   connected. `creds` may also serve as its legacy network.
    ///
    /// The link's [`info`](HostedLink::info) gives the band and channel the
    /// network came up on, when the platform tells; the joiner is sent
    /// those instead of the plan's.
    ///
    /// [`HostKind::WfdGroup`]: super::HostKind::WfdGroup
    /// [`HostKind::WinGroup`]: super::HostKind::WinGroup
    fn host(
        &self,
        plan: &DirectPlan,
        creds: LinkCredentials,
    ) -> BoxFut<'_, Result<Box<dyn HostedLink>>>;

    /// Join the network the peer brought up, the way `plan.join_kind` says,
    /// and resolve once this device has an IPv4 address on it:
    ///
    /// - [`JoinKind::P2pJoin`]: straight into the group named `creds.ssid`,
    ///   with `creds.passphrase`, using `creds.freq_mhz` or `creds.band` to
    ///   find it sooner.
    /// - [`JoinKind::P2pPair`]: look for the host among peers nearby, by
    ///   `creds.owner_addr` if given and else by `creds.owner_name`, then
    ///   pair with it by push button as a client, never as owner.
    /// - [`JoinKind::Station`]: as a plain Wi-Fi client of the network
    ///   named `creds.ssid`, with a profile that isn't kept. The network the
    ///   device was on is noted first, so that tearing the link down, or
    ///   the next start after a crash, puts it back.
    ///
    /// The link's [`info`](JoinedLink::info) gives the band and channel it
    /// runs on, when the platform tells.
    ///
    /// [`JoinKind::P2pJoin`]: super::JoinKind::P2pJoin
    /// [`JoinKind::P2pPair`]: super::JoinKind::P2pPair
    /// [`JoinKind::Station`]: super::JoinKind::Station
    fn join(
        &self,
        plan: &DirectPlan,
        creds: &LinkCredentials,
    ) -> BoxFut<'_, Result<Box<dyn JoinedLink>>>;

    /// Ask the user for the permission direct links need, and resolve with
    /// the outcome. Only called when [`caps`](Self::caps) says the
    /// permission is askable, within the attempt's overall limit.
    fn request_permission(&self) -> BoxFut<'_, Perm> {
        Box::pin(async { Perm::NotNeeded })
    }

    /// Every connection made or accepted on a direct network passes through
    /// here before it is used. The default uses it as it is.
    fn wrap(&self, stream: TcpStream) -> Box<dyn Stream> {
        Box::new(stream)
    }
}

/// A network this device brought up. Dropping it without
/// [`close`](Self::close) must still take the network down.
pub trait HostedLink: Send {
    /// This device's addresses on the network. The engine listens on them
    /// and hands them to the joiner.
    fn local_ips(&self) -> Vec<IpAddr>;
    /// Addresses the platform saw the joiner use, if any; the engine dials
    /// them too.
    fn peer_ips(&mut self) -> BoxFut<'_, Vec<IpAddr>>;
    /// The kind of network, and the band and channel it came up on.
    fn info(&self) -> LinkInfo;
    /// How a joiner that pairs finds this device, sent with the
    /// credentials. `None` for networks joined by name.
    fn owner(&self) -> Option<Owner> {
        None
    }
    /// Take the network down.
    fn close(self: Box<Self>) -> BoxFut<'static, ()>;
}

/// A network this device joined. Dropping it without
/// [`close`](Self::close) must still leave the network, and put back the
/// one the device was on before.
pub trait JoinedLink: Send {
    /// This device's addresses on the network. The engine listens on them
    /// and dials the host from them.
    fn local_ips(&self) -> Vec<IpAddr>;
    /// The kind of network, and the band and channel it runs on.
    fn info(&self) -> LinkInfo;
    /// Leave the network, and go back to the one the device was on.
    fn close(self: Box<Self>) -> BoxFut<'static, ()>;
}

/// A host's Wi-Fi Direct identity, for joiners that pair with it.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Owner {
    /// Its Wi-Fi Direct device name, as peer discovery shows it.
    pub name: String,
    /// Its Wi-Fi Direct device address, like `16:ac:60:57:35:87`, if known.
    pub addr: Option<String>,
}

/// What a direct network turned out to be, for people.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LinkInfo {
    /// The kind of network, e.g. "Wi-Fi Direct", shown when the band isn't
    /// known.
    pub kind: String,
    pub band: Band,
    pub freq_mhz: Option<u32>,
}

/// The band, like "5 GHz", or the kind of network when the band is unknown.
impl fmt::Display for LinkInfo {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self.band {
            Band::TwoGhz => "2.4 GHz",
            Band::FiveGhz => "5 GHz",
            Band::SixGhz => "6 GHz",
            Band::Auto => &self.kind,
        })
    }
}

/// A [`LinkProvider`] to hand to [`Options`](crate::Options).
#[derive(Clone)]
pub struct DirectHandle(pub Arc<dyn LinkProvider>);

impl DirectHandle {
    pub fn new(provider: impl LinkProvider + 'static) -> DirectHandle {
        DirectHandle(Arc::new(provider))
    }
}

impl fmt::Debug for DirectHandle {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("DirectHandle")
    }
}

/// How long each step of a direct link may take. Shorter in tests.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Timeouts {
    /// Bringing the network up, until its address is known.
    pub host: Duration,
    /// Joining the network, until this device has an address on it.
    pub join: Duration,
    /// Connecting and authenticating over the network.
    pub link: Duration,
    /// Everything from the plan to the link being chosen.
    pub upgrade: Duration,
    /// A dialed connection has this long to prove it belongs to the session.
    pub preamble: Duration,
    /// Waiting on the direct link with nothing arriving, before giving up on it.
    pub stall: Duration,
    /// Going back to the original link once the direct one failed.
    pub resume: Duration,
    /// How often the idle original link is pinged.
    pub ping: Duration,
    /// The original link counts as lost after this long without a ping.
    pub standby: Duration,
    /// How long after switching the two links' speeds are compared.
    pub speed_check: Duration,
    /// How long a user has to agree to leaving the Wi-Fi network before
    /// that counts as no.
    pub consent: Duration,
}

impl Default for Timeouts {
    fn default() -> Self {
        Timeouts {
            host: Duration::from_secs(15),
            join: Duration::from_secs(25),
            link: Duration::from_secs(10),
            upgrade: Duration::from_secs(45),
            preamble: Duration::from_secs(3),
            stall: Duration::from_secs(8),
            resume: Duration::from_secs(10),
            ping: Duration::from_secs(15),
            standby: Duration::from_secs(45),
            speed_check: Duration::from_secs(6),
            consent: Duration::from_secs(30),
        }
    }
}
