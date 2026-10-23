//! What a platform does for a direct link, and how long each step may take.
//!
//! A provider only brings a Wi-Fi network up or joins one. Everything above
//! the network, from who dials whom to moving the transfer over, is the
//! same on every platform and lives in the rest of this module.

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

/// The platform's part of a direct link.
pub trait LinkProvider: Send + Sync {
    /// What this device can do right now, with the user's settings.
    fn caps(&self) -> DirectCaps;

    /// Bring up a network the peer can join with `creds`.
    fn host(
        &self,
        plan: &DirectPlan,
        creds: LinkCredentials,
    ) -> BoxFut<'_, Result<Box<dyn HostedLink>>>;

    /// Join the network the peer brought up.
    fn join(
        &self,
        plan: &DirectPlan,
        creds: &LinkCredentials,
    ) -> BoxFut<'_, Result<Box<dyn JoinedLink>>>;

    /// Ask the user for the permission direct links need. Only called when
    /// [`caps`](Self::caps) says the permission is askable.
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
    /// This device's addresses on the network.
    fn local_ips(&self) -> Vec<IpAddr>;
    /// Addresses the platform saw the joiner use, if any.
    fn peer_ips(&mut self) -> BoxFut<'_, Vec<IpAddr>>;
    fn info(&self) -> LinkInfo;
    fn close(self: Box<Self>) -> BoxFut<'static, ()>;
}

/// A network this device joined. Dropping it without
/// [`close`](Self::close) must still leave the network.
pub trait JoinedLink: Send {
    /// This device's addresses on the network.
    fn local_ips(&self) -> Vec<IpAddr>;
    fn info(&self) -> LinkInfo;
    fn close(self: Box<Self>) -> BoxFut<'static, ()>;
}

/// What a direct network turned out to be, for people.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LinkInfo {
    /// The kind of network, e.g. "Wi-Fi Direct".
    pub kind: String,
    pub band: Band,
    pub freq_mhz: Option<u32>,
}

/// "Wi-Fi Direct · 5 GHz", or just the kind when the band is unknown.
impl fmt::Display for LinkInfo {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.kind)?;
        let band = match self.band {
            Band::TwoGhz => "2.4 GHz",
            Band::FiveGhz => "5 GHz",
            Band::SixGhz => "6 GHz",
            Band::Auto => return Ok(()),
        };
        write!(f, " · {band}")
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
        }
    }
}
