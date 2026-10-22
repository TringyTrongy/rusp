//! Getting a byte stream to the peer: LAN first, relay otherwise.

use std::time::Duration;

use tokio::net::TcpStream;

use crate::code::Code;
use crate::crypto::Role;
use crate::error::{Error, Result};
use crate::events::{Event, EventSink, Via};
use crate::util::normalize_relay;
use crate::{lan, relay};

#[derive(Debug, Clone)]
pub struct Options {
    /// `host:port` of a relay. `None` = local network only.
    pub relay: Option<String>,
    pub relay_password: Option<String>,
    /// Try a direct connection on the local network.
    pub lan: bool,
    pub discovery_port: u16,
    /// Receiver: how long to look on the LAN before falling back to the relay.
    pub lan_search: Duration,
    /// Receiver: how long to wait at the relay for the sender.
    pub peer_timeout: Duration,
}

impl Default for Options {
    fn default() -> Self {
        Self {
            relay: crate::BUILTIN_RELAY.map(Into::into),
            relay_password: None,
            lan: true,
            discovery_port: crate::DEFAULT_PORT,
            lan_search: Duration::from_millis(1500),
            peer_timeout: Duration::from_secs(60),
        }
    }
}

impl Options {
    fn relay_addr(&self) -> Option<String> {
        self.relay
            .as_deref()
            .map(str::trim)
            .filter(|r| !r.is_empty())
            .map(normalize_relay)
    }
}

pub(crate) async fn sender_connect(
    opts: &Options,
    code: &Code,
    events: &dyn EventSink,
) -> Result<(TcpStream, Via)> {
    let room = code.room();
    let relay = opts.relay_addr();
    let beacon = if opts.lan {
        match lan::Beacon::start(room, opts.discovery_port).await {
            Ok(b) => Some(b),
            Err(e) => {
                events.emit(Event::Warning {
                    message: format!("local network mode unavailable: {e}"),
                });
                None
            }
        }
    } else {
        None
    };
    if beacon.is_none() && relay.is_none() {
        return Err(Error::NoTransport);
    }
    events.emit(Event::Waiting {
        relay: relay.clone(),
        lan_port: beacon.as_ref().map(|b| b.port()),
    });

    let relay_fut = async {
        match &relay {
            Some(addr) => relay::join(
                addr,
                opts.relay_password.as_deref(),
                room,
                Role::Sender,
                None,
                || {},
            )
            .await
            .map(|s| (s, Via::Relay(addr.clone()))),
            None => std::future::pending().await,
        }
    };
    let lan_fut = async {
        match &beacon {
            Some(b) => b
                .accept()
                .await
                .map(|(s, peer)| (s, Via::Lan(peer.to_string()))),
            None => std::future::pending().await,
        }
    };
    tokio::pin!(relay_fut, lan_fut);
    let mut relay_alive = relay.is_some();
    loop {
        tokio::select! {
            r = &mut relay_fut, if relay_alive => match r {
                Ok(x) => return Ok(x),
                // Another sender holds this room: the caller can pick a new code.
                Err(Error::RoomBusy) => return Err(Error::RoomBusy),
                Err(e) if beacon.is_some() => {
                    relay_alive = false;
                    events.emit(Event::Warning { message: format!("{e}; still waiting on the local network") });
                }
                Err(e) => return Err(e),
            },
            r = &mut lan_fut => return Ok(r?),
        }
    }
}

pub(crate) async fn receiver_connect(
    opts: &Options,
    code: &Code,
    events: &dyn EventSink,
) -> Result<(TcpStream, Via)> {
    let room = code.room();
    let relay = opts.relay_addr();
    if !opts.lan && relay.is_none() {
        return Err(Error::NoTransport);
    }
    events.emit(Event::Searching);
    if opts.lan {
        match lan::find(room, opts.discovery_port, opts.lan_search).await {
            Ok(Some((s, addr))) => return Ok((s, Via::Lan(addr.to_string()))),
            Ok(None) => {}
            Err(e) => events.emit(Event::Warning {
                message: format!("local network search failed: {e}"),
            }),
        }
    }
    let Some(addr) = relay else {
        return Err(Error::NoPeer);
    };
    let s = relay::join(
        &addr,
        opts.relay_password.as_deref(),
        room,
        Role::Receiver,
        Some(opts.peer_timeout),
        || {},
    )
    .await?;
    Ok((s, Via::Relay(addr)))
}
