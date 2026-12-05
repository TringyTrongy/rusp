//! The tapping side: dial a device from the list, prove keys, show the check
//! number, and send.
//!
//! The device is dialed at the addresses its replies came from, latest
//! first and a moment apart, never at one a packet named. Its key must match
//! the key id the list showed, and the full key if the user remembered the
//! device; otherwise the dialer stops before revealing its own.

use std::net::SocketAddr;
use std::sync::Arc;
use std::time::Duration;

use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpSocket, TcpStream};
use tokio::task::JoinSet;
use tokio::time::{sleep, timeout};

use super::listener::{self, HELLO, HELLO_LEN, HELLO_VERSION, Status};
use super::{Device, Met, Shared, bluetooth, presence};
use crate::crypto::noise;
use crate::crypto::{MAX_FRAME, Role};
use crate::direct::LinkInfo;
use crate::direct::invite;
use crate::error::{Error, Result};
use crate::events::{Event, EventSink, Trust, Via};
use crate::identity::{key_id, sanitize_name};
use crate::protocol::Features;
use crate::session::Link;
use crate::transfer::{SendRequest, send_session, unless_cancelled};
use crate::transport::Options;

/// Between dialing one address of a device and the next.
const STAGGER: Duration = Duration::from_millis(250);
const CONNECT_WITHIN: Duration = Duration::from_secs(3);

pub(super) async fn send_to(
    shared: &Arc<Shared>,
    device: &Device,
    req: SendRequest,
    opts: &Options,
    events: &dyn EventSink,
) -> Result<Met> {
    if req.is_empty() {
        return Err(Error::Input("nothing to send".into()));
    }
    // Heard only over Bluetooth: a direct link first, and the device found
    // again on it.
    if device.addrs.is_empty() && device.ble.is_some() {
        let (found, held) =
            unless_cancelled(&opts.cancel, bluetooth::reach(shared, device, events)).await?;
        let on_link = Options {
            direct: None,
            ..opts.clone()
        };
        let direct = Some((held.local_ips(), held.info()));
        let sent = send_on(shared, &found, req, &on_link, events, direct).await;
        held.close().await;
        return sent;
    }
    send_on(shared, device, req, opts, events, None).await
}

/// Send to `device` at the addresses it has. `direct` says the addresses
/// are on a direct link: this device's on it, and what it is.
async fn send_on(
    shared: &Arc<Shared>,
    device: &Device,
    req: SendRequest,
    opts: &Options,
    events: &dyn EventSink,
    direct: Option<(Vec<std::net::IpAddr>, LinkInfo)>,
) -> Result<Met> {
    let connect = async {
        timeout(
            shared.limits.handshake,
            connect(shared, device, events, direct.as_ref()),
        )
        .await
        .map_err(|_| Error::protocol(format!("{} didn't answer in time", device.name)))?
    };
    let (link, met) = unless_cancelled(&opts.cancel, connect).await?;
    send_session(link, req, opts, events).await?;
    if met.peer.trust == Trust::Remembered {
        let saved = shared.update_known(|k| k.seen(&met.key, met.peer.platform, met.addr));
        if let Err(e) = saved {
            tracing::warn!("could not save the known devices: {e}");
        }
    }
    Ok(met)
}

async fn connect(
    shared: &Arc<Shared>,
    device: &Device,
    events: &dyn EventSink,
    direct: Option<&(Vec<std::net::IpAddr>, LinkInfo)>,
) -> Result<(Link, Met)> {
    let (mut stream, addr) = dial(&device.addrs).await.map_err(|e| {
        tracing::info!(addrs = ?device.addrs, "couldn't reach {}: {e}", device.name);
        Error::Unreachable(device.name.clone(), e)
    })?;
    let mut hello = Vec::with_capacity(HELLO_LEN);
    hello.extend_from_slice(HELLO);
    hello.push(HELLO_VERSION);
    hello.extend_from_slice(&device.instance);
    stream.write_all(&hello).await?;
    let status = timeout(CONNECT_WITHIN, stream.read_u8())
        .await
        .map_err(|_| Error::protocol(format!("{} didn't answer", device.name)))??;
    match status {
        s if s == Status::Ok as u8 => {}
        s if s == Status::Busy as u8 || s == Status::RateLimited as u8 => {
            return Err(Error::Busy);
        }
        s if s == Status::WrongInstance as u8 => {
            return Err(Error::DeviceGone(device.name.clone()));
        }
        s if s == Status::NotAccepting as u8 => {
            return Err(Error::Declined("not accepting transfers".into()));
        }
        _ => return Err(Error::protocol("unexpected answer from the device")),
    }
    stream.set_nodelay(true)?;
    let via = match direct {
        Some((local, info)) => invite::on_link(Via::Lan(addr.to_string()), local, info),
        None => Via::Lan(addr.to_string()),
    };
    events.emit(Event::Connected { via: via.clone() });

    // A device remembered under this key id has to have the remembered key.
    let pinned = shared
        .known()
        .by_key_id(&device.key_id)
        .and_then(|d| d.public_key());
    let (r, w) = stream.into_split();
    let mut auth = noise::handshake(
        r,
        w,
        shared.identity.secret(),
        &listener::prologue(&hello, Status::Ok),
        &listener::device_info(shared),
        Role::Sender,
        |remote| {
            let tapped = key_id(remote) == device.key_id;
            if !tapped || pinned.is_some_and(|p| p != *remote) {
                return Err(Error::IdentityChanged);
            }
            Ok(())
        },
    )
    .await?;
    let declared = sanitize_name(&auth.info.name);
    let trust = shared.trust(&auth.remote, &declared);
    let check = noise::check_number_dialing(&mut auth.channel, trust == Trust::Remembered).await?;
    auth.channel.frame_limit().set(MAX_FRAME);
    let peer = shared.peer_view(&auth.remote, &declared, auth.info.platform, trust, check);
    let link = Link::new(auth.channel, via)
        .with_peer(peer.clone())
        .with_features(Features::CANCEL)
        .with_answer_within(shared.limits.give_up);
    Ok((
        link,
        Met {
            peer,
            key: auth.remote,
            declared,
            addr: addr.ip(),
        },
    ))
}

/// Connect to `addr` from this device's address on its subnet, when it has
/// one, so a VPN route for that subnet doesn't carry the connection away
/// (see [`presence::local_for`]).
async fn connect_from(addr: SocketAddr) -> std::io::Result<TcpStream> {
    let local = presence::local_for(&presence::interfaces(false), addr.ip());
    if let Some(ip) = local {
        let sock = TcpSocket::new_v4()?;
        if sock.bind(SocketAddr::from((ip, 0))).is_ok() {
            return sock.connect(addr).await;
        }
    }
    TcpStream::connect(addr).await
}

/// Connect to the first address that answers, trying the next one every
/// [`STAGGER`] without giving up on the earlier ones.
async fn dial(addrs: &[SocketAddr]) -> std::io::Result<(TcpStream, SocketAddr)> {
    let mut attempts = JoinSet::new();
    for (i, &addr) in addrs.iter().enumerate() {
        attempts.spawn(async move {
            sleep(STAGGER * i as u32).await;
            match timeout(CONNECT_WITHIN, connect_from(addr)).await {
                Ok(Ok(s)) => Ok((s, addr)),
                Ok(Err(e)) => Err(e),
                Err(_) => Err(std::io::ErrorKind::TimedOut.into()),
            }
        });
    }
    let mut failed = None;
    while let Some(attempt) = attempts.join_next().await {
        match attempt {
            Ok(Ok(found)) => return Ok(found),
            Ok(Err(e)) => failed = Some(e),
            Err(_) => {}
        }
    }
    Err(failed.unwrap_or_else(|| std::io::ErrorKind::NotFound.into()))
}
