//! The tapping side: dial a device from the list, prove keys, show the check
//! number, and send.
//!
//! The device is dialed at the addresses its replies came from, latest
//! first and a moment apart, never at one a packet named. Its key must match
//! the key id the list showed, and the full key if the user remembered the
//! device or scanned its QR code; otherwise the dialer stops before
//! revealing its own.

use std::net::{IpAddr, SocketAddr};
use std::sync::Arc;
use std::time::Duration;

use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpSocket, TcpStream};
use tokio::sync::{mpsc, watch};
use tokio::task::JoinSet;
use tokio::time::{sleep, timeout};

use super::bluetooth::{BleHint, Held};
use super::listener::{self, HELLO, HELLO_LEN, HELLO_VERSION, Status};
use super::{Device, Met, Shared, Target, bluetooth, presence};
use crate::crypto::noise;
use crate::crypto::{MAX_FRAME, Role};
use crate::direct::invite;
use crate::direct::{LinkInfo, Side};
use crate::error::{Error, Result};
use crate::events::{Event, EventSink, Trust, Via};
use crate::identity::{KeyId, PublicKey, key_id, sanitize_name};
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
    if device.addrs.is_empty()
        && let Some(hint) = device.ble
    {
        let reaching = bluetooth::reach(shared, &device.name, hint, events);
        let (found, held) = unless_cancelled(&opts.cancel, reaching).await?;
        return send_over(shared, &found, held, req, opts, events, None).await;
    }
    send_on(shared, device, req, opts, events, None, None).await
}

/// Send to the device a QR code names: on the local network if it is there,
/// else on the network the QR code offers, else over Bluetooth. Whoever
/// answers must have the key the QR code holds.
pub(super) async fn send_to_target(
    shared: &Arc<Shared>,
    t: &Target,
    req: SendRequest,
    opts: &Options,
    events: &dyn EventSink,
) -> Result<Met> {
    if req.is_empty() {
        return Err(Error::Input("nothing to send".into()));
    }
    if t.key == *shared.identity.public() {
        return Err(Error::Input("That's this device's own QR code.".into()));
    }
    let name = shared.target_name(t);
    let listening = bluetooth::Listening::start(shared);
    let invite = t.invite.as_ref().filter(|_| opts.direct.is_some());
    let within = match invite {
        Some(_) => shared.limits.find_scanned / 2,
        None => shared.limits.find_scanned,
    };
    let devices = unless_cancelled(&opts.cancel, async {
        Ok(find_by_key(shared, t, within).await)
    })
    .await?;
    // Anyone may answer for the key id; only a device with the key gets
    // past the handshake, so a wrong one just moves on to the next.
    let mut failed = None;
    for device in &devices {
        match reach_on(shared, device, opts, events, None, Some(&t.key)).await {
            Ok((link, met)) => {
                drop(listening);
                return finish(shared, link, met, req, opts, events).await;
            }
            Err(Error::Cancelled) => return Err(Error::Cancelled),
            Err(e) => {
                if !matches!(failed, Some(ref f) if !matches!(f, Error::IdentityChanged)) {
                    failed = Some(e);
                }
            }
        }
    }
    match failed {
        // Only devices with another key answered: look the other ways.
        Some(Error::IdentityChanged) | None => {}
        Some(e) => return Err(e),
    }
    let linked = unless_cancelled(&opts.cancel, find_link(shared, t, &name, opts, events)).await;
    drop(listening);
    match linked {
        Ok((device, held)) => {
            send_over(shared, &device, held, req, opts, events, Some(&t.key)).await
        }
        Err(e) if devices.is_empty() || matches!(e, Error::Cancelled) => Err(e),
        Err(_) => Err(Error::IdentityChanged),
    }
}

/// Find the device a QR code names on the network the QR code offers, else
/// over Bluetooth.
async fn find_link(
    shared: &Arc<Shared>,
    t: &Target,
    name: &str,
    opts: &Options,
    events: &dyn EventSink,
) -> Result<(Device, Held)> {
    if let Some(invite) = t.invite.as_ref().filter(|_| opts.direct.is_some())
        && let Some(link) = invite::join(opts, invite, Side::Receiver, events).await
    {
        let held = Held::Joined(link);
        match bluetooth::find_on(shared, t.tag, &held.local_ips()).await {
            Some(device) => return Ok((device, held)),
            None => held.close().await,
        }
    }
    // A device offering a network of its own doesn't answer over
    // Bluetooth, so the network was the only way left.
    if t.invite.is_some() {
        return Err(Error::Input(format!(
            "Couldn't join the network {name} offers. Scan its QR code again, or put both \
             devices on the same Wi-Fi."
        )));
    }
    let caps = bluetooth::heard_caps(shared, t.tag).unwrap_or(t.caps);
    let direct = shared.direct();
    let can_link = shared.bluetooth.is_some()
        && direct.is_some()
        && bluetooth::own_caps(shared, direct.as_ref())
            .plan(caps)
            .is_some();
    if can_link {
        let hint = BleHint { tag: t.tag, caps };
        return bluetooth::reach(shared, name, hint, events).await;
    }
    Err(Error::Input(format!(
        "Couldn't find {name}. Put both devices on the same Wi-Fi, or turn on Bluetooth and \
         Direct connection on both. If Rusp restarted there, scan its QR code again."
    )))
}

/// Look on the local network for the devices answering for `t`'s key id,
/// asking the addresses its QR code lists directly as well, once at the
/// start and again halfway through `within`. Those at an address the QR
/// code lists come first.
async fn find_by_key(shared: &Arc<Shared>, t: &Target, within: Duration) -> Vec<Device> {
    let id = key_id(&t.key);
    let (tx, mut rx) = watch::channel(Vec::new());
    let (probes, probe_rx) = mpsc::unbounded_channel();
    let task = shared
        .rt
        .spawn(presence::scan(Arc::clone(shared), tx, probe_rx))
        .abort_handle();
    let asked: Vec<SocketAddr> = t
        .addrs
        .iter()
        .map(|&ip| IpAddr::V4(ip))
        .filter(|&ip| shared.admits(ip))
        .map(|ip| SocketAddr::new(ip, shared.presence_port))
        .collect();
    let ask = || {
        for a in &asked {
            let _ = probes.send(*a);
        }
    };
    ask();
    let found = timeout(within, async {
        let again = sleep(within / 2);
        tokio::pin!(again);
        let mut asked_again = false;
        loop {
            let hits: Vec<Device> = rx
                .borrow_and_update()
                .iter()
                .filter(|d| d.key_id == id && !d.addrs.is_empty())
                .cloned()
                .collect();
            if !hits.is_empty() {
                return hits;
            }
            tokio::select! {
                changed = rx.changed() => if changed.is_err() {
                    return Vec::new();
                },
                () = &mut again, if !asked_again => {
                    asked_again = true;
                    ask();
                }
            }
        }
    })
    .await
    .unwrap_or_default();
    task.abort();
    let listed = |d: &Device| {
        d.addrs
            .iter()
            .any(|a| matches!(a.ip(), IpAddr::V4(ip) if t.addrs.contains(&ip)))
    };
    let (mut first, rest): (Vec<Device>, Vec<Device>) = found.into_iter().partition(listed);
    first.extend(rest);
    first
}

/// Send to `device` on the direct link `held`, then take the link down.
async fn send_over(
    shared: &Arc<Shared>,
    device: &Device,
    held: Held,
    req: SendRequest,
    opts: &Options,
    events: &dyn EventSink,
    pin: Option<&PublicKey>,
) -> Result<Met> {
    let on_link = Options {
        direct: None,
        ..opts.clone()
    };
    let direct = Some((held.local_ips(), held.info()));
    let sent = send_on(shared, device, req, &on_link, events, direct, pin).await;
    held.close().await;
    sent
}

/// Send to `device` at the addresses it has. `direct` says the addresses
/// are on a direct link: this device's on it, and what it is. With `pin`,
/// the device must have that key.
async fn send_on(
    shared: &Arc<Shared>,
    device: &Device,
    req: SendRequest,
    opts: &Options,
    events: &dyn EventSink,
    direct: Option<(Vec<IpAddr>, LinkInfo)>,
    pin: Option<&PublicKey>,
) -> Result<Met> {
    let (link, met) = reach_on(shared, device, opts, events, direct.as_ref(), pin).await?;
    finish(shared, link, met, req, opts, events).await
}

/// Connect to `device` and prove keys, up to the check number.
async fn reach_on(
    shared: &Arc<Shared>,
    device: &Device,
    opts: &Options,
    events: &dyn EventSink,
    direct: Option<&(Vec<IpAddr>, LinkInfo)>,
    pin: Option<&PublicKey>,
) -> Result<(Link, Met)> {
    let connect = async {
        timeout(
            shared.limits.handshake,
            connect(shared, device, events, direct, pin),
        )
        .await
        .map_err(|_| Error::protocol(format!("{} didn't answer in time", device.name)))?
    };
    unless_cancelled(&opts.cancel, connect).await
}

/// Send `req` on `link` to the device met there.
async fn finish(
    shared: &Arc<Shared>,
    link: Link,
    met: Met,
    req: SendRequest,
    opts: &Options,
    events: &dyn EventSink,
) -> Result<Met> {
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
    direct: Option<&(Vec<IpAddr>, LinkInfo)>,
    pin: Option<&PublicKey>,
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
            if !key_ok(remote, &device.key_id, pinned.as_ref(), pin) {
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

/// Whether `remote` may be the device tapped under key id `tapped`: it has
/// that key id, the key remembered under it if any (`pinned`), and the key
/// a scanned QR code holds if any (`pin`).
fn key_ok(
    remote: &PublicKey,
    tapped: &KeyId,
    pinned: Option<&PublicKey>,
    pin: Option<&PublicKey>,
) -> bool {
    key_id(remote) == *tapped
        && pinned.is_none_or(|p| p == remote)
        && pin.is_none_or(|p| p == remote)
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

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_key_a_qr_code_holds_is_checked_even_when_the_key_id_matches() {
        let (bob, other) = ([1u8; 32], [2u8; 32]);
        let id = key_id(&bob);
        assert!(key_ok(&bob, &id, None, None));
        assert!(key_ok(&bob, &id, None, Some(&bob)));
        assert!(!key_ok(&bob, &id, None, Some(&other)));
        assert!(!key_ok(&bob, &id, Some(&other), None));
        assert!(!key_ok(&other, &id, None, None));
    }
}
