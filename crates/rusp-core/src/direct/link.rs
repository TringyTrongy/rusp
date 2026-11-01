//! Connecting over a direct network, and proving the connection is the peer's.
//!
//! ```text
//! dialer → acceptor : "RUSPDL1\0" ‖ link_id   (24 bytes, compared in constant time)
//! acceptor → dialer : 0x01
//! SPAKE2 with link_pw, then the usual key confirmation
//! ```
//!
//! `link_id` and `link_pw` are expanded from the original link's exporter for
//! each attempt, so only the two ends of this session can finish the
//! handshake, and every new link starts from fresh keys. Both sides listen on
//! their own address on the direct network and dial the other's. The
//! receiver takes the first link that authenticates and says so with
//! `LinkChosen` as its first frame there; the sender only takes a link once
//! that arrives on it.

use std::io;
use std::net::{IpAddr, SocketAddr};
use std::sync::Arc;
use std::time::Duration;

use tokio::io::{AsyncReadExt, AsyncWriteExt, ReadHalf, WriteHalf};
use tokio::net::{TcpListener, TcpSocket, TcpStream};
use tokio::sync::mpsc;
use tokio::task::JoinSet;
use tokio::time::{sleep, timeout};
use zeroize::Zeroizing;

use super::provider::{DirectHandle, Stream, Timeouts};
use crate::crypto::{self, PakeParams, Role, SecureChannel};
use crate::error::{Error, Result};
use crate::protocol::Msg;

const PREAMBLE: &[u8; 8] = b"RUSPDL1\0";
/// The SPAKE2 identity and key-derivation salt of direct links.
const LABEL: &[u8] = b"rusp/v2 link";
const ACCEPTED: u8 = 1;
const DIALS: u32 = 3;
const DIAL_GAP: Duration = Duration::from_secs(1);
const DIAL_TIMEOUT: Duration = Duration::from_secs(3);
/// Connections being authenticated at once on one listener.
const PENDING: usize = 16;
/// Addresses of the peer dialed at most.
pub(crate) const CANDIDATES: usize = 8;

pub(crate) type Channel = SecureChannel<ReadHalf<Box<dyn Stream>>, WriteHalf<Box<dyn Stream>>>;

/// What proves a connection belongs to attempt `generation` of this session.
pub(crate) struct LinkKeys {
    generation: u32,
    id: [u8; 16],
    pw: Zeroizing<[u8; 32]>,
}

impl LinkKeys {
    pub(crate) fn new(exporter: &[u8; 32], generation: u32) -> LinkKeys {
        let label = |name: &[u8]| [name, &generation.to_be_bytes()].concat();
        let id = crypto::export(exporter, &label(b"rusp/v2 link id"));
        LinkKeys {
            generation,
            id: id[..16].try_into().expect("16 bytes"),
            pw: crypto::export(exporter, &label(b"rusp/v2 link pw")),
        }
    }

    fn preamble(&self) -> [u8; 24] {
        let mut p = [0u8; 24];
        p[..8].copy_from_slice(PREAMBLE);
        p[8..].copy_from_slice(&self.id);
        p
    }
}

/// Listeners on this side's addresses in the direct network, all on one port.
pub(crate) struct Listeners {
    list: Vec<TcpListener>,
    port: u16,
}

impl Listeners {
    /// Listen on `ips` only, never on every interface.
    pub(crate) async fn bind(ips: &[IpAddr]) -> Result<Listeners> {
        let mut list = Vec::new();
        let mut port = 0;
        for &ip in ips {
            match TcpListener::bind((ip, port)).await {
                Ok(l) => {
                    port = l.local_addr()?.port();
                    list.push(l);
                }
                Err(e) => tracing::debug!(%ip, "can't listen on the direct network: {e}"),
            }
        }
        if list.is_empty() {
            return Err(Error::Input(
                "this device has no address on the direct network".into(),
            ));
        }
        Ok(Listeners { list, port })
    }

    pub(crate) fn port(&self) -> u16 {
        self.port
    }
}

/// Accept on `listeners` and dial `peers` from `local` at the same time,
/// and return the first connection that authenticates, with the other
/// side's address on it. As the sender, that is the first one the receiver
/// chose.
pub(crate) async fn connect(
    listeners: Listeners,
    peers: Vec<SocketAddr>,
    local: &[IpAddr],
    keys: LinkKeys,
    role: Role,
    provider: &DirectHandle,
    timeouts: &Timeouts,
) -> Result<(Channel, IpAddr)> {
    let keys = Arc::new(keys);
    let (found, mut chosen) = mpsc::channel(1);
    let mut tasks = JoinSet::new();
    for listener in listeners.list {
        tasks.spawn(accept(
            listener,
            Arc::clone(&keys),
            role,
            provider.clone(),
            timeouts.preamble,
            found.clone(),
        ));
    }
    for peer in peers.into_iter().take(CANDIDATES) {
        let from = local
            .iter()
            .copied()
            .find(|ip| ip.is_ipv4() == peer.is_ipv4());
        tasks.spawn(dial(
            peer,
            from,
            Arc::clone(&keys),
            role,
            provider.clone(),
            timeouts.link,
            found.clone(),
        ));
    }
    drop(found);
    // Dropping the tasks closes every other connection.
    chosen.recv().await.ok_or_else(|| {
        Error::Input("couldn't reach the other device over the direct network".into())
    })
}

async fn accept(
    listener: TcpListener,
    keys: Arc<LinkKeys>,
    role: Role,
    provider: DirectHandle,
    preamble: Duration,
    found: mpsc::Sender<(Channel, IpAddr)>,
) {
    let mut pending = JoinSet::new();
    loop {
        let (tcp, peer) = match listener.accept().await {
            Ok(accepted) => accepted,
            Err(e) => {
                tracing::debug!("accepting on the direct network failed: {e}");
                sleep(Duration::from_millis(100)).await;
                continue;
            }
        };
        while pending.try_join_next().is_some() {}
        if pending.len() >= PENDING {
            tracing::debug!(%peer, "too many connections on the direct network");
            continue;
        }
        tune(&tcp);
        let stream = provider.0.wrap(tcp);
        let (keys, found) = (Arc::clone(&keys), found.clone());
        pending.spawn(async move {
            match authenticate(stream, false, &keys, role, preamble).await {
                Ok(ch) => {
                    let _ = found.send((ch, peer.ip())).await;
                }
                Err(e) => {
                    tracing::debug!(%peer, "turned a connection on the direct network away: {e}")
                }
            }
        });
    }
}

async fn dial(
    peer: SocketAddr,
    from: Option<IpAddr>,
    keys: Arc<LinkKeys>,
    role: Role,
    provider: DirectHandle,
    limit: Duration,
    found: mpsc::Sender<(Channel, IpAddr)>,
) {
    for attempt in 0..DIALS {
        if attempt > 0 {
            sleep(DIAL_GAP).await;
        }
        let tcp = match timeout(DIAL_TIMEOUT, connect_from(peer, from)).await {
            Ok(Ok(tcp)) => tcp,
            Ok(Err(e)) => {
                tracing::debug!(%peer, "dialing over the direct network failed: {e}");
                continue;
            }
            Err(_) => continue,
        };
        tune(&tcp);
        let stream = provider.0.wrap(tcp);
        match timeout(limit, authenticate(stream, true, &keys, role, DIAL_TIMEOUT)).await {
            Ok(Ok(ch)) => {
                let _ = found.send((ch, peer.ip())).await;
                return;
            }
            Ok(Err(e)) => tracing::debug!(%peer, "a dialed connection didn't authenticate: {e}"),
            Err(_) => tracing::debug!(%peer, "a dialed connection didn't authenticate in time"),
        }
    }
}

/// Connect to `peer` from this side's address on the direct network, so the
/// connection can't leave through another interface.
async fn connect_from(peer: SocketAddr, from: Option<IpAddr>) -> io::Result<TcpStream> {
    let socket = if peer.is_ipv4() {
        TcpSocket::new_v4()?
    } else {
        TcpSocket::new_v6()?
    };
    if let Some(ip) = from {
        socket.bind(SocketAddr::new(ip, 0))?;
    }
    socket.connect(peer).await
}

/// Notice a dead link within seconds rather than minutes.
fn tune(tcp: &TcpStream) {
    let _ = tcp.set_nodelay(true);
    let sock = socket2::SockRef::from(tcp);
    let keepalive = socket2::TcpKeepalive::new().with_time(Duration::from_secs(5));
    #[cfg(any(
        windows,
        target_os = "linux",
        target_os = "android",
        target_os = "macos"
    ))]
    let keepalive = keepalive.with_interval(Duration::from_secs(1));
    let _ = sock.set_tcp_keepalive(&keepalive);
    #[cfg(any(target_os = "linux", target_os = "android"))]
    let _ = sock.set_tcp_user_timeout(Some(Duration::from_secs(10)));
}

/// Run the preamble and the handshake over a fresh connection. As the
/// sender, also wait for the receiver to choose it.
async fn authenticate(
    stream: Box<dyn Stream>,
    dialed: bool,
    keys: &LinkKeys,
    role: Role,
    preamble: Duration,
) -> Result<Channel> {
    let (mut r, mut w) = tokio::io::split(stream);
    let mine = keys.preamble();
    if dialed {
        w.write_all(&mine).await?;
        w.flush().await?;
        if r.read_u8().await? != ACCEPTED {
            return Err(Error::protocol("the direct link was refused"));
        }
    } else {
        let mut theirs = [0u8; 24];
        timeout(preamble, r.read_exact(&mut theirs))
            .await
            .map_err(|_| Error::protocol("no preamble"))??;
        if !same(&theirs, &mine) {
            return Err(Error::protocol("not a link of this transfer"));
        }
        w.write_u8(ACCEPTED).await?;
        w.flush().await?;
    }
    let params = PakeParams {
        password: &keys.pw[..],
        identity: LABEL,
        salt: LABEL,
    };
    let mut ch = crypto::handshake_pake(r, w, params, role).await?;
    if role == Role::Sender {
        match ch.recv_msg().await? {
            Msg::LinkChosen { generation } if generation == keys.generation => {}
            other => return Err(other.unexpected()),
        }
    }
    Ok(ch)
}

/// Compare without stopping at the first difference.
fn same(a: &[u8], b: &[u8]) -> bool {
    a.len() == b.len() && a.iter().zip(b).fold(0u8, |acc, (x, y)| acc | (x ^ y)) == 0
}

/// Whether another network on this device overlaps the subnet of its
/// addresses `local` on the direct network.
pub(crate) fn address_conflict(local: &[IpAddr]) -> bool {
    let Ok(ifaces) = if_addrs::get_if_addrs() else {
        return false;
    };
    let nets: Vec<_> = ifaces
        .iter()
        .filter(|i| !i.is_link_local())
        .map(|i| {
            let prefix = match &i.addr {
                if_addrs::IfAddr::V4(a) => a.prefixlen,
                if_addrs::IfAddr::V6(a) => a.prefixlen,
            };
            (i.name.as_str(), i.ip(), prefix)
        })
        .collect();
    overlapping(local, &nets)
}

/// Whether an interface holding one of `local` shares a subnet with one
/// holding none of them. `nets` lists each interface's name, address and
/// prefix length.
fn overlapping(local: &[IpAddr], nets: &[(&str, IpAddr, u8)]) -> bool {
    // A zero prefix says nothing about the subnet.
    let nets: Vec<_> = nets.iter().filter(|(.., len)| *len > 0).collect();
    let direct: Vec<_> = nets
        .iter()
        .filter(|(_, ip, _)| local.contains(ip))
        .collect();
    nets.iter()
        .filter(|(name, ..)| !direct.iter().any(|(d, ..)| d == name))
        .any(|(_, ip, len)| {
            direct
                .iter()
                .any(|(_, d, d_len)| same_prefix(*ip, *d, (*len).min(*d_len)))
        })
}

fn same_prefix(a: IpAddr, b: IpAddr, len: u8) -> bool {
    match (a, b) {
        (IpAddr::V4(a), IpAddr::V4(b)) => {
            let mask = u32::MAX
                .checked_shl(32 - u32::from(len.min(32)))
                .unwrap_or(0);
            u32::from(a) & mask == u32::from(b) & mask
        }
        (IpAddr::V6(a), IpAddr::V6(b)) => {
            let mask = u128::MAX
                .checked_shl(128 - u32::from(len.min(128)))
                .unwrap_or(0);
            u128::from(a) & mask == u128::from(b) & mask
        }
        _ => false,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn keys_differ_per_attempt_and_session() {
        let a = LinkKeys::new(&[1; 32], 1);
        let b = LinkKeys::new(&[1; 32], 1);
        assert_eq!(a.id, b.id);
        assert_eq!(*a.pw, *b.pw);
        let next = LinkKeys::new(&[1; 32], 2);
        assert_ne!(a.id, next.id);
        assert_ne!(*a.pw, *next.pw);
        let other = LinkKeys::new(&[2; 32], 1);
        assert_ne!(a.id, other.id);
        assert_ne!(a.id[..], a.pw[..16]);

        // The id is the start of HKDF-Expand(exporter, label ‖ be32(gen)).
        let full = crypto::export(&[1; 32], b"rusp/v2 link id\0\0\0\x01");
        assert_eq!(a.id[..], full[..16]);
        let p = a.preamble();
        assert_eq!(&p[..8], b"RUSPDL1\0");
        assert_eq!(p[8..], a.id);
    }

    #[test]
    fn comparison_needs_every_byte() {
        assert!(same(b"abc", b"abc"));
        assert!(!same(b"abc", b"abd"));
        assert!(!same(b"abc", b"ab"));
    }

    #[test]
    fn a_direct_subnet_must_stand_alone() {
        let ip = |s: &str| s.parse::<IpAddr>().unwrap();
        let wlan = ("wlan0", ip("192.168.1.20"), 24);
        let p2p = ("p2p-wlan0-0", ip("192.168.49.1"), 24);
        let p2p6 = ("p2p-wlan0-0", ip("fd00:49::1"), 64);
        let local = [ip("192.168.49.1")];
        assert!(!overlapping(&local, &[wlan, p2p, p2p6]));
        // The router hands out the same subnet, or a wider one around it.
        assert!(overlapping(
            &local,
            &[wlan, p2p, ("eth0", ip("192.168.49.7"), 24)]
        ));
        assert!(overlapping(&local, &[p2p, ("vpn0", ip("192.168.0.1"), 16)]));
        assert!(overlapping(
            &local,
            &[("vpn0", ip("192.168.49.129"), 25), p2p]
        ));
        // Neighbouring subnets, other families and unknown prefixes don't clash.
        assert!(!overlapping(
            &local,
            &[p2p, ("eth0", ip("192.168.48.1"), 24)]
        ));
        assert!(!overlapping(&local, &[p2p, ("eth0", ip("fd00:49::2"), 64)]));
        assert!(!overlapping(&local, &[p2p, ("ppp0", ip("10.0.0.1"), 0)]));
        // Addresses not on any interface: nothing to compare.
        assert!(!overlapping(&[ip("10.9.9.9")], &[wlan, p2p]));
    }

    use crate::direct::loopback::{LoopbackConfig, LoopbackProvider};
    use crate::protocol::KIND_DATA;

    fn local() -> IpAddr {
        "127.0.0.1".parse().unwrap()
    }

    /// Dial `port` as someone without this session's exporter: with the
    /// right `link_id` but the wrong password when `good_id`, otherwise with
    /// a wrong `link_id`. Whether the connection got anywhere it shouldn't.
    async fn attack(port: u16, exporter: &[u8; 32], good_id: bool) -> bool {
        let mut tcp = TcpStream::connect((std::net::Ipv4Addr::LOCALHOST, port))
            .await
            .unwrap();
        let mut preamble = LinkKeys::new(exporter, 1).preamble();
        if !good_id {
            preamble[8] ^= 0xff;
        }
        tcp.write_all(&preamble).await.unwrap();
        tcp.flush().await.unwrap();
        let accepted = matches!(tcp.read_u8().await, Ok(ACCEPTED));
        if !good_id || !accepted {
            return accepted;
        }
        let (r, w) = tcp.into_split();
        let params = PakeParams {
            password: b"not the link password",
            identity: LABEL,
            salt: LABEL,
        };
        crypto::handshake_pake(r, w, params, Role::Sender)
            .await
            .is_ok()
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn the_real_link_wins_over_an_attacker() {
        let exporter = [5u8; 32];
        let handle = DirectHandle::new(LoopbackProvider::new(LoopbackConfig::default()));
        let timeouts = Timeouts::default();

        let recv = Listeners::bind(&[local()]).await.unwrap();
        let send = Listeners::bind(&[local()]).await.unwrap();
        let (recv_port, send_port) = (recv.port(), send.port());

        // The receiver listens, and its dial waits in the sender's backlog.
        let receiver = {
            let (handle, timeouts) = (handle.clone(), timeouts.clone());
            tokio::spawn(async move {
                let (mut ch, _) = connect(
                    recv,
                    vec![SocketAddr::new(local(), send_port)],
                    &[local()],
                    LinkKeys::new(&exporter, 1),
                    Role::Receiver,
                    &handle,
                    &timeouts,
                )
                .await?;
                ch.send_msg(&Msg::LinkChosen { generation: 1 }).await?;
                ch.flush().await?;
                Ok::<_, Error>(ch)
            })
        };
        // Attackers get there first, one after another, and are turned away:
        // a wrong id before the handshake, a wrong password by it.
        for i in 0..6 {
            let good_id = i % 2 == 1;
            assert!(
                !attack(recv_port, &exporter, good_id).await,
                "an attacker got through (right id: {good_id})"
            );
        }
        let sender = tokio::spawn(async move {
            connect(
                send,
                vec![SocketAddr::new(local(), recv_port)],
                &[local()],
                LinkKeys::new(&exporter, 1),
                Role::Sender,
                &handle,
                &timeouts,
            )
            .await
        });

        let (recv_ch, send_ch) = tokio::join!(receiver, sender);
        let mut recv_ch = recv_ch.unwrap().expect("the real link authenticated");
        let (mut send_ch, peer) = send_ch.unwrap().expect("the real link authenticated");
        assert_eq!(peer, local());

        // A round-trip proves the authenticated peers, not any attacker, paired.
        send_ch
            .send_frame(KIND_DATA, b"over the real link")
            .await
            .unwrap();
        send_ch.flush().await.unwrap();
        let (kind, payload) = recv_ch.recv_frame().await.unwrap();
        assert_eq!((kind, payload), (KIND_DATA, &b"over the real link"[..]));
    }
}
