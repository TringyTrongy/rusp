//! Direct connections on the local network.
//!
//! The sender listens on a random TCP port and answers UDP queries on the
//! discovery port. The receiver broadcasts `QUERY ‖ room` and connects to
//! whoever answers `ANSWER ‖ room ‖ port`. Only the hashed room id goes on the
//! wire; the key exchange still needs the full code.
//!
//! A beacon answers twice: the v0.1 answer, and `ANSWER2 ‖ room ‖ port ‖
//! instance` with an id it picked at random. Six-digit codes share 100 rooms,
//! so two senders nearby can land in the same one. The receiver tells senders
//! apart by instance, so a sender that answers from several addresses (the
//! same host through loopback and its LAN address, or Wi-Fi and Ethernet)
//! still counts once, and it connects only when exactly one sender answered.

use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::time::Duration;

use socket2::{Domain, Protocol, Socket, Type};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream, UdpSocket};
use tokio::task::JoinHandle;
use tokio::time::{Instant, interval, sleep, timeout};

use crate::code::RoomId;

const QUERY: &[u8; 8] = b"RUSPQRY1";
const ANSWER: &[u8; 8] = b"RUSPANS1";
const ANSWER2: &[u8; 8] = b"RUSPANS2";
const HELLO: &[u8; 8] = b"RUSPLAN1";
const OK: u8 = 1;
const QUERY_EVERY: Duration = Duration::from_millis(250);
/// How long a receiver keeps listening after the first answer, for a second sender.
const GATHER: Duration = Duration::from_millis(250);

type Instance = [u8; 16];

/// The sender's side: a TCP listener plus a UDP responder announcing it.
pub struct Beacon {
    listener: TcpListener,
    port: u16,
    room: RoomId,
    responder: Option<JoinHandle<()>>,
}

impl Beacon {
    pub async fn start(room: RoomId, discovery_port: u16) -> std::io::Result<Beacon> {
        let listener = TcpListener::bind((Ipv4Addr::UNSPECIFIED, 0)).await?;
        let port = listener.local_addr()?.port();
        let responder = match responder_socket(discovery_port) {
            Ok(sock) => Some(tokio::spawn(respond(sock, room, port, rand::random()))),
            Err(e) => {
                tracing::warn!("LAN discovery disabled, cannot bind UDP {discovery_port}: {e}");
                None
            }
        };
        Ok(Beacon {
            listener,
            port,
            room,
            responder,
        })
    }

    pub fn port(&self) -> u16 {
        self.port
    }

    /// Wait for a receiver that knows the room id, and let it in.
    pub async fn accept(&self) -> std::io::Result<(TcpStream, SocketAddr)> {
        let (mut s, peer) = self.knock().await?;
        admit(&mut s).await?;
        Ok((s, peer))
    }

    /// Wait for a receiver that knows the room id, leaving its hello
    /// unanswered: [`admit`] lets it in, dropping the stream turns it away.
    pub(crate) async fn knock(&self) -> std::io::Result<(TcpStream, SocketAddr)> {
        loop {
            let (mut s, peer) = self.listener.accept().await?;
            let hello = timeout(Duration::from_secs(5), async {
                let mut buf = [0u8; 40];
                s.read_exact(&mut buf).await.map(|_| buf)
            })
            .await;
            match hello {
                Ok(Ok(buf)) if &buf[..8] == HELLO && buf[8..] == self.room => {
                    return Ok((s, peer));
                }
                _ => tracing::debug!(%peer, "ignoring stray LAN connection"),
            }
        }
    }
}

/// Let in a receiver that [`Beacon::knock`] returned.
pub(crate) async fn admit(s: &mut TcpStream) -> std::io::Result<()> {
    s.write_all(&[OK]).await?;
    s.set_nodelay(true)
}

impl Drop for Beacon {
    fn drop(&mut self) {
        if let Some(h) = &self.responder {
            h.abort();
        }
    }
}

fn responder_socket(port: u16) -> std::io::Result<UdpSocket> {
    let s = Socket::new(Domain::IPV4, Type::DGRAM, Some(Protocol::UDP))?;
    // Several senders on one machine can share the discovery port.
    s.set_reuse_address(true)?;
    #[cfg(all(unix, not(any(target_os = "solaris", target_os = "illumos"))))]
    s.set_reuse_port(true)?;
    s.set_broadcast(true)?;
    s.set_nonblocking(true)?;
    s.bind(&SocketAddr::from((Ipv4Addr::UNSPECIFIED, port)).into())?;
    UdpSocket::from_std(s.into())
}

async fn respond(sock: UdpSocket, room: RoomId, tcp_port: u16, instance: Instance) {
    let mut answer = Vec::with_capacity(42);
    answer.extend_from_slice(ANSWER);
    answer.extend_from_slice(&room);
    answer.extend_from_slice(&tcp_port.to_be_bytes());
    // v0.1 receivers only accept 42-byte answers, so they skip this one.
    let mut answer2 = Vec::with_capacity(58);
    answer2.extend_from_slice(ANSWER2);
    answer2.extend_from_slice(&room);
    answer2.extend_from_slice(&tcp_port.to_be_bytes());
    answer2.extend_from_slice(&instance);
    let mut buf = [0u8; 64];
    loop {
        match sock.recv_from(&mut buf).await {
            Ok((40, from)) if &buf[..8] == QUERY && buf[8..40] == room => {
                let _ = sock.send_to(&answer, from).await;
                let _ = sock.send_to(&answer2, from).await;
            }
            Ok(_) => {}
            // Windows reports ICMP "port unreachable" from earlier sends as errors here.
            Err(_) => sleep(Duration::from_millis(50)).await,
        }
    }
}

fn broadcast_targets(port: u16) -> Vec<SocketAddr> {
    let mut ips = vec![Ipv4Addr::BROADCAST, Ipv4Addr::LOCALHOST];
    if let Ok(ifaces) = if_addrs::get_if_addrs() {
        for iface in ifaces {
            if let if_addrs::IfAddr::V4(v4) = iface.addr {
                if v4.ip.is_loopback() {
                    continue;
                }
                let bcast = v4
                    .broadcast
                    .unwrap_or_else(|| Ipv4Addr::from(u32::from(v4.ip) | !u32::from(v4.netmask)));
                ips.push(bcast);
            }
        }
    }
    ips.sort();
    ips.dedup();
    ips.into_iter()
        .map(|ip| SocketAddr::from((ip, port)))
        .collect()
}

/// This device's own addresses, which its answers can come from.
fn own_addrs() -> Vec<IpAddr> {
    if_addrs::get_if_addrs()
        .map(|ifaces| ifaces.into_iter().map(|i| i.ip()).collect())
        .unwrap_or_default()
}

fn query(room: &RoomId) -> Vec<u8> {
    let mut query = Vec::with_capacity(40);
    query.extend_from_slice(QUERY);
    query.extend_from_slice(room);
    query
}

/// A sender's answer to a query.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct Answer {
    /// Where to connect: the address it answered from, and the port it gave.
    addr: SocketAddr,
    /// Only in the v2 answer.
    instance: Option<Instance>,
}

impl Answer {
    fn parse(packet: &[u8], room: &RoomId, from: SocketAddr) -> Option<Answer> {
        let (magic, instance) = match packet.len() {
            42 => (ANSWER, None),
            58 => (ANSWER2, Some(packet[42..58].try_into().unwrap())),
            _ => return None,
        };
        if &packet[..8] != magic || packet[8..40] != *room {
            return None;
        }
        Some(Answer {
            addr: SocketAddr::new(from.ip(), u16::from_be_bytes([packet[40], packet[41]])),
            instance,
        })
    }
}

/// The addresses of each sender among `answers`. A v2 beacon is one sender
/// by its instance, wherever it answered from; its v0.1 answers go with it.
/// A v0.1 beacon is one sender by its port. Loopback and this device's own
/// addresses count as one place.
fn senders(answers: &[Answer], own: &[IpAddr]) -> Vec<Vec<SocketAddr>> {
    #[derive(PartialEq)]
    enum Key {
        Instance(Instance),
        Port(u16),
    }
    let place = |a: &SocketAddr| {
        let ip = a.ip();
        (!ip.is_loopback() && !own.contains(&ip)).then_some(ip)
    };
    let mut groups: Vec<(Key, Vec<SocketAddr>)> = Vec::new();
    for a in answers {
        let key = match a.instance {
            Some(i) => Key::Instance(i),
            None => answers
                .iter()
                .find(|b| {
                    b.instance.is_some()
                        && b.addr.port() == a.addr.port()
                        && place(&b.addr) == place(&a.addr)
                })
                .and_then(|b| b.instance)
                .map_or(Key::Port(a.addr.port()), Key::Instance),
        };
        match groups.iter_mut().find(|(k, _)| *k == key) {
            Some((_, addrs)) if addrs.contains(&a.addr) => {}
            Some((_, addrs)) => addrs.push(a.addr),
            None => groups.push((key, vec![a.addr])),
        }
    }
    groups.into_iter().map(|(_, addrs)| addrs).collect()
}

/// Whether a sender on the local network answers for `room` within `wait`.
/// A sender asks before it starts its own beacon, and draws another code
/// rather than share a room with a sender nearby.
pub async fn room_in_use(room: RoomId, discovery_port: u16, wait: Duration) -> bool {
    let Ok(sock) = UdpSocket::bind((Ipv4Addr::UNSPECIFIED, 0)).await else {
        return false;
    };
    if sock.set_broadcast(true).is_err() {
        return false;
    }
    let query = query(&room);
    for t in broadcast_targets(discovery_port) {
        let _ = sock.send_to(&query, t).await;
    }
    let mut buf = [0u8; 64];
    timeout(wait, async {
        loop {
            if let Ok((n, from)) = sock.recv_from(&mut buf).await
                && Answer::parse(&buf[..n], &room, from).is_some()
            {
                return;
            }
        }
    })
    .await
    .is_ok()
}

/// What a search on the local network found.
pub enum Found {
    /// The one sender of the room, connected.
    Sender(TcpStream, SocketAddr),
    /// More than one sender answered for the room. Connecting would spend a
    /// code on what may be the wrong sender, so nothing was.
    Several,
}

/// The receiver's side: look for the sender of `room` for up to `wait`.
pub async fn find(
    room: RoomId,
    discovery_port: u16,
    wait: Duration,
) -> std::io::Result<Option<Found>> {
    let sock = UdpSocket::bind((Ipv4Addr::UNSPECIFIED, 0)).await?;
    sock.set_broadcast(true)?;
    let query = query(&room);
    let targets = broadcast_targets(discovery_port);
    let own = own_addrs();

    let mut answers: Vec<Answer> = Vec::new();
    let mut ticker = interval(QUERY_EVERY);
    let deadline = sleep(wait);
    let gather = sleep(Duration::ZERO);
    tokio::pin!(deadline, gather);
    let mut gathering = false;
    let mut buf = [0u8; 64];
    loop {
        tokio::select! {
            _ = ticker.tick() => {
                for t in &targets {
                    let _ = sock.send_to(&query, t).await;
                }
            }
            r = sock.recv_from(&mut buf) => {
                let Ok((n, from)) = r else { continue };
                let Some(answer) = Answer::parse(&buf[..n], &room, from) else { continue };
                if !answers.contains(&answer) {
                    answers.push(answer);
                }
                if !gathering {
                    gathering = true;
                    gather.as_mut().reset(Instant::now() + GATHER);
                }
            }
            _ = &mut gather, if gathering => {
                let mut senders = senders(&answers, &own);
                if senders.len() > 1 {
                    return Ok(Some(Found::Several));
                }
                for addr in senders.pop().unwrap_or_default() {
                    match connect(addr, room).await {
                        Ok(s) => return Ok(Some(Found::Sender(s, addr))),
                        Err(e) => tracing::debug!(%addr, "LAN peer answered but connect failed: {e}"),
                    }
                }
                answers.clear();
                gathering = false;
            }
            // A search that heard something finishes listening first.
            _ = &mut deadline, if !gathering => return Ok(None),
        }
    }
}

async fn connect(addr: SocketAddr, room: RoomId) -> std::io::Result<TcpStream> {
    timeout(Duration::from_secs(3), async {
        let mut s = TcpStream::connect(addr).await?;
        let mut hello = Vec::with_capacity(40);
        hello.extend_from_slice(HELLO);
        hello.extend_from_slice(&room);
        s.write_all(&hello).await?;
        if s.read_u8().await? != OK {
            return Err(std::io::Error::other("LAN peer refused"));
        }
        s.set_nodelay(true)?;
        Ok(s)
    })
    .await
    .map_err(|_| std::io::Error::from(std::io::ErrorKind::TimedOut))?
}

#[cfg(test)]
mod tests {
    use super::*;

    const ROOM: RoomId = [7; 32];

    fn answer(ip: [u8; 4], port: u16, instance: Option<u8>) -> Answer {
        Answer {
            addr: SocketAddr::from((ip, port)),
            instance: instance.map(|i| [i; 16]),
        }
    }

    fn own() -> Vec<IpAddr> {
        vec![IpAddr::from([192, 168, 1, 20]), IpAddr::from([10, 0, 0, 5])]
    }

    #[test]
    fn answers_parse() {
        let from = SocketAddr::from(([192, 168, 1, 9], 9009));
        let mut v1 = ANSWER.to_vec();
        v1.extend_from_slice(&ROOM);
        v1.extend_from_slice(&5000u16.to_be_bytes());
        let mut v2 = ANSWER2.to_vec();
        v2.extend_from_slice(&ROOM);
        v2.extend_from_slice(&5000u16.to_be_bytes());
        v2.extend_from_slice(&[3; 16]);
        assert_eq!(
            Answer::parse(&v1, &ROOM, from),
            Some(answer([192, 168, 1, 9], 5000, None))
        );
        assert_eq!(
            Answer::parse(&v2, &ROOM, from),
            Some(answer([192, 168, 1, 9], 5000, Some(3)))
        );
        assert_eq!(Answer::parse(&v2, &[8; 32], from), None);
        assert_eq!(Answer::parse(&v2[..57], &ROOM, from), None);
        let mut wrong = v1.clone();
        wrong[..8].copy_from_slice(ANSWER2);
        assert_eq!(Answer::parse(&wrong, &ROOM, from), None);
    }

    #[test]
    fn one_sender_on_several_addresses_counts_once() {
        // The same host through loopback and its LAN address, plus Ethernet.
        let answers = [
            answer([127, 0, 0, 1], 5000, None),
            answer([127, 0, 0, 1], 5000, Some(1)),
            answer([192, 168, 1, 20], 5000, Some(1)),
            answer([192, 168, 1, 20], 5000, None),
            answer([10, 0, 0, 5], 5000, None),
        ];
        let s = senders(&answers, &own());
        assert_eq!(s.len(), 1);
        assert_eq!(s[0].len(), 3);
        assert_eq!(s[0][0], SocketAddr::from(([127, 0, 0, 1], 5000)));

        // A remote sender on Wi-Fi and Ethernet.
        let answers = [
            answer([192, 168, 1, 9], 6000, Some(2)),
            answer([10, 0, 0, 9], 6000, Some(2)),
            answer([192, 168, 1, 9], 6000, None),
            answer([10, 0, 0, 9], 6000, None),
        ];
        assert_eq!(senders(&answers, &own()).len(), 1);
    }

    #[test]
    fn two_senders_are_told_apart() {
        let answers = [
            answer([192, 168, 1, 9], 5000, Some(1)),
            answer([192, 168, 1, 30], 6000, Some(2)),
        ];
        assert_eq!(senders(&answers, &own()).len(), 2);
        // Even on one host, with the same port: two beacons have two instances.
        let answers = [
            answer([127, 0, 0, 1], 5000, Some(1)),
            answer([127, 0, 0, 1], 5000, Some(2)),
        ];
        assert_eq!(senders(&answers, &own()).len(), 2);
    }

    #[test]
    fn old_senders_are_told_apart_by_port() {
        // A v0.1 beacon on this host, through loopback and its own address.
        let answers = [
            answer([127, 0, 0, 1], 5000, None),
            answer([192, 168, 1, 20], 5000, None),
        ];
        assert_eq!(senders(&answers, &own()).len(), 1);
        // Two v0.1 beacons.
        let answers = [
            answer([192, 168, 1, 9], 5000, None),
            answer([192, 168, 1, 30], 6000, None),
        ];
        assert_eq!(senders(&answers, &own()).len(), 2);
        // A v0.1 beacon and a v2 one elsewhere.
        let answers = [
            answer([192, 168, 1, 9], 5000, None),
            answer([192, 168, 1, 30], 6000, Some(1)),
            answer([192, 168, 1, 30], 6000, None),
        ];
        assert_eq!(senders(&answers, &own()).len(), 2);
    }
}
