//! Direct connections on the local network.
//!
//! The sender listens on a random TCP port and answers UDP queries on the
//! discovery port. The receiver broadcasts `QUERY ‖ room` and connects to
//! whoever answers `ANSWER ‖ room ‖ port`. Only the hashed room id goes on the
//! wire; the key exchange still needs the full code.

use std::net::{Ipv4Addr, SocketAddr};
use std::time::Duration;

use socket2::{Domain, Protocol, Socket, Type};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream, UdpSocket};
use tokio::task::JoinHandle;
use tokio::time::{interval, sleep, timeout};

use crate::code::RoomId;

const QUERY: &[u8; 8] = b"RUSPQRY1";
const ANSWER: &[u8; 8] = b"RUSPANS1";
const HELLO: &[u8; 8] = b"RUSPLAN1";
const OK: u8 = 1;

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
            Ok(sock) => Some(tokio::spawn(respond(sock, room, port))),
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

    /// Wait for a receiver that knows the room id.
    pub async fn accept(&self) -> std::io::Result<(TcpStream, SocketAddr)> {
        loop {
            let (mut s, peer) = self.listener.accept().await?;
            let hello = timeout(Duration::from_secs(5), async {
                let mut buf = [0u8; 40];
                s.read_exact(&mut buf).await.map(|_| buf)
            })
            .await;
            match hello {
                Ok(Ok(buf)) if &buf[..8] == HELLO && buf[8..] == self.room => {
                    s.write_all(&[OK]).await?;
                    s.set_nodelay(true)?;
                    return Ok((s, peer));
                }
                _ => tracing::debug!(%peer, "ignoring stray LAN connection"),
            }
        }
    }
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

async fn respond(sock: UdpSocket, room: RoomId, tcp_port: u16) {
    let mut answer = Vec::with_capacity(42);
    answer.extend_from_slice(ANSWER);
    answer.extend_from_slice(&room);
    answer.extend_from_slice(&tcp_port.to_be_bytes());
    let mut buf = [0u8; 64];
    loop {
        match sock.recv_from(&mut buf).await {
            Ok((40, from)) if &buf[..8] == QUERY && buf[8..40] == room => {
                let _ = sock.send_to(&answer, from).await;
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

/// The receiver's side: look for a sender of `room` for up to `wait`.
pub async fn find(
    room: RoomId,
    discovery_port: u16,
    wait: Duration,
) -> std::io::Result<Option<(TcpStream, SocketAddr)>> {
    let sock = UdpSocket::bind((Ipv4Addr::UNSPECIFIED, 0)).await?;
    sock.set_broadcast(true)?;
    let mut query = Vec::with_capacity(40);
    query.extend_from_slice(QUERY);
    query.extend_from_slice(&room);
    let targets = broadcast_targets(discovery_port);

    let mut ticker = interval(Duration::from_millis(250));
    let deadline = sleep(wait);
    tokio::pin!(deadline);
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
                if n != 42 || &buf[..8] != ANSWER || buf[8..40] != room {
                    continue;
                }
                let addr = SocketAddr::new(from.ip(), u16::from_be_bytes([buf[40], buf[41]]));
                match connect(addr, room).await {
                    Ok(s) => return Ok(Some((s, addr))),
                    Err(e) => tracing::debug!(%addr, "LAN peer answered but connect failed: {e}"),
                }
            }
            _ = &mut deadline => return Ok(None),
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
