//! Presence on UDP 9010: who is around, and how to reach their listener.
//!
//! A visible device's responder answers probes, and announces itself with a
//! hello when it appears or its network changes and a bye when it goes. A
//! scan probes from a socket of its own, by broadcast, multicast and directly
//! at remembered devices' last addresses, and lists whoever replies until it
//! hasn't heard from them for a while.
//!
//! ```text
//! PROBE (42 B)  "RUSPNB1?" ver=1 flags=0 nonce[16] scanner_instance[16]
//! ANNOUNCE      "RUSPNB1!" ver=1 kind (1 reply, 2 hello, 3 bye)
//!               nonce[16]     the probe's, for a reply; zeroes otherwise
//!               instance[16]  random per service start
//!               tcp_port:u16  platform:u8  flags:u8  key_id[8]
//!               name_len:u8 (≤ 48)  name
//! ```
//!
//! Integers are big-endian. Parsing is strict and does no I/O: a packet of
//! the wrong length, version or kind, or with a name that isn't UTF-8, is no
//! packet at all. Presence is only a hint of who is around; a device proves
//! its key, and with it its name, in the handshake.

use std::collections::{HashMap, HashSet, VecDeque};
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use socket2::{Domain, Protocol, SockRef, Socket, Type};
use tokio::net::UdpSocket;
use tokio::sync::{Notify, broadcast, mpsc, watch};
use tokio::time::{Instant, interval, sleep, sleep_until};

use super::{Device, NearbyMode, Shared};
use crate::identity::{KeyId, NAME_BYTES, sanitize_name};
use crate::protocol::Platform;
use crate::util::to_hex;

const PROBE_MAGIC: &[u8; 8] = b"RUSPNB1?";
const ANNOUNCE_MAGIC: &[u8; 8] = b"RUSPNB1!";
const VERSION: u8 = 1;
const PROBE_LEN: usize = 42;
const ANNOUNCE_LEN: usize = 55;
/// No packet is longer.
pub const MAX_PACKET: usize = 512;

/// Random per probe, or per service start.
pub type Nonce = [u8; 16];
pub type Instance = [u8; 16];

/// A scanner asking who is around.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Probe {
    pub nonce: Nonce,
    pub instance: Instance,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Kind {
    /// The answer to a probe.
    Reply,
    /// A device became visible, or its network changed.
    Hello,
    /// A device stops being visible.
    Bye,
}

/// What a visible device says about itself.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Announce {
    pub kind: Kind,
    pub nonce: Nonce,
    pub instance: Instance,
    /// Where its Nearby listener is, at the address the packet came from.
    pub tcp_port: u16,
    pub platform: Platform,
    pub flags: Flags,
    pub key_id: KeyId,
    /// Empty in known-only mode.
    pub name: String,
}

/// A device's state, in an announcement.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct Flags {
    /// In another transfer.
    pub busy: bool,
    /// Only takes transfers from devices it remembered.
    pub known_only: bool,
    /// Can set up a direct Wi-Fi link.
    pub direct: bool,
}

impl Flags {
    fn to_byte(self) -> u8 {
        u8::from(self.busy) | u8::from(self.known_only) << 1 | u8::from(self.direct) << 2
    }

    /// Bits this build doesn't know are ignored.
    fn from_byte(b: u8) -> Flags {
        Flags {
            busy: b & 1 != 0,
            known_only: b & 2 != 0,
            direct: b & 4 != 0,
        }
    }
}

pub(super) fn platform_byte(p: Platform) -> u8 {
    match p {
        Platform::Android => 1,
        Platform::Windows => 2,
        Platform::Linux => 3,
        Platform::MacOs => 4,
        Platform::Cli => 5,
        Platform::Unknown => 0,
    }
}

pub(super) fn platform_of(b: u8) -> Platform {
    match b {
        1 => Platform::Android,
        2 => Platform::Windows,
        3 => Platform::Linux,
        4 => Platform::MacOs,
        5 => Platform::Cli,
        _ => Platform::Unknown,
    }
}

impl Probe {
    pub fn encode(&self) -> Vec<u8> {
        let mut out = Vec::with_capacity(PROBE_LEN);
        out.extend_from_slice(PROBE_MAGIC);
        out.push(VERSION);
        out.push(0);
        out.extend_from_slice(&self.nonce);
        out.extend_from_slice(&self.instance);
        out
    }

    pub fn parse(p: &[u8]) -> Option<Probe> {
        if p.len() != PROBE_LEN || &p[..8] != PROBE_MAGIC || p[8] != VERSION {
            return None;
        }
        Some(Probe {
            nonce: p[10..26].try_into().ok()?,
            instance: p[26..42].try_into().ok()?,
        })
    }
}

impl Announce {
    /// The packet, with the name cut to [`NAME_BYTES`] at a character boundary.
    pub fn encode(&self) -> Vec<u8> {
        let mut name = self.name.as_str();
        while name.len() > NAME_BYTES {
            let mut end = NAME_BYTES.min(name.len() - 1);
            while !name.is_char_boundary(end) {
                end -= 1;
            }
            name = &name[..end];
        }
        let mut out = Vec::with_capacity(ANNOUNCE_LEN + name.len());
        out.extend_from_slice(ANNOUNCE_MAGIC);
        out.push(VERSION);
        out.push(match self.kind {
            Kind::Reply => 1,
            Kind::Hello => 2,
            Kind::Bye => 3,
        });
        out.extend_from_slice(&self.nonce);
        out.extend_from_slice(&self.instance);
        out.extend_from_slice(&self.tcp_port.to_be_bytes());
        out.push(platform_byte(self.platform));
        out.push(self.flags.to_byte());
        out.extend_from_slice(&self.key_id);
        out.push(name.len() as u8);
        out.extend_from_slice(name.as_bytes());
        out
    }

    pub fn parse(p: &[u8]) -> Option<Announce> {
        if p.len() < ANNOUNCE_LEN || p.len() > MAX_PACKET {
            return None;
        }
        if &p[..8] != ANNOUNCE_MAGIC || p[8] != VERSION {
            return None;
        }
        let kind = match p[9] {
            1 => Kind::Reply,
            2 => Kind::Hello,
            3 => Kind::Bye,
            _ => return None,
        };
        let name_len = p[54] as usize;
        if name_len > NAME_BYTES || p.len() != ANNOUNCE_LEN + name_len {
            return None;
        }
        let name = std::str::from_utf8(&p[ANNOUNCE_LEN..]).ok()?;
        Some(Announce {
            kind,
            nonce: p[10..26].try_into().ok()?,
            instance: p[26..42].try_into().ok()?,
            tcp_port: u16::from_be_bytes([p[42], p[43]]),
            platform: platform_of(p[44]),
            flags: Flags::from_byte(p[45]),
            key_id: p[46..54].try_into().ok()?,
            name: name.to_string(),
        })
    }
}

// ---------------------------------------------------------------------------
// Sockets
// ---------------------------------------------------------------------------

/// The multicast group presence packets also go to.
const GROUP: Ipv4Addr = Ipv4Addr::new(239, 255, 90, 10);
/// When a scan probes, in milliseconds from its start; then every [`PROBE_EVERY`].
const PROBE_AT: [u64; 4] = [0, 300, 1000, 2000];
const PROBE_EVERY: Duration = Duration::from_secs(3);
/// When a device that appears says hello, in milliseconds.
const HELLO_AT: [u64; 3] = [0, 500, 1500];
const POLL_INTERFACES: Duration = Duration::from_secs(5);
const REPLY_JITTER_MS: u64 = 40;
/// Replies a second, to one address and in all, so probes can't be used to
/// flood anyone.
const REPLIES_PER_SOURCE: u32 = 5;
const REPLIES: u32 = 20;
/// Probes a scan, or a responder, keeps in mind.
const RECENT: usize = 16;
/// Addresses kept per device.
const ADDRS: usize = 4;
/// Devices a scan keeps track of. Presence isn't authenticated, so anyone
/// on the network could announce any number of them.
pub(super) const MAX_SEEN: usize = 64;
/// How often a scan forgets devices and shows its list, however many
/// packets arrive in between.
const SHOW_EVERY: Duration = Duration::from_millis(250);

/// An interface presence runs on: private or link-local IPv4, and not
/// mobile data.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub(crate) struct Iface {
    ip: Ipv4Addr,
    broadcast: Ipv4Addr,
    netmask: Ipv4Addr,
}

impl Iface {
    pub(crate) fn ip(&self) -> Ipv4Addr {
        self.ip
    }
}

pub(crate) fn interfaces(loopback: bool) -> Vec<Iface> {
    let mut out: Vec<Iface> = if_addrs::get_if_addrs()
        .unwrap_or_default()
        .into_iter()
        .filter(|i| !i.name.starts_with("rmnet") && !i.name.starts_with("ccmni"))
        .filter_map(|i| match i.addr {
            if_addrs::IfAddr::V4(v4) => Some(v4),
            if_addrs::IfAddr::V6(_) => None,
        })
        .filter(|v4| {
            v4.ip.is_private() || v4.ip.is_link_local() || (loopback && v4.ip.is_loopback())
        })
        .map(|v4| Iface {
            ip: v4.ip,
            netmask: v4.netmask,
            broadcast: v4
                .broadcast
                .unwrap_or_else(|| Ipv4Addr::from(u32::from(v4.ip) | !u32::from(v4.netmask))),
        })
        .collect();
    out.sort();
    out.dedup();
    out
}

/// This device's address on the same subnet as `peer`, if it has one.
///
/// Sending from it keeps a packet on that network: an unbound socket goes
/// wherever the routing table says, and a VPN that routes this subnet (say
/// Tailscale accepting a subnet router's routes) would carry it there and
/// hand it on from the router's own address, which the peer can't reach.
pub(crate) fn local_for(ifaces: &[Iface], peer: IpAddr) -> Option<Ipv4Addr> {
    let IpAddr::V4(peer) = peer else {
        return None;
    };
    ifaces
        .iter()
        .find(|i| {
            let mask = u32::from(i.netmask);
            !i.ip.is_loopback() && mask != 0 && u32::from(i.ip) & mask == u32::from(peer) & mask
        })
        .map(|i| i.ip)
}

/// Where probes and announcements go: the limited broadcast, each
/// interface's own broadcast address and the multicast group out of it, and
/// remembered devices' last addresses, for networks that drop broadcasts.
fn targets(shared: &Shared, ifaces: &[Iface]) -> Vec<(SocketAddr, Option<Ipv4Addr>)> {
    let port = shared.presence_port;
    let mut out = vec![(SocketAddr::from((Ipv4Addr::BROADCAST, port)), None)];
    for i in ifaces {
        if i.ip.is_loopback() {
            out.push(((Ipv4Addr::LOCALHOST, port).into(), None));
        } else {
            out.push(((i.broadcast, port).into(), None));
            out.push(((GROUP, port).into(), Some(i.ip)));
        }
    }
    let known = shared.known();
    for d in known.list().iter().filter(|d| d.remembered && !d.blocked) {
        out.extend(
            d.last_addrs
                .iter()
                .map(|ip| (SocketAddr::new(*ip, port), None)),
        );
    }
    out.sort();
    out.dedup();
    out
}

/// Send `packet` to each target now, without waiting for the socket.
fn send_all(sock: SockRef<'_>, packet: &[u8], targets: &[(SocketAddr, Option<Ipv4Addr>)]) {
    for (to, via) in targets {
        if let Some(ip) = via {
            let _ = sock.set_multicast_if_v4(ip);
        }
        let _ = sock.send_to(packet, &(*to).into());
    }
}

/// Open while a device is visible. Its responder sends with the gate held,
/// and hiding closes it before saying bye, so nothing the device says comes
/// after its bye: not a reply still waiting out its jitter, nor a hello from
/// a responder that hasn't stopped yet.
pub(crate) struct Gate(Mutex<bool>);

impl Gate {
    pub(crate) fn new() -> Gate {
        Gate(Mutex::new(true))
    }

    /// Run `send` unless the gate is closed.
    fn send(&self, send: impl FnOnce()) {
        let open = self.0.lock().unwrap();
        if *open {
            send();
        }
    }

    /// Close the gate, once whatever is being sent through it has gone.
    pub(crate) fn close(&self) {
        *self.0.lock().unwrap() = false;
    }
}

/// The responder's socket on the presence port, which other Rusp processes
/// on this device may share.
pub(crate) fn responder_socket(port: u16) -> std::io::Result<UdpSocket> {
    let s = Socket::new(Domain::IPV4, Type::DGRAM, Some(Protocol::UDP))?;
    s.set_reuse_address(true)?;
    #[cfg(all(unix, not(any(target_os = "solaris", target_os = "illumos"))))]
    s.set_reuse_port(true)?;
    s.set_broadcast(true)?;
    s.set_multicast_ttl_v4(1)?;
    s.set_nonblocking(true)?;
    s.bind(&SocketAddr::from((Ipv4Addr::UNSPECIFIED, port)).into())?;
    UdpSocket::from_std(s.into())
}

fn scanner_socket() -> std::io::Result<UdpSocket> {
    let s = Socket::new(Domain::IPV4, Type::DGRAM, Some(Protocol::UDP))?;
    s.set_broadcast(true)?;
    s.set_multicast_ttl_v4(1)?;
    s.set_nonblocking(true)?;
    s.bind(&SocketAddr::from((Ipv4Addr::UNSPECIFIED, 0)).into())?;
    UdpSocket::from_std(s.into())
}

/// What this device says about itself right now.
fn announce(shared: &Shared, kind: Kind, nonce: Nonce, tcp_port: u16) -> Announce {
    let (name, mode) = {
        let st = shared.state.lock().unwrap();
        (st.name.clone(), st.mode)
    };
    let known_only = mode == NearbyMode::Known;
    Announce {
        kind,
        nonce,
        instance: shared.instance,
        tcp_port,
        platform: shared.platform,
        flags: Flags {
            // A bye needs no answer, and may be said while the frontend
            // holds the lock its slot takes.
            busy: kind != Kind::Bye && shared.slot.busy(),
            known_only,
            direct: false,
        },
        key_id: shared.identity.key_id(),
        name: if known_only { String::new() } else { name },
    }
}

/// Counts replies per second.
struct ReplyLimit {
    window: Instant,
    total: u32,
    per_source: HashMap<IpAddr, u32>,
}

impl ReplyLimit {
    fn new() -> ReplyLimit {
        ReplyLimit {
            window: Instant::now(),
            total: 0,
            per_source: HashMap::new(),
        }
    }

    fn allow(&mut self, ip: IpAddr, now: Instant) -> bool {
        if now.duration_since(self.window) >= Duration::from_secs(1) {
            self.window = now;
            self.total = 0;
            self.per_source.clear();
        }
        // Checked first, so the map never holds more sources than that: a
        // flood from made-up addresses can't grow it.
        if self.total >= REPLIES {
            return false;
        }
        let n = self.per_source.entry(ip).or_default();
        if *n >= REPLIES_PER_SOURCE {
            return false;
        }
        *n += 1;
        self.total += 1;
        true
    }
}

fn schedule(at_ms: &[u64]) -> VecDeque<Instant> {
    let now = Instant::now();
    at_ms
        .iter()
        .map(|ms| now + Duration::from_millis(*ms))
        .collect()
}

/// A visible device's side: answer probes, pass on what other devices
/// announce, and say hello on appearing, when the network changes and when
/// woken through `hello`. Says nothing once `gate` is closed.
pub(crate) async fn respond(
    shared: Arc<Shared>,
    sock: UdpSocket,
    tcp_port: u16,
    hello: Arc<Notify>,
    gate: Arc<Gate>,
) {
    let sock = Arc::new(sock);
    let mut ifaces: Vec<Iface> = Vec::new();
    let mut poll = interval(POLL_INTERFACES);
    let mut hellos = schedule(&HELLO_AT);
    let mut limit = ReplyLimit::new();
    let mut answered: VecDeque<(Nonce, IpAddr)> = VecDeque::new();
    let mut buf = vec![0u8; MAX_PACKET + 1];
    loop {
        let next_hello = hellos.front().copied();
        tokio::select! {
            r = sock.recv_from(&mut buf) => match r {
                Ok((n, from)) => {
                    let Some(nonce) = on_packet(&shared, &buf[..n], from, &mut limit, &mut answered)
                    else {
                        continue;
                    };
                    let packet = announce(&shared, Kind::Reply, nonce, tcp_port).encode();
                    let sock = Arc::clone(&sock);
                    let local = local_for(&ifaces, from.ip());
                    let jitter = rand::random::<u64>() % (REPLY_JITTER_MS + 1);
                    let gate = Arc::clone(&gate);
                    tokio::spawn(async move {
                        sleep(Duration::from_millis(jitter)).await;
                        // From this device's address on the prober's
                        // network, so the reply comes from where its
                        // listener can be reached.
                        let out = local.and_then(|ip| std::net::UdpSocket::bind((ip, 0)).ok());
                        gate.send(|| {
                            if let Some(out) = out
                                && out.send_to(&packet, from).is_ok()
                            {
                                return;
                            }
                            let _ = SockRef::from(&*sock).send_to(&packet, &from.into());
                        });
                    });
                }
                // Windows reports ICMP "port unreachable" from earlier sends as errors here.
                Err(_) => sleep(Duration::from_millis(50)).await,
            },
            _ = poll.tick() => {
                let now = interfaces(shared.loopback);
                if now != ifaces {
                    for i in now.iter().filter(|i| !ifaces.contains(i) && !i.ip.is_loopback()) {
                        if let Err(e) = sock.join_multicast_v4(GROUP, i.ip) {
                            tracing::debug!("can't join the presence group on {}: {e}", i.ip);
                        }
                    }
                    if !ifaces.is_empty() {
                        hellos = schedule(&HELLO_AT);
                    }
                    ifaces = now;
                }
            }
            () = hello.notified() => hellos = schedule(&HELLO_AT),
            () = sleep_until(next_hello.unwrap_or_else(Instant::now)), if next_hello.is_some() => {
                hellos.pop_front();
                let packet = announce(&shared, Kind::Hello, [0; 16], tcp_port).encode();
                let targets = targets(&shared, &ifaces);
                gate.send(|| send_all(SockRef::from(&*sock), &packet, &targets));
            }
        }
    }
}

/// The nonce to answer, for a probe that gets an answer. Other devices'
/// hellos and byes go on to the scans running here.
fn on_packet(
    shared: &Shared,
    p: &[u8],
    from: SocketAddr,
    limit: &mut ReplyLimit,
    answered: &mut VecDeque<(Nonce, IpAddr)>,
) -> Option<Nonce> {
    if !shared.admits(from.ip()) {
        return None;
    }
    if let Some(probe) = Probe::parse(p) {
        // One answer per probe on each network it came over, however many
        // ways it arrived there: a prober on two networks sends each
        // probe out on both, and may be looking for this device on the
        // one whose copy arrives second.
        let key = (probe.nonce, from.ip());
        if probe.instance == shared.instance
            || answered.contains(&key)
            || !limit.allow(from.ip(), Instant::now())
        {
            return None;
        }
        if answered.len() == RECENT {
            answered.pop_front();
        }
        answered.push_back(key);
        return Some(probe.nonce);
    }
    if let Some(a) = Announce::parse(p)
        && a.kind != Kind::Reply
        && a.instance != shared.instance
    {
        let _ = shared.announces.send((a, from.ip()));
    }
    None
}

/// Tell whoever listens that this device is gone, twice in case one is
/// lost. Needs no runtime, so it works while shutting down.
pub(crate) fn say_bye(shared: &Shared, tcp_port: u16) {
    let Ok(sock) = std::net::UdpSocket::bind((Ipv4Addr::UNSPECIFIED, 0)) else {
        return;
    };
    let _ = sock.set_broadcast(true);
    let _ = sock.set_multicast_ttl_v4(1);
    let packet = announce(shared, Kind::Bye, [0; 16], tcp_port).encode();
    let targets = targets(shared, &interfaces(shared.loopback));
    for _ in 0..2 {
        send_all(SockRef::from(&sock), &packet, &targets);
    }
}

/// A device a scan heard from.
struct Seen {
    announce: Announce,
    /// Addresses it answered from, latest first.
    addrs: Vec<IpAddr>,
    last: Instant,
}

/// The probes a scan sent lately, and who said bye since.
#[derive(Default)]
struct Asked {
    /// Each probe's nonce and number, oldest first.
    sent: VecDeque<(Nonce, u64)>,
    /// Probes sent so far.
    count: u64,
    /// Devices that said bye, and how many probes had gone out by then.
    left: HashMap<Instance, u64>,
}

impl Asked {
    /// A new probe from this device.
    fn probe(&mut self, instance: Instance) -> Vec<u8> {
        let nonce: Nonce = rand::random();
        if self.sent.len() == RECENT {
            self.sent.pop_front();
        }
        self.sent.push_back((nonce, self.count));
        self.count += 1;
        Probe { nonce, instance }.encode()
    }

    /// Whether `reply` answers one of these probes, sent after its device
    /// last said bye. The answer to an earlier one left before the bye did,
    /// even when it is read after it.
    fn answered(&self, reply: &Announce) -> bool {
        self.sent
            .iter()
            .find(|(nonce, _)| *nonce == reply.nonce)
            .is_some_and(|(_, n)| self.left.get(&reply.instance).is_none_or(|bye| n >= bye))
    }

    /// Note that `instance` said bye. Kept only while a probe from before it
    /// could still be answered, and for a bounded number of devices.
    fn bye(&mut self, instance: Instance) {
        let oldest = self.sent.front().map_or(self.count, |(_, n)| *n);
        self.left.retain(|_, bye| *bye > oldest);
        if self.count > oldest && self.left.len() < MAX_SEEN {
            self.left.insert(instance, self.count);
        }
    }
}

fn probe_at(round: usize) -> Duration {
    match PROBE_AT.get(round) {
        Some(ms) => Duration::from_millis(*ms),
        None => {
            Duration::from_millis(PROBE_AT[PROBE_AT.len() - 1])
                + PROBE_EVERY * (round - PROBE_AT.len() + 1) as u32
        }
    }
}

/// Probe until aborted, keeping `tx` up to date with who answers. The list
/// is worked out a few times a second rather than on every packet.
pub(crate) async fn scan(
    shared: Arc<Shared>,
    tx: watch::Sender<Vec<Device>>,
    mut probes: mpsc::UnboundedReceiver<SocketAddr>,
) {
    let sock = match scanner_socket() {
        Ok(s) => s,
        Err(e) => {
            tracing::warn!("can't look for nearby devices: {e}");
            return;
        }
    };
    let mut announces = shared.announces.subscribe();
    let mut seen: HashMap<Instance, Seen> = HashMap::new();
    // As of the last list: the ones a stranger's announcements never push out.
    let mut remembered: HashSet<Instance> = HashSet::new();
    let mut asked = Asked::default();
    let started = Instant::now();
    let mut round = 0;
    let mut sweep = interval(SHOW_EVERY);
    let mut buf = vec![0u8; MAX_PACKET + 1];
    loop {
        tokio::select! {
            () = sleep_until(started + probe_at(round)) => {
                round += 1;
                let packet = asked.probe(shared.instance);
                let targets = targets(&shared, &interfaces(shared.loopback));
                send_all(SockRef::from(&sock), &packet, &targets);
            }
            Some(to) = probes.recv() => {
                let packet = asked.probe(shared.instance);
                let _ = sock.send_to(&packet, to).await;
            }
            r = sock.recv_from(&mut buf) => match r {
                Ok((n, from)) => {
                    if shared.admits(from.ip())
                        && let Some(a) = Announce::parse(&buf[..n])
                        && a.kind == Kind::Reply
                        && asked.answered(&a)
                    {
                        note(&mut seen, &remembered, a, from.ip());
                    }
                }
                Err(_) => sleep(Duration::from_millis(50)).await,
            },
            r = announces.recv() => match r {
                Ok((a, _)) if a.kind == Kind::Bye => {
                    seen.remove(&a.instance);
                    asked.bye(a.instance);
                }
                Ok((a, ip)) => note(&mut seen, &remembered, a, ip),
                Err(broadcast::error::RecvError::Lagged(_)) => {}
                Err(broadcast::error::RecvError::Closed) => return,
            },
            _ = sweep.tick() => {
                let now = Instant::now();
                seen.retain(|_, s| now.duration_since(s.last) < shared.limits.expire);
                let list = devices(&shared, &seen);
                remembered = list.iter().filter(|d| d.remembered).map(|d| d.instance).collect();
                tx.send_if_modified(|cur| {
                    let changed = *cur != list;
                    if changed {
                        *cur = list;
                    }
                    changed
                });
            }
        }
    }
}

/// Note an announcement. A full list makes room by dropping the device heard
/// from least recently that isn't remembered, or else ignores the newcomer.
fn note(
    seen: &mut HashMap<Instance, Seen>,
    remembered: &HashSet<Instance>,
    a: Announce,
    ip: IpAddr,
) {
    let now = Instant::now();
    if !seen.contains_key(&a.instance) && seen.len() >= MAX_SEEN {
        let stalest = seen
            .iter()
            .filter(|(i, _)| !remembered.contains(*i))
            .min_by_key(|(_, s)| s.last)
            .map(|(i, _)| *i);
        match stalest {
            Some(i) => {
                seen.remove(&i);
            }
            None => return,
        }
    }
    let s = seen.entry(a.instance).or_insert_with(|| Seen {
        announce: a.clone(),
        addrs: Vec::new(),
        last: now,
    });
    s.announce = a;
    s.last = now;
    s.addrs.retain(|x| *x != ip);
    s.addrs.insert(0, ip);
    s.addrs.truncate(ADDRS);
}

/// The list a scan shows: everyone heard from but this device, by name. A
/// device that only takes transfers from devices it remembered keeps its
/// name to itself, and is listed only by those who remembered it.
fn devices(shared: &Shared, seen: &HashMap<Instance, Seen>) -> Vec<Device> {
    let own = shared.identity.key_id();
    let known = shared.known();
    let mut list: Vec<Device> = seen
        .values()
        .filter(|s| s.announce.instance != shared.instance && s.announce.key_id != own)
        .filter_map(|s| {
            let a = &s.announce;
            let remembered = known.by_key_id(&a.key_id);
            if a.flags.known_only && remembered.is_none() {
                return None;
            }
            let declared = sanitize_name(&a.name);
            let name = match remembered {
                Some(d) => d.display_name().to_string(),
                None if declared.is_empty() => "Unnamed device".into(),
                None => declared,
            };
            Some(Device {
                id: to_hex(&a.instance),
                name,
                platform: a.platform,
                key_id: a.key_id,
                remembered: remembered.is_some(),
                busy: a.flags.busy,
                instance: a.instance,
                addrs: s
                    .addrs
                    .iter()
                    .map(|ip| SocketAddr::new(*ip, a.tcp_port))
                    .collect(),
                bluetooth: false,
                ble: None,
            })
        })
        .collect();
    let heard = super::bluetooth::devices(shared, &list);
    list.extend(heard);
    list.sort_by(|a, b| {
        a.name
            .to_lowercase()
            .cmp(&b.name.to_lowercase())
            .then_with(|| a.id.cmp(&b.id))
    });
    list
}

#[cfg(test)]
mod tests {
    use proptest::prelude::*;

    use super::*;

    #[tokio::test]
    async fn a_probe_is_answered_once_on_each_network_it_comes_over() {
        let dir = tempfile::tempdir().unwrap();
        let mut cfg =
            crate::nearby::NearbyConfig::new(dir.path(), "Den PC", crate::protocol::Platform::Cli);
        cfg.presence_port = 0;
        let (svc, _requests) = crate::nearby::NearbyService::start(
            cfg,
            Arc::new(crate::nearby::SimpleSlot::default()),
        )
        .unwrap();
        let shared = svc.shared();
        let probe = Probe {
            nonce: [7; 16],
            instance: [9; 16],
        }
        .encode();
        let (mut limit, mut answered) = (ReplyLimit::new(), VecDeque::new());
        let mut answer = |ip: [u8; 4]| {
            on_packet(shared, &probe, (ip, 5000).into(), &mut limit, &mut answered).is_some()
        };
        // Over the Wi-Fi first, by broadcast and then by multicast...
        assert!(answer([192, 168, 0, 14]));
        assert!(!answer([192, 168, 0, 14]));
        // ...and over the direct network, where the prober wants it.
        assert!(answer([192, 168, 49, 1]));
        assert!(!answer([192, 168, 49, 1]));
    }

    #[test]
    fn replies_go_out_from_the_address_on_the_peers_subnet() {
        let iface = |ip: [u8; 4], mask: [u8; 4]| Iface {
            ip: ip.into(),
            broadcast: Ipv4Addr::BROADCAST,
            netmask: mask.into(),
        };
        let ifaces = [
            iface([192, 168, 110, 1], [255, 255, 255, 0]),
            iface([192, 168, 0, 14], [255, 255, 255, 0]),
            iface([127, 0, 0, 1], [255, 0, 0, 0]),
        ];
        let local = |ip: [u8; 4]| local_for(&ifaces, Ipv4Addr::from(ip).into());
        assert_eq!(
            local([192, 168, 0, 208]),
            Some(Ipv4Addr::new(192, 168, 0, 14))
        );
        assert_eq!(
            local([192, 168, 110, 9]),
            Some(Ipv4Addr::new(192, 168, 110, 1))
        );
        assert_eq!(local([10, 0, 0, 5]), None);
        assert_eq!(local([127, 0, 0, 1]), None);
        assert_eq!(local_for(&ifaces, "fe80::1".parse().unwrap()), None);
    }

    fn announce() -> Announce {
        Announce {
            kind: Kind::Reply,
            nonce: [1; 16],
            instance: [2; 16],
            tcp_port: 40_123,
            platform: Platform::Windows,
            flags: Flags {
                busy: true,
                known_only: false,
                direct: true,
            },
            key_id: [3; 8],
            name: "TringyTrongy's PC".into(),
        }
    }

    #[test]
    fn packets_have_the_documented_layout() {
        let probe = Probe {
            nonce: [9; 16],
            instance: [8; 16],
        };
        let bytes = probe.encode();
        assert_eq!(bytes.len(), 42);
        assert_eq!(&bytes[..10], b"RUSPNB1?\x01\x00");
        assert_eq!(Probe::parse(&bytes), Some(probe));

        let a = announce();
        let bytes = a.encode();
        assert_eq!(bytes.len(), 55 + 17);
        assert_eq!(&bytes[..10], b"RUSPNB1!\x01\x01");
        assert_eq!(&bytes[42..46], &[0x9c, 0xbb, 2, 0b101]);
        assert_eq!(bytes[54], 17);
        assert_eq!(Announce::parse(&bytes), Some(a));
    }

    #[test]
    fn anything_off_is_dropped() {
        let good = announce().encode();
        for bad in [
            &good[..good.len() - 1],
            &good[..54],
            &[good.as_slice(), b"x"].concat(),
        ] {
            assert_eq!(Announce::parse(bad), None);
        }
        let mut wrong = good.clone();
        wrong[8] = 2;
        assert_eq!(Announce::parse(&wrong), None);
        let mut wrong = good.clone();
        wrong[9] = 4;
        assert_eq!(Announce::parse(&wrong), None);
        let mut wrong = good.clone();
        wrong[55] = 0xff;
        assert_eq!(Announce::parse(&wrong), None);
        // A probe is not an announcement, nor the other way round.
        assert_eq!(Probe::parse(&good[..42]), None);
        assert_eq!(
            Announce::parse(
                &Probe {
                    nonce: [0; 16],
                    instance: [0; 16]
                }
                .encode()
            ),
            None
        );
        // A name over 48 bytes is cut, not sent whole.
        let long = Announce {
            name: "é".repeat(30),
            ..announce()
        };
        let back = Announce::parse(&long.encode()).unwrap();
        assert_eq!(back.name, "é".repeat(24));
    }

    #[test]
    fn probes_come_quickly_then_settle() {
        let at: Vec<u128> = (0..7).map(|r| probe_at(r).as_millis()).collect();
        assert_eq!(at, [0, 300, 1000, 2000, 5000, 8000, 11000]);
    }

    #[test]
    fn replies_are_capped_per_source_and_overall() {
        let mut limit = ReplyLimit::new();
        let now = Instant::now();
        let a: IpAddr = "192.168.1.2".parse().unwrap();
        let allowed = (0..10).filter(|_| limit.allow(a, now)).count();
        assert_eq!(allowed, REPLIES_PER_SOURCE as usize);
        let others = (0..40u8)
            .filter(|i| limit.allow(IpAddr::from([10, 0, 0, *i]), now))
            .count();
        assert_eq!(others, (REPLIES - REPLIES_PER_SOURCE) as usize);
        // A second later, counting starts again.
        assert!(limit.allow(a, now + Duration::from_secs(1)));
    }

    #[test]
    fn a_flood_from_made_up_addresses_tracks_no_more_sources_than_replies() {
        let mut limit = ReplyLimit::new();
        let now = Instant::now();
        for i in 0..100_000u32 {
            limit.allow(IpAddr::from((0x0a00_0000 | i).to_be_bytes()), now);
        }
        assert!(limit.per_source.len() <= REPLIES as usize);
    }

    #[test]
    fn a_flood_of_announcements_keeps_the_list_bounded() {
        let mut seen = HashMap::new();
        let ip: IpAddr = "192.168.1.2".parse().unwrap();
        let with = |i: u32| Announce {
            instance: u128::from(i).to_be_bytes(),
            ..announce()
        };
        note(&mut seen, &HashSet::new(), with(0), ip);
        let remembered: HashSet<Instance> = [with(0).instance].into();
        for i in 1..1000 {
            note(&mut seen, &remembered, with(i), ip);
        }
        assert_eq!(seen.len(), MAX_SEEN);
        // The remembered one stays; the newest strangers are there.
        assert!(seen.contains_key(&with(0).instance));
        assert!(seen.contains_key(&with(999).instance));
        // Heard from again, a device already listed is only updated.
        note(&mut seen, &remembered, with(999), ip);
        assert_eq!(seen.len(), MAX_SEEN);

        // Full of remembered devices, newcomers are ignored.
        let all: HashSet<Instance> = seen.keys().copied().collect();
        note(&mut seen, &all, with(5000), ip);
        assert!(!seen.contains_key(&with(5000).instance));
    }

    #[test]
    fn an_answer_sent_before_a_bye_doesnt_bring_the_device_back() {
        let mut asked = Asked::default();
        let reply = |probe: Vec<u8>| Announce {
            nonce: Probe::parse(&probe).unwrap().nonce,
            ..announce()
        };
        let first = reply(asked.probe([5; 16]));
        assert!(asked.answered(&first));
        // Read after the bye, though sent before it: it doesn't count.
        asked.bye(first.instance);
        assert!(!asked.answered(&first));
        // Another device's answer to the same probe still counts.
        let other = Announce {
            instance: [6; 16],
            ..first.clone()
        };
        assert!(asked.answered(&other));
        // Visible again, the device answers the next probe.
        let second = reply(asked.probe([5; 16]));
        assert!(asked.answered(&second));
        // An answer to no probe of ours never counts.
        assert!(!asked.answered(&announce()));
    }

    #[test]
    fn byes_are_kept_only_while_they_matter() {
        let mut asked = Asked::default();
        // Before any probe, there is nothing a bye could rule out.
        asked.bye([1; 16]);
        assert!(asked.left.is_empty());
        asked.probe([5; 16]);
        for i in 0..1000u32 {
            asked.bye(u128::from(i).to_be_bytes());
        }
        assert_eq!(asked.left.len(), MAX_SEEN);
        // Once every probe from before them is forgotten, so are they.
        for _ in 0..RECENT {
            asked.probe([5; 16]);
        }
        asked.bye([2; 16]);
        assert_eq!(asked.left.len(), 1);
    }

    #[test]
    fn unknown_values_from_newer_devices_are_read_leniently() {
        let mut bytes = announce().encode();
        bytes[44] = 77;
        bytes[45] = 0xf8;
        let a = Announce::parse(&bytes).unwrap();
        assert_eq!(a.platform, Platform::Unknown);
        assert_eq!(a.flags, Flags::default());
    }

    fn any_announce() -> impl Strategy<Value = Announce> {
        (
            0..3u8,
            any::<[u8; 16]>(),
            any::<[u8; 16]>(),
            any::<u16>(),
            0..6u8,
            0..8u8,
            any::<[u8; 8]>(),
            "\\PC{0,12}",
        )
            .prop_map(
                |(kind, nonce, instance, tcp_port, platform, flags, key_id, name)| Announce {
                    kind: [Kind::Reply, Kind::Hello, Kind::Bye][kind as usize],
                    nonce,
                    instance,
                    tcp_port,
                    platform: platform_of(platform),
                    flags: Flags::from_byte(flags),
                    key_id,
                    name,
                },
            )
    }

    proptest! {
        #[test]
        fn parsers_never_panic(bytes in proptest::collection::vec(any::<u8>(), 0..600)) {
            let _ = Probe::parse(&bytes);
            let _ = Announce::parse(&bytes);
        }

        #[test]
        fn parsers_never_panic_near_valid_packets(
            mut bytes in any_announce().prop_map(|a| a.encode()),
            at in any::<prop::sample::Index>(),
            value in any::<u8>(),
        ) {
            let i = at.index(bytes.len());
            bytes[i] = value;
            let _ = Announce::parse(&bytes);
            let _ = Probe::parse(&bytes[..bytes.len().min(42)]);
        }

        #[test]
        fn announcements_round_trip(a in any_announce()) {
            let bytes = a.encode();
            prop_assert!(bytes.len() <= MAX_PACKET);
            let back = Announce::parse(&bytes).unwrap();
            if a.name.len() <= NAME_BYTES {
                prop_assert_eq!(back, a);
            } else {
                prop_assert!(a.name.starts_with(&back.name));
            }
        }

        #[test]
        fn probes_round_trip(nonce in any::<[u8; 16]>(), instance in any::<[u8; 16]>()) {
            let p = Probe { nonce, instance };
            prop_assert_eq!(Probe::parse(&p.encode()), Some(p));
        }
    }
}
