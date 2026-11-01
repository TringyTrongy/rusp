//! The relay: a dumb rendezvous point that pairs a sender and a receiver by
//! room id and then copies bytes between them. Everything it forwards is
//! already end-to-end encrypted, so a relay can be run by anyone.
//!
//! Handshake (all integers big-endian):
//! ```text
//! client → relay   "RUSP" version:u8
//! relay  → client  status:u8 (0 = ok) challenge:[u8; 32]
//! client → relay   role:u8 room:[u8; 32] auth:[u8; 32]
//! relay  → client  WAITING (repeated as keepalive) … then PAIRED, or an error status
//! ```
//! `auth` is HMAC-SHA256(relay password, challenge ‖ room ‖ role). It is only
//! checked when the relay was started with a password.
//!
//! The first status after the request already says how things stand: the
//! room was free (`WAITING`), the peer was in it (`PAIRED`) or someone else
//! holds it (`ROOM_BUSY`). A sender uses that to check a code before showing
//! it ([`reserve`]). The relay also answers `ROOM_BUSY` to an address that has
//! too many connections waiting or joins too often.

use std::collections::{HashMap, VecDeque};
use std::net::{IpAddr, SocketAddr};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use hmac::{Hmac, Mac};
use sha2::Sha256;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::oneshot;
use tokio::task::JoinSet;
use tokio::time::{Instant, interval_at, sleep, timeout};

use crate::code::RoomId;
use crate::crypto::Role;
use crate::error::{Error, Result};

const MAGIC: &[u8; 4] = b"RUSP";
pub const RELAY_VERSION: u8 = 1;

const ST_OK: u8 = 0x00;
const ST_WAITING: u8 = 0x00;
const ST_PAIRED: u8 = 0x01;
const ST_BAD_VERSION: u8 = 0x10;
const ST_AUTH_FAILED: u8 = 0x11;
const ST_ROOM_BUSY: u8 = 0x12;
const ST_TIMEOUT: u8 = 0x13;
const ST_BAD_REQUEST: u8 = 0x14;

const ROLE_SENDER: u8 = 1;
const ROLE_RECEIVER: u8 = 2;

const CONNECT_TIMEOUT: Duration = Duration::from_secs(10);
const HANDSHAKE_TIMEOUT: Duration = Duration::from_secs(15);
const KEEPALIVE: Duration = Duration::from_secs(20);
const MINUTE: Duration = Duration::from_secs(60);
/// Addresses tracked before idle ones are forgotten.
const TRACKED_ADDRESSES: usize = 1024;
const PIPE_BUFFER: usize = 256 << 10;

fn role_byte(role: Role) -> u8 {
    match role {
        Role::Sender => ROLE_SENDER,
        Role::Receiver => ROLE_RECEIVER,
    }
}

fn auth_mac(password: &str, challenge: &[u8; 32], room: &RoomId, role: u8) -> Hmac<Sha256> {
    let mut mac = Hmac::<Sha256>::new_from_slice(password.as_bytes()).expect("any key length");
    mac.update(b"rusp relay auth");
    mac.update(challenge);
    mac.update(room);
    mac.update(&[role]);
    mac
}

// ---------------------------------------------------------------------------
// Client
// ---------------------------------------------------------------------------

/// What a relay said about a room when we asked for a place in it.
pub enum Reservation {
    /// The room is ours until the peer arrives: see [`Waiting::paired`].
    Waiting(Waiting),
    /// Someone was already waiting in the room, and is now paired with us.
    Paired(TcpStream),
    /// Someone with the same role holds the room, or this address has too
    /// many connections at the relay.
    Busy,
}

/// A place held in a room on a relay.
pub struct Waiting {
    s: TcpStream,
}

/// Connect to a relay and ask for a place in `room`, without waiting for the
/// peer: the relay's first answer says whether the room is free, taken, or
/// already has the peer in it.
pub async fn reserve(
    addr: &str,
    password: Option<&str>,
    room: RoomId,
    role: Role,
) -> Result<Reservation> {
    let unreachable = |source| Error::RelayUnreachable {
        addr: addr.into(),
        source,
    };
    let mut s = match timeout(CONNECT_TIMEOUT, TcpStream::connect(addr)).await {
        Ok(Ok(s)) => s,
        Ok(Err(e)) => return Err(unreachable(e)),
        Err(_) => return Err(unreachable(std::io::ErrorKind::TimedOut.into())),
    };
    s.set_nodelay(true)?;

    let handshake = async {
        let mut hello = [0u8; 5];
        hello[..4].copy_from_slice(MAGIC);
        hello[4] = RELAY_VERSION;
        s.write_all(&hello).await?;
        match s.read_u8().await? {
            ST_OK => {}
            ST_BAD_VERSION => return Err(Error::Relay("incompatible relay version".into())),
            other => return Err(Error::Relay(format!("unexpected status {other:#x}"))),
        }
        let mut challenge = [0u8; 32];
        s.read_exact(&mut challenge).await?;
        let role = role_byte(role);
        let auth = auth_mac(password.unwrap_or_default(), &challenge, &room, role)
            .finalize()
            .into_bytes();
        let mut req = Vec::with_capacity(65);
        req.push(role);
        req.extend_from_slice(&room);
        req.extend_from_slice(&auth);
        s.write_all(&req).await?;
        s.read_u8().await.map_err(Error::from)
    };
    let status = match timeout(HANDSHAKE_TIMEOUT, handshake).await {
        Ok(r) => r?,
        Err(_) => return Err(Error::Relay("handshake timed out".into())),
    };
    match status {
        ST_WAITING => Ok(Reservation::Waiting(Waiting { s })),
        ST_PAIRED => Ok(Reservation::Paired(s)),
        ST_ROOM_BUSY => Ok(Reservation::Busy),
        other => Err(status_error(other)),
    }
}

fn status_error(status: u8) -> Error {
    match status {
        ST_AUTH_FAILED => Error::Relay("wrong relay password".into()),
        ST_ROOM_BUSY => Error::CodeInUse,
        ST_TIMEOUT => Error::NoPeer,
        ST_BAD_REQUEST => Error::Relay("bad request".into()),
        other => Error::Relay(format!("unexpected status {other:#x}")),
    }
}

impl Waiting {
    /// Wait until the peer arrives. `wait` bounds how long (`None` = until
    /// the relay gives up).
    pub async fn paired(mut self, wait: Option<Duration>) -> Result<TcpStream> {
        let pairing = async {
            loop {
                match self.s.read_u8().await? {
                    ST_WAITING => {}
                    ST_PAIRED => return Ok(()),
                    other => return Err(status_error(other)),
                }
            }
        };
        match wait {
            Some(d) => timeout(d, pairing).await.map_err(|_| Error::NoPeer)??,
            None => pairing.await?,
        }
        Ok(self.s)
    }
}

/// Connect to a relay and wait until the peer for `room` arrives.
/// `wait` bounds how long to wait for the peer (`None` = until the relay gives up).
pub async fn join(
    addr: &str,
    password: Option<&str>,
    room: RoomId,
    role: Role,
    wait: Option<Duration>,
) -> Result<TcpStream> {
    match reserve(addr, password, room, role).await? {
        Reservation::Waiting(w) => w.paired(wait).await,
        Reservation::Paired(s) => Ok(s),
        Reservation::Busy => Err(Error::CodeInUse),
    }
}

// ---------------------------------------------------------------------------
// Server
// ---------------------------------------------------------------------------

#[derive(Clone)]
pub struct RelayConfig {
    /// Clients must prove knowledge of this password. `None` = open relay.
    pub password: Option<String>,
    /// How long the first side of a room may wait for the second.
    pub max_wait: Duration,
    /// Connections one address may have waiting for a peer at once (0 = no limit).
    pub max_waiting_per_ip: usize,
    /// Rooms one address may join per minute (0 = no limit).
    pub joins_per_minute: usize,
}

impl std::fmt::Debug for RelayConfig {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("RelayConfig")
            .field("password", &crate::util::Redacted(&self.password))
            .field("max_wait", &self.max_wait)
            .field("max_waiting_per_ip", &self.max_waiting_per_ip)
            .field("joins_per_minute", &self.joins_per_minute)
            .finish()
    }
}

impl Default for RelayConfig {
    fn default() -> Self {
        Self {
            password: None,
            max_wait: Duration::from_secs(60 * 60),
            max_waiting_per_ip: 8,
            joins_per_minute: 30,
        }
    }
}

struct Waiter {
    role: u8,
    token: u64,
    tx: oneshot::Sender<TcpStream>,
}

/// What one address is doing at the relay.
#[derive(Default)]
struct Client {
    waiting: usize,
    joins: VecDeque<Instant>,
}

impl Client {
    fn idle(&self, now: Instant) -> bool {
        self.waiting == 0
            && self
                .joins
                .back()
                .is_none_or(|t| now.duration_since(*t) >= MINUTE)
    }
}

struct State {
    cfg: RelayConfig,
    rooms: Mutex<HashMap<RoomId, Waiter>>,
    next_token: AtomicU64,
    clients: Mutex<HashMap<IpAddr, Client>>,
}

impl State {
    fn forget(&self, room: &RoomId, token: u64) {
        let mut rooms = self.rooms.lock().unwrap();
        if rooms.get(room).is_some_and(|w| w.token == token) {
            rooms.remove(room);
        }
    }

    /// Count a join from `ip`; false when it has joined too often lately.
    fn allow_join(&self, ip: IpAddr) -> bool {
        let limit = self.cfg.joins_per_minute;
        if limit == 0 {
            return true;
        }
        let now = Instant::now();
        let mut clients = self.clients.lock().unwrap();
        if clients.len() >= TRACKED_ADDRESSES && !clients.contains_key(&ip) {
            clients.retain(|_, c| !c.idle(now));
        }
        let joins = &mut clients.entry(ip).or_default().joins;
        while joins
            .front()
            .is_some_and(|t| now.duration_since(*t) >= MINUTE)
        {
            joins.pop_front();
        }
        if joins.len() >= limit {
            return false;
        }
        joins.push_back(now);
        true
    }

    /// A waiting slot for `ip`, or `None` when it already has too many.
    fn start_waiting(self: &Arc<Self>, ip: IpAddr) -> Option<WaitSlot> {
        let limit = self.cfg.max_waiting_per_ip;
        if limit == 0 {
            return Some(WaitSlot(None));
        }
        let mut clients = self.clients.lock().unwrap();
        let client = clients.entry(ip).or_default();
        if client.waiting >= limit {
            return None;
        }
        client.waiting += 1;
        Some(WaitSlot(Some((self.clone(), ip))))
    }
}

/// One of an address's waiting connections; gives the slot back when dropped.
struct WaitSlot(Option<(Arc<State>, IpAddr)>);

impl Drop for WaitSlot {
    fn drop(&mut self) {
        let Some((state, ip)) = self.0.take() else {
            return;
        };
        let mut clients = state.clients.lock().unwrap();
        if let Some(c) = clients.get_mut(&ip) {
            c.waiting -= 1;
            if c.idle(Instant::now()) {
                clients.remove(&ip);
            }
        }
    }
}

pub struct Relay {
    listeners: Vec<TcpListener>,
    state: Arc<State>,
}

impl Relay {
    pub async fn bind(addrs: &[String], cfg: RelayConfig) -> std::io::Result<Relay> {
        let mut listeners = Vec::new();
        for a in addrs {
            listeners.push(TcpListener::bind(a.as_str()).await?);
        }
        Ok(Relay {
            listeners,
            state: Arc::new(State {
                cfg,
                rooms: Mutex::default(),
                next_token: AtomicU64::new(1),
                clients: Mutex::default(),
            }),
        })
    }

    pub fn local_addrs(&self) -> Vec<SocketAddr> {
        self.listeners
            .iter()
            .filter_map(|l| l.local_addr().ok())
            .collect()
    }

    /// Serve forever.
    pub async fn run(self) -> std::io::Result<()> {
        let mut set = JoinSet::new();
        for listener in self.listeners {
            let state = self.state.clone();
            set.spawn(async move {
                loop {
                    let (stream, peer) = match listener.accept().await {
                        Ok(x) => x,
                        Err(e) => {
                            tracing::warn!("accept failed: {e}");
                            sleep(Duration::from_millis(100)).await;
                            continue;
                        }
                    };
                    let state = state.clone();
                    tokio::spawn(async move {
                        if let Err(e) = handle(state, stream, peer).await {
                            tracing::debug!(%peer, "connection ended: {e}");
                        }
                    });
                }
            });
        }
        // Accept loops only end if they panic.
        if let Some(Err(e)) = set.join_next().await {
            return Err(std::io::Error::other(e));
        }
        Ok(())
    }
}

async fn handshake(state: &State, s: &mut TcpStream) -> std::io::Result<Option<(u8, RoomId)>> {
    let mut hello = [0u8; 5];
    s.read_exact(&mut hello).await?;
    if &hello[..4] != MAGIC {
        return Ok(None);
    }
    if hello[4] != RELAY_VERSION {
        s.write_all(&[ST_BAD_VERSION]).await?;
        return Ok(None);
    }
    let challenge: [u8; 32] = rand::random();
    let mut out = [0u8; 33];
    out[0] = ST_OK;
    out[1..].copy_from_slice(&challenge);
    s.write_all(&out).await?;

    let mut req = [0u8; 65];
    s.read_exact(&mut req).await?;
    let role = req[0];
    let room: RoomId = req[1..33].try_into().unwrap();
    if role != ROLE_SENDER && role != ROLE_RECEIVER {
        s.write_all(&[ST_BAD_REQUEST]).await?;
        return Ok(None);
    }
    if let Some(pw) = &state.cfg.password
        && auth_mac(pw, &challenge, &room, role)
            .verify_slice(&req[33..])
            .is_err()
    {
        s.write_all(&[ST_AUTH_FAILED]).await?;
        return Ok(None);
    }
    Ok(Some((role, room)))
}

async fn handle(state: Arc<State>, mut s: TcpStream, peer: SocketAddr) -> std::io::Result<()> {
    s.set_nodelay(true).ok();
    let (role, room) = match timeout(HANDSHAKE_TIMEOUT, handshake(&state, &mut s)).await {
        Ok(Ok(Some(x))) => x,
        Ok(Ok(None)) | Err(_) => return Ok(()),
        Ok(Err(e)) => return Err(e),
    };
    let room_tag = format!("{:02x}{:02x}{:02x}", room[0], room[1], room[2]);
    // The busy answer, which every client understands, keeps one address
    // from holding or sweeping through many rooms.
    let ip = peer.ip().to_canonical();
    if !state.allow_join(ip) {
        tracing::info!(%peer, room = %room_tag, "too many joins from this address");
        s.write_all(&[ST_ROOM_BUSY]).await?;
        return Ok(());
    }

    enum Next {
        Pair(oneshot::Sender<TcpStream>),
        Wait(oneshot::Receiver<TcpStream>, u64, WaitSlot),
        Busy,
        TooMany,
    }
    loop {
        let next = {
            let mut rooms = state.rooms.lock().unwrap();
            match rooms.remove(&room) {
                Some(w) if !w.tx.is_closed() && w.role != role => Next::Pair(w.tx),
                Some(w) if !w.tx.is_closed() => {
                    rooms.insert(room, w);
                    Next::Busy
                }
                _ => match state.start_waiting(ip) {
                    Some(slot) => {
                        let (tx, rx) = oneshot::channel();
                        let token = state.next_token.fetch_add(1, Ordering::Relaxed);
                        rooms.insert(room, Waiter { role, token, tx });
                        Next::Wait(rx, token, slot)
                    }
                    None => Next::TooMany,
                },
            }
        };
        match next {
            Next::Busy => {
                tracing::info!(%peer, room = %room_tag, "room busy");
                s.write_all(&[ST_ROOM_BUSY]).await?;
                return Ok(());
            }
            Next::TooMany => {
                tracing::info!(%peer, room = %room_tag, "too many waiting from this address");
                s.write_all(&[ST_ROOM_BUSY]).await?;
                return Ok(());
            }
            Next::Pair(tx) => match tx.send(s) {
                Ok(()) => return Ok(()),
                // The waiting side vanished between the check and the hand-off; take its place.
                Err(back) => s = back,
            },
            Next::Wait(rx, token, slot) => {
                tracing::info!(%peer, room = %room_tag, "waiting for peer");
                return wait_for_peer(&state, s, rx, room, token, slot, &room_tag).await;
            }
        }
    }
}

async fn wait_for_peer(
    state: &State,
    mut s: TcpStream,
    mut rx: oneshot::Receiver<TcpStream>,
    room: RoomId,
    token: u64,
    slot: WaitSlot,
    room_tag: &str,
) -> std::io::Result<()> {
    if let Err(e) = s.write_all(&[ST_WAITING]).await {
        state.forget(&room, token);
        return Err(e);
    }
    let mut keepalive = interval_at(Instant::now() + KEEPALIVE, KEEPALIVE);
    let deadline = sleep(state.cfg.max_wait);
    tokio::pin!(deadline);
    let mut probe = [0u8; 1];

    let mut other = loop {
        tokio::select! {
            r = &mut rx => match r {
                Ok(other) => break other,
                Err(_) => { state.forget(&room, token); return Ok(()); }
            },
            _ = keepalive.tick() => {
                if s.write_all(&[ST_WAITING]).await.is_err() {
                    state.forget(&room, token);
                    return Ok(());
                }
            }
            // The client must stay silent until paired: any read result means it left or misbehaved.
            _ = s.read(&mut probe) => {
                state.forget(&room, token);
                return Ok(());
            }
            _ = &mut deadline => {
                state.forget(&room, token);
                let _ = s.write_all(&[ST_TIMEOUT]).await;
                return Ok(());
            }
        }
    };

    drop(slot);
    tracing::info!(room = %room_tag, "paired");
    s.write_all(&[ST_PAIRED]).await?;
    other.write_all(&[ST_PAIRED]).await?;
    let (up, down) =
        tokio::io::copy_bidirectional_with_sizes(&mut s, &mut other, PIPE_BUFFER, PIPE_BUFFER)
            .await?;
    tracing::info!(room = %room_tag, up, down, "session closed");
    Ok(())
}
