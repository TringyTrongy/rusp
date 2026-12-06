//! Nearby devices: devices on the same network with Rusp open, which can be
//! sent to without a code.
//!
//! A visible device answers presence probes on UDP 9010 ([`presence`]) and
//! takes connections on a TCP listener: a short hello, then Noise XX between
//! the two devices' long-term keys and a check number both screens show. The
//! device that taps another dials it and is the sender of the transfer.
//!
//! Presence packets are never trusted. A device is dialed at the address its
//! reply came from, proves its key in the handshake, and only becomes
//! remembered when the user says so next to a check number.

mod client;
mod listener;
pub mod presence;

use std::fmt;
use std::io;
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex, MutexGuard};
use std::time::Duration;

use serde::{Deserialize, Serialize};
use tokio::runtime::Handle;
use tokio::sync::{Notify, broadcast, mpsc, watch};
use tokio::task::AbortHandle;

use crate::crypto::noise::Check;
use crate::error::Result;
use crate::events::{EventSink, PeerView, Trust};
use crate::identity::{Identity, KeyId, KnownDevice, KnownDevices, PublicKey, sanitize_name};
use crate::protocol::Platform;
use crate::transfer::SendRequest;
use crate::transport::Options;

pub use listener::{Request, Requests};
use presence::{Announce, Instance};

/// The UDP port of presence packets.
pub const PRESENCE_PORT: u16 = 9010;

/// Who can send to this device without a code.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum NearbyMode {
    /// Any device nearby, asking every time.
    #[default]
    Everyone,
    /// Only devices the user remembered.
    Known,
    /// Nobody: the device isn't visible at all.
    Off,
}

impl fmt::Display for NearbyMode {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            NearbyMode::Everyone => "everyone",
            NearbyMode::Known => "known",
            NearbyMode::Off => "off",
        })
    }
}

/// Time limits, shorter in tests.
#[derive(Debug, Clone)]
pub struct Limits {
    /// For Noise and the check number, from the moment a connection arrives.
    pub handshake: Duration,
    /// For the offer, from the moment a connection arrives, plus what the
    /// bytes that arrived earn at [`offer_rate`](Self::offer_rate).
    pub offer: Duration,
    /// The slowest an offer may keep arriving, in bytes a second. Each byte
    /// earns time at this rate, up to the largest offer the device may
    /// send, so a large offer on a slow link isn't cut off but one that
    /// stalls or trickles is.
    pub offer_rate: u64,
    /// How long a request waits for the user before it is declined.
    pub prompt: Duration,
    /// How long a sender waits for an answer before it gives up.
    pub give_up: Duration,
    /// A device not heard from for this long leaves the list.
    pub expire: Duration,
    /// How long a device or address that was declined is ignored.
    pub cooldown: Duration,
    /// How long one declined three times in ten minutes is ignored.
    pub mute: Duration,
}

impl Default for Limits {
    fn default() -> Self {
        Limits {
            handshake: Duration::from_secs(10),
            offer: Duration::from_secs(15),
            // At most 16 s more for a device not remembered (4 MiB), and
            // 256 s for the largest offer (64 MiB).
            offer_rate: 256 << 10,
            prompt: Duration::from_secs(60),
            give_up: Duration::from_secs(75),
            expire: Duration::from_secs(10),
            cooldown: Duration::from_secs(30),
            mute: Duration::from_secs(600),
        }
    }
}

/// How a [`NearbyService`] starts.
#[derive(Debug, Clone)]
pub struct NearbyConfig {
    /// Where `identity.key` and `known_devices.json` are kept.
    pub dir: PathBuf,
    /// This device's name; empty for [`default_name`](crate::identity::default_name).
    pub name: String,
    pub platform: Platform,
    pub mode: NearbyMode,
    pub presence_port: u16,
    /// Count loopback as part of the local network, for tests on one machine.
    pub loopback: bool,
    pub limits: Limits,
}

impl NearbyConfig {
    pub fn new(dir: impl Into<PathBuf>, name: &str, platform: Platform) -> NearbyConfig {
        NearbyConfig {
            dir: dir.into(),
            name: name.to_string(),
            platform,
            mode: NearbyMode::Everyone,
            presence_port: PRESENCE_PORT,
            loopback: false,
            limits: Limits::default(),
        }
    }
}

/// The one transfer a device takes part in at a time, shared with whatever
/// else the frontend does. Taking it is atomic, so two devices asking at
/// once get one question and one busy answer.
pub trait Slot: Send + Sync + 'static {
    /// Take the slot if it is free.
    fn try_take(&self) -> bool;
    /// Give it back.
    fn free(&self);
    /// Whether it is taken, as presence replies tell scanners.
    fn busy(&self) -> bool;
}

/// A [`Slot`] for a frontend that does nothing else while it is visible.
#[derive(Default)]
pub struct SimpleSlot(AtomicBool);

impl Slot for SimpleSlot {
    fn try_take(&self) -> bool {
        self.0
            .compare_exchange(false, true, Ordering::AcqRel, Ordering::Acquire)
            .is_ok()
    }

    fn free(&self) {
        self.0.store(false, Ordering::Release);
    }

    fn busy(&self) -> bool {
        self.0.load(Ordering::Acquire)
    }
}

/// A taken slot, given back when dropped.
pub(crate) struct SlotGuard(Arc<dyn Slot>);

impl SlotGuard {
    fn take(slot: &Arc<dyn Slot>) -> Option<SlotGuard> {
        slot.try_take().then(|| SlotGuard(Arc::clone(slot)))
    }
}

impl Drop for SlotGuard {
    fn drop(&mut self) {
        self.0.free();
    }
}

/// A device seen nearby.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Device {
    /// Stays the same while the device stays visible.
    pub id: String,
    pub name: String,
    pub platform: Platform,
    pub key_id: KeyId,
    /// The key id is one the user remembered. The handshake proves it.
    pub remembered: bool,
    /// In another transfer.
    pub busy: bool,
    pub(crate) instance: Instance,
    /// Its listener at each address it answered from, latest first.
    pub(crate) addrs: Vec<SocketAddr>,
}

/// A device a transfer just went to, which the user may now remember.
#[derive(Debug, Clone)]
pub struct Met {
    pub peer: PeerView,
    key: PublicKey,
    /// What it calls itself, which is what a remembered entry keeps.
    declared: String,
    addr: IpAddr,
}

/// What a visible device is called and who may send to it.
struct State {
    name: String,
    mode: NearbyMode,
    /// The frontend wants the device visible; it is unless the mode is off.
    wanted: bool,
}

/// What runs while the device is visible.
struct Visible {
    responder: AbortHandle,
    listener: AbortHandle,
    tcp_port: u16,
    /// Wakes the responder to announce a changed name or mode.
    hello: Arc<Notify>,
    /// Closed before the bye, so the responder says nothing after it.
    gate: Arc<presence::Gate>,
}

pub(crate) struct Shared {
    rt: Handle,
    identity: Identity,
    known: Mutex<KnownDevices>,
    state: Mutex<State>,
    instance: Instance,
    platform: Platform,
    presence_port: u16,
    loopback: bool,
    limits: Limits,
    slot: Arc<dyn Slot>,
    admission: Arc<Mutex<listener::Admission>>,
    cooldowns: Mutex<listener::Cooldowns>,
    /// Hellos and byes the responder hears, for scans running alongside.
    announces: broadcast::Sender<(Announce, IpAddr)>,
    requests: mpsc::Sender<Request>,
    visible: Mutex<Option<Visible>>,
}

impl Shared {
    /// Whether a packet or connection from `ip` is let in at all.
    fn admits(&self, ip: IpAddr) -> bool {
        is_local(ip) || (self.loopback && ip.is_loopback())
    }

    fn name(&self) -> String {
        self.state.lock().unwrap().name.clone()
    }

    fn mode(&self) -> NearbyMode {
        self.state.lock().unwrap().mode
    }

    /// The known devices as the file has them now: the CLI or the terminal
    /// UI may have changed them while this service ran.
    fn known(&self) -> MutexGuard<'_, KnownDevices> {
        let mut known = self.known.lock().unwrap();
        if let Err(e) = known.refresh() {
            tracing::warn!("could not read the known devices: {e}");
        }
        known
    }

    /// Change the list of known devices, and save it if that changed it.
    /// The change applies to the file as it is now, so one another process
    /// made in the meantime stays.
    fn update_known<T>(&self, f: impl FnOnce(&mut KnownDevices) -> T) -> io::Result<T> {
        let mut known = self.known.lock().unwrap();
        known.refresh()?;
        let before = known.list().to_vec();
        let out = f(&mut known);
        if known.list() != before.as_slice() {
            known.save()?;
        }
        Ok(out)
    }

    /// How far to trust `key`, which calls itself `name`.
    fn trust(&self, key: &PublicKey, name: &str) -> Trust {
        let known = self.known();
        if known.is_remembered(key) {
            Trust::Remembered
        } else if known.name_clash(key, name).is_some() {
            Trust::Mismatch
        } else {
            Trust::New
        }
    }

    /// Who `key` is, trusted as far as `trust`, as the screens show it. The
    /// check number stays until each device remembers the other.
    fn peer_view(
        &self,
        key: &PublicKey,
        declared: &str,
        platform: Platform,
        trust: Trust,
        check: Check,
    ) -> PeerView {
        let known = self.known();
        let remembered = known.get(key).filter(|d| d.remembered);
        let name = match remembered {
            Some(d) => d.display_name().to_string(),
            None if declared.is_empty() => "Unnamed device".into(),
            None => declared.to_string(),
        };
        let calls_itself = remembered
            .filter(|d| !declared.is_empty() && !d.name.eq_ignore_ascii_case(declared))
            .map(|_| declared.to_string());
        let both = trust == Trust::Remembered && check.knows_you;
        PeerView {
            name,
            platform,
            trust,
            check: (!both).then_some(check.number),
            knows_you: check.knows_you,
            calls_itself,
        }
    }

    fn show(self: &Arc<Self>) -> io::Result<()> {
        let mut visible = self.visible.lock().unwrap();
        if visible.is_some() {
            return Ok(());
        }
        let _rt = self.rt.enter();
        let sock = presence::responder_socket(self.presence_port)?;
        let tcp = std::net::TcpListener::bind((Ipv4Addr::UNSPECIFIED, 0))?;
        tcp.set_nonblocking(true)?;
        let tcp_port = tcp.local_addr()?.port();
        let tcp = tokio::net::TcpListener::from_std(tcp)?;
        let hello = Arc::new(Notify::new());
        let gate = Arc::new(presence::Gate::new());
        let responder = self
            .rt
            .spawn(presence::respond(
                Arc::clone(self),
                sock,
                tcp_port,
                Arc::clone(&hello),
                Arc::clone(&gate),
            ))
            .abort_handle();
        let listener = self
            .rt
            .spawn(listener::listen(Arc::clone(self), tcp))
            .abort_handle();
        *visible = Some(Visible {
            responder,
            listener,
            tcp_port,
            hello,
            gate,
        });
        Ok(())
    }

    fn hide(&self) {
        let Some(v) = self.visible.lock().unwrap().take() else {
            return;
        };
        // Aborting stops the responder only at its next await, and not the
        // replies it spawned: the gate keeps both quiet from here on.
        v.gate.close();
        v.responder.abort();
        v.listener.abort();
        presence::say_bye(self, v.tcp_port);
    }

    /// Be visible exactly when the frontend wants it and the mode allows it.
    fn apply(self: &Arc<Self>) -> io::Result<()> {
        let on = {
            let st = self.state.lock().unwrap();
            st.wanted && st.mode != NearbyMode::Off
        };
        if on {
            self.show()?;
            if let Some(v) = &*self.visible.lock().unwrap() {
                v.hello.notify_one();
            }
        } else {
            self.hide();
        }
        Ok(())
    }
}

/// Stops being visible when the last handle to the service goes.
struct Owner(Arc<Shared>);

impl Drop for Owner {
    fn drop(&mut self) {
        self.0.hide();
    }
}

/// This device's presence on the local network: visible to others or not,
/// scanning for others, and sending to them.
#[derive(Clone)]
pub struct NearbyService(Arc<Owner>);

impl NearbyService {
    /// Load (or make) this device's identity and the known devices from
    /// `cfg.dir`. Must be called from within a Tokio runtime, which the
    /// service keeps using. The device starts hidden; incoming requests
    /// arrive on the returned [`Requests`] once it is visible.
    pub fn start(cfg: NearbyConfig, slot: Arc<dyn Slot>) -> io::Result<(NearbyService, Requests)> {
        let identity = Identity::load_or_create(&cfg.dir)?;
        let known = KnownDevices::load(&cfg.dir)?;
        let (requests, rx) = mpsc::channel(1);
        let name = sanitize_name(&cfg.name);
        let shared = Arc::new(Shared {
            rt: Handle::current(),
            identity,
            known: Mutex::new(known),
            state: Mutex::new(State {
                name: if name.is_empty() {
                    crate::identity::default_name()
                } else {
                    name
                },
                mode: cfg.mode,
                wanted: false,
            }),
            instance: rand::random(),
            platform: cfg.platform,
            presence_port: cfg.presence_port,
            loopback: cfg.loopback,
            limits: cfg.limits,
            slot,
            admission: Default::default(),
            cooldowns: Default::default(),
            announces: broadcast::channel(16).0,
            requests,
            visible: Mutex::new(None),
        });
        Ok((NearbyService(Arc::new(Owner(shared))), Requests(rx)))
    }

    fn shared(&self) -> &Arc<Shared> {
        &self.0.0
    }

    pub fn name(&self) -> String {
        self.shared().name()
    }

    pub fn mode(&self) -> NearbyMode {
        self.shared().mode()
    }

    /// `K7QF-2MXD-9PJA-R4TE`, for people to compare.
    pub fn fingerprint(&self) -> String {
        self.shared().identity.fingerprint()
    }

    pub fn identity(&self) -> &Identity {
        &self.shared().identity
    }

    pub fn presence_port(&self) -> u16 {
        self.shared().presence_port
    }

    pub fn is_visible(&self) -> bool {
        self.shared().visible.lock().unwrap().is_some()
    }

    /// Answer probes and take requests, or stop (saying bye) and refuse
    /// them. Stays hidden while the mode is off.
    pub fn set_visible(&self, on: bool) -> io::Result<()> {
        self.shared().state.lock().unwrap().wanted = on;
        self.shared().apply()
    }

    /// Change the name, announcing it if visible.
    pub fn set_name(&self, name: &str) {
        let name = sanitize_name(name);
        self.shared().state.lock().unwrap().name = if name.is_empty() {
            crate::identity::default_name()
        } else {
            name
        };
        let _ = self.shared().apply();
    }

    pub fn set_mode(&self, mode: NearbyMode) -> io::Result<()> {
        self.shared().state.lock().unwrap().mode = mode;
        self.shared().apply()
    }

    /// Look for devices until the returned [`Scan`] is dropped.
    pub fn scan(&self) -> Scan {
        let shared = Arc::clone(self.shared());
        let (tx, devices) = watch::channel(Vec::new());
        let (probes, probe_rx) = mpsc::unbounded_channel();
        let rt = shared.rt.clone();
        let task = rt
            .spawn(presence::scan(shared, tx, probe_rx))
            .abort_handle();
        Scan {
            devices,
            probes,
            task,
        }
    }

    /// Ask `device` to take `req`, and send it once accepted. Gives up with
    /// [`Error::NoAnswer`](crate::Error::NoAnswer) if nobody answers on the
    /// other side in time. Only the direct-link part of `opts` and its
    /// [`cancel`](Options::cancel) apply: with a provider there, the
    /// transfer may move onto a direct link, as with
    /// [`send_session`](crate::send_session).
    pub async fn send_to(
        &self,
        device: &Device,
        req: SendRequest,
        opts: &Options,
        events: &dyn EventSink,
    ) -> Result<Met> {
        client::send_to(self.shared(), device, req, opts, events).await
    }

    /// Remember the device a transfer just went to. False when the user has
    /// to forget another device of the same name first.
    pub fn remember(&self, met: &Met) -> io::Result<bool> {
        match met.peer.trust {
            Trust::Remembered => Ok(true),
            Trust::Mismatch => Ok(false),
            Trust::New => self.shared().update_known(|k| {
                k.remember(&met.key, &met.declared, met.peer.platform, Some(met.addr))
            }),
        }
    }

    /// The remembered and blocked devices.
    pub fn known(&self) -> Vec<KnownDevice> {
        self.shared().known().list().to_vec()
    }

    /// Rename, forget, block or unblock known devices, and save the list.
    pub fn update_known<T>(&self, f: impl FnOnce(&mut KnownDevices) -> T) -> io::Result<T> {
        self.shared().update_known(f)
    }
}

/// A running search for devices nearby. Stops when dropped.
pub struct Scan {
    devices: watch::Receiver<Vec<Device>>,
    probes: mpsc::UnboundedSender<SocketAddr>,
    task: AbortHandle,
}

impl Scan {
    /// The devices seen so far, by name.
    pub fn devices(&self) -> Vec<Device> {
        self.devices.borrow().clone()
    }

    /// Wait for the list to change.
    pub async fn changed(&mut self) -> Option<Vec<Device>> {
        self.devices.changed().await.ok()?;
        Some(self.devices.borrow_and_update().clone())
    }

    /// Ask one address directly, for networks where broadcasts don't
    /// arrive. A device there shows up like any other.
    pub fn probe(&self, addr: SocketAddr) {
        let _ = self.probes.send(addr);
    }

    /// A handle that probes for this scan from elsewhere.
    pub fn prober(&self) -> Prober {
        Prober(self.probes.clone())
    }
}

/// Probes for a [`Scan`] while it runs.
#[derive(Clone)]
pub struct Prober(mpsc::UnboundedSender<SocketAddr>);

impl Prober {
    /// See [`Scan::probe`].
    pub fn probe(&self, addr: SocketAddr) {
        let _ = self.0.send(addr);
    }
}

impl Drop for Scan {
    fn drop(&mut self) {
        self.task.abort();
    }
}

/// Whether `ip` is on a private or link-local network, where Nearby devices are.
pub fn is_local(ip: IpAddr) -> bool {
    match ip {
        IpAddr::V4(v4) => v4.is_private() || v4.is_link_local(),
        IpAddr::V6(v6) => match v6.to_ipv4_mapped() {
            Some(v4) => is_local(v4.into()),
            // fe80::/10 and fc00::/7
            None => v6.segments()[0] & 0xffc0 == 0xfe80 || v6.segments()[0] & 0xfe00 == 0xfc00,
        },
    }
}

/// An address typed by a person, `192.168.1.20` or `192.168.1.20:9010`.
pub fn parse_address(s: &str, default_port: u16) -> Option<SocketAddr> {
    let s = s.trim();
    s.parse::<SocketAddr>()
        .ok()
        .or_else(|| s.parse::<IpAddr>().ok().map(|ip| (ip, default_port).into()))
}

#[cfg(test)]
mod tests {
    use std::path::Path;
    use std::pin::Pin;
    use std::sync::atomic::AtomicUsize;
    use std::task::{Context, Poll};
    use std::time::Instant;

    use tokio::io::{AsyncReadExt, AsyncWrite, AsyncWriteExt, DuplexStream, ReadHalf, WriteHalf};
    use tokio::net::TcpStream;
    use tokio::net::tcp::{OwnedReadHalf, OwnedWriteHalf};

    use super::*;
    use crate::code::Code;
    use crate::crypto::noise::{self, Authenticated, DeviceInfo};
    use crate::crypto::{Role, SecureChannel};
    use crate::direct::DirectHandle;
    use crate::direct::loopback::{Fault, FaultyStream, LoopbackConfig, LoopbackProvider};
    use crate::error::Error;
    use crate::events::{NoEvents, Via};
    use crate::protocol::{Features, Msg, Offer, PROTOCOL_VERSION};
    use crate::session::Link;
    use crate::transfer::{ReceiveOptions, ReceiveSummary, receive_session, send_session};

    /// A visible service that counts loopback as local, and its listener's port.
    fn listening(
        dir: &Path,
        tweak: impl FnOnce(&mut NearbyConfig),
    ) -> (NearbyService, Requests, u16) {
        let mut cfg = NearbyConfig::new(dir, "Bob's Phone", Platform::Android);
        cfg.presence_port = 0;
        cfg.loopback = true;
        tweak(&mut cfg);
        let (svc, requests) = NearbyService::start(cfg, Arc::new(SimpleSlot::default())).unwrap();
        svc.set_visible(true).unwrap();
        let port = svc
            .shared()
            .visible
            .lock()
            .unwrap()
            .as_ref()
            .unwrap()
            .tcp_port;
        (svc, requests, port)
    }

    /// Dial `svc` and get past the hello.
    async fn knock(svc: &NearbyService, port: u16) -> (TcpStream, Vec<u8>) {
        let mut s = TcpStream::connect((Ipv4Addr::LOCALHOST, port))
            .await
            .unwrap();
        let mut hello = listener::HELLO.to_vec();
        hello.push(listener::HELLO_VERSION);
        hello.extend_from_slice(&svc.shared().instance);
        s.write_all(&hello).await.unwrap();
        assert_eq!(s.read_u8().await.unwrap(), listener::Status::Ok as u8);
        (s, hello)
    }

    /// Dial `svc` as a device it has never met, through Noise.
    async fn shake(svc: &NearbyService, port: u16) -> Authenticated<OwnedReadHalf, OwnedWriteHalf> {
        shake_through(svc, port, |w| w).await
    }

    /// The same, writing through what `wrap` makes of the connection.
    async fn shake_through<W: AsyncWrite + Unpin>(
        svc: &NearbyService,
        port: u16,
        wrap: impl FnOnce(OwnedWriteHalf) -> W,
    ) -> Authenticated<OwnedReadHalf, W> {
        let (s, hello) = knock(svc, port).await;
        let (secret, _) = noise::generate_keypair();
        let info = DeviceInfo {
            name: "Alice's PC".into(),
            platform: Platform::Linux,
            proto: PROTOCOL_VERSION,
        };
        let (r, w) = s.into_split();
        let prologue = listener::prologue(&hello, listener::Status::Ok);
        noise::handshake(r, wrap(w), &secret, &prologue, &info, Role::Sender, |_| {
            Ok(())
        })
        .await
        .unwrap()
    }

    /// Dial `svc` through `wrap` and get past the check number: the dialer's
    /// channel, and the request it made.
    async fn request_through<W: AsyncWrite + Unpin>(
        svc: &NearbyService,
        requests: &mut Requests,
        port: u16,
        wrap: impl FnOnce(OwnedWriteHalf) -> W,
    ) -> (SecureChannel<OwnedReadHalf, W>, Request) {
        let mut auth = shake_through(svc, port, wrap).await;
        let (check, request) = tokio::join!(
            noise::check_number_dialing(&mut auth.channel, false),
            requests.next()
        );
        check.unwrap();
        (auth.channel, request.unwrap())
    }

    /// Receive `request`, saying yes to any offer: how that ended, and
    /// whether anyone was asked.
    async fn answer(request: Request) -> (Result<ReceiveSummary>, bool) {
        let out = tempfile::tempdir().unwrap();
        let ropts = ReceiveOptions {
            out_dir: out.path().into(),
            overwrite: false,
        };
        let opts = Options::default();
        let asked = AtomicBool::new(false);
        let asked_ref = &asked;
        let receiving = request.receive(&ropts, &opts, &NoEvents, move |_| async move {
            asked_ref.store(true, Ordering::Relaxed);
            true
        });
        let got = tokio::time::timeout(Duration::from_secs(30), receiving)
            .await
            .expect("the request ends by itself");
        (got, asked.load(Ordering::Relaxed))
    }

    /// A writer that passes on bytes until `left` runs out, then goes quiet
    /// for good without closing.
    struct Quiet<W> {
        inner: W,
        left: Arc<AtomicUsize>,
    }

    impl<W: AsyncWrite + Unpin> AsyncWrite for Quiet<W> {
        fn poll_write(
            self: Pin<&mut Self>,
            cx: &mut Context<'_>,
            buf: &[u8],
        ) -> Poll<io::Result<usize>> {
            let this = self.get_mut();
            let left = this.left.load(Ordering::Relaxed);
            if left == 0 {
                return Poll::Pending;
            }
            let r = Pin::new(&mut this.inner).poll_write(cx, &buf[..buf.len().min(left)]);
            if let Poll::Ready(Ok(n)) = &r {
                this.left.fetch_sub(*n, Ordering::Relaxed);
            }
            r
        }

        fn poll_flush(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
            Pin::new(&mut self.get_mut().inner).poll_flush(cx)
        }

        fn poll_shutdown(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
            Pin::new(&mut self.get_mut().inner).poll_shutdown(cx)
        }
    }

    /// Whether `svc`'s slot is given back within a moment.
    async fn freed(svc: &NearbyService) -> bool {
        for _ in 0..100 {
            if !svc.shared().slot.busy() {
                return true;
            }
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
        false
    }

    type Channel = SecureChannel<ReadHalf<DuplexStream>, WriteHalf<DuplexStream>>;

    /// A sender's and a receiver's channel over one in-memory stream.
    async fn channels() -> (Channel, Channel) {
        let code = Code::parse("1234-alpha-bravo-charlie").unwrap();
        let (a, b) = tokio::io::duplex(1 << 16);
        let c2 = code.clone();
        let r = tokio::spawn(async move { SecureChannel::handshake(b, &c2, Role::Receiver).await });
        let s = SecureChannel::handshake(a, &code, Role::Sender)
            .await
            .unwrap();
        (s, r.await.unwrap().unwrap())
    }

    fn text_offer() -> Offer {
        Offer {
            version: PROTOCOL_VERSION,
            text: Some("hi".into()),
            features: Features::CANCEL.names(),
            ..Offer::default()
        }
    }

    #[test]
    fn only_local_addresses_count() {
        for ip in [
            "192.168.1.2",
            "10.0.0.1",
            "172.20.3.4",
            "169.254.9.9",
            "fe80::1",
            "fd00::5",
        ] {
            assert!(is_local(ip.parse().unwrap()), "{ip}");
        }
        for ip in [
            "8.8.8.8",
            "100.64.1.1",
            "127.0.0.1",
            "::1",
            "2001:db8::1",
            "172.32.0.1",
        ] {
            assert!(!is_local(ip.parse().unwrap()), "{ip}");
        }
        assert!(is_local("::ffff:192.168.0.3".parse().unwrap()));
    }

    #[test]
    fn typed_addresses_parse() {
        assert_eq!(
            parse_address(" 192.168.1.20 ", 9010),
            Some("192.168.1.20:9010".parse().unwrap())
        );
        assert_eq!(
            parse_address("10.0.0.2:4000", 9010),
            Some("10.0.0.2:4000".parse().unwrap())
        );
        assert_eq!(parse_address("my-pc", 9010), None);
    }

    #[tokio::test]
    async fn connections_from_outside_the_local_network_are_dropped() {
        let dir = tempfile::tempdir().unwrap();
        let mut cfg = NearbyConfig::new(dir.path(), "Bob's Phone", Platform::Android);
        cfg.presence_port = 0;
        let (svc, _requests) = NearbyService::start(cfg, Arc::new(SimpleSlot::default())).unwrap();
        svc.set_visible(true).unwrap();
        let port = svc
            .shared()
            .visible
            .lock()
            .unwrap()
            .as_ref()
            .unwrap()
            .tcp_port;
        let mut s = tokio::net::TcpStream::connect((Ipv4Addr::LOCALHOST, port))
            .await
            .unwrap();
        let mut hello = listener::HELLO.to_vec();
        hello.push(listener::HELLO_VERSION);
        hello.extend_from_slice(&svc.shared().instance);
        let _ = s.write_all(&hello).await;
        // Loopback isn't a local network here: no status byte, just the end.
        let mut status = Vec::new();
        let read = tokio::time::timeout(Duration::from_secs(5), s.read_to_end(&mut status)).await;
        assert!(
            matches!(read, Ok(Ok(0)) | Ok(Err(_))),
            "{read:?} {status:?}"
        );
        assert!(!svc.shared().slot.busy());
    }

    #[tokio::test]
    async fn a_dialer_that_stalls_in_the_handshake_is_cut_off() {
        let dir = tempfile::tempdir().unwrap();
        let (svc, _requests, port) = listening(dir.path(), |c| {
            c.limits.handshake = Duration::from_millis(300)
        });
        let start = Instant::now();
        let (mut s, _) = knock(&svc, port).await;
        assert!(svc.shared().slot.busy());
        // Nothing after the hello: the listener hangs up and frees the slot.
        let mut rest = Vec::new();
        let read = tokio::time::timeout(Duration::from_secs(5), s.read_to_end(&mut rest)).await;
        assert!(matches!(read, Ok(Ok(0)) | Ok(Err(_))), "{read:?}");
        assert!(start.elapsed() >= Duration::from_millis(250));
        assert!(freed(&svc).await);
    }

    #[tokio::test]
    async fn a_dialer_that_never_sends_its_offer_is_cut_off() {
        let dir = tempfile::tempdir().unwrap();
        let (svc, mut requests, port) =
            listening(dir.path(), |c| c.limits.offer = Duration::from_millis(500));
        let mut auth = shake(&svc, port).await;
        assert_eq!(auth.info.name, "Bob's Phone");
        let (check, request) = tokio::join!(
            noise::check_number_dialing(&mut auth.channel, false),
            requests.next()
        );
        check.unwrap();
        let out = tempfile::tempdir().unwrap();
        let ropts = ReceiveOptions {
            out_dir: out.path().into(),
            overwrite: false,
        };
        let opts = Options::default();
        let asked = AtomicBool::new(false);
        let asked_ref = &asked;
        let receiving = request
            .unwrap()
            .receive(&ropts, &opts, &NoEvents, move |_| async move {
                asked_ref.store(true, Ordering::Relaxed);
                true
            });
        let got = tokio::time::timeout(Duration::from_secs(5), receiving)
            .await
            .expect("the request ends by itself");
        assert!(
            matches!(&got, Err(Error::Protocol(m)) if m.contains("offer in time")),
            "{got:?}"
        );
        assert!(!asked.load(Ordering::Relaxed));
        assert!(!svc.shared().slot.busy());
    }

    #[tokio::test]
    async fn a_large_offer_that_keeps_arriving_gets_the_time_it_needs() {
        let dir = tempfile::tempdir().unwrap();
        // Room for a handshake on a busy machine to reach the offer.
        let offer_within = Duration::from_secs(4);
        let (svc, mut requests, port) = listening(dir.path(), |c| {
            c.limits.offer = offer_within;
            c.limits.offer_rate = 32 << 10;
        });
        // 640 KiB at 128 KiB/s, at most a second's worth at once: longer
        // than the time any offer has, however soon it starts.
        let slow = Fault {
            throttle_bps: Some(128 << 10),
            ..Fault::default()
        };
        let start = Instant::now();
        let (mut ch, request) =
            request_through(&svc, &mut requests, port, |w| FaultyStream::new(w, slow)).await;
        let text = "x".repeat(640 << 10);
        let offer = Offer {
            text: Some(text.clone()),
            ..text_offer()
        };
        let sending = tokio::spawn(async move {
            ch.send_msg(&Msg::Offer(offer)).await.unwrap();
            ch.flush().await.unwrap();
            assert!(matches!(ch.recv_msg().await.unwrap(), Msg::Ping));
            assert!(matches!(ch.recv_msg().await.unwrap(), Msg::Accept { .. }));
            ch.send_msg(&Msg::Done).await.unwrap();
            ch.flush().await.unwrap();
            assert!(matches!(ch.recv_msg().await.unwrap(), Msg::Finished));
        });
        let (got, asked) = answer(request).await;
        assert_eq!(got.unwrap().text, Some(text));
        assert!(asked);
        assert!(start.elapsed() > offer_within);
        sending.await.unwrap();
        assert!(freed(&svc).await);
    }

    #[tokio::test]
    async fn an_offer_that_stops_arriving_is_cut_off() {
        let dir = tempfile::tempdir().unwrap();
        // Room for a handshake on a busy machine to reach the offer.
        let offer_within = Duration::from_secs(4);
        let (svc, mut requests, port) = listening(dir.path(), |c| {
            c.limits.offer = offer_within;
            c.limits.offer_rate = 128 << 10;
        });
        let left = Arc::new(AtomicUsize::new(usize::MAX));
        let quiet = Arc::clone(&left);
        let start = Instant::now();
        let (mut ch, request) = request_through(&svc, &mut requests, port, |w| Quiet {
            inner: w,
            left: quiet,
        })
        .await;
        // Half the offer, worth a second more, then nothing at all.
        left.store(128 << 10, Ordering::Relaxed);
        let offer = Offer {
            text: Some("x".repeat(256 << 10)),
            ..text_offer()
        };
        let sending = tokio::spawn(async move {
            let _ = ch.send_msg(&Msg::Offer(offer)).await;
            let _ = ch.flush().await;
        });
        let (got, asked) = answer(request).await;
        assert!(
            matches!(&got, Err(Error::Protocol(m)) if m.contains("offer in time")),
            "{got:?}"
        );
        assert!(!asked);
        assert!(start.elapsed() >= offer_within + Duration::from_secs(1));
        assert!(freed(&svc).await);
        sending.abort();
    }

    #[tokio::test]
    async fn an_offer_that_only_trickles_in_is_cut_off() {
        let dir = tempfile::tempdir().unwrap();
        let (svc, mut requests, port) = listening(dir.path(), |c| {
            c.limits.offer = Duration::from_secs(1);
            c.limits.offer_rate = 256 << 10;
        });
        // A sixteenth of the rate: each second of it earns a sixteenth of one,
        // so the deadline comes long before the offer would.
        let trickle = Fault {
            throttle_bps: Some(16 << 10),
            ..Fault::default()
        };
        let (mut ch, request) =
            request_through(&svc, &mut requests, port, |w| FaultyStream::new(w, trickle)).await;
        let offer = Offer {
            text: Some("x".repeat(64 << 10)),
            ..text_offer()
        };
        let sending = tokio::spawn(async move {
            let _ = ch.send_msg(&Msg::Offer(offer)).await;
            let _ = ch.flush().await;
        });
        let (got, asked) = answer(request).await;
        assert!(
            matches!(&got, Err(Error::Protocol(m)) if m.contains("offer in time")),
            "{got:?}"
        );
        assert!(!asked);
        assert!(freed(&svc).await);
        sending.abort();
    }

    #[tokio::test]
    async fn only_remembered_devices_learn_the_name_of_a_device_taking_only_them() {
        let dir = tempfile::tempdir().unwrap();
        let (svc, _requests, port) = listening(dir.path(), |c| c.mode = NearbyMode::Known);
        let mut auth = shake(&svc, port).await;
        assert_eq!(auth.info.name, "");
        let refused = noise::check_number_dialing(&mut auth.channel, false).await;
        assert!(
            matches!(&refused, Err(Error::Declined(r)) if r.contains("unknown devices")),
            "{refused:?}"
        );
    }

    #[tokio::test]
    async fn the_service_goes_by_changes_another_process_makes() {
        let dir = tempfile::tempdir().unwrap();
        let cfg = NearbyConfig::new(dir.path(), "Den PC", Platform::Windows);
        let (svc, _requests) = NearbyService::start(cfg, Arc::new(SimpleSlot::default())).unwrap();
        let (phone, spam, laptop) = ([1u8; 32], [2u8; 32], [3u8; 32]);
        let ip: IpAddr = "192.168.1.9".parse().unwrap();
        svc.update_known(|k| k.remember(&phone, "Phone", Platform::Android, None))
            .unwrap();

        // `rusp devices` in a terminal while the app runs.
        let mut cli = KnownDevices::load(dir.path()).unwrap();
        assert!(cli.forget(&phone));
        cli.block(&spam, "Spam", Platform::Linux);
        cli.save().unwrap();
        assert!(svc.known().iter().all(|d| d.public_key() != Some(phone)));
        assert_eq!(svc.shared().trust(&phone, "Phone"), Trust::New);

        // What the service changes afterwards keeps what the CLI changed.
        svc.update_known(|k| k.seen(&phone, Platform::Android, ip))
            .unwrap();
        svc.update_known(|k| k.remember(&laptop, "Laptop", Platform::Linux, None))
            .unwrap();
        let file = KnownDevices::load(dir.path()).unwrap();
        assert!(!file.is_remembered(&phone));
        assert!(file.is_blocked(&spam));
        assert!(file.is_remembered(&laptop));
    }

    #[tokio::test]
    async fn the_time_for_an_answer_ends_once_the_receiver_has_decided() {
        let (s, mut r) = channels().await;
        let link = Link::new(s, Via::Lan("test".into()))
            .with_features(Features::CANCEL)
            .with_answer_within(Duration::from_millis(200));
        let sending = tokio::spawn(async move {
            let req = SendRequest {
                text: Some("hi".into()),
                ..SendRequest::default()
            };
            send_session(link, req, &Options::default(), &NoEvents).await
        });
        // A receiver that said yes, then takes its time over partial files.
        assert!(matches!(r.recv_msg().await.unwrap(), Msg::Offer(_)));
        r.send_msg(&Msg::Ping).await.unwrap();
        r.flush().await.unwrap();
        tokio::time::sleep(Duration::from_millis(600)).await;
        r.send_msg(&Msg::Accept {
            resume: Vec::new(),
            features: Features::CANCEL.names(),
            direct: None,
        })
        .await
        .unwrap();
        r.flush().await.unwrap();
        assert!(matches!(r.recv_msg().await.unwrap(), Msg::Done));
        r.send_msg(&Msg::Finished).await.unwrap();
        r.flush().await.unwrap();
        sending.await.unwrap().unwrap();
    }

    #[tokio::test]
    async fn a_receiver_says_it_has_decided_before_it_looks_at_partial_files() {
        let (mut s, r) = channels().await;
        let link = Link::new(r, Via::Lan("test".into())).with_features(Features::CANCEL);
        let out = tempfile::tempdir().unwrap();
        let ropts = ReceiveOptions {
            out_dir: out.path().into(),
            overwrite: false,
        };
        let receiving = tokio::spawn(async move {
            receive_session(link, &ropts, &Options::default(), &NoEvents, |_| async {
                true
            })
            .await
        });
        s.send_msg(&Msg::Offer(text_offer())).await.unwrap();
        s.flush().await.unwrap();
        assert!(matches!(s.recv_msg().await.unwrap(), Msg::Ping));
        assert!(matches!(s.recv_msg().await.unwrap(), Msg::Accept { .. }));
        s.send_msg(&Msg::Done).await.unwrap();
        s.flush().await.unwrap();
        assert!(matches!(s.recv_msg().await.unwrap(), Msg::Finished));
        let got = receiving.await.unwrap().unwrap();
        assert_eq!(got.text.as_deref(), Some("hi"));
    }

    #[tokio::test]
    async fn a_nearby_transfer_agrees_on_moving_to_a_direct_link() {
        let (mut s, r) = channels().await;
        let link = Link::new(r, Via::Lan("test".into()))
            .with_peer(PeerView {
                name: "Phone".into(),
                platform: Platform::Android,
                trust: Trust::Remembered,
                check: None,
                knows_you: true,
                calls_itself: None,
            })
            .with_features(Features::CANCEL);
        let opts = Options {
            direct: Some(DirectHandle::new(LoopbackProvider::new(
                LoopbackConfig::default(),
            ))),
            ..Options::default()
        };
        let out = tempfile::tempdir().unwrap();
        let ropts = ReceiveOptions {
            out_dir: out.path().into(),
            overwrite: false,
        };
        let receiving = tokio::spawn(async move {
            receive_session(link, &ropts, &opts, &NoEvents, |_| async { true }).await
        });
        let offer = Offer {
            features: (Features::SUPPORTED | Features::DIRECT).names(),
            ..text_offer()
        };
        s.send_msg(&Msg::Offer(offer)).await.unwrap();
        s.flush().await.unwrap();
        assert!(matches!(s.recv_msg().await.unwrap(), Msg::Ping));
        let Msg::Accept {
            features, direct, ..
        } = s.recv_msg().await.unwrap()
        else {
            panic!("expected an accept");
        };
        assert_eq!(
            Features::from_names(&features),
            Features::SUPPORTED | Features::DIRECT
        );
        assert!(direct.is_some());
        s.send_msg(&Msg::Done).await.unwrap();
        s.flush().await.unwrap();
        assert!(matches!(s.recv_msg().await.unwrap(), Msg::Finished));
        receiving.await.unwrap().unwrap();
    }

    #[test]
    fn the_simple_slot_is_taken_once() {
        let slot: Arc<dyn Slot> = Arc::new(SimpleSlot::default());
        let a = SlotGuard::take(&slot).unwrap();
        assert!(slot.busy());
        assert!(SlotGuard::take(&slot).is_none());
        drop(a);
        assert!(!slot.busy());
        assert!(SlotGuard::take(&slot).is_some());
    }
}
