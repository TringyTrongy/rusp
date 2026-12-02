//! A direct-link provider and stream that need no Wi-Fi, so the upgrade
//! engine can be exercised end to end in tests.
//!
//! [`LoopbackProvider`] "hosts" and "joins" every kind of network with
//! whatever delays and failures a test asks for, and hands out `127.0.0.1`
//! so the real [`link`](super::link) code dials over loopback. It counts the
//! networks it brought up and tore down, and keeps what it was handed: the
//! plans and passphrases, so tests can look for them where they must never
//! appear, and the credentials of every join. A join that would take the
//! device off its Wi-Fi can cut the original link, as leaving the network
//! would. [`FaultyStream`] wraps either a direct link or the original link
//! to throttle it, stall it without closing, kill it, or cut it on cue.

use std::io;
use std::net::{IpAddr, Ipv4Addr};
use std::pin::Pin;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::task::{Context, Poll};
use std::time::Duration;

use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};
use tokio::net::TcpStream;
use tokio::time::{Instant, Sleep, sleep};

use super::provider::{BoxFut, HostedLink, JoinedLink, LinkInfo, LinkProvider, Owner, Stream};
use super::{Band, DirectCaps, DirectPlan, HostKind, JoinKind, LinkCredentials, Perm, Secret};
use crate::error::{Error, Result};
use crate::protocol::Platform;

/// What goes wrong with a link's bytes.
#[derive(Debug, Clone, Default)]
pub struct Fault {
    /// Cap writes to this many bytes per second.
    pub throttle_bps: Option<u64>,
    /// After this many bytes have been read, never deliver another, and
    /// never signal end of file: the link just goes quiet.
    pub stall_after: Option<u64>,
    /// After this many bytes have been read, end the link.
    pub kill_after: Option<u64>,
    /// `true` ends a killed link with an error, `false` with end of file.
    pub kill_error: bool,
    /// Once this turns true the link breaks both ways: with an error, as
    /// for the device that left the network, or, with `cut_stalls`, by going
    /// quiet for good, as for the device left behind.
    pub cut: Arc<AtomicBool>,
    pub cut_stalls: bool,
}

/// How a [`LoopbackProvider`] behaves.
#[derive(Clone)]
pub struct LoopbackConfig {
    pub caps: DirectCaps,
    pub host_delay: Duration,
    pub join_delay: Duration,
    /// Make `host` fail with this reason.
    pub host_fail: Option<String>,
    /// Make `join` fail with this reason.
    pub join_fail: Option<String>,
    /// Applied to every stream this provider wraps (the direct link).
    pub fault: Fault,
    /// Incremented once for each network brought up.
    pub networks: Arc<AtomicUsize>,
    /// Incremented once for each network brought up, when it comes down.
    pub teardowns: Arc<AtomicUsize>,
    /// Every passphrase handed to `host` or `join`.
    pub passphrases: Arc<Mutex<Vec<Secret>>>,
    /// Every plan handed to `host` or `join`.
    pub plans: Arc<Mutex<Vec<DirectPlan>>>,
    /// The credentials every `join` was handed.
    pub joins: Arc<Mutex<Vec<LinkCredentials>>>,
    /// Set by a join that takes the device off its Wi-Fi network; give it
    /// the [`Fault::cut`] of the original link's streams.
    pub leaving_cuts: Option<Arc<AtomicBool>>,
    pub kind: String,
    /// Where every network comes up.
    pub band: Band,
    pub freq_mhz: Option<u32>,
    /// How asking for the permission ends, and how long the user takes;
    /// `None` needs no permission.
    pub permission: Option<(Duration, Perm)>,
    /// Incremented once for each time the permission is asked for.
    pub asks: Arc<AtomicUsize>,
}

impl Default for LoopbackConfig {
    fn default() -> Self {
        LoopbackConfig {
            caps: loopback_caps(),
            host_delay: Duration::from_millis(5),
            join_delay: Duration::from_millis(5),
            host_fail: None,
            join_fail: None,
            fault: Fault::default(),
            networks: Arc::default(),
            teardowns: Arc::default(),
            passphrases: Arc::default(),
            plans: Arc::default(),
            joins: Arc::default(),
            leaving_cuts: None,
            kind: "Loopback".into(),
            band: Band::FiveGhz,
            freq_mhz: Some(5180),
            permission: None,
            asks: Arc::default(),
        }
    }
}

/// Capabilities like a phone's, so [`select_plan`] always finds a plan
/// between two loopback peers: the receiver hosts and the sender joins, or
/// the other way round. Tests give a side a PC's abilities for the other
/// kinds.
///
/// [`select_plan`]: super::select_plan
pub fn loopback_caps() -> DirectCaps {
    DirectCaps {
        host: vec![HostKind::WfdGroup],
        join: vec![JoinKind::P2pJoin, JoinKind::P2pPair],
        sta_band: Some(Band::FiveGhz),
        perm: Perm::Granted,
        ..DirectCaps::new(Platform::Android)
    }
}

/// A [`LinkProvider`] that connects over loopback.
pub struct LoopbackProvider(LoopbackConfig);

impl LoopbackProvider {
    pub fn new(config: LoopbackConfig) -> LoopbackProvider {
        LoopbackProvider(config)
    }

    /// How many networks this provider brought up and then tore down.
    pub fn teardowns(&self) -> usize {
        self.0.teardowns.load(Ordering::SeqCst)
    }

    fn info(&self) -> LinkInfo {
        LinkInfo {
            kind: self.0.kind.clone(),
            band: self.0.band,
            freq_mhz: self.0.freq_mhz,
        }
    }

    fn handed(&self, plan: &DirectPlan, creds: &LinkCredentials) {
        self.0
            .passphrases
            .lock()
            .unwrap()
            .push(creds.passphrase.clone());
        self.0.plans.lock().unwrap().push(plan.clone());
    }

    /// A network for a step that took `delay` and fails with `fail`, if
    /// given. A network joiners pair with names its owner.
    fn bring_up(
        &self,
        delay: Duration,
        fail: Option<String>,
        paired: bool,
    ) -> BoxFut<'_, Result<LoopbackLink>> {
        let info = self.info();
        let networks = Arc::clone(&self.0.networks);
        let teardowns = Arc::clone(&self.0.teardowns);
        Box::pin(async move {
            sleep(delay).await;
            if let Some(reason) = fail {
                return Err(Error::Input(reason));
            }
            networks.fetch_add(1, Ordering::SeqCst);
            Ok(LoopbackLink {
                owner: paired.then(|| Owner {
                    name: info.kind.clone(),
                    addr: None,
                }),
                info,
                _teardown: Teardown(teardowns),
            })
        })
    }
}

impl LinkProvider for LoopbackProvider {
    fn caps(&self) -> DirectCaps {
        self.0.caps.clone()
    }

    fn host(
        &self,
        plan: &DirectPlan,
        creds: LinkCredentials,
    ) -> BoxFut<'_, Result<Box<dyn HostedLink>>> {
        self.handed(plan, &creds);
        let paired = plan.host_kind == HostKind::WinGroup;
        let up = self.bring_up(self.0.host_delay, self.0.host_fail.clone(), paired);
        Box::pin(async move { Ok(Box::new(up.await?) as Box<dyn HostedLink>) })
    }

    fn join(
        &self,
        plan: &DirectPlan,
        creds: &LinkCredentials,
    ) -> BoxFut<'_, Result<Box<dyn JoinedLink>>> {
        self.handed(plan, creds);
        self.0.joins.lock().unwrap().push(creds.clone());
        let mut fail = self.0.join_fail.clone();
        if plan.join_kind == JoinKind::P2pPair && creds.owner_name.is_none() {
            fail = Some("the host didn't say how to find it".into());
        }
        if self.0.caps.leaves_with(plan.join_kind)
            && let Some(cut) = &self.0.leaving_cuts
        {
            cut.store(true, Ordering::SeqCst);
        }
        let up = self.bring_up(self.0.join_delay, fail, false);
        Box::pin(async move { Ok(Box::new(up.await?) as Box<dyn JoinedLink>) })
    }

    fn request_permission(&self) -> BoxFut<'_, Perm> {
        self.0.asks.fetch_add(1, Ordering::SeqCst);
        let answer = self.0.permission;
        Box::pin(async move {
            match answer {
                Some((after, perm)) => {
                    sleep(after).await;
                    perm
                }
                None => Perm::NotNeeded,
            }
        })
    }

    fn wrap(&self, stream: TcpStream) -> Box<dyn Stream> {
        Box::new(FaultyStream::new(stream, self.0.fault.clone()))
    }
}

/// Counts a teardown once, whether the network is closed or just dropped.
struct Teardown(Arc<AtomicUsize>);

impl Drop for Teardown {
    fn drop(&mut self) {
        self.0.fetch_add(1, Ordering::SeqCst);
    }
}

struct LoopbackLink {
    info: LinkInfo,
    owner: Option<Owner>,
    _teardown: Teardown,
}

impl HostedLink for LoopbackLink {
    fn local_ips(&self) -> Vec<IpAddr> {
        vec![IpAddr::V4(Ipv4Addr::LOCALHOST)]
    }

    fn peer_ips(&mut self) -> BoxFut<'_, Vec<IpAddr>> {
        Box::pin(async { Vec::new() })
    }

    fn info(&self) -> LinkInfo {
        self.info.clone()
    }

    fn owner(&self) -> Option<Owner> {
        self.owner.clone()
    }

    fn close(self: Box<Self>) -> BoxFut<'static, ()> {
        Box::pin(async {})
    }
}

impl JoinedLink for LoopbackLink {
    fn local_ips(&self) -> Vec<IpAddr> {
        vec![IpAddr::V4(Ipv4Addr::LOCALHOST)]
    }

    fn info(&self) -> LinkInfo {
        self.info.clone()
    }

    fn close(self: Box<Self>) -> BoxFut<'static, ()> {
        Box::pin(async {})
    }
}

/// A stream that can be throttled, stalled, killed or cut. `S` is usually a
/// [`TcpStream`] for a direct link, or an in-memory duplex for the original.
pub struct FaultyStream<S> {
    inner: S,
    fault: Fault,
    read: u64,
    allowance: f64,
    last: Instant,
    sleep: Option<Pin<Box<Sleep>>>,
}

impl<S> FaultyStream<S> {
    pub fn new(inner: S, fault: Fault) -> FaultyStream<S> {
        FaultyStream {
            inner,
            fault,
            read: 0,
            allowance: 0.0,
            last: Instant::now(),
            sleep: None,
        }
    }

    /// What the stream does once it has been cut, if it has.
    fn cut(&self) -> Option<io::Result<()>> {
        if !self.fault.cut.load(Ordering::SeqCst) {
            return None;
        }
        Some(Err(io::Error::new(
            io::ErrorKind::ConnectionAborted,
            "left the network",
        )))
    }
}

impl<S: AsyncRead + Unpin> AsyncRead for FaultyStream<S> {
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        let this = self.get_mut();
        if let Some(cut) = this.cut() {
            // Left behind, nothing more arrives, and nothing says so.
            return if this.fault.cut_stalls {
                Poll::Pending
            } else {
                Poll::Ready(cut)
            };
        }
        if this.fault.kill_after.is_some_and(|k| this.read >= k) {
            return Poll::Ready(if this.fault.kill_error {
                Err(io::Error::new(
                    io::ErrorKind::ConnectionReset,
                    "link killed",
                ))
            } else {
                Ok(()) // end of file
            });
        }
        if this.fault.stall_after.is_some_and(|s| this.read >= s) {
            // Go quiet without ever waking: the reader sees nothing more.
            return Poll::Pending;
        }
        let before = buf.filled().len();
        let r = Pin::new(&mut this.inner).poll_read(cx, buf);
        if let Poll::Ready(Ok(())) = &r {
            this.read += (buf.filled().len() - before) as u64;
        }
        r
    }
}

impl<S: AsyncWrite + Unpin> AsyncWrite for FaultyStream<S> {
    fn poll_write(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        let this = self.get_mut();
        if let Some(cut) = this.cut() {
            // Left behind, writes pile up unanswered.
            return if this.fault.cut_stalls {
                Poll::Pending
            } else {
                Poll::Ready(cut.map(|()| 0))
            };
        }
        let Some(bps) = this.fault.throttle_bps else {
            return Pin::new(&mut this.inner).poll_write(cx, buf);
        };
        let bps = bps as f64;
        loop {
            if let Some(s) = this.sleep.as_mut() {
                match s.as_mut().poll(cx) {
                    Poll::Ready(()) => this.sleep = None,
                    Poll::Pending => return Poll::Pending,
                }
            }
            let now = Instant::now();
            let elapsed = now.saturating_duration_since(this.last).as_secs_f64();
            this.last = now;
            this.allowance = (this.allowance + elapsed * bps).min(bps.max(1.0));
            if this.allowance >= 1.0 {
                let allow = (this.allowance as usize).min(buf.len()).max(1);
                this.allowance -= allow as f64;
                return Pin::new(&mut this.inner).poll_write(cx, &buf[..allow]);
            }
            let wait = Duration::from_secs_f64((1.0 - this.allowance) / bps);
            this.sleep = Some(Box::pin(sleep(wait)));
        }
    }

    fn poll_flush(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        let this = self.get_mut();
        if this.fault.cut.load(Ordering::SeqCst) && this.fault.cut_stalls {
            return Poll::Pending;
        }
        Pin::new(&mut this.inner).poll_flush(cx)
    }

    fn poll_shutdown(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        let this = self.get_mut();
        Pin::new(&mut this.inner).poll_shutdown(cx)
    }
}
