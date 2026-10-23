//! A direct-link provider and stream that need no Wi-Fi, so the upgrade
//! engine can be exercised end to end in tests.
//!
//! [`LoopbackProvider`] "hosts" and "joins" with whatever delays and failures
//! a test asks for, and hands out `127.0.0.1` so the real [`link`](super::link)
//! code dials over loopback. It counts the networks it brought up and tore
//! down, and keeps the passphrases it was handed so tests can look for them
//! where they must never appear. [`FaultyStream`] wraps either a direct link
//! or the original link to throttle it, stall it without closing, or kill it.

use std::io;
use std::net::{IpAddr, Ipv4Addr};
use std::pin::Pin;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::task::{Context, Poll};
use std::time::Duration;

use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};
use tokio::net::TcpStream;
use tokio::time::{Instant, Sleep, sleep};

use super::provider::{BoxFut, HostedLink, JoinedLink, LinkInfo, LinkProvider, Stream};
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
    pub kind: String,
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
            kind: "Loopback".into(),
        }
    }
}

/// Capabilities that let either side host and join, so [`select_plan`] always
/// finds a plan between two loopback peers.
///
/// [`select_plan`]: super::select_plan
pub fn loopback_caps() -> DirectCaps {
    DirectCaps {
        v: 1,
        force: true,
        allow_peer: true,
        host: vec![HostKind::LegacyAp],
        join: vec![JoinKind::P2pJoin],
        sta_freq_mhz: None,
        perm: Perm::Granted,
        blocked: None,
        platform: Platform::Linux,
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
            band: Band::FiveGhz,
            freq_mhz: Some(5180),
        }
    }

    fn handed(&self, creds: &LinkCredentials) {
        self.0
            .passphrases
            .lock()
            .unwrap()
            .push(creds.passphrase.clone());
    }

    /// A network for a step that took `delay` and fails with `fail`, if given.
    fn bring_up(&self, delay: Duration, fail: Option<String>) -> BoxFut<'_, Result<LoopbackLink>> {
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
        _plan: &DirectPlan,
        creds: LinkCredentials,
    ) -> BoxFut<'_, Result<Box<dyn HostedLink>>> {
        self.handed(&creds);
        let up = self.bring_up(self.0.host_delay, self.0.host_fail.clone());
        Box::pin(async move { Ok(Box::new(up.await?) as Box<dyn HostedLink>) })
    }

    fn join(
        &self,
        _plan: &DirectPlan,
        creds: &LinkCredentials,
    ) -> BoxFut<'_, Result<Box<dyn JoinedLink>>> {
        self.handed(creds);
        let up = self.bring_up(self.0.join_delay, self.0.join_fail.clone());
        Box::pin(async move { Ok(Box::new(up.await?) as Box<dyn JoinedLink>) })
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

/// A stream that can be throttled, stalled or killed. `S` is usually a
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
}

impl<S: AsyncRead + Unpin> AsyncRead for FaultyStream<S> {
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        let this = self.get_mut();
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
        Pin::new(&mut this.inner).poll_flush(cx)
    }

    fn poll_shutdown(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        let this = self.get_mut();
        Pin::new(&mut this.inner).poll_shutdown(cx)
    }
}
