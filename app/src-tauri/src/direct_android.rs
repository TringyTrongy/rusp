//! Direct Wi-Fi links on Android, over `WifiP2pManager` through JNI. The
//! phone hosts a [`HostKind::WfdGroup`] that other phones fast-join and PCs
//! join as plain Wi-Fi clients, fast-joins another phone's group
//! ([`JoinKind::P2pJoin`]), and pairs with a PC's [`HostKind::WinGroup`]
//! ([`JoinKind::P2pPair`]).
//!
//! - Capabilities: `host` holds `WfdGroup`, and `join` holds `P2pJoin` and
//!   `P2pPair`, on API 29 and up with `FEATURE_WIFI_DIRECT` and Wi-Fi on.
//!   `sta_freq_mhz` and `sta_band` come from the network the phone is on.
//!   `perm` follows `NEARBY_WIFI_DEVICES` (API 33 and up) or fine location
//!   (below): `Granted`, `Askable` or `Denied`. Wi-Fi off goes in `blocked`.
//!   A phone never leaves its Wi-Fi, so `can_leave` and `wired` stay off.
//! - Permission: the system prompt shows only while Rusp has the screen,
//!   from its activity, and the answer is read back with
//!   `checkSelfPermission` once the prompt has given the focus back. A
//!   refusal holds until the app starts again.
//! - Hosting: `createGroup` with a `WifiP2pConfig.Builder` network name and
//!   passphrase from the credentials, on the plan's frequency, then on
//!   5 GHz, then on any band if neither starts, persistent mode off. A group
//!   a PC leaves its Wi-Fi for never goes to any band: its user was told
//!   5 GHz. It resolves once the group is up under that name and the phone
//!   has its address on it, with the group's frequency in its info. A
//!   marker naming the group is written before `createGroup`, for
//!   [`recover`].
//! - Joining: `P2pJoin` connects with the same kind of config, looking on
//!   the host's channel or band first and then everywhere; `P2pPair`
//!   discovers peers until the credentials' owner shows up, by device
//!   address or else name, then connects to its device address with
//!   push-button WPS and group owner intent 0, not persistent where Android
//!   allows. Discovery that fails, or finds nothing for a few seconds, is
//!   stopped and started again until the engine gives up. Both resolve once
//!   the phone has an IPv4 address on the group's interface.
//! - Every attempt starts clean: any discovery is stopped and any
//!   connection still forming called off, since what an earlier attempt
//!   left behind holds up the radio's scans.
//! - Teardown, at whatever stage the attempt got to, stops discovery,
//!   calls off a connection still forming, and removes the group once it
//!   formed or if it shows up shortly after: only a group this app made,
//!   checked by its network name, or for a pairing, the one that came up
//!   since it began. A connection called off makes Android search again by
//!   itself, so that is stopped too. `BUSY` answers to `createGroup`,
//!   `connect` and `discoverPeers` are retried a few times, a second apart,
//!   before failing as "Wi-Fi Direct is busy (Quick Share or another app
//!   may be using it)".
//!
//! `WifiP2pManager` answers only through listener interfaces, so
//! `DirectLink.kt` has small listener classes that hand every callback to
//! [`Java_dev_rusp_app_DirectLink_onEvent`] with the token of the request.
//! Changes to Wi-Fi Direct, teardown included, are made one at a time, so
//! the cleanup of one attempt can't cancel the next.
//!
//! [`HostKind::WfdGroup`]: rusp_core::direct::HostKind::WfdGroup
//! [`HostKind::WinGroup`]: rusp_core::direct::HostKind::WinGroup
//! [`JoinKind::P2pJoin`]: rusp_core::direct::JoinKind::P2pJoin
//! [`JoinKind::P2pPair`]: rusp_core::direct::JoinKind::P2pPair

use std::collections::HashMap;
use std::io;
use std::net::{IpAddr, Ipv4Addr};
use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, AtomicI64, Ordering};
use std::sync::{Arc, LazyLock, Mutex, OnceLock};
use std::thread;
use std::time::{Duration, Instant};

use jni::JNIEnv;
use jni::objects::{GlobalRef, JClass, JObject, JString, JValue};
use jni::sys::{jint, jlong};
use rusp_core::direct::{
    Band, BoxFut, DirectCaps, DirectHandle, DirectPlan, HostKind, HostedLink, JoinKind, JoinedLink,
    LinkCredentials, LinkInfo, LinkProvider, Perm,
};
use rusp_core::{Error, Platform, Result};
use serde::{Deserialize, Serialize};
use tauri::{AppHandle, Manager};
use tokio::sync::{OwnedMutexGuard, mpsc, oneshot, watch};
use tokio::time::{sleep, timeout};

use super::android::{sdk, system_service, with_env};

const BUSY_TEXT: &str = "Wi-Fi Direct is busy (Quick Share or another app may be using it)";

// Listener kinds and answers; these must match DirectLink.kt.
const LOST: jint = 4;
/// `ActionListener`: the request was accepted. Anything else is the reason
/// it wasn't.
const ACCEPTED: i32 = -1;
const ERROR: i32 = 0;
const UNSUPPORTED: i32 = 1;
const BUSY: i32 = 2;
/// `PeerListListener`: the list is complete.
const END_OF_PEERS: i32 = -2;

/// How long the framework has to answer a request.
const ANSWER: Duration = Duration::from_secs(3);
/// `BUSY` answers are retried this many times, a second apart.
const BUSY_RETRIES: u32 = 3;
/// How often a group coming up, or peers showing up, are looked for.
const POLL: Duration = Duration::from_millis(300);
/// A pairing joiner that hasn't found the host by then starts discovery
/// over: one stuck behind an earlier attempt finds nothing however long it
/// runs.
const LOOK_AGAIN: Duration = Duration::from_secs(6);
/// A group asked for may still come up this long after the request was
/// called off, and Android starts searching again about this soon after a
/// connection fails to form.
const SETTLE: Duration = Duration::from_secs(1);
/// A group asked for on the plan's channel or band gets this long to come
/// up before it is asked for more widely.
const HOST_PREFERRED: Duration = Duration::from_secs(5);
/// A joiner looks for the group on the host's channel or band this long
/// before it looks on all of them: the host may have had to start
/// elsewhere.
const JOIN_HINTED: Duration = Duration::from_secs(10);
/// A prompt that hasn't taken the focus by now was never shown: Android
/// answers by itself once someone chose "Don't allow" twice.
const PROMPT_SHOWS: Duration = Duration::from_secs(3);
/// Giving up on a prompt nobody answers. Nothing waits on it but the plan
/// that needs it, so it may stay up as long as the user leaves it.
const PROMPT_LIMIT: Duration = Duration::from_secs(10 * 60);
/// Distinct from the notification permission's request (1).
const PERMISSION_REQUEST: i32 = 2;

/// The app, whose activity shows the permission prompt.
static APP: OnceLock<AppHandle> = OnceLock::new();
/// The user turned the permission down; not asked again while the app runs.
static REFUSED: AtomicBool = AtomicBool::new(false);
/// The same for Bluetooth's.
static BT_REFUSED: AtomicBool = AtomicBool::new(false);
/// How the prompt on screen went, once it's gone. Whoever asks while it is
/// up waits for it: a second prompt can't show over it.
static ASKING: Mutex<Option<watch::Receiver<Option<Prompted>>>> = Mutex::new(None);
/// Held while anything changes this phone's Wi-Fi Direct state: bringing a
/// link up, taking one down, and the recovery at start. Android runs one
/// group at a time, and a teardown running into the next attempt could
/// cancel it.
static OP: LazyLock<Arc<tokio::sync::Mutex<()>>> = LazyLock::new(Default::default);

/// Hand over the app, for the permission prompt. Called once at start.
pub(crate) fn attach(app: &AppHandle) {
    let _ = APP.set(app.clone());
}

/// The phone's provider, or `None` when it can't do Wi-Fi Direct (API
/// below 29, or no `FEATURE_WIFI_DIRECT`).
pub(crate) fn provider() -> Option<DirectHandle> {
    let able = with_env("Wi-Fi Direct support", |env, ctx| {
        if sdk(env)? < 29 {
            return Ok(false);
        }
        let packages = env
            .call_method(
                ctx,
                "getPackageManager",
                "()Landroid/content/pm/PackageManager;",
                &[],
            )?
            .l()?;
        let feature = env.new_string("android.hardware.wifi.direct")?;
        env.call_method(
            &packages,
            "hasSystemFeature",
            "(Ljava/lang/String;)Z",
            &[JValue::Object(&feature)],
        )?
        .z()
    });
    able.unwrap_or(false)
        .then(|| DirectHandle::new(AndroidDirect))
}

/// Remove the Wi-Fi Direct group named in the marker a host left behind,
/// if that group is still up, then the marker. Never touches a group this
/// app didn't make.
pub(crate) fn recover() {
    // Read now, before any new group can be marked.
    let Some(name) = read_marker() else {
        return;
    };
    // The framework answers on the main thread; don't hold up the start.
    thread::spawn(move || {
        // Without the permission the group can't be seen: keep the marker.
        if with_env("Wi-Fi Direct permission", |env, ctx| {
            granted(env, ctx, Need::WifiDirect)
        }) != Some(true)
        {
            return;
        }
        take_down_alone(Steps {
            group: Some(name),
            marker: true,
            ..Steps::default()
        });
    });
}

struct AndroidDirect;

impl LinkProvider for AndroidDirect {
    fn caps(&self) -> DirectCaps {
        let mut caps = DirectCaps::new(Platform::Android);
        let state = with_env("Wi-Fi Direct state", |env, ctx| {
            let wifi = system_service(env, ctx, "wifi")?;
            let on = env.call_method(&wifi, "isWifiEnabled", "()Z", &[])?.z()?;
            let info = env
                .call_method(
                    &wifi,
                    "getConnectionInfo",
                    "()Landroid/net/wifi/WifiInfo;",
                    &[],
                )?
                .l()?;
            // -1 when the phone is on no network.
            let freq = if info.is_null() {
                -1
            } else {
                env.call_method(&info, "getFrequency", "()I", &[])?.i()?
            };
            Ok((
                on,
                u32::try_from(freq).ok().filter(|f| *f > 0),
                granted(env, ctx, Need::WifiDirect)?,
            ))
        });
        let Some((on, freq, granted)) = state else {
            caps.blocked = Some("Wi-Fi Direct isn't available".into());
            return caps;
        };
        caps.perm = if granted {
            Perm::Granted
        } else if REFUSED.load(Ordering::Relaxed) {
            Perm::Denied
        } else {
            Perm::Askable
        };
        if !on {
            caps.blocked = Some("Wi-Fi is off".into());
            return caps;
        }
        caps.host = vec![HostKind::WfdGroup];
        caps.join = vec![JoinKind::P2pJoin, JoinKind::P2pPair];
        caps.sta_freq_mhz = freq;
        caps.sta_band = freq.map(band).filter(|b| *b != Band::Auto);
        caps
    }

    fn host(
        &self,
        plan: &DirectPlan,
        creds: LinkCredentials,
    ) -> BoxFut<'_, Result<Box<dyn HostedLink>>> {
        let tries = Channel::for_host(plan);
        Box::pin(async move {
            let mut undo = Undo::begin().await;
            match host_group(&creds, &tries, &mut undo).await {
                Ok(up) => Ok(Box::new(undo.link(up)) as Box<dyn HostedLink>),
                Err(e) => {
                    undo.run().await;
                    Err(e)
                }
            }
        })
    }

    fn join(
        &self,
        plan: &DirectPlan,
        creds: &LinkCredentials,
    ) -> BoxFut<'_, Result<Box<dyn JoinedLink>>> {
        let kind = plan.join_kind;
        let creds = creds.clone();
        Box::pin(async move {
            let mut undo = Undo::begin().await;
            let joined = match kind {
                JoinKind::P2pJoin => join_group(&creds, &mut undo).await,
                JoinKind::P2pPair => pair(&creds, &mut undo).await,
                _ => Err(Error::Input(
                    "this phone can't join that kind of direct link".into(),
                )),
            };
            match joined {
                Ok(up) => Ok(Box::new(undo.link(up)) as Box<dyn JoinedLink>),
                Err(e) => {
                    undo.run().await;
                    Err(e)
                }
            }
        })
    }

    fn request_permission(&self) -> BoxFut<'_, Perm> {
        Box::pin(request(Need::WifiDirect))
    }
}

/// What a permission is for.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Need {
    WifiDirect,
    Bluetooth,
}

impl Need {
    fn refused(self) -> &'static AtomicBool {
        match self {
            Need::WifiDirect => &REFUSED,
            Need::Bluetooth => &BT_REFUSED,
        }
    }

    /// The state to report: granted, turned down this run, or askable.
    pub(crate) fn state(self) -> Perm {
        if with_env("permission", |env, ctx| granted(env, ctx, self)) == Some(true) {
            Perm::Granted
        } else if self.refused().load(Ordering::Relaxed) {
            Perm::Denied
        } else {
            Perm::Askable
        }
    }
}

/// How a permission prompt went.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Prompted {
    /// It couldn't show: Rusp isn't on screen.
    NotShown,
    /// It was answered, or Android answered for the user.
    Answered,
    /// Nobody answered it.
    Ignored,
}

/// Ask for what `need` takes, and what it can do more with, unless they're
/// granted. The prompt asks for everything Rusp needs that isn't granted
/// yet, so one prompt does. The answer is about what `need` takes.
pub(crate) async fn request(need: Need) -> Perm {
    let has = || with_env("permission", |env, ctx| granted(env, ctx, need)) == Some(true);
    if has() && !extras_missing(need) {
        return Perm::Granted;
    }
    let mut prompted = {
        let mut asking = ASKING.lock().unwrap();
        // A prompt task that died never answers: ask afresh.
        let pending = |a: &&watch::Receiver<Option<Prompted>>| {
            a.borrow().is_none() && a.has_changed().is_ok()
        };
        match asking.as_ref().filter(pending) {
            Some(a) => a.clone(),
            None => {
                let (tx, rx) = watch::channel(None);
                // Runs on even if whoever asked is gone, for whoever asks next.
                tauri::async_runtime::spawn(async move {
                    let _ = tx.send(Some(ask_permission().await));
                });
                asking.insert(rx).clone()
            }
        }
    };
    let how = prompted
        .wait_for(Option::is_some)
        .await
        .map_or(Prompted::NotShown, |p| p.unwrap_or(Prompted::NotShown));
    let perm = match how {
        _ if has() => Perm::Granted,
        Prompted::Answered => Perm::Denied,
        Prompted::NotShown | Prompted::Ignored => Perm::Askable,
    };
    tracing::info!(?need, ?perm, "permission asked");
    if perm == Perm::Denied {
        need.refused().store(true, Ordering::Relaxed);
    }
    perm
}

/// Show the prompt and wait for it to go.
async fn ask_permission() -> Prompted {
    let Some(activity) = prompt().await else {
        tracing::info!("the permission prompt couldn't show");
        return Prompted::NotShown;
    };
    answer(&activity).await
}

// ---------------------------------------------------------------------------
// Bringing links up
// ---------------------------------------------------------------------------

/// A group this phone hosts or joined. Taken down by `close`, or when
/// dropped.
struct Link {
    undo: Undo,
    up: Up,
}

/// The phone's place on a group that is up.
struct Up {
    ip: Ipv4Addr,
    freq: Option<u32>,
}

impl Up {
    fn info(&self) -> LinkInfo {
        LinkInfo {
            kind: "Wi-Fi Direct".into(),
            band: self.freq.map_or(Band::Auto, band),
            freq_mhz: self.freq,
        }
    }
}

impl HostedLink for Link {
    fn local_ips(&self) -> Vec<IpAddr> {
        vec![self.up.ip.into()]
    }

    // The joiner says where it is itself.
    fn peer_ips(&mut self) -> BoxFut<'_, Vec<IpAddr>> {
        Box::pin(async { Vec::new() })
    }

    fn info(&self) -> LinkInfo {
        self.up.info()
    }

    fn close(self: Box<Self>) -> BoxFut<'static, ()> {
        let Link { undo, .. } = *self;
        undo.close()
    }
}

impl JoinedLink for Link {
    fn local_ips(&self) -> Vec<IpAddr> {
        vec![self.up.ip.into()]
    }

    fn info(&self) -> LinkInfo {
        self.up.info()
    }

    fn close(self: Box<Self>) -> BoxFut<'static, ()> {
        let Link { undo, .. } = *self;
        undo.close()
    }
}

async fn host_group(creds: &LinkCredentials, tries: &[Channel], undo: &mut Undo) -> Result<Up> {
    fresh().await;
    idle().await?;
    if let Err(e) = write_marker(&creds.ssid) {
        tracing::warn!("could not write the direct-link marker: {e}");
        return Err(Error::Input("couldn't prepare a Wi-Fi Direct group".into()));
    }
    *undo.steps() = Steps {
        group: Some(creds.ssid.clone()),
        marker: true,
        ..Steps::default()
    };
    let up = bring_up(
        "createGroup",
        creds,
        tries,
        HOST_PREFERRED,
        "couldn't start a Wi-Fi Direct group",
        undo,
    )
    .await?;
    tracing::info!(ip = %up.ip, freq = ?up.freq, "hosting a Wi-Fi Direct group");
    Ok(up)
}

async fn join_group(creds: &LinkCredentials, undo: &mut Undo) -> Result<Up> {
    fresh().await;
    idle().await?;
    let up = bring_up(
        "connect",
        creds,
        &Channel::for_join(creds),
        JOIN_HINTED,
        "couldn't join the other phone's Wi-Fi Direct group",
        undo,
    )
    .await?;
    tracing::info!(ip = %up.ip, freq = ?up.freq, "joined a Wi-Fi Direct group");
    Ok(up)
}

/// Ask for the group in the credentials with `method` (`createGroup` or
/// `connect`) on each of `tries` in turn, until it is up. Each but the last
/// gets `first` to come up.
async fn bring_up(
    method: &'static str,
    creds: &LinkCredentials,
    tries: &[Channel],
    first: Duration,
    failed: &str,
    undo: &mut Undo,
) -> Result<Up> {
    for (i, &channel) in tries.iter().enumerate() {
        let last = i + 1 == tries.len();
        let config = Config::Group {
            ssid: &creds.ssid,
            passphrase: creds.passphrase.expose(),
            channel,
        };
        // Marked before asking: an attempt dropped while it waits for the
        // answer still calls the group off.
        let steps = undo.steps();
        steps.group = Some(creds.ssid.clone());
        steps.connecting = true;
        match act(method, Some(&config)).await {
            Ok(()) => {}
            Err(reason) => {
                undo.steps().connecting = false;
                if last || reason == Some(BUSY) {
                    return Err(refused(reason, failed));
                }
                continue;
            }
        }
        let within = (!last).then_some(first);
        if let Some(up) = wait_up(Some(creds.ssid.as_str()), within, undo).await {
            return Ok(up);
        }
        tracing::debug!(?channel, "no Wi-Fi Direct group there; trying further");
        // Call it off before asking again, leaving the marker.
        let off = Steps {
            group: Some(creds.ssid.clone()),
            connecting: true,
            ..Steps::default()
        };
        let _ = tauri::async_runtime::spawn_blocking(move || take_down(off)).await;
    }
    Err(Error::Input(failed.into()))
}

/// Pair with a PC's group: find it among peers nearby, then connect to it
/// by push button, as a client.
async fn pair(creds: &LinkCredentials, undo: &mut Undo) -> Result<Up> {
    if creds.owner_addr.is_none() && creds.owner_name.is_none() {
        return Err(Error::Input(
            "the other device didn't say how to find it over Wi-Fi Direct".into(),
        ));
    }
    // Below Android 13, looking for peers needs Location on.
    let location = with_env("location", |env, ctx| {
        if sdk(env)? >= 33 {
            return Ok(true);
        }
        let location = system_service(env, ctx, "location")?;
        env.call_method(&location, "isLocationEnabled", "()Z", &[])?
            .z()
    });
    if location == Some(false) {
        return Err(Error::Input(
            "turn on Location to pair over Wi-Fi Direct".into(),
        ));
    }
    fresh().await;
    idle().await?;
    let (addr, by) = look_for(creds, undo).await?;
    tracing::debug!(%addr, ?by, "found the other device among Wi-Fi Direct peers");
    // The group's name isn't known in advance; whichever comes up is the
    // PC's, since none was up before.
    let steps = undo.steps();
    steps.any_group = true;
    steps.connecting = true;
    if let Err(reason) = act("connect", Some(&Config::Pair { addr: &addr })).await {
        let steps = undo.steps();
        steps.any_group = false;
        steps.connecting = false;
        return Err(refused(
            reason,
            "couldn't pair with the other device over Wi-Fi Direct",
        ));
    }
    let up = wait_up(None, None, undo).await.ok_or_else(|| {
        Error::Input("couldn't pair with the other device over Wi-Fi Direct".into())
    })?;
    // Paired: looking any longer only costs airtime.
    if act("stopPeerDiscovery", None).await.is_ok() {
        undo.steps().discovering = false;
    }
    tracing::info!(ip = %up.ip, freq = ?up.freq, ?by, "paired over Wi-Fi Direct");
    Ok(up)
}

/// Fail when a group is up already. Android runs one at a time, and this
/// app takes its own down before it asks for another, so it is another
/// app's.
async fn idle() -> Result<()> {
    match group().await {
        Some(Some(_)) => Err(Error::Input(BUSY_TEXT.into())),
        _ => Ok(()),
    }
}

/// Stop any discovery and call off any connection still forming, so an
/// attempt starts clean. `BUSY` only means there was nothing to stop.
async fn fresh() {
    call("stopPeerDiscovery", None).await;
    call("cancelConnect", None).await;
}

/// Discover peers until the host shows up, starting discovery over when it
/// fails or finds nothing for [`LOOK_AGAIN`]. The engine bounds the wait.
async fn look_for(creds: &LinkCredentials, undo: &mut Undo) -> Result<(String, FoundBy)> {
    let mut round = 0u32;
    loop {
        round += 1;
        // Marked before asking, like a connection.
        undo.steps().discovering = true;
        match act("discoverPeers", None).await {
            Ok(()) => {
                let until = Instant::now() + LOOK_AGAIN;
                while Instant::now() < until {
                    if let Some(found) = find(&peers().await, creds) {
                        return Ok(found);
                    }
                    sleep(POLL).await;
                }
                tracing::debug!(round, "the other device didn't show up; looking again");
            }
            Err(reason @ Some(UNSUPPORTED)) => {
                return Err(refused(
                    reason,
                    "couldn't look for the other device over Wi-Fi Direct",
                ));
            }
            Err(reason) => {
                tracing::debug!(
                    round,
                    answer = said(reason),
                    "discovery didn't start; trying again"
                );
                sleep(POLL).await;
            }
        }
        call("stopPeerDiscovery", None).await;
    }
}

/// Wait until a group is up and this phone has an IPv4 address on it: the
/// group named `name`, or without one, whichever comes up. Gives up after
/// `within`, if given and the group hasn't shown up by then; the engine
/// bounds the wait otherwise.
async fn wait_up(name: Option<&str>, within: Option<Duration>, undo: &mut Undo) -> Option<Up> {
    let start = Instant::now();
    let mut seen = false;
    // What requestGroupInfo said last, to log only changes.
    let mut last: Option<Option<String>> = None;
    loop {
        let reported = group().await;
        let now = reported
            .as_ref()
            .map(|g| g.as_ref().map(|g| g.name.clone()));
        if now != last {
            tracing::debug!(
                group = ?now,
                ms = start.elapsed().as_millis() as u64,
                "requestGroupInfo"
            );
            last = now;
        }
        if let Some(Some(group)) = reported
            && name.is_none_or(|name| name == group.name)
        {
            if !seen {
                tracing::debug!(
                    name = %group.name,
                    iface = ?group.iface,
                    freq = ?group.freq,
                    ms = start.elapsed().as_millis() as u64,
                    "the Wi-Fi Direct group is up"
                );
            }
            // From here on, this is the group to take down.
            seen = true;
            undo.steps().group = Some(group.name.clone());
            if let Some(ip) = ipv4_on(group.iface.as_deref()) {
                undo.steps().connecting = false;
                return Some(Up {
                    ip,
                    freq: group.freq,
                });
            }
        }
        if !seen && within.is_some_and(|within| start.elapsed() >= within) {
            return None;
        }
        sleep(POLL).await;
    }
}

/// This phone's IPv4 address on `iface`, or without a name, on a `p2p`
/// interface.
fn ipv4_on(iface: Option<&str>) -> Option<Ipv4Addr> {
    if_addrs::get_if_addrs()
        .ok()?
        .into_iter()
        .find_map(|i| match i.ip() {
            IpAddr::V4(ip) if iface.map_or(i.name.starts_with("p2p"), |name| i.name == name) => {
                Some(ip)
            }
            _ => None,
        })
}

/// A device nearby, as peer discovery shows it.
struct Peer {
    name: String,
    addr: String,
}

/// How the host was told apart from the other peers.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum FoundBy {
    Address,
    Name,
}

/// The host's device address among `peers`: found by its address when the
/// credentials give one, else by its name.
fn find(peers: &[Peer], creds: &LinkCredentials) -> Option<(String, FoundBy)> {
    let by_addr = creds
        .owner_addr
        .as_deref()
        .and_then(|addr| peers.iter().find(|p| p.addr.eq_ignore_ascii_case(addr)))
        .map(|p| (p.addr.clone(), FoundBy::Address));
    let by_name = || {
        creds
            .owner_name
            .as_deref()
            .and_then(|name| peers.iter().find(|p| p.name.eq_ignore_ascii_case(name)))
            .map(|p| (p.addr.clone(), FoundBy::Name))
    };
    by_addr.or_else(by_name)
}

async fn peers() -> Vec<Peer> {
    let Some(mut listener) = ask("Peers", |env, manager, channel, listener| {
        env.call_method(
            manager,
            "requestPeers",
            format!("({CHANNEL}Landroid/net/wifi/p2p/WifiP2pManager$PeerListListener;)V"),
            &[JValue::Object(channel), JValue::Object(listener)],
        )?;
        Ok(())
    }) else {
        return Vec::new();
    };
    let mut peers = Vec::new();
    // With `WifiP2pDevice.status`: 0 connected, 1 invited, 2 failed, 3
    // available, 4 unavailable.
    let mut seen = Vec::new();
    while let Some(event) = listener.next(ANSWER).await {
        if event.code == END_OF_PEERS {
            break;
        }
        if let (Some(name), Some(addr)) = (event.a, event.b) {
            seen.push(format!("{name} {addr} status {}", event.code));
            peers.push(Peer { name, addr });
        }
    }
    tracing::debug!(peers = ?seen, "requestPeers");
    peers
}

/// The group this phone is in, as `requestGroupInfo` tells.
struct Group {
    name: String,
    iface: Option<String>,
    freq: Option<u32>,
}

impl Group {
    /// `None` when there is no group.
    fn reported(event: Event) -> Option<Group> {
        Some(Group {
            name: event.a?,
            iface: event.b,
            freq: u32::try_from(event.code).ok().filter(|f| *f > 0),
        })
    }
}

fn request_group() -> Option<Listener> {
    ask("Group", |env, manager, channel, listener| {
        env.call_method(
            manager,
            "requestGroupInfo",
            format!("({CHANNEL}Landroid/net/wifi/p2p/WifiP2pManager$GroupInfoListener;)V"),
            &[JValue::Object(channel), JValue::Object(listener)],
        )?;
        Ok(())
    })
}

/// The current group, if any; `None` when Wi-Fi Direct didn't answer.
async fn group() -> Option<Option<Group>> {
    request_group()?.next(ANSWER).await.map(Group::reported)
}

fn group_blocking() -> Option<Option<Group>> {
    request_group()?.next_blocking(ANSWER).map(Group::reported)
}

// ---------------------------------------------------------------------------
// Taking links down
// ---------------------------------------------------------------------------

/// What a link has set up so far, so that it all comes down. Each is set
/// before the request it stands for, so an attempt dropped while it waits
/// for the answer still undoes it.
#[derive(Default)]
struct Steps {
    /// The group by its network name, once known. Only a group by this name
    /// is ever removed.
    group: Option<String>,
    /// Pairing: the group's name isn't known until it is up, and whichever
    /// comes up is this attempt's.
    any_group: bool,
    /// A group or a connection was asked for and may still be forming.
    connecting: bool,
    /// Peer discovery is running.
    discovering: bool,
    /// The marker names `group`.
    marker: bool,
}

/// Takes down what its [`Steps`] say: through [`close`](Self::close), or
/// else when dropped, from a thread of its own. While its attempt runs it
/// holds [`OP`], and an attempt dropped halfway hands it to that thread, so
/// its teardown is done before the next attempt starts.
struct Undo {
    steps: Option<Steps>,
    op: Option<OwnedMutexGuard<()>>,
}

impl Undo {
    /// For an attempt, once nothing else is changing Wi-Fi Direct.
    async fn begin() -> Undo {
        let op = match Arc::clone(&OP).try_lock_owned() {
            Ok(op) => op,
            Err(_) => {
                tracing::debug!("waiting for an earlier Wi-Fi Direct change to finish");
                Arc::clone(&OP).lock_owned().await
            }
        };
        Undo {
            steps: None,
            op: Some(op),
        }
    }

    fn steps(&mut self) -> &mut Steps {
        self.steps.get_or_insert_default()
    }

    /// The attempt is up: let others change Wi-Fi Direct until the link is
    /// taken down.
    fn link(mut self, up: Up) -> Link {
        self.op = None;
        Link { undo: self, up }
    }

    /// Take it all down now, for an attempt that failed.
    async fn run(mut self) {
        let op = self.op.take();
        if let Some(steps) = self.steps.take() {
            let _ = tauri::async_runtime::spawn_blocking(move || {
                take_down(steps);
                drop(op);
            })
            .await;
        }
    }

    fn close(mut self) -> BoxFut<'static, ()> {
        let steps = self.steps.take();
        Box::pin(async move {
            if let Some(steps) = steps {
                let _ = tauri::async_runtime::spawn_blocking(move || take_down_alone(steps)).await;
            }
        })
    }
}

impl Drop for Undo {
    fn drop(&mut self) {
        if let Some(steps) = self.steps.take() {
            let op = self.op.take();
            thread::spawn(move || match op {
                Some(_op) => take_down(steps),
                None => take_down_alone(steps),
            });
        }
    }
}

/// [`take_down`] once nothing else is changing Wi-Fi Direct.
fn take_down_alone(steps: Steps) {
    let _op = OP.blocking_lock();
    take_down(steps);
}

/// Stop what `steps` started, and remove the group they name if it is the
/// current one or comes up shortly. Blocks, since it also runs where
/// nothing async does, and returns once Wi-Fi Direct answered every call.
fn take_down(steps: Steps) {
    let start = Instant::now();
    if steps.discovering {
        act_blocking("stopPeerDiscovery");
    }
    // Answers BUSY when nothing is forming.
    let called_off = steps.connecting && act_blocking("cancelConnect") == Some(ACCEPTED);
    let mut gone = remove_group(&steps, steps.connecting && !called_off);
    if called_off {
        // A connection that failed to form sets Android searching again by
        // itself, which holds up the next attempt's scans.
        thread::sleep(SETTLE);
        act_blocking("stopPeerDiscovery");
        act_blocking("cancelConnect");
        // Android says a request was called off even when the group it
        // asked for still comes up.
        gone = remove_group(&steps, false) && gone;
    }
    // A group that may still be up keeps its marker, for the next start;
    // so does one whose request was called off, since it can still come up
    // after the checks above, and the next start removes it then.
    if let Some(name) = &steps.group
        && steps.marker
        && gone
        && !called_off
    {
        clear_marker(name);
    }
    tracing::debug!(
        group = ?steps.group,
        called_off,
        gone,
        ms = start.elapsed().as_millis() as u64,
        "took Wi-Fi Direct down"
    );
}

/// Remove this attempt's group if it is up, after waiting up to [`SETTLE`]
/// for one that may still be `forming`. `false` when it may still be up.
fn remove_group(steps: &Steps, forming: bool) -> bool {
    if steps.group.is_none() && !steps.any_group {
        return true;
    }
    let by = Instant::now() + if forming { SETTLE } else { Duration::ZERO };
    loop {
        match group_blocking() {
            Some(Some(group)) if steps.group.as_ref().is_none_or(|name| *name == group.name) => {
                tracing::debug!(name = %group.name, "removing the Wi-Fi Direct group");
                return remove_blocking();
            }
            // Another app's.
            Some(Some(_)) => return true,
            Some(None) if Instant::now() < by => thread::sleep(POLL),
            Some(None) => return true,
            None => return false,
        }
    }
}

fn remove_blocking() -> bool {
    let mut retries = 0;
    loop {
        match act_blocking("removeGroup") {
            Some(ACCEPTED) => return true,
            Some(BUSY) if retries < BUSY_RETRIES => {
                retries += 1;
                thread::sleep(Duration::from_millis(500));
            }
            reason => {
                tracing::warn!(?reason, "could not remove the Wi-Fi Direct group");
                return false;
            }
        }
    }
}

// ---------------------------------------------------------------------------
// The marker
// ---------------------------------------------------------------------------

/// Names the group this phone hosts. Written before the group is asked for,
/// so that the next start takes it down if the app ended first.
#[derive(Serialize, Deserialize)]
struct Marker {
    network_name: String,
}

fn marker_path() -> Option<PathBuf> {
    static PATH: OnceLock<Option<PathBuf>> = OnceLock::new();
    PATH.get_or_init(|| {
        with_env("app files directory", |env, ctx| {
            let dir = env
                .call_method(ctx, "getFilesDir", "()Ljava/io/File;", &[])?
                .l()?;
            let path = env
                .call_method(&dir, "getAbsolutePath", "()Ljava/lang/String;", &[])?
                .l()?;
            let path = String::from(env.get_string(&JString::from(path))?);
            Ok(PathBuf::from(path).join("direct-marker.json"))
        })
    })
    .clone()
}

fn read_marker() -> Option<String> {
    let json = std::fs::read(marker_path()?).ok()?;
    serde_json::from_slice::<Marker>(&json)
        .ok()
        .map(|m| m.network_name)
}

fn write_marker(name: &str) -> io::Result<()> {
    let path = marker_path().ok_or_else(|| io::Error::other("no files directory"))?;
    let json = serde_json::to_vec(&Marker {
        network_name: name.into(),
    })?;
    std::fs::write(path, json)
}

/// Delete the marker if it still names `name`.
fn clear_marker(name: &str) {
    if read_marker().as_deref() == Some(name)
        && let Some(path) = marker_path()
    {
        let _ = std::fs::remove_file(path);
    }
}

// ---------------------------------------------------------------------------
// Permission
// ---------------------------------------------------------------------------

/// What `need` takes. Direct links need Nearby devices from Android 13, fine
/// location (asked together with coarse, as Android 12 requires) before.
/// Bluetooth needs scanning and advertising from Android 12, which belong to
/// the same Nearby devices group, and fine location for scanning before.
fn permissions(env: &mut JNIEnv, need: Need) -> jni::errors::Result<&'static [&'static str]> {
    let sdk = sdk(env)?;
    Ok(match need {
        Need::WifiDirect if sdk >= 33 => &["android.permission.NEARBY_WIFI_DEVICES"],
        Need::Bluetooth if sdk >= 31 => &[
            "android.permission.BLUETOOTH_SCAN",
            "android.permission.BLUETOOTH_ADVERTISE",
        ],
        _ => &[
            "android.permission.ACCESS_FINE_LOCATION",
            "android.permission.ACCESS_COARSE_LOCATION",
        ],
    })
}

/// What `need` can do more with, asked along with what it takes but not
/// needed to use it. Bluetooth connects from Android 12 for the GATT server
/// a PC that can't advertise writes to, in the same Nearby devices group;
/// before, installing grants it.
fn extras(env: &mut JNIEnv, need: Need) -> jni::errors::Result<&'static [&'static str]> {
    let sdk = sdk(env)?;
    Ok(match need {
        Need::Bluetooth if sdk >= 31 => &["android.permission.BLUETOOTH_CONNECT"],
        _ => &[],
    })
}

/// Whether the extras `need` can do more with are granted.
pub(crate) fn extras_granted(
    env: &mut JNIEnv,
    ctx: &JObject,
    need: Need,
) -> jni::errors::Result<bool> {
    for p in extras(env, need)? {
        if !has(env, ctx, p)? {
            return Ok(false);
        }
    }
    Ok(true)
}

/// Whether something `need` can do more with isn't granted.
pub(crate) fn extras_missing(need: Need) -> bool {
    with_env("permission", |env, ctx| extras_granted(env, ctx, need)) == Some(false)
}

fn has(env: &mut JNIEnv, ctx: &JObject, permission: &str) -> jni::errors::Result<bool> {
    let permission = env.new_string(permission)?;
    let state = env
        .call_method(
            ctx,
            "checkSelfPermission",
            "(Ljava/lang/String;)I",
            &[JValue::Object(&permission)],
        )?
        .i()?;
    // PERMISSION_GRANTED
    Ok(state == 0)
}

/// Whether what `need` takes is granted. For location, fine is what counts.
fn granted(env: &mut JNIEnv, ctx: &JObject, need: Need) -> jni::errors::Result<bool> {
    let permissions = permissions(env, need)?;
    if permissions[0] == "android.permission.ACCESS_FINE_LOCATION" {
        return has(env, ctx, permissions[0]);
    }
    for p in permissions {
        if !has(env, ctx, p)? {
            return Ok(false);
        }
    }
    Ok(true)
}

/// Show the system's permission prompt, if Rusp is on screen. Returns the
/// activity, to tell when the prompt is gone.
async fn prompt() -> Option<GlobalRef> {
    let window = APP.get()?.get_webview_window("main")?;
    let (tx, rx) = oneshot::channel();
    window
        .with_webview(move |webview| {
            webview.jni_handle().exec(move |env, activity, _webview| {
                let shown = show_prompt(env, activity);
                if let Err(e) = &shown {
                    let _ = env.exception_clear();
                    tracing::warn!("could not ask for the Wi-Fi Direct permission: {e}");
                }
                let _ = tx.send(shown.ok().flatten());
            });
        })
        .ok()?;
    timeout(ANSWER, rx).await.ok()?.ok()?
}

fn show_prompt(env: &mut JNIEnv, activity: &JObject) -> jni::errors::Result<Option<GlobalRef>> {
    // Never from the background.
    if !env
        .call_method(activity, "hasWindowFocus", "()Z", &[])?
        .z()?
    {
        return Ok(None);
    }
    let mut missing: Vec<&str> = Vec::new();
    for need in [Need::WifiDirect, Need::Bluetooth] {
        let wanted = [permissions(env, need)?, extras(env, need)?];
        for &p in wanted.iter().flat_map(|w| w.iter()) {
            if !missing.contains(&p) && !has(env, activity, p)? {
                missing.push(p);
            }
        }
    }
    if missing.is_empty() {
        return Ok(None);
    }
    let permissions = missing;
    let array = env.new_object_array(
        permissions.len() as i32,
        "java/lang/String",
        JObject::null(),
    )?;
    for (i, permission) in permissions.iter().enumerate() {
        let permission = env.new_string(permission)?;
        env.set_object_array_element(&array, i as i32, permission)?;
    }
    env.call_method(
        activity,
        "requestPermissions",
        "([Ljava/lang/String;I)V",
        &[
            JValue::Object(array.as_ref()),
            JValue::Int(PERMISSION_REQUEST),
        ],
    )?;
    Ok(Some(env.new_global_ref(activity)?))
}

/// Wait for the prompt to go: once it has taken the focus from `activity`
/// and given it back.
async fn answer(activity: &GlobalRef) -> Prompted {
    let start = Instant::now();
    let mut shown = false;
    loop {
        sleep(Duration::from_millis(250)).await;
        let focused = with_env("window focus", |env, _| {
            env.call_method(activity, "hasWindowFocus", "()Z", &[])?.z()
        });
        match focused {
            Some(false) => shown = true,
            Some(true) if shown => {
                // Let the answer land.
                sleep(Duration::from_millis(250)).await;
                return Prompted::Answered;
            }
            _ => {}
        }
        let waited = start.elapsed();
        // Never shown: Android answered by itself.
        if !shown && waited >= PROMPT_SHOWS {
            return Prompted::Answered;
        }
        if waited >= PROMPT_LIMIT {
            return Prompted::Ignored;
        }
    }
}

// ---------------------------------------------------------------------------
// WifiP2pManager over JNI
// ---------------------------------------------------------------------------

const CHANNEL: &str = "Landroid/net/wifi/p2p/WifiP2pManager$Channel;";
const CONFIG: &str = "Landroid/net/wifi/p2p/WifiP2pConfig;";
const ACTION_LISTENER: &str = "Landroid/net/wifi/p2p/WifiP2pManager$ActionListener;";
const BUILDER: &str = "android/net/wifi/p2p/WifiP2pConfig$Builder";

/// The app's `WifiP2pManager` and its channel, made on first use and again
/// after the framework drops the channel.
struct P2p {
    manager: GlobalRef,
    channel: GlobalRef,
    /// The token of the channel's `Lost` listener.
    lost: i64,
}

static P2P: Mutex<Option<P2p>> = Mutex::new(None);

/// What a `DirectLink.kt` listener reported.
struct Event {
    code: i32,
    a: Option<String>,
    b: Option<String>,
}

static LISTENERS: LazyLock<Mutex<HashMap<i64, mpsc::UnboundedSender<Event>>>> =
    LazyLock::new(Default::default);
static NEXT_TOKEN: AtomicI64 = AtomicI64::new(1);
/// `DirectLink.kt`'s classes, loaded once through the app's class loader:
/// threads attached from Rust only see the system's.
static CLASSES: Mutex<Vec<(&'static str, GlobalRef)>> = Mutex::new(Vec::new());

/// Every callback of `DirectLink.kt`'s listeners, on the main thread.
#[unsafe(no_mangle)]
pub extern "system" fn Java_dev_rusp_app_DirectLink_onEvent<'l>(
    mut env: JNIEnv<'l>,
    _class: JClass<'l>,
    token: jlong,
    kind: jint,
    code: jint,
    a: JString<'l>,
    b: JString<'l>,
) {
    if kind == LOST {
        tracing::info!("the Wi-Fi Direct framework dropped its channel");
        if let Ok(mut p2p) = P2P.lock()
            && p2p.as_ref().is_some_and(|p2p| p2p.lost == token)
        {
            *p2p = None;
        }
        return;
    }
    let mut text = |s: &JString| {
        if s.is_null() {
            None
        } else {
            env.get_string(s).ok().map(String::from)
        }
    };
    let event = Event {
        code,
        a: text(&a),
        b: text(&b),
    };
    // An exception left pending would surface in the framework's callback.
    if env.exception_check().unwrap_or(false) {
        let _ = env.exception_clear();
    }
    let tx = LISTENERS
        .lock()
        .ok()
        .and_then(|listeners| listeners.get(&token).cloned());
    if let Some(tx) = tx {
        let _ = tx.send(event);
    }
}

/// The reports of one listener object.
struct Listener {
    token: i64,
    rx: mpsc::UnboundedReceiver<Event>,
}

impl Listener {
    async fn next(&mut self, within: Duration) -> Option<Event> {
        timeout(within, self.rx.recv()).await.ok().flatten()
    }

    fn next_blocking(&mut self, within: Duration) -> Option<Event> {
        let start = Instant::now();
        loop {
            match self.rx.try_recv() {
                Ok(event) => return Some(event),
                Err(mpsc::error::TryRecvError::Empty) if start.elapsed() < within => {
                    thread::sleep(Duration::from_millis(20));
                }
                Err(_) => return None,
            }
        }
    }
}

impl Drop for Listener {
    fn drop(&mut self) {
        if let Ok(mut listeners) = LISTENERS.lock() {
            listeners.remove(&self.token);
        }
    }
}

/// A `WifiP2pConfig` to build.
enum Config<'c> {
    /// A group by name and passphrase, on `channel`.
    Group {
        ssid: &'c str,
        passphrase: &'c str,
        channel: Channel,
    },
    /// Push-button WPS with the device at `addr`, as a client.
    Pair { addr: &'c str },
}

impl Config<'_> {
    /// What the config asks for, without its passphrase, for the log.
    fn describe(&self) -> String {
        match self {
            Config::Group { ssid, channel, .. } => format!("{ssid} on {channel:?}"),
            Config::Pair { addr } => format!("push button with {addr}"),
        }
    }
}

/// Where a group runs, or where a joiner looks for it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Channel {
    Freq(u32),
    /// `GROUP_OWNER_BAND_2GHZ` (1) or `_5GHZ` (2).
    Band(i32),
    Auto,
}

impl Channel {
    fn of(freq: Option<u32>, band: Band) -> Channel {
        match (freq, band) {
            (Some(freq), _) => Channel::Freq(freq),
            (None, Band::TwoGhz) => Channel::Band(1),
            (None, Band::FiveGhz) => Channel::Band(2),
            _ => Channel::Auto,
        }
    }

    /// Where to host the group of `plan`, in turn: on its channel, on its
    /// band, then on any. Not on any when a PC leaves its Wi-Fi for the
    /// group: its user was told 5 GHz, and the engine won't use it on
    /// 2.4 GHz.
    fn for_host(plan: &DirectPlan) -> Vec<Channel> {
        let mut tries: Vec<Channel> = plan.freq_mhz.map(Channel::Freq).into_iter().collect();
        let band = Channel::of(None, plan.band);
        if band != Channel::Auto {
            tries.push(band);
        }
        if !plan.leaves || tries.is_empty() {
            tries.push(Channel::Auto);
        }
        tries
    }

    /// Where to look for the host's group, in turn: where the host said it
    /// is, then everywhere.
    fn for_join(creds: &LinkCredentials) -> Vec<Channel> {
        let hint = Channel::of(creds.freq_mhz, creds.band);
        let mut tries = vec![hint];
        if hint != Channel::Auto {
            tries.push(Channel::Auto);
        }
        tries
    }
}

fn band(freq: u32) -> Band {
    match freq {
        2400..=2500 => Band::TwoGhz,
        4900..=5900 => Band::FiveGhz,
        5925..=7125 => Band::SixGhz,
        _ => Band::Auto,
    }
}

/// Run `method` until Wi-Fi Direct accepts it, retrying while it is busy.
/// `Err` holds why it didn't, or `None` when it didn't answer.
async fn act(
    method: &'static str,
    config: Option<&Config<'_>>,
) -> std::result::Result<(), Option<i32>> {
    let mut retries = 0;
    loop {
        match call(method, config).await {
            Some(ACCEPTED) => return Ok(()),
            Some(BUSY) if retries < BUSY_RETRIES => {
                retries += 1;
                sleep(Duration::from_secs(1)).await;
            }
            reason => return Err(reason),
        }
    }
}

/// Run `method` once: the answer, or `None` when there was none.
async fn call(method: &'static str, config: Option<&Config<'_>>) -> Option<i32> {
    let started = Instant::now();
    let answer = match start(method, config) {
        Some(mut listener) => listener.next(ANSWER).await.map(|event| event.code),
        None => None,
    };
    logged(method, config, answer, started);
    answer
}

/// [`call`] for teardown, which blocks.
fn act_blocking(method: &'static str) -> Option<i32> {
    let started = Instant::now();
    let answer = start(method, None).and_then(|mut l| l.next_blocking(ANSWER).map(|e| e.code));
    logged(method, None, answer, started);
    answer
}

/// Log a call, its answer and how long that took.
fn logged(method: &str, config: Option<&Config<'_>>, answer: Option<i32>, started: Instant) {
    tracing::debug!(
        method,
        config = %config.map(Config::describe).unwrap_or_default(),
        answer = said(answer),
        code = ?answer,
        ms = started.elapsed().as_millis() as u64,
        "Wi-Fi Direct call"
    );
}

/// An `ActionListener` answer, for the log.
fn said(answer: Option<i32>) -> &'static str {
    match answer {
        Some(ACCEPTED) => "accepted",
        Some(ERROR) => "error",
        Some(UNSUPPORTED) => "unsupported",
        Some(BUSY) => "busy",
        Some(_) => "refused",
        None => "no answer",
    }
}

/// What to tell people when Wi-Fi Direct turned a request down.
fn refused(reason: Option<i32>, failed: &str) -> Error {
    Error::Input(match reason {
        Some(BUSY) => BUSY_TEXT.into(),
        Some(UNSUPPORTED) => "this phone's Wi-Fi Direct can't do that".into(),
        None => "Wi-Fi Direct didn't answer".into(),
        Some(_) => failed.into(),
    })
}

/// Call `method(channel, [config,] listener)` on the manager.
fn start(method: &'static str, config: Option<&Config>) -> Option<Listener> {
    ask("Action", |env, manager, channel, listener| {
        match config {
            Some(config) => {
                let config = build(env, config)?;
                env.call_method(
                    manager,
                    method,
                    format!("({CHANNEL}{CONFIG}{ACTION_LISTENER})V"),
                    &[
                        JValue::Object(channel),
                        JValue::Object(&config),
                        JValue::Object(listener),
                    ],
                )?;
            }
            None => {
                env.call_method(
                    manager,
                    method,
                    format!("({CHANNEL}{ACTION_LISTENER})V"),
                    &[JValue::Object(channel), JValue::Object(listener)],
                )?;
            }
        }
        Ok(())
    })
}

/// Call the manager with a new `DirectLink.<class>` listener for its
/// answer: `call` gets the manager, the channel and the listener.
fn ask(
    class: &'static str,
    call: impl FnOnce(&mut JNIEnv, &JObject, &JObject, &JObject) -> jni::errors::Result<()>,
) -> Option<Listener> {
    with_env("Wi-Fi Direct", |env, ctx| {
        let (manager, channel) = p2p(env, ctx)?;
        let class = load(env, ctx, class)?;
        let token = NEXT_TOKEN.fetch_add(1, Ordering::Relaxed);
        let (tx, rx) = mpsc::unbounded_channel();
        LISTENERS.lock().unwrap().insert(token, tx);
        // Unregisters again if the call fails.
        let listener = Listener { token, rx };
        let object = env.new_object(&class, "(J)V", &[JValue::Long(token)])?;
        call(env, manager.as_obj(), channel.as_obj(), &object)?;
        Ok(listener)
    })
}

fn p2p(env: &mut JNIEnv, ctx: &JObject) -> jni::errors::Result<(GlobalRef, GlobalRef)> {
    let mut p2p = P2P.lock().unwrap();
    if let Some(p2p) = &*p2p {
        return Ok((p2p.manager.clone(), p2p.channel.clone()));
    }
    let manager = system_service(env, ctx, "wifip2p")?;
    if manager.is_null() {
        return Err(jni::errors::Error::NullPtr("WifiP2pManager"));
    }
    let looper = env
        .call_static_method(
            "android/os/Looper",
            "getMainLooper",
            "()Landroid/os/Looper;",
            &[],
        )?
        .l()?;
    let lost = NEXT_TOKEN.fetch_add(1, Ordering::Relaxed);
    let class = load(env, ctx, "Lost")?;
    let listener = env.new_object(&class, "(J)V", &[JValue::Long(lost)])?;
    let channel = env
        .call_method(
            &manager,
            "initialize",
            "(Landroid/content/Context;Landroid/os/Looper;Landroid/net/wifi/p2p/WifiP2pManager$ChannelListener;)Landroid/net/wifi/p2p/WifiP2pManager$Channel;",
            &[
                JValue::Object(ctx),
                JValue::Object(&looper),
                JValue::Object(&listener),
            ],
        )?
        .l()?;
    // Wi-Fi Direct isn't running.
    if channel.is_null() {
        return Err(jni::errors::Error::NullPtr("WifiP2pManager.Channel"));
    }
    let made = P2p {
        manager: env.new_global_ref(manager)?,
        channel: env.new_global_ref(channel)?,
        lost,
    };
    let refs = (made.manager.clone(), made.channel.clone());
    *p2p = Some(made);
    Ok(refs)
}

pub(crate) fn load(
    env: &mut JNIEnv,
    ctx: &JObject,
    name: &'static str,
) -> jni::errors::Result<GlobalRef> {
    let mut classes = CLASSES.lock().unwrap();
    if let Some((_, class)) = classes.iter().find(|(n, _)| *n == name) {
        return Ok(class.clone());
    }
    let loader = env
        .call_method(ctx, "getClassLoader", "()Ljava/lang/ClassLoader;", &[])?
        .l()?;
    let full = env.new_string(format!("dev.rusp.app.DirectLink${name}"))?;
    let class = env
        .call_method(
            &loader,
            "loadClass",
            "(Ljava/lang/String;)Ljava/lang/Class;",
            &[JValue::Object(&full)],
        )?
        .l()?;
    let class = env.new_global_ref(class)?;
    classes.push((name, class.clone()));
    Ok(class)
}

fn build<'a>(env: &mut JNIEnv<'a>, config: &Config) -> jni::errors::Result<JObject<'a>> {
    match *config {
        Config::Group {
            ssid,
            passphrase,
            channel,
        } => {
            let ssid = env.new_string(ssid)?;
            let passphrase = env.new_string(passphrase)?;
            let builder = env.new_object(BUILDER, "()V", &[])?;
            chain(
                env,
                &builder,
                "setNetworkName",
                "Ljava/lang/String;",
                JValue::Object(&ssid),
            )?;
            chain(
                env,
                &builder,
                "setPassphrase",
                "Ljava/lang/String;",
                JValue::Object(&passphrase),
            )?;
            match channel {
                Channel::Freq(freq) => chain(
                    env,
                    &builder,
                    "setGroupOperatingFrequency",
                    "I",
                    JValue::Int(freq as i32),
                )?,
                Channel::Band(band) => chain(
                    env,
                    &builder,
                    "setGroupOperatingBand",
                    "I",
                    JValue::Int(band),
                )?,
                Channel::Auto => {}
            }
            chain(env, &builder, "enablePersistentMode", "Z", JValue::Bool(0))?;
            env.call_method(&builder, "build", format!("(){CONFIG}"), &[])?
                .l()
        }
        Config::Pair { addr } => pair_config(env, addr),
    }
}

/// Push-button WPS with the device at `addr`, as a client (group owner
/// intent 0). The builder takes a device address alone and keeps the group
/// from being saved; failing that, the plain config is marked temporary
/// where that hidden field is reachable, and otherwise Android saves the
/// group.
fn pair_config<'a>(env: &mut JNIEnv<'a>, addr: &str) -> jni::errors::Result<JObject<'a>> {
    let config = match built_pair_config(env, addr) {
        Ok(config) => config,
        Err(e) => {
            env.exception_clear()?;
            tracing::debug!("pairing with a plain Wi-Fi Direct config: {e}");
            let config = env.new_object("android/net/wifi/p2p/WifiP2pConfig", "()V", &[])?;
            let addr = env.new_string(addr)?;
            env.set_field(
                &config,
                "deviceAddress",
                "Ljava/lang/String;",
                JValue::Object(&addr),
            )?;
            // WifiP2pGroup.NETWORK_ID_TEMPORARY
            if env
                .set_field(&config, "netId", "I", JValue::Int(-1))
                .is_err()
            {
                env.exception_clear()?;
            }
            config
        }
    };
    let wps = env
        .get_field(&config, "wps", "Landroid/net/wifi/WpsInfo;")?
        .l()?;
    // WpsInfo.PBC
    env.set_field(&wps, "setup", "I", JValue::Int(0))?;
    env.set_field(&config, "groupOwnerIntent", "I", JValue::Int(0))?;
    Ok(config)
}

fn built_pair_config<'a>(env: &mut JNIEnv<'a>, addr: &str) -> jni::errors::Result<JObject<'a>> {
    let addr = env.new_string(addr)?;
    let mac = env
        .call_static_method(
            "android/net/MacAddress",
            "fromString",
            "(Ljava/lang/String;)Landroid/net/MacAddress;",
            &[JValue::Object(&addr)],
        )?
        .l()?;
    let builder = env.new_object(BUILDER, "()V", &[])?;
    chain(
        env,
        &builder,
        "setDeviceAddress",
        "Landroid/net/MacAddress;",
        JValue::Object(&mac),
    )?;
    chain(env, &builder, "enablePersistentMode", "Z", JValue::Bool(0))?;
    env.call_method(&builder, "build", format!("(){CONFIG}"), &[])?
        .l()
}

/// Call a `WifiP2pConfig.Builder` setter taking one argument of JNI type
/// `arg`.
fn chain(
    env: &mut JNIEnv,
    builder: &JObject,
    method: &str,
    arg: &str,
    value: JValue,
) -> jni::errors::Result<()> {
    env.call_method(builder, method, format!("({arg})L{BUILDER};"), &[value])?;
    Ok(())
}
