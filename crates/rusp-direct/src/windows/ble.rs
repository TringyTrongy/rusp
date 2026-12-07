//! Windows: Nearby's Bluetooth LE radio, through WinRT.
//!
//! A `BluetoothLEAdvertisementPublisher` advertises the manufacturer data,
//! and a passive `BluetoothLEAdvertisementWatcher` filtered on the company
//! id hears others. No permission is needed. The watcher scans as often as
//! the adapter lets it while something waits on it, so phones are heard at
//! once: the Send screen or a send waiting on an answer, the first
//! [`FAST_FOR`] after it starts or hears a device new to it, and the writes
//! carrying the advert to a phone. Otherwise, and always while this PC
//! sends or receives, it leaves room for Wi-Fi, which shares the radio.
//!
//! Advertising needs an adapter that supports the peripheral role, and
//! Windows aborts every advert on some that claim to (a MediaTek MT7922).
//! Once the publisher fails, the advert is written to the phones running
//! Rusp that the watcher hears instead ([`write`]): only they find the PC
//! then, which [`Radio::advert_limited`] says. The publisher is tried again
//! every [`RETRY_PUBLISHER`] while the writes go on, and once one has
//! advertised that long the writes stop. An advert Windows stops because
//! Bluetooth or advertising is turned off isn't written: it is advertised
//! again once it can be, as [`Radio::advert_stopped`] has it.

mod write;

use std::collections::HashMap;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use rusp_core::nearby::advert::{Advert, COMPANY_ID, MAGIC};
use rusp_core::nearby::{Radio, RadioState};
use rusp_core::{Error, Result};
use tokio::sync::mpsc;
use windows::Devices::Bluetooth::Advertisement::{
    BluetoothLEAdvertisementPublisher, BluetoothLEAdvertisementPublisherStatus,
    BluetoothLEAdvertisementPublisherStatusChangedEventArgs,
    BluetoothLEAdvertisementReceivedEventArgs, BluetoothLEAdvertisementScanParameters,
    BluetoothLEAdvertisementType, BluetoothLEAdvertisementWatcher,
    BluetoothLEAdvertisementWatcherStatus, BluetoothLEManufacturerData, BluetoothLEScanningMode,
};
use windows::Devices::Bluetooth::{BluetoothAdapter, BluetoothAddressType, BluetoothError};
use windows::Devices::Radios::RadioState as WinRadioState;
use windows::Foundation::TypedEventHandler;
use windows::Storage::Streams::{DataReader, DataWriter};
use windows::core::Ref;

use self::write::Writes;

const OFF: &str = "Bluetooth is off";
const NONE: &str = "This PC has no Bluetooth LE";
/// How long a look at the adapter is trusted.
const STATE_FOR: Duration = Duration::from_secs(5);
/// A publisher that failed isn't tried again sooner, and one tried again is
/// trusted after advertising that long.
const RETRY_PUBLISHER: Duration = Duration::from_secs(60);
/// Set to anything, the PC acts as if it can't advertise, so the writes
/// carry the advert: a way to test them on a PC whose adapter advertises.
const NO_ADVERT_VAR: &str = "RUSP_NO_BLE_ADVERT";
/// How long the watcher scans at full pace after it starts or hears a
/// device new to it, with nothing else waiting on it.
const FAST_FOR: Duration = Duration::from_secs(30);
/// The most devices [`Fresh`] keeps track of before forgetting old ones.
const MAX_FRESH: usize = 64;

/// Whether [`NO_ADVERT_VAR`] is set.
fn advert_turned_off() -> bool {
    static OFF: std::sync::OnceLock<bool> = std::sync::OnceLock::new();
    *OFF.get_or_init(|| std::env::var_os(NO_ADVERT_VAR).is_some())
}

/// What the adapter can do, as last looked at.
#[derive(Clone)]
struct Seen {
    state: RadioState,
    advertises: bool,
    at: Instant,
}

pub(crate) struct WinRadio {
    seen: Mutex<Option<Seen>>,
    publisher: Mutex<Option<BluetoothLEAdvertisementPublisher>>,
    /// Hands the advert to the phones heard, once the publisher failed.
    writes: Arc<Writes>,
    watcher: Mutex<Option<Watching>>,
    /// This PC sends or receives, as its advert says: the watcher leaves
    /// the radio to Wi-Fi meanwhile.
    busy: AtomicBool,
    /// Something waits to hear devices, as Nearby says on each refresh.
    listening: AtomicBool,
    /// The devices heard lately, for how long to scan at full pace.
    fresh: Arc<Mutex<Fresh>>,
}

/// The devices the watcher heard lately, and until when it scans at full
/// pace for them.
#[derive(Default)]
struct Fresh {
    /// When each was last heard, by address.
    heard: HashMap<u64, Instant>,
    until: Option<Instant>,
}

impl Fresh {
    /// The watcher starts at `now`.
    fn starting(&mut self, now: Instant) {
        self.until = Some(now + FAST_FOR);
    }

    /// A Rusp advert from `addr` at `now`. A device not heard for
    /// [`FAST_FOR`] is new: someone may be about to use it.
    fn heard(&mut self, addr: u64, now: Instant) {
        let last = self.heard.insert(addr, now);
        if last.is_none_or(|t| now.saturating_duration_since(t) >= FAST_FOR) {
            self.until = Some(now + FAST_FOR);
        }
        if self.heard.len() > MAX_FRESH {
            self.heard
                .retain(|_, t| now.saturating_duration_since(*t) < FAST_FOR);
        }
    }

    fn fast(&self, now: Instant) -> bool {
        self.until.is_some_and(|t| now < t)
    }
}

/// A watcher hearing adverts.
struct Watching {
    watcher: BluetoothLEAdvertisementWatcher,
    token: i64,
    heard: mpsc::UnboundedSender<Vec<u8>>,
    /// It was asked to scan as often as the adapter lets it.
    fast: bool,
}

impl Watching {
    fn stop(self) {
        let _ = self.watcher.Stop();
        let _ = self.watcher.RemoveReceived(self.token);
    }

    /// Whether Windows stopped it, as it does when Bluetooth is turned off
    /// or the PC sleeps.
    fn stopped(&self) -> bool {
        matches!(
            self.watcher.Status(),
            Ok(BluetoothLEAdvertisementWatcherStatus::Aborted
                | BluetoothLEAdvertisementWatcherStatus::Stopped)
        )
    }
}

/// The PC's radio, or `None` without a Bluetooth LE adapter.
pub(crate) fn radio() -> Option<WinRadio> {
    let r = WinRadio {
        seen: Mutex::default(),
        publisher: Mutex::default(),
        writes: Writes::new(),
        watcher: Mutex::default(),
        busy: AtomicBool::new(false),
        listening: AtomicBool::new(false),
        fresh: Arc::default(),
    };
    (r.look().state != RadioState::Unavailable(NONE.into())).then_some(r)
}

impl WinRadio {
    fn look(&self) -> Seen {
        let mut seen = self.seen.lock().unwrap();
        if let Some(s) = seen.as_ref().filter(|s| s.at.elapsed() < STATE_FOR) {
            return s.clone();
        }
        let fresh = adapter_state();
        *seen = Some(fresh.clone());
        fresh
    }

    /// Look at the adapter now, whatever was seen before.
    fn look_again(&self) -> Seen {
        self.seen.lock().unwrap().take();
        self.look()
    }

    /// Start publisher number `n` advertising `data`. Windows may still
    /// abort it, which falls back to the writes.
    fn publish(
        &self,
        data: &[u8],
        n: u64,
    ) -> windows::core::Result<BluetoothLEAdvertisementPublisher> {
        let p = BluetoothLEAdvertisementPublisher::new()?;
        let md = BluetoothLEManufacturerData::new()?;
        md.SetCompanyId(COMPANY_ID)?;
        let w = DataWriter::new()?;
        w.WriteBytes(data)?;
        md.SetData(&w.DetachBuffer()?)?;
        p.Advertisement()?.ManufacturerData()?.Append(&md)?;
        let writes = Arc::clone(&self.writes);
        p.StatusChanged(&TypedEventHandler::new(
            move |_: Ref<BluetoothLEAdvertisementPublisher>,
                  args: Ref<BluetoothLEAdvertisementPublisherStatusChangedEventArgs>| {
                let args = args.ok()?;
                match args.Status()? {
                    BluetoothLEAdvertisementPublisherStatus::Started => writes.advertising(n),
                    BluetoothLEAdvertisementPublisherStatus::Aborted => {
                        let e = args.Error()?;
                        if turned_off(e) {
                            writes.turned_off(n, aborted(e));
                        } else {
                            writes.fall_back(Some(n), aborted(e));
                        }
                    }
                    _ => {}
                }
                Ok(())
            },
        ))?;
        p.Start()?;
        Ok(p)
    }

    /// Start publisher `n` advertising `data`, in place of `publisher`.
    /// If it can't, the writes carry the advert, unless Bluetooth was
    /// turned off meanwhile.
    fn start(
        &self,
        publisher: &mut Option<BluetoothLEAdvertisementPublisher>,
        data: &[u8],
        n: u64,
    ) -> Result<()> {
        match self.publish(data, n) {
            Ok(p) => {
                *publisher = Some(p);
                Ok(())
            }
            Err(e) => {
                tracing::debug!("Bluetooth advertising failed: {e}");
                if self.look_again().state != RadioState::Ready {
                    self.writes.set(None);
                    return Err(Error::Input(OFF.into()));
                }
                self.fall_back("Windows couldn't start advertising".into())
            }
        }
    }

    /// The publisher can't advertise, for `why`: the writes carry the
    /// advert from now on, unless they can't run either.
    fn fall_back(&self, why: String) -> Result<()> {
        if self.writes.fall_back(None, why.clone()) {
            Ok(())
        } else {
            Err(Error::Input(why))
        }
    }

    /// While the writes carry the advert, try the publisher again once it
    /// is due: whatever stopped it may have passed, and the advert may not
    /// change for a long while.
    fn retry(&self) {
        let mut publisher = self.publisher.lock().unwrap();
        let Some(data) = self.writes.retry(RETRY_PUBLISHER, Instant::now()) else {
            return;
        };
        let seen = self.look();
        if seen.state != RadioState::Ready || !seen.advertises {
            return;
        }
        if let Some(p) = publisher.take() {
            let _ = p.Stop();
        }
        tracing::debug!("trying to advertise over Bluetooth again");
        let n = self.writes.publisher();
        let _ = self.start(&mut publisher, &data, n);
    }

    /// Hear adverts into `heard`, scanning as often as the adapter lets it
    /// if `fast`, else leaving room for Wi-Fi. Windows before 11 24H2 scans
    /// at its own pace either way.
    fn watch(
        &self,
        heard: mpsc::UnboundedSender<Vec<u8>>,
        fast: bool,
    ) -> windows::core::Result<Watching> {
        match self.watch_paced(heard.clone(), fast, true) {
            Ok(w) => Ok(w),
            Err(e) => {
                tracing::debug!("Bluetooth scanning at a set pace failed: {e}");
                self.watch_paced(heard, fast, false)
            }
        }
    }

    fn watch_paced(
        &self,
        heard: mpsc::UnboundedSender<Vec<u8>>,
        fast: bool,
        paced: bool,
    ) -> windows::core::Result<Watching> {
        let writes = Arc::clone(&self.writes);
        let fresh = Arc::clone(&self.fresh);
        let w = BluetoothLEAdvertisementWatcher::new()?;
        w.SetScanningMode(BluetoothLEScanningMode::Passive)?;
        if paced {
            let pace = if fast {
                BluetoothLEAdvertisementScanParameters::LowLatency()
            } else {
                BluetoothLEAdvertisementScanParameters::CoexistenceOptimized()
            };
            // Missing before Windows 11 24H2.
            if let Ok(pace) = pace {
                let _ = w.SetScanParameters(&pace);
            }
        }
        let md = BluetoothLEManufacturerData::new()?;
        md.SetCompanyId(COMPANY_ID)?;
        w.AdvertisementFilter()?
            .Advertisement()?
            .ManufacturerData()?
            .Append(&md)?;
        let sender = heard.clone();
        let token = w.Received(&TypedEventHandler::new(
            move |_: Ref<BluetoothLEAdvertisementWatcher>,
                  args: Ref<BluetoothLEAdvertisementReceivedEventArgs>| {
                let args = args.ok()?;
                let ad = args.Advertisement()?;
                let (mut rusp, mut valid, mut presence) = (false, false, false);
                for md in ad.GetManufacturerDataByCompanyId(COMPANY_ID)? {
                    let buf = md.Data()?;
                    let mut bytes = vec![0u8; buf.Length()? as usize];
                    DataReader::FromBuffer(&buf)?.ReadBytes(&mut bytes)?;
                    if bytes.starts_with(&MAGIC) {
                        rusp = true;
                        let decoded = Advert::decode(&bytes);
                        valid |= decoded.is_some();
                        presence |= matches!(decoded, Some(Advert::Presence { .. }));
                        let _ = sender.send(bytes);
                    }
                }
                if !rusp {
                    return Ok(());
                }
                let addr = args.BluetoothAddress()?;
                fresh.lock().unwrap().heard(addr, Instant::now());
                // A phone running Rusp, which takes the advert written
                // to it while this PC can't advertise. One is taken on by
                // its presence advert, and kept while it asks for a link.
                if connectable(args) {
                    if presence {
                        writes.heard(addr, random(args));
                    } else if valid {
                        writes.still_heard(addr);
                    }
                }
                Ok(())
            },
        ))?;
        if let Err(e) = w.Start() {
            let _ = w.RemoveReceived(token);
            return Err(e);
        }
        Ok(Watching {
            watcher: w,
            token,
            heard,
            fast,
        })
    }

    /// Whether to scan at full pace at `now`: never while this PC sends or
    /// receives, else while something waits on it.
    fn fast(&self, now: Instant) -> bool {
        !self.busy.load(Ordering::Relaxed)
            && (self.listening.load(Ordering::Relaxed)
                || self.writes.reaching()
                || self.fresh.lock().unwrap().fast(now))
    }

    /// Scan at the pace wanted now: a watcher at the other pace, or one
    /// Windows stopped, is replaced. The old one stops once the new one
    /// runs.
    fn pace(&self) {
        let fast = self.fast(Instant::now());
        let mut watching = self.watcher.lock().unwrap();
        let Some((heard, stopped)) = watching
            .as_ref()
            .map(|w| (w, w.stopped()))
            .filter(|(w, stopped)| w.fast != fast || *stopped)
            .map(|(w, stopped)| (w.heard.clone(), stopped))
        else {
            return;
        };
        if stopped && self.look().state != RadioState::Ready {
            return;
        }
        tracing::debug!(fast, stopped, "Bluetooth scanning starts again");
        match self.watch(heard, fast) {
            Ok(new) => {
                if let Some(old) = watching.replace(new) {
                    old.stop();
                }
            }
            Err(e) => tracing::debug!("Bluetooth scanning couldn't start again: {e}"),
        }
    }
}

/// Whether `advert` says this PC sends or receives.
fn busy(advert: Option<&[u8]>) -> bool {
    matches!(
        advert.and_then(Advert::decode),
        Some(Advert::Presence { caps, .. }) if caps.busy
    )
}

fn adapter_state() -> Seen {
    let at = Instant::now();
    let looked = (|| -> windows::core::Result<Seen> {
        let adapter = BluetoothAdapter::GetDefaultAsync()?.join()?;
        if !adapter.IsLowEnergySupported()? {
            return Ok(Seen {
                state: RadioState::Unavailable(NONE.into()),
                advertises: false,
                at,
            });
        }
        let on = adapter.GetRadioAsync()?.join()?.State()? == WinRadioState::On;
        Ok(Seen {
            state: if on {
                RadioState::Ready
            } else {
                RadioState::Unavailable(OFF.into())
            },
            advertises: adapter.IsPeripheralRoleSupported()? && !advert_turned_off(),
            at,
        })
    })();
    looked.unwrap_or(Seen {
        state: RadioState::Unavailable(NONE.into()),
        advertises: false,
        at,
    })
}

/// Whether Windows stopped the advert because Bluetooth or advertising is
/// turned off, rather than because the adapter can't advertise.
fn turned_off(e: BluetoothError) -> bool {
    matches!(
        e,
        BluetoothError::RadioNotAvailable
            | BluetoothError::DisabledByPolicy
            | BluetoothError::DisabledByUser
    )
}

/// Why Windows stopped advertising, for the log and the user.
fn aborted(e: BluetoothError) -> String {
    match e {
        BluetoothError::RadioNotAvailable => "Bluetooth is off".into(),
        BluetoothError::DisabledByPolicy | BluetoothError::DisabledByUser => {
            "Bluetooth advertising is turned off on this PC".into()
        }
        BluetoothError::NotSupported => "this PC's Bluetooth can't advertise".into(),
        // Seen with a MediaTek adapter that reports it can advertise, with
        // no other app advertising.
        _ => format!(
            "Windows stopped advertising (Bluetooth error {}); this PC's Bluetooth driver may not support it, or another app may be using it",
            e.0
        ),
    }
}

fn failed(what: &str, e: windows::core::Error) -> Error {
    tracing::debug!("Bluetooth {what} failed: {e}");
    Error::Input(format!("Bluetooth {what} failed"))
}

impl Radio for WinRadio {
    fn state(&self) -> RadioState {
        self.look().state
    }

    fn advertise(&self, data: Option<Vec<u8>>) -> Result<()> {
        self.busy.store(busy(data.as_deref()), Ordering::Relaxed);
        self.pace();
        let mut publisher = self.publisher.lock().unwrap();
        // Unless the one going advertises, a publisher that failed lately
        // would most likely fail again: the writes carry the advert, and
        // the publisher is tried again once due.
        let wait = self.writes.failed_within(RETRY_PUBLISHER);
        if let Some(p) = publisher.take() {
            let _ = p.Stop();
        }
        // What the one stopped says from now on doesn't count.
        let n = self.writes.publisher();
        let Some(data) = data else {
            self.writes.set(None);
            return Ok(());
        };
        let seen = self.look();
        if seen.state != RadioState::Ready {
            self.writes.set(None);
            return Err(Error::Input(OFF.into()));
        }
        self.writes.set(Some(data.clone()));
        if !seen.advertises {
            return self.fall_back(if advert_turned_off() {
                format!("{NO_ADVERT_VAR} is set")
            } else {
                "this PC's Bluetooth can't advertise".into()
            });
        }
        if wait {
            return Ok(());
        }
        self.start(&mut publisher, &data, n)
    }

    fn advert_stopped(&self) -> Option<String> {
        // Asked on each refresh while advertising.
        self.retry();
        self.writes.stopped()
    }

    fn advert_limited(&self) -> Option<String> {
        self.writes.limited()
    }

    fn scan(&self, heard: mpsc::UnboundedSender<Vec<u8>>) -> Result<()> {
        self.stop_scan();
        if self.look().state != RadioState::Ready {
            return Err(Error::Input(OFF.into()));
        }
        let now = Instant::now();
        self.fresh.lock().unwrap().starting(now);
        let started = self
            .watch(heard, self.fast(now))
            .map_err(|e| failed("scanning", e))?;
        *self.watcher.lock().unwrap() = Some(started);
        Ok(())
    }

    fn stop_scan(&self) {
        if let Some(w) = self.watcher.lock().unwrap().take() {
            w.stop();
        }
    }

    fn listening(&self, on: bool) {
        self.listening.store(on, Ordering::Relaxed);
        self.pace();
    }
}

/// Whether an advert heard can be connected to: phones running Rusp
/// advertise so, PCs and older versions don't.
fn connectable(args: &BluetoothLEAdvertisementReceivedEventArgs) -> bool {
    args.IsConnectable()
        .or_else(|_| {
            args.AdvertisementType().map(|t| {
                t == BluetoothLEAdvertisementType::ConnectableUndirected
                    || t == BluetoothLEAdvertisementType::ConnectableDirected
            })
        })
        .unwrap_or(false)
}

/// Whether the advert came from a random address, if Windows says.
fn random(args: &BluetoothLEAdvertisementReceivedEventArgs) -> Option<bool> {
    match args.BluetoothAddressType().ok()? {
        BluetoothAddressType::Public => Some(false),
        BluetoothAddressType::Random => Some(true),
        _ => None,
    }
}

impl Drop for WinRadio {
    fn drop(&mut self) {
        self.stop_scan();
        let _ = self.advertise(None);
        self.writes.quit();
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn scans_at_full_pace_a_while_after_starting_or_hearing_a_new_device() {
        let t0 = Instant::now();
        let mut f = Fresh::default();
        assert!(!f.fast(t0), "nothing yet");
        f.starting(t0);
        assert!(f.fast(t0 + FAST_FOR / 2));
        assert!(!f.fast(t0 + FAST_FOR), "the while is over");
        let t1 = t0 + FAST_FOR;
        f.heard(1, t1);
        assert!(f.fast(t1), "a new device");
        f.heard(1, t1 + FAST_FOR / 2);
        assert!(!f.fast(t1 + FAST_FOR), "heard on, not new");
        let t2 = t1 + FAST_FOR * 3;
        f.heard(1, t2);
        assert!(f.fast(t2), "new again once unheard for a while");
    }

    #[test]
    fn forgets_old_devices_past_the_most_kept() {
        let t0 = Instant::now();
        let mut f = Fresh::default();
        for addr in 0..MAX_FRESH as u64 {
            f.heard(addr, t0);
        }
        let later = t0 + FAST_FOR;
        f.heard(u64::MAX, later);
        assert_eq!(f.heard.len(), 1);
    }

    /// On a PC with Bluetooth: `cargo test -p rusp-direct ble -- --ignored --nocapture`.
    #[test]
    #[ignore = "needs a Bluetooth adapter"]
    fn advertises_and_scans_on_this_pc() {
        let Some(r) = radio() else {
            println!("no Bluetooth LE adapter");
            return;
        };
        println!("state: {:?}", r.state());
        println!("advertise: {:?}", r.advertise(Some(b"RB\x10test".to_vec())));
        let (tx, mut rx) = mpsc::unbounded_channel();
        println!("scan: {:?}", r.scan(tx));
        std::thread::sleep(Duration::from_secs(4));
        let mut n = 0;
        while let Ok(data) = rx.try_recv() {
            n += 1;
            if n <= 3 {
                println!("heard {data:02x?}");
            }
        }
        println!("heard {n} adverts under the company id");
        // A PC that can't advertise writes to the phones running Rusp heard.
        println!("limited: {:?}", r.advert_limited());
        println!("stopped: {:?}", r.advert_stopped());
        r.stop_scan();
        println!("stop advertising: {:?}", r.advertise(None));
    }
}
