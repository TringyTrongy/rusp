//! Windows: Nearby's Bluetooth LE radio, through WinRT.
//!
//! A `BluetoothLEAdvertisementPublisher` advertises the manufacturer data,
//! and a passive `BluetoothLEAdvertisementWatcher` filtered on the company
//! id hears others. No permission is needed.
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

use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use rusp_core::nearby::advert::{COMPANY_ID, MAGIC};
use rusp_core::nearby::{Radio, RadioState};
use rusp_core::{Error, Result};
use tokio::sync::mpsc;
use windows::Devices::Bluetooth::Advertisement::{
    BluetoothLEAdvertisementPublisher, BluetoothLEAdvertisementPublisherStatus,
    BluetoothLEAdvertisementPublisherStatusChangedEventArgs,
    BluetoothLEAdvertisementReceivedEventArgs, BluetoothLEAdvertisementType,
    BluetoothLEAdvertisementWatcher, BluetoothLEManufacturerData, BluetoothLEScanningMode,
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
    watcher: Mutex<Option<(BluetoothLEAdvertisementWatcher, i64)>>,
}

/// The PC's radio, or `None` without a Bluetooth LE adapter.
pub(crate) fn radio() -> Option<WinRadio> {
    let r = WinRadio {
        seen: Mutex::default(),
        publisher: Mutex::default(),
        writes: Writes::new(),
        watcher: Mutex::default(),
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
        let writes = Arc::clone(&self.writes);
        let started = (|| -> windows::core::Result<(BluetoothLEAdvertisementWatcher, i64)> {
            let w = BluetoothLEAdvertisementWatcher::new()?;
            w.SetScanningMode(BluetoothLEScanningMode::Passive)?;
            let md = BluetoothLEManufacturerData::new()?;
            md.SetCompanyId(COMPANY_ID)?;
            w.AdvertisementFilter()?
                .Advertisement()?
                .ManufacturerData()?
                .Append(&md)?;
            let token = w.Received(&TypedEventHandler::new(
                move |_: Ref<BluetoothLEAdvertisementWatcher>,
                      args: Ref<BluetoothLEAdvertisementReceivedEventArgs>| {
                    let args = args.ok()?;
                    let ad = args.Advertisement()?;
                    let mut rusp = false;
                    for md in ad.GetManufacturerDataByCompanyId(COMPANY_ID)? {
                        let buf = md.Data()?;
                        let mut bytes = vec![0u8; buf.Length()? as usize];
                        DataReader::FromBuffer(&buf)?.ReadBytes(&mut bytes)?;
                        if bytes.starts_with(&MAGIC) {
                            rusp = true;
                            let _ = heard.send(bytes);
                        }
                    }
                    // A phone running Rusp, which takes the advert written
                    // to it while this PC can't advertise.
                    if rusp && connectable(args) {
                        writes.heard(args.BluetoothAddress()?, random(args));
                    }
                    Ok(())
                },
            ))?;
            w.Start()?;
            Ok((w, token))
        })()
        .map_err(|e| failed("scanning", e))?;
        *self.watcher.lock().unwrap() = Some(started);
        Ok(())
    }

    fn stop_scan(&self) {
        if let Some((w, token)) = self.watcher.lock().unwrap().take() {
            let _ = w.Stop();
            let _ = w.RemoveReceived(token);
        }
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
        let _ = self.advertise(None);
        self.stop_scan();
        self.writes.quit();
    }
}

#[cfg(test)]
mod tests {
    use super::*;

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
