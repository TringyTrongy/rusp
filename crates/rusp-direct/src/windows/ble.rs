//! Windows: Nearby's Bluetooth LE radio, through WinRT.
//!
//! A `BluetoothLEAdvertisementPublisher` advertises the manufacturer data,
//! and a passive `BluetoothLEAdvertisementWatcher` filtered on the company
//! id hears others. Advertising needs an adapter that supports the
//! peripheral role; one that doesn't still scans. No permission is needed.

use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use rusp_core::nearby::advert::COMPANY_ID;
use rusp_core::nearby::{Radio, RadioState};
use rusp_core::{Error, Result};
use tokio::sync::mpsc;
use windows::Devices::Bluetooth::Advertisement::{
    BluetoothLEAdvertisementPublisher, BluetoothLEAdvertisementPublisherStatus,
    BluetoothLEAdvertisementPublisherStatusChangedEventArgs,
    BluetoothLEAdvertisementReceivedEventArgs, BluetoothLEAdvertisementWatcher,
    BluetoothLEManufacturerData, BluetoothLEScanningMode,
};
use windows::Devices::Bluetooth::{BluetoothAdapter, BluetoothError};
use windows::Devices::Radios::RadioState as WinRadioState;
use windows::Foundation::TypedEventHandler;
use windows::Storage::Streams::{DataReader, DataWriter};
use windows::core::Ref;

const OFF: &str = "Bluetooth is off";
const NONE: &str = "This PC has no Bluetooth LE";
/// How long a look at the adapter is trusted.
const STATE_FOR: Duration = Duration::from_secs(5);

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
    /// Why Windows stopped the publisher, once it did.
    stopped: Arc<Mutex<Option<String>>>,
    watcher: Mutex<Option<(BluetoothLEAdvertisementWatcher, i64)>>,
}

/// The PC's radio, or `None` without a Bluetooth LE adapter.
pub(crate) fn radio() -> Option<WinRadio> {
    let r = WinRadio {
        seen: Mutex::default(),
        publisher: Mutex::default(),
        stopped: Arc::default(),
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
            advertises: adapter.IsPeripheralRoleSupported()?,
            at,
        })
    })();
    looked.unwrap_or(Seen {
        state: RadioState::Unavailable(NONE.into()),
        advertises: false,
        at,
    })
}

/// Why Windows stopped advertising, for the log.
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
        *self.stopped.lock().unwrap() = None;
        if let Some(p) = publisher.take() {
            let _ = p.Stop();
        }
        let Some(data) = data else {
            return Ok(());
        };
        let seen = self.look();
        if seen.state != RadioState::Ready {
            return Err(Error::Input(OFF.into()));
        }
        if !seen.advertises {
            return Err(Error::Input("This PC's Bluetooth can't advertise".into()));
        }
        let p = (|| -> windows::core::Result<BluetoothLEAdvertisementPublisher> {
            let p = BluetoothLEAdvertisementPublisher::new()?;
            let md = BluetoothLEManufacturerData::new()?;
            md.SetCompanyId(COMPANY_ID)?;
            let w = DataWriter::new()?;
            w.WriteBytes(&data)?;
            md.SetData(&w.DetachBuffer()?)?;
            p.Advertisement()?.ManufacturerData()?.Append(&md)?;
            let stopped = Arc::clone(&self.stopped);
            p.StatusChanged(&TypedEventHandler::new(
                move |_: Ref<BluetoothLEAdvertisementPublisher>,
                      args: Ref<BluetoothLEAdvertisementPublisherStatusChangedEventArgs>| {
                    let args = args.ok()?;
                    if args.Status()? == BluetoothLEAdvertisementPublisherStatus::Aborted {
                        *stopped.lock().unwrap() = Some(aborted(args.Error()?));
                    }
                    Ok(())
                },
            ))?;
            p.Start()?;
            Ok(p)
        })()
        .map_err(|e| failed("advertising", e))?;
        *publisher = Some(p);
        Ok(())
    }

    fn advert_stopped(&self) -> Option<String> {
        self.stopped.lock().unwrap().take()
    }

    fn scan(&self, heard: mpsc::UnboundedSender<Vec<u8>>) -> Result<()> {
        self.stop_scan();
        if self.look().state != RadioState::Ready {
            return Err(Error::Input(OFF.into()));
        }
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
                    let ad = args.ok()?.Advertisement()?;
                    for md in ad.GetManufacturerDataByCompanyId(COMPANY_ID)? {
                        let buf = md.Data()?;
                        let mut bytes = vec![0u8; buf.Length()? as usize];
                        DataReader::FromBuffer(&buf)?.ReadBytes(&mut bytes)?;
                        let _ = heard.send(bytes);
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

impl Drop for WinRadio {
    fn drop(&mut self) {
        let _ = self.advertise(None);
        self.stop_scan();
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
        r.stop_scan();
        println!("stop advertising: {:?}", r.advertise(None));
    }
}
