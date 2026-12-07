//! Android: Nearby's Bluetooth LE radio.
//!
//! Adverts go out through the adapter's `BluetoothLeAdvertiser` about every
//! 100 ms at high power, with the data as manufacturer data and nothing
//! else. The `BluetoothLeScanner` listens all the time rather than for a
//! second in four, with a filter on the company id and the data's magic,
//! which also keeps it scanning while the screen is off. So devices find
//! each other in a second or two, not several; both run only while Rusp is
//! on screen or something waits on them, so this costs little battery.
//! While a transfer runs both step down to balanced: Bluetooth shares the
//! radio with Wi-Fi, which the transfer needs more.
//! Both answer through the small callback classes in `DirectLink.kt`, which
//! hand what they hear to [`Java_dev_rusp_app_DirectLink_onHeard`].
//!
//! Some PCs' Bluetooth scans but can't advertise. Such a PC connects to the
//! phones it hears instead, which is what the adverts are connectable for,
//! and writes its advert to the [`GATT_ADVERT`] characteristic of the
//! [`GATT_SERVICE`] the phone runs while it scans or advertises. `BleGatt`
//! in `DirectLink.kt` answers the writes and hands each to
//! [`Java_dev_rusp_app_DirectLink_onWritten`], which passes it on like an
//! advert heard. The server opens before the advert starts, and the advert
//! is connectable only while it runs, so a PC never connects to find no
//! service there.
//!
//! Android 12 and up need the Bluetooth scan and advertise permissions, in
//! the same Nearby devices group as Wi-Fi Direct's, so one prompt asks for
//! all of them (see [`direct_android::request`]). The GATT server also
//! needs the connect permission, asked in the same prompt; without it the
//! radio still works, and only PCs that advertise find the phone. Before
//! Android 12, scanning needs fine location, which direct links ask for too.

use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use jni::JNIEnv;
use jni::objects::{GlobalRef, JByteArray, JClass, JObject, JValue};
use jni::sys::{JNI_FALSE, JNI_TRUE, jboolean, jint, jlong};
use rusp_core::direct::{BoxFut, Perm};
use rusp_core::nearby::advert::{self, Advert, COMPANY_ID, GATT_ADVERT, GATT_SERVICE, MAGIC};
use rusp_core::nearby::{Radio, RadioHandle, RadioState};
use rusp_core::{Error, Result};
use tokio::sync::mpsc;

use super::android::{system_service, with_env};
use super::direct_android::{self, Need, load};

const OFF: &str = "Bluetooth is off";
const ADVERTISER: &str = "()Landroid/bluetooth/le/BluetoothLeAdvertiser;";
const SCANNER: &str = "()Landroid/bluetooth/le/BluetoothLeScanner;";

/// Where heard adverts go while scanning.
static HEARD: Mutex<Option<mpsc::UnboundedSender<Vec<u8>>>> = Mutex::new(None);
/// A write reached the GATT server, once logged.
static WRITTEN: AtomicBool = AtomicBool::new(false);
/// How the adverts started lately failed.
static FAILED: Mutex<Failures> = Mutex::new(Failures::new());

/// How long an advert must last to count as working: Nearby's refresh.
const LASTED: Duration = Duration::from_secs(3);
/// The longest wait before an advert that keeps failing is tried again.
const RETRY_MAX: Duration = Duration::from_secs(60);
/// Android's `ADVERTISE_FAILED_DATA_TOO_LARGE`.
const TOO_LARGE: i32 = 1;

/// The adverts that failed lately. One that keeps failing is reported
/// each time, so Nearby shows why, but started again less and less often,
/// not on every refresh.
#[derive(Debug)]
struct Failures {
    /// Android's code for why the advert started last failed, not yet
    /// reported.
    code: Option<i32>,
    /// The code of the last failure, and when it came.
    last: Option<(i32, Instant)>,
    /// Failures in a row, with no advert lasting [`LASTED`] between.
    in_row: u32,
    /// When an advert started last.
    started: Option<Instant>,
}

impl Failures {
    const fn new() -> Failures {
        Failures {
            code: None,
            last: None,
            in_row: 0,
            started: None,
        }
    }

    /// An advert starts.
    fn starting(&mut self, now: Instant) {
        self.code = None;
        self.started = Some(now);
    }

    /// The advert started last failed with `code`. Whether it is the first
    /// failure in a row.
    fn failed(&mut self, code: i32, now: Instant) -> bool {
        self.code = Some(code);
        self.last = Some((code, now));
        self.in_row = self.in_row.saturating_add(1);
        self.in_row == 1
    }

    /// Why the advert started last failed, once. An advert that has lasted
    /// since the last failure ends the run of them.
    fn report(&mut self, now: Instant) -> Option<i32> {
        let lasted = self.started.is_some_and(|s| {
            self.last.is_none_or(|(_, at)| s > at) && now.saturating_duration_since(s) >= LASTED
        });
        if self.code.is_none() && lasted {
            self.in_row = 0;
        }
        self.code.take()
    }

    /// Why an advert may not start yet, `same` as the one that failed last
    /// or not: after the first failure in a row it starts again at once,
    /// after the next one [`LASTED`] later, then twice as long each time, up
    /// to [`RETRY_MAX`]. An advert too large never starts again.
    fn holding(&self, now: Instant, same: bool) -> Option<i32> {
        let (code, at) = self.last?;
        if code == TOO_LARGE && same {
            return Some(code);
        }
        let wait = match self.in_row {
            0 | 1 => Duration::ZERO,
            n => (LASTED * 2u32.pow((n - 2).min(5))).min(RETRY_MAX),
        };
        (now.saturating_duration_since(at) < wait).then_some(code)
    }
}

#[derive(Default)]
struct Running {
    /// The `BleAdvertise` callback of the advert going out.
    advert: Option<GlobalRef>,
    /// What that advert carries.
    data: Vec<u8>,
    /// Whether it is connectable, which it is while the GATT server runs.
    connectable: bool,
    /// The `BleScan` callback of the scan running.
    scan: Option<GlobalRef>,
    /// Whether that scan runs at balanced power, for a transfer.
    scan_slow: bool,
    /// The `BluetoothGattServer` taking written adverts, while the radio is
    /// in use.
    gatt: Option<GlobalRef>,
}

#[derive(Default)]
pub(crate) struct AndroidRadio {
    running: Mutex<Running>,
    /// Held while the advert changes, so two changes can't interleave and
    /// leave an advert going that nothing stops.
    changing: Mutex<()>,
    /// Whether the advert says a transfer runs: the scan steps down then.
    busy: AtomicBool,
}

/// The phone's radio, or `None` without Bluetooth.
pub(crate) fn radio() -> Option<RadioHandle> {
    let present = with_env("Bluetooth", |env, ctx| Ok(!adapter(env, ctx)?.is_null()))?;
    present.then(|| RadioHandle(Arc::new(AndroidRadio::default())))
}

fn adapter<'a>(env: &mut JNIEnv<'a>, ctx: &JObject) -> jni::errors::Result<JObject<'a>> {
    let manager = system_service(env, ctx, "bluetooth")?;
    if manager.is_null() {
        return Ok(JObject::null());
    }
    env.call_method(
        &manager,
        "getAdapter",
        "()Landroid/bluetooth/BluetoothAdapter;",
        &[],
    )?
    .l()
}

/// The adapter's advertiser or scanner (`getter` being `ADVERTISER` or
/// `SCANNER`), null while Bluetooth is off or can't do that.
fn part<'a>(
    env: &mut JNIEnv<'a>,
    ctx: &JObject,
    method: &str,
    getter: &str,
) -> jni::errors::Result<JObject<'a>> {
    let adapter = adapter(env, ctx)?;
    if adapter.is_null() {
        return Ok(JObject::null());
    }
    env.call_method(&adapter, method, getter, &[])?.l()
}

/// `new Builder()`, the setters in `calls` (name, JNI argument types,
/// values), then `build()` to `built`.
fn build<'a>(
    env: &mut JNIEnv<'a>,
    builder: &str,
    built: &str,
    calls: &[(&str, &str, &[JValue])],
) -> jni::errors::Result<JObject<'a>> {
    let b = env.new_object(builder, "()V", &[])?;
    for (method, args, values) in calls {
        env.call_method(&b, *method, format!("({args})L{builder};"), values)?;
    }
    env.call_method(&b, "build", format!("()L{built};"), &[])?
        .l()
}

impl AndroidRadio {
    fn stop_advert(&self, env: &mut JNIEnv, ctx: &JObject) -> jni::errors::Result<()> {
        let Some(cb) = self.running.lock().unwrap().advert.take() else {
            return Ok(());
        };
        let advertiser = part(env, ctx, "getBluetoothLeAdvertiser", ADVERTISER)?;
        if !advertiser.is_null() {
            env.call_method(
                &advertiser,
                "stopAdvertising",
                "(Landroid/bluetooth/le/AdvertiseCallback;)V",
                &[JValue::Object(cb.as_obj())],
            )?;
        }
        Ok(())
    }

    /// Start advertising `data`, `connectable` for a PC that writes its
    /// advert. False when the phone can't advertise now.
    fn start_advert(
        &self,
        env: &mut JNIEnv,
        ctx: &JObject,
        data: &[u8],
        connectable: bool,
    ) -> jni::errors::Result<bool> {
        let advertiser = part(env, ctx, "getBluetoothLeAdvertiser", ADVERTISER)?;
        if advertiser.is_null() {
            return Ok(false);
        }
        // ADVERTISE_MODE_LOW_LATENCY and ADVERTISE_TX_POWER_HIGH: about
        // every 100 ms, so a PC hears it, and connects to it, sooner. While
        // a transfer runs, BALANCED and MEDIUM, to leave Wi-Fi the airtime.
        let (mode, power) = if busy(data) { (1, 2) } else { (2, 3) };
        let settings = build(
            env,
            "android/bluetooth/le/AdvertiseSettings$Builder",
            "android/bluetooth/le/AdvertiseSettings",
            &[
                ("setAdvertiseMode", "I", &[JValue::Int(mode)]),
                ("setTxPowerLevel", "I", &[JValue::Int(power)]),
                (
                    "setConnectable",
                    "Z",
                    &[JValue::Bool(u8::from(connectable))],
                ),
                ("setTimeout", "I", &[JValue::Int(0)]),
            ],
        )?;
        let bytes = env.byte_array_from_slice(data)?;
        let ad = build(
            env,
            "android/bluetooth/le/AdvertiseData$Builder",
            "android/bluetooth/le/AdvertiseData",
            &[
                ("setIncludeDeviceName", "Z", &[JValue::Bool(0)]),
                ("setIncludeTxPowerLevel", "Z", &[JValue::Bool(0)]),
                (
                    "addManufacturerData",
                    "I[B",
                    &[JValue::Int(jint::from(COMPANY_ID)), JValue::Object(&bytes)],
                ),
            ],
        )?;
        let class = load(env, ctx, "BleAdvertise")?;
        let class = JClass::from(env.new_local_ref(class.as_obj())?);
        let cb = env.new_object(class, "()V", &[])?;
        FAILED.lock().unwrap().starting(Instant::now());
        env.call_method(
            &advertiser,
            "startAdvertising",
            "(Landroid/bluetooth/le/AdvertiseSettings;Landroid/bluetooth/le/AdvertiseData;Landroid/bluetooth/le/AdvertiseCallback;)V",
            &[
                JValue::Object(&settings),
                JValue::Object(&ad),
                JValue::Object(&cb),
            ],
        )?;
        let cb = env.new_global_ref(&cb)?;
        let mut running = self.running.lock().unwrap();
        running.advert = Some(cb);
        running.data = data.to_vec();
        running.connectable = connectable;
        Ok(true)
    }

    fn stop_scanning(&self, env: &mut JNIEnv, ctx: &JObject) -> jni::errors::Result<()> {
        let Some(cb) = self.running.lock().unwrap().scan.take() else {
            return Ok(());
        };
        end_scan(env, ctx, &cb)
    }

    /// Start scanning. False when the phone can't scan now.
    fn start_scanning(&self, env: &mut JNIEnv, ctx: &JObject) -> jni::errors::Result<bool> {
        let scanner = part(env, ctx, "getBluetoothLeScanner", SCANNER)?;
        if scanner.is_null() {
            return Ok(false);
        }
        let magic = env.byte_array_from_slice(&MAGIC)?;
        let mask = env.byte_array_from_slice(&[0xff; MAGIC.len()])?;
        let filter = build(
            env,
            "android/bluetooth/le/ScanFilter$Builder",
            "android/bluetooth/le/ScanFilter",
            &[(
                "setManufacturerData",
                "I[B[B",
                &[
                    JValue::Int(jint::from(COMPANY_ID)),
                    JValue::Object(&magic),
                    JValue::Object(&mask),
                ],
            )],
        )?;
        let filters = env.new_object("java/util/ArrayList", "()V", &[])?;
        env.call_method(
            &filters,
            "add",
            "(Ljava/lang/Object;)Z",
            &[JValue::Object(&filter)],
        )?;
        // SCAN_MODE_LOW_LATENCY: BALANCED listens about a second in four,
        // so an advert could go unheard for several seconds. BALANCED while
        // a transfer runs, to leave Wi-Fi the airtime.
        let slow = self.busy.load(Ordering::Relaxed);
        let mode = if slow { 1 } else { 2 };
        let settings = build(
            env,
            "android/bluetooth/le/ScanSettings$Builder",
            "android/bluetooth/le/ScanSettings",
            &[("setScanMode", "I", &[JValue::Int(mode)])],
        )?;
        let class = load(env, ctx, "BleScan")?;
        let class = JClass::from(env.new_local_ref(class.as_obj())?);
        let cb = env.new_object(class, "(I)V", &[JValue::Int(jint::from(COMPANY_ID))])?;
        env.call_method(
            &scanner,
            "startScan",
            "(Ljava/util/List;Landroid/bluetooth/le/ScanSettings;Landroid/bluetooth/le/ScanCallback;)V",
            &[
                JValue::Object(&filters),
                JValue::Object(&settings),
                JValue::Object(&cb),
            ],
        )?;
        let cb = env.new_global_ref(&cb)?;
        let mut running = self.running.lock().unwrap();
        running.scan = Some(cb);
        running.scan_slow = slow;
        Ok(true)
    }

    /// Start the scan again if it runs at the wrong pace for a transfer
    /// running, or not. The new scan starts before the old one stops, and
    /// if it can't, the old one goes on.
    fn pace_scan(&self) {
        let slow = self.busy.load(Ordering::Relaxed);
        let old = {
            let mut running = self.running.lock().unwrap();
            if running.scan_slow == slow {
                return;
            }
            running.scan.take()
        };
        let Some(old) = old else {
            return;
        };
        let started = with_env("Bluetooth scan", |env, ctx| self.start_scanning(env, ctx));
        if started == Some(true) {
            with_env("Bluetooth scan", |env, ctx| end_scan(env, ctx, &old));
        } else {
            let mut running = self.running.lock().unwrap();
            running.scan = Some(old);
            running.scan_slow = !slow;
            tracing::debug!("Bluetooth scanning couldn't change pace");
        }
    }

    /// Run the GATT server while the radio scans or advertises, or is about
    /// to advertise (`advertising`), and close it once it does neither. It
    /// needs the connect permission, which scanning and advertising don't:
    /// without it, only PCs that advertise find the phone. Whether it runs;
    /// its failing leaves the scan and the advert be.
    fn serve(&self, env: &mut JNIEnv, ctx: &JObject, advertising: bool) -> bool {
        let mut running = self.running.lock().unwrap();
        let wanted = advertising || running.advert.is_some() || running.scan.is_some();
        if let Err(e) = serve_gatt(&mut running, env, ctx, wanted) {
            // Out of the way of the advert started next.
            let _ = env.exception_clear();
            tracing::warn!("Bluetooth GATT server failed: {e}");
        }
        running.gatt.is_some()
    }

    /// Bring the GATT server in line with the scan and the advert.
    fn sync_gatt(&self) {
        with_env("Bluetooth GATT server", |env, ctx| {
            Ok(self.serve(env, ctx, false))
        });
    }

    /// Stop the advert, and start `data` in its place if there is any:
    /// whether it started, `None` if that failed. Called with `changing`
    /// held.
    fn readvertise(&self, data: Option<&[u8]>) -> Option<bool> {
        with_env("Bluetooth advert", |env, ctx| {
            self.stop_advert(env, ctx)?;
            let Some(d) = data else {
                return Ok(true);
            };
            // The server first: a PC connects as soon as it hears the
            // advert, and one that finds no service leaves the phone be
            // for a minute.
            let serving = self.serve(env, ctx, true);
            self.start_advert(env, ctx, d, serving)
        })
    }

    /// Advertise again, connectable, if the GATT server opened after the
    /// advert started: until then PCs that can't advertise couldn't write
    /// to the phone.
    fn connectable_again(&self) {
        let _changing = self.changing.lock().unwrap();
        let data = {
            let running = self.running.lock().unwrap();
            let stale = running.advert.is_some() && !running.connectable && running.gatt.is_some();
            stale.then(|| running.data.clone())
        };
        if let Some(data) = data {
            // Failing, it says so on the next refresh, through advert_stopped.
            self.readvertise(Some(&data));
        }
    }
}

/// Stop the scan answering to `cb`.
fn end_scan(env: &mut JNIEnv, ctx: &JObject, cb: &GlobalRef) -> jni::errors::Result<()> {
    let scanner = part(env, ctx, "getBluetoothLeScanner", SCANNER)?;
    if !scanner.is_null() {
        env.call_method(
            &scanner,
            "stopScan",
            "(Landroid/bluetooth/le/ScanCallback;)V",
            &[JValue::Object(cb.as_obj())],
        )?;
    }
    Ok(())
}

/// Whether `advert` says a transfer runs.
fn busy(advert: &[u8]) -> bool {
    matches!(
        Advert::decode(advert),
        Some(Advert::Presence { caps, .. }) if caps.busy
    )
}

/// Open the GATT server in `running` if `wanted` and allowed, or close it
/// if not wanted.
fn serve_gatt(
    running: &mut Running,
    env: &mut JNIEnv,
    ctx: &JObject,
    wanted: bool,
) -> jni::errors::Result<()> {
    if wanted
        && running.gatt.is_none()
        && direct_android::extras_granted(env, ctx, Need::Bluetooth)?
    {
        running.gatt = open_gatt(env, ctx)?;
        if running.gatt.is_some() {
            tracing::debug!("Bluetooth GATT server open, for PCs that can't advertise");
        }
    } else if !wanted && let Some(server) = running.gatt.take() {
        close_gatt(env, &server)?;
        tracing::debug!("Bluetooth GATT server closed");
    }
    Ok(())
}

/// `new UUID(…)` for `uuid`.
fn java_uuid<'a>(env: &mut JNIEnv<'a>, uuid: u128) -> jni::errors::Result<JObject<'a>> {
    let most = (uuid >> 64) as u64 as jlong;
    let least = uuid as u64 as jlong;
    env.new_object(
        "java/util/UUID",
        "(JJ)V",
        &[JValue::Long(most), JValue::Long(least)],
    )
}

/// Open a GATT server with the rusp service on it, answered by a `BleGatt`.
/// `None` while Bluetooth is off.
fn open_gatt(env: &mut JNIEnv, ctx: &JObject) -> jni::errors::Result<Option<GlobalRef>> {
    let manager = system_service(env, ctx, "bluetooth")?;
    if manager.is_null() {
        return Ok(None);
    }
    let characteristic = java_uuid(env, GATT_ADVERT)?;
    let class = load(env, ctx, "BleGatt")?;
    let class = JClass::from(env.new_local_ref(class.as_obj())?);
    let cb = env.new_object(
        class,
        "(Ljava/util/UUID;)V",
        &[JValue::Object(&characteristic)],
    )?;
    let server = env
        .call_method(
            &manager,
            "openGattServer",
            "(Landroid/content/Context;Landroid/bluetooth/BluetoothGattServerCallback;)Landroid/bluetooth/BluetoothGattServer;",
            &[JValue::Object(ctx), JValue::Object(&cb)],
        )?
        .l()?;
    if server.is_null() {
        return Ok(None);
    }
    let server = env.new_global_ref(server)?;
    match add_service(env, &cb, &server, &characteristic) {
        Ok(true) => Ok(Some(server)),
        Ok(false) => {
            close_gatt(env, &server)?;
            Ok(None)
        }
        Err(e) => {
            // Closed even so, with the exception out of the way.
            let _ = env.exception_clear();
            let _ = close_gatt(env, &server);
            Err(e)
        }
    }
}

/// Hand `server` to its callback `cb`, and add the rusp service with its
/// one characteristic, which takes writes with a response. False if the
/// server turned it down.
fn add_service(
    env: &mut JNIEnv,
    cb: &JObject,
    server: &GlobalRef,
    characteristic: &JObject,
) -> jni::errors::Result<bool> {
    env.call_method(
        cb,
        "setServer",
        "(Landroid/bluetooth/BluetoothGattServer;)V",
        &[JValue::Object(server.as_obj())],
    )?;
    let uuid = java_uuid(env, GATT_SERVICE)?;
    let service = env.new_object(
        "android/bluetooth/BluetoothGattService",
        "(Ljava/util/UUID;I)V",
        // SERVICE_TYPE_PRIMARY
        &[JValue::Object(&uuid), JValue::Int(0)],
    )?;
    let advert = env.new_object(
        "android/bluetooth/BluetoothGattCharacteristic",
        "(Ljava/util/UUID;II)V",
        &[
            JValue::Object(characteristic),
            // PROPERTY_WRITE
            JValue::Int(0x08),
            // PERMISSION_WRITE
            JValue::Int(0x10),
        ],
    )?;
    env.call_method(
        &service,
        "addCharacteristic",
        "(Landroid/bluetooth/BluetoothGattCharacteristic;)Z",
        &[JValue::Object(&advert)],
    )?;
    env.call_method(
        server.as_obj(),
        "addService",
        "(Landroid/bluetooth/BluetoothGattService;)Z",
        &[JValue::Object(&service)],
    )?
    .z()
}

fn close_gatt(env: &mut JNIEnv, server: &GlobalRef) -> jni::errors::Result<()> {
    env.call_method(server.as_obj(), "close", "()V", &[])?;
    Ok(())
}

impl Radio for AndroidRadio {
    fn state(&self) -> RadioState {
        let on = with_env("Bluetooth state", |env, ctx| {
            let adapter = adapter(env, ctx)?;
            if adapter.is_null() {
                return Ok(false);
            }
            env.call_method(&adapter, "isEnabled", "()Z", &[])?.z()
        });
        if on != Some(true) {
            return RadioState::Unavailable(OFF.into());
        }
        match Need::Bluetooth.state() {
            Perm::Granted | Perm::NotNeeded => RadioState::Ready,
            p => RadioState::Permission(p),
        }
    }

    fn advertise(&self, data: Option<Vec<u8>>) -> Result<()> {
        self.busy
            .store(data.as_deref().is_some_and(busy), Ordering::Relaxed);
        self.pace_scan();
        if let Some(d) = &data {
            // Reported as failing again, so Nearby keeps saying why.
            let same = *d == self.running.lock().unwrap().data;
            if let Some(code) = FAILED.lock().unwrap().holding(Instant::now(), same) {
                return Err(Error::Input(advert_failure(code)));
            }
        }
        let started = {
            let _changing = self.changing.lock().unwrap();
            self.readvertise(data.as_deref())
        };
        // Closes the server once neither the advert nor a scan runs.
        self.sync_gatt();
        match started {
            Some(true) => Ok(()),
            Some(false) => Err(Error::Input(
                "This phone can't advertise over Bluetooth now".into(),
            )),
            None => Err(Error::Input("Bluetooth advertising failed".into())),
        }
    }

    fn advert_stopped(&self) -> Option<String> {
        if let Some(code) = FAILED.lock().unwrap().report(Instant::now()) {
            return Some(advert_failure(code));
        }
        // Asked only while Nearby thinks it advertises; this catches an
        // advert started again (see connectable_again) that failed.
        let _changing = self.changing.lock().unwrap();
        let gone = self.running.lock().unwrap().advert.is_none();
        gone.then(|| "Bluetooth advertising failed".into())
    }

    fn scan(&self, heard: mpsc::UnboundedSender<Vec<u8>>) -> Result<()> {
        *HEARD.lock().unwrap() = Some(heard);
        let started = with_env("Bluetooth scan", |env, ctx| {
            self.stop_scanning(env, ctx)?;
            self.start_scanning(env, ctx)
        });
        self.sync_gatt();
        match started {
            Some(true) => Ok(()),
            Some(false) => Err(Error::Input(OFF.into())),
            None => Err(Error::Input("Bluetooth scanning failed".into())),
        }
    }

    fn stop_scan(&self) {
        with_env("Bluetooth scan", |env, ctx| self.stop_scanning(env, ctx));
        self.sync_gatt();
        *HEARD.lock().unwrap() = None;
    }

    fn request_permission(&self) -> BoxFut<'_, Perm> {
        Box::pin(async move {
            let perm = direct_android::request(Need::Bluetooth).await;
            // Connecting may be granted now: the GATT server can open, and
            // the advert can be connectable.
            self.sync_gatt();
            self.connectable_again();
            perm
        })
    }
}

/// An advert heard by `DirectLink.BleScan`, on a binder thread.
#[unsafe(no_mangle)]
pub extern "system" fn Java_dev_rusp_app_DirectLink_onHeard<'l>(
    env: JNIEnv<'l>,
    _class: JClass<'l>,
    data: JByteArray<'l>,
) {
    let Ok(bytes) = env.convert_byte_array(&data) else {
        return;
    };
    if let Some(tx) = HEARD.lock().ok().and_then(|h| h.clone()) {
        let _ = tx.send(bytes);
    }
}

/// An advert a PC nearby wrote to the GATT server, from `DirectLink.BleGatt`
/// on a binder thread. Passed on like one heard, if it may be one; true if
/// it was taken.
#[unsafe(no_mangle)]
pub extern "system" fn Java_dev_rusp_app_DirectLink_onWritten<'l>(
    env: JNIEnv<'l>,
    _class: JClass<'l>,
    data: JByteArray<'l>,
) -> jboolean {
    let Ok(bytes) = env.convert_byte_array(&data) else {
        return JNI_FALSE;
    };
    if !advert::accept_write(&bytes) {
        return JNI_FALSE;
    }
    if !WRITTEN.swap(true, Ordering::Relaxed) {
        tracing::info!("a device nearby wrote its Bluetooth advert to this phone");
    }
    if let Some(tx) = HEARD.lock().ok().and_then(|h| h.clone()) {
        let _ = tx.send(bytes);
    }
    JNI_TRUE
}

/// Scanning (kind 1) or advertising (kind 2) failed, with Android's code.
/// A failed advert is started again on a later refresh of Nearby's, after
/// a wait that grows while it keeps failing (see [`Failures::holding`]).
#[unsafe(no_mangle)]
pub extern "system" fn Java_dev_rusp_app_DirectLink_onRadioFailed<'l>(
    _env: JNIEnv<'l>,
    _class: JClass<'l>,
    kind: jint,
    code: jint,
) {
    if kind != 2 {
        tracing::info!(code, "Bluetooth scanning failed");
    } else if FAILED.lock().unwrap().failed(code, Instant::now()) {
        tracing::info!(code, "Bluetooth advertising failed");
    } else {
        tracing::debug!(code, "Bluetooth advertising failed again");
    }
}

/// Why Android's advertising failed, by its code, for people.
fn advert_failure(code: i32) -> String {
    match code {
        TOO_LARGE => "Rusp's advert is too large for this phone's Bluetooth".into(),
        // ADVERTISE_FAILED_TOO_MANY_ADVERTISERS
        2 => "Too many apps on this phone are advertising over Bluetooth".into(),
        // ADVERTISE_FAILED_FEATURE_UNSUPPORTED
        5 => "This phone can't advertise over Bluetooth".into(),
        _ => format!("Bluetooth advertising failed (Android error {code})"),
    }
}

/// A device connected to the GATT server, or left it, with Android's
/// status, from `DirectLink.BleGatt` on a binder thread. Only logged, to
/// tell from the phone's side when and why a PC's link went.
#[unsafe(no_mangle)]
pub extern "system" fn Java_dev_rusp_app_DirectLink_onLink<'l>(
    _env: JNIEnv<'l>,
    _class: JClass<'l>,
    connected: jboolean,
    status: jint,
) {
    if connected == JNI_TRUE {
        tracing::debug!(status, "a device connected to the Bluetooth GATT server");
    } else {
        tracing::debug!(status, "a device left the Bluetooth GATT server");
    }
}
