//! Android: Nearby's Bluetooth LE radio.
//!
//! Adverts go out through the adapter's `BluetoothLeAdvertiser`,
//! connectable and at balanced power, with the data as manufacturer data
//! and nothing else. The `BluetoothLeScanner` scans with a filter on the
//! company id and the data's magic, which also keeps it scanning while the
//! screen is off. Both answer through the small callback classes in
//! `DirectLink.kt`, which hand what they hear to
//! [`Java_dev_rusp_app_DirectLink_onHeard`].
//!
//! Some PCs' Bluetooth scans but can't advertise. Such a PC connects to the
//! phones it hears instead, which is what the adverts are connectable for,
//! and writes its advert to the [`GATT_ADVERT`] characteristic of the
//! [`GATT_SERVICE`] the phone runs while it scans or advertises. `BleGatt`
//! in `DirectLink.kt` answers the writes and hands each to
//! [`Java_dev_rusp_app_DirectLink_onWritten`], which passes it on like an
//! advert heard.
//!
//! Android 12 and up need the Bluetooth scan and advertise permissions, in
//! the same Nearby devices group as Wi-Fi Direct's, so one prompt asks for
//! all of them (see [`direct_android::request`]). The GATT server also
//! needs the connect permission, asked in the same prompt; without it the
//! radio still works, and only PCs that advertise find the phone. Before
//! Android 12, scanning needs fine location, which direct links ask for too.

use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};

use jni::JNIEnv;
use jni::objects::{GlobalRef, JByteArray, JClass, JObject, JValue};
use jni::sys::{JNI_FALSE, JNI_TRUE, jboolean, jint, jlong};
use rusp_core::direct::{BoxFut, Perm};
use rusp_core::nearby::advert::{self, COMPANY_ID, GATT_ADVERT, GATT_SERVICE, MAGIC};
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

#[derive(Default)]
struct Running {
    /// The `BleAdvertise` callback of the advert going out.
    advert: Option<GlobalRef>,
    /// The `BleScan` callback of the scan running.
    scan: Option<GlobalRef>,
    /// The `BluetoothGattServer` taking written adverts, while the radio is
    /// in use.
    gatt: Option<GlobalRef>,
}

pub(crate) struct AndroidRadio(Mutex<Running>);

/// The phone's radio, or `None` without Bluetooth.
pub(crate) fn radio() -> Option<RadioHandle> {
    let present = with_env("Bluetooth", |env, ctx| Ok(!adapter(env, ctx)?.is_null()))?;
    present.then(|| RadioHandle(Arc::new(AndroidRadio(Mutex::default()))))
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
        let Some(cb) = self.0.lock().unwrap().advert.take() else {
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

    /// Start advertising `data`. False when the phone can't advertise now.
    fn start_advert(
        &self,
        env: &mut JNIEnv,
        ctx: &JObject,
        data: &[u8],
    ) -> jni::errors::Result<bool> {
        let advertiser = part(env, ctx, "getBluetoothLeAdvertiser", ADVERTISER)?;
        if advertiser.is_null() {
            return Ok(false);
        }
        let settings = build(
            env,
            "android/bluetooth/le/AdvertiseSettings$Builder",
            "android/bluetooth/le/AdvertiseSettings",
            &[
                // ADVERTISE_MODE_BALANCED
                ("setAdvertiseMode", "I", &[JValue::Int(1)]),
                // ADVERTISE_TX_POWER_MEDIUM
                ("setTxPowerLevel", "I", &[JValue::Int(2)]),
                // For a PC that can't advertise, to write its advert.
                ("setConnectable", "Z", &[JValue::Bool(1)]),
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
        self.0.lock().unwrap().advert = Some(env.new_global_ref(&cb)?);
        Ok(true)
    }

    fn stop_scanning(&self, env: &mut JNIEnv, ctx: &JObject) -> jni::errors::Result<()> {
        let Some(cb) = self.0.lock().unwrap().scan.take() else {
            return Ok(());
        };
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
        let settings = build(
            env,
            "android/bluetooth/le/ScanSettings$Builder",
            "android/bluetooth/le/ScanSettings",
            // SCAN_MODE_BALANCED
            &[("setScanMode", "I", &[JValue::Int(1)])],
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
        self.0.lock().unwrap().scan = Some(env.new_global_ref(&cb)?);
        Ok(true)
    }

    /// Run the GATT server while the radio scans or advertises, and close
    /// it once it does neither. It needs the connect permission, which
    /// scanning and advertising don't: without it, only PCs that advertise
    /// find the phone.
    fn serve(&self, env: &mut JNIEnv, ctx: &JObject) -> jni::errors::Result<()> {
        let mut running = self.0.lock().unwrap();
        let wanted = running.advert.is_some() || running.scan.is_some();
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

    /// Bring the GATT server in line with the scan and the advert. Its
    /// failing leaves them be.
    fn sync_gatt(&self) {
        with_env("Bluetooth GATT server", |env, ctx| self.serve(env, ctx));
    }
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
        let started = with_env("Bluetooth advert", |env, ctx| {
            self.stop_advert(env, ctx)?;
            match &data {
                Some(d) => self.start_advert(env, ctx, d),
                None => Ok(true),
            }
        });
        self.sync_gatt();
        match started {
            Some(true) => Ok(()),
            Some(false) => Err(Error::Input(
                "This phone can't advertise over Bluetooth now".into(),
            )),
            None => Err(Error::Input("Bluetooth advertising failed".into())),
        }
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
            // Connecting may be granted now: the GATT server can open.
            self.sync_gatt();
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
#[unsafe(no_mangle)]
pub extern "system" fn Java_dev_rusp_app_DirectLink_onRadioFailed<'l>(
    _env: JNIEnv<'l>,
    _class: JClass<'l>,
    kind: jint,
    code: jint,
) {
    let what = if kind == 1 { "scanning" } else { "advertising" };
    tracing::info!(code, "Bluetooth {what} failed");
}
