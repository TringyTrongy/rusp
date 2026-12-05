//! Android: Nearby's Bluetooth LE radio.
//!
//! Adverts go out through the adapter's `BluetoothLeAdvertiser`,
//! non-connectable and at balanced power, with the data as manufacturer data
//! and nothing else. The `BluetoothLeScanner` scans with a filter on the
//! company id and the data's magic, which also keeps it scanning while the
//! screen is off. Both answer through the small callback classes in
//! `DirectLink.kt`, which hand what they hear to
//! [`Java_dev_rusp_app_DirectLink_onHeard`].
//!
//! Android 12 and up need the Bluetooth scan and advertise permissions, in
//! the same Nearby devices group as Wi-Fi Direct's, so one prompt asks for
//! both (see [`direct_android::request`]). Before that, scanning needs fine
//! location, which direct links ask for too.

use std::sync::{Arc, Mutex};

use jni::JNIEnv;
use jni::objects::{GlobalRef, JByteArray, JClass, JObject, JValue};
use jni::sys::jint;
use rusp_core::direct::{BoxFut, Perm};
use rusp_core::nearby::advert::{COMPANY_ID, MAGIC};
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

#[derive(Default)]
struct Running {
    /// The `BleAdvertise` callback of the advert going out.
    advert: Option<GlobalRef>,
    /// The `BleScan` callback of the scan running.
    scan: Option<GlobalRef>,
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
                ("setConnectable", "Z", &[JValue::Bool(0)]),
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
        match started {
            Some(true) => Ok(()),
            Some(false) => Err(Error::Input(OFF.into())),
            None => Err(Error::Input("Bluetooth scanning failed".into())),
        }
    }

    fn stop_scan(&self) {
        with_env("Bluetooth scan", |env, ctx| self.stop_scanning(env, ctx));
        *HEARD.lock().unwrap() = None;
    }

    fn request_permission(&self) -> BoxFut<'_, Perm> {
        Box::pin(direct_android::request(Need::Bluetooth))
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
