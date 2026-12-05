//! Android helpers, in Rust over JNI: file names for picked `content://` URIs
//! (they don't contain one), the Wi-Fi multicast lock for LAN discovery and
//! Nearby devices, the phone's name, media scans so received files show up in
//! the Files app and pickers, and the foreground service that keeps
//! transfers alive in the background.

use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Mutex, OnceLock, mpsc};
use std::time::{Duration, Instant};

use jni::objects::{GlobalRef, JObject, JString, JValue};
use jni::{JNIEnv, JavaVM};
use tauri::{AppHandle, Manager};

use super::{Notice, Phase, Status};

/// How many hold the multicast lock, and the Java object, kept so it is
/// never collected (which would release it).
static MULTICAST: Mutex<(usize, Option<GlobalRef>)> = Mutex::new((0, None));

/// Many devices drop broadcast and multicast packets unless an app holds a
/// Wi-Fi multicast lock; without it, a phone neither finds nor is found. It
/// is held while a code send looks for its receiver, while Nearby scans, and
/// while the phone is visible, and released when the last of those stops.
pub struct MulticastLock(());

impl MulticastLock {
    pub fn acquire() -> MulticastLock {
        let mut held = MULTICAST.lock().unwrap();
        if held.0 == 0 {
            if held.1.is_none() {
                held.1 = with_env("multicast lock", multicast_lock);
            }
            if let Some(lock) = &held.1 {
                with_env("multicast lock", |env, _| {
                    env.call_method(lock, "acquire", "()V", &[])?;
                    Ok(())
                });
            }
        }
        held.0 += 1;
        MulticastLock(())
    }
}

impl Drop for MulticastLock {
    fn drop(&mut self) {
        let mut held = MULTICAST.lock().unwrap();
        held.0 -= 1;
        if held.0 == 0
            && let Some(lock) = &held.1
        {
            with_env("multicast lock release", |env, _| {
                if env.call_method(lock, "isHeld", "()Z", &[])?.z()? {
                    env.call_method(lock, "release", "()V", &[])?;
                }
                Ok(())
            });
        }
    }
}

fn multicast_lock(env: &mut JNIEnv, ctx: &JObject) -> jni::errors::Result<GlobalRef> {
    let wifi = system_service(env, ctx, "wifi")?;
    let tag = env.new_string("rusp")?;
    let lock = env
        .call_method(
            &wifi,
            "createMulticastLock",
            "(Ljava/lang/String;)Landroid/net/wifi/WifiManager$MulticastLock;",
            &[JValue::Object(&tag)],
        )?
        .l()?;
    // Counted here instead, so one release always lets go.
    env.call_method(&lock, "setReferenceCounted", "(Z)V", &[JValue::Bool(0)])?;
    env.new_global_ref(lock)
}

/// The name the phone was given in its settings ("OnePlus 9 Pro"), or else
/// its model.
pub fn device_name() -> Option<String> {
    with_env("device name", |env, ctx| {
        let resolver = env
            .call_method(
                ctx,
                "getContentResolver",
                "()Landroid/content/ContentResolver;",
                &[],
            )?
            .l()?;
        let key = env.new_string("device_name")?;
        let mut name = env
            .call_static_method(
                "android/provider/Settings$Global",
                "getString",
                "(Landroid/content/ContentResolver;Ljava/lang/String;)Ljava/lang/String;",
                &[JValue::Object(&resolver), JValue::Object(&key)],
            )?
            .l()?;
        if name.is_null() {
            name = env
                .get_static_field("android/os/Build", "MODEL", "Ljava/lang/String;")?
                .l()?;
        }
        if name.is_null() {
            return Ok(None);
        }
        Ok(Some(String::from(env.get_string(&JString::from(name))?)))
    })
    .flatten()
}

/// Files written by path into shared storage are not indexed by MediaStore on
/// their own, so they would be missing from the Files app and file pickers.
pub fn scan_media(app: &AppHandle, paths: Vec<String>) {
    if paths.is_empty() {
        return;
    }
    let Some(window) = app.get_webview_window("main") else {
        return;
    };
    let _ = window.with_webview(move |webview| {
        webview.jni_handle().exec(move |env, activity, _webview| {
            if let Err(e) = scan(env, activity, &paths) {
                let _ = env.exception_clear();
                tracing::warn!("media scan failed: {e}");
            }
        });
    });
}

fn scan(env: &mut JNIEnv, activity: &JObject, paths: &[String]) -> jni::errors::Result<()> {
    let array = env.new_object_array(paths.len() as i32, "java/lang/String", JObject::null())?;
    for (i, path) in paths.iter().enumerate() {
        let path = env.new_string(path)?;
        env.set_object_array_element(&array, i as i32, path)?;
    }
    let null = JObject::null();
    env.call_static_method(
        "android/media/MediaScannerConnection",
        "scanFile",
        "(Landroid/content/Context;[Ljava/lang/String;[Ljava/lang/String;Landroid/media/MediaScannerConnection$OnScanCompletedListener;)V",
        &[
            JValue::Object(activity),
            JValue::Object(array.as_ref()),
            JValue::Object(&null),
            JValue::Object(&null),
        ],
    )?;
    Ok(())
}

/// `(display name, size)` of a `content://` URI, if the provider reports them.
pub fn query_name_size(app: &AppHandle, uri: &str) -> Option<(String, Option<u64>)> {
    let window = app.get_webview_window("main")?;
    let (tx, rx) = mpsc::channel();
    let uri = uri.to_string();
    window
        .with_webview(move |webview| {
            webview.jni_handle().exec(move |env, activity, _webview| {
                let result = query(env, activity, &uri);
                if result.is_err() {
                    let _ = env.exception_clear();
                }
                let _ = tx.send(result.ok().flatten());
            });
        })
        .ok()?;
    rx.recv_timeout(Duration::from_secs(5)).ok().flatten()
}

fn query(
    env: &mut JNIEnv,
    activity: &JObject,
    uri: &str,
) -> jni::errors::Result<Option<(String, Option<u64>)>> {
    let uri_str = env.new_string(uri)?;
    let uri = env
        .call_static_method(
            "android/net/Uri",
            "parse",
            "(Ljava/lang/String;)Landroid/net/Uri;",
            &[JValue::Object(&uri_str)],
        )?
        .l()?;
    let resolver = env
        .call_method(
            activity,
            "getContentResolver",
            "()Landroid/content/ContentResolver;",
            &[],
        )?
        .l()?;
    let null = JObject::null();
    let cursor = env
        .call_method(
            &resolver,
            "query",
            "(Landroid/net/Uri;[Ljava/lang/String;Ljava/lang/String;[Ljava/lang/String;Ljava/lang/String;)Landroid/database/Cursor;",
            &[
                JValue::Object(&uri),
                JValue::Object(&null),
                JValue::Object(&null),
                JValue::Object(&null),
                JValue::Object(&null),
            ],
        )?
        .l()?;
    if cursor.is_null() {
        return Ok(None);
    }

    let mut result = None;
    if env.call_method(&cursor, "moveToFirst", "()Z", &[])?.z()? {
        let name_idx = column(env, &cursor, "_display_name")?;
        if name_idx >= 0 {
            let name = env
                .call_method(
                    &cursor,
                    "getString",
                    "(I)Ljava/lang/String;",
                    &[JValue::Int(name_idx)],
                )?
                .l()?;
            if !name.is_null() {
                let name: String = env.get_string(&JString::from(name))?.into();
                let size_idx = column(env, &cursor, "_size")?;
                let size = if size_idx >= 0
                    && !env
                        .call_method(&cursor, "isNull", "(I)Z", &[JValue::Int(size_idx)])?
                        .z()?
                {
                    let s = env
                        .call_method(&cursor, "getLong", "(I)J", &[JValue::Int(size_idx)])?
                        .j()?;
                    u64::try_from(s).ok()
                } else {
                    None
                };
                result = Some((name, size));
            }
        }
    }
    env.call_method(&cursor, "close", "()V", &[])?;
    Ok(result)
}

fn column(env: &mut JNIEnv, cursor: &JObject, name: &str) -> jni::errors::Result<i32> {
    let name = env.new_string(name)?;
    env.call_method(
        cursor,
        "getColumnIndex",
        "(Ljava/lang/String;)I",
        &[JValue::Object(&name)],
    )?
    .i()
}

// ---------------------------------------------------------------------------
// Foreground service
// ---------------------------------------------------------------------------

// These must match TransferService.kt.
const SERVICE_CLASS: &str = "dev.rusp.app.TransferService";
const ACTION_STOP: &str = "dev.rusp.app.STOP";
const EXTRA_NOTIFICATION: &str = "notification";
const NOTIFICATION_ID: i32 = 1;

const CHANNEL_ID: &str = "transfers";
const LOCK_TAG: &str = "rusp:transfer";
/// Progress updates to the notification are limited to about one a second.
const UPDATE_EVERY: Duration = Duration::from_secs(1);

/// What is held while a transfer runs.
struct Foreground {
    /// Reused for every update of the notification.
    builder: Option<GlobalRef>,
    /// The wake lock and Wi-Fi locks.
    locks: Vec<GlobalRef>,
    phase: Phase,
    shown: Notice,
    shown_at: Instant,
}

static FOREGROUND: Mutex<Option<Foreground>> = Mutex::new(None);

/// Keep the foreground service in step with the transfer; `status` is `None`
/// when none is running. While one runs, the service stops Android from
/// suspending the app in the background, a wake lock keeps the CPU running
/// with the screen off, and Wi-Fi locks keep Wi-Fi out of power saving.
pub fn transfer_changed(app: &AppHandle, status: Option<&Status>) {
    let mut fg = FOREGROUND.lock().unwrap();
    let Some(st) = status else {
        if let Some(running) = fg.take() {
            stop(running);
        }
        return;
    };
    let Some(running) = fg.as_mut() else {
        *fg = Some(start(st));
        ask_notification_permission(app);
        return;
    };
    // Progress comes many times a second; other changes are rare and shown at once.
    if st.phase == Phase::Transferring
        && running.phase == st.phase
        && running.shown_at.elapsed() < UPDATE_EVERY
    {
        return;
    }
    running.phase = st.phase;
    let notice = super::notice(st);
    if notice == running.shown {
        return;
    }
    if let Some(builder) = &running.builder {
        with_env("notification update", |env, ctx| {
            let notification = render(env, builder, &notice)?;
            let manager = system_service(env, ctx, "notification")?;
            env.call_method(
                &manager,
                "notify",
                "(ILandroid/app/Notification;)V",
                &[JValue::Int(NOTIFICATION_ID), JValue::Object(&notification)],
            )?;
            Ok(())
        });
    }
    running.shown = notice;
    running.shown_at = Instant::now();
}

fn start(st: &Status) -> Foreground {
    let notice = super::notice(st);
    let builder = with_env("transfer notification", |env, ctx| {
        notification_builder(env, ctx, st.sending)
    });
    if let Some(builder) = &builder {
        with_env("foreground service", |env, ctx| {
            let notification = render(env, builder, &notice)?;
            let intent = service_intent(env, ctx)?;
            let key = env.new_string(EXTRA_NOTIFICATION)?;
            env.call_method(
                &intent,
                "putExtra",
                "(Ljava/lang/String;Landroid/os/Parcelable;)Landroid/content/Intent;",
                &[JValue::Object(&key), JValue::Object(&notification)],
            )?;
            let method = if sdk(env)? >= 26 {
                "startForegroundService"
            } else {
                "startService"
            };
            env.call_method(
                ctx,
                method,
                "(Landroid/content/Intent;)Landroid/content/ComponentName;",
                &[JValue::Object(&intent)],
            )?;
            Ok(())
        });
    }

    let mut locks = Vec::new();
    // PARTIAL_WAKE_LOCK
    locks.extend(with_env("wake lock", |env, ctx| {
        let power = system_service(env, ctx, "power")?;
        let tag = env.new_string(LOCK_TAG)?;
        let lock = env
            .call_method(
                &power,
                "newWakeLock",
                "(ILjava/lang/String;)Landroid/os/PowerManager$WakeLock;",
                &[JValue::Int(1), JValue::Object(&tag)],
            )?
            .l()?;
        hold(env, lock)
    }));
    // WIFI_MODE_FULL_HIGH_PERF keeps Wi-Fi out of power saving with the screen
    // off (deprecated in Android 14, which may ignore it); WIFI_MODE_FULL_LOW_LATENCY
    // (Android 10+) does the same, but only while Rusp is on screen.
    for (mode, min_sdk) in [(3, 0), (4, 29)] {
        let lock = with_env("Wi-Fi lock", |env, ctx| {
            if sdk(env)? < min_sdk {
                return Ok(None);
            }
            let wifi = system_service(env, ctx, "wifi")?;
            let tag = env.new_string(LOCK_TAG)?;
            let lock = env
                .call_method(
                    &wifi,
                    "createWifiLock",
                    "(ILjava/lang/String;)Landroid/net/wifi/WifiManager$WifiLock;",
                    &[JValue::Int(mode), JValue::Object(&tag)],
                )?
                .l()?;
            hold(env, lock).map(Some)
        });
        locks.extend(lock.flatten());
    }

    Foreground {
        builder,
        locks,
        phase: st.phase,
        shown: notice,
        shown_at: Instant::now(),
    }
}

fn stop(running: Foreground) {
    // Queued behind the start intent, so the service has gone into the
    // foreground (as Android requires) before it stops.
    with_env("stopping the foreground service", |env, ctx| {
        let intent = service_intent(env, ctx)?;
        let action = env.new_string(ACTION_STOP)?;
        env.call_method(
            &intent,
            "setAction",
            "(Ljava/lang/String;)Landroid/content/Intent;",
            &[JValue::Object(&action)],
        )?;
        env.call_method(
            ctx,
            "startService",
            "(Landroid/content/Intent;)Landroid/content/ComponentName;",
            &[JValue::Object(&intent)],
        )?;
        Ok(())
    });
    // Only does something if the notification outlived the service (it could
    // not start, or hit Android 15's time limit); the service removes its own.
    with_env("notification cancel", |env, ctx| {
        let manager = system_service(env, ctx, "notification")?;
        env.call_method(&manager, "cancel", "(I)V", &[JValue::Int(NOTIFICATION_ID)])?;
        Ok(())
    });
    // The references are let go of inside, while this thread is attached to
    // the JVM; dropped after `with_env` detached it, jni has to attach again
    // for each one, and warns.
    let Foreground { builder, locks, .. } = running;
    with_env("lock release", move |env, _| {
        for lock in locks {
            let released = (|| {
                if env.call_method(&lock, "isHeld", "()Z", &[])?.z()? {
                    env.call_method(&lock, "release", "()V", &[])?;
                }
                Ok::<_, jni::errors::Error>(())
            })();
            if let Err(e) = released {
                let _ = env.exception_clear();
                tracing::warn!("lock release failed: {e}");
            }
        }
        drop(builder);
        Ok(())
    });
}

fn hold(env: &mut JNIEnv, lock: JObject) -> jni::errors::Result<GlobalRef> {
    env.call_method(&lock, "setReferenceCounted", "(Z)V", &[JValue::Bool(0)])?;
    env.call_method(&lock, "acquire", "()V", &[])?;
    env.new_global_ref(lock)
}

fn service_intent<'a>(env: &mut JNIEnv<'a>, ctx: &JObject) -> jni::errors::Result<JObject<'a>> {
    let intent = env.new_object("android/content/Intent", "()V", &[])?;
    let class = env.new_string(SERVICE_CLASS)?;
    env.call_method(
        &intent,
        "setClassName",
        "(Landroid/content/Context;Ljava/lang/String;)Landroid/content/Intent;",
        &[JValue::Object(ctx), JValue::Object(&class)],
    )?;
    Ok(intent)
}

fn notification_builder(
    env: &mut JNIEnv,
    ctx: &JObject,
    sending: bool,
) -> jni::errors::Result<GlobalRef> {
    let builder = if sdk(env)? >= 26 {
        let id = env.new_string(CHANNEL_ID)?;
        let name = env.new_string("Transfers")?;
        // IMPORTANCE_LOW: in the shade and status bar, without sound.
        let channel = env.new_object(
            "android/app/NotificationChannel",
            "(Ljava/lang/String;Ljava/lang/CharSequence;I)V",
            &[JValue::Object(&id), JValue::Object(&name), JValue::Int(2)],
        )?;
        let manager = system_service(env, ctx, "notification")?;
        env.call_method(
            &manager,
            "createNotificationChannel",
            "(Landroid/app/NotificationChannel;)V",
            &[JValue::Object(&channel)],
        )?;
        env.new_object(
            "android/app/Notification$Builder",
            "(Landroid/content/Context;Ljava/lang/String;)V",
            &[JValue::Object(ctx), JValue::Object(&id)],
        )?
    } else {
        env.new_object(
            "android/app/Notification$Builder",
            "(Landroid/content/Context;)V",
            &[JValue::Object(ctx)],
        )?
    };
    let icon = if sending {
        "stat_sys_upload"
    } else {
        "stat_sys_download"
    };
    let icon = env.get_static_field("android/R$drawable", icon, "I")?.i()?;
    set(env, &builder, "setSmallIcon", "I", &[JValue::Int(icon)])?;
    set(env, &builder, "setOngoing", "Z", &[JValue::Bool(1)])?;
    set(env, &builder, "setOnlyAlertOnce", "Z", &[JValue::Bool(1)])?;
    let category = env.new_string("progress")?;
    set(
        env,
        &builder,
        "setCategory",
        "Ljava/lang/String;",
        &[JValue::Object(&category)],
    )?;
    if sdk(env)? >= 31 {
        // FOREGROUND_SERVICE_IMMEDIATE: don't hold the notification back for 10 s.
        set(
            env,
            &builder,
            "setForegroundServiceBehavior",
            "I",
            &[JValue::Int(1)],
        )?;
    }

    // Tapping the notification brings Rusp back.
    let packages = env
        .call_method(
            ctx,
            "getPackageManager",
            "()Landroid/content/pm/PackageManager;",
            &[],
        )?
        .l()?;
    let package = env
        .call_method(ctx, "getPackageName", "()Ljava/lang/String;", &[])?
        .l()?;
    let launch = env
        .call_method(
            &packages,
            "getLaunchIntentForPackage",
            "(Ljava/lang/String;)Landroid/content/Intent;",
            &[JValue::Object(&package)],
        )?
        .l()?;
    if !launch.is_null() {
        const FLAG_IMMUTABLE: i32 = 0x0400_0000;
        let pending = env
            .call_static_method(
                "android/app/PendingIntent",
                "getActivity",
                "(Landroid/content/Context;ILandroid/content/Intent;I)Landroid/app/PendingIntent;",
                &[
                    JValue::Object(ctx),
                    JValue::Int(0),
                    JValue::Object(&launch),
                    JValue::Int(FLAG_IMMUTABLE),
                ],
            )?
            .l()?;
        set(
            env,
            &builder,
            "setContentIntent",
            "Landroid/app/PendingIntent;",
            &[JValue::Object(&pending)],
        )?;
    }
    env.new_global_ref(builder)
}

/// Fill the builder in with `notice` and build the notification.
fn render<'a>(
    env: &mut JNIEnv<'a>,
    builder: &JObject,
    notice: &Notice,
) -> jni::errors::Result<JObject<'a>> {
    let title = env.new_string(&notice.title)?;
    let text = env.new_string(&notice.text)?;
    let charseq = "Ljava/lang/CharSequence;";
    set(
        env,
        builder,
        "setContentTitle",
        charseq,
        &[JValue::Object(&title)],
    )?;
    set(
        env,
        builder,
        "setContentText",
        charseq,
        &[JValue::Object(&text)],
    )?;
    let (max, progress, indeterminate) = match notice.percent {
        Some(p) => (100, i32::from(p), false),
        None => (0, 0, true),
    };
    set(
        env,
        builder,
        "setProgress",
        "IIZ",
        &[
            JValue::Int(max),
            JValue::Int(progress),
            JValue::Bool(indeterminate.into()),
        ],
    )?;
    env.call_method(builder, "build", "()Landroid/app/Notification;", &[])?
        .l()
}

/// Call a `Notification.Builder` setter taking arguments of JNI type `args`.
fn set(
    env: &mut JNIEnv,
    builder: &JObject,
    method: &str,
    args: &str,
    values: &[JValue],
) -> jni::errors::Result<()> {
    let sig = format!("({args})Landroid/app/Notification$Builder;");
    env.call_method(builder, method, sig, values)?;
    Ok(())
}

/// Android 13+ hides notifications, this one included, until the user allows
/// them. Asked on the first transfer of each run; transfers work either way.
fn ask_notification_permission(app: &AppHandle) {
    static ASKED: AtomicBool = AtomicBool::new(false);
    if ASKED.swap(true, Ordering::Relaxed) {
        return;
    }
    let Some(window) = app.get_webview_window("main") else {
        return;
    };
    let _ = window.with_webview(|webview| {
        webview.jni_handle().exec(|env, activity, _webview| {
            if let Err(e) = request_notification_permission(env, activity) {
                let _ = env.exception_clear();
                tracing::warn!("could not ask to show notifications: {e}");
            }
        });
    });
}

fn request_notification_permission(
    env: &mut JNIEnv,
    activity: &JObject,
) -> jni::errors::Result<()> {
    if sdk(env)? < 33 {
        return Ok(());
    }
    let permission = env.new_string("android.permission.POST_NOTIFICATIONS")?;
    let state = env
        .call_method(
            activity,
            "checkSelfPermission",
            "(Ljava/lang/String;)I",
            &[JValue::Object(&permission)],
        )?
        .i()?;
    // Anything but PERMISSION_GRANTED.
    if state != 0 {
        let permissions = env.new_object_array(1, "java/lang/String", &permission)?;
        env.call_method(
            activity,
            "requestPermissions",
            "([Ljava/lang/String;I)V",
            &[JValue::Object(permissions.as_ref()), JValue::Int(1)],
        )?;
    }
    Ok(())
}

pub(crate) fn system_service<'a>(
    env: &mut JNIEnv<'a>,
    ctx: &JObject,
    name: &str,
) -> jni::errors::Result<JObject<'a>> {
    let name = env.new_string(name)?;
    env.call_method(
        ctx,
        "getSystemService",
        "(Ljava/lang/String;)Ljava/lang/Object;",
        &[JValue::Object(&name)],
    )?
    .l()
}

/// `Build.VERSION.SDK_INT`
pub(crate) fn sdk(env: &mut JNIEnv) -> jni::errors::Result<i32> {
    static SDK: OnceLock<i32> = OnceLock::new();
    if let Some(sdk) = SDK.get() {
        return Ok(*sdk);
    }
    let sdk = env
        .get_static_field("android/os/Build$VERSION", "SDK_INT", "I")?
        .i()?;
    Ok(*SDK.get_or_init(|| sdk))
}

/// Run `f` on this thread with the application context. Unlike `with_webview`
/// this runs right away, so start, updates and stop stay in order, and it
/// still works if the activity is gone (Android may destroy it mid-transfer).
pub(crate) fn with_env<T>(
    what: &str,
    f: impl FnOnce(&mut JNIEnv, &JObject) -> jni::errors::Result<T>,
) -> Option<T> {
    let android = ndk_context::android_context();
    // SAFETY: Tauri sets these up when the app starts, from the JVM and a
    // global reference to the application context; both live as long as the process.
    let vm = unsafe { JavaVM::from_raw(android.vm().cast()) }.ok()?;
    let ctx = unsafe { JObject::from_raw(android.context().cast()) };
    let mut env = vm.attach_current_thread().ok()?;
    let result = env.with_local_frame(16, |env| f(env, &ctx));
    if let Err(e) = &result {
        let _ = env.exception_clear();
        tracing::warn!("{what} failed: {e}");
    }
    result.ok()
}
