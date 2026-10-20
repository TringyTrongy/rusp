//! Android helpers, in Rust over JNI: file names for picked `content://` URIs
//! (they don't contain one), the Wi-Fi multicast lock for LAN discovery, and
//! media scans so received files show up in the Files app and pickers.

use std::sync::{OnceLock, mpsc};
use std::time::Duration;

use jni::JNIEnv;
use jni::objects::{GlobalRef, JObject, JString, JValue};
use tauri::{AppHandle, Manager};

/// Held for the life of the app so the Java object is never collected (which would release it).
static MULTICAST_LOCK: OnceLock<GlobalRef> = OnceLock::new();

/// Many devices drop broadcast packets unless an app holds a Wi-Fi multicast
/// lock; without it, LAN discovery fails when the phone is the sender.
pub fn acquire_multicast_lock(app: &AppHandle) {
    if MULTICAST_LOCK.get().is_some() {
        return;
    }
    let Some(window) = app.get_webview_window("main") else {
        return;
    };
    let _ = window.with_webview(|webview| {
        webview.jni_handle().exec(
            |env, activity, _webview| match multicast_lock(env, activity) {
                Ok(lock) => {
                    let _ = MULTICAST_LOCK.set(lock);
                }
                Err(e) => {
                    let _ = env.exception_clear();
                    tracing::warn!("could not acquire multicast lock: {e}");
                }
            },
        );
    });
}

fn multicast_lock(env: &mut JNIEnv, activity: &JObject) -> jni::errors::Result<GlobalRef> {
    let ctx = env
        .call_method(
            activity,
            "getApplicationContext",
            "()Landroid/content/Context;",
            &[],
        )?
        .l()?;
    let service = env.new_string("wifi")?;
    let wifi = env
        .call_method(
            &ctx,
            "getSystemService",
            "(Ljava/lang/String;)Ljava/lang/Object;",
            &[JValue::Object(&service)],
        )?
        .l()?;
    let tag = env.new_string("rusp")?;
    let lock = env
        .call_method(
            &wifi,
            "createMulticastLock",
            "(Ljava/lang/String;)Landroid/net/wifi/WifiManager$MulticastLock;",
            &[JValue::Object(&tag)],
        )?
        .l()?;
    env.call_method(&lock, "setReferenceCounted", "(Z)V", &[JValue::Bool(0)])?;
    env.call_method(&lock, "acquire", "()V", &[])?;
    env.new_global_ref(lock)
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
