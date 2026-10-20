//! Thin bindings to the Tauri JS API (`window.__TAURI__`, enabled by `withGlobalTauri`).

use serde::Serialize;
use serde::de::DeserializeOwned;
use wasm_bindgen::prelude::*;

#[wasm_bindgen]
extern "C" {
    #[wasm_bindgen(js_namespace = ["window", "__TAURI__", "core"], js_name = invoke, catch)]
    async fn invoke_raw(cmd: &str, args: JsValue) -> Result<JsValue, JsValue>;

    #[wasm_bindgen(js_namespace = ["window", "__TAURI__", "event"], js_name = listen, catch)]
    async fn listen_raw(
        event: &str,
        handler: &Closure<dyn FnMut(JsValue)>,
    ) -> Result<JsValue, JsValue>;

    #[wasm_bindgen(js_namespace = ["navigator", "clipboard"], js_name = writeText, catch)]
    async fn write_text(text: &str) -> Result<JsValue, JsValue>;
}

#[derive(Serialize)]
pub struct NoArgs {}

fn js_error(e: JsValue) -> String {
    e.as_string().unwrap_or_else(|| format!("{e:?}"))
}

async fn invoke(cmd: &str, args: &impl Serialize) -> Result<JsValue, String> {
    let args = args
        .serialize(&serde_wasm_bindgen::Serializer::json_compatible())
        .map_err(|e| e.to_string())?;
    invoke_raw(cmd, args).await.map_err(js_error)
}

/// Call a command and decode its result.
pub async fn call<T: DeserializeOwned>(cmd: &str, args: &impl Serialize) -> Result<T, String> {
    let v = invoke(cmd, args).await?;
    serde_wasm_bindgen::from_value(v).map_err(|e| e.to_string())
}

/// Call a command whose result we don't need.
pub async fn run(cmd: &str, args: &impl Serialize) -> Result<(), String> {
    invoke(cmd, args).await.map(|_| ())
}

/// Subscribe to a backend event for the lifetime of the page.
pub async fn listen<T: DeserializeOwned + 'static>(event: &str, mut f: impl FnMut(T) + 'static) {
    let closure = Closure::<dyn FnMut(JsValue)>::new(move |ev: JsValue| {
        let Ok(payload) = js_sys::Reflect::get(&ev, &JsValue::from_str("payload")) else {
            return;
        };
        match serde_wasm_bindgen::from_value::<T>(payload) {
            Ok(v) => f(v),
            Err(e) => leptos::logging::error!("bad event payload: {e}"),
        }
    });
    if let Err(e) = listen_raw(event, &closure).await {
        leptos::logging::error!("listen failed: {}", js_error(e));
    }
    closure.forget();
}

pub async fn copy(text: &str) -> Result<(), String> {
    write_text(text).await.map(|_| ()).map_err(js_error)
}
