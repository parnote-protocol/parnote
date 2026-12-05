// SPDX-License-Identifier: MIT OR Apache-2.0
//! The Worker's host object, bridged to the `parnote-ffi-common` callback
//! traits the mobile bindings implement in Kotlin and Swift.
//!
//! The host is a plain JavaScript object living in the same dedicated Worker
//! as the `.wasm`. Every method is synchronous: HTTP is a synchronous
//! `XMLHttpRequest` (allowed in dedicated Workers), storage is an OPFS
//! `FileSystemSyncAccessHandle`, the witness generator is circom's
//! `transact.wasm`. The SDK's futures therefore complete on first poll.
//!
//! `ffi-common` callbacks must be `Send + Sync`; a `JsValue` is neither. The
//! object is kept in a thread-local slot and the callback holds only its
//! index, so no `unsafe` is needed (the crate forbids it). `wasm32` without
//! atomics has exactly one thread, the Worker's.

use std::cell::RefCell;

use js_sys::{Array, Function, Reflect, Uint8Array};
use parnote_ffi_common::{
    callbacks::{
        HostBurnedKeysStore, HostClockCallback, HostHttpTransportCallback, HostKeyAllocatorStore, HostWalHeadStore,
        HostWalStorage, HostWitnessCallback,
    },
    error::{CommonError, CommonResult},
    types::{CommonHttpHeader, CommonHttpResponse},
};
use wasm_bindgen::{JsCast, JsValue};

thread_local! {
    static HOSTS: RefCell<Vec<Option<JsValue>>> = const { RefCell::new(Vec::new()) };
}

/// Handle to a registered host object.
#[derive(Debug, Clone, Copy)]
pub struct JsHost(usize);

impl JsHost {
    pub fn register(obj: JsValue) -> Self {
        HOSTS.with(|h| {
            let mut h = h.borrow_mut();
            h.push(Some(obj));
            JsHost(h.len() - 1)
        })
    }

    pub fn release(self) {
        HOSTS.with(|h| {
            if let Some(slot) = h.borrow_mut().get_mut(self.0) {
                *slot = None;
            }
        });
    }

    fn obj(&self) -> CommonResult<JsValue> {
        HOSTS
            .with(|h| h.borrow().get(self.0).cloned().flatten())
            .ok_or_else(|| CommonError::Other { message: "host object released".into() })
    }

    fn call(&self, method: &str, args: &[JsValue]) -> CommonResult<JsValue> {
        let obj = self.obj()?;
        let f: Function = Reflect::get(&obj, &JsValue::from_str(method))
            .ok()
            .and_then(|v| v.dyn_into::<Function>().ok())
            .ok_or_else(|| CommonError::Config { message: format!("host method {method} missing") })?;
        let arr = Array::new();
        for a in args {
            arr.push(a);
        }
        f.apply(&obj, &arr).map_err(|e| CommonError::Other { message: format!("{method}: {}", js_err(&e)) })
    }

    fn call_bytes(&self, method: &str, args: &[JsValue]) -> CommonResult<Option<Vec<u8>>> {
        let v = self.call(method, args)?;
        if v.is_null() || v.is_undefined() {
            return Ok(None);
        }
        let a: Uint8Array =
            v.dyn_into().map_err(|_| CommonError::Encoding { message: format!("{method} must return bytes") })?;
        Ok(Some(a.to_vec()))
    }
}

pub fn js_err(e: &JsValue) -> String {
    e.as_string()
        .or_else(|| Reflect::get(e, &JsValue::from_str("message")).ok().and_then(|m| m.as_string()))
        .unwrap_or_else(|| "JavaScript error".into())
}

fn bytes(b: &[u8]) -> JsValue {
    Uint8Array::from(b).into()
}

fn headers_js(headers: &[CommonHttpHeader]) -> JsValue {
    let arr = Array::new();
    for h in headers {
        let pair = Array::new();
        pair.push(&JsValue::from_str(&h.name));
        pair.push(&JsValue::from_str(&h.value));
        arr.push(&pair);
    }
    arr.into()
}

fn response(v: JsValue) -> CommonResult<CommonHttpResponse> {
    let num = |k: &str| Reflect::get(&v, &JsValue::from_str(k)).ok().and_then(|x| x.as_f64());
    let status =
        num("status").ok_or_else(|| CommonError::Encoding { message: "HTTP response without status".into() })?;
    let body: Uint8Array = Reflect::get(&v, &JsValue::from_str("body"))
        .ok()
        .and_then(|b| b.dyn_into().ok())
        .ok_or_else(|| CommonError::Encoding { message: "HTTP response without body bytes".into() })?;
    Ok(CommonHttpResponse {
        status: status as u16,
        retry_after_s: num("retryAfterS").map(|s| s as u64),
        body: body.to_vec(),
    })
}

impl HostHttpTransportCallback for JsHost {
    fn post(&self, url: String, headers: Vec<CommonHttpHeader>, body: Vec<u8>) -> CommonResult<CommonHttpResponse> {
        response(self.call("httpPost", &[JsValue::from_str(&url), headers_js(&headers), bytes(&body)])?)
    }

    fn get(&self, url: String, headers: Vec<CommonHttpHeader>) -> CommonResult<CommonHttpResponse> {
        response(self.call("httpGet", &[JsValue::from_str(&url), headers_js(&headers)])?)
    }
}

impl HostClockCallback for JsHost {
    fn device_utc(&self) -> CommonResult<i64> {
        self.call("nowUtc", &[])?
            .as_f64()
            .map(|f| f as i64)
            .ok_or_else(|| CommonError::Encoding { message: "nowUtc must return a number".into() })
    }

    fn monotonic_ms(&self) -> CommonResult<u64> {
        self.call("monoMs", &[])?
            .as_f64()
            .map(|f| f.max(0.0) as u64)
            .ok_or_else(|| CommonError::Encoding { message: "monoMs must return a number".into() })
    }
}

impl HostWalStorage for JsHost {
    fn append(&self, swap_id_hex: String, b: Vec<u8>) -> CommonResult<()> {
        self.call("walAppend", &[JsValue::from_str(&swap_id_hex), bytes(&b)]).map(|_| ())
    }

    fn sync(&self, swap_id_hex: String) -> CommonResult<()> {
        self.call("walSync", &[JsValue::from_str(&swap_id_hex)]).map(|_| ())
    }

    fn read_all(&self, swap_id_hex: String) -> CommonResult<Vec<u8>> {
        Ok(self.call_bytes("walReadAll", &[JsValue::from_str(&swap_id_hex)])?.unwrap_or_default())
    }

    fn truncate(&self, swap_id_hex: String, len: u64) -> CommonResult<()> {
        self.call("walTruncate", &[JsValue::from_str(&swap_id_hex), JsValue::from_f64(len as f64)]).map(|_| ())
    }
}

impl HostWalHeadStore for JsHost {
    fn read_head(&self, swap_id_hex: String) -> CommonResult<Option<Vec<u8>>> {
        self.call_bytes("headRead", &[JsValue::from_str(&swap_id_hex)])
    }

    fn write_head(&self, swap_id_hex: String, head: Vec<u8>) -> CommonResult<()> {
        self.call("headWrite", &[JsValue::from_str(&swap_id_hex), bytes(&head)]).map(|_| ())
    }

    fn delete_head(&self, swap_id_hex: String) -> CommonResult<()> {
        self.call("headDelete", &[JsValue::from_str(&swap_id_hex)]).map(|_| ())
    }
}

impl HostBurnedKeysStore for JsHost {
    fn load_burned_keys(&self) -> CommonResult<Option<Vec<u8>>> {
        self.call_bytes("stateLoad", &[JsValue::from_str("burned-keys")])
    }

    fn save_burned_keys(&self, b: Vec<u8>) -> CommonResult<()> {
        self.call("stateSave", &[JsValue::from_str("burned-keys"), bytes(&b)]).map(|_| ())
    }
}

impl HostKeyAllocatorStore for JsHost {
    fn load_key_allocator(&self) -> CommonResult<Option<Vec<u8>>> {
        self.call_bytes("stateLoad", &[JsValue::from_str("key-allocator")])
    }

    fn save_key_allocator(&self, b: Vec<u8>) -> CommonResult<()> {
        self.call("stateSave", &[JsValue::from_str("key-allocator"), bytes(&b)]).map(|_| ())
    }
}

impl HostWitnessCallback for JsHost {
    fn generate_wtns(&self, input_json: String) -> CommonResult<Vec<u8>> {
        // The input carries spending secrets: wipe the Rust copy once the
        // host has its own (JavaScript strings cannot be wiped, `W-8`).
        let input_json = zeroize::Zeroizing::new(input_json);
        self.call_bytes("witness", &[JsValue::from_str(&input_json)])?
            .ok_or_else(|| CommonError::Prover { message: "witness generator returned nothing".into() })
    }
}
