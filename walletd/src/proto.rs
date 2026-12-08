// SPDX-License-Identifier: AGPL-3.0-or-later
//! The walletd IPC wire contract (`PARNOTE_STUDIO_M2_PLAN.md` Section 2).
//!
//! Request: `{"v":1,"id":<u64 >= 1>,"method":"...","idem":"<32 lowercase hex>","params":{...}}`.
//! Response: `{"v":1,"id":<u64>,"ok":{...}}` or `{"v":1,"id":<u64>,"err":{"code":"E_*","detail":{...}}}`.
//! Push (only after `subscribe`): `{"v":1,"event":"swap.state"|"net.state","params":{...}}`.
//!
//! `id` `0` is reserved for connection-level errors (`E_FRAME`). `idem` is
//! required on state-changing methods (`swap.prepare`, `swap.cancel`) and
//! optional, but still validated, on read-only ones. There is deliberately
//! no `swap.confirm`: see [`METHODS`] and [`crate::confirmer`].

use serde_json::{Map, Value, json};

use crate::error::{ErrorCode, WireError};
use crate::frame::{FrameError, as_u64};

/// Protocol version.
pub const PROTO_VERSION: u64 = 1;

/// The complete method table. Nothing outside this list is dispatched, and
/// no entry can move an intent to `confirmed`.
pub const METHODS: [&str; 11] = [
    "hello",
    "status",
    "subscribe",
    "swap.prepare",
    "swap.cancel",
    "swap.status",
    "maker.inventory",
    "receipt.get",
    "receipt.verify",
    "telemetry.nodes",
    "maker.market",
];

/// Push event names.
pub const EVENT_SWAP_STATE: &str = "swap.state";
pub const EVENT_NET_STATE: &str = "net.state";

/// Methods that change state and therefore require `idem`.
pub fn requires_idem(method: &str) -> bool {
    matches!(method, "swap.prepare" | "swap.cancel")
}

/// A 128-bit idempotency key, as 32 lowercase hex characters.
#[derive(Clone, Debug, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct Idem(String);

impl Idem {
    pub fn parse(s: &str) -> Option<Idem> {
        if s.len() == 32 && s.bytes().all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b)) {
            Some(Idem(s.to_owned()))
        } else {
            None
        }
    }

    pub fn as_str(&self) -> &str {
        &self.0
    }
}

/// A validated request envelope.
#[derive(Clone, Debug, PartialEq)]
pub struct Request {
    pub id: u64,
    pub method: String,
    pub idem: Option<Idem>,
    pub params: Map<String, Value>,
}

/// Outcome of parsing a frame's object.
#[derive(Debug, PartialEq)]
pub enum Parsed {
    Ok(Request),
    /// A typed error the client can match to its request id.
    Reject {
        id: u64,
        err: WireError,
    },
    /// No usable `id`: answered with `E_FRAME` and the connection closes.
    Frame(FrameError, &'static str),
}

/// Validates the envelope of one request object.
pub fn parse_request(obj: Map<String, Value>) -> Parsed {
    let id = match obj.get("id").and_then(as_u64) {
        Some(id) if id >= 1 => id,
        _ => return Parsed::Frame(FrameError::NotObject, "bad_id"),
    };
    for k in obj.keys() {
        if !matches!(k.as_str(), "v" | "id" | "method" | "idem" | "params") {
            return Parsed::Reject { id, err: WireError::params(k, "unknown_field") };
        }
    }
    match obj.get("v").and_then(as_u64) {
        Some(PROTO_VERSION) => {}
        _ => {
            return Parsed::Reject {
                id,
                err: WireError::new(ErrorCode::Version).with("supported", json!([PROTO_VERSION])),
            };
        }
    }
    let method = match obj.get("method") {
        Some(Value::String(m)) if !m.is_empty() && m.len() <= 64 => m.clone(),
        _ => return Parsed::Reject { id, err: WireError::params("method", "missing_or_not_string") },
    };
    let idem = match obj.get("idem") {
        None => None,
        Some(Value::String(s)) => match Idem::parse(s) {
            Some(i) => Some(i),
            None => return Parsed::Reject { id, err: WireError::params("idem", "not_128_bit_lowercase_hex") },
        },
        Some(_) => return Parsed::Reject { id, err: WireError::params("idem", "not_string") },
    };
    let params = match obj.get("params") {
        None => Map::new(),
        Some(Value::Object(p)) => p.clone(),
        Some(_) => return Parsed::Reject { id, err: WireError::params("params", "not_object") },
    };
    if !METHODS.contains(&method.as_str()) {
        return Parsed::Reject { id, err: WireError::new(ErrorCode::Method).with("method", method) };
    }
    if requires_idem(&method) && idem.is_none() {
        return Parsed::Reject { id, err: WireError::params("idem", "required") };
    }
    Parsed::Ok(Request { id, method, idem, params })
}

pub fn ok(id: u64, body: Value) -> Value {
    json!({"v": PROTO_VERSION, "id": id, "ok": body})
}

pub fn err(id: u64, e: &WireError) -> Value {
    json!({"v": PROTO_VERSION, "id": id, "err": e.to_json()})
}

/// The connection-level `E_FRAME` answer (`id` `0`).
pub fn frame_err(e: &FrameError, reason: &'static str) -> Value {
    let mut we = WireError::new(ErrorCode::Frame).with("reason", reason);
    if let FrameError::Oversized(n) = e {
        we = we.with("len", *n).with("max", crate::frame::MAX_FRAME as u64);
    }
    err(0, &we)
}

pub fn event(name: &str, params: Value) -> Value {
    json!({"v": PROTO_VERSION, "event": name, "params": params})
}

/// Strict reader over a `params` object: every key must be consumed, so an
/// unknown parameter is `E_PARAMS` rather than silently ignored.
#[derive(Debug)]
pub struct Params {
    map: Map<String, Value>,
}

impl Params {
    pub fn new(map: Map<String, Value>) -> Self {
        Params { map }
    }

    pub fn opt(&mut self, key: &str) -> Option<Value> {
        self.map.remove(key)
    }

    pub fn str(&mut self, key: &str) -> Result<String, WireError> {
        match self.map.remove(key) {
            Some(Value::String(s)) => Ok(s),
            Some(_) => Err(WireError::params(key, "not_string")),
            None => Err(WireError::params(key, "missing")),
        }
    }

    pub fn opt_str(&mut self, key: &str) -> Result<Option<String>, WireError> {
        match self.map.remove(key) {
            Some(Value::String(s)) => Ok(Some(s)),
            Some(_) => Err(WireError::params(key, "not_string")),
            None => Ok(None),
        }
    }

    /// A `u64` sent as a base-10 integer string without sign, leading zeros
    /// or spaces (the `MAKER_API.md` amount convention).
    pub fn dec_u64(&mut self, key: &str) -> Result<u64, WireError> {
        let s = self.str(key)?;
        parse_dec_u64(&s).ok_or_else(|| WireError::params(key, "not_base10_u64_string"))
    }

    /// A small integer sent as a JSON number.
    pub fn u64(&mut self, key: &str) -> Result<u64, WireError> {
        match self.map.remove(key) {
            Some(v) => as_u64(&v).ok_or_else(|| WireError::params(key, "not_u64")),
            None => Err(WireError::params(key, "missing")),
        }
    }

    /// Fails on the first key nobody consumed.
    pub fn finish(self) -> Result<(), WireError> {
        match self.map.keys().next() {
            Some(k) => Err(WireError::params(k, "unknown_field")),
            None => Ok(()),
        }
    }
}

/// Canonical base-10 `u64`: digits only, no leading zero unless `"0"`.
pub fn parse_dec_u64(s: &str) -> Option<u64> {
    if s.is_empty() || s.len() > 20 || !s.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    if s.len() > 1 && s.starts_with('0') {
        return None;
    }
    s.parse().ok()
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::frame::parse_object;

    fn p(s: &str) -> Parsed {
        parse_request(parse_object(s.as_bytes()).unwrap())
    }

    #[test]
    fn method_table_has_no_confirm_or_approval_entry() {
        for m in METHODS {
            let l = m.to_ascii_lowercase();
            for bad in ["confirm", "approve", "sign", "unlock", "accept", "authorize"] {
                assert!(!l.contains(bad), "{m} must not be an IPC method");
            }
        }
    }

    #[test]
    fn valid_request() {
        let r = p(r#"{"v":1,"id":7,"method":"hello"}"#);
        assert_eq!(r, Parsed::Ok(Request { id: 7, method: "hello".into(), idem: None, params: Map::new() }));
    }

    #[test]
    fn bad_id_is_a_frame_error() {
        for s in [
            r#"{"v":1,"method":"hello"}"#,
            r#"{"v":1,"id":0,"method":"hello"}"#,
            r#"{"v":1,"id":-1,"method":"hello"}"#,
            r#"{"v":1,"id":"1","method":"hello"}"#,
        ] {
            assert!(matches!(p(s), Parsed::Frame(_, "bad_id")), "{s}");
        }
    }

    #[test]
    fn version_method_idem_params_rejections() {
        let code = |s: &str| match p(s) {
            Parsed::Reject { err, .. } => err.code,
            other => panic!("{other:?}"),
        };
        assert_eq!(code(r#"{"v":2,"id":1,"method":"hello"}"#), ErrorCode::Version);
        assert_eq!(code(r#"{"id":1,"method":"hello"}"#), ErrorCode::Version);
        assert_eq!(code(r#"{"v":1,"id":1,"method":"swap.confirm"}"#), ErrorCode::Method);
        assert_eq!(code(r#"{"v":1,"id":1,"method":"nope"}"#), ErrorCode::Method);
        assert_eq!(code(r#"{"v":1,"id":1}"#), ErrorCode::Params);
        assert_eq!(code(r#"{"v":1,"id":1,"method":"hello","extra":1}"#), ErrorCode::Params);
        assert_eq!(
            code(r#"{"v":1,"id":1,"method":"hello","idem":"ABCDEF00ABCDEF00ABCDEF00ABCDEF00"}"#),
            ErrorCode::Params
        );
        assert_eq!(code(r#"{"v":1,"id":1,"method":"hello","idem":"00"}"#), ErrorCode::Params);
        assert_eq!(code(r#"{"v":1,"id":1,"method":"hello","params":[]}"#), ErrorCode::Params);
        assert_eq!(code(r#"{"v":1,"id":1,"method":"swap.prepare","params":{}}"#), ErrorCode::Params);
        assert_eq!(code(r#"{"v":1,"id":1,"method":"swap.cancel","params":{}}"#), ErrorCode::Params);
    }

    #[test]
    fn dec_u64_is_canonical() {
        assert_eq!(parse_dec_u64("0"), Some(0));
        assert_eq!(parse_dec_u64("18446744073709551615"), Some(u64::MAX));
        for bad in ["", "01", "+1", "-1", " 1", "1 ", "18446744073709551616", "1e3", "0x10"] {
            assert_eq!(parse_dec_u64(bad), None, "{bad}");
        }
    }

    #[test]
    fn params_reader_rejects_leftovers() {
        let mut ps = Params::new(parse_object(br#"{"a":"1","b":2}"#).unwrap());
        assert_eq!(ps.dec_u64("a").unwrap(), 1);
        assert_eq!(ps.finish().unwrap_err().detail["field"], "b");
    }
}
