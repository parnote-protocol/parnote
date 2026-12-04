// SPDX-License-Identifier: AGPL-3.0-or-later
//! Integer-only RFC 8785 JSON Canonicalization Scheme (JCS).
//!
//! Rejects any JSON floating-point number anywhere in the document per
//! `MIRROR_AND_REGISTRY.md` Section 5.2 and `spec/MAKER_API.md` Section 1.1.

use serde_json::Value;

use crate::error::{HttpErrorCode, MakerError, Result};

/// Serializes `value` into integer-only RFC 8785 JCS bytes, rejecting any float
/// or non-ASCII object key.
pub fn to_jcs_string(value: &Value) -> Result<String> {
    let mut out = String::new();
    write_jcs(value, &mut out)?;
    Ok(out)
}

fn write_jcs(v: &Value, out: &mut String) -> Result<()> {
    match v {
        Value::Null => out.push_str("null"),
        Value::Bool(b) => out.push_str(if *b { "true" } else { "false" }),
        Value::Number(n) => {
            if let Some(u) = n.as_u64() {
                out.push_str(&u.to_string());
            } else if let Some(i) = n.as_i64() {
                out.push_str(&i.to_string());
            } else {
                return Err(MakerError::http(
                    HttpErrorCode::InvalidRequest,
                    format!("floating-point JSON number {n} is strictly forbidden"),
                ));
            }
        }
        Value::String(s) => {
            write_jcs_str(s, out);
        }
        Value::Array(arr) => {
            out.push('[');
            for (idx, item) in arr.iter().enumerate() {
                if idx > 0 {
                    out.push(',');
                }
                write_jcs(item, out)?;
            }
            out.push(']');
        }
        Value::Object(map) => {
            let mut keys: Vec<&String> = map.keys().collect();
            keys.sort_by(|a, b| a.as_bytes().cmp(b.as_bytes()));
            out.push('{');
            for (idx, k) in keys.iter().enumerate() {
                if !k.is_ascii() {
                    return Err(MakerError::http(
                        HttpErrorCode::InvalidRequest,
                        "non-ASCII object key forbidden in JCS",
                    ));
                }
                if idx > 0 {
                    out.push(',');
                }
                write_jcs_str(k, out);
                out.push(':');
                write_jcs(&map[*k], out)?;
            }
            out.push('}');
        }
    }
    Ok(())
}

fn write_jcs_str(s: &str, out: &mut String) {
    out.push('"');
    for ch in s.chars() {
        match ch {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            '\x08' => out.push_str("\\b"),
            '\x0c' => out.push_str("\\f"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            c if (c as u32) < 0x20 => {
                use core::fmt::Write as _;
                let _ = write!(out, "\\u{:04x}", c as u32);
            }
            c => out.push(c),
        }
    }
    out.push('"');
}

/// Validates recursively that a JSON document contains zero floating-point values.
pub fn reject_floats(v: &Value) -> Result<()> {
    match v {
        Value::Number(n) if n.is_f64() && n.as_i64().is_none() && n.as_u64().is_none() => {
            Err(MakerError::http(
                HttpErrorCode::InvalidRequest,
                format!("floating-point number {n} is forbidden"),
            ))
        }
        Value::Array(arr) => {
            for item in arr {
                reject_floats(item)?;
            }
            Ok(())
        }
        Value::Object(map) => {
            for val in map.values() {
                reject_floats(val)?;
            }
            Ok(())
        }
        _ => Ok(()),
    }
}
