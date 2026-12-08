// SPDX-License-Identifier: AGPL-3.0-or-later
//! Integer-only RFC 8785 JSON Canonicalization Scheme (JCS), the same subset
//! `parnote-maker` uses (`maker/src/jcs.rs`): object keys must be ASCII and
//! sort bytewise, and floating-point numbers are refused anywhere.

use core::fmt::Write as _;

use serde_json::Value;

/// Why a value has no canonical form.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum JcsError {
    Float,
    NonAsciiKey,
}

impl core::fmt::Display for JcsError {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.write_str(match self {
            JcsError::Float => "floating-point number has no canonical form here",
            JcsError::NonAsciiKey => "non-ASCII object key",
        })
    }
}

impl std::error::Error for JcsError {}

/// Canonical JCS bytes of `value`.
pub fn to_jcs(value: &Value) -> Result<String, JcsError> {
    let mut out = String::new();
    write(value, &mut out)?;
    Ok(out)
}

fn write(v: &Value, out: &mut String) -> Result<(), JcsError> {
    match v {
        Value::Null => out.push_str("null"),
        Value::Bool(b) => out.push_str(if *b { "true" } else { "false" }),
        Value::Number(n) => {
            if let Some(u) = n.as_u64() {
                let _ = write!(out, "{u}");
            } else if let Some(i) = n.as_i64() {
                let _ = write!(out, "{i}");
            } else {
                return Err(JcsError::Float);
            }
        }
        Value::String(s) => write_str(s, out),
        Value::Array(a) => {
            out.push('[');
            for (i, item) in a.iter().enumerate() {
                if i > 0 {
                    out.push(',');
                }
                write(item, out)?;
            }
            out.push(']');
        }
        Value::Object(m) => {
            let mut keys: Vec<&String> = m.keys().collect();
            keys.sort_by(|a, b| a.as_bytes().cmp(b.as_bytes()));
            out.push('{');
            for (i, k) in keys.iter().enumerate() {
                if !k.is_ascii() {
                    return Err(JcsError::NonAsciiKey);
                }
                if i > 0 {
                    out.push(',');
                }
                write_str(k, out);
                out.push(':');
                write(&m[*k], out)?;
            }
            out.push('}');
        }
    }
    Ok(())
}

fn write_str(s: &str, out: &mut String) {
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
                let _ = write!(out, "\\u{:04x}", c as u32);
            }
            c => out.push(c),
        }
    }
    out.push('"');
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn sorts_keys_and_escapes() {
        let v = json!({"b": [1, "x\ny"], "a": {"d": null, "c": true}, "e": "\u{1}\"\\"});
        assert_eq!(to_jcs(&v).unwrap(), r#"{"a":{"c":true,"d":null},"b":[1,"x\ny"],"e":"\u0001\"\\"}"#);
    }

    #[test]
    fn refuses_floats_and_non_ascii_keys() {
        assert_eq!(to_jcs(&json!({"a": 1.5})), Err(JcsError::Float));
        assert_eq!(to_jcs(&json!({"\u{e9}": 1})), Err(JcsError::NonAsciiKey));
    }

    #[test]
    fn non_ascii_values_pass_through_verbatim() {
        assert_eq!(to_jcs(&json!({"a": "\u{e9}"})).unwrap(), "{\"a\":\"\u{e9}\"}");
    }
}
