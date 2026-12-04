// SPDX-License-Identifier: MIT OR Apache-2.0
//! Integer-only RFC 8785 JCS canonicalization and float-rejecting JSON parsing.

use serde_json::Value;

/// Rejects any floating-point number anywhere in a JSON value tree.
pub fn reject_floats(v: &Value) -> Result<(), String> {
    match v {
        Value::Null | Value::Bool(_) | Value::String(_) => Ok(()),
        Value::Number(n) => {
            if n.is_i64() || n.is_u64() {
                Ok(())
            } else {
                Err(format!("floating-point JSON number is forbidden: {n}"))
            }
        }
        Value::Array(items) => {
            for item in items {
                reject_floats(item)?;
            }
            Ok(())
        }
        Value::Object(map) => {
            for (k, val) in map {
                if !k.is_ascii() {
                    return Err(format!("non-ASCII object key forbidden: {k}"));
                }
                reject_floats(val)?;
            }
            Ok(())
        }
    }
}

/// Parses raw JSON text and strictly rejects any floating-point token (`.` or
/// `e`/`E` inside numeric literals, e.g., `1.0` or `1e5`) as well as non-integer
/// JSON numbers.
pub fn parse_integer_json(raw: &str) -> Result<Value, String> {
    reject_raw_json_floats(raw)?;
    let v: Value = serde_json::from_str(raw).map_err(|e| format!("invalid JSON: {e}"))?;
    reject_floats(&v)?;
    Ok(v)
}

fn reject_raw_json_floats(raw: &str) -> Result<(), String> {
    let bytes = raw.as_bytes();
    let mut i = 0usize;
    let mut in_string = false;
    let mut escaped = false;
    while i < bytes.len() {
        let b = bytes[i];
        if in_string {
            if escaped {
                escaped = false;
            } else if b == b'\\' {
                escaped = true;
            } else if b == b'"' {
                in_string = false;
            }
            i += 1;
            continue;
        }
        if b == b'"' {
            in_string = true;
            i += 1;
            continue;
        }
        if b == b'-' || b.is_ascii_digit() {
            let start = i;
            i += 1;
            while i < bytes.len() {
                let c = bytes[i];
                if c == b'.' || c == b'e' || c == b'E' {
                    return Err(format!(
                        "floating-point JSON literal forbidden near byte {start}"
                    ));
                }
                if c.is_ascii_digit() {
                    i += 1;
                } else {
                    break;
                }
            }
            continue;
        }
        i += 1;
    }
    Ok(())
}

/// Canonicalizes a JSON [`Value`] according to integer-only RFC 8785 JCS.
pub fn canonical_json(v: &Value) -> Result<String, String> {
    let mut out = String::new();
    write_canonical(v, &mut out)?;
    Ok(out)
}

fn write_canonical(v: &Value, out: &mut String) -> Result<(), String> {
    match v {
        Value::Null => out.push_str("null"),
        Value::Bool(b) => out.push_str(if *b { "true" } else { "false" }),
        Value::Number(n) => {
            if let Some(i) = n.as_i64() {
                out.push_str(&i.to_string());
            } else if let Some(u) = n.as_u64() {
                out.push_str(&u.to_string());
            } else {
                return Err(format!("floating-point JSON number forbidden: {n}"));
            }
        }
        Value::String(s) => write_escaped_string(s, out),
        Value::Array(arr) => {
            out.push('[');
            for (idx, item) in arr.iter().enumerate() {
                if idx > 0 {
                    out.push(',');
                }
                write_canonical(item, out)?;
            }
            out.push(']');
        }
        Value::Object(map) => {
            let mut keys: Vec<&String> = map.keys().collect();
            if keys.iter().any(|k| !k.is_ascii()) {
                return Err("non-ASCII object key forbidden in JCS".into());
            }
            keys.sort();
            out.push('{');
            for (idx, k) in keys.iter().enumerate() {
                if idx > 0 {
                    out.push(',');
                }
                write_escaped_string(k, out);
                out.push(':');
                write_canonical(&map[*k], out)?;
            }
            out.push('}');
        }
    }
    Ok(())
}

fn write_escaped_string(s: &str, out: &mut String) {
    out.push('"');
    for ch in s.chars() {
        match ch {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            '\u{08}' => out.push_str("\\b"),
            '\u{0c}' => out.push_str("\\f"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            c if (c as u32) < 0x20 => {
                out.push_str(&format!("\\u{:04x}", c as u32));
            }
            c => out.push(c),
        }
    }
    out.push('"');
}
