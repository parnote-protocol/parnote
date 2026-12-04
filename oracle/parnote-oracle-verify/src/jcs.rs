// SPDX-License-Identifier: MIT OR Apache-2.0
//! Integer-only RFC 8785 JCS canonicalization and strict float-, unsafe-int-,
//! and duplicate-key-rejecting JSON parsing (`O-08`).

use std::collections::BTreeSet;

use serde_json::Value;

/// Minimum safe IEEE-754 / RFC 8785 JSON integer (`-(2^53 - 1)`).
pub const MIN_SAFE_INT: i64 = -9_007_199_254_740_991;
/// Maximum safe IEEE-754 / RFC 8785 JSON integer (`2^53 - 1`).
pub const MAX_SAFE_INT: i64 = 9_007_199_254_740_991;

/// Rejects any floating-point number, any integer outside
/// `[-(2^53 - 1), 2^53 - 1]`, and any non-ASCII object key anywhere in a JSON
/// value tree (`O-08`).
pub fn reject_floats(v: &Value) -> Result<(), String> {
    match v {
        Value::Null | Value::Bool(_) | Value::String(_) => Ok(()),
        Value::Number(n) => {
            if let Some(i) = n.as_i64() {
                if !(MIN_SAFE_INT..=MAX_SAFE_INT).contains(&i) {
                    return Err(format!(
                        "JSON integer {i} outside safe JCS range [{MIN_SAFE_INT}, {MAX_SAFE_INT}]"
                    ));
                }
                Ok(())
            } else if let Some(u) = n.as_u64() {
                if u > MAX_SAFE_INT as u64 {
                    return Err(format!(
                        "JSON integer {u} exceeds safe JCS ceiling {MAX_SAFE_INT}"
                    ));
                }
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

/// Parses raw JSON text and strictly rejects:
/// - Any floating-point literal (`.` or `e`/`E` inside numeric tokens)
/// - Any integer outside `[-(2^53 - 1), 2^53 - 1]`
/// - Any duplicate object keys in any nested object (`O-08`)
/// - Any non-ASCII object keys or trailing tokens
pub fn parse_integer_json(raw: &str) -> Result<Value, String> {
    let mut parser = StrictJsonValidator::new(raw);
    parser.validate_document()?;
    let v: Value = serde_json::from_str(raw).map_err(|e| format!("invalid JSON: {e}"))?;
    reject_floats(&v)?;
    Ok(v)
}

struct StrictJsonValidator<'a> {
    src: &'a str,
    bytes: &'a [u8],
    pos: usize,
    depth: usize,
}

const MAX_JSON_DEPTH: usize = 64;

impl<'a> StrictJsonValidator<'a> {
    fn new(src: &'a str) -> Self {
        Self {
            src,
            bytes: src.as_bytes(),
            pos: 0,
            depth: 0,
        }
    }

    fn validate_document(&mut self) -> Result<(), String> {
        self.skip_ws();
        self.parse_value()?;
        self.skip_ws();
        if self.pos != self.bytes.len() {
            return Err(format!("unexpected trailing byte at offset {}", self.pos));
        }
        Ok(())
    }

    fn skip_ws(&mut self) {
        while self.pos < self.bytes.len()
            && matches!(self.bytes[self.pos], b' ' | b'\t' | b'\r' | b'\n')
        {
            self.pos += 1;
        }
    }

    fn peek(&self) -> Option<u8> {
        self.bytes.get(self.pos).copied()
    }

    fn parse_value(&mut self) -> Result<(), String> {
        self.skip_ws();
        let b = self
            .peek()
            .ok_or_else(|| "unexpected end of JSON input".to_string())?;
        match b {
            b'{' => self.parse_object(),
            b'[' => self.parse_array(),
            b'"' => {
                let _ = self.parse_string()?;
                Ok(())
            }
            b'-' | b'0'..=b'9' => self.parse_integer(),
            b't' => self.expect_literal(b"true"),
            b'f' => self.expect_literal(b"false"),
            b'n' => self.expect_literal(b"null"),
            other => Err(format!(
                "unexpected JSON token 0x{other:02x} at offset {}",
                self.pos
            )),
        }
    }

    fn expect_literal(&mut self, lit: &[u8]) -> Result<(), String> {
        if self.bytes.get(self.pos..self.pos + lit.len()) == Some(lit) {
            self.pos += lit.len();
            Ok(())
        } else {
            Err(format!("invalid JSON literal at offset {}", self.pos))
        }
    }

    fn parse_object(&mut self) -> Result<(), String> {
        self.depth += 1;
        if self.depth > MAX_JSON_DEPTH {
            return Err("JSON nesting depth exceeds limit".into());
        }
        self.pos += 1; // '{'
        self.skip_ws();
        let mut keys = BTreeSet::new();
        if self.peek() == Some(b'}') {
            self.pos += 1;
            self.depth -= 1;
            return Ok(());
        }
        loop {
            self.skip_ws();
            if self.peek() != Some(b'"') {
                return Err(format!("expected string key at offset {}", self.pos));
            }
            let key = self.parse_string()?;
            if !key.is_ascii() {
                return Err(format!("non-ASCII object key forbidden: {key}"));
            }
            if !keys.insert(key.clone()) {
                return Err(format!("duplicate JSON object key forbidden: '{key}'"));
            }
            self.skip_ws();
            if self.peek() != Some(b':') {
                return Err(format!("expected ':' at offset {}", self.pos));
            }
            self.pos += 1;
            self.parse_value()?;
            self.skip_ws();
            match self.peek() {
                Some(b',') => {
                    self.pos += 1;
                }
                Some(b'}') => {
                    self.pos += 1;
                    self.depth -= 1;
                    return Ok(());
                }
                _ => return Err(format!("expected ',' or '}}' at offset {}", self.pos)),
            }
        }
    }

    fn parse_array(&mut self) -> Result<(), String> {
        self.depth += 1;
        if self.depth > MAX_JSON_DEPTH {
            return Err("JSON nesting depth exceeds limit".into());
        }
        self.pos += 1; // '['
        self.skip_ws();
        if self.peek() == Some(b']') {
            self.pos += 1;
            self.depth -= 1;
            return Ok(());
        }
        loop {
            self.parse_value()?;
            self.skip_ws();
            match self.peek() {
                Some(b',') => {
                    self.pos += 1;
                }
                Some(b']') => {
                    self.pos += 1;
                    self.depth -= 1;
                    return Ok(());
                }
                _ => return Err(format!("expected ',' or ']' at offset {}", self.pos)),
            }
        }
    }

    fn parse_string(&mut self) -> Result<String, String> {
        let start = self.pos;
        self.pos += 1; // opening '"'
        while self.pos < self.bytes.len() {
            let b = self.bytes[self.pos];
            if b == b'\\' {
                self.pos += 1;
                if self.pos >= self.bytes.len() {
                    return Err("unterminated JSON string escape".into());
                }
                if self.bytes[self.pos] == b'u' {
                    if self.pos + 5 > self.bytes.len() {
                        return Err("truncated \\u escape".into());
                    }
                    self.pos += 5;
                } else {
                    self.pos += 1;
                }
            } else if b == b'"' {
                self.pos += 1;
                let raw_slice = &self.src[start..self.pos];
                return serde_json::from_str::<String>(raw_slice)
                    .map_err(|e| format!("invalid JSON string at offset {start}: {e}"));
            } else if b < 0x20 {
                return Err(format!(
                    "unescaped control byte in JSON string at {}",
                    self.pos
                ));
            } else {
                self.pos += 1;
            }
        }
        Err("unterminated JSON string".into())
    }

    fn parse_integer(&mut self) -> Result<(), String> {
        let start = self.pos;
        if self.peek() == Some(b'-') {
            self.pos += 1;
        }
        let digit_start = self.pos;
        while let Some(c) = self.peek() {
            if c == b'.' || c == b'e' || c == b'E' {
                return Err(format!(
                    "floating-point JSON literal forbidden near byte {start}"
                ));
            }
            if c.is_ascii_digit() {
                self.pos += 1;
            } else {
                break;
            }
        }
        if self.pos == digit_start {
            return Err(format!("invalid JSON number at offset {start}"));
        }
        let lit = &self.src[start..self.pos];
        if lit == "-0" {
            return Err("negative zero literal forbidden in integer-only JSON".into());
        }
        let digits = lit.strip_prefix('-').unwrap_or(lit);
        if digits.len() > 1 && digits.starts_with('0') {
            return Err(format!("leading zero forbidden in JSON integer '{lit}'"));
        }
        let val: i64 = lit.parse().map_err(|_| {
            format!("JSON integer '{lit}' outside safe JCS range [{MIN_SAFE_INT}, {MAX_SAFE_INT}]")
        })?;
        if !(MIN_SAFE_INT..=MAX_SAFE_INT).contains(&val) {
            return Err(format!(
                "JSON integer {val} outside safe JCS range [{MIN_SAFE_INT}, {MAX_SAFE_INT}]"
            ));
        }
        Ok(())
    }
}

/// Canonicalizes a JSON [`Value`] according to integer-only RFC 8785 JCS.
pub fn canonical_json(v: &Value) -> Result<String, String> {
    reject_floats(v)?;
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
                if !(MIN_SAFE_INT..=MAX_SAFE_INT).contains(&i) {
                    return Err(format!(
                        "JSON integer {i} outside safe JCS range [{MIN_SAFE_INT}, {MAX_SAFE_INT}]"
                    ));
                }
                out.push_str(&i.to_string());
            } else if let Some(u) = n.as_u64() {
                if u > MAX_SAFE_INT as u64 {
                    return Err(format!(
                        "JSON integer {u} exceeds safe JCS ceiling {MAX_SAFE_INT}"
                    ));
                }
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
