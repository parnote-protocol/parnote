// SPDX-License-Identifier: AGPL-3.0-or-later
//! Length-prefixed JSON framing for the walletd IPC socket.
//!
//! A frame is a `u32` big-endian length followed by exactly that many bytes
//! of one UTF-8 JSON object. The length is `1..=65536`. A zero length, a
//! length above `65536`, a payload that is not UTF-8, not JSON, not an
//! object, that repeats an object key or that holds a non-integer number is
//! malformed: the server answers `E_FRAME` (with `id` `0`) and closes the
//! connection. The oversized check runs on the 4-byte header alone, so an
//! oversized frame is never buffered.

use std::io::{self, Read, Write};

use serde::de::{self, Deserializer, MapAccess, SeqAccess, Visitor};
use serde_json::{Map, Number, Value};

/// Hard maximum payload length in bytes.
pub const MAX_FRAME: usize = 65_536;
/// Length of the big-endian length prefix.
pub const HEADER_LEN: usize = 4;

/// Why a frame was rejected. [`FrameError::reason`] is the stable token sent
/// in the `E_FRAME` detail.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum FrameError {
    /// Length prefix `0`.
    Empty,
    /// Length prefix above [`MAX_FRAME`].
    Oversized(u32),
    /// End of stream inside a header or a payload.
    Truncated,
    NotUtf8,
    NotJson,
    NotObject,
    DuplicateKey,
    NonIntegerNumber,
    /// Transport failure (timeouts included).
    Io(io::ErrorKind),
}

impl FrameError {
    pub const fn reason(&self) -> &'static str {
        match self {
            FrameError::Empty => "empty",
            FrameError::Oversized(_) => "oversized",
            FrameError::Truncated => "truncated",
            FrameError::NotUtf8 => "not_utf8",
            FrameError::NotJson => "not_json",
            FrameError::NotObject => "not_object",
            FrameError::DuplicateKey => "duplicate_key",
            FrameError::NonIntegerNumber => "non_integer_number",
            FrameError::Io(_) => "io",
        }
    }
}

impl core::fmt::Display for FrameError {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        match self {
            FrameError::Oversized(n) => write!(f, "frame of {n} bytes exceeds {MAX_FRAME}"),
            FrameError::Io(k) => write!(f, "frame transport error: {k:?}"),
            other => f.write_str(other.reason()),
        }
    }
}

impl std::error::Error for FrameError {}

/// Checks a length prefix.
pub fn check_len(len: u32) -> Result<usize, FrameError> {
    if len == 0 {
        Err(FrameError::Empty)
    } else if len as usize > MAX_FRAME {
        Err(FrameError::Oversized(len))
    } else {
        Ok(len as usize)
    }
}

/// Encodes one payload into a frame.
pub fn encode(payload: &[u8]) -> Result<Vec<u8>, FrameError> {
    let len = u32::try_from(payload.len()).map_err(|_| FrameError::Oversized(u32::MAX))?;
    check_len(len)?;
    let mut out = Vec::with_capacity(HEADER_LEN + payload.len());
    out.extend_from_slice(&len.to_be_bytes());
    out.extend_from_slice(payload);
    Ok(out)
}

/// Encodes a JSON value into a frame.
pub fn encode_json(v: &Value) -> Result<Vec<u8>, FrameError> {
    let bytes = serde_json::to_vec(v).map_err(|_| FrameError::NotJson)?;
    encode(&bytes)
}

/// Writes one frame.
pub fn write_frame<W: Write>(w: &mut W, payload: &[u8]) -> Result<(), FrameError> {
    let f = encode(payload)?;
    w.write_all(&f).map_err(|e| FrameError::Io(e.kind()))?;
    w.flush().map_err(|e| FrameError::Io(e.kind()))
}

/// Reads one frame payload. `Ok(None)` is a clean end of stream at a frame
/// boundary; an end of stream anywhere else is [`FrameError::Truncated`].
pub fn read_frame<R: Read>(r: &mut R) -> Result<Option<Vec<u8>>, FrameError> {
    let mut hdr = [0u8; HEADER_LEN];
    let mut got = 0;
    while got < HEADER_LEN {
        match r.read(&mut hdr[got..]) {
            Ok(0) if got == 0 => return Ok(None),
            Ok(0) => return Err(FrameError::Truncated),
            Ok(n) => got += n,
            Err(e) if e.kind() == io::ErrorKind::Interrupted => {}
            Err(e) => return Err(FrameError::Io(e.kind())),
        }
    }
    let len = check_len(u32::from_be_bytes(hdr))?;
    let mut buf = vec![0u8; len];
    let mut got = 0;
    while got < len {
        match r.read(&mut buf[got..]) {
            Ok(0) => return Err(FrameError::Truncated),
            Ok(n) => got += n,
            Err(e) if e.kind() == io::ErrorKind::Interrupted => {}
            Err(e) => return Err(FrameError::Io(e.kind())),
        }
    }
    Ok(Some(buf))
}

/// Incremental decoder for byte streams that arrive in arbitrary pieces
/// (fuzzing, non-blocking clients). After the first error it stays failed.
#[derive(Debug, Default)]
pub struct Decoder {
    buf: Vec<u8>,
    failed: Option<FrameError>,
}

impl Decoder {
    pub fn new() -> Self {
        Self::default()
    }

    /// Appends bytes. Rejects a header announcing an oversized frame at once,
    /// before any of its payload is buffered.
    pub fn push(&mut self, bytes: &[u8]) -> Result<(), FrameError> {
        if let Some(e) = &self.failed {
            return Err(e.clone());
        }
        // Never buffer more than one maximal frame: a push that would grow
        // the buffer past `HEADER_LEN + MAX_FRAME` is refused before any
        // byte is copied, so the decoder's memory is bounded whatever the
        // caller feeds it.
        if self.buf.len().saturating_add(bytes.len()) > HEADER_LEN + MAX_FRAME {
            let e =
                FrameError::Oversized(u32::try_from(self.buf.len().saturating_add(bytes.len())).unwrap_or(u32::MAX));
            self.failed = Some(e.clone());
            self.buf.clear();
            return Err(e);
        }
        self.buf.extend_from_slice(bytes);
        if self.buf.len() >= HEADER_LEN {
            let len = u32::from_be_bytes([self.buf[0], self.buf[1], self.buf[2], self.buf[3]]);
            if let Err(e) = check_len(len) {
                self.failed = Some(e.clone());
                self.buf.clear();
                return Err(e);
            }
        }
        Ok(())
    }

    /// Takes the next complete payload, if one is buffered.
    pub fn next_frame(&mut self) -> Result<Option<Vec<u8>>, FrameError> {
        if let Some(e) = &self.failed {
            return Err(e.clone());
        }
        if self.buf.len() < HEADER_LEN {
            return Ok(None);
        }
        let len = u32::from_be_bytes([self.buf[0], self.buf[1], self.buf[2], self.buf[3]]);
        let n = match check_len(len) {
            Ok(n) => n,
            Err(e) => {
                self.failed = Some(e.clone());
                self.buf.clear();
                return Err(e);
            }
        };
        if self.buf.len() < HEADER_LEN + n {
            return Ok(None);
        }
        let payload = self.buf[HEADER_LEN..HEADER_LEN + n].to_vec();
        self.buf.drain(..HEADER_LEN + n);
        // The next header, if already here, is checked now too.
        if self.buf.len() >= HEADER_LEN {
            let next = u32::from_be_bytes([self.buf[0], self.buf[1], self.buf[2], self.buf[3]]);
            if let Err(e) = check_len(next) {
                self.failed = Some(e);
                self.buf.clear();
            }
        }
        Ok(Some(payload))
    }

    /// Bytes buffered but not yet returned (never above `HEADER_LEN + MAX_FRAME`).
    pub fn buffered(&self) -> usize {
        self.buf.len()
    }

    /// End of stream: fine at a frame boundary, [`FrameError::Truncated`]
    /// otherwise.
    pub fn finish(&self) -> Result<(), FrameError> {
        match &self.failed {
            Some(e) => Err(e.clone()),
            None if self.buf.is_empty() => Ok(()),
            None => Err(FrameError::Truncated),
        }
    }
}

/// Parses a payload into a JSON object under the strict rules: UTF-8, one
/// object, no repeated key at any depth, integers only.
pub fn parse_object(payload: &[u8]) -> Result<Map<String, Value>, FrameError> {
    let text = core::str::from_utf8(payload).map_err(|_| FrameError::NotUtf8)?;
    match parse_strict(text)? {
        Value::Object(m) => Ok(m),
        _ => Err(FrameError::NotObject),
    }
}

/// Strict JSON parse (see [`parse_object`]).
pub fn parse_strict(text: &str) -> Result<Value, FrameError> {
    let mut de = serde_json::Deserializer::from_str(text);
    let v = match de.deserialize_any(StrictVisitor) {
        Ok(v) => v,
        Err(e) => return Err(classify(&e)),
    };
    de.end().map_err(|_| FrameError::NotJson)?;
    Ok(v)
}

const DUP_MARK: &str = "walletd:duplicate-key";
const FLOAT_MARK: &str = "walletd:non-integer";

fn classify(e: &serde_json::Error) -> FrameError {
    let msg = e.to_string();
    if msg.contains(DUP_MARK) {
        FrameError::DuplicateKey
    } else if msg.contains(FLOAT_MARK) {
        FrameError::NonIntegerNumber
    } else {
        FrameError::NotJson
    }
}

struct StrictVisitor;

impl<'de> Visitor<'de> for StrictVisitor {
    type Value = Value;

    fn expecting(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.write_str("strict JSON")
    }

    fn visit_bool<E: de::Error>(self, v: bool) -> Result<Value, E> {
        Ok(Value::Bool(v))
    }

    fn visit_i64<E: de::Error>(self, v: i64) -> Result<Value, E> {
        Ok(Value::Number(v.into()))
    }

    fn visit_u64<E: de::Error>(self, v: u64) -> Result<Value, E> {
        Ok(Value::Number(v.into()))
    }

    fn visit_f64<E: de::Error>(self, _v: f64) -> Result<Value, E> {
        Err(E::custom(FLOAT_MARK))
    }

    fn visit_str<E: de::Error>(self, v: &str) -> Result<Value, E> {
        Ok(Value::String(v.to_owned()))
    }

    fn visit_string<E: de::Error>(self, v: String) -> Result<Value, E> {
        Ok(Value::String(v))
    }

    fn visit_unit<E: de::Error>(self) -> Result<Value, E> {
        Ok(Value::Null)
    }

    fn visit_none<E: de::Error>(self) -> Result<Value, E> {
        Ok(Value::Null)
    }

    fn visit_seq<A: SeqAccess<'de>>(self, mut seq: A) -> Result<Value, A::Error> {
        let mut out = Vec::new();
        while let Some(v) = seq.next_element_seed(StrictSeed)? {
            out.push(v);
        }
        Ok(Value::Array(out))
    }

    fn visit_map<A: MapAccess<'de>>(self, mut map: A) -> Result<Value, A::Error> {
        let mut out = Map::new();
        while let Some(k) = map.next_key::<String>()? {
            if out.contains_key(&k) {
                return Err(de::Error::custom(DUP_MARK));
            }
            let v = map.next_value_seed(StrictSeed)?;
            out.insert(k, v);
        }
        Ok(Value::Object(out))
    }
}

struct StrictSeed;

impl<'de> de::DeserializeSeed<'de> for StrictSeed {
    type Value = Value;

    fn deserialize<D: Deserializer<'de>>(self, d: D) -> Result<Value, D::Error> {
        d.deserialize_any(StrictVisitor)
    }
}

/// `u64` from a JSON integer (never a float, never negative).
pub fn as_u64(v: &Value) -> Option<u64> {
    match v {
        Value::Number(n) => n.as_u64(),
        _ => None,
    }
}

/// JSON number from a `u64`.
pub fn num(v: u64) -> Value {
    Value::Number(Number::from(v))
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::Cursor;

    fn frame(len: u32, body: &[u8]) -> Vec<u8> {
        let mut v = len.to_be_bytes().to_vec();
        v.extend_from_slice(body);
        v
    }

    #[test]
    fn roundtrip_minimum_and_maximum() {
        for n in [1usize, 2, 1000, MAX_FRAME - 1, MAX_FRAME] {
            let payload = vec![b'x'; n];
            let f = encode(&payload).unwrap();
            assert_eq!(&f[..4], &(n as u32).to_be_bytes());
            let got = read_frame(&mut Cursor::new(f)).unwrap().unwrap();
            assert_eq!(got, payload);
        }
    }

    #[test]
    fn encode_rejects_empty_and_oversized() {
        assert_eq!(encode(b""), Err(FrameError::Empty));
        assert_eq!(encode(&vec![0u8; MAX_FRAME + 1]), Err(FrameError::Oversized(MAX_FRAME as u32 + 1)));
    }

    #[test]
    fn read_rejects_zero_length() {
        let r = read_frame(&mut Cursor::new(frame(0, b"")));
        assert_eq!(r, Err(FrameError::Empty));
    }

    #[test]
    fn read_rejects_oversized_from_header_alone() {
        // Only the header is present: the oversized length is refused without
        // waiting for (or allocating) the payload.
        for len in [MAX_FRAME as u32 + 1, 1 << 20, u32::MAX] {
            let r = read_frame(&mut Cursor::new(len.to_be_bytes().to_vec()));
            assert_eq!(r, Err(FrameError::Oversized(len)));
        }
    }

    #[test]
    fn read_clean_eof_and_truncation() {
        assert_eq!(read_frame(&mut Cursor::new(Vec::new())), Ok(None));
        assert_eq!(read_frame(&mut Cursor::new(vec![0, 0])), Err(FrameError::Truncated));
        assert_eq!(read_frame(&mut Cursor::new(frame(10, b"abc"))), Err(FrameError::Truncated));
    }

    #[test]
    fn read_two_frames_back_to_back() {
        let mut v = encode(b"{}").unwrap();
        v.extend(encode(b"{\"a\":1}").unwrap());
        let mut c = Cursor::new(v);
        assert_eq!(read_frame(&mut c).unwrap().unwrap(), b"{}");
        assert_eq!(read_frame(&mut c).unwrap().unwrap(), b"{\"a\":1}");
        assert_eq!(read_frame(&mut c), Ok(None));
    }

    #[test]
    fn decoder_byte_by_byte_matches_reader() {
        let mut stream = Vec::new();
        let payloads: Vec<Vec<u8>> = vec![b"{}".to_vec(), vec![b'a'; 300], b"{\"k\":[1,2]}".to_vec()];
        for p in &payloads {
            stream.extend(encode(p).unwrap());
        }
        let mut d = Decoder::new();
        let mut got = Vec::new();
        for b in &stream {
            d.push(std::slice::from_ref(b)).unwrap();
            while let Some(f) = d.next_frame().unwrap() {
                got.push(f);
            }
        }
        assert_eq!(got, payloads);
        assert!(d.finish().is_ok());
    }

    #[test]
    fn decoder_rejects_oversized_header_before_payload_and_stays_failed() {
        let mut d = Decoder::new();
        let hdr = (MAX_FRAME as u32 + 1).to_be_bytes();
        d.push(&hdr[..3]).unwrap();
        assert_eq!(d.push(&hdr[3..]), Err(FrameError::Oversized(MAX_FRAME as u32 + 1)));
        assert_eq!(d.buffered(), 0);
        assert!(d.push(b"{}").is_err());
        assert!(d.next_frame().is_err());
    }

    #[test]
    fn decoder_push_is_bounded_before_copying() {
        // A maximal frame fits exactly.
        let mut d = Decoder::new();
        let max = encode(&vec![b' '; MAX_FRAME]).unwrap();
        d.push(&max).unwrap();
        assert_eq!(d.buffered(), HEADER_LEN + MAX_FRAME);
        // One more byte would exceed the bound: refused, nothing copied.
        assert!(matches!(d.push(b"x"), Err(FrameError::Oversized(_))));
        assert_eq!(d.buffered(), 0);
        assert!(d.push(b"{}").is_err(), "stays failed");
        // A single oversized push is refused before any copy too, even
        // when its header announces a valid length.
        let mut d = Decoder::new();
        let mut big = encode(b"{}").unwrap();
        big.extend(vec![0u8; HEADER_LEN + MAX_FRAME]);
        assert!(matches!(d.push(&big), Err(FrameError::Oversized(_))));
        assert_eq!(d.buffered(), 0);
    }

    #[test]
    fn decoder_checks_the_following_header_eagerly() {
        let mut bytes = encode(b"{}").unwrap();
        bytes.extend_from_slice(&0u32.to_be_bytes());
        let mut d = Decoder::new();
        d.push(&bytes).unwrap();
        assert_eq!(d.next_frame().unwrap().unwrap(), b"{}");
        assert_eq!(d.next_frame(), Err(FrameError::Empty));
    }

    #[test]
    fn decoder_finish_reports_truncation() {
        let mut d = Decoder::new();
        d.push(&frame(5, b"ab")).unwrap();
        assert_eq!(d.next_frame(), Ok(None));
        assert_eq!(d.finish(), Err(FrameError::Truncated));
    }

    #[test]
    fn parse_object_strictness() {
        assert!(parse_object(br#"{"v":1,"id":2}"#).is_ok());
        assert_eq!(parse_object(&[0xff, 0xfe]), Err(FrameError::NotUtf8));
        assert_eq!(parse_object(b"{"), Err(FrameError::NotJson));
        assert_eq!(parse_object(b"{} {}"), Err(FrameError::NotJson));
        assert_eq!(parse_object(b"[1]"), Err(FrameError::NotObject));
        assert_eq!(parse_object(b"\"s\""), Err(FrameError::NotObject));
        assert_eq!(parse_object(br#"{"a":1,"a":2}"#), Err(FrameError::DuplicateKey));
        assert_eq!(parse_object(br#"{"p":{"x":1,"x":1}}"#), Err(FrameError::DuplicateKey));
        assert_eq!(parse_object(br#"{"a":[{"b":1,"b":1}]}"#), Err(FrameError::DuplicateKey));
        assert_eq!(parse_object(br#"{"a":1.5}"#), Err(FrameError::NonIntegerNumber));
        assert_eq!(parse_object(br#"{"a":1e3}"#), Err(FrameError::NonIntegerNumber));
        assert_eq!(parse_object(br#"{"a":[0.0]}"#), Err(FrameError::NonIntegerNumber));
    }

    #[test]
    fn parse_object_rejects_deep_nesting_without_panicking() {
        let deep = format!("{{\"a\":{}{}}}", "[".repeat(10_000), "]".repeat(10_000));
        assert_eq!(parse_object(deep.as_bytes()), Err(FrameError::NotJson));
    }

    /// Deterministic pseudo-random robustness pass (xorshift, fixed seed): no
    /// input panics the decoder or the parser, and every buffered byte count
    /// stays bounded.
    #[test]
    fn randomized_inputs_never_panic() {
        let mut s: u64 = 0x9e37_79b9_7f4a_7c15;
        let mut next = || {
            s ^= s << 13;
            s ^= s >> 7;
            s ^= s << 17;
            s
        };
        for _ in 0..20_000 {
            let n = (next() % 64) as usize;
            let mut bytes: Vec<u8> = (0..n).map(|_| next() as u8).collect();
            if next() % 3 == 0 && bytes.len() >= 4 {
                let len = (next() % 80) as u32;
                bytes[..4].copy_from_slice(&len.to_be_bytes());
            }
            let mut d = Decoder::new();
            for chunk in bytes.chunks(1 + (next() % 7) as usize) {
                if d.push(chunk).is_err() {
                    break;
                }
                while let Ok(Some(f)) = d.next_frame() {
                    let _ = parse_object(&f);
                }
                assert!(d.buffered() <= HEADER_LEN + MAX_FRAME);
            }
            let _ = read_frame(&mut Cursor::new(bytes.clone()));
            let _ = parse_object(&bytes);
        }
    }
}
