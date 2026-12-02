//! Strict JSON parser and the Aegis canonical serializer.
//!
//! Canonical form is byte-identical to Python's
//! `json.dumps(x, sort_keys=True, separators=(",", ":"), ensure_ascii=False).encode()`
//! for every document this parser accepts. See `docs/CANONICAL-JSON.md`.
//!
//! The parser is deliberately stricter than Python's `json.loads`:
//! duplicate object keys, `NaN`/`Infinity`, numbers that overflow to infinity,
//! lone UTF-16 surrogates, integers longer than 4300 digits and nesting deeper
//! than [`MAX_DEPTH`] are rejected instead of being given an ambiguous meaning.

use std::collections::BTreeMap;
use std::fmt;

/// Maximum nesting depth accepted by [`parse`].
pub const MAX_DEPTH: usize = 256;
/// CPython's default `sys.get_int_max_str_digits()`; longer ints fail in Python too.
const MAX_INT_DIGITS: usize = 4300;

/// A parsed JSON value. Integers and floats are kept apart exactly as Python's
/// `json` module keeps `int` and `float` apart, because they canonicalize differently
/// (`1` vs `1.0`).
#[derive(Clone, Debug, PartialEq)]
pub enum Value {
    Null,
    Bool(bool),
    /// Normalized decimal digits of an integer token (arbitrary precision, `-0` -> `0`).
    Int(String),
    /// A finite IEEE-754 double from a token containing `.`, `e` or `E`.
    Float(f64),
    Str(String),
    Array(Vec<Value>),
    /// Keys are unique; `BTreeMap<String, _>` orders by UTF-8 bytes == Unicode code points,
    /// which is what Python's `sort_keys=True` does.
    Object(BTreeMap<String, Value>),
}

impl Value {
    pub fn get(&self, key: &str) -> Option<&Value> {
        match self {
            Value::Object(m) => m.get(key),
            _ => None,
        }
    }
    pub fn as_str(&self) -> Option<&str> {
        match self {
            Value::Str(s) => Some(s),
            _ => None,
        }
    }
    pub fn as_object(&self) -> Option<&BTreeMap<String, Value>> {
        match self {
            Value::Object(m) => Some(m),
            _ => None,
        }
    }
    pub fn as_array(&self) -> Option<&[Value]> {
        match self {
            Value::Array(a) => Some(a),
            _ => None,
        }
    }
    /// Numeric value as f64 (ints converted, may round).
    pub fn as_f64(&self) -> Option<f64> {
        match self {
            Value::Float(f) => Some(*f),
            Value::Int(s) => s.parse::<f64>().ok(),
            _ => None,
        }
    }
    /// Canonical bytes of this value.
    pub fn canonical(&self) -> Vec<u8> {
        let mut out = Vec::new();
        write_canonical(self, &mut out);
        out
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ParseError {
    pub offset: usize,
    pub msg: &'static str,
}

impl fmt::Display for ParseError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "invalid JSON at byte {}: {}", self.offset, self.msg)
    }
}
impl std::error::Error for ParseError {}

/// Parse one JSON document (RFC 8259, UTF-8) with the strictness rules above.
pub fn parse(input: &[u8]) -> Result<Value, ParseError> {
    let text = std::str::from_utf8(input).map_err(|e| ParseError {
        offset: e.valid_up_to(),
        msg: "not UTF-8",
    })?;
    // A leading BOM is rejected, as Python's json.loads does.
    let mut p = Parser {
        s: text.as_bytes(),
        i: 0,
    };
    p.ws();
    let v = p.value(0)?;
    p.ws();
    if p.i != p.s.len() {
        return p.err("trailing data");
    }
    Ok(v)
}

struct Parser<'a> {
    s: &'a [u8],
    i: usize,
}

impl Parser<'_> {
    fn err<T>(&self, msg: &'static str) -> Result<T, ParseError> {
        Err(ParseError {
            offset: self.i,
            msg,
        })
    }
    fn ws(&mut self) {
        while let Some(b' ' | b'\t' | b'\n' | b'\r') = self.s.get(self.i) {
            self.i += 1;
        }
    }
    fn peek(&self) -> Option<u8> {
        self.s.get(self.i).copied()
    }
    fn lit(&mut self, word: &'static [u8], v: Value) -> Result<Value, ParseError> {
        if self.s[self.i..].starts_with(word) {
            self.i += word.len();
            Ok(v)
        } else {
            self.err("invalid literal")
        }
    }
    fn value(&mut self, depth: usize) -> Result<Value, ParseError> {
        if depth > MAX_DEPTH {
            return self.err("nesting too deep");
        }
        match self.peek() {
            Some(b'{') => self.object(depth),
            Some(b'[') => self.array(depth),
            Some(b'"') => Ok(Value::Str(self.string()?)),
            Some(b't') => self.lit(b"true", Value::Bool(true)),
            Some(b'f') => self.lit(b"false", Value::Bool(false)),
            Some(b'n') => self.lit(b"null", Value::Null),
            Some(b'-' | b'0'..=b'9') => self.number(),
            None => self.err("unexpected end of input"),
            _ => self.err("unexpected character"),
        }
    }
    fn object(&mut self, depth: usize) -> Result<Value, ParseError> {
        self.i += 1;
        let mut m = BTreeMap::new();
        self.ws();
        if self.peek() == Some(b'}') {
            self.i += 1;
            return Ok(Value::Object(m));
        }
        loop {
            self.ws();
            if self.peek() != Some(b'"') {
                return self.err("expected object key");
            }
            let at = self.i;
            let k = self.string()?;
            self.ws();
            if self.peek() != Some(b':') {
                return self.err("expected ':'");
            }
            self.i += 1;
            self.ws();
            let v = self.value(depth + 1)?;
            if m.insert(k, v).is_some() {
                return Err(ParseError {
                    offset: at,
                    msg: "duplicate object key",
                });
            }
            self.ws();
            match self.peek() {
                Some(b',') => self.i += 1,
                Some(b'}') => {
                    self.i += 1;
                    return Ok(Value::Object(m));
                }
                _ => return self.err("expected ',' or '}'"),
            }
        }
    }
    fn array(&mut self, depth: usize) -> Result<Value, ParseError> {
        self.i += 1;
        let mut a = Vec::new();
        self.ws();
        if self.peek() == Some(b']') {
            self.i += 1;
            return Ok(Value::Array(a));
        }
        loop {
            self.ws();
            a.push(self.value(depth + 1)?);
            self.ws();
            match self.peek() {
                Some(b',') => self.i += 1,
                Some(b']') => {
                    self.i += 1;
                    return Ok(Value::Array(a));
                }
                _ => return self.err("expected ',' or ']'"),
            }
        }
    }
    fn hex4(&mut self) -> Result<u32, ParseError> {
        let h = self.s.get(self.i..self.i + 4).ok_or(ParseError {
            offset: self.i,
            msg: "truncated \\u escape",
        })?;
        let h = std::str::from_utf8(h).ok();
        let v = h
            .filter(|h| h.bytes().all(|b| b.is_ascii_hexdigit()))
            .and_then(|h| u32::from_str_radix(h, 16).ok());
        match v {
            Some(v) => {
                self.i += 4;
                Ok(v)
            }
            None => self.err("bad \\u escape"),
        }
    }
    fn string(&mut self) -> Result<String, ParseError> {
        self.i += 1; // opening quote
        let mut out = String::new();
        loop {
            let start = self.i;
            while let Some(&b) = self.s.get(self.i) {
                if b == b'"' || b == b'\\' || b < 0x20 {
                    break;
                }
                self.i += 1;
            }
            // Input is valid UTF-8 and we only stopped on ASCII bytes, so this slice is valid.
            out.push_str(
                std::str::from_utf8(&self.s[start..self.i]).map_err(|_| ParseError {
                    offset: start,
                    msg: "not UTF-8",
                })?,
            );
            match self.peek() {
                Some(b'"') => {
                    self.i += 1;
                    return Ok(out);
                }
                Some(b'\\') => {
                    self.i += 1;
                    let c = self.peek();
                    self.i += 1;
                    match c {
                        Some(b'"') => out.push('"'),
                        Some(b'\\') => out.push('\\'),
                        Some(b'/') => out.push('/'),
                        Some(b'b') => out.push('\u{8}'),
                        Some(b'f') => out.push('\u{c}'),
                        Some(b'n') => out.push('\n'),
                        Some(b'r') => out.push('\r'),
                        Some(b't') => out.push('\t'),
                        Some(b'u') => {
                            let hi = self.hex4()?;
                            let cp = if (0xD800..0xDC00).contains(&hi) {
                                if !self.s[self.i..].starts_with(b"\\u") {
                                    return self.err("lone high surrogate");
                                }
                                self.i += 2;
                                let lo = self.hex4()?;
                                if !(0xDC00..0xE000).contains(&lo) {
                                    return self.err("invalid low surrogate");
                                }
                                0x10000 + ((hi - 0xD800) << 10) + (lo - 0xDC00)
                            } else if (0xDC00..0xE000).contains(&hi) {
                                return self.err("lone low surrogate");
                            } else {
                                hi
                            };
                            match char::from_u32(cp) {
                                Some(ch) => out.push(ch),
                                None => return self.err("invalid code point"),
                            }
                        }
                        _ => return self.err("invalid escape"),
                    }
                }
                Some(_) => return self.err("control character in string"),
                None => return self.err("unterminated string"),
            }
        }
    }
    fn number(&mut self) -> Result<Value, ParseError> {
        let start = self.i;
        let digits = |p: &mut Self| {
            let s = p.i;
            while let Some(b'0'..=b'9') = p.peek() {
                p.i += 1;
            }
            p.i - s
        };
        if self.peek() == Some(b'-') {
            self.i += 1;
        }
        let int_start = self.i;
        let n = digits(self);
        if n == 0 {
            return self.err("expected digit");
        }
        if n > 1 && self.s[int_start] == b'0' {
            self.i = int_start;
            return self.err("leading zero");
        }
        let mut is_float = false;
        if self.peek() == Some(b'.') {
            self.i += 1;
            is_float = true;
            if digits(self) == 0 {
                return self.err("expected digit after '.'");
            }
        }
        if let Some(b'e' | b'E') = self.peek() {
            self.i += 1;
            is_float = true;
            if let Some(b'+' | b'-') = self.peek() {
                self.i += 1;
            }
            if digits(self) == 0 {
                return self.err("expected exponent digits");
            }
        }
        // ASCII-only slice.
        let tok = std::str::from_utf8(&self.s[start..self.i]).unwrap_or_default();
        if is_float {
            match tok.parse::<f64>() {
                Ok(f) if f.is_finite() => Ok(Value::Float(f)),
                _ => Err(ParseError {
                    offset: start,
                    msg: "number is not a finite double",
                }),
            }
        } else {
            let (neg, mag) = match tok.strip_prefix('-') {
                Some(m) => (true, m),
                None => (false, tok),
            };
            if mag.len() > MAX_INT_DIGITS {
                return Err(ParseError {
                    offset: start,
                    msg: "integer too long",
                });
            }
            Ok(Value::Int(if neg && mag != "0" {
                tok.to_string()
            } else {
                mag.to_string()
            }))
        }
    }
}

fn write_canonical(v: &Value, out: &mut Vec<u8>) {
    match v {
        Value::Null => out.extend_from_slice(b"null"),
        Value::Bool(true) => out.extend_from_slice(b"true"),
        Value::Bool(false) => out.extend_from_slice(b"false"),
        Value::Int(s) => out.extend_from_slice(s.as_bytes()),
        Value::Float(f) => out.extend_from_slice(python_float_repr(*f).as_bytes()),
        Value::Str(s) => write_str(s, out),
        Value::Array(a) => {
            out.push(b'[');
            for (i, x) in a.iter().enumerate() {
                if i > 0 {
                    out.push(b',');
                }
                write_canonical(x, out);
            }
            out.push(b']');
        }
        Value::Object(m) => {
            out.push(b'{');
            for (i, (k, x)) in m.iter().enumerate() {
                if i > 0 {
                    out.push(b',');
                }
                write_str(k, out);
                out.push(b':');
                write_canonical(x, out);
            }
            out.push(b'}');
        }
    }
}

/// Human-readable rendering (2-space indent, sorted keys). Not canonical.
pub fn pretty(v: &Value) -> String {
    fn go(v: &Value, ind: usize, out: &mut Vec<u8>) {
        let pad = |n: usize, out: &mut Vec<u8>| out.extend(std::iter::repeat_n(b' ', n));
        match v {
            Value::Array(a) if !a.is_empty() => {
                out.extend_from_slice(b"[\n");
                for (i, x) in a.iter().enumerate() {
                    pad(ind + 2, out);
                    go(x, ind + 2, out);
                    out.extend_from_slice(if i + 1 < a.len() { b",\n" } else { b"\n" });
                }
                pad(ind, out);
                out.push(b']');
            }
            Value::Object(m) if !m.is_empty() => {
                out.extend_from_slice(b"{\n");
                for (i, (k, x)) in m.iter().enumerate() {
                    pad(ind + 2, out);
                    write_str(k, out);
                    out.extend_from_slice(b": ");
                    go(x, ind + 2, out);
                    out.extend_from_slice(if i + 1 < m.len() { b",\n" } else { b"\n" });
                }
                pad(ind, out);
                out.push(b'}');
            }
            other => write_canonical(other, out),
        }
    }
    let mut out = Vec::new();
    go(v, 0, &mut out);
    String::from_utf8(out).unwrap_or_default()
}

/// Python `json` string encoding with `ensure_ascii=False`: only `"`, `\` and
/// C0 controls are escaped; DEL, U+2028/2029 and `/` are emitted raw.
fn write_str(s: &str, out: &mut Vec<u8>) {
    out.push(b'"');
    for ch in s.chars() {
        match ch {
            '"' => out.extend_from_slice(b"\\\""),
            '\\' => out.extend_from_slice(b"\\\\"),
            '\n' => out.extend_from_slice(b"\\n"),
            '\r' => out.extend_from_slice(b"\\r"),
            '\t' => out.extend_from_slice(b"\\t"),
            '\u{8}' => out.extend_from_slice(b"\\b"),
            '\u{c}' => out.extend_from_slice(b"\\f"),
            c if (c as u32) < 0x20 => {
                out.extend_from_slice(format!("\\u{:04x}", c as u32).as_bytes())
            }
            c => {
                let mut buf = [0u8; 4];
                out.extend_from_slice(c.encode_utf8(&mut buf).as_bytes());
            }
        }
    }
    out.push(b'"');
}

/// `repr(float)` as CPython formats it: shortest round-trip digits; fixed notation
/// when the decimal exponent is in [-4, 16), otherwise `d[.ddd]e±XX`.
pub fn python_float_repr(f: f64) -> String {
    if f == 0.0 {
        return if f.is_sign_negative() {
            "-0.0".into()
        } else {
            "0.0".into()
        };
    }
    // Rust's `{:e}` emits the shortest round-trip digits, e.g. "-1.2345e-7".
    let sci = format!("{f:e}");
    let (mant, exp) = sci.split_once('e').unwrap_or((&sci, "0"));
    let exp: i32 = exp.parse().unwrap_or(0);
    let (neg, mant) = match mant.strip_prefix('-') {
        Some(m) => (true, m),
        None => (false, mant),
    };
    let digits: String = mant.chars().filter(|c| *c != '.').collect();
    let mut s = String::new();
    if neg {
        s.push('-');
    }
    if (-4..16).contains(&exp) {
        let n = digits.len() as i32;
        if exp < 0 {
            s.push_str("0.");
            for _ in 0..(-exp - 1) {
                s.push('0');
            }
            s.push_str(&digits);
        } else if exp + 1 >= n {
            s.push_str(&digits);
            for _ in 0..(exp + 1 - n) {
                s.push('0');
            }
            s.push_str(".0");
        } else {
            let (a, b) = digits.split_at((exp + 1) as usize);
            s.push_str(a);
            s.push('.');
            s.push_str(b);
        }
    } else {
        s.push_str(&digits[..1]);
        if digits.len() > 1 {
            s.push('.');
            s.push_str(&digits[1..]);
        }
        s.push('e');
        s.push(if exp < 0 { '-' } else { '+' });
        s.push_str(&format!("{:02}", exp.abs()));
    }
    s
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests {
    use super::*;

    #[test]
    fn float_repr_matches_cpython() {
        for (f, want) in [
            (1.0, "1.0"),
            (0.1, "0.1"),
            (1e-5, "1e-05"),
            (0.0001, "0.0001"),
            (1e16, "1e+16"),
            (1e15, "1000000000000000.0"),
            (123456789.125, "123456789.125"),
            (1.5e-7, "1.5e-07"),
            (5e-324, "5e-324"),
            (1.7976931348623157e308, "1.7976931348623157e+308"),
            (2.0 / 3.0, "0.6666666666666666"),
            (-0.0, "-0.0"),
            (1.2345e22, "1.2345e+22"),
            (-1.25e-10, "-1.25e-10"),
            (12345.6, "12345.6"),
        ] {
            assert_eq!(python_float_repr(f), want, "{f:e}");
        }
    }

    #[test]
    fn rejects_ambiguous_input() {
        for bad in [
            &br#"{"a":1,"a":2}"#[..],
            b"NaN",
            b"Infinity",
            b"1e400",
            br#""\ud800""#,
            br#""\udc00x""#,
            b"01",
            b"1.",
            b"[1,]",
            b"\xef\xbb\xbf{}",
            b"{} x",
            b"\"a\x01\"",
        ] {
            assert!(parse(bad).is_err(), "{:?}", String::from_utf8_lossy(bad));
        }
        let deep = "[".repeat(MAX_DEPTH + 2) + &"]".repeat(MAX_DEPTH + 2);
        assert!(parse(deep.as_bytes()).is_err());
    }

    #[test]
    fn canonical_basics() {
        let v = parse(br#" { "b" : [1, 1.0, -0, -0.0, true, null], "a" : "\u00e9\/" } "#).unwrap();
        assert_eq!(
            v.canonical(),
            "{\"a\":\"é/\",\"b\":[1,1.0,0,-0.0,true,null]}".as_bytes()
        );
    }
}
