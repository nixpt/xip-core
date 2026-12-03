//! SDF-JSON: the strict JSON profile of SIGNING-SPEC §5, and its RFC 8785 (JCS)
//! canonical form.
//!
//! **Adversary:** parser differentials. A lax parser keeps the last duplicate
//! `exp`, another keeps the first (N4); one implementation prints `1.0`, another
//! `1` (N5); one passes a lone surrogate through, another substitutes U+FFFD
//! (N9). Every input this parser accepts has exactly one meaning and exactly one
//! canonical byte string, so two conforming implementations cannot disagree
//! about what was signed.
//!
//! The parser is hand-written on purpose: `serde_json`'s default deserializer
//! silently keeps the last of duplicate members (SIGNING-SPEC §11), so it cannot
//! be the gate.

use std::collections::BTreeMap;
use std::fmt;

/// The largest magnitude an SDF-JSON integer may have: 2^53 − 1.
pub const MAX_SAFE_INTEGER: i64 = (1 << 53) - 1;

/// Maximum nesting depth of arrays and objects (the top-level object is depth 1).
pub const MAX_DEPTH: usize = 32;

/// A parsed SDF-JSON value. Numbers are integers only; there is no float variant,
/// so a float cannot be constructed, signed or emitted.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Value {
    /// JSON `null`.
    Null,
    /// JSON `true` or `false`.
    Bool(bool),
    /// An integer with `|n| ≤ 2^53 − 1`. Construct through [`Value::int`] to
    /// keep that invariant; [`to_jcs`] refuses a value outside it.
    Int(i64),
    /// A JSON string.
    String(String),
    /// A JSON array.
    Array(Vec<Value>),
    /// Member names are unique by construction. `BTreeMap` order (UTF-8 byte
    /// order) is **not** the canonical order; [`to_jcs`] sorts by UTF-16 code
    /// units.
    Object(Object),
}

/// A JSON object: member name → value.
pub type Object = BTreeMap<String, Value>;

impl Value {
    /// An integer value, or `None` if `|n| > 2^53 − 1`.
    pub fn int(n: i64) -> Option<Value> {
        (n.unsigned_abs() <= MAX_SAFE_INTEGER as u64).then_some(Value::Int(n))
    }

    /// The string, if this is a `String`.
    pub fn as_str(&self) -> Option<&str> {
        match self {
            Value::String(s) => Some(s),
            _ => None,
        }
    }

    /// The integer, if this is an `Int`.
    pub fn as_i64(&self) -> Option<i64> {
        match self {
            Value::Int(n) => Some(*n),
            _ => None,
        }
    }

    /// The object, if this is an `Object`.
    pub fn as_object(&self) -> Option<&Object> {
        match self {
            Value::Object(o) => Some(o),
            _ => None,
        }
    }

    /// The elements, if this is an `Array`.
    pub fn as_array(&self) -> Option<&[Value]> {
        match self {
            Value::Array(a) => Some(a),
            _ => None,
        }
    }

    /// Convert from a `serde_json::Value` built by the caller (for **signing**
    /// your own data). Floats and out-of-range integers are refused.
    ///
    /// Never use this on untrusted bytes: by the time a `serde_json::Value`
    /// exists, duplicate members have already been collapsed. Verification
    /// always goes through [`parse`].
    pub fn from_serde(v: &serde_json::Value) -> Result<Value, JsonError> {
        Ok(match v {
            serde_json::Value::Null => Value::Null,
            serde_json::Value::Bool(b) => Value::Bool(*b),
            serde_json::Value::Number(n) => match n.as_i64() {
                Some(i) => Value::int(i).ok_or(JsonError::IntegerOutOfRange)?,
                None if n.is_u64() => return Err(JsonError::IntegerOutOfRange),
                None => return Err(JsonError::Float),
            },
            serde_json::Value::String(s) => Value::String(s.clone()),
            serde_json::Value::Array(a) => {
                Value::Array(a.iter().map(Value::from_serde).collect::<Result<_, _>>()?)
            }
            serde_json::Value::Object(o) => Value::Object(
                o.iter()
                    .map(|(k, v)| Ok((k.clone(), Value::from_serde(v)?)))
                    .collect::<Result<_, JsonError>>()?,
            ),
        })
    }

    /// Convert to a `serde_json::Value` (lossless: every SDF value fits).
    pub fn to_serde(&self) -> serde_json::Value {
        match self {
            Value::Null => serde_json::Value::Null,
            Value::Bool(b) => serde_json::Value::Bool(*b),
            Value::Int(n) => serde_json::Value::from(*n),
            Value::String(s) => serde_json::Value::String(s.clone()),
            Value::Array(a) => serde_json::Value::Array(a.iter().map(Value::to_serde).collect()),
            Value::Object(o) => serde_json::Value::Object(
                o.iter().map(|(k, v)| (k.clone(), v.to_serde())).collect(),
            ),
        }
    }
}

/// Why bytes are not SDF-JSON. Every variant maps to the spec's `malformed`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum JsonError {
    /// The input starts with a UTF-8 byte-order mark.
    Bom,
    /// The input is not valid UTF-8.
    InvalidUtf8,
    /// A member name occurs twice in one object (compared after unescaping).
    DuplicateMember(String),
    /// A number has a fraction or an exponent.
    Float,
    /// `-0`.
    NegativeZero,
    /// A number with a leading zero, a bare `-`, or similar.
    BadNumber,
    /// `|n| > 2^53 − 1`.
    IntegerOutOfRange,
    /// A raw U+0000–U+001F inside a string.
    ControlCharacter,
    /// A `\u` escape of an unpaired surrogate.
    LoneSurrogate,
    /// An escape other than `\" \\ \/ \b \f \n \r \t \uXXXX`.
    BadEscape,
    /// Nesting deeper than [`MAX_DEPTH`].
    TooDeep,
    /// Bytes after the top-level value.
    TrailingBytes,
    /// The top-level value is not an object.
    NotAnObject,
    /// Any other syntax error, at a byte offset.
    Syntax(usize),
}

impl fmt::Display for JsonError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Bom => write!(f, "byte-order mark"),
            Self::InvalidUtf8 => write!(f, "invalid UTF-8"),
            Self::DuplicateMember(m) => write!(f, "duplicate member {m:?}"),
            Self::Float => write!(f, "floats are forbidden"),
            Self::NegativeZero => write!(f, "-0 is forbidden"),
            Self::BadNumber => write!(f, "invalid number"),
            Self::IntegerOutOfRange => write!(f, "integer magnitude exceeds 2^53-1"),
            Self::ControlCharacter => write!(f, "raw control character in string"),
            Self::LoneSurrogate => write!(f, "lone surrogate escape"),
            Self::BadEscape => write!(f, "invalid escape"),
            Self::TooDeep => write!(f, "nesting deeper than {MAX_DEPTH}"),
            Self::TrailingBytes => write!(f, "trailing bytes after the top-level value"),
            Self::NotAnObject => write!(f, "top-level value is not an object"),
            Self::Syntax(at) => write!(f, "syntax error at byte {at}"),
        }
    }
}

impl std::error::Error for JsonError {}

/// Parse SDF-JSON bytes. The top level must be an object.
pub fn parse(bytes: &[u8]) -> Result<Object, JsonError> {
    if bytes.starts_with(&[0xef, 0xbb, 0xbf]) {
        return Err(JsonError::Bom);
    }
    let text = std::str::from_utf8(bytes).map_err(|_| JsonError::InvalidUtf8)?;
    let mut p = Parser {
        s: text.as_bytes(),
        i: 0,
    };
    p.ws();
    if p.peek() != Some(b'{') {
        return Err(JsonError::NotAnObject);
    }
    let v = p.value(0)?;
    p.ws();
    if p.i != p.s.len() {
        return Err(JsonError::TrailingBytes);
    }
    match v {
        Value::Object(o) => Ok(o),
        _ => Err(JsonError::NotAnObject),
    }
}

struct Parser<'a> {
    s: &'a [u8],
    i: usize,
}

impl Parser<'_> {
    fn peek(&self) -> Option<u8> {
        self.s.get(self.i).copied()
    }

    fn ws(&mut self) {
        while matches!(self.peek(), Some(b' ' | b'\t' | b'\n' | b'\r')) {
            self.i += 1;
        }
    }

    fn eat(&mut self, c: u8) -> Result<(), JsonError> {
        if self.peek() == Some(c) {
            self.i += 1;
            Ok(())
        } else {
            Err(JsonError::Syntax(self.i))
        }
    }

    fn lit(&mut self, word: &[u8], v: Value) -> Result<Value, JsonError> {
        if self.s[self.i..].starts_with(word) {
            self.i += word.len();
            Ok(v)
        } else {
            Err(JsonError::Syntax(self.i))
        }
    }

    /// `depth` is the number of containers already open around this value.
    fn value(&mut self, depth: usize) -> Result<Value, JsonError> {
        match self.peek() {
            Some(b'{') => {
                if depth + 1 > MAX_DEPTH {
                    return Err(JsonError::TooDeep);
                }
                self.i += 1;
                let mut obj = Object::new();
                self.ws();
                if self.peek() == Some(b'}') {
                    self.i += 1;
                    return Ok(Value::Object(obj));
                }
                loop {
                    self.ws();
                    let key = self.string()?;
                    self.ws();
                    self.eat(b':')?;
                    self.ws();
                    let v = self.value(depth + 1)?;
                    if obj.contains_key(&key) {
                        return Err(JsonError::DuplicateMember(key));
                    }
                    obj.insert(key, v);
                    self.ws();
                    match self.peek() {
                        Some(b',') => self.i += 1,
                        Some(b'}') => {
                            self.i += 1;
                            return Ok(Value::Object(obj));
                        }
                        _ => return Err(JsonError::Syntax(self.i)),
                    }
                }
            }
            Some(b'[') => {
                if depth + 1 > MAX_DEPTH {
                    return Err(JsonError::TooDeep);
                }
                self.i += 1;
                let mut arr = Vec::new();
                self.ws();
                if self.peek() == Some(b']') {
                    self.i += 1;
                    return Ok(Value::Array(arr));
                }
                loop {
                    self.ws();
                    arr.push(self.value(depth + 1)?);
                    self.ws();
                    match self.peek() {
                        Some(b',') => self.i += 1,
                        Some(b']') => {
                            self.i += 1;
                            return Ok(Value::Array(arr));
                        }
                        _ => return Err(JsonError::Syntax(self.i)),
                    }
                }
            }
            Some(b'"') => Ok(Value::String(self.string()?)),
            Some(b't') => self.lit(b"true", Value::Bool(true)),
            Some(b'f') => self.lit(b"false", Value::Bool(false)),
            Some(b'n') => self.lit(b"null", Value::Null),
            Some(b'-' | b'0'..=b'9') => self.number(),
            _ => Err(JsonError::Syntax(self.i)),
        }
    }

    fn number(&mut self) -> Result<Value, JsonError> {
        let start = self.i;
        let neg = self.peek() == Some(b'-');
        if neg {
            self.i += 1;
        }
        let digits_start = self.i;
        while matches!(self.peek(), Some(b'0'..=b'9')) {
            self.i += 1;
        }
        let digits = &self.s[digits_start..self.i];
        if matches!(self.peek(), Some(b'.' | b'e' | b'E')) {
            return Err(JsonError::Float);
        }
        if digits.is_empty() || (digits.len() > 1 && digits[0] == b'0') {
            return Err(JsonError::BadNumber);
        }
        if neg && digits == b"0" {
            return Err(JsonError::NegativeZero);
        }
        // 16 digits already exceeds 2^53 − 1 (9007199254740991, 16 digits) only
        // sometimes, so parse with overflow checking and compare.
        let text = std::str::from_utf8(&self.s[start..self.i]).expect("ascii");
        let n: i64 = text.parse().map_err(|_| JsonError::IntegerOutOfRange)?;
        Value::int(n).ok_or(JsonError::IntegerOutOfRange)
    }

    fn hex4(&mut self) -> Result<u16, JsonError> {
        let h = self.s.get(self.i..self.i + 4).ok_or(JsonError::BadEscape)?;
        let h = std::str::from_utf8(h).map_err(|_| JsonError::BadEscape)?;
        if !h.bytes().all(|b| b.is_ascii_hexdigit()) {
            return Err(JsonError::BadEscape);
        }
        self.i += 4;
        u16::from_str_radix(h, 16).map_err(|_| JsonError::BadEscape)
    }

    fn string(&mut self) -> Result<String, JsonError> {
        self.eat(b'"')?;
        let mut out = String::new();
        loop {
            // Copy the run of plain bytes. The input is valid UTF-8, and the
            // run stops only at ASCII bytes, so the slice is valid UTF-8 too.
            let run = self.i;
            while let Some(b) = self.peek() {
                if b == b'"' || b == b'\\' || b < 0x20 {
                    break;
                }
                self.i += 1;
            }
            out.push_str(std::str::from_utf8(&self.s[run..self.i]).expect("utf-8 run"));
            match self.peek() {
                None => return Err(JsonError::Syntax(self.i)),
                Some(b'"') => {
                    self.i += 1;
                    return Ok(out);
                }
                Some(b) if b < 0x20 => return Err(JsonError::ControlCharacter),
                Some(_) => {
                    // Backslash.
                    self.i += 1;
                    let e = self.peek().ok_or(JsonError::BadEscape)?;
                    self.i += 1;
                    match e {
                        b'"' => out.push('"'),
                        b'\\' => out.push('\\'),
                        b'/' => out.push('/'),
                        b'b' => out.push('\u{8}'),
                        b'f' => out.push('\u{c}'),
                        b'n' => out.push('\n'),
                        b'r' => out.push('\r'),
                        b't' => out.push('\t'),
                        b'u' => {
                            let hi = self.hex4()?;
                            let cp = match hi {
                                0xD800..=0xDBFF => {
                                    if !self.s[self.i..].starts_with(b"\\u") {
                                        return Err(JsonError::LoneSurrogate);
                                    }
                                    self.i += 2;
                                    let lo = self.hex4()?;
                                    if !(0xDC00..=0xDFFF).contains(&lo) {
                                        return Err(JsonError::LoneSurrogate);
                                    }
                                    0x10000 + ((hi as u32 - 0xD800) << 10) + (lo as u32 - 0xDC00)
                                }
                                0xDC00..=0xDFFF => return Err(JsonError::LoneSurrogate),
                                _ => hi as u32,
                            };
                            out.push(char::from_u32(cp).ok_or(JsonError::LoneSurrogate)?);
                        }
                        _ => return Err(JsonError::BadEscape),
                    }
                }
            }
        }
    }
}

/// RFC 8785 canonical form of `v` under the SDF profile.
///
/// Panics never; an `Int` outside `±(2^53 − 1)` (constructible only by writing
/// `Value::Int` directly) is an error.
pub fn to_jcs(v: &Value) -> Result<Vec<u8>, JsonError> {
    let mut out = Vec::new();
    write_jcs(v, &mut out)?;
    Ok(out)
}

/// RFC 8785 canonical form of an object.
pub fn object_to_jcs(o: &Object) -> Result<Vec<u8>, JsonError> {
    let mut out = Vec::new();
    write_object(o, &mut out)?;
    Ok(out)
}

fn write_jcs(v: &Value, out: &mut Vec<u8>) -> Result<(), JsonError> {
    match v {
        Value::Null => out.extend_from_slice(b"null"),
        Value::Bool(true) => out.extend_from_slice(b"true"),
        Value::Bool(false) => out.extend_from_slice(b"false"),
        Value::Int(n) => {
            if n.unsigned_abs() > MAX_SAFE_INTEGER as u64 {
                return Err(JsonError::IntegerOutOfRange);
            }
            out.extend_from_slice(n.to_string().as_bytes());
        }
        Value::String(s) => write_string(s, out),
        Value::Array(a) => {
            out.push(b'[');
            for (k, item) in a.iter().enumerate() {
                if k > 0 {
                    out.push(b',');
                }
                write_jcs(item, out)?;
            }
            out.push(b']');
        }
        Value::Object(o) => write_object(o, out)?,
    }
    Ok(())
}

fn write_object(o: &Object, out: &mut Vec<u8>) -> Result<(), JsonError> {
    let mut members: Vec<(&String, &Value)> = o.iter().collect();
    // RFC 8785 §3.2.3: order by the UTF-16 code units of the names. This is
    // NOT `String`'s byte/code-point order for names mixing U+E000–U+FFFF with
    // characters above U+FFFF (vector V4).
    members.sort_by(|a, b| a.0.encode_utf16().cmp(b.0.encode_utf16()));
    out.push(b'{');
    for (k, (name, value)) in members.into_iter().enumerate() {
        if k > 0 {
            out.push(b',');
        }
        write_string(name, out);
        out.push(b':');
        write_jcs(value, out)?;
    }
    out.push(b'}');
    Ok(())
}

/// RFC 8785 §3.2.2.2: escape exactly `"`, `\` and U+0000–U+001F; everything
/// else (U+007F and U+2028 included) is raw UTF-8 (vector V5).
fn write_string(s: &str, out: &mut Vec<u8>) {
    out.push(b'"');
    for c in s.chars() {
        match c {
            '"' => out.extend_from_slice(b"\\\""),
            '\\' => out.extend_from_slice(b"\\\\"),
            '\u{8}' => out.extend_from_slice(b"\\b"),
            '\t' => out.extend_from_slice(b"\\t"),
            '\n' => out.extend_from_slice(b"\\n"),
            '\u{c}' => out.extend_from_slice(b"\\f"),
            '\r' => out.extend_from_slice(b"\\r"),
            c if (c as u32) < 0x20 => {
                out.extend_from_slice(format!("\\u{:04x}", c as u32).as_bytes());
            }
            c => {
                let mut buf = [0u8; 4];
                out.extend_from_slice(c.encode_utf8(&mut buf).as_bytes());
            }
        }
    }
    out.push(b'"');
}

#[cfg(test)]
mod tests {
    use super::*;

    fn p(s: &str) -> Result<Object, JsonError> {
        parse(s.as_bytes())
    }

    #[test]
    fn rejects_duplicate_members_at_every_level() {
        assert_eq!(
            p(r#"{"a":1,"a":2}"#),
            Err(JsonError::DuplicateMember("a".into()))
        );
        assert_eq!(
            p(r#"{"x":{"a":1,"\u0061":2}}"#),
            Err(JsonError::DuplicateMember("a".into()))
        );
        assert_eq!(
            p(r#"{"x":[{"b":1,"b":1}]}"#),
            Err(JsonError::DuplicateMember("b".into()))
        );
    }

    #[test]
    fn numbers() {
        assert_eq!(p(r#"{"n":1.0}"#), Err(JsonError::Float));
        assert_eq!(p(r#"{"n":1e3}"#), Err(JsonError::Float));
        assert_eq!(p(r#"{"n":-0}"#), Err(JsonError::NegativeZero));
        assert_eq!(p(r#"{"n":01}"#), Err(JsonError::BadNumber));
        assert_eq!(p(r#"{"n":-}"#), Err(JsonError::BadNumber));
        assert_eq!(
            p(r#"{"n":9007199254740992}"#),
            Err(JsonError::IntegerOutOfRange)
        );
        assert_eq!(
            p(r#"{"n":-9007199254740992}"#),
            Err(JsonError::IntegerOutOfRange)
        );
        assert_eq!(
            p(r#"{"n":99999999999999999999999}"#),
            Err(JsonError::IntegerOutOfRange)
        );
        let o = p(r#"{"a":9007199254740991,"b":-9007199254740991,"c":0}"#).unwrap();
        assert_eq!(o["a"], Value::Int(MAX_SAFE_INTEGER));
        assert_eq!(o["b"], Value::Int(-MAX_SAFE_INTEGER));
    }

    #[test]
    fn strings() {
        assert_eq!(p("{\"a\":\"x\ny\"}"), Err(JsonError::ControlCharacter));
        assert_eq!(p(r#"{"a":"\ud800"}"#), Err(JsonError::LoneSurrogate));
        assert_eq!(p(r#"{"a":"\ud800\u0041"}"#), Err(JsonError::LoneSurrogate));
        assert_eq!(p(r#"{"a":"\udc00"}"#), Err(JsonError::LoneSurrogate));
        assert_eq!(p(r#"{"a":"\x"}"#), Err(JsonError::BadEscape));
        let o = p(r#"{"a":"\ud83d\ude00\/"}"#).unwrap();
        assert_eq!(o["a"], Value::String("😀/".into()));
    }

    #[test]
    fn framing() {
        assert_eq!(parse(b"\xef\xbb\xbf{}"), Err(JsonError::Bom));
        assert_eq!(parse(b"{\"a\":\"\xff\"}"), Err(JsonError::InvalidUtf8));
        assert_eq!(p("{} x"), Err(JsonError::TrailingBytes));
        assert_eq!(p("[]"), Err(JsonError::NotAnObject));
        assert!(p(" \t\r\n{ } \n").is_ok());
        let deep_ok = format!("{}{}", "{\"a\":".repeat(31) + "{", "}".repeat(32));
        assert!(p(&deep_ok).is_ok());
        let deep_bad = format!("{}{}", "{\"a\":".repeat(32) + "{", "}".repeat(33));
        assert_eq!(p(&deep_bad), Err(JsonError::TooDeep));
    }

    #[test]
    fn jcs_escaping_and_order() {
        let o =
            p(r#"{"b":"\u001f\u007f\u2028\"\\\n","a":[true,null,-5],"\ud83d\ude00":1,"\ufb01":2}"#)
                .unwrap();
        let out = String::from_utf8(object_to_jcs(&o).unwrap()).unwrap();
        assert_eq!(
            out,
            "{\"a\":[true,null,-5],\"b\":\"\\u001f\u{7f}\u{2028}\\\"\\\\\\n\",\"😀\":1,\"ﬁ\":2}"
        );
    }
}
