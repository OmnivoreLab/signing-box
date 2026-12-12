//! Canonical JSON (JCS-compatible for our data): object keys sorted by UTF-16 code units,
//! no whitespace, integers only (no floats anywhere in contracts), serde_json string escaping.
//! Every hash and every signature is over these bytes.

use crate::common::Hash32;
use serde::Serialize;
use serde_json::Value;

#[derive(Debug)]
pub enum CanonicalError {
    Json(serde_json::Error),
    Float,
    /// An integer outside ±(2^53 − 1). JCS implementations in TypeScript and Go go through IEEE doubles,
    /// so larger integers would canonicalise differently across languages (contracts-v0.27, FORMATS §1).
    IntegerOutOfRange,
}

impl std::fmt::Display for CanonicalError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            CanonicalError::Json(e) => write!(f, "json: {e}"),
            CanonicalError::Float => write!(f, "floats are not allowed in contracts"),
            CanonicalError::IntegerOutOfRange => {
                write!(f, "integers must lie within +/-(2^53 - 1)")
            }
        }
    }
}
impl std::error::Error for CanonicalError {}

pub fn canonical_bytes<T: Serialize>(v: &T) -> Result<Vec<u8>, CanonicalError> {
    let value = serde_json::to_value(v).map_err(CanonicalError::Json)?;
    let mut out = Vec::new();
    write_value(&value, &mut out)?;
    Ok(out)
}

pub fn canonical_hash<T: Serialize>(v: &T) -> Result<Hash32, CanonicalError> {
    Ok(Hash32::of(&canonical_bytes(v)?))
}

fn write_value(v: &Value, out: &mut Vec<u8>) -> Result<(), CanonicalError> {
    match v {
        Value::Null | Value::Bool(_) | Value::String(_) => {
            out.extend(serde_json::to_vec(v).map_err(CanonicalError::Json)?);
        }
        Value::Number(n) => {
            if n.is_f64() {
                return Err(CanonicalError::Float);
            }
            const MAX_SAFE: u64 = (1u64 << 53) - 1;
            let in_range = match (n.as_u64(), n.as_i64()) {
                (Some(u), _) => u <= MAX_SAFE,
                (None, Some(i)) => i.unsigned_abs() <= MAX_SAFE,
                _ => false,
            };
            if !in_range {
                return Err(CanonicalError::IntegerOutOfRange);
            }
            out.extend(n.to_string().as_bytes());
        }
        Value::Array(a) => {
            out.push(b'[');
            for (i, x) in a.iter().enumerate() {
                if i > 0 {
                    out.push(b',');
                }
                write_value(x, out)?;
            }
            out.push(b']');
        }
        Value::Object(m) => {
            let mut keys: Vec<&String> = m.keys().collect();
            keys.sort_by(|a, b| a.encode_utf16().cmp(b.encode_utf16()));
            out.push(b'{');
            for (i, k) in keys.iter().enumerate() {
                if i > 0 {
                    out.push(b',');
                }
                out.extend(serde_json::to_vec(k).map_err(CanonicalError::Json)?);
                out.push(b':');
                write_value(&m[*k], out)?;
            }
            out.push(b'}');
        }
    }
    Ok(())
}

/// Parse external JSON into a contract type (contracts-v0.27, FORMATS §1). Refuses, at PARSE time:
/// any integer outside ±(2^53 − 1), any float, and any object with a duplicate key, at any depth. The check
/// streams over the bytes (no intermediate `Value`, which would silently keep the last duplicate), and then the
/// target type is parsed directly from the same bytes. Every crate that accepts contract JSON from outside
/// (box-main requests, ledger and S3 readers, verifiers) parses through this.
pub fn from_slice_checked<T: serde::de::DeserializeOwned>(
    bytes: &[u8],
) -> Result<T, CanonicalError> {
    let mut de = serde_json::Deserializer::from_slice(bytes);
    match serde::Deserialize::deserialize(&mut de) {
        Ok(Checked) => {}
        Err(e) => return Err(classify(e)),
    }
    de.end().map_err(CanonicalError::Json)?;
    serde_json::from_slice(bytes).map_err(CanonicalError::Json)
}

const OUT_OF_RANGE: &str = "pb-formats: integer out of range";
const FLOAT: &str = "pb-formats: float";
const DUPLICATE: &str = "pb-formats: duplicate key";

fn classify(e: serde_json::Error) -> CanonicalError {
    let s = e.to_string();
    if s.starts_with(OUT_OF_RANGE) {
        CanonicalError::IntegerOutOfRange
    } else if s.starts_with(FLOAT) {
        CanonicalError::Float
    } else {
        CanonicalError::Json(e)
    }
}

/// Walks any JSON value, checking numbers and duplicate keys; keeps nothing.
struct Checked;

impl<'de> serde::Deserialize<'de> for Checked {
    fn deserialize<D: serde::Deserializer<'de>>(d: D) -> Result<Self, D::Error> {
        d.deserialize_any(CheckVisitor)
    }
}

struct CheckVisitor;

const MAX_SAFE: u64 = (1u64 << 53) - 1;

impl<'de> serde::de::Visitor<'de> for CheckVisitor {
    type Value = Checked;
    fn expecting(&self, f: &mut std::fmt::Formatter) -> std::fmt::Result {
        f.write_str("contract JSON")
    }
    fn visit_bool<E: serde::de::Error>(self, _: bool) -> Result<Checked, E> {
        Ok(Checked)
    }
    fn visit_u64<E: serde::de::Error>(self, v: u64) -> Result<Checked, E> {
        if v <= MAX_SAFE {
            Ok(Checked)
        } else {
            Err(E::custom(OUT_OF_RANGE))
        }
    }
    fn visit_i64<E: serde::de::Error>(self, v: i64) -> Result<Checked, E> {
        if v.unsigned_abs() <= MAX_SAFE {
            Ok(Checked)
        } else {
            Err(E::custom(OUT_OF_RANGE))
        }
    }
    fn visit_u128<E: serde::de::Error>(self, _: u128) -> Result<Checked, E> {
        Err(E::custom(OUT_OF_RANGE))
    }
    fn visit_i128<E: serde::de::Error>(self, _: i128) -> Result<Checked, E> {
        Err(E::custom(OUT_OF_RANGE))
    }
    fn visit_f64<E: serde::de::Error>(self, _: f64) -> Result<Checked, E> {
        Err(E::custom(FLOAT))
    }
    fn visit_str<E: serde::de::Error>(self, _: &str) -> Result<Checked, E> {
        Ok(Checked)
    }
    fn visit_unit<E: serde::de::Error>(self) -> Result<Checked, E> {
        Ok(Checked)
    }
    fn visit_none<E: serde::de::Error>(self) -> Result<Checked, E> {
        Ok(Checked)
    }
    fn visit_seq<A: serde::de::SeqAccess<'de>>(self, mut a: A) -> Result<Checked, A::Error> {
        while a.next_element::<Checked>()?.is_some() {}
        Ok(Checked)
    }
    fn visit_map<A: serde::de::MapAccess<'de>>(self, mut m: A) -> Result<Checked, A::Error> {
        let mut seen = std::collections::BTreeSet::new();
        while let Some(k) = m.next_key::<String>()? {
            if !seen.insert(k) {
                return Err(serde::de::Error::custom(DUPLICATE));
            }
            m.next_value::<Checked>()?;
        }
        Ok(Checked)
    }
}
