//! Strict CBOR for WebAuthn structures (attestation object, COSE keys, extensions), on top of
//! ciborium.
//!
//! ciborium accepts more than WebAuthn needs, so every item is decoded, re-encoded, and must
//! give the same bytes back. ciborium encodes integers and lengths in shortest form with
//! definite lengths, so this refuses non-shortest heads, indefinite-length items and odd simple
//! values. A walk then refuses tags, floats, map keys other than integers or text, duplicate map
//! keys, oversized containers and deep nesting. The bytes consumed are those of the re-encoded
//! item, so a COSE key can be cut out of authenticator data exactly.

use ciborium::value::Value;

/// Deepest nesting accepted. WebAuthn structures need about 3 levels.
const MAX_DEPTH: usize = 8;
/// Most entries in one array or map.
const MAX_ENTRIES: usize = 64;

/// Decodes one item at the start of `input`. Returns it and the number of bytes it used.
pub(crate) fn decode_prefix(input: &[u8]) -> Result<(Value, usize), &'static str> {
    let mut reader: &[u8] = input;
    let value: Value = ciborium::de::from_reader_with_recursion_limit(&mut reader, MAX_DEPTH + 2)
        .map_err(|_| "cbor")?;
    let mut encoded = Vec::with_capacity(input.len());
    ciborium::ser::into_writer(&value, &mut encoded).map_err(|_| "cbor")?;
    if !input.starts_with(&encoded) {
        return Err("non-canonical cbor");
    }
    check(&value, 0)?;
    Ok((value, encoded.len()))
}

/// Decodes `input` as exactly one item, with no trailing bytes.
pub(crate) fn decode_exact(input: &[u8]) -> Result<Value, &'static str> {
    let (value, used) = decode_prefix(input)?;
    if used != input.len() {
        return Err("trailing bytes after cbor");
    }
    Ok(value)
}

fn check(v: &Value, depth: usize) -> Result<(), &'static str> {
    if depth > MAX_DEPTH {
        return Err("cbor nested too deep");
    }
    match v {
        Value::Integer(_) | Value::Bytes(_) | Value::Text(_) | Value::Bool(_) | Value::Null => {
            Ok(())
        }
        Value::Array(items) => {
            if items.len() > MAX_ENTRIES {
                return Err("cbor array too large");
            }
            items.iter().try_for_each(|x| check(x, depth + 1))
        }
        Value::Map(entries) => {
            if entries.len() > MAX_ENTRIES {
                return Err("cbor map too large");
            }
            for (i, (k, val)) in entries.iter().enumerate() {
                if !matches!(k, Value::Integer(_) | Value::Text(_)) {
                    return Err("cbor map key type");
                }
                if entries[..i].iter().any(|(earlier, _)| earlier == k) {
                    return Err("duplicate cbor map key");
                }
                check(val, depth + 1)?;
            }
            Ok(())
        }
        // Tags, floats and anything ciborium adds later.
        _ => Err("cbor item type not allowed"),
    }
}

/// Map entries, or an error if `v` is not a map.
pub(crate) fn as_map(v: &Value) -> Result<&[(Value, Value)], &'static str> {
    match v {
        Value::Map(m) => Ok(m),
        _ => Err("expected cbor map"),
    }
}

/// Whether the map's keys are in CTAP2 canonical order (shorter encoding first, then bytewise) and
/// strictly increasing. Authenticators must emit COSE keys this way. Requiring it means one key
/// has exactly one byte encoding, so it maps to exactly one identity.
pub(crate) fn keys_canonically_ordered(map: &[(Value, Value)]) -> bool {
    let encoded: Option<Vec<Vec<u8>>> = map
        .iter()
        .map(|(k, _)| {
            let mut out = Vec::new();
            ciborium::ser::into_writer(k, &mut out).ok().map(|_| out)
        })
        .collect();
    let Some(encoded) = encoded else { return false };
    encoded
        .windows(2)
        .all(|w| (w[0].len(), &w[0]) < (w[1].len(), &w[1]))
}

/// Integer map key `label` (COSE labels).
pub(crate) fn get_int(map: &[(Value, Value)], label: i64) -> Option<&Value> {
    map.iter().find_map(|(k, v)| match k {
        Value::Integer(i) if i128::from(*i) == label as i128 => Some(v),
        _ => None,
    })
}

/// Text map key `name`.
pub(crate) fn get_text<'a>(map: &'a [(Value, Value)], name: &str) -> Option<&'a Value> {
    map.iter().find_map(|(k, v)| match k {
        Value::Text(t) if t == name => Some(v),
        _ => None,
    })
}

pub(crate) fn as_i128(v: &Value) -> Option<i128> {
    match v {
        Value::Integer(i) => Some(i128::from(*i)),
        _ => None,
    }
}

pub(crate) fn as_bytes(v: &Value) -> Option<&[u8]> {
    match v {
        Value::Bytes(b) => Some(b),
        _ => None,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn formats_20_2_cbor_shortest_form_round_trips() {
        // {1: 2, 3: -7}
        let ok = [0xa2, 0x01, 0x02, 0x03, 0x26];
        assert_eq!(
            decode_exact(&ok).unwrap(),
            Value::Map(vec![(1.into(), 2.into()), (3.into(), (-7).into())])
        );
    }

    #[test]
    fn formats_20_2_cbor_refuses_non_shortest_integer() {
        // {1: 2} with 2 encoded as 0x18 0x02
        assert!(decode_exact(&[0xa1, 0x01, 0x18, 0x02]).is_err());
    }

    #[test]
    fn formats_20_2_cbor_refuses_indefinite_length() {
        // indefinite map {1: 2}
        assert!(decode_exact(&[0xbf, 0x01, 0x02, 0xff]).is_err());
        // indefinite byte string
        assert!(decode_exact(&[0x5f, 0x41, 0x00, 0xff]).is_err());
    }

    #[test]
    fn formats_20_2_cbor_refuses_tags_floats_undefined() {
        assert!(decode_exact(&[0xc1, 0x01]).is_err()); // tag 1
        assert!(decode_exact(&[0xf9, 0x3c, 0x00]).is_err()); // half float 1.0
        assert!(decode_exact(&[0xf7]).is_err()); // undefined
    }

    #[test]
    fn formats_4_2_cbor_refuses_duplicate_keys_and_trailing_bytes() {
        assert!(decode_exact(&[0xa2, 0x01, 0x02, 0x01, 0x03]).is_err());
        assert!(decode_exact(&[0xa1, 0x01, 0x02, 0x00]).is_err());
        let (_, used) = decode_prefix(&[0xa1, 0x01, 0x02, 0x00]).unwrap();
        assert_eq!(used, 3);
    }

    #[test]
    fn formats_4_2_cbor_refuses_truncated_and_huge_lengths() {
        assert!(decode_exact(&[0x58, 0x20, 0x00]).is_err());
        // byte string claiming 2^32 bytes
        assert!(decode_exact(&[0x5a, 0xff, 0xff, 0xff, 0xff]).is_err());
        // array claiming 2^63 entries
        assert!(decode_exact(&[0x9b, 0x7f, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff]).is_err());
    }

    #[test]
    fn formats_20_2_cbor_canonical_key_order() {
        let m = |keys: &[i64]| {
            keys.iter()
                .map(|k| (Value::from(*k), Value::from(0)))
                .collect::<Vec<_>>()
        };
        // COSE EC2 order: 1, 3, -1, -2, -3 (encodings 01, 03, 20, 21, 22).
        assert!(keys_canonically_ordered(&m(&[1, 3, -1, -2, -3])));
        assert!(!keys_canonically_ordered(&m(&[3, 1, -1, -2, -3])));
        assert!(!keys_canonically_ordered(&m(&[1, 3, -2, -1, -3])));
        assert!(!keys_canonically_ordered(&m(&[1, 1])));
        // Length first: 23 (0x17) and -1 (0x20) are one byte, 24 (0x18 0x18) is two, so 24 sorts last.
        assert!(keys_canonically_ordered(&m(&[23, -1, 24])));
        assert!(!keys_canonically_ordered(&m(&[23, 24, -1])));
    }

    #[test]
    fn formats_4_2_cbor_refuses_deep_nesting() {
        let mut deep = vec![0x81; 40];
        deep.push(0x00);
        assert!(decode_exact(&deep).is_err());
    }
}
