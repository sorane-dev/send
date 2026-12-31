// SPDX-License-Identifier: MIT OR Apache-2.0
//! Strict CBOR decoding with trailing-byte, duplicate-key, and nesting-depth enforcement.

use ciborium::Value;
use std::collections::HashSet;
use std::io::Cursor;
use thiserror::Error;

pub const MAX_CBOR_DEPTH: usize = 32;

#[derive(Debug, Error)]
pub enum CborError {
    #[error("CBOR decode error: {0}")]
    Decode(String),
    #[error("CBOR trailing bytes ({0} remaining)")]
    TrailingBytes(usize),
    #[error("CBOR nesting depth exceeded limit {MAX_CBOR_DEPTH}")]
    DepthExceeded,
    #[error("CBOR duplicate map key")]
    DuplicateMapKey,
    #[error("non-deterministic CBOR encoding: {0}")]
    NonDeterministic(String),
}

pub fn encode_cbor(value: &Value) -> Result<Vec<u8>, CborError> {
    let mut buf = Vec::new();
    ciborium::into_writer(value, &mut buf).map_err(|e| CborError::Decode(e.to_string()))?;
    Ok(buf)
}

fn push_canonical_head(buf: &mut Vec<u8>, major: u8, arg: u64) {
    let prefix = major << 5;
    if arg < 24 {
        buf.push(prefix | (arg as u8));
    } else if arg <= u8::MAX as u64 {
        buf.push(prefix | 24);
        buf.push(arg as u8);
    } else if arg <= u16::MAX as u64 {
        buf.push(prefix | 25);
        buf.extend_from_slice(&(arg as u16).to_be_bytes());
    } else if arg <= u32::MAX as u64 {
        buf.push(prefix | 26);
        buf.extend_from_slice(&(arg as u32).to_be_bytes());
    } else {
        buf.push(prefix | 27);
        buf.extend_from_slice(&arg.to_be_bytes());
    }
}

fn encode_dcbor_into(value: &Value, buf: &mut Vec<u8>, depth: usize) -> Result<(), CborError> {
    if depth > MAX_CBOR_DEPTH {
        return Err(CborError::DepthExceeded);
    }
    match value {
        Value::Integer(int_val) => {
            let i = i128::from(*int_val);
            if i >= 0 {
                let u = u64::try_from(i)
                    .map_err(|_| CborError::NonDeterministic("integer exceeds u64".into()))?;
                push_canonical_head(buf, 0, u);
            } else {
                let mag = u64::try_from(-1i128 - i).map_err(|_| {
                    CborError::NonDeterministic("negative integer out of range".into())
                })?;
                push_canonical_head(buf, 1, mag);
            }
        }
        Value::Bytes(bytes) => {
            push_canonical_head(buf, 2, bytes.len() as u64);
            buf.extend_from_slice(bytes);
        }
        Value::Text(text) => {
            let bytes = text.as_bytes();
            push_canonical_head(buf, 3, bytes.len() as u64);
            buf.extend_from_slice(bytes);
        }
        Value::Array(items) => {
            push_canonical_head(buf, 4, items.len() as u64);
            for item in items {
                encode_dcbor_into(item, buf, depth + 1)?;
            }
        }
        Value::Map(entries) => {
            let mut encoded: Vec<(Vec<u8>, Vec<u8>)> = Vec::with_capacity(entries.len());
            for (k, v) in entries {
                let mut kb = Vec::new();
                let mut vb = Vec::new();
                encode_dcbor_into(k, &mut kb, depth + 1)?;
                encode_dcbor_into(v, &mut vb, depth + 1)?;
                encoded.push((kb, vb));
            }
            // RFC 8949 Section 4.2.1 bytewise lexicographic order of encoded keys
            encoded.sort_by(|a, b| a.0.cmp(&b.0));
            for pair in encoded.windows(2) {
                if pair[0].0 == pair[1].0 {
                    return Err(CborError::DuplicateMapKey);
                }
            }
            push_canonical_head(buf, 5, encoded.len() as u64);
            for (kb, vb) in encoded {
                buf.extend_from_slice(&kb);
                buf.extend_from_slice(&vb);
            }
        }
        Value::Tag(tag, inner) => {
            push_canonical_head(buf, 6, *tag);
            encode_dcbor_into(inner, buf, depth + 1)?;
        }
        Value::Bool(false) => buf.push(0xf4),
        Value::Bool(true) => buf.push(0xf5),
        Value::Null => buf.push(0xf6),
        Value::Float(_) => {
            return Err(CborError::NonDeterministic(
                "floating-point values are forbidden in deterministic application CBOR".into(),
            ));
        }
        _ => {
            return Err(CborError::NonDeterministic(
                "unsupported CBOR value variant".into(),
            ));
        }
    }
    Ok(())
}

/// Encodes a CBOR value using RFC 8949 Section 4.2 Core Deterministic Encoding (dCBOR).
pub fn encode_deterministic_cbor(value: &Value) -> Result<Vec<u8>, CborError> {
    let mut buf = Vec::new();
    encode_dcbor_into(value, &mut buf, 0)?;
    Ok(buf)
}

/// Decodes and strictly validates RFC 8949 Section 4.2 Core Deterministic Encoding (dCBOR).
/// Rejects non-canonical integer/length encodings, unsorted or duplicate map keys,
/// indefinite-length items, floats, excessive nesting, and trailing bytes.
pub fn decode_deterministic_cbor(bytes: &[u8]) -> Result<Value, CborError> {
    let val = decode_cbor_exact(bytes)?;
    let canonical = encode_deterministic_cbor(&val)?;
    if canonical != bytes {
        return Err(CborError::NonDeterministic(
            "wire bytes do not match RFC 8949 Section 4.2 deterministic encoding".into(),
        ));
    }
    Ok(val)
}

/// Iteratively scans raw CBOR wire bytes to enforce `MAX_CBOR_DEPTH` and definite-length
/// encoding *before* `ciborium::from_reader` allocates recursive Rust values (prevents stack overflow DoS).
fn precheck_cbor_wire(bytes: &[u8]) -> Result<(), CborError> {
    if bytes.is_empty() {
        return Err(CborError::Decode("empty CBOR input".into()));
    }
    let mut pos = 0usize;
    // Stack of remaining expected items at each container level (tags count as 1-item wrapper).
    let mut stack: Vec<usize> = vec![1];
    while let Some(rem) = stack.last_mut() {
        if *rem == 0 {
            stack.pop();
            continue;
        }
        *rem -= 1;
        if pos >= bytes.len() {
            return Err(CborError::Decode("unexpected EOF in CBOR".into()));
        }
        let ib = bytes[pos];
        pos += 1;
        let major = ib >> 5;
        let ai = ib & 0x1f;
        if ai == 31 {
            return Err(CborError::Decode(
                "indefinite-length CBOR items are forbidden".into(),
            ));
        }
        let arg: u64 = match ai {
            0..=23 => ai as u64,
            24 => {
                if pos + 1 > bytes.len() {
                    return Err(CborError::Decode("truncated 1-byte CBOR arg".into()));
                }
                let v = bytes[pos] as u64;
                pos += 1;
                v
            }
            25 => {
                if pos + 2 > bytes.len() {
                    return Err(CborError::Decode("truncated 2-byte CBOR arg".into()));
                }
                let v = u16::from_be_bytes([bytes[pos], bytes[pos + 1]]) as u64;
                pos += 2;
                v
            }
            26 => {
                if pos + 4 > bytes.len() {
                    return Err(CborError::Decode("truncated 4-byte CBOR arg".into()));
                }
                let v = u32::from_be_bytes([
                    bytes[pos],
                    bytes[pos + 1],
                    bytes[pos + 2],
                    bytes[pos + 3],
                ]) as u64;
                pos += 4;
                v
            }
            27 => {
                if pos + 8 > bytes.len() {
                    return Err(CborError::Decode("truncated 8-byte CBOR arg".into()));
                }
                let v = u64::from_be_bytes([
                    bytes[pos],
                    bytes[pos + 1],
                    bytes[pos + 2],
                    bytes[pos + 3],
                    bytes[pos + 4],
                    bytes[pos + 5],
                    bytes[pos + 6],
                    bytes[pos + 7],
                ]);
                pos += 8;
                v
            }
            _ => return Err(CborError::Decode("invalid CBOR additional info".into())),
        };
        match major {
            0 | 1 | 7 => {}
            2 | 3 => {
                let len = usize::try_from(arg)
                    .map_err(|_| CborError::Decode("CBOR byte/text length overflow".into()))?;
                if len > bytes.len().saturating_sub(pos) {
                    return Err(CborError::Decode("CBOR byte/text extends past EOF".into()));
                }
                pos += len;
            }
            4 => {
                let count = usize::try_from(arg)
                    .map_err(|_| CborError::Decode("CBOR array length overflow".into()))?;
                if stack.len() > MAX_CBOR_DEPTH {
                    return Err(CborError::DepthExceeded);
                }
                if count > 0 {
                    stack.push(count);
                }
            }
            5 => {
                let pairs = usize::try_from(arg)
                    .map_err(|_| CborError::Decode("CBOR map length overflow".into()))?;
                let items = pairs
                    .checked_mul(2)
                    .ok_or_else(|| CborError::Decode("CBOR map item count overflow".into()))?;
                if stack.len() > MAX_CBOR_DEPTH {
                    return Err(CborError::DepthExceeded);
                }
                if items > 0 {
                    stack.push(items);
                }
            }
            6 => {
                if stack.len() > MAX_CBOR_DEPTH {
                    return Err(CborError::DepthExceeded);
                }
                stack.push(1);
            }
            _ => unreachable!(),
        }
    }
    if pos != bytes.len() {
        return Err(CborError::TrailingBytes(bytes.len() - pos));
    }
    Ok(())
}

pub fn decode_cbor_exact(bytes: &[u8]) -> Result<Value, CborError> {
    precheck_cbor_wire(bytes)?;
    let mut cursor = Cursor::new(bytes);
    let val: Value =
        ciborium::from_reader(&mut cursor).map_err(|e| CborError::Decode(e.to_string()))?;
    let consumed = cursor.position() as usize;
    if consumed != bytes.len() {
        return Err(CborError::TrailingBytes(bytes.len() - consumed));
    }
    validate_cbor_value(&val, 0)?;
    Ok(val)
}

fn validate_cbor_value(val: &Value, depth: usize) -> Result<(), CborError> {
    if depth > MAX_CBOR_DEPTH {
        return Err(CborError::DepthExceeded);
    }
    match val {
        Value::Array(items) => {
            for item in items {
                validate_cbor_value(item, depth + 1)?;
            }
        }
        Value::Map(entries) => {
            let mut seen = HashSet::with_capacity(entries.len());
            for (k, v) in entries {
                let key_bytes = encode_cbor(k)?;
                if !seen.insert(key_bytes) {
                    return Err(CborError::DuplicateMapKey);
                }
                validate_cbor_value(k, depth + 1)?;
                validate_cbor_value(v, depth + 1)?;
            }
        }
        Value::Tag(_, inner) => {
            validate_cbor_value(inner, depth + 1)?;
        }
        _ => {}
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn rejects_trailing_bytes_and_duplicate_keys() {
        let valid = encode_cbor(&Value::Array(vec![Value::Integer(1.into())])).unwrap();
        assert!(decode_cbor_exact(&valid).is_ok());

        let mut with_trailing = valid.clone();
        with_trailing.push(0x00);
        assert!(matches!(
            decode_cbor_exact(&with_trailing),
            Err(CborError::TrailingBytes(1))
        ));

        // Multiple trailing bytes
        let mut with_three_trailing = valid;
        with_three_trailing.extend_from_slice(&[0x01, 0x02, 0x03]);
        assert!(matches!(
            decode_cbor_exact(&with_three_trailing),
            Err(CborError::TrailingBytes(3))
        ));

        // Map with duplicate key 1: { 1: 10, 1: 20 } -> a2 01 0a 01 14
        let dup_map = [0xa2, 0x01, 0x0a, 0x01, 0x14];
        assert!(matches!(
            decode_cbor_exact(&dup_map),
            Err(CborError::DuplicateMapKey)
        ));

        // Duplicate key using non-canonical 1-byte int encoding (0x18 0x01 == 1)
        let dup_non_canonical = [0xa2, 0x01, 0x0a, 0x18, 0x01, 0x14];
        assert!(matches!(
            decode_cbor_exact(&dup_non_canonical),
            Err(CborError::DuplicateMapKey)
        ));

        // Duplicate text keys in nested map inside an array
        let dup_nested = [0x81, 0xa2, 0x61, b'a', 0x01, 0x61, b'a', 0x02];
        assert!(matches!(
            decode_cbor_exact(&dup_nested),
            Err(CborError::DuplicateMapKey)
        ));
    }

    #[test]
    fn rejects_empty_eof_indefinite_and_truncated_args() {
        // Empty input
        assert!(matches!(decode_cbor_exact(&[]), Err(CborError::Decode(_))));

        // Unexpected EOF inside array, map, and tag
        assert!(matches!(
            decode_cbor_exact(&[0x82, 0x01]),
            Err(CborError::Decode(_))
        ));
        assert!(matches!(
            decode_cbor_exact(&[0xa1, 0x01]),
            Err(CborError::Decode(_))
        ));
        assert!(matches!(
            decode_cbor_exact(&[0xc0]),
            Err(CborError::Decode(_))
        ));

        // Indefinite-length array, map, byte string, text string (ai == 31)
        for wire in [
            &[0x9f, 0xff][..],
            &[0xbf, 0xff][..],
            &[0x5f, 0xff][..],
            &[0x7f, 0xff][..],
        ] {
            assert!(matches!(decode_cbor_exact(wire), Err(CborError::Decode(_))));
        }

        // Truncated 1/2/4/8-byte argument encodings (ai 24..=27)
        for wire in [
            &[0x18][..],
            &[0x19, 0x01][..],
            &[0x1a, 0x00, 0x01, 0x02][..],
            &[0x1b, 0x00, 0x01, 0x02, 0x03, 0x04][..],
        ] {
            assert!(matches!(decode_cbor_exact(wire), Err(CborError::Decode(_))));
        }

        // Reserved/invalid additional info values 28, 29, 30
        for ai in [0x1c, 0x1d, 0x1e] {
            assert!(matches!(
                decode_cbor_exact(&[ai]),
                Err(CborError::Decode(_))
            ));
        }

        // Byte string / text string extending past EOF
        assert!(matches!(
            decode_cbor_exact(&[0x45, 0x01, 0x02]),
            Err(CborError::Decode(_))
        ));
        assert!(matches!(
            decode_cbor_exact(&[0x65, b'a', b'b']),
            Err(CborError::Decode(_))
        ));

        // Invalid UTF-8 in text string rejected by ciborium
        assert!(matches!(
            decode_cbor_exact(&[0x62, 0xff, 0xfe]),
            Err(CborError::Decode(_))
        ));

        // Map pair count overflow (usize::MAX * 2)
        let map_overflow = [0xbb, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff];
        assert!(matches!(
            decode_cbor_exact(&map_overflow),
            Err(CborError::Decode(_))
        ));
    }

    #[test]
    fn handles_all_major_types_arg_widths_and_non_canonical_ints() {
        // 1/2/4/8-byte unsigned integers including non-canonical encodings
        assert_eq!(
            decode_cbor_exact(&[0x18, 0x01]).unwrap(),
            Value::Integer(1.into())
        );
        assert_eq!(
            decode_cbor_exact(&[0x18, 0x20]).unwrap(),
            Value::Integer(32.into())
        );
        assert_eq!(
            decode_cbor_exact(&[0x19, 0x01, 0x00]).unwrap(),
            Value::Integer(256.into())
        );
        assert_eq!(
            decode_cbor_exact(&[0x1a, 0x00, 0x01, 0x00, 0x00]).unwrap(),
            Value::Integer(65_536.into())
        );
        assert_eq!(
            decode_cbor_exact(&[0x1b, 0x00, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00]).unwrap(),
            Value::Integer(4_294_967_296u64.into())
        );

        // Negative integers (major 1)
        assert_eq!(
            decode_cbor_exact(&[0x20]).unwrap(),
            Value::Integer((-1).into())
        );
        assert_eq!(
            decode_cbor_exact(&[0x38, 0x63]).unwrap(),
            Value::Integer((-100).into())
        );

        // Bytes (major 2), text (major 3), empty array/map (major 4/5)
        assert_eq!(decode_cbor_exact(&[0x40]).unwrap(), Value::Bytes(vec![]));
        assert_eq!(
            decode_cbor_exact(&[0x42, 0xde, 0xad]).unwrap(),
            Value::Bytes(vec![0xde, 0xad])
        );
        assert_eq!(
            decode_cbor_exact(&[0x60]).unwrap(),
            Value::Text(String::new())
        );
        assert_eq!(
            decode_cbor_exact(&[0x62, b'o', b'k']).unwrap(),
            Value::Text("ok".into())
        );
        assert_eq!(decode_cbor_exact(&[0x80]).unwrap(), Value::Array(vec![]));
        assert_eq!(decode_cbor_exact(&[0xa0]).unwrap(), Value::Map(vec![]));

        // Tag (major 6): Tag 24 wrapping bytes [0x01]
        let tagged = decode_cbor_exact(&[0xd8, 0x18, 0x41, 0x01]).unwrap();
        assert_eq!(tagged, Value::Tag(24, Box::new(Value::Bytes(vec![0x01]))));

        // Major 7: false, true, null, f16, f32, f64
        assert_eq!(decode_cbor_exact(&[0xf4]).unwrap(), Value::Bool(false));
        assert_eq!(decode_cbor_exact(&[0xf5]).unwrap(), Value::Bool(true));
        assert_eq!(decode_cbor_exact(&[0xf6]).unwrap(), Value::Null);
        assert!(matches!(
            decode_cbor_exact(&[0xf9, 0x3c, 0x00]).unwrap(),
            Value::Float(f) if (f - 1.0).abs() < 1e-6
        ));
        assert!(matches!(
            decode_cbor_exact(&[0xfa, 0x3f, 0x80, 0x00, 0x00]).unwrap(),
            Value::Float(f) if (f - 1.0).abs() < 1e-6
        ));
        assert!(matches!(
            decode_cbor_exact(&[0xfb, 0x3f, 0xf0, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00]).unwrap(),
            Value::Float(f) if (f - 1.0).abs() < 1e-12
        ));
    }

    #[test]
    fn enforces_max_cbor_nesting_depth_for_arrays_maps_and_tags() {
        // Depth == MAX_CBOR_DEPTH (32) nested arrays with empty innermost array succeeds
        let mut ok_arr = vec![0x81u8; MAX_CBOR_DEPTH - 1];
        ok_arr.push(0x80);
        assert!(decode_cbor_exact(&ok_arr).is_ok());

        // Depth > MAX_CBOR_DEPTH nested arrays rejected by precheck before recursion
        let mut too_deep_arr = vec![0x81u8; MAX_CBOR_DEPTH + 1];
        too_deep_arr.push(0x00);
        assert!(matches!(
            decode_cbor_exact(&too_deep_arr),
            Err(CborError::DepthExceeded)
        ));

        // Depth > MAX_CBOR_DEPTH nested maps rejected
        let mut too_deep_map = Vec::new();
        for _ in 0..=MAX_CBOR_DEPTH {
            too_deep_map.push(0xa1); // map(1)
            too_deep_map.push(0x01); // key = 1
        }
        too_deep_map.push(0x00);
        assert!(matches!(
            decode_cbor_exact(&too_deep_map),
            Err(CborError::DepthExceeded)
        ));

        // Depth > MAX_CBOR_DEPTH nested tags rejected
        let mut too_deep_tag = vec![0xc1u8; MAX_CBOR_DEPTH + 1];
        too_deep_tag.push(0x00);
        assert!(matches!(
            decode_cbor_exact(&too_deep_tag),
            Err(CborError::DepthExceeded)
        ));

        // Direct validate_cbor_value depth check
        assert!(matches!(
            validate_cbor_value(&Value::Null, MAX_CBOR_DEPTH + 1),
            Err(CborError::DepthExceeded)
        ));
    }

    #[test]
    fn enforces_rfc8949_deterministic_cbor_and_cross_runtime_vector() {
        // RFC 8949 Section 4.2.1: bytewise lexicographic order puts 1-byte text key "z" (0x61 0x7a)
        // BEFORE 2-byte text key "aa" (0x62 0x61 0x61), and uint 10 (0x0a) BEFORE uint 100 (0x18 0x64).
        let map_unsorted = Value::Map(vec![
            (Value::Text("aa".into()), Value::Integer(1.into())),
            (Value::Text("z".into()), Value::Integer(2.into())),
            (
                Value::Text("date".into()),
                Value::Tag(1004, Box::new(Value::Text("2026-10-01".into()))),
            ),
            (Value::Text("ok".into()), Value::Bool(true)),
        ]);
        let encoded = encode_deterministic_cbor(&map_unsorted).unwrap();
        let decoded = decode_deterministic_cbor(&encoded).unwrap();
        // Re-encoding decoded value is bit-identical
        assert_eq!(encode_deterministic_cbor(&decoded).unwrap(), encoded);

        // Expected canonical byte sequence (matches protocol/application-payload.ts test vector):
        // a4 61 'z' 02 62 'a''a' 01 62 'o''k' f5 64 'd''a''t''e' d9 03ec 6a "2026-10-01"
        let mut expected = vec![
            0xa4, 0x61, b'z', 0x02, 0x62, b'a', b'a', 0x01, 0x62, b'o', b'k', 0xf5, 0x64, b'd',
            b'a', b't', b'e', 0xd9, 0x03, 0xec, 0x6a,
        ];
        expected.extend_from_slice(b"2026-10-01");
        assert_eq!(encoded, expected);

        // Rejects non-canonical 1-byte integer encoding (0x18 0x01)
        assert!(matches!(
            decode_deterministic_cbor(&[0x18, 0x01]),
            Err(CborError::NonDeterministic(_))
        ));

        // Rejects unsorted map keys: {"aa": 1, "z": 2}
        let unsorted_wire = [0xa2, 0x62, b'a', b'a', 0x01, 0x61, b'z', 0x02];
        assert!(matches!(
            decode_deterministic_cbor(&unsorted_wire),
            Err(CborError::NonDeterministic(_))
        ));

        // Rejects floating-point values
        assert!(matches!(
            encode_deterministic_cbor(&Value::Float(1.5)),
            Err(CborError::NonDeterministic(_))
        ));
        assert!(matches!(
            decode_deterministic_cbor(&[0xf9, 0x3c, 0x00]),
            Err(CborError::NonDeterministic(_))
        ));
    }
}
