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
}

pub fn encode_cbor(value: &Value) -> Result<Vec<u8>, CborError> {
    let mut buf = Vec::new();
    ciborium::into_writer(value, &mut buf).map_err(|e| CborError::Decode(e.to_string()))?;
    Ok(buf)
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

        // Map with duplicate key 1: { 1: 10, 1: 20 } -> a2 01 0a 01 14
        let dup_map = [0xa2, 0x01, 0x0a, 0x01, 0x14];
        assert!(matches!(
            decode_cbor_exact(&dup_map),
            Err(CborError::DuplicateMapKey)
        ));
    }
}
