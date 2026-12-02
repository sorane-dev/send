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

pub fn decode_cbor_exact(bytes: &[u8]) -> Result<Value, CborError> {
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
