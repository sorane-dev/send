// SPDX-License-Identifier: MIT OR Apache-2.0
//! Profile A (Directory / Alias normalization & blind privacy) and Profile D (OID4VP gates).

use base64ct::{Base64UrlUnpadded, Encoding};
use send_crypto::cose::verify_es256_jwk;
use send_types::{DidJwk, PublicJwk};

pub fn normalize_alias_key(raw: &str) -> Option<String> {
    let trimmed = raw.trim();
    if trimmed.is_empty() || trimmed.len() > 256 {
        return None;
    }
    if let Some(rest) = trimmed.strip_prefix("github:") {
        let login = rest.trim().to_ascii_lowercase();
        if !login.is_empty()
            && login.len() <= 64
            && login
                .bytes()
                .all(|b| matches!(b, b'a'..=b'z' | b'0'..=b'9' | b'.' | b'_' | b'-'))
        {
            return Some(format!("github:{login}"));
        }
        return None;
    }
    if let Some(rest) = trimmed.strip_prefix("corp:jp:") {
        let digits: String = rest.chars().filter(|c| c.is_ascii_digit()).collect();
        if digits.len() == 13 {
            return Some(format!("corp:jp:{digits}"));
        }
        return None;
    }
    if let Some(rest) = trimmed.strip_prefix("person:blind:") {
        let hex = rest.trim().to_ascii_lowercase();
        if hex.len() == 64 && hex.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f')) {
            return Some(format!("person:blind:{hex}"));
        }
        return None;
    }
    if let Some(rest) = trimmed.strip_prefix("matrix:") {
        let mxid = rest.trim().to_ascii_lowercase();
        if let Some(without_at) = mxid.strip_prefix('@')
            && let Some((local, server)) = without_at.split_once(':')
            && !local.is_empty()
            && !server.is_empty()
            && server.contains('.')
            && !server.contains('/')
            && local
                .bytes()
                .all(|b| matches!(b, b'a'..=b'z' | b'0'..=b'9' | b'.' | b'_' | b'-' | b'='))
            && server
                .bytes()
                .all(|b| matches!(b, b'a'..=b'z' | b'0'..=b'9' | b'.' | b'-' | b':'))
        {
            return Some(format!("matrix:@{local}:{server}"));
        }
        return None;
    }
    if let Some(rest) = trimmed.strip_prefix("web:") {
        let domain = rest.trim().to_ascii_lowercase();
        if !domain.is_empty()
            && domain.contains('.')
            && !domain.contains('/')
            && !domain.contains(':')
            && domain
                .bytes()
                .all(|b| matches!(b, b'a'..=b'z' | b'0'..=b'9' | b'.' | b'-'))
        {
            return Some(format!("web:{domain}"));
        }
        return None;
    }
    if let Some(rest) = trimmed.strip_prefix("local:") {
        let name = rest.trim().to_ascii_lowercase();
        if !name.is_empty()
            && name.len() <= 128
            && name
                .bytes()
                .all(|b| matches!(b, b'a'..=b'z' | b'0'..=b'9' | b'.' | b'_' | b'-' | b':'))
        {
            return Some(format!("local:{name}"));
        }
        return None;
    }
    None
}

pub fn is_reserved_alias_prefix(alias_key: &str) -> bool {
    alias_key.starts_with("github:")
        || alias_key.starts_with("gitlab:")
        || alias_key.starts_with("google:")
        || alias_key.starts_with("corp:jp:")
        || alias_key.starts_with("person:blind:")
        || alias_key.starts_with("matrix:")
        || alias_key.starts_with("web:")
}

pub fn is_blind_alias(alias_key: &str) -> bool {
    alias_key.starts_with("person:blind:")
}

/// Verifies an OID4VP / SD-JWT Key-Binding JWT (`header.payload.sig`) against the holder's `did:jwk`,
/// expected `aud`, and one-time `nonce`.
pub fn verify_oid4vp_kb_jwt(
    kb_jwt: &str,
    expected_holder_did: &DidJwk,
    expected_aud: &str,
    expected_nonce: &str,
) -> Result<(), &'static str> {
    let parts: Vec<&str> = kb_jwt.split('.').collect();
    if parts.len() != 3 {
        return Err("malformed_kb_jwt");
    }
    let header_bytes = Base64UrlUnpadded::decode_vec(parts[0]).map_err(|_| "malformed_kb_jwt")?;
    let payload_bytes = Base64UrlUnpadded::decode_vec(parts[1]).map_err(|_| "malformed_kb_jwt")?;
    let sig_bytes = Base64UrlUnpadded::decode_vec(parts[2]).map_err(|_| "malformed_kb_jwt")?;

    let header: serde_json::Value =
        serde_json::from_slice(&header_bytes).map_err(|_| "malformed_kb_jwt")?;
    if header.get("alg").and_then(|v| v.as_str()) != Some("ES256") {
        return Err("unsupported_kb_jwt_alg");
    }
    let claims: serde_json::Value =
        serde_json::from_slice(&payload_bytes).map_err(|_| "malformed_kb_jwt")?;
    if claims.get("aud").and_then(|v| v.as_str()) != Some(expected_aud) {
        return Err("kb_jwt_aud_mismatch");
    }
    if claims.get("nonce").and_then(|v| v.as_str()) != Some(expected_nonce) {
        return Err("kb_jwt_nonce_mismatch");
    }
    let pub_jwk: PublicJwk = expected_holder_did
        .decode_public_jwk()
        .map_err(|_| "invalid_holder_did")?;
    let signing_input = format!("{}.{}", parts[0], parts[1]);
    verify_es256_jwk(&pub_jwk, signing_input.as_bytes(), &sig_bytes)
        .map_err(|_| "invalid_kb_jwt_signature")?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use send_crypto::cose::Es256SigningKeyPair;

    #[test]
    fn alias_normalization_and_reserved_prefixes() {
        assert_eq!(
            normalize_alias_key("github:MasAnork "),
            Some("github:masanork".into())
        );
        assert_eq!(
            normalize_alias_key("corp:jp:1234-56789-0123"),
            Some("corp:jp:1234567890123".into())
        );
        assert!(is_reserved_alias_prefix("corp:jp:1234567890123"));
        assert!(!is_reserved_alias_prefix("local:alice"));
        assert!(is_blind_alias(&format!("person:blind:{}", "a".repeat(64))));
        assert_eq!(
            normalize_alias_key("matrix:@Alice:Example.ORG "),
            Some("matrix:@alice:example.org".into())
        );
        assert!(normalize_alias_key("matrix:alice:example.org").is_none());
        assert!(is_reserved_alias_prefix("matrix:@alice:example.org"));
        assert_eq!(
            normalize_alias_key("web:Example.JP "),
            Some("web:example.jp".into())
        );
        assert!(normalize_alias_key("web:https://example.jp").is_none());
        assert!(is_reserved_alias_prefix("web:example.jp"));
    }

    #[test]
    fn oid4vp_kb_jwt_verifies_holder_aud_and_nonce() {
        let holder = Es256SigningKeyPair::generate().unwrap();
        let hdr = Base64UrlUnpadded::encode_string(br#"{"alg":"ES256","typ":"kb+jwt"}"#);
        let pay = Base64UrlUnpadded::encode_string(
            serde_json::json!({ "aud": "https://relay.example.jp", "nonce": "n-123" })
                .to_string()
                .as_bytes(),
        );
        let msg = format!("{hdr}.{pay}");
        let sig = holder.sign(msg.as_bytes()).unwrap();
        let jwt = format!("{msg}.{}", Base64UrlUnpadded::encode_string(&sig));

        assert!(
            verify_oid4vp_kb_jwt(&jwt, &holder.did, "https://relay.example.jp", "n-123").is_ok()
        );
        assert!(verify_oid4vp_kb_jwt(&jwt, &holder.did, "https://evil.example", "n-123").is_err());
        assert!(
            verify_oid4vp_kb_jwt(&jwt, &holder.did, "https://relay.example.jp", "wrong").is_err()
        );
    }
}
