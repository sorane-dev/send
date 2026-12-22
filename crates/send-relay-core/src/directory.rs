// SPDX-License-Identifier: MIT OR Apache-2.0
//! Profile A (Directory / Alias normalization & blind privacy) and Profile D (OID4VP gates).

use base64ct::{Base64UrlUnpadded, Encoding};
use send_crypto::cose::{verify_es256_jwk, verify_ml_dsa_65_jwk, verify_ml_dsa_87_jwk};
use send_types::{DidJwk, PublicJwk};

fn fullwidth_to_ascii_digit(c: char) -> Option<char> {
    if c.is_ascii_digit() {
        Some(c)
    } else if ('\u{FF10}'..='\u{FF19}').contains(&c) {
        char::from_u32('0' as u32 + (c as u32 - '\u{FF10}' as u32))
    } else {
        None
    }
}

/// Validates a 13-digit Japanese Corporate Number (法人番号) Mod-9 check digit.
pub fn is_valid_jp_corporate_number(digits: &str) -> bool {
    let bytes = digits.as_bytes();
    if bytes.len() != 13 || !bytes.iter().all(|b| b.is_ascii_digit()) {
        return false;
    }
    let check_digit = (bytes[0] - b'0') as u32;
    let mut sum = 0u32;
    for (idx, &b) in bytes[1..].iter().enumerate() {
        let p = (b - b'0') as u32;
        // Position from right (1-indexed): idx 11 (i=12) is position 1 (odd -> weight 1), idx 10 (i=11) is position 2 (even -> weight 2).
        let pos_from_right = 12 - idx;
        let q = if pos_from_right % 2 == 1 { 1 } else { 2 };
        sum += p * q;
    }
    let expected = 9 - (sum % 9);
    check_digit == expected
}

/// Normalizes and validates a department ID suffix for `corp:jp:<13>#<dept>`.
pub fn validate_corporate_department_id(raw: &str) -> Option<String> {
    let trimmed: String = raw
        .trim()
        .chars()
        .map(|c| {
            match c {
                '！'..='～' => char::from_u32(c as u32 - 0xfee0).unwrap_or(c),
                _ => c,
            }
            .to_ascii_lowercase()
        })
        .collect();
    if trimmed.is_empty() || trimmed.len() > 63 {
        return None;
    }
    let bytes = trimmed.as_bytes();
    if !bytes[0].is_ascii_alphanumeric() {
        return None;
    }
    if !bytes
        .iter()
        .all(|b| b.is_ascii_alphanumeric() || *b == b'_' || *b == b'-')
    {
        return None;
    }
    Some(trimmed)
}

/// Parses `corp:jp:<13digits>` or `corp:jp:<13digits>#<dept>` and validates both parts.
pub fn parse_corporate_alias_key(alias_key: &str) -> Option<(String, Option<String>)> {
    let rest = alias_key.trim().strip_prefix("corp:jp:")?;
    let (corp, dept) = match rest.split_once('#') {
        Some((corp, dept)) => (corp, Some(validate_corporate_department_id(dept)?)),
        None => (rest, None),
    };
    let digits: String = corp
        .chars()
        .filter(|c| !c.is_whitespace() && !matches!(c, '-' | '－' | '−' | 'ー' | '―' | '‐'))
        .map(fullwidth_to_ascii_digit)
        .collect::<Option<_>>()?;
    is_valid_jp_corporate_number(&digits).then_some((digits, dept))
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum GbizAccountType {
    Prime,
    Member,
    Entry,
}

/// Extracts `gbizid_account_type` or `account_type` from OIDC ID token claims.
pub fn extract_gbiz_account_type(
    claims: &serde_json::Map<String, serde_json::Value>,
) -> Option<GbizAccountType> {
    let parse =
        |value: &serde_json::Value| match value.as_str()?.trim().to_ascii_lowercase().as_str() {
            "prime" | "プライム" => Some(GbizAccountType::Prime),
            "member" | "メンバー" => Some(GbizAccountType::Member),
            "entry" | "エントリー" => Some(GbizAccountType::Entry),
            _ => None,
        };
    match (
        claims.get("gbizid_account_type"),
        claims.get("account_type"),
    ) {
        (Some(a), Some(b)) if parse(a) == parse(b) => parse(a),
        (Some(a), None) | (None, Some(a)) => parse(a),
        _ => None,
    }
}

pub fn normalize_alias_key(raw: &str) -> Option<String> {
    let trimmed = raw.trim();
    if trimmed.is_empty() || trimmed.len() > 256 {
        return None;
    }
    if let Some((provider, pair)) = trimmed.split_once(":sub:")
        && matches!(provider, "oidc" | "digital-auth" | "google" | "gbizid")
    {
        let (issuer, subject) = pair.split_once(':')?;
        let valid = |part: &str| {
            !part.is_empty()
                && part
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_'))
        };
        return (valid(issuer) && valid(subject)).then(|| trimmed.to_owned());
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
    if let Some(rest) = trimmed.strip_prefix("gitlab:") {
        let body = rest.trim().to_ascii_lowercase();
        let (host, user) = body.split_once(':')?;
        if !host.is_empty()
            && host.len() <= 120
            && host.contains('.')
            && host
                .bytes()
                .all(|b| matches!(b, b'a'..=b'z' | b'0'..=b'9' | b'.' | b'-'))
            && !user.is_empty()
            && user.len() <= 64
            && user
                .bytes()
                .all(|b| matches!(b, b'a'..=b'z' | b'0'..=b'9' | b'.' | b'_' | b'-'))
        {
            return Some(format!("gitlab:{host}:{user}"));
        }
        return None;
    }
    if let Some(rest) = trimmed.strip_prefix("google:email:") {
        let email = rest.trim().to_ascii_lowercase();
        let parts: Vec<&str> = email.split('@').collect();
        if parts.len() == 2
            && !parts[0].is_empty()
            && parts[1].contains('.')
            && !email.chars().any(char::is_whitespace)
        {
            return Some(format!("google:email:{email}"));
        }
        return None;
    }
    if let Some(rest) = trimmed.strip_prefix("google:hd:") {
        let domain = rest.trim().to_ascii_lowercase();
        if !domain.is_empty()
            && domain.contains('.')
            && domain
                .bytes()
                .all(|b| matches!(b, b'a'..=b'z' | b'0'..=b'9' | b'.' | b'-'))
        {
            return Some(format!("google:hd:{domain}"));
        }
        return None;
    }
    if trimmed.starts_with("corp:jp:") {
        let (digits, dept) = parse_corporate_alias_key(trimmed)?;
        return Some(match dept {
            Some(id) => format!("corp:jp:{digits}#{id}"),
            None => format!("corp:jp:{digits}"),
        });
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
    if let Some(name) = trimmed.strip_prefix("note:") {
        return (!name.is_empty() && name.len() <= 200 && !name.chars().any(char::is_whitespace))
            .then(|| trimmed.to_owned());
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
        || alias_key.starts_with("gbizid:")
        || alias_key.starts_with("digital-auth:")
        || alias_key.starts_with("oidc:")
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
    verify_oid4vp_kb_jwt_strict(
        kb_jwt,
        expected_holder_did,
        &[expected_aud],
        expected_nonce,
        None,
        None,
    )
}

/// Strict OID4VP / SD-JWT Key-Binding JWT verifier checking `typ == "kb+jwt"`, `alg == "ES256"`,
/// `aud` membership, `nonce`, optional `sd_hash`, optional `iat` freshness, and ES256 signature.
pub fn verify_oid4vp_kb_jwt_strict(
    kb_jwt: &str,
    expected_holder_did: &DidJwk,
    expected_audiences: &[&str],
    expected_nonce: &str,
    expected_sd_hash: Option<&str>,
    now_sec: Option<u64>,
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
    let alg = header
        .get("alg")
        .and_then(|v| v.as_str())
        .ok_or("unsupported_kb_jwt_alg")?;
    if !matches!(alg, "ES256" | "ML-DSA-65" | "ML-DSA-87") {
        return Err("unsupported_kb_jwt_alg");
    }
    if header.get("typ").and_then(|v| v.as_str()) != Some("kb+jwt") {
        return Err("invalid_kb_jwt_typ");
    }
    let claims: serde_json::Value =
        serde_json::from_slice(&payload_bytes).map_err(|_| "malformed_kb_jwt")?;
    let aud = claims
        .get("aud")
        .and_then(|v| v.as_str())
        .ok_or("kb_jwt_aud_mismatch")?;
    if !expected_audiences.contains(&aud) {
        return Err("kb_jwt_aud_mismatch");
    }
    if claims.get("nonce").and_then(|v| v.as_str()) != Some(expected_nonce) {
        return Err("kb_jwt_nonce_mismatch");
    }
    if let Some(exp_sd_hash) = expected_sd_hash
        && claims.get("sd_hash").and_then(|v| v.as_str()) != Some(exp_sd_hash)
    {
        return Err("kb_jwt_sd_hash_mismatch");
    }
    if let Some(now) = now_sec {
        let iat = claims
            .get("iat")
            .and_then(|v| v.as_u64())
            .ok_or("kb_jwt_iat_invalid")?;
        if iat > now.saturating_add(60) || now > iat.saturating_add(300) {
            return Err("kb_jwt_iat_invalid");
        }
    }
    let pub_jwk: PublicJwk = expected_holder_did
        .decode_public_jwk()
        .map_err(|_| "invalid_holder_did")?;
    let signing_input = format!("{}.{}", parts[0], parts[1]);
    let verify_res = match alg {
        "ES256" => verify_es256_jwk(&pub_jwk, signing_input.as_bytes(), &sig_bytes),
        "ML-DSA-65" => verify_ml_dsa_65_jwk(&pub_jwk, signing_input.as_bytes(), &sig_bytes),
        "ML-DSA-87" => verify_ml_dsa_87_jwk(&pub_jwk, signing_input.as_bytes(), &sig_bytes),
        _ => return Err("unsupported_kb_jwt_alg"),
    };
    verify_res.map_err(|_| "invalid_kb_jwt_signature")?;
    Ok(())
}

#[cfg(test)]
mod tests {
    #[test]
    fn shared_gbiz_role_contract() {
        let vectors: Vec<(serde_json::Map<String, serde_json::Value>, Option<String>)> =
            serde_json::from_str(include_str!("../../../test/fixtures/gbiz-roles.json")).unwrap();
        for (claims, role) in vectors {
            assert_eq!(
                extract_gbiz_account_type(&claims).map(|role| format!("{role:?}").to_lowercase()),
                role
            );
        }
    }

    use super::*;
    use send_crypto::cose::Es256SigningKeyPair;

    #[test]
    fn shared_alias_normalization() {
        let cases: Vec<(String, Option<String>)> = serde_json::from_str(include_str!(
            "../../../test/fixtures/alias-normalization.json"
        ))
        .unwrap();
        for (input, expected) in cases {
            assert_eq!(normalize_alias_key(&input), expected, "{input}");
        }
    }

    #[test]
    fn alias_normalization_and_reserved_prefixes() {
        assert_eq!(
            normalize_alias_key("github:MasAnork "),
            Some("github:masanork".into())
        );
        assert_eq!(
            normalize_alias_key("gitlab:Example.JP:Alice "),
            Some("gitlab:example.jp:alice".into())
        );
        assert_eq!(
            normalize_alias_key("google:email:Alice@Example.COM "),
            Some("google:email:alice@example.com".into())
        );
        assert_eq!(
            normalize_alias_key("google:hd:Example.COM "),
            Some("google:hd:example.com".into())
        );
        // Valid Japanese corporate number (Digital Agency: 8000012010038)
        assert_eq!(
            normalize_alias_key("corp:jp:８００００-１２０１-００３８"),
            Some("corp:jp:8000012010038".into())
        );
        assert_eq!(
            normalize_alias_key("corp:jp:8000012010038#PQC-Office"),
            Some("corp:jp:8000012010038#pqc-office".into())
        );
        assert_eq!(
            parse_corporate_alias_key("corp:jp:8000012010038#pqc-office"),
            Some(("8000012010038".into(), Some("pqc-office".into())))
        );
        // Invalid check digit rejected
        assert!(normalize_alias_key("corp:jp:x8000012010038").is_none());
        assert_eq!(
            normalize_alias_key("corp:jp:8000012010038#ＰＱＣ").as_deref(),
            Some("corp:jp:8000012010038#pqc")
        );
        assert!(normalize_alias_key("corp:jp:1234567890123").is_none());
        assert!(is_reserved_alias_prefix("corp:jp:8000012010038"));
        assert!(!is_reserved_alias_prefix("local:alice"));
        let alias = "oidc:sub:aXNz:c3Vi";
        assert!(is_reserved_alias_prefix(alias));
        assert_eq!(normalize_alias_key(alias).as_deref(), Some(alias));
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

    #[test]
    fn oid4vp_kb_jwt_supports_ml_dsa_65_and_87() {
        use send_crypto::cose::{CoseSigner, SigningKeyPair};

        let holder65 = SigningKeyPair::generate_ml_dsa_65().unwrap();
        let hdr65 = Base64UrlUnpadded::encode_string(br#"{"alg":"ML-DSA-65","typ":"kb+jwt"}"#);
        let pay65 = Base64UrlUnpadded::encode_string(
            serde_json::json!({ "aud": "https://relay.example.jp", "nonce": "n-65" })
                .to_string()
                .as_bytes(),
        );
        let msg65 = format!("{hdr65}.{pay65}");
        let sig65 = holder65.sign(msg65.as_bytes()).unwrap();
        let jwt65 = format!("{msg65}.{}", Base64UrlUnpadded::encode_string(&sig65));
        assert!(
            verify_oid4vp_kb_jwt(&jwt65, holder65.did(), "https://relay.example.jp", "n-65")
                .is_ok()
        );

        let holder87 = SigningKeyPair::generate_ml_dsa_87().unwrap();
        let hdr87 = Base64UrlUnpadded::encode_string(br#"{"alg":"ML-DSA-87","typ":"kb+jwt"}"#);
        let pay87 = Base64UrlUnpadded::encode_string(
            serde_json::json!({ "aud": "https://relay.example.jp", "nonce": "n-87" })
                .to_string()
                .as_bytes(),
        );
        let msg87 = format!("{hdr87}.{pay87}");
        let sig87 = holder87.sign(msg87.as_bytes()).unwrap();
        let jwt87 = format!("{msg87}.{}", Base64UrlUnpadded::encode_string(&sig87));
        assert!(
            verify_oid4vp_kb_jwt(&jwt87, holder87.did(), "https://relay.example.jp", "n-87")
                .is_ok()
        );
        // Cross-holder mismatch must fail
        assert!(
            verify_oid4vp_kb_jwt(&jwt87, holder65.did(), "https://relay.example.jp", "n-87")
                .is_err()
        );
    }
}
