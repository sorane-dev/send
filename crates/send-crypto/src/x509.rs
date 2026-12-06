// SPDX-License-Identifier: MIT OR Apache-2.0
//! Pure-Rust X.509v3 DER parser and PKIX `x5chain` validator for ISO/IEC 18013-5 (mdoc / mDL)
//! IACA -> Document Signer (DS) P-256 certificate chains, with zero extra crate dependencies.

use crate::cose::CoseError;
use base64ct::{Base64UrlUnpadded, Encoding};
use p256::ecdsa::signature::Verifier;
use p256::ecdsa::{Signature as EcdsaSignature, VerifyingKey};
use p256::elliptic_curve::sec1::FromSec1Point;
use p256::{PublicKey as P256PublicKey, Sec1Point};
use send_types::PublicJwk;

// Standard DER OIDs (value bytes without tag/length)
const OID_ECDSA_WITH_SHA256: &[u8] = &[0x2a, 0x86, 0x48, 0xce, 0x3d, 0x04, 0x03, 0x02]; // 1.2.840.10045.4.3.2
const OID_EC_PUBLIC_KEY: &[u8] = &[0x2a, 0x86, 0x48, 0xce, 0x3d, 0x02, 0x01]; // 1.2.840.10045.2.1
const OID_SECP256R1: &[u8] = &[0x2a, 0x86, 0x48, 0xce, 0x3d, 0x03, 0x01, 0x07]; // 1.2.840.10045.3.1.7
const OID_BASIC_CONSTRAINTS: &[u8] = &[0x55, 0x1d, 0x13]; // 2.5.29.19
const OID_KEY_USAGE: &[u8] = &[0x55, 0x1d, 0x0f]; // 2.5.29.15

#[derive(Debug, Clone)]
struct DerTlv<'a> {
    tag: u8,
    raw: &'a [u8],
    value: &'a [u8],
}

fn read_tlv<'a>(input: &'a [u8]) -> Result<(DerTlv<'a>, &'a [u8]), CoseError> {
    if input.len() < 2 {
        return Err(CoseError::Malformed("truncated DER TLV".into()));
    }
    let tag = input[0];
    let len_byte = input[1];
    let (len, header_len) = if len_byte & 0x80 == 0 {
        (len_byte as usize, 2usize)
    } else {
        let num_octets = (len_byte & 0x7f) as usize;
        if num_octets == 0 || num_octets > 4 || input.len() < 2 + num_octets {
            return Err(CoseError::Malformed("invalid DER length encoding".into()));
        }
        let mut l = 0usize;
        for &b in &input[2..2 + num_octets] {
            l = (l << 8) | (b as usize);
        }
        if l < 128 {
            return Err(CoseError::Malformed("non-canonical DER length".into()));
        }
        (l, 2 + num_octets)
    };
    let total = header_len
        .checked_add(len)
        .ok_or_else(|| CoseError::Malformed("DER length overflow".into()))?;
    if input.len() < total {
        return Err(CoseError::Malformed("DER value extends past input".into()));
    }
    Ok((
        DerTlv {
            tag,
            raw: &input[..total],
            value: &input[header_len..total],
        },
        &input[total..],
    ))
}

fn expect_tlv<'a>(input: &'a [u8], expected_tag: u8) -> Result<(DerTlv<'a>, &'a [u8]), CoseError> {
    let (tlv, rest) = read_tlv(input)?;
    if tlv.tag != expected_tag {
        return Err(CoseError::Malformed(format!(
            "unexpected DER tag 0x{:02x}, expected 0x{:02x}",
            tlv.tag, expected_tag
        )));
    }
    Ok((tlv, rest))
}

#[derive(Debug, Clone)]
pub struct ParsedX509Cert {
    pub raw_der: Vec<u8>,
    pub tbs_der: Vec<u8>,
    pub sig_alg_oid: Vec<u8>,
    pub signature_der: Vec<u8>,
    pub issuer_der: Vec<u8>,
    pub subject_der: Vec<u8>,
    pub not_before_unix: u64,
    pub not_after_unix: u64,
    pub spki_p256_uncompressed: Option<[u8; 65]>,
    pub is_ca: bool,
    pub path_len_constraint: Option<u32>,
    pub key_cert_sign: Option<bool>,
    pub digital_signature: Option<bool>,
}

fn parse_two_digits(b: &[u8]) -> Result<u32, CoseError> {
    if b.len() != 2 || !b[0].is_ascii_digit() || !b[1].is_ascii_digit() {
        return Err(CoseError::Malformed("invalid ASN.1 time digits".into()));
    }
    Ok(((b[0] - b'0') as u32) * 10 + (b[1] - b'0') as u32)
}

fn ymd_hms_to_unix(
    year: i64,
    month: u32,
    day: u32,
    hour: u32,
    min: u32,
    sec: u32,
) -> Result<u64, CoseError> {
    if !(1..=12).contains(&month) || !(1..=31).contains(&day) || hour > 23 || min > 59 || sec > 60 {
        return Err(CoseError::Malformed("invalid ASN.1 calendar time".into()));
    }
    // Howard Hinnant's civil-from-days inverse algorithm (UTC).
    let y = if month <= 2 { year - 1 } else { year };
    let era = if y >= 0 { y } else { y - 399 } / 400;
    let yoe = (y - era * 400) as u64;
    let m = month as u64;
    let d = day as u64;
    let doy = (153 * (if m > 2 { m - 3 } else { m + 9 }) + 2) / 5 + d - 1;
    let doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
    let days_since_epoch = era * 146_097 + (doe as i64) - 719_468;
    if days_since_epoch < 0 {
        return Ok(0);
    }
    let secs = (days_since_epoch as u64) * 86_400
        + (hour as u64) * 3_600
        + (min as u64) * 60
        + (sec as u64);
    Ok(secs)
}

fn parse_asn1_time(tlv: &DerTlv<'_>) -> Result<u64, CoseError> {
    let b = tlv.value;
    match tlv.tag {
        0x17 => {
            // UTCTime: YYMMDDHHMMSSZ
            if b.len() != 13 || b[12] != b'Z' {
                return Err(CoseError::Malformed("invalid UTCTime format".into()));
            }
            let yy = parse_two_digits(&b[0..2])? as i64;
            let year = if yy >= 50 { 1900 + yy } else { 2000 + yy };
            let month = parse_two_digits(&b[2..4])?;
            let day = parse_two_digits(&b[4..6])?;
            let hour = parse_two_digits(&b[6..8])?;
            let min = parse_two_digits(&b[8..10])?;
            let sec = parse_two_digits(&b[10..12])?;
            ymd_hms_to_unix(year, month, day, hour, min, sec)
        }
        0x18 => {
            // GeneralizedTime: YYYYMMDDHHMMSSZ
            if b.len() != 15 || b[14] != b'Z' {
                return Err(CoseError::Malformed(
                    "invalid GeneralizedTime format".into(),
                ));
            }
            let y1 = parse_two_digits(&b[0..2])? as i64;
            let y2 = parse_two_digits(&b[2..4])? as i64;
            let year = y1 * 100 + y2;
            let month = parse_two_digits(&b[4..6])?;
            let day = parse_two_digits(&b[6..8])?;
            let hour = parse_two_digits(&b[8..10])?;
            let min = parse_two_digits(&b[10..12])?;
            let sec = parse_two_digits(&b[12..14])?;
            ymd_hms_to_unix(year, month, day, hour, min, sec)
        }
        _ => Err(CoseError::Malformed(
            "expected UTCTime or GeneralizedTime".into(),
        )),
    }
}

fn parse_algorithm_identifier_oid(seq_value: &[u8]) -> Result<Vec<u8>, CoseError> {
    let (oid, _) = expect_tlv(seq_value, 0x06)?;
    Ok(oid.value.to_vec())
}

fn parse_spki_p256(spki_value: &[u8]) -> Result<Option<[u8; 65]>, CoseError> {
    let (alg_seq, rest) = expect_tlv(spki_value, 0x30)?;
    let (alg_oid, alg_rest) = expect_tlv(alg_seq.value, 0x06)?;
    if alg_oid.value != OID_EC_PUBLIC_KEY {
        return Ok(None);
    }
    let (curve_oid, _) = expect_tlv(alg_rest, 0x06)?;
    if curve_oid.value != OID_SECP256R1 {
        return Ok(None);
    }
    let (pub_bits, _) = expect_tlv(rest, 0x03)?;
    if pub_bits.value.len() != 66 || pub_bits.value[0] != 0x00 || pub_bits.value[1] != 0x04 {
        return Err(CoseError::Malformed(
            "expected uncompressed 65-byte P-256 public key in SPKI".into(),
        ));
    }
    let mut point = [0u8; 65];
    point.copy_from_slice(&pub_bits.value[1..66]);
    // Validate point is on secp256r1 curve
    let sec1 = Sec1Point::from_bytes(point).map_err(|_| CoseError::CryptoFailed)?;
    let _pk = P256PublicKey::from_sec1_point(&sec1)
        .into_option()
        .ok_or(CoseError::CryptoFailed)?;
    Ok(Some(point))
}

#[derive(Debug, Default)]
struct ParsedExtensions {
    is_ca: bool,
    path_len_constraint: Option<u32>,
    key_cert_sign: Option<bool>,
    digital_signature: Option<bool>,
}

fn parse_der_non_negative_u32(val: &[u8]) -> Result<u32, CoseError> {
    if val.is_empty() || (val[0] & 0x80) != 0 {
        return Err(CoseError::Malformed(
            "invalid negative or empty DER INTEGER".into(),
        ));
    }
    let digits = if val.len() > 1 && val[0] == 0x00 {
        if (val[1] & 0x80) == 0 {
            return Err(CoseError::Malformed(
                "non-canonical DER INTEGER leading zero".into(),
            ));
        }
        &val[1..]
    } else {
        val
    };
    if digits.len() > 4 {
        return Err(CoseError::Malformed("DER INTEGER exceeds u32 range".into()));
    }
    let mut out = 0u32;
    for &b in digits {
        out = (out << 8) | (b as u32);
    }
    Ok(out)
}

fn parse_extensions(ext_seq_value: &[u8]) -> Result<ParsedExtensions, CoseError> {
    let mut out = ParsedExtensions::default();
    let mut seen_oids: Vec<&[u8]> = Vec::new();
    let mut cursor = ext_seq_value;
    while !cursor.is_empty() {
        let (ext, next) = expect_tlv(cursor, 0x30)?;
        cursor = next;
        let (oid, mut ext_rest) = expect_tlv(ext.value, 0x06)?;
        if seen_oids.contains(&oid.value) {
            return Err(CoseError::Malformed("duplicate X.509 extension OID".into()));
        }
        seen_oids.push(oid.value);

        let mut critical = false;
        if !ext_rest.is_empty() && ext_rest[0] == 0x01 {
            // Optional critical BOOLEAN
            let (crit_bool, after_crit) = expect_tlv(ext_rest, 0x01)?;
            critical = crit_bool.value.first().copied().unwrap_or(0) != 0;
            ext_rest = after_crit;
        }
        let (octets, ext_trailing) = expect_tlv(ext_rest, 0x04)?;
        if !ext_trailing.is_empty() {
            return Err(CoseError::Malformed(
                "trailing bytes in X.509 Extension".into(),
            ));
        }
        if oid.value == OID_BASIC_CONSTRAINTS {
            let (bc_seq, bc_trailing) = expect_tlv(octets.value, 0x30)?;
            if !bc_trailing.is_empty() {
                return Err(CoseError::Malformed(
                    "trailing bytes in BasicConstraints".into(),
                ));
            }
            let mut bc_cur = bc_seq.value;
            if !bc_cur.is_empty() && bc_cur[0] == 0x01 {
                let (ca_bool, after_ca) = expect_tlv(bc_cur, 0x01)?;
                out.is_ca = ca_bool.value.first().copied().unwrap_or(0) != 0;
                bc_cur = after_ca;
            }
            if !bc_cur.is_empty() && bc_cur[0] == 0x02 {
                let (path_len_tlv, after_pl) = expect_tlv(bc_cur, 0x02)?;
                out.path_len_constraint = Some(parse_der_non_negative_u32(path_len_tlv.value)?);
                bc_cur = after_pl;
            }
            if !bc_cur.is_empty() {
                return Err(CoseError::Malformed(
                    "unexpected trailing fields in BasicConstraints".into(),
                ));
            }
        } else if oid.value == OID_KEY_USAGE {
            let (ku_bits, ku_trailing) = expect_tlv(octets.value, 0x03)?;
            if !ku_trailing.is_empty() || ku_bits.value.is_empty() || ku_bits.value[0] > 7 {
                return Err(CoseError::Malformed("invalid KeyUsage BIT STRING".into()));
            }
            // BitString: first byte is unused-bit count, then MSB-first bit array.
            // digitalSignature is bit 0 (0x80), keyCertSign is bit 5 (0x04) in first content byte.
            if ku_bits.value.len() >= 2 {
                out.digital_signature = Some((ku_bits.value[1] & 0x80) != 0);
                out.key_cert_sign = Some((ku_bits.value[1] & 0x04) != 0);
            }
        } else if critical {
            // RFC 5280 §4.2: reject certificates with unrecognized critical extensions.
            return Err(CoseError::Malformed(
                "unsupported critical X.509 extension".into(),
            ));
        }
    }
    Ok(out)
}

pub fn parse_x509_der(der: &[u8]) -> Result<ParsedX509Cert, CoseError> {
    let (cert_seq, trailing) = expect_tlv(der, 0x30)?;
    if !trailing.is_empty() {
        return Err(CoseError::Malformed(
            "trailing bytes after X.509 certificate".into(),
        ));
    }
    let (tbs, rest) = expect_tlv(cert_seq.value, 0x30)?;
    let (sig_alg_seq, rest) = expect_tlv(rest, 0x30)?;
    let (sig_bits, end) = expect_tlv(rest, 0x03)?;
    if !end.is_empty() || sig_bits.value.is_empty() || sig_bits.value[0] != 0x00 {
        return Err(CoseError::Malformed(
            "invalid X.509 signatureValue BIT STRING".into(),
        ));
    }
    let sig_alg_oid = parse_algorithm_identifier_oid(sig_alg_seq.value)?;
    let signature_der = sig_bits.value[1..].to_vec();

    let mut cur = tbs.value;
    // Optional [0] EXPLICIT Version
    if !cur.is_empty() && cur[0] == 0xa0 {
        let (_, next) = read_tlv(cur)?;
        cur = next;
    }
    // serialNumber (INTEGER)
    let (_, cur) = expect_tlv(cur, 0x02)?;
    // signature (AlgorithmIdentifier) — RFC 5280 §4.1.1.2 MUST match Certificate.signatureAlgorithm
    let (tbs_sig_alg_seq, cur) = expect_tlv(cur, 0x30)?;
    if tbs_sig_alg_seq.raw != sig_alg_seq.raw {
        return Err(CoseError::Malformed(
            "tbsCertificate.signature does not match Certificate.signatureAlgorithm".into(),
        ));
    }
    // issuer (Name)
    let (issuer, cur) = expect_tlv(cur, 0x30)?;
    // validity (SEQUENCE { notBefore, notAfter })
    let (validity, cur) = expect_tlv(cur, 0x30)?;
    let (nb_tlv, val_rest) = read_tlv(validity.value)?;
    let (na_tlv, _) = read_tlv(val_rest)?;
    let not_before_unix = parse_asn1_time(&nb_tlv)?;
    let not_after_unix = parse_asn1_time(&na_tlv)?;
    // subject (Name)
    let (subject, cur) = expect_tlv(cur, 0x30)?;
    // subjectPublicKeyInfo (SEQUENCE)
    let (spki, mut cur) = expect_tlv(cur, 0x30)?;
    let spki_p256_uncompressed = parse_spki_p256(spki.value)?;

    let mut exts = ParsedExtensions::default();
    while !cur.is_empty() {
        let (field, next) = read_tlv(cur)?;
        cur = next;
        if field.tag == 0xa3 {
            // [3] EXPLICIT Extensions ::= SEQUENCE OF Extension
            let (exts_seq, _) = expect_tlv(field.value, 0x30)?;
            exts = parse_extensions(exts_seq.value)?;
        }
    }

    Ok(ParsedX509Cert {
        raw_der: der.to_vec(),
        tbs_der: tbs.raw.to_vec(),
        sig_alg_oid,
        signature_der,
        issuer_der: issuer.raw.to_vec(),
        subject_der: subject.raw.to_vec(),
        not_before_unix,
        not_after_unix,
        spki_p256_uncompressed,
        is_ca: exts.is_ca,
        path_len_constraint: exts.path_len_constraint,
        key_cert_sign: exts.key_cert_sign,
        digital_signature: exts.digital_signature,
    })
}

fn verify_cert_signature(child: &ParsedX509Cert, parent: &ParsedX509Cert) -> Result<(), CoseError> {
    if child.sig_alg_oid != OID_ECDSA_WITH_SHA256 {
        return Err(CoseError::UnsupportedAlg(
            "only ecdsa-with-SHA256 certificates are supported in x5chain PKIX verification".into(),
        ));
    }
    let parent_pub = parent.spki_p256_uncompressed.ok_or_else(|| {
        CoseError::UnsupportedAlg("issuer certificate key is not P-256 EC".into())
    })?;
    let vk = VerifyingKey::from_sec1_bytes(&parent_pub).map_err(|_| CoseError::CryptoFailed)?;
    let sig =
        EcdsaSignature::from_der(&child.signature_der).map_err(|_| CoseError::InvalidSignature)?;
    vk.verify(&child.tbs_der, &sig)
        .map_err(|_| CoseError::InvalidSignature)
}

fn check_validity(cert: &ParsedX509Cert, now_unix_sec: Option<u64>) -> Result<(), CoseError> {
    if let Some(now) = now_unix_sec
        && (now < cert.not_before_unix || now > cert.not_after_unix)
    {
        return Err(CoseError::Expired);
    }
    Ok(())
}

fn p256_uncompressed_to_jwk(point: &[u8; 65]) -> PublicJwk {
    PublicJwk::Ec {
        crv: "P-256".into(),
        x: Base64UrlUnpadded::encode_string(&point[1..33]),
        y: Base64UrlUnpadded::encode_string(&point[33..65]),
        kid: None,
    }
}

/// Validates an ISO 18013-5 `x5chain` DER certificate chain (leaf DS certificate first)
/// against `trusted_iaca_roots_der` and returns the verified leaf P-256 `PublicJwk`.
///
/// Enforces:
/// - non-empty chain & trust store
/// - validity period (`notBefore <= now <= notAfter`) when `now_unix_sec` is provided
/// - issuer/subject chaining, `BasicConstraints cA=TRUE` & `keyCertSign` (if KeyUsage present) on issuers
/// - ECDSA-SHA256 signature verification up to a trusted IACA root anchor.
pub fn verify_x5chain_and_extract_leaf_p256_jwk(
    cert_chain_der: &[Vec<u8>],
    trusted_iaca_roots_der: &[Vec<u8>],
    now_unix_sec: Option<u64>,
) -> Result<PublicJwk, CoseError> {
    if cert_chain_der.is_empty() {
        return Err(CoseError::Malformed(
            "missing x5chain certificates in mdoc issuerAuth".into(),
        ));
    }
    if trusted_iaca_roots_der.is_empty() {
        return Err(CoseError::Malformed(
            "trusted IACA root store must not be empty".into(),
        ));
    }
    if cert_chain_der.len() > 8 {
        return Err(CoseError::Malformed(
            "x5chain depth exceeds maximum (8)".into(),
        ));
    }

    let chain: Vec<ParsedX509Cert> = cert_chain_der
        .iter()
        .map(|d| parse_x509_der(d))
        .collect::<Result<_, _>>()?;
    let roots: Vec<ParsedX509Cert> = trusted_iaca_roots_der
        .iter()
        .map(|d| parse_x509_der(d))
        .collect::<Result<_, _>>()?;

    // Verify leaf certificate validity, end-entity constraints, & P-256 key presence
    check_validity(&chain[0], now_unix_sec)?;
    if chain[0].is_ca || chain[0].digital_signature == Some(false) {
        return Err(CoseError::InvalidSignature);
    }
    let leaf_point = chain[0].spki_p256_uncompressed.ok_or_else(|| {
        CoseError::UnsupportedAlg("leaf certificate public key is not P-256 EC".into())
    })?;

    // Walk up the provided chain checking parent links until anchored in a trusted IACA root.
    let mut anchored = false;
    for idx in 0..chain.len() {
        let current = &chain[idx];
        check_validity(current, now_unix_sec)?;

        // If the current cert itself is in the trusted root store (exact DER match) and valid CA:
        if idx > 0 && roots.iter().any(|r| r.raw_der == current.raw_der) {
            if !current.is_ca || current.key_cert_sign == Some(false) {
                return Err(CoseError::InvalidSignature);
            }
            if let Some(max_len) = current.path_len_constraint
                && ((idx - 1) as u32) > max_len
            {
                return Err(CoseError::InvalidSignature);
            }
            anchored = true;
            break;
        }
        // Check if any trusted root directly signed `current`.
        // There are `idx` intermediate CAs below this root (chain[1..=idx]).
        for root in &roots {
            if !root.is_ca || root.key_cert_sign == Some(false) {
                continue;
            }
            if let Some(max_len) = root.path_len_constraint
                && (idx as u32) > max_len
            {
                continue;
            }
            if current.issuer_der == root.subject_der
                && check_validity(root, now_unix_sec).is_ok()
                && verify_cert_signature(current, root).is_ok()
            {
                anchored = true;
                break;
            }
        }
        if anchored {
            break;
        }

        // Otherwise verify against next intermediate in chain.
        // `parent` is at chain[idx + 1], so there are `idx` intermediate CAs below `parent` (chain[1..=idx]).
        let Some(parent) = chain.get(idx + 1) else {
            break;
        };
        if !parent.is_ca || parent.key_cert_sign == Some(false) {
            return Err(CoseError::InvalidSignature);
        }
        if let Some(max_len) = parent.path_len_constraint
            && (idx as u32) > max_len
        {
            return Err(CoseError::InvalidSignature);
        }
        if current.issuer_der != parent.subject_der {
            return Err(CoseError::InvalidSignature);
        }
        verify_cert_signature(current, parent)?;
    }

    if !anchored {
        return Err(CoseError::InvalidSignature);
    }

    Ok(p256_uncompressed_to_jwk(&leaf_point))
}

// ---------- Minimal DER encoder helpers (primarily for tests & fixtures) ----------

#[cfg(any(test, debug_assertions, feature = "test-certs"))]
fn der_wrap(tag: u8, content: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(content.len() + 6);
    out.push(tag);
    let len = content.len();
    if len < 128 {
        out.push(len as u8);
    } else if len < 256 {
        out.push(0x81);
        out.push(len as u8);
    } else if len < 65536 {
        out.push(0x82);
        out.push((len >> 8) as u8);
        out.push((len & 0xff) as u8);
    } else {
        out.push(0x83);
        out.push((len >> 16) as u8);
        out.push(((len >> 8) & 0xff) as u8);
        out.push((len & 0xff) as u8);
    }
    out.extend_from_slice(content);
    out
}

#[cfg(any(test, debug_assertions, feature = "test-certs"))]
fn der_name_cn(cn: &str) -> Vec<u8> {
    // OID 2.5.4.3 (commonName)
    let oid = der_wrap(0x06, &[0x55, 0x04, 0x03]);
    let val = der_wrap(0x0c, cn.as_bytes()); // UTF8String
    let atv = der_wrap(0x30, &[oid, val].concat());
    let rdn = der_wrap(0x31, &atv);
    der_wrap(0x30, &rdn)
}

/// Issues a minimal valid X.509v3 ECDSA-P256-SHA256 certificate (for IACA/DS testing only).
/// Excluded from production release builds unless the `test-certs` feature is explicitly enabled.
#[cfg(any(test, debug_assertions, feature = "test-certs"))]
#[doc(hidden)]
pub fn issue_test_p256_x509_cert(
    subject_cn: &str,
    issuer_cn: &str,
    subject_signing_key: &crate::cose::Es256SigningKeyPair,
    issuer_signing_key: &crate::cose::Es256SigningKeyPair,
    is_ca: bool,
    not_before_utc: &str, // "260101000000Z"
    not_after_utc: &str,  // "300101000000Z"
) -> Result<Vec<u8>, CoseError> {
    let version = der_wrap(0xa0, &der_wrap(0x02, &[0x02])); // v3
    let serial = der_wrap(0x02, &[0x01, 0x02, 0x03]);
    let sig_alg = der_wrap(0x30, &der_wrap(0x06, OID_ECDSA_WITH_SHA256));
    let issuer = der_name_cn(issuer_cn);
    let validity = der_wrap(
        0x30,
        &[
            der_wrap(0x17, not_before_utc.as_bytes()),
            der_wrap(0x17, not_after_utc.as_bytes()),
        ]
        .concat(),
    );
    let subject = der_name_cn(subject_cn);

    let PublicJwk::Ec { x, y, .. } = &subject_signing_key.public_jwk else {
        return Err(CoseError::CryptoFailed);
    };
    let xb = Base64UrlUnpadded::decode_vec(x).map_err(|_| CoseError::CryptoFailed)?;
    let yb = Base64UrlUnpadded::decode_vec(y).map_err(|_| CoseError::CryptoFailed)?;
    let mut bit_str = Vec::with_capacity(66);
    bit_str.push(0x00);
    bit_str.push(0x04);
    bit_str.extend_from_slice(&xb);
    bit_str.extend_from_slice(&yb);
    let spki_alg = der_wrap(
        0x30,
        &[
            der_wrap(0x06, OID_EC_PUBLIC_KEY),
            der_wrap(0x06, OID_SECP256R1),
        ]
        .concat(),
    );
    let spki = der_wrap(0x30, &[spki_alg, der_wrap(0x03, &bit_str)].concat());

    // Extensions: BasicConstraints (+ KeyUsage for CA)
    let bc_inner = if is_ca {
        der_wrap(0x30, &der_wrap(0x01, &[0xff]))
    } else {
        der_wrap(0x30, &[])
    };
    let bc_ext = der_wrap(
        0x30,
        &[
            der_wrap(0x06, OID_BASIC_CONSTRAINTS),
            der_wrap(0x01, &[0xff]), // critical = true
            der_wrap(0x04, &bc_inner),
        ]
        .concat(),
    );
    let mut exts_body = bc_ext;
    if is_ca {
        // keyCertSign (bit 5 -> 0x04), 2 unused bits
        let ku_bits = der_wrap(0x03, &[0x02, 0x04]);
        let ku_ext = der_wrap(
            0x30,
            &[
                der_wrap(0x06, OID_KEY_USAGE),
                der_wrap(0x01, &[0xff]),
                der_wrap(0x04, &ku_bits),
            ]
            .concat(),
        );
        exts_body.extend_from_slice(&ku_ext);
    }
    let exts = der_wrap(0xa3, &der_wrap(0x30, &exts_body));

    let tbs = der_wrap(
        0x30,
        &[
            version,
            serial,
            sig_alg.clone(),
            issuer,
            validity,
            subject,
            spki,
            exts,
        ]
        .concat(),
    );

    // Sign TBS using issuer P-256 key (convert raw 64B r||s to DER-encoded ECDSA signature)
    let raw_sig = issuer_signing_key.sign(&tbs)?;
    let sig = EcdsaSignature::from_slice(&raw_sig).map_err(|_| CoseError::CryptoFailed)?;
    let sig_der = sig.to_der();
    let mut sig_bits = Vec::with_capacity(sig_der.as_bytes().len() + 1);
    sig_bits.push(0x00);
    sig_bits.extend_from_slice(sig_der.as_bytes());
    let cert = der_wrap(0x30, &[tbs, sig_alg, der_wrap(0x03, &sig_bits)].concat());
    // Sanity check roundtrip parse
    let _ = parse_x509_der(&cert)?;
    Ok(cert)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::cose::Es256SigningKeyPair;

    #[test]
    fn verifies_valid_iaca_to_ds_x5chain_and_rejects_untrusted_or_expired() {
        let iaca = Es256SigningKeyPair::generate().unwrap();
        let ds = Es256SigningKeyPair::generate().unwrap();
        let rogue = Es256SigningKeyPair::generate().unwrap();

        let iaca_der = issue_test_p256_x509_cert(
            "JP-IACA-Root",
            "JP-IACA-Root",
            &iaca,
            &iaca,
            true,
            "260101000000Z",
            "300101000000Z",
        )
        .unwrap();
        let ds_der = issue_test_p256_x509_cert(
            "JP-DS-Leaf",
            "JP-IACA-Root",
            &ds,
            &iaca,
            false,
            "260101000000Z",
            "300101000000Z",
        )
        .unwrap();
        let rogue_iaca_der = issue_test_p256_x509_cert(
            "Rogue-IACA",
            "Rogue-IACA",
            &rogue,
            &rogue,
            true,
            "260101000000Z",
            "300101000000Z",
        )
        .unwrap();

        // Valid chain at 2026-06-01
        let now = 1_780_272_000u64;
        let leaf_jwk = verify_x5chain_and_extract_leaf_p256_jwk(
            std::slice::from_ref(&ds_der),
            std::slice::from_ref(&iaca_der),
            Some(now),
        )
        .unwrap();
        assert_eq!(leaf_jwk, ds.public_jwk);

        // Untrusted root rejected
        assert!(
            verify_x5chain_and_extract_leaf_p256_jwk(
                std::slice::from_ref(&ds_der),
                &[rogue_iaca_der],
                Some(now),
            )
            .is_err()
        );

        // Expired timestamp (2035) rejected
        assert!(matches!(
            verify_x5chain_and_extract_leaf_p256_jwk(
                std::slice::from_ref(&ds_der),
                std::slice::from_ref(&iaca_der),
                Some(2_051_222_400),
            ),
            Err(CoseError::Expired)
        ));

        // Non-CA certificate cannot act as issuer
        let non_ca_issuer = issue_test_p256_x509_cert(
            "Not-A-CA",
            "JP-IACA-Root",
            &rogue,
            &iaca,
            false,
            "260101000000Z",
            "300101000000Z",
        )
        .unwrap();
        let forged_leaf = issue_test_p256_x509_cert(
            "Forged-DS",
            "Not-A-CA",
            &ds,
            &rogue,
            false,
            "260101000000Z",
            "300101000000Z",
        )
        .unwrap();
        assert!(
            verify_x5chain_and_extract_leaf_p256_jwk(
                &[forged_leaf, non_ca_issuer],
                &[iaca_der],
                Some(now)
            )
            .is_err()
        );
    }

    #[allow(clippy::too_many_arguments)]
    fn build_custom_cert(
        version_opt: Option<&[u8]>,
        sig_alg_oid: &[u8],
        issuer_cn: &str,
        subject_cn: &str,
        validity_tlvs: &[u8],
        spki_der: Vec<u8>,
        exts_opt: Option<Vec<u8>>,
        signer: &Es256SigningKeyPair,
    ) -> Vec<u8> {
        let serial = der_wrap(0x02, &[0x01]);
        let sig_alg = der_wrap(0x30, &der_wrap(0x06, sig_alg_oid));
        let issuer = der_name_cn(issuer_cn);
        let validity = der_wrap(0x30, validity_tlvs);
        let subject = der_name_cn(subject_cn);
        let mut tbs_body = Vec::new();
        if let Some(v) = version_opt {
            tbs_body.extend_from_slice(v);
        }
        tbs_body.extend_from_slice(&serial);
        tbs_body.extend_from_slice(&sig_alg);
        tbs_body.extend_from_slice(&issuer);
        tbs_body.extend_from_slice(&validity);
        tbs_body.extend_from_slice(&subject);
        tbs_body.extend_from_slice(&spki_der);
        if let Some(exts) = exts_opt {
            tbs_body.extend_from_slice(&exts);
        }
        let tbs = der_wrap(0x30, &tbs_body);
        let raw_sig = signer.sign(&tbs).unwrap();
        let sig_der = EcdsaSignature::from_slice(&raw_sig).unwrap().to_der();
        let mut sig_bits = Vec::with_capacity(sig_der.as_bytes().len() + 1);
        sig_bits.push(0x00);
        sig_bits.extend_from_slice(sig_der.as_bytes());
        der_wrap(0x30, &[tbs, sig_alg, der_wrap(0x03, &sig_bits)].concat())
    }

    fn spki_for_key(kp: &Es256SigningKeyPair) -> Vec<u8> {
        let PublicJwk::Ec { x, y, .. } = &kp.public_jwk else {
            panic!("expected EC");
        };
        let xb = Base64UrlUnpadded::decode_vec(x).unwrap();
        let yb = Base64UrlUnpadded::decode_vec(y).unwrap();
        let mut bit_str = Vec::with_capacity(66);
        bit_str.push(0x00);
        bit_str.push(0x04);
        bit_str.extend_from_slice(&xb);
        bit_str.extend_from_slice(&yb);
        let spki_alg = der_wrap(
            0x30,
            &[
                der_wrap(0x06, OID_EC_PUBLIC_KEY),
                der_wrap(0x06, OID_SECP256R1),
            ]
            .concat(),
        );
        der_wrap(0x30, &[spki_alg, der_wrap(0x03, &bit_str)].concat())
    }

    #[test]
    fn der_tlv_parser_rejects_truncated_indefinite_overlong_and_non_canonical() {
        // Truncated DER TLV
        assert!(read_tlv(&[]).is_err());
        assert!(read_tlv(&[0x30]).is_err());

        // Indefinite-length DER (0x80)
        assert!(read_tlv(&[0x30, 0x80, 0x00, 0x00]).is_err());

        // Overlong length (> 4 length octets: 0x85)
        assert!(read_tlv(&[0x30, 0x85, 0x00, 0x00, 0x00, 0x00, 0x01, 0x00]).is_err());

        // Truncated multi-byte length octets
        assert!(read_tlv(&[0x30, 0x82, 0x01]).is_err());

        // Non-canonical multi-byte length (< 128 encoded in long form)
        assert!(read_tlv(&[0x30, 0x81, 0x05, 1, 2, 3, 4, 5]).is_err());

        // Length extends past input
        assert!(read_tlv(&[0x30, 0x05, 0x01, 0x02]).is_err());

        // Unexpected tag
        assert!(expect_tlv(&[0x02, 0x01, 0x01], 0x30).is_err());

        // der_wrap + read_tlv roundtrip for 1-byte, 2-byte, and 3-byte long lengths
        for size in [128usize, 300, 70_000] {
            let payload = vec![0xaa; size];
            let wrapped = der_wrap(0x04, &payload);
            let (tlv, rest) = expect_tlv(&wrapped, 0x04).unwrap();
            assert!(rest.is_empty());
            assert_eq!(tlv.value.len(), size);
        }
    }

    #[test]
    fn asn1_time_spki_and_x509_der_malformed_edge_cases() {
        // parse_two_digits & ymd_hms_to_unix validation
        assert!(parse_two_digits(b"1").is_err());
        assert!(parse_two_digits(b"1a").is_err());
        assert!(ymd_hms_to_unix(2026, 0, 1, 0, 0, 0).is_err());
        assert!(ymd_hms_to_unix(2026, 13, 1, 0, 0, 0).is_err());
        assert!(ymd_hms_to_unix(2026, 1, 0, 0, 0, 0).is_err());
        assert!(ymd_hms_to_unix(2026, 1, 32, 0, 0, 0).is_err());
        assert!(ymd_hms_to_unix(2026, 1, 1, 24, 0, 0).is_err());
        assert!(ymd_hms_to_unix(2026, 1, 1, 0, 60, 0).is_err());
        assert!(ymd_hms_to_unix(2026, 1, 1, 0, 0, 61).is_err());
        // Pre-epoch date clamps to 0
        assert_eq!(ymd_hms_to_unix(1969, 12, 31, 0, 0, 0).unwrap(), 0);
        // Month <= 2 and > 2
        assert!(ymd_hms_to_unix(2026, 2, 15, 12, 30, 0).unwrap() > 0);
        assert!(ymd_hms_to_unix(2026, 6, 15, 12, 30, 0).unwrap() > 0);

        // parse_asn1_time: UTCTime (yy >= 50 -> 19xx), GeneralizedTime, invalid formats & wrong tag
        let utc_1999 = DerTlv {
            tag: 0x17,
            raw: &[],
            value: b"990101000000Z",
        };
        assert!(parse_asn1_time(&utc_1999).unwrap() > 0);
        let utc_bad = DerTlv {
            tag: 0x17,
            raw: &[],
            value: b"260101000000X",
        };
        assert!(parse_asn1_time(&utc_bad).is_err());

        let gen_ok = DerTlv {
            tag: 0x18,
            raw: &[],
            value: b"20260601000000Z",
        };
        assert_eq!(parse_asn1_time(&gen_ok).unwrap(), 1_780_272_000);
        let gen_bad = DerTlv {
            tag: 0x18,
            raw: &[],
            value: b"202606010000Z",
        };
        assert!(parse_asn1_time(&gen_bad).is_err());
        let bad_tag = DerTlv {
            tag: 0x04,
            raw: &[],
            value: b"20260601000000Z",
        };
        assert!(parse_asn1_time(&bad_tag).is_err());

        // SPKI edge cases: non-EC OID -> None, non-P256 curve -> None, compressed key -> Malformed, off-curve -> CryptoFailed
        let rsa_spki = [
            der_wrap(
                0x30,
                &der_wrap(
                    0x06,
                    &[0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x01, 0x01],
                ),
            ),
            der_wrap(0x03, &[0x00, 0x01]),
        ]
        .concat();
        assert_eq!(parse_spki_p256(&rsa_spki).unwrap(), None);

        let p384_spki = [
            der_wrap(
                0x30,
                &[
                    der_wrap(0x06, OID_EC_PUBLIC_KEY),
                    der_wrap(0x06, &[0x2b, 0x81, 0x04, 0x00, 0x22]),
                ]
                .concat(),
            ),
            der_wrap(0x03, &[0x00, 0x04]),
        ]
        .concat();
        assert_eq!(parse_spki_p256(&p384_spki).unwrap(), None);

        let bad_len_spki = [
            der_wrap(
                0x30,
                &[
                    der_wrap(0x06, OID_EC_PUBLIC_KEY),
                    der_wrap(0x06, OID_SECP256R1),
                ]
                .concat(),
            ),
            der_wrap(0x03, &[0x00, 0x02, 0x01, 0x02]),
        ]
        .concat();
        assert!(parse_spki_p256(&bad_len_spki).is_err());

        let mut off_curve_bits = vec![0x00, 0x04];
        off_curve_bits.extend_from_slice(&[0u8; 64]);
        let off_curve_spki = [
            der_wrap(
                0x30,
                &[
                    der_wrap(0x06, OID_EC_PUBLIC_KEY),
                    der_wrap(0x06, OID_SECP256R1),
                ]
                .concat(),
            ),
            der_wrap(0x03, &off_curve_bits),
        ]
        .concat();
        assert!(matches!(
            parse_spki_p256(&off_curve_spki),
            Err(CoseError::CryptoFailed)
        ));

        // Certificate with trailing bytes & malformed signatureValue bitstring
        let kp = Es256SigningKeyPair::generate().unwrap();
        let valid_cert = issue_test_p256_x509_cert(
            "Leaf",
            "Leaf",
            &kp,
            &kp,
            false,
            "260101000000Z",
            "300101000000Z",
        )
        .unwrap();
        let mut with_trailing = valid_cert;
        with_trailing.push(0x00);
        assert!(parse_x509_der(&with_trailing).is_err());

        let bad_sig_cert = der_wrap(
            0x30,
            &[
                der_wrap(0x30, &[]),
                der_wrap(0x30, &der_wrap(0x06, OID_ECDSA_WITH_SHA256)),
                der_wrap(0x03, &[0x01, 0xaa]), // non-zero unused bits
            ]
            .concat(),
        );
        assert!(parse_x509_der(&bad_sig_cert).is_err());

        // v1 cert (no [0] Version, no extensions) with GeneralizedTime validity parses cleanly
        let validity_gen = [
            der_wrap(0x18, b"20260101000000Z"),
            der_wrap(0x18, b"20300101000000Z"),
        ]
        .concat();
        let v1_cert = build_custom_cert(
            None,
            OID_ECDSA_WITH_SHA256,
            "V1-Issuer",
            "V1-Subject",
            &validity_gen,
            spki_for_key(&kp),
            None,
            &kp,
        );
        let parsed_v1 = parse_x509_der(&v1_cert).unwrap();
        assert!(!parsed_v1.is_ca);
        assert_eq!(parsed_v1.key_cert_sign, None);
        assert!(parsed_v1.spki_p256_uncompressed.is_some());
    }

    #[test]
    fn x5chain_pkix_rejects_all_security_violations_and_accepts_3_level_chain() {
        let root_kp = Es256SigningKeyPair::generate().unwrap();
        let inter_kp = Es256SigningKeyPair::generate().unwrap();
        let leaf_kp = Es256SigningKeyPair::generate().unwrap();
        let other_kp = Es256SigningKeyPair::generate().unwrap();
        let now = 1_780_272_000u64; // 2026-06-01

        let root_der = issue_test_p256_x509_cert(
            "Root-IACA",
            "Root-IACA",
            &root_kp,
            &root_kp,
            true,
            "250101000000Z",
            "300101000000Z",
        )
        .unwrap();
        let inter_der = issue_test_p256_x509_cert(
            "Inter-CA",
            "Root-IACA",
            &inter_kp,
            &root_kp,
            true,
            "250101000000Z",
            "300101000000Z",
        )
        .unwrap();
        let leaf_der = issue_test_p256_x509_cert(
            "DS-Leaf",
            "Inter-CA",
            &leaf_kp,
            &inter_kp,
            false,
            "260101000000Z",
            "300101000000Z",
        )
        .unwrap();

        // Empty chain, empty trust store, and depth > 8 rejected
        assert!(
            verify_x5chain_and_extract_leaf_p256_jwk(
                &[],
                std::slice::from_ref(&root_der),
                Some(now)
            )
            .is_err()
        );
        assert!(
            verify_x5chain_and_extract_leaf_p256_jwk(
                std::slice::from_ref(&leaf_der),
                &[],
                Some(now)
            )
            .is_err()
        );
        let too_long = vec![leaf_der.clone(); 9];
        assert!(
            verify_x5chain_and_extract_leaf_p256_jwk(
                &too_long,
                std::slice::from_ref(&root_der),
                Some(now)
            )
            .is_err()
        );

        // 3-level chain anchored both with root in chain and root only in trust store
        let jwk1 = verify_x5chain_and_extract_leaf_p256_jwk(
            &[leaf_der.clone(), inter_der.clone(), root_der.clone()],
            std::slice::from_ref(&root_der),
            Some(now),
        )
        .unwrap();
        assert_eq!(jwk1, leaf_kp.public_jwk);

        let jwk2 = verify_x5chain_and_extract_leaf_p256_jwk(
            &[leaf_der.clone(), inter_der.clone()],
            std::slice::from_ref(&root_der),
            None, // None skips time checks
        )
        .unwrap();
        assert_eq!(jwk2, leaf_kp.public_jwk);

        // Not-yet-valid leaf (2025-06-01 before leaf's 2026-01-01 notBefore)
        assert!(matches!(
            verify_x5chain_and_extract_leaf_p256_jwk(
                &[leaf_der.clone(), inter_der.clone()],
                std::slice::from_ref(&root_der),
                Some(1_748_736_000),
            ),
            Err(CoseError::Expired)
        ));

        // Expired root rejected (valid leaf, expired root in trust store)
        let expired_root = issue_test_p256_x509_cert(
            "Expired-Root",
            "Expired-Root",
            &root_kp,
            &root_kp,
            true,
            "200101000000Z",
            "250101000000Z",
        )
        .unwrap();
        let leaf_from_exp_root = issue_test_p256_x509_cert(
            "Leaf-ExpRoot",
            "Expired-Root",
            &leaf_kp,
            &root_kp,
            false,
            "260101000000Z",
            "300101000000Z",
        )
        .unwrap();
        assert!(matches!(
            verify_x5chain_and_extract_leaf_p256_jwk(
                &[leaf_from_exp_root],
                &[expired_root],
                Some(now),
            ),
            Err(CoseError::InvalidSignature)
        ));

        // Intermediate CA with BasicConstraints cA=TRUE but KeyUsage missing keyCertSign (0x80 digitalSignature only)
        let validity_utc = [
            der_wrap(0x17, b"250101000000Z"),
            der_wrap(0x17, b"300101000000Z"),
        ]
        .concat();
        let bc_true = der_wrap(
            0x30,
            &[
                der_wrap(0x06, OID_BASIC_CONSTRAINTS),
                der_wrap(0x01, &[0xff]),
                der_wrap(0x04, &der_wrap(0x30, &der_wrap(0x01, &[0xff]))),
            ]
            .concat(),
        );
        let ku_no_cert_sign = der_wrap(
            0x30,
            &[
                der_wrap(0x06, OID_KEY_USAGE),
                // non-critical extension (tests non-critical extension branch too)
                der_wrap(0x04, &der_wrap(0x03, &[0x07, 0x80])),
            ]
            .concat(),
        );
        let unknown_ext = der_wrap(
            0x30,
            &[
                der_wrap(0x06, &[0x55, 0x1d, 0x0e]), // subjectKeyIdentifier
                der_wrap(0x04, &[0x04, 0x02, 0xaa, 0xbb]),
            ]
            .concat(),
        );
        let bad_ku_inter = build_custom_cert(
            Some(&der_wrap(0xa0, &der_wrap(0x02, &[0x02]))),
            OID_ECDSA_WITH_SHA256,
            "Root-IACA",
            "Bad-KU-Inter",
            &validity_utc,
            spki_for_key(&inter_kp),
            Some(der_wrap(
                0xa3,
                &der_wrap(0x30, &[bc_true, ku_no_cert_sign, unknown_ext].concat()),
            )),
            &root_kp,
        );
        let leaf_under_bad_ku = issue_test_p256_x509_cert(
            "Leaf-BadKU",
            "Bad-KU-Inter",
            &leaf_kp,
            &inter_kp,
            false,
            "260101000000Z",
            "300101000000Z",
        )
        .unwrap();
        assert!(matches!(
            verify_x5chain_and_extract_leaf_p256_jwk(
                &[leaf_under_bad_ku, bad_ku_inter.clone()],
                std::slice::from_ref(&root_der),
                Some(now),
            ),
            Err(CoseError::InvalidSignature)
        ));
        // Also root with keyCertSign=false is skipped
        assert!(matches!(
            verify_x5chain_and_extract_leaf_p256_jwk(
                std::slice::from_ref(&leaf_der),
                &[bad_ku_inter],
                Some(now),
            ),
            Err(CoseError::InvalidSignature)
        ));

        // Mismatched issuer/subject between leaf and intermediate
        let wrong_inter = issue_test_p256_x509_cert(
            "Other-CA",
            "Root-IACA",
            &inter_kp,
            &root_kp,
            true,
            "250101000000Z",
            "300101000000Z",
        )
        .unwrap();
        assert!(matches!(
            verify_x5chain_and_extract_leaf_p256_jwk(
                &[leaf_der.clone(), wrong_inter],
                std::slice::from_ref(&root_der),
                Some(now),
            ),
            Err(CoseError::InvalidSignature)
        ));

        // Mismatched signature (signed by other_kp instead of inter_kp)
        let bad_sig_leaf = issue_test_p256_x509_cert(
            "DS-Leaf",
            "Inter-CA",
            &leaf_kp,
            &other_kp,
            false,
            "260101000000Z",
            "300101000000Z",
        )
        .unwrap();
        assert!(matches!(
            verify_x5chain_and_extract_leaf_p256_jwk(
                &[bad_sig_leaf, inter_der],
                std::slice::from_ref(&root_der),
                Some(now),
            ),
            Err(CoseError::InvalidSignature)
        ));

        // Self-signed leaf without trust anchor rejected
        let self_signed_leaf = issue_test_p256_x509_cert(
            "Self-Leaf",
            "Self-Leaf",
            &leaf_kp,
            &leaf_kp,
            false,
            "260101000000Z",
            "300101000000Z",
        )
        .unwrap();
        assert!(matches!(
            verify_x5chain_and_extract_leaf_p256_jwk(
                std::slice::from_ref(&self_signed_leaf),
                std::slice::from_ref(&root_der),
                Some(now),
            ),
            Err(CoseError::InvalidSignature)
        ));
        // Self-signed non-CA leaf even if placed in trust store cannot act as root CA
        assert!(matches!(
            verify_x5chain_and_extract_leaf_p256_jwk(
                std::slice::from_ref(&self_signed_leaf),
                std::slice::from_ref(&self_signed_leaf),
                Some(now),
            ),
            Err(CoseError::InvalidSignature)
        ));

        // Leaf with non-P256 SPKI rejected with UnsupportedAlg
        let rsa_spki = der_wrap(
            0x30,
            &[
                der_wrap(
                    0x30,
                    &der_wrap(
                        0x06,
                        &[0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x01, 0x01],
                    ),
                ),
                der_wrap(0x03, &[0x00, 0x01]),
            ]
            .concat(),
        );
        let non_p256_leaf = build_custom_cert(
            None,
            OID_ECDSA_WITH_SHA256,
            "Root-IACA",
            "RSA-Leaf",
            &validity_utc,
            rsa_spki.clone(),
            None,
            &root_kp,
        );
        assert!(matches!(
            verify_x5chain_and_extract_leaf_p256_jwk(
                &[non_p256_leaf],
                std::slice::from_ref(&root_der),
                Some(now),
            ),
            Err(CoseError::UnsupportedAlg(_))
        ));

        // Unsupported signature algorithm OID & non-P256 parent key in verify_cert_signature
        let bad_sig_alg_leaf = build_custom_cert(
            None,
            &[0x2a, 0x86, 0x48, 0xce, 0x3d, 0x04, 0x03, 0x03], // ecdsa-with-SHA384
            "Root-IACA",
            "SHA384-Leaf",
            &validity_utc,
            spki_for_key(&leaf_kp),
            None,
            &root_kp,
        );
        let parsed_bad_alg = parse_x509_der(&bad_sig_alg_leaf).unwrap();
        let parsed_root = parse_x509_der(&root_der).unwrap();
        assert!(matches!(
            verify_cert_signature(&parsed_bad_alg, &parsed_root),
            Err(CoseError::UnsupportedAlg(_))
        ));

        let non_p256_parent = build_custom_cert(
            None,
            OID_ECDSA_WITH_SHA256,
            "RSA-CA",
            "RSA-CA",
            &validity_utc,
            rsa_spki,
            None,
            &root_kp,
        );
        let parsed_leaf = parse_x509_der(&leaf_der).unwrap();
        let parsed_rsa_parent = parse_x509_der(&non_p256_parent).unwrap();
        assert!(matches!(
            verify_cert_signature(&parsed_leaf, &parsed_rsa_parent),
            Err(CoseError::UnsupportedAlg(_))
        ));
    }

    #[test]
    fn pkix_hardening_enforces_pathlen_critical_exts_dup_oid_sigalg_and_leaf_usage() {
        let root_kp = Es256SigningKeyPair::generate().unwrap();
        let inter1_kp = Es256SigningKeyPair::generate().unwrap();
        let inter2_kp = Es256SigningKeyPair::generate().unwrap();
        let leaf_kp = Es256SigningKeyPair::generate().unwrap();
        let now = ymd_hms_to_unix(2027, 6, 1, 0, 0, 0).unwrap();
        let validity_utc = [
            der_wrap(0x17, b"260101000000Z"),
            der_wrap(0x17, b"300101000000Z"),
        ]
        .concat();
        let v3 = der_wrap(0xa0, &der_wrap(0x02, &[0x02]));

        let make_bc_ext = |is_ca: bool, path_len: Option<u8>| {
            let mut inner = Vec::new();
            if is_ca {
                inner.extend_from_slice(&der_wrap(0x01, &[0xff]));
            }
            if let Some(pl) = path_len {
                inner.extend_from_slice(&der_wrap(0x02, &[pl]));
            }
            der_wrap(
                0x30,
                &[
                    der_wrap(0x06, OID_BASIC_CONSTRAINTS),
                    der_wrap(0x01, &[0xff]),
                    der_wrap(0x04, &der_wrap(0x30, &inner)),
                ]
                .concat(),
            )
        };
        let make_ku_ext = |bits: u8| {
            let ku_bits = der_wrap(0x03, &[0x00, bits]);
            der_wrap(
                0x30,
                &[
                    der_wrap(0x06, OID_KEY_USAGE),
                    der_wrap(0x01, &[0xff]),
                    der_wrap(0x04, &ku_bits),
                ]
                .concat(),
            )
        };

        // 1. Root with pathLenConstraint = 0 allows Root -> Leaf, rejects Root -> Inter1 -> Leaf
        let root_pl0 = build_custom_cert(
            Some(&v3),
            OID_ECDSA_WITH_SHA256,
            "Root-PL0",
            "Root-PL0",
            &validity_utc,
            spki_for_key(&root_kp),
            Some(der_wrap(
                0xa3,
                &der_wrap(
                    0x30,
                    &[make_bc_ext(true, Some(0)), make_ku_ext(0x04)].concat(),
                ),
            )),
            &root_kp,
        );
        let direct_leaf = issue_test_p256_x509_cert(
            "Leaf-Direct",
            "Root-PL0",
            &leaf_kp,
            &root_kp,
            false,
            "260101000000Z",
            "300101000000Z",
        )
        .unwrap();
        assert!(
            verify_x5chain_and_extract_leaf_p256_jwk(
                std::slice::from_ref(&direct_leaf),
                std::slice::from_ref(&root_pl0),
                Some(now),
            )
            .is_ok()
        );

        let inter1_under_pl0 = issue_test_p256_x509_cert(
            "Inter1",
            "Root-PL0",
            &inter1_kp,
            &root_kp,
            true,
            "260101000000Z",
            "300101000000Z",
        )
        .unwrap();
        let leaf_under_inter1 = issue_test_p256_x509_cert(
            "Leaf-Inter1",
            "Inter1",
            &leaf_kp,
            &inter1_kp,
            false,
            "260101000000Z",
            "300101000000Z",
        )
        .unwrap();
        assert!(matches!(
            verify_x5chain_and_extract_leaf_p256_jwk(
                &[leaf_under_inter1.clone(), inter1_under_pl0.clone()],
                std::slice::from_ref(&root_pl0),
                Some(now),
            ),
            Err(CoseError::InvalidSignature)
        ));
        // Even if root_pl0 is included in the chain itself, pathLenConstraint=0 still rejects Inter1
        assert!(matches!(
            verify_x5chain_and_extract_leaf_p256_jwk(
                &[leaf_under_inter1, inter1_under_pl0, root_pl0],
                &[build_custom_cert(
                    Some(&v3),
                    OID_ECDSA_WITH_SHA256,
                    "Root-PL0",
                    "Root-PL0",
                    &validity_utc,
                    spki_for_key(&root_kp),
                    Some(der_wrap(
                        0xa3,
                        &der_wrap(
                            0x30,
                            &[make_bc_ext(true, Some(0)), make_ku_ext(0x04)].concat()
                        ),
                    )),
                    &root_kp,
                )],
                Some(now),
            ),
            Err(CoseError::InvalidSignature)
        ));

        // 2. Intermediate with pathLenConstraint = 0 rejects deeper intermediate Inter2
        let root_ok = issue_test_p256_x509_cert(
            "Root-OK",
            "Root-OK",
            &root_kp,
            &root_kp,
            true,
            "260101000000Z",
            "300101000000Z",
        )
        .unwrap();
        let inter1_pl0 = build_custom_cert(
            Some(&v3),
            OID_ECDSA_WITH_SHA256,
            "Root-OK",
            "Inter1-PL0",
            &validity_utc,
            spki_for_key(&inter1_kp),
            Some(der_wrap(
                0xa3,
                &der_wrap(
                    0x30,
                    &[make_bc_ext(true, Some(0)), make_ku_ext(0x04)].concat(),
                ),
            )),
            &root_kp,
        );
        let inter2 = issue_test_p256_x509_cert(
            "Inter2",
            "Inter1-PL0",
            &inter2_kp,
            &inter1_kp,
            true,
            "260101000000Z",
            "300101000000Z",
        )
        .unwrap();
        let leaf_under_inter2 = issue_test_p256_x509_cert(
            "Leaf-Inter2",
            "Inter2",
            &leaf_kp,
            &inter2_kp,
            false,
            "260101000000Z",
            "300101000000Z",
        )
        .unwrap();
        assert!(matches!(
            verify_x5chain_and_extract_leaf_p256_jwk(
                &[leaf_under_inter2, inter2, inter1_pl0],
                std::slice::from_ref(&root_ok),
                Some(now),
            ),
            Err(CoseError::InvalidSignature)
        ));

        // 3. Unrecognized critical extension is rejected; non-critical is accepted
        let unknown_oid = &[0x55, 0x1d, 0x1e]; // NameConstraints (unsupported)
        let crit_unknown_ext = der_wrap(
            0x30,
            &[
                der_wrap(0x06, unknown_oid),
                der_wrap(0x01, &[0xff]),
                der_wrap(0x04, &der_wrap(0x30, &[])),
            ]
            .concat(),
        );
        let cert_with_crit_unknown = build_custom_cert(
            Some(&v3),
            OID_ECDSA_WITH_SHA256,
            "Root-OK",
            "Leaf-Crit",
            &validity_utc,
            spki_for_key(&leaf_kp),
            Some(der_wrap(0xa3, &der_wrap(0x30, &crit_unknown_ext))),
            &root_kp,
        );
        assert!(matches!(
            parse_x509_der(&cert_with_crit_unknown),
            Err(CoseError::Malformed(_))
        ));

        let noncrit_unknown_ext = der_wrap(
            0x30,
            &[
                der_wrap(0x06, unknown_oid),
                der_wrap(0x04, &der_wrap(0x30, &[])),
            ]
            .concat(),
        );
        let cert_with_noncrit_unknown = build_custom_cert(
            Some(&v3),
            OID_ECDSA_WITH_SHA256,
            "Root-OK",
            "Leaf-NonCrit",
            &validity_utc,
            spki_for_key(&leaf_kp),
            Some(der_wrap(0xa3, &der_wrap(0x30, &noncrit_unknown_ext))),
            &root_kp,
        );
        assert!(parse_x509_der(&cert_with_noncrit_unknown).is_ok());

        // 4. Duplicate extension OID rejected
        let dup_bc_exts = der_wrap(
            0xa3,
            &der_wrap(
                0x30,
                &[make_bc_ext(false, None), make_bc_ext(true, None)].concat(),
            ),
        );
        let cert_dup_oid = build_custom_cert(
            Some(&v3),
            OID_ECDSA_WITH_SHA256,
            "Root-OK",
            "Leaf-Dup",
            &validity_utc,
            spki_for_key(&leaf_kp),
            Some(dup_bc_exts),
            &root_kp,
        );
        assert!(matches!(
            parse_x509_der(&cert_dup_oid),
            Err(CoseError::Malformed(_))
        ));

        // 5. Leaf with is_ca=true or missing digitalSignature KeyUsage rejected
        let ca_leaf = issue_test_p256_x509_cert(
            "CA-As-Leaf",
            "Root-OK",
            &leaf_kp,
            &root_kp,
            true,
            "260101000000Z",
            "300101000000Z",
        )
        .unwrap();
        assert!(matches!(
            verify_x5chain_and_extract_leaf_p256_jwk(
                &[ca_leaf],
                std::slice::from_ref(&root_ok),
                Some(now),
            ),
            Err(CoseError::InvalidSignature)
        ));

        let no_digsig_leaf = build_custom_cert(
            Some(&v3),
            OID_ECDSA_WITH_SHA256,
            "Root-OK",
            "Leaf-NoDigSig",
            &validity_utc,
            spki_for_key(&leaf_kp),
            Some(der_wrap(
                0xa3,
                &der_wrap(
                    0x30,
                    &[make_bc_ext(false, None), make_ku_ext(0x04)].concat(),
                ),
            )),
            &root_kp,
        );
        assert!(matches!(
            verify_x5chain_and_extract_leaf_p256_jwk(
                &[no_digsig_leaf],
                std::slice::from_ref(&root_ok),
                Some(now),
            ),
            Err(CoseError::InvalidSignature)
        ));

        // 6. tbsCertificate.signature != Certificate.signatureAlgorithm rejected
        let tbs = der_wrap(
            0x30,
            &[
                v3,
                der_wrap(0x02, &[0x01]),
                der_wrap(0x30, &der_wrap(0x06, OID_ECDSA_WITH_SHA256)),
                der_name_cn("Root-OK"),
                der_wrap(0x30, &validity_utc),
                der_name_cn("Leaf-AlgMismatch"),
                spki_for_key(&leaf_kp),
            ]
            .concat(),
        );
        let mismatched_outer_alg = der_wrap(
            0x30,
            &der_wrap(0x06, &[0x2a, 0x86, 0x48, 0xce, 0x3d, 0x04, 0x03, 0x03]),
        );
        let raw_sig = root_kp.sign(&tbs).unwrap();
        let sig_der = EcdsaSignature::from_slice(&raw_sig).unwrap().to_der();
        let mut sig_bits = vec![0x00];
        sig_bits.extend_from_slice(sig_der.as_bytes());
        let mismatched_cert = der_wrap(
            0x30,
            &[tbs, mismatched_outer_alg, der_wrap(0x03, &sig_bits)].concat(),
        );
        assert!(matches!(
            parse_x509_der(&mismatched_cert),
            Err(CoseError::Malformed(_))
        ));
    }
}
