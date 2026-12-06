// SPDX-License-Identifier: MIT OR Apache-2.0
//! ISO/IEC 18013-5 (mdoc / mDL) CBOR verification, OpenID4VP SessionTranscript,
//! and ECDH-ES JWE decryption for native Android/iOS & Relay verifiers.

use crate::cbor::{decode_cbor_exact, encode_cbor};
use crate::cose::{CoseError, Es256SigningKeyPair, verify_es256_jwk};
use aes_gcm::aead::{Aead, KeyInit, Payload};
use aes_gcm::{Aes128Gcm, Aes256Gcm, Nonce};
use base64ct::{Base64UrlUnpadded, Encoding};
use ciborium::Value;
use hkdf::Hkdf;
use p256::ecdh::EphemeralSecret;
use p256::elliptic_curve::Generate;
use p256::elliptic_curve::sec1::{FromSec1Point, ToSec1Point};
use p256::{PublicKey as P256PublicKey, Sec1Point, SecretKey as P256SecretKey};
use send_types::{DidJwk, PublicJwk};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::collections::BTreeMap;
use std::str::FromStr;

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct VerifiedMdocDocument {
    pub doc_type: String,
    pub claims: BTreeMap<String, BTreeMap<String, serde_json::Value>>,
    pub issuer_cert_chain_der: Vec<Vec<u8>>,
    pub device_key_jwk: Option<PublicJwk>,
    pub valid_from: Option<String>,
    pub valid_until: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct EphemeralP256JweKey {
    pub kid: String,
    pub public_jwk: PublicJwk,
    secret_bytes: [u8; 32],
}

impl EphemeralP256JweKey {
    pub fn generate(kid: impl Into<String>) -> Result<Self, CoseError> {
        let kid = kid.into();
        let sk = P256SecretKey::generate();
        let pk = sk.public_key();
        let point = pk.to_sec1_point(false);
        let x =
            Base64UrlUnpadded::encode_string(point.x().ok_or(CoseError::CryptoFailed)?.as_slice());
        let y =
            Base64UrlUnpadded::encode_string(point.y().ok_or(CoseError::CryptoFailed)?.as_slice());
        let public_jwk = PublicJwk::Ec {
            crv: "P-256".into(),
            x,
            y,
            kid: Some(kid.clone()),
        };
        Ok(Self {
            kid,
            public_jwk,
            secret_bytes: sk.to_bytes().into(),
        })
    }

    /// Decrypts an OpenID4VP JWE compact serialization (`ECDH-ES` + `A128GCM` or `A256GCM`).
    pub fn decrypt_jwe_compact(&self, jwe: &str) -> Result<Vec<u8>, CoseError> {
        let parts: Vec<&str> = jwe.split('.').collect();
        if parts.len() != 5 {
            return Err(CoseError::Malformed("expected 5-part compact JWE".into()));
        }
        let protected_b64 = parts[0];
        let encrypted_key = parts[1];
        let iv_b64 = parts[2];
        let ciphertext_b64 = parts[3];
        let tag_b64 = parts[4];
        if !encrypted_key.is_empty() {
            return Err(CoseError::Malformed(
                "ECDH-ES direct JWE must have empty encrypted key segment".into(),
            ));
        }

        let protected_bytes = Base64UrlUnpadded::decode_vec(protected_b64)
            .map_err(|_| CoseError::Malformed("invalid JWE protected header".into()))?;
        let header: serde_json::Value = serde_json::from_slice(&protected_bytes)
            .map_err(|e| CoseError::Malformed(e.to_string()))?;

        let alg = header
            .get("alg")
            .and_then(|v| v.as_str())
            .ok_or_else(|| CoseError::Malformed("missing JWE alg".into()))?;
        if alg != "ECDH-ES" {
            return Err(CoseError::UnsupportedAlg(format!(
                "unsupported JWE alg: {alg}"
            )));
        }
        let enc = header
            .get("enc")
            .and_then(|v| v.as_str())
            .ok_or_else(|| CoseError::Malformed("missing JWE enc".into()))?;
        let key_len = match enc {
            "A128GCM" => 16usize,
            "A256GCM" => 32usize,
            other => {
                return Err(CoseError::UnsupportedAlg(format!(
                    "unsupported JWE enc: {other}"
                )));
            }
        };

        let epk = header
            .get("epk")
            .ok_or_else(|| CoseError::Malformed("missing JWE epk".into()))?;
        if epk.get("kty").and_then(|v| v.as_str()) != Some("EC")
            || epk.get("crv").and_then(|v| v.as_str()) != Some("P-256")
        {
            return Err(CoseError::Malformed("JWE epk must be EC P-256".into()));
        }
        let epk_x = epk
            .get("x")
            .and_then(|v| v.as_str())
            .ok_or_else(|| CoseError::Malformed("missing epk.x".into()))?;
        let epk_y = epk
            .get("y")
            .and_then(|v| v.as_str())
            .ok_or_else(|| CoseError::Malformed("missing epk.y".into()))?;

        let xb = Base64UrlUnpadded::decode_vec(epk_x)
            .map_err(|_| CoseError::Malformed("invalid epk.x".into()))?;
        let yb = Base64UrlUnpadded::decode_vec(epk_y)
            .map_err(|_| CoseError::Malformed("invalid epk.y".into()))?;
        if xb.len() != 32 || yb.len() != 32 {
            return Err(CoseError::Malformed(
                "invalid P-256 epk coordinate length".into(),
            ));
        }
        let mut uncompressed = [0u8; 65];
        uncompressed[0] = 0x04;
        uncompressed[1..33].copy_from_slice(&xb);
        uncompressed[33..65].copy_from_slice(&yb);
        let peer_point =
            Sec1Point::from_bytes(uncompressed).map_err(|_| CoseError::CryptoFailed)?;
        let peer_pk = P256PublicKey::from_sec1_point(&peer_point)
            .into_option()
            .ok_or(CoseError::CryptoFailed)?;

        let sk =
            P256SecretKey::from_slice(&self.secret_bytes).map_err(|_| CoseError::CryptoFailed)?;
        let shared = p256::ecdh::diffie_hellman(sk.to_nonzero_scalar(), peer_pk.as_affine());

        // RFC 7518 Concat KDF (SHA-256)
        let apu = match header.get("apu") {
            Some(v) => {
                let s = v
                    .as_str()
                    .ok_or_else(|| CoseError::Malformed("invalid JWE apu".into()))?;
                Base64UrlUnpadded::decode_vec(s)
                    .map_err(|_| CoseError::Malformed("invalid JWE apu base64url".into()))?
            }
            None => Vec::new(),
        };
        let apv = match header.get("apv") {
            Some(v) => {
                let s = v
                    .as_str()
                    .ok_or_else(|| CoseError::Malformed("invalid JWE apv".into()))?;
                Base64UrlUnpadded::decode_vec(s)
                    .map_err(|_| CoseError::Malformed("invalid JWE apv base64url".into()))?
            }
            None => Vec::new(),
        };

        let cek = concat_kdf_sha256(
            shared.raw_secret_bytes().as_slice(),
            enc.as_bytes(),
            &apu,
            &apv,
            (key_len * 8) as u32,
        );

        let iv = Base64UrlUnpadded::decode_vec(iv_b64)
            .map_err(|_| CoseError::Malformed("invalid JWE iv".into()))?;
        let mut ct = Base64UrlUnpadded::decode_vec(ciphertext_b64)
            .map_err(|_| CoseError::Malformed("invalid JWE ciphertext".into()))?;
        let tag = Base64UrlUnpadded::decode_vec(tag_b64)
            .map_err(|_| CoseError::Malformed("invalid JWE tag".into()))?;
        let iv_arr: [u8; 12] = iv
            .try_into()
            .map_err(|_| CoseError::Malformed("invalid JWE IV length".into()))?;
        if tag.len() != 16 {
            return Err(CoseError::Malformed("invalid JWE tag length".into()));
        }
        ct.extend_from_slice(&tag);
        let nonce = Nonce::from(iv_arr);
        let payload = Payload {
            msg: &ct,
            aad: protected_b64.as_bytes(),
        };

        match key_len {
            16 => Aes128Gcm::new_from_slice(&cek)
                .map_err(|_| CoseError::CryptoFailed)?
                .decrypt(&nonce, payload)
                .map_err(|_| CoseError::CryptoFailed),
            32 => Aes256Gcm::new_from_slice(&cek)
                .map_err(|_| CoseError::CryptoFailed)?
                .decrypt(&nonce, payload)
                .map_err(|_| CoseError::CryptoFailed),
            _ => Err(CoseError::CryptoFailed),
        }
    }
}

fn concat_kdf_sha256(
    z: &[u8],
    alg_id: &[u8],
    apu: &[u8],
    apv: &[u8],
    key_datalen_bits: u32,
) -> Vec<u8> {
    let mut hasher = Sha256::new();
    hasher.update(1u32.to_be_bytes());
    hasher.update(z);
    // AlgorithmID
    hasher.update((alg_id.len() as u32).to_be_bytes());
    hasher.update(alg_id);
    // PartyUInfo
    hasher.update((apu.len() as u32).to_be_bytes());
    hasher.update(apu);
    // PartyVInfo
    hasher.update((apv.len() as u32).to_be_bytes());
    hasher.update(apv);
    // SuppPubInfo (keydatalen in bits)
    hasher.update(key_datalen_bits.to_be_bytes());
    let digest = hasher.finalize();
    digest[..(key_datalen_bits / 8) as usize].to_vec()
}

/// Encrypts a payload using `ECDH-ES` + `A256GCM` compact JWE (primarily for testing / holder responses).
pub fn encrypt_jwe_compact_ecdh_es(
    recipient_jwk: &PublicJwk,
    plaintext: &[u8],
) -> Result<String, CoseError> {
    let PublicJwk::Ec { crv, x, y, kid } = recipient_jwk else {
        return Err(CoseError::UnsupportedAlg("expected EC P-256 JWK".into()));
    };
    if crv != "P-256" {
        return Err(CoseError::UnsupportedAlg(format!(
            "unsupported curve {crv}"
        )));
    }
    let xb =
        Base64UrlUnpadded::decode_vec(x).map_err(|_| CoseError::Malformed("invalid x".into()))?;
    let yb =
        Base64UrlUnpadded::decode_vec(y).map_err(|_| CoseError::Malformed("invalid y".into()))?;
    if xb.len() != 32 || yb.len() != 32 {
        return Err(CoseError::Malformed("invalid P-256 key length".into()));
    }
    let mut uncompressed = [0u8; 65];
    uncompressed[0] = 0x04;
    uncompressed[1..33].copy_from_slice(&xb);
    uncompressed[33..65].copy_from_slice(&yb);
    let peer_point = Sec1Point::from_bytes(uncompressed).map_err(|_| CoseError::CryptoFailed)?;
    let peer_pk = P256PublicKey::from_sec1_point(&peer_point)
        .into_option()
        .ok_or(CoseError::CryptoFailed)?;

    let eph_sk = EphemeralSecret::generate();
    let eph_pk = eph_sk.public_key();
    let eph_point = eph_pk.to_sec1_point(false);
    let ex =
        Base64UrlUnpadded::encode_string(eph_point.x().ok_or(CoseError::CryptoFailed)?.as_slice());
    let ey =
        Base64UrlUnpadded::encode_string(eph_point.y().ok_or(CoseError::CryptoFailed)?.as_slice());

    let shared = eph_sk.diffie_hellman(&peer_pk);
    let cek = concat_kdf_sha256(
        shared.raw_secret_bytes().as_slice(),
        b"A256GCM",
        &[],
        &[],
        256,
    );

    let mut header = serde_json::json!({
        "alg": "ECDH-ES",
        "enc": "A256GCM",
        "epk": {
            "kty": "EC",
            "crv": "P-256",
            "x": ex,
            "y": ey
        }
    });
    if let Some(k) = kid {
        header
            .as_object_mut()
            .unwrap()
            .insert("kid".into(), serde_json::Value::String(k.clone()));
    }
    let protected_b64 = Base64UrlUnpadded::encode_string(
        serde_json::to_vec(&header)
            .map_err(|e| CoseError::Malformed(e.to_string()))?
            .as_slice(),
    );

    let mut iv = [0u8; 12];
    getrandom::fill(&mut iv).expect("OS randomness unavailable");
    let cipher = Aes256Gcm::new_from_slice(&cek).map_err(|_| CoseError::CryptoFailed)?;
    let ct_and_tag = cipher
        .encrypt(
            &Nonce::from(iv),
            Payload {
                msg: plaintext,
                aad: protected_b64.as_bytes(),
            },
        )
        .map_err(|_| CoseError::CryptoFailed)?;

    let split = ct_and_tag.len() - 16;
    let ct_b64 = Base64UrlUnpadded::encode_string(&ct_and_tag[..split]);
    let tag_b64 = Base64UrlUnpadded::encode_string(&ct_and_tag[split..]);
    let iv_b64 = Base64UrlUnpadded::encode_string(&iv);

    Ok(format!("{protected_b64}..{iv_b64}.{ct_b64}.{tag_b64}"))
}

/// Builds an ISO 18013-7 / OpenID4VP `SessionTranscript` CBOR byte vector:
/// `[null, null, ["OpenID4VPHandover", SHA256(CBOR([clientId, nonce, jwkThumbprint, origin]))]]`.
pub fn build_oid4vp_session_transcript(
    client_id: &str,
    nonce: &str,
    jwk_thumbprint: Option<&str>,
    origin: &str,
) -> Result<Vec<u8>, CoseError> {
    let handover_info = encode_cbor(&Value::Array(vec![
        Value::Text(client_id.into()),
        Value::Text(nonce.into()),
        match jwk_thumbprint {
            Some(tp) => Value::Text(tp.into()),
            None => Value::Null,
        },
        Value::Text(origin.into()),
    ]))?;
    let handover_hash: [u8; 32] = Sha256::digest(&handover_info).into();
    let transcript = Value::Array(vec![
        Value::Null,
        Value::Null,
        Value::Array(vec![
            Value::Text("OpenID4VPHandover".into()),
            Value::Bytes(handover_hash.to_vec()),
        ]),
    ]);
    Ok(encode_cbor(&transcript)?)
}

fn map_get<'a>(map: &'a [(Value, Value)], key: &str) -> Option<&'a Value> {
    map.iter().find_map(|(k, v)| match k {
        Value::Text(s) if s == key => Some(v),
        _ => None,
    })
}

fn map_get_int(map: &[(Value, Value)], key: i128) -> Option<&Value> {
    map.iter().find_map(|(k, v)| match k {
        Value::Integer(i) if i128::from(*i) == key => Some(v),
        _ => None,
    })
}

fn cose_key_to_p256_jwk(val: &Value) -> Result<PublicJwk, CoseError> {
    let Value::Map(m) = val else {
        return Err(CoseError::Malformed("COSE_Key must be a map".into()));
    };
    let kty = map_get_int(m, 1)
        .and_then(|v| match v {
            Value::Integer(i) => Some(i128::from(*i)),
            _ => None,
        })
        .ok_or_else(|| CoseError::Malformed("COSE_Key missing kty".into()))?;
    if kty != 2 {
        return Err(CoseError::UnsupportedAlg(
            "only EC2 COSE_Key supported".into(),
        ));
    }
    let crv = map_get_int(m, -1)
        .and_then(|v| match v {
            Value::Integer(i) => Some(i128::from(*i)),
            _ => None,
        })
        .ok_or_else(|| CoseError::Malformed("COSE_Key missing crv".into()))?;
    if crv != 1 {
        return Err(CoseError::UnsupportedAlg(
            "only P-256 COSE_Key supported".into(),
        ));
    }
    let Value::Bytes(x) =
        map_get_int(m, -2).ok_or_else(|| CoseError::Malformed("missing x".into()))?
    else {
        return Err(CoseError::Malformed("COSE_Key x must be bytes".into()));
    };
    let Value::Bytes(y) =
        map_get_int(m, -3).ok_or_else(|| CoseError::Malformed("missing y".into()))?
    else {
        return Err(CoseError::Malformed("COSE_Key y must be bytes".into()));
    };
    Ok(PublicJwk::Ec {
        crv: "P-256".into(),
        x: Base64UrlUnpadded::encode_string(x),
        y: Base64UrlUnpadded::encode_string(y),
        kid: None,
    })
}

fn cbor_to_json(val: &Value) -> serde_json::Value {
    match val {
        Value::Null => serde_json::Value::Null,
        Value::Bool(b) => serde_json::Value::Bool(*b),
        Value::Integer(i) => {
            let n = i128::from(*i);
            if let Ok(u) = u64::try_from(n) {
                serde_json::Value::Number(u.into())
            } else if let Ok(s) = i64::try_from(n) {
                serde_json::Value::Number(s.into())
            } else {
                serde_json::Value::String(n.to_string())
            }
        }
        Value::Float(f) => serde_json::Number::from_f64(*f)
            .map(serde_json::Value::Number)
            .unwrap_or(serde_json::Value::Null),
        Value::Bytes(b) => serde_json::Value::String(Base64UrlUnpadded::encode_string(b)),
        Value::Text(s) => serde_json::Value::String(s.clone()),
        Value::Array(arr) => serde_json::Value::Array(arr.iter().map(cbor_to_json).collect()),
        Value::Map(m) => {
            let mut obj = serde_json::Map::new();
            for (k, v) in m {
                let ks = match k {
                    Value::Text(s) => s.clone(),
                    other => format!("{other:?}"),
                };
                obj.insert(ks, cbor_to_json(v));
            }
            serde_json::Value::Object(obj)
        }
        Value::Tag(_, inner) => cbor_to_json(inner),
        _ => serde_json::Value::Null,
    }
}

fn verify_cose_sign1_raw(
    cose_val: &Value,
    detached_payload: Option<&[u8]>,
    key: &PublicJwk,
) -> Result<(Vec<u8>, Vec<Vec<u8>>), CoseError> {
    let arr = match cose_val {
        Value::Tag(18, inner) => match inner.as_ref() {
            Value::Array(a) => a,
            _ => {
                return Err(CoseError::Malformed(
                    "COSE_Sign1 inner must be array".into(),
                ));
            }
        },
        Value::Array(a) => a,
        _ => return Err(CoseError::Malformed("expected COSE_Sign1".into())),
    };
    if arr.len() != 4 {
        return Err(CoseError::Malformed(
            "COSE_Sign1 must have 4 elements".into(),
        ));
    }
    let Value::Bytes(protected_bytes) = &arr[0] else {
        return Err(CoseError::Malformed(
            "protected header must be bytes".into(),
        ));
    };
    let protected_val = decode_cbor_exact(protected_bytes)?;
    let Value::Map(protected_map) = &protected_val else {
        return Err(CoseError::Malformed(
            "COSE_Sign1 protected header must be a CBOR map".into(),
        ));
    };
    let alg_ok = map_get_int(protected_map, 1)
        .and_then(|v| match v {
            Value::Integer(n) => i128::from(*n).try_into().ok(),
            _ => None,
        })
        .is_some_and(|alg: i64| alg == -7);
    if !alg_ok {
        return Err(CoseError::Malformed(
            "only ES256 (alg -7) COSE_Sign1 is supported in mDOC".into(),
        ));
    }
    let Value::Map(unprotected_map) = &arr[1] else {
        return Err(CoseError::Malformed(
            "unprotected header must be map".into(),
        ));
    };
    let payload_bytes = match (&arr[2], detached_payload) {
        (Value::Bytes(b), None) => b.clone(),
        (Value::Null, Some(d)) => d.to_vec(),
        (Value::Bytes(_), Some(_)) => {
            return Err(CoseError::Malformed(
                "COSE_Sign1 must have null payload when detached payload is required".into(),
            ));
        }
        _ => return Err(CoseError::Malformed("missing COSE_Sign1 payload".into())),
    };
    let Value::Bytes(sig) = &arr[3] else {
        return Err(CoseError::Malformed(
            "COSE_Sign1 signature must be bytes".into(),
        ));
    };

    // Extract x5chain (header label 33) from unprotected or protected header if present
    let mut cert_chain = Vec::new();
    if let Some(x5) = map_get_int(unprotected_map, 33) {
        match x5 {
            Value::Bytes(b) => cert_chain.push(b.clone()),
            Value::Array(list) => {
                for item in list {
                    if let Value::Bytes(b) = item {
                        cert_chain.push(b.clone());
                    }
                }
            }
            _ => {}
        }
    }

    let sig_structure = encode_cbor(&Value::Array(vec![
        Value::Text("Signature1".into()),
        Value::Bytes(protected_bytes.clone()),
        Value::Bytes(vec![]),
        Value::Bytes(payload_bytes.clone()),
    ]))?;

    verify_es256_jwk(key, &sig_structure, sig)?;
    Ok((payload_bytes, cert_chain))
}

/// Verifies an ISO 18013-5 `DeviceResponse` CBOR buffer against the expected `SessionTranscript`
/// and trusted issuer P-256 public key (extracted from IACA/DS cert or pre-configured).
pub fn verify_device_response(
    device_response_cbor: &[u8],
    session_transcript_cbor: &[u8],
    issuer_public_jwk: &PublicJwk,
) -> Result<Vec<VerifiedMdocDocument>, CoseError> {
    let root = decode_cbor_exact(device_response_cbor)?;
    let Value::Map(root_map) = root else {
        return Err(CoseError::Malformed(
            "DeviceResponse must be a CBOR map".into(),
        ));
    };
    let Value::Array(docs) = map_get(&root_map, "documents")
        .ok_or_else(|| CoseError::Malformed("DeviceResponse missing documents".into()))?
    else {
        return Err(CoseError::Malformed("documents must be an array".into()));
    };
    if docs.is_empty() {
        return Err(CoseError::Malformed(
            "DeviceResponse documents array must be non-empty".into(),
        ));
    }

    let transcript_val = decode_cbor_exact(session_transcript_cbor)?;
    let mut verified_docs = Vec::with_capacity(docs.len());

    for doc_val in docs {
        let Value::Map(doc_map) = doc_val else {
            return Err(CoseError::Malformed("Document must be a map".into()));
        };
        let Value::Text(doc_type) = map_get(doc_map, "docType")
            .ok_or_else(|| CoseError::Malformed("Document missing docType".into()))?
        else {
            return Err(CoseError::Malformed("docType must be text".into()));
        };

        let Value::Map(issuer_signed) = map_get(doc_map, "issuerSigned")
            .ok_or_else(|| CoseError::Malformed("Document missing issuerSigned".into()))?
        else {
            return Err(CoseError::Malformed("issuerSigned must be map".into()));
        };

        let issuer_auth_val = map_get(issuer_signed, "issuerAuth")
            .ok_or_else(|| CoseError::Malformed("issuerSigned missing issuerAuth".into()))?;
        let (mso_wrapped_bytes, cert_chain) =
            verify_cose_sign1_raw(issuer_auth_val, None, issuer_public_jwk)?;

        // MSO payload may be Tag 24 wrapped bstr or direct CBOR map
        let mso_top = decode_cbor_exact(&mso_wrapped_bytes)?;
        let mso_val = match mso_top {
            Value::Tag(24, inner) => match *inner {
                Value::Bytes(b) => decode_cbor_exact(&b)?,
                other => other,
            },
            other => other,
        };
        let Value::Map(mso_map) = mso_val else {
            return Err(CoseError::Malformed("MSO must be a CBOR map".into()));
        };
        match map_get(&mso_map, "docType") {
            Some(Value::Text(mso_doc_type)) if mso_doc_type == doc_type => {}
            _ => {
                return Err(CoseError::Malformed(
                    "MSO docType missing or mismatch".into(),
                ));
            }
        }
        if let Some(Value::Text(alg)) = map_get(&mso_map, "digestAlgorithm")
            && alg != "SHA-256"
        {
            return Err(CoseError::Malformed(format!(
                "unsupported MSO digestAlgorithm: {alg}"
            )));
        }

        // Extract valueDigests
        let Value::Map(value_digests_ns) = map_get(&mso_map, "valueDigests")
            .ok_or_else(|| CoseError::Malformed("MSO missing valueDigests".into()))?
        else {
            return Err(CoseError::Malformed("valueDigests must be a map".into()));
        };

        // Verify each IssuerSignedItem digest against MSO.valueDigests
        let mut claims: BTreeMap<String, BTreeMap<String, serde_json::Value>> = BTreeMap::new();
        if let Some(Value::Map(ns_map)) = map_get(issuer_signed, "nameSpaces") {
            for (ns_key, items_val) in ns_map {
                let Value::Text(ns_name) = ns_key else {
                    return Err(CoseError::Malformed("namespace key must be text".into()));
                };
                let Value::Array(items) = items_val else {
                    return Err(CoseError::Malformed("namespace items must be array".into()));
                };
                let Value::Map(expected_digests) =
                    map_get(value_digests_ns, ns_name).ok_or_else(|| {
                        CoseError::Malformed(format!("missing MSO digests for {ns_name}"))
                    })?
                else {
                    return Err(CoseError::Malformed(
                        "MSO namespace digests must be map".into(),
                    ));
                };

                let mut ns_claims = BTreeMap::new();
                for tagged_item in items {
                    let Value::Tag(24, inner_bstr) = tagged_item else {
                        return Err(CoseError::Malformed(
                            "IssuerSignedItem must have Tag 24".into(),
                        ));
                    };
                    let Value::Bytes(item_bytes) = inner_bstr.as_ref() else {
                        return Err(CoseError::Malformed("Tag 24 inner must be bytes".into()));
                    };
                    let tagged_encoded = encode_cbor(tagged_item)?;
                    let actual_digest: [u8; 32] = Sha256::digest(&tagged_encoded).into();

                    let item_cbor = decode_cbor_exact(item_bytes)?;
                    let Value::Map(item_map) = item_cbor else {
                        return Err(CoseError::Malformed("IssuerSignedItem must be map".into()));
                    };
                    let Value::Integer(digest_id) = map_get(&item_map, "digestID")
                        .ok_or_else(|| CoseError::Malformed("item missing digestID".into()))?
                    else {
                        return Err(CoseError::Malformed("digestID must be int".into()));
                    };
                    let digest_id_int = i128::from(*digest_id);
                    let Value::Bytes(expected_digest) =
                        map_get_int(expected_digests, digest_id_int)
                            .ok_or(CoseError::InvalidSignature)?
                    else {
                        return Err(CoseError::Malformed("MSO digest must be bytes".into()));
                    };
                    if expected_digest.as_slice() != actual_digest {
                        return Err(CoseError::InvalidSignature);
                    }

                    let Value::Text(elem_id) = map_get(&item_map, "elementIdentifier")
                        .ok_or_else(|| CoseError::Malformed("missing elementIdentifier".into()))?
                    else {
                        return Err(CoseError::Malformed(
                            "elementIdentifier must be text".into(),
                        ));
                    };
                    let elem_val = map_get(&item_map, "elementValue")
                        .ok_or_else(|| CoseError::Malformed("missing elementValue".into()))?;
                    ns_claims.insert(elem_id.clone(), cbor_to_json(elem_val));
                }
                claims.insert(ns_name.clone(), ns_claims);
            }
        }

        // Extract deviceKeyInfo.deviceKey and verify DeviceSigned
        let device_key_jwk = map_get(&mso_map, "deviceKeyInfo")
            .and_then(|v| match v {
                Value::Map(m) => map_get(m, "deviceKey"),
                _ => None,
            })
            .map(cose_key_to_p256_jwk)
            .transpose()?;

        let Value::Map(device_signed) = map_get(doc_map, "deviceSigned")
            .ok_or_else(|| CoseError::Malformed("Document missing deviceSigned".into()))?
        else {
            return Err(CoseError::Malformed("deviceSigned must be map".into()));
        };
        let device_ns_val = map_get(device_signed, "nameSpaces")
            .ok_or_else(|| CoseError::Malformed("deviceSigned missing nameSpaces".into()))?;
        let Value::Map(device_auth) = map_get(device_signed, "deviceAuth")
            .ok_or_else(|| CoseError::Malformed("deviceSigned missing deviceAuth".into()))?
        else {
            return Err(CoseError::Malformed("deviceAuth must be map".into()));
        };
        let device_sig = map_get(device_auth, "deviceSignature")
            .ok_or_else(|| CoseError::Malformed("deviceSigned missing deviceSignature".into()))?;
        let dev_key = device_key_jwk
            .as_ref()
            .ok_or_else(|| CoseError::Malformed("MSO missing deviceKey".into()))?;

        let device_auth_cbor = encode_cbor(&Value::Tag(
            24,
            Box::new(Value::Bytes(encode_cbor(&Value::Array(vec![
                Value::Text("DeviceAuthentication".into()),
                transcript_val.clone(),
                Value::Text(doc_type.clone()),
                device_ns_val.clone(),
            ]))?)),
        ))?;
        verify_cose_sign1_raw(device_sig, Some(&device_auth_cbor), dev_key)?;

        let validity_map = map_get(&mso_map, "validityInfo").and_then(|v| match v {
            Value::Map(m) => Some(m),
            _ => None,
        });
        let valid_from = validity_map
            .and_then(|m| map_get(m, "validFrom"))
            .and_then(|v| match v {
                Value::Text(s) => Some(s.clone()),
                Value::Tag(_, inner) => match inner.as_ref() {
                    Value::Text(s) => Some(s.clone()),
                    _ => None,
                },
                _ => None,
            });
        let valid_until = validity_map
            .and_then(|m| map_get(m, "validUntil"))
            .and_then(|v| match v {
                Value::Text(s) => Some(s.clone()),
                Value::Tag(_, inner) => match inner.as_ref() {
                    Value::Text(s) => Some(s.clone()),
                    _ => None,
                },
                _ => None,
            });

        verified_docs.push(VerifiedMdocDocument {
            doc_type: doc_type.clone(),
            claims,
            issuer_cert_chain_der: cert_chain,
            device_key_jwk,
            valid_from,
            valid_until,
        });
    }

    let _ = Hkdf::<Sha256>::new; // keep sha2/hkdf module aligned if extended
    Ok(verified_docs)
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct StatutoryBasis {
    pub law_name: String,
    pub provision: String,
    pub purpose: String,
    pub authorized_verifier_id: String,
}

impl StatutoryBasis {
    pub fn validate(&self) -> Result<(), CoseError> {
        if self.law_name.trim().is_empty()
            || self.provision.trim().is_empty()
            || self.purpose.trim().is_empty()
            || self.authorized_verifier_id.trim().is_empty()
        {
            return Err(CoseError::Manifest(
                "statutory basis fields must be non-empty".into(),
            ));
        }
        Ok(())
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DcqlClaimSpec {
    pub namespace: String,
    pub claim_name: String,
}

/// Returns true if the claim identifier refers to Japanese Individual Number (My Number).
pub fn is_individual_number_claim(claim_name: &str) -> bool {
    let trimmed = claim_name.trim();
    if trimmed.contains("個人番号") || trimmed.contains("マイナンバー") {
        return true;
    }
    let mut snake = String::with_capacity(trimmed.len() + 4);
    let mut prev_lower_or_digit = false;
    for ch in trimmed.chars() {
        if ch.is_ascii_uppercase() && prev_lower_or_digit {
            snake.push('_');
        }
        if ch == '-' || ch == '.' {
            snake.push('_');
        } else {
            snake.push(ch.to_ascii_lowercase());
        }
        prev_lower_or_digit = ch.is_ascii_lowercase() || ch.is_ascii_digit();
    }
    let leaf = snake.rsplit(':').next().unwrap_or(&snake);
    let compact = leaf.replace('_', "");
    matches!(
        leaf,
        "individual_number" | "my_number" | "personal_number" | "kojin_bango"
    ) || matches!(
        compact.as_str(),
        "individualnumber" | "mynumber" | "personalnumber" | "kojinbango"
    ) || leaf.ends_with("_individual_number")
        || leaf.ends_with("_my_number")
        || leaf.ends_with("_personal_number")
        || leaf.ends_with("_kojin_bango")
}

/// Builds a DCQL query JSON requesting only the specified `claims` (data minimization).
/// Individual Number claims are denied by default unless a valid `StatutoryBasis` is supplied.
pub fn build_dcql_query(
    query_id: &str,
    doc_type: &str,
    claims: &[DcqlClaimSpec],
    statutory_basis: Option<&StatutoryBasis>,
) -> Result<String, CoseError> {
    if claims.is_empty() {
        return Err(CoseError::Manifest(
            "dcql_query must explicitly list at least one claim".into(),
        ));
    }
    let has_my_number = claims
        .iter()
        .any(|c| is_individual_number_claim(&c.claim_name));
    if has_my_number {
        let basis = statutory_basis.ok_or_else(|| {
            CoseError::Manifest("individual_number claim requires explicit statutory_basis".into())
        })?;
        basis.validate()?;
    }

    let dcql_claims: Vec<serde_json::Value> = claims
        .iter()
        .map(|c| {
            serde_json::json!({
                "path": [c.namespace, c.claim_name]
            })
        })
        .collect();

    let dcql = serde_json::json!({
        "credentials": [{
            "id": query_id,
            "format": "mso_mdoc",
            "meta": {
                "doctype_value": doc_type
            },
            "claims": dcql_claims
        }]
    });
    serde_json::to_string(&dcql).map_err(|e| CoseError::Malformed(e.to_string()))
}

/// Validates a DCQL query JSON policy on either Verifier or Holder side:
/// - Rejects empty/wildcard claims (must enumerate explicit paths)
/// - Rejects Individual Number claims unless `is_signed_request == true` and `statutory_basis` is valid.
pub fn validate_dcql_policy(
    dcql_json: &str,
    is_signed_request: bool,
    statutory_basis: Option<&StatutoryBasis>,
) -> Result<Vec<DcqlClaimSpec>, CoseError> {
    let val: serde_json::Value =
        serde_json::from_str(dcql_json).map_err(|e| CoseError::Malformed(e.to_string()))?;
    let creds = val
        .get("credentials")
        .and_then(|v| v.as_array())
        .ok_or_else(|| CoseError::Malformed("dcql_query missing credentials array".into()))?;
    if creds.is_empty() {
        return Err(CoseError::Malformed("dcql_query credentials empty".into()));
    }
    let mut out = Vec::new();
    for cred in creds {
        let claims = cred
            .get("claims")
            .and_then(|v| v.as_array())
            .ok_or_else(|| {
                CoseError::Manifest("dcql_query must explicitly specify claims".into())
            })?;
        if claims.is_empty() {
            return Err(CoseError::Manifest(
                "dcql_query claims array must not be empty".into(),
            ));
        }
        for c in claims {
            let path = c
                .get("path")
                .and_then(|v| v.as_array())
                .ok_or_else(|| CoseError::Malformed("dcql claim missing path".into()))?;
            if path.len() < 2 {
                return Err(CoseError::Malformed(
                    "mdoc dcql claim path must contain [namespace, claim_name]".into(),
                ));
            }
            let ns = path[0]
                .as_str()
                .ok_or_else(|| CoseError::Malformed("namespace must be string".into()))?;
            let name = path[1]
                .as_str()
                .ok_or_else(|| CoseError::Malformed("claim_name must be string".into()))?;
            let mut is_my_number = is_individual_number_claim(name);
            for seg in &path[1..] {
                let s = seg.as_str().ok_or_else(|| {
                    CoseError::Malformed("claim path segment must be string".into())
                })?;
                if is_individual_number_claim(s) {
                    is_my_number = true;
                }
            }
            if is_my_number {
                if !is_signed_request {
                    return Err(CoseError::Manifest(
                        "individual_number cannot be requested in an unsigned OID4VP request"
                            .into(),
                    ));
                }
                let basis = statutory_basis.ok_or_else(|| {
                    CoseError::Manifest(
                        "individual_number request rejected: missing statutory_basis".into(),
                    )
                })?;
                basis.validate()?;
            }
            out.push(DcqlClaimSpec {
                namespace: ns.to_string(),
                claim_name: name.to_string(),
            });
        }
    }
    Ok(out)
}

/// Computes RFC 7638 SHA-256 JWK thumbprint (base64url) for an EC P-256 public JWK.
pub fn jwk_thumbprint_sha256(jwk: &PublicJwk) -> Result<String, CoseError> {
    let PublicJwk::Ec { crv, x, y, .. } = jwk else {
        return Err(CoseError::UnsupportedAlg("expected EC P-256 JWK".into()));
    };
    let canonical = format!(r#"{{"crv":"{crv}","kty":"EC","x":"{x}","y":"{y}"}}"#);
    let digest: [u8; 32] = Sha256::digest(canonical.as_bytes()).into();
    Ok(Base64UrlUnpadded::encode_string(&digest))
}

/// Derives a cryptographically bound nonce tying the OID4VP session to `verifier_did`
/// and `expected_holder_did` to prevent cross-session/relay attacks.
pub fn derive_bound_nonce(
    verifier_did: &str,
    expected_holder_did: &str,
    session_id: &str,
    salt_hex: &str,
) -> String {
    let mut hasher = Sha256::new();
    hasher.update(b"sorane.oid4vp.nonce.v1:");
    hasher.update(verifier_did.as_bytes());
    hasher.update(b":");
    hasher.update(expected_holder_did.as_bytes());
    hasher.update(b":");
    hasher.update(session_id.as_bytes());
    hasher.update(b":");
    hasher.update(salt_hex.as_bytes());
    let digest: [u8; 32] = hasher.finalize().into();
    Base64UrlUnpadded::encode_string(&digest)
}

/// Signs an OpenID4VP Request Object JWT (JAR: `typ = oauth-authz-req+jwt`) using ES256.
#[allow(clippy::too_many_arguments)]
pub fn sign_oid4vp_request_jwt(
    signer: &Es256SigningKeyPair,
    client_id: &str,
    nonce: &str,
    dcql_query_json: &str,
    ephemeral_jwk: &PublicJwk,
    statutory_basis: Option<&StatutoryBasis>,
    iat: u64,
    exp: u64,
) -> Result<String, CoseError> {
    let dcql_val: serde_json::Value =
        serde_json::from_str(dcql_query_json).map_err(|e| CoseError::Malformed(e.to_string()))?;
    let jwk_val =
        serde_json::to_value(ephemeral_jwk).map_err(|e| CoseError::Malformed(e.to_string()))?;
    let header = serde_json::json!({
        "alg": "ES256",
        "typ": "oauth-authz-req+jwt",
        "jwk": signer.public_jwk,
    });
    let mut claims = serde_json::json!({
        "iss": client_id,
        "client_id": client_id,
        "nonce": nonce,
        "response_type": "vp_token",
        "response_mode": "dc_api.jwt",
        "dcql_query": dcql_val,
        "client_metadata": {
            "jwks": { "keys": [jwk_val] },
            "vp_formats_supported": {
                "mso_mdoc": {
                    "issuerauth_alg_values": [-7],
                    "deviceauth_alg_values": [-7]
                }
            }
        },
        "iat": iat,
        "exp": exp,
    });
    if let Some(basis) = statutory_basis {
        basis.validate()?;
        claims.as_object_mut().unwrap().insert(
            "statutory_basis".into(),
            serde_json::to_value(basis).map_err(|e| CoseError::Malformed(e.to_string()))?,
        );
    }
    let h_b64 = Base64UrlUnpadded::encode_string(
        serde_json::to_vec(&header)
            .map_err(|e| CoseError::Malformed(e.to_string()))?
            .as_slice(),
    );
    let p_b64 = Base64UrlUnpadded::encode_string(
        serde_json::to_vec(&claims)
            .map_err(|e| CoseError::Malformed(e.to_string()))?
            .as_slice(),
    );
    let signing_input = format!("{h_b64}.{p_b64}");
    let sig = signer.sign(signing_input.as_bytes())?;
    let s_b64 = Base64UrlUnpadded::encode_string(&sig);
    Ok(format!("{signing_input}.{s_b64}"))
}

#[derive(Debug, Clone, PartialEq)]
pub struct VerifiedOid4vpRequestJwt {
    pub iss: String,
    pub client_id: String,
    pub aud: Option<String>,
    pub nonce: String,
    pub iat: Option<u64>,
    pub exp: u64,
    pub dcql_query_json: String,
    pub statutory_basis: Option<StatutoryBasis>,
    pub signer_jwk: PublicJwk,
}

fn extract_did_jwk_from_client_id(client_id: &str) -> Option<&str> {
    if client_id.starts_with("did:jwk:") {
        Some(client_id)
    } else {
        client_id
            .strip_prefix("decentralized_identifier:")
            .filter(|s| s.starts_with("did:jwk:"))
    }
}

/// Verifies an OpenID4VP Request Object JWT (JAR: `alg == "ES256"`, `typ == "oauth-authz-req+jwt"`).
/// Validates the header, claims (`iss`, `client_id`, `aud`, `nonce`, `iat`, `exp`, `dcql_query`,
/// optional `statutory_basis`), and ES256 signature against `expected_signer_jwk` or the client
/// `did:jwk:...` / header `jwk`.
pub fn verify_oid4vp_request_jwt(
    jwt: &str,
    expected_signer_jwk: Option<&PublicJwk>,
    expected_client_id: Option<&str>,
    expected_aud: Option<&str>,
    expected_nonce: Option<&str>,
    now_sec: Option<u64>,
) -> Result<VerifiedOid4vpRequestJwt, CoseError> {
    let parts: Vec<&str> = jwt.trim().split('.').collect();
    if parts.len() != 3 || parts.iter().any(|p| p.is_empty()) {
        return Err(CoseError::Malformed(
            "OID4VP JAR must be a 3-part compact JWS".into(),
        ));
    }
    let header_bytes = Base64UrlUnpadded::decode_vec(parts[0])
        .map_err(|_| CoseError::Malformed("invalid OID4VP JAR header base64url".into()))?;
    let payload_bytes = Base64UrlUnpadded::decode_vec(parts[1])
        .map_err(|_| CoseError::Malformed("invalid OID4VP JAR payload base64url".into()))?;
    let sig_bytes = Base64UrlUnpadded::decode_vec(parts[2])
        .map_err(|_| CoseError::Malformed("invalid OID4VP JAR signature base64url".into()))?;

    let header: serde_json::Value = serde_json::from_slice(&header_bytes)
        .map_err(|e| CoseError::Malformed(format!("invalid OID4VP JAR header JSON: {e}")))?;
    let claims: serde_json::Value = serde_json::from_slice(&payload_bytes)
        .map_err(|e| CoseError::Malformed(format!("invalid OID4VP JAR payload JSON: {e}")))?;

    if header.get("alg").and_then(|v| v.as_str()) != Some("ES256") {
        return Err(CoseError::UnsupportedAlg(
            "OID4VP JAR alg must be ES256".into(),
        ));
    }
    if header.get("typ").and_then(|v| v.as_str()) != Some("oauth-authz-req+jwt") {
        return Err(CoseError::Malformed(
            "OID4VP JAR typ must be oauth-authz-req+jwt".into(),
        ));
    }

    let iss = claims
        .get("iss")
        .and_then(|v| v.as_str())
        .filter(|s| !s.trim().is_empty())
        .ok_or_else(|| CoseError::Malformed("OID4VP JAR missing iss".into()))?
        .to_string();
    let client_id = claims
        .get("client_id")
        .and_then(|v| v.as_str())
        .filter(|s| !s.trim().is_empty())
        .ok_or_else(|| CoseError::Malformed("OID4VP JAR missing client_id".into()))?
        .to_string();
    if iss != client_id {
        return Err(CoseError::Malformed(
            "OID4VP JAR iss and client_id mismatch".into(),
        ));
    }
    if let Some(exp_cid) = expected_client_id
        && client_id != exp_cid
    {
        return Err(CoseError::Malformed("OID4VP JAR client_id mismatch".into()));
    }

    let aud_val = claims.get("aud");
    let aud_single = match aud_val {
        None => None,
        Some(serde_json::Value::String(s)) if !s.trim().is_empty() => Some(s.clone()),
        Some(serde_json::Value::Array(arr)) if !arr.is_empty() => {
            let mut first = None;
            for item in arr {
                let s = item
                    .as_str()
                    .filter(|s| !s.trim().is_empty())
                    .ok_or_else(|| {
                        CoseError::Malformed(
                            "OID4VP JAR aud entries must be non-empty strings".into(),
                        )
                    })?;
                if first.is_none() {
                    first = Some(s.to_string());
                }
            }
            first
        }
        _ => return Err(CoseError::Malformed("OID4VP JAR invalid aud claim".into())),
    };
    if let Some(exp_aud) = expected_aud {
        let matched = match aud_val {
            Some(serde_json::Value::String(s)) => s == exp_aud,
            Some(serde_json::Value::Array(arr)) => arr.iter().any(|v| v.as_str() == Some(exp_aud)),
            _ => false,
        };
        if !matched {
            return Err(CoseError::Malformed("OID4VP JAR aud mismatch".into()));
        }
    }

    let nonce = claims
        .get("nonce")
        .and_then(|v| v.as_str())
        .filter(|s| !s.trim().is_empty())
        .ok_or_else(|| CoseError::Malformed("OID4VP JAR missing nonce".into()))?
        .to_string();
    if let Some(exp_nonce) = expected_nonce
        && nonce != exp_nonce
    {
        return Err(CoseError::Malformed("OID4VP JAR nonce mismatch".into()));
    }

    let exp = claims
        .get("exp")
        .and_then(|v| v.as_u64())
        .ok_or_else(|| CoseError::Malformed("OID4VP JAR missing exp".into()))?;
    let iat = match claims.get("iat") {
        None => None,
        Some(v) => Some(
            v.as_u64()
                .ok_or_else(|| CoseError::Malformed("OID4VP JAR invalid iat".into()))?,
        ),
    };
    if let Some(iat_val) = iat
        && exp <= iat_val
    {
        return Err(CoseError::Malformed(
            "OID4VP JAR exp must be greater than iat".into(),
        ));
    }
    if let Some(now) = now_sec {
        if now > exp {
            return Err(CoseError::Expired);
        }
        if let Some(iat_val) = iat
            && iat_val > now.saturating_add(300)
        {
            return Err(CoseError::Malformed(
                "OID4VP JAR iat is too far in the future".into(),
            ));
        }
    }

    let dcql_val = claims
        .get("dcql_query")
        .filter(|v| v.is_object())
        .ok_or_else(|| CoseError::Malformed("OID4VP JAR missing dcql_query object".into()))?;
    let dcql_query_json =
        serde_json::to_string(dcql_val).map_err(|e| CoseError::Malformed(e.to_string()))?;

    let statutory_basis = match claims.get("statutory_basis") {
        None | Some(serde_json::Value::Null) => None,
        Some(v) => {
            let basis: StatutoryBasis = serde_json::from_value(v.clone())
                .map_err(|e| CoseError::Malformed(format!("invalid JAR statutory_basis: {e}")))?;
            basis.validate()?;
            Some(basis)
        }
    };

    let header_jwk: Option<PublicJwk> = match header.get("jwk") {
        None => None,
        Some(v) => Some(
            serde_json::from_value(v.clone())
                .map_err(|e| CoseError::Malformed(format!("invalid OID4VP JAR header jwk: {e}")))?,
        ),
    };

    let verifying_jwk = if let Some(did_str) = extract_did_jwk_from_client_id(&client_id) {
        let did_key = DidJwk::from_str(did_str)?.decode_public_jwk()?;
        let did_canon = did_key.canonical_json_bytes()?;
        if let Some(exp_jwk) = expected_signer_jwk
            && exp_jwk.canonical_json_bytes()? != did_canon
        {
            return Err(CoseError::InvalidSignature);
        }
        if let Some(hj) = &header_jwk
            && hj.canonical_json_bytes()? != did_canon
        {
            return Err(CoseError::InvalidSignature);
        }
        did_key
    } else if let Some(exp_jwk) = expected_signer_jwk {
        if let Some(hj) = &header_jwk
            && hj.canonical_json_bytes()? != exp_jwk.canonical_json_bytes()?
        {
            return Err(CoseError::InvalidSignature);
        }
        exp_jwk.clone()
    } else {
        return Err(CoseError::Malformed(
            "OID4VP JAR missing verifying key (did:jwk client_id or expected_signer_jwk required)"
                .into(),
        ));
    };

    let signing_input = format!("{}.{}", parts[0], parts[1]);
    verify_es256_jwk(&verifying_jwk, signing_input.as_bytes(), &sig_bytes)?;

    Ok(VerifiedOid4vpRequestJwt {
        iss,
        client_id,
        aud: aud_single,
        nonce,
        iat,
        exp,
        dcql_query_json,
        statutory_basis,
        signer_jwk: verifying_jwk,
    })
}

/// Extracts `x5chain` DER certificates from each document in `DeviceResponse` so the Verifier
/// can validate the PKIX chain against trusted IACA roots before trusting the leaf key.
pub fn extract_x5chain_from_device_response(
    device_response_cbor: &[u8],
) -> Result<Vec<Vec<Vec<u8>>>, CoseError> {
    let root = decode_cbor_exact(device_response_cbor)?;
    let Value::Map(root_map) = root else {
        return Err(CoseError::Malformed(
            "DeviceResponse must be a CBOR map".into(),
        ));
    };
    let Value::Array(docs) = map_get(&root_map, "documents")
        .ok_or_else(|| CoseError::Malformed("DeviceResponse missing documents".into()))?
    else {
        return Err(CoseError::Malformed("documents must be an array".into()));
    };

    let mut all_chains = Vec::with_capacity(docs.len());
    for doc_val in docs {
        let Value::Map(doc_map) = doc_val else {
            return Err(CoseError::Malformed("Document must be a map".into()));
        };
        let Value::Map(issuer_signed) = map_get(doc_map, "issuerSigned")
            .ok_or_else(|| CoseError::Malformed("Document missing issuerSigned".into()))?
        else {
            return Err(CoseError::Malformed("issuerSigned must be map".into()));
        };
        let issuer_auth_val = map_get(issuer_signed, "issuerAuth")
            .ok_or_else(|| CoseError::Malformed("issuerSigned missing issuerAuth".into()))?;
        let arr = match issuer_auth_val {
            Value::Tag(18, inner) => match inner.as_ref() {
                Value::Array(a) => a,
                _ => {
                    return Err(CoseError::Malformed(
                        "COSE_Sign1 inner must be array".into(),
                    ));
                }
            },
            Value::Array(a) => a,
            _ => return Err(CoseError::Malformed("expected COSE_Sign1".into())),
        };
        if arr.len() != 4 {
            return Err(CoseError::Malformed(
                "COSE_Sign1 must have 4 elements".into(),
            ));
        }
        let Value::Map(unprotected_map) = &arr[1] else {
            return Err(CoseError::Malformed(
                "unprotected header must be map".into(),
            ));
        };
        let mut chain = Vec::new();
        if let Some(x5) = map_get_int(unprotected_map, 33) {
            match x5 {
                Value::Bytes(b) => chain.push(b.clone()),
                Value::Array(list) => {
                    for item in list {
                        if let Value::Bytes(b) = item {
                            chain.push(b.clone());
                        }
                    }
                }
                _ => {}
            }
        }
        all_chains.push(chain);
    }
    Ok(all_chains)
}

/// Strict Verifier-side verification checking `validityInfo` bounds (`now_rfc3339`) and
/// enforcing data minimization (rejecting any disclosed claim not in `allowed_claims`).
pub fn verify_device_response_strict(
    device_response_cbor: &[u8],
    session_transcript_cbor: &[u8],
    issuer_public_jwk: &PublicJwk,
    now_rfc3339: Option<&str>,
    allowed_claims: Option<&[DcqlClaimSpec]>,
) -> Result<Vec<VerifiedMdocDocument>, CoseError> {
    let docs = verify_device_response(
        device_response_cbor,
        session_transcript_cbor,
        issuer_public_jwk,
    )?;

    for doc in &docs {
        if let Some(now) = now_rfc3339 {
            let now_ms = crate::delegation::parse_rfc3339_utc_ms(now)
                .map_err(|_| CoseError::Malformed("invalid now_rfc3339 timestamp".into()))?;
            let (Some(vf), Some(vu)) = (&doc.valid_from, &doc.valid_until) else {
                return Err(CoseError::Malformed(
                    "mdoc missing required validityInfo validFrom/validUntil".into(),
                ));
            };
            let vf_ms = crate::delegation::parse_rfc3339_utc_ms(vf)
                .map_err(|_| CoseError::Malformed("invalid mdoc validFrom timestamp".into()))?;
            let vu_ms = crate::delegation::parse_rfc3339_utc_ms(vu)
                .map_err(|_| CoseError::Malformed("invalid mdoc validUntil timestamp".into()))?;
            if now_ms < vf_ms || now_ms > vu_ms {
                return Err(CoseError::Expired);
            }
        }
        if let Some(allowed) = allowed_claims {
            for (ns, items) in &doc.claims {
                for claim_name in items.keys() {
                    let is_allowed = allowed
                        .iter()
                        .any(|a| &a.namespace == ns && &a.claim_name == claim_name);
                    if !is_allowed {
                        return Err(CoseError::Manifest(format!(
                            "excess claim disclosed beyond minimal request: {ns}:{claim_name}"
                        )));
                    }
                }
            }
        }
    }
    Ok(docs)
}

/// Verifier-side one-time OID4VP session binding `expected_holder_did`, `expected_origin`,
/// `bound_nonce`, `ephemeral_jwe_key`, and `allowed_claims`.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Oid4vpVerifierSession {
    pub session_id: String,
    pub verifier_did: String,
    pub expected_holder_did: String,
    pub expected_origin: String,
    pub client_id: String,
    pub bound_nonce: String,
    pub ephemeral_jwe_key: EphemeralP256JweKey,
    pub allowed_claims: Vec<DcqlClaimSpec>,
    pub statutory_basis: Option<StatutoryBasis>,
    pub expires_at: u64,
    pub consumed: bool,
}

impl Oid4vpVerifierSession {
    #[allow(clippy::too_many_arguments)]
    pub fn create(
        session_id: impl Into<String>,
        verifier_did: impl Into<String>,
        expected_holder_did: impl Into<String>,
        expected_origin: impl Into<String>,
        client_id: impl Into<String>,
        salt_hex: &str,
        allowed_claims: Vec<DcqlClaimSpec>,
        statutory_basis: Option<StatutoryBasis>,
        expires_at: u64,
    ) -> Result<Self, CoseError> {
        let session_id = session_id.into();
        let verifier_did = verifier_did.into();
        let expected_holder_did = expected_holder_did.into();
        let bound_nonce =
            derive_bound_nonce(&verifier_did, &expected_holder_did, &session_id, salt_hex);
        let ephemeral_jwe_key = EphemeralP256JweKey::generate(format!("jwe-{session_id}"))?;
        Ok(Self {
            session_id,
            verifier_did,
            expected_holder_did,
            expected_origin: expected_origin.into(),
            client_id: client_id.into(),
            bound_nonce,
            ephemeral_jwe_key,
            allowed_claims,
            statutory_basis,
            expires_at,
            consumed: false,
        })
    }

    /// Decrypts a JWE-wrapped `DeviceResponse` (or raw CBOR), verifies session binding
    /// (`actual_sender_did == expected_holder_did`, `expected_origin`, one-time consumption,
    /// expiry, `allowed_claims`), and marks the session consumed.
    pub fn verify_and_consume(
        &mut self,
        actual_sender_did: &str,
        device_response_cbor: &[u8],
        issuer_public_jwk: &PublicJwk,
        now_sec: u64,
        now_rfc3339: Option<&str>,
    ) -> Result<Vec<VerifiedMdocDocument>, CoseError> {
        self.verify_and_consume_with_thumbprint(
            actual_sender_did,
            device_response_cbor,
            issuer_public_jwk,
            None,
            now_sec,
            now_rfc3339,
        )
    }

    /// Same as `verify_and_consume`, but when `is_jwe_encrypted` is true, computes the
    /// RFC 7638 SHA-256 thumbprint of `ephemeral_jwe_key.public_jwk` and includes it in
    /// `OpenID4VPHandover` per OpenID4VP 1.0 Appendix B.2.6.1.
    pub fn verify_and_consume_with_encryption(
        &mut self,
        actual_sender_did: &str,
        device_response_cbor: &[u8],
        issuer_public_jwk: &PublicJwk,
        now_sec: u64,
        now_rfc3339: Option<&str>,
        is_jwe_encrypted: bool,
    ) -> Result<Vec<VerifiedMdocDocument>, CoseError> {
        let thumbprint = if is_jwe_encrypted {
            Some(jwk_thumbprint_sha256(&self.ephemeral_jwe_key.public_jwk)?)
        } else {
            None
        };
        self.verify_and_consume_with_thumbprint(
            actual_sender_did,
            device_response_cbor,
            issuer_public_jwk,
            thumbprint.as_deref(),
            now_sec,
            now_rfc3339,
        )
    }

    /// Same as `verify_and_consume`, binding an explicit `jwk_thumbprint` (e.g. RFC 7638 thumbprint
    /// of `ephemeral_jwe_key.public_jwk` when the response was JWE-encrypted under `dc_api.jwt`).
    pub fn verify_and_consume_with_thumbprint(
        &mut self,
        actual_sender_did: &str,
        device_response_cbor: &[u8],
        issuer_public_jwk: &PublicJwk,
        jwk_thumbprint: Option<&str>,
        now_sec: u64,
        now_rfc3339: Option<&str>,
    ) -> Result<Vec<VerifiedMdocDocument>, CoseError> {
        if self.consumed {
            return Err(CoseError::Manifest(
                "oid4vp verifier session already consumed (replay detected)".into(),
            ));
        }
        self.consumed = true;

        if now_sec > self.expires_at {
            return Err(CoseError::Expired);
        }
        if actual_sender_did != self.expected_holder_did {
            return Err(CoseError::InvalidSignature);
        }

        let transcript = build_oid4vp_session_transcript(
            &self.client_id,
            &self.bound_nonce,
            jwk_thumbprint,
            &self.expected_origin,
        )?;
        verify_device_response_strict(
            device_response_cbor,
            &transcript,
            issuer_public_jwk,
            now_rfc3339,
            Some(&self.allowed_claims),
        )
    }

    /// Full pure-Rust Verifier-side verification:
    /// 1. Extracts `x5chain` DER certificates from `DeviceResponse`
    /// 2. Validates PKIX chain against `trusted_iaca_roots_der` (with `now_sec` validity check)
    /// 3. Consumes this one-time session checking holder DID binding, origin, nonce, validity, and minimal claims.
    pub fn verify_and_consume_with_iaca_roots(
        &mut self,
        actual_sender_did: &str,
        device_response_cbor: &[u8],
        trusted_iaca_roots_der: &[Vec<u8>],
        now_sec: u64,
        now_rfc3339: Option<&str>,
    ) -> Result<Vec<VerifiedMdocDocument>, CoseError> {
        self.verify_and_consume_with_iaca_roots_and_thumbprint(
            actual_sender_did,
            device_response_cbor,
            trusted_iaca_roots_der,
            None,
            now_sec,
            now_rfc3339,
        )
    }

    /// Same as `verify_and_consume_with_iaca_roots`, binding an explicit `jwk_thumbprint`
    /// (use `Some(&jwk_thumbprint_sha256(&self.ephemeral_jwe_key.public_jwk)?)` for `dc_api.jwt` JWE responses).
    pub fn verify_and_consume_with_iaca_roots_and_thumbprint(
        &mut self,
        actual_sender_did: &str,
        device_response_cbor: &[u8],
        trusted_iaca_roots_der: &[Vec<u8>],
        jwk_thumbprint: Option<&str>,
        now_sec: u64,
        now_rfc3339: Option<&str>,
    ) -> Result<Vec<VerifiedMdocDocument>, CoseError> {
        let chains = extract_x5chain_from_device_response(device_response_cbor)?;
        let first_chain = chains.first().ok_or_else(|| {
            CoseError::Malformed("no mdoc document present in DeviceResponse".into())
        })?;
        let leaf_jwk = crate::x509::verify_x5chain_and_extract_leaf_p256_jwk(
            first_chain,
            trusted_iaca_roots_der,
            Some(now_sec),
        )?;
        self.verify_and_consume_with_thumbprint(
            actual_sender_did,
            device_response_cbor,
            &leaf_jwk,
            jwk_thumbprint,
            now_sec,
            now_rfc3339,
        )
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::cose::Es256SigningKeyPair;

    fn public_jwk_to_cose_key(jwk: &PublicJwk) -> Value {
        let PublicJwk::Ec { x, y, .. } = jwk else {
            panic!("expected EC");
        };
        Value::Map(vec![
            (Value::Integer(1.into()), Value::Integer(2.into())),
            (Value::Integer((-1).into()), Value::Integer(1.into())),
            (
                Value::Integer((-2).into()),
                Value::Bytes(Base64UrlUnpadded::decode_vec(x).unwrap()),
            ),
            (
                Value::Integer((-3).into()),
                Value::Bytes(Base64UrlUnpadded::decode_vec(y).unwrap()),
            ),
        ])
    }

    fn sign_cose_sign1_for_test(
        kp: &Es256SigningKeyPair,
        payload: Option<&[u8]>,
        detached: Option<&[u8]>,
    ) -> Value {
        let protected = encode_cbor(&Value::Map(vec![(
            Value::Integer(1.into()),
            Value::Integer((-7).into()),
        )]))
        .unwrap();
        let to_sign = payload.or(detached).unwrap();
        let sig_struct = encode_cbor(&Value::Array(vec![
            Value::Text("Signature1".into()),
            Value::Bytes(protected.clone()),
            Value::Bytes(vec![]),
            Value::Bytes(to_sign.to_vec()),
        ]))
        .unwrap();
        let sig = kp.sign(&sig_struct).unwrap();
        Value::Tag(
            18,
            Box::new(Value::Array(vec![
                Value::Bytes(protected),
                Value::Map(vec![]),
                match payload {
                    Some(p) => Value::Bytes(p.to_vec()),
                    None => Value::Null,
                },
                Value::Bytes(sig),
            ])),
        )
    }

    #[test]
    fn mdoc_jwe_and_device_response_verification_roundtrip() {
        let issuer = Es256SigningKeyPair::generate().unwrap();
        let device = Es256SigningKeyPair::generate().unwrap();
        let verifier_jwe = EphemeralP256JweKey::generate("eph-1").unwrap();

        let item = Value::Tag(
            24,
            Box::new(Value::Bytes(
                encode_cbor(&Value::Map(vec![
                    (Value::Text("digestID".into()), Value::Integer(0.into())),
                    (Value::Text("random".into()), Value::Bytes(vec![1, 2, 3, 4])),
                    (
                        Value::Text("elementIdentifier".into()),
                        Value::Text("family_name".into()),
                    ),
                    (
                        Value::Text("elementValue".into()),
                        Value::Text("Sorane".into()),
                    ),
                ]))
                .unwrap(),
            )),
        );
        let item_digest: [u8; 32] = Sha256::digest(encode_cbor(&item).unwrap()).into();

        let mso = Value::Map(vec![
            (Value::Text("version".into()), Value::Text("1.0".into())),
            (
                Value::Text("digestAlgorithm".into()),
                Value::Text("SHA-256".into()),
            ),
            (
                Value::Text("docType".into()),
                Value::Text("org.iso.18013.5.1.mDL".into()),
            ),
            (
                Value::Text("valueDigests".into()),
                Value::Map(vec![(
                    Value::Text("org.iso.18013.5.1".into()),
                    Value::Map(vec![(
                        Value::Integer(0.into()),
                        Value::Bytes(item_digest.to_vec()),
                    )]),
                )]),
            ),
            (
                Value::Text("deviceKeyInfo".into()),
                Value::Map(vec![(
                    Value::Text("deviceKey".into()),
                    public_jwk_to_cose_key(&device.public_jwk),
                )]),
            ),
        ]);
        let mso_wrapped = encode_cbor(&Value::Tag(
            24,
            Box::new(Value::Bytes(encode_cbor(&mso).unwrap())),
        ))
        .unwrap();
        let issuer_auth = sign_cose_sign1_for_test(&issuer, Some(&mso_wrapped), None);

        let transcript = build_oid4vp_session_transcript(
            "android:apk-key-hash:test",
            "nonce-xyz",
            None,
            "android:apk-key-hash:test",
        )
        .unwrap();
        let device_ns = Value::Tag(
            24,
            Box::new(Value::Bytes(encode_cbor(&Value::Map(vec![])).unwrap())),
        );
        let device_auth_payload = encode_cbor(&Value::Tag(
            24,
            Box::new(Value::Bytes(
                encode_cbor(&Value::Array(vec![
                    Value::Text("DeviceAuthentication".into()),
                    decode_cbor_exact(&transcript).unwrap(),
                    Value::Text("org.iso.18013.5.1.mDL".into()),
                    device_ns.clone(),
                ]))
                .unwrap(),
            )),
        ))
        .unwrap();
        let device_sig = sign_cose_sign1_for_test(&device, None, Some(&device_auth_payload));

        let device_response = encode_cbor(&Value::Map(vec![
            (Value::Text("version".into()), Value::Text("1.0".into())),
            (
                Value::Text("documents".into()),
                Value::Array(vec![Value::Map(vec![
                    (
                        Value::Text("docType".into()),
                        Value::Text("org.iso.18013.5.1.mDL".into()),
                    ),
                    (
                        Value::Text("issuerSigned".into()),
                        Value::Map(vec![
                            (
                                Value::Text("nameSpaces".into()),
                                Value::Map(vec![(
                                    Value::Text("org.iso.18013.5.1".into()),
                                    Value::Array(vec![item]),
                                )]),
                            ),
                            (Value::Text("issuerAuth".into()), issuer_auth),
                        ]),
                    ),
                    (
                        Value::Text("deviceSigned".into()),
                        Value::Map(vec![
                            (Value::Text("nameSpaces".into()), device_ns),
                            (
                                Value::Text("deviceAuth".into()),
                                Value::Map(vec![(
                                    Value::Text("deviceSignature".into()),
                                    device_sig,
                                )]),
                            ),
                        ]),
                    ),
                ])]),
            ),
            (Value::Integer(0.into()), Value::Integer(0.into())),
        ]))
        .unwrap();

        let jwe = encrypt_jwe_compact_ecdh_es(&verifier_jwe.public_jwk, &device_response).unwrap();
        let decrypted = verifier_jwe.decrypt_jwe_compact(&jwe).unwrap();
        let verified = verify_device_response(&decrypted, &transcript, &issuer.public_jwk).unwrap();

        assert_eq!(verified.len(), 1);
        assert_eq!(verified[0].doc_type, "org.iso.18013.5.1.mDL");
        assert_eq!(
            verified[0].claims["org.iso.18013.5.1"]["family_name"],
            serde_json::Value::String("Sorane".into())
        );

        // Wrong nonce in SessionTranscript must fail DeviceAuth
        let wrong_transcript = build_oid4vp_session_transcript(
            "android:apk-key-hash:test",
            "wrong-nonce",
            None,
            "android:apk-key-hash:test",
        )
        .unwrap();
        assert!(verify_device_response(&decrypted, &wrong_transcript, &issuer.public_jwk).is_err());
    }

    #[test]
    fn privacy_minimization_and_my_number_statutory_guard() {
        let minimal_claims = vec![DcqlClaimSpec {
            namespace: "org.iso.18013.5.1.jp".into(),
            claim_name: "family_name".into(),
        }];
        let dcql = build_dcql_query(
            "id1",
            "org.iso.18013.5.1.jp.MyNumberCard",
            &minimal_claims,
            None,
        )
        .unwrap();
        assert!(validate_dcql_policy(&dcql, false, None).is_ok());

        let with_my_number = vec![
            DcqlClaimSpec {
                namespace: "org.iso.18013.5.1.jp".into(),
                claim_name: "family_name".into(),
            },
            DcqlClaimSpec {
                namespace: "org.iso.18013.5.1.jp".into(),
                claim_name: "individual_number".into(),
            },
        ];
        // Denied without statutory basis
        assert!(
            build_dcql_query(
                "id1",
                "org.iso.18013.5.1.jp.MyNumberCard",
                &with_my_number,
                None
            )
            .is_err()
        );

        let basis = StatutoryBasis {
            law_name: "行政手続における特定の個人を識別するための番号の利用等に関する法律".into(),
            provision: "第9条・別表第一".into(),
            purpose: "税務手続における本人確認".into(),
            authorized_verifier_id: "jp:gov:nta".into(),
        };
        let signed_dcql = build_dcql_query(
            "id1",
            "org.iso.18013.5.1.jp.MyNumberCard",
            &with_my_number,
            Some(&basis),
        )
        .unwrap();

        // Holder side must still reject unsigned requests asking for individual_number
        assert!(validate_dcql_policy(&signed_dcql, false, Some(&basis)).is_err());
        // Signed request + valid statutory basis succeeds
        assert!(validate_dcql_policy(&signed_dcql, true, Some(&basis)).is_ok());
    }

    #[test]
    fn verifier_session_binds_holder_did_and_prevents_replay() {
        let verifier = Es256SigningKeyPair::generate().unwrap();
        let holder = Es256SigningKeyPair::generate().unwrap();
        let claims = vec![DcqlClaimSpec {
            namespace: "org.iso.18013.5.1".into(),
            claim_name: "family_name".into(),
        }];
        let mut session = Oid4vpVerifierSession::create(
            "sess-1",
            verifier.did.as_str(),
            holder.did.as_str(),
            "android:apk-key-hash:official-send",
            "x509_san_dns:send.sorane.dev",
            "deadbeef",
            claims.clone(),
            None,
            1_800_000_000,
        )
        .unwrap();

        let dcql = build_dcql_query("mdl", "org.iso.18013.5.1.mDL", &claims, None).unwrap();
        let jwt = sign_oid4vp_request_jwt(
            &verifier,
            &session.client_id,
            &session.bound_nonce,
            &dcql,
            &session.ephemeral_jwe_key.public_jwk,
            None,
            1_760_000_000,
            1_760_000_300,
        )
        .unwrap();
        assert_eq!(jwt.split('.').count(), 3);

        // Wrong sender DID must fail and consume the session
        assert!(
            session
                .verify_and_consume(
                    "did:jwk:attacker",
                    b"dummy",
                    &verifier.public_jwk,
                    1_760_000_010,
                    None
                )
                .is_err()
        );
        // Replay on consumed session must fail
        assert!(
            session
                .verify_and_consume(
                    holder.did.as_str(),
                    b"dummy",
                    &verifier.public_jwk,
                    1_760_000_010,
                    None
                )
                .is_err()
        );
    }

    #[test]
    fn verifier_session_encrypted_response_uses_jwk_thumbprint() {
        let issuer = Es256SigningKeyPair::generate().unwrap();
        let device = Es256SigningKeyPair::generate().unwrap();
        let verifier = Es256SigningKeyPair::generate().unwrap();
        let holder = Es256SigningKeyPair::generate().unwrap();
        let claims = vec![DcqlClaimSpec {
            namespace: "org.iso.18013.5.1".into(),
            claim_name: "family_name".into(),
        }];
        let mut session = Oid4vpVerifierSession::create(
            "sess-enc-1",
            verifier.did.as_str(),
            holder.did.as_str(),
            "android:apk-key-hash:official-send",
            "android:apk-key-hash:official-send",
            "cafebabe",
            claims,
            None,
            1_800_000_000,
        )
        .unwrap();

        let item = Value::Tag(
            24,
            Box::new(Value::Bytes(
                encode_cbor(&Value::Map(vec![
                    (Value::Text("digestID".into()), Value::Integer(0.into())),
                    (Value::Text("random".into()), Value::Bytes(vec![9, 8, 7, 6])),
                    (
                        Value::Text("elementIdentifier".into()),
                        Value::Text("family_name".into()),
                    ),
                    (
                        Value::Text("elementValue".into()),
                        Value::Text("Sorane".into()),
                    ),
                ]))
                .unwrap(),
            )),
        );
        let item_digest: [u8; 32] = Sha256::digest(encode_cbor(&item).unwrap()).into();
        let mso = Value::Map(vec![
            (Value::Text("version".into()), Value::Text("1.0".into())),
            (
                Value::Text("digestAlgorithm".into()),
                Value::Text("SHA-256".into()),
            ),
            (
                Value::Text("docType".into()),
                Value::Text("org.iso.18013.5.1.mDL".into()),
            ),
            (
                Value::Text("valueDigests".into()),
                Value::Map(vec![(
                    Value::Text("org.iso.18013.5.1".into()),
                    Value::Map(vec![(
                        Value::Integer(0.into()),
                        Value::Bytes(item_digest.to_vec()),
                    )]),
                )]),
            ),
            (
                Value::Text("deviceKeyInfo".into()),
                Value::Map(vec![(
                    Value::Text("deviceKey".into()),
                    public_jwk_to_cose_key(&device.public_jwk),
                )]),
            ),
        ]);
        let mso_wrapped = encode_cbor(&Value::Tag(
            24,
            Box::new(Value::Bytes(encode_cbor(&mso).unwrap())),
        ))
        .unwrap();
        let issuer_auth = sign_cose_sign1_for_test(&issuer, Some(&mso_wrapped), None);

        let thumbprint = jwk_thumbprint_sha256(&session.ephemeral_jwe_key.public_jwk).unwrap();
        let transcript = build_oid4vp_session_transcript(
            &session.client_id,
            &session.bound_nonce,
            Some(&thumbprint),
            &session.expected_origin,
        )
        .unwrap();
        let device_ns = Value::Tag(
            24,
            Box::new(Value::Bytes(encode_cbor(&Value::Map(vec![])).unwrap())),
        );
        let device_auth_payload = encode_cbor(&Value::Tag(
            24,
            Box::new(Value::Bytes(
                encode_cbor(&Value::Array(vec![
                    Value::Text("DeviceAuthentication".into()),
                    decode_cbor_exact(&transcript).unwrap(),
                    Value::Text("org.iso.18013.5.1.mDL".into()),
                    device_ns.clone(),
                ]))
                .unwrap(),
            )),
        ))
        .unwrap();
        let device_sig = sign_cose_sign1_for_test(&device, None, Some(&device_auth_payload));
        let device_response = encode_cbor(&Value::Map(vec![
            (Value::Text("version".into()), Value::Text("1.0".into())),
            (
                Value::Text("documents".into()),
                Value::Array(vec![Value::Map(vec![
                    (
                        Value::Text("docType".into()),
                        Value::Text("org.iso.18013.5.1.mDL".into()),
                    ),
                    (
                        Value::Text("issuerSigned".into()),
                        Value::Map(vec![
                            (
                                Value::Text("nameSpaces".into()),
                                Value::Map(vec![(
                                    Value::Text("org.iso.18013.5.1".into()),
                                    Value::Array(vec![item]),
                                )]),
                            ),
                            (Value::Text("issuerAuth".into()), issuer_auth),
                        ]),
                    ),
                    (
                        Value::Text("deviceSigned".into()),
                        Value::Map(vec![
                            (Value::Text("nameSpaces".into()), device_ns),
                            (
                                Value::Text("deviceAuth".into()),
                                Value::Map(vec![(
                                    Value::Text("deviceSignature".into()),
                                    device_sig,
                                )]),
                            ),
                        ]),
                    ),
                ])]),
            ),
        ]))
        .unwrap();

        let jwe =
            encrypt_jwe_compact_ecdh_es(&session.ephemeral_jwe_key.public_jwk, &device_response)
                .unwrap();
        let decrypted = session.ephemeral_jwe_key.decrypt_jwe_compact(&jwe).unwrap();

        // Unencrypted mode (thumbprint=None) must fail against thumbprint-bound DeviceAuth
        let mut session_wrong = session.clone();
        assert!(
            session_wrong
                .verify_and_consume_with_encryption(
                    holder.did.as_str(),
                    &decrypted,
                    &issuer.public_jwk,
                    1_760_000_010,
                    None,
                    false,
                )
                .is_err()
        );

        // Encrypted mode (thumbprint included) must succeed
        let verified = session
            .verify_and_consume_with_encryption(
                holder.did.as_str(),
                &decrypted,
                &issuer.public_jwk,
                1_760_000_010,
                None,
                true,
            )
            .unwrap();
        assert_eq!(verified.len(), 1);
        assert_eq!(
            verified[0].claims["org.iso.18013.5.1"]["family_name"],
            serde_json::json!("Sorane")
        );
    }

    #[test]
    fn verify_oid4vp_request_jwt_enforces_signature_claims_and_did_binding() {
        let verifier = Es256SigningKeyPair::generate().unwrap();
        let attacker = Es256SigningKeyPair::generate().unwrap();
        let eph = EphemeralP256JweKey::generate("eph-jar").unwrap();
        let claims = vec![DcqlClaimSpec {
            namespace: "org.iso.18013.5.1.jp".into(),
            claim_name: "family_name".into(),
        }];
        let dcql =
            build_dcql_query("id1", "org.iso.18013.5.1.jp.MyNumberCard", &claims, None).unwrap();
        let jwt = sign_oid4vp_request_jwt(
            &verifier,
            verifier.did.as_str(),
            "nonce-123",
            &dcql,
            &eph.public_jwk,
            None,
            1_800_000_000,
            1_800_000_300,
        )
        .unwrap();

        // Happy path
        let verified = verify_oid4vp_request_jwt(
            &jwt,
            Some(&verifier.public_jwk),
            Some(verifier.did.as_str()),
            None,
            Some("nonce-123"),
            Some(1_800_000_010),
        )
        .unwrap();
        assert_eq!(verified.client_id, verifier.did.as_str());
        assert_eq!(verified.nonce, "nonce-123");

        // Expired JAR rejected
        assert!(matches!(
            verify_oid4vp_request_jwt(
                &jwt,
                None,
                Some(verifier.did.as_str()),
                None,
                Some("nonce-123"),
                Some(1_800_000_301),
            ),
            Err(CoseError::Expired)
        ));

        // Nonce mismatch rejected
        assert!(
            verify_oid4vp_request_jwt(
                &jwt,
                None,
                Some(verifier.did.as_str()),
                None,
                Some("wrong-nonce"),
                Some(1_800_000_010),
            )
            .is_err()
        );

        // Expected aud missing rejected
        assert!(
            verify_oid4vp_request_jwt(
                &jwt,
                None,
                Some(verifier.did.as_str()),
                Some("https://holder.example"),
                Some("nonce-123"),
                Some(1_800_000_010),
            )
            .is_err()
        );

        // Attacker signs claiming verifier.did -> DID binding rejects header.jwk substitution
        let forged = sign_oid4vp_request_jwt(
            &attacker,
            verifier.did.as_str(),
            "nonce-123",
            &dcql,
            &eph.public_jwk,
            None,
            1_800_000_000,
            1_800_000_300,
        )
        .unwrap();
        assert!(
            verify_oid4vp_request_jwt(
                &forged,
                None,
                Some(verifier.did.as_str()),
                None,
                Some("nonce-123"),
                Some(1_800_000_010),
            )
            .is_err()
        );

        // Tampered signature rejected
        let mut parts: Vec<&str> = jwt.split('.').collect();
        let mut sig = Base64UrlUnpadded::decode_vec(parts[2]).unwrap();
        sig[0] ^= 0xff;
        let bad_sig = Base64UrlUnpadded::encode_string(&sig);
        parts[2] = &bad_sig;
        let tampered_jwt = parts.join(".");
        assert!(
            verify_oid4vp_request_jwt(
                &tampered_jwt,
                None,
                Some(verifier.did.as_str()),
                None,
                Some("nonce-123"),
                Some(1_800_000_010),
            )
            .is_err()
        );

        // Nested DCQL path with individual_number rejected on unsigned request
        let nested_dcql = serde_json::json!({
            "credentials": [{
                "id": "id1",
                "format": "mso_mdoc",
                "claims": [{ "path": ["org.iso.18013.5.1.jp", "nested", "individualNumber"] }]
            }]
        })
        .to_string();
        assert!(validate_dcql_policy(&nested_dcql, false, None).is_err());
    }

    #[test]
    fn jwe_decrypt_and_encrypt_reject_tamper_wrong_key_and_malformed_headers() {
        let kp1 = EphemeralP256JweKey::generate("eph-1").unwrap();
        let kp2 = EphemeralP256JweKey::generate("eph-2").unwrap();

        let jwe = encrypt_jwe_compact_ecdh_es(&kp1.public_jwk, b"secret-mdoc").unwrap();
        assert_eq!(kp1.decrypt_jwe_compact(&jwe).unwrap(), b"secret-mdoc");

        // Wrong recipient key fails decryption
        assert!(matches!(
            kp2.decrypt_jwe_compact(&jwe),
            Err(CoseError::CryptoFailed)
        ));

        // Tampered ciphertext fails authentication
        let parts: Vec<&str> = jwe.split('.').collect();
        let mut ct = Base64UrlUnpadded::decode_vec(parts[3]).unwrap();
        ct[0] ^= 0x01;
        let bad_ct = format!(
            "{}..{}.{}.{}",
            parts[0],
            parts[2],
            Base64UrlUnpadded::encode_string(&ct),
            parts[4]
        );
        assert!(matches!(
            kp1.decrypt_jwe_compact(&bad_ct),
            Err(CoseError::CryptoFailed)
        ));

        // Tampered tag fails authentication
        let mut tag = Base64UrlUnpadded::decode_vec(parts[4]).unwrap();
        tag[0] ^= 0x80;
        let bad_tag = format!(
            "{}..{}.{}.{}",
            parts[0],
            parts[2],
            parts[3],
            Base64UrlUnpadded::encode_string(&tag)
        );
        assert!(matches!(
            kp1.decrypt_jwe_compact(&bad_tag),
            Err(CoseError::CryptoFailed)
        ));

        // Structural/header error cases
        assert!(kp1.decrypt_jwe_compact("only.three.parts").is_err());
        assert!(
            kp1.decrypt_jwe_compact(&format!(
                "{}.NONEMPTY.{}.{}.{}",
                parts[0], parts[2], parts[3], parts[4]
            ))
            .is_err()
        );
        assert!(kp1.decrypt_jwe_compact("!!!..AA.BB.CC").is_err());

        let make_jwe_with_header = |hdr: serde_json::Value| {
            let h = Base64UrlUnpadded::encode_string(&serde_json::to_vec(&hdr).unwrap());
            format!("{h}..{}.{}.{}", parts[2], parts[3], parts[4])
        };
        let PublicJwk::Ec { x, y, .. } = &kp2.public_jwk else {
            panic!();
        };
        let valid_epk = serde_json::json!({"kty":"EC","crv":"P-256","x":x,"y":y});

        // Bad alg, missing alg, bad enc, missing enc, missing epk, bad epk crv/coords, bad apu/apv
        assert!(
            kp1.decrypt_jwe_compact(&make_jwe_with_header(serde_json::json!({})))
                .is_err()
        );
        assert!(matches!(
            kp1.decrypt_jwe_compact(&make_jwe_with_header(
                serde_json::json!({"alg":"RSA-OAEP","enc":"A256GCM","epk":valid_epk})
            )),
            Err(CoseError::UnsupportedAlg(_))
        ));
        assert!(matches!(
            kp1.decrypt_jwe_compact(&make_jwe_with_header(
                serde_json::json!({"alg":"ECDH-ES","enc":"A192GCM","epk":valid_epk})
            )),
            Err(CoseError::UnsupportedAlg(_))
        ));
        assert!(
            kp1.decrypt_jwe_compact(&make_jwe_with_header(
                serde_json::json!({"alg":"ECDH-ES","enc":"A256GCM"})
            ))
            .is_err()
        );
        assert!(
            kp1.decrypt_jwe_compact(&make_jwe_with_header(
                serde_json::json!({"alg":"ECDH-ES","enc":"A256GCM","epk":{"kty":"OKP","crv":"X25519"}})
            ))
            .is_err()
        );
        assert!(
            kp1.decrypt_jwe_compact(&make_jwe_with_header(
                serde_json::json!({"alg":"ECDH-ES","enc":"A256GCM","epk":{"kty":"EC","crv":"P-256","x":"AA","y":"BB"}})
            ))
            .is_err()
        );
        assert!(
            kp1.decrypt_jwe_compact(&make_jwe_with_header(
                serde_json::json!({"alg":"ECDH-ES","enc":"A256GCM","epk":valid_epk,"apu":123})
            ))
            .is_err()
        );
        assert!(
            kp1.decrypt_jwe_compact(&make_jwe_with_header(
                serde_json::json!({"alg":"ECDH-ES","enc":"A256GCM","epk":valid_epk,"apv":"!!!"})
            ))
            .is_err()
        );

        // Wrong IV length and wrong tag length
        assert!(
            kp1.decrypt_jwe_compact(&format!(
                "{}..{}.{}.{}",
                parts[0],
                Base64UrlUnpadded::encode_string(&[0u8; 8]),
                parts[3],
                parts[4]
            ))
            .is_err()
        );
        assert!(
            kp1.decrypt_jwe_compact(&format!(
                "{}..{}.{}.{}",
                parts[0],
                parts[2],
                parts[3],
                Base64UrlUnpadded::encode_string(&[0u8; 8])
            ))
            .is_err()
        );

        // A128GCM + apu + apv happy path
        let PublicJwk::Ec { x: rx, y: ry, .. } = &kp1.public_jwk else {
            panic!();
        };
        let mut r_uncomp = [0u8; 65];
        r_uncomp[0] = 0x04;
        r_uncomp[1..33].copy_from_slice(&Base64UrlUnpadded::decode_vec(rx).unwrap());
        r_uncomp[33..65].copy_from_slice(&Base64UrlUnpadded::decode_vec(ry).unwrap());
        let peer_pk =
            P256PublicKey::from_sec1_point(&Sec1Point::from_bytes(r_uncomp).unwrap()).unwrap();
        let eph_sk = EphemeralSecret::generate();
        let eph_pt = eph_sk.public_key().to_sec1_point(false);
        let shared = eph_sk.diffie_hellman(&peer_pk);
        let apu_bytes = b"holder-apu";
        let apv_bytes = b"verifier-apv";
        let cek128 = concat_kdf_sha256(
            shared.raw_secret_bytes().as_slice(),
            b"A128GCM",
            apu_bytes,
            apv_bytes,
            128,
        );
        let hdr128 = serde_json::json!({
            "alg": "ECDH-ES",
            "enc": "A128GCM",
            "apu": Base64UrlUnpadded::encode_string(apu_bytes),
            "apv": Base64UrlUnpadded::encode_string(apv_bytes),
            "epk": {
                "kty": "EC",
                "crv": "P-256",
                "x": Base64UrlUnpadded::encode_string(eph_pt.x().unwrap().as_slice()),
                "y": Base64UrlUnpadded::encode_string(eph_pt.y().unwrap().as_slice()),
            }
        });
        let h128_b64 = Base64UrlUnpadded::encode_string(&serde_json::to_vec(&hdr128).unwrap());
        let iv12 = [7u8; 12];
        let ct_tag = Aes128Gcm::new_from_slice(&cek128)
            .unwrap()
            .encrypt(
                &Nonce::from(iv12),
                Payload {
                    msg: b"a128-ok",
                    aad: h128_b64.as_bytes(),
                },
            )
            .unwrap();
        let split = ct_tag.len() - 16;
        let jwe128 = format!(
            "{h128_b64}..{}.{}.{}",
            Base64UrlUnpadded::encode_string(&iv12),
            Base64UrlUnpadded::encode_string(&ct_tag[..split]),
            Base64UrlUnpadded::encode_string(&ct_tag[split..]),
        );
        assert_eq!(kp1.decrypt_jwe_compact(&jwe128).unwrap(), b"a128-ok");

        // encrypt_jwe_compact_ecdh_es & jwk_thumbprint_sha256 reject non-EC / wrong curve / bad coords
        let akp_jwk = PublicJwk::Akp {
            alg: "X-Wing".into(),
            pub_key: "AAAA".into(),
            kid: None,
        };
        assert!(encrypt_jwe_compact_ecdh_es(&akp_jwk, b"x").is_err());
        assert!(jwk_thumbprint_sha256(&akp_jwk).is_err());
        let p384_jwk = PublicJwk::Ec {
            crv: "P-384".into(),
            x: "AAAA".into(),
            y: "BBBB".into(),
            kid: None,
        };
        assert!(encrypt_jwe_compact_ecdh_es(&p384_jwk, b"x").is_err());
        let short_p256 = PublicJwk::Ec {
            crv: "P-256".into(),
            x: "AAAA".into(),
            y: "BBBB".into(),
            kid: None,
        };
        assert!(encrypt_jwe_compact_ecdh_es(&short_p256, b"x").is_err());
    }

    #[test]
    fn jar_verification_rejects_bad_alg_typ_future_iat_claims_and_missing_keys() {
        let verifier = Es256SigningKeyPair::generate().unwrap();
        let other = Es256SigningKeyPair::generate().unwrap();
        let dcql_obj = serde_json::json!({
            "credentials": [{
                "id": "id1",
                "format": "mso_mdoc",
                "claims": [{ "path": ["org.iso.18013.5.1", "family_name"] }]
            }]
        });

        let sign_raw_jar =
            |header: serde_json::Value, claims: serde_json::Value, signer: &Es256SigningKeyPair| {
                let h = Base64UrlUnpadded::encode_string(&serde_json::to_vec(&header).unwrap());
                let p = Base64UrlUnpadded::encode_string(&serde_json::to_vec(&claims).unwrap());
                let input = format!("{h}.{p}");
                let sig = signer.sign(input.as_bytes()).unwrap();
                format!("{input}.{}", Base64UrlUnpadded::encode_string(&sig))
            };

        let base_header = || {
            serde_json::json!({
                "alg": "ES256",
                "typ": "oauth-authz-req+jwt",
                "jwk": verifier.public_jwk,
            })
        };
        let base_claims = |cid: &str| {
            serde_json::json!({
                "iss": cid,
                "client_id": cid,
                "aud": ["https://holder-a.example", "https://holder-b.example"],
                "nonce": "n-1",
                "iat": 1_800_000_000u64,
                "exp": 1_800_000_300u64,
                "dcql_query": dcql_obj,
            })
        };

        // Structural failures
        assert!(verify_oid4vp_request_jwt("a.b", None, None, None, None, None).is_err());
        assert!(verify_oid4vp_request_jwt("a..c", None, None, None, None, None).is_err());
        assert!(verify_oid4vp_request_jwt("!!!.bbb.ccc", None, None, None, None, None).is_err());

        // Bad alg
        let bad_alg = sign_raw_jar(
            serde_json::json!({"alg":"RS256","typ":"oauth-authz-req+jwt"}),
            base_claims(verifier.did.as_str()),
            &verifier,
        );
        assert!(matches!(
            verify_oid4vp_request_jwt(&bad_alg, None, None, None, None, Some(1_800_000_010)),
            Err(CoseError::UnsupportedAlg(_))
        ));

        // Bad typ
        let bad_typ = sign_raw_jar(
            serde_json::json!({"alg":"ES256","typ":"JWT","jwk":verifier.public_jwk}),
            base_claims(verifier.did.as_str()),
            &verifier,
        );
        assert!(
            verify_oid4vp_request_jwt(&bad_typ, None, None, None, None, Some(1_800_000_010))
                .is_err()
        );

        // iss != client_id & client_id mismatch
        let mut c = base_claims(verifier.did.as_str());
        c["iss"] = serde_json::json!("https://other.example");
        let iss_mismatch = sign_raw_jar(base_header(), c, &verifier);
        assert!(verify_oid4vp_request_jwt(&iss_mismatch, None, None, None, None, None).is_err());

        // client_id mismatch with expected_client_id
        let valid_did_jar = sign_raw_jar(
            base_header(),
            base_claims(&format!("decentralized_identifier:{}", verifier.did)),
            &verifier,
        );
        assert!(
            verify_oid4vp_request_jwt(
                &valid_did_jar,
                None,
                Some("https://different.example"),
                None,
                None,
                Some(1_800_000_010)
            )
            .is_err()
        );
        // decentralized_identifier:did:jwk:... + array aud match succeeds
        let ok = verify_oid4vp_request_jwt(
            &valid_did_jar,
            Some(&verifier.public_jwk),
            Some(&format!("decentralized_identifier:{}", verifier.did)),
            Some("https://holder-b.example"),
            Some("n-1"),
            Some(1_800_000_010),
        )
        .unwrap();
        assert_eq!(ok.aud.as_deref(), Some("https://holder-a.example"));

        // Mismatched expected_signer_jwk against did:jwk client_id rejected
        assert!(matches!(
            verify_oid4vp_request_jwt(
                &valid_did_jar,
                Some(&other.public_jwk),
                None,
                None,
                None,
                Some(1_800_000_010)
            ),
            Err(CoseError::InvalidSignature)
        ));

        // Future iat (> now + 300) rejected
        let mut c = base_claims(verifier.did.as_str());
        c["iat"] = serde_json::json!(1_800_000_500u64);
        c["exp"] = serde_json::json!(1_800_000_900u64);
        let future_iat = sign_raw_jar(base_header(), c, &verifier);
        assert!(
            verify_oid4vp_request_jwt(&future_iat, None, None, None, None, Some(1_800_000_010))
                .is_err()
        );

        // exp <= iat rejected
        let mut c = base_claims(verifier.did.as_str());
        c["exp"] = serde_json::json!(1_800_000_000u64);
        let bad_exp = sign_raw_jar(base_header(), c, &verifier);
        assert!(verify_oid4vp_request_jwt(&bad_exp, None, None, None, None, None).is_err());

        // Missing dcql_query rejected
        let mut c = base_claims(verifier.did.as_str());
        c.as_object_mut().unwrap().remove("dcql_query");
        let missing_dcql = sign_raw_jar(base_header(), c, &verifier);
        assert!(verify_oid4vp_request_jwt(&missing_dcql, None, None, None, None, None).is_err());

        // Invalid aud claim (empty array) & invalid statutory_basis rejected
        let mut c = base_claims(verifier.did.as_str());
        c["aud"] = serde_json::json!([]);
        let empty_aud = sign_raw_jar(base_header(), c, &verifier);
        assert!(verify_oid4vp_request_jwt(&empty_aud, None, None, None, None, None).is_err());

        let mut c = base_claims(verifier.did.as_str());
        c["statutory_basis"] = serde_json::json!({
            "law_name": "",
            "provision": "p",
            "purpose": "u",
            "authorized_verifier_id": "v"
        });
        let bad_basis = sign_raw_jar(base_header(), c, &verifier);
        assert!(verify_oid4vp_request_jwt(&bad_basis, None, None, None, None, None).is_err());

        // Non-DID client_id: with expected_signer_jwk matching/mismatching header jwk, header jwk only, and no key
        let non_did_jar = sign_raw_jar(base_header(), base_claims("https://v.example"), &verifier);
        assert!(
            verify_oid4vp_request_jwt(
                &non_did_jar,
                Some(&verifier.public_jwk),
                None,
                None,
                None,
                Some(1_800_000_010)
            )
            .is_ok()
        );
        // Unanchored header.jwk without did:jwk client_id or expected_signer_jwk must be rejected
        assert!(
            verify_oid4vp_request_jwt(&non_did_jar, None, None, None, None, Some(1_800_000_010))
                .is_err()
        );
        assert!(matches!(
            verify_oid4vp_request_jwt(
                &non_did_jar,
                Some(&other.public_jwk),
                None,
                None,
                None,
                Some(1_800_000_010)
            ),
            Err(CoseError::InvalidSignature)
        ));
        let no_key_jar = sign_raw_jar(
            serde_json::json!({"alg":"ES256","typ":"oauth-authz-req+jwt"}),
            base_claims("https://v.example"),
            &verifier,
        );
        assert!(
            verify_oid4vp_request_jwt(&no_key_jar, None, None, None, None, Some(1_800_000_010))
                .is_err()
        );
    }

    #[test]
    fn dcql_individual_number_detection_and_policy_errors() {
        for sensitive in [
            "individual_number",
            "individualNumber",
            "my-number",
            "personal.number",
            "kojin_bango",
            "jp_individual_number",
            "ns:my_number",
            "個人番号",
            "マイナンバー",
        ] {
            assert!(
                is_individual_number_claim(sensitive),
                "expected sensitive: {sensitive}"
            );
        }
        assert!(!is_individual_number_claim("family_name"));

        // build_dcql_query empty claims & invalid statutory basis
        assert!(build_dcql_query("id1", "doc", &[], None).is_err());
        let empty_basis = StatutoryBasis {
            law_name: " ".into(),
            provision: "1".into(),
            purpose: "p".into(),
            authorized_verifier_id: "v".into(),
        };
        assert!(empty_basis.validate().is_err());

        // validate_dcql_policy malformed inputs
        for bad in [
            "{not-json",
            r#"{}"#,
            r#"{"credentials":[]}"#,
            r#"{"credentials":[{"id":"1"}]}"#,
            r#"{"credentials":[{"id":"1","claims":[]}]}"#,
            r#"{"credentials":[{"id":"1","claims":[{}]}]}"#,
            r#"{"credentials":[{"id":"1","claims":[{"path":["only_ns"]}]}]}"#,
            r#"{"credentials":[{"id":"1","claims":[{"path":[123,"claim"]}]}]}"#,
            r#"{"credentials":[{"id":"1","claims":[{"path":["ns",123]}]}]}"#,
            r#"{"credentials":[{"id":"1","claims":[{"path":["ns","ok",123]}]}]}"#,
        ] {
            assert!(
                validate_dcql_policy(bad, true, None).is_err(),
                "should fail: {bad}"
            );
        }

        // Signed request asking for individual_number without statutory basis rejected
        let mynum_json = serde_json::json!({
            "credentials": [{
                "id": "id1",
                "format": "mso_mdoc",
                "claims": [{ "path": ["org.iso.18013.5.1.jp", "individual_number"] }]
            }]
        })
        .to_string();
        assert!(validate_dcql_policy(&mynum_json, true, None).is_err());
        assert!(validate_dcql_policy(&mynum_json, true, Some(&empty_basis)).is_err());
    }

    #[test]
    fn device_response_strict_checks_validity_excess_claims_digests_and_iaca_roots() {
        use crate::x509::issue_test_p256_x509_cert;

        let iaca = Es256SigningKeyPair::generate().unwrap();
        let ds = Es256SigningKeyPair::generate().unwrap();
        let device = Es256SigningKeyPair::generate().unwrap();
        let verifier = Es256SigningKeyPair::generate().unwrap();
        let holder = Es256SigningKeyPair::generate().unwrap();

        let iaca_der = issue_test_p256_x509_cert(
            "Test-IACA",
            "Test-IACA",
            &iaca,
            &iaca,
            true,
            "250101000000Z",
            "300101000000Z",
        )
        .unwrap();
        let ds_der = issue_test_p256_x509_cert(
            "Test-DS",
            "Test-IACA",
            &ds,
            &iaca,
            false,
            "250101000000Z",
            "300101000000Z",
        )
        .unwrap();

        let item0 = Value::Tag(
            24,
            Box::new(Value::Bytes(
                encode_cbor(&Value::Map(vec![
                    (Value::Text("digestID".into()), Value::Integer(0.into())),
                    (Value::Text("random".into()), Value::Bytes(vec![1, 2, 3])),
                    (
                        Value::Text("elementIdentifier".into()),
                        Value::Text("family_name".into()),
                    ),
                    (
                        Value::Text("elementValue".into()),
                        Value::Text("Sorane".into()),
                    ),
                ]))
                .unwrap(),
            )),
        );
        let item1 = Value::Tag(
            24,
            Box::new(Value::Bytes(
                encode_cbor(&Value::Map(vec![
                    (Value::Text("digestID".into()), Value::Integer(1.into())),
                    (Value::Text("random".into()), Value::Bytes(vec![4, 5, 6])),
                    (
                        Value::Text("elementIdentifier".into()),
                        Value::Text("birth_date".into()),
                    ),
                    (
                        Value::Text("elementValue".into()),
                        Value::Tag(1004, Box::new(Value::Text("2000-01-01".into()))),
                    ),
                ]))
                .unwrap(),
            )),
        );
        let d0: [u8; 32] = Sha256::digest(encode_cbor(&item0).unwrap()).into();
        let d1: [u8; 32] = Sha256::digest(encode_cbor(&item1).unwrap()).into();

        let build_dr = |items: Vec<Value>,
                        x5chain: Value,
                        bad_digest: bool,
                        valid_from: Option<Value>,
                        valid_until: Option<Value>,
                        transcript: &[u8]| {
            let mut digests = vec![(
                Value::Integer(0.into()),
                Value::Bytes(if bad_digest {
                    vec![0u8; 32]
                } else {
                    d0.to_vec()
                }),
            )];
            if items.len() > 1 {
                digests.push((Value::Integer(1.into()), Value::Bytes(d1.to_vec())));
            }
            let mut mso_entries = vec![
                (Value::Text("version".into()), Value::Text("1.0".into())),
                (
                    Value::Text("digestAlgorithm".into()),
                    Value::Text("SHA-256".into()),
                ),
                (
                    Value::Text("docType".into()),
                    Value::Text("org.iso.18013.5.1.mDL".into()),
                ),
                (
                    Value::Text("valueDigests".into()),
                    Value::Map(vec![(
                        Value::Text("org.iso.18013.5.1".into()),
                        Value::Map(digests),
                    )]),
                ),
                (
                    Value::Text("deviceKeyInfo".into()),
                    Value::Map(vec![(
                        Value::Text("deviceKey".into()),
                        public_jwk_to_cose_key(&device.public_jwk),
                    )]),
                ),
            ];
            if let (Some(vf), Some(vu)) = (valid_from, valid_until) {
                mso_entries.push((
                    Value::Text("validityInfo".into()),
                    Value::Map(vec![
                        (Value::Text("validFrom".into()), vf),
                        (Value::Text("validUntil".into()), vu),
                    ]),
                ));
            }
            let mso_wrapped = encode_cbor(&Value::Tag(
                24,
                Box::new(Value::Bytes(encode_cbor(&Value::Map(mso_entries)).unwrap())),
            ))
            .unwrap();
            let protected = encode_cbor(&Value::Map(vec![(
                Value::Integer(1.into()),
                Value::Integer((-7).into()),
            )]))
            .unwrap();
            let sig_struct = encode_cbor(&Value::Array(vec![
                Value::Text("Signature1".into()),
                Value::Bytes(protected.clone()),
                Value::Bytes(vec![]),
                Value::Bytes(mso_wrapped.clone()),
            ]))
            .unwrap();
            let issuer_sig = ds.sign(&sig_struct).unwrap();
            let issuer_auth = Value::Tag(
                18,
                Box::new(Value::Array(vec![
                    Value::Bytes(protected),
                    Value::Map(vec![(Value::Integer(33.into()), x5chain)]),
                    Value::Bytes(mso_wrapped),
                    Value::Bytes(issuer_sig),
                ])),
            );
            let device_ns = Value::Tag(
                24,
                Box::new(Value::Bytes(encode_cbor(&Value::Map(vec![])).unwrap())),
            );
            let device_auth_payload = encode_cbor(&Value::Tag(
                24,
                Box::new(Value::Bytes(
                    encode_cbor(&Value::Array(vec![
                        Value::Text("DeviceAuthentication".into()),
                        decode_cbor_exact(transcript).unwrap(),
                        Value::Text("org.iso.18013.5.1.mDL".into()),
                        device_ns.clone(),
                    ]))
                    .unwrap(),
                )),
            ))
            .unwrap();
            let device_sig = sign_cose_sign1_for_test(&device, None, Some(&device_auth_payload));
            encode_cbor(&Value::Map(vec![
                (Value::Text("version".into()), Value::Text("1.0".into())),
                (
                    Value::Text("documents".into()),
                    Value::Array(vec![Value::Map(vec![
                        (
                            Value::Text("docType".into()),
                            Value::Text("org.iso.18013.5.1.mDL".into()),
                        ),
                        (
                            Value::Text("issuerSigned".into()),
                            Value::Map(vec![
                                (
                                    Value::Text("nameSpaces".into()),
                                    Value::Map(vec![(
                                        Value::Text("org.iso.18013.5.1".into()),
                                        Value::Array(items),
                                    )]),
                                ),
                                (Value::Text("issuerAuth".into()), issuer_auth),
                            ]),
                        ),
                        (
                            Value::Text("deviceSigned".into()),
                            Value::Map(vec![
                                (Value::Text("nameSpaces".into()), device_ns),
                                (
                                    Value::Text("deviceAuth".into()),
                                    Value::Map(vec![(
                                        Value::Text("deviceSignature".into()),
                                        device_sig,
                                    )]),
                                ),
                            ]),
                        ),
                    ])]),
                ),
            ]))
            .unwrap()
        };

        let allowed = vec![DcqlClaimSpec {
            namespace: "org.iso.18013.5.1".into(),
            claim_name: "family_name".into(),
        }];
        let mut session = Oid4vpVerifierSession::create(
            "sess-iaca",
            verifier.did.as_str(),
            holder.did.as_str(),
            "https://verifier.example",
            verifier.did.as_str(),
            "salt",
            allowed.clone(),
            None,
            1_800_000_000,
        )
        .unwrap();
        let transcript = build_oid4vp_session_transcript(
            &session.client_id,
            &session.bound_nonce,
            None,
            &session.expected_origin,
        )
        .unwrap();

        // 1. Bad digest fails with InvalidSignature
        let dr_bad_digest = build_dr(
            vec![item0.clone()],
            Value::Bytes(ds_der.clone()),
            true,
            Some(Value::Tag(
                0,
                Box::new(Value::Text("2026-01-01T00:00:00Z".into())),
            )),
            Some(Value::Tag(
                0,
                Box::new(Value::Text("2030-01-01T00:00:00Z".into())),
            )),
            &transcript,
        );
        assert!(matches!(
            verify_device_response(&dr_bad_digest, &transcript, &ds.public_jwk),
            Err(CoseError::InvalidSignature)
        ));

        // 2. Excess claim disclosed beyond allowed_claims fails verify_device_response_strict
        let dr_excess = build_dr(
            vec![item0.clone(), item1],
            Value::Array(vec![
                Value::Bytes(ds_der.clone()),
                Value::Bytes(iaca_der.clone()),
            ]),
            false,
            Some(Value::Text("2026-01-01T00:00:00Z".into())),
            Some(Value::Text("2030-01-01T00:00:00Z".into())),
            &transcript,
        );
        assert!(matches!(
            verify_device_response_strict(
                &dr_excess,
                &transcript,
                &ds.public_jwk,
                Some("2026-06-01T00:00:00Z"),
                Some(&allowed),
            ),
            Err(CoseError::Manifest(_))
        ));

        // 3. Expired and not-yet-valid fail verify_device_response_strict
        let dr_valid = build_dr(
            vec![item0.clone()],
            Value::Array(vec![
                Value::Bytes(ds_der.clone()),
                Value::Bytes(iaca_der.clone()),
            ]),
            false,
            Some(Value::Tag(
                0,
                Box::new(Value::Text("2026-01-01T00:00:00Z".into())),
            )),
            Some(Value::Tag(
                0,
                Box::new(Value::Text("2027-01-01T00:00:00Z".into())),
            )),
            &transcript,
        );
        assert!(matches!(
            verify_device_response_strict(
                &dr_valid,
                &transcript,
                &ds.public_jwk,
                Some("2028-01-01T00:00:00Z"),
                Some(&allowed),
            ),
            Err(CoseError::Expired)
        ));
        assert!(matches!(
            verify_device_response_strict(
                &dr_valid,
                &transcript,
                &ds.public_jwk,
                Some("2025-01-01T00:00:00Z"),
                Some(&allowed),
            ),
            Err(CoseError::Expired)
        ));
        assert!(
            verify_device_response_strict(
                &dr_valid,
                &transcript,
                &ds.public_jwk,
                Some("not-a-date"),
                Some(&allowed),
            )
            .is_err()
        );

        // 4. Missing validityInfo when now_rfc3339 is provided fails
        let dr_no_val = build_dr(
            vec![item0],
            Value::Bytes(ds_der),
            false,
            None,
            None,
            &transcript,
        );
        assert!(
            verify_device_response_strict(
                &dr_no_val,
                &transcript,
                &ds.public_jwk,
                Some("2026-06-01T00:00:00Z"),
                Some(&allowed),
            )
            .is_err()
        );

        // 5. extract_x5chain_from_device_response handles single cert and array of certs
        assert_eq!(
            extract_x5chain_from_device_response(&dr_no_val).unwrap()[0].len(),
            1
        );
        assert_eq!(
            extract_x5chain_from_device_response(&dr_valid).unwrap()[0].len(),
            2
        );

        // 6. Expired session rejected
        let mut exp_session = session.clone();
        assert!(matches!(
            exp_session.verify_and_consume(
                holder.did.as_str(),
                &dr_valid,
                &ds.public_jwk,
                1_800_000_001,
                None
            ),
            Err(CoseError::Expired)
        ));

        // 7. Full verify_and_consume_with_iaca_roots succeeds
        let docs = session
            .verify_and_consume_with_iaca_roots(
                holder.did.as_str(),
                &dr_valid,
                &[iaca_der],
                1_780_272_000, // 2026-06-01
                Some("2026-06-01T00:00:00Z"),
            )
            .unwrap();
        assert_eq!(docs.len(), 1);
        assert_eq!(docs[0].issuer_cert_chain_der.len(), 2);

        // 8. cbor_to_json & cose_key_to_p256_jwk edge cases
        assert_eq!(cbor_to_json(&Value::Null), serde_json::Value::Null);
        assert_eq!(cbor_to_json(&Value::Bool(true)), serde_json::json!(true));
        assert_eq!(
            cbor_to_json(&Value::Integer((-42).into())),
            serde_json::json!(-42)
        );
        assert_eq!(cbor_to_json(&Value::Float(1.5)), serde_json::json!(1.5));
        assert_eq!(
            cbor_to_json(&Value::Float(f64::NAN)),
            serde_json::Value::Null
        );
        assert_eq!(
            cbor_to_json(&Value::Bytes(vec![1, 2])),
            serde_json::json!(Base64UrlUnpadded::encode_string(&[1, 2]))
        );
        assert_eq!(
            cbor_to_json(&Value::Array(vec![Value::Integer(1.into())])),
            serde_json::json!([1])
        );
        let mapped = cbor_to_json(&Value::Map(vec![
            (Value::Text("k".into()), Value::Text("v".into())),
            (Value::Integer(1.into()), Value::Bool(false)),
        ]));
        assert_eq!(mapped["k"], serde_json::json!("v"));

        assert!(cose_key_to_p256_jwk(&Value::Null).is_err());
        assert!(cose_key_to_p256_jwk(&Value::Map(vec![])).is_err());
        assert!(matches!(
            cose_key_to_p256_jwk(&Value::Map(vec![(
                Value::Integer(1.into()),
                Value::Integer(1.into())
            )])),
            Err(CoseError::UnsupportedAlg(_))
        ));
        assert!(matches!(
            cose_key_to_p256_jwk(&Value::Map(vec![
                (Value::Integer(1.into()), Value::Integer(2.into())),
                (Value::Integer((-1).into()), Value::Integer(2.into())),
            ])),
            Err(CoseError::UnsupportedAlg(_))
        ));
    }
}
