// SPDX-License-Identifier: MIT OR Apache-2.0
//! ISO/IEC 18013-5 (mdoc / mDL) CBOR verification, OpenID4VP SessionTranscript,
//! and ECDH-ES JWE decryption for native Android/iOS & Relay verifiers.

use crate::cbor::{decode_cbor_exact, encode_cbor};
use crate::cose::{CoseError, verify_es256_jwk};
use aes_gcm::aead::{Aead, KeyInit, Payload};
use aes_gcm::{Aes128Gcm, Aes256Gcm, Nonce};
use base64ct::{Base64UrlUnpadded, Encoding};
use ciborium::Value;
use hkdf::Hkdf;
use p256::ecdh::EphemeralSecret;
use p256::elliptic_curve::Generate;
use p256::elliptic_curve::sec1::{FromSec1Point, ToSec1Point};
use p256::{PublicKey as P256PublicKey, Sec1Point, SecretKey as P256SecretKey};
use rand_core::OsRng;
use send_types::PublicJwk;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::collections::BTreeMap;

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
        let _encrypted_key = parts[1];
        let iv_b64 = parts[2];
        let ciphertext_b64 = parts[3];
        let tag_b64 = parts[4];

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
        let apu = header
            .get("apu")
            .and_then(|v| v.as_str())
            .map(|s| Base64UrlUnpadded::decode_vec(s).unwrap_or_default())
            .unwrap_or_default();
        let apv = header
            .get("apv")
            .and_then(|v| v.as_str())
            .map(|s| Base64UrlUnpadded::decode_vec(s).unwrap_or_default())
            .unwrap_or_default();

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
    rand_core::RngCore::fill_bytes(&mut OsRng, &mut iv);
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
    let Value::Map(unprotected_map) = &arr[1] else {
        return Err(CoseError::Malformed(
            "unprotected header must be map".into(),
        ));
    };
    let payload_bytes = match (&arr[2], detached_payload) {
        (Value::Bytes(b), None) => b.clone(),
        (Value::Null, Some(d)) => d.to_vec(),
        (Value::Bytes(b), Some(_)) => b.clone(),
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
        if let Some(Value::Text(mso_doc_type)) = map_get(&mso_map, "docType")
            && mso_doc_type != doc_type
        {
            return Err(CoseError::Malformed("MSO docType mismatch".into()));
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
}
