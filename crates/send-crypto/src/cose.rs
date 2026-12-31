// SPDX-License-Identifier: MIT OR Apache-2.0
//! COSE_Sign1 (Tag 18), COSE_Encrypt (Tag 96), and KEM registry (X-Wing + ECDH-ES+HKDF-256).
#![allow(deprecated)]

use crate::cbor::{CborError, decode_cbor_exact, encode_cbor};
use base64ct::{Base64UrlUnpadded, Encoding};
use ciborium::Value;
use flate2::Compression;
use flate2::read::DeflateDecoder;
use flate2::write::DeflateEncoder;
use ml_dsa::{
    EncodedSignature as MlDsaEncodedSignature, EncodedVerifyingKey as MlDsaEncodedVerifyingKey,
    Keypair as MlDsaKeypair, MlDsa65, MlDsa87, Seed as MlDsaSeed, Signature as MlDsaSignature,
    SigningKey as MlDsaSigningKey, VerifyingKey as MlDsaVerifyingKey,
};
use ml_kem::{Decapsulate, Encapsulate, Kem, KeyExport, MlKem768, MlKem1024};
use ml_kem::{ml_kem_768, ml_kem_1024};
use p256::ecdh::EphemeralSecret;
use p256::ecdsa::signature::{Signer, Verifier};
use p256::ecdsa::{Signature, SigningKey, VerifyingKey};
use p256::elliptic_curve::Generate;
use p256::elliptic_curve::sec1::{FromSec1Point, ToSec1Point};
use p256::{PublicKey as P256PublicKey, Sec1Point, SecretKey as P256SecretKey};
use send_types::{
    DeliveryPayload, DidJwk, Digest32, EndpointManifest, EnvelopeId, KeySuccessionCert,
    MatrixEndpointBinding, PublicJwk, SignedContactCard, WellKnownSendDescriptor,
};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use sha3::Sha3_256;
use std::io::{Read, Write};
use thiserror::Error;
use x25519_dalek::{PublicKey as X25519PublicKey, StaticSecret as X25519StaticSecret};
use zeroize::{Zeroize, ZeroizeOnDrop};

pub const COSE_SIGN1_TAG: u64 = 18;
pub const COSE_ENCRYPT_TAG: u64 = 96;
pub const COSE_ALG_ES256: i64 = -7;
pub const COSE_ALG_ML_DSA_65: i64 = -49;
pub const COSE_ALG_ML_DSA_87: i64 = -50;
pub const COSE_ALG_A256GCM: i64 = 3;
pub const COSE_ALG_ECDH_ES_HKDF_256: i64 = -29;
pub const COSE_ALG_XWING: i64 = -65537;
pub const COSE_ALG_SLH_DSA_SHA2_128F: i64 = -65538;
pub const COSE_ALG_ML_KEM_1024: i64 = -65542;
pub const COSE_ALG_SLH_DSA_SHAKE_128F: i64 = -65543;
pub const COSE_ALG_SLH_DSA_SHA2_256F: i64 = -65544;
pub const COSE_ALG_SLH_DSA_SHAKE_256F: i64 = -65545;

// IETF draft-connolly-cfrg-xwing-kem §5.2 domain separation label: `\.//^\` (0x5c2e2f2f5e5c)
const XWING_LABEL: &[u8; 6] = b"\\.//^\\";
const XWING_EK_MLKEM_LEN: usize = 1184;
const XWING_CT_MLKEM_LEN: usize = 1088;
const ML_KEM_1024_EK_LEN: usize = 1568;
const ML_KEM_1024_CT_LEN: usize = 1568;
pub const ML_DSA_65_PUBLIC_KEY_BYTES: usize = 1952;
pub const ML_DSA_65_SIGNATURE_BYTES: usize = 3309;
pub const ML_DSA_87_PUBLIC_KEY_BYTES: usize = 2592;
pub const ML_DSA_87_SIGNATURE_BYTES: usize = 4627;

#[derive(Debug, Error)]
pub enum CoseError {
    #[error("CBOR error: {0}")]
    Cbor(#[from] CborError),
    #[error("invalid COSE structure: {0}")]
    Malformed(String),
    #[error("signature verification failed")]
    InvalidSignature,
    #[error("encryption/decryption failed")]
    CryptoFailed,
    #[error("compression/decompression failed: {0}")]
    Compression(String),
    #[error("unsupported algorithm: {0}")]
    UnsupportedAlg(String),
    #[error("manifest error: {0}")]
    Manifest(String),
    #[error("envelope payload expired")]
    Expired,
    #[error("type error: {0}")]
    Type(#[from] send_types::TypeError),
}

pub fn key_hash_from_did(did: &DidJwk) -> Result<send_types::KeyHash, CoseError> {
    let jwk = did.decode_public_jwk()?;
    let canonical = jwk.canonical_json_bytes()?;
    let hash: [u8; 32] = Sha256::digest(&canonical).into();
    Ok(send_types::KeyHash(Digest32::from_bytes(hash)))
}

#[derive(Serialize, Deserialize, Zeroize, ZeroizeOnDrop)]
pub struct Es256SigningKeyPair {
    #[zeroize(skip)]
    pub did: DidJwk,
    #[zeroize(skip)]
    pub public_jwk: PublicJwk,
    secret_bytes: [u8; 32],
}

impl Es256SigningKeyPair {
    pub fn generate() -> Result<Self, CoseError> {
        let sk = SigningKey::generate();
        let secret_bytes: [u8; 32] = sk.to_bytes().into();
        let vk = VerifyingKey::from(&sk);
        let point = vk.to_sec1_point(false);
        let x =
            Base64UrlUnpadded::encode_string(point.x().ok_or(CoseError::CryptoFailed)?.as_slice());
        let y =
            Base64UrlUnpadded::encode_string(point.y().ok_or(CoseError::CryptoFailed)?.as_slice());
        let public_jwk = PublicJwk::Ec {
            crv: "P-256".into(),
            x,
            y,
            kid: None,
        };
        let did = DidJwk::from_public_jwk(&public_jwk)?;
        Ok(Self {
            did,
            public_jwk,
            secret_bytes,
        })
    }

    pub fn sign(&self, msg: &[u8]) -> Result<Vec<u8>, CoseError> {
        let sk = SigningKey::from_slice(&self.secret_bytes).map_err(|_| CoseError::CryptoFailed)?;
        let sig: Signature = sk.sign(msg);
        Ok(sig.to_bytes().to_vec())
    }

    /// Loads an ES256 signing key pair from raw JSON or base64url-encoded JSON.
    /// Accepts either a flat P-256 private JWK (`{kty, crv, x, y, d}`) or the TypeScript
    /// `RelaySigningKeyPair` wrapper (`{did, publicJwk, privateJwk}`).
    pub fn from_private_jwk_json(raw: &str) -> Result<Self, CoseError> {
        let trimmed = raw.trim();
        let decoded_bytes = if trimmed.starts_with('{') {
            trimmed.as_bytes().to_vec()
        } else {
            Base64UrlUnpadded::decode_vec(trimmed).map_err(|_| CoseError::CryptoFailed)?
        };
        let val: serde_json::Value =
            serde_json::from_slice(&decoded_bytes).map_err(|_| CoseError::CryptoFailed)?;
        let jwk = val.get("privateJwk").unwrap_or(&val);
        let kty = jwk.get("kty").and_then(|v| v.as_str()).unwrap_or("");
        let crv = jwk.get("crv").and_then(|v| v.as_str()).unwrap_or("");
        let d_b64 = jwk
            .get("d")
            .and_then(|v| v.as_str())
            .ok_or(CoseError::CryptoFailed)?;
        if kty != "EC" || crv != "P-256" {
            return Err(CoseError::CryptoFailed);
        }
        let mut d_vec =
            Base64UrlUnpadded::decode_vec(d_b64).map_err(|_| CoseError::CryptoFailed)?;
        if d_vec.len() != 32 {
            d_vec.zeroize();
            return Err(CoseError::CryptoFailed);
        }
        let mut secret_bytes = [0u8; 32];
        secret_bytes.copy_from_slice(&d_vec);
        d_vec.zeroize();

        let sk = SigningKey::from_slice(&secret_bytes).map_err(|_| CoseError::CryptoFailed)?;
        let vk = VerifyingKey::from(&sk);
        let point = vk.to_sec1_point(false);
        let x =
            Base64UrlUnpadded::encode_string(point.x().ok_or(CoseError::CryptoFailed)?.as_slice());
        let y =
            Base64UrlUnpadded::encode_string(point.y().ok_or(CoseError::CryptoFailed)?.as_slice());
        if let Some(given_x) = jwk.get("x").and_then(|v| v.as_str())
            && given_x != x
        {
            secret_bytes.zeroize();
            return Err(CoseError::CryptoFailed);
        }
        if let Some(given_y) = jwk.get("y").and_then(|v| v.as_str())
            && given_y != y
        {
            secret_bytes.zeroize();
            return Err(CoseError::CryptoFailed);
        }
        let public_jwk = PublicJwk::Ec {
            crv: "P-256".into(),
            x,
            y,
            kid: None,
        };
        let did = DidJwk::from_public_jwk(&public_jwk)?;
        Ok(Self {
            did,
            public_jwk,
            secret_bytes,
        })
    }

    /// Exports the key pair in the TypeScript-compatible `RelaySigningKeyPair` JSON format.
    pub fn to_relay_signing_key_json(&self) -> Result<String, CoseError> {
        let PublicJwk::Ec { x, y, .. } = &self.public_jwk else {
            return Err(CoseError::CryptoFailed);
        };
        let mut d = Base64UrlUnpadded::encode_string(&self.secret_bytes);
        let payload = serde_json::json!({
            "did": self.did.as_str(),
            "publicJwk": {
                "kty": "EC",
                "crv": "P-256",
                "x": x,
                "y": y,
            },
            "privateJwk": {
                "kty": "EC",
                "crv": "P-256",
                "x": x,
                "y": y,
                "d": d,
            }
        });
        d.zeroize();
        serde_json::to_string(&payload).map_err(|_| CoseError::CryptoFailed)
    }
}

pub trait CoseSigner {
    fn did(&self) -> &DidJwk;
    fn public_jwk(&self) -> &PublicJwk;
    fn cose_alg(&self) -> i64;
    fn alg_name(&self) -> &'static str;
    fn sign_bytes(&self, msg: &[u8]) -> Result<Vec<u8>, CoseError>;
}

impl CoseSigner for Es256SigningKeyPair {
    fn did(&self) -> &DidJwk {
        &self.did
    }

    fn public_jwk(&self) -> &PublicJwk {
        &self.public_jwk
    }

    fn cose_alg(&self) -> i64 {
        COSE_ALG_ES256
    }

    fn alg_name(&self) -> &'static str {
        "ES256"
    }

    fn sign_bytes(&self, msg: &[u8]) -> Result<Vec<u8>, CoseError> {
        self.sign(msg)
    }
}

/// Algorithm-agile signing key pair supporting classical ES256 and FIPS 204 ML-DSA-65 / ML-DSA-87.
/// ML-DSA private keys store the 32-byte FIPS 204 seed per RFC 9964 for bit-for-bit TS/Rust interop.
#[derive(Serialize, Deserialize, Zeroize, ZeroizeOnDrop)]
pub enum SigningKeyPair {
    Es256(Es256SigningKeyPair),
    MlDsa65 {
        #[zeroize(skip)]
        did: DidJwk,
        #[zeroize(skip)]
        public_jwk: PublicJwk,
        seed: [u8; 32],
    },
    MlDsa87 {
        #[zeroize(skip)]
        did: DidJwk,
        #[zeroize(skip)]
        public_jwk: PublicJwk,
        seed: [u8; 32],
    },
}

impl From<Es256SigningKeyPair> for SigningKeyPair {
    fn from(kp: Es256SigningKeyPair) -> Self {
        Self::Es256(kp)
    }
}

impl SigningKeyPair {
    pub fn generate_es256() -> Result<Self, CoseError> {
        Ok(Self::Es256(Es256SigningKeyPair::generate()?))
    }

    pub fn generate_ml_dsa_65() -> Result<Self, CoseError> {
        let mut seed = [0u8; 32];
        getrandom::fill(&mut seed).map_err(|_| CoseError::CryptoFailed)?;
        Self::from_ml_dsa_65_seed(seed)
    }

    pub fn generate_ml_dsa_87() -> Result<Self, CoseError> {
        let mut seed = [0u8; 32];
        getrandom::fill(&mut seed).map_err(|_| CoseError::CryptoFailed)?;
        Self::from_ml_dsa_87_seed(seed)
    }

    pub fn from_ml_dsa_65_seed(seed: [u8; 32]) -> Result<Self, CoseError> {
        let seed_arr: MlDsaSeed = seed.into();
        let sk = MlDsaSigningKey::<MlDsa65>::from_seed(&seed_arr);
        let vk_bytes = sk.verifying_key().encode();
        let public_jwk = PublicJwk::Akp {
            alg: "ML-DSA-65".into(),
            pub_key: Base64UrlUnpadded::encode_string(vk_bytes.as_slice()),
            kid: None,
        };
        let did = DidJwk::from_public_jwk(&public_jwk)?;
        Ok(Self::MlDsa65 {
            did,
            public_jwk,
            seed,
        })
    }

    pub fn from_ml_dsa_87_seed(seed: [u8; 32]) -> Result<Self, CoseError> {
        let seed_arr: MlDsaSeed = seed.into();
        let sk = MlDsaSigningKey::<MlDsa87>::from_seed(&seed_arr);
        let vk_bytes = sk.verifying_key().encode();
        let public_jwk = PublicJwk::Akp {
            alg: "ML-DSA-87".into(),
            pub_key: Base64UrlUnpadded::encode_string(vk_bytes.as_slice()),
            kid: None,
        };
        let did = DidJwk::from_public_jwk(&public_jwk)?;
        Ok(Self::MlDsa87 {
            did,
            public_jwk,
            seed,
        })
    }

    pub fn sign(&self, msg: &[u8]) -> Result<Vec<u8>, CoseError> {
        match self {
            Self::Es256(kp) => kp.sign(msg),
            Self::MlDsa65 { seed, .. } => {
                let seed_arr: MlDsaSeed = (*seed).into();
                let sk = MlDsaSigningKey::<MlDsa65>::from_seed(&seed_arr);
                let sig = sk.sign(msg);
                Ok(sig.encode().as_slice().to_vec())
            }
            Self::MlDsa87 { seed, .. } => {
                let seed_arr: MlDsaSeed = (*seed).into();
                let sk = MlDsaSigningKey::<MlDsa87>::from_seed(&seed_arr);
                let sig = sk.sign(msg);
                Ok(sig.encode().as_slice().to_vec())
            }
        }
    }

    /// Loads an ES256, ML-DSA-65, or ML-DSA-87 signing key pair from raw JSON or base64url JSON.
    pub fn from_private_jwk_json(raw: &str) -> Result<Self, CoseError> {
        let trimmed = raw.trim();
        let decoded_bytes = if trimmed.starts_with('{') {
            trimmed.as_bytes().to_vec()
        } else {
            Base64UrlUnpadded::decode_vec(trimmed).map_err(|_| CoseError::CryptoFailed)?
        };
        let val: serde_json::Value =
            serde_json::from_slice(&decoded_bytes).map_err(|_| CoseError::CryptoFailed)?;
        let jwk = val.get("privateJwk").unwrap_or(&val);
        let kty = jwk.get("kty").and_then(|v| v.as_str()).unwrap_or("");
        if kty == "EC" {
            return Ok(Self::Es256(Es256SigningKeyPair::from_private_jwk_json(
                raw,
            )?));
        }
        if kty == "AKP" {
            let alg = jwk.get("alg").and_then(|v| v.as_str()).unwrap_or("");
            let priv_b64 = jwk
                .get("priv")
                .and_then(|v| v.as_str())
                .ok_or(CoseError::CryptoFailed)?;
            let mut seed_vec =
                Base64UrlUnpadded::decode_vec(priv_b64).map_err(|_| CoseError::CryptoFailed)?;
            if seed_vec.len() != 32 {
                seed_vec.zeroize();
                return Err(CoseError::CryptoFailed);
            }
            let mut seed = [0u8; 32];
            seed.copy_from_slice(&seed_vec);
            seed_vec.zeroize();
            let kp = match alg {
                "ML-DSA-65" => Self::from_ml_dsa_65_seed(seed)?,
                "ML-DSA-87" => Self::from_ml_dsa_87_seed(seed)?,
                _ => return Err(CoseError::UnsupportedAlg(alg.into())),
            };
            if let Some(given_pub) = jwk.get("pub").and_then(|v| v.as_str())
                && let PublicJwk::Akp { pub_key, .. } = kp.public_jwk()
                && given_pub != pub_key
            {
                return Err(CoseError::CryptoFailed);
            }
            return Ok(kp);
        }
        Err(CoseError::UnsupportedAlg(format!("unsupported kty {kty}")))
    }

    pub fn to_relay_signing_key_json(&self) -> Result<String, CoseError> {
        match self {
            Self::Es256(kp) => kp.to_relay_signing_key_json(),
            Self::MlDsa65 {
                did,
                public_jwk,
                seed,
            }
            | Self::MlDsa87 {
                did,
                public_jwk,
                seed,
            } => {
                let PublicJwk::Akp { alg, pub_key, .. } = public_jwk else {
                    return Err(CoseError::CryptoFailed);
                };
                let mut priv_b64 = Base64UrlUnpadded::encode_string(seed);
                let payload = serde_json::json!({
                    "did": did.as_str(),
                    "publicJwk": {
                        "kty": "AKP",
                        "alg": alg,
                        "pub": pub_key,
                    },
                    "privateJwk": {
                        "kty": "AKP",
                        "alg": alg,
                        "pub": pub_key,
                        "priv": priv_b64,
                    }
                });
                priv_b64.zeroize();
                serde_json::to_string(&payload).map_err(|_| CoseError::CryptoFailed)
            }
        }
    }
}

impl CoseSigner for SigningKeyPair {
    fn did(&self) -> &DidJwk {
        match self {
            Self::Es256(kp) => &kp.did,
            Self::MlDsa65 { did, .. } | Self::MlDsa87 { did, .. } => did,
        }
    }

    fn public_jwk(&self) -> &PublicJwk {
        match self {
            Self::Es256(kp) => &kp.public_jwk,
            Self::MlDsa65 { public_jwk, .. } | Self::MlDsa87 { public_jwk, .. } => public_jwk,
        }
    }

    fn cose_alg(&self) -> i64 {
        match self {
            Self::Es256(_) => COSE_ALG_ES256,
            Self::MlDsa65 { .. } => COSE_ALG_ML_DSA_65,
            Self::MlDsa87 { .. } => COSE_ALG_ML_DSA_87,
        }
    }

    fn alg_name(&self) -> &'static str {
        match self {
            Self::Es256(_) => "ES256",
            Self::MlDsa65 { .. } => "ML-DSA-65",
            Self::MlDsa87 { .. } => "ML-DSA-87",
        }
    }

    fn sign_bytes(&self, msg: &[u8]) -> Result<Vec<u8>, CoseError> {
        self.sign(msg)
    }
}

pub fn verify_es256_jwk(jwk: &PublicJwk, msg: &[u8], sig_bytes: &[u8]) -> Result<(), CoseError> {
    let PublicJwk::Ec { crv, x, y, .. } = jwk else {
        return Err(CoseError::UnsupportedAlg("expected EC P-256 key".into()));
    };
    if crv != "P-256" {
        return Err(CoseError::UnsupportedAlg(format!(
            "unsupported curve {crv}"
        )));
    }
    let xb = Base64UrlUnpadded::decode_vec(x).map_err(|_| CoseError::InvalidSignature)?;
    let yb = Base64UrlUnpadded::decode_vec(y).map_err(|_| CoseError::InvalidSignature)?;
    if xb.len() != 32 || yb.len() != 32 {
        return Err(CoseError::InvalidSignature);
    }
    let mut uncompressed = [0u8; 65];
    uncompressed[0] = 0x04;
    uncompressed[1..33].copy_from_slice(&xb);
    uncompressed[33..65].copy_from_slice(&yb);
    let point = Sec1Point::from_bytes(uncompressed).map_err(|_| CoseError::InvalidSignature)?;
    let vk = VerifyingKey::from_sec1_point(&point).map_err(|_| CoseError::InvalidSignature)?;
    let sig = Signature::from_slice(sig_bytes).map_err(|_| CoseError::InvalidSignature)?;
    vk.verify(msg, &sig)
        .map_err(|_| CoseError::InvalidSignature)
}

pub fn verify_ml_dsa_65_jwk(
    jwk: &PublicJwk,
    msg: &[u8],
    sig_bytes: &[u8],
) -> Result<(), CoseError> {
    let PublicJwk::Akp { alg, pub_key, .. } = jwk else {
        return Err(CoseError::UnsupportedAlg(
            "expected AKP ML-DSA-65 key".into(),
        ));
    };
    if alg != "ML-DSA-65" {
        return Err(CoseError::UnsupportedAlg(format!(
            "expected ML-DSA-65, got {alg}"
        )));
    }
    let pk_bytes =
        Base64UrlUnpadded::decode_vec(pub_key).map_err(|_| CoseError::InvalidSignature)?;
    if pk_bytes.len() != ML_DSA_65_PUBLIC_KEY_BYTES || sig_bytes.len() != ML_DSA_65_SIGNATURE_BYTES
    {
        return Err(CoseError::InvalidSignature);
    }
    let enc_vk: MlDsaEncodedVerifyingKey<MlDsa65> = pk_bytes
        .as_slice()
        .try_into()
        .map_err(|_| CoseError::InvalidSignature)?;
    let vk = MlDsaVerifyingKey::<MlDsa65>::decode(&enc_vk);
    let enc_sig: MlDsaEncodedSignature<MlDsa65> = sig_bytes
        .try_into()
        .map_err(|_| CoseError::InvalidSignature)?;
    let sig = MlDsaSignature::<MlDsa65>::decode(&enc_sig).ok_or(CoseError::InvalidSignature)?;
    if vk.verify_with_context(msg, &[], &sig) {
        Ok(())
    } else {
        Err(CoseError::InvalidSignature)
    }
}

pub fn verify_ml_dsa_87_jwk(
    jwk: &PublicJwk,
    msg: &[u8],
    sig_bytes: &[u8],
) -> Result<(), CoseError> {
    let PublicJwk::Akp { alg, pub_key, .. } = jwk else {
        return Err(CoseError::UnsupportedAlg(
            "expected AKP ML-DSA-87 key".into(),
        ));
    };
    if alg != "ML-DSA-87" {
        return Err(CoseError::UnsupportedAlg(format!(
            "expected ML-DSA-87, got {alg}"
        )));
    }
    let pk_bytes =
        Base64UrlUnpadded::decode_vec(pub_key).map_err(|_| CoseError::InvalidSignature)?;
    if pk_bytes.len() != ML_DSA_87_PUBLIC_KEY_BYTES || sig_bytes.len() != ML_DSA_87_SIGNATURE_BYTES
    {
        return Err(CoseError::InvalidSignature);
    }
    let enc_vk: MlDsaEncodedVerifyingKey<MlDsa87> = pk_bytes
        .as_slice()
        .try_into()
        .map_err(|_| CoseError::InvalidSignature)?;
    let vk = MlDsaVerifyingKey::<MlDsa87>::decode(&enc_vk);
    let enc_sig: MlDsaEncodedSignature<MlDsa87> = sig_bytes
        .try_into()
        .map_err(|_| CoseError::InvalidSignature)?;
    let sig = MlDsaSignature::<MlDsa87>::decode(&enc_sig).ok_or(CoseError::InvalidSignature)?;
    if vk.verify_with_context(msg, &[], &sig) {
        Ok(())
    } else {
        Err(CoseError::InvalidSignature)
    }
}

pub fn verify_slh_dsa_jwk(
    jwk: &PublicJwk,
    cose_alg: i64,
    msg: &[u8],
    sig_bytes: &[u8],
) -> Result<(), CoseError> {
    let expected_alg = match cose_alg {
        COSE_ALG_SLH_DSA_SHA2_128F => "SLH-DSA-SHA2-128f",
        COSE_ALG_SLH_DSA_SHAKE_128F => "SLH-DSA-SHAKE-128f",
        COSE_ALG_SLH_DSA_SHA2_256F => "SLH-DSA-SHA2-256f",
        COSE_ALG_SLH_DSA_SHAKE_256F => "SLH-DSA-SHAKE-256f",
        other => return Err(CoseError::UnsupportedAlg(format!("alg {other}"))),
    };
    let PublicJwk::Akp { alg, pub_key, .. } = jwk else {
        return Err(CoseError::UnsupportedAlg(format!(
            "expected AKP {expected_alg} JWK"
        )));
    };
    if alg != expected_alg {
        return Err(CoseError::UnsupportedAlg(format!(
            "expected {expected_alg}, got {alg}"
        )));
    }
    let pk_bytes =
        Base64UrlUnpadded::decode_vec(pub_key).map_err(|_| CoseError::InvalidSignature)?;
    let ok = match cose_alg {
        COSE_ALG_SLH_DSA_SHA2_128F => {
            crate::agility::SlhDsaSha2_128fKeyPair::verify(&pk_bytes, msg, sig_bytes)
        }
        COSE_ALG_SLH_DSA_SHAKE_128F => {
            crate::agility::SlhDsaShake128fKeyPair::verify(&pk_bytes, msg, sig_bytes)
        }
        COSE_ALG_SLH_DSA_SHA2_256F => {
            crate::agility::SlhDsaSha2_256fKeyPair::verify(&pk_bytes, msg, sig_bytes)
        }
        COSE_ALG_SLH_DSA_SHAKE_256F => {
            crate::agility::SlhDsaShake256fKeyPair::verify(&pk_bytes, msg, sig_bytes)
        }
        _ => return Err(CoseError::UnsupportedAlg(format!("alg {cose_alg}"))),
    }
    .map_err(|_| CoseError::InvalidSignature)?;
    if ok {
        Ok(())
    } else {
        Err(CoseError::InvalidSignature)
    }
}

pub fn verify_signature_for_jwk(
    jwk: &PublicJwk,
    cose_alg: i64,
    msg: &[u8],
    sig_bytes: &[u8],
) -> Result<(), CoseError> {
    match cose_alg {
        COSE_ALG_ES256 => verify_es256_jwk(jwk, msg, sig_bytes),
        COSE_ALG_ML_DSA_65 => verify_ml_dsa_65_jwk(jwk, msg, sig_bytes),
        COSE_ALG_ML_DSA_87 => verify_ml_dsa_87_jwk(jwk, msg, sig_bytes),
        COSE_ALG_SLH_DSA_SHA2_128F
        | COSE_ALG_SLH_DSA_SHAKE_128F
        | COSE_ALG_SLH_DSA_SHA2_256F
        | COSE_ALG_SLH_DSA_SHAKE_256F => verify_slh_dsa_jwk(jwk, cose_alg, msg, sig_bytes),
        other => Err(CoseError::UnsupportedAlg(format!("alg {other}"))),
    }
}

#[derive(Serialize, Deserialize, Zeroize, ZeroizeOnDrop)]
pub enum EncryptionPrivateKey {
    MlKem1024 {
        #[zeroize(skip)]
        id: String,
        #[zeroize(skip)]
        public_jwk: PublicJwk,
        dk_mlkem: Vec<u8>,
    },
    XWing {
        #[zeroize(skip)]
        id: String,
        #[zeroize(skip)]
        public_jwk: PublicJwk,
        dk_mlkem: Vec<u8>,
        sk_x25519: [u8; 32],
        pk_x25519: [u8; 32],
    },
    EcdhP256 {
        #[zeroize(skip)]
        id: String,
        #[zeroize(skip)]
        public_jwk: PublicJwk,
        secret_bytes: [u8; 32],
    },
}

impl EncryptionPrivateKey {
    pub fn generate_ml_kem_1024(id: impl Into<String>) -> Self {
        let id = id.into();
        let (dk, ek) = MlKem1024::generate_keypair();
        let ek_bytes = ek.to_bytes();
        let public_jwk = PublicJwk::Akp {
            alg: "ML-KEM-1024".into(),
            pub_key: Base64UrlUnpadded::encode_string(ek_bytes.as_slice()),
            kid: Some(id.clone()),
        };
        Self::MlKem1024 {
            id,
            public_jwk,
            dk_mlkem: dk.to_bytes().as_slice().to_vec(),
        }
    }

    pub fn generate_xwing(id: impl Into<String>) -> Self {
        let id = id.into();
        let (dk, ek) = MlKem768::generate_keypair();
        let sk_x = X25519StaticSecret::random();
        let pk_x = X25519PublicKey::from(&sk_x);
        let ek_bytes = ek.to_bytes();
        let mut pub_combined = Vec::with_capacity(XWING_EK_MLKEM_LEN + 32);
        pub_combined.extend_from_slice(ek_bytes.as_slice());
        pub_combined.extend_from_slice(pk_x.as_bytes());
        let public_jwk = PublicJwk::Akp {
            alg: "X-Wing".into(),
            pub_key: Base64UrlUnpadded::encode_string(&pub_combined),
            kid: Some(id.clone()),
        };
        Self::XWing {
            id,
            public_jwk,
            dk_mlkem: dk.to_bytes().as_slice().to_vec(),
            sk_x25519: sk_x.to_bytes(),
            pk_x25519: *pk_x.as_bytes(),
        }
    }

    pub fn generate_p256(id: impl Into<String>) -> Result<Self, CoseError> {
        let id = id.into();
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
            kid: Some(id.clone()),
        };
        Ok(Self::EcdhP256 {
            id,
            public_jwk,
            secret_bytes: sk.to_bytes().into(),
        })
    }

    pub fn id(&self) -> &str {
        match self {
            Self::MlKem1024 { id, .. } | Self::XWing { id, .. } | Self::EcdhP256 { id, .. } => id,
        }
    }

    pub fn alg_name(&self) -> &'static str {
        match self {
            Self::MlKem1024 { .. } => "ML-KEM-1024",
            Self::XWing { .. } => "X-Wing",
            Self::EcdhP256 { .. } => "ECDH-ES+HKDF-256",
        }
    }

    pub fn public_jwk(&self) -> &PublicJwk {
        match self {
            Self::MlKem1024 { public_jwk, .. }
            | Self::XWing { public_jwk, .. }
            | Self::EcdhP256 { public_jwk, .. } => public_jwk,
        }
    }
}

fn xwing_combine(ss_m: &[u8], ss_x: &[u8], ct_x: &[u8], pk_x: &[u8]) -> [u8; 32] {
    let mut hasher = Sha3_256::new();
    hasher.update(ss_m);
    hasher.update(ss_x);
    hasher.update(ct_x);
    hasher.update(pk_x);
    hasher.update(XWING_LABEL);
    hasher.finalize().into()
}

fn encapsulate_for_jwk(jwk: &PublicJwk) -> Result<(i64, Value, [u8; 32]), CoseError> {
    match jwk {
        PublicJwk::Akp { alg, pub_key, .. } if alg == "ML-KEM-1024" => {
            let raw =
                Base64UrlUnpadded::decode_vec(pub_key).map_err(|_| CoseError::CryptoFailed)?;
            if raw.len() != ML_KEM_1024_EK_LEN {
                return Err(CoseError::Malformed(
                    "invalid ML-KEM-1024 public key length".into(),
                ));
            }
            let ek_arr: ml_kem::Key<ml_kem_1024::EncapsulationKey> = raw
                .as_slice()
                .try_into()
                .map_err(|_| CoseError::CryptoFailed)?;
            let ek =
                ml_kem_1024::EncapsulationKey::new(&ek_arr).map_err(|_| CoseError::CryptoFailed)?;
            let (ct_m, ss_m) = ek.encapsulate();
            let mut ss = [0u8; 32];
            ss.copy_from_slice(ss_m.as_slice());
            Ok((
                COSE_ALG_ML_KEM_1024,
                Value::Bytes(ct_m.as_slice().to_vec()),
                ss,
            ))
        }
        PublicJwk::Akp { alg, pub_key, .. } if alg == "X-Wing" => {
            let raw =
                Base64UrlUnpadded::decode_vec(pub_key).map_err(|_| CoseError::CryptoFailed)?;
            if raw.len() != XWING_EK_MLKEM_LEN + 32 {
                return Err(CoseError::Malformed(
                    "invalid X-Wing public key length".into(),
                ));
            }
            let ek_arr: ml_kem::Key<ml_kem_768::EncapsulationKey> = raw[..XWING_EK_MLKEM_LEN]
                .try_into()
                .map_err(|_| CoseError::CryptoFailed)?;
            let ek =
                ml_kem_768::EncapsulationKey::new(&ek_arr).map_err(|_| CoseError::CryptoFailed)?;
            let (ct_m, ss_m) = ek.encapsulate();

            let pk_x_bytes: [u8; 32] = raw[XWING_EK_MLKEM_LEN..]
                .try_into()
                .map_err(|_| CoseError::CryptoFailed)?;
            let pk_x = X25519PublicKey::from(pk_x_bytes);
            let eph_x = X25519StaticSecret::random();
            let ct_x = X25519PublicKey::from(&eph_x);
            let ss_x = eph_x.diffie_hellman(&pk_x);

            let ss = xwing_combine(
                ss_m.as_slice(),
                ss_x.as_bytes(),
                ct_x.as_bytes(),
                &pk_x_bytes,
            );
            let mut ct = Vec::with_capacity(XWING_CT_MLKEM_LEN + 32);
            ct.extend_from_slice(ct_m.as_slice());
            ct.extend_from_slice(ct_x.as_bytes());
            Ok((COSE_ALG_XWING, Value::Bytes(ct), ss))
        }
        PublicJwk::Ec { crv, x, y, .. } if crv == "P-256" => {
            let xb = Base64UrlUnpadded::decode_vec(x).map_err(|_| CoseError::CryptoFailed)?;
            let yb = Base64UrlUnpadded::decode_vec(y).map_err(|_| CoseError::CryptoFailed)?;
            if xb.len() != 32 || yb.len() != 32 {
                return Err(CoseError::CryptoFailed);
            }
            let mut uncompressed = [0u8; 65];
            uncompressed[0] = 0x04;
            uncompressed[1..33].copy_from_slice(&xb);
            uncompressed[33..65].copy_from_slice(&yb);
            let point = Sec1Point::from_bytes(uncompressed).map_err(|_| CoseError::CryptoFailed)?;
            let recip_pk = P256PublicKey::from_sec1_point(&point)
                .into_option()
                .ok_or(CoseError::CryptoFailed)?;
            let eph = EphemeralSecret::generate();
            let eph_pk = P256PublicKey::from(&eph);
            let shared = eph.diffie_hellman(&recip_pk);
            let mut ss = [0u8; 32];
            ss.copy_from_slice(shared.raw_secret_bytes().as_slice());
            let eph_point = eph_pk.to_sec1_point(false);
            let eph_x = eph_point
                .x()
                .ok_or(CoseError::CryptoFailed)?
                .as_slice()
                .to_vec();
            let eph_y = eph_point
                .y()
                .ok_or(CoseError::CryptoFailed)?
                .as_slice()
                .to_vec();
            let cose_key = Value::Map(vec![
                (Value::Integer(1.into()), Value::Integer(2.into())), // kty: EC2
                (Value::Integer((-1).into()), Value::Integer(1.into())), // crv: P-256
                (Value::Integer((-2).into()), Value::Bytes(eph_x)),
                (Value::Integer((-3).into()), Value::Bytes(eph_y)),
            ]);
            Ok((COSE_ALG_ECDH_ES_HKDF_256, cose_key, ss))
        }
        _ => Err(CoseError::UnsupportedAlg(
            "unsupported recipient key".into(),
        )),
    }
}

fn decapsulate_with_key(
    priv_key: &EncryptionPrivateKey,
    alg: i64,
    key_header: &Value,
) -> Result<[u8; 32], CoseError> {
    match (priv_key, alg) {
        (EncryptionPrivateKey::MlKem1024 { dk_mlkem, .. }, COSE_ALG_ML_KEM_1024) => {
            let Value::Bytes(ct) = key_header else {
                return Err(CoseError::CryptoFailed);
            };
            if ct.len() != ML_KEM_1024_CT_LEN {
                return Err(CoseError::CryptoFailed);
            }
            let seed: ml_kem::Seed = dk_mlkem
                .as_slice()
                .try_into()
                .map_err(|_| CoseError::CryptoFailed)?;
            let dk = ml_kem_1024::DecapsulationKey::from_seed(seed);
            let ct_m: ml_kem_1024::Ciphertext = ct
                .as_slice()
                .try_into()
                .map_err(|_| CoseError::CryptoFailed)?;
            let ss_m = dk.decapsulate(&ct_m);
            let mut ss = [0u8; 32];
            ss.copy_from_slice(ss_m.as_slice());
            Ok(ss)
        }
        (
            EncryptionPrivateKey::XWing {
                dk_mlkem,
                sk_x25519,
                pk_x25519,
                ..
            },
            COSE_ALG_XWING,
        ) => {
            let Value::Bytes(ct) = key_header else {
                return Err(CoseError::CryptoFailed);
            };
            if ct.len() != XWING_CT_MLKEM_LEN + 32 {
                return Err(CoseError::CryptoFailed);
            }
            let seed: ml_kem::Seed = dk_mlkem
                .as_slice()
                .try_into()
                .map_err(|_| CoseError::CryptoFailed)?;
            let dk = ml_kem_768::DecapsulationKey::from_seed(seed);
            let ct_m: ml_kem_768::Ciphertext = ct[..XWING_CT_MLKEM_LEN]
                .try_into()
                .map_err(|_| CoseError::CryptoFailed)?;
            let ss_m = dk.decapsulate(&ct_m);

            let ct_x_bytes: [u8; 32] = ct[XWING_CT_MLKEM_LEN..]
                .try_into()
                .map_err(|_| CoseError::CryptoFailed)?;
            let ct_x = X25519PublicKey::from(ct_x_bytes);
            let sk_x = X25519StaticSecret::from(*sk_x25519);
            let ss_x = sk_x.diffie_hellman(&ct_x);

            Ok(xwing_combine(
                ss_m.as_slice(),
                ss_x.as_bytes(),
                &ct_x_bytes,
                pk_x25519,
            ))
        }
        (EncryptionPrivateKey::EcdhP256 { secret_bytes, .. }, COSE_ALG_ECDH_ES_HKDF_256) => {
            let point = match key_header {
                Value::Map(m) => {
                    let x = m.iter().find_map(|(k, v)| match (k, v) {
                        (Value::Integer(i), Value::Bytes(b)) if i128::from(*i) == -2 => Some(b),
                        _ => None,
                    });
                    let y = m.iter().find_map(|(k, v)| match (k, v) {
                        (Value::Integer(i), Value::Bytes(b)) if i128::from(*i) == -3 => Some(b),
                        _ => None,
                    });
                    let (Some(xb), Some(yb)) = (x, y) else {
                        return Err(CoseError::CryptoFailed);
                    };
                    if xb.len() != 32 || yb.len() != 32 {
                        return Err(CoseError::CryptoFailed);
                    }
                    let mut uncompressed = [0u8; 65];
                    uncompressed[0] = 0x04;
                    uncompressed[1..33].copy_from_slice(xb);
                    uncompressed[33..65].copy_from_slice(yb);
                    Sec1Point::from_bytes(uncompressed).map_err(|_| CoseError::CryptoFailed)?
                }
                Value::Bytes(raw) => {
                    Sec1Point::from_bytes(raw).map_err(|_| CoseError::CryptoFailed)?
                }
                _ => return Err(CoseError::CryptoFailed),
            };
            let eph_pk = P256PublicKey::from_sec1_point(&point)
                .into_option()
                .ok_or(CoseError::CryptoFailed)?;
            let sk =
                P256SecretKey::from_slice(secret_bytes).map_err(|_| CoseError::CryptoFailed)?;
            let shared = p256::ecdh::diffie_hellman(sk.to_nonzero_scalar(), eph_pk.as_affine());
            let mut ss = [0u8; 32];
            ss.copy_from_slice(shared.raw_secret_bytes().as_slice());
            Ok(ss)
        }
        _ => Err(CoseError::CryptoFailed),
    }
}

pub fn sign_cose_sign1<S: CoseSigner + ?Sized>(
    payload: &[u8],
    signer: &S,
    kid: &str,
    external_aad: &[u8],
    unprotected_entries: Vec<(Value, Value)>,
) -> Result<Vec<u8>, CoseError> {
    let mut prot_entries = vec![(
        Value::Integer(1.into()),
        Value::Integer(signer.cose_alg().into()),
    )];
    if !kid.is_empty() {
        prot_entries.push((
            Value::Integer(4.into()),
            Value::Bytes(kid.as_bytes().to_vec()),
        ));
    }
    let protected_bytes = encode_cbor(&Value::Map(prot_entries))?;
    let sig_structure = encode_cbor(&Value::Array(vec![
        Value::Text("Signature1".into()),
        Value::Bytes(protected_bytes.clone()),
        Value::Bytes(external_aad.to_vec()),
        Value::Bytes(payload.to_vec()),
    ]))?;
    let sig = signer.sign_bytes(&sig_structure)?;
    let tagged = Value::Tag(
        COSE_SIGN1_TAG,
        Box::new(Value::Array(vec![
            Value::Bytes(protected_bytes),
            Value::Map(unprotected_entries),
            Value::Bytes(payload.to_vec()),
            Value::Bytes(sig),
        ])),
    );
    Ok(encode_cbor(&tagged)?)
}

pub struct VerifiedCoseSign1 {
    pub payload: Vec<u8>,
    pub alg: i64,
    pub kid: Option<String>,
    pub unprotected: Vec<(Value, Value)>,
}

pub fn verify_cose_sign1(
    cose_bytes: &[u8],
    public_jwk: &PublicJwk,
    external_aad: &[u8],
) -> Result<VerifiedCoseSign1, CoseError> {
    let val = decode_cbor_exact(cose_bytes)?;
    let Value::Tag(COSE_SIGN1_TAG, inner) = val else {
        return Err(CoseError::Malformed("expected COSE_Sign1 tag 18".into()));
    };
    let Value::Array(mut arr) = *inner else {
        return Err(CoseError::Malformed("expected COSE_Sign1 array".into()));
    };
    if arr.len() != 4 {
        return Err(CoseError::Malformed(
            "COSE_Sign1 must have 4 elements".into(),
        ));
    }
    let sig = match arr.pop().unwrap() {
        Value::Bytes(b) => b,
        _ => return Err(CoseError::Malformed("invalid signature".into())),
    };
    let payload = match arr.pop().unwrap() {
        Value::Bytes(b) => b,
        _ => return Err(CoseError::Malformed("invalid payload".into())),
    };
    let unprotected = match arr.pop().unwrap() {
        Value::Map(m) => m,
        _ => return Err(CoseError::Malformed("invalid unprotected header".into())),
    };
    let protected_bytes = match arr.pop().unwrap() {
        Value::Bytes(b) => b,
        _ => return Err(CoseError::Malformed("invalid protected header".into())),
    };

    let Value::Map(pmap) = decode_cbor_exact(&protected_bytes)? else {
        return Err(CoseError::Malformed("protected header must be map".into()));
    };
    let alg = pmap
        .iter()
        .find(|(k, _)| k == &Value::Integer(1.into()))
        .and_then(|(_, v)| v.as_integer())
        .map(i128::from)
        .ok_or_else(|| CoseError::Malformed("missing alg".into()))?;
    let alg_i64 =
        i64::try_from(alg).map_err(|_| CoseError::UnsupportedAlg(format!("alg {alg}")))?;
    let kid = pmap
        .iter()
        .find(|(k, _)| k == &Value::Integer(4.into()))
        .and_then(|(_, v)| match v {
            Value::Bytes(b) => String::from_utf8(b.clone()).ok(),
            Value::Text(s) => Some(s.clone()),
            _ => None,
        });

    let sig_structure = encode_cbor(&Value::Array(vec![
        Value::Text("Signature1".into()),
        Value::Bytes(protected_bytes),
        Value::Bytes(external_aad.to_vec()),
        Value::Bytes(payload.clone()),
    ]))?;
    verify_signature_for_jwk(public_jwk, alg_i64, &sig_structure, &sig)?;
    Ok(VerifiedCoseSign1 {
        payload,
        alg: alg_i64,
        kid,
        unprotected,
    })
}

fn build_external_aad(
    sender_did: &DidJwk,
    recipient_did: &DidJwk,
    doc_id: &str,
    content_type: &str,
    doc_sha256: Option<&str>,
    call_id: Option<&str>,
) -> Result<Vec<u8>, CoseError> {
    let mut fields = vec![
        Value::Text("sorane.delivery.v2".into()),
        Value::Text(sender_did.as_str().into()),
        Value::Text(recipient_did.as_str().into()),
        Value::Text(doc_id.into()),
        Value::Text(content_type.into()),
        Value::Text(doc_sha256.unwrap_or("").into()),
    ];
    if let Some(cid) = call_id {
        fields.push(Value::Text(cid.into()));
    }
    Ok(encode_cbor(&Value::Array(fields))?)
}

/// Delegated signing context for sealing a delivery envelope on behalf of a Principal (Profile E).
pub struct DelegatedSigner<'a> {
    pub principal_did: &'a DidJwk,
    pub signing_key: &'a dyn CoseSigner,
    /// Manifest signing subkey id (e.g. `"#agent-1"` or full `"did:jwk:...#agent-1"`).
    pub signing_key_id: &'a str,
}

/// Options for sealing a delivery envelope with explicit out-of-band AAD bindings (`doc_sha256`, `call_id`).
pub struct SealEnvelopeOptions<'a> {
    pub doc_sha256: Option<&'a str>,
    pub call_id: Option<&'a str>,
    pub now_sec: u64,
    pub agility_policy: Option<&'a crate::agility::AgilityPolicy>,
}

impl<'a> SealEnvelopeOptions<'a> {
    pub fn new(now_sec: u64) -> Self {
        Self {
            doc_sha256: None,
            call_id: None,
            now_sec,
            agility_policy: None,
        }
    }
}

fn select_best_aead(
    manifest: &EndpointManifest,
    policy: &crate::agility::AgilityPolicy,
) -> Result<crate::agility::AeadAlg, CoseError> {
    let default_aeads = vec!["AES-256-GCM".to_owned()];
    let candidates = manifest
        .crypto_capabilities
        .as_ref()
        .and_then(|c| c.aead.as_ref())
        .filter(|v| !v.is_empty())
        .unwrap_or(&default_aeads);
    let mut fallback = None;
    for name in candidates {
        let Some(alg) = crate::agility::AeadAlg::from_name(name) else {
            continue;
        };
        let st = policy.effective_algorithm_state(name);
        if st == crate::agility::LifecycleState::Preferred {
            return Ok(alg);
        }
        if st == crate::agility::LifecycleState::Allowed && fallback.is_none() {
            fallback = Some(alg);
        }
    }
    fallback.ok_or_else(|| {
        CoseError::UnsupportedAlg(
            "no permitted AEAD algorithm in recipient manifest capabilities".into(),
        )
    })
}

fn select_best_kdf(
    manifest: &EndpointManifest,
    policy: &crate::agility::AgilityPolicy,
) -> Result<crate::agility::KdfAlg, CoseError> {
    let default_kdfs = vec!["hkdf-sha256".to_owned()];
    let candidates = manifest
        .crypto_capabilities
        .as_ref()
        .and_then(|c| c.kdf.as_ref())
        .filter(|v| !v.is_empty())
        .unwrap_or(&default_kdfs);
    let mut fallback = None;
    for name in candidates {
        let Some(alg) = crate::agility::KdfAlg::from_name(name) else {
            continue;
        };
        let st = policy.effective_algorithm_state(name);
        if st == crate::agility::LifecycleState::Preferred {
            return Ok(alg);
        }
        if st == crate::agility::LifecycleState::Allowed && fallback.is_none() {
            fallback = Some(alg);
        }
    }
    fallback.ok_or_else(|| {
        CoseError::UnsupportedAlg(
            "no permitted KDF algorithm in recipient manifest capabilities".into(),
        )
    })
}

fn signing_alg_name_from_cose_alg(alg: i64) -> Option<&'static str> {
    match alg {
        COSE_ALG_ES256 => Some("ES256"),
        COSE_ALG_ML_DSA_65 => Some("ML-DSA-65"),
        COSE_ALG_ML_DSA_87 => Some("ML-DSA-87"),
        COSE_ALG_SLH_DSA_SHA2_128F => Some("SLH-DSA-SHA2-128f"),
        COSE_ALG_SLH_DSA_SHAKE_128F => Some("SLH-DSA-SHAKE-128f"),
        COSE_ALG_SLH_DSA_SHA2_256F => Some("SLH-DSA-SHA2-256f"),
        COSE_ALG_SLH_DSA_SHAKE_256F => Some("SLH-DSA-SHAKE-256f"),
        -65539 => Some("FN-DSA-512"),
        _ => None,
    }
}

fn kem_alg_name_from_cose_alg(alg: i64) -> Option<&'static str> {
    match alg {
        COSE_ALG_ML_KEM_1024 => Some("ML-KEM-1024"),
        COSE_ALG_XWING => Some("X-Wing"),
        COSE_ALG_ECDH_ES_HKDF_256 => Some("ECDH-ES+HKDF-256"),
        _ => None,
    }
}

pub fn seal_delivery_envelope_with_options<S: CoseSigner + ?Sized>(
    sender: &S,
    recipient_manifest: &EndpointManifest,
    doc_id: &str,
    content_type: &str,
    payload: &DeliveryPayload,
    opts: &SealEnvelopeOptions<'_>,
) -> Result<(EnvelopeId, Vec<u8>), CoseError> {
    let root_kid = format!("{}#root", sender.did());
    seal_delivery_envelope_inner(
        sender.did(),
        sender,
        &root_kid,
        recipient_manifest,
        doc_id,
        content_type,
        payload,
        opts.doc_sha256,
        opts.call_id,
        opts.now_sec,
        opts.agility_policy,
    )
}

#[allow(clippy::too_many_arguments)]
pub fn seal_delivery_envelope_with_signer(
    signer: &DelegatedSigner<'_>,
    recipient_manifest: &EndpointManifest,
    doc_id: &str,
    content_type: &str,
    payload: &DeliveryPayload,
    doc_sha256: Option<&str>,
    now_sec: u64,
) -> Result<(EnvelopeId, Vec<u8>), CoseError> {
    let full_kid = if signer
        .signing_key_id
        .starts_with(signer.principal_did.as_str())
    {
        signer.signing_key_id.to_string()
    } else {
        format!("{}{}", signer.principal_did, signer.signing_key_id)
    };
    seal_delivery_envelope_inner(
        signer.principal_did,
        signer.signing_key,
        &full_kid,
        recipient_manifest,
        doc_id,
        content_type,
        payload,
        doc_sha256,
        None,
        now_sec,
        None,
    )
}

pub fn seal_delivery_envelope<S: CoseSigner + ?Sized>(
    sender: &S,
    recipient_manifest: &EndpointManifest,
    doc_id: &str,
    content_type: &str,
    payload: &DeliveryPayload,
    doc_sha256: Option<&str>,
    now_sec: u64,
) -> Result<(EnvelopeId, Vec<u8>), CoseError> {
    let root_kid = format!("{}#root", sender.did());
    seal_delivery_envelope_inner(
        sender.did(),
        sender,
        &root_kid,
        recipient_manifest,
        doc_id,
        content_type,
        payload,
        doc_sha256,
        None,
        now_sec,
        None,
    )
}

pub fn seal_procedure_response<S: CoseSigner + ?Sized>(
    sender: &S,
    recipient_manifest: &EndpointManifest,
    entry_id: &str,
    payload: &serde_json::Value,
    now_sec: u64,
) -> Result<(EnvelopeId, Vec<u8>), CoseError> {
    seal_delivery_envelope_inner(
        sender.did(),
        sender,
        &format!("{}#root", sender.did()),
        recipient_manifest,
        entry_id,
        "application/vnd.sorane.spot-v2+json",
        payload,
        None,
        None,
        now_sec,
        None,
    )
}

#[allow(clippy::too_many_arguments)]
fn seal_delivery_envelope_inner<S: CoseSigner + ?Sized>(
    sender_did: &DidJwk,
    signing_key: &S,
    kid: &str,
    recipient_manifest: &EndpointManifest,
    doc_id: &str,
    content_type: &str,
    payload: &impl Serialize,
    doc_sha256: Option<&str>,
    call_id: Option<&str>,
    now_sec: u64,
    agility_policy: Option<&crate::agility::AgilityPolicy>,
) -> Result<(EnvelopeId, Vec<u8>), CoseError> {
    verify_signed_manifest_with_policy(recipient_manifest, now_sec, agility_policy)?;

    let default_policy = crate::agility::AgilityPolicy::default();
    let effective_policy = agility_policy.unwrap_or(&default_policy);
    if let Some(policy) = agility_policy {
        let sig_name = signing_alg_name_from_cose_alg(signing_key.cose_alg()).unwrap_or("");
        if !policy.effective_algorithm_state(sig_name).can_mint() {
            return Err(CoseError::UnsupportedAlg(format!(
                "signing algorithm {sig_name} is not permitted for minting under active agility policy"
            )));
        }
    }

    let chosen_aead = select_best_aead(recipient_manifest, effective_policy)?;
    let chosen_kdf = select_best_kdf(recipient_manifest, effective_policy)?;

    let external_aad = build_external_aad(
        sender_did,
        &recipient_manifest.subject_did,
        doc_id,
        content_type,
        doc_sha256,
        call_id,
    )?;

    let payload_json =
        serde_json::to_vec(payload).map_err(|e| CoseError::Malformed(e.to_string()))?;
    let sign1_bytes = sign_cose_sign1(
        &payload_json,
        signing_key,
        kid,
        &external_aad,
        vec![
            (Value::Text("iat".into()), Value::Integer(now_sec.into())),
            (
                Value::Text("sender_did".into()),
                Value::Text(sender_did.as_str().into()),
            ),
        ],
    )?;

    let compressed = compress_envelope_payload(&sign1_bytes)?;

    let mut cek = [0u8; 32];
    getrandom::fill(&mut cek).expect("OS randomness unavailable");
    let mut enc_iv = [0u8; 12];
    getrandom::fill(&mut enc_iv).expect("OS randomness unavailable");

    let enc_protected = encode_cbor(&Value::Map(vec![(
        Value::Integer(1.into()),
        Value::Integer(chosen_aead.cose_alg_id().into()),
    )]))?;
    let enc_aad = encode_cbor(&Value::Array(vec![
        Value::Text("Encrypt".into()),
        Value::Bytes(enc_protected.clone()),
        Value::Bytes(external_aad),
    ]))?;
    let ciphertext = chosen_aead
        .encrypt(&cek, &enc_iv, &compressed, &enc_aad)
        .map_err(|_| CoseError::CryptoFailed)?;

    let pqc_required = recipient_manifest
        .submission_policy
        .as_ref()
        .and_then(|policy| policy.require_pqc_encryption)
        == Some(true);

    let mut eligible: Vec<(&send_types::ManifestEncryptionKey, u8, u16)> = Vec::new();
    for k in &recipient_manifest.encryption_keys {
        if k.status == Some(send_types::EncryptionKeyStatus::Retiring) {
            continue;
        }
        let (is_pqc, base_prio) = match k.alg.as_str() {
            "ML-KEM-1024" => (true, 300u16),
            "X-Wing" => (true, 200u16),
            "ECDH-ES+HKDF-256" => (false, 100u16),
            _ => continue,
        };
        if pqc_required && !is_pqc {
            continue;
        }
        let policy_rank = if let Some(policy) = agility_policy {
            let st = policy.effective_algorithm_state(&k.alg);
            if !st.can_mint() {
                continue;
            }
            if st == crate::agility::LifecycleState::Preferred {
                2u8
            } else {
                1u8
            }
        } else {
            1u8
        };
        eligible.push((k, policy_rank, base_prio));
    }
    eligible.sort_by(|a, b| b.1.cmp(&a.1).then_with(|| b.2.cmp(&a.2)));
    let best_alg = eligible.first().map(|e| e.0.alg.as_str());
    let target_keys: Vec<_> = match best_alg {
        Some(alg) => eligible
            .into_iter()
            .filter(|e| e.0.alg == alg)
            .map(|e| e.0)
            .collect(),
        None => {
            return Err(CoseError::UnsupportedAlg(if pqc_required {
                "pqc_encryption_required".into()
            } else {
                "no supported recipient encryption keys".into()
            }));
        }
    };

    let mut recip_entries = Vec::with_capacity(target_keys.len());
    for rk in target_keys {
        let (alg_id, kem_key_header, mut ss) = encapsulate_for_jwk(&rk.public_key_jwk)?;
        let mut r_prot_entries = vec![
            (Value::Integer(1.into()), Value::Integer(alg_id.into())),
            (
                Value::Integer(4.into()),
                Value::Bytes(rk.id.as_bytes().to_vec()),
            ),
        ];
        if chosen_kdf != crate::agility::KdfAlg::HkdfSha256 {
            r_prot_entries.push((
                Value::Integer(crate::agility::COSE_HEADER_KDF_ALG.into()),
                Value::Integer(chosen_kdf.cose_kdf_id().into()),
            ));
        }
        let recip_protected = encode_cbor(&Value::Map(r_prot_entries))?;
        let kek_info = encode_cbor(&Value::Array(vec![
            Value::Text("sorane.delivery.kek.v2".into()),
            Value::Bytes(recip_protected.clone()),
        ]))?;
        let mut kek = chosen_kdf
            .derive_32(&ss, &[0u8; 32], &kek_info)
            .map_err(|_| CoseError::CryptoFailed)?;
        ss.zeroize();
        let mut wrap_iv = [0u8; 12];
        getrandom::fill(&mut wrap_iv).expect("OS randomness unavailable");
        let wrapped_cek = chosen_aead
            .encrypt(&kek, &wrap_iv, &cek, &recip_protected)
            .map_err(|_| CoseError::CryptoFailed)?;
        kek.zeroize();

        recip_entries.push(Value::Array(vec![
            Value::Bytes(recip_protected),
            Value::Map(vec![
                (Value::Integer(5.into()), Value::Bytes(wrap_iv.to_vec())),
                (Value::Integer((-1).into()), kem_key_header),
            ]),
            Value::Bytes(wrapped_cek),
        ]));
    }
    cek.zeroize();

    let envelope = Value::Tag(
        COSE_ENCRYPT_TAG,
        Box::new(Value::Array(vec![
            Value::Bytes(enc_protected),
            Value::Map(vec![
                (Value::Integer(5.into()), Value::Bytes(enc_iv.to_vec())),
                (
                    Value::Text("sender_did".into()),
                    Value::Text(sender_did.as_str().into()),
                ),
                (
                    Value::Text("recipient_did".into()),
                    Value::Text(recipient_manifest.subject_did.as_str().into()),
                ),
                (Value::Text("doc_id".into()), Value::Text(doc_id.into())),
                (
                    Value::Text("content_type".into()),
                    Value::Text(content_type.into()),
                ),
            ]),
            Value::Bytes(ciphertext),
            Value::Array(recip_entries),
        ])),
    );
    let cose_bytes = encode_cbor(&envelope)?;
    let hash: [u8; 32] = Sha256::digest(&cose_bytes).into();
    Ok((EnvelopeId(Digest32::from_bytes(hash)), cose_bytes))
}

fn compress_envelope_payload(raw: &[u8]) -> Result<Vec<u8>, CoseError> {
    let mut encoder = DeflateEncoder::new(Vec::new(), Compression::default());
    encoder
        .write_all(raw)
        .map_err(|e| CoseError::Compression(e.to_string()))?;
    let deflated = encoder
        .finish()
        .map_err(|e| CoseError::Compression(e.to_string()))?;
    if deflated.len() < raw.len() {
        let mut out = Vec::with_capacity(1 + deflated.len());
        out.push(0x01);
        out.extend_from_slice(&deflated);
        Ok(out)
    } else {
        let mut out = Vec::with_capacity(1 + raw.len());
        out.push(0x00);
        out.extend_from_slice(raw);
        Ok(out)
    }
}

fn decompress_envelope_payload(encoded: &[u8]) -> Result<Vec<u8>, CoseError> {
    const MAX_DECOMPRESSED_BYTES: usize = 64 * 1024 * 1024;
    const MAX_DECOMPRESSION_RATIO: usize = 200;

    let (&flag, body) = encoded
        .split_first()
        .ok_or_else(|| CoseError::Compression("empty compressed envelope payload".into()))?;
    match flag {
        0x00 => {
            if body.len() > MAX_DECOMPRESSED_BYTES {
                return Err(CoseError::Compression(
                    "uncompressed envelope exceeds size limit".into(),
                ));
            }
            Ok(body.to_vec())
        }
        0x01 => {
            let limit = MAX_DECOMPRESSED_BYTES.min(
                body.len()
                    .saturating_mul(MAX_DECOMPRESSION_RATIO)
                    .max(1024 * 1024),
            );
            let mut decoder = DeflateDecoder::new(body).take((limit + 1) as u64);
            let mut out = Vec::new();
            decoder
                .read_to_end(&mut out)
                .map_err(|e| CoseError::Compression(e.to_string()))?;
            if out.len() > limit {
                return Err(CoseError::Compression(
                    "decompressed envelope exceeds size limit".into(),
                ));
            }
            Ok(out)
        }
        other => Err(CoseError::Compression(format!(
            "unknown compression flag 0x{other:02x}"
        ))),
    }
}

pub struct OpenedEnvelope {
    pub envelope_id: EnvelopeId,
    pub sender_did: DidJwk,
    pub recipient_did: DidJwk,
    pub doc_id: String,
    pub content_type: String,
    pub payload: DeliveryPayload,
}

/// Options for opening an envelope with sender manifest subkey & Profile E actor verification.
pub struct OpenEnvelopeOptions<'a> {
    pub sender_manifest: Option<&'a EndpointManifest>,
    pub recipient_aliases: &'a [&'a str],
    pub recipient_submission_policy: Option<&'a send_types::SubmissionPolicy>,
    pub required_action: Option<send_types::DelegationScope>,
    pub doc_sha256: Option<&'a str>,
    pub call_id: Option<&'a str>,
    pub now_sec: u64,
    pub now_ms: Option<u64>,
    pub agility_policy: Option<&'a crate::agility::AgilityPolicy>,
}

impl<'a> OpenEnvelopeOptions<'a> {
    pub fn new(now_sec: u64) -> Self {
        Self {
            sender_manifest: None,
            recipient_aliases: &[],
            recipient_submission_policy: None,
            required_action: None,
            doc_sha256: None,
            call_id: None,
            now_sec,
            now_ms: None,
            agility_policy: None,
        }
    }
}

pub struct OpenedEnvelopeWithActor {
    pub envelope: OpenedEnvelope,
    pub actor: crate::delegation::VerifiedActor,
}

fn extract_cose_sign1_kid(cose_bytes: &[u8]) -> Result<Option<String>, CoseError> {
    let val = decode_cbor_exact(cose_bytes)?;
    let Value::Tag(COSE_SIGN1_TAG, inner) = val else {
        return Err(CoseError::Malformed("expected COSE_Sign1 tag 18".into()));
    };
    let Value::Array(arr) = *inner else {
        return Err(CoseError::Malformed("expected COSE_Sign1 array".into()));
    };
    if arr.len() != 4 {
        return Err(CoseError::Malformed(
            "COSE_Sign1 must have 4 elements".into(),
        ));
    }
    let Value::Bytes(protected_bytes) = &arr[0] else {
        return Err(CoseError::Malformed("invalid protected header".into()));
    };
    let Value::Map(pmap) = decode_cbor_exact(protected_bytes)? else {
        return Err(CoseError::Malformed("protected header must be map".into()));
    };
    let kid = pmap
        .iter()
        .find(|(k, _)| k == &Value::Integer(4.into()))
        .and_then(|(_, v)| match v {
            Value::Bytes(b) => String::from_utf8(b.clone()).ok(),
            Value::Text(s) => Some(s.clone()),
            _ => None,
        });
    Ok(kid)
}

pub fn open_delivery_envelope(
    cose_bytes: &[u8],
    recipient_keys: &[&EncryptionPrivateKey],
    expected_recipient_did: &DidJwk,
    doc_sha256: Option<&str>,
    now_sec: u64,
) -> Result<OpenedEnvelope, CoseError> {
    let mut opts = OpenEnvelopeOptions::new(now_sec);
    opts.doc_sha256 = doc_sha256;
    Ok(open_delivery_envelope_with_manifest(
        cose_bytes,
        recipient_keys,
        expected_recipient_did,
        &opts,
    )?
    .envelope)
}

fn uses_only_pqc_wraps(recipients: &[Value]) -> bool {
    !recipients.is_empty()
        && recipients.iter().all(|recipient| {
            let Value::Array(fields) = recipient else {
                return false;
            };
            let [Value::Bytes(protected), _, _] = fields.as_slice() else {
                return false;
            };
            let Ok(Value::Map(header)) = decode_cbor_exact(protected) else {
                return false;
            };
            header.iter().any(|(key, value)| {
                key == &Value::Integer(1.into())
                    && (value == &Value::Integer(COSE_ALG_XWING.into())
                        || value == &Value::Integer(COSE_ALG_ML_KEM_1024.into()))
            })
        })
}

/// Inspect outer recipient headers. The recipient still verifies and decrypts the envelope.
pub fn has_only_pqc_recipient_wraps(cose_bytes: &[u8]) -> bool {
    let Ok(Value::Tag(COSE_ENCRYPT_TAG, boxed)) = decode_cbor_exact(cose_bytes) else {
        return false;
    };
    let Value::Array(fields) = *boxed else {
        return false;
    };
    let [_, _, _, Value::Array(recipients)] = fields.as_slice() else {
        return false;
    };
    uses_only_pqc_wraps(recipients)
}

struct VerifiedRawEnvelope {
    envelope_id: EnvelopeId,
    sender_did: DidJwk,
    recipient_did: DidJwk,
    doc_id: String,
    content_type: String,
    verified_payload: Vec<u8>,
    matched_subkey: Option<send_types::ManifestSigningKey>,
    sign1_kid: Option<String>,
    root_kid: String,
}

/// Opens and cryptographically verifies a Spot v2 procedure response envelope (`application/vnd.sorane.spot-v2+json`),
/// returning its envelope ID and raw JSON payload.
pub fn open_procedure_response_json(
    cose_bytes: &[u8],
    recipient_keys: &[&EncryptionPrivateKey],
    expected_recipient_did: &DidJwk,
    now_sec: u64,
) -> Result<(EnvelopeId, serde_json::Value), CoseError> {
    let opts = OpenEnvelopeOptions::new(now_sec);
    let raw =
        open_delivery_envelope_raw(cose_bytes, recipient_keys, expected_recipient_did, &opts)?;
    if raw.content_type != "application/vnd.sorane.spot-v2+json" {
        return Err(CoseError::Malformed(format!(
            "expected application/vnd.sorane.spot-v2+json, got {}",
            raw.content_type
        )));
    }
    let payload: serde_json::Value = serde_json::from_slice(&raw.verified_payload)
        .map_err(|e| CoseError::Malformed(e.to_string()))?;
    Ok((raw.envelope_id, payload))
}

fn open_delivery_envelope_raw(
    cose_bytes: &[u8],
    recipient_keys: &[&EncryptionPrivateKey],
    expected_recipient_did: &DidJwk,
    opts: &OpenEnvelopeOptions<'_>,
) -> Result<VerifiedRawEnvelope, CoseError> {
    let now_sec = opts.now_sec;
    let doc_sha256 = opts.doc_sha256;

    let hash: [u8; 32] = Sha256::digest(cose_bytes).into();
    let envelope_id = EnvelopeId(Digest32::from_bytes(hash));

    let val = decode_cbor_exact(cose_bytes)?;
    let Value::Tag(COSE_ENCRYPT_TAG, inner) = val else {
        return Err(CoseError::Malformed("expected COSE_Encrypt tag 96".into()));
    };
    let Value::Array(mut arr) = *inner else {
        return Err(CoseError::Malformed("expected COSE_Encrypt array".into()));
    };
    if arr.len() != 4 {
        return Err(CoseError::Malformed(
            "COSE_Encrypt must have 4 elements".into(),
        ));
    }
    let recipients = match arr.pop().unwrap() {
        Value::Array(r) => r,
        _ => return Err(CoseError::Malformed("invalid recipients".into())),
    };
    if opts
        .recipient_submission_policy
        .and_then(|policy| policy.require_pqc_encryption)
        == Some(true)
        && !uses_only_pqc_wraps(&recipients)
    {
        return Err(CoseError::UnsupportedAlg("pqc_encryption_required".into()));
    }
    let ciphertext = match arr.pop().unwrap() {
        Value::Bytes(b) => b,
        _ => return Err(CoseError::Malformed("invalid ciphertext".into())),
    };
    let enc_unprotected = match arr.pop().unwrap() {
        Value::Map(m) => m,
        _ => return Err(CoseError::Malformed("invalid unprotected header".into())),
    };
    let enc_protected = match arr.pop().unwrap() {
        Value::Bytes(b) => b,
        _ => return Err(CoseError::Malformed("invalid protected header".into())),
    };
    let enc_prot_map = match decode_cbor_exact(&enc_protected)? {
        Value::Map(m) => m,
        _ => return Err(CoseError::Malformed("invalid protected header map".into())),
    };
    let enc_alg_id = enc_prot_map
        .iter()
        .find(|(k, _)| k == &Value::Integer(1.into()))
        .and_then(|(_, v)| v.as_integer())
        .and_then(|i| i64::try_from(i).ok())
        .ok_or_else(|| CoseError::Malformed("missing COSE_Encrypt alg".into()))?;
    let aead_alg = crate::agility::AeadAlg::from_cose_alg_id(enc_alg_id)
        .ok_or_else(|| CoseError::UnsupportedAlg(format!("COSE_Encrypt alg {enc_alg_id}")))?;
    if let Some(policy) = opts.agility_policy
        && !policy
            .effective_algorithm_state(aead_alg.alg_name())
            .can_verify()
    {
        return Err(CoseError::UnsupportedAlg(format!(
            "COSE_Encrypt AEAD algorithm {} is denied by active agility policy",
            aead_alg.alg_name()
        )));
    }

    let get_text = |key: &str| -> Result<String, CoseError> {
        enc_unprotected
            .iter()
            .find(|(k, _)| k == &Value::Text(key.into()))
            .and_then(|(_, v)| v.as_text())
            .map(ToOwned::to_owned)
            .ok_or_else(|| CoseError::Malformed(format!("missing {key}")))
    };
    let sender_did: DidJwk = get_text("sender_did")?.parse()?;
    let recipient_did: DidJwk = get_text("recipient_did")?.parse()?;
    if &recipient_did != expected_recipient_did {
        return Err(CoseError::Malformed("recipient_did mismatch".into()));
    }
    let doc_id = get_text("doc_id")?;
    let content_type = get_text("content_type")?;
    let enc_iv = enc_unprotected
        .iter()
        .find(|(k, _)| k == &Value::Integer(5.into()))
        .and_then(|(_, v)| match v {
            Value::Bytes(b) => Some(b.clone()),
            _ => None,
        })
        .ok_or_else(|| CoseError::Malformed("missing IV".into()))?;

    let mut cek_opt: Option<[u8; 32]> = None;
    for rec in recipients {
        let Value::Array(mut r_arr) = rec else {
            continue;
        };
        if r_arr.len() != 3 {
            continue;
        }
        let wrapped_cek = match r_arr.pop().unwrap() {
            Value::Bytes(b) => b,
            _ => continue,
        };
        let r_unprot = match r_arr.pop().unwrap() {
            Value::Map(m) => m,
            _ => continue,
        };
        let r_prot = match r_arr.pop().unwrap() {
            Value::Bytes(b) => b,
            _ => continue,
        };
        let Ok(Value::Map(r_pmap)) = decode_cbor_exact(&r_prot) else {
            continue;
        };
        let Some(alg) = r_pmap
            .iter()
            .find(|(k, _)| k == &Value::Integer(1.into()))
            .and_then(|(_, v)| v.as_integer())
            .and_then(|i| i64::try_from(i).ok())
        else {
            continue;
        };
        let kdf_alg = match r_pmap
            .iter()
            .find(|(k, _)| {
                matches!(k, Value::Integer(i) if i128::from(*i) == i128::from(crate::agility::COSE_HEADER_KDF_ALG))
            })
            .and_then(|(_, v)| v.as_integer())
            .and_then(|i| i64::try_from(i).ok())
        {
            Some(id) => match crate::agility::KdfAlg::from_cose_kdf_id(id) {
                Some(k) => k,
                None => continue,
            },
            None => crate::agility::KdfAlg::HkdfSha256,
        };
        if let Some(policy) = opts.agility_policy {
            let kem_name = kem_alg_name_from_cose_alg(alg).unwrap_or("");
            if !policy.effective_algorithm_state(kem_name).can_verify() {
                continue;
            }
            if !policy
                .effective_algorithm_state(kdf_alg.alg_name())
                .can_verify()
            {
                continue;
            }
        }
        let recip_kid = r_pmap
            .iter()
            .find(|(k, _)| k == &Value::Integer(4.into()))
            .and_then(|(_, v)| match v {
                Value::Bytes(b) => String::from_utf8(b.clone()).ok(),
                Value::Text(s) => Some(s.clone()),
                _ => None,
            });
        let Some(wrap_iv) = r_unprot.iter().find_map(|(k, v)| match (k, v) {
            (Value::Integer(i), Value::Bytes(b)) if i128::from(*i) == 5 => Some(b.as_slice()),
            _ => None,
        }) else {
            continue;
        };
        let Some(kem_key_header) = r_unprot.iter().find_map(|(k, v)| match k {
            Value::Integer(i) if i128::from(*i) == -1 => Some(v),
            _ => None,
        }) else {
            continue;
        };

        let kek_info = encode_cbor(&Value::Array(vec![
            Value::Text("sorane.delivery.kek.v2".into()),
            Value::Bytes(r_prot.clone()),
        ]))?;
        for priv_key in recipient_keys {
            if let Some(rkid) = recip_kid.as_deref()
                && !priv_key.id().is_empty()
                && priv_key.id() != rkid
            {
                continue;
            }
            if let Ok(mut ss) = decapsulate_with_key(priv_key, alg, kem_key_header)
                && let Ok(mut kek) = kdf_alg.derive_32(&ss, &[0u8; 32], &kek_info)
            {
                ss.zeroize();
                if let Ok(wrap_iv_arr) = <[u8; 12]>::try_from(wrap_iv)
                    && let Ok(plain_cek) =
                        aead_alg.decrypt(&kek, &wrap_iv_arr, &wrapped_cek, &r_prot)
                    && let Ok(arr32) = <[u8; 32]>::try_from(plain_cek)
                {
                    kek.zeroize();
                    cek_opt = Some(arr32);
                    break;
                }
                kek.zeroize();
            }
        }
        if cek_opt.is_some() {
            break;
        }
    }

    let mut cek = cek_opt.ok_or(CoseError::CryptoFailed)?;
    let external_aad = build_external_aad(
        &sender_did,
        &recipient_did,
        &doc_id,
        &content_type,
        doc_sha256,
        opts.call_id,
    )?;
    let enc_aad = encode_cbor(&Value::Array(vec![
        Value::Text("Encrypt".into()),
        Value::Bytes(enc_protected),
        Value::Bytes(external_aad.clone()),
    ]))?;
    let Ok(enc_iv_arr) = <[u8; 12]>::try_from(enc_iv.as_slice()) else {
        cek.zeroize();
        return Err(CoseError::Malformed("invalid IV length".into()));
    };
    let compressed = aead_alg
        .decrypt(&cek, &enc_iv_arr, &ciphertext, &enc_aad)
        .map_err(|_| {
            cek.zeroize();
            CoseError::CryptoFailed
        })?;
    cek.zeroize();

    let sign1_bytes = decompress_envelope_payload(&compressed)?;
    let sign1_kid = extract_cose_sign1_kid(&sign1_bytes)?;
    let root_kid = format!("{sender_did}#root");
    let (sender_pub, matched_subkey) = match sign1_kid.as_deref() {
        None => (sender_did.decode_public_jwk()?, None),
        Some(k) if k == root_kid => (sender_did.decode_public_jwk()?, None),
        Some(k) => {
            let manifest = opts.sender_manifest.ok_or_else(|| {
                CoseError::Manifest(format!(
                    "sender manifest required to verify operational subkey {k}"
                ))
            })?;
            verify_signed_manifest_with_policy(manifest, now_sec, opts.agility_policy)?;
            if manifest.subject_did != sender_did {
                return Err(CoseError::Manifest(
                    "sender manifest subject_did mismatch".into(),
                ));
            }
            let subkey = manifest
                .signing_keys
                .iter()
                .find(|sk| sk.id == k || format!("{sender_did}{}", sk.id) == k)
                .ok_or_else(|| {
                    CoseError::Manifest(format!("revoked or unknown sender signing subkey: {k}"))
                })?;
            if let Some(exp) = subkey.expires_at
                && exp <= now_sec
            {
                return Err(CoseError::Expired);
            }
            (subkey.public_key_jwk.clone(), Some(subkey))
        }
    };

    let verified = verify_cose_sign1(&sign1_bytes, &sender_pub, &external_aad)?;
    if let Some(policy) = opts.agility_policy {
        let alg_name = signing_alg_name_from_cose_alg(verified.alg).unwrap_or("");
        if !policy.effective_algorithm_state(alg_name).can_verify() {
            return Err(CoseError::UnsupportedAlg(format!(
                "COSE_Sign1 algorithm {alg_name} is denied by active agility policy"
            )));
        }
    }
    let inner_sender = verified
        .unprotected
        .iter()
        .find(|(k, _)| k == &Value::Text("sender_did".into()))
        .and_then(|(_, v)| v.as_text());
    let inner_iat = verified
        .unprotected
        .iter()
        .find(|(k, _)| k == &Value::Text("iat".into()))
        .and_then(|(_, v)| v.as_integer());
    if inner_sender != Some(sender_did.as_str()) || inner_iat.is_none() {
        return Err(CoseError::InvalidSignature);
    }
    Ok(VerifiedRawEnvelope {
        envelope_id,
        sender_did,
        recipient_did,
        doc_id,
        content_type,
        verified_payload: verified.payload,
        matched_subkey: matched_subkey.cloned(),
        sign1_kid,
        root_kid,
    })
}

pub fn open_delivery_envelope_with_manifest(
    cose_bytes: &[u8],
    recipient_keys: &[&EncryptionPrivateKey],
    expected_recipient_did: &DidJwk,
    opts: &OpenEnvelopeOptions<'_>,
) -> Result<OpenedEnvelopeWithActor, CoseError> {
    let now_sec = opts.now_sec;
    let doc_sha256 = opts.doc_sha256;
    let VerifiedRawEnvelope {
        envelope_id,
        sender_did,
        recipient_did,
        doc_id,
        content_type,
        verified_payload,
        matched_subkey,
        sign1_kid,
        root_kid,
    } = open_delivery_envelope_raw(cose_bytes, recipient_keys, expected_recipient_did, opts)?;
    let wire_for_hash: serde_json::Value = serde_json::from_slice(&verified_payload)
        .map_err(|e| CoseError::Malformed(e.to_string()))?;
    let payload: DeliveryPayload = serde_json::from_slice(&verified_payload)
        .map_err(|e| CoseError::Malformed(e.to_string()))?;
    if let Some(exp) = payload.expires_at
        && exp < now_sec
    {
        return Err(CoseError::Expired);
    }

    let actor = if let (Some(subkey), Some(manifest)) = (matched_subkey, opts.sender_manifest) {
        let fallback_sha_hex = match &payload.body {
            send_types::DeliveryBody::Blob { blob_ref } => blob_ref.plain_sha256.0.to_hex(),
            _ => {
                let mut doc_body = wire_for_hash;
                if let Some(obj) = doc_body.as_object_mut() {
                    obj.remove("act");
                }
                let canonical = serde_json::to_vec(&doc_body)
                    .map_err(|e| CoseError::Malformed(e.to_string()))?;
                hex::encode(Sha256::digest(&canonical))
            }
        };
        let effective_doc_sha = doc_sha256.unwrap_or(fallback_sha_hex.as_str());
        crate::delegation::verify_delegated_actor_for_envelope(
            &sender_did,
            &recipient_did,
            opts.recipient_aliases,
            sign1_kid.as_deref().unwrap_or(&subkey.id),
            &subkey,
            &payload,
            Some(effective_doc_sha),
            manifest,
            opts.recipient_submission_policy,
            opts.required_action,
            now_sec,
            opts.now_ms,
        )?
    } else {
        crate::delegation::VerifiedActor::Principal {
            principal_did: sender_did.clone(),
            signing_key_id: sign1_kid.unwrap_or(root_kid),
        }
    };

    Ok(OpenedEnvelopeWithActor {
        envelope: OpenedEnvelope {
            envelope_id,
            sender_did,
            recipient_did,
            doc_id,
            content_type,
            payload,
        },
        actor,
    })
}

pub fn canonical_manifest_payload(manifest: &EndpointManifest) -> Result<Vec<u8>, CoseError> {
    #[derive(Serialize)]
    struct CanonicalEncKey<'a> {
        id: &'a str,
        alg: &'a str,
        #[serde(skip_serializing_if = "Option::is_none")]
        status: Option<send_types::EncryptionKeyStatus>,
        #[serde(skip_serializing_if = "Option::is_none")]
        decrypt_only_until: Option<u64>,
        #[serde(skip_serializing_if = "Option::is_none")]
        holder_label: Option<&'a str>,
        #[serde(skip_serializing_if = "Option::is_none")]
        role: Option<&'a send_types::EncryptionKeyRole>,
        #[serde(rename = "publicKeyJwk")]
        public_key_jwk: send_types::CanonicalPublicJwk<'a>,
    }

    #[derive(Serialize)]
    struct CanonicalSignKey<'a> {
        id: &'a str,
        alg: &'a str,
        #[serde(skip_serializing_if = "Option::is_none")]
        actor_type: Option<send_types::ActorType>,
        #[serde(skip_serializing_if = "Option::is_none")]
        actor_did: Option<&'a DidJwk>,
        #[serde(skip_serializing_if = "Option::is_none")]
        agent_label: Option<&'a str>,
        #[serde(skip_serializing_if = "Option::is_none")]
        scopes: Option<&'a [send_types::DelegationScope]>,
        #[serde(skip_serializing_if = "Option::is_none")]
        expires_at: Option<u64>,
        #[serde(rename = "publicKeyJwk")]
        public_key_jwk: send_types::CanonicalPublicJwk<'a>,
    }

    #[derive(Serialize)]
    struct CanonicalManifest<'a> {
        schema: &'a str,
        subject_did: &'a DidJwk,
        seq: u64,
        updated_at: u64,
        expires_at: u64,
        encryption_keys: Vec<CanonicalEncKey<'a>>,
        #[serde(skip_serializing_if = "Vec::is_empty")]
        signing_keys: Vec<CanonicalSignKey<'a>>,
        #[serde(skip_serializing_if = "Option::is_none")]
        successor: Option<&'a KeySuccessionCert>,
        #[serde(skip_serializing_if = "Option::is_none")]
        submission_policy: Option<&'a send_types::SubmissionPolicy>,
        #[serde(skip_serializing_if = "Option::is_none")]
        crypto_capabilities: Option<&'a send_types::CryptoCapabilities>,
        relays: &'a [send_types::RelayEndpoint],
    }

    let encryption_keys = manifest
        .encryption_keys
        .iter()
        .map(|k| CanonicalEncKey {
            id: &k.id,
            alg: &k.alg,
            status: k.status,
            decrypt_only_until: k.decrypt_only_until,
            holder_label: k.holder_label.as_deref(),
            role: k.role.as_ref(),
            public_key_jwk: k.public_key_jwk.as_canonical(),
        })
        .collect();
    let signing_keys = manifest
        .signing_keys
        .iter()
        .map(|sk| CanonicalSignKey {
            id: &sk.id,
            alg: &sk.alg,
            actor_type: sk.actor_type,
            actor_did: sk.actor_did.as_ref(),
            agent_label: sk.agent_label.as_deref(),
            scopes: sk.scopes.as_deref(),
            expires_at: sk.expires_at,
            public_key_jwk: sk.public_key_jwk.as_canonical(),
        })
        .collect();

    let canonical = CanonicalManifest {
        schema: &manifest.schema,
        subject_did: &manifest.subject_did,
        seq: manifest.seq,
        updated_at: manifest.updated_at,
        expires_at: manifest.expires_at,
        encryption_keys,
        signing_keys,
        successor: manifest.successor.as_ref(),
        submission_policy: manifest.submission_policy.as_ref(),
        crypto_capabilities: manifest.crypto_capabilities.as_ref(),
        relays: &manifest.relays,
    };
    serde_json::to_vec(&canonical).map_err(|e| CoseError::Manifest(e.to_string()))
}

pub fn sign_manifest<S: CoseSigner + ?Sized>(
    mut manifest: EndpointManifest,
    signer: &S,
) -> Result<EndpointManifest, CoseError> {
    manifest.subject_did = signer.did().clone();
    manifest.relays.sort_by_key(|r| r.priority);
    let payload = canonical_manifest_payload(&manifest)?;
    let sig = sign_cose_sign1(
        &payload,
        signer,
        &format!("{}#root", signer.did()),
        &[],
        vec![],
    )?;
    manifest.proof = Some(Base64UrlUnpadded::encode_string(&sig));
    Ok(manifest)
}

pub fn verify_signed_manifest(manifest: &EndpointManifest, now_sec: u64) -> Result<(), CoseError> {
    verify_signed_manifest_with_policy(manifest, now_sec, None)
}

pub fn verify_signed_manifest_with_policy(
    manifest: &EndpointManifest,
    now_sec: u64,
    agility_policy: Option<&crate::agility::AgilityPolicy>,
) -> Result<(), CoseError> {
    if manifest.schema != "sorane.delivery.manifest.v2" {
        return Err(CoseError::Manifest("invalid manifest schema".into()));
    }
    if manifest.seq == 0 {
        return Err(CoseError::Manifest("seq must be >= 1".into()));
    }
    if manifest.expires_at <= now_sec {
        return Err(CoseError::Manifest("manifest expired".into()));
    }
    if manifest.encryption_keys.is_empty() {
        return Err(CoseError::Manifest(
            "manifest has no encryption keys".into(),
        ));
    }
    let proof_b64 = manifest
        .proof
        .as_deref()
        .ok_or_else(|| CoseError::Manifest("missing manifest proof".into()))?;
    let cose = Base64UrlUnpadded::decode_vec(proof_b64).map_err(|_| CoseError::InvalidSignature)?;
    let pub_jwk = manifest.subject_did.decode_public_jwk()?;
    let verified = verify_cose_sign1(&cose, &pub_jwk, &[])?;
    if let Some(policy) = agility_policy {
        let alg_name = signing_alg_name_from_cose_alg(verified.alg).unwrap_or("");
        if !policy.effective_algorithm_state(alg_name).can_verify() {
            return Err(CoseError::UnsupportedAlg(format!(
                "manifest signing algorithm {alg_name} is denied by active agility policy"
            )));
        }
    }
    let expected = canonical_manifest_payload(manifest)?;
    if verified.payload != expected {
        return Err(CoseError::InvalidSignature);
    }
    if let Some(cert) = &manifest.successor {
        verify_key_succession(cert)?;
        if cert.old_did != manifest.subject_did && cert.new_did != manifest.subject_did {
            return Err(CoseError::Manifest(
                "manifest successor does not reference subject_did".into(),
            ));
        }
    }
    Ok(())
}

pub fn canonical_succession_payload(
    old_did: &DidJwk,
    new_did: &DidJwk,
    issued_at: u64,
) -> Result<Vec<u8>, CoseError> {
    #[derive(Serialize)]
    struct CanonicalSuccession<'a> {
        schema: &'static str,
        old_did: &'a DidJwk,
        new_did: &'a DidJwk,
        issued_at: u64,
    }
    serde_json::to_vec(&CanonicalSuccession {
        schema: "sorane.delivery.succession.v1",
        old_did,
        new_did,
        issued_at,
    })
    .map_err(|e| CoseError::Manifest(e.to_string()))
}

pub fn sign_key_succession<S1: CoseSigner + ?Sized, S2: CoseSigner + ?Sized>(
    old_key: &S1,
    new_key: &S2,
    issued_at: u64,
) -> Result<KeySuccessionCert, CoseError> {
    if old_key.did() == new_key.did() {
        return Err(CoseError::Manifest(
            "old_did and new_did must differ".into(),
        ));
    }
    let payload = canonical_succession_payload(old_key.did(), new_key.did(), issued_at)?;
    let old_sig = sign_cose_sign1(
        &payload,
        old_key,
        &format!("{}#root", old_key.did()),
        &[],
        vec![],
    )?;
    let new_sig = sign_cose_sign1(
        &payload,
        new_key,
        &format!("{}#root", new_key.did()),
        &[],
        vec![],
    )?;
    Ok(KeySuccessionCert {
        old_did: old_key.did().clone(),
        new_did: new_key.did().clone(),
        issued_at,
        old_sig: Base64UrlUnpadded::encode_string(&old_sig),
        new_sig: Base64UrlUnpadded::encode_string(&new_sig),
    })
}

pub fn verify_key_succession(cert: &KeySuccessionCert) -> Result<(), CoseError> {
    if cert.old_did == cert.new_did || cert.old_sig.is_empty() || cert.new_sig.is_empty() {
        return Err(CoseError::Manifest("invalid key succession fields".into()));
    }
    let expected = canonical_succession_payload(&cert.old_did, &cert.new_did, cert.issued_at)?;

    let old_cose =
        Base64UrlUnpadded::decode_vec(&cert.old_sig).map_err(|_| CoseError::InvalidSignature)?;
    let old_pub = cert.old_did.decode_public_jwk()?;
    let old_ver = verify_cose_sign1(&old_cose, &old_pub, &[])?;
    if old_ver.payload != expected {
        return Err(CoseError::InvalidSignature);
    }

    let new_cose =
        Base64UrlUnpadded::decode_vec(&cert.new_sig).map_err(|_| CoseError::InvalidSignature)?;
    let new_pub = cert.new_did.decode_public_jwk()?;
    let new_ver = verify_cose_sign1(&new_cose, &new_pub, &[])?;
    if new_ver.payload != expected {
        return Err(CoseError::InvalidSignature);
    }
    Ok(())
}

pub fn sign_well_known_descriptor<S: CoseSigner + ?Sized>(
    mut desc: WellKnownSendDescriptor,
    signer: &S,
) -> Result<WellKnownSendDescriptor, CoseError> {
    desc.schema = "sorane.delivery.wellknown.v1".into();
    desc.did = signer.did().clone();
    desc.key_hash = key_hash_from_did(signer.did())?;
    desc.proof = None;
    let payload = serde_json::to_vec(&desc).map_err(|e| CoseError::Manifest(e.to_string()))?;
    let sig = sign_cose_sign1(
        &payload,
        signer,
        &format!("{}#root", signer.did()),
        &[],
        vec![],
    )?;
    desc.proof = Some(Base64UrlUnpadded::encode_string(&sig));
    Ok(desc)
}

pub fn verify_well_known_descriptor(desc: &WellKnownSendDescriptor) -> Result<(), CoseError> {
    if desc.schema != "sorane.delivery.wellknown.v1" {
        return Err(CoseError::Manifest("invalid well-known schema".into()));
    }
    if key_hash_from_did(&desc.did)? != desc.key_hash {
        return Err(CoseError::InvalidSignature);
    }
    let mut seen = std::collections::HashSet::new();
    for dept in &desc.departments {
        let id = dept.department.as_bytes();
        if id.is_empty()
            || id.len() > 63
            || !id[0].is_ascii_alphanumeric()
            || !id
                .iter()
                .all(|b| matches!(b, b'a'..=b'z' | b'0'..=b'9' | b'_' | b'-'))
            || !seen.insert(&dept.department)
        {
            return Err(CoseError::Manifest(
                "invalid or duplicate department".into(),
            ));
        }
        if let Some(did) = &dept.did
            && key_hash_from_did(did)? != dept.key_hash
        {
            return Err(CoseError::InvalidSignature);
        }
    }
    let proof_b64 = desc
        .proof
        .as_deref()
        .ok_or_else(|| CoseError::Manifest("missing well-known proof".into()))?;
    let cose = Base64UrlUnpadded::decode_vec(proof_b64).map_err(|_| CoseError::InvalidSignature)?;
    let mut unsigned = desc.clone();
    unsigned.proof = None;
    let expected = serde_json::to_vec(&unsigned).map_err(|e| CoseError::Manifest(e.to_string()))?;
    let pub_jwk = desc.did.decode_public_jwk()?;
    let verified = verify_cose_sign1(&cose, &pub_jwk, &[])?;
    if verified.payload != expected {
        return Err(CoseError::InvalidSignature);
    }
    Ok(())
}

pub fn sign_matrix_binding<S: CoseSigner + ?Sized>(
    mut binding: MatrixEndpointBinding,
    signer: &S,
) -> Result<MatrixEndpointBinding, CoseError> {
    binding.schema = "dev.sorane.send.endpoint.v1".into();
    binding.did = signer.did().clone();
    binding.key_hash = key_hash_from_did(signer.did())?;
    binding.proof = None;
    let payload = serde_json::to_vec(&binding).map_err(|e| CoseError::Manifest(e.to_string()))?;
    let sig = sign_cose_sign1(
        &payload,
        signer,
        &format!("{}#root", signer.did()),
        &[],
        vec![],
    )?;
    binding.proof = Some(Base64UrlUnpadded::encode_string(&sig));
    Ok(binding)
}

pub fn verify_matrix_binding(binding: &MatrixEndpointBinding) -> Result<(), CoseError> {
    if binding.schema != "dev.sorane.send.endpoint.v1" {
        return Err(CoseError::Manifest("invalid matrix binding schema".into()));
    }
    if !binding.matrix_id.starts_with('@') || !binding.matrix_id.contains(':') {
        return Err(CoseError::Manifest("invalid matrix_id".into()));
    }
    if key_hash_from_did(&binding.did)? != binding.key_hash {
        return Err(CoseError::InvalidSignature);
    }
    let proof_b64 = binding
        .proof
        .as_deref()
        .ok_or_else(|| CoseError::Manifest("missing matrix binding proof".into()))?;
    let cose = Base64UrlUnpadded::decode_vec(proof_b64).map_err(|_| CoseError::InvalidSignature)?;
    let mut unsigned = binding.clone();
    unsigned.proof = None;
    let expected = serde_json::to_vec(&unsigned).map_err(|e| CoseError::Manifest(e.to_string()))?;
    let pub_jwk = binding.did.decode_public_jwk()?;
    let verified = verify_cose_sign1(&cose, &pub_jwk, &[])?;
    if verified.payload != expected {
        return Err(CoseError::InvalidSignature);
    }
    Ok(())
}

pub fn sign_contact_card<S: CoseSigner + ?Sized>(
    mut card: SignedContactCard,
    signer: &S,
) -> Result<SignedContactCard, CoseError> {
    card.schema = "sorane.delivery.contact.v1".into();
    card.did = signer.did().clone();
    card.key_hash = key_hash_from_did(signer.did())?;
    card.proof = None;
    let payload = serde_json::to_vec(&card).map_err(|e| CoseError::Manifest(e.to_string()))?;
    let sig = sign_cose_sign1(
        &payload,
        signer,
        &format!("{}#root", signer.did()),
        &[],
        vec![],
    )?;
    card.proof = Some(Base64UrlUnpadded::encode_string(&sig));
    Ok(card)
}

pub fn verify_contact_card(card: &SignedContactCard) -> Result<(), CoseError> {
    if card.schema != "sorane.delivery.contact.v1" {
        return Err(CoseError::Manifest("invalid contact card schema".into()));
    }
    if key_hash_from_did(&card.did)? != card.key_hash {
        return Err(CoseError::InvalidSignature);
    }
    let proof_b64 = card
        .proof
        .as_deref()
        .ok_or_else(|| CoseError::Manifest("missing contact card proof".into()))?;
    let cose = Base64UrlUnpadded::decode_vec(proof_b64).map_err(|_| CoseError::InvalidSignature)?;
    let mut unsigned = card.clone();
    unsigned.proof = None;
    let expected = serde_json::to_vec(&unsigned).map_err(|e| CoseError::Manifest(e.to_string()))?;
    let pub_jwk = card.did.decode_public_jwk()?;
    let verified = verify_cose_sign1(&cose, &pub_jwk, &[])?;
    if verified.payload != expected {
        return Err(CoseError::InvalidSignature);
    }
    Ok(())
}

const ACCESS_LOG_INFO_ECIES_P256: &[u8] = b"sorane.access-log.ecies-p256.v1";
const ACCESS_LOG_INFO_XWING: &[u8] = b"sorane.access-log.xwing.v1";
const ACCESS_LOG_INFO_MLKEM1024: &[u8] = b"sorane.access-log.mlkem1024.v1";

/// Write-only public-key sealing wire-compatible with TS `sealAccessNetworkInfoWithPublicJwk`:
/// - `ML-KEM-1024` -> `mlkem1024v1:<b64u(ct)>.<b64u(iv)>.<b64u(aead_ct)>` (HKDF-SHA384 + AES-256-GCM)
/// - `X-Wing`      -> `xwing1:<b64u(ct)>.<b64u(iv)>.<b64u(aead_ct)>` (HKDF-SHA256 + AES-256-GCM)
/// - `P-256`       -> `eciesp256v1:<b64u(epk_raw)>.<b64u(iv)>.<b64u(aead_ct)>` (HKDF-SHA256 + AES-256-GCM)
pub fn seal_write_only_public_jwk(
    plaintext: &[u8],
    pub_jwk: &PublicJwk,
    policy: &crate::agility::AgilityPolicy,
) -> Result<String, CoseError> {
    use crate::agility::{AeadAlg, KdfAlg};
    if !policy.effective_algorithm_state("AES-256-GCM").can_mint() {
        return Err(CoseError::CryptoFailed);
    }
    match pub_jwk {
        PublicJwk::Akp { alg, pub_key, .. } if alg == "ML-KEM-1024" => {
            if !policy.effective_algorithm_state("ML-KEM-1024").can_mint()
                || !policy.effective_algorithm_state("hkdf-sha384").can_mint()
            {
                return Err(CoseError::CryptoFailed);
            }
            let raw =
                Base64UrlUnpadded::decode_vec(pub_key).map_err(|_| CoseError::CryptoFailed)?;
            let ek_arr: ml_kem::Key<ml_kem_1024::EncapsulationKey> = raw
                .as_slice()
                .try_into()
                .map_err(|_| CoseError::CryptoFailed)?;
            let ek =
                ml_kem_1024::EncapsulationKey::new(&ek_arr).map_err(|_| CoseError::CryptoFailed)?;
            let (ct_m, ss_m) = ek.encapsulate();
            let kem_ct = ct_m.as_slice();
            let key = KdfAlg::HkdfSha384
                .derive_32(ss_m.as_slice(), kem_ct, ACCESS_LOG_INFO_MLKEM1024)
                .map_err(|_| CoseError::CryptoFailed)?;
            let mut iv = [0u8; 12];
            getrandom::fill(&mut iv).map_err(|_| CoseError::CryptoFailed)?;
            let ct = AeadAlg::Aes256Gcm
                .encrypt(&key, &iv, plaintext, kem_ct)
                .map_err(|_| CoseError::CryptoFailed)?;
            Ok(format!(
                "mlkem1024v1:{}.{}.{}",
                Base64UrlUnpadded::encode_string(kem_ct),
                Base64UrlUnpadded::encode_string(&iv),
                Base64UrlUnpadded::encode_string(&ct),
            ))
        }
        PublicJwk::Akp { alg, pub_key, .. } if alg == "X-Wing" => {
            if !policy.effective_algorithm_state("X-Wing").can_mint()
                || !policy.effective_algorithm_state("hkdf-sha256").can_mint()
            {
                return Err(CoseError::CryptoFailed);
            }
            let raw =
                Base64UrlUnpadded::decode_vec(pub_key).map_err(|_| CoseError::CryptoFailed)?;
            if raw.len() != XWING_EK_MLKEM_LEN + 32 {
                return Err(CoseError::Malformed(
                    "invalid X-Wing public key length".into(),
                ));
            }
            let ek_arr: ml_kem::Key<ml_kem_768::EncapsulationKey> = raw[..XWING_EK_MLKEM_LEN]
                .try_into()
                .map_err(|_| CoseError::CryptoFailed)?;
            let ek =
                ml_kem_768::EncapsulationKey::new(&ek_arr).map_err(|_| CoseError::CryptoFailed)?;
            let (ct_m, ss_m) = ek.encapsulate();
            let pk_x_bytes: [u8; 32] = raw[XWING_EK_MLKEM_LEN..]
                .try_into()
                .map_err(|_| CoseError::CryptoFailed)?;
            let pk_x = X25519PublicKey::from(pk_x_bytes);
            let eph_x = X25519StaticSecret::random();
            let ct_x = X25519PublicKey::from(&eph_x);
            let ss_x = eph_x.diffie_hellman(&pk_x);
            let ss = xwing_combine(
                ss_m.as_slice(),
                ss_x.as_bytes(),
                ct_x.as_bytes(),
                &pk_x_bytes,
            );
            let mut kem_ct = Vec::with_capacity(XWING_CT_MLKEM_LEN + 32);
            kem_ct.extend_from_slice(ct_m.as_slice());
            kem_ct.extend_from_slice(ct_x.as_bytes());
            let key = KdfAlg::HkdfSha256
                .derive_32(&ss, &kem_ct, ACCESS_LOG_INFO_XWING)
                .map_err(|_| CoseError::CryptoFailed)?;
            let mut iv = [0u8; 12];
            getrandom::fill(&mut iv).map_err(|_| CoseError::CryptoFailed)?;
            let ct = AeadAlg::Aes256Gcm
                .encrypt(&key, &iv, plaintext, &kem_ct)
                .map_err(|_| CoseError::CryptoFailed)?;
            Ok(format!(
                "xwing1:{}.{}.{}",
                Base64UrlUnpadded::encode_string(&kem_ct),
                Base64UrlUnpadded::encode_string(&iv),
                Base64UrlUnpadded::encode_string(&ct),
            ))
        }
        PublicJwk::Ec { crv, x, y, .. } if crv == "P-256" => {
            if !policy
                .effective_algorithm_state("ECDH-ES+HKDF-256")
                .can_mint()
                || !policy.effective_algorithm_state("hkdf-sha256").can_mint()
            {
                return Err(CoseError::CryptoFailed);
            }
            let xb = Base64UrlUnpadded::decode_vec(x).map_err(|_| CoseError::CryptoFailed)?;
            let yb = Base64UrlUnpadded::decode_vec(y).map_err(|_| CoseError::CryptoFailed)?;
            if xb.len() != 32 || yb.len() != 32 {
                return Err(CoseError::CryptoFailed);
            }
            let mut uncompressed = [0u8; 65];
            uncompressed[0] = 0x04;
            uncompressed[1..33].copy_from_slice(&xb);
            uncompressed[33..65].copy_from_slice(&yb);
            let point = Sec1Point::from_bytes(uncompressed).map_err(|_| CoseError::CryptoFailed)?;
            let recip_pk = P256PublicKey::from_sec1_point(&point)
                .into_option()
                .ok_or(CoseError::CryptoFailed)?;
            let eph = EphemeralSecret::generate();
            let eph_pk = P256PublicKey::from(&eph);
            let shared = eph.diffie_hellman(&recip_pk);
            let epk_raw = eph_pk.to_sec1_point(false);
            let epk_bytes = epk_raw.as_bytes();
            let key = KdfAlg::HkdfSha256
                .derive_32(
                    shared.raw_secret_bytes().as_slice(),
                    epk_bytes,
                    ACCESS_LOG_INFO_ECIES_P256,
                )
                .map_err(|_| CoseError::CryptoFailed)?;
            let mut iv = [0u8; 12];
            getrandom::fill(&mut iv).map_err(|_| CoseError::CryptoFailed)?;
            let ct = AeadAlg::Aes256Gcm
                .encrypt(&key, &iv, plaintext, epk_bytes)
                .map_err(|_| CoseError::CryptoFailed)?;
            Ok(format!(
                "eciesp256v1:{}.{}.{}",
                Base64UrlUnpadded::encode_string(epk_bytes),
                Base64UrlUnpadded::encode_string(&iv),
                Base64UrlUnpadded::encode_string(&ct),
            ))
        }
        _ => Err(CoseError::Malformed(
            "unsupported audit public key (expected P-256, X-Wing, or ML-KEM-1024)".into(),
        )),
    }
}

/// Opens a write-only public-key sealed entry (`mlkem1024v1:`, `xwing1:`, or `eciesp256v1:`).
pub fn open_write_only_private_key(
    sealed: &str,
    priv_key: &EncryptionPrivateKey,
    policy: &crate::agility::AgilityPolicy,
) -> Result<Vec<u8>, CoseError> {
    use crate::agility::{AeadAlg, KdfAlg};
    if !policy.effective_algorithm_state("AES-256-GCM").can_verify() {
        return Err(CoseError::CryptoFailed);
    }
    let (prefix, kem_name, kdf_name, kdf_alg, info_label) = if sealed.starts_with("mlkem1024v1:") {
        (
            "mlkem1024v1:",
            "ML-KEM-1024",
            "hkdf-sha384",
            KdfAlg::HkdfSha384,
            ACCESS_LOG_INFO_MLKEM1024,
        )
    } else if sealed.starts_with("xwing1:") {
        (
            "xwing1:",
            "X-Wing",
            "hkdf-sha256",
            KdfAlg::HkdfSha256,
            ACCESS_LOG_INFO_XWING,
        )
    } else if sealed.starts_with("eciesp256v1:") {
        (
            "eciesp256v1:",
            "ECDH-ES+HKDF-256",
            "hkdf-sha256",
            KdfAlg::HkdfSha256,
            ACCESS_LOG_INFO_ECIES_P256,
        )
    } else {
        return Err(CoseError::Malformed(
            "unknown write-only sealing prefix".into(),
        ));
    };
    if !policy.effective_algorithm_state(kem_name).can_verify()
        || !policy.effective_algorithm_state(kdf_name).can_verify()
    {
        return Err(CoseError::CryptoFailed);
    }
    let body = &sealed[prefix.len()..];
    let mut parts = body.split('.');
    let kem_ct_b64 = parts.next().ok_or(CoseError::CryptoFailed)?;
    let iv_b64 = parts.next().ok_or(CoseError::CryptoFailed)?;
    let ct_b64 = parts.next().ok_or(CoseError::CryptoFailed)?;
    if parts.next().is_some() {
        return Err(CoseError::CryptoFailed);
    }
    let kem_ct = Base64UrlUnpadded::decode_vec(kem_ct_b64).map_err(|_| CoseError::CryptoFailed)?;
    let iv_vec = Base64UrlUnpadded::decode_vec(iv_b64).map_err(|_| CoseError::CryptoFailed)?;
    let iv: [u8; 12] = iv_vec.try_into().map_err(|_| CoseError::CryptoFailed)?;
    let ct = Base64UrlUnpadded::decode_vec(ct_b64).map_err(|_| CoseError::CryptoFailed)?;

    let shared_secret: [u8; 32] = match (prefix, priv_key) {
        ("mlkem1024v1:", EncryptionPrivateKey::MlKem1024 { dk_mlkem, .. }) => {
            let seed: ml_kem::Seed = dk_mlkem
                .as_slice()
                .try_into()
                .map_err(|_| CoseError::CryptoFailed)?;
            let dk = ml_kem_1024::DecapsulationKey::from_seed(seed);
            let ct_arr: ml_kem_1024::Ciphertext = kem_ct
                .as_slice()
                .try_into()
                .map_err(|_| CoseError::CryptoFailed)?;
            let ss = dk.decapsulate(&ct_arr);
            let mut out = [0u8; 32];
            out.copy_from_slice(ss.as_slice());
            out
        }
        (
            "xwing1:",
            EncryptionPrivateKey::XWing {
                dk_mlkem,
                sk_x25519,
                pk_x25519,
                ..
            },
        ) => {
            if kem_ct.len() != XWING_CT_MLKEM_LEN + 32 {
                return Err(CoseError::CryptoFailed);
            }
            let seed: ml_kem::Seed = dk_mlkem
                .as_slice()
                .try_into()
                .map_err(|_| CoseError::CryptoFailed)?;
            let dk = ml_kem_768::DecapsulationKey::from_seed(seed);
            let ct_arr: ml_kem_768::Ciphertext = kem_ct[..XWING_CT_MLKEM_LEN]
                .try_into()
                .map_err(|_| CoseError::CryptoFailed)?;
            let ss_m = dk.decapsulate(&ct_arr);
            let ct_x_bytes: [u8; 32] = kem_ct[XWING_CT_MLKEM_LEN..]
                .try_into()
                .map_err(|_| CoseError::CryptoFailed)?;
            let sk_x = X25519StaticSecret::from(*sk_x25519);
            let ss_x = sk_x.diffie_hellman(&X25519PublicKey::from(ct_x_bytes));
            xwing_combine(ss_m.as_slice(), ss_x.as_bytes(), &ct_x_bytes, pk_x25519)
        }
        ("eciesp256v1:", EncryptionPrivateKey::EcdhP256 { secret_bytes, .. }) => {
            let point = Sec1Point::from_bytes(&kem_ct).map_err(|_| CoseError::CryptoFailed)?;
            let eph_pk = P256PublicKey::from_sec1_point(&point)
                .into_option()
                .ok_or(CoseError::CryptoFailed)?;
            let sk =
                P256SecretKey::from_slice(secret_bytes).map_err(|_| CoseError::CryptoFailed)?;
            let shared = p256::ecdh::diffie_hellman(sk.to_nonzero_scalar(), eph_pk.as_affine());
            let mut out = [0u8; 32];
            out.copy_from_slice(shared.raw_secret_bytes().as_slice());
            out
        }
        _ => return Err(CoseError::CryptoFailed),
    };

    let key = kdf_alg
        .derive_32(&shared_secret, &kem_ct, info_label)
        .map_err(|_| CoseError::CryptoFailed)?;
    AeadAlg::Aes256Gcm
        .decrypt(&key, &iv, &ct, &kem_ct)
        .map_err(|_| CoseError::CryptoFailed)
}

#[cfg(test)]
mod tests {
    use super::*;
    use send_types::{DeliveryBody, ManifestEncryptionKey, RelayEndpoint};

    #[test]
    fn xwing_sign_then_encrypt_roundtrip_and_expiry_binding() {
        let sender = Es256SigningKeyPair::generate().unwrap();
        let recipient = Es256SigningKeyPair::generate().unwrap();
        let rec_xwing = EncryptionPrivateKey::generate_xwing("#enc-xwing");
        let rec_p256 = EncryptionPrivateKey::generate_p256("#enc-p256").unwrap();

        let now = 1_800_000_000;
        let unsigned_manifest = EndpointManifest {
            schema: "sorane.delivery.manifest.v2".into(),
            subject_did: recipient.did.clone(),
            seq: 1,
            updated_at: now,
            expires_at: now + 86400,
            encryption_keys: vec![
                ManifestEncryptionKey {
                    id: rec_xwing.id().into(),
                    alg: rec_xwing.alg_name().into(),
                    status: None,
                    decrypt_only_until: None,
                    holder_label: None,
                    role: None,
                    public_key_jwk: rec_xwing.public_jwk().clone(),
                },
                ManifestEncryptionKey {
                    id: rec_p256.id().into(),
                    alg: rec_p256.alg_name().into(),
                    status: None,
                    decrypt_only_until: None,
                    holder_label: None,
                    role: None,
                    public_key_jwk: rec_p256.public_jwk().clone(),
                },
            ],
            signing_keys: vec![],
            successor: None,
            submission_policy: None,
            crypto_capabilities: None,
            relays: vec![RelayEndpoint {
                priority: 1,
                url: "https://relay.example.jp/api/delivery/v1".into(),
                provider: "govcloud".into(),
            }],
            proof: None,
        };
        let manifest = sign_manifest(unsigned_manifest, &recipient).unwrap();

        let payload = DeliveryPayload {
            kind: "webrtc.answer".into(),
            filename: None,
            body: DeliveryBody::Text { text: "v=0".into() },
            call_id: None,
            expires_at: Some(now + 30),
            act: None,
        };
        let (env_id, cose_bytes) = seal_delivery_envelope(
            &sender,
            &manifest,
            "doc-1",
            "application/json",
            &payload,
            None,
            now,
        )
        .unwrap();

        // X-Wing key opens it
        let opened =
            open_delivery_envelope(&cose_bytes, &[&rec_xwing], &recipient.did, None, now + 5)
                .unwrap();
        assert_eq!(opened.envelope_id, env_id);
        assert_eq!(opened.payload.kind, "webrtc.answer");

        // P-256 classical key MUST NOT open it (HNDL protection: X-Wing exclusive)
        assert!(
            open_delivery_envelope(&cose_bytes, &[&rec_p256], &recipient.did, None, now + 5,)
                .is_err()
        );

        // Wrong doc_sha256 fails AAD
        assert!(
            open_delivery_envelope(
                &cose_bytes,
                &[&rec_xwing],
                &recipient.did,
                Some("deadbeef"),
                now + 5,
            )
            .is_err()
        );

        // Expired payload fails
        assert!(matches!(
            open_delivery_envelope(&cose_bytes, &[&rec_xwing], &recipient.did, None, now + 60),
            Err(CoseError::Expired)
        ));

        // WebRTC signaling call_id bound in external AAD (byte-for-byte parity with TS)
        let call_payload = DeliveryPayload {
            kind: "webrtc.offer".into(),
            filename: None,
            body: DeliveryBody::Text {
                text: "v=0 offer".into(),
            },
            call_id: Some("call-2026-xyz".into()),
            expires_at: Some(now + 30),
            act: None,
        };
        let mut seal_opts = SealEnvelopeOptions::new(now);
        seal_opts.call_id = Some("call-2026-xyz");
        let (_, call_cose) = seal_delivery_envelope_with_options(
            &sender,
            &manifest,
            "doc-call",
            "application/json",
            &call_payload,
            &seal_opts,
        )
        .unwrap();

        // Missing or wrong call_id must fail AAD verification
        let mut open_opts = OpenEnvelopeOptions::new(now + 5);
        assert!(
            open_delivery_envelope_with_manifest(
                &call_cose,
                &[&rec_xwing],
                &recipient.did,
                &open_opts
            )
            .is_err()
        );
        open_opts.call_id = Some("call-wrong");
        assert!(
            open_delivery_envelope_with_manifest(
                &call_cose,
                &[&rec_xwing],
                &recipient.did,
                &open_opts
            )
            .is_err()
        );

        // Matching call_id opens cleanly
        open_opts.call_id = Some("call-2026-xyz");
        let opened_call = open_delivery_envelope_with_manifest(
            &call_cose,
            &[&rec_xwing],
            &recipient.did,
            &open_opts,
        )
        .unwrap();
        assert_eq!(
            opened_call.envelope.payload.call_id.as_deref(),
            Some("call-2026-xyz")
        );
    }

    #[test]
    fn key_succession_cert_requires_both_old_and_new_signatures() {
        let old_k = Es256SigningKeyPair::generate().unwrap();
        let new_k = Es256SigningKeyPair::generate().unwrap();
        let cert = sign_key_succession(&old_k, &new_k, 1_800_000_000).unwrap();
        verify_key_succession(&cert).unwrap();

        let mut tampered = cert.clone();
        tampered.issued_at += 1;
        assert!(verify_key_succession(&tampered).is_err());

        let mut same = cert;
        same.new_did = same.old_did.clone();
        assert!(verify_key_succession(&same).is_err());
    }

    #[test]
    fn delegated_agent_envelope_roundtrip_hitl_and_revocation() {
        use crate::delegation::{
            VerifiedActor, compute_delegation_digest, issue_approval_attestation,
            issue_delegation_credential,
        };
        use send_types::{
            ActorClaim, ActorType, AgentDelegationSubject, DelegationConstraints, DelegationScope,
            ManifestSigningKey, SubmissionPolicy,
        };

        let principal = Es256SigningKeyPair::generate().unwrap();
        let agent = Es256SigningKeyPair::generate().unwrap();
        let recipient = Es256SigningKeyPair::generate().unwrap();
        let rec_xwing = EncryptionPrivateKey::generate_xwing("#enc-xwing");
        let now = 1_800_000_000u64;
        let now_ms = now * 1_000;

        let make_manifest = |owner: &Es256SigningKeyPair,
                             seq: u64,
                             enc_keys: Vec<ManifestEncryptionKey>,
                             signing_keys: Vec<ManifestSigningKey>| {
            sign_manifest(
                EndpointManifest {
                    schema: "sorane.delivery.manifest.v2".into(),
                    subject_did: owner.did.clone(),
                    seq,
                    updated_at: now,
                    expires_at: now + 86_400,
                    encryption_keys: enc_keys,
                    signing_keys,
                    successor: None,
                    submission_policy: None,
                    crypto_capabilities: None,
                    relays: vec![RelayEndpoint {
                        priority: 1,
                        url: "https://relay.example.jp/api/delivery/v1".into(),
                        provider: "govcloud".into(),
                    }],
                    proof: None,
                },
                owner,
            )
            .unwrap()
        };

        let rec_manifest = make_manifest(
            &recipient,
            1,
            vec![ManifestEncryptionKey {
                id: rec_xwing.id().into(),
                alg: rec_xwing.alg_name().into(),
                status: None,
                decrypt_only_until: None,
                holder_label: None,
                role: None,
                public_key_jwk: rec_xwing.public_jwk().clone(),
            }],
            vec![],
        );

        let principal_xwing = EncryptionPrivateKey::generate_xwing("#sender-enc");
        let principal_enc_entry = ManifestEncryptionKey {
            id: principal_xwing.id().into(),
            alg: principal_xwing.alg_name().into(),
            status: None,
            decrypt_only_until: None,
            holder_label: None,
            role: None,
            public_key_jwk: principal_xwing.public_jwk().clone(),
        };

        let sender_manifest = make_manifest(
            &principal,
            2,
            vec![principal_enc_entry.clone()],
            vec![ManifestSigningKey {
                id: "#agent-1".into(),
                alg: "ES256".into(),
                actor_type: Some(ActorType::AiAgent),
                actor_did: Some(agent.did.clone()),
                agent_label: Some("filing-bot".into()),
                scopes: Some(vec![DelegationScope::EnvelopeSend]),
                expires_at: Some(now + 3600),
                public_key_jwk: agent.public_jwk.clone(),
            }],
        );

        let vc = issue_delegation_credential(
            &principal,
            AgentDelegationSubject {
                id: agent.did.clone(),
                principal_did: principal.did.clone(),
                signing_key_id: "#agent-1".into(),
                encryption_key_id: None,
                actor_type: ActorType::AiAgent,
                agent_label: "filing-bot".into(),
                scopes: vec![DelegationScope::EnvelopeSend],
                constraints: Some(DelegationConstraints {
                    require_human_countersign_for: vec![DelegationScope::EnvelopeSend],
                    ..Default::default()
                }),
                min_manifest_seq: Some(2),
                parent_delegation: None,
            },
            None,
            now_ms - 10_000,
            now_ms + 3_600_000,
        )
        .unwrap();
        let digest = compute_delegation_digest(&vc).unwrap();
        let signer = DelegatedSigner {
            principal_did: &principal.did,
            signing_key: &agent,
            signing_key_id: "#agent-1",
        };

        // 1. Missing HITL countersignature must be rejected
        let payload_no_hitl = DeliveryPayload {
            kind: "text".into(),
            filename: None,
            body: DeliveryBody::Text {
                text: "draft submission".into(),
            },
            call_id: None,
            expires_at: None,
            act: Some(ActorClaim {
                actor_type: ActorType::AiAgent,
                actor_did: agent.did.clone(),
                on_behalf_of: principal.did.clone(),
                signing_key_id: "#agent-1".into(),
                delegation_digest: digest,
                delegation_vc: Some(vc.clone()),
                runtime: None,
                human_approval: None,
            }),
        };
        let (_, cose_no_hitl) = seal_delivery_envelope_with_signer(
            &signer,
            &rec_manifest,
            "doc-hitl",
            "application/json",
            &payload_no_hitl,
            None,
            now,
        )
        .unwrap();
        let mut opts = OpenEnvelopeOptions::new(now);
        opts.sender_manifest = Some(&sender_manifest);
        opts.required_action = Some(DelegationScope::EnvelopeSend);
        assert!(
            open_delivery_envelope_with_manifest(
                &cose_no_hitl,
                &[&rec_xwing],
                &recipient.did,
                &opts
            )
            .is_err()
        );

        // 2. With valid Principal HITL ApprovalAttestation -> VerifiedActor::DelegatedAgent
        let doc_sha = Digest32::from_bytes([0xab; 32]);
        let doc_sha_hex = doc_sha.to_hex();
        let approval =
            issue_approval_attestation(&principal, recipient.did.clone(), doc_sha, digest, now_ms)
                .unwrap();
        let mut payload_ok = payload_no_hitl;
        payload_ok.act.as_mut().unwrap().human_approval = Some(approval);
        let (_, cose_ok) = seal_delivery_envelope_with_signer(
            &signer,
            &rec_manifest,
            "doc-hitl",
            "application/json",
            &payload_ok,
            Some(&doc_sha_hex),
            now,
        )
        .unwrap();
        opts.doc_sha256 = Some(&doc_sha_hex);
        let opened =
            open_delivery_envelope_with_manifest(&cose_ok, &[&rec_xwing], &recipient.did, &opts)
                .unwrap();
        assert_eq!(opened.envelope.sender_did, principal.did);
        match opened.actor {
            VerifiedActor::DelegatedAgent {
                principal_did,
                actor_did,
                human_approved,
                ..
            } => {
                assert_eq!(principal_did, principal.did);
                assert_eq!(actor_did, agent.did);
                assert!(human_approved);
            }
            other => panic!("expected DelegatedAgent, got {other:?}"),
        }

        // 3. Recipient submission_policy blocking delegated agents must reject
        let block_policy = SubmissionPolicy {
            allow_delegated_agents: Some(false),
            ..Default::default()
        };
        opts.recipient_submission_policy = Some(&block_policy);
        assert!(
            open_delivery_envelope_with_manifest(&cose_ok, &[&rec_xwing], &recipient.did, &opts)
                .is_err()
        );

        // 4. Revoking subkey from sender_manifest immediately rejects
        let revoked_manifest = make_manifest(&principal, 3, vec![principal_enc_entry], vec![]);
        opts.recipient_submission_policy = None;
        opts.sender_manifest = Some(&revoked_manifest);
        assert!(
            open_delivery_envelope_with_manifest(&cose_ok, &[&rec_xwing], &recipient.did, &opts)
                .is_err()
        );
    }

    #[test]
    fn ml_dsa_65_87_and_ml_kem_1024_roundtrip_succession_and_ts_cross_lang_parity() {
        // 1. Cross-language keygen parity against @noble/post-quantum 0.7.1 (TypeScript)
        let seed32 = [0x42u8; 32];
        let kp65 = SigningKeyPair::from_ml_dsa_65_seed(seed32).unwrap();
        let kp87 = SigningKeyPair::from_ml_dsa_87_seed(seed32).unwrap();
        let PublicJwk::Akp {
            pub_key: pk65_b64, ..
        } = kp65.public_jwk()
        else {
            panic!("expected AKP ML-DSA-65");
        };
        let PublicJwk::Akp {
            pub_key: pk87_b64, ..
        } = kp87.public_jwk()
        else {
            panic!("expected AKP ML-DSA-87");
        };
        let pk65_bytes = Base64UrlUnpadded::decode_vec(pk65_b64).unwrap();
        let pk87_bytes = Base64UrlUnpadded::decode_vec(pk87_b64).unwrap();
        assert_eq!(pk65_bytes.len(), ML_DSA_65_PUBLIC_KEY_BYTES);
        assert_eq!(pk87_bytes.len(), ML_DSA_87_PUBLIC_KEY_BYTES);
        assert_eq!(
            hex::encode(Sha256::digest(&pk65_bytes)),
            "2f40048b7202cf1d33e0af88f0695e076d00fea5be3d201d667021afe09c23c1"
        );
        assert_eq!(
            hex::encode(Sha256::digest(&pk87_bytes)),
            "45a9a541defc3959ee916f5fa0a692dd5fb2141256e8ae59d700cf1fea16aafa"
        );

        let seed64: ml_kem::Seed = [0x24u8; 64].into();
        let dk1024 = ml_kem_1024::DecapsulationKey::from_seed(seed64);
        let ek1024_bytes = dk1024.encapsulation_key().to_bytes();
        assert_eq!(ek1024_bytes.as_slice().len(), ML_KEM_1024_EK_LEN);
        assert_eq!(
            hex::encode(Sha256::digest(ek1024_bytes.as_slice())),
            "e492b94ba50fc517f3f518b29ea7b9c150639d3c209b5a66c6b2e282d04715b2"
        );

        // 2. Relay JWK JSON roundtrip for ML-DSA-65 and ML-DSA-87
        let jwk65_json = kp65.to_relay_signing_key_json().unwrap();
        let loaded65 = SigningKeyPair::from_private_jwk_json(&jwk65_json).unwrap();
        assert_eq!(loaded65.did(), kp65.did());
        let jwk87_json = kp87.to_relay_signing_key_json().unwrap();
        let loaded87 = SigningKeyPair::from_private_jwk_json(&jwk87_json).unwrap();
        assert_eq!(loaded87.did(), kp87.did());

        // 3. Heterogeneous ES256 -> ML-DSA-87 KeySuccessionCert
        let old_es256 = Es256SigningKeyPair::generate().unwrap();
        let cert = sign_key_succession(&old_es256, &kp87, 1_770_000_000).unwrap();
        verify_key_succession(&cert).unwrap();

        // 4. CNSA 2.0 end-to-end envelope: ML-DSA-87 signer + ML-KEM-1024 recipient (preferred over X-Wing/P-256)
        let now = 1_770_000_000u64;
        let rec_mlkem1024 = EncryptionPrivateKey::generate_ml_kem_1024("#enc-mlkem1024-1");
        let rec_xwing = EncryptionPrivateKey::generate_xwing("#enc-xwing-1");
        let rec_p256 = EncryptionPrivateKey::generate_p256("#enc-p256-1").unwrap();
        let manifest = sign_manifest(
            EndpointManifest {
                schema: "sorane.delivery.manifest.v2".into(),
                subject_did: kp87.did().clone(),
                seq: 1,
                updated_at: now,
                expires_at: now + 3600,
                encryption_keys: vec![
                    send_types::ManifestEncryptionKey {
                        id: rec_p256.id().into(),
                        alg: rec_p256.alg_name().into(),
                        status: Some(send_types::EncryptionKeyStatus::Active),
                        decrypt_only_until: None,
                        holder_label: None,
                        role: None,
                        public_key_jwk: rec_p256.public_jwk().clone(),
                    },
                    send_types::ManifestEncryptionKey {
                        id: rec_xwing.id().into(),
                        alg: rec_xwing.alg_name().into(),
                        status: Some(send_types::EncryptionKeyStatus::Active),
                        decrypt_only_until: None,
                        holder_label: None,
                        role: None,
                        public_key_jwk: rec_xwing.public_jwk().clone(),
                    },
                    send_types::ManifestEncryptionKey {
                        id: rec_mlkem1024.id().into(),
                        alg: rec_mlkem1024.alg_name().into(),
                        status: Some(send_types::EncryptionKeyStatus::Active),
                        decrypt_only_until: None,
                        holder_label: None,
                        role: None,
                        public_key_jwk: rec_mlkem1024.public_jwk().clone(),
                    },
                ],
                signing_keys: vec![],
                crypto_capabilities: None,
                relays: vec![send_types::RelayEndpoint {
                    priority: 1,
                    url: "https://relay.example.invalid".into(),
                    provider: "custom".into(),
                }],
                submission_policy: Some(send_types::SubmissionPolicy {
                    require_pqc_encryption: Some(true),
                    ..Default::default()
                }),
                successor: Some(cert),
                proof: None,
            },
            &kp87,
        )
        .unwrap();
        verify_signed_manifest(&manifest, now).unwrap();

        let payload = DeliveryPayload {
            kind: "document".into(),
            filename: Some("cnsa2-doc-1.json".into()),
            body: send_types::DeliveryBody::Inline {
                bytes_b64: Base64UrlUnpadded::encode_string(br#"{"ok":true}"#),
            },
            call_id: None,
            expires_at: Some(now + 3600),
            act: None,
        };
        let (_id, cose) = seal_delivery_envelope(
            &kp65,
            &manifest,
            "cnsa2-doc-1",
            "application/json",
            &payload,
            None,
            now,
        )
        .unwrap();
        assert!(has_only_pqc_recipient_wraps(&cose));

        // ML-KEM-1024 opens it; X-Wing and P-256 must NOT open it (ML-KEM-1024 exclusive selection)
        let opened =
            open_delivery_envelope(&cose, &[&rec_mlkem1024], kp87.did(), None, now).unwrap();
        assert_eq!(opened.sender_did, *kp65.did());
        assert_eq!(opened.payload.filename.as_deref(), Some("cnsa2-doc-1.json"));
        assert!(open_delivery_envelope(&cose, &[&rec_xwing], kp87.did(), None, now).is_err());
        assert!(open_delivery_envelope(&cose, &[&rec_p256], kp87.did(), None, now).is_err());
    }
}
