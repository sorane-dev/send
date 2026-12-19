// SPDX-License-Identifier: MIT OR Apache-2.0
//! Cross-runtime NIST ACVP / FIPS 203 & FIPS 204 deterministic vector verification against `test/fixtures/acvp-pqc-vectors.json`.

#![allow(deprecated)]

use ml_dsa::signature::{Keypair, Signer, Verifier};
use ml_dsa::{
    MlDsa65, MlDsa87, Seed as MlDsaSeed, Signature as MlDsaSignature, SigningKey as MlDsaSigningKey,
};
use ml_kem::{Decapsulate, KeyExport, ml_kem_768, ml_kem_1024};
use send_crypto::agility::cshake256;
use serde::Deserialize;
use sha2::{Digest, Sha256};
use sha3::Sha3_256;
use x25519_dalek::{PublicKey as X25519PublicKey, StaticSecret as X25519StaticSecret};

#[derive(Deserialize)]
struct KemVector {
    seed_hex: String,
    encap_randomness_hex: String,
    expected_ek_sha256: String,
    expected_ct_sha256: String,
    expected_shared_secret_hex: String,
}

#[derive(Deserialize)]
struct DsaVector {
    seed_hex: String,
    message_utf8: String,
    expected_pk_sha256: String,
    expected_sig_sha256: String,
}

#[derive(Deserialize)]
struct AcvpFixture {
    ml_kem_1024: KemVector,
    xwing: KemVector,
    ml_dsa_65: DsaVector,
    ml_dsa_87: DsaVector,
}

fn load_fixture() -> AcvpFixture {
    let raw = include_str!("../../../test/fixtures/acvp-pqc-vectors.json");
    serde_json::from_str(raw).expect("parse acvp-pqc-vectors.json")
}

#[test]
fn fips_203_ml_kem_1024_and_xwing_acvp_vectors_match_ts_byte_for_byte() {
    let fix = load_fixture();

    // 1. ML-KEM-1024 deterministic keygen + deterministic encap + decap + implicit rejection
    {
        let v = &fix.ml_kem_1024;
        let seed_bytes = hex::decode(&v.seed_hex).unwrap();
        let seed64: ml_kem::Seed = seed_bytes.as_slice().try_into().unwrap();
        let dk = ml_kem_1024::DecapsulationKey::from_seed(seed64);
        let ek = dk.encapsulation_key();
        assert_eq!(
            hex::encode(Sha256::digest(ek.to_bytes().as_slice())),
            v.expected_ek_sha256
        );

        let m_bytes = hex::decode(&v.encap_randomness_hex).unwrap();
        let m: ml_kem::B32 = m_bytes.as_slice().try_into().unwrap();
        let (ct, ss_enc) = ek.encapsulate_deterministic(&m);
        assert_eq!(
            hex::encode(Sha256::digest(ct.as_slice())),
            v.expected_ct_sha256
        );
        assert_eq!(hex::encode(ss_enc.as_slice()), v.expected_shared_secret_hex);

        let ss_dec = dk.decapsulate(&ct);
        assert_eq!(hex::encode(ss_dec.as_slice()), v.expected_shared_secret_hex);

        let mut bad_ct_bytes = ct.as_slice().to_vec();
        bad_ct_bytes[0] ^= 0xff;
        let bad_ct: ml_kem_1024::Ciphertext = bad_ct_bytes.as_slice().try_into().unwrap();
        let ss_bad = dk.decapsulate(&bad_ct);
        assert_ne!(hex::encode(ss_bad.as_slice()), v.expected_shared_secret_hex);
    }

    // 2. X-Wing (ML-KEM-768 + X25519 + SHA3-256) deterministic keygen + encap + decap
    {
        let v = &fix.xwing;
        let seed32 = hex::decode(&v.seed_hex).unwrap();
        let expanded = cshake256(&seed32, 96, b"", b"");

        let dk_m = ml_kem_768::DecapsulationKey::from_seed(expanded[..64].try_into().unwrap());
        let ek_m = dk_m.encapsulation_key();
        let sk_x = X25519StaticSecret::from(<[u8; 32]>::try_from(&expanded[64..96]).unwrap());
        let pk_x = X25519PublicKey::from(&sk_x);

        let mut xwing_pk = Vec::with_capacity(1184 + 32);
        xwing_pk.extend_from_slice(ek_m.to_bytes().as_slice());
        xwing_pk.extend_from_slice(pk_x.as_bytes());
        assert_eq!(hex::encode(Sha256::digest(&xwing_pk)), v.expected_ek_sha256);

        let rand64 = hex::decode(&v.encap_randomness_hex).unwrap();
        let m_kem: ml_kem::B32 = rand64[..32].try_into().unwrap();
        let (ct_m, ss_m) = ek_m.encapsulate_deterministic(&m_kem);
        let eph_x = X25519StaticSecret::from(<[u8; 32]>::try_from(&rand64[32..64]).unwrap());
        let ct_x = X25519PublicKey::from(&eph_x);
        let ss_x_enc = eph_x.diffie_hellman(&pk_x);

        let combine = |ss_mlkem: &[u8], ss_x25519: &[u8], ctx: &[u8], pkx: &[u8]| -> [u8; 32] {
            let mut h = Sha3_256::new();
            Digest::update(&mut h, ss_mlkem);
            Digest::update(&mut h, ss_x25519);
            Digest::update(&mut h, ctx);
            Digest::update(&mut h, pkx);
            Digest::update(&mut h, b"\\.//^\\");
            Digest::finalize(h).into()
        };

        let mut xwing_ct = Vec::with_capacity(1088 + 32);
        xwing_ct.extend_from_slice(ct_m.as_slice());
        xwing_ct.extend_from_slice(ct_x.as_bytes());
        assert_eq!(hex::encode(Sha256::digest(&xwing_ct)), v.expected_ct_sha256);

        let ss_enc = combine(
            ss_m.as_slice(),
            ss_x_enc.as_bytes(),
            ct_x.as_bytes(),
            pk_x.as_bytes(),
        );
        assert_eq!(hex::encode(ss_enc), v.expected_shared_secret_hex);

        let ss_m_dec = dk_m.decapsulate(&ct_m);
        let ss_x_dec = sk_x.diffie_hellman(&ct_x);
        let ss_dec = combine(
            ss_m_dec.as_slice(),
            ss_x_dec.as_bytes(),
            ct_x.as_bytes(),
            pk_x.as_bytes(),
        );
        assert_eq!(hex::encode(ss_dec), v.expected_shared_secret_hex);
    }
}

#[test]
fn fips_204_ml_dsa_65_and_87_deterministic_vectors_match_ts_byte_for_byte() {
    let fix = load_fixture();

    // ML-DSA-65
    {
        let v = &fix.ml_dsa_65;
        let seed_bytes = hex::decode(&v.seed_hex).unwrap();
        let seed: MlDsaSeed = seed_bytes.as_slice().try_into().unwrap();
        let sk = MlDsaSigningKey::<MlDsa65>::from_seed(&seed);
        let vk = sk.verifying_key();
        assert_eq!(
            hex::encode(Sha256::digest(vk.encode().as_slice())),
            v.expected_pk_sha256
        );

        let sig = sk.sign(v.message_utf8.as_bytes());
        let sig_bytes = sig.encode();
        assert_eq!(
            hex::encode(Sha256::digest(sig_bytes.as_slice())),
            v.expected_sig_sha256
        );
        assert!(vk.verify(v.message_utf8.as_bytes(), &sig).is_ok());

        let mut bad_msg = v.message_utf8.as_bytes().to_vec();
        bad_msg[0] ^= 0x01;
        assert!(vk.verify(&bad_msg, &sig).is_err());

        let mut raw_sig = sig_bytes.as_slice().to_vec();
        raw_sig[10] ^= 0x80;
        if let Some(bad_sig) =
            MlDsaSignature::<MlDsa65>::decode(&raw_sig.as_slice().try_into().unwrap())
        {
            assert!(vk.verify(v.message_utf8.as_bytes(), &bad_sig).is_err());
        }
    }

    // ML-DSA-87
    {
        let v = &fix.ml_dsa_87;
        let seed_bytes = hex::decode(&v.seed_hex).unwrap();
        let seed: MlDsaSeed = seed_bytes.as_slice().try_into().unwrap();
        let sk = MlDsaSigningKey::<MlDsa87>::from_seed(&seed);
        let vk = sk.verifying_key();
        assert_eq!(
            hex::encode(Sha256::digest(vk.encode().as_slice())),
            v.expected_pk_sha256
        );

        let sig = sk.sign(v.message_utf8.as_bytes());
        let sig_bytes = sig.encode();
        assert_eq!(
            hex::encode(Sha256::digest(sig_bytes.as_slice())),
            v.expected_sig_sha256
        );
        assert!(vk.verify(v.message_utf8.as_bytes(), &sig).is_ok());

        let mut bad_msg = v.message_utf8.as_bytes().to_vec();
        bad_msg[0] ^= 0x01;
        assert!(vk.verify(&bad_msg, &sig).is_err());
    }
}
