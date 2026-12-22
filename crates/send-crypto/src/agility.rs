// SPDX-License-Identifier: MIT OR Apache-2.0
//! Full-Stack Cryptographic Agility, Camellia-256-GCM, ChaCha20-Poly1305, KMAC256,
//! SLH-DSA (FIPS 205), and experimental FN-DSA-512 (FIPS 206 draft) support for Rust.
//!
//! Matches:
//!   - `docs/design/crypto-agility-and-fire-drill.md`
//!   - `docs/formal/delivery/DeliverySpec/CryptoAgility.lean`
//!   - `protocol/crypto-agility.ts`

use aes_gcm::{
    Aes256Gcm, KeyInit as AeadKeyInit, Nonce as AesNonce,
    aead::{Aead, Payload},
};
use camellia::Camellia256;
use camellia::cipher::BlockCipherEncrypt;
use chacha20poly1305::{ChaCha20Poly1305, Nonce as ChaChaNonce};
use fn_dsa::{
    DOMAIN_NONE, FN_DSA_LOGN_512, HASH_ID_RAW, KeyPairGenerator, KeyPairGeneratorStandard,
    SigningKey as FnDsaSigningKeyTrait, SigningKeyStandard, VerifyingKey as FnDsaVerifyingKeyTrait,
    VerifyingKeyStandard, sign_key_size, signature_size, vrfy_key_size,
};
use hkdf::Hkdf;
use sha2::{Digest as Sha2Digest, Sha256, Sha384, Sha512};
use sha3::Sha3_256;
use slh_dsa::{
    Sha2_128f, Sha2_256f, Shake128f, Shake256f, Signature as SlhSignature,
    SigningKey as SlhSigningKey, VerifyingKey as SlhVerifyingKey,
    signature::{Keypair, Signer, Verifier},
};
use thiserror::Error;

// ============================================================================
// 1. Errors & Lifecycle Policy
// ============================================================================

#[derive(Debug, Error)]
pub enum AgilityError {
    #[error("algorithm {0} is not permitted under active agility policy")]
    PolicyDenied(String),
    #[error("invalid agility policy: {0}")]
    InvalidPolicy(String),
    #[error("invalid key length: expected {expected}, got {got}")]
    InvalidKeyLength { expected: usize, got: usize },
    #[error("invalid nonce/iv length: expected {expected}, got {got}")]
    InvalidNonceLength { expected: usize, got: usize },
    #[error("AEAD encryption failed: {0}")]
    EncryptFailed(String),
    #[error("AEAD decryption/authentication failed: {0}")]
    DecryptFailed(String),
    #[error("signature operation failed: {0}")]
    SignatureFailed(String),
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum CryptoFamily {
    Sha2,
    Sha3,
    Blake3,
    Aes,
    Camellia,
    ChaCha20,
    EcdsaP256,
    EcdhP256,
    MlKem,
    X25519,
    MlDsa,
    FnDsa,
    SlhDsa,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum LifecycleState {
    Preferred,
    Allowed,
    VerifyOnly,
    Denied,
}

impl LifecycleState {
    pub fn can_mint(self) -> bool {
        matches!(self, Self::Preferred | Self::Allowed)
    }

    pub fn can_verify(self) -> bool {
        matches!(self, Self::Preferred | Self::Allowed | Self::VerifyOnly)
    }

    pub fn min(self, other: Self) -> Self {
        match (self, other) {
            (Self::Denied, _) | (_, Self::Denied) => Self::Denied,
            (Self::VerifyOnly, _) | (_, Self::VerifyOnly) => Self::VerifyOnly,
            (Self::Allowed, _) | (_, Self::Allowed) => Self::Allowed,
            (Self::Preferred, Self::Preferred) => Self::Preferred,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AgilityPolicy {
    pub sha2: LifecycleState,
    pub sha3: LifecycleState,
    pub aes: LifecycleState,
    pub camellia: LifecycleState,
    pub chacha20: LifecycleState,
    pub ecdsa_p256: LifecycleState,
    pub ecdh_p256: LifecycleState,
    pub ml_kem: LifecycleState,
    pub x25519: LifecycleState,
    pub ml_dsa: LifecycleState,
    pub fn_dsa: LifecycleState,
    pub slh_dsa: LifecycleState,
    /// Minimum NIST post-quantum security category required for minting (0 = no floor, 5 = CNSA 2.0).
    pub min_quantum_security_level: u8,
}

impl Default for AgilityPolicy {
    fn default() -> Self {
        Self {
            sha2: LifecycleState::Preferred,
            sha3: LifecycleState::Allowed,
            aes: LifecycleState::Preferred,
            camellia: LifecycleState::Denied,
            chacha20: LifecycleState::Allowed,
            ecdsa_p256: LifecycleState::Allowed,
            ecdh_p256: LifecycleState::Allowed,
            ml_kem: LifecycleState::Preferred,
            x25519: LifecycleState::Preferred,
            ml_dsa: LifecycleState::Preferred,
            fn_dsa: LifecycleState::Denied,
            slh_dsa: LifecycleState::Allowed,
            min_quantum_security_level: 0,
        }
    }
}

impl AgilityPolicy {
    pub fn es256_verify_only_fire_drill() -> Self {
        Self {
            ecdsa_p256: LifecycleState::VerifyOnly,
            fn_dsa: LifecycleState::Preferred,
            ml_dsa: LifecycleState::Preferred,
            sha3: LifecycleState::Preferred,
            ..Self::default()
        }
    }

    pub fn sha2_kill_switch_fire_drill(mode: LifecycleState) -> Self {
        Self {
            sha2: mode,
            sha3: LifecycleState::Preferred,
            fn_dsa: LifecycleState::Preferred,
            ml_dsa: LifecycleState::Preferred,
            ..Self::default()
        }
    }

    pub fn aes_kill_switch_fire_drill() -> Self {
        Self {
            aes: LifecycleState::Denied,
            camellia: LifecycleState::Preferred,
            chacha20: LifecycleState::Allowed,
            ..Self::default()
        }
    }

    /// NSA CNSA 2.0 strict profile: AES-256, SHA-384/SHA-512, ML-KEM-1024, ML-DSA-87 (NIST Cat. 5).
    /// Note: ML-DSA internally uses SHAKE256 (SHA-3 family), so `sha3` stays `Allowed` for ML-DSA
    /// while `min_quantum_security_level = 5` blocks SHA-256, SHA3-256, KMAC256, ML-KEM-768, and ML-DSA-65.
    pub fn cnsa2_strict() -> Self {
        Self {
            sha2: LifecycleState::Preferred,
            sha3: LifecycleState::Allowed,
            aes: LifecycleState::Preferred,
            camellia: LifecycleState::Denied,
            chacha20: LifecycleState::Denied,
            ecdsa_p256: LifecycleState::Denied,
            ecdh_p256: LifecycleState::Denied,
            ml_kem: LifecycleState::Preferred,
            x25519: LifecycleState::Denied,
            ml_dsa: LifecycleState::Preferred,
            fn_dsa: LifecycleState::Denied,
            slh_dsa: LifecycleState::Denied,
            min_quantum_security_level: 5,
        }
    }

    /// Parses a named profile (`default`, `cnsa-2.0`, `es256-verify-only`, `sha2-kill-switch`,
    /// `sha2-verify-only`, `aes-kill-switch`) or JSON policy configuration string.
    pub fn parse(spec: &str) -> Result<Self, AgilityError> {
        let trimmed = spec.trim();
        if trimmed.is_empty() {
            return Err(AgilityError::InvalidPolicy("empty agility policy".into()));
        }
        match trimmed.to_ascii_lowercase().as_str() {
            "default" => return Ok(Self::default()),
            "compat-default" => return Self::parse(include_str!("compat-default.json")),
            "gov-pqc-2027" => return Self::parse(include_str!("gov-pqc-2027.json")),
            "cnsa-2.0" | "cnsa2" => return Ok(Self::cnsa2_strict()),
            "es256-verify-only" => return Ok(Self::es256_verify_only_fire_drill()),
            "sha2-kill-switch" => {
                return Ok(Self::sha2_kill_switch_fire_drill(LifecycleState::Denied));
            }
            "sha2-verify-only" => {
                return Ok(Self::sha2_kill_switch_fire_drill(
                    LifecycleState::VerifyOnly,
                ));
            }
            "aes-kill-switch" => return Ok(Self::aes_kill_switch_fire_drill()),
            _ => {}
        }
        let val: serde_json::Value = serde_json::from_str(trimmed).map_err(|e| {
            AgilityError::InvalidPolicy(format!("invalid agility policy JSON: {e}"))
        })?;
        let obj = val.as_object().ok_or_else(|| {
            AgilityError::InvalidPolicy("agility policy must be a JSON object".into())
        })?;
        let mut policy = Self::default();
        if let Some(fams) = obj.get("families") {
            let map = fams
                .as_object()
                .ok_or_else(|| AgilityError::InvalidPolicy("families must be an object".into()))?;
            for (k, v) in map {
                let st_str = v
                    .as_str()
                    .ok_or_else(|| AgilityError::InvalidPolicy(format!("invalid state for {k}")))?;
                let st = match st_str {
                    "preferred" => LifecycleState::Preferred,
                    "allowed" => LifecycleState::Allowed,
                    "verify-only" => LifecycleState::VerifyOnly,
                    "denied" => LifecycleState::Denied,
                    other => {
                        return Err(AgilityError::InvalidPolicy(format!(
                            "unknown lifecycle state '{other}' for family '{k}'"
                        )));
                    }
                };
                match k.as_str() {
                    "sha2" => policy.sha2 = st,
                    "sha3" => policy.sha3 = st,
                    "blake3" => {}
                    "aes" => policy.aes = st,
                    "camellia" => policy.camellia = st,
                    "chacha20" => policy.chacha20 = st,
                    "ecdsaP256" => policy.ecdsa_p256 = st,
                    "ecdhP256" => policy.ecdh_p256 = st,
                    "mlKem" => policy.ml_kem = st,
                    "x25519" => policy.x25519 = st,
                    "mlDsa" => policy.ml_dsa = st,
                    "fnDsa" => policy.fn_dsa = st,
                    "slhDsa" => policy.slh_dsa = st,
                    other => {
                        return Err(AgilityError::InvalidPolicy(format!(
                            "unknown crypto family in agility policy: {other}"
                        )));
                    }
                }
            }
        }
        if let Some(lvl) = obj.get("minQuantumSecurityLevel") {
            let n = lvl.as_u64().ok_or_else(|| {
                AgilityError::InvalidPolicy(
                    "minQuantumSecurityLevel must be an integer 0..=5".into(),
                )
            })?;
            if n > 5 {
                return Err(AgilityError::InvalidPolicy(
                    "minQuantumSecurityLevel must be 0..=5".into(),
                ));
            }
            policy.min_quantum_security_level = n as u8;
        }
        Ok(policy)
    }

    pub fn family_state(&self, f: CryptoFamily) -> LifecycleState {
        match f {
            CryptoFamily::Sha2 => self.sha2,
            CryptoFamily::Sha3 => self.sha3,
            CryptoFamily::Blake3 => LifecycleState::Denied,
            CryptoFamily::Aes => self.aes,
            CryptoFamily::Camellia => self.camellia,
            CryptoFamily::ChaCha20 => self.chacha20,
            CryptoFamily::EcdsaP256 => self.ecdsa_p256,
            CryptoFamily::EcdhP256 => self.ecdh_p256,
            CryptoFamily::MlKem => self.ml_kem,
            CryptoFamily::X25519 => self.x25519,
            CryptoFamily::MlDsa => self.ml_dsa,
            CryptoFamily::FnDsa => self.fn_dsa,
            CryptoFamily::SlhDsa => self.slh_dsa,
        }
    }

    pub fn effective_state(&self, families: &[CryptoFamily]) -> LifecycleState {
        if families.is_empty() {
            return LifecycleState::Denied;
        }
        families.iter().fold(LifecycleState::Preferred, |acc, &f| {
            acc.min(self.family_state(f))
        })
    }

    pub fn effective_alg_state(
        &self,
        families: &[CryptoFamily],
        quantum_security_level: u8,
    ) -> LifecycleState {
        let base = self.effective_state(families);
        if quantum_security_level < self.min_quantum_security_level {
            base.min(LifecycleState::Denied)
        } else {
            base
        }
    }

    pub fn effective_algorithm_state(&self, alg: &str) -> LifecycleState {
        let (fams, level) = algorithm_families_and_level(alg);
        self.effective_alg_state(fams, level)
    }
}

pub fn algorithm_families_and_level(alg: &str) -> (&'static [CryptoFamily], u8) {
    match alg {
        "ES256" => (&[CryptoFamily::EcdsaP256, CryptoFamily::Sha2], 0),
        "ML-DSA-65" => (&[CryptoFamily::MlDsa, CryptoFamily::Sha3], 3),
        "ML-DSA-87" => (&[CryptoFamily::MlDsa, CryptoFamily::Sha3], 5),
        "FN-DSA-512" => (&[CryptoFamily::FnDsa, CryptoFamily::Sha3], 1),
        "SLH-DSA-SHA2-128f" => (&[CryptoFamily::SlhDsa, CryptoFamily::Sha2], 1),
        "SLH-DSA-SHAKE-128f" => (&[CryptoFamily::SlhDsa, CryptoFamily::Sha3], 1),
        "SLH-DSA-SHA2-256f" => (&[CryptoFamily::SlhDsa, CryptoFamily::Sha2], 5),
        "SLH-DSA-SHAKE-256f" => (&[CryptoFamily::SlhDsa, CryptoFamily::Sha3], 5),
        "ML-KEM-1024" => (&[CryptoFamily::MlKem, CryptoFamily::Sha3], 5),
        "X-Wing" => (
            &[
                CryptoFamily::MlKem,
                CryptoFamily::X25519,
                CryptoFamily::Sha3,
            ],
            3,
        ),
        "ECDH-ES+HKDF-256" => (&[CryptoFamily::EcdhP256, CryptoFamily::Sha2], 0),
        "AES-256-GCM" => (&[CryptoFamily::Aes], 5),
        "Camellia-256-GCM" => (&[CryptoFamily::Camellia], 5),
        "ChaCha20-Poly1305" => (&[CryptoFamily::ChaCha20], 5),
        "AES256GCM+Camellia256GCM" => (
            &[
                CryptoFamily::Aes,
                CryptoFamily::Camellia,
                CryptoFamily::Sha3,
            ],
            5,
        ),
        "sha-256" | "hkdf-sha256" => (&[CryptoFamily::Sha2], 2),
        "sha-384" | "sha-512" | "hkdf-sha384" | "hkdf-sha512" => (&[CryptoFamily::Sha2], 5),
        "sha3-256" | "hkdf-sha3-256" => (&[CryptoFamily::Sha3], 2),
        "kmac256" => (&[CryptoFamily::Sha3], 3),
        _ => (&[], 0),
    }
}

// ============================================================================
// 2. Hash & KDF Providers (SHA-256, SHA-384, SHA-512, SHA3-256, HKDF-*, KMAC256)
// ============================================================================

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum HashAlg {
    Sha256,
    Sha384,
    Sha512,
    Sha3_256,
}

impl HashAlg {
    pub fn families(self) -> &'static [CryptoFamily] {
        match self {
            Self::Sha256 | Self::Sha384 | Self::Sha512 => &[CryptoFamily::Sha2],
            Self::Sha3_256 => &[CryptoFamily::Sha3],
        }
    }

    pub fn quantum_security_level(self) -> u8 {
        match self {
            Self::Sha256 | Self::Sha3_256 => 2,
            Self::Sha384 | Self::Sha512 => 5,
        }
    }

    pub fn hex_len(self) -> usize {
        match self {
            Self::Sha256 | Self::Sha3_256 => 64,
            Self::Sha384 => 96,
            Self::Sha512 => 128,
        }
    }

    pub fn digest_hex(self, data: &[u8]) -> String {
        match self {
            Self::Sha256 => hex::encode(Sha256::digest(data)),
            Self::Sha384 => hex::encode(Sha384::digest(data)),
            Self::Sha512 => hex::encode(Sha512::digest(data)),
            Self::Sha3_256 => hex::encode(Sha3_256::digest(data)),
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TaggedDigest {
    pub alg: HashAlg,
    pub hex_value: String,
}

impl TaggedDigest {
    pub fn compute(
        data: &[u8],
        alg: HashAlg,
        policy: Option<&AgilityPolicy>,
    ) -> Result<Self, AgilityError> {
        if let Some(p) = policy
            && !p
                .effective_alg_state(alg.families(), alg.quantum_security_level())
                .can_mint()
        {
            return Err(AgilityError::PolicyDenied(format!("{alg:?}")));
        }
        Ok(Self {
            alg,
            hex_value: alg.digest_hex(data),
        })
    }

    pub fn verify(&self, expected: &Self, policy: &AgilityPolicy) -> bool {
        policy
            .effective_alg_state(self.alg.families(), self.alg.quantum_security_level())
            .can_verify()
            && self.alg == expected.alg
            && self.hex_value.len() == self.alg.hex_len()
            && self.hex_value == expected.hex_value
    }
}

fn encode_int_bytes(mut x: usize) -> Vec<u8> {
    if x == 0 {
        return vec![0];
    }
    let mut out = Vec::new();
    while x > 0 {
        out.push((x & 0xff) as u8);
        x >>= 8;
    }
    out.reverse();
    out
}

fn left_encode(x: usize) -> Vec<u8> {
    let b = encode_int_bytes(x);
    let mut out = Vec::with_capacity(1 + b.len());
    out.push(b.len() as u8);
    out.extend_from_slice(&b);
    out
}

fn right_encode(x: usize) -> Vec<u8> {
    let b = encode_int_bytes(x);
    let mut out = Vec::with_capacity(b.len() + 1);
    out.extend_from_slice(&b);
    out.push(b.len() as u8);
    out
}

fn encode_string(s: &[u8]) -> Vec<u8> {
    let mut out = left_encode(s.len() * 8);
    out.extend_from_slice(s);
    out
}

fn bytepad(parts: &[&[u8]], w: usize) -> Vec<u8> {
    let mut out = left_encode(w);
    for p in parts {
        out.extend_from_slice(p);
    }
    let rem = out.len() % w;
    if rem != 0 {
        out.resize(out.len() + (w - rem), 0);
    }
    out
}

/// NIST SP 800-185 cSHAKE256 (rate = 136 bytes, domain sep = 0x04 when N or S non-empty).
pub fn cshake256(input: &[u8], out_len: usize, func_name: &[u8], customization: &[u8]) -> Vec<u8> {
    if func_name.is_empty() && customization.is_empty() {
        return keccak_sponge_256(input, 0x1f, out_len);
    }
    let fn_enc = encode_string(func_name);
    let cust_enc = encode_string(customization);
    let prefix = bytepad(&[&fn_enc, &cust_enc], 136);
    let mut combined = Vec::with_capacity(prefix.len() + input.len());
    combined.extend_from_slice(&prefix);
    combined.extend_from_slice(input);
    keccak_sponge_256(&combined, 0x04, out_len)
}

fn keccak_sponge_256(input: &[u8], domain_sep: u8, out_len: usize) -> Vec<u8> {
    // Use Keccak-f[1600] via fn_dsa_comm's SHAKE or our own minimal sponge with 0x04 pad
    const RC: [u64; 24] = [
        0x0000000000000001,
        0x0000000000008082,
        0x800000000000808a,
        0x8000000080008000,
        0x000000000000808b,
        0x0000000080000001,
        0x8000000080008081,
        0x8000000000008009,
        0x000000000000008a,
        0x0000000000000088,
        0x0000000080008009,
        0x000000008000000a,
        0x000000008000808b,
        0x800000000000008b,
        0x8000000000008089,
        0x8000000000008003,
        0x8000000000008002,
        0x8000000000000080,
        0x000000000000800a,
        0x800000008000000a,
        0x8000000080008081,
        0x8000000000008080,
        0x0000000080000001,
        0x8000000080008008,
    ];
    const ROTC: [u32; 24] = [
        1, 3, 6, 10, 15, 21, 28, 36, 45, 55, 2, 14, 27, 41, 56, 8, 25, 43, 62, 18, 39, 61, 20, 44,
    ];
    const PILN: [usize; 24] = [
        10, 7, 11, 17, 18, 3, 5, 16, 8, 21, 24, 4, 15, 23, 19, 13, 12, 2, 20, 14, 22, 9, 6, 1,
    ];
    fn permute(st: &mut [u64; 25]) {
        for &rc in &RC {
            let mut bc = [0u64; 5];
            for i in 0..5 {
                bc[i] = st[i] ^ st[i + 5] ^ st[i + 10] ^ st[i + 15] ^ st[i + 20];
            }
            for i in 0..5 {
                let t = bc[(i + 4) % 5] ^ bc[(i + 1) % 5].rotate_left(1);
                for j in (0..25).step_by(5) {
                    st[j + i] ^= t;
                }
            }
            let mut t = st[1];
            for i in 0..24 {
                let j = PILN[i];
                let tmp = st[j];
                st[j] = t.rotate_left(ROTC[i]);
                t = tmp;
            }
            for j in (0..25).step_by(5) {
                let row = [st[j], st[j + 1], st[j + 2], st[j + 3], st[j + 4]];
                for i in 0..5 {
                    st[j + i] ^= (!row[(i + 1) % 5]) & row[(i + 2) % 5];
                }
            }
            st[0] ^= rc;
        }
    }

    let rate = 136usize;
    let mut state = [0u64; 25];
    let mut buf = [0u8; 200];
    let mut pos = 0usize;
    for &b in input {
        buf[pos] ^= b;
        pos += 1;
        if pos == rate {
            for i in 0..25 {
                state[i] = u64::from_le_bytes(buf[i * 8..(i + 1) * 8].try_into().unwrap());
            }
            permute(&mut state);
            for i in 0..25 {
                buf[i * 8..(i + 1) * 8].copy_from_slice(&state[i].to_le_bytes());
            }
            pos = 0;
        }
    }
    buf[pos] ^= domain_sep;
    buf[rate - 1] ^= 0x80;
    for i in 0..25 {
        state[i] = u64::from_le_bytes(buf[i * 8..(i + 1) * 8].try_into().unwrap());
    }
    permute(&mut state);
    for i in 0..25 {
        buf[i * 8..(i + 1) * 8].copy_from_slice(&state[i].to_le_bytes());
    }

    let mut out = vec![0u8; out_len];
    let mut out_pos = 0usize;
    while out_pos < out_len {
        let take = (out_len - out_pos).min(rate);
        out[out_pos..out_pos + take].copy_from_slice(&buf[..take]);
        out_pos += take;
        if out_pos < out_len {
            permute(&mut state);
            for i in 0..25 {
                buf[i * 8..(i + 1) * 8].copy_from_slice(&state[i].to_le_bytes());
            }
        }
    }
    out
}

/// NIST SP 800-185 KMAC256(K, X, L, S), bit-for-bit identical to `protocol/crypto-agility.ts`.
pub fn kmac256(key: &[u8], data: &[u8], out_len: usize, customization: &[u8]) -> Vec<u8> {
    let key_enc = encode_string(key);
    let key_block = bytepad(&[&key_enc], 136);
    let right_len = right_encode(out_len * 8);
    let mut x = Vec::with_capacity(key_block.len() + data.len() + right_len.len());
    x.extend_from_slice(&key_block);
    x.extend_from_slice(data);
    x.extend_from_slice(&right_len);
    cshake256(&x, out_len, b"KMAC", customization)
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum KdfAlg {
    HkdfSha256,
    HkdfSha384,
    HkdfSha512,
    HkdfSha3_256,
    Kmac256,
}

pub const COSE_HEADER_KDF_ALG: i64 = -65500;

impl KdfAlg {
    pub fn from_cose_kdf_id(id: i64) -> Option<Self> {
        match id {
            1 => Some(Self::HkdfSha256),
            2 => Some(Self::HkdfSha3_256),
            3 => Some(Self::Kmac256),
            4 => Some(Self::HkdfSha384),
            5 => Some(Self::HkdfSha512),
            _ => None,
        }
    }

    pub fn from_name(name: &str) -> Option<Self> {
        match name {
            "hkdf-sha256" => Some(Self::HkdfSha256),
            "hkdf-sha384" => Some(Self::HkdfSha384),
            "hkdf-sha512" => Some(Self::HkdfSha512),
            "hkdf-sha3-256" => Some(Self::HkdfSha3_256),
            "kmac256" => Some(Self::Kmac256),
            _ => None,
        }
    }

    pub fn alg_name(self) -> &'static str {
        match self {
            Self::HkdfSha256 => "hkdf-sha256",
            Self::HkdfSha384 => "hkdf-sha384",
            Self::HkdfSha512 => "hkdf-sha512",
            Self::HkdfSha3_256 => "hkdf-sha3-256",
            Self::Kmac256 => "kmac256",
        }
    }

    pub fn cose_kdf_id(self) -> i64 {
        match self {
            Self::HkdfSha256 => 1,
            Self::HkdfSha3_256 => 2,
            Self::Kmac256 => 3,
            Self::HkdfSha384 => 4,
            Self::HkdfSha512 => 5,
        }
    }

    pub fn families(self) -> &'static [CryptoFamily] {
        match self {
            Self::HkdfSha256 | Self::HkdfSha384 | Self::HkdfSha512 => &[CryptoFamily::Sha2],
            Self::HkdfSha3_256 | Self::Kmac256 => &[CryptoFamily::Sha3],
        }
    }

    pub fn quantum_security_level(self) -> u8 {
        match self {
            Self::HkdfSha256 | Self::HkdfSha3_256 => 2,
            Self::Kmac256 => 3,
            Self::HkdfSha384 | Self::HkdfSha512 => 5,
        }
    }

    pub fn derive_32(self, ikm: &[u8], salt: &[u8], info: &[u8]) -> Result<[u8; 32], AgilityError> {
        let actual_salt = if salt.is_empty() {
            &[0u8; 32][..]
        } else {
            salt
        };
        match self {
            Self::HkdfSha256 => {
                let hk = Hkdf::<Sha256>::new(Some(actual_salt), ikm);
                let mut okm = [0u8; 32];
                hk.expand(info, &mut okm)
                    .map_err(|_| AgilityError::EncryptFailed("HKDF-SHA256 expand failed".into()))?;
                Ok(okm)
            }
            Self::HkdfSha384 => {
                let s = if salt.is_empty() { None } else { Some(salt) };
                let hk = Hkdf::<Sha384>::new(s, ikm);
                let mut okm = [0u8; 32];
                hk.expand(info, &mut okm)
                    .map_err(|_| AgilityError::EncryptFailed("HKDF-SHA384 expand failed".into()))?;
                Ok(okm)
            }
            Self::HkdfSha512 => {
                let s = if salt.is_empty() { None } else { Some(salt) };
                let hk = Hkdf::<Sha512>::new(s, ikm);
                let mut okm = [0u8; 32];
                hk.expand(info, &mut okm)
                    .map_err(|_| AgilityError::EncryptFailed("HKDF-SHA512 expand failed".into()))?;
                Ok(okm)
            }
            Self::HkdfSha3_256 => {
                fn hmac_sha3_256(key: &[u8], data: &[u8]) -> [u8; 32] {
                    const BLOCK: usize = 136;
                    let hashed;
                    let k = if key.len() > BLOCK {
                        hashed = Sha3_256::digest(key);
                        &hashed[..]
                    } else {
                        key
                    };
                    let mut ipad = Vec::with_capacity(BLOCK + data.len());
                    ipad.resize(BLOCK, 0x36);
                    for (i, &b) in k.iter().enumerate() {
                        ipad[i] ^= b;
                    }
                    ipad.extend_from_slice(data);
                    let inner = Sha3_256::digest(&ipad);

                    let mut opad = [0x5cu8; BLOCK + 32];
                    for (i, &b) in k.iter().enumerate() {
                        opad[i] ^= b;
                    }
                    opad[BLOCK..].copy_from_slice(&inner);
                    let out = Sha3_256::digest(opad);
                    let mut res = [0u8; 32];
                    res.copy_from_slice(&out);
                    res
                }
                let prk = hmac_sha3_256(actual_salt, ikm);
                let mut msg = Vec::with_capacity(info.len() + 1);
                msg.extend_from_slice(info);
                msg.push(1u8);
                Ok(hmac_sha3_256(&prk, &msg))
            }
            Self::Kmac256 => {
                let mut data = Vec::with_capacity(salt.len() + info.len());
                data.extend_from_slice(salt);
                data.extend_from_slice(info);
                let out = kmac256(ikm, &data, 32, b"sorane.delivery.kdf.v3");
                let mut okm = [0u8; 32];
                okm.copy_from_slice(&out);
                Ok(okm)
            }
        }
    }
}

// ============================================================================
// 3. Camellia-256-GCM (RFC 3713 + NIST SP 800-38D) & AEAD Agility
// ============================================================================

fn camellia_encrypt_block(cipher: &Camellia256, block: &[u8; 16]) -> [u8; 16] {
    let mut out = *block;
    cipher.encrypt_block((&mut out).into());
    out
}

fn ghash_mul(x_hi: u64, x_lo: u64, y_hi: u64, y_lo: u64) -> (u64, u64) {
    let mut z_hi = 0u64;
    let mut z_lo = 0u64;
    let mut v_hi = y_hi;
    let mut v_lo = y_lo;
    for i in 0..128 {
        let bit = if i < 64 {
            (x_hi >> (63 - i)) & 1
        } else {
            (x_lo >> (127 - i)) & 1
        };
        if bit == 1 {
            z_hi ^= v_hi;
            z_lo ^= v_lo;
        }
        let lsb = v_lo & 1;
        v_lo = (v_lo >> 1) | ((v_hi & 1) << 63);
        v_hi >>= 1;
        if lsb == 1 {
            v_hi ^= 0xe100_0000_0000_0000;
        }
    }
    (z_hi, z_lo)
}

fn ghash(h: &[u8; 16], aad: &[u8], ct: &[u8]) -> [u8; 16] {
    let h_hi = u64::from_be_bytes(h[0..8].try_into().unwrap());
    let h_lo = u64::from_be_bytes(h[8..16].try_into().unwrap());
    let mut y_hi = 0u64;
    let mut y_lo = 0u64;

    let mut absorb = |data: &[u8]| {
        for chunk in data.chunks(16) {
            let mut blk = [0u8; 16];
            blk[..chunk.len()].copy_from_slice(chunk);
            y_hi ^= u64::from_be_bytes(blk[0..8].try_into().unwrap());
            y_lo ^= u64::from_be_bytes(blk[8..16].try_into().unwrap());
            (y_hi, y_lo) = ghash_mul(y_hi, y_lo, h_hi, h_lo);
        }
    };
    absorb(aad);
    absorb(ct);

    y_hi ^= (aad.len() as u64) * 8;
    y_lo ^= (ct.len() as u64) * 8;
    (y_hi, y_lo) = ghash_mul(y_hi, y_lo, h_hi, h_lo);

    let mut out = [0u8; 16];
    out[0..8].copy_from_slice(&y_hi.to_be_bytes());
    out[8..16].copy_from_slice(&y_lo.to_be_bytes());
    out
}

fn inc32(counter: &mut [u8; 16]) {
    let val = u32::from_be_bytes(counter[12..16].try_into().unwrap()).wrapping_add(1);
    counter[12..16].copy_from_slice(&val.to_be_bytes());
}

fn ct_eq(a: &[u8], b: &[u8]) -> bool {
    if a.len() != b.len() {
        return false;
    }
    let mut diff = 0u8;
    for (&x, &y) in a.iter().zip(b.iter()) {
        diff |= x ^ y;
    }
    diff == 0
}

pub fn camellia256_gcm_encrypt(
    key: &[u8; 32],
    iv: &[u8; 12],
    plaintext: &[u8],
    aad: &[u8],
) -> Vec<u8> {
    let cipher = Camellia256::new(key.into());
    let h = camellia_encrypt_block(&cipher, &[0u8; 16]);
    let mut j0 = [0u8; 16];
    j0[..12].copy_from_slice(iv);
    j0[15] = 1;

    let mut ctr = j0;
    let mut ct = vec![0u8; plaintext.len()];
    for (pt_chunk, ct_chunk) in plaintext.chunks(16).zip(ct.chunks_mut(16)) {
        inc32(&mut ctr);
        let ks = camellia_encrypt_block(&cipher, &ctr);
        for i in 0..pt_chunk.len() {
            ct_chunk[i] = pt_chunk[i] ^ ks[i];
        }
    }

    let s = ghash(&h, aad, &ct);
    let mask = camellia_encrypt_block(&cipher, &j0);
    let mut out = Vec::with_capacity(ct.len() + 16);
    out.extend_from_slice(&ct);
    for i in 0..16 {
        out.push(s[i] ^ mask[i]);
    }
    out
}

pub fn camellia256_gcm_decrypt(
    key: &[u8; 32],
    iv: &[u8; 12],
    ciphertext_with_tag: &[u8],
    aad: &[u8],
) -> Result<Vec<u8>, AgilityError> {
    if ciphertext_with_tag.len() < 16 {
        return Err(AgilityError::DecryptFailed(
            "Camellia-256-GCM ciphertext too short".into(),
        ));
    }
    let (ct, tag) = ciphertext_with_tag.split_at(ciphertext_with_tag.len() - 16);
    let cipher = Camellia256::new(key.into());
    let h = camellia_encrypt_block(&cipher, &[0u8; 16]);
    let mut j0 = [0u8; 16];
    j0[..12].copy_from_slice(iv);
    j0[15] = 1;

    let s = ghash(&h, aad, ct);
    let mask = camellia_encrypt_block(&cipher, &j0);
    let mut expected_tag = [0u8; 16];
    for i in 0..16 {
        expected_tag[i] = s[i] ^ mask[i];
    }
    if !ct_eq(tag, &expected_tag) {
        return Err(AgilityError::DecryptFailed(
            "Camellia-256-GCM authentication tag mismatch".into(),
        ));
    }

    let mut ctr = j0;
    let mut pt = vec![0u8; ct.len()];
    for (ct_chunk, pt_chunk) in ct.chunks(16).zip(pt.chunks_mut(16)) {
        inc32(&mut ctr);
        let ks = camellia_encrypt_block(&cipher, &ctr);
        for i in 0..ct_chunk.len() {
            pt_chunk[i] = ct_chunk[i] ^ ks[i];
        }
    }
    Ok(pt)
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AeadAlg {
    Aes256Gcm,
    Camellia256Gcm,
    ChaCha20Poly1305,
    AesCamelliaCascade,
}

impl AeadAlg {
    pub fn from_cose_alg_id(id: i64) -> Option<Self> {
        match id {
            3 => Some(Self::Aes256Gcm),
            24 => Some(Self::ChaCha20Poly1305),
            -65540 => Some(Self::Camellia256Gcm),
            -65541 => Some(Self::AesCamelliaCascade),
            _ => None,
        }
    }

    pub fn cose_alg_id(self) -> i64 {
        match self {
            Self::Aes256Gcm => 3,
            Self::ChaCha20Poly1305 => 24,
            Self::Camellia256Gcm => -65540,
            Self::AesCamelliaCascade => -65541,
        }
    }

    pub fn from_name(name: &str) -> Option<Self> {
        match name {
            "AES-256-GCM" => Some(Self::Aes256Gcm),
            "Camellia-256-GCM" => Some(Self::Camellia256Gcm),
            "ChaCha20-Poly1305" => Some(Self::ChaCha20Poly1305),
            "AES256GCM+Camellia256GCM" => Some(Self::AesCamelliaCascade),
            _ => None,
        }
    }

    pub fn alg_name(self) -> &'static str {
        match self {
            Self::Aes256Gcm => "AES-256-GCM",
            Self::Camellia256Gcm => "Camellia-256-GCM",
            Self::ChaCha20Poly1305 => "ChaCha20-Poly1305",
            Self::AesCamelliaCascade => "AES256GCM+Camellia256GCM",
        }
    }

    pub fn families(self) -> &'static [CryptoFamily] {
        match self {
            Self::Aes256Gcm => &[CryptoFamily::Aes],
            Self::Camellia256Gcm => &[CryptoFamily::Camellia],
            Self::ChaCha20Poly1305 => &[CryptoFamily::ChaCha20],
            Self::AesCamelliaCascade => &[
                CryptoFamily::Aes,
                CryptoFamily::Camellia,
                CryptoFamily::Sha3,
            ],
        }
    }

    pub fn encrypt(
        self,
        key: &[u8; 32],
        iv: &[u8; 12],
        plaintext: &[u8],
        aad: &[u8],
    ) -> Result<Vec<u8>, AgilityError> {
        match self {
            Self::Aes256Gcm => {
                let cipher = Aes256Gcm::new_from_slice(key)
                    .map_err(|e| AgilityError::EncryptFailed(e.to_string()))?;
                cipher
                    .encrypt(
                        &AesNonce::from(*iv),
                        Payload {
                            msg: plaintext,
                            aad,
                        },
                    )
                    .map_err(|e| AgilityError::EncryptFailed(e.to_string()))
            }
            Self::Camellia256Gcm => Ok(camellia256_gcm_encrypt(key, iv, plaintext, aad)),
            Self::ChaCha20Poly1305 => {
                let cipher = ChaCha20Poly1305::new_from_slice(key)
                    .map_err(|e| AgilityError::EncryptFailed(e.to_string()))?;
                cipher
                    .encrypt(
                        &ChaChaNonce::from(*iv),
                        Payload {
                            msg: plaintext,
                            aad,
                        },
                    )
                    .map_err(|e| AgilityError::EncryptFailed(e.to_string()))
            }
            Self::AesCamelliaCascade => {
                let expanded = kmac256(
                    key,
                    b"sorane.cascade.aes-camellia.v1",
                    64,
                    b"sorane.aead.cascade",
                );
                let aes_key: [u8; 32] = expanded[0..32].try_into().unwrap();
                let cam_key: [u8; 32] = expanded[32..64].try_into().unwrap();
                let inner = Self::Aes256Gcm.encrypt(&aes_key, iv, plaintext, aad)?;
                Ok(camellia256_gcm_encrypt(&cam_key, iv, &inner, aad))
            }
        }
    }

    pub fn decrypt(
        self,
        key: &[u8; 32],
        iv: &[u8; 12],
        ciphertext: &[u8],
        aad: &[u8],
    ) -> Result<Vec<u8>, AgilityError> {
        match self {
            Self::Aes256Gcm => {
                let cipher = Aes256Gcm::new_from_slice(key)
                    .map_err(|e| AgilityError::DecryptFailed(e.to_string()))?;
                cipher
                    .decrypt(
                        &AesNonce::from(*iv),
                        Payload {
                            msg: ciphertext,
                            aad,
                        },
                    )
                    .map_err(|e| AgilityError::DecryptFailed(e.to_string()))
            }
            Self::Camellia256Gcm => camellia256_gcm_decrypt(key, iv, ciphertext, aad),
            Self::ChaCha20Poly1305 => {
                let cipher = ChaCha20Poly1305::new_from_slice(key)
                    .map_err(|e| AgilityError::DecryptFailed(e.to_string()))?;
                cipher
                    .decrypt(
                        &ChaChaNonce::from(*iv),
                        Payload {
                            msg: ciphertext,
                            aad,
                        },
                    )
                    .map_err(|e| AgilityError::DecryptFailed(e.to_string()))
            }
            Self::AesCamelliaCascade => {
                let expanded = kmac256(
                    key,
                    b"sorane.cascade.aes-camellia.v1",
                    64,
                    b"sorane.aead.cascade",
                );
                let aes_key: [u8; 32] = expanded[0..32].try_into().unwrap();
                let cam_key: [u8; 32] = expanded[32..64].try_into().unwrap();
                let inner = camellia256_gcm_decrypt(&cam_key, iv, ciphertext, aad)?;
                Self::Aes256Gcm.decrypt(&aes_key, iv, &inner, aad)
            }
        }
    }
}

// ============================================================================
// 4. PQC Signature Providers: SLH-DSA (FIPS 205) & Experimental FN-DSA-512 (FIPS 206 draft)
// ============================================================================

/// Adapter from OS randomness to the FN-DSA RNG interface.
struct FnDsaOsRng;
impl fn_dsa::CryptoRng for FnDsaOsRng {}
impl fn_dsa::RngCore for FnDsaOsRng {
    fn next_u32(&mut self) -> u32 {
        getrandom::u32().expect("OS randomness unavailable")
    }
    fn next_u64(&mut self) -> u64 {
        getrandom::u64().expect("OS randomness unavailable")
    }
    fn fill_bytes(&mut self, dest: &mut [u8]) {
        getrandom::fill(dest).expect("OS randomness unavailable");
    }
    fn try_fill_bytes(&mut self, dest: &mut [u8]) -> Result<(), fn_dsa::RngError> {
        getrandom::fill(dest).expect("OS randomness unavailable");
        Ok(())
    }
}

/// Experimental FN-DSA-512 (FIPS 206 draft via `fn-dsa` 0.4.0).
/// Note: Uses fixed 666-byte padded signatures and FIPS 206 domain separation
/// (`DOMAIN_NONE`, `HASH_ID_RAW`), which differs from Falcon Round 3 compressed signatures
/// used in `protocol/vendor/fn-dsa.mjs`.
pub struct FnDsa512KeyPair {
    pub public_key: Vec<u8>,
    pub secret_key: Vec<u8>,
}

impl FnDsa512KeyPair {
    pub fn generate() -> Self {
        let mut kg = KeyPairGeneratorStandard::default();
        let mut sk = vec![0u8; sign_key_size(FN_DSA_LOGN_512)];
        let mut vk = vec![0u8; vrfy_key_size(FN_DSA_LOGN_512)];
        kg.keygen(FN_DSA_LOGN_512, &mut FnDsaOsRng, &mut sk, &mut vk);
        Self {
            public_key: vk,
            secret_key: sk,
        }
    }

    pub fn sign(&self, message: &[u8]) -> Result<Vec<u8>, AgilityError> {
        let mut sk = SigningKeyStandard::decode(&self.secret_key)
            .ok_or_else(|| AgilityError::SignatureFailed("invalid FN-DSA-512 secret key".into()))?;
        let mut sig = vec![0u8; signature_size(FN_DSA_LOGN_512)];
        sk.sign(
            &mut FnDsaOsRng,
            &DOMAIN_NONE,
            &HASH_ID_RAW,
            message,
            &mut sig,
        );
        Ok(sig)
    }

    pub fn verify(
        public_key: &[u8],
        message: &[u8],
        signature: &[u8],
    ) -> Result<bool, AgilityError> {
        let vk = VerifyingKeyStandard::decode(public_key)
            .ok_or_else(|| AgilityError::SignatureFailed("invalid FN-DSA-512 public key".into()))?;
        Ok(vk.verify(signature, &DOMAIN_NONE, &HASH_ID_RAW, message))
    }
}

/// FIPS 205 SLH-DSA-SHA2-128f (COSE alg -65538, depends on SHA-2 internally).
pub struct SlhDsaSha2_128fKeyPair {
    pub public_key: Vec<u8>,
    pub secret_key: Vec<u8>,
}

impl SlhDsaSha2_128fKeyPair {
    pub fn from_seed_bytes(sk_bytes: &[u8]) -> Result<Self, AgilityError> {
        let sk = SlhSigningKey::<Sha2_128f>::try_from(sk_bytes).map_err(|e| {
            AgilityError::SignatureFailed(format!("invalid SLH-DSA-SHA2-128f sk: {e}"))
        })?;
        let vk = sk.verifying_key();
        Ok(Self {
            public_key: vk.to_bytes().to_vec(),
            secret_key: sk.to_bytes().to_vec(),
        })
    }

    pub fn generate() -> Self {
        let mut seed = [0u8; 48];
        getrandom::fill(&mut seed).expect("OS randomness unavailable");
        let sk = SlhSigningKey::<Sha2_128f>::slh_keygen_internal(
            &seed[0..16],
            &seed[16..32],
            &seed[32..48],
        );
        let vk = sk.verifying_key();
        Self {
            public_key: vk.to_bytes().to_vec(),
            secret_key: sk.to_bytes().to_vec(),
        }
    }

    pub fn sign(&self, message: &[u8]) -> Result<Vec<u8>, AgilityError> {
        let sk = SlhSigningKey::<Sha2_128f>::try_from(self.secret_key.as_slice()).map_err(|e| {
            AgilityError::SignatureFailed(format!("invalid SLH-DSA-SHA2-128f sk: {e}"))
        })?;
        let sig: SlhSignature<Sha2_128f> = sk.sign(message);
        Ok(sig.to_bytes().to_vec())
    }

    pub fn verify(
        public_key: &[u8],
        message: &[u8],
        signature: &[u8],
    ) -> Result<bool, AgilityError> {
        let vk = SlhVerifyingKey::<Sha2_128f>::try_from(public_key).map_err(|e| {
            AgilityError::SignatureFailed(format!("invalid SLH-DSA-SHA2-128f pk: {e}"))
        })?;
        let sig = SlhSignature::<Sha2_128f>::try_from(signature).map_err(|e| {
            AgilityError::SignatureFailed(format!("invalid SLH-DSA-SHA2-128f sig: {e}"))
        })?;
        Ok(vk.verify(message, &sig).is_ok())
    }
}

/// FIPS 205 SLH-DSA-SHAKE-128f (SHA-2-free variant using SHAKE256 internally).
pub struct SlhDsaShake128fKeyPair {
    pub public_key: Vec<u8>,
    pub secret_key: Vec<u8>,
}

impl SlhDsaShake128fKeyPair {
    pub fn generate() -> Self {
        let mut seed = [0u8; 48];
        getrandom::fill(&mut seed).expect("OS randomness unavailable");
        let sk = SlhSigningKey::<Shake128f>::slh_keygen_internal(
            &seed[0..16],
            &seed[16..32],
            &seed[32..48],
        );
        let vk = sk.verifying_key();
        Self {
            public_key: vk.to_bytes().to_vec(),
            secret_key: sk.to_bytes().to_vec(),
        }
    }

    pub fn sign(&self, message: &[u8]) -> Result<Vec<u8>, AgilityError> {
        let sk = SlhSigningKey::<Shake128f>::try_from(self.secret_key.as_slice()).map_err(|e| {
            AgilityError::SignatureFailed(format!("invalid SLH-DSA-SHAKE-128f sk: {e}"))
        })?;
        let sig: SlhSignature<Shake128f> = sk.sign(message);
        Ok(sig.to_bytes().to_vec())
    }

    pub fn verify(
        public_key: &[u8],
        message: &[u8],
        signature: &[u8],
    ) -> Result<bool, AgilityError> {
        let vk = SlhVerifyingKey::<Shake128f>::try_from(public_key).map_err(|e| {
            AgilityError::SignatureFailed(format!("invalid SLH-DSA-SHAKE-128f pk: {e}"))
        })?;
        let sig = SlhSignature::<Shake128f>::try_from(signature).map_err(|e| {
            AgilityError::SignatureFailed(format!("invalid SLH-DSA-SHAKE-128f sig: {e}"))
        })?;
        Ok(vk.verify(message, &sig).is_ok())
    }
}

/// FIPS 205 SLH-DSA-SHA2-256f (NIST Category 5 non-lattice hash-based backup, COSE alg -65544).
pub struct SlhDsaSha2_256fKeyPair {
    pub public_key: Vec<u8>,
    pub secret_key: Vec<u8>,
}

impl SlhDsaSha2_256fKeyPair {
    pub fn from_seed_bytes(sk_bytes: &[u8]) -> Result<Self, AgilityError> {
        let sk = SlhSigningKey::<Sha2_256f>::try_from(sk_bytes).map_err(|e| {
            AgilityError::SignatureFailed(format!("invalid SLH-DSA-SHA2-256f sk: {e}"))
        })?;
        let vk = sk.verifying_key();
        Ok(Self {
            public_key: vk.to_bytes().to_vec(),
            secret_key: sk.to_bytes().to_vec(),
        })
    }

    pub fn generate() -> Self {
        let mut seed = [0u8; 96];
        getrandom::fill(&mut seed).expect("OS randomness unavailable");
        let sk = SlhSigningKey::<Sha2_256f>::slh_keygen_internal(
            &seed[0..32],
            &seed[32..64],
            &seed[64..96],
        );
        let vk = sk.verifying_key();
        Self {
            public_key: vk.to_bytes().to_vec(),
            secret_key: sk.to_bytes().to_vec(),
        }
    }

    pub fn sign(&self, message: &[u8]) -> Result<Vec<u8>, AgilityError> {
        let sk = SlhSigningKey::<Sha2_256f>::try_from(self.secret_key.as_slice()).map_err(|e| {
            AgilityError::SignatureFailed(format!("invalid SLH-DSA-SHA2-256f sk: {e}"))
        })?;
        let sig: SlhSignature<Sha2_256f> = sk.sign(message);
        Ok(sig.to_bytes().to_vec())
    }

    pub fn verify(
        public_key: &[u8],
        message: &[u8],
        signature: &[u8],
    ) -> Result<bool, AgilityError> {
        let vk = SlhVerifyingKey::<Sha2_256f>::try_from(public_key).map_err(|e| {
            AgilityError::SignatureFailed(format!("invalid SLH-DSA-SHA2-256f pk: {e}"))
        })?;
        let sig = SlhSignature::<Sha2_256f>::try_from(signature).map_err(|e| {
            AgilityError::SignatureFailed(format!("invalid SLH-DSA-SHA2-256f sig: {e}"))
        })?;
        Ok(vk.verify(message, &sig).is_ok())
    }
}

/// FIPS 205 SLH-DSA-SHAKE-256f (NIST Category 5 SHA-2-free non-lattice backup, COSE alg -65545).
pub struct SlhDsaShake256fKeyPair {
    pub public_key: Vec<u8>,
    pub secret_key: Vec<u8>,
}

impl SlhDsaShake256fKeyPair {
    pub fn from_seed_bytes(sk_bytes: &[u8]) -> Result<Self, AgilityError> {
        let sk = SlhSigningKey::<Shake256f>::try_from(sk_bytes).map_err(|e| {
            AgilityError::SignatureFailed(format!("invalid SLH-DSA-SHAKE-256f sk: {e}"))
        })?;
        let vk = sk.verifying_key();
        Ok(Self {
            public_key: vk.to_bytes().to_vec(),
            secret_key: sk.to_bytes().to_vec(),
        })
    }

    pub fn generate() -> Self {
        let mut seed = [0u8; 96];
        getrandom::fill(&mut seed).expect("OS randomness unavailable");
        let sk = SlhSigningKey::<Shake256f>::slh_keygen_internal(
            &seed[0..32],
            &seed[32..64],
            &seed[64..96],
        );
        let vk = sk.verifying_key();
        Self {
            public_key: vk.to_bytes().to_vec(),
            secret_key: sk.to_bytes().to_vec(),
        }
    }

    pub fn sign(&self, message: &[u8]) -> Result<Vec<u8>, AgilityError> {
        let sk = SlhSigningKey::<Shake256f>::try_from(self.secret_key.as_slice()).map_err(|e| {
            AgilityError::SignatureFailed(format!("invalid SLH-DSA-SHAKE-256f sk: {e}"))
        })?;
        let sig: SlhSignature<Shake256f> = sk.sign(message);
        Ok(sig.to_bytes().to_vec())
    }

    pub fn verify(
        public_key: &[u8],
        message: &[u8],
        signature: &[u8],
    ) -> Result<bool, AgilityError> {
        let vk = SlhVerifyingKey::<Shake256f>::try_from(public_key).map_err(|e| {
            AgilityError::SignatureFailed(format!("invalid SLH-DSA-SHAKE-256f pk: {e}"))
        })?;
        let sig = SlhSignature::<Shake256f>::try_from(signature).map_err(|e| {
            AgilityError::SignatureFailed(format!("invalid SLH-DSA-SHAKE-256f sig: {e}"))
        })?;
        Ok(vk.verify(message, &sig).is_ok())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn camellia256_gcm_and_kmac256_match_typescript_cross_lang_vectors() {
        let key = [0x11u8; 32];
        let iv = [0x22u8; 12];
        let msg = b"sorane-cross-lang-agility-v3";
        let aad = b"sorane-aad";

        // Exact ciphertext generated by protocol/crypto-agility.ts camellia256GcmEncrypt
        let ts_cam_ct = hex::decode(
            "1f35f3090c2cc4b01e7171e751d2b1815fd57d54661b3968ae39ca6be54bcba680611c1147e1e72749a31b66",
        )
        .unwrap();
        let rust_cam_ct = AeadAlg::Camellia256Gcm
            .encrypt(&key, &iv, msg, aad)
            .unwrap();
        assert_eq!(
            rust_cam_ct, ts_cam_ct,
            "Rust Camellia-256-GCM must match TS byte-for-byte"
        );
        let pt = AeadAlg::Camellia256Gcm
            .decrypt(&key, &iv, &ts_cam_ct, aad)
            .unwrap();
        assert_eq!(pt, msg);

        // Exact KMAC256 output generated by protocol/crypto-agility.ts kmac256
        let ts_kmac = "be1a8cd64f9d7deb3b931df077617987a31a63d861cc2dda308bfd8d7ad313e8";
        let rust_kmac = hex::encode(kmac256(&key, msg, 32, b"sorane.delivery.kdf.v3"));
        assert_eq!(
            rust_kmac, ts_kmac,
            "Rust KMAC256 must match TS byte-for-byte"
        );

        // ChaCha20-Poly1305 & AES x Camellia Cascade round-trips
        let chacha_ct = AeadAlg::ChaCha20Poly1305
            .encrypt(&key, &iv, msg, aad)
            .unwrap();
        assert_eq!(
            AeadAlg::ChaCha20Poly1305
                .decrypt(&key, &iv, &chacha_ct, aad)
                .unwrap(),
            msg
        );

        let cascade_ct = AeadAlg::AesCamelliaCascade
            .encrypt(&key, &iv, msg, aad)
            .unwrap();
        assert_eq!(
            AeadAlg::AesCamelliaCascade
                .decrypt(&key, &iv, &cascade_ct, aad)
                .unwrap(),
            msg
        );
    }

    #[test]
    fn slh_dsa_sha2_and_shake_sign_verify_and_match_ts_keygen() {
        let msg = b"sorane-cross-lang-agility-v3";

        // Verify deterministic keygen parity with TS @noble/post-quantum slh_dsa_sha2_128f
        let seed = [0x42u8; 48];
        let sk = SlhSigningKey::<Sha2_128f>::slh_keygen_internal(
            &seed[0..16],
            &seed[16..32],
            &seed[32..48],
        );
        let ts_slh_pk = "42424242424242424242424242424242e693ef07e905f1ded83bac9466632f32";
        assert_eq!(
            hex::encode(sk.verifying_key().to_bytes()),
            ts_slh_pk,
            "SLH-DSA-SHA2-128f public key must match TS @noble/post-quantum byte-for-byte",
        );

        let kp_sha2 = SlhDsaSha2_128fKeyPair::generate();
        let sig_sha2 = kp_sha2.sign(msg).unwrap();
        assert_eq!(sig_sha2.len(), 17088);
        assert!(SlhDsaSha2_128fKeyPair::verify(&kp_sha2.public_key, msg, &sig_sha2).unwrap());
        assert!(
            !SlhDsaSha2_128fKeyPair::verify(&kp_sha2.public_key, b"tampered", &sig_sha2).unwrap()
        );

        let kp_shake = SlhDsaShake128fKeyPair::generate();
        let sig_shake = kp_shake.sign(msg).unwrap();
        assert_eq!(sig_shake.len(), 17088);
        assert!(SlhDsaShake128fKeyPair::verify(&kp_shake.public_key, msg, &sig_shake).unwrap());
    }

    #[test]
    fn fn_dsa_512_rust_roundtrip_and_draft_interop_gap_diagnostic() {
        let msg = b"sorane-cross-lang-agility-v3";

        // 1. Rust-native FN-DSA-512 (FIPS 206 draft via fn-dsa 0.4.0) works cleanly
        let kp = FnDsa512KeyPair::generate();
        assert_eq!(kp.public_key.len(), 897);
        assert_eq!(
            kp.secret_key.len(),
            1345,
            "FIPS 206 draft secret key is 1345B (1281B Round 3 + 64B hashed_vrfykey)",
        );
        let sig = kp.sign(msg).unwrap();
        assert_eq!(
            sig.len(),
            666,
            "FIPS 206 draft uses fixed 666-byte padded signatures"
        );
        assert!(FnDsa512KeyPair::verify(&kp.public_key, msg, &sig).unwrap());
        assert!(!FnDsa512KeyPair::verify(&kp.public_key, b"tampered", &sig).unwrap());

        // 2. Empirical diagnostic of TS Falcon Round 3 vs Rust FIPS 206 draft mismatch:
        //    Public key (897B, header 0x09) decodes cleanly in Rust fn-dsa 0.4.0,
        //    but TS Falcon Round 3 produces variable-length compressed signatures (653B != 666B)
        //    without FIPS 206 domain separation, so cross-language verification returns false.
        let ts_fn_pk = hex::decode(
            "09550a6428a7ebe0578002f77f8117aeea570958a3daae95e6112b272f5add30d28fa62072592b139848af5ee4c88b4c1e4969fe4535b74e7d172d2f5728478f3494a146e8adc255d1eb255b2b8aafb43e841c1c1e62e5d6c1bbe4bb43a24bc2dc52f160040f31df4dc04056e64320494fa1e6915a939f3c51c54bd3dd94c46631bd3641e166a360a7f4cc92ec6066b9a29cece27c110fc4d5dafb7cbe5d513bad93146e49a2075f23b034c3156667ac6fbdde8290c11734f47159e9c26566ea06744fea6aba527b59e76e6d32d6e923661d643d546f9357abe53200ce937169e9424c4d3808d354274dda7810460c2c94fd206d84207386211908982a266cb04430c6d36e02e651a66fba9320ad471c0a4a7730e903a9cb2c2419baf40ca2483c842f18f31c268fb2dd3240d2fd220067497b584939183f013247ca1140a3e3e0e26710d5a634925eb522899003b122a81cae14d4fe27f7b33567a483cd511c084327629221ad684cf23795b51334442616882459fc1ab5468d5427596337032b617a28f559171e237c44dbd3bfd41a4e722d987cc5cc6fe69c419fc95982fcd8e48e9f0c5366bcc472899f43c62ad4539c4651e10331bd6ee744d54dc60901bc08269c01ccd96941711afa27d7dd3b48ff25ea51d36f1c6e428a291b8b5d05957526099c75d7c8f99f0156f46977c854d883788d17f9dc90a98c928289462e263d0c6a0fea8d04c806e198a44e2b3135b717418d746410f8769a790079aa646182f375b68225748540686a98f1256efa5adc2c557a54413182d82211ed69b69a69d3c35640b9551cb6c5875b686da2726eda596ee9d68b5823e1a7c45e7ac5296540787ff18056ed32c83e209b88257354b2054a8d185fac2a401c6c575d350d438dcf3fb23c117222294487397f815aed973e1c3108c709b60261b9098ba906616dae403649a115a24d63b08e9c165e3703ca0ef882fe7943fa98ec03d65c16e7cc3b68e9d0858d9179b6f1820bb14c25123e3b224d1ab42df96691a24b828beddec9ec28d30d75d5064fdc9f15a2789847019f358c4432d2e5fd7119fa711bdb1c3885618905092c14bdfd661a025951658c49290b86b6710307ab03398a9600617f8451580c98a466d8ed46997b02cec91c13e430abcd189750782d7bb145a07f149bb62f149f77c0fe074dd67a1b350560d9254129bc73a2fb25a033b8e5532dc35abe9e3fe36ad131894ce482e111600cc2952a6a2328a4ba63c0de0530",
        )
        .unwrap();
        let ts_fn_sig = hex::decode(
            "391fd8f2ff40c760d2ac431ebb34a6f5bd3e4df3be5325292fa3a26d263ad8be3feee0b2b27dee607a9ff42fba8a561b4aae4872277b9975c8b1544d7298e065660d659bfcb5e918c35672a37db5ce0929bbe7f0b8eb07564ffe6bd1da4e65b89ca96c83efb87a274b3e6fae84e5772b3423d2e53066cdccdd671d18f2522539e83f21d94214a49a6cdedb91ea03428320888308beb86e5e63b0975b9014ffa7fa626e681585b99fe46a77edba3b033c2ab2097388a35ee9f4ecf7e73db5745523667a3c176139c2344d1330fb6e19f81ab521756ac6597ad0fe12e95797fee9c7a1e6e674e299371e90639af4170e7c29669b48e515c5b5d5fac11109b6fb725cebb4832f3c419bd3784eb5f9a206858c7344cc110ffc30f34d9f495bdd9960de4e447673c3df2d4dfb8acfbd6f8c5992beb15c3b273e496ffccae318375a16cf413a0bae764dcf6e69f1ba1a3fc68e17cbb1bc63f3f2d80b9fb6bb88d3ac4be799cc4f16cb0f9ed55cd84f4240559a2a8f5615d0f19445828c7b883118679499b5b3b189cb7764943ebd4c9e22d31d472759b5db74b1fa1e05238112bca06d7a3ba9ceb2b304a50d2b5956486c9eabaf4ee7cd61ae9716d147c6306c6ac9b4ede60bdee18479f31c0f8ea103cb340cb61bb2f2ae77f597f0580cdcbf0a78f1083cb9ba690d1a55668ecc5d63c8d76a99447efb7b6d334b07537b4f88d769e9857e5cc4448545d98aa98a548b9b1ee2269d5d95e3068547544e64063f6e34661e22bc124db98a36bcc94d66d915457c1096051bcbc238f795332530864b5d7c12bac56f84d151eeeb5b56d5eaa2a069e25f42225b4be47921fccf3ac3506d45db4adde49db76b36aa29297536cac55a7bba05968df66cba1f1b56c34edf448e7dedb64bf3b9b7e572fb442490",
        )
        .unwrap();
        assert_eq!(ts_fn_pk.len(), 897);
        assert_eq!(ts_fn_sig.len(), 653);
        // Even though both public keys are 897 bytes, Rust fn-dsa 0.4.0 (FIPS 206 draft)
        // rejects the TS Falcon Round 3 public key encoding at decode time (in addition to
        // secret key size 1281B vs 1345B and signature size 653B compressed vs 666B padded):
        let cross_result = FnDsa512KeyPair::verify(&ts_fn_pk, msg, &ts_fn_sig);
        assert!(
            cross_result.is_err(),
            "Expected TS Falcon Round 3 vs Rust fn-dsa 0.4.0 (FIPS 206 draft) decode mismatch",
        );
    }

    #[test]
    fn agility_policy_fire_drills_match_lean_model() {
        let sha2_denied = AgilityPolicy::sha2_kill_switch_fire_drill(LifecycleState::Denied);
        assert_eq!(
            sha2_denied.effective_state(HashAlg::Sha256.families()),
            LifecycleState::Denied
        );
        assert_eq!(
            sha2_denied.effective_state(KdfAlg::HkdfSha256.families()),
            LifecycleState::Denied
        );
        assert_eq!(
            sha2_denied.effective_state(&[CryptoFamily::SlhDsa, CryptoFamily::Sha2]),
            LifecycleState::Denied
        );
        assert_eq!(
            sha2_denied.effective_state(KdfAlg::Kmac256.families()),
            LifecycleState::Preferred
        );

        let aes_denied = AgilityPolicy::aes_kill_switch_fire_drill();
        assert_eq!(
            aes_denied.effective_state(AeadAlg::Aes256Gcm.families()),
            LifecycleState::Denied
        );
        assert_eq!(
            aes_denied.effective_state(AeadAlg::Camellia256Gcm.families()),
            LifecycleState::Preferred
        );

        let cnsa2 = AgilityPolicy::cnsa2_strict();
        assert!(TaggedDigest::compute(b"cnsa2", HashAlg::Sha256, Some(&cnsa2)).is_err());
        assert!(TaggedDigest::compute(b"cnsa2", HashAlg::Sha3_256, Some(&cnsa2)).is_err());
        let d384 = TaggedDigest::compute(b"cnsa2", HashAlg::Sha384, Some(&cnsa2)).unwrap();
        let d512 = TaggedDigest::compute(b"cnsa2", HashAlg::Sha512, Some(&cnsa2)).unwrap();
        assert_eq!(d384.hex_value.len(), 96);
        assert_eq!(d512.hex_value.len(), 128);
        assert!(d384.verify(&d384, &cnsa2));
        assert!(d512.verify(&d512, &cnsa2));

        let k384 = KdfAlg::HkdfSha384
            .derive_32(b"ikm", b"salt", b"info")
            .unwrap();
        let k512 = KdfAlg::HkdfSha512
            .derive_32(b"ikm", b"salt", b"info")
            .unwrap();
        assert_ne!(k384, k512);
        assert_eq!(KdfAlg::from_cose_kdf_id(4), Some(KdfAlg::HkdfSha384));
        assert_eq!(KdfAlg::from_cose_kdf_id(5), Some(KdfAlg::HkdfSha512));
    }

    #[test]
    fn slh_dsa_cat5_sha2_and_shake_roundtrip_and_policy_floor() {
        let msg = b"sorane-nsa-non-lattice-cat5-backup";
        let kp_sha2 = SlhDsaSha2_256fKeyPair::generate();
        assert_eq!(kp_sha2.public_key.len(), 64);
        assert_eq!(kp_sha2.secret_key.len(), 128);
        let sig_sha2 = kp_sha2.sign(msg).unwrap();
        assert!(SlhDsaSha2_256fKeyPair::verify(&kp_sha2.public_key, msg, &sig_sha2).unwrap());
        assert!(
            !SlhDsaSha2_256fKeyPair::verify(&kp_sha2.public_key, b"tampered", &sig_sha2).unwrap()
        );

        let kp_shake = SlhDsaShake256fKeyPair::generate();
        assert_eq!(kp_shake.public_key.len(), 64);
        assert_eq!(kp_shake.secret_key.len(), 128);
        let sig_shake = kp_shake.sign(msg).unwrap();
        assert!(SlhDsaShake256fKeyPair::verify(&kp_shake.public_key, msg, &sig_shake).unwrap());
        assert!(
            !SlhDsaShake256fKeyPair::verify(&kp_shake.public_key, b"tampered", &sig_shake).unwrap()
        );

        let cat5 = AgilityPolicy {
            min_quantum_security_level: 5,
            ..Default::default()
        };
        assert!(
            cat5.effective_algorithm_state("SLH-DSA-SHA2-256f")
                .can_mint()
        );
        assert!(
            cat5.effective_algorithm_state("SLH-DSA-SHAKE-256f")
                .can_mint()
        );
        assert_eq!(
            cat5.effective_algorithm_state("SLH-DSA-SHA2-128f"),
            LifecycleState::Denied
        );
    }
}
