// SPDX-License-Identifier: MIT OR Apache-2.0
//! DS-5x1 external crypto profile loader & 4-state registry validator bridged to `AgilityPolicy`.

use crate::agility::{AgilityPolicy, LifecycleState};
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum RegistryState {
    Experimental,
    Production,
    VerifyOnly,
    Deprecated,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Ds5x1ExternalIdpVerifyConfig {
    pub allow_verify_only_jws: bool,
    pub allowed_algs: Vec<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Ds5x1CryptoProfile {
    pub schema: String,
    pub profile: String,
    pub version: String,
    pub owner: String,
    pub fallback: String,
    pub default_signing: String,
    pub default_kem: String,
    pub signing_algorithms: Vec<String>,
    pub kem_algorithms: Vec<String>,
    #[serde(default)]
    pub aead_algorithms: Vec<String>,
    pub algorithm_states: BTreeMap<String, RegistryState>,
    #[serde(default)]
    pub sunset: BTreeMap<String, String>,
    #[serde(default)]
    pub external_idp_verify: Option<Ds5x1ExternalIdpVerifyConfig>,
}

impl Ds5x1CryptoProfile {
    pub fn from_json_str(json: &str) -> Result<Self, String> {
        let profile: Self =
            serde_json::from_str(json).map_err(|e| format!("invalid crypto profile JSON: {e}"))?;
        profile.validate()?;
        Ok(profile)
    }

    pub fn validate(&self) -> Result<(), String> {
        if self.schema != "sorane.delivery.crypto-profile.v1" {
            return Err(format!("invalid crypto profile schema: {}", self.schema));
        }
        if self.profile.trim().is_empty() {
            return Err("crypto profile name must be non-empty".into());
        }
        if self.fallback != "deny" && self.fallback != "allow" {
            return Err(format!("invalid fallback policy: {}", self.fallback));
        }
        for (role, alg) in [
            ("signing", &self.default_signing),
            ("kem", &self.default_kem),
        ] {
            let st = self
                .algorithm_states
                .get(alg)
                .ok_or_else(|| format!("default {role} {alg} missing from algorithm_states"))?;
            if *st != RegistryState::Production {
                return Err(format!(
                    "CA-ALG-03 violation: default {role} {alg} must be production"
                ));
            }
        }
        if !self.signing_algorithms.contains(&self.default_signing) {
            return Err("default_signing must appear in signing_algorithms".into());
        }
        if !self.kem_algorithms.contains(&self.default_kem) {
            return Err("default_kem must appear in kem_algorithms".into());
        }
        for alg in self
            .signing_algorithms
            .iter()
            .chain(self.kem_algorithms.iter())
            .chain(self.aead_algorithms.iter())
        {
            let st = self
                .algorithm_states
                .get(alg)
                .ok_or_else(|| format!("active algorithm {alg} missing from algorithm_states"))?;
            if *st != RegistryState::Production {
                return Err(format!(
                    "CA-ALG-03 violation: active allowlist algorithm {alg} is not production"
                ));
            }
        }
        Ok(())
    }

    pub fn is_external_idp_alg_allowed(&self, alg: &str) -> bool {
        if let Some(cfg) = &self.external_idp_verify {
            if !cfg.allowed_algs.iter().any(|a| a == alg) {
                return false;
            }
            if !cfg.allow_verify_only_jws {
                return matches!(
                    self.algorithm_states.get(alg),
                    Some(RegistryState::Production)
                );
            }
            return true;
        }
        matches!(
            self.algorithm_states.get(alg),
            Some(RegistryState::Production)
        )
    }

    pub fn to_agility_policy(&self) -> Result<AgilityPolicy, String> {
        self.validate()?;
        let deny_fallback = self.fallback == "deny";
        let mut policy = AgilityPolicy::default();
        if deny_fallback {
            policy.ecdsa_p256 = LifecycleState::VerifyOnly;
            policy.ecdh_p256 = LifecycleState::VerifyOnly;
            policy.slh_dsa = LifecycleState::Denied;
            policy.fn_dsa = LifecycleState::Denied;
            policy.camellia = LifecycleState::Denied;
        }
        let map_state = |st: RegistryState, is_default: bool| -> LifecycleState {
            match st {
                RegistryState::Production => {
                    if is_default {
                        LifecycleState::Preferred
                    } else {
                        LifecycleState::Allowed
                    }
                }
                RegistryState::VerifyOnly => LifecycleState::VerifyOnly,
                RegistryState::Experimental | RegistryState::Deprecated => {
                    if deny_fallback {
                        LifecycleState::Denied
                    } else {
                        LifecycleState::VerifyOnly
                    }
                }
            }
        };
        let set_family = |slot: &mut LifecycleState, mapped: LifecycleState, seen: &mut bool| {
            if !*seen || mapped == LifecycleState::Preferred {
                *slot = mapped;
                *seen = true;
            }
        };
        let (mut seen_ml_kem, mut seen_ml_dsa) = (false, false);
        for (alg, &st) in &self.algorithm_states {
            let is_default = alg == &self.default_signing || alg == &self.default_kem;
            let mapped = map_state(st, is_default);
            match alg.as_str() {
                "ES256" => policy.ecdsa_p256 = mapped,
                "ECDH-ES+HKDF-256" => policy.ecdh_p256 = mapped,
                "X-Wing" | "ML-KEM-1024" => {
                    set_family(&mut policy.ml_kem, mapped, &mut seen_ml_kem)
                }
                "ML-DSA-65" | "ML-DSA-87" => {
                    set_family(&mut policy.ml_dsa, mapped, &mut seen_ml_dsa)
                }
                "SLH-DSA-SHA2-128f" => policy.slh_dsa = mapped,
                "FN-DSA-512" => policy.fn_dsa = mapped,
                "AES-256-GCM" => policy.aes = mapped,
                "ChaCha20-Poly1305" => policy.chacha20 = mapped,
                "Camellia-256-GCM" => policy.camellia = mapped,
                _ => {}
            }
        }
        if self.kem_algorithms.iter().any(|k| k == "X-Wing") {
            policy.x25519 = LifecycleState::Preferred;
        }
        Ok(policy)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn gov_pqc_2027_schema_parses_and_rejects_experimental_default() {
        let json = include_str!("../../../docs/schemas/crypto-profile-gov-pqc-2027.json");
        let prof = Ds5x1CryptoProfile::from_json_str(json).expect("gov-pqc-2027 should parse");
        assert_eq!(prof.profile, "gov-pqc-2027");
        assert_eq!(prof.default_signing, "ML-DSA-65");
        assert!(prof.is_external_idp_alg_allowed("RS256"));
        assert!(prof.is_external_idp_alg_allowed("ES256"));
        assert!(!prof.is_external_idp_alg_allowed("ML-DSA-65"));
        let policy = prof.to_agility_policy().expect("bridge to AgilityPolicy");
        assert_eq!(policy.ml_dsa, LifecycleState::Preferred);
        assert_eq!(policy.ecdsa_p256, LifecycleState::VerifyOnly);
        assert_eq!(policy.slh_dsa, LifecycleState::Denied);

        let mut bad = prof;
        bad.default_signing = "SLH-DSA-SHA2-128f".into();
        assert!(bad.validate().is_err());
    }
}
