// SPDX-License-Identifier: MIT OR Apache-2.0

use super::*;

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct TofuEntry {
    pub alias: String,
    pub did: DidJwk,
    pub key_hash: KeyHash,
    pub relays: Vec<RelayEndpoint>,
}

/// Local Trust-On-First-Use (TOFU) store pinning discovery aliases to cryptographic `KeyHash`es.
#[derive(Clone, Debug, Default, Serialize, Deserialize)]
pub struct TofuVault {
    entries: HashMap<String, TofuEntry>,
}

impl TofuVault {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn get(&self, alias: &str) -> Option<&TofuEntry> {
        self.entries.get(alias)
    }

    pub fn pin_or_verify(
        &mut self,
        alias: &str,
        did: DidJwk,
        key_hash: KeyHash,
        relays: Vec<RelayEndpoint>,
    ) -> Result<&TofuEntry, ClientError> {
        if let Some(existing) = self.entries.get(alias)
            && (existing.did != did || existing.key_hash != key_hash)
        {
            return Err(ClientError::TofuKeyMismatch {
                alias: alias.to_string(),
                expected: existing.key_hash.to_string(),
                actual: key_hash.to_string(),
            });
        }
        let entry = self
            .entries
            .entry(alias.to_string())
            .or_insert_with(|| TofuEntry {
                alias: alias.to_string(),
                did: did.clone(),
                key_hash,
                relays: relays.clone(),
            });
        if !relays.is_empty() {
            entry.relays = relays;
        }
        Ok(entry)
    }

    pub fn apply_key_succession(
        &mut self,
        alias: &str,
        cert: &KeySuccessionCert,
    ) -> Result<&TofuEntry, ClientError> {
        verify_key_succession(cert)?;
        let Some(existing) = self.entries.get_mut(alias) else {
            return Err(ClientError::Malformed(format!("no TOFU entry for {alias}")));
        };
        if existing.did != cert.old_did {
            return Err(ClientError::TofuKeyMismatch {
                alias: alias.to_string(),
                expected: existing.did.as_str().to_string(),
                actual: cert.old_did.as_str().to_string(),
            });
        }
        let new_hash = key_hash_from_did(&cert.new_did)?;
        existing.did = cert.new_did.clone();
        existing.key_hash = new_hash;
        Ok(existing)
    }

    pub fn save_to_file(&self, path: impl AsRef<Path>) -> Result<(), ClientError> {
        let json = serde_json::to_string_pretty(self)?;
        write_private_file(path, json.as_bytes())?;
        Ok(())
    }

    pub fn load_from_file(path: impl AsRef<Path>) -> Result<Self, ClientError> {
        let bytes = std::fs::read(path)?;
        Ok(serde_json::from_slice(&bytes)?)
    }

    pub fn save_encrypted_to_file(
        &self,
        path: impl AsRef<Path>,
        passphrase: &str,
    ) -> Result<(), ClientError> {
        let plain = serde_json::to_vec(self)?;
        let env = encrypt_vault_bytes(&plain, passphrase)?;
        let json = serde_json::to_string_pretty(&env)?;
        write_private_file(path, json.as_bytes())?;
        Ok(())
    }

    pub fn load_encrypted_from_file(
        path: impl AsRef<Path>,
        passphrase: &str,
    ) -> Result<Self, ClientError> {
        let bytes = std::fs::read(path)?;
        let env: EncryptedVaultEnvelope = serde_json::from_slice(&bytes)?;
        let plain = decrypt_vault_bytes(&env, passphrase)?;
        Ok(serde_json::from_slice(&plain)?)
    }
}

#[derive(Clone, Debug)]
pub struct PullPolicy {
    pub quarantine_unknown_senders: bool,
    pub min_trust_level: TrustLevel,
}

fn deserialize_signing_key_pair<'de, D>(deserializer: D) -> Result<SigningKeyPair, D::Error>
where
    D: serde::Deserializer<'de>,
{
    #[derive(Deserialize)]
    #[serde(untagged)]
    enum CompatSigningKey {
        Tagged(SigningKeyPair),
        LegacyEs256(Es256SigningKeyPair),
    }
    match CompatSigningKey::deserialize(deserializer)? {
        CompatSigningKey::Tagged(kp) => Ok(kp),
        CompatSigningKey::LegacyEs256(es) => Ok(SigningKeyPair::Es256(es)),
    }
}

#[derive(Serialize, Deserialize)]
pub struct IdentityBundle {
    #[serde(deserialize_with = "deserialize_signing_key_pair")]
    pub signing: SigningKeyPair,
    pub encryption: EncryptionPrivateKey,
}

impl IdentityBundle {
    /// Generates a post-quantum identity bundle (`ML-DSA-65` signing + `X-Wing` hybrid KEM).
    pub fn generate() -> Result<Self, ClientError> {
        Self::generate_ml_dsa_65()
    }

    pub fn generate_ml_dsa_65() -> Result<Self, ClientError> {
        let signing = SigningKeyPair::generate_ml_dsa_65()?;
        let encryption = EncryptionPrivateKey::generate_xwing("#enc-1");
        Ok(Self {
            signing,
            encryption,
        })
    }

    pub fn generate_ml_dsa_87() -> Result<Self, ClientError> {
        let signing = SigningKeyPair::generate_ml_dsa_87()?;
        let encryption = EncryptionPrivateKey::generate_xwing("#enc-1");
        Ok(Self {
            signing,
            encryption,
        })
    }

    pub fn generate_es256() -> Result<Self, ClientError> {
        let signing = SigningKeyPair::generate_es256()?;
        let encryption = EncryptionPrivateKey::generate_xwing("#enc-1");
        Ok(Self {
            signing,
            encryption,
        })
    }

    pub fn generate_with_alg(alg: &str) -> Result<Self, ClientError> {
        match alg.trim().to_ascii_lowercase().as_str() {
            "ml-dsa-65" | "mldsa65" => Self::generate_ml_dsa_65(),
            "ml-dsa-87" | "mldsa87" => Self::generate_ml_dsa_87(),
            "es256" => Self::generate_es256(),
            other => Err(ClientError::Malformed(format!(
                "unsupported signing algorithm '{other}' (expected ml-dsa-65, ml-dsa-87, or es256)"
            ))),
        }
    }

    pub fn did(&self) -> &DidJwk {
        self.signing.did()
    }

    pub fn public_jwk(&self) -> &PublicJwk {
        self.signing.public_jwk()
    }

    pub fn signing_alg(&self) -> &'static str {
        self.signing.alg_name()
    }

    pub fn key_hash(&self) -> Result<KeyHash, ClientError> {
        Ok(key_hash_from_did(self.did())?)
    }

    pub fn save_to_file(&self, path: impl AsRef<Path>) -> Result<(), ClientError> {
        let json = serde_json::to_string_pretty(self)?;
        write_private_file(path, json.as_bytes())?;
        Ok(())
    }

    pub fn load_from_file(path: impl AsRef<Path>) -> Result<Self, ClientError> {
        let bytes = std::fs::read(path)?;
        Ok(serde_json::from_slice(&bytes)?)
    }

    pub fn save_encrypted_to_file(
        &self,
        path: impl AsRef<Path>,
        passphrase: &str,
    ) -> Result<(), ClientError> {
        let plain = serde_json::to_vec(self)?;
        let env = encrypt_vault_bytes(&plain, passphrase)?;
        let json = serde_json::to_string_pretty(&env)?;
        write_private_file(path, json.as_bytes())?;
        Ok(())
    }

    pub fn load_encrypted_from_file(
        path: impl AsRef<Path>,
        passphrase: &str,
    ) -> Result<Self, ClientError> {
        let bytes = std::fs::read(path)?;
        let env: EncryptedVaultEnvelope = serde_json::from_slice(&bytes)?;
        let plain = decrypt_vault_bytes(&env, passphrase)?;
        Ok(serde_json::from_slice(&plain)?)
    }
}
