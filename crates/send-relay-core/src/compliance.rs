// SPDX-License-Identifier: MIT OR Apache-2.0
//! Legal compliance primitives for soraneSend Relay:
//! - Takedown (`451 Unavailable For Legal Reasons`) & Suspension denylist
//! - Legal Hold (preservation against ACK/TTL deletion)
//! - Purpose-limited, AES-256-GCM encrypted access audit log (IP + TCP source port + UTC ms)
//! - Tamper-evident SHA-256 hash-chained admin audit log

use aes_gcm::aead::{Aead, KeyInit};
use aes_gcm::{Aes256Gcm, Nonce};
use base64ct::{Base64UrlUnpadded, Encoding};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::collections::HashMap;
use std::sync::Mutex;

pub const DEFAULT_ACCESS_LOG_TTL_MS: u64 = 90 * 24 * 60 * 60 * 1000;
pub const GENESIS_ADMIN_AUDIT_HASH: &str =
    "0000000000000000000000000000000000000000000000000000000000000000";

#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ComplianceTargetKind {
    KeyHash,
    AliasKey,
    EnvelopeId,
    BlobId,
    AccountSubject,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum AccessAuditEventType {
    ManifestPut,
    AliasBind,
    AccountBind,
    AuthSession,
    Submit,
    BlobUpload,
    AbuseReport,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ClientNetworkInfo {
    pub ip: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub port: Option<u16>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub user_agent: Option<String>,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct SuspensionRecord {
    pub target_kind: ComplianceTargetKind,
    pub target_id: String,
    pub reason_code: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub legal_basis: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub case_ref: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub appeal_url: Option<String>,
    pub takedown: bool,
    #[serde(default)]
    pub dispute_hold: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub restore_after_ms: Option<u64>,
    pub created_at: u64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub expires_at: Option<u64>,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct LegalHoldRecord {
    pub hold_id: String,
    pub target_kind: ComplianceTargetKind,
    pub target_id: String,
    pub case_ref: String,
    pub created_at: u64,
    pub expires_at: u64,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct PreservedEvidenceRecord {
    pub preserve_id: String,
    pub target_kind: ComplianceTargetKind,
    pub target_id: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub recipient_bucket: Option<String>,
    pub payload_json: String,
    pub preserved_at: u64,
    pub expires_at: u64,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct AccessAuditRecord {
    pub event_id: String,
    pub event_type: AccessAuditEventType,
    pub target_id: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub actor_bucket: Option<String>,
    pub occurred_at_ms: u64,
    pub sealed_network_info: String,
    pub expires_at: u64,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct AdminAuditEntry {
    pub seq: u64,
    pub action: String,
    pub actor: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub target_kind: Option<ComplianceTargetKind>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub target_id: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub case_ref: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub detail: Option<serde_json::Value>,
    pub occurred_at_ms: u64,
    pub prev_hash: String,
    pub entry_hash: String,
}

fn sha256_hex(input: &[u8]) -> String {
    let mut h = Sha256::new();
    h.update(input);
    hex::encode(h.finalize())
}

fn derive_access_log_key(secret: &str) -> [u8; 32] {
    let mut h = Sha256::new();
    h.update(b"sorane.access-log.v1:");
    h.update(secret.as_bytes());
    h.finalize().into()
}

/// Encrypts IP + TCP source port + UA using AES-256-GCM (compatible with TS `sealAccessNetworkInfo`).
/// When `encryption_secret` is None, stores a non-reversible SHA-256 hash marker.
pub fn seal_access_network_info(
    info: &ClientNetworkInfo,
    encryption_secret: Option<&str>,
) -> Result<String, String> {
    let Some(secret) = encryption_secret else {
        let port_str = info.port.map(|p| p.to_string()).unwrap_or_default();
        return Ok(format!(
            "unsealed_hash:{}",
            sha256_hex(format!("{}:{port_str}", info.ip).as_bytes())
        ));
    };
    let key_bytes = derive_access_log_key(secret);
    let cipher = Aes256Gcm::new_from_slice(&key_bytes).map_err(|_| "cipher_init_failed")?;
    let mut iv = [0u8; 12];
    getrandom::fill(&mut iv).map_err(|_| "rng_failed")?;
    let plain = serde_json::to_vec(info).map_err(|e| e.to_string())?;
    let ct = cipher
        .encrypt(&Nonce::from(iv), plain.as_ref())
        .map_err(|_| "encrypt_failed")?;
    Ok(format!(
        "aesgcm1:{}.{}",
        Base64UrlUnpadded::encode_string(&iv),
        Base64UrlUnpadded::encode_string(&ct)
    ))
}

pub fn open_access_network_info(
    sealed: &str,
    encryption_secret: &str,
) -> Result<ClientNetworkInfo, String> {
    let body = sealed
        .strip_prefix("aesgcm1:")
        .ok_or_else(|| "not_aesgcm_sealed".to_owned())?;
    let (iv_b64, ct_b64) = body
        .split_once('.')
        .ok_or_else(|| "malformed_sealed_entry".to_owned())?;
    let iv_vec = Base64UrlUnpadded::decode_vec(iv_b64).map_err(|_| "invalid_iv")?;
    let iv: [u8; 12] = iv_vec
        .try_into()
        .map_err(|_| "invalid_iv_length".to_owned())?;
    let ct = Base64UrlUnpadded::decode_vec(ct_b64).map_err(|_| "invalid_ciphertext")?;
    let key_bytes = derive_access_log_key(encryption_secret);
    let cipher = Aes256Gcm::new_from_slice(&key_bytes).map_err(|_| "cipher_init_failed")?;
    let plain = cipher
        .decrypt(&Nonce::from(iv), ct.as_ref())
        .map_err(|_| "decrypt_failed")?;
    serde_json::from_slice(&plain).map_err(|e| e.to_string())
}

/// Parses `DELIVERY_AUDIT_PUBLIC_KEY_JWK`, strictly rejecting any JWK carrying private parameters (`d` or `priv`).
pub fn parse_audit_public_jwk(raw: &str) -> Result<send_types::PublicJwk, String> {
    let val: serde_json::Value =
        serde_json::from_str(raw).map_err(|e| format!("invalid audit public JWK JSON: {e}"))?;
    let obj = val
        .as_object()
        .ok_or_else(|| "audit public JWK must be a JSON object".to_owned())?;
    if obj.contains_key("d") || obj.contains_key("priv") {
        return Err(
            "DELIVERY_AUDIT_PUBLIC_KEY_JWK must contain only a P-256, X-Wing, or ML-KEM-1024 public key (no private d/priv)"
                .to_owned(),
        );
    }
    let jwk: send_types::PublicJwk =
        serde_json::from_value(val).map_err(|e| format!("invalid audit public JWK: {e}"))?;
    match &jwk {
        send_types::PublicJwk::Ec { crv, .. } if crv == "P-256" => Ok(jwk),
        send_types::PublicJwk::Akp { alg, .. } if alg == "X-Wing" || alg == "ML-KEM-1024" => {
            Ok(jwk)
        }
        _ => Err(
            "DELIVERY_AUDIT_PUBLIC_KEY_JWK must be a P-256, X-Wing, or ML-KEM-1024 public JWK"
                .to_owned(),
        ),
    }
}

/// Write-only public-key sealing for access audit logs (`eciesp256v1:`, `xwing1:`, `mlkem1024v1:`),
/// wire-compatible with TypeScript `sealAccessNetworkInfoWithPublicJwk`.
pub fn seal_access_network_info_with_public_jwk(
    info: &ClientNetworkInfo,
    pub_jwk: &send_types::PublicJwk,
    policy: &send_crypto::agility::AgilityPolicy,
) -> Result<String, String> {
    let plain = serde_json::to_vec(info).map_err(|e| e.to_string())?;
    send_crypto::cose::seal_write_only_public_jwk(&plain, pub_jwk, policy)
        .map_err(|e| e.to_string())
}

/// Opens a write-only public-key sealed access audit entry using the offline private key.
pub fn open_access_network_info_with_keypair(
    sealed: &str,
    priv_key: &send_crypto::cose::EncryptionPrivateKey,
    policy: &send_crypto::agility::AgilityPolicy,
) -> Result<ClientNetworkInfo, String> {
    let plain = send_crypto::cose::open_write_only_private_key(sealed, priv_key, policy)
        .map_err(|e| e.to_string())?;
    serde_json::from_slice(&plain).map_err(|e| e.to_string())
}

pub fn compute_admin_audit_hash(entry: &AdminAuditEntry) -> String {
    let canonical = serde_json::json!({
        "seq": entry.seq,
        "action": entry.action,
        "actor": entry.actor,
        "target_kind": entry.target_kind,
        "target_id": entry.target_id,
        "case_ref": entry.case_ref,
        "detail": entry.detail,
        "occurred_at_ms": entry.occurred_at_ms,
        "prev_hash": entry.prev_hash,
    });
    sha256_hex(canonical.to_string().as_bytes())
}

pub fn verify_admin_audit_chain(entries: &[AdminAuditEntry]) -> bool {
    let mut expected_prev = GENESIS_ADMIN_AUDIT_HASH.to_owned();
    for (expected_seq, entry) in (1u64..).zip(entries.iter()) {
        if entry.seq != expected_seq || entry.prev_hash != expected_prev {
            return false;
        }
        if compute_admin_audit_hash(entry) != entry.entry_hash {
            return false;
        }
        expected_prev = entry.entry_hash.clone();
    }
    true
}

/// Persistent or in-memory storage abstraction for legal compliance state.
pub trait ComplianceStore: Send + Sync {
    fn put_suspension(&self, rec: SuspensionRecord);
    fn get_suspension(
        &self,
        kind: ComplianceTargetKind,
        id: &str,
        now_ms: u64,
    ) -> Option<SuspensionRecord>;
    fn delete_suspension(&self, kind: ComplianceTargetKind, id: &str) -> bool;

    fn put_legal_hold(&self, rec: LegalHoldRecord);
    fn get_active_legal_holds(
        &self,
        kind: ComplianceTargetKind,
        id: &str,
        now_ms: u64,
    ) -> Vec<LegalHoldRecord>;
    fn delete_legal_hold(&self, hold_id: &str) -> bool;

    fn preserve_evidence(&self, rec: PreservedEvidenceRecord);
    fn list_preserved_evidence(
        &self,
        kind: ComplianceTargetKind,
        id: &str,
    ) -> Vec<PreservedEvidenceRecord>;

    fn append_access_audit(&self, rec: AccessAuditRecord);
    fn query_access_audit(
        &self,
        target_id: Option<&str>,
        actor_bucket: Option<&str>,
        from_ms: Option<u64>,
        to_ms: Option<u64>,
        limit: usize,
    ) -> Vec<AccessAuditRecord>;
    fn purge_expired_access_audit(&self, now_ms: u64) -> usize;

    #[allow(clippy::too_many_arguments)]
    fn append_admin_audit(
        &self,
        action: String,
        actor: String,
        target_kind: Option<ComplianceTargetKind>,
        target_id: Option<String>,
        case_ref: Option<String>,
        detail: Option<serde_json::Value>,
        occurred_at_ms: u64,
    ) -> AdminAuditEntry;
    fn list_admin_audit(&self, limit: usize) -> Vec<AdminAuditEntry>;
}

#[derive(Default)]
struct ComplianceInner {
    suspensions: HashMap<(ComplianceTargetKind, String), SuspensionRecord>,
    holds: HashMap<String, LegalHoldRecord>,
    preserved: Vec<PreservedEvidenceRecord>,
    access_logs: Vec<AccessAuditRecord>,
    admin_logs: Vec<AdminAuditEntry>,
}

/// Thread-safe in-memory legal compliance store used by tests and stateless defaults.
#[derive(Default)]
pub struct MemoryComplianceStore {
    inner: Mutex<ComplianceInner>,
}

impl MemoryComplianceStore {
    pub fn new() -> Self {
        Self::default()
    }
}

impl ComplianceStore for MemoryComplianceStore {
    fn put_suspension(&self, rec: SuspensionRecord) {
        let mut g = self.inner.lock().unwrap();
        g.suspensions
            .insert((rec.target_kind, rec.target_id.clone()), rec);
    }

    fn get_suspension(
        &self,
        kind: ComplianceTargetKind,
        id: &str,
        now_ms: u64,
    ) -> Option<SuspensionRecord> {
        let mut g = self.inner.lock().unwrap();
        let key = (kind, id.to_owned());
        if let Some(rec) = g.suspensions.get(&key) {
            if rec.expires_at.is_some_and(|exp| exp <= now_ms) {
                g.suspensions.remove(&key);
                return None;
            }
            return Some(rec.clone());
        }
        None
    }

    fn delete_suspension(&self, kind: ComplianceTargetKind, id: &str) -> bool {
        let mut g = self.inner.lock().unwrap();
        g.suspensions.remove(&(kind, id.to_owned())).is_some()
    }

    fn put_legal_hold(&self, rec: LegalHoldRecord) {
        let mut g = self.inner.lock().unwrap();
        g.holds.insert(rec.hold_id.clone(), rec);
    }

    fn get_active_legal_holds(
        &self,
        kind: ComplianceTargetKind,
        id: &str,
        now_ms: u64,
    ) -> Vec<LegalHoldRecord> {
        let g = self.inner.lock().unwrap();
        g.holds
            .values()
            .filter(|h| h.target_kind == kind && h.target_id == id && h.expires_at > now_ms)
            .cloned()
            .collect()
    }

    fn delete_legal_hold(&self, hold_id: &str) -> bool {
        let mut g = self.inner.lock().unwrap();
        g.holds.remove(hold_id).is_some()
    }

    fn preserve_evidence(&self, rec: PreservedEvidenceRecord) {
        let mut g = self.inner.lock().unwrap();
        g.preserved.push(rec);
    }

    fn list_preserved_evidence(
        &self,
        kind: ComplianceTargetKind,
        id: &str,
    ) -> Vec<PreservedEvidenceRecord> {
        let g = self.inner.lock().unwrap();
        g.preserved
            .iter()
            .filter(|p| p.target_kind == kind && p.target_id == id)
            .cloned()
            .collect()
    }

    fn append_access_audit(&self, rec: AccessAuditRecord) {
        let mut g = self.inner.lock().unwrap();
        g.access_logs.push(rec);
    }

    fn query_access_audit(
        &self,
        target_id: Option<&str>,
        actor_bucket: Option<&str>,
        from_ms: Option<u64>,
        to_ms: Option<u64>,
        limit: usize,
    ) -> Vec<AccessAuditRecord> {
        let g = self.inner.lock().unwrap();
        let cap = limit.clamp(1, 1000);
        g.access_logs
            .iter()
            .filter(|r| target_id.is_none_or(|t| r.target_id == t))
            .filter(|r| actor_bucket.is_none_or(|a| r.actor_bucket.as_deref() == Some(a)))
            .filter(|r| from_ms.is_none_or(|f| r.occurred_at_ms >= f))
            .filter(|r| to_ms.is_none_or(|t| r.occurred_at_ms <= t))
            .take(cap)
            .cloned()
            .collect()
    }

    fn purge_expired_access_audit(&self, now_ms: u64) -> usize {
        let mut g = self.inner.lock().unwrap();
        let active_held_ids: Vec<String> = g
            .holds
            .values()
            .filter(|h| h.expires_at > now_ms)
            .map(|h| h.target_id.clone())
            .collect();
        let before = g.access_logs.len();
        g.access_logs.retain(|r| {
            r.expires_at > now_ms
                || active_held_ids
                    .iter()
                    .any(|id| id == &r.target_id || r.actor_bucket.as_deref() == Some(id.as_str()))
        });
        before - g.access_logs.len()
    }

    fn append_admin_audit(
        &self,
        action: String,
        actor: String,
        target_kind: Option<ComplianceTargetKind>,
        target_id: Option<String>,
        case_ref: Option<String>,
        detail: Option<serde_json::Value>,
        occurred_at_ms: u64,
    ) -> AdminAuditEntry {
        let mut g = self.inner.lock().unwrap();
        let (seq, prev_hash) = match g.admin_logs.last() {
            Some(last) => (last.seq + 1, last.entry_hash.clone()),
            None => (1, GENESIS_ADMIN_AUDIT_HASH.to_owned()),
        };
        let mut entry = AdminAuditEntry {
            seq,
            action,
            actor,
            target_kind,
            target_id,
            case_ref,
            detail,
            occurred_at_ms,
            prev_hash,
            entry_hash: String::new(),
        };
        entry.entry_hash = compute_admin_audit_hash(&entry);
        g.admin_logs.push(entry.clone());
        entry
    }

    fn list_admin_audit(&self, limit: usize) -> Vec<AdminAuditEntry> {
        let g = self.inner.lock().unwrap();
        let cap = limit.clamp(1, 1000);
        let start = g.admin_logs.len().saturating_sub(cap);
        g.admin_logs[start..].to_vec()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn sealed_access_network_info_roundtrips_ip_and_tcp_port() {
        let info = ClientNetworkInfo {
            ip: "203.0.113.42".into(),
            port: Some(54321),
            user_agent: Some("soraneSend-Test/1.0".into()),
        };
        let sealed = seal_access_network_info(&info, Some("top-secret-key")).unwrap();
        assert!(sealed.starts_with("aesgcm1:"));
        assert!(!sealed.contains("203.0.113.42"));
        assert!(!sealed.contains("54321"));
        let opened = open_access_network_info(&sealed, "top-secret-key").unwrap();
        assert_eq!(opened, info);
        assert!(open_access_network_info(&sealed, "wrong-key").is_err());
    }

    #[test]
    fn admin_audit_chain_detects_tampering() {
        let store = MemoryComplianceStore::new();
        store.append_admin_audit(
            "takedown".into(),
            "legal-desk".into(),
            Some(ComplianceTargetKind::AliasKey),
            Some("web:evil.example".into()),
            Some("CASE-2026-001".into()),
            None,
            1_000,
        );
        store.append_admin_audit(
            "legal_hold_create".into(),
            "legal-desk".into(),
            Some(ComplianceTargetKind::EnvelopeId),
            Some("a".repeat(64)),
            Some("CASE-2026-001".into()),
            None,
            2_000,
        );
        let mut entries = store.list_admin_audit(10);
        assert!(verify_admin_audit_chain(&entries));
        entries[0].case_ref = Some("TAMPERED".into());
        assert!(!verify_admin_audit_chain(&entries));
    }

    #[test]
    fn write_only_pqc_and_cnsa2_access_audit_roundtrip_and_private_key_rejection() {
        use send_crypto::agility::AgilityPolicy;
        use send_crypto::cose::EncryptionPrivateKey;

        let info = ClientNetworkInfo {
            ip: "198.51.100.77".into(),
            port: Some(44321),
            user_agent: Some("soraneSend-PQC/1.0".into()),
        };

        // 1. Reject JWKs containing private parameters (`d` or `priv`)
        assert!(
            parse_audit_public_jwk(r#"{"kty":"EC","crv":"P-256","x":"AA","y":"BB","d":"SECRET"}"#)
                .is_err()
        );
        assert!(
            parse_audit_public_jwk(r#"{"kty":"AKP","alg":"X-Wing","pub":"AA","priv":"SECRET"}"#)
                .is_err()
        );

        // 2. X-Wing Write-Only roundtrip under default policy, blocked under CNSA 2.0 strict
        let xwing = EncryptionPrivateKey::generate_xwing("audit-xwing");
        let xwing_pub_json = serde_json::to_string(xwing.public_jwk()).unwrap();
        let xwing_pub = parse_audit_public_jwk(&xwing_pub_json).unwrap();
        let sealed_xw =
            seal_access_network_info_with_public_jwk(&info, &xwing_pub, &AgilityPolicy::default())
                .unwrap();
        assert!(sealed_xw.starts_with("xwing1:"));
        assert!(!sealed_xw.contains("198.51.100.77"));
        let opened_xw =
            open_access_network_info_with_keypair(&sealed_xw, &xwing, &AgilityPolicy::default())
                .unwrap();
        assert_eq!(opened_xw, info);
        assert!(
            seal_access_network_info_with_public_jwk(
                &info,
                &xwing_pub,
                &AgilityPolicy::cnsa2_strict()
            )
            .is_err()
        );

        // 3. ML-KEM-1024 Write-Only roundtrip succeeds under CNSA 2.0 strict policy
        let mlkem = EncryptionPrivateKey::generate_ml_kem_1024("audit-mlkem1024");
        let mlkem_pub_json = serde_json::to_string(mlkem.public_jwk()).unwrap();
        let mlkem_pub = parse_audit_public_jwk(&mlkem_pub_json).unwrap();
        let sealed_ml = seal_access_network_info_with_public_jwk(
            &info,
            &mlkem_pub,
            &AgilityPolicy::cnsa2_strict(),
        )
        .unwrap();
        assert!(sealed_ml.starts_with("mlkem1024v1:"));
        let opened_ml = open_access_network_info_with_keypair(
            &sealed_ml,
            &mlkem,
            &AgilityPolicy::cnsa2_strict(),
        )
        .unwrap();
        assert_eq!(opened_ml, info);
    }
}
