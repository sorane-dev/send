// SPDX-License-Identifier: MIT OR Apache-2.0
//! Zero-extra-dependency Google Cloud Firestore REST API v1 driver implementing `KvBackend`.
//! Byte-compatible with `worker/firestore-kv.ts` (`sdd_kv` collection, `(pk ASC, sk ASC)` index,
//! `expireAt` native TTL field, and transactional CAS/GetAndDelete/BoundedCounter operations).

use async_trait::async_trait;
use reqwest::Client;
use send_relay_core::kvs::{KvBackend, KvItem, KvRangeOptions, encode_firestore_doc_id};
use send_relay_core::store::StoreError;
use serde_json::{Value, json};
use std::sync::Arc;
use std::time::{Duration, SystemTime, UNIX_EPOCH};
use tokio::sync::Mutex;

const TX_MAX_ATTEMPTS: usize = 6;
const DEFAULT_GCP_METADATA_TOKEN_URL: &str =
    "http://metadata.google.internal/computeMetadata/v1/instance/service-accounts/default/token";

#[derive(Clone, Debug)]
pub struct FirestoreRestKvConfig {
    pub project_id: String,
    pub database_id: String,
    pub collection: String,
    pub api_base_url: String,
    pub static_token: Option<String>,
    pub metadata_token_url: String,
}

impl FirestoreRestKvConfig {
    pub fn from_env() -> Option<Self> {
        let project_id = std::env::var("FIRESTORE_PROJECT_ID")
            .ok()
            .filter(|s| !s.trim().is_empty())
            .or_else(|| {
                std::env::var("GOOGLE_CLOUD_PROJECT")
                    .ok()
                    .filter(|s| !s.trim().is_empty())
            })?;
        let database_id = std::env::var("FIRESTORE_DATABASE_ID")
            .ok()
            .filter(|s| !s.trim().is_empty())
            .unwrap_or_else(|| "(default)".into());
        let collection = std::env::var("FIRESTORE_COLLECTION")
            .ok()
            .filter(|s| !s.trim().is_empty())
            .unwrap_or_else(|| "sdd_kv".into());
        let static_token = std::env::var("FIRESTORE_ACCESS_TOKEN")
            .ok()
            .filter(|s| !s.trim().is_empty());
        let emulator = std::env::var("FIRESTORE_EMULATOR_HOST")
            .ok()
            .filter(|s| !s.trim().is_empty());
        let (api_base_url, resolved_token) = match emulator {
            Some(host) => {
                let base = if host.starts_with("http://") || host.starts_with("https://") {
                    format!("{}/v1", host.trim_end_matches('/'))
                } else {
                    format!("http://{}/v1", host.trim_end_matches('/'))
                };
                (base, Some(static_token.unwrap_or_else(|| "owner".into())))
            }
            None => ("https://firestore.googleapis.com/v1".into(), static_token),
        };
        Some(Self {
            project_id: project_id.trim().to_owned(),
            database_id: database_id.trim().to_owned(),
            collection: collection.trim().to_owned(),
            api_base_url,
            static_token: resolved_token,
            metadata_token_url: DEFAULT_GCP_METADATA_TOKEN_URL.into(),
        })
    }
}

struct CachedToken {
    token: String,
    expires_at_ms: u64,
}

pub struct FirestoreRestKvBackend {
    client: Client,
    api_base: String,
    docs_parent: String,
    collection: String,
    static_token: Option<String>,
    metadata_token_url: String,
    cached_token: Arc<Mutex<Option<CachedToken>>>,
}

fn now_epoch_ms() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_millis() as u64
}

fn epoch_ms_to_rfc3339(ms: u64) -> String {
    let sec = ms / 1000;
    let rem_ms = ms % 1000;
    let days = (sec / 86_400) as i64;
    let sod = sec % 86_400;
    let (hh, mm, ss) = (sod / 3600, (sod % 3600) / 60, sod % 60);
    let z = days + 719_468;
    let era = if z >= 0 { z } else { z - 146_096 } / 146_097;
    let doe = (z - era * 146_097) as u64;
    let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365;
    let y = (yoe as i64) + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = doy - (153 * mp + 2) / 5 + 1;
    let m = if mp < 10 { mp + 3 } else { mp - 9 };
    let year = y + if m <= 2 { 1 } else { 0 };
    format!("{year:04}-{m:02}-{d:02}T{hh:02}:{mm:02}:{ss:02}.{rem_ms:03}Z")
}

fn encode_fields(item: &KvItem) -> Value {
    let mut map = serde_json::Map::new();
    map.insert("pk".into(), json!({ "stringValue": item.pk }));
    map.insert("sk".into(), json!({ "stringValue": item.sk }));
    map.insert(
        "rev".into(),
        json!({ "integerValue": item.rev.to_string() }),
    );
    map.insert("val".into(), json!({ "stringValue": item.value }));
    if let Some(exp) = item.expires_at_ms {
        map.insert(
            "expires_at_ms".into(),
            json!({ "integerValue": exp.to_string() }),
        );
        map.insert(
            "expireAt".into(),
            json!({ "timestampValue": epoch_ms_to_rfc3339(exp) }),
        );
    }
    Value::Object(map)
}

fn decode_doc(doc: &Value) -> Option<KvItem> {
    let f = doc.get("fields")?;
    let pk = f.get("pk")?.get("stringValue")?.as_str()?.to_owned();
    let sk = f.get("sk")?.get("stringValue")?.as_str()?.to_owned();
    let rev: u64 = f.get("rev")?.get("integerValue")?.as_str()?.parse().ok()?;
    if rev < 1 {
        return None;
    }
    let value = f.get("val")?.get("stringValue")?.as_str()?.to_owned();
    let expires_at_ms = f
        .get("expires_at_ms")
        .and_then(|v| v.get("integerValue"))
        .and_then(|v| v.as_str())
        .and_then(|s| s.parse::<u64>().ok());
    Some(KvItem {
        pk,
        sk,
        rev,
        value,
        expires_at_ms,
    })
}

fn is_expired(item: &KvItem, now_ms: u64) -> bool {
    item.expires_at_ms.is_some_and(|exp| exp <= now_ms)
}

fn pct_encode_segment(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    for &b in s.as_bytes() {
        let unreserved = b.is_ascii_alphanumeric()
            || matches!(
                b,
                b'-' | b'_' | b'.' | b'!' | b'~' | b'*' | b'\'' | b'(' | b')'
            );
        if unreserved {
            out.push(b as char);
        } else {
            use std::fmt::Write as _;
            let _ = write!(out, "%{b:02X}");
        }
    }
    out
}

impl FirestoreRestKvBackend {
    pub fn new(config: FirestoreRestKvConfig) -> Result<Self, StoreError> {
        let client = Client::builder()
            .timeout(Duration::from_secs(15))
            .redirect(reqwest::redirect::Policy::none())
            .build()
            .map_err(|e| StoreError::Internal(e.to_string()))?;
        let docs_parent = format!(
            "projects/{}/databases/{}/documents",
            pct_encode_segment(&config.project_id),
            pct_encode_segment(&config.database_id),
        );
        Ok(Self {
            client,
            api_base: config.api_base_url.trim_end_matches('/').to_owned(),
            docs_parent,
            collection: config.collection,
            static_token: config.static_token,
            metadata_token_url: config.metadata_token_url,
            cached_token: Arc::new(Mutex::new(None)),
        })
    }

    async fn bearer_token(&self) -> Result<Option<String>, StoreError> {
        if let Some(ref tok) = self.static_token {
            return Ok(Some(tok.clone()));
        }
        let mut guard = self.cached_token.lock().await;
        let now = now_epoch_ms();
        if let Some(ref c) = *guard
            && c.expires_at_ms.saturating_sub(60_000) > now
        {
            return Ok(Some(c.token.clone()));
        }
        let res = self
            .client
            .get(&self.metadata_token_url)
            .header("Metadata-Flavor", "Google")
            .send()
            .await
            .map_err(|e| StoreError::Internal(format!("GCP metadata token fetch failed: {e}")))?;
        if !res.status().is_success() {
            return Err(StoreError::Internal(format!(
                "GCP metadata token fetch returned {}",
                res.status()
            )));
        }
        let body: Value = res
            .json()
            .await
            .map_err(|e| StoreError::Internal(e.to_string()))?;
        let token = body
            .get("access_token")
            .and_then(|v| v.as_str())
            .ok_or_else(|| {
                StoreError::Internal("GCP metadata server returned no access_token".into())
            })?
            .to_owned();
        let expires_in = body
            .get("expires_in")
            .and_then(|v| v.as_u64())
            .unwrap_or(300)
            .max(60);
        *guard = Some(CachedToken {
            token: token.clone(),
            expires_at_ms: now.saturating_add(expires_in * 1000),
        });
        Ok(Some(token))
    }

    fn doc_name(&self, pk: &str, sk: &str) -> String {
        let doc_id = encode_firestore_doc_id(pk, sk);
        format!(
            "{}/{}/{}",
            self.docs_parent,
            pct_encode_segment(&self.collection),
            pct_encode_segment(&doc_id)
        )
    }

    async fn begin_tx(&self) -> Result<String, StoreError> {
        let mut req = self
            .client
            .post(format!(
                "{}/{}:beginTransaction",
                self.api_base, self.docs_parent
            ))
            .json(&json!({ "options": { "readWrite": {} } }));
        if let Some(tok) = self.bearer_token().await? {
            req = req.bearer_auth(tok);
        }
        let res = req
            .send()
            .await
            .map_err(|e| StoreError::Internal(e.to_string()))?;
        if !res.status().is_success() {
            return Err(StoreError::Internal(format!(
                "Firestore beginTransaction failed ({})",
                res.status()
            )));
        }
        let body: Value = res
            .json()
            .await
            .map_err(|e| StoreError::Internal(e.to_string()))?;
        body.get("transaction")
            .and_then(|v| v.as_str())
            .map(str::to_owned)
            .ok_or_else(|| StoreError::Internal("missing transaction token".into()))
    }

    async fn rollback_tx(&self, tx: &str) {
        if let Ok(token) = self.bearer_token().await {
            let mut req = self
                .client
                .post(format!("{}/{}:rollback", self.api_base, self.docs_parent))
                .json(&json!({ "transaction": tx }));
            if let Some(tok) = token {
                req = req.bearer_auth(tok);
            }
            let _ = req.send().await;
        }
    }

    async fn get_in_tx(&self, doc_name: &str, tx: &str) -> Result<Option<KvItem>, StoreError> {
        let mut req = self
            .client
            .post(format!("{}/{}:batchGet", self.api_base, self.docs_parent))
            .json(&json!({ "documents": [doc_name], "transaction": tx }));
        if let Some(tok) = self.bearer_token().await? {
            req = req.bearer_auth(tok);
        }
        let res = req
            .send()
            .await
            .map_err(|e| StoreError::Internal(e.to_string()))?;
        if !res.status().is_success() {
            return Err(StoreError::Internal(format!(
                "Firestore batchGet failed ({})",
                res.status()
            )));
        }
        let rows: Value = res
            .json()
            .await
            .map_err(|e| StoreError::Internal(e.to_string()))?;
        let first = rows.as_array().and_then(|a| a.first());
        Ok(first.and_then(|f| f.get("found")).and_then(decode_doc))
    }

    async fn commit_tx(&self, tx: &str, writes: Vec<Value>) -> Result<bool, StoreError> {
        let mut req = self
            .client
            .post(format!("{}/{}:commit", self.api_base, self.docs_parent))
            .json(&json!({ "transaction": tx, "writes": writes }));
        if let Some(tok) = self.bearer_token().await? {
            req = req.bearer_auth(tok);
        }
        let res = req
            .send()
            .await
            .map_err(|e| StoreError::Internal(e.to_string()))?;
        let status = res.status();
        if status.as_u16() == 409 || status.as_u16() == 400 {
            let text = res.text().await.unwrap_or_default();
            if status.as_u16() == 409
                || text.contains("ABORTED")
                || text.contains("FAILED_PRECONDITION")
            {
                return Ok(false);
            }
            return Err(StoreError::Internal(format!(
                "Firestore commit failed ({status}): {text}"
            )));
        }
        if !status.is_success() {
            let text = res.text().await.unwrap_or_default();
            return Err(StoreError::Internal(format!(
                "Firestore commit failed ({status}): {text}"
            )));
        }
        Ok(true)
    }

    async fn run_single_doc_tx<T, F>(
        &self,
        pk: &str,
        sk: &str,
        mut plan_fn: F,
    ) -> Result<T, StoreError>
    where
        F: FnMut(&str, Option<KvItem>) -> (Option<Vec<Value>>, T),
    {
        let doc_name = self.doc_name(pk, sk);
        for _ in 0..TX_MAX_ATTEMPTS {
            let tx = self.begin_tx().await?;
            let existing = match self.get_in_tx(&doc_name, &tx).await {
                Ok(v) => v,
                Err(e) => {
                    self.rollback_tx(&tx).await;
                    return Err(e);
                }
            };
            let (writes_opt, result) = plan_fn(&doc_name, existing);
            let Some(writes) = writes_opt else {
                self.rollback_tx(&tx).await;
                return Ok(result);
            };
            match self.commit_tx(&tx, writes).await {
                Ok(true) => return Ok(result),
                Ok(false) => continue,
                Err(e) => {
                    self.rollback_tx(&tx).await;
                    return Err(e);
                }
            }
        }
        Err(StoreError::Internal(
            "Firestore transaction aborted after max retries".into(),
        ))
    }
}

#[async_trait]
impl KvBackend for FirestoreRestKvBackend {
    async fn get(&self, pk: &str, sk: &str, now_ms: u64) -> Result<Option<KvItem>, StoreError> {
        let doc_name = self.doc_name(pk, sk);
        let mut req = self.client.get(format!("{}/{}", self.api_base, doc_name));
        if let Some(tok) = self.bearer_token().await? {
            req = req.bearer_auth(tok);
        }
        let res = req
            .send()
            .await
            .map_err(|e| StoreError::Internal(e.to_string()))?;
        if res.status().as_u16() == 404 {
            return Ok(None);
        }
        if !res.status().is_success() {
            let status = res.status();
            let text = res.text().await.unwrap_or_default();
            return Err(StoreError::Internal(format!(
                "Firestore GET failed ({status}): {text}"
            )));
        }
        let doc: Value = res
            .json()
            .await
            .map_err(|e| StoreError::Internal(e.to_string()))?;
        Ok(decode_doc(&doc).filter(|item| !is_expired(item, now_ms)))
    }

    async fn put_if_absent(
        &self,
        pk: &str,
        sk: &str,
        value: &str,
        now_ms: u64,
        expires_at_ms: Option<u64>,
    ) -> Result<bool, StoreError> {
        self.run_single_doc_tx(pk, sk, |doc_name, existing| {
            if existing.as_ref().is_some_and(|e| !is_expired(e, now_ms)) {
                return (None, false);
            }
            let next = KvItem {
                pk: pk.to_owned(),
                sk: sk.to_owned(),
                rev: 1,
                value: value.to_owned(),
                expires_at_ms,
            };
            (
                Some(vec![json!({
                    "update": { "name": doc_name, "fields": encode_fields(&next) }
                })]),
                true,
            )
        })
        .await
    }

    async fn compare_and_swap(
        &self,
        pk: &str,
        sk: &str,
        expected_rev: u64,
        value: &str,
        now_ms: u64,
        expires_at_ms: Option<u64>,
    ) -> Result<bool, StoreError> {
        self.run_single_doc_tx(pk, sk, |doc_name, existing| {
            let live = existing.filter(|e| !is_expired(e, now_ms));
            if expected_rev == 0 {
                if live.is_some() {
                    return (None, false);
                }
                let next = KvItem {
                    pk: pk.to_owned(),
                    sk: sk.to_owned(),
                    rev: 1,
                    value: value.to_owned(),
                    expires_at_ms,
                };
                return (
                    Some(vec![json!({
                        "update": { "name": doc_name, "fields": encode_fields(&next) }
                    })]),
                    true,
                );
            }
            if live.as_ref().is_none_or(|e| e.rev != expected_rev) {
                return (None, false);
            }
            let next = KvItem {
                pk: pk.to_owned(),
                sk: sk.to_owned(),
                rev: expected_rev + 1,
                value: value.to_owned(),
                expires_at_ms,
            };
            (
                Some(vec![json!({
                    "update": { "name": doc_name, "fields": encode_fields(&next) }
                })]),
                true,
            )
        })
        .await
    }

    async fn get_and_delete(
        &self,
        pk: &str,
        sk: &str,
        now_ms: u64,
    ) -> Result<Option<KvItem>, StoreError> {
        self.run_single_doc_tx(pk, sk, |doc_name, existing| {
            let Some(item) = existing else {
                return (None, None);
            };
            let live = if is_expired(&item, now_ms) {
                None
            } else {
                Some(item)
            };
            (Some(vec![json!({ "delete": doc_name })]), live)
        })
        .await
    }

    async fn delete(&self, pk: &str, sk: &str) -> Result<bool, StoreError> {
        self.run_single_doc_tx(pk, sk, |doc_name, existing| {
            if existing.is_none() {
                return (None, false);
            }
            (Some(vec![json!({ "delete": doc_name })]), true)
        })
        .await
    }

    async fn delete_if_rev(
        &self,
        pk: &str,
        sk: &str,
        expected_rev: u64,
    ) -> Result<bool, StoreError> {
        self.run_single_doc_tx(pk, sk, |doc_name, existing| {
            if existing.as_ref().is_none_or(|e| e.rev != expected_rev) {
                return (None, false);
            }
            (Some(vec![json!({ "delete": doc_name })]), true)
        })
        .await
    }

    async fn query_range(
        &self,
        pk: &str,
        opts: &KvRangeOptions,
        now_ms: u64,
    ) -> Result<Vec<KvItem>, StoreError> {
        let direction = if opts.ascending {
            "ASCENDING"
        } else {
            "DESCENDING"
        };
        let fetch_limit = opts.limit.saturating_mul(2).clamp(opts.limit, 512);
        let mut out = Vec::new();
        let mut cursor_sk: Option<String> = None;

        for _ in 0..16 {
            if out.len() >= opts.limit {
                break;
            }
            let mut filters = vec![json!({
                "fieldFilter": {
                    "field": { "fieldPath": "pk" },
                    "op": "EQUAL",
                    "value": { "stringValue": pk }
                }
            })];
            if let Some(ref gte) = opts.gte_sk {
                filters.push(json!({
                    "fieldFilter": {
                        "field": { "fieldPath": "sk" },
                        "op": "GREATER_THAN_OR_EQUAL",
                        "value": { "stringValue": gte }
                    }
                }));
            }
            if let Some(ref gt) = opts.gt_sk {
                filters.push(json!({
                    "fieldFilter": {
                        "field": { "fieldPath": "sk" },
                        "op": "GREATER_THAN",
                        "value": { "stringValue": gt }
                    }
                }));
            }
            if let Some(ref lte) = opts.lte_sk {
                filters.push(json!({
                    "fieldFilter": {
                        "field": { "fieldPath": "sk" },
                        "op": "LESS_THAN_OR_EQUAL",
                        "value": { "stringValue": lte }
                    }
                }));
            }
            if let Some(ref cur) = cursor_sk {
                filters.push(json!({
                    "fieldFilter": {
                        "field": { "fieldPath": "sk" },
                        "op": if opts.ascending { "GREATER_THAN" } else { "LESS_THAN" },
                        "value": { "stringValue": cur }
                    }
                }));
            }
            let where_clause = if filters.len() == 1 {
                filters.remove(0)
            } else {
                json!({ "compositeFilter": { "op": "AND", "filters": filters } })
            };
            let mut req = self
                .client
                .post(format!("{}/{}:runQuery", self.api_base, self.docs_parent))
                .json(&json!({
                    "structuredQuery": {
                        "from": [{ "collectionId": self.collection }],
                        "where": where_clause,
                        "orderBy": [{ "field": { "fieldPath": "sk" }, "direction": direction }],
                        "limit": fetch_limit
                    }
                }));
            if let Some(tok) = self.bearer_token().await? {
                req = req.bearer_auth(tok);
            }
            let res = req
                .send()
                .await
                .map_err(|e| StoreError::Internal(e.to_string()))?;
            if !res.status().is_success() {
                let status = res.status();
                let text = res.text().await.unwrap_or_default();
                return Err(StoreError::Internal(format!(
                    "Firestore runQuery failed ({status}): {text}"
                )));
            }
            let rows: Value = res
                .json()
                .await
                .map_err(|e| StoreError::Internal(e.to_string()))?;
            let mut doc_count = 0usize;
            let mut last_seen_sk: Option<String> = None;
            if let Some(arr) = rows.as_array() {
                for row in arr {
                    if let Some(doc) = row.get("document")
                        && let Some(item) = decode_doc(doc)
                    {
                        doc_count += 1;
                        last_seen_sk = Some(item.sk.clone());
                        if !is_expired(&item, now_ms) {
                            out.push(item);
                            if out.len() >= opts.limit {
                                break;
                            }
                        }
                    }
                }
            }
            if doc_count < fetch_limit || last_seen_sk.is_none() {
                break;
            }
            cursor_sk = last_seen_sk;
        }
        Ok(out)
    }

    async fn atomic_add_bounded(
        &self,
        pk: &str,
        sk: &str,
        delta: i64,
        min: i64,
        max: i64,
        now_ms: u64,
        expires_at_ms: Option<u64>,
    ) -> Result<Option<i64>, StoreError> {
        self.run_single_doc_tx(pk, sk, |doc_name, existing| {
            let live = existing.filter(|e| !is_expired(e, now_ms));
            let (cur_rev, current) = match live {
                Some(ref item) => {
                    let parsed: Value = serde_json::from_str(&item.value).unwrap_or(Value::Null);
                    (
                        item.rev,
                        parsed.get("value").and_then(|v| v.as_i64()).unwrap_or(0),
                    )
                }
                None => (0, 0),
            };
            let Some(next_val) = current.checked_add(delta) else {
                return (None, None);
            };
            if next_val < min || next_val > max {
                return (None, None);
            }
            let next = KvItem {
                pk: pk.to_owned(),
                sk: sk.to_owned(),
                rev: cur_rev + 1,
                value: json!({ "value": next_val }).to_string(),
                expires_at_ms,
            };
            (
                Some(vec![json!({
                    "update": { "name": doc_name, "fields": encode_fields(&next) }
                })]),
                Some(next_val),
            )
        })
        .await
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn pct_encode_preserves_default_database_parens() {
        assert_eq!(pct_encode_segment("(default)"), "(default)");
        assert_eq!(pct_encode_segment("demo-send"), "demo-send");
        assert_eq!(pct_encode_segment("a/b c"), "a%2Fb%20c");
        let cfg = FirestoreRestKvConfig {
            project_id: "demo-send".into(),
            database_id: "(default)".into(),
            collection: "sdd_kv".into(),
            api_base_url: "http://127.0.0.1:8080/v1".into(),
            static_token: Some("owner".into()),
            metadata_token_url: DEFAULT_GCP_METADATA_TOKEN_URL.into(),
        };
        let kv = FirestoreRestKvBackend::new(cfg).unwrap();
        let name = kv.doc_name("thr#thr_interop_01", "_");
        assert!(
            name.starts_with("projects/demo-send/databases/(default)/documents/sdd_kv/"),
            "unexpected doc name: {name}"
        );
    }

    #[test]
    fn rfc3339_and_document_roundtrip() {
        assert_eq!(epoch_ms_to_rfc3339(0), "1970-01-01T00:00:00.000Z");
        assert_eq!(
            epoch_ms_to_rfc3339(1_700_000_000_123),
            "2023-11-14T22:13:20.123Z"
        );
        let item = KvItem {
            pk: "sess#sdd_sess_abc".into(),
            sk: "_".into(),
            rev: 3,
            value: "{\"ok\":true}".into(),
            expires_at_ms: Some(1_700_000_000_123),
        };
        let fields = encode_fields(&item);
        let doc = json!({ "name": "projects/p/databases/(default)/documents/sdd_kv/x", "fields": fields });
        let decoded = decode_doc(&doc).expect("decoded");
        assert_eq!(decoded.pk, item.pk);
        assert_eq!(decoded.sk, item.sk);
        assert_eq!(decoded.rev, 3);
        assert_eq!(decoded.value, item.value);
        assert_eq!(decoded.expires_at_ms, Some(1_700_000_000_123));
    }

    #[tokio::test]
    async fn firestore_backend_full_kv_operations_and_metadata_token_against_mock_server() {
        use axum::{
            Json, Router,
            extract::{Path, State},
            http::{HeaderMap, StatusCode},
            routing::{get, post},
        };
        use std::collections::BTreeMap;
        use std::sync::Mutex as StdMutex;
        use tokio::net::TcpListener;

        #[derive(Default)]
        struct MockFirestore {
            docs: BTreeMap<String, Value>,
            tx_seq: u64,
            abort_once: bool,
        }

        type Shared = Arc<StdMutex<MockFirestore>>;

        let state: Shared = Arc::new(StdMutex::new(MockFirestore {
            docs: BTreeMap::new(),
            tx_seq: 0,
            abort_once: true,
        }));

        let app = Router::new()
            .route(
                "/metadata/token",
                get(|headers: HeaderMap| async move {
                    if headers.get("metadata-flavor").and_then(|v| v.to_str().ok())
                        != Some("Google")
                    {
                        return (StatusCode::FORBIDDEN, Json(json!({})));
                    }
                    (
                        StatusCode::OK,
                        Json(json!({ "access_token": "mock-gcp-tok", "expires_in": 3600 })),
                    )
                }),
            )
            .route(
                "/v1/projects/{proj}/databases/{db}/documents/{col}/{doc_id}",
                get(
                    |State(st): State<Shared>,
                     Path((proj, db, col, doc_id)): Path<(String, String, String, String)>| async move {
                        let name = format!("projects/{proj}/databases/{db}/documents/{col}/{doc_id}");
                        let guard = st.lock().unwrap();
                        match guard.docs.get(&name) {
                            Some(doc) => (StatusCode::OK, Json(doc.clone())),
                            None => (StatusCode::NOT_FOUND, Json(json!({ "error": { "code": 404 } }))),
                        }
                    },
                ),
            )
            .route(
                "/v1/projects/{proj}/databases/{db}/{action}",
                post(
                    |State(st): State<Shared>,
                     Path((_proj, _db, action)): Path<(String, String, String)>,
                     Json(body): Json<Value>| async move {
                        if action == "documents:beginTransaction" {
                            let mut guard = st.lock().unwrap();
                            guard.tx_seq += 1;
                            let tx = format!("tx-{}", guard.tx_seq);
                            return (StatusCode::OK, Json(json!({ "transaction": tx })));
                        }
                        if action == "documents:rollback" {
                            return (StatusCode::OK, Json(json!({})));
                        }
                        if action == "documents:batchGet" {
                            let guard = st.lock().unwrap();
                            let docs = body
                                .get("documents")
                                .and_then(|v| v.as_array())
                                .cloned()
                                .unwrap_or_default();
                            let out: Vec<Value> = docs
                                .into_iter()
                                .map(|d| {
                                    let name = d.as_str().unwrap_or("");
                                    match guard.docs.get(name) {
                                        Some(doc) => json!({ "found": doc }),
                                        None => json!({ "missing": name }),
                                    }
                                })
                                .collect();
                            return (StatusCode::OK, Json(Value::Array(out)));
                        }
                        if action == "documents:commit" {
                            let mut guard = st.lock().unwrap();
                            if guard.abort_once {
                                guard.abort_once = false;
                                return (
                                    StatusCode::CONFLICT,
                                    Json(json!({ "error": { "status": "ABORTED" } })),
                                );
                            }
                            if let Some(writes) = body.get("writes").and_then(|v| v.as_array()) {
                                for w in writes {
                                    if let Some(upd) = w.get("update")
                                        && let Some(name) = upd.get("name").and_then(|v| v.as_str())
                                    {
                                        guard.docs.insert(name.to_owned(), upd.clone());
                                    } else if let Some(del) =
                                        w.get("delete").and_then(|v| v.as_str())
                                    {
                                        guard.docs.remove(del);
                                    }
                                }
                            }
                            return (StatusCode::OK, Json(json!({ "writeResults": [] })));
                        }
                        if action == "documents:runQuery" {
                            let guard = st.lock().unwrap();
                            let sq = body.get("structuredQuery").cloned().unwrap_or(Value::Null);
                            let mut pk_eq: Option<String> = None;
                            let mut gte: Option<String> = None;
                            let mut gt: Option<String> = None;
                            let mut lte: Option<String> = None;
                            let mut apply_filter = |f: &Value| {
                                let Some(ff) = f.get("fieldFilter") else { return };
                                let path = ff
                                    .pointer("/field/fieldPath")
                                    .and_then(|v| v.as_str())
                                    .unwrap_or("");
                                let op = ff.get("op").and_then(|v| v.as_str()).unwrap_or("");
                                let val = ff
                                    .pointer("/value/stringValue")
                                    .and_then(|v| v.as_str())
                                    .map(str::to_owned);
                                match (path, op) {
                                    ("pk", "EQUAL") => pk_eq = val,
                                    ("sk", "GREATER_THAN_OR_EQUAL") => gte = val,
                                    ("sk", "GREATER_THAN") => gt = val,
                                    ("sk", "LESS_THAN_OR_EQUAL") => lte = val,
                                    _ => {}
                                }
                            };
                            if let Some(w) = sq.get("where") {
                                if let Some(filters) =
                                    w.pointer("/compositeFilter/filters").and_then(|v| v.as_array())
                                {
                                    for f in filters {
                                        apply_filter(f);
                                    }
                                } else {
                                    apply_filter(w);
                                }
                            }
                            let desc = sq
                                .pointer("/orderBy/0/direction")
                                .and_then(|v| v.as_str())
                                == Some("DESCENDING");
                            let limit = sq
                                .get("limit")
                                .and_then(|v| v.as_u64())
                                .unwrap_or(100) as usize;
                            let mut matched: Vec<(String, Value)> = guard
                                .docs
                                .values()
                                .filter_map(|doc| {
                                    let item = decode_doc(doc)?;
                                    if pk_eq.as_deref().is_some_and(|p| p != item.pk) {
                                        return None;
                                    }
                                    if gte.as_deref().is_some_and(|b| item.sk.as_str() < b) {
                                        return None;
                                    }
                                    if gt.as_deref().is_some_and(|b| item.sk.as_str() <= b) {
                                        return None;
                                    }
                                    if lte.as_deref().is_some_and(|b| item.sk.as_str() > b) {
                                        return None;
                                    }
                                    Some((item.sk, doc.clone()))
                                })
                                .collect();
                            matched.sort_by(|a, b| {
                                if desc {
                                    b.0.cmp(&a.0)
                                } else {
                                    a.0.cmp(&b.0)
                                }
                            });
                            matched.truncate(limit);
                            let out: Vec<Value> = matched
                                .into_iter()
                                .map(|(_, doc)| json!({ "document": doc }))
                                .collect();
                            return (StatusCode::OK, Json(Value::Array(out)));
                        }
                        (StatusCode::NOT_FOUND, Json(json!({})))
                    },
                ),
            )
            .with_state(state);

        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        tokio::spawn(async move {
            let _ = axum::serve(listener, app).await;
        });

        let kv = FirestoreRestKvBackend::new(FirestoreRestKvConfig {
            project_id: "demo-send".into(),
            database_id: "(default)".into(),
            collection: "sdd_kv".into(),
            api_base_url: format!("http://{addr}/v1"),
            static_token: None,
            metadata_token_url: format!("http://{addr}/metadata/token"),
        })
        .unwrap();

        let now = 1_700_000_000_000u64;
        assert_eq!(kv.get("pk1", "missing", now).await.unwrap(), None);

        // First put triggers one mock 409 ABORTED and succeeds on retry
        assert!(
            kv.put_if_absent("pk1", "k1", "v1", now, Some(now + 10_000))
                .await
                .unwrap()
        );
        assert!(
            !kv.put_if_absent("pk1", "k1", "v2", now, None)
                .await
                .unwrap()
        );
        let got = kv.get("pk1", "k1", now).await.unwrap().unwrap();
        assert_eq!(got.value, "v1");
        assert_eq!(got.rev, 1);
        // Expired at read time
        assert_eq!(kv.get("pk1", "k1", now + 20_000).await.unwrap(), None);
        // Overwrite expired entry
        assert!(
            kv.put_if_absent("pk1", "k1", "v2", now + 20_000, None)
                .await
                .unwrap()
        );

        // CAS (rev=0 reject on live, rev=0 create on absent, rev=1 -> rev=2, stale rev reject)
        assert!(
            !kv.compare_and_swap("pk1", "k1", 0, "nope", now + 20_000, None)
                .await
                .unwrap()
        );
        assert!(
            kv.compare_and_swap("pk1", "k2", 0, "init", now, None)
                .await
                .unwrap()
        );
        assert!(
            kv.compare_and_swap("pk1", "k2", 1, "upd", now, None)
                .await
                .unwrap()
        );
        assert!(
            !kv.compare_and_swap("pk1", "k2", 1, "stale", now, None)
                .await
                .unwrap()
        );
        assert_eq!(kv.get("pk1", "k2", now).await.unwrap().unwrap().rev, 2);

        // delete_if_rev & delete
        assert!(!kv.delete_if_rev("pk1", "k2", 1).await.unwrap());
        assert!(kv.delete_if_rev("pk1", "k2", 2).await.unwrap());
        assert!(!kv.delete("pk1", "k2").await.unwrap());
        assert!(kv.delete("pk1", "k1").await.unwrap());

        // get_and_delete (live, then none, plus expired returns none)
        assert!(
            kv.put_if_absent("ch", "c1", "tok", now, Some(now + 5_000))
                .await
                .unwrap()
        );
        assert_eq!(
            kv.get_and_delete("ch", "c1", now)
                .await
                .unwrap()
                .unwrap()
                .value,
            "tok"
        );
        assert_eq!(kv.get_and_delete("ch", "c1", now).await.unwrap(), None);
        assert!(
            kv.put_if_absent("ch", "c2", "old", now, Some(now + 100))
                .await
                .unwrap()
        );
        assert_eq!(
            kv.get_and_delete("ch", "c2", now + 200).await.unwrap(),
            None
        );

        // query_range (gte, gt, lte, asc/desc, expired skip, limit)
        assert!(
            kv.put_if_absent("inb#b", "a", "1", now, None)
                .await
                .unwrap()
        );
        assert!(
            kv.put_if_absent("inb#b", "b", "2", now, Some(now + 50))
                .await
                .unwrap()
        );
        assert!(
            kv.put_if_absent("inb#b", "c", "3", now, None)
                .await
                .unwrap()
        );
        assert!(
            kv.put_if_absent("inb#b", "d", "4", now, None)
                .await
                .unwrap()
        );
        let page = kv
            .query_range(
                "inb#b",
                &KvRangeOptions {
                    gte_sk: Some("a".into()),
                    gt_sk: None,
                    lte_sk: Some("d".into()),
                    limit: 2,
                    ascending: true,
                },
                now + 100,
            )
            .await
            .unwrap();
        assert_eq!(
            page.iter().map(|i| i.sk.as_str()).collect::<Vec<_>>(),
            vec!["a", "c"]
        );
        let desc_page = kv
            .query_range(
                "inb#b",
                &KvRangeOptions {
                    gte_sk: None,
                    gt_sk: Some("a".into()),
                    lte_sk: None,
                    limit: 5,
                    ascending: false,
                },
                now + 100,
            )
            .await
            .unwrap();
        assert_eq!(
            desc_page.iter().map(|i| i.sk.as_str()).collect::<Vec<_>>(),
            vec!["d", "c"]
        );

        // atomic_add_bounded
        assert_eq!(
            kv.atomic_add_bounded("cnt", "q", 5, 0, 10, now, None)
                .await
                .unwrap(),
            Some(5)
        );
        assert_eq!(
            kv.atomic_add_bounded("cnt", "q", 6, 0, 10, now, None)
                .await
                .unwrap(),
            None
        );
        assert_eq!(
            kv.atomic_add_bounded("cnt", "q", -2, 0, 10, now, None)
                .await
                .unwrap(),
            Some(3)
        );
    }
}
