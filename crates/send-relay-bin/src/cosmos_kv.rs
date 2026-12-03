// SPDX-License-Identifier: MIT OR Apache-2.0
//! Zero-extra-dependency Azure Cosmos DB for NoSQL REST `KvBackend` using `hmac`/`sha2`
//! (master key) or Azure Managed Identity (IMDS / Entra ID Bearer token).
//! Byte-compatible with `worker/cosmos-kv.ts`.

use async_trait::async_trait;
use base64ct::{Base64, Base64UrlUnpadded, Encoding};
use hmac::{Hmac, KeyInit, Mac};
use reqwest::Client;
use send_relay_core::kvs::{KvBackend, KvItem, KvRangeOptions};
use send_relay_core::store::StoreError;
use serde_json::{Map, Value, json};
use sha2::{Digest, Sha256};
use std::sync::Arc;
use std::time::{Duration, SystemTime, UNIX_EPOCH};
use tokio::sync::Mutex;

type HmacSha256 = Hmac<Sha256>;

const COSMOS_API_VERSION: &str = "2018-12-31";
const CAS_MAX_ATTEMPTS: usize = 8;

#[derive(Clone)]
pub struct CosmosKvConfig {
    pub endpoint: String,
    pub database_id: String,
    pub container_id: String,
    pub master_key: Option<String>,
    pub aad_token: Option<String>,
}

impl CosmosKvConfig {
    pub fn from_env() -> Option<Self> {
        let endpoint = std::env::var("COSMOS_ENDPOINT")
            .ok()
            .filter(|s| !s.trim().is_empty())?;
        let database_id = std::env::var("COSMOS_DATABASE")
            .ok()
            .filter(|s| !s.trim().is_empty())
            .unwrap_or_else(|| "send".into());
        let container_id = std::env::var("COSMOS_CONTAINER")
            .ok()
            .filter(|s| !s.trim().is_empty())
            .unwrap_or_else(|| "sdd_kv".into());
        let master_key = std::env::var("COSMOS_KEY")
            .ok()
            .filter(|s| !s.trim().is_empty());
        let aad_token = std::env::var("COSMOS_AAD_TOKEN")
            .ok()
            .filter(|s| !s.trim().is_empty());
        Some(Self {
            endpoint: endpoint.trim_end_matches('/').to_owned(),
            database_id: database_id.trim().to_owned(),
            container_id: container_id.trim().to_owned(),
            master_key,
            aad_token,
        })
    }
}

struct CachedAadToken {
    token: String,
    expires_at_ms: u64,
}

pub struct CosmosKvBackend {
    client: Client,
    config: CosmosKvConfig,
    cached_aad: Arc<Mutex<Option<CachedAadToken>>>,
}

pub fn encode_cosmos_doc_id(sk: &str) -> String {
    let b64u = Base64UrlUnpadded::encode_string(sk.as_bytes());
    if b64u.len() <= 200 {
        b64u
    } else {
        format!("h_{}", hex::encode(Sha256::digest(sk.as_bytes())))
    }
}

fn now_epoch_ms() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_millis() as u64
}

/// Formats epoch seconds as RFC 1123 HTTP date (`Wed, 03 Dec 2026 12:00:00 GMT`).
pub(crate) fn format_rfc1123_date(epoch_sec: u64) -> String {
    const DAYS: [&str; 7] = ["Thu", "Fri", "Sat", "Sun", "Mon", "Tue", "Wed"];
    const MONTHS: [&str; 12] = [
        "Jan", "Feb", "Mar", "Apr", "May", "Jun", "Jul", "Aug", "Sep", "Oct", "Nov", "Dec",
    ];
    let days = (epoch_sec / 86_400) as i64;
    let dow = DAYS[((days.rem_euclid(7)) as usize) % 7];
    let sod = epoch_sec % 86_400;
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
    let mon = MONTHS[(m as usize).saturating_sub(1).min(11)];
    format!("{dow}, {d:02} {mon} {year:04} {hh:02}:{mm:02}:{ss:02} GMT")
}

fn pct_encode_uri(input: &str) -> String {
    let mut out = String::with_capacity(input.len());
    for &b in input.as_bytes() {
        let ok = b.is_ascii_alphanumeric()
            || matches!(
                b,
                b'-' | b'_' | b'.' | b'!' | b'~' | b'*' | b'\'' | b'(' | b')'
            );
        if ok {
            out.push(b as char);
        } else {
            use std::fmt::Write as _;
            let _ = write!(out, "%{b:02X}");
        }
    }
    out
}

fn sign_master_key(
    master_key_b64: &str,
    verb: &str,
    resource_type: &str,
    resource_link: &str,
    x_ms_date: &str,
) -> Result<String, StoreError> {
    let key_bytes = Base64::decode_vec(master_key_b64.trim())
        .map_err(|e| StoreError::Internal(format!("invalid COSMOS_KEY base64: {e}")))?;
    let mut mac = HmacSha256::new_from_slice(&key_bytes)
        .map_err(|_| StoreError::Internal("HMAC key error".into()))?;
    let payload = format!(
        "{}\n{}\n{}\n{}\n\n",
        verb.to_ascii_lowercase(),
        resource_type.to_ascii_lowercase(),
        resource_link,
        x_ms_date.to_ascii_lowercase()
    );
    mac.update(payload.as_bytes());
    let sig_b64 = Base64::encode_string(&mac.finalize().into_bytes());
    Ok(pct_encode_uri(&format!(
        "type=master&ver=1.0&sig={sig_b64}"
    )))
}

fn is_expired(item: &KvItem, now_ms: u64) -> bool {
    item.expires_at_ms.is_some_and(|exp| exp <= now_ms)
}

fn encode_doc(id: &str, item: &KvItem, now_ms: u64) -> Value {
    let mut map = Map::new();
    map.insert("id".into(), json!(id));
    map.insert("pk".into(), json!(item.pk));
    map.insert("sk".into(), json!(item.sk));
    map.insert("rev".into(), json!(item.rev));
    map.insert("val".into(), json!(item.value));
    if let Some(exp) = item.expires_at_ms {
        map.insert("expires_at_ms".into(), json!(exp));
        let rem_ms = exp.saturating_sub(now_ms).max(1);
        map.insert("ttl".into(), json!(rem_ms.div_ceil(1000).max(1)));
    } else {
        map.insert("ttl".into(), json!(-1));
    }
    Value::Object(map)
}

fn decode_doc(raw: &Value) -> Option<(KvItem, String)> {
    let obj = raw.as_object()?;
    let pk = obj.get("pk")?.as_str()?.to_owned();
    let sk = obj.get("sk")?.as_str()?.to_owned();
    let rev = obj
        .get("rev")
        .and_then(|v| v.as_u64().or_else(|| v.as_str()?.parse().ok()))?;
    if rev < 1 {
        return None;
    }
    let value = obj.get("val")?.as_str()?.to_owned();
    let expires_at_ms = obj
        .get("expires_at_ms")
        .and_then(|v| v.as_u64().or_else(|| v.as_str()?.parse().ok()));
    let etag = obj
        .get("_etag")
        .and_then(|v| v.as_str())
        .unwrap_or("")
        .to_owned();
    Some((
        KvItem {
            pk,
            sk,
            rev,
            value,
            expires_at_ms,
        },
        etag,
    ))
}

impl CosmosKvBackend {
    pub fn new(config: CosmosKvConfig) -> Result<Self, StoreError> {
        let client = Client::builder()
            .timeout(Duration::from_secs(15))
            .build()
            .map_err(|e| StoreError::Internal(e.to_string()))?;
        Ok(Self {
            client,
            config,
            cached_aad: Arc::new(Mutex::new(None)),
        })
    }

    fn coll_link(&self) -> String {
        format!(
            "dbs/{}/colls/{}",
            self.config.database_id, self.config.container_id
        )
    }

    async fn aad_token(&self) -> Result<String, StoreError> {
        if let Some(ref tok) = self.config.aad_token {
            return Ok(tok.clone());
        }
        let mut guard = self.cached_aad.lock().await;
        let now = now_epoch_ms();
        if let Some(ref c) = *guard
            && c.expires_at_ms.saturating_sub(60_000) > now
        {
            return Ok(c.token.clone());
        }
        let res = self
            .client
            .get(format!(
                "http://169.254.169.254/metadata/identity/oauth2/token?api-version=2018-02-01&resource={}",
                pct_encode_uri(&self.config.endpoint)
            ))
            .header("Metadata", "true")
            .send()
            .await
            .map_err(|e| StoreError::Internal(format!("Azure IMDS token failed: {e}")))?;
        if !res.status().is_success() {
            return Err(StoreError::Internal(format!(
                "Azure IMDS token returned {}",
                res.status()
            )));
        }
        let data: Value = res
            .json()
            .await
            .map_err(|e| StoreError::Internal(e.to_string()))?;
        let token = data
            .get("access_token")
            .and_then(|v| v.as_str())
            .ok_or_else(|| StoreError::Internal("Azure IMDS returned no access_token".into()))?
            .to_owned();
        let ttl_sec = data
            .get("expires_in")
            .and_then(|v| v.as_u64().or_else(|| v.as_str()?.parse().ok()))
            .unwrap_or(300)
            .max(60);
        *guard = Some(CachedAadToken {
            token: token.clone(),
            expires_at_ms: now.saturating_add(ttl_sec * 1000),
        });
        Ok(token)
    }

    async fn auth_header(
        &self,
        verb: &str,
        resource_link: &str,
        x_ms_date: &str,
    ) -> Result<String, StoreError> {
        if let Some(ref key) = self.config.master_key {
            sign_master_key(key, verb, "docs", resource_link, x_ms_date)
        } else {
            let tok = self.aad_token().await?;
            Ok(pct_encode_uri(&format!("type=aad&ver=1.0&sig={tok}")))
        }
    }

    async fn get_raw_doc(
        &self,
        pk: &str,
        sk: &str,
    ) -> Result<Option<(String, KvItem, String)>, StoreError> {
        let id = encode_cosmos_doc_id(sk);
        let link = format!("{}/docs/{id}", self.coll_link());
        let date = format_rfc1123_date(now_epoch_ms() / 1000);
        let auth = self.auth_header("GET", &link, &date).await?;
        let pk_hdr =
            serde_json::to_string(&[pk]).map_err(|e| StoreError::Internal(e.to_string()))?;
        let res = self
            .client
            .get(format!("{}/{link}", self.config.endpoint))
            .header("authorization", auth)
            .header("x-ms-date", date)
            .header("x-ms-version", COSMOS_API_VERSION)
            .header("x-ms-documentdb-partitionkey", pk_hdr)
            .send()
            .await
            .map_err(|e| StoreError::Internal(format!("Cosmos GET failed: {e}")))?;
        if res.status().as_u16() == 404 {
            return Ok(None);
        }
        if !res.status().is_success() {
            let st = res.status();
            let text = res.text().await.unwrap_or_default();
            return Err(StoreError::Internal(format!(
                "Cosmos GET failed ({st}): {text}"
            )));
        }
        let hdr_etag = res
            .headers()
            .get("etag")
            .and_then(|v| v.to_str().ok())
            .unwrap_or("")
            .to_owned();
        let data: Value = res
            .json()
            .await
            .map_err(|e| StoreError::Internal(e.to_string()))?;
        let Some((item, doc_etag)) = decode_doc(&data) else {
            return Ok(None);
        };
        let etag = if !doc_etag.is_empty() {
            doc_etag
        } else {
            hdr_etag
        };
        Ok(Some((id, item, etag)))
    }
}

#[async_trait]
impl KvBackend for CosmosKvBackend {
    async fn get(&self, pk: &str, sk: &str, now_ms: u64) -> Result<Option<KvItem>, StoreError> {
        Ok(self
            .get_raw_doc(pk, sk)
            .await?
            .map(|(_, item, _)| item)
            .filter(|i| !is_expired(i, now_ms)))
    }

    async fn put_if_absent(
        &self,
        pk: &str,
        sk: &str,
        value: &str,
        now_ms: u64,
        expires_at_ms: Option<u64>,
    ) -> Result<bool, StoreError> {
        let id = encode_cosmos_doc_id(sk);
        let coll = self.coll_link();
        let doc = encode_doc(
            &id,
            &KvItem {
                pk: pk.to_owned(),
                sk: sk.to_owned(),
                rev: 1,
                value: value.to_owned(),
                expires_at_ms,
            },
            now_ms,
        );
        let date = format_rfc1123_date(now_epoch_ms() / 1000);
        let auth = self.auth_header("POST", &coll, &date).await?;
        let pk_hdr =
            serde_json::to_string(&[pk]).map_err(|e| StoreError::Internal(e.to_string()))?;
        let res = self
            .client
            .post(format!("{}/{coll}/docs", self.config.endpoint))
            .header("authorization", auth)
            .header("x-ms-date", date)
            .header("x-ms-version", COSMOS_API_VERSION)
            .header("x-ms-documentdb-partitionkey", &pk_hdr)
            .json(&doc)
            .send()
            .await
            .map_err(|e| StoreError::Internal(format!("Cosmos POST failed: {e}")))?;
        if res.status().is_success() {
            return Ok(true);
        }
        if res.status().as_u16() != 409 {
            let st = res.status();
            let text = res.text().await.unwrap_or_default();
            return Err(StoreError::Internal(format!(
                "Cosmos POST failed ({st}): {text}"
            )));
        }

        let Some((_, existing, etag)) = self.get_raw_doc(pk, sk).await? else {
            return Ok(false);
        };
        if !is_expired(&existing, now_ms) {
            return Ok(false);
        }
        let link = format!("{coll}/docs/{id}");
        let date2 = format_rfc1123_date(now_epoch_ms() / 1000);
        let auth2 = self.auth_header("PUT", &link, &date2).await?;
        let mut req = self
            .client
            .put(format!("{}/{link}", self.config.endpoint))
            .header("authorization", auth2)
            .header("x-ms-date", date2)
            .header("x-ms-version", COSMOS_API_VERSION)
            .header("x-ms-documentdb-partitionkey", pk_hdr)
            .json(&doc);
        if !etag.is_empty() {
            req = req.header("if-match", etag);
        }
        let put_res = req
            .send()
            .await
            .map_err(|e| StoreError::Internal(format!("Cosmos expired overwrite failed: {e}")))?;
        if put_res.status().is_success() {
            return Ok(true);
        }
        if put_res.status().as_u16() == 412 || put_res.status().as_u16() == 404 {
            return Ok(false);
        }
        let st = put_res.status();
        let text = put_res.text().await.unwrap_or_default();
        Err(StoreError::Internal(format!(
            "Cosmos expired overwrite failed ({st}): {text}"
        )))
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
        if expected_rev == 0 {
            return self
                .put_if_absent(pk, sk, value, now_ms, expires_at_ms)
                .await;
        }
        let Some((id, existing, etag)) = self.get_raw_doc(pk, sk).await? else {
            return Ok(false);
        };
        if is_expired(&existing, now_ms) || existing.rev != expected_rev {
            return Ok(false);
        }
        let link = format!("{}/docs/{id}", self.coll_link());
        let doc = encode_doc(
            &id,
            &KvItem {
                pk: pk.to_owned(),
                sk: sk.to_owned(),
                rev: expected_rev + 1,
                value: value.to_owned(),
                expires_at_ms,
            },
            now_ms,
        );
        let date = format_rfc1123_date(now_epoch_ms() / 1000);
        let auth = self.auth_header("PUT", &link, &date).await?;
        let pk_hdr =
            serde_json::to_string(&[pk]).map_err(|e| StoreError::Internal(e.to_string()))?;
        let mut req = self
            .client
            .put(format!("{}/{link}", self.config.endpoint))
            .header("authorization", auth)
            .header("x-ms-date", date)
            .header("x-ms-version", COSMOS_API_VERSION)
            .header("x-ms-documentdb-partitionkey", pk_hdr)
            .json(&doc);
        if !etag.is_empty() {
            req = req.header("if-match", etag);
        }
        let res = req
            .send()
            .await
            .map_err(|e| StoreError::Internal(format!("Cosmos PUT failed: {e}")))?;
        if res.status().is_success() {
            return Ok(true);
        }
        if res.status().as_u16() == 412 || res.status().as_u16() == 404 {
            return Ok(false);
        }
        let st = res.status();
        let text = res.text().await.unwrap_or_default();
        Err(StoreError::Internal(format!(
            "Cosmos PUT failed ({st}): {text}"
        )))
    }

    async fn get_and_delete(
        &self,
        pk: &str,
        sk: &str,
        now_ms: u64,
    ) -> Result<Option<KvItem>, StoreError> {
        let pk_hdr =
            serde_json::to_string(&[pk]).map_err(|e| StoreError::Internal(e.to_string()))?;
        for _ in 0..CAS_MAX_ATTEMPTS {
            let Some((id, existing, etag)) = self.get_raw_doc(pk, sk).await? else {
                return Ok(None);
            };
            let link = format!("{}/docs/{id}", self.coll_link());
            let date = format_rfc1123_date(now_epoch_ms() / 1000);
            let auth = self.auth_header("DELETE", &link, &date).await?;
            let mut req = self
                .client
                .delete(format!("{}/{link}", self.config.endpoint))
                .header("authorization", auth)
                .header("x-ms-date", date)
                .header("x-ms-version", COSMOS_API_VERSION)
                .header("x-ms-documentdb-partitionkey", &pk_hdr);
            if !etag.is_empty() {
                req = req.header("if-match", etag);
            }
            let res = req
                .send()
                .await
                .map_err(|e| StoreError::Internal(format!("Cosmos DELETE failed: {e}")))?;
            if res.status().is_success() {
                return Ok((!is_expired(&existing, now_ms)).then_some(existing));
            }
            if res.status().as_u16() == 404 || res.status().as_u16() == 412 {
                continue;
            }
            let st = res.status();
            let text = res.text().await.unwrap_or_default();
            return Err(StoreError::Internal(format!(
                "Cosmos DELETE failed ({st}): {text}"
            )));
        }
        Ok(None)
    }

    async fn delete(&self, pk: &str, sk: &str) -> Result<bool, StoreError> {
        let id = encode_cosmos_doc_id(sk);
        let link = format!("{}/docs/{id}", self.coll_link());
        let date = format_rfc1123_date(now_epoch_ms() / 1000);
        let auth = self.auth_header("DELETE", &link, &date).await?;
        let pk_hdr =
            serde_json::to_string(&[pk]).map_err(|e| StoreError::Internal(e.to_string()))?;
        let res = self
            .client
            .delete(format!("{}/{link}", self.config.endpoint))
            .header("authorization", auth)
            .header("x-ms-date", date)
            .header("x-ms-version", COSMOS_API_VERSION)
            .header("x-ms-documentdb-partitionkey", pk_hdr)
            .send()
            .await
            .map_err(|e| StoreError::Internal(format!("Cosmos DELETE failed: {e}")))?;
        if res.status().is_success() {
            return Ok(true);
        }
        if res.status().as_u16() == 404 {
            return Ok(false);
        }
        let st = res.status();
        let text = res.text().await.unwrap_or_default();
        Err(StoreError::Internal(format!(
            "Cosmos DELETE failed ({st}): {text}"
        )))
    }

    async fn delete_if_rev(
        &self,
        pk: &str,
        sk: &str,
        expected_rev: u64,
    ) -> Result<bool, StoreError> {
        let Some((id, existing, etag)) = self.get_raw_doc(pk, sk).await? else {
            return Ok(false);
        };
        if existing.rev != expected_rev {
            return Ok(false);
        }
        let link = format!("{}/docs/{id}", self.coll_link());
        let date = format_rfc1123_date(now_epoch_ms() / 1000);
        let auth = self.auth_header("DELETE", &link, &date).await?;
        let pk_hdr =
            serde_json::to_string(&[pk]).map_err(|e| StoreError::Internal(e.to_string()))?;
        let mut req = self
            .client
            .delete(format!("{}/{link}", self.config.endpoint))
            .header("authorization", auth)
            .header("x-ms-date", date)
            .header("x-ms-version", COSMOS_API_VERSION)
            .header("x-ms-documentdb-partitionkey", pk_hdr);
        if !etag.is_empty() {
            req = req.header("if-match", etag);
        }
        let res = req
            .send()
            .await
            .map_err(|e| StoreError::Internal(format!("Cosmos DELETE IF_MATCH failed: {e}")))?;
        if res.status().is_success() {
            return Ok(true);
        }
        if res.status().as_u16() == 404 || res.status().as_u16() == 412 {
            return Ok(false);
        }
        let st = res.status();
        let text = res.text().await.unwrap_or_default();
        Err(StoreError::Internal(format!(
            "Cosmos DELETE IF_MATCH failed ({st}): {text}"
        )))
    }

    async fn query_range(
        &self,
        pk: &str,
        opts: &KvRangeOptions,
        now_ms: u64,
    ) -> Result<Vec<KvItem>, StoreError> {
        let mut clauses = vec!["c.pk = @pk"];
        let mut params = vec![json!({ "name": "@pk", "value": pk })];
        if let Some(ref gte) = opts.gte_sk {
            clauses.push("c.sk >= @gte");
            params.push(json!({ "name": "@gte", "value": gte }));
        }
        if let Some(ref gt) = opts.gt_sk {
            clauses.push("c.sk > @gt");
            params.push(json!({ "name": "@gt", "value": gt }));
        }
        if let Some(ref lte) = opts.lte_sk {
            clauses.push("c.sk <= @lte");
            params.push(json!({ "name": "@lte", "value": lte }));
        }
        let dir = if opts.ascending { "ASC" } else { "DESC" };
        let query = format!(
            "SELECT * FROM c WHERE {} ORDER BY c.sk {dir}",
            clauses.join(" AND ")
        );

        let coll = self.coll_link();
        let pk_hdr =
            serde_json::to_string(&[pk]).map_err(|e| StoreError::Internal(e.to_string()))?;
        let page_limit = opts.limit.saturating_mul(2).clamp(opts.limit, 512);
        let mut out = Vec::new();
        let mut continuation: Option<String> = None;

        while out.len() < opts.limit {
            let date = format_rfc1123_date(now_epoch_ms() / 1000);
            let auth = self.auth_header("POST", &coll, &date).await?;
            let body_bytes = serde_json::to_vec(&json!({ "query": query, "parameters": params }))
                .map_err(|e| StoreError::Internal(e.to_string()))?;
            let mut req = self
                .client
                .post(format!("{}/{coll}/docs", self.config.endpoint))
                .header("authorization", auth)
                .header("x-ms-date", date)
                .header("x-ms-version", COSMOS_API_VERSION)
                .header("x-ms-documentdb-partitionkey", &pk_hdr)
                .header("x-ms-documentdb-isquery", "True")
                .header("x-ms-max-item-count", page_limit.to_string())
                .header("content-type", "application/query+json")
                .body(body_bytes);
            if let Some(ref c) = continuation {
                req = req.header("x-ms-continuation", c);
            }
            let res = req
                .send()
                .await
                .map_err(|e| StoreError::Internal(format!("Cosmos Query failed: {e}")))?;
            if !res.status().is_success() {
                let st = res.status();
                let text = res.text().await.unwrap_or_default();
                return Err(StoreError::Internal(format!(
                    "Cosmos Query failed ({st}): {text}"
                )));
            }
            continuation = res
                .headers()
                .get("x-ms-continuation")
                .and_then(|v| v.to_str().ok())
                .map(str::to_owned);
            let data: Value = res
                .json()
                .await
                .map_err(|e| StoreError::Internal(e.to_string()))?;
            if let Some(docs) = data.get("Documents").and_then(|v| v.as_array()) {
                for raw in docs {
                    if let Some((item, _)) = decode_doc(raw)
                        && !is_expired(&item, now_ms)
                    {
                        out.push(item);
                        if out.len() >= opts.limit {
                            break;
                        }
                    }
                }
            }
            if continuation.is_none() {
                break;
            }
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
        for _ in 0..CAS_MAX_ATTEMPTS {
            let existing = self.get(pk, sk, now_ms).await?;
            let (cur_rev, current) = match existing {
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
                return Ok(None);
            };
            if next_val < min || next_val > max {
                return Ok(None);
            }
            let next_json = json!({ "value": next_val }).to_string();
            if self
                .compare_and_swap(pk, sk, cur_rev, &next_json, now_ms, expires_at_ms)
                .await?
            {
                return Ok(Some(next_val));
            }
        }
        Err(StoreError::Internal(
            "Cosmos atomic_add_bounded exceeded retries".into(),
        ))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use axum::{
        Json, Router,
        extract::{Path, State},
        http::{HeaderMap, StatusCode},
        routing::{get, post},
    };
    use std::collections::HashMap;
    use std::sync::Mutex as StdMutex;
    use tokio::net::TcpListener;

    type MockCosmos = Arc<StdMutex<(u64, HashMap<(String, String), Value>)>>;

    fn parse_pk(headers: &HeaderMap) -> String {
        let raw = headers
            .get("x-ms-documentdb-partitionkey")
            .and_then(|v| v.to_str().ok())
            .unwrap_or("[]");
        let arr: Vec<String> = serde_json::from_str(raw).unwrap_or_default();
        arr.into_iter().next().unwrap_or_default()
    }

    #[tokio::test]
    async fn cosmos_backend_full_kv_operations_against_mock_server() {
        let state: MockCosmos = Arc::new(StdMutex::new((0, HashMap::new())));
        let app =
            Router::new()
                .route(
                    "/dbs/send/colls/sdd_kv/docs",
                    post(
                        |State(st): State<MockCosmos>, headers: HeaderMap, raw: String| async move {
                            let body: Value = serde_json::from_str(&raw).unwrap_or(Value::Null);
                            let pk = parse_pk(&headers);
                            let is_query = headers
                                .get("x-ms-documentdb-isquery")
                                .and_then(|v| v.to_str().ok())
                                .is_some_and(|s| s.eq_ignore_ascii_case("true"));
                            let mut guard = st.lock().unwrap();
                            if is_query {
                                let q = body["query"].as_str().unwrap_or("");
                                let params =
                                    body["parameters"].as_array().cloned().unwrap_or_default();
                                let param = |n: &str| {
                                    params
                                        .iter()
                                        .find(|p| p["name"].as_str() == Some(n))
                                        .and_then(|p| p["value"].as_str())
                                        .map(str::to_owned)
                                };
                                let gte = param("@gte");
                                let gt = param("@gt");
                                let lte = param("@lte");
                                let desc = q.contains("ORDER BY c.sk DESC");
                                let mut docs: Vec<Value> = guard
                                    .1
                                    .iter()
                                    .filter(|((p, _), _)| p == &pk)
                                    .map(|(_, v)| v.clone())
                                    .filter(|v| {
                                        let sk = v["sk"].as_str().unwrap();
                                        gte.as_deref().is_none_or(|g| sk >= g)
                                            && gt.as_deref().is_none_or(|g| sk > g)
                                            && lte.as_deref().is_none_or(|l| sk <= l)
                                    })
                                    .collect();
                                docs.sort_by(|a, b| {
                                    let c = a["sk"].as_str().cmp(&b["sk"].as_str());
                                    if desc { c.reverse() } else { c }
                                });
                                return (StatusCode::OK, Json(json!({ "Documents": docs })));
                            }
                            let id = body["id"].as_str().unwrap().to_owned();
                            if guard.1.contains_key(&(pk.clone(), id.clone())) {
                                return (StatusCode::CONFLICT, Json(json!({ "code": "Conflict" })));
                            }
                            guard.0 += 1;
                            let mut doc = body;
                            doc["_etag"] = json!(format!("\"etag-{}\"", guard.0));
                            guard.1.insert((pk, id), doc.clone());
                            (StatusCode::CREATED, Json(doc))
                        },
                    ),
                )
                .route(
                    "/dbs/send/colls/sdd_kv/docs/{id}",
                    get(
                        |State(st): State<MockCosmos>,
                         Path(id): Path<String>,
                         headers: HeaderMap| async move {
                            let pk = parse_pk(&headers);
                            let guard = st.lock().unwrap();
                            match guard.1.get(&(pk, id)) {
                                Some(doc) => (StatusCode::OK, Json(doc.clone())),
                                None => {
                                    (StatusCode::NOT_FOUND, Json(json!({ "code": "NotFound" })))
                                }
                            }
                        },
                    )
                    .put(
                        |State(st): State<MockCosmos>,
                         Path(id): Path<String>,
                         headers: HeaderMap,
                         Json(mut doc): Json<Value>| async move {
                            let pk = parse_pk(&headers);
                            let if_match = headers.get("if-match").and_then(|v| v.to_str().ok());
                            let mut guard = st.lock().unwrap();
                            let Some(cur) = guard.1.get(&(pk.clone(), id.clone())) else {
                                return (StatusCode::NOT_FOUND, Json(json!({})));
                            };
                            if let Some(m) = if_match
                                && cur["_etag"].as_str() != Some(m)
                            {
                                return (StatusCode::PRECONDITION_FAILED, Json(json!({})));
                            }
                            guard.0 += 1;
                            doc["_etag"] = json!(format!("\"etag-{}\"", guard.0));
                            guard.1.insert((pk, id), doc.clone());
                            (StatusCode::OK, Json(doc))
                        },
                    )
                    .delete(
                        |State(st): State<MockCosmos>,
                         Path(id): Path<String>,
                         headers: HeaderMap| async move {
                            let pk = parse_pk(&headers);
                            let if_match = headers.get("if-match").and_then(|v| v.to_str().ok());
                            let mut guard = st.lock().unwrap();
                            let Some(cur) = guard.1.get(&(pk.clone(), id.clone())) else {
                                return (StatusCode::NOT_FOUND, Json(json!({})));
                            };
                            if let Some(m) = if_match
                                && cur["_etag"].as_str() != Some(m)
                            {
                                return (StatusCode::PRECONDITION_FAILED, Json(json!({})));
                            }
                            guard.1.remove(&(pk, id));
                            (StatusCode::NO_CONTENT, Json(json!({})))
                        },
                    ),
                )
                .with_state(state);

        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        tokio::spawn(async move {
            let _ = axum::serve(listener, app).await;
        });

        let master_key = Base64::encode_string(b"0123456789abcdef0123456789abcdef");
        let kv = CosmosKvBackend::new(CosmosKvConfig {
            endpoint: format!("http://{addr}"),
            database_id: "send".into(),
            container_id: "sdd_kv".into(),
            master_key: Some(master_key),
            aad_token: None,
        })
        .unwrap();

        assert!(
            kv.put_if_absent("k1", "_", "v1", 1000, Some(2000))
                .await
                .unwrap()
        );
        assert!(
            !kv.put_if_absent("k1", "_", "v2", 1500, Some(3000))
                .await
                .unwrap()
        );
        assert_eq!(kv.get("k1", "_", 1500).await.unwrap().unwrap().value, "v1");
        assert!(kv.get("k1", "_", 2000).await.unwrap().is_none());
        assert!(
            kv.put_if_absent("k1", "_", "v2", 2000, Some(5000))
                .await
                .unwrap()
        );
        assert!(
            !kv.compare_and_swap("k1", "_", 99, "bad", 2500, None)
                .await
                .unwrap()
        );
        assert!(
            kv.compare_and_swap("k1", "_", 1, "v3", 2500, None)
                .await
                .unwrap()
        );
        assert_eq!(kv.get("k1", "_", 999_999).await.unwrap().unwrap().rev, 2);

        let popped = kv.get_and_delete("k1", "_", 3000).await.unwrap();
        assert_eq!(popped.unwrap().value, "v3");
        assert!(kv.get_and_delete("k1", "_", 3000).await.unwrap().is_none());

        assert!(
            kv.put_if_absent("p#1", "01#a", "a", 1000, None)
                .await
                .unwrap()
        );
        assert!(
            kv.put_if_absent("p#1", "02#b", "b", 1000, Some(1500))
                .await
                .unwrap()
        );
        assert!(
            kv.put_if_absent("p#1", "03#c", "c", 1000, None)
                .await
                .unwrap()
        );
        let rows = kv
            .query_range(
                "p#1",
                &KvRangeOptions {
                    gte_sk: Some("01#a".into()),
                    gt_sk: None,
                    lte_sk: Some("03#c".into()),
                    ascending: true,
                    limit: 10,
                },
                2000,
            )
            .await
            .unwrap();
        assert_eq!(rows.len(), 2);
        assert_eq!(rows[0].value, "a");
        assert_eq!(rows[1].value, "c");

        assert_eq!(
            kv.atomic_add_bounded("cnt", "_", 1, 0, 2, 1000, Some(5000))
                .await
                .unwrap(),
            Some(1)
        );
        assert_eq!(
            kv.atomic_add_bounded("cnt", "_", 1, 0, 2, 1000, Some(5000))
                .await
                .unwrap(),
            Some(2)
        );
        assert_eq!(
            kv.atomic_add_bounded("cnt", "_", 1, 0, 2, 1000, Some(5000))
                .await
                .unwrap(),
            None
        );

        assert!(!kv.delete_if_rev("p#1", "01#a", 99).await.unwrap());
        assert!(kv.delete_if_rev("p#1", "01#a", 1).await.unwrap());
        assert!(kv.delete("p#1", "03#c").await.unwrap());
        assert!(!kv.delete("p#1", "03#c").await.unwrap());
    }
}
