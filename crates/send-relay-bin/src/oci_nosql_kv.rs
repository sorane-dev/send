// SPDX-License-Identifier: MIT OR Apache-2.0
//! Zero-extra-dependency Oracle Cloud Infrastructure (OCI) NoSQL Database REST API v20190828
//! driver implementing `KvBackend`. Byte-compatible with `worker/oci-nosql-kv.ts`.

use async_trait::async_trait;
use reqwest::Client;
use send_relay_core::kvs::{KvBackend, KvItem, KvRangeOptions};
use send_relay_core::store::StoreError;
use serde_json::{Map, Value, json};
use std::time::Duration;

const CAS_MAX_ATTEMPTS: usize = 8;

#[derive(Clone, Debug)]
pub struct OciNoSqlKvConfig {
    pub endpoint: String,
    pub compartment_id: String,
    pub table_name: String,
    pub auth_token: Option<String>,
}

impl OciNoSqlKvConfig {
    pub fn from_env() -> Option<Self> {
        let compartment_id = std::env::var("OCI_COMPARTMENT_ID")
            .ok()
            .filter(|s| !s.trim().is_empty())?;
        let endpoint = std::env::var("OCI_NOSQL_ENDPOINT")
            .ok()
            .filter(|s| !s.trim().is_empty())
            .or_else(|| {
                std::env::var("OCI_REGION")
                    .ok()
                    .filter(|s| !s.trim().is_empty())
                    .map(|r| format!("https://nosql.{}.oci.oraclecloud.com", r.trim()))
            })?;
        let table_name = std::env::var("OCI_NOSQL_TABLE")
            .ok()
            .filter(|s| !s.trim().is_empty())
            .unwrap_or_else(|| "sdd_kv".into());
        let auth_token = std::env::var("OCI_NOSQL_AUTH_TOKEN")
            .ok()
            .filter(|s| !s.trim().is_empty());
        Some(Self {
            endpoint: endpoint.trim_end_matches('/').to_owned(),
            compartment_id: compartment_id.trim().to_owned(),
            table_name: table_name.trim().to_owned(),
            auth_token,
        })
    }
}

pub struct OciNoSqlKvBackend {
    client: Client,
    config: OciNoSqlKvConfig,
}

fn is_expired(item: &KvItem, now_ms: u64) -> bool {
    item.expires_at_ms.is_some_and(|exp| exp <= now_ms)
}

fn encode_row(item: &KvItem) -> Value {
    let mut map = Map::new();
    map.insert("pk".into(), json!(item.pk));
    map.insert("sk".into(), json!(item.sk));
    map.insert("rev".into(), json!(item.rev));
    map.insert("val".into(), json!(item.value));
    if let Some(exp) = item.expires_at_ms {
        map.insert("expires_at_ms".into(), json!(exp));
    }
    Value::Object(map)
}

fn decode_row(raw: &Value) -> Option<KvItem> {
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
    Some(KvItem {
        pk,
        sk,
        rev,
        value,
        expires_at_ms,
    })
}

fn ttl_days(now_ms: u64, expires_at_ms: Option<u64>) -> u64 {
    match expires_at_ms {
        None => 0,
        Some(exp) => {
            let rem = exp.saturating_sub(now_ms).max(1);
            rem.div_ceil(86_400_000).max(1)
        }
    }
}

fn encode_query_param(s: &str) -> String {
    url::form_urlencoded::byte_serialize(s.as_bytes()).collect()
}

impl OciNoSqlKvBackend {
    pub fn new(config: OciNoSqlKvConfig) -> Result<Self, StoreError> {
        let client = Client::builder()
            .timeout(Duration::from_secs(15))
            .build()
            .map_err(|e| StoreError::Internal(e.to_string()))?;
        Ok(Self { client, config })
    }

    fn rows_url(&self) -> String {
        format!(
            "{}/20190828/tables/{}/rows",
            self.config.endpoint,
            encode_query_param(&self.config.table_name)
        )
    }

    fn key_qs(&self, pk: &str, sk: &str) -> String {
        format!(
            "compartmentId={}&key={}&key={}",
            encode_query_param(&self.config.compartment_id),
            encode_query_param(&format!("pk:{pk}")),
            encode_query_param(&format!("sk:{sk}")),
        )
    }

    fn apply_auth(&self, req: reqwest::RequestBuilder) -> reqwest::RequestBuilder {
        if let Some(ref tok) = self.config.auth_token {
            req.bearer_auth(tok)
        } else {
            req
        }
    }

    async fn get_raw_row(
        &self,
        pk: &str,
        sk: &str,
    ) -> Result<Option<(KvItem, String)>, StoreError> {
        let url = format!(
            "{}?{}&consistency=ABSOLUTE",
            self.rows_url(),
            self.key_qs(pk, sk)
        );
        let res = self
            .apply_auth(self.client.get(&url))
            .send()
            .await
            .map_err(|e| StoreError::Internal(format!("OCI GetRow failed: {e}")))?;
        if res.status().as_u16() == 404 {
            return Ok(None);
        }
        if !res.status().is_success() {
            let st = res.status();
            let text = res.text().await.unwrap_or_default();
            return Err(StoreError::Internal(format!(
                "OCI GetRow failed ({st}): {text}"
            )));
        }
        let etag = res
            .headers()
            .get("etag")
            .and_then(|v| v.to_str().ok())
            .unwrap_or("")
            .to_owned();
        let data: Value = res
            .json()
            .await
            .map_err(|e| StoreError::Internal(e.to_string()))?;
        let Some(item) = data.get("value").and_then(decode_row) else {
            return Ok(None);
        };
        let version = data
            .get("version")
            .and_then(|v| v.as_str())
            .map(str::to_owned)
            .unwrap_or(etag);
        Ok(Some((item, version)))
    }
}

#[async_trait]
impl KvBackend for OciNoSqlKvBackend {
    async fn get(&self, pk: &str, sk: &str, now_ms: u64) -> Result<Option<KvItem>, StoreError> {
        Ok(self
            .get_raw_row(pk, sk)
            .await?
            .map(|(item, _)| item)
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
        let row = encode_row(&KvItem {
            pk: pk.to_owned(),
            sk: sk.to_owned(),
            rev: 1,
            value: value.to_owned(),
            expires_at_ms,
        });
        let ttl = ttl_days(now_ms, expires_at_ms);
        let res = self
            .apply_auth(self.client.put(self.rows_url()).json(&json!({
                "compartmentId": self.config.compartment_id,
                "option": "IF_ABSENT",
                "value": row,
                "ttl": ttl,
                "isTtlUseTableDefault": false
            })))
            .send()
            .await
            .map_err(|e| StoreError::Internal(format!("OCI PutRow IF_ABSENT failed: {e}")))?;
        let status = res.status();
        if status.is_success() {
            let data: Value = res
                .json()
                .await
                .map_err(|e| StoreError::Internal(e.to_string()))?;
            if data
                .get("version")
                .and_then(|v| v.as_str())
                .is_some_and(|s| !s.is_empty())
            {
                return Ok(true);
            }
        } else if status.as_u16() != 412 && status.as_u16() != 409 {
            let text = res.text().await.unwrap_or_default();
            return Err(StoreError::Internal(format!(
                "OCI PutRow IF_ABSENT failed ({status}): {text}"
            )));
        }

        let Some((existing, version)) = self.get_raw_row(pk, sk).await? else {
            return Ok(false);
        };
        if !is_expired(&existing, now_ms) {
            return Ok(false);
        }
        let ov = self
            .apply_auth(self.client.put(self.rows_url()).json(&json!({
                "compartmentId": self.config.compartment_id,
                "option": "IF_VERSION",
                "matchVersion": version,
                "value": encode_row(&KvItem {
                    pk: pk.to_owned(),
                    sk: sk.to_owned(),
                    rev: 1,
                    value: value.to_owned(),
                    expires_at_ms,
                }),
                "ttl": ttl,
                "isTtlUseTableDefault": false
            })))
            .send()
            .await
            .map_err(|e| {
                StoreError::Internal(format!("OCI PutRow expired overwrite failed: {e}"))
            })?;
        let ov_st = ov.status();
        if ov_st.as_u16() == 412 || ov_st.as_u16() == 409 {
            return Ok(false);
        }
        if !ov_st.is_success() {
            let text = ov.text().await.unwrap_or_default();
            return Err(StoreError::Internal(format!(
                "OCI PutRow expired overwrite failed ({ov_st}): {text}"
            )));
        }
        let data: Value = ov
            .json()
            .await
            .map_err(|e| StoreError::Internal(e.to_string()))?;
        Ok(data
            .get("version")
            .and_then(|v| v.as_str())
            .is_some_and(|s| !s.is_empty()))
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
        let Some((existing, version)) = self.get_raw_row(pk, sk).await? else {
            return Ok(false);
        };
        if is_expired(&existing, now_ms) || existing.rev != expected_rev {
            return Ok(false);
        }
        let ttl = ttl_days(now_ms, expires_at_ms);
        let res = self
            .apply_auth(self.client.put(self.rows_url()).json(&json!({
                "compartmentId": self.config.compartment_id,
                "option": "IF_VERSION",
                "matchVersion": version,
                "value": encode_row(&KvItem {
                    pk: pk.to_owned(),
                    sk: sk.to_owned(),
                    rev: expected_rev + 1,
                    value: value.to_owned(),
                    expires_at_ms,
                }),
                "ttl": ttl,
                "isTtlUseTableDefault": false
            })))
            .send()
            .await
            .map_err(|e| StoreError::Internal(format!("OCI PutRow IF_VERSION failed: {e}")))?;
        let status = res.status();
        if status.as_u16() == 412 || status.as_u16() == 409 {
            return Ok(false);
        }
        if !status.is_success() {
            let text = res.text().await.unwrap_or_default();
            return Err(StoreError::Internal(format!(
                "OCI PutRow IF_VERSION failed ({status}): {text}"
            )));
        }
        let data: Value = res
            .json()
            .await
            .map_err(|e| StoreError::Internal(e.to_string()))?;
        Ok(data
            .get("version")
            .and_then(|v| v.as_str())
            .is_some_and(|s| !s.is_empty()))
    }

    async fn get_and_delete(
        &self,
        pk: &str,
        sk: &str,
        now_ms: u64,
    ) -> Result<Option<KvItem>, StoreError> {
        for _ in 0..CAS_MAX_ATTEMPTS {
            let Some((existing, version)) = self.get_raw_row(pk, sk).await? else {
                return Ok(None);
            };
            let url = format!("{}?{}", self.rows_url(), self.key_qs(pk, sk));
            let mut req = self.apply_auth(self.client.delete(&url));
            if !version.is_empty() {
                req = req.header("if-match", &version);
            }
            let res = req
                .send()
                .await
                .map_err(|e| StoreError::Internal(format!("OCI DeleteRow failed: {e}")))?;
            if res.status().as_u16() == 404 || res.status().as_u16() == 412 {
                continue;
            }
            if !res.status().is_success() {
                let st = res.status();
                let text = res.text().await.unwrap_or_default();
                return Err(StoreError::Internal(format!(
                    "OCI DeleteRow failed ({st}): {text}"
                )));
            }
            let data: Value = res
                .json()
                .await
                .map_err(|e| StoreError::Internal(e.to_string()))?;
            if data
                .get("isSuccess")
                .and_then(|v| v.as_bool())
                .unwrap_or(false)
            {
                return Ok((!is_expired(&existing, now_ms)).then_some(existing));
            }
        }
        Ok(None)
    }

    async fn delete(&self, pk: &str, sk: &str) -> Result<bool, StoreError> {
        let url = format!("{}?{}", self.rows_url(), self.key_qs(pk, sk));
        let res = self
            .apply_auth(self.client.delete(&url))
            .send()
            .await
            .map_err(|e| StoreError::Internal(format!("OCI DeleteRow failed: {e}")))?;
        if res.status().as_u16() == 404 {
            return Ok(false);
        }
        if !res.status().is_success() {
            let st = res.status();
            let text = res.text().await.unwrap_or_default();
            return Err(StoreError::Internal(format!(
                "OCI DeleteRow failed ({st}): {text}"
            )));
        }
        let data: Value = res
            .json()
            .await
            .map_err(|e| StoreError::Internal(e.to_string()))?;
        Ok(data
            .get("isSuccess")
            .and_then(|v| v.as_bool())
            .unwrap_or(false))
    }

    async fn delete_if_rev(
        &self,
        pk: &str,
        sk: &str,
        expected_rev: u64,
    ) -> Result<bool, StoreError> {
        let Some((existing, version)) = self.get_raw_row(pk, sk).await? else {
            return Ok(false);
        };
        if existing.rev != expected_rev {
            return Ok(false);
        }
        let url = format!("{}?{}", self.rows_url(), self.key_qs(pk, sk));
        let mut req = self.apply_auth(self.client.delete(&url));
        if !version.is_empty() {
            req = req.header("if-match", &version);
        }
        let res = req
            .send()
            .await
            .map_err(|e| StoreError::Internal(format!("OCI DeleteRow IF_VERSION failed: {e}")))?;
        if res.status().as_u16() == 404 || res.status().as_u16() == 412 {
            return Ok(false);
        }
        if !res.status().is_success() {
            let st = res.status();
            let text = res.text().await.unwrap_or_default();
            return Err(StoreError::Internal(format!(
                "OCI DeleteRow IF_VERSION failed ({st}): {text}"
            )));
        }
        let data: Value = res
            .json()
            .await
            .map_err(|e| StoreError::Internal(e.to_string()))?;
        Ok(data
            .get("isSuccess")
            .and_then(|v| v.as_bool())
            .unwrap_or(false))
    }

    async fn query_range(
        &self,
        pk: &str,
        opts: &KvRangeOptions,
        now_ms: u64,
    ) -> Result<Vec<KvItem>, StoreError> {
        let mut decls = vec!["$pk STRING"];
        let mut clauses = vec!["pk = $pk"];
        let mut vars = Map::new();
        vars.insert("$pk".into(), json!(pk));
        if let Some(ref gte) = opts.gte_sk {
            decls.push("$gte STRING");
            clauses.push("sk >= $gte");
            vars.insert("$gte".into(), json!(gte));
        }
        if let Some(ref gt) = opts.gt_sk {
            decls.push("$gt STRING");
            clauses.push("sk > $gt");
            vars.insert("$gt".into(), json!(gt));
        }
        if let Some(ref lte) = opts.lte_sk {
            decls.push("$lte STRING");
            clauses.push("sk <= $lte");
            vars.insert("$lte".into(), json!(lte));
        }
        let dir = if opts.ascending { "ASC" } else { "DESC" };
        let statement = format!(
            "DECLARE {}; SELECT pk, sk, rev, val, expires_at_ms FROM {} WHERE {} ORDER BY sk {dir}",
            decls.join("; "),
            self.config.table_name,
            clauses.join(" AND ")
        );

        let mut out = Vec::new();
        let mut next_page: Option<String> = None;
        while out.len() < opts.limit {
            let url = match next_page {
                Some(ref p) => format!(
                    "{}/20190828/query?page={}",
                    self.config.endpoint,
                    encode_query_param(p)
                ),
                None => format!("{}/20190828/query", self.config.endpoint),
            };
            let res = self
                .apply_auth(self.client.post(&url).json(&json!({
                    "compartmentId": self.config.compartment_id,
                    "statement": statement,
                    "consistency": "ABSOLUTE",
                    "variables": Value::Object(vars.clone())
                })))
                .send()
                .await
                .map_err(|e| StoreError::Internal(format!("OCI Query failed: {e}")))?;
            if !res.status().is_success() {
                let st = res.status();
                let text = res.text().await.unwrap_or_default();
                return Err(StoreError::Internal(format!(
                    "OCI Query failed ({st}): {text}"
                )));
            }
            next_page = res
                .headers()
                .get("opc-next-page")
                .and_then(|v| v.to_str().ok())
                .map(str::to_owned);
            let data: Value = res
                .json()
                .await
                .map_err(|e| StoreError::Internal(e.to_string()))?;
            if let Some(items) = data.get("items").and_then(|v| v.as_array()) {
                for raw in items {
                    if let Some(item) = decode_row(raw)
                        && !is_expired(&item, now_ms)
                    {
                        out.push(item);
                        if out.len() >= opts.limit {
                            break;
                        }
                    }
                }
            }
            if next_page.is_none() {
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
            "OCI NoSQL atomic_add_bounded exceeded retries".into(),
        ))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use axum::{
        Json, Router,
        extract::{Query, State},
        http::{HeaderMap, StatusCode},
        routing::{get, post},
    };
    use std::collections::HashMap;
    use std::sync::{Arc, Mutex};
    use tokio::net::TcpListener;

    type MockOci = Arc<Mutex<(u64, HashMap<(String, String), (Value, String)>)>>;

    fn parse_oci_keys(raw_query: &str) -> (String, String) {
        let mut pk = String::new();
        let mut sk = String::new();
        for (k, v) in url::form_urlencoded::parse(raw_query.as_bytes()) {
            if k == "key" {
                if let Some(p) = v.strip_prefix("pk:") {
                    pk = p.to_owned();
                } else if let Some(s) = v.strip_prefix("sk:") {
                    sk = s.to_owned();
                }
            }
        }
        (pk, sk)
    }

    #[tokio::test]
    async fn oci_nosql_backend_full_kv_operations_against_mock_server() {
        let state: MockOci = Arc::new(Mutex::new((0, HashMap::new())));
        let app = Router::new()
            .route(
                "/20190828/tables/sdd_kv/rows",
                get(|State(st): State<MockOci>, uri: axum::http::Uri| async move {
                    let (pk, sk) = parse_oci_keys(uri.query().unwrap_or(""));
                    let guard = st.lock().unwrap();
                    match guard.1.get(&(pk, sk)) {
                        Some((val, ver)) => (
                            StatusCode::OK,
                            Json(json!({ "value": val, "version": ver })),
                        ),
                        None => (StatusCode::NOT_FOUND, Json(json!({ "code": "NotFound" }))),
                    }
                })
                .put(|State(st): State<MockOci>, Json(body): Json<Value>| async move {
                    let val = body["value"].clone();
                    let pk = val["pk"].as_str().unwrap().to_owned();
                    let sk = val["sk"].as_str().unwrap().to_owned();
                    let opt = body["option"].as_str().unwrap_or("");
                    let mut guard = st.lock().unwrap();
                    match opt {
                        "IF_ABSENT" => {
                            if guard.1.contains_key(&(pk.clone(), sk.clone())) {
                                return (StatusCode::OK, Json(json!({})));
                            }
                        }
                        "IF_VERSION" => {
                            let mv = body["matchVersion"].as_str().unwrap_or("");
                            if guard
                                .1
                                .get(&(pk.clone(), sk.clone()))
                                .is_none_or(|(_, v)| v != mv)
                            {
                                return (StatusCode::OK, Json(json!({})));
                            }
                        }
                        _ => {}
                    }
                    guard.0 += 1;
                    let ver = format!("v{}", guard.0);
                    guard.1.insert((pk, sk), (val, ver.clone()));
                    (StatusCode::OK, Json(json!({ "version": ver })))
                })
                .delete(
                    |State(st): State<MockOci>, uri: axum::http::Uri, headers: HeaderMap| async move {
                        let (pk, sk) = parse_oci_keys(uri.query().unwrap_or(""));
                        let if_match = headers.get("if-match").and_then(|v| v.to_str().ok());
                        let mut guard = st.lock().unwrap();
                        let Some((_, cur_ver)) = guard.1.get(&(pk.clone(), sk.clone())) else {
                            return (StatusCode::OK, Json(json!({ "isSuccess": false })));
                        };
                        if let Some(m) = if_match
                            && cur_ver != m
                        {
                            return (StatusCode::OK, Json(json!({ "isSuccess": false })));
                        }
                        guard.1.remove(&(pk, sk));
                        (StatusCode::OK, Json(json!({ "isSuccess": true })))
                    },
                ),
            )
            .route(
                "/20190828/query",
                post(
                    |State(st): State<MockOci>,
                     Query(_q): Query<HashMap<String, String>>,
                     Json(body): Json<Value>| async move {
                        let vars = &body["variables"];
                        let pk = vars["$pk"].as_str().unwrap();
                        let stmt = body["statement"].as_str().unwrap_or("");
                        let gte = vars.get("$gte").and_then(|v| v.as_str());
                        let gt = vars.get("$gt").and_then(|v| v.as_str());
                        let lte = vars.get("$lte").and_then(|v| v.as_str());
                        let desc = stmt.contains("ORDER BY sk DESC");
                        let guard = st.lock().unwrap();
                        let mut items: Vec<Value> = guard
                            .1
                            .iter()
                            .filter(|((p, _), _)| p == pk)
                            .map(|(_, (v, _))| v.clone())
                            .filter(|v| {
                                let sk = v["sk"].as_str().unwrap();
                                gte.is_none_or(|g| sk >= g)
                                    && gt.is_none_or(|g| sk > g)
                                    && lte.is_none_or(|l| sk <= l)
                            })
                            .collect();
                        items.sort_by(|a, b| {
                            let c = a["sk"].as_str().cmp(&b["sk"].as_str());
                            if desc { c.reverse() } else { c }
                        });
                        (StatusCode::OK, Json(json!({ "items": items })))
                    },
                ),
            )
            .with_state(state);

        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        tokio::spawn(async move {
            let _ = axum::serve(listener, app).await;
        });

        let kv = OciNoSqlKvBackend::new(OciNoSqlKvConfig {
            endpoint: format!("http://{addr}"),
            compartment_id: "ocid1.compartment.oc1..test".into(),
            table_name: "sdd_kv".into(),
            auth_token: Some("oci-sidecar-tok".into()),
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
            kv.put_if_absent("p#1", "01", "a", 1000, None)
                .await
                .unwrap()
        );
        assert!(
            kv.put_if_absent("p#1", "02", "b", 1000, Some(1500))
                .await
                .unwrap()
        );
        assert!(
            kv.put_if_absent("p#1", "03", "c", 1000, None)
                .await
                .unwrap()
        );
        let rows = kv
            .query_range(
                "p#1",
                &KvRangeOptions {
                    gte_sk: Some("01".into()),
                    gt_sk: None,
                    lte_sk: Some("03".into()),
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

        assert!(!kv.delete_if_rev("p#1", "01", 99).await.unwrap());
        assert!(kv.delete_if_rev("p#1", "01", 1).await.unwrap());
        assert!(kv.delete("p#1", "03").await.unwrap());
        assert!(!kv.delete("p#1", "03").await.unwrap());
    }
}
