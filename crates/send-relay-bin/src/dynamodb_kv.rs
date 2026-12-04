// SPDX-License-Identifier: MIT OR Apache-2.0
//! Zero-extra-dependency Amazon DynamoDB JSON 1.0 driver implementing `KvBackend`.
//! Byte-compatible with `worker/dynamodb-kv.ts` (single table `sdd_kv`, PK=`pk`, SK=`sk`,
//! `rev`, `val`, `expires_at_ms`, and DynamoDB native `ttl` epoch seconds).

use async_trait::async_trait;
use reqwest::Client;
use send_crypto::sigv4::{AwsSigV4Credentials, sign_aws_sigv4_request};
use send_relay_core::kvs::{KvBackend, KvItem, KvRangeOptions};
use send_relay_core::store::StoreError;
use serde_json::{Map, Value, json};
use std::collections::BTreeMap;
use std::sync::Arc;
use std::time::{Duration, SystemTime, UNIX_EPOCH};
use tokio::sync::Mutex;

const DYNAMO_TARGET_PREFIX: &str = "DynamoDB_20120810.";
const CAS_MAX_ATTEMPTS: usize = 8;

#[derive(Clone)]
pub struct DynamoDbKvConfig {
    pub table_name: String,
    pub region: String,
    pub endpoint: String,
    pub static_credentials: Option<AwsSigV4Credentials>,
    pub container_credentials_uri: Option<String>,
    pub container_auth_token: Option<String>,
}

impl DynamoDbKvConfig {
    pub fn from_env() -> Option<Self> {
        Self::from_lookup(|k| std::env::var(k).ok())
    }

    fn from_lookup(get: impl Fn(&str) -> Option<String>) -> Option<Self> {
        let non_empty = |k: &str| get(k).filter(|s| !s.trim().is_empty());
        let table_env = non_empty("DYNAMODB_TABLE");
        let endpoint_env = non_empty("DYNAMODB_ENDPOINT");
        if table_env.is_none() && endpoint_env.is_none() {
            return None;
        }
        let table_name = table_env.unwrap_or_else(|| "sdd_kv".into());
        let region = non_empty("DYNAMODB_REGION")
            .or_else(|| non_empty("AWS_REGION"))
            .or_else(|| non_empty("AWS_DEFAULT_REGION"))
            .unwrap_or_else(|| "us-east-1".into());
        let endpoint = endpoint_env
            .unwrap_or_else(|| format!("https://dynamodb.{region}.amazonaws.com"))
            .trim_end_matches('/')
            .to_owned();

        let ak = non_empty("DYNAMODB_ACCESS_KEY_ID").or_else(|| non_empty("AWS_ACCESS_KEY_ID"));
        let sk =
            non_empty("DYNAMODB_SECRET_ACCESS_KEY").or_else(|| non_empty("AWS_SECRET_ACCESS_KEY"));
        let session_token =
            non_empty("DYNAMODB_SESSION_TOKEN").or_else(|| non_empty("AWS_SESSION_TOKEN"));

        let static_credentials = match (ak, sk) {
            (Some(access_key_id), Some(secret_access_key)) => Some(AwsSigV4Credentials {
                access_key_id: access_key_id.trim().to_owned(),
                secret_access_key: secret_access_key.trim().to_owned(),
                session_token: session_token.map(|s| s.trim().to_owned()),
            }),
            _ => None,
        };

        let container_credentials_uri =
            non_empty("AWS_CONTAINER_CREDENTIALS_FULL_URI").or_else(|| {
                non_empty("AWS_CONTAINER_CREDENTIALS_RELATIVE_URI").map(|rel| {
                    if rel.starts_with('/') {
                        format!("http://169.254.170.2{rel}")
                    } else {
                        format!("http://169.254.170.2/{rel}")
                    }
                })
            });
        let container_auth_token = non_empty("AWS_CONTAINER_AUTHORIZATION_TOKEN");

        Some(Self {
            table_name: table_name.trim().to_owned(),
            region: region.trim().to_owned(),
            endpoint,
            static_credentials,
            container_credentials_uri,
            container_auth_token,
        })
    }
}

struct CachedAwsCreds {
    creds: AwsSigV4Credentials,
    expires_at_ms: u64,
}

pub struct DynamoDbKvBackend {
    client: Client,
    config: DynamoDbKvConfig,
    cached_creds: Arc<Mutex<Option<CachedAwsCreds>>>,
}

fn now_epoch_ms() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_millis() as u64
}

fn is_expired(item: &KvItem, now_ms: u64) -> bool {
    item.expires_at_ms.is_some_and(|exp| exp <= now_ms)
}

fn encode_item(item: &KvItem) -> Value {
    let mut map = Map::new();
    map.insert("pk".into(), json!({ "S": item.pk }));
    map.insert("sk".into(), json!({ "S": item.sk }));
    map.insert("rev".into(), json!({ "N": item.rev.to_string() }));
    map.insert("val".into(), json!({ "S": item.value }));
    if let Some(exp) = item.expires_at_ms {
        map.insert("expires_at_ms".into(), json!({ "N": exp.to_string() }));
        let ttl_sec = exp.div_ceil(1000);
        map.insert("ttl".into(), json!({ "N": ttl_sec.to_string() }));
    }
    Value::Object(map)
}

fn decode_item(raw: &Value) -> Option<KvItem> {
    let obj = raw.as_object()?;
    let pk = obj.get("pk")?.get("S")?.as_str()?.to_owned();
    let sk = obj.get("sk")?.get("S")?.as_str()?.to_owned();
    let rev: u64 = obj.get("rev")?.get("N")?.as_str()?.parse().ok()?;
    if rev < 1 {
        return None;
    }
    let value = obj.get("val")?.get("S")?.as_str()?.to_owned();
    let expires_at_ms = obj
        .get("expires_at_ms")
        .and_then(|v| v.get("N"))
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

enum DynamoOutcome {
    Ok(Value),
    ConditionalFailed,
}

impl DynamoDbKvBackend {
    pub fn new(config: DynamoDbKvConfig) -> Result<Self, StoreError> {
        let client = Client::builder()
            .timeout(Duration::from_secs(15))
            .redirect(reqwest::redirect::Policy::none())
            .build()
            .map_err(|e| StoreError::Internal(e.to_string()))?;
        Ok(Self {
            client,
            config,
            cached_creds: Arc::new(Mutex::new(None)),
        })
    }

    async fn credentials(&self) -> Result<AwsSigV4Credentials, StoreError> {
        if let Some(ref creds) = self.config.static_credentials {
            return Ok(creds.clone());
        }
        let mut guard = self.cached_creds.lock().await;
        let now = now_epoch_ms();
        if let Some(ref c) = *guard
            && c.expires_at_ms.saturating_sub(60_000) > now
        {
            return Ok(c.creds.clone());
        }

        let body: Value = if let Some(ref uri) = self.config.container_credentials_uri {
            let mut req = self.client.get(uri);
            if let Some(ref tok) = self.config.container_auth_token {
                req = req.header("authorization", tok);
            }
            let res = req
                .send()
                .await
                .map_err(|e| StoreError::Internal(format!("AWS container creds failed: {e}")))?;
            if !res.status().is_success() {
                return Err(StoreError::Internal(format!(
                    "AWS container creds returned {}",
                    res.status()
                )));
            }
            res.json()
                .await
                .map_err(|e| StoreError::Internal(e.to_string()))?
        } else {
            // EC2 IMDSv2 fallback
            let tok_res = self
                .client
                .put("http://169.254.169.254/latest/api/token")
                .header("x-aws-ec2-metadata-token-ttl-seconds", "21600")
                .send()
                .await
                .map_err(|e| StoreError::Internal(format!("AWS IMDSv2 token failed: {e}")))?;
            if !tok_res.status().is_success() {
                return Err(StoreError::Internal(format!(
                    "AWS IMDSv2 token returned {}",
                    tok_res.status()
                )));
            }
            let imds_token = tok_res
                .text()
                .await
                .map_err(|e| StoreError::Internal(e.to_string()))?;
            let role_res = self
                .client
                .get("http://169.254.169.254/latest/meta-data/iam/security-credentials/")
                .header("x-aws-ec2-metadata-token", imds_token.trim())
                .send()
                .await
                .map_err(|e| StoreError::Internal(format!("AWS IMDSv2 role failed: {e}")))?;
            if !role_res.status().is_success() {
                return Err(StoreError::Internal(format!(
                    "AWS IMDSv2 role returned {}",
                    role_res.status()
                )));
            }
            let role_text = role_res
                .text()
                .await
                .map_err(|e| StoreError::Internal(e.to_string()))?;
            let role_name = role_text
                .lines()
                .next()
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .ok_or_else(|| StoreError::Internal("AWS IMDSv2 returned no IAM role".into()))?;
            let cred_res = self
                .client
                .get(format!(
                    "http://169.254.169.254/latest/meta-data/iam/security-credentials/{role_name}"
                ))
                .header("x-aws-ec2-metadata-token", imds_token.trim())
                .send()
                .await
                .map_err(|e| StoreError::Internal(format!("AWS IMDSv2 creds failed: {e}")))?;
            if !cred_res.status().is_success() {
                return Err(StoreError::Internal(format!(
                    "AWS IMDSv2 creds returned {}",
                    cred_res.status()
                )));
            }
            cred_res
                .json()
                .await
                .map_err(|e| StoreError::Internal(e.to_string()))?
        };

        let access_key_id = body
            .get("AccessKeyId")
            .and_then(|v| v.as_str())
            .ok_or_else(|| StoreError::Internal("AWS metadata creds missing AccessKeyId".into()))?
            .to_owned();
        let secret_access_key = body
            .get("SecretAccessKey")
            .and_then(|v| v.as_str())
            .ok_or_else(|| {
                StoreError::Internal("AWS metadata creds missing SecretAccessKey".into())
            })?
            .to_owned();
        let session_token = body
            .get("Token")
            .and_then(|v| v.as_str())
            .map(str::to_owned);
        let creds = AwsSigV4Credentials {
            access_key_id,
            secret_access_key,
            session_token,
        };
        *guard = Some(CachedAwsCreds {
            creds: creds.clone(),
            expires_at_ms: now.saturating_add(300_000),
        });
        Ok(creds)
    }

    async fn call_dynamo(
        &self,
        action: &str,
        payload: &Value,
    ) -> Result<DynamoOutcome, StoreError> {
        let body_bytes =
            serde_json::to_vec(payload).map_err(|e| StoreError::Internal(e.to_string()))?;
        let creds = self.credentials().await?;
        let mut extra = BTreeMap::new();
        extra.insert("content-type".into(), "application/x-amz-json-1.0".into());
        extra.insert(
            "x-amz-target".into(),
            format!("{DYNAMO_TARGET_PREFIX}{action}"),
        );
        let signed = sign_aws_sigv4_request(
            &creds,
            &self.config.region,
            "dynamodb",
            "POST",
            &self.config.endpoint,
            "/",
            &extra,
            &body_bytes,
            false,
            now_epoch_ms(),
        )
        .map_err(|e| StoreError::Internal(format!("DynamoDB SigV4 failed: {e}")))?;

        let mut req = self.client.post(&signed.url).body(body_bytes);
        for (k, v) in signed.headers {
            req = req.header(k, v);
        }
        let res = req
            .send()
            .await
            .map_err(|e| StoreError::Internal(format!("DynamoDB {action} HTTP failed: {e}")))?;
        let status = res.status();
        if status.is_success() {
            let val: Value = res
                .json()
                .await
                .map_err(|e| StoreError::Internal(e.to_string()))?;
            return Ok(DynamoOutcome::Ok(val));
        }
        let text = res.text().await.unwrap_or_default();
        if status.as_u16() == 400 && text.contains("ConditionalCheckFailedException") {
            return Ok(DynamoOutcome::ConditionalFailed);
        }
        Err(StoreError::Internal(format!(
            "DynamoDB {action} failed ({status}): {text}"
        )))
    }
}

#[async_trait]
impl KvBackend for DynamoDbKvBackend {
    async fn get(&self, pk: &str, sk: &str, now_ms: u64) -> Result<Option<KvItem>, StoreError> {
        let payload = json!({
            "TableName": self.config.table_name,
            "Key": { "pk": { "S": pk }, "sk": { "S": sk } },
            "ConsistentRead": true
        });
        let DynamoOutcome::Ok(data) = self.call_dynamo("GetItem", &payload).await? else {
            return Ok(None);
        };
        Ok(data
            .get("Item")
            .and_then(decode_item)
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
        let item = encode_item(&KvItem {
            pk: pk.to_owned(),
            sk: sk.to_owned(),
            rev: 1,
            value: value.to_owned(),
            expires_at_ms,
        });
        let payload = json!({
            "TableName": self.config.table_name,
            "Item": item,
            "ConditionExpression": "attribute_not_exists(pk) OR (attribute_exists(expires_at_ms) AND expires_at_ms <= :now)",
            "ExpressionAttributeValues": {
                ":now": { "N": now_ms.to_string() }
            }
        });
        Ok(matches!(
            self.call_dynamo("PutItem", &payload).await?,
            DynamoOutcome::Ok(_)
        ))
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
        let mut expr_values = Map::new();
        expr_values.insert(":val".into(), json!({ "S": value }));
        expr_values.insert(
            ":next_rev".into(),
            json!({ "N": (expected_rev + 1).to_string() }),
        );
        expr_values.insert(":exp".into(), json!({ "N": expected_rev.to_string() }));
        expr_values.insert(":now".into(), json!({ "N": now_ms.to_string() }));

        let update_expr = if let Some(exp_ms) = expires_at_ms {
            expr_values.insert(":exp_ms".into(), json!({ "N": exp_ms.to_string() }));
            expr_values.insert(
                ":ttl".into(),
                json!({ "N": exp_ms.div_ceil(1000).to_string() }),
            );
            "SET #val = :val, rev = :next_rev, expires_at_ms = :exp_ms, #ttl = :ttl"
        } else {
            "SET #val = :val, rev = :next_rev REMOVE expires_at_ms, #ttl"
        };
        let payload = json!({
            "TableName": self.config.table_name,
            "Key": { "pk": { "S": pk }, "sk": { "S": sk } },
            "UpdateExpression": update_expr,
            "ConditionExpression": "rev = :exp AND (attribute_not_exists(expires_at_ms) OR expires_at_ms > :now)",
            "ExpressionAttributeNames": { "#val": "val", "#ttl": "ttl" },
            "ExpressionAttributeValues": Value::Object(expr_values)
        });
        Ok(matches!(
            self.call_dynamo("UpdateItem", &payload).await?,
            DynamoOutcome::Ok(_)
        ))
    }

    async fn get_and_delete(
        &self,
        pk: &str,
        sk: &str,
        now_ms: u64,
    ) -> Result<Option<KvItem>, StoreError> {
        let payload = json!({
            "TableName": self.config.table_name,
            "Key": { "pk": { "S": pk }, "sk": { "S": sk } },
            "ReturnValues": "ALL_OLD"
        });
        let DynamoOutcome::Ok(data) = self.call_dynamo("DeleteItem", &payload).await? else {
            return Ok(None);
        };
        Ok(data
            .get("Attributes")
            .and_then(decode_item)
            .filter(|i| !is_expired(i, now_ms)))
    }

    async fn delete(&self, pk: &str, sk: &str) -> Result<bool, StoreError> {
        let payload = json!({
            "TableName": self.config.table_name,
            "Key": { "pk": { "S": pk }, "sk": { "S": sk } },
            "ReturnValues": "ALL_OLD"
        });
        let DynamoOutcome::Ok(data) = self.call_dynamo("DeleteItem", &payload).await? else {
            return Ok(false);
        };
        Ok(data.get("Attributes").is_some())
    }

    async fn delete_if_rev(
        &self,
        pk: &str,
        sk: &str,
        expected_rev: u64,
    ) -> Result<bool, StoreError> {
        let payload = json!({
            "TableName": self.config.table_name,
            "Key": { "pk": { "S": pk }, "sk": { "S": sk } },
            "ConditionExpression": "rev = :exp",
            "ExpressionAttributeValues": {
                ":exp": { "N": expected_rev.to_string() }
            }
        });
        Ok(matches!(
            self.call_dynamo("DeleteItem", &payload).await?,
            DynamoOutcome::Ok(_)
        ))
    }

    async fn query_range(
        &self,
        pk: &str,
        opts: &KvRangeOptions,
        now_ms: u64,
    ) -> Result<Vec<KvItem>, StoreError> {
        let mut expr_values = Map::new();
        expr_values.insert(":pk".into(), json!({ "S": pk }));
        let mut extra_lte: Option<&str> = None;

        // Pick the stricter lower bound when both gte_sk and gt_sk are provided (e.g. inbox since + cursor).
        enum Lower<'a> {
            None,
            Gte(&'a str),
            Gt(&'a str),
        }
        let lower = match (opts.gte_sk.as_deref(), opts.gt_sk.as_deref()) {
            (Some(gte), Some(gt)) => {
                if gt >= gte {
                    Lower::Gt(gt)
                } else {
                    Lower::Gte(gte)
                }
            }
            (Some(gte), None) => Lower::Gte(gte),
            (None, Some(gt)) => Lower::Gt(gt),
            (None, None) => Lower::None,
        };

        let key_cond = match (lower, opts.lte_sk.as_deref()) {
            (Lower::Gte(gte), Some(lte)) => {
                expr_values.insert(":gte".into(), json!({ "S": gte }));
                expr_values.insert(":lte".into(), json!({ "S": lte }));
                "pk = :pk AND sk BETWEEN :gte AND :lte"
            }
            (Lower::Gt(gt), Some(lte)) => {
                expr_values.insert(":gt".into(), json!({ "S": gt }));
                extra_lte = Some(lte);
                "pk = :pk AND sk > :gt"
            }
            (Lower::Gte(gte), None) => {
                expr_values.insert(":gte".into(), json!({ "S": gte }));
                "pk = :pk AND sk >= :gte"
            }
            (Lower::Gt(gt), None) => {
                expr_values.insert(":gt".into(), json!({ "S": gt }));
                "pk = :pk AND sk > :gt"
            }
            (Lower::None, Some(lte)) => {
                expr_values.insert(":lte".into(), json!({ "S": lte }));
                "pk = :pk AND sk <= :lte"
            }
            (Lower::None, None) => "pk = :pk",
        };

        let mut out = Vec::new();
        let mut last_key: Option<Value> = None;
        let page_limit = opts.limit.saturating_mul(2).clamp(opts.limit, 512);

        for _ in 0..32 {
            if out.len() >= opts.limit {
                break;
            }
            let mut body = Map::new();
            body.insert("TableName".into(), json!(self.config.table_name));
            body.insert("KeyConditionExpression".into(), json!(key_cond));
            body.insert(
                "ExpressionAttributeValues".into(),
                Value::Object(expr_values.clone()),
            );
            body.insert("ScanIndexForward".into(), json!(opts.ascending));
            body.insert("ConsistentRead".into(), json!(true));
            body.insert("Limit".into(), json!(page_limit));
            if let Some(ref lk) = last_key {
                body.insert("ExclusiveStartKey".into(), lk.clone());
            }
            let DynamoOutcome::Ok(data) = self.call_dynamo("Query", &Value::Object(body)).await?
            else {
                break;
            };
            let mut stopped_early = false;
            if let Some(items) = data.get("Items").and_then(|v| v.as_array()) {
                for raw in items {
                    let Some(item) = decode_item(raw) else {
                        continue;
                    };
                    if let Some(lte) = extra_lte
                        && item.sk.as_str() > lte
                    {
                        if opts.ascending {
                            stopped_early = true;
                            break;
                        }
                        continue;
                    }
                    if is_expired(&item, now_ms) {
                        continue;
                    }
                    out.push(item);
                    if out.len() >= opts.limit {
                        break;
                    }
                }
            }
            if stopped_early {
                break;
            }
            last_key = data.get("LastEvaluatedKey").cloned();
            if last_key.is_none() {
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
            "DynamoDB atomic_add_bounded exceeded retries".into(),
        ))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use axum::{Json, Router, extract::State, http::HeaderMap, http::StatusCode, routing::post};
    use std::collections::HashMap;
    use tokio::net::TcpListener;

    #[test]
    fn dynamo_item_encode_decode_roundtrip_and_ttl_rounding() {
        let item = KvItem {
            pk: "sess#sdd_sess_123".into(),
            sk: "_".into(),
            rev: 4,
            value: "{\"ok\":true}".into(),
            expires_at_ms: Some(1_700_000_000_001),
        };
        let encoded = encode_item(&item);
        assert_eq!(encoded["ttl"]["N"].as_str(), Some("1700000001"));
        assert_eq!(
            encoded["expires_at_ms"]["N"].as_str(),
            Some("1700000000001")
        );
        let decoded = decode_item(&encoded).expect("decoded");
        assert_eq!(decoded.pk, item.pk);
        assert_eq!(decoded.sk, item.sk);
        assert_eq!(decoded.rev, 4);
        assert_eq!(decoded.value, item.value);
        assert_eq!(decoded.expires_at_ms, Some(1_700_000_000_001));
    }

    type MockTable = Arc<std::sync::Mutex<HashMap<(String, String), Value>>>;

    async fn mock_dynamo_handler(
        State(table): State<MockTable>,
        headers: HeaderMap,
        raw_body: String,
    ) -> (StatusCode, Json<Value>) {
        let body: Value = serde_json::from_str(&raw_body).unwrap_or(Value::Null);
        let auth = headers
            .get("authorization")
            .and_then(|v| v.to_str().ok())
            .unwrap_or("");
        if !auth.starts_with("AWS4-HMAC-SHA256 ") {
            return (
                StatusCode::FORBIDDEN,
                Json(json!({ "__type": "UnrecognizedClientException" })),
            );
        }
        let action = headers
            .get("x-amz-target")
            .and_then(|v| v.to_str().ok())
            .unwrap_or("")
            .trim_start_matches(DYNAMO_TARGET_PREFIX);
        let mut map = table.lock().unwrap();
        match action {
            "GetItem" => {
                let pk = body["Key"]["pk"]["S"].as_str().unwrap().to_owned();
                let sk = body["Key"]["sk"]["S"].as_str().unwrap().to_owned();
                match map.get(&(pk, sk)) {
                    Some(item) => (StatusCode::OK, Json(json!({ "Item": item }))),
                    None => (StatusCode::OK, Json(json!({}))),
                }
            }
            "PutItem" => {
                let item = body["Item"].clone();
                let pk = item["pk"]["S"].as_str().unwrap().to_owned();
                let sk = item["sk"]["S"].as_str().unwrap().to_owned();
                let now_ms: u64 = body["ExpressionAttributeValues"][":now"]["N"]
                    .as_str()
                    .and_then(|s| s.parse().ok())
                    .unwrap_or(0);
                if let Some(existing) = map.get(&(pk.clone(), sk.clone())) {
                    let exp = existing
                        .get("expires_at_ms")
                        .and_then(|v| v.get("N"))
                        .and_then(|v| v.as_str())
                        .and_then(|s| s.parse::<u64>().ok());
                    if exp.is_none_or(|e| e > now_ms) {
                        return (
                            StatusCode::BAD_REQUEST,
                            Json(json!({ "__type": "ConditionalCheckFailedException" })),
                        );
                    }
                }
                map.insert((pk, sk), item);
                (StatusCode::OK, Json(json!({})))
            }
            "UpdateItem" => {
                let pk = body["Key"]["pk"]["S"].as_str().unwrap().to_owned();
                let sk = body["Key"]["sk"]["S"].as_str().unwrap().to_owned();
                let vals = &body["ExpressionAttributeValues"];
                let exp_rev: u64 = vals[":exp"]["N"].as_str().unwrap().parse().unwrap();
                let now_ms: u64 = vals[":now"]["N"].as_str().unwrap().parse().unwrap();
                let Some(existing) = map.get_mut(&(pk, sk)) else {
                    return (
                        StatusCode::BAD_REQUEST,
                        Json(json!({ "__type": "ConditionalCheckFailedException" })),
                    );
                };
                let cur_rev: u64 = existing["rev"]["N"].as_str().unwrap().parse().unwrap();
                let cur_exp = existing
                    .get("expires_at_ms")
                    .and_then(|v| v.get("N"))
                    .and_then(|v| v.as_str())
                    .and_then(|s| s.parse::<u64>().ok());
                if cur_rev != exp_rev || cur_exp.is_some_and(|e| e <= now_ms) {
                    return (
                        StatusCode::BAD_REQUEST,
                        Json(json!({ "__type": "ConditionalCheckFailedException" })),
                    );
                }
                let obj = existing.as_object_mut().unwrap();
                obj.insert("val".into(), vals[":val"].clone());
                obj.insert("rev".into(), vals[":next_rev"].clone());
                let expr = body["UpdateExpression"].as_str().unwrap_or("");
                if expr.contains("REMOVE") {
                    obj.remove("expires_at_ms");
                    obj.remove("ttl");
                } else {
                    if let Some(v) = vals.get(":exp_ms") {
                        obj.insert("expires_at_ms".into(), v.clone());
                    }
                    if let Some(v) = vals.get(":ttl") {
                        obj.insert("ttl".into(), v.clone());
                    }
                }
                (StatusCode::OK, Json(json!({})))
            }
            "DeleteItem" => {
                let pk = body["Key"]["pk"]["S"].as_str().unwrap().to_owned();
                let sk = body["Key"]["sk"]["S"].as_str().unwrap().to_owned();
                if let Some(cond) = body.get("ConditionExpression").and_then(|v| v.as_str())
                    && cond.contains("rev = :exp")
                {
                    let exp_rev: u64 = body["ExpressionAttributeValues"][":exp"]["N"]
                        .as_str()
                        .unwrap()
                        .parse()
                        .unwrap();
                    let cur_rev = map
                        .get(&(pk.clone(), sk.clone()))
                        .and_then(|i| i["rev"]["N"].as_str())
                        .and_then(|s| s.parse::<u64>().ok());
                    if cur_rev != Some(exp_rev) {
                        return (
                            StatusCode::BAD_REQUEST,
                            Json(json!({ "__type": "ConditionalCheckFailedException" })),
                        );
                    }
                }
                let removed = map.remove(&(pk, sk));
                if body.get("ReturnValues").and_then(|v| v.as_str()) == Some("ALL_OLD")
                    && let Some(item) = removed
                {
                    return (StatusCode::OK, Json(json!({ "Attributes": item })));
                }
                (StatusCode::OK, Json(json!({})))
            }
            "Query" => {
                let vals = &body["ExpressionAttributeValues"];
                let target_pk = vals[":pk"]["S"].as_str().unwrap();
                let kce = body["KeyConditionExpression"].as_str().unwrap_or("");
                let mut rows: Vec<Value> = map
                    .iter()
                    .filter(|((pk, _), _)| pk == target_pk)
                    .map(|(_, v)| v.clone())
                    .filter(|item| {
                        let sk = item["sk"]["S"].as_str().unwrap();
                        if kce.contains("BETWEEN") {
                            sk >= vals[":gte"]["S"].as_str().unwrap()
                                && sk <= vals[":lte"]["S"].as_str().unwrap()
                        } else if kce.contains("sk >= :gte") {
                            sk >= vals[":gte"]["S"].as_str().unwrap()
                        } else if kce.contains("sk > :gt") {
                            sk > vals[":gt"]["S"].as_str().unwrap()
                        } else if kce.contains("sk <= :lte") {
                            sk <= vals[":lte"]["S"].as_str().unwrap()
                        } else {
                            true
                        }
                    })
                    .collect();
                let asc = body["ScanIndexForward"].as_bool().unwrap_or(true);
                rows.sort_by(|a, b| {
                    let cmp = a["sk"]["S"].as_str().cmp(&b["sk"]["S"].as_str());
                    if asc { cmp } else { cmp.reverse() }
                });
                (StatusCode::OK, Json(json!({ "Items": rows })))
            }
            _ => (StatusCode::BAD_REQUEST, Json(json!({}))),
        }
    }

    #[tokio::test]
    async fn dynamodb_backend_full_kv_operations_against_mock_server() {
        let table: MockTable = Arc::new(std::sync::Mutex::new(HashMap::new()));
        let app = Router::new()
            .route("/", post(mock_dynamo_handler))
            .with_state(table);
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        tokio::spawn(async move {
            let _ = axum::serve(listener, app).await;
        });

        let kv = DynamoDbKvBackend::new(DynamoDbKvConfig {
            table_name: "sdd_kv".into(),
            region: "ap-northeast-1".into(),
            endpoint: format!("http://{addr}"),
            static_credentials: Some(AwsSigV4Credentials {
                access_key_id: "AKIATEST".into(),
                secret_access_key: "SECRETTEST".into(),
                session_token: Some("TOKTEST".into()),
            }),
            container_credentials_uri: None,
            container_auth_token: None,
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

    #[test]
    fn dynamodb_config_from_lookup_and_decode_item_edge_cases() {
        // Neither table nor endpoint -> None
        assert!(DynamoDbKvConfig::from_lookup(|_| None).is_none());

        // Table only -> defaults
        let cfg1 = DynamoDbKvConfig::from_lookup(|k| match k {
            "DYNAMODB_TABLE" => Some(" my_tbl ".into()),
            "AWS_DEFAULT_REGION" => Some("eu-west-1".into()),
            "AWS_ACCESS_KEY_ID" => Some("AK1".into()),
            "AWS_SECRET_ACCESS_KEY" => Some("SK1".into()),
            "AWS_SESSION_TOKEN" => Some("TOK1".into()),
            "AWS_CONTAINER_CREDENTIALS_RELATIVE_URI" => Some("v2/credentials/abc".into()),
            "AWS_CONTAINER_AUTHORIZATION_TOKEN" => Some("Bearer ctok".into()),
            _ => None,
        })
        .unwrap();
        assert_eq!(cfg1.table_name, "my_tbl");
        assert_eq!(cfg1.region, "eu-west-1");
        assert_eq!(cfg1.endpoint, "https://dynamodb.eu-west-1.amazonaws.com");
        let sc = cfg1.static_credentials.unwrap();
        assert_eq!(sc.access_key_id, "AK1");
        assert_eq!(sc.secret_access_key, "SK1");
        assert_eq!(sc.session_token.as_deref(), Some("TOK1"));
        assert_eq!(
            cfg1.container_credentials_uri.as_deref(),
            Some("http://169.254.170.2/v2/credentials/abc")
        );
        assert_eq!(cfg1.container_auth_token.as_deref(), Some("Bearer ctok"));

        // Endpoint only with leading-slash relative URI & DYNAMODB_* overrides
        let cfg2 = DynamoDbKvConfig::from_lookup(|k| match k {
            "DYNAMODB_ENDPOINT" => Some("http://localhost:8000///".into()),
            "DYNAMODB_REGION" => Some("ap-northeast-1".into()),
            "AWS_REGION" => Some("us-west-2".into()),
            "AWS_CONTAINER_CREDENTIALS_RELATIVE_URI" => Some("/v2/credentials/def".into()),
            _ => None,
        })
        .unwrap();
        assert_eq!(cfg2.table_name, "sdd_kv");
        assert_eq!(cfg2.region, "ap-northeast-1");
        assert_eq!(cfg2.endpoint, "http://localhost:8000");
        assert!(cfg2.static_credentials.is_none());
        assert_eq!(
            cfg2.container_credentials_uri.as_deref(),
            Some("http://169.254.170.2/v2/credentials/def")
        );

        // Full container URI & AWS_REGION fallback
        let cfg3 = DynamoDbKvConfig::from_lookup(|k| match k {
            "DYNAMODB_TABLE" => Some("t".into()),
            "AWS_REGION" => Some("us-west-2".into()),
            "AWS_CONTAINER_CREDENTIALS_FULL_URI" => Some("http://127.0.0.1:9999/creds".into()),
            _ => None,
        })
        .unwrap();
        assert_eq!(cfg3.region, "us-west-2");
        assert_eq!(
            cfg3.container_credentials_uri.as_deref(),
            Some("http://127.0.0.1:9999/creds")
        );

        // decode_item rejects rev=0, non-object, and missing required fields
        assert!(decode_item(&json!(null)).is_none());
        assert!(
            decode_item(&json!({
                "pk": { "S": "a" },
                "sk": { "S": "b" },
                "rev": { "N": "0" },
                "val": { "S": "x" }
            }))
            .is_none()
        );
        assert!(decode_item(&json!({ "pk": { "S": "a" } })).is_none());
        let no_ttl = decode_item(&json!({
            "pk": { "S": "a" },
            "sk": { "S": "b" },
            "rev": { "N": "2" },
            "val": { "S": "x" }
        }))
        .unwrap();
        assert!(no_ttl.expires_at_ms.is_none());
    }

    #[tokio::test]
    async fn dynamodb_container_credentials_fetch_cache_and_errors() {
        use axum::routing::get;
        use std::sync::atomic::{AtomicUsize, Ordering};

        let calls = Arc::new(AtomicUsize::new(0));
        let calls_ok = calls.clone();
        let app = Router::new()
            .route(
                "/ok",
                get(move |headers: HeaderMap| {
                    let c = calls_ok.clone();
                    async move {
                        assert_eq!(
                            headers.get("authorization").and_then(|v| v.to_str().ok()),
                            Some("Bearer container-tok")
                        );
                        c.fetch_add(1, Ordering::SeqCst);
                        (
                            StatusCode::OK,
                            Json(json!({
                                "AccessKeyId": "AKIACONTAINER",
                                "SecretAccessKey": "SECRETCONTAINER",
                                "Token": "SESSIONTOK"
                            })),
                        )
                    }
                }),
            )
            .route(
                "/err500",
                get(|| async { StatusCode::INTERNAL_SERVER_ERROR }),
            )
            .route(
                "/missing-ak",
                get(|| async { Json(json!({ "SecretAccessKey": "S" })) }),
            )
            .route(
                "/missing-sk",
                get(|| async { Json(json!({ "AccessKeyId": "A" })) }),
            );
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        tokio::spawn(async move {
            let _ = axum::serve(listener, app).await;
        });

        let mk_backend = |path: &str| {
            DynamoDbKvBackend::new(DynamoDbKvConfig {
                table_name: "t".into(),
                region: "us-east-1".into(),
                endpoint: format!("http://{addr}"),
                static_credentials: None,
                container_credentials_uri: Some(format!("http://{addr}{path}")),
                container_auth_token: Some("Bearer container-tok".into()),
            })
            .unwrap()
        };

        let ok_kv = mk_backend("/ok");
        let c1 = ok_kv.credentials().await.unwrap();
        let c2 = ok_kv.credentials().await.unwrap();
        assert_eq!(c1.access_key_id, "AKIACONTAINER");
        assert_eq!(c2.session_token.as_deref(), Some("SESSIONTOK"));
        // Second call hit the in-memory credential cache
        assert_eq!(calls.load(Ordering::SeqCst), 1);

        assert!(mk_backend("/err500").credentials().await.is_err());
        assert!(mk_backend("/missing-ak").credentials().await.is_err());
        assert!(mk_backend("/missing-sk").credentials().await.is_err());
    }

    #[tokio::test]
    async fn dynamodb_errors_pagination_range_modes_and_cas_retry_exhaustion() {
        #[derive(Clone, Default)]
        struct FaultState {
            mode: Arc<std::sync::Mutex<String>>,
            table: MockTable,
        }

        async fn fault_handler(
            State(st): State<FaultState>,
            headers: HeaderMap,
            raw_body: String,
        ) -> (StatusCode, Json<Value>) {
            let mode = st.mode.lock().unwrap().clone();
            match mode.as_str() {
                "http500" => {
                    return (
                        StatusCode::INTERNAL_SERVER_ERROR,
                        Json(json!({ "__type": "InternalServerError", "message": "boom" })),
                    );
                }
                "throttle400" => {
                    return (
                        StatusCode::BAD_REQUEST,
                        Json(json!({ "__type": "ProvisionedThroughputExceededException" })),
                    );
                }
                "always_cond_fail" => {
                    let action = headers
                        .get("x-amz-target")
                        .and_then(|v| v.to_str().ok())
                        .unwrap_or("")
                        .trim_start_matches(DYNAMO_TARGET_PREFIX);
                    if action == "PutItem" || action == "UpdateItem" {
                        return (
                            StatusCode::BAD_REQUEST,
                            Json(json!({ "__type": "ConditionalCheckFailedException" })),
                        );
                    }
                }
                "paged_query" => {
                    let body: Value = serde_json::from_str(&raw_body).unwrap_or(Value::Null);
                    let action = headers
                        .get("x-amz-target")
                        .and_then(|v| v.to_str().ok())
                        .unwrap_or("")
                        .trim_start_matches(DYNAMO_TARGET_PREFIX);
                    if action == "Query" {
                        let start_idx: usize = body
                            .get("ExclusiveStartKey")
                            .and_then(|k| k["sk"]["S"].as_str())
                            .and_then(|s| s.parse().ok())
                            .unwrap_or(0);
                        // Page 0: malformed item + expired item + live "01"
                        // Page 1: live "02" + live "03"
                        return if start_idx == 0 {
                            (
                                StatusCode::OK,
                                Json(json!({
                                    "Items": [
                                        { "pk": { "S": "pg" }, "sk": { "S": "bad" }, "rev": { "N": "0" }, "val": { "S": "x" } },
                                        { "pk": { "S": "pg" }, "sk": { "S": "00" }, "rev": { "N": "1" }, "val": { "S": "expired" }, "expires_at_ms": { "N": "500" } },
                                        { "pk": { "S": "pg" }, "sk": { "S": "01" }, "rev": { "N": "1" }, "val": { "S": "first" } }
                                    ],
                                    "LastEvaluatedKey": { "pk": { "S": "pg" }, "sk": { "S": "1" } }
                                })),
                            )
                        } else {
                            (
                                StatusCode::OK,
                                Json(json!({
                                    "Items": [
                                        { "pk": { "S": "pg" }, "sk": { "S": "02" }, "rev": { "N": "1" }, "val": { "S": "second" } },
                                        { "pk": { "S": "pg" }, "sk": { "S": "03" }, "rev": { "N": "1" }, "val": { "S": "third" } }
                                    ]
                                })),
                            )
                        };
                    }
                }
                _ => {}
            }
            mock_dynamo_handler(State(st.table), headers, raw_body).await
        }

        let fault_state = FaultState::default();
        let app = Router::new()
            .route("/", post(fault_handler))
            .with_state(fault_state.clone());
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        tokio::spawn(async move {
            let _ = axum::serve(listener, app).await;
        });

        let kv = DynamoDbKvBackend::new(DynamoDbKvConfig {
            table_name: "sdd_kv".into(),
            region: "us-east-1".into(),
            endpoint: format!("http://{addr}"),
            static_credentials: Some(AwsSigV4Credentials {
                access_key_id: "AKIATEST".into(),
                secret_access_key: "SECRETTEST".into(),
                session_token: None,
            }),
            container_credentials_uri: None,
            container_auth_token: None,
        })
        .unwrap();

        // 1. Compare-and-swap rev=0 delegates to put_if_absent, plus SET expires_at_ms & expired get_and_delete
        assert!(
            kv.compare_and_swap("cas", "_", 0, "v1", 1000, Some(2000))
                .await
                .unwrap()
        );
        assert!(
            !kv.compare_and_swap("cas", "_", 0, "v2", 1500, None)
                .await
                .unwrap()
        );
        assert!(
            kv.compare_and_swap("cas", "_", 1, "v2", 1500, Some(2500))
                .await
                .unwrap()
        );
        assert!(kv.get_and_delete("cas", "_", 3000).await.unwrap().is_none());

        // 2. All query_range Lower/Upper bound combinations
        for (sk, val) in [("01", "a"), ("02", "b"), ("03", "c"), ("04", "d")] {
            assert!(kv.put_if_absent("rng", sk, val, 1000, None).await.unwrap());
        }
        // None / None
        let all = kv
            .query_range("rng", &KvRangeOptions::ascending(10), 1000)
            .await
            .unwrap();
        assert_eq!(all.len(), 4);
        // None / Some(lte)
        let up_to = kv
            .query_range(
                "rng",
                &KvRangeOptions {
                    gte_sk: None,
                    gt_sk: None,
                    lte_sk: Some("02".into()),
                    ascending: true,
                    limit: 10,
                },
                1000,
            )
            .await
            .unwrap();
        assert_eq!(up_to.len(), 2);
        // gte_sk + gt_sk where gt >= gte (picks Gt) and with lte_sk (ascending stopped_early & descending skip)
        let gt_lte_asc = kv
            .query_range(
                "rng",
                &KvRangeOptions {
                    gte_sk: Some("01".into()),
                    gt_sk: Some("01".into()),
                    lte_sk: Some("02".into()),
                    ascending: true,
                    limit: 10,
                },
                1000,
            )
            .await
            .unwrap();
        assert_eq!(gt_lte_asc.len(), 1);
        assert_eq!(gt_lte_asc[0].sk, "02");

        let gt_lte_desc = kv
            .query_range(
                "rng",
                &KvRangeOptions {
                    gte_sk: None,
                    gt_sk: Some("01".into()),
                    lte_sk: Some("02".into()),
                    ascending: false,
                    limit: 10,
                },
                1000,
            )
            .await
            .unwrap();
        assert_eq!(gt_lte_desc.len(), 1);
        assert_eq!(gt_lte_desc[0].sk, "02");

        // gte_sk + gt_sk where gt < gte (picks Gte)
        let gte_wins = kv
            .query_range(
                "rng",
                &KvRangeOptions {
                    gte_sk: Some("03".into()),
                    gt_sk: Some("01".into()),
                    lte_sk: None,
                    ascending: true,
                    limit: 10,
                },
                1000,
            )
            .await
            .unwrap();
        assert_eq!(gte_wins.len(), 2);
        assert_eq!(gte_wins[0].sk, "03");

        // gt_sk only (no lte_sk)
        let gt_only = kv
            .query_range(
                "rng",
                &KvRangeOptions {
                    gte_sk: None,
                    gt_sk: Some("02".into()),
                    lte_sk: None,
                    ascending: true,
                    limit: 10,
                },
                1000,
            )
            .await
            .unwrap();
        assert_eq!(gt_only.len(), 2);

        // 3. LastEvaluatedKey pagination + malformed & expired skipping + limit truncation
        *fault_state.mode.lock().unwrap() = "paged_query".into();
        let paged = kv
            .query_range("pg", &KvRangeOptions::ascending(2), 1000)
            .await
            .unwrap();
        assert_eq!(paged.len(), 2);
        assert_eq!(paged[0].value, "first");
        assert_eq!(paged[1].value, "second");

        // 4. Error responses: 500 & 400 throttling
        *fault_state.mode.lock().unwrap() = "http500".into();
        let err500 = kv.get("k", "_", 1000).await.unwrap_err();
        assert!(err500.to_string().contains("500"));

        *fault_state.mode.lock().unwrap() = "throttle400".into();
        let err400 = kv
            .put_if_absent("k", "_", "v", 1000, None)
            .await
            .unwrap_err();
        assert!(
            err400
                .to_string()
                .contains("ProvisionedThroughputExceededException")
        );

        // 5. atomic_add_bounded underflow, i64::MAX checked_add overflow, and retry exhaustion
        *fault_state.mode.lock().unwrap() = String::new();
        assert_eq!(
            kv.atomic_add_bounded("ovf", "_", i64::MAX, 0, i64::MAX, 1000, None)
                .await
                .unwrap(),
            Some(i64::MAX)
        );
        assert_eq!(
            kv.atomic_add_bounded("ovf", "_", 1, 0, i64::MAX, 1000, None)
                .await
                .unwrap(),
            None
        );
        assert_eq!(
            kv.atomic_add_bounded("under", "_", -1, 0, 10, 1000, None)
                .await
                .unwrap(),
            None
        );

        *fault_state.mode.lock().unwrap() = "always_cond_fail".into();
        let exhausted = kv
            .atomic_add_bounded("contended", "_", 1, 0, 10, 1000, None)
            .await
            .unwrap_err();
        assert!(exhausted.to_string().contains("exceeded retries"));
    }
}
