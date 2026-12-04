// SPDX-License-Identifier: MIT OR Apache-2.0
use async_trait::async_trait;
use send_crypto::cose::Es256SigningKeyPair;
use send_crypto::sigv4::S3PresignConfig;
use send_relay_bin::azure_blob_store::{AzureBlobObjectStore, AzureBlobStoreConfig};
use send_relay_bin::cosmos_kv::{CosmosKvBackend, CosmosKvConfig};
use send_relay_bin::dynamodb_kv::{DynamoDbKvBackend, DynamoDbKvConfig};
use send_relay_bin::firestore_kv::{FirestoreRestKvBackend, FirestoreRestKvConfig};
use send_relay_bin::oci_nosql_kv::{OciNoSqlKvBackend, OciNoSqlKvConfig};
use send_relay_bin::router::{AppState, RouterOptions, build_router_with_options};
use send_relay_bin::s3_object_store::S3ObjectStore;
use send_relay_bin::sqlite_store::SqliteRelayStore;
use send_relay_bin::tee_gcp::{
    ConfidentialSpaceAttestationProvider, ConfidentialSpaceConfig, GcpKmsTeeUnwrapConfig,
    unwrap_secret_via_gcp_kms,
};
use send_relay_bin::valkey_kv::{ValkeyKvBackend, ValkeyKvConfig};
use send_relay_core::kvs::{KvRelayStore, MemoryKvBackend, MemoryObjectStore, ObjectStore};
use send_relay_core::store::{MAX_BLOB_BYTES_PER_KEY, RelayStore, StoreError};
use send_relay_core::stream::StreamHub;
use send_relay_core::tee::{MockTeeAttestationProvider, TeeAttestationProvider};
use std::net::SocketAddr;
use std::sync::Arc;

enum CloudObjectStore {
    S3(S3ObjectStore),
    Azure(AzureBlobObjectStore),
}

#[async_trait]
impl ObjectStore for CloudObjectStore {
    async fn put(&self, key: &str, bytes: Vec<u8>) -> Result<(), StoreError> {
        match self {
            Self::S3(s) => s.put(key, bytes).await,
            Self::Azure(a) => a.put(key, bytes).await,
        }
    }

    async fn get(&self, key: &str) -> Result<Option<Vec<u8>>, StoreError> {
        match self {
            Self::S3(s) => s.get(key).await,
            Self::Azure(a) => a.get(key).await,
        }
    }

    async fn delete(&self, key: &str) -> Result<bool, StoreError> {
        match self {
            Self::S3(s) => s.delete(key).await,
            Self::Azure(a) => a.delete(key).await,
        }
    }
}

fn s3_from_env() -> Option<S3PresignConfig> {
    let endpoint = std::env::var("S3_ENDPOINT").ok()?;
    let bucket = std::env::var("S3_BUCKET").ok()?;
    let access_key_id = std::env::var("S3_ACCESS_KEY_ID").ok()?;
    let secret_access_key = std::env::var("S3_SECRET_ACCESS_KEY").ok()?;
    let region = std::env::var("S3_REGION").unwrap_or_else(|_| "auto".into());
    let force_path_style = std::env::var("S3_FORCE_PATH_STYLE")
        .map(|v| v.to_lowercase() != "false")
        .unwrap_or(true);
    Some(S3PresignConfig {
        endpoint,
        region,
        bucket,
        access_key_id,
        secret_access_key,
        force_path_style,
    })
}

fn cloud_object_store_from_env(
    s3_presign: Option<&S3PresignConfig>,
) -> Option<Arc<CloudObjectStore>> {
    if let Some(cfg) = s3_presign {
        return Some(Arc::new(CloudObjectStore::S3(
            S3ObjectStore::new(cfg.clone()).expect("init s3 object store"),
        )));
    }
    if let Some(az_cfg) = AzureBlobStoreConfig::from_env() {
        return Some(Arc::new(CloudObjectStore::Azure(
            AzureBlobObjectStore::new(az_cfg).expect("init azure blob object store"),
        )));
    }
    None
}

async fn load_or_init_relay_key(
    store: &dyn RelayStore,
    cs_provider: Option<&ConfidentialSpaceAttestationProvider>,
) -> Es256SigningKeyPair {
    if let Some(kms_cfg) = GcpKmsTeeUnwrapConfig::from_env()
        && let Ok(ciphertext_b64) = std::env::var("RELAY_SIGNING_KEY_CIPHERTEXT_B64")
        && !ciphertext_b64.trim().is_empty()
    {
        let owned_provider;
        let provider = match cs_provider {
            Some(p) => p,
            None => {
                owned_provider =
                    ConfidentialSpaceAttestationProvider::new(ConfidentialSpaceConfig::from_env())
                        .expect("init Confidential Space provider for Cloud KMS unwrap");
                &owned_provider
            }
        };
        let secret = unwrap_secret_via_gcp_kms(provider, &kms_cfg, &ciphertext_b64)
            .await
            .expect("unwrap RELAY_SIGNING_KEY_CIPHERTEXT_B64 via Cloud KMS");
        return Es256SigningKeyPair::from_private_jwk_json(secret.expose())
            .expect("parse unwrapped relay signing key JWK");
    }
    if let Ok(raw) = std::env::var("RELAY_SIGNING_KEY_JWK")
        && !raw.trim().is_empty()
    {
        return Es256SigningKeyPair::from_private_jwk_json(&raw)
            .expect("parse RELAY_SIGNING_KEY_JWK");
    }
    let candidate = Es256SigningKeyPair::generate().expect("generate candidate relay signing key");
    let candidate_json = candidate
        .to_relay_signing_key_json()
        .expect("serialize candidate relay signing key");
    let persisted = store
        .get_or_init_relay_signing_key(&candidate_json)
        .await
        .expect("persist or load relay signing key");
    Es256SigningKeyPair::from_private_jwk_json(&persisted)
        .expect("parse persisted relay signing key")
}

async fn shutdown_signal() {
    let ctrl_c = async {
        let _ = tokio::signal::ctrl_c().await;
    };
    #[cfg(unix)]
    let terminate = async {
        if let Ok(mut sig) =
            tokio::signal::unix::signal(tokio::signal::unix::SignalKind::terminate())
        {
            sig.recv().await;
        }
    };
    #[cfg(not(unix))]
    let terminate = std::future::pending::<()>();
    tokio::select! {
        _ = ctrl_c => {},
        _ = terminate => {},
    }
}

#[tokio::main]
async fn main() {
    let port: u16 = std::env::var("PORT")
        .ok()
        .and_then(|s| s.parse().ok())
        .unwrap_or(8080);
    let relay_public_url = std::env::var("RELAY_PUBLIC_URL")
        .unwrap_or_else(|_| format!("http://127.0.0.1:{port}/api/delivery/v1"));
    let s3_presign = s3_from_env();
    let cloud_obj = cloud_object_store_from_env(s3_presign.as_ref());
    let inline_max_bytes: Option<usize> = std::env::var("KVS_INLINE_ENVELOPE_MAX_BYTES")
        .ok()
        .and_then(|s| s.parse().ok());

    let explicit_backend = std::env::var("STORAGE_BACKEND")
        .unwrap_or_default()
        .trim()
        .to_ascii_lowercase();
    let auto_detect = explicit_backend.is_empty() || explicit_backend == "kvs";

    let (store, storage_kind, immutable): (Arc<dyn RelayStore>, String, bool) = if explicit_backend
        == "memory"
    {
        let kv = Arc::new(MemoryKvBackend::new());
        let obj = Arc::new(MemoryObjectStore::new());
        let mut kvs = KvRelayStore::new(kv, Some(obj));
        if let Some(m) = inline_max_bytes {
            kvs = kvs.with_inline_envelope_max_bytes(m);
        }
        (Arc::new(kvs), "memory".into(), true)
    } else if explicit_backend == "firestore"
        || (auto_detect && FirestoreRestKvConfig::from_env().is_some())
    {
        let cfg = FirestoreRestKvConfig::from_env().expect(
            "FIRESTORE_PROJECT_ID (or GOOGLE_CLOUD_PROJECT) is required for firestore backend",
        );
        let kv = Arc::new(FirestoreRestKvBackend::new(cfg).expect("init firestore kv backend"));
        let mut kvs = KvRelayStore::new(kv, cloud_obj);
        if let Some(m) = inline_max_bytes {
            kvs = kvs.with_inline_envelope_max_bytes(m);
        }
        (Arc::new(kvs), "firestore".into(), true)
    } else if explicit_backend == "dynamodb"
        || (auto_detect && DynamoDbKvConfig::from_env().is_some())
    {
        let cfg = DynamoDbKvConfig::from_env()
            .expect("DYNAMODB_TABLE or DYNAMODB_ENDPOINT is required for dynamodb backend");
        let kv = Arc::new(DynamoDbKvBackend::new(cfg).expect("init dynamodb kv backend"));
        let mut kvs = KvRelayStore::new(kv, cloud_obj);
        if let Some(m) = inline_max_bytes {
            kvs = kvs.with_inline_envelope_max_bytes(m);
        }
        (Arc::new(kvs), "dynamodb".into(), true)
    } else if explicit_backend == "valkey"
        || explicit_backend == "redis"
        || (auto_detect && ValkeyKvConfig::from_env().is_some())
    {
        let cfg = ValkeyKvConfig::from_env()
            .expect("VALKEY_URL (or REDIS_URL) is required for valkey backend");
        let kv = Arc::new(ValkeyKvBackend::new(cfg).expect("init valkey kv backend"));
        let mut kvs = KvRelayStore::new(kv, cloud_obj);
        if let Some(m) = inline_max_bytes {
            kvs = kvs.with_inline_envelope_max_bytes(m);
        }
        (Arc::new(kvs), "valkey".into(), true)
    } else if explicit_backend == "oci"
        || explicit_backend == "oci-nosql"
        || (auto_detect && OciNoSqlKvConfig::from_env().is_some())
    {
        let cfg = OciNoSqlKvConfig::from_env().expect(
            "OCI_COMPARTMENT_ID and OCI_NOSQL_ENDPOINT/OCI_REGION are required for oci backend",
        );
        let kv = Arc::new(OciNoSqlKvBackend::new(cfg).expect("init oci nosql kv backend"));
        let mut kvs = KvRelayStore::new(kv, cloud_obj);
        if let Some(m) = inline_max_bytes {
            kvs = kvs.with_inline_envelope_max_bytes(m);
        }
        (Arc::new(kvs), "oci".into(), true)
    } else if explicit_backend == "cosmos"
        || explicit_backend == "cosmosdb"
        || (auto_detect && CosmosKvConfig::from_env().is_some())
    {
        let cfg =
            CosmosKvConfig::from_env().expect("COSMOS_ENDPOINT is required for cosmos backend");
        let kv = Arc::new(CosmosKvBackend::new(cfg).expect("init cosmos kv backend"));
        let mut kvs = KvRelayStore::new(kv, cloud_obj);
        if let Some(m) = inline_max_bytes {
            kvs = kvs.with_inline_envelope_max_bytes(m);
        }
        (Arc::new(kvs), "cosmos".into(), true)
    } else {
        let db_path = std::env::var("DB_PATH").unwrap_or_else(|_| "/tmp/send-relay.sqlite".into());
        (
            Arc::new(SqliteRelayStore::open(&db_path).expect("open sqlite relay store")),
            "sqlite".into(),
            false,
        )
    };

    let tee_mode = std::env::var("TEE_ATTESTATION_MODE")
        .unwrap_or_default()
        .trim()
        .to_ascii_lowercase();
    let cs_provider = if tee_mode == "confidential-space" || tee_mode == "confidential_space" {
        Some(Arc::new(
            ConfidentialSpaceAttestationProvider::new(ConfidentialSpaceConfig::from_env())
                .expect("init Confidential Space attestation provider"),
        ))
    } else {
        None
    };

    let relay_key = Arc::new(load_or_init_relay_key(store.as_ref(), cs_provider.as_deref()).await);
    let tee_provider: Option<Arc<dyn TeeAttestationProvider>> = if let Some(cs) = cs_provider {
        Some(cs)
    } else if tee_mode == "mock" {
        Some(Arc::new(MockTeeAttestationProvider::new(
            std::env::var("TEE_IMAGE_DIGEST").ok(),
        )))
    } else {
        None
    };

    let tenant_auth_tokens: std::collections::HashMap<String, String> =
        std::env::var("DELIVERY_TENANT_AUTH_TOKENS")
            .ok()
            .and_then(|raw| serde_json::from_str(&raw).ok())
            .unwrap_or_default();
    let trusted_issuer_jwks: std::collections::HashMap<String, Vec<send_types::PublicJwk>> =
        std::env::var("VC_TRUSTED_ISSUER_JWKS")
            .ok()
            .and_then(|raw| serde_json::from_str(&raw).ok())
            .unwrap_or_default();
    let mut allowed_git_hosts: std::collections::HashSet<String> = ["github.com", "gitlab.com"]
        .into_iter()
        .map(String::from)
        .collect();
    if let Ok(extra_hosts) = std::env::var("DELIVERY_GIT_HOSTS") {
        for host in extra_hosts
            .split(',')
            .map(str::trim)
            .filter(|h| !h.is_empty())
        {
            allowed_git_hosts.insert(host.trim_end_matches('.').to_ascii_lowercase());
        }
    }
    let rate_limit_per_min: u32 = std::env::var("RATE_LIMIT_PER_MIN")
        .ok()
        .and_then(|s| s.parse().ok())
        .filter(|&v| v > 0)
        .unwrap_or(120);
    let trust_proxy = std::env::var("TRUST_PROXY")
        .map(|v| matches!(v.trim().to_ascii_lowercase().as_str(), "1" | "true" | "yes"))
        .unwrap_or(false);
    let oidc_audience = std::env::var("OIDC_AUDIENCE")
        .ok()
        .map(|s| s.trim().to_owned())
        .filter(|s| !s.is_empty());

    let router_opts = RouterOptions {
        storage_kind,
        immutable,
        maintenance_auth_token: std::env::var("MAINTENANCE_AUTH_TOKEN")
            .ok()
            .filter(|s| !s.trim().is_empty()),
        tee_provider,
        tenant_auth_tokens,
        trusted_issuer_jwks,
        allowed_git_hosts,
        oidc_audience,
        rate_limit_per_min,
        trust_proxy,
        ..RouterOptions::default()
    };

    let blind_read_token = std::env::var("DELIVERY_BLIND_READ_TOKEN")
        .ok()
        .filter(|s| !s.trim().is_empty())
        .or_else(|| {
            std::env::var("BLIND_READ_TOKEN")
                .ok()
                .filter(|s| !s.trim().is_empty())
        });

    let state = AppState {
        store: store.clone(),
        stream_hub: StreamHub::new(),
        relay_key,
        s3_presign,
        max_blob_bytes_per_key: MAX_BLOB_BYTES_PER_KEY,
        relay_public_url,
        blind_read_token,
        notification_hosts: std::env::var("DELIVERY_NOTIFICATION_HOSTS")
            .unwrap_or_default()
            .split(',')
            .map(str::trim)
            .filter(|host| !host.is_empty())
            .map(str::to_ascii_lowercase)
            .collect(),
    };

    // Only run in-process GC timer in local sqlite mode; immutable KVS relies on native TTL.
    if !immutable {
        let sweep_store = state.store.clone();
        tokio::spawn(async move {
            let mut interval = tokio::time::interval(std::time::Duration::from_secs(60));
            loop {
                interval.tick().await;
                let now_ms = std::time::SystemTime::now()
                    .duration_since(std::time::UNIX_EPOCH)
                    .unwrap_or_default()
                    .as_millis() as u64;
                let _ = sweep_store.purge_expired(now_ms).await;
            }
        });
    }

    let addr = SocketAddr::from(([0, 0, 0, 0], port));
    let listener = tokio::net::TcpListener::bind(addr)
        .await
        .expect("bind TCP port");
    axum::serve(listener, build_router_with_options(state, router_opts))
        .with_graceful_shutdown(shutdown_signal())
        .await
        .expect("serve axum");
}
