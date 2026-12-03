// SPDX-License-Identifier: MIT OR Apache-2.0
use send_crypto::cose::Es256SigningKeyPair;
use send_crypto::sigv4::S3PresignConfig;
use send_relay_bin::firestore_kv::{FirestoreRestKvBackend, FirestoreRestKvConfig};
use send_relay_bin::router::{AppState, RouterOptions, build_router_with_options};
use send_relay_bin::s3_object_store::S3ObjectStore;
use send_relay_bin::sqlite_store::SqliteRelayStore;
use send_relay_core::kvs::{KvRelayStore, MemoryKvBackend, MemoryObjectStore};
use send_relay_core::store::{MAX_BLOB_BYTES_PER_KEY, RelayStore};
use send_relay_core::stream::StreamHub;
use send_relay_core::tee::{MockTeeAttestationProvider, TeeAttestationProvider};
use std::net::SocketAddr;
use std::sync::Arc;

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

async fn load_or_init_relay_key(store: &dyn RelayStore) -> Es256SigningKeyPair {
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
    let inline_max_bytes: Option<usize> = std::env::var("KVS_INLINE_ENVELOPE_MAX_BYTES")
        .ok()
        .and_then(|s| s.parse().ok());

    let explicit_backend = std::env::var("STORAGE_BACKEND")
        .unwrap_or_default()
        .trim()
        .to_ascii_lowercase();
    let fs_cfg = if explicit_backend != "sqlite" && explicit_backend != "memory" {
        FirestoreRestKvConfig::from_env()
    } else {
        None
    };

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
    } else if explicit_backend == "firestore" || explicit_backend == "kvs" || fs_cfg.is_some() {
        let cfg = fs_cfg.expect(
            "FIRESTORE_PROJECT_ID (or GOOGLE_CLOUD_PROJECT) is required for firestore backend",
        );
        let kv = Arc::new(FirestoreRestKvBackend::new(cfg).expect("init firestore kv backend"));
        let obj = s3_presign
            .clone()
            .map(|c| Arc::new(S3ObjectStore::new(c).expect("init s3 object store")));
        let mut kvs = KvRelayStore::new(kv, obj);
        if let Some(m) = inline_max_bytes {
            kvs = kvs.with_inline_envelope_max_bytes(m);
        }
        (Arc::new(kvs), "firestore".into(), true)
    } else {
        let db_path = std::env::var("DB_PATH").unwrap_or_else(|_| "/tmp/send-relay.sqlite".into());
        (
            Arc::new(SqliteRelayStore::open(&db_path).expect("open sqlite relay store")),
            "sqlite".into(),
            false,
        )
    };

    let relay_key = Arc::new(load_or_init_relay_key(store.as_ref()).await);
    let tee_provider: Option<Arc<dyn TeeAttestationProvider>> =
        match std::env::var("TEE_ATTESTATION_MODE")
            .unwrap_or_default()
            .trim()
            .to_ascii_lowercase()
            .as_str()
        {
            "mock" => Some(Arc::new(MockTeeAttestationProvider::new(
                std::env::var("TEE_IMAGE_DIGEST").ok(),
            ))),
            _ => None,
        };

    let router_opts = RouterOptions {
        storage_kind,
        immutable,
        maintenance_auth_token: std::env::var("MAINTENANCE_AUTH_TOKEN")
            .ok()
            .filter(|s| !s.trim().is_empty()),
        tee_provider,
    };

    let state = AppState {
        store: store.clone(),
        stream_hub: StreamHub::new(),
        relay_key,
        s3_presign,
        max_blob_bytes_per_key: MAX_BLOB_BYTES_PER_KEY,
        relay_public_url,
        blind_read_token: std::env::var("BLIND_READ_TOKEN").ok(),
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
