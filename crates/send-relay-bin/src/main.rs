// SPDX-License-Identifier: MIT OR Apache-2.0
mod router;
mod sqlite_store;

use router::{AppState, build_router};
use send_crypto::cose::Es256SigningKeyPair;
use send_crypto::sigv4::S3PresignConfig;
use send_relay_core::store::MAX_BLOB_BYTES_PER_KEY;
use send_relay_core::stream::StreamHub;
use sqlite_store::SqliteRelayStore;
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

#[tokio::main]
async fn main() {
    let port: u16 = std::env::var("PORT")
        .ok()
        .and_then(|s| s.parse().ok())
        .unwrap_or(8080);
    let db_path = std::env::var("DB_PATH").unwrap_or_else(|_| "/tmp/send-relay.sqlite".into());
    let relay_public_url = std::env::var("RELAY_PUBLIC_URL")
        .unwrap_or_else(|_| format!("http://127.0.0.1:{port}/api/delivery/v1"));

    let store = Arc::new(SqliteRelayStore::open(&db_path).expect("open sqlite relay store"));
    let relay_key = Arc::new(Es256SigningKeyPair::generate().expect("generate relay signing key"));

    let state = AppState {
        store,
        stream_hub: StreamHub::new(),
        relay_key,
        s3_presign: s3_from_env(),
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

    let addr = SocketAddr::from(([0, 0, 0, 0], port));
    let listener = tokio::net::TcpListener::bind(addr)
        .await
        .expect("bind TCP port");
    axum::serve(listener, build_router(state))
        .await
        .expect("serve axum");
}
