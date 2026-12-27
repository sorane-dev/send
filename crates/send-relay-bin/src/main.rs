// SPDX-License-Identifier: MIT OR Apache-2.0
use async_trait::async_trait;
use send_crypto::cose::{CoseSigner, SigningKeyPair};
use send_crypto::sigv4::S3PresignConfig;
use send_relay_bin::azure_blob_store::{AzureBlobObjectStore, AzureBlobStoreConfig};
use send_relay_bin::cosmos_kv::{CosmosKvBackend, CosmosKvConfig};
use send_relay_bin::dynamodb_kv::{DynamoDbKvBackend, DynamoDbKvConfig};
use send_relay_bin::firestore_kv::{FirestoreRestKvBackend, FirestoreRestKvConfig};
use send_relay_bin::oci_nosql_kv::{OciNoSqlKvBackend, OciNoSqlKvConfig};
use send_relay_bin::router::{
    AppState, RouterOptions, build_router_with_options, normalize_custom_storage_origin,
};
use send_relay_bin::s3_object_store::S3ObjectStore;
use send_relay_bin::sqlite_store::{SqliteComplianceStore, SqliteRelayStore};
use send_relay_bin::storage_credentials::StorageCredentialCipher;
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

fn s3_from_lookup(get: impl Fn(&str) -> Option<String>) -> Option<S3PresignConfig> {
    let endpoint = get("S3_ENDPOINT")?;
    let bucket = get("S3_BUCKET")?;
    let access_key_id = get("S3_ACCESS_KEY_ID")?;
    let secret_access_key = get("S3_SECRET_ACCESS_KEY")?;
    let region = get("S3_REGION").unwrap_or_else(|| "auto".into());
    let force_path_style = get("S3_FORCE_PATH_STYLE")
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

fn s3_from_env() -> Option<S3PresignConfig> {
    s3_from_lookup(|k| std::env::var(k).ok())
}

fn cloud_object_store_from_config(
    s3_presign: Option<&S3PresignConfig>,
    azure_cfg: Option<AzureBlobStoreConfig>,
) -> Option<Arc<CloudObjectStore>> {
    if let Some(cfg) = s3_presign {
        return Some(Arc::new(CloudObjectStore::S3(
            S3ObjectStore::new(cfg.clone()).expect("init s3 object store"),
        )));
    }
    if let Some(az_cfg) = azure_cfg {
        return Some(Arc::new(CloudObjectStore::Azure(
            AzureBlobObjectStore::new(az_cfg).expect("init azure blob object store"),
        )));
    }
    None
}

fn cloud_object_store_from_env(
    s3_presign: Option<&S3PresignConfig>,
) -> Option<Arc<CloudObjectStore>> {
    cloud_object_store_from_config(s3_presign, AzureBlobStoreConfig::from_env())
}

async fn load_or_init_relay_key_with(
    store: &dyn RelayStore,
    cs_provider: Option<&ConfidentialSpaceAttestationProvider>,
    kms_cfg: Option<GcpKmsTeeUnwrapConfig>,
    policy: &send_crypto::agility::AgilityPolicy,
    get: impl Fn(&str) -> Option<String>,
) -> SigningKeyPair {
    if let Some(kms_cfg) = kms_cfg
        && let Some(ciphertext_b64) = get("RELAY_SIGNING_KEY_CIPHERTEXT_B64")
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
        return SigningKeyPair::from_private_jwk_json(secret.expose())
            .expect("parse unwrapped relay signing key JWK");
    }
    if let Some(raw) = get("RELAY_SIGNING_KEY_JWK")
        && !raw.trim().is_empty()
    {
        return SigningKeyPair::from_private_jwk_json(&raw).expect("parse RELAY_SIGNING_KEY_JWK");
    }
    let can_sign = |alg| policy.effective_algorithm_state(alg).can_mint();
    let candidate = if can_sign("ES256") {
        SigningKeyPair::generate_es256()
    } else if can_sign("ML-DSA-65") {
        SigningKeyPair::generate_ml_dsa_65()
    } else if can_sign("ML-DSA-87") {
        SigningKeyPair::generate_ml_dsa_87()
    } else {
        panic!("no permitted relay signing algorithm");
    }
    .expect("generate candidate relay signing key");
    let candidate_json = candidate
        .to_relay_signing_key_json()
        .expect("serialize candidate relay signing key");
    let persisted = store
        .get_or_init_relay_signing_key(&candidate_json)
        .await
        .expect("persist or load relay signing key");
    SigningKeyPair::from_private_jwk_json(&persisted).expect("parse persisted relay signing key")
}

async fn load_or_init_relay_key(
    policy: &send_crypto::agility::AgilityPolicy,
    store: &dyn RelayStore,
    cs_provider: Option<&ConfidentialSpaceAttestationProvider>,
) -> SigningKeyPair {
    load_or_init_relay_key_with(
        store,
        cs_provider,
        GcpKmsTeeUnwrapConfig::from_env(),
        policy,
        |k| std::env::var(k).ok(),
    )
    .await
}

#[derive(Default)]
struct BackendConfigs {
    firestore: Option<FirestoreRestKvConfig>,
    dynamodb: Option<DynamoDbKvConfig>,
    valkey: Option<ValkeyKvConfig>,
    oci: Option<OciNoSqlKvConfig>,
    cosmos: Option<CosmosKvConfig>,
    db_path: String,
}

impl BackendConfigs {
    fn from_env() -> Self {
        Self {
            firestore: FirestoreRestKvConfig::from_env(),
            dynamodb: DynamoDbKvConfig::from_env(),
            valkey: ValkeyKvConfig::from_env(),
            oci: OciNoSqlKvConfig::from_env(),
            cosmos: CosmosKvConfig::from_env(),
            db_path: std::env::var("DB_PATH").unwrap_or_else(|_| "/tmp/send-relay.sqlite".into()),
        }
    }
}

fn build_store(
    explicit_backend_raw: &str,
    inline_max_bytes: Option<usize>,
    cloud_obj: Option<Arc<CloudObjectStore>>,
    configs: BackendConfigs,
) -> (Arc<dyn RelayStore>, String, bool) {
    let explicit_backend = explicit_backend_raw.trim().to_ascii_lowercase();
    let auto_detect = explicit_backend.is_empty() || explicit_backend == "kvs";

    if explicit_backend == "memory" {
        let kv = Arc::new(MemoryKvBackend::new());
        let obj = Arc::new(MemoryObjectStore::new());
        let mut kvs = KvRelayStore::new(kv, Some(obj));
        if let Some(m) = inline_max_bytes {
            kvs = kvs.with_inline_envelope_max_bytes(m);
        }
        (Arc::new(kvs), "memory".into(), true)
    } else if explicit_backend == "firestore" || (auto_detect && configs.firestore.is_some()) {
        let cfg = configs.firestore.expect(
            "FIRESTORE_PROJECT_ID (or GOOGLE_CLOUD_PROJECT) is required for firestore backend",
        );
        let kv = Arc::new(FirestoreRestKvBackend::new(cfg).expect("init firestore kv backend"));
        let mut kvs = KvRelayStore::new(kv, cloud_obj);
        if let Some(m) = inline_max_bytes {
            kvs = kvs.with_inline_envelope_max_bytes(m);
        }
        (Arc::new(kvs), "firestore".into(), true)
    } else if explicit_backend == "dynamodb" || (auto_detect && configs.dynamodb.is_some()) {
        let cfg = configs
            .dynamodb
            .expect("DYNAMODB_TABLE or DYNAMODB_ENDPOINT is required for dynamodb backend");
        let kv = Arc::new(DynamoDbKvBackend::new(cfg).expect("init dynamodb kv backend"));
        let mut kvs = KvRelayStore::new(kv, cloud_obj);
        if let Some(m) = inline_max_bytes {
            kvs = kvs.with_inline_envelope_max_bytes(m);
        }
        (Arc::new(kvs), "dynamodb".into(), true)
    } else if explicit_backend == "valkey"
        || explicit_backend == "redis"
        || (auto_detect && configs.valkey.is_some())
    {
        let cfg = configs
            .valkey
            .expect("VALKEY_URL (or REDIS_URL) is required for valkey backend");
        let kv = Arc::new(ValkeyKvBackend::new(cfg).expect("init valkey kv backend"));
        let mut kvs = KvRelayStore::new(kv, cloud_obj);
        if let Some(m) = inline_max_bytes {
            kvs = kvs.with_inline_envelope_max_bytes(m);
        }
        (Arc::new(kvs), "valkey".into(), true)
    } else if explicit_backend == "oci"
        || explicit_backend == "oci-nosql"
        || (auto_detect && configs.oci.is_some())
    {
        let cfg = configs.oci.expect(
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
        || (auto_detect && configs.cosmos.is_some())
    {
        let cfg = configs
            .cosmos
            .expect("COSMOS_ENDPOINT is required for cosmos backend");
        let kv = Arc::new(CosmosKvBackend::new(cfg).expect("init cosmos kv backend"));
        let mut kvs = KvRelayStore::new(kv, cloud_obj);
        if let Some(m) = inline_max_bytes {
            kvs = kvs.with_inline_envelope_max_bytes(m);
        }
        (Arc::new(kvs), "cosmos".into(), true)
    } else {
        (
            Arc::new(SqliteRelayStore::open(&configs.db_path).expect("open sqlite relay store")),
            "sqlite".into(),
            false,
        )
    }
}

struct ParsedServerConfig {
    port: u16,
    relay_public_url: String,
    inline_max_bytes: Option<usize>,
    explicit_backend: String,
    tee_mode: String,
    tee_image_digest: Option<String>,
    maintenance_auth_token: Option<String>,
    admin_auth_token: Option<String>,
    access_log_enc_key: Option<String>,
    audit_public_jwk: Option<send_types::PublicJwk>,
    agility_policy: send_crypto::agility::AgilityPolicy,
    audit_profile: &'static str,
    appeal_url: Option<String>,
    allow_public_submit: bool,
    compliance_db_path: Option<String>,
    tenant_auth_tokens: std::collections::HashMap<String, String>,
    trusted_issuer_jwks: std::collections::HashMap<String, Vec<send_types::PublicJwk>>,
    allowed_git_hosts: std::collections::HashSet<String>,
    rate_limit_per_min: u32,
    trust_proxy: bool,
    organization_policy: send_relay_bin::org_alias::OrganizationPolicy,
    ssf: Option<send_relay_bin::signals::Receiver>,
    oidc_keys: send_relay_bin::signals::Issuers,
    oidc_audience: Option<String>,
    oidc_issuers: std::collections::HashMap<String, Vec<String>>,
    blind_read_token: Option<String>,
    notification_hosts: std::collections::HashSet<String>,
    custom_storage_cipher: Option<Arc<StorageCredentialCipher>>,
    custom_storage_origins: std::collections::HashSet<String>,
    static_site_dir: Option<std::path::PathBuf>,
}

fn parse_server_config(get: impl Fn(&str) -> Option<String>) -> ParsedServerConfig {
    let port: u16 = get("PORT").and_then(|s| s.parse().ok()).unwrap_or(8080);
    let relay_public_url = get("RELAY_PUBLIC_URL")
        .unwrap_or_else(|| format!("http://127.0.0.1:{port}/api/delivery/v1"));
    let inline_max_bytes = get("KVS_INLINE_ENVELOPE_MAX_BYTES").and_then(|s| s.parse().ok());
    let explicit_backend = get("STORAGE_BACKEND")
        .unwrap_or_default()
        .trim()
        .to_ascii_lowercase();
    let tee_mode = get("TEE_ATTESTATION_MODE")
        .unwrap_or_default()
        .trim()
        .to_ascii_lowercase();
    let tee_image_digest = get("TEE_IMAGE_DIGEST");

    let tenant_auth_tokens = get("DELIVERY_TENANT_AUTH_TOKENS")
        .and_then(|raw| serde_json::from_str(&raw).ok())
        .unwrap_or_default();
    let oidc_keys = get("VC_TRUSTED_ISSUER_JWKS")
        .filter(|s| !s.trim().is_empty())
        .map(|raw| {
            send_relay_bin::signals::issuer_keys(&raw).expect("invalid VC_TRUSTED_ISSUER_JWKS")
        })
        .unwrap_or_default();
    let trusted_issuer_jwks = oidc_keys
        .iter()
        .map(|(iss, keys)| {
            (
                iss.clone(),
                keys.iter()
                    .filter(|k| {
                        k.get("use").is_none_or(|u| u == "sig")
                            && (k["kty"] == "AKP" || k.get("alg").is_none_or(|a| a == "ES256"))
                    })
                    .filter_map(|k| serde_json::from_value(k.clone()).ok())
                    .collect(),
            )
        })
        .collect();
    let ssf = get("DELIVERY_SSF_RECEIVER")
        .filter(|s| !s.trim().is_empty())
        .map(|raw| {
            send_relay_bin::signals::Receiver::parse(&raw).expect("invalid DELIVERY_SSF_RECEIVER")
        });
    let mut allowed_git_hosts: std::collections::HashSet<String> = ["github.com", "gitlab.com"]
        .into_iter()
        .map(String::from)
        .collect();
    if let Some(extra_hosts) = get("DELIVERY_GIT_HOSTS") {
        for host in extra_hosts
            .split(',')
            .map(str::trim)
            .filter(|h| !h.is_empty())
        {
            allowed_git_hosts.insert(host.trim_end_matches('.').to_ascii_lowercase());
        }
    }
    let rate_limit_per_min = get("RATE_LIMIT_PER_MIN")
        .and_then(|s| s.parse().ok())
        .filter(|&v| v > 0)
        .unwrap_or(120);
    let trust_proxy = get("TRUST_PROXY")
        .map(|v| matches!(v.trim().to_ascii_lowercase().as_str(), "1" | "true" | "yes"))
        .unwrap_or(false);
    let oidc_audience = get("OIDC_AUDIENCE")
        .map(|s| s.trim().to_owned())
        .filter(|s| !s.is_empty());
    let oidc_issuers = get("OIDC_TRUSTED_ISSUERS")
        .and_then(|value| serde_json::from_str(&value).ok())
        .unwrap_or_default();
    let maintenance_auth_token = get("MAINTENANCE_AUTH_TOKEN").filter(|s| !s.trim().is_empty());
    let admin_auth_token = get("ADMIN_AUTH_TOKEN").filter(|s| !s.trim().is_empty());
    let access_log_enc_key = get("ACCESS_LOG_ENC_KEY").filter(|s| !s.trim().is_empty());
    let audit_public_jwk = get("DELIVERY_AUDIT_PUBLIC_KEY_JWK")
        .filter(|s| !s.trim().is_empty())
        .map(|raw| {
            send_relay_core::compliance::parse_audit_public_jwk(&raw)
                .expect("invalid DELIVERY_AUDIT_PUBLIC_KEY_JWK")
        });
    let policy_spec = get("DELIVERY_AGILITY_POLICY").filter(|s| !s.trim().is_empty());
    let audit_profile = match policy_spec
        .as_deref()
        .unwrap_or("default")
        .trim()
        .to_ascii_lowercase()
        .as_str()
    {
        "default" | "compat-default" => "compat-default",
        "gov-pqc-2027" => "gov-pqc-2027",
        "cnsa-2.0" | "cnsa2" => "cnsa-2.0",
        "es256-verify-only" => "es256-verify-only",
        "sha2-kill-switch" => "sha2-kill-switch",
        "sha2-verify-only" => "sha2-verify-only",
        "aes-kill-switch" => "aes-kill-switch",
        _ => "custom",
    };
    let agility_policy = policy_spec
        .map(|raw| {
            send_crypto::agility::AgilityPolicy::parse(&raw)
                .expect("invalid DELIVERY_AGILITY_POLICY")
        })
        .unwrap_or_default();
    let appeal_url = get("LEGAL_APPEAL_URL").filter(|s| !s.trim().is_empty());
    let allow_public_submit = get("RELAY_ALLOW_PUBLIC_SUBMIT")
        .map(|v| !matches!(v.trim().to_ascii_lowercase().as_str(), "0" | "false" | "no"))
        .unwrap_or(true);
    let compliance_db_path = get("COMPLIANCE_DB_PATH")
        .filter(|s| !s.trim().is_empty())
        .or_else(|| get("DB_PATH").filter(|s| !s.trim().is_empty()));
    let blind_read_token = get("DELIVERY_BLIND_READ_TOKEN")
        .filter(|s| !s.trim().is_empty())
        .or_else(|| get("BLIND_READ_TOKEN").filter(|s| !s.trim().is_empty()));
    let notification_hosts = get("DELIVERY_NOTIFICATION_HOSTS")
        .unwrap_or_default()
        .split(',')
        .map(str::trim)
        .filter(|host| !host.is_empty())
        .map(str::to_ascii_lowercase)
        .collect();
    let custom_storage_cipher = get("S3_CUSTOM_STORAGE_KEY").map(|encoded| {
        Arc::new(
            StorageCredentialCipher::from_base64url(&encoded)
                .expect("S3_CUSTOM_STORAGE_KEY must be a base64url-encoded 32-byte key"),
        )
    });
    let custom_storage_origins = get("S3_CUSTOM_ENDPOINTS")
        .unwrap_or_default()
        .split(',')
        .map(str::trim)
        .filter(|origin| !origin.is_empty())
        .map(|origin| {
            normalize_custom_storage_origin(origin).expect(
                "S3_CUSTOM_ENDPOINTS entries must be HTTPS origins without paths or query strings",
            )
        })
        .collect();

    ParsedServerConfig {
        port,
        relay_public_url,
        inline_max_bytes,
        explicit_backend,
        tee_mode,
        tee_image_digest,
        maintenance_auth_token,
        admin_auth_token,
        access_log_enc_key,
        audit_public_jwk,
        agility_policy,
        audit_profile,
        appeal_url,
        allow_public_submit,
        compliance_db_path,
        tenant_auth_tokens,
        trusted_issuer_jwks,
        allowed_git_hosts,
        rate_limit_per_min,
        trust_proxy,
        organization_policy: send_relay_bin::org_alias::OrganizationPolicy::from_env(&get)
            .expect("invalid organization authorization configuration"),
        oidc_keys,
        ssf,
        oidc_audience,
        oidc_issuers,
        blind_read_token,
        notification_hosts,
        custom_storage_cipher,
        custom_storage_origins,
        static_site_dir: get("STATIC_SITE_DIR")
            .map(|s| s.trim().to_string())
            .filter(|s| !s.is_empty())
            .map(std::path::PathBuf::from),
    }
}

fn build_tee_providers(
    tee_mode: &str,
    tee_image_digest: Option<String>,
    cs_config: ConfidentialSpaceConfig,
) -> (
    Option<Arc<ConfidentialSpaceAttestationProvider>>,
    Option<Arc<dyn TeeAttestationProvider>>,
) {
    let cs_provider = if tee_mode == "confidential-space" || tee_mode == "confidential_space" {
        Some(Arc::new(
            ConfidentialSpaceAttestationProvider::new(cs_config)
                .expect("init Confidential Space attestation provider"),
        ))
    } else {
        None
    };
    let tee_provider: Option<Arc<dyn TeeAttestationProvider>> = if let Some(ref cs) = cs_provider {
        Some(cs.clone())
    } else if tee_mode == "mock" {
        Some(Arc::new(MockTeeAttestationProvider::new(tee_image_digest)))
    } else {
        None
    };
    (cs_provider, tee_provider)
}

fn build_app_state_and_options(
    cfg: ParsedServerConfig,
    store: Arc<dyn RelayStore>,
    storage_kind: String,
    immutable: bool,
    relay_key: Arc<SigningKeyPair>,
    s3_presign: Option<S3PresignConfig>,
    tee_provider: Option<Arc<dyn TeeAttestationProvider>>,
) -> (AppState, RouterOptions) {
    let default_opts = RouterOptions::default();
    let compliance: Arc<dyn send_relay_core::compliance::ComplianceStore> =
        if let Some(ref path) = cfg.compliance_db_path {
            Arc::new(SqliteComplianceStore::open(path).expect("open sqlite compliance store"))
        } else {
            default_opts.compliance
        };
    let router_opts = RouterOptions {
        storage_kind,
        immutable,
        maintenance_auth_token: cfg.maintenance_auth_token,
        admin_auth_token: cfg.admin_auth_token,
        access_log_enc_key: cfg.access_log_enc_key,
        audit_public_jwk: cfg.audit_public_jwk,
        agility_policy: cfg.agility_policy,
        audit_profile: cfg.audit_profile,
        appeal_url: cfg.appeal_url,
        allow_public_submit: cfg.allow_public_submit,
        compliance,
        tee_provider,
        tenant_auth_tokens: cfg.tenant_auth_tokens,
        trusted_issuer_jwks: cfg.trusted_issuer_jwks,
        allowed_git_hosts: cfg.allowed_git_hosts,
        organization_policy: cfg.organization_policy,
        oidc_keys: cfg.oidc_keys,
        ssf: cfg.ssf,
        oidc_audience: cfg.oidc_audience,
        oidc_issuers: cfg.oidc_issuers,
        rate_limit_per_min: cfg.rate_limit_per_min,
        trust_proxy: cfg.trust_proxy,
        custom_storage_cipher: cfg.custom_storage_cipher,
        custom_storage_origins: cfg.custom_storage_origins,
        static_site_dir: cfg.static_site_dir,
        ..default_opts
    };
    let state = AppState {
        store,
        stream_hub: StreamHub::new(),
        relay_key,
        s3_presign,
        max_blob_bytes_per_key: MAX_BLOB_BYTES_PER_KEY,
        relay_public_url: cfg.relay_public_url,
        blind_read_token: cfg.blind_read_token,
        notification_hosts: cfg.notification_hosts,
    };
    (state, router_opts)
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
    let cfg = parse_server_config(|k| std::env::var(k).ok());
    let s3_presign = s3_from_env();
    let cloud_obj = cloud_object_store_from_env(s3_presign.as_ref());
    let backends = BackendConfigs::from_env();
    let audit_path = backends.db_path.clone();
    let (store, storage_kind, immutable) = build_store(
        &cfg.explicit_backend,
        cfg.inline_max_bytes,
        cloud_obj,
        backends,
    );
    let (cs_provider, tee_provider) = build_tee_providers(
        &cfg.tee_mode,
        cfg.tee_image_digest.clone(),
        ConfidentialSpaceConfig::from_env(),
    );
    let relay_key = Arc::new(
        load_or_init_relay_key(&cfg.agility_policy, store.as_ref(), cs_provider.as_deref()).await,
    );
    assert!(
        cfg.agility_policy
            .effective_algorithm_state(relay_key.alg_name())
            .can_mint(),
        "relay signing key incompatible with policy; provision a permitted key before startup"
    );
    let port = cfg.port;
    let (state, mut router_opts) = build_app_state_and_options(
        cfg,
        store,
        storage_kind,
        immutable,
        relay_key,
        s3_presign,
        tee_provider,
    );

    if router_opts.storage_kind == "sqlite" {
        let journal = send_relay_bin::sqlite_store::SqliteAuditJournal::open(&audit_path)
            .expect("open crypto audit journal");
        router_opts.audit_log =
            Arc::new(send_relay_core::audit::CryptoAuditLog::persistent(journal));
    }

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
    axum::serve(
        listener,
        build_router_with_options(state, router_opts)
            .into_make_service_with_connect_info::<SocketAddr>(),
    )
    .with_graceful_shutdown(shutdown_signal())
    .await
    .expect("serve axum");
}

#[cfg(test)]
mod tests {
    use super::*;
    use axum::body::Bytes;
    use axum::extract::State as AxState;
    use axum::http::{Method, StatusCode, Uri};
    use axum::response::IntoResponse;
    use std::collections::HashMap;
    use std::sync::Mutex;

    #[test]
    fn s3_from_lookup_parses_defaults_and_overrides() {
        assert!(s3_from_lookup(|_| None).is_none());
        let cfg = s3_from_lookup(|k| match k {
            "S3_ENDPOINT" => Some("https://s3.example.jp".into()),
            "S3_BUCKET" => Some("blobs".into()),
            "S3_ACCESS_KEY_ID" => Some("AK".into()),
            "S3_SECRET_ACCESS_KEY" => Some("SK".into()),
            _ => None,
        })
        .unwrap();
        assert_eq!(cfg.region, "auto");
        assert!(cfg.force_path_style);

        let cfg2 = s3_from_lookup(|k| match k {
            "S3_ENDPOINT" => Some("https://s3.example.jp".into()),
            "S3_BUCKET" => Some("blobs".into()),
            "S3_ACCESS_KEY_ID" => Some("AK".into()),
            "S3_SECRET_ACCESS_KEY" => Some("SK".into()),
            "S3_REGION" => Some("ap-northeast-1".into()),
            "S3_FORCE_PATH_STYLE" => Some("FALSE".into()),
            _ => None,
        })
        .unwrap();
        assert_eq!(cfg2.region, "ap-northeast-1");
        assert!(!cfg2.force_path_style);
    }

    #[test]
    fn parse_server_config_handles_defaults_and_all_overrides() {
        let def = parse_server_config(|_| None);
        assert_eq!(def.port, 8080);
        assert_eq!(
            def.relay_public_url,
            "http://127.0.0.1:8080/api/delivery/v1"
        );
        assert_eq!(def.rate_limit_per_min, 120);
        assert!(!def.trust_proxy);
        assert!(def.allowed_git_hosts.contains("github.com"));
        assert!(def.allowed_git_hosts.contains("gitlab.com"));
        assert!(def.blind_read_token.is_none());
        assert!(def.notification_hosts.is_empty());
        assert!(def.custom_storage_cipher.is_none());
        assert!(def.custom_storage_origins.is_empty());

        let custom = parse_server_config(|k| match k {
            "PORT" => Some("9090".into()),
            "RELAY_PUBLIC_URL" => Some("https://relay.sorane.jp/api/delivery/v1".into()),
            "KVS_INLINE_ENVELOPE_MAX_BYTES" => Some("4096".into()),
            "STORAGE_BACKEND" => Some(" Memory ".into()),
            "TEE_ATTESTATION_MODE" => Some(" MOCK ".into()),
            "TEE_IMAGE_DIGEST" => Some("sha256:abc".into()),
            "DELIVERY_TENANT_AUTH_TOKENS" => Some(r#"{"t1":"sec1"}"#.into()),
            "VC_TRUSTED_ISSUER_JWKS" => Some(r#"{}"#.into()),
            "DELIVERY_GIT_HOSTS" => Some("git.corp.jp., , code.example.jp".into()),
            "RATE_LIMIT_PER_MIN" => Some("45".into()),
            "TRUST_PROXY" => Some("true".into()),
            "OIDC_AUDIENCE" => Some("  my-aud  ".into()),
            "MAINTENANCE_AUTH_TOKEN" => Some("maint-tok".into()),
            "BLIND_READ_TOKEN" => Some("fallback-blind".into()),
            "DELIVERY_NOTIFICATION_HOSTS" => Some("Hooks.Example.JP, , web.example.jp".into()),
            "S3_CUSTOM_STORAGE_KEY" => Some("AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA".into()),
            "S3_CUSTOM_ENDPOINTS" => Some("https://s3.example.jp, https://r2.example.jp/".into()),
            _ => None,
        });
        assert_eq!(custom.port, 9090);
        assert_eq!(
            custom.relay_public_url,
            "https://relay.sorane.jp/api/delivery/v1"
        );
        assert_eq!(custom.inline_max_bytes, Some(4096));
        assert_eq!(custom.explicit_backend, "memory");
        assert_eq!(custom.tee_mode, "mock");
        assert_eq!(custom.tee_image_digest.as_deref(), Some("sha256:abc"));
        assert_eq!(
            custom.tenant_auth_tokens.get("t1").map(String::as_str),
            Some("sec1")
        );
        assert!(custom.allowed_git_hosts.contains("git.corp.jp"));
        assert!(custom.allowed_git_hosts.contains("code.example.jp"));
        assert_eq!(custom.rate_limit_per_min, 45);
        assert!(custom.trust_proxy);
        assert_eq!(custom.oidc_audience.as_deref(), Some("my-aud"));
        assert_eq!(custom.maintenance_auth_token.as_deref(), Some("maint-tok"));
        assert_eq!(custom.blind_read_token.as_deref(), Some("fallback-blind"));
        assert!(custom.notification_hosts.contains("hooks.example.jp"));
        assert!(custom.notification_hosts.contains("web.example.jp"));
        assert!(custom.custom_storage_cipher.is_some());
        assert!(
            custom
                .custom_storage_origins
                .contains("https://s3.example.jp")
        );
        assert!(
            custom
                .custom_storage_origins
                .contains("https://r2.example.jp")
        );

        // Zero rate limit falls back to 120; DELIVERY_BLIND_READ_TOKEN takes precedence
        let prec = parse_server_config(|k| match k {
            "RATE_LIMIT_PER_MIN" => Some("0".into()),
            "TRUST_PROXY" => Some("1".into()),
            "DELIVERY_BLIND_READ_TOKEN" => Some("primary-blind".into()),
            "BLIND_READ_TOKEN" => Some("secondary-blind".into()),
            _ => None,
        });
        assert_eq!(prec.rate_limit_per_min, 120);
        assert!(prec.trust_proxy);
        assert_eq!(prec.blind_read_token.as_deref(), Some("primary-blind"));
    }

    #[test]
    fn build_store_selects_every_supported_backend() {
        // 1. memory
        let (_, kind, imm) = build_store("memory", Some(512), None, BackendConfigs::default());
        assert_eq!((kind.as_str(), imm), ("memory", true));

        // 2. firestore (auto-detect & explicit)
        let fs_cfg = FirestoreRestKvConfig {
            project_id: "proj".into(),
            database_id: "(default)".into(),
            collection: "sdd_kv".into(),
            api_base_url: "http://127.0.0.1:8081".into(),
            static_token: Some("tok".into()),
            metadata_token_url: "http://127.0.0.1:8081/token".into(),
        };
        let (_, kind, imm) = build_store(
            "",
            Some(512),
            None,
            BackendConfigs {
                firestore: Some(fs_cfg),
                ..BackendConfigs::default()
            },
        );
        assert_eq!((kind.as_str(), imm), ("firestore", true));

        // 3. dynamodb
        let ddb_cfg = DynamoDbKvConfig {
            table_name: "sdd_kv".into(),
            region: "us-east-1".into(),
            endpoint: "http://127.0.0.1:8000".into(),
            static_credentials: None,
            container_credentials_uri: None,
            container_auth_token: None,
        };
        let (_, kind, imm) = build_store(
            "dynamodb",
            Some(512),
            None,
            BackendConfigs {
                dynamodb: Some(ddb_cfg),
                ..BackendConfigs::default()
            },
        );
        assert_eq!((kind.as_str(), imm), ("dynamodb", true));

        // 4. valkey / redis
        let vk_cfg = ValkeyKvConfig {
            url: "valkey://127.0.0.1:6379".into(),
            username: None,
            password: None,
            key_prefix: "sdd:".into(),
            ca_cert_pem: None,
        };
        let (_, kind, imm) = build_store(
            "redis",
            Some(512),
            None,
            BackendConfigs {
                valkey: Some(vk_cfg),
                ..BackendConfigs::default()
            },
        );
        assert_eq!((kind.as_str(), imm), ("valkey", true));

        // 5. oci / oci-nosql
        let oci_cfg = OciNoSqlKvConfig {
            endpoint: "http://127.0.0.1:8082".into(),
            compartment_id: "ocid1.compartment.test".into(),
            table_name: "sdd_kv".into(),
            rsa_auth: None,
            auth_token: Some("tok".into()),
        };
        let (_, kind, imm) = build_store(
            "oci-nosql",
            Some(512),
            None,
            BackendConfigs {
                oci: Some(oci_cfg),
                ..BackendConfigs::default()
            },
        );
        assert_eq!((kind.as_str(), imm), ("oci", true));

        // 6. cosmos / cosmosdb
        let cos_cfg = CosmosKvConfig {
            endpoint: "http://127.0.0.1:8083".into(),
            database_id: "sdd".into(),
            container_id: "sdd_kv".into(),
            master_key: None,
            aad_token: Some("tok".into()),
        };
        let (_, kind, imm) = build_store(
            "cosmosdb",
            Some(512),
            None,
            BackendConfigs {
                cosmos: Some(cos_cfg),
                ..BackendConfigs::default()
            },
        );
        assert_eq!((kind.as_str(), imm), ("cosmos", true));

        // 7. default sqlite fallback
        let (_, kind, imm) = build_store(
            "",
            None,
            None,
            BackendConfigs {
                db_path: ":memory:".into(),
                ..BackendConfigs::default()
            },
        );
        assert_eq!((kind.as_str(), imm), ("sqlite", false));
    }

    #[tokio::test]
    async fn cloud_object_store_s3_and_azure_delegation_and_relay_key_init() {
        type ObjMap = Arc<Mutex<HashMap<String, Vec<u8>>>>;
        let map: ObjMap = Arc::new(Mutex::new(HashMap::new()));
        let app = axum::Router::new()
            .fallback(
                |AxState(m): AxState<ObjMap>, method: Method, uri: Uri, body: Bytes| async move {
                    let key = uri.path().to_owned();
                    let mut g = m.lock().unwrap();
                    match method {
                        Method::PUT => {
                            g.insert(key, body.to_vec());
                            StatusCode::CREATED.into_response()
                        }
                        Method::GET => match g.get(&key) {
                            Some(b) => (StatusCode::OK, b.clone()).into_response(),
                            None => StatusCode::NOT_FOUND.into_response(),
                        },
                        Method::DELETE => match g.remove(&key) {
                            Some(_) => StatusCode::ACCEPTED.into_response(),
                            None => StatusCode::NOT_FOUND.into_response(),
                        },
                        _ => StatusCode::METHOD_NOT_ALLOWED.into_response(),
                    }
                },
            )
            .with_state(map);
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        tokio::spawn(async move {
            let _ = axum::serve(listener, app).await;
        });

        assert!(cloud_object_store_from_config(None, None).is_none());

        // S3 variant delegation
        let s3_cfg = S3PresignConfig {
            endpoint: format!("http://{addr}"),
            region: "us-east-1".into(),
            bucket: "bkt".into(),
            access_key_id: "AK".into(),
            secret_access_key: "SK".into(),
            force_path_style: true,
        };
        let s3_obj = cloud_object_store_from_config(Some(&s3_cfg), None).unwrap();
        s3_obj.put("k/s3", b"hello-s3".to_vec()).await.unwrap();
        assert_eq!(
            s3_obj.get("k/s3").await.unwrap().as_deref(),
            Some(b"hello-s3".as_slice())
        );
        assert!(s3_obj.delete("k/s3").await.unwrap());

        // Azure variant delegation (SAS token avoids shared-key base64 decoding)
        let az_cfg = AzureBlobStoreConfig {
            endpoint: format!("http://{addr}"),
            container: "cont".into(),
            account_name: Some("acct".into()),
            account_key: None,
            sas_token: Some("sv=2022-11-02&sig=test".into()),
        };
        let az_obj = cloud_object_store_from_config(None, Some(az_cfg)).unwrap();
        az_obj.put("k/az", b"hello-az".to_vec()).await.unwrap();
        assert_eq!(
            az_obj.get("k/az").await.unwrap().as_deref(),
            Some(b"hello-az".as_slice())
        );
        assert!(az_obj.delete("k/az").await.unwrap());

        // load_or_init_relay_key_with: env JWK path (ES256 & ML-DSA-87) + store persistence path
        let store = SqliteRelayStore::open(":memory:").unwrap();
        let preset = SigningKeyPair::generate_es256().unwrap();
        let preset_json = preset.to_relay_signing_key_json().unwrap();
        let loaded_env =
            load_or_init_relay_key_with(&store, None, None, &Default::default(), |k| {
                (k == "RELAY_SIGNING_KEY_JWK").then(|| preset_json.clone())
            })
            .await;
        assert_eq!(loaded_env.did(), preset.did());

        let preset_pqc = SigningKeyPair::generate_ml_dsa_87().unwrap();
        let preset_pqc_json = preset_pqc.to_relay_signing_key_json().unwrap();
        let loaded_pqc =
            load_or_init_relay_key_with(&store, None, None, &Default::default(), |k| {
                (k == "RELAY_SIGNING_KEY_JWK").then(|| preset_pqc_json.clone())
            })
            .await;
        assert_eq!(loaded_pqc.did(), preset_pqc.did());
        assert_eq!(loaded_pqc.alg_name(), "ML-DSA-87");

        let k1 =
            load_or_init_relay_key_with(&store, None, None, &Default::default(), |_| None).await;
        let k2 =
            load_or_init_relay_key_with(&store, None, None, &Default::default(), |_| None).await;
        assert_eq!(k1.did(), k2.did());

        // TEE provider builder & AppState/RouterOptions assembly
        let (cs_none, tee_none) =
            build_tee_providers("", None, ConfidentialSpaceConfig::from_env());
        assert!(cs_none.is_none());
        assert!(tee_none.is_none());

        let (cs_mock, tee_mock) = build_tee_providers(
            "mock",
            Some("sha256:test".into()),
            ConfidentialSpaceConfig::from_env(),
        );
        assert!(cs_mock.is_none());
        assert!(tee_mock.is_some());

        let (cs_some, tee_cs) = build_tee_providers(
            "confidential-space",
            None,
            ConfidentialSpaceConfig::from_env(),
        );
        assert!(cs_some.is_some());
        assert!(tee_cs.is_some());

        let cfg = parse_server_config(|_| None);
        let (st, opts) = build_app_state_and_options(
            cfg,
            Arc::new(store),
            "sqlite".into(),
            false,
            Arc::new(k1),
            Some(s3_cfg),
            tee_mock,
        );
        assert_eq!(opts.storage_kind, "sqlite");
        assert!(!opts.immutable);
        assert!(st.s3_presign.is_some());
        let _router = build_router_with_options(st, opts);
    }
}
