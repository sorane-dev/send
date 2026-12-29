use super::*;
use crate::sqlite_store::SqliteRelayStore;
use axum::body::Body;
use axum::http::Request;
use http_body_util::BodyExt;
use send_crypto::cose::{
    EncryptionPrivateKey, Es256SigningKeyPair, open_delivery_envelope, seal_delivery_envelope,
    sign_cose_sign1, sign_key_succession, sign_manifest,
};
use send_types::{DeliveryBody, DeliveryPayload, ManifestEncryptionKey, RelayEndpoint};
use tower::ServiceExt;

async fn call_json(app: &Router, req: Request<Body>) -> (StatusCode, serde_json::Value) {
    let res = app.clone().oneshot(req).await.unwrap();
    let status = res.status();
    let bytes = res.into_body().collect().await.unwrap().to_bytes();
    let json = serde_json::from_slice(&bytes).unwrap_or(serde_json::Value::Null);
    (status, json)
}

fn storage_router_options() -> RouterOptions {
    RouterOptions {
        custom_storage_cipher: Some(Arc::new(StorageCredentialCipher::for_tests())),
        custom_storage_origins: ["https://s3.example.jp".into()].into_iter().collect(),
        ..RouterOptions::default()
    }
}

async fn auth_headers(app: &Router, kp: &Es256SigningKeyPair) -> Vec<(&'static str, String)> {
    let bucket = key_hash_from_did(&kp.did).unwrap();
    let (st, ch) = call_json(
        app,
        Request::builder()
            .method("GET")
            .uri(format!(
                "/api/delivery/v1/challenge?recipient_bucket={bucket}"
            ))
            .body(Body::empty())
            .unwrap(),
    )
    .await;
    assert_eq!(st, StatusCode::OK);
    let nonce = ch["nonce"].as_str().unwrap();
    let payload = format!("{nonce}:{bucket}");
    let sig = sign_cose_sign1(
        payload.as_bytes(),
        kp,
        &format!("{}#root", kp.did),
        &[],
        vec![],
    )
    .unwrap();
    vec![
        ("x-delivery-did", kp.did.as_str().to_owned()),
        ("x-delivery-nonce", nonce.to_owned()),
        ("x-delivery-sig", Base64UrlUnpadded::encode_string(&sig)),
    ]
}

async fn spawn_mock_s3_server() -> String {
    use axum::extract::RawQuery;
    let s3_router = Router::new().fallback(|method: Method, RawQuery(q): RawQuery| async move {
        let query = q.unwrap_or_default();
        if method == Method::POST && query.contains("uploads") {
            return (
                StatusCode::OK,
                "<InitiateMultipartUploadResult><UploadId>up_mock_123</UploadId></InitiateMultipartUploadResult>",
            )
                .into_response();
        }
        if method == Method::POST && query.contains("uploadId=") {
            return (
                StatusCode::OK,
                "<CompleteMultipartUploadResult><ETag>\"etag-final\"</ETag></CompleteMultipartUploadResult>",
            )
                .into_response();
        }
        if method == Method::DELETE {
            return StatusCode::NO_CONTENT.into_response();
        }
        StatusCode::OK.into_response()
    });
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    tokio::spawn(async move {
        let _ = axum::serve(listener, s3_router).await;
    });
    format!("http://{addr}")
}

fn make_test_es256_jwt(
    kp: &Es256SigningKeyPair,
    header: serde_json::Value,
    payload: serde_json::Value,
) -> String {
    let h = Base64UrlUnpadded::encode_string(&serde_json::to_vec(&header).unwrap());
    let p = Base64UrlUnpadded::encode_string(&serde_json::to_vec(&payload).unwrap());
    let input = format!("{h}.{p}");
    let sig = kp.sign(input.as_bytes()).unwrap();
    format!("{input}.{}", Base64UrlUnpadded::encode_string(&sig))
}

fn make_test_sd_jwt(
    issuer: &Es256SigningKeyPair,
    holder: &Es256SigningKeyPair,
    mut claims: serde_json::Map<String, serde_json::Value>,
    disclosures: &[(&str, &str, serde_json::Value)],
    aud: &str,
    nonce: &str,
    now_sec: u64,
) -> String {
    let mut raw_discs = Vec::new();
    let mut digests = Vec::new();
    for (salt, name, val) in disclosures {
        let raw = Base64UrlUnpadded::encode_string(
            &serde_json::to_vec(&serde_json::json!([salt, name, val])).unwrap(),
        );
        let digest = Base64UrlUnpadded::encode_string(&Sha256::digest(raw.as_bytes()));
        raw_discs.push(raw);
        digests.push(serde_json::Value::String(digest));
    }
    if !digests.is_empty() {
        claims.insert("_sd".into(), serde_json::Value::Array(digests));
    }
    claims.insert(
        "cnf".into(),
        serde_json::json!({ "jwk": holder.public_jwk }),
    );
    let issuer_jwt = make_test_es256_jwt(
        issuer,
        serde_json::json!({ "alg": "ES256", "typ": "vc+sd-jwt" }),
        serde_json::Value::Object(claims),
    );
    let mut prefix = format!("{issuer_jwt}~");
    for d in &raw_discs {
        prefix.push_str(d);
        prefix.push('~');
    }
    let sd_hash = Base64UrlUnpadded::encode_string(&Sha256::digest(prefix.as_bytes()));
    let kb_jwt = make_test_es256_jwt(
        holder,
        serde_json::json!({ "alg": "ES256", "typ": "kb+jwt" }),
        serde_json::json!({
            "aud": aud,
            "iat": now_sec,
            "nonce": nonce,
            "sd_hash": sd_hash,
        }),
    );
    format!("{prefix}{kb_jwt}")
}

fn make_signed_manifest(
    kp: &Es256SigningKeyPair,
    seq: u64,
    signing_keys: Vec<send_types::ManifestSigningKey>,
    successor: Option<KeySuccessionCert>,
    submission_policy: Option<send_types::SubmissionPolicy>,
) -> EndpointManifest {
    let now_sec = now_ms() / 1000;
    let enc = EncryptionPrivateKey::generate_xwing("#enc-1");
    sign_manifest(
        EndpointManifest {
            schema: "sorane.delivery.manifest.v2".into(),
            subject_did: kp.did.clone(),
            seq,
            updated_at: now_sec,
            expires_at: now_sec + 3600,
            encryption_keys: vec![ManifestEncryptionKey {
                id: enc.id().into(),
                alg: enc.alg_name().into(),
                status: None,
                decrypt_only_until: None,
                holder_label: None,
                role: None,
                public_key_jwk: enc.public_jwk().clone(),
            }],
            signing_keys,
            successor,
            submission_policy,
            crypto_capabilities: None,
            relays: vec![RelayEndpoint {
                priority: 1,
                url: "https://relay.example.jp/api/delivery/v1".into(),
                provider: "custom".into(),
            }],
            proof: None,
        },
        kp,
    )
    .unwrap()
}

fn sign_es256_jwt(
    kp: &Es256SigningKeyPair,
    header: &serde_json::Value,
    payload: &serde_json::Value,
) -> String {
    let h = Base64UrlUnpadded::encode_string(&serde_json::to_vec(header).unwrap());
    let p = Base64UrlUnpadded::encode_string(&serde_json::to_vec(payload).unwrap());
    let sig = kp.sign(format!("{h}.{p}").as_bytes()).unwrap();
    format!("{h}.{p}.{}", Base64UrlUnpadded::encode_string(&sig))
}

#[allow(clippy::too_many_arguments)]
fn build_sd_jwt(
    issuer_kp: &Es256SigningKeyPair,
    issuer_id: &str,
    holder_kp: &Es256SigningKeyPair,
    aud: &str,
    nonce: &str,
    vct: &str,
    disclosed_claims: &[(&str, serde_json::Value)],
    extra_claims: serde_json::Map<String, serde_json::Value>,
) -> String {
    let now_sec = now_ms() / 1000;
    let mut disclosures = Vec::new();
    let mut sd_digests = Vec::new();
    for (i, (k, v)) in disclosed_claims.iter().enumerate() {
        let arr = serde_json::json!([format!("salt_{i}"), k, v]);
        let disc = Base64UrlUnpadded::encode_string(&serde_json::to_vec(&arr).unwrap());
        let dig = Base64UrlUnpadded::encode_string(&Sha256::digest(disc.as_bytes()));
        disclosures.push(disc);
        sd_digests.push(serde_json::Value::String(dig));
    }
    let mut payload = extra_claims;
    payload.insert("iss".into(), serde_json::json!(issuer_id));
    payload.insert("vct".into(), serde_json::json!(vct));
    payload.insert("iat".into(), serde_json::json!(now_sec));
    payload.insert("exp".into(), serde_json::json!(now_sec + 600));
    payload.insert(
        "cnf".into(),
        serde_json::json!({ "jwk": holder_kp.public_jwk }),
    );
    if !sd_digests.is_empty() {
        payload.insert("_sd_alg".into(), serde_json::json!("sha-256"));
        payload.insert("_sd".into(), serde_json::Value::Array(sd_digests));
    }
    let issuer_jwt = sign_es256_jwt(
        issuer_kp,
        &serde_json::json!({ "alg": "ES256", "typ": "vc+sd-jwt" }),
        &serde_json::Value::Object(payload),
    );
    let mut prefix = format!("{issuer_jwt}~");
    for d in &disclosures {
        prefix.push_str(d);
        prefix.push('~');
    }
    let sd_hash = Base64UrlUnpadded::encode_string(&Sha256::digest(prefix.as_bytes()));
    let kb_jwt = sign_es256_jwt(
        holder_kp,
        &serde_json::json!({ "alg": "ES256", "typ": "kb+jwt" }),
        &serde_json::json!({
            "aud": aud,
            "nonce": nonce,
            "iat": now_sec,
            "sd_hash": sd_hash,
        }),
    );
    format!("{prefix}{kb_jwt}")
}

async fn root_session_token(app: &Router, kp: &Es256SigningKeyPair) -> String {
    let hdrs = auth_headers(app, kp).await;
    let (st, j) = call_json(
        app,
        Request::builder()
            .method("POST")
            .uri("/api/delivery/v1/auth/session")
            .header("content-type", "application/json")
            .body(Body::from(
                serde_json::json!({
                    "did": hdrs[0].1,
                    "nonce": hdrs[1].1,
                    "sig": hdrs[2].1,
                })
                .to_string(),
            ))
            .unwrap(),
    )
    .await;
    assert_eq!(st, StatusCode::OK);
    j["token"].as_str().unwrap().to_owned()
}

mod admin_and_forms;
mod blobs_and_storage;
mod core_and_inbox;
mod delegation_and_threads;
mod identity_and_oid4vp;
