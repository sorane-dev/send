// SPDX-License-Identifier: MIT OR Apache-2.0
//! Google Confidential Space OIDC Remote Attestation provider and attestation-gated
//! Cloud KMS key unwrapping (`TEE_ATTESTATION_MODE=confidential-space`, `TEE_KEY_PROVIDER=gcp-kms`).
//! Zero additional crate dependencies: uses existing `reqwest` + `tokio::net::UnixStream` + `zeroize`.

use async_trait::async_trait;
use base64ct::{Base64, Base64UrlUnpadded, Encoding};
use reqwest::Client;
use send_relay_core::tee::{
    TeeAttestationProvider, TeeAttestationReport, TeePlatform, ZeroizedSecret,
    compute_attestation_report_data,
};
use serde_json::{Value, json};
use std::time::Duration;
#[cfg(unix)]
use tokio::io::{AsyncReadExt, AsyncWriteExt};

const DEFAULT_CONFIDENTIAL_SPACE_SOCKET: &str = "/run/container_launcher/teeserver.sock";
const DEFAULT_GCP_STS_ENDPOINT: &str = "https://sts.googleapis.com/v1/token";
const DEFAULT_GCP_KMS_API_BASE: &str = "https://cloudkms.googleapis.com/v1";

#[derive(Clone, Debug)]
pub struct ConfidentialSpaceConfig {
    pub audience: String,
    pub platform: TeePlatform,
    pub image_digest: Option<String>,
    /// Optional HTTP override for the Confidential Space token endpoint (used in tests or proxy setups).
    pub http_endpoint: Option<String>,
    /// Unix domain socket path for Google Confidential Space container launcher.
    pub unix_socket_path: String,
}

impl ConfidentialSpaceConfig {
    pub fn from_env() -> Self {
        let audience = std::env::var("TEE_ATTESTATION_AUDIENCE")
            .ok()
            .filter(|s| !s.trim().is_empty())
            .unwrap_or_else(|| "https://send.sorane.dev/relay/attestation".into());
        let platform = match std::env::var("TEE_PLATFORM")
            .unwrap_or_default()
            .trim()
            .to_ascii_lowercase()
            .as_str()
        {
            "intel_tdx" | "tdx" => TeePlatform::IntelTdx,
            _ => TeePlatform::AmdSevSnp,
        };
        let image_digest = std::env::var("TEE_IMAGE_DIGEST")
            .ok()
            .filter(|s| !s.trim().is_empty());
        let http_endpoint = std::env::var("TEE_ATTESTATION_ENDPOINT")
            .ok()
            .filter(|s| !s.trim().is_empty());
        let unix_socket_path = std::env::var("TEE_ATTESTATION_SOCKET")
            .ok()
            .filter(|s| !s.trim().is_empty())
            .unwrap_or_else(|| DEFAULT_CONFIDENTIAL_SPACE_SOCKET.into());
        Self {
            audience,
            platform,
            image_digest,
            http_endpoint,
            unix_socket_path,
        }
    }
}

pub struct ConfidentialSpaceAttestationProvider {
    client: Client,
    config: ConfidentialSpaceConfig,
}

impl ConfidentialSpaceAttestationProvider {
    pub fn new(config: ConfidentialSpaceConfig) -> Result<Self, String> {
        let client = Client::builder()
            .timeout(Duration::from_secs(10))
            .redirect(reqwest::redirect::Policy::none())
            .build()
            .map_err(|e| e.to_string())?;
        Ok(Self { client, config })
    }

    /// Requests a Confidential Space OIDC attestation JWT binding `nonces` into the hardware Quote.
    pub async fn fetch_oidc_token(
        &self,
        audience: &str,
        nonces: &[String],
    ) -> Result<String, String> {
        let payload = json!({
            "audience": audience,
            "token_type": "OIDC",
            "nonces": nonces,
        });
        if let Some(ref endpoint) = self.config.http_endpoint {
            let res = self
                .client
                .post(endpoint)
                .json(&payload)
                .send()
                .await
                .map_err(|e| format!("Confidential Space HTTP token request failed: {e}"))?;
            if !res.status().is_success() {
                let status = res.status();
                let text = res.text().await.unwrap_or_default();
                return Err(format!(
                    "Confidential Space token endpoint failed ({status}): {text}"
                ));
            }
            let text = res.text().await.map_err(|e| e.to_string())?;
            return Ok(extract_oidc_token(&text));
        }

        #[cfg(unix)]
        {
            fetch_unix_socket_token(&self.config.unix_socket_path, &payload).await
        }
        #[cfg(not(unix))]
        {
            Err("Unix domain socket attestation requires a Unix host".into())
        }
    }
}

fn extract_oidc_token(raw: &str) -> String {
    let trimmed = raw.trim();
    if trimmed.starts_with('{')
        && let Ok(val) = serde_json::from_str::<Value>(trimmed)
        && let Some(tok) = val
            .get("token")
            .or_else(|| val.get("access_token"))
            .and_then(|v| v.as_str())
    {
        return tok.trim().to_owned();
    }
    trimmed.to_owned()
}

#[cfg(unix)]
async fn fetch_unix_socket_token(socket_path: &str, payload: &Value) -> Result<String, String> {
    const MAX_TEE_RESPONSE_BYTES: u64 = 256 * 1024;
    let body = serde_json::to_vec(payload).map_err(|e| e.to_string())?;
    let timeout = Duration::from_secs(10);
    let resp = tokio::time::timeout(timeout, async {
        let mut stream = tokio::net::UnixStream::connect(socket_path)
            .await
            .map_err(|e| format!("connect Confidential Space socket {socket_path}: {e}"))?;
        let req = format!(
            "POST /v1/token HTTP/1.0\r\nHost: localhost\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
            body.len()
        );
        stream
            .write_all(req.as_bytes())
            .await
            .map_err(|e| format!("write socket headers: {e}"))?;
        stream
            .write_all(&body)
            .await
            .map_err(|e| format!("write socket body: {e}"))?;
        let mut resp = Vec::new();
        stream
            .take(MAX_TEE_RESPONSE_BYTES + 1)
            .read_to_end(&mut resp)
            .await
            .map_err(|e| format!("read socket response: {e}"))?;
        if resp.len() as u64 > MAX_TEE_RESPONSE_BYTES {
            return Err("teeserver.sock response exceeded maximum size".to_owned());
        }
        Ok::<Vec<u8>, String>(resp)
    })
    .await
    .map_err(|_| "Confidential Space socket request timed out".to_owned())??;
    let text = String::from_utf8(resp).map_err(|e| format!("utf8 socket response: {e}"))?;
    let (head, body_part) = text
        .split_once("\r\n\r\n")
        .ok_or_else(|| "malformed HTTP response from teeserver.sock".to_owned())?;
    let status_line = head.lines().next().unwrap_or("");
    if !status_line.contains(" 200 ") {
        return Err(format!(
            "teeserver.sock returned non-200 ({status_line}): {body_part}"
        ));
    }
    Ok(extract_oidc_token(body_part))
}

#[async_trait]
impl TeeAttestationProvider for ConfidentialSpaceAttestationProvider {
    async fn attest(
        &self,
        relay_issuer_did: &str,
        nonce: &str,
        now_ms: u64,
    ) -> Result<TeeAttestationReport, String> {
        let report_data = compute_attestation_report_data(relay_issuer_did, nonce);
        let report_data_hex = hex::encode(report_data);
        let oidc_jwt = self
            .fetch_oidc_token(
                &self.config.audience,
                std::slice::from_ref(&report_data_hex),
            )
            .await?;
        Ok(TeeAttestationReport {
            schema: "sorane.relay.attestation.v1".into(),
            platform: self.config.platform,
            relay_issuer_did: relay_issuer_did.to_owned(),
            nonce: nonce.to_owned(),
            report_data_hex,
            quote_b64u: Base64UrlUnpadded::encode_string(oidc_jwt.as_bytes()),
            image_digest: self.config.image_digest.clone(),
            issued_at_ms: now_ms,
        })
    }
}

/// Configuration for attestation-gated secret unwrapping via GCP Workload Identity Federation + Cloud KMS.
#[derive(Clone, Debug)]
pub struct GcpKmsTeeUnwrapConfig {
    /// Full WIF pool provider audience (e.g. `//iam.googleapis.com/projects/.../providers/...`).
    pub wif_audience: String,
    /// Full Cloud KMS cryptoKey resource (e.g. `projects/.../locations/.../keyRings/.../cryptoKeys/...`).
    pub kms_key_resource: String,
    /// Optional STS endpoint override (default: `https://sts.googleapis.com/v1/token`).
    pub sts_endpoint: String,
    /// Optional Cloud KMS API base override (default: `https://cloudkms.googleapis.com/v1`).
    pub kms_api_base: String,
}

impl GcpKmsTeeUnwrapConfig {
    pub fn from_env() -> Option<Self> {
        let provider = std::env::var("TEE_KEY_PROVIDER")
            .unwrap_or_default()
            .trim()
            .to_ascii_lowercase();
        if provider != "gcp-kms" {
            return None;
        }
        let wif_audience = std::env::var("TEE_WIF_AUDIENCE")
            .ok()
            .filter(|s| !s.trim().is_empty())?;
        let kms_key_resource = std::env::var("TEE_KMS_KEY_RESOURCE")
            .ok()
            .filter(|s| !s.trim().is_empty())?;
        let sts_endpoint = std::env::var("TEE_STS_ENDPOINT")
            .ok()
            .filter(|s| !s.trim().is_empty())
            .unwrap_or_else(|| DEFAULT_GCP_STS_ENDPOINT.into());
        let kms_api_base = std::env::var("TEE_KMS_API_BASE")
            .ok()
            .filter(|s| !s.trim().is_empty())
            .unwrap_or_else(|| DEFAULT_GCP_KMS_API_BASE.into());
        Some(Self {
            wif_audience,
            kms_key_resource,
            sts_endpoint,
            kms_api_base,
        })
    }
}

/// Exchanges a Confidential Space TEE OIDC attestation token for a short-lived GCP STS token
/// and calls Cloud KMS `:decrypt`, returning the plaintext inside a `ZeroizedSecret`.
fn wipe_bytes(bytes: &mut [u8]) {
    for b in bytes.iter_mut() {
        // SAFETY: `b` is a valid, aligned mutable reference to an initialized u8.
        unsafe { std::ptr::write_volatile(b, 0) };
    }
    std::sync::atomic::compiler_fence(std::sync::atomic::Ordering::SeqCst);
}

pub async fn unwrap_secret_via_gcp_kms(
    attestation: &ConfidentialSpaceAttestationProvider,
    kms_cfg: &GcpKmsTeeUnwrapConfig,
    ciphertext_b64: &str,
) -> Result<ZeroizedSecret, String> {
    let oidc_token = ZeroizedSecret::new(
        attestation
            .fetch_oidc_token(&kms_cfg.wif_audience, &[])
            .await?,
    );
    let client = Client::builder()
        .timeout(Duration::from_secs(15))
        .redirect(reqwest::redirect::Policy::none())
        .build()
        .map_err(|e| e.to_string())?;

    // 1. Exchange TEE OIDC token via GCP Security Token Service (Workload Identity Federation)
    let sts_body = json!({
        "audience": kms_cfg.wif_audience,
        "grantType": "urn:ietf:params:oauth:grant-type:token-exchange",
        "requestedTokenType": "urn:ietf:params:oauth:token-type:access_token",
        "scope": "https://www.googleapis.com/auth/cloud-platform",
        "subjectTokenType": "urn:ietf:params:oauth:token-type:jwt",
        "subjectToken": oidc_token.expose(),
    });
    drop(oidc_token);
    let sts_res = client
        .post(&kms_cfg.sts_endpoint)
        .json(&sts_body)
        .send()
        .await
        .map_err(|e| format!("GCP STS token exchange failed: {e}"))?;
    if !sts_res.status().is_success() {
        let st = sts_res.status();
        let text = sts_res.text().await.unwrap_or_default();
        return Err(format!("GCP STS token exchange failed ({st}): {text}"));
    }
    let sts_json: Value = sts_res.json().await.map_err(|e| e.to_string())?;
    let access_token = ZeroizedSecret::new(
        sts_json
            .get("access_token")
            .and_then(|v| v.as_str())
            .ok_or_else(|| "GCP STS response missing access_token".to_owned())?
            .to_owned(),
    );

    // 2. Call Cloud KMS :decrypt with the attestation-gated access token
    let kms_url = format!(
        "{}/{}:decrypt",
        kms_cfg.kms_api_base.trim_end_matches('/'),
        kms_cfg.kms_key_resource.trim_start_matches('/')
    );
    let kms_res = client
        .post(&kms_url)
        .bearer_auth(access_token.expose())
        .json(&json!({ "ciphertext": ciphertext_b64.trim() }))
        .send()
        .await
        .map_err(|e| format!("Cloud KMS decrypt failed: {e}"));
    drop(access_token);
    let kms_res = kms_res?;
    if !kms_res.status().is_success() {
        let st = kms_res.status();
        let text = kms_res.text().await.unwrap_or_default();
        return Err(format!("Cloud KMS decrypt failed ({st}): {text}"));
    }
    let kms_json: Value = kms_res.json().await.map_err(|e| e.to_string())?;
    let plaintext_b64 = ZeroizedSecret::new(
        kms_json
            .get("plaintext")
            .and_then(|v| v.as_str())
            .ok_or_else(|| "Cloud KMS decrypt response missing plaintext".to_owned())?
            .trim()
            .to_owned(),
    );
    let mut plaintext_bytes = Base64::decode_vec(plaintext_b64.expose())
        .map_err(|e| format!("decode KMS plaintext base64: {e}"))?;
    drop(plaintext_b64);
    let plaintext_str = match String::from_utf8(plaintext_bytes.clone()) {
        Ok(s) => {
            wipe_bytes(&mut plaintext_bytes);
            s
        }
        Err(e) => {
            wipe_bytes(&mut plaintext_bytes);
            return Err(format!("KMS plaintext is not valid UTF-8: {e}"));
        }
    };
    Ok(ZeroizedSecret::new(plaintext_str))
}

#[cfg(test)]
mod tests {
    use super::*;
    use axum::{Json, Router, routing::post};
    use tokio::net::TcpListener;

    #[test]
    fn extract_oidc_token_handles_raw_jwt_and_json_envelope() {
        assert_eq!(extract_oidc_token("  eyJ.abc.def \n"), "eyJ.abc.def");
        assert_eq!(
            extract_oidc_token("{\"token\":\"eyJ.json.tok\"}"),
            "eyJ.json.tok"
        );
    }

    #[tokio::test]
    async fn confidential_space_attest_and_gcp_kms_unwrap_work_end_to_end() {
        let app = Router::new()
            .route(
                "/tee/v1/token",
                post(|Json(body): Json<Value>| async move {
                    let nonces = body["nonces"].clone();
                    format!("hdr.{nonces}.sig")
                }),
            )
            .route(
                "/sts/v1/token",
                post(|| async { Json(json!({ "access_token": "ya29.test-wif" })) }),
            )
            .route(
                "/kms/v1/projects/p/locations/l/keyRings/r/cryptoKeys/k:decrypt",
                post(|| async {
                    let pt = Base64::encode_string(b"{\"kty\":\"EC\"}");
                    Json(json!({ "plaintext": pt }))
                }),
            );
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        tokio::spawn(async move {
            let _ = axum::serve(listener, app).await;
        });

        let provider = ConfidentialSpaceAttestationProvider::new(ConfidentialSpaceConfig {
            audience: "https://send.example/attest".into(),
            platform: TeePlatform::AmdSevSnp,
            image_digest: Some("sha256:1234".into()),
            http_endpoint: Some(format!("http://{addr}/tee/v1/token")),
            unix_socket_path: DEFAULT_CONFIDENTIAL_SPACE_SOCKET.into(),
        })
        .unwrap();

        let report = provider
            .attest("did:jwk:issuer", "nonce-12345678", 1_700_000_000_000)
            .await
            .unwrap();
        assert_eq!(report.platform, TeePlatform::AmdSevSnp);
        let expected = hex::encode(compute_attestation_report_data(
            "did:jwk:issuer",
            "nonce-12345678",
        ));
        assert_eq!(report.report_data_hex, expected);
        let decoded_quote =
            String::from_utf8(Base64UrlUnpadded::decode_vec(&report.quote_b64u).unwrap()).unwrap();
        assert!(decoded_quote.contains(&expected));

        let kms_cfg = GcpKmsTeeUnwrapConfig {
            wif_audience: "//iam.googleapis.com/projects/1/providers/cs".into(),
            kms_key_resource: "projects/p/locations/l/keyRings/r/cryptoKeys/k".into(),
            sts_endpoint: format!("http://{addr}/sts/v1/token"),
            kms_api_base: format!("http://{addr}/kms/v1"),
        };
        let secret = unwrap_secret_via_gcp_kms(&provider, &kms_cfg, "Y2lwaGVy")
            .await
            .unwrap();
        assert_eq!(secret.expose(), "{\"kty\":\"EC\"}");
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn confidential_space_unix_socket_transport_fetches_token() {
        let sock_path = std::env::temp_dir().join(format!(
            "send-tee-test-{}-{}.sock",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        let _ = std::fs::remove_file(&sock_path);
        let listener = tokio::net::UnixListener::bind(&sock_path).unwrap();
        let server_task = tokio::spawn(async move {
            let (mut stream, _) = listener.accept().await.unwrap();
            let mut buf = [0u8; 1024];
            let _ = stream.read(&mut buf).await.unwrap();
            let resp = "HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\nContent-Length: 11\r\n\r\neyJ.uds.jwt";
            stream.write_all(resp.as_bytes()).await.unwrap();
        });

        let provider = ConfidentialSpaceAttestationProvider::new(ConfidentialSpaceConfig {
            audience: "https://send.example/attest".into(),
            platform: TeePlatform::IntelTdx,
            image_digest: None,
            http_endpoint: None,
            unix_socket_path: sock_path.to_string_lossy().into_owned(),
        })
        .unwrap();
        let tok = provider
            .fetch_oidc_token("https://send.example/attest", &["abc".into()])
            .await
            .unwrap();
        assert_eq!(tok, "eyJ.uds.jwt");
        let _ = server_task.await;
        let _ = std::fs::remove_file(&sock_path);
    }
}
