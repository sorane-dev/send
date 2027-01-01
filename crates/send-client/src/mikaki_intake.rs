// SPDX-License-Identifier: MIT OR Apache-2.0
//! Strict HTTPS JSON client for Mikaki's v1 Passport `link_only` intake contract
//! (`docs/sorane-send-intake-contract.md`, ADR 0020 Stage 2).
//!
//! Zero-PII rule: error variants and messages never include `dg1`, `sod`, `dg11`,
//! `transaction_id`, `approval_url`, or remote response bodies.

use super::SafeSsrfResolver;
use base64ct::{Base64UrlUnpadded, Encoding};
use reqwest::header::CONTENT_TYPE;
use send_relay_core::ssrf::is_forbidden_hostname;
use serde::{Deserialize, Serialize};
use std::net::IpAddr;
use std::sync::Arc;
use std::time::Duration;
use thiserror::Error;

pub const MIKAKI_PASSPORT_INTAKE_PATH: &str = "/identity/passport/intake";
pub const MIKAKI_PASSPORT_APPROVE_PATH: &str = "/identity/passport/approve";
pub const MIKAKI_DG1_BYTES: usize = 93;
pub const MIKAKI_MAX_SOD_BYTES: usize = 8192;
pub const MIKAKI_MAX_DG11_BYTES: usize = 4096;
pub const MIKAKI_PASSPORT_INTAKE_MAX_BYTES: usize = 32 * 1024;
pub const MIKAKI_MAX_RESPONSE_BYTES: usize = 8192;

#[derive(Debug, Clone, PartialEq, Eq, Error)]
pub enum MikakiIntakeError {
    #[error("invalid Mikaki issuer origin")]
    InvalidIssuerOrigin,
    #[error("invalid passport evidence payload")]
    InvalidEvidence,
    #[error("intake request payload exceeds size limit")]
    PayloadTooLarge,
    #[error("Mikaki intake rate limited")]
    RateLimited,
    #[error("Mikaki passport verification failed")]
    VerificationFailed,
    #[error("Mikaki passport intake feature unavailable")]
    FeatureUnavailable,
    #[error("Mikaki intake service unavailable")]
    ServiceUnavailable,
    #[error("Mikaki intake returned unexpected status {0}")]
    UnexpectedStatus(u16),
    #[error("invalid Mikaki intake response")]
    InvalidResponse,
    #[error("Mikaki intake transport failed")]
    Transport,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MikakiPassportLinkOnlyResponse {
    pub transaction_id: String,
    pub approval_url: String,
    pub expires_in: u64,
    pub checked_data_groups: Vec<u8>,
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct PassportEvidenceWire {
    dg1: String,
    sod: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    dg11: Option<String>,
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct PassportIntakeRequestWire {
    evidence: PassportEvidenceWire,
    mode: String,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct PassportIntakeResponseWire {
    transaction_id: String,
    mode: String,
    approval_url: String,
    expires_in: u64,
    checked_data_groups: Vec<u8>,
}

fn origin_string(url: &reqwest::Url) -> Result<String, MikakiIntakeError> {
    let host = url
        .host_str()
        .ok_or(MikakiIntakeError::InvalidIssuerOrigin)?;
    let scheme = url.scheme();
    Ok(match url.port() {
        Some(port) => format!("{scheme}://{host}:{port}"),
        None => format!("{scheme}://{host}"),
    })
}

fn is_valid_id(value: &str) -> bool {
    value.len() == 43
        && value
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_'))
}

fn decode_canonical_b64url(raw: &str, max_bytes: usize) -> Result<Vec<u8>, MikakiIntakeError> {
    if raw.is_empty() {
        return Err(MikakiIntakeError::InvalidEvidence);
    }
    let decoded =
        Base64UrlUnpadded::decode_vec(raw).map_err(|_| MikakiIntakeError::InvalidEvidence)?;
    if decoded.is_empty() || decoded.len() > max_bytes {
        return Err(MikakiIntakeError::InvalidEvidence);
    }
    if Base64UrlUnpadded::encode_string(&decoded) != raw {
        return Err(MikakiIntakeError::InvalidEvidence);
    }
    Ok(decoded)
}

/// Validates a production Mikaki issuer origin: HTTPS-only, public DNS domain, no userinfo/query/fragment/subpath.
pub fn validate_mikaki_issuer_origin(raw: &str) -> Result<reqwest::Url, MikakiIntakeError> {
    if raw.is_empty()
        || raw.len() > 256
        || raw
            .bytes()
            .any(|b| b.is_ascii_whitespace() || b.is_ascii_control())
    {
        return Err(MikakiIntakeError::InvalidIssuerOrigin);
    }
    let parsed = reqwest::Url::parse(raw).map_err(|_| MikakiIntakeError::InvalidIssuerOrigin)?;
    if parsed.scheme() != "https"
        || !parsed.username().is_empty()
        || parsed.password().is_some()
        || parsed.query().is_some()
        || parsed.fragment().is_some()
        || !matches!(parsed.path(), "" | "/")
    {
        return Err(MikakiIntakeError::InvalidIssuerOrigin);
    }
    let host = parsed
        .host_str()
        .ok_or(MikakiIntakeError::InvalidIssuerOrigin)?;
    if host.trim_matches(['[', ']']).parse::<IpAddr>().is_ok()
        || !host.contains('.')
        || is_forbidden_hostname(host)
        || host.ends_with(".local")
        || host.ends_with(".internal")
        || host.ends_with(".localhost")
    {
        return Err(MikakiIntakeError::InvalidIssuerOrigin);
    }
    Ok(parsed)
}

/// Builds a canonical `POST /identity/passport/intake` JSON body in `link_only` mode.
pub fn build_passport_link_only_request_json(
    dg1: &[u8],
    sod: &[u8],
    dg11: Option<&[u8]>,
) -> Result<String, MikakiIntakeError> {
    if dg1.len() != MIKAKI_DG1_BYTES || sod.is_empty() || sod.len() > MIKAKI_MAX_SOD_BYTES {
        return Err(MikakiIntakeError::InvalidEvidence);
    }
    if let Some(raw_dg11) = dg11
        && (raw_dg11.is_empty() || raw_dg11.len() > MIKAKI_MAX_DG11_BYTES)
    {
        return Err(MikakiIntakeError::InvalidEvidence);
    }
    let payload = PassportIntakeRequestWire {
        evidence: PassportEvidenceWire {
            dg1: Base64UrlUnpadded::encode_string(dg1),
            sod: Base64UrlUnpadded::encode_string(sod),
            dg11: dg11.map(Base64UrlUnpadded::encode_string),
        },
        mode: "link_only".into(),
    };
    let json = serde_json::to_string(&payload).map_err(|_| MikakiIntakeError::InvalidEvidence)?;
    if json.len() > MIKAKI_PASSPORT_INTAKE_MAX_BYTES {
        return Err(MikakiIntakeError::PayloadTooLarge);
    }
    Ok(json)
}

fn validate_request_json(raw: &str) -> Result<bool, MikakiIntakeError> {
    if raw.len() > MIKAKI_PASSPORT_INTAKE_MAX_BYTES {
        return Err(MikakiIntakeError::PayloadTooLarge);
    }
    let parsed: PassportIntakeRequestWire =
        serde_json::from_str(raw).map_err(|_| MikakiIntakeError::InvalidEvidence)?;
    if parsed.mode != "link_only" {
        return Err(MikakiIntakeError::InvalidEvidence);
    }
    let mut dg1 = decode_canonical_b64url(&parsed.evidence.dg1, MIKAKI_DG1_BYTES)?;
    let dg1_ok = dg1.len() == MIKAKI_DG1_BYTES;
    dg1.fill(0);
    if !dg1_ok {
        return Err(MikakiIntakeError::InvalidEvidence);
    }
    let mut sod = decode_canonical_b64url(&parsed.evidence.sod, MIKAKI_MAX_SOD_BYTES)?;
    sod.fill(0);
    let has_dg11 = if let Some(ref raw_dg11) = parsed.evidence.dg11 {
        let mut dg11 = decode_canonical_b64url(raw_dg11, MIKAKI_MAX_DG11_BYTES)?;
        dg11.fill(0);
        true
    } else {
        false
    };
    Ok(has_dg11)
}

/// Strictly validates the JSON response from `POST /identity/passport/intake` (`mode: "link_only"`).
pub fn parse_and_validate_passport_link_only_response(
    issuer: &reqwest::Url,
    raw_body: &[u8],
) -> Result<MikakiPassportLinkOnlyResponse, MikakiIntakeError> {
    if raw_body.is_empty() || raw_body.len() > MIKAKI_MAX_RESPONSE_BYTES {
        return Err(MikakiIntakeError::InvalidResponse);
    }
    let parsed: PassportIntakeResponseWire =
        serde_json::from_slice(raw_body).map_err(|_| MikakiIntakeError::InvalidResponse)?;
    if parsed.mode != "link_only"
        || !is_valid_id(&parsed.transaction_id)
        || !(1..=600).contains(&parsed.expires_in)
        || !matches!(parsed.checked_data_groups.as_slice(), [1] | [1, 11])
    {
        return Err(MikakiIntakeError::InvalidResponse);
    }
    let expected_url = format!(
        "{}{MIKAKI_PASSPORT_APPROVE_PATH}?tx={}",
        origin_string(issuer)?,
        parsed.transaction_id
    );
    if parsed.approval_url != expected_url {
        return Err(MikakiIntakeError::InvalidResponse);
    }
    Ok(MikakiPassportLinkOnlyResponse {
        transaction_id: parsed.transaction_id,
        approval_url: parsed.approval_url,
        expires_in: parsed.expires_in,
        checked_data_groups: parsed.checked_data_groups,
    })
}

pub struct MikakiIntakeClient {
    http: reqwest::Client,
    issuer: reqwest::Url,
    intake_url: String,
}

impl MikakiIntakeClient {
    pub fn new(issuer_origin: &str) -> Result<Self, MikakiIntakeError> {
        let issuer = validate_mikaki_issuer_origin(issuer_origin)?;
        let intake_url = format!("{}{MIKAKI_PASSPORT_INTAKE_PATH}", origin_string(&issuer)?);
        let http = reqwest::Client::builder()
            .dns_resolver(Arc::new(SafeSsrfResolver))
            .redirect(reqwest::redirect::Policy::none())
            .timeout(Duration::from_secs(15))
            .build()
            .map_err(|_| MikakiIntakeError::Transport)?;
        Ok(Self {
            http,
            issuer,
            intake_url,
        })
    }

    #[cfg(test)]
    fn new_for_local_test(issuer_origin: &str) -> Result<Self, MikakiIntakeError> {
        let issuer = reqwest::Url::parse(issuer_origin)
            .map_err(|_| MikakiIntakeError::InvalidIssuerOrigin)?;
        let intake_url = format!("{}{MIKAKI_PASSPORT_INTAKE_PATH}", origin_string(&issuer)?);
        let http = reqwest::Client::builder()
            .redirect(reqwest::redirect::Policy::none())
            .timeout(Duration::from_secs(15))
            .build()
            .map_err(|_| MikakiIntakeError::Transport)?;
        Ok(Self {
            http,
            issuer,
            intake_url,
        })
    }

    pub async fn submit_passport_link_only(
        &self,
        request_json: String,
    ) -> Result<MikakiPassportLinkOnlyResponse, MikakiIntakeError> {
        let validation = validate_request_json(&request_json);
        let mut body_bytes = request_json.into_bytes();
        let has_dg11 = match validation {
            Ok(v) => v,
            Err(err) => {
                body_bytes.fill(0);
                return Err(err);
            }
        };
        let response = self
            .http
            .post(&self.intake_url)
            .header(CONTENT_TYPE, "application/json")
            .body(body_bytes.clone())
            .send()
            .await;
        body_bytes.fill(0);
        let mut response = response.map_err(|_| MikakiIntakeError::Transport)?;
        let status = response.status().as_u16();
        match status {
            200 => {}
            400 => return Err(MikakiIntakeError::InvalidEvidence),
            404 => return Err(MikakiIntakeError::FeatureUnavailable),
            422 => return Err(MikakiIntakeError::VerificationFailed),
            429 => return Err(MikakiIntakeError::RateLimited),
            503 => return Err(MikakiIntakeError::ServiceUnavailable),
            other => return Err(MikakiIntakeError::UnexpectedStatus(other)),
        }
        let mut raw_body = Vec::new();
        while let Some(chunk) = response
            .chunk()
            .await
            .map_err(|_| MikakiIntakeError::Transport)?
        {
            if raw_body.len().saturating_add(chunk.len()) > MIKAKI_MAX_RESPONSE_BYTES {
                return Err(MikakiIntakeError::InvalidResponse);
            }
            raw_body.extend_from_slice(&chunk);
        }
        let parsed = parse_and_validate_passport_link_only_response(&self.issuer, &raw_body)?;
        if !has_dg11 && parsed.checked_data_groups != [1] {
            return Err(MikakiIntakeError::InvalidResponse);
        }
        Ok(parsed)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use axum::{Json, Router, http::StatusCode, routing::post};
    use serde_json::json;
    use tokio::net::TcpListener;

    const TX_ID: &str = "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA";

    fn sample_dg1() -> Vec<u8> {
        vec![0x61; MIKAKI_DG1_BYTES]
    }

    #[test]
    fn validates_mikaki_issuer_origin_strictly() {
        assert!(validate_mikaki_issuer_origin("https://app.mikaki.org").is_ok());
        assert!(validate_mikaki_issuer_origin("https://app.mikaki.org/").is_ok());
        for bad in [
            "",
            "http://app.mikaki.org",
            "https://127.0.0.1",
            "https://localhost",
            "https://service.local",
            "https://service.internal",
            "https://app.mikaki.org/identity",
            "https://app.mikaki.org?a=1",
            "https://app.mikaki.org#frag",
            "https://user@app.mikaki.org",
            "https://app.mikaki.org ",
        ] {
            assert_eq!(
                validate_mikaki_issuer_origin(bad),
                Err(MikakiIntakeError::InvalidIssuerOrigin),
                "expected rejection for {bad:?}"
            );
        }
    }

    #[test]
    fn validates_request_builder_and_response_strictly() {
        let dg1 = sample_dg1();
        let sod = vec![0x77; 16];
        let dg11 = vec![0x6b; 12];
        let req = build_passport_link_only_request_json(&dg1, &sod, Some(&dg11)).unwrap();
        let val: serde_json::Value = serde_json::from_str(&req).unwrap();
        assert_eq!(val["mode"], "link_only");
        assert!(val["evidence"].get("dg2").is_none());
        assert!(val.get("holder_jwk").is_none());

        assert_eq!(
            build_passport_link_only_request_json(&[0u8; 92], &sod, None),
            Err(MikakiIntakeError::InvalidEvidence)
        );
        assert_eq!(
            build_passport_link_only_request_json(
                &dg1,
                &vec![0x77; MIKAKI_MAX_SOD_BYTES + 1],
                None
            ),
            Err(MikakiIntakeError::InvalidEvidence)
        );
        assert_eq!(
            build_passport_link_only_request_json(
                &dg1,
                &sod,
                Some(&vec![0x6b; MIKAKI_MAX_DG11_BYTES + 1])
            ),
            Err(MikakiIntakeError::InvalidEvidence)
        );

        let issuer = validate_mikaki_issuer_origin("https://app.mikaki.org").unwrap();
        let good = json!({
            "transaction_id": TX_ID,
            "mode": "link_only",
            "approval_url": format!("https://app.mikaki.org/identity/passport/approve?tx={TX_ID}"),
            "expires_in": 600,
            "checked_data_groups": [1, 11]
        });
        assert!(
            parse_and_validate_passport_link_only_response(
                &issuer,
                serde_json::to_vec(&good).unwrap().as_slice()
            )
            .is_ok()
        );

        for bad in [
            json!({
                "transaction_id": TX_ID,
                "mode": "link_only",
                "approval_url": format!("https://evil.example/identity/passport/approve?tx={TX_ID}"),
                "expires_in": 600,
                "checked_data_groups": [1]
            }),
            json!({
                "transaction_id": TX_ID,
                "mode": "link_only",
                "approval_url": format!("https://app.mikaki.org/identity/passport/approve?tx={TX_ID}&extra=1"),
                "expires_in": 600,
                "checked_data_groups": [1]
            }),
            json!({
                "transaction_id": TX_ID,
                "mode": "other",
                "approval_url": format!("https://app.mikaki.org/identity/passport/approve?tx={TX_ID}"),
                "expires_in": 600,
                "checked_data_groups": [1]
            }),
            json!({
                "transaction_id": "short",
                "mode": "link_only",
                "approval_url": "https://app.mikaki.org/identity/passport/approve?tx=short",
                "expires_in": 600,
                "checked_data_groups": [1]
            }),
            json!({
                "transaction_id": TX_ID,
                "mode": "link_only",
                "approval_url": format!("https://app.mikaki.org/identity/passport/approve?tx={TX_ID}"),
                "expires_in": 0,
                "checked_data_groups": [1]
            }),
            json!({
                "transaction_id": TX_ID,
                "mode": "link_only",
                "approval_url": format!("https://app.mikaki.org/identity/passport/approve?tx={TX_ID}"),
                "expires_in": 601,
                "checked_data_groups": [1]
            }),
            json!({
                "transaction_id": TX_ID,
                "mode": "link_only",
                "approval_url": format!("https://app.mikaki.org/identity/passport/approve?tx={TX_ID}"),
                "expires_in": 600,
                "checked_data_groups": [1, 2]
            }),
        ] {
            assert_eq!(
                parse_and_validate_passport_link_only_response(
                    &issuer,
                    serde_json::to_vec(&bad).unwrap().as_slice()
                ),
                Err(MikakiIntakeError::InvalidResponse),
                "expected rejection for {bad}"
            );
        }
    }

    #[tokio::test]
    async fn submits_link_only_roundtrip_and_maps_errors_without_pii() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let origin = format!("http://{addr}");
        let origin_for_handler = origin.clone();

        let app = Router::new().route(
            MIKAKI_PASSPORT_INTAKE_PATH,
            post(move |Json(body): Json<serde_json::Value>| {
                let origin = origin_for_handler.clone();
                async move {
                    match body["evidence"]["sod"].as_str().unwrap_or("") {
                        s if s == Base64UrlUnpadded::encode_string(&[0x40; 4]) => (
                            StatusCode::BAD_REQUEST,
                            Json(json!({"error": "secret-pii-marker"})),
                        ),
                        s if s == Base64UrlUnpadded::encode_string(&[0x44; 4]) => (
                            StatusCode::NOT_FOUND,
                            Json(json!({"error": "secret-pii-marker"})),
                        ),
                        s if s == Base64UrlUnpadded::encode_string(&[0x42; 4]) => (
                            StatusCode::UNPROCESSABLE_ENTITY,
                            Json(json!({"error": "secret-pii-marker"})),
                        ),
                        s if s == Base64UrlUnpadded::encode_string(&[0x49; 4]) => (
                            StatusCode::TOO_MANY_REQUESTS,
                            Json(json!({"error": "secret-pii-marker"})),
                        ),
                        s if s == Base64UrlUnpadded::encode_string(&[0x53; 4]) => (
                            StatusCode::SERVICE_UNAVAILABLE,
                            Json(json!({"error": "secret-pii-marker"})),
                        ),
                        s if s == Base64UrlUnpadded::encode_string(&[0xee; 4]) => (
                            StatusCode::OK,
                            Json(json!({
                                "transaction_id": TX_ID,
                                "mode": "link_only",
                                "approval_url": format!("https://evil.example/identity/passport/approve?tx={TX_ID}"),
                                "expires_in": 600,
                                "checked_data_groups": [1]
                            })),
                        ),
                        _ => {
                            let has_dg11 = body["evidence"].get("dg11").is_some();
                            let groups = if has_dg11 { vec![1, 11] } else { vec![1] };
                            (
                                StatusCode::OK,
                                Json(json!({
                                    "transaction_id": TX_ID,
                                    "mode": "link_only",
                                    "approval_url": format!("{origin}/identity/passport/approve?tx={TX_ID}"),
                                    "expires_in": 600,
                                    "checked_data_groups": groups
                                })),
                            )
                        }
                    }
                }
            }),
        );
        tokio::spawn(async move {
            axum::serve(listener, app).await.unwrap();
        });

        let client = MikakiIntakeClient::new_for_local_test(&origin).unwrap();
        let dg1 = sample_dg1();

        let dg1_only = client
            .submit_passport_link_only(
                build_passport_link_only_request_json(&dg1, &[0x77; 4], None).unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(dg1_only.checked_data_groups, vec![1]);
        assert_eq!(
            dg1_only.approval_url,
            format!("{origin}/identity/passport/approve?tx={TX_ID}")
        );

        let with_dg11 = client
            .submit_passport_link_only(
                build_passport_link_only_request_json(&dg1, &[0x77; 4], Some(&[0x6b; 4])).unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(with_dg11.checked_data_groups, vec![1, 11]);

        // Reject dg2 before network send.
        let with_dg2 = json!({
            "evidence": {
                "dg1": Base64UrlUnpadded::encode_string(&dg1),
                "sod": Base64UrlUnpadded::encode_string(&[0x77; 4]),
                "dg2": Base64UrlUnpadded::encode_string(&[0x75; 4])
            },
            "mode": "link_only"
        })
        .to_string();
        assert_eq!(
            client.submit_passport_link_only(with_dg2).await,
            Err(MikakiIntakeError::InvalidEvidence)
        );

        // Foreign approval_url rejected.
        assert_eq!(
            client
                .submit_passport_link_only(
                    build_passport_link_only_request_json(&dg1, &[0xee; 4], None).unwrap()
                )
                .await,
            Err(MikakiIntakeError::InvalidResponse)
        );

        // Status mappings never leak response bodies or PII markers.
        for (marker, expected) in [
            (0x40, MikakiIntakeError::InvalidEvidence),
            (0x44, MikakiIntakeError::FeatureUnavailable),
            (0x42, MikakiIntakeError::VerificationFailed),
            (0x49, MikakiIntakeError::RateLimited),
            (0x53, MikakiIntakeError::ServiceUnavailable),
        ] {
            let err = client
                .submit_passport_link_only(
                    build_passport_link_only_request_json(&dg1, &[marker; 4], None).unwrap(),
                )
                .await
                .unwrap_err();
            assert_eq!(err, expected);
            assert!(!err.to_string().contains("secret-pii-marker"));
            assert!(!format!("{err:?}").contains("secret-pii-marker"));
        }
    }
}
