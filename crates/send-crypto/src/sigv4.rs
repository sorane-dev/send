// SPDX-License-Identifier: MIT OR Apache-2.0
//! Zero-dependency AWS SigV4 Presigned URL & S3 request signer.

use hmac::{Hmac, KeyInit, Mac};
use sha2::{Digest, Sha256};
use std::collections::BTreeMap;
use thiserror::Error;
use zeroize::{Zeroize, ZeroizeOnDrop};

type HmacSha256 = Hmac<Sha256>;

#[derive(Debug, Error)]
pub enum SigV4Error {
    #[error("invalid S3 endpoint URL: {0}")]
    InvalidEndpoint(String),
    #[error("HMAC error")]
    HmacError,
}

#[derive(Clone, Zeroize, ZeroizeOnDrop)]
pub struct S3PresignConfig {
    #[zeroize(skip)]
    pub endpoint: String,
    #[zeroize(skip)]
    pub region: String,
    #[zeroize(skip)]
    pub bucket: String,
    pub access_key_id: String,
    pub secret_access_key: String,
    #[zeroize(skip)]
    pub force_path_style: bool,
}

pub struct PresignedS3Url {
    pub url: String,
    pub signed_headers: BTreeMap<String, String>,
    pub expires_at_ms: u64,
}

fn encode_rfc3986(input: &str) -> String {
    let mut out = String::with_capacity(input.len());
    for b in input.bytes() {
        match b {
            b'A'..=b'Z' | b'a'..=b'z' | b'0'..=b'9' | b'-' | b'_' | b'.' | b'~' => {
                out.push(b as char);
            }
            _ => {
                out.push('%');
                out.push_str(&format!("{b:02X}"));
            }
        }
    }
    out
}

fn encode_s3_path(path: &str) -> String {
    path.split('/')
        .map(encode_rfc3986)
        .collect::<Vec<_>>()
        .join("/")
}

/// Converts Unix epoch seconds to `(YYYYMMDD, YYYYMMDDTHHMMSSZ)` in UTC (Howard Hinnant's civil-from-days).
fn format_amz_date(epoch_sec: u64) -> (String, String) {
    let days = (epoch_sec / 86_400) as i64;
    let secs_of_day = epoch_sec % 86_400;
    let hh = secs_of_day / 3600;
    let mm = (secs_of_day % 3600) / 60;
    let ss = secs_of_day % 60;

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

    let date_stamp = format!("{year:04}{m:02}{d:02}");
    let amz_date = format!("{date_stamp}T{hh:02}{mm:02}{ss:02}Z");
    (date_stamp, amz_date)
}

fn hmac_sha256(key: &[u8], data: &[u8]) -> Result<[u8; 32], SigV4Error> {
    let mut mac = HmacSha256::new_from_slice(key).map_err(|_| SigV4Error::HmacError)?;
    mac.update(data);
    Ok(mac.finalize().into_bytes().into())
}

fn derive_signing_key_for_service(
    secret: &str,
    date_stamp: &str,
    region: &str,
    service: &str,
) -> Result<[u8; 32], SigV4Error> {
    let k_date = hmac_sha256(format!("AWS4{secret}").as_bytes(), date_stamp.as_bytes())?;
    let k_region = hmac_sha256(&k_date, region.as_bytes())?;
    let k_service = hmac_sha256(&k_region, service.as_bytes())?;
    hmac_sha256(&k_service, b"aws4_request")
}

fn derive_signing_key(
    secret: &str,
    date_stamp: &str,
    region: &str,
) -> Result<[u8; 32], SigV4Error> {
    derive_signing_key_for_service(secret, date_stamp, region, "s3")
}

#[derive(Clone, Zeroize, ZeroizeOnDrop)]
pub struct AwsSigV4Credentials {
    pub access_key_id: String,
    pub secret_access_key: String,
    pub session_token: Option<String>,
}

pub struct SignedAwsRequest {
    pub url: String,
    pub headers: BTreeMap<String, String>,
}

/// Zero-dependency generic AWS SigV4 HTTP request signer (DynamoDB, S3, STS, KMS, etc.).
#[allow(clippy::too_many_arguments)]
pub fn sign_aws_sigv4_request(
    creds: &AwsSigV4Credentials,
    region: &str,
    service: &str,
    method: &str,
    endpoint: &str,
    path: &str,
    extra_headers: &BTreeMap<String, String>,
    body: &[u8],
    include_content_sha256_header: bool,
    now_ms: u64,
) -> Result<SignedAwsRequest, SigV4Error> {
    let (date_stamp, amz_date) = format_amz_date(now_ms / 1000);
    let scope = format!("{date_stamp}/{region}/{service}/aws4_request");
    let (origin, host, base_path) = parse_origin_and_host(endpoint)?;
    let clean_path = path.trim_start_matches('/');
    let raw_path = if clean_path.is_empty() {
        if base_path.is_empty() {
            "/".to_owned()
        } else {
            base_path
        }
    } else {
        format!("{base_path}/{clean_path}")
    };
    let canonical_uri = encode_s3_path(&raw_path);
    let payload_hash = hex::encode(Sha256::digest(body));

    let mut norm_headers = BTreeMap::new();
    norm_headers.insert("host".to_owned(), host);
    norm_headers.insert("x-amz-date".to_owned(), amz_date.clone());
    if include_content_sha256_header {
        norm_headers.insert("x-amz-content-sha256".to_owned(), payload_hash.clone());
    }
    if let Some(ref tok) = creds.session_token
        && !tok.trim().is_empty()
    {
        norm_headers.insert("x-amz-security-token".to_owned(), tok.trim().to_owned());
    }
    for (k, v) in extra_headers {
        let lower = k.trim().to_lowercase();
        if !lower.is_empty() && lower != "host" {
            norm_headers.insert(lower, v.trim().to_owned());
        }
    }

    let signed_headers_list = norm_headers.keys().cloned().collect::<Vec<_>>().join(";");
    let canonical_headers = norm_headers
        .iter()
        .map(|(k, v)| format!("{k}:{v}\n"))
        .collect::<String>();

    let canonical_request = format!(
        "{method}\n{canonical_uri}\n\n{canonical_headers}\n{signed_headers_list}\n{payload_hash}"
    );
    let req_hash = hex::encode(Sha256::digest(canonical_request.as_bytes()));
    let string_to_sign = format!("AWS4-HMAC-SHA256\n{amz_date}\n{scope}\n{req_hash}");
    let signing_key =
        derive_signing_key_for_service(&creds.secret_access_key, &date_stamp, region, service)?;
    let signature = hex::encode(hmac_sha256(&signing_key, string_to_sign.as_bytes())?);

    let authorization = format!(
        "AWS4-HMAC-SHA256 Credential={}/{scope}, SignedHeaders={signed_headers_list}, Signature={signature}",
        creds.access_key_id
    );

    let mut out_headers = BTreeMap::new();
    for (k, v) in norm_headers {
        if k != "host" {
            out_headers.insert(k, v);
        }
    }
    out_headers.insert("authorization".to_owned(), authorization);

    Ok(SignedAwsRequest {
        url: format!("{origin}{canonical_uri}"),
        headers: out_headers,
    })
}

fn parse_origin_and_host(endpoint: &str) -> Result<(String, String, String), SigV4Error> {
    let trimmed = endpoint.trim_end_matches('/');
    let (scheme_raw, rest) = trimmed
        .split_once("://")
        .ok_or_else(|| SigV4Error::InvalidEndpoint(endpoint.into()))?;
    let scheme = scheme_raw.to_ascii_lowercase();
    let (host_raw, base_path) = match rest.split_once('/') {
        Some((h, p)) => (h, format!("/{}", p.trim_end_matches('/'))),
        None => (rest, String::new()),
    };
    if host_raw.is_empty() {
        return Err(SigV4Error::InvalidEndpoint(endpoint.into()));
    }
    let host_lower = host_raw.to_ascii_lowercase();
    let host = if scheme == "https" && host_lower.ends_with(":443") {
        host_lower.trim_end_matches(":443").to_owned()
    } else if scheme == "http" && host_lower.ends_with(":80") {
        host_lower.trim_end_matches(":80").to_owned()
    } else {
        host_lower
    };
    Ok((format!("{scheme}://{host}"), host, base_path))
}

/// Signs an S3 request with optional query parameters (e.g. `?uploads=`, `?uploadId=...`) for
/// server-side Multipart orchestration (`CreateMultipartUpload`, `CompleteMultipartUpload`, `AbortMultipartUpload`, `DELETE`).
#[allow(clippy::too_many_arguments)]
pub fn sign_s3_request_with_query(
    config: &S3PresignConfig,
    method: &str,
    key: &str,
    query_params: &BTreeMap<String, String>,
    extra_headers: &BTreeMap<String, String>,
    body: &[u8],
    now_ms: u64,
) -> Result<SignedAwsRequest, SigV4Error> {
    let (date_stamp, amz_date) = format_amz_date(now_ms / 1000);
    let scope = format!("{date_stamp}/{}/s3/aws4_request", config.region);

    let (base_origin, base_host, base_path) = parse_origin_and_host(&config.endpoint)?;
    let clean_key = key.trim_start_matches('/');
    let (origin, host, canonical_uri) = if config.force_path_style {
        let raw_path = format!("{base_path}/{}/{clean_key}", config.bucket);
        (base_origin, base_host, encode_s3_path(&raw_path))
    } else {
        let scheme = base_origin.split("://").next().unwrap_or("https");
        let h = format!("{}.{base_host}", config.bucket);
        (
            format!("{scheme}://{h}"),
            h,
            encode_s3_path(&format!("/{clean_key}")),
        )
    };

    let payload_hash = hex::encode(Sha256::digest(body));
    let mut norm_headers = BTreeMap::new();
    norm_headers.insert("host".to_owned(), host);
    norm_headers.insert("x-amz-date".to_owned(), amz_date.clone());
    norm_headers.insert("x-amz-content-sha256".to_owned(), payload_hash.clone());
    for (k, v) in extra_headers {
        let lower = k.trim().to_lowercase();
        if !lower.is_empty() && lower != "host" {
            norm_headers.insert(lower, v.trim().to_owned());
        }
    }

    let signed_headers_list = norm_headers.keys().cloned().collect::<Vec<_>>().join(";");
    let canonical_headers = norm_headers
        .iter()
        .map(|(k, v)| format!("{k}:{v}\n"))
        .collect::<String>();

    let canonical_query = query_params
        .iter()
        .map(|(k, v)| format!("{}={}", encode_rfc3986(k), encode_rfc3986(v)))
        .collect::<Vec<_>>()
        .join("&");

    let canonical_request = format!(
        "{method}\n{canonical_uri}\n{canonical_query}\n{canonical_headers}\n{signed_headers_list}\n{payload_hash}"
    );
    let req_hash = hex::encode(Sha256::digest(canonical_request.as_bytes()));
    let string_to_sign = format!("AWS4-HMAC-SHA256\n{amz_date}\n{scope}\n{req_hash}");
    let signing_key = derive_signing_key(&config.secret_access_key, &date_stamp, &config.region)?;
    let signature = hex::encode(hmac_sha256(&signing_key, string_to_sign.as_bytes())?);

    let authorization = format!(
        "AWS4-HMAC-SHA256 Credential={}/{scope}, SignedHeaders={signed_headers_list}, Signature={signature}",
        config.access_key_id
    );

    let mut out_headers = BTreeMap::new();
    for (k, v) in norm_headers {
        if k != "host" {
            out_headers.insert(k, v);
        }
    }
    out_headers.insert("authorization".to_owned(), authorization);

    let url = if canonical_query.is_empty() {
        format!("{origin}{canonical_uri}")
    } else {
        format!("{origin}{canonical_uri}?{canonical_query}")
    };
    Ok(SignedAwsRequest {
        url,
        headers: out_headers,
    })
}

pub fn presign_s3_url(
    config: &S3PresignConfig,
    method: &str,
    key: &str,
    expires_in_sec: u64,
    query_params: &BTreeMap<String, String>,
    extra_headers: &BTreeMap<String, String>,
    now_ms: u64,
) -> Result<PresignedS3Url, SigV4Error> {
    let expires_sec = expires_in_sec.clamp(1, 86_400);
    let (date_stamp, amz_date) = format_amz_date(now_ms / 1000);
    let scope = format!("{date_stamp}/{}/s3/aws4_request", config.region);

    let (base_origin, base_host, base_path) = parse_origin_and_host(&config.endpoint)?;
    let clean_key = key.trim_start_matches('/');
    let (origin, host, canonical_uri) = if config.force_path_style {
        let raw_path = format!("{base_path}/{}/{clean_key}", config.bucket);
        (base_origin, base_host, encode_s3_path(&raw_path))
    } else {
        let scheme = base_origin.split("://").next().unwrap_or("https");
        let h = format!("{}.{base_host}", config.bucket);
        (
            format!("{scheme}://{h}"),
            h,
            encode_s3_path(&format!("/{clean_key}")),
        )
    };

    let mut norm_headers = BTreeMap::new();
    norm_headers.insert("host".to_owned(), host);
    let mut client_headers = BTreeMap::new();
    for (k, v) in extra_headers {
        let lower = k.trim().to_lowercase();
        if lower.is_empty() || lower == "host" {
            continue;
        }
        let val = v.trim().to_owned();
        norm_headers.insert(lower.clone(), val.clone());
        client_headers.insert(lower, val);
    }

    let signed_headers_list = norm_headers.keys().cloned().collect::<Vec<_>>().join(";");
    let canonical_headers = norm_headers
        .iter()
        .map(|(k, v)| format!("{k}:{v}\n"))
        .collect::<String>();

    let mut query = query_params.clone();
    query.insert("X-Amz-Algorithm".into(), "AWS4-HMAC-SHA256".into());
    query.insert(
        "X-Amz-Credential".into(),
        format!("{}/{scope}", config.access_key_id),
    );
    query.insert("X-Amz-Date".into(), amz_date.clone());
    query.insert("X-Amz-Expires".into(), expires_sec.to_string());
    query.insert("X-Amz-SignedHeaders".into(), signed_headers_list.clone());

    let canonical_query = query
        .iter()
        .map(|(k, v)| format!("{}={}", encode_rfc3986(k), encode_rfc3986(v)))
        .collect::<Vec<_>>()
        .join("&");

    let canonical_request = format!(
        "{method}\n{canonical_uri}\n{canonical_query}\n{canonical_headers}\n{signed_headers_list}\nUNSIGNED-PAYLOAD"
    );
    let req_hash = hex::encode(Sha256::digest(canonical_request.as_bytes()));
    let string_to_sign = format!("AWS4-HMAC-SHA256\n{amz_date}\n{scope}\n{req_hash}");

    let signing_key = derive_signing_key(&config.secret_access_key, &date_stamp, &config.region)?;
    let signature = hex::encode(hmac_sha256(&signing_key, string_to_sign.as_bytes())?);

    Ok(PresignedS3Url {
        url: format!("{origin}{canonical_uri}?{canonical_query}&X-Amz-Signature={signature}"),
        signed_headers: client_headers,
        expires_at_ms: now_ms + expires_sec * 1000,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn presign_s3_url_generates_expected_sigv4_params() {
        let cfg = S3PresignConfig {
            endpoint: "https://account123.r2.cloudflarestorage.com".into(),
            region: "auto".into(),
            bucket: "send-relay-blobs".into(),
            access_key_id: "AKIAIOSFODNN7EXAMPLE".into(),
            secret_access_key: "wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY".into(),
            force_path_style: true,
        };
        let mut headers = BTreeMap::new();
        headers.insert("content-length".into(), "1024".into());
        headers.insert(
            "x-amz-checksum-sha256".into(),
            "47DEQpj8HBSa+/TImW+5JCeuQeRkm5NMpJWZG3hSuFU=".into(),
        );
        // 2026-12-02T10:00:00Z -> 1796205600 sec
        let res = presign_s3_url(
            &cfg,
            "PUT",
            &format!("blobs/{}", "a".repeat(64)),
            300,
            &BTreeMap::new(),
            &headers,
            1_796_205_600_000,
        )
        .unwrap();
        assert!(res.url.contains("X-Amz-Algorithm=AWS4-HMAC-SHA256"));
        assert!(res.url.contains("X-Amz-Date=20261202T100000Z"));
        assert!(
            res.url
                .contains("X-Amz-SignedHeaders=content-length%3Bhost%3Bx-amz-checksum-sha256")
        );
    }

    #[test]
    fn sign_aws_sigv4_request_signs_dynamodb_with_session_token() {
        let creds = AwsSigV4Credentials {
            access_key_id: "AKIAIOSFODNN7EXAMPLE".into(),
            secret_access_key: "wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY".into(),
            session_token: Some("session-tok-123".into()),
        };
        let mut hdrs = BTreeMap::new();
        hdrs.insert("content-type".into(), "application/x-amz-json-1.0".into());
        hdrs.insert("x-amz-target".into(), "DynamoDB_20120810.GetItem".into());
        let signed = sign_aws_sigv4_request(
            &creds,
            "ap-northeast-1",
            "dynamodb",
            "POST",
            "https://dynamodb.ap-northeast-1.amazonaws.com",
            "/",
            &hdrs,
            b"{\"TableName\":\"sdd_kv\"}",
            false,
            1_796_205_600_000,
        )
        .unwrap();
        assert_eq!(signed.url, "https://dynamodb.ap-northeast-1.amazonaws.com/");
        let auth = signed.headers.get("authorization").unwrap();
        assert!(auth.contains(
            "Credential=AKIAIOSFODNN7EXAMPLE/20261202/ap-northeast-1/dynamodb/aws4_request"
        ));
        assert!(auth.contains(
            "SignedHeaders=content-type;host;x-amz-date;x-amz-security-token;x-amz-target"
        ));
        assert_eq!(
            signed
                .headers
                .get("x-amz-security-token")
                .map(String::as_str),
            Some("session-tok-123")
        );
    }
}
