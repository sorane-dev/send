// SPDX-License-Identifier: MIT OR Apache-2.0
//! Strict SSRF validation for user-supplied notification endpoints (Web Push / Webhook).

use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use thiserror::Error;
use url::{Host, Url};

#[derive(Debug, Error)]
pub enum SsrfError {
    #[error("invalid URL: {0}")]
    InvalidUrl(String),
    #[error("notification endpoint must use https://")]
    InsecureScheme,
    #[error("forbidden private or internal host")]
    ForbiddenHost,
}

fn is_forbidden_v4(ip: Ipv4Addr) -> bool {
    ip.is_loopback()
        || ip.is_private()
        || ip.is_link_local()
        || ip.is_broadcast()
        || ip.is_unspecified()
        || ip.is_multicast()
        // CGNAT 100.64.0.0/10
        || (ip.octets()[0] == 100 && (ip.octets()[1] & 0xc0) == 64)
}

fn is_forbidden_v6(ip: Ipv6Addr) -> bool {
    ip.is_loopback()
        || ip.is_unspecified()
        || ip.is_multicast()
        // ULA fc00::/7
        || (ip.segments()[0] & 0xfe00) == 0xfc00
        // Link-local fe80::/10
        || (ip.segments()[0] & 0xffc0) == 0xfe80
        // IPv4-mapped ::ffff:0:0/96
        || ip.to_ipv4_mapped().is_some_and(is_forbidden_v4)
}

pub fn validate_notification_url(raw: &str) -> Result<Url, SsrfError> {
    let url = Url::parse(raw).map_err(|e| SsrfError::InvalidUrl(e.to_string()))?;
    if url.scheme() != "https" {
        return Err(SsrfError::InsecureScheme);
    }
    if !url.username().is_empty() || url.password().is_some() {
        return Err(SsrfError::InvalidUrl(
            "embedded credentials are forbidden".into(),
        ));
    }
    let Some(host) = url.host() else {
        return Err(SsrfError::InvalidUrl("missing host".into()));
    };
    match host {
        Host::Ipv4(ip) => {
            if is_forbidden_v4(ip) {
                return Err(SsrfError::ForbiddenHost);
            }
        }
        Host::Ipv6(ip) => {
            if is_forbidden_v6(ip) {
                return Err(SsrfError::ForbiddenHost);
            }
        }
        Host::Domain(domain) => {
            let d = domain.trim_end_matches('.').to_ascii_lowercase();
            if d == "localhost"
                || d.ends_with(".localhost")
                || d.ends_with(".local")
                || d.ends_with(".internal")
            {
                return Err(SsrfError::ForbiddenHost);
            }
            if let Ok(ip) = d.parse::<IpAddr>() {
                match ip {
                    IpAddr::V4(v4) if is_forbidden_v4(v4) => return Err(SsrfError::ForbiddenHost),
                    IpAddr::V6(v6) if is_forbidden_v6(v6) => return Err(SsrfError::ForbiddenHost),
                    _ => {}
                }
            }
        }
    }
    Ok(url)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn blocks_ssrf_targets_and_allows_https_public_domains() {
        assert!(validate_notification_url("https://webhook.example.jp/hook").is_ok());
        assert!(validate_notification_url("http://webhook.example.jp/hook").is_err());
        assert!(validate_notification_url("https://127.0.0.1/hook").is_err());
        assert!(validate_notification_url("https://169.254.169.254/latest/meta-data").is_err());
        assert!(validate_notification_url("https://10.0.0.5/hook").is_err());
        assert!(validate_notification_url("https://[::1]/hook").is_err());
        assert!(validate_notification_url("https://metadata.google.internal/").is_err());
    }
}
