// SPDX-License-Identifier: MIT OR Apache-2.0
//! Strict SSRF validation for user-supplied notification endpoints (Web Push / Webhook).

use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use thiserror::Error;
use url::{Host, Url};

#[derive(Debug, Error)]
pub enum SsrfError {
    #[error("invalid URL: {0}")]
    InvalidUrl(String),
    #[error("notification endpoint must use https://")]
    InsecureScheme,
    #[error("non-default HTTPS port is forbidden: {0}")]
    ForbiddenPort(u16),
    #[error("forbidden private or internal host")]
    ForbiddenHost,
    #[error("DNS resolution failed: {0}")]
    DnsFailed(String),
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
        // Reserved 240.0.0.0/4
        || ip.octets()[0] >= 240
}

fn is_forbidden_v6(ip: Ipv6Addr) -> bool {
    let seg = ip.segments();
    let embedded_v4 = |hi: u16, lo: u16| {
        Ipv4Addr::new((hi >> 8) as u8, hi as u8, (lo >> 8) as u8, lo as u8)
    };
    let is_nat64 = seg[0] == 0x0064
        && seg[1] == 0xff9b
        && (seg[2] == 1
            || (seg[2..6].iter().all(|&s| s == 0) && is_forbidden_v4(embedded_v4(seg[6], seg[7]))));
    let is_6to4 = seg[0] == 0x2002 && is_forbidden_v4(embedded_v4(seg[1], seg[2]));
    let is_v4_compat = seg[..6].iter().all(|&s| s == 0) && (seg[6] != 0 || seg[7] > 1);
    ip.is_loopback()
        || ip.is_unspecified()
        || ip.is_multicast()
        // ULA fc00::/7
        || (seg[0] & 0xfe00) == 0xfc00
        // Link-local fe80::/10
        || (seg[0] & 0xffc0) == 0xfe80
        // Deprecated site-local fec0::/10
        || (seg[0] & 0xffc0) == 0xfec0
        // IPv4-mapped ::ffff:0:0/96
        || ip.to_ipv4_mapped().is_some_and(is_forbidden_v4)
        || is_v4_compat
        || is_nat64
        || is_6to4
}

/// Returns true if the given IP address is loopback, private, CGNAT, link-local,
/// ULA, multicast, unspecified, or reserved.
pub fn is_forbidden_ip(ip: IpAddr) -> bool {
    match ip {
        IpAddr::V4(v4) => is_forbidden_v4(v4),
        IpAddr::V6(v6) => is_forbidden_v6(v6),
    }
}

pub fn is_forbidden_hostname(domain: &str) -> bool {
    let d = domain.trim_end_matches('.').to_ascii_lowercase();
    d.is_empty()
        || !d.contains('.')
        || d == "localhost"
        || d.ends_with(".localhost")
        || d.ends_with(".local")
        || d.ends_with(".internal")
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
    if let Some(port) = url.port()
        && port != 443
    {
        return Err(SsrfError::ForbiddenPort(port));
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
            if is_forbidden_hostname(domain) {
                return Err(SsrfError::ForbiddenHost);
            }
            let d = domain.trim_end_matches('.').to_ascii_lowercase();
            if let Ok(ip) = d.parse::<IpAddr>()
                && is_forbidden_ip(ip)
            {
                return Err(SsrfError::ForbiddenHost);
            }
        }
    }
    Ok(url)
}

/// Validates an outbound HTTPS URL statically AND resolves DNS, rejecting if any resolved
/// IP address belongs to a private, loopback, CGNAT, ULA, or link-local range.
pub async fn resolve_and_validate_https_url(
    raw: &str,
) -> Result<(Url, Vec<SocketAddr>), SsrfError> {
    let url = validate_notification_url(raw)?;
    let host = url
        .host_str()
        .ok_or_else(|| SsrfError::InvalidUrl("missing host".into()))?;
    let port = url.port_or_known_default().unwrap_or(443);
    let addrs: Vec<SocketAddr> = tokio::net::lookup_host((host, port))
        .await
        .map_err(|e| SsrfError::DnsFailed(e.to_string()))?
        .collect();
    if addrs.is_empty() {
        return Err(SsrfError::DnsFailed(format!("no addresses for {host}")));
    }
    for addr in &addrs {
        if is_forbidden_ip(addr.ip()) {
            return Err(SsrfError::ForbiddenHost);
        }
    }
    Ok((url, addrs))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn blocks_ssrf_targets_and_allows_https_public_domains() {
        assert!(validate_notification_url("https://webhook.example.jp/hook").is_ok());
        assert!(validate_notification_url("https://webhook.example.jp:443/hook").is_ok());
        assert!(validate_notification_url("http://webhook.example.jp/hook").is_err());
        assert!(matches!(
            validate_notification_url("https://webhook.example.jp:8443/hook"),
            Err(SsrfError::ForbiddenPort(8443))
        ));
        assert!(validate_notification_url("https://127.0.0.1/hook").is_err());
        assert!(validate_notification_url("https://169.254.169.254/latest/meta-data").is_err());
        assert!(validate_notification_url("https://10.0.0.5/hook").is_err());
        assert!(validate_notification_url("https://100.64.0.1/hook").is_err());
        assert!(validate_notification_url("https://[::1]/hook").is_err());
        assert!(validate_notification_url("https://[fc00::1]/hook").is_err());
        assert!(validate_notification_url("https://[::ffff:127.0.0.1]/hook").is_err());
        assert!(validate_notification_url("https://metadata.google.internal/").is_err());
        assert!(validate_notification_url("https://printer.local/").is_err());
    }
}
