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
    let embedded_v4 =
        |hi: u16, lo: u16| Ipv4Addr::new((hi >> 8) as u8, hi as u8, (lo >> 8) as u8, lo as u8);
    let is_nat64 = seg[0] == 0x0064
        && seg[1] == 0xff9b
        && (seg[2] == 1
            || (seg[2..6].iter().all(|&s| s == 0) && is_forbidden_v4(embedded_v4(seg[6], seg[7]))));
    let is_6to4 = seg[0] == 0x2002 && is_forbidden_v4(embedded_v4(seg[1], seg[2]));
    let is_teredo = seg[0] == 0x2001 && seg[1] == 0x0000;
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
        || is_teredo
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
        assert!(validate_notification_url("https://93.184.216.34/hook").is_ok());
        assert!(validate_notification_url("https://[2606:4700:4700::1111]/hook").is_ok());
        assert!(
            validate_notification_url("https://[2606:2800:220:1:248:1893:25c8:1946]/hook").is_ok()
        );
        assert!(validate_notification_url("https://[64:ff9b::8.8.8.8]/hook").is_ok());
        assert!(validate_notification_url("https://[2002:0808:0808::]/hook").is_ok());

        // Non-HTTPS schemes & invalid URLs
        assert!(matches!(
            validate_notification_url("not a url"),
            Err(SsrfError::InvalidUrl(_))
        ));
        assert!(matches!(
            validate_notification_url("://not-a-url"),
            Err(SsrfError::InvalidUrl(_))
        ));
        assert!(matches!(
            validate_notification_url("http://webhook.example.jp/hook"),
            Err(SsrfError::InsecureScheme)
        ));
        assert!(matches!(
            validate_notification_url("ftp://webhook.example.jp/hook"),
            Err(SsrfError::InsecureScheme)
        ));

        // Embedded credentials
        assert!(matches!(
            validate_notification_url("https://user:pass@webhook.example.jp/hook"),
            Err(SsrfError::InvalidUrl(_))
        ));
        assert!(matches!(
            validate_notification_url("https://user@webhook.example.jp/hook"),
            Err(SsrfError::InvalidUrl(_))
        ));
        assert!(matches!(
            validate_notification_url("https://:pass@webhook.example.jp/hook"),
            Err(SsrfError::InvalidUrl(_))
        ));

        // Non-default HTTPS ports
        assert!(matches!(
            validate_notification_url("https://webhook.example.jp:8443/hook"),
            Err(SsrfError::ForbiddenPort(8443))
        ));
        assert!(matches!(
            validate_notification_url("https://webhook.example.jp:80/hook"),
            Err(SsrfError::ForbiddenPort(80))
        ));

        // Forbidden IPv4, IPv6, transition addresses, and hostnames
        for blocked in [
            "https://0.0.0.0/hook",
            "https://10.0.0.5/hook",
            "https://100.64.0.1/hook",
            "https://100.127.255.254/hook",
            "https://127.0.0.1/hook",
            "https://127.255.255.254/hook",
            "https://169.254.169.254/latest/meta-data",
            "https://172.16.0.1/hook",
            "https://192.168.1.1/hook",
            "https://224.0.0.1/hook",
            "https://240.0.0.1/hook",
            "https://255.255.255.255/hook",
            "https://[::]/hook",
            "https://[::1]/hook",
            "https://[::127.0.0.1]/hook",
            "https://[::8.8.8.8]/hook",
            "https://[::93.184.216.34]/hook",
            "https://[::ffff:127.0.0.1]/hook",
            "https://[::ffff:169.254.169.254]/hook",
            "https://[::ffff:10.0.0.1]/hook",
            "https://[64:ff9b::127.0.0.1]/hook",
            "https://[64:ff9b::169.254.169.254]/hook",
            "https://[64:ff9b::10.0.0.1]/hook",
            "https://[64:ff9b:1::1]/hook",
            "https://[2002:7f00:0001::]/hook",
            "https://[2002:7f00:0001::1]/hook",
            "https://[2002:a9fe:a9fe::]/hook",
            "https://[2002:a9fe:a9fe::1]/hook",
            "https://[2001:0::1]/hook",
            "https://[2001:0:4136:e378:8000:63bf:3fff:fdd2]/hook",
            "https://[fc00::1]/hook",
            "https://[fd00::1]/hook",
            "https://[fd12:3456:789a::1]/hook",
            "https://[fe80::1]/hook",
            "https://[fec0::1]/hook",
            "https://[ff02::1]/hook",
            "https://localhost/hook",
            "https://localhost./hook",
            "https://sub.localhost/hook",
            "https://sub.localhost./hook",
            "https://metadata/latest/meta-data",
            "https://metadata.google.internal/",
            "https://metadata.google.internal./",
            "https://printer.local/",
            "https://intranet/hook",
        ] {
            assert!(
                matches!(
                    validate_notification_url(blocked),
                    Err(SsrfError::ForbiddenHost)
                ),
                "expected ForbiddenHost for {blocked}"
            );
        }

        // Public IPv6 embedded-IPv4 transition addresses (allowed when embedded IPv4 is public)
        assert!(validate_notification_url("https://[::ffff:93.184.216.34]/hook").is_ok());
        assert!(validate_notification_url("https://[64:ff9b::93.184.216.34]/hook").is_ok());
        assert!(validate_notification_url("https://[2002:5db8:d822::1]/hook").is_ok());
    }

    #[test]
    fn direct_ip_and_hostname_helpers_cover_boundaries() {
        assert!(!is_forbidden_ip("8.8.8.8".parse().unwrap()));
        assert!(!is_forbidden_ip("100.63.255.255".parse().unwrap()));
        assert!(!is_forbidden_ip("100.128.0.0".parse().unwrap()));
        assert!(is_forbidden_ip("100.64.0.0".parse().unwrap()));
        assert!(is_forbidden_ip("100.127.255.255".parse().unwrap()));
        assert!(!is_forbidden_ip(
            "2606:2800:220:1:248:1893:25c8:1946".parse().unwrap()
        ));
        assert!(is_forbidden_ip("64:ff9b::10.0.0.1".parse().unwrap()));
        assert!(is_forbidden_ip("64:ff9b:1::93.184.216.34".parse().unwrap()));
        assert!(is_forbidden_ip("2002:0a00:0001::".parse().unwrap()));
        assert!(is_forbidden_ip("2001:0::1".parse().unwrap()));
        assert!(is_forbidden_hostname(""));
        assert!(is_forbidden_hostname("singlelabel"));
        assert!(is_forbidden_hostname("LOCALHOST."));
        assert!(is_forbidden_hostname("foo.LOCAL"));
        assert!(is_forbidden_hostname("bar.INTERNAL."));
        assert!(!is_forbidden_hostname("hooks.example.jp"));
    }

    #[test]
    fn checks_ip_and_hostname_helpers_directly() {
        assert!(is_forbidden_hostname(""));
        assert!(is_forbidden_hostname("intranet"));
        assert!(is_forbidden_hostname("LOCALHOST."));
        assert!(is_forbidden_hostname("svc.local."));
        assert!(is_forbidden_hostname("db.internal"));
        assert!(!is_forbidden_hostname("relay.example.jp"));

        assert!(is_forbidden_ip("127.0.0.1".parse().unwrap()));
        assert!(is_forbidden_ip("100.64.0.1".parse().unwrap()));
        assert!(is_forbidden_ip("240.0.0.1".parse().unwrap()));
        assert!(is_forbidden_ip("::1".parse().unwrap()));
        assert!(is_forbidden_ip("64:ff9b::127.0.0.1".parse().unwrap()));
        assert!(is_forbidden_ip("64:ff9b:1::1".parse().unwrap()));
        assert!(is_forbidden_ip("2002:7f00:1::".parse().unwrap()));
        assert!(is_forbidden_ip("fec0::1".parse().unwrap()));
        assert!(!is_forbidden_ip("93.184.216.34".parse().unwrap()));
        assert!(!is_forbidden_ip(
            "2606:2800:220:1:248:1893:25c8:1946".parse().unwrap()
        ));
        assert!(!is_forbidden_ip("64:ff9b::8.8.8.8".parse().unwrap()));
    }

    #[tokio::test]
    async fn resolve_and_validate_https_url_covers_static_dns_and_public_ip() {
        assert!(matches!(
            resolve_and_validate_https_url("http://93.184.216.34/hook").await,
            Err(SsrfError::InsecureScheme)
        ));
        assert!(matches!(
            resolve_and_validate_https_url("https://127.0.0.1/hook").await,
            Err(SsrfError::ForbiddenHost)
        ));
        assert!(matches!(
            resolve_and_validate_https_url("https://nonexistent.invalid/hook").await,
            Err(SsrfError::DnsFailed(_))
        ));
        let (url, addrs) = resolve_and_validate_https_url("https://93.184.216.34/hook")
            .await
            .expect("public IP literal should resolve without network DNS");
        assert_eq!(url.host_str(), Some("93.184.216.34"));
        assert_eq!(addrs.len(), 1);
        assert_eq!(addrs[0].port(), 443);
    }
}
