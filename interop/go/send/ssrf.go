package send

import (
	"context"
	"errors"
	"fmt"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"strings"
	"syscall"
	"time"
)

var (
	// ErrUnsafeURL is returned when an outbound URL violates SSRF policies.
	ErrUnsafeURL = errors.New("send: unsafe URL rejected by SSRF guard")
)

// IsBlockedHostname returns true for empty, single-label, localhost, .localhost, .local, and .internal domains.
func IsBlockedHostname(host string) bool {
	h := strings.TrimSuffix(strings.ToLower(strings.TrimSpace(host)), ".")
	if h == "" {
		return true
	}
	if _, err := netip.ParseAddr(h); err == nil {
		return false
	}
	return !strings.Contains(h, ".") ||
		h == "localhost" ||
		strings.HasSuffix(h, ".localhost") ||
		strings.HasSuffix(h, ".local") ||
		strings.HasSuffix(h, ".internal")
}

// IsBlockedIP returns true if ip belongs to loopback, private, CGNAT (100.64.0.0/10),
// link-local, ULA (fc00::/7), deprecated site-local (fec0::/10), multicast, unspecified,
// reserved (240.0.0.0/4), IPv4-mapped/IPv4-compatible IPv6, NAT64 (64:ff9b::/96,
// 64:ff9b:1::/48), or 6to4 (2002::/16) wrapping any blocked IPv4 range.
func IsBlockedIP(addr netip.Addr) bool {
	if !addr.IsValid() {
		return true
	}
	if addr.Is4In6() {
		addr = addr.Unmap()
	}
	if addr.IsLoopback() ||
		addr.IsPrivate() ||
		addr.IsLinkLocalUnicast() ||
		addr.IsLinkLocalMulticast() ||
		addr.IsMulticast() ||
		addr.IsUnspecified() ||
		addr.IsInterfaceLocalMulticast() {
		return true
	}
	if addr.Is4() {
		b := addr.As4()
		if b[0] == 0 {
			return true // 0.0.0.0/8
		}
		if b[0] == 100 && b[1] >= 64 && b[1] <= 127 {
			return true // 100.64.0.0/10 (CGNAT)
		}
		if b[0] >= 224 {
			return true // 224.0.0.0/4 multicast & 240.0.0.0/4 reserved
		}
		return false
	}
	b := addr.As16()
	// ::/96 IPv4-compatible IPv6 (deprecated)
	if b[0] == 0 && b[1] == 0 && b[2] == 0 && b[3] == 0 &&
		b[4] == 0 && b[5] == 0 && b[6] == 0 && b[7] == 0 &&
		b[8] == 0 && b[9] == 0 && b[10] == 0 && b[11] == 0 {
		return true
	}
	// NAT64 well-known prefix 64:ff9b::/96 and local-use 64:ff9b:1::/48
	if b[0] == 0x00 && b[1] == 0x64 && b[2] == 0xff && b[3] == 0x9b {
		if b[4] == 0x00 && b[5] == 0x01 {
			return true
		}
		if b[4] == 0 && b[5] == 0 && b[6] == 0 && b[7] == 0 &&
			b[8] == 0 && b[9] == 0 && b[10] == 0 && b[11] == 0 {
			embedded := netip.AddrFrom4([4]byte{b[12], b[13], b[14], b[15]})
			if IsBlockedIP(embedded) {
				return true
			}
		}
	}
	// 6to4 (2002::/16) carrying an embedded IPv4 address in bytes 2..6
	if b[0] == 0x20 && b[1] == 0x02 {
		embedded := netip.AddrFrom4([4]byte{b[2], b[3], b[4], b[5]})
		if IsBlockedIP(embedded) {
			return true
		}
	}
	// fc00::/7 (Unique Local Address)
	if (b[0] & 0xfe) == 0xfc {
		return true
	}
	// fe80::/10 (Link-Local)
	if b[0] == 0xfe && (b[1]&0xc0) == 0x80 {
		return true
	}
	// fec0::/10 (Deprecated Site-Local)
	if b[0] == 0xfe && (b[1]&0xc0) == 0xc0 {
		return true
	}
	// ff00::/8 (Multicast)
	if b[0] == 0xff {
		return true
	}
	return false
}

// ValidateHTTPSURL performs static SSRF validation on an outbound HTTPS URL:
// scheme must be https, no userinfo, port must be empty or 443, and host must not be
// a blocked internal hostname or private/loopback/CGNAT/ULA IP literal.
func ValidateHTTPSURL(rawURL string) (*url.URL, error) {
	u, err := url.Parse(rawURL)
	if err != nil {
		return nil, fmt.Errorf("%w: malformed URL: %v", ErrUnsafeURL, err)
	}
	if !strings.EqualFold(u.Scheme, "https") {
		return nil, fmt.Errorf("%w: scheme must be https, got %q", ErrUnsafeURL, u.Scheme)
	}
	if u.User != nil {
		return nil, fmt.Errorf("%w: embedded credentials are forbidden", ErrUnsafeURL)
	}
	if port := u.Port(); port != "" && port != "443" {
		return nil, fmt.Errorf("%w: non-default HTTPS port %s forbidden", ErrUnsafeURL, port)
	}
	host := strings.TrimSuffix(strings.ToLower(u.Hostname()), ".")
	if IsBlockedHostname(host) {
		return nil, fmt.Errorf("%w: internal/loopback hostname %q forbidden", ErrUnsafeURL, host)
	}
	if ip, err := netip.ParseAddr(host); err == nil {
		if IsBlockedIP(ip) {
			return nil, fmt.Errorf("%w: non-public IP literal %s forbidden", ErrUnsafeURL, ip)
		}
	}
	return u, nil
}

// ValidateHTTPSURLWithDNS validates rawURL statically AND resolves its DNS records,
// rejecting if any resolved IP is non-public.
func ValidateHTTPSURLWithDNS(ctx context.Context, rawURL string) (*url.URL, []netip.Addr, error) {
	u, err := ValidateHTTPSURL(rawURL)
	if err != nil {
		return nil, nil, err
	}
	host := strings.TrimSuffix(u.Hostname(), ".")
	ips, err := net.DefaultResolver.LookupNetIP(ctx, "ip", host)
	if err != nil {
		return nil, nil, fmt.Errorf("%w: DNS lookup failed for %s: %v", ErrUnsafeURL, host, err)
	}
	if len(ips) == 0 {
		return nil, nil, fmt.Errorf("%w: no DNS records for %s", ErrUnsafeURL, host)
	}
	for _, ip := range ips {
		if IsBlockedIP(ip) {
			return nil, nil, fmt.Errorf("%w: host %s resolved to non-public IP %s", ErrUnsafeURL, host, ip)
		}
	}
	return u, ips, nil
}

// NewSSRFSafeHTTPClient returns an http.Client that enforces IP-level SSRF checks inside
// net.Dialer.Control right before socket connect (closing DNS rebinding TOCTOU gaps)
// and disables automatic HTTP redirects.
func NewSSRFSafeHTTPClient(timeout time.Duration) *http.Client {
	if timeout <= 0 {
		timeout = 30 * time.Second
	}
	dialer := &net.Dialer{
		Timeout:   10 * time.Second,
		KeepAlive: 30 * time.Second,
		Control: func(_, address string, _ syscall.RawConn) error {
			host, _, err := net.SplitHostPort(address)
			if err != nil {
				return fmt.Errorf("%w: invalid dial address %q", ErrUnsafeURL, address)
			}
			ip, err := netip.ParseAddr(host)
			if err != nil {
				return fmt.Errorf("%w: non-IP dial address %q", ErrUnsafeURL, host)
			}
			if IsBlockedIP(ip) {
				return fmt.Errorf("%w: dial to non-public IP %s blocked", ErrUnsafeURL, ip)
			}
			return nil
		},
	}
	tr := &http.Transport{
		DialContext:         dialer.DialContext,
		TLSHandshakeTimeout: 10 * time.Second,
	}
	return &http.Client{
		Timeout:   timeout,
		Transport: tr,
		CheckRedirect: func(_ *http.Request, _ []*http.Request) error {
			return http.ErrUseLastResponse
		},
	}
}
