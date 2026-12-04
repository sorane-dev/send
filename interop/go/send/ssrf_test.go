// SPDX-License-Identifier: MIT OR Apache-2.0

package send_test

import (
	"context"
	"errors"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"testing"
	"time"

	"github.com/sorane-dev/send/interop/go/send"
)

func TestSSRFGuardParityVectors(t *testing.T) {
	blockedHostnames := []string{
		"",
		"   ",
		"localhost",
		"LOCALHOST.",
		"api.localhost",
		"printer.local",
		"metadata.google.internal",
		"metadata",
		"intranet.",
	}
	for _, host := range blockedHostnames {
		if !send.IsBlockedHostname(host) {
			t.Errorf("expected hostname %q to be blocked", host)
		}
	}

	allowedHostnames := []string{
		"relay.example.jp",
		"send.sorane.dev.",
		"93.184.216.34",
		"2606:2800:220:1:248:1893:25c8:1946",
	}
	for _, host := range allowedHostnames {
		if send.IsBlockedHostname(host) {
			t.Errorf("expected hostname %q to be allowed", host)
		}
	}

	if !send.IsBlockedIP(netip.Addr{}) {
		t.Error("expected invalid netip.Addr{} to be blocked")
	}

	blockedIPs := []string{
		"0.0.0.0",
		"0.1.2.3",
		"10.0.0.1",
		"100.64.0.1",
		"100.127.255.254",
		"127.0.0.1",
		"169.254.169.254",
		"172.16.0.1",
		"172.31.255.254",
		"192.168.1.1",
		"224.0.0.1",
		"240.0.0.1",
		"255.255.255.255",
		"::",
		"::1",
		"::127.0.0.1",
		"::8.8.8.8",
		"::ffff:127.0.0.1",
		"::ffff:169.254.169.254",
		"::ffff:100.64.0.1",
		"64:ff9b::127.0.0.1",
		"64:ff9b::10.0.0.1",
		"64:ff9b:1::1",
		"2002:7f00:0001::",
		"2002:a9fe:a9fe::",
		"fc00::1",
		"fd12:3456::1",
		"fe80::1",
		"fec0::1",
		"ff02::1",
	}
	for _, raw := range blockedIPs {
		ip := netip.MustParseAddr(raw)
		if !send.IsBlockedIP(ip) {
			t.Errorf("expected IP %s to be blocked", raw)
		}
	}

	allowedIPs := []string{
		"1.1.1.1",
		"8.8.8.8",
		"93.184.216.34",
		"100.63.255.255",
		"100.128.0.1",
		"2606:2800:220:1:248:1893:25c8:1946",
		"64:ff9b::8.8.8.8",
		"2002:0808:0808::",
	}
	for _, raw := range allowedIPs {
		ip := netip.MustParseAddr(raw)
		if send.IsBlockedIP(ip) {
			t.Errorf("expected IP %s to be allowed", raw)
		}
	}

	blockedURLs := []string{
		"://bad-url",
		"http://relay.example.jp/hook",
		"javascript:alert(1)",
		"https://user:pass@relay.example.jp/hook",
		"https://relay.example.jp:8443/hook",
		"https://localhost/hook",
		"https://sub.localhost./hook",
		"https://metadata/latest/meta-data",
		"https://metadata.google.internal/computeMetadata/v1/",
		"https://printer.local/hook",
		"https://127.0.0.1/hook",
		"https://169.254.169.254/latest/meta-data",
		"https://100.64.0.1/hook",
		"https://[::1]/hook",
		"https://[::ffff:127.0.0.1]/hook",
		"https://[64:ff9b::127.0.0.1]/hook",
		"https://[64:ff9b:1::1]/hook",
		"https://[2002:7f00:0001::]/hook",
		"https://[fc00::1]/hook",
		"https://[fe80::1]/hook",
		"https://[fec0::1]/hook",
		"https://[ff02::1]/hook",
	}
	for _, raw := range blockedURLs {
		if _, err := send.ValidateHTTPSURL(raw); err == nil {
			t.Errorf("expected ValidateHTTPSURL(%q) to fail", raw)
		} else if !errors.Is(err, send.ErrUnsafeURL) {
			t.Errorf("expected ErrUnsafeURL for %q, got %v", raw, err)
		}
	}

	allowedURLs := []string{
		"https://relay.example.jp/api/delivery/v1",
		"https://relay.example.jp:443/hook",
		"https://93.184.216.34/hook",
		"https://[2606:2800:220:1:248:1893:25c8:1946]/hook",
		"https://[64:ff9b::8.8.8.8]/hook",
	}
	for _, raw := range allowedURLs {
		if _, err := send.ValidateHTTPSURL(raw); err != nil {
			t.Errorf("expected ValidateHTTPSURL(%q) to pass, got %v", raw, err)
		}
	}
}

func TestSSRFGuardDNSAndClientControl(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()

	// Static validation failure propagates
	if _, _, err := send.ValidateHTTPSURLWithDNS(ctx, "https://127.0.0.1/hook"); !errors.Is(err, send.ErrUnsafeURL) {
		t.Fatalf("expected ErrUnsafeURL for static loopback, got %v", err)
	}

	// Non-existent reserved TLD fails DNS lookup with ErrUnsafeURL
	if _, _, err := send.ValidateHTTPSURLWithDNS(ctx, "https://nonexistent.invalid/hook"); !errors.Is(err, send.ErrUnsafeURL) {
		t.Fatalf("expected ErrUnsafeURL for invalid DNS host, got %v", err)
	}

	// Direct public IP literal resolves cleanly via ValidateHTTPSURLWithDNS
	u, ips, err := send.ValidateHTTPSURLWithDNS(ctx, "https://93.184.216.34/hook")
	if err != nil {
		t.Fatalf("expected public IP literal to resolve, got %v", err)
	}
	if u.Host != "93.184.216.34" || len(ips) == 0 {
		t.Fatalf("unexpected resolution result: %v %v", u, ips)
	}

	// Default timeout <= 0 falls back to 30s and CheckRedirect returns http.ErrUseLastResponse
	client := send.NewSSRFSafeHTTPClient(0)
	if client.Timeout != 30*time.Second {
		t.Fatalf("expected default 30s timeout, got %v", client.Timeout)
	}
	if err := client.CheckRedirect(nil, nil); !errors.Is(err, http.ErrUseLastResponse) {
		t.Fatalf("expected ErrUseLastResponse from CheckRedirect, got %v", err)
	}

	// Dialer.Control blocks connecting to a local httptest server
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusOK)
	}))
	defer srv.Close()

	resp, err := client.Get(srv.URL)
	if err == nil {
		resp.Body.Close()
		t.Fatal("expected SSRF-safe HTTP client to block loopback httptest server")
	}
	if !errors.Is(err, send.ErrUnsafeURL) {
		t.Fatalf("expected ErrUnsafeURL on loopback dial, got %v", err)
	}
}
