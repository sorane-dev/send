// SPDX-License-Identifier: MIT OR Apache-2.0

package main

import (
	"bytes"
	"encoding/base64"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/sorane-dev/send/interop/go/send"
)

func captureOutput(t *testing.T, target **os.File, fn func()) string {
	t.Helper()
	orig := *target
	r, w, err := os.Pipe()
	if err != nil {
		t.Fatalf("os.Pipe: %v", err)
	}
	*target = w
	defer func() {
		*target = orig
	}()

	var buf bytes.Buffer
	done := make(chan struct{})
	go func() {
		_, _ = io.Copy(&buf, r)
		_ = r.Close()
		close(done)
	}()

	fn()
	_ = w.Close()
	<-done
	return buf.String()
}

func TestUsage(t *testing.T) {
	out := captureOutput(t, &os.Stderr, func() {
		usage()
	})
	if !strings.Contains(out, "usage: send-interop") {
		t.Fatalf("unexpected usage output: %q", out)
	}
}

func TestCmdKeygen(t *testing.T) {
	// Default X-Wing
	var err error
	out := captureOutput(t, &os.Stdout, func() {
		err = cmdKeygen(nil)
	})
	if err != nil {
		t.Fatalf("cmdKeygen default: %v", err)
	}
	var res map[string]any
	if jErr := json.Unmarshal([]byte(out), &res); jErr != nil {
		t.Fatalf("unmarshal keygen output: %v (raw=%q)", jErr, out)
	}
	if !strings.HasPrefix(res["did"].(string), "did:jwk:") {
		t.Fatalf("unexpected did: %v", res["did"])
	}
	if len(res["key_hash"].(string)) != 64 {
		t.Fatalf("unexpected key_hash: %v", res["key_hash"])
	}

	// Explicit ECDH-ES+HKDF-256 (P-256)
	outP256 := captureOutput(t, &os.Stdout, func() {
		err = cmdKeygen([]string{"-alg", send.AlgECDHESHKDF256})
	})
	if err != nil {
		t.Fatalf("cmdKeygen P-256: %v", err)
	}
	if !strings.Contains(outP256, `"P-256"`) {
		t.Fatalf("expected P-256 JWK in output: %s", outP256)
	}

	// Unsupported algorithm
	if err := cmdKeygen([]string{"-alg", "RSA-OAEP"}); err == nil || !strings.Contains(err.Error(), "unsupported alg") {
		t.Fatalf("expected unsupported alg error, got %v", err)
	}
}

func TestCmdVerifyManifest(t *testing.T) {
	id, err := send.GenerateIdentity()
	if err != nil {
		t.Fatal(err)
	}
	encEntry, err := id.Encryption.ManifestEntry()
	if err != nil {
		t.Fatal(err)
	}
	now := int64(1800000000)
	manifest, err := send.SignManifest(send.EndpointManifest{
		Schema:         send.ManifestSchemaV2,
		SubjectDID:     id.Signing.DID,
		Seq:            3,
		UpdatedAt:      now,
		ExpiresAt:      now + 86400,
		EncryptionKeys: []send.ManifestEncryptionKey{encEntry},
	}, id.Signing)
	if err != nil {
		t.Fatal(err)
	}
	raw, err := json.Marshal(manifest)
	if err != nil {
		t.Fatal(err)
	}

	dir := t.TempDir()
	validPath := filepath.Join(dir, "manifest.json")
	if err := os.WriteFile(validPath, raw, 0600); err != nil {
		t.Fatal(err)
	}

	var runErr error
	out := captureOutput(t, &os.Stdout, func() {
		runErr = cmdVerifyManifest([]string{"-file", validPath, "-now", "1800000100"})
	})
	if runErr != nil {
		t.Fatalf("cmdVerifyManifest valid: %v", runErr)
	}
	if !strings.Contains(out, "ok: subject_did=") || !strings.Contains(out, "seq=3") {
		t.Fatalf("unexpected verify-manifest output: %q", out)
	}

	// Expired manifest
	if err := cmdVerifyManifest([]string{"-file", validPath, "-now", "1900000000"}); err == nil {
		t.Fatal("expected error for expired manifest")
	}

	// Missing file
	if err := cmdVerifyManifest([]string{"-file", filepath.Join(dir, "missing.json")}); err == nil {
		t.Fatal("expected error for missing file")
	}

	// Invalid JSON
	badJSONPath := filepath.Join(dir, "bad.json")
	_ = os.WriteFile(badJSONPath, []byte("{not-json"), 0600)
	if err := cmdVerifyManifest([]string{"-file", badJSONPath}); err == nil {
		t.Fatal("expected error for invalid JSON")
	}
}

func TestCmdVerifyReceipt(t *testing.T) {
	issuer, err := send.GenerateES256SigningKey()
	if err != nil {
		t.Fatal(err)
	}
	other, err := send.GenerateES256SigningKey()
	if err != nil {
		t.Fatal(err)
	}
	vc, err := send.IssueRecipientReceiptCredential(
		strings.Repeat("a", 64),
		strings.Repeat("b", 64),
		other.DID,
		issuer,
		1800000000_000,
	)
	if err != nil {
		t.Fatal(err)
	}
	raw, err := json.Marshal(vc)
	if err != nil {
		t.Fatal(err)
	}

	dir := t.TempDir()
	validPath := filepath.Join(dir, "receipt.json")
	if err := os.WriteFile(validPath, raw, 0600); err != nil {
		t.Fatal(err)
	}

	var runErr error
	out := captureOutput(t, &os.Stdout, func() {
		runErr = cmdVerifyReceipt([]string{"-file", validPath, "-issuer", issuer.DID})
	})
	if runErr != nil {
		t.Fatalf("cmdVerifyReceipt valid: %v", runErr)
	}
	if !strings.Contains(out, "ok: issuer="+issuer.DID) {
		t.Fatalf("unexpected verify-receipt output: %q", out)
	}

	// Wrong expected issuer
	if err := cmdVerifyReceipt([]string{"-file", validPath, "-issuer", other.DID}); err == nil {
		t.Fatal("expected error for untrusted issuer")
	}

	// Missing file
	if err := cmdVerifyReceipt([]string{"-file", filepath.Join(dir, "missing.json")}); err == nil {
		t.Fatal("expected error for missing file")
	}

	// Invalid JSON
	badJSONPath := filepath.Join(dir, "bad.json")
	_ = os.WriteFile(badJSONPath, []byte("[]"), 0600)
	if err := cmdVerifyReceipt([]string{"-file", badJSONPath}); err == nil {
		t.Fatal("expected error for invalid JSON")
	}
}

type mockE2ERelay struct {
	mu           sync.Mutex
	server       *httptest.Server
	issuer       *send.ES256SigningKey
	manifests    map[string]json.RawMessage
	inbox        map[string][]mockEnvelope
	failIssuer   bool
	failPublish  bool
	failSubmit   bool
	badSubRcpt   bool
	failInbox    bool
	emptyInbox   bool
	failAck      bool
	badDelivRcpt bool
}

type mockEnvelope struct {
	EnvelopeID string `json:"envelope_id"`
	Envelope   string `json:"envelope"`
	ReceivedAt int64  `json:"received_at"`
}

func newMockE2ERelay(t *testing.T) *mockE2ERelay {
	t.Helper()
	issuer, err := send.GenerateES256SigningKey()
	if err != nil {
		t.Fatal(err)
	}
	m := &mockE2ERelay{
		issuer:    issuer,
		manifests: make(map[string]json.RawMessage),
		inbox:     make(map[string][]mockEnvelope),
	}
	m.server = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		m.mu.Lock()
		defer m.mu.Unlock()

		switch {
		case r.Method == http.MethodGet && r.URL.Path == "/receipt-issuer":
			if m.failIssuer {
				http.Error(w, "issuer down", http.StatusInternalServerError)
				return
			}
			_ = json.NewEncoder(w).Encode(map[string]string{"issuer": m.issuer.DID})

		case r.Method == http.MethodGet && r.URL.Path == "/challenge":
			_ = json.NewEncoder(w).Encode(map[string]string{"nonce": "test-nonce-1"})

		case r.Method == http.MethodPut && strings.HasPrefix(r.URL.Path, "/manifests/"):
			if m.failPublish {
				http.Error(w, "publish error", http.StatusInternalServerError)
				return
			}
			kh := strings.TrimPrefix(r.URL.Path, "/manifests/")
			body, _ := io.ReadAll(r.Body)
			m.manifests[kh] = body
			_ = json.NewEncoder(w).Encode(map[string]any{"ok": true})

		case r.Method == http.MethodGet && strings.HasPrefix(r.URL.Path, "/manifests/"):
			kh := strings.TrimPrefix(r.URL.Path, "/manifests/")
			raw, ok := m.manifests[kh]
			if !ok {
				http.Error(w, "not found", http.StatusNotFound)
				return
			}
			w.Header().Set("Content-Type", "application/json")
			_, _ = w.Write(raw)

		case r.Method == http.MethodPost && r.URL.Path == "/submit":
			if m.failSubmit {
				http.Error(w, "submit error", http.StatusInternalServerError)
				return
			}
			bucket := r.Header.Get("x-delivery-recipient-bucket")
			coseBytes, _ := io.ReadAll(r.Body)
			envID := send.SHA256Hex(coseBytes)
			m.inbox[bucket] = append(m.inbox[bucket], mockEnvelope{
				EnvelopeID: envID,
				Envelope:   send.EnvelopePrefixSDD1 + base64.RawURLEncoding.EncodeToString(coseBytes),
				ReceivedAt: time.Now().UnixMilli(),
			})
			rcpt, _ := send.IssueReceiptCredential("SubmissionReceiptCredential", map[string]any{
				"id":               bucket,
				"envelope_id":      envID,
				"recipient_bucket": bucket,
			}, m.issuer, "", nil)
			if m.badSubRcpt {
				rcpt.Proof.ProofValue = "tampered"
			}
			_ = json.NewEncoder(w).Encode(map[string]any{"submission_receipt": rcpt})

		case r.Method == http.MethodGet && r.URL.Path == "/inbox":
			if m.failInbox {
				http.Error(w, "inbox error", http.StatusInternalServerError)
				return
			}
			if m.emptyInbox {
				_ = json.NewEncoder(w).Encode(map[string]any{"items": []mockEnvelope{}})
				return
			}
			did := r.Header.Get("x-delivery-did")
			kh, _ := send.KeyHashFromDid(did)
			_ = json.NewEncoder(w).Encode(map[string]any{"items": m.inbox[kh]})

		case r.Method == http.MethodPost && r.URL.Path == "/inbox/ack":
			if m.failAck {
				http.Error(w, "ack error", http.StatusInternalServerError)
				return
			}
			var body struct {
				EnvelopeIDs []string `json:"envelope_ids"`
			}
			_ = json.NewDecoder(r.Body).Decode(&body)
			receipts := make([]send.DeliveryReceiptCredential, 0, len(body.EnvelopeIDs))
			for _, id := range body.EnvelopeIDs {
				rcpt, _ := send.IssueReceiptCredential("RelayDeliveryReceiptCredential", map[string]any{
					"id":          id,
					"envelope_id": id,
				}, m.issuer, "", nil)
				if m.badDelivRcpt {
					rcpt.Proof.ProofValue = "bad-proof"
				}
				receipts = append(receipts, *rcpt)
			}
			_ = json.NewEncoder(w).Encode(send.AckResult{
				Removed:          len(body.EnvelopeIDs),
				DeliveryReceipts: receipts,
			})

		default:
			http.Error(w, "not found", http.StatusNotFound)
		}
	}))
	t.Cleanup(m.server.Close)
	return m
}

func TestCmdE2EAndErrorPaths(t *testing.T) {
	mock := newMockE2ERelay(t)

	// Happy path
	var err error
	out := captureOutput(t, &os.Stdout, func() {
		err = cmdE2E([]string{"-relay", mock.server.URL, "-message", "E2E test hello"})
	})
	if err != nil {
		t.Fatalf("cmdE2E happy path: %v", err)
	}
	if !strings.Contains(out, "ok: e2e passed") || !strings.Contains(out, "removed=1 receipts=1") {
		t.Fatalf("unexpected e2e output: %q", out)
	}

	// Error cases
	cases := []struct {
		name  string
		setup func(*mockE2ERelay)
		want  string
	}{
		{"issuer error", func(m *mockE2ERelay) { m.failIssuer = true }, "get receipt-issuer"},
		{"publish error", func(m *mockE2ERelay) { m.failPublish = true }, "publish manifest"},
		{"submit error", func(m *mockE2ERelay) { m.failSubmit = true }, "send text"},
		{"bad submission receipt", func(m *mockE2ERelay) { m.badSubRcpt = true }, "verify submission receipt"},
		{"inbox error", func(m *mockE2ERelay) { m.failInbox = true }, "fetch inbox"},
		{"empty inbox", func(m *mockE2ERelay) { m.emptyInbox = true }, "unexpected inbox items count=0"},
		{"ack error", func(m *mockE2ERelay) { m.failAck = true }, "ack:"},
		{"bad delivery receipt", func(m *mockE2ERelay) { m.badDelivRcpt = true }, "verify delivery receipt"},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			m := newMockE2ERelay(t)
			tc.setup(m)
			err := cmdE2E([]string{"-relay", m.server.URL})
			if err == nil || !strings.Contains(err.Error(), tc.want) {
				t.Fatalf("expected error containing %q, got %v", tc.want, err)
			}
		})
	}
}

func TestMainSubcommandDispatch(t *testing.T) {
	origArgs := os.Args
	defer func() { os.Args = origArgs }()

	// 1. keygen
	os.Args = []string{"send-interop", "keygen"}
	out := captureOutput(t, &os.Stdout, func() {
		main()
	})
	if !strings.Contains(out, `"did"`) {
		t.Fatalf("main keygen output missing did: %s", out)
	}

	// 2. verify-manifest
	id, _ := send.GenerateIdentity()
	encEntry, _ := id.Encryption.ManifestEntry()
	now := time.Now().Unix()
	manifest, _ := send.SignManifest(send.EndpointManifest{
		Schema:         send.ManifestSchemaV2,
		SubjectDID:     id.Signing.DID,
		Seq:            1,
		UpdatedAt:      now,
		ExpiresAt:      now + 86400,
		EncryptionKeys: []send.ManifestEncryptionKey{encEntry},
	}, id.Signing)
	dir := t.TempDir()
	mPath := filepath.Join(dir, "m.json")
	mBytes, _ := json.Marshal(manifest)
	_ = os.WriteFile(mPath, mBytes, 0600)

	os.Args = []string{"send-interop", "verify-manifest", "-file", mPath}
	out = captureOutput(t, &os.Stdout, func() {
		main()
	})
	if !strings.Contains(out, "ok: subject_did=") {
		t.Fatalf("main verify-manifest output: %q", out)
	}

	// 3. verify-receipt
	vc, _ := send.IssueRecipientReceiptCredential(strings.Repeat("c", 64), strings.Repeat("d", 64), id.Signing.DID, id.Signing, time.Now().UnixMilli())
	rPath := filepath.Join(dir, "r.json")
	rBytes, _ := json.Marshal(vc)
	_ = os.WriteFile(rPath, rBytes, 0600)

	os.Args = []string{"send-interop", "verify-receipt", "-file", rPath}
	out = captureOutput(t, &os.Stdout, func() {
		main()
	})
	if !strings.Contains(out, "ok: issuer=") {
		t.Fatalf("main verify-receipt output: %q", out)
	}

	// 4. e2e
	mock := newMockE2ERelay(t)
	os.Args = []string{"send-interop", "e2e", "-relay", mock.server.URL}
	out = captureOutput(t, &os.Stdout, func() {
		main()
	})
	if !strings.Contains(out, "ok: e2e passed") {
		t.Fatalf("main e2e output: %q", out)
	}
}
