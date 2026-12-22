// SPDX-License-Identifier: MIT OR Apache-2.0

package send

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"strings"
	"sync"
	"testing"
	"time"
)

// =============================================================================
// Helpers for Client & Client Extended Tests
// =============================================================================

type errWriter struct {
	failAfter int
	written   int
	short     bool
}

func (w *errWriter) Write(p []byte) (int, error) {
	if w.short {
		if len(p) > 0 {
			return len(p) - 1, nil
		}
		return 0, nil
	}
	if w.written >= w.failAfter {
		return 0, errors.New("simulated write failure")
	}
	w.written += len(p)
	return len(p), nil
}

type trailingErrReader struct {
	data []byte
	pos  int
	err  error
}

func (r *trailingErrReader) Read(p []byte) (int, error) {
	if r.pos < len(r.data) {
		n := copy(p, r.data[r.pos:])
		r.pos += n
		return n, nil
	}
	return 0, r.err
}

type coverageRelay struct {
	mu sync.Mutex

	server        *httptest.Server
	storageServer *httptest.Server

	issuerKey *ES256SigningKey

	manifests map[string]*EndpointManifest
	blobs     map[string][]byte
	aliases   map[string]AliasBindingRecord

	// Configurable overrides
	receiptIssuerVal string
	receiptIssuerErr int
	challengeNonce   string
	challengeErr     int
	sessionToken     string
	sessionErr       int
	manifestPutErr   int
	manifestGetErr   int
	submitErr        int
	submitUseArray   bool
	inboxPages       []coverageInboxPage
	inboxCallIdx     int
	inboxErr         int
	ackErr           int
	receiptsErr      int
	blobPutErr       int
	blobGetErr       int
	presignStatus    int
	presignURL       string
	storageGetStatus int
	successionErr    int
	aliasBindErr     int
	aliasResolveErr  int
	lastAliasBearer  string
	lastSubmitCT     string
	lastSubmitAuth   string
	lastAckAuth      string
	lastBlobACL      string
}

type coverageInboxPage struct {
	Items      []coverageInboxItem `json:"items"`
	NextCursor string              `json:"next_cursor,omitempty"`
}

type coverageInboxItem struct {
	EnvelopeID string `json:"envelope_id"`
	Envelope   string `json:"envelope"`
	ReceivedAt int64  `json:"received_at"`
}

func newCoverageRelay(t *testing.T) *coverageRelay {
	t.Helper()
	issuer, err := GenerateES256SigningKey()
	if err != nil {
		t.Fatal(err)
	}
	r := &coverageRelay{
		issuerKey:        issuer,
		receiptIssuerVal: issuer.DID,
		challengeNonce:   "cov-nonce-1",
		sessionToken:     "sdd_sess_validtoken123",
		manifests:        make(map[string]*EndpointManifest),
		blobs:            make(map[string][]byte),
		aliases:          make(map[string]AliasBindingRecord),
	}

	r.storageServer = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, req *http.Request) {
		r.mu.Lock()
		st := r.storageGetStatus
		blobID := strings.TrimPrefix(req.URL.Path, "/obj/")
		data, ok := r.blobs[blobID]
		r.mu.Unlock()
		if st != 0 {
			http.Error(w, "storage err", st)
			return
		}
		if !ok {
			http.Error(w, "not found", http.StatusNotFound)
			return
		}
		w.Header().Set("Content-Type", "application/octet-stream")
		_, _ = w.Write(data)
	}))
	t.Cleanup(r.storageServer.Close)

	r.server = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, req *http.Request) {
		r.mu.Lock()
		defer r.mu.Unlock()

		p := req.URL.Path
		switch {
		case req.Method == http.MethodGet && p == "/receipt-issuer":
			if r.receiptIssuerErr != 0 {
				http.Error(w, "err", r.receiptIssuerErr)
				return
			}
			_ = json.NewEncoder(w).Encode(map[string]string{"issuer": r.receiptIssuerVal})

		case req.Method == http.MethodGet && p == "/challenge":
			if r.challengeErr != 0 {
				http.Error(w, "challenge err", r.challengeErr)
				return
			}
			_ = json.NewEncoder(w).Encode(map[string]string{"nonce": r.challengeNonce})

		case req.Method == http.MethodPost && p == "/auth/session":
			if r.sessionErr != 0 {
				http.Error(w, "session err", r.sessionErr)
				return
			}
			var body map[string]any
			_ = json.NewDecoder(req.Body).Decode(&body)
			if _, hasDelegation := body["delegation_vc"]; hasDelegation {
				_ = json.NewEncoder(w).Encode(DelegatedSessionInfo{
					Token:        r.sessionToken,
					ExpiresAt:    time.Now().Unix() + 600,
					PrincipalDID: fmt.Sprint(body["did"]),
					ActorDID:     fmt.Sprint(body["actor_did"]),
					SigningKeyID: fmt.Sprint(body["signing_key_id"]),
					Scopes:       []string{DelegationScopeInboxRead, DelegationScopeEnvelopeSend},
				})
				return
			}
			_ = json.NewEncoder(w).Encode(map[string]string{"token": r.sessionToken})

		case req.Method == http.MethodPut && strings.HasPrefix(p, "/manifests/"):
			if r.manifestPutErr != 0 {
				http.Error(w, "put manifest err", r.manifestPutErr)
				return
			}
			kh := strings.TrimPrefix(p, "/manifests/")
			var m EndpointManifest
			if err := json.NewDecoder(req.Body).Decode(&m); err != nil {
				http.Error(w, err.Error(), http.StatusBadRequest)
				return
			}
			r.manifests[kh] = &m
			_ = json.NewEncoder(w).Encode(map[string]any{"ok": true})

		case req.Method == http.MethodGet && strings.HasPrefix(p, "/manifests/"):
			if r.manifestGetErr != 0 {
				http.Error(w, "get manifest err", r.manifestGetErr)
				return
			}
			kh := strings.TrimPrefix(p, "/manifests/")
			m := r.manifests[kh]
			if m == nil {
				http.Error(w, "not found", http.StatusNotFound)
				return
			}
			_ = json.NewEncoder(w).Encode(m)

		case req.Method == http.MethodPost && strings.HasPrefix(p, "/manifests/") && strings.HasSuffix(p, "/succeed"):
			if r.successionErr != 0 {
				http.Error(w, "succession err", r.successionErr)
				return
			}
			_ = json.NewEncoder(w).Encode(map[string]any{"status": "succeeded"})

		case req.Method == http.MethodPost && p == "/submit":
			r.lastSubmitCT = req.Header.Get("content-type")
			r.lastSubmitAuth = req.Header.Get("authorization")
			if r.submitErr != 0 {
				http.Error(w, "submit err", r.submitErr)
				return
			}
			rcpt, _ := IssueReceiptCredential("SubmissionReceiptCredential", map[string]any{
				"id":          "sub",
				"envelope_id": strings.Repeat("e", 64),
			}, r.issuerKey, "", nil)
			if r.submitUseArray {
				_ = json.NewEncoder(w).Encode(map[string]any{
					"submission_receipts": []DeliveryReceiptCredential{*rcpt},
				})
				return
			}
			_ = json.NewEncoder(w).Encode(map[string]any{
				"submission_receipt": rcpt,
			})

		case req.Method == http.MethodGet && p == "/inbox":
			if r.inboxErr != 0 {
				http.Error(w, "inbox err", r.inboxErr)
				return
			}
			if r.inboxCallIdx < len(r.inboxPages) {
				pg := r.inboxPages[r.inboxCallIdx]
				r.inboxCallIdx++
				_ = json.NewEncoder(w).Encode(pg)
				return
			}
			_ = json.NewEncoder(w).Encode(coverageInboxPage{})

		case req.Method == http.MethodPost && p == "/inbox/ack":
			r.lastAckAuth = req.Header.Get("authorization")
			if r.ackErr != 0 {
				http.Error(w, "ack err", r.ackErr)
				return
			}
			_ = json.NewEncoder(w).Encode(AckResult{Removed: 1})

		case req.Method == http.MethodGet && strings.HasPrefix(p, "/receipts/"):
			if r.receiptsErr != 0 {
				http.Error(w, "receipts err", r.receiptsErr)
				return
			}
			envID := strings.TrimPrefix(p, "/receipts/")
			_ = json.NewEncoder(w).Encode(ReceiptRecord{
				EnvelopeID:      envID,
				RecipientBucket: strings.Repeat("f", 64),
			})

		case req.Method == http.MethodPut && strings.HasPrefix(p, "/blobs/"):
			r.lastBlobACL = req.Header.Get("x-delivery-recipients")
			if r.blobPutErr != 0 {
				http.Error(w, "blob put err", r.blobPutErr)
				return
			}
			id := strings.TrimPrefix(p, "/blobs/")
			data, _ := io.ReadAll(req.Body)
			r.blobs[id] = data
			_ = json.NewEncoder(w).Encode(map[string]any{"ok": true})

		case req.Method == http.MethodGet && strings.HasPrefix(p, "/blobs/") && strings.HasSuffix(p, "/presign-download"):
			if r.presignStatus != 0 {
				http.Error(w, "presign status", r.presignStatus)
				return
			}
			id := strings.TrimSuffix(strings.TrimPrefix(p, "/blobs/"), "/presign-download")
			u := r.presignURL
			if u == "" {
				u = r.storageServer.URL + "/obj/" + id
			}
			if u == "<EMPTY>" {
				u = ""
			}
			_ = json.NewEncoder(w).Encode(map[string]string{"download_url": u})

		case req.Method == http.MethodGet && strings.HasPrefix(p, "/blobs/"):
			if r.blobGetErr != 0 {
				http.Error(w, "blob get err", r.blobGetErr)
				return
			}
			id := strings.TrimPrefix(p, "/blobs/")
			data, ok := r.blobs[id]
			if !ok {
				http.Error(w, "not found", http.StatusNotFound)
				return
			}
			w.Header().Set("Content-Type", "application/octet-stream")
			_, _ = w.Write(data)

		case req.Method == http.MethodPost && p == "/aliases/bind":
			if r.aliasBindErr != 0 {
				http.Error(w, "alias bind err", r.aliasBindErr)
				return
			}
			var body struct {
				Alias       string `json:"alias"`
				DisplayName string `json:"display_name"`
			}
			_ = json.NewDecoder(req.Body).Decode(&body)
			did := req.Header.Get("x-delivery-did")
			kh, _ := KeyHashFromDid(did)
			rec := AliasBindingRecord{
				Alias:       body.Alias,
				AliasKey:    strings.ToLower(body.Alias),
				DID:         did,
				KeyHash:     kh,
				DisplayName: body.DisplayName,
			}
			r.aliases[body.Alias] = rec
			_ = json.NewEncoder(w).Encode(rec)

		case req.Method == http.MethodGet && p == "/aliases/resolve":
			r.lastAliasBearer = req.Header.Get("authorization")
			if r.aliasResolveErr != 0 {
				http.Error(w, "alias resolve err", r.aliasResolveErr)
				return
			}
			alias := req.URL.Query().Get("alias")
			rec, ok := r.aliases[alias]
			if !ok {
				http.Error(w, "not found", http.StatusNotFound)
				return
			}
			_ = json.NewEncoder(w).Encode(rec)

		default:
			http.Error(w, "not found: "+req.Method+" "+p, http.StatusNotFound)
		}
	}))
	t.Cleanup(r.server.Close)
	return r
}

// =============================================================================
// 1. client.go Coverage Tests
// =============================================================================

func TestClientCoverageCoreAndDelegatedEndpoints(t *testing.T) {
	ctx := context.Background()
	mock := newCoverageRelay(t)
	client := NewClient(mock.server.URL)

	// RelayStatusError.Error() & default httpClient fallback
	rse := &RelayStatusError{Status: 418, Body: "teapot"}
	if got := rse.Error(); got != "relay returned HTTP 418: teapot" {
		t.Fatalf("unexpected RelayStatusError.Error(): %q", got)
	}
	bareClient := &Client{RelayBase: mock.server.URL}
	if bareClient.httpClient() != http.DefaultClient {
		t.Fatal("expected http.DefaultClient when HTTPClient is nil")
	}

	// GetReceiptIssuer: success, empty, HTTP 500, invalid URL
	iss, err := client.GetReceiptIssuer(ctx)
	if err != nil || iss != mock.issuerKey.DID {
		t.Fatalf("GetReceiptIssuer: got (%q, %v)", iss, err)
	}
	mock.mu.Lock()
	mock.receiptIssuerVal = ""
	mock.mu.Unlock()
	if _, err := client.GetReceiptIssuer(ctx); err == nil {
		t.Fatal("expected error for empty receipt issuer")
	}
	mock.mu.Lock()
	mock.receiptIssuerErr = http.StatusInternalServerError
	mock.mu.Unlock()
	if _, err := client.GetReceiptIssuer(ctx); err == nil {
		t.Fatal("expected 500 error for GetReceiptIssuer")
	}
	mock.mu.Lock()
	mock.receiptIssuerErr = 0
	mock.receiptIssuerVal = mock.issuerKey.DID
	mock.mu.Unlock()
	if _, err := NewClient("://bad-url").GetReceiptIssuer(ctx); err == nil {
		t.Fatal("expected bad URL error")
	}

	alice, _ := GenerateIdentity()
	bob, _ := GenerateIdentity()
	bobP256, _ := GenerateP256EncryptionKey("#enc-p256")
	bobKH, _ := bob.KeyHash()

	// Challenge errors: empty nonce, HTTP 500
	mock.mu.Lock()
	mock.challengeNonce = ""
	mock.mu.Unlock()
	if _, err := client.BuildChallengeHeaders(ctx, alice.Signing); err == nil {
		t.Fatal("expected empty nonce error")
	}
	mock.mu.Lock()
	mock.challengeErr = http.StatusInternalServerError
	mock.mu.Unlock()
	if _, err := client.BuildChallengeHeaders(ctx, alice.Signing); err == nil {
		t.Fatal("expected challenge HTTP 500 error")
	}
	mock.mu.Lock()
	mock.challengeErr = 0
	mock.challengeNonce = "cov-nonce-1"
	mock.mu.Unlock()

	// CreateAuthSession: success, invalid token prefix, HTTP 500, challenge fail
	tok, err := client.CreateAuthSession(ctx, alice.Signing)
	if err != nil || tok != "sdd_sess_validtoken123" {
		t.Fatalf("CreateAuthSession: got (%q, %v)", tok, err)
	}
	mock.mu.Lock()
	mock.sessionToken = "invalid_prefix"
	mock.mu.Unlock()
	if _, err := client.CreateAuthSession(ctx, alice.Signing); err == nil {
		t.Fatal("expected invalid token prefix error")
	}
	mock.mu.Lock()
	mock.sessionErr = http.StatusForbidden
	mock.mu.Unlock()
	if _, err := client.CreateAuthSession(ctx, alice.Signing); err == nil {
		t.Fatal("expected 403 session error")
	}
	mock.mu.Lock()
	mock.sessionErr = 0
	mock.sessionToken = "sdd_sess_validtoken123"
	mock.mu.Unlock()

	// PublishManifest with extra key + error
	man, err := client.PublishManifest(ctx, bob, 1, bobP256)
	if err != nil || len(man.EncryptionKeys) != 2 {
		t.Fatalf("PublishManifest with extra key: err=%v keys=%d", err, len(man.EncryptionKeys))
	}
	mock.mu.Lock()
	mock.manifestPutErr = http.StatusConflict
	mock.mu.Unlock()
	if _, err := client.PublishManifest(ctx, bob, 2); err == nil {
		t.Fatal("expected PublishManifest 409 error")
	}
	mock.mu.Lock()
	mock.manifestPutErr = 0
	mock.mu.Unlock()

	// PublishSignedManifest: nil, bad DID, success, HTTP error
	if err := client.PublishSignedManifest(ctx, nil); err == nil {
		t.Fatal("expected error for nil manifest")
	}
	if err := client.PublishSignedManifest(ctx, &EndpointManifest{SubjectDID: "bad"}); err == nil {
		t.Fatal("expected error for bad DID")
	}
	if err := client.PublishSignedManifest(ctx, man); err != nil {
		t.Fatalf("PublishSignedManifest: %v", err)
	}
	mock.mu.Lock()
	mock.manifestPutErr = http.StatusInternalServerError
	mock.mu.Unlock()
	if err := client.PublishSignedManifest(ctx, man); err == nil {
		t.Fatal("expected PublishSignedManifest 500 error")
	}
	mock.mu.Lock()
	mock.manifestPutErr = 0
	mock.mu.Unlock()

	// GetManifest: bad digest, 404, subject_did mismatch, tampered proof
	if _, err := client.GetManifest(ctx, "not-hex"); err == nil {
		t.Fatal("expected invalid digest error")
	}
	if _, err := client.GetManifest(ctx, strings.Repeat("0", 64)); err == nil {
		t.Fatal("expected 404 error")
	}
	aliceKH, _ := alice.KeyHash()
	mock.mu.Lock()
	mock.manifests[aliceKH] = man // bob's manifest stored under alice's key_hash!
	mock.mu.Unlock()
	if _, err := client.GetManifest(ctx, aliceKH); !errors.Is(err, ErrInvalidManifest) {
		t.Fatalf("expected ErrInvalidManifest for key_hash mismatch, got %v", err)
	}
	tamperedMan := *man
	tamperedMan.Proof = "bad"
	mock.mu.Lock()
	mock.manifests[aliceKH] = &tamperedMan
	mock.mu.Unlock()
	if _, err := client.GetManifest(ctx, aliceKH); err == nil {
		t.Fatal("expected verify error for tampered manifest")
	}

	// Seal an envelope for SubmitEnvelopeBinary & SubmitEnvelopeJSON
	sealed, err := SealDeliveryEnvelope(SealEnvelopeRequest{
		Sender:            alice.Signing,
		RecipientManifest: man,
		DocID:             "doc-cov-1",
		ContentType:       "text/plain",
		Payload:           DeliveryPayload{Kind: "text", Text: "hi"},
		NowSec:            time.Now().Unix(),
	})
	if err != nil {
		t.Fatal(err)
	}

	// SubmitEnvelopeBinary: bad digest, empty relayBase, nil senderAuth, HTTP error
	if _, err := client.SubmitEnvelopeBinary(ctx, "", "bad", sealed.Bytes, nil); err == nil {
		t.Fatal("expected bad digest error")
	}
	if res, err := client.SubmitEnvelopeBinary(ctx, "", bobKH, sealed.Bytes, nil); err != nil || res.EnvelopeID != sealed.EnvelopeID {
		t.Fatalf("SubmitEnvelopeBinary(nil auth): got (%+v, %v)", res, err)
	}
	mock.mu.Lock()
	mock.submitErr = http.StatusBadRequest
	mock.mu.Unlock()
	if _, err := client.SubmitEnvelopeBinary(ctx, "", bobKH, sealed.Bytes, alice.Signing); err == nil {
		t.Fatal("expected submit 400 error")
	}
	mock.mu.Lock()
	mock.submitErr = 0
	mock.mu.Unlock()

	// SubmitEnvelopeJSON: success (single receipt), success (receipts array), empty relayBase, nil/non-nil auth, bad digest, error
	if _, err := client.SubmitEnvelopeJSON(ctx, "", "bad", sealed, nil); err == nil {
		t.Fatal("expected bad digest error")
	}
	resJSON, err := client.SubmitEnvelopeJSON(ctx, "", bobKH, sealed, alice.Signing)
	if err != nil || resJSON.SubmissionReceipt == nil {
		t.Fatalf("SubmitEnvelopeJSON: got (%+v, %v)", resJSON, err)
	}
	mock.mu.Lock()
	mock.submitUseArray = true
	mock.mu.Unlock()
	resJSONArr, err := client.SubmitEnvelopeJSON(ctx, mock.server.URL, bobKH, sealed, nil)
	if err != nil || resJSONArr.SubmissionReceipt == nil {
		t.Fatalf("SubmitEnvelopeJSON array fallback: got (%+v, %v)", resJSONArr, err)
	}
	mock.mu.Lock()
	mock.submitUseArray = false
	mock.submitErr = http.StatusInternalServerError
	mock.mu.Unlock()
	if _, err := client.SubmitEnvelopeJSON(ctx, "", bobKH, sealed, nil); err == nil {
		t.Fatal("expected SubmitEnvelopeJSON 500 error")
	}
	mock.mu.Lock()
	mock.submitErr = 0
	mock.mu.Unlock()

	// SendPayload: binary=false, pointer *DeliveryPayload with CallID, empty Relays, multi-relay failover
	if _, err := client.SendPayload(ctx, alice, bobKH, "", "", &DeliveryPayload{Kind: "webrtc.offer", CallID: "call-1", Text: "sdp"}, false); err != nil {
		t.Fatalf("SendPayload(binary=false, *DeliveryPayload): %v", err)
	}
	// Manifest with empty Relays falls back to c.RelayBase
	noRelayMan, _ := SignManifest(EndpointManifest{
		Schema:         ManifestSchemaV2,
		SubjectDID:     bob.Signing.DID,
		Seq:            2,
		UpdatedAt:      time.Now().Unix(),
		ExpiresAt:      time.Now().Unix() + 86400,
		EncryptionKeys: man.EncryptionKeys,
		Relays:         nil,
	}, bob.Signing)
	mock.mu.Lock()
	mock.manifests[bobKH] = noRelayMan
	mock.mu.Unlock()
	if _, err := client.SendPayload(ctx, alice, bobKH, "doc-explicit", "application/json", DeliveryPayload{Kind: "text", Text: "no relay"}, true); err != nil {
		t.Fatalf("SendPayload(empty relays): %v", err)
	}
	// Multi-relay failover: priority 1 fails (closed server), priority 2 succeeds
	deadSrv := httptest.NewServer(http.NotFoundHandler())
	deadURL := deadSrv.URL
	deadSrv.Close()
	failoverMan, _ := SignManifest(EndpointManifest{
		Schema:         ManifestSchemaV2,
		SubjectDID:     bob.Signing.DID,
		Seq:            3,
		UpdatedAt:      time.Now().Unix(),
		ExpiresAt:      time.Now().Unix() + 86400,
		EncryptionKeys: man.EncryptionKeys,
		Relays: []RelayEndpoint{
			{Priority: 2, URL: mock.server.URL, Provider: "backup"},
			{Priority: 1, URL: deadURL, Provider: "dead"},
		},
	}, bob.Signing)
	mock.mu.Lock()
	mock.manifests[bobKH] = failoverMan
	mock.mu.Unlock()
	if _, err := client.SendPayload(ctx, alice, bobKH, "", "", DeliveryPayload{Kind: "text", Text: "failover"}, true); err != nil {
		t.Fatalf("SendPayload(failover): %v", err)
	}
	// All relays fail
	mock.mu.Lock()
	mock.submitErr = http.StatusBadGateway
	mock.mu.Unlock()
	if _, err := client.SendPayload(ctx, alice, bobKH, "", "", DeliveryPayload{Kind: "text", Text: "all fail"}, true); err == nil {
		t.Fatal("expected SendPayload to fail when all relays fail")
	}
	mock.mu.Lock()
	mock.submitErr = 0
	mock.manifests[bobKH] = man
	mock.mu.Unlock()

	// FetchInbox: multi-page pagination with sinceMs, cursor too long, duplicate cursor, open failure, envelope_id mismatch
	mock.mu.Lock()
	mock.inboxCallIdx = 0
	mock.inboxPages = []coverageInboxPage{
		{
			Items:      []coverageInboxItem{{EnvelopeID: sealed.EnvelopeID, Envelope: sealed.Envelope, ReceivedAt: 1000}},
			NextCursor: "cursor-page-2",
		},
		{
			Items: []coverageInboxItem{{EnvelopeID: sealed.EnvelopeID, Envelope: sealed.Envelope, ReceivedAt: 2000}},
		},
	}
	mock.mu.Unlock()
	items, err := client.FetchInbox(ctx, bob, 500, bobP256)
	if err != nil || len(items) != 2 {
		t.Fatalf("FetchInbox multi-page: got (%d, %v)", len(items), err)
	}
	// Cursor too long
	mock.mu.Lock()
	mock.inboxCallIdx = 0
	mock.inboxPages = []coverageInboxPage{{NextCursor: strings.Repeat("x", maxCursorLen+1)}}
	mock.mu.Unlock()
	if _, err := client.FetchInbox(ctx, bob, 0); err == nil {
		t.Fatal("expected excessive cursor error")
	}
	// Duplicate cursor
	mock.mu.Lock()
	mock.inboxCallIdx = 0
	mock.inboxPages = []coverageInboxPage{{NextCursor: "dup"}, {NextCursor: "dup"}}
	mock.mu.Unlock()
	if _, err := client.FetchInbox(ctx, bob, 0); err == nil {
		t.Fatal("expected duplicate cursor error")
	}
	// Open failure
	mock.mu.Lock()
	mock.inboxCallIdx = 0
	mock.inboxPages = []coverageInboxPage{{Items: []coverageInboxItem{{EnvelopeID: strings.Repeat("1", 64), Envelope: "sdd1:invalid"}}}}
	mock.mu.Unlock()
	if _, err := client.FetchInbox(ctx, bob, 0); err == nil {
		t.Fatal("expected open envelope failure")
	}
	// Envelope ID mismatch
	mock.mu.Lock()
	mock.inboxCallIdx = 0
	mock.inboxPages = []coverageInboxPage{{Items: []coverageInboxItem{{EnvelopeID: strings.Repeat("9", 64), Envelope: sealed.Envelope}}}}
	mock.mu.Unlock()
	if _, err := client.FetchInbox(ctx, bob, 0); err == nil {
		t.Fatal("expected envelope_id mismatch error")
	}
	// HTTP 500
	mock.mu.Lock()
	mock.inboxErr = http.StatusInternalServerError
	mock.mu.Unlock()
	if _, err := client.FetchInbox(ctx, bob, 0); err == nil {
		t.Fatal("expected inbox 500 error")
	}
	mock.mu.Lock()
	mock.inboxErr = 0
	mock.mu.Unlock()

	// AckEnvelopes: without receipts, with receipts, HTTP error
	if ackRes, err := client.AckEnvelopes(ctx, bob, []string{sealed.EnvelopeID}, nil); err != nil || ackRes.Removed != 1 {
		t.Fatalf("AckEnvelopes(nil receipts): got (%+v, %v)", ackRes, err)
	}
	recVC, _ := IssueRecipientReceiptCredential(sealed.EnvelopeID, SHA256Hex([]byte("x")), alice.Signing.DID, bob.Signing, 0)
	if _, err := client.AckEnvelopes(ctx, bob, []string{sealed.EnvelopeID}, map[string]*DeliveryReceiptCredential{sealed.EnvelopeID: recVC}); err != nil {
		t.Fatalf("AckEnvelopes(with receipts): %v", err)
	}
	mock.mu.Lock()
	mock.ackErr = http.StatusInternalServerError
	mock.mu.Unlock()
	if _, err := client.AckEnvelopes(ctx, bob, []string{sealed.EnvelopeID}, nil); err == nil {
		t.Fatal("expected ack 500 error")
	}
	mock.mu.Lock()
	mock.ackErr = 0
	mock.mu.Unlock()

	// GetReceipts: success, bad digest, HTTP error
	if _, err := client.GetReceipts(ctx, bob.Signing, "bad"); err == nil {
		t.Fatal("expected bad digest error")
	}
	if rec, err := client.GetReceipts(ctx, bob.Signing, sealed.EnvelopeID); err != nil || rec.EnvelopeID != sealed.EnvelopeID {
		t.Fatalf("GetReceipts: got (%+v, %v)", rec, err)
	}
	mock.mu.Lock()
	mock.receiptsErr = http.StatusNotFound
	mock.mu.Unlock()
	if _, err := client.GetReceipts(ctx, bob.Signing, sealed.EnvelopeID); err == nil {
		t.Fatal("expected GetReceipts 404 error")
	}
	mock.mu.Lock()
	mock.receiptsErr = 0
	mock.mu.Unlock()

	// UploadBlob & DownloadBlob
	blobID := SHA256Hex([]byte("blob-content"))
	if err := client.UploadBlob(ctx, alice.Signing, "bad", []byte("x"), nil); err == nil {
		t.Fatal("expected UploadBlob bad digest error")
	}
	if err := client.UploadBlob(ctx, alice.Signing, blobID, []byte("blob-content"), []string{bobKH}); err != nil {
		t.Fatalf("UploadBlob: %v", err)
	}
	if _, err := client.DownloadBlob(ctx, bob.Signing, "bad"); err == nil {
		t.Fatal("expected DownloadBlob bad digest error")
	}
	gotBlob, err := client.DownloadBlob(ctx, bob.Signing, blobID)
	if err != nil || string(gotBlob) != "blob-content" {
		t.Fatalf("DownloadBlob: got (%q, %v)", string(gotBlob), err)
	}
	if _, err := client.DownloadBlob(ctx, bob.Signing, strings.Repeat("0", 64)); err == nil {
		t.Fatal("expected DownloadBlob 404 error")
	}

	// SubmitKeySuccession: nil args, success, HTTP error
	newRoot, _ := GenerateES256SigningKey()
	succCert, err := SignKeySuccession(alice.Signing, newRoot, time.Now().Unix())
	if err != nil {
		t.Fatal(err)
	}
	if _, err := client.SubmitKeySuccession(ctx, nil, succCert); err == nil {
		t.Fatal("expected nil oldRoot error")
	}
	if _, err := client.SubmitKeySuccession(ctx, alice.Signing, nil); err == nil {
		t.Fatal("expected nil cert error")
	}
	if out, err := client.SubmitKeySuccession(ctx, alice.Signing, succCert); err != nil || out["status"] != "succeeded" {
		t.Fatalf("SubmitKeySuccession: got (%+v, %v)", out, err)
	}
	mock.mu.Lock()
	mock.successionErr = http.StatusBadRequest
	mock.mu.Unlock()
	if _, err := client.SubmitKeySuccession(ctx, alice.Signing, succCert); err == nil {
		t.Fatal("expected SubmitKeySuccession 400 error")
	}
	mock.mu.Lock()
	mock.successionErr = 0
	mock.mu.Unlock()

	// Delegated Agent Session & Token Methods (Profile E)
	agent, _ := GenerateES256SigningKey()
	nowMs := time.Now().UnixMilli()
	delVC, err := IssueDelegationCredential(bob.Signing, AgentDelegationSubject{
		ID:           agent.DID,
		PrincipalDID: bob.Signing.DID,
		SigningKeyID: "#agent-1",
		ActorType:    ActorTypeAiAgent,
		Scopes:       []string{DelegationScopeInboxRead, DelegationScopeInboxAck, DelegationScopeEnvelopeSend},
	}, "urn:uuid:del-1", nowMs-10_000, nowMs+3_600_000)
	if err != nil {
		t.Fatal(err)
	}

	// ExchangeDelegatedSession: nil args, bad principalDID, empty nonce, challenge fail, session fail, success
	if _, err := client.ExchangeDelegatedSession(ctx, nil, bob.Signing.DID, delVC, nil); err == nil {
		t.Fatal("expected nil agent error")
	}
	if _, err := client.ExchangeDelegatedSession(ctx, agent, "not-a-did", delVC, nil); err == nil {
		t.Fatal("expected invalid principalDID error")
	}
	mock.mu.Lock()
	mock.challengeNonce = ""
	mock.mu.Unlock()
	if _, err := client.ExchangeDelegatedSession(ctx, agent, bob.Signing.DID, delVC, nil); err == nil {
		t.Fatal("expected empty nonce error")
	}
	mock.mu.Lock()
	mock.challengeNonce = "cov-nonce-1"
	mock.sessionErr = http.StatusForbidden
	mock.mu.Unlock()
	if _, err := client.ExchangeDelegatedSession(ctx, agent, bob.Signing.DID, delVC, nil); err == nil {
		t.Fatal("expected session 403 error")
	}
	mock.mu.Lock()
	mock.sessionErr = 0
	mock.mu.Unlock()
	sessInfo, err := client.ExchangeDelegatedSession(ctx, agent, bob.Signing.DID, delVC, []string{DelegationScopeInboxRead})
	if err != nil || sessInfo.Token != "sdd_sess_validtoken123" {
		t.Fatalf("ExchangeDelegatedSession: got (%+v, %v)", sessInfo, err)
	}

	// FetchInboxWithToken: multi-page + error paths
	mock.mu.Lock()
	mock.inboxCallIdx = 0
	mock.inboxPages = []coverageInboxPage{
		{
			Items:      []coverageInboxItem{{EnvelopeID: sealed.EnvelopeID, Envelope: sealed.Envelope, ReceivedAt: 100}},
			NextCursor: "tok-cursor-2",
		},
		{
			Items: []coverageInboxItem{{EnvelopeID: "", Envelope: sealed.Envelope, ReceivedAt: 200}},
		},
	}
	mock.mu.Unlock()
	tokItems, err := client.FetchInboxWithToken(ctx, sessInfo.Token, bob.Signing.DID, 10, bob.Encryption)
	if err != nil || len(tokItems) != 2 {
		t.Fatalf("FetchInboxWithToken: got (%d, %v)", len(tokItems), err)
	}
	// Cursor too long / duplicate / open fail / envelope_id mismatch / HTTP error
	mock.mu.Lock()
	mock.inboxCallIdx = 0
	mock.inboxPages = []coverageInboxPage{{NextCursor: strings.Repeat("z", maxCursorLen+1)}}
	mock.mu.Unlock()
	if _, err := client.FetchInboxWithToken(ctx, sessInfo.Token, bob.Signing.DID, 0, bob.Encryption); err == nil {
		t.Fatal("expected cursor too long error")
	}
	mock.mu.Lock()
	mock.inboxCallIdx = 0
	mock.inboxPages = []coverageInboxPage{{NextCursor: "dup"}, {NextCursor: "dup"}}
	mock.mu.Unlock()
	if _, err := client.FetchInboxWithToken(ctx, sessInfo.Token, bob.Signing.DID, 0, bob.Encryption); err == nil {
		t.Fatal("expected duplicate cursor error")
	}
	mock.mu.Lock()
	mock.inboxCallIdx = 0
	mock.inboxPages = []coverageInboxPage{{Items: []coverageInboxItem{{EnvelopeID: strings.Repeat("1", 64), Envelope: "sdd1:bad"}}}}
	mock.mu.Unlock()
	if _, err := client.FetchInboxWithToken(ctx, sessInfo.Token, bob.Signing.DID, 0, bob.Encryption); err == nil {
		t.Fatal("expected open error")
	}
	mock.mu.Lock()
	mock.inboxCallIdx = 0
	mock.inboxPages = []coverageInboxPage{{Items: []coverageInboxItem{{EnvelopeID: strings.Repeat("2", 64), Envelope: sealed.Envelope}}}}
	mock.mu.Unlock()
	if _, err := client.FetchInboxWithToken(ctx, sessInfo.Token, bob.Signing.DID, 0, bob.Encryption); err == nil {
		t.Fatal("expected envelope_id mismatch")
	}
	mock.mu.Lock()
	mock.inboxErr = http.StatusUnauthorized
	mock.mu.Unlock()
	if _, err := client.FetchInboxWithToken(ctx, sessInfo.Token, bob.Signing.DID, 0, bob.Encryption); err == nil {
		t.Fatal("expected 401 error")
	}
	mock.mu.Lock()
	mock.inboxErr = 0
	mock.mu.Unlock()

	// SubmitEnvelopeWithToken: success, empty relayBase, bad digest, HTTP error
	if _, err := client.SubmitEnvelopeWithToken(ctx, "", "bad", sealed.Bytes, sessInfo.Token); err == nil {
		t.Fatal("expected bad digest error")
	}
	if res, err := client.SubmitEnvelopeWithToken(ctx, "", bobKH, sealed.Bytes, sessInfo.Token); err != nil || res.EnvelopeID != sealed.EnvelopeID {
		t.Fatalf("SubmitEnvelopeWithToken: got (%+v, %v)", res, err)
	}
	mock.mu.Lock()
	mock.submitErr = http.StatusForbidden
	mock.mu.Unlock()
	if _, err := client.SubmitEnvelopeWithToken(ctx, mock.server.URL, bobKH, sealed.Bytes, sessInfo.Token); err == nil {
		t.Fatal("expected 403 error")
	}
	mock.mu.Lock()
	mock.submitErr = 0
	mock.mu.Unlock()

	// AckEnvelopeAsAgent: nil agent, success, HTTP error
	delDigest, _ := ComputeDelegationDigest(delVC)
	if _, err := client.AckEnvelopeAsAgent(ctx, sessInfo.Token, nil, bob.Signing.DID, delDigest, sealed.EnvelopeID); err == nil {
		t.Fatal("expected nil agent error")
	}
	if ackRes, err := client.AckEnvelopeAsAgent(ctx, sessInfo.Token, agent, bob.Signing.DID, delDigest, sealed.EnvelopeID); err != nil || ackRes.Removed != 1 {
		t.Fatalf("AckEnvelopeAsAgent: got (%+v, %v)", ackRes, err)
	}
	mock.mu.Lock()
	mock.ackErr = http.StatusForbidden
	mock.mu.Unlock()
	if _, err := client.AckEnvelopeAsAgent(ctx, sessInfo.Token, agent, bob.Signing.DID, delDigest, sealed.EnvelopeID); err == nil {
		t.Fatal("expected 403 error")
	}
}

// =============================================================================
// 2. client_extended.go Coverage Tests
// =============================================================================

func TestClientExtendedCoverage(t *testing.T) {
	ctx := context.Background()
	mock := newCoverageRelay(t)
	client := NewClient(mock.server.URL)

	alice, _ := GenerateIdentity()
	bob, _ := GenerateIdentity()
	bobKH, _ := bob.KeyHash()
	if _, err := client.PublishManifest(ctx, bob, 1); err != nil {
		t.Fatal(err)
	}

	// SignWellKnownDescriptor & VerifyWellKnownDescriptor
	desc, err := SignWellKnownDescriptor(WellKnownSendDescriptor{
		Relays: []RelayEndpoint{{Priority: 1, URL: mock.server.URL, Provider: "custom"}},
	}, alice.Signing)
	if err != nil {
		t.Fatalf("SignWellKnownDescriptor: %v", err)
	}
	if err := VerifyWellKnownDescriptor(desc); err != nil {
		t.Fatalf("VerifyWellKnownDescriptor valid: %v", err)
	}
	// Error branches of VerifyWellKnownDescriptor
	if err := VerifyWellKnownDescriptor(nil); err == nil {
		t.Fatal("expected nil error")
	}
	badDID := *desc
	badDID.DID = "invalid"
	if err := VerifyWellKnownDescriptor(&badDID); err == nil {
		t.Fatal("expected invalid DID error")
	}
	badKH := *desc
	badKH.KeyHash = strings.Repeat("0", 64)
	if err := VerifyWellKnownDescriptor(&badKH); err == nil {
		t.Fatal("expected key_hash mismatch error")
	}
	noProof := *desc
	noProof.Proof = ""
	if err := VerifyWellKnownDescriptor(&noProof); err == nil {
		t.Fatal("expected missing proof error")
	}
	badB64 := *desc
	badB64.Proof = "%%%invalid"
	if err := VerifyWellKnownDescriptor(&badB64); err == nil {
		t.Fatal("expected bad base64url error")
	}
	wrongSignerCose, _ := SignCOSE1([]byte(`{}`), bob.Signing, bob.Signing.DID+"#root", nil, nil)
	badSig := *desc
	badSig.Proof = base64.RawURLEncoding.EncodeToString(wrongSignerCose)
	if err := VerifyWellKnownDescriptor(&badSig); err == nil {
		t.Fatal("expected COSE verify failure")
	}
	// Non-sorted (Rust serde_json style) payload signed by alice should pass canonical comparison!
	unsortedPayload := fmt.Sprintf(`{"schema":%q,"did":%q,"key_hash":%q,"relays":[{"priority":1,"url":%q,"provider":"custom"}]}`,
		desc.Schema, desc.DID, desc.KeyHash, mock.server.URL)
	unsortedCose, _ := SignCOSE1([]byte(unsortedPayload), alice.Signing, alice.Signing.DID+"#root", nil, nil)
	unsortedDesc := *desc
	unsortedDesc.Proof = base64.RawURLEncoding.EncodeToString(unsortedCose)
	if err := VerifyWellKnownDescriptor(&unsortedDesc); err != nil {
		t.Fatalf("expected non-sorted canonical JSON well-known proof to pass, got %v", err)
	}
	// Payload mismatch
	mismatchCose, _ := SignCOSE1([]byte(`{"schema":"wrong"}`), alice.Signing, alice.Signing.DID+"#root", nil, nil)
	mismatchDesc := *desc
	mismatchDesc.Proof = base64.RawURLEncoding.EncodeToString(mismatchCose)
	if err := VerifyWellKnownDescriptor(&mismatchDesc); err == nil {
		t.Fatal("expected payload mismatch error")
	}

	// ResolveWellKnown (blocked domain) & fetchAndVerifyWellKnown (mock HTTPS/HTTP server)
	if _, err := client.ResolveWellKnown(ctx, "web:localhost"); !errors.Is(err, ErrUnsafeURL) {
		t.Fatalf("expected ErrUnsafeURL for web:localhost, got %v", err)
	}
	wkSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/valid":
			_ = json.NewEncoder(w).Encode(desc)
		case "/bad-proof":
			_ = json.NewEncoder(w).Encode(&badSig)
		default:
			http.Error(w, "not found", http.StatusNotFound)
		}
	}))
	defer wkSrv.Close()
	if got, err := fetchAndVerifyWellKnown(ctx, wkSrv.Client(), wkSrv.URL+"/valid"); err != nil || got.DID != alice.Signing.DID {
		t.Fatalf("fetchAndVerifyWellKnown valid: got (%+v, %v)", got, err)
	}
	if _, err := fetchAndVerifyWellKnown(ctx, wkSrv.Client(), wkSrv.URL+"/bad-proof"); err == nil {
		t.Fatal("expected bad proof error")
	}
	if _, err := fetchAndVerifyWellKnown(ctx, wkSrv.Client(), wkSrv.URL+"/missing"); err == nil {
		t.Fatal("expected 404 error")
	}
	if _, err := fetchAndVerifyWellKnown(ctx, wkSrv.Client(), "://bad-url"); err == nil {
		t.Fatal("expected invalid URL error")
	}

	// SendInline (empty content-type default & explicit)
	if res, err := client.SendInline(ctx, alice, bobKH, []byte{1, 2, 3}, "a.bin", ""); err != nil || res.EnvelopeID == "" {
		t.Fatalf("SendInline default CT: got (%+v, %v)", res, err)
	}
	if res, err := client.SendInline(ctx, alice, bobKH, []byte("hello"), "a.txt", "text/plain"); err != nil || res.EnvelopeID == "" {
		t.Fatalf("SendInline explicit CT: got (%+v, %v)", res, err)
	}

	// SendOID4VPRequest (valid + invalid DCQL policy) & SendOID4VPResponse
	validDCQL, err := BuildStrictDCQLQuery("q1", "org.iso.18013.5.1.mDL", []DCQLClaimSpec{
		{Namespace: "org.iso.18013.5.1", ClaimName: "family_name"},
	}, nil)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := client.SendOID4VPRequest(ctx, alice, bobKH, OID4VPRequestPayload{
		Protocol:      "openid4vp-v1-unsigned",
		Nonce:         "n-1234567890123456",
		ClientID:      alice.Signing.DID,
		DCQLQueryJSON: validDCQL,
	}); err != nil {
		t.Fatalf("SendOID4VPRequest valid: %v", err)
	}
	// Policy violation (individual_number without signed JAR + statutory basis)
	myNumDCQL, err := BuildStrictDCQLQuery("q2", "jp.go.digital.mynumber.1", []DCQLClaimSpec{
		{Namespace: "jp.go.digital.mynumber.1", ClaimName: "individual_number"},
	}, &StatutoryBasis{
		LawName:              "番号法",
		Provision:            "第14条",
		Purpose:              "税務手続",
		AuthorizedVerifierID: "jp-tax-01",
	})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := client.SendOID4VPRequest(ctx, alice, bobKH, OID4VPRequestPayload{
		Protocol:      "openid4vp-v1-unsigned",
		Nonce:         "n-1234567890123456",
		ClientID:      alice.Signing.DID,
		DCQLQueryJSON: myNumDCQL,
	}); err == nil {
		t.Fatal("expected DCQL policy rejection for unsigned individual_number")
	}
	// Signed request with bogus JAR MUST be rejected
	basis := &StatutoryBasis{
		LawName:              "番号法",
		Provision:            "第14条",
		Purpose:              "税務手続",
		AuthorizedVerifierID: "jp-tax-01",
	}
	if _, err := client.SendOID4VPRequest(ctx, alice, bobKH, OID4VPRequestPayload{
		Protocol:         "openid4vp-v1-signed",
		Nonce:            "n-1234567890123456",
		ClientID:         alice.Signing.DID,
		DCQLQueryJSON:    myNumDCQL,
		SignedRequestJWT: "not.a.valid.jar",
		StatutoryBasis:   basis,
	}); err == nil {
		t.Fatal("expected rejection for forged signed_request_jwt")
	}
	// Valid signed JAR succeeds, and mismatched outer DCQL is rejected
	ephKey, err := GenerateEphemeralP256JWEKey("eph-1")
	if err != nil {
		t.Fatal(err)
	}
	nowSec := time.Now().Unix()
	signedJar, err := SignOID4VPRequestJWT(
		alice.Signing,
		alice.Signing.DID,
		"n-1234567890123456",
		myNumDCQL,
		"",
		&ephKey.PublicJWK,
		basis,
		nowSec,
		300,
	)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := client.SendOID4VPRequest(ctx, alice, bobKH, OID4VPRequestPayload{
		Protocol:         "openid4vp-v1-signed",
		Nonce:            "n-1234567890123456",
		ClientID:         alice.Signing.DID,
		DCQLQueryJSON:    validDCQL, // mismatch with inner myNumDCQL
		SignedRequestJWT: signedJar,
		StatutoryBasis:   basis,
	}); err == nil {
		t.Fatal("expected rejection when outer dcql_query_json differs from signed_request_jwt")
	}
	if _, err := client.SendOID4VPRequest(ctx, alice, bobKH, OID4VPRequestPayload{
		Protocol:         "openid4vp-v1-signed",
		Nonce:            "n-1234567890123456",
		ClientID:         alice.Signing.DID,
		DCQLQueryJSON:    myNumDCQL,
		SignedRequestJWT: signedJar,
		StatutoryBasis:   basis,
	}); err != nil {
		t.Fatalf("SendOID4VPRequest valid signed JAR: %v", err)
	}
	if _, err := client.SendOID4VPResponse(ctx, bob, bobKH, OID4VPResponsePayload{
		Protocol:       "openid4vp-v1-signed",
		CredentialJSON: `{"vp_token":"dummy"}`,
	}); err != nil {
		t.Fatalf("SendOID4VPResponse: %v", err)
	}

	// BindAlias & ResolveAlias (success + bearer + errors)
	rec, err := client.BindAlias(ctx, alice, "alice@example.com", "Alice")
	if err != nil || rec.DID != alice.Signing.DID || rec.DisplayName != "Alice" {
		t.Fatalf("BindAlias: got (%+v, %v)", rec, err)
	}
	if _, err := client.BindAlias(ctx, alice, "alice2@example.com", ""); err != nil {
		t.Fatalf("BindAlias no displayName: %v", err)
	}
	resolved, err := client.ResolveAlias(ctx, "alice@example.com", "tok123")
	if err != nil || resolved.DID != alice.Signing.DID {
		t.Fatalf("ResolveAlias: got (%+v, %v)", resolved, err)
	}
	mock.mu.Lock()
	gotBearer := mock.lastAliasBearer
	mock.aliasBindErr = http.StatusConflict
	mock.aliasResolveErr = http.StatusNotFound
	mock.mu.Unlock()
	if gotBearer != "Bearer tok123" {
		t.Fatalf("expected Bearer tok123, got %q", gotBearer)
	}
	if _, err := client.BindAlias(ctx, alice, "alice@example.com", ""); err == nil {
		t.Fatal("expected BindAlias 409 error")
	}
	if _, err := client.ResolveAlias(ctx, "alice@example.com", ""); err == nil {
		t.Fatal("expected ResolveAlias 404 error")
	}
	mock.mu.Lock()
	mock.aliasBindErr = 0
	mock.aliasResolveErr = 0
	mock.mu.Unlock()

	// DownloadBlobFromRef / DownloadBlobToWriter / openBlobDownload / streamBlobResponse
	// 1. Quarantine rejection before any URL/digest check
	qPolicy := &PullPolicy{QuarantineUnknownSenders: true, MinTrustLevel: TrustTOFU}
	if _, err := client.DownloadBlobFromRef(ctx, bob, BlobRef{BlobID: "invalid"}, "doc-1", qPolicy, TrustUnknown); !errors.Is(err, ErrQuarantined) {
		t.Fatalf("expected ErrQuarantined, got %v", err)
	}
	// 2. Invalid BlobID
	if _, err := client.DownloadBlobFromRef(ctx, bob, BlobRef{BlobID: "bad"}, "doc-1", nil, TrustVerified); !errors.Is(err, ErrInvalidDigest32) {
		t.Fatalf("expected ErrInvalidDigest32, got %v", err)
	}
	// 3. sender_hosted with unsafe URL blocked by SSRF guard
	if _, err := client.DownloadBlobFromRef(ctx, bob, BlobRef{
		BlobID:      strings.Repeat("a", 64),
		HostingMode: BlobHostingModeSenderHosted,
		BlobURL:     "http://127.0.0.1/blob",
	}, "doc-1", nil, TrustVerified); !errors.Is(err, ErrUnsafeURL) {
		t.Fatalf("expected ErrUnsafeURL for sender_hosted loopback, got %v", err)
	}

	// 4. recipient_relay presign-download single-shot blob
	singlePlain := []byte("hello single-shot blob")
	singleCT, singleRef, err := EncryptBlobBytes(singlePlain, "single.txt", "text/plain")
	if err != nil {
		t.Fatal(err)
	}
	mock.mu.Lock()
	mock.blobs[singleRef.BlobID] = singleCT
	mock.mu.Unlock()
	gotSingle, err := client.DownloadBlobFromRef(ctx, bob, singleRef, "doc-single", qPolicy, TrustVerified)
	if err != nil || !bytes.Equal(gotSingle, singlePlain) {
		t.Fatalf("DownloadBlobFromRef single-shot presign: got (%q, %v)", string(gotSingle), err)
	}

	// 5. recipient_relay presign-download 404 -> direct /blobs/:id fallback (single-shot)
	mock.mu.Lock()
	mock.presignStatus = http.StatusNotFound
	mock.mu.Unlock()
	gotFallback, err := client.DownloadBlobFromRef(ctx, bob, singleRef, "doc-single", nil, TrustVerified)
	if err != nil || !bytes.Equal(gotFallback, singlePlain) {
		t.Fatalf("DownloadBlobFromRef 404 fallback: got (%q, %v)", string(gotFallback), err)
	}

	// 6. recipient_relay presign-download 501 -> direct /blobs/:id fallback (chunked!)
	enc, err := NewChunkEncryptor("doc-chunked", 16)
	if err != nil {
		t.Fatal(err)
	}
	c1, _ := enc.EncryptChunk([]byte("0123456789abcdef"), false)
	c2, _ := enc.EncryptChunk([]byte("tail!"), true)
	chunkRef := enc.Finish("chunked.bin", "application/octet-stream")
	chunkStream := append(append([]byte(nil), c1...), c2...)
	mock.mu.Lock()
	mock.blobs[chunkRef.BlobID] = chunkStream
	mock.presignStatus = http.StatusNotImplemented
	mock.mu.Unlock()
	gotChunked, err := client.DownloadBlobFromRef(ctx, bob, chunkRef, "doc-chunked", nil, TrustVerified)
	if err != nil || string(gotChunked) != "0123456789abcdeftail!" {
		t.Fatalf("DownloadBlobFromRef 501 chunked fallback: got (%q, %v)", string(gotChunked), err)
	}

	// 7. Presign error paths: empty download_url, presign 500, storage 403
	mock.mu.Lock()
	mock.presignStatus = 0
	mock.presignURL = "<EMPTY>"
	mock.mu.Unlock()
	if _, err := client.DownloadBlobFromRef(ctx, bob, singleRef, "doc-single", nil, TrustVerified); err == nil || !strings.Contains(err.Error(), "missing download_url") {
		t.Fatalf("expected missing download_url error, got %v", err)
	}
	mock.mu.Lock()
	mock.presignURL = ""
	mock.presignStatus = http.StatusInternalServerError
	mock.mu.Unlock()
	if _, err := client.DownloadBlobFromRef(ctx, bob, singleRef, "doc-single", nil, TrustVerified); err == nil {
		t.Fatal("expected presign 500 error")
	}
	mock.mu.Lock()
	mock.presignStatus = 0
	mock.storageGetStatus = http.StatusForbidden
	mock.mu.Unlock()
	if _, err := client.DownloadBlobFromRef(ctx, bob, singleRef, "doc-single", nil, TrustVerified); err == nil {
		t.Fatal("expected storage 403 error")
	}
	mock.mu.Lock()
	mock.storageGetStatus = 0
	mock.mu.Unlock()

	// 8. Single-shot validation errors in DownloadBlobToWriter
	badSizeRef := singleRef
	badSizeRef.Size = -1
	if err := client.DownloadBlobToWriter(ctx, bob, badSizeRef, "doc-single", nil, TrustVerified, io.Discard); !errors.Is(err, ErrChunkInvalidMaterial) {
		t.Fatalf("expected ErrChunkInvalidMaterial for negative size, got %v", err)
	}
	hugeSizeRef := singleRef
	hugeSizeRef.Size = 65 * 1024 * 1024
	if err := client.DownloadBlobToWriter(ctx, bob, hugeSizeRef, "doc-single", nil, TrustVerified, io.Discard); !errors.Is(err, ErrChunkInvalidMaterial) {
		t.Fatalf("expected ErrChunkInvalidMaterial for >64MB single-shot size, got %v", err)
	}
	wrongLenRef := singleRef
	wrongLenRef.Size = int64(len(singlePlain)) + 5
	if err := client.DownloadBlobToWriter(ctx, bob, wrongLenRef, "doc-single", nil, TrustVerified, io.Discard); !errors.Is(err, ErrChunkInvalidMaterial) {
		t.Fatalf("expected ErrChunkInvalidMaterial for truncated single-shot body, got %v", err)
	}
	corruptRef := singleRef
	corruptRef.PlainSHA256 = strings.Repeat("0", 64)
	if err := client.DownloadBlobToWriter(ctx, bob, corruptRef, "doc-single", nil, TrustVerified, io.Discard); !errors.Is(err, ErrChunkPlainHashMismatch) {
		t.Fatalf("expected ErrChunkPlainHashMismatch, got %v", err)
	}
}

// =============================================================================
// 3. ssrf.go Coverage Tests
// =============================================================================

func TestSSRFCoverage(t *testing.T) {
	// IsBlockedIP across all branches
	if !IsBlockedIP(netip.Addr{}) {
		t.Fatal("invalid addr must be blocked")
	}
	blockedIPs := []string{
		"127.0.0.1",
		"10.0.0.1",
		"172.16.0.1",
		"192.168.1.1",
		"169.254.169.254",
		"0.0.0.0",
		"0.1.2.3",
		"100.64.0.1",
		"100.127.255.254",
		"224.0.0.1",
		"240.0.0.1",
		"255.255.255.255",
		"::1",
		"::",
		"::ffff:127.0.0.1",
		"::ffff:10.0.0.1",
		"::ffff:100.64.0.1",
		"fc00::1",
		"fd12:3456:789a::1",
		"fe80::1",
		"ff01::1",
		"ff02::1",
		"ff05::1",
	}
	for _, s := range blockedIPs {
		ip := netip.MustParseAddr(s)
		if !IsBlockedIP(ip) {
			t.Fatalf("expected IP %s to be blocked", s)
		}
	}

	allowedIPs := []string{
		"1.1.1.1",
		"8.8.8.8",
		"100.63.255.254",
		"100.128.0.1",
		"::ffff:8.8.8.8",
		"2606:4700:4700::1111",
	}
	for _, s := range allowedIPs {
		ip := netip.MustParseAddr(s)
		if IsBlockedIP(ip) {
			t.Fatalf("expected public IP %s to be allowed", s)
		}
	}

	// ValidateHTTPSURL edge cases
	badURLs := []string{
		"://malformed",
		"http://example.com/a",
		"https://user:pass@example.com/a",
		"https://example.com:8443/a",
		"https://localhost/a",
		"https://sub.localhost/a",
		"https://printer.local/a",
		"https://meta.internal/a",
		"https://127.0.0.1/a",
		"https://[::1]/a",
		"https://[fc00::1]/a",
	}
	for _, u := range badURLs {
		if _, err := ValidateHTTPSURL(u); !errors.Is(err, ErrUnsafeURL) {
			t.Fatalf("ValidateHTTPSURL(%q): expected ErrUnsafeURL, got %v", u, err)
		}
	}
	if u, err := ValidateHTTPSURL("https://1.1.1.1:443/path"); err != nil || u.Hostname() != "1.1.1.1" {
		t.Fatalf("ValidateHTTPSURL valid IP:443: got (%v, %v)", u, err)
	}

	// ValidateHTTPSURLWithDNS
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()
	// Static failure
	if _, _, err := ValidateHTTPSURLWithDNS(ctx, "http://1.1.1.1"); !errors.Is(err, ErrUnsafeURL) {
		t.Fatalf("expected static ErrUnsafeURL, got %v", err)
	}
	// Public IP literal succeeds locally without external DNS
	if u, ips, err := ValidateHTTPSURLWithDNS(ctx, "https://1.1.1.1/blob"); err != nil || u == nil || len(ips) == 0 {
		t.Fatalf("ValidateHTTPSURLWithDNS(1.1.1.1): got (%v, %v, %v)", u, ips, err)
	}
	// Non-public IP resolved via /etc/hosts (e.g., ip6-localhost -> ::1) or DNS failure
	if _, _, err := ValidateHTTPSURLWithDNS(ctx, "https://ip6-localhost/blob"); !errors.Is(err, ErrUnsafeURL) {
		t.Fatalf("expected ErrUnsafeURL for ip6-localhost, got %v", err)
	}
	// Non-existent domain (.invalid) -> DNS error wrapped in ErrUnsafeURL
	if _, _, err := ValidateHTTPSURLWithDNS(ctx, "https://nonexistent.example.invalid/blob"); !errors.Is(err, ErrUnsafeURL) {
		t.Fatalf("expected ErrUnsafeURL for nonexistent domain, got %v", err)
	}

	// NewSSRFSafeHTTPClient: default timeout, CheckRedirect, and Dialer.Control blocking loopback
	hc := NewSSRFSafeHTTPClient(0)
	if hc.Timeout != 30*time.Second {
		t.Fatalf("expected default 30s timeout, got %v", hc.Timeout)
	}
	if err := hc.CheckRedirect(nil, nil); !errors.Is(err, http.ErrUseLastResponse) {
		t.Fatalf("expected http.ErrUseLastResponse, got %v", err)
	}
	tr := hc.Transport.(*http.Transport)
	// Attempt to dial a local listener — Dialer.Control must block 127.0.0.1 before connect!
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	if _, err := tr.DialContext(ctx, "tcp", ln.Addr().String()); !errors.Is(err, ErrUnsafeURL) {
		t.Fatalf("expected SSRF Dialer.Control to block loopback %s, got %v", ln.Addr().String(), err)
	}
}

// =============================================================================
// 4. chunked.go Coverage Tests
// =============================================================================

func TestChunkedStreamingCoverage(t *testing.T) {
	// Invalid chunkSize
	if _, err := NewChunkEncryptor("doc-1", 0); !errors.Is(err, ErrChunkInvalidMaterial) {
		t.Fatalf("expected ErrChunkInvalidMaterial, got %v", err)
	}
	var key [32]byte
	var prefix [8]byte
	if _, err := NewChunkEncryptorWithKey("doc-1", -5, key, prefix); !errors.Is(err, ErrChunkInvalidMaterial) {
		t.Fatalf("expected ErrChunkInvalidMaterial, got %v", err)
	}

	// Build a valid 2-chunk stream
	enc, err := NewChunkEncryptor("doc-stream", 10)
	if err != nil {
		t.Fatal(err)
	}
	chunk0, err := enc.EncryptChunk([]byte("0123456789"), false)
	if err != nil {
		t.Fatal(err)
	}
	chunk1, err := enc.EncryptChunk([]byte("abcde"), true)
	if err != nil {
		t.Fatal(err)
	}
	ref := enc.Finish("stream.bin", "application/octet-stream")
	fullStream := append(append([]byte(nil), chunk0...), chunk1...)

	// NewChunkDecryptor validation errors
	zero := int64(0)
	two := int64(2)
	badRefs := []*BlobRef{
		nil,
		{ChunkCount: nil},
		{ChunkCount: &zero},
		{ChunkCount: &two, BlobID: "bad", PlainSHA256: ref.PlainSHA256, BlobKey: ref.BlobKey, BlobIV: ref.BlobIV},
		{ChunkCount: &two, BlobID: ref.BlobID, PlainSHA256: "bad", BlobKey: ref.BlobKey, BlobIV: ref.BlobIV},
		{ChunkCount: &two, BlobID: ref.BlobID, PlainSHA256: ref.PlainSHA256, BlobKey: "short", BlobIV: ref.BlobIV},
		{ChunkCount: &two, BlobID: ref.BlobID, PlainSHA256: ref.PlainSHA256, BlobKey: ref.BlobKey, BlobIV: "short"},
	}
	for i, br := range badRefs {
		if _, err := NewChunkDecryptor(br, "doc-stream"); !errors.Is(err, ErrChunkInvalidMaterial) {
			t.Fatalf("badRef[%d]: expected ErrChunkInvalidMaterial, got %v", i, err)
		}
	}

	// ChunkDecryptor: truncated Finish, extra chunk, reordered chunk, blob_id mismatch, plain_sha256 mismatch
	decTrunc, _ := NewChunkDecryptor(&ref, "doc-stream")
	if _, err := decTrunc.DecryptChunk(chunk0); err != nil {
		t.Fatal(err)
	}
	if err := decTrunc.Finish(); !errors.Is(err, ErrChunkTruncated) {
		t.Fatalf("expected ErrChunkTruncated, got %v", err)
	}

	decExtra, _ := NewChunkDecryptor(&ref, "doc-stream")
	_, _ = decExtra.DecryptChunk(chunk0)
	_, _ = decExtra.DecryptChunk(chunk1)
	if _, err := decExtra.DecryptChunk(chunk1); !errors.Is(err, ErrChunkExtra) {
		t.Fatalf("expected ErrChunkExtra, got %v", err)
	}

	// Reordered chunks fail AEAD
	decReord, _ := NewChunkDecryptor(&ref, "doc-stream")
	if _, err := decReord.DecryptChunk(chunk1); !errors.Is(err, ErrChunkAEADFailed) {
		t.Fatalf("expected ErrChunkAEADFailed for reordered chunk, got %v", err)
	}

	// BlobID mismatch in Finish
	badBlobIDRef := ref
	badBlobIDRef.BlobID = strings.Repeat("0", 64)
	decBadID, _ := NewChunkDecryptor(&badBlobIDRef, "doc-stream")
	_, _ = decBadID.DecryptChunk(chunk0)
	_, _ = decBadID.DecryptChunk(chunk1)
	if err := decBadID.Finish(); !errors.Is(err, ErrChunkBlobIDMismatch) {
		t.Fatalf("expected ErrChunkBlobIDMismatch, got %v", err)
	}

	// PlainSHA256 mismatch in Finish
	badPlainRef := ref
	badPlainRef.PlainSHA256 = strings.Repeat("f", 64)
	decBadPlain, _ := NewChunkDecryptor(&badPlainRef, "doc-stream")
	_, _ = decBadPlain.DecryptChunk(chunk0)
	_, _ = decBadPlain.DecryptChunk(chunk1)
	if err := decBadPlain.Finish(); !errors.Is(err, ErrChunkPlainHashMismatch) {
		t.Fatalf("expected ErrChunkPlainHashMismatch, got %v", err)
	}

	// DecryptBlobBytes: nil, chunked errors & success, single-shot errors & success
	if _, err := DecryptBlobBytes(nil, nil, "doc"); !errors.Is(err, ErrChunkInvalidMaterial) {
		t.Fatalf("expected ErrChunkInvalidMaterial for nil ref, got %v", err)
	}
	if _, err := DecryptBlobBytes(fullStream, &ref, ""); !errors.Is(err, ErrChunkInvalidMaterial) {
		t.Fatalf("expected ErrChunkInvalidMaterial for empty docID, got %v", err)
	}
	badCS := int64(0)
	badCSRef := ref
	badCSRef.ChunkSize = &badCS
	if _, err := DecryptBlobBytes(fullStream, &badCSRef, "doc-stream"); !errors.Is(err, ErrChunkInvalidMaterial) {
		t.Fatalf("expected ErrChunkInvalidMaterial for chunkSize=0, got %v", err)
	}
	three := int64(3)
	badCCRef := ref
	badCCRef.ChunkCount = &three
	if _, err := DecryptBlobBytes(fullStream, &badCCRef, "doc-stream"); !errors.Is(err, ErrChunkInvalidMaterial) {
		t.Fatalf("expected ErrChunkInvalidMaterial for wrong chunkCount, got %v", err)
	}
	if _, err := DecryptBlobBytes(fullStream[:len(fullStream)-1], &ref, "doc-stream"); !errors.Is(err, ErrChunkInvalidMaterial) {
		t.Fatalf("expected ErrChunkInvalidMaterial for wrong length, got %v", err)
	}
	if plain, err := DecryptBlobBytes(fullStream, &ref, "doc-stream"); err != nil || string(plain) != "0123456789abcde" {
		t.Fatalf("DecryptBlobBytes chunked: got (%q, %v)", string(plain), err)
	}

	// Single-shot DecryptBlobBytes error paths
	ct, sRef, err := EncryptBlobBytes([]byte("hello"), "a.txt", "text/plain")
	if err != nil {
		t.Fatal(err)
	}
	negRef := sRef
	negRef.Size = -1
	if _, err := DecryptBlobBytes(ct, &negRef, ""); !errors.Is(err, ErrChunkInvalidMaterial) {
		t.Fatalf("expected negative size error, got %v", err)
	}
	if _, err := DecryptBlobBytes(append([]byte(nil), ct[1:]...), &sRef, ""); !errors.Is(err, ErrChunkBlobIDMismatch) {
		t.Fatalf("expected ErrChunkBlobIDMismatch, got %v", err)
	}
	badKeyRef := sRef
	badKeyRef.BlobKey = "short"
	if _, err := DecryptBlobBytes(ct, &badKeyRef, ""); !errors.Is(err, ErrChunkInvalidMaterial) {
		t.Fatalf("expected bad key error, got %v", err)
	}
	badIVRef := sRef
	badIVRef.BlobIV = "short"
	if _, err := DecryptBlobBytes(ct, &badIVRef, ""); !errors.Is(err, ErrChunkInvalidMaterial) {
		t.Fatalf("expected bad IV error, got %v", err)
	}
	// Corrupt ciphertext with updated BlobID -> AEAD fail
	corruptCT := append([]byte(nil), ct...)
	corruptCT[0] ^= 0xff
	corruptSRef := sRef
	corruptSRef.BlobID = SHA256Hex(corruptCT)
	if _, err := DecryptBlobBytes(corruptCT, &corruptSRef, ""); !errors.Is(err, ErrChunkAEADFailed) {
		t.Fatalf("expected ErrChunkAEADFailed, got %v", err)
	}
	wrongSizeSRef := sRef
	wrongSizeSRef.Size = 99
	if _, err := DecryptBlobBytes(ct, &wrongSizeSRef, ""); !errors.Is(err, ErrChunkInvalidMaterial) {
		t.Fatalf("expected size mismatch error, got %v", err)
	}
	wrongPlainSRef := sRef
	wrongPlainSRef.PlainSHA256 = strings.Repeat("1", 64)
	if _, err := DecryptBlobBytes(ct, &wrongPlainSRef, ""); !errors.Is(err, ErrChunkPlainHashMismatch) {
		t.Fatalf("expected ErrChunkPlainHashMismatch, got %v", err)
	}

	// writeBlobChunk direct tests
	if err := writeBlobChunk(&errWriter{short: true}, []byte("abc")); !errors.Is(err, io.ErrShortWrite) {
		t.Fatalf("expected io.ErrShortWrite, got %v", err)
	}
	if err := writeBlobChunk(&errWriter{failAfter: 0}, []byte("abc")); err == nil {
		t.Fatal("expected write error")
	}

	// decryptBlobToWriter tests
	var dst bytes.Buffer
	if err := decryptBlobToWriter(bytes.NewReader(fullStream), &dst, &ref, "doc-stream"); err != nil || dst.String() != "0123456789abcde" {
		t.Fatalf("decryptBlobToWriter valid: got (%q, %v)", dst.String(), err)
	}
	// 0-byte chunked stream
	encEmpty, _ := NewChunkEncryptor("doc-empty", 10)
	cEmpty, _ := encEmpty.EncryptChunk(nil, true)
	emptyRef := encEmpty.Finish("empty", "text/plain")
	dst.Reset()
	if err := decryptBlobToWriter(bytes.NewReader(cEmpty), &dst, &emptyRef, "doc-empty"); err != nil || dst.Len() != 0 {
		t.Fatalf("decryptBlobToWriter empty: got (%d, %v)", dst.Len(), err)
	}
	// Missing metadata / invalid chunkSize / invalid chunkCount / bad key
	if err := decryptBlobToWriter(bytes.NewReader(fullStream), io.Discard, &BlobRef{}, "doc-stream"); !errors.Is(err, ErrChunkInvalidMaterial) {
		t.Fatalf("expected ErrChunkInvalidMaterial, got %v", err)
	}
	if err := decryptBlobToWriter(bytes.NewReader(fullStream), io.Discard, &badCSRef, "doc-stream"); !errors.Is(err, ErrChunkInvalidMaterial) {
		t.Fatalf("expected ErrChunkInvalidMaterial for bad chunkSize, got %v", err)
	}
	if err := decryptBlobToWriter(bytes.NewReader(fullStream), io.Discard, &badCCRef, "doc-stream"); !errors.Is(err, ErrChunkInvalidMaterial) {
		t.Fatalf("expected ErrChunkInvalidMaterial for bad chunkCount, got %v", err)
	}
	badStreamKey := ref
	badStreamKey.BlobKey = "bad"
	if err := decryptBlobToWriter(bytes.NewReader(fullStream), io.Discard, &badStreamKey, "doc-stream"); !errors.Is(err, ErrChunkInvalidMaterial) {
		t.Fatalf("expected ErrChunkInvalidMaterial for bad key, got %v", err)
	}
	// Truncated stream
	if err := decryptBlobToWriter(bytes.NewReader(fullStream[:len(fullStream)-3]), io.Discard, &ref, "doc-stream"); err == nil {
		t.Fatal("expected error for truncated stream")
	}
	// Corrupted chunk in stream
	corruptStream := append([]byte(nil), fullStream...)
	corruptStream[2] ^= 0xff
	if err := decryptBlobToWriter(bytes.NewReader(corruptStream), io.Discard, &ref, "doc-stream"); !errors.Is(err, ErrChunkAEADFailed) {
		t.Fatalf("expected ErrChunkAEADFailed for corrupted stream, got %v", err)
	}
	// Extra trailing byte -> ErrChunkExtra
	if err := decryptBlobToWriter(bytes.NewReader(append(append([]byte(nil), fullStream...), 0x42)), io.Discard, &ref, "doc-stream"); !errors.Is(err, ErrChunkExtra) {
		t.Fatalf("expected ErrChunkExtra, got %v", err)
	}
	// Reader error after final chunk
	readErr := errors.New("trailing read boom")
	if err := decryptBlobToWriter(&trailingErrReader{data: fullStream, err: readErr}, io.Discard, &ref, "doc-stream"); !errors.Is(err, readErr) {
		t.Fatalf("expected trailing read error, got %v", err)
	}
	// Writer error during streaming
	if err := decryptBlobToWriter(bytes.NewReader(fullStream), &errWriter{failAfter: 0}, &ref, "doc-stream"); err == nil {
		t.Fatal("expected writer error")
	}
}

// =============================================================================
// 5. delegation.go & receipt.go Coverage Tests
// =============================================================================

func TestDelegationCoverageAndActorVerification(t *testing.T) {
	principal, _ := GenerateES256SigningKey()
	agent, _ := GenerateES256SigningKey()
	subAgent, _ := GenerateES256SigningKey()
	recipient, _ := GenerateES256SigningKey()
	other, _ := GenerateES256SigningKey()

	nowSec := int64(1800000000)
	nowMs := nowSec * 1000

	// Helper errors
	if _, err := CanonicalJSONBytes(make(chan int)); err == nil {
		t.Fatal("expected CanonicalJSONBytes error for chan")
	}
	if _, err := parseRFC3339Ms("not-a-timestamp"); err == nil {
		t.Fatal("expected parseRFC3339Ms error")
	}
	if _, err := ComputeDelegationDigest(nil); err == nil {
		t.Fatal("expected nil delegation digest error")
	}
	if _, err := ComputeAuditEntryHash(nil); err == nil {
		t.Fatal("expected nil audit entry hash error")
	}
	if _, err := RedactSensitiveMdocClaimsForLLM(nil); err == nil {
		t.Fatal("expected nil mdoc error")
	}

	// MatchesAllowedRecipient cases
	if !MatchesAllowedRecipient(recipient.DID, nil, nil) {
		t.Fatal("empty allowed list must match")
	}
	if !MatchesAllowedRecipient(recipient.DID, []string{"corp:jp:12345"}, []string{"corp:jp:*"}) {
		t.Fatal("wildcard prefix on alias must match")
	}
	if MatchesAllowedRecipient(recipient.DID, []string{"alice@other"}, []string{"corp:jp:*", other.DID}) {
		t.Fatal("unmatched recipient must return false")
	}

	// IssueDelegationCredential validation errors & default ActorType
	validSub := AgentDelegationSubject{
		ID:           agent.DID,
		PrincipalDID: principal.DID,
		SigningKeyID: "#agent-1",
		Scopes:       []string{DelegationScopeEnvelopeSend, DelegationScopeOID4VPRequest},
	}
	if _, err := IssueDelegationCredential(nil, validSub, "", nowMs, nowMs+1000); err == nil {
		t.Fatal("expected nil issuer error")
	}
	if _, err := IssueDelegationCredential(principal, validSub, "", nowMs, nowMs); err == nil {
		t.Fatal("expected validUntil <= validFrom error")
	}
	emptyScopesSub := validSub
	emptyScopesSub.Scopes = nil
	if _, err := IssueDelegationCredential(principal, emptyScopesSub, "", nowMs, nowMs+1000); err == nil {
		t.Fatal("expected empty scopes error")
	}
	missingIDSub := validSub
	missingIDSub.ID = ""
	if _, err := IssueDelegationCredential(principal, missingIDSub, "", nowMs, nowMs+1000); err == nil {
		t.Fatal("expected missing id error")
	}
	baseVC, err := IssueDelegationCredential(principal, validSub, "urn:uuid:base", nowMs-10_000, nowMs+3_600_000)
	if err != nil || baseVC.CredentialSubject.ActorType != ActorTypeAiAgent {
		t.Fatalf("expected default ActorTypeAiAgent, got (%+v, %v)", baseVC, err)
	}

	// VerifyDelegationCredential structural & temporal errors
	if _, err := VerifyDelegationCredential(nil, nowMs, "", "", ""); err == nil {
		t.Fatal("expected nil VC error")
	}
	if _, err := verifyDelegationInner(baseVC, nowMs, "", "", "", maxRedelegationChainLength); err == nil {
		t.Fatal("expected max chain length error")
	}
	mutateAndVerify := func(name string, fn func(*AgentDelegationCredential)) {
		t.Helper()
		cp := *baseVC
		cp.Context = append([]string(nil), baseVC.Context...)
		cp.Type = append([]string(nil), baseVC.Type...)
		cp.CredentialSubject.Scopes = append([]string(nil), baseVC.CredentialSubject.Scopes...)
		fn(&cp)
		if _, err := VerifyDelegationCredential(&cp, nowMs, principal.DID, agent.DID, "#agent-1"); err == nil {
			t.Fatalf("expected VerifyDelegationCredential to fail for case %q", name)
		}
	}
	mutateAndVerify("missing context", func(v *AgentDelegationCredential) { v.Context = nil })
	mutateAndVerify("missing type", func(v *AgentDelegationCredential) { v.Type = []string{"VerifiableCredential"} })
	mutateAndVerify("bad proof type", func(v *AgentDelegationCredential) { v.Proof.Type = "OtherProof" })
	mutateAndVerify("empty scopes", func(v *AgentDelegationCredential) { v.CredentialSubject.Scopes = nil })
	mutateAndVerify("principal mismatch", func(v *AgentDelegationCredential) { v.CredentialSubject.PrincipalDID = other.DID })
	mutateAndVerify("actor mismatch", func(v *AgentDelegationCredential) { v.CredentialSubject.ID = other.DID })
	mutateAndVerify("signing_key_id mismatch", func(v *AgentDelegationCredential) { v.CredentialSubject.SigningKeyID = "#other" })
	mutateAndVerify("bad validFrom", func(v *AgentDelegationCredential) { v.ValidFrom = "bad" })
	mutateAndVerify("bad validUntil", func(v *AgentDelegationCredential) { v.ValidUntil = "bad" })
	mutateAndVerify("validUntil <= validFrom", func(v *AgentDelegationCredential) { v.ValidUntil = v.ValidFrom })
	mutateAndVerify("bad issuer DID", func(v *AgentDelegationCredential) { v.Issuer = "invalid" })
	mutateAndVerify("bad b64 proof", func(v *AgentDelegationCredential) { v.Proof.ProofValue = "%%%" })
	mutateAndVerify("tampered label", func(v *AgentDelegationCredential) { v.CredentialSubject.AgentLabel = "tampered" })
	if _, err := VerifyDelegationCredential(baseVC, nowMs-20_000, principal.DID, agent.DID, "#agent-1"); err == nil {
		t.Fatal("expected not-yet-valid error")
	}
	if _, err := VerifyDelegationCredential(baseVC, nowMs+4_000_000, principal.DID, agent.DID, "#agent-1"); !errors.Is(err, ErrExpired) {
		t.Fatalf("expected ErrExpired, got %v", err)
	}
	wrongRootIssuer, _ := IssueDelegationCredential(other, validSub, "", nowMs-10_000, nowMs+3_600_000)
	if _, err := VerifyDelegationCredential(wrongRootIssuer, nowMs, principal.DID, agent.DID, "#agent-1"); err == nil {
		t.Fatal("expected root delegation issuer != principal error")
	}

	// Re-delegation attenuation failures
	maxDepth1 := 1
	maxDepth2 := 2
	maxEnv := int64(1000)
	maxEnvBig := int64(2000)
	maxBlob := int64(5000)
	maxBlobBig := int64(9000)
	allowFalse := false
	allowTrue := true

	parentConstrained, err := IssueDelegationCredential(principal, AgentDelegationSubject{
		ID:           agent.DID,
		PrincipalDID: principal.DID,
		SigningKeyID: "#agent-1",
		Scopes:       []string{DelegationScopeEnvelopeSend, DelegationScopeOID4VPRequest},
		Constraints: &DelegationConstraints{
			MaxDelegationDepth:             &maxDepth1,
			MaxEnvelopeBytes:               &maxEnv,
			MaxBlobBytes:                   &maxBlob,
			AllowedRecipients:              []string{recipient.DID},
			AllowedTargetAnchors:           []string{other.DID},
			AllowedPayloadKinds:            []string{"text"},
			RequireHumanCountersignFor:     []string{DelegationScopeEnvelopeSend},
			AllowStatutoryIndividualNumber: &allowFalse,
			AllowedOID4VPClaims:            []string{"family_name"},
		},
	}, "", nowMs-10_000, nowMs+3_600_000)
	if err != nil {
		t.Fatal(err)
	}

	redelegCases := []struct {
		name   string
		parent *AgentDelegationCredential
		scopes []string
		vf, vu int64
		cons   *DelegationConstraints
	}{
		{"scope escalation", parentConstrained, []string{DelegationScopeInboxAck}, nowMs - 5_000, nowMs + 1_000_000, &DelegationConstraints{MaxEnvelopeBytes: &maxEnv, MaxBlobBytes: &maxBlob, AllowedRecipients: []string{recipient.DID}, AllowedTargetAnchors: []string{other.DID}, AllowedPayloadKinds: []string{"text"}, AllowedOID4VPClaims: []string{"family_name"}}},
		{"ttl escalation", parentConstrained, []string{DelegationScopeEnvelopeSend}, nowMs - 5_000, nowMs + 9_000_000, &DelegationConstraints{}},
		{"parent depth 0", baseVC, []string{DelegationScopeEnvelopeSend}, nowMs - 5_000, nowMs + 1_000_000, nil},
		{"child depth >= parent", parentConstrained, []string{DelegationScopeEnvelopeSend}, nowMs - 5_000, nowMs + 1_000_000, &DelegationConstraints{MaxDelegationDepth: &maxDepth1}},
		{"max_envelope_bytes escalation", parentConstrained, []string{DelegationScopeEnvelopeSend}, nowMs - 5_000, nowMs + 1_000_000, &DelegationConstraints{MaxEnvelopeBytes: &maxEnvBig}},
		{"max_blob_bytes escalation", parentConstrained, []string{DelegationScopeEnvelopeSend}, nowMs - 5_000, nowMs + 1_000_000, &DelegationConstraints{MaxEnvelopeBytes: &maxEnv, MaxBlobBytes: &maxBlobBig}},
		{"recipients empty", parentConstrained, []string{DelegationScopeEnvelopeSend}, nowMs - 5_000, nowMs + 1_000_000, &DelegationConstraints{MaxEnvelopeBytes: &maxEnv, MaxBlobBytes: &maxBlob}},
		{"recipients escalation", parentConstrained, []string{DelegationScopeEnvelopeSend}, nowMs - 5_000, nowMs + 1_000_000, &DelegationConstraints{MaxEnvelopeBytes: &maxEnv, MaxBlobBytes: &maxBlob, AllowedRecipients: []string{other.DID}}},
		{"anchors empty", parentConstrained, []string{DelegationScopeEnvelopeSend}, nowMs - 5_000, nowMs + 1_000_000, &DelegationConstraints{MaxEnvelopeBytes: &maxEnv, MaxBlobBytes: &maxBlob, AllowedRecipients: []string{recipient.DID}}},
		{"payload kinds empty", parentConstrained, []string{DelegationScopeEnvelopeSend}, nowMs - 5_000, nowMs + 1_000_000, &DelegationConstraints{MaxEnvelopeBytes: &maxEnv, MaxBlobBytes: &maxBlob, AllowedRecipients: []string{recipient.DID}, AllowedTargetAnchors: []string{other.DID}}},
		{"payload kinds escalation", parentConstrained, []string{DelegationScopeEnvelopeSend}, nowMs - 5_000, nowMs + 1_000_000, &DelegationConstraints{MaxEnvelopeBytes: &maxEnv, MaxBlobBytes: &maxBlob, AllowedRecipients: []string{recipient.DID}, AllowedTargetAnchors: []string{other.DID}, AllowedPayloadKinds: []string{"document"}}},
		{"dropped HITL", parentConstrained, []string{DelegationScopeEnvelopeSend}, nowMs - 5_000, nowMs + 1_000_000, &DelegationConstraints{MaxEnvelopeBytes: &maxEnv, MaxBlobBytes: &maxBlob, AllowedRecipients: []string{recipient.DID}, AllowedTargetAnchors: []string{other.DID}, AllowedPayloadKinds: []string{"text"}}},
		{"oid4vp claims empty", parentConstrained, []string{DelegationScopeOID4VPRequest}, nowMs - 5_000, nowMs + 1_000_000, &DelegationConstraints{MaxEnvelopeBytes: &maxEnv, MaxBlobBytes: &maxBlob, AllowedRecipients: []string{recipient.DID}, AllowedTargetAnchors: []string{other.DID}, AllowedPayloadKinds: []string{"text"}}},
		{"oid4vp claims escalation", parentConstrained, []string{DelegationScopeOID4VPRequest}, nowMs - 5_000, nowMs + 1_000_000, &DelegationConstraints{MaxEnvelopeBytes: &maxEnv, MaxBlobBytes: &maxBlob, AllowedRecipients: []string{recipient.DID}, AllowedTargetAnchors: []string{other.DID}, AllowedPayloadKinds: []string{"text"}, AllowedOID4VPClaims: []string{"birth_date"}}},
	}
	for _, tc := range redelegCases {
		child, err := IssueDelegationCredential(agent, AgentDelegationSubject{
			ID:               subAgent.DID,
			PrincipalDID:     principal.DID,
			SigningKeyID:     "#sub-1",
			Scopes:           tc.scopes,
			Constraints:      tc.cons,
			ParentDelegation: tc.parent,
		}, "", tc.vf, tc.vu)
		if err != nil {
			t.Fatalf("%s issue: %v", tc.name, err)
		}
		if _, err := VerifyDelegationCredential(child, nowMs, principal.DID, subAgent.DID, "#sub-1"); err == nil {
			t.Fatalf("expected redelegation %q to fail", tc.name)
		}
	}
	_ = maxDepth2

	// ApprovalAttestation errors
	docSHA := strings.Repeat("a", 64)
	baseDigest, _ := ComputeDelegationDigest(baseVC)
	if _, err := IssueApprovalAttestation(nil, recipient.DID, docSHA, baseDigest, nowSec); err == nil {
		t.Fatal("expected nil principal error")
	}
	if _, err := IssueApprovalAttestation(principal, recipient.DID, "bad", baseDigest, nowSec); err == nil {
		t.Fatal("expected invalid docSHA error")
	}
	if _, err := IssueApprovalAttestation(principal, recipient.DID, docSHA, "bad", nowSec); err == nil {
		t.Fatal("expected invalid digest error")
	}
	if _, err := IssueApprovalAttestation(principal, recipient.DID, docSHA, baseDigest, -1); err == nil {
		t.Fatal("expected negative approvedAt error")
	}
	attDefaultTS, err := IssueApprovalAttestation(principal, recipient.DID, docSHA, baseDigest, 0)
	if err != nil || attDefaultTS.ApprovedAt <= 0 {
		t.Fatalf("IssueApprovalAttestation default timestamp: got (%+v, %v)", attDefaultTS, err)
	}
	att, err := IssueApprovalAttestation(principal, recipient.DID, docSHA, baseDigest, nowSec)
	if err != nil {
		t.Fatal(err)
	}
	if err := VerifyApprovalAttestationAt(nil, principal.DID, recipient.DID, docSHA, baseDigest, nowSec, 0); err == nil {
		t.Fatal("expected nil approval error")
	}
	attBadCases := []struct {
		name string
		fn   func(*ApprovalAttestation)
		now  int64
	}{
		{"bad schema", func(a *ApprovalAttestation) { a.Schema = "wrong" }, nowSec},
		{"wrong approver", func(a *ApprovalAttestation) { a.ApprovedByDID = other.DID }, nowSec},
		{"invalid docSHA", func(a *ApprovalAttestation) { a.DocSHA256 = "bad" }, nowSec},
		{"docSHA mismatch", func(a *ApprovalAttestation) { a.DocSHA256 = strings.Repeat("b", 64) }, nowSec},
		{"digest mismatch", func(a *ApprovalAttestation) { a.DelegationDigest = strings.Repeat("c", 64) }, nowSec},
		{"approved_at <= 0", func(a *ApprovalAttestation) { a.ApprovedAt = 0 }, nowSec},
		{"future timestamp", func(a *ApprovalAttestation) {}, nowSec - 1000},
		{"expired timestamp", func(a *ApprovalAttestation) {}, nowSec + 100_000},
		{"empty proof", func(a *ApprovalAttestation) { a.Proof = "" }, nowSec},
		{"bad b64 proof", func(a *ApprovalAttestation) { a.Proof = "%%%" }, nowSec},
	}
	for _, tc := range attBadCases {
		cp := *att
		tc.fn(&cp)
		if err := VerifyApprovalAttestationAt(&cp, principal.DID, recipient.DID, docSHA, baseDigest, tc.now, 0); err == nil {
			t.Fatalf("expected VerifyApprovalAttestationAt to fail for %q", tc.name)
		}
	}

	// AuditEntryV2 errors & defaults
	if _, err := SignAuditEntryV2(nil, OrgOpenAuditEntryV2{Seq: 1}); err == nil {
		t.Fatal("expected nil signer error")
	}
	if _, err := SignAuditEntryV2(agent, OrgOpenAuditEntryV2{Seq: 0}); err == nil {
		t.Fatal("expected seq < 1 error")
	}
	if _, err := SignAuditEntryV2(agent, OrgOpenAuditEntryV2{Seq: 1, PrevEntryHash: "bad"}); err == nil {
		t.Fatal("expected invalid prev_entry_hash error")
	}
	e1, err := SignAuditEntryV2(agent, OrgOpenAuditEntryV2{
		Seq:           1,
		Action:        "open",
		RecipientDID:  principal.DID,
		OnBehalfOfDID: principal.DID,
		ActorType:     ActorTypeAiAgent,
		Detail:        "opened by agent",
	})
	if err != nil || e1.PrevEntryHash != GenesisAuditHash || e1.OpenedAt == 0 {
		t.Fatalf("SignAuditEntryV2 defaults: got (%+v, %v)", e1, err)
	}
	if err := VerifyAuditEntryV2(nil); err == nil {
		t.Fatal("expected nil audit entry error")
	}
	auditBad := []func(*OrgOpenAuditEntryV2){
		func(e *OrgOpenAuditEntryV2) { e.Seq = 0 },
		func(e *OrgOpenAuditEntryV2) { e.PrevEntryHash = "bad" },
		func(e *OrgOpenAuditEntryV2) { e.Proof = "" },
		func(e *OrgOpenAuditEntryV2) { e.OpenedByDID = "bad" },
		func(e *OrgOpenAuditEntryV2) { e.Proof = "%%%" },
	}
	for i, fn := range auditBad {
		cp := *e1
		fn(&cp)
		if err := VerifyAuditEntryV2(&cp); err == nil {
			t.Fatalf("auditBad[%d]: expected error", i)
		}
	}
	eBadSeq := *e1
	eBadSeq.Seq = 2
	if _, err := VerifyAuditChainV2([]OrgOpenAuditEntryV2{eBadSeq}); err == nil {
		t.Fatal("expected seq mismatch error")
	}
	eBadPrev := *e1
	eBadPrev.PrevEntryHash = strings.Repeat("1", 64)
	if _, err := VerifyAuditChainV2([]OrgOpenAuditEntryV2{eBadPrev}); err == nil {
		t.Fatal("expected prev_entry_hash mismatch error")
	}

	// VerifyDelegatedActorForEnvelope (comprehensive!)
	principalSubkey := &ManifestSigningKey{ID: "#root", Alg: AlgES256}
	agentSubkey := &ManifestSigningKey{
		ID:        "#agent-1",
		Alg:       AlgES256,
		ActorType: ActorTypeAiAgent,
		ActorDID:  agent.DID,
		Scopes:    []string{DelegationScopeEnvelopeSend},
	}

	// Nil subkey
	if _, err := VerifyDelegatedActorForEnvelope(principal.DID, recipient.DID, nil, "", nil, nil, "", nil, nil, "", nowSec, nowMs); err == nil {
		t.Fatal("expected nil subkey error")
	}
	// Principal passthrough
	vaPrincipal, err := VerifyDelegatedActorForEnvelope(principal.DID, recipient.DID, nil, principal.DID+"#root", principalSubkey, json.RawMessage(`{"kind":"text","text":"hi"}`), "", nil, nil, "", nowSec, nowMs)
	if err != nil || vaPrincipal.Kind != ActorTypePrincipal {
		t.Fatalf("expected principal VerifiedActor, got (%+v, %v)", vaPrincipal, err)
	}

	// Recipient policy disallows delegated agents / blocks payload kind
	disallow := false
	if _, err := VerifyDelegatedActorForEnvelope(principal.DID, recipient.DID, nil, principal.DID+"#agent-1", agentSubkey, json.RawMessage(`{"kind":"text"}`), "", nil, &SubmissionPolicy{AllowDelegatedAgents: &disallow}, "", nowSec, nowMs); err == nil {
		t.Fatal("expected recipient policy disallow error")
	}
	if _, err := VerifyDelegatedActorForEnvelope(principal.DID, recipient.DID, nil, principal.DID+"#agent-1", agentSubkey, json.RawMessage(`{}`), "", nil, &SubmissionPolicy{BlockedAgentPayloadKinds: []string{"oid4vp.request"}}, "", nowSec, nowMs); err == nil {
		t.Fatal("expected missing kind error under blocked_agent_payload_kinds")
	}
	if _, err := VerifyDelegatedActorForEnvelope(principal.DID, recipient.DID, nil, principal.DID+"#agent-1", agentSubkey, json.RawMessage(`{"kind":"oid4vp.request"}`), "", nil, &SubmissionPolicy{BlockedAgentPayloadKinds: []string{"oid4vp.request"}}, "", nowSec, nowMs); err == nil {
		t.Fatal("expected blocked payload kind error")
	}
	// Missing payload.act
	if _, err := VerifyDelegatedActorForEnvelope(principal.DID, recipient.DID, nil, principal.DID+"#agent-1", agentSubkey, json.RawMessage(`{"kind":"text"}`), "", nil, nil, "", nowSec, nowMs); err == nil {
		t.Fatal("expected missing payload.act error")
	}

	// Build a constrained delegation with MinManifestSeq and HITL
	minSeq := int64(5)
	constrainedVC, err := IssueDelegationCredential(principal, AgentDelegationSubject{
		ID:             agent.DID,
		PrincipalDID:   principal.DID,
		SigningKeyID:   "#agent-1",
		ActorType:      ActorTypeAiAgent,
		AgentLabel:     "worker",
		Scopes:         []string{DelegationScopeEnvelopeSend},
		MinManifestSeq: &minSeq,
		Constraints: &DelegationConstraints{
			AllowedRecipients:          []string{recipient.DID},
			AllowedPayloadKinds:        []string{"text", "document"},
			MaxEnvelopeBytes:           &maxEnv,
			MaxBlobBytes:               &maxBlob,
			RequireHumanCountersignFor: []string{DelegationScopeEnvelopeSend},
		},
	}, "", nowMs-10_000, nowMs+3_600_000)
	if err != nil {
		t.Fatal(err)
	}
	cDigest, _ := ComputeDelegationDigest(constrainedVC)
	cApproval, _ := IssueApprovalAttestation(principal, recipient.DID, docSHA, cDigest, nowSec)
	senderManifest := &EndpointManifest{Seq: 5}

	makePayload := func(p DeliveryPayload) json.RawMessage {
		b, _ := json.Marshal(p)
		return b
	}
	baseAct := func() *ActorClaim {
		return &ActorClaim{
			ActorType:        ActorTypeAiAgent,
			ActorDID:         agent.DID,
			OnBehalfOf:       principal.DID,
			SigningKeyID:     "#agent-1",
			DelegationDigest: cDigest,
			DelegationVC:     constrainedVC,
			HumanApproval:    cApproval,
		}
	}

	// Valid delegated agent with HITL approval (using BlobRef.PlainSHA256 fallback for effectiveDocSHA!)
	vaOK, err := VerifyDelegatedActorForEnvelope(
		principal.DID, recipient.DID, nil, principal.DID+"#agent-1", agentSubkey,
		makePayload(DeliveryPayload{
			Kind:    "document",
			BlobRef: &BlobRef{PlainSHA256: docSHA, Size: 100},
			Act:     baseAct(),
		}),
		"", senderManifest, nil, "", nowSec, 0,
	)
	if err != nil || vaOK.Kind != "delegated_agent" || !vaOK.HumanApproved {
		t.Fatalf("expected valid HITL delegated actor, got (%+v, %v)", vaOK, err)
	}

	// Valid delegated agent without HITL (using baseVC)
	actNoHITL := &ActorClaim{
		ActorType:        ActorTypeAiAgent,
		ActorDID:         agent.DID,
		OnBehalfOf:       principal.DID,
		SigningKeyID:     "#agent-1",
		DelegationDigest: baseDigest,
		DelegationVC:     baseVC,
	}
	vaNoHITL, err := VerifyDelegatedActorForEnvelope(
		principal.DID, recipient.DID, nil, principal.DID+"#agent-1", agentSubkey,
		makePayload(DeliveryPayload{Kind: "text", Act: actNoHITL}),
		"", senderManifest, nil, "", nowSec, nowMs,
	)
	if err != nil || vaNoHITL.HumanApproved {
		t.Fatalf("expected valid non-HITL delegated actor, got (%+v, %v)", vaNoHITL, err)
	}

	// ActorClaim / constraint / HITL failure paths
	checkActorErr := func(name string, payload json.RawMessage, recDID string, envLen int64, sMan *EndpointManifest, rPol *SubmissionPolicy, reqAct string, effectiveNowMs int64) {
		t.Helper()
		if _, err := verifyDelegatedActorForEnvelopeWithSize(
			principal.DID, recDID, nil, principal.DID+"#agent-1", agentSubkey,
			payload, docSHA, envLen, sMan, rPol, reqAct, nowSec, effectiveNowMs,
		); err == nil {
			t.Fatalf("expected actor verification failure for %q", name)
		}
	}
	a1 := baseAct()
	a1.OnBehalfOf = other.DID
	checkActorErr("on_behalf_of mismatch", makePayload(DeliveryPayload{Kind: "text", Act: a1}), recipient.DID, 100, senderManifest, nil, "", nowMs)
	a2 := baseAct()
	a2.ActorDID = other.DID
	checkActorErr("actor_did mismatch", makePayload(DeliveryPayload{Kind: "text", Act: a2}), recipient.DID, 100, senderManifest, nil, "", nowMs)
	a3 := baseAct()
	a3.SigningKeyID = "#wrong"
	checkActorErr("signing_key_id mismatch", makePayload(DeliveryPayload{Kind: "text", Act: a3}), recipient.DID, 100, senderManifest, nil, "", nowMs)
	a4 := baseAct()
	a4.DelegationVC = nil
	checkActorErr("nil delegation_vc", makePayload(DeliveryPayload{Kind: "text", Act: a4}), recipient.DID, 100, senderManifest, nil, "", nowMs)
	checkActorErr("expired delegation", makePayload(DeliveryPayload{Kind: "text", Act: baseAct()}), recipient.DID, 100, senderManifest, nil, "", nowMs+9_000_000)
	a5 := baseAct()
	a5.DelegationDigest = strings.Repeat("0", 64)
	checkActorErr("delegation_digest mismatch", makePayload(DeliveryPayload{Kind: "text", Act: a5}), recipient.DID, 100, senderManifest, nil, "", nowMs)
	checkActorErr("min_manifest_seq too old", makePayload(DeliveryPayload{Kind: "text", Act: baseAct()}), recipient.DID, 100, &EndpointManifest{Seq: 4}, nil, "", nowMs)
	checkActorErr("missing scope", makePayload(DeliveryPayload{Kind: "text", Act: baseAct()}), recipient.DID, 100, senderManifest, nil, DelegationScopeInboxAck, nowMs)
	checkActorErr("disallowed recipient", makePayload(DeliveryPayload{Kind: "text", Act: baseAct()}), other.DID, 100, senderManifest, nil, "", nowMs)
	checkActorErr("disallowed payload kind", makePayload(DeliveryPayload{Kind: "inline", Act: baseAct()}), recipient.DID, 100, senderManifest, nil, "", nowMs)
	checkActorErr("max_envelope_bytes exceeded", makePayload(DeliveryPayload{Kind: "text", Act: baseAct()}), recipient.DID, 5000, senderManifest, nil, "", nowMs)
	checkActorErr("max_blob_bytes exceeded", makePayload(DeliveryPayload{Kind: "document", BlobRef: &BlobRef{Size: 99999}, Act: baseAct()}), recipient.DID, 100, senderManifest, nil, "", nowMs)
	aNoApp := baseAct()
	aNoApp.HumanApproval = nil
	checkActorErr("missing HITL approval", makePayload(DeliveryPayload{Kind: "text", Act: aNoApp}), recipient.DID, 100, senderManifest, nil, "", nowMs)
	// HITL required by recipient policy
	reqHITL := true
	checkActorErr("recipient policy HITL missing", makePayload(DeliveryPayload{Kind: "text", Act: actNoHITL}), recipient.DID, 100, senderManifest, &SubmissionPolicy{RequireHumanCountersignForAgents: &reqHITL}, "", nowMs)
	// HumanApproval present but no docSHA256 anywhere
	if _, err := VerifyDelegatedActorForEnvelope(principal.DID, recipient.DID, nil, principal.DID+"#agent-1", agentSubkey, makePayload(DeliveryPayload{Kind: "text", Act: baseAct()}), "", senderManifest, nil, "", nowSec, nowMs); err == nil {
		t.Fatal("expected error when HumanApproval lacks doc_sha256 binding")
	}
	// Invalid HumanApproval signature
	badApp := *cApproval
	badApp.Proof = "invalid"
	aBadApp := baseAct()
	aBadApp.HumanApproval = &badApp
	checkActorErr("invalid HITL approval", makePayload(DeliveryPayload{Kind: "text", Act: aBadApp}), recipient.DID, 100, senderManifest, nil, "", nowMs)

	// ValidateAgentOID4VPDCQLPolicy & matchesAllowedOID4VPClaimPattern
	nsDCQL, err := BuildStrictDCQLQuery("q-ns", "org.iso.18013.5.1.mDL", []DCQLClaimSpec{
		{Namespace: "org.iso.18013.5.1", ClaimName: "family_name"},
	}, nil)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := ValidateAgentOID4VPDCQLPolicy(nsDCQL, false, nil, &DelegationConstraints{
		AllowedOID4VPClaims: []string{"", "*", "org.iso.18013.5.1:*"},
	}); err != nil {
		t.Fatalf("expected namespace wildcard pattern to match, got %v", err)
	}
	if _, err := ValidateAgentOID4VPDCQLPolicy(nsDCQL, false, nil, &DelegationConstraints{
		AllowedOID4VPClaims: []string{"other.ns:*"},
	}); err == nil {
		t.Fatal("expected non-matching namespace pattern to fail")
	}

	// TriageIncomingOID4VPRequestStrict edge cases (including signed JAR with statutory_basis & My Number!)
	if res := TriageIncomingOID4VPRequestStrict("{invalid", principal.DID, nowSec); res.PolicyValid {
		t.Fatal("expected invalid JSON triage failure")
	}
	if res := TriageIncomingOID4VPRequestStrict(`{"protocol":"openid4vp-v1-signed"}`, principal.DID, nowSec); res.PolicyValid {
		t.Fatal("expected missing signed_request_jwt failure")
	}
	if res := TriageIncomingOID4VPRequestStrict(`{"protocol":"openid4vp-v1-signed","signed_request_jwt":"not.a.jwt"}`, principal.DID, nowSec); res.PolicyValid {
		t.Fatal("expected bad JWT failure")
	}
	basis := &StatutoryBasis{
		LawName:              "番号法",
		Provision:            "第14条",
		Purpose:              "税務手続",
		AuthorizedVerifierID: "jp-tax-01",
	}
	myNumDCQL, err := BuildStrictDCQLQuery("q-mynum", "jp.go.digital.mynumber.1", []DCQLClaimSpec{
		{Namespace: "jp.go.digital.mynumber.1", ClaimName: "individual_number"},
	}, basis)
	if err != nil {
		t.Fatal(err)
	}
	jarJWT, err := SignOID4VPRequestJWT(principal, principal.DID, "nonce-strict-1234", myNumDCQL, "", nil, basis, nowSec, 300)
	if err != nil {
		t.Fatal(err)
	}
	// client_id mismatch
	mismatchCID, _ := json.Marshal(OID4VPRequestPayload{
		Protocol:         "openid4vp-v1-signed",
		ClientID:         other.DID,
		Nonce:            "nonce-strict-1234",
		SignedRequestJWT: jarJWT,
	})
	if res := TriageIncomingOID4VPRequestStrict(string(mismatchCID), principal.DID, nowSec); res.PolicyValid {
		t.Fatal("expected client_id mismatch failure")
	}
	// nonce mismatch
	mismatchNonce, _ := json.Marshal(OID4VPRequestPayload{
		Protocol:         "openid4vp-v1-signed",
		ClientID:         principal.DID,
		Nonce:            "wrong-nonce",
		SignedRequestJWT: jarJWT,
	})
	if res := TriageIncomingOID4VPRequestStrict(string(mismatchNonce), principal.DID, nowSec); res.PolicyValid {
		t.Fatal("expected nonce mismatch failure")
	}
	// Valid signed JAR with statutory_basis + Individual Number
	validSignedReq, _ := json.Marshal(OID4VPRequestPayload{
		Protocol:         "openid4vp-v1-signed",
		ClientID:         principal.DID,
		Nonce:            "nonce-strict-1234",
		SignedRequestJWT: jarJWT,
	})
	resStrict := TriageIncomingOID4VPRequestStrict(string(validSignedReq), principal.DID, nowSec)
	if !resStrict.PolicyValid || !resStrict.HasIndividualNumber || !resStrict.RequiresHumanWalletAction {
		t.Fatalf("expected valid strict My Number triage, got %+v", resStrict)
	}
	// Unsigned fallback path of TriageIncomingOID4VPRequestStrict
	unsignedReq, _ := json.Marshal(OID4VPRequestPayload{
		Protocol:      "openid4vp-v1-unsigned",
		Nonce:         "n1",
		ClientID:      principal.DID,
		DCQLQueryJSON: nsDCQL,
	})
	if res := TriageIncomingOID4VPRequestStrict(string(unsignedReq), principal.DID, nowSec); !res.PolicyValid {
		t.Fatalf("expected unsigned triage fallback to pass, got %+v", res)
	}
	_ = allowTrue
}

func TestReceiptCoverageAndErrorPaths(t *testing.T) {
	issuer, _ := GenerateES256SigningKey()
	other, _ := GenerateES256SigningKey()

	// canonicalizeJSONBytes & writeCanonicalJSON covering all types
	if _, err := canonicalizeJSONBytes([]byte("{bad")); err == nil {
		t.Fatal("expected error for invalid JSON")
	}
	var buf bytes.Buffer
	if err := writeCanonicalJSON(&buf, map[string]any{
		"nil":   nil,
		"t":     true,
		"f":     false,
		"num":   json.Number("42"),
		"arr":   []any{true, false, nil, "s"},
		"other": struct{ B, A int }{B: 2, A: 1},
	}); err != nil {
		t.Fatalf("writeCanonicalJSON: %v", err)
	}
	if !strings.Contains(buf.String(), `"other":{"A":1,"B":2}`) {
		t.Fatalf("unexpected canonical JSON: %s", buf.String())
	}

	// IssueReceiptCredential: nil issuer, default createdISO, with Evidence
	if _, err := IssueReceiptCredential("SubmissionReceiptCredential", map[string]any{}, nil, "", nil); !errors.Is(err, ErrInvalidReceipt) {
		t.Fatalf("expected ErrInvalidReceipt for nil issuer, got %v", err)
	}
	vc, err := IssueReceiptCredential(
		"SubmissionReceiptCredential",
		map[string]any{"id": issuer.DID, "envelope_id": "env-cov-1", "flag": true, "empty": nil},
		issuer,
		"",
		map[string]any{"relay": "mock"},
	)
	if err != nil {
		t.Fatalf("IssueReceiptCredential: %v", err)
	}
	if err := VerifyReceiptCredential(vc, issuer.DID); err != nil {
		t.Fatalf("VerifyReceiptCredential valid: %v", err)
	}

	// VerifyReceiptCredential error paths
	if err := VerifyReceiptCredential(nil, ""); !errors.Is(err, ErrInvalidReceipt) {
		t.Fatalf("expected ErrInvalidReceipt for nil VC, got %v", err)
	}
	errCases := []struct {
		name     string
		expected string
		fn       func(*DeliveryReceiptCredential)
	}{
		{"missing context", "", func(v *DeliveryReceiptCredential) { v.Context = nil }},
		{"short type", "", func(v *DeliveryReceiptCredential) { v.Type = []string{"VerifiableCredential"} }},
		{"bad first type", "", func(v *DeliveryReceiptCredential) { v.Type = []string{"Other", "SubmissionReceiptCredential"} }},
		{"unsupported receipt type", "", func(v *DeliveryReceiptCredential) { v.Type = []string{"VerifiableCredential", "UnknownReceipt"} }},
		{"non did:jwk issuer", "", func(v *DeliveryReceiptCredential) { v.Issuer = "did:web:example.com" }},
		{"untrusted issuer", other.DID, func(v *DeliveryReceiptCredential) {}},
		{"bad proof type", "", func(v *DeliveryReceiptCredential) { v.Proof.Type = "Other" }},
		{"empty proofValue", "", func(v *DeliveryReceiptCredential) { v.Proof.ProofValue = "" }},
		{"verificationMethod mismatch", "", func(v *DeliveryReceiptCredential) { v.Proof.VerificationMethod = other.DID + "#root" }},
		{"invalid did:jwk payload", "", func(v *DeliveryReceiptCredential) {
			v.Issuer = "did:jwk:invalid"
			v.Proof.VerificationMethod = "did:jwk:invalid#root"
		}},
		{"invalid b64 proofValue", "", func(v *DeliveryReceiptCredential) { v.Proof.ProofValue = "%%%" }},
		{"tampered subject", "", func(v *DeliveryReceiptCredential) {
			v.CredentialSubject = map[string]any{"id": "tampered"}
		}},
	}
	for _, tc := range errCases {
		cp := *vc
		cp.Context = append([]string(nil), vc.Context...)
		cp.Type = append([]string(nil), vc.Type...)
		tc.fn(&cp)
		if err := VerifyReceiptCredential(&cp, tc.expected); err == nil {
			t.Fatalf("expected VerifyReceiptCredential error for %q", tc.name)
		}
	}
}

func TestSendPayloadDoesNotSignChallengeForUntrustedManifestRelay(t *testing.T) {
	ctx := context.Background()

	var mu sync.Mutex
	challengeCalled := 0
	receivedAuthHeader := false
	untrustedRelay := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/challenge":
			mu.Lock()
			challengeCalled++
			mu.Unlock()
			_ = json.NewEncoder(w).Encode(map[string]string{"nonce": "proxied-home-nonce"})
		case "/submit":
			if r.Header.Get("x-delivery-sig") != "" || r.Header.Get("x-delivery-did") != "" || r.Header.Get("x-delivery-nonce") != "" {
				mu.Lock()
				receivedAuthHeader = true
				mu.Unlock()
			}
			w.WriteHeader(http.StatusOK)
			_, _ = w.Write([]byte(`{}`))
		default:
			http.NotFound(w, r)
		}
	}))
	defer untrustedRelay.Close()

	alice, err := GenerateIdentity()
	if err != nil {
		t.Fatalf("GenerateIdentity(alice): %v", err)
	}
	bob, err := GenerateIdentity()
	if err != nil {
		t.Fatalf("GenerateIdentity(bob): %v", err)
	}
	bobKH, err := bob.KeyHash()
	if err != nil {
		t.Fatalf("KeyHash: %v", err)
	}

	encEntry, err := bob.Encryption.ManifestEntry()
	if err != nil {
		t.Fatalf("ManifestEntry: %v", err)
	}
	bobMan, err := SignManifest(EndpointManifest{
		Schema:         ManifestSchemaV2,
		SubjectDID:     bob.Signing.DID,
		Seq:            1,
		UpdatedAt:      time.Now().Unix(),
		ExpiresAt:      time.Now().Unix() + 3600,
		EncryptionKeys: []ManifestEncryptionKey{encEntry},
		Relays: []RelayEndpoint{
			{Priority: 1, URL: untrustedRelay.URL, Provider: "untrusted"},
		},
	}, bob.Signing)
	if err != nil {
		t.Fatalf("SignManifest: %v", err)
	}

	homeRelay := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/manifests/"+bobKH {
			_ = json.NewEncoder(w).Encode(bobMan)
			return
		}
		http.NotFound(w, r)
	}))
	defer homeRelay.Close()

	client := NewClient(homeRelay.URL)
	if _, err := client.SendPayload(ctx, alice, bobKH, "", "text/plain", DeliveryPayload{Kind: "text", Text: "hi"}, true); err != nil {
		t.Fatalf("SendPayload(binary): %v", err)
	}
	if _, err := client.SendPayload(ctx, alice, bobKH, "", "text/plain", DeliveryPayload{Kind: "text", Text: "hi json"}, false); err != nil {
		t.Fatalf("SendPayload(json): %v", err)
	}
	mu.Lock()
	defer mu.Unlock()
	if challengeCalled != 0 {
		t.Fatalf("expected untrusted manifest relay /challenge not to be called, got %d", challengeCalled)
	}
	if receivedAuthHeader {
		t.Fatal("expected no x-delivery-* challenge auth headers to be sent to untrusted manifest relay")
	}
}

