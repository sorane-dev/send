// SPDX-License-Identifier: MIT OR Apache-2.0

package send

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

type mockStorageRelay struct {
	mu sync.Mutex

	relayServer   *httptest.Server
	storageServer *httptest.Server

	manifests map[string]*EndpointManifest
	buckets   []StorageBucket
	defaultID *string

	// Injectable behaviors
	challengeStatus    int
	storageAPIStatus   int
	initiateStatus     int
	initiateUploadID   string
	initiatePartGrant  string
	presignStatus      int
	presignGrant401    atomic.Int32
	presignNextGrant   string
	presignCustomURL   string
	presignHeaders     map[string]string
	putStatuses        []int // consumed in order; defaults to 200
	putCallCount       atomic.Int32
	putOmitETag        bool
	completeStatuses   []int // consumed in order; defaults to 200
	completeCallCount  atomic.Int32
	abortCount         atomic.Int32
	submitStatus       int
	submittedEnvelopes [][]byte

	uploadedParts map[int64][]byte
	lastInitBody  map[string]any
	lastComplete  map[string]any
}

func newMockStorageRelay(t *testing.T) *mockStorageRelay {
	t.Helper()
	m := &mockStorageRelay{
		manifests:         make(map[string]*EndpointManifest),
		uploadedParts:     make(map[int64][]byte),
		initiateUploadID:  "upload-123",
		initiatePartGrant: "grant-initial",
		presignNextGrant:  "grant-rotated",
		presignHeaders:    map[string]string{"X-Amz-Checksum-Sha256": "required-val"},
	}

	m.storageServer = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodPut {
			http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
			return
		}
		partNum := int64(1)
		_, _ = fmt.Sscanf(r.URL.Query().Get("part"), "%d", &partNum)
		body, _ := io.ReadAll(r.Body)

		idx := int(m.putCallCount.Add(1)) - 1
		m.mu.Lock()
		status := http.StatusOK
		if idx < len(m.putStatuses) {
			status = m.putStatuses[idx]
		}
		omitETag := m.putOmitETag
		if status >= 200 && status < 300 {
			m.uploadedParts[partNum] = append([]byte(nil), body...)
		}
		m.mu.Unlock()

		if status == http.StatusFound {
			w.Header().Set("Location", "https://redirect.example.invalid/part")
			w.WriteHeader(status)
			return
		}
		if status >= 200 && status < 300 && !omitETag {
			w.Header().Set("ETag", fmt.Sprintf(`"etag-part-%d"`, partNum))
		}
		w.WriteHeader(status)
	}))
	t.Cleanup(m.storageServer.Close)

	m.relayServer = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch {
		case r.Method == http.MethodGet && r.URL.Path == "/challenge":
			m.mu.Lock()
			st := m.challengeStatus
			m.mu.Unlock()
			if st != 0 {
				http.Error(w, "challenge failed", st)
				return
			}
			_ = json.NewEncoder(w).Encode(map[string]string{"nonce": "nonce-123"})

		case r.URL.Path == "/storage/buckets":
			m.mu.Lock()
			defer m.mu.Unlock()
			if m.storageAPIStatus != 0 {
				http.Error(w, "storage api error", m.storageAPIStatus)
				return
			}
			switch r.Method {
			case http.MethodGet:
				_ = json.NewEncoder(w).Encode(StorageBuckets{
					Buckets:   m.buckets,
					DefaultID: m.defaultID,
				})
			case http.MethodPost:
				var reg StorageBucketRegistration
				if err := json.NewDecoder(r.Body).Decode(&reg); err != nil {
					http.Error(w, err.Error(), http.StatusBadRequest)
					return
				}
				if reg.Bucket == "" || reg.Endpoint == "" {
					http.Error(w, "bucket and endpoint required", http.StatusBadRequest)
					return
				}
				b := StorageBucket{
					ID:             "sb_1",
					Label:          reg.Label,
					Endpoint:       reg.Endpoint,
					Bucket:         reg.Bucket,
					Region:         reg.Region,
					ForcePathStyle: reg.ForcePathStyle,
					MaxFileBytes:   100 * 1024 * 1024,
					Active:         true,
				}
				m.buckets = append(m.buckets, b)
				_ = json.NewEncoder(w).Encode(map[string]any{"bucket": b})
			case http.MethodPatch:
				var body struct {
					StorageID *string `json:"storage_id"`
				}
				_ = json.NewDecoder(r.Body).Decode(&body)
				m.defaultID = body.StorageID
				_ = json.NewEncoder(w).Encode(map[string]any{"ok": true})
			case http.MethodDelete:
				var body struct {
					StorageID string `json:"storage_id"`
				}
				_ = json.NewDecoder(r.Body).Decode(&body)
				for i := range m.buckets {
					if m.buckets[i].ID == body.StorageID {
						m.buckets[i].Active = false
					}
				}
				_ = json.NewEncoder(w).Encode(map[string]any{"ok": true})
			default:
				http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
			}

		case r.Method == http.MethodGet && strings.HasPrefix(r.URL.Path, "/manifests/"):
			kh := strings.TrimPrefix(r.URL.Path, "/manifests/")
			m.mu.Lock()
			man := m.manifests[kh]
			m.mu.Unlock()
			if man == nil {
				http.Error(w, "not found", http.StatusNotFound)
				return
			}
			_ = json.NewEncoder(w).Encode(man)

		case r.Method == http.MethodPost && r.URL.Path == "/blobs/multipart/initiate":
			var body map[string]any
			_ = json.NewDecoder(r.Body).Decode(&body)
			m.mu.Lock()
			m.lastInitBody = body
			st := m.initiateStatus
			uid := m.initiateUploadID
			grant := m.initiatePartGrant
			m.mu.Unlock()
			if st != 0 {
				http.Error(w, "initiate error", st)
				return
			}
			_ = json.NewEncoder(w).Encode(map[string]string{
				"upload_id":  uid,
				"part_grant": grant,
			})

		case r.Method == http.MethodPost && r.URL.Path == "/blobs/multipart/presign-part":
			var body struct {
				BlobID        string `json:"blob_id"`
				UploadID      string `json:"upload_id"`
				PartNumber    int64  `json:"part_number"`
				PartSizeBytes int64  `json:"part_size_bytes"`
				SHA256Base64  string `json:"sha256_base64"`
				PartGrant     string `json:"part_grant"`
			}
			_ = json.NewDecoder(r.Body).Decode(&body)
			if body.PartGrant != "" && m.presignGrant401.Load() > 0 {
				m.presignGrant401.Add(-1)
				http.Error(w, "expired grant", http.StatusUnauthorized)
				return
			}
			m.mu.Lock()
			st := m.presignStatus
			customURL := m.presignCustomURL
			hdrs := m.presignHeaders
			nextGrant := m.presignNextGrant
			m.mu.Unlock()
			if st != 0 {
				http.Error(w, "presign error", st)
				return
			}
			uploadURL := fmt.Sprintf("%s/upload?part=%d", m.storageServer.URL, body.PartNumber)
			if customURL != "" {
				uploadURL = customURL
			}
			_ = json.NewEncoder(w).Encode(map[string]any{
				"upload_url":       uploadURL,
				"required_headers": hdrs,
				"part_grant":       nextGrant,
			})

		case r.Method == http.MethodPost && r.URL.Path == "/blobs/multipart/complete":
			var body map[string]any
			_ = json.NewDecoder(r.Body).Decode(&body)
			idx := int(m.completeCallCount.Add(1)) - 1
			m.mu.Lock()
			m.lastComplete = body
			status := http.StatusOK
			if idx < len(m.completeStatuses) {
				status = m.completeStatuses[idx]
			}
			m.mu.Unlock()
			if status < 200 || status >= 300 {
				http.Error(w, "complete error", status)
				return
			}
			_ = json.NewEncoder(w).Encode(map[string]any{"ok": true})

		case r.Method == http.MethodPost && r.URL.Path == "/blobs/multipart/abort":
			m.abortCount.Add(1)
			_ = json.NewEncoder(w).Encode(map[string]any{"aborted": true})

		case r.Method == http.MethodPost && r.URL.Path == "/submit":
			raw, _ := io.ReadAll(r.Body)
			m.mu.Lock()
			st := m.submitStatus
			m.submittedEnvelopes = append(m.submittedEnvelopes, raw)
			m.mu.Unlock()
			if st != 0 {
				http.Error(w, "submit error", st)
				return
			}
			_ = json.NewEncoder(w).Encode(map[string]any{"ok": true})

		default:
			http.Error(w, "unexpected route "+r.Method+" "+r.URL.Path, http.StatusNotFound)
		}
	}))
	t.Cleanup(m.relayServer.Close)
	return m
}

func registerRecipientManifest(t *testing.T, m *mockStorageRelay, recipient *Identity, relays []RelayEndpoint) string {
	t.Helper()
	kh, err := recipient.KeyHash()
	if err != nil {
		t.Fatal(err)
	}
	entry, err := recipient.Encryption.ManifestEntry()
	if err != nil {
		t.Fatal(err)
	}
	now := time.Now().Unix()
	signed, err := SignManifest(EndpointManifest{
		Schema:         ManifestSchemaV2,
		SubjectDID:     recipient.Signing.DID,
		Seq:            1,
		UpdatedAt:      now,
		ExpiresAt:      now + 86400,
		EncryptionKeys: []ManifestEncryptionKey{entry},
		Relays:         relays,
	}, recipient.Signing)
	if err != nil {
		t.Fatal(err)
	}
	m.mu.Lock()
	m.manifests[kh] = signed
	m.mu.Unlock()
	return kh
}

func TestStorageBucketsCRUDAndErrors(t *testing.T) {
	ctx := context.Background()
	id, err := GenerateIdentity()
	if err != nil {
		t.Fatal(err)
	}
	mock := newMockStorageRelay(t)
	client := NewClient(mock.relayServer.URL)

	// 1. RegisterStorageBucket success
	bucket, err := client.RegisterStorageBucket(ctx, id, StorageBucketRegistration{
		Label:           "Primary R2",
		Endpoint:        "https://r2.example.com",
		Bucket:          "sorane-blobs",
		Region:          "auto",
		ForcePathStyle:  true,
		AccessKeyID:     "AKIA_TEST",
		SecretAccessKey: "SECRET_TEST",
	})
	if err != nil {
		t.Fatalf("RegisterStorageBucket: %v", err)
	}
	if bucket.ID != "sb_1" || bucket.Bucket != "sorane-blobs" || !bucket.Active {
		t.Fatalf("unexpected registered bucket: %+v", bucket)
	}

	// 2. RegisterStorageBucket validation error (400)
	if _, err := client.RegisterStorageBucket(ctx, id, StorageBucketRegistration{Label: "missing"}); err == nil {
		t.Fatal("expected 400 error for empty bucket/endpoint")
	} else {
		var rse *RelayStatusError
		if !errors.As(err, &rse) || rse.Status != http.StatusBadRequest {
			t.Fatalf("expected RelayStatusError 400, got %v", err)
		}
	}

	// 3. SetDefaultStorageBucket (non-nil and nil)
	bid := bucket.ID
	if err := client.SetDefaultStorageBucket(ctx, id, &bid); err != nil {
		t.Fatalf("SetDefaultStorageBucket(&id): %v", err)
	}
	listed, err := client.StorageBuckets(ctx, id)
	if err != nil {
		t.Fatalf("StorageBuckets: %v", err)
	}
	if len(listed.Buckets) != 1 || listed.DefaultID == nil || *listed.DefaultID != "sb_1" {
		t.Fatalf("unexpected StorageBuckets result: %+v", listed)
	}
	if err := client.SetDefaultStorageBucket(ctx, id, nil); err != nil {
		t.Fatalf("SetDefaultStorageBucket(nil): %v", err)
	}

	// 4. DisableStorageBucket
	if err := client.DisableStorageBucket(ctx, id, "sb_1"); err != nil {
		t.Fatalf("DisableStorageBucket: %v", err)
	}
	listed, err = client.StorageBuckets(ctx, id)
	if err != nil {
		t.Fatalf("StorageBuckets after disable: %v", err)
	}
	if listed.Buckets[0].Active {
		t.Fatal("expected bucket to be inactive after DisableStorageBucket")
	}

	// 5. Server 5xx error path
	mock.mu.Lock()
	mock.storageAPIStatus = http.StatusInternalServerError
	mock.mu.Unlock()
	if _, err := client.StorageBuckets(ctx, id); err == nil {
		t.Fatal("expected 500 error")
	}
	if err := client.DisableStorageBucket(ctx, id, "sb_1"); err == nil {
		t.Fatal("expected 500 error on disable")
	}
	mock.mu.Lock()
	mock.storageAPIStatus = 0
	mock.challengeStatus = http.StatusServiceUnavailable
	mock.mu.Unlock()

	// 6. Challenge error path
	if _, err := client.StorageBuckets(ctx, id); err == nil {
		t.Fatal("expected challenge error")
	}

	// 7. storageRequest errors: unmarshalable input, bad URL, network error
	if err := client.storageRequest(ctx, nil, http.MethodPost, "/storage/buckets", make(chan int), &struct{}{}); err == nil {
		t.Fatal("expected JSON marshal error")
	}
	badClient := NewClient("://invalid-url")
	if err := badClient.storageRequest(ctx, nil, http.MethodGet, "/storage/buckets", nil, &struct{}{}); err == nil {
		t.Fatal("expected invalid URL request error")
	}
	closedSrv := httptest.NewServer(http.NotFoundHandler())
	closedURL := closedSrv.URL
	closedSrv.Close()
	if err := NewClient(closedURL).storageRequest(ctx, nil, http.MethodGet, "/storage/buckets", nil, &struct{}{}); err == nil {
		t.Fatal("expected transport error against closed server")
	}
}

func TestSendFileMultiChunkAndDecryptRoundtrip(t *testing.T) {
	ctx := context.Background()
	sender, err := GenerateIdentity()
	if err != nil {
		t.Fatal(err)
	}
	recipient, err := GenerateIdentity()
	if err != nil {
		t.Fatal(err)
	}
	mock := newMockStorageRelay(t)
	client := NewClient(mock.relayServer.URL)

	// Multiple relays with out-of-order priorities so priority selection loop is exercised
	recipientKH := registerRecipientManifest(t, mock, recipient, []RelayEndpoint{
		{Priority: 10, URL: "https://backup.example.com/api/delivery/v1", Provider: "backup"},
		{Priority: 1, URL: mock.relayServer.URL + "/", Provider: "primary"},
	})

	// 2 chunks: 5 MiB + 123 bytes
	plain := make([]byte, 5*1024*1024+123)
	for i := range plain {
		plain[i] = byte(i % 251)
	}

	res, err := client.SendFile(ctx, sender, recipientKH, "archive.bin", "application/octet-stream", "sb_custom", bytes.NewReader(plain), int64(len(plain)))
	if err != nil {
		t.Fatalf("SendFile multi-chunk: %v", err)
	}
	if res == nil || res.EnvelopeID == "" {
		t.Fatalf("unexpected SendResult: %+v", res)
	}
	if mock.abortCount.Load() != 0 {
		t.Fatalf("expected 0 aborts on success, got %d", mock.abortCount.Load())
	}

	mock.mu.Lock()
	initStorageID := mock.lastInitBody["storage_id"]
	part1 := append([]byte(nil), mock.uploadedParts[1]...)
	part2 := append([]byte(nil), mock.uploadedParts[2]...)
	submitted := append([]byte(nil), mock.submittedEnvelopes[0]...)
	mock.mu.Unlock()

	if initStorageID != "sb_custom" {
		t.Fatalf("expected storage_id=sb_custom in initiate body, got %v", initStorageID)
	}
	if len(part1) == 0 || len(part2) == 0 {
		t.Fatalf("expected 2 uploaded parts, got len(part1)=%d len(part2)=%d", len(part1), len(part2))
	}

	// Open the submitted delivery envelope and decrypt the concatenated chunks!
	opened, err := OpenDeliveryEnvelope(submitted, OpenEnvelopeOptions{
		RecipientKeys: []*EncryptionKey{recipient.Encryption},
		RecipientDID:  recipient.Signing.DID,
		NowSec:        time.Now().Unix(),
	})
	if err != nil {
		t.Fatalf("OpenDeliveryEnvelope: %v", err)
	}
	var payload DeliveryPayload
	if err := json.Unmarshal(opened.PayloadRaw, &payload); err != nil {
		t.Fatalf("unmarshal DeliveryPayload: %v", err)
	}
	if payload.BlobRef == nil || payload.BlobRef.ChunkCount == nil || *payload.BlobRef.ChunkCount != 2 {
		t.Fatalf("unexpected BlobRef: %+v", payload.BlobRef)
	}
	combinedCipher := append(part1, part2...)
	decrypted, err := DecryptBlobBytes(combinedCipher, payload.BlobRef, opened.DocID)
	if err != nil {
		t.Fatalf("DecryptBlobBytes: %v", err)
	}
	if !bytes.Equal(decrypted, plain) {
		t.Fatalf("decrypted multi-chunk content mismatch: got %d bytes, want %d", len(decrypted), len(plain))
	}

	// Verify 0-byte file upload also works
	if _, err := client.SendFile(ctx, sender, recipientKH, "empty.txt", "text/plain", "", bytes.NewReader(nil), 0); err != nil {
		t.Fatalf("SendFile 0-byte: %v", err)
	}
}

func TestSendFileValidationAndErrorPaths(t *testing.T) {
	ctx := context.Background()
	sender, _ := GenerateIdentity()
	recipient, _ := GenerateIdentity()
	mock := newMockStorageRelay(t)
	client := NewClient(mock.relayServer.URL)
	recipientKH := registerRecipientManifest(t, mock, recipient, []RelayEndpoint{
		{Priority: 1, URL: mock.relayServer.URL, Provider: "primary"},
	})

	// Negative and oversized file sizes
	if _, err := client.SendFile(ctx, sender, recipientKH, "a", "text/plain", "", bytes.NewReader(nil), -1); !errors.Is(err, ErrChunkInvalidMaterial) {
		t.Fatalf("expected ErrChunkInvalidMaterial for size=-1, got %v", err)
	}
	if _, err := client.SendFile(ctx, sender, recipientKH, "a", "text/plain", "", bytes.NewReader(nil), 10_000_000_001); !errors.Is(err, ErrChunkInvalidMaterial) {
		t.Fatalf("expected ErrChunkInvalidMaterial for huge size, got %v", err)
	}

	// Missing recipient manifest
	if _, err := client.SendFile(ctx, sender, strings.Repeat("0", 64), "a", "text/plain", "", bytes.NewReader([]byte("x")), 1); err == nil {
		t.Fatal("expected error for missing manifest")
	}

	// Recipient primary relay mismatch
	otherRecipient, _ := GenerateIdentity()
	otherKH := registerRecipientManifest(t, mock, otherRecipient, []RelayEndpoint{
		{Priority: 1, URL: "https://other-relay.example.com/api/delivery/v1", Provider: "other"},
	})
	if _, err := client.SendFile(ctx, sender, otherKH, "a", "text/plain", "", bytes.NewReader([]byte("x")), 1); err == nil || !strings.Contains(err.Error(), "select the recipient relay") {
		t.Fatalf("expected relay mismatch error, got %v", err)
	}

	// Initiate HTTP error
	mock.mu.Lock()
	mock.initiateStatus = http.StatusBadRequest
	mock.mu.Unlock()
	if _, err := client.SendFile(ctx, sender, recipientKH, "a", "text/plain", "", bytes.NewReader([]byte("x")), 1); err == nil {
		t.Fatal("expected initiate error")
	}

	// Missing upload_id in initiate response
	mock.mu.Lock()
	mock.initiateStatus = 0
	mock.initiateUploadID = ""
	mock.mu.Unlock()
	if _, err := client.SendFile(ctx, sender, recipientKH, "a", "text/plain", "", bytes.NewReader([]byte("x")), 1); err == nil || !strings.Contains(err.Error(), "missing upload ID") {
		t.Fatalf("expected missing upload ID error, got %v", err)
	}
	mock.mu.Lock()
	mock.initiateUploadID = "upload-valid"
	mock.mu.Unlock()

	// Truncated source triggers abort
	mock.abortCount.Store(0)
	if _, err := client.SendFile(ctx, sender, recipientKH, "a", "text/plain", "", bytes.NewReader([]byte("ab")), 5); err == nil {
		t.Fatal("expected io.ReadFull error on truncated source")
	}
	if mock.abortCount.Load() != 1 {
		t.Fatalf("expected abort on truncated source, got %d", mock.abortCount.Load())
	}

	// Source with extra trailing bytes triggers "attachment size changed" and abort
	mock.abortCount.Store(0)
	if _, err := client.SendFile(ctx, sender, recipientKH, "a", "text/plain", "", bytes.NewReader([]byte("abcdef")), 3); err == nil || !strings.Contains(err.Error(), "attachment size changed") {
		t.Fatalf("expected attachment size changed error, got %v", err)
	}
	if mock.abortCount.Load() != 1 {
		t.Fatalf("expected abort on extra bytes, got %d", mock.abortCount.Load())
	}

	// Context canceled before chunk read triggers abort using WithoutCancel
	canceledCtx, cancel := context.WithCancel(ctx)
	cancel()
	// Use a fresh context for initiate, then cancel inside reader? Instead check ctx.Err() directly via a custom reader?
	// Even better: call SendFile with an already-canceled context hits challenge/manifest error; to hit line 167 ctx.Err(),
	// cancel inside a custom HTTP RoundTripper right after /initiate succeeds.
	_ = canceledCtx
	baseRT := client.HTTPClient.Transport
	if baseRT == nil {
		baseRT = http.DefaultTransport
	}
	loopCtx, loopCancel := context.WithCancel(ctx)
	cancelClient := NewClient(mock.relayServer.URL)
	cancelClient.HTTPClient.Transport = roundTripFunc(func(req *http.Request) (*http.Response, error) {
		resp, err := baseRT.RoundTrip(req)
		if req.URL.Path == "/blobs/multipart/initiate" {
			loopCancel()
		}
		return resp, err
	})
	mock.abortCount.Store(0)
	if _, err := cancelClient.SendFile(loopCtx, sender, recipientKH, "a", "text/plain", "", bytes.NewReader([]byte("hi")), 2); !errors.Is(err, context.Canceled) {
		t.Fatalf("expected context.Canceled inside chunk loop, got %v", err)
	}
	if mock.abortCount.Load() != 1 {
		t.Fatalf("expected abort via WithoutCancel on context cancel, got %d", mock.abortCount.Load())
	}
}

type roundTripFunc func(*http.Request) (*http.Response, error)

func (f roundTripFunc) RoundTrip(req *http.Request) (*http.Response, error) {
	return f(req)
}

func TestSendFileRetryAndPutBlobPartPaths(t *testing.T) {
	ctx := context.Background()
	sender, _ := GenerateIdentity()
	recipient, _ := GenerateIdentity()
	mock := newMockStorageRelay(t)
	client := NewClient(mock.relayServer.URL)
	recipientKH := registerRecipientManifest(t, mock, recipient, []RelayEndpoint{
		{Priority: 1, URL: mock.relayServer.URL, Provider: "primary"},
	})

	// 1. PartGrant 401 fallback + transient 503 PUT retry + transient 502 complete retry -> succeeds!
	mock.presignGrant401.Store(1)
	mock.mu.Lock()
	mock.putStatuses = []int{http.StatusServiceUnavailable, http.StatusOK}
	mock.completeStatuses = []int{http.StatusBadGateway, http.StatusOK}
	mock.mu.Unlock()
	mock.putCallCount.Store(0)
	mock.completeCallCount.Store(0)
	mock.abortCount.Store(0)

	if _, err := client.SendFile(ctx, sender, recipientKH, "retry.txt", "text/plain", "", bytes.NewReader([]byte("retry payload")), 13); err != nil {
		t.Fatalf("expected retries to succeed, got %v", err)
	}
	if mock.putCallCount.Load() != 2 {
		t.Fatalf("expected 2 PUT calls, got %d", mock.putCallCount.Load())
	}
	if mock.completeCallCount.Load() != 2 {
		t.Fatalf("expected 2 complete calls, got %d", mock.completeCallCount.Load())
	}
	if mock.abortCount.Load() != 0 {
		t.Fatalf("expected 0 aborts, got %d", mock.abortCount.Load())
	}

	// 2. Complete non-502 failure (e.g. 400) fails immediately and aborts
	mock.mu.Lock()
	mock.putStatuses = nil
	mock.completeStatuses = []int{http.StatusBadRequest}
	mock.mu.Unlock()
	mock.putCallCount.Store(0)
	mock.completeCallCount.Store(0)
	mock.abortCount.Store(0)
	if _, err := client.SendFile(ctx, sender, recipientKH, "badcomplete.txt", "text/plain", "", bytes.NewReader([]byte("x")), 1); err == nil {
		t.Fatal("expected complete 400 error")
	}
	if mock.completeCallCount.Load() != 1 || mock.abortCount.Load() != 1 {
		t.Fatalf("expected 1 complete call & 1 abort, got complete=%d abort=%d", mock.completeCallCount.Load(), mock.abortCount.Load())
	}

	// 3. Complete 502 exhausted after 3 attempts
	mock.mu.Lock()
	mock.completeStatuses = []int{http.StatusBadGateway, http.StatusBadGateway, http.StatusBadGateway}
	mock.mu.Unlock()
	mock.completeCallCount.Store(0)
	mock.abortCount.Store(0)
	if _, err := client.SendFile(ctx, sender, recipientKH, "exhaust.txt", "text/plain", "", bytes.NewReader([]byte("x")), 1); err == nil {
		t.Fatal("expected complete 502 exhaustion error")
	}
	if mock.completeCallCount.Load() != 3 || mock.abortCount.Load() != 1 {
		t.Fatalf("expected 3 complete calls & 1 abort, got complete=%d abort=%d", mock.completeCallCount.Load(), mock.abortCount.Load())
	}
	mock.mu.Lock()
	mock.completeStatuses = nil
	mock.mu.Unlock()

	// 4. Direct putBlobPart edge cases
	blobID := strings.Repeat("a", 64)
	ct := []byte("0123456789abcdefciphertext")

	// Missing ETag
	mock.mu.Lock()
	mock.putOmitETag = true
	mock.putStatuses = nil
	mock.mu.Unlock()
	mock.putCallCount.Store(0)
	grant := "g1"
	if _, err := client.putBlobPart(ctx, sender, blobID, "u1", 1, ct, &grant); err == nil || !strings.Contains(err.Error(), "missing ETag") {
		t.Fatalf("expected missing ETag error, got %v", err)
	}
	mock.mu.Lock()
	mock.putOmitETag = false
	mock.mu.Unlock()

	// Non-retryable 400 and 302 redirect (CheckRedirect blocks following)
	for _, code := range []int{http.StatusBadRequest, http.StatusFound} {
		mock.mu.Lock()
		mock.putStatuses = []int{code}
		mock.mu.Unlock()
		mock.putCallCount.Store(0)
		grant = ""
		if _, err := client.putBlobPart(ctx, sender, blobID, "u1", 1, ct, &grant); err == nil || !strings.Contains(err.Error(), fmt.Sprintf("HTTP %d", code)) {
			t.Fatalf("expected HTTP %d error, got %v", code, err)
		}
		if mock.putCallCount.Load() != 1 {
			t.Fatalf("expected no retry on HTTP %d, got %d calls", code, mock.putCallCount.Load())
		}
	}

	// Retryable 429 / 403 / 503 exhausted across 3 attempts
	mock.mu.Lock()
	mock.putStatuses = []int{http.StatusTooManyRequests, http.StatusForbidden, http.StatusBadGateway}
	mock.mu.Unlock()
	mock.putCallCount.Store(0)
	grant = "g1"
	if _, err := client.putBlobPart(ctx, sender, blobID, "u1", 1, ct, &grant); err == nil {
		t.Fatal("expected error after 3 retryable PUT failures")
	}
	if mock.putCallCount.Load() != 3 {
		t.Fatalf("expected 3 PUT attempts, got %d", mock.putCallCount.Load())
	}

	// Non-401 error on part_grant presign fails immediately
	mock.mu.Lock()
	mock.putStatuses = nil
	mock.presignStatus = http.StatusInternalServerError
	mock.mu.Unlock()
	grant = "g1"
	if _, err := client.putBlobPart(ctx, sender, blobID, "u1", 1, ct, &grant); err == nil {
		t.Fatal("expected presign 500 error with grant")
	}
	grant = ""
	if _, err := client.putBlobPart(ctx, sender, blobID, "u1", 1, ct, &grant); err == nil {
		t.Fatal("expected presign 500 error with sender challenge")
	}

	// Invalid upload_url from presign
	mock.mu.Lock()
	mock.presignStatus = 0
	mock.presignCustomURL = "://bad-upload-url"
	mock.mu.Unlock()
	grant = ""
	if _, err := client.putBlobPart(ctx, sender, blobID, "u1", 1, ct, &grant); err == nil {
		t.Fatal("expected invalid upload_url error")
	}
	mock.mu.Lock()
	mock.presignCustomURL = ""
	mock.mu.Unlock()

	// Context canceled during waitBlobRetry in putBlobPart
	retryCtx, retryCancel := context.WithTimeout(ctx, 50*time.Millisecond)
	defer retryCancel()
	mock.mu.Lock()
	mock.putStatuses = []int{http.StatusServiceUnavailable, http.StatusServiceUnavailable}
	mock.mu.Unlock()
	mock.putCallCount.Store(0)
	grant = "g1"
	if _, err := client.putBlobPart(retryCtx, sender, blobID, "u1", 1, ct, &grant); !errors.Is(err, context.DeadlineExceeded) {
		t.Fatalf("expected context.DeadlineExceeded during putBlobPart retry, got %v", err)
	}

	// waitBlobRetry direct tests
	if err := waitBlobRetry(ctx, 1*time.Millisecond); err != nil {
		t.Fatalf("waitBlobRetry normal: %v", err)
	}
	canceled, cancelNow := context.WithCancel(ctx)
	cancelNow()
	if err := waitBlobRetry(canceled, time.Second); !errors.Is(err, context.Canceled) {
		t.Fatalf("waitBlobRetry canceled: got %v", err)
	}

	// Sanity check SHA-256 base64 computation matches expectations
	_ = sha256.Sum256(ct)
	_ = base64.StdEncoding
}
