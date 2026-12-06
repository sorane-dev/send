// SPDX-License-Identifier: MIT OR Apache-2.0

package send

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"strings"
	"time"
)

type StorageBucket struct {
	ID             string `json:"id"`
	Label          string `json:"label"`
	Endpoint       string `json:"endpoint"`
	Bucket         string `json:"bucket"`
	Region         string `json:"region"`
	ForcePathStyle bool   `json:"forcePathStyle"`
	MaxFileBytes   int64  `json:"maxFileBytes"`
	Active         bool   `json:"active"`
}

type StorageBuckets struct {
	Buckets   []StorageBucket `json:"buckets"`
	DefaultID *string         `json:"default_id"`
}

type StorageBucketRegistration struct {
	Label           string `json:"label"`
	Endpoint        string `json:"endpoint"`
	Bucket          string `json:"bucket"`
	Region          string `json:"region"`
	ForcePathStyle  bool   `json:"force_path_style"`
	AccessKeyID     string `json:"access_key_id"`
	SecretAccessKey string `json:"secret_access_key"`
}

func (c *Client) StorageBuckets(ctx context.Context, identity *Identity) (StorageBuckets, error) {
	var result StorageBuckets
	err := c.storageRequest(ctx, identity, http.MethodGet, "/storage/buckets", nil, &result)
	return result, err
}

func (c *Client) RegisterStorageBucket(ctx context.Context, identity *Identity, input StorageBucketRegistration) (StorageBucket, error) {
	var result struct {
		Bucket StorageBucket `json:"bucket"`
	}
	err := c.storageRequest(ctx, identity, http.MethodPost, "/storage/buckets", input, &result)
	return result.Bucket, err
}

func (c *Client) SetDefaultStorageBucket(ctx context.Context, identity *Identity, id *string) error {
	return c.storageRequest(ctx, identity, http.MethodPatch, "/storage/buckets",
		map[string]*string{"storage_id": id}, &struct{}{})
}

func (c *Client) DisableStorageBucket(ctx context.Context, identity *Identity, id string) error {
	return c.storageRequest(ctx, identity, http.MethodDelete, "/storage/buckets",
		map[string]string{"storage_id": id}, &struct{}{})
}

func (c *Client) storageRequest(ctx context.Context, identity *Identity, method, path string, input, output any) error {
	headers := make(http.Header)
	if identity != nil {
		var err error
		headers, err = c.BuildChallengeHeaders(ctx, identity.Signing)
		if err != nil {
			return err
		}
	}
	var body io.Reader
	if input != nil {
		data, err := json.Marshal(input)
		if err != nil {
			return err
		}
		body = bytes.NewReader(data)
		headers.Set("Content-Type", "application/json")
	}
	req, err := http.NewRequestWithContext(ctx, method, c.RelayBase+path, body)
	if err != nil {
		return err
	}
	req.Header = headers
	resp, err := c.httpClient().Do(req)
	if err != nil {
		return err
	}
	return readJSONResponse(resp, output)
}

// SendFile reads source once and submits the envelope to the relay holding the blob.
func (c *Client) SendFile(ctx context.Context, sender *Identity, recipient, filename, mimeType, storageID string, source io.Reader, size int64) (*SendResult, error) {
	if size < 0 || size > 10_000_000_000 {
		return nil, ErrChunkInvalidMaterial
	}
	manifest, err := c.GetManifest(ctx, recipient)
	if err != nil {
		return nil, err
	}
	if err := VerifySignedManifest(manifest, time.Now().Unix()); err != nil {
		return nil, err
	}
	if len(manifest.Relays) > 0 {
		first := manifest.Relays[0]
		for _, relay := range manifest.Relays[1:] {
			if relay.Priority < first.Priority {
				first = relay
			}
		}
		if strings.TrimRight(first.URL, "/") != c.RelayBase {
			return nil, errors.New("send: select the recipient relay before sending a file")
		}
	}
	docID := randomDocID()
	var randomID [32]byte
	if _, err := rand.Read(randomID[:]); err != nil {
		return nil, err
	}
	blobID := hex.EncodeToString(randomID[:])
	const chunkSize = 5 * 1024 * 1024
	count := max(1, (size+chunkSize-1)/chunkSize)
	encrypted, err := NewChunkEncryptor(docID, chunkSize)
	if err != nil {
		return nil, err
	}
	var initialized struct {
		UploadID  string `json:"upload_id"`
		PartGrant string `json:"part_grant"`
	}
	initBody := map[string]any{
		"blob_id": blobID, "total_size_bytes": size + 16*count, "part_size_bytes": chunkSize + 16,
		"recipients": []string{recipient},
	}
	if storageID != "" {
		initBody["storage_id"] = storageID
	}
	const multipart = "/blobs/multipart/"
	if err := c.storageRequest(ctx, sender, http.MethodPost, multipart+"initiate", initBody, &initialized); err != nil {
		return nil, err
	}
	if initialized.UploadID == "" {
		return nil, errors.New("send: missing upload ID")
	}
	reservation := map[string]string{"blob_id": blobID, "upload_id": initialized.UploadID}
	completed := false
	defer func() {
		if !completed {
			cleanup, cancel := context.WithTimeout(context.WithoutCancel(ctx), 10*time.Second)
			defer cancel()
			_ = c.storageRequest(cleanup, sender, http.MethodPost, multipart+"abort", reservation, &struct{}{})
		}
	}()
	parts := make([]map[string]any, 0, count)
	plain := make([]byte, min(size, chunkSize))
	remaining := size
	for number := int64(1); number <= count; number++ {
		if err := ctx.Err(); err != nil {
			return nil, err
		}
		frame := plain[:min(remaining, chunkSize)]
		if _, err := io.ReadFull(source, frame); err != nil {
			return nil, err
		}
		remaining -= int64(len(frame))
		ciphertext, err := encrypted.EncryptChunk(frame, number == count)
		if err != nil {
			return nil, err
		}
		etag, err := c.putBlobPart(ctx, sender, blobID, initialized.UploadID, number, ciphertext, &initialized.PartGrant)
		if err != nil {
			return nil, err
		}
		parts = append(parts, map[string]any{"part_number": number, "etag": etag})
	}
	var extra [1]byte
	if _, err := io.ReadFull(source, extra[:]); err != io.EOF {
		return nil, errors.New("send: attachment size changed")
	}
	ref := encrypted.Finish(filename, mimeType)
	ref.BlobID, ref.CipherSHA256 = blobID, ref.BlobID
	body := map[string]any{"blob_id": blobID, "upload_id": initialized.UploadID, "parts": parts}
	for attempt := range 3 {
		err := c.storageRequest(ctx, sender, http.MethodPost, multipart+"complete", body, &struct{}{})
		if err == nil {
			break
		}
		var status *RelayStatusError
		if attempt == 2 || (errors.As(err, &status) && status.Status != http.StatusBadGateway) {
			return nil, err
		}
		if err := waitBlobRetry(ctx, 250*time.Millisecond<<attempt); err != nil {
			return nil, err
		}
	}
	completed = true
	sealed, err := SealDeliveryEnvelope(SealEnvelopeRequest{
		Sender: sender.Signing, RecipientManifest: manifest, DocID: docID, ContentType: "application/json",
		Payload: DeliveryPayload{Kind: "document", Filename: filename, BlobRef: &ref}, NowSec: time.Now().Unix(),
	})
	if err != nil {
		return nil, err
	}
	return c.SubmitEnvelopeBinary(ctx, c.RelayBase, recipient, sealed.Bytes, sender.Signing)
}

func (c *Client) putBlobPart(ctx context.Context, sender *Identity, id, uploadID string, number int64, ciphertext []byte, grant *string) (string, error) {
	hash := sha256.Sum256(ciphertext)
	input := map[string]any{
		"blob_id": id, "upload_id": uploadID, "part_number": number,
		"part_size_bytes": len(ciphertext), "sha256_base64": base64.StdEncoding.EncodeToString(hash[:]),
	}
	storage := *c.httpClient()
	storage.CheckRedirect = func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }
	var lastErr error
	for attempt := range 3 {
		var signed struct {
			URL       string            `json:"upload_url"`
			Headers   map[string]string `json:"required_headers"`
			PartGrant string            `json:"part_grant"`
		}
		const path = "/blobs/multipart/presign-part"
		if *grant != "" {
			input["part_grant"] = *grant
			err := c.storageRequest(ctx, nil, http.MethodPost, path, input, &signed)
			delete(input, "part_grant")
			if err != nil {
				var status *RelayStatusError
				if !errors.As(err, &status) || status.Status != http.StatusUnauthorized {
					return "", err
				}
				*grant = ""
			}
		}
		if *grant == "" {
			if err := c.storageRequest(ctx, sender, http.MethodPost, path, input, &signed); err != nil {
				return "", err
			}
		}
		if signed.PartGrant != "" {
			*grant = signed.PartGrant
		}
		useSSRF, err := c.validatePresignedURL(signed.URL)
		if err != nil {
			return "", err
		}
		req, err := http.NewRequestWithContext(ctx, http.MethodPut, signed.URL, bytes.NewReader(ciphertext))
		if err != nil {
			return "", err
		}
		if useSSRF {
			storage = *NewSSRFSafeHTTPClient(0)
			storage.CheckRedirect = func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }
		}
		for k, v := range signed.Headers {
			req.Header.Set(k, v)
		}
		resp, err := storage.Do(req)
		if err == nil {
			resp.Body.Close()
			if resp.StatusCode >= 200 && resp.StatusCode < 300 {
				etag := resp.Header.Get("ETag")
				if etag == "" {
					return "", errors.New("send: storage response missing ETag")
				}
				return etag, nil
			}
			err = fmt.Errorf("send: storage PUT returned HTTP %d", resp.StatusCode)
			if resp.StatusCode != 403 && resp.StatusCode != 429 && resp.StatusCode < 500 {
				return "", err
			}
		}
		lastErr = err
		if attempt < 2 {
			if err := waitBlobRetry(ctx, 200*time.Millisecond<<attempt); err != nil {
				return "", err
			}
		}
	}
	return "", lastErr
}

func waitBlobRetry(ctx context.Context, delay time.Duration) error {
	timer := time.NewTimer(delay)
	defer timer.Stop()
	select {
	case <-ctx.Done():
		return ctx.Err()
	case <-timer.C:
		return nil
	}
}
