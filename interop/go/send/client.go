// SPDX-License-Identifier: MIT OR Apache-2.0

package send

import (
	"bytes"
	"context"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"sort"
	"strconv"
	"strings"
	"time"
)

const (
	maxInboxPages  = 128
	maxCursorLen   = 81
	defaultHTTPTTL = 30 * time.Second
)

// RelayStatusError is returned when the relay responds with a non-2xx HTTP status.
type RelayStatusError struct {
	Status int
	Body   string
}

func (e *RelayStatusError) Error() string {
	return fmt.Sprintf("relay returned HTTP %d: %s", e.Status, e.Body)
}

// Identity bundles a root ES256 signing key and primary encryption key (X-Wing by default).
type Identity struct {
	Signing    *ES256SigningKey
	Encryption *EncryptionKey
}

// GenerateIdentity creates a new soraneSend identity with ES256 root key and X-Wing encryption key.
func GenerateIdentity() (*Identity, error) {
	sig, err := GenerateES256SigningKey()
	if err != nil {
		return nil, err
	}
	enc, err := GenerateXWingEncryptionKey("#enc-1")
	if err != nil {
		return nil, err
	}
	return &Identity{
		Signing:    sig,
		Encryption: enc,
	}, nil
}

// KeyHash returns the 64-char hex bucket identifier for this identity.
func (id *Identity) KeyHash() (string, error) {
	return id.Signing.KeyHash()
}

// Client is a portable HTTP client for the soraneSend Relay API (/api/delivery/v1).
type Client struct {
	RelayBase  string
	HTTPClient *http.Client
}

// NewClient creates a Client targeting the given relay base URL (e.g. "http://127.0.0.1:8080/api/delivery/v1").
func NewClient(relayBase string) *Client {
	return &Client{
		RelayBase: strings.TrimRight(relayBase, "/"),
		HTTPClient: &http.Client{
			Timeout: defaultHTTPTTL,
		},
	}
}

func (c *Client) httpClient() *http.Client {
	if c.HTTPClient != nil {
		return c.HTTPClient
	}
	return http.DefaultClient
}

func readJSONResponse(resp *http.Response, out any) error {
	defer resp.Body.Close()
	body, err := io.ReadAll(io.LimitReader(resp.Body, 16*1024*1024))
	if err != nil {
		return err
	}
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		return &RelayStatusError{
			Status: resp.StatusCode,
			Body:   strings.TrimSpace(string(body)),
		}
	}
	if out == nil {
		return nil
	}
	dec := json.NewDecoder(bytes.NewReader(body))
	dec.UseNumber()
	return dec.Decode(out)
}

// GetReceiptIssuer fetches the relay's current receipt-signing issuer DID from GET /receipt-issuer.
func (c *Client) GetReceiptIssuer(ctx context.Context) (string, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, c.RelayBase+"/receipt-issuer", nil)
	if err != nil {
		return "", err
	}
	resp, err := c.httpClient().Do(req)
	if err != nil {
		return "", err
	}
	var out struct {
		Issuer string `json:"issuer"`
	}
	if err := readJSONResponse(resp, &out); err != nil {
		return "", err
	}
	if out.Issuer == "" {
		return "", errors.New("send: relay returned empty receipt issuer")
	}
	return out.Issuer, nil
}

// BuildChallengeHeaders executes GET /challenge and signs "<nonce>:<bucket>" with COSE_Sign1.
func (c *Client) BuildChallengeHeaders(ctx context.Context, signer *ES256SigningKey) (http.Header, error) {
	return c.buildChallengeHeadersForBase(ctx, c.RelayBase, signer)
}

func (c *Client) buildChallengeHeadersForBase(ctx context.Context, base string, signer *ES256SigningKey) (http.Header, error) {
	bucket, err := signer.KeyHash()
	if err != nil {
		return nil, err
	}
	chURL := fmt.Sprintf("%s/challenge?recipient_bucket=%s", strings.TrimRight(base, "/"), url.QueryEscape(bucket))
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, chURL, nil)
	if err != nil {
		return nil, err
	}
	resp, err := c.httpClient().Do(req)
	if err != nil {
		return nil, err
	}
	var ch struct {
		Nonce string `json:"nonce"`
	}
	if err := readJSONResponse(resp, &ch); err != nil {
		return nil, err
	}
	if ch.Nonce == "" {
		return nil, errors.New("send: relay returned empty challenge nonce")
	}

	payload := []byte(ch.Nonce + ":" + bucket)
	sig, err := SignCOSE1(payload, signer, signer.DID+"#root", nil, nil)
	if err != nil {
		return nil, err
	}
	headers := make(http.Header)
	headers.Set("x-delivery-did", signer.DID)
	headers.Set("x-delivery-nonce", ch.Nonce)
	headers.Set("x-delivery-sig", b64url.EncodeToString(sig))
	return headers, nil
}

// CreateAuthSession exchanges a challenge signature for a short-lived Bearer sdd_sess_... token.
func (c *Client) CreateAuthSession(ctx context.Context, signer *ES256SigningKey) (string, error) {
	h, err := c.BuildChallengeHeaders(ctx, signer)
	if err != nil {
		return "", err
	}
	reqBody, err := marshalJSONNoEscape(map[string]string{
		"did":   h.Get("x-delivery-did"),
		"nonce": h.Get("x-delivery-nonce"),
		"sig":   h.Get("x-delivery-sig"),
	})
	if err != nil {
		return "", err
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, c.RelayBase+"/auth/session", bytes.NewReader(reqBody))
	if err != nil {
		return "", err
	}
	req.Header.Set("content-type", "application/json")
	resp, err := c.httpClient().Do(req)
	if err != nil {
		return "", err
	}
	var out struct {
		Token string `json:"token"`
	}
	if err := readJSONResponse(resp, &out); err != nil {
		return "", err
	}
	if !strings.HasPrefix(out.Token, "sdd_sess_") {
		return "", errors.New("send: invalid session token from relay")
	}
	return out.Token, nil
}

// PublishManifest builds, signs, and registers an EndpointManifest at PUT /manifests/:key_hash.
func (c *Client) PublishManifest(ctx context.Context, id *Identity, seq int64, extraKeys ...*EncryptionKey) (*EndpointManifest, error) {
	bucket, err := id.KeyHash()
	if err != nil {
		return nil, err
	}
	now := time.Now().Unix()
	keys := make([]ManifestEncryptionKey, 0, 1+len(extraKeys))
	primaryEntry, err := id.Encryption.ManifestEntry()
	if err != nil {
		return nil, err
	}
	keys = append(keys, primaryEntry)
	for _, ek := range extraKeys {
		entry, err := ek.ManifestEntry()
		if err != nil {
			return nil, err
		}
		keys = append(keys, entry)
	}
	manifest, err := SignManifest(EndpointManifest{
		Schema:         ManifestSchemaV2,
		SubjectDID:     id.Signing.DID,
		Seq:            seq,
		UpdatedAt:      now,
		ExpiresAt:      now + 86400*30,
		EncryptionKeys: keys,
		Relays: []RelayEndpoint{
			{
				Priority: 1,
				URL:      c.RelayBase,
				Provider: "custom",
			},
		},
	}, id.Signing)
	if err != nil {
		return nil, err
	}
	body, err := marshalJSONNoEscape(manifest)
	if err != nil {
		return nil, err
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPut, c.RelayBase+"/manifests/"+bucket, bytes.NewReader(body))
	if err != nil {
		return nil, err
	}
	req.Header.Set("content-type", "application/json")
	resp, err := c.httpClient().Do(req)
	if err != nil {
		return nil, err
	}
	if err := readJSONResponse(resp, nil); err != nil {
		return nil, err
	}
	return manifest, nil
}

// GetManifest fetches and verifies an EndpointManifest from GET /manifests/:key_hash.
func (c *Client) GetManifest(ctx context.Context, keyHash string) (*EndpointManifest, error) {
	if err := ValidateDigest32(keyHash); err != nil {
		return nil, err
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, c.RelayBase+"/manifests/"+keyHash, nil)
	if err != nil {
		return nil, err
	}
	resp, err := c.httpClient().Do(req)
	if err != nil {
		return nil, err
	}
	var m EndpointManifest
	if err := readJSONResponse(resp, &m); err != nil {
		return nil, err
	}
	if err := VerifySignedManifest(&m, time.Now().Unix()); err != nil {
		return nil, err
	}
	actualHash, err := KeyHashFromDid(m.SubjectDID)
	if err != nil || actualHash != keyHash {
		return nil, fmt.Errorf("%w: manifest subject_did does not match key_hash", ErrInvalidManifest)
	}
	return &m, nil
}

type SendResult struct {
	EnvelopeID        string                     `json:"envelope_id"`
	SubmissionReceipt *DeliveryReceiptCredential `json:"submission_receipt,omitempty"`
}

// SubmitEnvelopeBinary submits raw COSE_Encrypt bytes using Content-Type: application/cose.
func (c *Client) SubmitEnvelopeBinary(
	ctx context.Context,
	relayBase string,
	recipientBucket string,
	coseBytes []byte,
	senderAuth *ES256SigningKey,
) (*SendResult, error) {
	if err := ValidateDigest32(recipientBucket); err != nil {
		return nil, err
	}
	base := strings.TrimRight(relayBase, "/")
	if base == "" {
		base = c.RelayBase
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, base+"/submit", bytes.NewReader(coseBytes))
	if err != nil {
		return nil, err
	}
	req.Header.Set("content-type", "application/cose")
	req.Header.Set("x-delivery-recipient-bucket", recipientBucket)
	if senderAuth != nil {
		h, err := c.buildChallengeHeadersForBase(ctx, base, senderAuth)
		if err != nil {
			return nil, err
		}
		for k, vals := range h {
			for _, v := range vals {
				req.Header.Add(k, v)
			}
		}
	}
	resp, err := c.httpClient().Do(req)
	if err != nil {
		return nil, err
	}
	var raw struct {
		SubmissionReceipt *DeliveryReceiptCredential `json:"submission_receipt"`
	}
	if err := readJSONResponse(resp, &raw); err != nil {
		return nil, err
	}
	return &SendResult{
		EnvelopeID:        SHA256Hex(coseBytes),
		SubmissionReceipt: raw.SubmissionReceipt,
	}, nil
}

// SubmitEnvelopeJSON submits an sdd1: envelope using Content-Type: application/json.
func (c *Client) SubmitEnvelopeJSON(
	ctx context.Context,
	relayBase string,
	recipientBucket string,
	sealed *SealedEnvelope,
	senderAuth *ES256SigningKey,
) (*SendResult, error) {
	if err := ValidateDigest32(recipientBucket); err != nil {
		return nil, err
	}
	base := strings.TrimRight(relayBase, "/")
	if base == "" {
		base = c.RelayBase
	}
	body, err := marshalJSONNoEscape(map[string]any{
		"recipient_bucket": recipientBucket,
		"items": []map[string]string{
			{
				"envelope_id": sealed.EnvelopeID,
				"envelope":    sealed.Envelope,
			},
		},
	})
	if err != nil {
		return nil, err
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, base+"/submit", bytes.NewReader(body))
	if err != nil {
		return nil, err
	}
	req.Header.Set("content-type", "application/json")
	if senderAuth != nil {
		h, err := c.buildChallengeHeadersForBase(ctx, base, senderAuth)
		if err != nil {
			return nil, err
		}
		for k, vals := range h {
			for _, v := range vals {
				req.Header.Add(k, v)
			}
		}
	}
	resp, err := c.httpClient().Do(req)
	if err != nil {
		return nil, err
	}
	var raw struct {
		SubmissionReceipt  *DeliveryReceiptCredential  `json:"submission_receipt"`
		SubmissionReceipts []DeliveryReceiptCredential `json:"submission_receipts"`
	}
	if err := readJSONResponse(resp, &raw); err != nil {
		return nil, err
	}
	receipt := raw.SubmissionReceipt
	if receipt == nil && len(raw.SubmissionReceipts) > 0 {
		receipt = &raw.SubmissionReceipts[0]
	}
	return &SendResult{
		EnvelopeID:        sealed.EnvelopeID,
		SubmissionReceipt: receipt,
	}, nil
}

func randomDocID() string {
	var b [12]byte
	_, _ = rand.Read(b[:])
	return "doc_" + hex.EncodeToString(b[:])
}

// SendPayload resolves the recipient's manifest, seals a COSE Sign-then-Encrypt v2 envelope,
// and submits it across the manifest's relays in priority order (fallback mode).
func (c *Client) SendPayload(
	ctx context.Context,
	sender *Identity,
	recipientKeyHash string,
	docID string,
	contentType string,
	payload any,
	binary bool,
) (*SendResult, error) {
	manifest, err := c.GetManifest(ctx, recipientKeyHash)
	if err != nil {
		return nil, err
	}
	if docID == "" {
		docID = randomDocID()
	}
	if contentType == "" {
		contentType = "application/json"
	}
	var callID string
	switch p := payload.(type) {
	case DeliveryPayload:
		callID = p.CallID
	case *DeliveryPayload:
		if p != nil {
			callID = p.CallID
		}
	}
	sealed, err := SealDeliveryEnvelope(SealEnvelopeRequest{
		Sender:            sender.Signing,
		RecipientManifest: manifest,
		DocID:             docID,
		ContentType:       contentType,
		Payload:           payload,
		CallID:            callID,
		NowSec:            time.Now().Unix(),
	})
	if err != nil {
		return nil, err
	}

	relays := append([]RelayEndpoint(nil), manifest.Relays...)
	sort.SliceStable(relays, func(i, j int) bool {
		return relays[i].Priority < relays[j].Priority
	})
	if len(relays) == 0 {
		relays = []RelayEndpoint{{Priority: 1, URL: c.RelayBase}}
	}

	trustedBase := strings.TrimRight(c.RelayBase, "/")
	var lastErr error
	for _, r := range relays {
		targetBase := strings.TrimRight(r.URL, "/")
		var authSigner *ES256SigningKey
		submitClient := c
		if targetBase == "" || targetBase == trustedBase {
			authSigner = sender.Signing
		} else if !isLoopbackHTTPURL(trustedBase) || !isLoopbackHTTPURL(targetBase) {
			if _, err := ValidateHTTPSURL(targetBase); err != nil {
				lastErr = err
				continue
			}
			copied := *c
			copied.HTTPClient = NewSSRFSafeHTTPClient(30 * time.Second)
			submitClient = &copied
		}
		var res *SendResult
		if binary {
			res, err = submitClient.SubmitEnvelopeBinary(ctx, r.URL, recipientKeyHash, sealed.Bytes, authSigner)
		} else {
			res, err = submitClient.SubmitEnvelopeJSON(ctx, r.URL, recipientKeyHash, sealed, authSigner)
		}
		if err == nil {
			return res, nil
		}
		lastErr = err
	}
	return nil, lastErr
}

// SendText sends a UTF-8 text payload in canonical flat DeliveryPayload wire format
// using binary application/cose submission.
func (c *Client) SendText(ctx context.Context, sender *Identity, recipientKeyHash, text string) (*SendResult, error) {
	payload := DeliveryPayload{
		Kind: "text",
		Text: text,
	}
	return c.SendPayload(ctx, sender, recipientKeyHash, "", "text/plain; charset=utf-8", payload, true)
}

type InboxItem struct {
	EnvelopeID  string
	SenderDID   string
	DocID       string
	ContentType string
	IssuedAt    int64
	ReceivedAt  int64
	PayloadRaw  json.RawMessage
}

// FetchInbox retrieves and opens all unread envelopes for recipient, following next_cursor
// with per-page challenge authentication and loop/bound guards.
func (c *Client) FetchInbox(ctx context.Context, recipient *Identity, sinceMs int64, extraKeys ...*EncryptionKey) ([]InboxItem, error) {
	keys := make([]*EncryptionKey, 0, 1+len(extraKeys))
	if recipient.Encryption != nil {
		keys = append(keys, recipient.Encryption)
	}
	keys = append(keys, extraKeys...)

	var (
		cursor string
		seen   = make(map[string]struct{})
		out    []InboxItem
		nowSec = time.Now().Unix()
	)
	for {
		headers, err := c.BuildChallengeHeaders(ctx, recipient.Signing)
		if err != nil {
			return nil, err
		}
		u, err := url.Parse(c.RelayBase + "/inbox")
		if err != nil {
			return nil, err
		}
		q := u.Query()
		if sinceMs > 0 {
			q.Set("since", strconv.FormatInt(sinceMs, 10))
		}
		if cursor != "" {
			q.Set("cursor", cursor)
		}
		u.RawQuery = q.Encode()

		req, err := http.NewRequestWithContext(ctx, http.MethodGet, u.String(), nil)
		if err != nil {
			return nil, err
		}
		req.Header = headers

		resp, err := c.httpClient().Do(req)
		if err != nil {
			return nil, err
		}
		var page struct {
			Items []struct {
				EnvelopeID string `json:"envelope_id"`
				Envelope   string `json:"envelope"`
				ReceivedAt int64  `json:"received_at"`
			} `json:"items"`
			NextCursor string `json:"next_cursor"`
		}
		if err := readJSONResponse(resp, &page); err != nil {
			return nil, err
		}
		for _, it := range page.Items {
			opened, err := OpenDeliveryEnvelopeString(it.Envelope, OpenEnvelopeOptions{
				RecipientKeys: keys,
				RecipientDID:  recipient.Signing.DID,
				NowSec:        nowSec,
			})
			if err != nil {
				return nil, fmt.Errorf("send: failed to open envelope %s: %w", it.EnvelopeID, err)
			}
			if opened.EnvelopeID != it.EnvelopeID {
				return nil, fmt.Errorf("send: envelope_id hash mismatch: relay=%s actual=%s", it.EnvelopeID, opened.EnvelopeID)
			}
			out = append(out, InboxItem{
				EnvelopeID:  opened.EnvelopeID,
				SenderDID:   opened.SenderDID,
				DocID:       opened.DocID,
				ContentType: opened.ContentType,
				IssuedAt:    opened.IssuedAt,
				ReceivedAt:  it.ReceivedAt,
				PayloadRaw:  opened.PayloadRaw,
			})
		}
		if page.NextCursor == "" {
			break
		}
		if len(page.NextCursor) > maxCursorLen || len(seen) >= maxInboxPages {
			return nil, errors.New("send: invalid or excessive inbox pagination")
		}
		if _, dup := seen[page.NextCursor]; dup {
			return nil, errors.New("send: duplicate inbox pagination cursor")
		}
		seen[page.NextCursor] = struct{}{}
		cursor = page.NextCursor
	}
	return out, nil
}

type AckResult struct {
	Removed          int                         `json:"removed"`
	DeliveryReceipts []DeliveryReceiptCredential `json:"delivery_receipts"`
}

// AckEnvelopes acknowledges and deletes processed envelopes via POST /inbox/ack,
// optionally attaching recipient-signed RecipientReceiptCredentials.
func (c *Client) AckEnvelopes(
	ctx context.Context,
	recipient *Identity,
	envelopeIDs []string,
	recipientReceipts map[string]*DeliveryReceiptCredential,
) (*AckResult, error) {
	headers, err := c.BuildChallengeHeaders(ctx, recipient.Signing)
	if err != nil {
		return nil, err
	}
	payload := map[string]any{
		"envelope_ids": envelopeIDs,
	}
	if len(recipientReceipts) > 0 {
		payload["recipient_receipts"] = recipientReceipts
	}
	body, err := marshalJSONNoEscape(payload)
	if err != nil {
		return nil, err
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, c.RelayBase+"/inbox/ack", bytes.NewReader(body))
	if err != nil {
		return nil, err
	}
	req.Header = headers
	req.Header.Set("content-type", "application/json")

	resp, err := c.httpClient().Do(req)
	if err != nil {
		return nil, err
	}
	var out AckResult
	if err := readJSONResponse(resp, &out); err != nil {
		return nil, err
	}
	return &out, nil
}

type ReceiptRecord struct {
	EnvelopeID        string                     `json:"envelope_id"`
	RecipientBucket   string                     `json:"recipient_bucket"`
	SubmissionReceipt *DeliveryReceiptCredential `json:"submission_receipt,omitempty"`
	DeliveryReceipt   *DeliveryReceiptCredential `json:"delivery_receipt,omitempty"`
	RecipientReceipt  *DeliveryReceiptCredential `json:"recipient_receipt,omitempty"`
}

// GetReceipts retrieves the 3-layer eDelivery receipt record for an envelope via GET /receipts/:envelope_id.
func (c *Client) GetReceipts(ctx context.Context, authKey *ES256SigningKey, envelopeID string) (*ReceiptRecord, error) {
	if err := ValidateDigest32(envelopeID); err != nil {
		return nil, err
	}
	headers, err := c.BuildChallengeHeaders(ctx, authKey)
	if err != nil {
		return nil, err
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, c.RelayBase+"/receipts/"+envelopeID, nil)
	if err != nil {
		return nil, err
	}
	req.Header = headers
	resp, err := c.httpClient().Do(req)
	if err != nil {
		return nil, err
	}
	var out ReceiptRecord
	if err := readJSONResponse(resp, &out); err != nil {
		return nil, err
	}
	return &out, nil
}

// UploadBlob uploads an encrypted blob via fallback PUT /blobs/:blob_id with recipient ACL headers.
func (c *Client) UploadBlob(ctx context.Context, sender *ES256SigningKey, blobID string, encrypted []byte, recipientBuckets []string) error {
	if err := ValidateDigest32(blobID); err != nil {
		return err
	}
	headers, err := c.BuildChallengeHeaders(ctx, sender)
	if err != nil {
		return err
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPut, c.RelayBase+"/blobs/"+blobID, bytes.NewReader(encrypted))
	if err != nil {
		return err
	}
	req.Header = headers
	req.Header.Set("content-type", "application/octet-stream")
	if len(recipientBuckets) > 0 {
		req.Header.Set("x-delivery-recipients", strings.Join(recipientBuckets, ","))
	}
	resp, err := c.httpClient().Do(req)
	if err != nil {
		return err
	}
	return readJSONResponse(resp, nil)
}

// DownloadBlob fetches an encrypted blob via authenticated GET /blobs/:blob_id.
func (c *Client) DownloadBlob(ctx context.Context, authKey *ES256SigningKey, blobID string) ([]byte, error) {
	if err := ValidateDigest32(blobID); err != nil {
		return nil, err
	}
	headers, err := c.BuildChallengeHeaders(ctx, authKey)
	if err != nil {
		return nil, err
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, c.RelayBase+"/blobs/"+blobID, nil)
	if err != nil {
		return nil, err
	}
	req.Header = headers
	resp, err := c.httpClient().Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	body, err := io.ReadAll(io.LimitReader(resp.Body, 32*1024*1024))
	if err != nil {
		return nil, err
	}
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		return nil, &RelayStatusError{
			Status: resp.StatusCode,
			Body:   strings.TrimSpace(string(body)),
		}
	}
	return body, nil
}

// PublishSignedManifest registers a pre-signed EndpointManifest at PUT /manifests/:key_hash.
func (c *Client) PublishSignedManifest(ctx context.Context, manifest *EndpointManifest) error {
	if manifest == nil {
		return errors.New("send: nil manifest")
	}
	bucket, err := KeyHashFromDid(manifest.SubjectDID)
	if err != nil {
		return err
	}
	body, err := marshalJSONNoEscape(manifest)
	if err != nil {
		return err
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPut, c.RelayBase+"/manifests/"+bucket, bytes.NewReader(body))
	if err != nil {
		return err
	}
	req.Header.Set("content-type", "application/json")
	resp, err := c.httpClient().Do(req)
	if err != nil {
		return err
	}
	return readJSONResponse(resp, nil)
}

// SubmitKeySuccession submits a dual-signed KeySuccessionCert to POST /manifests/:old_key_hash/succeed.
func (c *Client) SubmitKeySuccession(ctx context.Context, oldRoot *ES256SigningKey, cert *KeySuccessionCert) (map[string]any, error) {
	if oldRoot == nil || cert == nil {
		return nil, errors.New("send: oldRoot and cert are required")
	}
	oldBucket, err := oldRoot.KeyHash()
	if err != nil {
		return nil, err
	}
	headers, err := c.BuildChallengeHeaders(ctx, oldRoot)
	if err != nil {
		return nil, err
	}
	body, err := marshalJSONNoEscape(cert)
	if err != nil {
		return nil, err
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, c.RelayBase+"/manifests/"+oldBucket+"/succeed", bytes.NewReader(body))
	if err != nil {
		return nil, err
	}
	req.Header = headers
	req.Header.Set("content-type", "application/json")
	resp, err := c.httpClient().Do(req)
	if err != nil {
		return nil, err
	}
	var out map[string]any
	if err := readJSONResponse(resp, &out); err != nil {
		return nil, err
	}
	return out, nil
}

// ExchangeDelegatedSession exchanges an AgentDelegationCredential + agent challenge signature
// for a short-lived scoped Bearer token at POST /auth/session (Profile E).
func (c *Client) ExchangeDelegatedSession(
	ctx context.Context,
	agent *ES256SigningKey,
	principalDID string,
	delegationVC *AgentDelegationCredential,
	requestedScopes []string,
) (*DelegatedSessionInfo, error) {
	if agent == nil || delegationVC == nil {
		return nil, errors.New("send: agent key and delegation VC are required")
	}
	bucket, err := KeyHashFromDid(principalDID)
	if err != nil {
		return nil, err
	}
	actorBucket, err := agent.KeyHash()
	if err != nil {
		return nil, err
	}
	chURL := fmt.Sprintf("%s/challenge?recipient_bucket=%s", c.RelayBase, url.QueryEscape(bucket))
	chReq, err := http.NewRequestWithContext(ctx, http.MethodGet, chURL, nil)
	if err != nil {
		return nil, err
	}
	chResp, err := c.httpClient().Do(chReq)
	if err != nil {
		return nil, err
	}
	var ch struct {
		Nonce string `json:"nonce"`
	}
	if err := readJSONResponse(chResp, &ch); err != nil {
		return nil, err
	}
	if ch.Nonce == "" {
		return nil, errors.New("send: relay returned empty challenge nonce")
	}
	payload := []byte(ch.Nonce + ":" + bucket + ":" + actorBucket)
	kid := principalDID + delegationVC.CredentialSubject.SigningKeyID
	sig, err := SignCOSE1(payload, agent, kid, nil, nil)
	if err != nil {
		return nil, err
	}
	reqObj := map[string]any{
		"did":            principalDID,
		"actor_did":      agent.DID,
		"signing_key_id": delegationVC.CredentialSubject.SigningKeyID,
		"nonce":          ch.Nonce,
		"sig":            b64url.EncodeToString(sig),
		"delegation_vc":  delegationVC,
	}
	if len(requestedScopes) > 0 {
		reqObj["requested_scopes"] = requestedScopes
	}
	reqBody, err := marshalJSONNoEscape(reqObj)
	if err != nil {
		return nil, err
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, c.RelayBase+"/auth/session", bytes.NewReader(reqBody))
	if err != nil {
		return nil, err
	}
	req.Header.Set("content-type", "application/json")
	resp, err := c.httpClient().Do(req)
	if err != nil {
		return nil, err
	}
	var info DelegatedSessionInfo
	if err := readJSONResponse(resp, &info); err != nil {
		return nil, err
	}
	return &info, nil
}

// FetchInboxWithToken fetches and decrypts Principal's inbox using a scoped delegated Bearer token.
func (c *Client) FetchInboxWithToken(
	ctx context.Context,
	accessToken, principalDID string,
	sinceMs int64,
	keys ...*EncryptionKey,
) ([]InboxItem, error) {
	var (
		cursor string
		seen   = make(map[string]struct{})
		out    []InboxItem
		nowSec = time.Now().Unix()
	)
	for {
		u, err := url.Parse(c.RelayBase + "/inbox")
		if err != nil {
			return nil, err
		}
		q := u.Query()
		if sinceMs > 0 {
			q.Set("since", strconv.FormatInt(sinceMs, 10))
		}
		if cursor != "" {
			q.Set("cursor", cursor)
		}
		u.RawQuery = q.Encode()

		req, err := http.NewRequestWithContext(ctx, http.MethodGet, u.String(), nil)
		if err != nil {
			return nil, err
		}
		req.Header.Set("authorization", "Bearer "+accessToken)
		resp, err := c.httpClient().Do(req)
		if err != nil {
			return nil, err
		}
		var page struct {
			Items []struct {
				EnvelopeID string `json:"envelope_id"`
				Envelope   string `json:"envelope"`
				ReceivedAt int64  `json:"received_at"`
			} `json:"items"`
			NextCursor string `json:"next_cursor"`
		}
		if err := readJSONResponse(resp, &page); err != nil {
			return nil, err
		}
		for _, it := range page.Items {
			opened, err := OpenDeliveryEnvelopeString(it.Envelope, OpenEnvelopeOptions{
				RecipientKeys: keys,
				RecipientDID:  principalDID,
				NowSec:        nowSec,
			})
			if err != nil {
				return nil, fmt.Errorf("send: failed to open envelope %s: %w", it.EnvelopeID, err)
			}
			if it.EnvelopeID != "" && opened.EnvelopeID != it.EnvelopeID {
				return nil, fmt.Errorf("send: inbox envelope_id mismatch: relay reported %s, decrypted %s", it.EnvelopeID, opened.EnvelopeID)
			}
			out = append(out, InboxItem{
				EnvelopeID:  opened.EnvelopeID,
				SenderDID:   opened.SenderDID,
				DocID:       opened.DocID,
				ContentType: opened.ContentType,
				IssuedAt:    opened.IssuedAt,
				ReceivedAt:  it.ReceivedAt,
				PayloadRaw:  opened.PayloadRaw,
			})
		}
		if page.NextCursor == "" {
			break
		}
		if len(page.NextCursor) > maxCursorLen || len(seen) >= maxInboxPages {
			return nil, errors.New("send: invalid or excessive inbox pagination")
		}
		if _, dup := seen[page.NextCursor]; dup {
			return nil, errors.New("send: duplicate inbox pagination cursor")
		}
		seen[page.NextCursor] = struct{}{}
		cursor = page.NextCursor
	}
	return out, nil
}

// SubmitEnvelopeWithToken submits raw COSE_Encrypt bytes using a delegated Bearer token.
func (c *Client) SubmitEnvelopeWithToken(
	ctx context.Context,
	relayBase, recipientBucket string,
	coseBytes []byte,
	accessToken string,
) (*SendResult, error) {
	if err := ValidateDigest32(recipientBucket); err != nil {
		return nil, err
	}
	base := strings.TrimRight(relayBase, "/")
	if base == "" {
		base = c.RelayBase
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, base+"/submit", bytes.NewReader(coseBytes))
	if err != nil {
		return nil, err
	}
	req.Header.Set("content-type", "application/cose")
	req.Header.Set("x-delivery-recipient-bucket", recipientBucket)
	req.Header.Set("authorization", "Bearer "+accessToken)
	resp, err := c.httpClient().Do(req)
	if err != nil {
		return nil, err
	}
	var raw struct {
		SubmissionReceipt *DeliveryReceiptCredential `json:"submission_receipt"`
	}
	if err := readJSONResponse(resp, &raw); err != nil {
		return nil, err
	}
	return &SendResult{
		EnvelopeID:        SHA256Hex(coseBytes),
		SubmissionReceipt: raw.SubmissionReceipt,
	}, nil
}

// AckEnvelopeAsAgent ACKs an envelope using a delegated Bearer token and an agent-signed RecipientReceiptCredential.
func (c *Client) AckEnvelopeAsAgent(
	ctx context.Context,
	accessToken string,
	agent *ES256SigningKey,
	principalDID, delegationDigest, envelopeID string,
) (*AckResult, error) {
	if agent == nil {
		return nil, errors.New("send: nil agent key")
	}
	vc, err := IssueReceiptCredential(
		"RecipientReceiptCredential",
		map[string]any{
			"id":                 principalDID,
			"envelope_id":        envelopeID,
			"recipient_did":      principalDID,
			"acted_on_behalf_of": principalDID,
			"actor_did":          agent.DID,
			"actor_type":         ActorTypeAiAgent,
			"delegation_digest":  delegationDigest,
			"receipt_level":      "agent_accepted",
		},
		agent,
		time.Now().UTC().Format(time.RFC3339),
		nil,
	)
	if err != nil {
		return nil, err
	}
	body, err := marshalJSONNoEscape(map[string]any{
		"envelope_ids": []string{envelopeID},
		"recipient_receipts": map[string]*DeliveryReceiptCredential{
			envelopeID: vc,
		},
	})
	if err != nil {
		return nil, err
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, c.RelayBase+"/inbox/ack", bytes.NewReader(body))
	if err != nil {
		return nil, err
	}
	req.Header.Set("authorization", "Bearer "+accessToken)
	req.Header.Set("content-type", "application/json")
	resp, err := c.httpClient().Do(req)
	if err != nil {
		return nil, err
	}
	var out AckResult
	if err := readJSONResponse(resp, &out); err != nil {
		return nil, err
	}
	return &out, nil
}
