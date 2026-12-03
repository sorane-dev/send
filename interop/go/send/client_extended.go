package send

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strings"
	"time"
)

// TrustLevel represents the verified trust tier of a message sender for Pull quarantine enforcement.
type TrustLevel int

const (
	TrustUnknown TrustLevel = iota
	TrustUnverified
	TrustTOFU
	TrustVerified
)

// PullPolicy governs quarantine non-interference when downloading sender-hosted blobs.
type PullPolicy struct {
	QuarantineUnknownSenders bool
	MinTrustLevel            TrustLevel
}

// ErrQuarantined is returned before any URL inspection or network I/O when sender trust is below policy.
var ErrQuarantined = errors.New("send: blob quarantined: sender trust level below policy")

// AliasBindingRecord matches Relay `/aliases/bind` and `/aliases/resolve` responses.
type AliasBindingRecord struct {
	Alias       string          `json:"alias,omitempty"`
	AliasKey    string          `json:"alias_key,omitempty"`
	DID         string          `json:"did"`
	KeyHash     string          `json:"key_hash"`
	DisplayName string          `json:"display_name,omitempty"`
	Relays      []RelayEndpoint `json:"relays,omitempty"`
}

// WellKnownSendDescriptor represents `https://<domain>/.well-known/sorane-send.json`.
type WellKnownSendDescriptor struct {
	Schema  string          `json:"schema"`
	DID     string          `json:"did"`
	KeyHash string          `json:"key_hash"`
	Relays  []RelayEndpoint `json:"relays,omitempty"`
	Proof   string          `json:"proof,omitempty"`
}

func canonicalWellKnownPayload(d *WellKnownSendDescriptor) ([]byte, error) {
	clone := *d
	clone.Proof = ""
	raw, err := json.Marshal(&clone)
	if err != nil {
		return nil, err
	}
	return canonicalizeJSONBytes(raw)
}

// SignWellKnownDescriptor signs a WellKnownSendDescriptor using COSE_Sign1.
func SignWellKnownDescriptor(d WellKnownSendDescriptor, signer *ES256SigningKey) (*WellKnownSendDescriptor, error) {
	if d.Schema == "" {
		d.Schema = "sorane.delivery.wellknown.v1"
	}
	kh, err := signer.KeyHash()
	if err != nil {
		return nil, err
	}
	d.DID = signer.DID
	d.KeyHash = kh
	d.Proof = ""
	payload, err := canonicalWellKnownPayload(&d)
	if err != nil {
		return nil, err
	}
	coseBytes, err := SignCOSE1(payload, signer, signer.DID+"#root", nil, nil)
	if err != nil {
		return nil, err
	}
	d.Proof = base64.RawURLEncoding.EncodeToString(coseBytes)
	return &d, nil
}

// VerifyWellKnownDescriptor verifies `key_hash == KeyHashFromDID(did)` and the COSE_Sign1 proof.
func VerifyWellKnownDescriptor(d *WellKnownSendDescriptor) error {
	if d == nil {
		return errors.New("send: nil well-known descriptor")
	}
	expectedKH, err := KeyHashFromDid(d.DID)
	if err != nil {
		return err
	}
	if d.KeyHash != expectedKH {
		return fmt.Errorf("send: well-known key_hash mismatch: got %s, want %s", d.KeyHash, expectedKH)
	}
	if d.Proof == "" {
		return errors.New("send: well-known descriptor missing proof")
	}
	coseBytes, err := base64.RawURLEncoding.DecodeString(d.Proof)
	if err != nil {
		return fmt.Errorf("send: invalid well-known proof base64url: %w", err)
	}
	pub, err := PublicJWKFromDidJWK(d.DID)
	if err != nil {
		return err
	}
	verified, err := VerifyCOSE1(coseBytes, pub, nil)
	if err != nil {
		return fmt.Errorf("send: well-known proof verification failed: %w", err)
	}
	expectedPayload, err := canonicalWellKnownPayload(d)
	if err != nil {
		return err
	}
	if !bytes.Equal(verified.Payload, expectedPayload) {
		// Also accept non-sorted Rust serde_json field order when comparing canonical JSON.
		canonVerified, cErr := canonicalizeJSONBytes(verified.Payload)
		if cErr != nil || !bytes.Equal(canonVerified, expectedPayload) {
			return errors.New("send: well-known proof payload mismatch")
		}
	}
	return nil
}

// SendInline sends an inline binary attachment payload compatible with Rust/Android/iOS SDKs.
func (c *Client) SendInline(
	ctx context.Context,
	sender *Identity,
	recipientKeyHash string,
	data []byte,
	filename string,
	contentType string,
) (*SendResult, error) {
	if contentType == "" {
		contentType = "application/octet-stream"
	}
	payload := map[string]any{
		"kind": "inline",
		"body": map[string]any{
			"type":      "inline",
			"bytes_b64": base64.RawURLEncoding.EncodeToString(data),
		},
	}
	if filename != "" {
		payload["filename"] = filename
	}
	return c.SendPayload(ctx, sender, recipientKeyHash, "", contentType, payload, true)
}

// SendOID4VPRequest validates DCQL & My Number statutory policy before sending an E2EE `oid4vp.request`.
func (c *Client) SendOID4VPRequest(
	ctx context.Context,
	sender *Identity,
	recipientKeyHash string,
	reqPayload OID4VPRequestPayload,
) (*SendResult, error) {
	isSigned := reqPayload.Protocol == "openid4vp-v1-signed" && strings.TrimSpace(reqPayload.SignedRequestJWT) != ""
	if _, err := ValidateDCQLPolicy(reqPayload.DCQLQueryJSON, isSigned, reqPayload.StatutoryBasis); err != nil {
		return nil, err
	}
	rawJSON, err := json.Marshal(reqPayload)
	if err != nil {
		return nil, err
	}
	payload := map[string]any{
		"kind": "oid4vp.request",
		"body": map[string]any{
			"type": "text",
			"text": string(rawJSON),
		},
	}
	return c.SendPayload(ctx, sender, recipientKeyHash, "", "application/json; charset=utf-8", payload, true)
}

// SendOID4VPResponse sends an E2EE `oid4vp.response` envelope.
func (c *Client) SendOID4VPResponse(
	ctx context.Context,
	sender *Identity,
	recipientKeyHash string,
	respPayload OID4VPResponsePayload,
) (*SendResult, error) {
	rawJSON, err := json.Marshal(respPayload)
	if err != nil {
		return nil, err
	}
	payload := map[string]any{
		"kind": "oid4vp.response",
		"body": map[string]any{
			"type": "text",
			"text": string(rawJSON),
		},
	}
	return c.SendPayload(ctx, sender, recipientKeyHash, "", "application/json; charset=utf-8", payload, true)
}

// BindAlias registers an alias binding on the relay using challenge authentication.
func (c *Client) BindAlias(ctx context.Context, id *Identity, alias, displayName string) (*AliasBindingRecord, error) {
	headers, err := c.BuildChallengeHeaders(ctx, id.Signing)
	if err != nil {
		return nil, err
	}
	bodyMap := map[string]any{"alias": alias}
	if displayName != "" {
		bodyMap["display_name"] = displayName
	}
	bodyBytes, err := json.Marshal(bodyMap)
	if err != nil {
		return nil, err
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, c.RelayBase+"/aliases/bind", bytes.NewReader(bodyBytes))
	if err != nil {
		return nil, err
	}
	req.Header = headers
	req.Header.Set("content-type", "application/json")
	resp, err := c.httpClient().Do(req)
	if err != nil {
		return nil, err
	}
	var rec AliasBindingRecord
	if err := readJSONResponse(resp, &rec); err != nil {
		return nil, err
	}
	return &rec, nil
}

// ResolveAlias queries `/aliases/resolve?alias=...` on the relay.
func (c *Client) ResolveAlias(ctx context.Context, alias, bearerToken string) (*AliasBindingRecord, error) {
	endpoint := c.RelayBase + "/aliases/resolve?alias=" + url.QueryEscape(alias)
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, endpoint, nil)
	if err != nil {
		return nil, err
	}
	if bearerToken != "" {
		req.Header.Set("authorization", "Bearer "+bearerToken)
	}
	resp, err := c.httpClient().Do(req)
	if err != nil {
		return nil, err
	}
	var rec AliasBindingRecord
	if err := readJSONResponse(resp, &rec); err != nil {
		return nil, err
	}
	return &rec, nil
}

// ResolveWellKnown fetches `https://<domain>/.well-known/sorane-send.json` using an
// SSRF-guarded HTTP client (DNS + Dialer.Control IP validation) and verifies its COSE proof.
func (c *Client) ResolveWellKnown(ctx context.Context, domain string) (*WellKnownSendDescriptor, error) {
	trimmed := strings.TrimPrefix(strings.TrimSpace(domain), "web:")
	rawURL := "https://" + trimmed + "/.well-known/sorane-send.json"
	if _, err := ValidateHTTPSURL(rawURL); err != nil {
		return nil, err
	}
	ssrfClient := NewSSRFSafeHTTPClient(30 * time.Second)
	return fetchAndVerifyWellKnown(ctx, ssrfClient, rawURL)
}

func fetchAndVerifyWellKnown(ctx context.Context, hc *http.Client, rawURL string) (*WellKnownSendDescriptor, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, rawURL, nil)
	if err != nil {
		return nil, err
	}
	resp, err := hc.Do(req)
	if err != nil {
		return nil, err
	}
	var desc WellKnownSendDescriptor
	if err := readJSONResponse(resp, &desc); err != nil {
		return nil, err
	}
	if err := VerifyWellKnownDescriptor(&desc); err != nil {
		return nil, err
	}
	return &desc, nil
}

// DownloadBlobFromRef downloads and decrypts a blob referenced by ref, supporting both
// `sender_hosted` (with Quarantine Non-Interference and SSRF Dialer.Control protection)
// and `relay_hosted` (presign-download with direct `/blobs/:id` fallback).
func (c *Client) DownloadBlobFromRef(
	ctx context.Context,
	recipient *Identity,
	ref BlobRef,
	docID string,
	policy *PullPolicy,
	senderTrust TrustLevel,
) ([]byte, error) {
	// Quarantine non-interference: reject before any URL inspection or network call.
	if policy != nil && policy.QuarantineUnknownSenders && senderTrust < policy.MinTrustLevel {
		return nil, ErrQuarantined
	}
	if err := ValidateDigest32(ref.BlobID); err != nil {
		return nil, err
	}

	var encBytes []byte
	isSenderHosted := ref.HostingMode == "sender_hosted" || ref.BlobURL != ""
	if isSenderHosted {
		if ref.BlobURL == "" {
			return nil, errors.New("send: sender_hosted ref missing blob_url")
		}
		if _, err := ValidateHTTPSURL(ref.BlobURL); err != nil {
			return nil, err
		}
		ssrfClient := NewSSRFSafeHTTPClient(60 * time.Second)
		req, err := http.NewRequestWithContext(ctx, http.MethodGet, ref.BlobURL, nil)
		if err != nil {
			return nil, err
		}
		resp, err := ssrfClient.Do(req)
		if err != nil {
			return nil, err
		}
		defer resp.Body.Close()
		body, err := io.ReadAll(io.LimitReader(resp.Body, 64*1024*1024))
		if err != nil {
			return nil, err
		}
		if resp.StatusCode < 200 || resp.StatusCode >= 300 {
			return nil, &RelayStatusError{Status: resp.StatusCode, Body: strings.TrimSpace(string(body))}
		}
		sum := sha256.Sum256(body)
		if hex.EncodeToString(sum[:]) != ref.BlobID {
			return nil, fmt.Errorf("send: sender_hosted blob digest mismatch")
		}
		encBytes = body
	} else {
		// Try presign-download first, falling back to direct GET /blobs/:id when 404/501.
		headers, err := c.BuildChallengeHeaders(ctx, recipient.Signing)
		if err != nil {
			return nil, err
		}
		presignReq, err := http.NewRequestWithContext(ctx, http.MethodGet, c.RelayBase+"/blobs/"+ref.BlobID+"/presign-download", nil)
		if err != nil {
			return nil, err
		}
		presignReq.Header = headers
		presignResp, err := c.httpClient().Do(presignReq)
		if err != nil {
			return nil, err
		}
		if presignResp.StatusCode == http.StatusNotFound || presignResp.StatusCode == http.StatusNotImplemented {
			presignResp.Body.Close()
			encBytes, err = c.DownloadBlob(ctx, recipient.Signing, ref.BlobID)
			if err != nil {
				return nil, err
			}
		} else {
			var pr struct {
				DownloadURL string `json:"download_url"`
			}
			if err := readJSONResponse(presignResp, &pr); err != nil {
				return nil, err
			}
			if pr.DownloadURL == "" {
				return nil, errors.New("send: presign-download missing download_url")
			}
			dlReq, err := http.NewRequestWithContext(ctx, http.MethodGet, pr.DownloadURL, nil)
			if err != nil {
				return nil, err
			}
			dlResp, err := c.httpClient().Do(dlReq)
			if err != nil {
				return nil, err
			}
			defer dlResp.Body.Close()
			body, err := io.ReadAll(io.LimitReader(dlResp.Body, 64*1024*1024))
			if err != nil {
				return nil, err
			}
			if dlResp.StatusCode < 200 || dlResp.StatusCode >= 300 {
				return nil, &RelayStatusError{Status: dlResp.StatusCode, Body: strings.TrimSpace(string(body))}
			}
			encBytes = body
		}
	}

	if ref.ChunkCount != nil && *ref.ChunkCount > 1 {
		return nil, errors.New("send: multi-chunk single-blob download requires chunk framing")
	}
	if ref.ChunkCount != nil && *ref.ChunkCount == 1 {
		dec, err := NewChunkDecryptor(&ref, docID)
		if err != nil {
			return nil, err
		}
		plain, err := dec.DecryptChunk(encBytes)
		if err != nil {
			return nil, err
		}
		if err := dec.Finish(); err != nil {
			return nil, err
		}
		return plain, nil
	}
	return DecryptBlobBytes(encBytes, &ref, docID)
}
