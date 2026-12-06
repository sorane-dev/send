package send

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"reflect"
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
	raw, err := marshalJSONNoEscape(&clone)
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

// SendInline sends an inline binary attachment payload in canonical flat DeliveryPayload wire format.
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
	payload := DeliveryPayload{
		Kind:      "inline",
		Filename:  filename,
		BodyBytes: base64.RawURLEncoding.EncodeToString(data),
	}
	return c.SendPayload(ctx, sender, recipientKeyHash, "", contentType, payload, true)
}

// VerifyOID4VPRequestPayload validates an OID4VPRequestPayload policy and, when
// `Protocol == "openid4vp-v1-signed"`, cryptographically verifies `SignedRequestJWT`
// against `expectedSignerDID` and enforces equality between inner JAR and outer
// `dcql_query` / `statutory_basis` / `client_id` / `nonce`.
func VerifyOID4VPRequestPayload(
	reqPayload OID4VPRequestPayload,
	expectedSignerDID string,
	nowSec int64,
) ([]DCQLClaimSpec, error) {
	isSigned := reqPayload.Protocol == "openid4vp-v1-signed"
	effectiveDCQL := reqPayload.DCQLQueryJSON
	effectiveBasis := reqPayload.StatutoryBasis
	if isSigned {
		jar := strings.TrimSpace(reqPayload.SignedRequestJWT)
		if jar == "" {
			return nil, errors.New("send: signed OID4VP request requires non-empty signed_request_jwt")
		}
		claims, err := VerifyOID4VPRequestJWT(jar, expectedSignerDID, nowSec)
		if err != nil {
			return nil, fmt.Errorf("send: signed_request_jwt verification failed: %w", err)
		}
		if cid, _ := claims["client_id"].(string); cid != reqPayload.ClientID {
			return nil, errors.New("send: signed_request_jwt client_id does not match outer client_id")
		}
		if nonce, _ := claims["nonce"].(string); nonce != reqPayload.Nonce {
			return nil, errors.New("send: signed_request_jwt nonce does not match outer nonce")
		}
		innerDCQLObj, ok := claims["dcql_query"]
		if !ok {
			return nil, errors.New("send: signed_request_jwt missing dcql_query")
		}
		var outerDCQLObj any
		if err := json.Unmarshal([]byte(reqPayload.DCQLQueryJSON), &outerDCQLObj); err != nil {
			return nil, fmt.Errorf("send: invalid outer dcql_query_json: %w", err)
		}
		innerDCQLBytes, err := json.Marshal(innerDCQLObj)
		if err != nil {
			return nil, err
		}
		var normalizedInner any
		if err := json.Unmarshal(innerDCQLBytes, &normalizedInner); err != nil {
			return nil, err
		}
		if !reflect.DeepEqual(normalizedInner, outerDCQLObj) {
			return nil, errors.New("send: signed_request_jwt dcql_query does not match outer dcql_query_json")
		}
		var innerBasis *StatutoryBasis
		if rawBasis, hasBasis := claims["statutory_basis"]; hasBasis && rawBasis != nil {
			bBytes, err := json.Marshal(rawBasis)
			if err != nil {
				return nil, err
			}
			var sb StatutoryBasis
			if err := json.Unmarshal(bBytes, &sb); err != nil {
				return nil, fmt.Errorf("send: invalid statutory_basis in signed_request_jwt: %w", err)
			}
			innerBasis = &sb
		}
		if !reflect.DeepEqual(innerBasis, reqPayload.StatutoryBasis) {
			return nil, errors.New("send: signed_request_jwt statutory_basis does not match outer statutory_basis")
		}
		effectiveDCQL = string(innerDCQLBytes)
		effectiveBasis = innerBasis
	}
	return ValidateDCQLPolicy(effectiveDCQL, isSigned, effectiveBasis)
}

// SendOID4VPRequest validates DCQL, JAR signature, & My Number statutory policy before sending an E2EE `oid4vp.request`.
func (c *Client) SendOID4VPRequest(
	ctx context.Context,
	sender *Identity,
	recipientKeyHash string,
	reqPayload OID4VPRequestPayload,
) (*SendResult, error) {
	if _, err := VerifyOID4VPRequestPayload(reqPayload, sender.Signing.DID, time.Now().Unix()); err != nil {
		return nil, err
	}
	rawJSON, err := marshalJSONNoEscape(reqPayload)
	if err != nil {
		return nil, err
	}
	payload := DeliveryPayload{
		Kind: "oid4vp.request",
		Text: string(rawJSON),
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
	rawJSON, err := marshalJSONNoEscape(respPayload)
	if err != nil {
		return nil, err
	}
	payload := DeliveryPayload{
		Kind: "oid4vp.response",
		Text: string(rawJSON),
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
	if trimmed == "" || strings.ContainsAny(trimmed, "/\\?#@: \t\r\n") {
		return nil, errors.New("send: invalid domain for well-known resolution")
	}
	rawURL := "https://" + trimmed + "/.well-known/sorane-send.json"
	if _, err := ValidateHTTPSURL(rawURL); err != nil {
		return nil, err
	}
	ssrfClient := NewSSRFSafeHTTPClient(30 * time.Second)
	return fetchAndVerifyWellKnown(ctx, ssrfClient, rawURL)
}

func isLoopbackHTTPURL(raw string) bool {
	u, err := url.Parse(raw)
	if err != nil {
		return false
	}
	if u.Scheme != "http" && u.Scheme != "https" {
		return false
	}
	h := strings.ToLower(u.Hostname())
	return h == "localhost" || h == "127.0.0.1" || h == "::1"
}

func (c *Client) validatePresignedURL(rawURL string) (bool, error) {
	if isLoopbackHTTPURL(c.RelayBase) && isLoopbackHTTPURL(rawURL) {
		return false, nil
	}
	if _, err := ValidateHTTPSURL(rawURL); err != nil {
		return false, err
	}
	return true, nil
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
// and `recipient_relay` (presign-download with direct `/blobs/:id` fallback).
func (c *Client) DownloadBlobFromRef(
	ctx context.Context,
	recipient *Identity,
	ref BlobRef,
	docID string,
	policy *PullPolicy,
	senderTrust TrustLevel,
) ([]byte, error) {
	var plain bytes.Buffer
	if err := c.DownloadBlobToWriter(ctx, recipient, ref, docID, policy, senderTrust, &plain); err != nil {
		return nil, err
	}
	return plain.Bytes(), nil
}

// DownloadBlobToWriter writes authenticated chunks. Publish the output only after success.
func (c *Client) DownloadBlobToWriter(ctx context.Context, recipient *Identity, ref BlobRef, docID string, policy *PullPolicy, senderTrust TrustLevel, dst io.Writer) error {
	if policy != nil && policy.QuarantineUnknownSenders && senderTrust < policy.MinTrustLevel {
		return ErrQuarantined
	}
	if err := ValidateDigest32(ref.BlobID); err != nil {
		return err
	}
	resp, err := c.openBlobDownload(ctx, recipient, ref)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		return &RelayStatusError{Status: resp.StatusCode}
	}
	if ref.ChunkCount == nil && ref.ChunkSize == nil && ref.CipherSHA256 == "" {
		if ref.Size < 0 || ref.Size > 64*1024*1024 {
			return ErrChunkInvalidMaterial
		}
		encrypted, err := io.ReadAll(io.LimitReader(resp.Body, ref.Size+17))
		if err != nil {
			return err
		}
		if int64(len(encrypted)) != ref.Size+16 {
			return ErrChunkInvalidMaterial
		}
		plain, err := DecryptBlobBytes(encrypted, &ref, docID)
		if err != nil {
			return err
		}
		return writeBlobChunk(dst, plain)
	}
	return decryptBlobToWriter(resp.Body, dst, &ref, docID)
}

func (c *Client) openBlobDownload(ctx context.Context, recipient *Identity, ref BlobRef) (*http.Response, error) {
	client := c.httpClient()
	downloadURL := ref.BlobURL
	if ref.HostingMode == "sender_hosted" || downloadURL != "" {
		if _, err := ValidateHTTPSURL(downloadURL); err != nil {
			return nil, err
		}
		client = NewSSRFSafeHTTPClient(0)
	} else {
		base := c.RelayBase + "/blobs/" + ref.BlobID
		headers, err := c.BuildChallengeHeaders(ctx, recipient.Signing)
		if err != nil {
			return nil, err
		}
		req, err := http.NewRequestWithContext(ctx, http.MethodGet, base+"/presign-download", nil)
		if err != nil {
			return nil, err
		}
		req.Header = headers
		resp, err := client.Do(req)
		if err != nil {
			return nil, err
		}
		if resp.StatusCode == http.StatusNotFound || resp.StatusCode == http.StatusNotImplemented {
			resp.Body.Close()
			headers, err = c.BuildChallengeHeaders(ctx, recipient.Signing)
			if err != nil {
				return nil, err
			}
			req, err = http.NewRequestWithContext(ctx, http.MethodGet, base, nil)
			if err != nil {
				return nil, err
			}
			req.Header = headers
			return streamBlobResponse(client, req)
		}
		var result struct {
			DownloadURL string `json:"download_url"`
		}
		if err := readJSONResponse(resp, &result); err != nil {
			return nil, err
		}
		if result.DownloadURL == "" {
			return nil, errors.New("send: presign-download missing download_url")
		}
		useSSRF, err := c.validatePresignedURL(result.DownloadURL)
		if err != nil {
			return nil, err
		}
		if useSSRF {
			client = NewSSRFSafeHTTPClient(0)
		}
		downloadURL = result.DownloadURL
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, downloadURL, nil)
	if err != nil {
		return nil, err
	}
	return streamBlobResponse(client, req)
}

func streamBlobResponse(client *http.Client, req *http.Request) (*http.Response, error) {
	storage := *client
	storage.Timeout = 0
	storage.CheckRedirect = func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }
	return storage.Do(req)
}
