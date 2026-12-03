// SPDX-License-Identifier: MIT OR Apache-2.0

package send

import (
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
)

const (
	ManifestSchemaV2     = "sorane.delivery.manifest.v2"
	SuccessionSchemaV1   = "sorane.delivery.succession.v1"
	AuditSchemaV1        = "sorane.delivery.audit.v1"
	VCContextV2          = "https://www.w3.org/ns/credentials/v2"
	ProofTypeCOSESign1   = "CoseSign1Proof2024"
	AlgXWing             = "X-Wing"
	AlgECDHESHKDF256     = "ECDH-ES+HKDF-256"
	AlgES256             = "ES256"
	EnvelopePrefixSDD1   = "sdd1:"
	COSETagSign1         = 18
	COSETagEncrypt       = 96
	COSEAlgES256         = -7
	COSEAlgA256GCM       = 3
	COSEAlgECDHESHKDF256 = -29
	COSEAlgXWing         = -65537
)

var (
	ErrInvalidDigest32 = errors.New("send: expected 64-char lowercase hex digest")
	ErrInvalidDidJwk   = errors.New("send: invalid did:jwk")
	ErrInvalidJWK      = errors.New("send: invalid JWK")
)

var b64url = base64.RawURLEncoding

// ValidateDigest32 checks that s is a 64-character lowercase hexadecimal SHA-256 digest.
func ValidateDigest32(s string) error {
	if len(s) != 64 {
		return ErrInvalidDigest32
	}
	for i := 0; i < len(s); i++ {
		c := s[i]
		if !((c >= '0' && c <= '9') || (c >= 'a' && c <= 'f')) {
			return ErrInvalidDigest32
		}
	}
	return nil
}

// SHA256Hex computes the lowercase 64-char hex SHA-256 digest of data.
func SHA256Hex(data []byte) string {
	sum := sha256.Sum256(data)
	return hex.EncodeToString(sum[:])
}

// PublicJWK represents a public JSON Web Key supported by Sorane Send
// (EC P-256 or AKP X-Wing).
type PublicJWK struct {
	Kty string `json:"kty"`
	Crv string `json:"crv,omitempty"`
	Alg string `json:"alg,omitempty"`
	X   string `json:"x,omitempty"`
	Y   string `json:"y,omitempty"`
	Pub string `json:"pub,omitempty"`
	Kid string `json:"kid,omitempty"`
}

// CanonicalJSON serializes the public JWK in RFC 7638 lexicographical key order
// without optional metadata fields such as kid, matching protocol/delivery-verify.ts.
func (j PublicJWK) CanonicalJSON() ([]byte, error) {
	switch {
	case j.Kty == "EC" && j.Crv == "P-256":
		if j.X == "" || j.Y == "" {
			return nil, fmt.Errorf("%w: P-256 missing x or y", ErrInvalidJWK)
		}
		xb, err := b64url.DecodeString(j.X)
		if err != nil || len(xb) != 32 {
			return nil, fmt.Errorf("%w: P-256 x must be 32 bytes", ErrInvalidJWK)
		}
		yb, err := b64url.DecodeString(j.Y)
		if err != nil || len(yb) != 32 {
			return nil, fmt.Errorf("%w: P-256 y must be 32 bytes", ErrInvalidJWK)
		}
		type canonicalP256 struct {
			Crv string `json:"crv"`
			Kty string `json:"kty"`
			X   string `json:"x"`
			Y   string `json:"y"`
		}
		return marshalJSONNoEscape(canonicalP256{
			Crv: "P-256",
			Kty: "EC",
			X:   j.X,
			Y:   j.Y,
		})
	case j.Kty == "AKP" && j.Alg == AlgXWing:
		if j.Pub == "" {
			return nil, fmt.Errorf("%w: X-Wing missing pub", ErrInvalidJWK)
		}
		pubBytes, err := b64url.DecodeString(j.Pub)
		if err != nil || len(pubBytes) != XWingPublicKeySize {
			return nil, fmt.Errorf("%w: X-Wing pub must be %d bytes", ErrInvalidJWK, XWingPublicKeySize)
		}
		type canonicalXWing struct {
			Alg string `json:"alg"`
			Kty string `json:"kty"`
			Pub string `json:"pub"`
		}
		return marshalJSONNoEscape(canonicalXWing{
			Alg: AlgXWing,
			Kty: "AKP",
			Pub: j.Pub,
		})
	default:
		return nil, fmt.Errorf("%w: unsupported kty=%q crv=%q alg=%q", ErrInvalidJWK, j.Kty, j.Crv, j.Alg)
	}
}

// DidJWKFromPublicJWK derives a self-certifying did:jwk identifier from a signing public JWK.
func DidJWKFromPublicJWK(jwk PublicJWK) (string, error) {
	if jwk.Kty != "EC" || jwk.Crv != "P-256" {
		return "", fmt.Errorf("%w: unsupported signing JWK for did:jwk", ErrInvalidDidJwk)
	}
	canon, err := jwk.CanonicalJSON()
	if err != nil {
		return "", err
	}
	return "did:jwk:" + b64url.EncodeToString(canon), nil
}

// PublicJWKFromDidJWK decodes and validates the embedded public JWK in a did:jwk string.
func PublicJWKFromDidJWK(did string) (PublicJWK, error) {
	if !strings.HasPrefix(did, "did:jwk:") {
		return PublicJWK{}, fmt.Errorf("%w: missing did:jwk: prefix", ErrInvalidDidJwk)
	}
	rest := strings.TrimPrefix(did, "did:jwk:")
	if idx := strings.IndexByte(rest, '#'); idx >= 0 {
		rest = rest[:idx]
	}
	if rest == "" {
		return PublicJWK{}, fmt.Errorf("%w: empty payload", ErrInvalidDidJwk)
	}
	raw, err := b64url.DecodeString(rest)
	if err != nil {
		return PublicJWK{}, fmt.Errorf("%w: invalid base64url: %v", ErrInvalidDidJwk, err)
	}
	var jwk PublicJWK
	if err := json.Unmarshal(raw, &jwk); err != nil {
		return PublicJWK{}, fmt.Errorf("%w: invalid json: %v", ErrInvalidDidJwk, err)
	}
	if jwk.Kty != "EC" || jwk.Crv != "P-256" {
		return PublicJWK{}, fmt.Errorf("%w: unsupported signing key in did:jwk", ErrInvalidDidJwk)
	}
	if _, err := jwk.CanonicalJSON(); err != nil {
		return PublicJWK{}, fmt.Errorf("%w: %v", ErrInvalidDidJwk, err)
	}
	// Return canonical public fields without extra metadata.
	return PublicJWK{
		Kty: "EC",
		Crv: "P-256",
		X:   jwk.X,
		Y:   jwk.Y,
	}, nil
}

// KeyHashFromDid computes the 64-char hex key_hash (recipient_bucket) for a did:jwk.
func KeyHashFromDid(did string) (string, error) {
	jwk, err := PublicJWKFromDidJWK(did)
	if err != nil {
		return "", err
	}
	canon, err := jwk.CanonicalJSON()
	if err != nil {
		return "", err
	}
	return SHA256Hex(canon), nil
}

type RelayEndpoint struct {
	Priority int    `json:"priority"`
	URL      string `json:"url"`
	Provider string `json:"provider"`
}

type ManifestEncryptionKey struct {
	ID               string          `json:"id"`
	Alg              string          `json:"alg"`
	Status           string          `json:"status,omitempty"`
	DecryptOnlyUntil *int64          `json:"decrypt_only_until,omitempty"`
	HolderLabel      string          `json:"holder_label,omitempty"`
	Role             string          `json:"role,omitempty"`
	PublicKeyJWK     json.RawMessage `json:"publicKeyJwk"`
}

type ManifestSigningKey struct {
	ID           string          `json:"id"`
	Alg          string          `json:"alg"`
	ActorType    string          `json:"actor_type,omitempty"`
	ActorDID     string          `json:"actor_did,omitempty"`
	AgentLabel   string          `json:"agent_label,omitempty"`
	Scopes       []string        `json:"scopes,omitempty"`
	ExpiresAt    *int64          `json:"expires_at,omitempty"`
	PublicKeyJWK json.RawMessage `json:"publicKeyJwk"`
}

type KeySuccessionCert struct {
	OldDID   string `json:"old_did"`
	NewDID   string `json:"new_did"`
	IssuedAt int64  `json:"issued_at"`
	OldSig   string `json:"old_sig"`
	NewSig   string `json:"new_sig"`
}

type SubmissionPolicy struct {
	MinTrustLevel                    string   `json:"min_trust_level,omitempty"`
	PowDifficulty                    *int     `json:"pow_difficulty,omitempty"`
	QuarantineUnknownSenders         *bool    `json:"quarantine_unknown_senders,omitempty"`
	RequireOID4VP                    *bool    `json:"require_oid4vp,omitempty"`
	AcceptedVCTypes                  []string `json:"accepted_vc_types,omitempty"`
	AllowDelegatedAgents             *bool    `json:"allow_delegated_agents,omitempty"`
	RequireHumanCountersignForAgents *bool    `json:"require_human_countersign_for_agents,omitempty"`
	BlockedAgentPayloadKinds         []string `json:"blocked_agent_payload_kinds,omitempty"`
}

type EndpointManifest struct {
	Schema           string                  `json:"schema"`
	SubjectDID       string                  `json:"subject_did"`
	Seq              int64                   `json:"seq"`
	UpdatedAt        int64                   `json:"updated_at"`
	ExpiresAt        int64                   `json:"expires_at"`
	EncryptionKeys   []ManifestEncryptionKey `json:"encryption_keys"`
	SigningKeys      []ManifestSigningKey    `json:"signing_keys,omitempty"`
	Successor        *KeySuccessionCert      `json:"successor,omitempty"`
	SubmissionPolicy *SubmissionPolicy       `json:"submission_policy,omitempty"`
	Relays           []RelayEndpoint         `json:"relays"`
	Proof            string                  `json:"proof,omitempty"`
}

// CanonicalManifestPayloadBytes serializes the unsigned EndpointManifest in the exact
// canonical field order defined by protocol/delivery-verify.ts (canonicalManifestPayloadBytes).
func CanonicalManifestPayloadBytes(m *EndpointManifest) ([]byte, error) {
	if m == nil {
		return nil, errors.New("send: nil manifest")
	}
	canonEncKeys := make([]ManifestEncryptionKey, 0, len(m.EncryptionKeys))
	for _, k := range m.EncryptionKeys {
		if k.ID == "" {
			return nil, errors.New("send: manifest encryption key missing id")
		}
		if k.Alg == "" {
			return nil, fmt.Errorf("send: manifest encryption key %q missing alg", k.ID)
		}
		if len(k.PublicKeyJWK) == 0 {
			return nil, fmt.Errorf("send: manifest encryption key %q missing publicKeyJwk", k.ID)
		}
		var jwkBytes json.RawMessage
		if k.Alg == AlgXWing || k.Alg == AlgECDHESHKDF256 {
			var parsed PublicJWK
			if err := json.Unmarshal(k.PublicKeyJWK, &parsed); err != nil {
				return nil, fmt.Errorf("send: invalid publicKeyJwk for %q: %w", k.ID, err)
			}
			canon, err := parsed.CanonicalJSON()
			if err != nil {
				return nil, fmt.Errorf("send: invalid publicKeyJwk for %q: %w", k.ID, err)
			}
			jwkBytes = canon
		} else {
			// Preserve unknown future algorithms intact for forward compatibility.
			jwkBytes = k.PublicKeyJWK
		}
		canonEncKeys = append(canonEncKeys, ManifestEncryptionKey{
			ID:               k.ID,
			Alg:              k.Alg,
			Status:           k.Status,
			DecryptOnlyUntil: k.DecryptOnlyUntil,
			HolderLabel:      k.HolderLabel,
			Role:             k.Role,
			PublicKeyJWK:     jwkBytes,
		})
	}

	var canonSignKeys []ManifestSigningKey
	if m.SigningKeys != nil {
		canonSignKeys = make([]ManifestSigningKey, 0, len(m.SigningKeys))
		for _, sk := range m.SigningKeys {
			var parsed PublicJWK
			if err := json.Unmarshal(sk.PublicKeyJWK, &parsed); err != nil {
				return nil, fmt.Errorf("send: invalid signing publicKeyJwk for %q: %w", sk.ID, err)
			}
			canon, err := parsed.CanonicalJSON()
			if err != nil {
				return nil, fmt.Errorf("send: invalid signing publicKeyJwk for %q: %w", sk.ID, err)
			}
			canonSignKeys = append(canonSignKeys, ManifestSigningKey{
				ID:           sk.ID,
				Alg:          sk.Alg,
				ActorType:    sk.ActorType,
				ActorDID:     sk.ActorDID,
				AgentLabel:   sk.AgentLabel,
				Scopes:       sk.Scopes,
				ExpiresAt:    sk.ExpiresAt,
				PublicKeyJWK: canon,
			})
		}
	}

	relays := make([]RelayEndpoint, len(m.Relays))
	for i, r := range m.Relays {
		relays[i] = RelayEndpoint{
			Priority: r.Priority,
			URL:      r.URL,
			Provider: r.Provider,
		}
	}

	type unsignedManifest struct {
		Schema           string                  `json:"schema"`
		SubjectDID       string                  `json:"subject_did"`
		Seq              int64                   `json:"seq"`
		UpdatedAt        int64                   `json:"updated_at"`
		ExpiresAt        int64                   `json:"expires_at"`
		EncryptionKeys   []ManifestEncryptionKey `json:"encryption_keys"`
		SigningKeys      []ManifestSigningKey    `json:"signing_keys,omitempty"`
		Successor        *KeySuccessionCert      `json:"successor,omitempty"`
		SubmissionPolicy *SubmissionPolicy       `json:"submission_policy,omitempty"`
		Relays           []RelayEndpoint         `json:"relays"`
	}

	body := unsignedManifest{
		Schema:           m.Schema,
		SubjectDID:       m.SubjectDID,
		Seq:              m.Seq,
		UpdatedAt:        m.UpdatedAt,
		ExpiresAt:        m.ExpiresAt,
		EncryptionKeys:   canonEncKeys,
		SigningKeys:      canonSignKeys,
		Successor:        m.Successor,
		SubmissionPolicy: m.SubmissionPolicy,
		Relays:           relays,
	}
	return marshalJSONNoEscape(body)
}

// CanonicalSuccessionPayloadBytes matches protocol/delivery-verify.ts canonicalSuccessionPayloadBytes.
func CanonicalSuccessionPayloadBytes(oldDID, newDID string, issuedAt int64) ([]byte, error) {
	type successionPayload struct {
		Schema   string `json:"schema"`
		OldDID   string `json:"old_did"`
		NewDID   string `json:"new_did"`
		IssuedAt int64  `json:"issued_at"`
	}
	return marshalJSONNoEscape(successionPayload{
		Schema:   SuccessionSchemaV1,
		OldDID:   oldDID,
		NewDID:   newDID,
		IssuedAt: issuedAt,
	})
}

type BlobRef struct {
	BlobID       string `json:"blob_id"`
	CipherSHA256 string `json:"cipher_sha256,omitempty"`
	PlainSHA256  string `json:"plain_sha256"`
	BlobKey      string `json:"blob_key"`
	BlobIV       string `json:"blob_iv"`
	Filename     string `json:"filename"`
	MimeType     string `json:"mime_type"`
	Size         int64  `json:"size"`
	ChunkSize    *int64 `json:"chunk_size,omitempty"`
	ChunkCount   *int64 `json:"chunk_count,omitempty"`
	HostingMode  string `json:"hosting_mode,omitempty"`
	BlobURL      string `json:"blob_url,omitempty"`
}

type ReceiptProof struct {
	Type               string `json:"type"`
	VerificationMethod string `json:"verificationMethod"`
	Created            string `json:"created"`
	ProofValue         string `json:"proofValue"`
}

type DeliveryReceiptCredential struct {
	Context           []string       `json:"@context"`
	Type              []string       `json:"type"`
	Issuer            string         `json:"issuer"`
	ValidFrom         string         `json:"validFrom"`
	CredentialSubject map[string]any `json:"credentialSubject"`
	Evidence          map[string]any `json:"evidence,omitempty"`
	Proof             ReceiptProof   `json:"proof"`
}
