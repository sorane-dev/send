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
	AlgMLKEM1024         = "ML-KEM-1024"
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
	COSEAlgMLKEM1024     = -65542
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

// PublicJWK represents a public JSON Web Key supported by soraneSend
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
	case j.Kty == "AKP" && j.Alg == AlgMLKEM1024:
		if j.Pub == "" {
			return nil, fmt.Errorf("%w: ML-KEM-1024 missing pub", ErrInvalidJWK)
		}
		pubBytes, err := b64url.DecodeString(j.Pub)
		if err != nil || len(pubBytes) != 1568 {
			return nil, fmt.Errorf("%w: ML-KEM-1024 pub must be 1568 bytes", ErrInvalidJWK)
		}
		type canonicalAKP struct {
			Alg string `json:"alg"`
			Kty string `json:"kty"`
			Pub string `json:"pub"`
		}
		return marshalJSONNoEscape(canonicalAKP{
			Alg: AlgMLKEM1024,
			Kty: "AKP",
			Pub: j.Pub,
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

// MarshalJSON preserves a non-nil empty Scopes slice as "scopes":[] (explicit zero scopes / deny)
// while omitting Scopes when nil (unrestricted by manifest).
func (sk ManifestSigningKey) MarshalJSON() ([]byte, error) {
	if sk.Scopes != nil && len(sk.Scopes) == 0 {
		type explicitEmptyScopes struct {
			ID           string          `json:"id"`
			Alg          string          `json:"alg"`
			ActorType    string          `json:"actor_type,omitempty"`
			ActorDID     string          `json:"actor_did,omitempty"`
			AgentLabel   string          `json:"agent_label,omitempty"`
			Scopes       []string        `json:"scopes"`
			ExpiresAt    *int64          `json:"expires_at,omitempty"`
			PublicKeyJWK json.RawMessage `json:"publicKeyJwk"`
		}
		return marshalJSONNoEscape(explicitEmptyScopes{
			ID:           sk.ID,
			Alg:          sk.Alg,
			ActorType:    sk.ActorType,
			ActorDID:     sk.ActorDID,
			AgentLabel:   sk.AgentLabel,
			Scopes:       sk.Scopes,
			ExpiresAt:    sk.ExpiresAt,
			PublicKeyJWK: sk.PublicKeyJWK,
		})
	}
	type alias ManifestSigningKey
	return marshalJSONNoEscape(alias(sk))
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
	RequirePQCEncryption             *bool    `json:"require_pqc_encryption,omitempty"`
}

type CryptoCapabilities struct {
	AEAD []string `json:"aead,omitempty"`
	Hash []string `json:"hash,omitempty"`
	KDF  []string `json:"kdf,omitempty"`
}

type EndpointManifest struct {
	Schema             string                  `json:"schema"`
	SubjectDID         string                  `json:"subject_did"`
	Seq                int64                   `json:"seq"`
	UpdatedAt          int64                   `json:"updated_at"`
	ExpiresAt          int64                   `json:"expires_at"`
	EncryptionKeys     []ManifestEncryptionKey `json:"encryption_keys"`
	SigningKeys        []ManifestSigningKey    `json:"signing_keys,omitempty"`
	Successor          *KeySuccessionCert      `json:"successor,omitempty"`
	SubmissionPolicy   *SubmissionPolicy       `json:"submission_policy,omitempty"`
	CryptoCapabilities *CryptoCapabilities     `json:"crypto_capabilities,omitempty"`
	Relays             []RelayEndpoint         `json:"relays"`
	Proof              string                  `json:"proof,omitempty"`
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
		if k.Alg == AlgMLKEM1024 || k.Alg == AlgXWing || k.Alg == AlgECDHESHKDF256 {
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
		Schema             string                  `json:"schema"`
		SubjectDID         string                  `json:"subject_did"`
		Seq                int64                   `json:"seq"`
		UpdatedAt          int64                   `json:"updated_at"`
		ExpiresAt          int64                   `json:"expires_at"`
		EncryptionKeys     []ManifestEncryptionKey `json:"encryption_keys"`
		SigningKeys        []ManifestSigningKey    `json:"signing_keys,omitempty"`
		Successor          *KeySuccessionCert      `json:"successor,omitempty"`
		SubmissionPolicy   *SubmissionPolicy       `json:"submission_policy,omitempty"`
		CryptoCapabilities *CryptoCapabilities     `json:"crypto_capabilities,omitempty"`
		Relays             []RelayEndpoint         `json:"relays"`
	}

	body := unsignedManifest{
		Schema:             m.Schema,
		SubjectDID:         m.SubjectDID,
		Seq:                m.Seq,
		UpdatedAt:          m.UpdatedAt,
		ExpiresAt:          m.ExpiresAt,
		EncryptionKeys:     canonEncKeys,
		SigningKeys:        canonSignKeys,
		Successor:          m.Successor,
		SubmissionPolicy:   m.SubmissionPolicy,
		CryptoCapabilities: m.CryptoCapabilities,
		Relays:             relays,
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

const (
	BlobHostingModeRecipientRelay = "recipient_relay"
	BlobHostingModeSenderHosted   = "sender_hosted"
)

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

func normalizeBlobHostingMode(mode string) (string, error) {
	switch mode {
	case "", BlobHostingModeRecipientRelay, BlobHostingModeSenderHosted:
		return mode, nil
	case "relay_hosted":
		return BlobHostingModeRecipientRelay, nil
	default:
		return "", fmt.Errorf("send: unsupported blob hosting_mode %q", mode)
	}
}

// MarshalJSON serializes BlobRef using canonical JSON Schema hosting_mode values
// ("recipient_relay" / "sender_hosted"), normalizing legacy "relay_hosted" if set.
func (b BlobRef) MarshalJSON() ([]byte, error) {
	mode, err := normalizeBlobHostingMode(b.HostingMode)
	if err != nil {
		return nil, err
	}
	type alias BlobRef
	out := alias(b)
	out.HostingMode = mode
	return marshalJSONNoEscape(out)
}

// UnmarshalJSON decodes BlobRef, accepting both canonical "recipient_relay"/"sender_hosted"
// and legacy "relay_hosted" (normalized to "recipient_relay").
func (b *BlobRef) UnmarshalJSON(data []byte) error {
	type alias BlobRef
	var raw alias
	if err := json.Unmarshal(data, &raw); err != nil {
		return err
	}
	mode, err := normalizeBlobHostingMode(raw.HostingMode)
	if err != nil {
		return err
	}
	raw.HostingMode = mode
	*b = BlobRef(raw)
	return nil
}

// DeliveryPayload represents the inner signed/encrypted payload of a Delivery Envelope.
// Canonical wire format is the flat JSON Schema layout:
// { kind, filename?, text?, body_bytes?, blob_ref?, call_id?, expires_at?, act? }.
// UnmarshalJSON accepts both canonical flat fields and legacy nested
// { body: { type: "text"|"inline"|"blob", ... } } payloads.
type DeliveryPayload struct {
	Kind      string      `json:"kind"`
	Filename  string      `json:"filename,omitempty"`
	Text      string      `json:"text,omitempty"`
	BodyBytes string      `json:"body_bytes,omitempty"`
	BlobRef   *BlobRef    `json:"blob_ref,omitempty"`
	CallID    string      `json:"call_id,omitempty"`
	ExpiresAt *int64      `json:"expires_at,omitempty"`
	Act       *ActorClaim `json:"act,omitempty"`
}

func (p *DeliveryPayload) UnmarshalJSON(data []byte) error {
	type flatAlias DeliveryPayload
	type legacyBody struct {
		Type     string   `json:"type"`
		Text     string   `json:"text,omitempty"`
		BytesB64 string   `json:"bytes_b64,omitempty"`
		BlobRef  *BlobRef `json:"blob_ref,omitempty"`
	}
	var raw struct {
		flatAlias
		Body *legacyBody `json:"body,omitempty"`
	}
	if err := json.Unmarshal(data, &raw); err != nil {
		return err
	}
	*p = DeliveryPayload(raw.flatAlias)
	if raw.Body != nil {
		switch raw.Body.Type {
		case "text":
			if p.Text == "" {
				p.Text = raw.Body.Text
			}
		case "inline":
			if p.BodyBytes == "" {
				p.BodyBytes = raw.Body.BytesB64
			}
		case "blob":
			if p.BlobRef == nil {
				p.BlobRef = raw.Body.BlobRef
			}
		default:
			if raw.Body.Text != "" && p.Text == "" {
				p.Text = raw.Body.Text
			}
			if raw.Body.BytesB64 != "" && p.BodyBytes == "" {
				p.BodyBytes = raw.Body.BytesB64
			}
			if raw.Body.BlobRef != nil && p.BlobRef == nil {
				p.BlobRef = raw.Body.BlobRef
			}
		}
	}
	return nil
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

const (
	AuditSchemaV2    = "sorane.delivery.audit.v2"
	ApprovalSchemaV1 = "sorane.delivery.approval.v1"
	GenesisAuditHash = "0000000000000000000000000000000000000000000000000000000000000000"

	ActorTypePrincipal  = "principal"
	ActorTypeAiAgent    = "ai_agent"
	ActorTypeServiceBot = "service_bot"

	DelegationScopeInboxRead                      = "inbox:read"
	DelegationScopeInboxAck                       = "inbox:ack"
	DelegationScopeBlobDownload                   = "blob:download"
	DelegationScopeBlobUpload                     = "blob:upload"
	DelegationScopeEnvelopeDraft                  = "envelope:draft"
	DelegationScopeEnvelopeSend                   = "envelope:send"
	DelegationScopeThreadRead                     = "thread:read"
	DelegationScopeThreadPostSubmission           = "thread:post:submission"
	DelegationScopeThreadPostValidationReport     = "thread:post:validation_report"
	DelegationScopeThreadPostClarificationRequest = "thread:post:clarification_request"
	DelegationScopeThreadPostHandoff              = "thread:post:handoff"
	DelegationScopeThreadPostAcceptance           = "thread:post:acceptance"
	DelegationScopeNotificationRead               = "notification:read"
	DelegationScopeOID4VPRequest                  = "oid4vp:request"
	DelegationScopeOID4VPVerify                   = "oid4vp:verify"
	DelegationScopeChannelEstablish               = "channel:establish"
)

type DelegationConstraints struct {
	AllowedRecipients              []string `json:"allowed_recipients,omitempty"`
	AllowedTargetAnchors           []string `json:"allowed_target_anchors,omitempty"`
	AllowedPayloadKinds            []string `json:"allowed_payload_kinds,omitempty"`
	MaxEnvelopeBytes               *int64   `json:"max_envelope_bytes,omitempty"`
	MaxBlobBytes                   *int64   `json:"max_blob_bytes,omitempty"`
	RequireHumanCountersignFor     []string `json:"require_human_countersign_for,omitempty"`
	MaxDelegationDepth             *int     `json:"max_delegation_depth,omitempty"`
	AllowStatutoryIndividualNumber *bool    `json:"allow_statutory_individual_number,omitempty"`
	AllowedOID4VPClaims            []string `json:"allowed_oid4vp_claims,omitempty"`
}

type AgentDelegationSubject struct {
	ID               string                     `json:"id"`
	PrincipalDID     string                     `json:"principal_did"`
	SigningKeyID     string                     `json:"signing_key_id"`
	EncryptionKeyID  string                     `json:"encryption_key_id,omitempty"`
	ActorType        string                     `json:"actor_type"`
	AgentLabel       string                     `json:"agent_label"`
	Scopes           []string                   `json:"scopes"`
	Constraints      *DelegationConstraints     `json:"constraints,omitempty"`
	MinManifestSeq   *int64                     `json:"min_manifest_seq,omitempty"`
	ParentDelegation *AgentDelegationCredential `json:"parent_delegation,omitempty"`
}

type AgentDelegationCredential struct {
	Context           []string               `json:"@context"`
	ID                string                 `json:"id,omitempty"`
	Type              []string               `json:"type"`
	Issuer            string                 `json:"issuer"`
	ValidFrom         string                 `json:"validFrom"`
	ValidUntil        string                 `json:"validUntil"`
	CredentialSubject AgentDelegationSubject `json:"credentialSubject"`
	Proof             ReceiptProof           `json:"proof"`
}

type ApprovalAttestation struct {
	Schema           string `json:"schema"`
	ApprovedByDID    string `json:"approved_by_did"`
	RecipientDID     string `json:"recipient_did"`
	DocSHA256        string `json:"doc_sha256"`
	DelegationDigest string `json:"delegation_digest"`
	ApprovedAt       int64  `json:"approved_at"`
	Proof            string `json:"proof"`
}

type ActorRuntimeMeta struct {
	Client string `json:"client,omitempty"`
	Skill  string `json:"skill,omitempty"`
	TaskID string `json:"task_id,omitempty"`
}

type ActorClaim struct {
	ActorType        string                     `json:"actor_type"`
	ActorDID         string                     `json:"actor_did"`
	OnBehalfOf       string                     `json:"on_behalf_of"`
	SigningKeyID     string                     `json:"signing_key_id"`
	DelegationDigest string                     `json:"delegation_digest"`
	DelegationVC     *AgentDelegationCredential `json:"delegation_vc,omitempty"`
	Runtime          *ActorRuntimeMeta          `json:"runtime,omitempty"`
	HumanApproval    *ApprovalAttestation       `json:"human_approval,omitempty"`
}

type OrgOpenAuditEntryV2 struct {
	Schema           string `json:"schema"`
	Seq              int64  `json:"seq"`
	PrevEntryHash    string `json:"prev_entry_hash"`
	Action           string `json:"action"`
	EnvelopeID       string `json:"envelope_id,omitempty"`
	DocID            string `json:"doc_id,omitempty"`
	RecipientDID     string `json:"recipient_did"`
	OpenedByDID      string `json:"opened_by_did"`
	OpenedByKID      string `json:"opened_by_kid"`
	OnBehalfOfDID    string `json:"on_behalf_of_did"`
	ActorType        string `json:"actor_type"`
	DelegationDigest string `json:"delegation_digest,omitempty"`
	TaskID           string `json:"task_id,omitempty"`
	Detail           string `json:"detail,omitempty"`
	OpenedAt         int64  `json:"opened_at"`
	Proof            string `json:"proof"`
}

type DelegatedSessionInfo struct {
	Token            string   `json:"token"`
	ExpiresAt        int64    `json:"expires_at"`
	PrincipalDID     string   `json:"principal_did,omitempty"`
	ActorDID         string   `json:"actor_did,omitempty"`
	SigningKeyID     string   `json:"signing_key_id,omitempty"`
	Scopes           []string `json:"scopes,omitempty"`
	DelegationDigest string   `json:"delegation_digest,omitempty"`
}

type VerifiedActor struct {
	Kind             string // "principal" | "delegated_agent"
	PrincipalDID     string
	ActorDID         string
	ActorType        string
	AgentLabel       string
	SigningKeyID     string
	DelegationDigest string
	EffectiveScopes  []string
	HumanApproved    bool
	Runtime          *ActorRuntimeMeta
}
