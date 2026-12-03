// SPDX-License-Identifier: MIT OR Apache-2.0

package send

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"slices"
	"strings"
	"time"
)

const maxRedelegationChainLength = 5

// CanonicalJSONBytes serializes any JSON-compatible value with recursively sorted object keys
// and no HTML escaping, matching protocol/agent-delegation.ts and Rust send-crypto::delegation.
func CanonicalJSONBytes(v any) ([]byte, error) {
	raw, err := marshalJSONNoEscape(v)
	if err != nil {
		return nil, err
	}
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.UseNumber()
	var normalized any
	if err := dec.Decode(&normalized); err != nil {
		return nil, err
	}
	return marshalJSONNoEscape(normalized)
}

func formatRFC3339Ms(ms int64) string {
	return time.UnixMilli(ms).UTC().Format("2006-01-02T15:04:05.000Z")
}

func parseRFC3339Ms(s string) (int64, error) {
	t, err := time.Parse(time.RFC3339Nano, s)
	if err != nil {
		return 0, fmt.Errorf("send: invalid RFC3339 timestamp %q: %w", s, err)
	}
	return t.UnixMilli(), nil
}

// ComputeDelegationDigest returns the SHA-256 hex digest of the canonical AgentDelegationCredential.
func ComputeDelegationDigest(vc *AgentDelegationCredential) (string, error) {
	if vc == nil {
		return "", errors.New("send: nil delegation credential")
	}
	canon, err := CanonicalJSONBytes(vc)
	if err != nil {
		return "", err
	}
	return SHA256Hex(canon), nil
}

// ComputeEffectiveScopes returns the intersection of manifestScopes and vcScopes.
// A nil manifestScopes slice means unrestricted by the manifest (returns deduplicated vcScopes);
// a non-nil empty manifestScopes slice ([]string{}) explicitly grants zero scopes (deny all).
func ComputeEffectiveScopes(manifestScopes, vcScopes []string) []string {
	if manifestScopes == nil {
		out := make([]string, 0, len(vcScopes))
		for _, s := range vcScopes {
			if !slices.Contains(out, s) {
				out = append(out, s)
			}
		}
		return out
	}
	out := make([]string, 0, len(vcScopes))
	for _, s := range vcScopes {
		if slices.Contains(manifestScopes, s) && !slices.Contains(out, s) {
			out = append(out, s)
		}
	}
	return out
}

// MatchesAllowedRecipient checks whether recipientDID or any alias matches an allowed_recipients rule
// (exact match or trailing "*" prefix wildcard). Empty allowed list means unrestricted.
func MatchesAllowedRecipient(recipientDID string, recipientAliases, allowed []string) bool {
	if len(allowed) == 0 {
		return true
	}
	candidates := make([]string, 0, 1+len(recipientAliases))
	candidates = append(candidates, recipientDID)
	candidates = append(candidates, recipientAliases...)
	for _, rule := range allowed {
		if strings.HasSuffix(rule, "*") {
			prefix := strings.TrimSuffix(rule, "*")
			for _, c := range candidates {
				if strings.HasPrefix(c, prefix) {
					return true
				}
			}
		} else {
			for _, c := range candidates {
				if c == rule {
					return true
				}
			}
		}
	}
	return false
}

func unsignedDelegationMap(vc *AgentDelegationCredential) map[string]any {
	m := map[string]any{
		"@context":          vc.Context,
		"type":              vc.Type,
		"issuer":            vc.Issuer,
		"validFrom":         vc.ValidFrom,
		"validUntil":        vc.ValidUntil,
		"credentialSubject": vc.CredentialSubject,
	}
	if vc.ID != "" {
		m["id"] = vc.ID
	}
	return m
}

// IssueDelegationCredential issues a COSE_Sign1-signed W3C VC v2 AgentDelegationCredential.
func IssueDelegationCredential(
	issuer *ES256SigningKey,
	subject AgentDelegationSubject,
	id string,
	validFromMs, validUntilMs int64,
) (*AgentDelegationCredential, error) {
	if issuer == nil {
		return nil, errors.New("send: nil issuer signing key")
	}
	if validUntilMs <= validFromMs {
		return nil, errors.New("send: validUntil must be strictly greater than validFrom")
	}
	if len(subject.Scopes) == 0 {
		return nil, errors.New("send: delegation scopes must be non-empty")
	}
	if subject.ID == "" || subject.PrincipalDID == "" || subject.SigningKeyID == "" {
		return nil, errors.New("send: delegation subject requires id, principal_did, and signing_key_id")
	}
	if subject.ActorType == "" {
		subject.ActorType = ActorTypeAiAgent
	}
	vc := &AgentDelegationCredential{
		Context:           []string{"https://www.w3.org/ns/credentials/v2"},
		ID:                id,
		Type:              []string{"VerifiableCredential", "AgentDelegationCredential"},
		Issuer:            issuer.DID,
		ValidFrom:         formatRFC3339Ms(validFromMs),
		ValidUntil:        formatRFC3339Ms(validUntilMs),
		CredentialSubject: subject,
	}
	payload, err := CanonicalJSONBytes(unsignedDelegationMap(vc))
	if err != nil {
		return nil, err
	}
	kid := issuer.DID + "#root"
	sig, err := SignCOSE1(payload, issuer, kid, nil, nil)
	if err != nil {
		return nil, err
	}
	vc.Proof = ReceiptProof{
		Type:               "CoseSign1Proof2024",
		VerificationMethod: kid,
		Created:            formatRFC3339Ms(validFromMs),
		ProofValue:         b64url.EncodeToString(sig),
	}
	return vc, nil
}

type VerifiedDelegation struct {
	PrincipalDID   string
	ActorDID       string
	SigningKeyID   string
	ActorType      string
	AgentLabel     string
	Scopes         []string
	Constraints    *DelegationConstraints
	MinManifestSeq *int64
	Digest         string
	ValidFromMs    int64
	ValidUntilMs   int64
	Depth          int
}

// VerifyDelegationCredential verifies an AgentDelegationCredential and any parent re-delegation
// chain, enforcing cryptographic signature validity, TTL, and monotonic attenuation.
func VerifyDelegationCredential(
	vc *AgentDelegationCredential,
	nowMs int64,
	expectedPrincipalDID, expectedActorDID, expectedSigningKeyID string,
) (*VerifiedDelegation, error) {
	return verifyDelegationInner(vc, nowMs, expectedPrincipalDID, expectedActorDID, expectedSigningKeyID, 0)
}

func verifyDelegationInner(
	vc *AgentDelegationCredential,
	nowMs int64,
	expectedPrincipalDID, expectedActorDID, expectedSigningKeyID string,
	chainIdx int,
) (*VerifiedDelegation, error) {
	if vc == nil {
		return nil, errors.New("send: nil delegation credential")
	}
	if chainIdx >= maxRedelegationChainLength {
		return nil, errors.New("send: delegation chain exceeds maximum length")
	}
	if !slices.Contains(vc.Context, "https://www.w3.org/ns/credentials/v2") {
		return nil, errors.New("send: delegation VC missing W3C v2 @context")
	}
	if !slices.Contains(vc.Type, "AgentDelegationCredential") {
		return nil, errors.New("send: delegation VC missing AgentDelegationCredential type")
	}
	if vc.Proof.Type != "CoseSign1Proof2024" {
		return nil, errors.New("send: unsupported delegation proof type")
	}

	sub := &vc.CredentialSubject
	if len(sub.Scopes) == 0 {
		return nil, errors.New("send: delegation scopes must be non-empty")
	}
	if expectedPrincipalDID != "" && sub.PrincipalDID != expectedPrincipalDID {
		return nil, errors.New("send: delegation principal_did mismatch")
	}
	if expectedActorDID != "" && sub.ID != expectedActorDID {
		return nil, errors.New("send: delegation actor_did mismatch")
	}
	if expectedSigningKeyID != "" && sub.SigningKeyID != expectedSigningKeyID {
		return nil, errors.New("send: delegation signing_key_id mismatch")
	}

	vfMs, err := parseRFC3339Ms(vc.ValidFrom)
	if err != nil {
		return nil, err
	}
	vuMs, err := parseRFC3339Ms(vc.ValidUntil)
	if err != nil {
		return nil, err
	}
	if vuMs <= vfMs {
		return nil, errors.New("send: delegation validUntil <= validFrom")
	}
	if nowMs < vfMs {
		return nil, errors.New("send: delegation not yet valid")
	}
	if nowMs >= vuMs {
		return nil, ErrExpired
	}

	issuerPub, err := PublicJWKFromDidJWK(vc.Issuer)
	if err != nil {
		return nil, err
	}
	sigBytes, err := b64url.DecodeString(vc.Proof.ProofValue)
	if err != nil {
		return nil, ErrInvalidSignature
	}
	verified, err := VerifyCOSE1(sigBytes, issuerPub, nil)
	if err != nil {
		return nil, err
	}
	expectedPayload, err := CanonicalJSONBytes(unsignedDelegationMap(vc))
	if err != nil {
		return nil, err
	}
	if !bytes.Equal(verified.Payload, expectedPayload) {
		return nil, ErrInvalidSignature
	}

	depth := 1
	if sub.ParentDelegation == nil {
		if vc.Issuer != sub.PrincipalDID {
			return nil, errors.New("send: root delegation must be issued by principal_did")
		}
	} else {
		parent, err := verifyDelegationInner(sub.ParentDelegation, nowMs, sub.PrincipalDID, vc.Issuer, "", chainIdx+1)
		if err != nil {
			return nil, err
		}
		depth = parent.Depth + 1

		// Monotonic attenuation checks:
		// 1. Scopes subset
		for _, s := range sub.Scopes {
			if !slices.Contains(parent.Scopes, s) {
				return nil, fmt.Errorf("send: redelegation scope escalation: %s", s)
			}
		}
		// 2. TTL containment
		if vfMs < parent.ValidFromMs || vuMs > parent.ValidUntilMs {
			return nil, errors.New("send: redelegation ttl escalation")
		}
		// 3. Constraints attenuation
		pc := parent.Constraints
		cc := sub.Constraints
		parentMaxDepth := 0
		if pc != nil && pc.MaxDelegationDepth != nil {
			parentMaxDepth = *pc.MaxDelegationDepth
		}
		if parentMaxDepth < 1 {
			return nil, errors.New("send: redelegation depth exceeded")
		}
		if cc != nil && cc.MaxDelegationDepth != nil && *cc.MaxDelegationDepth >= parentMaxDepth {
			return nil, errors.New("send: redelegation max_delegation_depth must strictly decrease")
		}
		if pc != nil {
			if pc.MaxEnvelopeBytes != nil {
				if cc == nil || cc.MaxEnvelopeBytes == nil || *cc.MaxEnvelopeBytes > *pc.MaxEnvelopeBytes {
					return nil, errors.New("send: redelegation max_envelope_bytes escalation")
				}
			}
			if pc.MaxBlobBytes != nil {
				if cc == nil || cc.MaxBlobBytes == nil || *cc.MaxBlobBytes > *pc.MaxBlobBytes {
					return nil, errors.New("send: redelegation max_blob_bytes escalation")
				}
			}
			if len(pc.AllowedRecipients) > 0 {
				if cc == nil || len(cc.AllowedRecipients) == 0 {
					return nil, errors.New("send: redelegation recipient escalation")
				}
				for _, r := range cc.AllowedRecipients {
					if !MatchesAllowedRecipient(r, nil, pc.AllowedRecipients) {
						return nil, errors.New("send: redelegation recipient escalation")
					}
				}
			}
			if len(pc.AllowedTargetAnchors) > 0 {
				if cc == nil || len(cc.AllowedTargetAnchors) == 0 {
					return nil, errors.New("send: redelegation target anchor escalation")
				}
				for _, a := range cc.AllowedTargetAnchors {
					if !slices.Contains(pc.AllowedTargetAnchors, a) {
						return nil, errors.New("send: redelegation target anchor escalation")
					}
				}
			}
			if len(pc.AllowedPayloadKinds) > 0 {
				if cc == nil || len(cc.AllowedPayloadKinds) == 0 {
					return nil, errors.New("send: redelegation payload kind escalation")
				}
				for _, k := range cc.AllowedPayloadKinds {
					if !slices.Contains(pc.AllowedPayloadKinds, k) {
						return nil, errors.New("send: redelegation payload kind escalation")
					}
				}
			}
			for _, reqScope := range pc.RequireHumanCountersignFor {
				if slices.Contains(sub.Scopes, reqScope) {
					if cc == nil || !slices.Contains(cc.RequireHumanCountersignFor, reqScope) {
						return nil, errors.New("send: redelegation dropped require_human_countersign_for")
					}
				}
			}
			parentAllowMyNum := pc.AllowStatutoryIndividualNumber != nil && *pc.AllowStatutoryIndividualNumber
			childAllowMyNum := cc != nil && cc.AllowStatutoryIndividualNumber != nil && *cc.AllowStatutoryIndividualNumber
			if !parentAllowMyNum && childAllowMyNum {
				return nil, errors.New("send: redelegation statutory individual_number escalation")
			}
			if len(pc.AllowedOID4VPClaims) > 0 {
				if cc == nil || len(cc.AllowedOID4VPClaims) == 0 {
					return nil, errors.New("send: redelegation allowed_oid4vp_claims escalation")
				}
				for _, cl := range cc.AllowedOID4VPClaims {
					if !slices.Contains(pc.AllowedOID4VPClaims, cl) {
						return nil, errors.New("send: redelegation allowed_oid4vp_claims escalation")
					}
				}
			}
		} else if cc != nil && cc.AllowStatutoryIndividualNumber != nil && *cc.AllowStatutoryIndividualNumber {
			return nil, errors.New("send: redelegation statutory individual_number escalation")
		}
	}

	digest, err := ComputeDelegationDigest(vc)
	if err != nil {
		return nil, err
	}
	return &VerifiedDelegation{
		PrincipalDID:   sub.PrincipalDID,
		ActorDID:       sub.ID,
		SigningKeyID:   sub.SigningKeyID,
		ActorType:      sub.ActorType,
		AgentLabel:     sub.AgentLabel,
		Scopes:         append([]string(nil), sub.Scopes...),
		Constraints:    sub.Constraints,
		MinManifestSeq: sub.MinManifestSeq,
		Digest:         digest,
		ValidFromMs:    vfMs,
		ValidUntilMs:   vuMs,
		Depth:          depth,
	}, nil
}

func unsignedApprovalMap(a *ApprovalAttestation) map[string]any {
	return map[string]any{
		"schema":            a.Schema,
		"approved_by_did":   a.ApprovedByDID,
		"recipient_did":     a.RecipientDID,
		"doc_sha256":        a.DocSHA256,
		"delegation_digest": a.DelegationDigest,
		"approved_at":       a.ApprovedAt,
	}
}

// IssueApprovalAttestation signs a Principal HITL countersignature bound to recipient, doc_sha256,
// delegation_digest, and Unix timestamp (seconds) in JSON Schema / TS format.
func IssueApprovalAttestation(
	principal *ES256SigningKey,
	recipientDID, docSHA256, delegationDigest string,
	approvedAtSec int64,
) (*ApprovalAttestation, error) {
	if principal == nil {
		return nil, errors.New("send: nil principal key")
	}
	if err := ValidateDigest32(docSHA256); err != nil {
		return nil, fmt.Errorf("send: invalid doc_sha256: %w", err)
	}
	if err := ValidateDigest32(delegationDigest); err != nil {
		return nil, fmt.Errorf("send: invalid delegation_digest: %w", err)
	}
	if approvedAtSec == 0 {
		approvedAtSec = time.Now().Unix()
	}
	if approvedAtSec < 0 {
		return nil, errors.New("send: invalid approved_at timestamp")
	}
	att := &ApprovalAttestation{
		Schema:           ApprovalSchemaV1,
		ApprovedByDID:    principal.DID,
		RecipientDID:     recipientDID,
		DocSHA256:        docSHA256,
		DelegationDigest: delegationDigest,
		ApprovedAt:       approvedAtSec,
	}
	payload, err := CanonicalJSONBytes(unsignedApprovalMap(att))
	if err != nil {
		return nil, err
	}
	kid := principal.DID + "#root"
	sig, err := SignCOSE1(payload, principal, kid, nil, nil)
	if err != nil {
		return nil, err
	}
	att.Proof = b64url.EncodeToString(sig)
	return att, nil
}

// VerifyApprovalAttestation verifies a Principal HITL ApprovalAttestation against expected bindings.
func VerifyApprovalAttestation(
	att *ApprovalAttestation,
	expectedPrincipalDID, expectedRecipientDID, expectedDocSHA256, expectedDelegationDigest string,
) error {
	return VerifyApprovalAttestationAt(att, expectedPrincipalDID, expectedRecipientDID, expectedDocSHA256, expectedDelegationDigest, 0, 0)
}

// VerifyApprovalAttestationAt verifies a Principal HITL ApprovalAttestation against expected bindings
// and (when nowSec > 0) enforces timestamp freshness (not more than 300s in the future and at most maxAgeSec old, default 86400s).
func VerifyApprovalAttestationAt(
	att *ApprovalAttestation,
	expectedPrincipalDID, expectedRecipientDID, expectedDocSHA256, expectedDelegationDigest string,
	nowSec, maxAgeSec int64,
) error {
	if att == nil {
		return errors.New("send: missing human approval attestation")
	}
	if att.Schema != ApprovalSchemaV1 {
		return errors.New("send: unexpected approval attestation schema")
	}
	if att.ApprovedByDID != expectedPrincipalDID {
		return errors.New("send: approval approved_by_did mismatch")
	}
	if att.RecipientDID != expectedRecipientDID {
		return errors.New("send: approval recipient_did mismatch")
	}
	if err := ValidateDigest32(att.DocSHA256); err != nil {
		return errors.New("send: invalid approval doc_sha256")
	}
	if expectedDocSHA256 == "" || att.DocSHA256 != expectedDocSHA256 {
		return errors.New("send: approval doc_sha256 mismatch")
	}
	if att.DelegationDigest != expectedDelegationDigest {
		return errors.New("send: approval delegation_digest mismatch")
	}
	if att.ApprovedAt <= 0 {
		return errors.New("send: invalid approval approved_at timestamp")
	}
	if nowSec > 0 {
		if maxAgeSec <= 0 {
			maxAgeSec = 86_400
		}
		if att.ApprovedAt > nowSec+300 {
			return errors.New("send: approval timestamp is in the future")
		}
		if nowSec-att.ApprovedAt > maxAgeSec {
			return ErrExpired
		}
	}
	if att.Proof == "" {
		return ErrInvalidSignature
	}
	pub, err := PublicJWKFromDidJWK(att.ApprovedByDID)
	if err != nil {
		return err
	}
	sigBytes, err := b64url.DecodeString(att.Proof)
	if err != nil {
		return ErrInvalidSignature
	}
	v, err := VerifyCOSE1(sigBytes, pub, nil)
	if err != nil {
		return err
	}
	exp, err := CanonicalJSONBytes(unsignedApprovalMap(att))
	if err != nil {
		return err
	}
	if !bytes.Equal(v.Payload, exp) {
		return ErrInvalidSignature
	}
	return nil
}

func unsignedAuditV2Map(e *OrgOpenAuditEntryV2) map[string]any {
	m := map[string]any{
		"schema":           e.Schema,
		"seq":              e.Seq,
		"prev_entry_hash":  e.PrevEntryHash,
		"action":           e.Action,
		"recipient_did":    e.RecipientDID,
		"opened_by_did":    e.OpenedByDID,
		"opened_by_kid":    e.OpenedByKID,
		"on_behalf_of_did": e.OnBehalfOfDID,
		"actor_type":       e.ActorType,
		"opened_at":        e.OpenedAt,
	}
	if e.EnvelopeID != "" {
		m["envelope_id"] = e.EnvelopeID
	}
	if e.DocID != "" {
		m["doc_id"] = e.DocID
	}
	if e.DelegationDigest != "" {
		m["delegation_digest"] = e.DelegationDigest
	}
	if e.TaskID != "" {
		m["task_id"] = e.TaskID
	}
	if e.Detail != "" {
		m["detail"] = e.Detail
	}
	return m
}

// ComputeAuditEntryHash computes the SHA-256 hex digest of an OrgOpenAuditEntryV2 for hash-chain linking.
func ComputeAuditEntryHash(entry *OrgOpenAuditEntryV2) (string, error) {
	if entry == nil {
		return "", errors.New("send: nil audit entry")
	}
	canon, err := CanonicalJSONBytes(entry)
	if err != nil {
		return "", err
	}
	return SHA256Hex(canon), nil
}

// SignAuditEntryV2 populates canonical metadata and COSE_Sign1-signs an OrgOpenAuditEntryV2.
func SignAuditEntryV2(signer *ES256SigningKey, entry OrgOpenAuditEntryV2) (*OrgOpenAuditEntryV2, error) {
	if signer == nil {
		return nil, errors.New("send: nil audit signer")
	}
	if entry.Seq < 1 {
		return nil, errors.New("send: audit seq must be >= 1")
	}
	if entry.PrevEntryHash == "" {
		entry.PrevEntryHash = GenesisAuditHash
	}
	if err := ValidateDigest32(entry.PrevEntryHash); err != nil {
		return nil, fmt.Errorf("send: invalid prev_entry_hash: %w", err)
	}
	if entry.OpenedByKID == "" {
		entry.OpenedByKID = signer.DID + "#root"
	}
	if entry.OpenedAt == 0 {
		entry.OpenedAt = time.Now().Unix()
	}
	entry.Schema = AuditSchemaV2
	entry.OpenedByDID = signer.DID
	entry.Proof = ""
	payload, err := CanonicalJSONBytes(unsignedAuditV2Map(&entry))
	if err != nil {
		return nil, err
	}
	sig, err := SignCOSE1(payload, signer, entry.OpenedByKID, nil, nil)
	if err != nil {
		return nil, err
	}
	entry.Proof = b64url.EncodeToString(sig)
	return &entry, nil
}

// CreateAuditEntryV2 creates and COSE_Sign1-signs a tamper-evident OrgOpenAuditEntryV2
// with openedAtSec in Unix seconds and base64url COSE_Sign1 string proof.
func CreateAuditEntryV2(
	signer *ES256SigningKey,
	seq int64,
	prevEntryHash, action, envelopeID, docID, recipientDID, openedByKID, onBehalfOfDID, actorType, delegationDigest, taskID string,
	openedAtSec int64,
) (*OrgOpenAuditEntryV2, error) {
	return SignAuditEntryV2(signer, OrgOpenAuditEntryV2{
		Schema:           AuditSchemaV2,
		Seq:              seq,
		PrevEntryHash:    prevEntryHash,
		Action:           action,
		EnvelopeID:       envelopeID,
		DocID:            docID,
		RecipientDID:     recipientDID,
		OpenedByKID:      openedByKID,
		OnBehalfOfDID:    onBehalfOfDID,
		ActorType:        actorType,
		DelegationDigest: delegationDigest,
		TaskID:           taskID,
		OpenedAt:         openedAtSec,
	})
}

// VerifyAuditEntryV2 verifies the COSE_Sign1 signature on a single OrgOpenAuditEntryV2.
func VerifyAuditEntryV2(entry *OrgOpenAuditEntryV2) error {
	if entry == nil || entry.Schema != AuditSchemaV2 {
		return errors.New("send: invalid audit entry v2 schema")
	}
	if entry.Seq < 1 {
		return errors.New("send: audit seq must be >= 1")
	}
	if err := ValidateDigest32(entry.PrevEntryHash); err != nil {
		return fmt.Errorf("send: invalid prev_entry_hash: %w", err)
	}
	if entry.Proof == "" {
		return ErrInvalidSignature
	}
	pub, err := PublicJWKFromDidJWK(entry.OpenedByDID)
	if err != nil {
		return err
	}
	sigBytes, err := b64url.DecodeString(entry.Proof)
	if err != nil {
		return ErrInvalidSignature
	}
	v, err := VerifyCOSE1(sigBytes, pub, nil)
	if err != nil {
		return err
	}
	exp, err := CanonicalJSONBytes(unsignedAuditV2Map(entry))
	if err != nil {
		return err
	}
	if !bytes.Equal(v.Payload, exp) {
		return ErrInvalidSignature
	}
	return nil
}

// VerifyAuditChainV2 verifies sequential numbering, hash-chain continuity, and COSE signatures
// across an ordered slice of OrgOpenAuditEntryV2 entries. Returns the head hash on success.
func VerifyAuditChainV2(entries []OrgOpenAuditEntryV2) (string, error) {
	expectedPrev := GenesisAuditHash
	expectedSeq := int64(1)
	for i := range entries {
		e := &entries[i]
		if e.Seq != expectedSeq {
			return "", fmt.Errorf("send: audit chain seq mismatch at index %d: got %d, want %d", i, e.Seq, expectedSeq)
		}
		if e.PrevEntryHash != expectedPrev {
			return "", fmt.Errorf("send: audit chain prev_entry_hash mismatch at index %d", i)
		}
		if err := VerifyAuditEntryV2(e); err != nil {
			return "", fmt.Errorf("send: audit entry %d invalid signature: %w", i, err)
		}
		h, err := ComputeAuditEntryHash(e)
		if err != nil {
			return "", err
		}
		expectedPrev = h
		expectedSeq++
	}
	return expectedPrev, nil
}

// VerifyDelegatedActorForEnvelope performs end-to-end Profile E actor verification matching
// protocol/agent-delegation.ts and Rust send-crypto::delegation::verify_delegated_actor_for_envelope.
func VerifyDelegatedActorForEnvelope(
	senderDID, recipientDID string,
	recipientAliases []string,
	sign1Kid string,
	subkey *ManifestSigningKey,
	payloadRaw json.RawMessage,
	docSHA256 string,
	senderManifest *EndpointManifest,
	recipientPolicy *SubmissionPolicy,
	requiredAction string,
	nowSec, nowMs int64,
) (*VerifiedActor, error) {
	return verifyDelegatedActorForEnvelopeWithSize(
		senderDID,
		recipientDID,
		recipientAliases,
		sign1Kid,
		subkey,
		payloadRaw,
		docSHA256,
		0,
		senderManifest,
		recipientPolicy,
		requiredAction,
		nowSec,
		nowMs,
	)
}

func verifyDelegatedActorForEnvelopeWithSize(
	senderDID, recipientDID string,
	recipientAliases []string,
	sign1Kid string,
	subkey *ManifestSigningKey,
	payloadRaw json.RawMessage,
	docSHA256 string,
	envelopeBytesLen int64,
	senderManifest *EndpointManifest,
	recipientPolicy *SubmissionPolicy,
	requiredAction string,
	nowSec, nowMs int64,
) (*VerifiedActor, error) {
	if subkey == nil {
		return nil, errors.New("send: nil subkey")
	}
	var payload DeliveryPayload
	_ = json.Unmarshal(payloadRaw, &payload)
	var extraDocSHA struct {
		DocSHA256 string `json:"doc_sha256"`
	}
	_ = json.Unmarshal(payloadRaw, &extraDocSHA)

	subkeyActorType := subkey.ActorType
	if subkeyActorType == "" {
		subkeyActorType = ActorTypePrincipal
	}
	if subkeyActorType == ActorTypePrincipal && payload.Act == nil {
		return &VerifiedActor{
			Kind:         ActorTypePrincipal,
			PrincipalDID: senderDID,
			SigningKeyID: subkey.ID,
		}, nil
	}

	payloadKind := strings.TrimSpace(payload.Kind)
	if recipientPolicy != nil {
		if recipientPolicy.AllowDelegatedAgents != nil && !*recipientPolicy.AllowDelegatedAgents {
			return nil, errors.New("send: recipient submission_policy disallows delegated AI agent submissions")
		}
		if len(recipientPolicy.BlockedAgentPayloadKinds) > 0 {
			if payloadKind == "" {
				return nil, errors.New("send: delegated agent payload missing required kind under blocked_agent_payload_kinds policy")
			}
			if slices.Contains(recipientPolicy.BlockedAgentPayloadKinds, payloadKind) {
				return nil, fmt.Errorf("send: payload kind %q is blocked for delegated agents by recipient policy", payloadKind)
			}
		}
	}

	act := payload.Act
	if act == nil {
		return nil, fmt.Errorf("send: delegated agent subkey %s requires payload.act ActorClaim", subkey.ID)
	}
	if act.OnBehalfOf != senderDID {
		return nil, errors.New("send: ActorClaim on_behalf_of mismatch")
	}
	if subkey.ActorDID != "" && act.ActorDID != subkey.ActorDID {
		return nil, errors.New("send: ActorClaim actor_did mismatch")
	}
	if act.SigningKeyID != subkey.ID && senderDID+act.SigningKeyID != sign1Kid {
		return nil, errors.New("send: ActorClaim signing_key_id mismatch")
	}
	if act.DelegationVC == nil {
		return nil, errors.New("send: ActorClaim must include delegation_vc for end-to-end verification")
	}
	effectiveNowMs := nowMs
	if effectiveNowMs == 0 {
		effectiveNowMs = nowSec * 1000
	}
	verified, err := VerifyDelegationCredential(act.DelegationVC, effectiveNowMs, senderDID, act.ActorDID, subkey.ID)
	if err != nil {
		return nil, err
	}
	if verified.Digest != act.DelegationDigest {
		return nil, errors.New("send: ActorClaim delegation_digest mismatch")
	}
	if verified.MinManifestSeq != nil && senderManifest != nil && senderManifest.Seq < *verified.MinManifestSeq {
		return nil, errors.New("send: sender manifest seq is older than delegation min_manifest_seq")
	}

	effectiveScopes := ComputeEffectiveScopes(subkey.Scopes, verified.Scopes)
	actionScope := requiredAction
	if actionScope == "" {
		actionScope = DelegationScopeEnvelopeSend
	}
	if !slices.Contains(effectiveScopes, actionScope) {
		return nil, fmt.Errorf("send: delegated agent lacks required scope %q", actionScope)
	}

	if verified.Constraints != nil {
		if !MatchesAllowedRecipient(recipientDID, recipientAliases, verified.Constraints.AllowedRecipients) {
			return nil, errors.New("send: recipient not in delegation allowed_recipients")
		}
		if len(verified.Constraints.AllowedPayloadKinds) > 0 && (payloadKind == "" || !slices.Contains(verified.Constraints.AllowedPayloadKinds, payloadKind)) {
			return nil, fmt.Errorf("send: payload kind %q not in delegation allowed_payload_kinds", payloadKind)
		}
		if verified.Constraints.MaxEnvelopeBytes != nil && envelopeBytesLen > 0 && envelopeBytesLen > *verified.Constraints.MaxEnvelopeBytes {
			return nil, fmt.Errorf("send: envelope size %d exceeds delegated max_envelope_bytes %d", envelopeBytesLen, *verified.Constraints.MaxEnvelopeBytes)
		}
		if verified.Constraints.MaxBlobBytes != nil && payload.BlobRef != nil && payload.BlobRef.Size > *verified.Constraints.MaxBlobBytes {
			return nil, fmt.Errorf("send: blob size %d exceeds delegated max_blob_bytes %d", payload.BlobRef.Size, *verified.Constraints.MaxBlobBytes)
		}
	}

	needHITL := (verified.Constraints != nil && slices.Contains(verified.Constraints.RequireHumanCountersignFor, actionScope)) ||
		(recipientPolicy != nil && recipientPolicy.RequireHumanCountersignForAgents != nil && *recipientPolicy.RequireHumanCountersignForAgents)

	effectiveDocSHA := docSHA256
	if effectiveDocSHA == "" {
		effectiveDocSHA = extraDocSHA.DocSHA256
	}
	if effectiveDocSHA == "" && payload.BlobRef != nil {
		effectiveDocSHA = payload.BlobRef.PlainSHA256
	}

	humanApproved := false
	if act.HumanApproval != nil {
		if effectiveDocSHA == "" {
			return nil, errors.New("send: human approval requires doc_sha256 binding")
		}
		if err := VerifyApprovalAttestationAt(act.HumanApproval, senderDID, recipientDID, effectiveDocSHA, verified.Digest, nowSec, 86_400); err != nil {
			return nil, err
		}
		humanApproved = true
	} else if needHITL {
		return nil, fmt.Errorf("send: action %q requires Principal HITL countersignature", actionScope)
	}

	return &VerifiedActor{
		Kind:             "delegated_agent",
		PrincipalDID:     senderDID,
		ActorDID:         act.ActorDID,
		ActorType:        act.ActorType,
		AgentLabel:       verified.AgentLabel,
		SigningKeyID:     subkey.ID,
		DelegationDigest: verified.Digest,
		EffectiveScopes:  effectiveScopes,
		HumanApproved:    humanApproved,
		Runtime:          act.Runtime,
	}, nil
}

func matchesAllowedOID4VPClaimPattern(c DCQLClaimSpec, patterns []string) bool {
	full := c.Namespace + ":" + c.ClaimName
	for _, raw := range patterns {
		p := strings.TrimSpace(raw)
		if p == "" || p == "*" {
			continue
		}
		if p == full {
			return true
		}
		if strings.HasSuffix(p, ":*") && len(p) > 2 {
			prefix := strings.TrimSuffix(p, "*")
			if strings.HasPrefix(full, prefix) {
				return true
			}
			continue
		}
		if !strings.Contains(p, "*") && p == c.ClaimName {
			return true
		}
	}
	return false
}

// ValidateAgentOID4VPDCQLPolicy enforces Profile D x E DCQL claim guards for delegated agents:
// rejects wildcards, blocks Individual Number unless allow_statutory_individual_number=true + signed + valid statutoryBasis,
// and restricts requested claims to constraints.AllowedOID4VPClaims when non-nil (non-nil empty slice denies all claims).
func ValidateAgentOID4VPDCQLPolicy(
	dcqlJSON string,
	isSignedRequest bool,
	statutoryBasis *StatutoryBasis,
	constraints *DelegationConstraints,
) ([]DCQLClaimSpec, error) {
	claims, err := ValidateDCQLPolicy(dcqlJSON, isSignedRequest, statutoryBasis)
	if err != nil {
		return nil, err
	}
	allowMyNum := constraints != nil && constraints.AllowStatutoryIndividualNumber != nil && *constraints.AllowStatutoryIndividualNumber
	var allowedClaims []string
	if constraints != nil {
		allowedClaims = constraints.AllowedOID4VPClaims
	}
	for _, c := range claims {
		if strings.Contains(c.Namespace, "*") || strings.Contains(c.ClaimName, "*") {
			return nil, errors.New("send: wildcard claims are forbidden in dcql_query")
		}
		if (IsIndividualNumberClaim(c.Namespace) || IsIndividualNumberClaim(c.ClaimName)) && !allowMyNum {
			return nil, errors.New("send: delegated agent lacks allow_statutory_individual_number constraint")
		}
		if allowedClaims != nil {
			if !matchesAllowedOID4VPClaimPattern(c, allowedClaims) {
				return nil, fmt.Errorf("send: claim %q exceeds delegation allowed_oid4vp_claims", c.Namespace+":"+c.ClaimName)
			}
		}
	}
	return claims, nil
}

type IsolatedPIIRecord struct {
	Namespace  string `json:"namespace"`
	ClaimName  string `json:"claim_name"`
	ValueHash  string `json:"value_hash"`
	RedactedAs string `json:"redacted_as"`
}

type RedactedMdocResult struct {
	DocType     string                    `json:"doc_type"`
	SafeClaims  map[string]map[string]any `json:"safe_claims"`
	IsolatedPII []IsolatedPIIRecord       `json:"isolated_pii"`
}

// RedactSensitiveMdocClaimsForLLM strips Japanese Individual Number (My Number) claims before
// returning mDOC attributes into an LLM context window, preserving only SHA-256 hashes in IsolatedPII.
func RedactSensitiveMdocClaimsForLLM(doc *VerifiedMdocDocument) (*RedactedMdocResult, error) {
	if doc == nil {
		return nil, errors.New("send: nil mdoc document")
	}
	safe := make(map[string]map[string]any, len(doc.Claims))
	var isolated []IsolatedPIIRecord
	for ns, nsMap := range doc.Claims {
		outNs := make(map[string]any, len(nsMap))
		for claimName, val := range nsMap {
			if IsIndividualNumberClaim(claimName) {
				valBytes, err := CanonicalJSONBytes(val)
				if err != nil {
					return nil, err
				}
				isolated = append(isolated, IsolatedPIIRecord{
					Namespace:  ns,
					ClaimName:  claimName,
					ValueHash:  SHA256Hex(valBytes),
					RedactedAs: "[REDACTED:INDIVIDUAL_NUMBER]",
				})
				outNs[claimName] = "[REDACTED:INDIVIDUAL_NUMBER]"
			} else {
				outNs[claimName] = val
			}
		}
		safe[ns] = outNs
	}
	return &RedactedMdocResult{
		DocType:     doc.DocType,
		SafeClaims:  safe,
		IsolatedPII: isolated,
	}, nil
}

type OID4VPHolderTriageResult struct {
	RequiresHumanWalletAction bool            `json:"requires_human_wallet_action"`
	HasIndividualNumber       bool            `json:"has_individual_number"`
	PolicyValid               bool            `json:"policy_valid"`
	PolicyError               string          `json:"policy_error,omitempty"`
	RequestedClaims           []DCQLClaimSpec `json:"requested_claims,omitempty"`
}

// TriageIncomingOID4VPRequest inspects an incoming OID4VP request payload so an AI agent
// NEVER accesses the holder's wallet and instead hands off to a human wallet action.
func TriageIncomingOID4VPRequest(payloadJSON string) OID4VPHolderTriageResult {
	var req OID4VPRequestPayload
	if err := json.Unmarshal([]byte(payloadJSON), &req); err != nil {
		return OID4VPHolderTriageResult{
			RequiresHumanWalletAction: true,
			PolicyValid:               false,
			PolicyError:               err.Error(),
		}
	}
	isSigned := req.Protocol == "openid4vp-v1-signed" && strings.TrimSpace(req.SignedRequestJWT) != ""
	claims, err := ValidateDCQLPolicy(req.DCQLQueryJSON, isSigned, req.StatutoryBasis)
	if err != nil {
		return OID4VPHolderTriageResult{
			RequiresHumanWalletAction: true,
			PolicyValid:               false,
			PolicyError:               err.Error(),
		}
	}
	hasMyNum := false
	for _, c := range claims {
		if IsIndividualNumberClaim(c.Namespace) || IsIndividualNumberClaim(c.ClaimName) {
			hasMyNum = true
			break
		}
	}
	return OID4VPHolderTriageResult{
		RequiresHumanWalletAction: true,
		HasIndividualNumber:       hasMyNum,
		PolicyValid:               true,
		RequestedClaims:           claims,
	}
}

// TriageIncomingOID4VPRequestStrict performs cryptographically verified holder-side triage:
// when protocol is "openid4vp-v1-signed", verifies the ES256 JAR JWT signature, exp, iss == client_id,
// nonce binding, and validates the embedded dcql_query inside the signed JAR against DCQL policy.
func TriageIncomingOID4VPRequestStrict(payloadJSON, expectedSignerDID string, nowSec int64) OID4VPHolderTriageResult {
	var req OID4VPRequestPayload
	if err := json.Unmarshal([]byte(payloadJSON), &req); err != nil {
		return OID4VPHolderTriageResult{
			RequiresHumanWalletAction: true,
			PolicyValid:               false,
			PolicyError:               err.Error(),
		}
	}
	if req.Protocol == "openid4vp-v1-signed" {
		if strings.TrimSpace(req.SignedRequestJWT) == "" {
			return OID4VPHolderTriageResult{
				RequiresHumanWalletAction: true,
				PolicyValid:               false,
				PolicyError:               "send: signed OID4VP request missing signed_request_jwt",
			}
		}
		jarClaims, err := VerifyOID4VPRequestJWT(req.SignedRequestJWT, expectedSignerDID, nowSec)
		if err != nil {
			return OID4VPHolderTriageResult{
				RequiresHumanWalletAction: true,
				PolicyValid:               false,
				PolicyError:               err.Error(),
			}
		}
		if req.ClientID != "" && jarClaims["client_id"] != req.ClientID {
			return OID4VPHolderTriageResult{
				RequiresHumanWalletAction: true,
				PolicyValid:               false,
				PolicyError:               "send: JAR client_id does not match request client_id",
			}
		}
		if req.Nonce != "" && jarClaims["nonce"] != req.Nonce {
			return OID4VPHolderTriageResult{
				RequiresHumanWalletAction: true,
				PolicyValid:               false,
				PolicyError:               "send: JAR nonce does not match request nonce",
			}
		}
		jarDCQLBytes, err := marshalJSONNoEscape(jarClaims["dcql_query"])
		if err != nil {
			return OID4VPHolderTriageResult{
				RequiresHumanWalletAction: true,
				PolicyValid:               false,
				PolicyError:               err.Error(),
			}
		}
		var jarBasis *StatutoryBasis
		if rawBasis, ok := jarClaims["statutory_basis"]; ok && rawBasis != nil {
			if bBytes, err := marshalJSONNoEscape(rawBasis); err == nil {
				var sb StatutoryBasis
				if err := json.Unmarshal(bBytes, &sb); err == nil {
					jarBasis = &sb
				}
			}
		}
		claims, err := ValidateDCQLPolicy(string(jarDCQLBytes), true, jarBasis)
		if err != nil {
			return OID4VPHolderTriageResult{
				RequiresHumanWalletAction: true,
				PolicyValid:               false,
				PolicyError:               err.Error(),
			}
		}
		hasMyNum := false
		for _, c := range claims {
			if IsIndividualNumberClaim(c.Namespace) || IsIndividualNumberClaim(c.ClaimName) {
				hasMyNum = true
				break
			}
		}
		return OID4VPHolderTriageResult{
			RequiresHumanWalletAction: true,
			HasIndividualNumber:       hasMyNum,
			PolicyValid:               true,
			RequestedClaims:           claims,
		}
	}
	return TriageIncomingOID4VPRequest(payloadJSON)
}
