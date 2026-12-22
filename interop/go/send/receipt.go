// SPDX-License-Identifier: MIT OR Apache-2.0

package send

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"math"
	"slices"
	"strings"
	"time"

	"github.com/fxamacker/cbor/v2"
)

var (
	ErrInvalidReceipt  = errors.New("receipt: invalid credential structure")
	ErrUntrustedIssuer = errors.New("receipt: untrusted issuer DID")
)

// canonicalizeJSONBytes parses JSON with UseNumber() to preserve numeric precision
// and re-encodes it with all object keys sorted lexicographically and without HTML escaping.
func canonicalizeJSONBytes(raw []byte) ([]byte, error) {
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.UseNumber()
	var v any
	if err := dec.Decode(&v); err != nil {
		return nil, err
	}
	var buf bytes.Buffer
	if err := writeCanonicalJSON(&buf, v); err != nil {
		return nil, err
	}
	return buf.Bytes(), nil
}

func writeCanonicalJSON(buf *bytes.Buffer, v any) error {
	switch val := v.(type) {
	case nil:
		buf.WriteString("null")
	case bool:
		if val {
			buf.WriteString("true")
		} else {
			buf.WriteString("false")
		}
	case json.Number:
		buf.WriteString(val.String())
	case string:
		b, err := marshalJSONNoEscape(val)
		if err != nil {
			return err
		}
		buf.Write(b)
	case []any:
		buf.WriteByte('[')
		for i, elem := range val {
			if i > 0 {
				buf.WriteByte(',')
			}
			if err := writeCanonicalJSON(buf, elem); err != nil {
				return err
			}
		}
		buf.WriteByte(']')
	case map[string]any:
		keys := make([]string, 0, len(val))
		for k := range val {
			keys = append(keys, k)
		}
		slices.Sort(keys)
		buf.WriteByte('{')
		for i, k := range keys {
			if i > 0 {
				buf.WriteByte(',')
			}
			kb, err := marshalJSONNoEscape(k)
			if err != nil {
				return err
			}
			buf.Write(kb)
			buf.WriteByte(':')
			if err := writeCanonicalJSON(buf, val[k]); err != nil {
				return err
			}
		}
		buf.WriteByte('}')
	default:
		b, err := marshalJSONNoEscape(val)
		if err != nil {
			return err
		}
		canon, err := canonicalizeJSONBytes(b)
		if err != nil {
			return err
		}
		buf.Write(canon)
	}
	return nil
}

func unsignedReceiptCanonicalPayload(vc *DeliveryReceiptCredential) ([]byte, error) {
	unsigned := map[string]any{
		"@context":          vc.Context,
		"type":              vc.Type,
		"issuer":            vc.Issuer,
		"validFrom":         vc.ValidFrom,
		"credentialSubject": vc.CredentialSubject,
	}
	if vc.Evidence != nil {
		unsigned["evidence"] = vc.Evidence
	}
	raw, err := marshalJSONNoEscape(unsigned)
	if err != nil {
		return nil, err
	}
	return canonicalizeJSONBytes(raw)
}

// signReceiptCOSESign1 signs a VC canonical payload using the exact COSE_Sign1 layout
// of protocol/delivery-receipt.ts: protected={1:-7}, unprotected={4: bstr(kid)}.
func signReceiptCOSESign1(payload []byte, issuer *ES256SigningKey, verificationMethod string) ([]byte, error) {
	protBytes, err := EncodeCBOR(map[int64]any{1: int64(COSEAlgES256)})
	if err != nil {
		return nil, err
	}
	sigStruct, err := EncodeCBOR([]any{
		"Signature1",
		protBytes,
		[]byte{},
		payload,
	})
	if err != nil {
		return nil, err
	}
	sig, err := issuer.SignRaw(sigStruct)
	if err != nil {
		return nil, err
	}
	unprotected := map[int64]any{
		4: []byte(verificationMethod),
	}
	return EncodeCBOR(cbor.Tag{
		Number: COSETagSign1,
		Content: []any{
			protBytes,
			unprotected,
			payload,
			sig,
		},
	})
}

// IssueReceiptCredential issues a W3C VC Data Model v2.0 receipt with CoseSign1Proof2024.
func IssueReceiptCredential(
	receiptType string,
	subject map[string]any,
	issuer *ES256SigningKey,
	createdISO string,
	evidence map[string]any,
) (*DeliveryReceiptCredential, error) {
	if issuer == nil {
		return nil, fmt.Errorf("%w: nil issuer", ErrInvalidReceipt)
	}
	if createdISO == "" {
		createdISO = time.Now().UTC().Format("2006-01-02T15:04:05.000Z")
	}
	vm := issuer.DID + "#root"
	vc := &DeliveryReceiptCredential{
		Context:           []string{VCContextV2},
		Type:              []string{"VerifiableCredential", receiptType},
		Issuer:            issuer.DID,
		ValidFrom:         createdISO,
		CredentialSubject: subject,
		Evidence:          evidence,
	}
	payload, err := unsignedReceiptCanonicalPayload(vc)
	if err != nil {
		return nil, err
	}
	coseBytes, err := signReceiptCOSESign1(payload, issuer, vm)
	if err != nil {
		return nil, err
	}
	vc.Proof = ReceiptProof{
		Type:               ProofTypeCOSESign1,
		VerificationMethod: vm,
		Created:            createdISO,
		ProofValue:         b64url.EncodeToString(coseBytes),
	}
	return vc, nil
}

// IssueRecipientReceiptCredential issues an end-to-end RecipientReceiptCredential
// matching protocol/delivery-receipt.ts issueRecipientReceiptCredential.
func IssueRecipientReceiptCredential(
	envelopeID, docSHA256, senderDID string,
	recipient *ES256SigningKey,
	verifiedAtMs int64,
) (*DeliveryReceiptCredential, error) {
	if verifiedAtMs == 0 {
		verifiedAtMs = time.Now().UnixMilli()
	}
	createdISO := time.UnixMilli(verifiedAtMs).UTC().Format("2006-01-02T15:04:05.000Z")
	subject := map[string]any{
		"id":            recipient.DID,
		"envelope_id":   envelopeID,
		"doc_sha256":    docSHA256,
		"sender_did":    senderDID,
		"recipient_did": recipient.DID,
		"verified_at":   verifiedAtMs,
	}
	return IssueReceiptCredential("RecipientReceiptCredential", subject, recipient, createdISO, nil)
}

func hasNonEmptyStringField(subject map[string]any, key string) bool {
	raw, exists := subject[key]
	if !exists {
		return false
	}
	s, ok := raw.(string)
	return ok && strings.TrimSpace(s) != ""
}

func optNonEmptyStringField(subject map[string]any, key string) bool {
	raw, exists := subject[key]
	if !exists {
		return true
	}
	s, ok := raw.(string)
	return ok && strings.TrimSpace(s) != ""
}

func optNonNegNumberField(subject map[string]any, key string) bool {
	raw, exists := subject[key]
	if !exists {
		return true
	}
	switch n := raw.(type) {
	case json.Number:
		f, err := n.Float64()
		return err == nil && !math.IsNaN(f) && !math.IsInf(f, 0) && f >= 0
	case float64:
		return !math.IsNaN(n) && !math.IsInf(n, 0) && n >= 0
	case float32:
		f := float64(n)
		return !math.IsNaN(f) && !math.IsInf(f, 0) && f >= 0
	case int:
		return n >= 0
	case int64:
		return n >= 0
	case int32:
		return n >= 0
	case uint, uint64, uint32:
		return true
	default:
		return false
	}
}

func validateReceiptSubject(receiptType string, subject map[string]any) error {
	if !hasNonEmptyStringField(subject, "envelope_id") {
		return fmt.Errorf("%w: missing envelope_id", ErrInvalidReceipt)
	}
	switch receiptType {
	case "SubmissionReceiptCredential":
		if _, hasAcked := subject["acked_at"]; hasAcked {
			return fmt.Errorf("%w: submission receipt contains incompatible fields", ErrInvalidReceipt)
		}
		if _, hasVerified := subject["verified_at"]; hasVerified {
			return fmt.Errorf("%w: submission receipt contains incompatible fields", ErrInvalidReceipt)
		}
		if !optNonEmptyStringField(subject, "recipient_bucket") ||
			!optNonEmptyStringField(subject, "relay_url") ||
			!optNonNegNumberField(subject, "submitted_at") {
			return fmt.Errorf("%w: invalid submission receipt subject fields", ErrInvalidReceipt)
		}
	case "RelayDeliveryReceiptCredential":
		if _, hasSubmitted := subject["submitted_at"]; hasSubmitted {
			return fmt.Errorf("%w: delivery receipt contains incompatible fields", ErrInvalidReceipt)
		}
		if _, hasVerified := subject["verified_at"]; hasVerified {
			return fmt.Errorf("%w: delivery receipt contains incompatible fields", ErrInvalidReceipt)
		}
		if !optNonEmptyStringField(subject, "recipient_bucket") ||
			!optNonEmptyStringField(subject, "relay_url") ||
			!optNonNegNumberField(subject, "acked_at") {
			return fmt.Errorf("%w: invalid delivery receipt subject fields", ErrInvalidReceipt)
		}
	case "RecipientReceiptCredential":
		if _, hasSubmitted := subject["submitted_at"]; hasSubmitted {
			return fmt.Errorf("%w: recipient receipt contains incompatible fields", ErrInvalidReceipt)
		}
		if _, hasAcked := subject["acked_at"]; hasAcked {
			return fmt.Errorf("%w: recipient receipt contains incompatible fields", ErrInvalidReceipt)
		}
		if !hasNonEmptyStringField(subject, "id") &&
			!hasNonEmptyStringField(subject, "recipient_did") &&
			!hasNonEmptyStringField(subject, "recipient_bucket") {
			return fmt.Errorf("%w: recipient receipt missing recipient identifier", ErrInvalidReceipt)
		}
		if raw, exists := subject["receipt_level"]; exists {
			level, _ := raw.(string)
			switch level {
			case "principal_confirmed", "agent_intake", "agent_accepted":
			default:
				return fmt.Errorf("%w: invalid receipt_level", ErrInvalidReceipt)
			}
		}
		if !optNonEmptyStringField(subject, "id") ||
			!optNonEmptyStringField(subject, "recipient_did") ||
			!optNonEmptyStringField(subject, "recipient_bucket") ||
			!optNonEmptyStringField(subject, "sender_did") ||
			!optNonEmptyStringField(subject, "doc_sha256") ||
			!optNonEmptyStringField(subject, "acted_on_behalf_of") ||
			!optNonEmptyStringField(subject, "actor_did") ||
			!optNonEmptyStringField(subject, "delegation_digest") ||
			!optNonNegNumberField(subject, "verified_at") {
			return fmt.Errorf("%w: invalid recipient receipt subject fields", ErrInvalidReceipt)
		}
		if _, hasDelegator := subject["acted_on_behalf_of"]; hasDelegator &&
			!hasNonEmptyStringField(subject, "delegation_digest") {
			return fmt.Errorf("%w: delegated recipient receipt missing delegation_digest", ErrInvalidReceipt)
		}
	default:
		return fmt.Errorf("%w: unsupported receipt type %q", ErrInvalidReceipt, receiptType)
	}
	return nil
}

// VerifyReceiptCredential validates a W3C VC v2.0 CoseSign1Proof2024 delivery receipt.
// If expectedIssuerDID is non-empty, it pins and enforces vc.Issuer == expectedIssuerDID.
func VerifyReceiptCredential(vc *DeliveryReceiptCredential, expectedIssuerDID string) error {
	if vc == nil {
		return ErrInvalidReceipt
	}
	if !slices.Contains(vc.Context, VCContextV2) {
		return fmt.Errorf("%w: missing VC v2 context", ErrInvalidReceipt)
	}
	if len(vc.Type) != 2 || vc.Type[0] != "VerifiableCredential" {
		return fmt.Errorf("%w: invalid VC type", ErrInvalidReceipt)
	}
	if vc.CredentialSubject == nil {
		return fmt.Errorf("%w: missing credentialSubject", ErrInvalidReceipt)
	}
	if err := validateReceiptSubject(vc.Type[1], vc.CredentialSubject); err != nil {
		return err
	}
	if !strings.HasPrefix(vc.Issuer, "did:jwk:") {
		return fmt.Errorf("%w: invalid issuer DID", ErrInvalidReceipt)
	}
	if expectedIssuerDID != "" && vc.Issuer != expectedIssuerDID {
		return fmt.Errorf("%w: expected %s, got %s", ErrUntrustedIssuer, expectedIssuerDID, vc.Issuer)
	}
	if vc.Proof.Type != ProofTypeCOSESign1 || vc.Proof.ProofValue == "" {
		return fmt.Errorf("%w: unsupported or missing proof", ErrInvalidReceipt)
	}
	if vc.ValidFrom == "" || vc.Proof.Created != vc.ValidFrom || vc.Proof.VerificationMethod != vc.Issuer+"#root" {
		return fmt.Errorf("%w: verificationMethod mismatch", ErrInvalidSignature)
	}

	pub, err := PublicJWKFromDidJWK(vc.Issuer)
	if err != nil {
		return err
	}
	expectedPayload, err := unsignedReceiptCanonicalPayload(vc)
	if err != nil {
		return err
	}
	coseBytes, err := b64url.DecodeString(vc.Proof.ProofValue)
	if err != nil {
		return ErrInvalidSignature
	}
	ver, err := VerifyCOSE1(coseBytes, pub, nil)
	if err != nil {
		return err
	}
	if !bytes.Equal(ver.Payload, expectedPayload) {
		return ErrInvalidSignature
	}
	return nil
}

// Preserve numeric values and reject extensions that the signed representation cannot retain.
func (vc *DeliveryReceiptCredential) UnmarshalJSON(data []byte) error {
	type wire DeliveryReceiptCredential
	var decoded wire
	decoder := json.NewDecoder(bytes.NewReader(data))
	decoder.UseNumber()
	decoder.DisallowUnknownFields()
	if err := decoder.Decode(&decoded); err != nil {
		return err
	}
	// encoding/json matches fields case-insensitively. Require the exact
	// signed field names, including for the unsigned proof metadata.
	var fields map[string]json.RawMessage
	if err := json.Unmarshal(data, &fields); err != nil {
		return err
	}
	for k := range fields {
		switch k {
		case "@context", "type", "issuer", "validFrom", "credentialSubject", "proof":
		case "evidence":
			if decoded.Evidence == nil {
				return ErrInvalidReceipt
			}
		default:
			return ErrInvalidReceipt
		}
	}
	var proof map[string]json.RawMessage
	if err := json.Unmarshal(fields["proof"], &proof); err != nil {
		return err
	}
	for k := range proof {
		switch k {
		case "type", "created", "proofValue", "verificationMethod":
		default:
			return ErrInvalidReceipt
		}
	}
	*vc = DeliveryReceiptCredential(decoded)
	return nil
}
