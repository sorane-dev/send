// SPDX-License-Identifier: MIT OR Apache-2.0

package send

import (
	"bytes"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"slices"
)

type ChannelKind string

const (
	ChannelKindRelationship ChannelKind = "relationship"
	ChannelKindThread       ChannelKind = "thread"
)

type EstablishmentPrimitive string

const (
	EstablishmentInvite EstablishmentPrimitive = "invite"
	EstablishmentKnock  EstablishmentPrimitive = "knock"
)

type PrivacyTier string

const (
	PrivacyTierStandard PrivacyTier = "standard"
	PrivacyTierHigh     PrivacyTier = "high"
)

type ChannelStatus string

const (
	ChannelStatusInvited             ChannelStatus = "invited"
	ChannelStatusPendingVerification ChannelStatus = "pending_verification"
	ChannelStatusActive              ChannelStatus = "active"
	ChannelStatusMuted               ChannelStatus = "muted"
	ChannelStatusArchived            ChannelStatus = "archived"
	ChannelStatusRevoked             ChannelStatus = "revoked"
)

type SocialTrustLevel string

const (
	SocialTrustSelfAsserted SocialTrustLevel = "self_asserted"
	SocialTrustIdpVerified  SocialTrustLevel = "idp_verified"
	SocialTrustVcAttested   SocialTrustLevel = "vc_attested"
)

type KeyScope struct {
	Kind         string   `json:"kind"` // "personal" | "org_duty" | "role_restricted"
	AllowedRoles []string `json:"allowed_roles,omitempty"`
}

type ChannelActor struct {
	IsDelegate   bool
	PrincipalDID string
	ActorDID     string
}

type ChannelRootOp string

const (
	RootOpRevokePrincipalChannel ChannelRootOp = "revoke_principal_channel"
	RootOpRemovePrincipalKey     ChannelRootOp = "remove_principal_key"
	RootOpAddOrRemoveDelegateKey ChannelRootOp = "add_or_remove_delegate_key"
)

type ScopedEncryptionKey struct {
	ID       string `json:"id"`
	Alg      string `json:"alg"`
	Role     string `json:"role,omitempty"`
	Retiring bool   `json:"retiring,omitempty"`
}

type AnchorAttestation struct {
	AnchorDID   string `json:"anchor_did"`
	AnchorAlias string `json:"anchor_alias,omitempty"`
	Proof       string `json:"proof"`
}

type ChannelInvitation struct {
	Schema                 string             `json:"schema"`
	InviteNonce            string             `json:"invite_nonce"`
	InviterChannelDID      string             `json:"inviter_channel_did"`
	InviterManifest        EndpointManifest   `json:"inviter_manifest"`
	Kind                   ChannelKind        `json:"kind"`
	PrivacyTier            PrivacyTier        `json:"privacy_tier"`
	ExpiresAt              int64              `json:"expires_at"`
	MaxUses                int                `json:"max_uses"`
	RequiresVerifiedAnchor bool               `json:"requires_verified_anchor"`
	AnchorAttestation      *AnchorAttestation `json:"anchor_attestation,omitempty"`
	RequiresEndorsement    bool               `json:"requires_endorsement"`
	EndorserChannelID      string             `json:"endorser_channel_id,omitempty"`
	RequireOID4VP          bool               `json:"require_oid4vp,omitempty"`
	AcceptedVCTypes        []string           `json:"accepted_vc_types,omitempty"`
	Proof                  string             `json:"proof"`
}

type ChannelDelegationGrant struct {
	Schema                string `json:"schema"`
	PrincipalDID          string `json:"principal_did"`
	ActorDID              string `json:"actor_did"`
	AllowedTargetAnchor   string `json:"allowed_target_anchor"`
	AllowChannelEstablish bool   `json:"allow_channel_establish"`
	ValidFrom             int64  `json:"valid_from"`
	ValidUntil            int64  `json:"valid_until"`
	Proof                 string `json:"proof"`
}

type ChannelKnockRequest struct {
	Schema              string                  `json:"schema"`
	KnockID             string                  `json:"knock_id"`
	InitiatorDID        string                  `json:"initiator_did"`
	InitiatorChannelDID string                  `json:"initiator_channel_did"`
	InitiatorManifest   EndpointManifest        `json:"initiator_manifest"`
	TargetAnchorDID     string                  `json:"target_anchor_did"`
	IsSensitive         bool                    `json:"is_sensitive"`
	CreatedAt           int64                   `json:"created_at"`
	DelegationGrant     *ChannelDelegationGrant `json:"delegation_grant,omitempty"`
	Proof               string                  `json:"proof"`
}

type ChannelKnockUpgradeResponse struct {
	Schema              string           `json:"schema"`
	KnockID             string           `json:"knock_id"`
	ResponderDID        string           `json:"responder_did"`
	ResponderChannelDID string           `json:"responder_channel_did"`
	ResponderManifest   EndpointManifest `json:"responder_manifest"`
	BoundInitiatorDID   string           `json:"bound_initiator_did"`
	IssuedAt            int64            `json:"issued_at"`
	Proof               string           `json:"proof"`
}

type ChannelEntry struct {
	ChannelID     string                 `json:"channel_id"`
	ContactID     string                 `json:"contact_id"`
	DID           string                 `json:"did"`
	Bucket        string                 `json:"bucket"`
	Kind          ChannelKind            `json:"kind"`
	Establishment EstablishmentPrimitive `json:"establishment"`
	Status        ChannelStatus          `json:"status"`
	PrivacyTier   PrivacyTier            `json:"privacy_tier"`
	KeyScope      KeyScope               `json:"key_scope"`
	CreatedAt     int64                  `json:"created_at"`
	UpdatedAt     int64                  `json:"updated_at"`
	RevokedAt     *int64                 `json:"revoked_at,omitempty"`
}

type PushBinding struct {
	Bucket   string
	Endpoint string
}

var (
	ErrInviteExpired           = errors.New("social_graph: invitation expired")
	ErrInviteMaxUsesExceeded   = errors.New("social_graph: invitation max uses exceeded")
	ErrUnverifiedAnchorTrust   = errors.New("social_graph: anchor trust must not be self_asserted")
	ErrInactiveEndorserChannel = errors.New("social_graph: endorser channel is not active")
	ErrSensitiveKnockUnverified = errors.New("social_graph: sensitive knock rejected for unverified target")
	ErrKnockSessionMismatch    = errors.New("social_graph: knock session or initiator mismatch")
	ErrDelegationRejected      = errors.New("social_graph: delegation grant rejected")
	ErrDelegateForbiddenRootOp = errors.New("social_graph: delegate cannot perform root-only channel op")
	ErrDuplicateActiveBucket   = errors.New("social_graph: pairwise bucket already bound to another active channel")
)

func randomHex16() (string, error) {
	buf := make([]byte, 16)
	if _, err := rand.Read(buf); err != nil {
		return "", err
	}
	return hex.EncodeToString(buf), nil
}

func canonicalInviteBytes(inv *ChannelInvitation) ([]byte, error) {
	type payload struct {
		Schema                 string      `json:"schema"`
		InviteNonce            string      `json:"invite_nonce"`
		InviterChannelDID      string      `json:"inviter_channel_did"`
		InviterManifestSeq     int64       `json:"inviter_manifest_seq"`
		InviterManifestProof   string      `json:"inviter_manifest_proof"`
		Kind                   ChannelKind `json:"kind"`
		PrivacyTier            PrivacyTier `json:"privacy_tier"`
		ExpiresAt              int64       `json:"expires_at"`
		MaxUses                int         `json:"max_uses"`
		RequiresVerifiedAnchor bool        `json:"requires_verified_anchor"`
		RequiresEndorsement    bool        `json:"requires_endorsement"`
		EndorserChannelID      string      `json:"endorser_channel_id"`
		RequireOID4VP          bool        `json:"require_oid4vp"`
		AcceptedVCTypes        []string    `json:"accepted_vc_types"`
	}
	vcTypes := inv.AcceptedVCTypes
	if vcTypes == nil {
		vcTypes = []string{}
	}
	return json.Marshal(payload{
		Schema:                 inv.Schema,
		InviteNonce:            inv.InviteNonce,
		InviterChannelDID:      inv.InviterChannelDID,
		InviterManifestSeq:     inv.InviterManifest.Seq,
		InviterManifestProof:   inv.InviterManifest.Proof,
		Kind:                   inv.Kind,
		PrivacyTier:            inv.PrivacyTier,
		ExpiresAt:              inv.ExpiresAt,
		MaxUses:                inv.MaxUses,
		RequiresVerifiedAnchor: inv.RequiresVerifiedAnchor,
		RequiresEndorsement:    inv.RequiresEndorsement,
		EndorserChannelID:      inv.EndorserChannelID,
		RequireOID4VP:          inv.RequireOID4VP,
		AcceptedVCTypes:        vcTypes,
	})
}

func canonicalAnchorBindingBytes(inv *ChannelInvitation, anchorDID string) ([]byte, error) {
	type payload struct {
		Schema            string `json:"schema"`
		AnchorDID         string `json:"anchor_did"`
		InviteNonce       string `json:"invite_nonce"`
		InviterChannelDID string `json:"inviter_channel_did"`
		ExpiresAt         int64  `json:"expires_at"`
		MaxUses           int    `json:"max_uses"`
	}
	return json.Marshal(payload{
		Schema:            "sorane.delivery.channel.invite.anchor.v1",
		AnchorDID:         anchorDID,
		InviteNonce:       inv.InviteNonce,
		InviterChannelDID: inv.InviterChannelDID,
		ExpiresAt:         inv.ExpiresAt,
		MaxUses:           inv.MaxUses,
	})
}

func canonicalDelegationBytes(g *ChannelDelegationGrant) ([]byte, error) {
	type payload struct {
		Schema                string `json:"schema"`
		PrincipalDID          string `json:"principal_did"`
		ActorDID              string `json:"actor_did"`
		AllowedTargetAnchor   string `json:"allowed_target_anchor"`
		AllowChannelEstablish bool   `json:"allow_channel_establish"`
		ValidFrom             int64  `json:"valid_from"`
		ValidUntil            int64  `json:"valid_until"`
	}
	return json.Marshal(payload{
		Schema:                g.Schema,
		PrincipalDID:          g.PrincipalDID,
		ActorDID:              g.ActorDID,
		AllowedTargetAnchor:   g.AllowedTargetAnchor,
		AllowChannelEstablish: g.AllowChannelEstablish,
		ValidFrom:             g.ValidFrom,
		ValidUntil:            g.ValidUntil,
	})
}

func canonicalKnockBytes(req *ChannelKnockRequest) ([]byte, error) {
	type payload struct {
		Schema                 string `json:"schema"`
		KnockID                string `json:"knock_id"`
		InitiatorDID           string `json:"initiator_did"`
		InitiatorChannelDID    string `json:"initiator_channel_did"`
		InitiatorManifestProof string `json:"initiator_manifest_proof"`
		TargetAnchorDID        string `json:"target_anchor_did"`
		IsSensitive            bool   `json:"is_sensitive"`
		CreatedAt              int64  `json:"created_at"`
		DelegationProof        string `json:"delegation_proof"`
	}
	delProof := ""
	if req.DelegationGrant != nil {
		delProof = req.DelegationGrant.Proof
	}
	return json.Marshal(payload{
		Schema:                 req.Schema,
		KnockID:                req.KnockID,
		InitiatorDID:           req.InitiatorDID,
		InitiatorChannelDID:    req.InitiatorChannelDID,
		InitiatorManifestProof: req.InitiatorManifest.Proof,
		TargetAnchorDID:        req.TargetAnchorDID,
		IsSensitive:            req.IsSensitive,
		CreatedAt:              req.CreatedAt,
		DelegationProof:        delProof,
	})
}

func canonicalUpgradeBytes(resp *ChannelKnockUpgradeResponse) ([]byte, error) {
	type payload struct {
		Schema                 string `json:"schema"`
		KnockID                string `json:"knock_id"`
		ResponderDID           string `json:"responder_did"`
		ResponderChannelDID    string `json:"responder_channel_did"`
		ResponderManifestProof string `json:"responder_manifest_proof"`
		BoundInitiatorDID      string `json:"bound_initiator_did"`
		IssuedAt               int64  `json:"issued_at"`
	}
	return json.Marshal(payload{
		Schema:                 resp.Schema,
		KnockID:                resp.KnockID,
		ResponderDID:           resp.ResponderDID,
		ResponderChannelDID:    resp.ResponderChannelDID,
		ResponderManifestProof: resp.ResponderManifest.Proof,
		BoundInitiatorDID:      resp.BoundInitiatorDID,
		IssuedAt:               resp.IssuedAt,
	})
}

type CreatedInvitation struct {
	Invitation ChannelInvitation
	SigningKey *ES256SigningKey
	Bucket     string
}

func CreateChannelInvitation(
	relays []RelayEndpoint,
	kind ChannelKind,
	tier PrivacyTier,
	ttlSec int64,
	maxUses int,
	nowSec int64,
	anchorSigner *ES256SigningKey,
	anchorAlias string,
	endorserChannelID string,
) (*CreatedInvitation, error) {
	if maxUses < 1 {
		maxUses = 1
	}
	if ttlSec < 1 {
		ttlSec = 3600
	}
	signKey, err := GenerateES256SigningKey()
	if err != nil {
		return nil, err
	}
	encKey, err := GenerateXWingEncryptionKey("#enc-1")
	if err != nil {
		return nil, err
	}
	mk, err := encKey.ManifestEntry()
	if err != nil {
		return nil, err
	}
	bucket, err := signKey.KeyHash()
	if err != nil {
		return nil, err
	}
	manifest, err := SignManifest(EndpointManifest{
		Schema:         ManifestSchemaV2,
		SubjectDID:     signKey.DID,
		Seq:            1,
		UpdatedAt:      nowSec,
		ExpiresAt:      nowSec + max(ttlSec, 60),
		EncryptionKeys: []ManifestEncryptionKey{mk},
		Relays:         relays,
	}, signKey)
	if err != nil {
		return nil, err
	}
	nonce, err := randomHex16()
	if err != nil {
		return nil, err
	}
	inv := ChannelInvitation{
		Schema:                 "sorane.delivery.channel.invite.v1",
		InviteNonce:            nonce,
		InviterChannelDID:      signKey.DID,
		InviterManifest:        *manifest,
		Kind:                   kind,
		PrivacyTier:            tier,
		ExpiresAt:              nowSec + ttlSec,
		MaxUses:                maxUses,
		RequiresVerifiedAnchor: anchorSigner != nil,
		RequiresEndorsement:    endorserChannelID != "",
		EndorserChannelID:      endorserChannelID,
	}
	if anchorSigner != nil {
		ab, err := canonicalAnchorBindingBytes(&inv, anchorSigner.DID)
		if err != nil {
			return nil, err
		}
		sig, err := SignCOSE1(ab, anchorSigner, anchorSigner.DID+"#root", nil, nil)
		if err != nil {
			return nil, err
		}
		inv.AnchorAttestation = &AnchorAttestation{
			AnchorDID:   anchorSigner.DID,
			AnchorAlias: anchorAlias,
			Proof:       b64url.EncodeToString(sig),
		}
	}
	ib, err := canonicalInviteBytes(&inv)
	if err != nil {
		return nil, err
	}
	sig, err := SignCOSE1(ib, signKey, signKey.DID+"#root", nil, nil)
	if err != nil {
		return nil, err
	}
	inv.Proof = b64url.EncodeToString(sig)
	return &CreatedInvitation{Invitation: inv, SigningKey: signKey, Bucket: bucket}, nil
}

func VerifyChannelInvitation(
	inv *ChannelInvitation,
	nowSec int64,
	usedCount int,
	anchorTrust SocialTrustLevel,
	graph *ContactGraphStore,
) error {
	if nowSec > inv.ExpiresAt {
		return ErrInviteExpired
	}
	if usedCount >= inv.MaxUses {
		return ErrInviteMaxUsesExceeded
	}
	if inv.InviterManifest.SubjectDID != inv.InviterChannelDID {
		return fmt.Errorf("social_graph: manifest subject_did mismatch")
	}
	if err := VerifySignedManifest(&inv.InviterManifest, nowSec); err != nil {
		return err
	}
	pub, err := PublicJWKFromDidJWK(inv.InviterChannelDID)
	if err != nil {
		return err
	}
	sigBytes, err := b64url.DecodeString(inv.Proof)
	if err != nil {
		return err
	}
	v, err := VerifyCOSE1(sigBytes, pub, nil)
	if err != nil {
		return err
	}
	expected, err := canonicalInviteBytes(inv)
	if err != nil {
		return err
	}
	if !bytes.Equal(v.Payload, expected) {
		return fmt.Errorf("social_graph: invite payload mismatch")
	}
	if inv.RequiresVerifiedAnchor {
		if inv.AnchorAttestation == nil {
			return ErrUnverifiedAnchorTrust
		}
		if anchorTrust == "" || anchorTrust == SocialTrustSelfAsserted {
			return ErrUnverifiedAnchorTrust
		}
		aPub, err := PublicJWKFromDidJWK(inv.AnchorAttestation.AnchorDID)
		if err != nil {
			return err
		}
		aSig, err := b64url.DecodeString(inv.AnchorAttestation.Proof)
		if err != nil {
			return err
		}
		av, err := VerifyCOSE1(aSig, aPub, nil)
		if err != nil {
			return err
		}
		aExp, err := canonicalAnchorBindingBytes(inv, inv.AnchorAttestation.AnchorDID)
		if err != nil {
			return err
		}
		if !bytes.Equal(av.Payload, aExp) {
			return fmt.Errorf("social_graph: anchor payload mismatch")
		}
	}
	if inv.RequiresEndorsement {
		if graph == nil || inv.EndorserChannelID == "" || !graph.HasActiveChannel(inv.EndorserChannelID) {
			return ErrInactiveEndorserChannel
		}
	}
	return nil
}

func CreateChannelDelegationGrant(
	principal *ES256SigningKey,
	actorDID, allowedTargetAnchor string,
	allowEstablish bool,
	validFrom, validUntil int64,
) (*ChannelDelegationGrant, error) {
	g := &ChannelDelegationGrant{
		Schema:                "sorane.delivery.channel.delegation.v1",
		PrincipalDID:          principal.DID,
		ActorDID:              actorDID,
		AllowedTargetAnchor:   allowedTargetAnchor,
		AllowChannelEstablish: allowEstablish,
		ValidFrom:             validFrom,
		ValidUntil:            validUntil,
	}
	raw, err := canonicalDelegationBytes(g)
	if err != nil {
		return nil, err
	}
	sig, err := SignCOSE1(raw, principal, principal.DID+"#root", nil, nil)
	if err != nil {
		return nil, err
	}
	g.Proof = b64url.EncodeToString(sig)
	return g, nil
}

func VerifyChannelDelegationGrant(g *ChannelDelegationGrant, actorDID, targetAnchor string, nowSec int64) error {
	if !g.AllowChannelEstablish || g.ActorDID != actorDID || g.AllowedTargetAnchor != targetAnchor {
		return ErrDelegationRejected
	}
	if nowSec < g.ValidFrom || nowSec >= g.ValidUntil {
		return ErrDelegationRejected
	}
	pub, err := PublicJWKFromDidJWK(g.PrincipalDID)
	if err != nil {
		return ErrDelegationRejected
	}
	sig, err := b64url.DecodeString(g.Proof)
	if err != nil {
		return ErrDelegationRejected
	}
	v, err := VerifyCOSE1(sig, pub, nil)
	if err != nil {
		return ErrDelegationRejected
	}
	exp, err := canonicalDelegationBytes(g)
	if err != nil || !bytes.Equal(v.Payload, exp) {
		return ErrDelegationRejected
	}
	return nil
}

func CreateKnockRequest(
	initiator *ES256SigningKey,
	initiatorChannelDID string,
	initiatorManifest EndpointManifest,
	targetAnchorDID string,
	isSensitive bool,
	nowSec int64,
	grant *ChannelDelegationGrant,
) (*ChannelKnockRequest, error) {
	kid, err := randomHex16()
	if err != nil {
		return nil, err
	}
	req := &ChannelKnockRequest{
		Schema:              "sorane.delivery.channel.knock.v1",
		KnockID:             kid,
		InitiatorDID:        initiator.DID,
		InitiatorChannelDID: initiatorChannelDID,
		InitiatorManifest:   initiatorManifest,
		TargetAnchorDID:     targetAnchorDID,
		IsSensitive:         isSensitive,
		CreatedAt:           nowSec,
		DelegationGrant:     grant,
	}
	raw, err := canonicalKnockBytes(req)
	if err != nil {
		return nil, err
	}
	sig, err := SignCOSE1(raw, initiator, initiator.DID+"#root", nil, nil)
	if err != nil {
		return nil, err
	}
	req.Proof = b64url.EncodeToString(sig)
	return req, nil
}

func CreateKnockUpgradeResponse(
	knockID string,
	responder *ES256SigningKey,
	responderChannelDID string,
	responderManifest EndpointManifest,
	boundInitiatorDID string,
	nowSec int64,
) (*ChannelKnockUpgradeResponse, error) {
	resp := &ChannelKnockUpgradeResponse{
		Schema:              "sorane.delivery.channel.upgrade.v1",
		KnockID:             knockID,
		ResponderDID:        responder.DID,
		ResponderChannelDID: responderChannelDID,
		ResponderManifest:   responderManifest,
		BoundInitiatorDID:   boundInitiatorDID,
		IssuedAt:            nowSec,
	}
	raw, err := canonicalUpgradeBytes(resp)
	if err != nil {
		return nil, err
	}
	sig, err := SignCOSE1(raw, responder, responder.DID+"#root", nil, nil)
	if err != nil {
		return nil, err
	}
	resp.Proof = b64url.EncodeToString(sig)
	return resp, nil
}

func VerifyKnockUpgrade(
	req *ChannelKnockRequest,
	resp *ChannelKnockUpgradeResponse,
	targetTrust SocialTrustLevel,
	policyPassed bool,
	nowSec int64,
) error {
	if !policyPassed {
		return fmt.Errorf("social_graph: submission policy rejected")
	}
	if req.IsSensitive && (targetTrust == "" || targetTrust == SocialTrustSelfAsserted) {
		return ErrSensitiveKnockUnverified
	}
	if req.KnockID != resp.KnockID || req.InitiatorDID != resp.BoundInitiatorDID {
		return ErrKnockSessionMismatch
	}
	initPub, err := PublicJWKFromDidJWK(req.InitiatorDID)
	if err != nil {
		return err
	}
	initSig, err := b64url.DecodeString(req.Proof)
	if err != nil {
		return err
	}
	iv, err := VerifyCOSE1(initSig, initPub, nil)
	if err != nil {
		return err
	}
	iExp, err := canonicalKnockBytes(req)
	if err != nil || !bytes.Equal(iv.Payload, iExp) {
		return fmt.Errorf("social_graph: knock payload mismatch")
	}
	respPub, err := PublicJWKFromDidJWK(resp.ResponderDID)
	if err != nil {
		return err
	}
	respSig, err := b64url.DecodeString(resp.Proof)
	if err != nil {
		return err
	}
	rv, err := VerifyCOSE1(respSig, respPub, nil)
	if err != nil {
		return err
	}
	rExp, err := canonicalUpgradeBytes(resp)
	if err != nil || !bytes.Equal(rv.Payload, rExp) {
		return fmt.Errorf("social_graph: upgrade payload mismatch")
	}
	if req.DelegationGrant != nil {
		return VerifyChannelDelegationGrant(req.DelegationGrant, req.InitiatorDID, req.TargetAnchorDID, nowSec)
	}
	return nil
}

func TrustFromEndorsementOnly(_ SocialTrustLevel) SocialTrustLevel {
	return SocialTrustSelfAsserted
}

func SelectScopedWrapKeys(scope KeyScope, keys []ScopedEncryptionKey) []ScopedEncryptionKey {
	out := make([]ScopedEncryptionKey, 0, len(keys))
	for _, k := range keys {
		if k.Retiring {
			continue
		}
		if scope.Kind == "role_restricted" {
			if !slices.Contains(scope.AllowedRoles, k.Role) {
				continue
			}
		}
		out = append(out, k)
	}
	return out
}

func RetireDelegateKey(keys []ScopedEncryptionKey, delegateKID string) []ScopedEncryptionKey {
	out := make([]ScopedEncryptionKey, len(keys))
	copy(out, keys)
	for i := range out {
		if out[i].ID == delegateKID {
			out[i].Retiring = true
		}
	}
	return out
}

func CanRegisterPushSubscription(existing []PushBinding, ch ChannelEntry, endpoint string) bool {
	if ch.PrivacyTier == PrivacyTierStandard {
		return true
	}
	for _, b := range existing {
		if b.Endpoint == endpoint && b.Bucket != ch.Bucket {
			return false
		}
	}
	return true
}

func AuthorizeChannelRootOp(actor ChannelActor, _ ChannelRootOp) bool {
	return !actor.IsDelegate
}

func ChannelStatusRank(status ChannelStatus) int {
	switch status {
	case ChannelStatusInvited:
		return 0
	case ChannelStatusPendingVerification:
		return 1
	case ChannelStatusActive:
		return 2
	case ChannelStatusMuted:
		return 3
	case ChannelStatusArchived:
		return 4
	case ChannelStatusRevoked:
		return 5
	default:
		return 0
	}
}

func ChannelStatusJoin(a, b ChannelStatus) ChannelStatus {
	if ChannelStatusRank(b) > ChannelStatusRank(a) {
		return b
	}
	return a
}

func CanAcceptDelivery(status ChannelStatus) bool {
	return status == ChannelStatusActive || status == ChannelStatusMuted
}

type ContactGraphStore struct {
	channels map[string]ChannelEntry
}

func NewContactGraphStore() *ContactGraphStore {
	return &ContactGraphStore{channels: make(map[string]ChannelEntry)}
}

func (s *ContactGraphStore) AddChannel(ch ChannelEntry) error {
	for _, existing := range s.channels {
		if existing.ChannelID != ch.ChannelID &&
			existing.Bucket == ch.Bucket &&
			CanAcceptDelivery(existing.Status) &&
			CanAcceptDelivery(ch.Status) {
			return ErrDuplicateActiveBucket
		}
	}
	s.channels[ch.ChannelID] = ch
	return nil
}

func (s *ContactGraphStore) GetChannel(channelID string) (ChannelEntry, bool) {
	ch, ok := s.channels[channelID]
	return ch, ok
}

func (s *ContactGraphStore) HasActiveChannel(channelID string) bool {
	ch, ok := s.channels[channelID]
	return ok && ch.Status == ChannelStatusActive
}

func (s *ContactGraphStore) RevokeChannel(channelID string, actor ChannelActor, nowMs int64) error {
	if !AuthorizeChannelRootOp(actor, RootOpRevokePrincipalChannel) {
		return ErrDelegateForbiddenRootOp
	}
	ch, ok := s.channels[channelID]
	if !ok {
		return fmt.Errorf("social_graph: channel not found")
	}
	ch.Status = ChannelStatusRevoked
	ch.RevokedAt = &nowMs
	ch.UpdatedAt = nowMs
	s.channels[channelID] = ch
	return nil
}

func (s *ContactGraphStore) MergeFrom(remote *ContactGraphStore) {
	for cid, rch := range remote.channels {
		local, ok := s.channels[cid]
		if !ok {
			s.channels[cid] = rch
			continue
		}
		mergedStatus := ChannelStatusJoin(local.Status, rch.Status)
		mergedUpdated := max(local.UpdatedAt, rch.UpdatedAt)
		var mergedRevoked *int64
		if mergedStatus == ChannelStatusRevoked {
			if local.RevokedAt != nil {
				mergedRevoked = local.RevokedAt
			} else if rch.RevokedAt != nil {
				mergedRevoked = rch.RevokedAt
			} else {
				ts := mergedUpdated
				mergedRevoked = &ts
			}
		}
		winner := local
		if rch.UpdatedAt > local.UpdatedAt {
			winner = rch
		}
		winner.Status = mergedStatus
		winner.UpdatedAt = mergedUpdated
		winner.RevokedAt = mergedRevoked
		s.channels[cid] = winner
	}
}
