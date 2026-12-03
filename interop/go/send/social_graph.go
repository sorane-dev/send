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
	"time"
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

// ChannelStatus is a monotonic 5-state lifecycle (muted is tracked orthogonally via LWW MuteState).
type ChannelStatus string

const (
	ChannelStatusInvited             ChannelStatus = "invited"
	ChannelStatusPendingVerification ChannelStatus = "pending_verification"
	ChannelStatusActive              ChannelStatus = "active"
	ChannelStatusArchived            ChannelStatus = "archived"
	ChannelStatusRevoked             ChannelStatus = "revoked"
)

// MuteState is an orthogonal Last-Write-Wins mute flag decoupled from monotonic ChannelStatus.
type MuteState struct {
	Muted     bool  `json:"muted"`
	UpdatedAt int64 `json:"updated_at"`
}

type SocialTrustLevel string

const (
	SocialTrustSelfAsserted SocialTrustLevel = "self_asserted"
	SocialTrustIdpVerified  SocialTrustLevel = "idp_verified"
	SocialTrustVcAttested   SocialTrustLevel = "vc_attested"
)

const DelegationScopeChannelEstablish = "channel:establish"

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

type EncryptionKeyRoleSpec struct {
	ID   string
	Role string
}

type AnchorAttestation struct {
	AnchorDID   string `json:"anchor_did"`
	AnchorAlias string `json:"anchor_alias,omitempty"`
	Proof       string `json:"proof"`
}

type EndorsementAttestation struct {
	EndorserDID       string `json:"endorser_did"`
	EndorserChannelID string `json:"endorser_channel_id"`
	Proof             string `json:"proof"`
}

type ChannelInvitation struct {
	Schema                 string                  `json:"schema"`
	InviteNonce            string                  `json:"invite_nonce"`
	InviterChannelDID      string                  `json:"inviter_channel_did"`
	InviterManifest        EndpointManifest        `json:"inviter_manifest"`
	Kind                   ChannelKind             `json:"kind"`
	PrivacyTier            PrivacyTier             `json:"privacy_tier"`
	ExpiresAt              int64                   `json:"expires_at"`
	MaxUses                int                     `json:"max_uses"`
	RequiresVerifiedAnchor bool                    `json:"requires_verified_anchor"`
	AnchorAttestation      *AnchorAttestation      `json:"anchor_attestation,omitempty"`
	RequiresEndorsement    bool                    `json:"requires_endorsement"`
	EndorserChannelID      string                  `json:"endorser_channel_id,omitempty"`
	EndorsementAttestation *EndorsementAttestation `json:"endorsement_attestation,omitempty"`
	RequireOID4VP          bool                    `json:"require_oid4vp,omitempty"`
	AcceptedVCTypes        []string                `json:"accepted_vc_types,omitempty"`
	Proof                  string                  `json:"proof"`
}

// ChannelInviteUpgradeResponse upgrades a multi-use (max_uses > 1) rendezvous invite to a distinct Pairwise channel.
type ChannelInviteUpgradeResponse struct {
	Schema              string           `json:"schema"`
	InviteNonce         string           `json:"invite_nonce"`
	InviterChannelDID   string           `json:"inviter_channel_did"`
	UpgradedChannelDID  string           `json:"upgraded_channel_did"`
	UpgradedManifest    EndpointManifest `json:"upgraded_manifest"`
	ResponderChannelDID string           `json:"responder_channel_did"`
	IssuedAt            int64            `json:"issued_at"`
	Proof               string           `json:"proof"`
}

// ProxyDelegationConstraints mirrors Profile E DelegationConstraints (target anchor subset).
type ProxyDelegationConstraints struct {
	AllowedTargetAnchors []string `json:"allowed_target_anchors,omitempty"`
}

// ProxyDelegationSubject mirrors Profile E AgentDelegationSubject.
type ProxyDelegationSubject struct {
	ID           string                      `json:"id"`
	PrincipalDID string                      `json:"principal_did"`
	SigningKeyID string                      `json:"signing_key_id"`
	ActorType    string                      `json:"actor_type"`
	AgentLabel   string                      `json:"agent_label"`
	Scopes       []string                    `json:"scopes"`
	Constraints  *ProxyDelegationConstraints `json:"constraints,omitempty"`
}

// ProxyChannelDelegationVC uses the unified Profile E AgentDelegationCredential wire format.
type ProxyChannelDelegationVC struct {
	Context           []string               `json:"@context"`
	ID                string                 `json:"id,omitempty"`
	Type              []string               `json:"type"`
	Issuer            string                 `json:"issuer"`
	ValidFrom         string                 `json:"validFrom"`
	ValidUntil        string                 `json:"validUntil"`
	CredentialSubject ProxyDelegationSubject `json:"credentialSubject"`
	Proof             ReceiptProof           `json:"proof"`
}

type ChannelKnockRequest struct {
	Schema              string                    `json:"schema"`
	KnockID             string                    `json:"knock_id"`
	InitiatorDID        string                    `json:"initiator_did"`
	InitiatorChannelDID string                    `json:"initiator_channel_did"`
	InitiatorManifest   EndpointManifest          `json:"initiator_manifest"`
	TargetAnchorDID     string                    `json:"target_anchor_did"`
	IsSensitive         bool                      `json:"is_sensitive"`
	CreatedAt           int64                     `json:"created_at"`
	DelegationVC        *ProxyChannelDelegationVC `json:"delegation_vc,omitempty"`
	Proof               string                    `json:"proof"`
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
	PeerDID       string                 `json:"peer_did,omitempty"`
	Kind          ChannelKind            `json:"kind"`
	Establishment EstablishmentPrimitive `json:"establishment"`
	Status        ChannelStatus          `json:"status"`
	Mute          MuteState              `json:"mute"`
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
	ErrInviteExpired                = errors.New("social_graph: invitation expired")
	ErrInviteMaxUsesExceeded        = errors.New("social_graph: invitation max uses exceeded")
	ErrUnverifiedAnchorTrust        = errors.New("social_graph: anchor trust must not be self_asserted")
	ErrInactiveEndorserChannel      = errors.New("social_graph: endorser channel is not active")
	ErrEndorserAttestationInvalid   = errors.New("social_graph: endorsement attestation missing or invalid")
	ErrMultiUseUpgradeSameChannel   = errors.New("social_graph: multi-use invite upgrade must allocate a distinct pairwise channel")
	ErrMultiUseUpgradeMismatch      = errors.New("social_graph: multi-use invite upgrade mismatch")
	ErrSensitiveKnockUnverified     = errors.New("social_graph: sensitive knock rejected for unverified target")
	ErrResponderTargetAnchorMismatch = errors.New("social_graph: responder_did does not match target_anchor_did")
	ErrKnockSessionMismatch         = errors.New("social_graph: knock session or initiator mismatch")
	ErrDelegationRejected           = errors.New("social_graph: delegation credential rejected")
	ErrMissingPrincipalEncKey       = errors.New("social_graph: proxy channel manifest missing active role=\"principal\" encryption key")
	ErrDelegateForbiddenRootOp      = errors.New("social_graph: delegate cannot perform root-only channel op")
	ErrDuplicateActiveBucket        = errors.New("social_graph: pairwise bucket already bound to another active channel")
)

func randomHex16() (string, error) {
	buf := make([]byte, 16)
	if _, err := rand.Read(buf); err != nil {
		return "", err
	}
	return hex.EncodeToString(buf), nil
}

func canonicalSortedJSON(v any) ([]byte, error) {
	raw, err := json.Marshal(v)
	if err != nil {
		return nil, err
	}
	var normalized any
	if err := json.Unmarshal(raw, &normalized); err != nil {
		return nil, err
	}
	return json.Marshal(normalized)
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

func canonicalEndorsementBindingBytes(inv *ChannelInvitation, endorserDID, endorserChannelID string) ([]byte, error) {
	type payload struct {
		Schema            string `json:"schema"`
		EndorserDID       string `json:"endorser_did"`
		EndorserChannelID string `json:"endorser_channel_id"`
		InviteNonce       string `json:"invite_nonce"`
		InviterChannelDID string `json:"inviter_channel_did"`
		ExpiresAt         int64  `json:"expires_at"`
	}
	return json.Marshal(payload{
		Schema:            "sorane.delivery.channel.invite.endorsement.v1",
		EndorserDID:       endorserDID,
		EndorserChannelID: endorserChannelID,
		InviteNonce:       inv.InviteNonce,
		InviterChannelDID: inv.InviterChannelDID,
		ExpiresAt:         inv.ExpiresAt,
	})
}

func canonicalMultiUseUpgradeBytes(upg *ChannelInviteUpgradeResponse) ([]byte, error) {
	type payload struct {
		Schema                string `json:"schema"`
		InviteNonce           string `json:"invite_nonce"`
		InviterChannelDID     string `json:"inviter_channel_did"`
		UpgradedChannelDID    string `json:"upgraded_channel_did"`
		UpgradedManifestProof string `json:"upgraded_manifest_proof"`
		ResponderChannelDID   string `json:"responder_channel_did"`
		IssuedAt              int64  `json:"issued_at"`
	}
	return json.Marshal(payload{
		Schema:                upg.Schema,
		InviteNonce:           upg.InviteNonce,
		InviterChannelDID:     upg.InviterChannelDID,
		UpgradedChannelDID:    upg.UpgradedChannelDID,
		UpgradedManifestProof: upg.UpgradedManifest.Proof,
		ResponderChannelDID:   upg.ResponderChannelDID,
		IssuedAt:              upg.IssuedAt,
	})
}

func canonicalProxyDelegationVCBytes(vc *ProxyChannelDelegationVC) ([]byte, error) {
	unsigned := map[string]any{
		"@context":          vc.Context,
		"type":              vc.Type,
		"issuer":            vc.Issuer,
		"validFrom":         vc.ValidFrom,
		"validUntil":        vc.ValidUntil,
		"credentialSubject": vc.CredentialSubject,
	}
	if vc.ID != "" {
		unsigned["id"] = vc.ID
	}
	return canonicalSortedJSON(unsigned)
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
	if req.DelegationVC != nil {
		delProof = req.DelegationVC.Proof.ProofValue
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
	endorserSigner *ES256SigningKey,
	endorserChannelID string,
	encryptionKeyRoles []EncryptionKeyRoleSpec,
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
	var encKeys []ManifestEncryptionKey
	if len(encryptionKeyRoles) > 0 {
		encKeys = make([]ManifestEncryptionKey, 0, len(encryptionKeyRoles))
		for _, spec := range encryptionKeyRoles {
			ek, err := GenerateXWingEncryptionKey(spec.ID)
			if err != nil {
				return nil, err
			}
			mk, err := ek.ManifestEntry()
			if err != nil {
				return nil, err
			}
			mk.Status = "active"
			mk.Role = spec.Role
			encKeys = append(encKeys, mk)
		}
	} else {
		ek, err := GenerateXWingEncryptionKey("#enc-1")
		if err != nil {
			return nil, err
		}
		mk, err := ek.ManifestEntry()
		if err != nil {
			return nil, err
		}
		mk.Status = "active"
		encKeys = []ManifestEncryptionKey{mk}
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
		EncryptionKeys: encKeys,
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
		RequiresEndorsement:    endorserSigner != nil && endorserChannelID != "",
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
	if endorserSigner != nil && endorserChannelID != "" {
		eb, err := canonicalEndorsementBindingBytes(&inv, endorserSigner.DID, endorserChannelID)
		if err != nil {
			return nil, err
		}
		sig, err := SignCOSE1(eb, endorserSigner, endorserSigner.DID+"#root", nil, nil)
		if err != nil {
			return nil, err
		}
		inv.EndorsementAttestation = &EndorsementAttestation{
			EndorserDID:       endorserSigner.DID,
			EndorserChannelID: endorserChannelID,
			Proof:             b64url.EncodeToString(sig),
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
		if inv.EndorsementAttestation == nil || inv.EndorserChannelID == "" {
			return ErrEndorserAttestationInvalid
		}
		if inv.EndorsementAttestation.EndorserChannelID != inv.EndorserChannelID {
			return ErrEndorserAttestationInvalid
		}
		if graph == nil {
			return ErrInactiveEndorserChannel
		}
		introducer, ok := graph.GetChannel(inv.EndorserChannelID)
		if !ok || introducer.Status != ChannelStatusActive {
			return ErrInactiveEndorserChannel
		}
		if introducer.PeerDID != "" && introducer.PeerDID != inv.EndorsementAttestation.EndorserDID {
			return ErrEndorserAttestationInvalid
		}
		ePub, err := PublicJWKFromDidJWK(inv.EndorsementAttestation.EndorserDID)
		if err != nil {
			return ErrEndorserAttestationInvalid
		}
		eSig, err := b64url.DecodeString(inv.EndorsementAttestation.Proof)
		if err != nil {
			return ErrEndorserAttestationInvalid
		}
		ev, err := VerifyCOSE1(eSig, ePub, nil)
		if err != nil {
			return ErrEndorserAttestationInvalid
		}
		eExp, err := canonicalEndorsementBindingBytes(inv, inv.EndorsementAttestation.EndorserDID, inv.EndorserChannelID)
		if err != nil || !bytes.Equal(ev.Payload, eExp) {
			return ErrEndorserAttestationInvalid
		}
	}
	return nil
}

func CreateMultiUseInviteUpgrade(
	inv *ChannelInvitation,
	inviterRendezvousKey *ES256SigningKey,
	upgradedChannelDID string,
	upgradedManifest EndpointManifest,
	responderChannelDID string,
	nowSec int64,
) (*ChannelInviteUpgradeResponse, error) {
	if upgradedChannelDID == inv.InviterChannelDID {
		return nil, ErrMultiUseUpgradeSameChannel
	}
	upg := &ChannelInviteUpgradeResponse{
		Schema:              "sorane.delivery.channel.invite-upgrade.v1",
		InviteNonce:         inv.InviteNonce,
		InviterChannelDID:   inv.InviterChannelDID,
		UpgradedChannelDID:  upgradedChannelDID,
		UpgradedManifest:    upgradedManifest,
		ResponderChannelDID: responderChannelDID,
		IssuedAt:            nowSec,
	}
	raw, err := canonicalMultiUseUpgradeBytes(upg)
	if err != nil {
		return nil, err
	}
	sig, err := SignCOSE1(raw, inviterRendezvousKey, inviterRendezvousKey.DID+"#root", nil, nil)
	if err != nil {
		return nil, err
	}
	upg.Proof = b64url.EncodeToString(sig)
	return upg, nil
}

func VerifyMultiUseInviteUpgrade(inv *ChannelInvitation, upg *ChannelInviteUpgradeResponse, nowSec int64) error {
	if upg.InviteNonce != inv.InviteNonce || upg.InviterChannelDID != inv.InviterChannelDID {
		return ErrMultiUseUpgradeMismatch
	}
	if upg.UpgradedChannelDID == inv.InviterChannelDID {
		return ErrMultiUseUpgradeSameChannel
	}
	if upg.UpgradedManifest.SubjectDID != upg.UpgradedChannelDID {
		return fmt.Errorf("social_graph: upgraded manifest subject_did mismatch")
	}
	if err := VerifySignedManifest(&upg.UpgradedManifest, nowSec); err != nil {
		return err
	}
	pub, err := PublicJWKFromDidJWK(inv.InviterChannelDID)
	if err != nil {
		return err
	}
	sig, err := b64url.DecodeString(upg.Proof)
	if err != nil {
		return err
	}
	v, err := VerifyCOSE1(sig, pub, nil)
	if err != nil {
		return err
	}
	exp, err := canonicalMultiUseUpgradeBytes(upg)
	if err != nil || !bytes.Equal(v.Payload, exp) {
		return fmt.Errorf("social_graph: multi-use invite upgrade payload mismatch")
	}
	return nil
}

func IssueProxyChannelDelegationVC(
	principal *ES256SigningKey,
	actorDID string,
	signingKeyID string,
	agentLabel string,
	allowedTargetAnchors []string,
	scopes []string,
	validFromSec, validUntilSec int64,
) (*ProxyChannelDelegationVC, error) {
	if validUntilSec <= validFromSec {
		return nil, ErrDelegationRejected
	}
	vc := &ProxyChannelDelegationVC{
		Context:    []string{"https://www.w3.org/ns/credentials/v2"},
		Type:       []string{"VerifiableCredential", "AgentDelegationCredential"},
		Issuer:     principal.DID,
		ValidFrom:  time.Unix(validFromSec, 0).UTC().Format(time.RFC3339),
		ValidUntil: time.Unix(validUntilSec, 0).UTC().Format(time.RFC3339),
		CredentialSubject: ProxyDelegationSubject{
			ID:           actorDID,
			PrincipalDID: principal.DID,
			SigningKeyID: signingKeyID,
			ActorType:    "ai_agent",
			AgentLabel:   agentLabel,
			Scopes:       scopes,
			Constraints: &ProxyDelegationConstraints{
				AllowedTargetAnchors: allowedTargetAnchors,
			},
		},
	}
	raw, err := canonicalProxyDelegationVCBytes(vc)
	if err != nil {
		return nil, err
	}
	sig, err := SignCOSE1(raw, principal, principal.DID+"#root", nil, nil)
	if err != nil {
		return nil, err
	}
	vc.Proof = ReceiptProof{
		Type:               "CoseSign1Proof2024",
		VerificationMethod: principal.DID + "#root",
		Created:            time.Unix(validFromSec, 0).UTC().Format(time.RFC3339),
		ProofValue:         b64url.EncodeToString(sig),
	}
	return vc, nil
}

func VerifyProxyChannelDelegation(
	vc *ProxyChannelDelegationVC,
	actorDID, targetAnchor string,
	initiatorManifest *EndpointManifest,
	nowSec int64,
) error {
	if vc == nil {
		return ErrDelegationRejected
	}
	if !slices.Contains(vc.CredentialSubject.Scopes, DelegationScopeChannelEstablish) {
		return ErrDelegationRejected
	}
	if vc.CredentialSubject.ID != actorDID {
		return ErrDelegationRejected
	}
	if vc.CredentialSubject.Constraints == nil || !slices.Contains(vc.CredentialSubject.Constraints.AllowedTargetAnchors, targetAnchor) {
		return ErrDelegationRejected
	}
	vf, err := time.Parse(time.RFC3339, vc.ValidFrom)
	if err != nil {
		return ErrDelegationRejected
	}
	vu, err := time.Parse(time.RFC3339, vc.ValidUntil)
	if err != nil {
		return ErrDelegationRejected
	}
	if nowSec < vf.Unix() || nowSec >= vu.Unix() {
		return ErrDelegationRejected
	}
	pub, err := PublicJWKFromDidJWK(vc.Issuer)
	if err != nil {
		return ErrDelegationRejected
	}
	sig, err := b64url.DecodeString(vc.Proof.ProofValue)
	if err != nil {
		return ErrDelegationRejected
	}
	v, err := VerifyCOSE1(sig, pub, nil)
	if err != nil {
		return ErrDelegationRejected
	}
	exp, err := canonicalProxyDelegationVCBytes(vc)
	if err != nil || !bytes.Equal(v.Payload, exp) {
		return ErrDelegationRejected
	}
	hasActivePrincipalKey := false
	for _, k := range initiatorManifest.EncryptionKeys {
		if k.Role == "principal" && k.Status != "retiring" {
			hasActivePrincipalKey = true
			break
		}
	}
	if !hasActivePrincipalKey {
		return ErrMissingPrincipalEncKey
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
	delegationVC *ProxyChannelDelegationVC,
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
		DelegationVC:        delegationVC,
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
	if resp.ResponderDID != req.TargetAnchorDID {
		return ErrResponderTargetAnchorMismatch
	}
	if req.KnockID != resp.KnockID || req.InitiatorDID != resp.BoundInitiatorDID {
		return ErrKnockSessionMismatch
	}
	if req.InitiatorManifest.SubjectDID != req.InitiatorChannelDID {
		return fmt.Errorf("social_graph: initiator manifest subject_did mismatch")
	}
	if err := VerifySignedManifest(&req.InitiatorManifest, nowSec); err != nil {
		return err
	}
	if resp.ResponderManifest.SubjectDID != resp.ResponderChannelDID {
		return fmt.Errorf("social_graph: responder manifest subject_did mismatch")
	}
	if err := VerifySignedManifest(&resp.ResponderManifest, nowSec); err != nil {
		return err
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
	if req.DelegationVC != nil {
		return VerifyProxyChannelDelegation(req.DelegationVC, req.InitiatorDID, req.TargetAnchorDID, &req.InitiatorManifest, nowSec)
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
	case ChannelStatusArchived:
		return 3
	case ChannelStatusRevoked:
		return 4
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

func MuteJoin(a, b MuteState) MuteState {
	if b.UpdatedAt > a.UpdatedAt {
		return b
	}
	return a
}

func CanAcceptDelivery(status ChannelStatus) bool {
	return status == ChannelStatusActive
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

func (s *ContactGraphStore) SetChannelMuted(channelID string, muted bool, nowMs int64) error {
	ch, ok := s.channels[channelID]
	if !ok {
		return fmt.Errorf("social_graph: channel not found")
	}
	ch.Mute = MuteState{Muted: muted, UpdatedAt: nowMs}
	ch.UpdatedAt = max(ch.UpdatedAt, nowMs)
	s.channels[channelID] = ch
	return nil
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
		mergedMute := MuteJoin(local.Mute, rch.Mute)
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
		winner.Mute = mergedMute
		winner.UpdatedAt = mergedUpdated
		winner.RevokedAt = mergedRevoked
		s.channels[cid] = winner
	}
}
