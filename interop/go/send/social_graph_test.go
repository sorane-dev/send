// SPDX-License-Identifier: MIT OR Apache-2.0

package send

import (
	"errors"
	"testing"
)

func TestSocialGraphInviteKnockDelegationAndSync(t *testing.T) {
	now := int64(1800000000)
	relays := []RelayEndpoint{{Priority: 1, URL: "https://send.sorane.dev/api/delivery/v1", Provider: "cloudflare"}}

	// 1. Anchor-bound Invite (My Number collection)
	anchor, err := GenerateES256SigningKey()
	if err != nil {
		t.Fatal(err)
	}
	inv, err := CreateChannelInvitation(relays, ChannelKindThread, PrivacyTierStandard, 600, 1, now, anchor, "corp:jp:8000012010038", "")
	if err != nil {
		t.Fatal(err)
	}
	if err := VerifyChannelInvitation(&inv.Invitation, now, 0, SocialTrustSelfAsserted, nil); !errors.Is(err, ErrUnverifiedAnchorTrust) {
		t.Fatalf("expected ErrUnverifiedAnchorTrust, got %v", err)
	}
	if err := VerifyChannelInvitation(&inv.Invitation, now, 0, SocialTrustVcAttested, nil); err != nil {
		t.Fatalf("expected valid verified invite, got %v", err)
	}
	if err := VerifyChannelInvitation(&inv.Invitation, now, 1, SocialTrustVcAttested, nil); !errors.Is(err, ErrInviteMaxUsesExceeded) {
		t.Fatalf("expected ErrInviteMaxUsesExceeded, got %v", err)
	}
	if err := VerifyChannelInvitation(&inv.Invitation, now+601, 0, SocialTrustVcAttested, nil); !errors.Is(err, ErrInviteExpired) {
		t.Fatalf("expected ErrInviteExpired, got %v", err)
	}

	// 2. Proxy Knock + Delegation + Role-scoped keys
	principal, _ := GenerateES256SigningKey()
	advisor, _ := GenerateES256SigningKey()
	nta, _ := GenerateES256SigningKey()
	other, _ := GenerateES256SigningKey()

	advChan, _ := CreateChannelInvitation(relays, ChannelKindThread, PrivacyTierStandard, 600, 1, now, nil, "", "")
	ntaChan, _ := CreateChannelInvitation(relays, ChannelKindThread, PrivacyTierStandard, 600, 1, now, nil, "", "")

	grant, err := CreateChannelDelegationGrant(principal, advisor.DID, nta.DID, true, now-10, now+3600)
	if err != nil {
		t.Fatal(err)
	}
	if err := VerifyChannelDelegationGrant(grant, advisor.DID, other.DID, now); !errors.Is(err, ErrDelegationRejected) {
		t.Fatalf("expected wrong target anchor rejection, got %v", err)
	}
	req, err := CreateKnockRequest(advisor, advChan.SigningKey.DID, advChan.Invitation.InviterManifest, nta.DID, true, now, grant)
	if err != nil {
		t.Fatal(err)
	}
	resp, err := CreateKnockUpgradeResponse(req.KnockID, nta, ntaChan.SigningKey.DID, ntaChan.Invitation.InviterManifest, advisor.DID, now)
	if err != nil {
		t.Fatal(err)
	}
	if err := VerifyKnockUpgrade(req, resp, SocialTrustSelfAsserted, true, now); !errors.Is(err, ErrSensitiveKnockUnverified) {
		t.Fatalf("expected ErrSensitiveKnockUnverified, got %v", err)
	}
	if err := VerifyKnockUpgrade(req, resp, SocialTrustVcAttested, true, now); err != nil {
		t.Fatalf("expected valid proxy knock upgrade, got %v", err)
	}

	keys := []ScopedEncryptionKey{
		{ID: "#principal", Alg: AlgXWing, Role: "principal"},
		{ID: "#delegate", Alg: AlgXWing, Role: "delegate"},
	}
	principalOnly := SelectScopedWrapKeys(KeyScope{Kind: "role_restricted", AllowedRoles: []string{"principal"}}, keys)
	if len(principalOnly) != 1 || principalOnly[0].ID != "#principal" {
		t.Fatalf("expected only #principal, got %+v", principalOnly)
	}
	retired := RetireDelegateKey(keys, "#delegate")
	after := SelectScopedWrapKeys(KeyScope{Kind: "role_restricted", AllowedRoles: []string{"principal", "delegate"}}, retired)
	if len(after) != 1 || after[0].ID != "#principal" {
		t.Fatalf("expected retired delegate excluded, got %+v", after)
	}

	// 3. Push isolation, blast-radius revocation, delegate root-op guard & Revocation-Wins sync
	chA := ChannelEntry{
		ChannelID: "ch-a", ContactID: "c-a", DID: advChan.SigningKey.DID, Bucket: advChan.Bucket,
		Kind: ChannelKindRelationship, Establishment: EstablishmentInvite, Status: ChannelStatusActive,
		PrivacyTier: PrivacyTierStandard, KeyScope: KeyScope{Kind: "personal"}, CreatedAt: now, UpdatedAt: now,
	}
	chB := ChannelEntry{
		ChannelID: "ch-b", ContactID: "c-b", DID: ntaChan.SigningKey.DID, Bucket: ntaChan.Bucket,
		Kind: ChannelKindThread, Establishment: EstablishmentKnock, Status: ChannelStatusActive,
		PrivacyTier: PrivacyTierHigh, KeyScope: KeyScope{Kind: "role_restricted", AllowedRoles: []string{"counselor"}}, CreatedAt: now, UpdatedAt: now,
	}
	bindings := []PushBinding{{Bucket: chA.Bucket, Endpoint: "https://push.example/1"}}
	if CanRegisterPushSubscription(bindings, chB, "https://push.example/1") {
		t.Fatal("high privacy tier must reject shared push endpoint")
	}
	if !CanRegisterPushSubscription(bindings, chB, "https://push.example/unique") {
		t.Fatal("high privacy tier should allow dedicated push endpoint")
	}

	dev1 := NewContactGraphStore()
	_ = dev1.AddChannel(chA)
	_ = dev1.AddChannel(chB)
	dev2 := NewContactGraphStore()
	dev2.MergeFrom(dev1)

	if err := dev1.RevokeChannel("ch-a", ChannelActor{IsDelegate: true, PrincipalDID: principal.DID, ActorDID: advisor.DID}, now+10); !errors.Is(err, ErrDelegateForbiddenRootOp) {
		t.Fatalf("expected ErrDelegateForbiddenRootOp, got %v", err)
	}
	if err := dev1.RevokeChannel("ch-a", ChannelActor{IsDelegate: false, PrincipalDID: principal.DID}, now+10); err != nil {
		t.Fatal(err)
	}
	gotA, _ := dev1.GetChannel("ch-a")
	gotB, _ := dev1.GetChannel("ch-b")
	if CanAcceptDelivery(gotA.Status) || !CanAcceptDelivery(gotB.Status) {
		t.Fatal("revocation blast radius check failed")
	}

	// Stale remote active cannot resurrect revoked
	stale := dev2.channels["ch-a"]
	stale.UpdatedAt = now + 999
	dev2.channels["ch-a"] = stale
	dev1.MergeFrom(dev2)
	gotA2, _ := dev1.GetChannel("ch-a")
	if gotA2.Status != ChannelStatusRevoked {
		t.Fatalf("expected Revocation Wins, got %s", gotA2.Status)
	}
	if TrustFromEndorsementOnly(SocialTrustVcAttested) != SocialTrustSelfAsserted {
		t.Fatal("endorsement must not escalate trust")
	}
}
