// SPDX-License-Identifier: MIT OR Apache-2.0

package send

import (
	"encoding/json"
	"strings"
	"testing"
)

func TestProfileEDelegationRedelegationHITLAndAuditChain(t *testing.T) {
	principal, err := GenerateES256SigningKey()
	if err != nil {
		t.Fatal(err)
	}
	agentA, _ := GenerateES256SigningKey()
	agentB, _ := GenerateES256SigningKey()
	recipient, _ := GenerateES256SigningKey()
	anchor1, _ := GenerateES256SigningKey()
	anchor2, _ := GenerateES256SigningKey()

	nowMs := int64(1800000000_000)
	maxDepth2 := 2
	maxEnv := int64(1024 * 1024)
	allowFalse := false
	allowTrue := true

	parentVC, err := IssueDelegationCredential(
		principal,
		AgentDelegationSubject{
			ID:           agentA.DID,
			PrincipalDID: principal.DID,
			SigningKeyID: "#agent-a",
			ActorType:    ActorTypeAiAgent,
			AgentLabel:   "orchestrator",
			Scopes: []string{
				DelegationScopeInboxRead,
				DelegationScopeEnvelopeSend,
				DelegationScopeChannelEstablish,
				DelegationScopeOID4VPRequest,
			},
			Constraints: &DelegationConstraints{
				AllowedRecipients:              []string{recipient.DID, "corp:jp:8000*"},
				AllowedTargetAnchors:           []string{anchor1.DID},
				MaxEnvelopeBytes:               &maxEnv,
				RequireHumanCountersignFor:     []string{DelegationScopeEnvelopeSend},
				MaxDelegationDepth:             &maxDepth2,
				AllowStatutoryIndividualNumber: &allowFalse,
				AllowedOID4VPClaims:            []string{"family_name", "given_name"},
			},
		},
		"urn:uuid:parent-1",
		nowMs-10_000,
		nowMs+3_600_000,
	)
	if err != nil {
		t.Fatal(err)
	}

	verifiedParent, err := VerifyDelegationCredential(parentVC, nowMs, principal.DID, agentA.DID, "#agent-a")
	if err != nil {
		t.Fatalf("expected valid parent VC, got %v", err)
	}
	if verifiedParent.Depth != 1 {
		t.Fatalf("expected depth 1, got %d", verifiedParent.Depth)
	}

	// Valid attenuated child re-delegation
	maxDepth1 := 1
	maxEnvHalf := int64(512 * 1024)
	childVC, err := IssueDelegationCredential(
		agentA,
		AgentDelegationSubject{
			ID:           agentB.DID,
			PrincipalDID: principal.DID,
			SigningKeyID: "#agent-b",
			ActorType:    ActorTypeAiAgent,
			AgentLabel:   "sub-worker",
			Scopes:       []string{DelegationScopeEnvelopeSend, DelegationScopeChannelEstablish},
			Constraints: &DelegationConstraints{
				AllowedRecipients:              []string{recipient.DID},
				AllowedTargetAnchors:           []string{anchor1.DID},
				MaxEnvelopeBytes:               &maxEnvHalf,
				RequireHumanCountersignFor:     []string{DelegationScopeEnvelopeSend},
				MaxDelegationDepth:             &maxDepth1,
				AllowStatutoryIndividualNumber: &allowFalse,
				AllowedOID4VPClaims:            []string{"family_name"},
			},
			ParentDelegation: parentVC,
		},
		"urn:uuid:child-1",
		nowMs-5_000,
		nowMs+1_800_000,
	)
	if err != nil {
		t.Fatal(err)
	}
	verifiedChild, err := VerifyDelegationCredential(childVC, nowMs, principal.DID, agentB.DID, "#agent-b")
	if err != nil {
		t.Fatalf("expected valid child re-delegation, got %v", err)
	}
	if verifiedChild.Depth != 2 {
		t.Fatalf("expected depth 2, got %d", verifiedChild.Depth)
	}

	// Target anchor escalation must be rejected
	badAnchorChild, err := IssueDelegationCredential(
		agentA,
		AgentDelegationSubject{
			ID:           agentB.DID,
			PrincipalDID: principal.DID,
			SigningKeyID: "#agent-b",
			ActorType:    ActorTypeAiAgent,
			AgentLabel:   "sub-worker",
			Scopes:       []string{DelegationScopeChannelEstablish},
			Constraints: &DelegationConstraints{
				AllowedRecipients:    []string{recipient.DID},
				AllowedTargetAnchors: []string{anchor2.DID},
				MaxEnvelopeBytes:     &maxEnvHalf,
				MaxDelegationDepth:   &maxDepth1,
				AllowedOID4VPClaims:  []string{"family_name"},
			},
			ParentDelegation: parentVC,
		},
		"",
		nowMs-5_000,
		nowMs+1_800_000,
	)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := VerifyDelegationCredential(badAnchorChild, nowMs, principal.DID, agentB.DID, "#agent-b"); err == nil {
		t.Fatal("expected target anchor escalation to fail")
	}

	// Statutory individual_number escalation must be rejected
	badMyNumChild, err := IssueDelegationCredential(
		agentA,
		AgentDelegationSubject{
			ID:           agentB.DID,
			PrincipalDID: principal.DID,
			SigningKeyID: "#agent-b",
			ActorType:    ActorTypeAiAgent,
			AgentLabel:   "sub-worker",
			Scopes:       []string{DelegationScopeOID4VPRequest},
			Constraints: &DelegationConstraints{
				AllowedRecipients:              []string{recipient.DID},
				AllowedTargetAnchors:           []string{anchor1.DID},
				MaxEnvelopeBytes:               &maxEnvHalf,
				MaxDelegationDepth:             &maxDepth1,
				AllowStatutoryIndividualNumber: &allowTrue,
				AllowedOID4VPClaims:            []string{"family_name"},
			},
			ParentDelegation: parentVC,
		},
		"",
		nowMs-5_000,
		nowMs+1_800_000,
	)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := VerifyDelegationCredential(badMyNumChild, nowMs, principal.DID, agentB.DID, "#agent-b"); err == nil {
		t.Fatal("expected statutory individual_number escalation to fail")
	}

	// HITL ApprovalAttestation (Unix seconds)
	nowSec := nowMs / 1000
	docSHA := strings.Repeat("a", 64)
	approval, err := IssueApprovalAttestation(principal, recipient.DID, docSHA, verifiedParent.Digest, nowSec)
	if err != nil {
		t.Fatal(err)
	}
	if err := VerifyApprovalAttestation(approval, principal.DID, recipient.DID, docSHA, verifiedParent.Digest); err != nil {
		t.Fatalf("expected valid approval attestation, got %v", err)
	}
	if err := VerifyApprovalAttestation(approval, principal.DID, agentB.DID, docSHA, verifiedParent.Digest); err == nil {
		t.Fatal("expected wrong recipient_did to fail approval verification")
	}

	// Audit v2 hash chain (Unix seconds)
	envID := strings.Repeat("b", 64)
	e1, err := CreateAuditEntryV2(agentA, 1, GenesisAuditHash, "open", envID, "doc-1", principal.DID, principal.DID+"#agent-a", principal.DID, ActorTypeAiAgent, verifiedParent.Digest, "task-1", nowSec)
	if err != nil {
		t.Fatal(err)
	}
	h1, err := ComputeAuditEntryHash(e1)
	if err != nil {
		t.Fatal(err)
	}
	e2, err := CreateAuditEntryV2(agentA, 2, h1, "ack", envID, "doc-1", principal.DID, principal.DID+"#agent-a", principal.DID, ActorTypeAiAgent, verifiedParent.Digest, "task-1", nowSec+1)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := VerifyAuditChainV2([]OrgOpenAuditEntryV2{*e1, *e2}); err != nil {
		t.Fatalf("expected valid audit chain, got %v", err)
	}
	tampered := *e1
	tampered.DocID = "doc-tampered"
	if _, err := VerifyAuditChainV2([]OrgOpenAuditEntryV2{tampered, *e2}); err == nil {
		t.Fatal("expected tampered audit chain to fail")
	}
}

func TestProfileEDelegatedEnvelopeAndProfileDxEAndJAR(t *testing.T) {
	principal, _ := GenerateES256SigningKey()
	principalEnc, _ := GenerateXWingEncryptionKey("#p-enc")
	agent, _ := GenerateES256SigningKey()
	recipient, _ := GenerateES256SigningKey()
	recEnc, _ := GenerateXWingEncryptionKey("#r-enc")
	nowSec := int64(1800000000)
	nowMs := nowSec * 1000
	expSubkey := nowSec + 3600
	minSeq := int64(2)

	recEncEntry, _ := recEnc.ManifestEntry()
	recManifest, err := SignManifest(EndpointManifest{
		Schema:         ManifestSchemaV2,
		SubjectDID:     recipient.DID,
		Seq:            1,
		UpdatedAt:      nowSec,
		ExpiresAt:      nowSec + 86400,
		EncryptionKeys: []ManifestEncryptionKey{recEncEntry},
		Relays:         []RelayEndpoint{{Priority: 1, URL: "https://relay.example/api/delivery/v1", Provider: "custom"}},
	}, recipient)
	if err != nil {
		t.Fatal(err)
	}

	pEncEntry, _ := principalEnc.ManifestEntry()
	agentPubJSON, _ := agent.PublicJWK.CanonicalJSON()
	senderManifest, err := SignManifest(EndpointManifest{
		Schema:         ManifestSchemaV2,
		SubjectDID:     principal.DID,
		Seq:            2,
		UpdatedAt:      nowSec,
		ExpiresAt:      nowSec + 86400,
		EncryptionKeys: []ManifestEncryptionKey{pEncEntry},
		SigningKeys: []ManifestSigningKey{{
			ID:           "#agent-1",
			Alg:          AlgES256,
			ActorType:    ActorTypeAiAgent,
			ActorDID:     agent.DID,
			AgentLabel:   "filing-bot",
			Scopes:       []string{DelegationScopeEnvelopeSend},
			ExpiresAt:    &expSubkey,
			PublicKeyJWK: agentPubJSON,
		}},
		Relays: []RelayEndpoint{{Priority: 1, URL: "https://relay.example/api/delivery/v1", Provider: "custom"}},
	}, principal)
	if err != nil {
		t.Fatal(err)
	}

	vc, err := IssueDelegationCredential(
		principal,
		AgentDelegationSubject{
			ID:           agent.DID,
			PrincipalDID: principal.DID,
			SigningKeyID: "#agent-1",
			ActorType:    ActorTypeAiAgent,
			AgentLabel:   "filing-bot",
			Scopes:       []string{DelegationScopeEnvelopeSend},
			Constraints: &DelegationConstraints{
				RequireHumanCountersignFor: []string{DelegationScopeEnvelopeSend},
			},
			MinManifestSeq: &minSeq,
		},
		"",
		nowMs-10_000,
		nowMs+3_600_000,
	)
	if err != nil {
		t.Fatal(err)
	}
	digest, _ := ComputeDelegationDigest(vc)
	docSHA := strings.Repeat("c", 64)

	// Missing HITL countersignature must fail OpenDeliveryEnvelope
	sealedNoHITL, err := SealDeliveryEnvelope(SealEnvelopeRequest{
		Sender:             agent,
		SenderDID:          principal.DID,
		SenderSigningKeyID: principal.DID + "#agent-1",
		RecipientManifest:  recManifest,
		DocID:              "doc-1",
		ContentType:        "application/json",
		DocSHA256:          docSHA,
		NowSec:             nowSec,
		Payload: map[string]any{
			"kind": "text",
			"body": map[string]any{"type": "text", "text": "hello"},
			"act": ActorClaim{
				ActorType:        ActorTypeAiAgent,
				ActorDID:         agent.DID,
				OnBehalfOf:       principal.DID,
				SigningKeyID:     "#agent-1",
				DelegationDigest: digest,
				DelegationVC:     vc,
			},
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := OpenDeliveryEnvelope(sealedNoHITL.Bytes, OpenEnvelopeOptions{
		RecipientKeys:       []*EncryptionKey{recEnc},
		RecipientDID:        recipient.DID,
		SenderManifest:      senderManifest,
		DocSHA256:           docSHA,
		RequiredAgentAction: DelegationScopeEnvelopeSend,
		NowSec:              nowSec,
	}); err == nil {
		t.Fatal("expected missing HITL approval to fail")
	}

	// With HITL approval -> succeeds with VerifiedActor
	approval, _ := IssueApprovalAttestation(principal, recipient.DID, docSHA, digest, nowSec)
	sealedOK, err := SealDeliveryEnvelope(SealEnvelopeRequest{
		Sender:             agent,
		SenderDID:          principal.DID,
		SenderSigningKeyID: principal.DID + "#agent-1",
		RecipientManifest:  recManifest,
		DocID:              "doc-1",
		ContentType:        "application/json",
		DocSHA256:          docSHA,
		NowSec:             nowSec,
		Payload: map[string]any{
			"kind": "text",
			"body": map[string]any{"type": "text", "text": "approved filing"},
			"act": ActorClaim{
				ActorType:        ActorTypeAiAgent,
				ActorDID:         agent.DID,
				OnBehalfOf:       principal.DID,
				SigningKeyID:     "#agent-1",
				DelegationDigest: digest,
				DelegationVC:     vc,
				HumanApproval:    approval,
			},
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	opened, err := OpenDeliveryEnvelope(sealedOK.Bytes, OpenEnvelopeOptions{
		RecipientKeys:       []*EncryptionKey{recEnc},
		RecipientDID:        recipient.DID,
		SenderManifest:      senderManifest,
		DocSHA256:           docSHA,
		RequiredAgentAction: DelegationScopeEnvelopeSend,
		NowSec:              nowSec,
	})
	if err != nil {
		t.Fatalf("expected valid delegated envelope, got %v", err)
	}
	if opened.Actor == nil || opened.Actor.Kind != "delegated_agent" || !opened.Actor.HumanApproved {
		t.Fatalf("unexpected actor: %+v", opened.Actor)
	}

	// Profile D x E: Agent DCQL policy + mDOC LLM redaction + Holder triage + JAR signing
	statutory := &StatutoryBasis{
		LawName:              "番号法",
		Provision:            "第14条",
		Purpose:              "税務申告",
		AuthorizedVerifierID: "jp-nta-001",
	}
	dcql, err := BuildStrictDCQLQuery("q1", "org.iso.18013.5.1.mDL", []DCQLClaimSpec{
		{Namespace: "org.iso.18013.5.1", ClaimName: "family_name"},
		{Namespace: "jp.go.digital.mynumber.1", ClaimName: "individual_number"},
	}, statutory)
	if err != nil {
		t.Fatal(err)
	}
	allowFalse := false
	allowTrue := true
	if _, err := ValidateAgentOID4VPDCQLPolicy(dcql, true, statutory, &DelegationConstraints{
		AllowStatutoryIndividualNumber: &allowFalse,
	}); err == nil {
		t.Fatal("expected agent without allow_statutory_individual_number to be rejected")
	}
	if _, err := ValidateAgentOID4VPDCQLPolicy(dcql, true, statutory, &DelegationConstraints{
		AllowStatutoryIndividualNumber: &allowTrue,
		AllowedOID4VPClaims:            []string{"family_name", "individual_number"},
	}); err != nil {
		t.Fatalf("expected authorized agent DCQL to pass, got %v", err)
	}

	redacted, err := RedactSensitiveMdocClaimsForLLM(&VerifiedMdocDocument{
		DocType: "jp.go.digital.mynumber.1",
		Claims: map[string]map[string]any{
			"jp.go.digital.mynumber.1": {
				"family_name":       "山田",
				"individual_number": "123456789012",
			},
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	if redacted.SafeClaims["jp.go.digital.mynumber.1"]["individual_number"] != "[REDACTED:INDIVIDUAL_NUMBER]" || len(redacted.IsolatedPII) != 1 {
		t.Fatalf("unexpected redaction result: %+v", redacted)
	}

	eph, _ := GenerateEphemeralP256JWEKey("eph-1")
	jar, err := SignOID4VPRequestJWT(principal, "https://verifier.example", "nonce-123", dcql, "", &eph.PublicJWK, statutory, nowSec, 300)
	if err != nil {
		t.Fatal(err)
	}
	claims, err := VerifyOID4VPRequestJWT(jar, principal.DID, nowSec+10)
	if err != nil {
		t.Fatalf("expected valid JAR, got %v", err)
	}
	if claims["nonce"] != "nonce-123" {
		t.Fatalf("unexpected JAR nonce: %v", claims["nonce"])
	}

	reqPayloadJSON, _ := json.Marshal(OID4VPRequestPayload{
		Protocol:         "openid4vp-v1-signed",
		Nonce:            "nonce-123",
		ClientID:         "https://verifier.example",
		DCQLQueryJSON:    dcql,
		SignedRequestJWT: jar,
		StatutoryBasis:   statutory,
	})
	triage := TriageIncomingOID4VPRequest(string(reqPayloadJSON))
	if !triage.RequiresHumanWalletAction || !triage.HasIndividualNumber || !triage.PolicyValid {
		t.Fatalf("unexpected triage result: %+v", triage)
	}
}
