// SPDX-License-Identifier: MIT OR Apache-2.0

package send

import (
	"bytes"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"errors"
	"strings"
	"testing"
)

func TestDeliveryPayloadFlatAndLegacyNestedRoundtrips(t *testing.T) {
	exp := int64(1800003600)
	orig := DeliveryPayload{
		Kind:      "webrtc.offer",
		Filename:  "sdp.txt",
		Text:      "v=0\r\no=- 1 1 IN IP4 127.0.0.1",
		CallID:    "call-abc-123",
		ExpiresAt: &exp,
	}
	raw, err := marshalJSONNoEscape(orig)
	if err != nil {
		t.Fatalf("marshal flat DeliveryPayload: %v", err)
	}
	var rawMap map[string]any
	if err := json.Unmarshal(raw, &rawMap); err != nil {
		t.Fatalf("unmarshal rawMap: %v", err)
	}
	if _, hasBody := rawMap["body"]; hasBody {
		t.Fatalf("canonical flat DeliveryPayload must not marshal legacy body wrapper: %s", string(raw))
	}
	if rawMap["kind"] != "webrtc.offer" || rawMap["call_id"] != "call-abc-123" || rawMap["text"] != orig.Text {
		t.Fatalf("unexpected flat JSON fields: %s", string(raw))
	}
	var flatRoundtrip DeliveryPayload
	if err := json.Unmarshal(raw, &flatRoundtrip); err != nil {
		t.Fatalf("unmarshal flat DeliveryPayload: %v", err)
	}
	if flatRoundtrip.Kind != orig.Kind || flatRoundtrip.Text != orig.Text || flatRoundtrip.CallID != orig.CallID ||
		flatRoundtrip.Filename != orig.Filename || flatRoundtrip.ExpiresAt == nil || *flatRoundtrip.ExpiresAt != exp {
		t.Fatalf("flat roundtrip mismatch: %+v", flatRoundtrip)
	}

	// Legacy nested text body
	legacyText := `{"kind":"text","body":{"type":"text","text":"hello legacy"},"call_id":"call-legacy"}`
	var pText DeliveryPayload
	if err := json.Unmarshal([]byte(legacyText), &pText); err != nil {
		t.Fatalf("unmarshal legacy text: %v", err)
	}
	if pText.Kind != "text" || pText.Text != "hello legacy" || pText.CallID != "call-legacy" {
		t.Fatalf("unexpected legacy text decode: %+v", pText)
	}

	// Legacy nested inline body
	legacyInline := `{"kind":"inline","filename":"a.bin","body":{"type":"inline","bytes_b64":"AQID"}}`
	var pInline DeliveryPayload
	if err := json.Unmarshal([]byte(legacyInline), &pInline); err != nil {
		t.Fatalf("unmarshal legacy inline: %v", err)
	}
	if pInline.Kind != "inline" || pInline.Filename != "a.bin" || pInline.BodyBytes != "AQID" {
		t.Fatalf("unexpected legacy inline decode: %+v", pInline)
	}

	// Legacy nested blob body + legacy relay_hosted hosting_mode
	legacyBlob := `{"kind":"document","filename":"doc.pdf","body":{"type":"blob","blob_ref":{"blob_id":"aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa","plain_sha256":"bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb","blob_key":"k","blob_iv":"i","filename":"doc.pdf","mime_type":"application/pdf","size":42,"hosting_mode":"relay_hosted"}}}`
	var pBlob DeliveryPayload
	if err := json.Unmarshal([]byte(legacyBlob), &pBlob); err != nil {
		t.Fatalf("unmarshal legacy blob: %v", err)
	}
	if pBlob.BlobRef == nil || pBlob.BlobRef.Size != 42 || pBlob.BlobRef.HostingMode != BlobHostingModeRecipientRelay {
		t.Fatalf("unexpected legacy blob decode: %+v", pBlob.BlobRef)
	}
	// Re-marshaling must produce canonical flat format with recipient_relay
	remarshaled, err := marshalJSONNoEscape(pBlob)
	if err != nil {
		t.Fatalf("remarshal blob payload: %v", err)
	}
	s := string(remarshaled)
	if strings.Contains(s, `"body"`) || !strings.Contains(s, `"blob_ref"`) || !strings.Contains(s, `"recipient_relay"`) {
		t.Fatalf("expected canonical flat blob payload with recipient_relay, got: %s", s)
	}
}

func TestBlobRefHostingModeValidation(t *testing.T) {
	base := BlobRef{
		BlobID:      strings.Repeat("a", 64),
		PlainSHA256: strings.Repeat("b", 64),
		BlobKey:     "k",
		BlobIV:      "i",
		Filename:    "f.bin",
		MimeType:    "application/octet-stream",
		Size:        10,
	}
	for _, tc := range []struct {
		in   string
		want string
	}{
		{"", ""},
		{"recipient_relay", BlobHostingModeRecipientRelay},
		{"sender_hosted", BlobHostingModeSenderHosted},
		{"relay_hosted", BlobHostingModeRecipientRelay},
	} {
		b := base
		b.HostingMode = tc.in
		raw, err := json.Marshal(b)
		if err != nil {
			t.Fatalf("marshal hosting_mode=%q: %v", tc.in, err)
		}
		var out BlobRef
		if err := json.Unmarshal(raw, &out); err != nil {
			t.Fatalf("unmarshal hosting_mode=%q: %v", tc.in, err)
		}
		if out.HostingMode != tc.want {
			t.Fatalf("hosting_mode=%q: got %q, want %q", tc.in, out.HostingMode, tc.want)
		}
	}
	if err := json.Unmarshal([]byte(`{"blob_id":"a","hosting_mode":"unknown_mode"}`), &BlobRef{}); err == nil {
		t.Fatal("expected invalid hosting_mode to fail unmarshal")
	}
}

func TestCallIDAADBindingAndMismatchRejection(t *testing.T) {
	sender, _ := GenerateES256SigningKey()
	recipient, _ := GenerateES256SigningKey()
	recEnc, _ := GenerateXWingEncryptionKey("#enc-1")
	entry, _ := recEnc.ManifestEntry()
	const now int64 = 1_800_000_000
	manifest, err := SignManifest(EndpointManifest{
		Schema:         ManifestSchemaV2,
		SubjectDID:     recipient.DID,
		Seq:            1,
		UpdatedAt:      now,
		ExpiresAt:      now + 3600,
		EncryptionKeys: []ManifestEncryptionKey{entry},
		Relays:         []RelayEndpoint{{Priority: 1, URL: "https://relay.example/api/delivery/v1", Provider: "custom"}},
	}, recipient)
	if err != nil {
		t.Fatal(err)
	}

	// DeliveryPayload.CallID automatically binds into AAD when SealEnvelopeRequest.CallID is empty.
	payload := DeliveryPayload{
		Kind:   "webrtc.offer",
		Text:   "v=0",
		CallID: "call-777",
	}
	sealed, err := SealDeliveryEnvelope(SealEnvelopeRequest{
		Sender:            sender,
		RecipientManifest: manifest,
		DocID:             "doc-call-1",
		ContentType:       "application/json",
		Payload:           payload,
		NowSec:            now,
	})
	if err != nil {
		t.Fatalf("SealDeliveryEnvelope: %v", err)
	}

	// Opening with matching CallID succeeds.
	opened, err := OpenDeliveryEnvelope(sealed.Bytes, OpenEnvelopeOptions{
		RecipientKeys: []*EncryptionKey{recEnc},
		RecipientDID:  recipient.DID,
		CallID:        "call-777",
		NowSec:        now,
	})
	if err != nil {
		t.Fatalf("OpenDeliveryEnvelope matching call_id: %v", err)
	}
	var dec DeliveryPayload
	if err := json.Unmarshal(opened.PayloadRaw, &dec); err != nil || dec.CallID != "call-777" {
		t.Fatalf("unexpected decoded payload: %+v err=%v", dec, err)
	}

	// Opening with missing CallID fails AAD verification.
	if _, err := OpenDeliveryEnvelope(sealed.Bytes, OpenEnvelopeOptions{
		RecipientKeys: []*EncryptionKey{recEnc},
		RecipientDID:  recipient.DID,
		NowSec:        now,
	}); err == nil {
		t.Fatal("expected missing call_id to fail AAD verification")
	}

	// Opening with wrong CallID fails AAD verification.
	if _, err := OpenDeliveryEnvelope(sealed.Bytes, OpenEnvelopeOptions{
		RecipientKeys: []*EncryptionKey{recEnc},
		RecipientDID:  recipient.DID,
		CallID:        "call-wrong",
		NowSec:        now,
	}); err == nil {
		t.Fatal("expected wrong call_id to fail AAD verification")
	}

	// Conflicting req.CallID vs payload.CallID must be rejected at seal time.
	if _, err := SealDeliveryEnvelope(SealEnvelopeRequest{
		Sender:            sender,
		RecipientManifest: manifest,
		DocID:             "doc-call-2",
		ContentType:       "application/json",
		Payload:           payload,
		CallID:            "call-conflict",
		NowSec:            now,
	}); err == nil {
		t.Fatal("expected conflicting request/payload call_id to fail")
	}
}

func TestES256SigningKeyFromJWKValidation(t *testing.T) {
	k1, err := GenerateES256SigningKey()
	if err != nil {
		t.Fatal(err)
	}
	k2, err := GenerateES256SigningKey()
	if err != nil {
		t.Fatal(err)
	}

	// Valid roundtrip
	restored, err := ES256SigningKeyFromJWK(k1.PrivateJWKMap())
	if err != nil || restored.DID != k1.DID {
		t.Fatalf("expected valid JWK roundtrip, got did=%q err=%v", restored.DID, err)
	}

	// d == 0 rejected
	jwkZero := k1.PrivateJWKMap()
	jwkZero["d"] = b64url.EncodeToString(make([]byte, 32))
	if _, err := ES256SigningKeyFromJWK(jwkZero); !errors.Is(err, ErrInvalidJWK) {
		t.Fatalf("expected ErrInvalidJWK for d == 0, got %v", err)
	}

	// d == N rejected
	var nBytes [32]byte
	elliptic.P256().Params().N.FillBytes(nBytes[:])
	jwkN := k1.PrivateJWKMap()
	jwkN["d"] = b64url.EncodeToString(nBytes[:])
	if _, err := ES256SigningKeyFromJWK(jwkN); !errors.Is(err, ErrInvalidJWK) {
		t.Fatalf("expected ErrInvalidJWK for d == N, got %v", err)
	}

	// d > N rejected (all 0xff)
	jwkOver := k1.PrivateJWKMap()
	jwkOver["d"] = b64url.EncodeToString(bytes.Repeat([]byte{0xff}, 32))
	if _, err := ES256SigningKeyFromJWK(jwkOver); !errors.Is(err, ErrInvalidJWK) {
		t.Fatalf("expected ErrInvalidJWK for d > N, got %v", err)
	}

	// Valid scalar d from k1 paired with valid P-256 point (x, y) from k2 must be rejected (d*G != (x,y)).
	jwkMismatch := k2.PrivateJWKMap()
	jwkMismatch["d"] = k1.PrivateJWKMap()["d"]
	if _, err := ES256SigningKeyFromJWK(jwkMismatch); !errors.Is(err, ErrInvalidJWK) {
		t.Fatalf("expected ErrInvalidJWK for mismatched (x,y) vs d*G, got %v", err)
	}
}

func TestVaultPBKDF2IterationsBounds(t *testing.T) {
	if _, err := EncryptVaultBytesWithIterations([]byte("hi"), "pass", 99_999); err == nil {
		t.Fatal("expected iterations < 100_000 to fail encrypt")
	}
	if _, err := EncryptVaultBytesWithIterations([]byte("hi"), "pass", 2_000_001); err == nil {
		t.Fatal("expected iterations > 2_000_000 to fail encrypt")
	}
	env, err := EncryptVaultBytesWithIterations([]byte("hi"), "pass", 100_000)
	if err != nil {
		t.Fatal(err)
	}
	tooHigh := *env
	tooHigh.Iterations = 2_000_001
	if _, err := DecryptVaultBytes(&tooHigh, "pass"); err == nil {
		t.Fatal("expected iterations > 2_000_000 to fail decrypt")
	}
	tooLow := *env
	tooLow.Iterations = 50_000
	if _, err := DecryptVaultBytes(&tooLow, "pass"); err == nil {
		t.Fatal("expected iterations < 100_000 to fail decrypt")
	}
}

func TestDecryptBlobBytesOrConditionAndValidation(t *testing.T) {
	// Single-shot roundtrip and tampered metadata
	plain := []byte("single-shot blob content")
	ct, ref, err := EncryptBlobBytes(plain, "test.txt", "text/plain")
	if err != nil {
		t.Fatal(err)
	}
	got, err := DecryptBlobBytes(ct, &ref, "")
	if err != nil || !bytes.Equal(got, plain) {
		t.Fatalf("single-shot DecryptBlobBytes failed: %v", err)
	}

	// Only ChunkSize set (ChunkCount == nil) MUST fail instead of falling through to single-shot!
	onlyCS := ref
	cs := int64(1024)
	onlyCS.ChunkSize = &cs
	if _, err := DecryptBlobBytes(ct, &onlyCS, "doc-1"); !errors.Is(err, ErrChunkInvalidMaterial) {
		t.Fatalf("expected ErrChunkInvalidMaterial when only ChunkSize is set, got %v", err)
	}

	// Only ChunkCount set (ChunkSize == nil) MUST fail instead of falling through to single-shot!
	onlyCC := ref
	cc := int64(1)
	onlyCC.ChunkCount = &cc
	if _, err := DecryptBlobBytes(ct, &onlyCC, "doc-1"); !errors.Is(err, ErrChunkInvalidMaterial) {
		t.Fatalf("expected ErrChunkInvalidMaterial when only ChunkCount is set, got %v", err)
	}

	// CipherSHA256 set without ChunkSize/ChunkCount MUST fail!
	onlyCipher := ref
	onlyCipher.CipherSHA256 = ref.BlobID
	if _, err := DecryptBlobBytes(ct, &onlyCipher, "doc-1"); !errors.Is(err, ErrChunkInvalidMaterial) {
		t.Fatalf("expected ErrChunkInvalidMaterial when CipherSHA256 is set on single-shot ref, got %v", err)
	}

	// Tampered Size on single-shot ref MUST fail!
	badSize := ref
	badSize.Size = int64(len(plain)) + 1
	if _, err := DecryptBlobBytes(ct, &badSize, ""); !errors.Is(err, ErrChunkInvalidMaterial) {
		t.Fatalf("expected ErrChunkInvalidMaterial on tampered single-shot size, got %v", err)
	}

	// Chunked blob with mismatched ChunkCount MUST fail!
	enc, err := NewChunkEncryptor("doc-chunk-val", 16)
	if err != nil {
		t.Fatal(err)
	}
	c1, _ := enc.EncryptChunk([]byte("0123456789abcdef"), false)
	c2, _ := enc.EncryptChunk([]byte("ghij"), true)
	cref := enc.Finish("c.bin", "application/octet-stream")
	joined := append(append([]byte(nil), c1...), c2...)
	if dec, err := DecryptBlobBytes(joined, &cref, "doc-chunk-val"); err != nil || string(dec) != "0123456789abcdefghij" {
		t.Fatalf("valid chunked DecryptBlobBytes failed: %v", err)
	}
	badChunkCount := cref
	wrongCC := int64(3)
	badChunkCount.ChunkCount = &wrongCC
	if _, err := DecryptBlobBytes(joined, &badChunkCount, "doc-chunk-val"); !errors.Is(err, ErrChunkInvalidMaterial) {
		t.Fatalf("expected ErrChunkInvalidMaterial for wrong ChunkCount, got %v", err)
	}
}

func TestJSONSchemaTypeAlignment_ApprovalAuditRuntime(t *testing.T) {
	principal, _ := GenerateES256SigningKey()
	recipient, _ := GenerateES256SigningKey()
	const nowSec int64 = 1_800_000_000
	docSHA := strings.Repeat("a", 64)
	delDigest := strings.Repeat("b", 64)

	// ApprovalAttestation JSON keys: approved_by_did, string proof, Unix seconds approved_at
	att, err := IssueApprovalAttestation(principal, recipient.DID, docSHA, delDigest, nowSec)
	if err != nil {
		t.Fatal(err)
	}
	attJSON, err := marshalJSONNoEscape(att)
	if err != nil {
		t.Fatal(err)
	}
	var attMap map[string]any
	if err := json.Unmarshal(attJSON, &attMap); err != nil {
		t.Fatal(err)
	}
	if attMap["approved_by_did"] != principal.DID {
		t.Fatalf("expected approved_by_did=%s, got %v", principal.DID, attMap["approved_by_did"])
	}
	if _, hasOld := attMap["approved_by"]; hasOld {
		t.Fatalf("legacy approved_by key must not be present: %s", string(attJSON))
	}
	if _, isStr := attMap["proof"].(string); !isStr {
		t.Fatalf("expected string proof in ApprovalAttestation, got %T", attMap["proof"])
	}
	// Freshness check: expired and far-future approvals must fail
	if err := VerifyApprovalAttestationAt(att, principal.DID, recipient.DID, docSHA, delDigest, nowSec+86_401, 86_400); !errors.Is(err, ErrExpired) {
		t.Fatalf("expected ErrExpired for stale approval, got %v", err)
	}
	if err := VerifyApprovalAttestationAt(att, principal.DID, recipient.DID, docSHA, delDigest, nowSec-301, 86_400); err == nil {
		t.Fatal("expected future approval timestamp to fail")
	}

	// OrgOpenAuditEntryV2 JSON keys: string proof, detail, optional envelope_id/doc_id, Unix seconds
	entry, err := SignAuditEntryV2(principal, OrgOpenAuditEntryV2{
		Seq:           1,
		PrevEntryHash: GenesisAuditHash,
		Action:        "policy_denied",
		RecipientDID:  recipient.DID,
		OnBehalfOfDID: principal.DID,
		ActorType:     ActorTypeAiAgent,
		Detail:        "blocked & logged <v2>",
		OpenedAt:      nowSec,
	})
	if err != nil {
		t.Fatal(err)
	}
	if err := VerifyAuditEntryV2(entry); err != nil {
		t.Fatalf("VerifyAuditEntryV2 with detail & omitted envelope_id/doc_id failed: %v", err)
	}
	entryJSON, _ := marshalJSONNoEscape(entry)
	var entryMap map[string]any
	_ = json.Unmarshal(entryJSON, &entryMap)
	if entryMap["detail"] != "blocked & logged <v2>" {
		t.Fatalf("unexpected detail: %v", entryMap["detail"])
	}
	if _, isStr := entryMap["proof"].(string); !isStr {
		t.Fatalf("expected string proof in OrgOpenAuditEntryV2, got %T", entryMap["proof"])
	}
	if _, hasEnv := entryMap["envelope_id"]; hasEnv {
		t.Fatalf("expected empty envelope_id to be omitted: %s", string(entryJSON))
	}

	// ActorRuntimeMeta must only have client, skill, task_id (no protocol field)
	rt := ActorRuntimeMeta{Client: "mcp", Skill: "send", TaskID: "t-1"}
	rtJSON, _ := marshalJSONNoEscape(rt)
	var rtMap map[string]any
	_ = json.Unmarshal(rtJSON, &rtMap)
	if len(rtMap) != 3 || rtMap["client"] != "mcp" || rtMap["skill"] != "send" || rtMap["task_id"] != "t-1" {
		t.Fatalf("unexpected ActorRuntimeMeta JSON: %s", string(rtJSON))
	}
}

func TestSocialGraphCanonicalHTMLUnescapedKeyReturnAndSecurity(t *testing.T) {
	now := int64(1_800_000_000)
	relays := []RelayEndpoint{{Priority: 1, URL: "https://send.sorane.dev/api/delivery/v1", Provider: "cloudflare"}}

	// 1. CreateChannelInvitation returns usable X-Wing private key(s)
	created, err := CreateChannelInvitation(
		relays, ChannelKindThread, PrivacyTierStandard, 600, 1, now,
		nil, "", nil, "",
		[]EncryptionKeyRoleSpec{{ID: "#pii-1", Role: "pii_officer"}, {ID: "#general", Role: "delegate"}},
	)
	if err != nil {
		t.Fatal(err)
	}
	if created.EncryptionKey == nil || len(created.EncryptionKeys) != 2 || created.EncryptionKeys["#pii-1"] == nil || created.EncryptionKeys["#general"] == nil {
		t.Fatalf("expected X-Wing private keys returned from CreateChannelInvitation: %+v", created.EncryptionKeys)
	}
	// Verify returned X-Wing private key actually decrypts an envelope sealed to InviterManifest!
	sender, _ := GenerateES256SigningKey()
	sealed, err := SealDeliveryEnvelope(SealEnvelopeRequest{
		Sender:            sender,
		RecipientManifest: &created.Invitation.InviterManifest,
		DocID:             "doc-invite-enc",
		ContentType:       "application/json",
		Payload:           DeliveryPayload{Kind: "text", Text: "hello channel"},
		NowSec:            now,
	})
	if err != nil {
		t.Fatal(err)
	}
	opened, err := OpenDeliveryEnvelope(sealed.Bytes, OpenEnvelopeOptions{
		RecipientKeys: []*EncryptionKey{created.EncryptionKey},
		RecipientDID:  created.SigningKey.DID,
		NowSec:        now,
	})
	if err != nil || !strings.Contains(string(opened.PayloadRaw), "hello channel") {
		t.Fatalf("failed to open envelope using returned X-Wing private key: %v", err)
	}

	// 2. HTML-unescaped canonical JSON (&, <, >) and null delegation_proof
	invWithSpecial := created.Invitation
	invWithSpecial.AcceptedVCTypes = []string{"urn:jp:tax&filing<v1>"}
	canonInv, err := canonicalInviteBytes(&invWithSpecial)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(canonInv), `"urn:jp:tax&filing<v1>"`) || strings.Contains(string(canonInv), `\u0026`) || strings.Contains(string(canonInv), `\u003c`) {
		t.Fatalf("canonicalInviteBytes must not HTML-escape &, <, >: %s", string(canonInv))
	}
	if strings.Contains(string(canonInv), `"endorser_channel_id"`) {
		t.Fatalf("canonicalInviteBytes must not include endorser_channel_id: %s", string(canonInv))
	}

	// Knock without delegation_vc must serialize "delegation_proof":null
	knockReq, err := CreateKnockRequest(sender, created.SigningKey.DID, created.Invitation.InviterManifest, sender.DID, false, now, nil)
	if err != nil {
		t.Fatal(err)
	}
	canonKnock, err := canonicalKnockBytes(knockReq)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(canonKnock), `"delegation_proof":null`) {
		t.Fatalf("expected delegation_proof:null in canonicalKnockBytes, got: %s", string(canonKnock))
	}

	// Multi-use invite upgrade wire format uses bound_responder_did
	pairwise, _ := CreateChannelInvitation(relays, ChannelKindRelationship, PrivacyTierStandard, 600, 1, now, nil, "", nil, "", nil)
	responder, _ := GenerateES256SigningKey()
	upg, err := CreateMultiUseInviteUpgrade(&created.Invitation, created.SigningKey, pairwise.SigningKey.DID, pairwise.Invitation.InviterManifest, responder.DID, now)
	if err != nil {
		t.Fatal(err)
	}
	upgJSON, _ := marshalJSONNoEscape(upg)
	if !strings.Contains(string(upgJSON), `"bound_responder_did"`) || strings.Contains(string(upgJSON), `"responder_channel_did"`) {
		t.Fatalf("expected bound_responder_did in ChannelInviteUpgradeResponse JSON: %s", string(upgJSON))
	}
	if err := VerifyMultiUseInviteUpgradeForResponder(&created.Invitation, upg, sender.DID, now); !errors.Is(err, ErrMultiUseUpgradeMismatch) {
		t.Fatalf("expected ErrMultiUseUpgradeMismatch for wrong expectedResponderDID, got %v", err)
	}
	if err := VerifyMultiUseInviteUpgradeForResponder(&created.Invitation, upg, responder.DID, now); err != nil {
		t.Fatalf("expected valid VerifyMultiUseInviteUpgradeForResponder, got %v", err)
	}

	// 3. Unbound peer_did on introducer channel MUST reject endorsement!
	introducer, _ := GenerateES256SigningKey()
	myIntroCh, _ := GenerateES256SigningKey()
	myIntroBucket, _ := myIntroCh.KeyHash()
	endorsed, err := CreateChannelInvitation(relays, ChannelKindRelationship, PrivacyTierStandard, 600, 1, now, nil, "", introducer, "ch-unbound", nil)
	if err != nil {
		t.Fatal(err)
	}
	// Verify JSON uses "endorsement" field
	endorsedJSON, _ := marshalJSONNoEscape(endorsed.Invitation)
	if !strings.Contains(string(endorsedJSON), `"endorsement":{`) || strings.Contains(string(endorsedJSON), `"endorsement_attestation"`) {
		t.Fatalf("expected endorsement field in ChannelInvitation JSON: %s", string(endorsedJSON))
	}
	unboundGraph := NewContactGraphStore()
	_ = unboundGraph.AddChannel(ChannelEntry{
		ChannelID: "ch-unbound", ContactID: "c-1", DID: myIntroCh.DID, Bucket: myIntroBucket,
		PeerDID: "", // unbound!
		Kind: ChannelKindRelationship, Establishment: EstablishmentInvite, Status: ChannelStatusActive,
		PrivacyTier: PrivacyTierStandard, KeyScope: KeyScope{Kind: "personal"}, CreatedAt: now, UpdatedAt: now,
	})
	if err := VerifyChannelInvitation(&endorsed.Invitation, now, 0, "", unboundGraph); !errors.Is(err, ErrEndorserAttestationInvalid) {
		t.Fatalf("expected ErrEndorserAttestationInvalid for unbound introducer peer_did, got %v", err)
	}

	// 4. Proxy role:"principal" encryption key binding to principalManifest (vc.PrincipalDID)
	principal, _ := GenerateES256SigningKey()
	principalEnc, _ := GenerateXWingEncryptionKey("#principal-enc")
	principalEncEntry, _ := principalEnc.ManifestEntry()
	principalManifest, err := SignManifest(EndpointManifest{
		Schema:         ManifestSchemaV2,
		SubjectDID:     principal.DID,
		Seq:            1,
		UpdatedAt:      now,
		ExpiresAt:      now + 3600,
		EncryptionKeys: []ManifestEncryptionKey{principalEncEntry},
		Relays:         relays,
	}, principal)
	if err != nil {
		t.Fatal(err)
	}
	advisor, _ := GenerateES256SigningKey()
	nta, _ := GenerateES256SigningKey()
	vc, err := IssueProxyChannelDelegationVC(principal, advisor.DID, "#adv-1", "advisor", []string{nta.DID}, []string{DelegationScopeChannelEstablish}, now-10, now+3600)
	if err != nil {
		t.Fatal(err)
	}
	// Delegate fabricates its own random key labeled role:"principal" -> MUST fail when principalManifest is checked!
	rogueChan, _ := CreateChannelInvitation(relays, ChannelKindThread, PrivacyTierStandard, 600, 1, now, nil, "", nil, "", []EncryptionKeyRoleSpec{{ID: "#principal", Role: "principal"}})
	if err := VerifyProxyChannelDelegation(vc, advisor.DID, nta.DID, &rogueChan.Invitation.InviterManifest, now, principalManifest); !errors.Is(err, ErrPrincipalEncKeyUnbound) {
		t.Fatalf("expected ErrPrincipalEncKeyUnbound for rogue principal key, got %v", err)
	}
	// Delegate binds Principal's actual active encryption key -> MUST succeed!
	chanKey, _ := GenerateES256SigningKey()
	delEnc, _ := GenerateXWingEncryptionKey("#delegate-enc")
	delEntry, _ := delEnc.ManifestEntry()
	delEntry.Status = "active"
	delEntry.Role = "delegate"
	boundEntry := principalEncEntry
	boundEntry.Status = "active"
	boundEntry.Role = "principal"
	boundManifest, err := SignManifest(EndpointManifest{
		Schema:         ManifestSchemaV2,
		SubjectDID:     chanKey.DID,
		Seq:            1,
		UpdatedAt:      now,
		ExpiresAt:      now + 3600,
		EncryptionKeys: []ManifestEncryptionKey{boundEntry, delEntry},
		Relays:         relays,
	}, chanKey)
	if err != nil {
		t.Fatal(err)
	}
	if err := VerifyProxyChannelDelegation(vc, advisor.DID, nta.DID, boundManifest, now, principalManifest); err != nil {
		t.Fatalf("expected valid bound principal key to pass, got %v", err)
	}

	// 5. MergeFrom enforces active-bucket disjointness atomically!
	storeA := NewContactGraphStore()
	storeB := NewContactGraphStore()
	sharedBucket := strings.Repeat("d", 64)
	_ = storeA.AddChannel(ChannelEntry{ChannelID: "ch-1", ContactID: "c-1", Bucket: sharedBucket, Status: ChannelStatusActive, CreatedAt: now, UpdatedAt: now})
	_ = storeB.AddChannel(ChannelEntry{ChannelID: "ch-2", ContactID: "c-2", Bucket: sharedBucket, Status: ChannelStatusActive, CreatedAt: now, UpdatedAt: now})
	_ = storeB.AddChannel(ChannelEntry{ChannelID: "ch-3", ContactID: "c-3", Bucket: strings.Repeat("e", 64), Status: ChannelStatusActive, CreatedAt: now, UpdatedAt: now})
	if err := storeA.MergeFrom(storeB); !errors.Is(err, ErrDuplicateActiveBucket) {
		t.Fatalf("expected ErrDuplicateActiveBucket from MergeFrom, got %v", err)
	}
	// StoreA must remain untouched (ch-3 not partially merged)
	if _, exists := storeA.GetChannel("ch-3"); exists {
		t.Fatal("MergeFrom mutated storeA despite returning ErrDuplicateActiveBucket")
	}
	// If ch-1 is revoked in storeB, merging ch-1 (revoked) + ch-2 (active) with shared bucket succeeds!
	revTime := now + 5
	storeB.channels["ch-1"] = ChannelEntry{ChannelID: "ch-1", ContactID: "c-1", Bucket: sharedBucket, Status: ChannelStatusRevoked, RevokedAt: &revTime, CreatedAt: now, UpdatedAt: revTime}
	if err := storeA.MergeFrom(storeB); err != nil {
		t.Fatalf("expected MergeFrom to succeed when conflicting channel is revoked, got %v", err)
	}
	if ch1, _ := storeA.GetChannel("ch-1"); ch1.Status != ChannelStatusRevoked {
		t.Fatalf("expected ch-1 revoked after merge, got %+v", ch1)
	}
}

func TestOID4VPJARValidationWildcardDCQLAndEmptySubkeyScopes(t *testing.T) {
	signer, _ := GenerateES256SigningKey()
	other, _ := GenerateES256SigningKey()
	const nowSec int64 = 1_800_000_000
	dcql, err := BuildStrictDCQLQuery("q1", "org.iso.18013.5.1.mDL", []DCQLClaimSpec{
		{Namespace: "org.iso.18013.5.1", ClaimName: "family_name"},
	}, nil)
	if err != nil {
		t.Fatal(err)
	}

	// Helper to sign arbitrary header + claims with signer
	signRawJWT := func(hdr, claims map[string]any, key *ES256SigningKey) string {
		hb, _ := marshalJSONNoEscape(hdr)
		pb, _ := marshalJSONNoEscape(claims)
		si := base64.RawURLEncoding.EncodeToString(hb) + "." + base64.RawURLEncoding.EncodeToString(pb)
		d := sha256.Sum256([]byte(si))
		r, s, _ := ecdsa.Sign(rand.Reader, key.PrivateKey, d[:])
		sig := make([]byte, 64)
		r.FillBytes(sig[:32])
		s.FillBytes(sig[32:])
		return si + "." + base64.RawURLEncoding.EncodeToString(sig)
	}

	// 1. Valid JAR created by SignOID4VPRequestJWT has iss == client_id
	jar, err := SignOID4VPRequestJWT(signer, "https://verifier.example", "nonce-1", dcql, "", nil, nil, nowSec, 300)
	if err != nil {
		t.Fatal(err)
	}
	claims, err := VerifyOID4VPRequestJWT(jar, signer.DID, nowSec+10)
	if err != nil {
		t.Fatalf("expected valid JAR, got %v", err)
	}
	if claims["iss"] != "https://verifier.example" || claims["client_id"] != "https://verifier.example" {
		t.Fatalf("expected iss == client_id == https://verifier.example, got iss=%v client_id=%v", claims["iss"], claims["client_id"])
	}
	// Expired JAR rejected
	if _, err := VerifyOID4VPRequestJWT(jar, signer.DID, nowSec+300); !errors.Is(err, ErrExpired) {
		t.Fatalf("expected ErrExpired for expired JAR, got %v", err)
	}
	// Wrong signer DID rejected
	if _, err := VerifyOID4VPRequestJWT(jar, other.DID, nowSec+10); err == nil {
		t.Fatal("expected wrong expectedSignerDID to fail")
	}
	// Missing exp rejected
	var dcqlObj map[string]any
	_ = json.Unmarshal([]byte(dcql), &dcqlObj)
	noExp := signRawJWT(
		map[string]any{"alg": "ES256", "typ": "oauth-authz-req+jwt"},
		map[string]any{"iss": "https://v.example", "client_id": "https://v.example", "nonce": "n1", "dcql_query": dcqlObj},
		signer,
	)
	if _, err := VerifyOID4VPRequestJWT(noExp, signer.DID, nowSec); err == nil {
		t.Fatal("expected JAR missing exp to fail")
	}
	// iss != client_id rejected
	badIss := signRawJWT(
		map[string]any{"alg": "ES256", "typ": "oauth-authz-req+jwt"},
		map[string]any{"iss": signer.DID, "client_id": "https://v.example", "nonce": "n1", "exp": nowSec + 300, "dcql_query": dcqlObj},
		signer,
	)
	if _, err := VerifyOID4VPRequestJWT(badIss, signer.DID, nowSec); err == nil {
		t.Fatal("expected JAR with iss != client_id to fail")
	}
	// Missing nonce rejected
	noNonce := signRawJWT(
		map[string]any{"alg": "ES256", "typ": "oauth-authz-req+jwt"},
		map[string]any{"iss": "https://v.example", "client_id": "https://v.example", "exp": nowSec + 300, "dcql_query": dcqlObj},
		signer,
	)
	if _, err := VerifyOID4VPRequestJWT(noNonce, signer.DID, nowSec); err == nil {
		t.Fatal("expected JAR missing nonce to fail")
	}
	// Future iat rejected
	futureIat := signRawJWT(
		map[string]any{"alg": "ES256", "typ": "oauth-authz-req+jwt"},
		map[string]any{"iss": "https://v.example", "client_id": "https://v.example", "nonce": "n1", "iat": nowSec + 600, "exp": nowSec + 900, "dcql_query": dcqlObj},
		signer,
	)
	if _, err := VerifyOID4VPRequestJWT(futureIat, signer.DID, nowSec); err == nil {
		t.Fatal("expected JAR with future iat to fail")
	}
	// Bad typ rejected
	badTyp := signRawJWT(
		map[string]any{"alg": "ES256", "typ": "JWT"},
		map[string]any{"iss": "https://v.example", "client_id": "https://v.example", "nonce": "n1", "exp": nowSec + 300, "dcql_query": dcqlObj},
		signer,
	)
	if _, err := VerifyOID4VPRequestJWT(badTyp, signer.DID, nowSec); err == nil {
		t.Fatal("expected JAR with wrong typ to fail")
	}

	// Strict holder triage rejects tampered JAR
	badReqJSON, _ := marshalJSONNoEscape(OID4VPRequestPayload{
		Protocol:         "openid4vp-v1-signed",
		Nonce:            "nonce-1",
		ClientID:         "https://verifier.example",
		DCQLQueryJSON:    dcql,
		SignedRequestJWT: badIss,
	})
	if res := TriageIncomingOID4VPRequestStrict(string(badReqJSON), signer.DID, nowSec+10); res.PolicyValid {
		t.Fatalf("expected TriageIncomingOID4VPRequestStrict to reject invalid JAR: %+v", res)
	}
	goodReqJSON, _ := marshalJSONNoEscape(OID4VPRequestPayload{
		Protocol:         "openid4vp-v1-signed",
		Nonce:            "nonce-1",
		ClientID:         "https://verifier.example",
		DCQLQueryJSON:    dcql,
		SignedRequestJWT: jar,
	})
	if res := TriageIncomingOID4VPRequestStrict(string(goodReqJSON), signer.DID, nowSec+10); !res.PolicyValid {
		t.Fatalf("expected TriageIncomingOID4VPRequestStrict to accept valid JAR: %+v", res)
	}

	// 2. Wildcard DCQL claim & allowlist checks
	if _, err := BuildStrictDCQLQuery("q", "mDL", []DCQLClaimSpec{{Namespace: "org.iso.18013.5.1", ClaimName: "*"}}, nil); err == nil {
		t.Fatal("expected BuildStrictDCQLQuery to reject wildcard claim")
	}
	wildcardDCQL := `{"credentials":[{"id":"q1","format":"mso_mdoc","claims":[{"path":["org.iso.18013.5.1","*"]}]}]}`
	if _, err := ValidateDCQLPolicy(wildcardDCQL, true, nil); err == nil {
		t.Fatal("expected ValidateDCQLPolicy to reject wildcard *")
	}
	nestedMyNumDCQL := `{"credentials":[{"id":"q1","format":"mso_mdoc","claims":[{"path":["jp.go.digital","nested","individualNumber"]}]}]}`
	if _, err := ValidateDCQLPolicy(nestedMyNumDCQL, false, nil); err == nil {
		t.Fatal("expected ValidateDCQLPolicy to reject nested camelCase individualNumber")
	}
	// Non-nil empty AllowedOID4VPClaims MUST deny all claims; bare "*" in allowlist MUST NOT allow; namespace:* MUST allow.
	if _, err := ValidateAgentOID4VPDCQLPolicy(dcql, true, nil, &DelegationConstraints{AllowedOID4VPClaims: []string{}}); err == nil {
		t.Fatal("expected non-nil empty AllowedOID4VPClaims to deny all claims")
	}
	if _, err := ValidateAgentOID4VPDCQLPolicy(dcql, true, nil, &DelegationConstraints{AllowedOID4VPClaims: []string{"*"}}); err == nil {
		t.Fatal("expected bare '*' in AllowedOID4VPClaims to be rejected")
	}
	if _, err := ValidateAgentOID4VPDCQLPolicy(dcql, true, nil, &DelegationConstraints{AllowedOID4VPClaims: []string{"org.iso.18013.5.1:*"}}); err != nil {
		t.Fatalf("expected namespace:* in AllowedOID4VPClaims to allow matching namespace, got %v", err)
	}
	if _, err := ValidateAgentOID4VPDCQLPolicy(dcql, true, nil, &DelegationConstraints{AllowedOID4VPClaims: nil}); err != nil {
		t.Fatalf("expected nil AllowedOID4VPClaims to be unrestricted, got %v", err)
	}

	// 3. Empty subkey.Scopes semantics: nil = unrestricted vs non-nil empty [] = zero scopes (deny!)
	vcScopes := []string{DelegationScopeInboxRead, DelegationScopeEnvelopeSend}
	if eff := ComputeEffectiveScopes(nil, vcScopes); len(eff) != 2 {
		t.Fatalf("expected nil manifestScopes to return all vcScopes, got %v", eff)
	}
	if eff := ComputeEffectiveScopes([]string{}, vcScopes); len(eff) != 0 {
		t.Fatalf("expected non-nil empty manifestScopes [] to return 0 scopes, got %v", eff)
	}

	// End-to-end check: Manifest with "scopes": [] preserves non-nil empty slice across JSON roundtrip and denies envelope!
	principal, _ := GenerateES256SigningKey()
	principalEnc, _ := GenerateXWingEncryptionKey("#p-enc")
	agent, _ := GenerateES256SigningKey()
	recipient, _ := GenerateES256SigningKey()
	recEnc, _ := GenerateXWingEncryptionKey("#r-enc")
	pEncEntry, _ := principalEnc.ManifestEntry()
	rEncEntry, _ := recEnc.ManifestEntry()
	agentPubJSON, _ := agent.PublicJWK.CanonicalJSON()

	senderManifestEmptyScopes, err := SignManifest(EndpointManifest{
		Schema:         ManifestSchemaV2,
		SubjectDID:     principal.DID,
		Seq:            1,
		UpdatedAt:      nowSec,
		ExpiresAt:      nowSec + 3600,
		EncryptionKeys: []ManifestEncryptionKey{pEncEntry},
		SigningKeys: []ManifestSigningKey{{
			ID:           "#agent-revoked-scopes",
			Alg:          AlgES256,
			ActorType:    ActorTypeAiAgent,
			ActorDID:     agent.DID,
			Scopes:       []string{}, // explicitly zero scopes!
			PublicKeyJWK: agentPubJSON,
		}},
		Relays: []RelayEndpoint{{Priority: 1, URL: "https://relay.example/api/delivery/v1", Provider: "custom"}},
	}, principal)
	if err != nil {
		t.Fatal(err)
	}
	// Roundtrip through JSON and confirm "scopes":[] survived and manifest still verifies!
	mRaw, err := marshalJSONNoEscape(senderManifestEmptyScopes)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(mRaw), `"scopes":[]`) {
		t.Fatalf("expected explicit empty scopes [] in marshaled manifest: %s", string(mRaw))
	}
	var mDecoded EndpointManifest
	if err := json.Unmarshal(mRaw, &mDecoded); err != nil {
		t.Fatal(err)
	}
	if mDecoded.SigningKeys[0].Scopes == nil || len(mDecoded.SigningKeys[0].Scopes) != 0 {
		t.Fatalf("expected non-nil empty Scopes after JSON unmarshal, got %#v", mDecoded.SigningKeys[0].Scopes)
	}
	if err := VerifySignedManifest(&mDecoded, nowSec+5); err != nil {
		t.Fatalf("VerifySignedManifest failed on manifest with explicit empty scopes []: %v", err)
	}

	recManifest, _ := SignManifest(EndpointManifest{
		Schema:         ManifestSchemaV2,
		SubjectDID:     recipient.DID,
		Seq:            1,
		UpdatedAt:      nowSec,
		ExpiresAt:      nowSec + 3600,
		EncryptionKeys: []ManifestEncryptionKey{rEncEntry},
		Relays:         []RelayEndpoint{{Priority: 1, URL: "https://relay.example/api/delivery/v1", Provider: "custom"}},
	}, recipient)
	vc, _ := IssueDelegationCredential(principal, AgentDelegationSubject{
		ID:           agent.DID,
		PrincipalDID: principal.DID,
		SigningKeyID: "#agent-revoked-scopes",
		ActorType:    ActorTypeAiAgent,
		AgentLabel:   "bot",
		Scopes:       []string{DelegationScopeEnvelopeSend},
	}, "", (nowSec-10)*1000, (nowSec+3600)*1000)
	digest, _ := ComputeDelegationDigest(vc)
	sealed, err := SealDeliveryEnvelope(SealEnvelopeRequest{
		Sender:             agent,
		SenderDID:          principal.DID,
		SenderSigningKeyID: principal.DID + "#agent-revoked-scopes",
		RecipientManifest:  recManifest,
		DocID:              "doc-empty-scopes",
		ContentType:        "application/json",
		NowSec:             nowSec,
		Payload: DeliveryPayload{
			Kind: "text",
			Text: "should be denied",
			Act: &ActorClaim{
				ActorType:        ActorTypeAiAgent,
				ActorDID:         agent.DID,
				OnBehalfOf:       principal.DID,
				SigningKeyID:     "#agent-revoked-scopes",
				DelegationDigest: digest,
				DelegationVC:     vc,
			},
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := OpenDeliveryEnvelope(sealed.Bytes, OpenEnvelopeOptions{
		RecipientKeys:       []*EncryptionKey{recEnc},
		RecipientDID:        recipient.DID,
		SenderManifest:      &mDecoded,
		RequiredAgentAction: DelegationScopeEnvelopeSend,
		NowSec:              nowSec,
	}); err == nil {
		t.Fatal("expected subkey with explicit empty scopes [] to deny envelope:send")
	}
}
