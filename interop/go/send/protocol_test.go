// SPDX-License-Identifier: MIT OR Apache-2.0

package send_test

import (
	"bytes"
	"compress/flate"
	"encoding/json"
	"errors"
	"os"
	"strings"
	"testing"

	"github.com/sorane-dev/send/interop/go/send"
)

func TestStrictCBOR(t *testing.T) {
	valid, err := send.EncodeCBOR([]any{uint64(1), "ok"})
	if err != nil {
		t.Fatalf("EncodeCBOR: %v", err)
	}
	if _, err := send.DecodeCBORExact(valid); err != nil {
		t.Fatalf("DecodeCBORExact valid: %v", err)
	}

	// Trailing byte must be rejected.
	withTrailing := append(append([]byte(nil), valid...), 0x00)
	if _, err := send.DecodeCBORExact(withTrailing); !errors.Is(err, send.ErrCBORTrailingBytes) {
		t.Fatalf("expected ErrCBORTrailingBytes, got %v", err)
	}

	// Duplicate map key {1: 10, 1: 20} -> a2 01 0a 01 14 must be rejected.
	dupMap := []byte{0xa2, 0x01, 0x0a, 0x01, 0x14}
	if _, err := send.DecodeCBORExact(dupMap); err == nil {
		t.Fatal("expected duplicate map key error, got nil")
	}

	// Deep nesting (>32) must be rejected.
	deep := make([]byte, 40)
	for i := 0; i < 39; i++ {
		deep[i] = 0x81 // 1-element array
	}
	deep[39] = 0x01
	if _, err := send.DecodeCBORExact(deep); err == nil {
		t.Fatal("expected nesting depth error, got nil")
	}
}

func TestXWingRoundtripAndImplicitRejection(t *testing.T) {
	kp, err := send.GenerateXWingKeyPair()
	if err != nil {
		t.Fatalf("GenerateXWingKeyPair: %v", err)
	}
	defer kp.Zeroize()

	if len(kp.PublicKey()) != send.XWingPublicKeySize {
		t.Fatalf("unexpected public key size: %d", len(kp.PublicKey()))
	}

	// Deterministic reconstruction from 32-byte seed must yield identical public key.
	kp2, err := send.NewXWingPrivateKeyFromSeed(kp.Seed())
	if err != nil {
		t.Fatalf("NewXWingPrivateKeyFromSeed: %v", err)
	}
	if !bytes.Equal(kp.PublicKey(), kp2.PublicKey()) {
		t.Fatal("reconstructed X-Wing public key mismatch")
	}

	ct, ss1, err := send.XWingEncapsulate(kp.PublicKey())
	if err != nil {
		t.Fatalf("XWingEncapsulate: %v", err)
	}
	if len(ct) != send.XWingCiphertextSize || len(ss1) != send.XWingSharedSecretSize {
		t.Fatalf("unexpected sizes: ct=%d ss=%d", len(ct), len(ss1))
	}

	ss2, err := kp.Decapsulate(ct)
	if err != nil {
		t.Fatalf("Decapsulate: %v", err)
	}
	if !bytes.Equal(ss1, ss2) {
		t.Fatal("shared secret mismatch")
	}

	// Flipping a single bit in ciphertext must yield a different shared secret (IND-CCA2).
	tampered := append([]byte(nil), ct...)
	tampered[0] ^= 0x01
	ssBad, err := kp.Decapsulate(tampered)
	if err == nil && bytes.Equal(ss1, ssBad) {
		t.Fatal("tampered ciphertext unexpectedly produced matching shared secret")
	}
}

func TestXWingEnvelopeHNDLAndFallback(t *testing.T) {
	sender, err := send.GenerateES256SigningKey()
	if err != nil {
		t.Fatal(err)
	}
	recipient, err := send.GenerateES256SigningKey()
	if err != nil {
		t.Fatal(err)
	}
	recXWing, err := send.GenerateXWingEncryptionKey("#enc-xwing")
	if err != nil {
		t.Fatal(err)
	}
	recP256, err := send.GenerateP256EncryptionKey("#enc-p256")
	if err != nil {
		t.Fatal(err)
	}

	xwingEntry, err := recXWing.ManifestEntry()
	if err != nil {
		t.Fatal(err)
	}
	p256Entry, err := recP256.ManifestEntry()
	if err != nil {
		t.Fatal(err)
	}

	const now int64 = 1_800_000_000
	manifest, err := send.SignManifest(send.EndpointManifest{
		Schema:         send.ManifestSchemaV2,
		SubjectDID:     recipient.DID,
		Seq:            1,
		UpdatedAt:      now,
		ExpiresAt:      now + 86400,
		EncryptionKeys: []send.ManifestEncryptionKey{xwingEntry, p256Entry},
		Relays: []send.RelayEndpoint{
			{Priority: 1, URL: "https://relay.example/api/delivery/v1", Provider: "custom"},
		},
	}, recipient)
	if err != nil {
		t.Fatalf("SignManifest: %v", err)
	}
	if err := send.VerifySignedManifest(manifest, now); err != nil {
		t.Fatalf("VerifySignedManifest: %v", err)
	}

	payload := map[string]any{
		"kind":       "webrtc.answer",
		"body":       map[string]any{"type": "text", "text": "v=0"},
		"expires_at": now + 30,
	}
	sealed, err := send.SealDeliveryEnvelope(send.SealEnvelopeRequest{
		Sender:            sender,
		RecipientManifest: manifest,
		DocID:             "doc-go-001",
		ContentType:       "application/json",
		Payload:           payload,
		DocSHA256:         "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef",
		NowSec:            now,
	})
	if err != nil {
		t.Fatalf("SealDeliveryEnvelope: %v", err)
	}

	// X-Wing opens it.
	opened, err := send.OpenDeliveryEnvelopeString(sealed.Envelope, send.OpenEnvelopeOptions{
		RecipientKeys: []*send.EncryptionKey{recXWing},
		RecipientDID:  recipient.DID,
		DocSHA256:     "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef",
		NowSec:        now + 5,
	})
	if err != nil {
		t.Fatalf("OpenDeliveryEnvelopeString: %v", err)
	}
	if opened.EnvelopeID != sealed.EnvelopeID || opened.SenderDID != sender.DID {
		t.Fatalf("unexpected opened metadata: %+v", opened)
	}

	// HNDL protection: P-256 key MUST NOT open an envelope when X-Wing was present in manifest.
	if _, err := send.OpenDeliveryEnvelope(sealed.Bytes, send.OpenEnvelopeOptions{
		RecipientKeys: []*send.EncryptionKey{recP256},
		RecipientDID:  recipient.DID,
		DocSHA256:     "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef",
		NowSec:        now + 5,
	}); err == nil {
		t.Fatal("P-256 classical key opened X-Wing-protected envelope (HNDL violation)")
	}

	// Wrong doc_sha256 fails AAD verification.
	if _, err := send.OpenDeliveryEnvelope(sealed.Bytes, send.OpenEnvelopeOptions{
		RecipientKeys: []*send.EncryptionKey{recXWing},
		RecipientDID:  recipient.DID,
		DocSHA256:     "deadbeef",
		NowSec:        now + 5,
	}); err == nil {
		t.Fatal("expected AAD mismatch failure")
	}

	// Expired payload fails.
	if _, err := send.OpenDeliveryEnvelope(sealed.Bytes, send.OpenEnvelopeOptions{
		RecipientKeys: []*send.EncryptionKey{recXWing},
		RecipientDID:  recipient.DID,
		DocSHA256:     "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef",
		NowSec:        now + 60,
	}); !errors.Is(err, send.ErrExpired) {
		t.Fatalf("expected ErrExpired, got %v", err)
	}

	// P-256-only manifest fallback works cleanly.
	p256Manifest, err := send.SignManifest(send.EndpointManifest{
		Schema:         send.ManifestSchemaV2,
		SubjectDID:     recipient.DID,
		Seq:            2,
		UpdatedAt:      now,
		ExpiresAt:      now + 86400,
		EncryptionKeys: []send.ManifestEncryptionKey{p256Entry},
		Relays: []send.RelayEndpoint{
			{Priority: 1, URL: "https://relay.example/api/delivery/v1", Provider: "custom"},
		},
	}, recipient)
	if err != nil {
		t.Fatal(err)
	}
	sealedP256, err := send.SealDeliveryEnvelope(send.SealEnvelopeRequest{
		Sender:            sender,
		RecipientManifest: p256Manifest,
		DocID:             "doc-p256",
		ContentType:       "text/plain",
		Payload:           map[string]any{"msg": "classical fallback"},
		NowSec:            now,
	})
	if err != nil {
		t.Fatalf("SealDeliveryEnvelope P-256: %v", err)
	}
	if _, err := send.OpenDeliveryEnvelope(sealedP256.Bytes, send.OpenEnvelopeOptions{
		RecipientKeys: []*send.EncryptionKey{recP256},
		RecipientDID:  recipient.DID,
		NowSec:        now,
	}); err != nil {
		t.Fatalf("OpenDeliveryEnvelope P-256: %v", err)
	}
}

func TestOperationalSigningSubkey(t *testing.T) {
	senderRoot, err := send.GenerateES256SigningKey()
	if err != nil {
		t.Fatal(err)
	}
	senderSub, err := send.GenerateES256SigningKey()
	if err != nil {
		t.Fatal(err)
	}
	recipient, err := send.GenerateES256SigningKey()
	if err != nil {
		t.Fatal(err)
	}
	recEnc, err := send.GenerateXWingEncryptionKey("#enc-1")
	if err != nil {
		t.Fatal(err)
	}
	senderEnc, err := send.GenerateXWingEncryptionKey("#enc-s1")
	if err != nil {
		t.Fatal(err)
	}

	const now int64 = 1_800_000_000
	exp := now + 3600
	subCanon, err := senderSub.PublicJWK.CanonicalJSON()
	if err != nil {
		t.Fatal(err)
	}
	senderEncEntry, _ := senderEnc.ManifestEntry()
	senderManifest, err := send.SignManifest(send.EndpointManifest{
		Schema:         send.ManifestSchemaV2,
		SubjectDID:     senderRoot.DID,
		Seq:            1,
		UpdatedAt:      now,
		ExpiresAt:      now + 86400,
		EncryptionKeys: []send.ManifestEncryptionKey{senderEncEntry},
		SigningKeys: []send.ManifestSigningKey{
			{ID: "#device-laptop", Alg: send.AlgES256, ExpiresAt: &exp, PublicKeyJWK: subCanon},
		},
		Relays: []send.RelayEndpoint{{Priority: 1, URL: "https://r.example/api/delivery/v1", Provider: "custom"}},
	}, senderRoot)
	if err != nil {
		t.Fatal(err)
	}

	recEncEntry, _ := recEnc.ManifestEntry()
	recManifest, err := send.SignManifest(send.EndpointManifest{
		Schema:         send.ManifestSchemaV2,
		SubjectDID:     recipient.DID,
		Seq:            1,
		UpdatedAt:      now,
		ExpiresAt:      now + 86400,
		EncryptionKeys: []send.ManifestEncryptionKey{recEncEntry},
		Relays:         []send.RelayEndpoint{{Priority: 1, URL: "https://r.example/api/delivery/v1", Provider: "custom"}},
	}, recipient)
	if err != nil {
		t.Fatal(err)
	}

	sealed, err := send.SealDeliveryEnvelope(send.SealEnvelopeRequest{
		Sender:             senderSub,
		SenderDID:          senderRoot.DID,
		SenderSigningKeyID: senderRoot.DID + "#device-laptop",
		RecipientManifest:  recManifest,
		DocID:              "doc-subkey",
		ContentType:        "application/json",
		Payload:            map[string]any{"hello": "subkey"},
		NowSec:             now,
	})
	if err != nil {
		t.Fatalf("SealDeliveryEnvelope subkey: %v", err)
	}

	// Fails without senderManifest.
	if _, err := send.OpenDeliveryEnvelope(sealed.Bytes, send.OpenEnvelopeOptions{
		RecipientKeys: []*send.EncryptionKey{recEnc},
		RecipientDID:  recipient.DID,
		NowSec:        now + 10,
	}); err == nil {
		t.Fatal("expected failure without sender manifest")
	}

	// Succeeds with senderManifest before subkey expiry.
	if _, err := send.OpenDeliveryEnvelope(sealed.Bytes, send.OpenEnvelopeOptions{
		RecipientKeys:  []*send.EncryptionKey{recEnc},
		RecipientDID:   recipient.DID,
		SenderManifest: senderManifest,
		NowSec:         now + 10,
	}); err != nil {
		t.Fatalf("OpenDeliveryEnvelope with subkey failed: %v", err)
	}

	// Fails after subkey expiry.
	if _, err := send.OpenDeliveryEnvelope(sealed.Bytes, send.OpenEnvelopeOptions{
		RecipientKeys:  []*send.EncryptionKey{recEnc},
		RecipientDID:   recipient.DID,
		SenderManifest: senderManifest,
		NowSec:         exp + 1,
	}); !errors.Is(err, send.ErrExpired) {
		t.Fatalf("expected ErrExpired for expired subkey, got %v", err)
	}
}

func TestDeflateBombRejected(t *testing.T) {
	// Build a 3 MiB zero payload that compresses to ~3 KiB (ratio ~1000x > 200x, exceeds 1 MiB floor).
	var buf bytes.Buffer
	w, err := flate.NewWriter(&buf, flate.BestCompression)
	if err != nil {
		t.Fatal(err)
	}
	zeros := make([]byte, 3*1024*1024)
	if _, err := w.Write(zeros); err != nil {
		t.Fatal(err)
	}
	if err := w.Close(); err != nil {
		t.Fatal(err)
	}
	// Verify the bomb compresses well below 3 MiB / 200.
	if buf.Len()*send.MaxDecompressionRatio >= len(zeros) {
		t.Fatalf("bomb did not compress enough: %d bytes", buf.Len())
	}

	// Exercise bomb via Seal/Open by checking a huge compressible text payload exceeds ratio cap?
	// Instead, directly craft a valid 4 MiB JSON string (still > 200x compression ratio & > 1 MiB floor)
	// and verify OpenDeliveryEnvelope rejects it with ErrDecompressLimit.
	sender, _ := send.GenerateES256SigningKey()
	recipient, _ := send.GenerateES256SigningKey()
	recEnc, _ := send.GenerateXWingEncryptionKey("#enc-1")
	entry, _ := recEnc.ManifestEntry()
	const now int64 = 1_800_000_000
	manifest, err := send.SignManifest(send.EndpointManifest{
		Schema:         send.ManifestSchemaV2,
		SubjectDID:     recipient.DID,
		Seq:            1,
		UpdatedAt:      now,
		ExpiresAt:      now + 86400,
		EncryptionKeys: []send.ManifestEncryptionKey{entry},
		Relays:         []send.RelayEndpoint{{Priority: 1, URL: "https://r.example/api/delivery/v1", Provider: "custom"}},
	}, recipient)
	if err != nil {
		t.Fatal(err)
	}
	sealed, err := send.SealDeliveryEnvelope(send.SealEnvelopeRequest{
		Sender:            sender,
		RecipientManifest: manifest,
		DocID:             "bomb",
		ContentType:       "application/json",
		Payload:           map[string]any{"pad": string(bytes.Repeat([]byte("A"), 4*1024*1024))},
		NowSec:            now,
	})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := send.OpenDeliveryEnvelope(sealed.Bytes, send.OpenEnvelopeOptions{
		RecipientKeys: []*send.EncryptionKey{recEnc},
		RecipientDID:  recipient.DID,
		NowSec:        now,
	}); !errors.Is(err, send.ErrDecompressLimit) {
		t.Fatalf("expected ErrDecompressLimit for high-ratio deflate payload, got %v", err)
	}
}

func TestChunkedBlobRoundtripAndTampering(t *testing.T) {
	data := make([]byte, 100_000)
	for i := range data {
		data[i] = byte((i*13 + 7) & 0xff)
	}
	const chunkSize = 32 * 1024
	enc, err := send.NewChunkEncryptor("doc-go-chunk-1", chunkSize)
	if err != nil {
		t.Fatal(err)
	}
	var encChunks [][]byte
	for off := 0; off < len(data); off += chunkSize {
		end := min(off+chunkSize, len(data))
		isLast := end == len(data)
		c, err := enc.EncryptChunk(data[off:end], isLast)
		if err != nil {
			t.Fatal(err)
		}
		encChunks = append(encChunks, c)
	}
	ref := enc.Finish("test.bin", "application/octet-stream")
	if *ref.ChunkCount != 4 {
		t.Fatalf("expected 4 chunks, got %d", *ref.ChunkCount)
	}

	// Happy path
	dec, err := send.NewChunkDecryptor(&ref, "doc-go-chunk-1")
	if err != nil {
		t.Fatal(err)
	}
	var plain bytes.Buffer
	for _, c := range encChunks {
		p, err := dec.DecryptChunk(c)
		if err != nil {
			t.Fatal(err)
		}
		plain.Write(p)
	}
	if err := dec.Finish(); err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(plain.Bytes(), data) {
		t.Fatal("decrypted chunked data mismatch")
	}

	// Reordering must fail.
	decReorder, _ := send.NewChunkDecryptor(&ref, "doc-go-chunk-1")
	if _, err := decReorder.DecryptChunk(encChunks[1]); err == nil {
		t.Fatal("expected reordering error")
	}

	// Truncation must fail.
	decTrunc, _ := send.NewChunkDecryptor(&ref, "doc-go-chunk-1")
	for _, c := range encChunks[:3] {
		if _, err := decTrunc.DecryptChunk(c); err != nil {
			t.Fatal(err)
		}
	}
	if err := decTrunc.Finish(); !errors.Is(err, send.ErrChunkTruncated) {
		t.Fatalf("expected ErrChunkTruncated, got %v", err)
	}

	// Single-shot DecryptBlobBytes helper works on concatenated chunked stream.
	concat := bytes.Join(encChunks, nil)
	joinedPlain, err := send.DecryptBlobBytes(concat, &ref, "doc-go-chunk-1")
	if err != nil {
		t.Fatalf("DecryptBlobBytes chunked: %v", err)
	}
	if !bytes.Equal(joinedPlain, data) {
		t.Fatal("DecryptBlobBytes chunked mismatch")
	}
}

func TestReceiptCredentialAndKeySuccession(t *testing.T) {
	issuer, _ := send.GenerateES256SigningKey()
	other, _ := send.GenerateES256SigningKey()

	vc, err := send.IssueReceiptCredential(
		"SubmissionReceiptCredential",
		map[string]any{
			"envelope_id":  "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
			"submitted_at": 1700000000000,
		},
		issuer,
		"2026-12-02T00:00:00.000Z",
		nil,
	)
	if err != nil {
		t.Fatalf("IssueReceiptCredential: %v", err)
	}
	if err := send.VerifyReceiptCredential(vc, issuer.DID); err != nil {
		t.Fatalf("VerifyReceiptCredential: %v", err)
	}
	if err := send.VerifyReceiptCredential(vc, other.DID); !errors.Is(err, send.ErrUntrustedIssuer) {
		t.Fatalf("expected ErrUntrustedIssuer, got %v", err)
	}

	// Round-trip through JSON to verify json.Number canonicalization stability.
	raw, err := json.Marshal(vc)
	if err != nil {
		t.Fatal(err)
	}
	var decoded send.DeliveryReceiptCredential
	if err := json.Unmarshal(raw, &decoded); err != nil {
		t.Fatal(err)
	}
	if err := send.VerifyReceiptCredential(&decoded, issuer.DID); err != nil {
		t.Fatalf("VerifyReceiptCredential after JSON roundtrip: %v", err)
	}

	// Tampering must fail.
	decoded.CredentialSubject["submitted_at"] = 9999
	if err := send.VerifyReceiptCredential(&decoded, issuer.DID); err == nil {
		t.Fatal("expected tampered receipt verification to fail")
	}

	// KeySuccessionCert
	cert, err := send.SignKeySuccession(issuer, other, 1_800_000_000)
	if err != nil {
		t.Fatalf("SignKeySuccession: %v", err)
	}
	if err := send.VerifyKeySuccession(cert); err != nil {
		t.Fatalf("VerifyKeySuccession: %v", err)
	}
	cert.IssuedAt++
	if err := send.VerifyKeySuccession(cert); err == nil {
		t.Fatal("expected tampered KeySuccessionCert to fail")
	}
}

func TestManifestProfileESubmissionPolicyCanonicalParity(t *testing.T) {
	root, err := send.GenerateES256SigningKey()
	if err != nil {
		t.Fatal(err)
	}
	enc, err := send.GenerateXWingEncryptionKey("#enc-1")
	if err != nil {
		t.Fatal(err)
	}
	encEntry, err := enc.ManifestEntry()
	if err != nil {
		t.Fatal(err)
	}
	allowAgents := true
	requireCountersign := true
	now := int64(1_800_000_000)
	manifest, err := send.SignManifest(send.EndpointManifest{
		Schema:         send.ManifestSchemaV2,
		SubjectDID:     root.DID,
		Seq:            1,
		UpdatedAt:      now,
		ExpiresAt:      now + 3600,
		EncryptionKeys: []send.ManifestEncryptionKey{encEntry},
		SubmissionPolicy: &send.SubmissionPolicy{
			MinTrustLevel:                    "idp_verified",
			AllowDelegatedAgents:             &allowAgents,
			RequireHumanCountersignForAgents: &requireCountersign,
			BlockedAgentPayloadKinds:         []string{"oid4vp.response"},
		},
		Relays: []send.RelayEndpoint{{Priority: 1, URL: "https://relay.example.jp", Provider: "custom"}},
	}, root)
	if err != nil {
		t.Fatalf("SignManifest: %v", err)
	}
	raw, err := json.Marshal(manifest)
	if err != nil {
		t.Fatal(err)
	}
	var decoded send.EndpointManifest
	if err := json.Unmarshal(raw, &decoded); err != nil {
		t.Fatal(err)
	}
	if err := send.VerifySignedManifest(&decoded, now+10); err != nil {
		t.Fatalf("VerifySignedManifest with Profile E SubmissionPolicy failed: %v", err)
	}
	canon, err := send.CanonicalManifestPayloadBytes(&decoded)
	if err != nil {
		t.Fatal(err)
	}
	s := string(canon)
	for _, want := range []string{
		`"allow_delegated_agents":true`,
		`"require_human_countersign_for_agents":true`,
		`"blocked_agent_payload_kinds":["oid4vp.response"]`,
	} {
		if !strings.Contains(s, want) {
			t.Fatalf("canonical manifest missing %s: %s", want, s)
		}
	}
}

func TestSharedReceiptVerificationContract(t *testing.T) {
	raw, err := os.ReadFile("../../../test/fixtures/receipt-verification.json")
	if err != nil {
		t.Fatal(err)
	}
	var cases []struct {
		Type    string
		Subject map[string]any
		Valid   bool
	}
	if err := json.Unmarshal(raw, &cases); err != nil {
		t.Fatal(err)
	}
	issuer, err := send.GenerateES256SigningKey()
	if err != nil {
		t.Fatal(err)
	}
	for _, c := range cases {
		vc, err := send.IssueReceiptCredential(c.Type, c.Subject, issuer, "2026-12-02T00:00:00Z", nil)
		if err != nil {
			t.Fatal(err)
		}
		if err := send.VerifyReceiptCredential(vc, issuer.DID); (err == nil) != c.Valid {
			t.Fatalf("unexpected verification for %v: %v", c, err)
		}
	}
}

func TestSharedReceiptWire(t *testing.T) {
	raw, err := os.ReadFile("../../../test/fixtures/receipt-wire.json")
	if err != nil {
		t.Fatal(err)
	}
	var fixture struct {
		Receipt json.RawMessage
		Changes [][2]json.RawMessage
	}
	if err = json.Unmarshal(raw, &fixture); err != nil {
		t.Fatal(err)
	}
	var original send.DeliveryReceiptCredential
	if err = json.Unmarshal(fixture.Receipt, &original); err != nil {
		t.Fatal(err)
	}
	if err = send.VerifyReceiptCredential(&original, original.Issuer); err != nil {
		t.Fatal(err)
	}
	for _, change := range fixture.Changes {
		var path string
		var obj map[string]any
		var replacement any
		if err = json.Unmarshal(change[0], &path); err != nil {
			t.Fatal(err)
		}
		if err = json.Unmarshal(change[1], &replacement); err != nil {
			t.Fatal(err)
		}
		if err = json.Unmarshal(fixture.Receipt, &obj); err != nil {
			t.Fatal(err)
		}
		if parent, key, ok := strings.Cut(path, "."); ok {
			obj[parent].(map[string]any)[key] = replacement
		} else {
			obj[path] = replacement
		}
		data, err := json.Marshal(obj)
		if err != nil {
			t.Fatal(err)
		}
		var changed send.DeliveryReceiptCredential
		if json.Unmarshal(data, &changed) == nil && send.VerifyReceiptCredential(&changed, original.Issuer) == nil {
			t.Fatalf("accepted change at %s", path)
		}
	}
}
