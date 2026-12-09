// SPDX-License-Identifier: MIT OR Apache-2.0
package send

import (
	"bytes"
	"encoding/hex"
	"testing"
)

func TestGoAgilityMatchesTypeScriptAndRustVectors(t *testing.T) {
	// 1. RFC 3713 Appendix A Camellia-256 block vector
	rfcKey, _ := hex.DecodeString("0123456789abcdeffedcba987654321000112233445566778899aabbccddeeff")
	rfcPt, _ := hex.DecodeString("0123456789abcdeffedcba9876543210")
	blk, err := NewCamellia256Cipher(rfcKey)
	if err != nil {
		t.Fatalf("NewCamellia256Cipher: %v", err)
	}
	var out [16]byte
	blk.Encrypt(out[:], rfcPt)
	if got, want := hex.EncodeToString(out[:]), "9acc237dff16d76c20ef7c919e3a7509"; got != want {
		t.Fatalf("RFC 3713 Camellia-256 mismatch: got %s, want %s", got, want)
	}
	var dec [16]byte
	blk.Decrypt(dec[:], out[:])
	if !bytes.Equal(dec[:], rfcPt) {
		t.Fatalf("Camellia-256 Decrypt mismatch")
	}

	// 2. Cross-language TS <-> Rust <-> Go Camellia-256-GCM vector
	key := bytes.Repeat([]byte{0x11}, 32)
	iv := bytes.Repeat([]byte{0x22}, 12)
	msg := []byte("sorane-cross-lang-agility-v3")
	aad := []byte("sorane-aad")
	wantCamCt, _ := hex.DecodeString("1f35f3090c2cc4b01e7171e751d2b1815fd57d54661b3968ae39ca6be54bcba680611c1147e1e72749a31b66")

	gotCamCt, err := AgileAEADEncrypt("Camellia-256-GCM", key, iv, msg, aad)
	if err != nil {
		t.Fatalf("Camellia-256-GCM encrypt: %v", err)
	}
	if !bytes.Equal(gotCamCt, wantCamCt) {
		t.Fatalf("Go Camellia-256-GCM != TS/Rust: got %x, want %x", gotCamCt, wantCamCt)
	}
	gotPt, err := AgileAEADDecrypt("Camellia-256-GCM", key, iv, wantCamCt, aad)
	if err != nil || !bytes.Equal(gotPt, msg) {
		t.Fatalf("Go Camellia-256-GCM decrypt failed: err=%v pt=%q", err, gotPt)
	}

	// 3. Cross-language TS <-> Rust <-> Go KMAC256 vector
	wantKmac := "be1a8cd64f9d7deb3b931df077617987a31a63d861cc2dda308bfd8d7ad313e8"
	gotKmac := hex.EncodeToString(KMAC256(key, msg, 32, []byte("sorane.delivery.kdf.v3")))
	if gotKmac != wantKmac {
		t.Fatalf("Go KMAC256 != TS/Rust: got %s, want %s", gotKmac, wantKmac)
	}

	// 4. RFC 8439 §2.8.2 ChaCha20-Poly1305 vector
	ccKey, _ := hex.DecodeString("808182838485868788898a8b8c8d8e8f909192939495969798999a9b9c9d9e9f")
	ccNonce, _ := hex.DecodeString("070000004041424344454647")
	ccAad, _ := hex.DecodeString("50515253c0c1c2c3c4c5c6c7")
	ccPt := []byte("Ladies and Gentlemen of the class of '99: If I could offer you only one tip for the future, sunscreen would be it.")
	wantCc := "d31a8d34648e60db7b86afbc53ef7ec2a4aded51296e08fea9e2b5a736ee62d6" +
		"3dbea45e8ca9671282fafb69da92728b1a71de0a9e060b2905d6a5b67ecd3b36" +
		"92ddbd7f2d778b8c9803aee328091b58fab324e4fad675945585808b4831d7bc" +
		"3ff4def08e4b7a9de576d26586cec64b61161ae10b594f09e26a7e902ecbd0600691"
	gotCc, err := AgileAEADEncrypt("ChaCha20-Poly1305", ccKey, ccNonce, ccPt, ccAad)
	if err != nil {
		t.Fatalf("ChaCha20-Poly1305 encrypt: %v", err)
	}
	if hex.EncodeToString(gotCc) != wantCc {
		t.Fatalf("ChaCha20-Poly1305 RFC 8439 mismatch")
	}
	gotCcPt, err := AgileAEADDecrypt("ChaCha20-Poly1305", ccKey, ccNonce, gotCc, ccAad)
	if err != nil || !bytes.Equal(gotCcPt, ccPt) {
		t.Fatalf("ChaCha20-Poly1305 decrypt failed: %v", err)
	}

	// 5. AES x Camellia Hybrid Cascade round-trip
	cascCt, err := AgileAEADEncrypt("AES256GCM+Camellia256GCM", key, iv, msg, aad)
	if err != nil {
		t.Fatalf("Cascade encrypt: %v", err)
	}
	cascPt, err := AgileAEADDecrypt("AES256GCM+Camellia256GCM", key, iv, cascCt, aad)
	if err != nil || !bytes.Equal(cascPt, msg) {
		t.Fatalf("Cascade decrypt failed: %v", err)
	}

	// 6. AgilityPolicy transitive family meet & fail-closed on empty families
	def := DefaultAgilityPolicy()
	if got := def.EffectiveState(); got != StateDenied {
		t.Fatalf("expected fail-closed StateDenied for empty families, got %s", got)
	}
	if got := def.EffectiveAlgorithmState("FN-DSA-512"); got != StateDenied {
		t.Fatalf("expected FN-DSA-512 denied by default, got %s", got)
	}
	if got := def.EffectiveAlgorithmState("Camellia-256-GCM"); got != StateDenied {
		t.Fatalf("expected Camellia-256-GCM denied by default, got %s", got)
	}
	sha2Denied := DefaultAgilityPolicy()
	sha2Denied.Families[FamilySHA2] = StateDenied
	if got := sha2Denied.EffectiveState(FamilySLHDSA, FamilySHA2); got != StateDenied {
		t.Fatalf("expected transitive denial for SLH-DSA-SHA2, got %s", got)
	}
	if got := sha2Denied.EffectiveAlgorithmState("ECDH-ES+HKDF-256"); got != StateDenied {
		t.Fatalf("expected transitive denial for ECDH-ES+HKDF-256 under sha2=denied, got %s", got)
	}
	sha3Denied := DefaultAgilityPolicy()
	sha3Denied.Families[FamilyCamellia] = StatePreferred
	sha3Denied.Families[FamilySHA3] = StateDenied
	if got := sha3Denied.EffectiveAlgorithmState("AES256GCM+Camellia256GCM"); got != StateDenied {
		t.Fatalf("expected transitive denial for Cascade under sha3=denied, got %s", got)
	}

	// 7. End-to-end CryptoCapabilities negotiation with ChaCha20-Poly1305 + KMAC256
	sender, err := GenerateES256SigningKey()
	if err != nil {
		t.Fatalf("keygen sender: %v", err)
	}
	recipRoot, err := GenerateES256SigningKey()
	if err != nil {
		t.Fatalf("keygen recipient: %v", err)
	}
	recipEnc, err := GenerateXWingEncryptionKey("#enc-xwing-1")
	if err != nil {
		t.Fatalf("keygen xwing: %v", err)
	}
	xwingEntry, err := recipEnc.ManifestEntry()
	if err != nil {
		t.Fatalf("manifest entry: %v", err)
	}
	now := int64(1770000000)
	manifest, err := SignManifest(EndpointManifest{
		Schema:         ManifestSchemaV2,
		SubjectDID:     recipRoot.DID,
		Seq:            1,
		UpdatedAt:      now,
		ExpiresAt:      now + 3600,
		EncryptionKeys: []ManifestEncryptionKey{xwingEntry},
		CryptoCapabilities: &CryptoCapabilities{
			AEAD: []string{"AES-256-GCM", "ChaCha20-Poly1305"},
			Hash: []string{"sha-256", "sha3-256"},
			KDF:  []string{"hkdf-sha256", "kmac256"},
		},
		Relays: []RelayEndpoint{{Priority: 1, URL: "https://relay.example.test", Provider: "custom"}},
	}, recipRoot)
	if err != nil {
		t.Fatalf("sign manifest with crypto_capabilities: %v", err)
	}
	if err := VerifySignedManifest(manifest, now); err != nil {
		t.Fatalf("verify manifest with crypto_capabilities: %v", err)
	}

	chachaPolicy := DefaultAgilityPolicy()
	chachaPolicy.Families[FamilyAES] = StateDenied
	chachaPolicy.Families[FamilyChaCha20] = StatePreferred
	chachaPolicy.Families[FamilySHA3] = StatePreferred
	sealed, err := SealDeliveryEnvelope(SealEnvelopeRequest{
		Sender:            sender,
		RecipientManifest: manifest,
		DocID:             "go-agile-1",
		ContentType:       "application/json",
		Payload:           map[string]any{"msg": "go-chacha-kmac"},
		NowSec:            now,
		AgilityPolicy:     &chachaPolicy,
	})
	if err != nil {
		t.Fatalf("seal with ChaCha20 policy: %v", err)
	}
	opened, err := OpenDeliveryEnvelope(sealed.Bytes, OpenEnvelopeOptions{
		RecipientKeys: []*EncryptionKey{recipEnc},
		RecipientDID:  recipRoot.DID,
		NowSec:        now,
		AgilityPolicy: &chachaPolicy,
	})
	if err != nil {
		t.Fatalf("open with ChaCha20 policy: %v", err)
	}
	if !bytes.Contains(opened.PayloadRaw, []byte("go-chacha-kmac")) {
		t.Fatalf("unexpected opened payload: %s", string(opened.PayloadRaw))
	}
	// Denying ChaCha20 must reject opening the ChaCha20-sealed envelope
	noChaCha := DefaultAgilityPolicy()
	noChaCha.Families[FamilyChaCha20] = StateDenied
	if _, err := OpenDeliveryEnvelope(sealed.Bytes, OpenEnvelopeOptions{
		RecipientKeys: []*EncryptionKey{recipEnc},
		RecipientDID:  recipRoot.DID,
		NowSec:        now,
		AgilityPolicy: &noChaCha,
	}); err == nil {
		t.Fatalf("expected error when opening ChaCha20 envelope under chacha20=denied")
	}
}

func TestGoCNSA2MLKEM1024AndSHA384512Roundtrip(t *testing.T) {
	senderRoot, err := GenerateES256SigningKey()
	if err != nil {
		t.Fatalf("GenerateES256SigningKey sender: %v", err)
	}
	recipRoot, err := GenerateES256SigningKey()
	if err != nil {
		t.Fatalf("GenerateES256SigningKey recip: %v", err)
	}
	recipEnc, err := GenerateMLKEM1024EncryptionKey("#enc-mlkem1024")
	if err != nil {
		t.Fatalf("GenerateMLKEM1024EncryptionKey: %v", err)
	}
	// Verify JWK roundtrip for ML-KEM-1024
	restoredEnc, err := EncryptionKeyFromJWK(recipEnc.PrivateJWKMap())
	if err != nil {
		t.Fatalf("EncryptionKeyFromJWK ML-KEM-1024: %v", err)
	}
	if restoredEnc.PublicJWK.Pub != recipEnc.PublicJWK.Pub {
		t.Fatalf("ML-KEM-1024 public key mismatch after JWK roundtrip")
	}
	mlkemEntry, err := recipEnc.ManifestEntry()
	if err != nil {
		t.Fatalf("ManifestEntry ML-KEM-1024: %v", err)
	}

	now := int64(1_770_000_000)
	requirePQC := true
	manifest, err := SignManifest(EndpointManifest{
		Schema:         ManifestSchemaV2,
		SubjectDID:     recipRoot.DID,
		Seq:            1,
		UpdatedAt:      now,
		ExpiresAt:      now + 3600,
		EncryptionKeys: []ManifestEncryptionKey{mlkemEntry},
		SubmissionPolicy: &SubmissionPolicy{
			RequirePQCEncryption: &requirePQC,
		},
		CryptoCapabilities: &CryptoCapabilities{
			AEAD: []string{"AES-256-GCM"},
			KDF:  []string{"hkdf-sha384", "hkdf-sha512"},
			Hash: []string{"sha-384", "sha-512"},
		},
		Relays: []RelayEndpoint{{Priority: 1, URL: "https://relay.example.test", Provider: "custom"}},
	}, recipRoot)
	if err != nil {
		t.Fatalf("SignManifest ML-KEM-1024: %v", err)
	}

	sealed, err := SealDeliveryEnvelope(SealEnvelopeRequest{
		Sender:            senderRoot,
		RecipientManifest: manifest,
		DocID:             "doc-go-cnsa2",
		ContentType:       "application/json",
		Payload:           map[string]any{"suite": "ml-kem-1024+hkdf-sha384"},
		NowSec:            now,
	})
	if err != nil {
		t.Fatalf("SealDeliveryEnvelope ML-KEM-1024: %v", err)
	}

	opened, err := OpenDeliveryEnvelope(sealed.Bytes, OpenEnvelopeOptions{
		RecipientKeys: []*EncryptionKey{restoredEnc},
		RecipientDID:  recipRoot.DID,
		NowSec:        now,
	})
	if err != nil {
		t.Fatalf("OpenDeliveryEnvelope ML-KEM-1024: %v", err)
	}
	if !bytes.Contains(opened.PayloadRaw, []byte("ml-kem-1024+hkdf-sha384")) {
		t.Fatalf("unexpected opened payload: %s", string(opened.PayloadRaw))
	}

	// Verify SHA-384 / SHA-512 ComputeHash lengths
	h384, err := ComputeHash("sha-384", []byte("cnsa2"))
	if err != nil || len(h384) != 48 {
		t.Fatalf("ComputeHash sha-384 failed: len=%d err=%v", len(h384), err)
	}
	h512, err := ComputeHash("sha-512", []byte("cnsa2"))
	if err != nil || len(h512) != 64 {
		t.Fatalf("ComputeHash sha-512 failed: len=%d err=%v", len(h512), err)
	}

	// Verify Cat. 5 SLH-DSA variants pass Level 5 policy floor
	level5Policy := DefaultAgilityPolicy()
	level5Policy.MinQuantumSecurityLevel = 5
	if got := level5Policy.EffectiveAlgorithmState("SLH-DSA-SHA2-256f"); !got.CanMint() {
		t.Fatalf("expected SLH-DSA-SHA2-256f to pass Level 5 floor, got %s", got)
	}
	if got := level5Policy.EffectiveAlgorithmState("SLH-DSA-SHAKE-256f"); !got.CanMint() {
		t.Fatalf("expected SLH-DSA-SHAKE-256f to pass Level 5 floor, got %s", got)
	}
	if got := level5Policy.EffectiveAlgorithmState("SLH-DSA-SHA2-128f"); got != StateDenied {
		t.Fatalf("expected SLH-DSA-SHA2-128f (Level 1) to be denied under Level 5 floor, got %s", got)
	}
}
