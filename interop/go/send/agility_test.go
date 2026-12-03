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

	// 6. AgilityPolicy transitive family meet
	sha2Denied := DefaultAgilityPolicy()
	sha2Denied.Families[FamilySHA2] = StateDenied
	if got := sha2Denied.EffectiveState(FamilySLHDSA, FamilySHA2); got != StateDenied {
		t.Fatalf("expected transitive denial for SLH-DSA-SHA2, got %s", got)
	}
}
