package send

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/base64"
	"encoding/json"
	"errors"
	"math/big"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"os"
	"path/filepath"
	"runtime"
	"testing"
	"time"

	"github.com/fxamacker/cbor/v2"
)

func TestSSRFGuardAndDialerControl(t *testing.T) {
	badURLs := []string{
		"http://example.com/.well-known/sorane-send.json",
		"https://user:pass@example.com/blob",
		"https://example.com:8443/blob",
		"https://localhost/blob",
		"https://sub.localhost/blob",
		"https://printer.local/blob",
		"https://metadata.google.internal/computeMetadata/v1/",
		"https://127.0.0.1/blob",
		"https://10.0.0.1/blob",
		"https://100.64.0.1/blob",
		"https://169.254.169.254/latest/meta-data/",
		"https://172.16.5.4/blob",
		"https://192.168.1.1/blob",
		"https://[::1]/blob",
		"https://[fc00::1]/blob",
		"https://[fe80::1]/blob",
		"https://[::ffff:127.0.0.1]/blob",
	}
	for _, raw := range badURLs {
		if _, err := ValidateHTTPSURL(raw); err == nil {
			t.Fatalf("expected SSRF rejection for %s", raw)
		}
	}
	if _, err := ValidateHTTPSURL("https://example.com/.well-known/sorane-send.json"); err != nil {
		t.Fatalf("unexpected error for public https URL: %v", err)
	}
	if _, err := ValidateHTTPSURL("https://example.com:443/blob"); err != nil {
		t.Fatalf("unexpected error for explicit 443 URL: %v", err)
	}
	if IsBlockedIP(netip.MustParseAddr("93.184.216.34")) {
		t.Fatalf("public IP should not be blocked")
	}

	// Verify Dialer.Control actually blocks connections to 127.0.0.1 even on a real listening socket
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusOK)
	}))
	defer srv.Close()

	ssrfClient := NewSSRFSafeHTTPClient(5 * time.Second)
	if _, err := ssrfClient.Get(srv.URL); err == nil {
		t.Fatalf("expected Dialer.Control to block loopback connection to %s", srv.URL)
	}
}

func TestTofuVaultKeySuccessionAndEncryptedStorage(t *testing.T) {
	alice, err := GenerateIdentity()
	if err != nil {
		t.Fatal(err)
	}
	aliceNext, err := GenerateIdentity()
	if err != nil {
		t.Fatal(err)
	}
	attacker, err := GenerateIdentity()
	if err != nil {
		t.Fatal(err)
	}

	aliceKH, _ := alice.KeyHash()
	aliceNextKH, _ := aliceNext.KeyHash()
	attackerKH, _ := attacker.KeyHash()

	vault := NewTofuVault()
	if _, err := vault.PinOrVerify("alice@example.jp", alice.Signing.DID, aliceKH, nil); err != nil {
		t.Fatal(err)
	}
	if _, err := vault.PinOrVerify("alice@example.jp", attacker.Signing.DID, attackerKH, nil); !errors.Is(err, ErrTofuKeyMismatch) {
		t.Fatalf("expected ErrTofuKeyMismatch, got %v", err)
	}

	cert, err := SignKeySuccession(alice.Signing, aliceNext.Signing, time.Now().Unix())
	if err != nil {
		t.Fatal(err)
	}
	updated, err := vault.ApplyKeySuccession("alice@example.jp", cert)
	if err != nil {
		t.Fatal(err)
	}
	if updated.DID != aliceNext.Signing.DID || updated.KeyHash != aliceNextKH {
		t.Fatalf("expected rotated DID & key_hash, got %+v", updated)
	}

	// Encrypted file persistence (0600 permissions)
	tmpDir := t.TempDir()
	idPath := filepath.Join(tmpDir, "identity.vault.json")
	tofuPath := filepath.Join(tmpDir, "tofu.vault.json")

	// Use fast 100k iterations for vault envelope unit check + full helper roundtrip
	env, err := EncryptVaultBytesWithIterations([]byte("secret-payload"), "pass-123", 100_000)
	if err != nil {
		t.Fatal(err)
	}
	plain, err := DecryptVaultBytes(env, "pass-123")
	if err != nil || string(plain) != "secret-payload" {
		t.Fatalf("decrypt failed: %v", err)
	}
	if _, err := DecryptVaultBytes(env, "wrong-pass"); err == nil {
		t.Fatalf("expected wrong passphrase failure")
	}

	if err := alice.SaveEncryptedFile(idPath, "id-pass-999"); err != nil {
		t.Fatal(err)
	}
	restoredID, err := LoadIdentityEncryptedFile(idPath, "id-pass-999")
	if err != nil {
		t.Fatal(err)
	}
	if restoredID.Signing.DID != alice.Signing.DID {
		t.Fatalf("restored identity DID mismatch")
	}
	if runtime.GOOS != "windows" {
		fi, err := os.Stat(idPath)
		if err != nil {
			t.Fatal(err)
		}
		if fi.Mode().Perm() != 0o600 {
			t.Fatalf("expected mode 0600, got %o", fi.Mode().Perm())
		}
	}

	if err := vault.SaveEncryptedFile(tofuPath, "tofu-pass-999"); err != nil {
		t.Fatal(err)
	}
	restoredVault, err := LoadTofuVaultEncryptedFile(tofuPath, "tofu-pass-999")
	if err != nil {
		t.Fatal(err)
	}
	entry, ok := restoredVault.Get("alice@example.jp")
	if !ok || entry.KeyHash != aliceNextKH {
		t.Fatalf("restored TOFU entry mismatch: %+v", entry)
	}
}

func TestWellKnownAndPullQuarantineNonInterference(t *testing.T) {
	bob, err := GenerateIdentity()
	if err != nil {
		t.Fatal(err)
	}
	desc, err := SignWellKnownDescriptor(WellKnownSendDescriptor{
		Relays: []RelayEndpoint{{Priority: 1, URL: "https://relay.example.jp/api/delivery/v1", Provider: "custom"}},
	}, bob.Signing)
	if err != nil {
		t.Fatal(err)
	}
	if err := VerifyWellKnownDescriptor(desc); err != nil {
		t.Fatalf("valid well-known rejected: %v", err)
	}
	tampered := *desc
	tampered.Relays = []RelayEndpoint{{Priority: 1, URL: "https://evil.example/api", Provider: "custom"}}
	if err := VerifyWellKnownDescriptor(&tampered); err == nil {
		t.Fatalf("expected tampered well-known descriptor to fail")
	}

	// Quarantine non-interference: must fail before any network or SSRF inspection
	client := NewClient("https://relay.example.jp/api/delivery/v1")
	one := int64(1)
	ref := BlobRef{
		BlobID:      "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
		PlainSHA256: "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb",
		BlobKey:     "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA",
		BlobIV:      "AAAAAAAAAAA",
		Filename:    "doc.pdf",
		MimeType:    "application/pdf",
		Size:        10,
		ChunkCount:  &one,
		HostingMode: "sender_hosted",
		BlobURL:     "https://169.254.169.254/latest/meta-data/",
	}
	policy := &PullPolicy{QuarantineUnknownSenders: true, MinTrustLevel: TrustTOFU}
	if _, err := client.DownloadBlobFromRef(context.Background(), bob, ref, "doc-1", policy, TrustUnknown); !errors.Is(err, ErrQuarantined) {
		t.Fatalf("expected ErrQuarantined, got %v", err)
	}
	// Trusted sender still blocked by SSRF guard
	if _, err := client.DownloadBlobFromRef(context.Background(), bob, ref, "doc-1", policy, TrustVerified); !errors.Is(err, ErrUnsafeURL) {
		t.Fatalf("expected ErrUnsafeURL for metadata IP, got %v", err)
	}
}

func TestOID4VPMyNumberGuardX5ChainPKIXAndMdocSession(t *testing.T) {
	// 1. My Number statutory basis & data minimization guard
	minimal := []DCQLClaimSpec{{Namespace: "org.iso.18013.5.1.jp", ClaimName: "family_name"}}
	withMyNum := append(append([]DCQLClaimSpec(nil), minimal...), DCQLClaimSpec{
		Namespace: "org.iso.18013.5.1.jp",
		ClaimName: "individual_number",
	})
	if _, err := BuildStrictDCQLQuery("id1", "org.iso.18013.5.1.jp.MyNumberCard", withMyNum, nil); err == nil {
		t.Fatalf("expected rejection of individual_number without statutory_basis")
	}
	basis := &StatutoryBasis{
		LawName:              "番号法",
		Provision:            "第9条",
		Purpose:              "税務手続",
		AuthorizedVerifierID: "jp:gov:nta",
	}
	dcql, err := BuildStrictDCQLQuery("id1", "org.iso.18013.5.1.jp.MyNumberCard", withMyNum, basis)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := ValidateDCQLPolicy(dcql, false, basis); err == nil {
		t.Fatalf("expected rejection of unsigned individual_number request")
	}
	if _, err := ValidateDCQLPolicy(dcql, true, basis); err != nil {
		t.Fatalf("expected signed individual_number request with statutory_basis to pass: %v", err)
	}

	// 2. Real X.509 IACA Root + DS Leaf certificate chain + ISO 18013-5 mDOC DeviceResponse + JWE
	now := time.Date(2026, 6, 1, 12, 0, 0, 0, time.UTC)
	iacaKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	dsKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	deviceKey, err := GenerateES256SigningKey()
	if err != nil {
		t.Fatal(err)
	}
	rogueKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}

	iacaTmpl := &x509.Certificate{
		SerialNumber:          big.NewInt(1),
		Subject:               pkix.Name{CommonName: "JP-IACA-Root"},
		NotBefore:             now.Add(-24 * time.Hour),
		NotAfter:              now.Add(365 * 24 * time.Hour),
		KeyUsage:              x509.KeyUsageCertSign | x509.KeyUsageCRLSign,
		BasicConstraintsValid: true,
		IsCA:                  true,
	}
	iacaDER, err := x509.CreateCertificate(rand.Reader, iacaTmpl, iacaTmpl, &iacaKey.PublicKey, iacaKey)
	if err != nil {
		t.Fatal(err)
	}
	iacaCert, err := x509.ParseCertificate(iacaDER)
	if err != nil {
		t.Fatal(err)
	}
	dsTmpl := &x509.Certificate{
		SerialNumber:          big.NewInt(2),
		Subject:               pkix.Name{CommonName: "JP-DS-Leaf"},
		NotBefore:             now.Add(-24 * time.Hour),
		NotAfter:              now.Add(180 * 24 * time.Hour),
		KeyUsage:              x509.KeyUsageDigitalSignature,
		BasicConstraintsValid: true,
		IsCA:                  false,
	}
	dsDER, err := x509.CreateCertificate(rand.Reader, dsTmpl, iacaCert, &dsKey.PublicKey, iacaKey)
	if err != nil {
		t.Fatal(err)
	}
	rogueTmpl := &x509.Certificate{
		SerialNumber:          big.NewInt(99),
		Subject:               pkix.Name{CommonName: "Rogue-IACA"},
		NotBefore:             now.Add(-24 * time.Hour),
		NotAfter:              now.Add(365 * 24 * time.Hour),
		KeyUsage:              x509.KeyUsageCertSign,
		BasicConstraintsValid: true,
		IsCA:                  true,
	}
	rogueDER, _ := x509.CreateCertificate(rand.Reader, rogueTmpl, rogueTmpl, &rogueKey.PublicKey, rogueKey)
	rogueCert, _ := x509.ParseCertificate(rogueDER)

	// Create one-time Verifier session
	verifier, _ := GenerateIdentity()
	holder, _ := GenerateIdentity()
	session, err := CreateOID4VPVerifierSession(
		"sess-go-1",
		verifier.Signing.DID,
		holder.Signing.DID,
		"https://verifier.example.jp",
		"https://verifier.example.jp",
		"deadbeef01",
		minimal,
		nil,
		now.Add(10*time.Minute).Unix(),
	)
	if err != nil {
		t.Fatal(err)
	}

	// Build signed mDOC DeviceResponse bound to session.BoundNonce + JWE public key thumbprint
	dsSigner, err := es256FromPrivateKey(dsKey)
	if err != nil {
		t.Fatal(err)
	}
	jwkTP, err := JWKThumbprintSHA256(session.EphemeralJWEKey.PublicJWK)
	if err != nil {
		t.Fatal(err)
	}
	deviceResponseCBOR := buildTestMdocDeviceResponse(
		t,
		"org.iso.18013.5.1.jp.MyNumberCard",
		"org.iso.18013.5.1.jp",
		map[string]any{"family_name": "Yamada"},
		dsSigner,
		dsDER,
		deviceKey,
		session.ClientID,
		session.BoundNonce,
		&jwkTP,
		session.ExpectedOrigin,
		now.Add(-time.Hour).Format(time.RFC3339),
		now.Add(24*time.Hour).Format(time.RFC3339),
	)

	// Encrypt inside JWE using session.EphemeralJWEKey.PublicJWK
	vpPayload, _ := json.Marshal(map[string]any{
		"vp_token": map[string]any{
			"id1": []string{base64.RawURLEncoding.EncodeToString(deviceResponseCBOR)},
		},
	})
	jwe, err := EncryptJWECompactECDHES(session.EphemeralJWEKey.PublicJWK, vpPayload)
	if err != nil {
		t.Fatal(err)
	}
	credJSON, _ := json.Marshal(map[string]any{
		"protocol": "openid4vp-v1-signed",
		"data":     map[string]any{"response": jwe},
	})

	// Untrusted IACA root must fail
	rogueSession, _ := CreateOID4VPVerifierSession(
		"sess-go-1",
		verifier.Signing.DID,
		holder.Signing.DID,
		"https://verifier.example.jp",
		"https://verifier.example.jp",
		"deadbeef01",
		minimal,
		nil,
		now.Add(10*time.Minute).Unix(),
	)
	rogueSession.EphemeralJWEKey = session.EphemeralJWEKey
	if _, err := rogueSession.VerifyAndConsumeWithIACARoots(holder.Signing.DID, string(credJSON), []*x509.Certificate{rogueCert}, "id1", now); err == nil {
		t.Fatalf("expected untrusted IACA root to fail")
	}

	// Valid IACA root succeeds on first use
	docs, err := session.VerifyAndConsumeWithIACARoots(holder.Signing.DID, string(credJSON), []*x509.Certificate{iacaCert}, "id1", now)
	if err != nil {
		t.Fatalf("expected valid OID4VP verification, got %v", err)
	}
	if len(docs) != 1 || docs[0].Claims["org.iso.18013.5.1.jp"]["family_name"] != "Yamada" {
		t.Fatalf("unexpected verified mdoc docs: %+v", docs)
	}

	// Replay on already-consumed session must fail
	if _, err := session.VerifyAndConsumeWithIACARoots(holder.Signing.DID, string(credJSON), []*x509.Certificate{iacaCert}, "id1", now); err == nil {
		t.Fatalf("expected replay detection on consumed session")
	}
}

func buildTestMdocDeviceResponse(
	t *testing.T,
	docType, namespace string,
	claims map[string]any,
	dsSigner *ES256SigningKey,
	dsCertDER []byte,
	deviceKey *ES256SigningKey,
	clientID, nonce string,
	jwkThumbprint *string,
	origin string,
	validFrom, validUntil string,
) []byte {
	t.Helper()
	var taggedItems []any
	digests := make(map[any]any)
	idx := 0
	for k, v := range claims {
		itemBytes, err := EncodeCBOR(map[string]any{
			"digestID":          idx,
			"random":            []byte("0123456789abcdef"),
			"elementIdentifier": k,
			"elementValue":      v,
		})
		if err != nil {
			t.Fatal(err)
		}
		tagged := cbor.Tag{Number: 24, Content: itemBytes}
		reEnc, err := EncodeCBOR(tagged)
		if err != nil {
			t.Fatal(err)
		}
		sum := sha256.Sum256(reEnc)
		digests[idx] = sum[:]
		taggedItems = append(taggedItems, tagged)
		idx++
	}

	devX, _ := base64.RawURLEncoding.DecodeString(deviceKey.PublicJWK.X)
	devY, _ := base64.RawURLEncoding.DecodeString(deviceKey.PublicJWK.Y)
	msoBytes, err := EncodeCBOR(map[string]any{
		"version":         "1.0",
		"digestAlgorithm": "SHA-256",
		"docType":         docType,
		"valueDigests":    map[string]any{namespace: digests},
		"deviceKeyInfo": map[string]any{
			"deviceKey": map[int]any{1: 2, -1: 1, -2: devX, -3: devY},
		},
		"validityInfo": map[string]any{
			"validFrom":  cbor.Tag{Number: 0, Content: validFrom},
			"validUntil": cbor.Tag{Number: 0, Content: validUntil},
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	msoTagged, err := EncodeCBOR(cbor.Tag{Number: 24, Content: msoBytes})
	if err != nil {
		t.Fatal(err)
	}

	// Sign issuerAuth COSE_Sign1 with x5chain (header 33)
	prot, _ := EncodeCBOR(map[int]any{1: COSEAlgES256})
	sigStruct, _ := EncodeCBOR([]any{"Signature1", prot, []byte{}, msoTagged})
	issuerSig, err := dsSigner.SignRaw(sigStruct)
	if err != nil {
		t.Fatal(err)
	}
	issuerAuth := cbor.Tag{
		Number: 18,
		Content: []any{
			prot,
			map[int]any{33: dsCertDER},
			msoTagged,
			issuerSig,
		},
	}

	// Sign deviceSignature (detached DeviceAuthentication)
	transcriptCBOR, err := BuildOID4VPSessionTranscript(clientID, nonce, jwkThumbprint, origin)
	if err != nil {
		t.Fatal(err)
	}
	transcriptVal, _ := DecodeCBORExact(transcriptCBOR)
	devNSBytes, _ := EncodeCBOR(map[string]any{})
	devNS := cbor.Tag{Number: 24, Content: devNSBytes}
	devAuthInner, _ := EncodeCBOR([]any{"DeviceAuthentication", transcriptVal, docType, devNS})
	devAuthCBOR, _ := EncodeCBOR(cbor.Tag{Number: 24, Content: devAuthInner})
	devSigStruct, _ := EncodeCBOR([]any{"Signature1", prot, []byte{}, devAuthCBOR})
	devSig, err := deviceKey.SignRaw(devSigStruct)
	if err != nil {
		t.Fatal(err)
	}
	deviceSignature := cbor.Tag{
		Number: 18,
		Content: []any{
			prot,
			map[int]any{},
			nil,
			devSig,
		},
	}

	drBytes, err := EncodeCBOR(map[string]any{
		"version": "1.0",
		"documents": []any{
			map[string]any{
				"docType": docType,
				"issuerSigned": map[string]any{
					"nameSpaces": map[string]any{namespace: taggedItems},
					"issuerAuth": issuerAuth,
				},
				"deviceSigned": map[string]any{
					"nameSpaces": devNS,
					"deviceAuth": map[string]any{"deviceSignature": deviceSignature},
				},
			},
		},
		"status": 0,
	})
	if err != nil {
		t.Fatal(err)
	}
	return drBytes
}
