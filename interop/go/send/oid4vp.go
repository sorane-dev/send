package send

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/ecdh"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"encoding/base64"
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
	"math"
	"strings"
	"time"
	"unicode"

	"github.com/fxamacker/cbor/v2"
)

// StatutoryBasis documents the legal authorization required before requesting
// Japanese Individual Number (My Number) claims via OpenID4VP.
type StatutoryBasis struct {
	LawName              string `json:"law_name"`
	Provision            string `json:"provision"`
	Purpose              string `json:"purpose"`
	AuthorizedVerifierID string `json:"authorized_verifier_id"`
}

func (b *StatutoryBasis) Validate() error {
	if b == nil ||
		strings.TrimSpace(b.LawName) == "" ||
		strings.TrimSpace(b.Provision) == "" ||
		strings.TrimSpace(b.Purpose) == "" ||
		strings.TrimSpace(b.AuthorizedVerifierID) == "" {
		return errors.New("send: statutory_basis fields must be non-empty")
	}
	return nil
}

// DCQLClaimSpec enumerates a single namespace + claim_name pair requested via DCQL.
type DCQLClaimSpec struct {
	Namespace string `json:"namespace"`
	ClaimName string `json:"claim_name"`
}

// OID4VPRequestPayload matches Android / iOS / Rust / TypeScript wire format.
type OID4VPRequestPayload struct {
	Protocol               string          `json:"protocol"`
	Nonce                  string          `json:"nonce"`
	ClientID               string          `json:"client_id"`
	DCQLQueryJSON          string          `json:"dcql_query_json"`
	SignedRequestJWT       string          `json:"signed_request_jwt,omitempty"`
	EphemeralPublicJWKJSON string          `json:"ephemeral_public_jwk_json,omitempty"`
	StatutoryBasis         *StatutoryBasis `json:"statutory_basis,omitempty"`
}

// OID4VPResponsePayload carries the wallet's Digital Credential response JSON.
type OID4VPResponsePayload struct {
	Protocol       string `json:"protocol"`
	CredentialJSON string `json:"credential_json"`
}

// VerifiedMdocDocument represents a cryptographically verified ISO 18013-5 mDOC document.
type VerifiedMdocDocument struct {
	DocType            string                    `json:"doc_type"`
	Claims             map[string]map[string]any `json:"claims"`
	IssuerCertChainDER [][]byte                  `json:"issuer_cert_chain_der"`
	DeviceKeyJWK       *PublicJWK                `json:"device_key_jwk,omitempty"`
	ValidFrom          string                    `json:"valid_from,omitempty"`
	ValidUntil         string                    `json:"valid_until,omitempty"`
}

// EphemeralP256JWEKey holds a per-session ECDH-ES P-256 keypair for OpenID4VP JWE responses.
type EphemeralP256JWEKey struct {
	KID       string
	PublicJWK PublicJWK
	priv      *ecdh.PrivateKey
}

// GenerateEphemeralP256JWEKey generates a fresh ephemeral P-256 key for OpenID4VP JWE encryption.
func GenerateEphemeralP256JWEKey(kid string) (*EphemeralP256JWEKey, error) {
	if kid == "" {
		kid = "send-oid4vp-1"
	}
	priv, err := ecdh.P256().GenerateKey(rand.Reader)
	if err != nil {
		return nil, err
	}
	pubBytes := priv.PublicKey().Bytes()
	if len(pubBytes) != 65 || pubBytes[0] != 0x04 {
		return nil, errors.New("send: unexpected P-256 public key format")
	}
	return &EphemeralP256JWEKey{
		KID: kid,
		PublicJWK: PublicJWK{
			Kty: "EC",
			Crv: "P-256",
			X:   base64.RawURLEncoding.EncodeToString(pubBytes[1:33]),
			Y:   base64.RawURLEncoding.EncodeToString(pubBytes[33:65]),
			Kid: kid,
		},
		priv: priv,
	}, nil
}

// OID4VPVerifierSession binds expected_holder_did, expected_origin, bound_nonce,
// ephemeral JWE key, and allowed_claims to a one-time verification session.
type OID4VPVerifierSession struct {
	SessionID         string
	VerifierDID       string
	ExpectedHolderDID string
	ExpectedOrigin    string
	ClientID          string
	BoundNonce        string
	EphemeralJWEKey   *EphemeralP256JWEKey
	AllowedClaims     []DCQLClaimSpec
	StatutoryBasis    *StatutoryBasis
	ExpiresAt         int64
	Consumed          bool
}

// IsIndividualNumberClaim returns true if claimName identifies Japanese My Number (Individual Number).
func IsIndividualNumberClaim(claimName string) bool {
	trimmed := strings.TrimSpace(claimName)
	if strings.Contains(trimmed, "個人番号") || strings.Contains(trimmed, "マイナンバー") {
		return true
	}
	var sb strings.Builder
	sb.Grow(len(trimmed) + 4)
	var prev rune
	for i, r := range trimmed {
		if i > 0 && unicode.IsUpper(r) && (unicode.IsLower(prev) || unicode.IsDigit(prev)) {
			sb.WriteByte('_')
		}
		sb.WriteRune(unicode.ToLower(r))
		prev = r
	}
	norm := strings.ReplaceAll(sb.String(), "-", "_")
	norm = strings.ReplaceAll(norm, ".", "_")
	if idx := strings.LastIndex(norm, ":"); idx >= 0 {
		norm = norm[idx+1:]
	}
	compact := strings.ReplaceAll(norm, "_", "")
	switch norm {
	case "individual_number", "my_number", "personal_number", "kojin_bango":
		return true
	}
	switch compact {
	case "individualnumber", "mynumber", "personalnumber", "kojinbango":
		return true
	}
	return strings.HasSuffix(norm, "_individual_number") ||
		strings.HasSuffix(norm, "_my_number") ||
		strings.HasSuffix(norm, "_personal_number") ||
		strings.HasSuffix(norm, "_kojin_bango")
}

// BuildStrictDCQLQuery builds a data-minimized DCQL query enumerating only requested claims.
// Wildcard claims are rejected and requests including Individual Number require a valid statutoryBasis.
func BuildStrictDCQLQuery(queryID, docType string, claims []DCQLClaimSpec, statutoryBasis *StatutoryBasis) (string, error) {
	if len(claims) == 0 {
		return "", errors.New("send: dcql_query must explicitly list at least one claim")
	}
	for _, c := range claims {
		if strings.TrimSpace(c.Namespace) == "" || strings.TrimSpace(c.ClaimName) == "" {
			return "", errors.New("send: dcql claim namespace and claim_name must be non-empty")
		}
		if strings.Contains(c.Namespace, "*") || strings.Contains(c.ClaimName, "*") {
			return "", errors.New("send: wildcard claims are forbidden in strict DCQL queries")
		}
		if IsIndividualNumberClaim(c.Namespace) || IsIndividualNumberClaim(c.ClaimName) {
			if err := statutoryBasis.Validate(); err != nil {
				return "", fmt.Errorf("send: individual_number claim requires explicit statutory_basis: %w", err)
			}
		}
	}
	dcqlClaims := make([]map[string]any, 0, len(claims))
	for _, c := range claims {
		dcqlClaims = append(dcqlClaims, map[string]any{
			"path": []string{c.Namespace, c.ClaimName},
		})
	}
	doc := map[string]any{
		"credentials": []map[string]any{
			{
				"id":     queryID,
				"format": "mso_mdoc",
				"meta":   map[string]any{"doctype_value": docType},
				"claims": dcqlClaims,
			},
		},
	}
	raw, err := marshalJSONNoEscape(doc)
	if err != nil {
		return "", err
	}
	return string(raw), nil
}

// ValidateDCQLPolicy validates a DCQL query on Verifier or Holder side:
// rejects wildcard/empty claims and blocks Individual Number unless signed + valid statutoryBasis.
func ValidateDCQLPolicy(dcqlJSON string, isSignedRequest bool, statutoryBasis *StatutoryBasis) ([]DCQLClaimSpec, error) {
	var parsed struct {
		Credentials []struct {
			Claims []struct {
				Path []any `json:"path"`
			} `json:"claims"`
		} `json:"credentials"`
	}
	if err := json.Unmarshal([]byte(dcqlJSON), &parsed); err != nil {
		return nil, fmt.Errorf("send: invalid dcql_query JSON: %w", err)
	}
	if len(parsed.Credentials) == 0 {
		return nil, errors.New("send: dcql_query missing non-empty credentials array")
	}
	var out []DCQLClaimSpec
	for _, cred := range parsed.Credentials {
		if len(cred.Claims) == 0 {
			return nil, errors.New("send: dcql_query must explicitly specify non-empty claims")
		}
		for _, c := range cred.Claims {
			if len(c.Path) < 2 {
				return nil, errors.New("send: mdoc dcql claim path must contain [namespace, claim_name]")
			}
			pathStrs := make([]string, len(c.Path))
			for i, rawSeg := range c.Path {
				seg, ok := rawSeg.(string)
				if !ok || strings.TrimSpace(seg) == "" {
					return nil, errors.New("send: dcql claim path entries must be non-empty strings")
				}
				if strings.Contains(seg, "*") {
					return nil, errors.New("send: wildcard claims are forbidden in strict DCQL queries")
				}
				if IsIndividualNumberClaim(seg) {
					if !isSignedRequest {
						return nil, errors.New("send: individual_number cannot be requested in an unsigned OID4VP request")
					}
					if err := statutoryBasis.Validate(); err != nil {
						return nil, fmt.Errorf("send: individual_number request rejected: %w", err)
					}
				}
				pathStrs[i] = seg
			}
			out = append(out, DCQLClaimSpec{Namespace: pathStrs[0], ClaimName: pathStrs[1]})
		}
	}
	return out, nil
}

// DeriveBoundNonce derives the SHA-256 session-bound nonce matching Rust & TypeScript byte-for-byte.
func DeriveBoundNonce(verifierDID, expectedHolderDID, sessionID, saltHex string) string {
	h := sha256.New()
	h.Write([]byte("sorane.oid4vp.nonce.v1:"))
	h.Write([]byte(verifierDID))
	h.Write([]byte(":"))
	h.Write([]byte(expectedHolderDID))
	h.Write([]byte(":"))
	h.Write([]byte(sessionID))
	h.Write([]byte(":"))
	h.Write([]byte(saltHex))
	return base64.RawURLEncoding.EncodeToString(h.Sum(nil))
}

func concatKDFSHA256(z, algID, apu, apv []byte, keyDataLenBits uint32) []byte {
	h := sha256.New()
	var u32 [4]byte
	binary.BigEndian.PutUint32(u32[:], 1)
	h.Write(u32[:])
	h.Write(z)
	binary.BigEndian.PutUint32(u32[:], uint32(len(algID)))
	h.Write(u32[:])
	h.Write(algID)
	binary.BigEndian.PutUint32(u32[:], uint32(len(apu)))
	h.Write(u32[:])
	h.Write(apu)
	binary.BigEndian.PutUint32(u32[:], uint32(len(apv)))
	h.Write(u32[:])
	h.Write(apv)
	binary.BigEndian.PutUint32(u32[:], keyDataLenBits)
	h.Write(u32[:])
	return h.Sum(nil)[:keyDataLenBits/8]
}

// EncryptJWECompactECDHES encrypts plaintext as an OpenID4VP ECDH-ES + A256GCM compact JWE.
func EncryptJWECompactECDHES(recipientJWK PublicJWK, plaintext []byte) (string, error) {
	if recipientJWK.Kty != "EC" || recipientJWK.Crv != "P-256" {
		return "", errors.New("send: expected EC P-256 recipient JWK")
	}
	xb, err := base64.RawURLEncoding.DecodeString(recipientJWK.X)
	if err != nil || len(xb) != 32 {
		return "", errors.New("send: invalid recipient JWK x")
	}
	yb, err := base64.RawURLEncoding.DecodeString(recipientJWK.Y)
	if err != nil || len(yb) != 32 {
		return "", errors.New("send: invalid recipient JWK y")
	}
	uncompressed := make([]byte, 65)
	uncompressed[0] = 0x04
	copy(uncompressed[1:33], xb)
	copy(uncompressed[33:65], yb)
	peerPub, err := ecdh.P256().NewPublicKey(uncompressed)
	if err != nil {
		return "", err
	}
	ephPriv, err := ecdh.P256().GenerateKey(rand.Reader)
	if err != nil {
		return "", err
	}
	shared, err := ephPriv.ECDH(peerPub)
	if err != nil {
		return "", err
	}
	cek := concatKDFSHA256(shared, []byte("A256GCM"), nil, nil, 256)
	defer clear(cek)

	ephPubBytes := ephPriv.PublicKey().Bytes()
	header := map[string]any{
		"alg": "ECDH-ES",
		"enc": "A256GCM",
		"epk": map[string]any{
			"kty": "EC",
			"crv": "P-256",
			"x":   base64.RawURLEncoding.EncodeToString(ephPubBytes[1:33]),
			"y":   base64.RawURLEncoding.EncodeToString(ephPubBytes[33:65]),
		},
	}
	if recipientJWK.Kid != "" {
		header["kid"] = recipientJWK.Kid
	}
	hdrJSON, err := marshalJSONNoEscape(header)
	if err != nil {
		return "", err
	}
	protB64 := base64.RawURLEncoding.EncodeToString(hdrJSON)

	iv := make([]byte, 12)
	if _, err := rand.Read(iv); err != nil {
		return "", err
	}
	block, err := aes.NewCipher(cek)
	if err != nil {
		return "", err
	}
	aead, err := cipher.NewGCM(block)
	if err != nil {
		return "", err
	}
	ctAndTag := aead.Seal(nil, iv, plaintext, []byte(protB64))
	split := len(ctAndTag) - 16
	return fmt.Sprintf(
		"%s..%s.%s.%s",
		protB64,
		base64.RawURLEncoding.EncodeToString(iv),
		base64.RawURLEncoding.EncodeToString(ctAndTag[:split]),
		base64.RawURLEncoding.EncodeToString(ctAndTag[split:]),
	), nil
}

// DecryptJWECompact decrypts an OpenID4VP compact JWE (`ECDH-ES` + `A128GCM` or `A256GCM`).
func (k *EphemeralP256JWEKey) DecryptJWECompact(jweCompact string) ([]byte, error) {
	parts := strings.Split(jweCompact, ".")
	if len(parts) != 5 {
		return nil, errors.New("send: expected 5-part compact JWE")
	}
	if parts[1] != "" {
		return nil, errors.New("send: ECDH-ES direct JWE must have empty encrypted key")
	}
	protBytes, err := base64.RawURLEncoding.DecodeString(parts[0])
	if err != nil {
		return nil, errors.New("send: invalid JWE protected header")
	}
	var hdr struct {
		Alg string `json:"alg"`
		Enc string `json:"enc"`
		EPK struct {
			Kty string `json:"kty"`
			Crv string `json:"crv"`
			X   string `json:"x"`
			Y   string `json:"y"`
		} `json:"epk"`
		APU string `json:"apu"`
		APV string `json:"apv"`
	}
	if err := json.Unmarshal(protBytes, &hdr); err != nil {
		return nil, err
	}
	if hdr.Alg != "ECDH-ES" {
		return nil, fmt.Errorf("send: unsupported JWE alg %q", hdr.Alg)
	}
	if hdr.EPK.Kty != "EC" || hdr.EPK.Crv != "P-256" {
		return nil, errors.New("send: JWE epk must be EC P-256")
	}
	var keyLenBits uint32
	switch hdr.Enc {
	case "A128GCM":
		keyLenBits = 128
	case "A256GCM":
		keyLenBits = 256
	default:
		return nil, fmt.Errorf("send: unsupported JWE enc %q", hdr.Enc)
	}
	xb, err := base64.RawURLEncoding.DecodeString(hdr.EPK.X)
	if err != nil || len(xb) != 32 {
		return nil, errors.New("send: invalid JWE epk.x")
	}
	yb, err := base64.RawURLEncoding.DecodeString(hdr.EPK.Y)
	if err != nil || len(yb) != 32 {
		return nil, errors.New("send: invalid JWE epk.y")
	}
	uncompressed := make([]byte, 65)
	uncompressed[0] = 0x04
	copy(uncompressed[1:33], xb)
	copy(uncompressed[33:65], yb)
	peerPub, err := ecdh.P256().NewPublicKey(uncompressed)
	if err != nil {
		return nil, err
	}
	shared, err := k.priv.ECDH(peerPub)
	if err != nil {
		return nil, err
	}
	var apu, apv []byte
	if hdr.APU != "" {
		apu, err = base64.RawURLEncoding.DecodeString(hdr.APU)
		if err != nil {
			return nil, errors.New("send: invalid JWE apu")
		}
	}
	if hdr.APV != "" {
		apv, err = base64.RawURLEncoding.DecodeString(hdr.APV)
		if err != nil {
			return nil, errors.New("send: invalid JWE apv")
		}
	}
	cek := concatKDFSHA256(shared, []byte(hdr.Enc), apu, apv, keyLenBits)
	defer clear(cek)

	iv, err := base64.RawURLEncoding.DecodeString(parts[2])
	if err != nil || len(iv) != 12 {
		return nil, errors.New("send: invalid JWE iv")
	}
	ct, err := base64.RawURLEncoding.DecodeString(parts[3])
	if err != nil {
		return nil, errors.New("send: invalid JWE ciphertext")
	}
	tag, err := base64.RawURLEncoding.DecodeString(parts[4])
	if err != nil || len(tag) != 16 {
		return nil, errors.New("send: invalid JWE tag")
	}
	block, err := aes.NewCipher(cek)
	if err != nil {
		return nil, err
	}
	aead, err := cipher.NewGCM(block)
	if err != nil {
		return nil, err
	}
	combined := append(ct, tag...)
	return aead.Open(nil, iv, combined, []byte(parts[0]))
}

// BuildOID4VPSessionTranscript builds ISO 18013-7 / OpenID4VP SessionTranscript CBOR:
// `[null, null, ["OpenID4VPHandover", SHA256(CBOR([clientId, nonce, jwkThumbprint, origin]))]]`.
func BuildOID4VPSessionTranscript(clientID, nonce string, jwkThumbprint *string, origin string) ([]byte, error) {
	var tp any = nil
	if jwkThumbprint != nil {
		tp = *jwkThumbprint
	}
	handoverInfo, err := EncodeCBOR([]any{clientID, nonce, tp, origin})
	if err != nil {
		return nil, err
	}
	h := sha256.Sum256(handoverInfo)
	return EncodeCBOR([]any{
		nil,
		nil,
		[]any{"OpenID4VPHandover", h[:]},
	})
}

// VerifyX5ChainAndExtractLeafP256JWK validates an ISO 18013-5 x5chain DER chain against
// trustedIacaRoots using Go stdlib crypto/x509 PKIX verification and returns the leaf P-256 JWK.
func VerifyX5ChainAndExtractLeafP256JWK(certChainDER [][]byte, trustedRoots []*x509.Certificate, now time.Time) (PublicJWK, error) {
	if len(certChainDER) == 0 {
		return PublicJWK{}, errors.New("send: missing x5chain certificates in mdoc issuerAuth")
	}
	if len(trustedRoots) == 0 {
		return PublicJWK{}, errors.New("send: trusted IACA root store must not be empty")
	}
	certs := make([]*x509.Certificate, 0, len(certChainDER))
	for _, der := range certChainDER {
		c, err := x509.ParseCertificate(der)
		if err != nil {
			return PublicJWK{}, fmt.Errorf("send: parse x5chain cert: %w", err)
		}
		certs = append(certs, c)
	}
	rootPool := x509.NewCertPool()
	for _, r := range trustedRoots {
		rootPool.AddCert(r)
	}
	interPool := x509.NewCertPool()
	for _, inter := range certs[1:] {
		interPool.AddCert(inter)
	}
	opts := x509.VerifyOptions{
		Roots:         rootPool,
		Intermediates: interPool,
		CurrentTime:   now,
		KeyUsages:     []x509.ExtKeyUsage{x509.ExtKeyUsageAny},
	}
	if _, err := certs[0].Verify(opts); err != nil {
		return PublicJWK{}, fmt.Errorf("send: x5chain PKIX validation failed: %w", err)
	}
	ecPub, ok := certs[0].PublicKey.(*ecdsa.PublicKey)
	if !ok || ecPub.Curve != elliptic.P256() {
		return PublicJWK{}, errors.New("send: leaf certificate public key is not EC P-256")
	}
	var xb, yb [32]byte
	ecPub.X.FillBytes(xb[:])
	ecPub.Y.FillBytes(yb[:])
	return PublicJWK{
		Kty: "EC",
		Crv: "P-256",
		X:   base64.RawURLEncoding.EncodeToString(xb[:]),
		Y:   base64.RawURLEncoding.EncodeToString(yb[:]),
	}, nil
}

func cborUnwrapTag(v any, expectedTag uint64) (any, error) {
	if tag, ok := v.(cbor.Tag); ok {
		if expectedTag != 0 && tag.Number != expectedTag {
			return nil, fmt.Errorf("send: expected CBOR tag %d, got %d", expectedTag, tag.Number)
		}
		return tag.Content, nil
	}
	return v, nil
}

func mdocAsMap(v any, label string) (map[any]any, error) {
	m, ok := cborAsMap(v)
	if !ok {
		return nil, fmt.Errorf("send: %s must be a CBOR map", label)
	}
	return m, nil
}

func coseKeyToP256JWK(v any) (PublicJWK, error) {
	m, err := mdocAsMap(v, "COSE_Key")
	if err != nil {
		return PublicJWK{}, err
	}
	ktyV, ok := cborMapGetInt(m, 1)
	if !ok {
		return PublicJWK{}, errors.New("send: COSE_Key missing kty")
	}
	if kty, ok := cborAsInt64(ktyV); !ok || kty != 2 {
		return PublicJWK{}, errors.New("send: only EC2 COSE_Key supported")
	}
	crvV, ok := cborMapGetInt(m, -1)
	if !ok {
		return PublicJWK{}, errors.New("send: COSE_Key missing crv")
	}
	if crv, ok := cborAsInt64(crvV); !ok || crv != 1 {
		return PublicJWK{}, errors.New("send: only P-256 COSE_Key supported")
	}
	xv, ok := cborMapGetInt(m, -2)
	if !ok {
		return PublicJWK{}, errors.New("send: COSE_Key missing x")
	}
	yv, ok := cborMapGetInt(m, -3)
	if !ok {
		return PublicJWK{}, errors.New("send: COSE_Key missing y")
	}
	xb, ok1 := xv.([]byte)
	yb, ok2 := yv.([]byte)
	if !ok1 || !ok2 || len(xb) != 32 || len(yb) != 32 {
		return PublicJWK{}, errors.New("send: invalid P-256 COSE_Key coordinates")
	}
	return PublicJWK{
		Kty: "EC",
		Crv: "P-256",
		X:   base64.RawURLEncoding.EncodeToString(xb),
		Y:   base64.RawURLEncoding.EncodeToString(yb),
	}, nil
}

func verifyMdocCOSESign1(coseVal any, detachedPayload []byte, pub PublicJWK) ([]byte, map[any]any, error) {
	inner, err := cborUnwrapTag(coseVal, 18)
	if err != nil {
		return nil, nil, err
	}
	arr, ok := inner.([]any)
	if !ok || len(arr) != 4 {
		return nil, nil, errors.New("send: COSE_Sign1 must have 4 elements")
	}
	prot, ok := arr[0].([]byte)
	if !ok {
		return nil, nil, errors.New("send: COSE_Sign1 protected must be bytes")
	}
	unprot, err := mdocAsMap(arr[1], "COSE_Sign1 unprotected")
	if err != nil {
		return nil, nil, err
	}
	sig, ok := arr[3].([]byte)
	if !ok {
		return nil, nil, errors.New("send: COSE_Sign1 signature must be bytes")
	}
	protVal, err := DecodeCBORExact(prot)
	if err != nil {
		return nil, nil, err
	}
	protMap, err := mdocAsMap(protVal, "COSE_Sign1 protected")
	if err != nil {
		return nil, nil, err
	}
	algV, ok := cborMapGetInt(protMap, 1)
	if !ok {
		return nil, nil, errors.New("send: COSE_Sign1 missing alg")
	}
	if alg, ok := cborAsInt64(algV); !ok || alg != COSEAlgES256 {
		return nil, nil, errors.New("send: only ES256 (-7) COSE_Sign1 supported in mDOC")
	}

	var payload []byte
	if detachedPayload != nil {
		if arr[2] != nil {
			return nil, nil, errors.New("send: COSE_Sign1 must have null payload when detached payload is required")
		}
		payload = detachedPayload
	} else {
		pv, ok := arr[2].([]byte)
		if !ok {
			return nil, nil, errors.New("send: COSE_Sign1 missing embedded payload")
		}
		payload = pv
	}

	sigStruct, err := EncodeCBOR([]any{"Signature1", prot, []byte{}, payload})
	if err != nil {
		return nil, nil, err
	}
	if err := VerifyES256(pub, sigStruct, sig); err != nil {
		return nil, nil, err
	}
	return payload, unprot, nil
}

// ExtractX5ChainFromDeviceResponse extracts x5chain DER certificate chains per mDOC document.
func ExtractX5ChainFromDeviceResponse(deviceResponseCBOR []byte) ([][][]byte, error) {
	rootVal, err := DecodeCBORExact(deviceResponseCBOR)
	if err != nil {
		return nil, err
	}
	root, err := mdocAsMap(rootVal, "DeviceResponse")
	if err != nil {
		return nil, err
	}
	docs, ok := root["documents"].([]any)
	if !ok {
		return nil, errors.New("send: DeviceResponse missing documents array")
	}
	allChains := make([][][]byte, 0, len(docs))
	for _, docVal := range docs {
		doc, err := mdocAsMap(docVal, "Document")
		if err != nil {
			return nil, err
		}
		issuerSigned, err := mdocAsMap(doc["issuerSigned"], "issuerSigned")
		if err != nil {
			return nil, err
		}
		inner, err := cborUnwrapTag(issuerSigned["issuerAuth"], 18)
		if err != nil {
			return nil, err
		}
		arr, ok := inner.([]any)
		if !ok || len(arr) != 4 {
			return nil, errors.New("send: invalid issuerAuth COSE_Sign1")
		}
		unprot, err := mdocAsMap(arr[1], "issuerAuth unprotected")
		if err != nil {
			return nil, err
		}
		var chain [][]byte
		if x5, ok := cborMapGetInt(unprot, 33); ok {
			switch xv := x5.(type) {
			case []byte:
				chain = append(chain, xv)
			case []any:
				for _, item := range xv {
					if b, ok := item.([]byte); ok {
						chain = append(chain, b)
					}
				}
			}
		}
		allChains = append(allChains, chain)
	}
	return allChains, nil
}

// VerifyMdocDeviceResponse verifies ISO 18013-5 issuerAuth, valueDigests, and deviceAuth.
func VerifyMdocDeviceResponse(deviceResponseCBOR, sessionTranscriptCBOR []byte, issuerPublicJWK PublicJWK) ([]VerifiedMdocDocument, error) {
	rootVal, err := DecodeCBORExact(deviceResponseCBOR)
	if err != nil {
		return nil, err
	}
	root, err := mdocAsMap(rootVal, "DeviceResponse")
	if err != nil {
		return nil, err
	}
	transcriptVal, err := DecodeCBORExact(sessionTranscriptCBOR)
	if err != nil {
		return nil, err
	}
	docs, ok := root["documents"].([]any)
	if !ok || len(docs) == 0 {
		return nil, errors.New("send: DeviceResponse missing documents")
	}

	var verified []VerifiedMdocDocument
	for _, docVal := range docs {
		doc, err := mdocAsMap(docVal, "Document")
		if err != nil {
			return nil, err
		}
		docType, ok := doc["docType"].(string)
		if !ok {
			return nil, errors.New("send: Document missing docType")
		}
		issuerSigned, err := mdocAsMap(doc["issuerSigned"], "issuerSigned")
		if err != nil {
			return nil, err
		}
		msoRaw, issuerUnprot, err := verifyMdocCOSESign1(issuerSigned["issuerAuth"], nil, issuerPublicJWK)
		if err != nil {
			return nil, fmt.Errorf("send: issuerAuth invalid: %w", err)
		}
		var certChain [][]byte
		if x5, ok := cborMapGetInt(issuerUnprot, 33); ok {
			switch xv := x5.(type) {
			case []byte:
				certChain = append(certChain, xv)
			case []any:
				for _, item := range xv {
					if b, ok := item.([]byte); ok {
						certChain = append(certChain, b)
					}
				}
			}
		}

		msoDecoded, err := DecodeCBORExact(msoRaw)
		if err != nil {
			return nil, err
		}
		msoInner, err := cborUnwrapTag(msoDecoded, 24)
		if err != nil {
			return nil, err
		}
		if b, ok := msoInner.([]byte); ok {
			msoInner, err = DecodeCBORExact(b)
			if err != nil {
				return nil, err
			}
		}
		msoMap, err := mdocAsMap(msoInner, "MobileSecurityObject")
		if err != nil {
			return nil, err
		}
		if msoMap["docType"] != docType {
			return nil, errors.New("send: MSO docType mismatch")
		}
		if digestAlg, _ := msoMap["digestAlgorithm"].(string); digestAlg != "SHA-256" {
			return nil, fmt.Errorf("send: unsupported MSO digestAlgorithm %q", digestAlg)
		}
		valueDigests, err := mdocAsMap(msoMap["valueDigests"], "MSO valueDigests")
		if err != nil {
			return nil, err
		}

		claims := make(map[string]map[string]any)
		if rawNS, hasNS := issuerSigned["nameSpaces"]; hasNS && rawNS != nil {
			nsMap, ok := rawNS.(map[any]any)
			if !ok {
				return nil, errors.New("send: issuerSigned nameSpaces must be a map")
			}
			for nsK, itemsV := range nsMap {
				ns, ok1 := nsK.(string)
				items, ok2 := itemsV.([]any)
				if !ok1 || !ok2 {
					return nil, errors.New("send: malformed issuerSigned nameSpaces entry")
				}
				nsDigests, err := mdocAsMap(valueDigests[ns], "MSO namespace digests")
				if err != nil {
					return nil, err
				}
				nsClaims := make(map[string]any)
				for _, taggedItem := range items {
					itemBytesRaw, err := cborUnwrapTag(taggedItem, 24)
					if err != nil {
						return nil, err
					}
					itemBytes, ok := itemBytesRaw.([]byte)
					if !ok {
						return nil, errors.New("send: IssuerSignedItem must be Tag 24 bstr")
					}
					reEncoded, err := EncodeCBOR(cbor.Tag{Number: 24, Content: itemBytes})
					if err != nil {
						return nil, err
					}
					computed := sha256.Sum256(reEncoded)
					itemVal, err := DecodeCBORExact(itemBytes)
					if err != nil {
						return nil, err
					}
					itemMap, err := mdocAsMap(itemVal, "IssuerSignedItem")
					if err != nil {
						return nil, err
					}
					digestID, ok := cborAsInt64(itemMap["digestID"])
					if !ok {
						return nil, errors.New("send: IssuerSignedItem missing digestID")
					}
					elemID, ok := itemMap["elementIdentifier"].(string)
					if !ok {
						return nil, errors.New("send: IssuerSignedItem missing elementIdentifier")
					}
					expDigestV, ok := cborMapGetInt(nsDigests, digestID)
					expDigest, ok2 := expDigestV.([]byte)
					if !ok || !ok2 || len(expDigest) != 32 || string(expDigest) != string(computed[:]) {
						return nil, fmt.Errorf("send: IssuerSignedItem digest mismatch for %s:%s", ns, elemID)
					}
					nsClaims[elemID] = itemMap["elementValue"]
				}
				claims[ns] = nsClaims
			}
		}

		var deviceKey *PublicJWK
		if dki, ok := msoMap["deviceKeyInfo"].(map[any]any); ok {
			if dkVal, exists := dki["deviceKey"]; exists {
				jwk, err := coseKeyToP256JWK(dkVal)
				if err != nil {
					return nil, err
				}
				deviceKey = &jwk
			}
		}
		if deviceKey == nil {
			return nil, errors.New("send: MSO missing deviceKey")
		}

		deviceSigned, err := mdocAsMap(doc["deviceSigned"], "deviceSigned")
		if err != nil {
			return nil, err
		}
		deviceAuth, err := mdocAsMap(deviceSigned["deviceAuth"], "deviceAuth")
		if err != nil {
			return nil, err
		}
		deviceSig, exists := deviceAuth["deviceSignature"]
		if !exists {
			return nil, errors.New("send: deviceSigned missing deviceSignature")
		}
		devAuthInner, err := EncodeCBOR([]any{"DeviceAuthentication", transcriptVal, docType, deviceSigned["nameSpaces"]})
		if err != nil {
			return nil, err
		}
		devAuthCBOR, err := EncodeCBOR(cbor.Tag{Number: 24, Content: devAuthInner})
		if err != nil {
			return nil, err
		}
		if _, _, err := verifyMdocCOSESign1(deviceSig, devAuthCBOR, *deviceKey); err != nil {
			return nil, fmt.Errorf("send: deviceSignature invalid: %w", err)
		}

		var validFrom, validUntil string
		readMdocTime := func(v any) string {
			if t, ok := v.(time.Time); ok {
				return t.UTC().Format(time.RFC3339Nano)
			}
			if inner, err := cborUnwrapTag(v, 0); err == nil {
				if t, ok := inner.(time.Time); ok {
					return t.UTC().Format(time.RFC3339Nano)
				}
				if s, ok := inner.(string); ok {
					return s
				}
			}
			if s, ok := v.(string); ok {
				return s
			}
			return ""
		}
		if vm, err := mdocAsMap(msoMap["validityInfo"], "validityInfo"); err == nil {
			validFrom = readMdocTime(vm["validFrom"])
			validUntil = readMdocTime(vm["validUntil"])
		}

		verified = append(verified, VerifiedMdocDocument{
			DocType:            docType,
			Claims:             claims,
			IssuerCertChainDER: certChain,
			DeviceKeyJWK:       deviceKey,
			ValidFrom:          validFrom,
			ValidUntil:         validUntil,
		})
	}
	return verified, nil
}

// VerifyMdocDeviceResponseStrict verifies DeviceResponse plus validityInfo bounds and minimal-claim enforcement.
func VerifyMdocDeviceResponseStrict(
	deviceResponseCBOR, sessionTranscriptCBOR []byte,
	issuerPublicJWK PublicJWK,
	nowRFC3339 string,
	allowedClaims []DCQLClaimSpec,
) ([]VerifiedMdocDocument, error) {
	docs, err := VerifyMdocDeviceResponse(deviceResponseCBOR, sessionTranscriptCBOR, issuerPublicJWK)
	if err != nil {
		return nil, err
	}
	for _, doc := range docs {
		if nowRFC3339 != "" {
			nowT, err := time.Parse(time.RFC3339Nano, nowRFC3339)
			if err != nil {
				return nil, fmt.Errorf("send: invalid nowRFC3339 timestamp: %w", err)
			}
			if doc.ValidFrom == "" || doc.ValidUntil == "" {
				return nil, errors.New("send: mdoc missing required validityInfo validFrom/validUntil")
			}
			vfT, err := time.Parse(time.RFC3339Nano, doc.ValidFrom)
			if err != nil {
				return nil, fmt.Errorf("send: invalid mdoc validFrom timestamp: %w", err)
			}
			vuT, err := time.Parse(time.RFC3339Nano, doc.ValidUntil)
			if err != nil {
				return nil, fmt.Errorf("send: invalid mdoc validUntil timestamp: %w", err)
			}
			if nowT.Before(vfT) {
				return nil, errors.New("send: mdoc not yet valid")
			}
			if nowT.After(vuT) {
				return nil, errors.New("send: mdoc expired")
			}
		}
		if allowedClaims != nil {
			for ns, items := range doc.Claims {
				for claimName := range items {
					ok := false
					for _, a := range allowedClaims {
						if a.Namespace == ns && a.ClaimName == claimName {
							ok = true
							break
						}
					}
					if !ok {
						return nil, fmt.Errorf("send: excess claim disclosed beyond minimal request: %s:%s", ns, claimName)
					}
				}
			}
		}
	}
	return docs, nil
}

// CreateOID4VPVerifierSession creates a one-time Verifier session with bound nonce and ephemeral JWE key.
func CreateOID4VPVerifierSession(
	sessionID, verifierDID, expectedHolderDID, expectedOrigin, clientID, saltHex string,
	allowedClaims []DCQLClaimSpec,
	statutoryBasis *StatutoryBasis,
	expiresAt int64,
) (*OID4VPVerifierSession, error) {
	jweKey, err := GenerateEphemeralP256JWEKey("jwe-" + sessionID)
	if err != nil {
		return nil, err
	}
	var allowedCopy []DCQLClaimSpec
	if allowedClaims != nil {
		allowedCopy = append([]DCQLClaimSpec{}, allowedClaims...)
	}
	return &OID4VPVerifierSession{
		SessionID:         sessionID,
		VerifierDID:       verifierDID,
		ExpectedHolderDID: expectedHolderDID,
		ExpectedOrigin:    expectedOrigin,
		ClientID:          clientID,
		BoundNonce:        DeriveBoundNonce(verifierDID, expectedHolderDID, sessionID, saltHex),
		EphemeralJWEKey:   jweKey,
		AllowedClaims:     allowedCopy,
		StatutoryBasis:    statutoryBasis,
		ExpiresAt:         expiresAt,
	}, nil
}

// ExtractDeviceResponseCBOR extracts (and decrypts JWE if present) the mDOC DeviceResponse CBOR bytes.
func ExtractDeviceResponseCBOR(credentialJSON string, jweKey *EphemeralP256JWEKey, queryID string) ([]byte, error) {
	if queryID == "" {
		queryID = "mdl"
	}
	var root struct {
		Protocol string         `json:"protocol"`
		Data     map[string]any `json:"data"`
	}
	if err := json.Unmarshal([]byte(credentialJSON), &root); err != nil {
		return nil, err
	}
	if root.Data == nil {
		return nil, errors.New("send: DigitalCredential JSON missing 'data' object")
	}
	extractVPToken := func(m map[string]any) ([]byte, error) {
		vp, ok := m["vp_token"].(map[string]any)
		if !ok {
			return nil, errors.New("send: missing vp_token object")
		}
		entry, ok := vp[queryID]
		if !ok {
			return nil, fmt.Errorf("send: missing vp_token entry for query %q", queryID)
		}
		switch ev := entry.(type) {
		case string:
			return base64.RawURLEncoding.DecodeString(ev)
		case []any:
			if len(ev) == 0 {
				return nil, errors.New("send: empty vp_token array")
			}
			s, ok := ev[0].(string)
			if !ok {
				return nil, errors.New("send: non-string vp_token element")
			}
			return base64.RawURLEncoding.DecodeString(s)
		default:
			return nil, errors.New("send: invalid vp_token value")
		}
	}

	if jweStr, ok := root.Data["response"].(string); ok && jweKey != nil {
		decrypted, err := jweKey.DecryptJWECompact(jweStr)
		if err != nil {
			return nil, err
		}
		trimmed := strings.TrimSpace(string(decrypted))
		if strings.HasPrefix(trimmed, "{") {
			var inner map[string]any
			if err := json.Unmarshal(decrypted, &inner); err != nil {
				return nil, err
			}
			return extractVPToken(inner)
		}
		return decrypted, nil
	}
	return extractVPToken(root.Data)
}

// JWKThumbprintSHA256 computes the RFC 7638 SHA-256 JWK thumbprint (base64url) for an EC P-256 public JWK.
func JWKThumbprintSHA256(jwk PublicJWK) (string, error) {
	if jwk.Kty != "EC" || jwk.Crv != "P-256" || jwk.X == "" || jwk.Y == "" {
		return "", errors.New("send: expected EC P-256 public JWK for thumbprint")
	}
	canon := fmt.Sprintf(`{"crv":"P-256","kty":"EC","x":%q,"y":%q}`, jwk.X, jwk.Y)
	sum := sha256.Sum256([]byte(canon))
	return b64url.EncodeToString(sum[:]), nil
}

// VerifyAndConsumeWithIACARoots performs full Verifier-side OID4VP verification:
// single-use consumption, expiry, holder DID binding, JWE decryption, x5chain PKIX validation
// against trustedRoots, and strict mDOC + minimal-claim verification.
func (s *OID4VPVerifierSession) VerifyAndConsumeWithIACARoots(
	actualSenderDID string,
	credentialJSON string,
	trustedRoots []*x509.Certificate,
	queryID string,
	now time.Time,
) ([]VerifiedMdocDocument, error) {
	if s.Consumed {
		return nil, errors.New("send: OID4VP verifier session already consumed (replay detected)")
	}
	s.Consumed = true

	if now.Unix() > s.ExpiresAt {
		return nil, errors.New("send: OID4VP verifier session expired")
	}
	if actualSenderDID != s.ExpectedHolderDID {
		return nil, errors.New("send: OID4VP sender DID does not match expected_holder_did")
	}
	var envelope struct {
		Data struct {
			Response string `json:"response"`
		} `json:"data"`
	}
	_ = json.Unmarshal([]byte(credentialJSON), &envelope)
	isJWE := strings.TrimSpace(envelope.Data.Response) != ""

	cborBytes, err := ExtractDeviceResponseCBOR(credentialJSON, s.EphemeralJWEKey, queryID)
	if err != nil {
		return nil, err
	}
	chains, err := ExtractX5ChainFromDeviceResponse(cborBytes)
	if err != nil {
		return nil, err
	}
	if len(chains) == 0 || len(chains[0]) == 0 {
		return nil, errors.New("send: no x5chain present in mdoc DeviceResponse")
	}
	leafJWK, err := VerifyX5ChainAndExtractLeafP256JWK(chains[0], trustedRoots, now)
	if err != nil {
		return nil, err
	}
	var thumbprint *string
	if isJWE {
		tp, err := JWKThumbprintSHA256(s.EphemeralJWEKey.PublicJWK)
		if err != nil {
			return nil, err
		}
		thumbprint = &tp
	}
	transcript, err := BuildOID4VPSessionTranscript(s.ClientID, s.BoundNonce, thumbprint, s.ExpectedOrigin)
	if err != nil {
		return nil, err
	}
	return VerifyMdocDeviceResponseStrict(
		cborBytes,
		transcript,
		leafJWK,
		now.UTC().Format(time.RFC3339),
		s.AllowedClaims,
	)
}

// SignOID4VPRequestJWT signs an OpenID4VP 1.0 JAR (RFC 9101) Request Object with ES256
// (`typ: "oauth-authz-req+jwt"`, `iss: client_id`).
func SignOID4VPRequestJWT(
	signer *ES256SigningKey,
	clientID, nonce, dcqlQueryJSON, responseURI string,
	ephemeralJWK *PublicJWK,
	statutory *StatutoryBasis,
	nowSec, ttlSec int64,
) (string, error) {
	if signer == nil || signer.PrivateKey == nil {
		return "", errors.New("send: nil JAR signing key")
	}
	if strings.TrimSpace(clientID) == "" || strings.TrimSpace(nonce) == "" {
		return "", errors.New("send: client_id and nonce are required")
	}
	var dcqlObj map[string]any
	if err := json.Unmarshal([]byte(dcqlQueryJSON), &dcqlObj); err != nil || dcqlObj == nil {
		return "", fmt.Errorf("send: invalid dcql_query_json: %w", err)
	}
	if nowSec == 0 {
		nowSec = time.Now().Unix()
	}
	if ttlSec <= 0 {
		ttlSec = 300
	}

	header := map[string]any{
		"alg": "ES256",
		"typ": "oauth-authz-req+jwt",
		"kid": signer.DID + "#root",
		"jwk": signer.PublicJWK,
	}
	claims := map[string]any{
		"iss":           clientID,
		"client_id":     clientID,
		"response_type": "vp_token",
		"response_mode": "dc_api.jwt",
		"nonce":         nonce,
		"dcql_query":    dcqlObj,
		"iat":           nowSec,
		"exp":           nowSec + ttlSec,
	}
	if responseURI != "" {
		claims["response_uri"] = responseURI
	}
	if ephemeralJWK != nil {
		claims["client_metadata"] = map[string]any{
			"jwks": map[string]any{
				"keys": []PublicJWK{*ephemeralJWK},
			},
			"encrypted_response_enc_values_supported": []string{"A256GCM", "A128GCM"},
		}
	}
	if statutory != nil {
		if err := statutory.Validate(); err != nil {
			return "", err
		}
		claims["statutory_basis"] = statutory
	}

	hdrBytes, err := marshalJSONNoEscape(header)
	if err != nil {
		return "", err
	}
	payloadBytes, err := marshalJSONNoEscape(claims)
	if err != nil {
		return "", err
	}
	signingInput := base64.RawURLEncoding.EncodeToString(hdrBytes) + "." + base64.RawURLEncoding.EncodeToString(payloadBytes)
	digest := sha256.Sum256([]byte(signingInput))
	r, s, err := ecdsa.Sign(rand.Reader, signer.PrivateKey, digest[:])
	if err != nil {
		return "", err
	}
	sig := make([]byte, 64)
	r.FillBytes(sig[:32])
	s.FillBytes(sig[32:])
	return signingInput + "." + base64.RawURLEncoding.EncodeToString(sig), nil
}

// VerifyOID4VPRequestJWT verifies an ES256 JAR (`oauth-authz-req+jwt`) against expectedSignerDID:
// validates `alg == "ES256"`, `typ == "oauth-authz-req+jwt"`, header `jwk` consistency (if present),
// ES256 signature, `iss == client_id` (both non-empty), non-empty `nonce`, non-expired required `exp`,
// non-future `iat`, and object `dcql_query`.
func VerifyOID4VPRequestJWT(jwtCompact, expectedSignerDID string, nowSec int64) (map[string]any, error) {
	parts := strings.Split(strings.TrimSpace(jwtCompact), ".")
	if len(parts) != 3 {
		return nil, errors.New("send: expected 3-part compact JWS")
	}
	hdrBytes, err := base64.RawURLEncoding.DecodeString(parts[0])
	if err != nil {
		return nil, errors.New("send: invalid JWS header encoding")
	}
	var hdr struct {
		Alg string     `json:"alg"`
		Typ string     `json:"typ"`
		JWK *PublicJWK `json:"jwk,omitempty"`
	}
	if err := json.Unmarshal(hdrBytes, &hdr); err != nil {
		return nil, err
	}
	if hdr.Alg != "ES256" || hdr.Typ != "oauth-authz-req+jwt" {
		return nil, fmt.Errorf("send: unexpected JAR header alg=%q typ=%q", hdr.Alg, hdr.Typ)
	}
	sigBytes, err := base64.RawURLEncoding.DecodeString(parts[2])
	if err != nil || len(sigBytes) != 64 {
		return nil, ErrInvalidSignature
	}
	pubJWK, err := PublicJWKFromDidJWK(expectedSignerDID)
	if err != nil {
		return nil, err
	}
	if hdr.JWK != nil {
		if hdr.JWK.Kty != "EC" || hdr.JWK.Crv != "P-256" || hdr.JWK.X != pubJWK.X || hdr.JWK.Y != pubJWK.Y {
			return nil, errors.New("send: JAR header jwk does not match expected signer")
		}
	}
	if err := VerifyES256(pubJWK, []byte(parts[0]+"."+parts[1]), sigBytes); err != nil {
		return nil, err
	}
	payloadBytes, err := base64.RawURLEncoding.DecodeString(parts[1])
	if err != nil {
		return nil, errors.New("send: invalid JWS payload encoding")
	}
	var claims map[string]any
	if err := json.Unmarshal(payloadBytes, &claims); err != nil {
		return nil, err
	}
	clientID, _ := claims["client_id"].(string)
	iss, _ := claims["iss"].(string)
	if strings.TrimSpace(clientID) == "" || strings.TrimSpace(iss) == "" || iss != clientID {
		return nil, errors.New("send: JAR iss and client_id must be non-empty and match")
	}
	nonce, _ := claims["nonce"].(string)
	if strings.TrimSpace(nonce) == "" {
		return nil, errors.New("send: JAR missing non-empty nonce")
	}
	if nowSec == 0 {
		nowSec = time.Now().Unix()
	}
	expVal, ok := claims["exp"].(float64)
	if !ok || math.IsNaN(expVal) || math.IsInf(expVal, 0) {
		return nil, errors.New("send: JAR missing numeric exp")
	}
	if int64(expVal) <= nowSec {
		return nil, ErrExpired
	}
	if iatRaw, exists := claims["iat"]; exists {
		iatVal, ok := iatRaw.(float64)
		if !ok || math.IsNaN(iatVal) || math.IsInf(iatVal, 0) {
			return nil, errors.New("send: JAR invalid numeric iat")
		}
		if int64(iatVal) > nowSec+60 {
			return nil, errors.New("send: JAR iat is in the future")
		}
	}
	if dcql, ok := claims["dcql_query"].(map[string]any); !ok || dcql == nil {
		return nil, errors.New("send: JAR missing dcql_query object")
	}
	return claims, nil
}
