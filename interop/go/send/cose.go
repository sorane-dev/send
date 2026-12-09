// SPDX-License-Identifier: MIT OR Apache-2.0

package send

import (
	"bytes"
	"compress/flate"
	"crypto/ecdh"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/hkdf"
	"crypto/mlkem"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"math/big"
	"sort"
	"time"

	"github.com/fxamacker/cbor/v2"
)

const (
	MaxDecompressedBytes        = 64 * 1024 * 1024 // 64 MiB
	MaxDecompressionRatio       = 200
	DecompressionRatioFloorByte = 1024 * 1024 // 1 MiB
)

var (
	ErrInvalidSignature = errors.New("send: signature verification failed")
	ErrCryptoFailed     = errors.New("send: encryption or decryption failed")
	ErrMalformedCOSE    = errors.New("send: malformed COSE structure")
	ErrUnsupportedAlg   = errors.New("send: unsupported algorithm")
	ErrInvalidManifest  = errors.New("send: invalid manifest")
	ErrExpired          = errors.New("send: expired")
	ErrDecompressLimit  = errors.New("send: decompressed payload exceeds limit")
)

// ES256SigningKey holds a NIST P-256 ECDSA signing keypair and its self-certifying did:jwk.
type ES256SigningKey struct {
	PrivateKey *ecdsa.PrivateKey
	PublicJWK  PublicJWK
	DID        string
}

// GenerateES256SigningKey creates a fresh P-256 ECDSA signing keypair.
func GenerateES256SigningKey() (*ES256SigningKey, error) {
	priv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return nil, fmt.Errorf("send: generate P-256 signing key: %w", err)
	}
	return es256FromPrivateKey(priv)
}

func es256FromPrivateKey(priv *ecdsa.PrivateKey) (*ES256SigningKey, error) {
	var xb, yb [32]byte
	priv.X.FillBytes(xb[:])
	priv.Y.FillBytes(yb[:])
	pub := PublicJWK{
		Kty: "EC",
		Crv: "P-256",
		X:   b64url.EncodeToString(xb[:]),
		Y:   b64url.EncodeToString(yb[:]),
	}
	did, err := DidJWKFromPublicJWK(pub)
	if err != nil {
		return nil, err
	}
	return &ES256SigningKey{
		PrivateKey: priv,
		PublicJWK:  pub,
		DID:        did,
	}, nil
}

// PrivateJWKMap returns a standard JWK representation including the private scalar d.
func (k *ES256SigningKey) PrivateJWKMap() map[string]any {
	var db [32]byte
	k.PrivateKey.D.FillBytes(db[:])
	return map[string]any{
		"kty": "EC",
		"crv": "P-256",
		"x":   k.PublicJWK.X,
		"y":   k.PublicJWK.Y,
		"d":   b64url.EncodeToString(db[:]),
	}
}

// ES256SigningKeyFromJWK loads a P-256 signing keypair from a JWK containing x, y, d.
// It validates 0 < d < N, verifies (x, y) is on P-256, and confirms (x, y) == d * G.
func ES256SigningKeyFromJWK(jwk map[string]any) (*ES256SigningKey, error) {
	kty, _ := jwk["kty"].(string)
	crv, _ := jwk["crv"].(string)
	xStr, _ := jwk["x"].(string)
	yStr, _ := jwk["y"].(string)
	dStr, _ := jwk["d"].(string)
	if kty != "EC" || crv != "P-256" || xStr == "" || yStr == "" || dStr == "" {
		return nil, fmt.Errorf("%w: expected EC P-256 private JWK", ErrInvalidJWK)
	}
	xb, err := b64url.DecodeString(xStr)
	if err != nil || len(xb) != 32 {
		return nil, ErrInvalidJWK
	}
	yb, err := b64url.DecodeString(yStr)
	if err != nil || len(yb) != 32 {
		return nil, ErrInvalidJWK
	}
	db, err := b64url.DecodeString(dStr)
	if err != nil || len(db) != 32 {
		return nil, ErrInvalidJWK
	}
	defer clear(db)

	dInt := new(big.Int).SetBytes(db)
	if dInt.Sign() <= 0 || dInt.Cmp(elliptic.P256().Params().N) >= 0 {
		return nil, fmt.Errorf("%w: private scalar d out of range (0 < d < N)", ErrInvalidJWK)
	}
	// Validate scalar via crypto/ecdh and derive d * G in constant time.
	ecdhPriv, err := ecdh.P256().NewPrivateKey(db)
	if err != nil {
		return nil, fmt.Errorf("%w: invalid P-256 private scalar: %v", ErrInvalidJWK, err)
	}

	// Validate the provided public point lies on P-256 and matches d * G.
	uncompressed := make([]byte, 65)
	uncompressed[0] = 0x04
	copy(uncompressed[1:33], xb)
	copy(uncompressed[33:65], yb)
	if _, err := ecdh.P256().NewPublicKey(uncompressed); err != nil {
		return nil, fmt.Errorf("%w: point not on P-256", ErrInvalidJWK)
	}
	derivedPub := ecdhPriv.PublicKey().Bytes()
	if len(derivedPub) != len(uncompressed) || subtle.ConstantTimeCompare(derivedPub, uncompressed) != 1 {
		return nil, fmt.Errorf("%w: public key (x, y) does not match d * G", ErrInvalidJWK)
	}

	priv := &ecdsa.PrivateKey{
		PublicKey: ecdsa.PublicKey{
			Curve: elliptic.P256(),
			X:     new(big.Int).SetBytes(xb),
			Y:     new(big.Int).SetBytes(yb),
		},
		D: dInt,
	}
	return es256FromPrivateKey(priv)
}

// KeyHash returns the 64-char hex key_hash (recipient_bucket) of this signing key.
func (k *ES256SigningKey) KeyHash() (string, error) {
	return KeyHashFromDid(k.DID)
}

// SignRaw signs msg with ECDSA-P256-SHA256 and returns the 64-byte IEEE P1363 (r || s) signature
// required by RFC 9052 COSE ES256 and WebCrypto.
func (k *ES256SigningKey) SignRaw(msg []byte) ([]byte, error) {
	digest := sha256.Sum256(msg)
	r, s, err := ecdsa.Sign(rand.Reader, k.PrivateKey, digest[:])
	if err != nil {
		return nil, fmt.Errorf("%w: %v", ErrCryptoFailed, err)
	}
	sig := make([]byte, 64)
	r.FillBytes(sig[:32])
	s.FillBytes(sig[32:])
	return sig, nil
}

// VerifyES256 verifies a 64-byte raw (r || s) ECDSA-P256-SHA256 signature against a public JWK.
func VerifyES256(pub PublicJWK, msg, sig []byte) error {
	if pub.Kty != "EC" || pub.Crv != "P-256" {
		return fmt.Errorf("%w: expected EC P-256 key", ErrUnsupportedAlg)
	}
	if len(sig) != 64 {
		return ErrInvalidSignature
	}
	xb, err := b64url.DecodeString(pub.X)
	if err != nil || len(xb) != 32 {
		return ErrInvalidSignature
	}
	yb, err := b64url.DecodeString(pub.Y)
	if err != nil || len(yb) != 32 {
		return ErrInvalidSignature
	}
	uncompressed := make([]byte, 65)
	uncompressed[0] = 0x04
	copy(uncompressed[1:33], xb)
	copy(uncompressed[33:65], yb)
	if _, err := ecdh.P256().NewPublicKey(uncompressed); err != nil {
		return ErrInvalidSignature
	}
	ecdsaPub := &ecdsa.PublicKey{
		Curve: elliptic.P256(),
		X:     new(big.Int).SetBytes(xb),
		Y:     new(big.Int).SetBytes(yb),
	}
	r := new(big.Int).SetBytes(sig[:32])
	s := new(big.Int).SetBytes(sig[32:])
	digest := sha256.Sum256(msg)
	if !ecdsa.Verify(ecdsaPub, digest[:], r, s) {
		return ErrInvalidSignature
	}
	return nil
}

// EncryptionKey holds a recipient encryption private key (ML-KEM-1024, X-Wing, or ECDH-ES+HKDF-256 P-256).
type EncryptionKey struct {
	ID            string
	Alg           string
	PublicJWK     PublicJWK
	mlkem1024     *mlkem.DecapsulationKey1024
	mlkem1024Seed [mlkem.SeedSize]byte
	xwing         *XWingPrivateKey
	p256          *ecdh.PrivateKey
}

// GenerateMLKEM1024EncryptionKey generates a fresh FIPS 203 ML-KEM-1024 (CNSA 2.0 Cat. 5) recipient encryption key.
func GenerateMLKEM1024EncryptionKey(id string) (*EncryptionKey, error) {
	dk, err := mlkem.GenerateKey1024()
	if err != nil {
		return nil, fmt.Errorf("send: generate ML-KEM-1024 key: %w", err)
	}
	var seed [mlkem.SeedSize]byte
	copy(seed[:], dk.Bytes())
	return &EncryptionKey{
		ID:  id,
		Alg: AlgMLKEM1024,
		PublicJWK: PublicJWK{
			Kty: "AKP",
			Alg: AlgMLKEM1024,
			Pub: b64url.EncodeToString(dk.EncapsulationKey().Bytes()),
			Kid: id,
		},
		mlkem1024:     dk,
		mlkem1024Seed: seed,
	}, nil
}

// MLKEM1024EncryptionKeyFromSeed restores an ML-KEM-1024 recipient encryption key from a 64-byte FIPS 203 seed (d || z).
func MLKEM1024EncryptionKeyFromSeed(id string, seed []byte) (*EncryptionKey, error) {
	dk, err := mlkem.NewDecapsulationKey1024(seed)
	if err != nil {
		return nil, fmt.Errorf("send: invalid ML-KEM-1024 seed: %w", err)
	}
	var seedArr [mlkem.SeedSize]byte
	copy(seedArr[:], seed)
	return &EncryptionKey{
		ID:  id,
		Alg: AlgMLKEM1024,
		PublicJWK: PublicJWK{
			Kty: "AKP",
			Alg: AlgMLKEM1024,
			Pub: b64url.EncodeToString(dk.EncapsulationKey().Bytes()),
			Kid: id,
		},
		mlkem1024:     dk,
		mlkem1024Seed: seedArr,
	}, nil
}

// GenerateXWingEncryptionKey generates a fresh X-Wing recipient encryption key.
func GenerateXWingEncryptionKey(id string) (*EncryptionKey, error) {
	xw, err := GenerateXWingKeyPair()
	if err != nil {
		return nil, err
	}
	return &EncryptionKey{
		ID:  id,
		Alg: AlgXWing,
		PublicJWK: PublicJWK{
			Kty: "AKP",
			Alg: AlgXWing,
			Pub: b64url.EncodeToString(xw.PublicKey()),
			Kid: id,
		},
		xwing: xw,
	}, nil
}

// XWingEncryptionKeyFromSeed restores an X-Wing recipient encryption key from a 32-byte seed.
func XWingEncryptionKeyFromSeed(id string, seed []byte) (*EncryptionKey, error) {
	xw, err := NewXWingPrivateKeyFromSeed(seed)
	if err != nil {
		return nil, err
	}
	return &EncryptionKey{
		ID:  id,
		Alg: AlgXWing,
		PublicJWK: PublicJWK{
			Kty: "AKP",
			Alg: AlgXWing,
			Pub: b64url.EncodeToString(xw.PublicKey()),
			Kid: id,
		},
		xwing: xw,
	}, nil
}

// GenerateP256EncryptionKey generates a classical P-256 ECDH encryption key (legacy/QR fallback).
func GenerateP256EncryptionKey(id string) (*EncryptionKey, error) {
	priv, err := ecdh.P256().GenerateKey(rand.Reader)
	if err != nil {
		return nil, fmt.Errorf("send: generate P-256 encryption key: %w", err)
	}
	return p256EncryptionKeyFromECDH(id, priv)
}

func p256EncryptionKeyFromECDH(id string, priv *ecdh.PrivateKey) (*EncryptionKey, error) {
	pubBytes := priv.PublicKey().Bytes()
	if len(pubBytes) != 65 || pubBytes[0] != 0x04 {
		return nil, ErrCryptoFailed
	}
	return &EncryptionKey{
		ID:  id,
		Alg: AlgECDHESHKDF256,
		PublicJWK: PublicJWK{
			Kty: "EC",
			Crv: "P-256",
			X:   b64url.EncodeToString(pubBytes[1:33]),
			Y:   b64url.EncodeToString(pubBytes[33:65]),
			Kid: id,
		},
		p256: priv,
	}, nil
}

// PrivateJWKMap returns the private JWK representation compatible with protocol/delivery-envelope.ts.
func (k *EncryptionKey) PrivateJWKMap() map[string]any {
	switch k.Alg {
	case AlgMLKEM1024:
		return map[string]any{
			"kty":  "AKP",
			"alg":  AlgMLKEM1024,
			"pub":  k.PublicJWK.Pub,
			"priv": b64url.EncodeToString(k.mlkem1024Seed[:]),
			"kid":  k.ID,
		}
	case AlgXWing:
		return map[string]any{
			"kty":  "AKP",
			"alg":  AlgXWing,
			"pub":  k.PublicJWK.Pub,
			"priv": b64url.EncodeToString(k.xwing.Seed()),
			"kid":  k.ID,
		}
	case AlgECDHESHKDF256:
		return map[string]any{
			"kty": "EC",
			"crv": "P-256",
			"x":   k.PublicJWK.X,
			"y":   k.PublicJWK.Y,
			"d":   b64url.EncodeToString(k.p256.Bytes()),
			"kid": k.ID,
		}
	default:
		return nil
	}
}

// EncryptionKeyFromJWK loads an ML-KEM-1024, X-Wing, or P-256 encryption private key from a JWK map.
func EncryptionKeyFromJWK(jwk map[string]any) (*EncryptionKey, error) {
	kty, _ := jwk["kty"].(string)
	kid, _ := jwk["kid"].(string)
	if kid == "" {
		kid = "#enc-1"
	}
	switch kty {
	case "AKP":
		alg, _ := jwk["alg"].(string)
		privStr, _ := jwk["priv"].(string)
		if privStr == "" {
			return nil, ErrInvalidJWK
		}
		seed, err := b64url.DecodeString(privStr)
		if err != nil {
			return nil, ErrInvalidJWK
		}
		switch alg {
		case AlgMLKEM1024:
			return MLKEM1024EncryptionKeyFromSeed(kid, seed)
		case AlgXWing:
			return XWingEncryptionKeyFromSeed(kid, seed)
		default:
			return nil, ErrInvalidJWK
		}
	case "EC":
		crv, _ := jwk["crv"].(string)
		dStr, _ := jwk["d"].(string)
		if crv != "P-256" || dStr == "" {
			return nil, ErrInvalidJWK
		}
		dBytes, err := b64url.DecodeString(dStr)
		if err != nil {
			return nil, ErrInvalidJWK
		}
		priv, err := ecdh.P256().NewPrivateKey(dBytes)
		if err != nil {
			return nil, ErrInvalidJWK
		}
		return p256EncryptionKeyFromECDH(kid, priv)
	default:
		return nil, ErrInvalidJWK
	}
}

// ManifestEntry builds a ManifestEncryptionKey with canonicalized publicKeyJwk.
func (k *EncryptionKey) ManifestEntry() (ManifestEncryptionKey, error) {
	canon, err := k.PublicJWK.CanonicalJSON()
	if err != nil {
		return ManifestEncryptionKey{}, err
	}
	return ManifestEncryptionKey{
		ID:           k.ID,
		Alg:          k.Alg,
		PublicKeyJWK: canon,
	}, nil
}

// SignCOSE1 signs payload with ES256 and encodes an RFC 9052 COSE_Sign1 (Tag 18).
// kid is encoded as a CBOR byte string (bstr) in protected header label 4 per RFC 9052 §3.1.
func SignCOSE1(payload []byte, signer *ES256SigningKey, kid string, externalAAD []byte, unprotected map[any]any) ([]byte, error) {
	if externalAAD == nil {
		externalAAD = []byte{}
	}
	if unprotected == nil {
		unprotected = map[any]any{}
	}
	protMap := map[int64]any{
		1: int64(COSEAlgES256),
	}
	if kid != "" {
		protMap[4] = []byte(kid)
	}
	protBytes, err := EncodeCBOR(protMap)
	if err != nil {
		return nil, err
	}
	sigStruct, err := EncodeCBOR([]any{
		"Signature1",
		protBytes,
		externalAAD,
		payload,
	})
	if err != nil {
		return nil, err
	}
	sig, err := signer.SignRaw(sigStruct)
	if err != nil {
		return nil, err
	}
	return EncodeCBOR(cbor.Tag{
		Number: COSETagSign1,
		Content: []any{
			protBytes,
			unprotected,
			payload,
			sig,
		},
	})
}

type VerifiedCOSE1 struct {
	Payload     []byte
	Alg         int64
	Kid         string
	Unprotected map[any]any
}

// ExtractCOSE1Kid extracts the kid from a COSE_Sign1 protected header without verifying the signature.
func ExtractCOSE1Kid(coseBytes []byte) (string, error) {
	val, err := DecodeCBORExact(coseBytes)
	if err != nil {
		return "", err
	}
	tag, ok := val.(cbor.Tag)
	if !ok || tag.Number != COSETagSign1 {
		return "", fmt.Errorf("%w: expected COSE_Sign1 tag 18", ErrMalformedCOSE)
	}
	arr, ok := cborAsSlice(tag.Content)
	if !ok || len(arr) != 4 {
		return "", fmt.Errorf("%w: COSE_Sign1 must have 4 elements", ErrMalformedCOSE)
	}
	protBytes, ok := cborAsBytes(arr[0])
	if !ok {
		return "", fmt.Errorf("%w: invalid protected header", ErrMalformedCOSE)
	}
	protVal, err := DecodeCBORExact(protBytes)
	if err != nil {
		return "", err
	}
	protMap, ok := cborAsMap(protVal)
	if !ok {
		return "", fmt.Errorf("%w: protected header must be map", ErrMalformedCOSE)
	}
	if rawKid, exists := cborMapGetInt(protMap, 4); exists {
		if b, ok := cborAsBytes(rawKid); ok {
			return string(b), nil
		}
		if s, ok := cborAsString(rawKid); ok {
			return s, nil
		}
	}
	return "", nil
}

// VerifyCOSE1 decodes and verifies an RFC 9052 COSE_Sign1 (Tag 18) with strict CBOR checks.
func VerifyCOSE1(coseBytes []byte, pub PublicJWK, externalAAD []byte) (*VerifiedCOSE1, error) {
	if externalAAD == nil {
		externalAAD = []byte{}
	}
	val, err := DecodeCBORExact(coseBytes)
	if err != nil {
		return nil, err
	}
	tag, ok := val.(cbor.Tag)
	if !ok || tag.Number != COSETagSign1 {
		return nil, fmt.Errorf("%w: expected COSE_Sign1 tag 18", ErrMalformedCOSE)
	}
	arr, ok := cborAsSlice(tag.Content)
	if !ok || len(arr) != 4 {
		return nil, fmt.Errorf("%w: COSE_Sign1 must have 4 elements", ErrMalformedCOSE)
	}
	protBytes, ok := cborAsBytes(arr[0])
	if !ok {
		return nil, fmt.Errorf("%w: invalid protected header", ErrMalformedCOSE)
	}
	unprotected, ok := cborAsMap(arr[1])
	if !ok {
		return nil, fmt.Errorf("%w: invalid unprotected header", ErrMalformedCOSE)
	}
	payload, ok := cborAsBytes(arr[2])
	if !ok {
		return nil, fmt.Errorf("%w: invalid payload", ErrMalformedCOSE)
	}
	sig, ok := cborAsBytes(arr[3])
	if !ok {
		return nil, fmt.Errorf("%w: invalid signature", ErrMalformedCOSE)
	}

	protVal, err := DecodeCBORExact(protBytes)
	if err != nil {
		return nil, err
	}
	protMap, ok := cborAsMap(protVal)
	if !ok {
		return nil, fmt.Errorf("%w: protected header must be map", ErrMalformedCOSE)
	}
	algVal, ok := cborMapGetInt(protMap, 1)
	if !ok {
		return nil, fmt.Errorf("%w: missing alg", ErrMalformedCOSE)
	}
	alg, ok := cborAsInt64(algVal)
	if !ok {
		return nil, fmt.Errorf("%w: non-integer alg", ErrMalformedCOSE)
	}
	if alg != COSEAlgES256 {
		return nil, fmt.Errorf("%w: COSE_Sign1 alg %d", ErrUnsupportedAlg, alg)
	}

	var kid string
	if rawKid, exists := cborMapGetInt(protMap, 4); exists {
		if b, ok := cborAsBytes(rawKid); ok {
			kid = string(b)
		} else if s, ok := cborAsString(rawKid); ok {
			kid = s
		}
	}

	sigStruct, err := EncodeCBOR([]any{
		"Signature1",
		protBytes,
		externalAAD,
		payload,
	})
	if err != nil {
		return nil, err
	}
	if err := VerifyES256(pub, sigStruct, sig); err != nil {
		return nil, err
	}
	return &VerifiedCOSE1{
		Payload:     payload,
		Alg:         alg,
		Kid:         kid,
		Unprotected: unprotected,
	}, nil
}

// SignKeySuccession creates a mutually signed KeySuccessionCert (old_did -> new_did).
func SignKeySuccession(oldKey, newKey *ES256SigningKey, issuedAt int64) (*KeySuccessionCert, error) {
	if oldKey.DID == newKey.DID {
		return nil, fmt.Errorf("%w: old_did and new_did must differ", ErrInvalidManifest)
	}
	payload, err := CanonicalSuccessionPayloadBytes(oldKey.DID, newKey.DID, issuedAt)
	if err != nil {
		return nil, err
	}
	oldSig, err := SignCOSE1(payload, oldKey, oldKey.DID+"#root", nil, nil)
	if err != nil {
		return nil, err
	}
	newSig, err := SignCOSE1(payload, newKey, newKey.DID+"#root", nil, nil)
	if err != nil {
		return nil, err
	}
	return &KeySuccessionCert{
		OldDID:   oldKey.DID,
		NewDID:   newKey.DID,
		IssuedAt: issuedAt,
		OldSig:   b64url.EncodeToString(oldSig),
		NewSig:   b64url.EncodeToString(newSig),
	}, nil
}

// VerifyKeySuccession validates both old_did and new_did COSE_Sign1 proofs on a KeySuccessionCert.
func VerifyKeySuccession(cert *KeySuccessionCert) error {
	if cert == nil {
		return fmt.Errorf("%w: nil succession cert", ErrInvalidManifest)
	}
	if cert.OldDID == cert.NewDID || cert.IssuedAt < 0 {
		return fmt.Errorf("%w: invalid succession fields", ErrInvalidManifest)
	}
	if cert.OldSig == "" || cert.NewSig == "" {
		return fmt.Errorf("%w: missing succession signatures", ErrInvalidManifest)
	}
	oldPub, err := PublicJWKFromDidJWK(cert.OldDID)
	if err != nil {
		return err
	}
	newPub, err := PublicJWKFromDidJWK(cert.NewDID)
	if err != nil {
		return err
	}
	expected, err := CanonicalSuccessionPayloadBytes(cert.OldDID, cert.NewDID, cert.IssuedAt)
	if err != nil {
		return err
	}
	oldRaw, err := b64url.DecodeString(cert.OldSig)
	if err != nil {
		return ErrInvalidSignature
	}
	oldVer, err := VerifyCOSE1(oldRaw, oldPub, nil)
	if err != nil || !bytes.Equal(oldVer.Payload, expected) {
		return ErrInvalidSignature
	}
	newRaw, err := b64url.DecodeString(cert.NewSig)
	if err != nil {
		return ErrInvalidSignature
	}
	newVer, err := VerifyCOSE1(newRaw, newPub, nil)
	if err != nil || !bytes.Equal(newVer.Payload, expected) {
		return ErrInvalidSignature
	}
	return nil
}

// SignManifest canonicalizes and signs an EndpointManifest with the subject's root key.
func SignManifest(m EndpointManifest, signer *ES256SigningKey) (*EndpointManifest, error) {
	m.Schema = ManifestSchemaV2
	m.SubjectDID = signer.DID
	m.Proof = ""
	sort.SliceStable(m.Relays, func(i, j int) bool {
		return m.Relays[i].Priority < m.Relays[j].Priority
	})
	payload, err := CanonicalManifestPayloadBytes(&m)
	if err != nil {
		return nil, err
	}
	sig, err := SignCOSE1(payload, signer, signer.DID+"#root", nil, nil)
	if err != nil {
		return nil, err
	}
	m.Proof = b64url.EncodeToString(sig)
	return &m, nil
}

// VerifySignedManifest verifies schema, seq, expiry, canonical payload COSE_Sign1 proof,
// and optional KeySuccessionCert.
func VerifySignedManifest(m *EndpointManifest, nowSec int64) error {
	if m == nil {
		return fmt.Errorf("%w: nil manifest", ErrInvalidManifest)
	}
	if m.Schema != ManifestSchemaV2 {
		return fmt.Errorf("%w: invalid schema %q", ErrInvalidManifest, m.Schema)
	}
	if m.Seq < 1 {
		return fmt.Errorf("%w: seq must be >= 1", ErrInvalidManifest)
	}
	if m.ExpiresAt <= nowSec {
		return fmt.Errorf("%w: manifest expired", ErrExpired)
	}
	if len(m.EncryptionKeys) == 0 {
		return fmt.Errorf("%w: manifest has no encryption keys", ErrInvalidManifest)
	}
	if m.Proof == "" {
		return fmt.Errorf("%w: missing manifest proof", ErrInvalidManifest)
	}
	pub, err := PublicJWKFromDidJWK(m.SubjectDID)
	if err != nil {
		return err
	}
	coseBytes, err := b64url.DecodeString(m.Proof)
	if err != nil {
		return ErrInvalidSignature
	}
	ver, err := VerifyCOSE1(coseBytes, pub, nil)
	if err != nil {
		return err
	}
	expected, err := CanonicalManifestPayloadBytes(m)
	if err != nil {
		return err
	}
	if !bytes.Equal(ver.Payload, expected) {
		return ErrInvalidSignature
	}
	if m.Successor != nil {
		if err := VerifyKeySuccession(m.Successor); err != nil {
			return err
		}
		if m.Successor.OldDID != m.SubjectDID && m.Successor.NewDID != m.SubjectDID {
			return fmt.Errorf("%w: successor does not reference subject_did", ErrInvalidManifest)
		}
	}
	return nil
}

func compressPayload(raw []byte) ([]byte, error) {
	var buf bytes.Buffer
	w, err := flate.NewWriter(&buf, flate.DefaultCompression)
	if err != nil {
		return nil, err
	}
	if _, err := w.Write(raw); err != nil {
		return nil, err
	}
	if err := w.Close(); err != nil {
		return nil, err
	}
	if buf.Len() < len(raw) {
		out := make([]byte, 1+buf.Len())
		out[0] = 0x01
		copy(out[1:], buf.Bytes())
		return out, nil
	}
	out := make([]byte, 1+len(raw))
	out[0] = 0x00
	copy(out[1:], raw)
	return out, nil
}

func decompressPayload(encoded []byte) ([]byte, error) {
	if len(encoded) == 0 {
		return nil, fmt.Errorf("%w: empty compressed payload", ErrMalformedCOSE)
	}
	flag := encoded[0]
	body := encoded[1:]
	switch flag {
	case 0x00:
		if len(body) > MaxDecompressedBytes {
			return nil, ErrDecompressLimit
		}
		out := make([]byte, len(body))
		copy(out, body)
		return out, nil
	case 0x01:
		ratioCap := len(body) * MaxDecompressionRatio
		if ratioCap < len(body) { // overflow guard
			ratioCap = MaxDecompressedBytes
		}
		if ratioCap < DecompressionRatioFloorByte {
			ratioCap = DecompressionRatioFloorByte
		}
		limit := min(MaxDecompressedBytes, ratioCap)
		r := flate.NewReader(bytes.NewReader(body))
		defer r.Close()
		out, err := io.ReadAll(io.LimitReader(r, int64(limit)+1))
		if err != nil {
			return nil, fmt.Errorf("send: inflate failed: %w", err)
		}
		if len(out) > limit {
			return nil, ErrDecompressLimit
		}
		return out, nil
	default:
		return nil, fmt.Errorf("%w: unknown compression flag 0x%02x", ErrMalformedCOSE, flag)
	}
}

func deriveKEK(sharedSecret, recipProtected []byte) ([]byte, error) {
	info, err := EncodeCBOR([]any{"sorane.delivery.kek.v2", recipProtected})
	if err != nil {
		return nil, err
	}
	salt := make([]byte, 32)
	return hkdf.Key(sha256.New, sharedSecret, salt, string(info), 32)
}

func encapsulateForManifestKey(mk ManifestEncryptionKey) (algID int64, unprotectedKeyHeader any, sharedSecret []byte, err error) {
	var pub PublicJWK
	if err := json.Unmarshal(mk.PublicKeyJWK, &pub); err != nil {
		return 0, nil, nil, fmt.Errorf("%w: %v", ErrInvalidJWK, err)
	}
	switch {
	case mk.Alg == AlgMLKEM1024 && pub.Kty == "AKP" && pub.Alg == AlgMLKEM1024:
		rawPub, err := b64url.DecodeString(pub.Pub)
		if err != nil {
			return 0, nil, nil, ErrInvalidJWK
		}
		ek, err := mlkem.NewEncapsulationKey1024(rawPub)
		if err != nil {
			return 0, nil, nil, fmt.Errorf("%w: mlkem1024: %v", ErrInvalidJWK, err)
		}
		ss, ct := ek.Encapsulate()
		return COSEAlgMLKEM1024, ct, ss, nil

	case mk.Alg == AlgXWing && pub.Kty == "AKP" && pub.Alg == AlgXWing:
		rawPub, err := b64url.DecodeString(pub.Pub)
		if err != nil {
			return 0, nil, nil, ErrInvalidJWK
		}
		ct, ss, err := XWingEncapsulate(rawPub)
		if err != nil {
			return 0, nil, nil, err
		}
		return COSEAlgXWing, ct, ss, nil

	case mk.Alg == AlgECDHESHKDF256 && pub.Kty == "EC" && pub.Crv == "P-256":
		xb, err := b64url.DecodeString(pub.X)
		if err != nil || len(xb) != 32 {
			return 0, nil, nil, ErrInvalidJWK
		}
		yb, err := b64url.DecodeString(pub.Y)
		if err != nil || len(yb) != 32 {
			return 0, nil, nil, ErrInvalidJWK
		}
		uncompressed := make([]byte, 65)
		uncompressed[0] = 0x04
		copy(uncompressed[1:33], xb)
		copy(uncompressed[33:65], yb)
		recipPub, err := ecdh.P256().NewPublicKey(uncompressed)
		if err != nil {
			return 0, nil, nil, ErrInvalidJWK
		}
		eph, err := ecdh.P256().GenerateKey(rand.Reader)
		if err != nil {
			return 0, nil, nil, err
		}
		ss, err := eph.ECDH(recipPub)
		if err != nil {
			return 0, nil, nil, err
		}
		ephBytes := eph.PublicKey().Bytes()
		coseKey := map[int64]any{
			1:  int64(2), // kty: EC2
			-1: int64(1), // crv: P-256
			-2: append([]byte(nil), ephBytes[1:33]...),
			-3: append([]byte(nil), ephBytes[33:65]...),
		}
		return COSEAlgECDHESHKDF256, coseKey, ss, nil

	default:
		return 0, nil, nil, fmt.Errorf("%w: %s", ErrUnsupportedAlg, mk.Alg)
	}
}

func decapsulateWithKey(priv *EncryptionKey, algID int64, keyHeader any) ([]byte, error) {
	switch {
	case priv.Alg == AlgMLKEM1024 && algID == COSEAlgMLKEM1024:
		ct, ok := cborAsBytes(keyHeader)
		if !ok || priv.mlkem1024 == nil {
			return nil, ErrCryptoFailed
		}
		return priv.mlkem1024.Decapsulate(ct)

	case priv.Alg == AlgXWing && algID == COSEAlgXWing:
		ct, ok := cborAsBytes(keyHeader)
		if !ok {
			return nil, ErrCryptoFailed
		}
		return priv.xwing.Decapsulate(ct)

	case priv.Alg == AlgECDHESHKDF256 && algID == COSEAlgECDHESHKDF256:
		coseKey, ok := cborAsMap(keyHeader)
		if !ok {
			return nil, ErrCryptoFailed
		}
		xVal, okX := cborMapGetInt(coseKey, -2)
		yVal, okY := cborMapGetInt(coseKey, -3)
		if !okX || !okY {
			return nil, ErrCryptoFailed
		}
		xb, okX := cborAsBytes(xVal)
		yb, okY := cborAsBytes(yVal)
		if !okX || !okY || len(xb) != 32 || len(yb) != 32 {
			return nil, ErrCryptoFailed
		}
		uncompressed := make([]byte, 65)
		uncompressed[0] = 0x04
		copy(uncompressed[1:33], xb)
		copy(uncompressed[33:65], yb)
		ephPub, err := ecdh.P256().NewPublicKey(uncompressed)
		if err != nil {
			return nil, ErrCryptoFailed
		}
		return priv.p256.ECDH(ephPub)

	default:
		return nil, ErrCryptoFailed
	}
}

// BuildDeliveryExternalAAD constructs the CBOR External AAD array binding
// sender_did, recipient_did, doc_id, content_type, doc_sha256, and optional call_id.
func BuildDeliveryExternalAAD(senderDID, recipientDID, docID, contentType, docSHA256, callID string) ([]byte, error) {
	fields := []string{
		"sorane.delivery.v2",
		senderDID,
		recipientDID,
		docID,
		contentType,
		docSHA256,
	}
	if callID != "" {
		fields = append(fields, callID)
	}
	return EncodeCBOR(fields)
}

type SealEnvelopeRequest struct {
	Sender             *ES256SigningKey
	SenderDID          string // Optional; defaults to Sender.DID
	SenderSigningKeyID string // Optional; defaults to "<sender_did>#root"
	RecipientManifest  *EndpointManifest
	DocID              string
	ContentType        string
	Payload            any
	DocSHA256          string
	CallID             string
	NowSec             int64          // Optional; defaults to time.Now().Unix()
	AgilityPolicy      *AgilityPolicy // Optional; enforces lifecycle policy and selects AEAD/KDF
}

type SealedEnvelope struct {
	Envelope   string // "sdd1:<base64url>"
	EnvelopeID string // 64-char hex SHA-256(Bytes)
	Bytes      []byte
}

func aeadNameFromCOSEAlg(alg int64) (string, bool) {
	switch alg {
	case COSEAlgA256GCM:
		return "AES-256-GCM", true
	case 24:
		return "ChaCha20-Poly1305", true
	case -65540:
		return "Camellia-256-GCM", true
	case -65541:
		return "AES256GCM+Camellia256GCM", true
	default:
		return "", false
	}
}

func coseAlgFromAEADName(name string) (int64, bool) {
	switch name {
	case "AES-256-GCM":
		return COSEAlgA256GCM, true
	case "ChaCha20-Poly1305":
		return 24, true
	case "Camellia-256-GCM":
		return -65540, true
	case "AES256GCM+Camellia256GCM":
		return -65541, true
	default:
		return 0, false
	}
}

func kdfNameFromCOSEID(id int64) (string, bool) {
	switch id {
	case 1:
		return "hkdf-sha256", true
	case 2:
		return "hkdf-sha3-256", true
	case 3:
		return "kmac256", true
	case 4:
		return "hkdf-sha384", true
	case 5:
		return "hkdf-sha512", true
	default:
		return "", false
	}
}

func coseIDFromKDFName(name string) (int64, bool) {
	switch name {
	case "hkdf-sha256":
		return 1, true
	case "hkdf-sha3-256":
		return 2, true
	case "kmac256":
		return 3, true
	case "hkdf-sha384":
		return 4, true
	case "hkdf-sha512":
		return 5, true
	default:
		return 0, false
	}
}

func selectBestGoAEAD(m *EndpointManifest, policy AgilityPolicy) (string, int64, error) {
	candidates := []string{"AES-256-GCM"}
	if m.CryptoCapabilities != nil && len(m.CryptoCapabilities.AEAD) > 0 {
		candidates = m.CryptoCapabilities.AEAD
	}
	var fallbackName string
	var fallbackID int64
	for _, name := range candidates {
		id, ok := coseAlgFromAEADName(name)
		if !ok {
			continue
		}
		st := policy.EffectiveAlgorithmState(name)
		if st == StatePreferred {
			return name, id, nil
		}
		if st == StateAllowed && fallbackName == "" {
			fallbackName = name
			fallbackID = id
		}
	}
	if fallbackName != "" {
		return fallbackName, fallbackID, nil
	}
	return "", 0, fmt.Errorf("%w: no permitted AEAD algorithm in manifest capabilities", ErrUnsupportedAlg)
}

func selectBestGoKDF(m *EndpointManifest, policy AgilityPolicy) (string, int64, error) {
	candidates := []string{"hkdf-sha256"}
	if m.CryptoCapabilities != nil && len(m.CryptoCapabilities.KDF) > 0 {
		candidates = m.CryptoCapabilities.KDF
	}
	var fallbackName string
	var fallbackID int64
	for _, name := range candidates {
		id, ok := coseIDFromKDFName(name)
		if !ok {
			continue
		}
		st := policy.EffectiveAlgorithmState(name)
		if st == StatePreferred {
			return name, id, nil
		}
		if st == StateAllowed && fallbackName == "" {
			fallbackName = name
			fallbackID = id
		}
	}
	if fallbackName != "" {
		return fallbackName, fallbackID, nil
	}
	return "", 0, fmt.Errorf("%w: no permitted KDF algorithm in manifest capabilities", ErrUnsupportedAlg)
}

// SealDeliveryEnvelope performs COSE Sign-then-Encrypt v2 (COSE_Sign1 inside COSE_Encrypt).
// It enforces HNDL protection by wrapping the CEK exclusively to X-Wing keys when present.
func SealDeliveryEnvelope(req SealEnvelopeRequest) (*SealedEnvelope, error) {
	if req.Sender == nil || req.RecipientManifest == nil {
		return nil, fmt.Errorf("%w: sender and recipient manifest are required", ErrMalformedCOSE)
	}
	nowSec := req.NowSec
	if nowSec == 0 {
		nowSec = time.Now().Unix()
	}
	if err := VerifySignedManifest(req.RecipientManifest, nowSec); err != nil {
		return nil, err
	}
	effectivePolicy := DefaultAgilityPolicy()
	if req.AgilityPolicy != nil {
		effectivePolicy = *req.AgilityPolicy
		if !effectivePolicy.EffectiveAlgorithmState(AlgES256).CanMint() {
			return nil, fmt.Errorf("%w: signing algorithm ES256 is not permitted for minting under active agility policy", ErrUnsupportedAlg)
		}
	}
	chosenAEADName, chosenAEADID, err := selectBestGoAEAD(req.RecipientManifest, effectivePolicy)
	if err != nil {
		return nil, err
	}
	chosenKDFName, chosenKDFID, err := selectBestGoKDF(req.RecipientManifest, effectivePolicy)
	if err != nil {
		return nil, err
	}

	senderDID := req.SenderDID
	if senderDID == "" {
		senderDID = req.Sender.DID
	}
	recipientDID := req.RecipientManifest.SubjectDID
	kid := req.SenderSigningKeyID
	if kid == "" {
		kid = senderDID + "#root"
	}

	callID := req.CallID
	var payloadCallID string
	switch p := req.Payload.(type) {
	case DeliveryPayload:
		payloadCallID = p.CallID
	case *DeliveryPayload:
		if p != nil {
			payloadCallID = p.CallID
		}
	}
	if payloadCallID != "" {
		if callID == "" {
			callID = payloadCallID
		} else if callID != payloadCallID {
			return nil, fmt.Errorf("%w: call_id mismatch between request and payload", ErrMalformedCOSE)
		}
	}

	externalAAD, err := BuildDeliveryExternalAAD(senderDID, recipientDID, req.DocID, req.ContentType, req.DocSHA256, callID)
	if err != nil {
		return nil, err
	}

	payloadJSON, err := marshalJSONNoEscape(req.Payload)
	if err != nil {
		return nil, err
	}
	sign1Bytes, err := SignCOSE1(payloadJSON, req.Sender, kid, externalAAD, map[any]any{
		"iat":        nowSec,
		"sender_did": senderDID,
	})
	if err != nil {
		return nil, err
	}

	compressed, err := compressPayload(sign1Bytes)
	if err != nil {
		return nil, err
	}

	cek := make([]byte, 32)
	defer clear(cek)
	if _, err := rand.Read(cek); err != nil {
		return nil, err
	}
	encIV := make([]byte, 12)
	if _, err := rand.Read(encIV); err != nil {
		return nil, err
	}

	encProtected, err := EncodeCBOR(map[int64]any{1: chosenAEADID})
	if err != nil {
		return nil, err
	}
	encAAD, err := EncodeCBOR([]any{"Encrypt", encProtected, externalAAD})
	if err != nil {
		return nil, err
	}
	ciphertext, err := AgileAEADEncrypt(chosenAEADName, cek, encIV, compressed, encAAD)
	if err != nil {
		return nil, ErrCryptoFailed
	}

	// Select only the strongest supported algorithm among active (non-retiring) keys.
	// Never co-wrap classical P-256 alongside X-Wing (HNDL protection).
	var mlkem1024Keys, xwingKeys, p256Keys []ManifestEncryptionKey
	for _, k := range req.RecipientManifest.EncryptionKeys {
		if k.Status == "retiring" {
			continue
		}
		if req.AgilityPolicy != nil && !req.AgilityPolicy.EffectiveAlgorithmState(k.Alg).CanMint() {
			continue
		}
		switch k.Alg {
		case AlgMLKEM1024:
			mlkem1024Keys = append(mlkem1024Keys, k)
		case AlgXWing:
			xwingKeys = append(xwingKeys, k)
		case AlgECDHESHKDF256:
			p256Keys = append(p256Keys, k)
		}
	}
	targetKeys := append(mlkem1024Keys, xwingKeys...)
	if len(targetKeys) == 0 {
		if p := req.RecipientManifest.SubmissionPolicy; p != nil && p.RequirePQCEncryption != nil && *p.RequirePQCEncryption {
			return nil, fmt.Errorf("%w: pqc_encryption_required", ErrUnsupportedAlg)
		}
		targetKeys = p256Keys
	}
	if len(targetKeys) == 0 {
		return nil, fmt.Errorf("%w: no supported active recipient encryption keys", ErrUnsupportedAlg)
	}

	recipients := make([]any, 0, len(targetKeys))
	for _, rk := range targetKeys {
		algID, unprotKeyHeader, ss, err := encapsulateForManifestKey(rk)
		if err != nil {
			return nil, err
		}
		rProtMap := map[int64]any{
			1: algID,
			4: []byte(rk.ID),
		}
		if chosenKDFName != "hkdf-sha256" {
			rProtMap[-65500] = chosenKDFID
		}
		recipProtected, err := EncodeCBOR(rProtMap)
		if err != nil {
			clear(ss)
			return nil, err
		}
		kekInfo, err := EncodeCBOR([]any{"sorane.delivery.kek.v2", recipProtected})
		if err != nil {
			clear(ss)
			return nil, err
		}
		kek, err := DeriveKEKWithKDF(chosenKDFName, ss, make([]byte, 32), kekInfo)
		clear(ss)
		if err != nil {
			return nil, err
		}
		wrapIV := make([]byte, 12)
		if _, err := rand.Read(wrapIV); err != nil {
			clear(kek)
			return nil, err
		}
		wrappedCEK, err := AgileAEADEncrypt(chosenAEADName, kek, wrapIV, cek, recipProtected)
		clear(kek)
		if err != nil {
			return nil, ErrCryptoFailed
		}
		recipUnprotected := map[int64]any{
			-1: unprotKeyHeader,
			5:  wrapIV,
		}
		recipients = append(recipients, []any{
			recipProtected,
			recipUnprotected,
			wrappedCEK,
		})
	}

	encUnprotected := map[any]any{
		int64(5):        encIV,
		"sender_did":    senderDID,
		"recipient_did": recipientDID,
		"doc_id":        req.DocID,
		"content_type":  req.ContentType,
	}

	coseBytes, err := EncodeCBOR(cbor.Tag{
		Number: COSETagEncrypt,
		Content: []any{
			encProtected,
			encUnprotected,
			ciphertext,
			recipients,
		},
	})
	if err != nil {
		return nil, err
	}
	return &SealedEnvelope{
		Envelope:   EnvelopePrefixSDD1 + b64url.EncodeToString(coseBytes),
		EnvelopeID: SHA256Hex(coseBytes),
		Bytes:      coseBytes,
	}, nil
}

type OpenEnvelopeOptions struct {
	RecipientKeys             []*EncryptionKey
	RecipientDID              string
	ExpectedSenderDID         string
	SenderManifest            *EndpointManifest
	RecipientAliases          []string
	RecipientSubmissionPolicy *SubmissionPolicy
	RequiredAgentAction       string
	DocSHA256                 string
	CallID                    string
	NowSec                    int64          // Optional; defaults to time.Now().Unix()
	NowMs                     int64          // Optional; defaults to NowSec*1000
	AgilityPolicy             *AgilityPolicy // Optional; enforces lifecycle policy during decryption/verification
}

type OpenedEnvelope struct {
	EnvelopeID  string
	SenderDID   string
	RecipientID string
	DocID       string
	ContentType string
	IssuedAt    int64
	PayloadRaw  json.RawMessage
	Actor       *VerifiedActor
}

// OpenDeliveryEnvelopeString opens a "sdd1:<base64url>" delivery envelope string.
func OpenDeliveryEnvelopeString(sdd1 string, opts OpenEnvelopeOptions) (*OpenedEnvelope, error) {
	if len(sdd1) <= len(EnvelopePrefixSDD1) || sdd1[:len(EnvelopePrefixSDD1)] != EnvelopePrefixSDD1 {
		return nil, fmt.Errorf("%w: expected sdd1: prefix", ErrMalformedCOSE)
	}
	raw, err := b64url.DecodeString(sdd1[len(EnvelopePrefixSDD1):])
	if err != nil {
		return nil, fmt.Errorf("%w: invalid base64url", ErrMalformedCOSE)
	}
	return OpenDeliveryEnvelope(raw, opts)
}

// OpenDeliveryEnvelope decrypts, inflates (with bomb protection), and verifies a COSE_Encrypt delivery envelope.
func OpenDeliveryEnvelope(coseBytes []byte, opts OpenEnvelopeOptions) (*OpenedEnvelope, error) {
	nowSec := opts.NowSec
	if nowSec == 0 {
		nowSec = time.Now().Unix()
	}
	envelopeID := SHA256Hex(coseBytes)

	val, err := DecodeCBORExact(coseBytes)
	if err != nil {
		return nil, err
	}
	tag, ok := val.(cbor.Tag)
	if !ok || tag.Number != COSETagEncrypt {
		return nil, fmt.Errorf("%w: expected COSE_Encrypt tag 96", ErrMalformedCOSE)
	}
	arr, ok := cborAsSlice(tag.Content)
	if !ok || len(arr) != 4 {
		return nil, fmt.Errorf("%w: COSE_Encrypt must have 4 elements", ErrMalformedCOSE)
	}
	encProtected, ok := cborAsBytes(arr[0])
	if !ok {
		return nil, fmt.Errorf("%w: invalid enc protected header", ErrMalformedCOSE)
	}
	encUnprotected, ok := cborAsMap(arr[1])
	if !ok {
		return nil, fmt.Errorf("%w: invalid enc unprotected header", ErrMalformedCOSE)
	}
	ciphertext, ok := cborAsBytes(arr[2])
	if !ok {
		return nil, fmt.Errorf("%w: invalid ciphertext", ErrMalformedCOSE)
	}
	recipients, ok := cborAsSlice(arr[3])
	if !ok {
		return nil, fmt.Errorf("%w: invalid recipients", ErrMalformedCOSE)
	}

	if p := opts.RecipientSubmissionPolicy; p != nil && p.RequirePQCEncryption != nil && *p.RequirePQCEncryption {
		if len(recipients) == 0 {
			return nil, fmt.Errorf("%w: pqc_encryption_required", ErrUnsupportedAlg)
		}
		for _, recipient := range recipients {
			fields, ok := cborAsSlice(recipient)
			if !ok || len(fields) != 3 {
				return nil, ErrMalformedCOSE
			}
			protected, ok := cborAsBytes(fields[0])
			if !ok {
				return nil, ErrMalformedCOSE
			}
			value, err := DecodeCBORExact(protected)
			if err != nil {
				return nil, err
			}
			header, _ := cborAsMap(value)
			algorithm, _ := cborMapGetInt(header, 1)
			algID, _ := cborAsInt64(algorithm)
			if algID != COSEAlgXWing && algID != COSEAlgMLKEM1024 {
				return nil, fmt.Errorf("%w: pqc_encryption_required", ErrUnsupportedAlg)
			}
		}
	}

	encProtVal, err := DecodeCBORExact(encProtected)
	if err != nil {
		return nil, err
	}
	encProtMap, ok := cborAsMap(encProtVal)
	if !ok {
		return nil, fmt.Errorf("%w: enc protected must be map", ErrMalformedCOSE)
	}
	encAlgVal, ok := cborMapGetInt(encProtMap, 1)
	if !ok {
		return nil, fmt.Errorf("%w: missing content alg", ErrMalformedCOSE)
	}
	encAlg, ok := cborAsInt64(encAlgVal)
	if !ok {
		return nil, fmt.Errorf("%w: unsupported content alg", ErrUnsupportedAlg)
	}
	aeadAlgName, ok := aeadNameFromCOSEAlg(encAlg)
	if !ok {
		return nil, fmt.Errorf("%w: unsupported content alg", ErrUnsupportedAlg)
	}
	if opts.AgilityPolicy != nil && !opts.AgilityPolicy.EffectiveAlgorithmState(aeadAlgName).CanVerify() {
		return nil, fmt.Errorf("%w: AEAD algorithm %s is denied by active agility policy", ErrUnsupportedAlg, aeadAlgName)
	}

	getMetaString := func(k string) (string, error) {
		v, exists := cborMapGetString(encUnprotected, k)
		if !exists {
			return "", fmt.Errorf("%w: missing %s", ErrMalformedCOSE, k)
		}
		s, ok := cborAsString(v)
		if !ok {
			return "", fmt.Errorf("%w: non-string %s", ErrMalformedCOSE, k)
		}
		return s, nil
	}
	senderDID, err := getMetaString("sender_did")
	if err != nil {
		return nil, err
	}
	recipientDID, err := getMetaString("recipient_did")
	if err != nil {
		return nil, err
	}
	if opts.RecipientDID != "" && recipientDID != opts.RecipientDID {
		return nil, fmt.Errorf("%w: recipient_did mismatch", ErrMalformedCOSE)
	}
	if opts.ExpectedSenderDID != "" && senderDID != opts.ExpectedSenderDID {
		return nil, fmt.Errorf("%w: unexpected sender_did", ErrMalformedCOSE)
	}
	docID, err := getMetaString("doc_id")
	if err != nil {
		return nil, err
	}
	contentType, err := getMetaString("content_type")
	if err != nil {
		return nil, err
	}
	ivVal, ok := cborMapGetInt(encUnprotected, 5)
	if !ok {
		return nil, fmt.Errorf("%w: missing IV", ErrMalformedCOSE)
	}
	encIV, ok := cborAsBytes(ivVal)
	if !ok || len(encIV) != 12 {
		return nil, fmt.Errorf("%w: invalid IV length", ErrMalformedCOSE)
	}

	var cek []byte
	for _, rec := range recipients {
		rArr, ok := cborAsSlice(rec)
		if !ok || len(rArr) != 3 {
			continue
		}
		rProt, okP := cborAsBytes(rArr[0])
		rUnprot, okU := cborAsMap(rArr[1])
		wrappedCEK, okW := cborAsBytes(rArr[2])
		if !okP || !okU || !okW {
			continue
		}
		wrapIVVal, okIV := cborMapGetInt(rUnprot, 5)
		if !okIV {
			continue
		}
		wrapIV, okIV := cborAsBytes(wrapIVVal)
		if !okIV || len(wrapIV) != 12 {
			continue
		}
		keyHeader, okKH := cborMapGetInt(rUnprot, -1)
		if !okKH {
			continue
		}
		rProtVal, err := DecodeCBORExact(rProt)
		if err != nil {
			continue
		}
		rProtMap, ok := cborAsMap(rProtVal)
		if !ok {
			continue
		}
		rAlgVal, ok := cborMapGetInt(rProtMap, 1)
		if !ok {
			continue
		}
		rAlg, ok := cborAsInt64(rAlgVal)
		if !ok {
			continue
		}
		kdfAlgName := "hkdf-sha256"
		if rawKdf, exists := cborMapGetInt(rProtMap, -65500); exists {
			kdfID, okKdf := cborAsInt64(rawKdf)
			if !okKdf {
				continue
			}
			var okName bool
			kdfAlgName, okName = kdfNameFromCOSEID(kdfID)
			if !okName {
				continue
			}
		}
		if opts.AgilityPolicy != nil {
			kemName := ""
			switch rAlg {
			case COSEAlgMLKEM1024:
				kemName = AlgMLKEM1024
			case COSEAlgXWing:
				kemName = AlgXWing
			case COSEAlgECDHESHKDF256:
				kemName = AlgECDHESHKDF256
			}
			if !opts.AgilityPolicy.EffectiveAlgorithmState(kemName).CanVerify() {
				continue
			}
			if !opts.AgilityPolicy.EffectiveAlgorithmState(kdfAlgName).CanVerify() {
				continue
			}
		}
		var recipKid string
		if rawKid, exists := cborMapGetInt(rProtMap, 4); exists {
			if b, ok := cborAsBytes(rawKid); ok {
				recipKid = string(b)
			} else if s, ok := cborAsString(rawKid); ok {
				recipKid = s
			}
		}

		kekInfo, err := EncodeCBOR([]any{"sorane.delivery.kek.v2", rProt})
		if err != nil {
			continue
		}
		for _, priv := range opts.RecipientKeys {
			if priv == nil {
				continue
			}
			if recipKid != "" && priv.ID != "" && priv.ID != recipKid {
				continue
			}
			ss, err := decapsulateWithKey(priv, rAlg, keyHeader)
			if err != nil {
				continue
			}
			kek, err := DeriveKEKWithKDF(kdfAlgName, ss, make([]byte, 32), kekInfo)
			clear(ss)
			if err != nil {
				continue
			}
			plainCEK, err := AgileAEADDecrypt(aeadAlgName, kek, wrapIV, wrappedCEK, rProt)
			clear(kek)
			if err != nil || len(plainCEK) != 32 {
				continue
			}
			cek = plainCEK
			break
		}
		if cek != nil {
			break
		}
	}
	if cek == nil {
		return nil, ErrCryptoFailed
	}
	defer clear(cek)

	externalAAD, err := BuildDeliveryExternalAAD(senderDID, recipientDID, docID, contentType, opts.DocSHA256, opts.CallID)
	if err != nil {
		return nil, err
	}
	encAAD, err := EncodeCBOR([]any{"Encrypt", encProtected, externalAAD})
	if err != nil {
		return nil, err
	}
	decryptedCompressed, err := AgileAEADDecrypt(aeadAlgName, cek, encIV, ciphertext, encAAD)
	if err != nil {
		return nil, ErrCryptoFailed
	}

	sign1Bytes, err := decompressPayload(decryptedCompressed)
	if err != nil {
		return nil, err
	}

	sign1Kid, err := ExtractCOSE1Kid(sign1Bytes)
	if err != nil {
		return nil, err
	}
	var (
		senderPub PublicJWK
		matched   *ManifestSigningKey
	)
	if sign1Kid == "" || sign1Kid == senderDID+"#root" {
		senderPub, err = PublicJWKFromDidJWK(senderDID)
		if err != nil {
			return nil, err
		}
	} else {
		if opts.SenderManifest == nil {
			return nil, fmt.Errorf("%w: sender manifest required for subkey %s", ErrInvalidSignature, sign1Kid)
		}
		if err := VerifySignedManifest(opts.SenderManifest, nowSec); err != nil {
			return nil, err
		}
		if opts.SenderManifest.SubjectDID != senderDID {
			return nil, fmt.Errorf("%w: sender manifest subject_did mismatch", ErrInvalidSignature)
		}
		for i := range opts.SenderManifest.SigningKeys {
			sk := &opts.SenderManifest.SigningKeys[i]
			if sk.ID == sign1Kid || senderDID+sk.ID == sign1Kid {
				matched = sk
				break
			}
		}
		if matched == nil {
			return nil, fmt.Errorf("%w: unknown sender subkey %s", ErrInvalidSignature, sign1Kid)
		}
		if matched.ExpiresAt != nil && *matched.ExpiresAt <= nowSec {
			return nil, fmt.Errorf("%w: expired sender subkey %s", ErrExpired, sign1Kid)
		}
		if err := json.Unmarshal(matched.PublicKeyJWK, &senderPub); err != nil {
			return nil, ErrInvalidJWK
		}
	}

	verified, err := VerifyCOSE1(sign1Bytes, senderPub, externalAAD)
	if err != nil {
		return nil, err
	}
	innerSenderVal, ok := cborMapGetString(verified.Unprotected, "sender_did")
	if !ok {
		return nil, fmt.Errorf("%w: inner COSE_Sign1 missing sender_did", ErrMalformedCOSE)
	}
	innerSender, ok := cborAsString(innerSenderVal)
	if !ok || innerSender != senderDID {
		return nil, fmt.Errorf("%w: inner sender_did mismatch", ErrInvalidSignature)
	}
	iatVal, ok := cborMapGetString(verified.Unprotected, "iat")
	if !ok {
		return nil, fmt.Errorf("%w: inner COSE_Sign1 missing iat", ErrMalformedCOSE)
	}
	issuedAt, ok := cborAsInt64(iatVal)
	if !ok {
		return nil, fmt.Errorf("%w: inner iat is not integer", ErrMalformedCOSE)
	}

	// Verify payload is valid JSON and enforce optional expires_at and call_id consistency.
	var payloadObj map[string]any
	if err := json.Unmarshal(verified.Payload, &payloadObj); err == nil {
		if expVal, ok := payloadObj["expires_at"].(float64); ok {
			if int64(expVal) < nowSec {
				return nil, ErrExpired
			}
		}
		if opts.CallID != "" {
			if cid, ok := payloadObj["call_id"].(string); ok && cid != "" && cid != opts.CallID {
				return nil, fmt.Errorf("%w: payload call_id mismatch", ErrMalformedCOSE)
			}
		}
	} else {
		// Ensure payload is at least valid JSON (array/primitive/etc.).
		var anyJSON any
		if err := json.Unmarshal(verified.Payload, &anyJSON); err != nil {
			return nil, fmt.Errorf("%w: invalid payload json: %v", ErrMalformedCOSE, err)
		}
	}

	var verifiedActor *VerifiedActor
	if matched != nil && opts.SenderManifest != nil {
		kid := sign1Kid
		if kid == "" {
			kid = matched.ID
		}
		verifiedActor, err = verifyDelegatedActorForEnvelopeWithSize(
			senderDID,
			recipientDID,
			opts.RecipientAliases,
			kid,
			matched,
			json.RawMessage(verified.Payload),
			opts.DocSHA256,
			int64(len(coseBytes)),
			opts.SenderManifest,
			opts.RecipientSubmissionPolicy,
			opts.RequiredAgentAction,
			nowSec,
			opts.NowMs,
		)
		if err != nil {
			return nil, err
		}
	} else {
		kid := sign1Kid
		if kid == "" {
			kid = senderDID + "#root"
		}
		verifiedActor = &VerifiedActor{
			Kind:         ActorTypePrincipal,
			PrincipalDID: senderDID,
			SigningKeyID: kid,
		}
	}

	return &OpenedEnvelope{
		EnvelopeID:  envelopeID,
		SenderDID:   senderDID,
		RecipientID: recipientDID,
		DocID:       docID,
		ContentType: contentType,
		IssuedAt:    issuedAt,
		PayloadRaw:  json.RawMessage(verified.Payload),
		Actor:       verifiedActor,
	}, nil
}
