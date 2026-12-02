// SPDX-License-Identifier: MIT OR Apache-2.0

package send

import (
	"crypto/ecdh"
	"crypto/mlkem"
	"crypto/rand"
	"crypto/sha3"
	"errors"
	"fmt"
)

const (
	XWingSeedSize         = 32
	XWingPublicKeySize    = mlkem.EncapsulationKeySize768 + 32 // 1184 + 32 = 1216
	XWingCiphertextSize   = mlkem.CiphertextSize768 + 32       // 1088 + 32 = 1120
	XWingSharedSecretSize = 32
)

// xwingLabel is the 6-byte domain separation label `\.//^\` from
// draft-connolly-cfrg-xwing-kem §5.2 (0x5c2e2f2f5e5c).
var xwingLabel = [6]byte{0x5c, 0x2e, 0x2f, 0x2f, 0x5e, 0x5c}

var (
	ErrInvalidXWingSeed       = errors.New("xwing: seed must be 32 bytes")
	ErrInvalidXWingPublicKey  = errors.New("xwing: invalid public key")
	ErrInvalidXWingCiphertext = errors.New("xwing: invalid ciphertext")
)

// XWingPrivateKey holds an IETF X-Wing (ML-KEM-768 + X25519 + SHA3-256) decapsulation key,
// implemented strictly with Go 1.24 standard library primitives.
type XWingPrivateKey struct {
	seed [XWingSeedSize]byte
	dkM  *mlkem.DecapsulationKey768
	skX  *ecdh.PrivateKey
	pub  [XWingPublicKeySize]byte
}

// GenerateXWingKeyPair generates a fresh X-Wing keypair from OS CSPRNG.
func GenerateXWingKeyPair() (*XWingPrivateKey, error) {
	var seed [XWingSeedSize]byte
	if _, err := rand.Read(seed[:]); err != nil {
		return nil, fmt.Errorf("xwing: failed to generate seed: %w", err)
	}
	return NewXWingPrivateKeyFromSeed(seed[:])
}

// NewXWingPrivateKeyFromSeed expands a 32-byte X-Wing seed via SHAKE256 into
// an ML-KEM-768 decapsulation key (64 bytes) and an X25519 private key (32 bytes),
// per draft-connolly-cfrg-xwing-kem §5.3.
func NewXWingPrivateKeyFromSeed(seed []byte) (*XWingPrivateKey, error) {
	if len(seed) != XWingSeedSize {
		return nil, ErrInvalidXWingSeed
	}
	var expanded [96]byte
	defer clear(expanded[:])

	h := sha3.NewSHAKE256()
	_, _ = h.Write(seed)
	_, _ = h.Read(expanded[:])

	dkM, err := mlkem.NewDecapsulationKey768(expanded[:64])
	if err != nil {
		return nil, fmt.Errorf("xwing: mlkem key expansion failed: %w", err)
	}
	skX, err := ecdh.X25519().NewPrivateKey(expanded[64:96])
	if err != nil {
		return nil, fmt.Errorf("xwing: x25519 key expansion failed: %w", err)
	}

	k := &XWingPrivateKey{
		dkM: dkM,
		skX: skX,
	}
	copy(k.seed[:], seed)
	ekM := dkM.EncapsulationKey().Bytes()
	pkX := skX.PublicKey().Bytes()
	copy(k.pub[:mlkem.EncapsulationKeySize768], ekM)
	copy(k.pub[mlkem.EncapsulationKeySize768:], pkX)
	return k, nil
}

// Seed returns a copy of the 32-byte private seed.
func (k *XWingPrivateKey) Seed() []byte {
	out := make([]byte, XWingSeedSize)
	copy(out, k.seed[:])
	return out
}

// PublicKey returns a copy of the 1216-byte X-Wing encapsulation key (ek_M || pk_X).
func (k *XWingPrivateKey) PublicKey() []byte {
	out := make([]byte, XWingPublicKeySize)
	copy(out, k.pub[:])
	return out
}

// Zeroize best-effort clears the stored seed bytes.
func (k *XWingPrivateKey) Zeroize() {
	clear(k.seed[:])
}

func xwingCombine(ssM, ssX, ctX, pkX []byte) []byte {
	h := sha3.New256()
	_, _ = h.Write(ssM)
	_, _ = h.Write(ssX)
	_, _ = h.Write(ctX)
	_, _ = h.Write(pkX)
	_, _ = h.Write(xwingLabel[:])
	return h.Sum(nil)
}

// XWingEncapsulate performs X-Wing KEM encapsulation against a 1216-byte public key,
// returning a 1120-byte ciphertext (ct_M || ct_X) and a 32-byte shared secret.
func XWingEncapsulate(publicKey []byte) (ciphertext, sharedSecret []byte, err error) {
	if len(publicKey) != XWingPublicKeySize {
		return nil, nil, fmt.Errorf("%w: got %d bytes", ErrInvalidXWingPublicKey, len(publicKey))
	}
	ekM, err := mlkem.NewEncapsulationKey768(publicKey[:mlkem.EncapsulationKeySize768])
	if err != nil {
		return nil, nil, fmt.Errorf("%w: mlkem: %v", ErrInvalidXWingPublicKey, err)
	}
	pkXBytes := publicKey[mlkem.EncapsulationKeySize768:]
	pkX, err := ecdh.X25519().NewPublicKey(pkXBytes)
	if err != nil {
		return nil, nil, fmt.Errorf("%w: x25519: %v", ErrInvalidXWingPublicKey, err)
	}

	ssM, ctM := ekM.Encapsulate()
	defer clear(ssM)

	ephX, err := ecdh.X25519().GenerateKey(rand.Reader)
	if err != nil {
		return nil, nil, fmt.Errorf("xwing: x25519 keygen failed: %w", err)
	}
	ctX := ephX.PublicKey().Bytes()
	ssX, err := ephX.ECDH(pkX)
	if err != nil {
		return nil, nil, fmt.Errorf("xwing: x25519 ecdh failed: %w", err)
	}
	defer clear(ssX)

	ss := xwingCombine(ssM, ssX, ctX, pkXBytes)
	ct := make([]byte, XWingCiphertextSize)
	copy(ct[:mlkem.CiphertextSize768], ctM)
	copy(ct[mlkem.CiphertextSize768:], ctX)
	return ct, ss, nil
}

// Decapsulate recovers the 32-byte shared secret from a 1120-byte X-Wing ciphertext.
func (k *XWingPrivateKey) Decapsulate(ciphertext []byte) ([]byte, error) {
	if len(ciphertext) != XWingCiphertextSize {
		return nil, fmt.Errorf("%w: got %d bytes", ErrInvalidXWingCiphertext, len(ciphertext))
	}
	ctM := ciphertext[:mlkem.CiphertextSize768]
	ctXBytes := ciphertext[mlkem.CiphertextSize768:]

	ssM, err := k.dkM.Decapsulate(ctM)
	if err != nil {
		return nil, fmt.Errorf("xwing: mlkem decapsulate failed: %w", err)
	}
	defer clear(ssM)

	ctX, err := ecdh.X25519().NewPublicKey(ctXBytes)
	if err != nil {
		return nil, fmt.Errorf("%w: x25519: %v", ErrInvalidXWingCiphertext, err)
	}
	ssX, err := k.skX.ECDH(ctX)
	if err != nil {
		return nil, fmt.Errorf("xwing: x25519 ecdh failed: %w", err)
	}
	defer clear(ssX)

	pkXBytes := k.pub[mlkem.EncapsulationKeySize768:]
	return xwingCombine(ssM, ssX, ctXBytes, pkXBytes), nil
}
