// SPDX-License-Identifier: MIT OR Apache-2.0
// Full-Stack Cryptographic Agility, Camellia-256-GCM (RFC 3713 + stdlib cipher.NewGCM),
// ChaCha20-Poly1305 (RFC 8439), AES x Camellia Cascade, and KMAC256 / HKDF-SHA3-256 (Go 1.24 stdlib crypto/sha3).

package send

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/hkdf"
	"crypto/sha256"
	"crypto/sha3"
	"crypto/sha512"
	"crypto/subtle"
	"encoding/binary"
	"errors"
	"fmt"
	"math/big"
	"math/bits"
)

// ============================================================================
// 1. 4-Stage Lifecycle Policy & Crypto Families
// ============================================================================

type CryptoFamily string

const (
	FamilySHA2      CryptoFamily = "sha2"
	FamilySHA3      CryptoFamily = "sha3"
	FamilyAES       CryptoFamily = "aes"
	FamilyCamellia  CryptoFamily = "camellia"
	FamilyChaCha20  CryptoFamily = "chacha20"
	FamilyECDSAP256 CryptoFamily = "ecdsaP256"
	FamilyECDHP256  CryptoFamily = "ecdhP256"
	FamilyMLKEM     CryptoFamily = "mlKem"
	FamilyX25519    CryptoFamily = "x25519"
	FamilyMLDSA     CryptoFamily = "mlDsa"
	FamilyFNDSA     CryptoFamily = "fnDsa"
	FamilySLHDSA    CryptoFamily = "slhDsa"
)

type LifecycleState string

const (
	StatePreferred  LifecycleState = "preferred"
	StateAllowed    LifecycleState = "allowed"
	StateVerifyOnly LifecycleState = "verify-only"
	StateDenied     LifecycleState = "denied"
)

func (s LifecycleState) CanMint() bool {
	return s == StatePreferred || s == StateAllowed
}

func (s LifecycleState) CanVerify() bool {
	return s == StatePreferred || s == StateAllowed || s == StateVerifyOnly
}

func minLifecycleState(a, b LifecycleState) LifecycleState {
	if a == StateDenied || b == StateDenied {
		return StateDenied
	}
	if a == StateVerifyOnly || b == StateVerifyOnly {
		return StateVerifyOnly
	}
	if a == StateAllowed || b == StateAllowed {
		return StateAllowed
	}
	return StatePreferred
}

type AgilityPolicy struct {
	Families                map[CryptoFamily]LifecycleState
	MinQuantumSecurityLevel int
}

func DefaultAgilityPolicy() AgilityPolicy {
	return AgilityPolicy{
		Families: map[CryptoFamily]LifecycleState{
			FamilySHA2:      StatePreferred,
			FamilySHA3:      StateAllowed,
			FamilyAES:       StatePreferred,
			FamilyCamellia:  StateDenied,
			FamilyChaCha20:  StateAllowed,
			FamilyECDSAP256: StateAllowed,
			FamilyECDHP256:  StateAllowed,
			FamilyMLKEM:     StatePreferred,
			FamilyX25519:    StatePreferred,
			FamilyMLDSA:     StatePreferred,
			FamilyFNDSA:     StateDenied,
			FamilySLHDSA:    StateAllowed,
		},
		MinQuantumSecurityLevel: 0,
	}
}

func (p AgilityPolicy) EffectiveState(fams ...CryptoFamily) LifecycleState {
	if len(fams) == 0 {
		return StateDenied
	}
	acc := StatePreferred
	for _, f := range fams {
		st, ok := p.Families[f]
		if !ok {
			st = StateDenied
		}
		acc = minLifecycleState(acc, st)
	}
	return acc
}

func AlgorithmFamiliesAndLevel(alg string) ([]CryptoFamily, int) {
	switch alg {
	case "ES256":
		return []CryptoFamily{FamilyECDSAP256, FamilySHA2}, 0
	case "ML-DSA-65":
		return []CryptoFamily{FamilyMLDSA, FamilySHA3}, 3
	case "ML-DSA-87":
		return []CryptoFamily{FamilyMLDSA, FamilySHA3}, 5
	case "FN-DSA-512":
		return []CryptoFamily{FamilyFNDSA, FamilySHA3}, 1
	case "SLH-DSA-SHA2-128f":
		return []CryptoFamily{FamilySLHDSA, FamilySHA2}, 1
	case "SLH-DSA-SHAKE-128f":
		return []CryptoFamily{FamilySLHDSA, FamilySHA3}, 1
	case "SLH-DSA-SHA2-256f":
		return []CryptoFamily{FamilySLHDSA, FamilySHA2}, 5
	case "SLH-DSA-SHAKE-256f":
		return []CryptoFamily{FamilySLHDSA, FamilySHA3}, 5
	case "ML-KEM-1024":
		return []CryptoFamily{FamilyMLKEM, FamilySHA3}, 5
	case "X-Wing":
		return []CryptoFamily{FamilyMLKEM, FamilyX25519, FamilySHA3}, 3
	case "ECDH-ES+HKDF-256":
		return []CryptoFamily{FamilyECDHP256, FamilySHA2}, 0
	case "AES-256-GCM":
		return []CryptoFamily{FamilyAES}, 5
	case "Camellia-256-GCM":
		return []CryptoFamily{FamilyCamellia}, 5
	case "ChaCha20-Poly1305":
		return []CryptoFamily{FamilyChaCha20}, 5
	case "AES256GCM+Camellia256GCM":
		return []CryptoFamily{FamilyAES, FamilyCamellia, FamilySHA3}, 5
	case "sha-256", "hkdf-sha256":
		return []CryptoFamily{FamilySHA2}, 2
	case "sha-384", "sha-512", "hkdf-sha384", "hkdf-sha512":
		return []CryptoFamily{FamilySHA2}, 5
	case "sha3-256", "hkdf-sha3-256":
		return []CryptoFamily{FamilySHA3}, 2
	case "kmac256":
		return []CryptoFamily{FamilySHA3}, 3
	default:
		return nil, 0
	}
}

func (p AgilityPolicy) EffectiveAlgorithmState(alg string) LifecycleState {
	fams, level := AlgorithmFamiliesAndLevel(alg)
	st := p.EffectiveState(fams...)
	if p.MinQuantumSecurityLevel > 0 && level < p.MinQuantumSecurityLevel {
		return StateDenied
	}
	return st
}

// ============================================================================
// 2. KMAC256 (NIST SP 800-185 via Go 1.24 stdlib crypto/sha3) & HKDF-SHA3-256
// ============================================================================

func encodeIntBytes(x int) []byte {
	if x == 0 {
		return []byte{0}
	}
	var rev []byte
	for x > 0 {
		rev = append(rev, byte(x&0xff))
		x >>= 8
	}
	for i, j := 0, len(rev)-1; i < j; i, j = i+1, j-1 {
		rev[i], rev[j] = rev[j], rev[i]
	}
	return rev
}

func leftEncode(x int) []byte {
	b := encodeIntBytes(x)
	out := make([]byte, 1+len(b))
	out[0] = byte(len(b))
	copy(out[1:], b)
	return out
}

func rightEncode(x int) []byte {
	b := encodeIntBytes(x)
	out := make([]byte, len(b)+1)
	copy(out, b)
	out[len(b)] = byte(len(b))
	return out
}

func encodeString(s []byte) []byte {
	le := leftEncode(len(s) * 8)
	out := make([]byte, len(le)+len(s))
	copy(out, le)
	copy(out[len(le):], s)
	return out
}

func bytepad(parts [][]byte, w int) []byte {
	out := leftEncode(w)
	for _, p := range parts {
		out = append(out, p...)
	}
	if rem := len(out) % w; rem != 0 {
		out = append(out, make([]byte, w-rem)...)
	}
	return out
}

// KMAC256 computes NIST SP 800-185 KMAC256(K, X, L, S), bit-for-bit identical to TS and Rust.
func KMAC256(key, data []byte, outLen int, customization []byte) []byte {
	cs := sha3.NewCSHAKE256([]byte("KMAC"), customization)
	keyBlock := bytepad([][]byte{encodeString(key)}, 136)
	_, _ = cs.Write(keyBlock)
	_, _ = cs.Write(data)
	_, _ = cs.Write(rightEncode(outLen * 8))
	out := make([]byte, outLen)
	_, _ = cs.Read(out)
	return out
}

// DeriveKEKWithKDF derives a 32-byte KEK using hkdf-sha256, hkdf-sha384, hkdf-sha512, hkdf-sha3-256, or kmac256.
func DeriveKEKWithKDF(kdfAlg string, ikm, salt, info []byte) ([]byte, error) {
	switch kdfAlg {
	case "hkdf-sha256":
		if len(salt) == 0 {
			salt = make([]byte, 32)
		}
		return hkdf.Key(sha256.New, ikm, salt, string(info), 32)
	case "hkdf-sha384":
		if len(salt) == 0 {
			salt = make([]byte, 32)
		}
		return hkdf.Key(sha512.New384, ikm, salt, string(info), 32)
	case "hkdf-sha512":
		if len(salt) == 0 {
			salt = make([]byte, 32)
		}
		return hkdf.Key(sha512.New, ikm, salt, string(info), 32)
	case "hkdf-sha3-256":
		if len(salt) == 0 {
			salt = make([]byte, 32)
		}
		return hkdf.Key(sha3.New256, ikm, salt, string(info), 32)
	case "kmac256":
		buf := make([]byte, len(salt)+len(info))
		copy(buf, salt)
		copy(buf[len(salt):], info)
		return KMAC256(ikm, buf, 32, []byte("sorane.delivery.kdf.v3")), nil
	default:
		return nil, fmt.Errorf("unsupported KDF algorithm: %s", kdfAlg)
	}
}

// ComputeHash computes a cryptographic digest using sha-256, sha-384, sha-512, or sha3-256.
func ComputeHash(hashAlg string, data []byte) ([]byte, error) {
	switch hashAlg {
	case "sha-256":
		sum := sha256.Sum256(data)
		return sum[:], nil
	case "sha-384":
		sum := sha512.Sum384(data)
		return sum[:], nil
	case "sha-512":
		sum := sha512.Sum512(data)
		return sum[:], nil
	case "sha3-256":
		sum := sha3.Sum256(data)
		return sum[:], nil
	default:
		return nil, fmt.Errorf("unsupported hash algorithm: %s", hashAlg)
	}
}

// ============================================================================
// 3. Pure-Go RFC 3713 Camellia-256 (cipher.Block) + stdlib cipher.NewGCM
// ============================================================================

var camelliaSbox1 = [256]byte{
	112, 130, 44, 236, 179, 39, 192, 229, 228, 133, 87, 53, 234, 12, 174, 65,
	35, 239, 107, 147, 69, 25, 165, 33, 237, 14, 79, 78, 29, 101, 146, 189,
	134, 184, 175, 143, 124, 235, 31, 206, 62, 48, 220, 95, 94, 197, 11, 26,
	166, 225, 57, 202, 213, 71, 93, 61, 217, 1, 90, 214, 81, 86, 108, 77,
	139, 13, 154, 102, 251, 204, 176, 45, 116, 18, 43, 32, 240, 177, 132, 153,
	223, 76, 203, 194, 52, 126, 118, 5, 109, 183, 169, 49, 209, 23, 4, 215,
	20, 88, 58, 97, 222, 27, 17, 28, 50, 15, 156, 22, 83, 24, 242, 34,
	254, 68, 207, 178, 195, 181, 122, 145, 36, 8, 232, 168, 96, 252, 105, 80,
	170, 208, 160, 125, 161, 137, 98, 151, 84, 91, 30, 149, 224, 255, 100, 210,
	16, 196, 0, 72, 163, 247, 117, 219, 138, 3, 230, 218, 9, 63, 221, 148,
	135, 92, 131, 2, 205, 74, 144, 51, 115, 103, 246, 243, 157, 127, 191, 226,
	82, 155, 216, 38, 200, 55, 198, 59, 129, 150, 111, 75, 19, 190, 99, 46,
	233, 121, 167, 140, 159, 110, 188, 142, 41, 245, 249, 182, 47, 253, 180, 89,
	120, 152, 6, 106, 231, 70, 113, 186, 212, 37, 171, 66, 136, 162, 141, 250,
	114, 7, 185, 85, 248, 238, 172, 10, 54, 73, 42, 104, 60, 56, 241, 164,
	64, 40, 211, 123, 187, 201, 67, 193, 21, 227, 173, 244, 119, 199, 128, 158,
}

var (
	camelliaSbox2 [256]byte
	camelliaSbox3 [256]byte
	camelliaSbox4 [256]byte
)

func init() {
	for i := 0; i < 256; i++ {
		s1 := camelliaSbox1[i]
		camelliaSbox2[i] = (s1 << 1) | (s1 >> 7)
		camelliaSbox3[i] = (s1 >> 1) | (s1 << 7)
		rot := byte((i << 1) | (i >> 7))
		camelliaSbox4[i] = camelliaSbox1[rot]
	}
}

var camelliaSigma = [6]uint64{
	0xa09e667f3bcc908b,
	0xb67ae8584caa73b2,
	0xc6ef372fe94f82be,
	0x54ff53a5f1d36f1c,
	0x10e527fade682d1d,
	0xb05688c2b3e6c1fd,
}

func camelliaF(x, k uint64) uint64 {
	v := x ^ k
	t1 := camelliaSbox1[byte(v>>56)]
	t2 := camelliaSbox2[byte(v>>48)]
	t3 := camelliaSbox3[byte(v>>40)]
	t4 := camelliaSbox4[byte(v>>32)]
	t5 := camelliaSbox2[byte(v>>24)]
	t6 := camelliaSbox3[byte(v>>16)]
	t7 := camelliaSbox4[byte(v>>8)]
	t8 := camelliaSbox1[byte(v)]

	y1 := t1 ^ t3 ^ t4 ^ t6 ^ t7 ^ t8
	y2 := t1 ^ t2 ^ t4 ^ t5 ^ t7 ^ t8
	y3 := t1 ^ t2 ^ t3 ^ t5 ^ t6 ^ t8
	y4 := t2 ^ t3 ^ t4 ^ t5 ^ t6 ^ t7
	y5 := t1 ^ t2 ^ t6 ^ t7 ^ t8
	y6 := t2 ^ t3 ^ t5 ^ t7 ^ t8
	y7 := t3 ^ t4 ^ t5 ^ t6 ^ t8
	y8 := t1 ^ t4 ^ t5 ^ t6 ^ t7

	return (uint64(y1) << 56) | (uint64(y2) << 48) | (uint64(y3) << 40) | (uint64(y4) << 32) |
		(uint64(y5) << 24) | (uint64(y6) << 16) | (uint64(y7) << 8) | uint64(y8)
}

func camelliaFL(x, kl uint64) uint64 {
	xl := uint32(x >> 32)
	xr := uint32(x)
	kll := uint32(kl >> 32)
	klr := uint32(kl)
	yr := xr ^ bits.RotateLeft32(xl&kll, 1)
	yl := xl ^ (yr | klr)
	return (uint64(yl) << 32) | uint64(yr)
}

func camelliaFLInv(y, kl uint64) uint64 {
	yl := uint32(y >> 32)
	yr := uint32(y)
	kll := uint32(kl >> 32)
	klr := uint32(kl)
	xl := yl ^ (yr | klr)
	xr := yr ^ bits.RotateLeft32(xl&kll, 1)
	return (uint64(xl) << 32) | uint64(xr)
}

func rotl128(hi, lo uint64, shift uint) (uint64, uint64) {
	s := shift % 128
	if s == 0 {
		return hi, lo
	}
	if s < 64 {
		return (hi << s) | (lo >> (64 - s)), (lo << s) | (hi >> (64 - s))
	}
	s2 := s - 64
	return (lo << s2) | (hi >> (64 - s2)), (hi << s2) | (lo >> (64 - s2))
}

type camellia256Cipher struct {
	kw [4]uint64
	k  [24]uint64
	ke [6]uint64
}

// NewCamellia256Cipher returns a cipher.Block implementing RFC 3713 Camellia-256.
func NewCamellia256Cipher(key []byte) (cipher.Block, error) {
	if len(key) != 32 {
		return nil, fmt.Errorf("camellia-256 requires 32-byte key, got %d", len(key))
	}
	kll := binary.BigEndian.Uint64(key[0:8])
	klr := binary.BigEndian.Uint64(key[8:16])
	krl := binary.BigEndian.Uint64(key[16:24])
	krr := binary.BigEndian.Uint64(key[24:32])

	d1 := kll ^ krl
	d2 := klr ^ krr
	d2 ^= camelliaF(d1, camelliaSigma[0])
	d1 ^= camelliaF(d2, camelliaSigma[1])
	d1 ^= kll
	d2 ^= klr
	d2 ^= camelliaF(d1, camelliaSigma[2])
	d1 ^= camelliaF(d2, camelliaSigma[3])
	kal, kar := d1, d2

	d1 = kal ^ krl
	d2 = kar ^ krr
	d2 ^= camelliaF(d1, camelliaSigma[4])
	d1 ^= camelliaF(d2, camelliaSigma[5])
	kbl, kbr := d1, d2

	kl45h, kl45l := rotl128(kll, klr, 45)
	kl60h, kl60l := rotl128(kll, klr, 60)
	kl77h, kl77l := rotl128(kll, klr, 77)
	kl111h, kl111l := rotl128(kll, klr, 111)

	kr15h, kr15l := rotl128(krl, krr, 15)
	kr30h, kr30l := rotl128(krl, krr, 30)
	kr60h, kr60l := rotl128(krl, krr, 60)
	kr94h, kr94l := rotl128(krl, krr, 94)

	ka15h, ka15l := rotl128(kal, kar, 15)
	ka45h, ka45l := rotl128(kal, kar, 45)
	ka77h, ka77l := rotl128(kal, kar, 77)
	ka94h, ka94l := rotl128(kal, kar, 94)

	kb30h, kb30l := rotl128(kbl, kbr, 30)
	kb60h, kb60l := rotl128(kbl, kbr, 60)
	kb111h, kb111l := rotl128(kbl, kbr, 111)

	return &camellia256Cipher{
		kw: [4]uint64{kll, klr, kb111h, kb111l},
		ke: [6]uint64{kr30h, kr30l, kl60h, kl60l, ka77h, ka77l},
		k: [24]uint64{
			kbl, kbr,
			kr15h, kr15l,
			ka15h, ka15l,
			kb30h, kb30l,
			kl45h, kl45l,
			ka45h, ka45l,
			kr60h, kr60l,
			kb60h, kb60l,
			kl77h, kl77l,
			kr94h, kr94l,
			ka94h, ka94l,
			kl111h, kl111l,
		},
	}, nil
}

func (c *camellia256Cipher) BlockSize() int { return 16 }

func (c *camellia256Cipher) Encrypt(dst, src []byte) {
	d1 := binary.BigEndian.Uint64(src[0:8]) ^ c.kw[0]
	d2 := binary.BigEndian.Uint64(src[8:16]) ^ c.kw[1]

	d2 ^= camelliaF(d1, c.k[0])
	d1 ^= camelliaF(d2, c.k[1])
	d2 ^= camelliaF(d1, c.k[2])
	d1 ^= camelliaF(d2, c.k[3])
	d2 ^= camelliaF(d1, c.k[4])
	d1 ^= camelliaF(d2, c.k[5])
	d1 = camelliaFL(d1, c.ke[0])
	d2 = camelliaFLInv(d2, c.ke[1])

	d2 ^= camelliaF(d1, c.k[6])
	d1 ^= camelliaF(d2, c.k[7])
	d2 ^= camelliaF(d1, c.k[8])
	d1 ^= camelliaF(d2, c.k[9])
	d2 ^= camelliaF(d1, c.k[10])
	d1 ^= camelliaF(d2, c.k[11])
	d1 = camelliaFL(d1, c.ke[2])
	d2 = camelliaFLInv(d2, c.ke[3])

	d2 ^= camelliaF(d1, c.k[12])
	d1 ^= camelliaF(d2, c.k[13])
	d2 ^= camelliaF(d1, c.k[14])
	d1 ^= camelliaF(d2, c.k[15])
	d2 ^= camelliaF(d1, c.k[16])
	d1 ^= camelliaF(d2, c.k[17])
	d1 = camelliaFL(d1, c.ke[4])
	d2 = camelliaFLInv(d2, c.ke[5])

	d2 ^= camelliaF(d1, c.k[18])
	d1 ^= camelliaF(d2, c.k[19])
	d2 ^= camelliaF(d1, c.k[20])
	d1 ^= camelliaF(d2, c.k[21])
	d2 ^= camelliaF(d1, c.k[22])
	d1 ^= camelliaF(d2, c.k[23])

	binary.BigEndian.PutUint64(dst[0:8], d2^c.kw[2])
	binary.BigEndian.PutUint64(dst[8:16], d1^c.kw[3])
}

func (c *camellia256Cipher) Decrypt(dst, src []byte) {
	// GCM mode only invokes Encrypt(); implement Decrypt for full cipher.Block completeness.
	d1 := binary.BigEndian.Uint64(src[0:8]) ^ c.kw[2]
	d2 := binary.BigEndian.Uint64(src[8:16]) ^ c.kw[3]

	d2 ^= camelliaF(d1, c.k[23])
	d1 ^= camelliaF(d2, c.k[22])
	d2 ^= camelliaF(d1, c.k[21])
	d1 ^= camelliaF(d2, c.k[20])
	d2 ^= camelliaF(d1, c.k[19])
	d1 ^= camelliaF(d2, c.k[18])
	d1 = camelliaFL(d1, c.ke[5])
	d2 = camelliaFLInv(d2, c.ke[4])

	d2 ^= camelliaF(d1, c.k[17])
	d1 ^= camelliaF(d2, c.k[16])
	d2 ^= camelliaF(d1, c.k[15])
	d1 ^= camelliaF(d2, c.k[14])
	d2 ^= camelliaF(d1, c.k[13])
	d1 ^= camelliaF(d2, c.k[12])
	d1 = camelliaFL(d1, c.ke[3])
	d2 = camelliaFLInv(d2, c.ke[2])

	d2 ^= camelliaF(d1, c.k[11])
	d1 ^= camelliaF(d2, c.k[10])
	d2 ^= camelliaF(d1, c.k[9])
	d1 ^= camelliaF(d2, c.k[8])
	d2 ^= camelliaF(d1, c.k[7])
	d1 ^= camelliaF(d2, c.k[6])
	d1 = camelliaFL(d1, c.ke[1])
	d2 = camelliaFLInv(d2, c.ke[0])

	d2 ^= camelliaF(d1, c.k[5])
	d1 ^= camelliaF(d2, c.k[4])
	d2 ^= camelliaF(d1, c.k[3])
	d1 ^= camelliaF(d2, c.k[2])
	d2 ^= camelliaF(d1, c.k[1])
	d1 ^= camelliaF(d2, c.k[0])

	binary.BigEndian.PutUint64(dst[0:8], d2^c.kw[0])
	binary.BigEndian.PutUint64(dst[8:16], d1^c.kw[1])
}

// ============================================================================
// 4. Pure-Go RFC 8439 ChaCha20-Poly1305 (zero external dependencies)
// ============================================================================

func chachaQR(s *[16]uint32, a, b, c, d int) {
	s[a] += s[b]
	s[d] = bits.RotateLeft32(s[d]^s[a], 16)
	s[c] += s[d]
	s[b] = bits.RotateLeft32(s[b]^s[c], 12)
	s[a] += s[b]
	s[d] = bits.RotateLeft32(s[d]^s[a], 8)
	s[c] += s[d]
	s[b] = bits.RotateLeft32(s[b]^s[c], 7)
}

func chacha20Block(key []byte, counter uint32, nonce []byte) [64]byte {
	var init [16]uint32
	init[0] = 0x61707865
	init[1] = 0x3320646e
	init[2] = 0x79622d32
	init[3] = 0x6b206574
	for i := 0; i < 8; i++ {
		init[4+i] = binary.LittleEndian.Uint32(key[i*4 : (i+1)*4])
	}
	init[12] = counter
	init[13] = binary.LittleEndian.Uint32(nonce[0:4])
	init[14] = binary.LittleEndian.Uint32(nonce[4:8])
	init[15] = binary.LittleEndian.Uint32(nonce[8:12])

	work := init
	for i := 0; i < 10; i++ {
		chachaQR(&work, 0, 4, 8, 12)
		chachaQR(&work, 1, 5, 9, 13)
		chachaQR(&work, 2, 6, 10, 14)
		chachaQR(&work, 3, 7, 11, 15)
		chachaQR(&work, 0, 5, 10, 15)
		chachaQR(&work, 1, 6, 11, 12)
		chachaQR(&work, 2, 7, 8, 13)
		chachaQR(&work, 3, 4, 9, 14)
	}
	var out [64]byte
	for i := 0; i < 16; i++ {
		binary.LittleEndian.PutUint32(out[i*4:(i+1)*4], work[i]+init[i])
	}
	return out
}

func chacha20XOR(key []byte, counter uint32, nonce, in []byte) []byte {
	out := make([]byte, len(in))
	ctr := counter
	for off := 0; off < len(in); off += 64 {
		ks := chacha20Block(key, ctr, nonce)
		ctr++
		take := min(64, len(in)-off)
		for i := 0; i < take; i++ {
			out[off+i] = in[off+i] ^ ks[i]
		}
	}
	return out
}

func leBytesToBigInt(b []byte) *big.Int {
	rev := make([]byte, len(b))
	for i := range b {
		rev[len(b)-1-i] = b[i]
	}
	return new(big.Int).SetBytes(rev)
}

var (
	poly1305P     = new(big.Int).Sub(new(big.Int).Lsh(big.NewInt(1), 130), big.NewInt(5))
	poly1305Clamp = func() *big.Int {
		v, _ := new(big.Int).SetString("0ffffffc0ffffffc0ffffffc0fffffff", 16)
		return v
	}()
	poly1305Mod128 = new(big.Int).Sub(new(big.Int).Lsh(big.NewInt(1), 128), big.NewInt(1))
)

func poly1305MAC(otk, msg []byte) [16]byte {
	r := new(big.Int).And(leBytesToBigInt(otk[0:16]), poly1305Clamp)
	s := leBytesToBigInt(otk[16:32])
	acc := big.NewInt(0)
	for off := 0; off < len(msg); off += 16 {
		end := min(off+16, len(msg))
		chunk := msg[off:end]
		n := leBytesToBigInt(chunk)
		n.Or(n, new(big.Int).Lsh(big.NewInt(1), uint(len(chunk)*8)))
		acc.Add(acc, n)
		acc.Mul(acc, r)
		acc.Mod(acc, poly1305P)
	}
	acc.Add(acc, s)
	acc.And(acc, poly1305Mod128)
	var tag [16]byte
	be := acc.Bytes()
	for i := 0; i < len(be) && i < 16; i++ {
		tag[i] = be[len(be)-1-i]
	}
	return tag
}

func buildPoly1305Input(aad, ct []byte) []byte {
	padAad := (16 - (len(aad) % 16)) % 16
	padCt := (16 - (len(ct) % 16)) % 16
	out := make([]byte, len(aad)+padAad+len(ct)+padCt+16)
	off := 0
	copy(out[off:], aad)
	off += len(aad) + padAad
	copy(out[off:], ct)
	off += len(ct) + padCt
	binary.LittleEndian.PutUint64(out[off:off+8], uint64(len(aad)))
	binary.LittleEndian.PutUint64(out[off+8:off+16], uint64(len(ct)))
	return out
}

// ============================================================================
// 5. Unified Agile AEAD API (AES-256-GCM, Camellia-256-GCM, ChaCha20-Poly1305, Cascade)
// ============================================================================

func AgileAEADEncrypt(algName string, key, iv, plaintext, aad []byte) ([]byte, error) {
	if len(key) != 32 || len(iv) != 12 {
		return nil, errors.New("AEAD requires 32-byte key and 12-byte IV")
	}
	switch algName {
	case "AES-256-GCM":
		blk, err := aes.NewCipher(key)
		if err != nil {
			return nil, err
		}
		gcm, err := cipher.NewGCM(blk)
		if err != nil {
			return nil, err
		}
		return gcm.Seal(nil, iv, plaintext, aad), nil
	case "Camellia-256-GCM":
		blk, err := NewCamellia256Cipher(key)
		if err != nil {
			return nil, err
		}
		gcm, err := cipher.NewGCM(blk)
		if err != nil {
			return nil, err
		}
		return gcm.Seal(nil, iv, plaintext, aad), nil
	case "ChaCha20-Poly1305":
		otk := chacha20Block(key, 0, iv)
		ct := chacha20XOR(key, 1, iv, plaintext)
		tag := poly1305MAC(otk[:32], buildPoly1305Input(aad, ct))
		return append(ct, tag[:]...), nil
	case "AES256GCM+Camellia256GCM":
		expanded := KMAC256(key, []byte("sorane.cascade.aes-camellia.v1"), 64, []byte("sorane.aead.cascade"))
		inner, err := AgileAEADEncrypt("AES-256-GCM", expanded[0:32], iv, plaintext, aad)
		if err != nil {
			return nil, err
		}
		return AgileAEADEncrypt("Camellia-256-GCM", expanded[32:64], iv, inner, aad)
	default:
		return nil, fmt.Errorf("unsupported AEAD algorithm: %s", algName)
	}
}

func AgileAEADDecrypt(algName string, key, iv, ciphertext, aad []byte) ([]byte, error) {
	if len(key) != 32 || len(iv) != 12 {
		return nil, errors.New("AEAD requires 32-byte key and 12-byte IV")
	}
	switch algName {
	case "AES-256-GCM":
		blk, err := aes.NewCipher(key)
		if err != nil {
			return nil, err
		}
		gcm, err := cipher.NewGCM(blk)
		if err != nil {
			return nil, err
		}
		return gcm.Open(nil, iv, ciphertext, aad)
	case "Camellia-256-GCM":
		blk, err := NewCamellia256Cipher(key)
		if err != nil {
			return nil, err
		}
		gcm, err := cipher.NewGCM(blk)
		if err != nil {
			return nil, err
		}
		return gcm.Open(nil, iv, ciphertext, aad)
	case "ChaCha20-Poly1305":
		if len(ciphertext) < 16 {
			return nil, errors.New("ChaCha20-Poly1305 ciphertext too short")
		}
		ct := ciphertext[:len(ciphertext)-16]
		tag := ciphertext[len(ciphertext)-16:]
		otk := chacha20Block(key, 0, iv)
		expectedTag := poly1305MAC(otk[:32], buildPoly1305Input(aad, ct))
		if subtle.ConstantTimeCompare(tag, expectedTag[:]) != 1 {
			return nil, errors.New("ChaCha20-Poly1305 authentication tag mismatch")
		}
		return chacha20XOR(key, 1, iv, ct), nil
	case "AES256GCM+Camellia256GCM":
		expanded := KMAC256(key, []byte("sorane.cascade.aes-camellia.v1"), 64, []byte("sorane.aead.cascade"))
		inner, err := AgileAEADDecrypt("Camellia-256-GCM", expanded[32:64], iv, ciphertext, aad)
		if err != nil {
			return nil, err
		}
		return AgileAEADDecrypt("AES-256-GCM", expanded[0:32], iv, inner, aad)
	default:
		return nil, fmt.Errorf("unsupported AEAD algorithm: %s", algName)
	}
}
