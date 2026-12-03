package send

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/pbkdf2"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"sync"
)

const (
	VaultSchemaV1           = "sorane.send.vault.v1"
	DefaultPBKDF2Iterations = 600_000
	minPBKDF2Iterations     = 100_000
	maxPBKDF2Iterations     = 2_000_000
)

var (
	// ErrTofuKeyMismatch indicates a pinned alias resolved to a different DID or key_hash.
	ErrTofuKeyMismatch = errors.New("send: TOFU key mismatch")
)

// EncryptedVaultEnvelope is wire-compatible with Rust `send_crypto::vault::EncryptedVaultEnvelope`.
type EncryptedVaultEnvelope struct {
	Schema     string `json:"schema"`
	KDF        string `json:"kdf"`
	Iterations int    `json:"iterations"`
	Salt       string `json:"salt"`
	Nonce      string `json:"nonce"`
	Ciphertext string `json:"ciphertext"`
}

func vaultAAD(schema, kdf string, iterations int, salt []byte) []byte {
	var iterBuf [4]byte
	binary.BigEndian.PutUint32(iterBuf[:], uint32(iterations))
	out := make([]byte, 0, len(schema)+len(kdf)+len(salt)+8)
	out = append(out, schema...)
	out = append(out, '|')
	out = append(out, kdf...)
	out = append(out, '|')
	out = append(out, iterBuf[:]...)
	out = append(out, '|')
	out = append(out, salt...)
	return out
}

// EncryptVaultBytes encrypts plaintext using PBKDF2-HMAC-SHA256 + AES-256-GCM
// in the `sorane.send.vault.v1` format (cross-compatible with Rust `send-crypto`).
func EncryptVaultBytes(plaintext []byte, passphrase string) (*EncryptedVaultEnvelope, error) {
	return EncryptVaultBytesWithIterations(plaintext, passphrase, DefaultPBKDF2Iterations)
}

// EncryptVaultBytesWithIterations encrypts plaintext with an explicit iteration count (100,000..=2,000,000).
func EncryptVaultBytesWithIterations(plaintext []byte, passphrase string, iterations int) (*EncryptedVaultEnvelope, error) {
	if passphrase == "" {
		return nil, errors.New("send: vault passphrase must not be empty")
	}
	if iterations < minPBKDF2Iterations || iterations > maxPBKDF2Iterations {
		return nil, fmt.Errorf("send: PBKDF2 iterations must be in [%d, %d]", minPBKDF2Iterations, maxPBKDF2Iterations)
	}
	salt := make([]byte, 32)
	if _, err := rand.Read(salt); err != nil {
		return nil, err
	}
	nonce := make([]byte, 12)
	if _, err := rand.Read(nonce); err != nil {
		return nil, err
	}
	key, err := pbkdf2.Key(sha256.New, passphrase, salt, iterations, 32)
	if err != nil {
		return nil, err
	}
	defer clear(key)

	block, err := aes.NewCipher(key)
	if err != nil {
		return nil, err
	}
	aead, err := cipher.NewGCM(block)
	if err != nil {
		return nil, err
	}
	aad := vaultAAD(VaultSchemaV1, "PBKDF2-HMAC-SHA256", iterations, salt)
	ct := aead.Seal(nil, nonce, plaintext, aad)
	return &EncryptedVaultEnvelope{
		Schema:     VaultSchemaV1,
		KDF:        "PBKDF2-HMAC-SHA256",
		Iterations: iterations,
		Salt:       base64.RawURLEncoding.EncodeToString(salt),
		Nonce:      base64.RawURLEncoding.EncodeToString(nonce),
		Ciphertext: base64.RawURLEncoding.EncodeToString(ct),
	}, nil
}

// DecryptVaultBytes decrypts a `sorane.send.vault.v1` EncryptedVaultEnvelope.
func DecryptVaultBytes(env *EncryptedVaultEnvelope, passphrase string) ([]byte, error) {
	if env == nil {
		return nil, errors.New("send: nil vault envelope")
	}
	if env.Schema != VaultSchemaV1 {
		return nil, fmt.Errorf("send: unsupported vault schema %q", env.Schema)
	}
	if env.KDF != "PBKDF2-HMAC-SHA256" {
		return nil, fmt.Errorf("send: unsupported vault kdf %q", env.KDF)
	}
	if env.Iterations < minPBKDF2Iterations || env.Iterations > maxPBKDF2Iterations {
		return nil, fmt.Errorf("send: vault iterations %d outside allowed range [%d, %d]", env.Iterations, minPBKDF2Iterations, maxPBKDF2Iterations)
	}
	salt, err := base64.RawURLEncoding.DecodeString(env.Salt)
	if err != nil || len(salt) < 16 {
		return nil, errors.New("send: invalid vault salt")
	}
	nonce, err := base64.RawURLEncoding.DecodeString(env.Nonce)
	if err != nil || len(nonce) != 12 {
		return nil, errors.New("send: invalid vault nonce")
	}
	ct, err := base64.RawURLEncoding.DecodeString(env.Ciphertext)
	if err != nil {
		return nil, errors.New("send: invalid vault ciphertext")
	}
	key, err := pbkdf2.Key(sha256.New, passphrase, salt, env.Iterations, 32)
	if err != nil {
		return nil, err
	}
	defer clear(key)

	block, err := aes.NewCipher(key)
	if err != nil {
		return nil, err
	}
	aead, err := cipher.NewGCM(block)
	if err != nil {
		return nil, err
	}
	aad := vaultAAD(env.Schema, env.KDF, env.Iterations, salt)
	return aead.Open(nil, nonce, ct, aad)
}

// TofuEntry pins a human-readable alias to its cryptographic DID and KeyHash.
type TofuEntry struct {
	Alias   string          `json:"alias"`
	DID     string          `json:"did"`
	KeyHash string          `json:"key_hash"`
	Relays  []RelayEndpoint `json:"relays,omitempty"`
}

// TofuVault is a concurrency-safe local Trust-On-First-Use store supporting authorized key succession.
type TofuVault struct {
	mu      sync.RWMutex
	entries map[string]TofuEntry
}

// NewTofuVault creates an empty TofuVault.
func NewTofuVault() *TofuVault {
	return &TofuVault{entries: make(map[string]TofuEntry)}
}

// Get returns a pinned TOFU entry if present.
func (v *TofuVault) Get(alias string) (TofuEntry, bool) {
	v.mu.RLock()
	defer v.mu.RUnlock()
	e, ok := v.entries[alias]
	return e, ok
}

// AllEntries returns a snapshot of all pinned entries.
func (v *TofuVault) AllEntries() []TofuEntry {
	v.mu.RLock()
	defer v.mu.RUnlock()
	out := make([]TofuEntry, 0, len(v.entries))
	for _, e := range v.entries {
		out = append(out, e)
	}
	return out
}

// PinOrVerify pins alias on first use, or verifies the DID and KeyHash match the pinned entry.
func (v *TofuVault) PinOrVerify(alias, did, keyHash string, relays []RelayEndpoint) (TofuEntry, error) {
	v.mu.Lock()
	defer v.mu.Unlock()
	if existing, ok := v.entries[alias]; ok {
		if existing.DID != did || existing.KeyHash != keyHash {
			return TofuEntry{}, fmt.Errorf("%w: alias %s pinned %s, got %s", ErrTofuKeyMismatch, alias, existing.KeyHash, keyHash)
		}
		if len(relays) > 0 {
			existing.Relays = append([]RelayEndpoint(nil), relays...)
			v.entries[alias] = existing
		}
		return existing, nil
	}
	entry := TofuEntry{
		Alias:   alias,
		DID:     did,
		KeyHash: keyHash,
		Relays:  append([]RelayEndpoint(nil), relays...),
	}
	v.entries[alias] = entry
	return entry, nil
}

// ApplyKeySuccession validates cert and rotates the pinned DID and KeyHash for alias.
func (v *TofuVault) ApplyKeySuccession(alias string, cert *KeySuccessionCert) (TofuEntry, error) {
	if err := VerifyKeySuccession(cert); err != nil {
		return TofuEntry{}, err
	}
	newHash, err := KeyHashFromDid(cert.NewDID)
	if err != nil {
		return TofuEntry{}, err
	}
	v.mu.Lock()
	defer v.mu.Unlock()
	existing, ok := v.entries[alias]
	if !ok {
		return TofuEntry{}, fmt.Errorf("send: no TOFU entry for %s", alias)
	}
	if existing.DID != cert.OldDID {
		return TofuEntry{}, fmt.Errorf("%w: alias %s pinned %s, cert old_did %s", ErrTofuKeyMismatch, alias, existing.DID, cert.OldDID)
	}
	existing.DID = cert.NewDID
	existing.KeyHash = newHash
	v.entries[alias] = existing
	return existing, nil
}

// ExportJSON serializes all entries as JSON.
func (v *TofuVault) ExportJSON() ([]byte, error) {
	v.mu.RLock()
	defer v.mu.RUnlock()
	return json.MarshalIndent(v.entries, "", "  ")
}

// ImportTofuVaultJSON restores a TofuVault from JSON bytes.
func ImportTofuVaultJSON(data []byte) (*TofuVault, error) {
	var m map[string]TofuEntry
	if err := json.Unmarshal(data, &m); err != nil {
		return nil, err
	}
	if m == nil {
		m = make(map[string]TofuEntry)
	}
	return &TofuVault{entries: m}, nil
}

// SaveEncryptedFile writes the TofuVault encrypted at rest with mode 0600.
func (v *TofuVault) SaveEncryptedFile(path, passphrase string) error {
	plain, err := v.ExportJSON()
	if err != nil {
		return err
	}
	env, err := EncryptVaultBytes(plain, passphrase)
	if err != nil {
		return err
	}
	raw, err := json.MarshalIndent(env, "", "  ")
	if err != nil {
		return err
	}
	return os.WriteFile(path, raw, 0o600)
}

// LoadTofuVaultEncryptedFile decrypts and loads a TofuVault saved by SaveEncryptedFile.
func LoadTofuVaultEncryptedFile(path, passphrase string) (*TofuVault, error) {
	raw, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	var env EncryptedVaultEnvelope
	if err := json.Unmarshal(raw, &env); err != nil {
		return nil, err
	}
	plain, err := DecryptVaultBytes(&env, passphrase)
	if err != nil {
		return nil, err
	}
	return ImportTofuVaultJSON(plain)
}

type serializedIdentity struct {
	Signing    map[string]any `json:"signing"`
	Encryption map[string]any `json:"encryption"`
}

// SaveEncryptedFile writes an Identity encrypted at rest with mode 0600.
func (id *Identity) SaveEncryptedFile(path, passphrase string) error {
	plain, err := json.Marshal(serializedIdentity{
		Signing:    id.Signing.PrivateJWKMap(),
		Encryption: id.Encryption.PrivateJWKMap(),
	})
	if err != nil {
		return err
	}
	env, err := EncryptVaultBytes(plain, passphrase)
	if err != nil {
		return err
	}
	raw, err := json.MarshalIndent(env, "", "  ")
	if err != nil {
		return err
	}
	return os.WriteFile(path, raw, 0o600)
}

// LoadIdentityEncryptedFile decrypts and restores an Identity saved by SaveEncryptedFile.
func LoadIdentityEncryptedFile(path, passphrase string) (*Identity, error) {
	raw, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	var env EncryptedVaultEnvelope
	if err := json.Unmarshal(raw, &env); err != nil {
		return nil, err
	}
	plain, err := DecryptVaultBytes(&env, passphrase)
	if err != nil {
		return nil, err
	}
	var ser serializedIdentity
	if err := json.Unmarshal(plain, &ser); err != nil {
		return nil, err
	}
	sig, err := ES256SigningKeyFromJWK(ser.Signing)
	if err != nil {
		return nil, err
	}
	enc, err := EncryptionKeyFromJWK(ser.Encryption)
	if err != nil {
		return nil, err
	}
	return &Identity{Signing: sig, Encryption: enc}, nil
}
