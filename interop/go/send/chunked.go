// SPDX-License-Identifier: MIT OR Apache-2.0

package send

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/rand"
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"fmt"
	"hash"
	"io"
)

const DefaultBlobChunkSize int64 = 5 * 1024 * 1024 // 5 MiB

var (
	ErrChunkAEADFailed        = errors.New("chunked: AEAD encryption/decryption failed")
	ErrChunkExtra             = errors.New("chunked: unexpected extra chunk")
	ErrChunkTruncated         = errors.New("chunked: truncated blob stream")
	ErrChunkBlobIDMismatch    = errors.New("chunked: encrypted blob_id mismatch")
	ErrChunkPlainHashMismatch = errors.New("chunked: decrypted plain_sha256 mismatch")
	ErrChunkInvalidMaterial   = errors.New("chunked: invalid key, nonce, or metadata")
)

// DeriveChunkIV constructs the 12-byte GCM IV: noncePrefix (8 bytes) || chunkIndex (4 bytes BE).
func DeriveChunkIV(noncePrefix [8]byte, chunkIndex uint32) [12]byte {
	var iv [12]byte
	copy(iv[:8], noncePrefix[:])
	binary.BigEndian.PutUint32(iv[8:], chunkIndex)
	return iv
}

// BuildChunkAAD encodes CBOR(["sorane.blob.chunk.v1", docId, chunkIndex, isLast ? 1 : 0]).
func BuildChunkAAD(docID string, chunkIndex uint32, isLast bool) ([]byte, error) {
	lastInt := uint64(0)
	if isLast {
		lastInt = 1
	}
	return EncodeCBOR([]any{
		"sorane.blob.chunk.v1",
		docID,
		uint64(chunkIndex),
		lastInt,
	})
}

// ChunkEncryptor streams constant-memory chunked AES-256-GCM encryption with AAD binding.
type ChunkEncryptor struct {
	gcm             cipher.AEAD
	key             [32]byte
	noncePrefix     [8]byte
	docID           string
	chunkSize       int64
	plainHasher     hash.Hash
	cipherHasher    hash.Hash
	totalPlainBytes int64
	chunkIndex      uint32
}

// NewChunkEncryptor creates a ChunkEncryptor with fresh random key and 8-byte nonce prefix.
func NewChunkEncryptor(docID string, chunkSize int64) (*ChunkEncryptor, error) {
	if chunkSize <= 0 {
		return nil, ErrChunkInvalidMaterial
	}
	var key [32]byte
	var prefix [8]byte
	if _, err := rand.Read(key[:]); err != nil {
		return nil, err
	}
	if _, err := rand.Read(prefix[:]); err != nil {
		clear(key[:])
		return nil, err
	}
	return NewChunkEncryptorWithKey(docID, chunkSize, key, prefix)
}

// NewChunkEncryptorWithKey creates a deterministic ChunkEncryptor (used for 2-pass streaming or golden tests).
func NewChunkEncryptorWithKey(docID string, chunkSize int64, key [32]byte, noncePrefix [8]byte) (*ChunkEncryptor, error) {
	if chunkSize <= 0 {
		return nil, ErrChunkInvalidMaterial
	}
	block, err := aes.NewCipher(key[:])
	if err != nil {
		return nil, ErrChunkInvalidMaterial
	}
	gcm, err := cipher.NewGCM(block)
	if err != nil {
		return nil, ErrChunkInvalidMaterial
	}
	return &ChunkEncryptor{
		gcm:          gcm,
		key:          key,
		noncePrefix:  noncePrefix,
		docID:        docID,
		chunkSize:    chunkSize,
		plainHasher:  sha256.New(),
		cipherHasher: sha256.New(),
	}, nil
}

// EncryptChunk encrypts a single chunk with per-chunk IV and AAD binding.
func (e *ChunkEncryptor) EncryptChunk(plainChunk []byte, isLast bool) ([]byte, error) {
	_, _ = e.plainHasher.Write(plainChunk)
	e.totalPlainBytes += int64(len(plainChunk))
	iv := DeriveChunkIV(e.noncePrefix, e.chunkIndex)
	aad, err := BuildChunkAAD(e.docID, e.chunkIndex, isLast)
	if err != nil {
		return nil, err
	}
	ct := e.gcm.Seal(nil, iv[:], plainChunk, aad)
	_, _ = e.cipherHasher.Write(ct)
	e.chunkIndex++
	return ct, nil
}

// Finish finalizes the stream and returns the BlobRef metadata.
func (e *ChunkEncryptor) Finish(filename, mimeType string) BlobRef {
	defer clear(e.key[:])
	cs := e.chunkSize
	cc := int64(e.chunkIndex)
	return BlobRef{
		BlobID:      hex.EncodeToString(e.cipherHasher.Sum(nil)),
		PlainSHA256: hex.EncodeToString(e.plainHasher.Sum(nil)),
		BlobKey:     b64url.EncodeToString(e.key[:]),
		BlobIV:      b64url.EncodeToString(e.noncePrefix[:]),
		Filename:    filename,
		MimeType:    mimeType,
		Size:        e.totalPlainBytes,
		ChunkSize:   &cs,
		ChunkCount:  &cc,
	}
}

// ChunkDecryptor verifies and decrypts a chunked AES-256-GCM blob stream.
type ChunkDecryptor struct {
	gcm                 cipher.AEAD
	noncePrefix         [8]byte
	docID               string
	expectedBlobID      string
	expectedPlainSHA256 string
	expectedChunks      int64
	plainHasher         hash.Hash
	cipherHasher        hash.Hash
	chunkIndex          uint32
}

// NewChunkDecryptor initializes a ChunkDecryptor from a BlobRef and docID.
func NewChunkDecryptor(ref *BlobRef, docID string) (*ChunkDecryptor, error) {
	if ref == nil || ref.ChunkCount == nil || *ref.ChunkCount <= 0 {
		return nil, ErrChunkInvalidMaterial
	}
	cipherDigest := ref.CipherSHA256
	if cipherDigest == "" {
		cipherDigest = ref.BlobID
	}
	if err := ValidateDigest32(cipherDigest); err != nil {
		return nil, ErrChunkInvalidMaterial
	}
	if err := ValidateDigest32(ref.PlainSHA256); err != nil {
		return nil, ErrChunkInvalidMaterial
	}
	rawKey, err := b64url.DecodeString(ref.BlobKey)
	if err != nil || len(rawKey) != 32 {
		return nil, ErrChunkInvalidMaterial
	}
	defer clear(rawKey)
	rawPrefix, err := b64url.DecodeString(ref.BlobIV)
	if err != nil || len(rawPrefix) != 8 {
		return nil, ErrChunkInvalidMaterial
	}
	var prefix [8]byte
	copy(prefix[:], rawPrefix)

	block, err := aes.NewCipher(rawKey)
	if err != nil {
		return nil, ErrChunkInvalidMaterial
	}
	gcm, err := cipher.NewGCM(block)
	if err != nil {
		return nil, ErrChunkInvalidMaterial
	}
	return &ChunkDecryptor{
		gcm:                 gcm,
		noncePrefix:         prefix,
		docID:               docID,
		expectedBlobID:      cipherDigest,
		expectedPlainSHA256: ref.PlainSHA256,
		expectedChunks:      *ref.ChunkCount,
		plainHasher:         sha256.New(),
		cipherHasher:        sha256.New(),
	}, nil
}

// DecryptChunk decrypts and authenticates the next chunk in order.
func (d *ChunkDecryptor) DecryptChunk(encChunk []byte) ([]byte, error) {
	if int64(d.chunkIndex) >= d.expectedChunks {
		return nil, fmt.Errorf("%w: index %d (expected %d)", ErrChunkExtra, d.chunkIndex, d.expectedChunks)
	}
	isLast := int64(d.chunkIndex) == d.expectedChunks-1
	iv := DeriveChunkIV(d.noncePrefix, d.chunkIndex)
	aad, err := BuildChunkAAD(d.docID, d.chunkIndex, isLast)
	if err != nil {
		return nil, err
	}
	_, _ = d.cipherHasher.Write(encChunk)
	plain, err := d.gcm.Open(nil, iv[:], encChunk, aad)
	if err != nil {
		return nil, ErrChunkAEADFailed
	}
	_, _ = d.plainHasher.Write(plain)
	d.chunkIndex++
	return plain, nil
}

// Finish verifies chunk count, overall encrypted blob_id, and decrypted plain_sha256.
func (d *ChunkDecryptor) Finish() error {
	if int64(d.chunkIndex) != d.expectedChunks {
		return fmt.Errorf("%w: expected %d chunks, got %d", ErrChunkTruncated, d.expectedChunks, d.chunkIndex)
	}
	actualBlobID := hex.EncodeToString(d.cipherHasher.Sum(nil))
	if actualBlobID != d.expectedBlobID {
		return ErrChunkBlobIDMismatch
	}
	actualPlain := hex.EncodeToString(d.plainHasher.Sum(nil))
	if actualPlain != d.expectedPlainSHA256 {
		return ErrChunkPlainHashMismatch
	}
	return nil
}

// EncryptBlobBytes encrypts a single-shot blob (12-byte IV, no AAD), matching protocol/delivery-envelope.ts encryptBlobBytes.
func EncryptBlobBytes(plain []byte, filename, mimeType string) ([]byte, BlobRef, error) {
	key := make([]byte, 32)
	defer clear(key)
	iv := make([]byte, 12)
	if _, err := rand.Read(key); err != nil {
		return nil, BlobRef{}, err
	}
	if _, err := rand.Read(iv); err != nil {
		return nil, BlobRef{}, err
	}
	block, err := aes.NewCipher(key)
	if err != nil {
		return nil, BlobRef{}, err
	}
	gcm, err := cipher.NewGCM(block)
	if err != nil {
		return nil, BlobRef{}, err
	}
	ct := gcm.Seal(nil, iv, plain, nil)
	return ct, BlobRef{
		BlobID:      SHA256Hex(ct),
		PlainSHA256: SHA256Hex(plain),
		BlobKey:     b64url.EncodeToString(key),
		BlobIV:      b64url.EncodeToString(iv),
		Filename:    filename,
		MimeType:    mimeType,
		Size:        int64(len(plain)),
	}, nil
}

// DecryptBlobBytes decrypts either a chunked blob (when ChunkSize, ChunkCount, or CipherSHA256 are set)
// or a single-shot AES-256-GCM blob, verifying chunk layout, blob_id/cipher_sha256, size, and plain_sha256.
func DecryptBlobBytes(encrypted []byte, ref *BlobRef, docID string) ([]byte, error) {
	if ref == nil {
		return nil, ErrChunkInvalidMaterial
	}
	if ref.ChunkSize != nil || ref.ChunkCount != nil || ref.CipherSHA256 != "" {
		if ref.ChunkSize == nil || ref.ChunkCount == nil || docID == "" {
			return nil, ErrChunkInvalidMaterial
		}
		chunkSize, chunkCount := *ref.ChunkSize, *ref.ChunkCount
		if ref.Size < 0 || chunkSize <= 0 || chunkSize > 64*1024*1024 || chunkCount <= 0 || chunkCount > 1<<32-1 {
			return nil, ErrChunkInvalidMaterial
		}
		expectedChunks := ref.Size / chunkSize
		if ref.Size%chunkSize != 0 {
			expectedChunks++
		}
		if chunkCount != max(1, expectedChunks) {
			return nil, ErrChunkInvalidMaterial
		}
		if int64(len(encrypted)) != ref.Size+16*chunkCount {
			return nil, ErrChunkInvalidMaterial
		}
		dec, err := NewChunkDecryptor(ref, docID)
		if err != nil {
			return nil, err
		}
		stride := int(chunkSize) + 16
		out := make([]byte, 0, ref.Size)
		for offset := 0; offset < len(encrypted); offset += stride {
			end := min(offset+stride, len(encrypted))
			p, err := dec.DecryptChunk(encrypted[offset:end])
			if err != nil {
				return nil, err
			}
			out = append(out, p...)
		}
		if err := dec.Finish(); err != nil {
			return nil, err
		}
		return out, nil
	}

	if ref.Size < 0 {
		return nil, ErrChunkInvalidMaterial
	}
	if SHA256Hex(encrypted) != ref.BlobID {
		return nil, ErrChunkBlobIDMismatch
	}
	key, err := b64url.DecodeString(ref.BlobKey)
	if err != nil || len(key) != 32 {
		return nil, ErrChunkInvalidMaterial
	}
	defer clear(key)
	iv, err := b64url.DecodeString(ref.BlobIV)
	if err != nil || len(iv) != 12 {
		return nil, ErrChunkInvalidMaterial
	}
	block, err := aes.NewCipher(key)
	if err != nil {
		return nil, ErrChunkInvalidMaterial
	}
	gcm, err := cipher.NewGCM(block)
	if err != nil {
		return nil, ErrChunkInvalidMaterial
	}
	plain, err := gcm.Open(nil, iv, encrypted, nil)
	if err != nil {
		return nil, ErrChunkAEADFailed
	}
	if int64(len(plain)) != ref.Size {
		return nil, ErrChunkInvalidMaterial
	}
	if SHA256Hex(plain) != ref.PlainSHA256 {
		return nil, ErrChunkPlainHashMismatch
	}
	return plain, nil
}

func writeBlobChunk(dst io.Writer, plain []byte) error {
	n, err := dst.Write(plain)
	if err == nil && n != len(plain) {
		return io.ErrShortWrite
	}
	return err
}

func decryptBlobToWriter(src io.Reader, dst io.Writer, ref *BlobRef, docID string) error {
	if ref.ChunkSize == nil || ref.ChunkCount == nil || ref.Size < 0 {
		return ErrChunkInvalidMaterial
	}
	size, count := *ref.ChunkSize, *ref.ChunkCount
	if size <= 0 || size > 64*1024*1024 || count > 1<<32-1 {
		return ErrChunkInvalidMaterial
	}
	expected := ref.Size / size
	if ref.Size%size != 0 {
		expected++
	}
	if count != max(1, expected) {
		return ErrChunkInvalidMaterial
	}
	dec, err := NewChunkDecryptor(ref, docID)
	if err != nil {
		return err
	}
	frame := make([]byte, min(size, ref.Size)+16)
	remaining := ref.Size
	for range count {
		plainSize := min(size, remaining)
		part := frame[:plainSize+16]
		if _, err := io.ReadFull(src, part); err != nil {
			return err
		}
		plain, err := dec.DecryptChunk(part)
		if err != nil {
			return err
		}
		if err := writeBlobChunk(dst, plain); err != nil {
			return err
		}
		remaining -= plainSize
	}
	if _, err := io.ReadFull(src, frame[:1]); err != io.EOF {
		if err == nil {
			return ErrChunkExtra
		}
		return err
	}
	return dec.Finish()
}
