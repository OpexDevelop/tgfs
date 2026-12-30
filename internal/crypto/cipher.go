package crypto

import (
	"bytes"
	"crypto/aes"
	"crypto/cipher"
	"crypto/pbkdf2"
	"crypto/rand"
	"crypto/sha256"
	"encoding/binary"
	"errors"
	"fmt"
	"io"

	"golang.org/x/crypto/argon2"
)

const (
	// MagicV1 identifies legacy PBKDF2-SHA256 chunked AES-256-GCM files.
	MagicV1 = "TGWDENC1"
	// MagicV2 identifies Argon2id chunked AES-256-GCM files (default for all new writes).
	MagicV2 = "TGWDENC2"
	// Magic is the current default format magic.
	Magic = MagicV2

	// SaltSize is the length of the per-file KDF salt.
	SaltSize = 16
	// NonceSize is the standard AES-GCM nonce size.
	NonceSize = 12
	// TagSize is the standard AES-GCM authentication tag size.
	TagSize = 16
	// PlainChunkSize is the plaintext size per chunk (1 MiB).
	// Fixed-size chunks allow O(1) random-access / Range reads on encrypted files.
	PlainChunkSize = 1024 * 1024
	// HeaderSize is len(Magic) + SaltSize.
	HeaderSize = 8 + SaltSize
	// FrameOverhead is nonce + tag added to each chunk.
	FrameOverhead = NonceSize + TagSize
	// FullEncChunkSize is the exact encoded size of a full 1 MiB plaintext chunk.
	FullEncChunkSize = PlainChunkSize + FrameOverhead

	// Argon2id parameters for TGWDENC2: 32 MiB RAM, 2 passes, 2 threads (balanced for mobile/Termux).
	argon2Time    uint32 = 2
	argon2Memory  uint32 = 32 * 1024
	argon2Threads uint8  = 2

	pbkdf2Iterations = 100_000
)

var (
	// ErrBadMagic indicates the stream is not in TGWDENC1 or TGWDENC2 format.
	ErrBadMagic = errors.New("invalid encrypted file header")
	// ErrAuthFailed indicates a wrong key or corrupted ciphertext.
	ErrAuthFailed = errors.New("decryption authentication failed")
)

// IsEncryptedHeader returns true if data starts with a recognized TGWDENC header (v1 or v2).
func IsEncryptedHeader(data []byte) bool {
	if len(data) < HeaderSize {
		return false
	}
	m := string(data[:8])
	return m == MagicV2 || m == MagicV1
}

// DeriveKeyV2 derives a 32-byte AES-256 key using Argon2id (TGWDENC2).
func DeriveKeyV2(passphrase string, salt []byte) []byte {
	return argon2.IDKey([]byte(passphrase), salt, argon2Time, argon2Memory, argon2Threads, 32)
}

// DeriveKeyV1 derives a 32-byte AES-256 key using PBKDF2-SHA256 (legacy TGWDENC1).
func DeriveKeyV1(passphrase string, salt []byte) ([]byte, error) {
	return pbkdf2.Key(sha256.New, passphrase, salt, pbkdf2Iterations, 32)
}

// NewAEADForVersion builds an AES-256-GCM AEAD cipher for header version 1 (PBKDF2) or 2 (Argon2id).
func NewAEADForVersion(passphrase string, version int, salt []byte) (cipher.AEAD, error) {
	var key []byte
	var err error
	switch version {
	case 2:
		key = DeriveKeyV2(passphrase, salt)
	case 1:
		key, err = DeriveKeyV1(passphrase, salt)
		if err != nil {
			return nil, err
		}
	default:
		return nil, fmt.Errorf("%w: unsupported version %d", ErrBadMagic, version)
	}
	block, err := aes.NewCipher(key)
	if err != nil {
		return nil, err
	}
	return cipher.NewGCM(block)
}

// EncryptedSize returns the exact byte length of the encrypted representation
// of a plaintext file of plainSize bytes.
func EncryptedSize(plainSize int64) int64 {
	if plainSize == 0 {
		return HeaderSize
	}
	fullChunks := plainSize / PlainChunkSize
	rem := plainSize % PlainChunkSize
	total := int64(HeaderSize) + fullChunks*FullEncChunkSize
	if rem > 0 {
		total += rem + FrameOverhead
	}
	return total
}

// ChunkRange returns the byte offset and encoded length of the chunk at chunkIdx
// inside an encrypted file whose plaintext size is plainSize.
func ChunkRange(chunkIdx int64, plainSize int64) (encOffset int64, encLen int64, plainLen int64) {
	encOffset = HeaderSize + chunkIdx*FullEncChunkSize
	startPlain := chunkIdx * PlainChunkSize
	rem := plainSize - startPlain
	if rem >= PlainChunkSize {
		plainLen = PlainChunkSize
	} else {
		plainLen = rem
	}
	encLen = plainLen + FrameOverhead
	return encOffset, encLen, plainLen
}

func chunkAAD(version int, chunkIdx uint64) []byte {
	if version == 2 {
		var aad [16]byte
		copy(aad[:8], MagicV2)
		binary.BigEndian.PutUint64(aad[8:], chunkIdx)
		return aad[:]
	}
	var aad [8]byte
	binary.BigEndian.PutUint64(aad[:], chunkIdx)
	return aad[:]
}

// EncryptStream encrypts src into dst using TGWDENC2 (Argon2id + chunked AES-256-GCM).
// Returns the plaintext size and encrypted size written.
func EncryptStream(dst io.Writer, src io.Reader, passphrase string) (plainSize int64, encSize int64, err error) {
	salt := make([]byte, SaltSize)
	if _, err := io.ReadFull(rand.Reader, salt); err != nil {
		return 0, 0, fmt.Errorf("generate salt: %w", err)
	}
	aead, err := NewAEADForVersion(passphrase, 2, salt)
	if err != nil {
		return 0, 0, err
	}

	header := make([]byte, HeaderSize)
	copy(header[:8], MagicV2)
	copy(header[8:], salt)
	n, err := dst.Write(header)
	if err != nil {
		return 0, 0, fmt.Errorf("write header: %w", err)
	}
	encSize += int64(n)

	buf := make([]byte, PlainChunkSize)
	nonce := make([]byte, NonceSize)
	var chunkIdx uint64

	for {
		nr, rerr := io.ReadFull(src, buf)
		if nr > 0 {
			plainSize += int64(nr)
			if _, err := io.ReadFull(rand.Reader, nonce); err != nil {
				return 0, 0, fmt.Errorf("generate nonce: %w", err)
			}
			ct := aead.Seal(nil, nonce, buf[:nr], chunkAAD(2, chunkIdx))
			if _, err := dst.Write(nonce); err != nil {
				return 0, 0, err
			}
			if _, err := dst.Write(ct); err != nil {
				return 0, 0, err
			}
			encSize += int64(len(nonce) + len(ct))
			chunkIdx++
		}
		if rerr == io.EOF || rerr == io.ErrUnexpectedEOF {
			break
		}
		if rerr != nil {
			return 0, 0, rerr
		}
	}
	return plainSize, encSize, nil
}

// ParseHeader validates a TGWDENC1 or TGWDENC2 header and returns (version, salt, err).
func ParseHeader(header []byte) (int, []byte, error) {
	if len(header) < HeaderSize {
		return 0, nil, ErrBadMagic
	}
	var version int
	switch string(header[:8]) {
	case MagicV2:
		version = 2
	case MagicV1:
		version = 1
	default:
		return 0, nil, ErrBadMagic
	}
	salt := make([]byte, SaltSize)
	copy(salt, header[8:HeaderSize])
	return version, salt, nil
}

// DecryptChunkWithAEAD decrypts a single framed chunk using a pre-derived AEAD and format version.
func DecryptChunkWithAEAD(aead cipher.AEAD, version int, chunkIdx uint64, framed []byte) ([]byte, error) {
	if len(framed) < FrameOverhead {
		return nil, ErrAuthFailed
	}
	nonce := framed[:NonceSize]
	ct := framed[NonceSize:]
	plain, err := aead.Open(nil, nonce, ct, chunkAAD(version, chunkIdx))
	if err != nil {
		return nil, ErrAuthFailed
	}
	return plain, nil
}

// DecryptAll decrypts a complete in-memory TGWDENC1 or TGWDENC2 buffer.
func DecryptAll(data []byte, passphrase string) ([]byte, error) {
	version, salt, err := ParseHeader(data)
	if err != nil {
		return nil, err
	}
	aead, err := NewAEADForVersion(passphrase, version, salt)
	if err != nil {
		return nil, err
	}
	var plain bytes.Buffer
	off := int64(HeaderSize)
	var chunkIdx uint64
	for off < int64(len(data)) {
		end := off + FullEncChunkSize
		if end > int64(len(data)) {
			end = int64(len(data))
		}
		chunk, err := DecryptChunkWithAEAD(aead, version, chunkIdx, data[off:end])
		if err != nil {
			return nil, fmt.Errorf("chunk %d: %w", chunkIdx, err)
		}
		plain.Write(chunk)
		off = end
		chunkIdx++
	}
	return plain.Bytes(), nil
}
