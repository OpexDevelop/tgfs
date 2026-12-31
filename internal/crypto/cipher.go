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
	// MagicV1 identifies legacy PBKDF2-SHA256 chunked AES-256-GCM files (24-byte header).
	MagicV1 = "TGWDENC1"
	// MagicV2 identifies Argon2id chunked AES-256-GCM files with hardcoded params (24-byte header).
	MagicV2 = "TGWDENC2"
	// MagicV3 identifies Argon2id chunked AES-256-GCM files with KDF params embedded in the header.
	MagicV3 = "TGWDENC3"
	// Magic is the current default format magic (all new writes use TGWDENC3).
	Magic = MagicV3

	// SaltSize is the length of the per-file KDF salt.
	SaltSize = 16
	// NonceSize is the standard AES-GCM nonce size.
	NonceSize = 12
	// TagSize is the standard AES-GCM authentication tag size.
	TagSize = 16
	// PlainChunkSize is the plaintext size per chunk (1 MiB).
	// Fixed-size chunks allow O(1) random-access / Range reads on encrypted files.
	PlainChunkSize = 1024 * 1024
	// HeaderSize is the header size of the current v3 format:
	// magic(8) + salt(16) + kdfTime(4) + kdfMemKB(4) + kdfThreads(1) + reserved(3).
	HeaderSize = 8 + SaltSize + 12
	// HeaderSizeLegacy is the v1/v2 header size (magic + salt, no embedded KDF params).
	HeaderSizeLegacy = 8 + SaltSize
	// FrameOverhead is nonce + tag added to each chunk.
	FrameOverhead = NonceSize + TagSize
	// FullEncChunkSize is the exact encoded size of a full 1 MiB plaintext chunk.
	FullEncChunkSize = PlainChunkSize + FrameOverhead

	// Argon2Time is the default Argon2id pass count for new TGWDENC3 files.
	Argon2Time uint32 = 2
	// Argon2MemoryKB is the default Argon2id memory cost (32 MiB) for new TGWDENC3 files.
	Argon2MemoryKB uint32 = 32 * 1024
	// Argon2Threads is the default Argon2id parallelism for new TGWDENC3 files.
	Argon2Threads uint8 = 2

	// pbkdf2Iterations is the (legacy, v1 only) PBKDF2-SHA256 iteration count.
	pbkdf2Iterations = 100_000
)

var (
	// ErrBadMagic indicates the stream is not in a recognized TGWDENC format.
	ErrBadMagic = errors.New("invalid encrypted file header")
	// ErrAuthFailed indicates a wrong key or corrupted ciphertext.
	ErrAuthFailed = errors.New("decryption authentication failed")
)

// HeaderInfo describes a parsed TGWDENC header of any supported version.
type HeaderInfo struct {
	Version    int
	Salt       []byte
	KDFTime    uint32
	KDFMemKB   uint32
	KDFThreads uint8
	HeaderSize int
}

func headerSizeFor(version int) int {
	if version == 3 {
		return HeaderSize
	}
	return HeaderSizeLegacy
}

// IsEncryptedHeader returns true if data starts with a recognized TGWDENC header (v1, v2 or v3).
func IsEncryptedHeader(data []byte) bool {
	if len(data) < HeaderSizeLegacy {
		return false
	}
	switch string(data[:8]) {
	case MagicV3, MagicV2, MagicV1:
		return true
	}
	return false
}

// ParseHeader validates a TGWDENC1/2/3 header and returns its info (including embedded KDF params for v3).
func ParseHeader(header []byte) (HeaderInfo, error) {
	if len(header) < HeaderSizeLegacy {
		return HeaderInfo{}, ErrBadMagic
	}
	hi := HeaderInfo{}
	switch string(header[:8]) {
	case MagicV3:
		if len(header) < HeaderSize {
			return HeaderInfo{}, ErrBadMagic
		}
		hi.Version = 3
		hi.Salt = append([]byte(nil), header[8:24]...)
		hi.KDFTime = binary.BigEndian.Uint32(header[24:28])
		hi.KDFMemKB = binary.BigEndian.Uint32(header[28:32])
		hi.KDFThreads = header[32]
		hi.HeaderSize = HeaderSize
	case MagicV2:
		hi.Version = 2
		hi.Salt = append([]byte(nil), header[8:24]...)
		hi.KDFTime = Argon2Time
		hi.KDFMemKB = Argon2MemoryKB
		hi.KDFThreads = Argon2Threads
		hi.HeaderSize = HeaderSizeLegacy
	case MagicV1:
		hi.Version = 1
		hi.Salt = append([]byte(nil), header[8:24]...)
		hi.HeaderSize = HeaderSizeLegacy
	default:
		return HeaderInfo{}, ErrBadMagic
	}
	return hi, nil
}

func deriveKey(passphrase string, hi HeaderInfo) ([]byte, error) {
	switch hi.Version {
	case 3:
		if hi.KDFTime == 0 || hi.KDFMemKB == 0 || hi.KDFThreads == 0 {
			return nil, fmt.Errorf("%w: invalid embedded KDF params", ErrBadMagic)
		}
		return argon2.IDKey([]byte(passphrase), hi.Salt, hi.KDFTime, hi.KDFMemKB, hi.KDFThreads, 32), nil
	case 2:
		return argon2.IDKey([]byte(passphrase), hi.Salt, Argon2Time, Argon2MemoryKB, Argon2Threads, 32), nil
	default:
		return pbkdf2.Key(sha256.New, passphrase, hi.Salt, pbkdf2Iterations, 32)
	}
}

// NewAEADFromHeader builds an AES-256-GCM AEAD cipher from a passphrase and a parsed header.
func NewAEADFromHeader(passphrase string, hi HeaderInfo) (cipher.AEAD, error) {
	key, err := deriveKey(passphrase, hi)
	if err != nil {
		return nil, err
	}
	block, err := aes.NewCipher(key)
	if err != nil {
		return nil, err
	}
	return cipher.NewGCM(block)
}

// NewAEADForVersion builds an AEAD for legacy v1/v2 headers using the fixed historical parameters.
func NewAEADForVersion(passphrase string, version int, salt []byte) (cipher.AEAD, error) {
	return NewAEADFromHeader(passphrase, HeaderInfo{
		Version:    version,
		Salt:       salt,
		KDFTime:    Argon2Time,
		KDFMemKB:   Argon2MemoryKB,
		KDFThreads: Argon2Threads,
		HeaderSize: headerSizeFor(version),
	})
}

func encryptedSizeFor(plainSize int64, hdrSize int) int64 {
	if plainSize == 0 {
		return int64(hdrSize)
	}
	fullChunks := plainSize / PlainChunkSize
	rem := plainSize % PlainChunkSize
	total := int64(hdrSize) + fullChunks*FullEncChunkSize
	if rem > 0 {
		total += rem + FrameOverhead
	}
	return total
}

// EncryptedSize returns the exact byte length of the encrypted representation
// of a plaintext file of plainSize bytes in the current (v3) format.
func EncryptedSize(plainSize int64) int64 {
	return encryptedSizeFor(plainSize, HeaderSize)
}

// LegacyEncryptedSize returns the encoded size in the v1/v2 (24-byte header) format.
func LegacyEncryptedSize(plainSize int64) int64 {
	return encryptedSizeFor(plainSize, HeaderSizeLegacy)
}

// ChunkRangeFor returns the byte offset and encoded length of the chunk at chunkIdx
// inside an encrypted file whose plaintext size is plainSize, for the given header size.
func ChunkRangeFor(chunkIdx int64, plainSize int64, hdrSize int) (encOffset int64, encLen int64, plainLen int64) {
	encOffset = int64(hdrSize) + chunkIdx*FullEncChunkSize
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

// ChunkRange returns the chunk location in the current (v3) format.
func ChunkRange(chunkIdx int64, plainSize int64) (encOffset int64, encLen int64, plainLen int64) {
	return ChunkRangeFor(chunkIdx, plainSize, HeaderSize)
}

// LegacyChunkRange returns the chunk location in the v1/v2 format (24-byte header).
func LegacyChunkRange(chunkIdx int64, plainSize int64) (encOffset int64, encLen int64, plainLen int64) {
	return ChunkRangeFor(chunkIdx, plainSize, HeaderSizeLegacy)
}

func chunkAAD(version int, chunkIdx uint64) []byte {
	if version == 1 {
		var aad [8]byte
		binary.BigEndian.PutUint64(aad[:], chunkIdx)
		return aad[:]
	}
	magic := MagicV2
	if version == 3 {
		magic = MagicV3
	}
	var aad [16]byte
	copy(aad[:8], magic)
	binary.BigEndian.PutUint64(aad[8:], chunkIdx)
	return aad[:]
}

// EncryptStream encrypts src into dst using TGWDENC3 (Argon2id + chunked AES-256-GCM).
// The Argon2id parameters are embedded in the header so future parameter changes
// never break old files. Returns the plaintext size and encrypted size written.
func EncryptStream(dst io.Writer, src io.Reader, passphrase string) (plainSize int64, encSize int64, err error) {
	salt := make([]byte, SaltSize)
	if _, err := io.ReadFull(rand.Reader, salt); err != nil {
		return 0, 0, fmt.Errorf("generate salt: %w", err)
	}
	hi := HeaderInfo{
		Version:    3,
		Salt:       salt,
		KDFTime:    Argon2Time,
		KDFMemKB:   Argon2MemoryKB,
		KDFThreads: Argon2Threads,
		HeaderSize: HeaderSize,
	}
	aead, err := NewAEADFromHeader(passphrase, hi)
	if err != nil {
		return 0, 0, err
	}

	header := make([]byte, HeaderSize)
	copy(header[:8], MagicV3)
	copy(header[8:24], salt)
	binary.BigEndian.PutUint32(header[24:28], Argon2Time)
	binary.BigEndian.PutUint32(header[28:32], Argon2MemoryKB)
	header[32] = Argon2Threads
	// header[33:36] reserved (zero).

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
			ct := aead.Seal(nil, nonce, buf[:nr], chunkAAD(3, chunkIdx))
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

// DecryptAll decrypts a complete in-memory TGWDENC1/v2/v3 buffer.
func DecryptAll(data []byte, passphrase string) ([]byte, error) {
	hi, err := ParseHeader(data)
	if err != nil {
		return nil, err
	}
	aead, err := NewAEADFromHeader(passphrase, hi)
	if err != nil {
		return nil, err
	}
	var plain bytes.Buffer
	off := int64(hi.HeaderSize)
	var chunkIdx uint64
	for off < int64(len(data)) {
		end := off + FullEncChunkSize
		if end > int64(len(data)) {
			end = int64(len(data))
		}
		chunk, cerr := DecryptChunkWithAEAD(aead, hi.Version, chunkIdx, data[off:end])
		if cerr != nil {
			return nil, fmt.Errorf("chunk %d: %w", chunkIdx, cerr)
		}
		plain.Write(chunk)
		off = end
		chunkIdx++
	}
	return plain.Bytes(), nil
}
