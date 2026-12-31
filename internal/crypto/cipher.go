package crypto

import (
	"bytes"
	"crypto/aes"
	"crypto/cipher"
	"crypto/pbkdf2"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"sync"

	"golang.org/x/crypto/argon2"
	"golang.org/x/crypto/hkdf"
)

const (
	// MagicV1 identifies legacy PBKDF2-SHA256 chunked AES-256-GCM files (24-byte header).
	MagicV1 = "TGWDENC1"
	// MagicV2 identifies Argon2id chunked AES-256-GCM files with hardcoded params (24-byte header).
	MagicV2 = "TGWDENC2"
	// MagicV3 identifies Argon2id chunked AES-256-GCM files with KDF params embedded in the header.
	MagicV3 = "TGWDENC3"
	// MagicV4 identifies envelope-encrypted files: a random master key (wrapped by an
	// Argon2id-derived key) protects per-file keys, so Argon2id runs once per process
	// instead of once per file.
	MagicV4 = "TGWDENC4"
	// MagicV5 identifies rotatable envelope-encrypted files (24-byte header: magic + file salt).
	// The wrapped master key lives in vault.header / metadata.json instead of every file,
	// allowing instant passphrase rotation without re-uploading any files.
	MagicV5 = "TGWDENC5"
	// Magic is the legacy default format magic (package-level helpers still write TGWDENC3).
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
	// HeaderSize is the header size of the v3 format:
	// magic(8) + salt(16) + kdfTime(4) + kdfMemKB(4) + kdfThreads(1) + reserved(3).
	HeaderSize = 8 + SaltSize + 12
	// HeaderSizeLegacy is the v1/v2 header size (magic + salt, no embedded KDF params).
	HeaderSizeLegacy = 8 + SaltSize
	// WrapHeaderSize is the size of the v4 key-wrap header shared by every file written
	// by one master key: magic(8) + kdf salt(16) + kdf params(12) + wrap nonce(12) + wrapped master key(48).
	WrapHeaderSize = HeaderSize + NonceSize + 32 + TagSize
	// HeaderSizeV4 is the full v4 file header: wrap header + per-file key salt(16).
	HeaderSizeV4 = WrapHeaderSize + SaltSize
	// HeaderSizeV5 is the v5 file header: magic(8) + per-file key salt(16).
	HeaderSizeV5 = HeaderSizeLegacy
	// MaxHeaderSize is the largest supported header; read this many bytes to detect any version.
	MaxHeaderSize = HeaderSizeV4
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

	// Limits for user-configurable Argon2id parameters.
	minArgon2MemKB = 8 * 1024
	maxArgon2MemKB = 4 * 1024 * 1024 // 4 GiB
	maxArgon2Time  = 64
	maxArgon2Thr   = 64

	wrapAAD       = "tgfs-key-wrap-v4"
	fileKeyInfo   = "tgfs-file-key-v4"
	fileKeyInfoV5 = "tgfs-file-key-v5"
)

// Params holds the Argon2id cost parameters used when wrapping the master key.
type Params struct {
	Time    uint32 // passes
	MemKB   uint32 // memory in KiB
	Threads uint8
}

// DefaultParams returns the built-in Argon2id parameters (32 MiB / 2 passes / 2 threads).
func DefaultParams() Params {
	return Params{Time: Argon2Time, MemKB: Argon2MemoryKB, Threads: Argon2Threads}
}

// Normalized fills zero fields with defaults and clamps everything to safe limits.
func (p Params) Normalized() Params {
	d := DefaultParams()
	if p.Time == 0 {
		p.Time = d.Time
	}
	if p.MemKB == 0 {
		p.MemKB = d.MemKB
	}
	if p.Threads == 0 {
		p.Threads = d.Threads
	}
	if p.Time > maxArgon2Time {
		p.Time = maxArgon2Time
	}
	if p.MemKB < minArgon2MemKB {
		p.MemKB = minArgon2MemKB
	}
	if p.MemKB > maxArgon2MemKB {
		p.MemKB = maxArgon2MemKB
	}
	if p.Threads > maxArgon2Thr {
		p.Threads = maxArgon2Thr
	}
	return p
}

var (
	// ErrBadMagic indicates the stream is not in a recognized TGWDENC format.
	ErrBadMagic = errors.New("invalid encrypted file header")
	// ErrAuthFailed indicates a wrong key or corrupted ciphertext.
	ErrAuthFailed = errors.New("decryption authentication failed")
)

// HeaderInfo describes a parsed TGWDENC header of any supported version.
type HeaderInfo struct {
	Version    int
	Salt       []byte // KDF salt (all versions); for v4 it is followed by FileSalt.
	FileSalt   []byte // v4 only: HKDF salt deriving this file's key from the master key.
	KDFTime    uint32
	KDFMemKB   uint32
	KDFThreads uint8
	HeaderSize int
}

func headerSizeFor(version int) int {
	if version == 4 {
		return HeaderSizeV4
	}
	if version == 3 {
		return HeaderSize
	}
	return HeaderSizeLegacy
}

// IsEncryptedHeader returns true if data starts with a recognized TGWDENC header (v1-v4).
func IsEncryptedHeader(data []byte) bool {
	if len(data) < HeaderSizeLegacy {
		return false
	}
	switch string(data[:8]) {
	case MagicV5, MagicV4, MagicV3, MagicV2, MagicV1:
		return true
	}
	return false
}

// ParseHeader validates a TGWDENC1/2/3/4 header and returns its info (including embedded KDF params).
func ParseHeader(header []byte) (HeaderInfo, error) {
	if len(header) < HeaderSizeLegacy {
		return HeaderInfo{}, ErrBadMagic
	}
	hi := HeaderInfo{}
	switch string(header[:8]) {
	case MagicV5:
		hi.Version = 5
		hi.FileSalt = append([]byte(nil), header[8:24]...)
		hi.HeaderSize = HeaderSizeV5
	case MagicV4:
		if len(header) < HeaderSizeV4 {
			return HeaderInfo{}, ErrBadMagic
		}
		hi.Version = 4
		hi.Salt = append([]byte(nil), header[8:24]...)
		hi.KDFTime = binary.BigEndian.Uint32(header[24:28])
		hi.KDFMemKB = binary.BigEndian.Uint32(header[28:32])
		hi.KDFThreads = header[32]
		hi.FileSalt = append([]byte(nil), header[WrapHeaderSize:HeaderSizeV4]...)
		hi.HeaderSize = HeaderSizeV4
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
	if version == 4 {
		magic = MagicV4
	}
	if version == 5 {
		magic = MagicV5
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

// DecryptAll decrypts a complete in-memory buffer in any format using only the
// passphrase (legacy helper; every call runs Argon2id once).
func DecryptAll(data []byte, passphrase string) ([]byte, error) {
	hi, err := ParseHeader(headerPrefix(data))
	if err != nil {
		return nil, err
	}
	if hi.Version == 4 || hi.Version == 5 {
		return nil, fmt.Errorf("TGWDENC%d data requires a Cipher", hi.Version)
	}
	key, err := deriveKey(passphrase, hi)
	if err != nil {
		return nil, err
	}
	block, err := aes.NewCipher(key)
	if err != nil {
		return nil, err
	}
	aead, err := cipher.NewGCM(block)
	if err != nil {
		return nil, err
	}
	return decryptChunks(aead, hi, data)
}

// headerPrefix returns the leading bytes needed to parse any supported header version.
func headerPrefix(data []byte) []byte {
	n := MaxHeaderSize
	if len(data) < n {
		n = len(data)
	}
	return data[:n]
}

func decryptChunks(aead cipher.AEAD, hi HeaderInfo, data []byte) ([]byte, error) {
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

// ---------------------------------------------------------------------------
// Envelope encryption (TGWDENC4)
// ---------------------------------------------------------------------------

// Cipher is a process-wide encryption context implementing envelope encryption:
//
//	passphrase --Argon2id(configured params)--> KEK --unwraps--> master key
//	master key + per-file random salt --HKDF--> file key --AES-256-GCM--> file chunks
//
// The wrapped master key is stored inside every file header (and in metadata.json), so
// files stay self-contained and recoverable from the passphrase alone, while Argon2id
// runs only once per distinct wrap header instead of once per file.
type Cipher struct {
	mu           sync.Mutex
	passphrase   string
	params       Params
	masters      map[string][]byte // wrap header (96 bytes) -> master key
	current      []byte            // wrap header used for self-contained blobs & vault.header
	activeMaster []byte            // 32-byte master key for TGWDENC5 files
}

// NewCipher creates a fresh random master key wrapped with the passphrase-derived key.
func NewCipher(passphrase string, p Params) (*Cipher, error) {
	if passphrase == "" {
		return nil, errors.New("encryption passphrase is empty")
	}
	c := &Cipher{passphrase: passphrase, params: p.Normalized(), masters: make(map[string][]byte)}
	master := make([]byte, 32)
	if _, err := io.ReadFull(rand.Reader, master); err != nil {
		return nil, fmt.Errorf("generate master key: %w", err)
	}
	wrap, err := buildWrapWith(master, c.passphrase, c.params)
	if err != nil {
		return nil, err
	}
	c.masters[string(wrap)] = master
	c.current = wrap
	c.activeMaster = master
	return c, nil
}

// buildWrap wraps master under the cipher's current passphrase and Argon2id params.
func (c *Cipher) buildWrap(master []byte) ([]byte, error) {
	c.mu.Lock()
	pass := c.passphrase
	p := c.params
	c.mu.Unlock()
	return buildWrapWith(master, pass, p)
}

func buildWrapWith(master []byte, passphrase string, p Params) ([]byte, error) {
	salt := make([]byte, SaltSize)
	nonce := make([]byte, NonceSize)
	if _, err := io.ReadFull(rand.Reader, salt); err != nil {
		return nil, fmt.Errorf("generate salt: %w", err)
	}
	if _, err := io.ReadFull(rand.Reader, nonce); err != nil {
		return nil, fmt.Errorf("generate nonce: %w", err)
	}
	kek := argon2.IDKey([]byte(passphrase), salt, p.Time, p.MemKB, p.Threads, 32)
	block, err := aes.NewCipher(kek)
	if err != nil {
		return nil, err
	}
	gcm, err := cipher.NewGCM(block)
	if err != nil {
		return nil, err
	}
	wrapped := gcm.Seal(nil, nonce, master, []byte(wrapAAD))

	hdr := make([]byte, 0, WrapHeaderSize)
	hdr = append(hdr, MagicV4...)
	hdr = append(hdr, salt...)
	hdr = binary.BigEndian.AppendUint32(hdr, p.Time)
	hdr = append(hdr, byte(0), byte(0), byte(0), byte(0))
	binary.BigEndian.PutUint32(hdr[len(hdr)-4:], p.MemKB)
	hdr = append(hdr, p.Threads, 0, 0, 0)
	hdr = append(hdr, nonce...)
	hdr = append(hdr, wrapped...)
	return hdr, nil
}

// Params returns the Argon2id parameters in effect for new files.
func (c *Cipher) Params() Params { return c.params }

// WrapHeader returns the base64 wrap header used for new files (persist it in metadata).
func (c *Cipher) WrapHeader() string {
	c.mu.Lock()
	defer c.mu.Unlock()
	return base64.StdEncoding.EncodeToString(c.current)
}

// AdoptWrap restores a persisted wrap header. It verifies that the passphrase can
// unwrap it and returns the header to persist: empty when unchanged, otherwise a
// re-wrapped header (same master key) using the currently configured parameters.
func (c *Cipher) AdoptWrap(b64 string) (persist string, err error) {
	raw, derr := base64.StdEncoding.DecodeString(b64)
	if derr != nil || len(raw) != WrapHeaderSize || string(raw[:8]) != MagicV4 {
		return "", fmt.Errorf("invalid key_wrap in metadata")
	}
	master, err := c.masterFor(raw)
	if err != nil {
		return "", fmt.Errorf("stored key_wrap cannot be opened with this encryption key: %w", err)
	}
	c.mu.Lock()
	c.current = append([]byte(nil), raw...)
	c.activeMaster = master
	p := c.params
	c.mu.Unlock()

	sameParams := binary.BigEndian.Uint32(raw[24:28]) == p.Time &&
		binary.BigEndian.Uint32(raw[28:32]) == p.MemKB && raw[32] == p.Threads
	if sameParams {
		return "", nil
	}
	rewrapped, err := c.buildWrap(master)
	if err != nil {
		return "", err
	}
	c.mu.Lock()
	c.masters[string(rewrapped)] = master
	c.current = rewrapped
	c.activeMaster = master
	c.mu.Unlock()
	return base64.StdEncoding.EncodeToString(rewrapped), nil
}

// ChangePassphrase re-wraps the existing master key under newPassphrase (and optional
// newParams; zero keeps current params) without touching any encrypted data files.
// Returns the new base64 wrap header to persist in vault.header and metadata.json.
func (c *Cipher) ChangePassphrase(newPassphrase string, newParams Params) (string, error) {
	if newPassphrase == "" {
		return "", errors.New("new encryption passphrase is empty")
	}
	c.mu.Lock()
	master := append([]byte(nil), c.activeMaster...)
	p := c.params
	c.mu.Unlock()
	if len(master) != 32 {
		return "", errors.New("active master key is not initialized")
	}
	if newParams != (Params{}) {
		p = newParams.Normalized()
	}
	newWrap, err := buildWrapWith(master, newPassphrase, p)
	if err != nil {
		return "", err
	}
	c.mu.Lock()
	c.passphrase = newPassphrase
	c.params = p
	c.current = newWrap
	c.masters[string(newWrap)] = master
	c.activeMaster = master
	c.mu.Unlock()
	return base64.StdEncoding.EncodeToString(newWrap), nil
}

// masterFor returns the master key for a wrap header, unwrapping it with the passphrase
// (one Argon2id run) the first time this process sees that header.
func (c *Cipher) masterFor(wrap []byte) ([]byte, error) {
	c.mu.Lock()
	master := c.masters[string(wrap)]
	c.mu.Unlock()
	if master != nil {
		return master, nil
	}

	passes := binary.BigEndian.Uint32(wrap[24:28])
	memKB := binary.BigEndian.Uint32(wrap[28:32])
	threads := wrap[32]
	if passes == 0 || memKB == 0 || threads == 0 {
		return nil, fmt.Errorf("%w: invalid embedded KDF params", ErrBadMagic)
	}
	c.mu.Lock()
	pass := c.passphrase
	c.mu.Unlock()
	kek := argon2.IDKey([]byte(pass), wrap[8:24], passes, memKB, threads, 32)
	block, err := aes.NewCipher(kek)
	if err != nil {
		return nil, err
	}
	gcm, err := cipher.NewGCM(block)
	if err != nil {
		return nil, err
	}
	master, err = gcm.Open(nil, wrap[36:48], wrap[48:WrapHeaderSize], []byte(wrapAAD))
	if err != nil {
		return nil, fmt.Errorf("%w: wrong passphrase or corrupted key wrap", ErrAuthFailed)
	}

	c.mu.Lock()
	c.masters[string(wrap)] = master
	c.mu.Unlock()
	return master, nil
}

func fileKey(master, fileSalt []byte) ([]byte, error) {
	return fileKeyWithInfo(master, fileSalt, fileKeyInfo)
}

func fileKeyV5(master, fileSalt []byte) ([]byte, error) {
	return fileKeyWithInfo(master, fileSalt, fileKeyInfoV5)
}

func fileKeyWithInfo(master, fileSalt []byte, info string) ([]byte, error) {
	out := make([]byte, 32)
	if _, err := io.ReadFull(hkdf.New(sha256.New, master, fileSalt, []byte(info)), out); err != nil {
		return nil, err
	}
	return out, nil
}

// FileAEAD builds the chunk cipher for a file whose leading bytes are header.
// v5 files use the active master key (supports instant passphrase rotation);
// v4 files reuse the cached master key from their embedded wrap header;
// legacy v1-v3 files derive from the passphrase.
func (c *Cipher) FileAEAD(header []byte) (cipher.AEAD, HeaderInfo, error) {
	hi, err := ParseHeader(headerPrefix(header))
	if err != nil {
		return nil, HeaderInfo{}, err
	}
	var key []byte
	switch hi.Version {
	case 5:
		c.mu.Lock()
		master := c.activeMaster
		c.mu.Unlock()
		if len(master) != 32 {
			return nil, HeaderInfo{}, fmt.Errorf("%w: master key not initialized", ErrAuthFailed)
		}
		key, err = fileKeyV5(master, hi.FileSalt)
	case 4:
		var master []byte
		master, err = c.masterFor(header[:WrapHeaderSize])
		if err == nil {
			key, err = fileKey(master, hi.FileSalt)
		}
	default:
		c.mu.Lock()
		pass := c.passphrase
		c.mu.Unlock()
		key, err = deriveKey(pass, hi)
	}
	if err != nil {
		return nil, HeaderInfo{}, err
	}
	block, err := aes.NewCipher(key)
	if err != nil {
		return nil, HeaderInfo{}, err
	}
	aead, err := cipher.NewGCM(block)
	if err != nil {
		return nil, HeaderInfo{}, err
	}
	return aead, hi, nil
}

// EncryptedSize returns the exact encoded length of a plaintext file in the v5 format.
func (c *Cipher) EncryptedSize(plainSize int64) int64 {
	return encryptedSizeFor(plainSize, HeaderSizeV5)
}

func encryptChunksWithHeader(dst io.Writer, src io.Reader, aead cipher.AEAD, version int, header []byte) (plainSize int64, encSize int64, err error) {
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
			ct := aead.Seal(nil, nonce, buf[:nr], chunkAAD(version, chunkIdx))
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

// EncryptStream encrypts src into dst using the v5 format (24-byte header, active master key,
// supports instant passphrase rotation without re-uploading files).
func (c *Cipher) EncryptStream(dst io.Writer, src io.Reader) (plainSize int64, encSize int64, err error) {
	c.mu.Lock()
	master := append([]byte(nil), c.activeMaster...)
	c.mu.Unlock()
	if len(master) != 32 {
		return 0, 0, errors.New("master key not initialized")
	}

	fileSalt := make([]byte, SaltSize)
	if _, err := io.ReadFull(rand.Reader, fileSalt); err != nil {
		return 0, 0, fmt.Errorf("generate file salt: %w", err)
	}
	key, err := fileKeyV5(master, fileSalt)
	if err != nil {
		return 0, 0, err
	}
	block, err := aes.NewCipher(key)
	if err != nil {
		return 0, 0, err
	}
	aead, err := cipher.NewGCM(block)
	if err != nil {
		return 0, 0, err
	}

	header := make([]byte, 0, HeaderSizeV5)
	header = append(header, MagicV5...)
	header = append(header, fileSalt...)
	return encryptChunksWithHeader(dst, src, aead, 5, header)
}

// EncryptStreamV4 encrypts src into dst using the self-contained v4 format (embeds the
// 96-byte wrap header). Used for metadata snapshots so a fresh device can decrypt them
// with only the passphrase.
func (c *Cipher) EncryptStreamV4(dst io.Writer, src io.Reader) (plainSize int64, encSize int64, err error) {
	c.mu.Lock()
	wrap := append([]byte(nil), c.current...)
	master := append([]byte(nil), c.activeMaster...)
	c.mu.Unlock()

	fileSalt := make([]byte, SaltSize)
	if _, err := io.ReadFull(rand.Reader, fileSalt); err != nil {
		return 0, 0, fmt.Errorf("generate file salt: %w", err)
	}
	key, err := fileKey(master, fileSalt)
	if err != nil {
		return 0, 0, err
	}
	block, err := aes.NewCipher(key)
	if err != nil {
		return 0, 0, err
	}
	aead, err := cipher.NewGCM(block)
	if err != nil {
		return 0, 0, err
	}
	return encryptChunksWithHeader(dst, src, aead, 4, append(wrap, fileSalt...))
}

// EncryptBytes encrypts an in-memory buffer in the v5 format.
func (c *Cipher) EncryptBytes(plain []byte) ([]byte, error) {
	var buf bytes.Buffer
	if _, _, err := c.EncryptStream(&buf, bytes.NewReader(plain)); err != nil {
		return nil, err
	}
	return buf.Bytes(), nil
}

// EncryptSelfContainedBytes encrypts an in-memory buffer in the self-contained v4 format
// (embedding the current wrap header). Used for metadata.json and Telegram metadata backups.
func (c *Cipher) EncryptSelfContainedBytes(plain []byte) ([]byte, error) {
	var buf bytes.Buffer
	if _, _, err := c.EncryptStreamV4(&buf, bytes.NewReader(plain)); err != nil {
		return nil, err
	}
	return buf.Bytes(), nil
}

// DecryptBytes decrypts an in-memory buffer in any supported format (v1-v4).
func (c *Cipher) DecryptBytes(data []byte) ([]byte, error) {
	if !IsEncryptedHeader(data) {
		return nil, ErrBadMagic
	}
	aead, hi, err := c.FileAEAD(data)
	if err != nil {
		return nil, err
	}
	return decryptChunks(aead, hi, data)
}
