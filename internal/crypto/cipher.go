package crypto

import (
	"bytes"
	"crypto/aes"
	"crypto/cipher"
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
	// MagicData identifies rotatable envelope-encrypted data files (24-byte header:
	// magic(8) + fileSalt(16)). The wrapped master key lives in vault.header / metadata.json,
	// enabling instant passphrase rotation without re-uploading any files.
	MagicData = "TGFSENC1"
	// MagicWrap identifies a 96-byte Argon2id+AES-256-GCM wrapped master key header,
	// also used as the prefix of self-contained encrypted metadata snapshots
	// (96-byte wrap header + 16-byte fileSalt = 112 bytes).
	MagicWrap = "TGFSWRP1"

	// SaltSize is the length of KDF and per-file HKDF salts.
	SaltSize = 16
	// NonceSize is the standard AES-GCM nonce size.
	NonceSize = 12
	// TagSize is the standard AES-GCM authentication tag size.
	TagSize = 16
	// PlainChunkSize is the plaintext size per chunk (1 MiB).
	// Fixed-size chunks allow O(1) random-access / Range reads on encrypted files.
	PlainChunkSize = 1024 * 1024
	// HeaderSizeData is the data file header size: magic(8) + fileSalt(16).
	HeaderSizeData = 8 + SaltSize
	// WrapHeaderSize is the size of the wrapped master key header:
	// magic(8) + kdfSalt(16) + kdfParams(12) + wrapNonce(12) + wrappedMasterKey(48).
	WrapHeaderSize = 8 + SaltSize + 12 + NonceSize + 32 + TagSize
	// HeaderSizeSelfContained is the full self-contained header: wrap header + fileSalt(16).
	HeaderSizeSelfContained = WrapHeaderSize + SaltSize
	// MaxHeaderSize is the largest header size; read this many bytes to detect either format.
	MaxHeaderSize = HeaderSizeSelfContained
	// FrameOverhead is nonce + tag added to each chunk.
	FrameOverhead = NonceSize + TagSize
	// FullEncChunkSize is the exact encoded size of a full 1 MiB plaintext chunk.
	FullEncChunkSize = PlainChunkSize + FrameOverhead

	// Argon2Time is the default Argon2id pass count.
	Argon2Time uint32 = 2
	// Argon2MemoryKB is the default Argon2id memory cost (32 MiB).
	Argon2MemoryKB uint32 = 32 * 1024
	// Argon2Threads is the default Argon2id parallelism.
	Argon2Threads uint8 = 2

	minArgon2MemKB = 8 * 1024
	maxArgon2MemKB = 4 * 1024 * 1024 // 4 GiB
	maxArgon2Time  = 64
	maxArgon2Thr   = 64

	wrapAAD     = "tgfs-key-wrap-v1"
	fileKeyInfo = "tgfs-file-key-v1"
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
	// ErrBadMagic indicates the stream is not in a recognized tgfs encrypted format.
	ErrBadMagic = errors.New("invalid encrypted file header")
	// ErrAuthFailed indicates a wrong key or corrupted ciphertext.
	ErrAuthFailed = errors.New("decryption authentication failed")
)

// HeaderInfo describes a parsed tgfs encrypted header.
type HeaderInfo struct {
	SelfContained bool   // true for TGFSWRP1 (embedded wrap header), false for TGFSENC1
	FileSalt      []byte // HKDF salt deriving this file's key from the master key
	KDFTime       uint32
	KDFMemKB      uint32
	KDFThreads    uint8
	HeaderSize    int
}

// IsEncryptedHeader returns true if data starts with a recognized tgfs encryption header.
func IsEncryptedHeader(data []byte) bool {
	if len(data) < HeaderSizeData {
		return false
	}
	switch string(data[:8]) {
	case MagicData, MagicWrap:
		return true
	}
	return false
}

// ParseHeader validates a TGFSENC1 or TGFSWRP1 header and returns its metadata.
func ParseHeader(header []byte) (HeaderInfo, error) {
	if len(header) < HeaderSizeData {
		return HeaderInfo{}, ErrBadMagic
	}
	switch string(header[:8]) {
	case MagicData:
		return HeaderInfo{
			SelfContained: false,
			FileSalt:      append([]byte(nil), header[8:HeaderSizeData]...),
			HeaderSize:    HeaderSizeData,
		}, nil
	case MagicWrap:
		if len(header) < HeaderSizeSelfContained {
			return HeaderInfo{}, ErrBadMagic
		}
		return HeaderInfo{
			SelfContained: true,
			KDFTime:       binary.BigEndian.Uint32(header[24:28]),
			KDFMemKB:      binary.BigEndian.Uint32(header[28:32]),
			KDFThreads:    header[32],
			FileSalt:      append([]byte(nil), header[WrapHeaderSize:HeaderSizeSelfContained]...),
			HeaderSize:    HeaderSizeSelfContained,
		}, nil
	default:
		return HeaderInfo{}, ErrBadMagic
	}
}

func encryptedSizeFor(plainSize int64, headerSize int) int64 {
	if plainSize <= 0 {
		return int64(headerSize)
	}
	fullChunks := plainSize / PlainChunkSize
	rem := plainSize % PlainChunkSize
	total := int64(headerSize) + fullChunks*FullEncChunkSize
	if rem > 0 {
		total += rem + FrameOverhead
	}
	return total
}

// ChunkRangeFor returns the encrypted byte offset, encrypted byte length, and plaintext length
// of chunkIdx in an encrypted file whose header is headerSize bytes long.
func ChunkRangeFor(chunkIdx int64, plainSize int64, headerSize int) (encOffset int64, encLen int64, plainLen int64) {
	plainStart := chunkIdx * PlainChunkSize
	if plainStart >= plainSize {
		return int64(headerSize), 0, 0
	}
	plainLen = PlainChunkSize
	if plainSize-plainStart < plainLen {
		plainLen = plainSize - plainStart
	}
	encOffset = int64(headerSize) + chunkIdx*FullEncChunkSize
	encLen = plainLen + FrameOverhead
	return encOffset, encLen, plainLen
}

func chunkAAD(selfContained bool, chunkIdx uint64) []byte {
	magic := MagicData
	if selfContained {
		magic = MagicWrap
	}
	var aad [16]byte
	copy(aad[:8], magic)
	binary.BigEndian.PutUint64(aad[8:], chunkIdx)
	return aad[:]
}

// DecryptChunkWithAEAD decrypts a single framed chunk using a pre-derived AEAD.
func DecryptChunkWithAEAD(aead cipher.AEAD, selfContained bool, chunkIdx uint64, framed []byte) ([]byte, error) {
	if len(framed) < FrameOverhead {
		return nil, ErrAuthFailed
	}
	plain, err := aead.Open(nil, framed[:NonceSize], framed[NonceSize:], chunkAAD(selfContained, chunkIdx))
	if err != nil {
		return nil, ErrAuthFailed
	}
	return plain, nil
}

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
		chunk, cerr := DecryptChunkWithAEAD(aead, hi.SelfContained, chunkIdx, data[off:end])
		if cerr != nil {
			return nil, fmt.Errorf("chunk %d: %w", chunkIdx, cerr)
		}
		plain.Write(chunk)
		off = end
		chunkIdx++
	}
	return plain.Bytes(), nil
}

// Cipher is a process-wide envelope encryption context:
//
//	passphrase --Argon2id--> KEK --unwraps--> 32-byte master key (stored in vault.header / metadata.json)
//	master key + per-file random salt --HKDF-SHA256--> file key --AES-256-GCM--> 1 MiB chunks
//
// Data files use the compact 24-byte TGFSENC1 header, so ChangePassphrase only re-wraps the
// master key without touching or re-uploading any stored data files.
type Cipher struct {
	mu           sync.Mutex
	passphrase   string
	params       Params
	masters      map[string][]byte // wrap header (96 bytes) -> 32-byte master key
	current      []byte            // current 96-byte wrap header
	activeMaster []byte            // active 32-byte master key
}

// NewCipher creates a fresh random master key wrapped with the passphrase-derived key.
func NewCipher(passphrase string, p Params) (*Cipher, error) {
	if passphrase == "" {
		return nil, errors.New("encryption passphrase is empty")
	}
	c := &Cipher{
		passphrase: passphrase,
		params:     p.Normalized(),
		masters:    make(map[string][]byte),
	}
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
	hdr = append(hdr, MagicWrap...)
	hdr = append(hdr, salt...)
	hdr = binary.BigEndian.AppendUint32(hdr, p.Time)
	hdr = binary.BigEndian.AppendUint32(hdr, p.MemKB)
	hdr = append(hdr, p.Threads, 0, 0, 0)
	hdr = append(hdr, nonce...)
	hdr = append(hdr, wrapped...)
	return hdr, nil
}

// Params returns the Argon2id parameters in effect.
func (c *Cipher) Params() Params {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.params
}

// WrapHeader returns the base64 wrap header (persisted in vault.header and metadata.json).
func (c *Cipher) WrapHeader() string {
	c.mu.Lock()
	defer c.mu.Unlock()
	return base64.StdEncoding.EncodeToString(c.current)
}

// AdoptWrap restores a persisted wrap header, verifying that the passphrase can unwrap it.
// Returns a non-empty base64 string when the master key was re-wrapped under updated Argon2id params.
func (c *Cipher) AdoptWrap(b64 string) (persist string, err error) {
	raw, derr := base64.StdEncoding.DecodeString(b64)
	if derr != nil || len(raw) != WrapHeaderSize || string(raw[:8]) != MagicWrap {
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
	pass := c.passphrase
	c.mu.Unlock()

	sameParams := binary.BigEndian.Uint32(raw[24:28]) == p.Time &&
		binary.BigEndian.Uint32(raw[28:32]) == p.MemKB && raw[32] == p.Threads
	if sameParams {
		return "", nil
	}
	rewrapped, err := buildWrapWith(master, pass, p)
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

// ChangePassphrase re-wraps the active master key under newPassphrase (and optional newParams;
// zero keeps current params) without re-encrypting any stored data files.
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

func (c *Cipher) masterFor(wrap []byte) ([]byte, error) {
	c.mu.Lock()
	master := c.masters[string(wrap)]
	pass := c.passphrase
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

func deriveFileKey(master, fileSalt []byte) ([]byte, error) {
	out := make([]byte, 32)
	if _, err := io.ReadFull(hkdf.New(sha256.New, master, fileSalt, []byte(fileKeyInfo)), out); err != nil {
		return nil, err
	}
	return out, nil
}

// FileAEAD builds the chunk AEAD cipher for a file whose leading bytes are header.
func (c *Cipher) FileAEAD(header []byte) (cipher.AEAD, HeaderInfo, error) {
	hi, err := ParseHeader(headerPrefix(header))
	if err != nil {
		return nil, HeaderInfo{}, err
	}
	var master []byte
	if hi.SelfContained {
		master, err = c.masterFor(header[:WrapHeaderSize])
	} else {
		c.mu.Lock()
		master = c.activeMaster
		c.mu.Unlock()
		if len(master) != 32 {
			err = fmt.Errorf("%w: master key not initialized", ErrAuthFailed)
		}
	}
	if err != nil {
		return nil, HeaderInfo{}, err
	}
	key, err := deriveFileKey(master, hi.FileSalt)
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

// EncryptedSize returns the exact encoded length of a plaintext file in the TGFSENC1 format.
func (c *Cipher) EncryptedSize(plainSize int64) int64 {
	return encryptedSizeFor(plainSize, HeaderSizeData)
}

func encryptChunksWithHeader(dst io.Writer, src io.Reader, aead cipher.AEAD, selfContained bool, header []byte) (plainSize int64, encSize int64, err error) {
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
			ct := aead.Seal(nil, nonce, buf[:nr], chunkAAD(selfContained, chunkIdx))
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

// EncryptStream encrypts src into dst using the compact TGFSENC1 format (24-byte header).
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
	key, err := deriveFileKey(master, fileSalt)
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

	header := make([]byte, 0, HeaderSizeData)
	header = append(header, MagicData...)
	header = append(header, fileSalt...)
	return encryptChunksWithHeader(dst, src, aead, false, header)
}

// EncryptBytes encrypts an in-memory buffer in the compact TGFSENC1 format.
func (c *Cipher) EncryptBytes(plain []byte) ([]byte, error) {
	var buf bytes.Buffer
	if _, _, err := c.EncryptStream(&buf, bytes.NewReader(plain)); err != nil {
		return nil, err
	}
	return buf.Bytes(), nil
}

// EncryptSelfContainedBytes encrypts an in-memory buffer in the self-contained TGFSWRP1
// format (embedding the 96-byte wrap header). Used for metadata.json and Telegram backups
// so a fresh device can decrypt them with only the current passphrase.
func (c *Cipher) EncryptSelfContainedBytes(plain []byte) ([]byte, error) {
	c.mu.Lock()
	wrap := append([]byte(nil), c.current...)
	master := append([]byte(nil), c.activeMaster...)
	c.mu.Unlock()

	fileSalt := make([]byte, SaltSize)
	if _, err := io.ReadFull(rand.Reader, fileSalt); err != nil {
		return nil, fmt.Errorf("generate file salt: %w", err)
	}
	key, err := deriveFileKey(master, fileSalt)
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

	var buf bytes.Buffer
	if _, _, err := encryptChunksWithHeader(&buf, bytes.NewReader(plain), aead, true, append(wrap, fileSalt...)); err != nil {
		return nil, err
	}
	return buf.Bytes(), nil
}

// DecryptBytes decrypts an in-memory buffer in TGFSENC1 or TGFSWRP1 format.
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
