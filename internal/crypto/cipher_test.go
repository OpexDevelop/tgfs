package crypto

import (
	"bytes"
	"crypto/rand"
	"encoding/binary"
	"testing"
)

func TestEncryptDecryptV3RoundTripAndRandomAccess(t *testing.T) {
	plain := make([]byte, 2*PlainChunkSize+12345)
	if _, err := rand.Read(plain); err != nil {
		t.Fatalf("rand.Read: %v", err)
	}

	pass := "super-secret-passphrase"
	var enc bytes.Buffer
	pSize, eSize, err := EncryptStream(&enc, bytes.NewReader(plain), pass)
	if err != nil {
		t.Fatalf("EncryptStream: %v", err)
	}
	if pSize != int64(len(plain)) {
		t.Fatalf("plain size mismatch: got %d, want %d", pSize, len(plain))
	}
	if wantEnc := EncryptedSize(pSize); eSize != wantEnc || int64(enc.Len()) != wantEnc {
		t.Fatalf("encrypted size mismatch: got %d / %d, want %d", eSize, enc.Len(), wantEnc)
	}

	encBytes := enc.Bytes()
	hi, err := ParseHeader(encBytes[:HeaderSize])
	if err != nil {
		t.Fatalf("ParseHeader: %v", err)
	}
	if hi.Version != 3 {
		t.Fatalf("expected TGWDENC3 version=3, got %d", hi.Version)
	}
	if hi.KDFTime != Argon2Time || hi.KDFMemKB != Argon2MemoryKB || hi.KDFThreads != Argon2Threads {
		t.Fatalf("embedded KDF params mismatch: %+v", hi)
	}

	aead, err := NewAEADFromHeader(pass, hi)
	if err != nil {
		t.Fatalf("NewAEADFromHeader: %v", err)
	}

	// Random-access decrypt chunk #2 (the partial trailing chunk) directly.
	off, length, plainLen := ChunkRange(2, pSize)
	gotChunk, err := DecryptChunkWithAEAD(aead, hi.Version, 2, encBytes[off:off+length])
	if err != nil {
		t.Fatalf("DecryptChunkWithAEAD(2): %v", err)
	}
	if int64(len(gotChunk)) != plainLen {
		t.Fatalf("chunk 2 length: got %d, want %d", len(gotChunk), plainLen)
	}
	wantChunk := plain[2*PlainChunkSize:]
	if !bytes.Equal(gotChunk, wantChunk) {
		t.Fatalf("chunk 2 plaintext mismatch")
	}

	// Full DecryptAll check.
	allPlain, err := DecryptAll(encBytes, pass)
	if err != nil {
		t.Fatalf("DecryptAll: %v", err)
	}
	if !bytes.Equal(allPlain, plain) {
		t.Fatalf("DecryptAll mismatch")
	}

	// Wrong passphrase must fail authentication.
	if _, err := DecryptAll(encBytes, "wrong-pass"); err == nil {
		t.Fatalf("expected authentication error with wrong passphrase")
	}

	// Corrupt a byte in the middle chunk: must fail, not return garbage.
	encBytes[len(encBytes)/2] ^= 0xff
	if _, err := DecryptAll(encBytes, pass); err == nil {
		t.Fatalf("expected authentication error with corrupted ciphertext")
	}
}

// buildLegacy encrypts a small buffer in the v1 or v2 on-disk format (header + single chunk).
func buildLegacy(t *testing.T, version int, pass string, plain []byte) []byte {
	t.Helper()
	salt := make([]byte, SaltSize)
	for i := range salt {
		salt[i] = byte(i + 1)
	}
	aead, err := NewAEADForVersion(pass, version, salt)
	if err != nil {
		t.Fatalf("NewAEADForVersion(v%d): %v", version, err)
	}
	var enc bytes.Buffer
	magic := MagicV1
	if version == 2 {
		magic = MagicV2
	}
	enc.WriteString(magic)
	enc.Write(salt)
	nonce := make([]byte, NonceSize)
	ct := aead.Seal(nil, nonce, plain, chunkAAD(version, 0))
	enc.Write(nonce)
	enc.Write(ct)
	return enc.Bytes()
}

func TestDecryptLegacyV1V2Compatibility(t *testing.T) {
	pass := "legacy-pass"
	plain := []byte("hello from legacy TGWDENC1")

	// v1 (PBKDF2) file.
	encV1 := buildLegacy(t, 1, pass, plain)
	got, err := DecryptAll(encV1, pass)
	if err != nil {
		t.Fatalf("DecryptAll(v1): %v", err)
	}
	if !bytes.Equal(got, plain) {
		t.Fatalf("v1 plaintext mismatch: got %q, want %q", got, plain)
	}

	// v2 (Argon2id, hardcoded params) file.
	encV2 := buildLegacy(t, 2, pass, plain)
	got, err = DecryptAll(encV2, pass)
	if err != nil {
		t.Fatalf("DecryptAll(v2): %v", err)
	}
	if !bytes.Equal(got, plain) {
		t.Fatalf("v2 plaintext mismatch: got %q, want %q", got, plain)
	}

	// Legacy random access offsets use the 24-byte header.
	off, length, plainLen := LegacyChunkRange(0, int64(len(plain)))
	if off != int64(HeaderSizeLegacy) || length != int64(len(plain))+FrameOverhead || plainLen != int64(len(plain)) {
		t.Fatalf("unexpected legacy chunk range: off=%d len=%d plain=%d", off, length, plainLen)
	}
}

func TestParseHeaderV3Params(t *testing.T) {
	hdr := make([]byte, HeaderSize)
	copy(hdr[:8], MagicV3)
	for i := range hdr[8:24] {
		hdr[8+i] = byte(i)
	}
	binary.BigEndian.PutUint32(hdr[24:28], 3)
	binary.BigEndian.PutUint32(hdr[28:32], 64*1024)
	hdr[32] = 4

	hi, err := ParseHeader(hdr)
	if err != nil {
		t.Fatalf("ParseHeader: %v", err)
	}
	if hi.KDFTime != 3 || hi.KDFMemKB != 64*1024 || hi.KDFThreads != 4 || hi.HeaderSize != HeaderSize {
		t.Fatalf("unexpected parsed header: %+v", hi)
	}

	// Truncated v3 header must fail.
	if _, err := ParseHeader(hdr[:HeaderSizeLegacy]); err == nil {
		t.Fatalf("expected error on truncated v3 header")
	}
}

func TestEncryptedSizeEmptyFile(t *testing.T) {
	var enc bytes.Buffer
	pSize, eSize, err := EncryptStream(&enc, bytes.NewReader(nil), "pass")
	if err != nil {
		t.Fatalf("EncryptStream empty: %v", err)
	}
	if pSize != 0 || eSize != HeaderSize || EncryptedSize(0) != HeaderSize {
		t.Fatalf("unexpected empty sizes: p=%d e=%d calc=%d", pSize, eSize, EncryptedSize(0))
	}
	if LegacyEncryptedSize(0) != HeaderSizeLegacy {
		t.Fatalf("unexpected legacy empty size: %d", LegacyEncryptedSize(0))
	}
}
