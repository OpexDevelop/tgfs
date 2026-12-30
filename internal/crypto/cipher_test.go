package crypto

import (
	"bytes"
	"crypto/rand"
	"testing"
)

func TestEncryptDecryptV2RoundTripAndRandomAccess(t *testing.T) {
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
	ver, salt, err := ParseHeader(encBytes[:HeaderSize])
	if err != nil {
		t.Fatalf("ParseHeader: %v", err)
	}
	if ver != 2 {
		t.Fatalf("expected TGWDENC2 version=2, got %d", ver)
	}

	aead, err := NewAEADForVersion(pass, ver, salt)
	if err != nil {
		t.Fatalf("NewAEADForVersion: %v", err)
	}

	// Random-access decrypt chunk #2 (the partial trailing chunk) directly.
	off, length, plainLen := ChunkRange(2, pSize)
	gotChunk, err := DecryptChunkWithAEAD(aead, ver, 2, encBytes[off:off+length])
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
}

func TestDecryptLegacyV1Compatibility(t *testing.T) {
	pass := "legacy-pass"
	salt := make([]byte, SaltSize)
	for i := range salt {
		salt[i] = byte(i + 1)
	}
	aead, err := NewAEADForVersion(pass, 1, salt)
	if err != nil {
		t.Fatalf("NewAEADForVersion(v1): %v", err)
	}
	var enc bytes.Buffer
	enc.WriteString(MagicV1)
	enc.Write(salt)
	nonce := make([]byte, NonceSize)
	plain := []byte("hello from legacy TGWDENC1")
	ct := aead.Seal(nil, nonce, plain, chunkAAD(1, 0))
	enc.Write(nonce)
	enc.Write(ct)

	got, err := DecryptAll(enc.Bytes(), pass)
	if err != nil {
		t.Fatalf("DecryptAll(v1): %v", err)
	}
	if !bytes.Equal(got, plain) {
		t.Fatalf("v1 plaintext mismatch: got %q, want %q", got, plain)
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
}
