package crypto

import (
	"bytes"
	"testing"
)

func mustCipher(t *testing.T, pass string, p Params) *Cipher {
	t.Helper()
	c, err := NewCipher(pass, p)
	if err != nil {
		t.Fatalf("NewCipher: %v", err)
	}
	return c
}

func TestCipherRoundTripRandomAccessAndTamper(t *testing.T) {
	fast := Params{Time: 1, MemKB: 8 * 1024, Threads: 1}
	c := mustCipher(t, "correct horse", fast)

	plain := make([]byte, 2*PlainChunkSize+12345)
	for i := range plain {
		plain[i] = byte(i * 7)
	}
	var buf bytes.Buffer
	pSize, eSize, err := c.EncryptStream(&buf, bytes.NewReader(plain))
	if err != nil {
		t.Fatalf("EncryptStream: %v", err)
	}
	if pSize != int64(len(plain)) || eSize != c.EncryptedSize(pSize) || int64(buf.Len()) != eSize {
		t.Fatalf("sizes: plain=%d enc=%d len=%d want=%d", pSize, eSize, buf.Len(), c.EncryptedSize(pSize))
	}
	enc := buf.Bytes()
	if string(enc[:8]) != MagicData {
		t.Fatalf("expected %s header, got %q", MagicData, enc[:8])
	}
	hi, err := ParseHeader(enc[:HeaderSizeData])
	if err != nil || hi.SelfContained || hi.HeaderSize != HeaderSizeData || len(hi.FileSalt) != SaltSize {
		t.Fatalf("unexpected header: %+v err=%v", hi, err)
	}

	// Random access to the last partial chunk.
	aead, hi2, err := c.FileAEAD(enc)
	if err != nil {
		t.Fatalf("FileAEAD: %v", err)
	}
	off, length, plainLen := ChunkRangeFor(2, pSize, hi2.HeaderSize)
	chunk, err := DecryptChunkWithAEAD(aead, hi2.SelfContained, 2, enc[off:off+length])
	if err != nil || int64(len(chunk)) != plainLen || !bytes.Equal(chunk, plain[2*PlainChunkSize:]) {
		t.Fatalf("random-access chunk mismatch: err=%v len=%d", err, len(chunk))
	}

	got, err := c.DecryptBytes(enc)
	if err != nil || !bytes.Equal(got, plain) {
		t.Fatalf("DecryptBytes mismatch: %v", err)
	}

	// Tampering must be detected.
	enc[HeaderSizeData+100] ^= 0x01
	if _, err := c.DecryptBytes(enc); err == nil {
		t.Fatalf("expected authentication failure after tampering")
	}

	// Empty payload round-trip.
	emptyEnc, err := c.EncryptBytes(nil)
	if err != nil || int64(len(emptyEnc)) != c.EncryptedSize(0) {
		t.Fatalf("empty encrypt: len=%d want=%d err=%v", len(emptyEnc), c.EncryptedSize(0), err)
	}
	emptyDec, err := c.DecryptBytes(emptyEnc)
	if err != nil || len(emptyDec) != 0 {
		t.Fatalf("empty decrypt: len=%d err=%v", len(emptyDec), err)
	}
}

func TestCipherSelfContainedMetadataAndAdoptWrap(t *testing.T) {
	fast := Params{Time: 1, MemKB: 8 * 1024, Threads: 1}
	c := mustCipher(t, "pass", fast)

	metaBlob, err := c.EncryptSelfContainedBytes([]byte("metadata payload"))
	if err != nil {
		t.Fatal(err)
	}
	if string(metaBlob[:8]) != MagicWrap {
		t.Fatalf("expected %s header, got %q", MagicWrap, metaBlob[:8])
	}

	// A fresh process with only the passphrase can decrypt self-contained metadata.
	fresh := mustCipher(t, "pass", fast)
	got, err := fresh.DecryptBytes(metaBlob)
	if err != nil || string(got) != "metadata payload" {
		t.Fatalf("fresh decrypt self-contained: got=%q err=%v", got, err)
	}

	// Wrong passphrase fails.
	wrong := mustCipher(t, "wrong", fast)
	if _, err := wrong.DecryptBytes(metaBlob); err == nil {
		t.Fatalf("expected auth error with wrong passphrase")
	}
	if _, err := wrong.AdoptWrap(c.WrapHeader()); err == nil {
		t.Fatalf("expected AdoptWrap error with wrong passphrase")
	}

	// Raising Argon2id params re-wraps the same master key.
	upgraded := mustCipher(t, "pass", Params{Time: 2, MemKB: 16 * 1024, Threads: 2})
	persist, err := upgraded.AdoptWrap(c.WrapHeader())
	if err != nil || persist == "" {
		t.Fatalf("AdoptWrap with upgraded params: persist=%q err=%v", persist, err)
	}
}

func TestCipherInstantPassphraseRotation(t *testing.T) {
	fast := Params{Time: 1, MemKB: 8 * 1024, Threads: 1}
	c := mustCipher(t, "old-secret-pass", fast)

	plain := make([]byte, PlainChunkSize+4321)
	for i := range plain {
		plain[i] = byte((i*13 + 7) & 0xff)
	}
	enc, err := c.EncryptBytes(plain)
	if err != nil {
		t.Fatalf("EncryptBytes: %v", err)
	}

	// Rotate passphrase without touching enc bytes.
	newWrap, err := c.ChangePassphrase("brand-new-passphrase", fast)
	if err != nil || newWrap == "" {
		t.Fatalf("ChangePassphrase: wrap=%q err=%v", newWrap, err)
	}

	// Old passphrase fails.
	oldCiph := mustCipher(t, "old-secret-pass", fast)
	if _, err := oldCiph.AdoptWrap(newWrap); err == nil {
		t.Fatalf("expected old passphrase to fail after rotation")
	}

	// New passphrase unlocks the original master key and reads old data files.
	newCiph := mustCipher(t, "brand-new-passphrase", fast)
	if _, err := newCiph.AdoptWrap(newWrap); err != nil {
		t.Fatalf("AdoptWrap with new passphrase: %v", err)
	}
	got, err := newCiph.DecryptBytes(enc)
	if err != nil || !bytes.Equal(got, plain) {
		t.Fatalf("decrypt old file after rotation failed: err=%v len=%d", err, len(got))
	}
}

func TestParamsNormalized(t *testing.T) {
	if got := (Params{}).Normalized(); got != DefaultParams() {
		t.Fatalf("zero params must become defaults: %+v", got)
	}
	got := Params{Time: 1000, MemKB: 1, Threads: 200}.Normalized()
	if got.Time != maxArgon2Time || got.MemKB != minArgon2MemKB || got.Threads != maxArgon2Thr {
		t.Fatalf("params must be clamped: %+v", got)
	}
}
