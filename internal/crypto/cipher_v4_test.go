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

func TestCipherV4RoundTripAndRandomAccess(t *testing.T) {
	c := mustCipher(t, "correct horse", Params{})
	plain := make([]byte, 2*PlainChunkSize+12345)
	for i := range plain {
		plain[i] = byte(i * 7)
	}
	var buf bytes.Buffer
	pSize, eSize, err := c.EncryptStreamV4(&buf, bytes.NewReader(plain))
	if err != nil {
		t.Fatalf("EncryptStream: %v", err)
	}
	if pSize != int64(len(plain)) || eSize != encryptedSizeFor(pSize, HeaderSizeV4) || int64(buf.Len()) != eSize {
		t.Fatalf("sizes: plain=%d enc=%d len=%d want=%d", pSize, eSize, buf.Len(), encryptedSizeFor(pSize, HeaderSizeV4))
	}
	enc := buf.Bytes()
	if string(enc[:8]) != MagicV4 {
		t.Fatalf("expected TGWDENC4 header, got %q", enc[:8])
	}
	hi, err := ParseHeader(enc[:HeaderSizeV4])
	if err != nil || hi.Version != 4 || hi.HeaderSize != HeaderSizeV4 || len(hi.FileSalt) != SaltSize {
		t.Fatalf("unexpected v4 header: %+v err=%v", hi, err)
	}
	if hi.KDFTime != Argon2Time || hi.KDFMemKB != Argon2MemoryKB || hi.KDFThreads != Argon2Threads {
		t.Fatalf("embedded params mismatch: %+v", hi)
	}

	// Random access to the last (partial) chunk through FileAEAD.
	aead, hi2, err := c.FileAEAD(enc)
	if err != nil {
		t.Fatalf("FileAEAD: %v", err)
	}
	off, length, plainLen := ChunkRangeFor(2, pSize, HeaderSizeV4)
	chunk, err := DecryptChunkWithAEAD(aead, hi2.Version, 2, enc[off:off+length])
	if err != nil || int64(len(chunk)) != plainLen || !bytes.Equal(chunk, plain[2*PlainChunkSize:]) {
		t.Fatalf("random-access chunk mismatch: err=%v len=%d", err, len(chunk))
	}

	got, err := c.DecryptBytes(enc)
	if err != nil || !bytes.Equal(got, plain) {
		t.Fatalf("DecryptBytes mismatch: %v", err)
	}

	// Tampering must be detected.
	enc[HeaderSizeV4+100] ^= 0x01
	if _, err := c.DecryptBytes(enc); err == nil {
		t.Fatalf("expected authentication failure after tampering")
	}
}

func TestCipherSharesWrapAndKeepsFilesSelfContained(t *testing.T) {
	c := mustCipher(t, "pass", Params{})
	a, err := c.EncryptSelfContainedBytes([]byte("file one"))
	if err != nil {
		t.Fatal(err)
	}
	b, err := c.EncryptSelfContainedBytes([]byte("file two"))
	if err != nil {
		t.Fatal(err)
	}
	// Same wrapped master key in both files, different per-file salts.
	if !bytes.Equal(a[:WrapHeaderSize], b[:WrapHeaderSize]) {
		t.Fatalf("files written by one cipher must share the wrap header")
	}
	if bytes.Equal(a[WrapHeaderSize:HeaderSizeV4], b[WrapHeaderSize:HeaderSizeV4]) {
		t.Fatalf("per-file salts must differ")
	}

	// A fresh process with the same passphrase but its own random master key can still
	// read the files: every header carries the wrapped master key it needs.
	other := mustCipher(t, "pass", Params{})
	for _, blob := range [][]byte{a, b} {
		got, err := other.DecryptBytes(blob)
		if err != nil {
			t.Fatalf("other cipher decrypt: %v", err)
		}
		_ = got
	}
	if other.WrapHeader() == c.WrapHeader() {
		t.Fatalf("independent ciphers must not share a master key by accident")
	}

	// Persisting the wrap header keeps ONE master key across restarts.
	restarted := mustCipher(t, "pass", Params{})
	if persist, err := restarted.AdoptWrap(c.WrapHeader()); err != nil || persist != "" {
		t.Fatalf("AdoptWrap: persist=%q err=%v", persist, err)
	}
	if restarted.WrapHeader() != c.WrapHeader() {
		t.Fatalf("AdoptWrap must make the stored header current")
	}
	if _, err := restarted.EncryptBytes([]byte("x")); err != nil {
		t.Fatal(err)
	}
}

func TestCipherAdoptWrapWrongPassphraseAndParamChange(t *testing.T) {
	c := mustCipher(t, "right", Params{})
	file, err := c.EncryptSelfContainedBytes([]byte("payload"))
	if err != nil {
		t.Fatal(err)
	}

	wrong := mustCipher(t, "wrong", Params{})
	if _, err := wrong.AdoptWrap(c.WrapHeader()); err == nil {
		t.Fatalf("expected error adopting a wrap header with the wrong passphrase")
	}
	if _, err := wrong.DecryptBytes(file); err == nil {
		t.Fatalf("expected decryption failure with the wrong passphrase")
	}

	// Raising the configured memory cost re-wraps the same master key for new files
	// while files written before the change stay readable.
	upgraded := mustCipher(t, "right", Params{Time: 3, MemKB: 64 * 1024, Threads: 4})
	persist, err := upgraded.AdoptWrap(c.WrapHeader())
	if err != nil || persist == "" {
		t.Fatalf("AdoptWrap with new params: persist=%q err=%v", persist, err)
	}
	fresh, err := upgraded.EncryptSelfContainedBytes([]byte("after upgrade"))
	if err != nil {
		t.Fatal(err)
	}
	hi, _ := ParseHeader(fresh[:HeaderSizeV4])
	if hi.KDFTime != 3 || hi.KDFMemKB != 64*1024 || hi.KDFThreads != 4 {
		t.Fatalf("new files must carry the configured params: %+v", hi)
	}
	if _, err := upgraded.DecryptBytes(file); err != nil {
		t.Fatalf("old file must stay readable after parameter change: %v", err)
	}
}

func TestCipherReadsLegacyFormats(t *testing.T) {
	pass := "legacy-pass"
	c := mustCipher(t, pass, Params{})

	var v3 bytes.Buffer
	if _, _, err := EncryptStream(&v3, bytes.NewReader([]byte("v3 data")), pass); err != nil {
		t.Fatal(err)
	}
	for name, blob := range map[string][]byte{
		"v1": buildLegacy(t, 1, pass, []byte("v1 data")),
		"v2": buildLegacy(t, 2, pass, []byte("v2 data")),
		"v3": v3.Bytes(),
	} {
		want := map[string]string{"v1": "v1 data", "v2": "v2 data", "v3": "v3 data"}[name]
		got, err := c.DecryptBytes(blob)
		if err != nil || string(got) != want {
			t.Fatalf("legacy %s: got %q err=%v", name, got, err)
		}
	}
	if _, err := c.DecryptBytes([]byte("not encrypted at all")); err == nil {
		t.Fatalf("expected error for plaintext input")
	}
}

func TestParamsNormalized(t *testing.T) {
	d := DefaultParams()
	got := Params{}.Normalized()
	if got != d {
		t.Fatalf("zero params must become defaults: %+v", got)
	}
	got = Params{Time: 1000, MemKB: 1, Threads: 200}.Normalized()
	if got.Time != maxArgon2Time || got.MemKB != minArgon2MemKB || got.Threads != maxArgon2Thr {
		t.Fatalf("params must be clamped: %+v", got)
	}
}

func TestCipherV5AndInstantPassphraseRotation(t *testing.T) {
	c := mustCipher(t, "old-secret-pass", Params{Time: 1, MemKB: 8 * 1024, Threads: 1})

	// Encrypt multi-chunk file in v5 format.
	plain := make([]byte, PlainChunkSize+4321)
	for i := range plain {
		plain[i] = byte((i*13 + 7) & 0xff)
	}
	var buf bytes.Buffer
	pSize, eSize, err := c.EncryptStream(&buf, bytes.NewReader(plain))
	if err != nil {
		t.Fatalf("EncryptStream v5: %v", err)
	}
	if pSize != int64(len(plain)) || eSize != c.EncryptedSize(pSize) || int64(buf.Len()) != eSize {
		t.Fatalf("v5 sizes mismatch: plain=%d enc=%d buf=%d want=%d", pSize, eSize, buf.Len(), c.EncryptedSize(pSize))
	}
	encV5 := buf.Bytes()
	if string(encV5[:8]) != MagicV5 {
		t.Fatalf("expected TGWDENC5 header, got %q", encV5[:8])
	}
	hi, err := ParseHeader(encV5[:HeaderSizeV5])
	if err != nil || hi.Version != 5 || hi.HeaderSize != HeaderSizeV5 || len(hi.FileSalt) != SaltSize {
		t.Fatalf("unexpected v5 header: %+v err=%v", hi, err)
	}

	// Rotate passphrase without touching encV5 bytes!
	newWrap, err := c.ChangePassphrase("brand-new-passphrase", Params{Time: 1, MemKB: 8 * 1024, Threads: 1})
	if err != nil || newWrap == "" {
		t.Fatalf("ChangePassphrase: wrap=%q err=%v", newWrap, err)
	}

	// Old passphrase can no longer open the new wrap header.
	oldCiph := mustCipher(t, "old-secret-pass", Params{Time: 1, MemKB: 8 * 1024, Threads: 1})
	if _, err := oldCiph.AdoptWrap(newWrap); err == nil {
		t.Fatalf("expected old passphrase to fail adopting rotated wrap header")
	}

	// Fresh process with ONLY the new passphrase + newWrap decrypts the old TGWDENC5 file!
	newCiph := mustCipher(t, "brand-new-passphrase", Params{Time: 1, MemKB: 8 * 1024, Threads: 1})
	if _, err := newCiph.AdoptWrap(newWrap); err != nil {
		t.Fatalf("AdoptWrap with new passphrase: %v", err)
	}
	got, err := newCiph.DecryptBytes(encV5)
	if err != nil || !bytes.Equal(got, plain) {
		t.Fatalf("decrypt old TGWDENC5 file after rotation failed: err=%v len=%d", err, len(got))
	}

	// Random access to chunk 1 after rotation.
	aead, hi2, err := newCiph.FileAEAD(encV5)
	if err != nil {
		t.Fatalf("FileAEAD v5: %v", err)
	}
	off, length, plainLen := ChunkRangeFor(1, pSize, HeaderSizeV5)
	chunk, err := DecryptChunkWithAEAD(aead, hi2.Version, 1, encV5[off:off+length])
	if err != nil || int64(len(chunk)) != plainLen || !bytes.Equal(chunk, plain[PlainChunkSize:]) {
		t.Fatalf("v5 random-access chunk mismatch: err=%v len=%d", err, len(chunk))
	}

	// Tampering detection on v5.
	encV5[HeaderSizeV5+50] ^= 0x80
	if _, err := newCiph.DecryptBytes(encV5); err == nil {
		t.Fatalf("expected auth error on tampered v5 ciphertext")
	}
}
