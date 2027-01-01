package vfs

import (
	"bytes"
	"context"
	"crypto/rand"
	"os"
	"path/filepath"
	"strings"
	"testing"

	tgcrypto "tgfs/internal/crypto"
)

func TestMaybeCompressZstdSmartSkipAndFallback(t *testing.T) {
	// 1. Compressible JSON/text should compress strongly (>10% saved).
	text := []byte(strings.Repeat(`{"level":"info","msg":"hello world from tgfs","ok":true}`+"\n", 200))
	comp, ok := maybeCompressZstd("app.log", text)
	if !ok {
		t.Fatalf("expected app.log to be compressed")
	}
	if len(comp) >= len(text)/4 {
		t.Fatalf("expected strong compression ratio: plain=%d comp=%d", len(text), len(comp))
	}
	got, err := decompressZstd(comp)
	if err != nil || !bytes.Equal(got, text) {
		t.Fatalf("decompressZstd mismatch: err=%v len=%d", err, len(got))
	}

	// 2. Media/archive extensions must be skipped immediately even if contents are repetitive.
	for _, name := range []string{"movie.mp4", "song.MP3", "photo.jpg", "backup.zip", "app.apk"} {
		if _, compressed := maybeCompressZstd(name, text); compressed {
			t.Fatalf("expected %s to skip zstd by extension", name)
		}
	}

	// 3. Random incompressible data with a .txt extension must auto-fallback (<10% savings).
	randomBytes := make([]byte, 64*1024)
	if _, err := rand.Read(randomBytes); err != nil {
		t.Fatal(err)
	}
	if _, compressed := maybeCompressZstd("random.txt", randomBytes); compressed {
		t.Fatalf("expected random bytes to auto-fallback to uncompressed")
	}

	// 4. Tiny payloads (< minZstdBytes) must be skipped.
	if _, compressed := maybeCompressZstd("tiny.txt", []byte("hello")); compressed {
		t.Fatalf("expected tiny file to skip zstd")
	}
}

func TestFSChangePassphraseAndVaultHeader(t *testing.T) {
	dir := t.TempDir()
	fastArgon := tgcrypto.Params{Time: 1, MemKB: 8 * 1024, Threads: 1}

	fs, err := New(nil, dir, Options{
		EncryptionKey:        "initial-pass",
		Argon2:               fastArgon,
		EncryptLocalMetadata: true,
		ZstdEnabled:          true,
	})
	if err != nil {
		t.Fatalf("New: %v", err)
	}

	// Encrypt a TGFSENC1 data blob using the initial cipher (simulating a file stored in Telegram).
	payload := []byte("super secret document stored in telegram")
	encBlob, err := fs.Cipher().EncryptBytes(payload)
	if err != nil {
		t.Fatalf("EncryptBytes: %v", err)
	}
	if string(encBlob[:8]) != tgcrypto.MagicData {
		t.Fatalf("expected TGFSENC1, got %q", encBlob[:8])
	}

	// Rotate passphrase without touching encBlob.
	if err := fs.ChangePassphrase(context.Background(), "rotated-pass-2026"); err != nil {
		t.Fatalf("ChangePassphrase: %v", err)
	}

	// vault.header must exist on disk.
	hdrRaw, err := os.ReadFile(filepath.Join(dir, "vault.header"))
	if err != nil || strings.TrimSpace(string(hdrRaw)) == "" {
		t.Fatalf("vault.header missing or empty: err=%v", err)
	}

	fs.Close()

	// Opening with the OLD passphrase must fail.
	if _, err := New(nil, dir, Options{
		EncryptionKey:        "initial-pass",
		Argon2:               fastArgon,
		EncryptLocalMetadata: true,
	}); err == nil {
		t.Fatalf("expected old passphrase to fail after rotation")
	}

	// Opening with the NEW passphrase must succeed and decrypt the old TGFSENC1 blob!
	fs2, err := New(nil, dir, Options{
		EncryptionKey:        "rotated-pass-2026",
		Argon2:               fastArgon,
		EncryptLocalMetadata: true,
	})
	if err != nil {
		t.Fatalf("New with rotated passphrase: %v", err)
	}
	defer fs2.Close()
	got, err := fs2.Cipher().DecryptBytes(encBlob)
	if err != nil || !bytes.Equal(got, payload) {
		t.Fatalf("decrypt old file with rotated FS failed: err=%v got=%q", err, got)
	}
}
