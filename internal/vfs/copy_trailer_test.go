package vfs

import (
	"bytes"
	"context"
	"errors"
	"os"
	"testing"
	"time"

	tgcrypto "tgwebdav/internal/crypto"
	"tgwebdav/internal/tgstore"
)

func TestBatchTrailerEncodeDecodePlainAndEncrypted(t *testing.T) {
	tr := BatchTrailer{
		Version:   1,
		CreatedAt: 1735500000,
		Files: []BatchTrailerEntry{
			{
				Path:      "/docs/hello.txt",
				Offset:    0,
				Size:      1024,
				PlainSize: 1024,
				Encrypted: false,
				SHA256:    "abc123",
				ModTime:   1735500000,
			},
			{
				Path:      "/photos/pic.jpg",
				Offset:    1024,
				Size:      2048,
				PlainSize: 1996,
				Encrypted: true,
				SHA256:    "def456",
				ModTime:   1735500010,
			},
		},
	}

	// Simulate a batch file: [raw file bytes][trailer]
	body := bytes.Repeat([]byte("X"), 3072)

	// 1. Unencrypted trailer (gzipped).
	encPlain, err := EncodeBatchTrailer(tr, nil)
	if err != nil {
		t.Fatalf("EncodeBatchTrailer plain: %v", err)
	}
	fullPlain := append(append([]byte(nil), body...), encPlain...)
	gotPlain, err := DecodeBatchTrailerFromBytes(fullPlain, nil)
	if err != nil {
		t.Fatalf("DecodeBatchTrailerFromBytes plain: %v", err)
	}
	if len(gotPlain.Files) != 2 || gotPlain.Files[1].Path != "/photos/pic.jpg" || gotPlain.Files[1].Offset != 1024 {
		t.Fatalf("unexpected plain trailer: %+v", gotPlain)
	}

	// 2. Encrypted trailer (gzip + AES-256-GCM envelope encryption).
	sec, err := tgcrypto.NewCipher("batch-secret-key", tgcrypto.Params{})
	if err != nil {
		t.Fatalf("NewCipher: %v", err)
	}
	encSec, err := EncodeBatchTrailer(tr, sec)
	if err != nil {
		t.Fatalf("EncodeBatchTrailer encrypted: %v", err)
	}
	if bytes.Contains(encSec, []byte("/photos/pic.jpg")) {
		t.Fatalf("encrypted batch trailer leaked plaintext path")
	}
	fullSec := append(append([]byte(nil), body...), encSec...)
	wrong, err := tgcrypto.NewCipher("wrong-key", tgcrypto.Params{})
	if err != nil {
		t.Fatalf("NewCipher(wrong): %v", err)
	}
	if _, err := DecodeBatchTrailerFromBytes(fullSec, wrong); err == nil {
		t.Fatalf("expected error decoding encrypted trailer with wrong key")
	}
	gotSec, err := DecodeBatchTrailerFromBytes(fullSec, sec)
	if err != nil {
		t.Fatalf("DecodeBatchTrailerFromBytes encrypted: %v", err)
	}
	if len(gotSec.Files) != 2 || gotSec.Files[0].SHA256 != "abc123" {
		t.Fatalf("unexpected encrypted trailer: %+v", gotSec)
	}
}

func TestServerSideCopyAndRefcount(t *testing.T) {
	dir := t.TempDir()
	fs, err := New(nil, dir, Options{
		BatchGCRatio:     0.85,
		BatchGCMinDeadMB: 32,
	})
	if err != nil {
		t.Fatalf("New: %v", err)
	}

	// Seed a standalone file (msg 500) and a batched file (msg 600, slice 0..10MB).
	fs.mu.Lock()
	fs.meta.Root.Children["video.mp4"] = &Node{
		Name:    "video.mp4",
		Size:    50 * 1024 * 1024,
		ModTime: time.Now().UTC(),
		Parts:   []tgstore.UploadedPart{{MessageID: 500, Size: 50 * 1024 * 1024}},
	}
	fs.meta.Batches[600] = &BatchMeta{
		MessageID:  600,
		TotalSize:  40 * 1024 * 1024,
		TotalFiles: 2,
	}
	fs.meta.Root.Children["small.bin"] = &Node{
		Name:    "small.bin",
		Size:    10 * 1024 * 1024,
		ModTime: time.Now().UTC(),
		Parts:   []tgstore.UploadedPart{{MessageID: 600, Offset: 0, Size: 10 * 1024 * 1024}},
	}
	fs.mu.Unlock()

	ctx := context.Background()

	// Copy standalone file.
	overwritten, err := fs.Copy(ctx, "/video.mp4", "/video_copy.mp4", true, false)
	if err != nil || overwritten {
		t.Fatalf("Copy standalone: overwritten=%v err=%v", overwritten, err)
	}
	// Overwrite=false must fail with os.ErrExist.
	if _, err := fs.Copy(ctx, "/video.mp4", "/video_copy.mp4", false, false); !errors.Is(err, os.ErrExist) {
		t.Fatalf("expected os.ErrExist when overwrite=false, got %v", err)
	}

	// Delete original standalone file -> msg 500 is still referenced by /video_copy.mp4!
	fs.mu.Lock()
	origParts := fs.meta.Root.Children["video.mp4"].Parts
	delete(fs.meta.Root.Children, "video.mp4")
	delIDs, _ := fs.markPartsDeletedLocked(origParts)
	fs.mu.Unlock()
	if len(delIDs) != 0 {
		t.Fatalf("msg 500 must NOT be deleted while /video_copy.mp4 still references it; got %v", delIDs)
	}

	// Now delete the copy -> refcount drops to 0 -> msg 500 must be returned for deletion.
	fs.mu.Lock()
	copyParts := fs.meta.Root.Children["video_copy.mp4"].Parts
	delete(fs.meta.Root.Children, "video_copy.mp4")
	delIDs, _ = fs.markPartsDeletedLocked(copyParts)
	fs.mu.Unlock()
	if len(delIDs) != 1 || delIDs[0] != 500 {
		t.Fatalf("expected msg 500 to be deleted when last ref removed, got %v", delIDs)
	}

	// Copy batched file and verify batch DeadBytes stay 0 until both copies are deleted.
	if _, err := fs.Copy(ctx, "/small.bin", "/small_copy.bin", true, false); err != nil {
		t.Fatalf("Copy batched: %v", err)
	}
	if err := fs.RemoveAll(ctx, "/small.bin"); err != nil {
		t.Fatalf("RemoveAll /small.bin: %v", err)
	}
	fs.mu.RLock()
	if fs.meta.Batches[600].DeadBytes != 0 {
		t.Fatalf("expected DeadBytes=0 while copy is alive, got %d", fs.meta.Batches[600].DeadBytes)
	}
	fs.mu.RUnlock()

	if err := fs.RemoveAll(ctx, "/small_copy.bin"); err != nil {
		t.Fatalf("RemoveAll /small_copy.bin: %v", err)
	}
	fs.mu.RLock()
	if fs.meta.Batches[600].DeadBytes != 10*1024*1024 {
		t.Fatalf("expected DeadBytes=10MiB after last copy deleted, got %d", fs.meta.Batches[600].DeadBytes)
	}
	fs.mu.RUnlock()
}
