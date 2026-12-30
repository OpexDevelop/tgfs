package vfs

import (
	"context"
	"os"
	"testing"
	"time"

	"tgwebdav/internal/tgstore"
)

func TestVirtualFSFoldersRenameAndPersistence(t *testing.T) {
	dir := t.TempDir()
	ctx := context.Background()

	fs, err := New(nil, dir, Options{})
	if err != nil {
		t.Fatalf("New: %v", err)
	}

	if err := fs.Mkdir(ctx, "/docs", 0o755); err != nil {
		t.Fatalf("Mkdir /docs: %v", err)
	}
	if err := fs.Mkdir(ctx, "/docs/2026", 0o755); err != nil {
		t.Fatalf("Mkdir /docs/2026: %v", err)
	}
	if err := fs.Rename(ctx, "/docs/2026", "/docs/archive"); err != nil {
		t.Fatalf("Rename: %v", err)
	}

	info, err := fs.Stat(ctx, "/docs/archive")
	if err != nil || !info.IsDir() || info.Name() != "archive" {
		t.Fatalf("Stat /docs/archive failed: info=%v err=%v", info, err)
	}

	// Reload from disk and verify metadata persistence.
	fs2, err := New(nil, dir, Options{})
	if err != nil {
		t.Fatalf("reload New: %v", err)
	}
	dh, err := fs2.OpenFile(ctx, "/docs", os.O_RDONLY, 0)
	if err != nil {
		t.Fatalf("OpenFile /docs: %v", err)
	}
	defer dh.Close()
	entries, err := dh.Readdir(-1)
	if err != nil || len(entries) != 1 || entries[0].Name() != "archive" {
		t.Fatalf("unexpected readdir entries: %v err=%v", entries, err)
	}

	if err := fs2.RemoveAll(ctx, "/docs"); err != nil {
		t.Fatalf("RemoveAll /docs: %v", err)
	}
	if _, err := fs2.Stat(ctx, "/docs"); !os.IsNotExist(err) {
		t.Fatalf("expected ErrNotExist after RemoveAll, got %v", err)
	}
}

func TestCrashRecoveryDropsOrphanNodes(t *testing.T) {
	dir := t.TempDir()
	fs, err := New(nil, dir, Options{})
	if err != nil {
		t.Fatal(err)
	}

	fs.mu.Lock()
	fs.meta.Root.Children["broken.jpg"] = &Node{
		Name:    "broken.jpg",
		IsDir:   false,
		Size:    12345,
		ModTime: time.Now().UTC(),
		Parts:   nil, // Simulates crash before batch flush
	}
	fs.meta.Root.Children["empty.txt"] = &Node{
		Name:    "empty.txt",
		IsDir:   false,
		Size:    0,
		ModTime: time.Now().UTC(),
		Parts:   nil, // Valid 0-byte file
	}
	if err := fs.saveLocked(false); err != nil {
		t.Fatal(err)
	}
	fs.mu.Unlock()

	fs2, err := New(nil, dir, Options{})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := fs2.Stat(context.Background(), "/broken.jpg"); !os.IsNotExist(err) {
		t.Fatalf("expected broken.jpg to be dropped on reload, got err=%v", err)
	}
	if _, err := fs2.Stat(context.Background(), "/empty.txt"); err != nil {
		t.Fatalf("expected empty.txt to survive reload, got err=%v", err)
	}
}

func TestRenameOverwriteAccountsDeadBytes(t *testing.T) {
	dir := t.TempDir()
	ctx := context.Background()
	fs, err := New(nil, dir, Options{BatchEnabled: true, BatchGCRatio: 0.85, BatchGCMinDeadMB: 0})
	if err != nil {
		t.Fatal(err)
	}

	fs.mu.Lock()
	fs.meta.Batches[50] = &BatchMeta{MessageID: 50, TotalSize: 1000, TotalFiles: 2}
	fs.meta.Root.Children["a.txt"] = &Node{
		Name:  "a.txt",
		Size:  400,
		Parts: []tgstore.UploadedPart{{MessageID: 50, Offset: 0, Size: 400}},
	}
	fs.meta.Root.Children["b.txt"] = &Node{
		Name:  "b.txt",
		Size:  600,
		Parts: []tgstore.UploadedPart{{MessageID: 50, Offset: 400, Size: 600}},
	}
	_ = fs.saveLocked(false)
	fs.mu.Unlock()

	if err := fs.Rename(ctx, "/a.txt", "/b.txt"); err != nil {
		t.Fatalf("Rename overwrite: %v", err)
	}
	fs.mu.RLock()
	bm := fs.meta.Batches[50]
	fs.mu.RUnlock()
	if bm.DeadBytes != 600 || bm.DeadFiles != 1 {
		t.Fatalf("expected overwritten b.txt to mark 600 dead bytes / 1 dead file, got %+v", bm)
	}
}

func TestBatchDeadBytesAndGCThresholdWithFloor(t *testing.T) {
	dir := t.TempDir()
	fs, err := New(nil, dir, Options{BatchEnabled: true, BatchGCRatio: 0.85, BatchGCMinDeadMB: 32})
	if err != nil {
		t.Fatalf("New: %v", err)
	}

	mb := int64(1024 * 1024)
	fs.mu.Lock()
	// Small 20 MiB batch: even 90% dead (18 MiB < 32 MiB floor) must NOT trigger GC compaction.
	fs.meta.Batches[10] = &BatchMeta{MessageID: 10, TotalSize: 20 * mb, TotalFiles: 2}
	del, comp := fs.markPartsDeletedLocked([]tgstore.UploadedPart{{MessageID: 10, Offset: 0, Size: 18 * mb}})
	if len(del) != 0 || len(comp) != 0 {
		t.Fatalf("small batch below 32 MiB floor should not compact: del=%v comp=%v", del, comp)
	}

	// Large 100 MiB batch: 50% dead (50 MiB < 85%) must NOT compact; 86% dead (86 MiB >= 85% and >= 32 MiB) MUST compact.
	fs.meta.Batches[100] = &BatchMeta{MessageID: 100, TotalSize: 100 * mb, TotalFiles: 4}
	del, comp = fs.markPartsDeletedLocked([]tgstore.UploadedPart{{MessageID: 100, Offset: 0, Size: 50 * mb}})
	if len(del) != 0 || len(comp) != 0 {
		t.Fatalf("50%% dead should not compact at 85%% threshold: del=%v comp=%v", del, comp)
	}
	del, comp = fs.markPartsDeletedLocked([]tgstore.UploadedPart{{MessageID: 100, Offset: 50 * mb, Size: 36 * mb}})
	if len(del) != 0 || len(comp) != 1 || comp[0] != 100 {
		t.Fatalf("expected compact [100] at 86%% dead: del=%v comp=%v", del, comp)
	}
	// Remaining 14 MiB deleted -> 100% dead -> full delete.
	del, comp = fs.markPartsDeletedLocked([]tgstore.UploadedPart{
		{MessageID: 100, Offset: 86 * mb, Size: 10 * mb},
		{MessageID: 100, Offset: 96 * mb, Size: 4 * mb},
	})
	if len(del) != 1 || del[0] != 100 {
		t.Fatalf("expected full delete [100] at 100%% dead: del=%v comp=%v", del, comp)
	}
	fs.mu.Unlock()
}

func TestMetadataSnapshotEncryptAndGzipRoundTrip(t *testing.T) {
	m := Metadata{
		Version:   2,
		UpdatedAt: time.Now().UTC().Truncate(time.Second),
		Root: &Node{
			Name:  "/",
			IsDir: true,
			Children: map[string]*Node{
				"secret.pdf": {Name: "secret.pdf", Size: 4242, SHA256: "deadbeef"},
			},
		},
	}

	key := "strong-random-key-for-metadata"
	encoded, err := encodeMetadataSnapshot(m, key)
	if err != nil {
		t.Fatalf("encode: %v", err)
	}
	// Must fail without key.
	if _, err := decodeMetadataSnapshot(encoded, ""); err == nil {
		t.Fatalf("expected error decoding encrypted metadata without key")
	}
	// Must succeed with right key.
	decoded, err := decodeMetadataSnapshot(encoded, key)
	if err != nil {
		t.Fatalf("decode: %v", err)
	}
	if decoded.Root.Children["secret.pdf"].Size != 4242 {
		t.Fatalf("decoded metadata mismatch: %+v", decoded.Root.Children["secret.pdf"])
	}
}

func TestReadOnlyModeBlocksWrites(t *testing.T) {
	dir := t.TempDir()
	ctx := context.Background()
	fs, err := New(nil, dir, Options{ReadOnly: true})
	if err != nil {
		t.Fatal(err)
	}
	if err := fs.Mkdir(ctx, "/nope", 0o755); err != os.ErrPermission {
		t.Fatalf("expected ErrPermission on Mkdir, got %v", err)
	}
	if _, err := fs.OpenFile(ctx, "/a.txt", os.O_WRONLY|os.O_CREATE, 0o644); err != os.ErrPermission {
		t.Fatalf("expected ErrPermission on OpenFile write, got %v", err)
	}
}

func TestReaderRefcountDefersDelete(t *testing.T) {
	dir := t.TempDir()
	fs, err := New(nil, dir, Options{})
	if err != nil {
		t.Fatal(err)
	}
	held := fs.acquireReaders([]tgstore.UploadedPart{{MessageID: 77, Size: 100}})
	fs.readerMu.Lock()
	fs.pendingDeletes[77] = true
	if fs.readerCount[77] != 1 {
		t.Fatalf("expected readerCount=1")
	}
	fs.readerMu.Unlock()

	fs.releaseReaders(held)
	fs.readerMu.Lock()
	_, stillCounted := fs.readerCount[77]
	_, stillPending := fs.pendingDeletes[77]
	fs.readerMu.Unlock()
	if stillCounted || stillPending {
		t.Fatalf("expected refcount and pendingDelete to clear on release")
	}
}
