package vfs

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"os"
	"testing"
	"time"

	tgcrypto "tgfs/internal/crypto"
	"tgfs/internal/tgstore"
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
	fs.Close()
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
	fs.Close()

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

	ciph, err := tgcrypto.NewCipher("strong-random-key-for-metadata", tgcrypto.Params{})
	if err != nil {
		t.Fatalf("NewCipher: %v", err)
	}
	encoded, err := encodeMetadataSnapshot(m, ciph)
	if err != nil {
		t.Fatalf("encode: %v", err)
	}
	// Must fail without key.
	if _, err := decodeMetadataSnapshot(encoded, nil); err == nil {
		t.Fatalf("expected error decoding encrypted metadata without key")
	}
	// Must succeed with right key.
	decoded, err := decodeMetadataSnapshot(encoded, ciph)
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

// --- Deduplication -----------------------------------------------------------

func TestDedupReusesExistingParts(t *testing.T) {
	dir := t.TempDir()
	ctx := context.Background()
	fs, err := New(nil, dir, Options{DedupEnabled: true})
	if err != nil {
		t.Fatalf("New: %v", err)
	}

	// Seed a committed file with known content and hash.
	content := []byte("hello dedup world")
	sum := sha256.Sum256(content)
	sumHex := hex.EncodeToString(sum[:])
	fs.mu.Lock()
	fs.meta.Root.Children["a.txt"] = &Node{
		Name:    "a.txt",
		IsDir:   false,
		Size:    int64(len(content)),
		EncSize: int64(len(content)),
		SHA256:  sumHex,
		ModTime: time.Now().UTC(),
		Parts:   []tgstore.UploadedPart{{MessageID: 500, Offset: 32, Size: int64(len(content))}},
	}
	fs.mu.Unlock()

	// Write the identical content to a new path through the batch writer:
	// dedup must reuse a.txt's parts without touching the (nil) store.
	w := newBatchWriteFile(ctx, fs, "/b.txt", int64(len(content)))
	if _, err := w.Write(content); err != nil {
		t.Fatalf("write: %v", err)
	}
	if err := w.Close(); err != nil {
		t.Fatalf("close (dedup expected to succeed without a store): %v", err)
	}

	fs.mu.RLock()
	b := fs.meta.Root.Children["b.txt"]
	fs.mu.RUnlock()
	if b == nil {
		t.Fatalf("b.txt missing after dedup write")
	}
	if len(b.Parts) != 1 || b.Parts[0].MessageID != 500 || b.Parts[0].Offset != 32 {
		t.Fatalf("b.txt must share a.txt parts, got %+v", b.Parts)
	}
	if b.PendingBatchID != 0 {
		t.Fatalf("dedup node must not be pending")
	}
	stats := fs.Stats()
	if stats.DedupHits != 1 || stats.DedupSavedBytes != int64(len(content)) {
		t.Fatalf("dedup stats mismatch: %+v", stats)
	}

	// A different content must NOT dedup (and fails only because store is nil).
	other := []byte("completely different payload here")
	w2 := newBatchWriteFile(ctx, fs, "/c.txt", int64(len(other)))
	if _, err := w2.Write(other); err != nil {
		t.Fatalf("write2: %v", err)
	}
	if err := w2.Close(); err == nil {
		t.Fatalf("expected error writing to nil store for non-dedup content")
	}
}

func TestDedupRespectsEncryptionState(t *testing.T) {
	dir := t.TempDir()
	ctx := context.Background()
	// Dedup enabled AND encryption enabled: a plaintext source node must not be
	// reused for an encrypted write (the clone would point at plaintext bytes).
	fs, err := New(nil, dir, Options{DedupEnabled: true, EncryptionKey: "secret"})
	if err != nil {
		t.Fatalf("New: %v", err)
	}

	content := []byte("payload")
	sum := sha256.Sum256(content)
	fs.mu.Lock()
	fs.meta.Root.Children["plain.bin"] = &Node{
		Name:    "plain.bin",
		IsDir:   false,
		Size:    int64(len(content)),
		SHA256:  hex.EncodeToString(sum[:]),
		ModTime: time.Now().UTC(),
		Parts:   []tgstore.UploadedPart{{MessageID: 9, Size: int64(len(content))}},
	}
	fs.mu.Unlock()

	w := newBatchWriteFile(ctx, fs, "/enc.bin", int64(len(content)))
	if _, err := w.Write(content); err != nil {
		t.Fatalf("write: %v", err)
	}
	// No dedup must happen: the write proceeds to encrypt+append and fails on the nil store.
	if err := w.Close(); err == nil {
		t.Fatalf("expected store error (dedup must not reuse a plaintext node for an encrypted write)")
	}
	if _, err := fs.Stat(ctx, "/enc.bin"); !os.IsNotExist(err) {
		t.Fatalf("enc.bin must not exist, got err=%v", err)
	}
}

// --- Lazy GC mode -----------------------------------------------------------

func TestLazyGCModeNeverCompacts(t *testing.T) {
	dir := t.TempDir()
	fs, err := New(nil, dir, Options{BatchGCMode: "lazy", BatchGCRatio: 0.85, BatchGCMinDeadMB: 0})
	if err != nil {
		t.Fatalf("New: %v", err)
	}

	mb := int64(1024 * 1024)
	fs.mu.Lock()
	fs.meta.Batches[100] = &BatchMeta{MessageID: 100, TotalSize: 100 * mb, TotalFiles: 4}
	// 90% dead, above ratio and floor: compact mode would compact, lazy must not.
	del, comp := fs.markPartsDeletedLocked([]tgstore.UploadedPart{{MessageID: 100, Offset: 0, Size: 90 * mb}})
	if len(del) != 0 || len(comp) != 0 {
		t.Fatalf("lazy mode must not schedule compaction: del=%v comp=%v", del, comp)
	}
	// Full deletion still works in lazy mode.
	del, comp = fs.markPartsDeletedLocked([]tgstore.UploadedPart{
		{MessageID: 100, Offset: 90 * mb, Size: 5 * mb},
		{MessageID: 100, Offset: 95 * mb, Size: 5 * mb},
	})
	if len(del) != 1 || del[0] != 100 || len(comp) != 0 {
		t.Fatalf("lazy mode must still full-delete: del=%v comp=%v", del, comp)
	}
	fs.mu.Unlock()
}

// --- Unified single-file batches -------------------------------------------

func TestUnifiedTrailerSlotLayout(t *testing.T) {
	tr := BatchTrailer{
		Version:   1,
		CreatedAt: 1735500000,
		Files: []BatchTrailerEntry{{
			Path:      "/movies/big.mkv",
			Offset:    0,
			Size:      4096,
			PlainSize: 4096,
			SHA256:    "cafe",
			ModTime:   1735500000,
		}},
	}

	// Message layout: [file bytes][space padding][trailer][footer] with a fixed slot size.
	fileBytes := bytes.Repeat([]byte("Z"), 4096)
	slot := BuildUnifiedTrailerSlot(tr, nil, UnifiedTrailerSlotSize)
	if len(slot) != UnifiedTrailerSlotSize {
		t.Fatalf("slot must be exactly %d bytes, got %d", UnifiedTrailerSlotSize, len(slot))
	}
	msg := append(append([]byte(nil), fileBytes...), slot...)

	got, err := DecodeBatchTrailerFromBytes(msg, nil)
	if err != nil {
		t.Fatalf("DecodeBatchTrailerFromBytes: %v", err)
	}
	if len(got.Files) != 1 || got.Files[0].Path != "/movies/big.mkv" || got.Files[0].Size != 4096 || got.Files[0].SHA256 != "cafe" {
		t.Fatalf("unexpected trailer: %+v", got.Files)
	}

	// Encrypted trailer variant must not leak the path and must decode with the key.
	slotKey, err := tgcrypto.NewCipher("slot-key", tgcrypto.Params{})
	if err != nil {
		t.Fatalf("NewCipher: %v", err)
	}
	encSlot := BuildUnifiedTrailerSlot(tr, slotKey, UnifiedTrailerSlotSize)
	if bytes.Contains(encSlot, []byte("/movies/big.mkv")) {
		t.Fatalf("encrypted trailer slot leaked plaintext path")
	}
	encMsg := append(append([]byte(nil), fileBytes...), encSlot...)
	wrongKey, err := tgcrypto.NewCipher("wrong-key", tgcrypto.Params{})
	if err != nil {
		t.Fatalf("NewCipher(wrong): %v", err)
	}
	if _, err := DecodeBatchTrailerFromBytes(encMsg, wrongKey); err == nil {
		t.Fatalf("expected error with wrong key")
	}
	gotEnc, err := DecodeBatchTrailerFromBytes(encMsg, slotKey)
	if err != nil {
		t.Fatalf("DecodeBatchTrailerFromBytes encrypted: %v", err)
	}
	if len(gotEnc.Files) != 1 || gotEnc.Files[0].Path != "/movies/big.mkv" {
		t.Fatalf("unexpected encrypted trailer: %+v", gotEnc.Files)
	}
}

// --- Recovery --------------------------------------------------------------

func TestApplyTrailerEntryBuildsTree(t *testing.T) {
	root := &Node{Name: "/", IsDir: true, Children: make(map[string]*Node)}
	entries := []BatchTrailerEntry{
		{Path: "/docs/report.pdf", Offset: 100, Size: 200, PlainSize: 200, SHA256: "aa", ModTime: 1735500000},
		{Path: "/docs/2025/tax.xlsx", Offset: 300, Size: 50, PlainSize: 50, SHA256: "bb", ModTime: 1735500010, Encrypted: true},
		{Path: "/root.txt", Offset: 350, Size: 10, PlainSize: 10, ModTime: 1735500020},
	}
	for _, e := range entries {
		if err := applyTrailerEntry(root, 77, e); err != nil {
			t.Fatalf("applyTrailerEntry %s: %v", e.Path, err)
		}
	}

	if n, ok := root.Children["docs"]; !ok || !n.IsDir {
		t.Fatalf("docs dir missing")
	} else if _, ok := n.Children["2025"]; !ok {
		t.Fatalf("docs/2025 dir missing")
	}
	if n := root.Children["docs"].Children["report.pdf"]; n == nil || n.Size != 200 ||
		len(n.Parts) != 1 || n.Parts[0].MessageID != 77 || n.Parts[0].Offset != 100 {
		t.Fatalf("unexpected report.pdf node: %+v", n)
	}
	if n := root.Children["docs"].Children["2025"].Children["tax.xlsx"]; n == nil || !n.Encrypted || n.EncSize != 50 {
		t.Fatalf("unexpected tax.xlsx node: %+v", n)
	}
	if n := root.Children["root.txt"]; n == nil || n.Size != 10 {
		t.Fatalf("unexpected root.txt node: %+v", n)
	}

	// Invalid entries must be rejected.
	if err := applyTrailerEntry(root, 77, BatchTrailerEntry{Path: "/"}); err == nil {
		t.Fatalf("expected error for root path entry")
	}
	if err := applyTrailerEntry(root, 77, BatchTrailerEntry{Path: "/docs/x/y", Size: -1}); err == nil {
		t.Fatalf("expected error for negative size entry")
	}
}
