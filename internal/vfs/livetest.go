package vfs

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/sha256"
	"fmt"
	"io"
	"log"
	"os"
	"strings"
	"time"

	"tgfs/internal/tgstore"
)

// LiveSelfTest exercises the real Telegram store end to end inside a temporary folder:
// small-file batching, streamed upload with trailer, deduplication, range reads, rename,
// copy and deletion (through the recycle bin when enabled). The folder is removed afterwards.
// It returns the first failure with the step name, so `tgfs -livetest` can exit non-zero.
func (f *FS) LiveSelfTest(ctx context.Context) error {
	if f.store == nil {
		return fmt.Errorf("telegram store is not available")
	}
	root := fmt.Sprintf("/._livetest_%d", time.Now().UnixNano())
	cleanup := func() {
		_ = f.RemoveAll(context.Background(), root)
		// Remove the trashed copy for real, if the recycle bin is on.
		if f.opts.TrashEnabled {
			if td, ok := f.lookupTrashEntry(root); ok {
				_ = f.RemoveAll(context.Background(), f.trashPath()+"/"+td)
			}
		}
	}

	fail := func(step string, err error) error {
		cleanup()
		return fmt.Errorf("livetest %s: %w", step, err)
	}

	if err := f.Mkdir(ctx, root, 0o755); err != nil {
		return fail("mkdir", err)
	}

	small := make([]byte, 300*1024+7)
	large := make([]byte, 3*1024*1024+17)
	if _, err := rand.Read(small); err != nil {
		return fail("rand", err)
	}
	if _, err := rand.Read(large); err != nil {
		return fail("rand", err)
	}

	// 1. Small file through the batching path.
	if err := f.put(ctx, root+"/small.bin", small); err != nil {
		return fail("write small", err)
	}
	if err := f.getAndCompare(ctx, root+"/small.bin", small); err != nil {
		return fail("read small", err)
	}

	// 1b. Advisory size hint (how SFTP clients upload): a correct hint still uses the
	// batching path, and an upload that outgrows its hint continues as a plain
	// streamed message instead of buffering everything in RAM.
	hinted := make([]byte, 200*1024+3)
	overHint := make([]byte, 2*1024*1024+5)
	if _, err := rand.Read(hinted); err != nil {
		return fail("rand", err)
	}
	if _, err := rand.Read(overHint); err != nil {
		return fail("rand", err)
	}
	if err := f.putWithHint(ctx, root+"/hinted.bin", hinted, int64(len(hinted))); err != nil {
		return fail("write hinted", err)
	}
	if err := f.getAndCompare(ctx, root+"/hinted.bin", hinted); err != nil {
		return fail("read hinted", err)
	}
	if err := f.putWithHint(ctx, root+"/over-hint.bin", overHint, 1000); err != nil {
		return fail("write over hint", err)
	}
	if err := f.getAndCompare(ctx, root+"/over-hint.bin", overHint); err != nil {
		return fail("read over hint", err)
	}

	// 2. Larger file through the streaming path (own message with a trailer slot).
	if err := f.put(ctx, root+"/large.bin", large); err != nil {
		return fail("write large", err)
	}
	if err := f.getAndCompare(ctx, root+"/large.bin", large); err != nil {
		return fail("read large", err)
	}
	if err := f.FlushActiveBatch(); err != nil {
		return fail("flush", err)
	}
	if err := f.checkTrailer(root + "/large.bin"); err != nil {
		return fail("trailer", err)
	}

	// 3. Identical content again: deduplication must reuse the stored bytes.
	if f.opts.DedupEnabled {
		before := f.Stats().DedupHits
		if err := f.put(ctx, root+"/small-copy.bin", small); err != nil {
			return fail("write duplicate", err)
		}
		if err := f.getAndCompare(ctx, root+"/small-copy.bin", small); err != nil {
			return fail("read duplicate", err)
		}
		if after := f.Stats().DedupHits; after != before+1 {
			return fail("dedup", fmt.Errorf("dedup hits %d -> %d, expected +1", before, after))
		}
	}

	// 4. Random access (Range request) into the large file.
	rf, err := f.OpenFile(ctx, root+"/large.bin", os.O_RDONLY, 0)
	if err != nil {
		return fail("open for range", err)
	}
	if _, err := rf.Seek(12345, io.SeekStart); err != nil {
		rf.Close()
		return fail("seek", err)
	}
	got := make([]byte, 1000)
	if _, err := io.ReadFull(rf, got); err != nil {
		rf.Close()
		return fail("range read", err)
	}
	rf.Close()
	if !bytes.Equal(got, large[12345:13345]) {
		return fail("range read", fmt.Errorf("range bytes differ"))
	}

	// 5. Rename and server-side copy.
	if err := f.Rename(ctx, root+"/large.bin", root+"/renamed.bin"); err != nil {
		return fail("rename", err)
	}
	if _, err := f.Copy(ctx, root+"/renamed.bin", root+"/copy.bin", true, false); err != nil {
		return fail("copy", err)
	}
	if err := f.getAndCompare(ctx, root+"/copy.bin", large); err != nil {
		return fail("read copy", err)
	}

	// 6. Deletion (recycle bin when enabled), then verify the paths are gone.
	if err := f.RemoveAll(ctx, root); err != nil {
		return fail("remove", err)
	}
	if _, err := f.Stat(ctx, root); !os.IsNotExist(err) {
		return fail("remove", fmt.Errorf("test folder still exists after removal"))
	}
	cleanup()
	if f.opts.TrashEnabled {
		if _, ok := f.lookupTrashEntry(root); ok {
			return fmt.Errorf("livetest trash: test folder was not purged from the recycle bin")
		}
	}
	logLiveTest(f)
	return nil
}

// put writes content to path as a client with a known Content-Length would.
func (f *FS) put(ctx context.Context, path string, content []byte) error {
	return f.writeWith(WithExpectedSize(ctx, int64(len(content))), path, content)
}

// putWithHint writes content to path with only an advisory size hint (SFTP style).
func (f *FS) putWithHint(ctx context.Context, path string, content []byte, hint int64) error {
	return f.writeWith(WithSizeHint(ctx, hint), path, content)
}

func (f *FS) writeWith(ctx context.Context, path string, content []byte) error {
	w, err := f.OpenFile(ctx, path, os.O_WRONLY|os.O_CREATE|os.O_TRUNC, 0o644)
	if err != nil {
		return err
	}
	if _, err := w.Write(content); err != nil {
		w.Close()
		return err
	}
	return w.Close()
}

// getAndCompare reads the whole file back and compares it with want.
func (f *FS) getAndCompare(ctx context.Context, path string, want []byte) error {
	rf, err := f.OpenFile(ctx, path, os.O_RDONLY, 0)
	if err != nil {
		return err
	}
	defer rf.Close()
	got, err := io.ReadAll(rf)
	if err != nil {
		return err
	}
	if !bytes.Equal(got, want) {
		return fmt.Errorf("content mismatch: got %d bytes (sha256 %x), want %d bytes (sha256 %x)",
			len(got), sha256.Sum256(got), len(want), sha256.Sum256(want))
	}
	return nil
}

// checkTrailer verifies the message holding path ends with a readable TGWDBAT1 trailer.
func (f *FS) checkTrailer(path string) error {
	f.mu.RLock()
	node, ok := f.lookupLocked(path)
	if !ok || node.IsDir || len(node.Parts) == 0 {
		f.mu.RUnlock()
		return fmt.Errorf("node %s has no parts", path)
	}
	msgID, stored := node.Parts[0].MessageID, node.Parts[0].Size
	totalSize := stored + UnifiedTrailerSlotSize
	if bm, exists := f.meta.Batches[msgID]; exists && bm.TotalSize > 0 {
		// Both multi-file batches (compact trailer) and unified single-file streams
		// (fixed 16 KiB trailer slot) record the exact Telegram document size in BatchMeta.
		totalSize = bm.TotalSize
	}
	f.mu.RUnlock()
	if totalSize > tgstore.MaxPartBytes {
		return nil // too large for a single message: no trailer by design
	}
	tr, err := ReadBatchTrailerFromStore(context.Background(), f.store, msgID, totalSize, f.cipher)
	if err != nil {
		return fmt.Errorf("message %d has no readable trailer (totalSize=%d): %w", msgID, totalSize, err)
	}
	for _, entry := range tr.Files {
		if entry.Path == path {
			return nil
		}
	}
	return fmt.Errorf("path %s not found in trailer: %+v", path, tr.Files)
}

// lookupTrashEntry returns the name under which path currently sits in the recycle bin.
func (f *FS) lookupTrashEntry(path string) (string, bool) {
	f.mu.RLock()
	defer f.mu.RUnlock()
	td, ok := f.lookupLocked(f.trashPath())
	if !ok || !td.IsDir {
		return "", false
	}
	base := path[strings.LastIndex(path, "/")+1:]
	for name := range td.Children {
		if name == base || strings.HasPrefix(name, base+" (") {
			return name, true
		}
	}
	return "", false
}

func logLiveTest(f *FS) {
	enc := "off"
	if f.cipher != nil {
		p := f.cipher.Params()
		enc = fmt.Sprintf("on (argon2id %d MiB / %d passes)", p.MemKB/1024, p.Time)
	}
	log.Printf("[livetest] OK: batching=%t, dedup=%t, trash=%t, encryption=%s, bots=%d",
		f.opts.BatchEnabled, f.opts.DedupEnabled, f.opts.TrashEnabled, enc, f.store.BotCount())
}
