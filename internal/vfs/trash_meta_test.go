package vfs

import (
	"bytes"
	"context"
	"errors"
	"io"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	tgcrypto "tgwebdav/internal/crypto"
	"tgwebdav/internal/tgstore"
)

func seedFileLocked(fs *FS, name string, msgID int, size int64) *Node {
	n := &Node{
		Name:    name,
		Size:    size,
		EncSize: size,
		ModTime: time.Now().UTC(),
		Parts:   []tgstore.UploadedPart{{MessageID: msgID, Size: size}},
	}
	fs.meta.Root.Children[name] = n
	return n
}

func TestTrashMoveRestoreAndPurgeByAge(t *testing.T) {
	dir := t.TempDir()
	ctx := context.Background()
	fs, err := New(nil, dir, Options{TrashEnabled: true, TrashMaxAgeDays: 1})
	if err != nil {
		t.Fatal(err)
	}
	fs.mu.Lock()
	seedFileLocked(fs, "a.txt", 10, 100)
	fs.mu.Unlock()

	// Delete -> moved to /.trash, Telegram message still referenced (nothing freed).
	if err := fs.RemoveAll(ctx, "/a.txt"); err != nil {
		t.Fatalf("RemoveAll: %v", err)
	}
	if _, err := fs.Stat(ctx, "/a.txt"); !os.IsNotExist(err) {
		t.Fatalf("a.txt must disappear from its original place, got %v", err)
	}
	if _, err := fs.Stat(ctx, "/.trash/a.txt"); err != nil {
		t.Fatalf("a.txt must be in the trash: %v", err)
	}
	fs.mu.RLock()
	if refs := fs.countMessageRefsLocked(10); refs != 1 {
		t.Fatalf("message 10 must still be referenced while in trash, refs=%d", refs)
	}
	fs.mu.RUnlock()
	if st := fs.Stats(); st.TrashBytes != 100 {
		t.Fatalf("trash bytes = %d, want 100", st.TrashBytes)
	}

	// Moving out of the trash restores the file.
	if err := fs.Rename(ctx, "/.trash/a.txt", "/b.txt"); err != nil {
		t.Fatalf("restore rename: %v", err)
	}
	fs.mu.RLock()
	restored := fs.meta.Root.Children["b.txt"]
	if restored == nil || restored.TrashedAt != 0 || len(restored.Parts) != 1 {
		fs.mu.RUnlock()
		t.Fatalf("restored node must be a normal file again: %+v", restored)
	}
	fs.mu.RUnlock()

	// The trash folder itself cannot be renamed or removed as a whole.
	if err := fs.Rename(ctx, "/.trash", "/bin"); !errors.Is(err, os.ErrPermission) {
		t.Fatalf("expected ErrPermission renaming the trash folder, got %v", err)
	}

	// Delete again, age the entry past the limit, sweep -> purged for real.
	if err := fs.RemoveAll(ctx, "/b.txt"); err != nil {
		t.Fatal(err)
	}
	fs.mu.Lock()
	fs.meta.Root.Children[".trash"].Children["b.txt"].TrashedAt = time.Now().Add(-72 * time.Hour).Unix()
	fs.mu.Unlock()
	fs.SweepTrash(ctx)
	fs.mu.RLock()
	_, stillThere := fs.lookupLocked("/.trash/b.txt")
	refs := fs.countMessageRefsLocked(10)
	fs.mu.RUnlock()
	if stillThere || refs != 0 {
		t.Fatalf("expired entry must be purged: stillThere=%t refs=%d", stillThere, refs)
	}

	// Deleting inside the trash is permanent; deleting the trash root empties it.
	fs.mu.Lock()
	seedFileLocked(fs, "c.txt", 11, 50)
	fs.mu.Unlock()
	_ = fs.RemoveAll(ctx, "/c.txt")
	if err := fs.RemoveAll(ctx, "/.trash"); err != nil {
		t.Fatalf("emptying trash: %v", err)
	}
	fs.mu.RLock()
	trash, ok := fs.lookupLocked("/.trash")
	children := 0
	if ok {
		children = len(trash.Children)
	}
	fs.mu.RUnlock()
	if !ok || children != 0 {
		t.Fatalf("trash folder must be kept but empty: ok=%t children=%d", ok, children)
	}
}

func TestTrashSizeCapEvictsOldest(t *testing.T) {
	dir := t.TempDir()
	ctx := context.Background()
	fs, err := New(nil, dir, Options{TrashEnabled: true, TrashMaxSizeMB: 1})
	if err != nil {
		t.Fatal(err)
	}
	base := time.Now().Add(-time.Hour).Unix()
	fs.mu.Lock()
	trash := fs.ensureDirLocked(fs.trashPath())
	for i, name := range []string{"old.txt", "mid.txt", "new.txt"} {
		n := seedFileLocked(fs, name, 20+i, 600*1024)
		delete(fs.meta.Root.Children, name)
		n.TrashedAt = base + int64(60*i)
		trash.Children[name] = n
	}
	fs.mu.Unlock()

	fs.SweepTrash(ctx)
	fs.mu.RLock()
	left := len(trash.Children)
	_, newest := trash.Children["new.txt"]
	_, oldest := trash.Children["old.txt"]
	fs.mu.RUnlock()
	if left != 1 || !newest || oldest {
		t.Fatalf("size cap must keep only the newest entry: left=%d newest=%t oldest=%t", left, newest, oldest)
	}
	if st := fs.Stats(); st.TrashBytes > 1024*1024 {
		t.Fatalf("trash must be under the cap: %d", st.TrashBytes)
	}

	// Deleting into an already full trash purges immediately (cap is enforced on every delete).
	fs.mu.Lock()
	seedFileLocked(fs, "d.txt", 40, 600*1024)
	fs.mu.Unlock()
	if err := fs.RemoveAll(ctx, "/d.txt"); err != nil {
		t.Fatal(err)
	}
	fs.mu.RLock()
	left = len(trash.Children)
	fs.mu.RUnlock()
	if left != 1 {
		t.Fatalf("trash must stay within the cap after a new delete: left=%d", left)
	}
}

func TestOverwrittenFilesGoToTrash(t *testing.T) {
	dir := t.TempDir()
	ctx := context.Background()
	fs, err := New(nil, dir, Options{TrashEnabled: true})
	if err != nil {
		t.Fatal(err)
	}
	fs.mu.Lock()
	seedFileLocked(fs, "dst.txt", 30, 10)
	seedFileLocked(fs, "src.txt", 31, 20)
	fs.mu.Unlock()

	// Rename over an existing file keeps the old destination in the trash.
	if err := fs.Rename(ctx, "/src.txt", "/dst.txt"); err != nil {
		t.Fatal(err)
	}
	fs.mu.RLock()
	trashed := fs.meta.Root.Children[".trash"].Children["dst.txt"]
	live := fs.meta.Root.Children["dst.txt"]
	fs.mu.RUnlock()
	if trashed == nil || trashed.Parts[0].MessageID != 30 || live == nil || live.Parts[0].MessageID != 31 {
		t.Fatalf("rename overwrite must trash the old destination: trashed=%+v live=%+v", trashed, live)
	}

	// Zero-copy COPY over an existing file does the same.
	if _, err := fs.Copy(ctx, "/dst.txt", "/copy.txt", true, false); err != nil {
		t.Fatal(err)
	}
	if _, err := fs.Copy(ctx, "/dst.txt", "/copy.txt", true, false); err != nil {
		t.Fatal(err)
	}
	fs.mu.RLock()
	n := len(fs.meta.Root.Children[".trash"].Children)
	fs.mu.RUnlock()
	if n != 2 {
		t.Fatalf("expected 2 trashed entries (rename + copy overwrite), got %d", n)
	}
}

func TestEncryptedLocalMetadataAndKeyWrap(t *testing.T) {
	dir := t.TempDir()
	ctx := context.Background()
	fs, err := New(nil, dir, Options{EncryptionKey: "secret-pass", EncryptLocalMetadata: true})
	if err != nil {
		t.Fatal(err)
	}
	if err := fs.Mkdir(ctx, "/private-docs", 0o755); err != nil {
		t.Fatal(err)
	}
	raw, err := os.ReadFile(filepath.Join(dir, "metadata.json"))
	if err != nil {
		t.Fatal(err)
	}
	if !tgcrypto.IsEncryptedHeader(raw) {
		t.Fatalf("metadata.json must be encrypted on disk")
	}
	if bytes.Contains(raw, []byte("private-docs")) {
		t.Fatalf("encrypted metadata must not leak names")
	}

	// Same key: reloads, keeps the same master key, and is still readable through the VFS.
	again, err := New(nil, dir, Options{EncryptionKey: "secret-pass", EncryptLocalMetadata: true})
	if err != nil {
		t.Fatalf("reload with same key: %v", err)
	}
	if _, err := again.Stat(ctx, "/private-docs"); err != nil {
		t.Fatalf("reloaded fs must see the folder: %v", err)
	}
	if again.meta.KeyWrap == "" || again.meta.KeyWrap != fs.meta.KeyWrap {
		t.Fatalf("key wrap must be persisted and reused: %q vs %q", again.meta.KeyWrap, fs.meta.KeyWrap)
	}

	// Wrong key or no key at all: refuse to start instead of silently losing the index.
	if _, err := New(nil, dir, Options{EncryptionKey: "wrong", EncryptLocalMetadata: true}); err == nil {
		t.Fatalf("expected an error loading encrypted metadata with the wrong key")
	}
	if _, err := New(nil, dir, Options{EncryptLocalMetadata: true}); err == nil {
		t.Fatalf("expected an error loading encrypted metadata without a key")
	}

	// Without the option the index stays plain JSON.
	plain, err := New(nil, t.TempDir(), Options{EncryptionKey: "secret-pass"})
	if err != nil {
		t.Fatal(err)
	}
	_ = plain.Mkdir(ctx, "/x", 0o755)
	raw, err = os.ReadFile(filepath.Join(plain.metaPath, ""))
	if err != nil {
		t.Fatal(err)
	}
	if tgcrypto.IsEncryptedHeader(raw) {
		t.Fatalf("metadata must stay plain when the option is off")
	}
}

func TestTrashReplacesFileOccupyingTrashPath(t *testing.T) {
	dir := t.TempDir()
	ctx := context.Background()
	fs, err := New(nil, dir, Options{TrashEnabled: true})
	if err != nil {
		t.Fatal(err)
	}
	fs.mu.Lock()
	// A plain file named like the recycle bin blocks the trash path (pre-existing data).
	seedFileLocked(fs, ".trash", 60, 7)
	seedFileLocked(fs, "a.txt", 61, 30)
	fs.mu.Unlock()

	if err := fs.RemoveAll(ctx, "/a.txt"); err != nil {
		t.Fatalf("first delete must create the trash over a blocking file: %v", err)
	}
	fs.mu.RLock()
	trash, ok := fs.lookupLocked("/.trash")
	movedAside, deleted := false, false
	if ok && trash.IsDir {
		for name := range trash.Children {
			if strings.HasPrefix(name, ".trash.") {
				movedAside = true
			}
		}
		_, deleted = trash.Children["a.txt"]
	}
	fs.mu.RUnlock()
	if !ok || !trash.IsDir || !movedAside || !deleted {
		t.Fatalf("trash must become a folder holding both the blocking file and a.txt: dir=%t aside=%t a.txt=%t", ok && trash.IsDir, movedAside, deleted)
	}
}

func TestSizeHintOverflowSwitchesToStreaming(t *testing.T) {
	dir := t.TempDir()
	ctx := WithSizeHint(context.Background(), 1000)
	fs, err := New(nil, dir, Options{BatchEnabled: true, BatchMaxFileMB: 1})
	if err != nil {
		t.Fatal(err)
	}
	w, err := fs.OpenFile(ctx, "/big.bin", os.O_WRONLY|os.O_CREATE|os.O_TRUNC, 0o644)
	if err != nil {
		t.Fatal(err)
	}
	bw := w.(*batchWriteFile)
	// The first chunk fits the hint and is buffered like a small file.
	if _, err := w.Write(make([]byte, 512*1024)); err != nil {
		t.Fatal(err)
	}
	if bw.stream != nil {
		t.Fatalf("small writes must stay on the batching path")
	}
	// Growing past batch_max_file_mb hands the upload over to the streaming path
	// (which fails here only because the test filesystem has no Telegram store).
	_, err = w.Write(make([]byte, 1024*1024))
	if !errors.Is(err, errNoStore) {
		t.Fatalf("expected the streaming path (no store) to take over, got %v", err)
	}
	if bw.stream == nil {
		t.Fatalf("the upload must be handed over to the streaming path")
	}
	_ = w.Close()
}

func TestSizeHintIsNotEnforced(t *testing.T) {
	dir := t.TempDir()
	fs, err := New(nil, dir, Options{BatchEnabled: true})
	if err != nil {
		t.Fatal(err)
	}
	ctx := WithSizeHint(context.Background(), 1000)
	w, err := fs.OpenFile(ctx, "/a.txt", os.O_WRONLY|os.O_CREATE|os.O_TRUNC, 0o644)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := w.Write([]byte("short")); err != nil {
		t.Fatal(err)
	}
	// Fewer bytes than announced is fine for a hint; the (nil) store is what fails here.
	err = w.Close()
	if err == nil || errors.Is(err, io.ErrUnexpectedEOF) {
		t.Fatalf("a size hint must not be enforced, got %v", err)
	}

	// A strict expected size (HTTP Content-Length) still is.
	w2 := newBatchWriteFile(WithExpectedSize(context.Background(), 1000), fs, "/b.txt", 1000)
	_, _ = w2.Write([]byte("short"))
	if err := w2.Close(); !errors.Is(err, io.ErrUnexpectedEOF) {
		t.Fatalf("short write with Content-Length must fail with ErrUnexpectedEOF, got %v", err)
	}
}
