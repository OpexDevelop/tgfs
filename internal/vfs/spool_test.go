package vfs

import (
	"bytes"
	"context"
	"io"
	"os"
	"path/filepath"
	"testing"
)

func TestSpoolWriteReadCrashResumeAndRemove(t *testing.T) {
	dir := t.TempDir()
	fs, err := New(nil, dir, Options{
		BatchMode:      "spool",
		BatchMaxFileMB: 16,
		BatchIdleSec:   60,
		TrashEnabled:   false,
	})
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	defer fs.Close()

	// Write a small file directly through spoolWriteFile (store is nil in unit test, so call constructor directly).
	ctx := context.Background()
	w, err := newSpoolWriteFile(ctx, fs, "/hello.txt")
	if err != nil {
		t.Fatalf("newSpoolWriteFile: %v", err)
	}
	payload := []byte("crash-safe spool data 1234567890")
	if _, err := w.Write(payload); err != nil {
		t.Fatalf("Write: %v", err)
	}
	if err := w.Close(); err != nil {
		t.Fatalf("Close: %v", err)
	}

	// Verify file exists in data/spool/ and is readable immediately via OpenFile.
	count, total := fs.countPendingSpoolFiles()
	if count != 1 || total != int64(len(payload)) {
		t.Fatalf("expected 1 pending spool file (%d bytes), got %d (%d bytes)", len(payload), count, total)
	}
	rf, err := fs.OpenFile(ctx, "/hello.txt", os.O_RDONLY, 0)
	if err != nil {
		t.Fatalf("OpenFile read from spool: %v", err)
	}
	got, err := io.ReadAll(rf)
	_ = rf.Close()
	if err != nil || !bytes.Equal(got, payload) {
		t.Fatalf("spool read mismatch: got=%q err=%v", got, err)
	}

	// FlushActiveBatch must NOT stop spoolLoop (can still close cleanly later).
	if err := fs.FlushActiveBatch(); err != nil {
		t.Fatalf("FlushActiveBatch: %v", err)
	}
	select {
	case <-fs.spoolDone:
		t.Fatalf("FlushActiveBatch unexpectedly stopped spoolLoop!")
	default:
	}

	// Simulate crash/restart by opening a second FS on the same dataDir.
	fs.Close()
	fs2, err := New(nil, dir, Options{
		BatchMode:      "spool",
		BatchMaxFileMB: 16,
		BatchIdleSec:   60,
		TrashEnabled:   false,
	})
	if err != nil {
		t.Fatalf("reopen New: %v", err)
	}
	defer fs2.Close()

	count2, _ := fs2.countPendingSpoolFiles()
	if count2 != 1 {
		t.Fatalf("expected 1 resumed spool file after restart, got %d", count2)
	}

	// Rename spooled file and verify it stays readable.
	if err := fs2.Rename(ctx, "/hello.txt", "/moved.txt"); err != nil {
		t.Fatalf("Rename spooled file: %v", err)
	}
	rf2, err := fs2.OpenFile(ctx, "/moved.txt", os.O_RDONLY, 0)
	if err != nil {
		t.Fatalf("OpenFile after rename: %v", err)
	}
	got2, err := io.ReadAll(rf2)
	_ = rf2.Close()
	if err != nil || !bytes.Equal(got2, payload) {
		t.Fatalf("read after rename mismatch: got=%q err=%v", got2, err)
	}

	// Permanent RemoveAll must clean up the .dat file from disk.
	if err := fs2.RemoveAll(ctx, "/moved.txt"); err != nil {
		t.Fatalf("RemoveAll spooled file: %v", err)
	}
	entries, err := os.ReadDir(filepath.Join(dir, "spool"))
	if err != nil {
		t.Fatalf("ReadDir spool: %v", err)
	}
	if len(entries) != 0 {
		t.Fatalf("expected spool dir to be empty after RemoveAll, found %d file(s)", len(entries))
	}
}

func TestSpoolOverwriteMovesPreviousToTrash(t *testing.T) {
	dir := t.TempDir()
	fs, err := New(nil, dir, Options{
		BatchMode:      "spool",
		BatchMaxFileMB: 16,
		BatchIdleSec:   60,
		TrashEnabled:   true,
	})
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	defer fs.Close()

	ctx := context.Background()
	write := func(name string, data []byte) {
		t.Helper()
		w, err := newSpoolWriteFile(ctx, fs, name)
		if err != nil {
			t.Fatalf("newSpoolWriteFile: %v", err)
		}
		if _, err := w.Write(data); err != nil {
			t.Fatalf("Write: %v", err)
		}
		if err := w.Close(); err != nil {
			t.Fatalf("Close: %v", err)
		}
	}

	v1 := []byte("version one content")
	v2 := []byte("version two content updated")
	write("/note.txt", v1)
	write("/note.txt", v2)

	// New version is at /note.txt
	rf, err := fs.OpenFile(ctx, "/note.txt", os.O_RDONLY, 0)
	if err != nil {
		t.Fatalf("OpenFile v2: %v", err)
	}
	got2, _ := io.ReadAll(rf)
	_ = rf.Close()
	if !bytes.Equal(got2, v2) {
		t.Fatalf("expected v2=%q, got %q", v2, got2)
	}

	// Previous version must be in /.trash/note.txt and readable
	rfTrash, err := fs.OpenFile(ctx, "/.trash/note.txt", os.O_RDONLY, 0)
	if err != nil {
		t.Fatalf("expected overwritten file in /.trash/note.txt: %v", err)
	}
	got1, _ := io.ReadAll(rfTrash)
	_ = rfTrash.Close()
	if !bytes.Equal(got1, v1) {
		t.Fatalf("expected trashed v1=%q, got %q", v1, got1)
	}
}
