package vfs

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"log"
	"os"
	"path"
	"path/filepath"
	"sort"
	"strings"
	"time"

	bolt "go.etcd.io/bbolt"

	"tgfs/internal/tgstore"
)

// SpoolDir returns the absolute path to the local disk spool directory for pending batched files.
func (f *FS) SpoolDir() string {
	return f.spoolDir
}

// Close stops background spool workers cleanly (call on server shutdown after FlushActiveBatch).
func (f *FS) Close() {
	f.stopSpool()
	f.closeDB()
}

func (f *FS) initSpool() {
	f.spoolDir = filepath.Join(filepath.Dir(f.metaPath), "spool")
	if abs, err := filepath.Abs(f.spoolDir); err == nil {
		f.spoolDir = abs
	}
	f.spoolNotify = make(chan struct{}, 1)
	f.spoolStop = make(chan struct{})
	f.spoolDone = make(chan struct{})

	if f.opts.BatchMode != "spool" {
		close(f.spoolDone)
		return
	}
	if err := os.MkdirAll(f.spoolDir, 0o700); err != nil {
		log.Printf("[spool] warning: failed to create spool dir %s: %v", f.spoolDir, err)
	}
	// Clean stale .tmp files left by interrupted uploads before 201 OK or interrupted pack builds.
	if entries, err := os.ReadDir(f.spoolDir); err == nil {
		for _, e := range entries {
			if strings.HasSuffix(e.Name(), ".tmp") {
				_ = os.Remove(filepath.Join(f.spoolDir, e.Name()))
			}
		}
	}

	pendingCount, pendingBytes := f.countPendingSpoolFiles()
	if pendingCount > 0 {
		log.Printf("[spool] resumed %d pending file(s) (%d bytes) from %s", pendingCount, pendingBytes, f.spoolDir)
	} else {
		log.Printf("[spool] enabled: temporary files are stored in %s until committed to Telegram", f.spoolDir)
	}

	go f.spoolLoop()
}

func (f *FS) countPendingSpoolFiles() (int, int64) {
	f.mu.RLock()
	defer f.mu.RUnlock()
	count := 0
	var total int64
	var walk func(n *Node)
	walk = func(n *Node) {
		if !n.IsDir {
			if n.SpoolFile != "" {
				count++
				total += n.Size
			}
			return
		}
		for _, ch := range n.Children {
			walk(ch)
		}
	}
	if f.meta.Root != nil {
		walk(f.meta.Root)
	}
	return count, total
}

func collectSpoolFiles(n *Node, out *[]string) {
	if !n.IsDir {
		if n.SpoolFile != "" {
			*out = append(*out, n.SpoolFile)
		}
		return
	}
	for _, ch := range n.Children {
		collectSpoolFiles(ch, out)
	}
}

func (f *FS) findNodeBySpoolFileLocked(spoolFile string) (*Node, bool) {
	if spoolFile == "" || f.meta.Root == nil {
		return nil, false
	}
	var found *Node
	var walk func(n *Node)
	walk = func(n *Node) {
		if found != nil {
			return
		}
		if !n.IsDir {
			if n.SpoolFile == spoolFile {
				found = n
			}
			return
		}
		for _, ch := range n.Children {
			walk(ch)
		}
	}
	walk(f.meta.Root)
	return found, found != nil
}

func (f *FS) notifySpool() {
	if f.spoolNotify == nil {
		return
	}
	select {
	case f.spoolNotify <- struct{}{}:
	default:
	}
}

func (f *FS) stopSpool() {
	if f.opts.BatchMode != "spool" || f.spoolStop == nil {
		return
	}
	f.spoolStopOnce.Do(func() {
		close(f.spoolStop)
	})
	if f.spoolDone != nil {
		<-f.spoolDone
	}
}

func (f *FS) spoolLoop() {
	defer close(f.spoolDone)
	idle := time.Duration(f.opts.BatchIdleSec) * time.Second
	if idle <= 0 {
		idle = 8 * time.Second
	}

	var timer *time.Timer
	var timerCh <-chan time.Time
	resetTimer := func(d time.Duration) {
		if timer == nil {
			timer = time.NewTimer(d)
		} else {
			if !timer.Stop() {
				select {
				case <-timer.C:
				default:
				}
			}
			timer.Reset(d)
		}
		timerCh = timer.C
	}
	stopTimer := func() {
		if timer != nil {
			timer.Stop()
		}
		timerCh = nil
	}

	if n, _ := f.countPendingSpoolFiles(); n > 0 {
		resetTimer(500 * time.Millisecond)
	}

	retryDelay := 5 * time.Second
	for {
		select {
		case <-f.spoolStop:
			stopTimer()
			if err := f.flushSpoolAll(); err != nil {
				log.Printf("[spool] pending files remain safely in %s (error on shutdown flush: %v)", f.spoolDir, err)
			}
			return
		case <-f.spoolNotify:
			count, total := f.countPendingSpoolFiles()
			maxBytes := int64(f.opts.BatchMaxSizeMB) * 1024 * 1024
			if maxBytes <= 0 {
				maxBytes = 256 * 1024 * 1024
			}
			if count > 0 && total >= maxBytes {
				stopTimer()
				if err := f.flushSpoolOnce(); err != nil {
					log.Printf("[spool] upload retry scheduled in %v (files kept safe in %s): %v", retryDelay, f.spoolDir, err)
					resetTimer(retryDelay)
					if retryDelay < 60*time.Second {
						retryDelay *= 2
					}
				} else {
					retryDelay = 5 * time.Second
					if n, _ := f.countPendingSpoolFiles(); n > 0 {
						resetTimer(idle)
					}
				}
			} else if count > 0 {
				resetTimer(idle)
			}
		case <-timerCh:
			stopTimer()
			if err := f.flushSpoolOnce(); err != nil {
				log.Printf("[spool] upload retry scheduled in %v (files kept safe in %s): %v", retryDelay, f.spoolDir, err)
				resetTimer(retryDelay)
				if retryDelay < 60*time.Second {
					retryDelay *= 2
				}
			} else {
				retryDelay = 5 * time.Second
				if n, _ := f.countPendingSpoolFiles(); n > 0 {
					resetTimer(500 * time.Millisecond)
				}
			}
		}
	}
}

type spoolItem struct {
	path      string
	spoolFile string
	size      int64
	sha256    string
	modTime   time.Time
}

func (f *FS) collectSpoolItems(maxBytes int64) []spoolItem {
	f.mu.RLock()
	defer f.mu.RUnlock()
	var all []spoolItem
	var walk func(prefix string, n *Node)
	walk = func(prefix string, n *Node) {
		if !n.IsDir {
			if n.SpoolFile != "" {
				all = append(all, spoolItem{
					path:      prefix,
					spoolFile: n.SpoolFile,
					size:      n.Size,
					sha256:    n.SHA256,
					modTime:   n.ModTime,
				})
			}
			return
		}
		for name, ch := range n.Children {
			childPath := prefix + "/" + name
			if prefix == "/" {
				childPath = "/" + name
			}
			walk(childPath, ch)
		}
	}
	if f.meta.Root != nil {
		walk("/", f.meta.Root)
	}
	if len(all) == 0 {
		return nil
	}
	sort.Slice(all, func(i, j int) bool {
		return all[i].modTime.Before(all[j].modTime)
	})
	var batch []spoolItem
	var acc int64
	for _, it := range all {
		if len(batch) > 0 && maxBytes > 0 && acc+it.size > maxBytes {
			break
		}
		batch = append(batch, it)
		acc += it.size
	}
	return batch
}

// flushSpoolAll flushes all pending spooled files in batches without stopping spoolLoop.
func (f *FS) flushSpoolAll() error {
	if f.store == nil {
		return nil
	}
	for {
		n, _ := f.countPendingSpoolFiles()
		if n == 0 {
			return nil
		}
		if err := f.flushSpoolOnce(); err != nil {
			return err
		}
	}
}

// flushSpoolOnce packs pending spooled files into one temporary pack file on disk (keeping RAM low),
// uploads it to Telegram, commits metadata.json, and only then removes the temporary files from data/spool.
func (f *FS) flushSpoolOnce() error {
	if f.store == nil {
		return nil
	}
	f.spoolFlushMu.Lock()
	defer f.spoolFlushMu.Unlock()

	maxBytes := int64(f.opts.BatchMaxSizeMB) * 1024 * 1024
	if maxBytes <= 0 {
		maxBytes = 256 * 1024 * 1024
	}
	items := f.collectSpoolItems(maxBytes)
	if len(items) == 0 {
		return nil
	}

	type preparedEntry struct {
		item           spoolItem
		offset         int64
		storedSize     int64
		encrypted      bool
		compressed     bool
		compressedSize int64
		missing        bool
	}

	packTmp, err := os.CreateTemp(f.spoolDir, ".pack-*.tmp")
	if err != nil {
		return fmt.Errorf("create temp pack in %s: %w", f.spoolDir, err)
	}
	packTmpPath := packTmp.Name()
	defer func() {
		_ = packTmp.Close()
		_ = os.Remove(packTmpPath)
	}()

	var prepared []preparedEntry
	var trailerEntries []BatchTrailerEntry
	var packOffset int64

	for _, it := range items {
		fullPath := filepath.Join(f.spoolDir, it.spoolFile)
		raw, err := os.ReadFile(fullPath)
		if err != nil {
			if errors.Is(err, os.ErrNotExist) {
				log.Printf("[spool] warning: missing spool file %s for %s; skipping", fullPath, it.path)
				prepared = append(prepared, preparedEntry{item: it, missing: true})
				continue
			}
			return fmt.Errorf("read spool file %s: %w", fullPath, err)
		}

		payload := raw
		compressed := false
		var compressedSize int64
		if f.opts.ZstdEnabled {
			if zdata, ok := maybeCompressZstd(it.path, raw); ok {
				payload = zdata
				compressed = true
				compressedSize = int64(len(zdata))
			}
		}

		offset := packOffset
		var storedSize int64
		encrypted := f.cipher != nil
		if encrypted {
			var encBuf bytes.Buffer
			if _, _, err := f.cipher.EncryptStream(&encBuf, bytes.NewReader(payload)); err != nil {
				return fmt.Errorf("encrypt spooled file %s: %w", it.path, err)
			}
			if _, err := packTmp.Write(encBuf.Bytes()); err != nil {
				return fmt.Errorf("write temp pack %s: %w", packTmpPath, err)
			}
			storedSize = int64(encBuf.Len())
		} else {
			if _, err := packTmp.Write(payload); err != nil {
				return fmt.Errorf("write temp pack %s: %w", packTmpPath, err)
			}
			storedSize = int64(len(payload))
		}
		packOffset += storedSize

		prepared = append(prepared, preparedEntry{
			item:           it,
			offset:         offset,
			storedSize:     storedSize,
			encrypted:      encrypted,
			compressed:     compressed,
			compressedSize: compressedSize,
		})
		trailerEntries = append(trailerEntries, BatchTrailerEntry{
			Path:           it.path,
			Offset:         offset,
			Size:           storedSize,
			PlainSize:      int64(len(raw)),
			Encrypted:      encrypted,
			Compressed:     compressed,
			CompressedSize: compressedSize,
			SHA256:         it.sha256,
			ModTime:        it.modTime.Unix(),
		})
	}

	if len(trailerEntries) == 0 {
		f.mu.Lock()
		for _, pe := range prepared {
			if pe.missing {
				if parent, base, ok := f.lookupParentLocked(pe.item.path); ok {
					if n, exists := parent.Children[base]; exists && n.SpoolFile == pe.item.spoolFile {
						delete(parent.Children, base)
					}
				}
			}
		}
		_ = f.saveLocked(false)
		f.mu.Unlock()
		return nil
	}

	trailerBytes, err := EncodeBatchTrailer(BatchTrailer{
		Version:   1,
		CreatedAt: time.Now().Unix(),
		Files:     trailerEntries,
	}, f.cipher)
	if err != nil {
		return fmt.Errorf("encode spool batch trailer: %w", err)
	}
	if _, err := packTmp.Write(trailerBytes); err != nil {
		return fmt.Errorf("write spool trailer to %s: %w", packTmpPath, err)
	}
	totalSize := packOffset + int64(len(trailerBytes))
	if _, err := packTmp.Seek(0, io.SeekStart); err != nil {
		return fmt.Errorf("seek temp pack %s: %w", packTmpPath, err)
	}

	packName := fmt.Sprintf("tgfs_b_%s.pack", randHex6())
	parts, _, err := f.store.UploadStream(context.Background(), packTmp, totalSize, packName, "tgfs batch pack")
	if err != nil {
		return fmt.Errorf("upload spool batch %s (%d files, %d bytes): %w", packName, len(trailerEntries), totalSize, err)
	}
	if len(parts) == 0 {
		return fmt.Errorf("upload spool batch %s returned no parts", packName)
	}
	msgID := parts[0].MessageID
	botID := parts[0].BotID

	var removeFiles []string
	f.mu.Lock()
	liveCount := 0
	deadFiles := 0
	var deadBytes int64
	var committedNodes []*Node
	for _, pe := range prepared {
		if pe.missing {
			continue
		}
		// O(1) lookup via bbolt spool bucket (immune to rename or move-to-trash mid-upload).
		node, ok := f.lookupSpoolNodeLocked(pe.item.spoolFile)
		if !ok {
			node, ok = f.findNodeBySpoolFileLocked(pe.item.spoolFile)
		}
		if ok && !node.IsDir && node.SpoolFile == pe.item.spoolFile {
			node.SpoolFile = ""
			node.Encrypted = pe.encrypted
			node.Compressed = pe.compressed
			node.CompressedSize = pe.compressedSize
			node.EncSize = pe.storedSize
			node.Parts = []tgstore.UploadedPart{{
				MessageID: msgID,
				Offset:    pe.offset,
				Size:      pe.storedSize,
				BotID:     botID,
			}}
			committedNodes = append(committedNodes, node)
			liveCount++
		} else {
			deadFiles++
			deadBytes += pe.storedSize
		}
		removeFiles = append(removeFiles, pe.item.spoolFile)
	}
	if liveCount > 0 {
		f.meta.Batches[msgID] = &BatchMeta{
			MessageID:  msgID,
			TotalSize:  totalSize,
			DeadBytes:  deadBytes,
			TotalFiles: liveCount + deadFiles,
			DeadFiles:  deadFiles,
		}
	}
	saveErr := f.dbUpdateLocked(true, func(tx *bolt.Tx) error {
		for _, fn := range removeFiles {
			_ = f.deleteSpoolTx(tx, fn)
		}
		for _, n := range committedNodes {
			if err := f.putNodeTx(tx, n); err != nil {
				return err
			}
		}
		if liveCount > 0 {
			if err := f.putBatchTx(tx, msgID, f.meta.Batches[msgID]); err != nil {
				return err
			}
		}
		return nil
	})
	f.mu.Unlock()
	if saveErr != nil {
		return fmt.Errorf("save metadata after spool batch %s: %w", packName, saveErr)
	}

	if liveCount == 0 {
		_ = f.store.DeleteMessages(context.Background(), []int{msgID})
	} else {
		log.Printf("[spool] committed %s -> msg_id=%d (%d files, %d bytes)", packName, msgID, liveCount, totalSize)
	}

	// Only remove local spool files AFTER metadata.json is safely saved with Telegram MessageIDs.
	for _, fn := range removeFiles {
		_ = os.Remove(filepath.Join(f.spoolDir, fn))
	}
	return nil
}

func randHex6() string {
	var b [6]byte
	_, _ = rand.Read(b[:])
	return hex.EncodeToString(b[:])
}

// spoolWriteFile writes a small uploaded file atomically to data/spool/<id>.dat,
// persists metadata.json, and only then lets Close() return nil (201 Created).
type spoolWriteFile struct {
	ctx       context.Context
	fs        *FS
	path      string
	name      string
	tmpPath   string
	finalName string
	file      *os.File
	hasher    io.Writer
	hashSum   func() []byte
	written   int64
	closed    bool
}

func newSpoolWriteFile(ctx context.Context, f *FS, cleanPath string) (*spoolWriteFile, error) {
	if err := os.MkdirAll(f.spoolDir, 0o700); err != nil {
		return nil, fmt.Errorf("create spool dir %s: %w", f.spoolDir, err)
	}
	id := randHex6() + ".dat"
	tmpPath := filepath.Join(f.spoolDir, id+".tmp")
	fp, err := os.OpenFile(tmpPath, os.O_CREATE|os.O_WRONLY|os.O_TRUNC, 0o600)
	if err != nil {
		return nil, fmt.Errorf("create spool file %s: %w", tmpPath, err)
	}
	h := sha256.New()
	return &spoolWriteFile{
		ctx:       ctx,
		fs:        f,
		path:      cleanPath,
		name:      path.Base(cleanPath),
		tmpPath:   tmpPath,
		finalName: id,
		file:      fp,
		hasher:    h,
		hashSum:   func() []byte { return h.Sum(nil) },
	}, nil
}

func (w *spoolWriteFile) Write(p []byte) (int, error) {
	if w.closed {
		return 0, os.ErrClosed
	}
	n, err := w.file.Write(p)
	if n > 0 {
		w.written += int64(n)
		_, _ = w.hasher.Write(p[:n])
	}
	return n, err
}

func (w *spoolWriteFile) Read([]byte) (int, error)           { return 0, os.ErrInvalid }
func (w *spoolWriteFile) Seek(int64, int) (int64, error)     { return 0, os.ErrInvalid }
func (w *spoolWriteFile) Readdir(int) ([]os.FileInfo, error) { return nil, os.ErrInvalid }
func (w *spoolWriteFile) Stat() (os.FileInfo, error) {
	return fileInfo{name: w.name, size: w.written, modTime: time.Now().UTC()}, nil
}

func (w *spoolWriteFile) Close() error {
	if w.closed {
		return nil
	}
	w.closed = true
	if w.ctx.Err() != nil {
		_ = w.file.Close()
		_ = os.Remove(w.tmpPath)
		return w.ctx.Err()
	}
	if err := w.file.Sync(); err != nil {
		_ = w.file.Close()
		_ = os.Remove(w.tmpPath)
		return fmt.Errorf("sync spool file %s: %w", w.tmpPath, err)
	}
	if err := w.file.Close(); err != nil {
		_ = os.Remove(w.tmpPath)
		return fmt.Errorf("close spool file %s: %w", w.tmpPath, err)
	}
	finalPath := filepath.Join(w.fs.spoolDir, w.finalName)
	if err := os.Rename(w.tmpPath, finalPath); err != nil {
		_ = os.Remove(w.tmpPath)
		return fmt.Errorf("commit spool file %s: %w", finalPath, err)
	}

	sumHex := hex.EncodeToString(w.hashSum())
	now := time.Now().UTC()

	// Dedup check before keeping a duplicate spool copy.
	if w.fs.opts.DedupEnabled && sumHex != "" && w.written > 0 {
		w.fs.mu.Lock()
		if src := w.fs.findDedupSourceLocked(sumHex, w.written, w.fs.cipher != nil); src != nil {
			if delIDs, compIDs, ok := w.fs.dedupCloneLocked(w.path, sumHex, w.written, w.fs.cipher != nil, src, now); ok {
				err := w.fs.saveLocked(true)
				w.fs.mu.Unlock()
				_ = os.Remove(finalPath)
				if len(delIDs) > 0 {
					w.fs.safeDeleteMessages(context.Background(), delIDs)
				}
				if len(compIDs) > 0 {
					w.fs.scheduleCompaction(compIDs)
				}
				return err
			}
		}
		w.fs.mu.Unlock()
	}

	w.fs.mu.Lock()
	parent, base, ok := w.fs.lookupParentLocked(w.path)
	if !ok {
		w.fs.mu.Unlock()
		_ = os.Remove(finalPath)
		return os.ErrNotExist
	}
	var oldSpool string
	var trashed bool
	if prev, exists := parent.Children[base]; exists && !prev.IsDir {
		if w.fs.canTrashLocked(prev) {
			trashed = true
		} else {
			oldSpool = prev.SpoolFile
		}
	}
	oldParts := w.fs.overwriteTargetLocked(parent, base)
	var oldNode *Node
	if !trashed {
		oldNode = parent.Children[base]
	}
	newNode := &Node{
		ID:        w.fs.allocNodeIDLocked(),
		Name:      base,
		IsDir:     false,
		Size:      w.written,
		EncSize:   w.written,
		Encrypted: w.fs.cipher != nil,
		SHA256:    sumHex,
		ModTime:   now,
		SpoolFile: w.finalName,
	}
	parent.Children[base] = newNode
	parent.ModTime = now
	var delIDs, compactIDs []int
	if trashed {
		delIDs, compactIDs = w.fs.sweepTrashLocked()
	}
	if len(oldParts) > 0 {
		d, c := w.fs.markPartsDeletedLocked(oldParts)
		delIDs = append(delIDs, d...)
		compactIDs = append(compactIDs, c...)
	}
	var err error
	if trashed {
		err = w.fs.syncAllToBoltLocked(false)
	} else {
		err = w.fs.dbUpdateLocked(false, func(tx *bolt.Tx) error {
			parentID := w.fs.ensureNodeIDLocked(parent)
			if oldNode != nil {
				if err := w.fs.deleteSubtreeTx(tx, parentID, oldNode); err != nil {
					return err
				}
			}
			if err := w.fs.putNodeTx(tx, newNode); err != nil {
				return err
			}
			if err := w.fs.linkChildTx(tx, parentID, newNode.ID); err != nil {
				return err
			}
			if err := w.fs.putSpoolTx(tx, w.finalName, newNode.ID); err != nil {
				return err
			}
			return w.fs.putNodeTx(tx, parent)
		})
	}
	w.fs.mu.Unlock()
	if err != nil {
		_ = os.Remove(finalPath)
		return err
	}
	if oldSpool != "" && oldSpool != w.finalName {
		_ = os.Remove(filepath.Join(w.fs.spoolDir, oldSpool))
	}
	if len(delIDs) > 0 {
		w.fs.safeDeleteMessages(context.Background(), delIDs)
	}
	if len(compactIDs) > 0 {
		w.fs.scheduleCompaction(compactIDs)
	}
	w.fs.notifySpool()
	return nil
}

// spoolReadFile wraps an open local spool file to implement webdav.File.
type spoolReadFile struct {
	f    *os.File
	info fileInfo
}

func (r *spoolReadFile) Read(p []byte) (int, error)               { return r.f.Read(p) }
func (r *spoolReadFile) Write([]byte) (int, error)                { return 0, os.ErrInvalid }
func (r *spoolReadFile) Seek(off int64, whence int) (int64, error) { return r.f.Seek(off, whence) }
func (r *spoolReadFile) Readdir(int) ([]os.FileInfo, error)       { return nil, os.ErrInvalid }
func (r *spoolReadFile) Stat() (os.FileInfo, error)               { return r.info, nil }
func (r *spoolReadFile) Close() error                             { return r.f.Close() }
