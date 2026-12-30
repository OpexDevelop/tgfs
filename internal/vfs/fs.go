package vfs

import (
	"bytes"
	"compress/gzip"
	"context"
	"crypto/cipher"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"hash"
	"io"
	"io/fs"
	"log"
	"os"
	"path"
	"path/filepath"
	"sort"
	"strings"
	"sync"
	"time"

	"golang.org/x/net/webdav"

	tgcrypto "tgwebdav/internal/crypto"
	"tgwebdav/internal/tgstore"
)

type ctxKeyExpectedSize struct{}

// WithExpectedSize attaches the HTTP Content-Length of a PUT upload to ctx
// so VFS can stream directly to Telegram with known size and real progress.
func WithExpectedSize(ctx context.Context, size int64) context.Context {
	return context.WithValue(ctx, ctxKeyExpectedSize{}, size)
}

func expectedSizeFromCtx(ctx context.Context) int64 {
	if v, ok := ctx.Value(ctxKeyExpectedSize{}).(int64); ok {
		return v
	}
	return -1
}

// Options configures VFS behavior including small-file batching, GC, encryption and read-only mode.
type Options struct {
	EncryptionKey    string
	ReadOnly         bool
	SyncMetaToTG     bool
	BatchEnabled     bool
	BatchSyncCommit  bool
	BatchMaxFileMB   int
	BatchMaxSizeMB   int
	BatchIdleSec     int
	BatchGCRatio     float64
	BatchGCMinDeadMB int
}

// FSStats reports filesystem and batch metrics for /healthz.
type FSStats struct {
	Files         int     `json:"files"`
	Dirs          int     `json:"dirs"`
	TotalBytes    int64   `json:"total_bytes"`
	Batches       int     `json:"batches"`
	BatchDeadMB   float64 `json:"batch_dead_mb"`
	ActiveReaders int     `json:"active_readers"`
	ReadOnly      bool    `json:"read_only"`
	Encrypted     bool    `json:"encrypted"`
}

// Node represents a virtual file or directory stored in metadata.json.
type Node struct {
	Name           string                 `json:"name"`
	IsDir          bool                   `json:"is_dir"`
	Size           int64                  `json:"size"`     // Plaintext size exposed to WebDAV clients.
	EncSize        int64                  `json:"enc_size"` // Stored Telegram size (differs when encrypted).
	Encrypted      bool                   `json:"encrypted"`
	SHA256         string                 `json:"sha256,omitempty"`
	ModTime        time.Time              `json:"mod_time"`
	Parts          []tgstore.UploadedPart `json:"parts,omitempty"`
	PendingBatchID int64                  `json:"-"` // Non-zero only while inside an uncommitted streaming batch.
	Children       map[string]*Node       `json:"children,omitempty"`
}

// BatchMeta tracks live vs deleted bytes inside a packed Telegram batch message for automatic GC.
type BatchMeta struct {
	MessageID  int   `json:"message_id"`
	TotalSize  int64 `json:"total_size"`
	DeadBytes  int64 `json:"dead_bytes"`
	TotalFiles int   `json:"total_files"`
	DeadFiles  int   `json:"dead_files"`
}

// Metadata is the persisted virtual filesystem index.
type Metadata struct {
	Version       int                `json:"version"`
	UpdatedAt     time.Time          `json:"updated_at"`
	MetaMsgID     int                `json:"meta_msg_id,omitempty"`
	PrevMetaMsgID int                `json:"prev_meta_msg_id,omitempty"`
	MetaHistory   []int              `json:"meta_history,omitempty"`
	Batches       map[int]*BatchMeta `json:"batches,omitempty"`
	Root          *Node              `json:"root"`
}

type pendingBatchFile struct {
	path   string
	offset int64
	size   int64
}

type activeBatch struct {
	id     int64
	name   string
	stream *tgstore.BatchStream
	files  []pendingBatchFile
	timer  *time.Timer
}

// FS implements golang.org/x/net/webdav.FileSystem backed by Telegram messages.
type FS struct {
	mu       sync.RWMutex
	meta     Metadata
	metaPath string
	opts     Options
	store    *tgstore.Store
	dirty    bool
	hadLocal bool

	batchMu        sync.Mutex
	curBatch       *activeBatch
	nextBatchID    int64
	batchUploadSem chan struct{}

	// Reader refcounting prevents GC or overwrites from deleting a Telegram message while a client is reading it.
	readerMu       sync.Mutex
	readerCount    map[int]int
	pendingDeletes map[int]bool

	// Single-worker GC queue prevents FLOOD_WAIT storms on bulk rm -rf.
	gcMu     sync.Mutex
	gcQueued map[int]bool
	gcQueue  chan int
}

// New creates or loads the virtual filesystem from dataDir/metadata.json.
func New(store *tgstore.Store, dataDir string, opts Options) (*FS, error) {
	if err := os.MkdirAll(dataDir, 0o700); err != nil {
		return nil, err
	}
	if opts.BatchMaxFileMB <= 0 {
		opts.BatchMaxFileMB = 16
	}
	if opts.BatchMaxSizeMB <= 0 {
		opts.BatchMaxSizeMB = 256
	}
	if opts.BatchIdleSec <= 0 {
		opts.BatchIdleSec = 8
	}
	if opts.BatchGCRatio <= 0 || opts.BatchGCRatio > 1 {
		opts.BatchGCRatio = 0.85
	}
	if opts.BatchGCMinDeadMB < 0 {
		opts.BatchGCMinDeadMB = 32
	}

	f := &FS{
		metaPath:       filepath.Join(dataDir, "metadata.json"),
		opts:           opts,
		store:          store,
		batchUploadSem: make(chan struct{}, 4),
		readerCount:    make(map[int]int),
		pendingDeletes: make(map[int]bool),
		gcQueued:       make(map[int]bool),
		gcQueue:        make(chan int, 256),
	}

	if err := f.load(); err != nil {
		return nil, err
	}
	return f, nil
}

// StartGCWorker runs the single background compaction worker until ctx is canceled.
func (f *FS) StartGCWorker(ctx context.Context) {
	go func() {
		for {
			select {
			case <-ctx.Done():
				return
			case msgID := <-f.gcQueue:
				if err := f.compactBatch(ctx, msgID); err != nil && !errors.Is(err, context.Canceled) {
					log.Printf("[batch-gc] compact msg_id=%d failed: %v", msgID, err)
				}
				f.gcMu.Lock()
				delete(f.gcQueued, msgID)
				f.gcMu.Unlock()
			}
		}
	}()
}

// HadLocalMetadata reports whether a local metadata.json existed before startup.
func (f *FS) HadLocalMetadata() bool {
	return f.hadLocal
}

// Stats returns filesystem metrics for /healthz.
func (f *FS) Stats() FSStats {
	f.mu.RLock()
	var files, dirs int
	var totalBytes int64
	var walk func(n *Node)
	walk = func(n *Node) {
		if n.IsDir {
			dirs++
			for _, ch := range n.Children {
				walk(ch)
			}
			return
		}
		files++
		totalBytes += n.Size
	}
	if f.meta.Root != nil {
		walk(f.meta.Root)
	}
	batches := len(f.meta.Batches)
	var deadBytes int64
	for _, b := range f.meta.Batches {
		deadBytes += b.DeadBytes
	}
	f.mu.RUnlock()

	f.readerMu.Lock()
	activeReaders := 0
	for _, c := range f.readerCount {
		activeReaders += c
	}
	f.readerMu.Unlock()

	return FSStats{
		Files:         files,
		Dirs:          dirs,
		TotalBytes:    totalBytes,
		Batches:       batches,
		BatchDeadMB:   float64(deadBytes) / (1024 * 1024),
		ActiveReaders: activeReaders,
		ReadOnly:      f.opts.ReadOnly,
		Encrypted:     f.opts.EncryptionKey != "",
	}
}

func (f *FS) load() error {
	data, err := os.ReadFile(f.metaPath)
	if os.IsNotExist(err) {
		f.hadLocal = false
		f.meta = Metadata{
			Version:   2,
			UpdatedAt: time.Now().UTC(),
			Batches:   make(map[int]*BatchMeta),
			Root: &Node{
				Name:     "/",
				IsDir:    true,
				ModTime:  time.Now().UTC(),
				Children: make(map[string]*Node),
			},
		}
		return f.saveLocked(false)
	}
	if err != nil {
		return fmt.Errorf("read metadata: %w", err)
	}

	f.hadLocal = true
	var m Metadata
	if err := json.Unmarshal(data, &m); err != nil {
		return fmt.Errorf("parse metadata: %w", err)
	}
	if m.Root == nil {
		m.Root = &Node{
			Name:     "/",
			IsDir:    true,
			ModTime:  time.Now().UTC(),
			Children: make(map[string]*Node),
		}
	}
	if m.Batches == nil {
		m.Batches = make(map[int]*BatchMeta)
	}
	ensureChildrenMaps(m.Root)

	// Crash-safety: drop any dangling non-empty file nodes that had no committed Parts
	// (e.g. if the process was killed before an active batch was flushed).
	dropped := sanitizeOrphanNodes(m.Root, "/")
	f.meta = m
	f.seedStoreOwnersLocked()
	if dropped > 0 {
		log.Printf("[vfs] crash-recovery: removed %d uncommitted file node(s) without Telegram Parts", dropped)
		return f.saveLocked(true)
	}
	return nil
}

func sanitizeOrphanNodes(n *Node, curPath string) int {
	if !n.IsDir {
		return 0
	}
	dropped := 0
	for name, ch := range n.Children {
		childPath := path.Join(curPath, name)
		if !ch.IsDir && ch.Size > 0 && len(ch.Parts) == 0 {
			log.Printf("[vfs] crash-recovery: dropping uncommitted file %s (size=%d)", childPath, ch.Size)
			delete(n.Children, name)
			dropped++
			continue
		}
		if ch.IsDir {
			dropped += sanitizeOrphanNodes(ch, childPath)
		}
	}
	return dropped
}

// encodeMetadataSnapshot serializes Metadata -> gzip -> optional TGWDENC1 AES-256-GCM.
func encodeMetadataSnapshot(m Metadata, encKey string) ([]byte, error) {
	raw, err := json.Marshal(m)
	if err != nil {
		return nil, err
	}
	var gzBuf bytes.Buffer
	gw := gzip.NewWriter(&gzBuf)
	if _, err := gw.Write(raw); err != nil {
		return nil, err
	}
	if err := gw.Close(); err != nil {
		return nil, err
	}
	if encKey == "" {
		return gzBuf.Bytes(), nil
	}
	var encBuf bytes.Buffer
	if _, _, err := tgcrypto.EncryptStream(&encBuf, bytes.NewReader(gzBuf.Bytes()), encKey); err != nil {
		return nil, err
	}
	return encBuf.Bytes(), nil
}

// decodeMetadataSnapshot transparently handles TGWDENC2/TGWDENC1-encrypted, gzipped, or legacy plain JSON snapshots.
func decodeMetadataSnapshot(raw []byte, encKey string) (Metadata, error) {
	data := raw
	if tgcrypto.IsEncryptedHeader(data) {
		if encKey == "" {
			return Metadata{}, fmt.Errorf("metadata snapshot is encrypted; set encryption_key or encryption_key_file")
		}
		dec, err := tgcrypto.DecryptAll(data, encKey)
		if err != nil {
			return Metadata{}, fmt.Errorf("decrypt metadata: %w", err)
		}
		data = dec
	}

	if len(data) >= 2 && data[0] == 0x1f && data[1] == 0x8b {
		gr, err := gzip.NewReader(bytes.NewReader(data))
		if err != nil {
			return Metadata{}, fmt.Errorf("gunzip metadata: %w", err)
		}
		defer gr.Close()
		unpacked, err := io.ReadAll(gr)
		if err != nil {
			return Metadata{}, fmt.Errorf("read gunzipped metadata: %w", err)
		}
		data = unpacked
	}

	var m Metadata
	if err := json.Unmarshal(data, &m); err != nil {
		return Metadata{}, err
	}
	if m.Root == nil {
		return Metadata{}, fmt.Errorf("metadata root is nil")
	}
	return m, nil
}

// RestoreFromTG tries to restore metadata.json from the Telegram channel's description marker
// (tgwebdav:meta=<msgID>) or pinned message when starting without a local database.
func (f *FS) RestoreFromTG(ctx context.Context) error {
	if f.store == nil || f.hadLocal {
		return nil
	}
	aboutMsgID, pinnedMsgID, _, err := f.store.GetChannelMetaHint(ctx)
	if err != nil {
		return fmt.Errorf("get channel meta hint: %w", err)
	}

	candidates := make([]int, 0, 2)
	if aboutMsgID > 0 {
		candidates = append(candidates, aboutMsgID)
	}
	if pinnedMsgID > 0 && pinnedMsgID != aboutMsgID {
		candidates = append(candidates, pinnedMsgID)
	}
	if len(candidates) == 0 {
		log.Printf("[vfs] no existing metadata snapshot found in Telegram channel; starting fresh")
		return nil
	}

	for _, msgID := range candidates {
		raw, derr := f.store.DownloadAll(ctx, msgID)
		if derr != nil {
			log.Printf("[vfs] warning: failed to download metadata msg=%d: %v", msgID, derr)
			continue
		}
		m, jerr := decodeMetadataSnapshot(raw, f.opts.EncryptionKey)
		if jerr != nil {
			log.Printf("[vfs] warning: msg=%d could not be decoded as tgwebdav metadata: %v", msgID, jerr)
			continue
		}
		if m.Batches == nil {
			m.Batches = make(map[int]*BatchMeta)
		}
		ensureChildrenMaps(m.Root)
		sanitizeOrphanNodes(m.Root, "/")
		m.MetaMsgID = msgID

		f.mu.Lock()
		f.meta = m
		f.seedStoreOwnersLocked()
		err = f.saveLocked(false)
		f.mu.Unlock()
		if err != nil {
			return err
		}
		log.Printf("[vfs] restored metadata.json from Telegram msg_id=%d (updated_at=%s)",
			msgID, m.UpdatedAt.Format(time.RFC3339))
		return nil
	}

	return nil
}

func (f *FS) seedStoreOwnersLocked() {
	if f.store == nil || f.meta.Root == nil {
		return
	}
	owners := make(map[int]int64)
	var walk func(n *Node)
	walk = func(n *Node) {
		if !n.IsDir {
			for _, p := range n.Parts {
				if p.MessageID > 0 && p.BotID > 0 {
					owners[p.MessageID] = p.BotID
				}
			}
			return
		}
		for _, ch := range n.Children {
			walk(ch)
		}
	}
	walk(f.meta.Root)
	f.store.SeedMessageOwners(owners)
}

func ensureChildrenMaps(n *Node) {
	if n.IsDir && n.Children == nil {
		n.Children = make(map[string]*Node)
	}
	for _, ch := range n.Children {
		ensureChildrenMaps(ch)
	}
}

// saveLocked atomically writes and fsyncs metadata.json before rename for crash durability.
func (f *FS) saveLocked(markDirty bool) error {
	f.meta.UpdatedAt = time.Now().UTC()
	if markDirty {
		f.dirty = true
	}
	data, err := json.MarshalIndent(f.meta, "", "  ")
	if err != nil {
		return err
	}
	tmp := f.metaPath + ".tmp"
	file, err := os.OpenFile(tmp, os.O_WRONLY|os.O_CREATE|os.O_TRUNC, 0o600)
	if err != nil {
		return err
	}
	if _, err := file.Write(data); err != nil {
		_ = file.Close()
		_ = os.Remove(tmp)
		return err
	}
	if err := file.Sync(); err != nil {
		_ = file.Close()
		_ = os.Remove(tmp)
		return err
	}
	if err := file.Close(); err != nil {
		_ = os.Remove(tmp)
		return err
	}
	return os.Rename(tmp, f.metaPath)
}

// BackupMetadataToTG uploads a gzipped (and encrypted when EncryptionKey is set) metadata snapshot
// to the Telegram channel, records prev_meta_msg_id, pins it, and updates the channel About marker.
func (f *FS) BackupMetadataToTG(ctx context.Context, force bool) error {
	if !f.opts.SyncMetaToTG || f.store == nil || f.opts.ReadOnly {
		return nil
	}

	if err := f.FlushActiveBatch(); err != nil {
		log.Printf("[vfs] warning: flush active batch before meta sync: %v", err)
	}

	f.mu.RLock()
	if !force && !f.dirty {
		f.mu.RUnlock()
		return nil
	}
	snap := f.meta
	prevID := snap.MetaMsgID
	snap.PrevMetaMsgID = prevID
	payload, err := encodeMetadataSnapshot(snap, f.opts.EncryptionKey)
	f.mu.RUnlock()
	if err != nil {
		return err
	}

	fileName := "metadata.json.gz"
	if f.opts.EncryptionKey != "" {
		fileName = "metadata.json.gz.enc"
	}
	caption := fmt.Sprintf("tgwebdav metadata (%s, prev=%d)", time.Now().UTC().Format(time.RFC3339), prevID)
	msgID, err := f.store.UploadBytes(ctx, payload, fileName, caption)
	if err != nil {
		return err
	}

	if err := f.store.UpdateChannelMetaHint(ctx, msgID); err != nil {
		log.Printf("[vfs] warning: update channel meta hint: %v", err)
	}

	var toDelete []int
	f.mu.Lock()
	f.meta.PrevMetaMsgID = prevID
	f.meta.MetaMsgID = msgID
	f.meta.MetaHistory = append(f.meta.MetaHistory, msgID)
	const keepHistory = 3
	if len(f.meta.MetaHistory) > keepHistory {
		excess := len(f.meta.MetaHistory) - keepHistory
		toDelete = append(toDelete, f.meta.MetaHistory[:excess]...)
		f.meta.MetaHistory = append([]int(nil), f.meta.MetaHistory[excess:]...)
	}
	f.dirty = false
	_ = f.saveLocked(false)
	f.mu.Unlock()

	if len(toDelete) > 0 {
		_ = f.store.DeleteMessages(ctx, toDelete)
	}
	log.Printf("[meta-sync] %s backed up to msg_id=%d (prev=%d, %d bytes)", fileName, msgID, prevID, len(payload))
	return nil
}

func cleanPath(name string) string {
	name = strings.ReplaceAll(name, "\\", "/")
	if !strings.HasPrefix(name, "/") {
		name = "/" + name
	}
	c := path.Clean(name)
	if c == "." {
		return "/"
	}
	return c
}

func splitPath(clean string) []string {
	if clean == "/" {
		return nil
	}
	return strings.Split(strings.TrimPrefix(clean, "/"), "/")
}

func (f *FS) lookupLocked(clean string) (*Node, bool) {
	parts := splitPath(clean)
	cur := f.meta.Root
	for _, p := range parts {
		if !cur.IsDir {
			return nil, false
		}
		next, ok := cur.Children[p]
		if !ok {
			return nil, false
		}
		cur = next
	}
	return cur, true
}

func (f *FS) lookupParentLocked(clean string) (parent *Node, base string, ok bool) {
	if clean == "/" {
		return nil, "", false
	}
	dir := path.Dir(clean)
	base = path.Base(clean)
	parent, exists := f.lookupLocked(dir)
	if !exists || !parent.IsDir {
		return nil, "", false
	}
	return parent, base, true
}

func collectParts(n *Node, out *[]tgstore.UploadedPart) {
	if !n.IsDir {
		*out = append(*out, n.Parts...)
		return
	}
	for _, ch := range n.Children {
		collectParts(ch, out)
	}
}

func hasPendingNode(n *Node) bool {
	if !n.IsDir {
		return n.PendingBatchID != 0
	}
	for _, ch := range n.Children {
		if hasPendingNode(ch) {
			return true
		}
	}
	return false
}

// acquireReaders increments open reader refcounts for all message IDs referenced by parts.
func (f *FS) acquireReaders(parts []tgstore.UploadedPart) []int {
	if len(parts) == 0 {
		return nil
	}
	seen := make(map[int]bool, len(parts))
	ids := make([]int, 0, len(parts))
	f.readerMu.Lock()
	for _, p := range parts {
		if p.MessageID > 0 && !seen[p.MessageID] {
			seen[p.MessageID] = true
			ids = append(ids, p.MessageID)
			f.readerCount[p.MessageID]++
		}
	}
	f.readerMu.Unlock()
	return ids
}

// releaseReaders decrements open reader refcounts and deletes any messages whose deletion was deferred.
func (f *FS) releaseReaders(ids []int) {
	if len(ids) == 0 {
		return
	}
	var readyToDelete []int
	f.readerMu.Lock()
	for _, id := range ids {
		if c := f.readerCount[id]; c > 1 {
			f.readerCount[id] = c - 1
		} else {
			delete(f.readerCount, id)
			if f.pendingDeletes[id] {
				delete(f.pendingDeletes, id)
				readyToDelete = append(readyToDelete, id)
			}
		}
	}
	f.readerMu.Unlock()

	if len(readyToDelete) > 0 && f.store != nil {
		go func(delIDs []int) {
			dctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
			defer cancel()
			if err := f.store.DeleteMessages(dctx, delIDs); err != nil {
				log.Printf("[vfs] warning: deferred delete TG messages %v failed: %v", delIDs, err)
			}
		}(readyToDelete)
	}
}

// safeDeleteMessages deletes messages immediately if no active readers hold them,
// otherwise defers deletion until the last reader closes.
func (f *FS) safeDeleteMessages(ctx context.Context, ids []int) {
	if len(ids) == 0 || f.store == nil {
		return
	}
	var immediate []int
	f.readerMu.Lock()
	for _, id := range ids {
		if f.readerCount[id] > 0 {
			f.pendingDeletes[id] = true
		} else {
			immediate = append(immediate, id)
		}
	}
	f.readerMu.Unlock()

	if len(immediate) > 0 {
		if err := f.store.DeleteMessages(ctx, immediate); err != nil {
			log.Printf("[vfs] warning: failed to delete TG messages %v: %v", immediate, err)
		}
	}
}

// markPartsDeletedLocked accounts for removed file parts: standalone messages are returned for deletion,
// while batched slices increment DeadBytes/DeadFiles and trigger GC only when BOTH ratio >= BatchGCRatio
// AND DeadBytes >= BatchGCMinDeadMB (avoiding expensive write amplification in Telegram).
func (f *FS) markPartsDeletedLocked(parts []tgstore.UploadedPart) (deleteMsgIDs []int, compactBatchIDs []int) {
	type sliceKey struct {
		msgID  int
		offset int64
		size   int64
	}
	seenDirect := make(map[int]bool)
	seenCompact := make(map[int]bool)
	seenSlices := make(map[sliceKey]bool)
	minDeadBytes := int64(f.opts.BatchGCMinDeadMB) * 1024 * 1024

	for _, p := range parts {
		if p.MessageID <= 0 {
			continue
		}
		bm, isBatch := f.meta.Batches[p.MessageID]
		if !isBatch {
			// Refcount check: keep Telegram message if any live copied node still references it.
			if f.countMessageRefsLocked(p.MessageID) > 0 {
				continue
			}
			if !seenDirect[p.MessageID] {
				seenDirect[p.MessageID] = true
				deleteMsgIDs = append(deleteMsgIDs, p.MessageID)
			}
			continue
		}
		sk := sliceKey{msgID: p.MessageID, offset: p.Offset, size: p.Size}
		if seenSlices[sk] {
			continue
		}
		seenSlices[sk] = true
		// Refcount check: keep batch slice alive if any live copied node still references it.
		if f.isBatchSliceReferencedLocked(p.MessageID, p.Offset, p.Size) {
			continue
		}
		bm.DeadBytes += p.Size
		bm.DeadFiles++
		if bm.DeadFiles >= bm.TotalFiles || bm.DeadBytes >= bm.TotalSize {
			delete(f.meta.Batches, p.MessageID)
			if !seenDirect[p.MessageID] {
				seenDirect[p.MessageID] = true
				deleteMsgIDs = append(deleteMsgIDs, p.MessageID)
			}
		} else if bm.TotalSize > 0 &&
			bm.DeadBytes >= minDeadBytes &&
			float64(bm.DeadBytes)/float64(bm.TotalSize) >= f.opts.BatchGCRatio {
			if !seenCompact[p.MessageID] {
				seenCompact[p.MessageID] = true
				compactBatchIDs = append(compactBatchIDs, p.MessageID)
			}
		}
	}
	return deleteMsgIDs, compactBatchIDs
}

func (f *FS) scheduleCompaction(batchIDs []int) {
	if f.store == nil {
		return
	}
	for _, id := range batchIDs {
		f.gcMu.Lock()
		if f.gcQueued[id] {
			f.gcMu.Unlock()
			continue
		}
		f.gcQueued[id] = true
		f.gcMu.Unlock()

		select {
		case f.gcQueue <- id:
		default:
			f.gcMu.Lock()
			delete(f.gcQueued, id)
			f.gcMu.Unlock()
		}
	}
}

type liveBatchRef struct {
	fullPath string
	offset   int64
	size     int64
}

func findLiveNodesInBatch(n *Node, curPath string, msgID int, out *[]liveBatchRef) {
	if !n.IsDir {
		if len(n.Parts) == 1 && n.Parts[0].MessageID == msgID {
			*out = append(*out, liveBatchRef{
				fullPath: curPath,
				offset:   n.Parts[0].Offset,
				size:     n.Parts[0].Size,
			})
		}
		return
	}
	for name, ch := range n.Children {
		childPath := path.Join(curPath, name)
		findLiveNodesInBatch(ch, childPath, msgID, out)
	}
}

// compactBatch reads all still-live files from an old partially-deleted batch bypassing the LRU cache,
// merges them into the active batch (avoiding tiny orphan GC packs), and safely deletes the old message.
func (f *FS) compactBatch(ctx context.Context, oldMsgID int) error {
	f.mu.RLock()
	var refs []liveBatchRef
	findLiveNodesInBatch(f.meta.Root, "/", oldMsgID, &refs)
	f.mu.RUnlock()

	if len(refs) == 0 {
		f.mu.Lock()
		delete(f.meta.Batches, oldMsgID)
		_ = f.saveLocked(true)
		f.mu.Unlock()
		f.safeDeleteMessages(ctx, []int{oldMsgID})
		return nil
	}

	log.Printf("[batch-gc] compacting batch msg_id=%d (%d live files, bypassing LRU)", oldMsgID, len(refs))

	type relocated struct {
		path      string
		newOffset int64
		size      int64
	}

	f.batchMu.Lock()
	defer f.batchMu.Unlock()

	if err := f.ensureActiveBatchLocked(0); err != nil {
		return err
	}
	b := f.curBatch
	if b.timer != nil {
		b.timer.Stop()
	}

	type sliceLoc struct {
		offset int64
		size   int64
	}
	relocatedSlices := make(map[sliceLoc]sliceLoc)
	var moved []relocated
	for _, ref := range refs {
		if ctx.Err() != nil {
			return ctx.Err()
		}
		oldKey := sliceLoc{offset: ref.offset, size: ref.size}
		if dest, alreadyCopied := relocatedSlices[oldKey]; alreadyCopied {
			b.files = append(b.files, pendingBatchFile{
				path:   ref.fullPath,
				offset: dest.offset,
				size:   dest.size,
			})
			moved = append(moved, relocated{path: ref.fullPath, newOffset: dest.offset, size: dest.size})
			continue
		}
		newOff := b.stream.Written()
		var copied int64
		for copied < ref.size {
			chunkLen := int64(512 * 1024)
			if ref.size-copied < chunkLen {
				chunkLen = ref.size - copied
			}
			// ReadRangeNoCache keeps hot media blocks in the reader LRU untouched.
			data, err := f.store.ReadRangeNoCache(ctx, oldMsgID, ref.offset+copied, chunkLen)
			if err != nil {
				return fmt.Errorf("read live file %s: %w", ref.fullPath, err)
			}
			if len(data) == 0 {
				break
			}
			if _, err := b.stream.Write(data); err != nil {
				return fmt.Errorf("write live file %s: %w", ref.fullPath, err)
			}
			copied += int64(len(data))
		}
		relocatedSlices[oldKey] = sliceLoc{offset: newOff, size: copied}
		b.files = append(b.files, pendingBatchFile{
			path:   ref.fullPath,
			offset: newOff,
			size:   copied,
		})
		moved = append(moved, relocated{path: ref.fullPath, newOffset: newOff, size: copied})
	}

	// Mark relocated nodes as pending on this batch before committing it cleanly.
	f.mu.Lock()
	for _, m := range moved {
		if node, ok := f.lookupLocked(m.path); ok && !node.IsDir && len(node.Parts) == 1 && node.Parts[0].MessageID == oldMsgID {
			node.PendingBatchID = b.id
		}
	}
	f.mu.Unlock()

	if err := f.flushActiveBatchLocked(); err != nil {
		// Restore PendingBatchID=0 on failure so oldMsgID remains valid.
		f.mu.Lock()
		for _, m := range moved {
			if node, ok := f.lookupLocked(m.path); ok && node.PendingBatchID == b.id {
				node.PendingBatchID = 0
			}
		}
		f.mu.Unlock()
		return fmt.Errorf("commit compacted batch: %w", err)
	}

	f.mu.Lock()
	delete(f.meta.Batches, oldMsgID)
	err := f.saveLocked(true)
	f.mu.Unlock()
	if err != nil {
		return err
	}

	// Safe delete defers removal if any client is still streaming from oldMsgID.
	f.safeDeleteMessages(ctx, []int{oldMsgID})
	log.Printf("[batch-gc] compacted msg_id=%d (%d live files merged & committed)", oldMsgID, len(moved))
	return nil
}

func (f *FS) ensureActiveBatchLocked(incomingBytes int64) error {
	maxBatchBytes := int64(f.opts.BatchMaxSizeMB) * 1024 * 1024
	if f.curBatch != nil && incomingBytes > 0 && f.curBatch.stream.Written()+incomingBytes > maxBatchBytes {
		if err := f.flushActiveBatchLocked(); err != nil {
			return err
		}
	}
	if f.curBatch == nil {
		f.nextBatchID++
		id := f.nextBatchID
		bname := fmt.Sprintf("tgwebdav_batch_%d_%d.pack", time.Now().Unix(), id)
		bs, err := f.store.StartBatch(bname, fmt.Sprintf("tgwebdav packed batch #%d", id))
		if err != nil {
			return err
		}
		f.curBatch = &activeBatch{
			id:     id,
			name:   bname,
			stream: bs,
		}
	}
	return nil
}

// FlushActiveBatch commits the currently open small-file streaming batch (if any) to Telegram
// and updates all its files' MessageIDs in metadata.json.
func (f *FS) FlushActiveBatch() error {
	f.batchMu.Lock()
	defer f.batchMu.Unlock()
	return f.flushActiveBatchLocked()
}

func (f *FS) flushActiveBatchLocked() error {
	b := f.curBatch
	if b == nil {
		return nil
	}
	if b.timer != nil {
		b.timer.Stop()
		b.timer = nil
	}
	f.curBatch = nil

	if len(b.files) == 0 || b.stream.Written() == 0 {
		b.stream.Abort(nil)
		return nil
	}

	// Append self-contained TGWDBAT1 trailer manifest (gzip + optional TGWDENC2) so this batch
	// can be recovered even if metadata.json is lost.
	var trailerEntries []BatchTrailerEntry
	f.mu.RLock()
	for _, pf := range b.files {
		if node, ok := f.lookupLocked(pf.path); ok && !node.IsDir && node.PendingBatchID == b.id {
			trailerEntries = append(trailerEntries, BatchTrailerEntry{
				Path:      pf.path,
				Offset:    pf.offset,
				Size:      pf.size,
				PlainSize: node.Size,
				Encrypted: node.Encrypted,
				SHA256:    node.SHA256,
				ModTime:   node.ModTime.Unix(),
			})
		}
	}
	f.mu.RUnlock()
	if len(trailerEntries) > 0 {
		trailerBytes, terr := EncodeBatchTrailer(BatchTrailer{
			Version:   1,
			CreatedAt: time.Now().Unix(),
			Files:     trailerEntries,
		}, f.opts.EncryptionKey)
		if terr != nil {
			log.Printf("[batch] warning: encode trailer for %s: %v", b.name, terr)
		} else if _, werr := b.stream.Write(trailerBytes); werr != nil {
			log.Printf("[batch] warning: write trailer for %s: %v", b.name, werr)
		}
	}

	totalSize := b.stream.Written()
	msgID, err := b.stream.Commit()
	if err != nil {
		// Roll back uncommitted new entries from VFS (keep entries that still had old Parts).
		f.mu.Lock()
		for _, pf := range b.files {
			if parent, base, ok := f.lookupParentLocked(pf.path); ok {
				if n, exists := parent.Children[base]; exists && n.PendingBatchID == b.id {
					if len(n.Parts) == 0 {
						delete(parent.Children, base)
					} else {
						n.PendingBatchID = 0
					}
				}
			}
		}
		_ = f.saveLocked(false)
		f.mu.Unlock()
		return fmt.Errorf("commit batch %s: %w", b.name, err)
	}

	f.mu.Lock()
	liveCount := 0
	deadFiles := 0
	var deadBytes int64
	for _, pf := range b.files {
		if node, ok := f.lookupLocked(pf.path); ok && !node.IsDir && node.PendingBatchID == b.id {
			node.PendingBatchID = 0
			node.Parts = []tgstore.UploadedPart{{
				MessageID: msgID,
				Offset:    pf.offset,
				Size:      pf.size,
				BotID:     b.stream.BotID(),
			}}
			liveCount++
		} else {
			deadFiles++
			deadBytes += pf.size
		}
	}
	if liveCount > 0 {
		f.meta.Batches[msgID] = &BatchMeta{
			MessageID:  msgID,
			TotalSize:  totalSize,
			DeadBytes:  deadBytes,
			TotalFiles: len(b.files),
			DeadFiles:  deadFiles,
		}
	}
	err = f.saveLocked(true)
	f.mu.Unlock()

	if liveCount == 0 && f.store != nil {
		_ = f.store.DeleteMessages(context.Background(), []int{msgID})
		return err
	}
	log.Printf("[batch] committed %s -> msg_id=%d (%d files, %d bytes)", b.name, msgID, liveCount, totalSize)
	return err
}

// Mkdir creates a directory in the virtual filesystem.
func (f *FS) Mkdir(_ context.Context, name string, _ os.FileMode) error {
	if f.opts.ReadOnly {
		return os.ErrPermission
	}
	clean := cleanPath(name)
	if clean == "/" {
		return os.ErrExist
	}
	f.mu.Lock()
	defer f.mu.Unlock()

	if _, exists := f.lookupLocked(clean); exists {
		return os.ErrExist
	}
	parent, base, ok := f.lookupParentLocked(clean)
	if !ok {
		return os.ErrNotExist
	}
	now := time.Now().UTC()
	parent.Children[base] = &Node{
		Name:     base,
		IsDir:    true,
		ModTime:  now,
		Children: make(map[string]*Node),
	}
	parent.ModTime = now
	return f.saveLocked(true)
}

// RemoveAll removes a file or directory tree, deletes standalone Telegram messages safely,
// and marks batched slices as dead (triggering single-worker GC compaction when threshold is reached).
func (f *FS) RemoveAll(ctx context.Context, name string) error {
	if f.opts.ReadOnly {
		return os.ErrPermission
	}
	clean := cleanPath(name)
	if clean == "/" {
		return os.ErrPermission
	}

	// If target contains any uncommitted batch files, flush first so Parts/BatchMeta stay consistent.
	f.mu.RLock()
	needFlush := false
	if node, exists := f.lookupLocked(clean); exists && hasPendingNode(node) {
		needFlush = true
	}
	f.mu.RUnlock()
	if needFlush {
		if err := f.FlushActiveBatch(); err != nil {
			log.Printf("[vfs] warning: flush before RemoveAll %s: %v", clean, err)
		}
	}

	f.mu.Lock()
	parent, base, ok := f.lookupParentLocked(clean)
	if !ok {
		f.mu.Unlock()
		return os.ErrNotExist
	}
	node, exists := parent.Children[base]
	if !exists {
		f.mu.Unlock()
		return os.ErrNotExist
	}
	var parts []tgstore.UploadedPart
	collectParts(node, &parts)
	delete(parent.Children, base)
	parent.ModTime = time.Now().UTC()
	deleteIDs, compactIDs := f.markPartsDeletedLocked(parts)
	if err := f.saveLocked(true); err != nil {
		f.mu.Unlock()
		return err
	}
	f.mu.Unlock()

	f.safeDeleteMessages(ctx, deleteIDs)
	if len(compactIDs) > 0 {
		f.scheduleCompaction(compactIDs)
	}
	return nil
}

// Rename moves or renames a file or directory purely in metadata (no re-upload).
// Flushes any pending batch nodes before moving and properly cleans up overwritten destinations.
func (f *FS) Rename(ctx context.Context, oldName, newName string) error {
	if f.opts.ReadOnly {
		return os.ErrPermission
	}
	oldClean := cleanPath(oldName)
	newClean := cleanPath(newName)
	if oldClean == newClean {
		return nil
	}
	if oldClean == "/" || newClean == "/" {
		return os.ErrPermission
	}
	if strings.HasPrefix(newClean, oldClean+"/") {
		return os.ErrInvalid
	}

	// Flush pending batch if source or overwritten target contains uncommitted batch files.
	f.mu.RLock()
	needFlush := false
	if src, exists := f.lookupLocked(oldClean); exists && hasPendingNode(src) {
		needFlush = true
	}
	if dst, exists := f.lookupLocked(newClean); exists && hasPendingNode(dst) {
		needFlush = true
	}
	f.mu.RUnlock()
	if needFlush {
		if err := f.FlushActiveBatch(); err != nil {
			return fmt.Errorf("flush pending batch before rename: %w", err)
		}
	}

	f.mu.Lock()
	oldParent, oldBase, ok := f.lookupParentLocked(oldClean)
	if !ok {
		f.mu.Unlock()
		return os.ErrNotExist
	}
	node, exists := oldParent.Children[oldBase]
	if !exists {
		f.mu.Unlock()
		return os.ErrNotExist
	}
	newParent, newBase, ok := f.lookupParentLocked(newClean)
	if !ok {
		f.mu.Unlock()
		return os.ErrNotExist
	}

	// Collect parts from any existing node at destination so we don't leak Telegram messages or DeadBytes.
	var overwrittenParts []tgstore.UploadedPart
	if existingDst, exists := newParent.Children[newBase]; exists {
		collectParts(existingDst, &overwrittenParts)
	}

	now := time.Now().UTC()
	delete(oldParent.Children, oldBase)
	oldParent.ModTime = now

	node.Name = newBase
	node.ModTime = now
	newParent.Children[newBase] = node
	newParent.ModTime = now

	deleteIDs, compactIDs := f.markPartsDeletedLocked(overwrittenParts)
	err := f.saveLocked(true)
	f.mu.Unlock()
	if err != nil {
		return err
	}

	f.safeDeleteMessages(ctx, deleteIDs)
	if len(compactIDs) > 0 {
		f.scheduleCompaction(compactIDs)
	}
	return nil
}

// Stat returns FileInfo for a virtual file or directory.
func (f *FS) Stat(_ context.Context, name string) (os.FileInfo, error) {
	clean := cleanPath(name)
	f.mu.RLock()
	node, exists := f.lookupLocked(clean)
	if !exists {
		f.mu.RUnlock()
		return nil, os.ErrNotExist
	}
	info := nodeInfo(node)
	f.mu.RUnlock()
	return info, nil
}

// OpenFile opens a directory or file for reading or writing.
func (f *FS) OpenFile(ctx context.Context, name string, flag int, _ os.FileMode) (webdav.File, error) {
	clean := cleanPath(name)
	isWrite := flag&(os.O_WRONLY|os.O_RDWR|os.O_CREATE|os.O_TRUNC) != 0

	if isWrite {
		if f.opts.ReadOnly {
			return nil, os.ErrPermission
		}
		if clean == "/" {
			return nil, os.ErrInvalid
		}
		f.mu.RLock()
		_, _, ok := f.lookupParentLocked(clean)
		f.mu.RUnlock()
		if !ok {
			return nil, os.ErrNotExist
		}
		expected := expectedSizeFromCtx(ctx)
		maxSmall := int64(f.opts.BatchMaxFileMB) * 1024 * 1024
		if f.opts.BatchEnabled && f.store != nil && expected > 0 && expected <= maxSmall {
			return newBatchWriteFile(ctx, f, clean, expected), nil
		}
		return newStreamWriteFile(ctx, f, clean, expected), nil
	}

	f.mu.RLock()
	node, exists := f.lookupLocked(clean)
	if !exists {
		f.mu.RUnlock()
		return nil, os.ErrNotExist
	}
	pendingBatch := node.PendingBatchID
	f.mu.RUnlock()

	if pendingBatch != 0 {
		if err := f.FlushActiveBatch(); err != nil {
			return nil, err
		}
	}

	f.mu.RLock()
	node, exists = f.lookupLocked(clean)
	if !exists {
		f.mu.RUnlock()
		return nil, os.ErrNotExist
	}
	if node.IsDir {
		children := make([]os.FileInfo, 0, len(node.Children))
		for _, ch := range node.Children {
			children = append(children, nodeInfo(ch))
		}
		sort.Slice(children, func(i, j int) bool {
			return children[i].Name() < children[j].Name()
		})
		info := nodeInfo(node)
		f.mu.RUnlock()
		return &dirHandle{info: info, children: children}, nil
	}

	snap := *node
	snap.Parts = append([]tgstore.UploadedPart(nil), node.Parts...)
	f.mu.RUnlock()

	heldIDs := f.acquireReaders(snap.Parts)
	return &readFile{
		ctx:           ctx,
		fs:            f,
		node:          snap,
		encryptionKey: f.opts.EncryptionKey,
		heldMsgIDs:    heldIDs,
	}, nil
}

type fileInfo struct {
	name    string
	size    int64
	isDir   bool
	modTime time.Time
}

func nodeInfo(n *Node) fileInfo {
	return fileInfo{
		name:    n.Name,
		size:    n.Size,
		isDir:   n.IsDir,
		modTime: n.ModTime,
	}
}

func (fi fileInfo) Name() string { return fi.name }
func (fi fileInfo) Size() int64  { return fi.size }
func (fi fileInfo) Mode() fs.FileMode {
	if fi.isDir {
		return fs.ModeDir | 0o755
	}
	return 0o644
}
func (fi fileInfo) ModTime() time.Time { return fi.modTime }
func (fi fileInfo) IsDir() bool        { return fi.isDir }
func (fi fileInfo) Sys() any           { return nil }

type dirHandle struct {
	info     fileInfo
	children []os.FileInfo
	pos      int
}

func (d *dirHandle) Close() error                   { return nil }
func (d *dirHandle) Read([]byte) (int, error)       { return 0, os.ErrInvalid }
func (d *dirHandle) Write([]byte) (int, error)      { return 0, os.ErrInvalid }
func (d *dirHandle) Seek(int64, int) (int64, error) { return 0, os.ErrInvalid }
func (d *dirHandle) Stat() (os.FileInfo, error)     { return d.info, nil }
func (d *dirHandle) Readdir(count int) ([]os.FileInfo, error) {
	if count <= 0 {
		res := d.children[d.pos:]
		d.pos = len(d.children)
		return res, nil
	}
	if d.pos >= len(d.children) {
		return nil, io.EOF
	}
	end := d.pos + count
	if end > len(d.children) {
		end = len(d.children)
	}
	res := d.children[d.pos:end]
	d.pos = end
	return res, nil
}

// batchWriteFile buffers a small file (<= batch_max_file_mb) without holding batchMu during network I/O,
// computes SHA256 on the fly, and appends atomically to the shared BatchStream in Close().
// This eliminates head-of-line blocking by slow clients and prevents partial/corrupt bytes in batches.
type batchWriteFile struct {
	ctx          context.Context
	fs           *FS
	path         string
	name         string
	expectedSize int64
	written      int64
	mtime        time.Time
	buf          bytes.Buffer
	hasher       hash.Hash
	semHeld      bool
	closed       bool
}

func newBatchWriteFile(ctx context.Context, f *FS, cleanPath string, expectedSize int64) *batchWriteFile {
	w := &batchWriteFile{
		ctx:          ctx,
		fs:           f,
		path:         cleanPath,
		name:         path.Base(cleanPath),
		expectedSize: expectedSize,
		mtime:        time.Now().UTC(),
		hasher:       sha256.New(),
	}
	if expectedSize > 0 && expectedSize <= 16*1024*1024 {
		w.buf.Grow(int(expectedSize))
	}
	return w
}

func (w *batchWriteFile) Write(p []byte) (int, error) {
	if !w.semHeld {
		select {
		case w.fs.batchUploadSem <- struct{}{}:
			w.semHeld = true
		case <-w.ctx.Done():
			return 0, w.ctx.Err()
		}
	}
	_, _ = w.hasher.Write(p)
	n, err := w.buf.Write(p)
	w.written += int64(n)
	return n, err
}

func (w *batchWriteFile) Read([]byte) (int, error)          { return 0, os.ErrInvalid }
func (w *batchWriteFile) Seek(int64, int) (int64, error)    { return 0, os.ErrInvalid }
func (w *batchWriteFile) Readdir(int) ([]os.FileInfo, error) { return nil, os.ErrInvalid }
func (w *batchWriteFile) Stat() (os.FileInfo, error) {
	return fileInfo{name: w.name, size: w.written, modTime: w.mtime}, nil
}

func (w *batchWriteFile) Close() error {
	if w.closed {
		return nil
	}
	w.closed = true
	if w.semHeld {
		defer func() { <-w.fs.batchUploadSem }()
	}

	if w.ctx.Err() != nil || (w.expectedSize > 0 && w.written < w.expectedSize) {
		abortErr := w.ctx.Err()
		if abortErr == nil {
			abortErr = io.ErrUnexpectedEOF
		}
		return abortErr
	}

	sumHex := hex.EncodeToString(w.hasher.Sum(nil))
	payload := w.buf.Bytes()
	encrypted := false

	if w.fs.opts.EncryptionKey != "" {
		var encBuf bytes.Buffer
		if _, _, err := tgcrypto.EncryptStream(&encBuf, bytes.NewReader(payload), w.fs.opts.EncryptionKey); err != nil {
			return fmt.Errorf("encrypt %s: %w", w.path, err)
		}
		payload = encBuf.Bytes()
		encrypted = true
	}

	storedSize := int64(len(payload))

	w.fs.batchMu.Lock()
	defer w.fs.batchMu.Unlock()

	if err := w.fs.ensureActiveBatchLocked(storedSize); err != nil {
		return err
	}
	b := w.fs.curBatch
	if b.timer != nil {
		b.timer.Stop()
	}

	startOff := b.stream.Written()
	if _, err := b.stream.Write(payload); err != nil {
		return fmt.Errorf("append %s to batch: %w", w.path, err)
	}

	b.files = append(b.files, pendingBatchFile{
		path:   w.path,
		offset: startOff,
		size:   storedSize,
	})

	now := time.Now().UTC()
	var oldParts []tgstore.UploadedPart

	w.fs.mu.Lock()
	parent, base, ok := w.fs.lookupParentLocked(w.path)
	if !ok {
		w.fs.mu.Unlock()
		return os.ErrNotExist
	}
	if prev, exists := parent.Children[base]; exists {
		collectParts(prev, &oldParts)
	}
	parent.Children[base] = &Node{
		Name:           base,
		IsDir:          false,
		Size:           w.written,
		EncSize:        storedSize,
		Encrypted:      encrypted,
		SHA256:         sumHex,
		ModTime:        now,
		PendingBatchID: b.id,
	}
	parent.ModTime = now
	deleteIDs, compactIDs := w.fs.markPartsDeletedLocked(oldParts)
	w.fs.mu.Unlock()

	if len(deleteIDs) > 0 {
		go func(ids []int) {
			dctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
			defer cancel()
			w.fs.safeDeleteMessages(dctx, ids)
		}(deleteIDs)
	}
	if len(compactIDs) > 0 {
		w.fs.scheduleCompaction(compactIDs)
	}

	maxBatchBytes := int64(w.fs.opts.BatchMaxSizeMB) * 1024 * 1024
	if w.fs.opts.BatchSyncCommit || b.stream.Written() >= maxBatchBytes {
		return w.fs.flushActiveBatchLocked()
	}

	idleDur := time.Duration(w.fs.opts.BatchIdleSec) * time.Second
	batchID := b.id
	b.timer = time.AfterFunc(idleDur, func() {
		w.fs.batchMu.Lock()
		defer w.fs.batchMu.Unlock()
		if w.fs.curBatch != nil && w.fs.curBatch.id == batchID {
			if err := w.fs.flushActiveBatchLocked(); err != nil {
				log.Printf("[batch] idle flush error: %v", err)
			}
		}
	})
	return nil
}

type uploadResult struct {
	parts     []tgstore.UploadedPart
	encSize   int64
	encrypted bool
	err       error
}

// streamWriteFile streams PUT bytes directly to Telegram via io.Pipe,
// so WebDAV/SFTP clients see real Telegram upload progress and no disk cache is used.
type streamWriteFile struct {
	ctx          context.Context
	fs           *FS
	path         string
	name         string
	expectedSize int64
	written      int64
	mtime        time.Time
	hasher       hash.Hash

	pw     *io.PipeWriter
	doneCh chan uploadResult
	closed bool
}

func newStreamWriteFile(ctx context.Context, f *FS, cleanPath string, expectedSize int64) *streamWriteFile {
	pr, pw := io.Pipe()
	w := &streamWriteFile{
		ctx:          ctx,
		fs:           f,
		path:         cleanPath,
		name:         path.Base(cleanPath),
		expectedSize: expectedSize,
		mtime:        time.Now().UTC(),
		hasher:       sha256.New(),
		pw:           pw,
		doneCh:       make(chan uploadResult, 1),
	}

	go func() {
		var uploadReader io.Reader = pr
		uploadExpected := expectedSize
		encrypted := false

		if f.opts.EncryptionKey != "" && expectedSize != 0 {
			encrypted = true
			if expectedSize > 0 {
				uploadExpected = tgcrypto.EncryptedSize(expectedSize)
			}
			encPR, encPW := io.Pipe()
			uploadReader = encPR
			go func() {
				_, _, err := tgcrypto.EncryptStream(encPW, pr, f.opts.EncryptionKey)
				_ = encPW.CloseWithError(err)
			}()
		}

		parts, sentBytes, err := f.store.UploadStream(ctx, uploadReader, uploadExpected, w.name, cleanPath)
		if err != nil {
			_ = pr.CloseWithError(err)
			w.doneCh <- uploadResult{err: err}
			return
		}
		_ = pr.Close()
		w.doneCh <- uploadResult{
			parts:     parts,
			encSize:   sentBytes,
			encrypted: encrypted && sentBytes > 0,
		}
	}()

	return w
}

func (w *streamWriteFile) Write(p []byte) (int, error) {
	_, _ = w.hasher.Write(p)
	n, err := w.pw.Write(p)
	w.written += int64(n)
	return n, err
}

func (w *streamWriteFile) Read([]byte) (int, error)          { return 0, os.ErrInvalid }
func (w *streamWriteFile) Seek(int64, int) (int64, error)    { return 0, os.ErrInvalid }
func (w *streamWriteFile) Readdir(int) ([]os.FileInfo, error) { return nil, os.ErrInvalid }
func (w *streamWriteFile) Stat() (os.FileInfo, error) {
	return fileInfo{name: w.name, size: w.written, modTime: w.mtime}, nil
}

func (w *streamWriteFile) Close() error {
	if w.closed {
		return nil
	}
	w.closed = true

	if w.ctx.Err() != nil || (w.expectedSize > 0 && w.written < w.expectedSize) {
		abortErr := w.ctx.Err()
		if abortErr == nil {
			abortErr = io.ErrUnexpectedEOF
		}
		_ = w.pw.CloseWithError(abortErr)
		res := <-w.doneCh
		if res.err != nil {
			return fmt.Errorf("upload %s to telegram: %w", w.path, res.err)
		}
		return abortErr
	}

	_ = w.pw.Close()
	res := <-w.doneCh
	if res.err != nil {
		return fmt.Errorf("upload %s to telegram: %w", w.path, res.err)
	}

	sumHex := hex.EncodeToString(w.hasher.Sum(nil))
	var oldParts []tgstore.UploadedPart
	now := time.Now().UTC()

	w.fs.mu.Lock()
	parent, base, ok := w.fs.lookupParentLocked(w.path)
	if !ok {
		w.fs.mu.Unlock()
		return os.ErrNotExist
	}
	if prev, exists := parent.Children[base]; exists {
		collectParts(prev, &oldParts)
	}
	parent.Children[base] = &Node{
		Name:      base,
		IsDir:     false,
		Size:      w.written,
		EncSize:   res.encSize,
		Encrypted: res.encrypted,
		SHA256:    sumHex,
		ModTime:   now,
		Parts:     res.parts,
	}
	parent.ModTime = now
	deleteIDs, compactIDs := w.fs.markPartsDeletedLocked(oldParts)
	err := w.fs.saveLocked(true)
	w.fs.mu.Unlock()
	if err != nil {
		return err
	}

	if len(deleteIDs) > 0 {
		go func(ids []int) {
			dctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
			defer cancel()
			w.fs.safeDeleteMessages(dctx, ids)
		}(deleteIDs)
	}
	if len(compactIDs) > 0 {
		w.fs.scheduleCompaction(compactIDs)
	}

	return nil
}

type readFile struct {
	ctx           context.Context
	fs            *FS
	node          Node
	pos           int64
	encryptionKey string
	heldMsgIDs    []int
	closeOnce     sync.Once

	initEncOnce sync.Once
	initEncErr  error
	encVersion  int
	encSalt     []byte
	encAEAD     cipher.AEAD
	cachedIdx   int64
	cachedPlain []byte
	hasCached   bool
}

func (r *readFile) Close() error {
	r.closeOnce.Do(func() {
		r.fs.releaseReaders(r.heldMsgIDs)
	})
	return nil
}

func (r *readFile) Write([]byte) (int, error)          { return 0, os.ErrPermission }
func (r *readFile) Readdir(int) ([]os.FileInfo, error) { return nil, os.ErrInvalid }
func (r *readFile) Stat() (os.FileInfo, error)         { return nodeInfo(&r.node), nil }

func (r *readFile) Seek(offset int64, whence int) (int64, error) {
	var next int64
	switch whence {
	case io.SeekStart:
		next = offset
	case io.SeekCurrent:
		next = r.pos + offset
	case io.SeekEnd:
		next = r.node.Size + offset
	default:
		return 0, os.ErrInvalid
	}
	if next < 0 {
		return 0, os.ErrInvalid
	}
	r.pos = next
	return r.pos, nil
}

func (r *readFile) readRaw(offset, length int64) ([]byte, error) {
	if length <= 0 {
		return nil, nil
	}
	out := make([]byte, 0, length)
	var partStart int64
	cur := offset
	end := offset + length

	for _, part := range r.node.Parts {
		partEnd := partStart + part.Size
		if cur >= partStart && cur < partEnd {
			localOff := cur - partStart
			take := partEnd - cur
			if take > end-cur {
				take = end - cur
			}
			data, err := r.fs.store.ReadRange(r.ctx, part.MessageID, part.Offset+localOff, take)
			if err != nil {
				return out, err
			}
			out = append(out, data...)
			cur += int64(len(data))
			if cur >= end {
				break
			}
		}
		partStart = partEnd
	}
	return out, nil
}

func (r *readFile) ensureEncReady() error {
	r.initEncOnce.Do(func() {
		if r.encryptionKey == "" {
			r.initEncErr = fmt.Errorf("file %s is encrypted, set encryption_key to read it", r.node.Name)
			return
		}
		hdr, err := r.readRaw(0, tgcrypto.HeaderSize)
		if err != nil {
			r.initEncErr = err
			return
		}
		ver, salt, err := tgcrypto.ParseHeader(hdr)
		if err != nil {
			r.initEncErr = err
			return
		}
		aead, err := tgcrypto.NewAEADForVersion(r.encryptionKey, ver, salt)
		if err != nil {
			r.initEncErr = err
			return
		}
		r.encVersion = ver
		r.encSalt = salt
		r.encAEAD = aead
	})
	return r.initEncErr
}

func (r *readFile) Read(p []byte) (int, error) {
	if r.pos >= r.node.Size {
		return 0, io.EOF
	}
	if len(p) == 0 {
		return 0, nil
	}

	if !r.node.Encrypted {
		data, err := r.readRaw(r.pos, int64(len(p)))
		if err != nil && len(data) == 0 {
			if !errors.Is(err, context.Canceled) {
				log.Printf("[vfs] ERROR read %s at offset=%d: %v", r.node.Name, r.pos, err)
			}
			return 0, err
		}
		n := copy(p, data)
		r.pos += int64(n)
		return n, nil
	}

	if err := r.ensureEncReady(); err != nil {
		if !errors.Is(err, context.Canceled) {
			log.Printf("[vfs] ERROR decrypt init %s: %v", r.node.Name, err)
		}
		return 0, err
	}

	chunkIdx := r.pos / tgcrypto.PlainChunkSize
	if !r.hasCached || r.cachedIdx != chunkIdx {
		encOff, encLen, _ := tgcrypto.ChunkRange(chunkIdx, r.node.Size)
		framed, err := r.readRaw(encOff, encLen)
		if err != nil {
			if !errors.Is(err, context.Canceled) {
				log.Printf("[vfs] ERROR read encrypted %s chunk=%d: %v", r.node.Name, chunkIdx, err)
			}
			return 0, err
		}
		plain, err := tgcrypto.DecryptChunkWithAEAD(r.encAEAD, r.encVersion, uint64(chunkIdx), framed)
		if err != nil {
			log.Printf("[vfs] ERROR decrypt %s chunk=%d: %v", r.node.Name, chunkIdx, err)
			return 0, err
		}
		r.cachedIdx = chunkIdx
		r.cachedPlain = plain
		r.hasCached = true
	}

	inChunk := int(r.pos % tgcrypto.PlainChunkSize)
	n := copy(p, r.cachedPlain[inChunk:])
	r.pos += int64(n)
	return n, nil
}
