package vfs

import (
	"bytes"
	"compress/gzip"
	"context"
	"crypto/cipher"
	"crypto/rand"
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

type ctxKeySizeHint struct{}

// WithSizeHint attaches an advisory upload size (e.g. the size announced by an SFTP
// client when opening a file). Unlike WithExpectedSize it is never enforced: it only
// lets small uploads use the batching path, and writing fewer bytes is not an error.
func WithSizeHint(ctx context.Context, size int64) context.Context {
	return context.WithValue(ctx, ctxKeySizeHint{}, size)
}

func sizeHintFromCtx(ctx context.Context) int64 {
	if v, ok := ctx.Value(ctxKeySizeHint{}).(int64); ok {
		return v
	}
	return -1
}

// Options configures VFS behavior including small-file batching, GC, deduplication,
// encryption, the recycle bin and read-only mode.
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
	// BatchGCMode controls what happens with partially dead batches:
	//   "compact" (default) repacks live slices into a fresh pack when the ratio
	//   threshold is reached; "lazy" never repacks (dead bytes stay in the pack until
	//   all its files are deleted, minimizing upload bandwidth usage).
	BatchGCMode string
	// DedupEnabled reuses Telegram parts of an identical (same SHA256, size and
	// encryption state) existing file instead of uploading again.
	DedupEnabled bool
	// ZstdEnabled compresses compressible batched files with zstd before encryption,
	// automatically skipping media/archives or payloads that save less than 10%.
	ZstdEnabled bool
	// Argon2 holds the key-derivation cost used for new encrypted files (zero fields
	// mean the defaults: 32 MiB / 2 passes / 2 threads). Parameters are stored inside
	// every file, so changing them never breaks existing data.
	Argon2 tgcrypto.Params
	// EncryptLocalMetadata stores metadata.json encrypted on disk (needs EncryptionKey).
	EncryptLocalMetadata bool
	// TrashEnabled moves deleted/overwritten files into TrashDir instead of freeing them.
	TrashEnabled bool
	// TrashDir is the recycle-bin folder name at the root (default ".trash").
	TrashDir string
	// TrashMaxAgeDays purges trash entries older than N days (0 = never by age).
	TrashMaxAgeDays int
	// TrashMaxSizeMB caps the total trash size, evicting oldest entries first (0 = unlimited).
	TrashMaxSizeMB int
}

// FSStats reports filesystem and batch metrics for /healthz.
type FSStats struct {
	Files           int     `json:"files"`
	Dirs            int     `json:"dirs"`
	TotalBytes      int64   `json:"total_bytes"`
	Batches         int     `json:"batches"`
	BatchDeadMB     float64 `json:"batch_dead_mb"`
	ActiveReaders   int     `json:"active_readers"`
	ActiveBatches   int     `json:"active_batches"`
	DedupHits       int64   `json:"dedup_hits"`
	DedupSavedBytes int64   `json:"dedup_saved_bytes"`
	ReadOnly        bool    `json:"read_only"`
	Encrypted       bool    `json:"encrypted"`
	TrashBytes      int64   `json:"trash_bytes"`
}

// Node represents a virtual file or directory stored in metadata.json.
type Node struct {
	Name           string                 `json:"name"`
	IsDir          bool                   `json:"is_dir"`
	Size           int64                  `json:"size"`                      // Uncompressed plaintext size exposed to WebDAV/SFTP clients.
	EncSize        int64                  `json:"enc_size"`                  // Stored Telegram size (differs when compressed and/or encrypted).
	Encrypted      bool                   `json:"encrypted"`
	Compressed     bool                   `json:"compressed,omitempty"`      // True when stored payload is zstd-compressed before optional encryption.
	CompressedSize int64                  `json:"compressed_size,omitempty"` // Zstd-compressed size before encryption (0 when uncompressed).
	SHA256         string                 `json:"sha256,omitempty"`
	ModTime        time.Time              `json:"mod_time"`
	Parts          []tgstore.UploadedPart `json:"parts,omitempty"`
	PendingBatchID int64                  `json:"-"` // Non-zero only while inside an uncommitted streaming batch.
	// TrashedAt is set (unix seconds) while the node sits in the recycle bin.
	TrashedAt int64            `json:"trashed_at,omitempty"`
	Children  map[string]*Node `json:"children,omitempty"`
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
	Version       int       `json:"version"`
	UpdatedAt     time.Time `json:"updated_at"`
	MetaMsgID     int       `json:"meta_msg_id,omitempty"`
	PrevMetaMsgID int       `json:"prev_meta_msg_id,omitempty"`
	MetaHistory   []int     `json:"meta_history,omitempty"`
	// KeyWrap is the base64 wrapped master key used for encrypted files (set when
	// EncryptionKey is configured). Files carry their own copy, this one only keeps
	// the same master key across restarts.
	KeyWrap string             `json:"key_wrap,omitempty"`
	Batches map[int]*BatchMeta `json:"batches,omitempty"`
	Root    *Node              `json:"root"`
}

type pendingBatchFile struct {
	path   string
	offset int64
	size   int64
}

// activeBatch is one open streaming batch upload. Multiple batches may be open in
// parallel (pinned to different bots) so small-file uploads do not serialize behind
// a single network stream. appMu serializes appends/commits to the stream;
// batchMu guards only cheap pool bookkeeping (reservations, timers, membership).
type activeBatch struct {
	id     int64
	name   string
	stream *tgstore.BatchStream
	files  []pendingBatchFile
	timer  *time.Timer
	appMu  sync.Mutex
	// reserved counts bytes claimed by appends that have reserved space but not
	// yet written to the stream (guarded by FS.batchMu).
	reserved int64
}

// FS implements golang.org/x/net/webdav.FileSystem backed by Telegram messages.
type FS struct {
	mu       sync.RWMutex
	meta            Metadata
	metaPath        string
	vaultHeaderPath string
	opts     Options
	store    *tgstore.Store
	// cipher is non-nil when encryption is enabled (key derivation happens once here).
	cipher   *tgcrypto.Cipher
	dirty    bool
	hadLocal bool

	batchMu        sync.Mutex
	activeBatches  []*activeBatch
	nextBatchID    int64
	batchUploadSem chan struct{}

	dedupHits       int64 // guarded by mu
	dedupSavedBytes int64 // guarded by mu

	// Reader refcounting prevents GC or overwrites from deleting a Telegram message while a client is reading it.
	readerMu       sync.Mutex
	readerCount    map[int]int
	pendingDeletes map[int]bool

	// Single-worker GC queue prevents FLOOD_WAIT storms on bulk rm -rf.
	gcMu     sync.Mutex
	gcQueued map[int]bool
	gcQueue  chan int

	// Tracks large stream uploads that already received 100% of bytes from the WebDAV client
	// and are finishing their final Telegram sendMedia asynchronously so slow cellular links
	// never trigger a client readTimeout at 100%.
	pendingMu      sync.Mutex
	pendingUploads map[string]chan struct{}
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
	if opts.BatchGCMode != "lazy" {
		opts.BatchGCMode = "compact"
	}
	if opts.TrashDir == "" {
		opts.TrashDir = ".trash"
	}
	opts.TrashDir = strings.Trim(strings.ReplaceAll(opts.TrashDir, "\\", "/"), "/")
	if opts.TrashMaxAgeDays < 0 {
		opts.TrashMaxAgeDays = 0
	}
	if opts.TrashMaxSizeMB < 0 {
		opts.TrashMaxSizeMB = 0
	}

	var ciph *tgcrypto.Cipher
	if opts.EncryptionKey != "" {
		var err error
		ciph, err = tgcrypto.NewCipher(opts.EncryptionKey, opts.Argon2)
		if err != nil {
			return nil, fmt.Errorf("init encryption: %w", err)
		}
	}

	f := &FS{
		metaPath:        filepath.Join(dataDir, "metadata.json"),
		vaultHeaderPath: filepath.Join(dataDir, "vault.header"),
		opts:            opts,
		store:           store,
		cipher:          ciph,
		batchUploadSem:  make(chan struct{}, 4),
		readerCount:     make(map[int]int),
		pendingDeletes:  make(map[int]bool),
		gcQueued:        make(map[int]bool),
		gcQueue:         make(chan int, 256),
		pendingUploads:  make(map[string]chan struct{}),
	}

	// If vault.header exists locally, unlock the master key before loading metadata
	// (enables -recover without metadata.json and avoids redundant Argon2id derivations).
	if ciph != nil {
		if rawHdr, rerr := os.ReadFile(f.vaultHeaderPath); rerr == nil {
			if hdr := strings.TrimSpace(string(rawHdr)); hdr != "" {
				persist, aerr := ciph.AdoptWrap(hdr)
				if aerr != nil {
					if errors.Is(aerr, tgcrypto.ErrAuthFailed) {
						return nil, fmt.Errorf("%w\n  vault.header was created with another encryption key: use the original encryption_key / encryption_key_file", aerr)
					}
					return nil, aerr
				}
				if persist != "" {
					_ = f.writeVaultHeader(persist)
				}
			}
		}
	}

	if err := f.load(); err != nil {
		if errors.Is(err, tgcrypto.ErrAuthFailed) {
			return nil, fmt.Errorf("%w\n  metadata.json was created with another encryption key: use the original encryption_key / encryption_key_file", err)
		}
		return nil, err
	}

	// Keep using the master key recorded in metadata (one Argon2id run validates the
	// passphrase at startup); re-wrap it when the configured Argon2 parameters changed.
	if ciph != nil {
		if f.meta.KeyWrap != "" {
			persist, err := ciph.AdoptWrap(f.meta.KeyWrap)
			if err != nil {
				if errors.Is(err, tgcrypto.ErrAuthFailed) {
					return nil, fmt.Errorf("%w\n  the existing encrypted files belong to another encryption key: use the original encryption_key / encryption_key_file, or remove \"key_wrap\" from metadata.json to start over with the new key (those files will stay unreadable)", err)
				}
				return nil, err
			}
			if persist != "" {
				f.meta.KeyWrap = persist
			}
		} else {
			f.meta.KeyWrap = ciph.WrapHeader()
		}
		_ = f.writeVaultHeader(f.meta.KeyWrap)
	}
	return f, nil
}

// Cipher exposes the encryption context (nil when encryption is disabled).
func (f *FS) Cipher() *tgcrypto.Cipher { return f.cipher }

func (f *FS) writeVaultHeader(b64 string) error {
	if b64 == "" || f.vaultHeaderPath == "" {
		return nil
	}
	tmp := f.vaultHeaderPath + ".tmp"
	file, err := os.OpenFile(tmp, os.O_WRONLY|os.O_CREATE|os.O_TRUNC, 0o600)
	if err != nil {
		return err
	}
	if _, err := file.WriteString(b64 + "\n"); err != nil {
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
	return os.Rename(tmp, f.vaultHeaderPath)
}

// ChangePassphrase re-wraps the existing master key under newPassphrase without re-uploading
// any TGWDENC5 data files. It atomically updates vault.header, re-encrypts local metadata.json,
// and pushes a fresh metadata snapshot to Telegram when sync_meta_to_tg is enabled.
func (f *FS) ChangePassphrase(ctx context.Context, newPassphrase string) error {
	if f.cipher == nil {
		return fmt.Errorf("encryption is not enabled; set encryption_key or encryption_key_file first")
	}
	if newPassphrase == "" {
		return fmt.Errorf("new passphrase is empty")
	}

	f.mu.Lock()
	newWrap, err := f.cipher.ChangePassphrase(newPassphrase, f.opts.Argon2)
	if err != nil {
		f.mu.Unlock()
		return err
	}
	f.meta.KeyWrap = newWrap
	if err := f.writeVaultHeader(newWrap); err != nil {
		f.mu.Unlock()
		return fmt.Errorf("write vault.header: %w", err)
	}
	if err := f.saveLocked(true); err != nil {
		f.mu.Unlock()
		return fmt.Errorf("save metadata: %w", err)
	}
	f.mu.Unlock()

	if f.opts.SyncMetaToTG && f.store != nil {
		if err := f.BackupMetadataToTG(ctx, true); err != nil {
			return fmt.Errorf("sync rotated metadata to Telegram: %w", err)
		}
	}
	return nil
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
	dedupHits := f.dedupHits
	dedupSaved := f.dedupSavedBytes
	trashBytes := f.trashBytesLocked()
	f.mu.RUnlock()

	f.readerMu.Lock()
	activeReaders := 0
	for _, c := range f.readerCount {
		activeReaders += c
	}
	f.readerMu.Unlock()

	f.batchMu.Lock()
	activeBatches := len(f.activeBatches)
	f.batchMu.Unlock()

	return FSStats{
		Files:           files,
		Dirs:            dirs,
		TotalBytes:      totalBytes,
		Batches:         batches,
		BatchDeadMB:     float64(deadBytes) / (1024 * 1024),
		ActiveReaders:   activeReaders,
		ActiveBatches:   activeBatches,
		DedupHits:       dedupHits,
		DedupSavedBytes: dedupSaved,
		ReadOnly:        f.opts.ReadOnly,
		Encrypted:       f.opts.EncryptionKey != "",
		TrashBytes:      trashBytes,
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

	// metadata.json may be stored encrypted on disk (encrypt_local_metadata).
	if tgcrypto.IsEncryptedHeader(data) {
		if f.cipher == nil {
			return fmt.Errorf("metadata.json is encrypted; set encryption_key or encryption_key_file")
		}
		plain, derr := f.cipher.DecryptBytes(data)
		if derr != nil {
			return fmt.Errorf("decrypt metadata: %w", derr)
		}
		data = plain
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

// encodeMetadataSnapshot serializes Metadata -> gzip -> optional AES-256-GCM envelope encryption.
func encodeMetadataSnapshot(m Metadata, ciph *tgcrypto.Cipher) ([]byte, error) {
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
	if ciph == nil {
		return gzBuf.Bytes(), nil
	}
	return ciph.EncryptSelfContainedBytes(gzBuf.Bytes())
}

// decodeMetadataSnapshot transparently handles encrypted, gzipped, or legacy plain JSON snapshots.
func decodeMetadataSnapshot(raw []byte, ciph *tgcrypto.Cipher) (Metadata, error) {
	data := raw
	if tgcrypto.IsEncryptedHeader(data) {
		if ciph == nil {
			return Metadata{}, fmt.Errorf("metadata snapshot is encrypted; set encryption_key or encryption_key_file")
		}
		dec, err := ciph.DecryptBytes(data)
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

// ErrMetaKeyMismatch is returned by RestoreFromTG when the metadata snapshot in the
// channel is sealed with an encryption key different from the configured one.
var ErrMetaKeyMismatch = errors.New("channel metadata is encrypted with a different encryption key")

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

	keyMismatch := false
	for _, msgID := range candidates {
		raw, derr := f.store.DownloadAll(ctx, msgID)
		if derr != nil {
			log.Printf("[vfs] warning: failed to download metadata msg=%d: %v", msgID, derr)
			continue
		}
		m, jerr := decodeMetadataSnapshot(raw, f.cipher)
		if jerr != nil {
			if tgcrypto.IsEncryptedHeader(raw) {
				// The real index is right there but sealed with another key. Falling back
				// to an empty filesystem would make every file vanish, and the next backup
				// would replace the snapshots in the channel: refuse instead.
				keyMismatch = true
				log.Printf("[vfs] warning: metadata msg=%d is encrypted and cannot be opened: %v", msgID, jerr)
				continue
			}
			log.Printf("[vfs] warning: msg=%d could not be decoded as tgwebdav metadata: %v", msgID, jerr)
			continue
		}
		if m.Batches == nil {
			m.Batches = make(map[int]*BatchMeta)
		}
		ensureChildrenMaps(m.Root)
		sanitizeOrphanNodes(m.Root, "/")
		m.MetaMsgID = msgID
		// Keep writing with the master key the snapshot was created with (when possible).
		if f.cipher != nil && m.KeyWrap != "" {
			if persist, aerr := f.cipher.AdoptWrap(m.KeyWrap); aerr == nil && persist != "" {
				m.KeyWrap = persist
			}
			_ = f.writeVaultHeader(m.KeyWrap)
		}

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

	if keyMismatch {
		return fmt.Errorf("%w (use the original encryption_key / encryption_key_file)", ErrMetaKeyMismatch)
	}
	return nil
}

// RecoverFromChannel rebuilds metadata.json from the self-contained TGWDBAT1 trailers
// embedded in pack messages found in the channel history (newest first). Any existing
// metadata.json is backed up before being replaced. Files uploaded before trailers
// existed (legacy) are not recoverable this way.
func (f *FS) RecoverFromChannel(ctx context.Context, limit int) (int, error) {
	if f.store == nil {
		return 0, fmt.Errorf("telegram store is not available")
	}
	docs, err := f.store.ListRecentDocuments(ctx, limit)
	if err != nil {
		return 0, err
	}

	root := &Node{Name: "/", IsDir: true, ModTime: time.Now().UTC(), Children: make(map[string]*Node)}
	batches := make(map[int]*BatchMeta)
	recoveredFiles := 0
	recoveredMsgs := 0

	for _, d := range docs {
		if ctx.Err() != nil {
			return 0, ctx.Err()
		}
		tr, terr := ReadBatchTrailerFromStore(ctx, f.store, d.MsgID, d.Size, f.cipher)
		if terr != nil {
			continue // not a tgwebdav pack, or trailer unreadable
		}
		if len(tr.Files) == 0 {
			continue
		}
		recoveredMsgs++
		for _, e := range tr.Files {
			if aerr := applyTrailerEntry(root, d.MsgID, e); aerr != nil {
				log.Printf("[recover] warning: skip %s: %v", e.Path, aerr)
				continue
			}
			recoveredFiles++
		}
		batches[d.MsgID] = &BatchMeta{
			MessageID:  d.MsgID,
			TotalSize:  d.Size,
			TotalFiles: len(tr.Files),
		}
		// Be gentle with Telegram rate limits while scanning history.
		select {
		case <-ctx.Done():
			return 0, ctx.Err()
		case <-time.After(200 * time.Millisecond):
		}
	}

	if recoveredFiles == 0 {
		return 0, fmt.Errorf("no recoverable tgwebdav packs found in the last %d channel messages", len(docs))
	}

	// Back up any existing metadata before overwriting it.
	if _, statErr := os.Stat(f.metaPath); statErr == nil {
		bak := fmt.Sprintf("%s.bak.%d", f.metaPath, time.Now().Unix())
		if rerr := os.Rename(f.metaPath, bak); rerr != nil {
			return 0, fmt.Errorf("backup existing metadata: %w", rerr)
		}
		log.Printf("[recover] existing metadata.json backed up to %s", bak)
	}

	f.mu.Lock()
	newMeta := Metadata{
		Version:   2,
		UpdatedAt: time.Now().UTC(),
		Batches:   batches,
		Root:      root,
	}
	if f.cipher != nil {
		newMeta.KeyWrap = f.meta.KeyWrap
	}
	f.meta = newMeta
	f.hadLocal = true
	f.seedStoreOwnersLocked()
	err = f.saveLocked(true)
	f.mu.Unlock()
	if err != nil {
		return 0, err
	}
	log.Printf("[recover] recovered %d file(s) from %d pack message(s)", recoveredFiles, recoveredMsgs)
	return recoveredFiles, nil
}

// applyTrailerEntry inserts one recovered file (a slice of message msgID) into the tree.
func applyTrailerEntry(root *Node, msgID int, e BatchTrailerEntry) error {
	clean := cleanPath(e.Path)
	parts := splitPath(clean)
	if clean == "/" || len(parts) == 0 || e.Size < 0 {
		return fmt.Errorf("invalid entry path %q", e.Path)
	}
	cur := root
	for _, p := range parts[:len(parts)-1] {
		next, ok := cur.Children[p]
		if !ok {
			child := &Node{Name: p, IsDir: true, ModTime: time.Unix(e.ModTime, 0).UTC(), Children: make(map[string]*Node)}
			cur.Children[p] = child
			next = child
		}
		if !next.IsDir {
			return fmt.Errorf("path conflict at %q", p)
		}
		cur = next
	}
	base := parts[len(parts)-1]
	cur.Children[base] = &Node{
		Name:      base,
		IsDir:     false,
		Size:           e.PlainSize,
		EncSize:        e.Size,
		Encrypted:      e.Encrypted,
		Compressed:     e.Compressed,
		CompressedSize: e.CompressedSize,
		SHA256:    e.SHA256,
		ModTime:   time.Unix(e.ModTime, 0).UTC(),
		Parts:     []tgstore.UploadedPart{{MessageID: msgID, Offset: e.Offset, Size: e.Size}},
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
	if f.cipher != nil && f.opts.EncryptLocalMetadata {
		if data, err = f.cipher.EncryptSelfContainedBytes(data); err != nil {
			return fmt.Errorf("encrypt metadata: %w", err)
		}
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
	payload, err := encodeMetadataSnapshot(snap, f.cipher)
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
	const keepHistory = 2 // current + previous
	if len(f.meta.MetaHistory) > keepHistory {
		excess := len(f.meta.MetaHistory) - keepHistory
		toDelete = append(toDelete, f.meta.MetaHistory[:excess]...)
		f.meta.MetaHistory = append([]int(nil), f.meta.MetaHistory[excess:]...)
	}
	f.dirty = false
	_ = f.saveLocked(false)
	f.mu.Unlock()

	if len(toDelete) > 0 {
		if err := f.safeDeleteMessagesSync(ctx, toDelete); err != nil {
			log.Printf("[meta-sync] warning: failed to delete %d old snapshot(s): %v", len(toDelete), err)
		}
	}
	log.Printf("[meta-sync] %s backed up to msg_id=%d (prev=%d, %d bytes)", fileName, msgID, prevID, len(payload))
	return nil
}

// safeDeleteMessagesSync deletes messages when no reader holds them and reports the result
// (deferred deletions are reported as success).
func (f *FS) safeDeleteMessagesSync(ctx context.Context, ids []int) error {
	if len(ids) == 0 || f.store == nil {
		return nil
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
	if len(immediate) == 0 {
		return nil
	}
	return f.store.DeleteMessages(ctx, immediate)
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

// dataMessageName returns the Telegram document name used for every data message
// (packs, compacted packs and single-file packs alike): a neutral, unique name that
// reveals nothing about the stored files.
func dataMessageName(kind string) string {
	var b [6]byte
	if _, err := rand.Read(b[:]); err != nil {
		return fmt.Sprintf("tgfs_%s_%d.pack", kind, time.Now().UnixNano())
	}
	return fmt.Sprintf("tgfs_%s_%x.pack", kind, b)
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
// In "lazy" GC mode compaction is never scheduled (dead bytes stay until the whole pack is deleted).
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
		} else if f.opts.BatchGCMode != "lazy" && bm.TotalFiles > 1 && bm.TotalSize > 0 &&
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
			log.Printf("[batch-gc] compaction queue full; skipping msg_id=%d (it will be retried on the next deletion)", id)
		}
	}
}

type liveBatchRef struct {
	fullPath  string
	offset    int64
	size      int64
	plainSize int64
	sha256         string
	encrypted      bool
	compressed     bool
	compressedSize int64
	mtime          time.Time
}

func findLiveNodesInBatch(n *Node, curPath string, msgID int, out *[]liveBatchRef) {
	if !n.IsDir {
		if len(n.Parts) == 1 && n.Parts[0].MessageID == msgID {
			*out = append(*out, liveBatchRef{
				fullPath:  curPath,
				offset:    n.Parts[0].Offset,
				size:      n.Parts[0].Size,
				plainSize: n.Size,
				sha256:         n.SHA256,
				encrypted:      n.Encrypted,
				compressed:     n.Compressed,
				compressedSize: n.CompressedSize,
				mtime:          n.ModTime,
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
// repacks them into a fresh dedicated pack message with its own trailer, updates metadata pointers,
// and safely deletes the old message. Nodes keep their old Parts until the new pack is fully committed,
// so a crash or failure mid-compaction never loses data (at worst it leaves an orphaned message behind).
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

	f.mu.RLock()
	oldBm := f.meta.Batches[oldMsgID]
	f.mu.RUnlock()

	log.Printf("[batch-gc] compacting batch msg_id=%d (%d live files, bypassing LRU)", oldMsgID, len(refs))

	bname := dataMessageName("g")
	bs, err := f.store.StartBatch(bname, "")
	if err != nil {
		return err
	}

	type relocated struct {
		path      string
		newOffset int64
		size      int64
	}
	type sliceLoc struct {
		offset int64
		size   int64
	}
	relocatedSlices := make(map[sliceLoc]sliceLoc)
	var moved []relocated
	var trailerEntries []BatchTrailerEntry

	fail := func(e error) error {
		bs.Abort(e)
		return e
	}

	for _, ref := range refs {
		if ctx.Err() != nil {
			return fail(ctx.Err())
		}
		oldKey := sliceLoc{offset: ref.offset, size: ref.size}
		if dest, ok := relocatedSlices[oldKey]; ok {
			// Identical slice already copied (a deduplicated reference): reuse the new offset.
			moved = append(moved, relocated{path: ref.fullPath, newOffset: dest.offset, size: dest.size})
			trailerEntries = append(trailerEntries, BatchTrailerEntry{
				Path: ref.fullPath, Offset: dest.offset, Size: dest.size,
				PlainSize: ref.plainSize, Encrypted: ref.encrypted,
				Compressed: ref.compressed, CompressedSize: ref.compressedSize,
				SHA256: ref.sha256, ModTime: ref.mtime.Unix(),
			})
			continue
		}
		newOff := bs.Written()
		var copied int64
		for copied < ref.size {
			chunkLen := int64(512 * 1024)
			if ref.size-copied < chunkLen {
				chunkLen = ref.size - copied
			}
			// ReadRangeNoCache keeps hot media blocks in the reader LRU untouched.
			data, rerr := f.store.ReadRangeNoCache(ctx, oldMsgID, ref.offset+copied, chunkLen)
			if rerr != nil {
				return fail(fmt.Errorf("read live file %s: %w", ref.fullPath, rerr))
			}
			if len(data) == 0 {
				break
			}
			if _, werr := bs.Write(data); werr != nil {
				return fail(fmt.Errorf("write live file %s: %w", ref.fullPath, werr))
			}
			copied += int64(len(data))
		}
		relocatedSlices[oldKey] = sliceLoc{offset: newOff, size: copied}
		moved = append(moved, relocated{path: ref.fullPath, newOffset: newOff, size: copied})
		trailerEntries = append(trailerEntries, BatchTrailerEntry{
			Path: ref.fullPath, Offset: newOff, Size: copied,
			PlainSize: ref.plainSize, Encrypted: ref.encrypted,
			Compressed: ref.compressed, CompressedSize: ref.compressedSize,
			SHA256: ref.sha256, ModTime: ref.mtime.Unix(),
		})
	}

	// Give the repacked batch its own self-describing trailer before committing.
	if len(trailerEntries) > 0 {
		if tb, terr := EncodeBatchTrailer(BatchTrailer{
			Version:   1,
			CreatedAt: time.Now().Unix(),
			Files:     trailerEntries,
		}, f.cipher); terr != nil {
			log.Printf("[batch-gc] warning: encode trailer: %v", terr)
		} else if _, werr := bs.Write(tb); werr != nil {
			return fail(fmt.Errorf("write trailer: %w", werr))
		}
	}

	// Commit the new pack first; only then repoint nodes and delete the old message.
	totalNewSize := bs.Written()
	msgID, err := bs.Commit()
	if err != nil {
		return fmt.Errorf("commit compacted batch: %w", err)
	}

	f.mu.Lock()
	liveCount := 0
	var deadBytes int64
	deadFiles := 0
	for _, m := range moved {
		node, ok := f.lookupLocked(m.path)
		if ok && !node.IsDir && len(node.Parts) == 1 && node.Parts[0].MessageID == oldMsgID {
			node.Parts[0] = tgstore.UploadedPart{
				MessageID: msgID,
				Offset:    m.newOffset,
				Size:      m.size,
				BotID:     bs.BotID(),
			}
			liveCount++
		} else {
			deadBytes += m.size
			deadFiles++
		}
	}

	// Catch nodes that started referencing oldMsgID while compaction was running
	// (e.g. dedup clones): repoint known slices, keep the old message for unknown ones.
	var leftovers []liveBatchRef
	findLiveNodesInBatch(f.meta.Root, "/", oldMsgID, &leftovers)
	for _, x := range leftovers {
		dest, ok := relocatedSlices[sliceLoc{offset: x.offset, size: x.size}]
		if !ok {
			continue
		}
		if node, nok := f.lookupLocked(x.fullPath); nok && !node.IsDir &&
			len(node.Parts) == 1 && node.Parts[0].MessageID == oldMsgID {
			node.Parts[0] = tgstore.UploadedPart{
				MessageID: msgID,
				Offset:    dest.offset,
				Size:      dest.size,
				BotID:     bs.BotID(),
			}
			liveCount++
		}
	}

	// Anything still referencing oldMsgID after repointing was created mid-compaction
	// with a slice we did not copy: keep the old message so those nodes stay readable.
	var remaining []liveBatchRef
	findLiveNodesInBatch(f.meta.Root, "/", oldMsgID, &remaining)
	keepOld := len(remaining) > 0

	if liveCount > 0 {
		f.meta.Batches[msgID] = &BatchMeta{
			MessageID:  msgID,
			TotalSize:  totalNewSize,
			DeadBytes:  deadBytes,
			TotalFiles: len(moved),
			DeadFiles:  deadFiles,
		}
	}
	if keepOld {
		if oldBm != nil {
			f.meta.Batches[oldMsgID] = oldBm
		} else {
			var remainingBytes int64
			for _, x := range remaining {
				remainingBytes += x.size
			}
			f.meta.Batches[oldMsgID] = &BatchMeta{
				MessageID:  oldMsgID,
				TotalSize:  remainingBytes + 1,
				TotalFiles: len(remaining) + 1,
			}
		}
		log.Printf("[batch-gc] msg_id=%d gained %d live slice(s) during compaction; keeping old message", oldMsgID, len(remaining))
	} else {
		delete(f.meta.Batches, oldMsgID)
	}
	err = f.saveLocked(true)
	f.mu.Unlock()
	if err != nil {
		return err
	}

	if liveCount == 0 {
		_ = f.store.DeleteMessages(ctx, []int{msgID})
	}
	if !keepOld {
		f.safeDeleteMessages(ctx, []int{oldMsgID})
	}
	log.Printf("[batch-gc] compacted msg_id=%d -> new msg_id=%d (%d live files, %d bytes)",
		oldMsgID, msgID, liveCount, totalNewSize)
	return nil
}

// ---------------------------------------------------------------------------
// Active batch pool
// ---------------------------------------------------------------------------

// reserveBatchSlot reserves space for a `size`-byte append in one of the open batches,
// opening a new batch (and asynchronously flushing full ones) when needed. The caller
// must either append to the returned batch or call releaseBatchSlot.
func (f *FS) reserveBatchSlot(size int64) (*activeBatch, error) {
	maxBatchBytes := int64(f.opts.BatchMaxSizeMB) * 1024 * 1024

	f.batchMu.Lock()
	defer f.batchMu.Unlock()

	// Prefer the least-filled batch that still has room.
	var best *activeBatch
	var bestUsed int64 = -1
	for _, b := range f.activeBatches {
		used := b.stream.Written() + b.reserved
		if used+size <= maxBatchBytes && (best == nil || used < bestUsed) {
			best = b
			bestUsed = used
		}
	}
	if best != nil {
		best.reserved += size
		if best.timer != nil {
			best.timer.Stop()
			best.timer = nil
		}
		return best, nil
	}

	// Every open batch is full: flush them all asynchronously and open a fresh one.
	if len(f.activeBatches) > 0 {
		full := append([]*activeBatch(nil), f.activeBatches...)
		go func() {
			for _, b := range full {
				if err := f.flushBatch(b); err != nil {
					log.Printf("[batch] overflow flush error: %v", err)
				}
			}
		}()
	}

	if f.store == nil {
		return nil, fmt.Errorf("telegram store is not available")
	}
	f.nextBatchID++
	id := f.nextBatchID
	bname := dataMessageName("b")
	bs, err := f.store.StartBatch(bname, "")
	if err != nil {
		return nil, err
	}
	b := &activeBatch{id: id, name: bname, stream: bs, reserved: size}
	f.activeBatches = append(f.activeBatches, b)
	return b, nil
}

// releaseBatchSlot gives back a reservation made by reserveBatchSlot without appending.
func (f *FS) releaseBatchSlot(b *activeBatch, size int64) {
	f.batchMu.Lock()
	b.reserved -= size
	f.batchMu.Unlock()
}

// FlushActiveBatch commits all open small-file streaming batches to Telegram
// and updates their files' MessageIDs in metadata.json.
func (f *FS) FlushActiveBatch() error {
	f.batchMu.Lock()
	snapshot := append([]*activeBatch(nil), f.activeBatches...)
	f.batchMu.Unlock()

	var firstErr error
	for _, b := range snapshot {
		if err := f.flushBatch(b); err != nil && firstErr == nil {
			firstErr = err
		}
	}
	f.waitAllPendingUploads()
	return firstErr
}

func (f *FS) registerPendingUpload(cleanPath string) chan struct{} {
	ch := make(chan struct{})
	f.pendingMu.Lock()
	f.pendingUploads[cleanPath] = ch
	f.pendingMu.Unlock()
	return ch
}

func (f *FS) finishPendingUpload(cleanPath string, ch chan struct{}) {
	f.pendingMu.Lock()
	if f.pendingUploads[cleanPath] == ch {
		delete(f.pendingUploads, cleanPath)
	}
	f.pendingMu.Unlock()
	close(ch)
}

func (f *FS) waitPendingUpload(ctx context.Context, cleanPath string) error {
	f.pendingMu.Lock()
	ch := f.pendingUploads[cleanPath]
	f.pendingMu.Unlock()
	if ch == nil {
		return nil
	}
	select {
	case <-ch:
		return nil
	case <-ctx.Done():
		return ctx.Err()
	}
}

func (f *FS) waitAllPendingUploads() {
	for {
		f.pendingMu.Lock()
		var ch chan struct{}
		for _, c := range f.pendingUploads {
			ch = c
			break
		}
		f.pendingMu.Unlock()
		if ch == nil {
			return
		}
		<-ch
	}
}

// flushBatch commits one open batch. It takes the batch's appMu (waiting for any
// in-flight append to drain), removes the batch from the pool, writes the trailer
// manifest and commits. Holding only this batch's appMu means other batches keep
// accepting appends while the commit is in flight.
func (f *FS) flushBatch(b *activeBatch) error {
	b.appMu.Lock()
	defer b.appMu.Unlock()

	f.batchMu.Lock()
	if b.timer != nil {
		b.timer.Stop()
		b.timer = nil
	}
	found := false
	for i, x := range f.activeBatches {
		if x == b {
			f.activeBatches = append(f.activeBatches[:i], f.activeBatches[i+1:]...)
			found = true
			break
		}
	}
	if !found {
		// Already flushed (or being flushed) by another goroutine.
		f.batchMu.Unlock()
		return nil
	}
	f.batchMu.Unlock()

	if len(b.files) == 0 || b.stream.Written() == 0 {
		b.stream.Abort(nil)
		return nil
	}

	// Append the self-contained TGWDBAT1 trailer manifest so this batch can be
	// recovered even if metadata.json is completely lost.
	var trailerEntries []BatchTrailerEntry
	f.mu.RLock()
	for _, pf := range b.files {
		if node, ok := f.lookupLocked(pf.path); ok && !node.IsDir && node.PendingBatchID == b.id {
			trailerEntries = append(trailerEntries, BatchTrailerEntry{
				Path:      pf.path,
				Offset:    pf.offset,
				Size:      pf.size,
				PlainSize:      node.Size,
				Encrypted:      node.Encrypted,
				Compressed:     node.Compressed,
				CompressedSize: node.CompressedSize,
				SHA256:         node.SHA256,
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
		}, f.cipher)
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

// ---------------------------------------------------------------------------
// Deduplication
// ---------------------------------------------------------------------------

// findDedupSourceLocked returns a committed node with identical plaintext hash, size
// and encryption state whose Telegram Parts can be shared by a new node (zero upload).
// Must be called with f.mu held (write lock, since the caller replaces a node atomically).
func (f *FS) findDedupSourceLocked(sha string, size int64, encrypted bool) *Node {
	if sha == "" || f.meta.Root == nil {
		return nil
	}
	var found *Node
	var walk func(n *Node)
	walk = func(n *Node) {
		if found != nil {
			return
		}
		if n.IsDir {
			for _, ch := range n.Children {
				walk(ch)
			}
			return
		}
		if n.SHA256 == sha && n.Size == size && n.Encrypted == encrypted &&
			n.PendingBatchID == 0 && len(n.Parts) > 0 {
			found = n
		}
	}
	walk(f.meta.Root)
	return found
}

// dedupCloneLocked replaces the node at path with a clone sharing src's Parts.
// Returns the delete/compact actions for the node it overwrote.
func (f *FS) dedupCloneLocked(clean, sha string, size int64, encrypted bool, src *Node, mtime time.Time) (deleteIDs, compactIDs []int, ok bool) {
	parent, base, ok2 := f.lookupParentLocked(clean)
	if !ok2 {
		return nil, nil, false
	}
	var oldParts []tgstore.UploadedPart
	oldParts = f.overwriteTargetLocked(parent, base)
	parent.Children[base] = &Node{
		Name:      base,
		IsDir:     false,
		Size:           size,
		EncSize:        src.EncSize,
		Encrypted:      src.Encrypted,
		Compressed:     src.Compressed,
		CompressedSize: src.CompressedSize,
		SHA256:    sha,
		ModTime:   mtime,
		Parts:     append([]tgstore.UploadedPart(nil), src.Parts...),
	}
	parent.ModTime = mtime
	deleteIDs, compactIDs = f.markPartsDeletedLocked(oldParts)
	return deleteIDs, compactIDs, true
}

// ---------------------------------------------------------------------------
// Filesystem operations
// ---------------------------------------------------------------------------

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

	// Deleting something that is not in the trash yet moves it there (metadata only).
	// Deleting inside the trash (or with the trash disabled) frees the data for real.
	if f.opts.TrashEnabled && !f.isTrashPath(clean) && clean != f.trashPath() {
		delete(parent.Children, base)
		parent.ModTime = time.Now().UTC()
		f.moveToTrashLocked(node, base)
		deleteIDs, compactIDs := f.sweepTrashLocked()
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
	if f.opts.TrashEnabled && clean == f.trashPath() {
		// Emptying the trash root is allowed; removing the folder itself is not.
		if !node.IsDir {
			f.mu.Unlock()
			return os.ErrInvalid
		}
	}

	var parts []tgstore.UploadedPart
	collectParts(node, &parts)
	if clean == f.trashPath() && f.opts.TrashEnabled {
		// keep the folder, drop its contents
		for name := range node.Children {
			delete(node.Children, name)
		}
	} else {
		delete(parent.Children, base)
	}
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

	// The recycle-bin folder itself cannot be renamed or moved.
	if f.opts.TrashEnabled && (oldClean == f.trashPath() || newClean == f.trashPath()) {
		return os.ErrPermission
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

	// The node being overwritten goes to the trash (or, if that is impossible, its
	// Telegram messages are released).
	var overwrittenParts []tgstore.UploadedPart
	overwrittenParts = f.overwriteTargetLocked(newParent, newBase)

	now := time.Now().UTC()
	delete(oldParent.Children, oldBase)
	oldParent.ModTime = now

	// Moving into the trash marks the entry with a timestamp; moving out restores it.
	if f.opts.TrashEnabled {
		if f.isTrashPath(newClean) {
			if node.TrashedAt == 0 {
				node.TrashedAt = now.Unix()
			}
		} else if node.TrashedAt != 0 {
			node.TrashedAt = 0
		}
	}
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
		if expected <= 0 {
			// No strict size (SFTP without Content-Length): a client hint may still
			// route small uploads through the batching path.
			if hint := sizeHintFromCtx(ctx); hint > 0 && hint <= maxSmall {
				expected = hint
				w := newBatchWriteFile(ctx, f, clean, expected)
				w.sizeIsHint = true
				return w, nil
			}
		}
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
	if err := f.waitPendingUpload(ctx, clean); err != nil {
		return nil, err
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
		ctx:        ctx,
		fs:         f,
		node:       snap,
		heldMsgIDs: heldIDs,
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

// batchWriteFile buffers a small file (<= batch_max_file_mb) in RAM without holding any
// shared lock during network I/O, computes SHA256 on the fly, deduplicates against existing
// content, and appends atomically to one of the parallel open batch streams in Close().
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
	sizeIsHint   bool // expectedSize came from WithSizeHint: do not enforce it
	// stream takes over when an upload outgrows its size hint (see Write).
	stream *streamWriteFile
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
	// The client size is only a hint: once the upload outgrows the batching limit the
	// buffered bytes move to the streaming path instead of growing the RAM buffer.
	if w.stream == nil && w.sizeIsHint &&
		w.written+int64(len(p)) > int64(w.fs.opts.BatchMaxFileMB)*1024*1024 {
		w.stream = newStreamWriteFile(w.ctx, w.fs, w.path, -1)
		if _, err := w.stream.Write(w.buf.Bytes()); err != nil {
			return 0, err
		}
		w.buf.Reset()
	}
	if w.stream != nil {
		n, err := w.stream.Write(p)
		w.written += int64(n)
		return n, err
	}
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

func (w *batchWriteFile) Read([]byte) (int, error)           { return 0, os.ErrInvalid }
func (w *batchWriteFile) Seek(int64, int) (int64, error)     { return 0, os.ErrInvalid }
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
	if w.stream != nil {
		return w.stream.Close()
	}

	if w.ctx.Err() != nil || (!w.sizeIsHint && w.expectedSize > 0 && w.written < w.expectedSize) {
		abortErr := w.ctx.Err()
		if abortErr == nil {
			abortErr = io.ErrUnexpectedEOF
		}
		return abortErr
	}

	sumHex := hex.EncodeToString(w.hasher.Sum(nil))
	encrypted := w.fs.cipher != nil
	now := time.Now().UTC()

	// Content-addressed dedup: share the Telegram parts of an identical existing file (zero upload).
	if w.fs.opts.DedupEnabled && sumHex != "" && w.written > 0 {
		deduped := false
		var delIDs, compIDs []int
		w.fs.mu.Lock()
		if src := w.fs.findDedupSourceLocked(sumHex, w.written, encrypted); src != nil {
			var ok bool
			delIDs, compIDs, ok = w.fs.dedupCloneLocked(w.path, sumHex, w.written, encrypted, src, now)
			if ok {
				w.fs.dedupHits++
				w.fs.dedupSavedBytes += w.written
				_ = w.fs.saveLocked(true)
				deduped = true
			}
		}
		w.fs.mu.Unlock()
		if deduped {
			log.Printf("[dedup] %s reuses existing content (sha256=%s...)", w.path, sumHex[:12])
			if len(delIDs) > 0 {
				go w.fs.safeDeleteMessages(context.Background(), delIDs)
			}
			if len(compIDs) > 0 {
				w.fs.scheduleCompaction(compIDs)
			}
			return nil
		}
	}

	payload := w.buf.Bytes()
	compressed := false
	var compressedSize int64
	if w.fs.opts.ZstdEnabled {
		if comp, ok := maybeCompressZstd(w.name, payload); ok {
			payload = comp
			compressed = true
			compressedSize = int64(len(comp))
		}
	}
	if encrypted {
		var encBuf bytes.Buffer
		if _, _, err := w.fs.cipher.EncryptStream(&encBuf, bytes.NewReader(payload)); err != nil {
			return fmt.Errorf("encrypt %s: %w", w.path, err)
		}
		payload = encBuf.Bytes()
	}
	storedSize := int64(len(payload))
	maxBatchBytes := int64(w.fs.opts.BatchMaxSizeMB) * 1024 * 1024

	var lastErr error
	for attempt := 0; attempt < 4; attempt++ {
		b, err := w.fs.reserveBatchSlot(storedSize)
		if err != nil {
			return err
		}

		b.appMu.Lock()
		startOff := b.stream.Written()
		_, werr := b.stream.Write(payload)
		if werr != nil {
			b.appMu.Unlock()
			w.fs.releaseBatchSlot(b, storedSize)
			// The batch was flushed between our reservation and append; retry on a fresh one.
			lastErr = werr
			continue
		}

		// Register the slice and its VFS node while still holding appMu, so a concurrent
		// flush of this batch can never commit without this file being accounted for.
		w.fs.batchMu.Lock()
		b.reserved -= storedSize
		b.files = append(b.files, pendingBatchFile{
			path:   w.path,
			offset: startOff,
			size:   storedSize,
		})
		full := b.stream.Written()+b.reserved >= maxBatchBytes
		w.fs.batchMu.Unlock()

		var oldParts []tgstore.UploadedPart
		w.fs.mu.Lock()
		parent, base, ok := w.fs.lookupParentLocked(w.path)
		if !ok {
			w.fs.mu.Unlock()
			b.appMu.Unlock()
			return os.ErrNotExist
		}
		oldParts = w.fs.overwriteTargetLocked(parent, base)
		parent.Children[base] = &Node{
			Name:           base,
			IsDir:          false,
			Size:           w.written,
			EncSize:        storedSize,
			Encrypted:      encrypted,
			Compressed:     compressed,
			CompressedSize: compressedSize,
			SHA256:         sumHex,
			ModTime:        now,
			PendingBatchID: b.id,
		}
		parent.ModTime = now
		deleteIDs, compactIDs := w.fs.markPartsDeletedLocked(oldParts)
		w.fs.mu.Unlock()
		b.appMu.Unlock()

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

		if full || w.fs.opts.BatchSyncCommit {
			return w.fs.flushBatch(b)
		}

		idleDur := time.Duration(w.fs.opts.BatchIdleSec) * time.Second
		w.fs.batchMu.Lock()
		if b.timer != nil {
			b.timer.Stop()
		}
		b.timer = time.AfterFunc(idleDur, func() {
			if err := w.fs.flushBatch(b); err != nil {
				log.Printf("[batch] idle flush error: %v", err)
			}
		})
		w.fs.batchMu.Unlock()
		return nil
	}

	if lastErr != nil {
		return fmt.Errorf("append %s to batch: %w", w.path, lastErr)
	}
	return fmt.Errorf("append %s to batch: no batch available", w.path)
}

type uploadResult struct {
	parts          []tgstore.UploadedPart
	encSize        int64
	encrypted      bool
	useTrailer     bool
	storedFileSize int64
	err            error
}

// trailerSuffixReader serves the underlying stream and, once it reaches EOF (which can
// only happen after the client finished writing), appends a fixed-size trailer slot so
// the declared upload size stays known upfront and the uploader keeps using parallel parts.
type trailerSuffixReader struct {
	r      io.Reader
	build  func() []byte
	suffix []byte
	built  bool
}

func (s *trailerSuffixReader) Read(p []byte) (int, error) {
	for {
		if !s.built {
			n, err := s.r.Read(p)
			if n > 0 {
				return n, nil
			}
			if err == io.EOF {
				s.suffix = s.build()
				s.built = true
				continue
			}
			if err != nil {
				return 0, err
			}
			continue
		}
		if len(s.suffix) == 0 {
			return 0, io.EOF
		}
		n := copy(p, s.suffix)
		s.suffix = s.suffix[n:]
		return n, nil
	}
}

// streamWriteFile streams PUT bytes directly to Telegram via io.Pipe, so WebDAV/SFTP
// clients see real Telegram upload progress and no disk cache is used. When the file
// fits a single message, a fixed-size TGWDBAT1 trailer slot is appended, turning every
// such file into a self-describing "pack of one".
var errNoStore = errors.New("telegram store is not available")

func streamWriteUpload(ctx context.Context, f *FS, w *streamWriteFile, pr *io.PipeReader) {
	if f.store == nil {
		// Defensive: never dereference a missing store inside the upload goroutine.
		_ = pr.CloseWithError(errNoStore)
		w.doneCh <- uploadResult{err: errNoStore}
		return
	}
	encrypted := f.cipher != nil && w.expectedSize != 0
	storedFileSize := w.expectedSize
	if encrypted && w.expectedSize > 0 {
		storedFileSize = f.cipher.EncryptedSize(w.expectedSize)
	}
	uploadExpected := storedFileSize

	// Every file that fits in one Telegram message is written as a self-describing
	// "pack of one": a fixed trailer slot is appended, so the message is recoverable
	// with -recover and GC accounting is identical to multi-file packs.
	useTrailer := w.expectedSize > 0 &&
		storedFileSize > 0 && storedFileSize+UnifiedTrailerSlotSize <= tgstore.MaxPartBytes
	if useTrailer {
		uploadExpected = storedFileSize + UnifiedTrailerSlotSize
	}

	var uploadReader io.Reader = pr
	if encrypted {
		encPR, encPW := io.Pipe()
		uploadReader = encPR
		go func() {
			_, _, err := f.cipher.EncryptStream(encPW, pr)
			_ = encPW.CloseWithError(err)
		}()
	}
	if useTrailer {
		uploadReader = &trailerSuffixReader{
			r: uploadReader,
			build: func() []byte {
				// Reached only after all client writes finished (pipe closed), so the hasher is final.
				tr := BatchTrailer{
					Version:   1,
					CreatedAt: time.Now().Unix(),
					Files: []BatchTrailerEntry{{
						Path:      w.path,
						Offset:    0,
						Size:      storedFileSize,
						PlainSize: w.written,
						Encrypted: encrypted,
						SHA256:    hex.EncodeToString(w.hasher.Sum(nil)),
						ModTime:   w.mtime.Unix(),
					}},
				}
				return BuildUnifiedTrailerSlot(tr, f.cipher, UnifiedTrailerSlotSize)
			},
		}
	}

	// Telegram sees a neutral name and no caption for every data message; real names
	// live only in metadata.json and inside the (optionally encrypted) trailer.
	parts, sentBytes, err := f.store.UploadStream(ctx, uploadReader, uploadExpected, dataMessageName("d"), "")
	if err != nil {
		_ = pr.CloseWithError(err)
		w.doneCh <- uploadResult{err: err}
		return
	}
	if useTrailer && len(parts) > 0 {
		// The trailer slot belongs to the message, not to the file's logical bytes.
		parts[len(parts)-1].Size -= UnifiedTrailerSlotSize
	}
	_ = pr.Close()
	w.doneCh <- uploadResult{
		parts:          parts,
		encSize:        sentBytes,
		encrypted:      encrypted && sentBytes > 0,
		useTrailer:     useTrailer,
		storedFileSize: storedFileSize,
	}
}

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
	cancelUpload context.CancelFunc
	doneCh       chan uploadResult
	closed       bool
}

func newStreamWriteFile(ctx context.Context, f *FS, cleanPath string, expectedSize int64) *streamWriteFile {
	pr, pw := io.Pipe()
	// Detach uploadCtx from the HTTP request context so once 100% of bytes are received,
	// slow Telegram finalization cannot be aborted by a short mobile client readTimeout.
	uploadCtx, cancelUpload := context.WithCancel(context.Background())
	w := &streamWriteFile{
		ctx:          ctx,
		fs:           f,
		path:         cleanPath,
		name:         path.Base(cleanPath),
		expectedSize: expectedSize,
		mtime:        time.Now().UTC(),
		hasher:       sha256.New(),
		pw:           pw,
		cancelUpload: cancelUpload,
		doneCh:       make(chan uploadResult, 1),
	}
	go streamWriteUpload(uploadCtx, f, w, pr)
	return w
}

func (w *streamWriteFile) Write(p []byte) (int, error) {
	_, _ = w.hasher.Write(p)
	n, err := w.pw.Write(p)
	w.written += int64(n)
	return n, err
}

func (w *streamWriteFile) Read([]byte) (int, error)           { return 0, os.ErrInvalid }
func (w *streamWriteFile) Seek(int64, int) (int64, error)     { return 0, os.ErrInvalid }
func (w *streamWriteFile) Readdir(int) ([]os.FileInfo, error) { return nil, os.ErrInvalid }
func (w *streamWriteFile) Stat() (os.FileInfo, error) {
	return fileInfo{name: w.name, size: w.written, modTime: w.mtime}, nil
}

func (w *streamWriteFile) Close() error {
	if w.closed {
		return nil
	}
	w.closed = true

	// Treat the upload as incomplete only if fewer bytes than expected arrived (or unknown-size upload was canceled).
	incomplete := (w.expectedSize > 0 && w.written < w.expectedSize) || (w.expectedSize <= 0 && w.ctx.Err() != nil)
	if incomplete {
		abortErr := w.ctx.Err()
		if abortErr == nil {
			abortErr = io.ErrUnexpectedEOF
		}
		w.cancelUpload()
		_ = w.pw.CloseWithError(abortErr)
		res := <-w.doneCh
		if res.err != nil {
			return fmt.Errorf("upload %s to telegram: %w", w.path, res.err)
		}
		return abortErr
	}

	_ = w.pw.Close()
	sumHex := hex.EncodeToString(w.hasher.Sum(nil))

	// Wait briefly for fast Telegram finalization; if slow cellular upload is still finishing
	// the last chunks / sendMedia, hand off finalization to a background goroutine so mobile
	// WebDAV clients receive 201 Created instead of timing out at 100%.
	select {
	case res := <-w.doneCh:
		w.cancelUpload()
		return w.commitUploadResult(res, sumHex)
	case <-time.After(4 * time.Second):
		ch := w.fs.registerPendingUpload(w.path)
		// Place a placeholder node so PROPFIND sees the file immediately while finalization finishes.
		w.fs.mu.Lock()
		if parent, base, ok := w.fs.lookupParentLocked(w.path); ok {
			if _, exists := parent.Children[base]; !exists {
				parent.Children[base] = &Node{
					Name:      base,
					IsDir:     false,
					Size:      w.written,
					Encrypted: w.fs.cipher != nil,
					SHA256:    sumHex,
					ModTime:   time.Now().UTC(),
				}
			}
		}
		w.fs.mu.Unlock()
		go func() {
			defer w.fs.finishPendingUpload(w.path, ch)
			defer w.cancelUpload()
			res := <-w.doneCh
			if err := w.commitUploadResult(res, sumHex); err != nil {
				log.Printf("[stream] ERROR async finalize %s: %v", w.path, err)
				// Remove uncommitted placeholder node on failure.
				w.fs.mu.Lock()
				if parent, base, ok := w.fs.lookupParentLocked(w.path); ok {
					if n, exists := parent.Children[base]; exists && len(n.Parts) == 0 {
						delete(parent.Children, base)
					}
				}
				w.fs.mu.Unlock()
				return
			}
			log.Printf("[stream] finalized %s (%d bytes)", w.path, w.written)
		}()
		return nil
	}
}

func (w *streamWriteFile) commitUploadResult(res uploadResult, sumHex string) error {
	if res.err != nil {
		return fmt.Errorf("upload %s to telegram: %w", w.path, res.err)
	}
	now := time.Now().UTC()

	// Post-upload dedup: if identical content already exists, point the new node at the
	// existing Telegram parts and delete the freshly uploaded (redundant) message(s).
	if w.fs.opts.DedupEnabled && sumHex != "" && w.written > 0 {
		deduped := false
		var delIDs []int
		var saveErr error
		w.fs.mu.Lock()
		if src := w.fs.findDedupSourceLocked(sumHex, w.written, res.encrypted); src != nil {
			if _, _, ok := w.fs.dedupCloneLocked(w.path, sumHex, w.written, res.encrypted, src, now); ok {
				seen := make(map[int]bool)
				for _, p := range res.parts {
					if p.MessageID > 0 && !seen[p.MessageID] {
						seen[p.MessageID] = true
						delIDs = append(delIDs, p.MessageID)
					}
				}
				w.fs.dedupHits++
				w.fs.dedupSavedBytes += w.written
				saveErr = w.fs.saveLocked(true)
				deduped = saveErr == nil
			}
		}
		w.fs.mu.Unlock()
		if deduped {
			log.Printf("[dedup] %s reuses existing content; dropping redundant upload", w.path)
			if len(delIDs) > 0 {
				go func(ids []int) {
					dctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
					defer cancel()
					w.fs.safeDeleteMessages(dctx, ids)
				}(delIDs)
			}
			return nil
		}
		if saveErr != nil {
			return saveErr
		}
	}

	var oldParts []tgstore.UploadedPart

	w.fs.mu.Lock()
	parent, base, ok := w.fs.lookupParentLocked(w.path)
	if !ok {
		w.fs.mu.Unlock()
		return os.ErrNotExist
	}
	oldParts = w.fs.overwriteTargetLocked(parent, base)
	encSize := res.encSize
	if res.useTrailer {
		encSize = res.storedFileSize
	}
	parent.Children[base] = &Node{
		Name:      base,
		IsDir:     false,
		Size:      w.written,
		EncSize:   encSize,
		Encrypted: res.encrypted,
		SHA256:    sumHex,
		ModTime:   now,
		Parts:     res.parts,
	}
	parent.ModTime = now
	deleteIDs, compactIDs := w.fs.markPartsDeletedLocked(oldParts)
	if res.useTrailer && len(res.parts) > 0 {
		// Register the message as a single-file batch so GC accounting is unified:
		// the trailer slot counts as permanently dead space, and deleting the file
		// drives DeadBytes to TotalSize, triggering the normal full-message delete.
		w.fs.meta.Batches[res.parts[0].MessageID] = &BatchMeta{
			MessageID:  res.parts[0].MessageID,
			TotalSize:  res.encSize,
			DeadBytes:  UnifiedTrailerSlotSize,
			TotalFiles: 1,
		}
	}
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
	ctx        context.Context
	fs         *FS
	node       Node
	pos        int64
	heldMsgIDs []int
	closeOnce  sync.Once

	initEncOnce sync.Once
	initEncErr  error
	encSelfContained bool
	encHdrSize  int
	encAEAD     cipher.AEAD

	// encMu guards only the one-chunk plaintext cache, never held during network I/O,
	// so concurrent ReadAt calls on the same handle proceed in parallel.
	encMu       sync.Mutex
	cachedIdx   int64
	cachedPlain []byte
	hasCached   bool

	decompOnce sync.Once
	decompErr  error
	decompBuf  []byte
}

func (r *readFile) ensureDecompressed() error {
	r.decompOnce.Do(func() {
		storedLen := r.node.EncSize
		if storedLen <= 0 {
			for _, p := range r.node.Parts {
				storedLen += p.Size
			}
		}
		raw, err := r.readRaw(0, storedLen)
		if err != nil {
			r.decompErr = err
			return
		}
		if r.node.Encrypted {
			if r.fs.cipher == nil {
				r.decompErr = fmt.Errorf("file %s is encrypted, set encryption_key to read it", r.node.Name)
				return
			}
			raw, err = r.fs.cipher.DecryptBytes(raw)
			if err != nil {
				r.decompErr = err
				return
			}
		}
		plain, err := decompressZstd(raw)
		if err != nil {
			r.decompErr = fmt.Errorf("decompress zstd %s: %w", r.node.Name, err)
			return
		}
		r.decompBuf = plain
	})
	return r.decompErr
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

// readRaw reads length bytes starting at offset from the concatenated Telegram message parts,
// respecting each part's internal Offset (for batched files).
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
		if r.fs.cipher == nil {
			r.initEncErr = fmt.Errorf("file %s is encrypted, set encryption_key to read it", r.node.Name)
			return
		}
		hdrLen := int64(tgcrypto.MaxHeaderSize)
		if r.node.EncSize > 0 && r.node.EncSize < hdrLen {
			hdrLen = r.node.EncSize
		}
		hdr, err := r.readRaw(0, hdrLen)
		if err != nil {
			r.initEncErr = err
			return
		}
		aead, hi, err := r.fs.cipher.FileAEAD(hdr)
		if err != nil {
			r.initEncErr = err
			return
		}
		r.encSelfContained = hi.SelfContained
		r.encHdrSize = hi.HeaderSize
		r.encAEAD = aead
	})
	return r.initEncErr
}

// chunkAt returns the decrypted plaintext chunk idx of the file, using a one-chunk cache.
func (r *readFile) chunkAt(idx int64) ([]byte, error) {
	r.encMu.Lock()
	cached := r.hasCached && r.cachedIdx == idx
	plain := r.cachedPlain
	r.encMu.Unlock()
	if cached {
		return plain, nil
	}

	encOff, encLen, _ := tgcrypto.ChunkRangeFor(idx, r.node.Size, r.encHdrSize)
	framed, err := r.readRaw(encOff, encLen)
	if err != nil {
		if !errors.Is(err, context.Canceled) {
			log.Printf("[vfs] ERROR read encrypted %s chunk=%d: %v", r.node.Name, idx, err)
		}
		return nil, err
	}
	plain, err = tgcrypto.DecryptChunkWithAEAD(r.encAEAD, r.encSelfContained, uint64(idx), framed)
	if err != nil {
		log.Printf("[vfs] ERROR decrypt %s chunk=%d: %v", r.node.Name, idx, err)
		return nil, err
	}
	r.encMu.Lock()
	r.cachedIdx = idx
	r.cachedPlain = plain
	r.hasCached = true
	r.encMu.Unlock()
	return plain, nil
}

// ReadAt reads len(p) bytes starting at off. Offsets are independent, so a client that
// pipelines many read requests (SFTP) gets them served concurrently instead of one by one.
func (r *readFile) ReadAt(p []byte, off int64) (n int, err error) {
	if off < 0 {
		return 0, os.ErrInvalid
	}
	if off >= r.node.Size {
		return 0, io.EOF
	}
	end := r.node.Size
	if int64(len(p)) < end-off {
		end = off + int64(len(p))
	}

	if r.node.Compressed {
		if err := r.ensureDecompressed(); err != nil {
			return 0, err
		}
		if off >= int64(len(r.decompBuf)) {
			return 0, io.EOF
		}
		n = copy(p, r.decompBuf[off:])
		if n < len(p) && off+int64(n) >= int64(len(r.decompBuf)) {
			return n, io.EOF
		}
		return n, nil
	}

	if !r.node.Encrypted {
		data, rerr := r.readRaw(off, end-off)
		n = copy(p, data)
		if n == 0 {
			if rerr != nil {
				return 0, rerr
			}
			return 0, io.EOF
		}
		if rerr != nil {
			return n, rerr
		}
	} else {
		if err := r.ensureEncReady(); err != nil {
			if !errors.Is(err, context.Canceled) {
				log.Printf("[vfs] ERROR decrypt init %s: %v", r.node.Name, err)
			}
			return 0, err
		}
		cur := off
		for cur < end {
			plain, perr := r.chunkAt(cur / tgcrypto.PlainChunkSize)
			if perr != nil {
				return n, perr
			}
			c := copy(p[n:], plain[cur%tgcrypto.PlainChunkSize:])
			if c == 0 {
				return n, io.ErrUnexpectedEOF
			}
			n += c
			cur += int64(c)
		}
	}
	if n < len(p) && off+int64(n) >= r.node.Size {
		return n, io.EOF
	}
	return n, nil
}

func (r *readFile) Read(p []byte) (int, error) {
	if r.pos >= r.node.Size {
		return 0, io.EOF
	}
	if len(p) == 0 {
		return 0, nil
	}

	if r.node.Compressed {
		if err := r.ensureDecompressed(); err != nil {
			return 0, err
		}
		if r.pos >= int64(len(r.decompBuf)) {
			return 0, io.EOF
		}
		n := copy(p, r.decompBuf[r.pos:])
		r.pos += int64(n)
		return n, nil
	}

	if !r.node.Encrypted {
		data, err := r.readRaw(r.pos, int64(len(p)))
		n := copy(p, data)
		r.pos += int64(n)
		if err != nil && n == 0 {
			if !errors.Is(err, context.Canceled) {
				log.Printf("[vfs] ERROR read %s at offset=%d: %v", r.node.Name, r.pos, err)
			}
			return 0, err
		}
		if n == 0 && err == nil {
			// Parts exhausted before node.Size (inconsistent metadata): treat as EOF.
			return 0, io.EOF
		}
		return n, err
	}

	if err := r.ensureEncReady(); err != nil {
		if !errors.Is(err, context.Canceled) {
			log.Printf("[vfs] ERROR decrypt init %s: %v", r.node.Name, err)
		}
		return 0, err
	}

	plain, err := r.chunkAt(r.pos / tgcrypto.PlainChunkSize)
	if err != nil {
		return 0, err
	}
	inChunk := int(r.pos % tgcrypto.PlainChunkSize)
	n := copy(p, plain[inChunk:])
	r.pos += int64(n)
	return n, nil
}
