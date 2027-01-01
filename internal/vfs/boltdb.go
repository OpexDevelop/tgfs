package vfs

import (
	"encoding/binary"
	"encoding/json"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"time"

	bolt "go.etcd.io/bbolt"

	tgcrypto "tgfs/internal/crypto"
	"tgfs/internal/tgstore"
)

var (
	bucketMeta     = []byte("meta")
	bucketNodes    = []byte("nodes")
	bucketChildren = []byte("children")
	bucketSpool    = []byte("spool")
	bucketBatches  = []byte("batches")
	keyMetaHeader  = []byte("header")
)

const rootNodeID uint64 = 1

type metaHeader struct {
	Version       int       `json:"version"`
	UpdatedAt     time.Time `json:"updated_at"`
	MetaMsgID     int       `json:"meta_msg_id,omitempty"`
	PrevMetaMsgID int       `json:"prev_meta_msg_id,omitempty"`
	MetaHistory   []int     `json:"meta_history,omitempty"`
	KeyWrap       string    `json:"key_wrap,omitempty"`
	NextNodeID    uint64    `json:"next_node_id"`
}

type nodeRecord struct {
	ID             uint64                 `json:"id"`
	Name           string                 `json:"name"`
	IsDir          bool                   `json:"is_dir"`
	Size           int64                  `json:"size"`
	EncSize        int64                  `json:"enc_size"`
	Encrypted      bool                   `json:"encrypted"`
	Compressed     bool                   `json:"compressed,omitempty"`
	CompressedSize int64                  `json:"compressed_size,omitempty"`
	SHA256         string                 `json:"sha256,omitempty"`
	ModTime        time.Time              `json:"mod_time"`
	Parts          []tgstore.UploadedPart `json:"parts,omitempty"`
	SpoolFile      string                 `json:"spool_file,omitempty"`
	TrashedAt      int64                  `json:"trashed_at,omitempty"`
}

func u64Key(v uint64) []byte {
	var b [8]byte
	binary.BigEndian.PutUint64(b[:], v)
	return b[:]
}

func childKey(parentID, childID uint64) []byte {
	var b [16]byte
	binary.BigEndian.PutUint64(b[:8], parentID)
	binary.BigEndian.PutUint64(b[8:], childID)
	return b[:]
}

func (f *FS) allocNodeIDLocked() uint64 {
	if f.nextNodeID < rootNodeID+1 {
		f.nextNodeID = rootNodeID + 1
	}
	id := f.nextNodeID
	f.nextNodeID++
	return id
}

func (f *FS) ensureNodeIDLocked(n *Node) uint64 {
	if n.ID == 0 {
		n.ID = f.allocNodeIDLocked()
	}
	if f.nodesByID != nil {
		f.nodesByID[n.ID] = n
	}
	return n.ID
}

func (f *FS) ensureTreeIDsLocked(n *Node) {
	if n == f.meta.Root {
		n.ID = rootNodeID
		if f.nodesByID != nil {
			f.nodesByID[rootNodeID] = n
		}
	} else {
		f.ensureNodeIDLocked(n)
	}
	if n.IsDir {
		if n.Children == nil {
			n.Children = make(map[string]*Node)
		}
		for _, ch := range n.Children {
			f.ensureTreeIDsLocked(ch)
		}
	}
}

func (f *FS) encryptDBValue(raw []byte, selfContained bool) ([]byte, error) {
	if f.cipher == nil || !f.opts.EncryptLocalMetadata {
		return raw, nil
	}
	if selfContained {
		return f.cipher.EncryptSelfContainedBytes(raw)
	}
	return f.cipher.EncryptBytes(raw)
}

func (f *FS) decryptDBValue(raw []byte) ([]byte, error) {
	if !tgcrypto.IsEncryptedHeader(raw) {
		return raw, nil
	}
	if f.cipher == nil {
		return nil, fmt.Errorf("metadata.db is encrypted; set encryption_key or encryption_key_file")
	}
	return f.cipher.DecryptBytes(raw)
}

func (f *FS) openDB() error {
	if f.db != nil {
		return nil
	}
	db, err := bolt.Open(f.metaPath, 0o600, &bolt.Options{Timeout: 5 * time.Second})
	if err != nil {
		return fmt.Errorf("open metadata.db: %w", err)
	}
	if err := db.Update(func(tx *bolt.Tx) error {
		for _, b := range [][]byte{bucketMeta, bucketNodes, bucketChildren, bucketSpool, bucketBatches} {
			if _, err := tx.CreateBucketIfNotExists(b); err != nil {
				return err
			}
		}
		return nil
	}); err != nil {
		_ = db.Close()
		return fmt.Errorf("init metadata.db buckets: %w", err)
	}
	f.db = db
	return nil
}

func (f *FS) closeDB() {
	f.mu.Lock()
	db := f.db
	f.db = nil
	f.mu.Unlock()
	if db != nil {
		_ = db.Close()
	}
}

func (f *FS) putHeaderTx(tx *bolt.Tx) error {
	hdr := metaHeader{
		Version:       f.meta.Version,
		UpdatedAt:     f.meta.UpdatedAt,
		MetaMsgID:     f.meta.MetaMsgID,
		PrevMetaMsgID: f.meta.PrevMetaMsgID,
		MetaHistory:   f.meta.MetaHistory,
		KeyWrap:       f.meta.KeyWrap,
		NextNodeID:    f.nextNodeID,
	}
	raw, err := json.Marshal(hdr)
	if err != nil {
		return err
	}
	enc, err := f.encryptDBValue(raw, true)
	if err != nil {
		return fmt.Errorf("encrypt metadata header: %w", err)
	}
	return tx.Bucket(bucketMeta).Put(keyMetaHeader, enc)
}

func (f *FS) putNodeTx(tx *bolt.Tx, n *Node) error {
	id := f.ensureNodeIDLocked(n)
	rec := nodeRecord{
		ID:             id,
		Name:           n.Name,
		IsDir:          n.IsDir,
		Size:           n.Size,
		EncSize:        n.EncSize,
		Encrypted:      n.Encrypted,
		Compressed:     n.Compressed,
		CompressedSize: n.CompressedSize,
		SHA256:         n.SHA256,
		ModTime:        n.ModTime,
		Parts:          n.Parts,
		SpoolFile:      n.SpoolFile,
		TrashedAt:      n.TrashedAt,
	}
	raw, err := json.Marshal(rec)
	if err != nil {
		return err
	}
	enc, err := f.encryptDBValue(raw, false)
	if err != nil {
		return fmt.Errorf("encrypt node %d: %w", id, err)
	}
	return tx.Bucket(bucketNodes).Put(u64Key(id), enc)
}

func (f *FS) linkChildTx(tx *bolt.Tx, parentID, childID uint64) error {
	return tx.Bucket(bucketChildren).Put(childKey(parentID, childID), nil)
}

func (f *FS) unlinkChildTx(tx *bolt.Tx, parentID, childID uint64) error {
	return tx.Bucket(bucketChildren).Delete(childKey(parentID, childID))
}

func (f *FS) putSpoolTx(tx *bolt.Tx, spoolFile string, nodeID uint64) error {
	if spoolFile == "" {
		return nil
	}
	return tx.Bucket(bucketSpool).Put([]byte(spoolFile), u64Key(nodeID))
}

func (f *FS) deleteSpoolTx(tx *bolt.Tx, spoolFile string) error {
	if spoolFile == "" {
		return nil
	}
	return tx.Bucket(bucketSpool).Delete([]byte(spoolFile))
}

func (f *FS) putBatchTx(tx *bolt.Tx, msgID int, bm *BatchMeta) error {
	raw, err := json.Marshal(bm)
	if err != nil {
		return err
	}
	enc, err := f.encryptDBValue(raw, false)
	if err != nil {
		return fmt.Errorf("encrypt batch %d: %w", msgID, err)
	}
	return tx.Bucket(bucketBatches).Put(u64Key(uint64(msgID)), enc)
}

func (f *FS) deleteBatchTx(tx *bolt.Tx, msgID int) error {
	return tx.Bucket(bucketBatches).Delete(u64Key(uint64(msgID)))
}

func (f *FS) deleteSubtreeTx(tx *bolt.Tx, parentID uint64, n *Node) error {
	if n == nil || n.ID == 0 {
		return nil
	}
	if parentID != 0 {
		if err := f.unlinkChildTx(tx, parentID, n.ID); err != nil {
			return err
		}
	}
	if n.IsDir {
		for _, ch := range n.Children {
			if err := f.deleteSubtreeTx(tx, n.ID, ch); err != nil {
				return err
			}
		}
	}
	if n.SpoolFile != "" {
		_ = f.deleteSpoolTx(tx, n.SpoolFile)
	}
	if f.nodesByID != nil {
		delete(f.nodesByID, n.ID)
	}
	return tx.Bucket(bucketNodes).Delete(u64Key(n.ID))
}

func (f *FS) putSubtreeTx(tx *bolt.Tx, parentID uint64, n *Node) error {
	if err := f.putNodeTx(tx, n); err != nil {
		return err
	}
	if parentID != 0 {
		if err := f.linkChildTx(tx, parentID, n.ID); err != nil {
			return err
		}
	}
	if n.SpoolFile != "" {
		if err := f.putSpoolTx(tx, n.SpoolFile, n.ID); err != nil {
			return err
		}
	}
	if n.IsDir {
		for _, ch := range n.Children {
			if err := f.putSubtreeTx(tx, n.ID, ch); err != nil {
				return err
			}
		}
	}
	return nil
}

// dbUpdateLocked runs an incremental ACID bbolt transaction while f.mu is held.
func (f *FS) dbUpdateLocked(markDirty bool, fn func(tx *bolt.Tx) error) error {
	f.meta.UpdatedAt = time.Now().UTC()
	if markDirty {
		f.dirty = true
	}
	if f.db == nil {
		if err := f.openDB(); err != nil {
			return err
		}
	}
	return f.db.Update(func(tx *bolt.Tx) error {
		if fn != nil {
			if err := fn(tx); err != nil {
				return err
			}
		}
		return f.putHeaderTx(tx)
	})
}

// syncAllToBoltLocked rewrites all buckets from the in-memory tree inside one atomic bbolt transaction.
// Used for initialization, Telegram restore, -recover, and bulk test saves; hot paths use dbUpdateLocked.
func (f *FS) syncAllToBoltLocked(markDirty bool) error {
	f.meta.UpdatedAt = time.Now().UTC()
	if markDirty {
		f.dirty = true
	}
	if f.db == nil {
		if err := f.openDB(); err != nil {
			return err
		}
	}
	if f.nodesByID == nil {
		f.nodesByID = make(map[uint64]*Node)
	} else {
		clear(f.nodesByID)
	}
	if f.meta.Root != nil {
		f.ensureTreeIDsLocked(f.meta.Root)
	}
	return f.db.Update(func(tx *bolt.Tx) error {
		for _, name := range [][]byte{bucketNodes, bucketChildren, bucketSpool, bucketBatches} {
			if err := tx.DeleteBucket(name); err != nil && err != bolt.ErrBucketNotFound {
				return err
			}
			if _, err := tx.CreateBucket(name); err != nil {
				return err
			}
		}
		if f.meta.Root != nil {
			if err := f.putSubtreeTx(tx, 0, f.meta.Root); err != nil {
				return err
			}
		}
		for msgID, bm := range f.meta.Batches {
			if err := f.putBatchTx(tx, msgID, bm); err != nil {
				return err
			}
		}
		return f.putHeaderTx(tx)
	})
}

// loadFromBolt loads the VFS state from data/metadata.db.
func (f *FS) loadFromBolt() error {
	_, statErr := os.Stat(f.metaPath)
	existed := statErr == nil

	if err := f.openDB(); err != nil {
		return err
	}

	var hasHeader bool
	var hdr metaHeader
	nodesMap := make(map[uint64]*Node)
	batchesMap := make(map[int]*BatchMeta)

	err := f.db.View(func(tx *bolt.Tx) error {
		rawHdr := tx.Bucket(bucketMeta).Get(keyMetaHeader)
		if len(rawHdr) == 0 {
			return nil
		}
		hasHeader = true
		plainHdr, err := f.decryptDBValue(rawHdr)
		if err != nil {
			return fmt.Errorf("decrypt metadata header: %w", err)
		}
		if err := json.Unmarshal(plainHdr, &hdr); err != nil {
			return fmt.Errorf("parse metadata header: %w", err)
		}

		// Load all nodes
		if err := tx.Bucket(bucketNodes).ForEach(func(k, v []byte) error {
			plain, err := f.decryptDBValue(v)
			if err != nil {
				return fmt.Errorf("decrypt node: %w", err)
			}
			var rec nodeRecord
			if err := json.Unmarshal(plain, &rec); err != nil {
				return fmt.Errorf("parse node: %w", err)
			}
			n := &Node{
				ID:             rec.ID,
				Name:           rec.Name,
				IsDir:          rec.IsDir,
				Size:           rec.Size,
				EncSize:        rec.EncSize,
				Encrypted:      rec.Encrypted,
				Compressed:     rec.Compressed,
				CompressedSize: rec.CompressedSize,
				SHA256:         rec.SHA256,
				ModTime:        rec.ModTime,
				Parts:          rec.Parts,
				SpoolFile:      rec.SpoolFile,
				TrashedAt:      rec.TrashedAt,
			}
			if n.IsDir {
				n.Children = make(map[string]*Node)
			}
			nodesMap[n.ID] = n
			return nil
		}); err != nil {
			return err
		}

		// Wire parent -> children edges
		if err := tx.Bucket(bucketChildren).ForEach(func(k, _ []byte) error {
			if len(k) != 16 {
				return nil
			}
			parentID := binary.BigEndian.Uint64(k[:8])
			childID := binary.BigEndian.Uint64(k[8:])
			parent := nodesMap[parentID]
			child := nodesMap[childID]
			if parent != nil && parent.IsDir && child != nil {
				parent.Children[child.Name] = child
			}
			return nil
		}); err != nil {
			return err
		}

		// Load batches
		return tx.Bucket(bucketBatches).ForEach(func(k, v []byte) error {
			if len(k) != 8 {
				return nil
			}
			msgID := int(binary.BigEndian.Uint64(k))
			plain, err := f.decryptDBValue(v)
			if err != nil {
				return fmt.Errorf("decrypt batch %d: %w", msgID, err)
			}
			var bm BatchMeta
			if err := json.Unmarshal(plain, &bm); err != nil {
				return fmt.Errorf("parse batch %d: %w", msgID, err)
			}
			batchesMap[msgID] = &bm
			return nil
		})
	})
	if err != nil {
		f.closeDB()
		return err
	}

	if !hasHeader {
		f.hadLocal = false
		f.nextNodeID = rootNodeID + 1
		f.nodesByID = make(map[uint64]*Node)
		f.meta = Metadata{
			Version:   2,
			UpdatedAt: time.Now().UTC(),
			Batches:   make(map[int]*BatchMeta),
			Root: &Node{
				ID:       rootNodeID,
				Name:     "/",
				IsDir:    true,
				ModTime:  time.Now().UTC(),
				Children: make(map[string]*Node),
			},
		}
		f.nodesByID[rootNodeID] = f.meta.Root
		return f.syncAllToBoltLocked(false)
	}

	f.hadLocal = existed
	root := nodesMap[rootNodeID]
	if root == nil {
		root = &Node{
			ID:       rootNodeID,
			Name:     "/",
			IsDir:    true,
			ModTime:  time.Now().UTC(),
			Children: make(map[string]*Node),
		}
		nodesMap[rootNodeID] = root
	}
	f.nodesByID = nodesMap
	f.nextNodeID = hdr.NextNodeID
	for id := range nodesMap {
		if id >= f.nextNodeID {
			f.nextNodeID = id + 1
		}
	}
	if f.nextNodeID < rootNodeID+1 {
		f.nextNodeID = rootNodeID + 1
	}

	m := Metadata{
		Version:       hdr.Version,
		UpdatedAt:     hdr.UpdatedAt,
		MetaMsgID:     hdr.MetaMsgID,
		PrevMetaMsgID: hdr.PrevMetaMsgID,
		MetaHistory:   hdr.MetaHistory,
		KeyWrap:       hdr.KeyWrap,
		Batches:       batchesMap,
		Root:          root,
	}
	ensureChildrenMaps(m.Root)
	spoolDir := filepath.Join(filepath.Dir(f.metaPath), "spool")
	dropped := sanitizeOrphanNodes(m.Root, "/", spoolDir)
	f.meta = m
	f.seedStoreOwnersLocked()
	if dropped > 0 {
		return f.syncAllToBoltLocked(true)
	}
	return nil
}

// SnapshotDB writes a consistent point-in-time copy of metadata.db using bbolt's tx.WriteTo.
func (f *FS) SnapshotDB(w io.Writer) error {
	f.mu.RLock()
	db := f.db
	f.mu.RUnlock()
	if db == nil {
		return fmt.Errorf("metadata.db is not open")
	}
	return db.View(func(tx *bolt.Tx) error {
		_, err := tx.WriteTo(w)
		return err
	})
}

// lookupSpoolNodeID returns the node ID indexed in bbolt's spool bucket for a .dat filename.
func (f *FS) lookupSpoolNodeLocked(spoolFile string) (*Node, bool) {
	if spoolFile == "" || f.db == nil {
		return nil, false
	}
	var id uint64
	_ = f.db.View(func(tx *bolt.Tx) error {
		v := tx.Bucket(bucketSpool).Get([]byte(spoolFile))
		if len(v) == 8 {
			id = binary.BigEndian.Uint64(v)
		}
		return nil
	})
	if id == 0 {
		return nil, false
	}
	n, ok := f.nodesByID[id]
	if !ok || n.SpoolFile != spoolFile {
		return nil, false
	}
	return n, true
}
