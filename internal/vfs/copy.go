package vfs

import (
	"context"
	"os"
	"strings"
	"time"

	"tgwebdav/internal/tgstore"
)

// cloneNodeLocked creates an independent metadata copy of src sharing the same Telegram Parts (zero-copy).
func cloneNodeLocked(src *Node, newName string, recursive bool) *Node {
	cp := &Node{
		Name:      newName,
		IsDir:     src.IsDir,
		Size:           src.Size,
		EncSize:        src.EncSize,
		Encrypted:      src.Encrypted,
		Compressed:     src.Compressed,
		CompressedSize: src.CompressedSize,
		SHA256:    src.SHA256,
		ModTime:   time.Now().UTC(),
	}
	if len(src.Parts) > 0 {
		cp.Parts = make([]tgstore.UploadedPart, len(src.Parts))
		copy(cp.Parts, src.Parts)
	}
	if src.IsDir {
		cp.Children = make(map[string]*Node)
		if recursive {
			for k, ch := range src.Children {
				cp.Children[k] = cloneNodeLocked(ch, ch.Name, true)
			}
		}
	}
	return cp
}

// countMessageRefsLocked counts how many live file nodes currently reference msgID.
func (f *FS) countMessageRefsLocked(msgID int) int {
	return countMsgRefsWalk(f.meta.Root, msgID)
}

func countMsgRefsWalk(n *Node, msgID int) int {
	if !n.IsDir {
		for _, p := range n.Parts {
			if p.MessageID == msgID {
				return 1
			}
		}
		return 0
	}
	total := 0
	for _, ch := range n.Children {
		total += countMsgRefsWalk(ch, msgID)
	}
	return total
}

// isBatchSliceReferencedLocked returns true if any live file node still references the exact batch slice.
func (f *FS) isBatchSliceReferencedLocked(msgID int, offset, size int64) bool {
	return hasBatchSliceWalk(f.meta.Root, msgID, offset, size)
}

func hasBatchSliceWalk(n *Node, msgID int, offset, size int64) bool {
	if !n.IsDir {
		for _, p := range n.Parts {
			if p.MessageID == msgID && p.Offset == offset && p.Size == size {
				return true
			}
		}
		return false
	}
	for _, ch := range n.Children {
		if hasBatchSliceWalk(ch, msgID, offset, size) {
			return true
		}
	}
	return false
}

// Copy performs a zero-copy server-side copy of a file or directory by duplicating metadata nodes
// and sharing Telegram message references (refcounted on delete/overwrite/GC).
func (f *FS) Copy(ctx context.Context, srcName, dstName string, overwrite bool, depthZero bool) (overwritten bool, err error) {
	if f.opts.ReadOnly {
		return false, os.ErrPermission
	}
	srcClean := cleanPath(srcName)
	dstClean := cleanPath(dstName)
	if srcClean == "/" || dstClean == "/" || srcClean == dstClean {
		return false, os.ErrInvalid
	}
	// Prevent copying a directory into itself.
	if strings.HasPrefix(dstClean, srcClean+"/") {
		return false, os.ErrInvalid
	}

	// Flush pending batch if source or destination contains uncommitted batch nodes.
	f.mu.RLock()
	needFlush := false
	if n, ok := f.lookupLocked(srcClean); ok && hasPendingNode(n) {
		needFlush = true
	}
	if n, ok := f.lookupLocked(dstClean); ok && hasPendingNode(n) {
		needFlush = true
	}
	f.mu.RUnlock()
	if needFlush {
		if err := f.FlushActiveBatch(); err != nil {
			return false, err
		}
	}

	f.mu.Lock()
	srcNode, ok := f.lookupLocked(srcClean)
	if !ok {
		f.mu.Unlock()
		return false, os.ErrNotExist
	}
	dstParent, dstBase, ok := f.lookupParentLocked(dstClean)
	if !ok {
		f.mu.Unlock()
		return false, os.ErrNotExist
	}

	var overwrittenParts []tgstore.UploadedPart
	if existing, exists := dstParent.Children[dstBase]; exists {
		if !overwrite {
			f.mu.Unlock()
			return false, os.ErrExist
		}
		overwritten = true
		// The replaced node goes to the recycle bin when possible.
		if f.canTrashLocked(existing) {
			f.moveToTrashLocked(existing, dstBase)
		} else {
			collectParts(existing, &overwrittenParts)
			delete(dstParent.Children, dstBase)
		}
	}

	cloned := cloneNodeLocked(srcNode, dstBase, !depthZero)
	dstParent.Children[dstBase] = cloned
	dstParent.ModTime = time.Now().UTC()

	deleteIDs, compactIDs := f.markPartsDeletedLocked(overwrittenParts)
	err = f.saveLocked(true)
	f.mu.Unlock()

	if err != nil {
		return overwritten, err
	}
	if len(deleteIDs) > 0 && f.store != nil {
		go func(ids []int) {
			dctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
			defer cancel()
			f.safeDeleteMessages(dctx, ids)
		}(deleteIDs)
	}
	if len(compactIDs) > 0 {
		f.scheduleCompaction(compactIDs)
	}
	return overwritten, nil
}
