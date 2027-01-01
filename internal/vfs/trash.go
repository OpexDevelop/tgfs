package vfs

import (
	"context"
	"log"
	"os"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"time"

	"tgfs/internal/tgstore"
)

// trashSweepInterval is how often expired/oversized trash entries are purged.
const trashSweepInterval = 10 * time.Minute

// trashPath returns the absolute path of the recycle-bin folder.
func (f *FS) trashPath() string { return "/" + f.opts.TrashDir }

// isTrashPath reports whether clean is the trash folder itself or lies inside it.
func (f *FS) isTrashPath(clean string) bool {
	if !f.opts.TrashEnabled {
		return false
	}
	tp := f.trashPath()
	return clean == tp || strings.HasPrefix(clean, tp+"/")
}

// ensureDirLocked returns the directory at clean, creating intermediate directories.
func (f *FS) ensureDirLocked(clean string) *Node {
	cur := f.meta.Root
	now := time.Now().UTC()
	for _, p := range splitPath(clean) {
		next, ok := cur.Children[p]
		if !ok || !next.IsDir {
			// The folder replaces the old entry first: when a file occupies the trash
			// path, moving that file into the trash (below) must find the folder in
			// place already, otherwise the move would recurse into itself forever.
			cur.Children[p] = &Node{Name: p, IsDir: true, ModTime: now, Children: make(map[string]*Node)}
			if ok {
				f.moveToTrashLocked(next, p+"."+time.Now().Format("20060102-150405"))
			}
		}
		cur = cur.Children[p]
	}
	return cur
}

// canTrashLocked reports whether a node about to be deleted/overwritten may go to the
// recycle bin: the feature is on, the node is not already trashed and nothing inside it
// is still waiting in an uncommitted batch.
func hasPendingBatchNode(n *Node) bool {
	if !n.IsDir {
		return n.PendingBatchID != 0
	}
	for _, ch := range n.Children {
		if hasPendingBatchNode(ch) {
			return true
		}
	}
	return false
}

func (f *FS) canTrashLocked(n *Node) bool {
	return f.opts.TrashEnabled && n != nil && n.TrashedAt == 0 && !hasPendingBatchNode(n)
}

// moveToTrashLocked places node into the recycle bin under a unique name. Pure metadata
// operation: the Telegram messages stay untouched, so restore is free of re-upload.
func (f *FS) moveToTrashLocked(node *Node, preferredName string) {
	now := time.Now().UTC()
	td := f.ensureDirLocked(f.trashPath())
	name := preferredName
	for i := 1; ; i++ {
		if _, exists := td.Children[name]; !exists {
			break
		}
		name = preferredName + " (" + strconv.Itoa(i) + ")"
	}
	node.Name = name
	node.TrashedAt = now.Unix()
	td.Children[name] = node
	td.ModTime = now
	log.Printf("[trash] moved to /%s/%s", f.opts.TrashDir, name)
}

// overwriteTargetLocked handles the node a write/rename/copy is about to replace:
// it goes to the trash when possible, otherwise its parts are returned for deletion.
func (f *FS) overwriteTargetLocked(parent *Node, base string) (oldParts []tgstore.UploadedPart) {
	prev, exists := parent.Children[base]
	if !exists {
		return nil
	}
	if f.canTrashLocked(prev) {
		f.moveToTrashLocked(prev, base)
		return nil
	}
	collectParts(prev, &oldParts)
	return oldParts
}

// nodeSize returns the total plaintext size of a file or directory tree.
func nodeSize(n *Node) int64 {
	if !n.IsDir {
		return n.Size
	}
	var total int64
	for _, ch := range n.Children {
		total += nodeSize(ch)
	}
	return total
}

// sweepTrashLocked purges entries older than TrashMaxAgeDays and, when the total trash
// size exceeds TrashMaxSizeMB, the oldest ones until it fits again.
func (f *FS) sweepTrashLocked() (deleteMsgIDs, compactBatchIDs []int) {
	if !f.opts.TrashEnabled {
		return nil, nil
	}
	td, ok := f.lookupLocked(f.trashPath())
	if !ok || !td.IsDir {
		return nil, nil
	}

	entries := make([]*Node, 0, len(td.Children))
	var total int64
	for _, ch := range td.Children {
		entries = append(entries, ch)
		total += nodeSize(ch)
	}
	sort.Slice(entries, func(i, j int) bool { return entries[i].TrashedAt < entries[j].TrashedAt })

	now := time.Now().UTC().Unix()
	maxAge := int64(f.opts.TrashMaxAgeDays) * 86400
	maxBytes := int64(f.opts.TrashMaxSizeMB) << 20

	purged := 0
	for _, e := range entries {
		expired := maxAge > 0 && e.TrashedAt > 0 && now-e.TrashedAt >= maxAge
		overSize := maxBytes > 0 && total > maxBytes
		if !expired && !overSize {
			continue
		}
		var parts []tgstore.UploadedPart
		collectParts(e, &parts)
		var spoolFiles []string
		collectSpoolFiles(e, &spoolFiles)
		for _, sf := range spoolFiles {
			_ = os.Remove(filepath.Join(f.spoolDir, sf))
		}
		total -= nodeSize(e)
		delete(td.Children, e.Name)
		purged++
		d, c := f.markPartsDeletedLocked(parts)
		deleteMsgIDs = append(deleteMsgIDs, d...)
		compactBatchIDs = append(compactBatchIDs, c...)
	}
	if purged > 0 {
		td.ModTime = time.Now().UTC()
		log.Printf("[trash] purged %d expired/oversized entr(y/ies)", purged)
	}
	return deleteMsgIDs, compactBatchIDs
}

// SweepTrash runs one recycle-bin cleanup cycle (age limit, size cap).
func (f *FS) SweepTrash(ctx context.Context) {
	f.mu.Lock()
	del, comp := f.sweepTrashLocked()
	if len(del) > 0 || len(comp) > 0 {
		_ = f.saveLocked(true)
	}
	f.mu.Unlock()

	f.safeDeleteMessages(ctx, del)
	if len(comp) > 0 {
		f.scheduleCompaction(comp)
	}
}

// StartTrashSweeper purges the recycle bin at startup and then periodically until ctx ends.
func (f *FS) StartTrashSweeper(ctx context.Context) {
	if !f.opts.TrashEnabled {
		return
	}
	go func() {
		f.SweepTrash(ctx)
		ticker := time.NewTicker(trashSweepInterval)
		defer ticker.Stop()
		for {
			select {
			case <-ctx.Done():
				return
			case <-ticker.C:
				f.SweepTrash(ctx)
			}
		}
	}()
}

// trashBytesLocked returns the total size currently held in the recycle bin.
func (f *FS) trashBytesLocked() int64 {
	if !f.opts.TrashEnabled {
		return 0
	}
	td, ok := f.lookupLocked(f.trashPath())
	if !ok {
		return 0
	}
	return nodeSize(td)
}
