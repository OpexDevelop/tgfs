package tgstore

import (
	"bufio"
	"container/list"
	"context"
	"errors"
	"fmt"
	"io"
	"log"
	"os"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/gotd/td/bin"
	"github.com/gotd/td/session"
	"github.com/gotd/td/telegram"
	"github.com/gotd/td/telegram/message"
	"github.com/gotd/td/telegram/message/styling"
	"github.com/gotd/td/telegram/uploader"
	"github.com/gotd/td/tg"
	"github.com/gotd/td/tgerr"
)

const (
	// MaxPartBytes is the maximum size of a single Telegram document part (1950 MiB, safely under 2 GiB).
	MaxPartBytes = 1950 * 1024 * 1024
	// downloadChunkSize is 512 KiB (divides 1 MiB evenly, optimal for MTProto upload.getFile).
	downloadChunkSize = 512 * 1024
	// uploadPartSize is the MTProto upload part size (512 KiB).
	uploadPartSize = 512 * 1024
	// defaultReadCacheMB is the default shared LRU read cache size in MiB.
	defaultReadCacheMB = 32
	// maxDocCacheEntries bounds document metadata cache in RAM.
	maxDocCacheEntries = 4096
	// minSendInterval paces sendMedia calls per bot to reduce Telegram group rate-limit spikes.
	minSendInterval = 1100 * time.Millisecond
)

var metaHintRe = regexp.MustCompile(`tgwebdav:meta=(\d+)`)

// UploadedPart identifies a slice [Offset, Offset+Size) inside a Telegram message document.
// For standalone files, Offset is 0; for batched small files, Offset points to the file inside the batch blob.
type UploadedPart struct {
	MessageID int   `json:"message_id"`
	Offset    int64 `json:"offset,omitempty"`
	Size      int64 `json:"size"`
	BotID     int64 `json:"bot_id,omitempty"`
}

// BotStatus describes runtime health of one bot in the pool.
type BotStatus struct {
	Index       int     `json:"index"`
	Alive       bool    `json:"alive"`
	CooldownSec float64 `json:"cooldown_sec"`
}

// StoreStats reports pool health and cache occupancy for /healthz.
type StoreStats struct {
	ChannelType     string      `json:"channel_type"`
	BotsTotal       int         `json:"bots_total"`
	BotsAlive       int         `json:"bots_alive"`
	BlockCacheItems int         `json:"block_cache_items"`
	BlockCacheMax   int         `json:"block_cache_max"`
	DocCacheItems   int         `json:"doc_cache_items"`
	Bots            []BotStatus `json:"bots"`
}

// floodWaitMiddleware automatically sleeps and retries on Telegram FLOOD_WAIT / SLOWMODE_WAIT errors
// so rate limits only slow down transfers rather than breaking them.
type floodWaitMiddleware struct {
	worker *botWorker
}

func extractFloodWait(err error) (time.Duration, bool) {
	if d, ok := tgerr.AsFloodWait(err); ok {
		return d, true
	}
	if rpcErr, ok := tgerr.As(err); ok {
		if rpcErr.Code == 420 || strings.Contains(rpcErr.Type, "FLOOD_WAIT") || strings.Contains(rpcErr.Type, "SLOWMODE_WAIT") {
			secs := rpcErr.Argument
			if secs <= 0 {
				secs = 3
			}
			return time.Duration(secs) * time.Second, true
		}
	}
	return 0, false
}

func (m floodWaitMiddleware) Handle(next tg.Invoker) telegram.InvokeFunc {
	return func(ctx context.Context, input bin.Encoder, output bin.Decoder) error {
		var lastErr error
		for attempt := 0; attempt < 30; attempt++ {
			err := next.Invoke(ctx, input, output)
			if err == nil {
				return nil
			}
			lastErr = err
			if errors.Is(err, context.Canceled) || errors.Is(err, context.DeadlineExceeded) {
				return err
			}
			if d, ok := extractFloodWait(err); ok {
				wait := d + 500*time.Millisecond
				m.worker.setCooldown(wait)
				log.Printf("[tgstore] bot#%d FLOOD_WAIT %v -> waiting %v (attempt %d/30)", m.worker.index, d, wait, attempt+1)
				timer := time.NewTimer(wait)
				select {
			case <-timer.C:
					continue
			case <-ctx.Done():
					timer.Stop()
					return ctx.Err()
			}
			}
			return err
		}
		return lastErr
	}
}

type blockKey struct {
	msgID  int
	offset int64
}

type blockEntry struct {
	key  blockKey
	data []byte
}

type blockLRU struct {
	mu      sync.Mutex
	maxSize int
	ll      *list.List
	items   map[blockKey]*list.Element
}

func newBlockLRU(maxSize int) *blockLRU {
	if maxSize < 4 {
		maxSize = 4
	}
	return &blockLRU{
		maxSize: maxSize,
		ll:      list.New(),
		items:   make(map[blockKey]*list.Element, maxSize),
	}
}

func (c *blockLRU) get(k blockKey) ([]byte, bool) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if el, ok := c.items[k]; ok {
		c.ll.MoveToFront(el)
		return el.Value.(*blockEntry).data, true
	}
	return nil, false
}

func (c *blockLRU) has(k blockKey) bool {
	c.mu.Lock()
	defer c.mu.Unlock()
	_, ok := c.items[k]
	return ok
}

func (c *blockLRU) put(k blockKey, data []byte) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if el, ok := c.items[k]; ok {
		c.ll.MoveToFront(el)
		el.Value.(*blockEntry).data = data
		return
	}
	el := c.ll.PushFront(&blockEntry{key: k, data: data})
	c.items[k] = el
	for c.ll.Len() > c.maxSize {
		oldest := c.ll.Back()
		if oldest == nil {
			break
		}
		c.ll.Remove(oldest)
		delete(c.items, oldest.Value.(*blockEntry).key)
	}
}

func (c *blockLRU) deleteMsg(msgID int) {
	c.mu.Lock()
	defer c.mu.Unlock()
	for k, el := range c.items {
		if k.msgID == msgID {
			c.ll.Remove(el)
			delete(c.items, k)
		}
	}
}

func (c *blockLRU) stats() (int, int) {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.ll.Len(), c.maxSize
}

type docKey struct {
	botIdx int
	msgID  int
}

type docEntry struct {
	key docKey
	doc *tg.Document
}

type docLRU struct {
	maxSize int
	ll      *list.List
	items   map[docKey]*list.Element
}

func newDocLRU(maxSize int) *docLRU {
	return &docLRU{
		maxSize: maxSize,
		ll:      list.New(),
		items:   make(map[docKey]*list.Element, 128),
	}
}

func (c *docLRU) get(k docKey) (*tg.Document, bool) {
	if el, ok := c.items[k]; ok {
		c.ll.MoveToFront(el)
		return el.Value.(*docEntry).doc, true
	}
	return nil, false
}

func (c *docLRU) put(k docKey, doc *tg.Document) {
	if el, ok := c.items[k]; ok {
		c.ll.MoveToFront(el)
		el.Value.(*docEntry).doc = doc
		return
	}
	el := c.ll.PushFront(&blockEntryless{})
	_ = el
}
