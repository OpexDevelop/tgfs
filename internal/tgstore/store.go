package tgstore

import (
	"bufio"
	"container/list"
	"context"
	"errors"
	"fmt"
	"io"
	"log"
	"net"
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
	BotsAlive      int         `json:"bots_alive"`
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

func isTransientNetErr(err error) bool {
	if err == nil {
		return false
	}
	if errors.Is(err, io.EOF) || errors.Is(err, io.ErrUnexpectedEOF) {
		return true
	}
	var ne net.Error
	if errors.As(err, &ne) {
		return true
	}
	if rpcErr, ok := tgerr.As(err); ok {
		if rpcErr.Code >= 500 || rpcErr.Code == -503 ||
			strings.Contains(rpcErr.Type, "TIMEOUT") ||
			strings.Contains(rpcErr.Type, "RPC_CALL_FAIL") ||
			strings.Contains(rpcErr.Type, "WORKER_BUSY") ||
			strings.Contains(rpcErr.Type, "INTERNAL") {
			return true
		}
		return false
	}
	msg := strings.ToLower(err.Error())
	for _, sub := range []string{
		"connection reset",
		"broken pipe",
		"closed network connection",
		"i/o timeout",
		"acquire connection",
		"engine was closed",
		"pool closed",
		"eof",
		"timeout",
		"temporary failure",
	} {
		if strings.Contains(msg, sub) {
			return true
		}
	}
	return false
}

func (m floodWaitMiddleware) Handle(next tg.Invoker) telegram.InvokeFunc {
	return func(ctx context.Context, input bin.Encoder, output bin.Decoder) error {
		var lastErr error
		netRetries := 0
		for attempt := 0; attempt < 30; attempt++ {
			err := next.Invoke(ctx, input, output)
			if err == nil {
				return nil
			}
			lastErr = err
			if ctx.Err() != nil {
				return ctx.Err()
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
			// Retry transient network drops / internal RPC timeouts (when caller ctx is still alive).
			if (errors.Is(err, context.DeadlineExceeded) || isTransientNetErr(err)) && netRetries < 12 {
				netRetries++
				wait := time.Duration(1<<min(netRetries-1, 4)) * time.Second
				if wait > 15*time.Second {
					wait = 15 * time.Second
				}
				log.Printf("[tgstore] bot#%d transient error (%v) -> retry %d/12 in %v", m.worker.index, err, netRetries, wait)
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
	el := c.ll.PushFront(&docEntry{key: k, doc: doc})
	c.items[k] = el
	for c.ll.Len() > c.maxSize {
		oldest := c.ll.Back()
		if oldest == nil {
			break
		}
		c.ll.Remove(oldest)
		delete(c.items, oldest.Value.(*docEntry).key)
	}
}

func (c *docLRU) delete(k docKey) {
	if el, ok := c.items[k]; ok {
		c.ll.Remove(el)
		delete(c.items, k)
	}
}

func (c *docLRU) deleteMsg(msgID int) {
	for k, el := range c.items {
		if k.msgID == msgID {
			c.ll.Remove(el)
			delete(c.items, k)
		}
	}
}

func (c *docLRU) len() int {
	return c.ll.Len()
}

type inflightBlock struct {
	done chan struct{}
	data []byte
	err  error
}

type inflightDoc struct {
	done chan struct{}
	doc  *tg.Document
	err  error
}

// botWorker represents one MTProto bot connection in the Store pool.
func parseBotID(token string) int64 {
	if idx := strings.IndexByte(token, ':'); idx > 0 {
		if id, err := strconv.ParseInt(token[:idx], 10, 64); err == nil {
			return id
		}
	}
	return 0
}

type botWorker struct {
	index         int
	botID         int64
	botToken      string
	sessionPath   string
	uploadThreads int

	alive atomic.Bool

	client *telegram.Client
	api    *tg.Client
	peer   *tg.InputPeerChannel
	ch     *tg.InputChannel

	coolMu        sync.Mutex
	cooldownUntil time.Time

	sendMu   sync.Mutex
	lastSend time.Time
}

func (b *botWorker) setCooldown(d time.Duration) {
	until := time.Now().Add(d)
	b.coolMu.Lock()
	if until.After(b.cooldownUntil) {
		b.cooldownUntil = until
	}
	b.coolMu.Unlock()
}

func (b *botWorker) cooldownRemaining() time.Duration {
	b.coolMu.Lock()
	defer b.coolMu.Unlock()
	if time.Now().Before(b.cooldownUntil) {
		return time.Until(b.cooldownUntil)
	}
	return 0
}

// paceSend ensures gentle spacing between sendMedia calls on the same bot.
func (b *botWorker) paceSend(ctx context.Context) error {
	b.sendMu.Lock()
	defer b.sendMu.Unlock()

	if !b.lastSend.IsZero() {
		wait := minSendInterval - time.Since(b.lastSend)
		if wait > 0 {
			timer := time.NewTimer(wait)
			select {
			case <-timer.C:
			case <-ctx.Done():
				timer.Stop()
				return ctx.Err()
			}
		}
	}
	b.lastSend = time.Now()
	return nil
}

func (b *botWorker) uploadSingleStream(ctx context.Context, r io.Reader, expectedSize int64, fileName, caption string) (UploadedPart, error) {
	u := b.client.Uploader().
		WithPartSize(uploadPartSize).
		WithThreads(b.uploadThreads)

	inputFile, err := u.Upload(ctx, uploader.NewUpload(fileName, r, expectedSize))
	if err != nil {
		return UploadedPart{}, fmt.Errorf("mtproto upload %s: %w", fileName, err)
	}

	if err := b.paceSend(ctx); err != nil {
		return UploadedPart{}, err
	}

	var captionOpt []message.StyledTextOption
	if caption != "" {
		captionOpt = append(captionOpt, styling.Plain(caption))
	}
	doc := message.UploadedDocument(inputFile, captionOpt...).
		Filename(fileName).
		MIME("application/octet-stream").
		ForceFile(true)

	sender := message.NewSender(b.api)
	var updates tg.UpdatesClass
	for attempt := 0; attempt < 5; attempt++ {
		updates, err = sender.To(b.peer).Media(ctx, doc)
		if err == nil {
			break
		}
		if ctx.Err() != nil || !isTransientNetErr(err) {
			break
		}
		wait := time.Duration(attempt+1) * 2 * time.Second
		log.Printf("[tgstore] bot#%d sendMedia %s retry %d/5 in %v: %v", b.index, fileName, attempt+1, wait, err)
		select {
		case <-time.After(wait):
		case <-ctx.Done():
			return UploadedPart{}, ctx.Err()
		}
	}
	if err != nil {
		return UploadedPart{}, fmt.Errorf("send document %s: %w", fileName, err)
	}

	msgID := extractMessageID(updates)
	if msgID == 0 {
		return UploadedPart{}, fmt.Errorf("could not extract message id for %s", fileName)
	}

	return UploadedPart{MessageID: msgID, Size: expectedSize, BotID: b.botID}, nil
}

// Store manages a pool of one or more gotd/td bot clients bound to a single Telegram channel/supergroup.
type Store struct {
	apiID         int
	apiHash       string
	botTokens     []string
	channelID     int64
	dataDir       string
	uploadThreads int

	runCtx      context.Context
	isBroadcast atomic.Bool
	workersMu   sync.RWMutex
	workers     []*botWorker
	rr          atomic.Uint64

	ownerMu  sync.RWMutex
	msgOwner map[int]int64

	docMu       sync.Mutex
	docCache    *docLRU
	docInflight map[docKey]*inflightDoc
	docMiss     map[docKey]struct{}

	blockCache    *blockLRU
	blockMu       sync.Mutex
	blockInflight map[blockKey]*inflightBlock

	// lastServed tracks the last 512 KiB block served per message to keep
	// read-ahead prefetch sequential-only (random-access seeks do not pollute the LRU).
	lastServedMu sync.Mutex
	lastServed   map[int]int64
}

// New creates a new multi-bot Store instance (call Run to connect all bots and execute your workload).
func New(apiID int, apiHash string, botTokens []string, channelID int64, dataDir string, uploadThreads, readCacheMB int) *Store {
	if uploadThreads <= 0 {
		uploadThreads = 4
	}
	if readCacheMB <= 0 {
		readCacheMB = defaultReadCacheMB
	}
	// Each block is 512 KiB -> 2 blocks per MiB.
	blockEntries := readCacheMB * 2
	return &Store{
		apiID:         apiID,
		apiHash:       apiHash,
		botTokens:     botTokens,
		channelID:     channelID,
		dataDir:       dataDir,
		uploadThreads: uploadThreads,
		msgOwner:      make(map[int]int64),
		docCache:      newDocLRU(maxDocCacheEntries),
		docInflight:   make(map[docKey]*inflightDoc),
		docMiss:       make(map[docKey]struct{}),
		blockCache:    newBlockLRU(blockEntries),
		blockInflight: make(map[blockKey]*inflightBlock),
		lastServed:    make(map[int]int64),
	}
}

// noteServed records that block `aligned` of msgID was just served and reports whether
// this read is a sequential continuation of the previous one (enables read-ahead prefetch).
func (s *Store) noteServed(msgID int, aligned int64) bool {
	s.lastServedMu.Lock()
	defer s.lastServedMu.Unlock()
	if len(s.lastServed) > 8192 {
		s.lastServed = make(map[int]int64)
	}
	prev, ok := s.lastServed[msgID]
	s.lastServed[msgID] = aligned
	return ok && aligned == prev+downloadChunkSize
}

// BotCount returns the number of currently alive bots in the pool.
func (s *Store) BotCount() int {
	s.workersMu.RLock()
	defer s.workersMu.RUnlock()
	n := 0
	for _, w := range s.workers {
		if w.alive.Load() {
			n++
		}
	}
	return n
}

// Stats returns pool and cache metrics for /healthz.
func (s *Store) Stats() StoreStats {
	s.workersMu.RLock()
	bots := make([]BotStatus, 0, len(s.workers))
	alive := 0
	for _, w := range s.workers {
		isAlive := w.alive.Load()
		if isAlive {
			alive++
		}
		bots = append(bots, BotStatus{
			Index:       w.index,
			Alive:       isAlive,
			CooldownSec: w.cooldownRemaining().Seconds(),
		})
	}
	total := len(s.workers)
	s.workersMu.RUnlock()

	bcItems, bcMax := s.blockCache.stats()
	s.docMu.Lock()
	dcItems := s.docCache.len()
	s.docMu.Unlock()

	chType := "supergroup"
	if s.isBroadcast.Load() {
		chType = "channel"
	}
	return StoreStats{
		ChannelType:     chType,
		BotsTotal:       total,
		BotsAlive:       alive,
		BlockCacheItems: bcItems,
		BlockCacheMax:  bcMax,
		DocCacheItems:   dcItems,
		Bots:            bots,
	}
}

// Run starts all configured MTProto bot clients in parallel with watchdog auto-reconnect,
// authenticates them, resolves the target channel, and calls fn(ctx) while the pool is active.
func (s *Store) Run(ctx context.Context, fn func(ctx context.Context) error) error {
	if len(s.botTokens) == 0 {
		return fmt.Errorf("no bot tokens configured")
	}
	if err := os.MkdirAll(s.dataDir, 0o700); err != nil {
		return fmt.Errorf("create data dir: %w", err)
	}

	poolCtx, cancelPool := context.WithCancel(ctx)
	defer cancelPool()
	s.runCtx = poolCtx

	type initResult struct {
		idx int
		err error
	}

	readyCh := make(chan initResult, len(s.botTokens))
	var wg sync.WaitGroup

	s.workersMu.Lock()
	s.workers = make([]*botWorker, len(s.botTokens))
	s.workersMu.Unlock()

	for i, token := range s.botTokens {
		idx := i
		tok := token
		sessName := "session.json"
		if idx > 0 {
			sessName = fmt.Sprintf("session_%d.json", idx)
		}
		w := &botWorker{
			index:         idx,
			botID:         parseBotID(tok),
			botToken:      tok,
			sessionPath:   filepath.Join(s.dataDir, sessName),
			uploadThreads: s.uploadThreads,
		}
		s.workersMu.Lock()
		s.workers[idx] = w
		s.workersMu.Unlock()

		wg.Add(1)
		go func() {
			defer wg.Done()
			s.runWorkerWatchdog(poolCtx, w, func(readyErr error) {
				readyCh <- initResult{idx: idx, err: readyErr}
			})
		}()
	}

	// Wait for all bots' initial connect attempt.
	aliveCount := 0
	var firstErr error
	for i := 0; i < len(s.botTokens); i++ {
		res := <-readyCh
		if res.err != nil {
			log.Printf("[tgstore] bot#%d initial connect failed: %v (watchdog will retry)", res.idx, res.err)
			if firstErr == nil {
				firstErr = res.err
			}
			continue
		}
		aliveCount++
	}

	if aliveCount == 0 {
		cancelPool()
		wg.Wait()
		if firstErr != nil {
			return firstErr
		}
		return fmt.Errorf("no bots could connect")
	}

	_, bcMax := s.blockCache.stats()
	modeDesc := "supergroup (per-bot owner routing)"
	if s.isBroadcast.Load() {
		modeDesc = "channel (shared parallel reads across all bots)"
	}
	log.Printf("[tgstore] pool ready: %d/%d bot(s) alive for channel_id=%d [%s] (upload_pool=%d/bot, file_pool=4/bot, read_cache=%d MiB)",
		aliveCount, len(s.botTokens), s.channelID, modeDesc, s.uploadThreads, bcMax/2)

	fnErr := fn(poolCtx)
	cancelPool()
	wg.Wait()
	return fnErr
}

// runWorkerWatchdog runs a bot worker and restarts it with exponential backoff if client.Run exits unexpectedly,
// marking it unavailable in the pool while disconnected.
func (s *Store) runWorkerWatchdog(ctx context.Context, w *botWorker, onFirstResult func(error)) {
	var signaled atomic.Bool
	signalOnce := func(err error) {
		if signaled.CompareAndSwap(false, true) {
			onFirstResult(err)
		}
	}

	backoff := 2 * time.Second
	const maxBackoff = 60 * time.Second

	for {
		if ctx.Err() != nil {
			signalOnce(ctx.Err())
			return
		}

		err := s.runWorkerOnce(ctx, w, func(readyErr error) {
			if readyErr == nil {
				backoff = 2 * time.Second
			}
			signalOnce(readyErr)
		})
		w.alive.Store(false)

		if ctx.Err() != nil {
			return
		}

		log.Printf("[tgstore] bot#%d disconnected (%v); removed from pool, reconnecting in %v", w.index, err, backoff)
		timer := time.NewTimer(backoff)
		select {
		case <-timer.C:
		case <-ctx.Done():
			timer.Stop()
			return
		}
		backoff *= 2
		if backoff > maxBackoff {
			backoff = maxBackoff
		}
	}
}

func (s *Store) runWorkerOnce(ctx context.Context, w *botWorker, onReady func(error)) error {
	storage := &session.FileStorage{Path: w.sessionPath}
	opts := telegram.Options{
		SessionStorage: storage,
		UploadPoolSize: int64(w.uploadThreads),
		FilePoolSize:   4,
		Middlewares:    []telegram.Middleware{floodWaitMiddleware{worker: w}},
	}
	client := telegram.NewClient(s.apiID, s.apiHash, opts)

	var signaled atomic.Bool
	signalOnce := func(err error) {
		if signaled.CompareAndSwap(false, true) {
			onReady(err)
		}
	}

	err := client.Run(ctx, func(ctx context.Context) error {
		status, err := client.Auth().Status(ctx)
		if err != nil {
			signalOnce(fmt.Errorf("auth status: %w", err))
			return err
		}
		if !status.Authorized {
			if _, err := client.Auth().Bot(ctx, w.botToken); err != nil {
				signalOnce(fmt.Errorf("bot login: %w", err))
				return err
			}
			log.Printf("[tgstore] bot#%d authenticated via MTProto", w.index)
		} else {
			log.Printf("[tgstore] bot#%d restored MTProto session from %s", w.index, filepath.Base(w.sessionPath))
		}

		api := client.API()
		ch, peer, broadcast, err := s.resolveChannelWithAPI(ctx, api)
		if err != nil {
			signalOnce(fmt.Errorf("resolve channel %d: %w", s.channelID, err))
			return err
		}
		s.isBroadcast.Store(broadcast)

		s.workersMu.Lock()
		w.client = client
		w.api = api
		w.ch = ch
		w.peer = peer
		w.alive.Store(true)
		s.workersMu.Unlock()

		signalOnce(nil)
		<-ctx.Done()
		return ctx.Err()
	})
	signalOnce(err)
	return err
}

func (s *Store) resolveChannelWithAPI(ctx context.Context, api *tg.Client) (*tg.InputChannel, *tg.InputPeerChannel, bool, error) {
	res, err := api.ChannelsGetChannels(ctx, []tg.InputChannelClass{
		&tg.InputChannel{ChannelID: s.channelID, AccessHash: 0},
	})
	if err != nil {
		return nil, nil, false, err
	}
	for _, c := range res.GetChats() {
		ch, ok := c.(*tg.Channel)
		if !ok {
			continue
		}
		if ch.ID == s.channelID {
			return &tg.InputChannel{
				ChannelID:  ch.ID,
				AccessHash: ch.AccessHash,
			}, &tg.InputPeerChannel{
				ChannelID:  ch.ID,
				AccessHash: ch.AccessHash,
			}, ch.Broadcast, nil
		}
	}
	return nil, nil, false, fmt.Errorf("channel %d not returned by Telegram", s.channelID)
}

// IsBroadcast reports true when the storage target is a broadcast channel (all admin bots share visibility)
// and false when it is a supergroup/chat (each bot can only read messages it uploaded itself).
func (s *Store) IsBroadcast() bool {
	return s.isBroadcast.Load()
}

// SetMessageOwner records which bot uploaded msgID so supergroup reads route directly with 0 wasted RPCs.
func (s *Store) SetMessageOwner(msgID int, botID int64) {
	if msgID <= 0 || botID <= 0 {
		return
	}
	s.ownerMu.Lock()
	if s.msgOwner == nil {
		s.msgOwner = make(map[int]int64)
	}
	s.msgOwner[msgID] = botID
	s.ownerMu.Unlock()
}

// SeedMessageOwners pre-populates msgID -> botID mappings from persisted metadata.json.
func (s *Store) SeedMessageOwners(owners map[int]int64) {
	if len(owners) == 0 {
		return
	}
	s.ownerMu.Lock()
	if s.msgOwner == nil {
		s.msgOwner = make(map[int]int64, len(owners))
	}
	for msgID, botID := range owners {
		if msgID > 0 && botID > 0 {
			s.msgOwner[msgID] = botID
		}
	}
	s.ownerMu.Unlock()
}

func (s *Store) getMessageOwner(msgID int) int64 {
	s.ownerMu.RLock()
	id := s.msgOwner[msgID]
	s.ownerMu.RUnlock()
	return id
}

// pickBot selects the next alive bot using round-robin, skipping bots in FLOOD_WAIT cooldown.
func (s *Store) pickBot() (*botWorker, error) {
	s.workersMu.RLock()
	defer s.workersMu.RUnlock()

	n := len(s.workers)
	if n == 0 {
		return nil, fmt.Errorf("no bots configured")
	}

	start := int(s.rr.Add(1)-1) % n
	var best *botWorker
	var bestWait time.Duration

	for i := 0; i < n; i++ {
		w := s.workers[(start+i)%n]
		if !w.alive.Load() {
			continue
		}
		rem := w.cooldownRemaining()
		if rem == 0 {
			return w, nil
		}
		if best == nil || rem < bestWait {
			best = w
			bestWait = rem
		}
	}
	if best == nil {
		return nil, fmt.Errorf("all bots are currently disconnected")
	}
	return best, nil
}

// SendText sends a plain text message to the target channel and returns its message ID.
func (s *Store) SendText(ctx context.Context, text string) (int, error) {
	w, err := s.pickBot()
	if err != nil {
		return 0, err
	}
	sender := message.NewSender(w.api)
	updates, err := sender.To(w.peer).Text(ctx, text)
	if err != nil {
		return 0, err
	}
	return extractMessageID(updates), nil
}

type countingReader struct {
	r io.Reader
	n int64
}

func (c *countingReader) Read(p []byte) (int, error) {
	n, err := c.r.Read(p)
	c.n += int64(n)
	return n, err
}

// UploadStream streams data directly from r into Telegram without buffering to disk.
// totalSize may be >= 0 when known (e.g. from HTTP Content-Length) or -1 when unknown.
func (s *Store) UploadStream(ctx context.Context, r io.Reader, totalSize int64, remoteName, caption string) ([]UploadedPart, int64, error) {
	if totalSize == 0 {
		_, _ = io.Copy(io.Discard, r)
		return nil, 0, nil
	}

	br := bufio.NewReaderSize(r, uploadPartSize)

	if _, err := br.Peek(1); err == io.EOF {
		return nil, 0, nil
	} else if err != nil {
		return nil, 0, err
	}

	var parts []UploadedPart
	var totalRead int64
	partIdx := 0

	cleanup := func() {
		if len(parts) == 0 {
			return
		}
		ids := make([]int, 0, len(parts))
		for _, p := range parts {
			ids = append(ids, p.MessageID)
		}
		dctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
		defer cancel()
		_ = s.DeleteMessages(dctx, ids)
	}

	for {
		var partExpected int64 = -1
		if totalSize >= 0 {
			rem := totalSize - totalRead
			if rem <= 0 {
				break
			}
			if rem > MaxPartBytes {
				partExpected = MaxPartBytes
			} else {
				partExpected = rem
			}
		} else {
			if _, err := br.Peek(1); err == io.EOF {
				break
			} else if err != nil {
				cleanup()
				return nil, totalRead, err
			}
		}

		// When a file is expected to span multiple messages, name every part consistently
		// (part001, part002, ...) instead of leaving the first part under the plain name.
		multiPart := totalSize > MaxPartBytes
		partName := remoteName
		partCaption := caption
		if multiPart || partIdx > 0 {
			partName = fmt.Sprintf("%s.part%03d", remoteName, partIdx+1)
			partCaption = fmt.Sprintf("%s [part %d]", caption, partIdx+1)
		}

		limited := io.LimitReader(br, MaxPartBytes)
		cr := &countingReader{r: limited}

		w, err := s.pickBot()
		if err != nil {
			cleanup()
			return nil, totalRead, err
		}
		part, err := w.uploadSingleStream(ctx, cr, partExpected, partName, partCaption)
		if err != nil {
			cleanup()
			return nil, totalRead, fmt.Errorf("upload part %d: %w", partIdx+1, err)
		}
		part.Size = cr.n
		s.SetMessageOwner(part.MessageID, part.BotID)
		totalRead += cr.n
		parts = append(parts, part)
		partIdx++

		if totalSize >= 0 && totalRead >= totalSize {
			break
		}
		if cr.n < MaxPartBytes {
			break
		}
	}

	return parts, totalRead, nil
}

// UploadBytes uploads an in-memory byte slice as a document message (used for metadata backup).
func (s *Store) UploadBytes(ctx context.Context, data []byte, fileName, caption string) (int, error) {
	w, err := s.pickBot()
	if err != nil {
		return 0, err
	}
	u := w.client.Uploader().WithPartSize(uploadPartSize)
	inputFile, err := u.FromBytes(ctx, fileName, data)
	if err != nil {
		return 0, err
	}
	if err := w.paceSend(ctx); err != nil {
		return 0, err
	}
	var captionOpt []message.StyledTextOption
	if caption != "" {
		captionOpt = append(captionOpt, styling.Plain(caption))
	}
	doc := message.UploadedDocument(inputFile, captionOpt...).
		Filename(fileName).
		MIME("application/octet-stream").
		ForceFile(true)
	sender := message.NewSender(w.api)
	updates, err := sender.To(w.peer).Media(ctx, doc)
	if err != nil {
		return 0, err
	}
	msgID := extractMessageID(updates)
	if msgID == 0 {
		return 0, fmt.Errorf("could not extract message id for %s", fileName)
	}
	s.SetMessageOwner(msgID, w.botID)
	return msgID, nil
}

// PinMessage pins a message silently in the storage channel.
func (s *Store) PinMessage(ctx context.Context, msgID int) error {
	w, err := s.pickBot()
	if err != nil {
		return err
	}
	_, err = w.api.MessagesUpdatePinnedMessage(ctx, &tg.MessagesUpdatePinnedMessageRequest{
		Silent: true,
		Peer:   w.peer,
		ID:     msgID,
	})
	return err
}

// GetChannelMetaHint reads the channel's full info (About + PinnedMsgID) so a fresh instance
// without local metadata.json can automatically discover and download the latest metadata snapshot.
func (s *Store) GetChannelMetaHint(ctx context.Context) (aboutMsgID int, pinnedMsgID int, about string, err error) {
	w, err := s.pickBot()
	if err != nil {
		return 0, 0, "", err
	}
	full, err := w.api.ChannelsGetFullChannel(ctx, w.ch)
	if err != nil {
		return 0, 0, "", err
	}
	cf, ok := full.FullChat.(*tg.ChannelFull)
	if !ok {
		return 0, 0, "", fmt.Errorf("unexpected full chat type %T", full.FullChat)
	}
	about = cf.About
	if cf.PinnedMsgID > 0 {
		pinnedMsgID = cf.PinnedMsgID
	}
	if m := metaHintRe.FindStringSubmatch(about); len(m) == 2 {
		if id, perr := strconv.Atoi(m[1]); perr == nil && id > 0 {
			aboutMsgID = id
		}
	}
	return aboutMsgID, pinnedMsgID, about, nil
}

// UpdateChannelMetaHint writes "tgwebdav:meta=<msgID>" into the channel description (preserving any other text)
// and pins the metadata message.
func (s *Store) UpdateChannelMetaHint(ctx context.Context, msgID int) error {
	if err := s.PinMessage(ctx, msgID); err != nil {
		log.Printf("[tgstore] warning: pin metadata msg %d failed: %v", msgID, err)
	}
	_, _, about, err := s.GetChannelMetaHint(ctx)
	if err != nil {
		return err
	}
	marker := fmt.Sprintf("tgwebdav:meta=%d", msgID)
	var newAbout string
	if metaHintRe.MatchString(about) {
		newAbout = metaHintRe.ReplaceAllString(about, marker)
	} else if strings.TrimSpace(about) == "" {
		newAbout = marker
	} else {
		newAbout = strings.TrimSpace(about) + "\n" + marker
	}
	if newAbout == about {
		return nil
	}
	if len(newAbout) > 255 {
		newAbout = marker
	}
	w, err := s.pickBot()
	if err != nil {
		return err
	}
	_, err = w.api.MessagesEditChatAbout(ctx, &tg.MessagesEditChatAboutRequest{
		Peer:  w.peer,
		About: newAbout,
	})
	if err != nil && strings.Contains(err.Error(), "CHAT_NOT_MODIFIED") {
		return nil
	}
	return err
}

// DownloadAll downloads an entire small document (such as metadata snapshot) by message ID.
func (s *Store) DownloadAll(ctx context.Context, msgID int) ([]byte, error) {
	doc, err := s.getDocument(ctx, msgID)
	if err != nil {
		return nil, err
	}
	if doc.Size == 0 {
		return nil, nil
	}
	return s.ReadRangeNoCache(ctx, msgID, 0, doc.Size)
}

// DeleteMessages deletes one or more messages from the storage channel.
func (s *Store) DeleteMessages(ctx context.Context, ids []int) error {
	if len(ids) == 0 {
		return nil
	}
	s.ownerMu.Lock()
	for _, id := range ids {
		delete(s.msgOwner, id)
	}
	s.ownerMu.Unlock()

	s.docMu.Lock()
	for _, id := range ids {
		s.docCache.deleteMsg(id)
		for k := range s.docMiss {
			if k.msgID == id {
				delete(s.docMiss, k)
			}
		}
		s.blockCache.deleteMsg(id)
	}
	s.docMu.Unlock()

	w, err := s.pickBot()
	if err != nil {
		return err
	}
	_, err = w.api.ChannelsDeleteMessages(ctx, &tg.ChannelsDeleteMessagesRequest{
		Channel: w.ch,
		ID:      ids,
	})
	return err
}

// aliveWorkersRotated returns all alive workers in round-robin order,
// placing non-cooled-down workers before cooled-down ones.
func (s *Store) aliveWorkersRotated() ([]*botWorker, error) {
	s.workersMu.RLock()
	defer s.workersMu.RUnlock()

	n := len(s.workers)
	if n == 0 {
		return nil, fmt.Errorf("telegram bot pool is not initialized")
	}
	start := int(s.rr.Add(1)-1) % n
	var ready []*botWorker
	var cooling []*botWorker
	for i := 0; i < n; i++ {
		w := s.workers[(start+i)%n]
		if w == nil || !w.alive.Load() {
			continue
		}
		if w.cooldownRemaining() == 0 {
			ready = append(ready, w)
		} else {
			cooling = append(cooling, w)
		}
	}
	out := append(ready, cooling...)
	if len(out) == 0 {
		return nil, fmt.Errorf("no connected telegram bots available (reconnecting)")
	}
	return out, nil
}

// getDocument returns document metadata using any alive bot (with automatic fallback across bots).
// Note: each bot has its own FileReference, so downloads always fetch via getDocumentForBot(w, msgID).
func (s *Store) isDocMissingForBot(botIdx, msgID int) bool {
	s.docMu.Lock()
	_, miss := s.docMiss[docKey{botIdx: botIdx, msgID: msgID}]
	s.docMu.Unlock()
	return miss
}

func (s *Store) markDocMissingForBot(botIdx, msgID int) {
	s.docMu.Lock()
	if len(s.docMiss) > maxDocCacheEntries {
		clear(s.docMiss)
	}
	s.docMiss[docKey{botIdx: botIdx, msgID: msgID}] = struct{}{}
	s.docMu.Unlock()
}

var errMsgNotVisible = errors.New("message not visible to bot")

// workersForMsg returns the optimal ordered list of alive workers to read msgID:
//   - Broadcast channel (isBroadcast=true): round-robin across all alive bots (parallel reads).
//   - Supergroup/chat (isBroadcast=false): routes directly to the uploading owner bot (0 wasted RPCs);
//     only probes other bots if owner is not yet known (e.g. legacy files uploaded before bot_id tracking).
//
// If the known owner bot is currently offline or removed from config, falls back to probing
// the remaining alive bots instead of failing the read outright.
func (s *Store) workersForMsg(msgID int) ([]*botWorker, error) {
	workers, err := s.aliveWorkersRotated()
	if err != nil {
		return nil, err
	}
	if s.isBroadcast.Load() || len(workers) <= 1 {
		return workers, nil
	}
	if ownerID := s.getMessageOwner(msgID); ownerID > 0 {
		for _, w := range workers {
			if w.botID == ownerID {
				return []*botWorker{w}, nil
			}
		}
		log.Printf("[tgstore] owner bot (id=%d) for message %d is offline; falling back to probing %d alive bot(s)",
			ownerID, msgID, len(workers))
		return workers, nil
	}
	return workers, nil
}

func (s *Store) getDocument(ctx context.Context, msgID int) (*tg.Document, error) {
	workers, err := s.workersForMsg(msgID)
	if err != nil {
		return nil, err
	}
	var lastErr error
	for _, w := range workers {
		if len(workers) > 1 && s.isDocMissingForBot(w.index, msgID) {
			continue
		}
		doc, derr := s.getDocumentForBot(ctx, w, msgID)
		if derr == nil {
			if !s.isBroadcast.Load() && w.botID > 0 {
				s.SetMessageOwner(msgID, w.botID)
			}
			return doc, nil
		}
		if errors.Is(derr, errMsgNotVisible) && len(workers) > 1 {
			s.markDocMissingForBot(w.index, msgID)
		}
		lastErr = derr
		if errors.Is(derr, context.Canceled) || errors.Is(derr, context.DeadlineExceeded) {
			return nil, derr
		}
	}
	if lastErr == nil {
		return nil, fmt.Errorf("message %d not found in channel", msgID)
	}
	return nil, lastErr
}

// getDocumentForBot returns a tg.Document whose FileReference is bound specifically to worker w.
func (s *Store) getDocumentForBot(ctx context.Context, w *botWorker, msgID int) (*tg.Document, error) {
	key := docKey{botIdx: w.index, msgID: msgID}
	s.docMu.Lock()
	if doc, ok := s.docCache.get(key); ok {
		s.docMu.Unlock()
		return doc, nil
	}
	if inf, ok := s.docInflight[key]; ok {
		s.docMu.Unlock()
		select {
		case <-inf.done:
			return inf.doc, inf.err
		case <-ctx.Done():
			return nil, ctx.Err()
		}
	}
	inf := &inflightDoc{done: make(chan struct{})}
	s.docInflight[key] = inf
	s.docMu.Unlock()

	go func() {
		reqCtx, cancel := context.WithTimeout(s.runCtx, 60*time.Second)
		defer cancel()

		doc, err := s.fetchDocumentForBot(reqCtx, w, msgID)

		s.docMu.Lock()
		if err == nil {
			s.docCache.put(key, doc)
		}
		delete(s.docInflight, key)
		inf.doc = doc
		inf.err = err
		close(inf.done)
		s.docMu.Unlock()
	}()

	select {
	case <-inf.done:
		return inf.doc, inf.err
	case <-ctx.Done():
		return nil, ctx.Err()
	}
}

func (s *Store) fetchDocumentForBot(ctx context.Context, w *botWorker, msgID int) (*tg.Document, error) {
	res, err := w.api.ChannelsGetMessages(ctx, &tg.ChannelsGetMessagesRequest{
		Channel: w.ch,
		ID:      []tg.InputMessageClass{&tg.InputMessageID{ID: msgID}},
	})
	if err != nil {
		return nil, fmt.Errorf("bot#%d get message %d: %w", w.index, msgID, err)
	}

	var msgs []tg.MessageClass
	switch v := res.(type) {
	case *tg.MessagesChannelMessages:
		msgs = v.Messages
	case *tg.MessagesMessages:
		msgs = v.Messages
	case *tg.MessagesMessagesSlice:
		msgs = v.Messages
	default:
		return nil, fmt.Errorf("unexpected messages response type %T", res)
	}

	for _, m := range msgs {
		msg, ok := m.(*tg.Message)
		if !ok || msg.ID != msgID {
			continue
		}
		media, ok := msg.Media.(*tg.MessageMediaDocument)
		if !ok {
			return nil, fmt.Errorf("message %d has no document media", msgID)
		}
		doc, ok := media.Document.(*tg.Document)
		if !ok {
			return nil, fmt.Errorf("message %d document is empty", msgID)
		}
		return doc, nil
	}

	return nil, fmt.Errorf("%w: msg=%d bot#%d", errMsgNotVisible, msgID, w.index)
}

func isFileReferenceError(err error) bool {
	if err == nil {
		return false
	}
	return strings.Contains(err.Error(), "FILE_REFERENCE")
}

// fetchBlock loads a single 512 KiB aligned block from cache, singleflight, or Telegram FileDC.
func (s *Store) fetchBlock(ctx context.Context, msgID int, aligned int64) ([]byte, error) {
	key := blockKey{msgID: msgID, offset: aligned}
	if data, ok := s.blockCache.get(key); ok {
		return data, nil
	}

	s.blockMu.Lock()
	if data, ok := s.blockCache.get(key); ok {
		s.blockMu.Unlock()
		return data, nil
	}
	if inf, ok := s.blockInflight[key]; ok {
		s.blockMu.Unlock()
		select {
		case <-inf.done:
			return inf.data, inf.err
		case <-ctx.Done():
			return nil, ctx.Err()
		}
	}
	inf := &inflightBlock{done: make(chan struct{})}
	s.blockInflight[key] = inf
	s.blockMu.Unlock()

	go func() {
		reqCtx, cancel := context.WithTimeout(s.runCtx, 90*time.Second)
		defer cancel()

		data, err := s.downloadAlignedBlock(reqCtx, msgID, aligned)

		s.blockMu.Lock()
		if err == nil && len(data) > 0 {
			s.blockCache.put(key, data)
		}
		delete(s.blockInflight, key)
		inf.data = data
		inf.err = err
		close(inf.done)
		s.blockMu.Unlock()
	}()

	select {
	case <-inf.done:
		return inf.data, inf.err
	case <-ctx.Done():
		return nil, ctx.Err()
	}
}

// prefetchBlock asynchronously warms the next 512 KiB block in the LRU cache if not already cached or in flight.
func (s *Store) prefetchBlock(docSize int64, msgID int, nextAligned int64) {
	if nextAligned >= docSize || s.runCtx == nil || s.runCtx.Err() != nil {
		return
	}
	key := blockKey{msgID: msgID, offset: nextAligned}
	if s.blockCache.has(key) {
		return
	}
	s.blockMu.Lock()
	if s.blockCache.has(key) {
		s.blockMu.Unlock()
		return
	}
	if _, ok := s.blockInflight[key]; ok {
		s.blockMu.Unlock()
		return
	}
	inf := &inflightBlock{done: make(chan struct{})}
	s.blockInflight[key] = inf
	s.blockMu.Unlock()

	go func() {
		reqCtx, cancel := context.WithTimeout(s.runCtx, 60*time.Second)
		defer cancel()

		data, err := s.downloadAlignedBlock(reqCtx, msgID, nextAligned)

		s.blockMu.Lock()
		if err == nil && len(data) > 0 {
			s.blockCache.put(key, data)
		}
		delete(s.blockInflight, key)
		inf.data = data
		inf.err = err
		close(inf.done)
		s.blockMu.Unlock()
	}()
}

// downloadAlignedBlock picks an alive bot, resolves THAT bot's own FileReference for msgID,
// and downloads the 512 KiB aligned block via that same bot's FileDC pool.
// If a bot cannot see msgID or fails after refreshing its own FileReference, falls back to other alive bots.
func (s *Store) downloadAlignedBlock(ctx context.Context, msgID int, aligned int64) ([]byte, error) {
	workers, err := s.workersForMsg(msgID)
	if err != nil {
		return nil, err
	}

	var lastErr error
	for _, w := range workers {
		if len(workers) > 1 && s.isDocMissingForBot(w.index, msgID) {
			continue
		}
		data, berr := s.downloadAlignedBlockWithBot(ctx, w, msgID, aligned)
		if berr == nil {
			if !s.isBroadcast.Load() && w.botID > 0 {
				s.SetMessageOwner(msgID, w.botID)
			}
			return data, nil
		}
		if errors.Is(berr, errMsgNotVisible) && len(workers) > 1 {
			s.markDocMissingForBot(w.index, msgID)
		}
		lastErr = berr
		if errors.Is(berr, context.Canceled) || errors.Is(berr, context.DeadlineExceeded) {
			return nil, berr
		}
	}
	if lastErr == nil {
		return nil, fmt.Errorf("message %d not found in channel", msgID)
	}
	return nil, lastErr
}

func (s *Store) downloadAlignedBlockWithBot(ctx context.Context, w *botWorker, msgID int, aligned int64) ([]byte, error) {
	curDoc, err := s.getDocumentForBot(ctx, w, msgID)
	if err != nil {
		return nil, err
	}

	for attempt := 0; attempt < 2; attempt++ {
		dcInvoker, err := w.client.FileDC(ctx, curDoc.DCID)
		if err != nil {
			return nil, fmt.Errorf("bot#%d fileDC(%d): %w", w.index, curDoc.DCID, err)
		}
		fileAPI := tg.NewClient(dcInvoker)
		loc := &tg.InputDocumentFileLocation{
			ID:            curDoc.ID,
			AccessHash:    curDoc.AccessHash,
			FileReference: curDoc.FileReference,
		}
		res, callErr := fileAPI.UploadGetFile(ctx, &tg.UploadGetFileRequest{
			Location: loc,
			Offset:   aligned,
			Limit:    downloadChunkSize,
		})
		if callErr == nil {
			uf, ok := res.(*tg.UploadFile)
			if !ok {
				return nil, fmt.Errorf("unexpected upload.getFile result type %T", res)
			}
			return uf.Bytes, nil
		}
		if isFileReferenceError(callErr) && attempt == 0 {
			s.docMu.Lock()
			s.docCache.delete(docKey{botIdx: w.index, msgID: msgID})
			s.docMu.Unlock()
			refreshed, rerr := s.getDocumentForBot(ctx, w, msgID)
			if rerr != nil {
				return nil, callErr
			}
			curDoc = refreshed
			continue
		}
		if !errors.Is(callErr, context.Canceled) {
			log.Printf("[tgstore] ERROR upload.getFile bot#%d msg=%d dc=%d offset=%d: %v", w.index, msgID, curDoc.DCID, aligned, callErr)
		}
		return nil, fmt.Errorf("upload.getFile bot#%d msg=%d offset=%d: %w", w.index, msgID, aligned, callErr)
	}
	return nil, fmt.Errorf("upload.getFile bot#%d msg=%d offset=%d failed after retries", w.index, msgID, aligned)
}

// ReadRange reads length bytes starting at offset from the document stored in msgID.
// Uses strict 512 KiB alignment, a shared LRU cache, singleflight deduplication,
// background read-ahead of the next block, and Telegram's media-only FileDC pools.
func (s *Store) ReadRange(ctx context.Context, msgID int, offset int64, length int64) ([]byte, error) {
	if length <= 0 {
		return nil, nil
	}
	doc, err := s.getDocument(ctx, msgID)
	if err != nil {
		return nil, err
	}
	if offset >= doc.Size {
		return nil, io.EOF
	}
	if offset+length > doc.Size {
		length = doc.Size - offset
	}

	out := make([]byte, 0, length)
	cur := offset
	end := offset + length
	var lastAligned int64 = -1

	// Read-ahead only when this request continues the previous sequential read of the same message,
	// so random-access workloads (media players seeking, rclone bisync) do not flood the LRU
	// with blocks that will never be read.
	sequential := s.noteServed(msgID, (offset/downloadChunkSize)*downloadChunkSize)

	for cur < end {
		aligned := (cur / downloadChunkSize) * downloadChunkSize
		skip := int(cur - aligned)
		lastAligned = aligned

		block, err := s.fetchBlock(ctx, msgID, aligned)
		if err != nil {
			return out, err
		}
		if len(block) == 0 || skip >= len(block) {
			break
		}
		chunk := block[skip:]
		need := int(end - cur)
		if len(chunk) > need {
			chunk = chunk[:need]
		}
		out = append(out, chunk...)
		cur += int64(len(chunk))
	}

	if sequential && lastAligned >= 0 {
		s.prefetchBlock(doc.Size, msgID, lastAligned+downloadChunkSize)
	}

	return out, nil
}

// ReadRangeNoCache reads length bytes starting at offset directly from Telegram FileDC
// bypassing the shared LRU cache (used by background GC compaction so it doesn't evict hot reader blocks).
func (s *Store) ReadRangeNoCache(ctx context.Context, msgID int, offset int64, length int64) ([]byte, error) {
	if length <= 0 {
		return nil, nil
	}
	doc, err := s.getDocument(ctx, msgID)
	if err != nil {
		return nil, err
	}
	if offset >= doc.Size {
		return nil, io.EOF
	}
	if offset+length > doc.Size {
		length = doc.Size - offset
	}

	out := make([]byte, 0, length)
	cur := offset
	end := offset + length

	for cur < end {
		aligned := (cur / downloadChunkSize) * downloadChunkSize
		skip := int(cur - aligned)

		block, err := s.downloadAlignedBlock(ctx, msgID, aligned)
		if err != nil {
			return out, err
		}
		if len(block) == 0 || skip >= len(block) {
			break
		}
		chunk := block[skip:]
		need := int(end - cur)
		if len(chunk) > need {
			chunk = chunk[:need]
		}
		out = append(out, chunk...)
		cur += int64(len(chunk))
	}

	return out, nil
}

const batchStreamQueueCap = 32 * 1024 * 1024 // 32 MiB bounded async queue per active batch

// BatchStream lets callers stream multiple small files sequentially into a single Telegram message
// using MTProto's streaming UploadSaveBigFilePart (FileTotalParts = -1), with a bounded in-memory
// queue so WebDAV PUT Close() returns immediately instead of blocking until slow cellular links drain.
type BatchStream struct {
	store   *Store
	worker  *botWorker
	pw      *io.PipeWriter
	doneCh  chan batchCommitResult
	written atomic.Int64

	qMu       sync.Mutex
	qCond     *sync.Cond
	queue     [][]byte
	queued    int64
	qClosed   bool
	qAbortErr error
	pumpDone  chan struct{}
}

type batchCommitResult struct {
	msgID int
	err   error
}

// StartBatch opens a new streaming batch upload pinned to one alive bot in the pool.
func (s *Store) StartBatch(batchName, caption string) (*BatchStream, error) {
	w, err := s.pickBot()
	if err != nil {
		return nil, err
	}
	pr, pw := io.Pipe()
	bs := &BatchStream{
		store:    s,
		worker:   w,
		pw:       pw,
		doneCh:   make(chan batchCommitResult, 1),
		pumpDone: make(chan struct{}),
	}
	bs.qCond = sync.NewCond(&bs.qMu)

	// Pump queued slices asynchronously into the MTProto upload pipe.
	go func() {
		defer close(bs.pumpDone)
		for {
			bs.qMu.Lock()
			for len(bs.queue) == 0 && !bs.qClosed {
				bs.qCond.Wait()
			}
			if bs.qAbortErr != nil {
				err := bs.qAbortErr
				bs.queue = nil
				bs.queued = 0
				bs.qCond.Broadcast()
				bs.qMu.Unlock()
				_ = pw.CloseWithError(err)
				return
			}
			if len(bs.queue) == 0 && bs.qClosed {
				bs.qMu.Unlock()
				_ = pw.Close()
				return
			}
			chunk := bs.queue[0]
			bs.queue = bs.queue[1:]
			bs.queued -= int64(len(chunk))
			bs.qCond.Broadcast()
			bs.qMu.Unlock()

			if _, werr := pw.Write(chunk); werr != nil {
				bs.qMu.Lock()
				if bs.qAbortErr == nil {
					bs.qAbortErr = werr
				}
				bs.qClosed = true
				bs.queue = nil
				bs.queued = 0
				bs.qCond.Broadcast()
				bs.qMu.Unlock()
				_ = pw.CloseWithError(werr)
				return
			}
		}
	}()

	go func() {
		part, err := w.uploadSingleStream(s.runCtx, pr, -1, batchName, caption)
		if err != nil {
			_ = pr.CloseWithError(err)
			bs.qMu.Lock()
			if bs.qAbortErr == nil {
				bs.qAbortErr = err
			}
			bs.qClosed = true
			bs.qCond.Broadcast()
			bs.qMu.Unlock()
			bs.doneCh <- batchCommitResult{err: err}
			return
		}
		_ = pr.Close()
		bs.doneCh <- batchCommitResult{msgID: part.MessageID}
	}()
	return bs, nil
}

// Write enqueues bytes for asynchronous streaming into Telegram. Blocks only if the
// 32 MiB per-batch buffer is already full, preventing WebDAV client read timeouts on 4G.
func (b *BatchStream) Write(p []byte) (int, error) {
	if len(p) == 0 {
		return 0, nil
	}
	cp := make([]byte, len(p))
	copy(cp, p)

	b.qMu.Lock()
	for b.queued >= batchStreamQueueCap && !b.qClosed {
		b.qCond.Wait()
	}
	if b.qAbortErr != nil {
		err := b.qAbortErr
		b.qMu.Unlock()
		return 0, err
	}
	if b.qClosed {
		b.qMu.Unlock()
		return 0, io.ErrClosedPipe
	}
	b.queue = append(b.queue, cp)
	b.queued += int64(len(cp))
	b.qCond.Signal()
	b.qMu.Unlock()

	b.written.Add(int64(len(p)))
	return len(p), nil
}

// Written returns the total number of bytes appended to this batch so far (safe for concurrent readers).
func (b *BatchStream) Written() int64 {
	return b.written.Load()
}

// BotID returns the numeric Telegram bot ID that owns this batch upload.
func (b *BatchStream) BotID() int64 {
	if b.worker == nil {
		return 0
	}
	return b.worker.botID
}

// Commit finishes the streaming batch, drains all queued bytes to Telegram, sends the single
// document message, and returns its message ID.
func (b *BatchStream) Commit() (int, error) {
	b.qMu.Lock()
	if b.qClosed && b.qAbortErr == nil {
		b.qMu.Unlock()
		return 0, fmt.Errorf("batch already closed")
	}
	b.qClosed = true
	b.qCond.Broadcast()
	b.qMu.Unlock()

	<-b.pumpDone
	res := <-b.doneCh
	if res.err == nil && b.store != nil && b.worker != nil {
		b.store.SetMessageOwner(res.msgID, b.worker.botID)
	}
	return res.msgID, res.err
}

// Abort cancels an uncommitted streaming batch.
func (b *BatchStream) Abort(err error) {
	if err == nil {
		err = context.Canceled
	}
	b.qMu.Lock()
	if b.qClosed && b.qAbortErr != nil {
		b.qMu.Unlock()
		return
	}
	b.qAbortErr = err
	b.qClosed = true
	b.qCond.Broadcast()
	b.qMu.Unlock()

	_ = b.pw.CloseWithError(err)
	<-b.pumpDone
	<-b.doneCh
}

// DocumentInfo describes a document message found in the channel history (used by recovery).
type DocumentInfo struct {
	MsgID    int
	FileName string
	Size    int64
}

// ListRecentDocuments walks the channel history backwards (newest first) and returns up to limit
// document messages, regardless of which bot uploaded them. Used by the -recover tool to find packs.
func (s *Store) ListRecentDocuments(ctx context.Context, limit int) ([]DocumentInfo, error) {
	if limit <= 0 {
		limit = 200
	}
	w, err := s.pickBot()
	if err != nil {
		return nil, err
	}

	var out []DocumentInfo
	offsetID := 0
	for len(out) < limit {
		page := limit - len(out)
		if page > 100 {
			page = 100
		}
		res, err := w.api.MessagesGetHistory(ctx, &tg.MessagesGetHistoryRequest{
			Peer:     w.peer,
			Limit:    page,
			OffsetID: offsetID,
		})
		if err != nil {
			return out, fmt.Errorf("get history: %w", err)
		}

		var msgs []tg.MessageClass
		switch v := res.(type) {
		case *tg.MessagesChannelMessages:
			msgs = v.Messages
		case *tg.MessagesMessages:
			msgs = v.Messages
		case *tg.MessagesMessagesSlice:
			msgs = v.Messages
		default:
			return out, fmt.Errorf("unexpected history response type %T", res)
		}
		if len(msgs) == 0 {
			break
		}

		maxID := 0
		for _, m := range msgs {
			msg, ok := m.(*tg.Message)
			if !ok {
				continue
			}
			if msg.ID > maxID {
			maxID = msg.ID
			}
			media, ok := msg.Media.(*tg.MessageMediaDocument)
			if !ok {
				continue
			}
			doc, ok := media.Document.(*tg.Document)
			if !ok {
				continue
			}
			name := ""
			for _, attr := range doc.Attributes {
				if fn, ok := attr.(*tg.DocumentAttributeFilename); ok {
					name = fn.FileName
					break
				}
			}
			out = append(out, DocumentInfo{MsgID: msg.ID, FileName: name, Size: doc.Size})
		}

		if maxID == 0 || len(msgs) < page {
			break
		}
		offsetID = maxID
	}
	return out, nil
}

func extractMessageID(updates tg.UpdatesClass) int {
	switch u := updates.(type) {
	case *tg.UpdateShortSentMessage:
		return u.ID
	case *tg.Updates:
		for _, upd := range u.Updates {
			if m, ok := upd.(*tg.UpdateNewChannelMessage); ok {
				if msg, ok := m.Message.(*tg.Message); ok {
					return msg.ID
				}
			}
			if m, ok := upd.(*tg.UpdateMessageID); ok {
				return m.ID
			}
		}
	case *tg.UpdatesCombined:
		for _, upd := range u.Updates {
			if m, ok := upd.(*tg.UpdateNewChannelMessage); ok {
				if msg, ok := m.Message.(*tg.Message); ok {
					return msg.ID
				}
			}
			if m, ok := upd.(*tg.UpdateMessageID); ok {
				return m.ID
			}
		}
	}
	return 0
}
