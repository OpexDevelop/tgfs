package tgstore

import (
	"testing"
	"time"

	"github.com/gotd/td/tgerr"
)

func TestExtractFloodWait(t *testing.T) {
	err := tgerr.New(420, "FLOOD_WAIT_12")
	d, ok := extractFloodWait(err)
	if !ok || d != 12*time.Second {
		t.Fatalf("expected 12s flood wait, got ok=%v d=%v", ok, d)
	}

	slow := tgerr.New(420, "SLOWMODE_WAIT_5")
	d, ok = extractFloodWait(slow)
	if !ok || d != 5*time.Second {
		t.Fatalf("expected 5s slowmode wait, got ok=%v d=%v", ok, d)
	}

	other := tgerr.New(400, "CHANNEL_INVALID")
	if _, ok := extractFloodWait(other); ok {
		t.Fatalf("expected non-flood error to return false")
	}
}

func TestBlockLRUEviction(t *testing.T) {
	c := newBlockLRU(4)
	for i := 0; i < 6; i++ {
		c.put(blockKey{msgID: 1, offset: int64(i * 512)}, []byte{byte(i)})
	}
	if _, ok := c.get(blockKey{msgID: 1, offset: 0}); ok {
		t.Fatalf("expected oldest key 0 to be evicted")
	}
	if data, ok := c.get(blockKey{msgID: 1, offset: 5 * 512}); !ok || data[0] != 5 {
		t.Fatalf("expected newest key 5 to remain, got ok=%v data=%v", ok, data)
	}
	c.deleteMsg(1)
	items, _ := c.stats()
	if items != 0 {
		t.Fatalf("expected 0 items after deleteMsg, got %d", items)
	}
}

func TestPickBotSkipsDeadAndCooldown(t *testing.T) {
	w0 := &botWorker{index: 0}
	w0.alive.Store(false) // dead

	w1 := &botWorker{index: 1}
	w1.alive.Store(true)
	w1.setCooldown(10 * time.Second) // in flood wait

	w2 := &botWorker{index: 2}
	w2.alive.Store(true) // healthy

	s := &Store{workers: []*botWorker{w0, w1, w2}}
	for i := 0; i < 5; i++ {
		got, err := s.pickBot()
		if err != nil {
			t.Fatalf("pickBot: %v", err)
		}
		if got.index != 2 {
			t.Fatalf("expected healthy bot#2, got bot#%d", got.index)
		}
	}
}

func TestWorkersForMsgChannelVsSupergroup(t *testing.T) {
	s := New(123, "hash", []string{"11111:AAA", "22222:BBB"}, 999, t.TempDir(), 4, 32)
	w0 := &botWorker{index: 0, botID: parseBotID("11111:AAA")}
	w1 := &botWorker{index: 1, botID: parseBotID("22222:BBB")}
	w0.alive.Store(true)
	w1.alive.Store(true)
	s.workers = []*botWorker{w0, w1}

	s.SetMessageOwner(93, 22222)

	// Supergroup mode (isBroadcast=false): must route directly and ONLY to owner bot 22222 (0 wasted RPCs).
	s.isBroadcast.Store(false)
	for i := 0; i < 4; i++ {
		got, err := s.workersForMsg(93)
		if err != nil {
			t.Fatalf("supergroup workersForMsg: %v", err)
		}
		if len(got) != 1 || got[0].botID != 22222 {
			t.Fatalf("supergroup must route directly to owner bot 22222, got %d workers", len(got))
		}
	}

	// Broadcast channel mode (isBroadcast=true): all bots see all posts -> round-robin across both bots.
	s.isBroadcast.Store(true)
	got, err := s.workersForMsg(93)
	if err != nil {
		t.Fatalf("channel workersForMsg: %v", err)
	}
	if len(got) != 2 {
		t.Fatalf("channel mode must return all 2 alive bots for parallel reads, got %d", len(got))
	}

	// Supergroup, owner bot offline: must fall back to probing the remaining alive
	// bots instead of failing the read outright.
	s.isBroadcast.Store(false)
	w1.alive.Store(false)
	got, err = s.workersForMsg(93)
	if err != nil {
		t.Fatalf("workersForMsg with offline owner: %v", err)
	}
	if len(got) != 1 || got[0].botID != 11111 {
		t.Fatalf("expected fallback to alive bot 11111, got %d workers", len(got))
	}
	w1.alive.Store(true)
}
