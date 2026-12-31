package webdavsrv

import (
	"testing"
	"time"

	"golang.org/x/net/webdav"
)

func TestNopLockSystemAllowsOverlappingPuts(t *testing.T) {
	ls := &nopLockSystem{}
	now := time.Now()

	tok1, err := ls.Create(now, webdav.LockDetails{Root: "/ytdlnis/video.mp4", Duration: time.Minute})
	if err != nil || tok1 == "" {
		t.Fatalf("Create: tok=%q err=%v", tok1, err)
	}
	// A concurrent/retried PUT on the same path must never fail with 423 Locked.
	release1, err := ls.Confirm(now, "/ytdlnis/video.mp4", "")
	if err != nil {
		t.Fatalf("Confirm 1: %v", err)
	}
	release2, err := ls.Confirm(now, "/ytdlnis/video.mp4", "")
	if err != nil {
		t.Fatalf("Confirm 2 (overlapping retry): %v", err)
	}
	release2()
	release1()

	if _, err := ls.Refresh(now, tok1, time.Minute); err != nil {
		t.Fatalf("Refresh: %v", err)
	}
	if err := ls.Unlock(now, tok1); err != nil {
		t.Fatalf("Unlock: %v", err)
	}
}
