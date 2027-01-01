package webdavsrv

import (
	"context"
	"net/http"
	"net/http/httptest"
	"os"
	"strings"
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

func TestBrowserDirectoryListing(t *testing.T) {
	memFS := webdav.NewMemFS()
	ctx := context.Background()
	if err := memFS.Mkdir(ctx, "/videos", 0o755); err != nil {
		t.Fatal(err)
	}
	f, err := memFS.OpenFile(ctx, "/videos/clip #1.mp4", os.O_CREATE|os.O_WRONLY, 0o644)
	if err != nil {
		t.Fatal(err)
	}
	_, _ = f.Write([]byte("hello"))
	_ = f.Close()

	h := NewHandler(memFS, "", "", nil)

	// GET / must return 200 HTML with link to /videos/ (not 405 Method Not Allowed).
	req := httptest.NewRequest(http.MethodGet, "/", nil)
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("GET /: status=%d want=200", rec.Code)
	}
	if ct := rec.Header().Get("Content-Type"); !strings.Contains(ct, "text/html") {
		t.Fatalf("GET /: content-type=%q", ct)
	}
	if !strings.Contains(rec.Body.String(), `href="/videos/"`) {
		t.Fatalf("GET /: missing /videos/ link")
	}

	// GET /videos/ must URL-escape '#' in filename so browsers don't truncate it as a fragment.
	req2 := httptest.NewRequest(http.MethodGet, "/videos/", nil)
	rec2 := httptest.NewRecorder()
	h.ServeHTTP(rec2, req2)
	if rec2.Code != http.StatusOK {
		t.Fatalf("GET /videos/: status=%d want=200", rec2.Code)
	}
	if !strings.Contains(rec2.Body.String(), `clip%20%231.mp4`) {
		t.Fatalf("GET /videos/: '#' must be percent-encoded in href, body=%s", rec2.Body.String())
	}
}
