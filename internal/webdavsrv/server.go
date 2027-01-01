package webdavsrv

import (
	"context"
	"crypto/subtle"
	"encoding/json"
	"errors"
	"log"
	"net/http"
	"net/url"
	"fmt"
	"os"
	"strings"
	"sync/atomic"
	"time"

	"golang.org/x/net/webdav"

	"tgwebdav/internal/tgstore"
	"tgwebdav/internal/vfs"
)

// ServerCopier is implemented by vfs.FS to handle WebDAV COPY server-side without re-uploading.
type ServerCopier interface {
	Copy(ctx context.Context, src, dst string, overwrite bool, depthZero bool) (overwritten bool, err error)
}

// HealthProvider supplies live metrics for GET /healthz.
type HealthProvider struct {
	Store *tgstore.Store
	FS    *vfs.FS
}

// NewHandler creates an HTTP handler exposing fs over WebDAV with optional HTTP Basic Auth,
// server-side zero-copy COPY, and GET /healthz.
func NewHandler(fs webdav.FileSystem, user, pass string, health *HealthProvider) http.Handler {
	dav := &webdav.Handler{
		FileSystem: fs,
		LockSystem: &nopLockSystem{},
		Logger: func(r *http.Request, err error) {
			if err != nil {
				if errors.Is(err, os.ErrNotExist) && r.Method == "PROPFIND" {
					return
				}
				if errors.Is(err, context.Canceled) && r.Method != http.MethodPut {
					return
				}
				log.Printf("[webdav] %s %s -> error: %v", r.Method, r.URL.Path, err)
				return
			}
			if r.Method != "PROPFIND" {
				if rng := r.Header.Get("Range"); rng != "" {
					log.Printf("[webdav] %s %s (%s)", r.Method, r.URL.Path, rng)
				} else {
					log.Printf("[webdav] %s %s", r.Method, r.URL.Path)
				}
			}
		},
	}

	copier, hasCopier := fs.(ServerCopier)

	wrapped := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method == http.MethodGet && r.URL.Path == "/healthz" && health != nil {
			w.Header().Set("Content-Type", "application/json")
			resp := map[string]any{
				"status": "ok",
				"store":  health.Store.Stats(),
				"fs":     health.FS.Stats(),
			}
			_ = json.NewEncoder(w).Encode(resp)
			return
		}
		if r.Method == "COPY" && hasCopier {
			handleServerCopy(w, r, copier)
			return
		}
		readOnly := health != nil && health.FS != nil && health.FS.Stats().ReadOnly
		if tryServeDirListing(w, r, fs, readOnly) {
			return
		}
		if r.Method == http.MethodPut && r.ContentLength >= 0 {
			r = r.WithContext(vfs.WithExpectedSize(r.Context(), r.ContentLength))
		}
		dav.ServeHTTP(w, r)
	})

	if user == "" && pass == "" {
		return wrapped
	}

	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		u, p, ok := r.BasicAuth()
		userOK := subtle.ConstantTimeCompare([]byte(u), []byte(user)) == 1
		passOK := subtle.ConstantTimeCompare([]byte(p), []byte(pass)) == 1
		if !ok || !userOK || !passOK {
			w.Header().Set("WWW-Authenticate", `Basic realm="tgwebdav"`)
			http.Error(w, "Unauthorized", http.StatusUnauthorized)
			return
		}
		wrapped.ServeHTTP(w, r)
	})
}

func handleServerCopy(w http.ResponseWriter, r *http.Request, copier ServerCopier) {
	destHdr := strings.TrimSpace(r.Header.Get("Destination"))
	if destHdr == "" {
		http.Error(w, "Missing Destination header", http.StatusBadRequest)
		return
	}
	u, err := url.Parse(destHdr)
	if err != nil || u.Path == "" {
		http.Error(w, "Invalid Destination header", http.StatusBadRequest)
		return
	}
	overwrite := !strings.EqualFold(strings.TrimSpace(r.Header.Get("Overwrite")), "F")
	depthZero := strings.TrimSpace(r.Header.Get("Depth")) == "0"

	overwritten, err := copier.Copy(r.Context(), r.URL.Path, u.Path, overwrite, depthZero)
	if err != nil {
		log.Printf("[webdav] COPY %s -> %s error: %v", r.URL.Path, u.Path, err)
		switch {
		case errors.Is(err, os.ErrPermission):
			http.Error(w, "Forbidden", http.StatusForbidden)
		case errors.Is(err, os.ErrNotExist):
			http.Error(w, "Not Found", http.StatusNotFound)
		case errors.Is(err, os.ErrExist):
			http.Error(w, "Precondition Failed", http.StatusPreconditionFailed)
		case errors.Is(err, os.ErrInvalid):
			http.Error(w, "Forbidden", http.StatusForbidden)
		default:
			http.Error(w, err.Error(), http.StatusInternalServerError)
		}
		return
	}

	log.Printf("[webdav] COPY %s -> %s (zero-copy)", r.URL.Path, u.Path)
	if overwritten {
		w.WriteHeader(http.StatusNoContent)
	} else {
		w.WriteHeader(http.StatusCreated)
	}
}

// nopLockSystem implements webdav.LockSystem without blocking overlapping PUT retries.
// Mobile WebDAV clients frequently retry a PUT over slow cellular networks while the
// previous upload is still flushing to Telegram; webdav.NewMemLS() rejects those retries
// with HTTP 423 Locked, whereas vfs.FS already handles concurrent writes atomically.
type nopLockSystem struct {
	seq atomic.Uint64
}

func (n *nopLockSystem) Confirm(time.Time, string, string, ...webdav.Condition) (func(), error) {
	return func() {}, nil
}

func (n *nopLockSystem) Create(time.Time, webdav.LockDetails) (string, error) {
	return fmt.Sprintf("urn:uuid:tgfs-lock-%d", n.seq.Add(1)), nil
}

func (n *nopLockSystem) Refresh(_ time.Time, _ string, duration time.Duration) (webdav.LockDetails, error) {
	return webdav.LockDetails{Duration: duration}, nil
}

func (n *nopLockSystem) Unlock(time.Time, string) error {
	return nil
}
