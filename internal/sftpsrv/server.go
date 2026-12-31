package sftpsrv

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/subtle"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"log"
	"net"
	"os"
	"path/filepath"
	"sync"

	"github.com/pkg/sftp"
	"golang.org/x/crypto/ssh"

	"tgwebdav/internal/vfs"
)

// Server exposes vfs.FS over SFTP using pure-Go SSH (no CGO required).
type Server struct {
	addr     string
	user     string
	pass     string
	dataDir  string
	fs       *vfs.FS
	listener net.Listener
}

// New creates a new SFTP server bound to addr.
func New(addr, user, pass, dataDir string, fs *vfs.FS) *Server {
	return &Server{
		addr:    addr,
		user:    user,
		pass:    pass,
		dataDir: dataDir,
		fs:      fs,
	}
}

func loadOrCreateHostKey(dataDir string) (ssh.Signer, error) {
	if err := os.MkdirAll(dataDir, 0o700); err != nil {
		return nil, err
	}
	keyPath := filepath.Join(dataDir, "sftp_host_key")
	if raw, err := os.ReadFile(keyPath); err == nil {
		return ssh.ParsePrivateKey(raw)
	}
	_, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		return nil, err
	}
	pemBlock, err := ssh.MarshalPrivateKey(priv, "tgwebdav sftp host key")
	if err != nil {
		return nil, err
	}
	pemBytes := pem.EncodeToMemory(pemBlock)
	if err := os.WriteFile(keyPath, pemBytes, 0o600); err != nil {
		return nil, err
	}
	return ssh.NewSignerFromKey(priv)
}

// ListenAndServe starts the SFTP server and shuts down cleanly when ctx is canceled.
func (s *Server) ListenAndServe(ctx context.Context) error {
	hostKey, err := loadOrCreateHostKey(s.dataDir)
	if err != nil {
		return fmt.Errorf("sftp host key: %w", err)
	}

	sshCfg := &ssh.ServerConfig{
		PasswordCallback: func(c ssh.ConnMetadata, pass []byte) (*ssh.Permissions, error) {
			if s.user == "" && s.pass == "" {
				return &ssh.Permissions{}, nil
			}
			uOK := subtle.ConstantTimeCompare([]byte(c.User()), []byte(s.user)) == 1
			pOK := subtle.ConstantTimeCompare(pass, []byte(s.pass)) == 1
			if uOK && pOK {
				return &ssh.Permissions{}, nil
			}
			return nil, fmt.Errorf("invalid credentials for %q", c.User())
		},
	}
	sshCfg.AddHostKey(hostKey)

	ln, err := net.Listen("tcp", s.addr)
	if err != nil {
		return fmt.Errorf("sftp listen %s: %w", s.addr, err)
	}
	s.listener = ln
	log.Printf("[sftp] listening on sftp://%s", s.addr)

	go func() {
		<-ctx.Done()
		_ = ln.Close()
	}()

	for {
		conn, err := ln.Accept()
		if err != nil {
			if ctx.Err() != nil || errors.Is(err, net.ErrClosed) {
				return nil
			}
			log.Printf("[sftp] accept error: %v", err)
			continue
		}
		go s.handleConn(ctx, conn, sshCfg)
	}
}

func (s *Server) handleConn(ctx context.Context, nConn net.Conn, cfg *ssh.ServerConfig) {
	defer nConn.Close()

	_, chans, reqs, err := ssh.NewServerConn(nConn, cfg)
	if err != nil {
		return
	}
	go ssh.DiscardRequests(reqs)

	for newChan := range chans {
		if newChan.ChannelType() != "session" {
			_ = newChan.Reject(ssh.UnknownChannelType, "unknown channel type")
			continue
		}
		ch, requests, err := newChan.Accept()
		if err != nil {
			continue
		}
		go func(in <-chan *ssh.Request) {
			for req := range in {
				ok := req.Type == "subsystem" && len(req.Payload) >= 4 && string(req.Payload[4:]) == "sftp"
				_ = req.Reply(ok, nil)
			}
		}(requests)

		h := &sftpHandler{fs: s.fs}
		srv := sftp.NewRequestServer(ch, sftp.Handlers{
			FileGet:  h,
			FilePut:  h,
			FileCmd:  h,
			FileList: h,
		})
		if err := srv.Serve(); err != nil && !errors.Is(err, io.EOF) {
			log.Printf("[sftp] session error: %v", err)
		}
		_ = srv.Close()
	}
}

type sftpHandler struct {
	fs *vfs.FS
}

func (h *sftpHandler) Fileread(r *sftp.Request) (io.ReaderAt, error) {
	f, err := h.fs.OpenFile(r.Context(), r.Filepath, os.O_RDONLY, 0)
	if err != nil {
		return nil, err
	}
	if ra, ok := f.(interface {
		ReadAt(p []byte, off int64) (int, error)
	}); ok {
		return &vfsReaderAt{f: f, parallel: ra}, nil
	}
	return &vfsReaderAt{f: f}, nil
}

func (h *sftpHandler) Filewrite(r *sftp.Request) (io.WriterAt, error) {
	ctx := r.Context()
	// Some clients announce the final size when opening the file for writing. It is a
	// hint, not a guarantee, so it only enables the small-file (batching) path and is
	// never used to validate how much was actually written.
	if r.AttrFlags().Size {
		if st := r.Attributes(); st != nil && st.Size <= sftpSizeHintMax {
			ctx = vfs.WithSizeHint(ctx, int64(st.Size))
		}
	}
	f, err := h.fs.OpenFile(ctx, r.Filepath, os.O_WRONLY|os.O_CREATE|os.O_TRUNC, 0o644)
	if err != nil {
		return nil, err
	}
	return &vfsWriterAt{f: f}, nil
}

// sftpSizeHintMax bounds the size hint taken from an SFTP open request.
const sftpSizeHintMax = 16 * 1024 * 1024

func (h *sftpHandler) Filecmd(r *sftp.Request) error {
	ctx := r.Context()
	switch r.Method {
	case "Setstat":
		return nil
	case "Rename":
		return h.fs.Rename(ctx, r.Filepath, r.Target)
	case "Rmdir", "Remove":
		return h.fs.RemoveAll(ctx, r.Filepath)
	case "Mkdir":
		return h.fs.Mkdir(ctx, r.Filepath, 0o755)
	default:
		return sftp.ErrSSHFxOpUnsupported
	}
}

func (h *sftpHandler) Filelist(r *sftp.Request) (sftp.ListerAt, error) {
	ctx := r.Context()
	switch r.Method {
	case "List":
		f, err := h.fs.OpenFile(ctx, r.Filepath, os.O_RDONLY, 0)
		if err != nil {
			return nil, err
		}
		defer f.Close()
		entries, err := f.Readdir(-1)
		if err != nil {
			return nil, err
		}
		return listerAt(entries), nil
	case "Stat":
		fi, err := h.fs.Stat(ctx, r.Filepath)
		if err != nil {
			return nil, err
		}
		return listerAt([]os.FileInfo{fi}), nil
	default:
		return nil, sftp.ErrSSHFxOpUnsupported
	}
}

type listerAt []os.FileInfo

func (l listerAt) ListAt(dst []os.FileInfo, offset int64) (int, error) {
	if offset >= int64(len(l)) {
		return 0, io.EOF
	}
	n := copy(dst, l[offset:])
	if n < len(dst) {
		return n, io.EOF
	}
	return n, nil
}

type vfsReaderAt struct {
	// parallel, when available, serves reads at independent offsets concurrently
	// (pkg/sftp runs up to 8 requests per session in parallel; a shared Seek/Read
	// handle would serialize them behind one network fetch at a time).
	parallel interface {
		ReadAt(p []byte, off int64) (int, error)
	}
	mu sync.Mutex
	f  interface {
		io.ReadSeeker
		io.Closer
	}
}

func (v *vfsReaderAt) ReadAt(p []byte, off int64) (int, error) {
	if v.parallel != nil {
		return v.parallel.ReadAt(p, off)
	}
	v.mu.Lock()
	defer v.mu.Unlock()
	if _, err := v.f.Seek(off, io.SeekStart); err != nil {
		return 0, err
	}
	return v.f.Read(p)
}

func (v *vfsReaderAt) Close() error {
	if c, ok := v.parallel.(io.Closer); ok {
		return c.Close()
	}
	v.mu.Lock()
	defer v.mu.Unlock()
	return v.f.Close()
}

// vfsWriterAt adapts the streaming VFS to pkg/sftp's io.WriterAt interface.
// Only sequential writes (SFTP upload) are supported; an unexpected offset means the
// client is trying to resume/sparse-write, which the streaming VFS cannot honor —
// better to fail loudly than to silently corrupt the file.
type vfsWriterAt struct {
	mu sync.Mutex
	f  interface {
		io.Writer
		io.Closer
	}
	next int64
}

func (v *vfsWriterAt) WriteAt(p []byte, off int64) (int, error) {
	v.mu.Lock()
	defer v.mu.Unlock()
	if off != v.next {
		return 0, fmt.Errorf("sftp write at offset %d not supported (streaming filesystem, expected %d): use a full re-upload instead of resume", off, v.next)
	}
	n, err := v.f.Write(p)
	v.next += int64(n)
	return n, err
}

func (v *vfsWriterAt) Close() error {
	v.mu.Lock()
	defer v.mu.Unlock()
	return v.f.Close()
}
