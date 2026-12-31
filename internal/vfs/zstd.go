package vfs

import (
	"path"
	"strings"
	"sync"

	"github.com/klauspost/compress/zstd"
)

const minZstdBytes = 256

// incompressibleExts lists file extensions that are already compressed (media, archives,
// images, fonts, modern Office docs) where zstd would waste CPU for <1% gain.
var incompressibleExts = map[string]bool{
	// Video
	".mp4": true, ".mkv": true, ".webm": true, ".avi": true, ".mov": true,
	".m4v": true, ".ts": true, ".wmv": true, ".flv": true, ".3gp": true,
	// Audio
	".mp3": true, ".ogg": true, ".opus": true, ".flac": true, ".aac": true,
	".m4a": true, ".wma": true,
	// Images
	".jpg": true, ".jpeg": true, ".png": true, ".webp": true, ".gif": true,
	".heic": true, ".heif": true, ".avif": true, ".jxl": true,
	// Archives & packages
	".zip": true, ".gz": true, ".tgz": true, ".bz2": true, ".xz": true,
	".zst": true, ".7z": true, ".rar": true, ".apk": true, ".ipa": true,
	".deb": true, ".rpm": true, ".jar": true, ".whl": true, ".dmg": true,
	".iso": true, ".br": true,
	// Already-compressed documents & fonts
	".pdf": true, ".woff": true, ".woff2": true,
	".docx": true, ".xlsx": true, ".pptx": true, ".odt": true, ".epub": true,
}

var (
	zstdOnce sync.Once
	zstdEnc  *zstd.Encoder
	zstdDec  *zstd.Decoder
)

func initZstd() {
	zstdOnce.Do(func() {
		// Concurrency(1) keeps memory footprint low on Android/Termux; EncodeAll and
		// DecodeAll are safe for concurrent use by multiple goroutines.
		zstdEnc, _ = zstd.NewWriter(nil,
			zstd.WithEncoderLevel(zstd.SpeedDefault),
			zstd.WithEncoderConcurrency(1),
		)
		zstdDec, _ = zstd.NewReader(nil,
			zstd.WithDecoderConcurrency(1),
		)
	})
}

// maybeCompressZstd compresses plain with zstd unless the extension is known to be
// incompressible, the payload is tiny, or compression saves less than 10%.
func maybeCompressZstd(filename string, plain []byte) ([]byte, bool) {
	if len(plain) < minZstdBytes {
		return plain, false
	}
	if ext := strings.ToLower(path.Ext(filename)); incompressibleExts[ext] {
		return plain, false
	}
	initZstd()
	if zstdEnc == nil {
		return plain, false
	}
	comp := zstdEnc.EncodeAll(plain, make([]byte, 0, len(plain)/2))
	// Require at least 10% size reduction to justify decompression overhead on reads.
	if len(comp) >= len(plain)*9/10 {
		return plain, false
	}
	return comp, true
}

// decompressZstd decompresses a zstd-compressed payload.
func decompressZstd(comp []byte) ([]byte, error) {
	initZstd()
	return zstdDec.DecodeAll(comp, nil)
}
