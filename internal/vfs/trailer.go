package vfs

import (
	"bytes"
	"compress/gzip"
	"context"
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"time"

	tgcrypto "tgwebdav/internal/crypto"
	"tgwebdav/internal/tgstore"
)

const (
	// BatchTrailerMagic is appended at the very end of every packed batch file:
	// [payload bytes][uint32 big-endian payloadLen][8-byte BatchTrailerMagic].
	BatchTrailerMagic      = "TGWDBAT1"
	batchTrailerFooterSize = 4 + 8 // uint32 length + 8-byte magic
	maxBatchTrailerBytes   = 32 * 1024 * 1024

	// UnifiedTrailerSlotSize is the fixed-size region reserved at the tail of every
	// unified single-file batch message, laid out as:
	//   [file bytes][space padding][encoded trailer][footer]
	// Reserving a fixed slot upfront keeps the upload size known before the file's
	// SHA256 is computable, preserving the uploader's parallel part upload.
	UnifiedTrailerSlotSize = 16 * 1024
)

// ErrNoBatchTrailer indicates the batch file does not end with a TGWDBAT1 trailer.
var ErrNoBatchTrailer = errors.New("batch trailer not found")

// BatchTrailerEntry describes a single file slice stored inside a packed Telegram batch.
type BatchTrailerEntry struct {
	Path      string `json:"path"`
	Offset    int64  `json:"offset"`
	Size      int64  `json:"size"`
	PlainSize      int64  `json:"plain_size"`
	Encrypted      bool   `json:"encrypted"`
	Compressed     bool   `json:"compressed,omitempty"`
	CompressedSize int64  `json:"compressed_size,omitempty"`
	SHA256    string `json:"sha256,omitempty"`
	ModTime   int64  `json:"mod_time_unix"`
}

// BatchTrailer is a self-contained manifest written at the tail of every batch file
// so files can be recovered even if metadata.json is completely lost.
type BatchTrailer struct {
	Version   int                 `json:"v"`
	CreatedAt int64               `json:"created_at"`
	Files     []BatchTrailerEntry `json:"files"`
}

// BuildUnifiedTrailerSlot returns exactly slotSize bytes laid out as
// [space padding][encoded trailer] so the declared upload size stays known upfront.
// The padding sits between the file bytes and the trailer and is never read as file
// data; the trailer self-locates from the footer at the very end of the message.
// If the encoded trailer does not fit the slot, the whole slot is filled with spaces
// (no footer), meaning the message simply carries no recoverable trailer.
func BuildUnifiedTrailerSlot(tr BatchTrailer, enc *tgcrypto.Cipher, slotSize int) []byte {
	out := make([]byte, slotSize)
	for i := range out {
		out[i] = ' '
	}
	if slotSize <= batchTrailerFooterSize {
		return out
	}
	tb, err := EncodeBatchTrailer(tr, enc)
	if err != nil || len(tb) > slotSize {
		return out
	}
	copy(out[slotSize-len(tb):], tb)
	return out
}

// EncodeBatchTrailer serializes, gzips, optionally encrypts (when enc is set), and frames
// the trailer as: [payload][uint32 big-endian len(payload)]["TGWDBAT1"].
func EncodeBatchTrailer(tr BatchTrailer, enc *tgcrypto.Cipher) ([]byte, error) {
	if tr.Version == 0 {
		tr.Version = 1
	}
	if tr.CreatedAt == 0 {
		tr.CreatedAt = time.Now().Unix()
	}
	raw, err := json.Marshal(tr)
	if err != nil {
		return nil, err
	}

	var gzBuf bytes.Buffer
	gw := gzip.NewWriter(&gzBuf)
	if _, err := gw.Write(raw); err != nil {
		return nil, err
	}
	if err := gw.Close(); err != nil {
		return nil, err
	}

	payload := gzBuf.Bytes()
	if enc != nil {
		var err error
		if payload, err = enc.EncryptBytes(payload); err != nil {
			return nil, fmt.Errorf("encrypt batch trailer: %w", err)
		}
	}
	if len(payload) > maxBatchTrailerBytes {
		return nil, fmt.Errorf("batch trailer too large (%d bytes)", len(payload))
	}

	out := make([]byte, len(payload)+batchTrailerFooterSize)
	copy(out, payload)
	binary.BigEndian.PutUint32(out[len(payload):len(payload)+4], uint32(len(payload)))
	copy(out[len(payload)+4:], BatchTrailerMagic)
	return out, nil
}

// DecodeBatchTrailerFooter parses the final 12 bytes of a batch file and returns the trailer payload length.
func DecodeBatchTrailerFooter(footer []byte) (int64, error) {
	if len(footer) < batchTrailerFooterSize {
		return 0, ErrNoBatchTrailer
	}
	tail := footer[len(footer)-batchTrailerFooterSize:]
	if string(tail[4:]) != BatchTrailerMagic {
		return 0, ErrNoBatchTrailer
	}
	n := int64(binary.BigEndian.Uint32(tail[:4]))
	if n <= 0 || n > maxBatchTrailerBytes {
		return 0, fmt.Errorf("invalid batch trailer length: %d", n)
	}
	return n, nil
}

// DecodeBatchTrailerPayload decodes a framed trailer payload (gzipped and optionally encrypted).
func DecodeBatchTrailerPayload(payload []byte, enc *tgcrypto.Cipher) (BatchTrailer, error) {
	data := payload
	if tgcrypto.IsEncryptedHeader(data) {
		if enc == nil {
			return BatchTrailer{}, fmt.Errorf("batch trailer is encrypted; set encryption_key or encryption_key_file")
		}
		dec, err := enc.DecryptBytes(data)
		if err != nil {
			return BatchTrailer{}, fmt.Errorf("decrypt batch trailer: %w", err)
		}
		data = dec
	}

	if len(data) >= 2 && data[0] == 0x1f && data[1] == 0x8b {
		gr, err := gzip.NewReader(bytes.NewReader(data))
		if err != nil {
			return BatchTrailer{}, fmt.Errorf("gunzip batch trailer: %w", err)
		}
		defer gr.Close()
		unpacked, err := io.ReadAll(gr)
		if err != nil {
			return BatchTrailer{}, fmt.Errorf("read gunzipped batch trailer: %w", err)
		}
		data = unpacked
	}

	var tr BatchTrailer
	if err := json.Unmarshal(data, &tr); err != nil {
		return BatchTrailer{}, fmt.Errorf("parse batch trailer json: %w", err)
	}
	return tr, nil
}

// DecodeBatchTrailerFromBytes extracts and decodes the TGWDBAT1 trailer from a complete batch buffer.
func DecodeBatchTrailerFromBytes(batchBytes []byte, enc *tgcrypto.Cipher) (BatchTrailer, error) {
	payloadLen, err := DecodeBatchTrailerFooter(batchBytes)
	if err != nil {
		return BatchTrailer{}, err
	}
	start := int64(len(batchBytes)) - batchTrailerFooterSize - payloadLen
	if start < 0 {
		return BatchTrailer{}, ErrNoBatchTrailer
	}
	return DecodeBatchTrailerPayload(batchBytes[start:start+payloadLen], enc)
}

// ReadBatchTrailerFromStore reads only the tail of a Telegram batch message via Range requests
// and decodes its embedded TGWDBAT1 manifest without downloading the whole batch.
func ReadBatchTrailerFromStore(ctx context.Context, store *tgstore.Store, msgID int, totalSize int64, enc *tgcrypto.Cipher) (BatchTrailer, error) {
	if totalSize < batchTrailerFooterSize {
		return BatchTrailer{}, ErrNoBatchTrailer
	}
	footer, err := store.ReadRangeNoCache(ctx, msgID, totalSize-batchTrailerFooterSize, batchTrailerFooterSize)
	if err != nil {
		return BatchTrailer{}, err
	}
	payloadLen, err := DecodeBatchTrailerFooter(footer)
	if err != nil {
		return BatchTrailer{}, err
	}
	start := totalSize - batchTrailerFooterSize - payloadLen
	if start < 0 {
		return BatchTrailer{}, ErrNoBatchTrailer
	}
	payload, err := store.ReadRangeNoCache(ctx, msgID, start, payloadLen)
	if err != nil {
		return BatchTrailer{}, err
	}
	return DecodeBatchTrailerPayload(payload, enc)
}
