package config

import (
	"encoding/json"
	"fmt"
	"os"
	"strconv"
	"strings"

	tgcrypto "tgfs/internal/crypto"
)

// Config holds runtime configuration for tgfs.
type Config struct {
	APIID               int      `json:"api_id"`
	APIHash             string   `json:"api_hash"`
	BotToken            string   `json:"bot_token,omitempty"`
	BotTokens           []string `json:"bot_tokens,omitempty"`
	ChatID              int64    `json:"chat_id"`
	ListenAddr          string   `json:"listen_addr"`
	TLSCert             string   `json:"tls_cert,omitempty"`
	TLSKey              string   `json:"tls_key,omitempty"`
	WebDAVUser          string   `json:"webdav_user"`
	WebDAVPass          string   `json:"webdav_pass"`
	SFTPListen          string   `json:"sftp_listen,omitempty"`
	SFTPUser            string   `json:"sftp_user,omitempty"`
	SFTPPass            string   `json:"sftp_pass,omitempty"`
	EncryptionKey       string   `json:"encryption_key"`
	EncryptionKeyFile   string   `json:"encryption_key_file,omitempty"`
	DataDir             string   `json:"data_dir"`
	UploadThreads       int      `json:"upload_threads"`
	ReadCacheMB         int      `json:"read_cache_mb"`
	ReadOnly            bool     `json:"read_only"`
	SyncMetaToTG        bool     `json:"sync_meta_to_tg"`
	MetaSyncIntervalMin int      `json:"meta_sync_interval_min"`
	// BatchMode controls small-file uploads (<= batch_max_file_mb): "spool" (default, crash-safe disk buffer), "stream" (direct Telegram saveBigFilePart), or "off" (1 file = 1 message).
	BatchMode           string   `json:"batch_mode,omitempty"`
	BatchEnabled        bool     `json:"batch_enabled"`
	BatchSyncCommit     bool     `json:"batch_sync_commit"`
	BatchMaxFileMB      int      `json:"batch_max_file_mb"`
	BatchMaxSizeMB      int      `json:"batch_max_size_mb"`
	BatchIdleSec        int      `json:"batch_idle_sec"`
	BatchGCRatio        float64  `json:"batch_gc_ratio"`
	BatchGCMinDeadMB    int      `json:"batch_gc_min_dead_mb"`
	BatchGCMode         string   `json:"batch_gc_mode,omitempty"`
	DedupEnabled        bool     `json:"dedup_enabled"`
	// ZstdEnabled enables smart zstd compression for batched files (skips media/archives and auto-falls back if savings < 10%).
	ZstdEnabled         bool     `json:"zstd_enabled"`
	// Argon2id cost for the encryption key wrap (stored inside every encrypted file).
	Argon2MemoryMB int `json:"argon2_memory_mb"`
	Argon2Time     int `json:"argon2_time"`
	Argon2Threads  int `json:"argon2_threads"`
	// EncryptLocalMetadata keeps metadata.json encrypted on disk when a key is set.
	EncryptLocalMetadata bool `json:"encrypt_local_metadata"`
	// Recycle bin.
	TrashEnabled    bool   `json:"trash_enabled"`
	TrashDir        string `json:"trash_dir,omitempty"`
	TrashMaxAgeDays int    `json:"trash_max_age_days"`
	TrashMaxSizeMB  int    `json:"trash_max_size_mb"`
}

// Default returns sensible defaults.
func Default() Config {
	return Config{
		ListenAddr:           ":8080",
		DataDir:              "./data",
		UploadThreads:        4,
		ReadCacheMB:          32,
		ReadOnly:             false,
		SyncMetaToTG:         true,
		MetaSyncIntervalMin:  5,
		BatchMode:            "",
		BatchEnabled:         true,
		BatchSyncCommit:      false,
		BatchMaxFileMB:       16,
		BatchMaxSizeMB:       256,
		BatchIdleSec:         8,
		BatchGCRatio:         0.85,
		BatchGCMinDeadMB:     32,
		BatchGCMode:          "compact",
		DedupEnabled:         true,
		ZstdEnabled:          true,
		Argon2MemoryMB:       32,
		Argon2Time:           2,
		Argon2Threads:        2,
		EncryptLocalMetadata: true,
		TrashEnabled:         true,
		TrashDir:             ".trash",
		TrashMaxAgeDays:      7,
		TrashMaxSizeMB:       0,
	}
}

// LoadFromFile reads a JSON config file into Config, keeping defaults for unset fields.
func LoadFromFile(path string) (Config, error) {
	cfg := Default()
	data, err := os.ReadFile(path)
	if err != nil {
		return cfg, err
	}
	if err := json.Unmarshal(data, &cfg); err != nil {
		return cfg, fmt.Errorf("parse config %s: %w", path, err)
	}
	return cfg, nil
}

// ApplyEnv overrides config fields from environment variables when set.
func (c *Config) ApplyEnv() {
	if v := os.Getenv("TG_API_ID"); v != "" {
		if n, err := strconv.Atoi(strings.TrimSpace(v)); err == nil {
			c.APIID = n
		}
	}
	if v := os.Getenv("TG_API_HASH"); v != "" {
		c.APIHash = strings.TrimSpace(v)
	}
	if v := os.Getenv("TG_BOT_TOKEN"); v != "" {
		c.BotToken = strings.TrimSpace(v)
	}
	if v := os.Getenv("TG_BOT_TOKENS"); v != "" {
		parts := strings.FieldsFunc(v, func(r rune) bool {
			return r == ',' || r == '|' || r == ';' || r == '\n' || r == '\r' || r == ' ' || r == '\t'
		})
		var tokens []string
		for _, p := range parts {
			if t := strings.TrimSpace(p); t != "" {
				tokens = append(tokens, t)
			}
		}
		if len(tokens) > 0 {
			c.BotTokens = tokens
		}
	}
	if v := os.Getenv("TG_CHAT_ID"); v != "" {
		if n, err := strconv.ParseInt(strings.TrimSpace(v), 10, 64); err == nil {
			c.ChatID = n
		}
	}
	if v := os.Getenv("WEBDAV_LISTEN"); v != "" {
		c.ListenAddr = strings.TrimSpace(v)
	}
	if v := os.Getenv("WEBDAV_USER"); v != "" {
		c.WebDAVUser = v
	}
	if v := os.Getenv("WEBDAV_PASS"); v != "" {
		c.WebDAVPass = v
	}
	if v := os.Getenv("SFTP_LISTEN"); v != "" {
		c.SFTPListen = strings.TrimSpace(v)
	}
	if v := os.Getenv("SFTP_USER"); v != "" {
		c.SFTPUser = v
	}
	if v := os.Getenv("SFTP_PASS"); v != "" {
		c.SFTPPass = v
	}
	if v := os.Getenv("ENCRYPTION_KEY"); v != "" {
		c.EncryptionKey = v
	}
	if v := os.Getenv("ENCRYPTION_KEY_FILE"); v != "" {
		c.EncryptionKeyFile = strings.TrimSpace(v)
	}
	if v := os.Getenv("DATA_DIR"); v != "" {
		c.DataDir = strings.TrimSpace(v)
	}
	if v := os.Getenv("UPLOAD_THREADS"); v != "" {
		if n, err := strconv.Atoi(strings.TrimSpace(v)); err == nil && n > 0 {
			c.UploadThreads = n
		}
	}
	if v := os.Getenv("READ_CACHE_MB"); v != "" {
		if n, err := strconv.Atoi(strings.TrimSpace(v)); err == nil && n > 0 {
			c.ReadCacheMB = n
		}
	}
	if v := os.Getenv("READ_ONLY"); v != "" {
		c.ReadOnly = strings.EqualFold(v, "true") || v == "1" || strings.EqualFold(v, "yes")
	}
	if v := os.Getenv("SYNC_META_TO_TG"); v != "" {
		c.SyncMetaToTG = strings.EqualFold(v, "true") || v == "1" || strings.EqualFold(v, "yes")
	}
	if v := os.Getenv("BATCH_MODE"); v != "" {
		c.BatchMode = strings.ToLower(strings.TrimSpace(v))
	}
	if v := os.Getenv("BATCH_IDLE_SEC"); v != "" {
		if n, err := strconv.Atoi(strings.TrimSpace(v)); err == nil && n > 0 {
			c.BatchIdleSec = n
		}
	}
	if v := os.Getenv("BATCH_MAX_FILE_MB"); v != "" {
		if n, err := strconv.Atoi(strings.TrimSpace(v)); err == nil && n > 0 {
			c.BatchMaxFileMB = n
		}
	}
	if v := os.Getenv("BATCH_MAX_SIZE_MB"); v != "" {
		if n, err := strconv.Atoi(strings.TrimSpace(v)); err == nil && n > 0 {
			c.BatchMaxSizeMB = n
		}
	}
	if v := os.Getenv("BATCH_ENABLED"); v != "" {
		c.BatchEnabled = strings.EqualFold(v, "true") || v == "1" || strings.EqualFold(v, "yes")
	}
	if v := os.Getenv("DEDUP_ENABLED"); v != "" {
		c.DedupEnabled = strings.EqualFold(v, "true") || v == "1" || strings.EqualFold(v, "yes")
	}
	if v := os.Getenv("ZSTD_ENABLED"); v != "" {
		c.ZstdEnabled = strings.EqualFold(v, "true") || v == "1" || strings.EqualFold(v, "yes")
	}
	if v := os.Getenv("BATCH_GC_MODE"); v != "" {
		c.BatchGCMode = strings.TrimSpace(v)
	}
	if v := os.Getenv("ARGON2_MEMORY_MB"); v != "" {
		if n, err := strconv.Atoi(strings.TrimSpace(v)); err == nil {
			c.Argon2MemoryMB = n
		}
	}
	if v := os.Getenv("ARGON2_TIME"); v != "" {
		if n, err := strconv.Atoi(strings.TrimSpace(v)); err == nil {
			c.Argon2Time = n
		}
	}
	if v := os.Getenv("ARGON2_THREADS"); v != "" {
		if n, err := strconv.Atoi(strings.TrimSpace(v)); err == nil {
			c.Argon2Threads = n
		}
	}
	if v := os.Getenv("ENCRYPT_LOCAL_METADATA"); v != "" {
		c.EncryptLocalMetadata = strings.EqualFold(v, "true") || v == "1" || strings.EqualFold(v, "yes")
	}
	if v := os.Getenv("TRASH_ENABLED"); v != "" {
		c.TrashEnabled = strings.EqualFold(v, "true") || v == "1" || strings.EqualFold(v, "yes")
	}
	if v := os.Getenv("TRASH_MAX_AGE_DAYS"); v != "" {
		if n, err := strconv.Atoi(strings.TrimSpace(v)); err == nil {
			c.TrashMaxAgeDays = n
		}
	}
	if v := os.Getenv("TRASH_MAX_SIZE_MB"); v != "" {
		if n, err := strconv.Atoi(strings.TrimSpace(v)); err == nil {
			c.TrashMaxSizeMB = n
		}
	}
}

// Argon2Params returns the normalized Argon2id cost parameters.
func (c Config) Argon2Params() tgcrypto.Params {
	return tgcrypto.Params{
		Time:    uint32(c.Argon2Time),
		MemKB:   uint32(c.Argon2MemoryMB) * 1024,
		Threads: uint8(c.Argon2Threads),
	}.Normalized()
}

// EffectiveEncryptionKey resolves encryption key from encryption_key_file (if set) or encryption_key.
func (c Config) EffectiveEncryptionKey() (string, error) {
	if c.EncryptionKeyFile != "" {
		raw, err := os.ReadFile(c.EncryptionKeyFile)
		if err != nil {
			return "", fmt.Errorf("read encryption_key_file %s: %w", c.EncryptionKeyFile, err)
		}
		key := strings.TrimSpace(string(raw))
		if key == "" {
			return "", fmt.Errorf("encryption_key_file %s is empty", c.EncryptionKeyFile)
		}
		return key, nil
	}
	return c.EncryptionKey, nil
}

// AllBotTokens returns the deduplicated list of configured bot tokens (combining bot_token and bot_tokens).
func (c Config) AllBotTokens() []string {
	seen := make(map[string]struct{})
	var out []string
	add := func(t string) {
		t = strings.TrimSpace(t)
		if t == "" {
			return
		}
		if _, ok := seen[t]; ok {
			return
		}
		seen[t] = struct{}{}
		out = append(out, t)
	}
	add(c.BotToken)
	for _, t := range c.BotTokens {
		add(t)
	}
	return out
}

// ChannelID converts either Bot API supergroup/channel format (-1003407006535 or old short -10012345)
// or raw MTProto channel ID (3407006535) into a positive MTProto ChannelID.
func (c Config) ChannelID() int64 {
	if c.ChatID == 0 {
		return 0
	}
	s := strconv.FormatInt(c.ChatID, 10)
	if strings.HasPrefix(s, "-100") && len(s) > 4 {
		if id, err := strconv.ParseInt(s[4:], 10, 64); err == nil && id > 0 {
			return id
		}
	}
	if c.ChatID < 0 {
		return -c.ChatID
	}
	return c.ChatID
}

// Validate checks required credentials and normalizes optional settings.
func (c *Config) Validate() error {
	if c.APIID <= 0 {
		return fmt.Errorf("api_id is required")
	}
	if c.APIHash == "" {
		return fmt.Errorf("api_hash is required")
	}
	if len(c.AllBotTokens()) == 0 {
		return fmt.Errorf("bot_token or bot_tokens is required")
	}
	if c.ChannelID() <= 0 {
		return fmt.Errorf("chat_id is required")
	}
	if c.ListenAddr == "" {
		c.ListenAddr = ":8080"
	}
	if c.DataDir == "" {
		c.DataDir = "./data"
	}
	if c.UploadThreads <= 0 {
		c.UploadThreads = 4
	}
	if c.ReadCacheMB <= 0 {
		c.ReadCacheMB = 32
	}
	if c.MetaSyncIntervalMin <= 0 {
		c.MetaSyncIntervalMin = 5
	}
	if c.BatchMaxFileMB <= 0 {
		c.BatchMaxFileMB = 16
	}
	if c.BatchMaxSizeMB <= 0 {
		c.BatchMaxSizeMB = 256
	}
	if c.BatchMaxSizeMB > 1900 {
		c.BatchMaxSizeMB = 1900
	}
	if c.BatchIdleSec <= 0 {
		c.BatchIdleSec = 8
	}
	if c.BatchGCRatio <= 0 || c.BatchGCRatio > 1 {
		c.BatchGCRatio = 0.85
	}
	if c.BatchGCMinDeadMB < 0 {
		c.BatchGCMinDeadMB = 32
	}
	if c.BatchGCMode != "lazy" && c.BatchGCMode != "compact" {
		c.BatchGCMode = "compact"
	}
	if c.Argon2MemoryMB <= 0 {
		c.Argon2MemoryMB = 32
	}
	if c.Argon2MemoryMB > 4096 {
		c.Argon2MemoryMB = 4096
	}
	if c.Argon2Time <= 0 {
		c.Argon2Time = 2
	}
	if c.Argon2Time > 64 {
		c.Argon2Time = 64
	}
	if c.Argon2Threads <= 0 {
		c.Argon2Threads = 2
	}
	if c.Argon2Threads > 64 {
		c.Argon2Threads = 64
	}
	if c.TrashDir == "" {
		c.TrashDir = ".trash"
	}
	if c.TrashMaxAgeDays < 0 {
		c.TrashMaxAgeDays = 0
	}
	if c.TrashMaxSizeMB < 0 {
		c.TrashMaxSizeMB = 0
	}
	if c.SFTPUser == "" {
		c.SFTPUser = c.WebDAVUser
	}
	if c.SFTPPass == "" {
		c.SFTPPass = c.WebDAVPass
	}
	return nil
}

// EffectiveBatchMode returns normalized batching mode: "spool", "stream", or "off".
func (c Config) EffectiveBatchMode() string {
	m := strings.ToLower(strings.TrimSpace(c.BatchMode))
	switch m {
	case "spool", "stream", "off":
		return m
	default:
		if !c.BatchEnabled {
			return "off"
		}
		return "spool"
	}
}
