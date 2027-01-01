package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"log"
	"net/http"
	"os"
	"os/signal"
	"strings"
	"syscall"
	"time"

	"tgwebdav/internal/config"
	"tgwebdav/internal/sftpsrv"
	"tgwebdav/internal/tgstore"
	"tgwebdav/internal/vfs"
	"tgwebdav/internal/webdavsrv"
)

func main() {
	cfgPath := flag.String("config", "", "path to JSON config file (optional)")
	apiID := flag.Int("api-id", 0, "Telegram API ID")
	apiHash := flag.String("api-hash", "", "Telegram API Hash")
	botToken := flag.String("bot-token", "", "Telegram Bot Token (for multiple bots use bot_tokens in config.json)")
	chatID := flag.Int64("chat-id", 0, "Telegram supergroup/channel ID (e.g. 3407006535 or -1003407006535)")
	listen := flag.String("listen", "", "WebDAV listen address (default :8080)")
	sftpListen := flag.String("sftp-listen", "", "optional SFTP listen address (e.g. 127.0.0.1:2222)")
	dataDir := flag.String("data-dir", "", "local directory for sessions and metadata.json (default ./data)")
	encKey := flag.String("encryption-key", "", "optional passphrase for AES-256-GCM encryption")
	encKeyFile := flag.String("encryption-key-file", "", "optional path to file containing encryption key")
	davUser := flag.String("user", "", "optional WebDAV Basic Auth username")
	davPass := flag.String("pass", "", "optional WebDAV Basic Auth password")
	readOnly := flag.Bool("read-only", false, "mount filesystem in read-only mode")
	selftest := flag.Bool("selftest", false, "connect via MTProto, send a test message to chat, and exit")
	recoverMode := flag.Bool("recover", false, "rebuild metadata.json from TGWDBAT1 trailers in channel history and exit")
	recoverLimit := flag.Int("recover-limit", 500, "how many recent channel messages to scan in -recover mode")
	dedup := flag.String("dedup", "", "enable/disable content deduplication (true/false, default from config)")
	gcMode := flag.String("gc-mode", "", "batch GC mode: compact (default) or lazy (never repack partially dead batches)")
	trash := flag.String("trash", "", "enable/disable the recycle bin (true/false, default from config)")
	livetest := flag.Bool("livetest", false, "run an end-to-end self-test against the configured Telegram channel and exit")
	forceNewKey := flag.Bool("force-new-key", false, "start with an empty filesystem even if the channel metadata is encrypted with another key (old encrypted files stay unreadable)")
	zstdFlag := flag.String("zstd", "", "enable/disable smart zstd compression for batched files (true/false, default from config)")
	changePass := flag.Bool("change-passphrase", false, "instantly rotate the encryption passphrase (re-wraps master key without re-uploading files) and exit")
	newPass := flag.String("new-passphrase", "", "new encryption passphrase for -change-passphrase (or set NEW_ENCRYPTION_KEY)")
	newKeyFile := flag.String("new-key-file", "", "path to file containing the new encryption key for -change-passphrase (or set NEW_ENCRYPTION_KEY_FILE)")
	flag.Parse()

	cfg := config.Default()
	if *cfgPath != "" {
		loaded, err := config.LoadFromFile(*cfgPath)
		if err != nil {
			log.Fatalf("load config: %v", err)
		}
		cfg = loaded
	}
	cfg.ApplyEnv()

	if *apiID != 0 {
		cfg.APIID = *apiID
	}
	if *apiHash != "" {
		cfg.APIHash = *apiHash
	}
	if *botToken != "" {
		cfg.BotToken = *botToken
	}
	if *chatID != 0 {
		cfg.ChatID = *chatID
	}
	if *listen != "" {
		cfg.ListenAddr = *listen
	}
	if *sftpListen != "" {
		cfg.SFTPListen = *sftpListen
	}
	if *dataDir != "" {
		cfg.DataDir = *dataDir
	}
	if *encKey != "" {
		cfg.EncryptionKey = *encKey
	}
	if *encKeyFile != "" {
		cfg.EncryptionKeyFile = *encKeyFile
	}
	if *davUser != "" {
		cfg.WebDAVUser = *davUser
	}
	if *davPass != "" {
		cfg.WebDAVPass = *davPass
	}
	if *readOnly {
		cfg.ReadOnly = true
	}
	if *dedup == "true" || *dedup == "1" || *dedup == "yes" {
		cfg.DedupEnabled = true
	}
	if *dedup == "false" || *dedup == "0" || *dedup == "no" {
		cfg.DedupEnabled = false
	}
	if *gcMode != "" {
		cfg.BatchGCMode = *gcMode
	}
	if *trash == "true" || *trash == "1" || *trash == "yes" {
		cfg.TrashEnabled = true
	}
	if *trash == "false" || *trash == "0" || *trash == "no" {
		cfg.TrashEnabled = false
	}
	if *zstdFlag == "true" || *zstdFlag == "1" || *zstdFlag == "yes" {
		cfg.ZstdEnabled = true
	}
	if *zstdFlag == "false" || *zstdFlag == "0" || *zstdFlag == "no" {
		cfg.ZstdEnabled = false
	}

	if err := cfg.Validate(); err != nil {
		log.Fatalf("invalid config: %v", err)
	}

	effectiveEncKey, err := cfg.EffectiveEncryptionKey()
	if err != nil {
		log.Fatalf("encryption key: %v", err)
	}

	store := tgstore.New(
		cfg.APIID,
		cfg.APIHash,
		cfg.AllBotTokens(),
		cfg.ChannelID(),
		cfg.DataDir,
		cfg.UploadThreads,
		cfg.ReadCacheMB,
	)

	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()

	if *selftest {
		err := store.Run(ctx, func(ctx context.Context) error {
			msgID, err := store.SendText(ctx, "🔧 tgwebdav selftest: MTProto (gotd/td, pure Go) успешно подключился!")
			if err != nil {
				return err
			}
			log.Printf("[selftest] OK: sent message_id=%d to channel_id=%d (bots=%d)", msgID, cfg.ChannelID(), store.BotCount())
			return nil
		})
		if err != nil {
			log.Fatalf("[selftest] FAILED: %v", err)
		}
		return
	}

	fs, err := vfs.New(store, cfg.DataDir, vfs.Options{
		EncryptionKey:        effectiveEncKey,
		ReadOnly:             cfg.ReadOnly,
		SyncMetaToTG:         cfg.SyncMetaToTG,
		BatchMode:            cfg.EffectiveBatchMode(),
		BatchEnabled:         cfg.EffectiveBatchMode() != "off",
		BatchSyncCommit:      cfg.BatchSyncCommit,
		BatchMaxFileMB:       cfg.BatchMaxFileMB,
		BatchMaxSizeMB:       cfg.BatchMaxSizeMB,
		BatchIdleSec:         cfg.BatchIdleSec,
		BatchGCRatio:         cfg.BatchGCRatio,
		BatchGCMinDeadMB:     cfg.BatchGCMinDeadMB,
		BatchGCMode:          cfg.BatchGCMode,
		DedupEnabled:         cfg.DedupEnabled,
		ZstdEnabled:          cfg.ZstdEnabled,
		Argon2:               cfg.Argon2Params(),
		EncryptLocalMetadata: cfg.EncryptLocalMetadata,
		TrashEnabled:         cfg.TrashEnabled,
		TrashDir:             cfg.TrashDir,
		TrashMaxAgeDays:      cfg.TrashMaxAgeDays,
		TrashMaxSizeMB:       cfg.TrashMaxSizeMB,
	})
	if err != nil {
		log.Fatalf("init vfs: %v", err)
	}

	if *changePass {
		np := *newPass
		if np == "" {
			np = os.Getenv("NEW_ENCRYPTION_KEY")
		}
		nkf := *newKeyFile
		if nkf == "" {
			nkf = os.Getenv("NEW_ENCRYPTION_KEY_FILE")
		}
		if nkf != "" {
			raw, rerr := os.ReadFile(nkf)
			if rerr != nil {
				log.Fatalf("[change-passphrase] read new key file %s: %v", nkf, rerr)
			}
			np = strings.TrimSpace(string(raw))
		}
		if np == "" {
			log.Fatalf("[change-passphrase] specify -new-passphrase, -new-key-file, NEW_ENCRYPTION_KEY, or NEW_ENCRYPTION_KEY_FILE")
		}
		if cfg.SyncMetaToTG {
			err := store.Run(ctx, func(ctx context.Context) error {
				if !fs.HadLocalMetadata() {
					if err := fs.RestoreFromTG(ctx); err != nil {
						return err
					}
				}
				return fs.ChangePassphrase(ctx, np)
			})
			if err != nil {
				log.Fatalf("[change-passphrase] FAILED: %v", err)
			}
		} else {
			if err := fs.ChangePassphrase(ctx, np); err != nil {
				log.Fatalf("[change-passphrase] FAILED: %v", err)
			}
		}
		log.Printf("[change-passphrase] OK: master key re-wrapped (vault.header & metadata.json updated; update encryption_key / encryption_key_file before next start)")
		return
	}

	if *livetest {
		err := store.Run(ctx, func(ctx context.Context) error {
			return fs.LiveSelfTest(ctx)
		})
		if err != nil {
			log.Fatalf("[livetest] FAILED: %v", err)
		}
		return
	}

	if *recoverMode {
		err := store.Run(ctx, func(ctx context.Context) error {
			n, err := fs.RecoverFromChannel(ctx, *recoverLimit)
			if err != nil {
				return err
			}
			log.Printf("[recover] done: %d file(s) restored into %s", n, cfg.DataDir+"/metadata.json")
			return nil
		})
		if err != nil {
			log.Fatalf("[recover] FAILED: %v", err)
		}
		return
	}

	storeCtx, cancelStore := context.WithCancel(context.Background())
	defer cancelStore()
	err = store.Run(storeCtx, func(runCtx context.Context) error {
		// Start single background GC worker for batch compaction and the recycle-bin sweeper.
		fs.StartGCWorker(ctx)
		fs.StartTrashSweeper(ctx)

		// If starting without a local metadata.json, try restoring automatically from Telegram channel.
		if !fs.HadLocalMetadata() && cfg.SyncMetaToTG {
			if err := fs.RestoreFromTG(ctx); err != nil {
				if errors.Is(err, vfs.ErrMetaKeyMismatch) && !*forceNewKey {
					return fmt.Errorf("%v\n  use the original encryption key (encryption_key / encryption_key_file);\n  to deliberately start over with an empty filesystem in this channel run once with -force-new-key", err)
				}
				log.Printf("[meta-restore] warning: %v", err)
			}
		}

		handler := webdavsrv.NewHandler(fs, cfg.WebDAVUser, cfg.WebDAVPass, &webdavsrv.HealthProvider{
			Store: store,
			FS:    fs,
		})
		srv := &http.Server{
			Addr:              cfg.ListenAddr,
			Handler:           handler,
			ReadHeaderTimeout: 30 * time.Second,
			// IdleTimeout reclaims keep-alive connections from slow/idle clients without
			// killing long-running uploads (which is what ReadTimeout would do).
			IdleTimeout: 5 * time.Minute,
		}

		// Periodically back up metadata.json to the Telegram channel (only when modified).
		if cfg.SyncMetaToTG {
			interval := time.Duration(cfg.MetaSyncIntervalMin) * time.Minute
			go func() {
				ticker := time.NewTicker(interval)
				defer ticker.Stop()
				for {
					select {
					case <-ctx.Done():
						return
					case <-ticker.C:
						if err := fs.BackupMetadataToTG(ctx, false); err != nil {
							log.Printf("[meta-sync] error: %v", err)
						}
					}
				}
			}()
		}

		errCh := make(chan error, 2)

		if cfg.SFTPListen != "" {
			sftpServer := sftpsrv.New(cfg.SFTPListen, cfg.SFTPUser, cfg.SFTPPass, cfg.DataDir, fs)
			go func() {
				if err := sftpServer.ListenAndServe(ctx); err != nil {
					errCh <- err
				}
			}()
		}

		go func() {
			encStatus := "off"
			if effectiveEncKey != "" {
				encStatus = "on"
			}
			authStatus := "off"
			if cfg.WebDAVUser != "" || cfg.WebDAVPass != "" {
				authStatus = "BasicAuth"
			}
			batchStatus := cfg.EffectiveBatchMode()
			if batchStatus == "spool" {
				batchStatus = fmt.Sprintf("spool(%s)", fs.SpoolDir())
			} else if batchStatus == "stream" && cfg.BatchSyncCommit {
				batchStatus = "stream(sync)"
			}
			dedupStatus := "off"
			if cfg.DedupEnabled {
				dedupStatus = "on"
			}
			zstdStatus := "off"
			if cfg.ZstdEnabled {
				zstdStatus = "on"
			}
			scheme := "http"
			if cfg.TLSCert != "" && cfg.TLSKey != "" {
				scheme = "https"
			}
			roStatus := ""
			if cfg.ReadOnly {
				roStatus = ", read_only=true"
			}
			if effectiveEncKey != "" {
				p := cfg.Argon2Params()
				metaDisk := "plain"
				if cfg.EncryptLocalMetadata {
					metaDisk = "encrypted"
				}
				encStatus = fmt.Sprintf("on (argon2id %dMiB/%d, metadata on disk %s)", p.MemKB/1024, p.Time, metaDisk)
			}
			trashStatus := "off"
			if cfg.TrashEnabled {
				trashStatus = "on (/" + cfg.TrashDir + ")"
			}
			log.Printf("[tgwebdav] listening on %s://%s (channel=%d, bots=%d, cache=%dMB, batch=%s, zstd=%s, dedup=%s, gc=%s, trash=%s, encryption=%s, auth=%s%s)",
				scheme, cfg.ListenAddr, cfg.ChannelID(), store.BotCount(), cfg.ReadCacheMB, batchStatus,
				zstdStatus, dedupStatus, cfg.BatchGCMode, trashStatus, encStatus, authStatus, roStatus)

			var serveErr error
			if cfg.TLSCert != "" && cfg.TLSKey != "" {
				serveErr = srv.ListenAndServeTLS(cfg.TLSCert, cfg.TLSKey)
			} else {
				serveErr = srv.ListenAndServe()
			}
			if serveErr != nil && !errors.Is(serveErr, http.ErrServerClosed) {
				errCh <- serveErr
			}
		}()

		select {
		case <-ctx.Done():
			log.Printf("[tgwebdav] shutting down...")
			sctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
			shutdownErr := srv.Shutdown(sctx)
			cancel()
			if err := fs.FlushActiveBatch(); err != nil {
				log.Printf("[batch] shutdown flush error: %v", err)
			}
			if cfg.SyncMetaToTG {
				bctx, bcancel := context.WithTimeout(runCtx, 30*time.Second)
				if err := fs.BackupMetadataToTG(bctx, false); err != nil {
					log.Printf("[meta-sync] shutdown backup error: %v", err)
				}
				bcancel()
			}
			cancelStore()
			return shutdownErr
		case err := <-errCh:
			cancelStore()
			return err
		}
	})
	if err != nil {
		log.Fatalf("fatal: %v", err)
	}
}
