# tgwebdav

WebDAV + SFTP сервер поверх Telegram-чата/супергруппы на чистом Go (`CGO_ENABLED=0`) с использованием **`gotd/td`** (MTProto).

## Возможности
- **WebDAV + SFTP в одном бинарнике**:
  - WebDAV (`listen_addr`, HTTP Basic Auth, zero-copy server-side `COPY` с refcount на Telegram-сообщения, опционально встроенный HTTPS через `tls_cert`/`tls_key`)
  - SFTP (`sftp_listen`, pure-Go SSH с автоматической генерацией ED25519 ключа в `data/sftp_host_key`)
  - `GET /healthz` — JSON со статистикой живых ботов, кэша, количества файлов, объёма и мёртвых байт в батчах
  - Режим только чтения (`read_only: true` или флаг `-read-only`)
- **Мульти-бот пул (`bot_tokens`) + Watchdog**:
  - Несколько Telegram-ботов работают параллельно на загрузку и чтение с автоматическим обходом ботов на `FLOOD_WAIT`
  - При обрыве соединения воркер автоматически исключается из пула и переподключается с exponential backoff (2s → 60s)
- **Устойчивый `FLOOD_WAIT`**:
  - При получении `FLOOD_WAIT` / `SLOWMODE_WAIT` запрос не падает ошибкой, а ждёт указанное время и продолжает передачу
- **Потоковое чтение и запись без дискового кэша**:
  - WebDAV `Range`-запросы + Telegram `upload.getFile` через `FileDC` (media-only DC) с настраиваемым LRU-кэшем (`read_cache_mb`, по умолчанию 32 МиБ), singleflight-дедупликацией и фоновым read-ahead следующего 512 КиБ блока
  - Потоковый `PUT` через `io.Pipe` и `Client.Uploader()` (0 байт временных файлов на диске)
- **Потоковый батчинг мелких файлов (`batch_enabled`)**:
  - Мелкие файлы (≤ `batch_max_file_mb`, по умолчанию 16 МиБ) буферизуются параллельно (без блокировки других загрузок) и склеиваются в единый Telegram-документ до `batch_max_size_mb` (до 1900 МиБ)
  - `batch_sync_commit: true` — опциональный режим строгой надёжности (запись коммитится в Telegram до ответа `201`)
  - Краш-безопасность: `fsync` перед атомарным `rename` `metadata.json` и автоматическая очистка незавершённых нод при старте
  - Самодостаточный трейлер-манифест `TGWDBAT1` (gzip + опционально `TGWDENC2`) в конце каждого `.pack`-файла — батч можно разобрать даже при потере `metadata.json`
  - Безопасный фоновый GC: один воркер в очереди, порог `batch_gc_ratio: 0.85` И минимум `batch_gc_min_dead_mb: 32`, отложенное удаление при открытых читателях, чтение без загрязнения LRU-кэша и переупаковка выживших файлов прямо в активный батч
- **Автономная синхронизация и шифрование `metadata.json`**:
  - При изменениях раз в `meta_sync_interval_min` минут и при остановке сервера `metadata.json` сжимается `gzip`, шифруется (если включён ключ) и загружается в чат со ссылкой `prev_meta_msg_id`, закрепляется и записывается в `About` чата
  - При запуске на новом устройстве без локального `data/metadata.json` база автоматически восстанавливается из чата
- **Шифрование `TGWDENC2` (`Argon2id` + `AES-256-GCM`)**:
  - KDF на Argon2id (32 МиБ, 2 прохода) + блочный AES-256-GCM по 1 МиБ с поддержкой `Range`-запросов и обратной совместимостью чтения `TGWDENC1`
  - Рекомендуется хранить ключ в файле `encryption_key_file` (например: `openssl rand -base64 32 > data/enc.key && chmod 600 data/enc.key`)
- **Без CGO** — один статический бинарник под Linux / Android (Termux) / Windows / macOS

## Сборка (без CGO)
```bash
# Текущая ОС
CGO_ENABLED=0 go build -o tgwebdav ./cmd/tgwebdav

# Android arm64 (Termux)
GOOS=linux GOARCH=arm64 CGO_ENABLED=0 go build -trimpath -ldflags="-s -w" -o tgwebdav-android-arm64 ./cmd/tgwebdav
```

## Настройка
Скопируйте `config.example.json` в `config.json` и заполните свои `api_id`, `api_hash`, `bot_tokens` и `chat_id`.
Старые `config.json` (с `bot_token`) и `data/metadata.json` полностью совместимы.

### Удалённый доступ по HTTPS (пример Caddy)
Если нужен доступ не только с `127.0.0.1`, можно либо указать `tls_cert`/`tls_key` в `config.json`, либо поставить перед `tgwebdav` Caddy:
```caddyfile
dav.example.com {
    reverse_proxy 127.0.0.1:8090
}
```
# tgfs
