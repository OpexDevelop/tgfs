# tgfs

[![build](https://github.com/OpexDevelop/tgfs/actions/workflows/build.yml/badge.svg)](https://github.com/OpexDevelop/tgfs/actions/workflows/build.yml)

**tgfs** превращает приватный Telegram-канал или супергруппу в обычное сетевое хранилище, доступное по **WebDAV** и **SFTP**. Подключается к любым файловым менеджерам на Android, Windows, macOS и Linux — работает как один статический бинарник без зависимостей (в том числе прямо в Termux).

## Возможности

- **WebDAV и SFTP из коробки** — можно подключать через Cx Проводник, MiXplorer, Material Files, rclone, Windows Explorer, Finder или любой SFTP-клиент.
- **Стриминг видео и музыки** — перемотка работает сразу, без скачивания всего файла целиком.
- **Шифрование данных** — опциональное сквозное шифрование файлов и метаданных (Argon2id + AES-256-GCM) с мгновенной сменой пароля без перезаливки файлов.
- **Несколько ботов одновременно** — ускоряет загрузку и скачивание, автоматически обходит лимиты и переподключается при обрывах связи.
- **Умное сжатие (zstd)** — сжимает тексты, логи, код и бэкапы; видео, фото, музыку и архивы автоматически пропускает.
- **Дедупликация** — одинаковые файлы не загружаются повторно.
- **Корзина (`/.trash`)** — удалённые и перезаписанные файлы можно вернуть простым перемещением обратно.
- **Синхронизация метаданных** — индекс файлов автоматически бэкапится в канал и восстанавливается на новом устройстве.

---

## Быстрый старт

### 1. Подготовка в Telegram

1. Получите `api_id` и `api_hash` на [my.telegram.org](https://my.telegram.org).
2. Создайте одного или нескольких ботов через [@BotFather](https://t.me/BotFather) и сохраните токены.
3. Создайте приватный канал (рекомендуется) или супергруппу и добавьте туда всех ботов с правами администратора (публикация, редактирование и удаление сообщений).
4. Узнайте `chat_id` канала (формат `-100...`).

### 2. Установка

Скачайте готовый бинарник для Android (`arm64` / Termux) из раздела [Actions](https://github.com/OpexDevelop/tgfs/actions) или [Releases](https://github.com/OpexDevelop/tgfs/releases), либо соберите самостоятельно:

```bash
# Текущая ОС
CGO_ENABLED=0 go build -trimpath -ldflags="-s -w" -o tgfs ./cmd/tgwebdav

# Android arm64 (Termux)
GOOS=linux GOARCH=arm64 CGO_ENABLED=0 go build -trimpath -ldflags="-s -w" -o tgwebdav-android-arm64 ./cmd/tgwebdav
```

### 3. Настройка и запуск

Скопируйте `config.example.json` в `config.json` и заполните свои данные:

```json
{
  "api_id": 12345678,
  "api_hash": "YOUR_API_HASH",
  "bot_tokens": [
    "BOT_TOKEN_1",
    "BOT_TOKEN_2"
  ],
  "chat_id": -1001234567890,
  "listen_addr": "127.0.0.1:8090",
  "webdav_user": "admin",
  "webdav_pass": "change-me",
  "sftp_listen": "127.0.0.1:2222",
  "encryption_key_file": "./data/enc.key"
}
```

Для шифрования удобнее сгенерировать случайный ключевой файл:

```bash
mkdir -p data
openssl rand -base64 32 > data/enc.key
chmod 600 data/enc.key
```

Запуск:

```bash
chmod +x ./tgwebdav-android-arm64
./tgwebdav-android-arm64 -config ./config.json
```

---

## Подключение

- **WebDAV**: `http://127.0.0.1:8090` (логин/пароль из `webdav_user` / `webdav_pass`).
- **SFTP**: `127.0.0.1:2222` (по умолчанию те же логин/пароль, либо отдельные `sftp_user` / `sftp_pass`).
- **Статус**: `GET http://127.0.0.1:8090/healthz` — JSON с состоянием ботов, кэша и объёмом хранилища.

Для удалённого доступа по HTTPS можно указать `tls_cert` и `tls_key` в конфиге или поставить перед сервером обратный прокси (например, Caddy):

```caddyfile
dav.example.com {
    reverse_proxy 127.0.0.1:8090
}
```

---

## Основные настройки `config.json`

Все поля кроме `api_id`, `api_hash`, `bot_tokens` и `chat_id` опциональны.

| Параметр | По умолчанию | Описание |
|---|---|---|
| `listen_addr` | `:8080` | Адрес WebDAV-сервера |
| `sftp_listen` | `""` | Адрес SFTP-сервера (пусто = выключен) |
| `encryption_key` / `encryption_key_file` | `""` | Пароль или путь к файлу ключа для шифрования |
| `encrypt_local_metadata` | `true` | Шифровать локальный индекс на диске |
| `zstd_enabled` | `true` | Умное сжатие текстов/кода/логов (медиа пропускается) |
| `dedup_enabled` | `true` | Не загружать дубликаты файлов повторно |
| `read_cache_mb` | `32` | Размер кэша чтения в RAM (МиБ) |
| `read_only` | `false` | Режим только для чтения |
| `sync_meta_to_tg` | `true` | Автоматически бэкапить индекс в канал |
| `trash_enabled` | `true` | Перемещать удалённые файлы в `/.trash` |
| `trash_max_age_days` | `7` | Через сколько дней очищать корзину (`0` = не очищать) |
| `trash_max_size_mb` | `0` | Лимит размера корзины в МиБ (`0` = без лимита) |
| `batch_gc_mode` | `"compact"` | `"lazy"` — не переупаковывать удалённое ради экономии трафика |

---

## Полезные команды

```bash
# Проверить подключение к Telegram
./tgfs -config config.json -selftest

# Мгновенно сменить пароль шифрования (без перезаливки файлов)
./tgfs -config config.json -change-passphrase -new-passphrase "НОВЫЙ_ПАРОЛЬ"
# или из файла:
./tgfs -config config.json -change-passphrase -new-key-file ./new.key

# Запустить в режиме только чтения
./tgfs -config config.json -read-only

# Восстановить индекс файлов из канала при потере локальной базы
./tgfs -config config.json -recover
```

> После смены пароля не забудьте обновить `encryption_key` (или `encryption_key_file`) перед следующим запуском.
