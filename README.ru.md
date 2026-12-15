# Kestrel Voice — Kestrel Voice Protocol (KVP)

[English](README.md) | **Русский**

[![Version](https://img.shields.io/badge/version-1.3.1-blue.svg)](#)
[![Protocol](https://img.shields.io/badge/protocol-KVP%20v1.1.0%20(UDP)-0ea5e9.svg)](docs/protocol.ru.md)
[![License: MIT](https://img.shields.io/badge/License-MIT-green.svg)](LICENSE)

Низколатентный игровой голосовой чат с собственным UDP-протоколом **Kestrel Voice Protocol (KVP)** — с 1-RTT криптографическим хендшейком в стиле `Noise_IK`, **zero-decrypt ретрансляцией медиа на сервере**, **клиентской DSP-стилизацией голоса под рацию** и десктопным клиентом на **Qt6 Widgets** (тёмная тема, локализация `RU` / `EN`).

---

## Основные возможности

### Протокол и безопасность (`KVP v1.1.0`)
* **Единый UDP-порт** (по умолчанию `42069/udp`), строгий лимит MTU **1200 байт** для исключения IP-фрагментации и маркировка QoS **DSCP `0xB8` (`EF` — Expedited Forwarding)**.
* **1-RTT криптографический хендшейк:** статический X25519-ключ сервера + постоянный Ed25519-паспорт клиента (32-байтный seed) + эфемерный X25519 ECDH, вывод ключей через BLAKE2b-256 и AEAD-шифрование **RFC 8439 IETF ChaCha20-Poly1305**.
* **Anti-DDoS защита:** опциональный stateless `CookieChallenge` (`0x03`) до выделения состояния сессии на сервере.
* **Zero-decrypt ретрансляция:** сервер читает только незашифрованный заголовок маршрутизации (`SessionID`, `VoiceSeq`, `Flags`) и рассылает зашифрованные Opus-фреймы с **0 аллокаций на пакет** (`sync.Pool`).
* **Роуминг, надёжный ARQ и чат комнат:** миграция UDP-адреса через `RoamPing`/`RoamPong` (`< 100 мс`), оконный ARQ-канал управления (окно 32 пакета) с автоматической ротацией ключей (`ROOM_REKEY`) при кике/удалении комнаты, а также изолированный текстовый чат комнат и структурированные системные события (`CMD_CHAT_MESSAGE` `0x0D`) с token-bucket защитой от флуда.
* **Опциональная обфускация заголовка:** маскирование первых 2 байт пакета (`enable_header_masking`) с доменом `KVP-HDR-MASK-v1`.

### Аудиоконвейер и DSP рации
* **Формат ядра:** 48 000 Гц, моно, `float32`, фреймы по 20 мс (960 сэмплов).
* **Real-time безопасность:** RT-колбэки `miniaudio` обмениваются данными исключительно через lock-free SPSC `RingBuffer` (без блокировок, `malloc`/`new` и системных вызовов).
* **Чистое кодирование на передаче:** шумоподавление RNNoise (два прохода по 10 мс / 480 сэмплов) + Opus-кодирование (режимы анти-потерь `Normal`, `OpusFEC` и `Piggyback`).
* **DSP рации на стороне получателя (`RadioDspEffect`):** применяется после декодирования Opus и до микширования. Доступны пресеты `Clean`, `TacticalVHF`, `CivilianCB` и `Intercom`, а также политики приёма `FollowSender` / `ForceAlwaysOn` / `ForceAlwaysOff`.

### Сервер и десктопный клиент
* **Go-сервер (`kvp-server`):** Go 1.26 (статическая сборка `CGO_ENABLED=0`), база SQLite WAL на чистом Go (`modernc.org/sqlite`), режимы входа `invite_only` / `password` / `open`, ролевая модель (`Admin`, `Moderator`, `Member`, `Guest`), постоянные и временные комнаты, закрепление никнеймов (до 5 на один Ed25519-ключ).
* **Клиент на Qt6 (`Kestrel Voice v1.3.1`):** изолированное C++20-ядро `kvp_core` (без зависимости от Qt) + интерфейс на `Qt6::Widgets` с тёмной темой, переключением языка `Русский` / `English`, сворачиваемым чатом комнаты с локализованными системными событиями, оверлеем говорящих и всплывающих сообщений чата, мастером создания паспорта и Recovery Key, парсером приглашений `kvp://`, системным треем (`minimizeToTrayOnClose`) и глобальными хоткеями Push-to-Talk / Mute (WinAPI / X11).

---

## Структура репозитория

```text
.
├── client/                  # C++20 ядро (kvp_core) и клиент на Qt6 Widgets (kvp_client)
│   ├── src/core/            # Фасад движка, Ed25519-паспорт, парсер ссылок kvp://
│   ├── src/net/             # UDP-сокет, криптография KVP, 1-RTT сессия, Control ARQ
│   ├── src/audio/           # miniaudio, lock-free RingBuffer, RNNoise, Opus, Radio DSP, Mixer
│   ├── src/ui/              # Интерфейс Qt6 Widgets, тема dark.qss, локализация RU/EN, оверлей
│   ├── src/input/           # Глобальные горячие клавиши (WinAPI / X11)
│   ├── src/mock/            # MockVoiceCoreEngine для автономной сборки UI (-DKVP_USE_MOCK_CORE=ON)
│   ├── resources/           # Иконки, трей, dark.qss, Win32-ресурсы kvp.rc
│   └── tests/core/          # Юнит-тесты Catch2 (тест-векторы, DSP, чат, регрессии)
├── server/                  # Go-сервер (модуль kvp-server)
│   ├── cmd/server/          # Точка входа и CLI-флаги
│   └── internal/            # proto, crypto, arq, media relay, rooms, SQLite store, DSCP
├── docs/                    # Спецификация протокола (protocol.md, protocol.ru.md)
├── proto/                   # Канонические константы протокола (kvp_constants.json)
├── scripts/                 # Генератор кросс-языковых тест-векторов (gen_vectors.go)
├── tests/
│   ├── vectors.json         # Эталонные гекс-векторы для проверки Go <-> C++ побайтово
│   ├── e2e/                 # Полный E2E-набор (Go + C++ + хаос-прокси)
│   └── load/                # Headless-бот (kvp_bot), probe-утилита и нагрузочный скрипт
└── deploy/                  # Dockerfile, docker-compose.yml, скрипт сборки портативного Windows ZIP
```

---

## Быстрый старт

### 1. Готовые бинарники (Windows)
Готовые релизные сборки публикуются на вкладке **GitHub Releases**:
* `kvp-client-win64-portable.zip` — портативный GUI-клиент для Windows x64 (`kvp_client.exe` + папка `lib/`).
* `kvp-server-windows-amd64.exe` — автономный сервер для Windows x64 (`CGO_ENABLED=0`).

### 2. Запуск сервера через Docker Compose

```bash
docker compose -f deploy/docker-compose.yml up -d --build
```

Основные переменные окружения в `deploy/docker-compose.yml`:
* `KVP_PUBLIC_HOST` — публичный хост или IP для генерации ссылок `kvp://` (по умолчанию `127.0.0.1`).
* `KVP_UDP_PORT` — пробрасываемый UDP-порт (по умолчанию `42069`).
* `KVP_AUTH_MODE` — режим доступа: `invite_only` (по умолчанию), `password` или `open`.
* `KVP_ENABLE_HEADER_MASKING` — `false` (по умолчанию) или `true`.

При первом запуске с пустой БД в режиме `invite_only` сервер автоматически создаёт одноразовый **Admin-инвайт** (`kvp://<host>:<port>?pk=...&inv=...`), выводит его в stdout и сохраняет в файл `first_admin_invite.txt` рядом с БД.

### 3. Сборка и запуск сервера из исходников

Требуется **Go 1.23+** (тулчейн автоматически подтянет версию Go 1.26 согласно `server/go.mod`).

```bash
# Запуск юнит-тестов с детектором гонок
go -C server test -race -count=1 ./...

# Проверка отсутствия аллокаций на горячем пути ретранслятора
go -C server test -bench=BenchmarkVoiceRelay -benchmem ./internal/media

# Сборка статического бинарника без CGO
CGO_ENABLED=0 go -C server build -trimpath -ldflags="-s -w" -o ../build-release/kvp-server ./cmd/server
```

Полезные CLI-команды сервера:

```bash
# Сгенерировать статическую пару ключей X25519 сервера
./kvp-server -gen-key -key kvp_server.key.json

# Создать дополнительную ссылку-приглашение
./kvp-server -create-invite -db kvp_server.db -key kvp_server.key.json -public-host voice.example.com -role Member -max-uses 5 -ttl 86400

# Запустить сервер в режиме invite_only
./kvp-server -listen :42069 -db kvp_server.db -key kvp_server.key.json -public-host voice.example.com -auth-mode invite_only
```

### 4. Сборка C++20 клиента и ядра

C++-зависимости подключаются через **vcpkg** (`libsodium`, `opus`, `rnnoise` через локальный оверлей в `client/vcpkg-overlays/`, `catch2`), а для UI требуется установленный **Qt6 Widgets**.

```bash
cmake -S client -B build-release -G Ninja \
  -DCMAKE_BUILD_TYPE=Release \
  -DCMAKE_TOOLCHAIN_FILE=/path/to/vcpkg/scripts/buildsystems/vcpkg.cmake \
  -DKVP_USE_MOCK_CORE=OFF

cmake --build build-release --target kvp_core kvp_core_tests kvp_client --parallel
ctest --test-dir build-release --output-on-failure
```

Сборка портативного Windows-архива (`deploy/out/kvp-client-win64-portable.zip`, < 25 МБ):

```powershell
powershell -ExecutionPolicy Bypass -File deploy/package_windows.ps1 -QtBinDir "C:\Qt\6.8.3\msvc2022_64\bin"
```

### 5. Запуск E2E- и нагрузочных тестов

После сборки `kvp-server`, `kvp_client` и нагрузочных утилит (`-DKVP_BUILD_LOAD_TOOLS=ON`) запустите полный E2E-набор (первый bootstrap, инвайты `kvp://`, Recovery Key, `SessionReplaced`, 10 ботов через хаос-прокси с 15% потерь и 60 мс джиттера, роуминг `< 100 мс`, кик + `ROOM_REKEY`, маскирование заголовка):

```bash
go -C tests/e2e test -v -count=1 ./...
```

---

## Документация

* [Спецификация протокола KVP (RU)](docs/protocol.ru.md)
* [Protocol Specification (EN)](docs/protocol.md)
* [Канонические константы (JSON)](proto/kvp_constants.json)

## Автор и лицензия

Автор: **BTemplar**.  
Распространяется под лицензией [MIT](LICENSE).
